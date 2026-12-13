#!/bin/bash
# Installs the host side of "Claude can run a command you approve".
#
# How it stays safe:
#  - The diagnoser container only drops a request file (the command + the 6-digit code you typed)
#    into /var/lib/ai-diagnoser/requests.
#  - A root systemd path unit on the HOST picks it up and checks the code against an authenticator
#    secret in /etc/ai-diagnoser (never mounted into any container). Each code works once and only
#    for about a minute, so a code seen by a compromised container can't be reused later.
#    Wrong code = nothing runs. 5 wrong codes in an hour locks commands for an hour.
#  - Request files are read without following links or blocking, and are size-capped.
#  - Every request, its result and its output are logged to /var/log/ai-diagnoser-commands.log
#    (readable by root only).
#  - Commands run with a 10 minute time limit and no terminal.
#
# Install:                    sudo bash host/install-command-runner.sh
# New authenticator secret:   sudo bash host/install-command-runner.sh --reset-code
# Remove:                     sudo bash host/install-command-runner.sh --uninstall
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run with sudo: sudo bash $0"
    exit 1
fi

command -v systemctl >/dev/null || { echo "This helper needs systemd. Nothing was installed."; exit 1; }

BASE=/var/lib/ai-diagnoser
SECRETS=/etc/ai-diagnoser

if [ "${1:-}" = "--uninstall" ]; then
    systemctl disable --now ai-diag-commands.path 2>/dev/null || true
    rm -f /etc/systemd/system/ai-diag-commands.{service,path} /usr/local/sbin/ai-diag-run-commands
    rm -f "$SECRETS/totp.secret" "$SECRETS/totp-used.json" "$SECRETS/pin.hash" "$SECRETS/pin-failures.json"
    systemctl daemon-reload
    echo "Removed. Claude can no longer run commands. (Log kept at /var/log/ai-diagnoser-commands.log)"
    exit 0
fi

command -v python3 >/dev/null || { echo "python3 is required (sudo apt install python3)"; exit 1; }

# The doctor container runs as UID/GID 10001 (not root). Give that GID access to the request and
# status folders: requests group-writable (setgid, so new files keep the group), status group-readable.
DOCTOR_GID=10001
if ! getent group "$DOCTOR_GID" >/dev/null; then
    groupadd --system --gid "$DOCTOR_GID" ai-doctor
fi
install -d -m 755 "$BASE"
install -d -m 2750 -o root -g "$DOCTOR_GID" "$BASE/status"
install -d -m 2770 -o root -g "$DOCTOR_GID" "$BASE/requests"
chown root:"$DOCTOR_GID" "$BASE/status" "$BASE/requests"   # also fixes folders from older installs
chmod 2750 "$BASE/status"
chmod 2770 "$BASE/requests"
install -d -m 700 "$SECRETS"

cat > /usr/local/sbin/ai-diag-run-commands <<'EOF'
#!/usr/bin/env python3
"""Runs commands the owner approved (with a one-time authenticator code) from the AI diagnoser.

The requests folder is writable by the doctor container, so nothing in it is trusted: requests are
opened without following links or blocking, must be regular files under 64 KB, and are removed before
anything runs.
Usage: ai-diag-run-commands             process pending requests (systemd does this)
       ai-diag-run-commands --enroll    create a new authenticator secret
       ai-diag-run-commands --check     check a code typed on stdin (marks it used)
"""
import base64, datetime, glob, hashlib, hmac, json, os, re, secrets, shutil, socket, stat, struct, subprocess, sys, time
from urllib.parse import quote

os.umask(0o077)  # logs and secrets are created root-only; results are opened up explicitly below

BASE = "/var/lib/ai-diagnoser"
REQ, ST = BASE + "/requests", BASE + "/status"
SECRETS_DIR = "/etc/ai-diagnoser"
SECRET_FILE = SECRETS_DIR + "/totp.secret"
USED_FILE = SECRETS_DIR + "/totp-used.json"
FAIL_FILE = SECRETS_DIR + "/pin-failures.json"
LOG = "/var/log/ai-diagnoser-commands.log"
MAX_FAILS, LOCK_SECONDS, TIME_LIMIT = 5, 3600, 600
MAX_REQUEST_BYTES = 64 * 1024
STEP, DRIFT = 30, 1  # 30-second codes; accept one step either side for clock drift


def now():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def log(text):
    with open(LOG, "a") as f:
        f.write(text.rstrip("\n") + "\n")
    os.chmod(LOG, 0o600)  # in case an older install created it with looser rights


def recent_failures():
    try:
        with open(FAIL_FILE) as f:
            ts = json.load(f)
    except (OSError, ValueError):
        ts = []
    cutoff = time.time() - LOCK_SECONDS
    return [t for t in ts if isinstance(t, (int, float)) and t > cutoff] if isinstance(ts, list) else []


def add_failure():
    ts = recent_failures() + [time.time()]
    with open(FAIL_FILE, "w") as f:
        json.dump(ts, f)


def hotp(key, counter):
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1000000)


def code_ok(code):
    """A valid 6-digit TOTP code that hasn't been used yet. Using it marks it (and older ones) spent."""
    code = str(code)
    if not re.fullmatch(r"\d{6}", code):
        return False
    try:
        with open(SECRET_FILE) as f:
            s = f.read().strip().upper()
        key = base64.b32decode(s + "=" * (-len(s) % 8))
    except (OSError, ValueError):
        return False
    try:
        with open(USED_FILE) as f:
            last = int(json.load(f).get("last_step", -1))
    except (OSError, ValueError, AttributeError, TypeError):
        last = -1
    step = int(time.time()) // STEP
    for c in range(step - DRIFT, step + DRIFT + 1):
        if c > last and hmac.compare_digest(hotp(key, c), code):
            with open(USED_FILE + ".tmp", "w") as f:
                json.dump({"last_step": c}, f)
            os.replace(USED_FILE + ".tmp", USED_FILE)
            return True
    return False


def write_result(cid, res):
    path = f"{ST}/cmd-{cid}.json"
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    os.fchmod(fd, 0o640)  # group-readable so the doctor can show the result
    with os.fdopen(fd, "w") as f:
        json.dump(res, f)
    os.replace(path + ".tmp", path)


def remove(path):
    """Delete whatever is at path (file, link, FIFO or directory) without following links."""
    try:
        if stat.S_ISDIR(os.lstat(path).st_mode):
            shutil.rmtree(path)
        else:
            os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as e:
        log(f"=== {now()} could not remove {path}: {e}")
    if os.path.lexists(path):
        # stop here, or systemd would keep re-running us for a request we can't clear
        log(f"=== {now()} {path} could not be removed; stopping")
        sys.exit(1)


def take(path):
    """Read a request safely, then remove it. Anything odd reads as an empty (invalid) request."""
    data = {}
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        fd = None
    if fd is not None:
        try:
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode) and st.st_size <= MAX_REQUEST_BYTES:
                raw = b""
                while len(raw) <= MAX_REQUEST_BYTES:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    raw += chunk
                if len(raw) <= MAX_REQUEST_BYTES:
                    data = json.loads(raw or b"{}")
        except (OSError, ValueError):
            data = {}
        finally:
            os.close(fd)
    remove(path)
    return data if isinstance(data, dict) else {}


def enroll():
    """New secret; prints the otpauth:// link on stdout and the plain key on stderr."""
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    with open(SECRET_FILE + ".tmp", "w") as f:
        f.write(secret + "\n")
    os.replace(SECRET_FILE + ".tmp", SECRET_FILE)
    for old in (USED_FILE, FAIL_FILE, SECRETS_DIR + "/pin.hash"):
        if os.path.exists(old):
            os.remove(old)
    label = quote(f"HomeLab AI Doctor:{socket.gethostname()}")
    print(f"otpauth://totp/{label}?secret={secret}&issuer=HomeLab%20AI%20Doctor&digits=6&period=30")
    print(secret, file=sys.stderr)


def main():
    if sys.argv[1:] == ["--enroll"]:
        return enroll()
    if sys.argv[1:] == ["--check"]:
        sys.exit(0 if code_ok(sys.stdin.readline().strip()) else 1)
    for req in sorted(glob.glob(REQ + "/cmd-*.json")):
        data = take(req)
        cid = re.sub(r"[^A-Za-z0-9_-]", "", str(data.get("id", "")))[:40] or "invalid"
        script = str(data.get("script", ""))
        res = {"id": cid, "started": now()}

        if len(recent_failures()) >= MAX_FAILS:
            res["error"] = "locked: too many wrong codes, try again in an hour"
            log(f"=== {now()} request {cid}: REFUSED (locked out)")
        elif not code_ok(data.get("code", "")):
            add_failure()
            res["error"] = "wrong code (or already used: wait for the next one)"
            log(f"=== {now()} request {cid}: REFUSED (wrong or reused code)")
        elif not script.strip() or len(script) > 8000:
            res["error"] = "empty or too long command"
        else:
            log(f"=== {now()} request {cid}: RUNNING\n{script}\n--- output ---")
            env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                   "HOME": "/root", "DEBIAN_FRONTEND": "noninteractive", "LANG": "C.UTF-8"}
            try:
                p = subprocess.run(["timeout", str(TIME_LIMIT), "bash", "-c", script], capture_output=True,
                                   text=True, cwd="/root", env=env, stdin=subprocess.DEVNULL)
                out = (p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr else "")
                res["exit_code"] = p.returncode
                if p.returncode == 124:
                    res["error"] = f"timed out after {TIME_LIMIT // 60} minutes"
            except Exception as e:  # noqa: BLE001
                out, res["exit_code"] = "", -1
                res["error"] = str(e)
            res["output"] = out[-20000:]
            log(out[-20000:] + f"\n--- exit code {res.get('exit_code')} at {now()} ---")
        res["finished"] = now()
        write_result(cid, res)

    # The doctor can read but not delete results (status/ is read-only to it), so clean up old ones here.
    for old in glob.glob(ST + "/cmd-*.json"):
        try:
            if time.time() - os.lstat(old).st_mtime > 86400:
                os.unlink(old)
        except OSError:
            pass


if __name__ == "__main__":
    main()
EOF
chmod 755 /usr/local/sbin/ai-diag-run-commands

# ---------------------------------------------------------------- authenticator code
# Approvals use a 6-digit code from an authenticator app (Google Authenticator, Aegis, 2FAS, 1Password…).
# The secret lives only here, readable by root. Older installs used a fixed PIN; it's replaced.
enroll() {
    local tmp uri secret c
    tmp=$(mktemp)
    uri=$(/usr/local/sbin/ai-diag-run-commands --enroll 2>"$tmp")
    secret=$(cat "$tmp"); rm -f "$tmp"
    echo
    echo "Set up your approval code: add this server to your authenticator app."
    if command -v qrencode >/dev/null; then
        qrencode -t ANSIUTF8 "$uri"
        echo "Scan the QR code, or type this key into the app (time-based, 6 digits, 30 seconds):"
    else
        echo "Type this key into the app (time-based, 6 digits, 30 seconds),"
        echo "or install qrencode (sudo apt install qrencode) and re-run with --reset-code for a QR code:"
    fi
    echo "    $secret"
    echo
    for _ in 1 2 3; do
        read -r -p "Type the 6-digit code your app shows now, to check it works: " c
        if echo "$c" | /usr/local/sbin/ai-diag-run-commands --check; then
            echo "Code works. Approving a command now needs a fresh code from that app."
            return 0
        fi
        echo "That didn't match. Make sure your phone sets its clock automatically, wait for a new code and try again."
    done
    echo "Couldn't confirm a code. Run: sudo bash $0 --reset-code"
    exit 1
}

if [ "${1:-}" = "--reset-code" ] || [ "${1:-}" = "--reset-pin" ] || [ ! -f "$SECRETS/totp.secret" ]; then
    enroll
fi


cat > /etc/systemd/system/ai-diag-commands.service <<'EOF'
[Unit]
Description=HomeLab AI Doctor: run commands the owner approved with their authenticator code

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ai-diag-run-commands
TimeoutStartSec=15min
EOF

cat > /etc/systemd/system/ai-diag-commands.path <<'EOF'
[Unit]
Description=HomeLab AI Doctor: watch for approved command requests

[Path]
PathExistsGlob=/var/lib/ai-diagnoser/requests/cmd-*.json
Unit=ai-diag-commands.service

[Install]
WantedBy=multi-user.target
EOF

rm -rf -- "$BASE"/requests/cmd-*.json
systemctl daemon-reload
systemctl enable --now ai-diag-commands.path
echo
echo "Installed. Claude can now run commands you approve with a code from your authenticator app."
echo "Log of everything it runs: sudo less /var/log/ai-diagnoser-commands.log"
