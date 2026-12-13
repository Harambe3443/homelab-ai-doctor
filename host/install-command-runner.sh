#!/bin/bash
# Installs the host side of "Claude can run a command you approve".
#
# How it stays safe:
#  - The diagnoser container only drops a request file (the command + the PIN you typed)
#    into /var/lib/ai-diagnoser/requests.
#  - A root systemd path unit on the HOST picks it up and checks the PIN against a hash
#    in /etc/ai-diagnoser (never mounted into any container). Wrong PIN = nothing runs.
#    5 wrong PINs in an hour locks commands for an hour.
#  - Every request, its result and its output are logged to /var/log/ai-diagnoser-commands.log
#  - Commands run with a 10 minute time limit and no terminal.
#
# Install:          sudo bash host/install-command-runner.sh
# Change the PIN:   sudo bash host/install-command-runner.sh --reset-pin
# Remove:           sudo bash host/install-command-runner.sh --uninstall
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
    rm -f "$SECRETS/pin.hash" "$SECRETS/pin-failures.json"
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

set_pin() {
    while true; do
        read -r -s -p "Choose an approval PIN (at least 6 digits): " p1; echo
        read -r -s -p "Type it again: " p2; echo
        if [ "$p1" != "$p2" ]; then echo "They don't match, try again."; continue; fi
        if ! [[ "$p1" =~ ^[0-9]{6,12}$ ]]; then echo "Use 6 to 12 digits."; continue; fi
        break
    done
    PIN="$p1" python3 - <<'PY'
import hashlib, os
salt = os.urandom(16)
h = hashlib.pbkdf2_hmac("sha256", os.environ["PIN"].encode(), salt, 200000).hex()
with open("/etc/ai-diagnoser/pin.hash", "w") as f:
    f.write(salt.hex() + ":" + h + "\n")
os.chmod("/etc/ai-diagnoser/pin.hash", 0o600)
PY
    rm -f "$SECRETS/pin-failures.json"
    echo "PIN saved."
}

if [ "${1:-}" = "--reset-pin" ] || [ ! -f "$SECRETS/pin.hash" ]; then
    set_pin
fi

cat > /usr/local/sbin/ai-diag-run-commands <<'EOF'
#!/usr/bin/env python3
"""Runs commands the owner approved (with their PIN) from the AI diagnoser."""
import datetime, glob, hashlib, hmac, json, os, re, subprocess

BASE = "/var/lib/ai-diagnoser"
REQ, ST = BASE + "/requests", BASE + "/status"
PIN_FILE = "/etc/ai-diagnoser/pin.hash"
FAIL_FILE = "/etc/ai-diagnoser/pin-failures.json"
LOG = "/var/log/ai-diagnoser-commands.log"
MAX_FAILS, LOCK_SECONDS, TIME_LIMIT = 5, 3600, 600


def now():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def log(text):
    with open(LOG, "a") as f:
        f.write(text.rstrip("\n") + "\n")
    os.chmod(LOG, 0o600)


def recent_failures():
    try:
        with open(FAIL_FILE) as f:
            ts = json.load(f)
    except (OSError, ValueError):
        ts = []
    cutoff = datetime.datetime.now().timestamp() - LOCK_SECONDS
    return [t for t in ts if t > cutoff]


def add_failure():
    ts = recent_failures() + [datetime.datetime.now().timestamp()]
    with open(FAIL_FILE, "w") as f:
        json.dump(ts, f)


def pin_ok(pin):
    try:
        salt, h = open(PIN_FILE).read().strip().split(":")
    except (OSError, ValueError):
        return False
    calc = hashlib.pbkdf2_hmac("sha256", str(pin).encode(), bytes.fromhex(salt), 200000).hex()
    return hmac.compare_digest(calc, h)


def write_result(cid, res):
    path = f"{ST}/cmd-{cid}.json"
    with open(path + ".tmp", "w") as f:
        json.dump(res, f)
    os.replace(path + ".tmp", path)


for req in sorted(glob.glob(REQ + "/cmd-*.json")):
    try:
        with open(req) as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    os.remove(req)
    cid = re.sub(r"[^A-Za-z0-9_-]", "", str(data.get("id", "")))[:40] or "invalid"
    script = str(data.get("script", ""))
    res = {"id": cid, "started": now()}

    if len(recent_failures()) >= MAX_FAILS:
        res["error"] = "locked: too many wrong PINs, try again in an hour"
        log(f"=== {now()} request {cid}: REFUSED (locked out)")
    elif not pin_ok(data.get("pin", "")):
        add_failure()
        res["error"] = "wrong PIN"
        log(f"=== {now()} request {cid}: REFUSED (wrong PIN)")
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
        if datetime.datetime.now().timestamp() - os.path.getmtime(old) > 86400:
            os.remove(old)
    except OSError:
        pass
EOF
chmod 755 /usr/local/sbin/ai-diag-run-commands

cat > /etc/systemd/system/ai-diag-commands.service <<'EOF'
[Unit]
Description=HomeLab AI Doctor: run commands the owner approved with their PIN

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

rm -f "$BASE"/requests/cmd-*.json
systemctl daemon-reload
systemctl enable --now ai-diag-commands.path
echo
echo "Installed. Claude can now run commands you approve with your PIN."
echo "Log of everything it runs: sudo less /var/log/ai-diagnoser-commands.log"
