import os as _os, tempfile as _tf; _os.environ.setdefault("DATA_DIR", _tf.mkdtemp())
"""v2.0.0 review fixes: startup checks, report expiry, hidden characters, Kuma JSON, connection cap,
Telegram senders, MQTT TLS, TLS defaults, narrow mounts, and the hardened host runners (TOTP codes,
safe request files, root-only logs)."""
import base64
import hashlib
import hmac
import json
import os
import re
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TOKEN = "tok-REVIEW-0123456789abcdef"
UPD = tempfile.mkdtemp()
os.makedirs(UPD + "/requests"); os.makedirs(UPD + "/status")
os.environ.update({"WEBHOOK_TOKEN": TOKEN, "ANTHROPIC_API_KEY": "x", "PORT": "18775", "WATCH_DOCKER": "false",
                   "GLUETUN_WATCH": "false", "UPDATES_WATCH": "false", "DOCKER_URL": "http://127.0.0.1:1",
                   "DOCKER_FIX_URL": "http://127.0.0.1:1", "REPORT_ALLOW_FROM": "127.0.0.0/8",
                   "MAX_CONNECTIONS": "3", "UPDATER_DIR": UPD, "TELEGRAM_CHAT_ID": "4242"})
sys.path.insert(0, ROOT)
import app  # noqa: E402
import integrations  # noqa: E402
import requests  # noqa: E402


def read(p):
    return open(os.path.join(ROOT, p)).read()


app.REPORT_DIR = os.environ["DATA_DIR"] + "/r"; os.makedirs(app.REPORT_DIR, exist_ok=True)
app.notify = lambda *a, **k: None

# --- startup checks: short token, open report pages ------------------------------------------------
assert app.startup_problems() == []
app.WEBHOOK_TOKEN = "short-token"
assert any("WEBHOOK_TOKEN" in p for p in app.startup_problems())
app.WEBHOOK_TOKEN = ""                      # no token = webhooks off, which is allowed
assert app.startup_problems() == []
app.WEBHOOK_TOKEN = TOKEN
saved = app.REPORT_ALLOW_FROM; app.REPORT_ALLOW_FROM = []
assert any("REPORT_ALLOW_FROM is empty" in p and "ALLOW_OPEN_REPORTS=true" in p for p in app.startup_problems())
app.ALLOW_OPEN_REPORTS = True; assert app.startup_problems() == []
app.ALLOW_OPEN_REPORTS = False; app.REPORT_ALLOW_FROM = saved
# main() refuses to start (and never opens the port) when a problem is found
app.WEBHOOK_TOKEN = "short"
started = []
real_server = app.CappedServer
app.CappedServer = lambda *a, **k: started.append(1)
try:
    app.main(); raise AssertionError("main() should have exited")
except SystemExit as e:
    assert e.code == 1 and not started
app.CappedServer = real_server; app.WEBHOOK_TOKEN = TOKEN

threading.Thread(target=app.main, daemon=True).start(); time.sleep(0.6)
B = "http://127.0.0.1:18775"
assert requests.get(B + "/health").text == "ok"

# --- report pages expire, buttons and chat too ----------------------------------------------------
fresh = app.make_host_report("New", "minor", "s", "b", "c")
old = app.make_host_report("Old", "minor", "s", "b", "c")
rec = app.load_report(old["id"])
rec["created"] = (app.now_local() - app.timedelta(days=15)).isoformat()
rec["fix"] = {"action": "restart", "containers": ["x"], "status": "pending", "nonce": "N0nce",
              "expires": (app.now_local() + app.timedelta(hours=1)).isoformat()}
app.write_report(rec)
assert requests.get(B + f"/r/{fresh['id']}").status_code == 200
r = requests.get(B + f"/r/{old['id']}"); assert r.status_code == 410 and "expire" in r.text
assert requests.get(B + f"/approve/{old['id']}?n=N0nce").status_code == 410
assert requests.post(B + f"/approve/{old['id']}", data={"n": "N0nce"}).status_code == 410
assert requests.post(B + f"/ask/{old['id']}", data={"q": "hi"}).status_code == 410
assert requests.post(B + f"/approve-step/{old['id']}", data={"i": "0", "n": "x"}).status_code == 410
# prune deletes reports untouched for longer than REPORT_MAX_AGE_DAYS
path = app.report_path(old["id"]); t = time.time() - 15 * 86400; os.utime(path, (t, t))
app.prune_reports(); assert not os.path.exists(path) and app.load_report(fresh["id"])

# --- hidden characters: flagged, shown, never sent to the host -----------------------------------
for sneaky in ("echo safe‮;rm -rf ~", "ls​ -la", "echo hi\r\nrm x", "cat /etc/hostname ", "echо x"):
    w = app.command_warnings(sneaky)
    assert w and "hidden or non-ASCII" in w[0], (sneaky, w)
    assert "⟨U+" in app.visible_script(sneaky) and not app.HIDDEN_CHARS.search(app.visible_script(sneaky).replace("⟨", "").replace("⟩", "").replace("…", ""))
assert app.visible_script("echo a‮b") == "echo a⟨U+202E⟩b"
assert not any("hidden" in w for w in app.command_warnings("df -h\n\tdu -sh /var/log | sort -h"))
rec = app.load_report(fresh["id"])
rec["thread"] = [{"role": "claude", "text": "t", "proposal": {
    "kind": "command", "script": "echo ok‮; rm -rf /tmp/x", "status": "pending", "nonce": "N1",
    "expires": (app.now_local() + app.timedelta(hours=1)).isoformat()}}]
app.write_report(rec)
page = requests.get(B + f"/r/{fresh['id']}").text
assert "⟨U+202E⟩" in page and "‮" not in page and "hidden or non-ASCII" in page
ok, msg = app.approve_step(fresh["id"], 0, "N1", "123456")
assert not ok and "hidden or non-ASCII" in msg and os.listdir(UPD + "/requests") == []
assert app.load_report(fresh["id"])["thread"][0]["proposal"]["status"] == "pending"
# a code is exactly 6 digits now; the approval box says so
rec = app.load_report(fresh["id"]); rec["thread"][0]["proposal"]["script"] = "echo ok"; app.write_report(rec)
for bad in ("", "12345", "1234567", "12345a"):
    ok, msg = app.approve_step(fresh["id"], 0, "N1", bad); assert not ok and "6-digit code" in msg, (bad, msg)
assert "authenticator code" in requests.get(B + f"/r/{fresh['id']}").text
ok, msg = app.approve_step(fresh["id"], 0, "N1", "654321"); assert ok, msg
req = json.load(open(os.path.join(UPD + "/requests", os.listdir(UPD + "/requests")[0])))
assert req["code"] == "654321" and "pin" not in req and req["script"] == "echo ok"

# --- /kuma refuses JSON that isn't an object (used to crash the handler) --------------------------
H = {"Authorization": f"Bearer {TOKEN}"}
for body in ("[]", "[1,2]", "\"text\"", "42", "null", "true"):
    r = requests.post(B + "/kuma", headers={**H, "Content-Type": "application/json"}, data=body)
    assert r.status_code == 400 and "expected an object" in r.text, (body, r.status_code, r.text)
r = requests.post(B + "/kuma", headers=H, json={"heartbeat": None, "monitor": None})
assert r.status_code == 200 and r.text == "test ok"

# --- connection cap: idle connections can't take every thread -------------------------------------
app.Handler.timeout = 5
idle = [socket.create_connection(("127.0.0.1", 18775), timeout=5) for _ in range(3)]
time.sleep(0.3)
extra = socket.create_connection(("127.0.0.1", 18775), timeout=5)
t0 = time.time(); assert extra.recv(100) == b"" and time.time() - t0 < 2   # closed straight away
extra.close()
for s in idle:
    s.close()
time.sleep(0.5)
assert requests.get(B + "/health").text == "ok"   # slots come back

# --- Telegram: only the owner, and only listed users in a group -----------------------------------
ok_msg = lambda chat, user: {"chat": {"id": chat}, "from": {"id": user}}  # noqa: E731
integrations.TG_CHAT, integrations.TG_USERS = "4242", set()
assert integrations.telegram_sender_ok(ok_msg(4242, 4242))
assert not integrations.telegram_sender_ok(ok_msg(999, 4242))
integrations.TG_CHAT = "-100123"                       # a group, nobody listed: ignore everyone
assert not integrations.telegram_sender_ok(ok_msg(-100123, 4242))
integrations.TG_USERS = {"4242"}
assert integrations.telegram_sender_ok(ok_msg(-100123, 4242))
assert not integrations.telegram_sender_ok(ok_msg(-100123, 5555))
assert not integrations.telegram_sender_ok({"chat": {"id": -100123}})

# --- MQTT: TLS when asked, a warning when not -----------------------------------------------------
calls = []


class StopLoop(Exception):
    pass


class FakeClient:
    def __init__(self, *a, **k):
        pass

    def loop_start(self):  # setup is done by now; stop before the publish-every-minute loop
        raise StopLoop

    def __getattr__(self, name):
        return lambda *a, **k: calls.append((name, a, k))


def run_mqtt():
    try:
        integrations.mqtt_loop()
    except StopLoop:
        pass


fake = types.ModuleType("paho.mqtt.client")
fake.Client = FakeClient
fake.CallbackAPIVersion = types.SimpleNamespace(VERSION2=2)
sys.modules["paho"], sys.modules["paho.mqtt"], sys.modules["paho.mqtt.client"] = (
    types.ModuleType("paho"), types.ModuleType("paho.mqtt"), fake)
sys.modules["paho"].mqtt = sys.modules["paho.mqtt"]; sys.modules["paho.mqtt"].client = fake
logged = []
real_warning = integrations.log.warning
integrations.log.warning = lambda m, *a: logged.append(m % a if a else m)
integrations.MQTT_HOST, integrations.MQTT_USER, integrations.MQTT_ALLOW_APPROVE = "broker", "u", True
integrations.MQTT_TLS, integrations.MQTT_CA_FILE = True, "/certs/ca.crt"
run_mqtt()
assert ("tls_set", (), {"ca_certs": "/certs/ca.crt"}) in calls and not any("unencrypted" in m for m in logged)
calls.clear(); integrations.MQTT_TLS = False
run_mqtt()
assert not any(c[0] == "tls_set" for c in calls)
assert any("unencrypted" in m and "password and approve button presses" in m for m in logged), logged
integrations.log.warning = real_warning

# --- TLS checked by default; a clear hint when a self-signed certificate fails --------------------
env_example = read(".env.example")
for name in ("PROXMOX", "TRUENAS", "UNRAID", "PORTAINER"):
    assert f"\n{name}_VERIFY_TLS=true\n" in env_example and f"{name}_VERIFY_TLS=false\n" not in env_example
    assert integrations._verify(f"NOT_SET_{name}_VERIFY_TLS") is True
real_request = integrations.requests.request


def boom(*a, **k):
    raise requests.exceptions.SSLError("self-signed certificate")


integrations.requests.request = boom
try:
    integrations._get("https://pve.local:8006/api2/json/nodes")
    raise AssertionError("should fail")
except RuntimeError as e:
    assert "_VERIFY_TLS=false" in str(e) and "pve.local" in str(e)
integrations.requests.request = real_request

# --- docs and settings --------------------------------------------------------------------------
compose = read("docker-compose.yml")
active = [l.strip() for l in compose.splitlines() if not l.strip().startswith("#")]
assert "- /var/log/journal:/host/var/log/journal:ro" in active and not any(l.startswith("- /var/log:") for l in active)
for k in ("TELEGRAM_USER_IDS=", "MQTT_TLS=false", "MQTT_CA_FILE=", "ALLOW_OPEN_REPORTS", "REPORT_MAX_AGE_DAYS",
          "MAX_CONNECTIONS"):
    assert k in env_example, k
readme = read("README.md")
for must in ("authenticator", "best effort", "chmod 600 .env", "chmod 700 data", "docker network inspect",
             "Gateway", "/32"):
    assert must in readme, must
assert "REPORT_ALLOW_FROM=172.16.0.0/12" not in readme

# --- host command runner, run for real in a sandbox ---------------------------------------------
src = read("host/install-command-runner.sh")
runner = re.search(r"cat > /usr/local/sbin/ai-diag-run-commands <<'EOF'\n(.*?)\nEOF\n", src, re.S).group(1)
sb = tempfile.mkdtemp()
for d in ("base/requests", "base/status", "etc"):
    os.makedirs(os.path.join(sb, d))
runner = (runner.replace('BASE = "/var/lib/ai-diagnoser"', f'BASE = "{sb}/base"')
          .replace('SECRETS_DIR = "/etc/ai-diagnoser"', f'SECRETS_DIR = "{sb}/etc"')
          .replace('LOG = "/var/log/ai-diagnoser-commands.log"', f'LOG = "{sb}/cmd.log"')
          .replace('cwd="/root"', 'cwd="/tmp"'))
open(sb + "/runner.py", "w").write(runner)
REQ, ST = sb + "/base/requests", sb + "/base/status"


def run_runner(*args, stdin=None):
    return subprocess.run([sys.executable, "-I", sb + "/runner.py", *args], input=stdin, capture_output=True,
                          text=True, timeout=20)


# enrollment prints an otpauth link (stdout) and the key (stderr); the secret file is root-only
p = run_runner("--enroll")
assert p.returncode == 0 and p.stdout.startswith("otpauth://totp/HomeLab%20AI%20Doctor") and "&digits=6" in p.stdout
secret = p.stderr.strip()
assert re.fullmatch(r"[A-Z2-7]{32}", secret) and f"secret={secret}" in p.stdout
assert stat.S_IMODE(os.stat(sb + "/etc/totp.secret").st_mode) == 0o600
key = base64.b32decode(secret + "=" * (-len(secret) % 8))


def totp(step):
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest(); o = mac[-1] & 15
    return "%06d" % ((struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


now_step = int(time.time()) // 30
# RFC 6238 test vector for the HOTP core (SHA-1, 8 digits -> last 6 here)
rfc_key = b"12345678901234567890"
mac = hmac.new(rfc_key, struct.pack(">Q", 59 // 30), hashlib.sha1).digest(); o = mac[-1] & 15
assert "%08d" % ((struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** 8) == "94287082"
ns = {}
exec(compile(runner.split("\ndef main():")[0], "runner", "exec"), ns)
os.umask(0o022)  # the runner code just set 0o077 for this process
assert ns["hotp"](rfc_key, 1) == "287082"
# codes: current works once; replay refused; older than the last used refused; far-off refused
assert run_runner("--check", stdin=totp(now_step - 1) + "\n").returncode == 0
assert run_runner("--check", stdin=totp(now_step - 1) + "\n").returncode == 1      # replay
assert run_runner("--check", stdin=totp(now_step - 1) + "\n").returncode == 1
assert run_runner("--check", stdin=totp(now_step + 5) + "\n").returncode == 1      # too far ahead
assert run_runner("--check", stdin="12345\n").returncode == 1
assert run_runner("--check", stdin=totp(now_step + 1) + "\n").returncode == 0      # small clock drift is fine
os.remove(sb + "/etc/totp-used.json")

# hostile request files: none may hang, follow links, or loop
open(sb + "/target.txt", "w").write(json.dumps({"id": "link", "code": "000000", "script": "echo via-link"}))
os.symlink(sb + "/target.txt", REQ + "/cmd-link.json")
os.mkfifo(REQ + "/cmd-fifo.json")
os.makedirs(REQ + "/cmd-dir.json/inner"); open(REQ + "/cmd-dir.json/inner/f", "w").write("x")
open(REQ + "/cmd-big.json", "w").write(json.dumps({"id": "big", "code": "1", "script": "x" * 70000}))
open(REQ + "/cmd-list.json", "w").write("[1, 2]")
open(REQ + "/cmd-good.json", "w").write(json.dumps({"id": "good", "code": totp(int(time.time()) // 30),
                                                     "script": "echo ran-ok"}))
t0 = time.time(); p = run_runner()
assert p.returncode == 0 and time.time() - t0 < 10, (p.returncode, p.stderr)
assert os.listdir(REQ) == [], os.listdir(REQ)                       # every odd entry is gone
assert os.path.exists(sb + "/target.txt")                            # the link's target is untouched
good = json.load(open(ST + "/cmd-good.json"))
assert good.get("exit_code") == 0 and "ran-ok" in good["output"], good
invalid = json.load(open(ST + "/cmd-invalid.json"))
assert "wrong code" in invalid["error"]                              # unreadable requests never run
log_text = open(sb + "/cmd.log").read()
assert "via-link" not in log_text and "ran-ok" in log_text
# umask: the log is root-only; results are readable by the doctor's group, not by others
assert stat.S_IMODE(os.stat(sb + "/cmd.log").st_mode) == 0o600
assert stat.S_IMODE(os.stat(ST + "/cmd-good.json").st_mode) == 0o640
assert "os.umask(0o077)" in runner.split("BASE =")[0]

# --- updater helpers clear whatever sits at "reboot" / "upgrade", even a folder ---------------------
usrc = read("host/install-updater.sh")
reboot = re.search(r"cat > /usr/local/sbin/ai-diag-reboot <<'EOF'\n(.*?)\nEOF\n", usrc, re.S).group(1)
ub = tempfile.mkdtemp()
os.makedirs(ub + "/requests/reboot/sub"); os.makedirs(ub + "/status")
script = (reboot.replace("S=/var/lib/ai-diagnoser/status", f"S={ub}/status")
          .replace("R=/var/lib/ai-diagnoser/requests", f"R={ub}/requests")
          .replace("/sbin/shutdown -r +1", "echo would-reboot"))
p = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=10)
assert p.returncode == 0 and "would-reboot" in p.stdout and not os.path.lexists(ub + "/requests/reboot")
assert 'rm -rf -- "$R/upgrade"' in usrc and 'if [ -e "$R/upgrade" ] || [ -L "$R/upgrade" ]' in usrc
assert 'rm -f "$R/reboot"' not in usrc
assert subprocess.run(["bash", "-n", os.path.join(ROOT, "host/install-updater.sh")]).returncode == 0
assert subprocess.run(["bash", "-n", os.path.join(ROOT, "host/install-command-runner.sh")]).returncode == 0
assert "--reset-code" in src and "qrencode" in src and "set_pin" not in src
print("ALL REVIEW-FIX TESTS PASSED")
