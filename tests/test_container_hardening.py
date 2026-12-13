import os as _os, tempfile as _tf; _os.environ.setdefault("DATA_DIR", _tf.mkdtemp())
"""Item 6: non-root user, read-only container, group-based host folders, results never deleted by the app."""
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
read = lambda p: open(os.path.join(ROOT, p)).read()  # noqa: E731

docker = read("Dockerfile")
assert re.search(r"useradd --uid 10001 --gid 10001 .*doctor", docker) and re.search(r"^USER doctor$", docker, re.M)
assert docker.index("USER doctor") > docker.index("pip install")   # install as root, run as doctor
assert "HOME=/tmp" in docker

doctor = read("docker-compose.yml").split("  doctor:\n")[1]
for must in ("read_only: true", "tmpfs:\n      - /tmp", "pids_limit: 100", '"${JOURNAL_GID:-65534}"',
             "no-new-privileges:true", "- ALL", "DAC_READ_SEARCH"):
    assert must in doctor, must

for script in ("host/install-updater.sh", "host/install-command-runner.sh"):
    s = read(script)
    assert "DOCTOR_GID=10001" in s and 'groupadd --system --gid "$DOCTOR_GID"' in s
    assert 'chmod 2770 "$BASE/requests"' in s and 'chmod 2750 "$BASE/status"' in s
    assert subprocess.run(["bash", "-n", os.path.join(ROOT, script)]).returncode == 0

# the root-side runner still validates as before, and now cleans up results older than a day
runner = re.search(r"cat > /usr/local/sbin/ai-diag-run-commands <<'EOF'\n(.*?)\nEOF\n",
                   read("host/install-command-runner.sh"), re.S).group(1)
compile(runner, "runner", "exec")
for must in ("code_ok(", "recent_failures()", "len(script) > 8000", '"timeout", str(TIME_LIMIT)', "> 86400",
             "os.umask(0o077)", "O_NOFOLLOW", "S_ISREG", "MAX_REQUEST_BYTES"):
    assert must in runner, must

# the app reads command results without deleting them, and handles each once
tmp = tempfile.mkdtemp()
os.makedirs(tmp + "/upd/requests"); os.makedirs(tmp + "/upd/status")
os.environ.update({"WEBHOOK_TOKEN": "tok-0123456789abcdef0123", "ANTHROPIC_API_KEY": "x", "UPDATER_DIR": tmp + "/upd", "DATA_DIR": tmp})
sys.path.insert(0, ROOT)
import app  # noqa: E402

app.REPORT_DIR = tmp + "/r"; os.makedirs(app.REPORT_DIR, exist_ok=True)
app.AUTO_REVIEW_OUTPUT = False
sent = []
app.notify = lambda t, m, u=None, actions=None: sent.append(t)
rec = app.make_host_report("t", "minor", "s", "b", "c")
rec = app.load_report(rec["id"])
rec["thread"] = [{"role": "claude", "text": "x", "proposal": {"kind": "command", "script": "df -h", "status": "running",
                                                              "cmd_id": "abc", "nonce": "n", "expires": "2099-01-01T00:00:00+00:00"}}]
app.write_report(rec)
result = tmp + "/upd/status/cmd-abc.json"
json.dump({"id": "abc", "exit_code": 0, "output": "Filesystem  Size", "finished": "now"}, open(result, "w"))
os.chmod(tmp + "/upd/status", 0o555)   # like the real status folder: readable, not writable
try:
    app._pending_cmds["abc"] = (rec["id"], 0, time.time())
    threading.Thread(target=app.commands_loop, daemon=True).start()
    for _ in range(50):
        if len(app.load_report(rec["id"])["thread"]) > 1:
            break
        time.sleep(0.2)
    time.sleep(3.5)   # another loop pass: must not process it twice
    th = app.load_report(rec["id"])["thread"]
    assert [t["role"] for t in th] == ["claude", "result"] and th[0]["proposal"]["status"] == "done", th
    assert os.path.exists(result) and sent.count("✅ Command finished") == 1, sent
finally:
    os.chmod(tmp + "/upd/status", 0o755)

# a data folder the doctor can't write gives a clear message and the fix (not a traceback)
if os.geteuid() != 0:
    locked = tempfile.mkdtemp(); os.chmod(locked, 0o500)
    p = subprocess.run([sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {ROOT!r}); import app"],
                       env={**os.environ, "DATA_DIR": locked}, capture_output=True, text=True)
    os.chmod(locked, 0o700)
    assert p.returncode == 1 and "sudo chown -R 10001:10001 data" in p.stderr, p.stderr
else:
    print("(running as root: skipped the unwritable-data-folder check; CI runs it as a normal user)")
print("ALL CONTAINER-HARDENING TESTS PASSED")
