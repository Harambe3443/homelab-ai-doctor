import os as _os, tempfile as _tf; _os.environ.setdefault("DATA_DIR", _tf.mkdtemp())
"""Item 7: odd tokens/nonces are rejected (never crash the handler); Bearer header auth works."""
import os
import socket
import sys
import threading
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
os.environ.update({"WEBHOOK_TOKEN": "tok-ABC123-0123456789ab", "ANTHROPIC_API_KEY": "x", "PORT": "18773", "WATCH_DOCKER": "false", "REPORT_ALLOW_FROM": "127.0.0.0/8",
                   "GLUETUN_WATCH": "false", "UPDATES_WATCH": "false", "DOCKER_URL": "http://127.0.0.1:1",
                   "DOCKER_FIX_URL": "http://127.0.0.1:1"})
sys.path.insert(0, ROOT)
import app  # noqa: E402
import requests  # noqa: E402

app.REPORT_DIR = os.environ["DATA_DIR"] + "/r"; os.makedirs(app.REPORT_DIR, exist_ok=True)
app.notify = lambda *a, **k: None

# safe_equal never raises
assert app.safe_equal("abc", "abc") and not app.safe_equal("abc", "abd")
assert not app.safe_equal("é", "tok-ABC123-0123456789ab") and not app.safe_equal("tok-ABC123-0123456789abé", "tok-ABC123-0123456789ab")
assert not app.safe_equal(None, "x") and not app.safe_equal("x", None) and not app.safe_equal(b"x", "x")
assert not app.safe_equal("\udcff", "x")   # lone surrogate from odd decoding

threading.Thread(target=app.main, daemon=True).start(); time.sleep(0.6)
B = "http://127.0.0.1:18773"

# query token: right, wrong, non-ASCII (used to raise TypeError and drop the connection)
assert requests.get(B + "/status?token=tok-ABC123-0123456789ab").status_code == 200
assert requests.get(B + "/status?token=nope").status_code == 403
assert requests.get(B + "/status?token=%C3%A9%E2%9C%93").status_code == 403
assert requests.post(B + "/kuma?token=%F0%9F%94%91", json={}).status_code == 403
assert requests.post(B + "/alert?token=caf%C3%A9", json={}).status_code == 403

# Authorization: Bearer (preferred)
H = lambda t: {"Authorization": f"Bearer {t}"}  # noqa: E731
assert requests.get(B + "/status", headers=H("tok-ABC123-0123456789ab")).status_code == 200
assert requests.get(B + "/status", headers={"Authorization": "bearer tok-ABC123-0123456789ab"}).status_code == 200
assert requests.get(B + "/status", headers=H("wrong")).status_code == 403
assert requests.get(B + "/status", headers={"Authorization": "Basic dG9rLUFCQzEyMw=="}).status_code == 403
r = requests.post(B + "/kuma", headers=H("tok-ABC123-0123456789ab"), json={"heartbeat": None, "monitor": None})
assert r.status_code == 200 and r.text == "test ok"


def raw(request_bytes):
    s = socket.create_connection(("127.0.0.1", 18773), timeout=5)
    s.sendall(request_bytes)
    data = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    s.close()
    return data.split(b"\r\n", 1)[0]


# non-ASCII bytes straight in the header (bypassing client-side encoding)
status = raw(b"GET /status HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer tok-\xc3\xa9\xff\r\nConnection: close\r\n\r\n")
assert b" 403 " in status, status

# nonces: non-ASCII approve links are "not valid", never a crash
rec = app.make_host_report("t", "minor", "s", "b", "c")
rec = app.load_report(rec["id"])
rec["fix"] = {"action": "restart", "containers": ["x"], "status": "pending", "nonce": "N0nce",
              "expires": (app.now_local() + app.timedelta(hours=1)).isoformat()}
rec["thread"] = [{"role": "claude", "text": "t", "proposal": {"kind": "command", "script": "df -h", "status": "pending",
                                                              "nonce": "N0nce", "expires": rec["fix"]["expires"]}}]
app.write_report(rec)
assert requests.get(B + f"/approve/{rec['id']}?n=%C3%A9").status_code == 403
r = requests.post(B + f"/approve/{rec['id']}", data={"n": "é✓"}); assert r.status_code == 409 and "not valid" in r.text
r = requests.post(B + f"/approve-step/{rec['id']}", data={"i": "0", "n": "ü", "pin": "123456"})
assert r.status_code == 409 and "not valid" in r.text
assert app.execute_fix(rec["id"], "é") == (False, "This approval link is not valid.")
assert requests.get(B + "/health").text == "ok"   # server still alive after all of the above
print("ALL TOKEN TESTS PASSED")
