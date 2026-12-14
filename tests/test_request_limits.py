import os as _os, tempfile as _tf; _os.environ.setdefault("DATA_DIR", _tf.mkdtemp())
"""v1.0.1: bad Content-Length is refused before the body is read; slow clients time out."""
import os
import socket
import sys
import threading
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
os.environ.update({"WEBHOOK_TOKEN": "tok-LIM123-0123456789ab", "ANTHROPIC_API_KEY": "x", "PORT": "18774", "WATCH_DOCKER": "false", "REPORT_ALLOW_FROM": "127.0.0.0/8",
                   "GLUETUN_WATCH": "false", "UPDATES_WATCH": "false", "DOCKER_URL": "http://127.0.0.1:1",
                   "DOCKER_FIX_URL": "http://127.0.0.1:1", "MAX_BODY_BYTES": "5000"})
sys.path.insert(0, ROOT)
import app  # noqa: E402
import requests  # noqa: E402

app.REPORT_DIR = os.environ["DATA_DIR"] + "/r"; os.makedirs(app.REPORT_DIR, exist_ok=True)
app.notify = lambda *a, **k: None

assert app.MAX_BODY_BYTES == 5000                      # env override via env_int
assert app.Handler.timeout == app.REQUEST_TIMEOUT == 30
app.Handler.timeout = 2                                # keep the slow-client test short

threading.Thread(target=app.main, daemon=True).start(); time.sleep(0.6)
B = "http://127.0.0.1:18774"


def raw(request_bytes, wait=5):
    """Send raw bytes, return (status line, seconds until the server answered and closed)."""
    s = socket.create_connection(("127.0.0.1", 18774), timeout=wait)
    t0 = time.time()
    s.sendall(request_bytes)
    data = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    s.close()
    return data.split(b"\r\n", 1)[0], time.time() - t0


def post(path, length):
    # Only headers are sent and the socket stays open, as an attacker would do
    return raw(f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {length}\r\n\r\n".encode())


# negative length: used to call rfile.read(-1) and hang until the client gave up
status, took = post("/kuma?token=nope", -1)
assert b" 413 " in status and took < 1.5, (status, took)
status, took = post("/alert", -999999)
assert b" 413 " in status and took < 1.5, (status, took)

# oversized: refused without reading (nothing was sent, so reading would block)
status, took = post("/kuma?token=tok-LIM123-0123456789ab", 5001)
assert b" 413 " in status and took < 1.5, (status, took)
status, took = post("/kuma", 10 ** 12)
assert b" 413 " in status and took < 1.5, (status, took)
r = requests.post(B + "/kuma?token=tok-LIM123-0123456789ab", data=b"x" * 6000)
assert r.status_code == 413 and r.text == "body too large"

# non-numeric: used to raise ValueError
for bad in ("abc", "1e3", "12 34", "0x10"):
    status, _ = post("/kuma?token=tok-LIM123-0123456789ab", bad)
    assert b" 400 " in status, (bad, status)
r = requests.post(B + "/kuma", headers={"Content-Length": "zzz"}, data=b"")
assert r.status_code == 400 and r.text == "bad length"

# exactly at the limit is fine (reaches the token check), and normal Kuma requests still work
r = requests.post(B + "/kuma?token=nope", data=b" " * 5000); assert r.status_code == 403
r = requests.post(B + "/kuma?token=tok-LIM123-0123456789ab", json={"heartbeat": None, "monitor": None})
assert r.status_code == 200 and r.text == "test ok"
r = requests.post(B + "/kuma", headers={"Authorization": "Bearer tok-LIM123-0123456789ab"}, json={"heartbeat": None, "monitor": None})
assert r.status_code == 200 and r.text == "test ok"

# slow client: promises a body, never sends it; dropped after the timeout instead of holding a thread
s = socket.create_connection(("127.0.0.1", 18774), timeout=10)
s.sendall(b"POST /kuma?token=tok-LIM123-0123456789ab HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{")
t0 = time.time()
while s.recv(4096):
    pass
s.close()
assert 1.5 < time.time() - t0 < 6, time.time() - t0

# malformed request lines (an HTTPS client on the HTTP port, junk) get a 400 instead of crashing the logger
for junk in (b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\r\n\r\n", b"GET\r\n\r\n",
             b"GET / HTTP/9.9\r\n\r\n", b"hello there\r\n\r\n"):
    status, _ = raw(junk)
    # some Python 3.12 releases answer junk as an HTTP/0.9 request: just the error page, no status line
    answered = (status.startswith(b"HTTP/") and (b" 400 " in status or b" 505 " in status)) or \
        status.startswith(b"<!DOCTYPE HTML>")
    assert answered, (junk, status)
assert requests.get(B + "/health").text == "ok"   # server still alive after all of the above
print("ALL REQUEST LIMIT TESTS PASSED")

# --- security headers on every response -------------------------------------------------------
WANT = {"X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                                   "frame-ancestors 'none'; base-uri 'none'"}


def has_headers(r):
    for k, v in WANT.items():
        assert r.headers.get(k) == v, (r.request.method, r.url, r.status_code, k, r.headers.get(k))
    assert len([h for h in r.raw.headers.keys() if h.lower() == "content-security-policy"]) == 1


rec = app.make_host_report("Disk filling", "minor", "summary", "body", "clues")
checks = [
    requests.get(B + "/health"),                                               # 200 text
    requests.get(B + "/status?token=tok-LIM123-0123456789ab"),                              # 200 json
    requests.get(B + "/status?token=nope"),                                    # 403
    requests.get(B + "/nope"),                                                 # 404
    requests.get(B + f"/r/{rec['id']}"),                                       # report page
    requests.get(B + "/r/doesnotexist"),                                       # 404 page
    requests.post(B + f"/ask/{rec['id']}", data={"q": ""}, allow_redirects=False),  # 303 redirect
    requests.post(B + "/kuma", headers={"Content-Length": "x"}, data=b""),     # 400
    requests.post(B + "/kuma?token=tok-LIM123-0123456789ab", data=b"x" * 6000),             # 413
    requests.put(B + "/health"),                                               # Python's own 501 page
]
assert [r.status_code for r in checks] == [200, 200, 403, 404, 200, 404, 303, 400, 413, 501], \
    [r.status_code for r in checks]
for r in checks:
    has_headers(r)
page = checks[4].text
assert "Disk filling" in page and "<script" not in page.lower() and "src=" not in page.lower()
assert "<style>" in page                       # allowed by style-src 'unsafe-inline'
print("ALL SECURITY HEADER TESTS PASSED")
