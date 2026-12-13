"""Item 2: the socket-proxy allow lists cover exactly what the code uses, and block everything else."""
import os
import re

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
compose = open(os.path.join(ROOT, "docker-compose.yml")).read()
code = open(os.path.join(ROOT, "app.py")).read() + open(os.path.join(ROOT, "integrations.py")).read()

services = dict(re.findall(r"^  ([a-z-]+):\n(.*?)(?=^  [a-z-]+:\n|^networks:)", compose, re.S | re.M))
read, fix = services["socket-proxy"], services["fix-proxy"]
for svc in (read, fix):
    assert re.search(r"image: wollomatic/socket-proxy:\d+\.\d+\.\d+@sha256:[0-9a-f]{64}\n", svc), "pin a version"
    assert "-allowfrom=homelab-ai-doctor" in svc and "read_only: true" in svc and "- ALL" in svc
    assert "tecnativa" not in svc


def allowed(svc, method):
    pats = re.findall(rf"'-allow{method}=([^']+)'", svc)
    return [re.compile("^" + p + "$") for p in pats]   # wollomatic anchors patterns itself


def ok(svc, method, path):
    return any(p.match(path) for p in allowed(svc, method))


# every GET path the code uses (with placeholder ids) must be allowed on the read proxy
used = set(re.findall(r'docker_get\(f?"([^"]+)"', code))
used |= set(re.findall(r'DOCKER_URL \+ f?"([^"]+)"', code))
samples = {re.sub(r"\{[^}]+\}", "abc123_name-1.x", p) for p in used}
assert samples >= {"/containers/json", "/containers/abc123_name-1.x/json", "/containers/abc123_name-1.x/logs",
                   "/containers/abc123_name-1.x/stats", "/events"}, samples
for path in samples:
    assert ok(read, "GET", path) and ok(read, "GET", "/v1.47" + path), path

# ...and nothing else is
for path in ("/info", "/version", "/images/json", "/volumes", "/containers/abc/archive", "/containers/abc/export",
             "/containers/abc/top", "/exec/abc/json", "/containers/abc/json/../../images/json", "/secrets", "/_ping",
             "/containers/abc/logs/extra"):
    assert not ok(read, "GET", path), path
for method in ("POST", "PUT", "DELETE", "PATCH", "HEAD"):
    assert not allowed(read, method), f"read proxy must not allow {method}"

# fix proxy: only POST start/stop/restart/kill, no reads at all
for action in ("start", "stop", "restart", "kill"):
    assert ok(fix, "POST", f"/containers/jellyfin/{action}") and ok(fix, "POST", f"/v1.47/containers/abc/{action}")
for path in ("/containers/create", "/containers/abc/exec", "/containers/abc/update", "/containers/abc/archive",
             "/containers/prune", "/images/create", "/containers/abc/pause", "/containers/abc/restart/x"):
    assert not ok(fix, "POST", path), path
assert not allowed(fix, "GET") and not allowed(fix, "DELETE")
used_post = set(re.findall(r'docker_fix_post\(f?"([^"?]+)', code))
assert used_post == {"/containers/{name}/{action}"}, used_post

# the app's lockdown check accepts any refusal (wollomatic's status code isn't documented)
assert "400 <= r.status_code < 500" in code
print("ALL PROXY TESTS PASSED")
