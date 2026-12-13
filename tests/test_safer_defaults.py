import os as _os, tempfile as _tf; _os.environ.setdefault("DATA_DIR", _tf.mkdtemp())
"""Item 1: PIN commands are refused while report pages are open to everyone."""
import json
import os
import sys
import tempfile
import time
import types

tmp = tempfile.mkdtemp()
os.makedirs(tmp + "/upd/requests"); os.makedirs(tmp + "/upd/status")
os.environ.update({"WEBHOOK_TOKEN": "tok-0123456789abcdef0123", "ANTHROPIC_API_KEY": "x", "UPDATER_DIR": tmp + "/upd",
                   "BIND_IP": "", "REPORT_ALLOW_FROM": "", "ALLOW_OPEN_REPORTS": "true"})
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import app  # noqa: E402

app.REPORT_DIR = tmp + "/r"; os.makedirs(app.REPORT_DIR)
warnings = []
app.log.warning = lambda msg, *a: warnings.append(msg % a if a else msg)
for name in ("scheduler", "commands_loop", "check_fix_proxy"):
    setattr(app, name, lambda *a, **k: None)
app.INTEG.start = lambda *a: None
app.CappedServer = lambda *a, **k: types.SimpleNamespace(serve_forever=lambda: None)


def report_with_command():
    rec = app.make_host_report("t", "minor", "s", "b", "c")
    rec = app.load_report(rec["id"])
    rec["thread"] = [{"role": "claude", "text": "x", "proposal": {
        "kind": "command", "script": "echo hi", "status": "pending", "nonce": "N",
        "expires": (app.now_local() + app.timedelta(hours=1)).isoformat()}}]
    app.write_report(rec)
    return rec["id"]


# open network + runner installed -> refused, nothing written, loud startup warning
assert not app.network_restricted()
rid = report_with_command()
ok, msg = app.approve_step(rid, 0, "N", "123456")
assert not ok and "REPORT_ALLOW_FROM" in msg and "Container fixes still work" in msg, msg
assert os.listdir(tmp + "/upd/requests") == []
assert app.load_report(rid)["thread"][0]["proposal"]["status"] == "pending"
app.main()
assert any("SECURITY" in w for w in warnings) and any("REFUSED" in w for w in warnings), warnings

# REPORT_ALLOW_FROM set -> allowed through to the runner
import ipaddress  # noqa: E402
app.REPORT_ALLOW_FROM = [ipaddress.ip_network("100.64.0.0/10")]
ok, msg = app.approve_step(rid, 0, "N", "123456")
assert ok and len(os.listdir(tmp + "/upd/requests")) == 1, msg
for f in os.listdir(tmp + "/upd/requests"):
    os.remove(os.path.join(tmp + "/upd/requests", f))

# BIND_IP alone also counts as restricted
app.REPORT_ALLOW_FROM = []; app.BIND_IP = "100.64.0.5"
assert app.network_restricted()
rid = report_with_command()
assert app.approve_step(rid, 0, "N", "123456")[0]

# runner not installed -> the usual "not installed" message (the restriction check doesn't hide it)
app.BIND_IP = ""; app.UPD_REQUESTS = tmp + "/nope"
rid = report_with_command()
ok, msg = app.approve_step(rid, 0, "N", "123456")
assert not ok and "isn't installed" in msg
warnings.clear(); app.main()
assert not any("SECURITY" in w for w in warnings)   # no runner, no warning
print("ALL SAFER-DEFAULTS TESTS PASSED")
