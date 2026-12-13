import os as _os, tempfile as _tf; _os.environ.setdefault("DATA_DIR", _tf.mkdtemp())
"""Every integration against a fake of the real service: HTTP APIs, a DNS server, a NUT UPS server."""
import json
import os
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

tmp = tempfile.mkdtemp()
F = "http://127.0.0.1:23791"
os.makedirs(tmp + "/mnt/backups/restic/snapshots")
os.environ.update({
    "WEBHOOK_TOKEN": "tok-0123456789abcdef0123", "REPORT_ALLOW_FROM": "127.0.0.0/8", "ANTHROPIC_API_KEY": "x", "DATA_DIR": tmp, "PORT": "18771",
    "REPORT_BASE_URL": "http://127.0.0.1:18771", "DOCKER_URL": F + "/docker", "DOCKER_FIX_URL": F + "/fix",
    "WATCH_DOCKER": "false", "GLUETUN_WATCH": "false", "UPDATES_WATCH": "false", "SERVER_NAME": "testbox",
    "ARR_INSTANCES": f"sonarr|{F}/sonarr|k1;prowlarr|{F}/prowlarr|k2",
    "SCRUTINY_URL": F + "/scrutiny", "DNS_CHECK_SERVERS": "127.0.0.1:25353,127.0.0.1:25354",
    "BACKUP_PATHS": "restic|/mnt/backups/restic|26;missing|/mnt/nope|26",
    "NUT_HOST": "127.0.0.1", "NUT_PORT": "23493", "NUT_UPS": "myups",
    "SPEEDTEST_URL": F + "/speed", "SPEEDTEST_TOKEN": "st", "SPEEDTEST_MIN_DOWN_MBPS": "100",
    "TAILSCALE_API_KEY": "ts", "TAILSCALE_DEVICES": "server,laptop", "TAILSCALE_API_URL": F + "/ts",
    "PROXMOX_URL": F + "/pve", "PROXMOX_TOKEN": "root@pam!t=s",
    "UNRAID_URL": F + "/unraid", "UNRAID_API_KEY": "ur",
    "TRUENAS_URL": "https://nas.invalid", "TRUENAS_API_KEY": "tn",
    "MEDIA_SERVERS": f"jellyfin|{F}/jf|jk|jellyfin;plex|{F}/plex|pk|plex",
    "PORTAINER_URL": F + "/portainer", "PORTAINER_API_KEY": "pk",
    "TELEGRAM_BOT_TOKEN": "BOT", "TELEGRAM_CHAT_ID": "42", "TELEGRAM_API_URL": F + "/tg",
    "APPRISE_URLS": "json://127.0.0.1:23791/apprise",
})
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import app  # noqa: E402
import integrations as I  # noqa: E402
app.REPORT_DIR = tmp + "/r"; os.makedirs(app.REPORT_DIR, exist_ok=True)
app.HOST_LOG = tmp; app.HOST_MNT = tmp + "/mnt"; I.HOST_MNT = tmp + "/mnt"
app.wait_for_healthy.__defaults__ = (1, 0)
app.MAX_DIAGNOSES_PER_HOUR = 1000  # the real limit (6/hour) would stop this test early

# ---------------------------------------------------------------- fake services
S = {  # mutable state the fakes serve
    "sonarr": [{"source": "IndexerStatusCheck", "type": "error", "message": "All indexers are unavailable"}],
    "prowlarr": [{"source": "UpdateCheck", "type": "warning", "message": "New update"}],
    "scrutiny": {"0x1": {"device": {"device_name": "sda", "model_name": "WD Red", "serial_number": "X1", "device_status": 0}},
                 "0x2": {"device": {"device_name": "sdb", "model_name": "Seagate", "serial_number": "Y2", "device_status": 1}}},
    "speed": {"id": 1, "status": "completed", "healthy": True, "download_bits": 300e6, "upload_bits": 20e6},
    "ts": [{"hostname": "server", "name": "server.tail.ts.net", "connectedToControl": True,
            "lastSeen": "2099-01-01T00:00:00Z"},
           {"hostname": "laptop", "name": "laptop.tail.ts.net", "connectedToControl": False, "lastSeen": "2020-01-01T00:00:00Z"}],
    "jf": [{"NowPlayingItem": {"Name": "Movie"}}, {"Client": "idle"}], "plex": 0,
    "containers": {"jellyfin": "running", "plex": "running", "sonarr": "running", "qbittorrent": "running",
                   "gluetun": "running", "hand": "running"},
    "tg": [], "tg_updates": [], "posts": [], "portainer_puts": [], "apprise": [],
}
LABELS = {
    "qbittorrent": {"com.docker.compose.project": "arr", "com.docker.compose.service": "qbittorrent",
                    "com.docker.compose.project.working_dir": "/opt/stacks/arr",
                    "com.docker.compose.project.config_files": "/opt/stacks/arr/compose.yaml"},
    "sonarr": {"com.docker.compose.project": "media", "com.docker.compose.service": "sonarr",
               "com.docker.compose.project.working_dir": "/data/compose/7"},
    "jellyfin": {"com.docker.compose.project": "jelly", "com.docker.compose.service": "jellyfin",
                 "com.docker.compose.project.working_dir": "/data/compose/9"},
}


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def out(self, obj, code=200):
        b = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}") if n else {}

    def do_GET(self):
        p = self.path
        if p.startswith("/sonarr/api/v3/health"):
            return self.out(S["sonarr"]) if self.headers.get("X-Api-Key") == "k1" else self.out({}, 401)
        if p.startswith("/prowlarr/api/v3/health"):
            return self.out({}, 404)
        if p.startswith("/prowlarr/api/v1/health"):
            return self.out(S["prowlarr"])
        if p.startswith("/scrutiny/api/summary"):
            return self.out({"data": {"summary": S["scrutiny"]}})
        if p.startswith("/speed/api/v1/results/latest"):
            assert self.headers.get("Authorization") == "Bearer st"
            return self.out({"data": S["speed"]})
        if p.startswith("/ts/api/v2/tailnet/-/devices"):
            return self.out({"devices": S["ts"]})
        if p.startswith("/pve/api2/json"):
            assert self.headers.get("Authorization") == "PVEAPIToken=root@pam!t=s"
            q = p[len("/pve/api2/json"):]
            data = {"/nodes": [{"node": "pve1", "status": "online"}],
                    "/nodes/pve1/storage": [{"storage": "local-lvm", "enabled": 1, "active": 1, "total": 100, "used": 95},
                                            {"storage": "nfs", "enabled": 1, "active": 0, "total": 0, "used": 0}],
                    "/nodes/pve1/disks/zfs": [{"name": "tank", "health": "DEGRADED"}],
                    "/cluster/resources?type=vm": [{"vmid": 100, "name": "homeassistant", "node": "pve1", "type": "qemu", "status": "stopped"},
                                                   {"vmid": 101, "name": "test", "node": "pve1", "type": "qemu", "status": "stopped"},
                                                   {"vmid": 200, "name": "web", "node": "pve1", "type": "lxc", "status": "running"}],
                    "/nodes/pve1/qemu/100/config": {"onboot": 1}, "/nodes/pve1/qemu/101/config": {}}.get(q)
            return self.out({"data": data})
        if p.startswith("/jf/Sessions"):
            return self.out(S["jf"]) if self.headers.get("X-Emby-Token") == "jk" else self.out({}, 401)
        if p.startswith("/plex/status/sessions"):
            return self.out({"MediaContainer": {"size": S["plex"]}})
        if p.startswith("/portainer/api/stacks"):
            if p == "/portainer/api/stacks":
                return self.out([{"Id": 3, "Name": "media", "EndpointId": 2}, {"Id": 4, "Name": "jelly", "EndpointId": 2}])
            if p == "/portainer/api/stacks/3":
                return self.out({"Id": 3, "Name": "media", "EndpointId": 2, "Env": [{"name": "A", "value": "1"}]})
            if p == "/portainer/api/stacks/3/file":
                return self.out({"StackFileContent": "services: {}"})
        if p.startswith("/docker/containers/json"):
            return self.out([{"Id": n, "Names": ["/" + n], "Image": f"img/{n}:latest", "ImageID": f"sha256:{n}-v1",
                              "State": st, "Status": st, "Ports": []} for n, st in S["containers"].items()])
        if p.startswith("/docker/containers/"):
            n = p.split("/")[3]
            if p.endswith("/logs") or "/logs?" in p:
                return self.out(b"")
            return self.out({"State": {"Status": S["containers"].get(n, "running")}, "Image": f"sha256:{n}-v2",
                             "Config": {"Image": f"img/{n}:latest", "Labels": LABELS.get(n, {})}})
        if p.startswith("/docker/events"):
            return self.out(b"")
        return self.out({}, 404)

    def do_POST(self):
        p = self.path
        if p.startswith("/unraid/graphql"):
            assert self.headers.get("x-api-key") == "ur"
            q = self.body()["query"]
            if "caches" in q:
                return self.out({"errors": [{"message": "Cannot query field caches"}]})
            return self.out({"data": {"array": {"disks": [{"name": "disk1", "status": "DISK_OK"},
                                                          {"name": "disk2", "status": "DISK_DSBL"},
                                                          {"name": "disk3", "status": "DISK_NP"}]}}})
        if p.startswith("/tg/botBOT/"):
            method, b = p.rsplit("/", 1)[1], self.body()
            if method == "sendMessage":
                S["tg"].append(b)
                return self.out({"ok": True, "result": {"message_id": 1000 + len(S["tg"])}})
            if method == "getUpdates":
                ups, S["tg_updates"] = S["tg_updates"], []
                return self.out({"ok": True, "result": ups})
        if p.startswith("/fix/containers/"):
            S["posts"].append(p); n = p.split("/")[3]; S["containers"][n] = "running"
            return self.out(b"", 204)
        if p.startswith("/apprise"):
            S["apprise"].append(self.body()); return self.out({})
        return self.out({}, 404)

    def do_PUT(self):
        if self.path.startswith("/portainer/api/stacks/3"):
            S["portainer_puts"].append((self.path, self.body())); return self.out({"Id": 3})
        return self.out({}, 404)


threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 23791), Fake).serve_forever, daemon=True).start()


class DNS(socketserver.BaseRequestHandler):  # 25353 answers, 25354 says SERVFAIL
    def handle(self):
        data, sock = self.request
        tid = data[:2]
        bad = self.server.server_address[1] == 25354
        hdr = tid + struct.pack(">HHHHH", 0x8182 if bad else 0x8180, 1, 0 if bad else 1, 0, 0)
        ans = b"" if bad else b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([93, 184, 216, 34])
        sock.sendto(hdr + data[12:] + ans, self.client_address)


for port in (25353, 25354):
    threading.Thread(target=socketserver.UDPServer(("127.0.0.1", port), DNS).serve_forever, daemon=True).start()

UPS = {"status": "OL"}


class NUT(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            line = line.decode().strip()
            if line == "LIST VAR myups":
                self.wfile.write(f'BEGIN LIST VAR myups\nVAR myups ups.status "{UPS["status"]}"\n'
                                 'VAR myups battery.charge "87"\nVAR myups battery.runtime "1500"\nEND LIST VAR myups\n'.encode())
            elif line == "LOGOUT":
                self.wfile.write(b"OK Goodbye\n"); return


socketserver.ThreadingTCPServer.allow_reuse_address = True
threading.Thread(target=socketserver.ThreadingTCPServer(("127.0.0.1", 23493), NUT).serve_forever, daemon=True).start()

# ---------------------------------------------------------------- harness
diag, sent = [], []
app.run_incident = lambda name, payload=None, targets=None, send=True, trigger=None: diag.append((name, targets, trigger)) or f"rid{len(diag)}"
real_notify = app.notify
app.notify = lambda t, m, u=None, actions=None: sent.append((t, m, u, actions))
I.start.__globals__["core"] = app
I.core = app
time.sleep(0.3)


def twice(fn):  # most checks confirm a problem on 2 runs in a row
    fn(); fn()


# 1. arr: errors diagnosed (warnings ignored by default), v1 fallback for prowlarr
twice(I.check_arr)
names = [d[0] for d in diag]
assert names == ["sonarr health"], names
assert "All indexers are unavailable" in diag[0][2] and diag[0][1] == ["sonarr"]
S["sonarr"] = []; I.check_arr()
assert sent[-1][0] == "✅ sonarr health: OK again"

# 2. Scrutiny: failing drive diagnosed at once (confirm=1), once only
diag.clear(); I.check_scrutiny(); I.check_scrutiny()
assert len(diag) == 1 and "sdb (Seagate, serial Y2) failed SMART" in diag[0][2] and "sda" not in diag[0][2]

# 3. DNS: good server quiet, SERVFAIL server flagged
diag.clear(); twice(I.check_dns)
assert len(diag) == 1 and "25354" in diag[0][0] and "error code 2" in diag[0][2], diag
rcode, an, ms = I.dns_query("127.0.0.1:25353", "example.com"); assert rcode == 0 and an == 1

# 4. Backups: stale and missing paths
old = time.time() - 50 * 3600
p = tmp + "/mnt/backups/restic/snapshots/abc"; open(p, "w").write("x"); os.utime(p, (old, old))
os.utime(tmp + "/mnt/backups/restic/snapshots", (old, old)); os.utime(tmp + "/mnt/backups/restic", (old, old))
diag.clear(); I.check_backups()
assert {d[0] for d in diag} == {"Backup restic", "Backup missing"} and any("50 hours old" in d[2] for d in diag), diag
open(p, "w").write("fresh"); I.check_backups(); assert sent[-1][0] == "✅ Backup restic: OK again"

# 5. UPS via NUT: on battery -> report with PIN shutdown offer, low battery, power back
sent.clear(); I.check_ups(); assert not sent
UPS["status"] = "OB DISCHRG"; I.check_ups()
assert sent[-1][0] == "🔋 Power outage: UPS on battery" and "87% charge, about 25 min left" in sent[-1][1]
rid = sent[-1][2].split("/r/")[1]; rec = app.load_report(rid)
prop = rec["thread"][0]["proposal"]; assert prop["kind"] == "command" and prop["script"].startswith("shutdown -h +1")
UPS["status"] = "OB LB"; I.check_ups(); assert sent[-1][0] == "🪫 UPS battery LOW"
UPS["status"] = "OL CHRG"; I.check_ups(); assert sent[-1][0] == "🔌 Power restored" and "ups" not in I.OPEN

# 6. Speedtest: needs 3 bad results in a row, notification only (no AI)
diag.clear(); sent.clear()
for i, mbps in enumerate([50, 40, 30], start=2):
    S["speed"] = {"id": i, "status": "completed", "healthy": True, "download_bits": mbps * 1e6, "upload_bits": 20e6}
    I.check_speedtest(); I.check_speedtest()  # same result twice must not count twice
assert not diag and sent and sent[-1][0] == "🐢 Internet is slow" and "download 30 Mbps" in sent[-1][1], sent

# 7. Tailscale: laptop offline flagged, server fine, notification only
sent.clear(); twice(I.check_tailscale)
assert [s[0] for s in sent] == ["📴 Tailscale device offline"] and "laptop" in sent[0][1]

# 8. Proxmox: full + inactive storage, degraded ZFS, onboot VM stopped (not the non-onboot one)
diag.clear(); twice(I.check_proxmox); t = diag[0][2]
assert "local-lvm is 95% full" in t and "nfs is not active" in t and "tank is DEGRADED" in t
assert "homeassistant (100)" in t and "test (101)" not in t and "web (200)" not in t

# 9. Unraid: falls back when 'caches' isn't in the schema; disabled disk flagged, empty slot not
diag.clear(); I.check_unraid(); t = diag[0][2]
assert "disk2 is DISK_DSBL" in t and "disk3" not in t and "disk1" not in t

# 10. TrueNAS: parsing (the WebSocket call is replaced)
I.truenas_rpc = lambda calls: [[{"name": "tank", "status": "DEGRADED", "healthy": False}, {"name": "ok", "status": "ONLINE", "healthy": True}],
                               [{"level": "CRITICAL", "formatted": "Disk sdc is FAULTED", "dismissed": False},
                                {"level": "INFO", "formatted": "update available", "dismissed": False},
                                {"level": "ERROR", "formatted": "old", "dismissed": True}]]
diag.clear(); twice(I.check_truenas); t = diag[0][2]
assert "Pool tank is DEGRADED (unhealthy)" in t and "Disk sdc is FAULTED" in t and "update available" not in t and "old" not in t

# 11. /alert webhook: Alertmanager/Grafana, Netdata-style, plain JSON; resolved clears
am = {"status": "firing", "alerts": [{"status": "firing", "fingerprint": "f1", "labels": {"alertname": "HighCPU", "container": "sonarr"},
                                      "annotations": {"summary": "CPU over 90% for 10m"}}]}
diag.clear(); I.handle_alert(am, "grafana")
assert diag[0][0] == "grafana alert: HighCPU" and diag[0][1] == ["sonarr"] and "CPU over 90%" in diag[0][2]
am["alerts"][0]["status"] = "resolved"; I.handle_alert(am, "grafana"); assert sent[-1][0] == "✅ grafana alert: HighCPU: OK again"
a = I.parse_alert({"alarm": "disk_space_usage", "status": "CRITICAL", "info": "/ is 97% full"}, "netdata")[0]
assert a["title"] == "disk_space_usage" and a["text"] == "/ is 97% full" and not a["resolved"]
a = I.parse_alert({"title": "Backup job", "message": "ok", "status": "up"}, "beszel")[0]; assert a["resolved"]
import requests  # noqa: E402
threading.Thread(target=app.main, daemon=True).start(); time.sleep(0.8)
assert requests.post("http://127.0.0.1:18771/alert?token=bad", json={}).status_code == 403
assert requests.post("http://127.0.0.1:18771/alert?token=tok-0123456789abcdef0123&source=x", data="[1]").status_code == 400
assert requests.post("http://127.0.0.1:18771/alert?token=tok-0123456789abcdef0123&source=healthchecks", json={"name": "nightly", "status": "down"}).status_code == 202
assert "Open problems" in requests.get("http://127.0.0.1:18771/status?token=tok-0123456789abcdef0123").text

# 12. Media guard: restart of jellyfin waits while someone watches, then runs
I.MEDIA_WAIT_HOURS = 0.01
assert I.media_busy([{"container": "jellyfin", "action": "restart"}]) == [("jellyfin", 1)]
assert I.media_busy([{"container": "plex", "action": "restart"}]) == []
rec = app.make_host_report("t", "minor", "s", "b", "c")
rec = app.load_report(rec["id"])
rec["fix"] = {"action": "restart", "containers": ["jellyfin"], "status": "pending", "nonce": "N",
              "expires": (app.now_local() + app.timedelta(hours=1)).isoformat()}
app.write_report(rec)
real_run_when_idle = I.run_when_idle
I.run_when_idle = lambda steps, run, poll=0.2: real_run_when_idle(steps, run, poll)
S["posts"].clear()
ok, msg = app.execute_fix(rec["id"], "N")
assert ok and msg.startswith("⏳ Waiting: jellyfin has 1 active stream") and not S["posts"], msg
assert app.load_report(rec["id"])["fix"]["status"] == "waiting"
S["jf"] = []
for _ in range(60):
    if app.load_report(rec["id"])["fix"]["status"] == "done":
        break
    time.sleep(0.25)
assert S["posts"] and "/fix/containers/jellyfin/restart" in S["posts"][0], S["posts"]
assert app.load_report(rec["id"])["fix"]["status"] == "done"

# 13. Recreate: Portainer stack -> tap-approve redeploy; plain compose -> PIN command; Portainer path without API -> reason
plan, why = I.plan_recreate(["sonarr"])
assert plan == {"kind": "portainer", "stack_id": 3, "label": "redeploy stack media (Portainer)"}, (plan, why)
plan, why = I.plan_recreate(["qbittorrent"])
assert plan["kind"] == "command" and "docker compose -f /opt/stacks/arr/compose.yaml -p arr up -d --force-recreate --no-deps qbittorrent" in plan["script"]
saved = I.PORTAINER_URL; I.PORTAINER_URL = ""
plan, why = I.plan_recreate(["sonarr"]); assert plan is None and "managed by Portainer" in why
I.PORTAINER_URL = saved
plan, why = I.plan_recreate(["hand"]); assert plan is None and "wasn't started with Docker Compose" in why
# AI proposes recreate -> report gets a Portainer fix; approving redeploys with the same file and env
rid = app.save_report("x", "major", "s", "b", "c", "m", types.SimpleNamespace(input_tokens=1, output_tokens=1),
                      {"action": "recreate", "containers": ["sonarr"]})["id"]
fx = app.load_report(rid)["fix"]; assert fx["kind"] == "portainer" and fx["label"].startswith("redeploy stack media")
ok, msg = app.execute_fix(rid, fx["nonce"]); assert ok and "Portainer redeployed stack media" in msg, msg
path, body = S["portainer_puts"][-1]
assert path == "/portainer/api/stacks/3?endpointId=2" and body["stackFileContent"] == "services: {}" and body["pullImage"] is False
# AI proposes recreate of a plain-compose container -> PIN command in the conversation
rid = app.save_report("x", "major", "s", "b", "c", "m", types.SimpleNamespace(input_tokens=1, output_tokens=1),
                      {"action": "recreate", "containers": ["qbittorrent"]})["id"]
rec = app.load_report(rid); assert rec["fix"] is None and rec["thread"][0]["proposal"]["kind"] == "command"

# 14. Image history + rollback plan
I.record_images()
h = I.image_history(); h["qbittorrent"].append({"id": "sha256:qbittorrent-v2", "ref": "img/qbittorrent:latest", "since": time.time() - 3600})
json.dump(h, open(I._img_file(), "w"))
assert "image changed 1.0 hours ago" in I.image_history_lines(["qbittorrent"])[0]
plan, why = I.plan_rollback("qbittorrent")
assert 'OLD=sha256:qbittorrent-v1' in plan["script"] and "docker tag \"$OLD\" img/qbittorrent:latest" in plan["script"] \
    and "--force-recreate --no-deps qbittorrent" in plan["script"]
assert app.parse_reply("SUMMARY: s\nSEVERITY: major\nFIX: rollback qbittorrent\n\nb")[3] == {"action": "rollback", "containers": ["qbittorrent"]}

# 15. Notifications: Apprise + Telegram (with buttons), Telegram two-way chat
app.notify = real_notify
S["tg"].clear(); S["apprise"].clear()
real_notify("🔴 sonarr is down", "Indexers unavailable", "http://127.0.0.1:18771/r/abc123",
            [{"action": "URI", "title": "Approve: restart sonarr", "uri": "http://127.0.0.1:18771/approve/abc123?n=x"}])
time.sleep(0.5)
assert S["apprise"] and "Approve: restart sonarr: http://127.0.0.1:18771/approve/abc123?n=x" in S["apprise"][0]["message"], S["apprise"]
m = S["tg"][-1]; assert m["chat_id"] == "42" and "<b>🔴 sonarr is down</b>" in m["text"]
assert m["reply_markup"]["inline_keyboard"][0][0]["text"] == "Approve: restart sonarr"
assert I._tg_map()[str(1000 + len(S["tg"]))] == "abc123"
started = []
app.start_chat = lambda rid, text, role="user": started.append((rid, text)) or (True, "")
I.telegram_handle({"chat": {"id": 99}, "text": "/status"}); n = len(S["tg"])   # stranger: ignored
assert n == len(S["tg"])
I.telegram_handle({"chat": {"id": 42}, "text": "try restarting the indexer",
                   "reply_to_message": {"message_id": 1000 + len([x for x in S['tg'] if 'sonarr is down' in x['text']])}})
assert started == [("abc123", "try restarting the indexer")] and "Asking Claude" in S["tg"][-1]["text"]
I.telegram_handle({"chat": {"id": 42}, "text": "/status"}); assert "Open problems" in S["tg"][-1]["text"] or "No open problems" in S["tg"][-1]["text"]
I.telegram_handle({"chat": {"id": 42}, "text": "hello"}); assert "Reply to any report" in S["tg"][-1]["text"]

# 16. MQTT: discovery payloads + state, and approve-latest only touches container fixes
disc = dict(I.mqtt_discovery())
node = "homelab_ai_doctor_testbox"
assert f"homeassistant/binary_sensor/{node}/problem/config" in disc and f"homeassistant/button/{node}/run_check/config" in disc
assert f"homeassistant/button/{node}/approve_latest/config" not in disc  # off unless MQTT_ALLOW_APPROVE
cfg = disc[f"homeassistant/sensor/{node}/spend_today/config"]
assert cfg["unique_id"] == f"{node}_spend_today" and cfg["device"]["identifiers"] == [node] and "state_topic" in cfg
assert "state_topic" not in disc[f"homeassistant/button/{node}/run_check/config"]
st = I.ha_state(); assert st["problem"] in ("ON", "OFF") and "pending_approvals" in st and "spend_today" in st
print("ALL INTEGRATION TESTS PASSED")

# Item 3: one-time Portainer warning at startup when a key is set
_w = []
_orig = I.log.warning
I.log.warning = lambda msg, *a: _w.append(msg % a if a else msg)
I.portainer_warning()
assert len(_w) == 1 and "ALL the rights" in _w[0] and "non-admin" in _w[0]
_w.clear(); _saved = I.PORTAINER_API_KEY; I.PORTAINER_API_KEY = ""; I.portainer_warning(); assert not _w
I.PORTAINER_API_KEY = _saved; I.log.warning = _orig
print("PORTAINER WARNING TEST PASSED")
