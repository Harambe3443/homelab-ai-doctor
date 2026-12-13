"""
Optional integrations for HomeLab AI Doctor.

Every integration is OFF unless you configure it in .env, so nothing here assumes what
you run. They fall into five groups:

  Watch       arr apps (Sonarr/Radarr/Prowlarr/Lidarr/Readarr), Scrutiny SMART, DNS (any server:
              Pi-hole, AdGuard, Unbound...), backup freshness (any tool that writes files),
              UPS via NUT, Speedtest Tracker, Tailscale devices, Proxmox, TrueNAS, Unraid
  Receive     /alert webhook for Grafana, Prometheus Alertmanager, Netdata, Beszel, Healthchecks
              and anything else that can POST JSON
  Notify      Apprise (Discord, Slack, Telegram, Gotify, Pushover, email, Matrix... 100+),
              a two-way Telegram bot, and Home Assistant via MQTT discovery
  Safer fixes don't restart Jellyfin/Emby/Plex while someone is watching
  More fixes  recreate a compose stack (Portainer API, or plain compose/Dockge/Komodo through the
              code-protected command runner) and roll back an image that broke after an update

All watchers report through one Tracker, which applies the same rules everywhere: confirm a
problem before alerting, diagnose it once, remind after ONGOING_REMIND_HOURS, and say when it clears.
"""
import glob
import json
import logging
import os
import random
import re
import secrets
import shlex
import socket
import ssl
import struct
import threading
import time
from datetime import datetime, timedelta, timezone

import requests

from util import atomic_write_json, env_bool, env_float, env_int, read_json

log = logging.getLogger("doctor.integrations")
env = os.environ.get
core = None  # the app module, set by start()
ONGOING_REMIND_HOURS = env_float("ONGOING_REMIND_HOURS", 12)


def _split(value, sep=";"):
    return [x.strip() for x in re.split(r"[\n" + re.escape(sep) + r"]", value or "") if x.strip()]


def _verify(name):
    return env_bool(name, True)


def _norm(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


# ======================================================================== problem tracker
OPEN = {}           # key -> {"title", "since", "rid"}; what's broken right now (for /status, MQTT, Telegram)
_open_lock = threading.Lock()


class Tracker:
    """Shared rules for every watcher: confirm, diagnose once, remind later, announce recovery."""

    def __init__(self):
        self.lock = threading.Lock()
        self.state = {}

    def update(self, key, problems, *, title, targets=(), confirm=2, use_ai=True, notify_title=None,
               extra=""):
        now = time.time()
        with self.lock:
            st = self.state.setdefault(key, {"fails": 0, "sig": None, "t": 0, "open": False, "rid": None})
            if not problems:
                was_open, rid = st["open"], st["rid"]
                st.update(fails=0, sig=None, open=False)
            else:
                st["fails"] += 1
                fails = st["fails"]
        if not problems:
            with _open_lock:
                OPEN.pop(key, None)
            if was_open:
                core.notify(f"✅ {title}: OK again", "The problem from earlier has cleared.",
                            f"{core.REPORT_BASE_URL}/r/{rid}" if rid else None)
            return None
        if fails < confirm:
            return None
        sig = "|".join(sorted(re.sub(r"[\d:.T+\-]+", "#", p) for p in problems))
        remind = ONGOING_REMIND_HOURS * 3600
        with self.lock:
            if sig == st["sig"] and now - st["t"] < remind:
                return None
        if use_ai:
            ok, why = core.allowed("int:" + key)
            if not ok:
                log.info("%s: diagnosis held back (%s)", key, why)
                return None
        with self.lock:
            st.update(sig=sig, t=now, open=True)
        with _open_lock:
            OPEN[key] = {"title": title, "since": now, "rid": None, "problems": problems}
        if use_ai:
            trigger = f"{title} reported these problems:\n- " + "\n- ".join(problems) + (f"\n\n{extra}" if extra else "")
            rid = core.run_incident(title, None, [t for t in targets if t], trigger=trigger)
        else:
            rec = core.make_host_report(title, "minor", "; ".join(problems)[:180],
                                        "**Problems found:**\n" + "\n".join(f"- {p}" for p in problems)
                                        + (f"\n\n{extra}" if extra else ""), "\n".join(problems))
            rid = rec["id"]
            core.notify(notify_title or f"⚠️ {title}", "; ".join(problems)[:400], f"{core.REPORT_BASE_URL}/r/{rid}")
        with self.lock:
            st["rid"] = rid
        with _open_lock:
            if key in OPEN:
                OPEN[key]["rid"] = rid
        return rid


tracker = Tracker()

# ======================================================================== checks loop
CHECKS = []  # dicts: name, every (seconds), fn


def register(name, every, fn):
    CHECKS.append({"name": name, "every": every, "fn": fn, "next": 0})


def checks_loop():
    if not CHECKS:
        return
    log.info("Integration checks on: %s", ", ".join(c["name"] for c in CHECKS))
    time.sleep(20)
    while True:
        now = time.time()
        for c in CHECKS:
            if now >= c["next"]:
                c["next"] = now + c["every"]
                try:
                    c["fn"]()
                except Exception:  # noqa: BLE001
                    log.exception("Check %s failed", c["name"])
        time.sleep(5)


def _http(method, url, headers=None, verify=True, timeout=15, **kw):
    """Every integration's HTTP call goes through here: same timeouts, TLS handling and errors."""
    try:
        r = requests.request(method, url, headers=headers or {}, verify=verify, timeout=timeout, **kw)
    except requests.exceptions.SSLError as e:
        raise RuntimeError(f"TLS certificate check failed for {url}. If it uses a self-signed certificate, set "
                           f"its *_VERIFY_TLS=false in .env (details: {e})") from e
    r.raise_for_status()
    return r.json() if r.content else None


def _get(url, headers=None, verify=True, timeout=15, **kw):
    return _http("GET", url, headers, verify, timeout, **kw)


def _container_for(name):
    try:
        for c in core.list_containers():
            if _norm(c["name"]) == _norm(name):
                return c["name"]
    except Exception:  # noqa: BLE001
        pass
    return None


# ------------------------------------------------------------------------ *arr apps
ARR_INSTANCES = _split(env("ARR_INSTANCES", ""))      # name|url|apikey;name|url|apikey
ARR_WARNINGS = env_bool("ARR_WARNINGS", False)


def arr_health(url, key):
    last = None
    for ver in ("v3", "v1"):
        try:
            return _get(f"{url.rstrip('/')}/api/{ver}/health", {"X-Api-Key": key})
        except requests.HTTPError as e:
            last = e
            if e.response is not None and e.response.status_code == 404:
                continue
            raise
    raise last


def check_arr():
    for inst in ARR_INSTANCES:
        parts = inst.split("|")
        if len(parts) < 3:
            continue
        name, url, key = parts[0], parts[1], parts[2]
        try:
            items = arr_health(url, key)
            problems = [f"{name}: {i.get('message')} ({i.get('source')})" for i in items
                        if i.get("type") == "error" or (ARR_WARNINGS and i.get("type") == "warning")]
        except Exception as e:  # noqa: BLE001
            problems = [f"{name}: health check failed ({e.__class__.__name__}: {e})"]
        tracker.update(f"arr:{name}", problems, title=f"{name} health", targets=[_container_for(name)])


# ------------------------------------------------------------------------ Scrutiny (SMART)
SCRUTINY_URL = env("SCRUTINY_URL", "").rstrip("/")
SCRUTINY_TOKEN = env("SCRUTINY_TOKEN", "")
SMART_STATUS = {1: "failed SMART", 2: "failed Scrutiny's thresholds", 3: "failed SMART and Scrutiny's thresholds"}


def check_scrutiny():
    headers = {"Authorization": f"Bearer {SCRUTINY_TOKEN}"} if SCRUTINY_TOKEN else {}
    data = _get(f"{SCRUTINY_URL}/api/summary", headers)
    summary = (data.get("data") or {}).get("summary") or {}
    problems = []
    for wwn, d in summary.items():
        dev = d.get("device") or {}
        status = dev.get("device_status") or 0
        if status:
            problems.append(f"Drive {dev.get('device_name', wwn)} ({dev.get('model_name', 'unknown model')}, "
                            f"serial {dev.get('serial_number', '?')}) {SMART_STATUS.get(status, f'status {status}')}")
    tracker.update("scrutiny", problems, title="Drive health (SMART)", confirm=1,
                   extra="Advise on how urgent this is, whether data is at risk, and how to back up and replace the drive.")


# ------------------------------------------------------------------------ DNS (any resolver)
DNS_SERVERS = _split(env("DNS_CHECK_SERVERS", ""), ",")    # 192.168.1.10,192.168.1.11:5353
DNS_NAME = env("DNS_CHECK_NAME", "example.com")


def dns_query(server, name, timeout=3.0):
    """Minimal A-record lookup. Returns (rcode, answers, ms) or raises socket.timeout."""
    host, _, port = server.partition(":")
    tid = random.randint(0, 65535)
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    pkt = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + q
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t0 = time.time()
    try:
        s.sendto(pkt, (host, int(port or 53)))
        data, _ = s.recvfrom(4096)
    finally:
        s.close()
    rtid, flags, _, an, _, _ = struct.unpack(">HHHHHH", data[:12])
    if rtid != tid:
        raise ValueError("mismatched DNS reply")
    return flags & 0xF, an, (time.time() - t0) * 1000


def check_dns():
    for srv in DNS_SERVERS:
        try:
            rcode, an, ms = dns_query(srv, DNS_NAME)
            problems = [] if rcode == 0 and an > 0 else \
                [f"DNS server {srv} answered {DNS_NAME} with error code {rcode} and {an} answers"]
        except (socket.timeout, OSError, ValueError) as e:
            problems = [f"DNS server {srv} did not answer a lookup for {DNS_NAME} ({e.__class__.__name__})"]
        tracker.update(f"dns:{srv}", problems, title=f"DNS {srv}",
                       extra="If this resolver is the network's DNS, everyone's internet will seem down.")


# ------------------------------------------------------------------------ backup freshness
BACKUP_PATHS = _split(env("BACKUP_PATHS", ""))   # label|/mnt/backups/restic|26;label2|/mnt/...|170
HOST_MNT = "/host/mnt"


def newest_mtime(path, max_entries=50000, max_depth=4):
    newest, seen = os.stat(path).st_mtime, 0
    base_depth = path.rstrip("/").count("/")
    for root, dirs, files in os.walk(path):
        if root.count("/") - base_depth >= max_depth:
            dirs[:] = []
        for f in files:
            seen += 1
            if seen > max_entries:
                return newest
            try:
                newest = max(newest, os.stat(os.path.join(root, f)).st_mtime)
            except OSError:
                pass
    return newest


def check_backups():
    for item in BACKUP_PATHS:
        parts = item.split("|")
        if len(parts) < 3:
            continue
        label, path, hours = parts[0], parts[1], float(parts[2])
        inside = HOST_MNT + path[len("/mnt"):] if path.startswith("/mnt") else None
        if not inside:
            problems = [f"{label}: {path} isn't under /mnt, so it can't be checked"]
        elif not os.path.exists(inside):
            problems = [f"{label}: {path} doesn't exist (drive not mounted?)"]
        else:
            age_h = (time.time() - newest_mtime(inside)) / 3600
            problems = [] if age_h <= hours else \
                [f"{label}: newest file in {path} is {age_h:.0f} hours old (expected within {hours:.0f})"]
        tracker.update(f"backup:{label}", problems, title=f"Backup {label}", confirm=1,
                       extra="The backup job may have failed or stopped running. Suggest how to check its logs.")


# ------------------------------------------------------------------------ UPS via NUT
NUT_HOST = env("NUT_HOST", "")
NUT_PORT = env_int("NUT_PORT", 3493)
NUT_UPS = env("NUT_UPS", "ups")
NUT_USER, NUT_PASS = env("NUT_USER", ""), env("NUT_PASS", "")
NUT_OFFER_SHUTDOWN = env_bool("NUT_OFFER_SHUTDOWN", True)
_ups = {"state": "OL", "rid": None}


def nut_vars():
    s = socket.create_connection((NUT_HOST, NUT_PORT), timeout=5)
    f = s.makefile("rwb")

    def cmd(line):
        f.write((line + "\n").encode())
        f.flush()

    try:
        if NUT_USER:
            cmd(f"USERNAME {NUT_USER}")
            f.readline()
            cmd(f"PASSWORD {NUT_PASS}")
            f.readline()
        cmd(f"LIST VAR {NUT_UPS}")
        out = {}
        while True:
            line = f.readline().decode(errors="replace").strip()
            if not line or line.startswith("END LIST VAR") or line.startswith("ERR"):
                if line.startswith("ERR"):
                    raise RuntimeError(f"NUT said {line}")
                break
            m = re.match(r'VAR \S+ (\S+) "(.*)"', line)
            if m:
                out[m.group(1)] = m.group(2)
        cmd("LOGOUT")
        return out
    finally:
        s.close()


def _shutdown_offer(rid):
    if not NUT_OFFER_SHUTDOWN or not rid:
        return
    with core._report_lock:
        rec = core.load_report(rid)
        rec.setdefault("thread", []).append({
            "role": "claude", "time": core.now_local().isoformat(), "summary": "Shut down safely",
            "text": "If the power isn't coming back soon, shut the server down cleanly before the battery runs out. "
                    "This needs the command runner (host/install-command-runner.sh) and an approval code.",
            "proposal": {"kind": "command", "script": 'shutdown -h +1 "UPS on battery: shutdown approved"',
                         "status": "pending", "nonce": secrets.token_urlsafe(16),
                         "expires": (core.now_local() + timedelta(hours=6)).isoformat(),
                         "warnings": ["turns the server off"]}})
        core.write_report(rec)


def check_ups():
    v = nut_vars()
    status = v.get("ups.status", "")
    flags = set(status.split())
    charge, runtime = v.get("battery.charge", "?"), v.get("battery.runtime", "")
    rt = f", about {int(float(runtime)) // 60} min left" if runtime else ""
    state = "LB" if "LB" in flags else ("OB" if "OB" in flags else "OL")
    prev = _ups["state"]
    if state == prev:
        return
    _ups["state"] = state
    if state in ("OB", "LB"):
        title = "🪫 UPS battery LOW" if state == "LB" else "🔋 Power outage: UPS on battery"
        rec = core.make_host_report(title.split(" ", 1)[1], "critical" if state == "LB" else "major",
                                    f"UPS {NUT_UPS} is on battery ({charge}% charge{rt})",
                                    f"**UPS status:** {status}\n\n**Battery:** {charge}%{rt}", json.dumps(v, indent=1))
        _ups["rid"] = rec["id"]
        _shutdown_offer(rec["id"])
        with _open_lock:
            OPEN["ups"] = {"title": "UPS on battery", "since": time.time(), "rid": rec["id"], "problems": [status]}
        core.notify(title, f"{charge}% charge{rt}." + (" Open to shut down safely." if NUT_OFFER_SHUTDOWN else ""),
                    f"{core.REPORT_BASE_URL}/r/{rec['id']}")
    elif prev in ("OB", "LB"):
        with _open_lock:
            OPEN.pop("ups", None)
        core.notify("🔌 Power restored", f"UPS {NUT_UPS} is back on mains power ({charge}% charge).",
                    f"{core.REPORT_BASE_URL}/r/{_ups['rid']}" if _ups["rid"] else None)


# ------------------------------------------------------------------------ Speedtest Tracker
SPEEDTEST_URL = env("SPEEDTEST_URL", "").rstrip("/")
SPEEDTEST_TOKEN = env("SPEEDTEST_TOKEN", "")
SPEEDTEST_MIN_DOWN = env_float("SPEEDTEST_MIN_DOWN_MBPS", 0)
SPEEDTEST_MIN_UP = env_float("SPEEDTEST_MIN_UP_MBPS", 0)
SPEEDTEST_BAD_IN_A_ROW = env_int("SPEEDTEST_BAD_RESULTS", 3)
_speed = {"seen": []}   # recent (id, bad_reason or None)


def check_speedtest():
    d = _get(f"{SPEEDTEST_URL}/api/v1/results/latest",
             {"Authorization": f"Bearer {SPEEDTEST_TOKEN}", "Accept": "application/json"}).get("data") or {}
    rid = d.get("id")
    if not rid or any(r == rid for r, _ in _speed["seen"]):
        return
    down = (d.get("download_bits") or 0) / 1e6
    up = (d.get("upload_bits") or 0) / 1e6
    bad = None
    if d.get("status") and d["status"] not in ("completed", "complete", "success"):
        bad = f"test {d['status']}"
    elif d.get("healthy") is False:
        bad = "Speedtest Tracker marked it unhealthy"
    elif SPEEDTEST_MIN_DOWN and down < SPEEDTEST_MIN_DOWN:
        bad = f"download {down:.0f} Mbps (expected at least {SPEEDTEST_MIN_DOWN:.0f})"
    elif SPEEDTEST_MIN_UP and up < SPEEDTEST_MIN_UP:
        bad = f"upload {up:.0f} Mbps (expected at least {SPEEDTEST_MIN_UP:.0f})"
    _speed["seen"] = (_speed["seen"] + [(rid, bad)])[-SPEEDTEST_BAD_IN_A_ROW:]
    recent = _speed["seen"]
    problems = [f"Last {len(recent)} speed tests were bad: " + "; ".join(b for _, b in recent)] \
        if len(recent) >= SPEEDTEST_BAD_IN_A_ROW and all(b for _, b in recent) else []
    tracker.update("speedtest", problems, title="Internet speed", confirm=1, use_ai=False,
                   notify_title="🐢 Internet is slow")


# ------------------------------------------------------------------------ Tailscale devices
TAILSCALE_API_KEY = env("TAILSCALE_API_KEY", "")
TAILSCALE_TAILNET = env("TAILSCALE_TAILNET", "-")
TAILSCALE_DEVICES = [d.lower() for d in _split(env("TAILSCALE_DEVICES", ""), ",")]
TAILSCALE_OFFLINE_MIN = env_float("TAILSCALE_OFFLINE_MINUTES", 15)
TAILSCALE_API = env("TAILSCALE_API_URL", "https://api.tailscale.com").rstrip("/")


def _parse_ts(s):
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None


def check_tailscale():
    devices = _get(f"{TAILSCALE_API}/api/v2/tailnet/{TAILSCALE_TAILNET}/devices",
                   {"Authorization": f"Bearer {TAILSCALE_API_KEY}"}).get("devices", [])
    found = {}
    for d in devices:
        names = {(d.get("hostname") or "").lower(), (d.get("name") or "").lower().split(".")[0]}
        for want in TAILSCALE_DEVICES:
            if want in names:
                found[want] = d
    now = datetime.now(timezone.utc)
    for want in TAILSCALE_DEVICES:
        d = found.get(want)
        if not d:
            problems = [f"Tailscale device '{want}' isn't in the tailnet any more"]
        else:
            seen = _parse_ts(d.get("lastSeen"))
            off = d.get("connectedToControl") is False or (seen and now - seen > timedelta(minutes=TAILSCALE_OFFLINE_MIN))
            problems = [f"Tailscale device '{want}' is offline (last seen {d.get('lastSeen', 'unknown')})"] if off else []
        tracker.update(f"tailscale:{want}", problems, title=f"Tailscale {want}", use_ai=False,
                       notify_title="📴 Tailscale device offline")


# ------------------------------------------------------------------------ Proxmox VE
PVE_URL = env("PROXMOX_URL", "").rstrip("/")
PVE_TOKEN = env("PROXMOX_TOKEN", "")   # user@realm!tokenid=secret
PVE_STORAGE_PCT = env_float("PROXMOX_STORAGE_WARN_PERCENT", 90)


def pve(path):
    return _get(f"{PVE_URL}/api2/json{path}", {"Authorization": f"PVEAPIToken={PVE_TOKEN}"},
                verify=_verify("PROXMOX_VERIFY_TLS")).get("data")


def check_proxmox():
    problems = []
    for n in pve("/nodes") or []:
        node = n.get("node")
        if n.get("status") != "online":
            problems.append(f"Proxmox node {node} is {n.get('status')}")
            continue
        for st in pve(f"/nodes/{node}/storage") or []:
            if st.get("enabled", 1) and not st.get("active", 1):
                problems.append(f"{node}: storage {st.get('storage')} is not active")
            total, used = st.get("total") or 0, st.get("used") or 0
            if total and used / total * 100 >= PVE_STORAGE_PCT:
                problems.append(f"{node}: storage {st.get('storage')} is {used / total * 100:.0f}% full")
        try:
            for z in pve(f"/nodes/{node}/disks/zfs") or []:
                if z.get("health") not in (None, "ONLINE"):
                    problems.append(f"{node}: ZFS pool {z.get('name')} is {z.get('health')}")
        except requests.HTTPError:
            pass  # no ZFS on this node
    for vm in pve("/cluster/resources?type=vm") or []:
        if vm.get("status") == "running" or vm.get("template"):
            continue
        kind = "lxc" if vm.get("type") == "lxc" else "qemu"
        try:
            cfg = pve(f"/nodes/{vm['node']}/{kind}/{vm['vmid']}/config") or {}
        except requests.HTTPError:
            continue
        if str(cfg.get("onboot", "0")) == "1":
            problems.append(f"{'Container' if kind == 'lxc' else 'VM'} {vm.get('name', vm['vmid'])} ({vm['vmid']}) "
                            f"is {vm.get('status')} but set to start on boot")
    tracker.update("proxmox", problems, title="Proxmox",
                   extra="This is a Proxmox VE host; give steps for the Proxmox web UI or pvesh/qm/pct commands.")


# ------------------------------------------------------------------------ TrueNAS (JSON-RPC over WebSocket)
TRUENAS_URL = env("TRUENAS_URL", "").rstrip("/")
TRUENAS_API_KEY = env("TRUENAS_API_KEY", "")


def truenas_rpc(calls):
    """Run [(method, params)...] over TrueNAS' WebSocket API; returns results in order."""
    import websocket  # websocket-client
    url = re.sub(r"^http", "ws", TRUENAS_URL) + "/api/current"
    sslopt = {} if _verify("TRUENAS_VERIFY_TLS") else {"cert_reqs": ssl.CERT_NONE}
    ws = websocket.create_connection(url, timeout=15, sslopt=sslopt)
    try:
        out = []
        for i, (method, params) in enumerate([("auth.login_with_api_key", [TRUENAS_API_KEY])] + calls, 1):
            ws.send(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}))
            while True:
                msg = json.loads(ws.recv())
                if msg.get("id") == i:
                    break
            if "error" in msg:
                raise RuntimeError(f"{method}: {msg['error']}")
            out.append(msg.get("result"))
        if out[0] is not True:
            raise RuntimeError("TrueNAS rejected the API key")
        return out[1:]
    finally:
        ws.close()


def check_truenas():
    pools, alerts = truenas_rpc([("pool.query", []), ("alert.list", [])])
    problems = [f"Pool {p.get('name')} is {p.get('status')}{'' if p.get('healthy', True) else ' (unhealthy)'}"
                for p in pools or [] if p.get("status") != "ONLINE" or p.get("healthy") is False]
    problems += [f"TrueNAS {a.get('level')}: {a.get('formatted') or a.get('klass')}" for a in alerts or []
                 if not a.get("dismissed") and a.get("level") in ("CRITICAL", "ERROR", "ALERT", "EMERGENCY")]
    tracker.update("truenas", problems, title="TrueNAS",
                   extra="This is a TrueNAS system; give steps for the TrueNAS web UI where possible.")


# ------------------------------------------------------------------------ Unraid (GraphQL API)
UNRAID_URL = env("UNRAID_URL", "").rstrip("/")
UNRAID_API_KEY = env("UNRAID_API_KEY", "")
UNRAID_OK = {"DISK_OK", "DISK_NP"}   # NP = empty slot
_UNRAID_Q_FULL = "query { array { disks { name status temp } parities { name status temp } caches { name status temp } } }"
_UNRAID_Q_MIN = "query { array { disks { name status temp } } }"


def unraid_query(q):
    return _http("POST", f"{UNRAID_URL}/graphql", {"x-api-key": UNRAID_API_KEY, "Content-Type": "application/json"},
                 _verify("UNRAID_VERIFY_TLS"), json={"query": q})


def check_unraid():
    data = unraid_query(_UNRAID_Q_FULL)
    if data.get("errors"):
        data = unraid_query(_UNRAID_Q_MIN)
    arr = (data.get("data") or {}).get("array") or {}
    problems = []
    for group in ("parities", "disks", "caches"):
        for d in arr.get(group) or []:
            if d.get("status") and d["status"] not in UNRAID_OK:
                problems.append(f"Unraid {group[:-1] if group != 'parities' else 'parity'} disk {d.get('name')} "
                                f"is {d['status']}")
    tracker.update("unraid", problems, title="Unraid array", confirm=1,
                   extra="This is an Unraid server; give steps for the Unraid web UI where possible.")


# ======================================================================== incoming alerts (webhook)
RESOLVED_WORDS = {"resolved", "ok", "clear", "cleared", "up", "recovered", "normal", "success"}


def parse_alert(body, source="webhook", container=None):
    """Turn Alertmanager/Grafana/Netdata/Beszel/Healthchecks/plain JSON into alert dicts."""
    items = []
    if isinstance(body.get("alerts"), list):   # Prometheus Alertmanager, Grafana
        for a in body["alerts"]:
            labels, ann = a.get("labels") or {}, a.get("annotations") or {}
            title = labels.get("alertname") or body.get("title") or "alert"
            items.append({
                "key": f"{source}:{a.get('fingerprint') or title + json.dumps(labels, sort_keys=True)}",
                "title": title,
                "text": ann.get("summary") or ann.get("description") or body.get("message") or "",
                "resolved": str(a.get("status", body.get("status", ""))).lower() in RESOLVED_WORDS,
                "container": container or labels.get("container") or labels.get("container_name") or labels.get("name"),
            })
        return items
    pick = lambda *ks: next((str(body[k]) for k in ks if body.get(k) not in (None, "")), "")  # noqa: E731
    title = pick("title", "alarm", "name", "alert", "subject", "check_name", "monitor") or source
    text = pick("message", "text", "body", "description", "info", "summary", "value_string", "msg")
    status = pick("status", "state", "severity", "event").lower()
    items.append({"key": f"{source}:{title}", "title": title, "text": text,
                  "resolved": status in RESOLVED_WORDS,
                  "container": container or pick("container", "container_name", "host_container")})
    return items


def handle_alert(body, source, container=None):
    results = []
    for a in parse_alert(body, source, container):
        target = _container_for(a["container"]) if a.get("container") else None
        problems = [] if a["resolved"] else [f"{a['title']}: {a['text']}".strip(": ")]
        tracker.update(a["key"], problems, title=f"{source} alert: {a['title']}", targets=[target], confirm=1)
        results.append(("resolved" if a["resolved"] else "firing") + f" {a['title']}")
    return results


# ======================================================================== notifications
APPRISE_URLS = [u for u in re.split(r"[\s,]+", env("APPRISE_URLS", "")) if u]
_apprise = None


def apprise_notify(title, message, url=None, actions=None):
    global _apprise
    if not APPRISE_URLS:
        return
    try:
        if _apprise is None:
            import apprise
            _apprise = apprise.Apprise()
            for u in APPRISE_URLS:
                _apprise.add(u)
        body = message
        if url:
            body += f"\n\nOpen: {url}"
        for a in actions or []:
            body += f"\n{a['title']}: {a['uri']}"
        _apprise.notify(title=title, body=body)
    except Exception as e:  # noqa: BLE001
        log.error("Apprise notify failed: %s", e)


# ------------------------------------------------------------------------ Telegram (two-way)
TG_TOKEN = env("TELEGRAM_BOT_TOKEN", "")
TG_CHAT = env("TELEGRAM_CHAT_ID", "")
# Telegram user ids allowed to talk to Claude and approve fixes. Needed when TELEGRAM_CHAT_ID is a group
# (group ids start with "-"): otherwise every member could chat on your API budget.
TG_USERS = {u.strip() for u in env("TELEGRAM_USER_IDS", "").split(",") if u.strip()}


def telegram_sender_ok(msg):
    """Only the owner's chat, and in a group only the listed users."""
    if str((msg.get("chat") or {}).get("id")) != str(TG_CHAT):
        return False
    if TG_USERS:
        return str((msg.get("from") or {}).get("id")) in TG_USERS
    return not str(TG_CHAT).startswith("-")  # a group with no TELEGRAM_USER_IDS: nobody
TG_API = env("TELEGRAM_API_URL", "https://api.telegram.org").rstrip("/")
_tg_map_lock = threading.Lock()


def _tg_map_file():
    return os.path.join(core.DATA_DIR, "telegram-map.json")


def _tg_map(update=None):
    with _tg_map_lock:
        m = read_json(_tg_map_file(), {}) or {}
        if update:
            m.update(update)
            m = dict(list(m.items())[-500:])
            atomic_write_json(_tg_map_file(), m)
        return m


def tg(method, **params):
    return (_http("POST", f"{TG_API}/bot{TG_TOKEN}/{method}", timeout=60, json=params) or {}).get("result")


def _esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def telegram_notify(title, message, url=None, actions=None):
    if not (TG_TOKEN and TG_CHAT):
        return
    buttons = [[{"text": a["title"][:60], "url": a["uri"]}] for a in (actions or [])]
    if url:
        buttons.append([{"text": "📄 Open report", "url": url}])
    params = {"chat_id": TG_CHAT, "text": f"<b>{_esc(title)}</b>\n{_esc(message)}", "parse_mode": "HTML",
              "disable_web_page_preview": True}
    if buttons:
        params["reply_markup"] = {"inline_keyboard": buttons}
    try:
        msg = tg("sendMessage", **params)
    except Exception as e:  # noqa: BLE001
        if buttons:  # Telegram refuses some URLs (e.g. plain hostnames); retry with links as text
            log.warning("Telegram rejected buttons (%s); sending links as text", e)
            params.pop("reply_markup", None)
            params["text"] += "".join(f"\n{_esc(b[0]['text'])}: {_esc(b[0]['url'])}" for b in buttons)
            try:
                msg = tg("sendMessage", **params)
            except Exception as e2:  # noqa: BLE001
                log.error("Telegram notify failed: %s", e2)
                return
        else:
            log.error("Telegram notify failed: %s", e)
            return
    m = re.search(r"/r/([A-Za-z0-9_\-]+)", url or "")
    if m and msg:
        _tg_map({str(msg["message_id"]): m.group(1)})


def status_text():
    with _open_lock:
        items = list(OPEN.values())
    lines = [f"• {i['title']} (since {datetime.fromtimestamp(i['since']).strftime('%a %H:%M')})" for i in items]
    try:
        st = core.updates_status()
        if st and st["packages"]:
            lines.append(f"• {len(st['packages'])} system updates waiting")
        if st and st["reboot"]:
            lines.append("• Reboot required")
    except Exception:  # noqa: BLE001
        pass
    lines.append(f"AI spend today: ${core.spent_today():.2f}")
    return ("Open problems:\n" if items else "No open problems.\n") + "\n".join(lines)


TG_HELP = ("Reply to any report notification to talk to Claude about it.\n"
           "/status: what's broken right now\n/check: run a health check now")


def telegram_loop():
    if not (TG_TOKEN and TG_CHAT):
        return
    log.info("Telegram bot on (chat %s)", TG_CHAT)
    offset = None
    while True:
        try:
            ups = tg("getUpdates", timeout=50, offset=offset, allowed_updates=["message"]) or []
        except Exception as e:  # noqa: BLE001
            log.warning("Telegram poll failed: %s", e)
            time.sleep(15)
            continue
        for u in ups:
            offset = u["update_id"] + 1
            try:
                telegram_handle(u.get("message") or {})
            except Exception:  # noqa: BLE001
                log.exception("Telegram message failed")


def telegram_handle(msg):
    if not telegram_sender_ok(msg):
        return
    text = (msg.get("text") or "").strip()
    reply_to = str((msg.get("reply_to_message") or {}).get("message_id", ""))
    say = lambda t: tg("sendMessage", chat_id=TG_CHAT, text=t)  # noqa: E731
    if text.startswith("/status"):
        return say(status_text())
    if text.startswith("/check"):
        say("Running a health check…")
        threading.Thread(target=core.run_daily, kwargs={"send": True}, daemon=True).start()
        return None
    rid = _tg_map().get(reply_to)
    if rid and text:
        if not core.chat_allowed():
            return say("Slow down: too many messages this hour.")
        ok, why = core.start_chat(rid, text)
        return say("🤖 Asking Claude… (it checks the server first, about 30 seconds)" if ok else f"Not sent: {why}")
    return say(TG_HELP)


def extra_notify(title, message, url=None, actions=None):
    apprise_notify(title, message, url, actions)
    telegram_notify(title, message, url, actions)


# ======================================================================== media servers: don't interrupt viewers
MEDIA_SERVERS = _split(env("MEDIA_SERVERS", ""))   # jellyfin|http://ip:8096|apikey|container;plex|http://...|token|plex
MEDIA_WAIT_HOURS = env_float("MEDIA_WAIT_HOURS", 6)


def active_streams(kind, url, token):
    url = url.rstrip("/")
    if kind in ("jellyfin", "emby"):
        sessions = _get(f"{url}/Sessions?activeWithinSeconds=600", {"X-Emby-Token": token})
        return sum(1 for s in sessions if s.get("NowPlayingItem"))
    if kind == "plex":
        return int((_get(f"{url}/status/sessions", {"X-Plex-Token": token, "Accept": "application/json"})
                    .get("MediaContainer") or {}).get("size", 0))
    return 0


def media_busy(steps):
    """[(container, streams)] for media containers in these steps that have people watching."""
    busy = []
    for srv in MEDIA_SERVERS:
        parts = srv.split("|")
        if len(parts) < 4:
            continue
        kind, url, token, cont = parts[0].lower(), parts[1], parts[2], parts[3]
        if not any(_norm(s["container"]) == _norm(cont) for s in steps):
            continue
        try:
            n = active_streams(kind, url, token)
        except Exception as e:  # noqa: BLE001
            log.warning("Couldn't check %s streams (%s); not blocking the restart", cont, e)
            continue
        if n:
            busy.append((cont, n))
    return busy


def run_when_idle(steps, run, poll=120):
    """Wait (in a thread) until nobody is watching, then call run(). Gives up after MEDIA_WAIT_HOURS."""
    def worker():
        deadline = time.time() + MEDIA_WAIT_HOURS * 3600
        while time.time() < deadline:
            time.sleep(poll)
            if not media_busy(steps):
                run()
                return
        core.notify("⏰ Restart not done", f"People were still watching after {MEDIA_WAIT_HOURS:.0f} hours, "
                    "so the approved restart was cancelled. Approve it again when it's quiet.")
    threading.Thread(target=worker, daemon=True).start()


# ======================================================================== recreate a stack / roll back an image
PORTAINER_URL = env("PORTAINER_URL", "").rstrip("/")
PORTAINER_API_KEY = env("PORTAINER_API_KEY", "")


def portainer(method, path, **kw):
    return _http(method, PORTAINER_URL + path, {"X-API-Key": PORTAINER_API_KEY},
                 _verify("PORTAINER_VERIFY_TLS"), timeout=180, **kw)


def portainer_stack(project):
    if not (PORTAINER_URL and PORTAINER_API_KEY and project):
        return None
    for s in portainer("GET", "/api/stacks") or []:
        if (s.get("Name") or "").lower() == project.lower():
            return s
    return None


def portainer_redeploy(stack_id):
    s = portainer("GET", f"/api/stacks/{stack_id}")
    ep = s.get("EndpointId")
    body = {"env": s.get("Env") or [], "prune": False, "pullImage": False}
    if s.get("GitConfig"):
        portainer("PUT", f"/api/stacks/{stack_id}/git/redeploy?endpointId={ep}", json=body)
    else:
        content = portainer("GET", f"/api/stacks/{stack_id}/file").get("StackFileContent")
        portainer("PUT", f"/api/stacks/{stack_id}?endpointId={ep}", json={**body, "stackFileContent": content})
    return f"Portainer redeployed stack {s.get('Name')}"


def _compose_info(name):
    d = core.docker_get(f"/containers/{name}/json")
    labels = (d.get("Config") or {}).get("Labels") or {}
    return {
        "project": labels.get("com.docker.compose.project"),
        "service": labels.get("com.docker.compose.service"),
        "dir": labels.get("com.docker.compose.project.working_dir"),
        "files": labels.get("com.docker.compose.project.config_files", ""),
        "image": (d.get("Config") or {}).get("Image"),
        "image_id": d.get("Image"),
    }


def _compose_cmd(info, services, extra=""):
    files = "".join(f" -f {shlex.quote(f)}" for f in info["files"].split(",") if f)
    return (f"cd {shlex.quote(info['dir'])}\n"
            f"docker compose{files} -p {shlex.quote(info['project'])} up -d --force-recreate --no-deps "
            + " ".join(shlex.quote(s) for s in services) + extra)


def plan_recreate(containers):
    """How to recreate these containers: Portainer API (tap to approve) or a compose command (approval code)."""
    infos = {c: _compose_info(c) for c in containers}
    projects = {i["project"] for i in infos.values()}
    if None in projects or not projects:
        missing = [c for c, i in infos.items() if not i["project"]]
        return None, f"{', '.join(missing)} wasn't started with Docker Compose, so it can't be recreated automatically"
    if len(projects) > 1:
        return None, "those containers belong to different stacks; recreate them one stack at a time"
    project = projects.pop()
    stack = portainer_stack(project)
    if stack:
        return {"kind": "portainer", "stack_id": stack["Id"], "label": f"redeploy stack {stack['Name']} (Portainer)"}, ""
    info = next(iter(infos.values()))
    if not info["dir"] or info["dir"].startswith("/data/compose/"):
        return None, ("this stack is managed by Portainer; set PORTAINER_URL and PORTAINER_API_KEY to redeploy it "
                      "automatically, or redeploy it in Portainer")
    services = [i["service"] for i in infos.values()]
    script = "set -e\necho 'Recreating " + ", ".join(services) + "'\n" + _compose_cmd(info, services)
    return {"kind": "command", "script": script}, ""


# ---- image history (for rollbacks and for the AI: "this broke right after an update")
_img_lock = threading.Lock()


def _img_file():
    return os.path.join(core.DATA_DIR, "image-history.json")


def image_history():
    return read_json(_img_file(), {}) or {}


def record_images():
    try:
        conts = core.list_containers()
    except Exception:  # noqa: BLE001
        return
    with _img_lock:
        h = image_history()
        now = time.time()
        for c in conts:
            iid = c.get("image_id")
            if not iid:
                continue
            hist = h.setdefault(c["name"], [])
            if not hist or hist[-1]["id"] != iid:
                hist.append({"id": iid, "ref": c.get("image"), "since": now})
                h[c["name"]] = hist[-5:]
        atomic_write_json(_img_file(), h)


def image_history_lines(names):
    h = image_history()
    out = []
    for n in names:
        hist = h.get(n) or []
        if len(hist) < 2:
            continue
        cur, prev = hist[-1], hist[-2]
        age = (time.time() - cur["since"]) / 3600
        out.append(f"{n}: image changed {age:.1f} hours ago from {prev['id'][:19]} to {cur['id'][:19]} ({cur['ref']}). "
                   f"A rollback to the previous image is possible if it still exists (FIX: rollback {n}).")
    return out


def plan_rollback(container):
    hist = image_history().get(container) or []
    if len(hist) < 2:
        return None, "no earlier image is recorded for this container"
    prev = hist[-2]
    info = _compose_info(container)
    ref = info["image"] or prev["ref"]
    check = (f"set -e\nOLD={shlex.quote(prev['id'])}\n"
             f"if ! docker image inspect \"$OLD\" >/dev/null 2>&1; then\n"
             f"  echo 'The previous image is no longer on this server (probably removed by an update cleanup). "
             f"Rollback is not possible.'; exit 1\nfi\n"
             f"echo 'Tagging the previous image as {ref}'\ndocker tag \"$OLD\" {shlex.quote(ref)}\n")
    tail = ("\necho 'Rolled back. If an auto-updater (e.g. Watchtower) runs, it may update it again: pin the image "
            "tag or exclude this container from auto-updates.'")
    if portainer_stack(info["project"]) or (info["dir"] or "").startswith("/data/compose/"):
        return {"kind": "command", "script": check + "echo 'Now redeploy the stack in Portainer (without pulling).'"
                + tail}, ""
    if not info["project"] or not info["dir"]:
        return {"kind": "command", "script": check + f"echo 'Recreate {container} from your own setup to use it.'"
                + tail}, ""
    return {"kind": "command", "script": check + _compose_cmd(info, [info["service"]]) + tail}, ""


def plan_special(action, containers):
    """recreate/rollback -> (plan, reason). plan kind: 'portainer' (tap) or 'command' (approval code)."""
    try:
        if action == "recreate":
            return plan_recreate(containers)
        if action == "rollback":
            return plan_rollback(containers[0])
    except Exception as e:  # noqa: BLE001
        return None, f"couldn't plan it: {e}"
    return None, "unknown action"


# ======================================================================== Home Assistant via MQTT discovery
MQTT_HOST = env("MQTT_HOST", "")
MQTT_PORT = env_int("MQTT_PORT", 1883)
MQTT_USER, MQTT_PASS = env("MQTT_USER", ""), env("MQTT_PASS", "")
MQTT_PREFIX = env("MQTT_DISCOVERY_PREFIX", "homeassistant")
MQTT_ALLOW_APPROVE = env_bool("MQTT_ALLOW_APPROVE", False)
MQTT_TLS = env_bool("MQTT_TLS", False)
MQTT_CA_FILE = env("MQTT_CA_FILE", "")  # path inside the container; empty = the system's trusted CAs


def _node():
    return "homelab_ai_doctor_" + re.sub(r"[^a-z0-9_]", "_", core.SERVER_NAME.lower())


def pending_approvals():
    """Container fixes waiting for approval, newest first: (rid, idx or None, proposal)."""
    out = []
    for f in sorted(glob.glob(os.path.join(core.REPORT_DIR, "*.json")), key=os.path.getmtime, reverse=True)[:50]:
        rec = read_json(f)
        if not rec:
            continue
        cands = [(None, rec.get("fix"))] + [(i, t.get("proposal")) for i, t in enumerate(rec.get("thread", []))]
        for idx, p in cands:
            if p and p.get("status") == "pending" and core.now_local() < datetime.fromisoformat(p["expires"]):
                out.append((rec["id"], idx, p))
    return out


def ha_state():
    with _open_lock:
        open_items = list(OPEN.values())
    reports = sorted(glob.glob(os.path.join(core.REPORT_DIR, "*.json")), key=os.path.getmtime)
    last = {}
    if reports:
        last = read_json(reports[-1], {}) or {}
    try:
        st = core.updates_status() or {}
    except Exception:  # noqa: BLE001
        st = {}
    gl = getattr(core, "_gluetun_state", {}) or {}
    problem = bool(open_items) or bool(gl.get("diag_sig")) or any(core.still_ongoing(k) for k in list(core._ongoing))
    return {
        "problem": "ON" if problem else "OFF",
        "open_problems": [i["title"] for i in open_items],
        "last_title": last.get("title", ""), "last_summary": (last.get("summary") or "")[:250],
        "last_url": f"{core.REPORT_BASE_URL}/r/{last['id']}" if last else "",
        "spend_today": round(core.spent_today(), 3),
        "updates_pending": len(st.get("packages") or []), "reboot_required": bool(st.get("reboot")),
        "pending_approvals": len(pending_approvals()),
    }


def mqtt_discovery():
    node, base = _node(), f"homelab-ai-doctor/{_node()}"
    dev = {"identifiers": [node], "name": f"HomeLab AI Doctor ({core.SERVER_NAME})", "manufacturer": "HomeLab AI Doctor"}
    common = {"state_topic": f"{base}/state", "availability_topic": f"{base}/availability", "device": dev}
    ents = [
        ("binary_sensor", "problem", {"name": "Problem", "device_class": "problem", "value_template": "{{ value_json.problem }}",
                                      "json_attributes_topic": f"{base}/state"}),
        ("sensor", "last_report", {"name": "Last report", "value_template": "{{ value_json.last_summary[:250] }}",
                                   "icon": "mdi:stethoscope"}),
        ("sensor", "spend_today", {"name": "AI spend today", "unit_of_measurement": "USD", "device_class": "monetary",
                                   "value_template": "{{ value_json.spend_today }}"}),
        ("sensor", "updates_pending", {"name": "System updates pending", "value_template": "{{ value_json.updates_pending }}",
                                       "icon": "mdi:package-up"}),
        ("sensor", "pending_approvals", {"name": "Fixes waiting for approval", "icon": "mdi:check-decagram",
                                         "value_template": "{{ value_json.pending_approvals }}"}),
        ("button", "run_check", {"name": "Run health check", "command_topic": f"{base}/cmd/run_check", "icon": "mdi:play"}),
    ]
    if MQTT_ALLOW_APPROVE:
        ents.append(("button", "approve_latest", {"name": "Approve latest container fix", "icon": "mdi:check",
                                                  "command_topic": f"{base}/cmd/approve_latest"}))
    out = []
    for comp, obj, cfg in ents:
        payload = {**common, **cfg, "unique_id": f"{node}_{obj}", "object_id": f"{node}_{obj}"}
        if comp == "button":
            payload.pop("state_topic")
        out.append((f"{MQTT_PREFIX}/{comp}/{node}/{obj}/config", payload))
    return out


def mqtt_command(cmd):
    if cmd == "run_check":
        threading.Thread(target=core.run_daily, daemon=True).start()
    elif cmd == "approve_latest" and MQTT_ALLOW_APPROVE:
        for rid, idx, p in pending_approvals():
            # only container restarts and Portainer redeploys; commands, updates and reboots need the report page
            if p.get("kind") in (None, "portainer"):
                if idx is None:
                    threading.Thread(target=core.execute_fix, args=(rid, p["nonce"]), daemon=True).start()
                else:
                    threading.Thread(target=core.approve_step, args=(rid, idx, p["nonce"], ""), daemon=True).start()
                log.info("MQTT approved fix on report %s", rid)
                return
        log.info("MQTT approve: nothing safe to approve (commands, updates and reboots need the report page)")


def mqtt_loop():
    if not MQTT_HOST:
        return
    try:
        import paho.mqtt.client as mqtt
    except ImportError:
        log.error("MQTT_HOST is set but paho-mqtt isn't installed")
        return
    base = f"homelab-ai-doctor/{_node()}"
    client = mqtt.Client(callback_api_version=mqtt.CallbackAPIVersion.VERSION2, client_id=_node())
    if MQTT_USER:
        client.username_pw_set(MQTT_USER, MQTT_PASS)
    if MQTT_TLS:
        client.tls_set(ca_certs=MQTT_CA_FILE or None)
    elif MQTT_ALLOW_APPROVE or MQTT_USER:
        exposed = " and ".join(w for w, on in (("your MQTT password", MQTT_USER), ("approve button presses",
                                                                                   MQTT_ALLOW_APPROVE)) if on)
        log.warning("MQTT is unencrypted (MQTT_TLS=false), so %s can be read by anyone watching your network. "
                    "Set MQTT_TLS=true with your broker's TLS port (usually 8883).", exposed)
    client.will_set(f"{base}/availability", "offline", retain=True)

    def on_connect(c, userdata, flags, reason, props=None):
        for topic, payload in mqtt_discovery():
            c.publish(topic, json.dumps(payload), retain=True)
        c.publish(f"{base}/availability", "online", retain=True)
        c.subscribe(f"{base}/cmd/#")
        log.info("MQTT connected to %s; Home Assistant entities published", MQTT_HOST)

    def on_message(c, userdata, msg):
        mqtt_command(msg.topic.rsplit("/", 1)[-1])

    client.on_connect = on_connect
    client.on_message = on_message
    client.connect_async(MQTT_HOST, MQTT_PORT, keepalive=60)
    client.loop_start()
    while True:
        try:
            client.publish(f"{base}/state", json.dumps(ha_state()), retain=True)
        except Exception:  # noqa: BLE001
            log.exception("MQTT state publish failed")
        time.sleep(60)


# ======================================================================== start
def portainer_warning():
    """Logged once at startup: a Portainer key can do far more than the socket proxies allow."""
    if PORTAINER_API_KEY:
        log.warning("PORTAINER_API_KEY is set. It carries ALL the rights of its Portainer user; an admin key is "
                    "effectively root on this host and bypasses the socket proxies. Use a dedicated non-admin "
                    "Portainer user limited to the stacks you want redeployed, or remove the key.")


def start(app_module):
    global core
    core = app_module
    portainer_warning()
    if TG_TOKEN and str(TG_CHAT).startswith("-") and not TG_USERS:
        log.warning("TELEGRAM_CHAT_ID is a group but TELEGRAM_USER_IDS is empty, so messages from the group are "
                    "ignored. List the user ids allowed to chat with Claude and approve fixes.")
    if ARR_INSTANCES:
        register("arr", 300, check_arr)
    if SCRUTINY_URL:
        register("scrutiny", 3600, check_scrutiny)
    if DNS_SERVERS:
        register("dns", 120, check_dns)
    if BACKUP_PATHS:
        register("backups", 3600, check_backups)
    if NUT_HOST:
        register("ups", 30, check_ups)
    if SPEEDTEST_URL and SPEEDTEST_TOKEN:
        register("speedtest", 1800, check_speedtest)
    if TAILSCALE_API_KEY and TAILSCALE_DEVICES:
        register("tailscale", 300, check_tailscale)
    if PVE_URL and PVE_TOKEN:
        register("proxmox", 300, check_proxmox)
    if TRUENAS_URL and TRUENAS_API_KEY:
        register("truenas", 300, check_truenas)
    if UNRAID_URL and UNRAID_API_KEY:
        register("unraid", 300, check_unraid)
    register("image-history", 600, record_images)
    for target in (checks_loop, telegram_loop, mqtt_loop):
        threading.Thread(target=target, daemon=True).start()
    enabled = [n for n, on in (("Apprise", APPRISE_URLS), ("Telegram", TG_TOKEN and TG_CHAT), ("MQTT", MQTT_HOST),
                               ("media guard", MEDIA_SERVERS), ("Portainer", PORTAINER_URL)) if on]
    if enabled:
        log.info("Integrations on: %s", ", ".join(enabled))
