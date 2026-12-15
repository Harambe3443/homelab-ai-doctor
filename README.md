# 🩺 HomeLab AI Doctor

**An AI on-call assistant for your Docker home server.** When something breaks, it gathers the
evidence, asks Claude what went wrong, and sends a diagnosis to your phone. If a fix is safe,
you get an **Approve** button. Nothing changes on your server without your tap.

- 🔍 **Diagnoses outages automatically.** It reacts to container crashes, out-of-memory kills, crash loops,
  unhealthy healthchecks and Uptime Kuma alerts, and reads logs, Docker events, disk, RAM, temperatures and the kernel log.
- ✅ **One-tap fixes.** Restart or start containers, in the right order, after you approve.
- 💬 **Talk back.** Reply on any report ("the USB drive dropped, try remounting it"). Claude re-checks
  the server and can propose a shell command, which runs only after you enter a code from your authenticator app.
- 🛡️ **VPN (gluetun) watchdog.** It catches apps stuck on a restarted gluetun's old network, a dead
  tunnel, IP leaks and a forwarded-port mismatch, and can reconnect stuck apps automatically.
- 📦 **System updates.** You get told when `apt` updates are waiting and can approve the install, then approve the reboot.
- 🌅 **Daily health check.** It only pings you when something needs attention.
- 🔌 **Works with what you already run.** Optional integrations for notification apps, Home Assistant,
  monitoring tools, *arr apps, NAS/hypervisor platforms and more (see [Integrations](#integrations)).
- 💸 **Cheap and capped.** Typically $0.10–$1 a month in API costs, with a hard daily spending limit.

> Uses the [Claude API](https://console.anthropic.com) (bring your own key). Not affiliated with Anthropic.

<!--
TODO(screenshots): add your own screenshots to docs/ and uncomment these lines.
<p>
  <img src="docs/notification.png" alt="A phone notification: jellyfin is down, with an Approve button" width="300">
  <img src="docs/report-page.png" alt="A report page with the diagnosis, the proposed fix and the conversation" width="500">
</p>
-->

---

## How it works

```
 Docker events ─┐                                   ┌─► 📱 push (Home Assistant or ntfy)
 Uptime Kuma ───┼─► gather evidence ─► Claude ─► report ─┤
 gluetun checks ┤   (logs, events,                  └─► [Approve] ─► fix runs
 daily 8 AM ────┘    disk, temps…)
```

Monitoring itself is free; it only uses the AI when something is actually wrong. A problem that
**stays** broken is diagnosed once, not every few minutes.

## Safety model

| What | How it's limited |
|---|---|
| Reading Docker | Through a **read-only** socket proxy ([wollomatic/socket-proxy](https://github.com/wollomatic/socket-proxy)): GET only, and only `/containers/json`, `/containers/{id}/json`, `/containers/{id}/logs`, `/containers/{id}/stats` and `/events`. Archive/export, exec, images, volumes, `/info` and every other method are refused |
| Restarting containers | A **second proxy** that allows only POST `/containers/{id}/start`, `stop`, `restart` and `kill`, with no reads, used only after you approve |
| Who can use the proxies | Only the doctor container (`-allowfrom`), on an internal network with no internet or LAN access |
| Approve links | Random, single-use, expire after 2 hours |
| Shell commands (optional) | You see the exact command, with warnings for destructive ones and any hidden or non-ASCII characters spelled out (such commands are refused). Needs a **6-digit code from your authenticator app**, which the **host** checks against a secret the container can't read. Each code works once, for about a minute. 5 wrong codes lock it for 1 hour. Every command is logged on the host |
| System updates / reboot (optional) | The container can only drop an empty "go" file; the host runs one fixed command |
| Secrets in logs | Passwords, tokens and API keys are stripped before anything is sent to the AI. This is **best effort**: it catches common formats, not every secret a program might print |
| Itself | It can never restart or stop its own containers |
| Report links | A report's link is unguessable, but whoever has it can approve that report's container fixes and chat with Claude on your API budget (capped by `DAILY_BUDGET_USD`). So the doctor won't start until you set `REPORT_ALLOW_FROM` (e.g. `100.64.0.0/10` for Tailscale only), unless you set `ALLOW_OPEN_REPORTS=true` on purpose. Reports expire after 14 days (`REPORT_MAX_AGE_DAYS`) |
| Untrusted log text | Logs can contain text chosen by outsiders (request paths, user agents…), and someone could try to plant instructions there. Claude is told to treat logs as evidence only. Your approval, the code and the ⚠️ warnings are the real safeguard: read proposed commands before running them |
| The container | Runs with all Linux capabilities dropped except reading files, and can't gain privileges. Socket proxies are pinned to a known version and run read-only with no capabilities |

Everything it sends to Claude is visible under **"Raw diagnostics sent to the AI"** on each report.

## Threat model: what this can do to your server

Be clear-eyed about what you're installing. In short: **it watches everything, it can restart
containers when you tap, and with the optional command runner, an approval code runs a root command.**

**Your approval is the security boundary.**
- **An approval code gives root.** Approving a command with a code runs it as root on the host. Read every
  line before you approve.
- **What the code protects, and what it doesn't.** You type the code into the doctor's page, so it passes
  through the container. Because each code works only once and only for about a minute, a code seen by a
  compromised container **can't be saved and reused later** (a fixed PIN could). But at the moment you
  approve, a compromised container could show you one command and send the host another with your fresh
  code: the host checks the code, not which command you saw. Every command the host runs is in
  `/var/log/ai-diagnoser-commands.log` (root-only), so you can check what actually ran.
- **Hidden characters.** Unicode tricks (right-to-left marks, zero-width spaces, look-alike letters) can make
  a command run differently from how it reads. Any character outside plain ASCII is shown as `⟨U+…⟩` and the
  command is refused.
- **Logs are untrusted input to the AI.** Container logs, request paths, user agents, file names and
  anything else programs print can be written by outsiders, and someone could plant text that tries to
  talk Claude into proposing a harmful fix. Claude is told to treat logs as evidence only, and risky
  commands get ⚠️ warnings, but **warnings are hints, not a safety filter**.

**What each part can do**

| Part | Access |
|---|---|
| Read proxy | GET on 5 Docker API paths: list/inspect containers, their logs and stats, events. That includes any secrets printed in any container's logs |
| Fix proxy | POST start/stop/restart/kill on any container |
| `./data` (read-write) | Reports, conversations, spend, settings state |
| `/mnt` (read-only) | Disk usage, plus file names and dates for backup checks |
| `/var/log/journal` (read-only) | The systemd journal (kernel and service messages). Nothing else in `/var/log` |
| `/var/lib/ai-diagnoser` (read-write) | Requests to the host helpers: install updates, reboot, run a code-approved command (the host checks the code) |
| `.env` keys | Whatever each key allows: your Claude API budget (capped daily), Home Assistant (a long-lived token has full control of HA), Portainer (see the warning above), Proxmox/TrueNAS/Unraid/arr/Tailscale API keys, notification tokens |

**If the doctor container itself were compromised**, an attacker could:
- read everything above: logs, the journal, `/mnt` file names, and every key in `.env`
- start, stop, restart or kill containers, request updates or a reboot, and spend your daily AI budget
- **swap the command you approve for another one**, once, using the fresh code you type (see above)
- send you convincing fake notifications

They **can't** run commands without a code you type, reuse a code later, read the authenticator secret
(it's in `/etc/ai-diagnoser` on the host, never mounted), or use Docker beyond the two proxies' allow lists, unless a Portainer admin key
is configured.

**Reduce the risk:** set `REPORT_ALLOW_FROM=100.64.0.0/10` (Tailscale only), use HTTPS via
`tailscale serve`, only install the command runner if you'll use it, give Portainer and other
integrations limited keys, keep the image pinned to a version you've reviewed, and keep your settings
private: `chmod 600 .env` and `chmod 700 data` (see Quick start step 5).

## Quick start

**Requirements:** Docker with Compose, a Claude API key, and either the
[Home Assistant companion app](https://companion.home-assistant.io/) or [ntfy](https://ntfy.sh) for notifications.
Runs on any Linux host with Docker. The optional host helpers need systemd, and the update helper
also needs an apt-based distro (Debian, Ubuntu, Raspberry Pi OS, Mint).

> **Status: early release.** So far it has been used on one Ubuntu Server 24.04 home server. Other
> distros and setups should work, since the AI is told your distro and how you manage containers
> (via `data/setup-notes.txt`), but they're less tested. Issues and PRs welcome.

1. Get the files:

```bash
git clone https://github.com/Harambe3443/homelab-ai-doctor.git
```

```bash
cd homelab-ai-doctor
```

2. Create your settings:

```bash
cp .env.example .env
```

```bash
mkdir -p data && cp setup-notes.example.txt data/setup-notes.txt
```

3. Generate a webhook token:

```bash
openssl rand -hex 16
```

4. Edit `.env`: set `ANTHROPIC_API_KEY`, `WEBHOOK_TOKEN`, `SERVER_NAME`, `REPORT_BASE_URL` (your Tailscale/VPN
   address is best, see [the tip below](#endpoints)) and either the
   `HA_*` settings or `NTFY_URL`. Keep `REPORT_ALLOW_FROM` (Tailscale only by default; add your LAN if you open
   reports on home Wi-Fi): the doctor won't start without it. Then describe your server in `data/setup-notes.txt`: what you run,
   how you manage containers (plain compose, Portainer, Unraid…), your drives and any scheduled jobs.
   The AI uses this, plus your distro (detected automatically), to write commands that fit **your** setup.

```bash
nano .env
```

5. The doctor runs as user **10001**, not root, so give it the data folder. If you'd like kernel-log checks
   (USB/disk/out-of-memory messages), also set `JOURNAL_GID` in `.env` to your `systemd-journal` group:

```bash
sudo chown -R 10001:10001 data
```

Keep your keys and reports private (`.env` holds your API keys; `data` holds reports with raw diagnostics):

```bash
chmod 600 .env
```

```bash
sudo chmod 700 data
```

After this, edit your notes with `sudo nano data/setup-notes.txt`. Nothing in `data` is part of the repo, so
`git pull` never needs to look inside it.

```bash
getent group systemd-journal | cut -d: -f3
```

6. Start it. The compose file uses the prebuilt image, **pinned to a version tag** (e.g.
   `ghcr.io/harambe3443/homelab-ai-doctor:v2.0.1`). Keep it pinned rather than using `:latest`, especially if
   you run Watchtower or another auto-updater: a tool that can restart your containers and run approved
   commands shouldn't update itself unreviewed. Upgrade by changing the tag after reading the
   [CHANGELOG](CHANGELOG.md). To build from source instead, switch it to `build: .`:

```bash
docker compose up -d
```

7. Check that it started:

```bash
docker logs homelab-ai-doctor
```

8. Try a health check (replace `YOURTOKEN`). It prints a link to the report:

```bash
curl -H "Authorization: Bearer YOURTOKEN" "http://localhost:8765/run?mode=daily&notify=false"
```

### Uptime Kuma (optional)

**Settings → Notifications → Setup Notification → Webhook**
- Post URL: `http://SERVER_IP:8765/kuma`
- Request Body: *Preset – application/json*
- Additional Headers (preferred: keeps the token out of URLs and logs):
  ```json
  {"Authorization": "Bearer YOURTOKEN"}
  ```
  Or, if your tool can't send headers, put it in the URL instead: `http://SERVER_IP:8765/kuma?token=YOURTOKEN`.

Monitors are matched to containers by name, or by port. Use `MONITOR_MAP` in `.env` for ones that don't match.

## Optional host helpers

These add features that need the host, not just Docker. Each is a small, readable script you can
inspect first, and each has an `--uninstall` option.

| Script | Adds |
|---|---|
| `sudo bash host/install-updater.sh` | Update alerts with Approve to install, then Approve to reboot (apt-based distros) |
| `sudo bash host/install-command-runner.sh` | Claude-proposed shell commands, run after you enter a code from your authenticator app (Google Authenticator, Aegis, 2FAS, 1Password…). The installer shows a QR code to scan (`sudo apt install qrencode` first, or type the key it prints) |

## Integrations

All optional and **off until you add their settings** to `.env` (each is documented there). Every
watcher uses the same rules: confirm a problem before alerting, diagnose it **once**, remind after
12 hours, and tell you when it clears.

**Get notified your way**

| Integration | What you get |
|---|---|
| [Apprise](https://github.com/caronc/apprise/wiki) | Discord, Slack, Gotify, Pushover, email, Matrix, Signal… 100+ services, with report and Approve links |
| Telegram bot | Alerts with buttons. **Reply to an alert to talk to Claude**; `/status` and `/check` commands. In a group chat, set `TELEGRAM_USER_IDS` so only you can talk to Claude on your budget |
| Home Assistant (MQTT discovery) | Entities appear automatically: problem sensor, last report, AI spend, pending updates/approvals, a "Run health check" button and optionally "Approve latest container fix". Use `MQTT_TLS=true` if your broker supports it |

**Feed it alerts from other tools:** `POST /alert?source=NAME` with the `Authorization: Bearer` header (or `?token=`) accepts Grafana and Prometheus
Alertmanager payloads, Netdata, Beszel, Healthchecks.io and generic JSON. Firing alerts get diagnosed,
and resolved alerts close the problem.

**Watch more things**

| Integration | Catches |
|---|---|
| Sonarr, Radarr, Prowlarr, Lidarr, Readarr | Their own health checks: indexers down, download client unreachable, missing root folders… |
| Scrutiny | Drives failing SMART, before they die |
| Any DNS server | Pi-hole, AdGuard Home, Unbound or your router not answering lookups |
| Backups (any tool) | No new backup files within the expected time (restic, Borg, Kopia, Duplicati, rsync…) |
| UPS via NUT | Power outage and low battery, with a one-code clean shutdown |
| Speedtest Tracker | Internet slower than you expect, several tests in a row |
| Tailscale | Chosen devices dropping off your tailnet |
| Proxmox VE | Offline nodes, full or inactive storage, degraded ZFS, start-on-boot VMs/CTs that are down |
| TrueNAS | Unhealthy pools and critical alerts |
| Unraid 7.2+ | Disabled or failing array disks |

**Safer and smarter fixes**

| Feature | What it does |
|---|---|
| Don't interrupt viewers | Approved restarts of Jellyfin, Emby or Plex wait until nobody is watching |
| Recreate a stack | For containers stuck after their network container was recreated: one-tap Portainer redeploy, or a code-approved `docker compose` command for plain compose, Dockge, Komodo and similar |

> ⚠️ **Portainer API keys carry that Portainer user's full rights.** An admin key is effectively root on
> the host and goes around the socket proxies entirely. If you set `PORTAINER_API_KEY`, create a dedicated
> **non-admin** Portainer user with access to only the stacks you want redeployed, or leave it empty
> (recreates then use a code-approved `docker compose` command instead).
| Roll back an update | Remembers each container's previous image; if something breaks right after an update, Claude can offer to put the old image back (code-approved) |

## Cost

Monitoring is free. AI calls (prices per million tokens at the time of writing):

| Event | Model | Typical cost |
|---|---|---|
| Daily check | Haiku | ~0.1¢ |
| Outage diagnosis | Sonnet | ~3–8¢ (depends on how many containers you run) |
| Reply in a conversation | Sonnet | ~6¢ |

The fixed instructions are cached between calls (and, in a conversation, the original report too),
so follow-up messages and bursts of outages within a few minutes cost noticeably less. Repeated log
lines are collapsed before sending, so diagnoses stay small even during crash loops.

A quiet month is usually **$0.10–$0.30**. `DAILY_BUDGET_USD` (default $0.50) is a hard cap. When it's
reached, monitoring and auto-fixes keep running, but AI calls pause until the next day. Set a monthly
limit in the Anthropic console as well.

## Configuration

All settings are in [`.env.example`](.env.example), with comments. The most useful ones:

| Setting | What it does |
|---|---|
| `WATCH_IGNORE` | Containers you stop and start on purpose a lot |
| `PROTECTED_CONTAINERS` | Containers the AI may never propose touching |
| `GLUETUN_AUTO_RESTART_DEPENDENTS` | Reconnect apps to gluetun automatically after it restarts |
| `NOTIFY_DAILY_WHEN_OK` | Get a daily "all good" message too |
| `WATCH_MOUNTS` | Drives to watch for "full" or "not mounted" (must be under `/mnt`) |

## Endpoints

These need your `WEBHOOK_TOKEN`, sent as `Authorization: Bearer YOURTOKEN` (preferred) or `?token=YOURTOKEN`.

| Path | |
|---|---|
| `POST /kuma` | Uptime Kuma webhook |
| `GET /run?mode=daily` | Run the daily check now |
| `GET /run?mode=incident&target=NAME` | Diagnose a container now |
| `GET /gluetun` | Gluetun status, without using AI |
| `GET /status` | Open problems, pending updates and today's AI spend |
| `POST /alert?source=NAME` | Alerts from Grafana, Alertmanager, Netdata, Beszel, Healthchecks… |
| `GET /r/<id>` | A report page. No token: protected instead by `REPORT_ALLOW_FROM` and an unguessable link |

**Don't expose port 8765 to the internet.** Use your LAN, or a VPN such as Tailscale or WireGuard, to reach reports from your phone.

> **Lock report pages to your VPN (recommended: `REPORT_ALLOW_FROM=100.64.0.0/10`).** That allows all
> Tailscale addresses and nothing else, so only your own devices can open reports, approve fixes or chat.
> The doctor won't start with `REPORT_ALLOW_FROM` empty. If you really want report pages open to everyone who
> can reach the port, set `ALLOW_OPEN_REPORTS=true`; code-approved commands then stay off unless `BIND_IP` is set.
>
> **Your firewall doesn't protect this port.** Ports published by Docker skip UFW/iptables rules on the
> host, so "deny 8765" in UFW does nothing. Use `REPORT_ALLOW_FROM` / `BIND_IP` instead.
>
> **The page is plain HTTP.** Your approval code travels unencrypted unless you reach the page over a VPN (Tailscale
> and WireGuard encrypt traffic) or HTTPS. For HTTPS with no certificates to manage, use `tailscale serve`:
> run `sudo tailscale serve --bg 8765` on the server and set `REPORT_BASE_URL=https://SERVER.TAILNET.ts.net`.
> Tailscale then connects to the doctor from the server itself, so set `BIND_IP=127.0.0.1` so that it's the
> *only* way in. Those connections reach the doctor from its Docker network's **gateway** address, so allow
> exactly that one address (`/32`), not all of Docker's ranges: every other container on the host would
> match those. Start the doctor once, then look up the gateway (the network is named after the folder,
> `homelab-ai-doctor_default` by default):
>
> ```bash
> docker network inspect homelab-ai-doctor_default -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}'
> ```
>
> and set e.g. `REPORT_ALLOW_FROM=172.18.0.1/32`. The address stays the same until the network is removed
> (`docker compose down`). If pages later say "Not allowed", the doctor's log shows the address it blocked.
> You can also set `BIND_IP` to the server's
> Tailscale IP so the port only listens there, but then Docker must start after Tailscale at boot, or the
> container fails to start (`REPORT_ALLOW_FROM` doesn't have that problem).
>
> **Tip: use your VPN address for `REPORT_BASE_URL`.** If you use Tailscale (or another VPN), set
> `REPORT_BASE_URL` to the server's Tailscale IP (`tailscale ip -4`, e.g. `http://100.x.y.z:8765`) or
> MagicDNS name instead of its LAN IP. Links in notifications then open from anywhere, on Wi-Fi or cellular,
> and the page isn't reachable by everyone else on your home network.
>
> **If report links don't open on your phone but `curl http://SERVER_IP:8765/health` works on the server**,
> your phone is probably sending local traffic through the VPN (an exit node, or another device sharing your
> home subnet), or a firewall on the server only allows VPN traffic. Using the VPN address avoids both.

## Upgrade notes

### Upgrading to v2.0.0
1. **`REPORT_ALLOW_FROM` is required.** The doctor won't start with it empty (set `ALLOW_OPEN_REPORTS=true`
   to allow everyone on purpose). Add your LAN if you open reports on home Wi-Fi, e.g.
   `REPORT_ALLOW_FROM=100.64.0.0/10,192.168.1.0/24`.
2. **`WEBHOOK_TOKEN` must be at least 20 characters.** If yours is shorter, make a new one with
   `openssl rand -hex 16` and update Uptime Kuma and anything else that calls the doctor.
3. **The command runner uses an authenticator app instead of a PIN.** Re-run
   `sudo bash host/install-command-runner.sh` and scan the QR code (or type the key). Your old PIN stops
   working. Also re-run `host/install-updater.sh` if you use it.
4. **Only the journal is mounted from `/var/log`**, as `/var/log/journal`. No systemd journal? Mount
   `/var/log:/host/var/log:ro` instead (see the comment in `docker-compose.yml`).
5. **Certificates are now checked** for Proxmox, TrueNAS, Unraid and Portainer (`*_VERIFY_TLS=true`). With a
   self-signed certificate, set that service's `*_VERIFY_TLS=false`; the log says which one failed.
6. **Telegram group chats** need `TELEGRAM_USER_IDS`, or messages from the group are ignored.
7. **Report links expire after 14 days** (`REPORT_MAX_AGE_DAYS`).
8. Pin the new image: `ghcr.io/harambe3443/homelab-ai-doctor:v2.0.0`.

### Upgrading to v1.0.0 from an earlier build
1. **The container no longer runs as root.** It runs as UID/GID 10001 with a read-only root filesystem.
   Give it your data folder (in the folder with `docker-compose.yml`): `sudo chown -R 10001:10001 data`.
   If you skip this, it stops at startup and prints that command.
2. **Re-run any host helpers you installed** (`host/install-updater.sh`, `host/install-command-runner.sh`).
   They create a group with GID 10001 and make the request folder group-writable (2770) and the status
   folder group-readable (2750). Your PIN and settings are kept.
3. **Set `REPORT_ALLOW_FROM`** (e.g. `100.64.0.0/10`). With the command runner installed and no network
   restriction, PIN commands are now refused.
4. **Kernel-log checks need `JOURNAL_GID`** (see Quick start step 5), since a non-root user can't read the
   journal otherwise.
5. **The socket proxies changed** to `wollomatic/socket-proxy`. `docker compose pull && docker compose up -d`
   replaces them; nothing to configure unless you want them unprivileged (`SOCKET_PROXY_USER`).
6. **Pin the image to a version tag** (the newest, e.g. `:v2.0.0`) instead of `:latest`.

## Development

```bash
pip install -r requirements.txt
```

```bash
for t in tests/test_*.py; do python -I "$t" || exit 1; done
```

The tests use fake Docker, Home Assistant and Claude endpoints, so they need no API key and no Docker.

## Security

Found a vulnerability? Please report it privately, see [SECURITY.md](SECURITY.md). Changes are listed in
[CHANGELOG.md](CHANGELOG.md).

## Disclaimer

AI diagnoses can be wrong. Read proposed fixes and commands before approving them, especially the
ones flagged with ⚠️. You are responsible for what runs on your server. Provided as is, under the MIT license.
