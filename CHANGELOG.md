# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- The setup notes example moved from `data/setup-notes.example.txt` to `setup-notes.example.txt`, and all
  of `data/` is now ignored by git. With `data` locked to the doctor's user (`chmod 700`), `git pull` failed
  on that one tracked file.

## [2.0.1] - 2026-12-13

### Fixed
- **Outage diagnoses and conversation replies failed with Claude Sonnet 5.5** (400: tool_choice "tool" and
  "any" are not supported for this model). Answers now use structured outputs (a JSON schema in
  `output_config`), which Sonnet 5.5 and Haiku 5.5 both support. Daily checks on Haiku were not affected.
  If an answer still isn't valid JSON, it is read as text instead of failing.
- A malformed request (for example HTTPS sent to the HTTP port) crashed the request logger and got no
  answer; it now gets a 400.

## [2.0.0] - 2026-12-13

Breaking changes to setup; read the README's **Upgrade notes** before updating.

### Security
- **One-time approval codes instead of a PIN.** The command runner now checks a 6-digit code from an
  authenticator app (TOTP), verified on the host. Each code works once and only for about a minute, so a
  code seen by a compromised container can't be reused later. The threat model explains what the code
  doesn't protect: a compromised container could still swap the command at the moment you approve.
- **Report pages need an allow list.** The doctor refuses to start with `REPORT_ALLOW_FROM` empty unless
  `ALLOW_OPEN_REPORTS=true` is set on purpose. Report pages, approve buttons and chat stop working after
  14 days (`REPORT_MAX_AGE_DAYS`).
- **Hidden characters:** proposed commands containing anything but plain ASCII (bidi controls, zero-width
  spaces, look-alike letters) are shown with each character spelled out as `⟨U+…⟩` and refused.
- **Safer host runners:** request files are read without following links or blocking, must be regular files
  under 64 KB, and directories or other odd entries are removed so systemd can't loop on them (a folder named
  `reboot` could cause a reboot loop). The command log is root-only from creation (`umask 077`).
- **Minimum webhook token length** of 20 characters, checked at startup.
- **Connection cap:** at most `MAX_CONNECTIONS` (default 50) connections at once; extra ones are closed.
- **TLS certificates checked by default** for Proxmox, TrueNAS, Unraid and Portainer; a failed check says
  which `*_VERIFY_TLS` to set for a self-signed certificate.
- **Telegram group chats** only accept messages from `TELEGRAM_USER_IDS`.
- **MQTT TLS** (`MQTT_TLS`, `MQTT_CA_FILE`), with a warning when a password or the approve button is sent
  unencrypted.
- **Narrower mounts:** only `/var/log/journal` is mounted from `/var/log`.
- **Supply chain:** every Python package is installed with a hash check (`requirements.in` →
  `requirements.txt` via pip-compile), and the socket proxies are pinned by digest as well as tag.
- **Docs:** `tailscale serve` now allows only the doctor's Docker gateway address instead of all of
  `172.16.0.0/12`; secret redaction is described as best effort; `chmod 600 .env` and `chmod 700 data`.

### Fixed
- `/kuma` returns 400 for JSON that isn't an object instead of failing the request.
- The image pinned in `docker-compose.yml` now always matches the newest release (checked by a test).

## [1.0.1] - 2026-12-12

### Security
- **Request size limits:** a bad `Content-Length` is now refused before the body is read, and
  before any token check. A non-number gets `400 bad length`; a negative value or one over
  `MAX_BODY_BYTES` (default 1000000) gets `413 body too large`. Before, a huge value could use up
  the container's memory, a negative one tied up a thread until the client disconnected, and a
  non-number crashed the request.
- **Slow-client timeout:** a client that stalls while sending a request is dropped after 30 seconds
  instead of holding a thread.
- **Security headers on every response:** `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `X-Content-Type-Options: nosniff` and a strict `Content-Security-Policy` (no scripts or outside
  files; forms may only post back to the doctor). Report pages are unchanged.

### Added
- `MAX_BODY_BYTES` setting (in `.env.example`).

## [1.0.0] - 2026-12-12

First versioned release. Pin `ghcr.io/harambe3443/homelab-ai-doctor:v1.0.0`; see the README's
**Upgrade notes** if you ran an earlier build.

### Security
- **Safer network defaults:** with the host command runner installed and neither `BIND_IP` nor
  `REPORT_ALLOW_FROM` set, PIN-approved commands are refused and a warning is logged at startup.
  Docs explain that Docker-published ports skip UFW/iptables, that the PIN travels over plain HTTP
  without a VPN or HTTPS, and how to use `tailscale serve`.
- **Tighter Docker access:** both socket proxies are now `wollomatic/socket-proxy` with exact
  allow lists. The read proxy allows GET on only the five paths the app uses; the fix proxy allows
  only POST start/stop/restart/kill. Only the doctor container can connect.
- **Portainer warning:** docs and a startup warning explain that an API key carries its user's full
  rights.
- **Prompt-injection guidance:** more risky-command warnings (find -delete, base64 piped to a shell,
  inline python/perl, eval, writes to /etc, crontab edits, systemctl disable/mask, privileged or
  host-root docker run), a "Read every line" notice above the PIN box, and a Threat model section.
- **Supply chain:** GitHub Actions pinned to commit SHAs, least-privilege workflow permissions,
  provenance and SBOM on images, Dependabot, exact Python package versions, and a base image pinned
  by digest. Images are tagged `vX.Y.Z`.
- **Container hardening:** runs as non-root user 10001 with a read-only root filesystem, `/tmp` in
  memory and a process limit. Host helper folders use a GID 10001 group (requests 2770, status 2750).
- **Token handling:** fixed a crash when a token or approval nonce contained non-ASCII characters.
  The webhook token can now be sent as `Authorization: Bearer <token>`.

### Added
- `SECURITY.md` with private vulnerability reporting.
- This changelog.
- `JOURNAL_GID`, `SOCKET_PROXY_USER` settings.

### Changed
- Command results are no longer deleted by the app; the host runner removes results older than a day.
- `docker-compose.yml` pins the image to `v1.0.0` instead of `:latest`.
