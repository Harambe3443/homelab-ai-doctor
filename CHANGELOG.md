# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/).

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
