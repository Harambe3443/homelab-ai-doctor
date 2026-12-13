# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/).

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
