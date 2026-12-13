# Security policy

HomeLab AI Doctor can restart containers and, with the optional command runner, run root commands you
approve. Security reports are very welcome.

## Supported versions

| Version | Supported |
|---|---|
| 2.0.x (latest release) | ✅ security fixes |
| 1.0.x and older | ❌ please upgrade (see the README's upgrade notes) |

Fixes are released as a new patch version (e.g. v2.0.1). See [CHANGELOG.md](CHANGELOG.md).

## Reporting a vulnerability

**Please don't open a public issue for security problems.** Report privately through GitHub:

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability** (GitHub private vulnerability reporting).
3. Describe the problem, how to reproduce it, and the impact you expect.

Only the maintainer can see the report. You'll be credited in the changelog unless you'd rather not be.

## What to expect

This is a hobby project maintained by one person, so timelines are best effort:

- **Acknowledgement:** within 7 days.
- **Assessment and plan:** within 14 days.
- **Fix:** as soon as practical for serious issues (target: 30 days), then a release and a
  GitHub security advisory.

## Scope

In scope: the app, the Docker image, the compose file, and the host helper scripts in `host/`.
Out of scope: problems that need an already-compromised host, a leaked `WEBHOOK_TOKEN` or authenticator secret, or
settings the README warns against (for example a Portainer admin API key). See the README's
"Threat model" section for what the tool is and isn't designed to protect against.
