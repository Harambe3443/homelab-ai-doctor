#!/bin/bash
# Installs the host side of "approve-to-update" for HomeLab AI Doctor.
# Supports apt-based systems (Debian, Ubuntu, Raspberry Pi OS, Mint) with systemd.
#
#  - A daily root timer runs `apt-get update` and writes the list of available
#    updates to /var/lib/ai-diagnoser/status (the diagnoser can only read it).
#  - When you tap Approve, the diagnoser drops an EMPTY file in
#    /var/lib/ai-diagnoser/requests. A systemd path unit sees it and runs ONE
#    fixed command: the standard apt upgrade (or a reboot). The file's contents
#    are ignored, so the container can't pass commands or package names.
#
# Run with: sudo bash host/install-updater.sh
# Remove with: sudo bash host/install-updater.sh --uninstall
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run with sudo: sudo bash $0"
    exit 1
fi

if [ "${1:-}" != "--uninstall" ] && ! command -v apt-get >/dev/null; then
    echo "This helper only supports apt-based systems (Debian, Ubuntu, Raspberry Pi OS, Linux Mint...)."
    echo "Your system doesn't have apt-get, so nothing was installed."
    exit 1
fi
if [ "${1:-}" != "--uninstall" ] && ! command -v systemctl >/dev/null; then
    echo "This helper needs systemd. Nothing was installed."
    exit 1
fi

BASE=/var/lib/ai-diagnoser
UNITS="ai-diag-update-check.timer ai-diag-update-apply.path ai-diag-reboot.path"

if [ "${1:-}" = "--uninstall" ]; then
    systemctl disable --now $UNITS 2>/dev/null || true
    rm -f /etc/systemd/system/ai-diag-update-check.{service,timer} \
          /etc/systemd/system/ai-diag-update-apply.{service,path} \
          /etc/systemd/system/ai-diag-reboot.{service,path} \
          /usr/local/sbin/ai-diag-update-check /usr/local/sbin/ai-diag-update-apply /usr/local/sbin/ai-diag-reboot
    systemctl daemon-reload
    echo "Removed. ($BASE was left in place; delete it with: sudo rm -r $BASE)"
    exit 0
fi

# The doctor container runs as UID/GID 10001 (not root). Give that GID access to the request and
# status folders: requests group-writable (setgid, so new files keep the group), status group-readable.
DOCTOR_GID=10001
if ! getent group "$DOCTOR_GID" >/dev/null; then
    groupadd --system --gid "$DOCTOR_GID" ai-doctor
fi
install -d -m 755 "$BASE"
install -d -m 2750 -o root -g "$DOCTOR_GID" "$BASE/status"
install -d -m 2770 -o root -g "$DOCTOR_GID" "$BASE/requests"
chown root:"$DOCTOR_GID" "$BASE/status" "$BASE/requests"   # also fixes folders from older installs
chmod 2750 "$BASE/status"
chmod 2770 "$BASE/requests"

# ------------------------------------------------------------------ scripts
cat > /usr/local/sbin/ai-diag-update-check <<'EOF'
#!/bin/bash
# Refresh package lists and record what can be upgraded. Changes nothing installed.
S=/var/lib/ai-diagnoser/status
export DEBIAN_FRONTEND=noninteractive
apt-get -o DPkg::Lock::Timeout=300 update -qq >/dev/null 2>"$S/check-errors.txt"
apt list --upgradable 2>/dev/null | grep -v '^Listing' > "$S/upgradable.tmp"
mv "$S/upgradable.tmp" "$S/upgradable.txt"
if [ -f /var/run/reboot-required ]; then
    { echo "required"; cat /var/run/reboot-required.pkgs 2>/dev/null; } > "$S/reboot-required.txt"
else
    rm -f "$S/reboot-required.txt"
fi
date -Is > "$S/last-check.txt"
EOF

cat > /usr/local/sbin/ai-diag-update-apply <<'EOF'
#!/bin/bash
# The ONE upgrade command the diagnoser can trigger. Installs available updates
# (new dependencies allowed, nothing removed) and keeps your existing config files.
S=/var/lib/ai-diagnoser/status
R=/var/lib/ai-diagnoser/requests
# The request folder is writable by the container: clear whatever is there (even a folder),
# and stop if it cannot be cleared, so systemd does not run this again and again.
rm -rf -- "$R/upgrade"
if [ -e "$R/upgrade" ] || [ -L "$R/upgrade" ]; then echo "could not remove $R/upgrade" >&2; exit 1; fi
export DEBIAN_FRONTEND=noninteractive
start=$(date -Is)
echo "$start" > "$S/apply-running.txt"
apt-get -o DPkg::Lock::Timeout=600 update -qq > "$S/apply-log.tmp" 2>&1
apt-get -y -o DPkg::Lock::Timeout=600 \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
    --with-new-pkgs upgrade >> "$S/apply-log.tmp" 2>&1
code=$?
tail -n 80 "$S/apply-log.tmp" > "$S/apply-log.txt"
rm -f "$S/apply-log.tmp"
printf '{"started": "%s", "finished": "%s", "exit_code": %d}\n' "$start" "$(date -Is)" "$code" > "$S/apply-result.json"
rm -f "$S/apply-running.txt"
/usr/local/sbin/ai-diag-update-check
EOF

cat > /usr/local/sbin/ai-diag-reboot <<'EOF'
#!/bin/bash
# The ONE reboot command the diagnoser can trigger: reboot in 1 minute.
S=/var/lib/ai-diagnoser/status
R=/var/lib/ai-diagnoser/requests
# The request folder is writable by the container: clear whatever is there (even a folder),
# and stop if it cannot be cleared, so systemd does not run this again and again.
rm -rf -- "$R/reboot"
if [ -e "$R/reboot" ] || [ -L "$R/reboot" ]; then echo "could not remove $R/reboot" >&2; exit 1; fi
date -Is > "$S/reboot-requested.txt"
/sbin/shutdown -r +1 "Reboot approved from HomeLab AI Doctor"
EOF

chmod 755 /usr/local/sbin/ai-diag-update-check /usr/local/sbin/ai-diag-update-apply /usr/local/sbin/ai-diag-reboot

# ------------------------------------------------------------------ systemd units
cat > /etc/systemd/system/ai-diag-update-check.service <<'EOF'
[Unit]
Description=HomeLab AI Doctor: check for package updates
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ai-diag-update-check
EOF

cat > /etc/systemd/system/ai-diag-update-check.timer <<'EOF'
[Unit]
Description=HomeLab AI Doctor: daily package update check

[Timer]
OnCalendar=*-*-* 07:30
OnBootSec=10min
Persistent=true

[Install]
WantedBy=timers.target
EOF

cat > /etc/systemd/system/ai-diag-update-apply.service <<'EOF'
[Unit]
Description=HomeLab AI Doctor: install approved package updates

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ai-diag-update-apply
TimeoutStartSec=2h
EOF

cat > /etc/systemd/system/ai-diag-update-apply.path <<'EOF'
[Unit]
Description=HomeLab AI Doctor: watch for an approved update request

[Path]
PathExists=/var/lib/ai-diagnoser/requests/upgrade
Unit=ai-diag-update-apply.service

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/ai-diag-reboot.service <<'EOF'
[Unit]
Description=HomeLab AI Doctor: approved reboot

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ai-diag-reboot
EOF

cat > /etc/systemd/system/ai-diag-reboot.path <<'EOF'
[Unit]
Description=HomeLab AI Doctor: watch for an approved reboot request

[Path]
PathExists=/var/lib/ai-diagnoser/requests/reboot
Unit=ai-diag-reboot.service

[Install]
WantedBy=multi-user.target
EOF

# Clear any stale requests before arming the watchers
rm -rf -- "$BASE/requests/upgrade" "$BASE/requests/reboot"

systemctl daemon-reload
systemctl enable --now $UNITS
echo "Running the first update check (can take a minute)..."
systemctl start ai-diag-update-check.service
echo
echo "Installed. Updates available right now: $(grep -c . "$BASE/status/upgradable.txt" || true)"
[ -f "$BASE/status/reboot-required.txt" ] && echo "A reboot is currently required."
exit 0
