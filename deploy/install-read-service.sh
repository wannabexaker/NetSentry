#!/bin/sh
# Installs (or updates) NetSentry's read service for connected apps.
#
#   sudo sh deploy/install-read-service.sh [netsentry-user]
#
# Safe to run again: it sets what is missing or different and leaves the rest.
# The user NetSentry runs as is taken from netsentry.service unless given.
#
# It makes the system user netsentry-read (no home, no shell), the shared folder
# /var/lib/netsentry-read, a root-owned copy of the service in
# /usr/local/lib/netsentry, the unit, and a drop-in for netsentry.service. It
# opens no firewall port and restarts nothing but the read service itself.
set -eu

BASE=/var/lib/netsentry-read
LIB=/usr/local/lib/netsentry
UNITS=/etc/systemd/system
READER=netsentry-read
PORT=8790

say() { printf '%s\n' "$*"; }
die() { printf 'install-read-service: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run it with sudo"
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
script="$here/../tools/read-service/netsentry_read_service.py"
for f in "$script" "$here/netsentry-read.service" "$here/netsentry-read-access.conf"; do
    [ -f "$f" ] || die "$f is missing"
done
command -v tailscale >/dev/null 2>&1 || die "Tailscale is not installed; apps connect only over it"
/usr/bin/python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 11))' \
    || die "/usr/bin/python3 must be 3.11 or newer"

owner=${1:-$(systemctl show -p User --value netsentry.service 2>/dev/null || true)}
[ -n "$owner" ] || die "cannot tell which user NetSentry runs as; give it as the argument"
id -u "$owner" >/dev/null 2>&1 || die "there is no user $owner"
[ "$owner" != "$READER" ] || die "NetSentry and the read service must be different users"

# 1. The user.
getent group "$READER" >/dev/null || groupadd --system "$READER"
if ! id -u "$READER" >/dev/null 2>&1; then
    useradd --system --gid "$READER" --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin "$READER"
    say "Made the system user $READER."
fi

# 2. The folders. The parent is root's, so neither side can swap a folder for a
#    link; each side writes its own and can only read the other's. The setgid
#    bit gives new files the read service's group.
for d in "$BASE" "$BASE/export" "$BASE/inbox"; do
    [ ! -L "$d" ] || die "$d is a link; remove it first"
done
install -d -o root -g root -m 0755 "$BASE"
install -d -o "$owner" -g "$READER" -m 2750 "$BASE/export"
install -d -o "$READER" -g "$READER" -m 2750 "$BASE/inbox"

# 3. The program, the unit and the drop-in, all root's.
install -d -o root -g root -m 0755 "$LIB" "$UNITS/netsentry.service.d"
install -o root -g root -m 0644 "$script" "$LIB/netsentry_read_service.py"
install -o root -g root -m 0644 "$here/netsentry-read.service" "$UNITS/netsentry-read.service"
install -o root -g root -m 0644 "$here/netsentry-read-access.conf" \
    "$UNITS/netsentry.service.d/20-read-service.conf"

systemctl daemon-reload
systemctl enable --quiet netsentry-read.service
systemctl restart netsentry-read.service

say "The read service is installed. It listens on this machine's Tailscale address, port $PORT."
say ""
say "Still to do by hand:"
say "  1. In config.yaml, enable connected_apps with   dir: $BASE"
say "  2. sudo systemctl restart netsentry   (it gets its new group only then)"
say "  3. If a firewall on this host blocks the Tailscale interface, allow TCP $PORT on that"
say "     interface only. This script does not touch the firewall."
say "  4. /health in Telegram shows \"Connected apps: read service\"."
