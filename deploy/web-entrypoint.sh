#!/bin/sh
# Only the host's Docker gateway can provide the verified client address. Discover it rather
# than trusting every private subnet or assuming the host uses Docker's default address pool.
set -eu
umask 077
if [ "${CONFIGGUARD_OFFLINE:-false}" = true ]; then
    # The local workspace has no reverse proxy. Ignore incoming real-IP headers.
    : > /tmp/real-ip.conf
    exec nginx -g 'daemon off;'
fi
gateway="$(ip -4 route show default | awk '$1 == "default" && $2 == "via" { print $3; exit }')"
case "$gateway" in
    ''|*[!0-9.]*) echo 'Cannot determine the web network gateway' >&2; exit 1 ;;
esac
printf 'set_real_ip_from %s;\n' "$gateway" > /tmp/real-ip.conf
exec nginx -g 'daemon off;'
