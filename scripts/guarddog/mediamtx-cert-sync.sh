#!/bin/bash
# Guard Dog: send the MediaMTX stream cert from Caddy to the remote MediaMTX host (daily timer).
# Installed only on a box with a remote MediaMTX and a domain (the MediaMTX deploy).
# The console fills in the domain and where to send it. This script finds the cert and
# key itself, in Caddy's store, so it sends nothing else (ops #645 W2 part 2b).
#
# ops #2206: this runs as root and sends the private key, so it only talks to the host whose
# key the console recorded when it deployed MediaMTX (/opt/tak-guarddog/mtx_known_hosts, a
# file of its own, not root's own known_hosts). A host with a different key is refused
# (StrictHostKeyChecking=yes); the script never records a key itself. A failed sync is
# written to the log and the script exits with an error, so the systemd unit shows as failed
# (systemctl --failed, and the Guard Dog diagnostics) instead of failing in silence.
set -u
DOMAIN="MTX_DOMAIN_PLACEHOLDER"
REMOTE_HOST="MTX_HOST_PLACEHOLDER"
REMOTE_USER="MTX_USER_PLACEHOLDER"
PORT="MTX_PORT_PLACEHOLDER"
SSH_KEY="MTX_KEYFILE_PLACEHOLDER"
STORE=/var/lib/caddy/.local/share/caddy/certificates
KNOWN_HOSTS=/opt/tak-guarddog/mtx_known_hosts
LOG_FILE=/var/log/takguard/mediamtx-cert-sync.log

log_msg() {
    mkdir -p /var/log/takguard 2>/dev/null
    echo "$(date -u '+%Y-%m-%d %H:%M:%S UTC') $*" >> "$LOG_FILE" 2>/dev/null
}
fail() {
    log_msg "FAILED: $*"
    echo "mediamtx-cert-sync: $*" >&2
    exit 1
}
# One line, at most 300 characters, of what ssh or scp said.
said() { printf '%s' "$1" | tr '\r\n\t' '   ' | cut -c1-300; }

# Newest issuer folder that holds both files for this domain (Caddy keeps the old
# CA's copy when it switches issuer; see _caddy_acme_cert_base in app.py).
CERT=""
KEY=""
for c in "$STORE"/*/"$DOMAIN"/"$DOMAIN".crt; do
    k="${c%.crt}.key"
    if [ -f "$c" ] && [ ! -L "$c" ] && [ -f "$k" ] && [ ! -L "$k" ]; then
        if [ -z "$CERT" ] || [ "$c" -nt "$CERT" ]; then
            CERT="$c"
            KEY="$k"
        fi
    fi
done
[ -n "$CERT" ] || exit 0

# The key the console recorded for this host. ssh-keygen names a port other than 22 as
# [host]:port, the same as ssh does.
KH_NAME="$REMOTE_HOST"
[ "$PORT" = "22" ] || KH_NAME="[$REMOTE_HOST]:$PORT"
if [ ! -s "$KNOWN_HOSTS" ] || ! ssh-keygen -F "$KH_NAME" -f "$KNOWN_HOSTS" >/dev/null 2>&1; then
    fail "no recorded host key for $REMOTE_HOST, so the stream certificate was not sent. Restart infra-TAK, or deploy MediaMTX again: the console records the key then."
fi

SSH_OPTS=(-o UserKnownHostsFile="$KNOWN_HOSTS" -o GlobalKnownHostsFile=/dev/null
          -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=20)
if [ -n "$SSH_KEY" ] && [ -f "$SSH_KEY" ] && [ ! -L "$SSH_KEY" ]; then
    SSH_OPTS+=(-i "$SSH_KEY")
fi

out=$(scp -P "$PORT" "${SSH_OPTS[@]}" -- "$CERT" "$REMOTE_USER@$REMOTE_HOST:/etc/mediamtx/certs/stream.crt" 2>&1) \
    || fail "could not copy the certificate to $REMOTE_HOST: $(said "$out")"
out=$(scp -P "$PORT" "${SSH_OPTS[@]}" -- "$KEY" "$REMOTE_USER@$REMOTE_HOST:/etc/mediamtx/certs/stream.key" 2>&1) \
    || fail "could not copy the key to $REMOTE_HOST: $(said "$out")"
out=$(ssh -p "$PORT" "${SSH_OPTS[@]}" -- "$REMOTE_USER@$REMOTE_HOST" "chown root:takwerx /etc/mediamtx/certs/stream.crt /etc/mediamtx/certs/stream.key && chmod 640 /etc/mediamtx/certs/stream.crt /etc/mediamtx/certs/stream.key && systemctl restart mediamtx" 2>&1) \
    || fail "copied to $REMOTE_HOST but could not restart MediaMTX there: $(said "$out")"
log_msg "stream certificate for $DOMAIN sent to $REMOTE_HOST"
exit 0
