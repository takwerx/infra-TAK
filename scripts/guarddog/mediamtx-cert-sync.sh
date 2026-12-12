#!/bin/bash
# Guard Dog: send the MediaMTX stream cert from Caddy to the remote MediaMTX host (daily timer).
# Installed only on a box with a remote MediaMTX and a domain (the MediaMTX deploy).
# The console fills in the domain and where to send it. This script finds the cert and
# key itself, in Caddy's store, so it sends nothing else (ops #645 W2 part 2b).
set -u
DOMAIN="MTX_DOMAIN_PLACEHOLDER"
REMOTE_HOST="MTX_HOST_PLACEHOLDER"
REMOTE_USER="MTX_USER_PLACEHOLDER"
PORT="MTX_PORT_PLACEHOLDER"
SSH_KEY="MTX_KEYFILE_PLACEHOLDER"
STORE=/var/lib/caddy/.local/share/caddy/certificates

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

SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=20)
if [ -n "$SSH_KEY" ] && [ -f "$SSH_KEY" ] && [ ! -L "$SSH_KEY" ]; then
    SSH_OPTS+=(-i "$SSH_KEY")
fi

# ops #2118: every step used to run as the SSH user, and the SSH user is not always root
# (a cloud image's sudo user). /etc/mediamtx/certs is root's, so a bare scp into it, the
# chown and the restart all failed for that user, and the errors were thrown away. Now the
# files go into a private folder the SSH user owns, and one root step (root itself, or
# `sudo -n`) puts them in place. Every failure is printed, so `journalctl -u
# mediamtx-cert-sync` shows why, and the service ends in failed state instead of ok.
fail() { echo "mediamtx-cert-sync: $*" >&2; exit 1; }

STAGE=$(ssh -p "$PORT" "${SSH_OPTS[@]}" -- "$REMOTE_USER@$REMOTE_HOST" 'umask 077; mktemp -d') \
    || fail "cannot log in to $REMOTE_USER@$REMOTE_HOST:$PORT (SSH key and user)"
# The folder name comes back from the host: use it only when it is a plain absolute path.
[[ "$STAGE" =~ ^/[A-Za-z0-9._/-]+$ ]] || fail "the host gave an unexpected folder name: $STAGE"

clean() { ssh -p "$PORT" "${SSH_OPTS[@]}" -- "$REMOTE_USER@$REMOTE_HOST" "rm -rf '$STAGE'" >/dev/null 2>&1; }

scp -P "$PORT" "${SSH_OPTS[@]}" -- "$CERT" "$REMOTE_USER@$REMOTE_HOST:$STAGE/stream.crt" \
    && scp -P "$PORT" "${SSH_OPTS[@]}" -- "$KEY" "$REMOTE_USER@$REMOTE_HOST:$STAGE/stream.key" \
    || { clean; fail "could not copy the certificate to $REMOTE_HOST"; }

# The root step reads its commands from stdin: the same fixed commands for root and for sudo.
if ssh -p "$PORT" "${SSH_OPTS[@]}" -- "$REMOTE_USER@$REMOTE_HOST" \
    'S=; [ "$(id -u)" = 0 ] || S="sudo -n"; $S sh -s' <<ROOTSTEP
set -e
mv -f '$STAGE/stream.crt' /etc/mediamtx/certs/stream.crt
mv -f '$STAGE/stream.key' /etc/mediamtx/certs/stream.key
chown root:takwerx /etc/mediamtx/certs/stream.crt /etc/mediamtx/certs/stream.key && chmod 640 /etc/mediamtx/certs/stream.crt /etc/mediamtx/certs/stream.key || exit 1
if command -v restorecon >/dev/null 2>&1; then restorecon /etc/mediamtx/certs/stream.crt /etc/mediamtx/certs/stream.key || true; fi
systemctl restart mediamtx
ROOTSTEP
then
    clean
    echo "mediamtx-cert-sync: certificate for $DOMAIN sent to $REMOTE_HOST"
else
    clean
    fail "the host refused the certificate step on $REMOTE_HOST: the SSH user must be root, or have passwordless sudo (sudo -n)"
fi
