#!/bin/bash
# Reset the infra-TAK console admin password. Run it on the server as root.
#
# Root keeps its own copy of this script (ops #1875). Use that copy when it is there:
#   sudo bash /usr/local/lib/infratak-broker/current/reset-console-password.sh
# If that file is not there (an older install), run the copy in the directory the
# console runs from (shown by: systemctl cat takwerx-console | grep WorkingDirectory):
#   cd /opt/infratak   # or your install path
#   sudo ./reset-console-password.sh
#
# Why two copies: when the console does not run as root, the console user owns the
# install directory, this file included. Root should run only files that root owns.
# The copy under /usr/local/lib/infratak-broker belongs to root; root took it from
# GitHub and checked it.
#
# For the same reason this script runs nothing from the install directory as root
# (no .venv python), and it writes .config/auth.json as the console user.
set -e
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_COPY_DIR=/usr/local/lib/infratak-broker
# The system Python, never the console's .venv: as root we run nothing the console
# user can change.
PYTHON=/usr/bin/python3
# Only a caller that is NOT root may name other places (the tests do).
if [ "$(id -u)" != 0 ]; then
    ROOT_COPY_DIR="${RESET_PW_ROOT_COPY_DIR:-$ROOT_COPY_DIR}"
    PYTHON="${RESET_PW_PYTHON:-$PYTHON}"
fi
ROOT_COPY="$ROOT_COPY_DIR/current/reset-console-password.sh"
FROM_ROOT_COPY=0
case "$SELF_DIR/" in
    "$ROOT_COPY_DIR"/*) FROM_ROOT_COPY=1 ;;
esac

# The systemd unit is the authority on where the console runs, as which user, and
# which config directory it reads. Root owns the unit file.
unit_value() {
    systemctl cat takwerx-console 2>/dev/null | sed -n "s/^$1=//p" | head -1
}
UNIT_DIR=$(unit_value WorkingDirectory || true)
UNIT_USER=$(unit_value User || true)
UNIT_CONFIG_DIR=$(unit_value 'Environment=CONFIG_DIR' || true)

if [ "$FROM_ROOT_COPY" = 1 ]; then
    # Root's own copy: the install directory comes from the unit.
    if [ -z "$UNIT_DIR" ]; then
        echo "Error: the takwerx-console service was not found, so the install directory is not known."
        exit 1
    fi
    INSTALL_DIR="$UNIT_DIR"
else
    INSTALL_DIR="$SELF_DIR"
    # v10.1.24 (W7): a box can carry multiple clones (stale /root/infra-TAK next to the
    # live /opt/infratak). This script writes ITS OWN clone's .config/auth.json — run from
    # the wrong clone it reports "Password updated… Done" while changing nothing the
    # running console reads (field hit 2026-08-05: reset "succeeded", login rejected).
    # The systemd unit is the authority on where the console runs — refuse a mismatch.
    if [ -n "$UNIT_DIR" ] && [ "$UNIT_DIR" != "$INSTALL_DIR" ]; then
        echo "Error: this copy is in $INSTALL_DIR, but the console runs from $UNIT_DIR."
        echo "The console runs from $UNIT_DIR — run the copy there:"
        echo "  cd $UNIT_DIR && sudo ./reset-console-password.sh"
        exit 1
    fi
fi

CONFIG_DIR="$INSTALL_DIR/.config"
# The unit may pin the config path (Environment=CONFIG_DIR=…, written by start.sh /
# fix-console-after-pull.sh) — that value is what the console actually reads; prefer it.
if [ -n "$UNIT_CONFIG_DIR" ]; then
    CONFIG_DIR="$UNIT_CONFIG_DIR"
fi

if [ ! -d "$INSTALL_DIR/.venv" ]; then
    echo "Error: .venv not found in $INSTALL_DIR. This is not an infra-TAK install directory."
    exit 1
fi
if [ ! -x "$PYTHON" ]; then
    echo "Error: $PYTHON was not found."
    exit 1
fi

# The user the console runs as. No User= line in the unit means root.
CONSOLE_USER="${UNIT_USER:-root}"
AS_CONSOLE_USER=0
if [ "$(id -u)" = 0 ] && [ "$CONSOLE_USER" != root ]; then
    if ! id -u "$CONSOLE_USER" >/dev/null 2>&1; then
        echo "Error: the console service runs as '$CONSOLE_USER', but this box has no such user."
        exit 1
    fi
    if ! command -v runuser >/dev/null 2>&1 || ! command -v setsid >/dev/null 2>&1; then
        echo "Error: 'runuser' or 'setsid' was not found (package util-linux). They are needed to write the password file as '$CONSOLE_USER'."
        exit 1
    fi
    AS_CONSOLE_USER=1
    if [ "$FROM_ROOT_COPY" = 0 ] && [ -f "$ROOT_COPY" ] && [ ! -L "$ROOT_COPY" ]; then
        echo "Note: the console on this box runs as '$CONSOLE_USER', and that user owns this file."
        echo "      Next time run the copy that root owns:"
        echo "        sudo bash $ROOT_COPY"
    fi
fi

# ops #638: same floor as app.py CONSOLE_PASSWORD_MIN_LEN and start.sh. The console is
# root and its login page can be reached from the internet.
CONSOLE_PASSWORD_MIN_LEN=12

echo ""
echo "Reset console admin password (install: $INSTALL_DIR)"
echo "The password needs at least $CONSOLE_PASSWORD_MIN_LEN characters."
echo ""

read -rs -p "New password: " NEW_PASS
echo ""
read -rs -p "Confirm:      " NEW_PASS_CONFIRM
echo ""

if [ -z "$NEW_PASS" ]; then
    echo "Password cannot be empty."
    exit 1
fi
if [ "${#NEW_PASS}" -lt "$CONSOLE_PASSWORD_MIN_LEN" ]; then
    echo "Password must be at least $CONSOLE_PASSWORD_MIN_LEN characters."
    exit 1
fi
if [ "$NEW_PASS" != "$NEW_PASS_CONFIRM" ]; then
    echo "Passwords do not match."
    exit 1
fi

# pbkdf2:sha256 = app.py PASSWORD_HASH_METHOD (GH #137). werkzeug's default, scrypt, is
# missing from FIPS-mode OpenSSL — this script is the way out for a box stuck on one.
# The text is the one werkzeug writes and checks: pbkdf2:sha256:<rounds>$<salt>$<hex>,
# made here with hashlib alone (werkzeug lives in the console's .venv).
# ops #638: the password goes in on stdin (printf is a bash builtin, so no process ever
# carries it in argv); as an argument any local user could read it in `ps`.
PASS_HASH=$(printf '%s' "$NEW_PASS" | "$PYTHON" -I -c '
import hashlib, secrets, sys
pw = sys.stdin.buffer.read()
chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
salt = "".join(secrets.choice(chars) for _ in range(16))
rounds = 1000000
print("pbkdf2:sha256:%d$%s$%s" % (
    rounds, salt, hashlib.pbkdf2_hmac("sha256", pw, salt.encode(), rounds).hex()))
') || PASS_HASH=""
unset NEW_PASS NEW_PASS_CONFIRM
case "$PASS_HASH" in
    'pbkdf2:sha256:'*) ;;
    *) echo "Error: could not make the password hash. Nothing was changed."; exit 1 ;;
esac

# Write a new file and move it over auth.json. As the console user when the console
# does not run as root: the file then belongs to the user that must read it, and
# root never opens a path inside a directory that user controls.
# shellcheck disable=SC2016  # $1 and $d are for the inner sh
WRITE_AUTH='umask 077
d=$1
mkdir -p "$d" && chmod 700 "$d" || exit 1
rm -f "$d/.auth.json.new" || exit 1
cat > "$d/.auth.json.new" || exit 1
chmod 600 "$d/.auth.json.new" && mv -f "$d/.auth.json.new" "$d/auth.json"'
AUTH_JSON=$(printf '{\n    "password_hash": "%s",\n    "password_min_len_ok": true,\n    "created": "%s"\n}' \
    "$PASS_HASH" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')")
WRITE_RC=0
if [ "$AS_CONSOLE_USER" = 1 ]; then
    # The console user's process gets its own session and no terminal on any
    # descriptor (stdin, stdout and stderr are pipes here): it never shares the
    # terminal root types into.
    WRITE_OUT=$(printf '%s\n' "$AUTH_JSON" | setsid -w runuser -u "$CONSOLE_USER" -- \
        /bin/sh -c "$WRITE_AUTH" sh "$CONFIG_DIR" 2>&1) || WRITE_RC=$?
else
    WRITE_OUT=$(printf '%s\n' "$AUTH_JSON" | /bin/sh -c "$WRITE_AUTH" sh "$CONFIG_DIR" 2>&1) || WRITE_RC=$?
fi
unset AUTH_JSON PASS_HASH
if [ "$WRITE_RC" != 0 ]; then
    [ -z "$WRITE_OUT" ] || echo "$WRITE_OUT"
    echo "Error: could not write $CONFIG_DIR/auth.json. The password was not changed."
    exit 1
fi

echo "Password updated. Restarting console..."
systemctl restart takwerx-console 2>/dev/null || true
echo "Done. Log in at https://<this-server-ip>:5001 with the new password."
echo ""
