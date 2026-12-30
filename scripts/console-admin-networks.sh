#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
#
# Shell way back for the console admin networks setting (ops #2975).
# Run it on the TAK host, as root or as the console user.
#
#   bash console-admin-networks.sh status   show the saved list (changes nothing)
#   bash console-admin-networks.sh off      clear the list, open the console again
#
# `off` clears `console_admin_networks` in .config/settings.json, then asks the running
# console (loopback, with the local token in .config/) to rebuild Caddy and the
# firewall rules. If the console is down, it says so and prints the one command to
# start it: the console rebuilds both at start.
#
# Environment: INSTALL_DIR (default: the folder above this script), CONFIG_DIR.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${INSTALL_DIR:-$(dirname "$HERE")}"
CONFIG_DIR="${CONFIG_DIR:-$INSTALL_DIR/.config}"
SETTINGS="$CONFIG_DIR/settings.json"
TOKEN_FILE="$CONFIG_DIR/console_admin_local.token"
RESTART_CMD="sudo systemctl restart takwerx-console"

usage() { echo "usage: $0 status|off" >&2; exit 2; }
[ $# -eq 1 ] || usage
[ -r "$SETTINGS" ] || { echo "Cannot read $SETTINGS" >&2; exit 1; }

case "$1" in
  status)
    python3 -I -c '
import json, sys
s = json.load(open(sys.argv[1]))
nets = s.get("console_admin_networks") or []
print("console_admin_networks:", ", ".join(nets) if nets else "off")
print("unconfirmed save:", "yes" if s.get("console_admin_pending") else "no")
' "$SETTINGS"
    ;;
  off)
    # Rewrite the file, keep its owner and mode (a root run must not take the file from the console).
    python3 -I -c '
import json, os, sys, tempfile
path = sys.argv[1]
st = os.stat(path)
s = json.load(open(path))
had = bool(s.pop("console_admin_networks", None))
s.pop("console_admin_pending", None)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".settings.")
with os.fdopen(fd, "w") as f:
    json.dump(s, f, indent=2)
os.chmod(tmp, st.st_mode & 0o777)
try:
    os.chown(tmp, st.st_uid, st.st_gid)
except PermissionError:
    pass
os.replace(tmp, path)
print("Cleared the admin networks list." if had else "The list was already off.")
' "$SETTINGS"
    PORT="$(python3 -I -c 'import json,sys; print(int(json.load(open(sys.argv[1])).get("console_port") or 5001))' "$SETTINGS")"
    # The token goes to curl on stdin (-K -), not on the command line: `ps` must not show it.
    # The last output line is the HTTP status. Only 200 counts as done: a 403 (token, loopback
    # or same-origin check) must not look like success.
    if [ -r "$TOKEN_FILE" ] && out="$(printf 'header = "X-Local-Token: %s"\n' "$(tr -d '[:space:]' < "$TOKEN_FILE")" \
          | curl -ksS --max-time 120 -X POST -K - -w '\n%{http_code}' \
          "https://127.0.0.1:${PORT}/api/console/admin-networks/local-reload" 2>&1)" \
       && [ "${out##*$'\n'}" = "200" ]; then
      echo "Console answered: ${out%$'\n'*}"
    else
      echo "The console did not rebuild Caddy and the firewall rules (answer: ${out:-none}). The list is cleared in settings."
      echo "Restart the console and it rebuilds both at start:"
      echo "  $RESTART_CMD"
      exit 1
    fi
    ;;
  *) usage ;;
esac
