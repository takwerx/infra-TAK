#!/bin/bash
# Guard Dog maintenance mode from the command line (ops #2276, public #1108).
# Use it when the console is stopped or unreachable, for example during an incident.
#
#   gd-maintenance.sh on <hours>      end time = now + hours (whole hours, 1-72), or <N>m for minutes
#   gd-maintenance.sh until HH:MM     end time = the next HH:MM on this box's clock (at most 72 h ahead)
#   gd-maintenance.sh off             end maintenance now
#   gd-maintenance.sh status          print the end time, if any
#
# (`--until 15:00` and `--off` work too.) While maintenance is on, Guard Dog changes nothing and
# sends no repair alerts, and the console's own CloudTAK auto-repair waits. This is the same
# switch as Guard Dog > Maintenance mode in the console: one number (the end time, epoch
# seconds) in /var/lib/takguard/maintenance. Nothing else holds state.
#
# Root only: anyone who can write the file can silence Guard Dog (same rule as gd-quiet.sh).
# Keep MAX_HOURS and the path in step with modules/guarddog_maintenance.py.
MARKER="/var/lib/takguard/maintenance"
MAX_HOURS=72

_log() {
  mkdir -p /var/log/takguard
  echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') | maintenance | $1" >> /var/log/takguard/restarts.log
  logger -t guarddog-maintenance -- "$1" 2>/dev/null
}

_usage() {
  echo "usage: gd-maintenance.sh on <hours 1-$MAX_HOURS | Nm> | until HH:MM | off | status" >&2
  exit 2
}

if [ "$(id -u)" -ne 0 ]; then
  echo "gd-maintenance.sh: must run as root (sudo)" >&2
  exit 1
fi

_write() {   # _write END_EPOCH
  local tmp
  mkdir -p "$(dirname "$MARKER")"
  tmp="$(mktemp "${MARKER}.XXXXXX")" || exit 1
  printf '%s\n' "$1" > "$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$MARKER"
}

_show() {    # _show EPOCH
  date -d "@$1" '+%a %b %-d, %-I:%M %p %Z' 2>/dev/null || echo "$1"
}

cmd="${1:-status}"
case "$cmd" in --until) cmd=until ;; --off) cmd=off ;; --on) cmd=on ;; --status) cmd=status ;; esac

case "$cmd" in
  on)
    arg="${2:-}"
    now=$(date +%s)
    case "$arg" in
      *m) n="${arg%m}"; unit=60 ;;
      *h) n="${arg%h}"; unit=3600 ;;
      *)  n="$arg";     unit=3600 ;;
    esac
    case "$n" in ''|*[!0-9]*) _usage ;; esac
    [ "${#n}" -le 6 ] || _usage
    secs=$(( 10#$n * unit ))
    if [ "$secs" -lt 60 ] || [ "$secs" -gt $(( MAX_HOURS * 3600 )) ]; then
      echo "gd-maintenance.sh: the time must be from 1 minute to $MAX_HOURS hours" >&2; exit 2
    fi
    end=$(( now + secs ))
    ;;
  until)
    hm="${2:-}"
    case "$hm" in
      [0-9]:[0-5][0-9]|[01][0-9]:[0-5][0-9]|2[0-3]:[0-5][0-9]) ;;
      *) echo "gd-maintenance.sh: say the time as HH:MM, 24-hour clock, for example 15:00" >&2; exit 2 ;;
    esac
    now=$(date +%s)
    end="$(date -d "today $hm" +%s 2>/dev/null)"
    [ -n "$end" ] || _usage
    [ "$end" -gt "$now" ] || end="$(date -d "tomorrow $hm" +%s 2>/dev/null)"
    if [ -z "$end" ] || [ "$end" -le "$now" ] || [ "$end" -gt $(( now + MAX_HOURS * 3600 )) ]; then
      echo "gd-maintenance.sh: could not make an end time within $MAX_HOURS hours from $hm" >&2; exit 2
    fi
    ;;
  off)
    # 0 is a past time: the same as an end time that has passed (the console writes the same).
    _write 0
    _log "off (command line)"
    echo "Guard Dog maintenance mode is off"
    exit 0
    ;;
  status)
    if [ ! -f "$MARKER" ]; then
      echo "maintenance mode is off"; exit 0
    fi
    until="$(head -c 12 "$MARKER" 2>/dev/null | tr -cd '0-9')"
    now=$(date +%s)
    if [ -z "$until" ] || [ "${#until}" -gt 10 ]; then
      echo "maintenance mode is off (the file holds no end time)"
    elif [ "$until" -le "$now" ]; then
      echo "maintenance mode is off (it ended $(_show "$until"))"
    elif [ "$until" -gt $(( now + (MAX_HOURS + 1) * 3600 )) ]; then
      echo "maintenance mode is off (the end time is more than $(( MAX_HOURS + 1 )) hours ahead, so Guard Dog ignores it)"
    else
      echo "maintenance mode is ON until $(_show "$until") ($(( (until - now + 59) / 60 )) min left)"
    fi
    exit 0
    ;;
  *)
    _usage
    ;;
esac

_write "$end"
_log "on until $(_show "$end") (command line)"
echo "Guard Dog maintenance mode is on until $(_show "$end")"
echo "End it early with: sudo /opt/tak-guarddog/gd-maintenance.sh off"
