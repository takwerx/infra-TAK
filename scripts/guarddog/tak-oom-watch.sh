#!/bin/bash
# ops #2276: maintenance mode. The operator set an end time in the console (epoch seconds in
# /var/lib/takguard/maintenance). Change nothing until it passes. Same rules as gd_maintenance in the lib.
_gd_mt="$(head -c 12 /var/lib/takguard/maintenance 2>/dev/null | tr -cd '0-9')"
[ -n "$_gd_mt" ] && [ "${#_gd_mt}" -le 10 ] && [ "$(date +%s)" -lt "$_gd_mt" ] 2>/dev/null && [ "$_gd_mt" -le $(( $(date +%s) + 262800 )) ] && exit 0
# v10.0.1: container-aware via _gd-tak-lib.sh. The OOM logs live at the same
# /opt/tak/logs path in both modes (bind-mounted); only the restart targets the
# takserver container instead of systemd. Native behaviour is byte-identical.
# v10.1.14: scan messaging AND api logs — TAK runs 5 JVMs with separate heaps,
# and large DataSyncs exhaust the api process, which survives its OOM and keeps
# throwing HTTP 500s (so process-watch never fires). Attribute which process
# tripped so the parked heap-rebalance decision has field evidence.
# Ignite data region: TAK 5.8 leaves Ignite group-cache rows behind for every closed
# client connection (~67 KB each, a removeUser race) and frees them only on restart.
# They live in Ignite's off-heap data region, so a full region is NOT a Java heap OOM:
# Ignite logs "Out of memory in data region [name=" (text checked in ignite-core
# 2.18.0, TAK 5.8). Match that text, never the class name IgniteOutOfMemoryException:
# the JVM's class-load log prints the class name in *-console.log on every start.
# Defense until TAK fixes the leak upstream; the clean restart below clears the rows.
source /opt/tak-guarddog/_gd-tak-lib.sh 2>/dev/null || true
# A lib from before ops #2612 has no gd_tak_owner_run. The work folder is then not cleared
# (and the system log says so); it is never cleared as root instead.
type gd_tak_owner_run >/dev/null 2>&1 || gd_tak_owner_run() { return 1; }
type gd_stack_restore_standdown >/dev/null 2>&1 && gd_stack_restore_standdown tak-oom-watch && exit 0
type gd_tak_managed_externally >/dev/null 2>&1 && gd_tak_managed_externally tak-oom-watch && exit 0

SERVER_IDENTIFIER=$(cat /opt/tak-guarddog/server_identifier 2>/dev/null || echo "$(hostname)")
LOGDIR="/opt/tak/logs"
OOM_PROCS="messaging api"
STATEFILE="/var/run/tak_oom.state"
SERVICE="takserver"
MIN_UPTIME_SECS=900

# Don't run during first 15 minutes after boot (avoid acting on stale log or boot race)
UPTIME_SECS=$(awk '{print int($1)}' /proc/uptime)
if [ "$UPTIME_SECS" -lt "$MIN_UPTIME_SECS" ]; then
  exit 0
fi

# Don't act if TAK was started recently (OOM log entry may be stale from previous run)
STARTUP_GRACE=600
_tak_started=$(gd_tak_started_monotonic)
if [ -n "$_tak_started" ]; then
  _tak_age=$(( UPTIME_SECS - _tak_started ))
  [ "$_tak_age" -ge 0 ] && [ "$_tak_age" -lt "$STARTUP_GRACE" ] && exit 0
fi

# Check for a Java heap OOM or a full Ignite data region in the watched logs;
# remember which process(es) tripped, which kind, and which file(s) hold it.
HEAP_PAT="OutOfMemoryError: Java heap space"
REGION_PAT="Out of memory in data region"
TRIPPED=""
KINDS=""
HIT_FILES=""
for _proc in $OOM_PROCS; do
  _hit=""
  _f="$LOGDIR/takserver-$_proc.log"
  if grep -qF "$HEAP_PAT" "$_f" 2>/dev/null; then
    _hit=1; HIT_FILES="$HIT_FILES $_f"
    case " $KINDS " in *" heap "*) ;; *) KINDS="$KINDS heap" ;; esac
  fi
  for _f in "$LOGDIR/takserver-$_proc.log" "$LOGDIR/takserver-$_proc-console.log"; do
    if grep -qF "$REGION_PAT" "$_f" 2>/dev/null; then
      _hit=1
      case " $HIT_FILES " in *" $_f "*) ;; *) HIT_FILES="$HIT_FILES $_f" ;; esac
      case " $KINDS " in *" ignite-region "*) ;; *) KINDS="$KINDS ignite-region" ;; esac
    fi
  done
  [ -n "$_hit" ] && TRIPPED="${TRIPPED:+$TRIPPED+}$_proc"
done
KINDS="${KINDS# }"

if [ -n "$TRIPPED" ]; then
  # Only restart once until logs clear — one gate for the whole TAK stack,
  # regardless of which process tripped
  if [ ! -f "$STATEFILE" ]; then
    touch "$STATEFILE"

    TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    LOAD="$(cut -d' ' -f1-3 /proc/loadavg)"
    MEMFREE="$(free -h | awk '/Mem:/ {print $4}')"

    mkdir -p /var/log/takguard
    echo "$TS | restart | OOM detected ($TRIPPED; $KINDS) | load=$LOAD | mem_free=$MEMFREE" >> /var/log/takguard/restarts.log

    SUBJ="TAK OOM Restart ($TRIPPED) on $SERVER_IDENTIFIER"
    BODY="TAK Server process(es) [$TRIPPED] experienced Out of Memory error and TAK Server was restarted.

Server: $SERVER_IDENTIFIER
Process(es): $TRIPPED
Kind: $KINDS
Time (UTC): $TS
Load: $LOAD
Free Memory: $MEMFREE

Kind 'heap' (Java heap space) usually indicates:
- Java heap exhaustion (not system RAM)
- Too many concurrent connections
- api process: large Data Sync operations exhausting the API heap

Kind 'ignite-region' (Out of memory in data region) means TAK's Ignite cache memory
filled up. On TAK Server 5.8 the known cause is a leak: every client connection that
closes leaves rows in Ignite's group caches (about 67 KB each), and TAK frees them only
on restart. Clients that reconnect often (poor coverage, roaming, sleep/wake) fill it
faster. The restart cleared those rows. If this repeats, look for clients in a
reconnect loop.

The tripped log file(s) were rotated to <file>.pre-oom-<timestamp> in $LOGDIR for forensics:$HIT_FILES
Consider reviewing Data Retention settings in TAK Server UI.
"

    echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
    [ -n "ALERT_SMS_PLACEHOLDER" ] && echo -e "$BODY" | mail -s "$SUBJ" "ALERT_SMS_PLACEHOLDER"
    if [ -f /opt/tak-guarddog/sms_send.sh ]; then
      TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
      printf '%s' "$BODY" > "$TMPF"
      /opt/tak-guarddog/sms_send.sh "$SUBJ" "$TMPF" 2>/dev/null || true
      rm -f "$TMPF"
    fi

    # Daily restart cap — shared across all Guard Dog TAK scripts
    DAILY_COUNT_FILE="/var/lib/takguard/tak_restart_count_24h"
    DAILY_WINDOW_FILE="/var/lib/takguard/tak_restart_window"
    MAX_DAILY_RESTARTS=3
    _now=$(date +%s)
    _window_start=$(cat "$DAILY_WINDOW_FILE" 2>/dev/null || echo 0)
    if [ $((_now - _window_start)) -ge 86400 ]; then
      echo "$_now" > "$DAILY_WINDOW_FILE"
      echo 0 > "$DAILY_COUNT_FILE"
    fi
    _daily=$(cat "$DAILY_COUNT_FILE" 2>/dev/null || echo 0)
    if [ "$_daily" -ge "$MAX_DAILY_RESTARTS" ]; then
      echo "$TS | SKIP | OOM detected ($TRIPPED) but daily restart cap ($MAX_DAILY_RESTARTS) reached — manual intervention required" >> /var/log/takguard/restarts.log
      exit 0
    fi
    echo $((_daily + 1)) > "$DAILY_COUNT_FILE"

    # Clean restart: native → stop, kill orphan Java (tak user), clear Ignite;
    # container → docker stop (then docker start below). Rotate the log BETWEEN
    # stop and start so the post-restart OOM check comes up clean.
    gd_tak_stop
    sleep 2
    gd_is_container || pkill -9 -u tak 2>/dev/null || true
    sleep 1
    # ops #2612: the names below are in folders that the TAK account owns. The work folder
    # is cleared as that account (gd_tak_owner_run in _gd-tak-lib.sh), never as root.
    gd_tak_owner_run rm -rf /opt/tak/work \
      || logger -t takguard "could not clear /opt/tak/work as the owner of the TAK folder"
    # TAK writes to a new file on startup; rotate ONLY the log file(s) that tripped
    # (a main log and/or a -console log) and keep the last 3 pre-OOM copies of each.
    _rot_ts="$(date +%Y%m%d-%H%M%S)"
    _GD_ROTATE_PY='import os, stat, sys
path, ts = sys.argv[1], sys.argv[2]
follow = sys.argv[3:] == ["follow"]
folder, name = os.path.split(path)
def stop(why, code=3):
    sys.stderr.write(why + "\n")
    sys.exit(code)
if follow and os.geteuid() == 0:
    stop(folder + " is a link; it is not followed as root")
flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
if follow:
    flags = os.O_RDONLY | os.O_DIRECTORY
try:
    dfd = os.open(folder, flags)
except OSError as e:
    why = folder + " is not a plain folder (" + (e.strerror or "error") + ")"
    try:
        is_link = not follow and stat.S_ISLNK(os.lstat(folder).st_mode)
    except OSError:
        is_link = False
    stop(why, 4 if is_link else 3)
try:
    st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
except OSError as e:
    stop(path + ": " + (e.strerror or "error"))
if not stat.S_ISREG(st.st_mode):
    stop(path + " is not a regular file")
try:
    os.rename(name, name + ".pre-oom-" + ts, src_dir_fd=dfd, dst_dir_fd=dfd)
except OSError as e:
    stop(path + ": " + (e.strerror or "error"))
old = []
for n in os.listdir(dfd):
    if not n.startswith(name + ".pre-oom-"):
        continue
    try:
        s = os.stat(n, dir_fd=dfd, follow_symlinks=False)
    except OSError:
        continue
    if not stat.S_ISDIR(s.st_mode):
        old.append((s.st_mtime, n))
old.sort(reverse=True)
for _, n in old[3:]:
    try:
        os.unlink(n, dir_fd=dfd)
    except OSError:
        pass'
    # One step for each log, on the open log folder: a link at the folder name stops it, a
    # link at a file name is renamed or removed as a link (never followed), and a folder at
    # a copy name is left alone. A step that stops is written to the system log.
    # A log folder that is a link (exit 4) is rotated as the owner of the TAK folder, through
    # the link: that account reaches only what it reaches already. With a root owner the step
    # refuses to follow the link, and the system log says so (the logs stay as they are).
    for _f in $HIT_FILES; do
      _rot_why=$(python3 -I -c "$_GD_ROTATE_PY" "$_f" "$_rot_ts" 2>&1 >/dev/null)
      _rot_rc=$?
      if [ "$_rot_rc" = 4 ]; then
        _rot_first=$_rot_why
        _rot_why=$(gd_tak_owner_run python3 -I -c "$_GD_ROTATE_PY" "$_f" "$_rot_ts" follow 2>&1 >/dev/null)
        _rot_rc=$?
        _rot_why=${_rot_why:-$_rot_first; the owner of the TAK folder is not known}
      fi
      [ "$_rot_rc" = 0 ] || logger -t takguard "tak-oom-watch: log not rotated: ${_rot_why:-no reason given}"
    done
    gd_tak_start
  fi
else
  rm -f "$STATEFILE"
fi
