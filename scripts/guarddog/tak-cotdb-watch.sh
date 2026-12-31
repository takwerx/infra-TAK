#!/bin/bash
# ops #2276: maintenance mode. The operator set an end time in the console (epoch seconds in
# /var/lib/takguard/maintenance). Change nothing until it passes. Same rules as gd_maintenance in the lib.
_gd_mt="$(head -c 12 /var/lib/takguard/maintenance 2>/dev/null | tr -cd '0-9')"
[ -n "$_gd_mt" ] && [ "${#_gd_mt}" -le 10 ] && [ "$(date +%s)" -lt "$_gd_mt" ] 2>/dev/null && [ "$_gd_mt" -le $(( $(date +%s) + 262800 )) ] && exit 0
# Guard Dog: CoT / TAK Server database size monitor.
# Alerts when the CoT database grows too large. Retention deletes rows but PostgreSQL
# does not free disk until VACUUM runs; large row counts (e.g. 44M rows) can mean
# retention is running but disk is not reclaimed without VACUUM/REINDEX.
#
# Two-server mode: reads /opt/tak-guarddog/guarddog.conf and queries DB size on Server One via SSH.
# Placeholders replaced at deploy time (two-server): SSH_KEY_PLACEHOLDER, SSH_USER_PLACEHOLDER
# v10.0.1: single-server local DB access goes through _gd-tak-lib.sh so a
# containerized DB (takserver-db) is queried via docker exec; native unchanged.
source /opt/tak-guarddog/_gd-tak-lib.sh 2>/dev/null || true
type gd_stack_restore_standdown >/dev/null 2>&1 && gd_stack_restore_standdown tak-cotdb-watch && exit 0
# v10.3.0 W4.e: the console is upgrading / updating / rebooting the database server — stand down.
type gd_dbserver_standdown >/dev/null 2>&1 && gd_dbserver_standdown tak-cotdb-watch && exit 0

SERVER_IDENTIFIER=$(cat /opt/tak-guarddog/server_identifier 2>/dev/null || echo "$(hostname)")
ALERT_SENT_FILE="/var/lib/takguard/cotdb_alert_sent"
# Alert when CoT DB size exceeds this (bytes). 25GB = 26843545600
SIZE_THRESHOLD_GB=25
SIZE_THRESHOLD=$((SIZE_THRESHOLD_GB * 1024 * 1024 * 1024))

# Optional: also alert at a higher critical level (e.g. 40GB)
CRITICAL_THRESHOLD_GB=40
CRITICAL_THRESHOLD=$((CRITICAL_THRESHOLD_GB * 1024 * 1024 * 1024))

# v10.1.29 (W8) — absolute GB thresholds alone cannot see the failure that
# actually strands a box. A 43 GB CoT database is fine on a 500 GB disk and fatal
# on a 96 GB one, and the box that filled on 2026-08-10 had been past CRITICAL
# for weeks with no free-space signal and no retention-stalled signal at all.
# Two extra conditions, each with its OWN latch so one firing can never suppress
# another (the single shared latch was itself part of why nothing reached the
# reporter).
FS_WARN_PCT=15          # free space on the DB data directory
FS_CRIT_PCT=8
RETENTION_STALE_FACTOR=2   # oldest row older than N x the configured TTL
FS_ALERT_FILE="/var/lib/takguard/cotdb_alert_sent.freespace"
RET_ALERT_FILE="/var/lib/takguard/cotdb_alert_sent.retention"
NOTTL_ALERT_FILE="/var/lib/takguard/cotdb_alert_sent.nottl"
CRIT_ALERT_FILE="/var/lib/takguard/cotdb_alert_sent.critical"
RET_PENDING_FILE="/var/lib/takguard/cotdb_retention_pending"   # ops #846: first look, not yet an alert

# Check if two-server mode (remote DB)
GD_CONF="/opt/tak-guarddog/guarddog.conf"
TWO_SERVER=false
DB_HOST=""
SSH_KEY="SSH_KEY_PLACEHOLDER"
SSH_USER="SSH_USER_PLACEHOLDER"

if [ -f "$GD_CONF" ]; then
  TWO_SERVER=$(python3 -c "import json; d=json.load(open('$GD_CONF')); print('true' if d.get('two_server') else 'false')" 2>/dev/null || echo "false")
  DB_HOST=$(python3 -c "import json; d=json.load(open('$GD_CONF')); print(d.get('db_host',''))" 2>/dev/null || echo "")
fi

gd_remote_db() { [ "$TWO_SERVER" = "true" ] && [ -n "$DB_HOST" ] && [ -n "$SSH_KEY" ] && [ -f "$SSH_KEY" ]; }

# ops #1486: TAK's database is on another machine that Guard Dog has no SSH path to (Azure /
# RDS managed PostgreSQL). The local PostgreSQL on this box, if there is one, is a leftover TAK
# does not use: asking it measured the wrong database (CORAZ: a false "retention is not
# deleting" every day). Read the real database over TCP instead, and when that cannot be read
# stay silent and say so, never fall back to the local cluster. The `type` guard keeps a new
# script working next to an older lib during an update.
MANAGED=0
MANAGED_HOST=""
MANAGED_READ_OK=0
MANAGED_WHY=""
if ! gd_remote_db && type gd_db_is_managed >/dev/null 2>&1 && gd_db_is_managed; then
  MANAGED=1
  # The name goes into alert mail (echo -e) and the log: host-name characters only.
  MANAGED_HOST="$(gd_db_host | tr -cd 'A-Za-z0-9._:-')"
fi

# Get size of 'cot' database (TAK Server CoT data). Use postgres user on DB host, or SSH to Server One in two-server mode.
COT_SIZE=0
if gd_remote_db; then
  COT_SIZE=$(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/opt/tak-guarddog/known_hosts -o ConnectTimeout=10 \
    "${SSH_USER}@${DB_HOST}" \
    "sudo -u postgres psql -t -A -c \"SELECT COALESCE(pg_database_size('cot'), 0);\"" \
    2>/dev/null || echo "0")
elif [ "$MANAGED" = "1" ]; then
  COT_SIZE=$(gd_remote_psql_scalar "SELECT COALESCE(pg_database_size('cot'), 0);")
  _managed_rc=$?
  case "$(printf '%s' "$COT_SIZE" | tr -d '[:space:]')" in
    ''|*[!0-9]*) COT_SIZE=0; [ "$_managed_rc" -eq 0 ] && _managed_rc=1000 ;;
  esac
  if [ "$_managed_rc" -eq 0 ]; then
    MANAGED_READ_OK=1
  else
    COT_SIZE=0
    case "$_managed_rc" in
      127)  MANAGED_WHY="no PostgreSQL client (psql) on this server; install postgresql-client (Debian/Ubuntu) or postgresql (RHEL/Rocky) to turn the check on" ;;
      90)   MANAGED_WHY="CoreConfig.xml has no usable database host or password" ;;
      124)  MANAGED_WHY="the connection timed out" ;;
      2)    MANAGED_WHY="could not connect or log in (wrong password, database not reachable, or its TLS certificate was not accepted)" ;;
      1000) MANAGED_WHY="the database answered with something this script cannot read" ;;
      *)    MANAGED_WHY="psql failed (exit ${_managed_rc})" ;;
    esac
  fi
elif gd_psql_present; then
  COT_SIZE=$(gd_psql_scalar "SELECT COALESCE(pg_database_size('cot'), 0);" || echo "0")
fi

# If cot doesn't exist or we couldn't connect, try sum of all non-template DBs (fallback)
if [ -z "$COT_SIZE" ] || [ "$COT_SIZE" = "" ]; then
  COT_SIZE=0
fi

# Ensure numeric. ops #628: digits only BEFORE any $(( )). This text comes from psql (the
# postgres account, the DB container or the remote DB host), not from us.
COT_SIZE=$(printf '%s' "$COT_SIZE" | tr -d '[:space:]')
case "$COT_SIZE" in ''|*[!0-9]*) COT_SIZE=0 ;; esac

# ===========================================================================
# v10.1.29 (W8) — shared helpers + the two conditions that actually predict a
# stranded box. Each condition owns its latch and is evaluated BEFORE the size
# check, which keeps its original early-exit.
# ===========================================================================
gd_ssh_db() {
  ssh -i "$SSH_KEY" -o StrictHostKeyChecking=accept-new \
    -o UserKnownHostsFile=/opt/tak-guarddog/known_hosts -o ConnectTimeout=10 \
    "${SSH_USER}@${DB_HOST}" "$1" 2>/dev/null
}

cotdb_scalar() {
  local sql="$1"; local db="${2:-}"
  if gd_remote_db; then
    gd_ssh_db "cd / && sudo -u postgres psql -t -A ${db:+-d $db} -c $(printf '%q' "$sql")"
  elif [ "$MANAGED" = "1" ]; then
    # ops #1486: TAK's own database, over TCP. `db` is ignored: the application database is
    # the only one a managed role may reach. An unreadable answer is empty, never local data.
    # Once the first read failed (MANAGED_READ_OK=0) none of the later ones is attempted.
    [ "$MANAGED_READ_OK" = "1" ] && gd_remote_psql_scalar "$sql"
  elif gd_psql_present; then
    gd_psql_scalar "$sql" "$db"
  fi
}

# Shell in the DB's own context: over SSH remotely, inside takserver-db in
# container mode, plain bash natively. `df` must measure where the DATA lives.
cotdb_shell() {
  if gd_remote_db; then gd_ssh_db "$1"; else gd_db_shell "$1" 2>/dev/null; fi
}

cotdb_numeric() { case "$1" in ''|*[!0-9]*) echo "" ;; *) echo "$1" ;; esac; }

send_cot_alert() {
  local subj="$1"; local body="$2"
  echo -e "$body" | /opt/tak-guarddog/send-alert-email.sh "$subj" "ALERT_EMAIL_PLACEHOLDER"
  if [ -f /opt/tak-guarddog/sms_send.sh ]; then
    local tmpf="$(mktemp /tmp/gd-sms.XXXXXX)"
    printf '%s' "$body" > "$tmpf"
    /opt/tak-guarddog/sms_send.sh "$subj" "$tmpf" 2>/dev/null || true
    rm -f "$tmpf"
  fi
  mkdir -p /var/log/takguard
}

# Fire at most once a day per condition (matches the size latch's cadence).
cot_latch_ready() { [ ! -f "$1" ] || [ -n "$(find "$1" -mtime +1 2>/dev/null)" ]; }

TS_NOW="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

# ops #1486: say once a day that a managed database could not be read, and why. The line has
# the host and the reason, never the password. No email: an alert about a database this
# script cannot see would be the same kind of false alarm this change removes.
MANAGED_NOTE_FILE="/var/lib/takguard/cotdb_managed_unreadable"
MANAGED_NOTE=""
COT_SIZE_TEXT="$((COT_SIZE / 1024 / 1024)) MB"
if [ "$MANAGED" = "1" ]; then
  MANAGED_NOTE="
This server's TAK database is a managed or remote one (${MANAGED_HOST}), not a database on this server. Guard Dog read it directly.
"
  if [ "$MANAGED_READ_OK" = "1" ]; then
    rm -f "$MANAGED_NOTE_FILE"
  else
    COT_SIZE_TEXT="unknown (could not be read)"
    if cot_latch_ready "$MANAGED_NOTE_FILE"; then
      mkdir -p /var/lib/takguard /var/log/takguard
      touch "$MANAGED_NOTE_FILE"
      echo "$(date): COTDB-WATCH: TAK's database is on ${MANAGED_HOST} (managed or remote, Guard Dog has no SSH access to it); could not read it: ${MANAGED_WHY}. Size and retention checks skipped; nothing was read from this server's own PostgreSQL." >> /var/log/takguard/restarts.log
    fi
  fi
fi

# ── Condition A: free space on the DB data directory ──────────────────────
# A managed database's disk is the provider's, not this server's: nothing to measure here.
if [ "$MANAGED" = "1" ]; then
  DATA_DIR=""
  FS_LINE=""
  rm -f "$FS_ALERT_FILE"
else
  DATA_DIR=$(cotdb_scalar "SHOW data_directory;" | tr -d '[:space:]')
  [ -z "$DATA_DIR" ] && DATA_DIR="/"
  FS_LINE=$(cotdb_shell "df -P '$DATA_DIR' 2>/dev/null | tail -1")
fi
FS_TOTAL=$(cotdb_numeric "$(echo "$FS_LINE" | awk '{print $2}')")
FS_AVAIL=$(cotdb_numeric "$(echo "$FS_LINE" | awk '{print $4}')")
if [ -n "$FS_TOTAL" ] && [ -n "$FS_AVAIL" ] && [ "$FS_TOTAL" -gt 0 ]; then
  FS_PCT=$(( FS_AVAIL * 100 / FS_TOTAL ))
  FS_AVAIL_GB=$(( FS_AVAIL / 1024 / 1024 ))
  if [ "$FS_PCT" -lt "$FS_WARN_PCT" ]; then
    FS_LEVEL="WARNING"
    [ "$FS_PCT" -lt "$FS_CRIT_PCT" ] && FS_LEVEL="CRITICAL"
    if cot_latch_ready "$FS_ALERT_FILE"; then
      touch "$FS_ALERT_FILE"
      send_cot_alert "TAK Server database disk space ($FS_LEVEL) on $SERVER_IDENTIFIER" \
"The filesystem holding the TAK Server database is running out of space.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS_NOW
Data directory: $DATA_DIR
Free: ${FS_AVAIL_GB}GB (${FS_PCT}% — warning below ${FS_WARN_PCT}%, critical below ${FS_CRIT_PCT}%)

Act on this BEFORE the disk fills. Once it is full:
 - VACUUM FULL and Online Compact CANNOT run — both need free space roughly
   equal to the largest table, so PostgreSQL fails with 'could not extend file'.
 - Updating the console needs ~1GB free and will refuse.

Open the console, go to Guard Dog -> Database maintenance (CoT), and press
Diagnose. It reports which case this box is in and highlights the button that
recovers it (Run Retention Now, Purge Old CoT, or Online Compact)."
      echo "$(date): CoT DB free-space alert sent (${FS_PCT}% free on ${DATA_DIR})" >> /var/log/takguard/restarts.log
    fi
  else
    rm -f "$FS_ALERT_FILE"
  fi
fi

# ── Condition B: retention stalled ────────────────────────────────────────
# The alert that would have reached the 2026-08-10 reporter WEEKS before the
# disk filled: retention configured at 1 day, yet 48.3M rows resident.
# v10.1.29: distinguish "no TTL configured" from "TTL configured but not
# deleting". They are different faults with different fixes, and defaulting to 24
# when nothing is set made this script assert a policy that does not exist.
# v10.1.29: read TAK 5.x's ACTUAL policy file, not CoreConfig.xml's retentionDays
# (which 5.x does not use — see tak-retention-guard.sh Step 3). Value is SECONDS.
RETENTION_HOURS=""
RETENTION_SET=0
POLICY_YML="/opt/tak/conf/retention/retention-policy.yml"
if [ -f "$POLICY_YML" ]; then
  RH=$(python3 - "$POLICY_YML" <<'PY' 2>/dev/null
import re, sys
try:
    t = open(sys.argv[1]).read()
    blk = t.split('dataRetentionMap:', 1)
    m = re.search(r'^\s+cot:\s*(\S+)\s*$', blk[1] if len(blk) > 1 else t, re.M)
    if m and m.group(1).isdigit() and int(m.group(1)) > 0:
        print(max(1, int(m.group(1)) // 3600))
    else:
        print('')
except Exception:
    print('')
PY
)
  if [ -n "$RH" ] && [ "$RH" -gt 0 ] 2>/dev/null; then
    RETENTION_HOURS=$RH
    RETENTION_SET=1
  fi
fi
# ops #227: psql 15+ prints the SET tag on its own line before the value (seen on
# PostgreSQL 18), so without `tail -1` this read "SET1358894", failed the numeric
# check, and the stalled-retention alert below could never fire.
OLDEST_SECS=$(cotdb_scalar "SET statement_timeout='20s'; SELECT COALESCE(EXTRACT(EPOCH FROM (now() - min(servertime)))::bigint, 0) FROM cot_router;" cot | tail -1 | tr -d '[:space:]')
OLDEST_SECS=$(cotdb_numeric "$OLDEST_SECS")

# ops #227: retention keeps mission content (mission_uid) and legacy GeoChat
# ('b-t-f') on purpose — tak-retention-guard.sh's EXPIRED_WHERE, TAK's own
# deleteCotByTtl predicate — so on a box with missions the oldest row is usually
# one that will never be deleted. "Stalled" is judged on the oldest row retention
# WOULD delete. The scan only covers rows already past the stall line. If the
# query fails, the whole-table age stands, so a real stall still alerts.
STALL_SECS=0
STALL_AGE_SECS="$OLDEST_SECS"
if [ "$RETENTION_SET" = "1" ]; then
  STALL_SECS=$(( RETENTION_HOURS * 3600 * RETENTION_STALE_FACTOR ))
  if [ -n "$OLDEST_SECS" ] && [ "$OLDEST_SECS" -gt "$STALL_SECS" ]; then
    EXPIRABLE_SECS=$(cotdb_scalar "SET statement_timeout='20s'; SELECT COALESCE(EXTRACT(EPOCH FROM (now() - min(cr.servertime)))::bigint, 0) FROM cot_router cr WHERE cr.servertime < now() - interval '${STALL_SECS} seconds' AND cr.cot_type <> 'b-t-f' AND NOT EXISTS (SELECT 1 FROM mission_uid mu WHERE mu.uid = cr.uid);" cot | tail -1 | tr -d '[:space:]')
    EXPIRABLE_SECS=$(cotdb_numeric "$EXPIRABLE_SECS")
    [ -n "$EXPIRABLE_SECS" ] && STALL_AGE_SECS="$EXPIRABLE_SECS"
  fi
fi

OLDEST_TEXT="$(( ${OLDEST_SECS:-0} / 86400 )) days old"
[ "$MANAGED" = "1" ] && [ -z "$OLDEST_SECS" ] && OLDEST_TEXT="unknown (could not be read)"

# What to do about it. On a managed database the console refuses Run Retention Now, Purge Old
# CoT and Online Compact, and Guard Dog's retention guard stands down: TAK Server's own
# retention is the only thing that deletes there (ops #668).
if [ "$MANAGED" = "1" ]; then
  RET_GUARD_LINE="TAK Server's own retention deletes from a managed database (Guard Dog's retention guard stands down there)."
  RET_CAUSES=" - TAK Server's retention process is not running (systemctl status takserver).
 - The retention TTL is not actually set in TAK Server's Web Admin (:8443 ->
   Data Retention Policies)."
  RET_FIX="Fix: check the CoT retention period in TAK Server's Web Admin (:8443 -> Data
Retention Policies) and that TAK Server's retention is running. The console's retention
run and Online Compact buttons are not available on a managed database."
else
  RET_GUARD_LINE="Guard Dog's 15-minute retention guard enforces whatever TTL you set there."
  RET_CAUSES=" - TAK Server's retention process is not running.
 - Guard Dog's takretentionguard.timer is not enabled (it was written but never
   enabled on consoles installed before v10.1.1).
 - The retention TTL is not actually set in TAK Server's Web Admin (:8443 ->
   Data Retention Policies)."
  RET_FIX="Fix from the console: Guard Dog -> Database maintenance (CoT) -> Diagnose, then
Run Retention Now (it also re-arms the timer)."
fi

if [ "$RETENTION_SET" = "0" ]; then
  # ── Condition B1: no retention policy AT ALL ──────────────────────────────
  # Not a footnote: with no TTL, TAK Server never deletes a CoT row, so the
  # database grows without bound until the filesystem fills. That is the
  # 2026-08-10 failure in slow motion, and it is silent until the disk is gone.
  rm -f "$RET_ALERT_FILE" "$RET_PENDING_FILE"   # can't be "stalled" if it was never configured
  if cot_latch_ready "$NOTTL_ALERT_FILE"; then
    touch "$NOTTL_ALERT_FILE"
    send_cot_alert "TAK Server has NO CoT retention policy on $SERVER_IDENTIFIER" \
"No CoT data-retention policy is configured on this TAK Server.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS_NOW
CoT database: ${COT_SIZE_TEXT}
Oldest CoT row: ${OLDEST_TEXT}
${MANAGED_NOTE}
Nothing is deleting old position reports, so this database grows for as long as
the server runs. Neither VACUUM nor Online Compact can help — they reclaim space
from DELETED rows, and no rows are being deleted. The end state is a full disk,
at which point compacting is no longer possible either.

Fix (takes a minute): TAK Server Web Admin at :8443 -> Data Retention Policies,
set a CoT (non-chat) retention period. infra-TAK reads this setting but
deliberately does not write it — the policy is TAK Server's to own.

${RET_GUARD_LINE}"
    echo "$(date): CoT no-retention-policy alert sent (db $((COT_SIZE / 1024 / 1024))MB)" >> /var/log/takguard/restarts.log
  fi
elif [ -n "$STALL_AGE_SECS" ] && [ "$STALL_AGE_SECS" -gt "$STALL_SECS" ]; then
  rm -f "$NOTTL_ALERT_FILE"
  OLDEST_DAYS=$(( STALL_AGE_SECS / 86400 ))
  # ops #846: a row's age counts from when it was received, not from when retention
  # became allowed to delete it. A row whose mission was just removed can be days
  # old the moment it turns deletable, and TAK's hourly job removes it within the
  # hour. One look at that moment is not a stall (test8, Nov 16: Guard Dog's own
  # cleanup found nothing old at 12:48, this watcher reported a 5-day-old row at
  # 1:08, and it was gone by the next hourly run). A real stall is still there on
  # the next look, so email only when the PREVIOUS look, at least an hour ago,
  # saw the same thing.
  if [ ! -f "$RET_PENDING_FILE" ]; then
    touch "$RET_PENDING_FILE"
    echo "$(date): CoT retention possibly stalled (oldest deletable row ${OLDEST_DAYS}d, retention ${RETENTION_HOURS}h); confirming on the next check before alerting" >> /var/log/takguard/restarts.log
  elif [ -z "$(find "$RET_PENDING_FILE" -mmin +60 2>/dev/null)" ]; then
    :   # seen less than an hour ago (a manual re-run): wait for a real second look
  elif cot_latch_ready "$RET_ALERT_FILE"; then
    touch "$RET_ALERT_FILE"
    send_cot_alert "TAK Server CoT retention is not deleting on $SERVER_IDENTIFIER" \
"TAK Server's CoT retention policy is not actually removing old data.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS_NOW
Configured retention: ${RETENTION_HOURS} hours
Oldest CoT row retention should have deleted: ${OLDEST_DAYS} days old (alert fires past ${RETENTION_STALE_FACTOR}x the retention window;
mission content and GeoChat are kept on purpose and do not count)
${MANAGED_NOTE}
The database is therefore growing from LIVE rows, not from reclaimable bloat —
VACUUM and Online Compact will free nothing here. Left alone this fills the disk.

Likely causes:
${RET_CAUSES}

${RET_FIX}"
    echo "$(date): CoT retention-stalled alert sent (oldest row ${OLDEST_DAYS}d, retention ${RETENTION_HOURS}h)" >> /var/log/takguard/restarts.log
  fi
elif [ -n "$OLDEST_SECS" ]; then
  rm -f "$RET_ALERT_FILE" "$RET_PENDING_FILE" "$NOTTL_ALERT_FILE"
else
  # ops #2944: a read that failed (timeout on a large database, SSH drop) says nothing about
  # retention. Clearing here forgot the first look, so a stall was never confirmed.
  rm -f "$NOTTL_ALERT_FILE"
fi

# ── Condition C: absolute database size (original behaviour, own latch) ────
if [ "$COT_SIZE" -lt "$SIZE_THRESHOLD" ]; then
  # 0 is a failed read: keep the latches, or one SSH drop sends the email again.
  [ "$COT_SIZE" -gt 0 ] && rm -f "$ALERT_SENT_FILE" "$CRIT_ALERT_FILE"
  exit 0
fi

# Rate limit. Critical has its own latch, so the step from warning to critical emails at once,
# then once a day (23h, so the 6-hour timer's fourth run sends).
if [ "$COT_SIZE" -ge "$CRITICAL_THRESHOLD" ]; then
  if [ -f "$CRIT_ALERT_FILE" ] && [ -z "$(find "$CRIT_ALERT_FILE" -mmin +1380 2>/dev/null)" ]; then
    exit 0
  fi
  touch "$CRIT_ALERT_FILE"
elif [ -f "$ALERT_SENT_FILE" ] && [ -z "$(find "$ALERT_SENT_FILE" -mtime +1 2>/dev/null)" ]; then
  exit 0
fi

touch "$ALERT_SENT_FILE"
COT_GB=$((COT_SIZE / 1024 / 1024 / 1024))
TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
LEVEL="WARNING"
if [ "$COT_SIZE" -ge "$CRITICAL_THRESHOLD" ]; then
  LEVEL="CRITICAL"
fi

SUBJ="TAK Server CoT Database Size Alert ($LEVEL) on $SERVER_IDENTIFIER"
BODY="The TAK Server CoT (Cursor on Target) database is using ${COT_GB}GB of disk.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Database: cot
Size: ${COT_GB}GB (threshold: ${SIZE_THRESHOLD_GB}GB warning, ${CRITICAL_THRESHOLD_GB}GB critical)
${MANAGED_NOTE}
Common causes:
- Data retention is set but PostgreSQL does not free disk when rows are deleted;
  you must run VACUUM (and optionally REINDEX) to reclaim space.
- Retention or tak-db-cleanup.service is not running or not deleting as expected.
- Federation or archiving is storing more data than intended.

Things to check:
1. Data Retention in TAK Server web UI (e.g. 1 day, run every hour).
2. Retention process: systemctl status takserver (look for retention).
3. If your install has it: systemctl status tak-db-cleanup.service
   and: sudo journalctl -u tak-db-cleanup.service -f (for deletion activity).
4. Reclaim disk after deletes (run as postgres on the database host):
   sudo -u postgres psql -d cot -c 'VACUUM ANALYZE;'
   (For large tables, VACUUM FULL can reclaim more space but locks tables.)
5. Row count: sudo -u postgres psql -d cot -t -c \"SELECT relname, n_live_tup FROM pg_stat_user_tables ORDER BY n_live_tup DESC LIMIT 5;\"
"

echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
if [ -f /opt/tak-guarddog/sms_send.sh ]; then
  TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
  printf '%s' "$BODY" > "$TMPF"
  /opt/tak-guarddog/sms_send.sh "$SUBJ" "$TMPF" 2>/dev/null || true
  rm -f "$TMPF"
fi
mkdir -p /var/log/takguard
echo "$(date): CoT database size alert sent (${COT_GB}GB)" >> /var/log/takguard/restarts.log
