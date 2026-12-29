#!/bin/bash
# ops #2276: maintenance mode. The operator set an end time in the console (epoch seconds in
# /var/lib/takguard/maintenance). Change nothing until it passes. Same rules as gd_maintenance in the lib.
_gd_mt="$(head -c 12 /var/lib/takguard/maintenance 2>/dev/null | tr -cd '0-9')"
[ -n "$_gd_mt" ] && [ "${#_gd_mt}" -le 10 ] && [ "$(date +%s)" -lt "$_gd_mt" ] 2>/dev/null && [ "$_gd_mt" -le $(( $(date +%s) + 262800 )) ] && exit 0
# Guard Dog: CoT database auto-VACUUM when dead tuple count is high.
# Intended to run daily (systemd timer). Compares pg_stat_user_tables dead tuples
# to a threshold; runs VACUUM ANALYZE only when needed (routine autovacuum may lag
# after heavy retention deletes).
#
# Modes:
#   - Local: PostgreSQL on this host → sudo -u postgres psql -d cot
#   - Two-server: /opt/tak-guarddog/guarddog.conf has two_server=true → SSH to
#     Server One and run psql there (same as other remote Guard Dog scripts).
#
# Placeholders replaced at deploy time (same as tak-remotedb-watch.sh):
#   DB_HOST_PLACEHOLDER        → Server One IP/hostname (fallback if JSON omits db_host)
#   SSH_KEY_PLACEHOLDER        → SSH private key path for Server One
#   SSH_USER_PLACEHOLDER       → SSH user for Server One
#   ALERT_EMAIL_PLACEHOLDER    → Alert email (empty = no email)
#
# v10.0.1: local (single-server) psql goes through _gd-tak-lib.sh so a
# containerized DB (takserver-db) is reached via docker exec; the two-server
# SSH path and native local path are unchanged.
source /opt/tak-guarddog/_gd-tak-lib.sh 2>/dev/null || true
type gd_stack_restore_standdown >/dev/null 2>&1 && gd_stack_restore_standdown tak-auto-vacuum && exit 0
type gd_tak_managed_externally >/dev/null 2>&1 && gd_tak_managed_externally tak-auto-vacuum && exit 0
# v10.3.0 W4.e: the console is upgrading / updating / rebooting the database server — stand down.
type gd_dbserver_standdown >/dev/null 2>&1 && gd_dbserver_standdown tak-auto-vacuum && exit 0

SERVER_IDENTIFIER=$(cat /opt/tak-guarddog/server_identifier 2>/dev/null || echo "$(hostname)")
GUARDDOG_CONF="/opt/tak-guarddog/guarddog.conf"

# SSH / host fallbacks (overridden by guarddog.conf db_host when two_server)
SSH_KEY="SSH_KEY_PLACEHOLDER"
SSH_USER="SSH_USER_PLACEHOLDER"
DB_HOST="DB_HOST_PLACEHOLDER"

# Sum of n_dead_tup across user tables must exceed this to trigger VACUUM ANALYZE
DEAD_TUP_THRESHOLD=1000000

# After VACUUM, if cot DB still exceeds this size, email recommending VACUUM FULL (bytes)
SIZE_THRESHOLD_GB=25
SIZE_THRESHOLD_BYTES=$((SIZE_THRESHOLD_GB * 1024 * 1024 * 1024))

DEAD_SQL="SELECT COALESCE(SUM(n_dead_tup),0)::bigint FROM pg_stat_user_tables;"
SIZE_SQL="SELECT COALESCE(pg_database_size('cot'), 0)::bigint;"

# Parse guarddog.conf (JSON): two_server, db_host, db_port
TWO_SERVER_MODE=0
REMOTE_DB_HOST=""
# db_port kept in sync with guarddog.conf (used by health checks elsewhere; psql over SSH is local on Server One)
REMOTE_DB_PORT="5432"
if [ -f "$GUARDDOG_CONF" ]; then
  # v0.9.29 CRIT-07: replaced `eval "$(python3 ...)"` with newline-delimited
  # read so guarddog.conf values never reach a shell evaluator.
  {
    IFS= read -r TWO_SERVER_MODE
    IFS= read -r REMOTE_DB_HOST
    IFS= read -r REMOTE_DB_PORT
  } < <(python3 - <<'PY'
import json, os
p = "/opt/tak-guarddog/guarddog.conf"
two = "0"
host = ""
port = "5432"
if os.path.isfile(p):
    try:
        with open(p) as f:
            c = json.load(f)
        if c.get("two_server"):
            two = "1"
        host = str(c.get("db_host") or "")
        if c.get("db_port") is not None:
            port = str(int(c.get("db_port")))
    except Exception:
        pass
print(two)
print(host)
print(port)
PY
  )
  TWO_SERVER_MODE="${TWO_SERVER_MODE:-0}"
  REMOTE_DB_PORT="${REMOTE_DB_PORT:-5432}"
fi

# Effective SSH target: JSON db_host first, then deployed placeholder
SSH_TARGET="${REMOTE_DB_HOST:-$DB_HOST}"

mkdir -p /var/log/takguard
LOG_FILE="/var/log/takguard/restarts.log"

log_line() {
  echo "$(date): $1" >> "$LOG_FILE"
}

# Run a query returning a single numeric row (trimmed)
psql_scalar() {
  local sql="$1"
  local out
  if [ "$TWO_SERVER_MODE" = "1" ]; then
    if [ -z "$SSH_TARGET" ]; then
      echo ""
      return 1
    fi
    if [ ! -f "$SSH_KEY" ]; then
      echo ""
      return 1
    fi
    out=$(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/opt/tak-guarddog/known_hosts -o ConnectTimeout=10 \
      "${SSH_USER}@${SSH_TARGET}" \
      "sudo -u postgres psql -d cot -t -A -c $(printf '%q' "$sql")" 2>/dev/null) || return 1
  else
    out=$(gd_psql_scalar "$sql" cot) || return 1
  fi
  # Trim whitespace
  echo "${out}" | tr -d '[:space:]'
}

# Run a non-query psql command (e.g. VACUUM)
psql_exec() {
  local sql="$1"
  if [ "$TWO_SERVER_MODE" = "1" ]; then
    if [ -z "$SSH_TARGET" ] || [ ! -f "$SSH_KEY" ]; then
      return 1
    fi
    ssh -i "$SSH_KEY" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/opt/tak-guarddog/known_hosts -o ConnectTimeout=10 \
      "${SSH_USER}@${SSH_TARGET}" \
      "sudo -u postgres psql -d cot -c $(printf '%q' "$sql")" 2>/dev/null
  else
    gd_psql_raw "$sql" cot
  fi
}

# Two-server mode requires SSH to Server One
if [ "$TWO_SERVER_MODE" = "1" ]; then
  # v10.1.4 (WS5): both branches are clean skips, not failures — exit 0 so
  # `systemctl --failed` doesn't list this unit forever on split boxes without a
  # substituted key (test8, 10.1.3 T&E). The skip is logged for diagnosis.
  if [ -z "$SSH_TARGET" ]; then
    log_line "Auto-VACUUM: two_server mode but db_host is empty, skipped (clean)"
    exit 0
  fi
  if [ ! -f "$SSH_KEY" ]; then
    log_line "Auto-VACUUM: two_server mode but SSH key not found at ${SSH_KEY}, skipped (clean)"
    exit 0
  fi
fi

# ops #1486: TAK's database is on a managed / external host (Azure, RDS) and Guard Dog has no
# SSH path to it. A leftover local PostgreSQL on this box is NOT the database TAK uses: the
# check below passes on it and the VACUUM would run on, and the size notice would measure, the
# wrong cluster. Stand down like tak-retention-guard.sh does. The `type` guard keeps this
# script working next to an older lib during an update.
if [ "$TWO_SERVER_MODE" != "1" ] && type gd_db_is_managed >/dev/null 2>&1 && gd_db_is_managed; then
  log_line "Auto-VACUUM: TAK's database is on $(gd_db_host | tr -cd 'A-Za-z0-9._:-'), not this box, and Guard Dog has no SSH access to it; nothing was checked or vacuumed, skipped (clean)"
  exit 0
fi

# v10.1.4 (WS5b): LOCAL mode is also a clean skip when this host has no postgres
# at all (no unix user or no psql binary) — a box whose CoT DB lives elsewhere
# but whose split config was lost (test8 2026-07-18: tak_deployment missing from
# settings.json) otherwise fails this unit on every timer fire, forever. A box
# that genuinely lost its local DB has louder alarms (db-watch, TAK itself); a
# permanently failed vacuum unit is pure noise. The skip is logged for diagnosis.
if [ "$TWO_SERVER_MODE" != "1" ]; then
  if ! id -u postgres >/dev/null 2>&1 || ! command -v psql >/dev/null 2>&1; then
    log_line "Auto-VACUUM: local mode but no local postgres on this host (CoT DB is remote or containerized), skipped (clean)"
    exit 0
  fi
fi

DEAD_RAW=$(psql_scalar "$DEAD_SQL")
if [ -z "$DEAD_RAW" ]; then
  if [ "$TWO_SERVER_MODE" = "1" ]; then
    log_line "Auto-VACUUM: could not read dead tuple count (SSH/psql failed), two_server=1 target=${SSH_USER}@${SSH_TARGET}, skipped"
  else
    log_line "Auto-VACUUM: could not read dead tuple count (local psql failed), two_server=0, skipped"
  fi
  exit 1
fi

# Ensure numeric. ops #628: digits only BEFORE any $(( )). This text comes from psql (the
# postgres account, the DB container or the remote DB host), not from us.
DEAD_RAW=$(printf '%s' "$DEAD_RAW" | tr -d '[:space:]')
case "$DEAD_RAW" in
  ''|*[!0-9]*) log_line "Auto-VACUUM: dead tuple count is not a number, skipped"; exit 1 ;;
esac
DEAD_COUNT=$DEAD_RAW

if [ "$DEAD_COUNT" -gt "$DEAD_TUP_THRESHOLD" ]; then
  if ! psql_exec "VACUUM ANALYZE;"; then
    log_line "Auto-VACUUM: ${DEAD_COUNT} dead tuples found, VACUUM ANALYZE failed"
    exit 1
  fi
  log_line "Auto-VACUUM: ${DEAD_COUNT} dead tuples found, ran VACUUM ANALYZE"

  COT_BYTES_RAW=$(psql_scalar "$SIZE_SQL")
  COT_BYTES_RAW=$(printf '%s' "$COT_BYTES_RAW" | tr -d '[:space:]')
  case "$COT_BYTES_RAW" in ''|*[!0-9]*) COT_BYTES_RAW=0 ;; esac   # ops #628
  COT_BYTES=$COT_BYTES_RAW
  if [ "$COT_BYTES" -gt "$SIZE_THRESHOLD_BYTES" ]; then
    COT_GB=$((COT_BYTES / 1024 / 1024 / 1024))
    TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    SUBJ="TAK Server CoT post-VACUUM size (${COT_GB}GB) on $SERVER_IDENTIFIER - consider VACUUM FULL"
    BODY="Guard Dog ran VACUUM ANALYZE because dead tuples exceeded ${DEAD_TUP_THRESHOLD}.

After VACUUM ANALYZE, the CoT database is still about ${COT_GB}GB (threshold for this notice: ${SIZE_THRESHOLD_GB}GB).

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Database: cot

VACUUM ANALYZE updates statistics and reclaims space that autovacuum can return without an exclusive lock. If you still need to reclaim disk space from deleted rows (bloat), plan a maintenance window and consider:

  sudo -u postgres psql -d cot -c 'VACUUM FULL;'

VACUUM FULL locks tables and can take a long time on large databases; use only when necessary.

See also: CoT retention settings and tak-db-cleanup / retention jobs.
"
    echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
  fi
else
  log_line "Auto-VACUUM: ${DEAD_COUNT} dead tuples found, below threshold (1M), skipped"
fi

exit 0
