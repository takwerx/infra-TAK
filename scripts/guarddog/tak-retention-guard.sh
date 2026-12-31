#!/bin/bash
# ops #2276: maintenance mode. The operator set an end time in the console (epoch seconds in
# /var/lib/takguard/maintenance). Change nothing until it passes. Same rules as gd_maintenance in the lib.
_gd_mt="$(head -c 12 /var/lib/takguard/maintenance 2>/dev/null | tr -cd '0-9')"
[ -n "$_gd_mt" ] && [ "${#_gd_mt}" -le 10 ] && [ "$(date +%s)" -lt "$_gd_mt" ] 2>/dev/null && [ "$_gd_mt" -le $(( $(date +%s) + 262800 )) ] && exit 0
# Guard Dog: CoT retention safety net.
# Kills long-running DELETE queries on cot_router that indicate TAK Server
# retention is stuck (overlapping runs, massive single-transaction deletes).
# Then runs batched deletes in small chunks so the table stays manageable.
# It deletes only what TAK Server's own retention would: mission-linked rows and
# legacy GeoChat are never touched (see "Which rows are expired" below).
#
# Intended to run every 15 minutes (systemd timer).
#
# Modes:
#   - Local: PostgreSQL on this host → sudo -u postgres psql -d cot
#   - Two-server: /opt/tak-guarddog/guarddog.conf has two_server=true → SSH to
#     Server One and run psql there.
#
# Placeholders replaced at deploy time:
#   DB_HOST_PLACEHOLDER        → Server One IP/hostname
#   SSH_KEY_PLACEHOLDER        → SSH private key path
#   SSH_USER_PLACEHOLDER       → SSH user
#   ALERT_EMAIL_PLACEHOLDER    → Alert email (empty = no email)
#
# v10.0.1: single-server local psql goes through _gd-tak-lib.sh so a
# containerized DB (takserver-db) is reached via docker exec; the two-server
# SSH path and native-local path are unchanged.
source /opt/tak-guarddog/_gd-tak-lib.sh 2>/dev/null || true
type gd_stack_restore_standdown >/dev/null 2>&1 && gd_stack_restore_standdown tak-retention-guard && exit 0
type gd_tak_managed_externally >/dev/null 2>&1 && gd_tak_managed_externally tak-retention-guard && exit 0
# v10.3.0 W4.e: the console is upgrading / updating / rebooting the database server — stand down.
type gd_dbserver_standdown >/dev/null 2>&1 && gd_dbserver_standdown tak-retention-guard && exit 0

SERVER_IDENTIFIER=$(cat /opt/tak-guarddog/server_identifier 2>/dev/null || echo "$(hostname)")
GUARDDOG_CONF="/opt/tak-guarddog/guarddog.conf"

SSH_KEY="SSH_KEY_PLACEHOLDER"
SSH_USER="SSH_USER_PLACEHOLDER"
DB_HOST="DB_HOST_PLACEHOLDER"

# Kill DELETE queries running longer than this (minutes)
KILL_THRESHOLD_MIN=30

# Batched delete: rows per chunk and sleep between chunks (seconds)
BATCH_SIZE=50000
BATCH_SLEEP=2

# Max batched-delete iterations per run (safety cap: 50k × 200 = 10M rows max)
MAX_BATCHES=200

# Orphaned data_feed_cot batches per run (Step 2b): 50k × 100 = 5M rows. Kept below
# MAX_BATCHES so both loops together stay well inside the unit's 30-min timeout.
ORPHAN_MAX_BATCHES=100

# Parse guarddog.conf
TWO_SERVER_MODE=0
REMOTE_DB_HOST=""
if [ -f "$GUARDDOG_CONF" ]; then
  # v0.9.29 CRIT-07: replaced `eval "$(python3 ...)"` with newline-delimited
  # read so guarddog.conf values never reach a shell evaluator.
  {
    IFS= read -r TWO_SERVER_MODE
    IFS= read -r REMOTE_DB_HOST
  } < <(python3 - <<'PY'
import json, os
p = "/opt/tak-guarddog/guarddog.conf"
two = "0"; host = ""
if os.path.isfile(p):
    try:
        with open(p) as f:
            c = json.load(f)
        if c.get("two_server"):
            two = "1"
        host = str(c.get("db_host") or "")
    except Exception:
        pass
print(two)
print(host)
PY
  )
  TWO_SERVER_MODE="${TWO_SERVER_MODE:-0}"
fi

SSH_TARGET="${REMOTE_DB_HOST:-$DB_HOST}"

mkdir -p /var/log/takguard
LOG_FILE="/var/log/takguard/restarts.log"

log_line() {
  echo "$(date): $1" >> "$LOG_FILE"
}

# Run a query and return raw output (for scalars, use -t -A)
psql_scalar() {
  local sql="$1"
  if [ "$TWO_SERVER_MODE" = "1" ]; then
    [ -z "$SSH_TARGET" ] || [ ! -f "$SSH_KEY" ] && return 1
    ssh -i "$SSH_KEY" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/opt/tak-guarddog/known_hosts -o ConnectTimeout=10 \
      "${SSH_USER}@${SSH_TARGET}" \
      "sudo -u postgres psql -d cot -t -A -c $(printf '%q' "$sql")" 2>/dev/null
  else
    gd_psql_scalar "$sql" cot
  fi
}

# Run a command and return full output (for DELETE row count parsing)
psql_raw() {
  local sql="$1"
  if [ "$TWO_SERVER_MODE" = "1" ]; then
    [ -z "$SSH_TARGET" ] || [ ! -f "$SSH_KEY" ] && return 1
    ssh -i "$SSH_KEY" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/opt/tak-guarddog/known_hosts -o ConnectTimeout=10 \
      "${SSH_USER}@${SSH_TARGET}" \
      "sudo -u postgres psql -d cot -c $(printf '%q' "$sql")" 2>/dev/null
  else
    gd_psql_raw "$sql" cot
  fi
}

# Pre-flight
if [ "$TWO_SERVER_MODE" = "1" ]; then
  # v10.2.10 (GH #98): a deploy that never substituted these leaves the literal
  # installer placeholders behind. Say so by name instead of folding it into the
  # generic skip below. (The pattern is `*_PLACEHOLDER*` on purpose: spelling out
  # a full placeholder name here would itself get substituted at deploy time.)
  case "${SSH_KEY}|${SSH_USER}|${SSH_TARGET}" in
    *_PLACEHOLDER*)
      log_line "RETENTION-GUARD: NOT RUNNING — two_server mode but the SSH key/user/host are still installer placeholders. Nothing was checked or deleted; re-deploy Guard Dog to fill them in."
      exit 0
      ;;
  esac
  if [ -z "$SSH_TARGET" ] || [ ! -f "$SSH_KEY" ]; then
    # v10.1.4 (WS5): exit 0 so `systemctl --failed` doesn't list this unit forever
    # on split boxes without a substituted key (test8, 10.1.3 T&E). v10.2.10: the
    # line no longer says "(clean)" — the guard is not protecting anything here.
    log_line "RETENTION-GUARD: NOT RUNNING — two_server mode but SSH target/key unavailable. Nothing was checked or deleted."
    exit 0
  fi
elif command -v gd_db_is_remote >/dev/null 2>&1 \
     && [ "$(gd_db_container_state)" != "true" ] && gd_db_is_remote; then
  # v10.2.10 (GH #98): a split install the console doesn't know about (no two_server
  # in guarddog.conf) used to run in local mode, fail `sudo -u postgres` against a
  # box with no postgres user, throw the error away, and log "~0 expired rows ...
  # nothing to do" every 15 minutes — 8,824 times in a row on the reporter's box. A
  # false all-clear. Worse, an app node that DOES have a stray local postgres would
  # have had the batched delete run against the wrong database. TAK's own
  # CoreConfig says where the database is; if that is another host, stop here.
  log_line "RETENTION-GUARD: NOT RUNNING — TAK's database is on $(gd_db_host), not this box, and Guard Dog has no SSH access configured for it. Nothing was checked or deleted."
  exit 0
fi

# v10.2.10 (GH #98): prove the database answers before trusting any number from it.
# Every query below discards stderr, so a failed lookup used to read as an empty
# result, "0 expired rows", and a healthy-looking log line. Fail instead.
DB_PROBE=$(psql_scalar "SELECT 1;")
DB_PROBE_RC=$?
if [ "$DB_PROBE_RC" -ne 0 ] || [ "$(echo "$DB_PROBE" | tr -d '[:space:]')" != "1" ]; then
  log_line "RETENTION-GUARD: ERROR — could not query the CoT database (rc=${DB_PROBE_RC}). Nothing was checked or deleted; this is NOT an all-clear."
  exit 1
fi

# ── Step 1: Find and kill stuck DELETE queries on cot_router ──
STUCK_PIDS=$(psql_scalar "SELECT pid FROM pg_stat_activity WHERE query ILIKE '%delete%cot_router%' AND state = 'active' AND pid != pg_backend_pid() AND now() - query_start > interval '${KILL_THRESHOLD_MIN} minutes';")

KILLED=0
if [ -n "$STUCK_PIDS" ]; then
  for pid in $STUCK_PIDS; do
    pid_clean=$(echo "$pid" | tr -d '[:space:]')
    # ops #628: digits only. This text comes from psql and goes back into SQL and $(( )).
    case "$pid_clean" in ''|*[!0-9]*) continue ;; esac
    runtime=$(psql_scalar "SELECT EXTRACT(EPOCH FROM now() - query_start)::int FROM pg_stat_activity WHERE pid = ${pid_clean};")
    runtime=$(printf '%s' "$runtime" | tr -d '[:space:]')
    case "$runtime" in ''|*[!0-9]*) runtime=0 ;; esac
    runtime_min=$(( runtime / 60 ))
    psql_raw "SELECT pg_terminate_backend(${pid_clean});" >/dev/null 2>&1
    log_line "RETENTION-GUARD: killed stuck DELETE pid ${pid_clean} (running ${runtime_min}min)"
    KILLED=$((KILLED + 1))
  done

  # Brief pause to let terminated backends release locks
  [ "$KILLED" -gt 0 ] && sleep 3

  if [ "$KILLED" -gt 0 ]; then
    TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    SUBJ="Guard Dog: killed ${KILLED} stuck CoT DELETE(s) on $SERVER_IDENTIFIER"
    BODY="Guard Dog Retention Guard detected ${KILLED} DELETE query/queries on cot_router
running longer than ${KILL_THRESHOLD_MIN} minutes and terminated them.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS

Stuck retention DELETEs cause memory bloat, swap exhaustion, and high CPU.
Guard Dog will now run batched cleanup to remove expired rows safely.

If this keeps happening, increase TAK Server retention run frequency
(e.g. hourly instead of daily) in the Web Admin data retention settings.
"
    echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
  fi
fi

# ── Step 2: Check if TAK retention is running normally (short DELETE, under threshold) ──
# v10.1.29: `pid != pg_backend_pid()` is NOT optional here. pg_stat_activity
# includes the querying backend's own query text, and this statement contains the
# substrings 'delete' and 'cot_router' inside its own ILIKE pattern — so without
# the exclusion it MATCHES ITSELF, the count is never zero, and the batched
# cleanup below is skipped on every run. nuc's log showed "1 active DELETE(s)
# running ... skipping batched cleanup" every 15 minutes indefinitely: this
# safety net had never once performed a delete on any box. (Step 1 is immune only
# because its 30-minute age bound excludes a query that just started.)
ACTIVE_DELETES=$(psql_scalar "SELECT COUNT(*) FROM pg_stat_activity WHERE query ILIKE '%delete%cot_router%' AND state = 'active' AND pid != pg_backend_pid();")
ACTIVE_DELETES=$(printf '%s' "$ACTIVE_DELETES" | tr -d '[:space:]')
case "$ACTIVE_DELETES" in ''|*[!0-9]*) ACTIVE_DELETES=0 ;; esac   # ops #628: digits only before any test

if [ "$ACTIVE_DELETES" -gt 0 ]; then
  log_line "RETENTION-GUARD: ${ACTIVE_DELETES} active DELETE(s) running (under ${KILL_THRESHOLD_MIN}min threshold), skipping batched cleanup"
  exit 0
fi

# ── Step 2b: orphaned data_feed_cot rows (GH #273) ──
# data_feed_cot links a data feed to a cot_router row (cot_router_id, data_feed_id).
# It has NO foreign key, and neither TAK's deleteCotByTtl nor the batched delete
# below touches it, so every cot_router row retention removes leaves its link
# behind. On the reporter's box it was 71.7M rows / 4.5 GB, every one pointing at a
# cot_router id that no longer existed; test6 had 45M (2.8 GB), all orphans, while
# its retention policy ran hourly. A link to a deleted row means nothing, so this
# runs whatever the retention policy is — it deletes no CoT, only dead links.
#
# Only ids below the newest cot_router row older than an hour are considered, so a
# link written in the same moment as its (not yet visible) cot_router row is never
# mistaken for an orphan. The anti-join walks data_feed_cot_cot_router_id_idx in
# order (merge anti join on cot_router_pkey), so each batch is an index range, not
# a scan of the whole table. NB: this statement contains "cot_router", so Step 1
# would treat a run of it longer than KILL_THRESHOLD_MIN as stuck — a batch takes
# seconds, and killing one that did not would be the right call anyway.
HAS_FEED_COT=$(psql_scalar "SELECT to_regclass('public.data_feed_cot') IS NOT NULL;" | tr -d '[:space:]')
if [ "$HAS_FEED_COT" = "t" ]; then
  ORPHAN_SQL="DELETE FROM data_feed_cot WHERE ctid IN (SELECT d.ctid FROM data_feed_cot d WHERE d.cot_router_id < (SELECT max(id) FROM cot_router WHERE servertime < now() - interval '1 hour') AND NOT EXISTS (SELECT 1 FROM cot_router c WHERE c.id = d.cot_router_id) LIMIT ${BATCH_SIZE});"
  ORPHANS_DELETED=0
  ORPHAN_BATCHES=0
  ORPHAN_FAILED=0
  while [ "$ORPHAN_BATCHES" -lt "$ORPHAN_MAX_BATCHES" ]; do
    type gd_maintenance >/dev/null 2>&1 && gd_maintenance tak-retention-guard && exit 0   # ops #2276: stop between batches
    DEL_OUT=$(psql_raw "$ORPHAN_SQL")
    ROW_COUNT=$(echo "$DEL_OUT" | sed -n 's/^DELETE \([0-9][0-9]*\).*/\1/p' | head -1)
    if [ -z "$ROW_COUNT" ]; then
      ORPHAN_FAILED=1
      break
    fi
    ROW_COUNT=$((ROW_COUNT + 0))
    ORPHANS_DELETED=$((ORPHANS_DELETED + ROW_COUNT))
    ORPHAN_BATCHES=$((ORPHAN_BATCHES + 1))
    [ "$ROW_COUNT" -lt "$BATCH_SIZE" ] && break
    sleep "$BATCH_SLEEP"
  done
  if [ "$ORPHAN_FAILED" = "1" ]; then
    # Not fatal: the cot_router cleanup below is the guard's main job and must still run.
    log_line "RETENTION-GUARD: ERROR — orphaned data_feed_cot delete failed in batch $((ORPHAN_BATCHES + 1)) after removing ${ORPHANS_DELETED} rows."
  elif [ "$ORPHANS_DELETED" -gt 0 ]; then
    MORE=""
    [ "$ORPHAN_BATCHES" -ge "$ORPHAN_MAX_BATCHES" ] && MORE=" (batch cap reached, more next run)"
    log_line "RETENTION-GUARD: removed ${ORPHANS_DELETED} orphaned data_feed_cot rows (links to deleted CoT) in ${ORPHAN_BATCHES} batches${MORE}"
  fi
fi

# ── Step 3: Determine retention hours from TAK's ACTUAL policy file ──
# v10.1.29: this read CoreConfig.xml's `retentionDays`, which TAK Server 5.x does
# NOT use — no 5.x box has that attribute, so RETENTION_HOURS silently fell back
# to the 24-hour default on every install. The real policy set in the Web Admin
# lives in /opt/tak/conf/retention/retention-policy.yml as dataRetentionMap.cot,
# in SECONDS (test6: `cot: 86400`).
#
# That default was a DATA-LOSS risk, not just a wrong number: on a box whose
# operator chose, say, 7 days, this script would have batch-deleted everything
# older than 24 hours — destroying six days of CoT they deliberately retained.
# It never bit the fleet only because our boxes happen to run a 1-day policy,
# which equals the default. If NO policy is set (`cot: null`, as on nuc), TAK
# deletes nothing by design, so the guard must delete nothing either.
RETENTION_HOURS=""
POLICY_YML="/opt/tak/conf/retention/retention-policy.yml"
# NOT gated on TWO_SERVER_MODE. Guard Dog runs on the TAK Server box in both
# deployment shapes — only the DATABASE is remote in two-server mode — so
# /opt/tak/conf/retention/ is local either way. The old CoreConfig read carried a
# `TWO_SERVER_MODE = 0` condition and I copied it across without questioning it,
# which combined with the new "no policy -> skip" path to disable the retention
# guard entirely on split boxes. Confirmed on test8 (two_server: true) 2026-08-10:
# the policy file is present locally with cot: 86400, yet the guard logged "no CoT
# retention policy set ... skipped" every 15 minutes.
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
  [ -n "$RH" ] && [ "$RH" -gt 0 ] 2>/dev/null && RETENTION_HOURS=$RH
fi

if [ -z "$RETENTION_HOURS" ]; then
  # No CoT retention policy configured (or unreadable). TAK deletes nothing in
  # that state; deleting anyway would destroy data the operator never asked us
  # to remove. Skip cleanly — the console's Diagnose reports the missing policy.
  log_line "RETENTION-GUARD: no CoT retention policy set in ${POLICY_YML}, nothing to enforce, skipped (clean)"
  exit 0
fi

# ── Which rows are "expired" — exactly TAK Server's own definition ──
# v10.2.10 (GH #98): this used to be every cot_router row older than the window.
# TAK's retention service (takserver-retention LocalQueryService.deleteCotByTtl)
# deliberately keeps two kinds of row, and so must we:
#   - any row whose uid belongs to a mission (mission_uid) — mission content, e.g.
#     drawn shapes. On the reporter's database that was 35,119 of 40,026 old rows;
#   - legacy GeoChat (cot_type 'b-t-f'), which TAK ages out on the GeoChat TTL,
#     not the CoT one.
# `cot_type <> 'b-t-f'` (not IS DISTINCT FROM) is TAK's own predicate: a NULL
# cot_type is kept, so the guard can never delete a row TAK itself would not.
EXPIRED_WHERE="cr.servertime < now() - interval '${RETENTION_HOURS} hours' AND cr.cot_type <> 'b-t-f' AND NOT EXISTS (SELECT 1 FROM mission_uid mu WHERE mu.uid = cr.uid)"

# ── Step 4: Quick count of expired rows ──
EXPIRED_WHERE_QUOTED=$(printf '%s' "$EXPIRED_WHERE" | sed "s/'/''/g")
# ops #129: count_estimate() is not part of TAK's schema. Calling it where it does not
# exist logged "function count_estimate(unknown) does not exist" in the PostgreSQL log on
# every run (every 15 min, ~96 lines a day). Ask pg_proc first; only call it if present.
EXPIRED_EST=''
HAS_COUNT_EST=$(psql_scalar "SELECT 1 FROM pg_proc WHERE proname = 'count_estimate' LIMIT 1;" 2>/dev/null | tr -d '[:space:]')
if [ "$HAS_COUNT_EST" = "1" ]; then
  EXPIRED_EST=$(psql_scalar "SELECT count_estimate('SELECT 1 FROM cot_router cr WHERE ${EXPIRED_WHERE_QUOTED}');" 2>/dev/null)
fi
# No count_estimate (or it failed): fall back to real COUNT with a LIMIT-based estimate
if ! [[ "$EXPIRED_EST" =~ ^[0-9]+$ ]]; then
  EXPIRED_EST=$(psql_scalar "SELECT COUNT(*) FROM (SELECT 1 FROM cot_router cr WHERE ${EXPIRED_WHERE} LIMIT 100001) sub;")
fi
EXPIRED_EST=$(echo "$EXPIRED_EST" | tr -d '[:space:]')
if ! [[ "$EXPIRED_EST" =~ ^[0-9]+$ ]]; then
  # v10.2.10 (GH #98): an empty answer is a failed lookup, not zero rows.
  log_line "RETENTION-GUARD: ERROR — expired-row count query failed (retention=${RETENTION_HOURS}h). Nothing was deleted; this is NOT an all-clear."
  exit 1
fi

if [ "$EXPIRED_EST" -lt 1000 ]; then
  log_line "RETENTION-GUARD: ~${EXPIRED_EST} expired rows (retention=${RETENTION_HOURS}h), nothing to do"
  exit 0
fi

log_line "RETENTION-GUARD: ~${EXPIRED_EST} expired rows (retention=${RETENTION_HOURS}h), starting batched delete (${BATCH_SIZE}/batch)"

# ── Step 5: Batched delete using ctid for reliable chunking ──
TOTAL_DELETED=0
BATCH_NUM=0
while [ "$BATCH_NUM" -lt "$MAX_BATCHES" ]; do
  type gd_maintenance >/dev/null 2>&1 && gd_maintenance tak-retention-guard && exit 0   # ops #2276: stop between batches
  # DELETE with subquery LIMIT; parse "DELETE NNNNN" from output
  DEL_OUT=$(psql_raw "DELETE FROM cot_router WHERE ctid IN (SELECT cr.ctid FROM cot_router cr WHERE ${EXPIRED_WHERE} LIMIT ${BATCH_SIZE});")
  ROW_COUNT=$(echo "$DEL_OUT" | sed -n 's/^DELETE \([0-9][0-9]*\).*/\1/p' | head -1)
  if [ -z "$ROW_COUNT" ]; then
    # v10.2.10 (GH #98): no "DELETE n" tag means the statement failed — report it
    # as a failure rather than as a run that happened to remove nothing.
    log_line "RETENTION-GUARD: ERROR — batched delete failed in batch $((BATCH_NUM + 1)) after removing ${TOTAL_DELETED} rows."
    exit 1
  fi
  ROW_COUNT=$((ROW_COUNT + 0))

  TOTAL_DELETED=$((TOTAL_DELETED + ROW_COUNT))
  BATCH_NUM=$((BATCH_NUM + 1))

  # If we deleted fewer than BATCH_SIZE, we're done
  if [ "$ROW_COUNT" -lt "$BATCH_SIZE" ]; then
    break
  fi

  sleep "$BATCH_SLEEP"
done

log_line "RETENTION-GUARD: batched delete complete — removed ${TOTAL_DELETED} rows in ${BATCH_NUM} batches"

# Alert if we cleaned up a significant amount
if [ "$TOTAL_DELETED" -gt 100000 ]; then
  TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  SUBJ="Guard Dog: cleaned ${TOTAL_DELETED} expired CoT rows on $SERVER_IDENTIFIER"
  BODY="Guard Dog Retention Guard ran batched cleanup on the CoT database.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Rows deleted: ${TOTAL_DELETED} (in ${BATCH_NUM} batches of up to ${BATCH_SIZE})
Retention: ${RETENTION_HOURS} hours

This prevents TAK Server's built-in retention from attempting a single
massive DELETE that can take hours and exhaust memory/swap.

If large cleanups keep happening, consider increasing TAK Server
retention run frequency (e.g. hourly) in the Web Admin settings.
"
  echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
fi

exit 0
