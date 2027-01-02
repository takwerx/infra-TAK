#!/bin/bash
# ops #2276: maintenance mode. The operator set an end time in the console (epoch seconds in
# /var/lib/takguard/maintenance). Change nothing until it passes. Same rules as gd_maintenance in the lib.
_gd_mt="$(head -c 12 /var/lib/takguard/maintenance 2>/dev/null | tr -cd '0-9')"
[ -n "$_gd_mt" ] && [ "${#_gd_mt}" -le 10 ] && [ "$(date +%s)" -lt "$_gd_mt" ] 2>/dev/null && [ "$_gd_mt" -le $(( $(date +%s) + 262800 )) ] && exit 0
# Guard Dog: Remote Database monitor.
# Works for two-server mode (SSH-managed DB on Server One) and
# external/managed DB mode (AWS RDS, Azure, etc. — TCP-only, no SSH).
#
# Placeholders replaced at deploy time:
#   DB_HOST_PLACEHOLDER        → Server One IP/hostname or managed DB endpoint
#   DB_PORT_PLACEHOLDER        → Database port (default 5432)
#   SSH_KEY_PLACEHOLDER        → SSH key path (empty for managed DB mode)
#   SSH_USER_PLACEHOLDER       → SSH user (empty for managed DB mode)
#   EXTERNAL_DB_PLACEHOLDER    → "true" for managed DB, "" for two-server
#   ALERT_EMAIL_PLACEHOLDER    → Alert email (empty = no email)
#
# v10.1.1 (F9 — NCTAK-2.0 field report, 4500+ false "not healthy" emails while
# the DB was verifiably fine):
#   - TCP reachability is the AUTHORITATIVE health signal. It ALONE gates the
#     "database not healthy / manual intervention" alert AND the remote restart.
#   - The SSH probe (pg_isready + sudo -u postgres psql) is a MANAGEMENT-CHANNEL
#     check only. When it fails but TCP is up, that is a monitoring/access issue,
#     NOT a DB outage: emit a distinct low-severity "management channel degraded"
#     note (naming the exact failing leg) and NEVER restart the database.
#   - Storm cap: identical failure state backs off hourly → daily after 24h;
#     resets the moment the state changes.
#   - sudo -n everywhere so a password prompt fails fast and is distinguishable.
#
# v10.2.11 (GH #99 — a split install restarted a HEALTHY production PostgreSQL five
# times, and logged "is down, restart FAILED" 1,540 times over two months, after the
# operator restricted the shared SSH key to rsync for their own backups):
#   - TCP failing from HERE is not proof the database is down. It is just as often this
#     node's own network (the field box had lost outbound connectivity on one of those
#     days). The restart now needs Server One ITSELF to say PostgreSQL is not responding
#     (pg_isready rc 2 over SSH). Cannot ask, or it says up / starting -> no restart.
#   - Daily cap: at most 3 database restarts per 24 h, like the 8089 check. Before this a
#     real outage that the restart could not fix was restarted on EVERY run, every 2 min.
#   - The probe's and the restart's real output are logged. "ssh connect/auth failed"
#     was also what a key restricted to a forced command produced — it connects fine,
#     it just runs something else — so the log said nothing about why.
#
# v10.2.19 (ops #74 — a split box logged "mgmt channel degraded — pg_isready rc=1" every
# 2 min for days, 3,900+ lines, while TAK Server had 107 clients on that very database and
# the same probe's `sudo -u postgres psql` passed):
#   - pg_isready ran with NO -h/-p, so it asked whatever the SSH user's defaults point at
#     (default socket, PGHOST/PGPORT in its environment, pg_wrapper's per-user cluster
#     choice) — not the database TAK uses. rc 1 means a server answered "cannot connect
#     now" (starting up / in recovery): some other cluster. It now asks DB_HOST:DB_PORT,
#     the endpoint TAK Server connects to, and falls back to the local socket on DB_PORT
#     (for a DB_HOST that does not route back to itself). Its output is logged.
#   - restarts.log gets a line when something changes or an alert goes out, not every run.
#     The email was already capped hourly → daily; the log line was not.
#
# v10.2.25 (ops #132 — a split box's Server One logged `FATAL: no pg_hba.conf entry for
# host "<its own IP>", user "root", database "root"` on every run):
#   - pg_isready ran as the SSH user, so it connected as a ROLE of that name. There is no
#     such role and no pg_hba line for it, and the server logs every refused connection.
#     It now asks first as the postgres OS user over the local socket on DB_PORT (peer
#     auth: it authenticates, so nothing is logged). Only when that is not "up" does it
#     also ask DB_HOST:DB_PORT, and, if this SSH user cannot sudo to postgres, the local
#     socket as itself, as before. Same livelier-answer rule.

# ops #1984 (a Rocky/RHEL database host logged "pg_isready not found in PATH on Server One"
# every 2 min and sent the "management channel degraded" alert after 3 probes, while the
# database was healthy): PGDG on Rocky/RHEL installs the PostgreSQL tools in
# /usr/pgsql-NN/bin, which is not in the SSH user's PATH, so `command -v pg_isready` found
# nothing and the probe returned 127. The probe now looks in PATH first, then the newest
# /usr/pgsql-*/bin and /usr/lib/postgresql/*/bin. `psql` gets the same lookup, but only when
# the bare name fails with 127. Ubuntu hosts find pg_isready in PATH, so nothing changes there.

# ops #488 (test8 emailed "management channel degraded" at 2:43 AM PT after ONE SSH probe
# timed out on port 22, with the database port open and TAK using it normally; same on
# Oct 24, 28, 31 and Nov 1):
#   - mgmt_degraded needs MGMT_ALERT_AFTER (3) failed probes IN A ROW, one per timer run
#     (2 min apart, so about 4-6 min), before it emails. One timeout is logged as a blip
#     and nothing is sent. A passing probe resets the count. The db_down path already
#     needed 3 in a row and still does, so a real outage alerts within a few minutes.
#   - The email names the check that failed and what the database port did at the same moment.

# v10.3.0 W4.e: while the console is upgrading / updating / rebooting the database server,
# a stopped PostgreSQL is the job working, not an outage — never restart it mid-dpkg.
source /opt/tak-guarddog/_gd-tak-lib.sh 2>/dev/null || true
type gd_tak_managed_externally >/dev/null 2>&1 && gd_tak_managed_externally tak-remotedb-watch && exit 0
type gd_dbserver_standdown >/dev/null 2>&1 && gd_dbserver_standdown tak-remotedb-watch && exit 0

SERVER_IDENTIFIER=$(cat /opt/tak-guarddog/server_identifier 2>/dev/null || echo "$(hostname)")
DB_HOST="DB_HOST_PLACEHOLDER"
DB_PORT="DB_PORT_PLACEHOLDER"
SSH_KEY="SSH_KEY_PLACEHOLDER"
SSH_USER="SSH_USER_PLACEHOLDER"
EXTERNAL_DB="EXTERNAL_DB_PLACEHOLDER"

ALERT_SENT_FILE="/var/lib/takguard/remotedb_alert_sent"            # db_down alert dedupe
DEGRADED_SENT_FILE="/var/lib/takguard/remotedb_mgmt_degraded_sent" # mgmt-degraded dedupe
LAST_RESTART_FILE="/var/lib/takguard/last_restart_time"
FAIL_COUNT_FILE="/var/lib/takguard/remotedb_fail_count"            # consecutive TCP-down count
MGMT_FAIL_COUNT_FILE="/var/lib/takguard/remotedb_mgmt_fail_count"  # consecutive SSH-probe failures
MGMT_ALERT_AFTER=3                                                 # probes in a row before the email
STATE_FILE="/var/lib/takguard/remotedb_state"                     # last state (storm-cap reset)
STATE_SINCE_FILE="/var/lib/takguard/remotedb_state_since"         # epoch current state began
DB_RESTART_COUNT_FILE="/var/lib/takguard/remotedb_restart_count_24h"
DB_RESTART_WINDOW_FILE="/var/lib/takguard/remotedb_restart_window"
LOGGED_FILE="/var/lib/takguard/remotedb_last_logged"              # restarts.log dedupe
MAX_DAILY_DB_RESTARTS=3
mkdir -p /var/lib/takguard /var/log/takguard

SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/opt/tak-guarddog/known_hosts -o ConnectTimeout=10 -o BatchMode=yes)

# Skip during boot grace period
if [ -f "$LAST_RESTART_FILE" ]; then
  LAST_RESTART=$(cat "$LAST_RESTART_FILE")
  CURRENT_TIME=$(date +%s)
  if [ $((CURRENT_TIME - LAST_RESTART)) -lt 900 ]; then
    exit 0
  fi
fi

# ── Check 1: TCP connectivity — the authoritative "is the DB reachable" signal ──
TCP_OK=true
if ! timeout 6 bash -c '</dev/tcp/"$1"/"$2"' _ "$DB_HOST" "$DB_PORT" >/dev/null 2>&1; then   # ops #2255: host and port as arguments, not command text
  TCP_OK=false
fi

# ── Check 2: SSH management probe (two-server only) — diagnostic, never gating a restart ──
# Distinguish the failing leg: ssh reachability vs pg_isready vs passwordless sudo.
SSH_MGMT_OK=true
SSH_DETAIL=""
PR=""   # pg_isready rc ON Server One: 0 up, 1 rejecting (starting), 2 no response, 3 no attempt
PG_OUT=""
if [ "$EXTERNAL_DB" != "true" ] && [ -n "$SSH_KEY" ] && [ -f "$SSH_KEY" ]; then
  # Ask the cluster on DB_PORT as postgres over the local socket (silent in the server log);
  # if that is not up, ask the endpoint TAK uses (DB_HOST:DB_PORT), and without sudo to
  # postgres also the local socket as this user. Keep the livelier answer
  # (0 up > 1 rejecting > 2 no response). A sudo refusal is not a pg_isready answer.
  PROBE=$(ssh -i "$SSH_KEY" "${SSH_OPTS[@]}" "${SSH_USER}@${DB_HOST}" \
    "H=$(printf '%q' "$DB_HOST"); P=$(printf '%q' "$DB_PORT"); "'PR=127; PO=""; AS_PG=""; \
     pick() { if [ "$PR" = 127 ] || [ "$2" = 0 ] || { [ "$2" = 1 ] && [ "$PR" != 1 ]; }; then PR=$2; PO=$1; \
              else PO="$PO / $1"; fi; }; \
     fpg() { C=$(command -v "$1" 2>/dev/null); if [ -n "$C" ]; then echo "$C"; return; fi; \
             for D in $(ls -d /usr/pgsql-*/bin /usr/lib/postgresql/*/bin 2>/dev/null | sort -rV); do \
               if [ -x "$D/$1" ]; then echo "$D/$1"; return; fi; done; }; \
     PGI=$(fpg pg_isready); \
     if [ -n "$PGI" ]; then \
       O=$(sudo -n -u postgres "$PGI" -p "$P" 2>&1); R=$?; \
       case "$O" in *" - accepting"*|*" - rejecting"*|*" - no response"*|*" - no attempt"*) \
         AS_PG=1; pick "$O" "$R" ;; esac; \
       if [ "$PR" != 0 ]; then O=$("$PGI" -h "$H" -p "$P" 2>&1); pick "$O" "$?"; fi; \
       if [ "$PR" != 0 ] && [ -z "$AS_PG" ]; then O=$("$PGI" -p "$P" 2>&1); pick "$O" "$?"; fi; \
     fi; \
     sudo -n -u postgres psql -lqt >/dev/null 2>&1; SU=$?; \
     if [ "$SU" = 127 ]; then PSQ=$(fpg psql); [ -n "$PSQ" ] && { sudo -n -u postgres "$PSQ" -lqt >/dev/null 2>&1; SU=$?; }; fi; \
     echo "SSHOK PR=$PR SU=$SU"; \
     echo "PGOUT $PO" | tr "\n" " "' 2>&1)
  SSH_RC=$?
  if ! printf '%s' "$PROBE" | grep -q "SSHOK"; then
    SSH_MGMT_OK=false
    PROBE_OUT=$(printf '%s' "$PROBE" | tr '\n' ' ' | cut -c1-200)
    if [ "$SSH_RC" = "255" ]; then
      SSH_DETAIL="ssh connect/auth failed: ${PROBE_OUT:-no output}"
    else
      # ssh itself worked (255 is ssh's own error) but our command did not run — the
      # signature of a key restricted to a forced command on Server One.
      SSH_DETAIL="ssh connected but the probe did not run (rc $SSH_RC; is this key restricted to a forced command on Server One?): ${PROBE_OUT:-no output}"
    fi
  else
    OKLINE=$(printf '%s\n' "$PROBE" | grep -m1 "SSHOK")
    PR=$(printf '%s' "$OKLINE" | sed -n 's/.*PR=\([0-9]*\).*/\1/p')
    SU=$(printf '%s' "$OKLINE" | sed -n 's/.*SU=\([0-9]*\).*/\1/p')
    PG_OUT=$(printf '%s\n' "$PROBE" | sed -n 's/^PGOUT //p' | head -1 | sed 's/ *$//' | cut -c1-200)
    [ "$PR" = "127" ] && { SSH_MGMT_OK=false; SSH_DETAIL="pg_isready not found on Server One (not in PATH, /usr/pgsql-*/bin or /usr/lib/postgresql/*/bin)"; }
    [ "$PR" != "0" ] && [ "$PR" != "127" ] && { SSH_MGMT_OK=false; SSH_DETAIL="pg_isready rc=$PR on $DB_HOST:$DB_PORT (${PG_OUT:-no output})"; }
    [ "$SU" != "0" ] && { SSH_MGMT_OK=false; SSH_DETAIL="${SSH_DETAIL:+$SSH_DETAIL; }sudo -n -u postgres psql rc=$SU (needs NOPASSWD sudo for the GD user)"; }
  fi
fi

# ── Determine state ──
if $TCP_OK && $SSH_MGMT_OK; then
  STATE="healthy"
elif ! $TCP_OK; then
  STATE="db_down"          # real outage: DB port unreachable
else
  STATE="mgmt_degraded"    # DB reachable, SSH management probe failing
fi

# Healthy → clear every state file and exit (one "healthy again" line if a problem was logged)
if [ "$STATE" = "healthy" ]; then
  if [ -f "$LOGGED_FILE" ]; then
    echo "$(date): remote DB ($DB_HOST) checks healthy again (was: $(cat "$LOGGED_FILE"))" >> /var/log/takguard/restarts.log
  fi
  rm -f "$ALERT_SENT_FILE" "$DEGRADED_SENT_FILE" "$FAIL_COUNT_FILE" "$MGMT_FAIL_COUNT_FILE" "$STATE_FILE" "$STATE_SINCE_FILE" "$LOGGED_FILE"
  exit 0
fi

# ── Storm cap: track state + first-seen; hourly under 24h, daily after ──
NOW=$(date +%s)
PREV_STATE=""; [ -f "$STATE_FILE" ] && PREV_STATE=$(cat "$STATE_FILE")
if [ "$STATE" != "$PREV_STATE" ]; then
  echo "$STATE" > "$STATE_FILE"
  echo "$NOW"   > "$STATE_SINCE_FILE"
  rm -f "$ALERT_SENT_FILE" "$DEGRADED_SENT_FILE" "$FAIL_COUNT_FILE" "$MGMT_FAIL_COUNT_FILE"   # new state → count afresh
fi
STATE_SINCE=$NOW; [ -f "$STATE_SINCE_FILE" ] && STATE_SINCE=$(cat "$STATE_SINCE_FILE")
DEDUPE_MIN=60
[ $((NOW - STATE_SINCE)) -ge 86400 ] && DEDUPE_MIN=1440
TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

# restarts.log line for a non-healthy run: written when the situation changes (new state,
# new failing leg, new outcome), when $3=always (a restart was attempted), or once per
# alert window (hourly, daily after 24 h). Not every 2-minute run: that was 3,900+ lines.
log_event() {  # $1=line  $2=what (what changed is judged on this)  $3=always|""
  if [ "$3" != "always" ] && [ -f "$LOGGED_FILE" ] && [ "$(cat "$LOGGED_FILE")" = "$2" ] \
     && [ -z "$(find "$LOGGED_FILE" -mmin +"$DEDUPE_MIN" 2>/dev/null)" ]; then
    return 0
  fi
  echo "$(date): $1" >> /var/log/takguard/restarts.log
  printf '%s\n' "$2" > "$LOGGED_FILE"
}

send_alert() {  # $1=subject  $2=body  $3=dedupe_file
  if [ -f "$3" ] && [ -z "$(find "$3" -mmin +"$DEDUPE_MIN" 2>/dev/null)" ]; then return 0; fi
  touch "$3"
  echo -e "$2" | /opt/tak-guarddog/send-alert-email.sh "$1" "ALERT_EMAIL_PLACEHOLDER"
  if [ -f /opt/tak-guarddog/sms_send.sh ]; then
    TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"; printf '%s' "$2" > "$TMPF"
    /opt/tak-guarddog/sms_send.sh "$1" "$TMPF" 2>/dev/null || true; rm -f "$TMPF"
  fi
}

# ── mgmt_degraded: DB is UP, only the SSH management probe fails ──────────────
# No restart. No "manual intervention". A distinct, low-severity, self-fixable note.
if [ "$STATE" = "mgmt_degraded" ]; then
  # One failed probe is a blip (ops #488): count runs in a row, email only at MGMT_ALERT_AFTER.
  MGMT_FAILS=0; [ -f "$MGMT_FAIL_COUNT_FILE" ] && MGMT_FAILS=$(cat "$MGMT_FAIL_COUNT_FILE")
  MGMT_FAILS=$((MGMT_FAILS + 1)); echo "$MGMT_FAILS" > "$MGMT_FAIL_COUNT_FILE"
  if [ "$MGMT_FAILS" -lt "$MGMT_ALERT_AFTER" ]; then
    echo "$(date): remote DB ($DB_HOST) SSH management probe failed ($MGMT_FAILS of $MGMT_ALERT_AFTER in a row, database port open, no alert yet) — $SSH_DETAIL" >> /var/log/takguard/restarts.log
    exit 0
  fi
  SUBJ="Guard Dog: remote DB management channel degraded on $SERVER_IDENTIFIER"
  BODY="Guard Dog's SSH management probe to Server One is failing, but the database itself is HEALTHY.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Check that failed: SSH management probe to $SSH_USER@$DB_HOST ($MGMT_FAILS probes in a row, about 2 minutes apart)
Database port at the same moment: OPEN — TCP $DB_HOST:$DB_PORT answered and TAK Server is using it normally.
Failing leg: $SSH_DETAIL

This is a MONITORING/ACCESS issue on Guard Dog's SSH health check — NOT a database
outage. No restart was attempted and none is needed.

Reproduce from this server:
  ssh ${SSH_USER}@${DB_HOST} 'sudo -n -u postgres pg_isready -p $DB_PORT; pg_isready -h $DB_HOST -p $DB_PORT; sudo -n -u postgres psql -lqt'

Fix on Server One ($DB_HOST): ensure the Guard Dog SSH user ($SSH_USER) has
pg_isready (in PATH, /usr/pgsql-*/bin or /usr/lib/postgresql/*/bin) and passwordless sudo
for the postgres user, e.g.:
  $SSH_USER ALL=(postgres) NOPASSWD: /usr/bin/psql, /usr/bin/pg_isready

(This alert backs off to daily after 24h of the same state.)
"
  send_alert "$SUBJ" "$BODY" "$DEGRADED_SENT_FILE"
  log_event "mgmt channel degraded (DB reachable) — $SSH_DETAIL — no restart" "mgmt channel degraded: $SSH_DETAIL"
  exit 0
fi

# ── db_down: TCP is actually unreachable — the real outage path ───────────────
FAIL_COUNT=0; [ -f "$FAIL_COUNT_FILE" ] && FAIL_COUNT=$(cat "$FAIL_COUNT_FILE")
FAIL_COUNT=$((FAIL_COUNT + 1)); echo "$FAIL_COUNT" > "$FAIL_COUNT_FILE"
[ "$FAIL_COUNT" -lt 3 ] && exit 0

# Restart authority: TCP is down from here (we are here) AND Server One itself says
# PostgreSQL is not responding. Anything less is "cannot determine", and an unknown
# state is never restarted. Two-server only; a managed/external DB is never restarted.
# OUTCOME: external | restarted | restart_failed | capped | unconfirmed
OUTCOME="unconfirmed"
WHY=""
RESTART_OUT=""
if [ "$EXTERNAL_DB" = "true" ]; then
  OUTCOME="external"
elif [ -z "$SSH_KEY" ] || [ ! -f "$SSH_KEY" ]; then
  WHY="Guard Dog has no SSH key for Server One, so it cannot check PostgreSQL there."
elif ! $SSH_MGMT_OK && [ -z "$PR" ]; then
  WHY="Guard Dog could not ask Server One: $SSH_DETAIL"
elif [ "$PR" = "0" ]; then
  WHY="Server One reports PostgreSQL is UP and accepting connections locally. The problem is the network path from this node to $DB_HOST:$DB_PORT (firewall, routing, or this node's own connectivity), not the database."
elif [ "$PR" = "1" ]; then
  WHY="Server One reports PostgreSQL is rejecting connections (starting up or in recovery). Guard Dog does not restart a database that is coming up."
elif [ "$PR" != "2" ]; then
  WHY="pg_isready on Server One could not tell (rc $PR)."
else
  # Confirmed down. Daily cap — 3 per 24 h, same as the TAK Server restarts.
  _window_start=$(cat "$DB_RESTART_WINDOW_FILE" 2>/dev/null || echo 0)
  if [ $((NOW - _window_start)) -ge 86400 ]; then
    echo "$NOW" > "$DB_RESTART_WINDOW_FILE"
    echo 0 > "$DB_RESTART_COUNT_FILE"
  fi
  _daily=$(cat "$DB_RESTART_COUNT_FILE" 2>/dev/null || echo 0)
  if [ "$_daily" -ge "$MAX_DAILY_DB_RESTARTS" ]; then
    OUTCOME="capped"
  else
    echo $((_daily + 1)) > "$DB_RESTART_COUNT_FILE"
    echo 0 > "$FAIL_COUNT_FILE"   # the next attempt needs 3 fresh consecutive failures
    # ops #1338: restart the cluster that SERVES $DB_PORT (pg_lsclusters), never a hardcoded
    # 15: after the 5.8 split migration the old PostgreSQL 15 sits stopped next to 18, and
    # `pg_ctlcluster 15 main restart` succeeded on THAT while 18 stayed down. The text between
    # the markers is the same as _PG_CTL_SH in app.py (a test keeps them identical).
    read -r -d '' PGCTL_SH <<'PGCTL_EOF' || true
# pgctl-begin
pgctl() {
A="$1"; P="${2:-5432}"; S=""
if command -v pg_lsclusters >/dev/null 2>&1; then
  L=$(pg_lsclusters -h 2>/dev/null)
  S=$(printf '%s\n' "$L" | awk -v p="$P" '$3==p {print $1" "$2}' | sort -n | tail -1)
  [ -n "$S" ] || S=$(printf '%s\n' "$L" | awk 'NF {print $1" "$2}' | sort -n | tail -1)
fi
if [ -n "$S" ]; then
  set -- $S
  sudo -n pg_ctlcluster "$1" "$2" "$A" 2>&1 || sudo -n systemctl "$A" "postgresql@$1-$2" 2>&1
  return $?
fi
U=""
for u in $(systemctl list-units --all --type=service --no-legend 'postgresql-*.service' 2>/dev/null | awk '{print $1}' | sed 's/\.service$//' | sort -V -r); do
  systemctl is-active --quiet "$u" 2>/dev/null && { U="$u"; break; }
done
[ -n "$U" ] || U=$(systemctl list-unit-files --no-legend 'postgresql-*.service' 2>/dev/null | awk '{print $1}' | sed 's/\.service$//' | sort -V | tail -1)
[ -n "$U" ] || U=postgresql
sudo -n systemctl "$A" "$U" 2>&1
}
# pgctl-end
PGCTL_EOF
    PGCTL_PORT=$(printf '%d' "$DB_PORT" 2>/dev/null) || PGCTL_PORT=5432
    RESTART_OUT=$(ssh -i "$SSH_KEY" "${SSH_OPTS[@]}" "${SSH_USER}@${DB_HOST}" \
      "$PGCTL_SH
pgctl restart $PGCTL_PORT" 2>&1 \
      | tr '\n' ' ' | cut -c1-200)
    sleep 5
    if timeout 6 bash -c '</dev/tcp/"$1"/"$2"' _ "$DB_HOST" "$DB_PORT" >/dev/null 2>&1; then
      OUTCOME="restarted"
    else
      OUTCOME="restart_failed"
    fi
  fi
fi

case "$OUTCOME" in
  external)
    RESTART_MSG="This is a managed/external database (RDS, Azure, etc.). Guard Dog cannot restart it automatically. Contact your cloud provider or database administrator to investigate." ;;
  restarted)
    RESTART_MSG="Server One confirmed PostgreSQL was not responding. Guard Dog restarted it and the database is now reachable again." ;;
  restart_failed)
    RESTART_MSG="Server One confirmed PostgreSQL was not responding. Guard Dog attempted a remote restart but the database is still unreachable. Manual intervention required.
Restart output: ${RESTART_OUT:-none}" ;;
  capped)
    RESTART_MSG="Server One confirms PostgreSQL is not responding, but Guard Dog has already restarted it $MAX_DAILY_DB_RESTARTS times in the last 24 hours and will not try again. Manual intervention required." ;;
  *)
    RESTART_MSG="Guard Dog did NOT restart the database: it could not confirm from Server One that PostgreSQL is down.
$WHY" ;;
esac

if [ "$EXTERNAL_DB" = "true" ]; then
  SUBJ="TAK Server Managed Database Alert on $SERVER_IDENTIFIER"
  BODY="The managed database endpoint ($DB_HOST:$DB_PORT) is not reachable from this TAK Server.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Consecutive failures: $FAIL_COUNT
Details: TCP port $DB_PORT on $DB_HOST is not reachable.

$RESTART_MSG

Check from this server:
  timeout 5 bash -c '</dev/tcp/$DB_HOST/$DB_PORT' && echo OPEN || echo CLOSED
  pg_isready -h $DB_HOST -p $DB_PORT

Actions:
  - Check your cloud provider console for database status and maintenance windows
  - Verify security group / firewall rules allow traffic from this VM to $DB_HOST:$DB_PORT
  - Check for scheduled maintenance or failover events

(This alert backs off to daily after 24h of the same state.)
"
else
  SUBJ="TAK Server Remote Database Alert on $SERVER_IDENTIFIER"
  BODY="The remote database server ($DB_HOST:$DB_PORT) is UNREACHABLE (TCP port closed).

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Consecutive failures: $FAIL_COUNT
Details: TCP port $DB_PORT on $DB_HOST is not reachable.

$RESTART_MSG

Check from this server:
  timeout 5 bash -c '</dev/tcp/$DB_HOST/$DB_PORT' && echo OPEN || echo CLOSED

Check on Server One ($DB_HOST):
  pg_isready -h $DB_HOST -p $DB_PORT
  sudo pg_lsclusters   (the cluster on port $DB_PORT is the one TAK Server uses)
  sudo -u postgres psql -lqt

(This alert backs off to daily after 24h of the same state.)
"
fi

send_alert "$SUBJ" "$BODY" "$ALERT_SENT_FILE"
case "$OUTCOME" in
  external)
    log_event "Managed DB ($DB_HOST) unreachable (TCP closed) — no auto-restart (external provider)" "db down: external" ;;
  restarted)
    log_event "Remote DB ($DB_HOST) TCP down, PostgreSQL confirmed down on Server One, restarted successfully via SSH" "db down: restarted" always ;;
  restart_failed)
    log_event "Remote DB ($DB_HOST) TCP down, PostgreSQL confirmed down on Server One, restart FAILED — ${RESTART_OUT:-no output}" "db down: restart failed" always ;;
  capped)
    log_event "Remote DB ($DB_HOST) confirmed down but daily restart cap ($MAX_DAILY_DB_RESTARTS) reached — manual intervention required" "db down: capped" ;;
  *)
    log_event "Remote DB ($DB_HOST) TCP down — NOT restarted, state not confirmed on Server One: $WHY" "db down: not restarted: $WHY" ;;
esac
