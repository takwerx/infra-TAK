#!/bin/bash
# Guard Dog: Remote Database Credential monitor (two-server mode).
# Validates that the martiuser password in CoreConfig.xml actually
# authenticates against PostgreSQL on Server One. On drift, auto-resyncs
# the password from Server One, patches CoreConfig.xml, restarts TAK Server,
# and sends an alert notification.
#
# Placeholders replaced at deploy time:
#   DB_HOST_PLACEHOLDER        → Server One IP/hostname
#   DB_PORT_PLACEHOLDER        → Database port (default 5432)
#   SSH_KEY_PLACEHOLDER        → SSH key path for Server One
#   SSH_USER_PLACEHOLDER       → SSH user for Server One
#   ALERT_EMAIL_PLACEHOLDER    → Alert email (empty = no email)

# ops #488 (test8 emailed "DB Credential Alert ... Check pg_hba.conf" at 3:04 AM PT after ONE
# failed password check, with the password matching on Server One and TAK using the database
# normally; the next run passed):
#   - A failed check that Server One's own password does not explain needs AUTH_ALERT_AFTER (3)
#     failures IN A ROW (one per timer run, 2 min apart) before it emails. Fewer is logged as
#     a blip. A passing check resets the count.
#   - Proven drift is still fixed at once: a fresh password that differs AND logs in is patched
#     in on the first failure, as before.
#   - If the SSH session for the check itself fails (ssh rc 255) nothing was learned about the
#     credentials: log and stand down, like the probe above.
#   - The alert says which check failed and what the database port did at the same moment.
#
# ops #511: the alert could not say WHY the login failed (wrong password, PostgreSQL restarting,
# connection dropped) because psql's error text was thrown away (2>/dev/null). Now psql's own
# first error line goes into the alert email and restarts.log. It is passed through
# pg_error_line() first: the passwords this script holds are masked, any user:password@ in a
# connection string or password= value is masked, control characters are dropped, and the line
# is cut to 300 characters. The password itself is never written anywhere.

# v10.3.0 W4.e: while the console is upgrading / updating / rebooting the database server,
# a stopped PostgreSQL is the job working, not an outage — never restart it mid-dpkg.
source /opt/tak-guarddog/_gd-tak-lib.sh 2>/dev/null || true
type gd_dbserver_standdown >/dev/null 2>&1 && gd_dbserver_standdown tak-remotedb-auth-watch && exit 0

SERVER_IDENTIFIER=$(cat /opt/tak-guarddog/server_identifier 2>/dev/null || echo "$(hostname)")
DB_HOST="DB_HOST_PLACEHOLDER"
DB_PORT="DB_PORT_PLACEHOLDER"
SSH_KEY="SSH_KEY_PLACEHOLDER"
SSH_USER="SSH_USER_PLACEHOLDER"

ALERT_SENT_FILE="/var/lib/takguard/remotedb_auth_alert_sent"
FAIL_COUNT_FILE="/var/lib/takguard/remotedb_auth_fail_count"
AUTH_ALERT_AFTER=3   # failed checks in a row (no proven drift) before the email
RESYNC_COOLDOWN_FILE="/var/lib/takguard/remotedb_auth_last_resync"

# ops #1511: a copy of CoreConfig.xml holds passwords, so it is 640 and owned like the live file.
# A plain `cp` gave the copy the live file's mode (a wide mode stayed wide) and the default
# umask let it be created readable by every local user. $1 = source, $2 = copy.
# `--remove-destination` unlinks the target and creates a new file in the same cp run, so a link
# that the tak account plants at the copy's name (tak owns /opt/tak), even one planted just
# before this line, is replaced and never written through (a separate `rm` first left a gap).
# The chmod and chown after it still resolve the name; that needs a hijacked tak account and
# exact timing, and the chown is `-h`.
cc_private_copy() {
  local src="$1" dst="$2"
  ( umask 077; sudo cp --remove-destination "$src" "$dst" ) 2>/dev/null || return 1
  sudo chmod 640 "$dst" 2>/dev/null
  sudo chown -h --reference="$src" "$dst" 2>/dev/null
  return 0
}

# psql's first error line, safe to email and log (ops #511). $1 = what the remote psql printed
# (stdout and stderr together); the remaining arguments are secrets to mask (the passwords).
# Prints nothing-to-say text if psql printed no error.
pg_error_line() {
  local raw="$1" line s
  shift
  line=$(printf '%s\n' "$raw" | tr -d '\r' | grep -v -E '^[[:space:]]*(1)?[[:space:]]*$' | head -n 1)
  for s in "$@"; do
    [ -n "$s" ] && line=${line//"$s"/[hidden]}
  done
  line=$(printf '%s' "$line" | sed -E 's#(://[^:/@ ]*:)[^@ ]*@#\1[hidden]@#g; s#([Pp]assword=)[^ &"]*#\1[hidden]#g' | tr -cd '[:print:]' | cut -c1-300)
  [ -n "$line" ] || line="(PostgreSQL printed no error text)"
  printf '%s' "$line"
}

# True when the remote psql printed the single line "1" (login worked), even if warnings came with it.
pg_login_ok() {
  printf '%s\n' "$1" | tr -d '\r' | grep -q -x -E '[[:space:]]*1[[:space:]]*'
}

# ops #1991: the password and the jdbc address of the database connection in a CoreConfig.xml
# text ($1). One place, so the first read and the read right before a patch agree.
cc_password_of() {
  local c="$1" p
  p=$(echo "$c" | grep -oP '<connection[^>]*url="jdbc:postgresql://[^"]+/cot"[^>]*password="\K[^"]*' | head -1)
  [ -n "$p" ] || p=$(echo "$c" | grep -oP '<connection[^>]*username="martiuser"[^>]*password="\K[^"]*' | head -1)
  [ -n "$p" ] || p=$(echo "$c" | grep -oP 'password="\K[^"]*' | head -1)
  printf '%s' "$p"
}
cc_jdbc_of() {
  echo "$1" | grep -oP 'jdbc:postgresql://\K[^"]+' | head -1
}

# ops #1991: is this run older than the setup it is about to act on? A database move rewrites
# CoreConfig.xml and then this script (a new DB_HOST) about a second apart. A run that started
# in that second holds the OLD host in DB_HOST and the NEW password from CoreConfig.xml, so the
# old host refuses that password; the run took that for drift, fetched the old host's password,
# patched it into CoreConfig.xml and restarted TAK Server (TAK then logged in to the NEW host
# with the OLD host's password and could not store anything). The move now pauses this script
# for its whole length (gd_dbserver_standdown, above); this is the second guard, for a run
# that was already in flight. Stale = the installed copy of this script names another host,
# or CoreConfig.xml's connection (address or password) is not what this run read at the start.
# Prints why, and returns 0, when stale. If the installed copy cannot be read, that says
# nothing about staleness (the CoreConfig.xml checks still run).
run_is_stale() {
  local installed_host now_cc
  installed_host=$(cat /opt/tak-guarddog/tak-remotedb-auth-watch.sh 2>/dev/null | grep -oP 'DB_HOST="\K[^"]*' | head -1)
  if [ -n "$installed_host" ] && [ "$installed_host" != "$DB_HOST" ]; then
    echo "this check was started for database host $DB_HOST but the installed check now names $installed_host"
    return 0
  fi
  now_cc=$(sudo cat "$CORE_CONFIG" 2>/dev/null)
  if [ -n "$now_cc" ]; then
    if [ "$(cc_jdbc_of "$now_cc")" != "$CC_JDBC_AT_START" ]; then
      echo "the database address in $CORE_CONFIG changed while this check was running"
      return 0
    fi
    if [ "$(cc_password_of "$now_cc")" != "$DB_PASSWORD" ]; then
      echo "the database password in $CORE_CONFIG changed while this check was running"
      return 0
    fi
  fi
  return 1
}

LAST_RESTART_FILE="/var/lib/takguard/last_restart_time"
if [ -f "$LAST_RESTART_FILE" ]; then
  LAST_RESTART=$(cat "$LAST_RESTART_FILE")
  CURRENT_TIME=$(date +%s)
  TIME_SINCE_RESTART=$((CURRENT_TIME - LAST_RESTART))
  if [ $TIME_SINCE_RESTART -lt 900 ]; then
    exit 0
  fi
fi

# Cooldown: don't resync more than once per 30 minutes
if [ -f "$RESYNC_COOLDOWN_FILE" ] && [ -z "$(find "$RESYNC_COOLDOWN_FILE" -mmin +30 2>/dev/null)" ]; then
  exit 0
fi

[ -z "$SSH_KEY" ] || [ ! -f "$SSH_KEY" ] && exit 0

CORE_CONFIG="/opt/tak/CoreConfig.xml"
CORE_CONFIG_CONTENT=$(sudo cat "$CORE_CONFIG" 2>/dev/null)
[ -z "$CORE_CONFIG_CONTENT" ] && exit 0

DB_PASSWORD=$(cc_password_of "$CORE_CONFIG_CONTENT")
[ -z "$DB_PASSWORD" ] && exit 0
CC_JDBC_AT_START=$(cc_jdbc_of "$CORE_CONFIG_CONTENT")

SSH_CMD="ssh -i $SSH_KEY -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/opt/tak-guarddog/known_hosts -o ConnectTimeout=10 ${SSH_USER}@${DB_HOST}"

# Distinguish "cannot reach the management path" from "the credentials are wrong".
# These were indistinguishable: an SSH failure and an auth failure both produced an
# empty $AUTH_OUT, so the watcher reported "DB credential drift - resync failed" on a
# database whose credentials were perfectly fine, and then kept reporting it.
#
# Field report (John Stefanini, 2026-09-12): a multi-source brute force exhausted sshd
# on the database node, the console could no longer get a session, and this watcher
# turned that into repeating credential-drift alerts -- part of 42 emails for one root
# cause, while RETENTION-GUARD was successfully querying that same database throughout.
#
# Reachability already has its own alert in tak-remotedb-watch.sh, and it is accurate.
# So when the management path is down, log it and stand down rather than adding a
# second, wrong story about the same outage.
SSH_PROBE=$($SSH_CMD "echo __mgmt_ok__" 2>/dev/null)
if [ "$SSH_PROBE" != "__mgmt_ok__" ]; then
  echo "$(date): remote DB auth check SKIPPED - SSH to $DB_HOST is unavailable. This is the MANAGEMENT path, not the database: credentials were not tested and nothing is known to be wrong with them. Reachability is reported separately by tak-remotedb-watch.sh." >> /var/log/takguard/restarts.log
  exit 0
fi

# Test current password
# 2>&1 so psql's error text comes back (ops #511); head keeps the remote exit status 0, so an
# ssh exit of 255 still means only "the ssh session itself failed".
# ops #1530: the password goes to the remote shell on stdin, never in the ssh command text.
# Every local account on both servers can read a command line in `ps`, and a password
# with a single quote in it broke the old quoted form.
PSQL_REMOTE="IFS= read -r PGPASSWORD; export PGPASSWORD; psql -h 127.0.0.1 -p ${DB_PORT} -U martiuser -d cot -tAc 'select 1' 2>&1 | head -n 5"
AUTH_RAW=$(printf '%s\n' "$DB_PASSWORD" | $SSH_CMD "$PSQL_REMOTE" 2>/dev/null)
AUTH_RC=$?

if pg_login_ok "$AUTH_RAW"; then
  rm -f "$ALERT_SENT_FILE" "$FAIL_COUNT_FILE"
  exit 0
fi

# ssh itself failed (255): the credentials were never tested, so this is not a credential failure.
if [ "$AUTH_RC" = "255" ]; then
  mkdir -p /var/log/takguard
  echo "$(date): remote DB auth check SKIPPED - the SSH session to $DB_HOST dropped mid-check (ssh rc 255). Credentials were not tested." >> /var/log/takguard/restarts.log
  exit 0
fi

# ops #1991: a failed login from a run that is older than the setup it tested says nothing about
# the setup that is there now. Count nothing, alert nothing, change nothing.
if STALE_WHY=$(run_is_stale); then
  mkdir -p /var/log/takguard
  echo "$(date): remote DB auth check SKIPPED - $STALE_WHY. Nothing was changed." >> /var/log/takguard/restarts.log
  exit 0
fi

# Auth failed — resync immediately when drift is proven (below); otherwise count it
FAIL_COUNT=0
[ -f "$FAIL_COUNT_FILE" ] && FAIL_COUNT=$(cat "$FAIL_COUNT_FILE")
FAIL_COUNT=$((FAIL_COUNT + 1))
echo "$FAIL_COUNT" > "$FAIL_COUNT_FILE"

# Fetch fresh password from Server One CoreConfig.example.xml / CoreConfig.xml
FRESH_PW=""
for PW_FILE in /opt/tak/CoreConfig.example.xml /opt/tak/CoreConfig.xml; do
  RAW=$($SSH_CMD "sudo cat $PW_FILE 2>/dev/null" 2>/dev/null)
  [ -z "$RAW" ] && continue
  FRESH_PW=$(echo "$RAW" | grep -oP '<connection[^>]*url="jdbc:postgresql://[^"]+/cot"[^>]*password="\K[^"]*' | head -1)
  [ -z "$FRESH_PW" ] && FRESH_PW=$(echo "$RAW" | grep -oP '<connection[^>]*username="martiuser"[^>]*password="\K[^"]*' | head -1)
  [ -n "$FRESH_PW" ] && break
done

RESYNCED=false
RESYNC_MSG="Could not fetch fresh password from Server One."

if [ -n "$FRESH_PW" ] && [ "$FRESH_PW" != "$DB_PASSWORD" ]; then
  # Verify the fresh password actually works
  VERIFY_RAW=$(printf '%s\n' "$FRESH_PW" | $SSH_CMD "$PSQL_REMOTE" 2>/dev/null)

  if pg_login_ok "$VERIFY_RAW"; then
    # ops #1991: the fetch and the login above took a few seconds. If the setup changed in
    # them (a database move), patching CoreConfig.xml and restarting TAK would undo it.
    if STALE_WHY=$(run_is_stale); then
      mkdir -p /var/log/takguard
      echo "$(date): remote DB auth check SKIPPED before the resync - $STALE_WHY. CoreConfig.xml and TAK Server were not touched." >> /var/log/takguard/restarts.log
      exit 0
    fi
    # Patch CoreConfig.xml with the fresh password
    cc_private_copy "$CORE_CONFIG" "${CORE_CONFIG}.pre-resync.bak" || true
    ESCAPED_PW=$(printf '%s\n' "$FRESH_PW" | sed 's/[&/\]/\\&/g')
    # ops #1530: the sed program holds the new password, so sed reads it from stdin
    # (-f /dev/stdin). On its command line every local account could read it in `ps`.
    printf '%s\n' "s|<connection\([^>]*\)password=\"[^\"]*\"|<connection\1password=\"${ESCAPED_PW}\"|g" | sudo sed -i -f /dev/stdin "$CORE_CONFIG" 2>/dev/null

    if [ $? -eq 0 ]; then
      sudo systemctl restart takserver 2>/dev/null
      RESYNCED=true
      RESYNC_MSG="Auto-resynced: fetched fresh password from Server One, patched CoreConfig.xml, restarted TAK Server."
      rm -f "$FAIL_COUNT_FILE"
      touch "$RESYNC_COOLDOWN_FILE"
      date +%s > "$LAST_RESTART_FILE"
    else
      RESYNC_MSG="Failed to patch CoreConfig.xml with fresh password."
    fi
  else
    RESYNC_MSG="Fresh password from Server One also failed authentication. Manual intervention required."
    VERIFY_ERR=$(pg_error_line "$VERIFY_RAW" "$DB_PASSWORD" "$FRESH_PW")
  fi
elif [ -n "$FRESH_PW" ]; then
  RESYNC_MSG="Password on Server One matches CoreConfig.xml but auth still fails. Check pg_hba.conf or PostgreSQL status on Server One."
fi

# Why the login failed, in PostgreSQL's own words (ops #511), with both passwords masked.
AUTH_ERR=$(pg_error_line "$AUTH_RAW" "$DB_PASSWORD" "$FRESH_PW")
VERIFY_NOTE=""
[ -n "${VERIFY_ERR:-}" ] && VERIFY_NOTE="
PostgreSQL's answer to Server One's password: $VERIFY_ERR"

# One failed check that no password drift explains is a blip (ops #488): email only after
# AUTH_ALERT_AFTER in a row. A successful resync always notifies, it is proven and acted on.
if ! $RESYNCED && [ "$FAIL_COUNT" -lt "$AUTH_ALERT_AFTER" ]; then
  mkdir -p /var/log/takguard
  echo "$(date): DB password check failed ($FAIL_COUNT of $AUTH_ALERT_AFTER in a row, no alert yet) — PostgreSQL said: $AUTH_ERR — $RESYNC_MSG" >> /var/log/takguard/restarts.log
  exit 0
fi

# Rate-limit repeat alerts only if resync failed.
if ! $RESYNCED; then
  if [ -f "$ALERT_SENT_FILE" ] && [ -z "$(find "$ALERT_SENT_FILE" -mmin +60 2>/dev/null)" ]; then
    mkdir -p /var/log/takguard
    echo "$(date): DB credential drift — resync failed, alert suppressed (sent <1hr ago)" >> /var/log/takguard/restarts.log
    exit 0
  fi
fi

touch "$ALERT_SENT_FILE"
if timeout 6 bash -c "</dev/tcp/$DB_HOST/$DB_PORT" >/dev/null 2>&1; then
  PORT_NOW="OPEN — TCP $DB_HOST:$DB_PORT answered"
else
  PORT_NOW="CLOSED — TCP $DB_HOST:$DB_PORT did not answer"
fi
TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

if $RESYNCED; then
  SUBJ="TAK Server DB Credential Auto-Resynced on $SERVER_IDENTIFIER"
  BODY="CREDENTIAL DRIFT DETECTED AND AUTO-FIXED.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Consecutive failures before fix: $FAIL_COUNT
PostgreSQL said before the fix: $AUTH_ERR

$RESYNC_MSG

The martiuser password in CoreConfig.xml did not match PostgreSQL on
Server One ($DB_HOST:$DB_PORT). Guard Dog fetched the current password,
patched CoreConfig.xml, and restarted TAK Server.

No action required — TAK Server should be back online within 60 seconds.
A backup was saved to ${CORE_CONFIG}.pre-resync.bak.
"
else
  SUBJ="TAK Server DB Credential Alert on $SERVER_IDENTIFIER"
  BODY="CREDENTIAL DRIFT DETECTED — AUTO-RESYNC FAILED.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Check that failed: database login as martiuser to $DB_HOST:$DB_PORT ($FAIL_COUNT checks in a row, about 2 minutes apart)
Database port at the same moment: $PORT_NOW
Why the login failed (PostgreSQL said): $AUTH_ERR$VERIFY_NOTE
Resync result: $RESYNC_MSG

The password in /opt/tak/CoreConfig.xml does not authenticate against
PostgreSQL on Server One ($DB_HOST:$DB_PORT).

This will cause TAK Server connection pool exhaustion (HikariPool errors)
and break CloudTAK registration.

FIX: Open infra-TAK → TAK Server → Sync DB Password.
Or manually get the correct password from Server One CoreConfig.example.xml
and update /opt/tak/CoreConfig.xml on this host.
"
fi

printf '%s\n' "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
if [ -f /opt/tak-guarddog/sms_send.sh ]; then
  TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
  printf '%s' "$BODY" > "$TMPF"
  /opt/tak-guarddog/sms_send.sh "$SUBJ" "$TMPF" 2>/dev/null || true
  rm -f "$TMPF"
fi
mkdir -p /var/log/takguard
if $RESYNCED; then
  echo "$(date): DB credential drift auto-resynced — fresh password from $DB_HOST, TAK Server restarted (failures: $FAIL_COUNT)" >> /var/log/takguard/restarts.log
else
  echo "$(date): DB credential drift detected — auto-resync FAILED on $DB_HOST:$DB_PORT (failures: $FAIL_COUNT) — PostgreSQL said: $AUTH_ERR — $RESYNC_MSG" >> /var/log/takguard/restarts.log
fi
