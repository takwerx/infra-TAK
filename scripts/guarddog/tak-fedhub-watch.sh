#!/bin/bash
# ops #2276: maintenance mode. The operator set an end time in the console (epoch seconds in
# /var/lib/takguard/maintenance). Change nothing until it passes. Same rules as gd_maintenance in the lib.
_gd_mt="$(head -c 12 /var/lib/takguard/maintenance 2>/dev/null | tr -cd '0-9')"
[ -n "$_gd_mt" ] && [ "${#_gd_mt}" -le 10 ] && [ "$(date +%s)" -lt "$_gd_mt" ] 2>/dev/null && [ "$_gd_mt" -le $(( $(date +%s) + 262800 )) ] && exit 0
# Guard Dog: Federation Hub remote service monitor.
# Checks that federation-hub systemd service is active on the remote host,
# port 9100 is listening, and mongod is running WHEN IT IS NEEDED. Alerts + auto-restart on
# 3 failures.
#
# ops #2562: MongoDB on a Federation Hub is optional (5.8 guide). Only mission federation
# disruption tolerance (MFDT, `missionFederationDisruptionEnabled: true` in
# federation-hub-broker.yml) uses it. This script used to require mongod always, so a healthy
# hub with no MongoDB alerted and "restarted" a service that does not exist.
#
# Placeholders replaced at deploy time:
#   FEDHUB_HOST_PLACEHOLDER     → Fed Hub remote IP/hostname
#   SSH_KEY_PLACEHOLDER         → SSH key path
#   SSH_USER_PLACEHOLDER        → SSH user
#   ALERT_EMAIL_PLACEHOLDER     → Alert email (empty = no email)

SERVER_IDENTIFIER=$(cat /opt/tak-guarddog/server_identifier 2>/dev/null || echo "$(hostname)")
FEDHUB_HOST="FEDHUB_HOST_PLACEHOLDER"
SSH_KEY="SSH_KEY_PLACEHOLDER"
SSH_USER="SSH_USER_PLACEHOLDER"

STATE_DIR="/var/lib/takguard"
FAIL_FILE="$STATE_DIR/fedhub.failcount"
COOLDOWN_FILE="$STATE_DIR/fedhub_last_restart"
ALERT_SENT_FILE="$STATE_DIR/fedhub_alert_sent"
MAX_FAILS=3
COOLDOWN_SECS=900

mkdir -p "$STATE_DIR"

UPTIME_SECS=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
[ "$UPTIME_SECS" -lt 900 ] && exit 0

[ -z "$FEDHUB_HOST" ] && exit 0

# v10.3.0 W4.g: the console is upgrading / updating / rebooting this machine — do not count
# failures or restart federation-hub mid-job. The marker holds an expiry (epoch seconds), so
# a console that dies mid-job silences this for at most the job's window. Name rule = the
# console's _rhost_key(): lowercase, anything but [a-z0-9.-] -> '_'.
RH_KEY="$(printf '%s' "$FEDHUB_HOST" | tr 'A-Z' 'a-z' | sed 's/[^a-z0-9.-]/_/g')"
RH_UNTIL="$(head -c 32 "$STATE_DIR/remotehost-maintenance.$RH_KEY" 2>/dev/null | tr -cd '0-9')"
if [ -n "$RH_UNTIL" ] && [ "$(date +%s)" -lt "$RH_UNTIL" ] 2>/dev/null; then
  echo 0 > "$FAIL_FILE"
  exit 0
fi

SSH_CMD="ssh -i $SSH_KEY -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/opt/tak-guarddog/known_hosts -o ConnectTimeout=10 ${SSH_USER}@${FEDHUB_HOST}"

HEALTHY=true
DETAILS=""

SVC_OUT=$($SSH_CMD 'systemctl is-active federation-hub 2>/dev/null' 2>/dev/null)
if [ "$SVC_OUT" != "active" ]; then
  HEALTHY=false
  DETAILS="federation-hub service: $SVC_OUT"
fi

PORT_OUT=$($SSH_CMD 'ss -ltn "sport = :9100" 2>/dev/null | grep -c LISTEN' 2>/dev/null)
if [ "${PORT_OUT:-0}" -lt 1 ]; then
  HEALTHY=false
  DETAILS="${DETAILS:+$DETAILS; }Port 9100 not listening"
fi

# ops #2562: is mongod needed? Ask the hub's own config. Same test as the console's
# _fedhub_mongo_state(): the key must start the line (a commented-out line is not it).
# The probe prints on | off | unknown. A config the SSH user cannot read is "unknown", not "off".
MFDT_PROBE='f=/opt/tak/federation-hub/configs/federation-hub-broker.yml; t=$(sudo -n cat "$f" 2>/dev/null || cat "$f" 2>/dev/null); if [ -z "$t" ]; then echo unknown; elif printf "%s\n" "$t" | grep -qiE "^[[:space:]]*missionFederationDisruptionEnabled:[[:space:]]*true"; then echo on; else echo off; fi'
MFDT_STATE=$($SSH_CMD "$MFDT_PROBE" 2>/dev/null | tail -n1)
MONGO_REQUIRED=true
case "$MFDT_STATE" in
  off) MONGO_REQUIRED=false ;;
  on)  MONGO_REQUIRED=true ;;
  *)
    # Cannot tell (config unreadable, or no answer). Keep the old rule when MongoDB is
    # installed on the hub, so a real MFDT hub is never left unwatched. No mongod unit on
    # the hub means there is nothing to watch. No answer at all: keep the old rule.
    MONGO_UNIT=$($SSH_CMD 'systemctl list-unit-files mongod.service --no-legend 2>/dev/null | grep -c "^mongod.service"' 2>/dev/null | tail -n1)
    [ "$MONGO_UNIT" = "0" ] && MONGO_REQUIRED=false
    ;;
esac

if $MONGO_REQUIRED; then
  MONGO_OUT=$($SSH_CMD 'systemctl is-active mongod 2>/dev/null' 2>/dev/null)
  if [ "$MONGO_OUT" != "active" ]; then
    HEALTHY=false
    DETAILS="${DETAILS:+$DETAILS; }mongod: $MONGO_OUT"
  fi
fi

if $HEALTHY; then
  echo 0 > "$FAIL_FILE"
  rm -f "$ALERT_SENT_FILE"
  exit 0
fi

FAILS=$(( $(cat "$FAIL_FILE" 2>/dev/null || echo 0) + 1 ))
echo "$FAILS" > "$FAIL_FILE"

if [ "$FAILS" -lt "$MAX_FAILS" ]; then
  exit 0
fi

# Cooldown
if [ -f "$COOLDOWN_FILE" ]; then
  LAST=$(cat "$COOLDOWN_FILE")
  NOW=$(date +%s)
  if [ $(( NOW - LAST )) -lt $COOLDOWN_SECS ]; then
    exit 0
  fi
fi

TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
mkdir -p /var/log/takguard

# Try restart via SSH
RESTARTED=false
if $MONGO_REQUIRED; then
  $SSH_CMD 'sudo systemctl restart mongod 2>/dev/null; sleep 2; sudo systemctl restart federation-hub 2>/dev/null' 2>/dev/null
else
  $SSH_CMD 'sudo systemctl restart federation-hub 2>/dev/null' 2>/dev/null
fi
sleep 8
SVC_AFTER=$($SSH_CMD 'systemctl is-active federation-hub 2>/dev/null' 2>/dev/null)
[ "$SVC_AFTER" = "active" ] && RESTARTED=true

echo 0 > "$FAIL_FILE"
date +%s > "$COOLDOWN_FILE"

if $RESTARTED; then
  RESTART_MSG="Guard Dog restarted federation-hub via SSH and service is now active."
  echo "$TS | restart | Federation Hub ($FEDHUB_HOST) was down, restarted successfully via SSH" >> /var/log/takguard/restarts.log
else
  RESTART_MSG="Guard Dog attempted remote restart but federation-hub is still not active. Manual intervention required."
  echo "$TS | restart | Federation Hub ($FEDHUB_HOST) restart FAILED" >> /var/log/takguard/restarts.log
fi

# Rate-limit alerts (once per hour)
if [ -f "$ALERT_SENT_FILE" ] && [ -z "$(find "$ALERT_SENT_FILE" -mmin +60 2>/dev/null)" ]; then
  exit 0
fi
touch "$ALERT_SENT_FILE"

MONGO_HINT=""
$MONGO_REQUIRED && MONGO_HINT="  ssh ${SSH_USER}@${FEDHUB_HOST} 'systemctl status mongod'
"
SUBJ="Guard Dog: Federation Hub alert on $SERVER_IDENTIFIER"
BODY="Federation Hub ($FEDHUB_HOST) is not healthy.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Consecutive failures: $FAILS
Details: $DETAILS

$RESTART_MSG

Check from this host:
  ssh ${SSH_USER}@${FEDHUB_HOST} 'systemctl status federation-hub'
  ssh ${SSH_USER}@${FEDHUB_HOST} 'ss -ltn sport = :9100'
$MONGO_HINT"

echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
if [ -f /opt/tak-guarddog/sms_send.sh ]; then
  TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
  printf '%s' "$BODY" > "$TMPF"
  /opt/tak-guarddog/sms_send.sh "$SUBJ" "$TMPF" 2>/dev/null || true
  rm -f "$TMPF"
fi
