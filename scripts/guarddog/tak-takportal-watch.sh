#!/bin/bash
# ops #2276: maintenance mode. The operator set an end time in the console (epoch seconds in
# /var/lib/takguard/maintenance). Change nothing until it passes. Same rules as gd_maintenance in the lib.
_gd_mt="$(head -c 12 /var/lib/takguard/maintenance 2>/dev/null | tr -cd '0-9')"
[ -n "$_gd_mt" ] && [ "${#_gd_mt}" -le 10 ] && [ "$(date +%s)" -lt "$_gd_mt" ] 2>/dev/null && [ "$_gd_mt" -le $(( $(date +%s) + 262800 )) ] && exit 0
# Guard Dog: TAK Portal health. On 3 consecutive failures: alert and recover.
#
# v10.1.59: TAK Portal is a Docker Compose PROJECT (web + worker + Postgres ...), not one
# container. Health is the WEB service only — resolved by its compose service label, never
# `docker ps --filter name=tak-portal`, which is a SUBSTRING match that `tak-portal-worker`
# satisfies while the web UI is down. Recovery is `docker compose up -d` in the project
# directory, which also brings back a missing worker/Postgres; `docker start tak-portal`
# would start the web container alone. Volumes are never touched.

SERVER_IDENTIFIER=$(cat /opt/tak-guarddog/server_identifier 2>/dev/null || echo "$(hostname)")
STATE_DIR="/var/lib/takguard"
FAIL_FILE="$STATE_DIR/takportal.failcount"
COOLDOWN_FILE="$STATE_DIR/takportal_last_restart"
MAX_FAILS=3
COOLDOWN_SECS=900
WEB_SERVICE="tak-portal"   # upstream's SERVICE_NAME in ./takportal
# ops #2385: restart-loop escalation. Every restart is recorded (epoch per line). LOOP_MIN
# restarts inside LOOP_WINDOW_SECS is a loop: ONE extra mail + text per loop. The loop ends,
# and the record and the "already told" flag are cleared, only after the stack has been up for
# UP_CLEAR_CHECKS checks in a row (1 min each) — more than the 15 min cooldown, so a portal that
# crashes again after a short good spell is still the same loop, not a new one.
RESTARTS_FILE="$STATE_DIR/takportal_restarts"
ESCALATED_FILE="$STATE_DIR/takportal_escalated"
UPSTREAK_FILE="$STATE_DIR/takportal.upstreak"
LOOP_MIN=3
LOOP_WINDOW_SECS=21600
UP_CLEAR_CHECKS=30

mkdir -p "$STATE_DIR"

# Don't run during first 15 minutes after boot (avoid restarting during startup)
UPTIME_SECS=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
[ "$UPTIME_SECS" -lt 900 ] && exit 0

# Only check if TAK Portal is installed
# v10.1.44 (W3): resolve the stack dir via the shared lib — $HOME is EMPTY in a
# systemd unit, so the old "${HOME:-...}" default silently pointed at nothing on
# installs that do not match it and this watchdog exited 0 without ever watching.
source /opt/tak-guarddog/_gd-tak-lib.sh 2>/dev/null || true
type gd_stack_restore_standdown >/dev/null 2>&1 && gd_stack_restore_standdown tak-takportal-watch && exit 0
# ops #2273: while the CPU is starved every docker call here only deepens the queue (this guard
# used 13-41 s of CPU per run in public #1104). Skip the run, keep the failure count, and still
# run at least every 5th minute. Nothing is changed or restarted by a skipped run. This comes
# BEFORE gd_find_stack_dir: that function's first step is a `docker inspect`, one docker CLI call.
# A box without TAK Portal skips too (and logs one back-off line per streak): the timer exists there.
type gd_backoff_skip >/dev/null 2>&1 && gd_backoff_skip takportal && exit 0
PORTAL_DIR="$(gd_find_stack_dir TAK-Portal tak-portal)"
[ -z "$PORTAL_DIR" ] && exit 0

# Compose project name: COMPOSE_PROJECT_NAME from the project .env, else the directory
# basename the way Compose normalizes it (TAK-Portal -> tak-portal).
PROJECT="$(grep -m1 '^COMPOSE_PROJECT_NAME=' "$PORTAL_DIR/.env" 2>/dev/null | cut -d= -f2- | tr -d '"'"'")"
if [ -z "$PROJECT" ]; then
  PROJECT="$(basename "$PORTAL_DIR" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-' | sed 's/^[_-]*//')"
fi

# ops #416: a compose recreate that was cut off leaves `<hash>_tak-portal` (and its worker)
# under the temporary name compose gives a container it is about to replace. The label check
# below still sees them as running, so nothing noticed for as long as the box stayed up. Put
# them back, unless a compose run is in flight (that is the same name for a few seconds).
if type gd_compose_strays >/dev/null 2>&1 && [ -n "$(gd_compose_strays "$PROJECT")" ]; then
  mkdir -p /var/log/takguard
  if gd_compose_in_flight; then
    echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') | takportal-watch | compose-strays | leftover TAK Portal container found, a compose run is in flight — next tick retries" >> /var/log/takguard/restarts.log
  else
    gd_heal_compose_strays "$PROJECT" | while IFS= read -r _l; do
      echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') | takportal-watch | $_l" >> /var/log/takguard/restarts.log
    done
  fi
fi

# Health: EVERY service in the project is running — web, worker, Postgres (v10.1.60 W3).
# Upstream's main runs on Postgres now, and a dead Postgres or worker leaves the web
# container "running" while the portal serves its stack-down page — the web-only check
# (v10.1.59) stayed green through exactly that. Services come from the compose file
# itself (so an upstream rename or a new service is picked up without a script change);
# each is resolved by its compose labels, one-off `run` containers excluded. Falls back to
# the web-only check when compose cannot read the project (pre-compose checkout, no .env).
DOWN=""
SERVICES="$(cd "$PORTAL_DIR" 2>/dev/null && docker compose config --services 2>/dev/null | tr -d '\r')"
if [ -n "$SERVICES" ]; then
  for SVC in $SERVICES; do
    ST="$(docker ps -a --filter "label=com.docker.compose.project=${PROJECT}" \
                      --filter "label=com.docker.compose.service=${SVC}" \
                      --filter "label=com.docker.compose.oneoff=False" \
                      --format '{{.State}}' 2>/dev/null | head -1)"
    [ "$ST" = "running" ] || DOWN="${DOWN}${SVC}(${ST:-missing}) "
  done
  WEB_STATE="running"; case " $DOWN" in *" ${WEB_SERVICE}("*) WEB_STATE="down";; esac
else
  # Pre-compose / unreadable project: the WEB service's container, exact match — never a
  # substring (`name=tak-portal` also matches tak-portal-worker while the web UI is down).
  WEB_STATE="$(docker ps --filter "label=com.docker.compose.project=${PROJECT}" \
                         --filter "label=com.docker.compose.service=${WEB_SERVICE}" \
                         --format '{{.State}}' 2>/dev/null | head -1)"
  if [ -z "$WEB_STATE" ]; then
    WEB_STATE="$(docker ps --filter 'name=^tak-portal$' --format '{{.State}}' 2>/dev/null | head -1)"
  fi
  [ "$WEB_STATE" = "running" ] || DOWN="${WEB_SERVICE}(${WEB_STATE:-missing}) "
fi
if [ -z "$DOWN" ]; then
  echo 0 > "$FAIL_FILE"
  # Up. Once it has stayed up long enough the loop (if any) is over.
  if [ -f "$RESTARTS_FILE" ] || [ -f "$ESCALATED_FILE" ]; then
    UPS=$(( $(cat "$UPSTREAK_FILE" 2>/dev/null || echo 0) + 1 ))
    if [ "$UPS" -ge "$UP_CLEAR_CHECKS" ]; then
      type gd_restart_episode_end >/dev/null 2>&1 && gd_restart_episode_end "$RESTARTS_FILE" "$ESCALATED_FILE"
      rm -f "$UPSTREAK_FILE"
    else
      echo "$UPS" > "$UPSTREAK_FILE"
    fi
  fi
  exit 0
fi

# Failure
echo 0 > "$UPSTREAK_FILE" 2>/dev/null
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

# ops #1273: the operator switched TAK Portal to "hands off" in the console. Look, tell them,
# change nothing: no `up -d`, no start. Same fail count, cooldown and mail as a recovery.
if type gd_hands_off >/dev/null 2>&1 && gd_hands_off takportal; then
  # Its own mail-spacing file (the restart cooldown above is only for real restarts): a mail must not use
  # up the restart cooldown, or turning hands off OFF would leave a down TAK Portal waiting up to 15 minutes.
  HO_MAILED="$STATE_DIR/takportal_handsoff_mailed"
  if [ -f "$HO_MAILED" ] && [ $(( $(date +%s) - $(cat "$HO_MAILED" 2>/dev/null || echo 0) )) -lt $COOLDOWN_SECS ]; then
    exit 0
  fi
  echo "$TS | hands-off | TAK Portal service(s) not running: ${DOWN}— hands off is ON, Guard Dog changed nothing" >> /var/log/takguard/restarts.log
  SUBJ="Guard Dog: TAK Portal is down on $SERVER_IDENTIFIER (hands off, not restarted)"
  BODY="TAK Portal service(s) not running for $FAILS consecutive checks: ${DOWN}

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Action: none. TAK Portal is set to hands off in the infra-TAK console, so Guard Dog did not restart it.
To let Guard Dog restart it again, turn hands off OFF for TAK Portal on the TAK Portal page.

Check /var/log/takguard/restarts.log for history.
"
  echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
  echo 0 > "$FAIL_FILE"
  date +%s > "$HO_MAILED"
  exit 0
fi

type gd_maintenance >/dev/null 2>&1 && gd_maintenance tak-takportal-watch && exit 0   # ops #2276: re-check right before a change
# Recover the WHOLE project. `up -d` starts whatever is missing (web, worker, Postgres)
# and leaves running services and every volume alone.
#
# ops #2272 (GH #1103): "ok" used to mean only that a command returned 0. `docker compose up -d`
# failed (a leftover containerd task folder blocked the worker), the fallback `docker start tak-portal`
# returned 0 because the web container was already running, and the mail said "restarted" while the
# worker stayed down. Now: (1) the output of the start is kept; (2) the containerd "mkdir ...: file exists"
# error (or its second form, "could not delete stale containerd task object" with an empty shim) is healed by
# gd_heal_stale_tasks (every safety check is in the lib) and the start runs once more;
# (3) after a short wait EVERY service that was down is checked again. Only then is the result "ok".
RECOVER_LOG="$(mktemp /tmp/gd-takportal-recover.XXXXXX)"
tp_service_running() {
  local _svc="$1" _st
  _st="$(docker ps -a --filter "label=com.docker.compose.project=${PROJECT}" \
                      --filter "label=com.docker.compose.service=${_svc}" \
                      --filter "label=com.docker.compose.oneoff=False" \
                      --format '{{.State}}' 2>/dev/null | head -1)"
  if [ -z "$_st" ] && [ "$_svc" = "$WEB_SERVICE" ]; then
    _st="$(docker ps -a --filter 'name=^tak-portal$' --format '{{.State}}' 2>/dev/null | head -1)"
  fi
  [ "$_st" = "running" ]
}
# Start one service's container directly (no compose), found by its compose labels like the check.
# TAK Portal 1.x has no labels: the web service falls back to the container named tak-portal.
tp_start_service() {
  local _svc="$1" _cid
  _cid="$(docker ps -a --filter "label=com.docker.compose.project=${PROJECT}" \
                      --filter "label=com.docker.compose.service=${_svc}" \
                      --filter "label=com.docker.compose.oneoff=False" \
                      --format '{{.ID}}' 2>/dev/null | head -1)"
  if [ -z "$_cid" ] && [ "$_svc" = "$WEB_SERVICE" ]; then
    _cid="$(docker ps -a --filter 'name=^tak-portal$' --format '{{.ID}}' 2>/dev/null | head -1)"
  fi
  if [ -z "$_cid" ]; then
    echo "no container for ${_svc}: only docker compose can create it" >> "$RECOVER_LOG"
    return 1
  fi
  docker start "$_cid" >>"$RECOVER_LOG" 2>&1
}
tp_recover() {
  : > "$RECOVER_LOG"
  ACTION="docker compose up -d (in $PORTAL_DIR)"
  if [ -f "$PORTAL_DIR/docker-compose.yml" ] && (cd "$PORTAL_DIR" && docker compose up -d >>"$RECOVER_LOG" 2>&1); then
    RESULT="ok"
  else
    # ops #2271 (GH #1102): compose failed. The old fallback started `tak-portal` (web) only, and
    # that returns 0 while the web container already runs, so the worker stayed down. Start each
    # service that was down by its own container instead, Postgres first. The check below decides ok.
    ACTION="docker start per stopped service (docker compose up -d failed)"
    RESULT="ok"
    for _pass in db rest; do
      _started=""
      for _t in $DOWN; do
        _s="${_t%%(*}"
        case "$_s" in *postgres*|*-db|db) _kind=db;; *) _kind=rest;; esac
        [ "$_kind" = "$_pass" ] || continue
        tp_start_service "$_s" || RESULT="FAILED"
        _started=1
      done
      [ "$_pass" = "db" ] && [ -n "$_started" ] && sleep 5
    done
  fi
  cat "$RECOVER_LOG" >> /var/log/takguard/restarts.log 2>/dev/null
  # The command returning 0 is not enough: wait, then look at every service that was down.
  sleep 5
  STILL_DOWN=""
  for _t in $DOWN; do
    _s="${_t%%(*}"
    tp_service_running "$_s" || STILL_DOWN="${STILL_DOWN}${_s} "
  done
  if [ -n "$STILL_DOWN" ]; then RESULT="FAILED"; fi
}

HEAL_NOTE=""
tp_recover
if [ "$RESULT" != "ok" ] && type gd_heal_stale_tasks >/dev/null 2>&1 \
   && grep -qE '/moby/[0-9a-f]{64}(: file exists|/log\.json: no such file or directory)' "$RECOVER_LOG" 2>/dev/null; then
  type gd_maintenance >/dev/null 2>&1 && gd_maintenance tak-takportal-watch && exit 0   # ops #2276: re-check right before the heal removes anything
  HEAL_OUT="$(gd_heal_stale_tasks "$(cat "$RECOVER_LOG")")"
  HEAL_RC=$?
  HEAL_NOTE="$(printf '%s' "$HEAL_OUT" | tr -d '\\' | cut -c1-300)"
  printf '%s\n' "$HEAL_OUT" | while IFS= read -r _l; do
    [ -n "$_l" ] && echo "$TS | takportal-watch | $_l" >> /var/log/takguard/restarts.log
  done
  if [ "$HEAL_RC" -eq 0 ]; then
    type gd_maintenance >/dev/null 2>&1 && gd_maintenance tak-takportal-watch && exit 0   # ops #2276: re-check before the start
    tp_recover   # the folder is gone (or the empty shim is stopped): start once more
    # After the empty shim is stopped, runc may still hold its old state for the container id. That first start fails
    # with "container with given ID already exists"; the failed start clears it and the next one works (ops #2272,
    # test12, Mon Dec 21, 2026). One more start for that one error, never a third try.
    if [ "$RESULT" != "ok" ] && grep -q 'container with given ID already exists' "$RECOVER_LOG" 2>/dev/null; then
      echo "$TS | takportal-watch | retry | the start said the container id already exists (old runc state): starting once more" >> /var/log/takguard/restarts.log
      type gd_maintenance >/dev/null 2>&1 && gd_maintenance tak-takportal-watch && exit 0   # ops #2276: re-check before the last start
      tp_recover
    fi
  fi
fi
echo "$TS | restart | TAK Portal service(s) not running: ${DOWN}— recovered via ${ACTION}: ${RESULT}${STILL_DOWN:+ (still not running: ${STILL_DOWN% })}" >> /var/log/takguard/restarts.log

if [ "$RESULT" = "ok" ]; then
  SUBJ="Guard Dog: TAK Portal restarted on $SERVER_IDENTIFIER"
  RESULT_LINE="${RESULT}"
else
  SUBJ="Guard Dog: could not restart TAK Portal on $SERVER_IDENTIFIER"
  ERR_LINE="$(grep -E 'Error response from daemon|file exists|stale containerd task' "$RECOVER_LOG" 2>/dev/null | tail -n 1 | tr -d '\\' | cut -c1-400)"
  RESULT_LINE="FAILED — still not running: ${STILL_DOWN:-unknown}"
  [ -n "$ERR_LINE" ] && RESULT_LINE="${RESULT_LINE}
Docker said: ${ERR_LINE}"
  if grep -q '/moby/[0-9a-f]\{64\}: file exists' "$RECOVER_LOG" 2>/dev/null; then
    RESULT_LINE="${RESULT_LINE}
Cause: containerd left an old task folder for the container, so Docker cannot start it. ${HEAL_NOTE:-Guard Dog did not check the folder.}
A person must clear it (see public issue #1103)."
  elif grep -q 'stale containerd task object' "$RECOVER_LOG" 2>/dev/null; then
    RESULT_LINE="${RESULT_LINE}
Cause: containerd still lists a task for the container, but the task folder is gone and an empty containerd shim holds the task, so Docker cannot start it. ${HEAL_NOTE:-Guard Dog did not check the shim.}
A person must stop that empty shim (containerd-shim-runc-v2 with the container id; kill -TERM) and start the container again (see public issue #1103)."
  fi
fi
rm -f "$RECOVER_LOG"
BODY="TAK Portal service(s) not running for $FAILS consecutive checks: ${DOWN}

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Action: ${ACTION} — ${RESULT_LINE}

Check /var/log/takguard/restarts.log for history.
"
echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
if [ -f /opt/tak-guarddog/sms_send.sh ]; then
  TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
  printf '%s' "$BODY" > "$TMPF"
  /opt/tak-guarddog/sms_send.sh "$SUBJ" "$TMPF" 2>/dev/null || true
  rm -f "$TMPF"
fi

echo 0 > "$FAIL_FILE"
date +%s > "$COOLDOWN_FILE"

# ops #2385: restart-loop escalation. Record this restart. At LOOP_MIN restarts inside the window,
# send ONE louder mail + text for the whole loop. The "already told" flag is set only when the mail
# was handed to the sender (exit 0): if it failed, the next restart tries again.
if type gd_restart_record >/dev/null 2>&1; then
  gd_restart_record "$RESTARTS_FILE"
  LOOP_N="$(gd_restart_count "$RESTARTS_FILE" "$LOOP_WINDOW_SECS")"
  if [ "${LOOP_N:-0}" -ge "$LOOP_MIN" ] && [ ! -f "$ESCALATED_FILE" ]; then
    LSUBJ="Guard Dog: TAK Portal restart loop on $SERVER_IDENTIFIER (${LOOP_N} restarts in 6 h)"
    LBODY="TAK Portal has been restarted ${LOOP_N} times in the last 6 hours on $SERVER_IDENTIFIER.
Restarting does not keep it up. Something is wrong that Guard Dog cannot fix.

Last cause: TAK Portal service(s) not running: ${DOWN}
Time (UTC): $TS

This is the only loop alert. Guard Dog keeps trying to restart it, at most every 15 minutes, and mails each time.
The TAK Portal monitor on the Guard Dog page shows red until TAK Portal stays up.
Look at: docker compose logs (in $PORTAL_DIR) and /var/log/takguard/restarts.log
"
    if echo -e "$LBODY" | /opt/tak-guarddog/send-alert-email.sh "$LSUBJ" "ALERT_EMAIL_PLACEHOLDER"; then
      date +%s > "$ESCALATED_FILE"
    fi
    if [ -f /opt/tak-guarddog/sms_send.sh ]; then
      TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
      printf '%s' "$LBODY" > "$TMPF"
      /opt/tak-guarddog/sms_send.sh "$LSUBJ" "$TMPF" 2>/dev/null || true
      rm -f "$TMPF"
    fi
    echo "$TS | escalate | TAK Portal restart loop: ${LOOP_N} restarts in 6 h — loop alert sent" >> /var/log/takguard/restarts.log
  fi
fi
