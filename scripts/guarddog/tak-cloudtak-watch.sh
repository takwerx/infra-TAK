#!/bin/bash
# ops #2276: maintenance mode. The operator set an end time in the console (epoch seconds in
# /var/lib/takguard/maintenance). Change nothing until it passes. Same rules as gd_maintenance in the lib.
_gd_mt="$(head -c 12 /var/lib/takguard/maintenance 2>/dev/null | tr -cd '0-9')"
[ -n "$_gd_mt" ] && [ "${#_gd_mt}" -le 10 ] && [ "$(date +%s)" -lt "$_gd_mt" ] 2>/dev/null && [ "$_gd_mt" -le $(( $(date +%s) + 262800 )) ] && exit 0
# Guard Dog: CloudTAK container health. On 3 consecutive failures: alert and restart containers.

SERVER_IDENTIFIER=$(cat /opt/tak-guarddog/server_identifier 2>/dev/null || echo "$(hostname)")
STATE_DIR="/var/lib/takguard"
FAIL_FILE="$STATE_DIR/cloudtak.failcount"
COOLDOWN_FILE="$STATE_DIR/cloudtak_last_restart"
MAX_FAILS=3
COOLDOWN_SECS=900

mkdir -p "$STATE_DIR"

# v10.1.55 (W6): this script had no logger of its own — each guard defines one, and
# the shared lib does not. Same shape and same destination as tak-authentik-watch.sh
# so the drift lines land in the one log operators already read.
_ts() { date -u '+%Y-%m-%dT%H:%M:%SZ'; }
_log() {
  mkdir -p /var/log/takguard
  echo "$(_ts) | cloudtak-watch | $1" >> /var/log/takguard/restarts.log
}

# Don't run during first 15 minutes after boot (avoid restarting during startup)
UPTIME_SECS=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
[ "$UPTIME_SECS" -lt 900 ] && exit 0

# v10.1.44 (W3): resolve the stack dir via the shared lib — $HOME is EMPTY in a
# systemd unit, so the old "${HOME:-...}" default silently pointed at nothing on
# installs that do not match it and this watchdog exited 0 without ever watching.
source /opt/tak-guarddog/_gd-tak-lib.sh 2>/dev/null || true
type gd_stack_restore_standdown >/dev/null 2>&1 && gd_stack_restore_standdown tak-cloudtak-watch && exit 0
# ops #2273: same CPU back-off as the TAK Portal guard (see gd_backoff_skip in the lib), placed
# BEFORE gd_find_stack_dir because that function starts with a `docker inspect`.
type gd_backoff_skip >/dev/null 2>&1 && gd_backoff_skip cloudtak && exit 0
CT_DIR="$(gd_find_stack_dir CloudTAK cloudtak-api-1)"
[ -z "$CT_DIR" ] && exit 0

# ops #1273: the operator set CloudTAK to "hands off" in the console. Look, mail, change nothing:
# no drift repair, no ETL Runner start, no restart. Same 3 failures and mail spacing as a restart, but its own spacing file.
if type gd_hands_off >/dev/null 2>&1 && gd_hands_off cloudtak; then
  if docker ps --filter name=cloudtak-api --format "{{.Status}}" 2>/dev/null | grep -q "Up"; then
    echo 0 > "$FAIL_FILE"
    exit 0
  fi
  FAILS=$(( $(cat "$FAIL_FILE" 2>/dev/null || echo 0) + 1 ))
  echo "$FAILS" > "$FAIL_FILE"
  [ "$FAILS" -lt "$MAX_FAILS" ] && exit 0
  # Its own mail-spacing file: a mail must not use up the restart cooldown, or turning hands off OFF
  # would leave a down CloudTAK waiting up to 15 minutes for Guard Dog.
  HO_MAILED="$STATE_DIR/cloudtak_handsoff_mailed"
  if [ -f "$HO_MAILED" ] && [ $(( $(date +%s) - $(cat "$HO_MAILED" 2>/dev/null || echo 0) )) -lt $COOLDOWN_SECS ]; then
    exit 0
  fi
  TS="$(_ts)"
  _log "hands-off | CloudTAK container not up for $FAILS checks — hands off is ON, changed nothing"
  SUBJ="Guard Dog: CloudTAK is down on $SERVER_IDENTIFIER (hands off, not restarted)"
  BODY="CloudTAK container was not running for $FAILS consecutive checks.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Action: none. CloudTAK is set to hands off in the infra-TAK console, so Guard Dog did not restart it.
To let Guard Dog restart it again, turn hands off OFF for CloudTAK on the CloudTAK page.

Check /var/log/takguard/restarts.log for history.
"
  echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
  echo 0 > "$FAIL_FILE"
  date +%s > "$HO_MAILED"
  exit 0
fi

# NOTE (v10.1.55 W6): the media-patch drift check below runs BEFORE the health check
# on purpose. The health path exits 0 as soon as cloudtak-api is Up, so anything placed
# after it only runs when CloudTAK is already failing — which is precisely NOT the case
# we are looking for. The drift we care about is a perfectly healthy CloudTAK whose
# media container silently lost infra-TAK's HLS profile. Caught in test on test12
# 2026-08-31: the first cut sat after the early exit and never fired.
# ── CloudTAK media patch drift (v10.1.55 W6) ─────────────────────────────────
# infra-TAK is NOT a stock CloudTAK deploy for video. The console writes an HLS
# profile into cloudtak-media's /mediamtx.yml (and a reaper + SRT fix into its JS)
# with `sed -i` INSIDE THE RUNNING CONTAINER — none of it is in the image. So any
# recreate reverts it: a manual `docker compose up --build --no-cache`, a restart
# policy, an OOM recreate. The console re-heals after every path IT drives (deploy,
# update, force-recreate — all tagged v0.9.48), but nothing watched the cases it
# does not drive, and those patches then stayed gone until the next console restart.
#
# Why it matters: stock MediaMTX is 7 segments x 1s ~= 7s before a playable playlist,
# and CloudTAK's VideoPlayer retry budget is 1+2+4 ~= 7s. The player gives up exactly
# at that boundary and the user gets a black screen on a stream that is perfectly
# healthy (ffplay and the Video Wall play it fine). Our profile warms in ~1.5s.
# This is the mechanism behind the recurring field report "I get it working... I
# update... it fails" — reported again 2026-08-31 with the cause misattributed to an
# hls.js patch bump. See [[infratak-cloudtak-media-patches]].
#
# Detection here, repair in the console (ops #197). Re-applying is the console's job — it
# owns the apply script, the override and the recreate; duplicating them here would be a
# second writer of the same files. So on the second check this asks the console to repair
# (POST /api/guarddog/cloudtak-repair) and only alarms when it can't.
#
# ops #197: the second signal. TAK Portal's marketplace recreates CloudTAK with its own
# `-f docker-compose.yml -f docker-compose.marketplace.yml`, which skips infra-TAK's
# docker-compose.override.yml (explicit -f flags ignore COMPOSE_FILE). Every container that
# run made carries compose's config_files label WITHOUT the override: stock media-infra and
# postgis images, no console CA in the api — and, for media, no HLS profile. A running
# container of the CloudTAK project without the override in that label is drift.
# ops #216: only for the services the override configures (api, events, media, postgis).
# TAK Portal runs Print and the uDash sidecar from their own docker-compose.plugin-<id>.yml in
# the same project; they never carry the override, and counting them was drift that no repair
# could clear (three repairs an hour, then the alarm). Same rule as the console's check.
_ct_no_override=""
if [ -f "$CT_DIR/docker-compose.override.yml" ]; then
  _ct_proj="$(docker inspect cloudtak-api-1 --format '{{index .Config.Labels "com.docker.compose.project"}}' 2>/dev/null)"
  _ct_ov_svcs="$(awk '/^services:/{s=1;next} s&&/^[^ \t#]/{exit} s&&/^  [A-Za-z0-9][A-Za-z0-9_.-]*:[ \t]*$/{sub(/^  /,"");sub(/:.*/,"");print}' \
    "$CT_DIR/docker-compose.override.yml" 2>/dev/null | tr '\n' ' ')"
  if [ -n "$_ct_proj" ]; then
    while IFS='|' read -r _n _f _s; do
      [ -n "$_f" ] || continue
      if [ -n "$_ct_ov_svcs" ]; then
        case " $_ct_ov_svcs " in *" $_s "*) ;; *) continue ;; esac
      fi
      case ",$_f," in
        *,docker-compose.override.yml,*|*/docker-compose.override.yml,*) ;;
        *) _ct_no_override="$_ct_no_override $_n" ;;
      esac
    done <<EOF
$(docker ps --filter "label=com.docker.compose.project=$_ct_proj" --format '{{.Names}}|{{.Label "com.docker.compose.project.config_files"}}|{{.Label "com.docker.compose.service"}}' 2>/dev/null)
EOF
  fi
fi

# ops #222: TAK Portal starts Print (cloudtak-print) from its own docker-compose.plugin-print.yml,
# without infra-TAK's docker-compose.infratak-print.yml, so there is no loopback port behind
# /print-api and its internal URLs don't resolve. Same rule as the console's _cloudtak_print_drift():
# fine when started with the overlay OR when it already publishes 127.0.0.1:5010 (ops #279: the
# Print file TAK Portal installs now does, so the overlay never shows in its labels); the repair
# restarts that one container.
_ct_print_stale=""
if [ -f "$CT_DIR/docker-compose.plugin-print.yml" ]; then
  _ct_pproj="$(docker inspect cloudtak-api-1 --format '{{index .Config.Labels "com.docker.compose.project"}}' 2>/dev/null)"
  if [ -n "$_ct_pproj" ]; then
    while IFS='|' read -r _n _f _s _p; do
      [ "$_s" = cloudtak-print ] || continue
      case ",$_f," in
        *,docker-compose.infratak-print.yml,*|*/docker-compose.infratak-print.yml,*) ;;
        *) case "$_p" in
             *127.0.0.1:5010-\>5010/tcp*) ;;
             *) _ct_print_stale="$_ct_print_stale $_n" ;;
           esac ;;
      esac
    done <<EOF
$(docker ps --filter "label=com.docker.compose.project=$_ct_pproj" --filter "label=com.docker.compose.service=cloudtak-print" --format '{{.Names}}|{{.Label "com.docker.compose.project.config_files"}}|{{.Label "com.docker.compose.service"}}|{{.Ports}}' 2>/dev/null)
EOF
  fi
fi

# ops #197: ask the console to repair. Sets _rep_state (ok|repairing|waiting|rate_limited|
# failed|unreachable), _rep_detail, and _rep_busy (1 when the console is waiting because
# someone is still working on the stack — ops #230). HTTPS first (self-signed, -k), HTTP only
# when HTTPS got no answer at all — same rule as send-alert-email.sh.
_ct_request_repair() {
  local _o="" _sch
  # ops #2276: the operator may have started maintenance since this run began. Ask the console for nothing.
  type gd_maintenance >/dev/null 2>&1 && gd_maintenance tak-cloudtak-watch && exit 0
  for _sch in https http; do
    _o="$(curl -s -k -X POST "$_sch://127.0.0.1:${CONSOLE_PORT:-5001}/api/guarddog/cloudtak-repair" \
      --connect-timeout 5 --max-time 90 2>/dev/null)" && [ -n "$_o" ] && break
    _o=""
  done
  _rep_state=unreachable; _rep_detail="console did not answer on :${CONSOLE_PORT:-5001}"; _rep_busy=0
  [ -n "$_o" ] || return 0
  _rep_state="$(printf '%s' "$_o" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(str(d.get("state") or "failed").split()[0])' 2>/dev/null || echo failed)"
  _rep_detail="$(printf '%s' "$_o" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(" ".join(str(d.get("detail") or d.get("error") or "").split())[:300])' 2>/dev/null)"
  _rep_busy="$(printf '%s' "$_o" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(1 if d.get("busy") is True else 0)' 2>/dev/null || echo 0)"
}

_hls_ok=na
if docker inspect cloudtak-media-1 >/dev/null 2>&1; then
  # ops #161: read the file ONCE, then grep it here. This used to run
  # `docker exec ... grep -q` per key, so a failed exec looked exactly like a missing
  # key. Seen on ops1 2026-10-21: the patch job's apt run restarted Docker, exec
  # failed for ~45s, and two checks in a row reported MISSING on a profile that was
  # never gone (a plain restart keeps it). A read we could not make is UNKNOWN: log
  # it and leave the drift state alone, so it neither starts nor clears an episode.
  _hls_cfg="$(docker exec cloudtak-media-1 cat /mediamtx.yml 2>/dev/null)"
  _hls_rc=$?
  if [ "$_hls_rc" -ne 0 ] || [ -z "$_hls_cfg" ]; then
    _hls_ok=unknown
  else
    _hls_ok=1
    for _k in "^hlsVariant: mpegts" "^hlsSegmentCount: 3" "^hlsSegmentDuration: 500ms" "^hlsPartDuration: 200ms"; do
      printf '%s\n' "$_hls_cfg" | grep -q "$_k" || _hls_ok=0
    done
  fi
fi
# ops #502: the third signal. infra-TAK adds a 25G body limit for /api/server/tileset to the api
# container's nginx.conf (ops #470, so a hosted PMTiles file over 5G isn't refused with a 413). The
# container writes that file afresh on every start, so ANY recreate of the api drops the rule — a TAK
# Portal plugin install or update does, even one that loads the override (test12, v10.3.6 T&E) — and
# nothing else re-applies it before the next console restart. Same rule as the HLS read: the file is
# read once; a read we could not make, or a stock nginx.conf (no `location ~ ^/api` yet: nginx.conf.js
# has not written the real one) is UNKNOWN and neither starts nor clears an episode.
_ul_ok=na
if docker inspect cloudtak-api-1 >/dev/null 2>&1; then
  _ul_cfg="$(docker exec cloudtak-api-1 cat /etc/nginx/nginx.conf 2>/dev/null)"
  if [ $? -ne 0 ] || [ -z "$_ul_cfg" ]; then
    _ul_ok=unknown
  elif printf '%s\n' "$_ul_cfg" | grep -q 'location = /api/server/tileset'; then
    _ul_ok=1
  elif printf '%s\n' "$_ul_cfg" | grep -q 'location ~ ^/api'; then
    _ul_ok=0
  else
    _ul_ok=unknown
  fi
fi
_ct_found=""
[ "$_hls_ok" = 0 ] && _ct_found="cloudtak-media HLS profile missing"
[ "$_ul_ok" = 0 ] && _ct_found="${_ct_found:+$_ct_found; }CloudTAK api is missing the large-upload (tileset) limit"
[ -n "$_ct_no_override" ] && _ct_found="${_ct_found:+$_ct_found; }created without infra-TAK's compose override:$_ct_no_override"
[ -n "$_ct_print_stale" ] && _ct_found="${_ct_found:+$_ct_found; }Print started without infra-TAK's /print-api settings:$_ct_print_stale"
if [ "$_hls_ok" != na ] || [ "$_ul_ok" != na ] || [ -n "$_ct_found" ]; then
  _DRIFT_STATE="$STATE_DIR/cloudtak_media_drift"
  _DRIFT_PENDING="$STATE_DIR/cloudtak_media_drift_pending"
  _DRIFT_BUSY="$STATE_DIR/cloudtak_media_drift_busy"
  if [ -z "$_ct_found" ] && [ "$_hls_ok" = unknown ]; then
    _log "drift | cloudtak-media HLS profile UNKNOWN — could not read /mediamtx.yml (docker exec rc=$_hls_rc); not counted as missing"
  elif [ -z "$_ct_found" ] && [ "$_ul_ok" = unknown ]; then
    # ops #502: the api's nginx.conf is unreadable or still the stock one (a start in progress)
    _log "drift | CloudTAK api upload limit UNKNOWN — nginx.conf unreadable or not written yet; not counted as missing"
  elif [ -n "$_ct_found" ]; then
    [ "$_hls_ok" = 0 ] && _log "drift | cloudtak-media HLS profile MISSING — container was recreated outside the console; CoT video will black-screen until reconverged"
    [ -n "$_ct_no_override" ] && _log "drift | created without infra-TAK's compose override (image pins, console CA):$_ct_no_override"
    [ -n "$_ct_print_stale" ] && _log "drift | Print started without infra-TAK's /print-api settings (no loopback port):$_ct_print_stale"
    [ "$_ul_ok" = 0 ] && _log "drift | CloudTAK api nginx lost the /api/server/tileset upload limit — the api was recreated outside the console; uploads over 5G get a 413"
    # v10.1.57 W12: TWO-STRIKE. Do not alert on first sight.
    #
    # The console recreates CloudTAK itself during post-update security hardening and
    # re-heals the media patch immediately afterwards. On test12 2026-09-02 that ran:
    #   19:39:36  "CloudTAK recreated with hardened port bindings"   (console)
    #   19:39:41  docker recreates cloudtak-media-1                  (profile wiped)
    #   19:39:42  "cloudtak-media healed (HLS=mpegts/alwaysRemux)"   (console, +1s)
    #   19:39:43  ALERT EMAIL SENT                                   (+1s, already fixed)
    # The operator was emailed about damage the console had caused AND repaired one
    # second earlier, and told to fix it by restarting the console — the very action
    # that triggered the recreate. An alert that fires inside a self-heal window is
    # noise, and noise is how a real alert gets ignored later.
    #
    # Real drift (a manual --build, a restart policy, an OOM recreate) is NOT repaired
    # by anything and persists until the next console restart, i.e. for hours. Costing
    # it one extra check interval loses nothing; suppressing the self-healed case
    # is the entire point.
    if [ ! -f "$_DRIFT_PENDING" ]; then
      date +%s > "$_DRIFT_PENDING"
      _log "drift | first detection — deferring alert one interval to let the console's converger finish"
    elif [ ! -f "$_DRIFT_STATE" ]; then
      # ops #197: second check — ask the console to repair before alarming. repairing /
      # waiting / ok hold the alarm back (the console is on it, the stack is still being
      # changed, or it has already cleared). The alarm goes out when the console says the
      # repair failed or hit its hourly limit, cannot be reached, or the episode has gone
      # 30 min without being fixed.
      #
      # ops #230: those 30 min do not include time the console spent waiting because someone
      # was still working on the stack (busy: a compose/build run, a console job, an api that
      # just started). On test6 2026-10-25 TAK Portal's --no-cache api build took ~20 min and a
      # console plugin job ran after it; the clock ran out on that alone and the alarm said
      # "could not put them back" while the console was simply waiting its turn — it repaired
      # it minutes later. A slow box, or several plugin installs in a row, did the same. Busy
      # time is added up in $_DRIFT_BUSY ("<last check> <busy seconds>"), at most 5 min per
      # check so a watcher that did not run for a while cannot bank the gap. A stuck job still
      # alarms: the episode's real age is capped at 2 h whatever the console says.
      _ct_request_repair
      _ct_now=$(date +%s)
      _ct_start=$(cat "$_DRIFT_PENDING" 2>/dev/null || echo "$_ct_now")
      _ct_age=$(( _ct_now - _ct_start ))
      _ct_last=""; _ct_busy=""
      [ -f "$_DRIFT_BUSY" ] && read -r _ct_last _ct_busy _ < "$_DRIFT_BUSY"
      case "$_ct_last" in ''|*[!0-9]*) _ct_last=$_ct_start; _ct_busy=0 ;; esac
      case "$_ct_busy" in ''|*[!0-9]*) _ct_busy=0 ;; esac
      [ "$_ct_last" -lt "$_ct_start" ] && { _ct_last=$_ct_start; _ct_busy=0; }
      _ct_step=$(( _ct_now - _ct_last ))
      [ "$_ct_step" -lt 0 ] && _ct_step=0
      [ "$_ct_step" -gt 300 ] && _ct_step=300
      [ "$_rep_state" = waiting ] && [ "$_rep_busy" = 1 ] && _ct_busy=$(( _ct_busy + _ct_step ))
      echo "$_ct_now $_ct_busy" > "$_DRIFT_BUSY"
      _ct_clock=$(( _ct_age - _ct_busy ))
      _ct_alarm=1
      case "$_rep_state" in
        repairing|waiting|ok)
          if [ "$_ct_clock" -lt 1800 ] && [ "$_ct_age" -lt 7200 ]; then
            _ct_alarm=0
            if [ "$_ct_busy" -gt 0 ]; then
              _log "drift | auto-repair: $_rep_state — $_rep_detail ($(( _ct_clock / 60 )) of 30 min used; $(( _ct_busy / 60 )) min busy not counted)"
            else
              _log "drift | auto-repair: $_rep_state — $_rep_detail"
            fi
          elif [ "$_ct_clock" -lt 1800 ]; then
            _rep_detail="not fixed after $(( _ct_age / 60 )) min, $(( _ct_busy / 60 )) of them waiting for other work on CloudTAK to finish (console: $_rep_state — $_rep_detail)"
          else
            _rep_detail="not fixed after $(( _ct_age / 60 )) min (console: $_rep_state — $_rep_detail)"
          fi ;;
      esac
    fi
    if [ -f "$_DRIFT_PENDING" ] && [ ! -f "$_DRIFT_STATE" ] && [ "${_ct_alarm:-0}" = 1 ]; then
      _log "drift | auto-repair did not fix it ($_rep_state: $_rep_detail) — sending the alert"
      if [ "$_hls_ok" = 0 ]; then
        SUBJ_D="Guard Dog: CloudTAK video config drift on $SERVER_IDENTIFIER"
      else
        SUBJ_D="Guard Dog: CloudTAK settings drift on $SERVER_IDENTIFIER"
      fi
      BODY_D="CloudTAK is running without infra-TAK's settings, and Guard Dog could not put
them back by itself.

Found: $_ct_found
Automatic repair: $_rep_state — $_rep_detail

infra-TAK re-applies its CloudTAK settings after every recreate it drives, and Guard Dog
repairs a recreate it did not drive (a TAK Portal marketplace plugin install, a manual
docker compose run) by itself. This alert means that repair did not happen or did not
work.

Impact: without infra-TAK's compose override CloudTAK runs upstream's media and postgis
images and the api does not trust the console's certificate. Without the HLS profile,
stock MediaMTX takes ~7s to produce a playable playlist, which loses to CloudTAK's ~7s
player retry budget, so CoT video shows a black screen while the stream itself is fine.

Server: $SERVER_IDENTIFIER
Time (UTC): $(date -u '+%Y-%m-%d %H:%M:%S')

Check it yourself:
  docker exec cloudtak-media-1 grep -E '^hls' /mediamtx.yml
  (expect hlsVariant: mpegts, hlsSegmentCount: 3, hlsSegmentDuration: 500ms)
  docker exec cloudtak-api-1 grep 'location = /api/server/tileset' /etc/nginx/nginx.conf
  (expect one line; without it a hosted map file over 5 GB is refused with a 413)

To fix: restart the infra-TAK console (systemctl restart takwerx-console) — it rewrites
the override, recreates CloudTAK with it and re-applies the profile. A CloudTAK rebuild
is NOT required and will not help.
"
      # v10.1.58 W13: close the once-per-episode gate ONLY on successful delivery.
      #
      # This used to write $_DRIFT_STATE BEFORE sending, so the episode was marked
      # reported whether or not the mail left the box. Measured on test12
      # 2026-09-02: after a console restart the console took 318s to answer, the
      # drift alert fired 83s into that window, logged "console unreachable" — and
      # the gate had already closed, so it was attempted once and lost forever.
      # A watcher that runs every minute had all the retries it needed and used none.
      #
      # Leaving $_DRIFT_PENDING in place means the next run re-enters this branch
      # and tries again, so the alert survives a console that is merely busy.
      if echo -e "$BODY_D" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ_D" "ALERT_EMAIL_PLACEHOLDER" 2>/dev/null; then
        date +%s > "$_DRIFT_STATE"
      else
        _log "drift | alert NOT delivered (console unreachable?) — episode left open, will retry next check"
      fi
    fi
  else
    if [ -f "$_DRIFT_PENDING" ] && [ ! -f "$_DRIFT_STATE" ]; then
      _log "drift | CloudTAK settings and HLS profile back before the alert threshold — repaired or self-healed, not reported"
    fi
    [ -f "$_DRIFT_STATE" ] && _log "drift | CloudTAK settings and HLS profile restored"
    rm -f "$_DRIFT_STATE" "$_DRIFT_PENDING" "$_DRIFT_BUSY"
  fi
fi

# ── v10.4.0 W9: ETL Runner ──
# Only where ETL is turned on: the console writes this overlay on enable and removes it on
# disable. Runs before the cloudtak-api check below, which exits as soon as the API is Up.
# Each alert goes out once per episode and its gate closes only on delivery (v10.1.58 W13).
if [ -n "$CT_DIR" ] && [ -f "$CT_DIR/docker-compose.infratak-etl.yml" ]; then
  _ETL_FAIL="$STATE_DIR/etl-shim.failcount"
  _ETL_SENT="$STATE_DIR/etl-shim.alerted"
  if [ "$(docker inspect -f '{{.State.Running}}' cloudtak-etl-shim-1 2>/dev/null)" = true ]; then
    echo 0 > "$_ETL_FAIL"
    [ -f "$_ETL_SENT" ] && _log "etl | ETL Runner is back up" && rm -f "$_ETL_SENT"
    # Layers that keep failing: 5 failed runs in a row (fleet constant). Read from the shim's
    # own status (loopback inside its container), one tab-separated line per failing layer.
    _etl_bad="$(docker exec cloudtak-etl-shim-1 node -e '
fetch("http://127.0.0.1:4000/_status").then((r) => r.json()).then((d) => {
  for (const f of d.functions || []) if ((f.streak || 0) >= 5)
    console.log([f.name, f.streak, f.failing_since || "", String((f.last && f.last.error) || "").replace(/\s+/g, " ").slice(0, 300)].join("\t"));
}).catch(() => process.exit(3));' 2>/dev/null)"
    _etl_rc=$?
    if [ "$_etl_rc" = 0 ]; then
      _etl_now=" "
      while IFS="$(printf '\t')" read -r _ln _lstreak _lsince _lerr; do
        [ -n "$_ln" ] || continue
        _lkey="$(printf '%s' "$_ln" | tr -c 'A-Za-z0-9_-' '_')"
        _etl_now="$_etl_now$_lkey "
        [ -f "$STATE_DIR/etl-layer.$_lkey.alerted" ] && continue
        _log "etl | layer $_ln failed $_lstreak runs in a row: $_lerr"
        SUBJ_L="Guard Dog: CloudTAK ETL layer failing on $SERVER_IDENTIFIER"
        BODY_L="The CloudTAK ETL layer $_ln failed $_lstreak runs in a row.

Server: $SERVER_IDENTIFIER
Failing since (UTC): ${_lsince:-unknown}
Last error: ${_lerr:-none reported}

Common causes are an expired API key or password in the layer's Environment, or the
outside service being down. Open CloudTAK, then the layer, then Logs, to see each run.
You get this email once. You get no more email about this layer until it runs successfully.
"
        if echo -e "$BODY_L" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ_L" "ALERT_EMAIL_PLACEHOLDER" 2>/dev/null; then
          touch "$STATE_DIR/etl-layer.$_lkey.alerted"
        else
          _log "etl | layer alert NOT delivered — will retry next check"
        fi
      done <<EOF_ETL
$_etl_bad
EOF_ETL
      # A layer that ran successfully (or was deleted) closes its episode.
      for _f in "$STATE_DIR"/etl-layer.*.alerted; do
        [ -e "$_f" ] || continue
        _k="${_f#$STATE_DIR/etl-layer.}"; _k="${_k%.alerted}"
        case "$_etl_now" in *" $_k "*) ;; *) rm -f "$_f"; _log "etl | layer $_k recovered" ;; esac
      done
    fi
  else
    _etl_n=$(( $(cat "$_ETL_FAIL" 2>/dev/null || echo 0) + 1 ))
    echo "$_etl_n" > "$_ETL_FAIL"
    if [ "$_etl_n" -ge "$MAX_FAILS" ]; then
      _log "etl | ETL Runner (cloudtak-etl-shim-1) not running for $_etl_n checks — starting it"
      # No -f: compose reads COMPOSE_FILE from .env, which carries the ETL overlay.
      # ops #2276: re-check right before the change (the run may be older than the maintenance switch).
      type gd_maintenance >/dev/null 2>&1 && gd_maintenance tak-cloudtak-watch && exit 0
      (cd "$CT_DIR" && docker compose up -d etl-shim) >/dev/null 2>&1
      echo 0 > "$_ETL_FAIL"
      if [ ! -f "$_ETL_SENT" ]; then
        SUBJ_E="Guard Dog: CloudTAK ETL Runner restarted on $SERVER_IDENTIFIER"
        BODY_E="The CloudTAK ETL Runner was not running for $_etl_n consecutive checks.
While it is down, no ETL layer runs.

Server: $SERVER_IDENTIFIER
Time (UTC): $(_ts)
Action: Started it again (docker compose up -d etl-shim).

If this repeats, open the infra-TAK console, CloudTAK page, ETL section.
"
        if echo -e "$BODY_E" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ_E" "ALERT_EMAIL_PLACEHOLDER" 2>/dev/null; then
          touch "$_ETL_SENT"
        else
          _log "etl | runner alert NOT delivered — will retry next check"
        fi
      fi
    fi
  fi
fi

# Health: cloudtak-api container running
STATUS=$(docker ps --filter name=cloudtak-api --format "{{.Status}}" 2>/dev/null || true)
if echo "$STATUS" | grep -q "Up"; then
  echo 0 > "$FAIL_FILE"
  exit 0
fi

# Failure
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

# ops #2276: re-check right before the restart (and the mail that goes with it).
type gd_maintenance >/dev/null 2>&1 && gd_maintenance tak-cloudtak-watch && exit 0
TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
mkdir -p /var/log/takguard
echo "$TS | restart | CloudTAK container not up — restarting" >> /var/log/takguard/restarts.log

SUBJ="Guard Dog: CloudTAK restarted on $SERVER_IDENTIFIER"
BODY="CloudTAK container was not running for $FAILS consecutive checks.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Action: Restarting CloudTAK containers (docker compose restart).

Check /var/log/takguard/restarts.log for history.
"
echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
if [ -f /opt/tak-guarddog/sms_send.sh ]; then
  TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
  printf '%s' "$BODY" > "$TMPF"
  /opt/tak-guarddog/sms_send.sh "$SUBJ" "$TMPF" 2>/dev/null || true
  rm -f "$TMPF"
fi

cd "$CT_DIR" && docker compose restart 2>&1
echo 0 > "$FAIL_FILE"
date +%s > "$COOLDOWN_FILE"
