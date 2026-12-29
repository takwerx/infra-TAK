#!/bin/bash
# Guard Dog Post-Start Orchestrator
# Runs as a separate systemd oneshot after takserver.service.
#
# Starts every service in order:
#   1. Authentik (LDAP + SSO) — waits for the LDAP outpost on 389
#   2. (wait for TAK Server 8089)
#   3. TAK Portal
#   4. CloudTAK
#   5. Node-RED
#   6. MediaMTX
#
# Each service is given time to stabilize before the next one starts.
# Only starts services that are actually installed; skips the rest.
# Companion to tak-boot-sequencer.sh which stops these before TAK starts.
#
# v10.1.44 (W1) — AUTHENTIK STARTS BEFORE THE 8089 WAIT, NOT AFTER. This order is
# load-bearing; do not "tidy" it back.
#
# Until 10.1.44 this script waited for TAK's 8089 to LISTEN and only THEN started
# Authentik. Since tak-boot-sequencer.sh stops Authentik before TAK starts, that
# left a window — measured 42s (test6), 61-62s (test6/test12) — in which TAK was
# accepting client connections with LDAP down. An EUD reconnecting inside it got a
# subscription with a NULL USER:
#
#   Added Subscription: id=tls:3 source=<eud>
#   ERROR DistributedSubscriptionManager - found subscription with null user!
#   ERROR DistributedPersistentGroupManager - LDAP connection has been closed
#
# The subscription is never removed, the TCP socket stays ESTABLISHED forever, and
# ATAK shows a healthy green connection — while TAK routes the client nothing and
# it appears in no channel. It never self-heals: the client sees a good socket and
# never reconnects. Reproduced live on test6 2026-08-22; field-reported on a
# production public-safety deployment 2026-08-21.
#
# TAK takes 110-170s to open 8089; Authentik reaches a live LDAP outpost in ~40-60s.
# Starting Authentik first therefore has LDAP up well before TAK can accept anyone,
# and costs nothing at the tail: the heavy consumers (CloudTAK, Node-RED, MediaMTX)
# still start after 8089, which is what the boot sequencer's CPU-headroom design was
# actually protecting.
#
# RESIDUAL RACE — CLOSED IN 10.1.46 (W1). The window above is now held shut by a
# firewall gate on 8089 inserted by tak-boot-sequencer.sh (boot only) and released
# by THIS script the instant TAK's api JVM answers on 8443. See the trap below:
# releasing that gate is this script's single most important obligation, and it
# happens on every exit path — success, timeout, crash, kill.

# v10.0.1: container-aware via _gd-tak-lib.sh. The 8089 wait and service
# orchestration are host-level and unchanged; only the "messaging crashed"
# fallback restart targets the takserver container in container mode.
source /opt/tak-guarddog/_gd-tak-lib.sh 2>/dev/null || true

MAX_WAIT_TAK=900
MAX_WAIT_AK=300
INTERVAL=10
AK_LOCK_WAIT=180            # app.py _AK_COMPOSE_LOCK_WAIT_S
# ops #1122: how long after the failed post-recreate check the outpost may keep trying
# before the "cannot resolve groups" alert email goes out. The script runs under
# TimeoutStartSec=1200 (app.py), so the late check also stops at LDAP_LATE_CAP seconds
# of script run time; a kill by systemd would lose the alert altogether.
LDAP_LATE_WINDOW=600
LDAP_LATE_CAP=1080
# ops #1877 / #1778: how long a not-yet-resolving outpost that is still STARTING (or has served
# binds for less than LDAP_LISTEN_GRACE s) is waited for before it is recreated, and the script
# second after which no more waiting happens (leaves room for the recreate, the late check and the
# steps after it inside the unit's 1200 s).
LDAP_START_HOLD=300
LDAP_LISTEN_GRACE=120
LDAP_HOLD_HARD_END=700
_ldap_late=0
_ldap_late_since=0
_now() { echo "$SECONDS"; }   # seconds since this script started (the tests swap in a fake clock)

_log() {
  echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') post-start: $1"
  logger -t takguard-boot "$1" 2>/dev/null
}

# ── 0. The client gate must come down no matter how this script ends ──
# v10.1.46 (W1). tak-boot-sequencer.sh may have inserted a firewall gate on 8089
# so no EUD can connect before TAK's api JVM can account for it. If this script
# dies, times out, or is killed, that gate is what stands between a public-safety
# fleet and its server. Release is idempotent and safe with no gate present, so
# calling it twice (trap + explicit) costs nothing.
# Two independent backstops exist beyond this trap: takclientgate.timer
# (OnBootSec=15min, unconditional) and the console-startup sweep in app.py.
_gate_released=0
release_client_gate() {
  [ "$_gate_released" -eq 1 ] && return 0
  _gate_released=1
  if [ -x /opt/tak-guarddog/tak-client-gate.sh ]; then
    GATE_LOG_PREFIX="post-start" /opt/tak-guarddog/tak-client-gate.sh release 2>/dev/null || true
  fi
  return 0
}
# ops #1877: the containers tak-boot-sequencer.sh stopped for the boot (WebODM, ATLAS MDM, EUD Remote Assist, Print, the simulators and
# the like) are started as the LAST step of this script, and by every way out of it: the trap below
# covers a failure, a kill by systemd's timeout and a signal; the saved list covers the rest.
start_deferred_containers() {
  local _n
  # a shutdown during boot (the TERM trap): Docker is stopping, leave the saved list for the next boot
  [ "$(systemctl is-system-running 2>/dev/null)" = stopping ] && return 0
  _n="$(gd_boot_start_deferred 2>/dev/null)"
  [ -n "$_n" ] && [ "$_n" != 0 ] && _log "$_n optional container(s) started (they waited for TAK Server, Authentik and the modules)"
  return 0
}
_cleanup() { release_client_gate; start_deferred_containers; }
trap _cleanup EXIT
trap '_cleanup; exit 143' TERM INT

# ── 1. Start Authentik FIRST — TAK cannot authenticate anyone without LDAP ──
# v10.1.44 (W2): $HOME is EMPTY in a systemd unit — never resolve the stack
# dir from it alone. gd_find_stack_dir() asks the container itself first.
AK_DIR="$(gd_find_stack_dir authentik authentik-server-1)"

# ops #1273: a module the operator set to "hands off" is not started (or recreated, or repaired) here. The boot
# sequencer did not stop it either, so Docker's own restart policy has already decided.
if type gd_hands_off >/dev/null 2>&1 && gd_hands_off authentik; then
  _log "Authentik is set to hands off — not starting or checking it"
elif [ -n "$AK_DIR" ]; then
  cd "$AK_DIR"

  # ops #180: the starts below run under the console's compose lock, ONE hold for the
  # whole stagger, as the watcher does for its down+up. At boot the console runs its own
  # `docker compose up -d` on this project (idle-load converge, stack-down heal) in these
  # same minutes. Busy means the console is mid-compose: skip, as every other caller
  # does. The console's run starts Authentik itself, the checks below still watch it come
  # up, and Guard Dog's watcher takes over after its 10-minute boot grace.
  gd_ak_lock_take "$AK_LOCK_WAIT"; _lk=$?
  if [ "$_lk" -eq 1 ]; then
    _log "Authentik compose lock busy for ${AK_LOCK_WAIT}s (console is mid-compose on Authentik) — not starting it here"
  else
    [ "$_lk" -ne 0 ] && _log "Authentik compose lock: ${GD_AK_LOCK_WHY:-lock helper missing} — starting Authentik UNLOCKED"

    # Stagger: start PostgreSQL first and wait for it to accept connections
    _log "Starting Authentik PostgreSQL..."
    docker compose up -d postgresql 2>/dev/null
    _pg_t=0
    while [ $_pg_t -lt 60 ]; do
      if docker compose exec -T postgresql pg_isready -U authentik 2>/dev/null; then
        _log "PostgreSQL ready (${_pg_t}s)"
        break
      fi
      sleep 2
      _pg_t=$((_pg_t + 2))
    done
    [ $_pg_t -ge 60 ] && _log "PostgreSQL not ready after 60s, starting server anyway"

    # Start remaining services (compose depends_on handles ordering)
    _log "Starting Authentik server and worker..."
    docker compose up -d 2>/dev/null
    [ "$_lk" -eq 0 ] && gd_ak_lock_drop
  fi

  _t=0
  while [ $_t -lt $MAX_WAIT_AK ]; do
    _status=$(docker ps --filter name=authentik-server --format '{{.Status}}' 2>/dev/null || echo "")
    if echo "$_status" | grep -q "healthy"; then
      _log "Authentik server healthy (${_t}s)"
      break
    fi
    sleep $INTERVAL
    _t=$((_t + INTERVAL))
  done
  [ $_t -ge $MAX_WAIT_AK ] && _log "Authentik server not healthy after ${MAX_WAIT_AK}s, continuing"

  # ops #1039: a SLOW core is not a broken outpost. Wait for the core to answer
  # /-/health/ready/ before the LDAP check below, so the force-recreate after it never
  # restarts the outpost into a core that is not ready.
  #
  # T&E 10.4.4 (Ubuntu 22.04, core CPU-limited) and the same box again with the core capped
  # harder: Docker calls authentik-server "healthy" minutes BEFORE /-/health/ready/ answers 200
  # (healthy at 17:15, ready only at 17:20). The group check below gave up at 120 s, force-
  # recreated the outpost into that not-ready core (ALERT mail: still cannot resolve groups),
  # and TAK's HTTPS side then had no groups for 23+ min, until the console's last-resort TAK
  # restart. A recreate cannot fix a core that is not ready.
  #
  # The wait is _CORE_WAIT s counted from here (after `compose up -d` and the healthy wait:
  # on a slow core `up -d` itself blocks until the server is healthy), and never past
  # _CORE_HARD_END s after this script started, which leaves time for the steps after it
  # inside the unit's 1200 s. Fails open: the 8089 gate is released by the trap on every exit,
  # and takclientgate.timer is the backstop.
  _CORE_WAIT=420
  _CORE_HARD_END=960
  # Times are seconds of this script's run (_now, defined above): the unit stops it at 1200 s.
  _core_deadline=$(( $(_now) + _CORE_WAIT ))
  [ $_core_deadline -le $_CORE_HARD_END ] || _core_deadline=$_CORE_HARD_END
  _core_ready=1
  if ! gd_ak_core_ready; then
    _core_ready=0
    _log "Authentik core not ready yet — waiting for /-/health/ready/ before checking LDAP groups (up to $(( _core_deadline - $(_now) ))s)"
    while [ "$(_now)" -lt "$_core_deadline" ]; do
      sleep $INTERVAL
      if gd_ak_core_ready; then
        _core_ready=1
        _log "Authentik core ready ($(_now)s after this script started)"
        break
      fi
    done
  fi

  # v10.1.55 (W5, GH #64): verify the outpost RESOLVES GROUPS, not merely that it binds.
  #
  # This used to be `gd_tcp_up 127.0.0.1 389`, which passes the instant the outpost
  # binds — and an outpost that started before authentik-server published its provider
  # tree binds perfectly while failing every group search with
  # "LDAP: error code 1 - Operations Error". TAK routes strictly by group, so every
  # LDAP client lands in no group and is invisible to everyone, while systemctl
  # --failed is empty, all containers read Up (healthy), and clients connect and get
  # callsigns. A total outage presenting as a healthy box (GH #64, 2026-08-31).
  #
  # Compose ordering does NOT prevent this on the path that matters. The generated
  # compose does carry `depends_on: server: condition: service_healthy`, but
  # depends_on is honoured by `docker compose up` — NOT by the Docker daemon when it
  # restarts `restart: unless-stopped` containers after a HOST REBOOT, where dockerd
  # starts them all in parallel. Which is exactly when this was reported.
  _log "Checking LDAP outpost can resolve groups (not just bind)..."
  _t=0
  _MAX_LDAP=120
  # ops #1039: no point in a 120 s search for groups against a core that never became ready.
  [ $_core_ready -eq 1 ] || _MAX_LDAP=$INTERVAL
  _ldap_ok=0
  while [ $_t -lt $_MAX_LDAP ]; do
    gd_ldap_groups_ok "$AK_DIR"; _rc=$?
    if [ $_rc -eq 0 ]; then
      _log "LDAP outpost resolving groups (${_t}s)"
      _ldap_ok=1
      break
    fi
    if [ $_rc -eq 2 ] && [ $_t -ge 30 ]; then
      # No ldapsearch / unreadable .env — cannot determine. Fall back to the old
      # liveness check so we do not recreate the outpost on a box we cannot probe.
      if gd_tcp_up 127.0.0.1 389; then
        _log "LDAP outpost bound (group probe unavailable — install ldap-utils/openldap-clients for full verification)"
        _ldap_ok=1
        break
      fi
    fi
    sleep $INTERVAL
    _t=$((_t + INTERVAL))
  done

  # ops #1877 / #1778: do NOT recreate an outpost that is still starting. On a slow box (test6:
  # load 10 to 15) a fresh outpost needs 80 to 130 s from `docker start` to a group search that
  # works, and the check above can run out while it is still doing that. The recreate then
  # restarts the same clock: two of five test6 boots took 12 to 13 minutes, the rule is 10.
  # Wait for it while it is starting (or has been serving binds for under LDAP_LISTEN_GRACE s),
  # up to LDAP_START_HOLD s. GH #64 is an outpost that is LISTENING and still fails every group
  # search: past the grace it is recreated as before. A dead outpost is recreated at once.
  if [ $_ldap_ok -eq 0 ] && [ $_core_ready -eq 1 ]; then
    _hold_end=$(( $(_now) + LDAP_START_HOLD ))
    [ $_hold_end -le $LDAP_HOLD_HARD_END ] || _hold_end=$LDAP_HOLD_HARD_END
    _hold_from=$(_now)
    _hold_logged=-60
    while [ "$(_now)" -lt "$_hold_end" ]; do
      read -r _ox_state _ox_age <<EOF
$(gd_ldap_outpost_state "$AK_DIR")
EOF
      if [ "$_ox_state" = "starting" ] || { [ "$_ox_state" = "listening" ] && [ "${_ox_age:-0}" -lt "$LDAP_LISTEN_GRACE" ]; }; then
        if [ $(( $(_now) - _hold_logged )) -ge 60 ]; then
          _hold_logged=$(_now)
          _log "LDAP outpost is $_ox_state (${_ox_age}s), not resolving groups yet — waiting, not recreating it. It said: $(gd_ldap_outpost_events "$AK_DIR")"
        fi
        sleep $INTERVAL
        gd_ldap_groups_ok "$AK_DIR"; _rc=$?
        if [ $_rc -eq 0 ]; then
          _ldap_ok=1
          _log "LDAP outpost resolving groups $(( $(_now) - _hold_from ))s after the 120 s check ran out (it was still $_ox_state; no recreate needed)"
          break
        fi
      else
        _log "LDAP outpost is ${_ox_state:-unknown} (${_ox_age:-0}s) and not resolving groups — not waiting longer"
        break
      fi
    done
  fi

  if [ $_ldap_ok -eq 1 ]; then
    :
  elif [ $_core_ready -eq 0 ]; then
    # ops #1039: the core never answered ready in the budget above, so a recreate would start
    # the outpost into the same core and only reset TAK's connections to it. Leave it: the
    # outpost serves from its cache or recovers when the core is up, the Guard Dog watcher
    # takes over after its boot grace, and the console checks TAK's groups after boot.
    _log "ALERT | Authentik core still not ready in the time allowed and the LDAP outpost is not resolving groups — outpost NOT recreated (it would start into a core that is not ready). Check: docker logs authentik-server-1"
    if [ -x /opt/tak-guarddog/send-alert-email.sh ]; then
      printf '%s\n' "Authentik on $(hostname) was still not ready after Guard Dog waited for it at boot, and the LDAP outpost cannot resolve groups yet. LDAP-authenticated clients get no groups until Authentik is ready. Guard Dog did not restart the outpost, because it would start into the same not-ready core. Investigate: docker logs authentik-server-1; docker stats (CPU and memory)." \
        | /opt/tak-guarddog/send-alert-email.sh "Guard Dog: Authentik is slow to start on $(hostname)" "ALERT_EMAIL_PLACEHOLDER" 2>/dev/null || true
    fi
  elif [ $_ldap_ok -eq 0 ]; then
    _log "LDAP outpost NOT resolving groups after ${_MAX_LDAP}s — force-recreating (this is the GH #64 boot race)"
    # ops #180: under the compose lock too. Busy: skip, and the check below says so.
    gd_ak_lock_take "$AK_LOCK_WAIT"; _lk=$?
    if [ "$_lk" -eq 1 ]; then
      _log "Authentik compose lock busy for ${AK_LOCK_WAIT}s (console is mid-compose on Authentik) — LDAP recreate skipped"
    else
      [ "$_lk" -ne 0 ] && _log "Authentik compose lock: ${GD_AK_LOCK_WHY:-lock helper missing} — recreating LDAP UNLOCKED"
      cd "$AK_DIR" && docker compose up -d --force-recreate ldap 2>/dev/null
      [ "$_lk" -eq 0 ] && gd_ak_lock_drop
    fi
    sleep 30
    if gd_ldap_groups_ok "$AK_DIR"; then
      _log "LDAP outpost recovered after recreate — groups resolving"
    else
      # ops #1122: 150 s after Authentik came up is too early to call this an outage on a
      # slow VPS (test6: 18 ms disk commits, load 10 to 20, so Authentik's provider tree
      # takes minutes). The old code sent the alert email right here, so a box that
      # healed itself 3 minutes later still mailed "clients see nobody", on every reboot.
      # Do NOT report this as fine, and do NOT drop it either: remember it and judge it
      # again at the end of this script (step 8), with the window below.
      _ldap_late=1
      _ldap_late_since=$(_now)
      _log "WARN | LDAP outpost still cannot resolve groups 30s after the recreate ($(_now)s into this script) — will check again for up to ${LDAP_LATE_WINDOW}s before alerting (a slow box is not an outage)"
    fi
  fi
else
  _log "Authentik not installed, skipping"
fi

# TAK Server run by another tool (gd_tak_managed_externally): steps 2 and 3 still wait for it and still
# open the 8089 gate, but neither restarts messaging nor recycles its client sessions.
_tak_managed=0
if type gd_tak_managed_externally >/dev/null 2>&1 && gd_tak_managed_externally tak-post-start; then
  _tak_managed=1
  _log "TAK Server on this host is managed by another tool - waiting for it, but not restarting it or recycling its sessions"
fi
# ── 2. Wait for TAK Server to be listening on 8089 ──
_log "Waiting for TAK Server port 8089..."
_t=0
_msg_restarted=0
while [ $_t -lt $MAX_WAIT_TAK ]; do
  if ss -ltn "sport = :8089" 2>/dev/null | grep -q LISTEN; then
    _log "TAK Server 8089 ready (${_t}s)"
    break
  fi

  if [ $_t -ge 120 ] && [ $_msg_restarted -eq 0 ] && [ $((_t % 60)) -eq 0 ] && [ $_tak_managed -eq 0 ]; then
    if grep -q "Started TAK Server config Microservice" /opt/tak/logs/takserver-config.log 2>/dev/null; then
      if ! gd_tak_pgrep "spring.profiles.active=messaging"; then
        _log "Config ready but messaging crashed — restarting messaging"
        # ops #2065: an RPM TAK (Rocky, RHEL) is ONE systemd unit with no takserver-messaging service,
        # so `service takserver-messaging start` did nothing there (silently, 2>/dev/null).
        if gd_is_container || [ "$(systemctl show -p LoadState --value takserver-messaging.service 2>/dev/null)" = "not-found" ]; then
          # All JVMs share one container or one unit — restart it to recover messaging.
          gd_tak_restart
        else
          service takserver-messaging start 2>/dev/null
        fi
        _msg_restarted=1
      fi
    fi
  fi

  sleep $INTERVAL
  _t=$((_t + INTERVAL))
done
if [ $_t -ge $MAX_WAIT_TAK ]; then
  _log "TAK Server 8089 not ready after ${MAX_WAIT_TAK}s — starting remaining services anyway"
fi

# ── 3. Recycle sessions that connected before TAK's API was ready ──
#
# v10.1.44 (W4). TAK opens 8089 from the *messaging* JVM, but the dashboard and
# every /Marti/api/* view are served by the *api* JVM, which finishes starting
# LATER. Measured on test6 across every boot on record (Jun 4 - Aug 22): the gap
# between "Netty started on 8089" and "Started TAK Server api Microservice" runs
# 5.5s to 23.6s. It is inherent to TAK, not something infra-TAK introduced.
#
# A client that connects inside that gap gets a working session — messaging routes
# it, traffic flows both ways, groups resolve correctly — but the api JVM never
# learns about the subscription, so the client is INVISIBLE in the 8446 client
# dashboard and in /Marti/api/subscriptions/all. It never self-corrects, because
# nothing is actually wrong from the client's side.
#
# Proven on test6 2026-08-22: an ATAK client connecting 10s after 8089 opened
# (4.3s before the api microservice finished) passed traffic continuously but did
# not appear in the dashboard. Killing its socket made ATAK reconnect on its own
# within a minute, and it appeared immediately with its correct channels.
#
# This is what the operator of a large deployment sees as "a lot of missing users"
# after a reboot: hundreds of EUDs all reconnect the instant 8089 opens, so a large
# share of them land inside the window every time.
#
# Fix: once the api JVM is genuinely up, recycle exactly the sockets that were
# already connected when it came up. Those are precisely the ones that raced it.
# Each client reconnects itself into a fully-ready server. Cost is one reconnect
# for the affected clients; doing nothing leaves them invisible until someone
# notices and toggles them by hand.
#
# v10.1.46 (W1): a boot-time firewall gate on 8089 now PREVENTS the race, so on a
# healthy box this step should find nothing to recycle. 10.1.44 rejected a gate
# because "a bug in that locks every EUD out of a public-safety server with no safe
# failure mode" — that objection was answered, not ignored: the gate is boot-only,
# fails open on every error, is released by a trap on every exit path here, and has
# an independent timer backstop plus a console-startup sweep. This recycler STAYS as
# defence in depth for exactly the case where the gate failed open.
#
# SAFETY: `ss -K` with no filter destroys EVERY socket on the box, including SSH.
# Every kill below is filtered to one exact peer address+port AND sport = :8089.
# Never add an unfiltered `ss -K` to this script.
_api_ready=0
_t=0
_MAX_API=300
_log "Waiting for TAK Server API microservice (8443)..."
while [ $_t -lt $_MAX_API ]; do
  if gd_tcp_up 127.0.0.1 8443; then
    _api_ready=1
    _log "TAK API responding on 8443 (${_t}s)"
    break
  fi
  sleep $INTERVAL
  _t=$((_t + INTERVAL))
done

# Snapshot the peers already connected at the moment the API came up — BEFORE the
# gate comes down, so the set is exactly "who raced the API", not "who walked in
# through the door we just opened". Anything connecting after this talks to a ready
# server and is left alone.
_early=""
if [ $_api_ready -eq 1 ] && command -v ss >/dev/null 2>&1; then
  _early=$(ss -tn state established "( sport = :8089 )" 2>/dev/null | tail -n +2 | awk '{print $4}' | grep -E '^[0-9a-fA-F:.]+:[0-9]+$')
fi

# Open the door. Unconditional: whether the API came up or timed out, a gated 8089
# must not outlive this point — a server nobody can reach is worse than a server
# with a stale client list.
release_client_gate

if [ $_api_ready -eq 0 ]; then
  _log "TAK API not up after ${_MAX_API}s — skipping session recycle (fail safe: change nothing)"
elif [ $_tak_managed -eq 1 ]; then
  _log "TAK Server is managed by another tool - not recycling its sessions"
elif ! command -v ss >/dev/null 2>&1; then
  _log "ss not available — skipping session recycle"
else
  _n=$(printf '%s\n' "$_early" | grep -c . || true)
  if [ "${_n:-0}" -eq 0 ]; then
    _log "No clients connected before the API was ready — nothing to recycle"
  else
    # Let anything that CAN still register do so before we judge it.
    sleep 20
    _killed=0
    for _peer in $_early; do
      _ip="${_peer%:*}"
      _port="${_peer##*:}"
      [ -z "$_ip" ] && continue
      [ -z "$_port" ] && continue
      # Still connected? (it may have gone away during the settle)
      if ! ss -tn state established "( sport = :8089 )" "dst $_ip and dport = $_port" 2>/dev/null | tail -n +2 | grep -q .; then
        continue
      fi
      if ss -K state established "( sport = :8089 )" "dst $_ip and dport = $_port" >/dev/null 2>&1; then
        _killed=$((_killed + 1))
        _log "Recycled pre-API session $_peer (client will reconnect itself)"
      else
        _log "Could not recycle $_peer (kernel may lack INET_DIAG_DESTROY) — leaving it"
      fi
    done
    _log "Session recycle complete — $_killed of $_n pre-API session(s) recycled"
  fi
fi

# ── 4-7. Start TAK Portal, CloudTAK, Node-RED, MediaMTX ──
# ops #1877 (AJ, Dec 8, 2026: the reboot rule is 10 minutes and test6 took 10.6). Until 10.4.14
# the gaps here were 10 + (30, 15) + (30, 15) + (10, 5) s = 115 s of sleeping, one module at
# a time, after the client gate had already opened. test6 boot, Dec 8: gate open at +8:04, last
# module up at +10:30; nothing in these four waits for Authentik or for the next module, only the
# firewall churn of a Docker start (e2468153, Apr 10: keep CloudTAK and Node-RED from touching
# TAK's connections together). A gap of 10 to 15 s keeps them apart in time; 30 s did not buy
# more. Order is kept: TAK Portal (part of the critical trio) first, then CloudTAK, Node-RED,
# MediaMTX last.
_GAP_PORTAL=10        # TAK Portal started, settle before the heavier stacks
_GAP_CLOUDTAK=15      # CloudTAK compose up, settle before Node-RED
_GAP_NODERED=5        # Node-RED compose up, settle before MediaMTX
_GAP_MEDIAMTX=5       # MediaMTX start, settle before the active check

# ── 4. Start TAK Portal ──
if type gd_hands_off >/dev/null 2>&1 && gd_hands_off takportal; then
  _log "TAK Portal is set to hands off — not starting it"
elif docker ps -a --format '{{.Names}}' 2>/dev/null | grep -q '^tak-portal$'; then
  _log "Starting TAK Portal..."
  docker start tak-portal 2>/dev/null
  sleep $_GAP_PORTAL
  _log "TAK Portal started"
else
  _log "TAK Portal not found, skipping"
fi

# ── 5. Start CloudTAK ──
# $HOME is EMPTY in a systemd unit — never resolve the stack dir from it alone
# (v10.1.44, W2): gd_find_stack_dir() asks the container itself first.
CT_DIR="$(gd_find_stack_dir CloudTAK cloudtak-api-1)"

if type gd_hands_off >/dev/null 2>&1 && gd_hands_off cloudtak; then
  _log "CloudTAK is set to hands off — not starting it"
elif [ -n "$CT_DIR" ]; then
  _log "Starting CloudTAK..."
  cd "$CT_DIR" && docker compose up -d 2>/dev/null
  sleep $_GAP_CLOUDTAK
  _log "CloudTAK started"
else
  _log "CloudTAK not installed, skipping"
fi

# ── 6. Start Node-RED ──
NR_DIR="$(gd_find_stack_dir node-red nodered)"

if [ -n "$NR_DIR" ]; then
  _log "Starting Node-RED..."
  cd "$NR_DIR" && docker compose up -d 2>/dev/null
  sleep $_GAP_NODERED
  _log "Node-RED started"
else
  _log "Node-RED not installed, skipping"
fi

# ── 7. Start MediaMTX ──
# MediaMTX is systemd-native (no Docker firewall changes).
if systemctl list-unit-files mediamtx.service &>/dev/null; then
  _log "Starting MediaMTX..."
  systemctl start mediamtx 2>/dev/null
  sleep $_GAP_MEDIAMTX
  if systemctl is-active --quiet mediamtx 2>/dev/null; then
    _log "MediaMTX running"
  else
    _log "MediaMTX failed to start (Guard Dog will retry later)"
  fi
else
  _log "MediaMTX not installed, skipping"
fi

# ── 8. Late LDAP group check (ops #1122) ──
# Step 1 could not confirm group resolution 30 s after its recreate. TAK Server, the
# 8089 wait and every module start above took minutes since then. Ask again now, and
# keep asking until LDAP_LATE_WINDOW seconds have passed since that failed check. Only a
# box that is STILL broken then gets the email; one that healed gets a log line.
# (The 8089 client gate keeps phones out while groups do not resolve, so waiting here
# does not let anyone connect blind; and Guard Dog's Authentik watcher keeps judging
# the outpost after this script ends.)
if [ "$_ldap_late" -eq 1 ]; then
  _lrc=1
  while :; do
    gd_ldap_groups_ok "$AK_DIR"; _lrc=$?
    [ "$_lrc" -eq 0 ] && break
    [ $(( $(_now) - _ldap_late_since )) -ge "$LDAP_LATE_WINDOW" ] && break
    [ "$(_now)" -ge "$LDAP_LATE_CAP" ] && break
    sleep $INTERVAL
  done
  if [ "$_lrc" -eq 0 ]; then
    _log "LDAP outpost recovered on its own — groups resolving $(( $(_now) - _ldap_late_since ))s after the failed check, no alert needed"
  else
    # Do NOT report this as fine. An outpost that binds without resolving groups is
    # the failure mode that hides behind every green indicator on the box.
    _log "ALERT | LDAP outpost still cannot resolve groups $(( $(_now) - _ldap_late_since ))s after the recreate — LDAP users will be placed in NO GROUP and will be invisible to all other clients. Check: docker logs authentik-ldap-1, and the TAK Client Dashboard for a Total-Clients vs rows-displayed mismatch."
    if [ -x /opt/tak-guarddog/send-alert-email.sh ]; then
      printf '%s\n' "The Authentik LDAP outpost on $(hostname) is bound but still cannot resolve groups, $(( ( $(_now) - _ldap_late_since ) / 60 )) minutes after it was recreated at boot. Every LDAP-authenticated client will connect, receive a callsign, and then see nobody and be seen by nobody, while all services report healthy. Investigate: docker logs authentik-ldap-1; TAK Client Dashboard Total Clients vs rows displayed." \
        | /opt/tak-guarddog/send-alert-email.sh "Guard Dog: LDAP outpost cannot resolve groups on $(hostname)" "ALERT_EMAIL_PLACEHOLDER" 2>/dev/null || true
    fi
  fi
fi

start_deferred_containers
_log "Boot sequence complete — all services started"
exit 0
