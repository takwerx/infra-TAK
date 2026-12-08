#!/bin/bash
# Guard Dog Boot Sequencer (Pre-Start)
# ExecStartPre for takserver.service.
#
# 1. Stops all non-essential services (Docker containers + MediaMTX) so TAK
#    Server gets full CPU during its heavy 5-7 minute initialization.
# 2. Waits for PostgreSQL to accept connections.
# 3. Exits → TAK Server starts with full CPU.
#
# Services stopped: Authentik, TAK Portal, CloudTAK, Node-RED, MediaMTX.
# Caddy (reverse proxy) is left running — it's lightweight and harmless.
#
# The companion tak-post-start.sh brings services back up in order
# once TAK is listening on 8089.

# v10.1.44 (W2): source the shared lib for gd_find_stack_dir() — $HOME is
# EMPTY in a systemd unit, so the old "${HOME:-/home/takwerx}/<stack>" globs
# silently missed /root-era installs and this script stopped NOTHING.
source /opt/tak-guarddog/_gd-tak-lib.sh 2>/dev/null || true

MAX_WAIT=120
INTERVAL=5
AK_LOCK_WAIT=60

_log() {
  echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') boot-sequencer: $1"
  logger -t takguard-boot "$1" 2>/dev/null
}

# Portable TCP probe — RHEL ships no `nc`, so `nc -z host port` exits 127 there.
# bash /dev/tcp is a builtin, identical on Ubuntu / RHEL / ARM.
_tcp_up() { timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }

# ── 1. Stop Docker containers so TAK gets full CPU (boot only) ──
# On a real boot, uptime is under a few minutes — stop everything so TAK
# gets full CPU during its heavy 5-7 minute initialization.
# On a manual restart (uptime > 10 min), the containers are already running
# fine and should not be disturbed.
#
# v10.2.5 (GH #83): only the FIRST TAK start of each boot is a boot. Uptime
# alone made any restart in the first 10 minutes look like another boot, and
# what this branch stops is restored only by tak-post-start.service — a oneshot
# that runs once per boot. Field: a TAK restart at 106 s uptime stopped every
# container AFTER the boot's post-start had already brought Authentik back, so
# Authentik and TAK Portal stayed down (and this gate stayed engaged on 8089)
# until someone noticed. /run is a tmpfs, so the marker clears on every reboot.
_uptime_sec=$(awk '{printf "%d", $1}' /proc/uptime 2>/dev/null || echo 9999)
_BOOT_MARK=/run/takguard-boot-sequenced
if [ "$_uptime_sec" -lt 600 ] && [ -e "$_BOOT_MARK" ]; then
  _log "Restart during boot (uptime ${_uptime_sec}s) — this boot was already sequenced; leaving containers running"
elif [ "$_uptime_sec" -lt 600 ]; then
  touch "$_BOOT_MARK" 2>/dev/null || true
  # ── 0. Hold the client port shut until TAK can actually account for clients ──
  # v10.1.46 (W1). TAK opens 8089 from the messaging JVM but serves the client
  # dashboard and /Marti/api/* from the api JVM, which finishes 5.5-30s LATER.
  # Anything that connects in that gap works but is invisible to the api JVM
  # forever. tak-post-start.sh releases the gate the instant 8443 answers; a
  # trap there, an independent takclientgate.timer backstop at OnBootSec=15min,
  # and a console-startup sweep all release it independently — and the rules are
  # runtime-only on both families, so a reboot clears them regardless. The gate
  # script fails OPEN on every error — a box that cannot gate simply behaves like
  # 10.1.44, where the post-start sweeper still recycles the racers.
  # This runs as ExecStartPre, so the gate is up before TAK's first listener.
  # v10.1.47: RE-ENABLED, on a unified raw-table mechanism for BOTH families.
  # Held out of 10.1.46 because it worked on Debian (proven three times on
  # test6/test8, incl. a live EUD and the backstop test) and not on RHEL:
  #
  #   06:06:41  boot-sequencer: client gate ENGAGED on 8089 (firewalld)
  #   06:06:48  docker starts
  #   06:06:50  console startup hardening runs firewall-cmd
  #   06:08:xx  post-start: client gate not engaged — nothing to release
  #
  # firewalld runtime rich rules do not survive a boot on a box where Docker and
  # the console's own hardening both touch the firewall seconds later — the same
  # class of failure that killed the ufw-chain approach on Debian. Both families
  # now gate through `iptables -t raw`, which neither ufw nor firewalld owns.
  # Proven on nuc 2026-08-24: a raw rule survives `firewall-cmd --reload`, a full
  # `systemctl restart docker`, and `systemctl restart firewalld`. See the
  # tak-client-gate.sh header for the mechanism and the evidence.
  #
  # Failure here must never block the boot: the script fails open on every path
  # (no backend, raw unavailable, insert rejected) and `|| true` covers the rest.
  # Release is belt-and-braces — tak-post-start.sh's EXIT trap, plus the 900s
  # takclientgate.timer backstop if post-start never runs at all.
  GATE_LOG_PREFIX="boot-sequencer" /opt/tak-guarddog/tak-client-gate.sh insert || true

  _log "Boot detected (uptime ${_uptime_sec}s) — stopping Docker containers and MediaMTX to give TAK Server full CPU..."

  _ak_d="$(gd_find_stack_dir authentik authentik-server-1)"
  # ops #1273: a module the operator set to "hands off" is neither stopped here nor started by tak-post-start.sh
  # after TAK: Docker's own restart policy decides, as on a box without infra-TAK.
  if type gd_hands_off >/dev/null 2>&1 && gd_hands_off authentik; then
    _log "Authentik is set to hands off — not stopping it"
  elif [ -n "$_ak_d" ]; then
    # ops #180: under the console's compose lock. Busy means the console is mid-compose
    # on Authentik; stopping under it is the race, and Authentik running alongside TAK's
    # start only costs CPU. 60s, not the usual 180: this is an ExecStartPre inside
    # takserver.service's 300s TimeoutStartSec, which also covers the 120s DB wait below.
    gd_ak_lock_take "$AK_LOCK_WAIT"; _lk=$?
    if [ "$_lk" -eq 1 ]; then
      _log "Authentik compose lock busy for ${AK_LOCK_WAIT}s (console is mid-compose on Authentik) — leaving Authentik running"
    else
      [ "$_lk" -ne 0 ] && _log "Authentik compose lock: ${GD_AK_LOCK_WHY:-lock helper missing} — stopping Authentik UNLOCKED"
      cd "$_ak_d" && docker compose stop -t 10 2>/dev/null && _log "Authentik containers stopped"
      [ "$_lk" -eq 0 ] && gd_ak_lock_drop
    fi
  else
    # Last resort: stop by container name so `restart: unless-stopped` cannot
    # race TAK's start even when no compose dir is discoverable.
    docker stop -t 10 authentik-server-1 authentik-worker-1 authentik-ldap-1 2>/dev/null \
      && _log "Authentik containers stopped (by name — no compose dir found)"
  fi

  if type gd_hands_off >/dev/null 2>&1 && gd_hands_off takportal; then
    _log "TAK Portal is set to hands off — not stopping it"
  else
    docker stop tak-portal 2>/dev/null && _log "TAK Portal stopped"
  fi

  _ct_d="$(gd_find_stack_dir CloudTAK cloudtak-api-1)"
  if type gd_hands_off >/dev/null 2>&1 && gd_hands_off cloudtak; then
    _log "CloudTAK is set to hands off — not stopping it"
  elif [ -n "$_ct_d" ]; then
    cd "$_ct_d" && docker compose stop -t 10 2>/dev/null && _log "CloudTAK stopped"
  fi

  _nr_d="$(gd_find_stack_dir node-red nodered)"
  if [ -n "$_nr_d" ]; then
    cd "$_nr_d" && docker compose stop -t 10 2>/dev/null && _log "Node-RED stopped"
  else
    # Node-RED's feeds connect the instant 8089 opens. If it is not stopped here,
    # `restart: unless-stopped` starts it alongside TAK and every feed binds with
    # no LDAP behind it. Stop it by name rather than let that happen.
    docker stop -t 10 nodered 2>/dev/null \
      && _log "Node-RED stopped (by name — no compose dir found)"
  fi

  if systemctl list-unit-files mediamtx.service &>/dev/null && systemctl is-active --quiet mediamtx 2>/dev/null; then
    systemctl stop mediamtx 2>/dev/null && _log "MediaMTX stopped"
  fi
  # ops #1877: the heavy optional modules (WebODM, ATLAS MDM, EUD Remote Assist, Print, simulators) wait until tak-post-start.sh is done (see gd_boot_defer_others in
  # _gd-tak-lib.sh). After the stops above, so a container Docker was still starting is counted too.
  _own_dirs=("$_ak_d" "$_ct_d" "$_nr_d")
  _def_n="$(gd_boot_defer_others "${_own_dirs[@]}")"
  [ -n "$_def_n" ] && _log "$_def_n optional container(s) stopped until the boot sequence is done (tak-post-start.sh starts them last)"
else
  _log "Runtime restart (uptime ${_uptime_sec}s) — skipping container shutdown"
fi

# ── 2. Wait for PostgreSQL ──
_REMOTE_DB=""
if id -u postgres &>/dev/null; then
  # Local PostgreSQL — readiness probe via a TCP connect to the loopback
  # listener (bash builtin /dev/tcp). Universal across distros: needs no
  # sudo/sudoers and no psql on PATH, so it works for the unprivileged 'tak'
  # service user everywhere. The old `sudo -u postgres psql` failed on RHEL —
  # the .rpm ships no sudoers entry for tak (the .deb does) — so the probe
  # never succeeded, the loop burned the full MAX_WAIT, and systemd killed
  # start-pre at TimeoutStartSec → takserver.service failed (timeout).
  # Mirrors the remote-DB branch below, which already uses a pure TCP check.
  _log "Waiting for local PostgreSQL (127.0.0.1:5432)..."
  _t=0
  while [ $_t -lt $MAX_WAIT ]; do
    if (echo > /dev/tcp/127.0.0.1/5432) >/dev/null 2>&1; then
      _log "PostgreSQL ready (${_t}s)"
      break
    fi
    sleep $INTERVAL
    _t=$((_t + INTERVAL))
  done
  [ $_t -ge $MAX_WAIT ] && _log "PostgreSQL not ready after ${MAX_WAIT}s, proceeding anyway"
else
  # No local postgres user — two-server setup, check remote DB via TCP
  if [ -f /opt/tak-guarddog/guarddog.conf ]; then
    _REMOTE_DB=$(grep '^REMOTE_DB_HOST=' /opt/tak-guarddog/guarddog.conf 2>/dev/null | cut -d= -f2 | tr -d '"' | tr -d "'")
  fi
  if [ -z "$_REMOTE_DB" ] && [ -f /opt/tak/CoreConfig.xml ]; then
    _REMOTE_DB=$(grep -oP 'jdbc:postgresql://\K[^:/"]+' /opt/tak/CoreConfig.xml 2>/dev/null | head -1)
    [ "$_REMOTE_DB" = "127.0.0.1" ] || [ "$_REMOTE_DB" = "localhost" ] && _REMOTE_DB=""
  fi
  if [ -n "$_REMOTE_DB" ]; then
    _log "Waiting for remote PostgreSQL ($_REMOTE_DB:5432)..."
    _t=0
    while [ $_t -lt $MAX_WAIT ]; do
      if _tcp_up "$_REMOTE_DB" 5432; then
        _log "Remote PostgreSQL ($_REMOTE_DB) ready (${_t}s)"
        break
      fi
      sleep $INTERVAL
      _t=$((_t + INTERVAL))
    done
    [ $_t -ge $MAX_WAIT ] && _log "Remote PostgreSQL not ready after ${MAX_WAIT}s, proceeding anyway"
  else
    _log "No local PostgreSQL and no remote DB configured — skipping wait"
  fi
fi

# ── 4. JVM assert (v10.1.63 W4) ──
# TAK 5.7 reaches into JDK-internal sun.security.x509, which JDK 21 refactored: on any JVM
# but 17, /Marti/api/tls/signClient/v2 returns HTTP 500 (NoSuchMethodError) and EVERY new
# QR enrollment fails. Nothing else in TAK touches that path — 8089, federation, existing
# clients and the map all stay green — so the box looks perfectly healthy while enrollment
# is dead. A field install ran three days that way before a user called.
#
# We WARN, we do not refuse. This runs as `ExecStartPre=+-`: the leading `-` means systemd
# ignores a non-zero exit, so refusing would mean dropping the `-` — turning a check that
# is wrong on one box into a fleet-wide failure-to-boot. Revisit once this has run clean
# fleet-wide for a release. The console pins the JVM (_pin_takserver_jvm); this is the
# assert that the pin actually took.
_JAVA_BIN="${JAVA_HOME:+$JAVA_HOME/bin/java}"
[ -x "$_JAVA_BIN" ] || _JAVA_BIN=$(command -v java 2>/dev/null)
if [ -x "$_JAVA_BIN" ]; then
  _JV=$("$_JAVA_BIN" -version 2>&1 | head -1)
  # ops #1877: TAK Server 5.9 and newer need Java 25 (class file 69), so Java 25 is right there; the
  # warning below is about 5.8 and older, which break on anything but 17.
  _TAKV="$(dpkg-query -W -f='${Version}' takserver 2>/dev/null || rpm -q --qf '%{VERSION}' takserver 2>/dev/null)"
  case "$_JV" in
    *'version "17.'*|*'version "17"'*)
      _log "JVM OK: $_JV ($_JAVA_BIN)" ;;
    *'version "25.'*|*'version "25"'*)
      case "$_TAKV" in
        5.9*|5.[1-9][0-9]*|[6-9].*)
          _log "JVM OK: $_JV ($_JAVA_BIN): TAK Server $_TAKV runs on Java 25" ;;
        *)
          _log "*** WARNING: TAK Server is about to start on a NON-17 JVM: $_JV ($_JAVA_BIN)"
          _log "*** New client enrollments WILL fail with HTTP 500 (NoSuchMethodError X509CertInfo.set)."
          _log "*** Everything else keeps working, so this will NOT look like an outage."
          _log "*** Fix: restart the infra-TAK console to re-apply the JDK 17 pin, then restart TAK." ;;
      esac ;;
    *)
      _log "*** WARNING: TAK Server is about to start on a NON-17 JVM: $_JV ($_JAVA_BIN)"
      _log "*** New client enrollments WILL fail with HTTP 500 (NoSuchMethodError X509CertInfo.set)."
      _log "*** Everything else keeps working, so this will NOT look like an outage."
      _log "*** Fix: restart the infra-TAK console to re-apply the JDK 17 pin, then restart TAK." ;;
  esac
else
  _log "*** WARNING: no java binary found — cannot verify TAK Server's JVM is 17"
fi

_log "Pre-start complete — TAK Server may start with full CPU"
exit 0
