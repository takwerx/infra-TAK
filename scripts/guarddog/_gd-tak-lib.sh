#!/bin/bash
# Guard Dog shared TAK/DB dispatch library (v10.0.1).
#
# Sourced by the TAK- and DB-touching watch scripts so ONE script per monitor
# works on both native (.deb / .rpm) TAK and containerized TAK. The native
# branch emits the EXACT command the script used before this library existed —
# so on a deb box behaviour is byte-identical. All container behaviour is gated
# on guarddog.conf "tak_mode":"container" (written only by _tak_is_container()
# at deploy time).
#
# Container facts (validated on aws-arm, 2026-06-18):
#   - TAK JVM + keytool live in the "takserver" container; the host shares the
#     container PID view so `pgrep` sees the JVMs, but the lifecycle is docker.
#   - PostgreSQL lives in "takserver-db"; `docker exec -u postgres takserver-db
#     psql` is the peer-auth equivalent of native `sudo -u postgres psql`.
#   - /opt/tak is symlinked to the bundle, so file reads (logs, certs, JKS,
#     CoreConfig) work unchanged in BOTH modes.
#
# NON-ROOT-COMMANDS: docker (logged for the v10.0.5 sudoers allowlist).

GD_CONF_FILE="${GD_CONF_FILE:-/opt/tak-guarddog/guarddog.conf}"

# Read tak_mode / container names from guarddog.conf (JSON). Defaults keep the
# native path identical when the keys are absent (every existing deb box).
GD_TAK_MODE="native"
GD_TAK_CONTAINER="takserver"
GD_DB_CONTAINER="takserver-db"
if [ -f "$GD_CONF_FILE" ]; then
  # Newline-delimited read (no shell eval of conf values — matches the CRIT-07
  # hardening used elsewhere in the Guard Dog scripts).
  {
    IFS= read -r _gd_mode
    IFS= read -r _gd_takc
    IFS= read -r _gd_dbc
  } < <(python3 - "$GD_CONF_FILE" <<'PY'
import json, os, sys
p = sys.argv[1]
mode = "native"; takc = "takserver"; dbc = "takserver-db"
if os.path.isfile(p):
    try:
        with open(p) as f:
            c = json.load(f)
        if c.get("tak_mode") == "container":
            mode = "container"
        takc = str(c.get("tak_container") or takc)
        dbc = str(c.get("db_container") or dbc)
    except Exception:
        pass
print(mode); print(takc); print(dbc)
PY
  )
  GD_TAK_MODE="${_gd_mode:-native}"
  GD_TAK_CONTAINER="${_gd_takc:-takserver}"
  GD_DB_CONTAINER="${_gd_dbc:-takserver-db}"
fi

# True (0) when TAK runs as a container on this box.
gd_is_container() { [ "$GD_TAK_MODE" = "container" ]; }

# 10.5.0 T3: the Java major the INSTALLED native TAK Server release needs: 25 for 5.9 and newer,
# else 17 (what every box needed before 5.9). The JVM watchers compare the running JVM with this
# instead of a fixed 17, so a healthy 5.9 box does not alert. Version from the package, else the
# major our managed block in /opt/tak/setenv.sh already pins, else 17: an unreadable version never
# flips a box's expectation to something new.
gd_tak_expected_java() {
  local v mm maj min p
  v=$(dpkg-query -W -f='${Version}' takserver-core 2>/dev/null) || v=""
  [ -n "$v" ] || v=$(dpkg-query -W -f='${Version}' takserver 2>/dev/null) || v=""
  [ -n "$v" ] || v=$(rpm -q takserver 2>/dev/null | head -1) || v=""
  mm=$(printf '%s' "$v" | sed -n 's/^[^0-9]*\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p')
  if [ -n "$mm" ]; then
    maj=${mm% *}; min=${mm#* }
    if [ "$maj" -gt 5 ] || { [ "$maj" -eq 5 ] && [ "$min" -ge 9 ]; }; then echo 25; else echo 17; fi
    return 0
  fi
  p=$(sed -n '/>>> infra-TAK managed JVM >>>/,/<<< infra-TAK managed JVM <<</s#^export JAVA_HOME=.*/java-\([0-9][0-9]*\)[^/]*#\1#p' "${GD_TAK_SETENV:-/opt/tak/setenv.sh}" 2>/dev/null | head -1)
  case "$p" in ''|*[!0-9]*) echo 17 ;; *) echo "$p" ;; esac
}

# ops #1877: the heavy optional modules start after TAK Server, Authentik and the modules, not with them.
#
# At boot dockerd starts every container with a restart policy within about two seconds, and the
# boot sequencer only stops the five stacks it orders itself (Authentik, TAK Portal, CloudTAK,
# Node-RED, MediaMTX). The optional modules (WebODM, ATLAS MDM, EUD Remote Assist, Print, the
# simulators) boot at the same moment as TAK Server and Authentik and slow them. test6
# (37 containers, 12 cores, Dec 8): 10.3 to 10.6 minutes from the reboot command to every module up;
# the same boot with those containers kept from starting: 7.6 minutes. Giving them the lowest CPU
# weight instead changed nothing (Authentik and TAK took the same time), so it is disk and start-up
# work, not CPU.
#
# The lead's call (ops #1877, Dec 8, 2026): a LIST, not "everything else". Only those five modules
# wait. NetBird, MeshRelay, a customer's own containers and anything this script does not know are
# never touched: a VPN or relay that comes up late costs more than a slow reboot.
#
# So the boot sequencer stops them (gd_boot_defer_others) and tak-post-start.sh starts them as its
# last step (gd_boot_start_deferred). The names are kept in a file that survives a power cut and
# the next boot's sequencer takes them over, so a boot script that died halfway leaves nothing
# stopped for good. Docker TAK (container mode) is left alone: TAK itself is a container there.
GD_BOOT_DEFERRED="${GD_BOOT_DEFERRED:-/var/lib/takguard/boot-deferred}"

# gd_boot_defer_others STACK_DIR...  -> stops the running containers of the heavy optional modules
# (WebODM, ATLAS MDM, EUD Remote Assist, Print, the simulators; see the list in the loop) that are not
# part of the given compose folders (the stacks the caller orders itself) and writes their names to
# $GD_BOOT_DEFERRED (plus any name an earlier boot left in it). Prints how many it stopped. Never fails.
# A container can join the list with the label infratak.boot=late and leave it with infratak.boot=early.
gd_boot_defer_others() {
  gd_is_container && return 0
  command -v docker >/dev/null 2>&1 || return 0
  local _ids _skip _id _name _wd _lbl _img _heavy _names=() _n
  _ids="$(docker ps -q 2>/dev/null)" || return 0
  [ -n "$_ids" ] || return 0
  _skip="$(printf '%s\n' "$@")"
  while IFS='|' read -r _id _name _wd _lbl _img; do
    [ -n "$_id" ] || continue
    _name="${_name#/}"
    # TAK's own containers are never deferred, whatever mode the config read says (a failed read of
    # guarddog.conf at boot must not turn Docker TAK into "native").
    case "$_name" in takserver|takserver-*|"${GD_TAK_CONTAINER:-takserver}"|"${GD_DB_CONTAINER:-takserver-db}") continue ;; esac
    [ "$_lbl" = early ] && continue
    if [ -n "$_wd" ] && printf '%s\n' "$_skip" | grep -qxF "$_wd"; then continue; fi
    _heavy=0
    case "$_name" in
      wo_*|takmdm-*|eud-remote-assist-*|cloudtak-print|tak-simulator|tak-simulator-*) _heavy=1 ;;
    esac
    case "$_img" in *opendronemap/*|*webodm*|*nodeodm*) _heavy=1 ;; esac     # WebODM's web container is called webapp
    [ "$_lbl" = late ] && _heavy=1
    [ "$_heavy" = 1 ] || continue
    _names+=("$_name")
  done < <(docker inspect -f '{{.Id}}|{{.Name}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{index .Config.Labels "infratak.boot"}}|{{.Config.Image}}' $_ids 2>/dev/null)
  _n=${#_names[@]}
  [ "$_n" -gt 0 ] || return 0
  mkdir -p "$(dirname "$GD_BOOT_DEFERRED")" 2>/dev/null
  # the list first, then the stop: a boot that dies in between has a list and nothing stopped
  { cat "$GD_BOOT_DEFERRED" 2>/dev/null; printf '%s\n' "${_names[@]}"; } | sort -u > "$GD_BOOT_DEFERRED.tmp" \
    && mv -f "$GD_BOOT_DEFERRED.tmp" "$GD_BOOT_DEFERRED"
  docker stop -t 10 "${_names[@]}" >/dev/null 2>&1
  echo "$_n"
  return 0
}

# gd_boot_start_deferred  -> starts every container named in $GD_BOOT_DEFERRED, a few at a time (the
# April 10 rule: Docker's firewall changes on each start can disturb TAK's connections, so no batch of
# 20), then removes the file. Names are checked against Docker's own name pattern and passed after `--`,
# whatever the file holds. Order is alphabetical, not compose order: every one has a restart policy, which
# covers a start before its database. Prints how many it started.
gd_boot_start_deferred() {
  [ -s "$GD_BOOT_DEFERRED" ] || return 0
  command -v docker >/dev/null 2>&1 || return 0
  local _names=() _c _n=0 _i=0 _grp=()
  while read -r _c; do
    [[ "$_c" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] && _names+=("$_c")
  done < <(sort -u "$GD_BOOT_DEFERRED")
  [ "${#_names[@]}" -gt 0 ] || { rm -f "$GD_BOOT_DEFERRED"; return 0; }
  for _c in "${_names[@]}"; do
    _grp+=("$_c"); _i=$((_i + 1))
    if [ "${#_grp[@]}" -ge "${GD_BOOT_START_GROUP:-4}" ] || [ "$_i" -ge "${#_names[@]}" ]; then
      docker start -- "${_grp[@]}" >/dev/null 2>&1
      _grp=()
      [ "$_i" -lt "${#_names[@]}" ] && sleep "${GD_BOOT_START_GAP:-3}"
    fi
  done
  # a name that does not exist any more (the module was removed) is not an error; one that did
  # not start stays in the list for the next boot
  local _left=()
  for _c in "${_names[@]}"; do
    if [ "$(docker inspect -f '{{.State.Running}}' "$_c" 2>/dev/null)" = true ]; then _n=$((_n + 1))
    elif docker inspect "$_c" >/dev/null 2>&1; then _left+=("$_c"); fi
  done
  if [ "${#_left[@]}" -gt 0 ]; then printf '%s\n' "${_left[@]}" > "$GD_BOOT_DEFERRED"; else rm -f "$GD_BOOT_DEFERRED"; fi
  echo "$_n"
  return 0
}

# Portable TCP liveness probe. RHEL ships NO `nc` by default, so the old
# `nc -z host port` exited 127 on every call there — a false "port down" that drove
# an endless LDAP-recreate loop on Rocky. bash /dev/tcp is a builtin, identical on
# Ubuntu / RHEL / ARM. Usage: gd_tcp_up 127.0.0.1 389  -> rc 0 if accepting connects.
gd_tcp_up() { timeout 4 bash -c 'exec 3<>/dev/tcp/"$1"/"$2"' _ "$1" "$2" 2>/dev/null; }   # ops #2255: host and port are arguments, not command text (a host comes from settings)

# v10.1.55 (W5): does the Authentik LDAP outpost actually RESOLVE GROUPS?
#
# gd_tcp_up 127.0.0.1 389 is not an answer to that question, and neither is the
# outpost's own healthcheck. Both pass on an outpost that came up before
# authentik-server published its provider tree: it binds fine (so TCP 389 accepts
# and `wget --spider .../outpost.goauthentik.io/ping` returns 200) and then fails
# EVERY group search with "LDAP: error code 1 - Operations Error". TAK Server routes
# strictly by group, so every LDAP client is placed in no group and transmits to
# nobody — while systemctl --failed is empty, all containers are Up (healthy), and
# clients connect and get callsigns. GH #64, field report 2026-08-31.
#
# A bind is not readiness. A SEARCH is. rc 0 with at least one entry is the only
# signal that separates "bound" from "working".
#
# Note this cannot be fixed by compose ordering alone: `depends_on` is honoured by
# `docker compose up`, NOT by the Docker daemon when it restarts containers at host
# boot from `restart: unless-stopped`. On a reboot dockerd starts them in parallel.
# So the check has to be a runtime probe, not a declaration.
gd_ldap_groups_ok() {
  local _ak_dir _env _user _pw _basedn _host _out
  _ak_dir="${1:-$(gd_find_stack_dir authentik authentik-server-1)}"
  [ -n "$_ak_dir" ] || return 2
  _env="$_ak_dir/.env"
  [ -r "$_env" ] || return 2
  command -v ldapsearch >/dev/null 2>&1 || return 2   # 2 = cannot determine, not "broken"

  _user="$(grep -m1 '^AUTHENTIK_BOOTSTRAP_LDAPSERVICE_USERNAME=' "$_env" 2>/dev/null | cut -d= -f2-)"
  _pw="$(grep -m1 '^AUTHENTIK_BOOTSTRAP_LDAPSERVICE_PASSWORD=' "$_env" 2>/dev/null | cut -d= -f2-)"
  _basedn="$(grep -m1 '^AUTHENTIK_BOOTSTRAP_LDAP_BASEDN=' "$_env" 2>/dev/null | cut -d= -f2-)"
  [ -n "$_user" ] && [ -n "$_pw" ] && [ -n "$_basedn" ] || return 2

  _host="${2:-127.0.0.1}"
  # -o nettimeout and -l bound the probe so a wedged outpost cannot hang boot.
  _out="$(timeout 20 ldapsearch -x -LLL             -H "ldap://${_host}:389"             -D "cn=${_user},ou=users,${_basedn}"             -w "$_pw"             -b "$_basedn"             -s sub -l 10 -z 1             '(objectClass=group)' dn 2>&1)" || {
    # rc 4 = Size limit exceeded, which means we DID get results (-z 1 capped us).
    case "$_out" in
      *"Size limit exceeded"*) return 0 ;;
    esac
    return 1
  }
  # An empty result set is not proof of health, but "Operations error" is proof of the bug.
  case "$_out" in
    *"Operations error"*|*"error code 1"*) return 1 ;;
  esac
  [ -n "$_out" ] && return 0
  return 1
}

# ops #1039: is the Authentik CORE ready (/-/health/ready/ answers 200 on the published
# port 9090)? A box whose core is only SLOW (CPU-starved, a small VM, a boot with CloudTAK
# building) answers "not ready" for minutes, and in that time no LDAP outpost can resolve
# groups, however often it is recreated. Recreating it then only restarts it into the same
# not-ready core and resets the connections TAK's API holds to it. rc 0 = ready, 1 = not.
# Only a REFUSED connection (curl exit 7: nothing listens on 9090, the port is not published on
# this box) falls back to Docker's health verdict for authentik-server, so such a box never holds
# the boot for the whole budget. A probe that TIMES OUT (curl exit 28) is a core too slow to
# answer: not ready. (First version treated every "no answer" as refused; on the slow-core box the
# core timed out the probe, Docker said healthy, and the outpost was recreated into it anyway.)
gd_ak_core_ready() {
  local _code _rc
  _code="$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 10 \
           'http://127.0.0.1:9090/-/health/ready/' 2>/dev/null)"; _rc=$?
  [ "$_code" = "200" ] && return 0
  if [ "$_rc" -eq 7 ]; then
    docker ps --filter name=authentik-server --format '{{.Status}}' 2>/dev/null | grep -q healthy && return 0
  fi
  return 1
}

# ops #1877 / #1778: what is the LDAP outpost doing right now? Prints one line: `STATE AGE`.
#   dead      the container is not running (exited, restarting, removed)
#   starting  running, but it has not logged "Starting LDAP server" yet: it is still fetching its
#             provider tree from the core. AGE = seconds since the container started.
#   listening running and serving binds. AGE = seconds since "Starting LDAP server".
#   unknown   cannot tell (no container id, no docker, an unreadable clock): callers keep the old
#             behaviour, which is to recreate it.
# On a slow box (test6: load 10 to 15) a fresh outpost needs 80 to 130 s from `docker start` to a
# group search that works. A recreate restarts that clock, so a boot check that recreates at 120 s
# can turn an 80 s start into 5 minutes. GH #64 (the outpost serves binds but every group search
# fails) is a LISTENING outpost that stays broken, and is still recreated by the caller.
gd_ldap_outpost_state() {
  local _ak_dir _cid _info _status _started _line _logs _ts _then _now_s
  _ak_dir="${1:-}"
  { [ -n "$_ak_dir" ] && [ -d "$_ak_dir" ]; } || { echo "unknown 0"; return 0; }
  _cid="$(docker ps -aq --filter name=authentik-ldap 2>/dev/null | head -n1)"
  [ -n "$_cid" ] || { echo "unknown 0"; return 0; }
  _info="$(docker inspect -f '{{.State.Status}} {{.State.StartedAt}}' "$_cid" 2>/dev/null)" || { echo "unknown 0"; return 0; }
  _status="${_info%% *}"; _started="${_info#* }"
  [ "$_status" = "running" ] || { echo "dead 0"; return 0; }
  _now_s="$(date -u +%s 2>/dev/null)"
  # no readable log (a log driver that keeps none): cannot tell "still starting" from "up", so unknown
  # Only the log since THIS start: `docker restart` (the watcher, an Update, the operator) keeps the
  # old log, so an earlier "Starting LDAP server" must not make a restarted outpost look ready.
  _logs="$(docker logs --since "$_started" "$_cid" 2>&1)" || { echo "unknown 0"; return 0; }
  _line="$(printf '%s\n' "$_logs" | grep -m1 '"Starting LDAP server"')"
  if [ -n "$_line" ]; then
    _ts="$(printf '%s' "$_line" | sed -n 's/.*"timestamp":"\([^"]*\)".*/\1/p')"
    _then="$(date -u -d "$_ts" +%s 2>/dev/null)"
    { [ -n "$_then" ] && [ -n "$_now_s" ]; } || { echo "unknown 0"; return 0; }
    echo "listening $(( _now_s - _then ))"
  else
    _then="$(date -u -d "$_started" +%s 2>/dev/null)"
    { [ -n "$_then" ] && [ -n "$_now_s" ]; } || { echo "unknown 0"; return 0; }
    echo "starting $(( _now_s - _then ))"
  fi
  return 0
}

# ops #1877: the last few things the outpost said about itself (the event names only, never a bind
# DN or a request), for the boot journal while we wait for it. One line.
gd_ldap_outpost_events() {
  local _cid
  _cid="$(docker ps -aq --filter name=authentik-ldap 2>/dev/null | head -n1)"
  [ -n "$_cid" ] || return 0
  docker logs --tail 40 "$_cid" 2>&1 | grep -o '"event":"[^"]*"' | grep -v 'Search request\|Bind request\|User has access\|authenticated from session' \
    | tail -3 | sed 's/"event"://' | tr '\n' ' '
}

# --- PostgreSQL access (local single-server only; two-server scripts keep their
# own SSH path and never call these) -----------------------------------------
# gd_psql_scalar "<sql>" [db]   -> -t -A scalar, stdout, rc passthrough
gd_psql_scalar() {
  local sql="$1"; local db="${2:-}"
  if gd_is_container; then
    if [ -n "$db" ]; then
      docker exec -u postgres "$GD_DB_CONTAINER" psql -d "$db" -t -A -c "$sql" 2>/dev/null
    else
      docker exec -u postgres "$GD_DB_CONTAINER" psql -t -A -c "$sql" 2>/dev/null
    fi
  else
    if [ -n "$db" ]; then
      sudo -u postgres psql -d "$db" -t -A -c "$sql" 2>/dev/null
    else
      sudo -u postgres psql -t -A -c "$sql" 2>/dev/null
    fi
  fi
}

# gd_psql_raw "<sql>" [db]      -> full psql output (e.g. for "DELETE NNN" parse)
gd_psql_raw() {
  local sql="$1"; local db="${2:-}"
  if gd_is_container; then
    if [ -n "$db" ]; then
      docker exec -u postgres "$GD_DB_CONTAINER" psql -d "$db" -c "$sql" 2>/dev/null
    else
      docker exec -u postgres "$GD_DB_CONTAINER" psql -c "$sql" 2>/dev/null
    fi
  else
    if [ -n "$db" ]; then
      sudo -u postgres psql -d "$db" -c "$sql" 2>/dev/null
    else
      sudo -u postgres psql -c "$sql" 2>/dev/null
    fi
  fi
}

# gd_psql_present  -> 0 if a local psql path is usable in the current mode
gd_psql_present() {
  if gd_is_container; then
    docker inspect -f '{{.State.Running}}' "$GD_DB_CONTAINER" 2>/dev/null | grep -q true
  else
    command -v psql >/dev/null 2>&1
  fi
}

# gd_db_host  -> the host TAK Server actually talks to, read from ITS OWN config.
#
# GROUND TRUTH, deliberately. infra-TAK's settings.json may say "two_server", or may not:
# a split deployment set up by hand looks single-server to the console while CoreConfig
# points at another machine. Keying off our own flag is what produced GH-reported false
# alerts (John Stefanini, 2026-09-10) telling an operator his database was down, on a box
# where it was running perfectly on another host. Reproduced on our own test8 the same day:
# takdbguard.timer enabled on a two-server box, the local check failing forever, an alert
# marker already written. The boot sequencer has read CoreConfig this way since 10.1.44.
gd_db_host() {
  grep -oP 'jdbc:postgresql://\K[^:/"]+' /opt/tak/CoreConfig.xml 2>/dev/null | head -1
}

# gd_db_is_remote  -> 0 when TAK's database lives on ANOTHER machine.
gd_db_is_remote() {
  local _h; _h="$(gd_db_host)"
  [ -n "$_h" ] || return 1                       # unknown -> treat as local, the old behaviour
  case "$_h" in
    127.0.0.1|localhost|::1|"$(hostname -s)"|"$(hostname -f)") return 1 ;;
  esac
  # An address that is ours is still local, however it is written.
  ip -o addr show 2>/dev/null | grep -qw "$_h" && return 1
  return 0
}

# gd_pg_unit       -> the systemd unit that IS this box's PostgreSQL, whatever major it is.
#
# Debian/Ubuntu ship a `postgresql` wrapper unit that covers every cluster, so it stays
# correct across a major upgrade. RHEL/Rocky do NOT: there the unit is `postgresql-<major>`,
# and the major CHANGES when the TAK 5.8 migration moves 15 -> 18.
#
# This used to be hardcoded as `postgresql || postgresql-15`. Measured on nuc 2026-09-26,
# after its 5.8 migration: `postgresql` inactive, `postgresql-15` inactive, and
# `postgresql-18` active and serving on 5432. So the check returned "down" forever — a
# daily false alarm by email AND, far worse, a watchdog that could no longer distinguish a
# real outage from its own standing lie. Resolve the unit instead of assuming its number.
#
# Order matters: prefer whatever is ACTIVE (that is the truth right now), and only fall back
# to the newest installed unit when nothing is running — which is exactly the case the
# caller is about to try to repair.
gd_pg_unit() {
  local u
  systemctl is-active --quiet postgresql 2>/dev/null && { echo postgresql; return 0; }
  for u in $(systemctl list-units --all --type=service --no-legend 'postgresql-*.service' 'postgresql@*.service' 2>/dev/null \
             | awk '{print $1}' | sed 's/\.service$//' | sort -V -r); do
    systemctl is-active --quiet "$u" 2>/dev/null && { echo "$u"; return 0; }
  done
  for u in $(systemctl list-unit-files --no-legend 'postgresql-*.service' 'postgresql@*.service' 2>/dev/null \
             | awk '{print $1}' | sed 's/\.service$//' | sort -V -r); do
    echo "$u"; return 0
  done
  echo postgresql   # nothing discoverable; keep the historical name so errors read sensibly
}

# gd_db_container_state -> "true"/"false" if a database CONTAINER by the configured name
# exists on this box, or empty when there is none (or no docker at all). Empty means "this
# is not a containerised database", which is a different answer from "it is stopped".
gd_db_container_state() {
  [ -n "$GD_DB_CONTAINER" ] || return 0
  docker inspect -f '{{.State.Running}}' "$GD_DB_CONTAINER" 2>/dev/null
}

# gd_db_running    -> 0 if the database is up (db container, remote host, OR native service)
#
# ORDER MATTERS, and it used to be wrong. `gd_db_is_remote` was asked FIRST, and it decides
# from the DB hostname in CoreConfig. On a containerised TAK that hostname is a
# docker-network alias — measured on the ARM box 2026-09-27: host `tak-database`, which the
# HOST cannot resolve at all. So it was classified REMOTE, the host-side TCP probe to
# tak-database:5432 failed, and the container branch was never reached: a permanently
# "down" database on a box whose DB container was running and whose TAK was serving on 8443.
# 84 Database Alerts between Sep 04 and Sep 22 on that box, every one of them false. They
# never reached anyone only because that box has no alert recipient configured — a customer
# with alerting on gets it hourly. Same disease as the hardcoded `postgresql-15` above, on
# the other deployment shape.
#
# So ask for EVIDENCE, cheapest and most specific first, instead of inferring the shape from
# a hostname:
#   1. a database container by the configured name exists -> its state is the answer
#      (running = up, stopped = a REAL outage, not a fall-through)
#   2. no such container, and the host is somebody else's -> probe that host
#   3. otherwise -> the local service
# A containerised TAK pointed at an external managed database has no local DB container, so
# it still lands on the remote probe, which is correct for that shape.
gd_db_running() {
  local _state
  _state="$(gd_db_container_state)"
  # A RUNNING database container is the database, whatever CoreConfig's hostname looks like.
  [ "$_state" = "true" ] && return 0
  # Stopped is a real outage only on a box that actually runs TAK in containers. A box that
  # moved from containerised to native leaves a stopped `takserver-db` behind, and treating
  # that corpse as the live database would invent the very false alarm this is fixing.
  # No such leftover exists on the fleet today (checked) — this is so it stays true later.
  [ "$_state" = "false" ] && gd_is_container && return 1
  if gd_db_is_remote; then
    # There is no local service to ask. Probe the machine TAK actually uses.
    gd_tcp_up "$(gd_db_host)" 5432
  else
    systemctl is-active --quiet "$(gd_pg_unit)" 2>/dev/null
  fi
}

# gd_db_restart    -> bring the database back (native restart OR docker restart).
# NEVER on a remote DB: `systemctl restart postgresql` here would either fail or, worse,
# bounce some unrelated local postgres while the real database sits untouched on another
# host. Returns 1 so callers report "not restarted" instead of claiming a fix.
gd_db_restart() {
  local _st
  # Same evidence order as gd_db_running(): a real DB container is restarted as a container,
  # whatever CoreConfig's hostname looks like. Before this, a containerised box took the
  # remote branch and returned 1 — so the watchdog could not restart a database it was also
  # wrongly reporting as down.
  _st="$(gd_db_container_state)"
  if [ "$_st" = "true" ] || { [ "$_st" = "false" ] && gd_is_container; }; then
    docker restart "$GD_DB_CONTAINER" >/dev/null 2>&1
  elif gd_db_is_remote; then
    return 1
  else
    # Same reasoning as gd_pg_unit(): restarting a hardcoded `postgresql-15` on a migrated
    # RHEL box would try to start the OLD, superseded cluster while PG18 holds the port.
    systemctl restart "$(gd_pg_unit)" 2>/dev/null
  fi
}

# --- TAK Server lifecycle / process inspection ------------------------------
# gd_tak_running   -> 0 if TAK Server is up (native unit OR takserver container)
gd_tak_running() {
  if gd_is_container; then
    [ "$(docker inspect -f '{{.State.Running}}' "$GD_TAK_CONTAINER" 2>/dev/null)" = "true" ]
  else
    systemctl is-active --quiet takserver 2>/dev/null
  fi
}

# gd_tak_pgrep "<pattern>"  -> 0 if a JVM matching pattern is alive
gd_tak_pgrep() {
  local pat="$1"
  if gd_is_container; then
    # v10.2.1: NOT `docker exec … pgrep` — the TAK image ships neither pgrep nor ps, so that
    # failed (rc 127) on every check and tak-process-watch restarted a HEALTHY containerised
    # TAK Server about hourly, up to its 3/day cap (aws-arm: "missing processes:
    # messaging,api,config,plugins,retention (339 failures) - restarting"). `docker top` runs
    # ps on the HOST against the container's processes; it needs the pid column or it errors
    # ("Couldn't find PID field in ps output").
    docker top "$GD_TAK_CONTAINER" -eo pid,args 2>/dev/null | grep -qF -- "$pat"
  else
    pgrep -f "$pat" >/dev/null 2>&1
  fi
}

# gd_tak_owner_run CMD...  -> run CMD as the account that owns the TAK folder, never as root.
# That account can put a link at any name below its folder at any moment. A step that runs as
# the owner reaches only what the owner reaches already, so a link there gains nothing.
# The owner is read as numbers from the folder itself (Docker TAK has no `tak` account on the
# host). The folder's own name is safe to resolve: only root can change a name in /opt.
# The plain command runs when root owns the folder and when the caller is not root. With a
# root-owned folder (Docker TAK with a root console) the group can still change names in it,
# so pass only a command that does not follow a link at its last name (`rm -rf` of one name). Returns the command's exit code, or 1 when the owner is not
# known (the step is then not done; it is never done as root instead).
# tak-8089-watch.sh does not source this file and holds the same function, word for word.
GD_TAK_DIR="${GD_TAK_DIR:-/opt/tak}"
gd_tak_owner_run() {
  local ug uid gid
  if [ "$(id -u)" != "0" ]; then
    "$@"
    return
  fi
  ug=$(stat -L -c '%u:%g' "$GD_TAK_DIR" 2>/dev/null) || return 1
  case "$ug" in *:*:*) return 1 ;; *:*) ;; *) return 1 ;; esac
  uid=${ug%%:*}
  gid=${ug##*:}
  case "$uid" in ''|*[!0-9]*) return 1 ;; esac
  case "$gid" in ''|*[!0-9]*) return 1 ;; esac
  if [ "$uid" = "0" ]; then
    "$@"
    return
  fi
  if command -v setpriv >/dev/null 2>&1; then
    ( cd / && exec setpriv --reuid "$uid" --regid "$gid" --clear-groups -- "$@" )
  else
    ( cd / && exec python3 -I -c 'import os, sys
os.setgroups([])
os.setgid(int(sys.argv[2]))
os.setuid(int(sys.argv[1]))
os.execvp(sys.argv[3], sys.argv[3:])' "$uid" "$gid" "$@" )
  fi
}

# gd_tak_restart   -> clean restart of TAK Server.
#   native    : stop -> kill orphan java (tak user) -> clear Ignite -> start
#   container : docker restart (entrypoint re-launches the JVMs; the work/
#               Ignite dir is inside the container's TAK tree and is recreated)
gd_tak_restart() {
  if gd_is_container; then
    docker restart "$GD_TAK_CONTAINER" >/dev/null 2>&1
  else
    systemctl stop takserver
    sleep 2
    pkill -9 -u tak 2>/dev/null || true
    sleep 1
    gd_tak_owner_run rm -rf "$GD_TAK_DIR/work" \
      || logger -t takguard "could not clear $GD_TAK_DIR/work as the owner of $GD_TAK_DIR"
    systemctl start takserver
  fi
}

# gd_tak_stop / gd_tak_start  -> granular lifecycle for callers that must run
# steps BETWEEN stop and start (tak-oom-watch rotates the messaging log mid-
# restart so the post-restart OOM check comes up clean).
gd_tak_stop() {
  if gd_is_container; then
    docker stop "$GD_TAK_CONTAINER" >/dev/null 2>&1
  else
    systemctl stop takserver
  fi
}
gd_tak_start() {
  if gd_is_container; then
    docker start "$GD_TAK_CONTAINER" >/dev/null 2>&1
  else
    systemctl start takserver
  fi
}

# gd_tak_started_monotonic  -> seconds-since-boot when TAK last entered active,
# or empty when unknown. Native reads systemd; container reads the container's
# StartedAt against /proc/uptime so the startup-grace logic still works.
gd_tak_started_monotonic() {
  if gd_is_container; then
    local started_epoch now_epoch uptime_sec
    started_epoch=$(docker inspect -f '{{.State.StartedAt}}' "$GD_TAK_CONTAINER" 2>/dev/null)
    [ -z "$started_epoch" ] && { echo ""; return; }
    started_epoch=$(date -d "$started_epoch" +%s 2>/dev/null)
    [ -z "$started_epoch" ] && { echo ""; return; }
    now_epoch=$(date +%s)
    uptime_sec=$(awk '{print int($1)}' /proc/uptime)
    # Convert to the same "monotonic since boot" frame the native script uses.
    echo $(( uptime_sec - (now_epoch - started_epoch) ))
  else
    local mono
    mono=$(systemctl show takserver --property=ActiveEnterTimestampMonotonic --value 2>/dev/null)
    [ -n "$mono" ] && [ "$mono" != "0" ] && echo $(( mono / 1000000 )) || echo ""
  fi
}

# gd_db_shell "<cmd>"  -> run an arbitrary shell command in the DB host context
# as root (used by tak-db-repack for pg_repack install / pg_config). native →
# bash -c on the host; container → root shell inside the db container.
# v10.2.19 (ops #76): `-u root` is explicit. The takserver-db image sets USER postgres, so a
# bare `docker exec` was a postgres shell and the pg_repack dnf install always failed with
# "has to be run with superuser privileges" (aws-arm, container TAK on RHEL 10 / PG 18).
gd_db_shell() {
  local cmd="$1"
  if gd_is_container; then
    docker exec -u root "$GD_DB_CONTAINER" bash -c "$cmd" 2>&1
  else
    bash -c "$cmd" 2>&1
  fi
}

# gd_db_pg <argv...>   -> run a binary as the postgres OS user in the DB context
# (used by tak-db-repack to invoke pg_repack). native → sudo -u postgres …;
# container → docker exec -u postgres … (no sudo needed inside the image).
gd_db_pg() {
  if gd_is_container; then
    docker exec -u postgres "$GD_DB_CONTAINER" "$@" 2>&1
  else
    sudo -u postgres "$@" 2>&1
  fi
}

# gd_keytool [args...]  -> run keytool in the right context (host vs container).
# In container mode the JKS path is identical (bind-mounted /opt/tak), so the
# same args work; output goes to the caller's stdout.
gd_keytool() {
  if gd_is_container; then
    docker exec "$GD_TAK_CONTAINER" keytool "$@" 2>/dev/null
  else
    keytool "$@" 2>/dev/null
  fi
}

# ---------------------------------------------------------------------------
# v10.1.44 (W2): resolve a compose stack directory WITHOUT trusting $HOME.
#
# Field report (TN TAK production, 2026-08-22): systemd units get an EMPTY
# environment unless told otherwise — `systemctl show tak-post-start.service -p
# Environment -p User` returned both blank. So `${HOME:-/home/takwerx}/authentik`
# resolved to /home/takwerx/authentik on a root-era box whose stacks live in
# /root/authentik. tak-post-start.sh logged "Authentik not installed, skipping"
# and never started Authentik or waited for LDAP at all; tak-boot-sequencer.sh
# likewise never stopped Node-RED, so Docker's `restart: unless-stopped` brought
# it up in parallel with TAK and its feeds connected the instant 8089 opened —
# with no LDAP behind them. Every one of those sessions came up __ANON__.
#
# app.py already searches both ~/authentik and /root/authentik for exactly this
# reason (see the `cd: can't cd to ~/authentik` note at app.py:79); the shell
# scripts never got the same treatment. Eight of them depended on $HOME.
#
# $1 = stack dir name (authentik | CloudTAK | node-red | TAK-Portal)
# $2 = optional container name; its compose label is authoritative when present.
# Prints the directory and returns 0, or returns 1.
#
# ops #633: every caller runs `docker compose` in the directory found here, so the
# /home/*/ search only accepts stacks infra-TAK installed. A directory is
# used only when it (its real target) and its docker-compose.yml are owned by root or
# by the console account (takwerx: it writes every stack, and already has the broker),
# the compose file is not a symlink, neither is world-writable, and group-writable only
# for root's or that account's group.
#
# GH #739 / ops #1273: GD_STACK_OWNER is a SUPPORTED setting for a box whose stacks belong to
# another admin account. Order: the GD_STACK_OWNER environment variable (a systemd drop-in
# `Environment=GD_STACK_OWNER=name`), then the first line of /etc/takguard/stack_owner, then
# takwerx. infra-TAK never writes the file, so an update leaves it alone. The file counts only
# when it and its folder are root-owned, not a symlink and not writable by others: this
# script runs as root, so anyone who could write that file could make root trust their folder.
# The value must be an account name (letters, digits, _ . -) or a bare uid (tests).
GD_STACK_OWNER_FILE="${GD_STACK_OWNER_FILE:-/etc/takguard/stack_owner}"
GD_ROOT_UID="${GD_ROOT_UID:-0}"                 # the tests run as a plain user
if [ -z "${GD_STACK_OWNER:-}" ] && [ -f "$GD_STACK_OWNER_FILE" ] && [ ! -L "$GD_STACK_OWNER_FILE" ] \
   && [ -n "$(find "$GD_STACK_OWNER_FILE" "$(dirname "$GD_STACK_OWNER_FILE")" -maxdepth 0 \
                 -uid "$GD_ROOT_UID" ! -perm -0002 ! -perm -0020 -print 2>/dev/null | sed -n '2p')" ]; then
  IFS= read -r _gd_so < "$GD_STACK_OWNER_FILE" 2>/dev/null || true
  case "$_gd_so" in
    ''|[!A-Za-z0-9_]*|*[!A-Za-z0-9_.-]*) logger -t takguard-stack "ignoring $GD_STACK_OWNER_FILE: not an account name" 2>/dev/null ;;
    *) GD_STACK_OWNER="$_gd_so" ;;
  esac
  unset _gd_so
fi
GD_STACK_OWNER="${GD_STACK_OWNER:-takwerx}"

# gd_trusted_path <path> -> 0 when the path passes the owner/mode rule above.
gd_trusted_path() {
  local _p="$1" _uid _gid
  [ -n "$_p" ] && [ -e "$_p" ] && [ ! -L "$_p" ] || return 1
  case "$GD_STACK_OWNER" in
    ''|*[!0-9]*) _uid=$(id -u "$GD_STACK_OWNER" 2>/dev/null)
                 _gid=$(id -g "$GD_STACK_OWNER" 2>/dev/null) ;;
    *)           _uid="$GD_STACK_OWNER"; _gid=0 ;;     # a bare uid (tests)
  esac
  # No such account: root only.
  case "$_uid" in ''|*[!0-9]*) _uid=0 ;; esac
  case "$_gid" in ''|*[!0-9]*) _gid=0 ;; esac
  [ -n "$(find "$_p" -maxdepth 0 \( -uid 0 -o -uid "$_uid" \) ! -perm -0002 \
            \( ! -perm -0020 -o -gid 0 -o -gid "$_gid" \) -print 2>/dev/null)" ]
}

# gd_trusted_stack_dir <dir> -> 0 when the dir and its docker-compose.yml are trusted.
# An untrusted one is named in the journal (takguard-stack), never used.
# The DIR is judged by its real target: non-root boxes keep /root/<stack> as a root-made
# symlink to /home/takwerx/<stack> (test12, Nov 10 2026); the compose file itself must
# not be a symlink.
gd_trusted_stack_dir() {
  local _real
  [ -f "$1/docker-compose.yml" ] || return 1
  _real=$(cd -P "$1" 2>/dev/null && pwd -P) || _real=""
  [ -n "$_real" ] && gd_trusted_path "$_real" && gd_trusted_path "$_real/docker-compose.yml" && return 0
  logger -t takguard-stack "not using $1/docker-compose.yml: not owned by root or $GD_STACK_OWNER, a symlink, or writable by other users" 2>/dev/null
  return 1
}

gd_find_stack_dir() {
  local _name="$1" _ctr="$2" _d _wd
  # 1. Authoritative: ask a container of this stack where its project lives.
  #    Works regardless of where it was installed (owner rule above still applies).
  if [ -n "$_ctr" ]; then
    _wd=$(docker inspect "$_ctr" \
            --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' \
            2>/dev/null)
    if [ -n "$_wd" ] && gd_trusted_stack_dir "$_wd"; then
      printf '%s' "$_wd"; return 0
    fi
  fi
  # 2. Explicit search list. $HOME is used when SET but never relied on:
  #    ${HOME:+...} yields empty (not a bogus path) when it is unset.
  for _d in "${HOME:+$HOME/$_name}" "/root/$_name" /home/*/"$_name"; do
    [ -n "$_d" ] && [ -f "$_d/docker-compose.yml" ] && gd_trusted_stack_dir "$_d" \
      && { printf '%s' "$_d"; return 0; }
  done
  return 1
}

# v10.3.0 W4.e — the console is working on a split install's database server (OS upgrade,
# Install updates, reboot). While /var/lib/takguard/dbserver-maintenance holds an epoch in
# the future, a stopped PostgreSQL is that job working, not an outage: the DB watchers stand
# down (return 0) instead of restarting PostgreSQL in the middle of dpkg. Absent, unreadable,
# expired or garbage -> return 1 and the caller runs normally, so a console that died
# mid-job silences Guard Dog for at most the expiry it wrote (3 h for the upgrade).
# Logs once per script per window, not once per run.
# v10.3.0 W12.d — the console is restoring a full-stack backup on THIS box: Authentik,
# Portal, CloudTAK and TAK Server are stopped on purpose and their databases are being
# rebuilt. A watcher that restarts one of them mid-restore races pg_restore. The console
# writes an expiry (epoch) to the file and '0' when done; an expired or missing file
# means run normally, so a console that dies mid-restore cannot silence Guard Dog for good.
gd_stack_restore_standdown() {
  local f=/var/lib/takguard/stack-restore name="${1:-guarddog}" until now seen
  [ -f "$f" ] || return 1
  until="$(head -c 32 "$f" 2>/dev/null | tr -cd '0-9')"
  [ -n "$until" ] || return 1
  now="$(date +%s)"
  [ "$now" -lt "$until" ] 2>/dev/null || return 1
  seen="/var/lib/takguard/stack-restore.${name//[^a-z0-9-]/}.logged"
  if [ "$(cat "$seen" 2>/dev/null)" != "$until" ]; then
    echo "$(date): ${name}: stand-down — the console is restoring a full-stack backup (until $(date -d "@$until" 2>/dev/null || echo "$until"))" >> /var/log/takguard/restarts.log
    echo "$until" > "$seen" 2>/dev/null
  fi
  return 0
}

# TAK Server run by another tool (the console's TAK_MANAGED_EXTERNALLY_FILE, app.py): while the file
# is there, something other than infra-TAK starts, stops and restarts TAK Server on this host, and the
# watches that restart it or alert on it stand down. Trust rule, as the console's: a regular file owned
# by root that nobody else can write, in a folder owned by root that nobody else can write, neither a
# symlink, the folder searchable by everyone (gd_root_file_trusted); anything else counts as no file.
# Returns 0 when managed. $1 = the caller: one line in restarts.log when its stand-down starts, one
# when it ends, and one if an untrusted file sits at the path, never one per run.
GD_TAK_MANAGED_FILE="${TAK_MANAGED_EXTERNALLY_FILE:-/etc/infratak/tak-managed-externally}"
gd_root_file_trusted() {   # find does not follow a symlink it is given, so -type covers that too
  [ -n "$(find "$1" -maxdepth 0 -type f -uid "$GD_ROOT_UID" ! -perm -0002 ! -perm -0020 -print 2>/dev/null)" ] \
    && [ -n "$(find "$(dirname "$1")" -maxdepth 0 -type d -uid "$GD_ROOT_UID" ! -perm -0002 ! -perm -0020 -perm -0001 -print 2>/dev/null)" ]
}
gd_tak_managed_externally() {
  local name="${1:-guarddog}" f="$GD_TAK_MANAGED_FILE" log=/var/log/takguard/restarts.log seen
  seen="/var/lib/takguard/tak-managed.${name//[^a-z0-9-]/}"
  if gd_root_file_trusted "$f"; then
    [ -f "$seen.ignored" ] && rm -f "$seen.ignored"
    [ -f "$seen.logged" ] || { : > "$seen.logged" && echo "$(date): ${name}: stand-down - TAK Server on this host is managed by another tool ($f)" >> "$log"; } 2>/dev/null
    return 0
  fi
  [ -f "$seen.logged" ] && { rm -f "$seen.logged"; echo "$(date): ${name}: TAK Server is no longer managed by another tool - watching it again" >> "$log"; } 2>/dev/null
  if [ ! -e "$f" ] && [ ! -L "$f" ]; then
    [ -f "$seen.ignored" ] && rm -f "$seen.ignored"
  elif [ ! -f "$seen.ignored" ]; then
    { : > "$seen.ignored" && echo "$(date): ${name}: $f ignored - it and its folder must be owned by root, writable by nobody else, not symlinks, the folder searchable by everyone" >> "$log"; } 2>/dev/null
  fi
  return 1
}

# ops #1273 (public #739): the operator's "hands off" switch for a module (authentik, takportal,
# cloudtak). The console writes the module names, one per line, to /var/lib/takguard/hands-off
# (mode 644, root-written through the same _write_priv the stand-down files use). A module on
# that list is the operator's to run: no watcher restarts, recreates or repairs it. A watcher
# still looks and still mails, and says "hands off" in the mail. Unlike the stand-downs this has
# no expiry: only the operator ends it. Absent, unreadable or no match -> return 1 (act as before).
gd_hands_off() {
  local f="${GD_HANDS_OFF_FILE:-/var/lib/takguard/hands-off}" want="${1:-}" line
  [ -n "$want" ] && [ -f "$f" ] && [ ! -L "$f" ] || return 1
  # Same trust rule as stack_owner: written by root, writable by nobody else.
  [ -n "$(find "$f" -maxdepth 0 -uid "$GD_ROOT_UID" ! -perm -0002 ! -perm -0020 -print 2>/dev/null)" ] || return 1
  while IFS= read -r line; do
    [ "$line" = "$want" ] && return 0
  done < <(head -c 512 "$f" 2>/dev/null | tr -d '\r')
  return 1
}

# ops #2273 (public #1104): a starved CPU is no time to start more processes. Every docker CLI
# call costs 40-77% of a core, and a guard that runs while the run queue is 60-100 on 8 CPUs only
# adds to the queue it is trying to report on. gd_cpu_starved says "yes" when the CPU is
# saturated; gd_backoff_skip lets a NON-CRITICAL per-minute check skip its run, then runs it
# anyway on every (GD_BACKOFF_MAX_SKIPS+1)-th minute so a service that is really down is still
# found. Critical self-heal guards (TAK Server process, 8089, OOM, disk) do not call it.
# Starved = PSI "some avg60" >= 50 (the Authentik guard's rule); no PSI (RHEL 9 default kernels,
# containers) -> load average >= 3 x CPUs. Sets GD_CPU_DESC either way. Numbers are digits only.
gd_cpu_starved() {
  local psi="${GD_PSI_CPU_FILE:-/proc/pressure/cpu}" some ncpu load
  some=$(awk '/^some/ { for (i = 2; i <= NF; i++) if ($i ~ /^avg60=/) { sub("avg60=", "", $i); print int($i) } }' "$psi" 2>/dev/null | head -n 1 | tr -cd '0-9')
  if [ -n "$some" ]; then
    GD_CPU_DESC="CPU pressure ${some}% (avg60)"
    [ "$some" -ge "${GD_CPU_PSI_LIMIT:-50}" ]
    return
  fi
  ncpu="${GD_NCPU:-$(nproc 2>/dev/null)}"
  ncpu="$(printf '%s' "$ncpu" | tr -cd '0-9')"
  [ -n "$ncpu" ] && [ "$ncpu" -ge 1 ] 2>/dev/null || ncpu=1
  load=$(awk '{ print int($1) }' "${GD_LOADAVG_FILE:-/proc/loadavg}" 2>/dev/null | head -n 1 | tr -cd '0-9')
  load="${load:-0}"
  GD_CPU_DESC="load average ${load} on ${ncpu} CPUs"
  [ "$load" -ge $(( ncpu * 3 )) ]
}

# gd_backoff_skip NAME -> return 0 = "skip this run". The caller exits 0 and leaves its failure
# count alone. The skip count is per NAME in the guard state dir; a calm CPU clears it.
gd_backoff_skip() {
  local name="${1//[^A-Za-z0-9_-]/}" dir="${GD_BACKOFF_DIR:-/var/lib/takguard}"
  local max="${GD_BACKOFF_MAX_SKIPS:-4}" f n
  [ -n "$name" ] || return 1
  f="$dir/backoff-$name.count"
  if ! gd_cpu_starved; then
    rm -f "$f" 2>/dev/null
    return 1
  fi
  n="$(head -c 8 "$f" 2>/dev/null | tr -cd '0-9')"
  n="${n:-0}"
  if [ "$n" -ge "$max" ] 2>/dev/null; then
    rm -f "$f" 2>/dev/null
    return 1                                 # the capped run: do the check this minute
  fi
  mkdir -p "$dir" 2>/dev/null
  # If the count cannot be kept the cap cannot work: run the check rather than skip for ever.
  echo $(( n + 1 )) > "$f" 2>/dev/null || return 1
  if [ "$n" -eq 0 ]; then                    # one log line per streak, not one per minute
    mkdir -p /var/log/takguard 2>/dev/null
    echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') | backoff | ${name}: skipping this check while the CPU is starved (${GD_CPU_DESC}); it runs again at least every $(( max + 1 )) minutes" >> /var/log/takguard/restarts.log 2>/dev/null
  fi
  return 0
}

# ops #2276 (public #1108): the operator's maintenance mode, with an END TIME. The console writes
# the end time (epoch seconds) to /var/lib/takguard/maintenance. While now < end time, Guard Dog
# changes nothing and sends no mail. Every acting watcher has the same check inline at the top of
# the script (no lib needed there). A watcher that is already running calls this function right
# before each restart, start or repair, so a run that began before the operator pressed the switch
# stops before its next change:
#     gd_maintenance tak-cloudtak-watch && exit 0
# Same rules as the inline check and as modules/guarddog_maintenance.py (a test keeps all three in
# step): one number, 10 digits at most, in the future, no more than 73 hours ahead. Anything else
# (no file, empty, text, a past time, a far-future time) returns 1: act as before.
gd_maintenance() {
  local f=/var/lib/takguard/maintenance name="${1:-guarddog}" until now seen
  [ -f "$f" ] || return 1
  until="$(head -c 12 "$f" 2>/dev/null | tr -cd '0-9')"
  [ -n "$until" ] && [ "${#until}" -le 10 ] || return 1
  now="$(date +%s)"
  [ "$now" -lt "$until" ] 2>/dev/null || return 1
  [ "$until" -le $(( now + 262800 )) ] 2>/dev/null || return 1
  seen="/var/lib/takguard/maintenance.${name//[^a-z0-9-]/}.logged"
  if [ "$(cat "$seen" 2>/dev/null)" != "$until" ]; then
    echo "$(date): ${name}: stand-down — maintenance mode is on (until $(date -d "@$until" 2>/dev/null || echo "$until"))" >> /var/log/takguard/restarts.log 2>/dev/null
    echo "$until" > "$seen" 2>/dev/null
  fi
  return 0
}

# ops #2385: restart-loop episodes. A watcher that restarts a module over and over said nothing
# new after the first mail: a TAK Portal sat in a restart loop for 46 hours. The watcher
# appends one epoch line per restart it does (gd_restart_record), asks how many fall in the
# window (gd_restart_count), and escalates ONCE per loop: the "already told" flag is set by the
# caller only after the mail left (exit 0), and cleared with the record by gd_restart_episode_end
# once the module has stayed up. Absent or unreadable file = zero restarts.
gd_restart_record() {  # $1 = record file; keeps the last 100 lines
  local f="${1:-}" now
  [ -n "$f" ] || return 0
  now="$(date +%s)"
  { mkdir -p "$(dirname "$f")" && echo "$now" >> "$f" \
      && { [ "$(wc -l < "$f")" -le 120 ] || { tail -n 100 "$f" > "$f.tmp" && mv -f "$f.tmp" "$f"; }; }; } 2>/dev/null || true
}

gd_restart_count() {  # $1 = record file, $2 = window seconds (default 21600); prints a number
  local f="${1:-}" win="${2:-21600}" now n=0 t
  now="$(date +%s)"
  if [ -n "$f" ] && [ -f "$f" ]; then
    while IFS= read -r t; do
      case "$t" in ''|*[!0-9]*) continue;; esac
      [ $(( now - t )) -le "$win" ] && n=$(( n + 1 ))
    done < "$f"
  fi
  echo "$n"
}

gd_restart_episode_end() {  # $@ = files to remove: the restart record and the "already told" flag
  rm -f "$@" 2>/dev/null || true
}

gd_dbserver_standdown() {
  local f=/var/lib/takguard/dbserver-maintenance name="${1:-guarddog}" until now seen
  [ -f "$f" ] || return 1
  until="$(head -c 32 "$f" 2>/dev/null | tr -cd '0-9')"
  [ -n "$until" ] || return 1
  now="$(date +%s)"
  [ "$now" -lt "$until" ] 2>/dev/null || return 1
  seen="/var/lib/takguard/dbserver-maintenance.${name//[^a-z-]/}.logged"
  if [ "$(cat "$seen" 2>/dev/null)" != "$until" ]; then
    echo "$(date): ${name}: stand-down — the console is working on the database server (until $(date -d "@$until" 2>/dev/null || echo "$until"))" >> /var/log/takguard/restarts.log
    echo "$until" > "$seen" 2>/dev/null
  fi
  return 0
}

# ---------------------------------------------------------------------------
# ops #180: the Authentik compose lock, for the boot scripts.
#
# The console (fcntl.flock in app.py's _authentik_compose_lock) and
# tak-authentik-watch.sh (flock(1)) already serialise every Authentik `docker compose`
# on this file. tak-boot-sequencer.sh and tak-post-start.sh did not, and they run in
# exactly the minutes the console is busiest with Authentik: right after boot the
# console's idle-load converge and stack-down heal run `docker compose up -d` on the
# same project while post-start runs its own `up -d` and the sequencer its `stop`.
# Two compose runs on one project is what left `<hash>_authentik-server-1` behind
# (ops #173). The watcher sits out the first 10 minutes of uptime, so it never met them.
#
# Same path and same open as the watcher; see the comments there. Read-only (`9<`)
# because fs.protected_regular=2 refuses root's O_CREAT open of the console's file in
# sticky /tmp; create it only when missing, and never chmod an existing one.
#
# ops #1872: the lock was /tmp/takwerx-authentik-compose.lock, 0666 so root and the console could
# both open it, which let any local account hold it (Guard Dog then skipped its Authentik repair
# and the console waited 180 s) or make the file first and keep it. It is now a 0600 file in the
# console's state dir, which only root and the console account can write: no other account can
# open, lock or pre-make it. Same path as app.py's _AK_COMPOSE_LOCK_PATH (a test keeps them equal).
GD_AK_LOCK_DIR="/var/lib/takwerx-console"
GD_AK_LOCK="$GD_AK_LOCK_DIR/authentik-compose.lock"

# gd_ak_lock_prepare: 0 when $GD_AK_LOCK can be opened for locking (made here, 0600 and owned by the
# state dir's owner, when missing); 2 when there is no safe lock here, with GD_AK_LOCK_WHY set.
# The console makes the dir at start. Guard Dog never makes it and never trusts one that another
# account can write to (a symlinked or group/world-writable dir could be swapped under us).
gd_ak_lock_prepare() {
  if [ ! -d "$GD_AK_LOCK_DIR" ] || [ -L "$GD_AK_LOCK_DIR" ]; then
    GD_AK_LOCK_WHY="$GD_AK_LOCK_DIR does not exist yet (the console makes it at start)"; return 2
  fi
  if [ -n "$(find "$GD_AK_LOCK_DIR" -maxdepth 0 \( -perm -020 -o -perm -002 \) 2>/dev/null)" ]; then
    GD_AK_LOCK_WHY="$GD_AK_LOCK_DIR is writable by group or others"; return 2
  fi
  if [ -L "$GD_AK_LOCK" ]; then GD_AK_LOCK_WHY="$GD_AK_LOCK is a symlink"; return 2; fi
  if [ ! -e "$GD_AK_LOCK" ]; then
    ( umask 077; : >> "$GD_AK_LOCK" ) 2>/dev/null
    # Root made it: give it to the account that owns the dir, or the non-root console cannot open it.
    _gd_lk_owner="$(ls -ld "$GD_AK_LOCK_DIR" 2>/dev/null | awk '{print $3}')"
    if [ -n "$_gd_lk_owner" ] && [ "$_gd_lk_owner" != "root" ]; then chown "$_gd_lk_owner" "$GD_AK_LOCK" 2>/dev/null || true; fi
  fi
  return 0
}

# gd_ak_lock_take <wait_secs>  -> 0 = held on fd 9; 1 = busy for wait_secs, nothing held,
# do NOT run the compose call; 2 = no lock possible here (GD_AK_LOCK_WHY says why), run
# as before rather than stop managing Authentik — the console and watcher do the same.
gd_ak_lock_take() {
  GD_AK_LOCK_WHY=""
  command -v flock >/dev/null 2>&1 || { GD_AK_LOCK_WHY="flock unavailable"; return 2; }
  gd_ak_lock_prepare || return 2
  { exec 9<"$GD_AK_LOCK"; } 2>/dev/null || { GD_AK_LOCK_WHY="cannot open $GD_AK_LOCK"; return 2; }
  flock -w "$1" 9 && return 0
  exec 9<&-
  return 1
}

gd_ak_lock_drop() {
  flock -u 9 2>/dev/null || true
  exec 9<&- 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# ops #416: finish a compose recreate that was cut off.
#
# `docker compose up` swaps a changed container under a temporary name
# `<first 12 id digits of the container being replaced>_<real name>`. Older Compose (v2.x)
# stops the old container, RENAMES it to that name, creates + starts the new one under the
# real name, then removes the old. Current Compose (v5, pkg/compose/reconcile.go) creates the
# NEW container under the temporary name, stops and removes the old one, then renames the new
# one to the real name. A compose client that dies part-way (a subprocess timeout on a box
# that is busy booting TAK Server, a killed unit) leaves a container under the temporary
# name, and either nothing or a stopped/unstarted twin under the real one. Field: v10.3.3,
# 15 minutes after an OS-patch reboot, `d843390e3870_authentik-server-1` and
# `9f90bd08cfd9_tak-portal` were running while every lookup of `authentik-server-1` failed
# ("no such object"); nothing noticed, because health checks go by port or by compose
# label and both still answered. Same leftovers as ops #173/#180, a different way to get
# them, so the lock alone does not close it. (Assumed, not seen: which Compose the box ran
# and where the client died; the repair is the same for both orders.)
#
# Only a container of the project named exactly `<12 hex>_<name>` is matched. The caller
# must make sure no compose run is in flight (Authentik: hold the compose lock; TAK Portal:
# the `gd_compose_in_flight` check), or it would catch a recreate in its few-second middle.

# gd_compose_project_name <stack dir>: COMPOSE_PROJECT_NAME from the project's .env, else
# the directory name the way Compose normalises it (TAK-Portal -> tak-portal).
gd_compose_project_name() {
  local _dir="$1" _p
  _p="$(grep -m1 '^COMPOSE_PROJECT_NAME=' "$_dir/.env" 2>/dev/null | cut -d= -f2- | tr -d '"'"'")"
  if [ -z "$_p" ]; then
    _p="$(basename "$_dir" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-' | sed 's/^[_-]*//')"
  fi
  printf '%s' "$_p"
}

# gd_compose_in_flight: true while any `docker compose` / `docker-compose` client runs.
gd_compose_in_flight() { pgrep -f 'docker[ -]compose' >/dev/null 2>&1; }

# gd_compose_strays <project>: one `ID|||STRAY NAME|||STATE|||REAL NAME` line per container
# of the project that carries compose's temporary name. Prints nothing when clean.
gd_compose_strays() {
  local _project="$1" _line _id _name _state _rest
  [ -n "$_project" ] || return 0
  docker ps -a --filter "label=com.docker.compose.project=${_project}" \
        --filter "label=com.docker.compose.oneoff=False" \
        --format '{{.ID}}|||{{.Names}}|||{{.State}}' 2>/dev/null | while IFS= read -r _line; do
    _id="${_line%%|||*}"; _line="${_line#*|||}"; _name="${_line%%|||*}"; _state="${_line#*|||}"
    [[ "$_id" =~ ^[0-9a-f]{12}$ ]] || continue
    [[ "$_name" =~ ^[0-9a-f]{12}_(.+)$ ]] || continue
    _rest="${BASH_REMATCH[1]}"
    printf '%s|||%s|||%s|||%s\n' "$_id" "$_name" "$_state" "$_rest"
  done
}

# gd_heal_compose_strays <project>: put each stray back. Prints one line per decision.
#   real name free            -> rename it back, start it if it is not running
#   real name running         -> the stray is the replaced old one (or the unfinished new
#                                one; the next compose run redoes it): remove it
#   real name only `created`  -> the new container never started: remove that shell,
#                                then rename the stray back (as the first case)
#   anything else             -> leave both alone and say so (needs a person or the next tick)
# Volumes are never touched (no `rm -v`).
gd_heal_compose_strays() {
  local _project="$1" _row _id _name _state _rest _cur _cid _cstate
  [ -n "$_project" ] || return 0
  while IFS= read -r _row; do
    [ -n "$_row" ] || continue
    _id="${_row%%|||*}"; _row="${_row#*|||}"; _name="${_row%%|||*}"; _row="${_row#*|||}"
    _state="${_row%%|||*}"; _rest="${_row#*|||}"
    _cur="$(docker ps -a --filter "name=^${_rest}\$" --format '{{.ID}}|||{{.State}}' 2>/dev/null | head -n 1)"
    _cid="${_cur%%|||*}"; _cstate="${_cur#*|||}"; [ -n "$_cur" ] || _cstate=""
    if [ "$_cstate" = "running" ]; then
      if docker rm -f "$_id" >/dev/null 2>&1; then
        echo "compose-strays | removed leftover ${_name} (replaced by the running ${_rest})"
      else
        echo "compose-strays | could not remove leftover ${_name}"
      fi
      continue
    fi
    if [ -n "$_cstate" ] && [ "$_cstate" != "created" ]; then
      echo "compose-strays | left ${_name} (${_state}) alone: ${_rest} exists and is ${_cstate}"
      continue
    fi
    if [ "$_cstate" = "created" ] && ! docker rm -f "$_cid" >/dev/null 2>&1; then
      echo "compose-strays | could not clear the never-started ${_rest}; left ${_name} alone"
      continue
    fi
    if docker rename "$_id" "$_rest" >/dev/null 2>&1; then
      if [ "$_state" = "running" ] || docker start "$_rest" >/dev/null 2>&1; then
        echo "compose-strays | renamed leftover ${_name} back to ${_rest} (cut-off compose recreate)"
      else
        echo "compose-strays | renamed leftover ${_name} back to ${_rest}, but could not start it"
      fi
    else
      echo "compose-strays | could not rename leftover ${_name} back to ${_rest}"
    fi
  done < <(gd_compose_strays "$_project")
}

# ---------------------------------------------------------------------------
# ops #2272 (GH #1103): a leftover containerd task folder blocks every `docker start`.
#
# Field (10.4.14-alpha, a day after containerd.io 2.4.2 -> 2.4.3): after a container exited under load,
# every start of it failed with
#   failed to create task for container: ... mkdir /run/containerd/io.containerd.runtime.v2.task/moby/<id>: file exists
# containerd had no task for it (`ctr -n moby task ls` empty, `ctr task delete` said not found) and nothing was
# mounted. The folder was NOT empty (reporter, GH #1103): exec *.pid files, bootstrap.json, config.json, exit.json,
# init.pid, log, log.json, options.json, runtime, shim-binary-path, an empty rootfs/, and the links `s` and `work`.
# `rm -rf --one-file-system` on it fixed the start. Guard Dog's alert said "ok" the whole time.
#
# gd_stale_task_ids <text>   -> prints each container id (64 hex) that the text names in that error.
# gd_heal_stale_task <id>    -> removes that one folder when EVERY check below holds. Prints one line.
#                               rc 0 only when it was removed. The path is built here from the constant and
#                               the id, never taken from the text.
#   1. the id is 64 hex and the folder is a real directory (not a symlink)
#   2. Docker knows the container and says it is not running
#   3. containerd answers `ctr -n moby task ls -q` and lists no task with that id (no ctr, or no answer: left alone)
#   4. no live process is the containerd shim for that id (`-id <id>` on its command line; no pgrep: left alone)
#   5. nothing is mounted at or under the folder
#   Then `rm -rf --one-file-system`: links inside (`s`, `work`) are removed, never followed, and no mount is crossed.
# gd_heal_stale_tasks <text> -> heals every id in the text. rc 0 when at least one folder was removed.
_GD_CTR_TASK_DIR=/run/containerd/io.containerd.runtime.v2.task/moby
gd_stale_task_ids() {
  printf '%s\n' "$1" | sed -n 's#.*/moby/\([0-9a-f]\{64\}\): file exists.*#\1#p' | sort -u
}
gd_heal_stale_task() {
  local _id="$1" _dir _run _tasks
  [[ "$_id" =~ ^[0-9a-f]{64}$ ]] || { echo "stale-task | left alone: not a container id"; return 1; }
  _dir="$_GD_CTR_TASK_DIR/$_id"
  if [ -L "$_dir" ] || [ ! -d "$_dir" ]; then
    echo "stale-task | left alone: ${_id:0:12} has no task folder to clear"; return 1
  fi
  _run="$(docker inspect -f '{{.State.Running}}' "$_id" 2>/dev/null)"
  if [ "$_run" != false ]; then
    echo "stale-task | left alone: Docker does not report ${_id:0:12} as stopped (state: ${_run:-unknown})"; return 1
  fi
  if ! command -v ctr >/dev/null 2>&1 || ! _tasks="$(ctr -n moby task ls -q 2>/dev/null)"; then
    echo "stale-task | left alone: could not ask containerd about ${_id:0:12} (ctr missing or no answer)"; return 1
  fi
  if printf '%s\n' "$_tasks" | grep -qxF -- "$_id"; then
    echo "stale-task | left alone: containerd still has a task for ${_id:0:12}"; return 1
  fi
  if ! command -v pgrep >/dev/null 2>&1; then
    echo "stale-task | left alone: could not look for a running shim of ${_id:0:12} (no pgrep)"; return 1
  fi
  if pgrep -f -- "-id ${_id}( |\$)" >/dev/null 2>&1; then
    echo "stale-task | left alone: a containerd shim for ${_id:0:12} is still running"; return 1
  fi
  if grep -qF -- "$_dir" /proc/self/mountinfo 2>/dev/null; then
    echo "stale-task | left alone: something is mounted under the task folder of ${_id:0:12}"; return 1
  fi
  # GNU rm: --one-file-system. A rm without it (BSD, local test runs) is retried plain: step 5 already showed no mount.
  rm -rf --one-file-system -- "$_dir" 2>/dev/null
  [ -e "$_dir" ] || [ -L "$_dir" ] && rm -rf -- "$_dir" 2>/dev/null
  if [ ! -e "$_dir" ] && [ ! -L "$_dir" ]; then
    echo "stale-task | removed the leftover containerd task folder of ${_id:0:12} (no task, no shim, no mounts)"; return 0
  fi
  echo "stale-task | could not remove the task folder of ${_id:0:12}"; return 1
}
# ops #2272 / #2344 (Thu Dec 17, 2026): the second form of the same outage. `docker start` failed with
#   could not delete stale containerd task object: unknown error after kill: runc did not terminate successfully ...
#   open /run/containerd/io.containerd.runtime.v2.task/moby/<id>/log.json: no such file or directory
# The task folder was already gone, but `ctr -n moby task ls` still listed the task, and a containerd-shim-runc-v2
# for that id had run for 46 hours with no child process and its working folder deleted. `ctr task delete -f` failed
# the same way. `kill -TERM` on that empty shim made containerd drop the task and `docker start` worked.
#
# gd_dead_shim_ids <text>  -> prints each container id (64 hex) named in that error.
# gd_heal_dead_shim <id>   -> sends TERM to the shim of that one container when EVERY check below holds. One line out.
#                             rc 0 only when TERM was sent. The pid comes from the process list, never from the text.
#   1. the id is 64 hex and the task folder is gone (a folder that is still there is the other heal's job)
#   2. Docker knows the container and says it is not running
#   3. exactly one process is the shim of that id: `containerd-shim-*` with `-namespace moby` and `-id <id>` on its
#      command line (a process that only matches the pattern is not counted)
#   4. that shim has no child process (pgrep -P; no pgrep: left alone)
#   5. its working folder is deleted (/proc/<pid>/cwd ends in " (deleted)")
#   Only that one pid gets TERM. Never KILL, never a second pid, never a pattern kill.
_GD_PROC=/proc
gd_dead_shim_ids() {
  printf '%s\n' "$1" | sed -n 's#.*stale containerd task object.*/moby/\([0-9a-f]\{64\}\)/log\.json: no such file or directory.*#\1#p' | sort -u
}
gd_heal_dead_shim() {
  local _id="$1" _dir _run _p _cmd _a0 _pids="" _n=0 _pid _i
  [[ "$_id" =~ ^[0-9a-f]{64}$ ]] || { echo "dead-shim | left alone: not a container id"; return 1; }
  _dir="$_GD_CTR_TASK_DIR/$_id"
  if [ -e "$_dir" ] || [ -L "$_dir" ]; then
    echo "dead-shim | left alone: the task folder of ${_id:0:12} still exists"; return 1
  fi
  _run="$(docker inspect -f '{{.State.Running}}' "$_id" 2>/dev/null)"
  if [ "$_run" != false ]; then
    echo "dead-shim | left alone: Docker does not report ${_id:0:12} as stopped (state: ${_run:-unknown})"; return 1
  fi
  if ! command -v pgrep >/dev/null 2>&1; then
    echo "dead-shim | left alone: could not look for the shim of ${_id:0:12} (no pgrep)"; return 1
  fi
  for _p in $(pgrep -f -- "-id ${_id}( |\$)" 2>/dev/null); do
    [[ "$_p" =~ ^[0-9]+$ ]] || continue
    # Each flag is matched alone: in the real command line "moby" and "-id" share ONE space, so a single
    # pattern with both flags (each padded with spaces) can never match.
    _cmd=" $(tr '\0' ' ' < "$_GD_PROC/$_p/cmdline" 2>/dev/null) "
    _a0="${_cmd# }"; _a0="${_a0%% *}"; _a0="${_a0##*/}"
    if [[ "$_a0" == containerd-shim-* && "$_cmd" == *" -namespace moby "* && "$_cmd" == *" -id ${_id} "* ]]; then
      _pids="$_p"; _n=$((_n + 1))
    fi
  done
  if [ "$_n" -ne 1 ]; then
    echo "dead-shim | left alone: found $_n containerd shim(s) for ${_id:0:12}, need exactly one"; return 1
  fi
  _pid="$_pids"
  if [ -n "$(pgrep -P "$_pid" 2>/dev/null)" ]; then
    echo "dead-shim | left alone: the shim of ${_id:0:12} still has a child process"; return 1
  fi
  case "$(readlink "$_GD_PROC/$_pid/cwd" 2>/dev/null)" in
    *" (deleted)") ;;
    *) echo "dead-shim | left alone: the shim of ${_id:0:12} still has its working folder"; return 1 ;;
  esac
  if ! kill -TERM "$_pid" 2>/dev/null; then
    echo "dead-shim | could not stop the empty shim (pid $_pid) of ${_id:0:12}"; return 1
  fi
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    kill -0 "$_pid" 2>/dev/null || break
    sleep 1
  done
  sleep 2   # containerd needs a moment to drop the task before the next start
  echo "dead-shim | stopped the empty containerd shim (pid $_pid) of ${_id:0:12}: no child, working folder deleted, no task folder"
  return 0
}
# Heals every id either error names. rc 0 when at least one thing was cleared.
gd_heal_stale_tasks() {
  local _id _any=1
  while IFS= read -r _id; do
    [ -n "$_id" ] || continue
    gd_heal_stale_task "$_id" && _any=0
  done < <(gd_stale_task_ids "$1")
  while IFS= read -r _id; do
    [ -n "$_id" ] || continue
    gd_heal_dead_shim "$_id" && _any=0
  done < <(gd_dead_shim_ids "$1")
  return "$_any"
}

# ---------------------------------------------------------------------------
# ops #1486: TAK's database is a MANAGED / external one (Azure Flexible Server, RDS, or any
# host named in CoreConfig.xml) and Guard Dog has no SSH path to it.
#
# Field (CORAZ, 10.4.10-alpha): TAK ran on an Azure managed PostgreSQL, the box still had an
# old local PostgreSQL 15 cluster online that TAK does not use, and tak-cotdb-watch.sh asked
# THAT cluster. Its one old row read as "retention is not deleting" and a false email went out
# every day; the real database, 30 days old at most, was never looked at. tak-retention-guard.sh
# already stood down on this shape (GH #98) and the console's CoT card reads it over TCP
# (ops #668). These helpers give the other CoT scripts the same two answers.
#
# gd_db_is_managed  -> 0 when the database TAK uses is on another machine and is not a database
# container on this box. Callers ask their OWN ssh path first (two-server keeps SSH). Same
# evidence order as gd_db_running(): a running database container is the database whatever
# CoreConfig's hostname looks like (a docker alias reads as remote), and a stopped one is a
# real outage, not a managed database.
# A host NAME that resolves to an address of THIS box is this box too: a database that is local
# but named by the box's own FQDN or a CNAME must not stand the maintenance scripts down. (A
# public address the box only reaches through NAT is not on an interface and still reads as
# remote, as it already does in gd_db_is_remote for tak-retention-guard.sh.)
gd_db_is_managed() {
  local _st _h _a
  _st="$(gd_db_container_state)"
  [ "$_st" = "true" ] && return 1
  [ "$_st" = "false" ] && gd_is_container && return 1
  gd_db_is_remote || return 1
  _h="$(gd_db_host)"
  for _a in $(getent ahosts "$_h" 2>/dev/null | awk '{print $1}' | sort -u); do
    ip -o addr show 2>/dev/null | grep -qwF -- "$_a" && return 1
  done
  return 0
}

# gd_psql_client  -> path of a REAL psql client for a TCP connection, or rc 1 when there is none.
# Versioned binaries first, the bare `psql` last. On Debian/Ubuntu /usr/bin/psql is pg_wrapper:
# it picks the version from the default LOCAL cluster and dies on a box whose database lives
# elsewhere ("Invalid data directory for cluster 15 main", CORAZ 2026-09-18). On RHEL the PGDG
# client is /usr/pgsql-<v>/bin/psql and is not on a systemd unit's PATH. Same lookup as the
# console's _psql_client_bin(). GD_PSQL_CANDIDATES is a variable only so a test can point it.
GD_PSQL_CANDIDATES="${GD_PSQL_CANDIDATES:-/usr/lib/postgresql/*/bin/psql /usr/pgsql-*/bin/psql}"
gd_psql_client() {
  local c
  for c in $(ls -d $GD_PSQL_CANDIDATES 2>/dev/null | sort -V -r); do
    [ -x "$c" ] && { echo "$c"; return 0; }
  done
  c="$(command -v psql 2>/dev/null)" || return 1
  case "$(readlink -f "$c" 2>/dev/null)" in *pg_wrapper*) return 1 ;; esac
  echo "$c"
}

# gd_remote_psql_scalar "<sql>"  -> -t -A scalar from the database TAK Server itself uses, over TCP.
# The host, port, database, user and password come from the <connection> element of the live
# CoreConfig.xml: what the TAK JVM authenticates with, so it is right on a managed endpoint that
# has no local postgres at all. The password goes to psql through the environment, never argv
# (ps) and never a log. The element is read with a real XML parser (a quote or a > inside a
# password, an &apos; escape and a commented-out old <connection> all read the way TAK reads them).
# TLS follows what TAK itself is told on that <connection>: the sslMode and sslRootCert
# attributes (TAK Server Config Guide, Appendix D; infra-TAK pins verify-full on a split box) or
# the sslmode / sslrootcert parameters of the JDBC URL go to psql as PGSSLMODE and PGSSLROOTCERT,
# so this read is never weaker than TAK's own link. When TAK is told nothing the read still
# requires TLS (sslmode=require): every managed provider insists on it, and a root-run job must
# not send a database password in the clear to a host across a network. It does not verify the
# certificate unless TAK is told to.
# The caller sends console-authored, fixed SQL only. Return codes: 0 ok, 90 CoreConfig has no
# usable host/password, 127 no psql client, otherwise psql's own (124 = timed out, 1 = psql
# failed, 2 = the connection or login failed). 90 is NOT 2 on purpose: psql itself exits 2 when
# the connection goes bad (wrong password, server down), and a first version that used 2 for
# "no credentials" told the operator their CoreConfig was empty when the server was just down.
# The reader is kept in a variable and run with `python3 -c`, not as a heredoc inside <( ):
# bash 3.2 (the Studio, where these scripts are tested) mis-scans quotes in that shape.
read -r -d '' _GD_CC_CONN_PY <<'PY' || true
import re, sys
import xml.etree.ElementTree as ET
MODES = ("disable", "allow", "prefer", "require", "verify-ca", "verify-full")
host = port = db = user = pw = sslmode = sslroot = ""
try:
    cc = open(sys.argv[1], encoding="utf-8", errors="replace").read()
    cc = re.sub(r"<!--.*?-->", "", cc, flags=re.S)
    for m in re.finditer(r"<connection\b(?:[^>\"']|\"[^\"]*\"|'[^']*')*>", cc):
        tag = m.group(0)
        a = ET.fromstring(tag if tag.endswith("/>") else tag + "</connection>").attrib
        u = re.match(r"jdbc:postgresql://([^:/?]+)(?::(\d+))?/([A-Za-z0-9_]+)(?:\?(.*))?$", a.get("url", ""))
        if not u:
            continue
        host, port, db = u.group(1), u.group(2) or "", u.group(3)
        user, pw = a.get("username", ""), a.get("password", "")
        q = dict(kv.partition("=")[::2] for kv in (u.group(4) or "").split("&") if kv)
        sslmode = a.get("sslMode", "") or q.get("sslmode", "")
        sslroot = a.get("sslRootCert", "") or q.get("sslrootcert", "")
        break
except Exception:
    pass
if sslmode not in MODES:
    sslmode = "require"
if not re.fullmatch(r"[A-Za-z0-9_./-]+", sslroot or ""):
    sslroot = ""
for v in (host, port or "5432", db or "cot", user or "martiuser", pw, sslmode, sslroot):
    print(v.replace("\n", " ").replace("\r", " "))
PY
gd_remote_psql_scalar() {
  local _sql="$1" _h="" _p="" _d="" _u="" _pw="" _ssl="" _root="" _psql
  {
    IFS= read -r _h
    IFS= read -r _p
    IFS= read -r _d
    IFS= read -r _u
    IFS= read -r _pw
    IFS= read -r _ssl
    IFS= read -r _root
  } < <(python3 -I -c "$_GD_CC_CONN_PY" /opt/tak/CoreConfig.xml)
  [ -n "$_h" ] && [ -n "$_pw" ] || return 90
  case "$_p" in ''|*[!0-9]*) _p=5432 ;; esac
  _psql="$(gd_psql_client)" || return 127
  # A subshell: the password and the TLS settings reach psql through ITS environment only, and
  # never leak into the calling script's.
  (
    export PGPASSWORD="$_pw" PGCONNECT_TIMEOUT=10
    [ -n "$_ssl" ] && export PGSSLMODE="$_ssl"
    [ -n "$_root" ] && export PGSSLROOTCERT="$_root"
    exec timeout 30 "$_psql" -X -h "$_h" -p "$_p" -U "$_u" -d "$_d" -t -A -c "$_sql"
  ) 2>/dev/null
}
