#!/bin/bash
# ops #2276: maintenance mode. The operator set an end time in the console (epoch seconds in
# /var/lib/takguard/maintenance). Change nothing until it passes. Same rules as gd_maintenance in the lib.
_gd_mt="$(head -c 12 /var/lib/takguard/maintenance 2>/dev/null | tr -cd '0-9')"
[ -n "$_gd_mt" ] && [ "${#_gd_mt}" -le 10 ] && [ "$(date +%s)" -lt "$_gd_mt" ] 2>/dev/null && [ "$_gd_mt" -le $(( $(date +%s) + 262800 )) ] && exit 0
# Guard Dog TAK Session Visibility Watch — v10.1.46 (W2)
#
# Detects clients that are CONNECTED BUT NOT ACCOUNTED FOR, and emails the
# operator. It never kills a socket and never restarts anything.
#
# WHY THIS EXISTS
# ---------------
# On 2026-08-21 a production public-safety deployment (~800 users) ran for an
# unknown length of time with clients showing `__ANON__` instead of channels
# after a reboot. Radios were green. Nothing logged it, nothing alerted, no card
# showed it. It surfaced only because an operator happened to open the client
# dashboard. That invisibility — not the fault itself — is what made the
# incident expensive.
#
# Two symptoms, both read-only checks:
#   1. SOCKET WITHOUT SUBSCRIPTION — an external peer is established on 8089 but
#      the api JVM lists fewer subscriptions than there are such peers. That is
#      the 10.1.44 pre-API race: traffic flows, the client is invisible forever.
#   2. GROUPLESS SUBSCRIPTION — a subscription whose only group is __ANON__.
#      That is the null-user/LDAP-down case: connected, authenticated to nothing,
#      routed nothing.
#   3. CONNECTION STORM (v10.1.47 W2) — one DEVICE holding hundreds or thousands
#      of concurrent connections. Field report 2026-08-24: ~3000 TLS connections
#      from a single EUD running a beta WinTAK tracker. Nothing detected it.
#
# WHY IT ONLY DETECTS
# -------------------
# The kill path lives in tak-post-start.sh, bounded to boot. A watcher that
# disconnects live clients on a wrong predicate is how you drop healthy users at
# 3am. Detection must prove the predicate in the field for at least one release
# before anything here is allowed to act. DO NOT ADD `ss -K` TO THIS SCRIPT.
#
# NON-ROOT-COMMANDS: ss, openssl, curl (logged for the v10.0.5 sudoers allowlist).

SERVER_IDENTIFIER=$(cat /opt/tak-guarddog/server_identifier 2>/dev/null || echo "$(hostname)")
STATE_DIR="/var/lib/takguard"
LOGDIR="/var/log/takguard"
LOGFILE="$LOGDIR/session.log"
FAIL_FILE="$STATE_DIR/session.failcount"
COOLDOWN_FILE="$STATE_DIR/session.last_alert"
STATE_FILE="$STATE_DIR/session.state"             # what is being reported (back-off resets when it changes)
STATE_SINCE_FILE="$STATE_DIR/session.state_since" # epoch that same state began
SEEN_FILE="$STATE_DIR/session.leftovers_seen"     # ops #1826: leftover entries already mailed: "entry first_seen last_seen"

PORT=8089
API_URL="https://127.0.0.1:8443/Marti/api/subscriptions/all?page=1&limit=1000"
ADMIN_P12="/opt/tak/certs/files/admin.p12"
# The cert password is read at RUNTIME from guarddog.conf (mode 600), never baked
# into this file at deploy time. Every script under /opt/tak-guarddog is written
# 0755, so a substituted cert-password placeholder would put the TAK admin cert
# password in a world-readable file. guarddog.conf already carries it for
# tak-metrics-collector.py.
# (Deliberately no cert-password placeholder token anywhere in this script — the
# deploy substitution is a blind string replace and would rewrite even a comment.)
GD_CONF="/opt/tak-guarddog/guarddog.conf"
# Shared with tak-metrics-collector.py — reuse its extraction when it is present
# rather than re-decrypting the p12 every five minutes.
SHARED_PEM="/opt/tak-guarddog/_marti_admin.pem"
SHARED_KEY="/opt/tak-guarddog/_marti_admin.key"
OWN_PEM="/opt/tak-guarddog/_sessionwatch.pem"
OWN_KEY="/opt/tak-guarddog/_sessionwatch.key"

# ── Fleet constants (no per-box tuning, no operator overrides) ──
MIN_UPTIME_SECS=1200     # 20 min — matches the timer's OnBootSec
STARTUP_GRACE=600        # TAK needs ~5-7 min to finish starting
CONSEC_REQUIRED=3        # 3 consecutive runs (15 min) before anyone is emailed
COOLDOWN_SECS=3600       # one alert per hour at most...
DAILY_AFTER_SECS=86400   # ...and one per day once the same state has lasted this long (ops #486)

# ── W2 connection-storm thresholds (v10.1.47) ──
# Provenance, stated plainly because it is not symmetrical: the FLOOR is ours and
# measured; the CEILING is a single field report.
#   Floor  - Guard Dog's metrics collector has recorded conn_count on :8089 every
#            30s since v0.9.47. Pulled 2026-08-24: 80,663 samples over 7 days on
#            four boxes. Fleet-wide ceiling 9 TOTAL concurrent connections per box.
#            Per real device, measured from the subscriptions API: 1.
#   Ceiling- one operator field report of ~3000 connections from one device.
# The two ends are three orders of magnitude apart, so any threshold in the wide
# middle cannot fire on a healthy device and cannot miss that storm. These are NOT
# tuned against a storm we instrumented; nobody should read them as precise.
STORM_UID_SUBS=50        # one non-empty clientUid holding >= this many subscriptions
STORM_IP_SOCKETS=100     # one external peer IP holding >= this many sockets on 8089
STORM_IP_RATIO=25        # ...AND that many sockets per distinct uid behind that IP.
                         # A NAT'd agency is 3000 sockets / 400 uids = 7.5 and must
                         # never alert; one storming device is 3000 / 1 = 3000.

# Our own containers and the console's loopback Marti calls are NOT EUDs; they
# are excluded from the socket count so they can never manufacture an alert.
# (Same nets the client gate permits — see tak-client-gate.sh.)
LOCAL_PEER_RE='^(127\.|::1|172\.(1[6-9]|2[0-9]|3[01])\.)'

mkdir -p "$STATE_DIR" "$LOGDIR" 2>/dev/null

_log()  { echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') | $1" >> "$LOGFILE"; }
# gd_is_container and gd_tak_expected_java (the 5.9 closed-row filter below asks them) live here. Without
# this line the filter never switched on, on a real box (10.5.0 T8, seen on a 5.9 Rocky box).
source /opt/tak-guarddog/_gd-tak-lib.sh 2>/dev/null || true
type gd_tak_managed_externally >/dev/null 2>&1 && gd_tak_managed_externally tak-session-watch && exit 0
# ops #1999: a clean check keeps the leftover memory ($SEEN_FILE). One clean read (a ghost row the
# API lists badly for a moment) used to erase it, and the same entry then mailed again as news, over
# and over (test8, Dec 6 to 9). An entry is forgotten when TAK restarts or after a day unseen (above).
_quiet_exit() { echo 0 > "$FAIL_FILE"; rm -f "$STATE_FILE" "$STATE_SINCE_FILE"; exit 0; }

_cleanup() { rm -f "$OWN_PEM" "$OWN_KEY"; }
trap _cleanup EXIT

# ── Preconditions: never evaluate a box that is still coming up ──
UPTIME_SECS=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
[ "$UPTIME_SECS" -lt "$MIN_UPTIME_SECS" ] && exit 0

_tak_mono=$(systemctl show takserver --property=ActiveEnterTimestampMonotonic --value 2>/dev/null || echo "")
TAK_START=0     # epoch TAK Server last started (0 = unknown); TAK numbers its entries again after a restart
if [ -n "$_tak_mono" ] && [ "$_tak_mono" != "0" ]; then
  _tak_age=$(( UPTIME_SECS - _tak_mono / 1000000 ))
  case "$_tak_age" in -*|'') ;; *) TAK_START=$(( $(date +%s) - _tak_age )) ;; esac
  [ "$_tak_age" -ge 0 ] && [ "$_tak_age" -lt "$STARTUP_GRACE" ] && exit 0
fi

command -v ss >/dev/null 2>&1 || exit 0
command -v python3 >/dev/null 2>&1 || exit 0
ss -ltn "sport = :$PORT" 2>/dev/null | grep -q LISTEN || exit 0

# ── 1. External established peers on 8089 ──
# Collected once, used twice: the total (invisible-client check) and the per-IP
# breakdown (storm check). Peer IPs are taken from the socket table rather than
# from the subscriptions API on purpose — a storming client can hold sockets that
# never became subscriptions, and that is precisely the case worth seeing.
PEER_IPS=$(ss -tn state established "( sport = :$PORT )" 2>/dev/null \
  | tail -n +2 | awk '{print $4}' | sed 's/:[0-9]*$//' \
  | grep -Ev "$LOCAL_PEER_RE" || true)
EXTERNAL=$(printf '%s\n' "$PEER_IPS" | grep -c . || true)
EXTERNAL=${EXTERNAL:-0}
# GH #634: the same peers WITH their source port. A subscription whose ip:port is not in this
# list has no open socket any more (a leftover TAK kept after the client's connection closed).
PEER_ADDRS=$(ss -tn state established "( sport = :$PORT )" 2>/dev/null \
  | tail -n +2 | awk '{print $4}' \
  | grep -Ev "$LOCAL_PEER_RE" || true)

# ops #1826: leftover entries this box already mailed about. An entry TAK keeps after its client's
# connection closed does not clear until TAK restarts, so one mail per entry is enough. Forget an entry
# when TAK has restarted since (TAK numbers entries again) or it has not been seen for a day.
SEEN_NOW=$(date +%s)
SEEN_LEFT=""
if [ -f "$SEEN_FILE" ]; then
  awk -v now="$SEEN_NOW" -v ts="$TAK_START" \
    '$2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $2 >= ts && $3 >= now - 86400 {print $1, $2, $3}' \
    "$SEEN_FILE" > "$SEEN_FILE.new" 2>/dev/null && mv -f "$SEEN_FILE.new" "$SEEN_FILE"
  SEEN_LEFT=$(awk '{print $1}' "$SEEN_FILE" 2>/dev/null | tr '\n' ' ')
fi
_seen_has() { [ -f "$SEEN_FILE" ] && awk -v i="$1" '$1==i{f=1} END{exit !f}' "$SEEN_FILE"; }
_seen_note() {   # record (or refresh) the entries in $LEFTOVERS; $1 = "new" also adds the ones not seen yet
  local _id _ids
  IFS=',' read -r -a _ids <<< "$LEFTOVERS"
  for _id in "${_ids[@]}"; do
    [ -z "$_id" ] || [ "$_id" = "-" ] && continue
    if _seen_has "$_id"; then
      awk -v i="$_id" -v n="$SEEN_NOW" '$1==i{$3=n} {print $1, $2, $3}' "$SEEN_FILE" > "$SEEN_FILE.new" && mv -f "$SEEN_FILE.new" "$SEEN_FILE"
    elif [ "$1" = "new" ]; then
      echo "$_id $SEEN_NOW $SEEN_NOW" >> "$SEEN_FILE"
    fi
  done
}

# ── 2. Subscriptions the api JVM knows about ──
_admin_cert() {
  if [ -s "$SHARED_PEM" ] && [ -s "$SHARED_KEY" ]; then
    PEM="$SHARED_PEM"; KEY="$SHARED_KEY"; return 0
  fi
  [ -f "$ADMIN_P12" ] || return 1
  local _p
  _p=$(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1])).get("tak_cert_pass") or "")
except Exception: print("")' "$GD_CONF" 2>/dev/null)
  [ -z "$_p" ] && _p="atakatak"          # TAK's default when no password is set
  # umask BEFORE the redirect: the private key must never exist, even for an
  # instant, at the default 0644. chmod after the fact is a window, not a fix.
  local _um; _um=$(umask); umask 077
  # env: not pass: — an argv password is world-readable in /proc/PID/cmdline for
  # the life of the process. TAK emits RC2-40-CBC, so OpenSSL 3 needs -legacy.
  GD_CERT_PASS="$_p" openssl pkcs12 -in "$ADMIN_P12" -passin env:GD_CERT_PASS -clcerts -nokeys -legacy 2>/dev/null > "$OWN_PEM"
  GD_CERT_PASS="$_p" openssl pkcs12 -in "$ADMIN_P12" -passin env:GD_CERT_PASS -nocerts -nodes  -legacy 2>/dev/null > "$OWN_KEY"
  umask "$_um"
  [ -s "$OWN_PEM" ] && [ -s "$OWN_KEY" ] || return 1
  PEM="$OWN_PEM"; KEY="$OWN_KEY"; return 0
}

_admin_cert || { _log "SKIP | no usable admin cert — cannot query subscriptions"; exit 0; }

_subs_get() {   # sets SUBS_JSON (body) and SUBS_CODE (HTTP status, 000 = no answer)
  local _r
  _r=$(curl -sk --max-time 15 --cert "$PEM" --key "$KEY" -w '\n__HTTP:%{http_code}' "$1" 2>/dev/null)
  SUBS_CODE=${_r##*__HTTP:}
  SUBS_JSON=${_r%__HTTP:*}
}
_subs_get "$API_URL"
# NOTE: this API is PAGINATED and `page` is 1-INDEXED — page=0 returns zero rows.
# If the paginated form yields nothing, retry unparameterized before concluding
# anything: an empty result must never be read as "every client vanished".
if [ -z "$SUBS_JSON" ] || ! echo "$SUBS_JSON" | grep -q '"data"'; then
  _subs_get "https://127.0.0.1:8443/Marti/api/subscriptions/all"
fi
# ops #184: TAK ANSWERING with a server error is not "no data". test12 2026-10-22: a client
# that reconnected while the LDAP outpost was being recreated left a ghost subscription
# (added and removed in the same 200 ms, still listed, refuses deletion) and from then on
# every read of this list was HTTP 500 (StringIndexOutOfBounds in
# RemoteUtil.getGroupsForBitVectorString). This check logged SKIP every 5 min, so nothing
# was ever said, while the Client Dashboard and the console's own client heal were just as
# blind. A 5xx counts as a failing check (3 in a row before anyone is emailed, like the
# rest). A timeout or no answer (000) is still a SKIP: a busy TAK is not a broken list.
API_BROKEN=0
if [ -z "$SUBS_JSON" ] || ! echo "$SUBS_JSON" | grep -q '"data"'; then
  case "$SUBS_CODE" in
    5[0-9][0-9]) API_BROKEN=1 ;;
    *) _log "SKIP | subscriptions API returned no usable data (HTTP $SUBS_CODE) — not evaluating"
       exit 0 ;;
  esac
  SUBS_JSON='{"data": []}'   # nothing to count; the parse below then reports zeros
fi

# Parse the subscription payload: channel health (W2 of 10.1.46) plus the
# per-device connection counts (W2 of 10.1.47).
#
# SCHEMA IS NOW PINNED (v10.1.47 W4). 10.1.46 shipped a schema-TOLERANT parser
# because the key carrying groups was not pinned in any TAK doc we had; it
# happened to be correct by stringifying whatever it found. Live data from the
# fleet settled it:
#   groups = [ {name, direction, created, type, bitpos, active}, ... ]
# so read g["name"]. Each channel appears TWICE (direction IN and OUT), which is
# why names are de-duplicated before deciding a subscription is groupless.
# The UNKNOWN counter is kept: a record that does not match the pinned shape is
# counted as unknown, never as groupless. An alert must never rest on a guess.
#
# Two traps the live data confirmed, both of which a naive counter walks into:
#   - clientUid is EMPTY on most subscriptions (9 of 10 on test12: admin, feeds,
#     container connections). Counting empty uids buckets unrelated rows together
#     and alerts on a healthy box on day one. Empty uids are excluded outright.
#   - username is NOT device identity. admin legitimately holds 6 subscriptions,
#     and one cert used across ATAK/WinTAK/iTAK/TAK Aware is expected and normal.
#     Never key the storm check on username.
# v10.1.64 W2: a SERVICE subscription is not a client "connected to nothing".
# TAK Video Restreamer connects as a server-side subscription with no channel and has no
# TAK Portal account, so it can never be given one — the condition is not actionable and
# never will be. Reported by John Stefanini 2026-09-10, who isolated it himself: stopping
# the restreamer took groupless 1 -> 0.
# "Connected to nothing" is a statement about a USER'S DEVICE seeing no traffic. A service
# that deliberately carries no channel is a different thing and must not inflate that
# number. Device identity is already read here (takClient / takVersion); their ABSENCE is
# the signal. Counted separately and reported, never silently dropped — if the
# classification is ever wrong, the log shows it.
#
# ops #628: some fields below come from text a TAK client sends (clientUid, takClient,
# takVersion), and `read` splits the line on whitespace. So text fields are cut to one
# plain word and numbers are printed as int, and the shell checks both again after the
# read and fails closed. Client text must never reach $(( )) or a test.
# 10.5.0 T8: TAK Server 5.9 keeps the subscription row of a CLOSED connection and still lists it in
# /Marti/api/subscriptions/all (HTTP 200; 5.8 answered 500). Measured on a 5.9 box after 300 short
# connections: the closed ones stay listed with groups [] and a clientUid, and none has a socket.
# They would read as "groupless" devices, inflate the subscription count (hiding a real invisible
# client) and pile up under one clientUid (a false connection storm). On a NATIVE 5.9 box a row of a
# non-local peer whose ip:port is not in the socket table is not a live connection: it is left out of
# every count below and only counted as stale_rows. 5.8 and older, and Docker TAK (ss then shows the
# NAT'd addresses), keep exactly what they had.
DEAD_NOISE=0
if ! gd_is_container 2>/dev/null && type gd_tak_expected_java >/dev/null 2>&1 \
   && [ "$(gd_tak_expected_java 2>/dev/null)" = "25" ]; then
  DEAD_NOISE=1
fi
read -r SUBS GROUPLESS SERVICE UNKNOWN TOPUID TOPUIDN TOPCLIENT TOPVER TOPIP TOPIPSOCK TOPIPUIDS GLNAMED GLLEFT LEFTOVERS GLDEVS KEYS DEADROWS <<EOF
$(printf '%s' "$SUBS_JSON" | PEER_IPS="$PEER_IPS" PEER_ADDRS="$PEER_ADDRS" SEEN_LEFT="$SEEN_LEFT" DEAD_NOISE="$DEAD_NOISE" python3 -c '
import json, os, re, sys, collections
_UNSAFE = re.compile(r"[^A-Za-z0-9._:-]")
def safe(x, n):           # one shell word, never anything bash can expand
    return _UNSAFE.sub("-", str(x))[:n] or "-"
def out(*a): print(" ".join(str(x) for x in a))
try:
    rows = json.load(sys.stdin).get("data") or []
except Exception:
    out("ERR",0,0,0,"-",0,"-","-","-",0,0,0,0,"-","-","-"); sys.exit(0)
if not isinstance(rows, list):
    out("ERR",0,0,0,"-",0,"-","-","-",0,0,0,0,"-","-","-"); sys.exit(0)

groupless = service = unknown = 0
keys = set()
uid_subs = collections.Counter()        # non-empty clientUid -> subscriptions
ip_uids  = collections.defaultdict(set) # peer ip -> distinct non-empty uids
uid_meta = {}                           # uid -> (takClient, takVersion)

# GH #634: leftover subscriptions. TAK can keep a subscription after its client connection closed
# (field 2026-11-22: tls:412, no groups, user name set, silent 89 min, its source port absent from
# ss; the same device had a live subscription with 4 groups). The console automatic drop only
# touches connections TAK gave NO user name, so this one never clears by itself.
LEFT_SILENT_MS = 300000                 # silent 5+ min: a connection newer than the ss read can never be
# ops #1999: socket proof needs a live client that holds channels. A box with nobody connected can never
# give it, so an entry silent for days with no open socket was mailed as a "real" client, hourly. Silent
# this long with no matching socket is a leftover without proof: a connected client is never quiet a day.
LEFT_STALE_MS = 86400000
def _norm_host(h):
    h = str(h).strip().strip("[]").lower()
    return h[7:] if h.startswith("::ffff:") else h
peer_addrs = set()
for a in (os.environ.get("PEER_ADDRS") or "").split():
    host, _, port = a.rpartition(":")
    if host and port.isdigit():
        peer_addrs.add(_norm_host(host) + ":" + port)
LOCAL_PEER = re.compile(r"^(127\.|::1$|172\.(1[6-9]|2[0-9]|3[01])\.)")
def row_addr(r):
    ip, port = _norm_host(r.get("ipAddress") or ""), str(r.get("port") or "").strip()
    return ip + ":" + port if ip and port.isdigit() else ""
def row_is_local(r):    # our own containers and loopback: ss on the host does not show them as peers
    return bool(LOCAL_PEER.match(_norm_host(r.get("ipAddress") or "")))
sock_proven = False    # ss and the API agree on at least one channel-holding client: the match works here
gl_named = 0           # channel-less device rows TAK knows by user name or DN
left = []              # ...of which the socket is gone and the row is silent: leftovers
left_stale = []        # ...of which silent a day or more: leftovers even without socket proof (ops #1999)
seen_left = set((os.environ.get("SEEN_LEFT") or "").split())   # ops #1826: entries already mailed as leftovers
left_sticky = []       # ...an entry already mailed as a leftover that still has no socket stays one
gl_devs = []           # every channel-less device row: (entry, device id, client, version, silent ms)

dead_noise = os.environ.get("DEAD_NOISE") == "1"
dead = 0               # 10.5.0 T8: rows of closed connections (5.9 keeps listing them)

for r in rows:
    if not isinstance(r, dict):
        unknown += 1; continue
    if (dead_noise and str(r.get("subscriptionUid") or "").startswith(("tls:", "ssl:"))
            and not row_is_local(r) and row_addr(r) and row_addr(r) not in peer_addrs):
        dead += 1
        continue
    keys.update(r.keys())

    g = r.get("groups")
    if isinstance(g, list):
        names = {x.get("name") for x in g
                 if isinstance(x, dict) and isinstance(x.get("name"), str)}
        if not names and g:
            unknown += 1          # a list, but not the pinned shape
        elif not [n for n in names if "__ANON__" not in n]:
            # No channel. Is this a user device, or a server-side service?
            #
            # FAIL SAFE TOWARDS ALERTING. Getting this wrong in the quiet direction is worse
            # than the bug being fixed: a real device on no channel that we file as "service"
            # is an alert silently withheld from someone whose clients are transmitting to
            # nobody. So a row is only a service when it carries NO device identity at all.
            #
            # clientUid is the load-bearing test, not takClient. This script already pins
            # "empty uid is never device identity" from live fleet data (v10.1.47 W4), and a
            # sample taken 2026-09-10 showed every non-EUD subscription on a live box with an
            # EMPTY uid and no takClient — while we have no sample of a real EUD to prove
            # takClient is always populated on one. Requiring BOTH to be absent means a device
            # that reports a uid but omits takClient still alerts.
            #
            # Deliberately NOT keyed on a name or uid allowlist — that would fix one product
            # and break for the next thing that connects the same way.
            _uid  = str(r.get("clientUid") or "").strip()
            _meta = str(r.get("takClient") or "").strip() or str(r.get("takVersion") or "").strip()
            if not _uid and not _meta:
                service += 1      # server-side service with no channel: expected, not a fault
            else:
                groupless += 1    # anything with device identity: the thing worth alerting on
                # ops #1052: name the device behind the row so the operator can find it. Device id,
                # client name and version, and silence only: never callsign, user name or DN.
                try:
                    _sil = int(r.get("lastReportDiffMilliseconds"))
                except (TypeError, ValueError):
                    _sil = -1
                gl_devs.append((str(r.get("subscriptionUid") or ""), _uid,
                                str(r.get("takClient") or "").strip(), str(r.get("takVersion") or "").strip(), _sil))
                if str(r.get("username") or "").strip() or str(r.get("dn") or "").strip():
                    gl_named += 1
                    sid = str(r.get("subscriptionUid") or "")
                    try:
                        silent = int(r.get("lastReportDiffMilliseconds"))
                    except (TypeError, ValueError):
                        silent = -1     # no number: never call it silent
                    a = row_addr(r)
                    if (sid.startswith(("tls:", "ssl:")) and a and not row_is_local(r)
                            and a not in peer_addrs):
                        if silent >= LEFT_SILENT_MS:
                            left.append(sid)
                            if silent >= LEFT_STALE_MS:
                                left_stale.append(sid)
                        elif sid in seen_left:
                            left_sticky.append(sid)
    else:
        unknown += 1              # not the pinned shape at all
    if isinstance(g, list) and any(isinstance(x, dict) and x.get("name") and "__ANON__" not in str(x.get("name")) for x in g):
        if str(r.get("subscriptionUid") or "").startswith(("tls:", "ssl:")) and row_addr(r) in peer_addrs:
            sock_proven = True

    uid = str(r.get("clientUid") or "").strip()
    if uid:                       # empty uid is never device identity
        uid_subs[uid] += 1
        ip = str(r.get("ipAddress") or "").strip()
        if ip:
            ip_uids[ip].add(uid)
        if uid not in uid_meta:
            # A blank takVersion used to raise here and blind the whole check (SKIP).
            uid_meta[uid] = (str(r.get("takClient") or "-").replace(" ", "_") or "-",
                             (str(r.get("takVersion") or "-").split() or ["-"])[0])

top_uid, top_n = ("-", 0)
if uid_subs:
    top_uid, top_n = uid_subs.most_common(1)[0]
tc, tv = uid_meta.get(top_uid, ("-", "-"))

# Socket counts come from ss (passed in), uid distinctness from the API above.
sock = collections.Counter()
for line in (os.environ.get("PEER_IPS") or "").split():
    if line.strip():
        sock[line.strip()] += 1
top_ip, top_sock, top_ipuids = ("-", 0, 0)
if sock:
    top_ip, top_sock = sock.most_common(1)[0]
    top_ipuids = len(ip_uids.get(top_ip, ()))

# Only believe "no socket" when the same match finds a socket for a client that holds channels
# (a Docker TAK behind a NAT or proxy shows other addresses in ss, and then nothing matches).
if not sock_proven:
    left = [x for x in left if x in seen_left or x in left_stale]   # ops #1826: without a socket proof only an entry mailed before stays; ops #1999: or one silent a day
left = left + [x for x in left_sticky if x not in left]
left.sort(key=lambda x: (len(x), x))
# ops #1052: one text entry per channel-less device row, longest-silent first, at most 5:
# entry+device+client+version+minutes silent+L (a leftover) or -. "+" never occurs inside a field
# (safe() maps it to "-"), so the shell can split on it. Text fields come from the client.
gl_devs.sort(key=lambda d: -d[4])
def dev_entry(d):
    mins = str(d[4] // 60000) if d[4] >= 0 else "?"
    return "+".join([safe(d[0], 24), safe(d[1], 48), safe(d[2].replace(" ", "_"), 24),
                     safe(d[3].split()[0] if d[3].split() else "", 24), mins, "L" if d[0] in left else "-"])
gl_dev_txt = ",".join(dev_entry(d) for d in gl_devs[:5]) or "-"
out(int(len(rows)) - int(dead), int(groupless), int(service), int(unknown),
    safe(top_uid, 64), int(top_n), safe(tc, 24), safe(tv, 24),
    safe(top_ip.strip("[]"), 64), int(top_sock), int(top_ipuids),
    int(gl_named), int(len(left)), ",".join(safe(x, 24) for x in left[:5]) or "-", gl_dev_txt,
    ",".join(safe(k, 64) for k in sorted(keys, key=str)) or "-", int(dead))
' 2>/dev/null)
EOF
[ -z "$SUBS" ] && SUBS=ERR
if [ "$SUBS" = "ERR" ]; then
  _log "SKIP | could not parse subscriptions payload"
  exit 0
fi
# ops #628: never trust the split. Every count must be digits only before it reaches
# $(( )) or a test; anything else fails closed. Text fields go into the log and the
# email only, and must be one plain word. Only the field NAME is logged, never the value.
DEADROWS=${DEADROWS:-0}      # 10.5.0 T8: a helper from before this field prints none
for _v in SUBS GROUPLESS SERVICE UNKNOWN TOPUIDN TOPIPSOCK TOPIPUIDS GLNAMED GLLEFT DEADROWS; do
  case "${!_v}" in
    ''|*[!0-9]*) _log "SKIP | subscriptions helper gave a non-number for $_v — not evaluating"; exit 0 ;;
  esac
done
for _v in TOPUID TOPCLIENT TOPVER TOPIP LEFTOVERS KEYS; do
  case "${!_v}" in
    ''|*[!A-Za-z0-9._:,-]*) printf -v "$_v" '%s' '-' ;;
  esac
done
# ops #1052: the device list also holds "+" between its fields and "?" for an unknown silence.
case "$GLDEVS" in
  ''|*[!A-Za-z0-9._:,+?-]*) GLDEVS='-' ;;
esac
case "$EXTERNAL" in ''|*[!0-9]*) EXTERNAL=0 ;; esac

# Record the schema once so a future release can stop guessing at the group key.
if [ ! -f "$STATE_DIR/session.schema" ] && [ "$KEYS" != "-" ]; then
  echo "$KEYS" > "$STATE_DIR/session.schema"
  _log "INFO | subscription record keys: $KEYS"
fi

INVISIBLE=$(( EXTERNAL - SUBS ))
[ "$INVISIBLE" -lt 0 ] && INVISIBLE=0
[ "$API_BROKEN" -eq 1 ] && INVISIBLE=0   # no list to compare the sockets with

# ── W2 (v10.1.47): connection storms ──
# Two independent predicates. The uid one is the primary signal — it is device
# identity straight from TAK. The IP one is the backstop for a client storming
# without ever registering subscriptions, and it is ratio-qualified so a NAT'd
# agency behind one public address can never look like one storming device.
STORM_UID=0
STORM_IP=0
[ "${TOPUIDN:-0}" -ge "$STORM_UID_SUBS" ] && STORM_UID=1
if [ "${TOPIPSOCK:-0}" -ge "$STORM_IP_SOCKETS" ]; then
  _d=${TOPIPUIDS:-0}; [ "$_d" -lt 1 ] && _d=1
  [ $(( TOPIPSOCK / _d )) -ge "$STORM_IP_RATIO" ] && STORM_IP=1
fi

if [ "$API_BROKEN" -eq 1 ]; then
  _log "CHECK | subscriptions API BROKEN (HTTP $SUBS_CODE on every read) external_sockets=$EXTERNAL"
else
  _log "CHECK | external_sockets=$EXTERNAL subscriptions=$SUBS groupless=$GROUPLESS service=$SERVICE unknown_schema=$UNKNOWN invisible=$INVISIBLE top_uid=$TOPUID/$TOPUIDN top_ip=$TOPIP/$TOPIPSOCK sockets/$TOPIPUIDS uids storm_uid=$STORM_UID storm_ip=$STORM_IP groupless_named=$GLNAMED leftover=$GLLEFT$([ "$DEAD_NOISE" = 1 ] && echo " stale_rows=$DEADROWS")"
fi

# ── 3. Verdict ──
if [ "$INVISIBLE" -eq 0 ] && [ "$GROUPLESS" -eq 0 ] \
   && [ "$STORM_UID" -eq 0 ] && [ "$STORM_IP" -eq 0 ] && [ "$API_BROKEN" -eq 0 ]; then
  _quiet_exit
fi

# ── ops #1826: a leftover entry is mailed ONCE ──
# A leftover is a TAK entry whose client connection is gone. TAK keeps it until TAK Server restarts,
# nothing is connected on it, and the console cannot drop it. test8, Dec 5: the same mail came every
# hour for a leftover nobody could clear (tls:2191, silent 203 min). So when the ONLY thing wrong is
# leftover entries we have already mailed about, say nothing. A new entry, a client that really has no
# channel, an invisible client, a storm or an unreadable list is a different problem and mails as before
# (hourly for a day, then daily). Only the first 5 entries are named (like the mail), so a 6th new
# entry on top of 5 known ones is not told apart.
LEFT_NEW=0
IFS=',' read -r -a _lids <<< "$LEFTOVERS"
for _lid in "${_lids[@]}"; do
  [ -z "$_lid" ] || [ "$_lid" = "-" ] && continue
  _seen_has "$_lid" || LEFT_NEW=$((LEFT_NEW + 1))
done
LEFT_ONLY=0
if [ "$GROUPLESS" -gt 0 ] && [ "$GLLEFT" -ge "$GROUPLESS" ] && [ "$INVISIBLE" -eq 0 ] \
   && [ "$STORM_UID" -eq 0 ] && [ "$STORM_IP" -eq 0 ] && [ "$API_BROKEN" -eq 0 ]; then
  LEFT_ONLY=1
fi
if [ "$LEFT_ONLY" -eq 1 ] && [ "$LEFT_NEW" -eq 0 ]; then
  _seen_note refresh
  _log "INFO | only leftover entries ($LEFTOVERS), already mailed once — no new mail"
  echo 0 > "$FAIL_FILE"
  exit 0
fi

# ── Storm cap (ops #486): hourly for the first 24 h of the SAME state, daily after ──
# Same shape as tak-remotedb-watch.sh. "State" is which kinds of problem are present, not
# their counts, so a client count moving by one doesn't restart the clock. test8 got ~15
# identical emails in a day and a half from one client with no channel, because the hourly
# cooldown never backed off. A new state (or the box going healthy) starts over and alerts
# promptly.
NOW=$(date +%s)
STATE_KEY="api_broken=$API_BROKEN invisible=$([ "$INVISIBLE" -gt 0 ] && echo 1 || echo 0) groupless=$([ "$GROUPLESS" -gt 0 ] && echo 1 || echo 0) leftover=$([ "$GLLEFT" -gt 0 ] && echo 1 || echo 0) real=$([ "$GROUPLESS" -gt "$GLLEFT" ] && echo 1 || echo 0) storm_uid=$STORM_UID storm_ip=$STORM_IP"
PREV_KEY=""; [ -f "$STATE_FILE" ] && PREV_KEY=$(cat "$STATE_FILE" 2>/dev/null)
# ops #1148: the leftover flag comes and goes by itself (it needs a matching-socket proof and 5 min of
# silence, and the same device's entry can drop out of both for a check or two). test8, Nov 23-24:
# every flip restarted the 24 h clock and mailed at once, 11 mails in a row. Once a leftover has been
# seen in this state, keep it in the key until the box is healthy again. Going from "not a leftover"
# TO a leftover still restarts the clock, because the advice in the email changes.
if [ "$STATE_KEY" != "$PREV_KEY" ] && [ "${STATE_KEY/leftover=0/leftover=1}" = "$PREV_KEY" ]; then
  STATE_KEY="$PREV_KEY"
fi
if [ "$STATE_KEY" != "$PREV_KEY" ]; then
  echo "$STATE_KEY" > "$STATE_FILE"
  echo "$NOW" > "$STATE_SINCE_FILE"
  rm -f "$COOLDOWN_FILE"
fi
STATE_SINCE=$NOW; [ -f "$STATE_SINCE_FILE" ] && STATE_SINCE=$(cat "$STATE_SINCE_FILE" 2>/dev/null || echo "$NOW")
case "$STATE_SINCE" in ''|*[!0-9]*) STATE_SINCE=$NOW ;; esac
STATE_AGE=$((NOW - STATE_SINCE))
[ "$STATE_AGE" -lt 0 ] && STATE_AGE=0
ALERT_EVERY=$COOLDOWN_SECS
[ "$STATE_AGE" -ge "$DAILY_AFTER_SECS" ] && ALERT_EVERY=$DAILY_AFTER_SECS
# ops #1826: a leftover entry nobody was told about is news, even inside a long-running state; at most hourly.
[ "$LEFT_NEW" -gt 0 ] && ALERT_EVERY=$COOLDOWN_SECS

FAILS=0
[ -f "$FAIL_FILE" ] && FAILS=$(cat "$FAIL_FILE" 2>/dev/null || echo 0)
FAILS=$((FAILS + 1))
echo "$FAILS" > "$FAIL_FILE"
[ "$FAILS" -lt "$CONSEC_REQUIRED" ] && exit 0

LAST=0
[ -f "$COOLDOWN_FILE" ] && LAST=$(cat "$COOLDOWN_FILE" 2>/dev/null || echo 0)
if [ $((NOW - LAST)) -lt "$ALERT_EVERY" ]; then
  exit 0
fi
echo "$NOW" > "$COOLDOWN_FILE"

if [ "$STATE_AGE" -ge 86400 ]; then
  LASTED="$((STATE_AGE / 86400)) d $(((STATE_AGE % 86400) / 3600)) h"
elif [ "$STATE_AGE" -ge 3600 ]; then
  LASTED="$((STATE_AGE / 3600)) h $(((STATE_AGE % 3600) / 60)) min"
else
  LASTED="$((STATE_AGE / 60)) min"
fi
if [ "$LEFT_ONLY" -eq 1 ]; then
  REPEAT_NOTE="This is the only report for these entries. It comes again only if a new entry appears or another client has a problem."
elif [ "$ALERT_EVERY" -ge "$DAILY_AFTER_SECS" ]; then
  REPEAT_NOTE="Same state for over a day, so this report now repeats once a day. It goes back to hourly if the state changes."
else
  REPEAT_NOTE="This report repeats hourly for the first day of the same state, then daily."
fi

TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

# v10.1.47 W3: the remedy is per-symptom. 10.1.46 told every reader to restart
# TAK Server. That is right for an INVISIBLE client and wrong for an account that
# has no channel assigned — no number of restarts gives an account a channel, and
# pointing a customer at the wrong remedy costs them a reboot and their trust.
# It is also wrong for a storm, where the correct action is to look at the client.
SUBJ="TAK client visibility alert on $SERVER_IDENTIFIER"
if [ "$STORM_UID" -eq 1 ] || [ "$STORM_IP" -eq 1 ]; then
  if [ "$INVISIBLE" -eq 0 ] && [ "$GROUPLESS" -eq 0 ]; then
    SUBJ="TAK connection storm on $SERVER_IDENTIFIER"
  else
    SUBJ="TAK client visibility alert + connection storm on $SERVER_IDENTIFIER"
  fi
fi

[ "$API_BROKEN" -eq 1 ] && SUBJ="TAK client list unreadable on $SERVER_IDENTIFIER"

FINDINGS=""
ACTIONS=""

if [ "$API_BROKEN" -eq 1 ]; then
  FINDINGS="$FINDINGS
- TAK Server's client list FAILS: every read of /Marti/api/subscriptions/all
  answers HTTP $SUBS_CODE. The Client Dashboard can't show who is connected,
  and nobody can check whether clients have their channels (__ANON__), the
  console's automatic reconnect of such clients included.
  Seen when a client reconnected during an LDAP outage (a console update, an
  Authentik reconfigure or restart) and TAK kept a broken leftover of that
  connection.
  (external clients connected on $PORT: $EXTERNAL)"
  ACTIONS="$ACTIONS
- For the unreadable client list: restart TAK Server from the console
  (TAK Server -> Restart). Clients reconnect on their own and are looked up
  again. Nothing else clears the broken entry."
fi

if [ "$INVISIBLE" -gt 0 ]; then
  FINDINGS="$FINDINGS
- INVISIBLE clients: $INVISIBLE
  Connected on TCP $PORT and passing traffic, but absent from the 8446 client
  dashboard and they never will appear. They connected while TAK's api JVM was
  still starting. They do not self-correct.
  (external clients connected: $EXTERNAL / subscriptions the API reports: $SUBS)"
  ACTIONS="$ACTIONS
- For the INVISIBLE clients: restart TAK Server from the console
  (TAK Server -> Restart). They reconnect into a ready server on their own and
  reappear with their real channels. If this recurs on every boot, check the boot
  client gate is engaging:  journalctl -t takguard-boot -b | grep 'client gate'"
fi

if [ "$GROUPLESS" -gt 0 ]; then
  FINDINGS="$FINDINGS
- Subscriptions with no channel (__ANON__): $GROUPLESS
  (server-side service subscriptions with no channel, which are expected and NOT counted
   above: $SERVICE)
  Connected and authenticated, but holding no channel, so TAK routes them
  nothing."
  # ops #1052: name the device behind each row, so the operator can find it. Entry, device ID,
  # client and version, minutes silent. Never callsign, user name or certificate name.
  if [ "$GLDEVS" != "-" ]; then
    _DEVTXT=""
    _OLDIFS=$IFS
    IFS=,
    for _e in $GLDEVS; do
      IFS=+ read -r _d_sid _d_uid _d_cl _d_ver _d_min _d_left <<DEV
$_e
DEV
      _DEVTXT="$_DEVTXT
    TAK entry $_d_sid: device $_d_uid, $_d_cl $_d_ver, silent $_d_min min$([ "$_d_left" = "L" ] && echo ', leftover')"
    done
    IFS=$_OLDIFS
    FINDINGS="$FINDINGS
  Devices with no channel (longest silent first, up to 5):$_DEVTXT"
  fi
  # GH #634: a row whose socket is gone is not "connected". Say so, name the TAK entries, and do
  # not promise a self-heal that the console does not do for a connection TAK knows by name.
  if [ "$GLLEFT" -gt 0 ]; then
    FINDINGS="$FINDINGS
  $GLLEFT of them are LEFTOVERS: no open connection on TCP $PORT matches them and they have
  been silent for over 5 minutes (TAK entries: $LEFTOVERS). TAK kept the entry after the
  client's connection closed. Nobody is connected on these."
  fi
  # GH #207: the LDAP-outage case comes first and names every trigger, not just a reboot.
  # Field: after a console update and a Guard Dog Authentik restart, accounts that DID have
  # channels were stuck on __ANON__; reconnecting the client (restarting Node-RED for its
  # feeds) cleared them, and another TAK Server restart wasn't needed.
  if [ "$GLLEFT" -gt 0 ]; then
    ACTIONS="$ACTIONS
- For the LEFTOVER entries ($LEFTOVERS): TAK knows these by user name, so the console
  does NOT drop them, and they do not clear by themselves. They stay until TAK Server
  restarts. No client is on them, so deleting an entry in TAK Server client dashboard
  disconnects nobody. If TAK refuses to delete it, it goes away at your next planned
  TAK Server restart; a restart only for this is not needed.
  Restarting or powering off the device does not remove the entry. If the same device
  makes new entries again and again (TAK numbers them up), look at that device: signal,
  power and client build. A device that reconnects every few minutes can leave more."
  fi
  if [ "$GLLEFT" -lt "$GROUPLESS" ]; then
  ACTIONS="$ACTIONS
- For the other __ANON__ subscriptions: there are two different causes and they need
  different fixes.
    * Most often: they CONNECTED DURING AN LDAP OUTAGE (a reboot, a console
      update, or an Authentik restart by Guard Dog) and the account is fine.
      The console reconnects these by itself within about 10 minutes of LDAP
      being healthy again (and drops one TAK never looked up, with no user at
      all, after it has stayed that way 10 minutes). A connection TAK knows by
      user name is reconnected only after an LDAP outage the console saw; if
      there was none, the console does nothing for it. If they are still there:
      reconnect the client
      (for Node-RED data feeds, restart Node-RED); restart TAK Server only if
      that does not clear them.
    * If the same account keeps coming back __ANON__ after reconnecting, the
      ACCOUNT HAS NO CHANNEL ASSIGNED. Restarting will not fix it. Assign the
      user a channel (TAK Portal -> the user -> channels), then have them
      reconnect."
  fi
fi

if [ "$STORM_UID" -eq 1 ]; then
  FINDINGS="$FINDINGS
- CONNECTION STORM from one device: $TOPUIDN concurrent connections
  Device (clientUid): $TOPUID
  Client / version  : $TOPCLIENT $TOPVER
  A healthy device holds 1. The alert threshold is $STORM_UID_SUBS."
fi

if [ "$STORM_IP" -eq 1 ]; then
  FINDINGS="$FINDINGS
- CONNECTION STORM from one address: $TOPIPSOCK sockets from $TOPIP
  Distinct devices behind that address: $TOPIPUIDS
  A site with many devices spreads its connections across them; this address is
  concentrating them on very few, which is what a misbehaving client looks like."
fi

if [ "$STORM_UID" -eq 1 ] || [ "$STORM_IP" -eq 1 ]; then
  ACTIONS="$ACTIONS
- For the CONNECTION STORM: nothing has been disconnected, deliberately. Dropping
  thousands of sockets on a wrong guess is worse than the storm. Identify the
  device above and check its client build - storms so far have come from
  pre-release clients, and the fix is on the client side. A single cert used
  across ATAK / WinTAK / iTAK / TAK Aware at once is NORMAL and is not this:
  those are separate devices with separate uids."
fi

BODY="TAK Server has connected clients that it cannot fully account for.

Server: $SERVER_IDENTIFIER
Time (UTC): $TS
Same state for: $LASTED
$REPEAT_NOTE

WHAT WAS FOUND
$FINDINGS

WHAT TO DO
$ACTIONS

Nothing has been disconnected or restarted - this is a report.

History: $LOGFILE
"

echo -e "$BODY" | /opt/tak-guarddog/send-alert-email.sh "$SUBJ" "ALERT_EMAIL_PLACEHOLDER"
if [ -f /opt/tak-guarddog/sms_send.sh ]; then
  TMPF="$(mktemp /tmp/gd-sms.XXXXXX)"
  printf '%s' "$BODY" > "$TMPF"
  /opt/tak-guarddog/sms_send.sh "$SUBJ" "$TMPF" 2>/dev/null || true
  rm -f "$TMPF"
fi

_log "ALERT | api_broken=$API_BROKEN external=$EXTERNAL subs=$SUBS invisible=$INVISIBLE groupless=$GROUPLESS service=$SERVICE storm_uid=$STORM_UID($TOPUID/$TOPUIDN) storm_ip=$STORM_IP($TOPIP/$TOPIPSOCK) fails=$FAILS"
logger -t takguard "client visibility: api_broken=$API_BROKEN, $INVISIBLE invisible, $GROUPLESS groupless, storm_uid=$STORM_UID storm_ip=$STORM_IP"
echo 0 > "$FAIL_FILE"
_seen_note new     # ops #1826: these leftover entries are mailed; say nothing more about them
exit 0
