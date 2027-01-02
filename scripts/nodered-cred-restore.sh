#!/bin/bash
# infra-TAK: put the saved Node-RED credentials file back after a console rollback (ops #2727).
#
# WHY: a rollback to 10.5.1 or older restarts the OLD console. Its post-update auto-deploy runs the
# OLD nodered/deploy.sh, which restores flows_cred.json with a plain `docker cp`. The file lands
# root:root 600 and Node-RED (uid 1000) cannot read it. The old seed logic then treats the file as
# empty and writes a new one with only the TLS entry, so every saved password is gone. The console
# cannot repair this itself: the console that restarts is the old one.
#
# WHAT: this script runs as root in the fixed transient unit infratak-nodered-cred-restore. The
# console (new code, before the restart) writes this script and ONE root-only copy of the live
# /data/flows_cred.json, then starts the unit. The unit outlives the console restart.
#   1. wait for the old console's post-update deploy to start and to end (its lock file), and keep
#      flows.json readable while it waits (ops #3162);
#   2. wait for the nodered container to run and stay up;
#   3. if the live file is SMALLER than the saved copy (or cannot be read), put the saved copy back
#      with the same private form the fixed deploy.sh uses, check its size, restart nodered once;
#   4. delete the saved copy. On a failure, or when no finished deploy was seen, the copy stays and
#      its path is logged.
# It never makes the live file smaller. It touches one container: flows_cred.json, and the mode of
# flows.json.
#
# No argument, no input from the network. The only environment it reads is the NRCR_* test hooks
# below; the transient unit sets none of them (the broker pins --setenv to PATH only).
set -u
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

ROOT="${NRCR_ROOT:-}"                       # test hook: prefix for the file paths below
DOCKER="${NRCR_DOCKER:-docker}"             # test hook: a fake docker
COPY="${ROOT}/var/lib/infratak-nodered-cred-restore/flows_cred.json"
CONTAINER="nodered"
LIVE="/data/flows_cred.json"
LOCK_STATE="${ROOT}/var/lib/takwerx-console/post-update.lock"
LOCK_TMP_GLOB="${ROOT}/tmp/takwerx-post-update*.lock"
INITIAL_DELAY="${NRCR_INITIAL_DELAY:-30}"   # let the console restart begin
# ops #3162: on RHEL the old console takes its deploy lock only after a SELinux policy hold (6 min
# on a rollback) and its startup migrations. Rocky 9 took 8.5 min, so the old 5 min wait gave up.
PHASE_A_MAX="${NRCR_PHASE_A_MAX:-1800}"     # wait this long for the deploy lock to appear
DEADLINE="${NRCR_DEADLINE:-3600}"           # give up waiting for the deploy to end after this
STABLE="${NRCR_STABLE:-15}"                 # nodered must stay up this long
MIN_WAIT="${NRCR_MIN_WAIT:-60}"             # nodered gets at least this long, even at the deadline
POLL="${NRCR_POLL:-5}"

log() { echo "$(date '+%F %T') nodered-cred-restore: $*"; }

lock_live() {
  local f pid
  for f in "$LOCK_STATE" $LOCK_TMP_GLOB; do
    [ -f "$f" ] || continue
    pid=$(cut -d' ' -f1 "$f" 2>/dev/null)
    case "$pid" in ''|*[!0-9]*) continue ;; esac
    if kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
  done
  return 1
}

# Size of the live file in bytes. 0 when the file is missing or cannot be read (root:root 600).
live_size() {
  local n
  n=$("$DOCKER" exec "$CONTAINER" sh -c 'wc -c < "$1"' sh "$LIVE" 2>/dev/null | tr -d '[:space:]')
  case "$n" in ''|*[!0-9]*) n=0 ;; esac
  echo "$n"
}

nodered_state() { "$DOCKER" inspect -f '{{.State.Running}} {{.State.StartedAt}}' "$CONTAINER" 2>/dev/null; }

wait_nodered_stable() {
  local a b end="$DEADLINE_AT"
  [ $((end - SECONDS)) -lt "$MIN_WAIT" ] && end=$((SECONDS + MIN_WAIT))
  while [ "$SECONDS" -lt "$end" ]; do
    a=$(nodered_state) || a=''
    case "$a" in
      true\ *)
        sleep "$STABLE"
        b=$(nodered_state) || b=''
        [ "$a" = "$b" ] && return 0
        ;;
    esac
    sleep "$POLL"
  done
  return 1
}

# ops #3162: an editor Deploy sets flows.json to 600, and the old deploy.sh then keeps no user flow.
flows_readable() {
  "$DOCKER" exec "$CONTAINER" sh -c '[ ! -O "$1" ] || chmod 644 "$1"' sh /data/flows.json >/dev/null 2>&1
}

log "started"
if [ ! -s "$COPY" ]; then
  log "no saved copy at $COPY; nothing to do"
  exit 0
fi
SAVED_SIZE=$(wc -c < "$COPY" | tr -d '[:space:]')
if ! python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if isinstance(d, dict) and d else 1)' "$COPY" 2>/dev/null; then
  log "the saved copy is not a non-empty JSON object; leaving it at $COPY and doing nothing"
  exit 1
fi

DEADLINE_AT=$((SECONDS + INITIAL_DELAY + DEADLINE))
sleep "$INITIAL_DELAY"

# Phase A: the old console starts its post-update deploy a few seconds after it restarts.
A_END=$((SECONDS + PHASE_A_MAX))
seen=0
while [ "$SECONDS" -lt "$A_END" ]; do
  flows_readable
  if lock_live; then seen=1; break; fi
  sleep "$POLL"
done
if [ "$seen" = 1 ]; then
  log "post-update deploy is running; waiting for it to end"
else
  log "no post-update deploy seen after ${PHASE_A_MAX}s; going on"
fi

# Phase B: wait for the deploy to end.
while [ "$seen" = 1 ] && lock_live; do
  if [ "$SECONDS" -ge "$DEADLINE_AT" ]; then
    log "the deploy lock is still held at the deadline; checking the file anyway"
    break
  fi
  flows_readable
  sleep "$POLL"
done

if ! wait_nodered_stable; then
  log "the $CONTAINER container did not run and stay up before the deadline; the saved copy stays at $COPY"
  exit 1
fi

LIVE_SIZE=$(live_size)
log "live file $LIVE_SIZE bytes, saved copy $SAVED_SIZE bytes"
if [ "$LIVE_SIZE" -ge "$SAVED_SIZE" ]; then
  # An intact file proves nothing when the deploy has not run yet: it can still lose the passwords.
  if [ "$seen" = 1 ] && ! lock_live; then
    log "the live file is not smaller than the saved copy; nothing to restore"
    rm -f "$COPY"
  else
    log "nothing to restore now, but no finished deploy was seen; the saved copy stays at $COPY"
  fi
  exit 0
fi

# Same private form as _cp_private_into in nodered/deploy.sh: umask 077, write a .new file inside
# the container, then mv -f over the old one (the /data folder belongs to node-red, so this also
# replaces a root:root file). Never `docker cp`: that leaves the file root:root 600.
if ! "$DOCKER" exec -i "$CONTAINER" sh -c 'umask 077; rm -f "$1.new"; cat > "$1.new" && mv -f "$1.new" "$1"' sh "$LIVE" < "$COPY"; then
  log "writing the saved file into $CONTAINER failed; the saved copy stays at $COPY"
  exit 1
fi
AFTER=$(live_size)
if [ "$AFTER" != "$SAVED_SIZE" ]; then
  log "after the write the live file is $AFTER bytes, expected $SAVED_SIZE; the saved copy stays at $COPY"
  exit 1
fi
log "restored $SAVED_SIZE bytes; restarting $CONTAINER once"
if ! "$DOCKER" restart "$CONTAINER" >/dev/null; then
  log "docker restart $CONTAINER failed; the file is back, restart Node-RED by hand"
  rm -f "$COPY"
  exit 1
fi
rm -f "$COPY"
log "done"
exit 0
