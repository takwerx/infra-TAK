#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
CONTAINER="nodered"

# v10.0.5 non-root: the console runs as the unprivileged `takwerx` user, which has
# NO docker access (docker is mediated by the root broker). When run unprivileged
# with the broker socket present, route every `docker` call through the broker's
# CLI proxy. Byte-identical as root / on boxes without the broker.
# `docker cp` OUT writes host files as root; for a destination OUTSIDE /tmp (e.g.
# the in-tree flows.json) we stage via /tmp and copy it into place AS the console
# user, so the tree file stays user-owned (git pull / Update Now keep working).
_TKX_BROKER="${TAKWERX_BROKER:-$REPO_DIR/broker/takwerx_broker.py}"
# v10.1.5 WS4b: the console prepends its .shims dir to PATH for every child
# (app.py _install_global_shim_path), so a bare `cp` here resolves to the cp
# SHIM, which re-enters the broker AS ROOT — enforcing brokers DENY the
# console-repo destination (test6: flow sync exit 126) and permissive ones
# plant root-owned files in the tree. The staging exists precisely so the
# CONSOLE USER writes the destination itself: pin the real binary, shim-free.
_TKX_REALCP="$(PATH=/usr/bin:/bin command -v cp || echo /usr/bin/cp)"
if [ "$(id -u)" -ne 0 ] && [ -S /run/takwerx-broker.sock ] && [ -f "$_TKX_BROKER" ]; then
  docker() {
    if [ "${1:-}" = "cp" ]; then
      local _a=( "$@" ); local _n=${#_a[@]}
      local _src="${_a[_n-2]}"; local _dst="${_a[_n-1]}"
      # `docker cp container:->host`: the broker writes the dest as ROOT. Stage it
      # in a user-owned, NON-STICKY temp dir, then copy into place + clean up AS
      # the console user — so the dest ends up user-owned and a later `rm "$_dst"`
      # by this script works. (We own the temp dir, so we can rm the root file
      # inside it — which we couldn't do for a bare root file in sticky /tmp.)
      if [[ "$_src" == *:* && "$_dst" != *:* ]]; then
        local _sd _rc=0; _sd=$(mktemp -d)
        if python3 "$_TKX_BROKER" exec -- docker cp "$_src" "$_sd/f"; then
          "$_TKX_REALCP" -f "$_sd/f" "$_dst" || _rc=$?
        else
          _rc=1
        fi
        rm -rf "$_sd"
        return $_rc
      fi
    fi
    python3 "$_TKX_BROKER" exec -- docker "$@"
  }
  # Run a privileged HOST command (mkdir/install to /opt/tak, etc.) through the
  # broker when unprivileged. No-op wrapper as root / without the broker.
  _priv() { python3 "$_TKX_BROKER" exec -- "$@"; }
elif [ "$(id -u)" -eq 0 ] && [ -f "$_TKX_BROKER" ]; then
  # ops #2610: run as root there is no broker daemon in the way. The TAK Server folder
  # belongs to the TAK Server account, so a file step on a name there goes through the
  # broker's checked step (`tak-tree`, the one the console uses when it runs as root):
  # a name that is a link is refused with a message that names it, and nothing is changed.
  _priv() { python3 -I "$_TKX_BROKER" tak-tree -- "$@"; }
else
  _priv() { "$@"; }
fi

# v10.1.6 (CORAZ fire hotfix): `docker cp <hostfile> <RUNNING container>:<path>`
# fails with "Error response from daemon: openat certs/admin.key: read-only file
# system" when the container has read-only INDIVIDUAL-FILE bind mounts — hardened
# boxes (incl. CORAZ prod) mount /certs/admin.key:ro and /certs/admin.pem:ro.
# docker cp pauses the container and its tar step trips on the RO file-mount
# targets, regardless of the copy's actual destination. With `set -e` the very
# first copy (build-flows.js) aborts the ENTIRE deploy before flows ever land —
# so the box silently stays on the old engine (found on CORAZ 2026-07-21: 10.1.5
# console, old Node-RED flows). Fall back to a stdin pipe via `docker exec -i`,
# which writes through the running process and never touches the mount points.
# Try plain docker cp first so boxes where it already works are byte-unchanged.
# NB: only for copies INTO a RUNNING container. Copies OUT (container->host) and
# copies to a STOPPED container are unaffected and keep using docker cp.
_cp_into() {   # $1 = host file   $2 = absolute dest path inside container
  docker cp "$1" "$CONTAINER:$2" 2>/dev/null && return 0
  echo "    (docker cp blocked by RO mount — writing $2 via exec pipe)"
  # rm the existing target FIRST, then create fresh. The exec runs as the node-red
  # user (uid 1000); a plain `cat >` cannot TRUNCATE a file a prior docker cp left
  # root-owned ("can't create ...: Permission denied", aws-arm). node-red owns /data,
  # so it can unlink such a file there. It does NOT own /tmp: /tmp is sticky and the
  # container drops all caps, so only the file's owner can unlink it. So in /tmp,
  # remove as root first (ops #3018). The fresh node-red-owned copy also keeps
  # /data/flows.json writable by the editor's Deploy.
  case "$2" in /tmp/*) docker exec --user root "$CONTAINER" rm -f "$2" 2>/dev/null || true ;; esac
  docker exec -i "$CONTAINER" sh -c "rm -f \"$2\" 2>/dev/null; cat > \"$2\"" < "$1"
}
# For mode-600 files only. docker cp makes the copy root-owned, so Node-RED (uid 1000) could not
# read it: the merge kept no user flows and the passphrase seed dropped every saved password.
_cp_private_into() {   # $1 = host file   $2 = absolute dest path inside container
  # /tmp is sticky: only root can remove the root-owned copy an earlier run left there.
  # Not for /data: there the mv replaces the file in one step, so it is never missing.
  case "$2" in /tmp/*) docker exec --user root "$CONTAINER" rm -f "$2" 2>/dev/null || true ;; esac
  docker exec -i "$CONTAINER" sh -c 'umask 077; rm -f "$1.new"; cat > "$1.new" && mv -f "$1.new" "$1"' sh "$2" < "$1"
}
_cp_outof() {  # $1 = absolute path inside container   $2 = host dest file
  # Copies OUT of a running container hit the same RO-mount failure as copies in.
  # Fallback reads the file through the running process instead. Returns nonzero
  # only when the file truly doesn't exist / isn't readable — callers keep their
  # existing `|| true` / `|| <recovery>` semantics.
  docker cp "$CONTAINER:$1" "$2" 2>/dev/null && return 0
  docker exec "$CONTAINER" cat "$1" > "$2" 2>/dev/null && [ -s "$2" ] && return 0
  rm -f "$2" 2>/dev/null || true
  return 1
}
_cp_dir_into() {  # $1 = host dir   $2 = dest dir inside container (contents of $1 -> $2)
  docker exec "$CONTAINER" mkdir -p "$2" 2>/dev/null || true
  docker cp "$1/." "$CONTAINER:$2/" 2>/dev/null && return 0
  echo "    (docker cp blocked by RO mount — writing $2/ via tar pipe)"
  # BEST-EFFORT, never fatal. docker cp extracts at the DAEMON level (full privilege)
  # so it could overwrite the root-owned files a prior docker cp left in $2; the
  # in-container tar cannot — the hardened container runs cap_drop:ALL so even
  # --user root lacks DAC_OVERRIDE and can't unlink them ("can't remove old file:
  # Permission denied"). These are STATIC served assets (icons/logos) that don't
  # change between releases, so leaving the existing copy is harmless. The deploy's
  # critical path (build-flows.js -> regenerated flows) must NOT abort over this.
  if ( cd "$1" && tar -cf - . ) | docker exec -i --user root "$CONTAINER" tar -xf - -C "$2" 2>/dev/null; then
    return 0
  fi
  echo "    ⚠ static-asset refresh into $2/ skipped (existing files not overwritable on this hardened container); assets unchanged — continuing"
  return 0
}

cd "$REPO_DIR"

# Pull latest code (skip if called with --no-pull, e.g. from post-update auto-deploy)
if [ "${1:-}" != "--no-pull" ]; then
  echo "==> git pull"
  git pull
else
  echo "==> Skipping git pull (--no-pull)"
fi

# ── HOST SCRATCH FOLDER (ops #3018) ──
# Every scratch file this script writes on the host goes into one private folder of this
# run. Fixed names in /tmp broke the next run: a run as root left them root-owned, and in
# the sticky /tmp the console user can neither remove nor overwrite them.
NR_WORK="$(mktemp -d /tmp/nr_deploy.XXXXXX)"
_nr_cleanup() {
  # the ops #2610 temp copy of the persistent snapshot (root run); defined below, so guard the call
  if declare -F _ctx_persist_done >/dev/null 2>&1; then _ctx_persist_done; fi
  rm -rf "$NR_WORK"
}
trap _nr_cleanup EXIT
# A killed run skips the trap and leaves tokens behind: remove this user's old folders, and
# the fixed names that older versions used (as root: all of them).
find /tmp/ -maxdepth 1 -type d -name 'nr_deploy.*' -user "$(id -u)" -mmin +60 -exec rm -rf {} + 2>/dev/null || true
( cd /tmp/ && rm -f nr_flows_new.json template-functions.json nr_ctx_global.json nr_ctx_flow_arcgis_cfg.json \
    _nr_ctx_clean.json _nr_ctx_normalize.log _nr_latest.json _nr_union.log flows_current.json \
    flows_cred_backup.json flows_merged.json _nr_seed_cred.js _nr_write_latest.js ) 2>/dev/null || true
# The freshly-built flows are a build artifact: never write them in the tree (v10.1.70 W4,
# a tracked file made `git checkout` abort).
NEW_FLOWS="$NR_WORK/nr_flows_new.json"
# ── END HOST SCRATCH FOLDER ──

# Rebuild flows.json using node inside the container
echo "==> Rebuilding flows.json"
_cp_into "$SCRIPT_DIR/build-flows.js" /tmp/build-flows.js
_cp_into "$SCRIPT_DIR/configurator.html" /tmp/configurator.html
# docker cp sets root ownership — chmod as root so the node process can write templates
docker exec --user root "$CONTAINER" chmod 666 /tmp/build-flows.js /tmp/configurator.html 2>/dev/null || \
  docker exec "$CONTAINER" chmod 666 /tmp/build-flows.js /tmp/configurator.html 2>/dev/null || true
if [ -f "$SCRIPT_DIR/icon-catalog.json" ]; then
  _cp_into "$SCRIPT_DIR/icon-catalog.json" /data/icon-catalog.json
  echo "    Icon catalog: copied to /data/icon-catalog.json"
fi

# Copy static assets (IPAWS icons, etc.) to /data/public inside container
# Node-RED serves /data/public at the root URL via httpStatic (set in settings.js)
docker exec --user root "$CONTAINER" mkdir -p /data/public 2>/dev/null || \
  docker exec "$CONTAINER" mkdir -p /data/public
if [ -d "$SCRIPT_DIR/static" ]; then
  _cp_dir_into "$SCRIPT_DIR/static" /data/public
  echo "    Static assets: copied nodered/static/ → /data/public/"
fi
docker exec "$CONTAINER" node /tmp/build-flows.js
_cp_outof /tmp/flows.json "$NEW_FLOWS"
# Copy template-injected configurator.html to the public directory Node-RED serves
docker exec --user root "$CONTAINER" cp /tmp/configurator.html /data/public/configurator.html 2>/dev/null || \
  _cp_into "$SCRIPT_DIR/configurator.html" /data/public/configurator.html
echo "    Configurator: copied to /data/public/configurator.html"

# Back up current flows + credentials from running container
echo "==> Backing up current config from container"
HAS_EXISTING=true
# ops #2548 (Security): these host copies are private (umask 077 in a subshell, chmod 600 after a docker cp).
# flows_cred.json is encrypted with the Node-RED credentialSecret, but it is still kept mode 600.
( umask 077; _cp_outof /data/flows.json "$NR_WORK/flows_current.json" ) || HAS_EXISTING=false
# Preserve encrypted credentials file (TLS cert data lives here, not in flows.json)
( umask 077; _cp_outof /data/flows_cred.json "$NR_WORK/flows_cred_backup.json" ) || true
chmod 600 "$NR_WORK/flows_current.json" "$NR_WORK/flows_cred_backup.json" 2>/dev/null || true

# Configurator configs + TAK settings live in Node-RED context files (global + legacy flow tab).
# We re-apply these after replacing flows.json so a hot reload cannot persist an empty global state.
#
# IMPORTANT: Always use the Node-RED REST API as the primary source for global context.
# Older installs without contextStorage:localfilesystem only store context in memory — the
# file on disk may be absent or stale. The API always returns the live in-memory state.
echo "==> Backing up Node-RED context (Configurator / TAK settings)"
NR_CTX_GLOBAL="$NR_WORK/nr_ctx_global.json"
NR_CTX_FLOW_CFG="$NR_WORK/nr_ctx_flow_arcgis_cfg.json"
PERSISTENT_CTX_BACKUP="/opt/tak/nodered-ctx-backup.json"
PERSISTENT_CTX_READ="$PERSISTENT_CTX_BACKUP"
# ops #2548 (Security): the global context holds the Skydio token id, token and viewer password.
# Every host copy of it is mode 600 from the first byte (umask 077 for direct writes, chmod 600 after
# a docker cp copy-out or a mv), the persistent snapshot is installed root-only 600, and all scratch
# copies are removed with $NR_WORK when the deploy ends, also on an early exit. No global umask: the
# bind-mounted settings.js and flows.json must stay readable by the container user (uid 1000).
_ctx_lock() {
  local _f
  for _f in "$NR_CTX_GLOBAL" "$NR_CTX_FLOW_CFG" "$NR_WORK/_nr_ctx_clean.json"; do
    [ -f "$_f" ] && chmod 600 "$_f" 2>/dev/null
  done
  return 0
}
_priv mkdir -p /opt/tak

# ops #2610: the persistent snapshot sits in the TAK Server folder. Run as root, read it
# through the broker's checked step into a private temp file and use that copy
# ($PERSISTENT_CTX_READ). A name that is a link is not read: the deploy says so and goes on
# as if there were no snapshot (the safety gate below then decides). As the console user the
# file is read as before.
_ctx_persist_fetch() {
  PERSISTENT_CTX_READ="$PERSISTENT_CTX_BACKUP"
  local _t _err _rc=0
  if [ "$(id -u)" -ne 0 ]; then
    # ops #2548 (Security): the snapshot is root-only 600 now (it holds the Skydio token). A console
    # user that can read it (an old 644 file) reads it as before; otherwise read it through the
    # broker (`cat`) into a private temp copy.
    if [ -r "$PERSISTENT_CTX_BACKUP" ] || [ ! -e "$PERSISTENT_CTX_BACKUP" ]; then
      return 0
    fi
    _t="$(mktemp /tmp/nr_ctx_persist.XXXXXX)"
    if ( umask 077; _priv cat "$PERSISTENT_CTX_BACKUP" > "$_t" ) 2>/dev/null && [ -s "$_t" ]; then
      chmod 600 "$_t"
      PERSISTENT_CTX_READ="$_t"
    else
      rm -f "$_t"
      PERSISTENT_CTX_READ=""
    fi
    return 0
  fi
  if [ ! -f "$_TKX_BROKER" ]; then
    return 0
  fi
  _t="$(mktemp /tmp/nr_ctx_persist.XXXXXX)"
  _err="$(python3 -I "$_TKX_BROKER" tak-tree -- cat "$PERSISTENT_CTX_BACKUP" 2>&1 >"$_t")" || _rc=$?
  if [ "$_rc" -ne 0 ]; then
    rm -f "$_t"
    PERSISTENT_CTX_READ=""
    if [ "$_rc" -eq 126 ]; then
      echo "    WARNING: persistent snapshot not read: $_err"
    fi
    return 0
  fi
  # ops #2548 (Security): the snapshot holds the Skydio token. mktemp makes it 600 and root reads it
  # (the cp below), so keep it 600; the container only ever sees the copy that is pushed in.
  chmod 600 "$_t"
  PERSISTENT_CTX_READ="$_t"
  return 0
}
# Remove the temp copy that _ctx_persist_fetch made (root run only).
_ctx_persist_done() {
  if [ -n "$PERSISTENT_CTX_READ" ] && [ "$PERSISTENT_CTX_READ" != "$PERSISTENT_CTX_BACKUP" ]; then
    rm -f "$PERSISTENT_CTX_READ"
  fi
  PERSISTENT_CTX_READ="$PERSISTENT_CTX_BACKUP"
}

# Try Node-RED REST API first (live in-memory context — works for both memory and filesystem storage)
NR_API_CTX=$(docker exec "$CONTAINER" curl -sf --max-time 8 http://localhost:1880/context/global 2>/dev/null || echo "")
if [ -n "$NR_API_CTX" ] && [ "$NR_API_CTX" != "{}" ] && [ "$NR_API_CTX" != "null" ]; then
  ( umask 077; echo "$NR_API_CTX" > "$NR_CTX_GLOBAL" )
  _ctx_lock
  echo "    Context backup: REST API (live) — $(wc -c < "$NR_CTX_GLOBAL" | tr -d ' ') bytes"
else
  # Fall back to file copy (localfilesystem storage)
  ( umask 077; _cp_outof /data/context/global/global.json "$NR_CTX_GLOBAL" ) || true
  _ctx_lock
  if [ -f "$NR_CTX_GLOBAL" ]; then
    echo "    Context backup: file — $(wc -c < "$NR_CTX_GLOBAL" | tr -d ' ') bytes"
  else
    echo "    Context backup: none found from live container"
  fi
fi

# ── Normalise the backup file ────────────────────────────────────────────────
# The localfilesystem context REST API returns values wrapped as {msg: value}
# and the whole response is nested under a 'default' key.  Strip both layers so
# the backup file (and the global.json we write) contains clean key:value pairs.
#
# This step ALSO type-coerces:
#   *_configs  → must be an array (else replace with [])
#   *_settings, *_config → must be an object (else replace with {})
# because v0.7.4 hit a case where arcgis_configs ended up as a JSON-stringified
# literal `"[...]"`. Engine tabs do `global.get('arcgis_configs') || []` and
# iterate — when given a string they iterate over characters, silently failing.
# Better to write `[]` than to write a string and let engines silently break.
#
# stderr is intentionally NOT swallowed — if the script crashes, we want to know.
if [ -f "$NR_CTX_GLOBAL" ]; then
  if python3 - "$NR_CTX_GLOBAL" "$NR_WORK/_nr_ctx_clean.json" > "$NR_WORK/_nr_ctx_normalize.log" 2>&1 << 'PYEOF'
import json, os, sys
os.umask(0o077)
EXPECTED = {
    'arcgis_configs': 'array',
    'tc_configs':     'array',
    'pp_configs':     'array',
    'skydio_configs': 'array',
    'tak_settings':   'object',
    'ipaws_config':   'object',
}
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print('NORMALIZE FAILED at json.load: ' + str(e), file=sys.stderr)
    sys.exit(2)
# Strip Node-RED REST API 'default' namespace
if 'default' in d and isinstance(d['default'], dict):
    d = d['default']
def unwrap(v):
    if isinstance(v, dict) and 'msg' in v:
        inner = v['msg']
        if isinstance(inner, str):
            try: return json.loads(inner)
            except Exception: return inner
        return inner
    if isinstance(v, str):
        # Stringified JSON stored as literal string (arcgis_configs corruption case)
        try: return json.loads(v)
        except Exception: return v
    return v
clean = {}
warnings = []
quarantined = {}
for k, raw in d.items():
    n = unwrap(raw)
    exp = EXPECTED.get(k)
    if exp == 'array' and not isinstance(n, list):
        # NEVER silently coerce non-empty data to []. Quarantine the original.
        if isinstance(n, str) and n: quarantined[k+'_quarantine'] = n
        elif isinstance(n, dict) and n: quarantined[k+'_quarantine'] = n
        warnings.append(f'  COERCED {k}: {type(n).__name__} -> []  (original quarantined as {k}_quarantine)')
        n = []
    elif exp == 'object' and not (isinstance(n, dict) and not isinstance(n, list)):
        if not isinstance(n, dict):
            if n: quarantined[k+'_quarantine'] = n
            warnings.append(f'  COERCED {k}: {type(n).__name__} -> {{}}  (original quarantined as {k}_quarantine)')
            n = {}
    clean[k] = n
# Carry quarantined originals through so they survive the deploy
clean.update(quarantined)
# Ensure all expected keys exist (initialize empties if missing — prevents
# downstream `if d[k] is undefined` skips that leave engines without data)
for k, exp in EXPECTED.items():
    if k not in clean:
        clean[k] = [] if exp == 'array' else {}
        warnings.append(f'  INITIALIZED {k}: missing -> {"[]" if exp=="array" else "{}"}')
out = sys.argv[2]
with open(out, 'w') as f:
    json.dump(clean, f)
os.chmod(out, 0o600)
if warnings:
    print('Normalize warnings:')
    for w in warnings: print(w)
print('Normalize OK — wrote ' + out)
sys.exit(0)
PYEOF
  then
    # Show normalize warnings inline so we don't silently corrupt user data again
    grep -E '(COERCED|INITIALIZED|Normalize)' "$NR_WORK/_nr_ctx_normalize.log" 2>/dev/null \
      | sed 's/^/    /' || true
    if [ -f "$NR_WORK/_nr_ctx_clean.json" ]; then
      mv "$NR_WORK/_nr_ctx_clean.json" "$NR_CTX_GLOBAL"
      _ctx_lock
      echo "    Context backup: normalized successfully"
    else
      echo "    WARNING: normalize python ran but produced no output file — keeping raw API response"
    fi
  else
    echo "    !! NORMALIZE FAILED — backup will be in raw API format (still usable, but not ideal)"
    echo "    !! python output:"
    sed 's/^/      /' "$NR_WORK/_nr_ctx_normalize.log" 2>/dev/null || true
  fi
fi
( umask 077; _cp_outof /data/context/flow/flow_arcgis_cfg.json "$NR_CTX_FLOW_CFG" ) || true
_ctx_lock

# ── SAFETY GATE ──────────────────────────────────────────────────────────────
# Validate the backup has meaningful content: at least one config key as an
# actual TOP-LEVEL JSON key with non-empty content.
# grep alone is NOT sufficient — key names appear inside JS code strings
# stored in context by Node-RED function nodes (false positives).
# Use python3 to parse the JSON and check actual top-level key presence.
_ctx_is_valid() {
  local f="$1"
  [ -f "$f" ] || return 1
  local sz
  sz=$(wc -c < "$f" | tr -d ' ')
  [ "$sz" -gt 50 ] || return 1
  python3 - "$f" 2>/dev/null << 'PYEOF'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(1)
# localfilesystem storage wraps everything under a 'default' key
if 'default' in d and isinstance(d['default'], dict):
    d = d['default']
def unwrap(v):
    # localfilesystem wraps as {msg: <json>, format: <hint>} — detect by 'msg' key presence
    if isinstance(v, dict) and 'msg' in v:
        inner = v['msg']
        if isinstance(inner, str):
            try: return json.loads(inner)
            except: return inner
        return inner
    return v
keys = ['arcgis_configs','tak_settings','tc_configs','pp_configs','skydio_configs','ipaws_config']
for k in keys:
    v = unwrap(d.get(k))
    if v is None:
        continue
    # Non-empty array/list
    if isinstance(v, list) and len(v) > 0:
        sys.exit(0)
    # Dict with at least one key
    if isinstance(v, dict) and v:
        sys.exit(0)
sys.exit(1)
PYEOF
}

# Show exactly which top-level config keys are in a file (for debug output)
_ctx_summary() {
  local f="$1"
  [ -f "$f" ] || { echo "(file missing)"; return; }
  python3 - "$f" 2>/dev/null << 'PYEOF' || echo "(parse error)"
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(1)
# localfilesystem storage wraps everything under a 'default' key
if 'default' in d and isinstance(d['default'], dict):
    d = d['default']
def unwrap(v):
    if isinstance(v, dict) and 'msg' in v:
        inner = v['msg']
        if isinstance(inner, str):
            try: return json.loads(inner)
            except: return inner
        return inner
    return v
keys = ['arcgis_configs','tak_settings','tc_configs','pp_configs','skydio_configs','ipaws_config']
parts = []
for k in keys:
    v = unwrap(d.get(k))
    if v is None:
        continue
    if isinstance(v, list):
        parts.append(k + '(' + str(len(v)) + ')')
    elif isinstance(v, dict) and v:
        parts.append(k)
print(', '.join(parts) if parts else '(no config keys)')
PYEOF
}

# ── SHIELD: union live context with the save-time on-disk backup (latest.json) ──
# latest.json is written synchronously on every Configurator SAVE and DELETE
# (CFG_BACKUP_SNIPPET), so it is the authoritative current set AND honors deletes.
# Union it with the live REST capture by configName: a momentarily-short live
# capture (a redeploy race, a busy container) can then never shrink the restored
# set, and because BOTH sources honor deletes the union never resurrects a deleted
# config. This is the shield that stops "a stale snapshot overwrote my newer
# configs" — the bug that wiped Joe's Red Flag. Persistent (/opt/tak) is NOT in the
# union (it is the stale source); it stays a last-resort fallback in the gate below.
# (v0.9.50 — see CLAUDE.md "Node-RED config persistence is SACRED")
# ops #2548: latest.json can hold the Skydio token and viewer password: create the copy under
# umask 077, then force mode 600.
( umask 077; _cp_outof /data/config-backups/latest.json "$NR_WORK/_nr_latest.json" ) || rm -f "$NR_WORK/_nr_latest.json"
[ -f "$NR_WORK/_nr_latest.json" ] && chmod 600 "$NR_WORK/_nr_latest.json"
if [ -f "$NR_CTX_GLOBAL" ] || [ -f "$NR_WORK/_nr_latest.json" ]; then
  if python3 - "$NR_CTX_GLOBAL" "$NR_WORK/_nr_latest.json" > "$NR_WORK/_nr_union.log" 2>&1 <<'PYEOF'
import json, sys, os
live_f, latest_f = sys.argv[1], sys.argv[2]
def load(f):
    if not os.path.exists(f): return {}
    try: d = json.load(open(f))
    except Exception: return {}
    if isinstance(d, dict) and 'default' in d and isinstance(d['default'], dict): d = d['default']
    return d if isinstance(d, dict) else {}
def uw(v):
    if isinstance(v, dict) and 'msg' in v:
        m = v['msg']
        if isinstance(m, str):
            try: return json.loads(m)
            except Exception: return m
        return m
    if isinstance(v, str):
        try: return json.loads(v)
        except Exception: return v
    return v
live = load(live_f); latest = load(latest_f)
if not live and not latest: sys.exit(0)
# Start from live so non-config keys (_subscribed, _lastPoll_*, caches) are preserved.
merged = dict(live) if live else dict(latest)
for k in ('arcgis_configs','tc_configs','pp_configs','skydio_configs'):
    out = []; seen = set()
    for src in (live, latest):              # live wins on name conflict; union of names
        lst = uw(src.get(k))
        if not isinstance(lst, list): continue
        for c in lst:
            if not isinstance(c, dict): out.append(c); continue
            name = c.get('configName') or c.get('name')
            key = name if name is not None else ('__noname__%d' % len(out))
            if key in seen: continue
            seen.add(key); out.append(c)
    merged[k] = out
for k in ('tak_settings','ipaws_config'):
    chosen = None
    for src in (live, latest):
        v = uw(src.get(k))
        if isinstance(v, dict) and v: chosen = v; break
    merged[k] = chosen if chosen is not None else (uw(merged.get(k)) if isinstance(uw(merged.get(k)), dict) else {})
json.dump(merged, open(live_f, 'w'))
print('UNION restored set: ' + ', '.join('%s=%d' % (k, len(merged.get(k, []))) for k in ('arcgis_configs','tc_configs','pp_configs','skydio_configs')))
PYEOF
  then
    grep -E 'UNION' "$NR_WORK/_nr_union.log" 2>/dev/null | sed 's/^/    /' || true
  else
    echo "    (latest.json union skipped: $(head -1 "$NR_WORK/_nr_union.log" 2>/dev/null))"
  fi
fi

_ctx_lock
echo "    Context keys (live):  $(_ctx_summary "$NR_CTX_GLOBAL")"
if _ctx_is_valid "$NR_CTX_GLOBAL"; then
  # Good live backup — also update the persistent snapshot for next time.
  # ops #2548 (Security): root-only 600, not 644 (it holds the Skydio token and viewer password).
  # `install -m` also corrects an older 644 snapshot on update.
  _priv install -m 600 "$NR_CTX_GLOBAL" "$PERSISTENT_CTX_BACKUP"
  echo "    Persistent snapshot updated: $PERSISTENT_CTX_BACKUP"
elif _ctx_persist_fetch && _ctx_is_valid "$PERSISTENT_CTX_READ"; then
  echo "    WARNING: live context has no saved configs — falling back to persistent snapshot"
  echo "    Snapshot keys: $(_ctx_summary "$PERSISTENT_CTX_READ")"
  # v10.1.25: REAL cp, never the broker shim — on non-root boxes a bare `cp` resolves to
  # the shim, the broker denies /tmp/nr_ctx_global.json, and set -e killed the WHOLE deploy
  # (nuc, exit 126: fresh container left with no flows and no restore). This branch only
  # runs on volume-wipe redeploys, which is why root boxes never surfaced it.
  ( umask 077; "$_TKX_REALCP" "$PERSISTENT_CTX_READ" "$NR_CTX_GLOBAL" )
  _ctx_lock
  _ctx_persist_done
else
  _ctx_persist_done
  # Neither live context nor persistent snapshot has real config data.
  # Check if this is a fresh install (Node-RED has never had configs) vs
  # a corruption/loss event (Node-RED previously had configs that are now gone).
  # We distinguish by: has the Node-RED data volume ever had a flows.json with
  # infra-TAK routes? If flows.json has zero http-in nodes, it's a fresh install.
  NR_HTTP_ROUTES=$(docker exec "$CONTAINER" python3 -c \
    "import json; f=json.load(open('/data/flows.json')); print(len([n for n in f if n.get('type')=='http in']))" \
    2>/dev/null || echo "0")
  # Also check if the live backup confirmed all counts as zero (not corrupted, just empty).
  # If the API returned a valid response but everything is count=0, it's a legitimately
  # unconfigured server — not a corruption event. Safe to proceed.
  NR_ALL_ZERO=$(python3 - "$NR_CTX_GLOBAL" 2>/dev/null << 'PYEOF'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    print('no'); sys.exit(0)
if isinstance(d, dict) and 'default' in d: d = d['default']
def unwrap(v):
    if isinstance(v, dict) and 'msg' in v:
        m = v['msg']
        if isinstance(m, str):
            try: return json.loads(m)
            except: return m
        return m
    if isinstance(v, str):
        try: return json.loads(v)
        except: return v
    return v
for k in ('arcgis_configs','tc_configs','pp_configs','skydio_configs'):
    v = unwrap(d.get(k))
    if isinstance(v, list) and len(v) > 0:
        print('no'); sys.exit(0)
print('yes')
PYEOF
)
  if [ "$NR_HTTP_ROUTES" = "0" ] || [ "$NR_ALL_ZERO" = "yes" ]; then
    # Fresh install or legitimately unconfigured server — nothing to protect. Proceed.
    if [ "$NR_HTTP_ROUTES" = "0" ]; then
      echo "    Fresh install detected (no existing flows) — proceeding with empty context."
    else
      echo "    Unconfigured server (flows exist but no feeds saved) — proceeding with empty context."
    fi
  else
  echo ""
  echo "  ╔══════════════════════════════════════════════════════════════════╗"
  echo "  ║  DEPLOY ABORTED — could not back up Node-RED context            ║"
  echo "  ║                                                                  ║"
  echo "  ║  Neither the live container API nor the persistent snapshot      ║"
  echo "  ║  ($PERSISTENT_CTX_BACKUP)"
  echo "  ║  returned valid config data.                                     ║"
  echo "  ║                                                                  ║"
  echo "  ║  Proceeding would wipe all saved Configurator configs.           ║"
  echo "  ║  To override (e.g. intentional fresh install):                   ║"
  echo "  ║    bash nodered/deploy.sh --force-empty-context                  ║"
  echo "  ╚══════════════════════════════════════════════════════════════════╝"
  echo ""
  if [ "${1:-}" = "--force-empty-context" ]; then
    echo "    --force-empty-context passed — proceeding without context restore."
  else
    exit 1
  fi
  fi  # end: has existing routes (not fresh install)
fi
# ── END SAFETY GATE ──────────────────────────────────────────────────────────

# Run merge inside the container (node is available there)
_cp_into "$NEW_FLOWS" /tmp/flows_new.json
if [ "$HAS_EXISTING" = true ]; then
  _cp_private_into "$NR_WORK/flows_current.json" /tmp/flows_current.json
fi

docker exec "$CONTAINER" node -e "
  var fs = require('fs');
  var upd = JSON.parse(fs.readFileSync('/tmp/flows_new.json', 'utf8'));

  // Read existing flows
  var cur = [];
  // A file we cannot read must stop the deploy: going on would drop every user flow.
  try { cur = JSON.parse(fs.readFileSync('/tmp/flows_current.json', 'utf8')); } catch(e) { if (e.code && e.code !== 'ENOENT') throw e; }

  // Build lookup of new node IDs (infra-TAK managed nodes)
  var updIds = {};
  upd.forEach(function(n) { updIds[n.id] = true; });

  // Identify infra-TAK managed flow tabs (configurator + static engine tabs)
  var managedTabs = {};
  upd.forEach(function(n) { if (n.type === 'tab') managedTabs[n.id] = true; });

  // Preserve existing nodes NOT managed by infra-TAK:
  // - Dynamic engine tabs (flow_eng_* created by Configurator)
  // - User's own custom flows and nodes
  var preserved = [];
  cur.forEach(function(n) {
    if (updIds[n.id]) return; // will be replaced by new version
    var isInManagedTab = n.z && managedTabs[n.z];
    if (isInManagedTab) return; // old node in a tab we're replacing
    preserved.push(n);
  });

  // De-duplicate tabs with the same label (keep first occurrence, drop extras + their children)
  var seenLabels = {};
  upd.forEach(function(n) { if (n.type === 'tab' && n.label) seenLabels[n.label] = true; });
  var dupTabIds = {};
  preserved.forEach(function(n) {
    if (n.type === 'tab' && n.label) {
      if (seenLabels[n.label]) { dupTabIds[n.id] = n.label; }
      else { seenLabels[n.label] = true; }
    }
  });
  if (Object.keys(dupTabIds).length > 0) {
    preserved = preserved.filter(function(n) {
      if (dupTabIds[n.id]) return false;
      if (n.z && dupTabIds[n.z]) return false;
      return true;
    });
    Object.keys(dupTabIds).forEach(function(id) {
      console.log('    Dedup: removed extra tab \"' + dupTabIds[id] + '\" (' + id + ')');
    });
  }

  console.log('    Preserved ' + preserved.length + ' existing nodes (dynamic tabs + user flows)');

  // --- TLS config: preserve cert/key from running container if populated ---
  var tlsIdx = upd.findIndex(function(n) { return n.id === 'tls_tak'; });
  var tlsCur = cur.find(function(n) { return n.id === 'tls_tak'; });

  if (tlsCur && (tlsCur.cert || tlsCur.certname)) {
    if (tlsIdx >= 0) upd[tlsIdx] = tlsCur;
    console.log('    TLS (API): preserved from running container');
  } else {
    console.log('    TLS (API): using build-flows.js defaults');
  }

  // --- TCP out (preserve host from existing) ---
  var tcpCur = cur.find(function(n) { return n.type === 'tcp out' && n.host; });
  upd.forEach(function(n) {
    if (n.type === 'tcp out') {
      if (tcpCur) n.host = tcpCur.host;
      console.log('    TCP: ' + n.name + ' → ' + n.host + ':' + n.port + ' tls=' + n.tls);
    }
  });

  // --- Template function sync: update func code in dynamic engine tabs ---
  var funcTemplates = {};
  try {
    funcTemplates = JSON.parse(fs.readFileSync('/tmp/template-functions.json', 'utf8'));
  } catch(e) {
    upd.forEach(function(n) {
      if (n.type === 'function' && n._templateKey) {
        funcTemplates[n._templateKey] = n.func;
      }
    });
  }

  // Migration: detect engine tab types for old nodes without _templateKey
  var tabTypes = {};
  preserved.forEach(function(n) {
    if (!n.z) return;
    if (n.name === 'Filter & split TFRs' || n.name === 'TFR Reconcile (diff)' || n.name === 'Build TFR CoT') tabTypes[n.z] = 'tfr';
    if (n.name === 'Build ArcGIS query' || n.name === 'Parse & build CoT') tabTypes[n.z] = 'arcgis';
    if (n.name === 'Build KML URL' || n.name === 'KML to Feature JSON') tabTypes[n.z] = 'kml';
    if (n.name === 'Build GeoJSON URL' || n.name === 'GeoJSON to Feature JSON') tabTypes[n.z] = 'geojson';
  });

  var nameToKey = {
    'Build ArcGIS query': { arcgis: 'arcgis.build_query' },
    'Parse & build CoT': { arcgis: 'arcgis.parse_cot' },
    'Reconcile (diff)': { arcgis: 'arcgis.reconcile', kml: 'arcgis.reconcile', geojson: 'arcgis.reconcile' },
    'Filter & split TFRs': { tfr: 'tfr.filter_split' },
    'Build TFR CoT': { tfr: 'tfr.build_cot' },
    'TFR Reconcile (diff)': { tfr: 'tfr.reconcile' },
    'Build KML URL': { kml: 'kml.build_url' },
    'KML to Feature JSON': { kml: 'kml.xml_to_features' },
    'Build GeoJSON URL': { geojson: 'geojson.build_url' },
    'GeoJSON to Feature JSON': { geojson: 'geojson.to_features' },
    'Elevate to MISSION_OWNER': { arcgis: 'arcgis.fn_elevate', kml: 'kml.fn_elevate', geojson: 'kml.fn_elevate' },
    'Build subscribe URL': { arcgis: 'shared.build_sub', tfr: 'shared.build_sub', kml: 'shared.build_sub', geojson: 'shared.build_sub' },
    'Build mission GET URL': { arcgis: 'shared.build_m', tfr: 'shared.build_m', kml: 'shared.build_m', geojson: 'shared.build_m' },
    'CoT JSON -> XML': { arcgis: 'shared.cot_to_xml', tfr: 'shared.cot_to_xml', kml: 'shared.cot_to_xml', geojson: 'shared.cot_to_xml' },
    'Build PUT UIDs': { arcgis: 'shared.build_put', tfr: 'shared.build_put', kml: 'shared.build_put', geojson: 'shared.build_put' },
    'Log API result': { arcgis: 'shared.log_action', tfr: 'shared.log_action', kml: 'shared.log_action', geojson: 'shared.log_action' }
  };

  var nSync = 0;
  preserved.forEach(function(n) {
    if (n.type !== 'function') return;
    var key = n._templateKey;
    if (!key && n.name && nameToKey[n.name] && n.z) {
      var tt = tabTypes[n.z];
      if (tt && nameToKey[n.name][tt]) {
        key = nameToKey[n.name][tt];
        n._templateKey = key;
      }
    }
    if (key && funcTemplates[key]) {
      var tpl = funcTemplates[key];
      var newFunc = (typeof tpl === 'object' && tpl.func !== undefined) ? tpl.func : tpl;
      var newLibs = (typeof tpl === 'object' && tpl.libs !== undefined) ? tpl.libs : null;
      if (n.func !== newFunc) { n.func = newFunc; nSync++; }
      if (newLibs) n.libs = newLibs;
    }
  });
  console.log('    Synced ' + nSync + ' function nodes in dynamic engine tabs');

  // ops #64: the DELETE path's delay node. v10.1.25 R1 made it 'Rate limit 1/s', but delay
  // nodes are not template-synced, so every tab created before that still has a fixed 1s
  // delay that fires all of a poll's DELETEs at once (test12 2026-10-15: up to 3,100 TAK
  // calls in a burst, each an LDAP lookup -> Authentik login herd). Find it by wiring —
  // the delay node on the reconcile function's second output — and convert it in place.
  // Only the pacing fields change; id, wires and position are kept.
  var byId = {};
  preserved.forEach(function(n) { byId[n.id] = n; });
  var nRate = 0;
  preserved.forEach(function(n) {
    if (n.type !== 'function') return;
    if (n._templateKey !== 'arcgis.reconcile' && n._templateKey !== 'tfr.reconcile') return;
    ((n.wires || [])[1] || []).forEach(function(tid) {
      var d = byId[tid];
      if (!d || d.type !== 'delay' || d.pauseType === 'rate') return;
      d.name = 'Rate limit 1/s'; d.pauseType = 'rate';
      d.rate = '1'; d.nbRateUnits = '1'; d.rateUnits = 'second';
      d.drop = false; d.allowrate = false; d.outputs = 1;
      nRate++;
    });
  });
  if (nRate) console.log('    Converted ' + nRate + ' engine DELETE delay nodes to Rate limit 1/s');

  // Load nodes embed the feed name so they can't template-sync — patch the legacy
  // hard-fail serverUrl guard to the host.docker.internal fallback (parity with TC/PP).
  var guardRe = /if \(!tak\.serverUrl\) \{ node\.warn\('[^']*'\); return null; \}/;
  var guardFix = \"if (!tak.serverUrl) { tak = Object.assign({}, tak, { serverUrl: tak.takHost || 'host.docker.internal' }); }\";
  var nGuard = 0;
  preserved.forEach(function(n) {
    if (n.type !== 'function' || typeof n.func !== 'string' || !guardRe.test(n.func)) return;
    n.func = n.func.replace(guardRe, guardFix);
    nGuard++;
  });
  if (nGuard) console.log('    Patched serverUrl fallback into ' + nGuard + ' engine load nodes');

  // Merge: new infra-TAK nodes + preserved existing nodes
  var merged = upd.concat(preserved);
  fs.writeFileSync('/tmp/flows_merged.json', JSON.stringify(merged, null, 2));
  console.log('    Final: ' + merged.length + ' total nodes (' + upd.length + ' infra-TAK + ' + preserved.length + ' preserved)');
"

CERT_HOST_DIR="/opt/tak/certs/files"
# Cert auto-fill priority (Phase 1A migration):
#   1. nodered.pem/key   — least-privilege flat-file user. Generated when operator completes
#                          the Phase 0 spike (see docs/SPIKE-flatfile-nodered.md). When present,
#                          tls_tak picks this up automatically. nodered owns DataSync missions
#                          it creates, so no role-elevation hack is needed.
#   2. admin.pem/key     — fallback. Pre-Phase-1A behavior. Status quo for installs that have
#                          not run the spike or that chose to stay on admin.
# Only writes to tls_tak.cert/key if the field is currently empty (preserves operator overrides).
if [ -f "$CERT_HOST_DIR/nodered.pem" ] && [ -f "$CERT_HOST_DIR/nodered.key" ]; then
  docker exec "$CONTAINER" node -e "
    var fs = require('fs');
    var p = '/tmp/flows_merged.json';
    var f = JSON.parse(fs.readFileSync(p, 'utf8'));
    var tls = f.find(function(n) { return n.id === 'tls_tak'; });
    if (tls && (!tls.cert || tls.cert === '')) {
      tls.cert = '/certs/nodered.pem';
      tls.key = '/certs/nodered.key';
      fs.writeFileSync(p, JSON.stringify(f, null, 2));
      console.log('    TLS: auto-filled /certs/nodered.pem (Phase 1A: flat-file nodered cert detected)');
    }
  "
elif [ -f "$CERT_HOST_DIR/admin.pem" ] && [ -f "$CERT_HOST_DIR/admin.key" ]; then
  docker exec "$CONTAINER" node -e "
    var fs = require('fs');
    var p = '/tmp/flows_merged.json';
    var f = JSON.parse(fs.readFileSync(p, 'utf8'));
    var tls = f.find(function(n) { return n.id === 'tls_tak'; });
    if (tls && (!tls.cert || tls.cert === '')) {
      tls.cert = '/certs/admin.pem';
      tls.key = '/certs/admin.key';
      fs.writeFileSync(p, JSON.stringify(f, null, 2));
      console.log('    TLS: auto-filled /certs/admin.pem (host has admin certs; nodered.pem not present)');
    }
  "
fi

# ops #1872: make a cert file readable by the Node-RED container (UID/GID 1000). A private key (*.key)
# is given to group 1000 at mode 640 instead of 644, so other accounts on the host cannot read it;
# certificates (public) stay 644. If the group cannot be changed, the key stays 644 as before:
# Node-RED losing its TAK Server certificate is worse than a world-readable key.
# `chown :1000`, not `chgrp 1000`: the console runs this script as a non-root account, where `chown`
# and `chmod` go through the broker's shims and `chgrp` has none (a box test, ops #1872, saw `chgrp`
# fail on every non-root console and the key go back to 644).
# ops #1986: every chown/chmod here gets </dev/null. On a non-root console they are the broker shim,
# which reads its caller's stdin to the end, and this function is called from inside a
# `while read` loop: without it the first call eats the rest of the path list.
# ops #2610: run as root, `chown` and `chmod` are the plain tools, and the cert folder belongs to
# the TAK Server account. There each step goes through the broker's checked step (`tak-tree`): a
# name that is a link is refused with a message that names it, and the deploy stops before it
# changes Node-RED. As the console user the step is the PATH tool as before (`command` runs it).
_nr_cert_readable() {
  local _step=(command)
  if [ "$(id -u)" -eq 0 ] && [ -f "${_TKX_BROKER:-}" ]; then
    _step=(python3 -I "$_TKX_BROKER" tak-tree --)
  fi
  case "$1" in
    *.key)
      if "${_step[@]}" chown ":1000" "$1" </dev/null 2>/dev/null; then
        "${_step[@]}" chmod 640 "$1" </dev/null
        echo "    Certs: group 1000, mode 640 $1"
      else
        "${_step[@]}" chmod 644 "$1" </dev/null
        echo "    Certs: chmod 644 $1 (could not set group 1000)"
      fi ;;
    *)
      "${_step[@]}" chmod 644 "$1" </dev/null
      echo "    Certs: chmod 644 $1" ;;
  esac
}

# Fix permissions on any certs referenced by stream TLS configs
# ops #1986: read the path list into a variable first, and give every chmod its own
# empty stdin. Run as the console user (every non-root box, incl. a Docker TAK box on
# ARM64) the PATH chmod is the broker shim, and the shim reads its caller's stdin to
# the end. Inside `docker exec ... | while read`, the first chmod (admin.pem) swallowed
# the rest of the list, so admin.key kept mode 0600 (owner uid 1001) and the Node-RED
# container (uid 1000) could not open it: no feed reached TAK Server.
_NR_TLS_PATHS="$(docker exec "$CONTAINER" node -e "
  var f = JSON.parse(require('fs').readFileSync('/tmp/flows_merged.json','utf8'));
  f.forEach(function(n) {
    if (n.type === 'tls-config' && n.cert) console.log(n.cert);
    if (n.type === 'tls-config' && n.key)  console.log(n.key);
  });
")"
while read -r CPATH; do
  [ -n "$CPATH" ] || continue
  HOST_FILE="$CERT_HOST_DIR/$(basename "$CPATH")"
  if [ -f "$HOST_FILE" ]; then
    _nr_cert_readable "$HOST_FILE"
  fi
done <<< "$_NR_TLS_PATHS"
# nodered.pem/key are referenced directly in function code (existsSync/readFileSync),
# not in a tls-config node, so they aren't caught by the loop above. Ensure they're
# readable by the Node-RED container user on every deploy.
for _NR_CERT in "$CERT_HOST_DIR/nodered.pem" "$CERT_HOST_DIR/nodered.key"; do
  if [ -f "$_NR_CERT" ]; then
    _nr_cert_readable "$_NR_CERT"
  fi
done

# ── Seed tak_settings.serverUrl when ABSENT (v10.1.25 W3) ────────────────────
# After a volume-wipe redeploy the CoT connector's host comes back empty, and an
# fqdn default breaks when DNS doesn't resolve from inside the container — the
# operator had to type the box IP by hand (Charles/NC 2026-08-05). When TAK
# Server is local (host certs present), seed serverUrl into the restored context
# ONLY if it is absent/empty. A present value — operator-set or restored — is
# never touched. Runs after the safety gate + union, before the context is
# written/pushed, so both the global.json file copy and the API restore carry it.
#
# Value is the FLEET CONSTANT host.docker.internal, NOT the console's server_ip:
# first soak night (nuc 2026-08-06) proved server_ip wrong on NAT'd boxes — it is
# the router's WAN address there, and the container dialing it needs NAT hairpin
# (ETIMEDOUT on nuc), while host.docker.internal reaches the local TAK on every
# topology (compose adds the host-gateway mapping). Cloud boxes work either way.
if [ -f "$CERT_HOST_DIR/admin.pem" ] || [ -f "$CERT_HOST_DIR/nodered.pem" ]; then
  if [ ! -f "$NR_CTX_GLOBAL" ]; then
    ( umask 077; echo '{}' > "$NR_CTX_GLOBAL" )
  fi
  _ctx_lock
  python3 - "$NR_CTX_GLOBAL" "host.docker.internal" <<'PYEOF' || echo "    serverUrl seed: FAILED (non-fatal)"
import json, sys
f, ip = sys.argv[1], sys.argv[2]
try:
    d = json.load(open(f))
    if not isinstance(d, dict): d = {}
except Exception:
    d = {}
tgt = d['default'] if isinstance(d.get('default'), dict) else d
def uw(v):
    if isinstance(v, dict) and 'msg' in v:
        m = v['msg']
        if isinstance(m, str):
            try: return json.loads(m)
            except Exception: return m
        return m
    if isinstance(v, str):
        try: return json.loads(v)
        except Exception: return v
    return v
ts = uw(tgt.get('tak_settings'))
if not isinstance(ts, dict): ts = {}
cur = ts.get('serverUrl')
if isinstance(cur, str) and cur.strip():
    print('    serverUrl seed: present (%s) - untouched' % cur.strip())
else:
    ts['serverUrl'] = ip
    tgt['tak_settings'] = ts
    json.dump(d, open(f, 'w'))
    print('    serverUrl seed: tak_settings.serverUrl <- %s (was absent)' % ip)
PYEOF
else
  echo "    serverUrl seed skipped: no local TAK certs (remote/two-server TAK)"
fi

# ── Patch settings.js on the HOST before the stop/start cycle ────────────────
# settings.js is volume-mounted into the container at /data/settings.js.  We patch
# the host file (no docker exec needed) so Node-RED reads contextStorage:localfilesystem
# on restart and picks up the global.json file copy.
#
# CRITICAL: derive the REAL host path from the container's bind-mount, NOT "$HOME".
# deploy.sh runs as root ($HOME=/root) but the container mounts the *install user's*
# home (e.g. /home/takwerx/node-red/settings.js).  Patching $HOME/node-red/settings.js
# silently edited the wrong file on every box whose install user wasn't root — so
# contextStorage/fs never landed in the mounted file, Node-RED kept context in memory
# only, and every restart/update wiped all Configurator configs.  (Fixed v0.9.50.)
echo "==> Ensuring contextStorage:localfilesystem in settings.js"
NR_SETTINGS_HOST="$(docker inspect "$CONTAINER" --format '{{range .Mounts}}{{if eq .Destination "/data/settings.js"}}{{.Source}}{{end}}{{end}}' 2>/dev/null || true)"
if [ -z "$NR_SETTINGS_HOST" ] || [ ! -f "$NR_SETTINGS_HOST" ]; then
  # Fallbacks: legacy $HOME assumption, then any single install-user home.
  if [ -f "$HOME/node-red/settings.js" ]; then
    NR_SETTINGS_HOST="$HOME/node-red/settings.js"
  else
    NR_SETTINGS_HOST="$(ls /home/*/node-red/settings.js 2>/dev/null | head -1 || true)"
  fi
fi
echo "    settings.js (mounted host file): ${NR_SETTINGS_HOST:-<not found>}"
if [ -f "$NR_SETTINGS_HOST" ]; then
  if ! grep -q 'contextStorage' "$NR_SETTINGS_HOST" 2>/dev/null; then
    echo "    $NR_SETTINGS_HOST: adding contextStorage (localfilesystem + flushInterval:0)"
    python3 - "$NR_SETTINGS_HOST" << 'PYEOF' 2>/dev/null || true
import sys, re
f = sys.argv[1]
src = open(f).read()
add = '\n  contextStorage: {\n    default: { module: "localfilesystem", config: { flushInterval: 0 } }\n  }\n};'
src2 = re.sub(r'^};\s*$', add, src, flags=re.MULTILINE)
if src2 == src:
    src2 = src.rstrip() + '\nmodule.exports = Object.assign(module.exports || {}, {\n  contextStorage: { default: { module: "localfilesystem", config: { flushInterval: 0 } } }\n});\n'
open(f, 'w').write(src2)
print('    contextStorage written to ' + f)
PYEOF
  else
    # Already present — ensure flushInterval:0 is set for synchronous writes
    if ! grep -q 'flushInterval' "$NR_SETTINGS_HOST" 2>/dev/null; then
      python3 - "$NR_SETTINGS_HOST" << 'PYEOF' 2>/dev/null || true
import sys, re
f = sys.argv[1]
src = open(f).read()
src2 = re.sub(r"(module\s*:\s*[\"']localfilesystem[\"']\s*)(})", r'\1, config: { flushInterval: 0 } }', src)
open(f, 'w').write(src2)
print('    flushInterval: 0 added to contextStorage')
PYEOF
      echo "    settings.js: flushInterval:0 patched ✓"
    else
      echo "    settings.js: contextStorage already present ✓"
    fi
  fi
  # Ensure crypto + url are exposed to function nodes. A function node cannot call
  # require() unless the module is in functionGlobalContext, and the PulsePoint
  # "Fetch + decode" node needs crypto (AES-256-CBC + MD5 key derivation) and url.
  # Without these it threw "require is not defined" on every poll, on every box.
  if ! grep -q 'nodeCrypto' "$NR_SETTINGS_HOST" 2>/dev/null; then
    python3 - "$NR_SETTINGS_HOST" << 'PYEOF' 2>/dev/null || true
import sys, re
f = sys.argv[1]
src = open(f).read()
src2 = re.sub(r'(functionGlobalContext\s*:\s*\{)',
              r'\1\n    nodeCrypto: require("crypto"),\n    nodeUrl: require("url"),', src)
if src2 != src:
    open(f, 'w').write(src2)
    print('    nodeCrypto + nodeUrl added to functionGlobalContext')
PYEOF
    echo "    settings.js: crypto + url in functionGlobalContext OK"
  else
    echo "    settings.js: crypto + url in functionGlobalContext already present OK"
  fi
  # Ensure the ws (websocket) module is exposed to function nodes. The Skydio feed opens one
  # wss:// connection per drone and a function node cannot call require() itself. Node-RED
  # bundles ws; the guarded require keeps settings.js loading on an image that does not, and
  # the Skydio feed then reports "ws module not available" instead of Node-RED failing to start.
  if ! grep -q 'nodeWs' "$NR_SETTINGS_HOST" 2>/dev/null; then
    python3 - "$NR_SETTINGS_HOST" << 'PYEOF' 2>/dev/null || true
import sys, re
f = sys.argv[1]
src = open(f).read()
ins = ('\n    nodeWs: (function(){ try { return require("ws"); } catch(e) {'
       ' try { return require("/usr/src/node-red/node_modules/ws"); } catch(e2) { return null; } } })(),')
src2 = re.sub(r'(functionGlobalContext\s*:\s*\{)', lambda m: m.group(1) + ins, src, count=1)
if src2 != src:
    open(f, 'w').write(src2)
    print('    nodeWs added to functionGlobalContext')
PYEOF
    echo "    settings.js: ws in functionGlobalContext OK"
  else
    echo "    settings.js: ws in functionGlobalContext already present OK"
  fi
  # Ensure fs is exposed to function nodes (patch host file directly — it's volume-mounted)
  if ! grep -q 'fs: require' "$NR_SETTINGS_HOST" 2>/dev/null && ! grep -q 'fs:require' "$NR_SETTINGS_HOST" 2>/dev/null; then
    python3 - "$NR_SETTINGS_HOST" << 'PYEOF' 2>/dev/null || true
import sys, re
f = sys.argv[1]
src = open(f).read()
src2 = re.sub(r'(functionGlobalContext\s*:\s*\{)', r'\1\n    fs: require("fs"),', src)
if src2 != src:
    open(f, 'w').write(src2)
    print('    fs: require added to functionGlobalContext')
PYEOF
    echo "    settings.js: fs in functionGlobalContext ✓"
  else
    echo "    settings.js: fs in functionGlobalContext already present ✓"
  fi
else
  echo "    WARNING: settings.js not found at $NR_SETTINGS_HOST"
  echo "    API-based restore (post-startup) will ensure configs survive regardless."
fi

# Verify the patch actually landed in the file the CONTAINER reads (/data/settings.js).
# This is the canary for the wrong-path bug above: if contextStorage is absent here,
# Node-RED runs memory-only and configs get wiped on the next restart.
if docker exec "$CONTAINER" grep -q 'contextStorage' /data/settings.js 2>/dev/null; then
  echo "    settings.js: contextStorage CONFIRMED in mounted /data/settings.js ✓"
else
  echo "    *** WARNING: contextStorage NOT present in the container's /data/settings.js ***"
  echo "    *** Context will be memory-only and configs WILL be wiped on restart.        ***"
  echo "    *** Mounted host file patched: ${NR_SETTINGS_HOST:-<unknown>}                ***"
fi

# Copy merged flows to host, then stop Node-RED before writing /data/flows.json.
# Writing flows.json while NR is running can hot-reload; the migration inject may run before
# global context is loaded from disk and empty state can be persisted — wiping Configurator saves.
echo "==> Installing merged flows (stop → write → restore context → start)"
_cp_outof /tmp/flows_merged.json "$NR_WORK/flows_merged.json"

# Pre-create context dirs and write context files BEFORE stopping — docker exec runs as the
# container user (node-red) so files get correct ownership. docker cp to a stopped container
# writes as root and causes EACCES on startup.
docker exec "$CONTAINER" mkdir -p /data/context/global /data/context/flow 2>/dev/null || true
if [ -f "$NR_CTX_GLOBAL" ]; then
  # SAFETY GATE: refuse to write if the new file would SHRINK any *_configs key
  # from non-empty to empty. This is the strongest never-lose-data guarantee — even
  # if the live REST backup somehow returned empty data, we keep what's on disk.
  EXISTING_CTX=$(mktemp)
  docker exec "$CONTAINER" cat /data/context/global/global.json > "$EXISTING_CTX" 2>/dev/null || echo '{}' > "$EXISTING_CTX"
  SHRINK_CHECK=$(python3 - "$EXISTING_CTX" "$NR_CTX_GLOBAL" << 'PYEOF' 2>/dev/null
import json, sys
def load(fn):
    try: d = json.load(open(fn))
    except: return {}
    if isinstance(d, dict) and 'default' in d and isinstance(d['default'], dict): d = d['default']
    return d if isinstance(d, dict) else {}
def unwrap(v):
    if isinstance(v, dict) and 'msg' in v:
        m = v['msg']
        if isinstance(m, str):
            try: return json.loads(m)
            except: return m
        return m
    if isinstance(v, str):
        try: return json.loads(v)
        except: return v
    return v
def count(v):
    v = unwrap(v)
    if isinstance(v, list): return len(v)
    if isinstance(v, dict): return len(v)
    return 0
old = load(sys.argv[1])
new = load(sys.argv[2])
shrunk = []
for k in ('arcgis_configs','tc_configs','pp_configs','skydio_configs','tak_settings','ipaws_config'):
    o, n = count(old.get(k)), count(new.get(k))
    if o > 0 and n == 0:
        shrunk.append(f'{k}: {o} -> 0')
if shrunk:
    print('SHRINK_DETECTED: ' + '; '.join(shrunk))
PYEOF
)
  if echo "$SHRINK_CHECK" | grep -q '^SHRINK_DETECTED'; then
    echo "    !! REFUSING to overwrite global.json — would shrink data:"
    echo "    !! $SHRINK_CHECK"
    echo "    !! Keeping existing on-disk context. New backup is at $NR_CTX_GLOBAL."
    rm -f "$EXISTING_CTX"
  else
    docker exec "$CONTAINER" sh -c "cat > /data/context/global/global.json" < "$NR_CTX_GLOBAL" 2>/dev/null \
      || { docker cp "$NR_CTX_GLOBAL" "$CONTAINER:/data/context/global/global.json" \
           && docker exec --user root "$CONTAINER" chown 1000:1000 /data/context/global/global.json; }
    echo "    Context file: written to /data/context/global/global.json"
    rm -f "$EXISTING_CTX"
  fi
  unset EXISTING_CTX SHRINK_CHECK
fi
if [ -f "$NR_CTX_FLOW_CFG" ]; then
  docker exec "$CONTAINER" sh -c "cat > /data/context/flow/flow_arcgis_cfg.json" < "$NR_CTX_FLOW_CFG" 2>/dev/null \
    || { docker cp "$NR_CTX_FLOW_CFG" "$CONTAINER:/data/context/flow/flow_arcgis_cfg.json" \
         && docker exec --user root "$CONTAINER" chown 1000:1000 /data/context/flow/flow_arcgis_cfg.json; }
  echo "    Context file: restored flow tab (legacy)"
fi

# v10.1.6: write merged flows + creds via _cp_into (plain docker cp, or the
# exec-pipe fallback on hardened /certs:ro boxes) to the RUNNING container as the
# node-red user — correct ownership (no EACCES), broker-safe on non-root boxes,
# and never trips the read-only cert mounts — then restart to load them. Replaces
# the old `docker stop -> docker cp -> docker start`, whose docker cp aborts on
# /certs/admin.key:ro boxes (CORAZ/aws) even with the container stopped, because
# docker resolves the RO bind mounts regardless of run state. Node-RED only
# rewrites flows.json on an explicit editor Deploy, never on shutdown, so writing
# it live and restarting is safe.
_cp_into "$NR_WORK/flows_merged.json" /data/flows.json
# Restore credentials file so TLS cert data survives the deploy
if [ -f "$NR_WORK/flows_cred_backup.json" ]; then
  _cp_private_into "$NR_WORK/flows_cred_backup.json" /data/flows_cred.json
  echo "    Credentials: restored"
fi

# ── Seed the tls_tak key passphrase when MISSING (v10.1.25 W3) ────────────────
# A module uninstall -> redeploy (compose down -v) destroys flows_cred.json AND
# the _credentialSecret in .config.runtime.json — every node credential silently
# dies; the context restore brings configs back but credentials are NOT context
# (Charles/NC 2026-08-05: had to re-enter the cert password by hand). When TAK
# Server is local and the console passed the known cert password
# (NR_TAK_CERT_PASS env, ground-truthed by _get_tak_cert_password), seed the
# tls_tak passphrase into flows_cred.json ONLY when it has no passphrase —
# operator-set custom passphrases are never overwritten. Password travels via
# stdin (never on a command line). Runs before the restart so Node-RED loads it.
if [ -n "${NR_TAK_CERT_PASS:-}" ] && { [ -f "$CERT_HOST_DIR/admin.key" ] || [ -f "$CERT_HOST_DIR/nodered.key" ]; }; then
  cat > "$NR_WORK/_nr_seed_cred.js" <<'JSEOF'
var fs = require('fs');
var crypto = require('crypto');
var pw = '';
process.stdin.on('data', function(c){ pw += c; });
process.stdin.on('end', function(){
  pw = pw.replace(/\r?\n+$/, '');
  if (!pw) { console.log('tls_tak passphrase seed skipped: empty password on stdin'); return; }
  var CRED = '/data/flows_cred.json';
  var RUNTIME = '/data/.config.runtime.json';
  // Secret resolution mirrors Node-RED: settings credentialSecret (env
  // NR_CREDENTIAL_SECRET via settings.js) wins, else _credentialSecret from
  // .config.runtime.json, else generate one and persist it for Node-RED to adopt.
  var secret = process.env.NR_CREDENTIAL_SECRET || null;
  var runtime = {};
  try { runtime = JSON.parse(fs.readFileSync(RUNTIME, 'utf8')) || {}; } catch(e) {}
  if (!secret) secret = runtime._credentialSecret || null;
  var generated = false;
  if (!secret) {
    secret = crypto.randomBytes(32).toString('hex');
    runtime._credentialSecret = secret;
    try { fs.unlinkSync(RUNTIME); } catch(e) {}
    fs.writeFileSync(RUNTIME, JSON.stringify(runtime));
    generated = true;
  }
  var key = crypto.createHash('sha256').update(secret).digest();
  var raw = null;
  try { raw = JSON.parse(fs.readFileSync(CRED, 'utf8')); } catch(e) {
    if (e.code && e.code !== 'ENOENT') { console.log('tls_tak passphrase seed skipped: cannot read flows_cred.json (' + e.code + ')'); return; }
    raw = null;
  }
  var creds = {};
  var undecryptable = false;
  var plaintext = false;
  if (raw && typeof raw === 'object') {
    if (typeof raw['$'] === 'string') {
      // aes-256-ctr, key=sha256(secret), iv=first 32 hex chars — Node-RED's own format
      try {
        var iv = Buffer.from(raw['$'].substring(0, 32), 'hex');
        var dec = crypto.createDecipheriv('aes-256-ctr', key, iv);
        creds = JSON.parse(dec.update(raw['$'].substring(32), 'base64', 'utf8') + dec.final('utf8'));
      } catch(e) { undecryptable = true; creds = {}; }
    } else {
      plaintext = true;
      creds = raw;
    }
  }
  var existing = (creds && creds.tls_tak) || {};
  if (existing.passphrase) { console.log('tls_tak passphrase: present - untouched (only-when-empty)'); return; }
  creds.tls_tak = Object.assign({}, existing, { passphrase: pw });
  var out;
  if (plaintext && !undecryptable) {
    out = creds;  // keep the unencrypted format this box already uses
  } else {
    var iv2 = crypto.randomBytes(16);
    var enc = crypto.createCipheriv('aes-256-ctr', key, iv2);
    out = { '$': iv2.toString('hex') + enc.update(JSON.stringify(creds), 'utf8', 'base64') + enc.final('base64') };
  }
  try { fs.unlinkSync(CRED); } catch(e) {}  // prior docker cp may have left it root-owned
  fs.writeFileSync(CRED, JSON.stringify(out));
  console.log('tls_tak passphrase: SEEDED from console settings' +
    (generated ? ' (new credential secret persisted)' : '') +
    (undecryptable ? ' (old flows_cred.json undecryptable with current secret - re-created; its credentials were already unrecoverable)' : ''));
});
JSEOF
  _cp_into "$NR_WORK/_nr_seed_cred.js" /tmp/_nr_seed_cred.js
  printf '%s' "$NR_TAK_CERT_PASS" | docker exec -i "$CONTAINER" node /tmp/_nr_seed_cred.js 2>&1 | sed 's/^/    /' \
    || echo "    tls_tak passphrase seed FAILED (non-fatal — credential can be entered in the Configurator)"
  docker exec "$CONTAINER" rm -f /tmp/_nr_seed_cred.js 2>/dev/null || true
elif [ -z "${NR_TAK_CERT_PASS:-}" ]; then
  echo "    tls_tak passphrase seed skipped: NR_TAK_CERT_PASS not in env (manual run?)"
fi

rm -f "$NR_WORK/flows_current.json" "$NR_WORK/flows_cred_backup.json" "$NR_WORK/flows_merged.json"

docker restart -t 30 "$CONTAINER"
# Belt-and-suspenders: fix any files that fell through to docker cp path (runs fast, before Node-RED opens files)
VOLUME_PATH=$(docker inspect "$CONTAINER" --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Source}}{{end}}{{end}}' 2>/dev/null || true)
if [ -n "$VOLUME_PATH" ] && [ -d "$VOLUME_PATH/context" ]; then
  chown -R 1000:1000 "$VOLUME_PATH/context" 2>/dev/null || true
fi
docker exec "$CONTAINER" sh -c "rm -f /tmp/flows_*.json /tmp/build-flows.js /tmp/configurator.html" 2>/dev/null || true

# ── Post-startup API context restore (belt-and-suspenders) ────────────────────
# Push the backed-up context via the new /config/deploy-restore Node-RED endpoint.
# This works regardless of contextStorage backend — sets values directly in live memory.
# Combined with the file copy above (localfilesystem) this is a double guarantee.
echo "==> Waiting for Node-RED to be ready..."
NR_READY=false
for _i in $(seq 1 30); do
  if docker exec "$CONTAINER" curl -sf --max-time 3 http://localhost:1880/context/global > /dev/null 2>&1; then
    NR_READY=true
    echo "    Node-RED ready (${_i}s)"
    break
  fi
  sleep 1
done

if [ "$NR_READY" = "true" ] && [ -f "$NR_CTX_GLOBAL" ]; then
  echo "==> Pushing context via REST API (/config/deploy-restore)..."
  # Copy the host backup to a temp path the container owns (Node-RED never writes here).
  # Then use -d @path inside the container — avoids all stdin/bash redirection issues.
  # v10.1.6: exec-pipe transport (RO-cert boxes fail docker-cp-into-running-container).
  # ops #2548 (Security): the file holds the Skydio token and viewer password, so it is mode 600
  # inside the container too. Pipe it in as the node-red user (never docker cp: that makes a
  # root-owned 600 file the in-container curl, also node-red, could not read).
  # ops #3013: 10.5.1 pushed this same name with docker cp, so an update from 10.5.1 finds a
  # root-owned (and 644) file. Container /tmp is sticky and the container drops all caps, so
  # node-red cannot rm or overwrite it; `set -e` then stopped this script and skipped the restore
  # and the latest.json snapshot. Remove it as root first (root owns it, so the sticky bit allows it).
  docker exec --user root "$CONTAINER" rm -f /tmp/ctx_deploy_restore.json 2>/dev/null || true
  docker exec -i "$CONTAINER" sh -c 'umask 077; rm -f /tmp/ctx_deploy_restore.json; cat > /tmp/ctx_deploy_restore.json' < "$NR_CTX_GLOBAL"
  _RESTORE_RESP=$(docker exec "$CONTAINER" curl -sf --max-time 15 \
    -X POST http://localhost:1880/config/deploy-restore \
    -H 'Content-Type: application/json' \
    -d @/tmp/ctx_deploy_restore.json 2>/dev/null || echo "")
  docker exec "$CONTAINER" rm -f /tmp/ctx_deploy_restore.json 2>/dev/null || true
  if echo "$_RESTORE_RESP" | grep -q '"ok":true'; then
    _KEYS=$(echo "$_RESTORE_RESP" | grep -o '"restored":\[[^]]*\]' || echo "")
    echo "    Context restored via API ✓  $_KEYS"
    # latest.json snapshot moved OUT of this branch (v10.1.25 W2) — see below.
  else
    echo "    WARNING: API restore returned: $_RESTORE_RESP"
    echo "    Context may still be loaded from the file written above — check the UI."
  fi
elif [ "$NR_READY" = "false" ]; then
  echo "    WARNING: Node-RED did not become ready within 30s — skipping API restore"
  echo "    Config file was already written to /data/context/global/global.json"
fi

# ── Unconditional latest.json snapshot (v10.1.25 W2) ──────────────────────────
# The old write lived inside the API-restore "ok":true branch only, so deploys
# taking any other path never wrote it — boxes with no Configurator saves had an
# EMPTY /data/config-backups (test12: empty since Apr 24 while deploys ran
# green) → Emergency Restore had no entry and the next deploy's union lost an
# input. Now it runs at the end of EVERY deploy that reached a ready container,
# reading LIVE post-restore context (delete-authoritative), with NEVER-SHRINK:
# if the new snapshot has fewer configs in any of arcgis/tc/pp than the existing
# latest.json, union by configName instead of overwrite (v0.9.50 rules — this
# never resurrects a delete, because saves AND deletes rewrite latest.json
# synchronously via CFG_BACKUP_SNIPPET). Every outcome is logged — silence was
# the bug. Shape stays identical to CFG_BACKUP_SNIPPET's write.
if [ "$NR_READY" = "true" ]; then
  cat > "$NR_WORK/_nr_write_latest.js" <<'JSEOF'
var fs = require('fs');
var http = require('http');
var KEYS = ['arcgis_configs', 'tc_configs', 'pp_configs', 'skydio_configs'];
function uw(v){ if (v && typeof v === 'object' && !Array.isArray(v) && ('msg' in v)) { var m = v.msg; if (typeof m === 'string') { try { return JSON.parse(m); } catch(e) { return m; } } return m; } if (typeof v === 'string') { try { return JSON.parse(v); } catch(e) { return v; } } return v; }
http.get('http://localhost:1880/context/global', function(r){
  var b = ''; r.on('data', function(c){ b += c; });
  r.on('end', function(){
    try {
      var d = JSON.parse(b);
      if (d.default) d = d.default;
      var snap = {
        timestamp: new Date().toISOString(),
        arcgis_configs: uw(d.arcgis_configs) || [],
        tc_configs:     uw(d.tc_configs)     || [],
        tak_settings:   uw(d.tak_settings)   || {},
        ipaws_config:   uw(d.ipaws_config)   || {},
        pp_configs:     uw(d.pp_configs)     || [],
        skydio_configs: uw(d.skydio_configs) || []
      };
      KEYS.forEach(function(k){ if (!Array.isArray(snap[k])) snap[k] = []; });
      if (typeof snap.tak_settings !== 'object' || Array.isArray(snap.tak_settings) || !snap.tak_settings) snap.tak_settings = {};
      if (typeof snap.ipaws_config !== 'object' || Array.isArray(snap.ipaws_config) || !snap.ipaws_config) snap.ipaws_config = {};
      var prev = null;
      try { prev = JSON.parse(fs.readFileSync('/data/config-backups/latest.json', 'utf8')); } catch(e) { prev = null; }
      var mode = 'overwrite';
      if (prev && typeof prev === 'object') {
        KEYS.forEach(function(k){
          var oldL = Array.isArray(prev[k]) ? prev[k] : [];
          if (snap[k].length < oldL.length) {
            // NEVER-SHRINK: union by configName, live (new) wins on name conflict
            var seen = {}; var out = [];
            snap[k].concat(oldL).forEach(function(c){
              var name = (c && typeof c === 'object') ? (c.configName || c.name) : null;
              var kk = (name == null) ? ('__noname__' + out.length) : String(name);
              if (seen[kk]) return;
              seen[kk] = 1; out.push(c);
            });
            snap[k] = out;
            mode = 'union(never-shrink)';
          }
        });
        if (!Object.keys(snap.tak_settings).length && prev.tak_settings && Object.keys(prev.tak_settings).length) { snap.tak_settings = prev.tak_settings; mode = 'union(never-shrink)'; }
        if (!Object.keys(snap.ipaws_config).length && prev.ipaws_config && Object.keys(prev.ipaws_config).length) { snap.ipaws_config = prev.ipaws_config; mode = 'union(never-shrink)'; }
      }
      fs.mkdirSync('/data/config-backups', { recursive: true });
      try { fs.unlinkSync('/data/config-backups/latest.json'); } catch(e) {}
      // Mode 600: a Skydio feed keeps its API token in this file.
      fs.writeFileSync('/data/config-backups/latest.json', JSON.stringify(snap, null, 2), { mode: 0o600 });
      try { fs.chmodSync('/data/config-backups/latest.json', 0o600); } catch(e) {}
      console.log('Backup: wrote /data/config-backups/latest.json [' + mode + '] arcgis=' +
        snap.arcgis_configs.length + ' tc=' + snap.tc_configs.length + ' pp=' + snap.pp_configs.length + ' skydio=' + snap.skydio_configs.length);
    } catch(e) {
      console.log('Backup: latest.json write SKIPPED: ' + e.message);
    }
  });
}).on('error', function(e){ console.log('Backup: latest.json write SKIPPED: context fetch failed: ' + e.message); });
JSEOF
  _cp_into "$NR_WORK/_nr_write_latest.js" /tmp/_nr_write_latest.js
  docker exec "$CONTAINER" node /tmp/_nr_write_latest.js 2>&1 | sed 's/^/    /' \
    || echo "    Backup: latest.json write FAILED (non-fatal)"
  docker exec "$CONTAINER" rm -f /tmp/_nr_write_latest.js 2>/dev/null || true
else
  echo "    Backup: latest.json write skipped: Node-RED not ready"
fi

# Always clean up host temp files
rm -f "$NR_CTX_GLOBAL" "$NR_CTX_FLOW_CFG"

echo ""
echo "==> Deploy complete."
echo "    Configurator configs persist in Node-RED global context on the Docker volume (restored on each deploy)."
echo "    Open Node-RED editor, verify, hit Deploy."
