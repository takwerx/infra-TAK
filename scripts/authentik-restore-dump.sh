#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
#
# Put an Authentik database dump back: drop the database and make it again from the dump.
# Run it on the TAK host as root (ops #1751).
#
# Why this exists: the Update button dumps the Authentik database before it moves Authentik to a new
# release family (for example 2026.8.7 to 2026.11.0). The new version changes the database in a way the
# old version cannot read. If the move fails, that dump is the only way back. A plain
# `pg_restore --clean` over the changed database does NOT work: it removes only what is in the dump,
# so the new tables stay behind. The old version starts, and the next Update then fails with
# `relation "authentik_admin_systemsettings" already exists`.
#
# What it does, in order. The live database is not touched until step 5, and a failure before step 5
# leaves it as it was (Authentik is started again):
#   1. check the dump (path, archive contents)
#   2. stop Authentik server, worker, LDAP outpost and pgbouncer (the database container stays up)
#   3. keep a copy of the CURRENT database next to the other backups (the way back from this command)
#   4. restore the dump into a NEW database (authentik_restore) and check it
#   5. drop the live database, rename the new one to its name
#   6. put the Authentik tag back (.env and compose file) and start everything
#
# Usage:
#   sudo bash authentik-restore-dump.sh [--yes] [--check] [--tag VERSION | --keep-tag] [--dir DIR] [--allow-compose] DUMP
#     DUMP        /var/lib/infratak-backups/<label>/authentik.pgdump
#     --tag       the Authentik version that wrote the dump (read from premove.json next to it when absent)
#     --keep-tag  leave .env and the compose file as they are
#     --dir       the Authentik compose folder (default: found from the running database container)
#     --check     only check the dump and say what would happen; change nothing
#     --yes       do not ask
#     --allow-compose  start the compose file as it is, after you read what the check said about it
#
# Before it changes anything, it checks what it is about to start and to write: the compose file
# must not ask for host access (a privileged service, a host folder outside the Authentik folder,
# the Docker socket in any service but Authentik's own worker), and .env and the compose file must
# be plain files of the folder's owner.
set -euo pipefail

PG=authentik-postgresql-1
ROOT="${AK_RESTORE_BACKUP_ROOT:-/var/lib/infratak-backups}"
TMPDB=authentik_restore
YES=0; CHECK=0; TAG=""; KEEP_TAG=0; DIR=""; DUMP=""; ALLOW_COMPOSE=0

die() { echo "ERROR: $*" >&2; exit 1; }
say() { echo "== $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --yes) YES=1 ;;
    --check) CHECK=1 ;;
    --keep-tag) KEEP_TAG=1 ;;
    --allow-compose) ALLOW_COMPOSE=1 ;;
    --tag) [ $# -ge 2 ] || die "--tag needs a version"; TAG="$2"; shift ;;
    --dir) [ $# -ge 2 ] || die "--dir needs a folder"; DIR="$2"; shift ;;
    -h|--help) sed -n '2,37p' "$0"; exit 0 ;;
    -*) die "unknown option: $1" ;;
    *) [ -z "$DUMP" ] || die "only one dump file"; DUMP="$1" ;;
  esac
  shift
done
[ -n "$DUMP" ] || die "give the dump file. Example: bash $0 $ROOT/authentik-family-move-<time>/authentik.pgdump"

if [ "${AK_RESTORE_ROOT_CHECK:-yes}" != skip ] && [ "$(id -u)" != 0 ]; then
  die "run this as root (sudo bash $0 ...)"
fi
command -v docker >/dev/null || die "docker was not found"

# ── 1. the dump ──────────────────────────────────────────────────────────────
REAL=$(realpath -e -- "$DUMP" 2>/dev/null) || die "no such file: $DUMP"
case "$REAL" in
  "$ROOT"/*/authentik*.pgdump) ;;
  *) die "the dump must be $ROOT/<label>/authentik*.pgdump (got $REAL)" ;;
esac
LABEL_DIR=$(dirname "$REAL")
[[ "$(basename "$LABEL_DIR")" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || die "odd backup folder name"
[ -s "$REAL" ] || die "the dump is empty: $REAL"

if [ "$KEEP_TAG" = 0 ] && [ -z "$TAG" ] && [ -r "$LABEL_DIR/premove.json" ]; then
  TAG=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("from",""))' "$LABEL_DIR/premove.json" 2>/dev/null || true)
fi
if [ "$KEEP_TAG" = 0 ]; then
  [ -n "$TAG" ] || die "this dump has no premove.json, so say which Authentik version wrote it: --tag 2026.8.7 (or --keep-tag)"
  [[ "$TAG" =~ ^[0-9]{4}\.[0-9]{1,2}\.[0-9]{1,3}(-[0-9A-Za-z][0-9A-Za-z.-]*)?$ ]] || die "not an Authentik version: $TAG"
fi

RUNNING=$(docker ps --filter "name=^${PG}$" --format '{{.Names}}')
[ "$RUNNING" = "$PG" ] || die "the database container $PG is not running. Start it first: cd <authentik folder> && docker compose up -d postgresql"
PGUSER=$(docker exec "$PG" printenv POSTGRES_USER) ; PGDB=$(docker exec "$PG" printenv POSTGRES_DB)
[[ "$PGUSER" =~ ^[A-Za-z_][A-Za-z0-9_]*$ && "$PGDB" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die "odd database name or role in the container"

if [ -z "$DIR" ]; then
  DIR=$(docker inspect --format '{{ index .Config.Labels "com.docker.compose.project.working_dir" }}' "$PG" 2>/dev/null || true)
fi
[ -f "$DIR/docker-compose.yml" ] || [ -f "$DIR/compose.yml" ] || die "cannot find the Authentik compose folder (got '$DIR'). Use --dir"
cd "$DIR"
DIR=$(pwd -P)
OWNER_UID=$(stat -c %u .)

# ── the Authentik folder: what root is about to start and to write ────────────
# One small Python program (system python, -I), used three ways:
#   file FILE UID            FILE is a plain file of UID with one name; a link is not followed
#   retag FILE env|compose TAG UID   the same test, then the tag is written through that one handle
#   compose FOLDER           the compose model (docker compose config, JSON on stdin) asks for no host access
PYTOOL=$(cat <<'PY'
import errno, json, os, re, stat, sys

SOCKETS = ('/var/run/docker.sock', '/run/docker.sock')
SECOPT_OK = ('no-new-privileges', 'no-new-privileges:true', 'no-new-privileges=true')


def open_plain(path, owner, flags):
    try:
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        sys.exit('%s: %s' % (path, 'is a link, not a plain file' if e.errno == errno.ELOOP else e.strerror))
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        sys.exit('%s: not a plain file' % path)
    if st.st_nlink != 1:
        sys.exit('%s: has a second name (hard link)' % path)
    if st.st_uid != owner:
        sys.exit('%s: owned by uid %d, but the Authentik folder is owned by uid %d' % (path, st.st_uid, owner))
    return fd


def retag(path, kind, tag, owner):
    fd = open_plain(path, owner, os.O_RDWR)
    with os.fdopen(fd, 'r+', encoding='utf-8', errors='surrogateescape', newline='') as f:
        old = f.read()
        if kind == 'env':
            new = re.sub(r'(?m)^([ \t]*AUTHENTIK_TAG[ \t]*=[ \t]*).*$', lambda m: m.group(1) + tag, old)
        else:
            new = re.sub(r'AUTHENTIK_TAG:-[^}\n]+', lambda m: 'AUTHENTIK_TAG:-' + tag, old)
        if new != old:
            f.seek(0)
            f.truncate()
            f.write(new)


def inside(path, base):
    real = os.path.realpath(path)
    return real == base or real.startswith(base + os.sep)


def stock_worker(name, svc, services):
    # Authentik's own compose file gives its worker the Docker socket (for outposts it starts by
    # itself). infra-TAK takes that mount out, but a box can still hold it, and a restore during
    # an outage must not stop there. Only that one service may have it: named worker, the same
    # image as the server service, command "worker", no other entrypoint.
    server = services.get('server')
    cmd = svc.get('command')
    if isinstance(cmd, str):
        cmd = cmd.split()
    return bool(name == 'worker' and isinstance(server, dict) and svc.get('image')
                and svc.get('image') == server.get('image')
                and cmd == ['worker'] and not svc.get('entrypoint'))


def compose(folder):
    try:
        model = json.loads(sys.stdin.read())
    except ValueError:
        sys.exit('the compose file could not be read (docker compose config gave no model)')
    base = os.path.realpath(folder)
    bad = []
    notes = []
    services = model.get('services') or {}
    for name in sorted(services):
        svc = services[name]
        if not isinstance(svc, dict):
            continue
        if svc.get('privileged') is True:
            bad.append('service %s: privileged (full host access)' % name)
        for key, why in (('cap_add', 'adds kernel capabilities'), ('devices', 'passes a host device'),
                         ('device_cgroup_rules', 'opens host devices'),
                         ('volumes_from', "reuses another container's mounts"),
                         ('runtime', 'picks a different container runtime')):
            if svc.get(key):
                bad.append('service %s: %s (%s)' % (name, key, why))
        for key in ('pid', 'ipc', 'uts', 'userns_mode', 'cgroup', 'network_mode'):
            if str(svc.get(key) or '').strip().lower() == 'host':
                bad.append('service %s: %s: host (shares a host namespace)' % (name, key))
        for opt in svc.get('security_opt') or []:
            if str(opt).strip() not in SECOPT_OK:
                bad.append('service %s: security_opt %s' % (name, opt))
        for vol in svc.get('volumes') or []:
            if isinstance(vol, dict):
                kind, src = vol.get('type'), str(vol.get('source') or '')
            else:
                src = str(vol).split(':', 1)[0]
                kind = 'bind' if src.startswith(('/', '.', '~')) else 'volume'
            if kind != 'bind':
                continue
            if os.path.realpath(src) in SOCKETS or src.rstrip('/') in SOCKETS:
                if stock_worker(name, svc, services):
                    notes.append("service worker mounts the Docker socket, as Authentik's own compose file does. "
                                 'infra-TAK does not need this mount and takes it out at Update Now')
                else:
                    bad.append('service %s: mounts the Docker socket (%s). Only the Authentik worker '
                               '(same image as server, command worker) may have it' % (name, src))
            elif not inside(src, base):
                bad.append('service %s: mounts %s, a host folder outside %s' % (name, src, base))
    volumes = model.get('volumes') or {}
    for name in sorted(volumes):
        opts = (volumes[name] or {}).get('driver_opts') if isinstance(volumes[name], dict) else None
        dev = str((opts or {}).get('device') or '')
        if dev.startswith('/') and (os.path.realpath(dev) in SOCKETS or not inside(dev, base)):
            bad.append('volume %s: is the host folder %s, outside %s' % (name, dev, base))
    for line in bad:
        print('   - ' + line)
    if not bad:
        for line in sorted(set(notes)):
            print('   note: ' + line)
    sys.exit(3 if bad else 0)


if sys.argv[1] == 'file':
    os.close(open_plain(sys.argv[2], int(sys.argv[3]), os.O_RDONLY))
elif sys.argv[1] == 'retag':
    retag(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]))
elif sys.argv[1] == 'compose':
    compose(sys.argv[2])
PY
)
pytool() { python3 -I -c "$PYTOOL" "$@"; }

# 0 = fine (or the operator passed --allow-compose). Else it prints why and returns 1.
compose_is_safe() {
  [ "$ALLOW_COMPOSE" = 0 ] || return 0
  local model found
  if ! model=$(docker compose config --format json 2>/dev/null); then
    echo "   - docker compose config could not read the compose file in $DIR"
    return 1
  fi
  if found=$(pytool compose "$DIR" 2>&1 <<< "$model"); then
    [ -z "$found" ] || echo "$found"      # notes only
    return 0
  fi
  echo "$found"
  return 1
}

say "checking the Authentik folder $DIR"
if ! WHY=$(compose_is_safe); then
  echo "!! this command starts the Authentik compose file as root, and the file asks for host access:" >&2
  echo "$WHY" >&2
  die "nothing was changed. Look at the compose file in $DIR. If every line above is meant to be there, run again with --allow-compose"
fi
[ -z "$WHY" ] || echo "$WHY"
if [ "$KEEP_TAG" = 0 ]; then
  for F in .env docker-compose.yml compose.yml; do
    [ -e "$F" ] || [ -L "$F" ] || continue
    WHY=$(pytool file "$F" "$OWNER_UID" 2>&1) || die "this command writes the Authentik tag into $DIR/$F, and that is not safe: $WHY. Nothing was changed. Put a plain file there (owner: the owner of $DIR), or use --keep-tag and set the tag by hand"
  done
fi

say "checking the dump $REAL"
TOC=$(docker exec -i "$PG" pg_restore --list < "$REAL") || die "pg_restore cannot read this dump"
# A here-string, not `echo | grep -q`: grep -q quits at the first match, echo then gets SIGPIPE, and
# `pipefail` turns that into a failed check on a big dump (found on a real box, ops #1751).
grep -q 'django_migrations' <<< "$TOC" || die "this does not look like an Authentik dump (no django_migrations table)"
SIZE=$(stat -c %s "$REAL")
echo "   $(grep -c . <<< "$TOC") entries, $((SIZE / 1024)) KB, taken by Authentik ${TAG:-(tag not changed)}"

FREE_KB=$(df -Pk "$ROOT" | awk 'NR==2 {print $4}')
NEED_KB=$(( (SIZE * 4) / 1024 + 262144 ))
[ "$FREE_KB" -ge "$NEED_KB" ] || die "not enough free disk for the restore: ${FREE_KB} KB free, about ${NEED_KB} KB needed"

if [ "$CHECK" = 1 ]; then
  say "check only: the dump is good. Run again without --check to restore it."
  exit 0
fi

cat <<EOF

This will REPLACE the Authentik database ($PGDB) with the dump:
  $REAL
  Everything Authentik did after the dump was taken is lost (users, groups, tokens made since).
  A copy of the current database is kept first, so this command can be undone.
  Authentik is stopped for a few minutes. TAK sign-in through Authentik stops meanwhile.
EOF
if [ "$YES" != 1 ]; then
  ANSWER=""
  read -r -p "Type 'restore' to go on: " ANSWER || true
  [ "$ANSWER" = restore ] || die "stopped. Nothing was changed."
fi

STAMP=$(date -u +%Y%m%d-%H%M%S)

start_all() {
  local why
  if ! why=$(compose_is_safe); then
    echo "   (not started: the compose file in $DIR changed while this command ran and now asks for host access. Check it, then start it by hand)"
    echo "$why"
    return 0
  fi
  docker compose up -d >/dev/null 2>&1 || echo "   (docker compose up -d failed: start it by hand in $DIR)"
}
SWAPPED=0
cleanup() {
  rc=$?
  if [ "$rc" != 0 ] && [ "$SWAPPED" = 0 ]; then
    echo "!! stopped before the swap: the live database is as it was." >&2
    docker exec "$PG" psql -U "$PGUSER" -d postgres -c "DROP DATABASE IF EXISTS $TMPDB WITH (FORCE)" >/dev/null 2>&1 || true
    say "starting Authentik again"
    start_all
  fi
}
trap cleanup EXIT

# ── 2. stop everything that uses the database ────────────────────────────────
say "stopping Authentik server, worker, LDAP outpost and pgbouncer"
mapfile -t USERS < <(docker compose config --services | grep -v -x -E 'postgresql|redis' || true)
[ "${#USERS[@]}" = 0 ] || docker compose stop "${USERS[@]}" >/dev/null

# ── 3. keep the current database ─────────────────────────────────────────────
BEFORE="$ROOT/authentik-before-restore-$STAMP"
say "keeping a copy of the current database: $BEFORE/authentik.pgdump"
umask 077
mkdir -p "$BEFORE"
docker exec "$PG" pg_dump -U "$PGUSER" -Fc "$PGDB" > "$BEFORE/authentik.pgdump" || die "could not copy the current database. Nothing was changed."
[ -s "$BEFORE/authentik.pgdump" ] || die "the copy of the current database is empty. Nothing was changed."

# ── 4. restore into a NEW database and check it ──────────────────────────────
say "restoring the dump into a new database ($TMPDB)"
docker exec "$PG" psql -U "$PGUSER" -d postgres -v ON_ERROR_STOP=1 \
  -c "DROP DATABASE IF EXISTS $TMPDB WITH (FORCE)" -c "CREATE DATABASE $TMPDB OWNER $PGUSER" >/dev/null
docker exec -i "$PG" pg_restore -U "$PGUSER" --no-owner -d "$TMPDB" < "$REAL" || die "pg_restore failed. The live database was not touched."
N=$(docker exec "$PG" psql -U "$PGUSER" -d "$TMPDB" -tA -c "SELECT count(*) FROM django_migrations")
[ "${N:-0}" -gt 0 ] 2>/dev/null || die "the restored database holds no Authentik migrations. The live database was not touched."
echo "   restored: $N migrations recorded"

# ── 5. swap ──────────────────────────────────────────────────────────────────
say "replacing the live database"
SWAPPED=1
docker exec "$PG" psql -U "$PGUSER" -d postgres -v ON_ERROR_STOP=1 \
  -c "DROP DATABASE $PGDB WITH (FORCE)" -c "ALTER DATABASE $TMPDB RENAME TO $PGDB" >/dev/null \
  || die "the swap failed half way. The restored copy is the database $TMPDB, and the old one is in $BEFORE. Rename by hand: ALTER DATABASE $TMPDB RENAME TO $PGDB;"

# ── 6. the tag, then start ───────────────────────────────────────────────────
if [ "$KEEP_TAG" = 0 ]; then
  say "setting the Authentik tag to $TAG"
  # Rewrite in place through one handle, never `sed -i` and no copy beside the file: the console
  # user owns these files and must still own them, and a link in their place is not followed.
  retag() {  # retag FILE env|compose
    [ -e "$1" ] || [ -L "$1" ] || return 0
    local why
    why=$(pytool retag "$1" "$2" "$TAG" "$OWNER_UID" 2>&1) || die "the database is restored, but the tag was NOT written: $why. Set AUTHENTIK_TAG to $TAG in $DIR/$1 by hand, then run: cd $DIR && docker compose up -d"
  }
  retag .env env
  retag docker-compose.yml compose
  retag compose.yml compose
fi
say "starting Authentik"
if ! WHY=$(compose_is_safe); then
  echo "$WHY" >&2
  die "the database is restored, but Authentik was NOT started: the compose file in $DIR changed while this command ran and now asks for host access. Check it, then run: cd $DIR && docker compose up -d"
fi
docker compose up -d >/dev/null
printf '{"restored_at":"%s","tag":"%s","dump":"%s"}\n' "$STAMP" "${TAG:-}" "$REAL" > "$LABEL_DIR/restored.json"

OK=0
for _ in $(seq 1 60); do
  ST=$(docker ps --filter name=authentik-server-1 --format '{{.Status}}' || true)
  case "$ST" in *"(healthy)"*) OK=1; break ;; esac
  sleep 5
done
if [ "$OK" = 1 ]; then
  say "done: Authentik server is healthy on ${TAG:-its current tag}, with the data from the dump."
else
  echo "!! the database is restored but the server is not healthy after 5 minutes. Check: cd $DIR && docker compose logs --tail 50 server" >&2
  exit 2
fi
