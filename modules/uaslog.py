# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Michael Leckliter
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""TAK UAS Log: drone flight logs, equipment and maintenance (cfd2474/TAK_UAS_Log).

One container and one data volume per instance. A box holds one main instance, one per
agency, or both; each has its own data, address, Authentik application and access group.

Releases: Update follows the newest GitHub release, like EUD Remote Assist. A release is
installed only when its tag is signed by a trusted key and GitHub attests that the release
workflow built the image from the commit of that tag. The pinned release below is what a
box installs when GitHub names nothing usable; its commit and its image are recorded here.

Imports nothing from app.py; every seam arrives through ctx.
"""
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

from . import register_module, job_log, job_start, job_state
from . import uaslog_access as access
from . import uaslog_instances as names

KEY = 'uaslog'
OPS = 'uaslog_ops'          # job slot of everything but deploy: update, backup, repair, remove
REPO = 'cfd2474/TAK_UAS_Log'
REPO_URL = 'https://github.com/%s.git' % REPO
IMAGE = 'ghcr.io/cfd2474/open-dronelog'      # the image kept the project's earlier name

PIN_TAG = 'v4.13.0'
PIN_SHA = '8bfb59602f84f8c6d85e0340dc10b53e6184a976'
PIN_IMAGE = IMAGE + '@sha256:18a4373c567d0c9255b85c0670a0303aac711ea2a2e8f4fd958e417e8f39ede7'

# The workflow that builds the images. An attestation of any other file is refused.
RELEASE_WORKFLOW = '.github/workflows/release.yml'
# cosign v3.1.7 (amd64 and arm64), which checks the attestations
COSIGN = ('ghcr.io/sigstore/cosign/cosign'
          '@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d')

# The publisher's release keys. Changing this list is a security change: add a new key
# before removing the old one, so that no release in between is unverifiable.
# The key is this project's own, so whoever signs ATLAS releases cannot sign these. There is
# no recovery key yet: when this key is lost, updates wait for a new infra-TAK version.
ALLOWED_SIGNERS = (
    ('release',
     'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGOt7AAsbuIkE8ZmrKKfDi4LzJXrc+3zqLquHUIsK1/G'),
)

DATA_PATH = '/data/drone-logbook'
CADDYFILE = '/etc/caddy/Caddyfile'
# What works without Authentik: `(name, methods, exact path)`. A flight controller cannot sign
# in; the app checks its upload key itself. Nothing else may be added without a check of its
# own in the app: a profile without a password has no login, so Authentik is the only gate
# of /api/*. That holds for /mcp too, which stays behind Authentik.
#
# The pilot list answers with the name, agency and pilot ID of the pilots in the key's own
# profile, so whoever holds an upload key can read those three.
DEVICE_CALLS = (('logs', 'POST', '/upload/v1/logs'),
                ('status', 'GET HEAD', '/upload/v1/status'),
                ('pilots', 'GET', '/upload/v1/pilots.csv'))
START_TIMEOUT = 120
KEEP_BACKUPS = 5
MIN_FREE_BYTES = 3 * 1024 ** 3
MASTER_KEY = 'PROFILE_CREATION_PASS'

# A deployment made by hand from the project's own README, which can be adopted.
LEGACY_CONTAINER = 'open-dronelog'
# Settings an adopted deployment keeps. The rest is written by this module.
KEPT_ENV = (MASTER_KEY, 'DJI_API_KEY', 'SESSION_TTL_HOURS', 'MANAGER_OVERVIEW',
            'COLLECT_ADB_B_DATA', 'DEFAULT_PROFILE_PASSWORD', 'CHAT_ALLOW_PRIVATE_PROVIDERS')

_TAG_RE = re.compile(r'v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)')
_DIGEST_RE = re.compile(re.escape(IMAGE) + r'@sha256:[0-9a-f]{64}')
_VOLUME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
_SETTINGS_LOCK = threading.Lock()

# $1 save|restore, $2 file name. Runs as root in the container; the archive holds secrets
# (upload keys, the chat key), so it is made 600 and handed to the console's user.
_TOOL_SCRIPT = '''set -eu
f="/backups/$2"
case "$1" in
  save)
    umask 077
    tar -C %(data)s -czf "$f.part" .
    tar -tzf "$f.part" >/dev/null
    chown %(owner)s "$f.part"
    mv "$f.part" "$f" ;;
  restore)
    tar -tzf "$f" >/dev/null
    find %(data)s -mindepth 1 -delete
    tar -C %(data)s -xzpf "$f" ;;
  *) exit 2 ;;
esac'''


class UaslogError(RuntimeError):
    """Something went wrong in a way the operator can read."""


# ── Settings ─────────────────────────────────────────────────────────────────

def load_instances(settings):
    return [dict(i) for i in settings.get(names.INSTANCES_KEY) or []]


def ready_instances(settings):
    return [i for i in load_instances(settings) if i.get('ready')]


def _store_instance(ctx, inst, remove=False):
    with _SETTINGS_LOCK:
        s = ctx['load_settings']()
        iid = names.instance_id(inst)
        rows = [i for i in load_instances(s) if names.instance_id(i) != iid]
        if not remove:
            rows.append(dict(inst))
        rows.sort(key=lambda i: (i.get('slug') is not None, i.get('slug') or ''))
        s[names.INSTANCES_KEY] = rows
        s['uaslog_enabled'] = any(i.get('ready') for i in rows)
        ctx['save_settings'](s)


def base_dir():
    return os.path.expanduser('~/uaslog')


def instance_dir(inst):
    return os.path.join(base_dir(), names.instance_id(inst))


def main_host(ctx, settings):
    return ctx['_get_service_domain'](settings, KEY)


def host_of(ctx, settings, inst):
    return names.instance_host(main_host(ctx, settings), inst.get('slug'))


# ── Docker ───────────────────────────────────────────────────────────────────

def _docker(ctx, *args, timeout=60):
    return subprocess.run(ctx['_sudo_wrap'](['docker'] + list(args)),
                          capture_output=True, text=True, timeout=timeout)


def _tail(result, limit=400):
    return ((result.stderr or '').strip() or (result.stdout or '').strip())[-limit:]


def _compose(ctx, inst, action, what, timeout=300):
    r = ctx['_broker_compose'](instance_dir(inst), action, timeout=timeout)
    if r.returncode != 0:
        raise UaslogError('%s failed: %s' % (what, _tail(r)))
    return r


def _volume_exists(ctx, name):
    return _docker(ctx, 'volume', 'inspect', name).returncode == 0


def free_port(instances):
    """A loopback port nothing on this box listens on."""
    used = {i.get('port') for i in instances}
    for port in range(names.BASE_PORT, names.BASE_PORT + 200):
        if port in used:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            # a connection that is still closing does not make a port taken
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(('127.0.0.1', port))
                return port
            except OSError:
                continue
    raise UaslogError('no free local port between %d and %d'
                      % (names.BASE_PORT, names.BASE_PORT + 199))


# ── The running app ──────────────────────────────────────────────────────────

def _http(port, path, headers=None, timeout=5):
    """`(status, body)` of the app itself, past Caddy. Status 0: no answer."""
    req = urllib.request.Request('http://127.0.0.1:%d%s' % (port, path), headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, ''
    except (OSError, ValueError):
        return 0, ''


def running_version(port):
    status, body = _http(port, '/api/version')
    try:
        version = json.loads(body).get('version') if status == 200 else None
    except (ValueError, AttributeError):
        version = None
    return version if isinstance(version, str) and _TAG_RE.fullmatch('v' + version) else ''


def healthy(port, version=None):
    """The web server, the backend and the database answer (401 is a locked profile)."""
    have = running_version(port)
    if not have or (version and have != version):
        return False
    return 0 < _http(port, '/api/flights')[0] < 500


def _wait_healthy(port, version=None, timeout=None):
    deadline = time.monotonic() + (START_TIMEOUT if timeout is None else timeout)
    while True:
        if healthy(port, version):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(2)


def flight_counts(port):
    """{profile: flights}. A profile with a password cannot be counted and is None."""
    status, body = _http(port, '/api/profiles')
    if status != 200:
        return {}
    counts = {}
    for row in json.loads(body):
        profile = row.get('name') if isinstance(row, dict) else row
        got, flights = _http(port, '/api/flights', {'X-Profile': str(profile)}, timeout=30)
        counts[str(profile)] = len(json.loads(flights)) if got == 200 else None
    return counts


# ── Releases ─────────────────────────────────────────────────────────────────

def version_tuple(text):
    m = _TAG_RE.fullmatch('v' + str(text or '').lstrip('v'))
    return tuple(int(p) for p in m.groups()) if m else ()


def _git(*args, timeout=120):
    repo = os.path.join(base_dir(), 'source.git')
    return subprocess.run(['git', '-C', repo, '-c', 'safe.directory=' + repo] + list(args),
                          capture_output=True, timeout=timeout)


def check_signature(raw, tag, commit, signers=None):
    """Refuse a tag object unless it is `tag`, on `commit`, signed by a trusted key.

    The `tag` header counts as much as the signature: an old signed tag pushed under a
    newer name still has a valid signature. `ssh-keygen` instead of `git verify-tag`,
    because that needs git config naming a program."""
    cut = raw.find(b'-----BEGIN SSH SIGNATURE-----')
    if cut < 0:
        raise UaslogError('release %s is not signed' % tag)
    payload, signature = raw[:cut], raw[cut:]
    header = payload.split(b'\n\n', 1)[0].decode('utf-8', 'replace').splitlines()
    if 'tag ' + tag not in header or 'object ' + commit not in header:
        raise UaslogError('the signed tag of release %s describes another release' % tag)
    with tempfile.TemporaryDirectory() as tmp:
        allowed, sig = os.path.join(tmp, 'signers'), os.path.join(tmp, 'sig')
        with open(allowed, 'w', encoding='utf-8', newline='\n') as f:
            for who, key in signers or ALLOWED_SIGNERS:
                f.write('%s namespaces="git" %s\n' % (who, key))
        with open(sig, 'wb') as f:
            f.write(signature)
        for who, _key in signers or ALLOWED_SIGNERS:
            r = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', allowed, '-I', who,
                                '-n', 'git', '-s', sig],
                               input=payload, capture_output=True, timeout=30)
            if r.returncode == 0:
                return who
    raise UaslogError('release %s is signed, but not by a trusted key' % tag)


def _verified_commit(tag):
    """The commit of a release tag, after its signature and VERSION file were checked."""
    repo = os.path.join(base_dir(), 'source.git')
    if not os.path.isdir(repo):
        os.makedirs(base_dir(), mode=0o700, exist_ok=True)
        r = subprocess.run(['git', 'init', '-q', '--bare', repo], capture_output=True, timeout=30)
        if r.returncode != 0:
            raise UaslogError('git init failed: ' + r.stderr.decode('utf-8', 'replace')[-200:])
    ref = 'refs/tags/' + tag
    r = _git('fetch', '-q', '--no-tags', '--depth=1', REPO_URL, '+%s:%s' % (ref, ref))
    if r.returncode != 0:
        raise UaslogError('release %s could not be read from GitHub: %s'
                          % (tag, r.stderr.decode('utf-8', 'replace').strip()[-200:]))
    commit = _git('rev-parse', ref + '^{commit}').stdout.decode().strip()
    check_signature(_git('cat-file', 'tag', ref).stdout, tag, commit)
    if tag == PIN_TAG and commit != PIN_SHA:
        raise UaslogError('release %s was moved to another commit' % tag)
    version = _git('show', commit + ':VERSION').stdout.decode('utf-8', 'replace').strip()
    if 'v' + version != tag:
        raise UaslogError('release %s holds version %s' % (tag, version[:20] or 'nothing'))
    return commit


def newest_release(ctx, plog):
    """`{'version', 'commit'}` of the newest GitHub release. Raises when it is unusable."""
    tag = ctx['_gh_latest_release_tag'](REPO, fresh=True, live_only=True) or ''
    if not tag:
        raise UaslogError('GitHub names no release')
    if not _TAG_RE.fullmatch(tag):
        raise UaslogError('the newest release has no plain version number')
    if version_tuple(tag) < version_tuple(PIN_TAG):
        raise UaslogError('the newest release %s is older than %s' % (tag, PIN_TAG))
    commit = _verified_commit(tag)
    plog('  ✓ Release %s checked (commit %s)' % (tag, commit[:12]))
    return {'version': tag[1:], 'commit': commit}


def release_to_deploy(ctx, plog):
    """`(release, image)`: the newest release, or the pinned one when that is unusable."""
    try:
        rel = newest_release(ctx, plog)
        return rel, pull_image(ctx, rel, plog)
    except (UaslogError, OSError, subprocess.SubprocessError) as e:
        plog('  ⚠ %s. Installing the release tested with infra-TAK, %s.' % (e, PIN_TAG))
        rel = {'version': PIN_TAG[1:], 'commit': PIN_SHA}
        return rel, pull_image(ctx, rel, plog)


def pull_image(ctx, rel, plog):
    """Download the release and return it by digest, so nothing can change under the tag.

    The pinned release is downloaded by its recorded digest, so it does not depend on the
    tag. Any other needs GitHub's own statement that the release workflow built this image
    from the commit of the tag."""
    pinned = rel['commit'] == PIN_SHA
    ref = PIN_IMAGE if pinned else '%s:%s' % (IMAGE, rel['version'])
    if shutil.disk_usage(base_dir()).free < MIN_FREE_BYTES:
        raise UaslogError('at least 3 GB of free disk space is needed')
    plog('  Downloading %s ...' % ref)
    r = _docker(ctx, 'pull', '-q', ref, timeout=1800)
    if r.returncode != 0:
        raise UaslogError('the image could not be downloaded: ' + _tail(r))
    if pinned:
        plog('  ✓ Image is the one tested with infra-TAK')
        return PIN_IMAGE
    r = _docker(ctx, 'image', 'inspect', '--format', '{{json .RepoDigests}}', ref)
    try:
        image = next((d for d in json.loads(r.stdout or '') or [] if _DIGEST_RE.fullmatch(d)), None)
    except ValueError:
        image = None
    if not image:
        raise UaslogError('the image of %s has no digest' % rel['version'])
    check_attestation(ctx, image, rel)
    plog('  ✓ Image was built by the release workflow from commit %s' % rel['commit'][:12])
    return image


def check_attestation(ctx, image, rel):
    """Refuse an image without a valid build attestation. cosign runs in a container that has
    no capabilities, no host folder and nothing it can write to; its exit code is the answer."""
    r = _docker(ctx, 'run', '--rm', '--read-only', '--tmpfs', '/tmp', '--cap-drop', 'ALL',
                '--security-opt', 'no-new-privileges:true', '-m', '512m',
                '-e', 'HOME=/tmp', '-e', 'TUF_ROOT=/tmp/tuf', COSIGN,
                'verify-attestation', '--type', 'slsaprovenance1',
                '--certificate-oidc-issuer', 'https://token.actions.githubusercontent.com',
                '--certificate-identity', 'https://github.com/%s/%s@refs/tags/v%s'
                % (REPO, RELEASE_WORKFLOW, rel['version']),
                '--certificate-github-workflow-sha', rel['commit'], image, timeout=300)
    if r.returncode != 0:
        raise UaslogError('the image of %s has no valid build attestation: %s'
                          % (rel['version'], (_tail(r) or 'cosign gave no reason').splitlines()[-1]))


# ── Files of one instance ────────────────────────────────────────────────────

def _write_private(path, text):
    """Write a 600 file and move it into place, so no wider or half copy ever exists."""
    fd, tmp = tempfile.mkstemp(prefix='.uaslog.', dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def read_env(inst):
    try:
        with open(os.path.join(instance_dir(inst), '.env'), encoding='utf-8') as f:
            rows = f.read().splitlines()
    except FileNotFoundError:
        return {}
    return {k: v[1:-1] for k, _, v in (r.partition('=') for r in rows) if k in KEPT_ENV}


def env_text(env):
    """Single quotes keep `$` as it is. A value that could end them is refused."""
    for k, v in env.items():
        if "'" in v or any(ord(c) < 32 for c in v):
            raise UaslogError('the value of %s holds a quote or a line break' % k)
    return ''.join("%s='%s'\n" % (k, env[k]) for k in KEPT_ENV if env.get(k))


def compose_text(inst, image, env_keys):
    d = names.derive(inst)
    owner = '%d:%d' % (getattr(os, 'getuid', lambda: 0)(), getattr(os, 'getgid', lambda: 0)())
    script = (_TOOL_SCRIPT % {'data': DATA_PATH, 'owner': owner}).replace('$', '$$')
    environment = ['DATA_DIR=' + DATA_PATH, 'RUST_LOG=info', 'KEEP_UPLOADED_FILES=true',
                   'ODL_MCP_ENABLED=false'] + ['%s=${%s}' % (k, k) for k in env_keys]
    probe = ("fetch('http://127.0.0.1/api/version').then(r=>process.exit(r.ok?0:1))"
             ".catch(()=>process.exit(1))")
    q = json.dumps
    return '\n'.join([
        '# Written by infra-TAK. Changes are lost at the next update.',
        'name: ' + d['project'],
        'services:',
        '  app:',
        '    image: ' + q(image),
        '    container_name: ' + d['container'],
        '    restart: unless-stopped',
        '    ports: [%s]' % q('127.0.0.1:%d:80' % inst['port']),
        '    environment: ' + q(environment),
        '    volumes: [%s]' % q('data:' + DATA_PATH),
        '    labels: ' + q({'infratak.module': KEY, 'infratak.instance': d['id']}),
        '    mem_limit: 2g',
        '    security_opt: ["no-new-privileges:true"]',
        # nginx starts as root, opens its logs and hands its workers to www-data
        '    cap_drop: [ALL]',
        '    cap_add: [CHOWN, DAC_OVERRIDE, SETGID, SETUID]',
        '    logging: {driver: json-file, options: {max-size: "10m", max-file: "5"}}',
        '    healthcheck:',
        '      test: ' + q(['CMD', 'node', '-e', probe]),
        '      interval: 30s',
        '      timeout: 10s',
        '      retries: 3',
        '      start_period: 60s',
        '  backup:',
        '    image: ' + q(image),
        '    profiles: [tools]',
        '    network_mode: none',
        '    security_opt: ["no-new-privileges:true"]',
        # tar restores owners and modes
        '    cap_drop: [ALL]',
        '    cap_add: [CHOWN, DAC_OVERRIDE, FOWNER]',
        '    entrypoint: ' + q(['/bin/sh', '-c', script, 'backup']),
        '    volumes: ' + q(['data:' + DATA_PATH, './backups:/backups:z']),
        # external: Compose must never offer to recreate a volume that holds flight logs
        'volumes:',
        '  data: {external: true, name: %s}' % q(d['volume']),
        ''])


def write_files(inst, image, env=None):
    folder = instance_dir(inst)
    os.makedirs(os.path.join(folder, 'backups'), mode=0o700, exist_ok=True)
    env = dict(read_env(inst) if env is None else env)
    # Without it, everybody who can sign in may create and delete profiles.
    env.setdefault(MASTER_KEY, secrets.token_urlsafe(18))
    _write_private(os.path.join(folder, '.env'), env_text(env))
    _write_private(os.path.join(folder, 'docker-compose.yml'),
                   compose_text(inst, image, [k for k in KEPT_ENV if env.get(k)]))


def backups(inst):
    """Newest first: [{'name', 'bytes', 'time'}]."""
    folder = os.path.join(instance_dir(inst), 'backups')
    try:
        files = [f for f in os.listdir(folder) if f.endswith('.tgz')]
    except OSError:
        return []
    rows = []
    for name in files:
        st = os.stat(os.path.join(folder, name))
        rows.append({'name': name, 'bytes': st.st_size, 'time': int(st.st_mtime)})
    return sorted(rows, key=lambda r: (r['time'], r['name']), reverse=True)


def _save_data(ctx, inst, version, plog):
    """Archive the volume. The app must be stopped: DuckDB files change while it runs."""
    name = 'data-v%s-%s.tgz' % (version or 'unknown', time.strftime('%Y%m%d-%H%M%S'))
    _compose(ctx, inst, 'run --rm --no-deps -T backup save ' + name, 'The backup', timeout=3600)
    plog('  ✓ Data backed up: ' + os.path.join(instance_dir(inst), 'backups', name))
    for old in backups(inst)[KEEP_BACKUPS:]:
        os.unlink(os.path.join(instance_dir(inst), 'backups', old['name']))
    return name


def _start(ctx, inst, version=None):
    _compose(ctx, inst, 'up -d --no-build app', 'Starting the container', timeout=600)
    if not _wait_healthy(inst['port'], version):
        r = _docker(ctx, 'logs', '--tail', '15', names.derive(inst)['container'])
        raise UaslogError('the app did not answer within %d seconds. Its last log lines: %s'
                          % (START_TIMEOUT, ((r.stdout or '') + (r.stderr or ''))[-600:]))


# ── Authentik ────────────────────────────────────────────────────────────────

def _authentik(ctx, settings):
    token = (ctx['_get_authentik_env_value'](settings, 'AUTHENTIK_TOKEN') or
             ctx['_get_authentik_env_value'](settings, 'AUTHENTIK_BOOTSTRAP_TOKEN'))
    if not token:
        raise UaslogError('Authentik is not installed. It protects the sign-in, so deploy it first')
    return access.Api(ctx['_get_authentik_api_url'](settings), token)


def _flow(api, designation, prefer):
    rows = api.results('flows/instances/?designation=%s&ordering=slug' % designation)
    if not rows:
        raise UaslogError('Authentik has no %s flow yet. Wait until it has started' % designation)
    return next((f['pk'] for f in rows if prefer(f.get('slug', ''))), rows[0]['pk'])


def ensure_sign_in(ctx, inst, plog):
    """Provider, application, group and policy of one instance, then the outpost.

    The outpost comes last: until then no request can be let through, so the application
    is never reachable without its policy. Raises when any part is missing."""
    settings = ctx['load_settings']()
    host = host_of(ctx, settings, inst)
    api = _authentik(ctx, settings)
    url = 'https://' + ctx['_pub_hostport'](host)
    d = names.derive(inst)
    providers = api.results('providers/proxy/?page_size=500')
    provider = (next((p for p in providers if p.get('name') == d['provider']), None) or
                next((p for p in providers
                      if (p.get('external_host') or '').rstrip('/') == url), None))
    taken = provider and provider.get('assigned_application_slug')
    if provider and provider.get('name') != d['provider']:
        # Two providers for one address would leave the outpost to pick one.
        if not inst.get('adopted'):
            raise UaslogError('the Authentik provider "%s" already serves %s'
                              % (provider.get('name'), host))
        plog('  ✓ Using the existing Authentik provider "%s"' % provider['name'])
    else:
        body = {'name': d['provider'], 'mode': 'forward_single', 'external_host': url,
                'cookie_domain': '.' + settings.get('fqdn', '').split(':')[0],
                'authorization_flow': _flow(api, 'authorization', lambda s: 'implicit' in s),
                'invalidation_flow': _flow(api, 'invalidation', lambda s: 'provider' not in s),
                'access_token_validity': 'hours=24'}
        if provider:
            # an operator's own session length stays
            if provider.get('access_token_validity') not in (None, '', 'hours=1'):
                body['access_token_validity'] = provider['access_token_validity']
            api.call('providers/proxy/%s/' % provider['pk'], body, method='PATCH')
        else:
            provider = api.call('providers/proxy/', body, method='POST')
        plog('  ✓ Authentik provider for ' + url)
    if taken and taken != d['app_slug']:
        inst['ak_slug'] = taken
        d = names.derive(inst)
    if not taken:
        if api.find('core/applications/', 'slug', d['app_slug']):
            api.call('core/applications/%s/' % d['app_slug'], {'provider': provider['pk']},
                     method='PATCH')
        else:
            api.call('core/applications/', {
                'name': d['app_name'], 'slug': d['app_slug'], 'provider': provider['pk'],
                'open_in_new_tab': True}, method='POST')
        plog('  ✓ Authentik application "%s"' % d['app_name'])
    if access.ensure_group(api, d['group']):
        plog('  ✓ Authentik group "%s" created' % d['group'])
    access.ensure(api, d['app_slug'], d['id'], d['group'], plog)
    ctx['_outpost_add_providers_safe'](api.url, api.headers, [provider['pk']], plog=plog)
    if not _on_outpost(api, provider['pk']):
        raise UaslogError('the sign-in provider was not added to the Authentik outpost')
    ctx['_w1_reassert_app_mfa'](plog)      # a new application on a Hardened box needs MFA too


def _on_outpost(api, pk, tries=30):
    """Adding a provider restarts Authentik, so it may need a while to answer."""
    for attempt in range(tries):
        try:
            return any(pk in (o.get('providers') or [])
                       for o in api.results('outposts/instances/?page_size=100'))
        except (OSError, ValueError):
            if attempt + 1 < tries:
                time.sleep(5)
    return False


# ── Caddy ────────────────────────────────────────────────────────────────────

def served_by_hand(host, operator_blocks):
    """True when the operator's own part of the Caddyfile has a site for this host. A second
    one would make Caddy refuse the whole file, and every site of the box with it."""
    site = re.compile(r'^(?:[^\s#{][^#{]*[\s,])?(?:https?://)?%s(?::\d+)?(?=[\s,{]|$)'
                      % re.escape(host), re.M | re.I)
    return bool(host and site.search(operator_blocks or ''))


def operator_blocks(ctx):
    try:
        text = ctx['_read_priv'](CADDYFILE) or ''
    except Exception:
        return ''
    return text.partition(ctx['CADDYFILE_USER_BLOCKS_MARKER'])[2]


def append_caddy_site(lines, host, port, authentik, ak_up, strip_header, emit_rescue, root_url,
                      forward_auth_lines):
    """One instance's site. Everything needs Authentik but the DEVICE_CALLS; without
    Authentik the whole site is closed.

    Caddy matches the decoded and cleaned path but sends the original on, and
    `/api/x%2F..%2F..%2Fupload/v1/status` cleans to an upload path. So the path is written
    anew before the app sees it."""
    lines += ['# TAK UAS Log', host + ' {']
    if authentik:
        up = '127.0.0.1:%d' % port
        lines += ['    header Strict-Transport-Security "max-age=31536000;"',
                  '    route {',
                  '        ' + strip_header]
        for name, methods, path in DEVICE_CALLS:
            matcher = '@uaslog_' + name
            lines += ['        %s {' % matcher,
                      '            method ' + methods,
                      '            path ' + path,
                      '        }',
                      '        handle %s {' % matcher,
                      '            rewrite * ' + path,
                      '            reverse_proxy ' + up,
                      '        }']
        emit_rescue(root_url)
        lines.append('        reverse_proxy /outpost.goauthentik.io/* ' + ak_up)
        lines += forward_auth_lines
        # streamed answers (chat) must not be held back
        lines += ['        reverse_proxy %s {' % up, '            flush_interval -1', '        }',
                  '    }']
    else:
        lines.append('    respond "TAK UAS Log needs Authentik in front of it." 503')
    lines += ['}', '']


def _publish(ctx, plog):
    ctx['generate_caddyfile'](ctx['load_settings']())
    if not ctx['_caddy_reload'](plog):
        raise UaslogError('Caddy did not accept the new configuration. See the Caddy page')
    plog('  ✓ Caddy reloaded')


# ── Adopting a deployment made by hand ───────────────────────────────────────

def read_legacy(ctx):
    """What `open-dronelog` runs as, or None when there is no such container."""
    r = _docker(ctx, 'inspect', LEGACY_CONTAINER)
    if r.returncode != 0:
        return None
    c = json.loads(r.stdout)[0]
    data = [m for m in c.get('Mounts') or [] if m.get('Destination') == DATA_PATH]
    others = [m.get('Destination') for m in c.get('Mounts') or [] if m.get('Destination') != DATA_PATH]
    binding = ((c.get('HostConfig') or {}).get('PortBindings') or {}).get('80/tcp') or [{}]
    port = int(binding[0].get('HostPort') or 0)
    env = dict(e.split('=', 1) for e in (c.get('Config') or {}).get('Env') or [] if '=' in e)
    info = {'volume': data[0].get('Name') if data and data[0].get('Type') == 'volume' else '',
            'port': port, 'running': bool((c.get('State') or {}).get('Running')),
            'restart': ((c.get('HostConfig') or {}).get('RestartPolicy') or {}).get('Name') or 'no',
            'version': running_version(port) if port else '',
            'env': {k: env[k] for k in KEPT_ENV if env.get(k)}, 'problem': ''}
    if not _VOLUME_RE.fullmatch(info['volume'] or ''):
        info['problem'] = 'Its data is not in a named Docker volume.'
    elif others:
        info['problem'] = 'It has extra folders mounted (%s), which this module does not support.' % ', '.join(others)
    elif not port:
        info['problem'] = 'It publishes no fixed port.'
    elif not info['running'] or not info['version']:
        info['problem'] = 'It must be running version 4.11.0 or later.'
    return info


def _start_legacy(ctx, legacy):
    _docker(ctx, 'update', '--restart=' + legacy['restart'], LEGACY_CONTAINER)
    r = _docker(ctx, 'start', LEGACY_CONTAINER)
    if r.returncode != 0 or not _wait_healthy(legacy['port']):
        raise UaslogError('the previous container "%s" did not start again' % LEGACY_CONTAINER)


def _adopt(ctx, inst, legacy, rel, image, plog):
    """Run the existing data in our container, on the same port. The old container is kept,
    stopped, and started again when anything goes wrong."""
    before = flight_counts(legacy['port'])
    write_files(inst, image, env=legacy['env'])
    backup = None
    plog('  Stopping the existing container ...')
    try:
        _docker(ctx, 'update', '--restart=no', LEGACY_CONTAINER)
        r = _docker(ctx, 'stop', '-t', '30', LEGACY_CONTAINER, timeout=90)
        if r.returncode != 0:
            raise UaslogError('the existing container could not be stopped: ' + _tail(r))
        backup = _save_data(ctx, inst, legacy['version'], plog)
        _start(ctx, inst, rel['version'])
        after = flight_counts(inst['port'])
        if after != before:
            raise UaslogError('the flights do not match: %s before, %s after' % (before, after))
    except Exception:
        plog('  ✗ Going back to the existing container ...')
        ctx['_broker_compose'](instance_dir(inst), 'down', timeout=120)
        try:
            _start_legacy(ctx, legacy)
        except UaslogError:
            if not backup:
                raise
            # the new version may have changed the database
            _docker(ctx, 'stop', '-t', '30', LEGACY_CONTAINER, timeout=90)
            _compose(ctx, inst, 'run --rm --no-deps -T backup restore ' + backup,
                     'Restoring the backup', timeout=3600)
            _start_legacy(ctx, legacy)
        plog('  ✓ The existing container is running again')
        raise
    plog('  ✓ Same flights as before: %s' % ', '.join(
        '%s %s' % (p, 'locked' if n is None else n) for p, n in sorted(after.items())))


# ── Deploy ───────────────────────────────────────────────────────────────────

def deploy_params(ctx, data):
    """`(params, error)` for one deploy request."""
    if job_state(OPS)['running']:
        return None, 'Another TAK UAS Log job is running. Wait for it to finish.'
    settings = ctx['load_settings']()
    if not (settings.get('fqdn') or '').strip():
        return None, 'Set up a domain on the Caddy page first.'
    slug = None
    if data.get('agency_specific'):
        slug, err = names.validate_slug(data.get('slug'))
        if err:
            return None, err
    current = names.by_id(load_instances(settings), slug or names.MAIN_ID)
    if current and current.get('ready'):
        return None, 'There is already a deployment for %s.' % (slug or 'the main instance')
    name, err = names.validate_agency_name(data.get('agency_name') if slug else '')
    if err:
        return None, err
    adopt, host = bool(data.get('adopt')), ''
    if adopt:
        if slug:
            return None, 'An existing deployment becomes the main instance.'
        host, err = names.validate_host(data.get('host'))
        if err:
            return None, err
        others = [i for i in ready_instances(settings) if i.get('slug')]
        if others and host != main_host(ctx, settings):
            return None, ('The agency addresses are built from the main one, so it cannot change '
                          'while agencies are deployed.')
    return {'slug': slug, 'agency_name': name, 'adopt': adopt, 'host': host}, None


def deploy(ctx, job, params):
    plog = lambda m: job_log(KEY, m)      # noqa: E731
    settings = ctx['load_settings']()
    slug, adopt = params.get('slug'), params.get('adopt')
    inst = names.make(slug, 0, params.get('agency_name', ''))
    d = names.derive(inst)
    recorded = False
    old_domain = settings.get('uaslog_domain')
    try:
        plog('━━━ Step 1/6: Checks ━━━')
        _authentik(ctx, settings)
        if ctx['_docker_probe']()[0] != 0 and not ctx['_install_docker_engine'](plog):
            raise UaslogError('Docker could not be installed')
        legacy = read_legacy(ctx) if adopt else None
        if adopt:
            if not legacy:
                raise UaslogError('there is no container named "%s"' % LEGACY_CONTAINER)
            if legacy['problem']:
                raise UaslogError('the existing deployment cannot be adopted. ' + legacy['problem'])
            inst.update(port=legacy['port'], volume=legacy['volume'], adopted=True)
        else:
            inst['port'] = free_port(load_instances(settings))
        plog('✓ %s, local port %d' % (d['label'], inst['port']))

        plog('━━━ Step 2/6: Release ━━━')
        os.makedirs(base_dir(), mode=0o700, exist_ok=True)
        rel, image = release_to_deploy(ctx, plog)
        if adopt and version_tuple(legacy['version']) > version_tuple(rel['version']):
            raise UaslogError('the existing deployment runs %s, which is newer than %s'
                              % (legacy['version'], rel['version']))
        inst.update(version=rel['version'], image=image)

        plog('━━━ Step 3/6: Starting ━━━')
        _store_instance(ctx, inst)
        recorded = True
        d = names.derive(inst)
        if adopt:
            _adopt(ctx, inst, legacy, rel, image, plog)
        else:
            kept = _volume_exists(ctx, d['volume'])
            if not kept:
                r = _docker(ctx, 'volume', 'create', d['volume'])
                if r.returncode != 0:
                    raise UaslogError('the data volume could not be made: ' + _tail(r))
            write_files(inst, image)
            if kept:
                plog('  Data of an earlier deployment was found and is used again.')
                _save_data(ctx, inst, 'kept', plog)
            _start(ctx, inst, rel['version'])
        plog('✓ Version %s is running' % rel['version'])

        plog('━━━ Step 4/6: Sign-in ━━━')
        if params.get('host') and params['host'] != main_host(ctx, ctx['load_settings']()):
            _set_domain(ctx, params['host'])
        ensure_sign_in(ctx, inst, plog)

        plog('━━━ Step 5/6: Address ━━━')
        inst['ready'] = True
        _store_instance(ctx, inst)
        _publish(ctx, plog)
        settings = ctx['load_settings']()
        host = host_of(ctx, settings, inst)
        if served_by_hand(host, operator_blocks(ctx)):
            plog('  %s keeps using your own entry in the Caddyfile.' % host)

        plog('━━━ Step 6/6: Done ━━━')
        plog('✓ https://%s' % ctx['_pub_hostport'](host))
        plog('  Add people to the Authentik group "%s" to let them in.' % d['group'])
        if adopt:
            plog('  The old container "%s" is stopped and kept. Remove it when you are satisfied.'
                 % LEGACY_CONTAINER)
        job.update({'running': False, 'complete': True, 'error': False})
    except Exception as e:
        plog('✗ Deploy failed: %s' % e)
        if recorded:
            _undo_deploy(ctx, inst, legacy, old_domain, plog)
        job.update({'running': False, 'complete': False, 'error': True})


def _undo_deploy(ctx, inst, legacy, old_domain, plog):
    """Leave the box as it was. The data volume always stays."""
    try:
        ctx['_broker_compose'](instance_dir(inst), 'down', timeout=120)
        if legacy and not healthy(legacy['port']):
            _start_legacy(ctx, legacy)
            plog('  ✓ The existing container is running again')
    except Exception as e:
        plog('  ⚠ Cleaning up: %s' % e)
    was_ready = inst.get('ready')
    _store_instance(ctx, inst, remove=True)
    if ctx['load_settings']().get('uaslog_domain') != old_domain:
        _set_domain(ctx, old_domain)
    if was_ready:
        try:
            _publish(ctx, plog)
        except Exception as e:
            plog('  ⚠ Cleaning up: %s' % e)


def _set_domain(ctx, host):
    with _SETTINGS_LOCK:
        s = ctx['load_settings']()
        if host:
            s['uaslog_domain'] = host
        else:
            s.pop('uaslog_domain', None)
        ctx['save_settings'](s)


# ── Update, backup, repair, remove ───────────────────────────────────────────

def update_instance(ctx, inst, rel, plog):
    """Move one instance to `rel`. The previous version is put back when it does not start."""
    old_image = inst.get('image')
    old_version = running_version(inst['port']) or inst.get('version') or ''
    if version_tuple(old_version) > version_tuple(rel['version']):
        raise UaslogError('version %s is newer than the release %s' % (old_version, rel['version']))
    if old_version == rel['version'] and old_version == inst.get('version'):
        plog('  ✓ Already at %s' % old_version)
        return
    if not old_image:
        raise UaslogError('the installed image is not known')
    image = pull_image(ctx, rel, plog)
    write_files(inst, old_image)           # the backup tool, also on an older layout
    _compose(ctx, inst, 'stop app', 'Stopping', timeout=120)
    try:
        backup = _save_data(ctx, inst, old_version, plog)
    except Exception:
        _start(ctx, inst)
        raise
    try:
        write_files(inst, image)
        _start(ctx, inst, rel['version'])
    except Exception as e:
        plog('  ✗ %s' % e)
        plog('  Putting version %s back ...' % old_version)
        write_files(inst, old_image)
        try:
            _start(ctx, inst)
        except UaslogError:
            _compose(ctx, inst, 'stop app', 'Stopping', timeout=120)
            _compose(ctx, inst, 'run --rm --no-deps -T backup restore ' + backup,
                     'Restoring the backup', timeout=3600)
            _start(ctx, inst)
        raise UaslogError('version %s did not start. Version %s is running again'
                          % (rel['version'], old_version))
    inst.update(version=rel['version'], image=image)
    _store_instance(ctx, inst)
    if image != old_image:
        _docker(ctx, 'image', 'rm', old_image)       # refused while another instance uses it
    plog('  ✓ Version %s is running' % rel['version'])


def _update_job(ctx, iids):
    plog = lambda m: job_log(OPS, m)      # noqa: E731
    rel = newest_release(ctx, plog)
    for n, iid in enumerate(iids, 1):
        inst = names.by_id(ready_instances(ctx['load_settings']()), iid)
        if not inst:
            continue
        d = names.derive(inst)
        plog('━━━ Step %d/%d: %s ━━━' % (n, len(iids), d['label']))
        ctx['mod_result_start'](d['result_key'], 'update', inst.get('version') or '', rel['version'])
        exc = None
        try:
            update_instance(ctx, inst, rel, plog)
            ensure_sign_in(ctx, inst, plog)
            _store_instance(ctx, inst)
        except Exception as e:
            exc = e
            raise                          # the instances after this one are left alone
        finally:
            ctx['tracked_finish'](d['result_key'], None, job_state(OPS)['log'], exc=exc)
    _publish(ctx, plog)


def _backup_job(ctx, inst):
    plog = lambda m: job_log(OPS, m)      # noqa: E731
    write_files(inst, inst['image'])
    _compose(ctx, inst, 'stop app', 'Stopping', timeout=120)
    try:
        _save_data(ctx, inst, inst.get('version'), plog)
    finally:
        _start(ctx, inst)
    plog('  ✓ Running again')


def _repair_job(ctx, inst):
    plog = lambda m: job_log(OPS, m)      # noqa: E731
    ensure_sign_in(ctx, inst, plog)
    _store_instance(ctx, inst)
    _publish(ctx, plog)


def _old_container_on(ctx, inst, d):
    """True when the container this instance was taken over from still holds its volume.

    Docker deletes no volume that any container uses, not even a stopped one. Anything else
    on the volume is refused here, while the instance still runs."""
    r = _docker(ctx, 'ps', '-a', '--filter', 'volume=' + d['volume'],
                '--format', '{{.Names}} {{.State}}')
    if r.returncode != 0:
        raise UaslogError('the containers on the data volume could not be listed: ' + _tail(r))
    found = False
    for line in (r.stdout or '').splitlines():
        name, _, state = line.partition(' ')
        if name == LEGACY_CONTAINER and inst.get('adopted') and state in ('exited', 'created'):
            found = True
        elif name and name != d['container']:
            raise UaslogError('the container "%s" (%s) also uses the flight data. Remove it first, '
                              'or keep the data' % (name, state))
    return found


def remove_instance(ctx, inst, delete_data, plog):
    """Remove one instance. Returns the steps; the flight data stays unless asked."""
    steps = []

    def done(msg):
        steps.append(msg)
        plog('  ✓ ' + msg)

    d = names.derive(inst)
    folder = instance_dir(inst)
    old_container = delete_data and _old_container_on(ctx, inst, d)
    r = _docker(ctx, 'rm', '-f', d['container'], timeout=120)
    if r.returncode != 0 and 'No such container' not in (r.stderr or ''):
        raise UaslogError('the container could not be removed: ' + _tail(r))
    _docker(ctx, 'network', 'rm', d['project'] + '_default')
    done('%s: container removed' % d['label'])
    if old_container:
        r = _docker(ctx, 'rm', LEGACY_CONTAINER)        # no -f: it is stopped, or it stays
        if r.returncode != 0:
            raise UaslogError('the old container "%s" could not be removed: %s'
                              % (LEGACY_CONTAINER, _tail(r)))
        done('The old container "%s", kept since the take-over, removed' % LEGACY_CONTAINER)
    if delete_data:
        r = _docker(ctx, 'volume', 'rm', d['volume'])
        if r.returncode != 0 and 'no such volume' not in (r.stderr or '').lower():
            raise UaslogError('the data volume could not be deleted: ' + _tail(r))
        shutil.rmtree(folder, ignore_errors=True)
        done('Flight data and backups deleted')
    else:
        done('Flight data kept in the Docker volume %s, backups in %s' % (d['volume'], folder))
    _store_instance(ctx, inst, remove=True)
    settings = ctx['load_settings']()
    if inst.get('adopted') and inst.get('ak_slug'):
        done('The Authentik application "%s" existed before and was kept' % inst['ak_slug'])
    else:
        try:
            ctx['_deregister_authentik_proxy_app'](settings, d['app_slug'], d['provider'], plog=plog)
            access.remove(_authentik(ctx, settings), d['app_slug'], d['id'])
            done('Authentik application and policy removed, group "%s" kept' % d['group'])
        except Exception as e:
            steps.append('⚠ Authentik was not cleaned up: %s' % str(e)[:200])
            plog('  ' + steps[-1])
    return steps


def _remove_job(ctx, inst, delete_data):
    plog = lambda m: job_log(OPS, m)      # noqa: E731
    remove_instance(ctx, inst, delete_data, plog)
    _publish(ctx, plog)


def uninstall(ctx, job, params):
    if job_state(OPS)['running']:
        return {'success': False, 'error': 'Another TAK UAS Log job is running. Wait for it to finish.'}
    steps, failed = [], []
    delete = params.get('delete_data') is True
    for inst in load_instances(ctx['load_settings']()):
        try:
            steps += remove_instance(ctx, inst, delete, lambda m: print('[uaslog] ' + m, flush=True))
        except Exception as e:       # the other instances and the Caddy sites still need doing
            failed.append('%s: %s' % (names.derive(inst)['label'], str(e)[:300]))
            print('[uaslog]   ✗ ' + failed[-1], flush=True)
    ctx['generate_caddyfile'](ctx['load_settings']())
    ctx['_caddy_reload']()
    if failed:
        return {'success': False, 'steps': steps + ['⚠ Not removed: ' + f for f in failed],
                'error': 'Not everything was removed. ' + '. '.join(failed)}
    steps.append('Caddy sites removed')
    shutil.rmtree(os.path.join(base_dir(), 'source.git'), ignore_errors=True)
    _docker(ctx, 'image', 'rm', COSIGN)
    if delete:
        # an instance removed earlier with its data kept is not in the settings any more
        r = _docker(ctx, 'volume', 'ls', '--filter', 'name=uaslog-', '--format', '{{.Name}}')
        for v in (r.stdout or '').split():
            m = re.fullmatch(r'uaslog-([a-z]+)-data', v)
            if m:
                folder = os.path.join(base_dir(), m.group(1))
                steps.append('Flight data of an instance removed earlier is still kept in the Docker volume '
                             + v + (', its settings and backups in ' + folder if os.path.isdir(folder) else ''))
    return {'success': True, 'steps': steps}


# ── State for the console ────────────────────────────────────────────────────

def _running_names(ctx):
    r = ctx['probe_run'](['docker', 'ps', '--filter', 'label=infratak.module=' + KEY,
                          '--format', '{{.Names}}'], text=True, timeout=3)
    return set((r.stdout or '').split())


def detect(ctx):
    """Installed is the recorded state only. A container that merely looks like ours (a
    deployment made by hand) is never claimed: that takes an explicit Adopt."""
    ready = ready_instances(ctx['load_settings']())
    if not ready:
        return {'installed': False, 'running': False}
    up = _running_names(ctx)
    return {'installed': True, 'running': all(names.derive(i)['container'] in up for i in ready)}


def health(ctx):
    """Guard Dog: every instance answers."""
    return all(healthy(i['port']) for i in ready_instances(ctx['load_settings']()))


def get_version_info(ctx):
    """The oldest installed version, so that the badge shows while any instance is behind."""
    ready = ready_instances(ctx['load_settings']())
    installed = min((i.get('version') or '' for i in ready), key=version_tuple, default='')
    latest = ctx['_gh_latest_release_tag'](REPO) or ''
    latest = latest[1:] if _TAG_RE.fullmatch(latest) else ''
    return {'version': installed, 'latest': latest or None,
            'update_available': bool(installed and latest and
                                     version_tuple(latest) > version_tuple(installed))}


def instances_payload(ctx):
    settings = ctx['load_settings']()
    ready = ready_instances(settings)
    latest = get_version_info(ctx)['latest'] or ''
    up = _running_names(ctx) if ready else set()
    by_hand = operator_blocks(ctx) if ready else ''
    rows = []
    for inst in ready:
        d = names.derive(inst)
        host = host_of(ctx, settings, inst)
        rows.append({
            'id': d['id'], 'label': d['label'], 'url': 'https://' + ctx['_pub_hostport'](host),
            'group': d['group'], 'running': d['container'] in up, 'version': inst.get('version') or '',
            'update_available': version_tuple(latest) > version_tuple(inst.get('version')),
            'adopted': bool(inst.get('adopted')), 'caddy_by_hand': served_by_hand(host, by_hand),
            'volume': d['volume'], 'backups': backups(inst)})
    return {'instances': rows, 'latest': latest, 'main_host': main_host(ctx, settings)}


def _control_argv(ctx, verb):
    return ['docker', verb] + [names.derive(i)['container']
                               for i in ready_instances(ctx['load_settings']())]


def register(ctx):
    from flask import jsonify, request
    from . import _check_admin_password

    def refuse(message, status=409):
        return jsonify({'success': False, 'error': message}), status

    def body():
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}

    def find(iid):
        return names.by_id(ready_instances(ctx['load_settings']()), iid)

    def start_job(action, target, *args):
        if job_state(KEY)['running'] or not job_start(OPS, action, target, (ctx,) + args):
            return refuse('Another TAK UAS Log job is running. Wait for it to finish.')
        return jsonify({'success': True})

    def for_instance(view):
        def wrapped(iid):
            inst = find(iid)
            return view(inst) if inst else refuse('There is no such deployment.', 404)
        return wrapped

    def control(inst):
        verb = body().get('action')
        if verb not in ('start', 'stop', 'restart'):
            return refuse('Unknown action', 400)
        if job_state(OPS)['running']:
            return refuse('Another TAK UAS Log job is running. Wait for it to finish.')
        r = _docker(ctx, verb, names.derive(inst)['container'], timeout=90)
        return jsonify({'success': r.returncode == 0, 'output': _tail(r)})

    def logs(inst):
        r = _docker(ctx, 'logs', '--tail', '200', names.derive(inst)['container'], timeout=15)
        return jsonify({'lines': ((r.stdout or '') + (r.stderr or '')).splitlines()[-200:]})

    def master_password(inst):
        err = _check_admin_password(ctx, body())
        if err:
            return refuse(err, 403)
        return jsonify({'success': True, 'password': read_env(inst).get(MASTER_KEY, '')})

    def remove(inst):
        data = body()
        err = _check_admin_password(ctx, data)
        if err:
            return refuse(err, 403)
        return start_job('remove', _remove_job, inst, data.get('delete_data') is True)

    def adoptable():
        if names.by_id(ready_instances(ctx['load_settings']()), names.MAIN_ID):
            return jsonify({'found': False})
        info = read_legacy(ctx)
        if not info:
            return jsonify({'found': False})
        return jsonify({'found': True, **{k: info[k] for k in ('volume', 'port', 'version', 'problem')}})

    def ops():
        job = job_state(OPS)
        return jsonify({k: job[k] for k in ('running', 'complete', 'error', 'action')} |
                       {'log': list(job['log'])})

    base = '/api/uaslog/instances/<iid>/'

    def route(url, endpoint, view, method='POST'):
        return {'url': url, 'methods': [method], 'endpoint': 'uaslog_' + endpoint, 'view': view}

    register_module({
        'key': KEY,
        'name': 'TAK UAS Log',
        'description': 'Drone flight logs, pilots, equipment and maintenance',
        'icon': '\U0001F681',
        'icon_url': '/static/logos/uaslog-logo.png',
        'route': '/uaslog',
        'template': 'uaslog.html',
        'priority': 17,
        'conflicts': [],
        'detect': detect,
        'deploy': deploy,
        'deploy_validate': lambda data: deploy_params(ctx, data),
        'uninstall': uninstall,
        'control_map': {v: (lambda c, verb=v: _control_argv(c, verb))
                        for v in ('start', 'stop', 'restart')},
        'extra_routes': [
            route('/api/uaslog/instances', 'instances',
                  lambda: jsonify(instances_payload(ctx)), 'GET'),
            route('/api/uaslog/adoptable', 'adoptable', adoptable, 'GET'),
            route('/api/uaslog/version', 'version', lambda: jsonify(get_version_info(ctx)), 'GET'),
            route('/api/uaslog/ops', 'ops', ops, 'GET'),
            route('/api/uaslog/update-all', 'update_all', lambda: start_job(
                'update', _update_job,
                [names.instance_id(i) for i in ready_instances(ctx['load_settings']())])),
            route(base + 'control', 'instance_control', for_instance(control)),
            route(base + 'logs', 'instance_logs', for_instance(logs), 'GET'),
            route(base + 'update', 'instance_update', for_instance(
                lambda i: start_job('update', _update_job, [names.instance_id(i)]))),
            route(base + 'backup', 'instance_backup', for_instance(
                lambda i: start_job('backup', _backup_job, i))),
            route(base + 'repair', 'instance_repair', for_instance(
                lambda i: start_job('repair', _repair_job, i))),
            route(base + 'master-password', 'instance_master_password', for_instance(master_password)),
            route(base + 'remove', 'instance_remove', for_instance(remove)),
        ],
        'ports': [],
        'service_units': [],
        'settings_keys': ['uaslog_enabled', names.INSTANCES_KEY, 'uaslog_domain'],
    })
