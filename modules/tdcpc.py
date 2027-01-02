# SPDX-License-Identifier: AGPL-3.0-or-later
"""TAK Data Connection Package Creator (TDCPC Web) as an infra-TAK Marketplace module.

Makes the data packages, client certificates and QR codes that connect ATAK, WinTAK and iTAK users to TAK Server.

The application is a Docker container built from its own git repository. This module fetches that repository at a
pinned release (tag and commit), sets it up for this server, starts it, and publishes it at packages.<fqdn> behind
Authentik. Authentik is the only sign-in: Caddy adds a secret after Authentik let the visitor through, and the app
answers nobody without it.

This is the module for infra-TAK to ship itself. Deploy and Update install the release pinned below (TAG and SHA) and
nothing else: a new version reaches a server when infra-TAK moves the pin. Check only says whether GitHub has a newer
release. (../infra-tak has the module that TDCPC Web's own installer adds to infra-TAK.)

Upstream: https://github.com/SECT0101/TAKDataConnectionPackageCreatorWeb (GNU AGPL-3.0-or-later).

Nothing is opened in the firewall. The container is on infra-TAK's own Docker network, as TAK Portal is, never on the
host's, and is published on 127.0.0.1:8096 only, where Caddy reaches it. The app never runs as root. While it
is being set up, two short-lived containers do: one looks at who owns TAK Server's certificates, one gives the data
folder to that user.
"""
import json
import os
import re
import secrets
import shlex
import stat
import subprocess
import tempfile
import threading
import time

KEY = 'tdcpc'
NAME = 'Data Connection Package Creator'
PRODUCT = 'TDCPC Web'       # what the app calls itself
GH_REPO = 'SECT0101/TAKDataConnectionPackageCreatorWeb'      # where Check looks for the newest release
REPO = f'https://github.com/{GH_REPO}.git'
TAG = 'v2.0.6'
SHA = 'edc8b78bb4177121a479c219af26b495a4d474e5'  # the commit TAG points to
RELEASE_TAG_RE = re.compile(r'^v(\d+\.\d+\.\d+)$')
VERSION_RE = re.compile(r'''(?m)^__version__\s*=\s*["'](\d+\.\d+\.\d+)["']\s*$''')
CHECK_TTL = 1800              # a check is remembered for 30 minutes, as infra-TAK's own release checks are
PACKAGE = 'tdcpc'             # the app's Python package in its repository
PROJECT = 'tdcpc-web'         # fixed by "name:" in the upstream docker-compose.yml, with the service and container
INSTALL_DIR = os.path.expanduser(f'~/{PROJECT}')
DATA_DIR = os.path.join(INSTALL_DIR, 'data')             # mounted at /data in the container
ENV_FILE = os.path.join(INSTALL_DIR, f'{PROJECT}.env')
BUILT_FILE = os.path.join(INSTALL_DIR, '.built-commit')   # the commit the running container was built from
ICON = '/static/logos/tdcpc-web-logo.png'
PORT = 8096
NETWORK = 'infratak'                  # infra-TAK's Docker network (INFRATAK_DOCKER_NETWORK in app.py)
AUTHENTIK_CONTAINER = 'authentik-server-1'
AUTHENTIK_INSIDE = f'http://{AUTHENTIK_CONTAINER}:9000'       # Authentik on this server, from inside NETWORK
TAK_INSIDE = 'host.docker.internal'   # this server, from inside the container
NOBODY = '65534:65534'
STANDALONE_DIR = '/opt/tdcpc-web'                             # the edition with its own installer, if it is here too
STANDALONE_SITE = '/etc/caddy/snippets.d/60-tdcpc-web.caddy'
AUTHENTIK_SLUG, AUTHENTIK_PROVIDER = 'tdcpc-web', 'TDCPC Web Proxy'
TAK_DIR = '/opt/tak'
S_ENABLED, S_COMMIT, S_DOMAIN = 'tdcpc_enabled', 'tdcpc_commit_sha', 'tdcpc_domain'
S_PROXY_SECRET = 'tdcpc_proxy_secret'   # what Caddy adds after Authentik's sign-in (64 hex characters)
SETTINGS_KEYS = [S_ENABLED, S_COMMIT, S_DOMAIN, S_PROXY_SECRET]

_update = {'running': False, 'complete': False, 'error': False, 'log': [], 'finished': None}
_update_lock = threading.Lock()
_release = {'ts': 0, 'release': '', 'why': ''}     # the last check of GitHub
_release_lock = threading.Lock()
_GIT_ENV = dict(os.environ, GIT_TERMINAL_PROMPT='0')  # never wait for a user name GitHub would ask for


def _plog(msg):
    try:
        from . import job_log
        job_log(KEY, msg)
    except Exception:  # noqa: BLE001 - logging must never stop a deploy
        print(f'[{KEY}] {msg}', flush=True)


# --- helpers ----------------------------------------------------------------------------------------

def _git(*args, timeout=120):
    r = subprocess.run(['git', '-C', INSTALL_DIR, *args], capture_output=True, text=True, timeout=timeout,
                       env=_GIT_ENV)
    if r.returncode != 0:
        raise RuntimeError(f'git {args[0]} failed: {(r.stderr or r.stdout).strip()[:300]}')
    return r.stdout.strip()


def _head():
    try:
        return _git('rev-parse', 'HEAD', timeout=15)
    except Exception:  # noqa: BLE001
        return ''


def _built():
    """The commit the containers were last built from by a deploy or update that finished, or '' if none was
    recorded. HEAD moves before the build, so a build that failed leaves HEAD at the release over older containers."""
    try:
        with open(BUILT_FILE, encoding='utf-8') as fh:
            return fh.read().strip()
    except OSError:
        return ''


def _note_built(sha):
    try:
        tmp = BUILT_FILE + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as fh:
            fh.write(sha + '\n')
        os.replace(tmp, BUILT_FILE)
    except OSError as e:          # only the page's "didn't finish" note depends on it
        _plog(f'Could not note the built commit in {BUILT_FILE}: {e}')


def _init_repo():
    """INSTALL_DIR as an empty git copy of REPO. Not `git clone`: the data folder may be there already (a new Deploy
    after a Remove, or data an installer moved here), and clone wants an empty folder."""
    os.makedirs(INSTALL_DIR, mode=0o700, exist_ok=True)
    if not os.path.isdir(os.path.join(INSTALL_DIR, '.git')):
        _git('init', '-q')
        _git('remote', 'add', 'origin', REPO)
    _git('remote', 'set-url', 'origin', REPO)


def _checkout_pin():
    """The pinned commit, and nothing else: anything else in the folder is put back as it was released."""
    _init_repo()
    if _head() != SHA:
        _git('fetch', '-q', '--depth=1', 'origin', SHA, timeout=300)
    _git('checkout', '-q', '--force', SHA)
    _git('clean', '-q', '-f', '-d', '-e', '.built-commit')     # the data folder and settings files are ignored by git
    if _head() != SHA:
        raise RuntimeError(f'the release commit is not {SHA[:7]}; refusing to run it')


# --- the newest release on GitHub ------------------------------------------------------------------------
# Only to tell the admin: nothing from here is ever installed. The tag comes from github.com's /releases/latest redirect
# (then the API) and must be a plain vX.Y.Z. The answer is remembered for CHECK_TTL; Check asks again.

def _say(msg):
    """The console's own log (journalctl), as infra-TAK's release checks print: not the Deploy log."""
    print(f'[{KEY}] {msg}', flush=True)


def _version_tuple(v):
    m = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)', (v or '').strip())
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


def _code_version():
    """The version the code in INSTALL_DIR says it is (PACKAGE/__init__.py), or ''."""
    try:
        with open(os.path.join(INSTALL_DIR, PACKAGE, '__init__.py'), encoding='utf-8', errors='replace') as fh:
            m = VERSION_RE.search(fh.read(65536))
        return m.group(1) if m else ''
    except OSError:
        return ''


def _http_get(url, method='GET', timeout=8):
    """(final address after redirects, up to 64 KB of the body)."""
    import urllib.request
    req = urllib.request.Request(url, method=method, headers={'User-Agent': 'infra-TAK',
                                                              'Accept': 'application/vnd.github+json'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return str(r.geturl() or ''), (r.read(65536) if method != 'HEAD' else b'')


def _latest_tag():
    """The tag of the newest published release (pre-releases are not), or '' when GitHub has none to show."""
    import urllib.error
    import urllib.parse
    base = f'https://github.com/{GH_REPO}/releases/'
    try:
        final, _ = _http_get(base + 'latest', method='HEAD')
        if final.lower().startswith((base + 'tag/').lower()):
            return urllib.parse.unquote(final[len(base) + 4:].split('?', 1)[0].split('#', 1)[0])
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    try:
        _, body = _http_get(f'https://api.github.com/repos/{GH_REPO}/releases/latest')
        return str((json.loads(body.decode('utf-8', 'replace')) or {}).get('tag_name') or '').strip()
    except urllib.error.HTTPError as e:
        if e.code == 404:           # no published release, or the repository is private
            return ''
        raise


def _latest_release(fresh=False):
    """The version of the newest published release, or '' (then _release['why'] says why). Never raises."""
    now = time.time()
    with _release_lock:
        if not fresh and _release['ts'] and now - _release['ts'] < CHECK_TTL:
            return _release['release']
    release, why = '', "this server couldn't reach GitHub"
    try:
        tag = _latest_tag()
        m = RELEASE_TAG_RE.fullmatch(tag)
        release = m.group(1) if m else ''
        why = '' if m else f'GitHub has no published {PRODUCT} release to show this server'
    except Exception as e:  # noqa: BLE001 - a check that fails says so on the page; it never stops anything
        _say(f'Could not check GitHub for a newer release: {str(e)[:200]}')
    with _release_lock:
        _release.update({'ts': now, 'release': release, 'why': why})
    return release


# --- Docker ---------------------------------------------------------------------------------------------

def _compose_argv(*args):
    return ['docker', 'compose', '--project-directory', INSTALL_DIR, *args]


def _ok(result):
    """_broker_compose's answer, read leniently: a bool, a return code, (rc, output), or a CompletedProcess."""
    if isinstance(result, bool):
        return result
    if isinstance(result, int):
        return result == 0
    if isinstance(result, tuple) and result:
        return _ok(result[0])
    rc = getattr(result, 'returncode', None)
    return rc == 0 if rc is not None else bool(result)


def _output(result):
    """The end of what a compose command printed, when _broker_compose hands it back."""
    if isinstance(result, tuple) and len(result) > 1:
        out = result[1]
    else:
        out = (getattr(result, 'stdout', '') or '') + (getattr(result, 'stderr', '') or '')
    if isinstance(out, bytes):
        out = out.decode('utf-8', 'replace')
    return out.strip()[-1500:] if isinstance(out, str) else ''


def _compose(ctx, action, timeout, say=None):
    result = ctx['_broker_compose'](INSTALL_DIR, action, timeout=timeout)
    ok = _ok(result)
    if say and not ok:
        for line in _output(result).splitlines()[-15:]:
            say(f'  {line}')
    return ok


def _state(ctx, fmt):
    """What `docker inspect` says about the container, or ''."""
    # text=True as infra-TAK's own modules ask: without it probe_run hands back bytes, and b'true' != 'true'.
    try:
        r = ctx['probe_run'](['docker', 'inspect', '--format', fmt, PROJECT], capture_output=True, text=True, timeout=8)
        return (getattr(r, 'stdout', '') or '').strip() if getattr(r, 'returncode', 1) == 0 else ''
    except Exception:  # noqa: BLE001
        return ''


# --- this server --------------------------------------------------------------------------------------

def _test(ctx, flag, path):
    """`test -f path` and friends, as root: the console's own user can't look into TAK Server's folders."""
    try:
        return subprocess.run(ctx['_sudo_wrap'](['test', flag, path]), capture_output=True, timeout=20).returncode == 0
    except Exception:  # noqa: BLE001
        return False


def _other_install(ctx):
    """Where TDCPC Web already runs outside infra-TAK (its own installer puts it in STANDALONE_DIR), or ''."""
    where = _state(ctx, '{{index .Config.Labels "com.docker.compose.project.working_dir"}}')
    if where and os.path.realpath(where) != os.path.realpath(INSTALL_DIR):
        return where
    return STANDALONE_SITE if _test(ctx, '-f', STANDALONE_SITE) else ''


def _check_server(ctx, settings):
    """Stops a deploy that couldn't work, before anything is changed. Returns TAK Server's CoreConfig.xml."""
    if not (settings.get('fqdn') or '').strip():
        raise RuntimeError('infra-TAK has no domain set yet. Set one up under Caddy SSL first')
    other = _other_install(ctx)
    if other:
        raise RuntimeError(f'{PRODUCT} is already installed on this server by its own installer ({other}). Run the '
                           f'{PRODUCT} infra-TAK installer again: it moves that install and its data over')
    for flag, path in (('-f', f'{TAK_DIR}/CoreConfig.xml'), ('-d', f'{TAK_DIR}/certs/files')):
        if not _test(ctx, flag, path):          # Docker would make an empty folder in its place
            raise RuntimeError(f'{path} is not on this server. {PRODUCT} has to run on the server TAK Server runs on')
    return ctx['_read_priv'](f'{TAK_DIR}/CoreConfig.xml')


def _authentik(ctx, settings):
    """(address, access key) of Authentik's API for this module's own work, or ('', ''). The key is an administrator's:
    the app never gets it (_app_account)."""
    env = ctx['_get_authentik_env_value']
    token = env(settings, 'AUTHENTIK_TOKEN') or env(settings, 'AUTHENTIK_BOOTSTRAP_TOKEN')
    return (ctx['_get_authentik_api_url'](settings), token) if token else ('', '')


# The app gets an Authentik account of its own, with one role that holds these permissions and nothing else. It cannot
# change or delete users, set passwords, make superusers, or reach applications, flows, tokens and settings. Authentik
# itself refuses to let it add anyone to a superuser group (Authentik 2026.5.9 and newer).
ACCOUNT = 'tdcpc-web-service'            # the account's and the role's name; its token is ACCOUNT-api
PERMISSIONS = ('view_user',              # who is an admin; does a certificate's user exist, and in which groups
               'add_user',               # a new certificate's user (no password)
               'view_group',             # TAK Server's channels (the tak_ groups)
               'add_group',              # a new channel
               'add_user_to_group', 'remove_user_from_group')      # a user's channels and TAK admin role


def _ak_call(ak, method, path, body=None):
    import urllib.error
    import urllib.request
    url, token = ak
    req = urllib.request.Request(f'{url.rstrip("/")}/api/v3/{path}', method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={'Authorization': f'Bearer {token}', 'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
        return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raise RuntimeError(f'Authentik answered HTTP {e.code} on {path.split("?")[0]}') from None


def _ak_find(ak, path, field, value):
    """The row whose field is exactly value: Authentik's filters may match more, or be ignored."""
    import urllib.parse
    rows = _ak_call(ak, 'GET', f'{path}?{field}={urllib.parse.quote(value, safe="")}&page_size=100').get('results') or []
    return next((r for r in rows if r.get(field) == value), None)


def _ak_role_permissions(ak, role):
    rows = _ak_call(ak, 'GET', 'rbac/permissions/?role=%s&page_size=100' % role['pk']).get('results') or []
    return {'%s.%s' % (r['app_label'], r['codename']) for r in rows}


def _app_account(ak):
    """The app's own Authentik account, its role and its token, made or put right. Returns the token. ak is the
    console's (address, admin token). Raises: the app is never given the admin token instead."""
    user = _ak_find(ak, 'core/users/', 'username', ACCOUNT)
    if user and user.get('type') != 'service_account':
        raise RuntimeError(f'Authentik has a user named {ACCOUNT} that is not a service account. Rename it, then try again')
    if not user:
        user = _ak_call(ak, 'POST', 'core/users/', {
            'username': ACCOUNT, 'name': 'TDCPC Web', 'type': 'service_account', 'is_active': True,
            'path': 'goauthentik.io/service-accounts'})
    elif not user.get('is_active'):
        _ak_call(ak, 'PATCH', f'core/users/{user["pk"]}/', {'is_active': True})
    role = _ak_find(ak, 'rbac/roles/', 'name', ACCOUNT) or _ak_call(ak, 'POST', 'rbac/roles/', {'name': ACCOUNT})
    want, have = {f'authentik_core.{p}' for p in PERMISSIONS}, _ak_role_permissions(ak, role)
    assigned = f'rbac/permissions/assigned_by_roles/{role["pk"]}'
    if have - want:
        _ak_call(ak, 'PATCH', f'{assigned}/unassign/', {'permissions': sorted(have - want)})
    if want - have:
        _ak_call(ak, 'POST', f'{assigned}/assign/', {'permissions': sorted(want - have)})
    if _ak_role_permissions(ak, role) != want:
        raise RuntimeError(f"the role {ACCOUNT} in Authentik doesn't hold exactly the permissions it should")
    _ak_call(ak, 'POST', f'rbac/roles/{role["pk"]}/add_user/', {'pk': user['pk']})
    token = _ak_find(ak, 'core/tokens/', 'identifier', f'{ACCOUNT}-api')
    if token and token.get('user') != user['pk']:
        raise RuntimeError(f'Authentik has a token named {ACCOUNT}-api that belongs to somebody else')
    if not token:
        _ak_call(ak, 'POST', 'core/tokens/', {'identifier': f'{ACCOUNT}-api', 'intent': 'api', 'user': user['pk'],
                                              'expiring': False, 'description': 'TDCPC Web'})
    return _ak_call(ak, 'GET', f'core/tokens/{ACCOUNT}-api/view_key/')['key']


def _remove_app_account(ak):
    user = _ak_find(ak, 'core/users/', 'username', ACCOUNT)
    if user and user.get('type') == 'service_account':
        _ak_call(ak, 'DELETE', f'core/users/{user["pk"]}/')        # its token goes with it
    role = _ak_find(ak, 'rbac/roles/', 'name', ACCOUNT)
    if role:
        _ak_call(ak, 'DELETE', f'rbac/roles/{role["pk"]}/')


def _group_mode(ctx, coreconfig, ak_token):
    """How TAK Server gives its users their groups, as the app's own installer works it out:
    ('authentik' | 'file' | 'off', whether UserAuthenticationFile.xml is mounted)."""
    uaf = _test(ctx, '-f', f'{TAK_DIR}/UserAuthenticationFile.xml')
    ldap = re.search(r'<auth[^>]*default="ldap"', coreconfig, re.I) and re.search(r'<ldap[ >]', coreconfig, re.I)
    if ldap:
        mode = 'authentik' if ak_token else 'off'
    else:
        mode = 'file' if uaf else 'off'
    return mode, uaf and mode != 'off'


def _env_line(name, value):
    """NAME='value' as Docker Compose reads it: single quotes keep $ and # as they are."""
    value = str(value)
    if any(c in value for c in '\r\n\0'):
        raise RuntimeError(f'the value for {name} has a line break in it')
    if "'" not in value:
        return f"{name}='{value}'\n"
    return '%s="%s"\n' % (name, value.replace('\\', '\\\\').replace('"', '\\"').replace('$', '\\$'))


def _write_file(path, text, mode=0o600):
    tmp = path + '.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        fh.write(text)
    os.replace(tmp, path)


def _proxy_secret(ctx):
    """The secret Caddy adds once Authentik let a visitor through, made once and saved in the console's settings
    before it is put to use."""
    s = ctx['load_settings']()
    secret = s.get(S_PROXY_SECRET) or ''
    if not re.fullmatch(r'[0-9a-f]{64}', secret):
        secret = secrets.token_hex(32)
        s[S_PROXY_SECRET] = secret
        ctx['save_settings'](s)
    return secret


def _make_data_dir():
    """The app's data folder. The container's user isn't the console's, and both have to write in it, so it is open
    to everyone inside INSTALL_DIR, which nobody but the console's user (and root) can enter."""
    os.chmod(INSTALL_DIR, 0o700)
    for d in (DATA_DIR,):
        if not os.path.isdir(d):
            os.mkdir(d)
            os.chmod(d, 0o777)


def _in_container(ctx, script, user, timeout=180, files=''):
    """Runs a short Python script in a throwaway container of the app, with the mounts it will have."""
    r = ctx['_broker_compose'](INSTALL_DIR, f'{files}run --rm --no-deps -T --user {user} {PROJECT} python -c '
                               + shlex.quote(script), timeout=timeout)
    if not _ok(r):
        raise RuntimeError(f'the check inside the container failed: {_output(r)[-400:]}')
    return (r.stdout or '').strip()


def _own_data(ctx, owner):
    """Gives the data folder's files to the user the container runs as (they may come from an earlier install that ran
    as somebody else), and leaves the folder itself open to the console, which reads the app's requests there."""
    path = os.path.join(INSTALL_DIR, '.own-data.yml')
    _write_file(path, f'services:\n  {PROJECT}:\n    cap_add: [CHOWN, DAC_OVERRIDE, FOWNER]\n', 0o644)
    script = ('import os,subprocess\n'
              f'subprocess.run(["chown","-R","{owner}","/data"],check=True)\n'
              f'[(os.makedirs(d,exist_ok=True),os.chmod(d,0o777)) for d in {("/data",)}]')
    try:
        _in_container(ctx, script, '0:0', 600, '-f docker-compose.yml -f docker-compose.override.yml -f .own-data.yml ')
    finally:
        os.remove(path)


# Runs as root in the app's container: who owns TAK Server's certificate folder, does the certificate password open
# admin.p12, and are the CA's files there, so new certificates can be signed.
_LOOK = '''
import json, os
from cryptography.hazmat.primitives.serialization import pkcs12
f = "/tak/certs/files"
st = os.stat(f)
def pw():
    try:
        with open(f + "/admin.p12", "rb") as fh:
            pkcs12.load_key_and_certificates(fh.read(), os.environ["TDCPC_TAK_CERT_PASSWORD"].encode())
        return True
    except Exception:
        return False
print(json.dumps({"owner": [st.st_uid, st.st_gid], "admin": os.path.isfile(f + "/admin.p12"), "password": pw(),
                  "ca": os.path.isfile(f + "/ca.pem") and os.path.isfile(f + "/ca-do-not-share.key")}))
'''
# Runs as that owner: can it read, and where the app changes something write, everything the app needs? The same
# list as the app's own installer checks.
_CAN = '''
import glob, os
f, R, W, X = "/tak/certs/files", os.R_OK, os.W_OK, os.X_OK
ok = os.access("/tak/CoreConfig.xml", R) and os.access(f, R | X)
ok = ok and all(os.access(p, R) for p in glob.glob(f + "/*.p12") + glob.glob(f + "/ca.pem"))
if %(create)r:
    ok = ok and os.access(f, W) and os.access(f + "/ca-do-not-share.key", R)
    ok = ok and all(os.access(p, W) for p in glob.glob(f + "/revoked") + glob.glob(f + "/*.crl"))
if %(uaf)r:
    ok = ok and os.access("/tak/UserAuthenticationFile.xml", R | W)
print("yes" if ok else "no")
'''


def _app_ak_url(ctx, s):
    """Authentik's address as the container sees it: its own container on infra-TAK's network, or a remote server."""
    url = _authentik(ctx, s)[0]
    return AUTHENTIK_INSIDE if re.match(r'https?://(127\.|localhost[:/])', url) else url


def _join_network(ctx, s):
    """infra-TAK's Docker network, with Authentik on it when Authentik runs on this server."""
    ctx['_ensure_infratak_docker_network']()
    if _app_ak_url(ctx, s) == AUTHENTIK_INSIDE:        # already on it is fine; _check_network sees if it isn't
        subprocess.run(ctx['_sudo_wrap'](['docker', 'network', 'connect', NETWORK, AUTHENTIK_CONTAINER]),
                       capture_output=True, text=True, timeout=30)


# Runs in a container set up as the app's will be: does it reach Authentik with its own token, and TAK Server?
_REACH = '''
import os, socket, urllib.request
from tdcpc.takserver import TakServer
try:
    urllib.request.urlopen(urllib.request.Request(os.environ["TDCPC_AK_URL"] + "/api/v3/core/users/me/",
        headers={"Authorization": "Bearer " + os.environ["TDCPC_AK_TOKEN"]}), timeout=20).read()
    ak = "yes"
except Exception as e:
    ak = "no: " + repr(e)[:150]
try:
    socket.create_connection((os.environ["TDCPC_TAK_API_HOST"], TakServer().ports().get("https", 8443)), timeout=8).close()
    tak = "yes"
except OSError as e:
    tak = "no: " + repr(e)[:150]
print(ak); print(tak)
'''


def _check_network(ctx, run_as, say):
    ak, tak = _in_container(ctx, _REACH, run_as).splitlines()[-2:]
    if ak != 'yes':
        raise RuntimeError(f"its container can't reach Authentik ({ak[4:]}), so nobody could be let in")
    if tak != 'yes':
        say(f"⚠ Its container can't reach TAK Server's port 8443 ({tak[4:]}). Until it can, publishing to TAK Server and "
            'who is connected stay off')


def _write_config(ctx, s, mode, uaf, create, run_as, app_token):
    """The app's settings file and what this server adds to its docker-compose.yml, as its own installer writes them."""
    fqdn = s['fqdn'].strip()
    _write_file(ENV_FILE, "# Written by infra-TAK's module. Keep this file private: it holds passwords.\n" + ''.join(
        _env_line(k, v) for k, v in (
            ('TDCPC_BIND', f'0.0.0.0:{PORT}'), ('TDCPC_TLS', ''), ('TDCPC_BEHIND_PROXY', '1'),
            ('TDCPC_DOMAIN', ctx['_get_service_domain'](s, KEY)), ('TDCPC_AUTH', 'authentik'),
            ('TDCPC_PROXY_SECRET', _proxy_secret(ctx)), ('TDCPC_GROUPS', mode),
            ('TDCPC_CERT_CREATE', '1' if create else '0'), ('TDCPC_TAK_RESTART', '1' if create else '0'),
            ('TDCPC_AK_URL', _app_ak_url(ctx, s)), ('TDCPC_AK_TOKEN', app_token),
            ('TDCPC_TAK_API_HOST', TAK_INSIDE), ('TDCPC_TAK_NAME', fqdn), ('TDCPC_TAK_HOST', ctx['_get_service_domain'](s, 'takserver') or fqdn),
            ('TDCPC_TAK_CERT_PASSWORD', ctx['_get_tak_cert_password'](s)))))
    _write_file(os.path.join(INSTALL_DIR, '.env'), _env_line('TAK_REAL', os.path.realpath(TAK_DIR)))
    volumes = []
    if uaf:
        volumes.append('${TAK_REAL:-/opt/tak}/UserAuthenticationFile.xml:/tak/UserAuthenticationFile.xml')
    if create:
        volumes.append('${TAK_REAL:-/opt/tak}/certs/files:/tak/certs/files   # writable: new user certificates')
    text = f"# Written by infra-TAK's module for this server.\nservices:\n  {PROJECT}:\n    restart: unless-stopped\n"
    # in place of the host's network; published on this server's own address only, for Caddy
    text += (f"    network_mode: {NETWORK}\n    ports:\n      - '127.0.0.1:{PORT}:{PORT}'\n"
             f"    extra_hosts:\n      - '{TAK_INSIDE}:host-gateway'\n")
    if volumes:
        text += '    volumes:\n' + ''.join(f'      - {v}\n' for v in volumes)
    text += f'    user: "{run_as or NOBODY}"' + ("   # the owner of TAK Server's certificates\n" if run_as else '\n')
    _write_file(os.path.join(INSTALL_DIR, 'docker-compose.override.yml'), text, 0o644)


def _set_up(ctx, coreconfig, say):
    """Builds the container and works out from inside it how it has to run on this server."""
    s = ctx['load_settings']()
    _make_data_dir()
    ak = _authentik(ctx, s)
    if not ak[1]:
        raise RuntimeError("Authentik's access key was not found. Deploy Authentik in infra-TAK first")
    try:
        app_token = _app_account(ak)
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(f"its own limited account couldn't be set up in Authentik ({str(e)[:200]})") from None
    say('✓ It has its own Authentik account, which can only look up and add users and groups')
    mode, uaf = _group_mode(ctx, coreconfig, ak[1])
    _write_config(ctx, s, mode, uaf, False, '', app_token)
    _join_network(ctx, s)
    _build(ctx, say)
    look = json.loads(_in_container(ctx, _LOOK, '0:0'))
    create = look['password'] and look['ca']
    _write_config(ctx, s, mode, uaf, create, '', app_token)
    owner = '%d:%d' % tuple(look['owner'])
    run_as = ''
    if look['owner'][0] != 0 and _in_container(ctx, _CAN % {'create': create, 'uaf': uaf}, owner) == 'yes':
        run_as = owner
    if not run_as:
        raise RuntimeError(f"the owner of TAK Server's certificate folder ({owner}) is root or can't read and write all "
                           "of TAK Server's certificate files, and the app doesn't run as root. On infra-TAK they belong "
                           'to the user tak')
    _write_config(ctx, s, mode, uaf, create, run_as, app_token)
    _own_data(ctx, run_as)
    _check_network(ctx, run_as, say)
    say("✓ Built. It runs as the owner of TAK Server's certificates, not root")
    if not look['admin']:
        say('⚠ TAK Server has no admin.p12, so publishing packages to TAK Server stays off')
    elif not look['password']:
        say("⚠ TAK Server's certificate password doesn't open admin.p12, so filling it in for you, publishing to TAK "
            'Server and making certificates stay off. Set the right password on the TAK Server page, then deploy again')
    elif not look['ca']:
        say("⚠ TAK Server's CA files (ca.pem and ca-do-not-share.key) aren't there, so making certificates stays off")
    if mode == 'off':
        say("⚠ TAK Server's users and groups couldn't be reached, so changing certificate groups stays off")


def _after_start(ctx, say):
    _remove_old_images(ctx)


# --- restarting TAK Server ----------------------------------------------------------------------------
# Restart TAK Server and Apply revocations in the app leave a request file in its data folder. The app's own
# installer adds a systemd helper for it. Here the console does what that helper does. The container can write in
# that folder, so nothing in it is trusted: no link is followed, and only the two kinds of request are known.

REQUEST = os.path.join(DATA_DIR, 'tak-restart.request')
STATUS = os.path.join(DATA_DIR, 'tak-restart.status')
CORECONFIG = f'{TAK_DIR}/CoreConfig.xml'
CERTS = f'{TAK_DIR}/certs/files'


class _Refused(Exception):
    pass


def _take_request(path, limit):
    """What the request file says, up to limit bytes, and the file is gone. None when there is none."""
    if not os.path.lexists(path):
        return None
    data = b''
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if stat.S_ISREG(os.fstat(fd).st_mode):
                data = os.read(fd, limit)
        finally:
            os.close(fd)
    except OSError:
        pass
    os.remove(path)
    return data


def _answer(path, text):
    """A new file renamed into place, readable by the container's user."""
    tmp = f'{path}.{secrets.token_hex(8)}'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        fh.write(text)
        os.fchmod(fh.fileno(), 0o644)
    os.replace(tmp, path)


def _openssl(*args):
    return subprocess.run(['openssl', *args], capture_output=True, text=True, timeout=30)


def _crl_line(ctx, coreconfig):
    """Checks the revocation list the app wrote and returns CoreConfig.xml with it turned on (the same text when it
    already is). Raises _Refused, with nothing changed, when the list could lock devices out."""
    with tempfile.TemporaryDirectory() as d:
        ca, crl, admin = (os.path.join(d, n) for n in ('ca.pem', 'list.crl', 'admin.pem'))

        def fetch(src, dest):
            text = ctx['_read_priv'](src)
            _write_file(dest, text)
        fetch(f'{CERTS}/ca.pem', ca)
        m = re.search(r'(?m)^\s*commonName\s*=\s*(.+?)\s*$',
                      _openssl('x509', '-in', ca, '-noout', '-subject', '-nameopt', 'multiline').stdout)
        if not m:
            raise _Refused('cannot read the CA name from ca.pem')
        name = m.group(1)
        # the CA name goes into a file name and into CoreConfig.xml: plain names only
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._ -]{0,99}', name):
            raise _Refused('the CA name in ca.pem has characters that are not accepted here; nothing was changed')
        if not _test(ctx, '-f', f'{CERTS}/{name}.crl') or _test(ctx, '-L', f'{CERTS}/{name}.crl'):
            raise _Refused(f'there is no revocation list {name}.crl')
        fetch(f'{CERTS}/{name}.crl', crl)
        r = _openssl('crl', '-in', crl, '-noout', '-CAfile', ca)
        if 'verify OK' not in r.stdout + r.stderr:
            raise _Refused(f'{name}.crl is not signed by the CA TAK Server uses; nothing was changed')
        m = re.search(r'nextUpdate=(.+)', _openssl('crl', '-in', crl, '-noout', '-nextupdate').stdout)
        try:
            import calendar
            until = calendar.timegm(time.strptime(m.group(1).strip(), '%b %d %H:%M:%S %Y GMT'))
        except (AttributeError, ValueError):
            until = 0
        if until < time.time() + 86400:
            raise _Refused(f'{name}.crl expires too soon; nothing was changed')
        # a certificate that isn't revoked must still pass with this list, or every device would be locked out
        if _test(ctx, '-f', f'{CERTS}/admin.pem'):
            fetch(f'{CERTS}/admin.pem', admin)
            if _openssl('verify', '-partial_chain', '-crl_check', '-CAfile', ca, '-CRLfile', crl, admin).returncode != 0:
                raise _Refused(f'admin.pem does not pass with {name}.crl; nothing was changed')
    want = f'certs/files/{name}.crl'
    if re.search(r'<crl[ >/]', coreconfig):
        if want not in re.findall(r'crlFile="([^"]*)"', coreconfig):
            raise _Refused(f'CoreConfig.xml already names another revocation list; add {want} there yourself')
        return coreconfig
    line = f'<crl _name="TAKServer CA" crlFile="{want}"/>'
    m = re.search(r'</tls\s*>', coreconfig)
    if m:
        new = coreconfig[:m.start()] + '    ' + line + '\n        ' + coreconfig[m.start():]
    else:
        m = re.search(r'<tls\b[^>]*?/>', coreconfig)
        if not m:
            raise _Refused('could not add the revocation list to CoreConfig.xml; it was left as it was')
        new = (coreconfig[:m.start()] + m.group(0)[:-2].rstrip() + '>\n            ' + line + '\n        </tls>'
               + coreconfig[m.end():])
    import xml.dom.minidom
    try:
        xml.dom.minidom.parseString(new.encode())
    except Exception:  # noqa: BLE001
        raise _Refused('could not add the revocation list to CoreConfig.xml; it was left as it was') from None
    return new


def _restart_tak(ctx):
    argv = ['docker', 'restart', 'takserver'] if ctx['_tak_is_container']() else ['systemctl', 'restart', 'takserver']
    try:
        return subprocess.run(ctx['_sudo_wrap'](argv), capture_output=True, text=True, timeout=300).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def _tak_up():
    import socket
    for port in (8089, 8443):
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=3):
                return True
        except OSError:
            pass
    return False


def _handle_restart(ctx, data, first_wait=15, wait=300):
    try:
        d = json.loads(data or b'{}')
        d = d if isinstance(d, dict) else {}
    except ValueError:
        d = {}
    kind = d.get('kind') if d.get('kind') in ('restart', 'revocations') else 'revocations'
    try:
        asked = int(float(d.get('at', 0)))
    except (TypeError, ValueError, OverflowError):
        asked = int(time.time())
    before = None

    def status(state, message):
        try:
            crl = bool(re.search(r'<crl[ >/]', ctx['_read_priv'](CORECONFIG)))
        except Exception:  # noqa: BLE001
            crl = False
        _answer(STATUS, json.dumps({'state': state, 'message': message, 'at': int(time.time()), 'requested': asked,
                                    'kind': kind, 'crl': crl}))
        _say(f'TAK Server restart: {state} {message}')
    try:
        coreconfig = ctx['_read_priv'](CORECONFIG)
        # a plain restart checks the revocation list only when TAK Server uses one
        if kind == 'revocations' or re.search(r'<crl[ >/]', coreconfig):
            status('running', 'checking the revocation list')
            new = _crl_line(ctx, coreconfig)
            if new != coreconfig:
                before = coreconfig
                ctx['_write_priv'](CORECONFIG, new)      # written in place: owner, mode and inode stay
        status('running', 'restarting TAK Server (every device reconnects)')
        if not _restart_tak(ctx):
            if before is not None:
                ctx['_write_priv'](CORECONFIG, before)
            raise _Refused('could not restart TAK Server; CoreConfig.xml was left as it was')
        time.sleep(first_wait)
        end = time.time() + wait
        while not _tak_up():
            if time.time() > end:
                if before is not None:
                    ctx['_write_priv'](CORECONFIG, before)
                    _restart_tak(ctx)
                    raise _Refused('TAK Server did not come back with the revocation list; CoreConfig.xml was put back '
                                   'and TAK Server restarted again')
                raise _Refused('TAK Server did not come back within 5 minutes; check the TAK Server page in infra-TAK')
            time.sleep(5)
        status('done', 'TAK Server restarted' + ('' if kind == 'restart' else '; the revocations are applied'))
    except _Refused as e:
        status('failed', str(e))
    except Exception as e:  # noqa: BLE001
        status('failed', f'could not finish: {str(e)[:200]}')


def _interrupted():
    """A restart that was under way when the console itself stopped would read "running" for ever, and the app would
    take no new one."""
    try:
        fd = os.open(STATUS, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, encoding='utf-8') as fh:
            d = json.loads(fh.read(4096))
        if d.get('state') == 'running':
            _answer(STATUS, json.dumps({**d, 'state': 'failed', 'at': int(time.time()), 'message':
                    'the infra-TAK console was restarted before this finished; check TAK Server, then try again'}))
    except (OSError, ValueError, AttributeError):
        pass


def _watch(ctx):
    _interrupted()
    while True:
        try:
            # the app writes the file in one go but not atomically, so one that just appeared waits for the next round
            if os.path.lexists(REQUEST) and time.time() - os.lstat(REQUEST).st_mtime >= 1:
                data = _take_request(REQUEST, 4096)
                if data is not None and ctx['load_settings']().get(S_ENABLED):
                    _handle_restart(ctx, data)
        except Exception as e:  # noqa: BLE001 - the watch must go on
            _say(f'A restart request could not be handled: {str(e)[:200]}')
            time.sleep(30)
        time.sleep(2)


# --- building and starting ----------------------------------------------------------------------------

def _healthy():
    import urllib.request
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f'http://127.0.0.1:{PORT}/healthz', timeout=5) as r:
            return r.status == 200 and r.read(64).startswith(b'ok')
    except Exception:  # noqa: BLE001
        return False


def _wait_healthy(ctx, seconds=120):
    end = time.time() + seconds
    while time.time() < end:
        if _state(ctx, '{{.State.Running}}') == 'true' and _healthy():
            return True
        time.sleep(2)
    return False


def _remove_old_images(ctx):
    """Images of earlier versions aren't needed once this one runs. A failure here doesn't matter."""
    r = ctx['probe_run'](['docker', 'images', '--format', '{{.Repository}}:{{.Tag}}'], capture_output=True, text=True,
                         timeout=20)
    now = _state(ctx, '{{.Config.Image}}')
    for image in (getattr(r, 'stdout', '') or '').split():
        if now and image.startswith(PROJECT + ':') and image != now:
            ctx['probe_run'](['docker', 'rmi', image], capture_output=True, text=True, timeout=60)


def _build(ctx, say):
    """From the newest base image and with no cached layers, which would keep old security fixes."""
    if not _compose(ctx, 'build --pull --no-cache', 1800, say):
        raise RuntimeError('docker compose build failed')


def _start(ctx, say):
    if not _compose(ctx, 'up -d --force-recreate', 300, say):
        raise RuntimeError('docker compose up failed')
    if not _wait_healthy(ctx):
        raise RuntimeError(f'the container did not become healthy in time (it is '
                           f'{_state(ctx, "{{.State.Status}}") or "not found"}). Its own log: docker logs {PROJECT}')


def _publish(ctx, settings):
    # generate_caddyfile() puts S_PROXY_SECRET after the Authentik check (app.py _tdcpc_proxy_token), in the
    # Caddyfile or, where Caddy's secrets are kept out of it, in Caddy's own file, as it does the console's.
    ctx['generate_caddyfile'](settings)
    if ctx['_caddy_reload'](plog=_plog) is False:
        raise RuntimeError("Caddy didn't load the new web address (the lines above and `journalctl -u caddy` say why)")
    _, token = _authentik(ctx, settings)
    if not token:
        raise RuntimeError("Authentik's access key was not found, so nobody could sign in. Deploy Authentik first")
    _plog('Setting up the sign-in in Authentik')
    if not ctx['_ensure_authentik_tdcpc_app'](settings['fqdn'].strip(), token, plog=_plog, settings=settings):
        raise RuntimeError("the sign-in couldn't be set up in Authentik (the lines above say why)")


def _unpublish(ctx):
    """After a Deploy that got as far as publishing and failed there: no address without a sign-in, and the card shows
    Deploy again."""
    s = ctx['load_settings']()
    s.pop(S_ENABLED, None)
    ctx['save_settings'](s)
    try:
        ctx['generate_caddyfile'](s)
        ctx['_caddy_reload'](plog=_plog)
    except Exception as e:  # noqa: BLE001 - the first error is the one to show
        _plog(f'Its web address could not be taken out of Caddy: {e}')


# --- the module ---------------------------------------------------------------------------------------

def detect(ctx):
    try:
        s = ctx['load_settings']()
        # Only the container this module started counts. The app's own installer uses the same container name, and
        # taking that one for ours would publish a second site for the same address, which Caddy refuses.
        state, _, where = _state(ctx, '{{.State.Running}} {{index .Config.Labels '
                                      '"com.docker.compose.project.working_dir"}}').partition(' ')
        running = state == 'true' and os.path.realpath(where) == os.path.realpath(INSTALL_DIR)
        return {'installed': bool(s.get(S_ENABLED)), 'running': running}
    except Exception:  # noqa: BLE001 - detect must never raise
        return {'installed': False, 'running': False}


def deploy(ctx, job, params):
    try:
        s = ctx['load_settings']()
        _plog('━━━ Step 1/5: Checking this server ━━━')
        coreconfig = _check_server(ctx, s)
        if not _authentik(ctx, s)[1]:
            raise RuntimeError("Authentik's access key was not found. Deploy Authentik in infra-TAK first")
        rc, _version = ctx['_docker_probe']()
        if rc != 0:
            _plog('Docker is not installed: installing it')
            if not ctx['_install_docker_engine'](plog=_plog):
                raise RuntimeError('Docker could not be installed')
        _plog('✓ TAK Server, Authentik and Docker are here')
        _plog(f'━━━ Step 2/5: Fetching {PRODUCT} {TAG} ({SHA[:7]}) ━━━')
        _checkout_pin()
        _plog('✓ Fetched')
        _plog('━━━ Step 3/5: Building the container (a few minutes) ━━━')
        _set_up(ctx, coreconfig, _plog)
        _plog('━━━ Step 4/5: Starting it ━━━')
        _start(ctx, _plog)
        _note_built(SHA)
        _after_start(ctx, _plog)
        _plog('✓ Running and healthy')
        _plog('━━━ Step 5/5: Publishing the page ━━━')
        s = ctx['load_settings']()
        s.update({S_ENABLED: True, S_COMMIT: SHA[:7]})
        ctx['save_settings'](s)
        try:
            _publish(ctx, s)
        except Exception:
            _unpublish(ctx)
            raise
        _plog(f'✓ Done. Open https://{ctx["_get_service_domain"](s, KEY)} and sign in with your Authentik admin account.')
        job.update({'running': False, 'complete': True, 'error': False})
    except Exception as e:  # noqa: BLE001
        _plog(f'✗ Deploy failed: {e}')
        job.update({'running': False, 'error': True})


def uninstall(ctx, job, params):
    """Idempotent. The data folder (saved profiles, packages and settings) is kept
    unless purge_data is set, so a new Deploy carries on where it left off."""
    steps = []
    purge = bool((params or {}).get('purge_data'))
    s = ctx['load_settings']()
    if os.path.isfile(os.path.join(INSTALL_DIR, 'docker-compose.yml')) and os.path.isfile(ENV_FILE):
        if purge:      # the files belong to the container's user, so they are deleted from inside it
            _compose(ctx, f'run --rm --no-deps -T {PROJECT} find /data -mindepth 1 -delete', 600)
            steps.append('Deleted its data')
        if not _compose(ctx, 'down', 120):
            return {'success': False, 'steps': steps, 'error': 'The container could not be stopped, so nothing else was '
                    f'removed. See: docker logs {PROJECT}'}
        steps.append('Stopped and removed the container' + ('' if purge else f' (its data is kept in {DATA_DIR})'))
    for k in SETTINGS_KEYS:
        s.pop(k, None)
    ctx['save_settings'](s)
    steps.append('Cleared its settings')
    ctx['generate_caddyfile'](s)
    ctx['_caddy_reload']()
    steps.append('Removed its web address from Caddy')
    try:
        ctx['_deregister_authentik_proxy_app'](s, AUTHENTIK_SLUG, AUTHENTIK_PROVIDER)
        steps.append('Removed its Authentik application')
    except Exception as e:  # noqa: BLE001
        steps.append(f'Authentik application not removed: {e}')
    try:
        ak = _authentik(ctx, s)
        if ak[1]:
            _remove_app_account(ak)
            steps.append('Removed its Authentik account')
    except Exception as e:  # noqa: BLE001
        steps.append(f'Authentik account {ACCOUNT} not removed: {e}')
    if os.path.isfile(ENV_FILE):       # it holds TAK Server's certificate password and the app's Authentik token
        os.remove(ENV_FILE)
    return {'success': True, 'steps': steps}


def get_version_info(ctx, fresh=False):
    """What the cards and the page show: the version running, the version this infra-TAK installs (its pin), whether
    Update has something to do, and the newest release on GitHub, for information. fresh asks GitHub again now."""
    head, built, version, pinned = _head(), _built(), _code_version(), TAG.lstrip('v')
    ahead = _version_tuple(version) > _version_tuple(pinned)
    newest = _latest_release(fresh)
    with _release_lock:
        checked, why = _release['ts'], _release['why']
    return {
        # The console's cards put their own "v" in front of a version, so it is given as "1.0.0".
        'version': version or head[:7] or None,
        'commit': head[:7],
        'unfinished_update': bool(built and head and built != head),
        'latest': pinned,
        'latest_commit': SHA[:7],
        'update_available': bool(head) and not ahead and (head != SHA or bool(built and built != SHA)),
        'ahead': ahead,
        'newest_release': newest or None,
        'newer_release': bool(newest) and _version_tuple(newest) > _version_tuple(pinned),
        'checked_at': checked or None,
        'check_problem': why or None,
    }


def _finish_update(ctx, say, built, commit):
    """What an update does once the new code is built: start it, and publish it again."""
    say('━━━ Step 4/5: Restarting it ━━━')
    _start(ctx, say)
    _note_built(built)
    _after_start(ctx, say)
    say('✓ Running and healthy')
    say('━━━ Step 5/5: Publishing the page ━━━')
    s = ctx['load_settings']()
    s[S_COMMIT] = commit[:7]
    ctx['save_settings'](s)
    _publish(ctx, s)


def _run_update(ctx):
    def say(msg):
        _update['log'].append(msg)
        _plog(msg)
    try:
        say('━━━ Step 1/5: Checking this server ━━━')
        have = _code_version()
        if _version_tuple(have) > _version_tuple(TAG.lstrip('v')):
            raise RuntimeError(f'this server runs version {have}, which is newer than {TAG}, the version this infra-TAK '
                               'installs. Nothing was changed.')
        coreconfig = _check_server(ctx, ctx['load_settings']())
        say(f'━━━ Step 2/5: Fetching {TAG} ({SHA[:7]}) ━━━')
        _checkout_pin()
        say('✓ Fetched')
        say('━━━ Step 3/5: Building the container (a few minutes) ━━━')
        _set_up(ctx, coreconfig, say)
        _finish_update(ctx, say, SHA, SHA)
        say(f'✓ {NAME} updated to {TAG} ({SHA[:7]})')
        _update.update({'running': False, 'complete': True, 'error': False, 'finished': time.time()})
    except Exception as e:  # noqa: BLE001
        say(f'✗ Update failed: {e}')
        _update.update({'running': False, 'complete': False, 'error': str(e) or True, 'finished': time.time()})


def _run_update_recorded(ctx):
    """_run_update, with its outcome recorded through infra-TAK's own record of module updates (as TAK Video
    Restreamer does), so the page can still say why an update failed after the console restarts."""
    start, finish = ctx.get('mod_result_start'), ctx.get('tracked_finish')
    if callable(start):
        start(KEY, 'update', _code_version() or _head()[:7], TAG.lstrip('v'))
    exc = None
    try:
        _run_update(ctx)
    except Exception as e:  # noqa: BLE001 - _run_update catches its own; this is for the record only
        exc = e
        raise
    finally:
        if callable(finish):
            finish(KEY, _update, _update.get('log'), exc=exc)


def register(ctx):
    from flask import jsonify, request

    def status_view():
        return jsonify({'container': _state(ctx, '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}'),
                        'version': get_version_info(ctx)})

    def logs_view():
        try:
            r = ctx['probe_run'](['docker', 'logs', '--tail', '200', PROJECT], capture_output=True, text=True,
                                 errors='replace', timeout=15)
            lines = ((getattr(r, 'stdout', '') or '') + (getattr(r, 'stderr', '') or '')).splitlines()
        except Exception as e:  # noqa: BLE001
            lines = [f'The log could not be read: {e}']
        return jsonify({'lines': lines[-200:]})

    def update_view():
        # Only the console's own page sends JSON. A form posted from another web site can't, so it can't
        # start an update behind the admin's back.
        if not request.is_json:
            return jsonify({'started': False, 'error': 'Send this from the console page'}), 415
        with _update_lock:
            if _update['running']:
                return jsonify({'started': False, 'error': 'An update is already running'}), 409
            _update.update({'running': True, 'complete': False, 'error': False, 'log': [], 'finished': None})
        threading.Thread(target=_run_update_recorded, args=(ctx,), daemon=True, name=f'{KEY}-update').start()
        return jsonify({'started': True})

    def version_view():
        # The page's Check button: asks GitHub again now. It installs nothing.
        return jsonify(get_version_info(ctx, fresh=request.args.get('fresh') == '1'))

    def update_status_view():
        return jsonify({**{k: _update.get(k) for k in ('running', 'complete', 'error', 'finished')},
                        'log': list(_update['log'])})

    from . import register_module
    register_module({
        'key': KEY,
        'name': NAME,
        'description': 'Make TAK data packages, client certificates and QR codes that connect ATAK, WinTAK and iTAK users',
        'icon': '\U0001F4E6',
        'icon_data': ICON,          # the cards show it beside the name (infra-TAK's icon_data slot, as Wazuh's)
        'route': '/tdcpc',
        'template': 'tdcpc.html',
        'priority': 17,
        'requires_modules': ['takserver', 'authentik'],
        'detect': detect,
        'deploy': deploy,
        'uninstall': uninstall,
        'control_map': {
            'start': lambda c: _compose_argv('up', '-d'),
            'stop': lambda c: _compose_argv('stop'),
            'restart': lambda c: _compose_argv('restart'),
        },
        'extra_routes': [
            {'url': f'/api/{KEY}/status', 'methods': ['GET'], 'endpoint': f'{KEY}_status', 'view': status_view},
            {'url': f'/api/{KEY}/logs', 'methods': ['GET'], 'endpoint': f'{KEY}_logs', 'view': logs_view},
            {'url': f'/api/{KEY}/update', 'methods': ['POST'], 'endpoint': f'{KEY}_update', 'view': update_view},
            {'url': f'/api/{KEY}/version', 'methods': ['GET'], 'endpoint': f'{KEY}_version', 'view': version_view},
            {'url': f'/api/{KEY}/update-status', 'methods': ['GET'], 'endpoint': f'{KEY}_update_status',
             'view': update_status_view},
        ],
        'ports': [],
        'service_units': [],
        'settings_keys': SETTINGS_KEYS,
    })
    threading.Thread(target=_watch, args=(ctx,), daemon=True, name=f'{KEY}-requests').start()
