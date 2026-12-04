"""MeshRelay PTT server (RyanR3/MeshRelayServer) as an infra-TAK module — ops #973.

A Go push-to-talk relay for the MeshRelay phone app: UDP 5000 for the phones, a web
dashboard for the operator. infra-TAK never runs Ryan's `install.sh` and never builds
from source. It installs one pinned release (tag + SHA-256 of each file, held in this
file), runs it as the `ptt` account under a hardened unit, and puts the dashboard behind
Caddy and Authentik.

Security conditions (Security lead, ops #973, Thu Nov 19 2026), each with a test in
tests/test_meshrelay_ops973.py:
  1. config.json is seeded with auth_enabled true before the first start; the health
     check fails the deploy if it ever reads false. config.json.example is never copied.
  2. The dashboard port is loopback-only behind Caddy. The first guard is the app's own
     `web_bind` 127.0.0.1 in config.json (Ryan's v4.9.1 reads it), so the port is not
     reachable from outside even with no firewall; the health check fails when it is anything
     else. The second guard is a firewall deny rule. Proved by a check from a second machine
     in the box test (a probe of the box's own address goes over loopback and would say
     "open"; so Deploy cannot prove it from the box).
  3. Authentik forward_auth covers the dashboard host. The phones use UDP 5000 only (the
     web router has no route they call), so nothing the phones need sits behind it. They
     never touch Caddy, so their brute-force protection is a fail2ban jail on the app's own
     journal (real UDP source address) that blocks UDP 5000 only.
  4. Pinned release, SHA-256 checked here (not only the SHA256SUMS in the release). No git
     pull, no install.sh, no setcap, no chmod o+x on a parent folder. The in-app updater
     cannot write: the binary folder is read-only to `ptt`.
  5. Unit hardening: non-root `ptt`, NoNewPrivileges, ProtectSystem=strict, ProtectHome,
     PrivateTmp, ReadWritePaths for its own data folder only; data files mode 600.
  6. The optional GitHub token (needed while the repo is private) is read-only, kept in the
     console's private settings, sent only to GitHub, and never logged.

This file imports NOTHING from app.py: every seam arrives through the ctx dict.
"""
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import time as _clock          # a second name, so a test that fakes `time.sleep` leaves the clock alone
import urllib.error
import urllib.request

from . import register_module, job_log, job_state

KEY = 'meshrelay'
_BUSY = threading.Lock()        # one update or rollback at a time
UNIT = 'ptt-server'
UNIT_PATH = '/etc/systemd/system/ptt-server.service'
RUN_USER = 'ptt'
INSTALL_DIR = '/opt/meshrelay'            # root-owned: binary + backup, read-only to `ptt`
BIN_PATH = INSTALL_DIR + '/ptt-server'
BACKUP_DIR = INSTALL_DIR + '/backup'
# Update also keeps a copy of the small account files. Ryan's v4.15.0 converts users.json at its
# first start and says an older server cannot read the converted file ("no downgrade", ops #1737),
# so a Rollback that put only the old binary back would leave every phone unable to sign in.
DATA_BACKUP = BACKUP_DIR + '/data'
DATA_BACKUP_FILES = ('users.json', 'web_admins.json', 'agencies.json')
DATA_DIR = '/var/lib/meshrelay'           # `ptt`-owned: config, users, recordings
# The dashboard's static files are root-owned, next to the binary, and linked into the data folder
# (the app serves ./web from its working directory). Root then never copies into the `ptt`
# tree, and the non-root console can read them for the backup (Security, ops #980; a 700 folder
# owned by `ptt` made the console's backup walk see nothing).
WEB_DIR = INSTALL_DIR + '/web'
WEB_LINK = DATA_DIR + '/web'
CONFIG_PATH = DATA_DIR + '/config.json'
# Speech-to-text (Whisper) models and helper. MeshRelay's own default is a folder next to its
# binary, which is root-owned and read-only to `ptt` here, so the Install button failed with
# "read-only file system" (GH #826). The variable below is the upstream hook (infratak.go,
# MESHRELAY_TRANSCRIBE_DIR); it wins over config.json when set. The unit stays closed to the
# install folder: only the data folder is writable.
TRANSCRIBE_DIR = DATA_DIR + '/transcribe'
TRANSCRIBE_ENV = 'MESHRELAY_TRANSCRIBE_DIR'
PTT_PORT = 5000                          # UDP, public: the phones connect here
# Not Ryan's default 8080: Guard Dog's health agent and Fed Hub already use 8080 on a
# console box. Loopback behind Caddy; closed to the outside by a firewall rule.
WEB_PORT = 8187
# The dashboard listens on loopback only (`web_bind`), so with the firewall off or missing the port
# is still not reachable from outside and nobody skips Authentik (Security, ops #973, Nov 26).
# `trust_proxy` makes the app read the real client address and https from Caddy (only from
# loopback); `managed` tells the app that infra-TAK installs and updates it, so it never
# replaces its own binary. All three are read from config.json by Ryan's v4.9.1 and v4.15.0
# (config.go, infratak.go, web.go).
WEB_BIND = '127.0.0.1'
MANAGED = 'infratak'
REPO = 'RyanR3/MeshRelayServer'
# AGPL-3.0 notice on the MeshRelay page (Security, ops #973, Nov 26). We never patch his binary or
# web files: infra-TAK downloads the release, checks its SHA-256 and runs it unchanged.
NOTICE = 'MeshRelay server by R3 Systems, AGPL-3.0, source: '
NOTICE_SOURCE = 'github.com/RyanR3/MeshRelayServer'
# The first admin password is shown on the MeshRelay page, not kept: it is dropped from the
# console's settings 24 hours after it was read from the journal (Security, ops #973, Nov 26).
FIRST_PW_KEY = 'meshrelay_first_admin_password'
FIRST_PW_AT_KEY = 'meshrelay_first_admin_password_at'
FIRST_PW_TTL = 24 * 3600

# The pinned release: Ryan's public v4.15.0 (RyanR3/MeshRelayServer, AGPL-3.0, published
# Thu Dec 3, 2026, 12:41 PM PT; tag commit 16dea49007b00408033bc15be471ed8fe48c5543, not signed).
# The SHA-256 values below were computed from files downloaded from the public release
# (ops #1737) and match the release's SHA256SUMS and GitHub's own asset digests. Raise the
# pin only in a PR, with every value re-checked the same way. An empty or wrong value
# makes the install refuse (pin_problem).
RELEASE = {
    'tag': 'v4.15.0',
    'assets': {
        # arch -> (file name in the release, sha256)
        'amd64': ('ptt-server-linux',
                  'c74751f4142bbd41fc57a5b980199dfd30ecf17ef80a3a5c03513f3b856fff2b'),
        'arm64': ('ptt-server-linux-arm64',
                  '344052ed24db47e60dbc8fc89d024db8cb080a00a567006ab7c9dd17511c2e56'),
    },
    'web': ('web.tar.gz', 'ff3e4f6bba0a3e6aa484871dd2e1b480fa0747dc45a739403e369deec592eb1b'),
}

_SHA_RE = re.compile(r'^[0-9a-f]{64}$')
_TAG_RE = re.compile(r'^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-.][0-9A-Za-z.]+)?$')
_MAX_BIN = 120 * 1024 * 1024
_MAX_WEB = 40 * 1024 * 1024


def _plog(msg):
    return job_log(KEY, msg)


# What the update and rollback buttons answer when something breaks. Fixed sentences only:
# the exception text (paths, commands, library messages) goes to the console log and never
# into the reply (CodeQL py/stack-trace-exposure, ops #973).
UPDATE_FAILED_REPLY = 'The update failed. The old version was put back where possible. The console log has the details.'
ROLLBACK_FAILED_REPLY = 'The rollback failed. The console log has the details.'
NO_BACKUP_REPLY = 'There is no backup to roll back to.'

_LOG = logging.getLogger('takwerx.meshrelay')


class NoBackup(RuntimeError):
    """rollback() was asked to restore a backup that does not exist."""


# ── pin, config, unit: pure functions (tested without a box) ─────────────────

def pin_problem(release=None, arch='amd64'):
    """Why the pinned release cannot be installed, or '' when it can."""
    rel = release or RELEASE
    tag = rel.get('tag') or ''
    if not _TAG_RE.match(tag):
        return ('MeshRelay has no released version pinned in this infra-TAK yet. '
                'It installs only a tagged release whose SHA-256 is pinned here.')
    asset = (rel.get('assets') or {}).get(arch)
    if not asset:
        return f'No MeshRelay build is pinned for {arch}.'
    for name, sha in (asset, rel.get('web') or ('', '')):
        if not name or not _SHA_RE.match(sha or ''):
            return f'The SHA-256 for {name or "a MeshRelay file"} is not pinned.'
    return ''


def seed_config_text():
    """The first config.json. auth_enabled is true and there is no github_token.
    Ryan's config.json.example sets auth_enabled false; it is never copied."""
    cfg = {
        'ptt_port': PTT_PORT,
        'web_port': WEB_PORT,
        'web_bind': WEB_BIND,
        'trust_proxy': True,
        'managed': MANAGED,
        'max_clients': 1000,
        'max_channels': 100,
        'log_level': 'INFO',
        'auth_enabled': True,
        'users_file': 'users.json',
        'web_admins_file': 'web_admins.json',
        'agencies_file': 'agencies.json',
    }
    return json.dumps(cfg, indent=2) + '\n'


def config_problem(text):
    """Why a config.json text is not safe to run, or '' when it is.
    Security condition 1: auth must be on; and no GitHub token inside the app's config."""
    try:
        cfg = json.loads(text or '')
    except ValueError:
        return 'config.json is not valid JSON'
    if not isinstance(cfg, dict):
        return 'config.json is not a JSON object'
    # A missing key means the app's own default, which is true. Only an explicit non-true fails.
    if cfg.get('auth_enabled', True) is not True:
        return 'auth_enabled is not true: anyone could join the relay without an account'
    if str(cfg.get('github_token') or '').strip():
        return 'config.json holds a github_token: infra-TAK keeps tokens out of the app'
    try:
        web_port = int(cfg.get('web_port') or 0)
    except (TypeError, ValueError):
        return 'web_port is not a number'
    if web_port != WEB_PORT:
        return f'web_port is not {WEB_PORT}: the firewall rule and Caddy point at {WEB_PORT}'
    # Security condition 2: the dashboard listens on loopback only. A missing or empty value
    # means "every address" to the app, so unlike auth_enabled the default is NOT safe.
    bind = cfg.get('web_bind')
    if bind != WEB_BIND:
        return (f'web_bind is {bind!r}, not {WEB_BIND!r}: the dashboard would listen on every '
                'address and be reachable without Authentik')
    return ''


def config_sets_transcribe_dir(text):
    """True when the operator's config.json names its own transcribe_dir. We never overrule
    it (config.json is the operator's), so the unit then leaves the variable out."""
    try:
        cfg = json.loads(text or '')
    except ValueError:
        return False
    return isinstance(cfg, dict) and bool(str(cfg.get('transcribe_dir') or '').strip())


def unit_text(selinux=False, transcribe_env=True):
    """The systemd unit (Security condition 5). Only keys the broker allows (ops #645).
    `transcribe_env` False leaves out the Whisper folder variable (the operator's config.json
    names its own folder)."""
    lines = [
        '[Unit]',
        'Description=MeshRelay PTT server (managed by infra-TAK)',
        'After=network.target',
        '',
        '[Service]',
        'Type=simple',
        f'User={RUN_USER}',
        f'WorkingDirectory={DATA_DIR}',
        f'ExecStart={BIN_PATH}',
        'Restart=always',
        'RestartSec=5',
        'NoNewPrivileges=yes',
        'ProtectSystem=strict',
        'ProtectHome=yes',
        'PrivateTmp=yes',
        f'ReadWritePaths={DATA_DIR}',
        'UMask=0077',
        'StandardOutput=journal',
        'StandardError=journal',
    ]
    if transcribe_env:
        lines.insert(lines.index(f'ReadWritePaths={DATA_DIR}') + 1, f'Environment={TRANSCRIBE_ENV}={TRANSCRIBE_DIR}')
    if selinux:
        lines.append('SELinuxContext=system_u:system_r:unconfined_service_t:s0')
    lines += ['', '[Install]', 'WantedBy=multi-user.target', '']
    return '\n'.join(lines)


def append_caddy_vhost(lines, host, authentik, ak_up, strip_header, emit_rescue, root_url, forward_auth_lines=()):
    """Append the dashboard's Caddy site block to `lines` (Security condition 3).

    Phones use UDP 5000 only (the app's web router has no route a phone calls), so the whole
    HTTP host sits behind Authentik forward_auth. Without Authentik the host answers 503: the
    dashboard is never published bare. The upstream is loopback only. The forward_auth block is
    written by the console's one writer (`_caddy_forward_auth_lines`, with the X-Forwarded-Host
    pins and the application lock) and handed in as `forward_auth_lines`; this module never
    writes its own (ops #1082, #1108)."""
    lines.append("# MeshRelay PTT server dashboard (ops #973)")
    lines.append(f"{host} {{")
    if authentik:
        lines.append("    route {")
        lines.append(f"        {strip_header}")
        emit_rescue(root_url)
        lines.append(f"        reverse_proxy /outpost.goauthentik.io/* {ak_up}")
        lines.extend(forward_auth_lines)
        lines.append(f"        reverse_proxy 127.0.0.1:{WEB_PORT}")
        lines.append("    }")
    else:
        lines.append('    respond "The MeshRelay dashboard needs Authentik in front of it." 503')
    lines.append("}")
    lines.append("")


# ── download, verify, stage ──────────────────────────────────────────────────

class _NoAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    """GitHub answers an asset request with a redirect to a signed storage URL. The
    token must not follow it (the storage host refuses it, and it is not GitHub)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.remove_header('Authorization')
        return new


def _open(url, token='', accept=None, timeout=60):
    if not url.startswith('https://'):
        raise ValueError('only https downloads are allowed')
    headers = {'User-Agent': 'infra-TAK', 'Accept': accept or '*/*'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    opener = urllib.request.build_opener(_NoAuthOnRedirect())
    return opener.open(urllib.request.Request(url, headers=headers), timeout=timeout)


def _asset_api_url(tag, name, token):
    """The API URL of one release asset (works for a private repo, with a token)."""
    with _open(f'https://api.github.com/repos/{REPO}/releases/tags/{tag}', token,
               'application/vnd.github+json') as r:
        rel = json.load(r)
    for a in rel.get('assets') or []:
        if a.get('name') == name:
            return a['url']
    raise RuntimeError(f'release {tag} has no file named {name}')


def fetch(tag, name, dest, token='', limit=_MAX_BIN):
    """Download one release file to `dest` and return its SHA-256. Never logs the token."""
    url = _asset_api_url(tag, name, token)
    h = hashlib.sha256()
    n = 0
    with _open(url, token, 'application/octet-stream', timeout=120) as r, open(dest, 'wb') as f:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            n += len(chunk)
            if n > limit:
                raise RuntimeError(f'{name} is larger than {limit} bytes')
            h.update(chunk)
            f.write(chunk)
    return h.hexdigest()


def fetch_verified(tag, name, want_sha, dest, token='', limit=_MAX_BIN, fetcher=None):
    """Download and compare with the pinned SHA-256. Deletes the file on a mismatch."""
    got = (fetcher or fetch)(tag, name, dest, token, limit)
    if got != want_sha:
        try:
            os.unlink(dest)
        except OSError:
            pass
        raise RuntimeError(f'SHA-256 of {name} does not match the pinned value; not installing it')
    return got


def safe_web_members(tf):
    """Members of web.tar.gz that may be extracted: plain files and folders under web/,
    no absolute path, no '..', no link, no device."""
    out = []
    for m in tf.getmembers():
        name = m.name
        parts = name.split('/')
        if (name.startswith('/') or '..' in parts or parts[0] != 'web'
                or not (m.isfile() or m.isdir())):
            raise RuntimeError(f'unsafe entry in web.tar.gz: {name[:80]!r}')
        out.append(m)
    return out


def extract_web(archive, stage):
    """Unpack web.tar.gz into `stage`/web. Only vetted members (plain files and folders under
    web/) are written, one by one through extractfile(): no extractall(), no links, and every
    target is checked to stay inside the stage folder."""
    root_abs = os.path.realpath(stage)
    with tarfile.open(archive, 'r:gz') as tf:
        members = safe_web_members(tf)
        for m in members:
            target = os.path.realpath(os.path.join(stage, m.name))
            if target != root_abs and not target.startswith(root_abs + os.sep):
                raise RuntimeError(f'unsafe entry in web.tar.gz: {m.name[:80]!r}')
            if m.isdir():
                os.makedirs(target, mode=0o755, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
            src = tf.extractfile(m)
            with open(target, 'wb') as out:
                shutil.copyfileobj(src, out)
            os.chmod(target, 0o644)
    root = os.path.join(stage, 'web')
    if not os.path.isfile(os.path.join(root, 'index.html')) and not os.path.isdir(root):
        raise RuntimeError('web.tar.gz has no web/ folder')
    return root


# ── privileged helpers (through the broker on a non-root console) ────────────

def _priv(ctx, argv, timeout=120, check=True):
    r = subprocess.run(ctx['_sudo_wrap'](list(argv)), capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{argv[0]} failed: {((r.stderr or '') + (r.stdout or '')).strip()[-200:]}")
    return r


def _install_tree(ctx, src_root, dst_root, owner=None):
    """Copy a staged folder into place file by file (the broker only allows a recursive cp
    from an allow-listed source, and the stage is not one)."""
    _priv(ctx, ['mkdir', '-p', dst_root])
    for base, dirs, files in os.walk(src_root):
        rel = os.path.relpath(base, src_root)
        here = dst_root if rel == '.' else os.path.join(dst_root, rel)
        for d in dirs:
            _priv(ctx, ['mkdir', '-p', os.path.join(here, d)])
        for f in files:
            _priv(ctx, ['cp', os.path.join(base, f), os.path.join(here, f)])
    if owner:
        # -h: never follow a link inside the tree (ops #980); callers stop the service first
        _priv(ctx, ['chown', '-h', '-R', owner, dst_root])


def _stop_service(ctx):
    """Stop the service and make sure it is stopped. Root writes into the `ptt` folder only after
    this returns: a live `ptt` process could swap a file for a link while root works (Security,
    ops #980). `systemctl stop` on a unit that does not exist yet is fine; a unit that is still
    running afterwards is not."""
    _priv(ctx, ['systemctl', 'stop', UNIT], check=False)
    r = _priv(ctx, ['systemctl', 'is-active', UNIT], check=False)
    if (r.stdout or '').strip() == 'active':
        raise RuntimeError(f'{UNIT} did not stop: nothing was changed')


def _audit(ctx, event, detail=''):
    """One console audit line per action (C3/C7). Never raises."""
    try:
        fn = (ctx or {}).get('audit')
        if fn:
            fn(event, detail, force=True)
    except Exception:
        pass


def _reassert_mfa(ctx, plog):
    """A new Authentik app on a Hardened box ships without the require-MFA binding until the
    console's own sweep runs; a module deploy does not restart the console (ops #985, ATLAS).
    Does nothing when Hardening is not applied. Never raises."""
    sweep = (ctx or {}).get('_w1_reassert_app_mfa')
    if not sweep:
        return False
    try:
        return bool(sweep(plog))
    except Exception as exc:
        plog('  \u26a0 Could not check the MFA requirement: %s' % str(exc)[:80])
        return False


def _link_web(ctx):
    """Point the data folder's `web` at the root-owned files (the app serves ./web). The service
    is stopped. -n: replace a link, never go into the folder it points at."""
    _priv(ctx, ['ln', '-sfn', WEB_DIR, WEB_LINK])


def _active(ctx):
    r = subprocess.run(ctx['_sudo_wrap'](['systemctl', 'is-active', UNIT]),
                       capture_output=True, text=True, timeout=30)
    return (r.stdout or '').strip() == 'active'


def _selinux_enforcing():
    try:
        r = subprocess.run(['getenforce'], capture_output=True, text=True, timeout=10)
        return (r.stdout or '').strip() == 'Enforcing'
    except Exception:
        return False


def read_config(ctx):
    try:
        return ctx['_read_priv'](CONFIG_PATH)
    except Exception:
        return ''


def web_up(timeout=5):
    """The dashboard answers on loopback. /api/session is one of the two routes that need no
    login, and it says nothing about users."""
    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{WEB_PORT}/api/session', timeout=timeout) as r:
            return r.status == 200
    except urllib.error.HTTPError as e:
        return e.code < 500
    except Exception:
        return False


def health(ctx):
    """(ok, problem). Used by deploy, update and Guard Dog. Fails when auth is off."""
    if not _active(ctx):
        return False, 'the ptt-server service is not running'
    prob = config_problem(read_config(ctx))
    if prob:
        return False, prob
    if not web_up():
        return False, f'the dashboard does not answer on 127.0.0.1:{WEB_PORT}'
    return True, ''


def detect(ctx):
    installed = os.path.exists(BIN_PATH) and os.path.exists(UNIT_PATH)
    running = False
    if installed:
        running = _active(ctx)
    return {'installed': installed, 'running': running}


_PW_RE = re.compile(r'INITIAL ADMIN PASSWORD[^\n]*\n[^\n]*?admin / (\S+)')
# v4.15.0 no longer prints the password: it writes `admin\n<password>\n` to this file in the data
# folder (mode 600, owner `ptt`, deleted at the first sign-in) and logs only the notice line
# (ops #1737). The file is read only when the journal since this start holds the notice, so a second
# Deploy never shows an old password again.
INITIAL_PW_FILE = DATA_DIR + '/initial_admin_password.txt'
_PW_NOTICE = 'Initial dashboard login: admin'
_PW_FILE_RE = re.compile(r'\Aadmin\n([0-9A-Za-z]{8,128})\s*\Z')


def parse_initial_password(journal_text):
    """The one-time admin password the app prints at its first start (server.go), or ''.
    Ryan's README says admin/admin; that is wrong, the real one is random and forced to change."""
    m = _PW_RE.search(journal_text or '')
    return m.group(1) if m else ''


def parse_initial_password_file(text):
    """The one-time admin password from `initial_admin_password.txt` (v4.15.0 and later), or ''."""
    m = _PW_FILE_RE.match(text or '')
    return m.group(1) if m else ''


def first_password_expired(settings, now=None):
    """True when the stored first admin password is older than 24 hours. A password with no
    time stamp cannot be aged, so it counts as expired (it is dropped, never kept)."""
    if not (settings or {}).get(FIRST_PW_KEY):
        return False
    try:
        at = float(settings.get(FIRST_PW_AT_KEY))
    except (TypeError, ValueError):
        return True
    now = _clock.time() if now is None else now
    return not (0 <= now - at < FIRST_PW_TTL)


def drop_first_password(settings):
    """Remove the first admin password and its time stamp from a settings dict."""
    settings.pop(FIRST_PW_KEY, None)
    settings.pop(FIRST_PW_AT_KEY, None)


def expire_first_password(ctx, now=None):
    """Drop the first admin password from the console's settings once it is 24 hours old.
    True when it dropped one. Called by the MeshRelay page, its status call and the Guard Dog
    check that runs every half minute, so the password does not outlive its day."""
    s = ctx['load_settings']()
    if not first_password_expired(s, now):
        return False
    drop_first_password(s)
    ctx['save_settings'](s)
    _audit(ctx, 'meshrelay_first_password_dropped', 'older than 24 hours')
    return True


def capture_initial_password(ctx, since=None):
    """The first admin password, from the journal lines the service wrote since `since` (the start
    of this Deploy's restart). Without `since`, a second Deploy after the 24-hour drop read the old
    start-up lines again and showed the password a second time (ops #973)."""
    argv = ['journalctl', '-u', UNIT, '--no-pager', '-o', 'cat', '-n', '400']
    if since:
        argv += ['--since', since]
    r = subprocess.run(ctx['_sudo_wrap'](argv), capture_output=True, text=True, timeout=30)
    pw = parse_initial_password(r.stdout)
    if not pw and _PW_NOTICE in (r.stdout or ''):
        try:
            pw = parse_initial_password_file(ctx['_read_priv'](INITIAL_PW_FILE))
        except Exception as e:
            _LOG.error('MeshRelay: could not read the first admin password file: %s', e)
            pw = ''
    return pw


def get_version_info(ctx):
    """For the console card and the Guard Dog "update pending" email: what is installed
    against the one release this infra-TAK pins. Empty `version` when not installed."""
    have = installed_version(ctx)
    want = RELEASE.get('tag') or ''
    return {'version': have, 'latest': want,
            'update_available': bool(have and want and have != want)}


def installed_version(ctx):
    s = ctx['load_settings']()
    return (s.get('meshrelay') or {}).get('tag', '')


# ── deploy / update / rollback / uninstall ───────────────────────────────────

def deploy_validate(data):
    return {}, None


def _token(ctx):
    return ((ctx['load_settings']() or {}).get('meshrelay_github_token') or '').strip()


def _stage_release(ctx, plog, arch):
    """Download and verify the pinned files into a private temp folder. Returns (dir, bin, web_root)."""
    tag = RELEASE['tag']
    name, want = RELEASE['assets'][arch]
    wname, wwant = RELEASE['web']
    token = _token(ctx)
    stage = tempfile.mkdtemp(prefix='meshrelay-')
    os.chmod(stage, 0o700)
    binpath = os.path.join(stage, 'ptt-server')
    plog(f"⬇ Downloading {name} {tag} ...")
    fetch_verified(tag, name, want, binpath, token, _MAX_BIN, fetcher=ctx.get('meshrelay_fetch'))
    plog("✓ checksum matches the pinned value")
    archive = os.path.join(stage, 'web.tar.gz')
    plog(f"⬇ Downloading {wname} ...")
    fetch_verified(tag, wname, wwant, archive, token, _MAX_WEB, fetcher=ctx.get('meshrelay_fetch'))
    plog("✓ checksum matches the pinned value")
    os.chmod(binpath, 0o755)
    return stage, binpath, extract_web(archive, stage)


def _fix_perms(ctx):
    """Root changes owner and mode inside the `ptt` folder. The service must be stopped first
    (a live `ptt` process could swap a file for a link while root works; Security, ops #980),
    and `-h` keeps chown from following a link that is already there."""
    _priv(ctx, ['chown', '-h', '-R', f'{RUN_USER}:{RUN_USER}', DATA_DIR])
    _priv(ctx, ['chmod', '700', DATA_DIR])
    # data files hold users, TAK client keys and recordings: owner only
    _priv(ctx, ['chmod', '600', CONFIG_PATH], check=False)
    for f in ('users.json', 'web_admins.json', 'agencies.json', 'mutual_aid.json',
              'guest_events.json', 'tak_connections.json'):
        _priv(ctx, ['chmod', '600', f'{DATA_DIR}/{f}'], check=False)


def deploy(ctx, job, params):
    plog = _plog
    stage = None
    try:
        arch = ctx['_host_arch']()
        prob = pin_problem(arch=arch)
        if prob:
            plog(f"✗ {prob}")
            job.update({'running': False, 'error': True})
            return
        if not (ctx['load_settings']().get('fqdn') or '').strip():
            plog("✗ Set a domain name first (Caddy page): the dashboard is served on its own name behind Authentik.")
            job.update({'running': False, 'error': True})
            return
        plog("📡 Step 1/7 — Account and folders")
        if not ctx['_ensure_meshrelay_account'](plog):
            raise RuntimeError('could not create the ptt account')
        # Stop a running service BEFORE root writes anywhere near the `ptt` folder (Security,
        # ops #980: a live `ptt` process could swap a file for a link while root copies or
        # changes modes). It also frees the binary: `cp` onto a running one fails with "Text
        # file busy" (seen on a real box). Step 5 starts it again.
        _stop_service(ctx)
        for d in (INSTALL_DIR, BACKUP_DIR, DATA_DIR):
            _priv(ctx, ['mkdir', '-p', d])
        _priv(ctx, ['chmod', '755', INSTALL_DIR])
        plog("📡 Step 2/7 — Download the pinned release")
        stage, binpath, web_root = _stage_release(ctx, plog, arch)
        plog("📡 Step 3/7 — Install files")
        _priv(ctx, ['cp', binpath, BIN_PATH])
        _priv(ctx, ['chmod', '755', BIN_PATH])
        _priv(ctx, ['chown', 'root:root', BIN_PATH])
        _install_tree(ctx, web_root, WEB_DIR)
        if not read_config(ctx):
            # seed ONCE, auth on, before the first start (condition 1). Later runs keep the operator's file.
            ctx['_write_priv'](CONFIG_PATH, seed_config_text(), perm=0o600)
            plog("✓ config.json seeded (login required for every phone)")
        _fix_perms(ctx)
        _link_web(ctx)
        prob = config_problem(read_config(ctx))
        if prob:
            raise RuntimeError(prob)
        plog("📡 Step 4/7 — Service")
        ctx['_write_priv'](UNIT_PATH, unit_text(_selinux_enforcing(),
                                                transcribe_env=not config_sets_transcribe_dir(read_config(ctx))),
                           perm=0o644)
        _priv(ctx, ['systemctl', 'daemon-reload'])
        _priv(ctx, ['systemctl', 'enable', UNIT])
        plog("📡 Step 5/7 — Firewall")
        ok, msg = ctx['_fw_allow'](PTT_PORT, 'udp')
        if not ok:
            raise RuntimeError(f'could not open UDP {PTT_PORT}: {msg}')
        ok, msg = ctx['_fw_deny'](WEB_PORT, 'tcp')
        if not ok:
            raise RuntimeError(f'could not close TCP {WEB_PORT}: {msg}')
        restarted_at = _clock.strftime('%Y-%m-%d %H:%M:%S')
        _priv(ctx, ['systemctl', 'restart', UNIT])
        plog("📡 Step 6/7 — Health check")
        ok, why = False, ''
        for _ in range(15):
            ok, why = health(ctx)
            if ok:
                break
            time.sleep(2)
        if not ok:
            raise RuntimeError(f'health check failed: {why}')
        s = ctx['load_settings']()
        _prev = (s.get('meshrelay') or {}).get('previous')
        s['meshrelay'] = {'tag': RELEASE['tag'], 'arch': arch,
                          'sha256': RELEASE['assets'][arch][1]}
        if _prev:
            # Deploy leaves the backup folder alone, so the backup still holds `previous`. Dropping
            # it made a Rollback after a second Deploy put the old files back but keep the new tag
            # in the record (found on a real box, ops #973).
            s['meshrelay']['previous'] = _prev
        pw = capture_initial_password(ctx, since=restarted_at)
        if pw:
            # shown on the MeshRelay page for 24 hours (or until hidden), never logged
            s[FIRST_PW_KEY] = pw
            s[FIRST_PW_AT_KEY] = _clock.time()
        ctx['save_settings'](s)
        plog("📡 Step 7/7 — Dashboard behind Caddy and Authentik")
        fqdn = (s.get('fqdn') or '').strip()
        ctx['generate_caddyfile'](s)
        if ctx['_caddy_reload'](plog):
            plog("✓ Caddy reloaded")
        ak_token = (ctx['_get_authentik_env_value'](s, 'AUTHENTIK_TOKEN')
                    or ctx['_get_authentik_env_value'](s, 'AUTHENTIK_BOOTSTRAP_TOKEN'))
        if fqdn and ak_token:
            ctx['_ensure_authentik_meshrelay_app'](fqdn, ak_token, plog=plog, settings=s)
        else:
            plog("⚠ Authentik token not found: the dashboard stays closed (Caddy answers 503) until it is set up")
        if fqdn and ak_token:
            _reassert_mfa(ctx, plog)
        ok, msg = ctx['_f2b_arm_meshrelay_jail'](plog)
        plog(f"{'✓' if ok else '⚠'} Phone-login jail: {msg}")
        host = (ctx['_get_service_domain'](s, 'meshrelay') or '').strip()
        _audit(ctx, 'meshrelay_deploy', 'tag=%s arch=%s' % (RELEASE['tag'], arch))
        plog(f"✅ MeshRelay {RELEASE['tag']} is running. Phones connect to UDP {PTT_PORT}.")
        if host:
            plog(f"   Dashboard: https://{host}/  (first admin password: see the MeshRelay page)")
        job.update({'running': False, 'complete': True, 'error': False})
    except Exception as e:
        plog(f"✗ Deploy failed: {str(e)[:300]}")
        job.update({'running': False, 'error': True})
    finally:
        if stage:
            shutil.rmtree(stage, ignore_errors=True)


def _file_kind(ctx, path):
    """What `path` is, without following a link: 'regular file', 'symbolic link', ... or '' when
    it does not exist. Any other failure raises (the caller stops before it changes anything)."""
    r = _priv(ctx, ['stat', '-c', '%F', path], check=False)
    if r.returncode != 0:
        err = ((r.stderr or '') + (r.stdout or '')).strip()
        if 'No such file' in err:
            return ''
        raise RuntimeError(f'could not look at {os.path.basename(path)}: {err[-200:]}')
    return (r.stdout or '').strip()


def _snapshot_data(ctx, plog):
    """Copy the account files next to the binary backup (root-only). The service is stopped.
    `ptt` owns the data folder and can leave a link there, so a file that is not a plain file is
    refused (root never copies through a link, Security review, ops #1737). A file that does not
    exist yet (a fresh install with no accounts) is skipped; any other failure stops the update
    before anything is replaced."""
    _priv(ctx, ['mkdir', '-p', DATA_BACKUP])
    _priv(ctx, ['chmod', '700', DATA_BACKUP])
    kept = []
    for name in DATA_BACKUP_FILES:
        src, dst = f'{DATA_DIR}/{name}', f'{DATA_BACKUP}/{name}'
        kind = _file_kind(ctx, src)
        if not kind:
            continue
        if kind not in ('regular file', 'regular empty file'):
            raise RuntimeError(f'{name} is a {kind}, not a plain file: not backing it up')
        _priv(ctx, ['cp', '-P', src, dst])
        _priv(ctx, ['chmod', '600', dst])
        kept.append(name)
    plog("💾 Account files saved for a rollback: %s" % (', '.join(kept) if kept else 'none yet'))


def _restore_data(ctx, plog):
    """Put the saved account files back (service stopped). Accounts made after the update are
    lost, which is the price of an older server that cannot read the newer files. Each file goes
    to a new name and is renamed over the old one: a link `ptt` left at the old name is replaced,
    never written through."""
    restored = []
    for name in DATA_BACKUP_FILES:
        src, dst, tmp = f'{DATA_BACKUP}/{name}', f'{DATA_DIR}/{name}', f'{DATA_DIR}/.{name}.restore'
        if _file_kind(ctx, src) not in ('regular file', 'regular empty file'):
            continue                      # no copy of this file was saved
        _priv(ctx, ['rm', '-f', tmp])
        _priv(ctx, ['cp', '-P', src, tmp])
        _priv(ctx, ['chown', '-h', f'{RUN_USER}:{RUN_USER}', tmp])
        _priv(ctx, ['chmod', '600', tmp])
        _priv(ctx, ['mv', '-f', tmp, dst])
        restored.append(name)
    if restored:
        plog("↩ Account files put back as they were before the update (%s). "
             "Accounts made after the update are not in them." % ', '.join(restored))


def _rearm_jail(ctx, plog):
    """Write the phone-login filter again after an update. A new MeshRelay release can change
    the words of its failed-login lines (v4.15.0 ends them with " (secure)", ops #1737), and
    the filter on the box is the one the last Deploy wrote. Never fails the update."""
    try:
        arm = (ctx or {}).get('_f2b_arm_meshrelay_jail')
        if arm:
            ok, msg = arm(plog)
            plog(f"{'✓' if ok else '⚠'} Phone-login jail: {msg}")
    except Exception as e:
        _LOG.error('MeshRelay jail re-arm after an update failed: %s', e, exc_info=True)
        plog("⚠ Phone-login jail could not be refreshed, see the console log")


def update(ctx, plog=None):
    """Install the pinned release over the running one: back up binary, web and the account
    files, swap, restart, check health, and put the backup back if the check fails. config.json
    and the recordings are never touched, so auth_enabled stays as it was."""
    plog = plog or _plog
    stage = None
    swapped = False
    stopped = False
    try:
        arch = ctx['_host_arch']()
        prob = pin_problem(arch=arch)
        if prob:
            return {'success': False, 'error': prob}
        if installed_version(ctx) == RELEASE['tag']:
            return {'success': True, 'message': 'already on the pinned version'}
        stage, binpath, web_root = _stage_release(ctx, plog, arch)
        old = installed_version(ctx)
        # Stop first: root reads the web files out of the `ptt` folder for the backup, and a
        # live `ptt` process could swap one for a link meanwhile (Security, ops #980).
        _priv(ctx, ['systemctl', 'stop', UNIT])
        stopped = True
        plog("💾 Backing up the current binary and web files")
        _priv(ctx, ['rm', '-rf', BACKUP_DIR])
        _priv(ctx, ['mkdir', '-p', BACKUP_DIR])
        _priv(ctx, ['cp', BIN_PATH, BACKUP_DIR + '/ptt-server'])
        _install_tree(ctx, WEB_DIR, BACKUP_DIR + '/web')
        _snapshot_data(ctx, plog)
        swapped = True
        _priv(ctx, ['cp', binpath, BIN_PATH])
        _priv(ctx, ['chmod', '755', BIN_PATH])
        _priv(ctx, ['rm', '-rf', WEB_DIR])
        _install_tree(ctx, web_root, WEB_DIR)
        _priv(ctx, ['systemctl', 'start', UNIT])
        ok, why = False, ''
        for _ in range(15):
            ok, why = health(ctx)
            if ok:
                break
            time.sleep(2)
        if not ok:
            plog(f"✗ health check failed after the update: {why}")
            rollback(ctx, plog)
            return {'success': False, 'error': f'update rolled back: {why}'}
        s = ctx['load_settings']()
        s['meshrelay'] = {'tag': RELEASE['tag'], 'arch': arch, 'sha256': RELEASE['assets'][arch][1],
                          'previous': old}
        ctx['save_settings'](s)
        _audit(ctx, 'meshrelay_update', 'from=%s to=%s' % (old, RELEASE['tag']))
        plog(f"✅ MeshRelay updated to {RELEASE['tag']}")
        _rearm_jail(ctx, plog)
        return {'success': True}
    except Exception as e:
        plog(f"✗ Update failed: {str(e)[:300]}")
        _LOG.error('MeshRelay update failed: %s', e, exc_info=True)
        if swapped:
            try:
                rollback(ctx, plog)
            except Exception as e2:
                plog(f"✗ Rollback also failed: {str(e2)[:200]}")
                _LOG.error('MeshRelay rollback after a failed update also failed: %s', e2, exc_info=True)
        elif stopped:
            # stopped for the backup, failed before any file was swapped: the old version is
            # still in place, so start it again rather than leave phones with no server
            _priv(ctx, ['systemctl', 'start', UNIT], check=False)
        return {'success': False, 'error': UPDATE_FAILED_REPLY}
    finally:
        if stage:
            shutil.rmtree(stage, ignore_errors=True)


def unit_with_transcribe_env(text):
    """An installed unit with the Whisper folder line added, or None when it cannot be added
    safely. One line is inserted; every other line, including an operator's own, stays."""
    lines = (text or '').split('\n')
    anchors = [i for i, ln in enumerate(lines) if ln.strip().startswith('ReadWritePaths=')]
    if not anchors:
        anchors = [i for i, ln in enumerate(lines) if ln.strip() == '[Service]']
    if not anchors:
        return None
    lines.insert(anchors[0] + 1, f'Environment={TRANSCRIBE_ENV}={TRANSCRIBE_DIR}')
    return '\n'.join(lines)


def heal_transcribe_dir(ctx, log=None):
    """After an infra-TAK update: a MeshRelay installed before GH #826 has a unit with no
    Whisper folder, so its Install button fails. Add the one line, reload, restart once, check
    health, and put the old unit back if the check fails. Nothing to do (returns '') when the
    module is not installed, the line is there, config.json names its own folder, or a deploy
    or update holds the module. A stopped service is left stopped. Returns a one-line message."""
    log = log or _plog
    try:
        if not detect(ctx)['installed']:
            return ''
        if job_state(KEY).get('running') or not _BUSY.acquire(blocking=False):
            return 'MeshRelay is busy, unit check left for the next update'
    except Exception:
        return ''
    try:
        old = ctx['_read_priv'](UNIT_PATH)
        if TRANSCRIBE_ENV in old:
            return ''
        if config_sets_transcribe_dir(read_config(ctx)):
            return ''
        new = unit_with_transcribe_env(old)
        if new is None:
            return 'MeshRelay unit has no [Service] section, left as it is'
        was_active = _active(ctx)
        ctx['_write_priv'](UNIT_PATH, new, perm=0o644)
        _priv(ctx, ['systemctl', 'daemon-reload'])
        if not was_active:
            _audit(ctx, 'meshrelay_unit_heal', 'transcribe folder; service was stopped, not started')
            return 'MeshRelay unit now sets the Whisper folder (service was stopped, left stopped)'
        _priv(ctx, ['systemctl', 'restart', UNIT])
        ok, why = False, ''
        for _ in range(15):
            ok, why = health(ctx)
            if ok:
                break
            time.sleep(2)
        if not ok:
            ctx['_write_priv'](UNIT_PATH, old, perm=0o644)
            _priv(ctx, ['systemctl', 'daemon-reload'], check=False)
            _priv(ctx, ['systemctl', 'restart', UNIT], check=False)
            _LOG.error('MeshRelay unit heal put the old unit back: %s', why)
            return 'MeshRelay unit change put back (health check failed), Whisper Install still needs the folder'
        _audit(ctx, 'meshrelay_unit_heal', 'transcribe folder set')
        return 'MeshRelay unit now sets the Whisper folder (one restart)'
    except Exception as e:
        _LOG.error('MeshRelay unit heal failed: %s', e, exc_info=True)
        return 'MeshRelay unit check failed, see the console log'
    finally:
        _BUSY.release()


def _have_backup():
    return os.path.exists(BACKUP_DIR + '/ptt-server')


def _have_web_backup():
    return os.path.isdir(BACKUP_DIR + '/web')


def rollback(ctx, plog=None):
    """Put the backed-up binary, web files and account files back and restart. config.json is
    never touched."""
    plog = plog or _plog
    if not _have_backup():
        raise NoBackup('no backup to roll back to')
    _stop_service(ctx)
    _priv(ctx, ['cp', BACKUP_DIR + '/ptt-server', BIN_PATH])
    _priv(ctx, ['chmod', '755', BIN_PATH])
    if _have_web_backup():
        _priv(ctx, ['rm', '-rf', WEB_DIR])
        _install_tree(ctx, BACKUP_DIR + '/web', WEB_DIR)
    _restore_data(ctx, plog)
    _priv(ctx, ['systemctl', 'start', UNIT])
    s = ctx['load_settings']()
    prev = (s.get('meshrelay') or {}).get('previous')
    if prev:
        # tag back to the old one; the recorded checksum and `previous` belonged to the version we left
        s['meshrelay'] = {'tag': prev, 'arch': (s.get('meshrelay') or {}).get('arch', '')}
        ctx['save_settings'](s)
    _audit(ctx, 'meshrelay_rollback', 'tag=%s' % (prev or ''))
    plog("↩ Rolled back to the previous version")


def uninstall(ctx, job, params):
    steps = []
    _stop_service(ctx)
    _priv(ctx, ['systemctl', 'disable', UNIT], check=False)
    _priv(ctx, ['rm', '-f', UNIT_PATH], check=False)
    _priv(ctx, ['systemctl', 'daemon-reload'], check=False)
    steps.append('Service stopped and removed')
    ctx['_fw_remove'](PTT_PORT, 'udp')
    steps.append(f'UDP {PTT_PORT} closed')
    _priv(ctx, ['rm', '-rf', INSTALL_DIR], check=False)
    steps.append('Program files removed')
    if (params or {}).get('keep_data'):
        steps.append(f'Data kept in {DATA_DIR}')
    else:
        # users, recordings and TAK client keys: never left behind by default
        _priv(ctx, ['rm', '-rf', DATA_DIR], check=False)
        steps.append('Data removed (users, recordings, TAK connection keys)')
    s = ctx['load_settings']()
    s.pop('meshrelay', None)
    drop_first_password(s)
    ctx['save_settings'](s)
    ctx['generate_caddyfile'](s)        # the vhost goes: the module no longer detects as installed
    ctx['_caddy_reload']()
    steps.append('Caddy subdomain removed')
    ctx['_deregister_authentik_proxy_app'](s, 'meshrelay', 'MeshRelay Proxy')
    steps.append('Authentik proxy app deregistered')
    ctx['_f2b_disarm_meshrelay_jail']()
    steps.append('Phone-login jail removed')
    _audit(ctx, 'meshrelay_uninstall', 'keep_data=%s' % bool((params or {}).get('keep_data')))
    return {'success': True, 'steps': steps}


def register(ctx):
    from flask import jsonify

    def _busy():
        """409 when a deploy job runs or another update/rollback holds the lock; else take the lock."""
        if job_state(KEY).get('running') or not _BUSY.acquire(blocking=False):
            return jsonify({'success': False, 'error': 'MeshRelay is busy: wait for the running action'}), 409
        return None

    def update_view():
        refused = _busy()
        if refused:
            return refused
        try:
            r = update(ctx)
        finally:
            _BUSY.release()
        return jsonify(r), (200 if r.get('success') else 500)

    def rollback_view():
        refused = _busy()
        if refused:
            return refused
        try:
            rollback(ctx)
            return jsonify({'success': True})
        except NoBackup:
            return jsonify({'success': False, 'error': NO_BACKUP_REPLY}), 500
        except Exception as e:
            _LOG.error('MeshRelay rollback failed: %s', e, exc_info=True)
            return jsonify({'success': False, 'error': ROLLBACK_FAILED_REPLY}), 500
        finally:
            _BUSY.release()

    def forget_password_view():
        s = ctx['load_settings']()
        drop_first_password(s)
        ctx['save_settings'](s)
        return jsonify({'success': True})

    def status_view():
        expire_first_password(ctx)
        ok, why = health(ctx) if detect(ctx)['installed'] else (False, 'not installed')
        return jsonify({'healthy': ok, 'problem': why, 'version': installed_version(ctx),
                        'pinned': RELEASE['tag'], 'pin_problem': pin_problem(arch=ctx['_host_arch']())})

    register_module({
        'key': KEY,
        'name': 'MeshRelay',
        'description': 'Push-to-talk relay for the MeshRelay phone app',
        'icon': '📻',
        'route': '/meshrelay',
        'template': 'meshrelay.html',
        'priority': 14,
        'detect': detect,
        'deploy': deploy,
        'deploy_validate': deploy_validate,
        'uninstall': uninstall,
        'heal_unit': heal_transcribe_dir,       # called after an infra-TAK update (GH #826)
        'control_map': {
            'restart': ['systemctl', 'restart', UNIT],
            'stop':    ['systemctl', 'stop', UNIT],
            'start':   ['systemctl', 'start', UNIT],
        },
        'extra_routes': [
            {'url': '/api/meshrelay/update', 'methods': ['POST'],
             'endpoint': 'meshrelay_update', 'view': update_view},
            {'url': '/api/meshrelay/rollback', 'methods': ['POST'],
             'endpoint': 'meshrelay_rollback', 'view': rollback_view},
            {'url': '/api/meshrelay/forget-password', 'methods': ['POST'],
             'endpoint': 'meshrelay_forget_password', 'view': forget_password_view},
            {'url': '/api/meshrelay/status', 'methods': ['GET'],
             'endpoint': 'meshrelay_status', 'view': status_view},
        ],
        'requires_modules': ['authentik'],    # the dashboard is published only behind Authentik
        'ports': [f'{PTT_PORT}/udp'],   # the web port listens on 127.0.0.1 only (web_bind) + firewall deny rule
        'service_units': [UNIT],
        'settings_keys': ['meshrelay', 'meshrelay_github_token', FIRST_PW_KEY, FIRST_PW_AT_KEY],
    })
