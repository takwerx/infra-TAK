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
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import time as _clock          # a second name, so a test that fakes `time.sleep` leaves the clock alone
import urllib.error
import urllib.parse
import urllib.request

from . import register_module, job_log, job_state, _check_admin_password
from . import takportal_verified as _tpv      # Vetted vs Available words and version compare (ops #1739)
from .meshrelay_cloudtak import (     # the pure checks and edits live there (meshrelay.py is at its size limit)
    CLOUDTAK_KEY, ORIGINS_ENV, ORIGINS_MARK, MAX_ORIGINS, _HOSTPORT_RE, _ORIGIN_RE, _SLD_LABELS, _SHARED_DOMAINS,
    _version_at_least, registered_domain, _split_hostport, cloudtak_addresses, cloudtak_on,
    cloudtak_csp_source, config_console_origins, merged_origins, console_origins_env_lines,
    _has_origins_env, unit_origins_state, unit_with_console_origins, csp_from_compose_output,
    CLOUDTAK_FILE_ORIGIN, CLOUDTAK_ON_NOT_LISTED, CSP_STATE_MAX_AGE, clean_line as _clean_line,
    served_has as _served_has, csp_is_ours as _csp_is_ours, csp_conflict_text as _csp_conflict_text)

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
# adhoc_groups.json (v4.26.0 and later) holds the groups made in the app. Its members are accounts of
# users.json, so the two are saved and put back together. Older releases have no such file and ignore it.
DATA_BACKUP_FILES = ('users.json', 'web_admins.json', 'agencies.json', 'adhoc_groups.json')
BEFORE_ROLLBACK = INSTALL_DIR + '/before-rollback'   # account files as they were before a Rollback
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

# Directory connection. MeshRelay's directory sync (v4.16.0 and later, directory_sync.go) reads
# Authentik's users so TAK Portal users get phone accounts. When Authentik is here, Deploy and Update
# give it a view-only way in: the service account meshrelay-directory, the only member of the group
# svc-meshrelay-directory, whose only role meshrelay-directory-read holds the one global permission
# authentik_core.view_user. It can list users and change nothing. Its API token is created once and
# kept. The token sits in a root-owned folder next to the binary, in a file only `ptt` can read: the
# unit's ProtectSystem=strict makes it read-only to the app, so the app cannot rewrite it. The unit
# gets the address and the file's path, never the token. MESHRELAY_DIRECTORY_SYNC is never set: the
# sync stays off until a super admin ticks Enabled in MeshRelay > Directory sync.
DIR_MIN_VERSION = 'v4.16.0'                      # the first MeshRelay with the directory sync
DIR_USER = 'meshrelay-directory'
DIR_GROUP = 'svc-meshrelay-directory'            # not meshrelay-*: keep it apart from sign-in groups
DIR_ROLE = 'meshrelay-directory-read'
DIR_PERMISSION = 'authentik_core.view_user'
DIR_TOKEN_ID = 'meshrelay-directory-token'
DIR_SECRETS = INSTALL_DIR + '/secrets'           # root-owned, 711
DIR_TOKEN_PATH = DIR_SECRETS + '/directory-token'  # owner ptt, 600 (the app refuses anything looser)
DIR_ENV_PREFIX = 'MESHRELAY_DIRECTORY_'
DIR_KEY = 'meshrelay_directory'                  # settings: {'url': ...} once set up
# TAK Portal must not offer DIR_GROUP (a member of it can view every user) or list DIR_USER. The
# console hides both by name in TAK Portal's USERS_HIDDEN_PREFIXES / GROUPS_HIDDEN_PREFIXES
# (app.py TAKPORTAL_REQUIRED_PREFIXES). The group also carries the attribute TAK Portal 2.1.5 left
# on Authentik's own admin groups on the live test box (Dec 5); merged into the group's attributes.
DIR_HIDDEN_ATTRS = {'tak_portal_hidden': 'true'}
# Test boxes only: also set the connection up when the installed MeshRelay's version is not known
# to be v4.16.0 or later (an unreleased build put in place by hand). Set it by hand in settings.json.
DIR_ANY_VERSION_KEY = 'meshrelay_directory_any_version'
DIR_STATUS_ON = 'set up (switch it on in MeshRelay > Directory sync)'
DIR_STATUS_OFF = 'not set up'
DIR_STATUS_OLD = f'needs MeshRelay {DIR_MIN_VERSION} or later'
_DIR_URL_RE = re.compile(r'(https://[A-Za-z0-9.-]+|http://(127\.0\.0\.1|localhost|\[::1\]))(:\d{1,5})?')

# Dashboard single sign-on. MeshRelay v4.16.0 and later (the same release as the directory sync, so
# the same gate) sign dashboard users in as a confidential OIDC client of Authentik. Deploy and
# Update set up an OAuth2/OpenID provider and its application, and give the unit the issuer, the
# client ID, the callback and the secret file's path; the secret sits next to the directory token,
# in a file only `ptt` can read. Members of Authentik's own admin group sign in as super admin.
# Its own slug: 'meshrelay' is the forward-auth application (_ensure_authentik_meshrelay_app),
# which stays in front of the whole dashboard host. Needs a domain: the issuer is Authentik's
# public https name (it must equal the `iss` in the tokens) and the callback is the dashboard's.
OIDC_SLUG = 'meshrelay-oidc'
OIDC_APP = 'MeshRelay OIDC'
OIDC_PROVIDER = 'MeshRelay OIDC'
OIDC_SCOPES = ('openid', 'email', 'profile')     # Authentik's default profile mapping carries `groups`
OIDC_GRANT_TYPES = ['authorization_code']        # an API-made provider without it refuses every sign-in
OIDC_CALLBACK = '/api/oidc/callback'
OIDC_SUPER_ADMIN_GROUPS = 'authentik Admins'     # exact group names, comma-separated
OIDC_SECRET_PATH = DIR_SECRETS + '/oidc-client-secret'   # owner ptt, 600, like the directory token
OIDC_ENV_PREFIX = 'MESHRELAY_OIDC_'
OIDC_KEY = 'meshrelay_oidc'                      # settings: {'issuer', 'client_id', 'redirect'} once set up
# On unless settings.json says `"meshrelay_oidc_auto": false`: then the module writes no OIDC lines
# and no secret file, leaves Authentik alone, and the dashboard keeps its password login only.
OIDC_AUTO_KEY = 'meshrelay_oidc_auto'
_OIDC_ISSUER_RE = re.compile(r'https://[A-Za-z0-9.-]+(:\d{1,5})?/application/o/' + re.escape(OIDC_SLUG) + '/')
_OIDC_REDIRECT_RE = re.compile(r'https://[A-Za-z0-9.-]+(:\d{1,5})?' + re.escape(OIDC_CALLBACK))
_OIDC_CLIENT_ID_RE = re.compile(r'[A-Za-z0-9._~-]{1,255}')

# Who gets past Authentik to the dashboard: a policy on the forward-auth application 'meshrelay'.
# The console's default-deny gives every such application "Allow authentik Admins", which also turns
# away the people MeshRelay itself lets sign in. This policy, beside the admins one, admits them. It
# grants no role: MeshRelay decides that at its own sign-in, and shows an account that has none a
# "No dashboard access" page with no data.
#   * MeshRelay v4.23.0 and later: every active person in Authentik. An agency admin picks the
#     dispatchers on MeshRelay's own Users page, with no Authentik group to match on. Service
#     accounts, outposts and external users are not `internal` and stay out.
#   * Older versions: only the groups they take a role from, TAK Portal's agency admins
#     (authentik-<COUNTY>-<ABBR>-AgencyAdmin) and MeshRelay's own (meshrelay-*). An unknown version
#     counts as older. The match is by name, so whoever can create a group can make one that passes.
# Two bindings mean "either" only under policy_engine_mode=any. The Hardened posture sets `all` (so
# that MFA is required too), where they would mean "both" and turn away everyone who is not in both.
# There the policy names the administrators itself and takes the place of the admins one, as for
# ATLAS and TAK UAS Log. It names them for the wide rule too, so that an administrator whose account
# is not `internal` keeps the access the admins policy gave. The engine mode is never written here:
# `any` on a Hardened box would switch MFA off.
# A policy an operator made by hand under this name is taken over, not made twice: the policy object
# and its bindings stay, but its expression is REWRITTEN to one of the four below whenever it is not
# the right one for the installed version, also when an operator edits it later. An operator's own
# rule belongs in a policy with another name, with ACCESS_AUTO_KEY off to keep this one away.
ACCESS_APP_SLUG = 'meshrelay'
ACCESS_POLICY = 'Allow MeshRelay roles'
ACCESS_ADMINS_POLICY = 'Allow authentik Admins'  # the console's own (app.py _ensure_app_access_policies)
ACCESS_BINDING_ORDER = 10
ACCESS_EVERYONE_MIN_VERSION = 'v4.23.0'          # the first MeshRelay with dispatchers chosen on its Users page
ACCESS_EXPRESSION = 'return request.user.is_active and request.user.type == "internal"'
ACCESS_EXPRESSION_HARDENED = (
    'return (\n'
    '    ak_is_group_member(request.user, name="authentik Admins")\n'
    '    or (request.user.is_active and request.user.type == "internal")\n'
    ')')
ACCESS_EXPRESSION_GROUPS = (
    'return (\n'
    '    ak_is_group_member(request.user, name__endswith="-AgencyAdmin")\n'
    '    or ak_is_group_member(request.user, name__startswith="meshrelay-")\n'
    ')')
ACCESS_EXPRESSION_GROUPS_HARDENED = (
    'return (\n'
    '    ak_is_group_member(request.user, name="authentik Admins")\n'
    '    or ak_is_group_member(request.user, name__endswith="-AgencyAdmin")\n'
    '    or ak_is_group_member(request.user, name__startswith="meshrelay-")\n'
    ')')
# On unless settings.json says `"meshrelay_access_auto": false`: then the dashboard is for authentik
# Admins only again, from the next Deploy, Update or console start.
ACCESS_AUTO_KEY = 'meshrelay_access_auto'

# The pinned release: Ryan's public v4.26.0 (RyanR3/MeshRelayServer, AGPL-3.0, published
# Thu Dec 31, 2026, 1:04 PM PT; tag commit 605f4940f82acd564cbde5b56fbe98517c0fc294, not signed).
# Never pin v4.25.0: it can lock up inside while a group made in the app is on.
# The SHA-256 values below were computed from files downloaded from the public release
# (v4.20.0 was ops #2484, v4.16.0 ops #1864) and match the release's SHA256SUMS and GitHub's own asset
# digests. Raise the pin only in a PR, with every value re-checked the same way. An empty or
# wrong value makes the install refuse (pin_problem).
RELEASE = {
    'tag': 'v4.26.0',
    'assets': {
        # arch -> (file name in the release, sha256)
        'amd64': ('ptt-server-linux',
                  'ccbc7ad5e19e47e0ceb2095ee7ae1dead235ba98f01ffbc0b9e85bd847e0489c'),
        'arm64': ('ptt-server-linux-arm64',
                  '766236a2f7d9c9c79cbac2a9f67ee9571df75270af7a903aab7d216bdb7dfbaf'),
    },
    'web': ('web.tar.gz', '953d57d5bdb58405efa1d9a65e768d4a0d1f1f1e00d98950dbd00be3598ed584'),
}

# Vetted vs Available (ops #1739), the same two words TAK Portal shows. Vetted is RELEASE above: the
# newest version takwerx tested, and the only one Deploy, Update, the badge and Guard Dog use.
# Available is Ryan's newest GitHub release. Only available_release() asks GitHub for it, and only
# the MeshRelay page and the install-unvetted route call that. The web address, not api.github.com:
# the API allows 60 requests an hour per IP address, while this redirect to the newest release's page
# is not limited that way (found for TAK Portal, ops #1065). GitHub sends /releases/latest to
# /releases/tag/<tag> and never to a draft or a pre-release.
AVAILABLE_URL = f'https://github.com/{REPO}/releases/latest'
RELEASE_TAG_PREFIX = f'https://github.com/{REPO}/releases/tag/'
AVAILABLE_CACHE_TTL = 1800          # seconds: same cadence as the update badge
AVAILABLE_TIMEOUT = 5               # an offline box waits this long, once per interval
_available_cache = {'tag': None, 'ts': 0}

_SHA_RE = re.compile(r'^[0-9a-f]{64}$')
_TAG_RE = re.compile(r'^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-.][0-9A-Za-z.]+)?$')
_MAX_BIN = 120 * 1024 * 1024
_MAX_WEB = 40 * 1024 * 1024


def _plog(msg):
    return job_log(KEY, msg)


# What the update and rollback buttons answer when something breaks. Fixed sentences only:
# the exception text (paths, commands, library messages) goes to the console log and never
# into the reply (CodeQL py/stack-trace-exposure, ops #973).
NEWER_THAN_VETTED_REPLY = ('This server runs {have}, which is newer than {want}, the version takwerx tested. '
                           'Update will not move it back, because data the newer version wrote may not load '
                           'in the older one. Nothing was changed. Roll back returns to the version it had before.')
DEPLOY_NEWER_REPLY = ('This server already runs {have}, which is newer than {want}, the version takwerx tested. '
                      'Deploy would put the older program over data the newer one wrote. Nothing was changed.')
UPDATE_FAILED_REPLY = 'The update failed. The old version was put back where possible. The console log has the details.'
ROLLBACK_FAILED_REPLY = 'The rollback failed. The console log has the details.'
NO_BACKUP_REPLY = 'There is no backup to roll back to.'
NOT_KEPT_REPLY = ('Roll back did not run: the current account files could not be copied first. Nothing was changed. '
                  'The console log has the details.')
# The web guest setting (GUEST_KEY): the line on the page, and what the switch answers.
GUEST_ON = 'The setting is on.'
GUEST_OFF = 'The setting is off.'
GUEST_OLD = 'The guest page needs MeshRelay {want} or later. The installed version is {have}.'
GUEST_ON_FAILED = ('Not switched on: Caddy did not take the change. The guest page stays behind the sign-on. '
                   'The console log has the details.')
GUEST_MAYBE_OPEN = ('The setting is off, but Caddy did not take the change, so the guest page may still be open '
                    'without the sign-on. On the Caddy page, click Save & Reload Caddy. '
                    'The console log has the details.')
GUEST_FAILED_REPLY = 'The setting could not be changed. The console log has the details.'

_LOG = logging.getLogger('takwerx.meshrelay')


class NoBackup(RuntimeError):
    """rollback() was asked to restore a backup that does not exist."""


class CurrentNotKept(RuntimeError):
    """rollback() could not copy the current account files, so it changed nothing."""


# ── pin, config, unit: pure functions (tested without a box) ─────────────────

def _newer_than(a, b):
    """True when tag `a` is a plain release newer than tag `b`. False when either is not comparable."""
    ta, tb = _tpv.version_tuple(a), _tpv.version_tuple(b)
    return bool(ta and tb and ta > tb)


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


def unit_text(selinux=False, transcribe_env=True, directory=None, oidc=None):
    """The systemd unit (Security condition 5). Only keys the broker allows (ops #645).
    `transcribe_env` False leaves out the Whisper folder variable (the operator's config.json
    names its own folder). `directory` ({'url': ...} from directory_setup) adds the directory
    connection's two lines (directory_env_lines), `oidc` (from oidc_setup) the sign-on's five
    (oidc_env_lines)."""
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
    if directory:
        at = lines.index('UMask=0077')
        lines[at:at] = directory_env_lines(directory)
    if oidc:
        at = lines.index('UMask=0077')
        lines[at:at] = oidc_env_lines(oidc)
    if selinux:
        lines.append('SELinuxContext=system_u:system_r:unconfined_service_t:s0')
    lines += ['', '[Install]', 'WantedBy=multi-user.target', '']
    return '\n'.join(lines)


def directory_env_lines(directory):
    """The unit lines for the directory connection: the Authentik address and the token file's
    path. Never the token, and never MESHRELAY_DIRECTORY_SYNC (a super admin switches the sync
    on in MeshRelay). The address is checked again here, because it goes into a root-written unit."""
    url = (directory or {}).get('url') or ''
    if not _DIR_URL_RE.fullmatch(url):
        raise ValueError('refusing to write the directory connection: unsafe Authentik address')
    return [f'Environment={DIR_ENV_PREFIX}URL={url}',
            f'Environment={DIR_ENV_PREFIX}TOKEN_FILE={DIR_TOKEN_PATH}']


def _unit_with_env(text, prefix, new_lines):
    """An installed unit with the Environment lines (quoted or not) of the variables in
    `new_lines` replaced by `new_lines`. Only those variables: another `prefix` line is the
    operator's own (MESHRELAY_DIRECTORY_SYNC=true added by hand) and stays, like every other
    line. With no `new_lines` the connection is gone, and every `prefix` line goes with it: a
    setting for a connection that is no longer there must not outlive it. None when the unit
    has no [Service] section."""
    def _name(ln):
        ln = ln.strip()
        if not ln.startswith('Environment='):
            return ''
        return ln[len('Environment='):].lstrip('"').split('=', 1)[0]
    ours = {_name(ln) for ln in new_lines}
    lines = [ln for ln in (text or '').split('\n')
             if not (_name(ln) in ours if new_lines else _name(ln).startswith(prefix))]
    if not new_lines:
        return '\n'.join(lines)
    anchors = [i for i, ln in enumerate(lines) if ln.strip().startswith('ReadWritePaths=')]
    if not anchors:
        anchors = [i for i, ln in enumerate(lines) if ln.strip() == '[Service]']
    if not anchors:
        return None
    lines[anchors[0] + 1:anchors[0] + 1] = new_lines
    return '\n'.join(lines)


def unit_with_directory_env(text, directory):
    """An installed unit with the directory lines this module writes replaced by the ones for
    `directory`. Every other line stays, including an operator's own MESHRELAY_DIRECTORY_SYNC.
    When `directory` is None every directory line is removed. None when the unit has no
    [Service] section."""
    return _unit_with_env(text, DIR_ENV_PREFIX, directory_env_lines(directory) if directory else [])


def oidc_env_lines(oidc):
    """The unit lines for dashboard sign-on: issuer, client ID, the secret file's path, the
    callback and the super admin group. Never the secret. Every value is checked again here,
    because it goes into a root-written unit. The group name has a space, so that line is quoted
    whole (systemd: Environment="NAME=value with spaces")."""
    o = oidc or {}
    issuer, client_id, redirect = o.get('issuer') or '', o.get('client_id') or '', o.get('redirect') or ''
    if not (_OIDC_ISSUER_RE.fullmatch(issuer) and _OIDC_CLIENT_ID_RE.fullmatch(client_id)
            and _OIDC_REDIRECT_RE.fullmatch(redirect)):
        raise ValueError('refusing to write the sign-on settings: unsafe issuer, client ID or callback')
    return [f'Environment={OIDC_ENV_PREFIX}ISSUER={issuer}',
            f'Environment={OIDC_ENV_PREFIX}CLIENT_ID={client_id}',
            f'Environment={OIDC_ENV_PREFIX}CLIENT_SECRET_FILE={OIDC_SECRET_PATH}',
            f'Environment={OIDC_ENV_PREFIX}REDIRECT_URL={redirect}',
            f'Environment="{OIDC_ENV_PREFIX}SUPER_ADMIN_GROUPS={OIDC_SUPER_ADMIN_GROUPS}"']


def unit_with_oidc_env(text, oidc):
    """unit_with_directory_env for the sign-on lines."""
    return _unit_with_env(text, OIDC_ENV_PREFIX, oidc_env_lines(oidc) if oidc else [])


def enroll_page_ok(settings, tag):
    """True when MeshRelay `tag` has the self-service phone setup page (/enroll, the same release
    as the directory sync and sign-on, so the same gate). The caller asks this and hands the answer
    to append_caddy_vhost."""
    return directory_version_ok(settings, tag)


# Self-service phone setup (MeshRelay v4.16.0 and later, the server's self_enroll.go). An ordinary
# user opens /enroll, signs in at Authentik through the server's own OIDC client, and is shown only
# their own one-time phone code. The page cannot sit behind the restricted forward_auth, so these
# two paths, and nothing else, go straight to the loopback dashboard port. Why path tricks do not
# widen it:
#   * Caddy's `path` matcher compares the decoded path after cleaning it (dot segments resolved,
#     doubled slashes merged), so /enroll/../api/users and /enroll%2f..%2fapi%2fusers are matched as
#     /api/users, and //enroll as /enroll; /enrollx matches neither pattern.
#   * The matcher is case-insensitive, so /ENROLL does pass. The server's routes and its list of
#     public paths are case-sensitive: such a request gets the dashboard's "sign in" redirect or 401
#     and nothing else, and the server 404s every /enroll/ path it does not serve.
#   * The server cleans the path again (and redirects) before routing, and every dashboard route
#     refuses the enrolment cookie (path /enroll), so nothing reached here acts as a dashboard login.
#   * The X-Authentik-* headers are stripped above this point, so a visitor cannot hand the server
#     an identity on these paths either.
ENROLL_MATCHER = '@meshrelay_enroll'
ENROLL_PATHS = ('/enroll', '/enroll/*')


# The /enroll page loads two files from the server's root: /style.css and /logo.png (self_enroll.go
# writes <link href="/style.css"> and <img src="/logo.png">). A phone user has no session yet, so
# without these two the page shows with no styles and no logo (ops #2317). The MeshRelay server
# already serves both to anyone (its own public-path list in web.go names /style.css and /logo.png;
# its login page uses them), so opening them here shows nothing new. Exact paths, GET and HEAD
# only, no wildcard: /style.css/../app.js is cleaned to /app.js before matching and stays behind
# forward_auth. The matcher is case-insensitive like ENROLL_MATCHER; the server's file server is
# case-sensitive and 404s /STYLE.CSS.
ENROLL_ASSETS_MATCHER = '@meshrelay_enroll_assets'
ENROLL_ASSET_PATHS = ('/style.css', '/logo.png')


def _enroll_lines():
    return ["        # MeshRelay self-service phone setup: the page signs people in itself",
            f"        {ENROLL_MATCHER} {{",
            f"            path {' '.join(ENROLL_PATHS)}",
            "        }",
            f"        handle {ENROLL_MATCHER} {{",
            f"            reverse_proxy 127.0.0.1:{WEB_PORT}",
            "        }",
            "        # the two files that page loads from the site root (styles and logo)",
            f"        {ENROLL_ASSETS_MATCHER} {{",
            "            method GET HEAD",
            f"            path {' '.join(ENROLL_ASSET_PATHS)}",
            "        }",
            f"        handle {ENROLL_ASSETS_MATCHER} {{",
            f"            reverse_proxy 127.0.0.1:{WEB_PORT}",
            "        }"]


# The enrolment sign-in comes back through the dashboard sign-on's one registered redirect,
# GET /api/oidc/callback (the server keeps what each sign-in is for in its own record, never in the
# request). Behind the restricted forward_auth an ordinary user would be stopped there, so this one
# exact path, GET only, also goes straight to the server. Kept apart from ENROLL_MATCHER: it is a
# dashboard path, opened only because the enrolment page needs it. It finishes only a sign-in this
# browser started (the state must be in the server's record and in this browser's state cookie). A
# dashboard sign-in can only be started at /api/oidc/login, and a refused one goes to /login.html;
# both stay behind forward_auth, so this path gives nobody a dashboard they could not reach before.
OIDC_CALLBACK_MATCHER = '@meshrelay_oidc_callback'


def _oidc_callback_lines():
    return ["        # MeshRelay sign-in return, needed by the phone setup page's own sign-in",
            f"        {OIDC_CALLBACK_MATCHER} {{",
            "            method GET",
            f"            path {OIDC_CALLBACK}",
            "        }",
            f"        handle {OIDC_CALLBACK_MATCHER} {{",
            f"            reverse_proxy 127.0.0.1:{WEB_PORT}",
            "        }"]


# Setup invites (MeshRelay v4.19.0 and later, the server's setup_invites.go). An admin makes a
# one-use phone setup code and link on the Users page. The link opens /setup on the dashboard
# host. A phone user has no session, so /setup and /setup/* skip forward_auth (ops #2484; the
# release notes say a proxy must let these two paths through). Why this is safe:
#   * /setup is a static page. The server answers exactly five files (the page, setup.js,
#     setup.css, qrcode.js, logo.png), GET and HEAD only, and 404s every other /setup path. The
#     page reads no session, no user file and no setting. Its script makes no network call, and the
#     server sends connect-src 'none'.
#   * The setup details (server, port, user, agency, code) travel in the part of the link after #.
#     A browser never sends that part to the server or to Caddy, so it is in no log.
#   * The code is checked only when a phone signs in on UDP 5000, never through Caddy.
#   * GET and HEAD only here, so a POST to /setup is not matched and stays behind forward_auth.
#   * Same path rules as /enroll: Caddy's `path` matcher compares the cleaned, decoded path
#     (/setup/../api/users is /api/users; /setupx matches nothing). It is case-insensitive, so
#     /SETUP passes; the server's routes are case-sensitive and answer it with its sign-in redirect.
#   * The web guest paths (v4.17.0) are not part of this: see GUEST_PATHS below.
SETUP_MIN_VERSION = 'v4.19.0'
SETUP_MATCHER = '@meshrelay_setup'
SETUP_PATHS = ('/setup', '/setup/*')


def setup_page_ok(settings, tag):
    """True when MeshRelay `tag` has the setup invite page (/setup, v4.19.0 and later). Older
    installs get no /setup block, byte for byte. The caller hands the answer to append_caddy_vhost."""
    t, want = _tpv.version_tuple(tag), _tpv.version_tuple(SETUP_MIN_VERSION)
    return bool(t and t >= want)


def _setup_lines():
    return ["        # MeshRelay setup invite page: a static page, GET and HEAD only (ops #2484)",
            f"        {SETUP_MATCHER} {{",
            "            method GET HEAD",
            f"            path {' '.join(SETUP_PATHS)}",
            "        }",
            f"        handle {SETUP_MATCHER} {{",
            f"            reverse_proxy 127.0.0.1:{WEB_PORT}",
            "        }"]


# Web guests (MeshRelay v4.17.0 and later, the server's web_guest.go and docs/WEB_GUESTS.md). An admin
# makes a guest event and hands out its QR code. Somebody with no app and no account opens the link
# on a phone, types a name, and talks on the event's channels from the browser. A guest is by
# definition not in Authentik, so behind forward_auth the feature cannot work at all. When an
# administrator switches the guest page on (GUEST_KEY, off by default), two things skip it, the page and
# its WebSocket, and that is all the page uses: it calls no /api/ route. Why this is safe:
#   * /guest and /guest/*: a static page. The server answers exactly five files (the page, guest.js,
#     guest-worklet.js, guest.css, logo.png), GET and HEAD only, and 404s every other /guest/ path.
#     They hold no data, and the page may talk to its own server only (connect-src 'self').
#   * /ws/guest: audio, channel, push-to-talk and position of one guest, all on this one socket. The
#     server says nothing on it until the first message names a live event's code (256 random bits),
#     within 10 seconds. It is off until an admin makes such an event, and ends with it. The code opens
#     that event's channels only: it is no password, no phone enrolment and no dashboard session, and
#     the server looks at no session here. 10 wrong codes lock an address out for 15 minutes (Caddy
#     hands on the real address), and 50 guests can be in an event.
#   * The code is in the part of the link after #, which a browser never sends, and then inside the
#     socket: it is in no address and no log.
#   * GET and HEAD for the page, GET for the socket (a WebSocket starts as a GET; Caddy passes the
#     upgrade on by itself). Exact paths: /ws, /ws/dispatch and the guest event routes an admin uses
#     (/api/guest-events) stay behind forward_auth.
#   * Same path rules as /enroll: Caddy's `path` matcher compares the cleaned, decoded path and is
#     case-insensitive, the server's routes are case-sensitive and answer /GUEST with a sign-in redirect.
GUEST_MIN_VERSION = 'v4.17.0'
# settings.json, set on the MeshRelay page. Only `true` is on: missing or anything else reads as off. It
# is a key of its own, not part of the `meshrelay` record, which a Deploy, an Update and a Rollback write
# anew. Uninstall removes it, so a new install starts closed.
GUEST_KEY = 'meshrelay_guest_page'
CADDYFILE = '/etc/caddy/Caddyfile'
GUEST_MATCHER = '@meshrelay_guest'
GUEST_PATHS = ('/guest', '/guest/*')
GUEST_SOCKET_MATCHER = '@meshrelay_guest_socket'
GUEST_SOCKET_PATH = '/ws/guest'


def guest_version_ok(tag):
    """True when MeshRelay `tag` has the web guest page (/guest, v4.17.0 and later)."""
    t, want = _tpv.version_tuple(tag), _tpv.version_tuple(GUEST_MIN_VERSION)
    return bool(t and t >= want)


def guest_page_on(settings):
    """The administrator's setting. Off unless it is exactly `true`."""
    return isinstance(settings, dict) and settings.get(GUEST_KEY) is True


def guest_page_ok(settings, tag):
    """True when the guest page is switched on and MeshRelay `tag` has it. Every other install gets no
    block for it, byte for byte. The caller hands the answer to append_caddy_vhost."""
    return guest_page_on(settings) and guest_version_ok(tag)


def guest_page_state(settings, tag):
    """What the MeshRelay page shows: the setting, whether it can be changed, and one line about it.
    A setting that is on can always be switched off, also when the installed version is too old."""
    on, has = guest_page_on(settings), guest_version_ok(tag)
    if not has:
        line = GUEST_OLD.format(want=GUEST_MIN_VERSION, have=tag or 'unknown')
        return {'on': on, 'can_change': on, 'line': ('The setting is on, but the guest page stays closed. ' if on else '') + line}
    return {'on': on, 'can_change': True, 'line': GUEST_ON if on else GUEST_OFF}


def _guest_lines():
    return ["        # MeshRelay web guests: a guest event's page and its socket, the event's code lets people in",
            f"        {GUEST_MATCHER} {{",
            "            method GET HEAD",
            f"            path {' '.join(GUEST_PATHS)}",
            "        }",
            f"        handle {GUEST_MATCHER} {{",
            f"            reverse_proxy 127.0.0.1:{WEB_PORT}",
            "        }",
            f"        {GUEST_SOCKET_MATCHER} {{",
            "            method GET",
            f"            path {GUEST_SOCKET_PATH}",
            "        }",
            f"        handle {GUEST_SOCKET_MATCHER} {{",
            f"            reverse_proxy 127.0.0.1:{WEB_PORT}",
            "        }"]


# Body cam videos from a handset (MeshRelay v4.25.0 and later, the server's handset_video_web.go and
# docs/HANDSET_VIDEO.md). An admin asks a handset for its recordings, its user says yes on the
# handset, and the handset sends the chosen ones with PUT /handset-upload to the dashboard host. A
# handset has no browser session, so behind forward_auth it gets a sign-in redirect and no video ever
# arrives. PUT on this one path skips forward_auth. Why this is safe:
#   * The server lets an upload in by its one-time token alone (Authorization: Bearer, 32 random
#     bytes). It makes one only after an admin asked and the user of that handset agreed, and sends it
#     over the encrypted radio session on UDP 5000. It is good for 2 minutes and one request.
#   * With no such token the answer is a 401 and the server reads no body. It looks at no session
#     here, and the request can only store the announced file: nothing is shown or changed by it.
#   * PUT only, exact path, no wildcard. A GET on it and every /handset-upload/ path stay behind
#     forward_auth, and so does everything an admin does with the videos (/api/my-agency/handsets/video).
#   * Same path rules as /enroll: Caddy's `path` matcher compares the cleaned, decoded path
#     (/handset-upload/../api/users is /api/users). It is case-insensitive, so /HANDSET-UPLOAD passes;
#     the server's routes are case-sensitive and answer it with its sign-in redirect.
# A recording is up to 2 GB and takes minutes to hours. Caddy's reverse_proxy hands the body on as it
# arrives, has no size limit, and sets no time limit on a whole request. Its one limit here is
# `read_body_idle`, a minute without a byte (Caddy 2.11.6 and later, server-wide only, see app.py
# _caddy_read_body_idle_lines). The app pauses for radio traffic, never longer than 55 seconds, so
# the default stays: a pause of 58 seconds passes, one of 62 is cut (docs/PLATFORM_REFERENCE.md).
# The recordings wait in DATA_DIR/handset_video (the app's default, inside the unit's
# ReadWritePaths): 8 GB at most, each until 10 minutes after its download or 24 hours, all of them
# removed at a restart. MESHRELAY_HANDSET_UPLOAD_URL is not set: without it the handset gets the
# name the admin's browser uses, this site's public name, also after a domain or port change.
UPLOAD_MIN_VERSION = 'v4.25.0'
UPLOAD_MATCHER = '@meshrelay_handset_upload'
UPLOAD_PATH = '/handset-upload'


def handset_upload_ok(settings, tag):
    """True when MeshRelay `tag` takes body cam videos from handsets (v4.25.0 and later). Older
    installs get no block for it, byte for byte. The caller hands the answer to append_caddy_vhost."""
    t, want = _tpv.version_tuple(tag), _tpv.version_tuple(UPLOAD_MIN_VERSION)
    return bool(t and t >= want)


def _upload_lines():
    return ["        # MeshRelay body cam videos: a handset sends them with a one-time token, it has no sign-in",
            f"        {UPLOAD_MATCHER} {{",
            "            method PUT",
            f"            path {UPLOAD_PATH}",
            "        }",
            f"        handle {UPLOAD_MATCHER} {{",
            f"            reverse_proxy 127.0.0.1:{WEB_PORT}",
            "        }"]


def _publish_guest_page(ctx, on, plog):
    """Write the Caddyfile, read back that the guest block is there (or gone), and reload Caddy. The
    read-back is needed: when Caddy refuses a file, the console puts the old one back and raises
    nothing. True only when all of it worked. Never raises."""
    try:
        ctx['generate_caddyfile'](ctx['load_settings']())
        if (f'{GUEST_MATCHER} {{' in (ctx['_read_priv'](CADDYFILE) or '')) is not on:
            plog('⚠ The Caddyfile does not match the web guest setting')
            return False
        return bool(ctx['_caddy_reload'](plog))
    except Exception as e:
        _LOG.error('MeshRelay web guest setting: Caddy could not be updated: %s', e, exc_info=True)
        return False


def set_guest_page(ctx, on, plog=None):
    """Switch the web guest page on or off, now. Returns (worked, error sentence). When switching on
    fails, the setting goes back to off. When switching off fails, it stays off, so the next time the
    Caddyfile is written the page closes."""
    plog = plog or _plog
    if on:
        tag = installed_version(ctx)
        if not guest_version_ok(tag):
            return False, GUEST_OLD.format(want=GUEST_MIN_VERSION, have=tag or 'unknown')

    def save(value):
        s = ctx['load_settings']()
        s[GUEST_KEY] = value
        ctx['save_settings'](s)
    save(on)
    if _publish_guest_page(ctx, on, plog):
        _audit(ctx, 'meshrelay_guest_page', 'on' if on else 'off')
        plog('✓ Web guest page switched ' + ('on' if on else 'off'))
        return True, ''
    closed = False
    if on:
        save(False)
        closed = _publish_guest_page(ctx, False, plog)
    _audit(ctx, 'meshrelay_guest_page', 'switching %s failed' % ('on' if on else 'off'))
    return False, GUEST_ON_FAILED if closed else GUEST_MAYBE_OPEN


# ── Show MeshRelay inside CloudTAK (ops #3103, infra-TAK #1391) ──────────────
# RyanR3's CloudTAK plugin (MeshRelayCloudTAK, an upload in CloudTAK Admin) shows the MeshRelay
# dispatch console inside CloudTAK. It needs two things, and this switch sets both:
#   1. CloudTAK may open a socket to MeshRelay: `wss://<MeshRelay host>` in the CloudTAK api's
#      NGINX_CSP_CONNECT_SRC. CloudTAK ADDS this list to its own connect-src sources (it does not
#      replace them). A value that is not a valid source stops the api, so the address is checked
#      here and nothing else goes in. app.py puts the source in CloudTAK's override file.
#   2. MeshRelay lets CloudTAK's page call it: CloudTAK's https origin in MESHRELAY_CONSOLE_ORIGINS.
#      When that variable is set, MeshRelay uses it INSTEAD of config.json's `console_origins`, so the
#      unit line holds the operator's own origins from config.json plus ours.
# Off unless the administrator switches it on. Never overwrites the operator's own settings: a
# NGINX_CSP_CONNECT_SRC from a file we do not own (TAK Portal's Marketplace file, or the operator's), and a MESHRELAY_CONSOLE_ORIGINS line that is not ours,
# keep the switch locked and the page shows the line to add by hand.
CLOUDTAK_MIN_MESHRELAY = 'v4.26.0'           # the console_origins setting
CLOUDTAK_MIN_CLOUDTAK = (14, 10, 0)          # the oldest CloudTAK the plugin was tested on

CLOUDTAK_ON = 'The setting is on. CloudTAK may show the MeshRelay console.'
CLOUDTAK_OFF = 'The setting is off.'
CLOUDTAK_OLD_MR = 'This needs MeshRelay {want} or later. The installed version is {have}.'
CLOUDTAK_OLD_CT = 'This needs CloudTAK {want} or later. The installed version is {have}.'
CLOUDTAK_NO_CT = 'This needs CloudTAK on this server, installed by infra-TAK.'
CLOUDTAK_REMOTE = 'CloudTAK runs on another server. infra-TAK does not change its settings from here.'
CLOUDTAK_BUSY = 'The console is busy: {why}. Try again when it is done.'
CLOUDTAK_CSP_UNREADABLE = "CloudTAK's settings could not be read. Nothing was changed."
CLOUDTAK_OWN_ORIGINS = ('The MeshRelay service already has its own {env} line, set by hand. '
                        'infra-TAK does not change it. Add {origin} to that line, then restart {unit}.')
CLOUDTAK_ORIGINS_UNSAFE = ('config.json could not be read, or its console_origins list cannot be merged '
                           'safely. Each entry must be https://name or http://name. Nothing was changed.')
CLOUDTAK_ORIGINS_FULL = 'MeshRelay reads {max} console origins at most, and the list is full. Nothing was changed.'
CLOUDTAK_FAILED_REPLY = 'The setting could not be changed. The console log has the details.'


def _cloudtak_plan(ctx, settings, tag, info):
    """What the switch would do now: {'problem': why it cannot, 'source', 'origin', 'file_origins'}.
    Everything here is a read."""
    plan = {'problem': '', 'source': '', 'origin': '', 'file_origins': []}
    if not _version_at_least(tag, CLOUDTAK_MIN_MESHRELAY):
        plan['problem'] = CLOUDTAK_OLD_MR.format(want=CLOUDTAK_MIN_MESHRELAY, have=tag or 'unknown')
        return plan
    if not info.get('installed'):
        plan['problem'] = CLOUDTAK_NO_CT
        return plan
    if info.get('remote'):
        plan['problem'] = CLOUDTAK_REMOTE
        return plan
    if not _version_at_least(info.get('version'), CLOUDTAK_MIN_CLOUDTAK):
        plan['problem'] = CLOUDTAK_OLD_CT.format(want='.'.join(map(str, CLOUDTAK_MIN_CLOUDTAK)),
                                                 have=info.get('version') or 'unknown')
        return plan
    host = ctx['_get_service_domain'](settings, 'meshrelay') or ''
    mr_hostport = ctx['_pub_hostport'](host, settings) if host else ''
    plan['source'], plan['origin'], plan['problem'] = cloudtak_addresses(mr_hostport, info.get('hostport'))
    if plan['problem']:
        return plan
    file_origins = config_console_origins(read_config(ctx))
    if file_origins is None:
        plan['problem'] = CLOUDTAK_ORIGINS_UNSAFE
        return plan
    plan['file_origins'] = file_origins
    if len(merged_origins(plan['origin'], file_origins)) > MAX_ORIGINS:
        plan['problem'] = CLOUDTAK_ORIGINS_FULL.format(max=MAX_ORIGINS)
        return plan
    try:
        unit = ctx['_read_priv'](UNIT_PATH) or ''
    except Exception:
        unit = ''
    if unit_origins_state(unit) == 'operator':
        plan['problem'] = CLOUDTAK_OWN_ORIGINS.format(env=ORIGINS_ENV, origin=plan['origin'], unit=UNIT)
    return plan


def cloudtak_state(ctx, settings, tag):
    """What the MeshRelay page shows: the setting, whether it can be changed, and one line about it.
    A setting that is on can always be switched off. Never raises: the page renders with it."""
    on = cloudtak_on(settings)
    try:
        info = ctx['cloudtak_info']()
        plan = _cloudtak_plan(ctx, settings, tag, info)
    except Exception as e:
        _LOG.error('MeshRelay CloudTAK setting: state not readable: %s', e, exc_info=True)
        plan = {'problem': 'The state could not be read. The console log has the details.'}
    if plan['problem']:
        return {'on': on, 'can_change': on,
                'line': ('The setting is on. ' if on else '') + plan['problem']}
    try:
        have = ctx['cloudtak_csp_value'](CSP_STATE_MAX_AGE)
    except Exception as e:
        _LOG.error('MeshRelay CloudTAK setting: CloudTAK settings not readable for the page: %s', e, exc_info=True)
        have = None                          # unknown: do not lock, the click checks again
    if not on:
        if have and not _csp_is_ours(ctx, settings, have, plan['source']):
            return {'on': False, 'can_change': False, 'line': _csp_conflict_text(have, plan['source'])}
        line = CLOUDTAK_OFF
        if plan['origin'] in plan['file_origins']:
            line += ' ' + CLOUDTAK_FILE_ORIGIN.format(origin=plan['origin'])
        return {'on': False, 'can_change': True, 'line': line}
    line = CLOUDTAK_ON
    if have is not None and not _served_has(have.replace(',', ' '), plan['source']):
        line += ' ' + CLOUDTAK_ON_NOT_LISTED
    return {'on': True, 'can_change': True, 'line': line}


def _cloudtak_save(ctx, on):
    s = ctx['load_settings']()
    s[CLOUDTAK_KEY] = on
    ctx['save_settings'](s)


def _restart_and_check(ctx, plog):
    """Reload systemd, restart the service, wait for health. (ok, problem)."""
    _priv(ctx, ['systemctl', 'daemon-reload'])
    _priv(ctx, ['systemctl', 'restart', UNIT])
    why = ''
    for _ in range(15):
        ok, why = health(ctx)
        if ok:
            return True, ''
        time.sleep(2)
    return False, why


def unit_for_deploy(ctx, text, tag, plog):
    """`text` is the fresh unit Deploy is about to write. When "Show MeshRelay inside CloudTAK" is on,
    put our console-origins line back into it: Deploy builds the unit from scratch, and without this
    the setting would stay on while MeshRelay stopped listing CloudTAK. Never raises: a problem is
    logged and the unit goes out as it was."""
    try:
        settings = ctx['load_settings']()
        if not cloudtak_on(settings):
            return text
        plan = _cloudtak_plan(ctx, settings, tag, ctx['cloudtak_info']())
        if plan['problem']:
            plog('⚠ Show MeshRelay inside CloudTAK is on, but the origin line was not added: %s' % plan['problem'])
            return text
        new = unit_with_console_origins(text, console_origins_env_lines(plan['origin'], plan['file_origins']))
        return text if new is None else new
    except Exception as e:
        _LOG.error('MeshRelay deploy: CloudTAK origin line not added: %s', e, exc_info=True)
        plog('⚠ The CloudTAK origin line could not be added to the unit. The console log has the details.')
        return text


def _write_origins_unit(ctx, old, new, plog):
    """Write `new` as the unit and restart. On a failed health check, put `old` back. (ok, problem)."""
    ctx['_write_priv'](UNIT_PATH, new, perm=0o644)
    ok, why = _restart_and_check(ctx, plog)
    if ok:
        return True, ''
    plog('⚠ MeshRelay did not come back: %s. The old unit goes back.' % why)
    try:
        ctx['_write_priv'](UNIT_PATH, old, perm=0o644)
        _restart_and_check(ctx, plog)
    except Exception as e:
        plog('⚠ The old unit could not be restored: %s' % str(e)[:120])
    return False, why


def set_cloudtak(ctx, on, plog=None):
    """Switch "Show MeshRelay inside CloudTAK" on or off, now. Returns (worked, error sentence, kind): kind is "refused" when nothing was changed, "failed" when a step failed.
    On: check, save, CloudTAK's CSP (CloudTAK restarts for about a minute), then the unit (MeshRelay
    restarts for a few seconds). Any failure puts the setting, the CSP and the unit back. Off: the
    setting goes off first, then both are removed; if one step fails the setting stays off and the next
    console start rewrites CloudTAK's file."""
    plog = plog or _plog
    settings = ctx['load_settings']()
    tag = installed_version(ctx)
    info = ctx['cloudtak_info'](True)
    if info.get('busy'):
        return False, CLOUDTAK_BUSY.format(why=_clean_line(info['busy'], 80)), 'refused'
    plan = _cloudtak_plan(ctx, settings, tag, info)
    if on and plan['problem']:
        return False, plan['problem'], 'refused'
    try:
        old_unit = ctx['_read_priv'](UNIT_PATH) or ''
    except Exception:
        return False, CLOUDTAK_FAILED_REPLY, 'failed'
    if on:
        have = ctx['cloudtak_csp_value']()
        if have is None:
            return False, CLOUDTAK_CSP_UNREADABLE, 'refused'
        if have and not _csp_is_ours(ctx, settings, have, plan['source']):
            return False, _csp_conflict_text(have, plan['source']), 'refused'
    _cloudtak_save(ctx, on)
    plog('CloudTAK: %s %s' % ('allowing' if on else 'removing', plan['source'] or 'the MeshRelay address'))
    source = plan['source']
    if not on and (not info.get('installed') or info.get('remote')):
        ok, served = True, ''                  # no CloudTAK of ours here to change
    else:
        ok, served = ctx['cloudtak_csp_apply'](plog)
    if on:
        csp_ok = bool(ok and (served == '' or not source or (served is not None and _served_has(served, source))))
    else:
        # Off only takes OUR line away. A file infra-TAK does not own may still list the address: that is
        # not a failure here, and the page says so (Ryan, #1391).
        csp_ok = bool(ok and (served is not None or not source))
        if csp_ok and source and _served_has(served, source):
            plog('CloudTAK still lists %s: a file infra-TAK does not own sets it. infra-TAK does not change it.' % source)
    if not csp_ok and on:
        plog('⚠ CloudTAK does not serve the new setting. Putting it back.')
        _cloudtak_save(ctx, False)
        ctx['cloudtak_csp_apply'](plog)
        _audit(ctx, 'meshrelay_cloudtak', 'switching on failed at CloudTAK')
        return False, ('CloudTAK did not take the change, so nothing was switched on. '
                       'The console log has the details.'), 'failed'
    try:
        if on:
            new = unit_with_console_origins(old_unit, console_origins_env_lines(plan['origin'], plan['file_origins']))
        else:
            new = unit_with_console_origins(old_unit, [])
        if new is None:
            raise ValueError('the unit has no [Service] section')
        if new == old_unit:
            unit_ok, why = True, ''
        else:
            unit_ok, why = _write_origins_unit(ctx, old_unit, new, plog)
    except Exception as e:
        unit_ok, why = False, str(e)[:120]
    if not unit_ok:
        if on:
            _cloudtak_save(ctx, False)
            ctx['cloudtak_csp_apply'](plog)
        _audit(ctx, 'meshrelay_cloudtak', 'switching %s failed at MeshRelay' % ('on' if on else 'off'))
        return False, ('MeshRelay did not take the change%s. The console log has the details.'
                       % (', so nothing was switched on' if on else '')), 'failed'
    if not csp_ok:
        _audit(ctx, 'meshrelay_cloudtak', 'off, CloudTAK not confirmed')
        return False, ('The setting is off and MeshRelay no longer lists CloudTAK, but CloudTAK did not '
                       'confirm the change. It is corrected at the next console start.'), 'failed'
    _audit(ctx, 'meshrelay_cloudtak', 'on' if on else 'off')
    if not on and plan['origin'] and plan['origin'] in plan['file_origins']:
        plog(CLOUDTAK_FILE_ORIGIN.format(origin=plan['origin']))
    plog('✓ Show MeshRelay inside CloudTAK switched ' + ('on' if on else 'off'))
    return True, '', ''


def append_caddy_vhost(lines, host, authentik, ak_up, strip_header, emit_rescue, root_url, forward_auth_lines=(),
                       enroll=False, setup=False, upload=False, guest=False):
    """Append the dashboard's Caddy site block to `lines` (Security condition 3).

    Phones use UDP 5000 only (the app's web router has no route a phone calls), so the whole
    HTTP host sits behind Authentik forward_auth. Without Authentik the host answers 503: the
    dashboard is never published bare. The upstream is loopback only. The forward_auth block is
    written by the console's one writer (`_caddy_forward_auth_lines`, with the X-Forwarded-Host
    pins and the application lock) and handed in as `forward_auth_lines`; this module never
    writes its own (ops #1082, #1108).

    `enroll` (enroll_page_ok(), from the caller): the installed MeshRelay has the self-service
    phone setup page, so /enroll and /enroll/* skip forward_auth (see ENROLL_PATHS), and so do
    GET /style.css and GET /logo.png, the two files that page loads (ENROLL_ASSET_PATHS), and
    GET /api/oidc/callback, where that page's sign-in comes back (OIDC_CALLBACK_MATCHER). Only with
    Authentik; without it the host stays a 503.

    `setup` (setup_page_ok()): the installed MeshRelay is v4.19.0 or later, so GET and HEAD on
    /setup and /setup/* skip forward_auth too (SETUP_PATHS). Same condition: only with Authentik.

    `upload` (handset_upload_ok()): the installed MeshRelay is v4.25.0 or later, so PUT on
    /handset-upload skips forward_auth too (UPLOAD_PATH). Same condition: only with Authentik.

    `guest` (guest_page_ok()): an administrator switched the web guest page on and the installed
    MeshRelay is v4.17.0 or later, so GET and HEAD on /guest and /guest/*, and GET on /ws/guest, skip
    forward_auth too. Same condition: only with Authentik."""
    lines.append("# MeshRelay PTT server dashboard (ops #973)")
    lines.append(f"{host} {{")
    if authentik:
        lines.append("    route {")
        lines.append(f"        {strip_header}")
        emit_rescue(root_url)
        lines.append(f"        reverse_proxy /outpost.goauthentik.io/* {ak_up}")
        if enroll:
            lines.extend(_enroll_lines())
            lines.extend(_oidc_callback_lines())
        if setup:
            lines.extend(_setup_lines())
        if upload:
            lines.extend(_upload_lines())
        if guest:
            lines.extend(_guest_lines())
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


# ── Vetted vs Available (ops #1739) ───────────────────────────────────────────

def available_release(fresh=False, opener=None):
    """The tag of Ryan's newest published GitHub release, as published (a 'v' stays), or None.
    Cached like the badge: `ts` is the last ATTEMPT, so an offline box waits a full interval and a
    stale answer is served meanwhile. With fresh=True the answer is what GitHub said just now, or None.
    The redirect must END on this repo's own release pages, and only a plain release tag comes back.
    Never raises."""
    now = _clock.time()
    c = _available_cache
    if not fresh and c.get('ts') and now - c['ts'] < AVAILABLE_CACHE_TTL:
        return c.get('tag')
    c['ts'] = now
    got = None
    try:
        req = urllib.request.Request(AVAILABLE_URL, method='HEAD',
                                     headers={'User-Agent': 'infra-TAK-meshrelay-available'})
        with (opener or urllib.request.urlopen)(req, timeout=AVAILABLE_TIMEOUT) as r:
            final = str(r.geturl() or '')
        m = re.search(r'/releases/tag/([^/?#]+)$', final)
        tag = urllib.parse.unquote(m.group(1)) if m and final.startswith(RELEASE_TAG_PREFIX) else ''
        if _tpv.TAG_RE.fullmatch(tag):
            got = tag
            c['tag'] = tag
    except Exception as e:
        _LOG.warning('MeshRelay available-release check failed (non-fatal): %s', str(e)[:160])
    return got if fresh else c.get('tag')


def channel_info(installed='', fresh=False, available=None):
    """Everything the MeshRelay page shows about Vetted and Available.

    {vetted, available, state, reason, newer, vetted_tag, available_tag, installed, on_unvetted}
    Vetted is the pinned release. state 'testing' = Available is newer and we have not tested it;
    'none' = nothing newer; 'unknown' = GitHub could not be read. `newer` is True only for 'testing',
    the one state that offers the not-vetted install. `on_unvetted` is True when the box runs
    something newer than Vetted. Never raises."""
    vetted = RELEASE.get('tag') or ''
    if _tpv.version_tuple(vetted) is None:
        vetted = ''
    avail = (available_release(fresh=fresh) if available is None else available) or ''
    info = _tpv.channel_state(vetted, avail, None)
    info.update({'vetted_tag': vetted, 'available_tag': avail, 'installed': str(installed or '')})
    cur, vt = _tpv.version_tuple(installed), _tpv.version_tuple(vetted)
    info['on_unvetted'] = bool(cur and vt and cur > vt)
    return info


def _release_json(tag, token=''):
    with _open(f'https://api.github.com/repos/{REPO}/releases/tags/{tag}', token,
               'application/vnd.github+json') as r:
        return json.load(r)


def _fetch_text(url, token='', limit=64 * 1024):
    with _open(url, token, 'application/octet-stream') as r:
        raw = r.read(limit + 1)
    if len(raw) > limit:
        raise RuntimeError('checksum file is too large')
    return raw.decode('utf-8', 'replace')


def _sums_from_text(text):
    """{file name: sha256} from a SHA256SUMS file ('<64 hex>  name', a '*' before the name is allowed)."""
    out = {}
    for line in str(text or '').splitlines():
        parts = line.split()
        if len(parts) == 2 and _SHA_RE.match(parts[0].lower()):
            out[parts[1].lstrip('*')] = parts[0].lower()
    return out


def release_from_github(tag, arch, token='', fetch_json=None, fetch_text=None):
    """(release, '') for ONE named published release that takwerx has not pinned, or (None, reason)
    with a plain sentence. The release has the same shape as RELEASE, so every install keeps its
    SHA-256 check: here the expected values come from the release itself, and only when two published
    sources agree. GitHub's own digest of each file (made by GitHub at upload) must equal the line
    for it in Ryan's SHA256SUMS, for the file this server needs and for web.tar.gz. A missing file,
    a missing digest, a missing SHA256SUMS or any disagreement refuses, and nothing is changed.
    The file names are the pinned ones. Never raises, and no reason is built from an exception."""
    names = RELEASE.get('assets', {}).get(arch)
    wname = (RELEASE.get('web') or ('', ''))[0]
    if not names or not wname:
        return None, f'No MeshRelay build is known for {arch}. Nothing was changed.'
    bname = names[0]
    try:
        rel = (fetch_json or _release_json)(tag, token)
        assets = {a.get('name'): a for a in (rel.get('assets') or []) if isinstance(a, dict)}
        sums_asset = assets.get('SHA256SUMS') or {}
        if not str(sums_asset.get('url') or '').startswith(f'https://api.github.com/repos/{REPO}/'):
            sums_asset = {}          # the token is only ever sent to this repo's own API address
        sums = {}
        if rel.get('tag_name') == tag and not rel.get('draft') and not rel.get('prerelease') \
                and sums_asset.get('url') and bname in assets and wname in assets:
            sums = _sums_from_text((fetch_text or _fetch_text)(sums_asset['url'], token))
    except urllib.error.HTTPError as e:
        if e.code in (403, 429):
            return None, 'GitHub is busy and would not answer. Try again later. Nothing was changed.'
        return None, 'Could not read the release from GitHub. Nothing was changed.'
    except Exception as e:
        _LOG.warning('MeshRelay release lookup failed: %s', str(e)[:160])
        return None, 'Could not read the release from GitHub. Nothing was changed.'
    if rel.get('tag_name') != tag or rel.get('draft') or rel.get('prerelease'):
        return None, f'GitHub does not list {tag} as a normal published release. Nothing was changed.'
    for need in (bname, wname):
        if need not in assets:
            return None, (f'Release {tag} has no {need} file, so it cannot be installed on this '
                          f'{arch} server. Nothing was changed.')
    if not sums_asset.get('url'):
        return None, f'Release {tag} has no SHA256SUMS file, so its files cannot be checked. Nothing was changed.'
    shas = {}
    for need in (bname, wname):
        digest = str(assets[need].get('digest') or '').lower()
        got = digest[7:] if digest.startswith('sha256:') else ''
        if not _SHA_RE.match(got):
            return None, f'GitHub gives no SHA-256 for {need} in {tag}, so it cannot be checked. Nothing was changed.'
        if sums.get(need) != got:
            return None, f'The two published checksums for {need} in {tag} do not agree. Nothing was installed.'
        shas[need] = got
    return {'tag': tag, 'assets': {arch: (bname, shas[bname])}, 'web': (wname, shas[wname])}, ''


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


def _web_link_in_place(ctx):
    """True when the data folder's `web` is already a link that leads to WEB_DIR (same device and
    inode). `stat` reads metadata only, so the broker runs it without the path check."""
    try:
        if _file_kind(ctx, WEB_LINK) != 'symbolic link':
            return False
        have = _priv(ctx, ['stat', '-L', '-c', '%d:%i', WEB_LINK], check=False)
        want = _priv(ctx, ['stat', '-c', '%d:%i', WEB_DIR], check=False)
    except Exception:
        return False
    if have.returncode != 0 or want.returncode != 0:
        return False
    a, b = (have.stdout or '').strip(), (want.stdout or '').strip()
    return bool(a) and a == b


def _link_web(ctx):
    """Point the data folder's `web` at the root-owned files (the app serves ./web). The service
    is stopped. -n: replace a link, never go into the folder it points at.

    A link that already leads there is left alone. The broker checks every `ln` operand under the
    `ptt`-owned data folder by its real path, and the existing link resolves to WEB_DIR, outside
    that folder, so `ln` over it is refused ("symlink escape from console-owned dir"): a second
    Deploy on a console that is not root stopped at step 3."""
    if _web_link_in_place(ctx):
        return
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
# folder (mode 600, owner `ptt`) and logs only the notice line (ops #1737). v4.15.0 deletes the
# file at the first sign-in, v4.16.0 when the password is changed (ops #1864). The file is read only when the journal since this start holds the notice, so a second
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
    h, w = _tpv.version_tuple(have), _tpv.version_tuple(want)
    if h and w:
        # Vetted only, and only forward (ops #1739): a box that runs something newer than the pin is
        # never told to "update" back to it. Available (Ryan's newest) is never read here.
        upd = w > h
    else:
        upd = bool(have and want and have != want)
    return {'version': have, 'latest': want, 'update_available': upd}


# Recorded after a Rollback to a backup whose version nobody wrote down. It is no version number, so
# every version check reads it as "older" (access gate, Caddy exceptions, directory, sign-on), while
# the page still offers Update.
UNKNOWN_TAG = 'unknown'


def installed_version(ctx):
    s = ctx['load_settings']()
    return (s.get('meshrelay') or {}).get('tag', '')


# ── directory connection (read-only Authentik token for the directory sync) ──

def _ak(ctx, settings):
    """(api base, headers) for Authentik API calls, or (None, None) when there is no token."""
    token = (ctx['_get_authentik_env_value'](settings, 'AUTHENTIK_TOKEN')
             or ctx['_get_authentik_env_value'](settings, 'AUTHENTIK_BOOTSTRAP_TOKEN'))
    if not token:
        return None, None
    base = ctx['_get_authentik_api_url'](settings) if ctx.get('_get_authentik_api_url') else 'http://127.0.0.1:9090'
    return base.rstrip('/') + '/api/v3', {'Authorization': f'Bearer {token}', 'Content-Type': 'application/json'}


def _ak_http(base, headers, path, method='GET', data=None, timeout=15):
    """Authentik request -> (status, json or None). Never raises on an HTTP error."""
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(f'{base}/{path.lstrip("/")}', data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, (json.loads(raw.decode()) if raw.strip() else None)
    except urllib.error.HTTPError as e:
        return e.code, None


def _find(req, kind, field, value):
    st, res = req(f'core/{kind}/?{field}={urllib.parse.quote(value)}')
    return next((x for x in (res or {}).get('results', []) if x.get(field) == value), None) if st == 200 else None


def _first(req, path, field, value):
    st, res = req(path)
    return next((x for x in (res or {}).get('results', []) if x.get(field) == value), None) if st == 200 else None


def ensure_directory_token(req):
    """The read-only directory account in Authentik (idempotent): role DIR_ROLE with exactly the
    global permission DIR_PERMISSION, group DIR_GROUP holding only that role, service account
    DIR_USER in only that group, and its non-expiring API token DIR_TOKEN_ID (created once, kept
    after). A re-run narrows anything someone widened. `req(path, method='GET', data=None)` ->
    (status, json). Returns the token key; raises with a short reason (never the key)."""
    q = urllib.parse.quote
    role = _first(req, f'rbac/roles/?name={q(DIR_ROLE)}', 'name', DIR_ROLE)
    if not role:
        st, role = req('rbac/roles/', 'POST', {'name': DIR_ROLE})
        if st != 201 or not (role or {}).get('pk'):
            raise RuntimeError(f'could not create the role {DIR_ROLE}: HTTP {st}')
    rpk = role['pk']
    st, res = req(f'rbac/permissions/?role={q(rpk)}&page_size=200')
    if st != 200:
        raise RuntimeError(f'could not read the permissions of {DIR_ROLE}: HTTP {st}')
    have = {f'{p.get("app_label")}.{p.get("codename")}' for p in (res or {}).get('results', [])}
    extra = sorted(have - {DIR_PERMISSION})
    if extra:
        st, _ = req(f'rbac/permissions/assigned_by_roles/{rpk}/unassign/', 'PATCH', {'permissions': extra})
        if st not in (200, 204):
            raise RuntimeError(f'could not take extra permissions off {DIR_ROLE}: HTTP {st}')
    if DIR_PERMISSION not in have:
        st, _ = req(f'rbac/permissions/assigned_by_roles/{rpk}/assign/', 'POST', {'permissions': [DIR_PERMISSION]})
        if st not in (200, 201):
            raise RuntimeError(f'could not give {DIR_ROLE} {DIR_PERMISSION}: HTTP {st}')

    g = _find(req, 'groups', 'name', DIR_GROUP)
    if not g:
        st, g = req('core/groups/', 'POST', {'name': DIR_GROUP, 'is_superuser': False, 'roles': [rpk],
                                             'attributes': dict(DIR_HIDDEN_ATTRS)})
        if st != 201 or not (g or {}).get('pk'):
            raise RuntimeError(f'could not create the group {DIR_GROUP}: HTTP {st}')
    elif (g.get('is_superuser') or [str(r) for r in (g.get('roles') or [])] != [str(rpk)]
          or any((g.get('attributes') or {}).get(k) != v for k, v in DIR_HIDDEN_ATTRS.items())):
        attrs = g.get('attributes') if isinstance(g.get('attributes'), dict) else {}
        st, _ = req(f'core/groups/{g["pk"]}/', 'PATCH', {'is_superuser': False, 'roles': [rpk],
                                                          'attributes': {**attrs, **DIR_HIDDEN_ATTRS}})
        if st not in (200, 204):
            raise RuntimeError(f'could not reset the group {DIR_GROUP}: HTTP {st}')

    u = _find(req, 'users', 'username', DIR_USER)
    if not u:
        # No password is ever set: the API token is the account's only credential.
        st, u = req('core/users/', 'POST', {
            'username': DIR_USER, 'name': 'MeshRelay directory sync (read-only)', 'is_active': True,
            'type': 'service_account', 'path': 'goauthentik.io/service-accounts', 'groups': [g['pk']]})
        if st != 201 or not (u or {}).get('pk'):
            raise RuntimeError(f'could not create the Authentik user {DIR_USER}: HTTP {st}')
    if ([str(x) for x in (u.get('groups') or [])] != [str(g['pk'])] or not u.get('is_active', True)
            or u.get('type') != 'service_account'):
        st, _ = req(f'core/users/{u["pk"]}/', 'PATCH', {'groups': [g['pk']], 'is_active': True,
                                                         'type': 'service_account'})
        if st not in (200, 204):
            raise RuntimeError(f'could not reset {DIR_USER}: HTTP {st}')

    # Never PATCH this token: Authentik's token update gives the token to whoever makes the call
    # (seen on 2026.8.5), so an admin "fix" would turn it into an ADMIN token. Anything off about it
    # means delete and create again.
    st, tok = req(f'core/tokens/{DIR_TOKEN_ID}/')
    if st == 200 and ((tok or {}).get('user') != u['pk'] or tok.get('intent') != 'api'
                      or tok.get('expiring') is not False):
        st, _ = req(f'core/tokens/{DIR_TOKEN_ID}/', 'DELETE')
        if st not in (200, 204, 404):
            raise RuntimeError(f'could not replace the API token {DIR_TOKEN_ID}: HTTP {st}')
        st = 404
    if st == 404:
        st, tok = req('core/tokens/', 'POST', {
            'identifier': DIR_TOKEN_ID, 'intent': 'api', 'user': u['pk'], 'expiring': False,
            'description': 'MeshRelay directory sync (read-only: view users)'})
        if st != 201:
            raise RuntimeError(f'could not create the API token {DIR_TOKEN_ID}: HTTP {st}')
    elif st != 200:
        raise RuntimeError(f'could not read the API token {DIR_TOKEN_ID}: HTTP {st}')
    st, res = req(f'core/tokens/{DIR_TOKEN_ID}/view_key/')
    key = (res or {}).get('key') if st == 200 else ''
    if not key or any(c <= ' ' or c > '~' for c in key):
        raise RuntimeError(f'could not read the API token {DIR_TOKEN_ID}: HTTP {st}')
    # The key read must still belong to the read-only account.
    st, tok = req(f'core/tokens/{DIR_TOKEN_ID}/')
    if st != 200 or (tok or {}).get('user') != u['pk'] or tok.get('intent') != 'api':
        raise RuntimeError(f'the API token {DIR_TOKEN_ID} does not belong to {DIR_USER}')
    return key


def remove_directory_account(req):
    """Token, account, group and role, in that order. Returns (removed, still there)."""
    removed, left = [], []

    def note(name, st):
        if st in (200, 204):
            removed.append(name)
        elif st != 404:
            left.append(f'{name} (HTTP {st})')

    st, _ = req(f'core/tokens/{DIR_TOKEN_ID}/', 'DELETE')
    note(DIR_TOKEN_ID, st)
    for kind, field, name in (('users', 'username', DIR_USER), ('groups', 'name', DIR_GROUP)):
        x = _find(req, kind, field, name)
        if x:
            st, _ = req(f'core/{kind}/{x["pk"]}/', 'DELETE')
            note(name, st)
    role = _first(req, f'rbac/roles/?name={urllib.parse.quote(DIR_ROLE)}', 'name', DIR_ROLE)
    if role:
        st, _ = req(f'rbac/roles/{role["pk"]}/', 'DELETE')
        note(DIR_ROLE, st)
    return removed, left


def _results(req, path, what):
    st, res = req(path)
    if st != 200:
        raise RuntimeError(f'could not read {what}: HTTP {st}')
    return (res or {}).get('results', [])


def _oidc_parts(req):
    """(authorization flow, invalidation flow, signing key, scope mappings) for the provider. The
    flows are picked the way _ensure_authentik_meshrelay_app picks them (implicit consent; the
    invalidation flow that is not the provider one). Raises when a part is missing: without a
    signing key Authentik signs HS256, which MeshRelay refuses (it checks RS256 with the JWKS)."""
    flows = _results(req, 'flows/instances/?designation=authorization&ordering=slug', 'the flows')
    flow = next((f['pk'] for f in flows if 'implicit' in f.get('slug', '')), flows[0]['pk'] if flows else None)
    inv = _results(req, 'flows/instances/?designation=invalidation', 'the flows')
    inv_flow = next((f['pk'] for f in inv if 'provider' not in f.get('slug', '')), inv[0]['pk'] if inv else None)
    if not flow or not inv_flow:
        raise RuntimeError('Authentik has no authorization or invalidation flow')
    certs = _results(req, 'crypto/certificatekeypairs/?has_key=true&ordering=name&page_size=50', 'the signing keys')
    key = next((c['pk'] for c in certs if 'authentik' in (c.get('name') or '').lower()
                and 'self-signed' in (c.get('name') or '').lower()), certs[0]['pk'] if certs else None)
    if not key:
        raise RuntimeError('Authentik has no signing key (tokens would be HS256, which MeshRelay refuses)')
    maps = _results(req, 'propertymappings/provider/scope/?ordering=scope_name&page_size=50', 'the scope mappings')
    scopes = []
    for name in OIDC_SCOPES:
        # Authentik's own mapping first (a custom one may reuse the scope name)
        m = (next((m for m in maps if m.get('managed') == f'goauthentik.io/providers/oauth2/scope-{name}'), None)
             or next((m for m in maps if m.get('scope_name') == name), None))
        if not m:
            raise RuntimeError(f'Authentik has no scope mapping for {name}')
        scopes.append(m['pk'])
    return flow, inv_flow, key, scopes


def ensure_oidc_app(req, redirect):
    """The dashboard's OAuth2/OpenID provider OIDC_PROVIDER and its application OIDC_SLUG
    (idempotent): confidential client, `redirect` as the one strict redirect URI, grant type
    authorization_code, a signing key (RS256), the openid/email/profile scopes, subject mode left at
    Authentik's default (hashed user ID). Created once and kept: a re-run never makes a new
    provider and never rotates the client secret; it only puts back what is off (a new callback
    after a domain change, say). `req(path, method='GET', data=None)` -> (status, json). Returns
    {'client_id', 'secret'}; raises with a short reason (never the secret)."""
    q = urllib.parse.quote
    flow, inv_flow, key, scopes = _oidc_parts(req)
    want_uris = [{'matching_mode': 'strict', 'url': redirect}]
    pk = None
    app_st, app = req(f'core/applications/{OIDC_SLUG}/')
    if app_st == 200 and (app or {}).get('provider'):
        pk = app['provider']
    elif app_st not in (200, 404):
        raise RuntimeError(f'could not read the application {OIDC_SLUG}: HTTP {app_st}')
    prov = None
    if pk is not None:
        st, prov = req(f'providers/oauth2/{pk}/')
        if st != 200:
            prov, pk = None, None           # the app points at a provider that is not an OAuth2 one
    if prov is None:
        prov = _first(req, f'providers/oauth2/?name={q(OIDC_PROVIDER)}', 'name', OIDC_PROVIDER)
        if prov:
            st, prov = req(f'providers/oauth2/{prov["pk"]}/')
            if st != 200:
                raise RuntimeError(f'could not read the provider {OIDC_PROVIDER}: HTTP {st}')
    if prov is None:
        st, prov = req('providers/oauth2/', 'POST', {
            'name': OIDC_PROVIDER, 'authorization_flow': flow, 'invalidation_flow': inv_flow,
            'client_type': 'confidential', 'redirect_uris': want_uris, 'grant_types': list(OIDC_GRANT_TYPES),
            'signing_key': key, 'property_mappings': scopes})
        if st != 201 or not (prov or {}).get('pk'):
            raise RuntimeError(f'could not create the provider {OIDC_PROVIDER}: HTTP {st}')
    else:
        # Put back only what is off. client_id and client_secret are never sent, so they stay.
        fix = {}
        uris = [{'matching_mode': u.get('matching_mode'), 'url': u.get('url')} for u in (prov.get('redirect_uris') or [])
                if isinstance(u, dict)]
        if uris != want_uris:
            fix['redirect_uris'] = want_uris
        if prov.get('client_type') != 'confidential':
            fix['client_type'] = 'confidential'
        if 'authorization_code' not in (prov.get('grant_types') or []):
            fix['grant_types'] = list(OIDC_GRANT_TYPES)
        if not prov.get('signing_key'):
            fix['signing_key'] = key
        have = [str(x) for x in (prov.get('property_mappings') or [])]
        if any(str(s) not in have for s in scopes):
            fix['property_mappings'] = list(prov.get('property_mappings') or []) + [s for s in scopes if str(s) not in have]
        if not prov.get('authorization_flow'):
            fix['authorization_flow'] = flow
        if not prov.get('invalidation_flow'):
            fix['invalidation_flow'] = inv_flow
        if fix:
            st, _ = req(f'providers/oauth2/{prov["pk"]}/', 'PATCH', fix)
            if st not in (200, 204):
                raise RuntimeError(f'could not update the provider {OIDC_PROVIDER}: HTTP {st}')
    pk = prov['pk']

    # No policy or group binding on this application: anyone may start a sign-in. MeshRelay decides
    # the role from the groups in the token and refuses an account that has none. The console's
    # access converge (app.py _ensure_app_access_policies) keeps it open too, for the phone setup
    # page's sign-in. (The forward-auth application in front of the dashboard host still decides
    # who reaches the dashboard at all.)
    # meta_launch_url blank://blank keeps it off the users' Authentik launcher, like webodm-oidc.
    if app_st == 404:
        st, _ = req('core/applications/', 'POST', {'name': OIDC_APP, 'slug': OIDC_SLUG, 'provider': pk,
                                                   'meta_launch_url': 'blank://blank'})
        if st != 201:
            raise RuntimeError(f'could not create the application {OIDC_SLUG}: HTTP {st}')
    elif str((app or {}).get('provider')) != str(pk):
        st, _ = req(f'core/applications/{OIDC_SLUG}/', 'PATCH', {'provider': pk})
        if st not in (200, 204):
            raise RuntimeError(f'could not link the application {OIDC_SLUG}: HTTP {st}')

    st, prov = req(f'providers/oauth2/{pk}/')
    client_id = (prov or {}).get('client_id') if st == 200 else ''
    secret = (prov or {}).get('client_secret') if st == 200 else ''
    if not client_id or not _OIDC_CLIENT_ID_RE.fullmatch(client_id):
        raise RuntimeError(f'could not read the client ID of {OIDC_PROVIDER}: HTTP {st}')
    if not secret or any(c <= ' ' or c > '~' for c in secret):
        raise RuntimeError(f'could not read the client secret of {OIDC_PROVIDER}: HTTP {st}')
    return {'client_id': client_id, 'secret': secret}


def remove_oidc_app(req):
    """Application, then provider. Returns (removed, still there)."""
    removed, left = [], []

    def note(name, st):
        if st in (200, 204):
            removed.append(name)
        elif st != 404:
            left.append(f'{name} (HTTP {st})')

    st, app = req(f'core/applications/{OIDC_SLUG}/')
    pk = (app or {}).get('provider') if st == 200 else None
    st, _ = req(f'core/applications/{OIDC_SLUG}/', 'DELETE')
    note(OIDC_SLUG, st)
    if pk is None:
        prov = _first(req, f'providers/oauth2/?name={urllib.parse.quote(OIDC_PROVIDER)}', 'name', OIDC_PROVIDER)
        pk = (prov or {}).get('pk')
    if pk is not None:
        st, _ = req(f'providers/oauth2/{pk}/', 'DELETE')
        note(OIDC_PROVIDER, st)
    return removed, left


def _in_force(binding):
    return bool(binding.get('enabled', True)) and not binding.get('negate')


def _is_admins_binding(binding):
    return (binding.get('policy_obj') or {}).get('name') == ACCESS_ADMINS_POLICY and _in_force(binding)


def _access_policy(req):
    rows = _results(req, f'policies/expression/?name={urllib.parse.quote(ACCESS_POLICY)}&page_size=100',
                    'the access policies')
    return next((p for p in rows if p.get('name') == ACCESS_POLICY), None)


def _app_bindings(req, app_pk):
    return _results(req, f'policies/bindings/?target={app_pk}&page_size=100', 'the access bindings')


def _bind(req, app_pk, policy_pk, order=0):
    st, _ = req('policies/bindings/', 'POST', {'target': app_pk, 'policy': policy_pk, 'order': order,
                                               'negate': False, 'enabled': True, 'timeout': 30})
    if st not in (200, 201):
        raise RuntimeError(f'could not bind the access policy: HTTP {st}')


def _unbind(req, binding):
    st, _ = req(f'policies/bindings/{binding["pk"]}/', 'DELETE')
    if st not in (200, 204, 404):
        raise RuntimeError(f'could not remove an access binding: HTTP {st}')


def _drop_access_policy(req, policy):
    """Delete ACCESS_POLICY unless something is still bound to it. True when it was deleted."""
    rows = _results(req, f'policies/bindings/?policy={policy["pk"]}&page_size=100', 'the access bindings')
    if any(str(b.get('policy')) == str(policy['pk']) for b in rows):
        return False
    st, _ = req(f'policies/expression/{policy["pk"]}/', 'DELETE')
    if st not in (200, 204, 404):
        raise RuntimeError(f'could not delete the policy {ACCESS_POLICY}: HTTP {st}')
    return True


def _bind_admins(req, app_pk, admins_policy_pk):
    """Put "Allow authentik Admins" on the application unless it is there, and read it back."""
    if any(_is_admins_binding(b) for b in _app_bindings(req, app_pk)):
        return
    _bind(req, app_pk, admins_policy_pk)
    if not any(_is_admins_binding(b) for b in _app_bindings(req, app_pk)):
        raise RuntimeError(f'the policy {ACCESS_ADMINS_POLICY} did not stay on the application')


def access_for_everyone(tag):
    """True when MeshRelay `tag` sorts out every signed-in person itself, so the gate may let them
    all through. False when the version is not known: the gate then stays narrow."""
    t = _tpv.version_tuple(tag)
    return bool(t and t >= _tpv.version_tuple(ACCESS_EVERYONE_MIN_VERSION))


def ensure_dashboard_access(req, app_pk, admins_policy_pk, engine_mode, tag, plog):
    """Put ACCESS_POLICY on the forward-auth application (idempotent): beside "Allow authentik
    Admins" under engine mode `any`, in its place under `all`. `tag` is the installed MeshRelay,
    which decides who the policy admits. An existing policy of that name is reused with its binding,
    and its expression is rewritten when it is not ours for that version. The application is never
    without a binding and ACCESS_POLICY is never its only one unless it names the administrators. Other bindings (MFA, an operator's own) stay. False when our
    binding was switched off by hand in Authentik: the caller then keeps the application admins
    only. Raises when Authentik refuses a step."""
    hardened = engine_mode == 'all'
    if not hardened:
        _bind_admins(req, app_pk, admins_policy_pk)
    plain, longer = ((ACCESS_EXPRESSION, ACCESS_EXPRESSION_HARDENED) if access_for_everyone(tag)
                     else (ACCESS_EXPRESSION_GROUPS, ACCESS_EXPRESSION_GROUPS_HARDENED))
    want = longer if hardened else plain
    # beside the admins binding both texts admit the same people, so a box that is no longer
    # Hardened keeps the longer one
    good = [x.split() for x in ((want,) if hardened else (plain, longer))]
    policy = _access_policy(req)
    if policy is None:
        st, policy = req('policies/expression/', 'POST', {
            'name': ACCESS_POLICY, 'expression': want, 'execution_logging': False})
        if st not in (200, 201) or not (policy or {}).get('pk'):
            raise RuntimeError(f'could not create the policy {ACCESS_POLICY}: HTTP {st}')
        plog(f"  ✓ Access policy '{ACCESS_POLICY}' created")
    elif (policy.get('expression') or '').split() not in good:
        st, _ = req(f'policies/expression/{policy["pk"]}/', 'PATCH', {'expression': want})
        if st != 200:
            raise RuntimeError(f'could not update the policy {ACCESS_POLICY}: HTTP {st}')
        plog(f"  ✓ Access policy '{ACCESS_POLICY}' updated")

    def ours(rows):
        return [b for b in rows if str(b.get('policy')) == str(policy['pk'])]

    rows = _app_bindings(req, app_pk)
    if not ours(rows):
        _bind(req, app_pk, policy['pk'], ACCESS_BINDING_ORDER)
        rows = _app_bindings(req, app_pk)
        if not any(_in_force(b) for b in ours(rows)):
            raise RuntimeError(f'the policy {ACCESS_POLICY} did not stay on the application')
    elif not any(_in_force(b) for b in ours(rows)):
        plog(f"  '{ACCESS_POLICY}' is switched off on the MeshRelay application in Authentik, left so")
        return False
    if hardened:
        for b in rows:
            if _is_admins_binding(b):
                _unbind(req, b)
    return True


def close_dashboard_access(req, app_pk, admins_policy_pk, plog):
    """The switch is off: "Allow authentik Admins" goes back on first, then ACCESS_POLICY comes
    off, so the application is never without a binding."""
    policy = _access_policy(req)
    if policy is None:
        return
    ours = [b for b in _app_bindings(req, app_pk) if str(b.get('policy')) == str(policy['pk'])]
    if ours:
        _bind_admins(req, app_pk, admins_policy_pk)
        for b in ours:
            _unbind(req, b)
        plog(f"  ✓ '{ACCESS_POLICY}' taken off the MeshRelay application ({ACCESS_AUTO_KEY} is off)")
    _drop_access_policy(req, policy)


def remove_dashboard_access(req):
    """Uninstall: delete ACCESS_POLICY, but only once its application is gone (its bindings go with
    it). Deleting a policy deletes its bindings, and an application with none is open to every
    signed-in user. Returns a step for the log, or ''."""
    policy = _access_policy(req)
    if policy is None:
        return ''
    st, _ = req(f'core/applications/{ACCESS_APP_SLUG}/')
    if st != 404:
        return f"Access policy '{ACCESS_POLICY}' kept: its application is still in Authentik"
    if _drop_access_policy(req, policy):
        return f"Access policy '{ACCESS_POLICY}' removed from Authentik"
    return f"Access policy '{ACCESS_POLICY}' kept: something else in Authentik uses it"


def access_remove(ctx, settings):
    """Uninstall, after the forward-auth application is deregistered. Steps for the log."""
    try:
        req = _ak_requester(ctx, settings)
        step = remove_dashboard_access(req) if req else ''
        return [step] if step else []
    except Exception as e:
        _LOG.error('MeshRelay access policy cleanup failed: %s', e)
        return ['Access policy cleanup in Authentik skipped, see the console log']


def _reassert_access(ctx, plog):
    """Run the console's access converge now (app.py _ensure_app_access_policies, which calls
    ensure_dashboard_access): a Deploy or an Update does not restart the console, and a new
    application is open to every signed-in user until it has a binding. Never raises."""
    try:
        converge = (ctx or {}).get('_ensure_app_access_policies')
        if not converge:
            return
        s = ctx['load_settings']()
        # the bootstrap token first, like the console's own converge: it needs a superuser
        token = (ctx['_get_authentik_env_value'](s, 'AUTHENTIK_BOOTSTRAP_TOKEN')
                 or ctx['_get_authentik_env_value'](s, 'AUTHENTIK_TOKEN'))
        if not token or not (s.get('fqdn') or '').strip():
            return
        base = ctx['_get_authentik_api_url'](s) if ctx.get('_get_authentik_api_url') else 'http://127.0.0.1:9090'
        if not converge(base, {'Authorization': f'Bearer {token}', 'Content-Type': 'application/json'}, plog):
            plog("  ⚠ Access policies not fully applied, tried again at the next console start")
    except Exception as e:
        _LOG.error('MeshRelay access policy step failed: %s', e)
        plog("  ⚠ Access policies not checked, see the console log")


def _ak_requester(ctx, settings):
    """req(path, method, data) bound to this box's Authentik, or None. Tests hand in their own
    Authentik as ctx['meshrelay_ak_request'] (same pattern as meshrelay_fetch)."""
    base, headers = _ak(ctx, settings)
    if not base:
        return None
    fake = ctx.get('meshrelay_ak_request')
    if fake:
        return lambda path, method='GET', data=None: fake(path, method, data)
    return lambda path, method='GET', data=None: _ak_http(base, headers, path, method, data)


def directory_url(ctx, settings):
    """The Authentik address MeshRelay (a host process) reads users from, or ''.
    Authentik on this box: its loopback HTTP port (MeshRelay allows http:// on loopback only), so
    it works with or without a domain and needs no certificate. Authentik on another server: its
    public https name, which has a Let's Encrypt certificate, so only with a domain."""
    api = (ctx['_get_authentik_api_url'](settings) if ctx.get('_get_authentik_api_url')
           else 'http://127.0.0.1:9090').rstrip('/')
    if _DIR_URL_RE.fullmatch(api) and api.startswith('http://'):
        return api
    if (settings.get('fqdn') or '').strip() and ctx.get('_get_service_domain') and ctx.get('_pub_hostport'):
        url = 'https://' + ctx['_pub_hostport'](ctx['_get_service_domain'](settings, 'authentik'))
        if _DIR_URL_RE.fullmatch(url):
            return url
    return ''


def directory_version_ok(settings, tag):
    """True when MeshRelay `tag` has the directory sync (or the test-box override is set)."""
    t, want = _tpv.version_tuple(tag), _tpv.version_tuple(DIR_MIN_VERSION)
    return bool(t and t >= want) or (settings or {}).get(DIR_ANY_VERSION_KEY) is True


def directory_status(settings, tag):
    """The one line the MeshRelay page shows."""
    if (settings or {}).get(DIR_KEY):
        return DIR_STATUS_ON
    if tag and not directory_version_ok(settings, tag):
        return DIR_STATUS_OLD
    return DIR_STATUS_OFF


def _token_file_state(ctx, path=DIR_TOKEN_PATH):
    """'<type> <owner> <mode>' of a secret file without following a link, '' when it is not there."""
    r = _priv(ctx, ['stat', '-c', '%F %U %a', path], check=False)
    return (r.stdout or '').strip() if r.returncode == 0 else ''


def _token_file_holds(ctx, token, path=DIR_TOKEN_PATH):
    if _token_file_state(ctx, path) not in (f'regular file {RUN_USER} 600',):
        return False
    try:
        return ctx['_read_priv'](path).strip() == token
    except Exception:
        return False


def _write_token_file(ctx, token, path=DIR_TOKEN_PATH):
    """Put a secret (the directory token, the sign-on client secret) in place: a temp file next to
    it, created 600 by root, given to `ptt` without following a link, then renamed over the old one.
    The folder is root-owned 711: `ptt` reaches the file but cannot list or change the folder. The
    secret goes only into the write itself (the broker logs the path, never the content)."""
    tmp = f'{DIR_SECRETS}/.{os.path.basename(path)}.new'
    _priv(ctx, ['mkdir', '-p', DIR_SECRETS])
    _priv(ctx, ['chown', '-h', 'root:root', DIR_SECRETS])
    _priv(ctx, ['chmod', '711', DIR_SECRETS])
    _priv(ctx, ['rm', '-f', tmp])
    # atomic: the temp file is created 600 before the secret goes in (never a moment at 644)
    ctx['_write_priv'](tmp, token + '\n', perm=0o600, atomic=True)
    _priv(ctx, ['chown', '-h', f'{RUN_USER}:{RUN_USER}', tmp])
    _priv(ctx, ['mv', '-f', tmp, path])


def _remove_token_file(ctx, path=DIR_TOKEN_PATH):
    _priv(ctx, ['rm', '-f', path, f'{DIR_SECRETS}/.{os.path.basename(path)}.new'], check=False)


def _save_dir(ctx, value):
    s = ctx['load_settings']()
    if value:
        s[DIR_KEY] = value
    else:
        s.pop(DIR_KEY, None)
    ctx['save_settings'](s)


def directory_setup(ctx, plog, tag):
    """Set up (idempotently) the directory connection for MeshRelay `tag`. Returns {'url': ...}
    for the unit, or None. Never raises: the directory sync is optional, and Deploy and Update go
    on without it."""
    s = ctx['load_settings']()
    try:
        if not directory_version_ok(s, tag):
            plog(f"  Directory connection: {DIR_STATUS_OLD} (this is {tag or 'an unknown version'}), skipped")
            _save_dir(ctx, None)
            return None
        req = _ak_requester(ctx, s)
        if not req:
            plog("  Directory connection: no Authentik on this box, skipped")
            _remove_token_file(ctx)
            _save_dir(ctx, None)
            return None
        url = directory_url(ctx, s)
        if not url:
            plog("  Directory connection: Authentik runs on another server and this box has no domain, "
                 "so MeshRelay cannot reach it over https; skipped")
            _save_dir(ctx, None)
            return None
        token = ensure_directory_token(req)
        if _token_file_holds(ctx, token):
            plog(f"✓ Directory connection: {DIR_USER} (view users only), token file unchanged")
        else:
            _write_token_file(ctx, token)
            if _token_file_state(ctx) != f'regular file {RUN_USER} 600':
                raise RuntimeError('the token file is not a 600 file owned by ptt after the write')
            plog(f"✓ Directory connection: {DIR_USER} (view users only), token file written")
        del token
        _save_dir(ctx, {'url': url})
        plog("  MeshRelay > Directory sync stays off until a super admin ticks Enabled")
        return {'url': url}
    except Exception as e:
        _LOG.error('MeshRelay directory connection failed: %s', e)
        plog(f"⚠ Directory connection not set up: {str(e)[:160]}")
        prev = s.get(DIR_KEY)
        try:
            kept = bool(prev) and _token_file_state(ctx) == f'regular file {RUN_USER} 600'
        except Exception:
            kept = False
        if kept:
            plog("  the connection from the last deploy stays in place")
            return {'url': prev.get('url', '')} if _DIR_URL_RE.fullmatch(prev.get('url', '')) else None
        try:
            _save_dir(ctx, None)
        except Exception:
            pass
        return None


def _apply_directory_to_unit(ctx, directory):
    """Update: put the directory lines into the installed unit (or take them out). True when the
    unit changed (the caller restarts the service anyway)."""
    old = ctx['_read_priv'](UNIT_PATH)
    new = unit_with_directory_env(old, directory)
    if new is None or new == old:
        return False
    ctx['_write_priv'](UNIT_PATH, new, perm=0o644)
    _priv(ctx, ['systemctl', 'daemon-reload'])
    return True


def directory_remove(ctx, settings):
    """Uninstall: token file, then the Authentik token, account, group and role. Steps for the log."""
    steps = []
    _remove_token_file(ctx)
    steps.append('Directory connection token file deleted')
    try:
        req = _ak_requester(ctx, settings)
        if req:
            removed, left = remove_directory_account(req)
            if removed:
                steps.append(f'Directory connection removed from Authentik: {", ".join(removed)}')
            if left:
                steps.append(f'Directory connection: could not remove {", ".join(left)}')
    except Exception as e:
        _LOG.error('MeshRelay directory cleanup failed: %s', e)
        steps.append('Directory connection cleanup in Authentik skipped, see the console log')
    return steps


# ── dashboard single sign-on (OIDC client of Authentik) ──────────────────────

def oidc_urls(ctx, settings):
    """(issuer, callback) for dashboard sign-on, or ('', '') without a domain. Both are public
    https names: the issuer must equal the `iss` Authentik puts in the tokens, which it builds
    from the name the browser used, and the callback is where the browser comes back to."""
    if not ((settings.get('fqdn') or '').strip() and ctx.get('_get_service_domain') and ctx.get('_pub_hostport')):
        return '', ''
    ak = ctx['_pub_hostport'](ctx['_get_service_domain'](settings, 'authentik'))
    mr = ctx['_pub_hostport'](ctx['_get_service_domain'](settings, 'meshrelay'))
    issuer = f'https://{ak}/application/o/{OIDC_SLUG}/' if ak else ''
    redirect = f'https://{mr}{OIDC_CALLBACK}' if mr else ''
    if not (_OIDC_ISSUER_RE.fullmatch(issuer) and _OIDC_REDIRECT_RE.fullmatch(redirect)):
        return '', ''
    return issuer, redirect


def _save_oidc(ctx, value):
    s = ctx['load_settings']()
    if value:
        s[OIDC_KEY] = value
    else:
        s.pop(OIDC_KEY, None)
    ctx['save_settings'](s)


def oidc_setup(ctx, plog, tag):
    """Set up (idempotently) dashboard sign-on for MeshRelay `tag`. Returns {'issuer', 'client_id',
    'redirect'} for the unit, or None (the dashboard keeps its password login). Never raises:
    Deploy and Update go on without it."""
    s = ctx['load_settings']()
    try:
        if s.get(OIDC_AUTO_KEY) is False:
            plog(f"  Dashboard sign-on: switched off in settings ({OIDC_AUTO_KEY}), skipped")
            _remove_token_file(ctx, OIDC_SECRET_PATH)
            _save_oidc(ctx, None)
            return None
        if not directory_version_ok(s, tag):
            plog(f"  Dashboard sign-on: needs MeshRelay {DIR_MIN_VERSION} or later "
                 f"(this is {tag or 'an unknown version'}), skipped")
            _remove_token_file(ctx, OIDC_SECRET_PATH)
            _save_oidc(ctx, None)
            return None
        req = _ak_requester(ctx, s)
        if not req:
            plog("  Dashboard sign-on: no Authentik on this box, skipped")
            _remove_token_file(ctx, OIDC_SECRET_PATH)
            _save_oidc(ctx, None)
            return None
        issuer, redirect = oidc_urls(ctx, s)
        if not issuer:
            plog("  Dashboard sign-on: needs a domain (Authentik's public https name), skipped")
            _remove_token_file(ctx, OIDC_SECRET_PATH)
            _save_oidc(ctx, None)
            return None
        got = ensure_oidc_app(req, redirect)
        if _token_file_holds(ctx, got['secret'], OIDC_SECRET_PATH):
            plog(f"✓ Dashboard sign-on: Authentik application {OIDC_SLUG}, secret file unchanged")
        else:
            _write_token_file(ctx, got['secret'], OIDC_SECRET_PATH)
            if _token_file_state(ctx, OIDC_SECRET_PATH) != f'regular file {RUN_USER} 600':
                raise RuntimeError('the secret file is not a 600 file owned by ptt after the write')
            plog(f"✓ Dashboard sign-on: Authentik application {OIDC_SLUG}, secret file written")
        oidc = {'issuer': issuer, 'client_id': got['client_id'], 'redirect': redirect}
        del got
        _save_oidc(ctx, oidc)
        plog(f"  Members of '{OIDC_SUPER_ADMIN_GROUPS}' sign in to the dashboard as super admin (Sign in with SSO)")
        return oidc
    except Exception as e:
        _LOG.error('MeshRelay dashboard sign-on failed: %s', e)
        plog(f"⚠ Dashboard sign-on not set up: {str(e)[:160]}")
        prev = s.get(OIDC_KEY)
        try:
            kept = bool(prev) and _token_file_state(ctx, OIDC_SECRET_PATH) == f'regular file {RUN_USER} 600'
            if kept:
                oidc_env_lines(prev)            # raises when the saved values are not safe
        except Exception:
            kept = False
        if kept:
            plog("  the sign-on from the last deploy stays in place")
            return {k: prev.get(k, '') for k in ('issuer', 'client_id', 'redirect')}
        try:
            _save_oidc(ctx, None)
        except Exception:
            pass
        return None


def _apply_oidc_to_unit(ctx, oidc):
    """Update: put the sign-on lines into the installed unit (or take them out). True when the unit
    changed (the caller restarts the service anyway)."""
    old = ctx['_read_priv'](UNIT_PATH)
    new = unit_with_oidc_env(old, oidc)
    if new is None or new == old:
        return False
    ctx['_write_priv'](UNIT_PATH, new, perm=0o644)
    _priv(ctx, ['systemctl', 'daemon-reload'])
    return True


def oidc_remove(ctx, settings):
    """Uninstall: the secret file, then the Authentik application and provider. Steps for the log."""
    steps = []
    _remove_token_file(ctx, OIDC_SECRET_PATH)
    steps.append('Dashboard sign-on secret file deleted')
    try:
        req = _ak_requester(ctx, settings)
        if req:
            removed, left = remove_oidc_app(req)
            if removed:
                steps.append(f'Dashboard sign-on removed from Authentik: {", ".join(removed)}')
            if left:
                steps.append(f'Dashboard sign-on: could not remove {", ".join(left)}')
    except Exception as e:
        _LOG.error('MeshRelay sign-on cleanup failed: %s', e)
        steps.append('Dashboard sign-on cleanup in Authentik skipped, see the console log')
    return steps


# ── deploy / update / rollback / uninstall ───────────────────────────────────

def deploy_validate(data):
    return {}, None


def _token(ctx):
    return ((ctx['load_settings']() or {}).get('meshrelay_github_token') or '').strip()


def _stage_release(ctx, plog, arch, rel=None):
    """Download and verify the release's files (the pinned one unless a release is named) into a
    private temp folder. Returns (dir, bin, web_root)."""
    rel = rel or RELEASE
    tag = rel['tag']
    name, want = rel['assets'][arch]
    wname, wwant = rel['web']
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


def _is_plain_file(ctx, path):
    """True for a plain file and False for anything else, without following a link; None when
    `stat` cannot look (no such path). Reads the raw mode: `%F` words follow the box's language."""
    r = _priv(ctx, ['stat', '-c', '%f', path], check=False)
    try:
        return stat.S_ISREG(int((r.stdout or '').strip(), 16))
    except ValueError:
        return None


def _fix_perms(ctx, plog=None):
    """Root changes owner and mode inside the `ptt` folder. The service must be stopped first
    (a live `ptt` process could swap a file for a link while root works; Security, ops #980).
    `-h` keeps chown off a link's target; `chmod` has no such switch, so it gets plain files only."""
    _priv(ctx, ['chown', '-h', '-R', f'{RUN_USER}:{RUN_USER}', DATA_DIR])
    _priv(ctx, ['chmod', '700', DATA_DIR])
    # data files hold users, TAK client keys and recordings: owner only
    for f in (CONFIG_PATH, 'users.json', 'web_admins.json', 'agencies.json', 'mutual_aid.json',
              'guest_events.json', 'tak_connections.json', 'adhoc_groups.json'):
        path = os.path.join(DATA_DIR, f)
        plain = _is_plain_file(ctx, path)
        if plain:
            _priv(ctx, ['chmod', '600', path], check=False)
        elif plain is False and plog:
            plog(f"⚠ {os.path.basename(path)} is not a plain file: its mode was not changed")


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
        have, want = installed_version(ctx), RELEASE['tag']
        if _newer_than(have, want):
            plog("✗ " + DEPLOY_NEWER_REPLY.format(have=have, want=want))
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
            if _is_plain_file(ctx, CONFIG_PATH) is False:
                raise RuntimeError('config.json is not a plain file: not writing it')
            ctx['_write_priv'](CONFIG_PATH, seed_config_text(), perm=0o600)
            plog("✓ config.json seeded (login required for every phone)")
        _fix_perms(ctx, plog)
        _link_web(ctx)
        prob = config_problem(read_config(ctx))
        if prob:
            raise RuntimeError(prob)
        plog("📡 Step 4/7 — Service")
        directory = directory_setup(ctx, plog, RELEASE['tag'])
        oidc = oidc_setup(ctx, plog, RELEASE['tag'])
        fresh_unit = unit_text(_selinux_enforcing(),
                               transcribe_env=not config_sets_transcribe_dir(read_config(ctx)),
                               directory=directory, oidc=oidc)
        ctx['_write_priv'](UNIT_PATH, unit_for_deploy(ctx, fresh_unit, RELEASE['tag'], plog), perm=0o644)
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
            _reassert_access(ctx, plog)     # after it: a Hardened box's engine mode decides the bindings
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


def _snapshot_data(ctx, plog, dest=None, saved='Account files saved for a rollback'):
    """Copy the account files next to the binary backup (root-only). The service is stopped.
    `ptt` owns the data folder and can leave a link there, so a file that is not a plain file is
    refused (root never copies through a link, Security review, ops #1737). A file that does not
    exist yet (a fresh install with no accounts) is skipped; any other failure stops the update
    before anything is replaced."""
    dest = dest or DATA_BACKUP
    _priv(ctx, ['mkdir', '-p', dest])
    _priv(ctx, ['chmod', '700', dest])
    kept = []
    for name in DATA_BACKUP_FILES:
        src, dst = f'{DATA_DIR}/{name}', f'{dest}/{name}'
        kind = _file_kind(ctx, src)
        if not kind:
            continue
        if kind not in ('regular file', 'regular empty file'):
            raise RuntimeError(f'{name} is a {kind}, not a plain file: not backing it up')
        _priv(ctx, ['cp', '-P', src, dst])
        _priv(ctx, ['chmod', '600', dst])
        kept.append(name)
    plog("💾 %s: %s" % (saved, ', '.join(kept) if kept else 'none yet'))


def _keep_current_data(ctx, plog):
    """Copy the account files as they are now, before a Rollback replaces them: one folder per
    Rollback, so a second one does not overwrite the first. Not inside BACKUP_DIR, which the next
    Update removes. The service is stopped."""
    dest = f"{BEFORE_ROLLBACK}/{_clock.strftime('%Y%m%d-%H%M%S', _clock.gmtime())}"
    _priv(ctx, ['mkdir', '-p', BEFORE_ROLLBACK])
    _priv(ctx, ['chmod', '700', BEFORE_ROLLBACK])
    _snapshot_data(ctx, plog, dest, f'Current account files kept in {dest}')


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


# v4.15.1 ships a new transcription program (1.2). The server does not replace the old one when
# it updates: a super admin presses Change model on the Transcription page once (ops #1864).
TRANSCRIBE_REFRESH_TAG = 'v4.15.1'
TRANSCRIBE_REFRESH_NOTE = ('ℹ If this server uses Transcription: a super admin presses Change model once on '
                           'the MeshRelay Transcription page. That installs the new transcription program '
                           '(1.2). Until then transcripts keep the old behaviour.')


def transcribe_refresh_needed(old, new):
    """True when an update from `old` to `new` crosses v4.15.1, the release that changed the
    transcription program. False when either tag cannot be compared (a first install has no `old`)."""
    return _newer_than(TRANSCRIBE_REFRESH_TAG, old) and not _newer_than(TRANSCRIBE_REFRESH_TAG, new)


def _refresh_caddy(ctx, plog):
    """After an Update or a Rollback: write the Caddyfile again, because the site block depends on
    the installed version (enroll_page_ok, setup_page_ok, handset_upload_ok,
    guest_page_ok, which also needs the administrator's setting). Never fails the caller."""
    try:
        gen, reload_ = (ctx or {}).get('generate_caddyfile'), (ctx or {}).get('_caddy_reload')
        if not (gen and reload_):
            return
        gen(ctx['load_settings']())
        reload_(plog)
    except Exception as e:
        _LOG.error('MeshRelay Caddy refresh after an update or rollback failed: %s', e, exc_info=True)
        plog("⚠ Caddy could not be refreshed, see the console log")


def update(ctx, plog=None, release=None):
    """Install the pinned release over the running one: back up binary and web, swap,
    restart, check health, and put the backup back if the check fails. The data folder
    (config, users, recordings) is never touched, so auth_enabled stays as it was.

    `release` (ops #1739) names ONE other release for the not-vetted install: the same steps and
    the same SHA-256 check, with values from release_from_github(). A normal Update never moves a
    box that is newer than the pin back to it."""
    plog = plog or _plog
    rel = release or RELEASE
    stage = None
    swapped = False
    stopped = False
    try:
        arch = ctx['_host_arch']()
        prob = pin_problem(rel, arch=arch)
        if prob:
            return {'success': False, 'error': prob}
        if installed_version(ctx) == rel['tag']:
            return {'success': True, 'message': 'already on the pinned version'}
        if release is None and _newer_than(installed_version(ctx), rel['tag']):
            return {'success': False,
                    'error': NEWER_THAN_VETTED_REPLY.format(have=installed_version(ctx), want=rel['tag'])}
        stage, binpath, web_root = _stage_release(ctx, plog, arch, rel)
        old = installed_version(ctx) or UNKNOWN_TAG
        # Stop first: root reads the web files out of the `ptt` folder for the backup, and a
        # live `ptt` process could swap one for a link meanwhile (Security, ops #980).
        _priv(ctx, ['systemctl', 'stop', UNIT])
        stopped = True
        plog("💾 Backing up the current binary and web files")
        _priv(ctx, ['rm', '-rf', BACKUP_DIR])
        # `previous` names the version the backup holds, from here on the one that runs now. When
        # this update fails, rollback() writes it down as the running version.
        s = ctx['load_settings']()
        s['meshrelay'] = dict(s.get('meshrelay') or {}, previous=old)
        ctx['save_settings'](s)
        _priv(ctx, ['mkdir', '-p', BACKUP_DIR])
        _priv(ctx, ['cp', BIN_PATH, BACKUP_DIR + '/ptt-server'])
        _install_tree(ctx, WEB_DIR, BACKUP_DIR + '/web')
        _snapshot_data(ctx, plog)
        swapped = True
        _priv(ctx, ['cp', binpath, BIN_PATH])
        _priv(ctx, ['chmod', '755', BIN_PATH])
        _priv(ctx, ['rm', '-rf', WEB_DIR])
        _install_tree(ctx, web_root, WEB_DIR)
        try:
            _apply_directory_to_unit(ctx, directory_setup(ctx, plog, rel['tag']))
        except Exception as e:
            # the directory sync is optional: the update goes on with the unit as it was
            _LOG.error('MeshRelay directory lines not written to the unit: %s', e)
            plog("⚠ Directory connection not written to the service, see the console log")
        try:
            _apply_oidc_to_unit(ctx, oidc_setup(ctx, plog, rel['tag']))
        except Exception as e:
            # sign-on is optional: the dashboard keeps its password login
            _LOG.error('MeshRelay sign-on lines not written to the unit: %s', e)
            plog("⚠ Dashboard sign-on not written to the service, see the console log")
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
        s['meshrelay'] = {'tag': rel['tag'], 'arch': arch, 'sha256': rel['assets'][arch][1],
                          'previous': old}
        ctx['save_settings'](s)
        if release is None:
            _audit(ctx, 'meshrelay_update', 'from=%s to=%s' % (old, rel['tag']))
        else:
            # Who, from, to, and that it was not vetted: the trail an operator can show later.
            _audit(ctx, 'meshrelay_install_unvetted',
                   'from=%s to=%s NOT VETTED (vetted %s)' % (old, rel['tag'], RELEASE.get('tag') or '?'))
        plog(f"✅ MeshRelay updated to {rel['tag']}")
        if transcribe_refresh_needed(old, rel['tag']):
            plog(TRANSCRIBE_REFRESH_NOTE)
        _rearm_jail(ctx, plog)
        _refresh_caddy(ctx, plog)
        _reassert_access(ctx, plog)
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


def saved_copy(settings):
    """What Roll back puts back, for the card and the question asked before it. None: nothing saved."""
    if not _have_backup():
        return None
    accounts = os.path.isdir(DATA_BACKUP)     # root-only folder: its date is readable, its files are not
    try:
        at = os.path.getmtime(DATA_BACKUP if accounts else BACKUP_DIR + '/ptt-server')
    except OSError:
        return None                           # an Update is replacing the copy right now
    days = max(0, int((_clock.time() - at) // 86400))
    tag = (settings.get('meshrelay') or {}).get('previous') or ''
    return {'epoch': int(at), 'accounts': accounts, 'tag': '' if tag == UNKNOWN_TAG else tag,
            'utc': _clock.strftime('%Y-%m-%d %H:%M UTC', _clock.gmtime(at)),
            'age': 'less than 1 day old' if not days else '1 day old' if days == 1 else f'{days} days old'}


def rollback(ctx, plog=None, keep_current=False):
    """Put the backed-up binary, web files and account files back and restart. config.json is
    never touched. keep_current (a person asked for the Rollback): first copy the account files
    as they are now. The rollback after a failed update does not need it, that update just saved them."""
    plog = plog or _plog
    if not _have_backup():
        raise NoBackup('no backup to roll back to')
    _stop_service(ctx)
    if keep_current:
        try:
            _keep_current_data(ctx, plog)
        except Exception as e:
            _priv(ctx, ['systemctl', 'start', UNIT], check=False)
            raise CurrentNotKept(str(e)) from e
    _priv(ctx, ['cp', BACKUP_DIR + '/ptt-server', BIN_PATH])
    _priv(ctx, ['chmod', '755', BIN_PATH])
    if _have_web_backup():
        _priv(ctx, ['rm', '-rf', WEB_DIR])
        _install_tree(ctx, BACKUP_DIR + '/web', WEB_DIR)
    s = ctx['load_settings']()
    rec = s.get('meshrelay') or {}
    # No `previous`: nothing says which version the backup holds. The tag of the version we left
    # would be a guess that keeps the Caddy exceptions and the wide gate of a newer release open.
    held = rec.get('previous') or UNKNOWN_TAG
    if held != rec.get('tag'):
        # the recorded checksum belonged to the version we left. `previous` stays: the backup still
        # holds that version, for a second Rollback or one after a Deploy.
        s['meshrelay'] = {'tag': held, 'arch': rec.get('arch', ''), 'previous': held}
        ctx['save_settings'](s)
    _restore_data(ctx, plog)
    _priv(ctx, ['systemctl', 'start', UNIT])
    _audit(ctx, 'meshrelay_rollback', 'tag=%s' % held)
    plog("↩ Rolled back to the previous version")
    if held == UNKNOWN_TAG:
        plog("  ⚠ Its version is not on record: the dashboard is limited to administrators and MeshRelay's "
             "role groups, and the phone setup pages are closed, until the next Update or Deploy")
    _refresh_caddy(ctx, plog)
    _reassert_access(ctx, plog)     # who the gate admits depends on the version, too


def uninstall(ctx, job, params):
    steps = []
    _stop_service(ctx)
    _priv(ctx, ['systemctl', 'disable', UNIT], check=False)
    _priv(ctx, ['rm', '-f', UNIT_PATH], check=False)
    _priv(ctx, ['systemctl', 'daemon-reload'], check=False)
    steps.append('Service stopped and removed')
    ctx['_fw_remove'](PTT_PORT, 'udp')
    steps.append(f'UDP {PTT_PORT} closed')
    s = ctx['load_settings']()
    steps += directory_remove(ctx, s)
    steps += oidc_remove(ctx, s)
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
    s.pop(DIR_KEY, None)
    s.pop(OIDC_KEY, None)
    s.pop(GUEST_KEY, None)              # a new install starts with the guest page closed
    had_cloudtak = cloudtak_on(s)
    s.pop(CLOUDTAK_KEY, None)           # and with CloudTAK not allowed to show the console
    drop_first_password(s)
    ctx['save_settings'](s)
    if had_cloudtak:
        try:
            ctx['cloudtak_csp_apply'](_plog)     # CloudTAK stops listing the address of a server that is gone
            steps.append('CloudTAK no longer lists the MeshRelay address')
        except Exception as e:
            _LOG.error('MeshRelay uninstall: CloudTAK not updated: %s', e, exc_info=True)
            steps.append('CloudTAK still lists the MeshRelay address until the next console start')
    ctx['generate_caddyfile'](s)        # the vhost goes: the module no longer detects as installed
    ctx['_caddy_reload']()
    steps.append('Caddy subdomain removed')
    ctx['_deregister_authentik_proxy_app'](s, 'meshrelay', 'MeshRelay Proxy')
    steps.append('Authentik proxy app deregistered')
    steps += access_remove(ctx, s)
    ctx['_f2b_disarm_meshrelay_jail']()
    steps.append('Phone-login jail removed')
    _audit(ctx, 'meshrelay_uninstall', 'keep_data=%s' % bool((params or {}).get('keep_data')))
    return {'success': True, 'steps': steps}


def register(ctx):
    from flask import jsonify, request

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
            rollback(ctx, keep_current=True)
            return jsonify({'success': True})
        except NoBackup:
            return jsonify({'success': False, 'error': NO_BACKUP_REPLY}), 500
        except CurrentNotKept as e:
            _LOG.error('MeshRelay rollback did not run, current account files not copied: %s', e, exc_info=True)
            return jsonify({'success': False, 'error': NOT_KEPT_REPLY}), 500
        except Exception as e:
            _LOG.error('MeshRelay rollback failed: %s', e, exc_info=True)
            return jsonify({'success': False, 'error': ROLLBACK_FAILED_REPLY}), 500
        finally:
            _BUSY.release()

    def install_unvetted_view():
        """Install Ryan's newest release before takwerx has tested it (ops #1739). Admin password,
        the one tag GitHub calls the newest right now (re-read here, never a value the page sends),
        newer than Vetted, and refused unless two published checksums agree."""
        data = request.get_json(silent=True) or {}
        err = _check_admin_password(ctx, data)
        if err:
            return jsonify({'success': False, 'error': err}), 403
        refused = _busy()
        if refused:
            return refused
        try:
            installed = installed_version(ctx)
            if not installed:
                return jsonify({'success': False, 'error': 'MeshRelay is not installed here, or the console has '
                                'no record of its version. Use Install.'}), 409
            avail = available_release(fresh=True) or ''
            ok, why = _tpv.may_install_unvetted(str(data.get('tag') or ''), avail, RELEASE.get('tag'),
                                                installed, product='MeshRelay')
            if not ok:
                return jsonify({'success': False, 'error': why}), 409
            rel, why = release_from_github(avail, ctx['_host_arch'](), _token(ctx))
            if not rel:
                return jsonify({'success': False, 'error': why}), 409
            r = update(ctx, release=rel)
        finally:
            _BUSY.release()
        return jsonify(r), (200 if r.get('success') else 500)

    def forget_password_view():
        s = ctx['load_settings']()
        drop_first_password(s)
        ctx['save_settings'](s)
        return jsonify({'success': True})

    def guest_page_view():
        """The web guest switch on the MeshRelay page: {"on": true} or {"on": false}, nothing else."""
        data = request.get_json(silent=True)
        on = data.get('on') if isinstance(data, dict) else None
        if not isinstance(on, bool):
            return jsonify({'success': False, 'error': 'Send on: true or false'}), 400
        refused = _busy()
        if refused:
            return refused
        try:
            if not detect(ctx)['installed']:
                return jsonify({'success': False, 'error': 'MeshRelay is not installed here'}), 409
            if on and not guest_version_ok(installed_version(ctx)):
                return jsonify({'success': False, 'on': guest_page_on(ctx['load_settings']()),
                                'error': guest_page_state({}, installed_version(ctx))['line']}), 409
            ok, why = set_guest_page(ctx, on)
            now = guest_page_on(ctx['load_settings']())
            if ok:
                return jsonify({'success': True, 'on': now})
            return jsonify({'success': False, 'on': now, 'error': why}), 500
        except Exception as e:
            _LOG.error('MeshRelay web guest setting failed: %s', e, exc_info=True)
            return jsonify({'success': False, 'error': GUEST_FAILED_REPLY}), 500
        finally:
            _BUSY.release()

    def cloudtak_view():
        """The "Show MeshRelay inside CloudTAK" switch: {"on": true} or {"on": false}, nothing else."""
        data = request.get_json(silent=True)
        on = data.get('on') if isinstance(data, dict) else None
        if not isinstance(on, bool):
            return jsonify({'success': False, 'error': 'Send on: true or false'}), 400
        refused = _busy()
        if refused:
            return refused
        try:
            if not detect(ctx)['installed']:
                return jsonify({'success': False, 'error': 'MeshRelay is not installed here'}), 409
            ok, why, kind = set_cloudtak(ctx, on)
            now = cloudtak_on(ctx['load_settings']())
            if ok:
                return jsonify({'success': True, 'on': now})
            return jsonify({'success': False, 'on': now, 'error': why}), (409 if kind == 'refused' else 500)
        except Exception as e:
            _LOG.error('MeshRelay CloudTAK setting failed: %s', e, exc_info=True)
            return jsonify({'success': False, 'error': CLOUDTAK_FAILED_REPLY}), 500
        finally:
            _BUSY.release()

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
        'icon_url': '/static/logos/meshrelay-logo.png',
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
            {'url': '/api/meshrelay/install-unvetted', 'methods': ['POST'],
             'endpoint': 'meshrelay_install_unvetted', 'view': install_unvetted_view},
            {'url': '/api/meshrelay/rollback', 'methods': ['POST'],
             'endpoint': 'meshrelay_rollback', 'view': rollback_view},
            {'url': '/api/meshrelay/forget-password', 'methods': ['POST'],
             'endpoint': 'meshrelay_forget_password', 'view': forget_password_view},
            {'url': '/api/meshrelay/guest-page', 'methods': ['POST'],
             'endpoint': 'meshrelay_guest_page', 'view': guest_page_view},
            {'url': '/api/meshrelay/cloudtak', 'methods': ['POST'],
             'endpoint': 'meshrelay_cloudtak', 'view': cloudtak_view},
            {'url': '/api/meshrelay/status', 'methods': ['GET'],
             'endpoint': 'meshrelay_status', 'view': status_view},
        ],
        'requires_modules': ['authentik'],    # the dashboard is published only behind Authentik
        'ports': [f'{PTT_PORT}/udp'],   # the web port listens on 127.0.0.1 only (web_bind) + firewall deny rule
        'service_units': [UNIT],
        'settings_keys': ['meshrelay', 'meshrelay_github_token', FIRST_PW_KEY, FIRST_PW_AT_KEY,
                          DIR_KEY, DIR_ANY_VERSION_KEY, ACCESS_AUTO_KEY, GUEST_KEY, CLOUDTAK_KEY,
                          OIDC_KEY, OIDC_AUTO_KEY],
    })
