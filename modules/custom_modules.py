# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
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
"""Custom modules from a private GitHub repository (Marketplace → "Custom modules").

How a module runs (version 1):

- Each module gets its own system user, `infratak-mod-<id>`: no login shell, no other group,
  and it cannot read the console's files. Its folder is `/opt/infratak-mod-<id>/` (infra-TAK
  picks it; the module cannot). Inside: `src/` (the repository at the pinned commit, plus what
  install.sh builds there) and `data/` (kept across updates). Both belong to the module user.
- install.sh runs AS THAT USER, never as root, in a sandbox (systemd transient unit). It
  brings its own files: a venv, binaries. No system packages in version 1.
- The repository lists what it needs in `infratak-module.json` (required): ONE systemd
  service (a command inside its folder), ONE port above 1024 on 127.0.0.1, and ONE Caddy
  route (a subdomain). infra-TAK writes the unit and the Caddy block itself from those
  fields; the module never sends unit text or Caddy text. Caddy is the only way in, behind
  a login.
- The clone is pinned to a commit. The operator sees the commit before install and again
  before every update, and exactly that commit is installed.
- The GitHub token stays in the console. It reaches GitHub in an HTTP header and git through
  the environment, and the module gets `git archive` output: no .git, no credentials. It is
  saved only when the operator ticks "Remember the token" (off by default).

The root steps are small broker jobs (broker op `custom_module`): create_user, install
(unpack + run install.sh as the module user), write_unit, service, remove. The Caddy route
is part of the console's generated Caddyfile (`caddy_lines`).

    {
      "manifest_version": 1,
      "id": "demo",                                  folder, user and default subdomain
      "name": "Demo board",                          shown on the card
      "description": "What it does",                shown on the card
      "install": "install.sh",                       run as the module user from src/
      "install_args": ["--quiet"],
      "service": {
        "exec": ["venv/bin/python", "server.py", "--port", "{port}"],   inside src/
        "env": {"LOG_LEVEL": "info"}
      },
      "port": 8790,                                  1025-65535, bound to 127.0.0.1
      "route": {"subdomain": "demo"},                https://demo.<fqdn>, behind a login
      "network": {"private_lan": false}              optional; metadata is always blocked
    }

Pure helpers only (no import from app.py, no Flask). broker/takwerx_broker.py repeats the
checks that matter to root (a test keeps the two in step).
"""

import base64
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

MANIFEST_NAME = 'infratak-module.json'
MANIFEST_VERSION = 1
REGISTRY_NAME = 'custom_modules.json'          # in CONFIG_DIR, 0600: what is installed
TOKENS_NAME = 'custom_module_tokens.json'      # in CONFIG_DIR, 0600: tokens the operator chose to keep
LOGINS_NAME = 'custom_module_logins.json'      # in CONFIG_DIR, 0600: Caddy login per module
STATE_DIR_NAME = 'custom-modules'              # in CONFIG_DIR: <id>/src.tar, the download
TAR_NAME = 'src.tar'

USER_PREFIX = 'infratak-mod-'
MODULE_ROOT = '/opt'
LOG_DIR = '/var/log'
LOGIN_USER = 'admin'

# Every pattern ends in \Z, not $ ($ also matches before a final newline, and "demo\n" would
# reach the Caddyfile), and every check uses fullmatch, so either one alone is enough.
ID_RE = re.compile(r'^[a-z0-9][a-z0-9-]{0,18}\Z')      # infratak-mod-<id> fits useradd's 32
COMMIT_RE = re.compile(r'^[0-9a-f]{40}\Z')
_REPO_URL_RE = re.compile(
    r'^https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?\Z')
_REF_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}\Z')
_TOKEN_RE = re.compile(r'^[A-Za-z0-9_]{20,255}\Z')
REL_PATH_RE = re.compile(r'^[A-Za-z0-9._][A-Za-z0-9._/-]{0,199}\Z')
# Words for a command line, a unit's ExecStart= or Environment=: no space, quote, `%`
# (systemd specifier), `$` (variable), `;` or backslash, so nothing needs quoting.
ARG_RE = re.compile(r'^[A-Za-z0-9@+=:,./_-]{1,200}\Z')
ENV_KEY_RE = re.compile(r'^[A-Z][A-Z0-9_]{0,63}\Z')
ENV_VALUE_RE = re.compile(r'^[A-Za-z0-9@+=:,./_-]{0,200}\Z')
# The site address written into the Caddyfile: checked again there, whatever the registry says.
HOST_RE = re.compile(r'^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z')
SUBDOMAIN_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?\Z')
PORT_MIN, PORT_MAX = 1025, 65535
PORT_PLACEHOLDER = '{port}'
# Environment names a module may not set: infra-TAK's own and the loader's.
ENV_DENY_PREFIXES = ('INFRATAK_', 'LD_', 'SYSTEMD_')
ENV_DENY = frozenset({'HOME', 'USER', 'LOGNAME', 'SHELL', 'PATH', 'NOTIFY_SOCKET'})
MAX_ARGS, MAX_ENV = 30, 30
# Outbound addresses a module never reaches: the cloud metadata service (instance
# credentials on a VPS) and the rest of link-local. Always. The private LAN ranges too,
# unless the manifest asks for them (`network.private_lan`), which the operator sees first.
# The DNS servers in /etc/resolv.conf stay reachable (the broker allows them by address),
# unless one is a metadata host (METADATA_HOSTS): those stay closed even for DNS.
METADATA_HOSTS = ('169.254.169.254', 'fd00:ec2::254', '168.63.129.16', '100.100.100.200')
METADATA_DENY = ('169.254.0.0/16', 'fe80::/10', 'fd00:ec2::254/128', '168.63.129.16/32',
                 '100.100.100.200/32')
LAN_DENY = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7')
_TOKEN_SHAPES = re.compile(r'(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})')
MAX_LOG_TAIL = 64 * 1024
MAX_MANIFEST = 16 * 1024


class CustomModuleError(ValueError):
    """A refusal the operator can act on; the message goes to the page as is."""


# ── Names and paths infra-TAK picks ───────────────────────────────────────────

def user_for(mod_id):
    return USER_PREFIX + mod_id


def module_dir(mod_id):
    return f'{MODULE_ROOT}/{USER_PREFIX}{mod_id}'


def unit_for(mod_id):
    return f'{USER_PREFIX}{mod_id}.service'


def log_for(mod_id):
    return f'{LOG_DIR}/{USER_PREFIX}{mod_id}.log'


# ── Input checks ──────────────────────────────────────────────────────────────

def parse_repo_url(url):
    """(owner, repo, canonical https URL) for a github.com repository URL, or raise.
    Only https://github.com/<owner>/<repo>[.git]: no credentials in the URL, no other
    host, no path past the repo name."""
    url = (url or '').strip() if isinstance(url, str) else ''
    if '@' in url:
        raise CustomModuleError('Put the token in the token box, not in the URL.')
    m = _REPO_URL_RE.fullmatch(url)
    if not m:
        raise CustomModuleError('Enter the repository as https://github.com/<owner>/<repo>.')
    owner, repo = m.group(1), m.group(2)
    if repo in ('.', '..') or repo.endswith('.git'):
        raise CustomModuleError('That is not a repository name.')
    return owner, repo, f'https://github.com/{owner}/{repo}.git'


def check_ref(ref):
    """'' (the default branch) or a branch/tag name git accepts and cannot read as an option."""
    ref = (ref or '').strip() if isinstance(ref, str) else ''
    if not ref:
        return ''
    if not _REF_RE.fullmatch(ref) or '..' in ref or ref.endswith(('/', '.lock', '.')) or '//' in ref:
        raise CustomModuleError('That branch or tag name is not valid.')
    return ref


def check_token(token):
    """A GitHub token: classic (ghp_…), fine-grained (github_pat_…) or another gh?_ kind."""
    token = (token or '').strip() if isinstance(token, str) else ''
    if not _TOKEN_RE.fullmatch(token):
        raise CustomModuleError('That does not look like a GitHub token (ghp_… or github_pat_…).')
    return token


def check_commit(commit):
    commit = (commit or '').strip().lower() if isinstance(commit, str) else ''
    if not COMMIT_RE.fullmatch(commit):
        raise CustomModuleError('Check the repository first: the install needs the full commit id it showed.')
    return commit


def check_id(mod_id):
    if not isinstance(mod_id, str) or not ID_RE.fullmatch(mod_id):
        raise CustomModuleError(f'{MANIFEST_NAME}: "id" must be 1-19 characters of a-z, 0-9 and -, '
                                'starting with a letter or digit.')
    return mod_id


def _rel_path(v, key):
    if not isinstance(v, str) or not REL_PATH_RE.fullmatch(v) or v.startswith('/') \
            or '..' in v.split('/') or '//' in v:
        raise CustomModuleError(f'{MANIFEST_NAME}: "{key}" must be a path inside the repository.')
    return v


def fill_port(word, port):
    return word.replace(PORT_PLACEHOLDER, str(port))


def check_manifest(raw):
    """Validate infratak-module.json (already parsed) and return the clean manifest.
    Every value is checked against a tight pattern: root writes a unit from these fields,
    and nothing in them may need quoting there."""
    if not isinstance(raw, dict):
        raise CustomModuleError(f'The repository needs an {MANIFEST_NAME} (a JSON object) at its top.')
    known = {'manifest_version', 'id', 'name', 'description', 'install', 'install_args',
             'service', 'port', 'route', 'network'}
    extra = sorted(set(raw) - known)
    if extra:
        raise CustomModuleError(f'{MANIFEST_NAME}: unknown field(s) {", ".join(extra)[:200]}. '
                                'Version 1 has no system packages, raw unit text or raw Caddy text.')
    if raw.get('manifest_version') != MANIFEST_VERSION:
        raise CustomModuleError(f'{MANIFEST_NAME}: "manifest_version" must be {MANIFEST_VERSION}.')
    mod_id = check_id(raw.get('id'))
    name = raw.get('name', mod_id)
    desc = raw.get('description', '')
    if not isinstance(name, str) or not name.strip() or len(name) > 80:
        raise CustomModuleError(f'{MANIFEST_NAME}: "name" must be text, at most 80 characters.')
    if not isinstance(desc, str) or len(desc) > 300:
        raise CustomModuleError(f'{MANIFEST_NAME}: "description" must be text, at most 300 characters.')
    install = _rel_path(raw.get('install', 'install.sh'), 'install')
    args = raw.get('install_args', [])
    if not isinstance(args, list) or len(args) > MAX_ARGS or \
            not all(isinstance(a, str) and ARG_RE.fullmatch(a) for a in args):
        raise CustomModuleError(f'{MANIFEST_NAME}: "install_args" must be a list of plain words '
                                '(letters, digits and @+=:,./_-).')
    port = raw.get('port')
    if isinstance(port, bool) or not isinstance(port, int) or not PORT_MIN <= port <= PORT_MAX:
        raise CustomModuleError(f'{MANIFEST_NAME}: "port" must be a number from {PORT_MIN} to {PORT_MAX}. '
                                'The service listens on it on 127.0.0.1 only.')
    service = raw.get('service')
    if not isinstance(service, dict) or set(service) - {'exec', 'env'}:
        raise CustomModuleError(f'{MANIFEST_NAME}: "service" must be an object with "exec" '
                                '(and optionally "env").')
    exe = service.get('exec')
    if not isinstance(exe, list) or not 1 <= len(exe) <= MAX_ARGS or \
            not all(isinstance(w, str) for w in exe):
        raise CustomModuleError(f'{MANIFEST_NAME}: "service.exec" must be a list of words: a program '
                                'inside the repository folder, then its arguments.')
    _rel_path(exe[0], 'service.exec[0]')
    for w in exe[1:]:
        if not ARG_RE.fullmatch(fill_port(w, port)):
            raise CustomModuleError(f'{MANIFEST_NAME}: "service.exec" arguments must be plain words '
                                    '(letters, digits and @+=:,./_-, and {port}).')
    env = service.get('env', {})
    if not isinstance(env, dict) or len(env) > MAX_ENV:
        raise CustomModuleError(f'{MANIFEST_NAME}: "service.env" must be an object of at most {MAX_ENV} names.')
    for k, v in env.items():
        if not ENV_KEY_RE.fullmatch(k) or k in ENV_DENY or k.startswith(ENV_DENY_PREFIXES):
            raise CustomModuleError(f'{MANIFEST_NAME}: "service.env" may not set {k[:64]!r}.')
        if not isinstance(v, str) or not ENV_VALUE_RE.fullmatch(fill_port(v, port)):
            raise CustomModuleError(f'{MANIFEST_NAME}: "service.env" value of {k} must be a plain word.')
    route = raw.get('route', {})
    if not isinstance(route, dict) or set(route) - {'subdomain'}:
        raise CustomModuleError(f'{MANIFEST_NAME}: "route" must be {{"subdomain": "<name>"}}.')
    sub = route.get('subdomain', mod_id)
    if not isinstance(sub, str) or not SUBDOMAIN_RE.fullmatch(sub):
        raise CustomModuleError(f'{MANIFEST_NAME}: "route.subdomain" must be one DNS label (a-z, 0-9, -).')
    network = raw.get('network', {})
    if not isinstance(network, dict) or set(network) - {'private_lan'} or \
            not isinstance(network.get('private_lan', False), bool):
        raise CustomModuleError(f'{MANIFEST_NAME}: "network" must be {{"private_lan": true|false}}.')
    return {'id': mod_id, 'name': name.strip(), 'description': desc.strip(), 'install': install,
            'install_args': list(args), 'port': port,
            'exec': [fill_port(w, port) for w in exe],
            'env': {k: fill_port(v, port) for k, v in sorted(env.items())},
            'subdomain': sub, 'private_lan': network.get('private_lan', False)}


def parse_manifest_text(text):
    if text is None:
        raise CustomModuleError(f'The repository has no {MANIFEST_NAME} at its top. Version 1 needs one: '
                                'see the packaging guide.')
    if len(text) > MAX_MANIFEST:
        raise CustomModuleError(f'{MANIFEST_NAME} is larger than {MAX_MANIFEST // 1024} KB.')
    try:
        raw = json.loads(text)
    except Exception as e:
        raise CustomModuleError(f'{MANIFEST_NAME} is not valid JSON: {str(e)[:200]}')
    return check_manifest(raw)


def check_placement(manifest, taken_ports, taken_hosts, reserved_labels, fqdn, own_id=None,
                    own_port=None, own_host=None):
    """Port and host against what this box already uses. taken_*: {value: who}.
    The module being updated may keep its own port and host."""
    port = manifest['port']
    if port in taken_ports and port != own_port:
        raise CustomModuleError(f'Port {port} is already used by {taken_ports[port]}. '
                                f'Pick another port in {MANIFEST_NAME}.')
    sub = manifest['subdomain']
    if sub in reserved_labels:
        raise CustomModuleError(f'The subdomain "{sub}" belongs to an infra-TAK service. '
                                f'Pick another in {MANIFEST_NAME}.')
    host = host_for(sub, fqdn)
    if host and host in taken_hosts and host != own_host:
        raise CustomModuleError(f'{host} is already used by {taken_hosts[host]}.')
    return host


def host_for(subdomain, fqdn):
    fqdn = (fqdn or '').strip().lower().rstrip('.')
    return f'{subdomain}.{fqdn}' if fqdn and subdomain else ''


# ── Secrets ───────────────────────────────────────────────────────────────────

def auth_header(token):
    """The HTTP Authorization header git and the API both accept for any token kind."""
    return 'Basic ' + base64.b64encode(f'x-access-token:{token}'.encode()).decode()


def git_env(token, base_path='/usr/bin:/bin'):
    """Environment for a console-side git that talks to github.com with `token`.
    The token goes in through GIT_CONFIG_* (git >= 2.31): it is never on argv (ps), never
    written to a git config file, and git never prompts. No system or user git config is read."""
    env = {
        'PATH': base_path, 'LC_ALL': 'C', 'HOME': '/nonexistent',
        'GIT_TERMINAL_PROMPT': '0', 'GIT_ASKPASS': '/bin/false', 'SSH_ASKPASS': '/bin/false',
        'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
    }
    if token:
        env.update({'GIT_CONFIG_COUNT': '1',
                    'GIT_CONFIG_KEY_0': 'http.https://github.com/.extraheader',
                    'GIT_CONFIG_VALUE_0': 'Authorization: ' + auth_header(token)})
    return env


def redact(text, tokens=()):
    """Take every token (the ones given, and anything shaped like a GitHub token, and the
    Basic header that carries one) out of text bound for a page or a log."""
    text = str(text or '')
    for t in tokens:
        if t:
            text = text.replace(t, '***').replace(auth_header(t)[6:], '***')
    text = _TOKEN_SHAPES.sub('***', text)
    return re.sub(r'(?i)(authorization:\s*(?:basic|bearer|token)\s+)\S+', r'\1***', text)


def load_json(path, default):
    try:
        with open(path) as f:
            data = json.load(f)
        return data if isinstance(data, type(default)) else default
    except Exception:
        return default


def save_json_private(path, data):
    """Write JSON 0600, created 0600 before any byte goes in, replaced by rename."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f'{path}.tmp{os.getpid()}'
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(data, f, indent=1, sort_keys=True)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


# ── GitHub ────────────────────────────────────────────────────────────────────

def _github_get(path, token, accept='application/vnd.github+json', opener=None, timeout=20):
    req = urllib.request.Request(
        'https://api.github.com' + path,
        headers={'Authorization': 'Bearer ' + token, 'Accept': accept,
                 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'infra-TAK-console'})
    with (opener or urllib.request.urlopen)(req, timeout=timeout) as r:
        return r.read(MAX_MANIFEST * 64 + 1)


def _github_error(e, owner, repo, token, what='read'):
    if isinstance(e, urllib.error.HTTPError):
        if e.code == 401:
            return CustomModuleError('GitHub refused the token (expired, revoked or mistyped).')
        if e.code in (403, 404):
            return CustomModuleError(
                f'GitHub says the token cannot {what} {owner}/{repo}. Check the URL, the branch, and that '
                'the token has read access to this repository (fine-grained: Contents → Read; '
                'classic: the repo scope).')
        return CustomModuleError(f'GitHub answered HTTP {e.code}.')
    return CustomModuleError(f'Could not reach GitHub: {redact(e, [token])[:200]}')


def github_repo_info(owner, repo, token, opener=None, timeout=20):
    """GET /repos/<owner>/<repo> with the token: {'private', 'default_branch', 'full_name'}."""
    try:
        data = json.loads(_github_get(f'/repos/{owner}/{repo}', token, opener=opener,
                                      timeout=timeout).decode() or '{}')
    except Exception as e:
        raise _github_error(e, owner, repo, token)
    if not isinstance(data, dict) or not data.get('full_name'):
        raise CustomModuleError('GitHub sent an answer this console cannot read.')
    return {'private': bool(data.get('private')), 'default_branch': data.get('default_branch') or '',
            'full_name': data['full_name']}


def github_commit(owner, repo, ref, token, opener=None, timeout=20):
    """The commit a branch or tag points at now: {'sha', 'subject', 'date', 'author'}."""
    path = f'/repos/{owner}/{repo}/commits/{urllib.parse.quote(ref, safe="")}'
    try:
        data = json.loads(_github_get(path, token, opener=opener, timeout=timeout).decode() or '{}')
    except Exception as e:
        raise _github_error(e, owner, repo, token, what=f'find "{ref}" in')
    sha = (data.get('sha') or '').lower() if isinstance(data, dict) else ''
    if not COMMIT_RE.fullmatch(sha):
        raise CustomModuleError('GitHub sent an answer this console cannot read.')
    c = data.get('commit') or {}
    who = (c.get('author') or {})
    return {'sha': sha, 'subject': str(c.get('message') or '').split('\n', 1)[0][:200],
            'date': str(who.get('date') or '')[:40], 'author': str(who.get('name') or '')[:80]}


def github_manifest(owner, repo, sha, token, opener=None, timeout=20):
    """The text of infratak-module.json at `sha`, or None when the repository has none."""
    path = f'/repos/{owner}/{repo}/contents/{MANIFEST_NAME}?ref={sha}'
    try:
        raw = _github_get(path, token, accept='application/vnd.github.raw+json', opener=opener,
                          timeout=timeout)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise _github_error(e, owner, repo, token)
    except Exception as e:
        raise _github_error(e, owner, repo, token)
    if len(raw) > MAX_MANIFEST:
        raise CustomModuleError(f'{MANIFEST_NAME} is larger than {MAX_MANIFEST // 1024} KB.')
    return raw.decode('utf-8', 'replace')


def fetch_argvs(git, url, bare_dir, sha):
    """Download exactly one commit into a bare repository. `--` keeps the URL from being
    an option; hooks are off. GitHub serves a commit by its full id."""
    base = [git, '-c', 'core.hooksPath=' + os.devnull]
    return [base + ['init', '-q', '--bare', '--', bare_dir],
            base + ['-C', bare_dir, 'fetch', '-q', '--depth', '1', '--no-tags', '--', url, sha]]


def archive_argv(git, bare_dir, sha, out_tar):
    """The tree at `sha` as a tar: no .git, so no remote URL and no credentials."""
    return [git, '-c', 'core.hooksPath=' + os.devnull, '-C', bare_dir, 'archive',
            '--format=tar', '-o', out_tar, sha]


def show_argv(git, bare_dir, sha, path):
    return [git, '-C', bare_dir, 'show', f'{sha}:{path}']


# ── The edge (Caddy), built from fields only ──────────────────────────────────

# What `caddy hash-password` prints: bcrypt ($2a$…) or, on old Caddy, its base64 (same rule as
# Node-RED's edge login). Nothing in it can end a Caddyfile token.
LOGIN_HASH_RE = re.compile(r'^[A-Za-z0-9+/=$.\-_]{20,200}\Z')
STRIP_HEADERS = ('X-Authentik-Username', 'X-Authentik-Groups', 'X-Authentik-Email',
                 'X-Authentik-Name', 'X-Authentik-Uid', 'X-Authentik-Jwt', 'X-Infratak-Proxy-Auth')


# Cookies a module must never see. The console's session cookie is host-only (__Host-), so
# the browser does not send it to a module's subdomain. Authentik's cookies ARE scoped to
# .<fqdn> (AUTHENTIK_COOKIE_DOMAIN and every proxy provider's cookie_domain: single sign-on
# across the sites), so the browser sends them to every subdomain, a module's too: they are
# cut out of the Cookie header here. Only those names: a plain `session` is the module's own
# (Flask's login cookie is called that). Go regexp (RE2), written without backslashes so the
# Caddyfile needs no escapes. COOKIE_LEAD_RE then drops the "; " left in front when the first
# cookie was cut.
COOKIE_STRIP_RE = '(^|;[ ]*)(authentik_[^=;]*|__Host-infratak_session|infratak_session)=[^;]*'
COOKIE_LEAD_RE = '^[; ]+'
# A Domain attribute on a cookie the module sets would put it on the parent domain, where
# the browser sends it to the console and every other site: it is removed, so the cookie
# stays on the module's own host.
SET_COOKIE_DOMAIN_RE = '(?i);[ ]*domain=[^;]*'


def caddy_lines(entry, host, login):
    """The site block for one installed module: client identity headers stripped, a login
    (Caddy basic_auth), the login's own Authorization header and the parent-domain cookies
    taken out, then 127.0.0.1:<port>. With no usable login it answers 503: the module is
    never published without one."""
    port = entry.get('port')
    if not (host and HOST_RE.fullmatch(host) and isinstance(port, int) and PORT_MIN <= port <= PORT_MAX
            and ID_RE.fullmatch(entry.get('id') or '')):
        return []
    out = [f"# Custom module {entry['id']} (Marketplace)", f'{host} {{', '    route {']
    out += [f'        request_header -{h}' for h in STRIP_HEADERS]
    user, hashed = (login or {}).get('user'), (login or {}).get('hash') or ''
    if user == LOGIN_USER and LOGIN_HASH_RE.fullmatch(hashed):
        out += ['        basic_auth {', f'            {user} {hashed}', '        }',
                '        request_header -Authorization',
                f'        request_header Cookie "{COOKIE_STRIP_RE}" ""',
                f'        request_header Cookie "{COOKIE_LEAD_RE}" ""',
                f'        reverse_proxy 127.0.0.1:{port} {{',
                f'            header_down Set-Cookie "{SET_COOKIE_DOMAIN_RE}" ""',
                '        }']
    else:
        out += ['        respond "This module has no login set up yet. Open the infra-TAK console, '
                'Marketplace, Custom modules." 503']
    return out + ['    }', '}', '']


# ── Job log ───────────────────────────────────────────────────────────────────

def log_tail(text, marker):
    """The module log from the last line holding `marker` on (one job's output)."""
    text = text or ''
    i = text.rfind(marker)
    if i < 0:
        return ''
    out = text[text.rfind('\n', 0, i) + 1:]
    return out[-MAX_LOG_TAIL:]
