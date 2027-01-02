# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Marketplace → Custom modules: a private GitHub repo + a token the operator made.

Version 1 rules: each module has its own system user and runs nothing as root; it lists one
service, one port (above 1024, loopback) and one Caddy route in infratak-module.json, and
infra-TAK does the root steps itself as small broker jobs; the folder is infra-TAK's choice;
no system packages; the install is pinned to the commit the operator saw; the token is not
remembered by default and never reaches the module.

Covers the input rules (modules/custom_modules.py), the broker op `custom_module` (its checks,
the unit it writes, the install job's argv, the listener check), the Caddy block, and the
console routes end to end against a local git repository with a fake broker.
"""
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / 'tests'))
import app_ns  # noqa: E402
from modules import custom_modules as cm  # noqa: E402

APP = (REPO / 'app.py').read_text(encoding='utf-8')
BROKER_PY = REPO / 'broker' / 'takwerx_broker.py'
TOKEN = 'github_pat_' + 'A1b2C3d4E5f6G7h8I9j0' * 3   # made up  # gitleaks:allow
SHA = 'a' * 40

GOOD = {
    'manifest_version': 1, 'id': 'demo', 'name': 'Demo <b>x</b>', 'description': 'd',
    'install': 'install.sh', 'install_args': ['--a'],
    'service': {'exec': ['venv/bin/python', 'server.py', '--port', '{port}'], 'env': {'LOG_LEVEL': 'info'}},
    'port': 18790, 'route': {'subdomain': 'demo'},
}


def _m(**kw):
    d = json.loads(json.dumps(GOOD))
    for k, v in kw.items():
        if v is None:
            d.pop(k, None)
        else:
            d[k] = v
    return d


# ── input rules ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize('url,owner,repo', [
    ('https://github.com/jpat-12/TAK-PluginSuite-CrowdCAD', 'jpat-12', 'TAK-PluginSuite-CrowdCAD'),
    ('https://github.com/jpat-12/TAK-PluginSuite-CrowdCAD.git', 'jpat-12', 'TAK-PluginSuite-CrowdCAD'),
    ('https://github.com/a/b.c/', 'a', 'b.c'),
])
def test_repo_url_accepted(url, owner, repo):
    o, r, canon = cm.parse_repo_url(url)
    assert (o, r) == (owner, repo)
    assert canon == f'https://github.com/{owner}/{repo}.git'


@pytest.mark.parametrize('url', [
    'http://github.com/a/b', 'https://gitlab.com/a/b', 'https://github.com/a',
    'https://github.com/a/b/tree/main', 'https://x:y@github.com/a/b', 'https://github.com/a/..',
    'git@github.com:a/b.git', 'https://github.com/a/b?x=1', 'https://github.com.evil.io/a/b',
    'https://github.com/-a/b', '', None, 'https://github.com/a/b c',
])
def test_repo_url_refused(url):
    with pytest.raises(cm.CustomModuleError):
        cm.parse_repo_url(url)


def test_ref_token_commit():
    assert cm.check_ref('') == '' and cm.check_ref('release/v1.2') == 'release/v1.2'
    for bad in ('-x', 'a..b', 'a b', 'a/', 'x.lock', '--upload-pack=x'):
        with pytest.raises(cm.CustomModuleError):
            cm.check_ref(bad)
    assert cm.check_token(TOKEN) == TOKEN
    with pytest.raises(cm.CustomModuleError):
        cm.check_token('nope')
    assert cm.check_commit(SHA.upper()) == SHA
    for bad in ('', 'main', 'a' * 39, 'g' * 40, None):
        with pytest.raises(cm.CustomModuleError):
            cm.check_commit(bad)


def test_names_infratak_picks():
    assert cm.user_for('demo') == 'infratak-mod-demo'
    assert cm.module_dir('demo') == '/opt/infratak-mod-demo'
    assert cm.unit_for('demo') == 'infratak-mod-demo.service'
    assert cm.log_for('demo') == '/var/log/infratak-mod-demo.log'
    assert len(cm.user_for('a' * 19)) <= 32          # useradd's limit


# ── the manifest ─────────────────────────────────────────────────────────────

def test_manifest_good():
    m = cm.check_manifest(_m())
    assert m['id'] == 'demo' and m['port'] == 18790 and m['subdomain'] == 'demo'
    assert m['exec'] == ['venv/bin/python', 'server.py', '--port', '18790']
    assert m['env'] == {'LOG_LEVEL': 'info'}
    assert m['private_lan'] is False
    assert cm.check_manifest(_m(network={'private_lan': True}))['private_lan'] is True
    assert cm.check_manifest(_m(route=None))['subdomain'] == 'demo'
    assert cm.parse_manifest_text(json.dumps(GOOD))['id'] == 'demo'


@pytest.mark.parametrize('label,raw', [
    ('no manifest', None),
    ('not an object', ['x']),
    ('version missing', _m(manifest_version=None)),
    ('version 2', _m(manifest_version=2)),
    ('packages', _m(packages=['nginx'])),
    ('raw unit', _m(unit='[Service]\nUser=root')),
    ('raw caddy', _m(caddy='x { reverse_proxy 0.0.0.0:1 }')),
    ('checkout_dir', _m(checkout_dir='/opt/tak/src')),
    ('uninstall script', _m(uninstall='uninstall.sh')),
    ('id missing', _m(id=None)),
    ('id upper', _m(id='Demo')),
    ('id too long', _m(id='a' * 20)),
    ('id dotdot', _m(id='../x')),
    ('install abs', _m(install='/bin/sh')),
    ('install dotdot', _m(install='../x.sh')),
    ('arg $', _m(install_args=['$(id)'])),
    ('arg space', _m(install_args=['a b'])),
    ('port low', _m(port=1024)),
    ('port 80', _m(port=80)),
    ('port high', _m(port=70000)),
    ('port text', _m(port='8080')),
    ('port bool', _m(port=True)),
    ('service missing', _m(service=None)),
    ('service extra', _m(service={'exec': ['x'], 'user': 'root'})),
    ('exec abs', _m(service={'exec': ['/bin/bash', '-c', 'id']})),
    ('exec dotdot', _m(service={'exec': ['../../usr/bin/env']})),
    ('exec empty', _m(service={'exec': []})),
    ('exec %', _m(service={'exec': ['x', '%h']})),
    ('exec ;', _m(service={'exec': ['x', 'a;b']})),
    ('exec newline', _m(service={'exec': ['x', 'a\nExecStartPre=/bin/id']})),
    ('env LD_PRELOAD', _m(service={'exec': ['x'], 'env': {'LD_PRELOAD': '/tmp/x.so'}})),
    ('env PATH', _m(service={'exec': ['x'], 'env': {'PATH': '/tmp'}})),
    ('env INFRATAK', _m(service={'exec': ['x'], 'env': {'INFRATAK_MODULE_PORT': '1'}})),
    ('env lower', _m(service={'exec': ['x'], 'env': {'path': '/tmp'}})),
    ('env value space', _m(service={'exec': ['x'], 'env': {'A': 'b c'}})),
    ('env value newline', _m(service={'exec': ['x'], 'env': {'A': 'b\nUser=root'}})),
    ('route extra', _m(route={'subdomain': 'x', 'caddy': 'y'})),
    ('route two labels', _m(route={'subdomain': 'a.b'})),
    ('route brace', _m(route={'subdomain': 'a{'})),
    ('network text', _m(network={'private_lan': 'yes'})),
    ('network extra', _m(network={'private_lan': False, 'metadata': True})),
    ('network list', _m(network=['lan'])),
])
def test_manifest_refused(label, raw):
    with pytest.raises(cm.CustomModuleError):
        cm.check_manifest(raw)


def test_manifest_text_errors():
    with pytest.raises(cm.CustomModuleError, match='no infratak-module.json'):
        cm.parse_manifest_text(None)
    with pytest.raises(cm.CustomModuleError, match='not valid JSON'):
        cm.parse_manifest_text('{')
    with pytest.raises(cm.CustomModuleError):
        cm.parse_manifest_text(' ' * (cm.MAX_MANIFEST + 1))


def test_placement():
    m = cm.check_manifest(_m())
    assert cm.check_placement(m, {}, {}, {'infratak', 'tak'}, 'ex.org') == 'demo.ex.org'
    with pytest.raises(cm.CustomModuleError, match='already used'):
        cm.check_placement(m, {18790: 'x'}, {}, set(), 'ex.org')
    assert cm.check_placement(m, {18790: 'x'}, {}, set(), 'ex.org', own_port=18790)
    with pytest.raises(cm.CustomModuleError, match='infra-TAK service'):
        cm.check_placement(cm.check_manifest(_m(route={'subdomain': 'tak'})), {}, {}, {'tak'}, 'ex.org')
    with pytest.raises(cm.CustomModuleError):
        cm.check_placement(m, {}, {'demo.ex.org': 'nodered'}, set(), 'ex.org')
    assert cm.check_placement(m, {}, {}, set(), '') == ''


# ── secrets ──────────────────────────────────────────────────────────────────

def test_token_never_on_argv_and_redacted():
    argvs = cm.fetch_argvs('/usr/bin/git', 'https://github.com/a/b.git', '/x/repo.git', SHA)
    for argv in argvs + [cm.archive_argv('/usr/bin/git', '/x/repo.git', SHA, '/x/src.tar')]:
        assert TOKEN not in ' '.join(argv)
    assert argvs[1][-3:] == ['--', 'https://github.com/a/b.git', SHA]
    env = cm.git_env(TOKEN)
    assert TOKEN not in json.dumps(env)                 # only its Basic form, in a header
    assert env['GIT_CONFIG_KEY_0'] == 'http.https://github.com/.extraheader'
    assert cm.redact(f'x {TOKEN} {cm.auth_header(TOKEN)}', [TOKEN]).count('***') >= 2
    assert TOKEN not in cm.redact(f'fatal: {TOKEN}')


def test_archive_has_no_git_dir(tmp_path):
    src = tmp_path / 'up'
    subprocess.run(['git', 'init', '-q', '-b', 'main', str(src)], check=True)
    (src / 'a.txt').write_text('x')
    g = ['git', '-C', str(src), '-c', 'user.email=t@t', '-c', 'user.name=t']
    subprocess.run(g + ['add', '-A'], check=True)
    subprocess.run(g + ['commit', '-qm', 'c'], check=True)
    sha = subprocess.run(g + ['rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    out = tmp_path / 'o.tar'
    subprocess.run(cm.archive_argv('git', str(src / '.git'), sha, str(out)), check=True)
    names = subprocess.run(['tar', '-tf', str(out)], capture_output=True, text=True).stdout.split()
    assert names == ['a.txt']


def test_private_json_is_0600(tmp_path):
    p = tmp_path / 'c' / 'x.json'
    cm.save_json_private(str(p), {'a': 1})
    assert oct(p.stat().st_mode & 0o777) == '0o600' and cm.load_json(str(p), {}) == {'a': 1}


def test_github_helpers_with_a_fake_opener():
    import io
    import urllib.error

    calls = []

    def opener(req, timeout=0):
        calls.append(req)
        url = req.full_url
        if url.endswith('/commits/release%2Fv1'):
            body = {'sha': SHA, 'commit': {'message': 'Fix it\n\nmore', 'author': {'date': 'D', 'name': 'N'}}}
            return io.BytesIO(json.dumps(body).encode())
        if '/contents/' in url:
            raise urllib.error.HTTPError(url, 404, 'nf', {}, None)
        if url.endswith('/repos/a/b'):
            raise urllib.error.HTTPError(url, 401, 'no', {}, None)
        raise AssertionError(url)
    c = cm.github_commit('a', 'b', 'release/v1', TOKEN, opener=opener)
    assert c == {'sha': SHA, 'subject': 'Fix it', 'date': 'D', 'author': 'N'}
    assert cm.github_manifest('a', 'b', SHA, TOKEN, opener=opener) is None
    with pytest.raises(cm.CustomModuleError, match='refused the token'):
        cm.github_repo_info('a', 'b', TOKEN, opener=opener)
    assert all(r.get_header('Authorization') == 'Bearer ' + TOKEN for r in calls)
    assert all(TOKEN not in r.full_url for r in calls)


# ── the Caddy block ──────────────────────────────────────────────────────────

def test_caddy_block_is_behind_a_login():
    e = {'id': 'demo', 'port': 18790}
    login = {'user': 'admin', 'hash': '$2a$14$' + 'a' * 53}
    lines = cm.caddy_lines(e, 'demo.ex.org', login)
    text = '\n'.join(lines)
    assert lines[1] == 'demo.ex.org {'
    assert text.index('request_header -X-Authentik-Username') < text.index('basic_auth')
    assert text.index('basic_auth') < text.index('reverse_proxy 127.0.0.1:18790')
    # the login's own header and the parent-domain cookies never reach the module
    assert text.index('basic_auth') < text.index('request_header -Authorization') < text.index('reverse_proxy')
    i = lines.index('        request_header -Authorization')
    assert lines[i + 1] == f'        request_header Cookie "{cm.COOKIE_STRIP_RE}" ""'
    assert lines[i + 2] == f'        request_header Cookie "{cm.COOKIE_LEAD_RE}" ""'   # after the strip, in order
    assert f'header_down Set-Cookie "{cm.SET_COOKIE_DOMAIN_RE}" ""' in text
    assert '\\' not in cm.COOKIE_STRIP_RE + cm.COOKIE_LEAD_RE + cm.SET_COOKIE_DOMAIN_RE   # no Caddyfile escapes
    assert text.count('{') == text.count('}')
    # no login: never published without one
    for bad in ({}, None, {'user': 'admin', 'hash': 'x y'}, {'user': 'root', 'hash': login['hash']}):
        t = '\n'.join(cm.caddy_lines(e, 'demo.ex.org', bad))
        assert 'reverse_proxy' not in t and ' 503' in t
    assert cm.caddy_lines(e, '', login) == []
    assert cm.caddy_lines({'id': 'demo', 'port': 80}, 'demo.ex.org', login) == []
    assert cm.caddy_lines({'id': '../x', 'port': 18790}, 'demo.ex.org', login) == []


def _strip_cookies(header):
    # What Caddy does with the two patterns, in order (Go RE2; they use nothing RE2 and Python
    # differ on). No other trimming here: the module gets exactly this.
    return re.sub(cm.COOKIE_LEAD_RE, '', re.sub(cm.COOKIE_STRIP_RE, '', header))


@pytest.mark.parametrize('header,left', [
    ('authentik_session=abc; theme=dark', 'theme=dark'),
    ('theme=dark; authentik_proxy_1f2e=xyz; authentik_csrf=q', 'theme=dark'),
    ('session=flaskcookie', 'session=flaskcookie'),                 # the module's own (Flask)
    ('authentik_session=a; session=flask', 'session=flask'),         # no leading "; " left
    ('session=flask; authentik_csrf=b; theme=dark', 'session=flask; theme=dark'),
    ('authentik_csrf=a; authentik_session=b; mod=1', 'mod=1'),
    ('mod=1;infratak_session=x;__Host-infratak_session=y', 'mod=1'),
    ('my_authentik_session=keep; sessionid=keep', 'my_authentik_session=keep; sessionid=keep'),
    ('authentik_session=a', ''),
])
def test_cookie_strip_pattern(header, left):
    assert _strip_cookies(header) == left


def test_set_cookie_domain_is_removed():
    v = 'sid=1; Path=/; DOMAIN=.ex.org; HttpOnly'
    assert re.sub(cm.SET_COOKIE_DOMAIN_RE, '', v) == 'sid=1; Path=/; HttpOnly'


def test_cookie_scopes_on_this_server():
    """The console's session cookie is host-only (a module's subdomain never gets it);
    Authentik's are on the parent domain (single sign-on), which is why the module's Caddy
    block strips them."""
    iface = APP[APP.index('class _ConsoleSessionInterface'):APP.index('app.session_interface = _ConsoleSessionInterface()')]
    assert re.search(r"def get_cookie_domain\(self, app\):\n\s+return None", iface)
    assert "'__Host-infratak_session'" in iface
    assert "SESSION_COOKIE_DOMAIN" not in APP
    assert "cookie_domain = f'.{fqdn.split(\":\")[0]}'" in APP          # Authentik: .<fqdn>
    for name in ('authentik_session', 'authentik_csrf', 'authentik_proxy_abc123'):
        assert _strip_cookies(name + '=v') == ''


# ── broker: op custom_module ─────────────────────────────────────────────────

@pytest.fixture(scope='module')
def broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_cm_test', BROKER_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_broker_rules_match_the_module(broker):
    assert broker.CMOD_USER_PREFIX == cm.USER_PREFIX and broker.CMOD_ROOT == cm.MODULE_ROOT
    assert '^' + broker._CMOD_ID_RE.pattern + r'\Z' == cm.ID_RE.pattern
    assert '^' + broker._CMOD_ARG_RE.pattern + r'\Z' == cm.ARG_RE.pattern
    assert '^' + broker._CMOD_REL_RE.pattern + r'\Z' == cm.REL_PATH_RE.pattern
    assert '^' + broker._CMOD_ENV_KEY_RE.pattern + r'\Z' == cm.ENV_KEY_RE.pattern
    assert '^' + broker._CMOD_ENV_VALUE_RE.pattern + r'\Z' == cm.ENV_VALUE_RE.pattern
    assert broker._CMOD_ENV_DENY == cm.ENV_DENY and broker._CMOD_ENV_DENY_PREFIXES == cm.ENV_DENY_PREFIXES
    assert (broker._CMOD_PORT_MIN, broker._CMOD_PORT_MAX) == (cm.PORT_MIN, cm.PORT_MAX)
    n = broker._cmod_names('demo')
    assert n['user'] == cm.user_for('demo') and n['dir'] == cm.module_dir('demo')
    assert n['unit'] == cm.unit_for('demo') and n['log'] == cm.log_for('demo')
    assert broker._evaluate({'op': 'custom_module', 'action': 'create_user', 'id': 'demo'}) == ('ALLOW', '')


def _console_shapes():
    m = cm.check_manifest(_m())
    return [
        {'op': 'custom_module', 'action': 'create_user', 'id': 'demo'},
        {'op': 'custom_module', 'action': 'install', 'id': 'demo', 'install': m['install'],
         'install_args': m['install_args'], 'private_lan': False, 'timeout': 2100},
        {'op': 'custom_module', 'action': 'write_unit', 'id': 'demo', 'exec': m['exec'], 'env': m['env'],
         'port': m['port'], 'private_lan': True},
        {'op': 'custom_module', 'action': 'service', 'id': 'demo', 'verb': 'restart'},
        {'op': 'custom_module', 'action': 'remove', 'id': 'demo'},
    ]


def test_broker_accepts_what_the_console_sends(broker):
    for req in _console_shapes():
        broker._check_custom_module(req)


def _variants():
    cs = _console_shapes()
    unit = cs[2]
    yield 'unknown action', dict(cs[0], action='run_as_root')
    yield 'script action', dict(cs[0], action='script', script='x')
    yield 'bad id', dict(cs[0], id='../etc')
    yield 'id upper', dict(cs[0], id='Demo')
    yield 'id long', dict(cs[0], id='a' * 20)
    yield 'extra field', dict(cs[0], user='root')
    yield 'install abs', dict(cs[1], install='/bin/sh')
    yield 'install dotdot', dict(cs[1], install='../../x.sh')
    yield 'install arg $', dict(cs[1], install_args=['$(id)'])
    yield 'install missing args', {k: v for k, v in cs[1].items() if k != 'install_args'}
    yield 'install as', dict(cs[1], uid=0)
    yield 'install lan text', dict(cs[1], private_lan='yes')
    yield 'install lan missing', {k: v for k, v in cs[1].items() if k != 'private_lan'}
    yield 'unit lan missing', {k: v for k, v in unit.items() if k != 'private_lan'}
    yield 'unit metadata allowed', dict(unit, metadata=True)
    yield 'unit text', dict(unit, text='[Service]\nUser=root')
    yield 'unit user', dict(unit, user='root')
    yield 'unit port low', dict(unit, port=1024)
    yield 'unit port console', dict(unit, port=5001)
    yield 'unit port caddy admin', dict(unit, port=2019)
    yield 'unit port bool', dict(unit, port=True)
    yield 'unit exec abs', dict(unit, exec=['/bin/bash', '-c', 'id'])
    yield 'unit exec newline', dict(unit, exec=['x', 'a\nUser=root'])
    yield 'unit exec %', dict(unit, exec=['x', '%h'])
    yield 'unit env LD_PRELOAD', dict(unit, env={'LD_PRELOAD': '/tmp/x'})
    yield 'unit env newline', dict(unit, env={'A': 'b\nUser=root'})
    yield 'unit env key newline', dict(unit, env={'A\nUser': 'root'})
    yield 'unit env INFRATAK', dict(unit, env={'INFRATAK_MODULE_PORT': '1'})
    yield 'service verb', dict(cs[3], verb='mask')
    yield 'service other unit', dict(cs[3], unit='caddy')
    yield 'remove path', dict(cs[4], path='/')


@pytest.mark.parametrize('label,req', list(_variants()), ids=[v[0] for v in _variants()])
def test_broker_refuses_every_variant(broker, label, req):
    with pytest.raises(broker.Denied):
        broker._check_custom_module(req)
    assert broker._evaluate(req)[0] == 'DENY'


def test_broker_has_no_generic_root_job_for_modules(broker):
    src = BROKER_PY.read_text()
    assert 'infratak-custom-module' not in src
    assert not (REPO / 'broker' / 'custom-module-job.sh').exists()


def test_unit_text_runs_as_the_module_user(broker):
    m = cm.check_manifest(_m())
    text = broker._cmod_unit_text('demo', m['exec'], m['env'], m['port'], console_dir='/srv/infratak',
                                  dns=['10.0.0.2/32'])
    lines = text.splitlines()
    assert 'User=infratak-mod-demo' in lines and 'Group=infratak-mod-demo' in lines
    assert 'ExecStart=/opt/infratak-mod-demo/src/venv/bin/python server.py --port 18790' in lines
    for must in ('NoNewPrivileges=yes', 'ProtectSystem=strict', 'ProtectHome=yes', 'CapabilityBoundingSet=',
                 'TemporaryFileSystem=/opt:ro', 'BindPaths=/opt/infratak-mod-demo',
                 'SocketBindAllow=tcp:18790', 'SocketBindDeny=any', 'RestrictSUIDSGID=yes',
                 'Environment=INFRATAK_MODULE_HOST=127.0.0.1', 'Environment=INFRATAK_MODULE_PORT=18790',
                 'Environment=LOG_LEVEL=info', 'StandardOutput=append:/var/log/infratak-mod-demo.log'):
        assert must in lines, must
    hidden = next(ln for ln in lines if ln.startswith('InaccessiblePaths='))
    for p in ('/etc/caddy', '/var/lib/takwerx-console', '/var/log/takwerx-broker', '/srv/infratak'):
        assert '-' + p in hidden.split('=', 1)[1].split()
    assert not any(ln.startswith(('User=root', 'ExecStartPre', 'ExecStartPost', 'PermissionsStartOnly'))
                   for ln in lines)
    assert not any(ln.startswith('ExecStart=+') or ln.startswith('ExecStart=!') for ln in lines)


def _ipdeny(lines):
    return next(ln for ln in lines if ln.startswith('IPAddressDeny=')).split('=', 1)[1].split()


def test_metadata_is_always_blocked_and_lan_only_on_request(broker):
    m = cm.check_manifest(_m())
    assert set(broker._CMOD_METADATA_DENY) == set(cm.METADATA_DENY) == {
        '169.254.0.0/16', 'fe80::/10', 'fd00:ec2::254/128', '168.63.129.16/32', '100.100.100.200/32'}
    assert set(broker._CMOD_METADATA_HOSTS) == set(cm.METADATA_HOSTS)
    assert set(broker._CMOD_LAN_DENY) == set(cm.LAN_DENY)
    closed = broker._cmod_unit_text('demo', m['exec'], m['env'], m['port'], dns=['10.0.0.2/32']).splitlines()
    assert set(_ipdeny(closed)) == set(cm.METADATA_DENY) | set(cm.LAN_DENY)
    assert 'IPAddressAllow=10.0.0.2/32' in closed               # DNS keeps working
    lan = broker._cmod_unit_text('demo', m['exec'], m['env'], m['port'], private_lan=True, dns=[]).splitlines()
    assert set(_ipdeny(lan)) == set(cm.METADATA_DENY)
    assert not any(ln.startswith('IPAddressAllow=') for ln in lan)
    argv = broker._cmod_install_argv('demo', 'install.sh', [], 991, 991, dns=['169.254.169.253/32'])
    deny = next(a for a in argv if a.startswith('--property=IPAddressDeny='))
    assert '169.254.0.0/16' in deny and '10.0.0.0/8' in deny
    # a DNS server allowed by address is that one host, never the metadata service
    assert '--property=IPAddressAllow=169.254.169.253/32' in argv
    import ipaddress
    assert ipaddress.ip_address('169.254.169.254') not in ipaddress.ip_network('169.254.169.253/32')


@pytest.mark.parametrize('host', ['169.254.169.254', 'fd00:ec2::254', '168.63.129.16', '100.100.100.200'])
def test_every_metadata_host_is_denied_whatever_the_settings(broker, host):
    import ipaddress
    ip = ipaddress.ip_address(host)
    m = cm.check_manifest(_m())
    for private_lan in (False, True):
        # resolv.conf naming the metadata host (Azure's 168.63.129.16 does DNS too) must not
        # open it: systemd's IPAddressAllow= wins over IPAddressDeny=.
        lines = broker._cmod_unit_text('demo', m['exec'], m['env'], m['port'], private_lan=private_lan,
                                       dns=[f'{ip}/{ip.max_prefixlen}', '10.0.0.2/32']).splitlines()
        assert any(ip in ipaddress.ip_network(net) for net in _ipdeny(lines)
                   if ipaddress.ip_network(net).version == ip.version)
        allow = next((ln for ln in lines if ln.startswith('IPAddressAllow=')), 'IPAddressAllow=')
        assert not any(ip in ipaddress.ip_network(net) for net in allow.split('=', 1)[1].split()
                       if ipaddress.ip_network(net).version == ip.version)


def test_dns_servers_from_resolv_conf(broker, tmp_path):
    f = tmp_path / 'resolv.conf'
    f.write_text('# x\nnameserver 127.0.0.53\nnameserver 10.0.0.2\nnameserver fe80::1%eth0\n'
                 'nameserver bogus\nnameserver 1.1.1.1\nnameserver 8.8.8.8\nsearch ex.org\n')
    assert broker._cmod_dns_servers(str(f)) == ['10.0.0.2/32', 'fe80::1/128', '1.1.1.1/32']
    assert broker._cmod_dns_servers(str(tmp_path / 'none')) == []


def test_install_job_runs_as_the_module_user(broker):
    argv = broker._cmod_install_argv('demo', 'install.sh', ['--a'], 991, 991, console_dir='/opt/infratak')
    assert argv[0] == 'systemd-run' and '--wait' in argv
    assert '--uid=991' in argv and '--gid=991' in argv
    assert '--working-directory=/opt/infratak-mod-demo/src' in argv
    assert '--property=NoNewPrivileges=yes' in argv and '--property=ProtectSystem=strict' in argv
    assert '--property=TemporaryFileSystem=/opt:ro' in argv
    assert f'--property=RuntimeMaxSec={broker.CMOD_INSTALL_TIMEOUT}' in argv
    assert argv[argv.index('--'):] == ['--', '/bin/bash', '/opt/infratak-mod-demo/src/install.sh', '--a']
    assert not any(a in ('--uid=0', '--uid=root') for a in argv)


def test_listener_check(broker, tmp_path):
    hdr = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n'
    (tmp_path / 'tcp').write_text(hdr +
        '   0: 0100007F:4966 00000000:0000 0A 00000000:00000000 00:00000000 00000000   991        0 1\n'
        '   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   992        0 2\n'
        '   2: 0100007F:C350 0100007F:4966 01 00000000:00000000 00:00000000 00000000   991        0 3\n')
    (tmp_path / 'tcp6').write_text(hdr +
        '   0: 00000000000000000000000000000000:4967 00000000000000000000000000000000:0000 0A '
        '00000000:00000000 00:00000000 00000000   991        0 4\n')
    (tmp_path / 'udp').write_text(hdr)
    got = broker._cmod_listeners(991, proc_net=str(tmp_path))
    assert ('tcp', '127.0.0.1', 0x4966) in got and ('tcp', '::', 0x4967) in got
    assert all(p != 0xC350 for _, _, p in got)          # an outgoing connection is not a listener
    assert broker._cmod_loopback('127.0.0.1') and broker._cmod_loopback('::1')
    assert not broker._cmod_loopback('::') and not broker._cmod_loopback('0.0.0.0')


def test_one_port_rule_is_the_listener_check(broker):
    # SocketBindDeny= does nothing on systemd built without BPF_FRAMEWORK (Ubuntu 22.04/24.04,
    # RHEL 9), so the check after start is what keeps a module to 127.0.0.1:<port>.
    ok = [('tcp', '127.0.0.1', 18790), ('udp', '127.0.0.1', 40000)]
    assert broker._cmod_bad_listeners(ok, 18790) == []
    for bad in (('tcp', '127.0.0.1', 9000),       # a loopback port Authentik needs after a reboot
                ('tcp', '0.0.0.0', 18790), ('tcp', '::', 18790), ('udp', '0.0.0.0', 5353)):
        assert broker._cmod_bad_listeners(ok + [bad], 18790) == [bad]



def test_remove_deletes_src_prev_and_the_log(broker, tmp_path, monkeypatch):
    root, logs, units = tmp_path / 'opt', tmp_path / 'log', tmp_path / 'units'
    for d in (root, logs, units):
        d.mkdir()
    monkeypatch.setattr(broker, 'CMOD_ROOT', str(root))
    monkeypatch.setattr(broker, 'CMOD_LOG_DIR', str(logs))
    monkeypatch.setattr(broker, 'CMOD_UNIT_DIR', str(units))
    monkeypatch.setattr(broker, '_cmod_user_problem', lambda user: 'missing')
    monkeypatch.setattr(broker.os, 'fchown', lambda *a: None)     # the log is root's; CI is not root
    real_run, ran = broker._cmod_run, []

    def fake_run(argv, timeout=60, **kw):
        ran.append(argv)
        return real_run(argv, timeout=timeout, **kw) if os.path.basename(argv[0]) == 'rm' else (0, '')
    monkeypatch.setattr(broker, '_cmod_run', fake_run)
    top = root / 'infratak-mod-demo'
    for sub in ('src', 'src.prev', 'data'):
        (top / sub).mkdir(parents=True)
        (top / sub / 'f').write_text('x')
    (units / 'infratak-mod-demo.service').write_text('[Unit]\n')
    log = logs / 'infratak-mod-demo.log'
    log.write_text('==> [infra-TAK] install demo\n')
    assert broker._cmod_remove({'id': 'demo'}) == {'ok': True}
    assert not top.exists() and not log.exists()
    assert not (units / 'infratak-mod-demo.service').exists()
    assert any(a[-1] == str(top / 'src.prev') for a in ran if os.path.basename(a[0]) == 'rm')


def _write_unit_env(broker, tmp_path, monkeypatch, listener_rounds):
    root, units = tmp_path / 'opt', tmp_path / 'units'
    (root / 'infratak-mod-demo' / 'src' / 'venv' / 'bin').mkdir(parents=True)
    (root / 'infratak-mod-demo' / 'src' / 'venv' / 'bin' / 'python').write_text('')
    units.mkdir()
    monkeypatch.setattr(broker, 'CMOD_ROOT', str(root))
    monkeypatch.setattr(broker, 'CMOD_UNIT_DIR', str(units))
    monkeypatch.setattr(broker, 'CMOD_LOG_DIR', str(tmp_path))
    monkeypatch.setattr(broker, '_cmod_user_problem', lambda user: '')
    monkeypatch.setattr(broker, '_cmod_tool', lambda name: '/bin/' + name)
    ran = []
    monkeypatch.setattr(broker, '_cmod_run', lambda argv, timeout=60, **kw: (ran.append(argv) or (0, 'active')))
    monkeypatch.setattr(broker.pwd, 'getpwnam', lambda u: type('P', (), {'pw_uid': 991, 'pw_gid': 991})())
    monkeypatch.setattr(broker.os, 'fchown', lambda *a: None)
    rounds = iter(listener_rounds)
    monkeypatch.setattr(broker, '_cmod_listeners', lambda uid: next(rounds, listener_rounds[-1]))
    m = cm.check_manifest(_m())
    req = {'id': 'demo', 'exec': m['exec'], 'env': m['env'], 'port': m['port'], 'private_lan': False}
    return req, ran


def test_write_unit_catches_a_second_port_opened_after_the_first(broker, tmp_path, monkeypatch):
    own = ('tcp', '127.0.0.1', 18790)
    req, ran = _write_unit_env(broker, tmp_path, monkeypatch,
                               [[], [own], [own, ('tcp', '127.0.0.1', 19401)]])
    r = broker._cmod_write_unit(req, wait=30, sleep=lambda s: None)
    assert r['code'] == 'DENIED' and '127.0.0.1:19401' in r['error']
    assert ['/bin/systemctl', 'disable', '--now', 'infratak-mod-demo.service'] in ran


def test_failed_first_install_does_not_say_a_previous_version_was_restored(broker, tmp_path, monkeypatch):
    # create_user leaves an empty src/: that is not a version to put back
    top = tmp_path / 'mod'
    (top / 'src').mkdir(parents=True)
    (tmp_path / 'src.tar').write_bytes(b'')
    n = {'user': 'infratak-mod-demo', 'dir': str(top), 'unit': 'infratak-mod-demo.service',
         'install_unit': 'infratak-mod-demo-install', 'log': str(tmp_path / 'log')}
    me = type('P', (), {'pw_uid': os.getuid(), 'pw_gid': os.getgid()})
    logged = []
    monkeypatch.setattr(broker, '_cmod_names', lambda i: n)
    monkeypatch.setattr(broker, '_cmod_user_problem', lambda u: '')
    monkeypatch.setattr(broker.pwd, 'getpwnam', lambda u: me)
    monkeypatch.setattr(broker, '_cmod_plain_dir', lambda *a: True)
    monkeypatch.setattr(broker, '_cmod_tool', lambda name: f'/bin/{name}')
    monkeypatch.setattr(broker, '_cmod_download_fd', lambda i: os.open(tmp_path / 'src.tar', os.O_RDONLY))
    monkeypatch.setattr(broker, '_cmod_run', lambda argv, **kw: (0, ''))
    monkeypatch.setattr(broker, '_cmod_log', lambda path, text: logged.append(text))
    monkeypatch.setattr(broker, '_cmod_rm_tree', lambda p: shutil.rmtree(p, ignore_errors=True))
    monkeypatch.setattr(broker.subprocess, 'run',lambda *a, **k: subprocess.CompletedProcess(a, 0, '', ''))
    r = broker._cmod_install({'id': 'demo', 'install': 'install.sh', 'install_args': [], 'private_lan': False})
    assert not r['ok'] and r['restored'] is False
    assert logged[-1] == '==> [infra-TAK] nothing to restore'


def test_write_unit_passes_a_module_on_its_own_port(broker, tmp_path, monkeypatch):
    own = ('tcp', '127.0.0.1', 18790)
    req, ran = _write_unit_env(broker, tmp_path, monkeypatch, [[], [own]])
    assert broker._cmod_write_unit(req, wait=30, sleep=lambda s: None) == {
        'ok': True, 'active': True, 'listening': True}
    assert not any('disable' in a for a in ran)


@pytest.mark.parametrize('field', ['subdomain', 'id', 'exec', 'env'])
def test_trailing_newline_is_refused(field):
    # Python's $ matches before a final newline; "demo\n" must not reach the Caddyfile or a unit.
    raw = _m()
    if field == 'exec':
        raw['service']['exec'] = raw['service']['exec'] + ['--flag\n']
    elif field == 'env':
        raw['service']['env']['LOG_LEVEL'] = 'info\n'
    elif field == 'subdomain':
        raw['route']['subdomain'] = 'demo\n'
    else:
        raw['id'] = 'demo\n'
    cm.check_manifest(_m())                          # the same manifest without the newline passes
    with pytest.raises(cm.CustomModuleError):
        cm.check_manifest(raw)


def test_every_console_pattern_refuses_a_trailing_newline():
    samples = {'ID_RE': 'demo', 'COMMIT_RE': 'a' * 40, '_REF_RE': 'main', '_TOKEN_RE': 'x' * 30,
               'REL_PATH_RE': 'install.sh', 'ARG_RE': '--port', 'ENV_KEY_RE': 'LOG_LEVEL',
               'ENV_VALUE_RE': 'info', 'SUBDOMAIN_RE': 'demo', 'HOST_RE': 'demo.ex.org',
               'LOGIN_HASH_RE': '$2a$14$' + 'a' * 53}
    for name, ok in samples.items():
        pat = getattr(cm, name)
        assert pat.fullmatch(ok) and pat.match(ok), name
        assert not pat.match(ok + '\n') and not pat.fullmatch(ok + '\n'), name


def test_caddy_block_refuses_a_bad_host():
    login = {'user': 'admin', 'hash': '$2a$14$' + 'a' * 53}
    for host in ('demo\n.ex.org', 'demo.ex.org\n', 'demo.ex.org {', 'Demo.ex.org'):
        assert cm.caddy_lines({'id': 'demo', 'port': 18790}, host, login) == []

# ── console routes, end to end against a local repository ────────────────────

def _block():
    start = APP.index('# ── Marketplace → Custom modules')
    end = APP.index("@app.route('/customization')")
    return APP[start:end]


@pytest.fixture
def console(tmp_path, monkeypatch):
    flask = pytest.importorskip('flask')
    import secrets
    import shutil
    import threading
    import time

    src = tmp_path / 'upstream'
    subprocess.run(['git', 'init', '-q', '-b', 'main', str(src)], check=True)
    g = ['git', '-C', str(src), '-c', 'user.email=t@t', '-c', 'user.name=t']
    subprocess.run(g + ['config', 'uploadpack.allowAnySHA1InWant', 'true'], check=True)
    (src / 'install.sh').write_text('#!/bin/bash\necho hi\n')
    (src / 'infratak-module.json').write_text(json.dumps(GOOD))
    subprocess.run(g + ['add', '-A'], check=True)
    subprocess.run(g + ['commit', '-qm', 'first'], check=True)
    sha1 = subprocess.run(g + ['rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    (src / 'x.txt').write_text('2')
    subprocess.run(g + ['add', '-A'], check=True)
    subprocess.run(g + ['commit', '-qm', 'second'], check=True)
    sha2 = subprocess.run(g + ['rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()

    seen = {'broker': [], 'fetch_env': [], 'caddy': 0, 'head': sha2, 'tars': []}

    real_fetch = cm.fetch_argvs

    def fake_fetch(git, url, bare, sha):
        assert url == 'https://github.com/jpat-12/demo.git'
        argvs = real_fetch(git, 'file://' + str(src), bare, sha)
        return argvs
    monkeypatch.setattr(cm, 'fetch_argvs', fake_fetch)
    monkeypatch.setattr(cm, 'github_repo_info', lambda o, r, t: {'private': True, 'default_branch': 'main',
                                                                  'full_name': f'{o}/{r}'})
    monkeypatch.setattr(cm, 'github_commit', lambda o, r, ref, t: {'sha': seen['head'], 'subject': 's',
                                                                   'date': 'd', 'author': 'a'})
    monkeypatch.setattr(cm, 'github_manifest', lambda o, r, sha, t: json.dumps(GOOD))

    real_run = subprocess.run

    def spy_run(argv, **kw):
        if 'fetch' in argv:
            seen['fetch_env'].append(kw.get('env'))
        return real_run(argv, **kw)

    def fake_broker(req, timeout=600):
        seen['broker'].append(dict(req))
        if req['action'] == 'install':
            tar = pathlib.Path(cfg, 'custom-modules', req['id'], 'src.tar')
            seen['tars'].append(real_run(['tar', '-tf', str(tar)], capture_output=True, text=True).stdout.split())
        if seen.get('fail') == req['action']:
            return {'ok': False, 'error': f'{req["action"]} failed (exit 1); see the log'}
        return {'ok': True, 'listening': True, 'active': True, 'created': seen.get('created', True)}

    cfg = str(tmp_path / 'cfg')
    app = flask.Flask('t')
    ns = {'app': app, 'login_required': lambda f: f, 'request': flask.request, 'jsonify': flask.jsonify,
          'send_from_directory': flask.send_from_directory,
          'CONFIG_DIR': cfg, 'BASE_DIR': str(REPO), '_cm': cm, 'os': os, 'json': json,
          'shutil': shutil, 'threading': threading, 'time': time, 'secrets': secrets,
          'subprocess': type('S', (), {'run': staticmethod(spy_run)}),
          '_broker_request': fake_broker, '_read_priv': lambda p: '', 'audit': lambda *a, **k: None,
          'load_settings': lambda: {'fqdn': 'ex.org'},
          '_caddy_reserved_ports': lambda s: {5001: 'infra-TAK console'},
          '_get_all_service_domains': lambda s: {'nodered': 'nodered.ex.org', 'authentik': 'tak.ex.org'},
          'SERVICE_DOMAIN_DEFAULTS': {'nodered': 'nodered', 'authentik': 'tak', 'cloudtak_tiles': 'tiles.map'},
          '_pub_url': lambda h, s=None: f'https://{h}' if h else '',
          '_caddy_hash_password': lambda pw: '$2a$14$' + 'b' * 53,
          'generate_caddyfile': lambda s: seen.__setitem__('caddy', seen['caddy'] + 1),
          '_caddy_reload_checked': lambda **k: (True, ''),
          '_require_admin_password': lambda data=None: None if (data or flask.request.get_json() or {}).get(
              'password') == 'pw' else (flask.jsonify({'success': False, 'error': 'Invalid admin password'}), 403)}
    app_ns.load(ns=ns)      # a helper the block calls is found in app.py; the stubs above win (ops #2816)
    exec(compile(_block(), 'app.py:custom-modules', 'exec'), ns)
    ns['_cm_listening_ports'] = lambda: {}
    ns.update({'_seen': seen, '_client': app.test_client(), '_sha1': sha1, '_sha2': sha2, '_cfg': cfg})
    return ns


def _wait(ns):
    import time
    for _ in range(400):
        if not ns['_CM_JOB'].get('running'):
            return ns['_CM_JOB']
        time.sleep(0.05)
    raise AssertionError('job did not finish')


def test_console_check_install_update_remove(console):
    c, seen = console['_client'], console['_seen']
    body = {'repo_url': 'https://github.com/jpat-12/demo', 'token': TOKEN}
    # step 1: the commit and the plan, nothing installed
    r = c.post('/api/marketplace/custom-modules/check', json=body)
    d = r.get_json()
    assert r.status_code == 200, d
    assert d['commit']['sha'] == console['_sha2'] and d['ref'] == 'main'
    mod = d['module']
    assert mod['user'] == 'infratak-mod-demo' and mod['folder'] == '/opt/infratak-mod-demo'
    assert mod['address'] == '127.0.0.1:18790' and mod['url'] == 'https://demo.ex.org'
    assert seen['broker'] == [] and TOKEN not in r.get_data(as_text=True)
    # step 2: install the OLDER commit on purpose: exactly the one confirmed is installed
    add = dict(body, ref='main', id='demo', commit=console['_sha1'])
    assert c.post('/api/marketplace/custom-modules', json=dict(add, password='no')).status_code == 403
    r = c.post('/api/marketplace/custom-modules', json=dict(add, password='pw'))
    assert r.status_code == 200, r.get_json()
    login = r.get_json()['login']
    assert login['user'] == 'admin' and len(login['password']) >= 20
    assert r.headers['Cache-Control'] == 'no-store'
    job = _wait(console)
    assert job['ok'], job
    assert [b['action'] for b in seen['broker']] == ['create_user', 'install', 'write_unit']
    inst, unit = seen['broker'][1], seen['broker'][2]
    assert inst['install'] == 'install.sh' and inst['install_args'] == ['--a'] and inst['private_lan'] is False
    assert unit['private_lan'] is False
    assert unit['port'] == 18790 and unit['exec'] == ['venv/bin/python', 'server.py', '--port', '18790']
    assert sorted(seen['tars'][0]) == ['infratak-module.json', 'install.sh']      # sha1: no x.txt, no .git
    assert seen['caddy'] == 1
    assert all(e and 'GIT_CONFIG_VALUE_0' in e for e in seen['fetch_env'])
    # remembered only when asked: not by default
    assert not pathlib.Path(console['_cfg'], cm.TOKENS_NAME).exists()
    for f in pathlib.Path(console['_cfg']).rglob('*'):
        if f.is_file():
            assert TOKEN not in f.read_text(errors='replace'), f
    assert not pathlib.Path(console['_cfg'], 'custom-modules', 'demo', 'src.tar').exists()
    listing_raw = c.get('/api/marketplace/custom-modules')
    listing = listing_raw.get_json()
    (m,) = listing['modules']
    assert m['installed'] and m['commit'] == console['_sha1'] and not m['token_saved']
    assert m['url'] == 'https://demo.ex.org' and m['login_user'] == 'admin' and m['has_login']
    # the password was in the install answer only: never in a list, never on disk
    assert login['password'] not in listing_raw.get_data(as_text=True)
    for f in pathlib.Path(console['_cfg']).rglob('*'):
        if f.is_file():
            assert login['password'] not in f.read_text(errors='replace'), f
    lines = '\n'.join(console['_cm_caddy_site_lines']({'fqdn': 'ex.org'}))
    assert 'demo.ex.org {' in lines and 'basic_auth' in lines and 'reverse_proxy 127.0.0.1:18790' in lines
    # New login: password-gated, the new password in that answer only
    assert c.post('/api/marketplace/custom-modules/demo/login', json={'password': 'no'}).status_code == 403
    r = c.post('/api/marketplace/custom-modules/demo/login', json={'password': 'pw'})
    new = r.get_json()['login']['password']
    assert new != login['password'] and new not in c.get('/api/marketplace/custom-modules').get_data(as_text=True)
    assert c.post('/api/marketplace/custom-modules/demo/login-hide').status_code in (404, 405)
    # a box with no Caddy cannot make a login: the error says what to do, the old login stays
    make_hash, console['_caddy_hash_password'] = console['_caddy_hash_password'], lambda pw: ''
    r = c.post('/api/marketplace/custom-modules/demo/login', json={'password': 'pw'})
    assert r.status_code == 500 and 'Install Caddy' in r.get_json()['error']
    assert c.get('/api/marketplace/custom-modules').get_json()['modules'][0]['has_login']
    console['_caddy_hash_password'] = make_hash
    # a second check of the same module says use update
    assert c.post('/api/marketplace/custom-modules/check', json=body).status_code == 400
    # update: no token saved, so it asks for one; then it shows both commits
    r = c.post('/api/marketplace/custom-modules/demo/check-update', json={})
    assert r.status_code == 400 and r.get_json()['need_token']
    r = c.post('/api/marketplace/custom-modules/demo/check-update', json={'token': TOKEN})
    d = r.get_json()
    assert d['installed_commit'] == console['_sha1'] and d['commit']['sha'] == console['_sha2'] and not d['same']
    upd = {'commit': console['_sha2'], 'token': TOKEN, 'remember_token': True}
    assert c.post('/api/marketplace/custom-modules/demo/update', json=dict(upd, password='no')).status_code == 403
    r = c.post('/api/marketplace/custom-modules/demo/update', json=dict(upd, password='pw'))
    assert r.status_code == 200
    assert _wait(console)['ok']
    assert sorted(seen['tars'][1]) == ['infratak-module.json', 'install.sh', 'x.txt']
    m = c.get('/api/marketplace/custom-modules').get_json()['modules'][0]
    assert m['commit'] == console['_sha2'] and m['token_saved']
    assert c.post('/api/marketplace/custom-modules/demo/forget-token', json={'password': 'no'}).status_code == 403
    tok_file = pathlib.Path(console['_cfg'], cm.TOKENS_NAME)
    assert oct(tok_file.stat().st_mode & 0o777) == '0o600'
    # a failed install keeps the installed commit
    seen['fail'] = 'install'
    r = c.post('/api/marketplace/custom-modules/demo/update', json={'commit': console['_sha1'], 'password': 'pw'})
    assert r.status_code == 200
    job = _wait(console)
    assert not job['ok'] and 'failed' in job['error']
    m = c.get('/api/marketplace/custom-modules').get_json()['modules'][0]
    assert m['commit'] == console['_sha2'] and m['last_result'] == 'install failed'
    assert m['token_saved'] and m['has_login']
    assert 'remove' not in [b['action'] for b in seen['broker']]           # a failed update removes nothing
    assert not pathlib.Path(console['_cfg'], 'custom-modules', 'demo', 'src.tar').exists()
    seen['fail'] = None
    # remove: the broker's remove job, then the record, token and login go, and the route
    r = c.post('/api/marketplace/custom-modules/demo/remove', json={'password': 'pw'})
    assert r.status_code == 200
    assert _wait(console)['ok']
    assert seen['broker'][-1] == {'op': 'custom_module', 'action': 'remove', 'id': 'demo'}
    assert c.get('/api/marketplace/custom-modules').get_json()['modules'] == []
    assert not cm.load_json(str(tok_file), {}) and console['_cm_caddy_site_lines']({'fqdn': 'ex.org'}) == []


def _add_that_fails(console, action):
    console['_seen']['fail'] = action
    console['_read_priv'] = lambda p: '==> [infra-TAK] install demo (now)\nboom in install.sh\n'
    r = console['_client'].post('/api/marketplace/custom-modules', json={
        'repo_url': 'https://github.com/jpat-12/demo', 'token': TOKEN, 'remember_token': True,
        'password': 'pw', 'id': 'demo', 'commit': console['_sha1']})
    assert r.status_code == 200, r.get_json()
    job = _wait(console)
    assert not job['ok'] and 'failed' in job['error']
    return [b['action'] for b in console['_seen']['broker']]


@pytest.mark.parametrize('action', ['install', 'write_unit'])
def test_failed_first_install_leaves_nothing_behind(console, action):
    # no card is listed for it, so the operator could not delete anything it left
    assert _add_that_fails(console, action)[-1] == 'remove'
    cfg = pathlib.Path(console['_cfg'])
    assert not cm.load_json(str(cfg / cm.TOKENS_NAME), {})
    assert not cm.load_json(str(cfg / cm.LOGINS_NAME), {})
    assert not (cfg / 'custom-modules' / 'demo').exists()
    d = console['_client'].get('/api/marketplace/custom-modules').get_json()
    assert d['modules'] == []
    # the broker's remove deletes the log file: the page still shows why it failed
    console['_read_priv'] = lambda p: ''
    d = console['_client'].get('/api/marketplace/custom-modules').get_json()
    assert 'boom in install.sh' in d['job']['log']


def test_failed_first_install_keeps_an_account_it_did_not_make(console):
    console['_seen']['created'] = False
    assert 'remove' not in _add_that_fails(console, 'install')
    assert not cm.load_json(str(pathlib.Path(console['_cfg'], cm.TOKENS_NAME)), {})


def test_forget_token_waits_for_a_running_job(console):
    # an update saves the token when it ends: a forget during it would be undone
    console['_CM_JOB'].update(running=True)
    r = console['_client'].post('/api/marketplace/custom-modules/demo/forget-token', json={'password': 'pw'})
    assert r.status_code == 409
    console['_CM_JOB'].clear()


def test_console_refuses_bad_input_and_busy(console):
    c = console['_client']
    body = {'repo_url': 'https://github.com/jpat-12/demo', 'token': TOKEN, 'password': 'pw',
            'id': 'demo', 'commit': SHA}
    r = c.post('/api/marketplace/custom-modules', json=dict(body, repo_url=f'https://{TOKEN}@github.com/a/b'))
    assert r.status_code == 400 and TOKEN not in r.get_data(as_text=True)
    assert c.post('/api/marketplace/custom-modules', json=dict(body, token='nope')).status_code == 400
    assert c.post('/api/marketplace/custom-modules', json=dict(body, commit='main')).status_code == 400
    assert c.post('/api/marketplace/custom-modules', json=dict(body, id='../x')).status_code == 400
    console['_CM_JOB'].update({'running': True})
    assert c.post('/api/marketplace/custom-modules', json=body).status_code == 409
    console['_CM_JOB'].clear()
    for path in ('/api/marketplace/custom-modules/nope/remove', '/api/marketplace/custom-modules/nope/update'):
        assert c.post(path, json={'password': 'pw', 'commit': SHA, 'token': TOKEN}).status_code == 404


def test_console_refuses_a_taken_port_or_subdomain(console, monkeypatch):
    c = console['_client']
    body = {'repo_url': 'https://github.com/jpat-12/demo', 'token': TOKEN}
    console['_cm_listening_ports'] = lambda: {18790: 'another program on this server'}
    r = c.post('/api/marketplace/custom-modules/check', json=body)
    assert r.status_code == 400 and 'Port 18790' in r.get_json()['error']
    console['_cm_listening_ports'] = lambda: {}
    monkeypatch.setattr(cm, 'github_manifest', lambda o, r, sha, t: json.dumps(_m(route={'subdomain': 'tak'})))
    r = c.post('/api/marketplace/custom-modules/check', json=body)
    assert r.status_code == 400 and 'infra-TAK service' in r.get_json()['error']


def test_page_rules():
    html = (REPO / 'templates' / 'marketplace.html').read_text()
    js = html[html.index('id="cm-job"'):]
    assert 'innerHTML' not in js and 'insertAdjacentHTML' not in js
    assert 'type="password" id="cm-token"' in html
    assert '<input type="checkbox" id="cm-remember">' in html          # off by default
    assert "remember_token:$('cm-remember').checked" in html
    assert 'never as root' in html
    # the operator is told before install that a module reaches every local port
    pv = html[html.index('id="cm-preview"'):html.index('id="cm-go-btn"')]
    assert 'Trusted code only' in pv and '127.0.0.1' in pv and 'Authentik' in pv
    assert 'login_reveal' not in html and 'login-hide' not in html


def test_every_write_route_is_password_gated():
    block = _block()
    for path, fn in re.findall(r"@app\.route\('([^']+)', methods=\['POST'\]\)\n@login_required\ndef (\w+)", block):
        body = block[block.index('def ' + fn):]
        body = body[:body.index('\n\n\n') if '\n\n\n' in body else len(body)]
        if fn in ('custom_modules_check_api', 'custom_modules_check_update_api'):
            assert '_cm_broker(' not in body and '_cm_job_start' not in body, fn   # change nothing on the box
            continue
        assert '_require_admin_password(data)' in body, fn


def test_agent_guide_matches_the_rules(console):
    r = console['_client'].get('/marketplace/custom-module-guide.md')
    assert r.status_code == 200 and 'attachment' in r.headers['Content-Disposition']
    guide = r.get_data(as_text=True)
    r.close()
    assert guide.startswith('# infra-TAK custom module')
    for key in ('manifest_version', 'id', 'install', 'install_args', 'service.exec', 'service.env', 'port',
                'route.subdomain'):
        assert f'`{key}`' in guide, key
    for word in cm.ENV_DENY - {'NOTIFY_SOCKET'}:
        assert f'`{word}`' in guide, word
    m = re.search(r'```json\n(.*?)\n```', guide, re.S)
    assert cm.check_manifest(json.loads(m.group(1)))['id'] == 'demo-board'
    assert 'checkout_dir' not in guide and 'as root' not in guide.replace('never as root', '')
    html = (REPO / 'templates' / 'marketplace.html').read_text()
    assert 'href="/marketplace/custom-module-guide.md"' in html
