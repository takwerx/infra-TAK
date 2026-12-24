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
"""ops #1421, step 2a-ii: the way in to the Wazuh dashboard (Authentik, then Caddy). Security G4.

Each test is one risk from the forecast: a host without Authentik, a skipped certificate check, an
application that is not admin-only (or not confirmed), a host written before the check, an uninstall
that leaves the host or the application behind, and a CA read that follows a link.
"""

import ast
import base64
import importlib.util
import json
import os
import pathlib
import re
import stat
import types
import urllib.request

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _load('takwerx_broker_ops1421_wayin', 'broker/takwerx_broker.py')
import modules.wazuh_server as S  # noqa: E402

DER = bytes([0x30, 0x82, 0x03, 0x10]) + bytes(range(256)) * 3        # 772 bytes, shaped like a certificate
DER_B64 = base64.b64encode(DER).decode()


def pem_of(der=DER):
    b = base64.b64encode(der).decode()
    return ('-----BEGIN CERTIFICATE-----\n' + ''.join(b[i:i + 64] + '\n' for i in range(0, len(b), 64))
            + '-----END CERTIFICATE-----\n')


# ── the broker action: the public CA, read with no link followed ──────────────────

@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / 'infratak-wazuh'
    (h / 'certs').mkdir(parents=True)
    h.chmod(0o750)
    monkeypatch.setattr(B, 'WSRV_HOME', str(h))
    monkeypatch.setattr(B, '_WSRV_UID', os.getuid())
    return h


def _ca():
    return B._do_wazuh_server({'op': 'wazuh_server', 'action': 'dashboard_ca'})


def test_the_ca_comes_back_as_one_line_of_base64_and_nothing_else(home):
    (home / 'certs' / 'root-ca.pem').write_text(pem_of())
    (home / 'certs' / 'root-ca.key').write_text('-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n')
    r = _ca()
    assert r == {'ok': True, 'der_b64': DER_B64}
    assert 'SECRET' not in json.dumps(r)


def test_the_action_takes_no_field(home):
    for extra in ({'path': '/etc/shadow'}, {'file': 'certs/admin-key.pem'}, {'x': 1}):
        with pytest.raises(B.Denied):
            B._check_wazuh_server(dict({'op': 'wazuh_server', 'action': 'dashboard_ca'}, **extra))
    B._check_wazuh_server({'op': 'wazuh_server', 'action': 'dashboard_ca'})


def test_a_link_in_place_of_the_file_returns_nothing(home, tmp_path):
    secret = tmp_path / 'root-only.txt'
    secret.write_text(pem_of())
    (home / 'certs' / 'root-ca.pem').symlink_to(secret)
    r = _ca()
    assert r['ok'] is False and 'der_b64' not in r


def test_a_link_in_place_of_the_certs_folder_returns_nothing(home, tmp_path):
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.mkdir()
    (elsewhere / 'root-ca.pem').write_text(pem_of())
    (home / 'certs').rmdir()
    (home / 'certs').symlink_to(elsewhere)
    assert _ca()['ok'] is False


def test_a_big_file_a_folder_and_a_pipe_are_refused(home):
    f = home / 'certs' / 'root-ca.pem'
    f.write_text(pem_of() + ('A' * 5000))
    assert _ca()['ok'] is False
    f.unlink()
    f.mkdir()
    assert _ca()['ok'] is False
    f.rmdir()
    os.mkfifo(f)
    assert _ca()['ok'] is False


@pytest.mark.parametrize('body', [
    '',
    'junk\n' + pem_of(),                                                  # text before the certificate
    pem_of() + pem_of(),                                                  # two certificates
    '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n',     # a key is never returned
    '-----BEGIN CERTIFICATE-----\nnot base64 !!\n-----END CERTIFICATE-----\n',
    '-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n',      # bad padding
])
def test_anything_that_is_not_exactly_one_certificate_is_refused(home, body):
    (home / 'certs' / 'root-ca.pem').write_text(body)
    r = _ca()
    assert r['ok'] is False and 'der_b64' not in r


def test_a_ca_file_that_root_does_not_own_is_refused(home, monkeypatch):
    (home / 'certs' / 'root-ca.pem').write_text(pem_of())
    assert _ca()['ok'] is True
    real = os.fstat

    def fstat(fd):
        st = real(fd)
        if stat.S_ISREG(st.st_mode):         # the folder stays root's; only the file has another owner
            l = list(st)
            l[4] = st.st_uid + 1
            return os.stat_result(l)
        return st
    monkeypatch.setattr(B.os, 'fstat', fstat)
    r = _ca()
    assert r['ok'] is False and 'der_b64' not in r


def test_a_folder_that_root_does_not_own_is_refused(home, monkeypatch):
    (home / 'certs' / 'root-ca.pem').write_text(pem_of())
    monkeypatch.setattr(B, '_WSRV_UID', os.getuid() + 1)
    assert _ca()['ok'] is False
    monkeypatch.setattr(B, '_WSRV_UID', os.getuid())
    home.chmod(0o770)
    assert _ca()['ok'] is False


# ── what the module accepts and writes ────────────────────────────────────────────

def test_only_a_certificate_shaped_value_is_accepted_and_the_pem_round_trips():
    assert S.valid_ca_der(DER_B64)
    pem = S.ca_pem(DER_B64)
    assert pem.startswith('-----BEGIN CERTIFICATE-----\n') and pem.endswith('-----END CERTIFICATE-----\n')
    assert all(len(x) <= 64 for x in pem.split('\n')[1:-2])
    body = ''.join(pem.split('\n')[1:-2])
    assert base64.b64decode(body) == DER
    for bad in (None, 7, '', 'AAAA', DER_B64 + 'A', base64.b64encode(b'\x31' + DER[1:]).decode(),
                'A' * 4000, DER_B64[:-4] + '!!!!', base64.b64encode(DER[:20]).decode()):
        assert S.valid_ca_der(bad) is False, repr(bad)[:40]
        assert S.ca_pem(bad) == ''


def test_the_module_and_the_broker_name_the_same_files():
    assert S.CA_FILE.startswith('/etc/caddy/') and S.CA_FILE.endswith('.pem')
    assert S.DASHBOARD_PORT == 5601 and S.DASHBOARD_TLS_NAME == 'wazuh.dashboard'
    assert re.search(r"127\.0\.0\.1:%d:%d" % (S.DASHBOARD_PORT, S.DASHBOARD_PORT),
                     (REPO / 'broker' / 'takwerx_broker.py').read_text())
    assert S.DASHBOARD_TLS_NAME in (REPO / 'broker' / 'takwerx_broker.py').read_text()


# ── the Caddy block ───────────────────────────────────────────────────────────────

FA = ['        forward_auth 127.0.0.1:9000 {', '            uri /outpost.goauthentik.io/auth/caddy', '        }']


def _vhost(authentik=True, ca=S.CA_FILE):
    lines = []
    S.append_caddy_vhost(lines, 'wazuh.example.org', authentik, '127.0.0.1:9000', 'request_header -X-Authentik-Username',
                         lambda root: lines.append('        # rescue ' + root), 'https://wazuh.example.org/', FA, ca_file=ca)
    return '\n'.join(lines)


def test_the_host_sends_every_request_through_authentik_and_checks_the_dashboard_certificate():
    t = _vhost()
    assert t.index('forward_auth') < t.index('reverse_proxy https://127.0.0.1:5601')
    assert f'tls_trusted_ca_certs {S.CA_FILE}' in t and 'tls_server_name wazuh.dashboard' in t
    assert 'insecure_skip_verify' not in t and 'tls_insecure' not in t
    assert '0.0.0.0' not in t and 'reverse_proxy /outpost.goauthentik.io/* 127.0.0.1:9000' in t
    assert t.count('{') == t.count('}')                                  # the block is balanced
    assert not re.search(r'^\s*(handle|@)', t, re.M), 'no branch that could skip forward_auth'


def test_without_authentik_the_host_answers_503_and_proxies_nothing():
    t = _vhost(authentik=False)
    assert 'respond' in t and '503' in t and 'reverse_proxy' not in t and 'forward_auth' not in t


def test_empty_forward_auth_lines_never_give_a_host_that_proxies_without_the_check():
    for fa in ((), [], None):
        lines = []
        S.append_caddy_vhost(lines, 'wazuh.example.org', True, '127.0.0.1:9000', 'request_header -X-Authentik-Username',
                             lambda root: lines.append('        # rescue ' + root), 'https://wazuh.example.org/', fa,
                             ca_file=S.CA_FILE)
        t = '\n'.join(lines)
        assert '503' in t and 'reverse_proxy' not in t and 'forward_auth' not in t, repr(fa)


def test_without_the_ca_file_the_host_is_never_written_bare():
    t = _vhost(ca='')
    assert '503' in t and 'reverse_proxy' not in t and 'insecure' not in t


# ── publish: the order, and what keeps the dashboard closed ───────────────────────

class Console:
    def __init__(self, ca=DER_B64, app_ok=True, settings=None, token='tok', config_dir='/nonexistent-ops1421'):
        self.settings = settings if settings is not None else {'fqdn': 'tak.example.org'}
        self.order, self.logs = [], []
        self.app_ok = app_ok
        self.dereg_ok = True
        self.ca = ca
        self.token = token
        self.ctx = {'CONFIG_DIR': config_dir, 'load_settings': lambda: self.settings, 'save_settings': self._save, 'audit': lambda *a: None,
                    '_wazuh_server_op': self._op, '_get_authentik_env_value': lambda s, k: self.token if k == 'AUTHENTIK_TOKEN' else '',
                    '_ensure_authentik_wazuh_app': self._app, 'generate_caddyfile': self._gen,
                    '_caddy_reload': lambda plog=None: self.order.append('reload') or True,
                    '_get_service_domain': lambda s, k: 'wazuh.example.org',
                    '_deregister_authentik_proxy_app': self._dereg,
                    '_w1_reassert_app_mfa': lambda plog: self.order.append('mfa') or True}

    def _save(self, s):
        self.settings = s

    def _op(self, req, timeout):
        self.order.append(req['action'])
        if req['action'] == 'dashboard_ca':
            return {'ok': bool(self.ca), 'der_b64': self.ca} if self.ca else {'ok': False, 'error': 'no'}
        return {'ok': True}

    def _app(self, fqdn, token, plog=None, settings=None):
        self.order.append('app')
        return self.app_ok

    def _gen(self, s):
        # what the Caddyfile writer would see at this moment
        self.order.append('gen:published' if S.published(s) else 'gen:closed')

    def _dereg(self, s, slug, name, plog=None):
        self.order.append(f'dereg:{slug}:{name}:{"record" if S.SETTINGS_KEY in s else "gone"}')
        return self.dereg_ok


@pytest.fixture(autouse=True)
def _no_cache(monkeypatch):
    S._CACHE.update({'at': 0.0, 'val': None})
    monkeypatch.setattr(S._agent, 'installed_info', lambda ctx: (False, ''))
    yield


def test_publish_records_the_ca_makes_the_app_and_only_then_writes_the_host():
    c = Console()
    assert S.publish(c.ctx, c.logs.append) is True
    assert c.order == ['dashboard_ca', 'app', 'mfa', 'gen:published', 'reload']
    assert c.settings[S.SETTINGS_KEY]['dashboard_ca'] == DER_B64 and c.settings[S.SETTINGS_KEY]['published'] is True


def test_the_mfa_binding_is_checked_before_the_host_is_written_not_after():
    c = Console()
    assert S.publish(c.ctx, c.logs.append) is True
    assert c.order.index('mfa') < c.order.index('gen:published') < c.order.index('reload')


def test_an_mfa_check_that_raises_is_said_in_the_log_and_never_raises_out_of_publish():
    c = Console()
    c.ctx['_w1_reassert_app_mfa'] = lambda plog: (_ for _ in ()).throw(RuntimeError('boom'))
    assert S.publish(c.ctx, c.logs.append) is True
    assert any('Could not check the MFA requirement' in m for m in c.logs)


def test_an_application_that_is_not_confirmed_admin_only_keeps_the_host_unwritten():
    c = Console(app_ok=False)
    assert S.publish(c.ctx, c.logs.append) is False
    assert 'gen:published' not in c.order and 'reload' not in c.order
    assert c.settings[S.SETTINGS_KEY]['published'] is False and not S.published(c.settings)


def test_no_authentik_token_keeps_the_dashboard_closed_and_never_asks_for_an_app():
    c = Console(token='')
    assert S.publish(c.ctx, c.logs.append) is False and 'app' not in c.order and not S.published(c.settings)


def test_no_fqdn_keeps_the_dashboard_closed():
    c = Console(settings={})
    assert S.publish(c.ctx, c.logs.append) is False and 'app' not in c.order


@pytest.mark.parametrize('bad', ['', 'not base64', DER_B64[:-4] + '!!!!'])
def test_a_ca_that_the_broker_did_not_give_or_is_not_a_certificate_keeps_the_dashboard_closed(bad):
    c = Console(ca=bad)
    assert S.publish(c.ctx, c.logs.append) is False and 'app' not in c.order and not S.published(c.settings)


def test_a_failure_inside_publish_never_raises_and_leaves_the_dashboard_closed():
    c = Console()
    c.ctx['generate_caddyfile'] = lambda s: (_ for _ in ()).throw(RuntimeError('boom'))
    assert S.publish(c.ctx, c.logs.append) is False
    assert any('stays closed' in m for m in c.logs)


@pytest.mark.parametrize('why', ['app', 'ca', 'token', 'raise'])
def test_a_host_that_was_live_is_taken_out_of_caddy_when_it_cannot_be_confirmed_again(why):
    c = Console()
    assert S.publish(c.ctx, c.logs.append) is True
    c.order.clear()
    if why == 'app':
        c.app_ok = False
    elif why == 'ca':
        c.ca = ''
    elif why == 'token':
        c.token = ''
    else:
        c.ctx['_ensure_authentik_wazuh_app'] = lambda *a, **k: (_ for _ in ()).throw(OSError('down'))
    assert S.publish(c.ctx, c.logs.append) is False
    assert c.order[-2:] == ['gen:closed', 'reload'], 'the running Caddy still had the old host'
    assert not S.published(c.settings) and any('now closed' in m for m in c.logs)


def test_published_needs_both_the_flag_and_a_valid_ca():
    assert not S.published({}) and not S.published({S.SETTINGS_KEY: {'published': True}})
    assert not S.published({S.SETTINGS_KEY: {'dashboard_ca': DER_B64}})
    assert not S.published({S.SETTINGS_KEY: {'published': True, 'dashboard_ca': 'AAAA'}})
    assert S.published({S.SETTINGS_KEY: {'published': True, 'dashboard_ca': DER_B64}})


def test_deploy_still_finishes_when_the_way_in_fails():
    c = Console(app_ok=False)
    c.ctx['_wazuh_server_op'] = lambda req, timeout: (
        {'ok': True, 'problems': [], 'ram_free_mb': 12000, 'disk_free_gb': 44} if req['action'] == 'preflight'
        else c._op(req, timeout))
    job = {}
    S.deploy(c.ctx, job, {'where': 'same', 'server': 'wazuh.example.org', 'allow': [], 'connect_agent': False})
    assert job.get('complete') is True and c.settings[S.SETTINGS_KEY]['published'] is False
    assert c.order.index('up') < c.order.index('dashboard_ca') < c.order.index('app'), 'the stack is up before the way in'


def test_uninstall_drops_the_record_then_the_host_then_the_application(tmp_path):
    c = Console(config_dir=str(tmp_path))
    S.publish(c.ctx, c.logs.append)
    c.order.clear()
    r = S.uninstall(c.ctx, {}, {})
    assert r['success'] is True
    assert c.order[:2] == ['uninstall', 'gen:closed'], 'the Caddyfile is written after the record is gone'
    assert 'reload' in c.order and f'dereg:{S.APP_SLUG}:{S.PROVIDER_NAME}:gone' in c.order
    assert S.SETTINGS_KEY not in c.settings
    assert 'Caddy host removed' in r['steps'] and 'Authentik application removed' in r['steps']


def test_uninstall_finishes_and_says_what_to_do_by_hand_when_authentik_is_down(tmp_path):
    c = Console(config_dir=str(tmp_path))
    c.ctx['_deregister_authentik_proxy_app'] = lambda *a, **k: (_ for _ in ()).throw(OSError('down'))
    r = S.uninstall(c.ctx, {}, {})
    assert r['success'] is True and any('by hand' in x for x in r['steps']) and S.SETTINGS_KEY not in c.settings


def test_uninstall_says_the_application_was_removed_only_when_authentik_said_so(tmp_path):
    c = Console(config_dir=str(tmp_path))
    c.dereg_ok = False
    r = S.uninstall(c.ctx, {}, {})
    assert r['success'] is True
    assert 'Authentik application removed' not in r['steps']
    assert any('could not be removed' in x and 'by hand' in x for x in r['steps'])


def test_a_caddy_reload_that_fails_is_not_reported_as_the_host_removed(tmp_path):
    c = Console(config_dir=str(tmp_path))
    c.ctx['_caddy_reload'] = lambda plog=None: False
    r = S.uninstall(c.ctx, {}, {})
    assert 'Caddy host removed' not in r['steps'] and any('Caddy' in x for x in r['steps'])
    assert 'Authentik application removed' in r['steps'], 'the next step still runs'


def test_the_authentik_removal_returns_the_true_result(monkeypatch):
    tree = ast.parse(APP)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_deregister_authentik_proxy_app')
    state = {'fail': set()}
    sent = []

    def urlopen(req, timeout=0):
        m, url = req.get_method(), req.full_url
        sent.append((m, url))
        if m == 'GET':
            return _Resp({'provider': 7})
        for key in state['fail']:
            if key in url:
                raise _Err(500)
        return _Resp({})
    monkeypatch.setattr(urllib.request, 'urlopen', urlopen)
    ns = {'json': json, '_get_authentik_env_value': lambda s, k: 'tok', '_get_authentik_api_url': lambda s: 'http://ak',
          '_outpost_remove_providers_safe': lambda *a, **k: None}
    exec(compile(ast.Module([fn], []), 'app.py', 'exec'), ns)
    dereg = ns['_deregister_authentik_proxy_app']
    assert dereg({}, 'wazuh', 'Wazuh Proxy') is True
    state['fail'] = {'core/applications/wazuh/'}
    assert dereg({}, 'wazuh', 'Wazuh Proxy') is False, 'a failed DELETE of the application is not a success'
    state['fail'] = {'providers/proxy/7/'}
    assert dereg({}, 'wazuh', 'Wazuh Proxy') is False, 'nor a failed DELETE of the provider'


def test_the_page_tells_the_truth_about_the_dashboard():
    c = Console()
    assert S._dashboard_host(c.ctx) == ''
    S.publish(c.ctx, c.logs.append)
    assert S._dashboard_host(c.ctx) == 'wazuh.example.org'
    assert S._dashboard_host({}) == ''                     # a broken ctx never breaks the status page


# ── app.py: the Authentik application is admin-only and confirmed ─────────────────

class _Resp:
    def __init__(self, data):
        self._d = json.dumps(data).encode()

    def read(self):
        return self._d


class _Err(Exception):
    def __init__(self, code):
        self.code = code


class FakeAuthentik:
    def __init__(self, policy=True, bind_fails=False, mode_back='all', bound=False, provider_exists=False,
                 app_exists=False):
        self.policy, self.bind_fails, self.mode_back = policy, bind_fails, mode_back
        self.bindings = [{'policy': 'pol1', 'enabled': True, 'negate': False}] if bound else []
        self.provider_exists, self.app_exists = provider_exists, app_exists
        self.sent = []

    def urlopen(self, req, timeout=0):
        url, method = req.full_url, req.get_method()
        body = json.loads(req.data) if req.data else None
        if method != 'GET':
            self.sent.append((method, url.split('/api/v3/')[1], body))
        path = url.split('/api/v3/')[1]
        if path.startswith('flows/instances/?designation=authorization'):
            return _Resp({'results': [{'pk': 'f1', 'slug': 'default-provider-authorization-implicit-consent'}]})
        if path.startswith('flows/instances/?designation=invalidation'):
            return _Resp({'results': [{'pk': 'f2', 'slug': 'default-invalidation-flow'}]})
        if path == 'providers/proxy/' and method == 'POST':
            if self.provider_exists:
                raise _Err(400)
            return _Resp({'pk': 7})
        if path.startswith('providers/proxy/?search='):
            return _Resp({'results': [{'pk': 7, 'name': 'Wazuh Proxy', 'access_token_validity': 'hours=24'}]})
        if path.startswith('providers/proxy/7/') and method == 'PATCH':
            return _Resp({})
        if path == 'core/applications/' and method == 'POST':
            if self.app_exists:
                raise _Err(400)
            return _Resp({})
        if path == 'core/applications/wazuh/' and method == 'PATCH':
            return _Resp({})
        if path == 'core/applications/wazuh/':
            return _Resp({'pk': 'app1', 'policy_engine_mode': self.mode_back})
        if path.startswith('policies/all/'):
            return _Resp({'results': [{'pk': 'pol1', 'name': 'Allow authentik Admins'}] if self.policy else []})
        if path == 'policies/bindings/' and method == 'POST':
            if self.bind_fails:
                raise _Err(500)
            self.bindings.append({'policy': 'pol1', 'enabled': True, 'negate': False})
            return _Resp({})
        if path.startswith('policies/bindings/?target=app1'):
            return _Resp({'results': list(self.bindings)})
        raise AssertionError(f'unexpected Authentik call {method} {path}')


def _ensure_func(monkeypatch, fake, logs):
    tree = ast.parse(APP)
    ns = {'json': json, 'urllib': urllib,
          '_get_authentik_api_url': lambda s: 'http://ak.test', '_pub_hostport': lambda h: h,
          '_get_service_domain': lambda s, k: 'wazuh.example.org',
          '_outpost_add_providers_safe': lambda *a, **k: logs.append('outpost'),
          'mod_registry': types.SimpleNamespace(wazuh_server=S)}
    for n in tree.body:
        name = n.name if isinstance(n, ast.FunctionDef) else None
        if isinstance(n, ast.Assign):
            name = next((t.id for t in n.targets if isinstance(t, ast.Name)), None)
        if name in ('_PROXY_SESSION_VALIDITY', '_AUTHENTIK_DEFAULT_ACCESS_TOKEN_VALIDITY',
                    '_proxy_session_validity_to_write'):
            exec(compile(ast.Module([n], []), 'app.py', 'exec'), ns)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_ensure_authentik_wazuh_app')
    exec(compile(ast.Module([fn], []), 'app.py', 'exec'), ns)
    monkeypatch.setattr(urllib.request, 'urlopen', fake.urlopen)
    return ns['_ensure_authentik_wazuh_app']


def _run(monkeypatch, **kw):
    fake, logs = FakeAuthentik(**kw), []
    ok = _ensure_func(monkeypatch, fake, logs)('example.org', 'tok', plog=logs.append, settings={})
    return ok, fake, logs


def test_a_new_application_is_made_in_mode_all_bound_to_the_admin_policy_first_and_confirmed(monkeypatch):
    ok, fake, logs = _run(monkeypatch)
    assert ok is True and 'outpost' in logs
    (app,) = [b for m, p, b in fake.sent if p == 'core/applications/']
    assert app['slug'] == 'wazuh' and app['policy_engine_mode'] == 'all'
    (bind,) = [b for m, p, b in fake.sent if p == 'policies/bindings/']
    assert bind['policy'] == 'pol1' and bind['target'] == 'app1' and bind['order'] == 0 and bind['negate'] is False
    prov = [b for m, p, b in fake.sent if p == 'providers/proxy/'][0]
    assert prov['mode'] == 'forward_single' and prov['external_host'] == 'https://wazuh.example.org'


def test_a_second_run_does_not_bind_twice_and_updates_what_exists(monkeypatch):
    ok, fake, logs = _run(monkeypatch, bound=True, provider_exists=True, app_exists=True)
    assert ok is True
    assert not [1 for m, p, b in fake.sent if p == 'policies/bindings/']
    assert [b for m, p, b in fake.sent if m == 'PATCH' and p == 'core/applications/wazuh/'][0]['policy_engine_mode'] == 'all'
    assert any(m == 'PATCH' and p == 'providers/proxy/7/' for m, p, b in fake.sent)


def test_no_admin_policy_means_not_restricted_and_not_ok(monkeypatch):
    ok, fake, logs = _run(monkeypatch, policy=False)
    assert ok is False and any('NOT restricted' in m for m in logs)


def test_a_bind_that_fails_means_not_ok(monkeypatch):
    ok, fake, logs = _run(monkeypatch, bind_fails=True)
    assert ok is False


def test_a_mode_that_did_not_stick_means_not_ok(monkeypatch):
    ok, fake, logs = _run(monkeypatch, mode_back='any')
    assert ok is False and any('NOT confirmed admin-only' in m for m in logs)


def test_no_token_or_fqdn_is_not_ok(monkeypatch):
    fake, logs = FakeAuthentik(), []
    f = _ensure_func(monkeypatch, fake, logs)
    assert f('', 'tok') is False and f('example.org', '') is False and not fake.sent


# ── app.py is wired, and the Caddy block can not skip the check ───────────────────

def test_app_py_is_wired_for_the_way_in():
    assert "'wazuh': 'wazuh'," in APP.split('SERVICE_DOMAIN_DEFAULTS = {')[1].split('}')[0]
    assert "'_ensure_authentik_wazuh_app': _ensure_authentik_wazuh_app" in APP
    assert "REMOTE_ASSIST_OIDC_SLUG, 'wazuh']" in APP, 'the converge logs the slug as admin-only'
    assert "'Wazuh Proxy'" in APP.split('_INFRATAK_PROXY_PROVIDER_NAMES = frozenset({')[1].split('})')[0]
    assert 'def _wazuh_stage_dashboard_ca(' in APP


def test_the_caddyfile_writes_the_host_only_when_published_and_the_ca_file_is_staged():
    blk = APP.split('# ops #1421 2a-ii (Security G4)')[1].split("nb_mod = modules.get('netbird'")[0]
    assert 'mod_registry.wazuh_server.published(settings)' in blk
    assert blk.index('published(settings)') < blk.index('_wazuh_stage_dashboard_ca(settings)') < blk.index('append_caddy_vhost')
    assert 'if wz_ca:' in blk and 'ca_file=wz_ca' in blk
    assert 'insecure' not in blk.lower()


def test_staging_writes_a_public_file_only_when_it_differs_and_gives_nothing_on_failure(monkeypatch):
    tree = ast.parse(APP)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_wazuh_stage_dashboard_ca')
    files, writes = {}, []

    def write(path, content, perm=None, **k):
        writes.append((path, perm))
        files[path] = content
    ns = {'mod_registry': types.SimpleNamespace(wazuh_server=S), '_read_priv': lambda p: files.get(p, ''),
          '_write_priv': write}
    exec(compile(ast.Module([fn], []), 'app.py', 'exec'), ns)
    stage = ns['_wazuh_stage_dashboard_ca']
    st = {S.SETTINGS_KEY: {'dashboard_ca': DER_B64, 'published': True}}
    assert stage(st) == S.CA_FILE and writes == [(S.CA_FILE, 0o644)] and files[S.CA_FILE] == pem_of()
    assert stage(st) == S.CA_FILE and len(writes) == 1, 'the same file is not written again'
    assert stage({}) == '' and stage({S.SETTINGS_KEY: {'dashboard_ca': 'AAAA'}}) == ''
    ns['_write_priv'] = lambda *a, **k: (_ for _ in ()).throw(OSError('no'))
    files.clear()
    assert stage(st) == '', 'a file that cannot be written means no host'
