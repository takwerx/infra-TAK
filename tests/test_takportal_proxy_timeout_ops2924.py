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
"""ops #2924: a timed-out Authentik proxy provider POST must not leave TAK Portal with no application.

The TAK Portal deploy POSTed the proxy provider with a 10 s timeout. On a slow host the POST timed
out on the client but finished on the server. The deploy logged "Proxy provider error: timed out",
made no application (it needs the provider id), said "deployed successfully", and takportal answered
404 for good.

The fix: the provider POST retries with a longer timeout and looks the provider up by its exact name
after a timeout; the application is made, and checked, from that; the deploy fails (not "success")
when no application exists at the end; and the console-start heal makes a missing application for a
provider that is already there (the state of a box that hit this).

app.py cannot be imported in a test, so the functions are cut out of it and run against a stand-in
Authentik. The stand-in refuses a PATCH of a proxy provider that has no `mode` (HTTP 400 on Authentik
2026.8.5, ops #708).
"""
import ast
import json
import pathlib
import socket
import urllib.error
import urllib.request

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
AK = 'http://127.0.0.1:9090'
HEADERS = {'Authorization': 'Bearer t'}
BODY = {'name': 'TAK Portal Proxy', 'authorization_flow': 'f1', 'invalidation_flow': 'f2',
        'external_host': 'https://takportal.example.com', 'mode': 'forward_single',
        'access_token_validity': 'hours=24', 'cookie_domain': '.example.com'}

_HELPERS = ('_ak_find_proxy_provider', '_ak_ensure_proxy_provider', '_ak_get_application',
            '_ak_ensure_proxy_app', '_ak_ensure_takportal_app')


def _func_src(name):
    found = [ast.get_source_segment(APP, n) for n in ast.walk(TREE)
             if isinstance(n, ast.FunctionDef) and n.name == name]
    assert found, f'{name} is missing from app.py (ops #2924)'
    return found[0]


class _Answer:
    def __init__(self, body):
        self._body = body

    def read(self):
        return self._body


def _http(code, url='x'):
    return urllib.error.HTTPError(url, code, 'err', {}, None)


class FakeAuthentik:
    """Providers and applications. Faults are queued: ('provider_post', 'timeout_but_made') means the
    next provider POST is made on the server and the client gets a timeout."""

    def __init__(self):
        self.providers = {}      # pk -> dict
        self.apps = {}           # slug -> dict
        self.faults = []
        self.calls = []
        self.timeouts = []       # the timeout of each provider POST
        self._next = 10

    def fault(self, kind):
        return self.faults and self.faults[0][0] == kind and self.faults.pop(0)[1]

    def urlopen(self, req, timeout=0):
        url, method = req.full_url, req.get_method()
        body = json.loads(req.data.decode()) if req.data else None
        self.calls.append((method, url.replace(AK, ''), body))
        if url.startswith(f'{AK}/api/v3/providers/proxy/?'):
            return _Answer(json.dumps({'results': list(self.providers.values())}).encode())
        if url == f'{AK}/api/v3/providers/proxy/' and method == 'POST':
            self.timeouts.append(timeout)
            how = self.fault('provider_post')
            if any(p['name'] == body['name'] for p in self.providers.values()):
                raise _http(400, url)
            if how in ('timeout', 'timeout_but_made', 'http500'):
                if how == 'timeout_but_made':
                    self._make_provider(body)
                raise (_http(500, url) if how == 'http500' else socket.timeout('timed out'))
            return _Answer(json.dumps(self._make_provider(body)).encode())
        if '/api/v3/providers/proxy/' in url and method == 'PATCH':
            pk = int(url.rstrip('/').rsplit('/', 1)[1])
            if 'mode' not in body:          # Authentik 2026.8.5, ops #708
                raise _http(400, url)
            self.providers[pk].update(body)
            return _Answer(b'{}')
        if url == f'{AK}/api/v3/core/applications/' and method == 'POST':
            how = self.fault('app_post')
            if body['slug'] in self.apps:
                raise _http(400, url)
            if how in ('timeout', 'timeout_but_made'):
                if how == 'timeout_but_made':
                    self.apps[body['slug']] = dict(body)
                raise socket.timeout('timed out')
            self.apps[body['slug']] = dict(body)
            return _Answer(b'{}')
        if '/api/v3/core/applications/' in url:
            slug = url.rstrip('/').rsplit('/', 1)[1]
            if method == 'PATCH':
                self.apps[slug].update(body)
                return _Answer(b'{}')
            if slug in self.apps:
                return _Answer(json.dumps(self.apps[slug]).encode())
            raise _http(404, url)
        raise AssertionError(f'unexpected call {method} {url}')

    def _make_provider(self, body):
        self._next += 1
        prov = dict(body, pk=self._next)
        self.providers[self._next] = prov
        return prov


def _ns(monkeypatch, fake, extra_names=()):
    ns = {'json': json, 'time': __import__('time')}
    for name in _HELPERS:
        if any(isinstance(n, ast.FunctionDef) and n.name == name for n in ast.walk(TREE)):
            exec(_func_src(name), ns)
    for name in extra_names:
        exec(_func_src(name), ns)
    monkeypatch.setattr(urllib.request, 'urlopen', fake.urlopen)
    monkeypatch.setattr(ns['time'], 'sleep', lambda s: None)
    return ns


def _logs():
    lines = []
    return lines, lines.append


# ── the provider POST ────────────────────────────────────────────────────────

def test_timeout_but_server_made_it_gives_the_provider(monkeypatch):
    """The incident: the POST times out on the client, the server made the provider."""
    fake = FakeAuthentik()
    fake.faults = [('provider_post', 'timeout_but_made')]
    ns = _ns(monkeypatch, fake)
    lines, log = _logs()
    pk = ns['_ak_ensure_proxy_provider'](AK, HEADERS, BODY, log)
    assert pk == next(iter(fake.providers))
    assert len(fake.providers) == 1            # no second provider


def test_timeout_then_ok_retries_with_a_longer_timeout(monkeypatch):
    fake = FakeAuthentik()
    fake.faults = [('provider_post', 'timeout')]
    ns = _ns(monkeypatch, fake)
    pk = ns['_ak_ensure_proxy_provider'](AK, HEADERS, BODY, None)
    assert pk in fake.providers
    assert len(fake.timeouts) == 2 and fake.timeouts[1] > fake.timeouts[0] >= 30


def test_server_error_then_ok(monkeypatch):
    fake = FakeAuthentik()
    fake.faults = [('provider_post', 'http500')]
    ns = _ns(monkeypatch, fake)
    assert ns['_ak_ensure_proxy_provider'](AK, HEADERS, BODY, None) in fake.providers


def test_two_timeouts_and_no_provider_gives_none(monkeypatch):
    fake = FakeAuthentik()
    fake.faults = [('provider_post', 'timeout'), ('provider_post', 'timeout')]
    ns = _ns(monkeypatch, fake)
    lines, log = _logs()
    assert ns['_ak_ensure_proxy_provider'](AK, HEADERS, BODY, log) is None
    assert any('Proxy provider error' in l for l in lines)


def test_existing_provider_is_used_and_patched_with_mode(monkeypatch):
    fake = FakeAuthentik()
    fake._make_provider(dict(BODY, external_host='https://old.example.com'))
    ns = _ns(monkeypatch, fake)
    pk = ns['_ak_ensure_proxy_provider'](AK, HEADERS, BODY, None)
    assert fake.providers[pk]['external_host'] == 'https://takportal.example.com'
    patches = [c for c in fake.calls if c[0] == 'PATCH']
    assert patches and all('mode' in c[2] for c in patches)


def test_400_means_exists_and_the_patch_carries_mode(monkeypatch):
    """The list is empty on first look (Authentik was slow), then the POST says 400: use that provider."""
    fake = FakeAuthentik()
    prov = fake._make_provider(dict(BODY, external_host='https://old.example.com'))
    ns = _ns(monkeypatch, fake)
    seen = {'n': 0}
    real_find = ns['_ak_find_proxy_provider']

    def find(ak, h, name):
        seen['n'] += 1
        return None if seen['n'] == 1 else real_find(ak, h, name)
    ns['_ak_find_proxy_provider'] = find
    pk = ns['_ak_ensure_proxy_provider'](AK, HEADERS, BODY, None)
    assert pk == prov['pk']
    assert fake.providers[pk]['external_host'] == 'https://takportal.example.com'


# ── the application ──────────────────────────────────────────────────────────

def test_application_is_made(monkeypatch):
    fake = FakeAuthentik()
    ns = _ns(monkeypatch, fake)
    assert ns['_ak_ensure_takportal_app'](AK, HEADERS, 11, None) is True
    assert fake.apps['tak-portal']['provider'] == 11


def test_application_timeout_but_made_is_found(monkeypatch):
    fake = FakeAuthentik()
    fake.faults = [('app_post', 'timeout_but_made')]
    ns = _ns(monkeypatch, fake)
    assert ns['_ak_ensure_takportal_app'](AK, HEADERS, 11, None) is True
    assert list(fake.apps) == ['tak-portal']


def test_application_never_made_is_false(monkeypatch):
    fake = FakeAuthentik()
    fake.faults = [('app_post', 'timeout')] * 3
    ns = _ns(monkeypatch, fake)
    assert ns['_ak_ensure_takportal_app'](AK, HEADERS, 11, None) is False
    assert fake.apps == {}


def test_application_on_another_provider_repoints_only_in_deploy(monkeypatch):
    fake = FakeAuthentik()
    fake.apps['tak-portal'] = {'slug': 'tak-portal', 'provider': 5}
    ns = _ns(monkeypatch, fake)
    assert ns['_ak_ensure_takportal_app'](AK, HEADERS, 11, None) is True      # heal: operator's choice
    assert fake.apps['tak-portal']['provider'] == 5
    assert ns['_ak_ensure_takportal_app'](AK, HEADERS, 11, None, repoint=True) is True   # deploy
    assert fake.apps['tak-portal']['provider'] == 11


def test_application_with_no_provider_is_set(monkeypatch):
    fake = FakeAuthentik()
    fake.apps['tak-portal'] = {'slug': 'tak-portal', 'provider': None}
    ns = _ns(monkeypatch, fake)
    assert ns['_ak_ensure_takportal_app'](AK, HEADERS, 11, None) is True
    assert fake.apps['tak-portal']['provider'] == 11


# ── the deploy ───────────────────────────────────────────────────────────────

def test_deploy_uses_the_helpers_and_fails_without_an_application():
    src = _func_src('run_takportal_deploy')
    assert '_ak_ensure_proxy_provider(' in src and '_ak_ensure_takportal_app(' in src
    assert 'timeout=10)\n                        provider_pk = json_mod.loads' not in src
    fail = src.index('if not forward_auth_ok')
    assert fail < src.index('TAK Portal deployed successfully!')
    block = src[fail:src.index('TAK Portal deployed successfully!')]
    assert "takportal_deploy_status.update({'running': False, 'error': True})" in block
    assert 'return' in block


# ── the heal (box already in the broken state) ───────────────────────────────

def _heal_ns(monkeypatch, fake):
    ns = _ns(monkeypatch, fake, extra_names=('_sync_authentik_takportal_provider_url',))
    ns.update({'_get_authentik_api_url': lambda s: AK,
               '_get_authentik_env_value': lambda s, k: 't' if k == 'AUTHENTIK_BOOTSTRAP_TOKEN' else '',
               '_pub_hostport': lambda h, s=None: h,
               '_get_service_domain': lambda s, n: 'takportal.example.com',
               '_PROXY_SESSION_VALIDITY': 'hours=24',
               '_outpost_add_providers_safe': lambda *a, **k: None,
               '_repair_embedded_outpost_all_apps': lambda *a, **k: None})
    return ns


def test_heal_makes_the_application_when_only_the_provider_exists(monkeypatch):
    """The state in the incident: provider 'TAK Portal Proxy', no application."""
    fake = FakeAuthentik()
    prov = fake._make_provider(BODY)
    ns = _heal_ns(monkeypatch, fake)
    ns['_sync_authentik_takportal_provider_url']({'fqdn': 'example.com'})
    assert fake.apps.get('tak-portal', {}).get('provider') == prov['pk']


def test_heal_leaves_a_good_application_alone(monkeypatch):
    fake = FakeAuthentik()
    prov = fake._make_provider(BODY)
    fake.apps['tak-portal'] = {'slug': 'tak-portal', 'provider': prov['pk'], 'open_in_new_tab': False}
    ns = _heal_ns(monkeypatch, fake)
    ns['_sync_authentik_takportal_provider_url']({'fqdn': 'example.com'})
    assert fake.apps['tak-portal'] == {'slug': 'tak-portal', 'provider': prov['pk'], 'open_in_new_tab': False}
    assert not [c for c in fake.calls if c[0] in ('POST', 'PATCH')]
