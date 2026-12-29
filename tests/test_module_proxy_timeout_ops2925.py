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
"""ops #2925: a timed-out Authentik proxy provider POST must not leave Node-RED, WebODM, TVR or
Fed Hub with a provider and no application (same bug as TAK Portal, ops #2924).

Each deploy POSTed the proxy provider with a 10 s timeout. On a slow host the POST timed out on the
client but finished on the server. The deploy logged "Proxy provider error: timed out", made no
application (it needs the provider id), returned True and said "deployed". The site answered 404.

The fix: the four `_ensure_authentik_*_app` functions use the #2924 provider helper (look-up by exact
name after a timeout, one longer retry) and one application helper, return True only when Authentik
lists the application at the end, and each deploy fails (not "deployed") when it returns False.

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

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TVR = (REPO / 'modules' / 'tvr.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
AK = 'http://127.0.0.1:9090'
FQDN = 'example.com'

_HELPERS = ('_ak_find_proxy_provider', '_ak_ensure_proxy_provider', '_ak_get_application',
            '_ak_ensure_proxy_app', '_ak_ensure_forward_auth_app')

# function, provider name, application name, slug, host the provider must carry
MODULES = {
    'nodered': ('_ensure_authentik_nodered_app', 'Node-RED Proxy', 'Node-RED', 'node-red', 'nodered.example.com'),
    'webodm': ('_ensure_authentik_webodm_app', 'WebODM Proxy', 'WebODM', 'webodm', 'webodm.example.com'),
    'tvr': ('_ensure_authentik_tvr_app', 'TAK Video Restreamer Proxy', 'TAK Video Restreamer',
            'tak-video-restreamer', 'stream.example.com'),
    'fedhub': ('_ensure_authentik_fedhub_proxy_app', 'Federation Hub Proxy', 'Federation Hub',
               'federation-hub', 'fedhub.example.com'),
}
EACH = pytest.mark.parametrize('mod', sorted(MODULES))


def _func_src(name):
    found = [ast.get_source_segment(APP, n) for n in ast.walk(TREE)
             if isinstance(n, ast.FunctionDef) and n.name == name]
    assert found, f'{name} is missing from app.py (ops #2925)'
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


def _run(monkeypatch, fake, mod):
    """Run the real _ensure_authentik_<mod>_app against the stand-in. Returns (result, log lines, ns)."""
    ns = {'json': json, 'time': __import__('time'),
          '_get_authentik_api_url': lambda s: AK,
          '_pub_hostport': lambda h, s=None: h,
          '_get_service_domain': lambda s, n: f'{n}.{FQDN}',
          '_PROXY_SESSION_VALIDITY': 'hours=24',
          'outpost': [], 'policies': []}
    ns['_outpost_add_providers_safe'] = lambda ak, h, pks, plog=None: ns['outpost'].append(list(pks))
    ns['_ensure_app_access_policies'] = lambda ak, h, plog=None: ns['policies'].append(True)
    for name in _HELPERS:
        if any(isinstance(n, ast.FunctionDef) and n.name == name for n in ast.walk(TREE)):
            exec(_func_src(name), ns)
    func = MODULES[mod][0]
    exec(_func_src(func), ns)
    monkeypatch.setattr(urllib.request, 'urlopen', fake.urlopen)
    monkeypatch.setattr(ns['time'], 'sleep', lambda s: None)
    lines = []
    # settings=None: the functions then build the host from the fqdn and skip the WebODM OIDC part.
    out = ns[func](FQDN, 't', plog=lines.append, flow_pk='f1', inv_flow_pk='f2', settings=None)
    return out, lines, ns


# ── the provider POST ────────────────────────────────────────────────────────

@EACH
def test_timeout_but_server_made_the_provider_gives_provider_and_application(monkeypatch, mod):
    """The incident: the POST times out on the client, the server made the provider."""
    _f, pname, aname, slug, host = MODULES[mod]
    fake = FakeAuthentik()
    fake.faults = [('provider_post', 'timeout_but_made')]
    out, lines, ns = _run(monkeypatch, fake, mod)
    assert out is True
    assert len(fake.providers) == 1                           # no second provider
    prov = next(iter(fake.providers.values()))
    assert prov['name'] == pname and prov['external_host'] == f'https://{host}'
    assert fake.apps[slug]['provider'] == prov['pk'] and fake.apps[slug]['name'] == aname
    assert ns['outpost'] == [[prov['pk']]]


@EACH
def test_timeout_then_ok_still_makes_the_application(monkeypatch, mod):
    _f, pname, aname, slug, host = MODULES[mod]
    fake = FakeAuthentik()
    fake.faults = [('provider_post', 'timeout')]
    out, lines, ns = _run(monkeypatch, fake, mod)
    assert out is True and slug in fake.apps


@EACH
def test_server_error_then_ok(monkeypatch, mod):
    fake = FakeAuthentik()
    fake.faults = [('provider_post', 'http500')]
    out, lines, ns = _run(monkeypatch, fake, mod)
    assert out is True and MODULES[mod][3] in fake.apps


@EACH
def test_two_timeouts_and_no_provider_is_false(monkeypatch, mod):
    """Authentik never made the provider: the deploy must hear False, not True."""
    fake = FakeAuthentik()
    fake.faults = [('provider_post', 'timeout'), ('provider_post', 'timeout')]
    out, lines, ns = _run(monkeypatch, fake, mod)
    assert out is False
    assert fake.apps == {}
    assert any('Could not create or find' in l for l in lines)


# ── the application ──────────────────────────────────────────────────────────

@EACH
def test_application_timeout_but_made_is_found(monkeypatch, mod):
    fake = FakeAuthentik()
    fake.faults = [('app_post', 'timeout_but_made')]
    out, lines, ns = _run(monkeypatch, fake, mod)
    assert out is True and list(fake.apps) == [MODULES[mod][3]]


@EACH
def test_application_never_made_is_false_and_says_so(monkeypatch, mod):
    fake = FakeAuthentik()
    fake.faults = [('app_post', 'timeout')] * 3
    out, lines, ns = _run(monkeypatch, fake, mod)
    assert out is False
    assert fake.apps == {}
    assert any('was not made' in l for l in lines)
    assert not ns['policies']                                 # no policy binding for an app that is not there


# ── a redeploy and the state of a box that hit the bug ───────────────────────

@EACH
def test_provider_only_state_gets_its_application(monkeypatch, mod):
    """The state in the incident: the provider is there, the application is not."""
    _f, pname, aname, slug, host = MODULES[mod]
    fake = FakeAuthentik()
    prov = fake._make_provider({'name': pname, 'mode': 'forward_single', 'external_host': 'https://old.example.com',
                                'cookie_domain': '.example.com'})
    out, lines, ns = _run(monkeypatch, fake, mod)
    assert out is True
    assert fake.apps[slug]['provider'] == prov['pk']
    assert len(fake.providers) == 1
    assert fake.providers[prov['pk']]['external_host'] == f'https://{host}'
    assert all('mode' in c[2] for c in fake.calls if c[0] == 'PATCH' and '/providers/' in c[1])


@EACH
def test_redeploy_changes_nothing_it_does_not_have_to(monkeypatch, mod):
    _f, pname, aname, slug, host = MODULES[mod]
    fake = FakeAuthentik()
    prov = fake._make_provider({'name': pname, 'mode': 'proxy', 'external_host': f'https://{host}',
                                'cookie_domain': '.example.com'})
    fake.apps[slug] = {'slug': slug, 'name': aname, 'provider': prov['pk'], 'meta_launch_url': 'custom'}
    out, lines, ns = _run(monkeypatch, fake, mod)
    assert out is True
    assert fake.apps[slug] == {'slug': slug, 'name': aname, 'provider': prov['pk'], 'meta_launch_url': 'custom'}
    assert fake.providers[prov['pk']]['mode'] == 'proxy'      # the operator's mode stays
    assert not [c for c in fake.calls if c[0] == 'POST']


@EACH
def test_application_on_another_provider_is_repointed_by_the_deploy(monkeypatch, mod):
    _f, pname, aname, slug, host = MODULES[mod]
    fake = FakeAuthentik()
    fake.apps[slug] = {'slug': slug, 'provider': 5}
    out, lines, ns = _run(monkeypatch, fake, mod)
    assert out is True
    assert fake.apps[slug]['provider'] == next(iter(fake.providers))


def test_nodered_gets_its_admin_policy_only_with_an_application(monkeypatch):
    fake = FakeAuthentik()
    out, lines, ns = _run(monkeypatch, fake, 'nodered')
    assert out is True and ns['policies'] == [True]


# ── the helper keeps the TAK Portal behaviour of #2924 ───────────────────────

def test_takportal_wrapper_still_makes_tak_portal():
    ns = {'json': json, 'time': __import__('time')}
    for name in ('_ak_get_application', '_ak_ensure_proxy_app', '_ak_ensure_takportal_app'):
        exec(_func_src(name), ns)
    fake = FakeAuthentik()
    real = urllib.request.urlopen
    urllib.request.urlopen = fake.urlopen
    try:
        assert ns['_ak_ensure_takportal_app'](AK, {}, 11, None) is True
    finally:
        urllib.request.urlopen = real
    assert fake.apps['tak-portal']['name'] == 'TAK Portal' and fake.apps['tak-portal']['provider'] == 11


# ── the four deploys fail when no application exists ─────────────────────────

def test_nodered_remote_deploy_fails_without_an_application():
    src = _func_src('_run_nodered_deploy_remote')
    at = src.index('if not _ensure_authentik_nodered_app(')
    block = src[at:src.index('Node-RED deployed on remote')]
    assert "nodered_deploy_status.update({'running': False, 'complete': False, 'error': True})" in block
    assert 'return' in block


def test_nodered_local_deploy_fails_without_an_application():
    src = _func_src('run_nodered_deploy')
    assert 'if not _ensure_authentik_nodered_app(' in src and 'ak_app_failed = True' in src
    tail = src[src.index('Deployment cancelled.'):]
    assert "'complete': False, 'error': True" in tail


@pytest.mark.parametrize('fn', ['_run_webodm_deploy_remote', '_run_webodm_deploy'])
def test_webodm_deploys_fail_without_an_application(fn):
    src = _func_src(fn)
    at = src.index('if not _ensure_authentik_webodm_app(')
    block = src[at:at + 700]
    assert "_webodm_deploy_status.update({'running': False, 'complete': False," in block
    assert 'return' in block
    assert block.index('return') < block.index('else:') if 'else:' in block else True


def test_tvr_deploy_fails_without_an_application():
    at = TVR.index("if not ctx['_ensure_authentik_tvr_app'](")
    block = TVR[at:TVR.index('else:', at)]
    assert "job.update({'running': False, 'complete': False, 'error': True})" in block
    assert 'return' in block


def test_fedhub_deploy_fails_without_an_application():
    src = _func_src('_fedhub_run_remote_package_install')
    assert 'proxy_app_failed = False' in src
    assert 'if not _ensure_authentik_fedhub_proxy_app(' in src
    assert "status_dict.update({'running': False, 'complete': True, 'error': proxy_app_failed})" in src
    # set before the try that holds the Authentik block, so the end of the deploy can read it
    assert src.index('proxy_app_failed = False') < src.index('if not _ensure_authentik_fedhub_proxy_app(')


def test_the_four_functions_use_the_shared_helper_and_no_ten_second_post():
    for mod, (fn, *_rest) in MODULES.items():
        src = _func_src(fn)
        assert '_ak_ensure_forward_auth_app(' in src, fn
        assert "providers/proxy/'," not in src, fn            # no raw provider POST left
