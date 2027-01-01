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
"""Update config on a REMOTE Authentik must reach the remote Authentik (ops #1535).

Field: Authentik on a second server ("On a remote host (SSH)"), Authentik page, Update config.
The run ended with

    ⚠ No authorization/invalidation flow — skipping infra-TAK Console proxy providers
    ⚠ Reconfigure (remote) finished, but 1 step(s) did not complete:

about 3 minutes in. Cause: _ensure_authentik_console_app(fqdn, token, plog) was called without
ak_url, so it asked 127.0.0.1:9090 (the console box, where there is no Authentik) for the flows,
36 times 5 s, and gave up. The remote Deploy passes ak_url itself and worked; Update config, the
Caddy domain save and the MediaMTX registration did not. The function now resolves the Authentik
API address the way every sibling step does (_get_authentik_api_url): the remote host for a
remote Authentik, 127.0.0.1:9090 otherwise. An explicit ak_url still wins.

app.py cannot be imported in a test, so the functions are cut out of it: the code under test is
the shipped text. The fake network answers only on the address where Authentik really lives.
"""

import ast
import io
import json
import pathlib
import urllib.error

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(APP)
_WANT = ('_ensure_authentik_console_app', '_get_authentik_api_url', '_get_authentik_upstream',
         '_get_module_deployment_config')

REMOTE = 'ak-host.example'
LOCAL_URL = 'http://127.0.0.1:9090'


def _src(name):
    return next(ast.get_source_segment(APP, n) for n in _TREE.body
                if isinstance(n, ast.FunctionDef) and n.name == name)


class _Resp(io.BytesIO):
    def __init__(self, body):
        super().__init__(json.dumps(body).encode())


def _run(monkeypatch, settings, authentik_base, **kwargs):
    """Run the shipped _ensure_authentik_console_app. Authentik answers only on authentik_base;
    any other address refuses the connection, as the console box does for a remote Authentik."""
    seen = []

    def net(url, *a, **k):
        url = getattr(url, 'full_url', url)
        seen.append(url)
        if not url.startswith(authentik_base + '/'):
            raise urllib.error.URLError('[Errno 111] Connection refused')
        if '/flows/instances/?designation=authorization' in url:
            return _Resp({'results': [{'pk': 'flow-a', 'slug': 'default-provider-authorization-implicit-consent'}]})
        if '/flows/instances/?designation=invalidation' in url:
            return _Resp({'results': [{'pk': 'flow-i', 'slug': 'default-invalidation-flow'}]})
        if url.endswith('/providers/proxy/') and k.get('method') == 'POST':
            return _Resp({'pk': 11})
        return _Resp({'results': []})

    outpost = []
    log = []

    class _Time:
        @staticmethod
        def sleep(_s):
            pass

    ns = {
        'json': json, 'time': _Time,
        'load_settings': lambda: settings,
        '_normalize_module_deployment_config': lambda cfg: cfg or {},
        '_get_service_domain': lambda s, k: 'infratak.example.com',
        '_pub_hostport': lambda d: d,
        '_is_module_deployed': lambda s, m: False,
        '_AUTHENTIK_PROXY_CHAIN_SERVICES': [],
        '_PROXY_SESSION_VALIDITY': 'hours=24',
        '_ak_api_call': lambda url, data=None, method='GET', headers=None, max_retries=3, timeout=15:
            net(url, method=method),
        '_ensure_app_access_policies': lambda *a, **k: True,
        '_outpost_add_providers_safe': lambda url, headers, pks, plog=None: outpost.append((url, list(pks))),
    }
    monkeypatch.setattr('urllib.request.urlopen', lambda req, timeout=None: net(req))
    exec(compile('\n\n'.join(_src(n) for n in _WANT), 'app.py', 'exec'), ns)
    ok = ns['_ensure_authentik_console_app']('example.com', 'tok', plog=log.append, **kwargs)
    return ok, log, seen, outpost


def _remote_settings():
    return {'authentik_deployment': {'target_mode': 'remote', 'remote': {'host': REMOTE}}}


def test_ops1535_remote_authentik_is_asked_for_its_flows_not_the_console_box(monkeypatch):
    """The field case: remote Authentik, no ak_url passed (Update config, Caddy save, MediaMTX)."""
    ok, log, seen, outpost = _run(monkeypatch, _remote_settings(), f'http://{REMOTE}:9090')
    assert ok, log
    assert not any('No authorization/invalidation flow' in m for m in log), log
    assert not any('⚠' in m for m in log), log          # nothing the finish step would count
    assert seen and all(u.startswith(f'http://{REMOTE}:9090/') for u in seen), seen
    assert any('Proxy provider created: infra-TAK' in m for m in log), log
    assert outpost == [(f'http://{REMOTE}:9090', [11])], outpost


def test_ops1535_one_server_box_still_uses_loopback(monkeypatch):
    """No regression: a local Authentik keeps 127.0.0.1:9090."""
    ok, log, seen, outpost = _run(monkeypatch, {}, LOCAL_URL)
    assert ok, log
    assert seen and all(u.startswith(LOCAL_URL + '/') for u in seen), seen
    assert outpost == [(LOCAL_URL, [11])], outpost


def test_ops1535_remote_mode_with_no_host_falls_back_to_loopback(monkeypatch):
    """A half-saved remote config (no host) must not build 'http://:9090'."""
    settings = {'authentik_deployment': {'target_mode': 'remote', 'remote': {'host': ''}}}
    ok, log, seen, outpost = _run(monkeypatch, settings, LOCAL_URL)
    assert ok, log
    assert all(u.startswith(LOCAL_URL + '/') for u in seen), seen


def test_ops1535_explicit_ak_url_still_wins(monkeypatch):
    """The remote Deploy (Step 8b) passes the URL itself; settings must not override it."""
    other = 'http://deploy-time-host:9090'
    ok, log, seen, outpost = _run(monkeypatch, _remote_settings(), other, ak_url=other)
    assert ok, log
    assert seen and all(u.startswith(other + '/') for u in seen), seen


def test_ops1535_unreadable_settings_fall_back_to_loopback(monkeypatch):
    """The lookup must never turn a working local box into a failure."""
    def boom():
        raise OSError('settings.json unreadable')
    seen = []

    def net(url, *a, **k):
        seen.append(getattr(url, 'full_url', url))
        raise urllib.error.URLError('down')

    class _Time:
        @staticmethod
        def sleep(_s):
            pass

    ns = {'json': json, 'time': _Time, 'load_settings': boom,
          '_get_service_domain': lambda s, k: 'x', '_pub_hostport': lambda d: d,
          '_is_module_deployed': lambda s, m: False, '_AUTHENTIK_PROXY_CHAIN_SERVICES': [],
          '_PROXY_SESSION_VALIDITY': 'hours=24', '_ak_api_call': net,
          '_ensure_app_access_policies': lambda *a, **k: True,
          '_outpost_add_providers_safe': lambda *a, **k: None,
          '_normalize_module_deployment_config': lambda cfg: cfg or {}}
    monkeypatch.setattr('urllib.request.urlopen', lambda req, timeout=None: net(req))
    exec(compile('\n\n'.join(_src(n) for n in _WANT), 'app.py', 'exec'), ns)
    log = []
    ns['_ensure_authentik_console_app']('example.com', 'tok', plog=log.append)
    assert seen and all(u.startswith(LOCAL_URL + '/') for u in seen), seen
    assert not any(u.startswith('http://:') for u in seen), seen
