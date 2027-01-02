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
"""TDCPC Web as a Marketplace module (ops #2889, takwerx/infra-TAK#1308).

What is pinned here:
* the module installs only the tag and commit named in modules/tdcpc.py, and both move together;
* the Caddy site says 503 when Authentik is not installed (the `ak` dict is never empty, so the test
  is on its `installed` flag), and strips the two headers the app trusts;
* only /dl/*, /kiosk and /kiosk/* skip the sign-in;
* the Authentik helper refuses a version below 2026.5.9 before it writes anything;
* the tile shows on the dev channel, or once the module is installed, and nowhere else.
"""

import ast
import importlib
import json
import pathlib
import re
import sys
import urllib.request

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / 'tests'))

import app_ns  # noqa: E402  (app.py cannot be imported in a test; the shared loader, ops #2816)

APP_TEXT = (REPO / 'app.py').read_text(encoding='utf-8')
APP_TREE = ast.parse(APP_TEXT)


def _func(name):
    return next(n for n in ast.walk(APP_TREE) if isinstance(n, ast.FunctionDef) and n.name == name)


def _if_stmt(func, test_src):
    """The first `if` in `func` whose condition text starts with `test_src`."""
    for n in ast.walk(func):
        if isinstance(n, ast.If) and ast.get_source_segment(APP_TEXT, n.test).startswith(test_src):
            return n
    raise AssertionError(f'no `if {test_src}` in {func.name}')


# --------------------------------------------------------------------------- the pin

def test_the_pin_is_a_release_tag_with_its_full_commit():
    tdcpc = importlib.import_module('modules.tdcpc')
    assert re.fullmatch(r'v\d+\.\d+\.\d+', tdcpc.TAG)
    assert re.fullmatch(r'[0-9a-f]{40}', tdcpc.SHA)


def test_the_pin_is_the_scanned_release_and_not_the_older_one():
    """⚠️ The contributor's own copy of this file still pinned v2.0.5 after he shipped v2.0.6 (scan
    finding H1). Deploy would have built the release that was never approved. Tag and commit change
    together, in this file, after a new scan."""
    tdcpc = importlib.import_module('modules.tdcpc')
    assert (tdcpc.TAG, tdcpc.SHA) == ('v2.0.6', 'edc8b78bb4177121a479c219af26b495a4d474e5')


# --------------------------------------------------------------------------- the Caddy site

def _run_caddy_block(authentik_installed, token='fake-proxy-token'):
    """Run the real tdcpc `if` of generate_caddyfile against stand-ins for its helpers."""
    block = _if_stmt(_func('generate_caddyfile'), "modules.get('tdcpc'")
    mod = ast.Module(body=[block], type_ignores=[])
    lines, alias_calls, rescue_calls = [], [], []
    ns = {
        'modules': {'tdcpc': {'installed': True}},
        'settings': {},
        'sd': {},
        'ak': {'name': 'Authentik', 'installed': authentik_installed},   # never empty, as in app.py
        'ak_up': '127.0.0.1:9090',
        'lines': lines,
        '_get_service_domain': lambda s, k: 'packages.example.com',
        '_tdcpc_proxy_token': lambda s: token,
        '_CADDY_STRIP_AUTHENTIK_HEADERS': 'request_header -X-Authentik-Username',
        '_pub_url': lambda host, s: f'https://{host}',
        '_fa_app': lambda host: None,
        '_caddy_forward_auth_lines': lambda up, ind, hdr, app=None: [f'{ind}forward_auth {up} {{}}'],
        '_emit_outpost_callback_rescue': lambda url: rescue_calls.append(url),
        '_emit_alias_redirect': lambda alias, host: alias_calls.append((alias, host)),
        '_get_service_alias': lambda s, k: '',
    }
    exec(compile(mod, 'generate_caddyfile:tdcpc', 'exec'), ns)
    return lines


def test_without_authentik_the_address_answers_503_and_proxies_nothing():
    """⚠️ Fails on his hunk (`if ak`): `ak` is a non-empty dict on every box, so the site went out
    with forward_auth against an Authentik that is not there."""
    text = '\n'.join(_run_caddy_block(authentik_installed=False))
    assert 'respond "Data Connection Package Creator needs Authentik in front of it." 503' in text
    assert 'reverse_proxy 127.0.0.1:8096' not in text
    assert 'forward_auth' not in text


def test_with_authentik_the_site_is_proxied_and_signed_in():
    text = '\n'.join(_run_caddy_block(authentik_installed=True))
    assert 'packages.example.com {' in text
    assert 'forward_auth' in text
    assert text.count('reverse_proxy 127.0.0.1:8096') == 2
    assert ' 503' not in text


def test_the_header_the_app_trusts_is_stripped_before_it_is_set():
    text = '\n'.join(_run_caddy_block(authentik_installed=True))
    assert text.index('request_header -X-TDCPC-Proxy') < text.index('request_header X-TDCPC-Proxy')
    assert '-X-Authentik-Username' in text


def test_only_the_download_and_kiosk_paths_skip_the_sign_in():
    lines = _run_caddy_block(authentik_installed=True)
    text = '\n'.join(lines)
    assert '@tdcpc_public path /dl/* /kiosk /kiosk/*' in text
    # the public handle holds a proxy and no forward_auth; forward_auth comes after it, for everything else
    public = text[text.index('handle @tdcpc_public'):text.index('reverse_proxy /outpost.goauthentik.io')]
    assert 'forward_auth' not in public
    assert text.index('handle @tdcpc_public') < text.index('forward_auth')


def test_no_secret_means_503_even_with_authentik():
    text = '\n'.join(_run_caddy_block(authentik_installed=True, token=''))
    assert ' 503' in text
    assert 'reverse_proxy 127.0.0.1:8096' not in text


# --------------------------------------------------------------------------- the Authentik version

@pytest.mark.parametrize('version,ok', [
    ('2026.5.9', True), ('2026.5.10', True), ('2026.11.1', True), ('2027.1.0', True), ('v2026.5.9', True),
    ('2026.5.8', False), ('2026.5.0', False), ('2026.2.4', False), ('2025.12.9', False),
    ('', False), (None, False), ('latest', False), ('2026.5', False),
])
def test_authentik_version_gate(version, ok):
    ns = app_ns.load('_tdcpc_authentik_version_ok')
    assert ns['_tdcpc_authentik_version_ok'](version) is ok


class _Resp:
    def __init__(self, body):
        self._body = json.dumps(body).encode()

    def read(self):
        return self._body


def _publish_calls(monkeypatch, version):
    """Run the real _ensure_authentik_tdcpc_app with an Authentik that reports `version`; return
    (result, [(method, path)]) for every request it made."""
    calls = []

    def fake_urlopen(req, timeout=None):
        path = req.full_url.split('/api/v3/', 1)[1]
        calls.append((req.get_method(), path))
        if path == 'admin/version/':
            return _Resp({'version_current': version})
        if path.startswith('policies/bindings/'):
            return _Resp({'results': [{'enabled': True, 'policy_obj': {'name': 'Allow authentik Admins'}}]})
        return _Resp({'results': [{'pk': 'x', 'slug': 'implicit'}], 'pk': 1})

    monkeypatch.setattr(urllib.request, 'urlopen', fake_urlopen)
    ns = app_ns.load('_ensure_authentik_tdcpc_app',
                     _get_authentik_api_url=lambda s: 'http://127.0.0.1:9090',
                     _get_service_domain=lambda s, k: 'packages.example.com',
                     _pub_hostport=lambda h: h,
                     _proxy_session_validity_to_write=lambda v: v,
                     _ensure_app_access_policies=lambda *a, **k: None,
                     _outpost_add_providers_safe=lambda *a, **k: None)
    logs = []
    ok = ns['_ensure_authentik_tdcpc_app']('example.com', 'token', plog=logs.append, settings={})
    return ok, calls, logs


@pytest.mark.parametrize('version', ['2026.5.8', '2025.12.4', None, 'unknown'])
def test_an_old_or_unreadable_authentik_is_refused_before_anything_is_written(monkeypatch, version):
    ok, calls, logs = _publish_calls(monkeypatch, version)
    assert ok is False
    assert [c for c in calls if c[0] != 'GET'] == []
    assert calls == [('GET', 'admin/version/')]
    assert any('2026.5.9' in l for l in logs)


def test_a_new_enough_authentik_goes_on_to_create_the_provider(monkeypatch):
    ok, calls, _ = _publish_calls(monkeypatch, '2026.11.1')
    assert ('POST', 'providers/proxy/') in calls
    assert ok is True


# --------------------------------------------------------------------------- the tile (dev channel)

def _tile(channel, installed):
    block = None
    fn = _func('_detect_modules_uncached')
    for n in fn.body:
        if isinstance(n, ast.If) and ast.get_source_segment(APP_TEXT, n.test).startswith('_tdcpc_desc and'):
            block = n
    assert block is not None, 'the tile gate is missing from _detect_modules_uncached'
    desc = {'name': 'Data Connection Package Creator', 'description': 'd', 'icon': 'i', 'route': '/tdcpc',
            'priority': 17, 'detect': lambda ctx: {'installed': installed, 'running': installed}}

    class Reg:
        MODULES = {'tdcpc': desc}

        @staticmethod
        def get_ctx():
            return {}

    ns = {'mod_registry': Reg, 'modules': {}, '_tdcpc_desc': desc,
          '_tdcpc_state': {'installed': installed, 'running': installed},
          'settings': {'update_channel': channel} if channel else {}}
    exec(compile(ast.Module(body=[block], type_ignores=[]), 'detect:tdcpc', 'exec'), ns)
    return ns['modules'].get('tdcpc')


def test_the_tile_shows_on_the_dev_channel():
    assert _tile('dev', False)['installed'] is False


def test_the_tile_is_hidden_on_the_stable_channel_until_installed():
    assert _tile('main', False) is None
    assert _tile(None, False) is None
    assert _tile('main', True)['installed'] is True


# --------------------------------------------------------------------------- the hooks are all there

def test_the_module_loads_on_a_bare_interpreter_and_registers_once():
    import modules
    importlib.reload(modules)
    assert 'tdcpc' in {m.split('.')[-1] for m in sys.modules if m.startswith('modules.')}


@pytest.mark.parametrize('needle', [
    "SERVICE_DOMAIN_DEFAULTS['tdcpc'] = 'packages'",
    "_CADDY_PROXY_AUTH_FILES['tdcpc'] = 'infratak-proxy-auth-tdcpc'",
    "_MODULE_CTX['_ensure_authentik_tdcpc_app'] = _ensure_authentik_tdcpc_app",
    "@app.route('/tdcpc')",
    "_set('tdcpc', lambda: mod_registry.tdcpc.get_version_info(mod_registry.get_ctx()))",
    "mod_registry.uninstall_module('tdcpc', log_fn=plog)",
    "parts.append(link('/tdcpc'",
])
def test_each_app_hook_is_present_exactly_once(needle):
    assert APP_TEXT.count(needle) == 1


def test_the_page_route_is_declared_once():
    assert len(re.findall(r"@app\.route\('/tdcpc'\)", APP_TEXT)) == 1
    assert len(re.findall(r'^def tdcpc_page\(', APP_TEXT, re.M)) == 1


def test_the_module_file_has_an_spdx_header_and_the_logo_exists():
    assert (REPO / 'modules' / 'tdcpc.py').read_text(encoding='utf-8').startswith('# SPDX-License-Identifier: AGPL-3.0-or-later')
    assert (REPO / 'static' / 'logos' / 'tdcpc-web-logo.png').read_bytes()[:8] == b'\x89PNG\r\n\x1a\n'
