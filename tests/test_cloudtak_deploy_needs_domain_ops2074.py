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
"""A box with no domain cannot Deploy CloudTAK (ops #2074).

Before: the console deployed CloudTAK with no domain and said "running and ready". TAK Server's
certificate on 8446 is self-signed with no domain, CloudTAK (Node) refuses it
(SELF_SIGNED_CERT_IN_CHAIN), and nobody could sign in. Now `POST /api/cloudtak/deploy` answers 400
with a plain sentence before it saves anything or starts the deploy thread.

app.py cannot be imported in a test, so the functions that matter are cut out of it and run with
stand-ins (same method as test_cloudtak_source_ops1273.py).
"""

import ast
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text()
TREE = ast.parse(APP)


def _func(name):
    for n in ast.walk(TREE):
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return n
    raise AssertionError(f'{name} not in app.py')


def _const(name):
    for n in TREE.body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets):
            return ast.get_source_segment(APP, n)
    raise AssertionError(name)


def _route_source(name):
    """The route function without its decorators, so it can run without Flask."""
    fn = _func(name)
    fn.decorator_list = []
    return ast.unparse(fn)


class _Req:
    def __init__(self, body):
        self._body = body

    def get_json(self):
        return self._body


class _Thread:
    started = []

    def __init__(self, target=None, args=(), daemon=None):
        self.target, self.args = target, args

    def start(self):
        _Thread.started.append(self.args)


class _Lock:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _world(settings, body=None):
    """Run cloudtak_deploy_api against `settings`; return (response, saved, started threads)."""
    saved = []
    _Thread.started = []
    ns = {
        'request': _Req(body if body is not None else {}),
        'jsonify': lambda d: d,
        'load_settings': lambda: settings,
        'save_settings': lambda s: saved.append(dict(s)),
        '_get_cloudtak_deployment_config': lambda s: {'target_mode': 'local'},
        '_normalize_cloudtak_deployment_config': lambda c: c,
        '_deep_merge_dict': lambda a, b: {**a, **b},
        '_cloudtak_deploy_lock': _Lock(),
        'cloudtak_deploy_status': {'running': False, 'complete': False, 'error': False},
        'cloudtak_deploy_log': ['old line'],
        'threading': type('T', (), {'Thread': _Thread}),
        'run_cloudtak_deploy': lambda cfg: None,
        '_cloudtak_plugin_guard_busy': lambda: '',   # ops #2797, tested on its own
        '_cloudtak_plugin_guard_wait_watch': lambda: None,   # ops #3179, tested on its own
    }
    exec(_const('SERVICE_DOMAIN_DEFAULTS'), ns)
    exec(ast.unparse(_func('_get_service_domain')), ns)
    exec(ast.unparse(_func('_cloudtak_deploy_domain_problem')), ns)
    exec(_route_source('cloudtak_deploy_api'), ns)
    out = ns['cloudtak_deploy_api']()
    return out, saved, list(_Thread.started), ns


# ── the fix: no domain is refused ────────────────────────────────────────────

@pytest.mark.parametrize('settings', [
    {},                                               # IP only, nothing set
    {'fqdn': ''},
    {'fqdn': '   '},                                  # blank typed in a form
    {'server_ip': '203.0.113.9', 'ssl_mode': ''},     # TAK Server on its IP, no domain
])
def test_no_domain_refuses_deploy_and_starts_nothing(settings):
    out, saved, started, ns = _world(dict(settings))
    resp, code = out
    assert code == 400
    assert resp['success'] is False
    assert 'needs a domain' in resp['error']
    assert 'Caddy SSL' in resp['error']               # tells the operator where to go
    assert started == []                              # no deploy thread
    assert saved == []                                # nothing written to settings
    assert ns['cloudtak_deploy_log'] == ['old line']  # log not cleared
    assert ns['cloudtak_deploy_status'] == {'running': False, 'complete': False, 'error': False}


def test_no_domain_refuses_a_remote_target_too():
    body = {'config': {'target_mode': 'remote', 'remote': {'host': '198.51.100.7'}}}
    (resp, code), saved, started, _ = _world({}, body)
    assert code == 400 and started == [] and saved == []


def test_refusal_does_not_save_the_posted_config():
    # the form posts config; a refused Deploy must not leave it in settings.json
    body = {'config': {'target_mode': 'local', 'x': 1}}
    (resp, code), saved, started, _ = _world({}, body)
    assert code == 400 and saved == []


# ── nothing that worked before is refused ────────────────────────────────────

def test_main_domain_allows_deploy():
    out, saved, started, _ = _world({'fqdn': 'tak.example.com'})
    assert out == {'success': True}
    assert len(started) == 1


def test_three_hand_set_cloudtak_names_count_as_a_domain():
    s = {'cloudtak_map_domain': 'map.example.org',
         'cloudtak_tiles_domain': 'tiles.example.org',
         'cloudtak_video_domain': 'video.example.org'}
    out, _, started, _ = _world(s)
    assert out == {'success': True} and len(started) == 1


def test_only_some_hand_set_names_is_still_no_domain():
    s = {'cloudtak_map_domain': 'map.example.org'}   # tiles and video missing, no fqdn
    (resp, code), _, started, _ = _world(s)
    assert code == 400 and started == []


def test_self_signed_names_still_deploy():
    # the test harness gives boxes self-signed sslip names; that is a domain, so Deploy runs as before
    out, _, started, _ = _world({'fqdn': '203-0-113-9.sslip.io', 'ssl_mode': 'custom'})
    assert out == {'success': True} and len(started) == 1


def test_posted_config_is_saved_when_a_domain_exists():
    body = {'config': {'target_mode': 'remote'}}
    out, saved, started, _ = _world({'fqdn': 'tak.example.com'}, body)
    assert out == {'success': True}
    assert saved and saved[-1]['cloudtak_deployment']['target_mode'] == 'remote'


def test_deploy_already_running_still_answers_409_with_a_domain():
    # the refusal sits before the lock: with a domain the old behaviour is unchanged
    s = {'fqdn': 'tak.example.com'}
    saved = []
    out, _, _, ns = _world(s)
    ns['cloudtak_deploy_status']['running'] = True
    (resp, code) = ns['cloudtak_deploy_api']()
    assert code == 409 and 'already in progress' in resp['error']


# ── Update, Update config and the page do not get the gate ───────────────────

def test_update_and_redeploy_routes_are_not_gated():
    for name in ('cloudtak_update_api', 'cloudtak_redeploy_api'):
        assert '_cloudtak_deploy_domain_problem' not in ast.unparse(_func(name)), name


def test_deploy_check_runs_before_anything_is_saved():
    src = ast.unparse(_func('cloudtak_deploy_api'))
    assert src.index('_cloudtak_deploy_domain_problem') < src.index('save_settings')
    assert src.index('_cloudtak_deploy_domain_problem') < src.index('Thread')


def test_page_script_resets_the_in_progress_banner_on_a_refusal():
    js = _const('CLOUDTAK_PAGE_JS')
    start = js.index('window.startDeploy')
    block = js[start:js.index('DOMContentLoaded', start)]
    assert 'if (d.error)' in block
    err_branch = block[block.index('if (d.error)'):block.index('window.pollLog(null)')]
    assert 'banner' in err_branch and 'was not deployed' in err_branch
