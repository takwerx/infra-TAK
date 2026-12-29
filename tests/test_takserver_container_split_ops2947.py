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
"""A container TAK Server box refuses Split Server (ops #2947, found in ops #2927).

The container path (arm64, or a docker zip on amd64) always runs its own `takserver-db`
container on this server. Its deploy never read the Split Server settings, so a Split Server
choice ended "deployment complete" on a local database. Now the deploy call, the save call and
the Split Server setup calls refuse `two_server` on a container box with one clear message, and
the page does not offer the choice. A native box (.deb/.rpm) is unchanged.

These tests run the real routes (taken from app.py) in a Flask test client.
"""

import ast
import os
import pathlib
import re
import types

import pytest

flask = pytest.importorskip('flask')

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
HTML = (REPO / 'templates' / 'takserver.html').read_text(encoding='utf-8')


def _func(name, required=True):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    if required:
        raise AssertionError(f'{name} was renamed or removed')
    return None


class Saved:
    def __init__(self, settings=None):
        self.settings = dict(settings or {})
        self.saves = []

    def load(self):
        return dict(self.settings)

    def save(self, s):
        self.saves.append(dict(s))
        self.settings = dict(s)


SPLIT = {'mode': 'two_server', 'server_one': {'host': 'db.example.invalid'},
         'server_two': {}, 'database': {'port': 5432, 'password': 'pw'}}


def _ns(saved, method, uploads, cfg=None):
    started = []
    cfg = dict(cfg or SPLIT)
    ns = {
        'os': os, 're': re,
        'threading': types.SimpleNamespace(Thread=lambda **k: types.SimpleNamespace(start=lambda: started.append(k))),
        'jsonify': flask.jsonify, 'request': flask.request, 'login_required': lambda f: f,
        'UPLOAD_DIR': str(uploads),
        'deploy_status': {'running': False, 'complete': False, 'error': False},
        'deploy_log': [], 'deploy_warnings': [],
        'load_settings': saved.load, 'save_settings': saved.save,
        '_get_tak_deployment_config': lambda s: dict(cfg),
        '_normalize_tak_deployment_config': lambda c: dict(c),
        '_deep_merge_dict': lambda a, b: {**a, **b},
        '_tak_db_ident_error': lambda c: None,
        '_sanitize_cert_field': lambda v, label: v,
        '_validate_ca_name': lambda v, label: v,
        '_cert_password_error': lambda pw: None,
        'TAK_SERVER_CERT_SIGNERS': ('root', 'intermediate'),
        '_tak_install_method': lambda: method,
        '_tak_usable_docker_zips': lambda zips: (zips, None),
        '_run_tracked': lambda *a, **k: None, 'run_takserver_deploy': lambda *a, **k: None,
        '_tak_staged_unsupported_message': lambda fedhub=False: None,
    }
    exec(compile(_func('_tak_container_external_db_error'), 'app.py', 'exec'), ns)
    for name in ('deploy_takserver', 'takserver_save_deployment_config', 'takserver_two_server_preflight',
                 'takserver_two_server_deploy_server_one', 'takserver_two_server_deploy_server_two'):
        exec(compile(_func(name), 'app.py', 'exec'), ns)
    app = flask.Flask('ops2947')
    app.add_url_rule('/deploy', view_func=ns['deploy_takserver'], methods=['POST'])
    app.add_url_rule('/save', view_func=ns['takserver_save_deployment_config'], methods=['POST'])
    app.add_url_rule('/preflight', view_func=ns['takserver_two_server_preflight'], methods=['POST'])
    app.add_url_rule('/one', view_func=ns['takserver_two_server_deploy_server_one'], methods=['POST'])
    app.add_url_rule('/two', view_func=ns['takserver_two_server_deploy_server_two'], methods=['POST'])
    return app.test_client(), ns, started


def _uploads(tmp_path, native=False, zip_=False):
    u = tmp_path / 'uploads'
    u.mkdir()
    if native:
        (u / 'takserver-database_5.8-RELEASE1_all.deb').write_text('x')
        (u / 'takserver-core_5.8-RELEASE1_all.deb').write_text('x')
    if zip_:
        (u / 'takserver-docker-5.8-RELEASE1.zip').write_text('x')
    return u


def _body(**extra):
    body = {'cert_country': 'US', 'cert_state': 'CA', 'cert_city': 'SF', 'cert_org': 'TAK', 'cert_ou': 'TAK',
            'root_ca_name': 'ROOT-CA-01', 'intermediate_ca_name': 'INTERMEDIATE-CA-01',
            'server_cert_signer': 'intermediate'}
    body.update(extra)
    return body


def _refused(resp):
    assert resp.status_code == 400, resp.get_data(as_text=True)[:300]
    err = resp.get_json()['error']
    assert 'Split Server' in err and 'One Server' in err, err


# ── the helper ──────────────────────────────────────────────────────────────────────────────────

def test_helper_refuses_split_only_on_the_container_path():
    ns = {}
    exec(compile(_func('_tak_container_external_db_error'), 'app.py', 'exec'), ns)
    f = ns['_tak_container_external_db_error']
    assert 'Split Server' in f('two_server', 'container')
    assert 'Split Server' in f(' Two_Server ', 'container')
    assert f('two_server', 'native') is None
    assert f('single_server', 'container') is None
    assert f('', 'container') is None and f(None, 'container') is None
    # PR 1317 behaviour is unchanged
    assert 'External' in f('external_db', 'container')
    assert f('external_db', 'native') is None


# ── deploy call ─────────────────────────────────────────────────────────────────────────────────

def test_container_box_refuses_split_server_deploy(tmp_path):
    """The bug: ARM64 (container) + two_server ended 'deployment complete' on a local database."""
    saved = Saved()
    client, ns, started = _ns(saved, 'container', _uploads(tmp_path, zip_=True))
    r = client.post('/deploy', json=_body(deployment_mode='two_server'))
    _refused(r)
    assert started == [], 'the deploy must not start'
    assert ns['deploy_status']['running'] is False
    assert saved.saves == []


def test_split_refusal_comes_before_the_certificate_checks(tmp_path):
    """A user with the certificate fields empty gets the real reason, not 'fill in Country'."""
    saved = Saved()
    client, ns, started = _ns(saved, 'container', _uploads(tmp_path, zip_=True))
    r = client.post('/deploy', json={'deployment_mode': 'two_server'})
    _refused(r)
    assert started == []


def test_zip_only_upload_on_a_native_box_is_the_container_path_and_is_refused(tmp_path):
    """No .deb, only the docker zip: deploy flips to the container path, so Split Server is refused."""
    saved = Saved()
    client, ns, started = _ns(saved, 'native', _uploads(tmp_path, zip_=True))
    r = client.post('/deploy', json=_body(deployment_mode='two_server'))
    _refused(r)
    assert started == []


def test_explicit_container_method_is_refused(tmp_path):
    saved = Saved()
    client, ns, started = _ns(saved, 'native', _uploads(tmp_path, native=True, zip_=True))
    r = client.post('/deploy', json=_body(deployment_mode='two_server', install_method='container'))
    _refused(r)
    assert started == []


def test_saved_mode_is_used_when_the_page_sends_none(tmp_path):
    saved = Saved()
    client, ns, started = _ns(saved, 'container', _uploads(tmp_path, zip_=True))
    r = client.post('/deploy', json=_body())
    _refused(r)
    assert started == []


def test_container_box_still_deploys_single_server(tmp_path):
    saved = Saved()
    client, ns, started = _ns(saved, 'container', _uploads(tmp_path, zip_=True), cfg={'mode': 'single_server'})
    r = client.post('/deploy', json=_body(deployment_mode='single_server'))
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert len(started) == 1


def test_native_box_still_deploys_split_server(tmp_path):
    """Split Server on a .deb/.rpm box must still get past the container check and reach the native path."""
    saved = Saved()
    client, ns, started = _ns(saved, 'native', _uploads(tmp_path, native=True))
    r = client.post('/deploy', json=_body(deployment_mode='two_server'))
    assert 'Split Server is not available' not in r.get_data(as_text=True), r.get_data(as_text=True)[:300]


# ── save call ───────────────────────────────────────────────────────────────────────────────────

def test_container_box_refuses_to_save_split_server(tmp_path):
    saved = Saved({'tak_deployment': {'mode': 'single_server'}})
    client, ns, started = _ns(saved, 'container', _uploads(tmp_path))
    r = client.post('/save', json={'config': dict(SPLIT)})
    _refused(r)
    assert r.get_json().get('success') is False
    assert saved.saves == [], 'a refused mode must not be saved'


def test_container_box_saves_single_server(tmp_path):
    saved = Saved()
    client, ns, started = _ns(saved, 'container', _uploads(tmp_path))
    r = client.post('/save', json={'config': {'mode': 'single_server'}})
    assert r.status_code == 200 and saved.settings['tak_deployment']['mode'] == 'single_server'


def test_native_box_saves_split_server(tmp_path):
    saved = Saved()
    client, ns, started = _ns(saved, 'native', _uploads(tmp_path))
    r = client.post('/save', json={'config': dict(SPLIT)})
    assert r.status_code == 200 and saved.settings['tak_deployment']['mode'] == 'two_server'


# ── the Split Server setup calls ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('route', ['/preflight', '/one', '/two'])
def test_container_box_refuses_the_split_setup_calls(tmp_path, route):
    saved = Saved()
    client, ns, started = _ns(saved, 'container', _uploads(tmp_path))
    r = client.post(route, json={})
    _refused(r)
    assert saved.saves == []


@pytest.mark.parametrize('route', ['/preflight', '/one', '/two'])
def test_native_box_split_setup_calls_are_not_refused(tmp_path, route):
    saved = Saved()
    client, ns, started = _ns(saved, 'native', _uploads(tmp_path, native=True))
    client.application.config['PROPAGATE_EXCEPTIONS'] = False
    r = client.post(route, json={})
    assert 'Split Server is not available' not in r.get_data(as_text=True)


# ── the page ────────────────────────────────────────────────────────────────────────────────────

def test_page_offers_split_server_only_when_tak_is_not_a_container():
    lines = HTML.splitlines()
    i = next(n for n, l in enumerate(lines) if 'id="dep_mode_split"' in l)
    window = '\n'.join(lines[max(0, i - 2): i + 1])
    assert re.search(r'\{%-?\s*if\s+not\s+tak_is_container', window), window
    # One Server is always offered, before the guarded block
    j = next(n for n, l in enumerate(lines) if 'id="dep_mode_single"' in l)
    assert j < i
    assert 'tak_is_container' not in lines[j]


def test_page_hint_does_not_promise_split_server_on_a_container_box():
    hint = next(l for l in HTML.splitlines() if 'id="deploy-mode-first-hint"' in l)
    before_if = hint.split('{% if not tak_is_container %}')[0]
    assert 'Split Server' not in before_if, hint
    assert 'tak_is_container' in hint, hint
