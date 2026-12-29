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
"""A container TAK Server box refuses External / Managed DB (ops #2927).

The container path (arm64, or a docker zip on amd64) always runs its own `takserver-db`
container. It never read the saved managed database, but the page offered the choice, saved it
and ended "deployment complete". Now the deploy call and the save call refuse `external_db`
on a container box, with one clear message, and the page does not offer the choice.
A native box (including a native arm64 box that predates container support) is unchanged.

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


EDB = {'host': 'mydb.example.invalid', 'port': 5432, 'password': 'pw-from-provision'}


def _ns(saved, method, uploads, cfg_mode='external_db'):
    started = []
    ns = {
        'os': os, 're': re,
        'threading': types.SimpleNamespace(Thread=lambda **k: types.SimpleNamespace(start=lambda: started.append(k))),
        'jsonify': flask.jsonify, 'request': flask.request, 'login_required': lambda f: f,
        'UPLOAD_DIR': str(uploads),
        'deploy_status': {'running': False, 'complete': False, 'error': False},
        'deploy_log': [], 'deploy_warnings': [],
        'load_settings': saved.load, 'save_settings': saved.save,
        '_get_tak_deployment_config': lambda s: {'mode': cfg_mode, 'external_db': dict(EDB)},
        '_normalize_tak_deployment_config': lambda c: dict(c),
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
    helper = _func('_tak_container_external_db_error', required=False)
    if helper:
        exec(compile(helper, 'app.py', 'exec'), ns)
    exec(compile(_func('deploy_takserver'), 'app.py', 'exec'), ns)
    exec(compile(_func('takserver_save_deployment_config'), 'app.py', 'exec'), ns)
    app = flask.Flask('ops2927')
    app.add_url_rule('/deploy', view_func=ns['deploy_takserver'], methods=['POST'])
    app.add_url_rule('/save', view_func=ns['takserver_save_deployment_config'], methods=['POST'])
    return app.test_client(), ns, started


def _uploads(tmp_path, native=False, zip_=False):
    u = tmp_path / 'uploads'
    u.mkdir()
    if native:
        (u / 'takserver_5.8-RELEASE1_all.deb').write_text('x')
    if zip_:
        (u / 'takserver-docker-5.8-RELEASE1.zip').write_text('x')
    return u


def _body(**extra):
    body = {'cert_country': 'US', 'cert_state': 'CA', 'cert_city': 'SF', 'cert_org': 'TAK', 'cert_ou': 'TAK',
            'root_ca_name': 'ROOT-CA-01', 'intermediate_ca_name': 'INTERMEDIATE-CA-01',
            'server_cert_signer': 'intermediate'}
    body.update(extra)
    return body


# ── deploy call ─────────────────────────────────────────────────────────────────────────────────

def test_container_box_refuses_external_db_deploy(tmp_path):
    """The bug: ARM64 (container) + external_db ended 'deployment complete' on a local database."""
    saved = Saved()
    client, ns, started = _ns(saved, 'container', _uploads(tmp_path, zip_=True))
    r = client.post('/deploy', json=_body(deployment_mode='external_db'))
    assert r.status_code == 400, r.get_data(as_text=True)[:300]
    err = r.get_json()['error']
    assert 'External' in err and 'One Server' in err, err
    assert started == [], 'the deploy must not start'
    assert ns['deploy_status']['running'] is False
    assert saved.saves == []


def test_container_refusal_comes_before_the_host_and_password_checks(tmp_path):
    """A user with no host filled in gets the real reason, not 'fill in the host'."""
    saved = Saved()
    client, ns, started = _ns(saved, 'container', _uploads(tmp_path, zip_=True))
    ns['_get_tak_deployment_config'] = lambda s: {'mode': 'external_db', 'external_db': {}}
    r = client.post('/deploy', json=_body(deployment_mode='external_db'))
    assert r.status_code == 400
    assert 'One Server' in r.get_json()['error'], r.get_json()
    assert started == []


def test_zip_only_upload_on_a_native_box_is_the_container_path_and_is_refused(tmp_path):
    """No .deb, only the docker zip: deploy flips to the container path, so external_db is refused."""
    saved = Saved()
    client, ns, started = _ns(saved, 'native', _uploads(tmp_path, zip_=True))
    r = client.post('/deploy', json=_body(deployment_mode='external_db'))
    assert r.status_code == 400 and 'One Server' in r.get_json()['error'], r.get_data(as_text=True)[:300]
    assert started == []


def test_explicit_container_method_is_refused(tmp_path):
    saved = Saved()
    client, ns, started = _ns(saved, 'native', _uploads(tmp_path, native=True, zip_=True))
    r = client.post('/deploy', json=_body(deployment_mode='external_db', install_method='container'))
    assert r.status_code == 400 and started == []


def test_native_box_still_deploys_external_db(tmp_path):
    saved = Saved()
    client, ns, started = _ns(saved, 'native', _uploads(tmp_path, native=True))
    r = client.post('/deploy', json=_body(deployment_mode='external_db'))
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert len(started) == 1


def test_container_box_still_deploys_single_server(tmp_path):
    saved = Saved()
    client, ns, started = _ns(saved, 'container', _uploads(tmp_path, zip_=True), cfg_mode='single_server')
    r = client.post('/deploy', json=_body(deployment_mode='single_server'))
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert len(started) == 1


def test_saved_mode_is_used_when_the_page_sends_none(tmp_path):
    """The mode comes from the saved config when the call has none; a container box still refuses."""
    saved = Saved()
    client, ns, started = _ns(saved, 'container', _uploads(tmp_path, zip_=True), cfg_mode='external_db')
    r = client.post('/deploy', json=_body())
    assert r.status_code == 400 and started == []


# ── save call ───────────────────────────────────────────────────────────────────────────────────

def test_container_box_refuses_to_save_external_db(tmp_path):
    saved = Saved({'tak_deployment': {'mode': 'single_server'}})
    client, ns, started = _ns(saved, 'container', _uploads(tmp_path))
    r = client.post('/save', json={'config': {'mode': 'external_db', 'external_db': dict(EDB)}})
    assert r.status_code == 400, r.get_data(as_text=True)[:300]
    assert r.get_json().get('success') is False and 'One Server' in r.get_json()['error']
    assert saved.saves == [], 'a refused mode must not be saved'


def test_container_box_saves_single_server(tmp_path):
    saved = Saved()
    client, ns, started = _ns(saved, 'container', _uploads(tmp_path))
    r = client.post('/save', json={'config': {'mode': 'single_server'}})
    assert r.status_code == 200 and saved.settings['tak_deployment']['mode'] == 'single_server'


def test_native_box_saves_external_db(tmp_path):
    saved = Saved()
    client, ns, started = _ns(saved, 'native', _uploads(tmp_path))
    r = client.post('/save', json={'config': {'mode': 'external_db', 'external_db': dict(EDB)}})
    assert r.status_code == 200 and saved.settings['tak_deployment']['mode'] == 'external_db'


# ── the page ────────────────────────────────────────────────────────────────────────────────────

def _radio_line():
    line = next(l for l in HTML.splitlines() if 'id="dep_mode_external_db"' in l)
    i = HTML.splitlines().index(line)
    return i


def test_page_offers_external_db_only_when_tak_is_not_a_container():
    lines = HTML.splitlines()
    i = _radio_line()
    window = '\n'.join(lines[max(0, i - 2): i + 3])
    assert 'tak_is_container' in window, 'the External / Managed DB radio must be wrapped in a tak_is_container check'
    assert re.search(r'\{%-?\s*if\s+not\s+tak_is_container', window), window


def test_page_hint_does_not_promise_managed_db_on_a_container_box():
    hint = next(l for l in HTML.splitlines() if 'id="deploy-mode-first-hint"' in l)
    assert 'tak_is_container' in hint, hint
