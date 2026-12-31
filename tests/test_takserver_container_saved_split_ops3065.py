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
"""A container box that saved Split Server or External DB before the refusal reads as one server (ops #3065).

PR 1324 (ops #2947) refuses new Split Server saves and deploys on a container TAK Server box
(ARM64, or the docker zip). It does not change a `tak_deployment.mode` that the box saved before
the fix. Every reader (`_get_tak_deployment_config`, 100+ callers) still saw `two_server` or
`external_db`: the TAK Server page showed the two-server screen, Guard Dog read a remote database
host and the database helper could fall back to `server_one.host`.

`_get_tak_deployment_config` now returns `single_server` on a container box. A native box keeps its
saved mode. These tests run the real functions from app.py.
"""

import os
import pathlib
import re
import types

import pytest

import app_ns

flask = pytest.importorskip('flask')

SPLIT = {'mode': 'two_server', 'server_one': {'host': 'db.example.invalid'},
         'server_two': {}, 'database': {'port': 5433, 'password': 'pw'}}
EXTERNAL = {'mode': 'external_db', 'external_db': {'host': 'rds.example.invalid', 'port': 5432,
                                                   'name': 'cot', 'user': 'martiuser', 'password': 'pw'}}


def _getter(method_stub=None):
    stubs = {}
    if method_stub is not None:
        stubs['_tak_install_method'] = method_stub
    return app_ns.load('_get_tak_deployment_config', **stubs)['_get_tak_deployment_config']


def _settings(cfg, method=None):
    s = {'tak_deployment': dict(cfg)}
    if method:
        s['tak_install_method'] = method
    return s


# ── the central reader ──────────────────────────────────────────────────────────────────────────

def test_container_box_with_saved_split_reads_as_single_server():
    """The bug: the saved two_server mode survived on a container box."""
    get = _getter()
    cfg = get(_settings(SPLIT, 'container'))
    assert cfg['mode'] == 'single_server'
    # the saved fields are kept, only the mode is read differently
    assert cfg['server_one']['host'] == 'db.example.invalid'


def test_container_box_with_saved_external_db_reads_as_single_server():
    get = _getter()
    cfg = get(_settings(EXTERNAL, 'container'))
    assert cfg['mode'] == 'single_server'
    assert cfg['external_db']['host'] == 'rds.example.invalid'


def test_native_box_keeps_saved_split_and_external():
    get = _getter()
    assert get(_settings(SPLIT, 'native'))['mode'] == 'two_server'
    assert get(_settings(EXTERNAL, 'native'))['mode'] == 'external_db'


def test_container_single_server_stays_single_server():
    get = _getter()
    assert get(_settings({'mode': 'single_server'}, 'container'))['mode'] == 'single_server'
    assert get({'tak_install_method': 'container'})['mode'] == 'single_server'


def test_unset_install_method_uses_the_detected_method():
    """settings.json lost tak_install_method: the /opt/tak probe (`_tak_install_method`) decides."""
    assert _getter(lambda: 'container')(_settings(SPLIT))['mode'] == 'single_server'
    assert _getter(lambda: 'container')(_settings(EXTERNAL))['mode'] == 'single_server'
    assert _getter(lambda: 'native')(_settings(SPLIT))['mode'] == 'two_server'
    assert _getter(lambda: 'native')(_settings(EXTERNAL))['mode'] == 'external_db'


def test_saved_method_wins_over_the_probe():
    calls = []

    def probe():
        calls.append(1)
        return 'container'
    assert _getter(probe)(_settings(SPLIT, 'native'))['mode'] == 'two_server'
    assert calls == [], 'a saved install method must not run the probe'


def test_single_server_does_not_run_the_probe():
    """The reader has 100+ callers. Only a box with a saved Split or External mode pays for the probe."""
    calls = []

    def probe():
        calls.append(1)
        return 'container'
    _getter(probe)(_settings({'mode': 'single_server'}))
    assert calls == []


# ── readers that acted on the saved mode ────────────────────────────────────────────────────────

def test_remote_db_host_is_empty_on_a_container_box():
    """Guard Dog / the health agent read the remote database host from here."""
    s = _settings(SPLIT, 'container')
    ns = app_ns.load('_remotedb_host_port_from_tak_settings', load_settings=lambda: s)
    assert ns['_remotedb_host_port_from_tak_settings']() == ('', 0)
    n = _settings(SPLIT, 'native')
    ns = app_ns.load('_remotedb_host_port_from_tak_settings', load_settings=lambda: n)
    assert ns['_remotedb_host_port_from_tak_settings']() == ('db.example.invalid', 5433)


def test_guarddog_topology_is_local_on_a_container_box():
    """guarddog.conf must not carry the old Server One host on a container box."""
    for cfg in (SPLIT, EXTERNAL):
        s = _settings(cfg, 'container')
        ns = app_ns.load('_guarddog_db_topology', _tak_install_method=lambda: 'container')
        assert ns['_guarddog_db_topology'](s) == ({}, 'container')


def test_database_helper_does_not_fall_back_to_server_one_on_a_container_box():
    """_cot_conn_params: CoreConfig unreadable, so the saved settings fill the gap."""
    for cfg, saved_host in ((SPLIT, 'db.example.invalid'), (EXTERNAL, 'rds.example.invalid')):
        for method, want in (('container', ''), ('native', saved_host)):
            s = _settings(cfg, method)
            ns = app_ns.load('_cot_conn_params', _COT_CONN_CACHE={'ts': 0.0, 'val': None},
                             _read_coreconfig=lambda: '', load_settings=lambda s=s: s)
            host = ns['_cot_conn_params']()[0]
            assert host == want, (method, host)


# ── deploy call ─────────────────────────────────────────────────────────────────────────────────

class Saved:
    def __init__(self, settings):
        self.settings = dict(settings)
        self.saves = []

    def load(self):
        return dict(self.settings)

    def save(self, s):
        self.saves.append(dict(s))
        self.settings = dict(s)


def _deploy_client(tmp_path, settings, method):
    started = []
    saved = Saved(settings)
    uploads = tmp_path / 'uploads'
    uploads.mkdir()
    (uploads / 'takserver-docker-5.8-RELEASE1.zip').write_text('x')
    stubs = {
        'os': os, 're': re,
        'threading': types.SimpleNamespace(Thread=lambda **k: types.SimpleNamespace(start=lambda: started.append(k))),
        'jsonify': flask.jsonify, 'request': flask.request, 'login_required': lambda f: f,
        'UPLOAD_DIR': str(uploads),
        'deploy_status': {'running': False, 'complete': False, 'error': False},
        'deploy_log': [], 'deploy_warnings': [],
        'load_settings': saved.load, 'save_settings': saved.save,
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
    ns = app_ns.load('_tak_container_external_db_error', 'deploy_takserver', **stubs)
    app = flask.Flask('ops3065')
    app.add_url_rule('/deploy', view_func=ns['deploy_takserver'], methods=['POST'])
    return app.test_client(), started


def _body(**extra):
    body = {'cert_country': 'US', 'cert_state': 'CA', 'cert_city': 'SF', 'cert_org': 'TAK', 'cert_ou': 'TAK',
            'root_ca_name': 'ROOT-CA-01', 'intermediate_ca_name': 'INTERMEDIATE-CA-01',
            'server_cert_signer': 'intermediate'}
    body.update(extra)
    return body


@pytest.mark.parametrize('cfg', [SPLIT, EXTERNAL])
def test_redeploy_without_a_mode_on_a_leftover_container_box_is_not_refused(tmp_path, cfg):
    """The page sends no deployment_mode: the saved mode was used and the box got the 'Split Server is
    not available' refusal for a choice it did not make. It now deploys as one server."""
    client, started = _deploy_client(tmp_path, _settings(cfg, 'container'), 'container')
    r = client.post('/deploy', json=_body())
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert len(started) == 1


def test_explicit_split_on_a_container_box_is_still_refused(tmp_path):
    """PR 1324 is unchanged: a new Split Server choice on a container box is refused."""
    client, started = _deploy_client(tmp_path, _settings({'mode': 'single_server'}, 'container'), 'container')
    r = client.post('/deploy', json=_body(deployment_mode='two_server'))
    assert r.status_code == 400
    assert 'Split Server' in r.get_json()['error']
    assert started == []
