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
"""A Deploy on an installed TAK Server is refused (ops #3024).

Step 7 of the Deploy removes /opt/tak/certs/files and makes a new CA, so enrolled devices stop.
"Installed" = a CA is there and no earlier Deploy is still unfinished, so the retry of a failed
first Deploy still works. These tests run the real route in a Flask test client. The deploy job is
a stand-in that does what Step 7 does to a throwaway copy of certs/files.
"""

import os
import pathlib
import re
import shutil
import types

import pytest

import app_ns

flask = pytest.importorskip('flask')

CA_DIR = '/opt/tak/certs/files/'


class Box:
    """One server: its settings and its certs/files folder."""

    def __init__(self, tmp_path, method='native', ca=(), core_config=False, settings=None):
        self.settings = dict(settings or {})
        self.method = method
        self.core_config = core_config
        self.certs = tmp_path / 'certs-files'
        self.certs.mkdir()
        for name in ca:
            (self.certs / name).write_text('old CA')
        self.uploads = tmp_path / 'uploads'
        self.uploads.mkdir()
        pkg = 'takserver-docker-5.8-RELEASE1.zip' if method == 'container' else 'takserver_5.8-RELEASE1_all.deb'
        (self.uploads / pkg).write_text('x')
        self.started = []

    def exists(self, path):
        if path.startswith(CA_DIR):
            return (self.certs / path[len(CA_DIR):]).exists()
        return path == '/opt/tak/CoreConfig.xml' and self.core_config

    def step7(self, config):
        shutil.rmtree(self.certs, ignore_errors=True)
        self.certs.mkdir()
        (self.certs / 'root-ca.pem').write_text('new CA')

    def post(self, **extra):
        box = self

        class Thread:
            def __init__(self, target=None, args=(), kwargs=None, **_):
                self.target, self.args = target, args

            def start(self):
                box.started.append(self.args)
                box.step7(None)

        ns = app_ns.load(
            'deploy_takserver',
            os=os, re=re, threading=types.SimpleNamespace(Thread=Thread),
            jsonify=flask.jsonify, request=flask.request, login_required=lambda f: f,
            UPLOAD_DIR=str(self.uploads),
            deploy_status={'running': False, 'complete': False, 'error': False},
            deploy_log=[], deploy_warnings=[],
            load_settings=lambda: dict(self.settings),
            save_settings=lambda s: setattr(self, 'settings', dict(s)),
            _exists_priv=self.exists,
            _get_tak_deployment_config=lambda s: {'mode': 'single_server'},
            _sanitize_cert_field=lambda v, label: v,
            _validate_ca_name=lambda v, label: v,
            _cert_password_error=lambda pw: None,
            TAK_SERVER_CERT_SIGNERS=('root', 'intermediate'),
            _tak_install_method=lambda: self.method,
            _tak_usable_docker_zips=lambda zips: (zips, None),
            _tak_staged_unsupported_message=lambda fedhub=False: None,
            _run_tracked=lambda *a, **k: None, run_takserver_deploy=lambda *a, **k: None,
        )
        app = flask.Flask('ops3024')
        app.add_url_rule('/deploy', view_func=ns['deploy_takserver'], methods=['POST'])
        body = {'cert_country': 'US', 'cert_state': 'CA', 'cert_city': 'SF', 'cert_org': 'TAK',
                'cert_ou': 'TAK', 'root_ca_name': 'ROOT-CA-01',
                'intermediate_ca_name': 'INTERMEDIATE-CA-01', 'server_cert_signer': 'intermediate'}
        body.update(extra)
        return app.test_client().post('/deploy', json=body)

    def ca_text(self):
        return {p.name: p.read_text() for p in self.certs.iterdir()}


@pytest.mark.parametrize('method', ['native', 'container'])
def test_deploy_on_an_installed_box_keeps_certs_files(tmp_path, method):
    """The bug: the second Deploy removed certs/files and made a new CA."""
    box = Box(tmp_path, method=method, ca=('root-ca.pem', 'ca.pem'), core_config=True)
    r = box.post()
    assert box.ca_text() == {'root-ca.pem': 'old CA', 'ca.pem': 'old CA'}
    assert box.started == []
    assert r.status_code == 400
    assert r.get_json()['error'] == ('TAK Server is already installed. Deploy would make a new certificate '
                                     'authority and enrolled devices would stop working.')


@pytest.mark.parametrize('ca', ['root-ca.pem', 'ca.pem'])
def test_one_ca_file_and_no_core_config_is_still_installed(tmp_path, ca):
    """A server that lost CoreConfig.xml shows the Deploy form, but its CA must stay."""
    box = Box(tmp_path, ca=(ca,), core_config=False)
    assert box.post().status_code == 400
    assert box.ca_text() == {ca: 'old CA'}


def test_an_old_page_gets_the_same_refusal(tmp_path):
    """A page loaded before the update can send any subset of the fields, or none."""
    box = Box(tmp_path, ca=('root-ca.pem',), core_config=True)
    for body in ({}, {'cert_password': 'x'}, {'deployment_mode': 'two_server'}):
        r = box.post(**body)
        assert r.status_code == 400 and 'already installed' in r.get_json()['error'], body
    assert box.started == [] and box.settings == {}, 'a refused call saves nothing'


@pytest.mark.parametrize('method', ['native', 'container'])
def test_retry_after_a_first_deploy_that_failed_after_the_ca_was_made(tmp_path, method):
    box = Box(tmp_path, method=method, ca=('root-ca.pem', 'ca.pem'), core_config=True,
              settings={'takserver_deploy_unfinished': True})
    r = box.post()
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert len(box.started) == 1


@pytest.mark.parametrize('core_config', [False, True])
def test_a_box_with_no_ca_deploys(tmp_path, core_config):
    """Fresh box, or a Deploy that failed before Step 7 (CoreConfig.xml may be there already)."""
    box = Box(tmp_path, core_config=core_config)
    r = box.post()
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert len(box.started) == 1


def _mark_ns(settings):
    return app_ns.load('_tak_deploy_mark_unfinished', load_settings=lambda: dict(settings),
                       save_settings=lambda s: (settings.clear(), settings.update(s)))


def test_the_unfinished_mark_is_set_and_removed():
    settings = {'other': 1}
    ns = _mark_ns(settings)
    ns['_tak_deploy_mark_unfinished'](True)
    assert settings == {'other': 1, 'takserver_deploy_unfinished': True}
    ns['_tak_deploy_mark_unfinished'](False)
    assert settings == {'other': 1}


APP = (pathlib.Path(__file__).resolve().parent.parent / 'app.py').read_text(encoding='utf-8')


def _body(name):
    m = re.search(r'^def %s\(.*?(?=^(?:def |@))' % name, APP, re.S | re.M)
    return m.group(0)


@pytest.mark.parametrize('fn', ['run_takserver_deploy', '_deploy_takserver_container'])
def test_both_deploy_jobs_mark_at_the_start_and_clear_only_at_the_end(fn):
    body = _body(fn)
    set_at = body.index('_tak_deploy_mark_unfinished(True)')
    clear_at = body.index('_tak_deploy_mark_unfinished(False)')
    assert set_at < body.index('rm -rf /opt/tak/certs/files') < clear_at
    assert body.count('_tak_deploy_mark_unfinished(False)') == 1
    assert "'complete': True" in body[clear_at:].splitlines()[1], 'cleared only on the success line'


def test_uninstall_removes_the_mark():
    assert '_settings.pop(_TAK_DEPLOY_UNFINISHED_KEY, None)' in _body('takserver_uninstall')
