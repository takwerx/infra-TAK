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
"""TAK Server 5.9 is not supported yet: every entry point refuses a 5.9 package (ops #1816).

Field: a fresh Rocky 9 box with the 5.9 package stopped with "TAK Server is installed but has no
working database". The 5.9 schema tool needs Java 25, the box kept Java 17, and the installer
still printed "Database updated". Until the 5.9 upgrade path exists, a 5.9 (or newer) TAK Server
or Federation Hub package is refused by file name at upload, deploy, update, the two-server
deploys and the 5.8 migration. Nothing is changed on the box.
"""

import ast
import os
import pathlib
import re

import flask
import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _src(name, kind):
    for n in TREE.body:
        if kind is ast.FunctionDef and isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
        if kind is ast.Assign and isinstance(n, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


def _gate_ns(tmp_path, settings=None):
    ns = {'os': os, 're': re, 'UPLOAD_DIR': str(tmp_path),
          'load_settings': lambda: dict(settings or {})}
    for c in ('_TAK_VER_RE', 'TAK_MAX_SUPPORTED', 'TAK_UNSUPPORTED_MESSAGE', 'FEDHUB_UNSUPPORTED_MESSAGE'):
        exec(_src(c, ast.Assign), ns)
    for f in ('_tak_artifact_version', '_tak_is_fedhub_artifact', '_tak_unsupported_package_message',
              '_tak_staged_unsupported_message'):
        exec(_src(f, ast.FunctionDef), ns)
    return ns


# Every shape tak.gov hands out (the existing name parser is what the 5.8 gate uses too).
TOO_NEW = [
    'takserver_6.0-RELEASE1_all.deb', 'takserver-core_6.0-RELEASE1_all.deb',
    'takserver-database_6.0-RELEASE1_all.deb', 'takserver-6.0-RELEASE1.noarch.rpm',
    'takserver-core-6.0-RELEASE1.noarch.rpm', 'takserver-database-6.0-RELEASE1.noarch.rpm',
    'takserver-docker-hardened-6.0-RELEASE-1.zip', 'takserver-docker-6.0-RELEASE-1.zip',
    'TAKSERVER-DOCKER-HARDENED-6.0-RELEASE-1.zip', 'takserver-5.10-RELEASE1.noarch.rpm',
    'takserver_7.2-RELEASE5_all.deb',
]
SUPPORTED = [
    'takserver_5.9-RELEASE24_all.deb', 'takserver-core_5.9-RELEASE24_all.deb',
    'takserver-5.9-RELEASE24.noarch.rpm', 'takserver-docker-hardened-5.9-RELEASE-24.zip',
    'takserver_5.8-RELEASE105_all.deb', 'takserver-core_5.8-RELEASE105_all.deb',
    'takserver-5.8-RELEASE105.noarch.rpm', 'takserver-docker-hardened-5.8-RELEASE-105.zip',
    'takserver_5.7-RELEASE43_all.deb', 'takserver-docker-5.4-RELEASE.zip', 'takserver_4.10-RELEASE1_all.deb',
    'my-custom-package.deb',          # no version in the name: allowed, same rule as the 5.8 gate
]


@pytest.mark.parametrize('name', TOO_NEW)
def test_a_package_newer_than_59_is_refused_and_names_its_own_release(tmp_path, name):
    msg = _gate_ns(tmp_path)['_tak_unsupported_package_message'](name)
    ver = re.search(r'(\d+\.\d+)', name).group(1)
    assert msg and ('TAK Server %s is not supported' % ver) in msg and 'use TAK Server 5.9 or older' in msg.replace('Please ', '')
    assert 'Nothing was changed' in msg


@pytest.mark.parametrize('name', SUPPORTED)
def test_58_and_older_and_unparseable_names_pass(tmp_path, name):
    assert _gate_ns(tmp_path)['_tak_unsupported_package_message'](name) is None


def test_federation_hub_59_is_refused_and_kept_apart_from_tak_server(tmp_path):
    g = _gate_ns(tmp_path)['_tak_unsupported_package_message']
    assert 'Federation Hub 6.0 is not supported' in g('takserver-fed-hub_6.0-RELEASE1_all.deb', fedhub=True)
    # a Fed Hub file does not stop a TAK Server deploy, and a TAK Server file does not stop Fed Hub
    assert g('takserver-fed-hub_6.0-RELEASE1_all.deb') is None
    assert g('takserver_6.0-RELEASE1_all.deb', fedhub=True) is None
    assert g('takserver-fed-hub_5.9-RELEASE24_all.deb', fedhub=True) is None
    assert g('takserver-fed-hub_5.8-RELEASE105_all.deb', fedhub=True) is None


def test_the_dev_box_flag_lifts_the_stop(tmp_path):
    ns = _gate_ns(tmp_path, {'allow_tak_59': True})
    assert ns['_tak_unsupported_package_message']('takserver_6.0-RELEASE1_all.deb') is None
    (tmp_path / 'takserver_6.0-RELEASE1_all.deb').write_bytes(b'x')
    assert ns['_tak_staged_unsupported_message']() is None


def test_a_staged_59_file_is_named_so_the_operator_can_delete_it(tmp_path):
    (tmp_path / 'takserver_5.8-RELEASE105_all.deb').write_bytes(b'x')
    (tmp_path / 'takserver-core_6.0-RELEASE1_all.deb').write_bytes(b'x')
    (tmp_path / 'takserver-fed-hub_6.0-RELEASE1_all.deb').write_bytes(b'x')
    ns = _gate_ns(tmp_path)
    msg = ns['_tak_staged_unsupported_message']()
    assert 'takserver-core_6.0-RELEASE1_all.deb' in msg and 'fed-hub' not in msg
    fmsg = ns['_tak_staged_unsupported_message'](fedhub=True)
    assert 'takserver-fed-hub_6.0-RELEASE1_all.deb' in fmsg and 'takserver-core' not in fmsg


def test_only_58_staged_means_no_stop(tmp_path):
    (tmp_path / 'takserver_5.8-RELEASE105_all.deb').write_bytes(b'x')
    (tmp_path / 'takserver-public-gpg.key').write_bytes(b'x')
    assert _gate_ns(tmp_path)['_tak_staged_unsupported_message']() is None


def test_an_unreadable_uploads_folder_does_not_raise(tmp_path):
    ns = _gate_ns(tmp_path / 'missing')
    assert ns['_tak_staged_unsupported_message']() is None


# ── the real routes, cut out of app.py ───────────────────────────────────────────────────────

def _route_client(name, ns, tmp_path):
    exec(compile(_src(name, ast.FunctionDef), 'app.py:' + name, 'exec'), ns)
    app = flask.Flask('t')
    app.add_url_rule('/x', name, ns[name], methods=['POST'])
    return app.test_client()


def test_upload_route_refuses_a_59_package_before_saving_it(tmp_path):
    import io
    ns = _gate_ns(tmp_path)
    ns.update({'flask': flask, 'jsonify': flask.jsonify, 'request': flask.request,
               'secure_filename': lambda s: s.replace('/', '_'), 'login_required': lambda f: f,
               '_host_arch': lambda: 'amd64', '_distro_family': lambda: 'debian'})
    c = _route_client('upload_takserver_package', ns, tmp_path)
    r = c.post('/x', data={'files': (io.BytesIO(b'deb'), 'takserver_6.0-RELEASE1_all.deb')},
               content_type='multipart/form-data')
    assert r.status_code == 400
    assert 'TAK Server 6.0 is not supported' in r.get_json()['error']
    assert os.listdir(tmp_path) == [], 'a refused package must not be written to the uploads folder'
    r = c.post('/x', data={'files': (io.BytesIO(b'deb'), 'takserver_5.9-RELEASE24_all.deb')},
               content_type='multipart/form-data')
    assert r.status_code == 200 and r.get_json()['packages'][0]['filename'] == 'takserver_5.9-RELEASE24_all.deb'


def test_deploy_route_refuses_a_staged_59_package_before_anything_starts(tmp_path):
    (tmp_path / 'takserver-docker-hardened-6.0-RELEASE-1.zip').write_bytes(b'x')
    started = []
    ns = _gate_ns(tmp_path)
    ns.update({'jsonify': flask.jsonify, 'request': flask.request, 'login_required': lambda f: f,
               'deploy_status': {'running': False}, 'threading': type('T', (), {
                   'Thread': staticmethod(lambda **k: type('X', (), {'start': lambda s: started.append(k)})())})})
    c = _route_client('deploy_takserver', ns, tmp_path)
    r = c.post('/x', json={'cert_country': 'US'})
    assert r.status_code == 400 and 'TAK Server 6.0 is not supported' in r.get_json()['error']
    assert 'takserver-docker-hardened-6.0-RELEASE-1.zip' in r.get_json()['error']
    assert started == []


def test_update_route_refuses_a_staged_59_package_before_any_branch_runs(tmp_path, monkeypatch):
    (tmp_path / 'takserver-6.0-RELEASE1.noarch.rpm').write_bytes(b'x')
    started = []
    ns = _gate_ns(tmp_path)
    real_exists = os.path.exists
    monkeypatch.setattr(os.path, 'exists', lambda p: True if p == '/opt/tak' else real_exists(p))
    ns.update({'jsonify': flask.jsonify, 'login_required': lambda f: f})
    ns['threading'] = type('T', (), {'Thread': staticmethod(lambda **k: started.append(k))})
    c = _route_client('takserver_update', ns, tmp_path)
    r = c.post('/x')
    assert r.status_code == 400 and 'TAK Server 6.0 is not supported' in r.get_json()['error']
    assert 'takserver-6.0-RELEASE1.noarch.rpm' in r.get_json()['error']
    assert started == []


def test_every_entry_point_calls_the_stop():
    """A new route that takes a TAK package must call it too: this list guards against dropping one."""
    for fn, fed in (('upload_takserver_package', False), ('deploy_takserver', False),
                    ('takserver_update', False), ('takserver_58_migrate', False),
                    ('takserver_two_server_deploy_server_one', False),
                    ('takserver_two_server_deploy_server_two', False),
                    ('upload_fedhub_package', True), ('fedhub_deploy_api', True), ('fedhub_update_api', True)):
        body = _src(fn, ast.FunctionDef)
        assert re.search(r'_tak_(staged_)?unsupported_(package_)?message\(', body), f'{fn} lost the 5.9 stop'
        if fed:
            assert 'fedhub=True' in body, f'{fn} must check the Federation Hub files'


def test_the_supported_ceiling_is_59():
    assert TAK_CEILING == (5, 9)


TAK_CEILING = eval(_src('TAK_MAX_SUPPORTED', ast.Assign).split('=', 1)[1])
