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
"""TAK Server Update on a split pair whose two servers run different OS families (ops #2940).

Field (fresh-install run, TAK Server on Ubuntu 22.04, database on Rocky 9): the page refused the
core .deb with the database .rpm, "requires both takserver-core and takserver-database .deb
packages". The database package and the command that installs it follow the OS of Server One.
The real route and updaters run here with the system calls faked.
"""

import os
import pathlib
import shutil
import subprocess

import pytest

from test_takserver_update_paths_ops1336 import _route, _split_run

REPO = pathlib.Path(__file__).resolve().parent.parent
SPLIT = {'mode': 'two_server', 'server_one': {'host': 'db1'}}
UBUNTU, ROCKY = 'ubuntu debian', 'rocky rhel centos fedora'
CORE_DEB = 'takserver-core_5.8-RELEASE105_all.deb'
CORE_RPM = 'takserver-core-5.8-RELEASE105.noarch.rpm'
DB_DEB = 'takserver-database_5.8-RELEASE105_all.deb'
DB_RPM = 'takserver-database-5.8-RELEASE105.noarch.rpm'


def _up(tmp_path, files, family, s1_os, installed='5.8-RELEASE92', s1_major=18):
    return _route(tmp_path, files, installed, family=family, deployment=SPLIT, s1_os=s1_os,
                  s1_major=s1_major)


# ── the Update button ───────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('family,s1_os,files,job', [
    ('debian', ROCKY, [CORE_DEB, DB_RPM], 'run_takserver_upgrade_two_server'),
    ('rhel', UBUNTU, [CORE_RPM, DB_DEB], 'run_takserver_upgrade_two_server_rhel'),
    ('debian', UBUNTU, [CORE_DEB, DB_DEB], 'run_takserver_upgrade_two_server'),
    ('rhel', ROCKY, [CORE_RPM, DB_RPM], 'run_takserver_upgrade_two_server_rhel'),
])
def test_every_split_pair_starts_its_update(tmp_path, family, s1_os, files, job):
    resp, started = _up(tmp_path, files, family, s1_os)
    assert resp == {'success': True} and started == [job]


@pytest.mark.parametrize('family,s1_os,files,needed', [
    ('debian', ROCKY, [CORE_DEB, DB_DEB], '.rpm'),
    ('rhel', UBUNTU, [CORE_RPM, DB_RPM], '.deb'),
])
def test_the_wrong_database_package_type_is_refused_before_anything_changes(tmp_path, family, s1_os,
                                                                           files, needed):
    resp, started = _up(tmp_path, files, family, s1_os)
    assert started == []
    body, code = resp
    assert code == 400 and f'takserver-database {needed}' in body['error']
    assert 'Nothing has been changed' in body['error']


@pytest.mark.parametrize('family,files', [('debian', [CORE_DEB, DB_DEB]), ('rhel', [CORE_RPM, DB_RPM])])
def test_an_unreadable_server_one_os_is_refused(tmp_path, family, files):
    resp, started = _up(tmp_path, files, family, 'some-other-os')
    assert started == []
    body, code = resp
    assert code == 400 and 'Could not read the operating system of Server One' in body['error']


@pytest.mark.parametrize('family,s1_os,files', [
    ('debian', ROCKY, [CORE_DEB, DB_RPM]),
    ('rhel', UBUNTU, [CORE_RPM, DB_DEB]),
])
def test_the_58_migration_of_a_mixed_pair_starts_too(tmp_path, family, s1_os, files):
    resp, started = _up(tmp_path, files, family, s1_os, installed='5.7-RELEASE43', s1_major=15)
    assert resp['migration'] is True and started == ['run_takserver_58_two_server_migration']


@pytest.mark.parametrize('family,files,installed,s1_major', [
    ('debian', [CORE_DEB, DB_DEB], '5.8-RELEASE92', 18),
    ('rhel', [CORE_RPM, DB_RPM], '5.8-RELEASE92', 18),
    ('debian', [CORE_DEB, DB_DEB], '5.7-RELEASE43', 15),
])
def test_an_update_that_started_while_server_one_answered_is_not_started_twice(tmp_path, family, files,
                                                                              installed, s1_major):
    resp, started = _route(tmp_path, files, installed, family=family, deployment=SPLIT, s1_major=s1_major,
                           on_probe=lambda status: status.update(running=True))
    assert started == []
    body, code = resp
    assert code == 409 and body['error'] == 'Update already in progress'


def test_a_newer_leftover_of_the_other_type_is_not_picked(tmp_path):
    # An earlier try left a .deb in the upload folder; Server One is Rocky.
    for name, age in ((CORE_DEB, 100), (DB_RPM, 100), (DB_DEB, 0)):
        (tmp_path / name).write_bytes(b'x')
        t = (tmp_path / name).stat().st_mtime - age
        os.utime(tmp_path / name, (t, t))
    resp, started = _up(tmp_path, [], 'debian', ROCKY)
    assert resp == {'success': True} and started == ['run_takserver_upgrade_two_server']


def test_a_mixed_pair_still_refuses_two_different_releases(tmp_path):
    resp, started = _up(tmp_path, [CORE_DEB, 'takserver-database-5.8-RELEASE104.noarch.rpm'],
                        'debian', ROCKY)
    body, code = resp
    assert started == [] and code == 400 and 'SAME release' in body['error']


# ── what runs on Server One ─────────────────────────────────────────────────────────────────

def _cfg(password='pw'):
    return {'database': {'port': 5432, 'password': password}}


@pytest.mark.parametrize('fn', ['run_takserver_upgrade_two_server', 'run_takserver_upgrade_two_server_rhel'])
def test_an_rpm_on_server_one_is_installed_with_dnf_and_gets_the_schema_step(fn):
    sent = []
    _, status, text = _split_run(fn, s1_ext='.rpm', sent=sent, tak_cfg=_cfg(),
                                 schema_out='Schema is up to date')
    assert any('dnf -y install ./takserver-database' in c for c in sent), text
    assert not any('apt-get' in c for c in sent)
    assert any('SchemaManager.jar' in c for c in sent)
    assert status['error'] is False and status['complete'] is True, text


@pytest.mark.parametrize('fn', ['run_takserver_upgrade_two_server', 'run_takserver_upgrade_two_server_rhel'])
def test_a_deb_on_server_one_is_installed_with_apt_and_needs_no_schema_step(fn):
    sent = []
    _, status, text = _split_run(fn, s1_ext='.deb', sent=sent, tak_cfg=_cfg())
    assert any('apt-get install' in c and 'takserver-database' in c for c in sent), text
    assert not any('dnf ' in c or 'SchemaManager.jar' in c for c in sent)
    assert status['error'] is False and status['complete'] is True, text


def test_a_schema_that_could_not_run_leaves_tak_stopped_on_a_mixed_pair():
    _, status, text = _split_run('run_takserver_upgrade_two_server', s1_ext='.rpm', tak_cfg=_cfg(),
                                 schema_out='java.lang.UnsupportedClassVersionError: x')
    assert status['error'] is True and status['complete'] is False
    assert 'left STOPPED' in text


# ── the upload box ──────────────────────────────────────────────────────────────────────────

@pytest.mark.skipif(not shutil.which('node'), reason='node not installed')
def test_the_update_upload_box_takes_the_other_database_type_on_a_split_pair():
    js = (REPO / 'static' / 'takserver.js').read_text(encoding='utf-8')
    start = js.index('function isUpgradeFileTypeOk(')
    fn = js[start:js.index('\n}\n', start) + 3]
    cases = [  # split, name, this host's type, accepted
        (True, DB_RPM, '.deb', True),
        (True, DB_DEB, '.rpm', True),
        (True, CORE_RPM, '.deb', False),
        (False, DB_RPM, '.deb', False),
        (False, CORE_DEB, '.deb', True),
        (True, 'takserver-docker-database-5.8.zip', '.deb', False),
        (True, DB_DEB, '.zip', False),
    ]
    for split, name, ext, ok in cases:
        out = subprocess.run(
            ['node', '-e', f'function isUpgradeTwoServerMode(){{return {str(split).lower()}}}\n{fn}\n'
                           f'console.log(isUpgradeFileTypeOk("{name}","{ext}"))'],
            capture_output=True, text=True, timeout=20, check=True).stdout.strip()
        assert out == str(ok).lower(), (split, name, ext)
