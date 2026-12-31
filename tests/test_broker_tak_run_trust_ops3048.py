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
"""The console does not choose what runs as `tak` from /opt/tak (ops #3048, after ops #3045).

The broker runs the TAK cert scripts as `tak`, and TAK Server loads lib/*.jar and sources
setenv.sh. `tak` reads CoreConfig.xml (database and keystore passwords). Nothing is run
here: the rulebook is called directly, and the file owners and modes come from a table
(the layout read on two native boxes, Ubuntu and Rocky).
"""
import base64
import importlib.util
import os
import pathlib
import stat
import subprocess
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
CERTS = '/opt/tak/certs'
HUB_CERTS = '/opt/tak/federation-hub/certs'
LIB = '/opt/tak/lib'
UP = '/home/takwerx/infra-TAK/uploads'
TAK_UID, CONSOLE_UID = 995, 1000


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops3048',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()


def _st(kind, mode, uid=TAK_UID, gid=None):
    return types.SimpleNamespace(st_mode=kind | mode, st_uid=uid,
                                 st_gid=uid if gid is None else gid, st_nlink=1)


def _d(mode=0o755, uid=TAK_UID):
    return _st(stat.S_IFDIR, mode, uid)


def _f(mode, uid=TAK_UID, gid=None):
    return _st(stat.S_IFREG, mode, uid, gid)


def _layout():
    t = {'/': _d(uid=0), '/opt': _d(uid=0), '/opt/tak': _d(), LIB: _d(),
         '/opt/tak/federation-hub': _d()}
    for folder in (CERTS, HUB_CERTS):
        t[folder] = _d()
        t[folder + '/makeCert.sh'] = _f(0o500)
        t[folder + '/makeRootCa.sh'] = _f(0o500)
        t[folder + '/cert-metadata.sh'] = _f(0o674)     # as the .deb/.rpm ships it
        t[folder + '/config.cfg'] = _f(0o674)
    return t


def _box(monkeypatch, table):
    """Give the broker a /opt/tak made of `table`; every other call goes to the real os."""
    def lstat(p, *a, **k):
        if p in table:
            return table[p]
        if p == '/opt' or p.startswith('/opt/'):
            raise FileNotFoundError(p)
        return os.lstat(p, *a, **k)

    class _Path:
        def __getattr__(self, name):
            return getattr(os.path, name)

        def lexists(self, p):
            return p in table

        def islink(self, p):
            return p in table and stat.S_ISLNK(table[p].st_mode)

        def isdir(self, p):
            return p in table and stat.S_ISDIR(table[p].st_mode)

        def realpath(self, p):
            return os.path.normpath(p)

    class _Os:
        path = _Path()

        def __getattr__(self, name):
            return getattr(os, name)

    fake = _Os()
    fake.lstat = lstat
    monkeypatch.setattr(B, 'os', fake)
    monkeypatch.setattr(B, 'pwd', types.SimpleNamespace(
        getpwnam=lambda name: types.SimpleNamespace(pw_uid=TAK_UID, pw_gid=TAK_UID)))


@pytest.fixture
def native(monkeypatch):
    table = _layout()
    _box(monkeypatch, table)
    return table


def _exec(argv, cwd=None):
    return B._evaluate({'op': 'exec', 'argv': argv, 'cwd': cwd})[0]


def _write(path, content=b'x', mode='w'):
    return B._evaluate({'op': 'write', 'path': path, 'mode': mode,
                        'content_b64': base64.b64encode(content).decode()})[0]


def _cert(folder, script='makeCert.sh'):
    return ['runuser', '-u', 'tak', '--', f'{folder}/{script}', 'client', 'user1']


# ---- cert scripts run as tak --------------------------------------------------------------

@pytest.mark.parametrize('folder', [CERTS, HUB_CERTS])
@pytest.mark.parametrize('script', ['makeCert.sh', 'makeRootCa.sh'])
def test_package_layout_runs_the_cert_scripts(native, folder, script):
    assert _exec(_cert(folder, script), cwd=folder) == 'ALLOW'
    assert _exec(_cert(folder, script)) == 'ALLOW'


@pytest.mark.parametrize('folder', [CERTS, HUB_CERTS])
@pytest.mark.parametrize('name,planted', [
    ('makeCert.sh', _f(0o755, uid=CONSOLE_UID)),
    ('makeCert.sh', _f(0o777)),
    ('makeCert.sh', _st(stat.S_IFLNK, 0o777)),
    ('cert-metadata.sh', _f(0o644, uid=CONSOLE_UID)),
    ('cert-metadata.sh', _f(0o666)),
    ('cert-metadata.sh', _f(0o664, gid=CONSOLE_UID)),
    ('config.cfg', _f(0o676)),
    ('config.cfg', _st(stat.S_IFLNK, 0o777, uid=0)),
    ('', _d(0o777)),
    ('', _d(uid=CONSOLE_UID)),
])
def test_a_planted_file_or_folder_stops_the_cert_script(native, folder, name, planted):
    native[f'{folder}/{name}'.rstrip('/')] = planted
    assert _exec(_cert(folder), cwd=folder) == 'DENY'


def test_a_linked_tak_folder_stops_the_cert_script(native):
    native['/opt/tak'] = _st(stat.S_IFLNK, 0o777, uid=0)
    assert _exec(_cert(CERTS), cwd=CERTS) == 'DENY'


@pytest.mark.parametrize('cwd', ['/tmp', '/home/takwerx', '/opt/tak', '/opt/tak/certs/files'])
def test_a_cert_script_runs_from_its_own_folder_only(native, cwd):
    assert _exec(_cert(CERTS), cwd=cwd) == 'DENY'


@pytest.mark.parametrize('cwd', [None, '/tmp', CERTS])
def test_the_broker_starts_the_cert_script_in_its_own_folder(native, monkeypatch, cwd):
    seen = []

    def run(argv, **kw):
        seen.append(kw.get('cwd'))
        return subprocess.CompletedProcess(argv, 0, b'', b'')

    monkeypatch.setattr(B, '_run_maybe_ufw_locked', run)
    B._do_exec({'op': 'exec', 'argv': _cert(CERTS), 'cwd': cwd})
    assert seen == [CERTS]


# ---- lib/: one plugin jar, nothing else ---------------------------------------------------

@pytest.mark.parametrize('path', [
    f'{LIB}/evil.sh', f'{LIB}/logback.xml', f'{LIB}/Evil.class', f'{LIB}/sub/a.jar',
    f'{LIB}/a b.jar', LIB,
])
def test_write_into_lib_takes_a_plugin_jar_only(native, path):
    assert _write(path) == 'DENY'


@pytest.mark.parametrize('argv', [
    ['tee', f'{LIB}/logback.xml'],
    ['cp', f'{UP}/a.jar', f'{LIB}/logback.xml'],
    ['cp', f'{UP}/a.jar', LIB],
    ['cp', f'{UP}/a.jar', LIB + '/'],
    ['cp', '-r', f'{CERTS}/files', f'{LIB}/x.jar'],
    ['cp', '-p', f'{UP}/a.jar', f'{LIB}/a.jar'],
    ['cp', '--preserve=all', f'{UP}/a.jar', f'{LIB}/a.jar'],
    ['install', '-m', '644', f'{UP}/a.jar', f'{LIB}/a.properties'],
    ['install', '-m', '666', f'{UP}/a.jar', f'{LIB}/a.jar'],
    ['mv', f'{CERTS}/files/a.jar', f'{LIB}/a.jar'],
    ['ln', '-s', f'{CERTS}/files/a.jar', f'{LIB}/a.jar'],
    ['touch', f'{LIB}/a.jar'],
    ['mkdir', f'{LIB}/org'],
    ['mkdir', '-m777', LIB],
    ['gpg', '--dearmor', '-o', f'{LIB}/a.jar'],
    ['docker', 'save', '-o', f'{LIB}/a.jar', 'img'],
    ['docker', 'build', '-o', LIB, '.'],
    ['docker', 'build', '-o', '/opt/tak', '.'],
    ['docker', 'build', '--output', 'type=local,dest=/opt/tak/certs', '.'],
])
def test_no_exec_route_puts_another_file_where_tak_loads_it(native, argv):
    assert _exec(argv) == 'DENY', argv


@pytest.mark.parametrize('host', ['/opt/tak', '/opt/tak/', CERTS, LIB, f'{LIB}/a.jar'])
def test_docker_cp_never_writes_there_as_root(native, host):
    """The host side is then staged: done by the console user, who cannot write there."""
    assert B._docker_cp_needs_stage(['docker', 'cp', 'ctr:/tmp/x', host])


def test_docker_cp_reads_and_data_folders_stay_as_they_were(native):
    assert not B._docker_cp_needs_stage(['docker', 'cp', f'{LIB}/a.jar', 'ctr:/tmp/a.jar'])
    assert not B._docker_cp_needs_stage(['docker', 'cp', 'ctr:/tmp/x', f'{CERTS}/files/x'])


@pytest.mark.parametrize('argv', [
    ['mkdir', '-p', LIB],
    ['cp', f'{UP}/my-plugin_1.2.jar', f'{LIB}/my-plugin_1.2.jar'],
    ['install', '-m', '644', f'{UP}/a.jar', f'{LIB}/a.jar'],
    ['chmod', '644', f'{LIB}/a.jar'],
    ['rm', '-f', f'{LIB}/a.jar'],
    ['chown', '-R', 'tak:tak', '/opt/tak'],
    ['chown', 'root:root', f'{LIB}/a.jar'],
    ['chmod', '-R', 'g+rwX', f'{CERTS}/files'],
])
def test_plugin_upload_remove_and_ownership_repair_still_pass(native, argv):
    assert _exec(argv) == 'ALLOW', argv


@pytest.mark.parametrize('argv', [
    ['chown', 'takwerx', f'{LIB}/a.jar'],
    ['chown', '-R', 'takwerx:takwerx', '/opt/tak'],
    ['chown', 'takwerx', '/opt/tak/setenv.sh'],
    ['chown', 'tak:takwerx', LIB],
    ['chmod', '777', LIB],
    ['chmod', 'o+w', '/opt/tak/setenv.sh'],
    ['chmod', '-R', '775', '/opt/tak'],
    ['ln', '-sf', f'{CERTS}/files/x', '/opt/tak/setenv.sh'],
    ['mv', f'{CERTS}/files/x', '/opt/tak/setenv.sh'],
    ['cp', '-p', f'{UP}/x', '/opt/tak/setenv.sh'],
])
def test_what_tak_server_loads_stays_owned_and_closed(native, argv):
    assert _exec(argv) == 'DENY', argv


def test_the_console_still_writes_setenv_and_a_jar(native):
    assert _write('/opt/tak/setenv.sh', b'# memory settings\n') == 'ALLOW'
    assert _write(f'{LIB}/a.jar') == 'ALLOW'


@pytest.mark.parametrize('path', ['/opt/tak/setenv.sh', f'{LIB}/a.jar'])
@pytest.mark.parametrize('perm,verdict', [(None, 'ALLOW'), (0o644, 'ALLOW'), (0o755, 'ALLOW'),
                                          (0o666, 'DENY'), (0o775, 'DENY'), (0o4755, 'DENY')])
def test_a_write_cannot_open_up_what_tak_server_loads(native, path, perm, verdict):
    assert B._evaluate({'op': 'write', 'path': path, 'mode': 'w', 'perm': perm,
                        'content_b64': ''})[0] == verdict


def test_a_container_install_keeps_its_old_answers(native):
    """/opt/tak is a link into the console's own bundle there: these rules add nothing."""
    native['/opt/tak'] = _st(stat.S_IFLNK, 0o777, uid=0)
    assert _write(f'{LIB}/notes.txt') == 'ALLOW'
    assert _exec(['cp', '/tmp/p.jar', f'{LIB}/p.properties']) == 'ALLOW'
    assert _exec(['chown', 'takwerx', f'{LIB}/p.jar']) == 'ALLOW'
    assert _exec(['mv', f'{LIB}/p.jar', f'{LIB}/p.old']) == 'ALLOW'
