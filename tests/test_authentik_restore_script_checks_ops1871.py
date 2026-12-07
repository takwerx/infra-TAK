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
"""scripts/authentik-restore-dump.sh checks what it starts and what it writes (ops #1871).

Before it changes anything: the compose file asks for no host access, and .env and the compose
file are plain files. The tag is written through one handle and no link is followed. The script
runs for real, in bash, against the fake `docker` of tests/test_authentik_restore_script_ops1751.py.
"""

import importlib.util
import json
import os
import pathlib
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != 'linux', reason='the script is for Linux hosts (GNU realpath, stat)')

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('restore_script_ops1751', HERE / 'test_authentik_restore_script_ops1751.py')
_base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_base)
Box, OLD, NEW = _base.Box, _base.OLD, _base.NEW

ENV_BEFORE = 'PG_PASS=x\nAUTHENTIK_TAG=2026.11.0\n'
KEEP = 'a file that belongs to someone else\nAUTHENTIK_TAG=keep-me\n'


def _set(box, **kw):
    st = box.st()
    st.update(kw)
    box.state.write_text(json.dumps(st))


def _untouched(box):
    """Nothing was stopped, nothing restored, no copy taken."""
    return (box.st()['log'] == [] and box.live() == (OLD | NEW, 9)
            and list(box.root.glob('authentik-before-restore-*')) == [])


IMAGE = 'ghcr.io/goauthentik/server:2026.11.0'
SOCKET = {'type': 'bind', 'source': '/var/run/docker.sock', 'target': '/var/run/docker.sock'}


def _model(box, **service):
    svc = {'image': IMAGE, 'command': ['worker'], 'entrypoint': None,
           'volumes': [{'type': 'bind', 'source': str(box.dir / 'media'), 'target': '/media'}]}
    svc.update(service)
    return {'services': {'server': {'image': IMAGE, 'command': ['server'], 'volumes': []}, 'worker': svc},
            'volumes': {'database': {'name': 'authentik_database'}}}


def _with(model, name, **service):
    """The model, with one more (or one changed) service."""
    svc = dict(model['services'].get(name) or {})
    svc.update(service)
    model['services'][name] = svc
    return model


# ── the tag write ────────────────────────────────────────────────────────────

def test_a_link_beside_env_is_not_written_through(tmp_path):
    box = Box(tmp_path)
    other = tmp_path / 'other-file'
    other.write_text(KEEP)
    (box.dir / '.env.restore-tmp').symlink_to(other)
    r = box.run('--yes')
    assert r.returncode == 0, r.stdout + r.stderr
    assert other.read_text() == KEEP
    assert (box.dir / '.env').read_text() == 'PG_PASS=x\nAUTHENTIK_TAG=2026.8.7\n'
    assert 'AUTHENTIK_TAG:-2026.8.7}' in (box.dir / 'docker-compose.yml').read_text()
    assert box.st()['log'][-1] == 'up 2026.8.7'


@pytest.mark.parametrize('name', ['.env', 'docker-compose.yml'])
@pytest.mark.parametrize('how', ['symlink', 'hardlink'])
def test_a_tag_file_that_is_a_link_is_refused_before_anything_changes(tmp_path, name, how):
    box = Box(tmp_path)
    other = tmp_path / 'other-file'
    other.write_text((box.dir / name).read_text())
    before = other.read_text()
    (box.dir / name).unlink()
    if how == 'symlink':
        (box.dir / name).symlink_to(other)
    else:
        os.link(other, box.dir / name)
    r = box.run('--yes')
    assert r.returncode != 0, r.stdout + r.stderr
    assert other.read_text() == before, 'the file behind the link was written'
    assert _untouched(box), box.st()['log']
    assert name in r.stderr and '--keep-tag' in r.stderr


def test_keep_tag_writes_nothing_so_a_linked_env_is_fine(tmp_path):
    box = Box(tmp_path)
    other = tmp_path / 'other-file'
    other.write_text(ENV_BEFORE)
    (box.dir / '.env').unlink()
    (box.dir / '.env').symlink_to(other)
    r = box.run('--yes', '--keep-tag')
    assert r.returncode == 0, r.stdout + r.stderr
    assert other.read_text() == ENV_BEFORE


def test_the_tag_write_keeps_every_other_line_and_the_file_mode(tmp_path):
    box = Box(tmp_path)
    env = box.dir / '.env'
    env.write_text('# comment\nPG_PASS=a=b $x\n  AUTHENTIK_TAG = 2026.11.0\nAUTHENTIK_TAG_NOTE=2026.11.0\nLAST=1')
    env.chmod(0o640)
    (box.dir / 'compose.yml').write_text('a: ${AUTHENTIK_TAG:-2026.11.0}\nb: "${AUTHENTIK_TAG:-2026.11.0}" # ${OTHER:-x}\n')
    r = box.run('--yes')
    assert r.returncode == 0, r.stdout + r.stderr
    assert env.read_text() == '# comment\nPG_PASS=a=b $x\n  AUTHENTIK_TAG = 2026.8.7\nAUTHENTIK_TAG_NOTE=2026.11.0\nLAST=1'
    assert env.stat().st_mode & 0o777 == 0o640
    assert (box.dir / 'compose.yml').read_text() == 'a: ${AUTHENTIK_TAG:-2026.8.7}\nb: "${AUTHENTIK_TAG:-2026.8.7}" # ${OTHER:-x}\n'
    assert not list(box.dir.glob('*restore-tmp*'))


# ── the compose file ─────────────────────────────────────────────────────────

BAD = {
    'privileged': lambda box: _model(box, privileged=True),
    'host-folder': lambda box: _model(box, volumes=[{'type': 'bind', 'source': '/', 'target': '/host'}]),
    'folder-beside': lambda box: _model(box, volumes=[{'type': 'bind', 'source': str(box.dir) + '-other/x', 'target': '/x'}]),
    # the Docker socket: only Authentik's own worker may have it (see GOOD_SOCKET below)
    'docker-socket': lambda box: _with(_model(box), 'server', volumes=[SOCKET]),
    'docker-socket-in-a-new-service': lambda box: _with(_model(box), 'helper', image='alpine', command=['sleep', '1d'], volumes=[SOCKET]),
    'docker-socket-short-form': lambda box: _with(_model(box), 'ldap', image=IMAGE, volumes=['/run/docker.sock:/var/run/docker.sock']),
    'docker-socket-worker-with-another-image': lambda box: _model(box, image='alpine:3', volumes=[SOCKET]),
    'docker-socket-worker-with-another-command': lambda box: _model(box, command=['sh', '-c', 'worker'], volumes=[SOCKET]),
    'docker-socket-worker-with-an-entrypoint': lambda box: _model(box, entrypoint=['/media/run.sh'], volumes=[SOCKET]),
    'docker-socket-worker-and-no-server': lambda box: {'services': {'worker': _model(box, volumes=[SOCKET])['services']['worker']}},
    'short-form-mount': lambda box: _model(box, volumes=['/etc:/host-etc:ro']),
    'cap-add': lambda box: _model(box, cap_add=['SYS_ADMIN']),
    'device': lambda box: _model(box, devices=[{'source': '/dev/sda', 'target': '/dev/sda'}]),
    'pid-host': lambda box: _model(box, pid='host'),
    'network-host': lambda box: _model(box, network_mode='host'),
    'security-opt': lambda box: _model(box, security_opt=['seccomp:unconfined']),
    'volumes-from': lambda box: _model(box, volumes_from=['other']),
    'volume-is-a-host-folder': lambda box: dict(_model(box), volumes={'x': {'driver_opts': {'type': 'none', 'o': 'bind', 'device': '/etc'}}}),
}


@pytest.mark.parametrize('case', sorted(BAD))
def test_a_compose_file_that_asks_for_host_access_is_refused_before_anything_changes(tmp_path, case):
    box = Box(tmp_path)
    _set(box, model=BAD[case](box))
    r = box.run('--yes')
    assert r.returncode != 0, r.stdout + r.stderr
    assert _untouched(box), box.st()['log']
    assert 'AUTHENTIK_TAG=2026.11.0' in (box.dir / '.env').read_text()
    assert '--allow-compose' in r.stderr and 'nothing was changed' in r.stderr
    named = {'volume-is-a-host-folder': 'volume x', 'docker-socket': 'service server',
             'docker-socket-in-a-new-service': 'service helper', 'docker-socket-short-form': 'service ldap'}
    assert named.get(case, 'service worker') in r.stderr
    if case.startswith('docker-socket'):
        assert 'mounts the Docker socket' in r.stderr


def test_a_mount_that_is_a_link_out_of_the_folder_is_refused(tmp_path):
    box = Box(tmp_path)
    outside = tmp_path / 'outside'
    outside.mkdir()
    (box.dir / 'media').symlink_to(outside)
    _set(box, model=_model(box))
    r = box.run('--yes')
    assert r.returncode != 0 and _untouched(box)


def test_check_refuses_the_same_compose_file(tmp_path):
    box = Box(tmp_path)
    _set(box, model=BAD['privileged'](box))
    r = box.run('--check')
    assert r.returncode != 0 and 'privileged' in r.stderr and _untouched(box)


def test_a_compose_file_docker_cannot_read_is_refused(tmp_path):
    box = Box(tmp_path)
    _set(box, config_rc=15)
    r = box.run('--yes')
    assert r.returncode != 0 and _untouched(box)
    assert 'could not read the compose file' in r.stderr


def test_the_operator_can_allow_a_compose_file_after_reading_the_refusal(tmp_path):
    box = Box(tmp_path)
    _set(box, model=BAD['host-folder'](box))
    r = box.run('--yes', '--allow-compose')
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.live() == (OLD, 3) and box.st()['log'][-1] == 'up 2026.8.7'


def test_the_stock_layout_passes(tmp_path):
    box = Box(tmp_path)
    _set(box, model=_model(box, user='root', security_opt=['no-new-privileges:true'], privileged=False,
                           volumes=[{'type': 'bind', 'source': str(box.dir / 'certs'), 'target': '/certs'},
                                    {'type': 'bind', 'source': str(box.dir), 'target': '/all'},
                                    {'type': 'volume', 'source': 'database', 'target': '/data'},
                                    {'type': 'tmpfs', 'target': '/run'}]))
    r = box.run('--yes')
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.live() == (OLD, 3)


def _without_entrypoint(model):
    """docker compose leaves the key out when the file sets no entrypoint."""
    for svc in model['services'].values():
        svc.pop('entrypoint', None)
    return model


# Authentik's own compose file mounts the Docker socket in its worker. infra-TAK takes the mount out,
# but a box can still hold it (an older release, a compose file put back by hand). A restore during an
# outage must not stop on that box.
GOOD_SOCKET = {
    'stock-worker': lambda box: _model(box, user='root', volumes=[
        SOCKET, {'type': 'bind', 'source': str(box.dir / 'media'), 'target': '/media'},
        {'type': 'bind', 'source': str(box.dir / 'certs'), 'target': '/certs'},
        {'type': 'bind', 'source': str(box.dir / 'custom-templates'), 'target': '/templates'}]),
    'run-path': lambda box: _model(box, volumes=[{'type': 'bind', 'source': '/run/docker.sock', 'target': '/var/run/docker.sock'}]),
    'short-form-and-string-command': lambda box: _model(box, command='worker', volumes=['/var/run/docker.sock:/var/run/docker.sock']),
    'read-only': lambda box: _model(box, volumes=[dict(SOCKET, read_only=True)]),
    'no-entrypoint-key': lambda box: _without_entrypoint(_model(box, volumes=[SOCKET])),
}


@pytest.mark.parametrize('case', sorted(GOOD_SOCKET))
def test_the_docker_socket_in_authentiks_own_worker_does_not_stop_a_restore(tmp_path, case):
    box = Box(tmp_path)
    _set(box, model=GOOD_SOCKET[case](box))
    r = box.run('--yes')
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.live() == (OLD, 3) and box.st()['log'][-1] == 'up 2026.8.7'
    assert 'note: service worker mounts the Docker socket' in r.stdout
    assert '--allow-compose' not in r.stdout + r.stderr


def test_check_says_the_worker_has_the_docker_socket_and_changes_nothing(tmp_path):
    box = Box(tmp_path)
    _set(box, model=GOOD_SOCKET['stock-worker'](box))
    r = box.run('--check')
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.count('note: service worker mounts the Docker socket') == 1 and _untouched(box)


def test_a_compose_file_with_no_docker_socket_gets_no_note(tmp_path):
    box = Box(tmp_path)
    _set(box, model=_model(box))
    r = box.run('--yes')
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'note:' not in r.stdout + r.stderr


def test_the_worker_socket_does_not_hide_another_problem(tmp_path):
    box = Box(tmp_path)
    _set(box, model=_with(GOOD_SOCKET['stock-worker'](box), 'server', privileged=True))
    r = box.run('--yes')
    assert r.returncode != 0 and _untouched(box)
    assert 'service server: privileged' in r.stderr and 'note:' not in r.stdout + r.stderr


def test_a_compose_file_that_changes_during_the_restore_is_not_started(tmp_path):
    box = Box(tmp_path)
    _set(box, model_after_stop=BAD['privileged'](box))
    r = box.run('--yes')
    assert r.returncode != 0, r.stdout + r.stderr
    assert box.live() == (OLD, 3)                                    # the data is back
    assert not any(l.startswith('up') for l in box.st()['log'])      # but root did not start that file
    assert 'NOT started' in r.stderr and 'docker compose up -d' in r.stderr


def test_a_failed_restore_does_not_start_a_compose_file_that_changed(tmp_path):
    box = Box(tmp_path, restore_rc=2)
    _set(box, model_after_stop=BAD['docker-socket'](box))
    r = box.run('--yes')
    assert r.returncode != 0
    assert box.live() == (OLD | NEW, 9)
    assert not any(l.startswith('up') for l in box.st()['log'])
    assert 'not started' in (r.stdout + r.stderr)
