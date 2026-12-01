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
"""ops #1103 (docker-bench 2.15): Docker live-restore, turned on with a reload.

`live-restore` is one of the daemon options Docker re-reads on SIGHUP, so enabling it restarts no
container. The function runs from the shipped app.py text against a fake box. The rules it leans on
(Swarm, a dockerd flag, invalid JSON, a reload that does not take) each have a case, and the shipped
broker is asked whether a non-root console may run every command it issues.
"""

import ast
import importlib.util
import json
import pathlib
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

_FUNCS = ('_docker_info_live_restore', '_docker_unit_has_live_restore_flag',
          '_docker_reload_daemon', '_ensure_docker_live_restore')
_CONSTS = ('DOCKER_DAEMON_JSON',)
DJ = '/etc/docker/daemon.json'


class Box:
    """A fake Docker host. `reload_takes` says whether SIGHUP makes dockerd pick up the file."""

    def __init__(self, daemon_json=None, live=False, swarm='inactive', unit='[Service]\nExecStart=/usr/bin/dockerd -H fd://\n',
                 reload_takes=True, reload_rc=0, info_rc=0, have_docker=True, etc_docker=True):
        self.files = {} if daemon_json is None else {DJ: daemon_json}
        self.live = live
        self.swarm = swarm
        self.unit = unit
        self.reload_takes = reload_takes
        self.reload_rc = reload_rc
        self.info_rc = info_rc
        self.have_docker = have_docker
        self.etc_docker = etc_docker
        self.commands = []
        self.writes = []

    def verbs(self):
        return [c[1] if len(c) > 1 else '' for c in self.commands]

    def ns(self):
        box = self

        def run(cmd, **kw):
            cmd = list(cmd)
            assert cmd[0] == 'SUDO'
            cmd = cmd[1:]
            box.commands.append(cmd)
            rc, out = 0, ''
            if cmd[:2] == ['docker', 'info']:
                rc = box.info_rc
                out = f"{'true' if box.live else 'false'}|{box.swarm}\n"
            elif cmd[:3] == ['systemctl', 'cat', 'docker']:
                out = box.unit
            elif cmd[:3] == ['systemctl', 'reload', 'docker'] or cmd[:2] == ['systemctl', 'kill']:
                rc = box.reload_rc
                if rc == 0 and box.reload_takes:
                    try:
                        box.live = bool(json.loads(box.files.get(DJ, '{}') or '{}').get('live-restore'))
                    except ValueError:
                        pass
            elif cmd[:2] == ['rm', '-f']:
                box.files.pop(cmd[2], None)
            return types.SimpleNamespace(returncode=rc, stdout=out, stderr='')

        def read_priv(path):
            if path not in box.files:
                raise FileNotFoundError(path)
            return box.files[path]

        def write_priv(path, content, mode='w', perm=None):
            box.files[path] = content
            box.writes.append((path, content))

        clock = {'t': 0.0}

        def fake_time():
            return clock['t']

        def fake_sleep(s):
            clock['t'] += s

        ns = {
            'os': types.SimpleNamespace(path=types.SimpleNamespace(isdir=lambda p: p == '/etc/docker' and box.etc_docker)),
            'shutil': types.SimpleNamespace(which=lambda n: '/usr/bin/docker' if box.have_docker else None),
            'json': json,
            'time': types.SimpleNamespace(time=fake_time, sleep=fake_sleep),
            'subprocess': types.SimpleNamespace(run=run),
            '_sudo_wrap': lambda cmd: ['SUDO'] + list(cmd),
            '_read_priv': read_priv, '_write_priv': write_priv,
            '_makedirs_priv': lambda *a, **k: None,
        }
        for node in TREE.body:
            if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
                exec(ast.get_source_segment(APP, node), ns)
            elif isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') in _CONSTS:
                exec(ast.get_source_segment(APP, node), ns)
        missing = [n for n in _FUNCS + _CONSTS if n not in ns]
        assert not missing, f'ops #1103 live-restore helpers missing from app.py: {missing}'
        return ns


def _run(box, logs=None):
    return box.ns()['_ensure_docker_live_restore'](logs.append if logs is not None else (lambda m: None))


# ── the normal case: turned on by a reload ───────────────────────────────────

def test_stock_box_gets_live_restore_by_reload_and_nothing_is_restarted():
    box = Box()
    assert _run(box) == 'enabled'
    assert json.loads(box.files[DJ]) == {'live-restore': True}
    assert box.live is True
    assert ['systemctl', 'reload', 'docker'] in box.commands
    assert not any(c[:2] == ['systemctl', 'restart'] or c[:2] == ['docker', 'restart'] for c in box.commands)


def test_every_other_key_an_operator_put_in_daemon_json_is_kept():
    keep = {'data-root': '/data/docker', 'registry-mirrors': ['https://mirror.example'],
            'log-driver': 'json-file', 'log-opts': {'max-size': '50m', 'max-file': '3'}}
    box = Box(daemon_json=json.dumps(keep))
    assert _run(box) == 'enabled'
    got = json.loads(box.files[DJ])
    assert got.pop('live-restore') is True
    assert got == keep


def test_an_explicit_false_is_set_to_true_and_logged():
    box = Box(daemon_json='{"live-restore": false}')
    logs = []
    assert _run(box, logs) == 'enabled'
    assert json.loads(box.files[DJ])['live-restore'] is True
    assert any('had live-restore false' in m for m in logs)


def test_file_already_true_but_daemon_not_reloaded_yet_gets_the_reload():
    box = Box(daemon_json='{"live-restore": true}', live=False)
    assert _run(box) == 'enabled'
    assert ['systemctl', 'reload', 'docker'] in box.commands


# ── nothing to do ────────────────────────────────────────────────────────────

def test_already_on_means_no_write_and_no_reload():
    box = Box(daemon_json='{"live-restore": true}', live=True)
    assert _run(box) == 'already'
    assert box.writes == []
    assert not any(c[:2] == ['systemctl', 'reload'] for c in box.commands)


# ── boxes where it must not be switched on ───────────────────────────────────

@pytest.mark.parametrize('state', ['active', 'pending', 'error', 'locked'])
def test_swarm_box_is_left_alone(state):
    box = Box(swarm=state)
    assert _run(box) == 'skipped:swarm'
    assert box.writes == []


def test_a_dockerd_command_line_flag_means_no_file_write():
    """Flag plus file would stop dockerd starting at the next boot."""
    box = Box(unit='[Service]\nExecStart=/usr/bin/dockerd -H fd:// --live-restore=false\n')
    assert _run(box) == 'skipped:unit flag'
    assert box.writes == []


def test_a_dropin_flag_is_found_too():
    box = Box(unit='# /lib/systemd/system/docker.service\n[Service]\nExecStart=/usr/bin/dockerd\n'
                   '# /etc/systemd/system/docker.service.d/x.conf\n[Service]\nExecStart=\nExecStart=/usr/bin/dockerd --live-restore\n')
    assert _run(box) == 'skipped:unit flag'


def test_daemon_json_that_is_not_json_is_never_rewritten():
    for text in ('{not json', '[1, 2]', '"live-restore"'):
        box = Box(daemon_json=text)
        assert _run(box) == 'skipped:invalid daemon.json'
        assert box.files[DJ] == text and box.writes == []


def test_docker_not_answering_means_no_write():
    box = Box(info_rc=1)
    assert _run(box) == 'skipped:daemon not answering'
    assert box.writes == []


def test_no_docker_binary_or_no_etc_docker_means_nothing_runs():
    for kw in ({'have_docker': False}, {'etc_docker': False}):
        box = Box(**kw)
        assert _run(box).startswith('skipped')
        assert box.commands == [] and box.writes == []


# ── a reload that does not take puts the old file back ───────────────────────

def test_reload_that_does_not_take_restores_the_old_file():
    old = '{\n  "data-root": "/data/docker"\n}\n'
    box = Box(daemon_json=old, reload_takes=False)
    logs = []
    assert _run(box, logs).startswith('reverted')
    assert box.files[DJ] == old
    assert any('put back' in m for m in logs)


def test_reload_that_does_not_take_on_a_box_with_no_file_removes_ours():
    box = Box(daemon_json=None, reload_takes=False)
    assert _run(box).startswith('reverted')
    assert DJ not in box.files


def test_reload_that_fails_restores_the_old_file():
    old = '{"debug": false}\n'
    box = Box(daemon_json=old, reload_rc=1)
    assert _run(box).startswith('reverted')
    assert box.files[DJ] == old


def test_second_reload_form_is_tried_when_the_first_fails():
    box = Box()
    ns = box.ns()
    calls = []
    real = ns['subprocess'].run

    def run(cmd, **kw):
        calls.append(list(cmd)[1:])
        if list(cmd)[1:3] == ['systemctl', 'reload']:
            return types.SimpleNamespace(returncode=1, stdout='', stderr='')
        return real(cmd, **kw)
    ns['subprocess'] = types.SimpleNamespace(run=run)
    assert ns['_docker_reload_daemon']() is True
    assert ['systemctl', 'kill', '-s', 'HUP', 'docker'] in calls


def test_it_never_raises():
    box = Box()
    ns = box.ns()

    def boom(*a, **k):
        raise RuntimeError('broker down')
    ns['subprocess'] = types.SimpleNamespace(run=boom)
    ns['_read_priv'] = boom
    assert ns['_ensure_docker_live_restore'](lambda m: None).startswith('skipped')


# ── wiring ───────────────────────────────────────────────────────────────────

def _src(name):
    fn = next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == name)
    return ast.get_source_segment(APP, fn)


def test_console_start_runs_it():
    assert '_ensure_docker_live_restore()' in _src('_startup_migrations')


def test_every_module_deploy_gets_it_through_the_log_limits_step():
    """Fresh installs: Docker does not exist at the first console start, so the module deploys
    (which all call the log-limits step) are what carries it."""
    assert _src('_ensure_docker_log_limits').count('_ensure_docker_live_restore(log_fn)') == 2


# ── the shipped broker lets a non-root console do all of it ───────────────────

def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops1103_lr', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize('argv', [
    ['docker', 'info', '--format', '{{.LiveRestoreEnabled}}|{{.Swarm.LocalNodeState}}'],
    ['systemctl', 'cat', 'docker'],
    ['systemctl', 'reload', 'docker'],
    ['systemctl', 'kill', '-s', 'HUP', 'docker'],
    ['rm', '-f', '/etc/docker/daemon.json'],
])
def test_broker_allows_each_command_the_function_issues(argv):
    _broker().check_exec(argv, None)


def test_broker_allows_the_daemon_json_write():
    _broker()._path_allowed(DJ)
