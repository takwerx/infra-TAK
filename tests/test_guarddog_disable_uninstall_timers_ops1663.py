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
"""Guard Dog Disable and Uninstall reach every timer the deploy enables (ops #1663).

The Guard Dog page's Disable and Uninstall walk `_guarddog_timer_list()`. Seven timers that the
deploy enables were not in it: takremotedbguard (restarts PostgreSQL on Server One on a two-server
box), takautovacuum, takswapreclaim, takbuildcachereclaim, takjvmguard, takclientgate and
taksessionguard. After Disable they kept running; after Uninstall they stayed enabled with their
script gone, and their unit files stayed on disk.

The REAL run_guarddog_deploy() runs here with the systemd and file helpers faked, so what is
compared is what a box gets: the timers the deploy enables, for every box shape, against the
list the three buttons use. The real Disable, Enable and Uninstall routes then run against a fake
systemctl, so the calls they make are the ones checked.

One timer is kept on by Disable on purpose: takclientgate.timer releases the TAK client gate on
port 8089 15 minutes after boot. The boot sequencer closes the gate at every boot whether or not
Guard Dog is switched on, and this is the release that does not depend on tak-post-start.
"""

import ast
import os
import pathlib
import re
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
GD = '/opt/tak-guarddog'
UNIT_DIR = '/etc/systemd/system'
SERVER_ONE = '10.20.30.40'

# The seven the issue names. They must be in the list for every box shape that enables them.
THE_SEVEN = {
    'takremotedbguard.timer', 'takautovacuum.timer', 'takswapreclaim.timer',
    'takbuildcachereclaim.timer', 'takjvmguard.timer', 'takclientgate.timer', 'taksessionguard.timer',
}
GATE_TIMER = 'takclientgate.timer'


def _top_assign(name):
    for node in TREE.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found at the top level of app.py')


def _func_source(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)   # starts at `def`: the route decorators are left out
    raise AssertionError(f'{name} not found in app.py')


DEPLOY_SRC = _func_source('run_guarddog_deploy')
GD_HELPER_SRC = APP[APP.index('_GD_PLACEHOLDER_RE = re.compile('):APP.index('def _write_priv(')]


class _StopAfterEnable(BaseException):
    pass      # not an Exception: the deploy's own `except Exception` would swallow it


def _run_deploy(tmp_path, monkeypatch, tak_cfg):
    """Run the real deploy up to the end of its `systemctl enable` loop.
    Returns (unit files written, units passed to `systemctl enable`)."""
    scripts = tmp_path / 'repo' / 'scripts' / 'guarddog'
    scripts.mkdir(parents=True)
    box = tmp_path / 'box'
    box.mkdir()
    written, enabled = {}, []

    # Every script the deploy could name, so none is "missing".
    for n in set(re.findall(r"'((?:_gd-|gd-|send-|tak-)[\w.-]+\.(?:sh|py))'", DEPLOY_SRC)):
        (scripts / n).write_text(f'#!/bin/bash\n# {n}\n')

    def _read_priv(path):
        if path.startswith(GD + '/'):
            return (box / path[len(GD) + 1:]).read_text()
        return ''

    def _write_priv(path, content, mode='w', perm=None, atomic=None):
        if path.startswith(GD + '/'):
            (box / path[len(GD) + 1:]).write_text(content)
        elif path.startswith(UNIT_DIR + '/'):
            written[os.path.basename(path)] = content

    def fake_run(argv, **kw):
        if argv[:2] == ['systemctl', 'enable']:
            enabled.append(argv[2])
        out = '10\n' if argv[0] == 'sysctl' else '/swapfile\n'
        return types.SimpleNamespace(returncode=0, stdout=out, stderr='')

    def _stop(*a, **k):
        raise _StopAfterEnable()

    status = {}
    ns = {
        'os': os, 're': re, 'datetime': __import__('datetime').datetime,
        'BASE_DIR': str(tmp_path / 'repo'), 'VERSION': '10.4.99-alpha',
        'AUTHENTIK_VETTED_RELEASE': '2025.10', 'TAK_CONTAINER': 'takserver', 'TAK_DB_CONTAINER': 'takserver-db',
        'guarddog_deploy_log': [], 'guarddog_deploy_status': status,
        'subprocess': types.SimpleNamespace(run=fake_run, TimeoutExpired=TimeoutError),
        '_sudo_wrap': lambda a: list(a), '_makedirs_priv': lambda d: None,
        '_read_priv': _read_priv, '_write_priv': _write_priv, '_chmod_priv': lambda p, m: None,
        '_tak_is_container': lambda: True,           # no native-TAK drop-in to write
        '_hands_off_sync_guarddog': lambda: None,
        'load_settings': lambda: {'guarddog_alert_email': 'ops@example.com'},
        '_get_tak_deployment_config': lambda s: tak_cfg,
        '_find_ssh_key_for_server_one': lambda s1: '/home/x/.ssh/infratak_serverone',
        '_get_fedhub_deployment_config': lambda s: {'deployed': True, 'target_mode': 'remote',
                                                    'remote': {'host': '10.9.9.9'}},
        '_guarddog_alert_recipient_warning': lambda s: '',
        '_safe_alert_email_list': lambda e: e or '',
        '_get_tak_cert_password': lambda s: 'atakatak',
        '_write_guarddog_conf': lambda s, extra=None: (True, 'written'),
        '_guarddog_server_identifier': lambda s: 'test-box',
        '_broker_should_route': lambda: False,
        '_PG_SVC_AFTER': 'postgresql.service',
        '_AUTHENTIK_TASKLOG_PURGE_SCRIPT': '#!/bin/bash\n',   # script body only; its units are in the deploy
        '_guarddog_apply_diskio_timer': _stop,       # the first call after the enable loop
    }
    for const in ('_GD_OPTIONAL_SCRIPTS', '_GD_HEALTH_SCRIPT', '_METRICS_COLLECTOR_UNIT',
                  '_CLIENT_GATE_UNITS', '_TAK_JVM_GUARD_UNITS'):
        exec(_top_assign(const), ns)
    exec(GD_HELPER_SRC, ns)
    exec(DEPLOY_SRC, ns)

    # Every optional service present, so every optional watcher and its timer is written too.
    monkeypatch.setattr(os.path, 'exists', lambda p: True)
    try:
        ns['run_guarddog_deploy']('ops@example.com')
    except _StopAfterEnable:
        return written, enabled
    pytest.fail('the deploy ended before its enable loop (status %r); its log ends: %s'
                % (status, ' | '.join(ns['guarddog_deploy_log'][-4:])))


TWO_SERVER = {'mode': 'two_server', 'server_one': {'host': SERVER_ONE, 'ssh_user': 'root'},
              'database': {'port': 5432}}
SHAPES = {
    'two_server': TWO_SERVER,
    'single_server': {'mode': 'single_server'},
    'external_db': {'mode': 'external_db', 'external_db': {'host': 'db.example.com', 'port': 5432}},
}


# ── the list the three buttons use ──────────────────────────────────────────────────────────────

def _timer_list_ns():
    ns = {}
    exec(_top_assign('GUARDDOG_ALWAYS_ON_TIMERS') if 'GUARDDOG_ALWAYS_ON_TIMERS' in APP else 'GUARDDOG_ALWAYS_ON_TIMERS = ()', ns)
    exec(_func_source('_guarddog_timer_list'), ns)
    return ns


@pytest.mark.parametrize('shape', sorted(SHAPES))
def test_every_timer_the_deploy_enables_is_in_the_guard_dog_list(shape, tmp_path, monkeypatch):
    """The proof test. A timer the deploy enables but Disable and Uninstall do not know about keeps
    running after Disable and stays enabled, with its script gone, after Uninstall."""
    _written, enabled = _run_deploy(tmp_path, monkeypatch, SHAPES[shape])
    assert len(set(enabled)) > 15, 'the deploy enabled almost nothing: the harness is not running the real one'
    listed = set(_timer_list_ns()['_guarddog_timer_list']())
    missing = sorted(t for t in set(enabled) if t.endswith('.timer') and t not in listed)
    assert not missing, f'{shape}: the deploy enables these but the Guard Dog list does not have them: {missing}'


def test_the_seven_named_in_the_issue_are_all_enabled_by_some_box_shape(tmp_path, monkeypatch):
    """Keeps THE_SEVEN honest: if the deploy stops enabling one of them, drop it here on purpose."""
    seen = set()
    for cfg in SHAPES.values():
        seen |= set(_run_deploy(tmp_path / cfg['mode'], monkeypatch, cfg)[1])
    assert THE_SEVEN <= seen, f'the deploy no longer enables: {sorted(THE_SEVEN - seen)}'
    assert THE_SEVEN <= set(_timer_list_ns()['_guarddog_timer_list']())


def test_the_list_has_no_duplicates_and_only_timers():
    lst = _timer_list_ns()['_guarddog_timer_list']()
    assert len(lst) == len(set(lst))
    assert all(re.fullmatch(r'[a-z0-9]+\.timer', t) for t in lst)


# ── the three buttons, run for real against a fake systemctl ────────────────────────────────────

class FakeBox:
    """Records every command the route runs. `unit_exists` makes systemctl fail (rc 1) for units a
    box does not have, as a real box does for a timer from a release it never installed."""
    def __init__(self, missing=()):
        self.calls = []
        self.missing = set(missing)

    def run(self, argv, **kw):
        self.calls.append(list(argv))
        if argv[:1] == ['systemctl'] and len(argv) > 2 and argv[2] in self.missing:
            return types.SimpleNamespace(returncode=1, stdout='', stderr='Unit file does not exist')
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    def systemctl(self, verb):
        return [c[2] for c in self.calls if c[:2] == ['systemctl', verb] and len(c) > 2]

    def removed(self):
        return [os.path.basename(c[-1]) for c in self.calls if c[:3] == ['rm', '-f', c[-1]] and len(c) == 3]


def _route_ns(box, password_ok=True):
    ns = {
        'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True, join=os.path.join)),
        'subprocess': types.SimpleNamespace(run=box.run, TimeoutExpired=TimeoutError),
        '_sudo_wrap': lambda a: list(a),
        'jsonify': lambda d: d,
        'request': types.SimpleNamespace(json={'password': 'admin-pass'}),
        'load_auth': lambda: {'password_hash': 'h'},
        'check_password_hash': lambda h, p: password_ok,
        'load_settings': lambda: {},
        '_auto_harden_guarddog_8080': lambda s: None,
        '_guarddog_apply_diskio_timer': lambda s: None,
        '_guarddog_sync_diskio_email_off_file': lambda s: None,
    }
    exec(_top_assign('GUARDDOG_ALWAYS_ON_TIMERS') if 'GUARDDOG_ALWAYS_ON_TIMERS' in APP else 'GUARDDOG_ALWAYS_ON_TIMERS = ()', ns)
    exec(_func_source('_guarddog_timer_list'), ns)
    # ops #2997: the Uninstall route and the console's full uninstall share this helper
    for fn in ('_guarddog_remove_all', 'guarddog_disable', 'guarddog_enable', 'guarddog_uninstall'):
        exec(_func_source(fn), ns)
    return ns


def _deploy_timers(tmp_path, monkeypatch, shape):
    return {t for t in _run_deploy(tmp_path, monkeypatch, SHAPES[shape])[1] if t.endswith('.timer')}


@pytest.mark.parametrize('shape', sorted(SHAPES))
def test_disable_stops_and_disables_every_timer_the_deploy_enabled_except_the_gate_release(shape, tmp_path, monkeypatch):
    enabled = _deploy_timers(tmp_path, monkeypatch, shape)
    box = FakeBox()
    out = _route_ns(box)['guarddog_disable']()
    assert out == {'success': True, 'enabled': False}
    stopped, disabled = set(box.systemctl('stop')), set(box.systemctl('disable'))
    expect = enabled - {GATE_TIMER}
    assert expect <= stopped, f'Disable left running: {sorted(expect - stopped)}'
    assert expect <= disabled, f'Disable left enabled (back after a reboot): {sorted(expect - disabled)}'
    # the one on purpose: not stopped, not disabled
    assert GATE_TIMER not in stopped and GATE_TIMER not in disabled
    assert 'tak-health.service' in stopped


def test_disable_with_units_missing_does_not_fail():
    """A box from before a timer existed has no unit file for it: systemctl says so and Disable goes on."""
    box = FakeBox(missing={'takjvmguard.timer', 'takremotedbguard.timer', 'taksessionguard.timer'})
    assert _route_ns(box)['guarddog_disable']() == {'success': True, 'enabled': False}
    assert 'takoomguard.timer' in box.systemctl('stop')


def test_enable_puts_every_timer_back_including_the_gate_release():
    box = FakeBox(missing={'takremotedbguard.timer'})     # a single-server box has no remote-DB unit
    out = _route_ns(box)['guarddog_enable']()
    assert out == {'success': True, 'enabled': True}
    listed = set(_timer_list_ns()['_guarddog_timer_list']())
    assert listed <= set(box.systemctl('enable')) and listed <= set(box.systemctl('start'))


@pytest.mark.parametrize('shape', sorted(SHAPES))
def test_uninstall_stops_disables_and_removes_every_timer_and_its_service(shape, tmp_path, monkeypatch):
    written, enabled = _run_deploy(tmp_path, monkeypatch, SHAPES[shape])
    timers = {t for t in enabled if t.endswith('.timer')}
    box = FakeBox()
    assert _route_ns(box)['guarddog_uninstall']() == {'success': True}
    stopped, disabled, removed = set(box.systemctl('stop')), set(box.systemctl('disable')), set(box.removed())
    # every timer, the gate release included (Uninstall removes the scripts it runs)
    assert timers <= stopped, f'Uninstall left running: {sorted(timers - stopped)}'
    assert timers <= disabled, f'Uninstall left enabled with a missing script: {sorted(timers - disabled)}'
    assert timers <= removed, f'Uninstall left the unit files: {sorted(timers - removed)}'
    # the service file of every timer, and every Guard Dog service file the deploy wrote that
    # belongs to one of those timers
    services = {t[:-len('.timer')] + '.service' for t in timers}
    assert services <= removed, f'Uninstall left the service files: {sorted(services - removed)}'
    assert 'takclientgatesweep.service' in removed
    # and the scripts go last
    assert ['rm', '-rf', GD] in box.calls


def test_uninstall_needs_the_admin_password():
    box = FakeBox()
    out = _route_ns(box, password_ok=False)['guarddog_uninstall']()
    assert out[1] == 403 and box.calls == []


def test_the_gate_release_is_the_only_timer_disable_skips():
    ns = _timer_list_ns()
    assert tuple(ns['GUARDDOG_ALWAYS_ON_TIMERS']) == (GATE_TIMER,)
    assert GATE_TIMER in ns['_guarddog_timer_list']()
