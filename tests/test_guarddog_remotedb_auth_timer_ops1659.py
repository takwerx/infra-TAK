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
"""A two-server box runs the database-password check after a reboot (ops #1659).

takremotedbauthguard.timer tests the martiuser password every 2 minutes and repairs it when it no
longer matches Server One. The Guard Dog deploy wrote its unit files but never listed the timer for
`systemctl enable`, so a fresh deploy left it disabled, and a reboot switched it off for good (a
console start that updated a script only `restart`ed it, which starts it but does not enable it).
Found in the box tests of ops #1530: `takremotedbauthguard.timer disabled`, `inactive`.

The REAL run_guarddog_deploy() runs here with the systemd and file helpers faked, so what is
compared is what a box gets: the timer unit files the deploy writes against the `systemctl enable`
calls it makes, for every box shape. The start-up step and the Disable / Uninstall list are checked
the same way.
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
AUTH_TIMER = 'takremotedbauthguard.timer'
SERVER_ONE = '10.20.30.40'

# Timers the deploy writes that are NOT in its enable list on purpose, with where they ARE enabled.
# A name here that the deploy no longer writes, or that now is in the enable list, fails the test
# below: the list cannot go stale.
ENABLED_ELSEWHERE = {
    # v10.1.1 (F8): the startup migration and the Guard Dog page's "Update" enable these two.
    'takdbrepack.timer': 'startup migration (F8)',
    'takretentionguard.timer': 'startup migration (F8)',
}


def _top_assign(name):
    for node in TREE.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found at the top level of app.py')


def _func_source(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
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


@pytest.mark.parametrize('shape', sorted(SHAPES))
def test_every_timer_the_deploy_writes_is_enabled(shape, tmp_path, monkeypatch):
    """The proof test: a timer whose unit file is written but is not in the enable list is
    installed, invisible and silent (the v10.1.34 feed-source timer, the v10.1.1 retention timer
    and, here, the database-password timer: three times the same mistake)."""
    written, enabled = _run_deploy(tmp_path, monkeypatch, SHAPES[shape])
    timers = {n for n in written if n.endswith('.timer')}
    assert len(timers) > 10, 'the deploy wrote almost no timers: the harness is not running the real one'
    missing = sorted(t for t in timers if t not in enabled and t not in ENABLED_ELSEWHERE)
    assert not missing, f'{shape}: unit files written but never enabled: {missing}'
    # the exception list cannot go stale
    for t in ENABLED_ELSEWHERE:
        assert t in written and t not in enabled, f'{t} no longer needs to be in ENABLED_ELSEWHERE'


def test_two_server_deploy_enables_the_password_timer(tmp_path, monkeypatch):
    written, enabled = _run_deploy(tmp_path, monkeypatch, TWO_SERVER)
    assert AUTH_TIMER in written and 'takremotedbauthguard.service' in written
    assert enabled.count(AUTH_TIMER) == 1
    # next to its sibling, and the remote-database monitor is still enabled
    assert 'takremotedbguard.timer' in enabled


@pytest.mark.parametrize('shape', ['single_server', 'external_db'])
def test_other_shapes_get_no_password_timer(shape, tmp_path, monkeypatch):
    """A single-server box has no Server One to ask, and an external managed database has no SSH
    (the script is skipped for it: scripts_to_skip_for_external)."""
    written, enabled = _run_deploy(tmp_path, monkeypatch, SHAPES[shape])
    assert AUTH_TIMER not in written and AUTH_TIMER not in enabled


# ── the console-start step ──────────────────────────────────────────────────────────────────────

ARM_SRC = _func_source('_gd_arm_remotedb_auth_timer') if '_gd_arm_remotedb_auth_timer' in APP else None


class Box:
    """A fake box: which files exist and what systemd says about the timer."""

    def __init__(self, unit=True, script=True, gd_on=True, enabled='disabled', active='inactive',
                 enable_rc=0):
        self.files = set()
        if unit:
            self.files.add(f'{UNIT_DIR}/{AUTH_TIMER}')
        if script:
            self.files.add(f'{GD}/tak-remotedb-auth-watch.sh')
        self.gd_on, self.enabled, self.active, self.enable_rc = gd_on, enabled, active, enable_rc
        self.calls = []

    def run(self, argv, **kw):
        self.calls.append(' '.join(argv))
        out, rc = '', 0
        if argv[:2] == ['systemctl', 'is-enabled']:
            out = self.enabled + '\n'
            rc = 0 if self.enabled == 'enabled' else 1
        elif argv[:2] == ['systemctl', 'is-active']:
            out = self.active + '\n'
        elif argv[:2] == ['systemctl', 'enable']:
            rc = self.enable_rc
            if rc == 0:
                self.enabled, self.active = 'enabled', 'active'
        return types.SimpleNamespace(returncode=rc, stdout=out, stderr='boom' if rc else '')

    def arm(self, is_two_server=True, s1_host=SERVER_ONE):
        assert ARM_SRC, '_gd_arm_remotedb_auth_timer is not in app.py'
        box = self
        ns = {
            'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: p in box.files)),
            'subprocess': types.SimpleNamespace(run=box.run),
            '_sudo_wrap': lambda a: list(a),
            '_guarddog_is_enabled': lambda: box.gd_on,
            '_GD_REMOTEDB_AUTH_TIMER': AUTH_TIMER,
        }
        exec(ARM_SRC, ns)
        return ns['_gd_arm_remotedb_auth_timer'](is_two_server, s1_host)

    def enable_calls(self):
        return [c for c in self.calls if c.startswith('systemctl enable')]


def test_off_after_a_reboot_is_enabled_and_started():
    """The field state: unit file and script there, timer disabled and inactive."""
    box = Box(enabled='disabled', active='inactive')
    msg = box.arm()
    assert box.enable_calls() == [f'systemctl enable --now {AUTH_TIMER}']
    assert msg.startswith('enabled and started') and (box.enabled, box.active) == ('enabled', 'active')


def test_running_until_the_next_reboot_is_enabled_too():
    """After an update that changed a script the timer was `restart`ed: active but still disabled."""
    box = Box(enabled='disabled', active='active')
    box.arm()
    assert box.enable_calls() == [f'systemctl enable --now {AUTH_TIMER}']


def test_enabled_but_stopped_is_started():
    box = Box(enabled='enabled', active='inactive')
    box.arm()
    assert box.enable_calls() == [f'systemctl enable --now {AUTH_TIMER}']


def test_already_running_is_left_alone():
    box = Box(enabled='enabled', active='active')
    assert box.arm() == 'already running'
    assert box.enable_calls() == []


@pytest.mark.parametrize('kwargs, args, why', [
    ({}, dict(is_two_server=False, s1_host=''), 'not a two-server box'),     # single-server and external managed DB
    ({}, dict(is_two_server=True, s1_host=''), 'not a two-server box'),
    ({'unit': False}, {}, 'not installed'),                                  # Guard Dog from before this watcher
    ({'script': False}, {}, 'not installed'),
    ({'gd_on': False}, {}, 'switched off'),                                  # the operator pressed Disable
])
def test_nothing_is_touched_when_it_does_not_apply(kwargs, args, why):
    box = Box(**kwargs)
    msg = box.arm(**args)
    assert msg.startswith('skipped') and why in msg
    assert box.enable_calls() == [] and box.enabled == 'disabled'


def test_a_failed_enable_is_reported_not_raised():
    box = Box(enable_rc=1)
    assert box.arm().startswith('failed: boom')


def test_console_start_calls_it_with_the_box_shape():
    """_auto_update_guarddog() runs it on EVERY start, not only when a script was updated."""
    fn = next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == '_auto_update_guarddog')
    calls = [c for c in ast.walk(fn) if isinstance(c, ast.Call)
             and isinstance(c.func, ast.Name) and c.func.id == '_gd_arm_remotedb_auth_timer']
    assert len(calls) == 1, '_auto_update_guarddog must call _gd_arm_remotedb_auth_timer once'
    assert [a.id for a in calls[0].args] == ['is_two_server', 's1_host']
    # not inside the `if updated > 0:` branch: a box with up-to-date scripts needs it most
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and 'updated' in ast.dump(node.test):
            assert not any(c in list(ast.walk(node)) for c in calls)


# ── Disable / Enable / Uninstall ────────────────────────────────────────────────────────────────

def test_disable_enable_and_uninstall_reach_the_timer():
    """The timer is enabled for good now, so Guard Dog's Disable must stop it (and the console
    start must then leave it alone), and Uninstall must remove its unit files."""
    ns = {}
    exec(_func_source('_guarddog_timer_list'), ns)
    assert AUTH_TIMER in ns['_guarddog_timer_list']()
    # ops #2997: the Uninstall button and the full uninstall share _guarddog_remove_all()
    uninstall = _func_source('_guarddog_remove_all')
    assert "'takremotedbauthguard.service'" in uninstall
