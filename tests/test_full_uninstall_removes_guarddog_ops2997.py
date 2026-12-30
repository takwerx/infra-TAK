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
"""Full uninstall removes Guard Dog (ops #2997).

After a full uninstall from the console, takretentionguard.timer stayed on. Its service ran
/opt/tak-guarddog/tak-retention-guard.sh every 15 minutes and failed, because the `cot` database
was gone. run_full_uninstall() removed every module but never touched Guard Dog. A box with only
the console must have no failing units.

The REAL run_full_uninstall() runs here against a fake subprocess that records every command. The
run stops at the first MediaMTX command, so what is checked is the first step: Guard Dog is stopped,
disabled and deleted BEFORE any service is removed (its other guards would restart Authentik,
PostgreSQL or TAK Server during the teardown).
"""

import ast
import os
import pathlib
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
GD = '/opt/tak-guarddog'


def _func_source(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found in app.py')


def _top_assign(name):
    for node in TREE.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    return None


class _ReachedMediaMTX(BaseException):
    pass      # not an Exception: run_full_uninstall's own `except Exception` would swallow it


class FakeBox:
    def __init__(self):
        self.calls = []

    def run(self, argv, **kw):
        argv = list(argv)
        if argv[:2] == ['systemctl', 'stop'] and 'mediamtx' in argv:
            raise _ReachedMediaMTX()
        self.calls.append(argv)
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')


def _uninstall_ns(box, remove_all=None):
    ns = {
        'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True, join=os.path.join)),
        'subprocess': types.SimpleNamespace(run=box.run, TimeoutExpired=TimeoutError),
        '_sudo_wrap': lambda a: list(a),
        'datetime': __import__('datetime').datetime,
        'load_settings': lambda: {'pkg_mgr': 'apt'},
        'full_uninstall_log': [],
    }
    always = _top_assign('GUARDDOG_ALWAYS_ON_TIMERS')
    ns_src = always if always else 'GUARDDOG_ALWAYS_ON_TIMERS = ()'
    exec(ns_src, ns)
    exec(_func_source('_guarddog_timer_list'), ns)
    exec(_func_source('_guarddog_remove_all'), ns) if 'def _guarddog_remove_all' in APP else None
    if remove_all is not None:
        ns['_guarddog_remove_all'] = remove_all
    exec(_func_source('run_full_uninstall'), ns)
    return ns


def _run(box, **kw):
    ns = _uninstall_ns(box, **kw)
    with pytest.raises(_ReachedMediaMTX):
        ns['run_full_uninstall']()
    return ns


def _systemctl(box, verb):
    return {c[2] for c in box.calls if c[:2] == ['systemctl', verb] and len(c) > 2}


def _removed(box):
    return {os.path.basename(c[-1]) for c in box.calls if c[:2] == ['rm', '-f'] and len(c) == 3}


def test_full_uninstall_stops_disables_and_deletes_the_retention_guard_before_any_module():
    """The proof test. Without the fix the run reaches MediaMTX with no Guard Dog command at all."""
    box = FakeBox()
    _run(box)
    assert 'takretentionguard.timer' in _systemctl(box, 'stop'), 'the retention guard timer was not stopped'
    assert 'takretentionguard.timer' in _systemctl(box, 'disable'), 'the retention guard would be back after a reboot'
    assert 'takretentionguard.timer' in _removed(box) and 'takretentionguard.service' in _removed(box)
    assert ['rm', '-rf', GD] in box.calls, 'the Guard Dog scripts were left on the box'


def test_every_guard_dog_timer_is_removed_not_only_the_retention_one():
    box = FakeBox()
    ns = _run(box)
    timers = set(ns['_guarddog_timer_list']())
    assert len(timers) > 15
    assert timers <= _systemctl(box, 'stop')
    assert timers <= _systemctl(box, 'disable')
    assert timers <= _removed(box)


def test_guard_dog_is_removed_before_the_first_module_and_systemd_is_reloaded():
    box = FakeBox()
    _run(box)
    assert box.calls and box.calls[-1] == ['systemctl', 'daemon-reload'], \
        'systemd must reload after the unit files go, so no failed unit is listed'


def test_a_guard_dog_failure_does_not_stop_the_full_uninstall():
    def boom():
        raise RuntimeError('systemctl not found')
    box = FakeBox()
    ns = _run(box, remove_all=boom)      # still reaches MediaMTX: _run asserts it
    assert any('Guard Dog removal error' in line for line in ns['full_uninstall_log'])


def test_the_guard_dog_uninstall_button_still_needs_the_password_and_uses_the_same_helper():
    src = _func_source('guarddog_uninstall')
    assert 'check_password_hash' in src
    assert src.index('check_password_hash') < src.index('_guarddog_remove_all()')
