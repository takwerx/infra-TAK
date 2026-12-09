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
"""A box where Guard Dog Disable was pressed on 10.4.12 keeps 5 timers after Update Now (ops #1770).

10.4.12's Disable did not know takautovacuum, takbuildcachereclaim, takjvmguard, taksessionguard and
takswapreclaim, so it left them enabled and running. 10.4.13 fixed Disable itself (ops #1663) and made
the update keep a switched-off Guard Dog off (ops #1665), but nothing turns the strays off: the update
only avoids turning timers ON. The operator believes Guard Dog is off while five timers act on the box.

The REAL helpers run here with systemctl faked. A box state is: which units are enabled, which are
active, whether Guard Dog was deployed. What is compared is what the console left running.
"""

import ast
import os
import pathlib
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
CORE = 'tak8089guard.timer'
GATE = 'takclientgate.timer'
STRAYS = ('takautovacuum.timer', 'takbuildcachereclaim.timer', 'takjvmguard.timer',
          'taksessionguard.timer', 'takswapreclaim.timer')
OLD_LIST = ('tak8089guard.timer', 'takoomguard.timer', 'takdiskguard.timer', 'takdbguard.timer', 'takprocessguard.timer')


def _top_assign(name):
    for node in TREE.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    return None


def _func(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    return None


class _Box:
    """A fake systemd: units that are enabled / active, and a log of stop and disable calls."""

    def __init__(self, on=(), deployed=True, core_state=None, deploy_running=False, unreadable=False):
        self.enabled = set(on)
        self.active = set(on)
        self.calls = []
        self.core_state = core_state          # None: derive from `enabled`; else the text is-enabled prints
        self.unreadable = unreadable
        self.settings = {'guarddog_deployed_version': '10.4.12' if deployed else ''}
        self.status = {'running': deploy_running}

    def run(self, argv, **kw):
        argv = list(argv)
        cmd, unit = argv[1], (argv[2] if len(argv) > 2 else '')
        out = ''
        if cmd == 'is-enabled':
            if self.unreadable and unit == CORE:
                raise TimeoutError('systemctl is-enabled timed out')
            if unit == CORE and self.core_state is not None:
                out = self.core_state
            else:
                out = 'enabled' if unit in self.enabled else 'disabled'
        elif cmd == 'is-active':
            out = 'active' if unit in self.active else 'inactive'
        elif cmd == 'stop':
            self.calls.append(('stop', unit))
            self.active.discard(unit)
        elif cmd == 'disable':
            self.calls.append(('disable', unit))
            self.enabled.discard(unit)
        return types.SimpleNamespace(returncode=0, stdout=out + '\n', stderr='')

    def stopped(self):
        return sorted(u for c, u in self.calls if c == 'stop')


def _ns(box, monkeypatch):
    ns = {'os': os, 'subprocess': types.SimpleNamespace(run=box.run, TimeoutExpired=TimeoutError),
          '_sudo_wrap': lambda a: list(a), 'load_settings': lambda: box.settings,
          'guarddog_deploy_status': box.status}
    for const in ('GUARDDOG_ALWAYS_ON_TIMERS',):
        exec(_top_assign(const), ns)
    for fn in ('_guarddog_timer_list', '_gd_switched_off_for_sure', '_gd_stop_stray_timers'):
        node = _func(fn)
        assert node is not None, f'{fn} is missing from app.py (ops #1770)'
        exec(ast.get_source_segment(APP, node), ns)
    monkeypatch.setattr(os.path, 'exists', lambda p: p == '/opt/tak-guarddog')
    return ns


def _disabled_on_10_4_12():
    """Disable pressed on 10.4.12: it stopped the units it knew (core timer included), not the 5."""
    return _Box(on=STRAYS)


def test_start_stops_the_five_timers_that_survived_disable_on_10_4_12(monkeypatch):
    box = _disabled_on_10_4_12()
    ns = _ns(box, monkeypatch)
    ns['_gd_stop_stray_timers']()
    assert box.stopped() == sorted(STRAYS)
    assert not (box.active & set(STRAYS)), 'a stray timer is still running after the console start'
    assert not (box.enabled & set(STRAYS)), 'a stray timer is still enabled: it would come back at boot'


def test_a_second_start_changes_nothing(monkeypatch):
    box = _disabled_on_10_4_12()
    ns = _ns(box, monkeypatch)
    ns['_gd_stop_stray_timers']()
    box.calls.clear()
    assert ns['_gd_stop_stray_timers']() == []
    assert box.calls == []


def test_the_8089_gate_release_is_never_stopped(monkeypatch):
    box = _Box(on=STRAYS + (GATE,))
    ns = _ns(box, monkeypatch)
    ns['_gd_stop_stray_timers']()
    assert GATE not in box.stopped() and GATE in box.active and GATE in box.enabled


def test_guard_dog_on_keeps_every_timer(monkeypatch):
    box = _Box(on=STRAYS + (CORE, 'takoomguard.timer'))
    ns = _ns(box, monkeypatch)
    assert ns['_gd_stop_stray_timers']() == []
    assert box.calls == [], f'a box with Guard Dog on had timers stopped: {box.calls}'


def test_a_box_never_deployed_is_left_alone(monkeypatch):
    box = _Box(on=STRAYS, deployed=False)       # a half-finished install: the update's deploy finishes it
    ns = _ns(box, monkeypatch)
    assert ns['_gd_stop_stray_timers']() == []
    assert box.calls == []


def test_a_core_timer_state_that_is_not_exactly_disabled_stops_nothing(monkeypatch):
    for state in ('', 'masked', 'static', 'not-found', 'indirect'):
        box = _Box(on=STRAYS, core_state=state)
        ns = _ns(box, monkeypatch)
        assert ns['_gd_stop_stray_timers']() == [], f'core state {state!r} stopped timers'
        assert box.calls == []


def test_an_unreadable_core_timer_stops_nothing(monkeypatch):
    box = _Box(on=STRAYS, unreadable=True)
    ns = _ns(box, monkeypatch)
    assert ns['_gd_stop_stray_timers']() == []
    assert box.calls == []


def test_a_deploy_in_progress_stops_nothing_unless_it_is_the_keep_off_deploy(monkeypatch):
    box = _Box(on=STRAYS, deploy_running=True)
    ns = _ns(box, monkeypatch)
    assert ns['_gd_stop_stray_timers']() == []
    assert ns['_gd_stop_stray_timers'](in_deploy=True) != []   # the post-update deploy sets running itself


def test_two_server_timer_on_server_one_side_is_stopped_too(monkeypatch):
    box = _Box(on=STRAYS + ('takremotedbguard.timer', 'takremotedbauthguard.timer'))
    ns = _ns(box, monkeypatch)
    ns['_gd_stop_stray_timers']()
    assert 'takremotedbguard.timer' in box.stopped() and 'takremotedbauthguard.timer' in box.stopped()


# ---- the two places that must call it

def _calls(fn_name, callee):
    node = _func(fn_name)
    assert node is not None, fn_name
    return [n for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == callee]


def test_every_console_start_runs_the_sweep():
    assert _calls('_auto_update_guarddog', '_gd_stop_stray_timers'), \
        '_auto_update_guarddog (runs on every console start) must call _gd_stop_stray_timers'


def test_the_post_update_redeploy_of_a_switched_off_box_runs_the_sweep():
    calls = _calls('run_guarddog_deploy', '_gd_stop_stray_timers')
    assert calls, 'run_guarddog_deploy(keep_off=True) must call _gd_stop_stray_timers'
    assert any(any(k.arg == 'in_deploy' for k in c.keywords) for c in calls), 'the deploy sets its own running flag: pass in_deploy=True'
