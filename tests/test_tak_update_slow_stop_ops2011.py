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
"""An Update that meets a slow TAK Server stop goes on (ops #2011).

Field, Wed Dec 9 2026 (ops #1924, clean Rocky 9 two-server pair, TAK 5.8 to 5.9): the Update was
pressed about 2.5 minutes after the 5.8 core was deployed, while TAK was still in its first start.
`systemctl stop takserver` took all 90 s that systemd gives it (final-sigterm, then SIGKILL of every
TAK process). The console gave up at the same 90 s, raised "Command 'systemctl stop takserver' timed
out after 90 seconds", and the update aborted with TAK failed and the old package still installed.
Rocky's updater called subprocess.run(..., timeout=90) directly; Ubuntu's went through
`_tak_stop_and_reap` with the same 90 s.

app.py cannot be imported in a test, so the helper is cut out of it and run as shipped, with a fake
`subprocess` whose `systemctl stop` times out exactly as the box's did.
"""

import ast
import os
import pathlib
import re
import shlex
import subprocess
import time
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _segment(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found at module level in app.py')


class _Box:
    """A fake box: `systemctl stop takserver` times out, TAK JVMs are listed until they are killed."""

    def __init__(self, stop_times_out=True, procs=(), kill_ends_procs=True, stop_rc=0):
        self.calls = []
        self.procs = [{'pid': p, 'start': 1.0, 'java': 'java'} for p in procs]
        self.stop_times_out = stop_times_out
        self.kill_ends_procs = kill_ends_procs
        self.stop_rc = stop_rc
        self.reaped = 0
        self.os_kills = []
        self.slept = 0

    def run(self, cmd, **kw):
        self.calls.append((cmd, kw))
        is_stop = cmd[-3:] in (['systemctl', 'stop', 'takserver'], ['docker', 'stop', 'takserver'])
        if is_stop:
            if self.stop_times_out:
                raise subprocess.TimeoutExpired(cmd, kw.get('timeout'))
            return types.SimpleNamespace(returncode=self.stop_rc, stdout='', stderr='')
        if isinstance(cmd, list) and 'kill' in cmd:
            if self.kill_ends_procs:
                self.procs = []
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    def ns(self):
        box = self
        sub = types.SimpleNamespace(run=self.run, TimeoutExpired=subprocess.TimeoutExpired)
        osm = types.SimpleNamespace(kill=lambda pid, sig: box.os_kills.append((pid, sig)))
        osm.OSError = OSError
        clock = types.SimpleNamespace(sleep=lambda s: setattr(box, 'slept', box.slept + s))

        def reap(plog=None, **kw):
            box.reaped += 1
            return {'killed': [], 'left': []}
        ns = {'subprocess': sub, 'shlex': shlex, 'os': osm, 'time': clock, 'OSError': OSError,
              '_sudo_wrap': lambda c: list(c), '_tak_reap_aux_jvms': reap,
              '_tak_native_java_procs': lambda: list(box.procs), 'print': lambda *a, **k: None}
        exec(compile(_segment('_tak_stop_and_reap'), 'app.py:_tak_stop_and_reap', 'exec'), ns)
        return ns


def _stop(box, **kw):
    lines = []
    ok = box.ns()['_tak_stop_and_reap'](lines.append, **kw)
    return ok, lines


def test_a_stop_that_times_out_with_no_tak_process_left_goes_on():
    """The 1924 box: systemd SIGKILLed everything at 90 s, nothing runs. The Update must not abort."""
    box = _Box(stop_times_out=True, procs=())
    ok, lines = _stop(box)
    assert ok is True
    assert not [c for c, _ in box.calls if isinstance(c, list) and 'kill' in c]     # nothing to kill
    assert any('No TAK Server process is left running' in l for l in lines)


def test_a_stop_that_times_out_with_tak_processes_left_ends_them_then_goes_on():
    box = _Box(stop_times_out=True, procs=(4101, 4102), kill_ends_procs=True)
    ok, lines = _stop(box)
    assert ok is True
    kills = [c for c, _ in box.calls if isinstance(c, list) and 'kill' in c]
    assert kills == [['systemctl', 'kill', '--signal=SIGKILL', 'takserver']]
    assert box.reaped == 2          # the plugin manager / retention check runs after the stop and again after the kill


def test_a_process_that_survives_the_kill_stops_the_update_before_any_package_changes():
    box = _Box(stop_times_out=True, procs=(4101,), kill_ends_procs=False)
    ok, lines = _stop(box)
    assert ok is False
    assert any('still running' in l and '4101' in l for l in lines)
    assert box.slept >= 15          # it gave the kill 15 seconds to take effect


def test_the_console_waits_longer_than_systemd_does():
    """systemd's own limit on this stop is 90 s. The console's wait must be longer, or it gives up on
    a stop that systemd is about to finish (the 1924 symptom)."""
    box = _Box(stop_times_out=False)
    ok, _ = _stop(box)
    assert ok is True
    (cmd, kw), = box.calls
    assert kw['timeout'] > 90


def test_a_normal_stop_is_unchanged_and_never_looks_for_processes_to_kill():
    box = _Box(stop_times_out=False, procs=(4101,))      # a JVM is listed, but the stop returned normally
    ok, lines = _stop(box)
    assert ok is True and len(box.calls) == 1 and box.procs and not lines
    assert box.reaped == 1


def test_the_rocky_updater_passes_its_container_aware_stop_command_and_no_shell_is_used():
    box = _Box(stop_times_out=True, procs=())
    ok, _ = _stop(box, stop_cmd='systemctl stop takserver')
    assert ok is True
    (cmd, kw), = box.calls
    assert cmd == ['systemctl', 'stop', 'takserver'] and not kw.get('shell') and kw['timeout'] > 90
    box = _Box(stop_times_out=False)
    _stop(box, stop_cmd='docker stop takserver')                 # the container form of the same step
    assert box.calls[0][0] == ['docker', 'stop', 'takserver']
    assert 'shell=True' not in _segment('_tak_stop_and_reap')


def test_both_two_server_updaters_use_the_tolerant_stop_and_abort_cleanly_when_it_fails():
    """Source check: neither updater may call `systemctl stop takserver` on its own with a 90 s limit
    again, and each aborts (error status, no package touched) when the helper says TAK is not down."""
    for fn, step in (('run_takserver_upgrade_two_server', 'Step 1/4'),
                     ('run_takserver_upgrade_two_server_rhel', 'Step 1/5')):
        src = _segment(fn)
        i = src.index(step + ': Stopping TAK Server')
        head, rest = src[:i], src[i:]
        stop_block = rest[:rest.index('Step 2/')]
        assert '_tak_stop_and_reap(' in stop_block, fn
        assert 'timeout=90' not in stop_block, fn
        assert 'if not _tak_stop_and_reap(' in stop_block and "'error': True" in stop_block and 'return' in stop_block, fn
    assert "stop_cmd=_tak_systemctl('stop')" in _segment('run_takserver_upgrade_two_server_rhel')
