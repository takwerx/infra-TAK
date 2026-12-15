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
"""A slow or failed stop of TAK Server in the database move must not leave it stopped (ops #1992).

The move gave `systemctl stop takserver` 45 seconds. TAK Server's own unit allows 90
(TimeoutStopUSec=1min 30s) and uses all of it, then a SIGKILL, when it is stopped soon after a
restart. The stop raised TimeoutExpired, and `stopped_tak = True` was set only after the stop
returned, so the `finally` block never started TAK Server again: a failed move and no TAK Server.

Each test cuts the real function out of app.py and runs it with the system calls faked:
  1. a stop that does not return in time, but the unit ends up inactive: the move goes on;
  2. a stop that never finishes: the move stops before any dump and TAK Server is started;
  3. `failed` (the unit after systemd's SIGKILL) counts as stopped;
  4. the stop gets at least the unit's 90 seconds, and the move waits while the unit is still
     `deactivating`;
  5. the flag is set before the stop command in the source;
  6. a start that fails in the `finally` block is logged and does not raise.
"""

import ast
import datetime
import os
import pathlib
import re
import shlex
import subprocess
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
CORE_IP = '10.0.0.5'
OLD = {'host': 'old-db', 'ssh_user': 'ubuntu'}
NEW = {'host': 'new-db', 'ssh_user': 'ubuntu'}
FN = 'run_takserver_two_server_db_migrate'

TREE = ast.parse(APP)


def _cut(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    return None


class _Time:
    def __init__(self):
        self.now = 1000.0
        self.slept = 0.0

    def time(self):
        return self.now

    def sleep(self, s):
        self.now += s
        self.slept += s


def _run_move(tmp, stop=None, states=None, start=None):
    """Run the move with every system call faked.

    stop:   called for `systemctl stop takserver` (timeout passed in); may raise.
    states: what `systemctl is-active takserver` prints, in order; the last one repeats.
    start:  called for `systemctl start takserver`; may raise.
    Returns (status, log text, calls, clock) where calls lists the steps that matter in order."""
    log, calls = [], []
    status = {'running': True, 'complete': False, 'error': False}
    states = list(states or ['inactive'])
    clock = _Time()
    stop_timeouts = []

    def run(cmd, *a, **kw):
        c = ' '.join(cmd) if not isinstance(cmd, str) else cmd
        out = '<connection url="jdbc:postgresql://x/cot" password="p"/>'
        if 'systemctl stop takserver' in c:
            calls.append('stop-tak')
            stop_timeouts.append(kw.get('timeout'))
            if stop:
                stop(kw.get('timeout'))
        elif 'systemctl is-active takserver' in c:
            calls.append('is-active')
            out = (states.pop(0) if len(states) > 1 else states[0]) + '\n'
        elif 'systemctl start takserver' in c:
            calls.append('start-tak')
            if start:
                start()
        return types.SimpleNamespace(returncode=0, stdout=out, stderr='')

    def ssh(s1, cmd, timeout=15, stdin_data=None):
        if 'pg_dump' in cmd:
            calls.append('dump')
            return True, 'DUMP_OK'
        return True, 'RESTORE_OK'

    n = {'os': os, 're': re, 'shlex': shlex, 'datetime': datetime.datetime, 'time': clock,
         '_sudo_wrap': lambda a: a, 'print': lambda *a, **k: None,
         'subprocess': types.SimpleNamespace(run=run),
         'tak_migrate_log': log, 'tak_migrate_status': status, 'UPLOAD_DIR': tmp,
         '_ssh_probe': ssh,
         '_tak_db_ident_error': lambda c: None,
         '_assert_uploaded_db_deb_matches_server_one': lambda *a, **k: (True, ''),
         '_cot_fingerprint_sh': lambda: 'true',
         '_cot_fingerprint_parse': lambda out: {'tables': 70, 'extensions': ['postgis'], 'cot_router_rows': 5},
         '_cot_fingerprint_problems': lambda old, new: [],
         '_scp_from_host': lambda s1, src, dst, timeout=0: (open(dst, 'wb').write(b'x' * 200) and True, ''),
         '_scp_to_host': lambda *a, **k: (True, ''),
         '_two_server_restore_sh': lambda *a, **k: 'true',
         '_setup_server_one': lambda s1, core_ip, port, a, b: (True, ['setup ok'], None, ''),
         '_verify_server_one_db_password': lambda *a, **k: (True, ''),
         '_read_priv': lambda p: '<connection url="jdbc:postgresql://old-db:5432/cot" password="p"/>',
         '_write_priv': lambda p, c: None,
         'load_settings': lambda: {}, 'save_settings': lambda s: None,
         '_get_tak_deployment_config': lambda s: {'database': {}, 'server_one': {}},
         '_coreconfig_db_tls_converge': lambda cc, s: cc,
         '_coreconfig_set_db_password': lambda cc, pw, count=0: __import__('re').sub(r'(<connection[^>]*password=")([^"]*)(")', lambda m: m.group(1) + pw + m.group(3), cc, count=count),  # ops #2255 stand-in
         '_sync_guarddog_remote_db_from_settings': lambda s: (True, 'ok'),
         '_deploy_health_agent_to_server_one': lambda s1: (True, 'health agent ok'),
         '_split_db_confirm_tak_connected': lambda *a, **k: True,
         '_split_db_close_plaintext_after_move': lambda *a, **k: None,
         '_tak_reap_aux_jvms': lambda *a, **k: {'killed': [], 'left': []},    # ops #1981
         '_dbserver_standdown_begin': lambda job: 4242,                        # ops #1991
         '_dbserver_standdown_end': lambda *a, **k: None}
    exec(compile(_cut(FN), 'app.py:' + FN, 'exec'), n)
    n[FN](dict(OLD), dict(NEW), {'database': {'password': 'pw'}}, CORE_IP, 5432, 'martiuser', 'cot')
    return status, '\n'.join(log), calls, clock, stop_timeouts


def _timeout(timeout):
    raise subprocess.TimeoutExpired(['systemctl', 'stop', 'takserver'], timeout)


def test_a_stop_that_does_not_return_in_time_but_ends_inactive_lets_the_move_go_on(tmp_path):
    status, text, calls, clock, _ = _run_move(str(tmp_path), stop=_timeout, states=['inactive'])
    assert status['complete'] is True and status['error'] is False, text
    assert 'dump' in calls
    # started once, by the move itself at the end, not by the finally block
    assert calls.count('start-tak') == 1 and calls[-1] == 'start-tak', calls
    assert 'did not return within 120 seconds' in text


def test_a_stop_that_never_finishes_ends_the_move_before_the_dump_and_starts_tak_server(tmp_path):
    status, text, calls, clock, _ = _run_move(str(tmp_path), stop=_timeout, states=['deactivating'])
    assert status['complete'] is False and status['error'] is True, text
    assert 'dump' not in calls, 'nothing is dumped while TAK Server is still running'
    assert calls[-1] == 'start-tak', calls
    assert 'TAK Server did not stop' in text and "'deactivating'" in text
    assert 'Restarting TAK Server' in text
    assert 120 <= clock.slept <= 130, 'it waits about two minutes for the unit, not forever'


def test_the_old_code_left_tak_server_stopped(tmp_path):
    """The shape of the bug: the stop raises and nothing starts TAK Server again. Run against the
    function as it stood (45 seconds, flag after the stop) this fails; with the fix it passes."""
    status, text, calls, clock, _ = _run_move(str(tmp_path), stop=_timeout, states=['deactivating'])
    assert 'start-tak' in calls, 'TAK Server was left stopped: ' + repr(calls)


def test_failed_after_systemds_kill_counts_as_stopped(tmp_path):
    status, text, calls, clock, _ = _run_move(str(tmp_path), stop=_timeout, states=['failed'])
    assert status['complete'] is True, text
    assert 'dump' in calls


def test_the_stop_gets_the_units_90_seconds_and_the_move_waits_while_it_is_deactivating(tmp_path):
    status, text, calls, clock, timeouts = _run_move(
        str(tmp_path), states=['deactivating', 'deactivating', 'deactivating', 'inactive'])
    assert status['complete'] is True, text
    assert timeouts and timeouts[0] >= 100, f'TAK Server unit allows 90 seconds; stop timeout was {timeouts}'
    assert clock.slept >= 6, 'it must wait, not move on at the first deactivating answer'
    assert calls.index('dump') > max(i for i, c in enumerate(calls) if c == 'is-active')


def test_the_flag_is_set_before_the_stop_command():
    src = _cut(FN)
    i_flag = src.index('stopped_tak = True')
    i_stop = src.index("'systemctl', 'stop', 'takserver'")
    assert i_flag < i_stop, 'stopped_tak must be set before the stop, or a failed stop leaves TAK Server down'


def test_a_start_that_fails_in_the_finally_block_is_logged_and_does_not_raise(tmp_path):
    def bad_start():
        raise subprocess.TimeoutExpired(['systemctl', 'start', 'takserver'], 120)
    status, text, calls, clock, _ = _run_move(
        str(tmp_path), stop=_timeout, states=['deactivating'], start=bad_start)
    assert status['error'] is True
    assert 'Could not start TAK Server again' in text
