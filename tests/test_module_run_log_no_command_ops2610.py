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
"""ops #2610: the `_module_run` log line holds no command text.

`_module_run` and `_module_run_root` are shared by the MediaMTX, Node-RED, Authentik and
Federation Hub deploys. Before this change they wrote the first 80 characters of the command
into the deploy log (`  [remote] <cmd>...`). A command can hold a secret (the Federation Hub
OAuth client secret, a password), and CodeQL flagged it (`py/clear-text-logging-sensitive-data`).
Now the line names the target only: `  [remote] command` or `  [local] command`.

The test runs the real functions from app.py (local, remote, remote as root) and checks that
no log line holds any part of the command, and that the command itself still runs unchanged.
"""

import ast
import pathlib
import re
import shlex
import subprocess

HERE = pathlib.Path(__file__).resolve().parent
APP = (HERE.parent / 'app.py').read_text(encoding='utf-8')

SECRET = 'S3cr3tClientValue'


def _load(names):
    tree = ast.parse(APP)
    src = [ast.get_source_segment(APP, n) for n in tree.body
           if isinstance(n, ast.FunctionDef) and n.name in names]
    assert len(src) == len(names), f'missing functions: {names}'
    return '\n\n'.join(src)


def _ns(probe_calls):
    def _ssh_probe(remote, cmd, timeout=120):
        probe_calls.append(cmd)
        return True, 'ok'
    ns = {'re': re, 'shlex': shlex, 'subprocess': subprocess,
          '_ssh_probe': _ssh_probe, '_broker_shim_env': lambda: None}
    exec(_load(['_module_run', '_as_root_sh', '_module_run_root']), ns)
    return ns


def _check_log(lines, want):
    assert lines == [want], lines
    for ln in lines:
        assert SECRET not in ln
        assert 'client_secret' not in ln
        assert 'echo' not in ln


def test_remote_log_has_no_command_text():
    calls, log = [], []
    ns = _ns(calls)
    cmd = f"echo client_secret={SECRET} > /tmp/x"
    ok, _ = ns['_module_run']({'target_mode': 'remote', 'remote': {}}, cmd, log_fn=log.append)
    assert ok
    _check_log(log, '  [remote] command')
    assert calls == [cmd]   # the command itself is sent unchanged


def test_remote_root_log_has_no_command_text():
    calls, log = [], []
    ns = _ns(calls)
    cmd = f"echo client_secret={SECRET} > /tmp/x"
    ok, _ = ns['_module_run_root']({'target_mode': 'remote', 'remote': {}}, cmd,
                                   log_fn=log.append)
    assert ok
    _check_log(log, '  [remote] command')
    assert len(calls) == 1 and shlex.quote(cmd) in calls[0]


def test_local_log_has_no_command_text():
    calls, log = [], []
    ns = _ns(calls)
    cmd = f"echo client_secret={SECRET}"
    ok, out = ns['_module_run']({'target_mode': 'local'}, cmd, log_fn=log.append)
    assert ok and SECRET in out   # the command really ran
    _check_log(log, '  [local] command')
    assert calls == []


def test_no_log_fn_is_still_silent():
    calls = []
    ns = _ns(calls)
    ok, _ = ns['_module_run']({'target_mode': 'remote', 'remote': {}}, 'true')
    assert ok and calls == ['true']


def test_no_cmd_slice_in_log_lines_of_app():
    # Guard: no log line in the shared helpers prints the command again.
    src = _load(['_module_run', '_module_run_root'])
    assert not re.search(r'log_fn\([^)]*\{cmd', src), 'command text is back in a log line'
