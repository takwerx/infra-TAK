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
"""The first start of TAK Server can lose a race, and Deploy must recover (ops #3151).

Field, Fri Jan 1 2027 (fresh install, two servers, Ubuntu 22.04, TAK 5.8-RELEASE-116): the TAK
processes start about 1 second apart and each makes /opt/tak/TAKIgniteConfig.xml when it is absent.
The config process lost the race and ended with
`java.nio.file.FileAlreadyExistsException: TAKIgniteConfig.xml`. The others waited for a service
that never came up, the unit stayed `active (exited)`, and the deploy stopped at Step 5. "Run Deploy
again" failed the same way, because `systemctl start` does nothing on an active unit.

app.py cannot be imported in a test, so the helpers are cut out of it and run against stubs.
"""

import ast
import os as _real_os
import pathlib
import subprocess
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

MARK = 'java.nio.file.FileAlreadyExistsException: TAKIgniteConfig.xml'


def _segment(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found at module level in app.py')


def _load(names, ns):
    exec(compile('\n\n'.join(_segment(n) for n in names), 'app.py', 'exec'), ns)
    return ns


def _ns(**extra):
    ns = {'os': _real_os, 'time': types.SimpleNamespace(sleep=lambda s: None, time=lambda: 0),
          'subprocess': subprocess, 're': __import__('re')}
    ns.update(extra)
    return _load(['_TAK_FIRST_START_EXTRA_WAIT_S', '_TAK_CONFIG_CONSOLE_LOG', '_TAK_IGNITE_RACE_MARK',
                  '_DIAG_TAIL_BYTES', '_diag_tail', '_diag_unreadable',
                  '_tak_first_start_lost_ignite_race', '_tak_first_start_ok',
                  '_tak_first_start_facts', '_tak_wait_first_start'], ns)


class _Clock:
    def __init__(self):
        self.t = 0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


UP = {'config': True, 'procs': [{'pid': 1, 'java': 'java'}], 'ports': []}
NEVER = {'config': False, 'procs': [{'pid': 1, 'java': 'java'}], 'ports': []}


# ── the detector, on real files ─────────────────────────────────────────────────────────────────

def _log_ns(tmp_path, text):
    log = tmp_path / 'takserver-config-console.log'
    if text is not None:
        log.write_text(text)
    ns = _ns()
    ns['_TAK_CONFIG_CONSOLE_LOG'] = str(log)
    return ns, log


def test_detector_sees_the_race_line_in_this_start(tmp_path):
    ns, log = _log_ns(tmp_path, 'INFO start\n' + MARK + '\n\tat IgniteConfigurationHolder.java:74\n')
    start = _real_os.path.getmtime(log) - 20
    assert ns['_tak_first_start_lost_ignite_race'](start) is True


def test_detector_ignores_a_line_left_by_an_older_start(tmp_path):
    ns, log = _log_ns(tmp_path, MARK + '\n')
    start = _real_os.path.getmtime(log) + 600                  # this start began after the log was last written
    assert ns['_tak_first_start_lost_ignite_race'](start) is False


def test_detector_is_false_for_a_missing_unreadable_or_clean_log(tmp_path):
    ns, _ = _log_ns(tmp_path, None)
    assert ns['_tak_first_start_lost_ignite_race'](0) is False           # no log yet
    ns, _ = _log_ns(tmp_path, 'INFO all fine\nINFO config written\n')
    assert ns['_tak_first_start_lost_ignite_race'](0) is False           # a different error is not this race
    ns, _ = _log_ns(tmp_path, 'java.lang.RuntimeException: something else\n')
    assert ns['_tak_first_start_lost_ignite_race'](0) is False


# ── the wait restarts one time ──────────────────────────────────────────────────────────────────

def test_wait_restarts_once_when_the_config_process_lost_the_race_and_then_passes():
    c, logs, calls = _Clock(), [], []
    seen = iter([NEVER, NEVER, UP])
    ns = _ns()
    ok = ns['_tak_wait_first_start'](
        logs.append, state_fn=lambda: next(seen), sleep=c.sleep, clock=c.now,
        recover_fn=lambda: calls.append('restart'), since=100,
        race_fn=lambda since: not calls)                          # the error is in the log until the restart
    assert ok is True
    assert calls == ['restart']
    text = '\n'.join(logs)
    assert 'lost a start-up race' in text and 'TAKIgniteConfig.xml' in text
    assert 'came up after one automatic restart' in text


def test_wait_restarts_only_one_time_even_when_the_error_comes_again():
    c, logs, calls = _Clock(), [], []
    ns = _ns(_java_alternative_state=lambda fam=None: ('auto', ''), _read_priv=lambda p: '',
             _TAK_SETENV='/nonexistent-setenv-3151', _TAK_SETENV_JVM_A='#x',
             _tak_pinned_major_in=lambda t: None)
    ns['subprocess'] = types.SimpleNamespace(run=lambda argv, **kw: types.SimpleNamespace(
        returncode=0, stdout='', stderr='openjdk version "17.0.9"\n'))
    ns['_diag_tail'] = lambda p, n=0: ['ERROR ' + MARK]
    ok = ns['_tak_wait_first_start'](
        logs.append, wait_s=60, state_fn=lambda: NEVER, sleep=c.sleep, clock=c.now,
        recover_fn=lambda: calls.append('restart'), since=100, race_fn=lambda since: True)
    text = '\n'.join(logs)
    assert ok is False and calls == ['restart']
    assert 'TAK Server did not start' in text
    assert 'already restarted one time' in text
    assert 'Last lines of takserver-config-console.log' in text and 'FileAlreadyExistsException' in text


def test_wait_does_not_restart_on_a_slow_start_with_no_race():
    c, logs, calls = _Clock(), [], []
    seen = iter([NEVER, NEVER, NEVER, UP])
    ns = _ns()
    assert ns['_tak_wait_first_start'](
        logs.append, state_fn=lambda: next(seen), sleep=c.sleep, clock=c.now,
        recover_fn=lambda: calls.append('restart'), since=100, race_fn=lambda since: False)
    assert calls == [] and not any('race' in m for m in logs)


def test_wait_sees_the_race_even_when_a_config_file_already_exists():
    """The rpm ships CoreConfig.xml, so the file alone does not show the services came up."""
    c, logs, calls = _Clock(), [], []
    ns = _ns()
    ok = ns['_tak_wait_first_start'](
        logs.append, state_fn=lambda: UP, sleep=c.sleep, clock=c.now,
        recover_fn=lambda: calls.append('restart'), since=100, race_fn=lambda since: not calls)
    assert ok is True and calls == ['restart']


def test_wait_without_recover_fn_behaves_as_before():
    c, logs = _Clock(), []
    ns = _ns()
    assert ns['_tak_wait_first_start'](logs.append, state_fn=lambda: UP, sleep=c.sleep, clock=c.now)
    assert c.t == 0 and logs == []


def test_a_restart_that_raises_does_not_end_the_deploy_early():
    c, logs = _Clock(), []
    seen = iter([NEVER, UP])
    ns = _ns()

    def boom():
        raise RuntimeError('broker down')

    ok = ns['_tak_wait_first_start'](logs.append, state_fn=lambda: next(seen), sleep=c.sleep, clock=c.now,
                                     recover_fn=boom, since=100, race_fn=lambda since: c.t == 0)
    assert ok is True
    assert any('did not run' in m and 'broker down' in m for m in logs)


# ── the facts show the config log ───────────────────────────────────────────────────────────────

def test_facts_show_the_config_console_log_when_the_messaging_log_does_not_exist():
    def tail(path, n=0):
        return ['java.lang.Exception x', MARK] if path.endswith('config-console.log') else None

    ns = _ns(_java_alternative_state=lambda fam=None: ('', ''), _read_priv=lambda p: '',
             _TAK_SETENV='/nonexistent-setenv-3151', _TAK_SETENV_JVM_A='#x',
             _tak_pinned_major_in=lambda t: None)
    ns['_diag_tail'] = tail
    ns['_diag_unreadable'] = lambda p: 'missing'
    ns['subprocess'] = types.SimpleNamespace(run=lambda argv, **kw: (_ for _ in ()).throw(FileNotFoundError('java')))
    facts = '\n'.join(ns['_tak_first_start_facts']({'config': False, 'procs': [], 'ports': []}))
    assert 'takserver-messaging.log: missing' in facts
    assert 'Last lines of takserver-config-console.log:' in facts and MARK in facts


# ── Step 5 wiring ───────────────────────────────────────────────────────────────────────────────

def _step5():
    src = _segment('run_takserver_deploy')
    a = src.index('Step 5/9: Starting TAK Server')
    return src[a:src.index('✓ TAK Server started')]


def test_step5_restarts_an_active_unit_that_wrote_no_config_and_otherwise_starts():
    s5 = _step5()
    assert "not os.path.exists('/opt/tak/CoreConfig.xml')" in s5 and '_takserver_running_local()' in s5
    restart = s5.index("run_cmd('systemctl restart takserver', \"Starting TAK Server...\")")
    start = s5.index("run_cmd('systemctl start takserver', \"Starting TAK Server...\")")
    assert s5.index('_takserver_running_local()') < restart < start
    assert '_tak_is_container()' in s5[:restart]                  # the container path never takes this branch


def test_step5_gives_the_wait_a_restart_and_the_start_time():
    s5 = _step5()
    wait = s5[s5.index('_tak_wait_first_start('):]
    assert 'since=_tak_step5_t0' in wait and 'recover_fn=' in wait
    assert "systemctl restart takserver" in wait and 'check=False' in wait
    assert s5.index('_tak_step5_t0 = time.time()') < s5.index("run_cmd('systemctl restart takserver'")
