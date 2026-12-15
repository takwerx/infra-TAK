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
"""A TAK Server stop ends every plugin-manager and retention JVM (ops #1981).

Field, Wed Dec 9 2026 (two-server 5.8 deploy, Ubuntu 22.04): TAK started at 09:57 and again at
09:58; each start left a Java `takserver-pm.jar` and `takserver-retention.jar`. `systemctl stop
takserver` ended only the newest pair. TAK's init scripts start each JVM with `su tak -c "... &"`
(its own login-session scope) and stop it with one `pkill -1` (SIGHUP) and no wait, so a JVM that
does not end on that SIGHUP stays, outside the unit systemd watches. After a 5.8 to 5.9 Update the
old pair (5.8 code, Java 17) ran beside the new one.

app.py cannot be imported in a test, so the helpers are cut out of it and run as shipped. The JVMs
here are real processes (a `java`-named python that holds `-jar takserver-pm.jar` in its argv and
ignores SIGHUP and SIGTERM, as a stuck JVM does), so the kill is the real SIGKILL.
"""

import ast
import os
import pathlib
import re
import signal
import subprocess
import sys
import time
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

pytestmark = pytest.mark.skipif(not sys.platform.startswith('linux'), reason='reads /proc')


def _segment(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found at module level in app.py')


def _ns(**extra):
    ns = {'os': os, 'time': time, 'subprocess': subprocess, 're': re,
          '_sudo_wrap': lambda cmd: list(cmd), '_tak_is_container': lambda: False}
    ns.update(extra)
    exec(compile('\n\n'.join(_segment(n) for n in
                             ('_TAK_AUX_JARS', '_TAK_REAP_GRACE_S', '_tak_aux_jvms',
                              '_tak_reap_aux_jvms', '_tak_stop_and_reap')), 'app.py', 'exec'), ns)
    return ns


_STUCK = ('import signal, time\n'
          'signal.signal(signal.SIGHUP, signal.SIG_IGN)\n'
          'signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
          'time.sleep(300)\n')


@pytest.fixture
def jvms():
    started = []

    def start(jar, code=_STUCK, argv0='java', extra=()):
        p = subprocess.Popen([argv0, '-c', code, *extra, '-jar', jar], executable=sys.executable,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        started.append(p)
        # wait until the interpreter is past its signal setup, so SIGHUP is really ignored
        time.sleep(0.4)
        return p
    yield start
    for p in started:
        try:
            p.kill()
        except OSError:
            pass
        p.wait()


def _alive(p):
    return p.poll() is None


def test_finds_the_plugin_manager_and_retention_jvms_and_nothing_else(jvms):
    pm = jvms('takserver-pm.jar')
    ret = jvms('takserver-retention.jar')
    jvms('some-other-app.jar')                                  # another Java program: never ours
    jvms('takserver-pm.jar', argv0='not-java')                  # not a JVM
    found = _ns()['_tak_aux_jvms'](tak_uid=os.getuid())
    mine = {j['pid']: j['jar'] for j in found if j['pid'] in (pm.pid, ret.pid)}
    assert mine == {pm.pid: 'takserver-pm.jar', ret.pid: 'takserver-retention.jar'}
    # a user other than tak is not looked at
    assert not [j for j in _ns()['_tak_aux_jvms'](tak_uid=os.getuid() + 12345) if j['pid'] in (pm.pid, ret.pid)]


def test_after_a_stop_every_leftover_jvm_is_ended_even_when_it_ignores_sighup_and_sigterm(jvms):
    """The 1981 symptom: two pairs on the box after a stop. After the reap, no TAK JVM is left."""
    old_pm, old_ret = jvms('takserver-pm.jar'), jvms('takserver-retention.jar')
    new_pm, new_ret = jvms('takserver-pm.jar'), jvms('takserver-retention.jar')
    ns = _ns()
    mine = {old_pm.pid, old_ret.pid, new_pm.pid, new_ret.pid}
    res = ns['_tak_reap_aux_jvms'](
        jvms_fn=lambda: [j for j in ns['_tak_aux_jvms'](tak_uid=os.getuid()) if j['pid'] in mine],
        grace=1)
    assert set(res['killed']) == mine and res['left'] == []
    for p in (old_pm, old_ret, new_pm, new_ret):
        assert p.wait(timeout=5) == -signal.SIGKILL


def test_a_jvm_that_ends_by_itself_inside_the_grace_is_left_alone(jvms):
    """The JVMs the init script just signalled end on their own: they are not killed."""
    quick = jvms('takserver-pm.jar',
                 code='import time\ntime.sleep(1.5)\n')
    ns = _ns()
    killed = []
    res = ns['_tak_reap_aux_jvms'](
        jvms_fn=lambda: [j for j in ns['_tak_aux_jvms'](tak_uid=os.getuid()) if j['pid'] == quick.pid],
        grace=10, kill_fn=killed.append)
    assert killed == [] and res == {'killed': [], 'left': []}
    assert quick.wait(timeout=5) == 0


def test_a_jvm_started_during_the_grace_is_a_live_one_and_is_not_ended(jvms):
    """Box trial, Wed Dec 9 2026: the console's post-update sweep started TAK again while a Stop was
    still in its grace wait. The reap ended the fresh pair too, and TAK sat with no plugin manager
    or retention. Only what was already running when the stop returned may be ended."""
    old = jvms('takserver-pm.jar')
    started = []
    ns = _ns()
    mine = {old.pid}

    def sleep_fn(_s):
        if not started:                    # TAK starts again during the wait
            started.append(jvms('takserver-pm.jar'))
            mine.add(started[0].pid)
        time.sleep(0.05)
    res = ns['_tak_reap_aux_jvms'](
        jvms_fn=lambda: [j for j in ns['_tak_aux_jvms'](tak_uid=os.getuid()) if j['pid'] in mine],
        grace=2, sleep_fn=sleep_fn)
    assert res['killed'] == [old.pid] and res['left'] == []
    assert old.wait(timeout=5) == -signal.SIGKILL
    assert _alive(started[0])


def test_keep_newest_ends_only_the_older_jvm_of_each_jar(jvms):
    old = jvms('takserver-retention.jar')
    time.sleep(1.2)                       # start times are clock ticks (10 ms): clearly later
    new = jvms('takserver-retention.jar')
    pm = jvms('takserver-pm.jar')         # one pm only: kept
    ns = _ns()
    mine = {old.pid, new.pid, pm.pid}
    res = ns['_tak_reap_aux_jvms'](
        keep_newest=True,
        jvms_fn=lambda: [j for j in ns['_tak_aux_jvms'](tak_uid=os.getuid()) if j['pid'] in mine])
    assert res['killed'] == [old.pid] and res['left'] == []
    assert old.wait(timeout=5) == -signal.SIGKILL
    assert _alive(new) and _alive(pm)


def test_a_leftover_in_its_own_session_scope_is_ended_through_systemctl_kill():
    """A non-root console cannot signal tak's processes: it asks systemd (broker-allowed) to kill the scope."""
    calls = []
    alive = [True]

    def fake_run(argv, **kw):
        calls.append(argv)
        alive[0] = False
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    ns = _ns(subprocess=types.SimpleNamespace(run=fake_run))
    j = {'pid': 99999999, 'jar': 'takserver-pm.jar', 'start': 10, 'unit': 'session-c2.scope', 'scope_ok': True}
    res = ns['_tak_reap_aux_jvms'](jvms_fn=lambda: [j] if alive[0] else [], grace=0, sleep_fn=lambda s: None)
    assert calls == [['systemctl', 'kill', '--signal=SIGKILL', 'session-c2.scope']]
    assert res == {'killed': [99999999], 'left': []}


def test_a_scope_that_holds_other_processes_is_not_killed_as_a_whole():
    """A session scope with a process that is not TAK's (an operator's shell) is never killed by unit."""
    calls = []
    ns = _ns(subprocess=types.SimpleNamespace(run=lambda argv, **kw: calls.append(argv)))
    j = {'pid': 99999999, 'jar': 'takserver-pm.jar', 'start': 10, 'unit': 'session-c2.scope', 'scope_ok': False}
    res = ns['_tak_reap_aux_jvms'](jvms_fn=lambda: [j], grace=0, sleep_fn=lambda s: None)
    assert not any('systemctl' in a for a in calls)
    # jvms_fn keeps listing it (the stub kills nothing), so it is reported as left, not as killed
    assert res == {'killed': [], 'left': [99999999]}


def test_a_container_install_is_never_touched(monkeypatch):
    """A container's JVMs are its own; the host check must not look at them."""
    ns = _ns(_tak_is_container=lambda: True)
    monkeypatch.setattr(os.path, 'exists', lambda p: True)
    ns['_tak_aux_jvms'] = lambda **kw: pytest.fail('looked for JVMs on a container install')
    assert ns['_tak_reap_aux_jvms']() == {'killed': [], 'left': []}


def test_the_reap_never_raises_so_a_stop_cannot_fail_because_of_it():
    ns = _ns()

    def boom():
        raise RuntimeError('proc went away')
    lines = []
    assert ns['_tak_reap_aux_jvms'](plog=lines.append, jvms_fn=boom) == {'killed': [], 'left': []}
    assert lines and 'skipped' in lines[0]


# ── every stop path calls it (source checks: app.py cannot be imported) ────────────────────────

def _body(name):
    return _segment(name)


def test_the_deploy_run_cmd_reaps_after_a_stop_and_between_the_stop_and_start_of_a_restart():
    src = _body('run_cmd')
    assert "'systemctl restart takserver'" in src and "'systemctl stop takserver'" in src
    assert src.count('_tak_reap_aux_jvms(_step)') == 2
    # the restart becomes stop, reap, start
    assert src.index("subprocess.run('systemctl stop takserver'") < src.index('_tak_reap_aux_jvms(_step)') \
        < src.index("cmd = 'systemctl start takserver'")


def test_restart_and_wait_stops_reaps_then_starts():
    src = _body('_tak_restart_and_wait')
    assert src.index("'stop', 'takserver'") < src.index('_tak_reap_aux_jvms(plog)') < src.index("'start', 'takserver'")


def test_the_stop_button_and_the_restart_button_reap():
    src = _body('takserver_control')
    assert src.count('_tak_reap_aux_jvms()') == 2


def test_tak_update_stops_through_the_reaping_stop():
    # ops #1996: the two-server updates stop through _tak_stop_and_wait (it waits for the stop to end), then reap.
    # Both the Ubuntu and the Rocky updater must do both, in that order.
    for name in ('run_takserver_upgrade_two_server', 'run_takserver_upgrade_two_server_rhel'):
        src = _body(name)
        assert src.index('_tak_stop_and_wait(') < src.index('_tak_reap_aux_jvms(ulog)'), name


def test_every_other_native_stop_in_a_flow_that_upgrades_or_moves_tak_reaps():
    assert APP.count('_tak_reap_aux_jvms(say)') >= 1          # the two-server migration stop
    assert APP.count('_tak_reap_aux_jvms(mlog)') >= 1         # the OS-package update stop
    assert APP.count('_tak_reap_aux_jvms(_say)') >= 1         # the 5.7 to 5.8 migration stop


def test_the_console_start_ends_older_leftovers():
    assert '_tak_reap_aux_jvms(keep_newest=True)' in APP
