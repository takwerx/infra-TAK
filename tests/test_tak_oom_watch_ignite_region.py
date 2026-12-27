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
"""Guard Dog OOM watch also restarts TAK on a full Ignite data region (ops #1799).

TAK Server 5.8 leaves Ignite group-cache rows behind for every closed client
connection (about 67 KB each) and frees them only on restart. They fill Ignite's
OFF-heap data region, which logs "Out of memory in data region [name=", not
"OutOfMemoryError: Java heap space", so tak-oom-watch.sh never fired.

Trap (seen on test6): takserver-api-console.log names
org.apache.ignite.internal.mem.IgniteOutOfMemoryException in a JVM class-load
line on EVERY healthy start. Matching the class name would restart TAK for no
reason, so only the error text may match.

The REAL script runs here with its absolute paths pointed into a sandbox and
systemctl-level helpers stubbed; every restart, alert and rotation is recorded.
"""

import os
import pathlib
import re
import subprocess
import textwrap

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
WATCH = (REPO / 'scripts' / 'guarddog' / 'tak-oom-watch.sh').read_text()

REGION_LINE = ('[12:00:01,123][ERROR][grid-nio-worker-tcp-comm-0][IgniteCacheDatabaseSharedManager] '
               'Out of memory in data region [name=default, initSize=256.0 MiB, '
               'maxSize=1.5 GiB, persistenceEnabled=false] Try the following:\n')
HEAP_LINE = 'java.lang.OutOfMemoryError: Java heap space\n'
# The line copied from test6: a JVM class-load line, present on every healthy start.
CLASS_LOAD_LINE = ('[28.151s][info][class,load] org.apache.ignite.internal.mem.IgniteOutOfMemoryException '
                   'source: file:/opt/tak/extract/WEB-INF/lib/ignite-core-2.18.0.jar\n')

LIB = '''
gd_stack_restore_standdown() { return 1; }
gd_tak_started_monotonic() { echo ""; }
gd_is_container() { return 1; }
gd_tak_stop() { echo "tak-stop" >> "%(calls)s"; }
gd_tak_start() { echo "tak-start" >> "%(calls)s"; }
'''

# ops #2612: the script clears the work folder and rotates the logs through
# gd_tak_owner_run. The REAL function from the lib goes into the stub lib (a caller that is
# not root runs the command as it is, so the sandbox needs no other account).
_REAL_LIB = (REPO / 'scripts' / 'guarddog' / '_gd-tak-lib.sh').read_text()
OWNER_RUN = re.search(r'^GD_TAK_DIR=[^\n]*\ngd_tak_owner_run\(\) \{\n.*?\n\}\n', _REAL_LIB,
                      re.DOTALL | re.MULTILINE).group(0)


@pytest.fixture
def box(tmp_path):
    calls = tmp_path / 'calls.log'
    stubs = tmp_path / 'bin'
    stubs.mkdir()
    gd = tmp_path / 'gd'
    gd.mkdir()
    state = tmp_path / 'state'
    state.mkdir()
    logs = tmp_path / 'logs'
    logs.mkdir()
    takguard_log = tmp_path / 'takguard-log'
    proc = tmp_path / 'proc'
    proc.mkdir()
    (proc / 'uptime').write_text('99999.00 1.00\n')
    (proc / 'loadavg').write_text('0.10 0.10 0.10 1/100 1234\n')
    work = tmp_path / 'tak' / 'work'
    work.mkdir(parents=True)

    (gd / '_gd-tak-lib.sh').write_text(LIB % {'calls': calls} + OWNER_RUN)
    (gd / 'server_identifier').write_text('sandbox-box\n')
    alert = gd / 'send-alert-email.sh'
    alert.write_text('#!/bin/sh\necho "alert $1" >> %s\ncat > %s\n' % (calls, tmp_path / 'alert-body'))
    alert.chmod(0o755)
    # No sms_send.sh in the sandbox: the script skips that branch.

    (stubs / 'pkill').write_text('#!/bin/sh\necho "pkill $*" >> %s\nexit 0\n' % calls)
    (stubs / 'mail').write_text('#!/bin/sh\ncat > /dev/null\nexit 0\n')
    (stubs / 'free').write_text('#!/bin/sh\necho "Mem: 100 50 40 0 0 0"\n')
    (stubs / 'sleep').write_text('#!/bin/sh\nexit 0\n')
    for f in stubs.iterdir():
        f.chmod(0o755)

    # One pass, so a replaced path that itself contains "/tmp/" (pytest's tmp_path does
    # on Linux) is never rewritten again.
    mapping = {
        '/opt/tak-guarddog/': str(gd) + '/',
        '/var/lib/takguard': str(state),
        '/var/log/takguard': str(takguard_log),
        '/var/run/tak_oom.state': str(tmp_path / 'tak_oom.state'),
        '/opt/tak/logs': str(logs),
        '/opt/tak/work': str(work),
        '/proc/': str(proc) + '/',
        '/tmp/': str(tmp_path) + '/',
    }
    script = re.sub('|'.join(re.escape(k) for k in mapping), lambda m: mapping[m.group(0)], WATCH)
    # Every absolute path the script touches must be inside the sandbox.
    for forbidden in ('/opt/tak/', '/var/lib/', '/var/log/', '/var/run/'):
        assert forbidden not in script.replace(str(tmp_path), '')
    assert str(logs) in script and str(state) in script
    sp = tmp_path / 'watch.sh'
    sp.write_text(script)

    def tick():
        if calls.exists():
            calls.unlink()
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs}
        r = subprocess.run(['bash', str(sp)], capture_output=True, text=True, env=env, timeout=60)
        assert r.returncode == 0, r.stderr
        return calls.read_text() if calls.exists() else ''

    tick.logs = logs
    tick.state_file = tmp_path / 'tak_oom.state'
    tick.alert_body = lambda: (tmp_path / 'alert-body').read_text()
    tick.restart_log = lambda: (takguard_log / 'restarts.log').read_text() \
        if (takguard_log / 'restarts.log').exists() else ''
    tick.work = work
    tick.state = state
    tick.rotated = lambda: sorted(p.name for p in logs.iterdir() if '.pre-oom-' in p.name)
    return tick


def _restarts(calls):
    return [l for l in calls.splitlines() if l in ('tak-stop', 'tak-start')]


def test_region_text_in_main_log_restarts_once(box):
    (box.logs / 'takserver-api.log').write_text('INFO fine\n' + REGION_LINE)
    calls = box()
    assert _restarts(calls) == ['tak-stop', 'tak-start']
    assert 'alert TAK OOM Restart (api) on sandbox-box' in calls
    body = box.alert_body()
    assert 'Kind: ignite-region' in body and 'Process(es): api' in body
    assert 'OOM detected (api; ignite-region)' in box.restart_log()
    assert [n for n in box.rotated()] != [] and all(
        n.startswith('takserver-api.log.pre-oom-') for n in box.rotated())
    assert not (box.logs / 'takserver-api.log').exists()      # rotated away, post-restart check is clean
    assert not box.work.exists()                              # Ignite work dir cleared like the heap path


def test_region_text_only_in_console_log_restarts_once(box):
    (box.logs / 'takserver-api.log').write_text('INFO fine\n')
    (box.logs / 'takserver-messaging-console.log').write_text('start\n' + REGION_LINE)
    calls = box()
    assert _restarts(calls) == ['tak-stop', 'tak-start']
    assert 'alert TAK OOM Restart (messaging) on sandbox-box' in calls
    assert 'Kind: ignite-region' in box.alert_body()
    # only the file that matched is rotated; the clean main log is left alone
    assert [n.split('.pre-oom-')[0] for n in box.rotated()] == ['takserver-messaging-console.log']
    assert (box.logs / 'takserver-api.log').exists()
    assert not (box.logs / 'takserver-messaging-console.log').exists()


def test_class_load_line_alone_does_not_restart(box):
    # test6: every healthy start prints the class name in the console log.
    (box.logs / 'takserver-api-console.log').write_text(CLASS_LOAD_LINE + 'ok\n')
    (box.logs / 'takserver-messaging-console.log').write_text(CLASS_LOAD_LINE)
    (box.logs / 'takserver-api.log').write_text('INFO healthy\n')
    calls = box()
    assert calls == '' and box.rotated() == []
    assert box.restart_log() == ''
    assert (box.logs / 'takserver-api-console.log').read_text().startswith('[28.151s][info][class,load]')


def test_heap_oom_still_works_as_before(box):
    (box.logs / 'takserver-messaging.log').write_text(HEAP_LINE)
    calls = box()
    assert _restarts(calls) == ['tak-stop', 'tak-start']
    assert 'alert TAK OOM Restart (messaging) on sandbox-box' in calls
    body = box.alert_body()
    assert 'Kind: heap' in body and 'ignite-region' not in body.split('Kind: ')[1].split('\n')[0]
    assert 'OOM detected (messaging; heap)' in box.restart_log()
    assert [n.split('.pre-oom-')[0] for n in box.rotated()] == ['takserver-messaging.log']


def test_heap_and_region_together_report_both_kinds_once(box):
    (box.logs / 'takserver-api.log').write_text(HEAP_LINE + REGION_LINE)
    calls = box()
    assert _restarts(calls) == ['tak-stop', 'tak-start']
    assert 'Kind: heap ignite-region' in box.alert_body()
    assert len(box.rotated()) == 1                            # same file named once, not twice


def test_state_file_blocks_a_second_restart(box):
    (box.logs / 'takserver-api.log').write_text(REGION_LINE)
    assert _restarts(box()) == ['tak-stop', 'tak-start']
    assert box.state_file.exists()
    (box.logs / 'takserver-api.log').write_text(REGION_LINE)  # the text comes back while the gate is held
    calls = box()
    assert calls == ''                                        # no second restart, no second alert


def test_clean_logs_clear_the_state_file(box):
    (box.logs / 'takserver-api.log').write_text(REGION_LINE)
    box()
    assert box.state_file.exists()
    (box.logs / 'takserver-api.log').write_text('INFO fine\n')
    assert box() == '' and not box.state_file.exists()


def test_daily_restart_cap_still_applies_to_region(box):
    import time
    (box.state / 'tak_restart_window').write_text('%d\n' % int(time.time()))
    (box.state / 'tak_restart_count_24h').write_text('3\n')
    (box.logs / 'takserver-api.log').write_text(REGION_LINE)
    calls = box()
    assert _restarts(calls) == []
    assert 'daily restart cap' in box.restart_log()


def test_old_pre_oom_copies_are_trimmed_to_three(box):
    for i in range(4):
        (box.logs / ('takserver-api.log.pre-oom-2026010%d-000000' % (i + 1))).write_text('old\n')
    (box.logs / 'takserver-api.log').write_text(REGION_LINE)
    box()
    assert len(box.rotated()) == 3


def _oom_status(tmp_path):
    """Run the REAL `monitor_id == 'oom'` block of app._monitor_health_check against a
    sandbox log folder. Returns the monitor's answer: True green, False red, None unknown."""
    src = (REPO / 'app.py').read_text()
    start = src.index("        if monitor_id == 'oom':\n")
    end = src.index("        if monitor_id == 'disk':\n", start)
    body = textwrap.dedent(src[start:end]).replace('/opt/tak/logs', str(tmp_path))
    code = 'def check(monitor_id):\n' + textwrap.indent(body, '    ') + '    return "no-match"\n'
    ns = {'os': os, 'subprocess': subprocess, '_sudo_wrap': lambda cmd: ['true']}   # empty start time: tail path
    exec(compile(code, 'app.py:oom-block', 'exec'), ns)
    return ns['check']('oom')


def test_status_check_counts_the_region_text(tmp_path):
    (tmp_path / 'takserver-api.log').write_text('INFO fine\n')
    assert _oom_status(tmp_path) is True
    (tmp_path / 'takserver-api.log').write_text(REGION_LINE)
    assert _oom_status(tmp_path) is False                     # main log
    (tmp_path / 'takserver-api.log').write_text('INFO fine\n')
    (tmp_path / 'takserver-messaging-console.log').write_text(CLASS_LOAD_LINE)
    (tmp_path / 'takserver-api-console.log').write_text(CLASS_LOAD_LINE)
    assert _oom_status(tmp_path) is True                      # class-load line alone: still green
    (tmp_path / 'takserver-api-console.log').write_text(CLASS_LOAD_LINE + REGION_LINE)
    assert _oom_status(tmp_path) is False                     # console log
    (tmp_path / 'takserver-api-console.log').unlink()
    (tmp_path / 'takserver-messaging.log').write_text('')
    (tmp_path / 'takserver-messaging-console.log').write_text('')
    assert _oom_status(tmp_path) is True


def test_status_check_heap_oom_still_red(tmp_path):
    (tmp_path / 'takserver-messaging.log').write_text(HEAP_LINE)
    assert _oom_status(tmp_path) is False


def test_script_never_matches_the_class_name():
    code = re.sub(r'(?m)^\s*#.*$', '', WATCH)
    assert 'IgniteOutOfMemoryException' not in code
    assert 'Out of memory in data region' in code
