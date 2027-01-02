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
"""ops #2385: one escalation alert per TAK Portal restart loop.

A TAK Portal that crashed again after every restart sent a plain "restarted" mail each time,
the mails were not delivered, and nothing said the portal was in a loop. The watcher now
records every restart and, at 3 inside 6 hours, sends ONE louder "restart loop" mail and text
for the whole loop. The "already told" flag is set only after the mail left (exit 0). The loop
ends, and the record and flag are cleared, only after the stack has been up for 30 checks in a row.

The REAL _gd-tak-lib.sh and tak-takportal-watch.sh run here with their absolute paths pointed
into a sandbox and docker/sleep/logger stubbed. The sender is a stub that records its subject
and exits with a code the test chooses.
"""
import os
import pathlib
import subprocess
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
GD = REPO / 'scripts' / 'guarddog'
LIB = (GD / '_gd-tak-lib.sh').read_text()
WATCH = (GD / 'tak-takportal-watch.sh').read_text()


@pytest.fixture
def box(tmp_path):
    state, logs, gd, stubs, stack = (tmp_path / n for n in ('state', 'log', 'gd', 'bin', 'stack'))
    for d in (state, logs, gd, stubs, stack):
        d.mkdir()
    (stack / 'docker-compose.yml').write_text('services: {}\n')
    alerts = tmp_path / 'alerts.log'
    docker_state = tmp_path / 'docker-state'
    alert_rc = tmp_path / 'alert-rc'
    docker_state.write_text('exited\n')
    alert_rc.write_text('0\n')

    def sandbox(text):
        return (text.replace('/var/lib/takguard', str(state))
                    .replace('/var/log/takguard', str(logs))
                    .replace('/opt/tak-guarddog/', str(gd) + '/')
                    .replace('/proc/uptime', str(tmp_path / 'uptime')))

    (gd / '_gd-tak-lib.sh').write_text(sandbox(LIB))
    script = tmp_path / 'takportal.sh'
    script.write_text(sandbox(WATCH))
    sender = gd / 'send-alert-email.sh'
    sender.write_text('#!/bin/sh\necho "alert $1" >> %s\ncat > /dev/null\nexit "$(cat %s)"\n' % (alerts, alert_rc))
    sender.chmod(0o755)
    (stubs / 'docker').write_text(
        '#!/bin/sh\n'
        'case "$1" in\n'
        '  inspect) case "$*" in *working_dir*) printf "%%s" "%s" ;; esac ;;\n'
        '  compose) case "$2" in config) echo tak-portal ;; esac ;;\n'
        '  ps) case "$*" in *State*) cat %s ;; esac ;;\n'
        'esac\nexit 0\n' % (stack, docker_state))
    for name in ('sleep', 'logger'):
        (stubs / name).write_text('#!/bin/sh\nexit 0\n')
    for f in stubs.iterdir():
        f.chmod(0o755)
    (tmp_path / 'uptime').write_text('1500.42 9999.00\n')

    class Box:
        pass
    b = Box()
    b.state, b.alerts, b.tmp, b.logs = state, alerts, tmp_path, logs

    def run(up=False, fails=2, alert_ok=True):
        """One watcher tick. up=False: every service exited (a restart happens on the 3rd failure)."""
        docker_state.write_text('running\n' if up else 'exited\n')
        alert_rc.write_text('0\n' if alert_ok else '3\n')
        (state / 'takportal.failcount').write_text('%d\n' % fails)
        cd = state / 'takportal_last_restart'
        if cd.exists():
            cd.unlink()                       # the 15 min cooldown is not what is under test
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs, 'GD_ROOT_UID': str(os.getuid()),
               'GD_STACK_OWNER': str(os.getuid()), 'HOME': str(tmp_path / 'nohome')}
        r = subprocess.run(['bash', str(script)], capture_output=True, text=True, env=env, timeout=120)
        assert r.returncode == 0, r.stderr
        return r
    b.run = run
    b.alert_lines = lambda: alerts.read_text().splitlines() if alerts.exists() else []
    b.loop_alerts = lambda: [l for l in b.alert_lines() if 'restart loop' in l]
    # Portal never comes up on this fake box, so since ops #2272 the plain mail says "could not restart"
    b.restart_alerts = lambda: [l for l in b.alert_lines() if 'TAK Portal restarted' in l or 'could not restart TAK Portal' in l]
    b.record = state / 'takportal_restarts'
    b.flag = state / 'takportal_escalated'
    b.lib = gd / '_gd-tak-lib.sh'
    return b


def _restarts(box, n, **kw):
    for _ in range(n):
        box.run(**kw)


def test_two_restarts_are_not_a_loop(box):
    _restarts(box, 2)
    assert len(box.restart_alerts()) == 2
    assert box.loop_alerts() == [] and not box.flag.exists()
    assert len(box.record.read_text().split()) == 2


def test_third_restart_sends_exactly_one_loop_alert(box):
    _restarts(box, 3)
    assert len(box.restart_alerts()) == 3                     # the plain mails still go
    assert len(box.loop_alerts()) == 1
    assert '3 restarts in 6 h' in box.loop_alerts()[0]
    assert box.flag.exists()


def test_more_restarts_in_the_same_loop_send_no_more_loop_alerts(box):
    """The lead's test: one escalation mail per restart loop, not one per restart."""
    _restarts(box, 8)
    assert len(box.restart_alerts()) == 8
    assert len(box.loop_alerts()) == 1
    assert len(box.record.read_text().split()) == 8


def test_the_loop_mail_does_not_promise_silence():
    """The plain mail still goes out after every restart (test above), so the loop mail must say so."""
    assert 'sends no more mail' not in WATCH and 'and mails each time' in WATCH


def test_flag_is_set_only_after_the_mail_left(box):
    """A failed send must not use up the loop's one alert: the next restart tries again."""
    _restarts(box, 2)
    box.run(alert_ok=False)
    assert len(box.loop_alerts()) == 1 and not box.flag.exists()
    box.run(alert_ok=False)
    assert len(box.loop_alerts()) == 2 and not box.flag.exists()
    box.run(alert_ok=True)
    assert len(box.loop_alerts()) == 3 and box.flag.exists()
    box.run(alert_ok=True)
    assert len(box.loop_alerts()) == 3                         # now it is quiet


def test_old_restarts_do_not_make_a_loop(box):
    """Two restarts a day ago and one now are three restarts, but not three in 6 hours."""
    old = int(time.time()) - 86400
    box.record.write_text('%d\n%d\n' % (old, old + 60))
    box.run()
    assert box.loop_alerts() == [] and not box.flag.exists()


def test_the_loop_ends_only_after_30_good_checks_in_a_row(box):
    _restarts(box, 3)
    assert box.flag.exists() and box.record.exists()
    for _ in range(29):
        box.run(up=True)
    assert box.flag.exists() and box.record.exists()           # 29 is not enough
    box.run(up=True)
    assert not box.flag.exists() and not box.record.exists()   # the 30th ends the loop


def test_a_short_good_spell_does_not_start_a_new_loop(box):
    """It came back for 10 minutes, then crashed again: same loop, so no second loop alert."""
    _restarts(box, 3)
    for _ in range(10):
        box.run(up=True)
    _restarts(box, 2)
    assert len(box.loop_alerts()) == 1 and box.flag.exists()


def test_a_down_check_resets_the_good_streak(box):
    _restarts(box, 3)
    for _ in range(20):
        box.run(up=True)
    box.run(fails=0)                                           # one failed check (not yet a restart)
    for _ in range(20):
        box.run(up=True)
    assert box.flag.exists() and box.record.exists()           # 20 + 20 is not 30 in a row


def test_a_second_loop_after_real_recovery_sends_a_second_loop_alert(box):
    _restarts(box, 3)
    for _ in range(30):
        box.run(up=True)
    assert len(box.loop_alerts()) == 1 and not box.flag.exists()
    _restarts(box, 3)
    assert len(box.loop_alerts()) == 2 and box.flag.exists()


def test_a_healthy_box_writes_no_state(box):
    for _ in range(5):
        box.run(up=True)
    assert not box.record.exists() and not box.flag.exists() and box.alert_lines() == []


def test_hands_off_records_no_restart(box):
    """Hands off means no restart, so nothing is recorded and no loop can be declared."""
    flag = box.state / 'hands-off'
    flag.write_text('takportal\n')
    flag.chmod(0o644)
    _restarts(box, 4)
    assert not box.record.exists() and box.loop_alerts() == []


# ---- the lib helpers ------------------------------------------------------------------

def _sh(box, code, *args):
    env = {'PATH': '/usr/bin:/bin', 'GD_ROOT_UID': str(os.getuid()), 'GD_STACK_OWNER': str(os.getuid())}
    return subprocess.run(['bash', '-c', 'source "$1"; shift; ' + code, 'x', str(box.lib), *args],
                          capture_output=True, text=True, env=env, timeout=30)


def test_count_helper_counts_only_the_window_and_ignores_junk(box):
    now = int(time.time())
    f = box.tmp / 'rec'
    f.write_text('%d\n%d\njunk\n\n%d\n' % (now - 100000, now - 60, now - 30))
    assert _sh(box, 'gd_restart_count "$1"', str(f)).stdout.strip() == '2'
    assert _sh(box, 'gd_restart_count "$1" 10', str(f)).stdout.strip() == '0'
    assert _sh(box, 'gd_restart_count "$1"', str(box.tmp / 'missing')).stdout.strip() == '0'


def test_record_helper_keeps_the_last_100_lines_and_never_fails(box):
    f = box.tmp / 'rec'
    f.write_text(''.join('%d\n' % (1000 + i) for i in range(125)))
    assert _sh(box, 'gd_restart_record "$1"', str(f)).returncode == 0
    lines = f.read_text().split()
    assert len(lines) == 100 and int(lines[-1]) > 10**9
    bad = box.tmp / 'afile' / 'sub' / 'rec'
    (box.tmp / 'afile').write_text('x')
    assert _sh(box, 'gd_restart_record "$1"', str(bad)).returncode == 0
