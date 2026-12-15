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
"""The boot check does not recreate an LDAP outpost that is still starting (ops #1877, #1778).

On a slow box (test6: load 10 to 15) a fresh outpost needs 80 to 130 s from `docker start`
to a group search that works. tak-post-start.sh gave up on it at 120 s and force-recreated it,
which restarted the same clock: two of five test6 boots took 12 to 13 minutes (rule: 10).

Now the script asks the container what it is doing (gd_ldap_outpost_state):
  starting   -> wait for it (up to LDAP_START_HOLD s), do not recreate
  listening  -> wait only LDAP_LISTEN_GRACE s since it began to serve binds (GH #64 is a
                listening outpost that stays broken: recreated, as before)
  dead       -> recreate at once
  unknown    -> recreate (the old behaviour)

The REAL tak-post-start.sh and _gd-tak-lib.sh run in a sandbox. Docker, ldapsearch, timeout and
sleep are stubs; sleep moves a fake clock.
"""

import os
import pathlib
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
GD = REPO / 'scripts' / 'guarddog'
POST = (GD / 'tak-post-start.sh').read_text()
LIB = (GD / '_gd-tak-lib.sh').read_text()

# The outpost's state is in the `outpost` file: starting | listening | dead, plus its age in s.
DOCKER_STUB = '''#!/bin/bash
echo "docker $*" >> %(calls)s
read -r st age < %(outpost)s
now=$(date -u +%%s)
case "$*" in
  "ps --filter"*) echo "Up 2 minutes (healthy)"; exit 0 ;;
  "ps -aq --filter name=authentik-ldap") [ "$st" = unknown ] || echo abc123; exit 0 ;;
  "inspect -f"*)
    if [ "$st" = dead ]; then echo "exited 2026-12-08T20:00:00Z"; exit 0; fi
    # a container that started `age` seconds ago when it is still starting, else 600 s ago
    if [ "$st" = starting ] || [ "$st" = restarted ]; then a=$age; else a=600; fi
    echo "running $(date -u -d @$((now - a)) +%%Y-%%m-%%dT%%H:%%M:%%SZ)"; exit 0 ;;
  "logs --tail"*)
    echo '{"event":"Outpost mode","level":"info","timestamp":"2026-12-08T20:00:00Z"}'
    echo '{"event":"Successfully connected websocket","level":"info","timestamp":"2026-12-08T20:00:01Z"}'
    exit 0 ;;
  "logs abc123")
    # no --since: the whole file, including the start before the restart
    echo "{\\"event\\":\\"Starting LDAP server\\",\\"level\\":\\"info\\",\\"timestamp\\":\\"$(date -u -d @$((now - 1000)) +%%Y-%%m-%%dT%%H:%%M:%%SZ)\\"}"
    exit 0 ;;
  "logs --since"*)
    [ "$st" = nolog ] && exit 1
    # the log of THIS start only: `restarted` is an outpost docker restarted 30 s ago whose log
    # file still holds an older "Starting LDAP server" line (see the next case)
    echo '{"event":"Outpost mode","level":"info","timestamp":"2026-12-08T20:00:00Z"}'
    if [ "$st" = listening ]; then
      echo "{\\"event\\":\\"Starting LDAP server\\",\\"level\\":\\"info\\",\\"timestamp\\":\\"$(date -u -d @$((now - age)) +%%Y-%%m-%%dT%%H:%%M:%%SZ)\\"}"
    fi
    exit 0 ;;
esac
exit 0
'''

SLEEP_STUB = '''#!/bin/sh
n=$(cat %(clock)s); echo $((n + ${1:-0})) > %(clock)s
'''

TIMEOUT_STUB = '''#!/bin/sh
if [ "$2" = ldapsearch ]; then shift; exec "$@"; fi
exit 1
'''

LDAPSEARCH_STUB = '''#!/bin/sh
n=$(cat %(clock)s); a=$(cat %(ok_after)s)
echo "ldapsearch $n" >> %(calls)s
if [ "$n" -ge "$a" ]; then echo "dn: cn=group,dc=example,dc=com"; exit 0; fi
echo "ldap_search: Operations error (1)"; exit 1
'''

# GNU `date -d` (the boxes are Linux) on a Mac too: only the -d forms are answered here.
DATE_STUB = '''#!/usr/bin/env python3
import datetime, sys
a = sys.argv[1:]
if '-d' not in a:
    import os
    os.execv('/bin/date', ['date'] + a)
spec = a[a.index('-d') + 1]
fmt = a[-1]
if spec.startswith('@'):
    t = datetime.datetime.fromtimestamp(int(spec[1:]), datetime.timezone.utc)
else:
    t = datetime.datetime.strptime(spec, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=datetime.timezone.utc)
print(str(int(t.timestamp())) if fmt == '+%s' else t.strftime(fmt[1:]))
'''

ALERT_STUB = '''#!/bin/sh
echo "ALERT-EMAIL clock=$(cat %(clock)s) subject=$1 body=$(cat)" >> %(calls)s
'''


@pytest.fixture
def box(tmp_path):
    calls = tmp_path / 'calls.log'
    clock = tmp_path / 'clock'
    ok_after = tmp_path / 'ok_after'
    outpost = tmp_path / 'outpost'
    stubs = tmp_path / 'bin'
    stubs.mkdir()
    home = tmp_path / 'home'
    (home / 'authentik').mkdir(parents=True)
    (home / 'authentik' / 'docker-compose.yml').write_text('services: {}\n')
    (home / 'authentik' / '.env').write_text(
        'AUTHENTIK_BOOTSTRAP_LDAPSERVICE_USERNAME=ldapservice\n'
        'AUTHENTIK_BOOTSTRAP_LDAPSERVICE_PASSWORD=not-a-real-password\n'
        'AUTHENTIK_BOOTSTRAP_LDAP_BASEDN=dc=example,dc=com\n')
    gd = tmp_path / 'gd'
    gd.mkdir()

    def sandbox(src):
        return (src.replace('/opt/tak-guarddog/', str(gd) + '/')
                   .replace('/opt/tak/', str(tmp_path / 'absent-tak') + '/')
                   .replace('/proc/uptime', str(tmp_path / 'uptime'))
                   .replace('/run/takguard-boot-sequenced', str(tmp_path / 'boot-sequenced'))
                   .replace('/tmp/', str(tmp_path) + '/')
                   .replace('/home/*/', str(tmp_path / 'nohome') + '/*/')
                   .replace('/root/', str(tmp_path / 'noroot') + '/')
                   .replace('_now() { echo "$SECONDS"; }', '_now() { cat %s; }' % clock))

    fmt = {'calls': calls, 'clock': clock, 'ok_after': ok_after, 'outpost': outpost}
    (gd / '_gd-tak-lib.sh').write_text(sandbox(LIB))
    (gd / 'send-alert-email.sh').write_text(ALERT_STUB % fmt)
    (stubs / 'docker').write_text(DOCKER_STUB % fmt)
    (stubs / 'sleep').write_text(SLEEP_STUB % fmt)
    (stubs / 'timeout').write_text(TIMEOUT_STUB)
    (stubs / 'date').write_text(DATE_STUB)
    (stubs / 'ldapsearch').write_text(LDAPSEARCH_STUB % fmt)
    (stubs / 'ss').write_text('#!/bin/sh\necho "LISTEN 0 4096 *:8089 *:*"\n')
    (stubs / 'id').write_text('#!/bin/sh\nexit 1\n')
    (stubs / 'systemctl').write_text('#!/bin/sh\nexit 1\n')
    (stubs / 'flock').write_text('#!/bin/sh\nexit 0\n')
    (stubs / 'logger').write_text('#!/bin/sh\nexit 0\n')
    # the Authentik core answers ready at once, so the outpost is the only thing in question
    (stubs / 'curl').write_text('#!/bin/sh\necho 200\nexit 0\n')
    for f in list(stubs.iterdir()) + [gd / 'send-alert-email.sh']:
        f.chmod(0o755)
    (tmp_path / 'uptime').write_text('26.42 99.00\n')

    def run(groups_ok_after, state='starting', age=30, edits=()):
        clock.write_text('0\n')
        ok_after.write_text('%d\n' % groups_ok_after)
        outpost.write_text('%s %d\n' % (state, age))
        if calls.exists():
            calls.unlink()
        src = sandbox(POST)
        for old, new in edits:
            assert old in src, old
            src = src.replace(old, new)
        sp = tmp_path / 'post.sh'
        sp.write_text(src)
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs, 'HOME': str(home),
               'JAVA_HOME': str(tmp_path / 'nojava'), 'GD_STACK_OWNER': str(os.getuid())}
        r = subprocess.run(['bash', str(sp)], capture_output=True, text=True, env=env, timeout=60)
        assert r.returncode == 0, r.stderr
        text = calls.read_text() if calls.exists() else ''
        recreated = [l for l in text.splitlines() if 'force-recreate' in l]
        return r.stdout, recreated, int(clock.read_text())

    return run


def test_an_outpost_that_is_still_starting_is_not_recreated(box):
    # PROOF: groups resolve at fake second 300, well after the 120 s check ran out. The old
    # script force-recreated the outpost at about 120 s (and restarted its 80 to 130 s start).
    out, recreated, _ = box(groups_ok_after=300, state='starting', age=45)
    assert recreated == [], out
    assert 'waiting, not recreating it' in out
    assert 'no recreate needed' in out
    assert 'force-recreating' not in out
    assert 'Boot sequence complete' in out


def test_an_outpost_that_just_began_to_serve_binds_gets_its_grace(box):
    out, recreated, _ = box(groups_ok_after=300, state='listening', age=20)
    assert recreated == [], out
    assert 'no recreate needed' in out


def test_gh64_a_listening_outpost_that_stays_broken_is_still_recreated(box):
    # serving binds for 200 s (past the grace) and no group resolves: the GH #64 signature
    out, recreated, _ = box(groups_ok_after=10 ** 9, state='listening', age=200)
    assert len(recreated) == 1, recreated
    assert 'force-recreating' in out
    assert 'not waiting longer' in out


def test_a_dead_outpost_is_recreated_at_once(box):
    out, recreated, clock = box(groups_ok_after=10 ** 9, state='dead', age=0)
    assert len(recreated) == 1, recreated
    assert 'not waiting longer' in out
    assert 'waiting, not recreating it' not in out


def test_an_outpost_that_never_finishes_starting_is_recreated_at_the_end_of_the_hold(box):
    # still "starting" for ever: the safety net stays, after LDAP_START_HOLD, not before
    out, recreated, _ = box(groups_ok_after=10 ** 9, state='starting', age=45)
    assert len(recreated) == 1, recreated
    assert 'waiting, not recreating it' in out
    assert 'force-recreating' in out


def test_the_hold_ends_by_the_hard_cap_so_the_unit_timeout_never_kills_the_late_alert(box):
    out, recreated, end = box(groups_ok_after=10 ** 9, state='starting', age=45,
                              edits=[('LDAP_START_HOLD=300', 'LDAP_START_HOLD=100000')])
    assert len(recreated) == 1, recreated
    assert end < 1200                                  # inside TimeoutStartSec=1200


def test_a_box_that_cannot_tell_keeps_the_old_behaviour(box):
    # unreadable state (no container id): recreate after the 120 s check, as before ops #1877
    out, recreated, _ = box(groups_ok_after=10 ** 9, state='unknown', age=0)
    assert 'waiting, not recreating it' not in out
    assert len(recreated) == 1, recreated


def test_a_box_that_resolves_groups_at_once_is_untouched(box):
    out, recreated, _ = box(groups_ok_after=0)
    assert recreated == []
    assert 'waiting, not recreating it' not in out


def test_a_box_whose_log_driver_keeps_no_log_is_not_held(box):
    # `docker logs` fails (log driver "none"): the state is unknown, so the old behaviour stays
    out, recreated, _ = box(groups_ok_after=10 ** 9, state='nolog', age=45)
    assert 'waiting, not recreating it' not in out
    assert len(recreated) == 1, recreated


def test_a_half_deployed_lib_without_the_helper_keeps_the_old_behaviour(box):
    # post-start new, lib old (a half-finished update): the helper is not there, so no hold
    out, recreated, _ = box(groups_ok_after=10 ** 9, state='starting', age=45,
                            edits=[('gd_ldap_outpost_state "$AK_DIR"', 'gd_no_such_helper "$AK_DIR"')])
    assert 'waiting, not recreating it' not in out
    assert len(recreated) == 1, recreated
    assert 'Boot sequence complete' in out


def test_a_restarted_outpost_is_judged_by_its_new_start_not_the_old_log(box):
    # `docker restart` keeps the log file: it still holds "Starting LDAP server" from 1000 s ago.
    # The restarted outpost is still starting (30 s), so it is waited for, not recreated.
    out, recreated, _ = box(groups_ok_after=300, state='restarted', age=30)
    assert recreated == [], out
    assert 'is starting (' in out
    assert 'no recreate needed' in out
