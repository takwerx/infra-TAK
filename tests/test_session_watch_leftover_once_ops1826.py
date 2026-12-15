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
"""Guard Dog mails a leftover TAK entry once, not every hour (ops #1826).

test8, Sat Dec 5, 2:05, 3:05 and 4:05 PM PT: the same "client visibility" mail three runs in a row,
and nobody testing. It named one leftover entry (a device with no open connection, silent 203 min).
TAK keeps such an entry until TAK Server restarts. The console cannot drop it and nobody is
connected on it. The mail repeated hourly for a day, then daily, for something that cannot clear.
Now: when the only thing wrong is leftover entries already mailed about, nothing more is mailed.
A new entry, a client that really has no channel, an invisible client, a storm or an unreadable
client list is a different problem and mails as before.

The REAL tak-session-watch.sh runs with its absolute paths pointed into a sandbox and curl / ss /
systemctl stubbed (same harness as the GH #634 tests).
"""

import json
import pathlib
import subprocess
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
WATCH = (REPO / 'scripts' / 'guarddog' / 'tak-session-watch.sh').read_text()

IP = '203.0.113.7'                     # documentation address, not a real device

ADMIN = {'subscriptionUid': 'tls:2', 'username': 'admin', 'clientUid': '', 'ipAddress': '172.21.0.2',
         'port': '35378', 'groups': [{'name': 'OPS', 'direction': 'IN'}, {'name': 'OPS', 'direction': 'OUT'}]}
LIVE = {'subscriptionUid': 'tls:443', 'username': 'u1', 'dn': 'CN=u1', 'clientUid': 'ANDROID-a',
        'takClient': 'ATAK-CIV', 'takVersion': '5.6.0.12', 'ipAddress': ' ' + IP, 'port': '57833',
        'lastReportDiffMilliseconds': 6937,
        'groups': [{'name': 'OPS', 'direction': 'IN'}, {'name': 'OPS', 'direction': 'OUT'}]}
LEAKED = {'subscriptionUid': 'tls:412', 'username': 'u1', 'dn': 'CN=u1', 'clientUid': 'ANDROID-a',
          'takClient': 'ATAK-CIV', 'takVersion': '5.6.0.12', 'ipAddress': ' ' + IP, 'port': '57834',
          'lastReportDiffMilliseconds': 12180000, 'groups': []}
LEAKED2 = dict(LEAKED, subscriptionUid='tls:413', port='57835', clientUid='ANDROID-b')
# a client that is really connected (its socket is open) and holds no channel
REAL_NOCHAN = {'subscriptionUid': 'tls:500', 'username': 'u2', 'dn': 'CN=u2', 'clientUid': 'ANDROID-c',
               'takClient': 'ATAK-CIV', 'takVersion': '5.6.0.12', 'ipAddress': '198.51.100.9',
               'port': '40000', 'lastReportDiffMilliseconds': 1000, 'groups': []}

ONE = ([ADMIN, LIVE, LEAKED], [IP + ':57833'])
TWO = ([ADMIN, LIVE, LEAKED, LEAKED2], [IP + ':57833'])
MIXED = ([ADMIN, LIVE, LEAKED, REAL_NOCHAN], [IP + ':57833', '198.51.100.9:40000'])
HEALTHY = ([ADMIN, LIVE], [IP + ':57833'])


@pytest.fixture
def box(tmp_path):
    stubs, gd, state, logs, proc = (tmp_path / n for n in ('bin', 'gd', 'state', 'logs', 'proc'))
    for d in (stubs, gd, proc):
        d.mkdir()
    (proc / 'uptime').write_text('99999.00 1.00\n')
    (gd / '_marti_admin.pem').write_text('PEM')
    (gd / '_marti_admin.key').write_text('KEY')
    mails = tmp_path / 'mails'
    alert = gd / 'send-alert-email.sh'
    alert.write_text('#!/bin/sh\n{ echo "SUBJECT $1"; cat; echo; } >> %s\n' % mails)
    alert.chmod(0o755)
    (stubs / 'curl').write_text('#!/bin/sh\ncat %(t)s/body\nprintf "\\n__HTTP:%%s" "$(cat %(t)s/code)"\n' % {'t': tmp_path})
    (stubs / 'ss').write_text(
        '#!/bin/sh\ncase "$*" in\n'
        '  *-ltn*) echo "State Recv-Q Send-Q Local Peer"; echo "LISTEN 0 4096 *:8089 *:*" ;;\n'
        '  *) echo "Recv-Q Send-Q Local Peer"; while read p; do echo "0 0 10.0.0.5:8089 $p"; done < %s/peers ;;\n'
        'esac\n' % tmp_path)
    (stubs / 'systemctl').write_text('#!/bin/sh\necho 1000000\n')
    (stubs / 'logger').write_text('#!/bin/sh\nexit 0\n')
    for f in stubs.iterdir():
        f.chmod(0o755)
    script = (WATCH.replace('/opt/tak-guarddog/', str(gd) + '/')
                   .replace('/var/lib/takguard', str(state))
                   .replace('/var/log/takguard', str(logs))
                   .replace('/proc/', str(proc) + '/')
                   .replace('/tmp/', str(tmp_path) + '/'))
    sp = tmp_path / 'watch.sh'
    sp.write_text(script)

    def run(rows, peers, ticks=3, code='200', body=None):
        """Run the watch `ticks` times (3 bad checks in a row are needed to mail); return the mails sent."""
        (tmp_path / 'code').write_text(code)
        (tmp_path / 'body').write_text(body if body is not None else json.dumps({'data': rows}))
        (tmp_path / 'peers').write_text(''.join(p + '\n' for p in peers))
        if mails.exists():
            mails.unlink()
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs}
        for _ in range(ticks):
            r = subprocess.run(['bash', str(sp)], capture_output=True, text=True, env=env,
                               timeout=60, cwd=str(tmp_path))
            assert r.returncode == 0, r.stderr
        return mails.read_text() if mails.exists() else ''

    run.log = lambda: (logs / 'session.log').read_text() if (logs / 'session.log').exists() else ''
    run.state = state
    return run


def _age(box, state_hours, last_alert_hours):
    """Pretend the current state began state_hours ago and the last email went out last_alert_hours ago."""
    now = int(time.time())
    (box.state / 'session.state_since').write_text(str(now - int(state_hours * 3600)))
    (box.state / 'session.last_alert').write_text(str(now - int(last_alert_hours * 3600)))


def test_ops1826_a_leftover_is_mailed_once_and_then_stays_quiet(box):
    mail = box(*ONE)
    assert mail.startswith('SUBJECT TAK client visibility alert on ') and 'TAK entries: tls:412' in mail
    assert 'This is the only report for these entries.' in mail
    # Dec 5: hours later the same mail came again (hourly for a day, then daily). It must not.
    for state_h, last_h in ((3, 1.5), (5, 2), (26, 25), (80, 30)):
        _age(box, state_hours=state_h, last_alert_hours=last_h)
        assert box(*ONE) == '', (state_h, last_h)
    assert box.log().count('| ALERT |') == 1
    assert 'already mailed once' in box.log()


def test_ops1826_a_new_leftover_entry_is_news(box):
    assert 'tls:412' in box(*ONE)
    _age(box, state_hours=30, last_alert_hours=2)       # long state, daily rhythm: still mails the new entry
    mail = box(*TWO)
    assert 'TAK entries: tls:412,tls:413' in mail
    assert box(*TWO) == ''                               # and then both are known


def test_ops1826_a_real_client_without_a_channel_is_not_hidden_by_a_known_leftover(box):
    assert 'tls:412' in box(*ONE)
    _age(box, state_hours=30, last_alert_hours=0.5)      # even inside the hour: a real client is news
    mail = box(*MIXED)
    assert 'Subscriptions with no channel (__ANON__): 2' in mail
    assert 'For the other __ANON__ subscriptions' in mail
    assert 'only report for these entries' not in mail   # a mixed mail keeps the normal repeat note


def test_ops1826_back_to_leftover_only_after_the_real_client_is_gone_says_nothing_new(box):
    box(*ONE)
    box(*MIXED)
    _age(box, state_hours=3, last_alert_hours=2)
    assert box(*ONE) == ''                               # the leftover was already mailed


def test_ops1826_invisible_client_storm_and_unreadable_list_still_mail(box):
    box(*ONE)
    _age(box, state_hours=30, last_alert_hours=1)
    assert box(*ONE) == ''
    # an invisible client: more external sockets (4) than subscriptions the API lists (3)
    invisible = box(ONE[0], [IP + ':57833'] + ['198.51.100.%d:50000' % n for n in (77, 78, 79)])
    assert 'INVISIBLE clients: 1' in invisible
    unreadable = box(None, ONE[1], code='500', body='<html>unavailable</html>')
    assert unreadable.startswith('SUBJECT TAK client list unreadable on ')


def test_ops1826_leftover_that_loses_its_socket_proof_stays_a_known_leftover(box):
    # Same flip as ops #1148: on some checks nothing in ss matches a channel-holding row, so the
    # leftover flag drops out. The entry was mailed already, so it stays quiet.
    box(*ONE)
    _age(box, state_hours=5, last_alert_hours=2)
    assert box(ONE[0], ['172.18.0.1:40000']) == ''       # nothing matches: no socket proof
    assert box(ONE[0], ['172.18.0.1:40000']) == ''
    _age(box, state_hours=26, last_alert_hours=25)
    assert box(*ONE) == ''


def test_ops1826_an_entry_with_an_open_socket_is_not_a_leftover_and_mails(box):
    box(*ONE)
    _age(box, state_hours=5, last_alert_hours=2)
    # tls:412 now has an open socket again: a real connection with no channel
    mail = box(ONE[0], [IP + ':57833', IP + ':57834'])
    assert 'LEFTOVER' not in mail and 'Subscriptions with no channel (__ANON__): 1' in mail


def test_ops1826_healthy_check_keeps_the_entry_ops1999(box):
    # ops #1999: one clean read must not make a mailed entry news again (test8 mailed it over and over).
    # The entry is forgotten by TAK restart or a day unseen (the two tests below), not by a clean check.
    assert 'tls:412' in box(*ONE)
    assert box(*HEALTHY) == ''
    assert (box.state / 'session.leftovers_seen').read_text().split()[0] == 'tls:412'
    assert not (box.state / 'session.state').exists()    # the back-off clock still starts over
    assert box(*ONE) == ''                               # the same entry is not news again


def test_ops1826_tak_restart_forgets_the_entry(box):
    # TAK numbers its entries again after a restart: an old "tls:412" is another device then.
    assert 'tls:412' in box(*ONE)
    seen = box.state / 'session.leftovers_seen'
    old = int(time.time()) - 400000                      # first seen before TAK last started (about 100000 s ago)
    seen.write_text('tls:412 %d %d\n' % (old, int(time.time())))
    _age(box, state_hours=5, last_alert_hours=2)
    assert 'tls:412' in box(*ONE)


def test_ops1826_an_entry_not_seen_for_a_day_is_forgotten(box):
    assert 'tls:412' in box(*ONE)
    seen = box.state / 'session.leftovers_seen'
    stale = int(time.time()) - 90000
    seen.write_text('tls:412 %d %d\n' % (stale, stale))
    _age(box, state_hours=5, last_alert_hours=2)
    assert 'tls:412' in box(*ONE)


def test_ops1826_box_updated_mid_episode_gets_at_most_one_more_mail(box):
    # A box already in its hourly rhythm (state files from the old script, no seen file) is updated.
    now = int(time.time())
    (box.state / 'session.state').parent.mkdir(exist_ok=True)
    (box.state / 'session.state').write_text('api_broken=0 invisible=0 groupless=1 leftover=1 storm_uid=0 storm_ip=0')
    _age(box, state_hours=6, last_alert_hours=2)
    assert 'tls:412' in box(*ONE)
    _age(box, state_hours=6, last_alert_hours=2)
    assert box(*ONE) == ''


def test_ops1826_only_the_state_files_in_the_state_dir_are_written(box):
    box(*ONE)
    names = sorted(p.name for p in box.state.iterdir())
    assert 'session.leftovers_seen' in names
    assert not any(n.endswith('.new') for n in names)
    assert (box.state / 'session.leftovers_seen').read_text().split()[0] == 'tls:412'
