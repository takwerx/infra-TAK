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
"""Guard Dog: one leftover entry must not mail again and again (ops #1999).

test8, Dec 6 to Dec 9: one TAK entry (tls:2191, a 5.9.0-RC1 device, no channel, silent for days, no open
connection) mailed "client visibility alert" about every 15 to 60 minutes, switching between a mail
that said "leftover" and a mail that did not, each with "Same state for: 0 min". Nobody was connected on it.

Two holes let the same entry come back as news (the ops #1826 once-only memory had them):
  1. A single healthy-looking check erased the memory of every entry already mailed.
  2. An entry can only be called a leftover when a live client that holds channels proves the socket
     match works. A box with nobody connected can never prove it, so a stale entry (silent for days)
     was mailed as a "real" client with no channel, hourly for a day and then daily.

The REAL tak-session-watch.sh runs in the same sandbox as the ops #1826 tests.
"""

import time

from test_session_watch_leftover_once_ops1826 import (  # noqa: F401  (box is a pytest fixture)
    ADMIN, HEALTHY, IP, LEAKED, LIVE, ONE, REAL_NOCHAN, _age, box)

NO_PROOF = ['172.18.0.1:40000']          # nothing in ss matches a channel-holding row: no socket proof
IDLE = ([ADMIN], [])                      # nobody connected at all (test8 at night)
DAY_MS = 24 * 3600 * 1000

# the test8 entry: named, no channel, no open socket, silent for days
STALE = dict(LEAKED, subscriptionUid='tls:2191', clientUid='64ddff9c', takClient='TAKX-CIV',
             takVersion='5.9.0-RC1', lastReportDiffMilliseconds=5452 * 60000)
SHORT = dict(LEAKED, subscriptionUid='tls:700', clientUid='ANDROID-z', lastReportDiffMilliseconds=40 * 60000)


def test_ops1999_one_clean_check_does_not_make_a_mailed_leftover_news_again(box):
    mail = box(*ONE)
    assert 'TAK entries: tls:412' in mail
    # one check in a row reads clean (a ghost row the API lists badly for a moment)
    assert box(*HEALTHY, ticks=1) == ''
    _age(box, state_hours=3, last_alert_hours=2)
    # the same entry is back and nothing proves the socket match this time: still the entry we mailed
    assert box(ONE[0], NO_PROOF) == '', 'the same entry was mailed again after a clean check'
    assert box.log().count('| ALERT |') == 1


def test_ops1999_flapping_proof_mails_the_entry_once_in_total(box):
    box(*ONE)
    mails = 0
    for step in range(6):                   # proof present, proof gone, one clean read, repeated
        _age(box, state_hours=2, last_alert_hours=2)
        mails += bool(box(*ONE, ticks=3)) + bool(box(ONE[0], NO_PROOF, ticks=3))
        box(*HEALTHY, ticks=1)
    assert mails == 0, 'a mailed leftover came back %d times' % mails


def test_ops1999_stale_entry_with_no_live_client_is_a_leftover_not_a_real_client(box):
    # Nobody is connected, so no socket proof can exist. An entry silent for days with no open socket
    # is a leftover all the same, and is mailed once.
    mail = box([ADMIN, STALE], [])
    assert 'TAK entries: tls:2191' in mail and 'LEFTOVERS' in mail
    assert 'This is the only report for these entries.' in mail
    for state_h, last_h in ((3, 1.5), (26, 25), (80, 30)):
        _age(box, state_hours=state_h, last_alert_hours=last_h)
        assert box([ADMIN, STALE], []) == '', (state_h, last_h)
    assert box.log().count('| ALERT |') == 1


def test_ops1999_stale_entry_alone_never_hides_a_real_client_without_a_channel(box):
    box([ADMIN, STALE], [])
    _age(box, state_hours=30, last_alert_hours=0.5)
    mail = box([ADMIN, STALE, REAL_NOCHAN], ['198.51.100.9:40000'])
    assert 'Subscriptions with no channel (__ANON__): 2' in mail
    assert 'For the other __ANON__ subscriptions' in mail


def test_ops1999_entry_silent_less_than_a_day_without_proof_is_still_a_real_client(box):
    # Fail safe towards alerting: no proof and not silent for long is not called a leftover.
    mail = box([ADMIN, SHORT], [])
    assert 'LEFTOVERS' not in mail and 'Subscriptions with no channel (__ANON__): 1' in mail


def test_ops1999_stale_entry_with_an_open_socket_is_not_a_leftover(box):
    mail = box([ADMIN, STALE], [IP + ':57834'])
    assert 'LEFTOVERS' not in mail and 'Subscriptions with no channel (__ANON__): 1' in mail
