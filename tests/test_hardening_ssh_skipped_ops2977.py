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
"""ops #2977 (lead, Dec 31): when the broker leaves sshd alone, the page must say so.

Failed apply B: `sshd -t` already fails before our change. The broker does not touch sshd, answers
ok, and puts the reason in `notes` with `skipped: ['ssh']`. The console used to say "hardened" (and
"not applicable on this host" in the check, because a non-empty list is true). Now it shows the
broker's note. The broker side of this contract is tested in test_access_hardening_wave2_ops1103.
"""

import pathlib

import pytest

from test_access_hardening_wave2_ops1103 import Console, GOOD_STATUS

REPO = pathlib.Path(__file__).resolve().parent.parent
NOTE = 'sshd -t fails before the change, so sshd was not changed: /etc/ssh/sshd_config line 9: Bad option'
BROKEN = dict(GOOD_STATUS, skipped=['ssh'], notes=[NOTE], ssh={'dropin_present': False, 'files_ok': True})


def test_apply_does_not_log_hardened_for_sshd_and_keeps_the_note():
    c = Console(BROKEN)
    h, logs = {}, []
    assert c.ns()['_ac_apply'](h, logs.append) is True
    assert h['applied']['W9_access']['skipped'] == ['ssh']
    assert 'sshd was NOT changed' in logs[0] and NOTE in logs[0]
    assert 'sshd, sudo and cron hardened' not in logs[0]


def test_the_check_shows_the_broker_note_and_does_not_say_hardened():
    c = Console(BROKEN)
    h = {}
    c.ns()['_ac_apply'](h, lambda m: None)
    ok, why = Console(BROKEN).ns()['_ac_verify'](h)
    assert ok is False
    assert why.startswith('sshd was not changed: ') and 'sshd -t fails before the change' in why
    assert 'hardened' not in why and 'not applicable' not in why


def test_a_box_with_no_sshd_to_change_is_not_a_fault_but_is_not_called_hardened_either():
    note = 'no root-owned sshd: sshd not changed'
    st = dict(GOOD_STATUS, skipped=['ssh'], notes=[note])
    h = {'applied': {'W9_access': {'notes': [note], 'skipped': ['ssh']}}}
    ok, why = Console(st).ns()['_ac_verify'](h)
    assert ok is True and note in why and 'sshd, sudo and cron hardened' not in why


def test_a_normal_apply_is_still_called_hardened():
    c = Console(dict(GOOD_STATUS, notes=[]))
    h, logs = {}, []
    assert c.ns()['_ac_apply'](h, logs.append) is True
    assert 'skipped' not in h['applied']['W9_access'] and logs[0].startswith('W9: sshd, sudo and cron hardened')
    assert Console(GOOD_STATUS).ns()['_ac_verify'](h) == (True, 'sshd, sudo and cron hardened')


def test_a_whole_op_skip_is_still_not_applicable():
    ok, why = Console({'ok': True}, platform='darwin').ns()['_ac_verify']({'applied': {'W9_access': {'notes': []}}})
    assert ok is True and why == 'not applicable on this host'


def test_the_apply_answer_carries_the_warning_and_the_page_shows_it():
    app = (REPO / 'app.py').read_text(encoding='utf-8')
    page = (REPO / 'templates' / 'hardening.html').read_text(encoding='utf-8')
    assert "'warnings': [x[:300] for x in warnings]" in app
    assert 'd.warnings' in page and "' — but '" in page


def test_the_page_text_follow_ups_are_there():
    page = (REPO / 'templates' / 'hardening.html').read_text(encoding='utf-8')
    assert 'lock an administrator account that uses a password for 15 minutes' in page
    assert page.count('open a second terminal') >= 2
    assert 'without any Match block' in page and 'Match block that changes the key file is not seen' in page
