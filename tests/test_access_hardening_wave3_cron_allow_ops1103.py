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
"""ops #1103 wave 3, PR 1: /etc/cron.allow and /etc/at.allow (Hardened posture only, control W9_access).

CIS and STIG want `cron.allow` and `at.allow`. The lead's rule: a customer's own crontab must keep
running, so the list is root, takwerx and every user that has a crontab or an `at` job when the
Hardened step runs. A user made later is refused. These tests use the wave 2 FakeBox (a temp folder
for /etc, faked sshd and visudo) and a fake account table.
"""

import os
import pathlib
import stat
import types

import pytest

from test_access_hardening_wave2_ops1103 import (B, FakeBox, Console, GOOD_STATUS, apply)  # noqa: F401


@pytest.fixture
def box(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch)
    users = {'alice': 2001, 'bob': 2002, 'carol': 2003}

    def getpwnam(n):
        if n in users or n in ('root', 'takwerx'):
            return types.SimpleNamespace(pw_name=n)
        raise KeyError(n)

    # every spool file in the test is owned by the test user, who is "carol" here
    monkeypatch.setattr(B, 'pwd', types.SimpleNamespace(
        getpwnam=getpwnam, getpwuid=lambda uid: types.SimpleNamespace(pw_name='carol')))
    return b


def names(path):
    return [ln for ln in open(path).read().splitlines() if ln and not ln.startswith('#')]


def spool(box, kind, name):
    pathlib.Path(box.p('spool/' + kind + '/' + name)).write_text('x\n')


def test_apply_makes_both_files_with_root_takwerx_and_every_crontab_user(box):
    spool(box, 'crontabs', 'alice')
    spool(box, 'crontabs', 'bob')
    r = apply()
    assert r['ok']
    got = names(box.p('cron.allow'))
    assert got[:2] == ['root', 'takwerx'] and {'alice', 'bob'} <= set(got)
    assert names(box.p('at.allow')) == got               # one list for both tools
    assert box.mode('cron.allow') == 0o640 and box.mode('at.allow') == 0o640


def test_a_user_with_a_crontab_is_never_locked_out_and_a_new_user_is_refused(box):
    spool(box, 'crontabs', 'alice')
    apply()
    got = names(box.p('cron.allow'))
    assert 'alice' in got and 'mallory' not in got


def test_an_at_job_owner_is_listed_and_a_hidden_file_a_link_and_a_ghost_are_not(box):
    spool(box, 'atjobs', 'a0001201836f1a2')             # a job file is named by id: the owner counts
    spool(box, 'atjobs', '.SEQ')
    spool(box, 'crontabs', 'ghost')                     # a crontab file with no account behind it
    os.symlink(box.p('crontab'), box.p('spool/crontabs/bob'))
    apply()
    got = names(box.p('cron.allow'))
    assert 'carol' in got and 'ghost' not in got and 'bob' not in got


def test_the_list_is_made_once_and_never_changed_after(box):
    spool(box, 'crontabs', 'alice')
    apply()
    first = open(box.p('cron.allow')).read()
    open(box.p('cron.allow'), 'a').write('dave\n')       # the operator adds a name by hand
    spool(box, 'crontabs', 'bob')                        # a new crontab after the step
    apply()
    assert open(box.p('cron.allow')).read() == first + 'dave\n'


def test_a_file_the_operator_made_is_left_alone_and_never_removed(box):
    open(box.p('cron.allow'), 'w').write('operator\n')
    r = apply()
    assert r['ok'] and open(box.p('cron.allow')).read() == 'operator\n'
    assert any('cron.allow was already there' in n for n in r['notes'])
    assert os.path.exists(box.p('at.allow'))             # the other file is still ours
    B._do_access_harden({'action': 'revert'})
    assert open(box.p('cron.allow')).read() == 'operator\n'
    assert not os.path.exists(box.p('at.allow'))


def test_a_file_the_operator_removed_stays_removed(box):
    apply()
    os.unlink(box.p('cron.allow'))
    r = apply()
    assert not os.path.exists(box.p('cron.allow')) and r['allow'][box.p('cron.allow')]['removed']
    assert any('removed by the operator' in n for n in r['notes'])


def test_a_symlink_at_the_path_is_not_written_through_or_removed(box):
    os.symlink(box.p('crontab'), box.p('cron.allow'))
    r = apply()
    assert r['ok'] and os.path.islink(box.p('cron.allow'))
    assert open(box.p('crontab')).read() == 'SHELL=/bin/sh\n'
    B._do_access_harden({'action': 'revert'})
    assert os.path.islink(box.p('cron.allow'))


def test_revert_removes_our_files_and_a_file_changed_into_something_else_stays(box):
    apply()
    open(box.p('at.allow'), 'w').write('operator rewrote it\n')    # the mark is gone: no longer ours
    r = B._do_access_harden({'action': 'revert'})
    assert r['ok'] and not os.path.exists(box.p('cron.allow'))
    assert open(box.p('at.allow')).read() == 'operator rewrote it\n'


def test_a_failed_step_takes_the_allow_files_back_too(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, reload_ok=False)
    r = apply()
    assert not r['ok']
    assert not os.path.exists(box.p('cron.allow')) and not os.path.exists(box.p('at.allow'))


def test_the_group_is_set_so_the_setgid_tools_can_read_the_file(box, monkeypatch):
    seen = []
    monkeypatch.setattr(B.os, 'chown', lambda path, uid, gid: seen.append((os.path.basename(path), uid, gid)))
    monkeypatch.setattr(B, '_access_allow_group', lambda path: (4242, 0o640))
    apply()
    assert ('cron.allow', -1, 4242) in seen and ('at.allow', -1, 4242) in seen   # group only


def test_group_choice_on_debian_and_on_rhel(monkeypatch):
    groups = {'crontab': 105, 'daemon': 1}
    monkeypatch.setattr(B, 'grp', types.SimpleNamespace(
        getgrnam=lambda n: types.SimpleNamespace(gr_gid=groups[n]) if n in groups else (_ for _ in ()).throw(KeyError(n))))
    assert B._access_allow_group(B.ACCESS_CRON_ALLOW) == (105, 0o640)     # crontab runs set-group-id
    assert B._access_allow_group(B.ACCESS_AT_ALLOW) == (1, 0o640)
    groups.clear()                                                       # RHEL: no `crontab` group
    assert B._access_allow_group(B.ACCESS_CRON_ALLOW) == (0, 0o600)


def test_the_generic_write_path_cannot_touch_the_two_files():
    for path in ('/etc/cron.allow', '/etc/at.allow'):
        with pytest.raises(B.Denied):
            B._path_allowed(path)


def test_a_state_file_cannot_name_any_other_file_for_the_revert(box):
    B._access_state_save({'allow_made': ['/etc/passwd', B.ACCESS_CRON_ALLOW]})
    assert B._access_state_load()['allow_made'] == [B.ACCESS_CRON_ALLOW]


def test_status_reports_both_files(box):
    r = apply()
    for p in (box.p('cron.allow'), box.p('at.allow')):
        assert r['allow'][p]['present'] and r['allow'][p]['ours'] and r['allow'][p]['mode'] == '0o640'


# ── the console side ─────────────────────────────────────────────────────────

ALLOW_OK = {'/etc/cron.allow': {'present': True, 'ours': True, 'mode': '0o640'},
            '/etc/at.allow': {'present': True, 'ours': True, 'mode': '0o640'}}


def _verify(**patch):
    c = Console(dict(GOOD_STATUS, **patch))
    return c.ns()['_ac_verify']({'applied': {'W9_access': {'notes': []}}})


def test_verify_wants_both_files_when_the_broker_reports_them():
    assert _verify(allow=ALLOW_OK)[0] is True
    gone = dict(ALLOW_OK, **{'/etc/at.allow': {'present': False, 'ours': False, 'mode': None}})
    ok, why = _verify(allow=gone)
    assert ok is False and '/etc/at.allow missing' in why


def test_verify_accepts_an_operator_file_and_a_file_the_operator_removed():
    theirs = dict(ALLOW_OK, **{'/etc/cron.allow': {'present': True, 'ours': False, 'mode': '0o600'}})
    assert _verify(allow=theirs)[0] is True
    removed = dict(ALLOW_OK, **{'/etc/cron.allow': {'present': False, 'ours': False, 'mode': None, 'removed': True}})
    assert _verify(allow=removed)[0] is True


def test_verify_does_not_fail_on_an_older_broker_that_reports_no_allow_key():
    assert _verify()[0] is True
