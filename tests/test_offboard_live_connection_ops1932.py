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
"""A user who is removed from their last group, switched off or deleted in Authentik loses
their live TAK connection (ops #1932).

Verified on test12 (TAK 5.8-RELEASE105, Dec 7 2026) and modelled by the fake box below:
  - a connected client keeps its last group when the user loses the last one (40 s later still there);
  - a reconnect after the last group is gone gets no groups;
  - the LDAP outpost still lists a switched-off user WITH their groups, so a reconnect after a
    switch-off gets them back: ending the connection alone blocks nothing;
  - TAK's certadmin revoke (200) closed the live connection and refused the next connect, no restart.
"""

import types
import urllib

import pytest

from test_tak_ldap_recycle import _const, _src

T0 = 1_800_000_000.0
RELOAD_S = 6
API = 'https://127.0.0.1:8443/Marti/api'


class Box:
    def __init__(self, users):
        self.t = T0
        self.users = {u: {'active': True, 'groups': set(g)} for u, g in users.items()}   # Authentik
        self.copy = {u: set(d['groups']) for u, d in self.users.items()}                 # the outpost's copy
        self.reload_at = None
        self.certs = []                    # TAK's certificate list
        self.sessions = []                 # live connections
        self.calls = []                    # every Marti call: (method, path)
        self.log = []
        self.audits = []
        self.update = False
        self.db_up = True
        self.marti_fail = {}               # substring of a path -> error text
        self.portal = {'TAK_REVOKE_ON_DISABLE': 'true'}
        self.file_users = {'admin', 'cloudtak-svc-bootstrap'}
        self.ldap_pass = 'sa-pass'
        self.n = 0

    # ---- Authentik admin actions
    def _changed(self):
        self.reload_at = self.t + RELOAD_S

    def remove_group(self, u, g):
        self.users[u]['groups'].discard(g); self._changed()

    def add_group(self, u, g):
        self.users[u]['groups'].add(g); self._changed()

    def disable(self, u):
        self.users[u]['active'] = False; self._changed()

    def delete(self, u):
        del self.users[u]; self._changed()

    # ---- what the console reads
    def snapshot(self):
        if not self.db_up:
            return None
        return {u: frozenset(d['groups']) for u, d in self.users.items() if d['active']}

    def creds(self):
        if not self.db_up:
            return None
        return {u: (d['active'], 'pw') for u, d in self.users.items()}

    def ldap(self, pw, cns):
        if self.reload_at is not None and self.t >= self.reload_at:
            # the outpost lists a switched-off user with their groups (verified, test12)
            self.copy, self.reload_at = {u: set(d['groups']) for u, d in self.users.items()}, None
        want = {c.lower() for c in cns}
        return {c: sorted(g) for c, g in self.copy.items() if c.lower() in want}

    # ---- TAK
    def enroll(self, user, cid):
        self.certs.append({'id': cid, 'subjectDn': f'CN={user},OU=IT,O=FIRE', 'creatorDn': user, 'revocationDate': None})

    def revoked(self, user):
        return any(c['revocationDate'] for c in self.certs
                   if c['subjectDn'].split(',')[0] == f'CN={user}') and not any(
            not c['revocationDate'] for c in self.certs if c['subjectDn'].split(',')[0] == f'CN={user}')

    def connect(self, user, group_source=None):
        """A client connects with a certificate: TAK looks the user up once, in the outpost's copy."""
        self.ldap(None, [])
        if self.revoked(user):
            return None
        groups = set(self.copy.get(user, ()))
        if not groups:
            return None                    # no groups: TAK adds no subscription (verified, test12)
        self.n += 1
        s = {'uid': f'tls:{self.n}', 'cn': user, 'client': f'ANDROID-{user}', 'callsign': user.upper(),
             'username': user, 'unnamed': False, 'groups': groups}
        self.sessions.append(s)
        return s

    def live(self, user):
        return [s for s in self.sessions if s['cn'] == user and s['groups']]

    def get_sessions(self):
        return [dict(s) for s in self.sessions]

    def marti(self, url, timeout=12, method='GET', json_body=None):
        path = url[len(API):]
        self.calls.append((method, path))
        for needle, err in self.marti_fail.items():
            if needle in path:
                return None, err
        if method == 'GET' and path == '/certadmin/cert':
            return {'version': '3', 'type': 'TakCert', 'data': [dict(c) for c in self.certs]}, None
        if method == 'DELETE' and path.startswith('/certadmin/cert/revoke/'):
            ids = urllib.parse.unquote(path.rsplit('/', 1)[-1]).split(',')
            for c in self.certs:
                if str(c['id']) in ids:
                    c['revocationDate'] = 'now'
            gone = {c['subjectDn'].split(',')[0][3:] for c in self.certs if str(c['id']) in ids}
            self.sessions = [s for s in self.sessions if s['cn'] not in gone]     # TAK closes them
            return True, None
        if method == 'DELETE' and path.startswith('/subscriptions/delete/'):
            uid = urllib.parse.unquote(path.rsplit('/', 1)[-1])
            gone = [s for s in self.sessions if s['uid'] == uid]
            self.sessions = [s for s in self.sessions if s['uid'] != uid]
            for s in gone:                 # the client comes straight back
                self.connect(s['cn'])
            return True, None
        raise AssertionError(f'unexpected Marti call {method} {path}')

    def sleep(self, s):
        self.t += s

    def audit(self, event, detail='', force=False):
        self.audits.append((event, detail, force))


def rig(box):
    ns = {
        'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True)),
        'time': types.SimpleNamespace(time=lambda: box.t, sleep=box.sleep),
        'urllib': urllib,
        're': __import__('re'),
        '_console_update_in_progress': lambda: box.update,
        '_coreconfig_has_ldap': lambda: True,
        '_ak_user_credential_snapshot': box.creds,
        '_ldap_users_tak_groups': box.ldap,
        '_get_authentik_env_value': lambda s, k: box.ldap_pass,
        'load_settings': lambda: {},
        '_tak_file_users': lambda: set(box.file_users),
        '_tak_client_sessions': box.get_sessions,
        '_tak_admin_marti_req': box.marti,
        '_takportal_get_existing_settings': lambda: dict(box.portal),
        '_TAK_MARTI_API': API,
        '_subscription_num': lambda uid: int(''.join(ch for ch in uid if ch.isdigit()) or -1),
        'audit': box.audit,
        '_ak_dir_watch': {'snap': None},
        '_tak_offboard': {'prev': None, 'pending': {}},
    }
    for c in ('_TAK_OFFBOARD_WINDOW_S', '_TAK_OFFBOARD_MAX_TRIES', '_TAK_OFFBOARD_SETTLE_S', '_TAK_OFFBOARD_REVOKE_CHUNK'):
        ns[c] = _const(c)
    for f in ('_ak_log_names', '_tak_offboard_note', '_tak_portal_revokes_on_disable', '_tak_offboard_revoke_certs',
              '_tak_offboard_drop', '_tak_offboard_tick'):
        exec(compile(_src(f), f'app.py:{f}', 'exec'), ns)

    def step(dt=15):
        """What the console loop does each pass: the directory watch reads Authentik, then this watch runs."""
        box.t += dt
        snap = box.snapshot()
        if snap is not None:
            ns['_ak_dir_watch']['snap'] = snap
        return ns['_tak_offboard_tick'](box.log.append)

    def settle(n=4):
        out = []
        for _ in range(n):
            out += step()
        return out
    return step, settle, ns


def fleet():
    b = Box({'deputy': {'Fire'}, 'medic': {'EMS', 'Fire'}, 'deputy2': {'Fire'}, 'webadmin': set()})
    for i, u in enumerate(('deputy', 'medic', 'deputy2'), 10):
        b.enroll(u, i)
    return b


def up(b, *users):
    for u in users:
        assert b.connect(u), f'{u} should connect'
    return b


def revoke_calls(b):
    return [c for c in b.calls if c[1].startswith('/certadmin/cert/revoke/')]


def drop_calls(b):
    return [c for c in b.calls if c[1].startswith('/subscriptions/delete/')]


# ---- the three ways to offboard ---------------------------------------------------------------------

def test_last_group_removed_ends_the_live_connection_and_the_reconnect_gets_nothing():
    b = up(fleet(), 'deputy')
    step, settle, _ = rig(b)
    step()                                          # first read: the baseline
    b.remove_group('deputy', 'Fire')
    out = settle()
    assert out == [('deputy', 'nogroups', 0, 1)]
    assert b.live('deputy') == []                   # ended, and the reconnect was given no groups
    assert revoke_calls(b) == []                    # nothing permanent for a group change
    assert any('lost their last TAK group' in m and 'ended 1 live connection' in m for m in b.log)


def test_switched_off_user_loses_the_connection_and_their_certificate():
    b = up(fleet(), 'deputy')
    step, settle, _ = rig(b)
    step()
    b.disable('deputy')
    out = settle()
    assert out == [('deputy', 'disabled', 1, 0)]    # TAK closed it when the certificate was revoked
    assert b.live('deputy') == []
    assert b.connect('deputy') is None              # and the next connect is refused
    assert [c['revocationDate'] for c in b.certs if 'CN=deputy,' in c['subjectDn']] == ['now']
    assert any('is switched off in Authentik' in m and 'revoked 1 certificate' in m for m in b.log)
    assert b.audits and b.audits[0][0] == 'tak-offboard' and b.audits[0][2] is True


def test_switched_off_user_ended_connection_alone_would_let_them_straight_back():
    """The reason a switch-off revokes: the outpost lists a disabled user with groups (verified)."""
    b = up(fleet(), 'deputy')
    b.disable('deputy')
    b.ldap(None, [])
    b.t += RELOAD_S
    b.ldap(None, [])
    s = b.live('deputy')[0]
    b.marti(f'{API}/subscriptions/delete/{s["uid"]}', method='DELETE')
    assert b.live('deputy'), 'a reconnect after only a drop is accepted again: that is the bug being closed'


def test_deleted_user_loses_the_connection_once_ldap_no_longer_has_them():
    b = up(fleet(), 'deputy')
    step, settle, _ = rig(b)
    step()
    b.delete('deputy')
    out = settle()
    assert out == [('deputy', 'deleted', 0, 1)]
    assert b.live('deputy') == []
    assert revoke_calls(b) == []


# ---- timing and guards ---------------------------------------------------------------------------

def test_no_drop_until_ldap_shows_the_change_or_the_reconnect_would_get_the_old_groups_back():
    b = up(fleet(), 'deputy')
    step, _, _ = rig(b)
    step()
    b.remove_group('deputy', 'Fire')
    assert step(dt=2) == []                         # outpost still answers from its old copy
    assert drop_calls(b) == []
    assert len(b.live('deputy')) == 1
    assert step(dt=RELOAD_S) == [('deputy', 'nogroups', 0, 1)]


def test_one_group_of_two_removed_does_nothing():
    b = up(fleet(), 'medic')
    step, settle, _ = rig(b)
    step()
    b.remove_group('medic', 'EMS')
    assert settle() == []
    assert b.calls == [] and len(b.live('medic')) == 1


def test_first_read_after_a_console_start_is_not_a_change():
    b = up(fleet(), 'deputy')
    b.disable('deputy')                             # switched off before the console started
    step, settle, _ = rig(b)
    assert settle() == [] and b.calls == []


def test_a_failed_or_empty_directory_read_is_not_an_offboarding():
    b = up(fleet(), 'deputy', 'medic')
    step, settle, _ = rig(b)
    step()
    b.db_up = False
    assert settle(2) == []
    b.db_up = True
    b.users.clear()                                 # an empty directory cannot be real: Authentik has its own accounts
    assert settle(2) == []
    assert b.calls == []


def test_groups_that_come_back_before_the_watch_acts_cancel_it():
    b = up(fleet(), 'deputy')
    step, _, ns = rig(b)
    step()
    b.remove_group('deputy', 'Fire')
    step(dt=1)
    assert 'deputy' in ns['_tak_offboard']['pending']
    b.add_group('deputy', 'Fire')                   # an edit that ran in two steps
    assert step(dt=RELOAD_S + 1) == []
    assert b.calls == [] and 'deputy' not in ns['_tak_offboard']['pending']


def test_a_user_switched_off_and_on_again_before_the_watch_acts_loses_nothing():
    b = up(fleet(), 'deputy')
    step, _, _ = rig(b)
    step()
    b.disable('deputy')
    step(dt=1)
    b.users['deputy']['active'] = True              # back on: the fresh read says active, with groups
    assert step(dt=RELOAD_S + 1) == []
    assert revoke_calls(b) == [] and len(b.live('deputy')) == 1


def test_a_switch_off_is_revoked_only_after_it_has_stood_for_the_settle_time():
    b = up(fleet(), 'deputy')
    step, _, ns = rig(b)
    step()
    b.disable('deputy')
    for _ in range(3):                                           # seen at 10 s, then 10 s and 20 s old:
        assert step(dt=10) == [] and revoke_calls(b) == []       # could still be a slip of the mouse
    assert step(dt=15) == [('deputy', 'disabled', 1, 0)]         # 35 s old: stood long enough
    assert ns['_TAK_OFFBOARD_SETTLE_S'] >= 30


def test_tak_file_users_and_the_console_admin_are_never_touched():
    b = Box({'admin': {'Fire'}, 'cloudtak-svc-bootstrap': {'Fire'}, 'deputy': {'Fire'}})
    b.enroll('admin', 1); b.enroll('cloudtak-svc-bootstrap', 2)
    up(b, 'admin', 'cloudtak-svc-bootstrap')
    step, settle, _ = rig(b)
    step()
    b.disable('admin'); b.disable('cloudtak-svc-bootstrap')
    assert settle() == []
    assert b.calls == [] and len(b.live('admin')) == 1 and len(b.live('cloudtak-svc-bootstrap')) == 1


def test_only_the_offboarded_users_certificates_go():
    b = fleet()
    b.enroll('deputy2', 20)
    b.certs.append({'id': 30, 'subjectDn': 'CN=deputy-admin,OU=IT,O=FIRE', 'creatorDn': 'deputy', 'revocationDate': None})
    b.certs.append({'id': 31, 'subjectDn': 'CN=deputy,OU=IT,O=FIRE', 'creatorDn': 'deputy', 'revocationDate': 'earlier'})
    up(b, 'deputy', 'deputy2')
    step, settle, _ = rig(b)
    step()
    b.disable('deputy')
    settle()
    left = {c['id'] for c in b.certs if not c['revocationDate']}
    assert left == {11, 12, 20, 30}                 # medic, deputy2 (x2) and deputy-admin stay valid
    assert len(b.live('deputy2')) == 1
    assert [c for c in revoke_calls(b)] == [('DELETE', '/certadmin/cert/revoke/10')]   # the already revoked 31 is left alone


def test_many_certificates_are_revoked_in_chunks():
    b = Box({'deputy': {'Fire'}, 'other': {'Fire'}})
    for i in range(250):
        b.enroll('deputy', 100 + i)
    step, settle, _ = rig(b)
    step()
    b.disable('deputy')
    settle()
    assert len(revoke_calls(b)) == 3
    assert all(c['revocationDate'] for c in b.certs)


# ---- the operator's TAK Portal choice and the certificates we can't see ------------------------

def test_tak_portal_set_to_keep_certificates_of_a_disabled_user_is_respected():
    b = up(fleet(), 'deputy')
    b.portal['TAK_REVOKE_ON_DISABLE'] = 'false'
    step, settle, _ = rig(b)
    step()
    b.disable('deputy')
    out = settle()
    assert out == [('deputy', 'disabled', 0, 1)]
    assert revoke_calls(b) == [] and b.certs[0]['revocationDate'] is None
    assert any('TAK Portal is set to keep certificates' in m for m in b.log)


@pytest.mark.parametrize('value', ['false', 'False', ' FALSE ', '0', 'no', 'off'])
def test_every_off_spelling_of_the_portal_setting_means_keep(value):
    b = fleet()
    b.portal['TAK_REVOKE_ON_DISABLE'] = value
    _, _, ns = rig(b)
    assert ns['_tak_portal_revokes_on_disable']() is False


@pytest.mark.parametrize('settings', [{}, {'TAK_REVOKE_ON_DISABLE': 'true'}, {'TAK_REVOKE_ON_DISABLE': ''}, {'X': 1}])
def test_the_portal_setting_missing_or_true_means_revoke(settings):
    b = fleet()
    b.portal = settings
    _, _, ns = rig(b)
    assert ns['_tak_portal_revokes_on_disable']() is True


def test_unreadable_portal_settings_means_revoke():
    b = fleet()
    _, _, ns = rig(b)
    ns['_takportal_get_existing_settings'] = lambda: (_ for _ in ()).throw(RuntimeError('docker down'))
    assert ns['_tak_portal_revokes_on_disable']() is True


def test_a_disabled_user_with_no_certificate_in_taks_list_ends_once_and_says_what_it_could_not_do():
    b = Box({'handmade': {'Fire'}, 'akadmin': set()})                 # a makeCert.sh certificate is not in TAK's list (verified, test12)
    s = b.connect('handmade')
    step, settle, ns = rig(b)
    step()
    b.disable('handmade')
    out = settle(6)
    assert out == [('handmade', 'disabled', 0, 1)]
    assert len(drop_calls(b)) == 1                  # not dropped over and over
    assert ns['_tak_offboard']['pending'] == {}
    assert any('no TAK certificate of theirs to revoke' in m for m in b.log)


# ---- failures ------------------------------------------------------------------------------------

def test_a_failed_revoke_is_retried_and_does_not_end_the_connection_for_nothing():
    b = up(fleet(), 'deputy')
    b.marti_fail['/certadmin/cert/revoke/'] = 'http_500'
    step, settle, ns = rig(b)
    step()
    b.disable('deputy')
    assert step() == []                             # seen
    assert step(dt=31) == []                        # stood long enough, the revoke is refused
    assert drop_calls(b) == []
    assert 'deputy' in ns['_tak_offboard']['pending']
    del b.marti_fail['/certadmin/cert/revoke/']
    assert step() == [('deputy', 'disabled', 1, 0)]


def test_gives_up_after_four_failures_and_says_so():
    b = up(fleet(), 'deputy')
    b.marti_fail['/subscriptions/delete/'] = 'http_500'
    step, settle, ns = rig(b)
    step()
    b.remove_group('deputy', 'Fire')
    settle(8)
    assert len(drop_calls(b)) == 4
    assert ns['_tak_offboard']['pending'] == {}
    assert any('gave up after 4 tries' in m for m in b.log)


def test_unreadable_certificate_list_changes_nothing():
    b = up(fleet(), 'deputy')
    b.marti_fail['/certadmin/cert'] = 'curl_exit_28'
    step, settle, _ = rig(b)
    step()
    b.disable('deputy')
    assert step() == []
    assert len(b.live('deputy')) == 1 and drop_calls(b) == []


def test_ldap_unreadable_waits_and_marti_unreadable_waits():
    b = up(fleet(), 'deputy')
    step, _, ns = rig(b)
    step()
    b.remove_group('deputy', 'Fire')
    ns['_ldap_users_tak_groups'] = lambda pw, cns: None
    assert step(dt=RELOAD_S + 1) == [] and b.calls == []
    ns['_ldap_users_tak_groups'] = b.ldap
    ns['_tak_client_sessions'] = lambda: None
    assert step() == [] and b.calls == []
    ns['_tak_client_sessions'] = b.get_sessions
    assert step() == [('deputy', 'nogroups', 0, 1)]


def test_gives_up_after_the_window_when_ldap_never_catches_up():
    b = up(fleet(), 'deputy')
    step, _, ns = rig(b)
    step()
    b.remove_group('deputy', 'Fire')
    ns['_ldap_users_tak_groups'] = lambda pw, cns: {'deputy': ['Fire']}      # still shows the old group
    for _ in range(ns['_TAK_OFFBOARD_WINDOW_S'] // 15 + 2):
        step()
    assert drop_calls(b) == [] and ns['_tak_offboard']['pending'] == {}
    assert any('gave up on deputy' in m for m in b.log)


def test_nothing_during_a_console_update_and_nothing_without_tak_ldap():
    b = up(fleet(), 'deputy')
    step, _, ns = rig(b)
    step()
    b.disable('deputy')
    assert step() == []                             # seen
    b.update = True
    assert step(dt=31) == [] and b.calls == []
    b.update = False
    ns['_coreconfig_has_ldap'] = lambda: False
    assert step() == [] and b.calls == []
    ns['_coreconfig_has_ldap'] = lambda: True
    assert step() == [('deputy', 'disabled', 1, 0)]


def test_a_user_with_no_live_connection_and_no_groups_left_costs_one_read_and_nothing_else():
    b = fleet()
    step, settle, _ = rig(b)
    step()
    b.remove_group('deputy', 'Fire')
    assert settle() == []
    assert b.calls == []


def test_names_in_logs_cannot_forge_lines():
    b = Box({'dep\nuty': {'Fire'}, 'akadmin': set()})
    b.enroll('dep\nuty', 1)
    b.connect('dep\nuty')
    step, settle, _ = rig(b)
    step()
    b.disable('dep\nuty')
    settle()
    assert b.log and all('\n' not in m for m in b.log)


# ---- wired in -----------------------------------------------------------------------------------------

def test_the_directory_watch_loop_runs_the_offboarding_watch():
    import re
    from test_tak_ldap_recycle import APP
    loop = re.search(r'^def _ak_directory_watch_loop\(\):.*?(?=^def )', APP, re.S | re.M).group(0)
    assert '_tak_offboard_tick(log)' in loop
    assert loop.index('_ak_directory_watch_tick(log)') < loop.index('_tak_offboard_tick(log)')


def test_a_failure_in_the_offboarding_watch_does_not_stop_the_loop():
    import re
    from test_tak_ldap_recycle import APP
    loop = re.search(r'^def _ak_directory_watch_loop\(\):.*?(?=^def )', APP, re.S | re.M).group(0)
    i = loop.index('_tak_offboard_tick(log)')
    assert 'try:' in loop[max(0, i - 40):i] and 'except Exception' in loop[i:i + 200]
