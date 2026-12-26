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
"""ops #2348: the first Authentik sign-in to NetBird makes a plain "user" who sees no peers.

Field (throwaway Ubuntu 22.04, real browser): "Continue with Authentik" made a NetBird user with
role "user" (its Authentik email is not the owner email the deploy made); the Peers page was empty
until the role was set to admin by API. The NetBird app in Authentik is bound to `authentik Admins`,
so everybody who gets that far is an Authentik administrator.

_heal_netbird_sso_admins promotes such a user once. app.py cannot be imported in a test, so the two
functions are cut out of it and run against an in-memory NetBird API and Authentik API: the code
under test is the shipped text.
"""

import ast
import io
import json
import pathlib
import urllib.error
import urllib.parse
import urllib.request

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_FUNCS = {'_authentik_email_admin_verdict', '_heal_netbird_sso_admins'}


class _Resp(io.BytesIO):
    pass


class _World:
    """A NetBird management API (users) and an Authentik API (users), both in memory."""

    def __init__(self, nb_users, ak_users, pat='nbp_x'):
        self.nb_users = nb_users
        self.ak_users = ak_users
        self.settings = {'netbird_pat': pat}
        self.puts = []
        self.nb_down = False
        self.ak_down = False
        self.ak_calls = 0

    # NetBird
    def nb_request(self, path, method='GET', data=None, token=None, base=None, timeout=15):
        if self.nb_down:
            raise urllib.error.URLError('connection refused')
        assert token == self.settings.get('netbird_pat'), 'the owner PAT must be sent'
        if path == '/api/users' and method == 'GET':
            return _Resp(json.dumps(self.nb_users).encode())
        if path.startswith('/api/users/') and method == 'PUT':
            uid = urllib.parse.unquote(path.rsplit('/', 1)[1])
            body = json.loads(data.decode())
            self.puts.append((uid, body))
            for u in self.nb_users:
                if u['id'] == uid:
                    u['role'] = body['role']
            return _Resp(b'{}')
        raise AssertionError(f'unexpected NetBird call {method} {path}')

    # Authentik
    def urlopen(self, req, timeout=None):
        self.ak_calls += 1
        if self.ak_down:
            raise urllib.error.URLError('authentik down')
        url = req.full_url
        assert url.startswith('http://ak/api/v3/')
        path, _, qs = url[len('http://ak/api/v3/'):].partition('?')
        if path == 'core/users/':
            q = urllib.parse.parse_qs(qs)
            want = q['email'][0]
            res = [dict(u) for u in self.ak_users if (u.get('email') or '').lower() == want.lower()]
            for r in res:
                if 'groups_obj' in r and r.get('_nolist'):
                    r.pop('groups_obj')
            return _Resp(json.dumps({'results': res}).encode())
        if path.startswith('core/users/'):
            pk = int(path.split('/')[2])
            u = next(x for x in self.ak_users if x['pk'] == pk)
            return _Resp(json.dumps(u).encode())
        raise AssertionError(f'unexpected Authentik call {path}')


def _load(world):
    tree = ast.parse(APP)
    parts = [ast.get_source_segment(APP, n) for n in tree.body
             if isinstance(n, ast.FunctionDef) and n.name in _FUNCS]
    assert len(parts) == len(_FUNCS), 'the NetBird sign-in admin heal is missing from app.py'
    fake_urllib = type('U', (), {})()
    fake_urllib.request = type('R', (), {'Request': urllib.request.Request, 'urlopen': world.urlopen})()
    fake_urllib.parse = urllib.parse
    fake_urllib.error = urllib.error
    saved = []

    def load_settings():
        return json.loads(json.dumps(world.settings))

    def save_settings(s):
        world.settings = json.loads(json.dumps(s))
        saved.append(s)

    ns = {
        'json': json, 'urllib': fake_urllib,
        'load_settings': load_settings, 'save_settings': save_settings,
        '_netbird_mgmt_request': world.nb_request,
        '_sso_directory_ctx': lambda drop=False: ('http://ak', {}),
        'CONSOLE_SSO_ADMIN_GROUP': 'authentik Admins',
        'SSO_LOOKUP_TIMEOUT_SECONDS': 4,
    }
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    return ns['_heal_netbird_sso_admins'], ns['_authentik_email_admin_verdict'], saved


def _nb(uid, email, role='user', **kw):
    d = {'id': uid, 'email': email, 'name': email.split('@')[0], 'role': role,
         'auto_groups': [], 'is_blocked': False, 'is_service_user': False}
    d.update(kw)
    return d


def _ak(pk, email, groups=('authentik Admins',), active=True, superuser=False, **kw):
    d = {'pk': pk, 'username': email.split('@')[0], 'email': email, 'is_active': active,
         'is_superuser': superuser, 'groups_obj': [{'name': g} for g in groups]}
    d.update(kw)
    return d


OWNER = _nb('owner1', 'akadmin@box.example', role='owner')


def test_first_authentik_admin_sign_in_becomes_a_netbird_admin():
    """The field bug: role 'user' (empty Peers page) -> 'admin', owner untouched."""
    w = _World([OWNER, _nb('u1', 'admin@takwerx.local')], [_ak(1, 'admin@takwerx.local')])
    heal, _, _ = _load(w)
    logs = []
    assert heal(logs.append) == ['admin@takwerx.local']
    assert w.puts == [('u1', {'role': 'admin', 'auto_groups': [], 'is_blocked': False})]
    assert [u['role'] for u in w.nb_users] == ['owner', 'admin']
    assert w.settings['netbird_sso_admin_promoted'] == ['u1']
    assert any('admin@takwerx.local' in m for m in logs)


def test_auto_groups_are_kept_when_the_role_is_set():
    w = _World([OWNER, _nb('u1', 'a@x.io', auto_groups=['g-all'])], [_ak(1, 'a@x.io')])
    heal, _, _ = _load(w)
    heal()
    assert w.puts[0][1]['auto_groups'] == ['g-all']


def test_superuser_counts_even_outside_the_admin_group():
    w = _World([OWNER, _nb('u1', 'a@x.io')], [_ak(1, 'a@x.io', groups=(), superuser=True)])
    heal, _, _ = _load(w)
    assert heal() == ['a@x.io']


def test_email_match_ignores_case():
    w = _World([OWNER, _nb('u1', 'Admin@Takwerx.Local')], [_ak(1, 'admin@takwerx.local')])
    heal, _, _ = _load(w)
    assert heal() == ['Admin@Takwerx.Local']


def test_second_run_does_nothing():
    w = _World([OWNER, _nb('u1', 'a@x.io')], [_ak(1, 'a@x.io')])
    heal, _, _ = _load(w)
    assert heal() == ['a@x.io']
    assert heal() == []
    assert len(w.puts) == 1


def test_a_person_set_back_to_user_by_the_operator_stays_a_user():
    """Promote once per user id: the operator's later choice is not undone."""
    w = _World([OWNER, _nb('u1', 'a@x.io')], [_ak(1, 'a@x.io')])
    heal, _, _ = _load(w)
    heal()
    w.nb_users[1]['role'] = 'user'      # the operator demotes them
    assert heal() == []
    assert w.nb_users[1]['role'] == 'user'
    assert len(w.puts) == 1


def test_not_an_authentik_admin_is_never_promoted():
    w = _World([OWNER, _nb('u1', 'a@x.io'), _nb('u2', 'b@x.io'), _nb('u3', 'c@x.io'),
                _nb('u4', 'nobody@x.io')],
               [_ak(1, 'a@x.io', groups=('tak-users',)),
                _ak(2, 'b@x.io', active=False),
                _ak(3, 'c@x.io', groups=())])
    heal, _, _ = _load(w)
    assert heal() == []
    assert w.puts == []
    assert 'netbird_sso_admin_promoted' not in w.settings


def test_two_authentik_users_with_one_email_need_both_to_be_admins():
    w = _World([OWNER, _nb('u1', 'a@x.io')],
               [_ak(1, 'a@x.io'), _ak(2, 'a@x.io', groups=())])
    heal, _, _ = _load(w)
    assert heal() == []


def test_other_roles_blocked_and_service_users_are_left_alone():
    w = _World([OWNER,
                _nb('a1', 'a@x.io', role='admin'),
                _nb('a2', 'b@x.io', role='auditor'),
                _nb('a3', 'c@x.io', is_blocked=True),
                _nb('a4', 'd@x.io', is_service_user=True),
                _nb('a5', '')],
               [_ak(i, e) for i, e in enumerate(['a@x.io', 'b@x.io', 'c@x.io', 'd@x.io'], 1)])
    heal, _, _ = _load(w)
    assert heal() == []
    assert w.puts == []


def test_no_pat_netbird_down_or_authentik_down_change_nothing_and_do_not_raise():
    w = _World([OWNER, _nb('u1', 'a@x.io')], [_ak(1, 'a@x.io')], pat='')
    heal, _, _ = _load(w)
    assert heal() == []                                  # no PAT saved
    w.settings['netbird_pat'] = '__already_done__'
    assert heal() == []                                  # the deploy's placeholder is not a PAT
    w.settings['netbird_pat'] = 'nbp_x'
    w.nb_down = True
    assert heal() == []                                  # NetBird not answering
    w.nb_down = False
    w.ak_down = True
    assert heal() == []                                  # Authentik not answering: no "no" either
    assert w.puts == []
    assert 'netbird_sso_admin_promoted' not in w.settings
    w.ak_down = False
    assert heal() == ['a@x.io']                          # the next run still promotes


def test_failed_put_is_not_recorded_so_the_next_run_tries_again():
    w = _World([OWNER, _nb('u1', 'a@x.io')], [_ak(1, 'a@x.io')])
    heal, _, _ = _load(w)
    real = w.nb_request

    def flaky(path, method='GET', **k):
        if method == 'PUT':
            raise urllib.error.URLError('boom')
        return real(path, method=method, **k)

    heal.__globals__['_netbird_mgmt_request'] = flaky
    assert heal() == []
    assert 'netbird_sso_admin_promoted' not in w.settings
    heal.__globals__['_netbird_mgmt_request'] = real
    assert heal() == ['a@x.io']


def test_groups_are_read_from_the_user_record_when_the_list_has_none():
    w = _World([OWNER, _nb('u1', 'a@x.io')], [_ak(1, 'a@x.io', _nolist=True)])
    heal, _, _ = _load(w)
    assert heal() == ['a@x.io']


def test_no_authentik_context_is_no_answer_not_a_no():
    w = _World([OWNER, _nb('u1', 'a@x.io')], [_ak(1, 'a@x.io')])
    heal, verdict, _ = _load(w)
    heal.__globals__['_sso_directory_ctx'] = lambda drop=False: (None, None)
    assert verdict('a@x.io') == 'unknown'
    assert heal() == []


def test_it_runs_where_the_issue_needs_it():
    """Deploy end, Update, console boot and the watch all call it (a sign-in comes after Deploy)."""
    assert '_heal_netbird_sso_admins(plog)' in APP
    assert APP.count('_heal_netbird_sso_admins()') >= 1
    assert "name='netbird-sso-admin-promote'" in APP
    assert 'NETBIRD_SSO_PROMOTE_SECONDS' in APP
