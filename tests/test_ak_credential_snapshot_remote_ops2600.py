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
"""Authentik on a SECOND server: the sign-in cache flush must read it there (ops #2600).

ops #1185 flushes the LDAP outpost's bind cache when a password changes or a user is switched
on or off. It learns about the change from _ak_user_credential_snapshot, which ran `docker exec
authentik-postgresql-1` on the console's own box. With Authentik on a second server that
container is not there: the read failed every tick and a changed password kept working until the
cache expired. The flush then confirms its steps in the outpost's log (_ak_ldap_binders_built,
`docker logs authentik-ldap-1`): that read was local-only too, so the flush would have stopped at
"the outpost didn't apply bind_mode direct". The offboarding watch uses the same snapshot.

Second part (ops #2600, item 2): the directory watch's "LDAP answers" check waited for
AnonymousUser, which LDAP never lists, so the first change after install always ran the full
30 s and logged "LDAP didn't show it". Box fi-20261225-024625 then showed the other cause of the same
line: at install the first change lands while the outpost container is recreated, so LDAP cannot be
read at all. The line now says "LDAP was not answering" for that, and keeps "didn't show it" for an
outpost that answers without the user.

The functions are cut out of app.py and run against a fake console box (no Authentik container)
and a fake Authentik host (the containers).
"""

import ast
import json
import pathlib
import shlex
import subprocess
import types

from test_enroll_race_outpost_refresh import base, watch

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(APP)


def _src(name):
    return next(ast.get_source_segment(APP, n) for n in _TREE.body
                if isinstance(n, ast.FunctionDef) and n.name == name)


REMOTE_CFG = {'target_mode': 'remote', 'deployed': True,
              'remote': {'host': '10.9.9.9', 'ssh_user': 'ubuntu'}}
BINDER = '{"level":"info","msg":"initialized direct binder","timestamp":"2026-12-24T18:00:00Z"}'


class Box:
    """The two machines. `db` is Authentik's database: user -> (is_active, password_change_date)."""

    def __init__(self, remote=True, ssh_ok=True, db=None, log=''):
        self.remote = remote
        self.ssh_ok = ssh_ok
        self.db = dict(db or {'e-1fire': (True, '2026-12-01 10:00:00+00'), 'webadmin': (True, 'None')})
        self.log = log                   # what the LDAP outpost container logged
        self.local_calls = []            # what ran on the console's own box
        self.remote_calls = []           # (cfg, command text) of what went over SSH

    def _query_result(self):
        return json.dumps({u: [a, d] for u, (a, d) in self.db.items()})

    def local_run(self, cmd, **kw):
        self.local_calls.append(list(cmd))
        if self.remote:
            return types.SimpleNamespace(returncode=1, stdout='', stderr='Error: No such container')
        if cmd[1] == 'logs':
            return types.SimpleNamespace(returncode=0, stdout='', stderr=self.log)   # docker logs: stderr
        return types.SimpleNamespace(returncode=0, stdout=self._query_result() + '\n', stderr='')

    def module_run_root(self, cfg, cmd, timeout=120, log_fn=None):
        self.remote_calls.append((cfg, cmd))
        if not self.ssh_ok:
            return False, 'SSH command timed out after 15 seconds'
        argv = shlex.split(cmd.removesuffix(' 2>&1'))       # what the remote shell makes of the text
        if argv[:3] == ['docker', 'logs', '--since']:
            assert cmd.endswith(' 2>&1')                    # the outpost logs to stderr
            return True, self.log
        assert argv[:4] == ['docker', 'exec', 'authentik-postgresql-1', 'psql'], argv
        return True, self._query_result()


def _ns(box):
    return {
        'subprocess': types.SimpleNamespace(run=box.local_run, TimeoutExpired=subprocess.TimeoutExpired,
                                            DEVNULL=subprocess.DEVNULL),
        'json': json,
        'shlex': shlex,
        '_sudo_wrap': lambda c: list(c),
        '_broker_env_for': lambda t: {},
        '_remote_authentik_cfg': lambda: REMOTE_CFG if box.remote else None,
        '_module_run_root': box.module_run_root,
    }


def fn(box, name):
    ns = _ns(box)
    exec(compile(_src(name), f'app.py:{name}', 'exec'), ns)
    return ns[name]


def snapshot_fn(box):
    return fn(box, '_ak_user_credential_snapshot')


EXPECT = {'e-1fire': (True, '2026-12-01 10:00:00+00'), 'webadmin': (True, 'None')}


# ---- item 1: the credential snapshot ------------------------------------------------------

def test_remote_authentik_credentials_are_read_on_the_authentik_host():
    box = Box(remote=True)
    assert snapshot_fn(box)() == EXPECT
    assert box.local_calls == []                     # nothing asked of the console's own docker
    [(cfg, cmd)] = box.remote_calls
    assert cfg is REMOTE_CFG


def test_the_remote_credential_command_is_quoted_so_the_sql_stays_one_argument():
    box = Box(remote=True)
    snapshot_fn(box)()
    [(_, cmd)] = box.remote_calls
    argv = shlex.split(cmd)
    assert argv[4:9] == ['-U', 'authentik', '-d', 'authentik', '-tA'] and argv[9] == '-c'
    # ops #3175: the date is read from the password device table (2026.11) or the user column (2026.8)
    assert len(argv) == 11 and 'authentik_stages_password_passworddevice' in argv[10] and 'password_change_date' in argv[10]
    assert argv[10].rstrip().endswith(';') and argv[10].count(';') == 1


def test_a_shell_banner_before_the_json_does_not_break_the_credential_read():
    box = Box(remote=True)
    real = box.module_run_root
    box.module_run_root = lambda cfg, cmd, **kw: (True, 'Welcome to Ubuntu\n' + real(cfg, cmd)[1])
    assert snapshot_fn(box)() == EXPECT


def test_local_authentik_credentials_still_come_from_the_local_container():
    box = Box(remote=False)
    assert snapshot_fn(box)() == EXPECT
    assert box.remote_calls == []                    # no SSH on a one-box layout
    [argv] = box.local_calls
    assert argv[:4] == ['docker', 'exec', 'authentik-postgresql-1', 'psql']


def test_unreachable_authentik_host_gives_none_for_credentials():
    box = Box(remote=True, ssh_ok=False)
    assert snapshot_fn(box)() is None
    assert box.local_calls == []


def test_a_broken_ssh_helper_gives_none_for_credentials():
    box = Box(remote=True)

    def boom(*a, **k):
        raise OSError('ssh vanished')
    box.module_run_root = boom
    assert snapshot_fn(box)() is None


def test_garbage_from_the_host_gives_none_for_credentials():
    box = Box(remote=True)
    box.module_run_root = lambda cfg, cmd, **kw: (True, 'not json')
    assert snapshot_fn(box)() is None
    box.module_run_root = lambda cfg, cmd, **kw: (True, '[1, 2]')
    assert snapshot_fn(box)() is None


def test_empty_directory_is_an_empty_dict_not_none_for_credentials():
    box = Box(remote=True)
    box.module_run_root = lambda cfg, cmd, **kw: (True, '')
    assert snapshot_fn(box)() == {}


def test_a_changed_password_on_the_second_server_is_seen_as_a_change():
    """The real change function on two reads: the password date moved on the Authentik host."""
    box = Box(remote=True)
    read = snapshot_fn(box)
    old = read()
    box.db['e-1fire'] = (True, '2026-12-24 18:00:00+00')
    ns = {}
    exec(compile(_src('_ak_ldap_cache_changed_users'), 'app.py:x', 'exec'), ns)
    assert ns['_ak_ldap_cache_changed_users'](old, read()) == {'e-1fire'}


# ---- item 1: the outpost log read the flush waits on --------------------------------------

def test_remote_outpost_log_is_read_on_the_authentik_host_and_counted():
    box = Box(remote=True, log=BINDER + '\nsome other line\n' + BINDER + '\n')
    assert fn(box, '_ak_ldap_binders_built')(1_800_000_000) == 2
    assert box.local_calls == []
    [(cfg, cmd)] = box.remote_calls
    assert cfg is REMOTE_CFG
    assert shlex.split(cmd) == ['docker', 'logs', '--since', '1800000000', 'authentik-ldap-1', '2>&1']


def test_unreachable_authentik_host_gives_none_for_the_outpost_log():
    box = Box(remote=True, ssh_ok=False)
    assert fn(box, '_ak_ldap_binders_built')(1_800_000_000) is None


def test_local_outpost_log_still_comes_from_the_local_container():
    box = Box(remote=False, log=BINDER + '\n')
    assert fn(box, '_ak_ldap_binders_built')(1_800_000_000) == 1
    assert box.remote_calls == []
    [argv] = box.local_calls
    assert argv == ['docker', 'logs', '--since', '1800000000', 'authentik-ldap-1']


def test_the_whole_flush_confirms_on_a_split_layout():
    """_ak_flush_ldap_bind_cache with the real log reader: bind_mode direct, two outpost log
    lines, cached again, two more. On the base the log read never sees a line on the console
    box, so the flush gives up at 'didn't apply bind_mode direct'."""
    box = Box(remote=True)
    saves, plog, now = [], [], [1_800_000_000.0]

    class Resp:
        status = 200

        def __init__(self, body=b'{}'):
            self._b = body

        def read(self):
            return self._b

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def api(url, method='GET', headers=None, data=None, max_retries=3, timeout=15):
        if method == 'PATCH':
            saves.append(json.loads(data)['bind_mode'])
            box.log += BINDER + '\n'          # the outpost applies it and logs the new binder
            return Resp()
        if '/providers/ldap/' in url:
            return Resp(json.dumps({'results': [{'pk': 7, 'bind_mode': 'cached'}]}).encode())
        return Resp()

    def sleep(s):
        now[0] += s
    ns = _ns(box)
    ns.update({
        'time': types.SimpleNamespace(time=lambda: now[0], sleep=sleep),
        'load_settings': lambda: {},
        'save_settings': lambda s: None,
        '_get_authentik_env_value': lambda s, k: 'tok',
        '_get_authentik_api_url': lambda s: 'http://10.9.9.9:9090',
        '_ak_api_call': api,
        '_AK_LDAP_CACHE_APPLY_WAIT_S': 30,
    })
    for name in ('_ak_ldap_binders_built', '_ak_ldap_set_bind_mode', '_ak_ldap_flush_state',
                 '_ak_flush_ldap_bind_cache'):
        exec(compile(_src(name), f'app.py:{name}', 'exec'), ns)
    assert ns['_ak_flush_ldap_bind_cache'](plog.append) is True, plog
    assert saves == ['direct', 'cached']
    assert box.local_calls == []


# ---- item 2: the directory watch does not wait for AnonymousUser ---------------------------

def _first_change_fake():
    """What the install showed: on the first change the watch sees the internal users appear.
    The outpost answers for every one of them except AnonymousUser."""
    fake = base()
    real_ldap = fake.ldap

    def ldap(pw, cns):
        return {c: g for c, g in real_ldap(pw, cns).items() if c != 'AnonymousUser'}
    fake.ldap = ldap
    return fake


def test_first_change_with_anonymous_user_is_confirmed_not_timed_out():
    fake = _first_change_fake()
    tick, _ = watch(fake)
    tick(0)
    for u in ('AnonymousUser', 'adm_ldapservice', 'akadmin'):
        fake.db[u] = set()
    did = tick()
    assert did['confirmed'], fake.log
    assert not any("didn't show it" in line for line in fake.log)
    assert any('LDAP answers in' in line for line in fake.log)


def test_anonymous_user_alone_changing_waits_for_nothing():
    fake = _first_change_fake()
    tick, _ = watch(fake)
    tick(0)
    fake.db['AnonymousUser'] = set()
    t0 = fake.t
    did = tick()
    assert did['refreshed'] == ['AnonymousUser'] and not did['confirmed']
    assert fake.t - t0 < 30 and not any("didn't show it" in line for line in fake.log)


def test_a_real_user_that_ldap_never_shows_still_times_out():
    """The skip is for AnonymousUser only: any other missing user is still a real problem."""
    fake = _first_change_fake()
    fake.ldap = lambda pw, cns: {}                   # the outpost never answers
    tick, _ = watch(fake)
    tick(0)
    fake.db['AnonymousUser'] = set()
    fake.db['ghost'] = {'FIRE1 OPS'}
    did = tick()
    assert not did['confirmed'] and any("didn't show it" in line for line in fake.log)


def test_an_outpost_that_is_still_starting_is_not_reported_as_a_stale_directory():
    """Box fi-20261225-024625 (install, outpost recreated 03:06:52, wait ran 03:06:44 to 03:07:14):
    LDAP could not be read once. The line must say so, not "LDAP didn't show it"."""
    fake = _first_change_fake()
    fake.ldap = lambda pw, cns: None                 # connection refused / bind fails: unreadable
    tick, _ = watch(fake)
    tick(0)
    for u in ('AnonymousUser', 'adm_ldapservice', 'akadmin'):
        fake.db[u] = set()
    did = tick()
    assert not did['confirmed']
    assert any('LDAP was not answering' in line and 'outpost still starting' in line for line in fake.log), fake.log
    assert not any("didn't show it" in line for line in fake.log)


def test_an_outpost_that_answers_late_still_confirms():
    """Unreadable at first, then up: the wait ends as soon as LDAP shows the user."""
    fake = _first_change_fake()
    real = fake.ldap
    calls = {'n': 0}

    def ldap(pw, cns):
        calls['n'] += 1
        return None if calls['n'] <= 3 else real(pw, cns)
    fake.ldap = ldap
    tick, _ = watch(fake)
    tick(0)
    fake.db['adm_ldapservice'] = set()
    did = tick()
    assert did['confirmed'] and any('LDAP answers in' in line for line in fake.log)
