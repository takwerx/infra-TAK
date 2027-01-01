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
"""Authentik on a SECOND server: the enrollment-race watch must read its directory there (ops #2559).

A user scanned the enrollment QR about 30 s after TAK Portal created it and got no channels,
on 2 of 2 fresh enrollments on the split cells. ops #565 already fixes this where Authentik runs
on the console VM: the watch reads Authentik's database, saves the LDAP outpost when a user or a
tak_ group changed (the outpost reloads in seconds instead of its 5 minute cycle) and drops the
TAK connections that got no groups. But _ak_directory_snapshot ran `docker exec
authentik-postgresql-1` on the console's own box. With Authentik on a second server that
container is not there, the read failed every tick, the watch never saw a change and the outpost
kept its old copy for up to 5 minutes.

The function is cut out of app.py and run against a fake console box (no Authentik container)
and a fake Authentik host (the container and its database).
"""

import ast
import json
import pathlib
import shlex
import subprocess
import types

from test_enroll_race_outpost_refresh import Fake, base, watch

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(APP)


def _src(name):
    return next(ast.get_source_segment(APP, n) for n in _TREE.body
                if isinstance(n, ast.FunctionDef) and n.name == name)


REMOTE_CFG = {'target_mode': 'remote', 'deployed': True,
              'remote': {'host': '10.9.9.9', 'ssh_user': 'ubuntu'}}


class Box:
    """The two machines. `db` is Authentik's database: user -> set of tak_ groups (no prefix)."""

    def __init__(self, remote=True, ssh_ok=True, db=None):
        self.remote = remote
        self.ssh_ok = ssh_ok
        self.db = dict(db or {'e-1fire': {'FIRE1 OPS'}, 'webadmin': set()})
        self.local_calls = []         # what ran on the console's own box
        self.remote_calls = []        # (cfg, command text) of what went over SSH
        self.ldap_checks = 0

    def _query_result(self):
        return json.dumps({u: ['tak_' + g for g in sorted(gs)] for u, gs in self.db.items()})

    # the console's own box: Authentik's container is on the other server
    def local_run(self, cmd, **kw):
        self.local_calls.append(list(cmd))
        if self.remote:
            return types.SimpleNamespace(returncode=1, stdout='', stderr='Error: No such container: authentik-postgresql-1')
        return types.SimpleNamespace(returncode=0, stdout=self._query_result() + '\n', stderr='')

    # _module_run_root(cfg, cmd): the command text goes to a shell on the Authentik host
    def module_run_root(self, cfg, cmd, timeout=120, log_fn=None):
        self.remote_calls.append((cfg, cmd))
        if not self.ssh_ok:
            return False, 'SSH command timed out after 15 seconds'
        argv = shlex.split(cmd)       # what the remote shell makes of the text
        assert argv[:4] == ['docker', 'exec', 'authentik-postgresql-1', 'psql'], argv
        return True, self._query_result()


def snapshot_fn(box):
    ns = {
        'subprocess': types.SimpleNamespace(run=box.local_run, TimeoutExpired=subprocess.TimeoutExpired,
                                            DEVNULL=subprocess.DEVNULL),
        'json': json,
        'shlex': shlex,
        '_sudo_wrap': lambda c: list(c),
        '_broker_env_for': lambda t: {},
        '_remote_authentik_cfg': lambda: REMOTE_CFG if box.remote else None,
        '_module_run_root': box.module_run_root,
    }
    exec(compile(_src('_ak_directory_snapshot'), 'app.py:_ak_directory_snapshot', 'exec'), ns)
    return ns['_ak_directory_snapshot']


def test_remote_authentik_is_read_on_the_authentik_host():
    box = Box(remote=True)
    snap = snapshot_fn(box)()
    assert snap == {'e-1fire': frozenset({'FIRE1 OPS'}), 'webadmin': frozenset()}
    assert box.local_calls == []                     # nothing asked of the console's own docker
    [(cfg, cmd)] = box.remote_calls
    assert cfg is REMOTE_CFG                         # sent to the Authentik host, as the root wrapper's target


def test_the_remote_command_is_quoted_so_the_sql_stays_one_argument():
    box = Box(remote=True)
    snapshot_fn(box)()
    [(_, cmd)] = box.remote_calls
    argv = shlex.split(cmd)
    assert argv[4:9] == ['-U', 'authentik', '-d', 'authentik', '-tA'] and argv[9] == '-c'
    assert len(argv) == 11 and argv[10].startswith('SELECT coalesce(json_object_agg(username, groups)')
    assert "LIKE 'tak\\_%'" in argv[10]              # the backslash and the quotes arrive as written


def test_a_shell_banner_before_the_json_does_not_break_the_read():
    box = Box(remote=True)
    real = box.module_run_root
    box.module_run_root = lambda cfg, cmd, **kw: (True, 'Welcome to Ubuntu\n' + real(cfg, cmd)[1])
    assert snapshot_fn(box)() == {'e-1fire': frozenset({'FIRE1 OPS'}), 'webadmin': frozenset()}


def test_local_authentik_still_reads_the_local_container():
    box = Box(remote=False)
    snap = snapshot_fn(box)()
    assert snap == {'e-1fire': frozenset({'FIRE1 OPS'}), 'webadmin': frozenset()}
    assert box.remote_calls == []                    # no SSH on a one-box layout
    [argv] = box.local_calls
    assert argv[:4] == ['docker', 'exec', 'authentik-postgresql-1', 'psql']


def test_unreachable_authentik_host_gives_none_not_an_error():
    box = Box(remote=True, ssh_ok=False)
    assert snapshot_fn(box)() is None
    assert box.local_calls == []


def test_a_broken_ssh_helper_gives_none():
    box = Box(remote=True)

    def boom(*a, **k):
        raise OSError('ssh vanished')
    box.module_run_root = boom
    assert snapshot_fn(box)() is None


def test_garbage_from_the_host_gives_none():
    box = Box(remote=True)
    box.module_run_root = lambda cfg, cmd, **kw: (True, 'not json')
    assert snapshot_fn(box)() is None
    box.module_run_root = lambda cfg, cmd, **kw: (True, '[1, 2]')
    assert snapshot_fn(box)() is None


def test_empty_directory_is_an_empty_dict_not_none():
    box = Box(remote=True, db={})
    box.module_run_root = lambda cfg, cmd, **kw: (True, '')
    assert snapshot_fn(box)() == {}


def test_the_race_on_a_split_layout_new_user_gets_the_outpost_refreshed_and_the_channels():
    """The whole watch on the layout where it was seen: the new user shows up in the host's
    database, the watch sees it, saves the outpost, and the phone that connected too early
    is dropped and comes back with its groups. On the base the read fails every tick, so
    nothing is ever refreshed."""
    box = Box(remote=True)
    fake = base()
    fake.snapshot = lambda: snapshot_fn(box)()      # the real function, on the two-machine fake
    tick, _ = watch(fake)
    tick(0)
    box.db['testdev2fire'] = {'FIRE1 Main', 'FIRE1 OPS'}
    fake.db['testdev2fire'] = {'FIRE1 Main', 'FIRE1 OPS'}
    fake.connect('tls:80', 'ANDROID-6dc85d2378997ddd', 'testdev2fire')
    [s] = fake.subs
    assert s['unnamed'] and not s['groups']
    did = tick()
    assert did['refreshed'] == ['testdev2fire'] and did['confirmed']
    assert len(fake.patches) == 1
    [now] = fake.subs
    assert now['username'] == 'testdev2fire' and now['groups'] == {'FIRE1 Main', 'FIRE1 OPS'}
