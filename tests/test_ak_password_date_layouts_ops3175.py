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
"""A changed password must reach the sign-in cache flush on Authentik 2026.8 AND 2026.11 (ops #3175).

ops #1185: the console flushes the LDAP outpost's bind cache when a user's password changes. It
learns of the change from _ak_user_credential_snapshot, which read
authentik_core_user.password_change_date. Authentik 2026.11 moved that date to the password
device table (authentik_stages_password_passworddevice, one row per user_id; upstream
authentik/stages/password/models.py PasswordDevice) and leaves the user column empty. On 2026.11.1
the watch never saw a change, the flush never ran and the OLD password kept signing in
(fi-20270102-075847: old password accepted 240 s after the change).

These tests run the REAL function, loaded from app.py with tests/app_ns.py, against a REAL Postgres (a scratch cluster
built with initdb) that holds each layout:
  old      2026.8.x  password_change_date is a column of authentik_core_user, no device table
  new      2026.11.x device table holds the date, the user column exists and is empty
  dropped  later     device table holds the date, the user column is gone
"""

import json
import os
import pathlib
import shlex
import shutil
import subprocess
import tempfile
import types

import pytest

import app_ns

REPO = pathlib.Path(__file__).resolve().parent.parent


def _pg_bin():
    """The directory that holds initdb, pg_ctl and psql, or None."""
    found = shutil.which('initdb')
    if found:
        return os.path.dirname(found)
    for pattern in ('/usr/lib/postgresql/*/bin', '/opt/homebrew/opt/postgresql@*/bin', '/usr/local/opt/postgresql@*/bin'):
        for d in sorted(pathlib.Path('/').glob(pattern.lstrip('/')), reverse=True):
            if (d / 'initdb').exists() and (d / 'psql').exists():
                return str(d)
    return None


PG_BIN = _pg_bin()

LAYOUTS = ('old', 'new', 'dropped')

_USER_COLUMN = {True: ', password_change_date timestamptz', False: ''}


def _new_layout(user_column):
    return f"""
        CREATE TABLE authentik_core_user (id serial PRIMARY KEY, username text, is_active bool{_USER_COLUMN[user_column]});
        CREATE TABLE authentik_stages_password_passworddevice (
            id serial PRIMARY KEY, user_id int UNIQUE REFERENCES authentik_core_user (id),
            password text, password_change_date timestamptz DEFAULT now());
        INSERT INTO authentik_core_user (username, is_active) VALUES
          ('alice', true), ('bob', true), ('off', false), ('nodevice', true);
        INSERT INTO authentik_stages_password_passworddevice (user_id, password, password_change_date) VALUES
          (1, 'x', '2026-12-01 10:00:00.123456+00'), (2, 'x', '2026-12-03 04:05:06+00'),
          (3, 'x', '2026-12-02 01:02:03+00');
    """


SCHEMA = {
    'old': """
        CREATE TABLE authentik_core_user (id serial PRIMARY KEY, username text, is_active bool,
                                          password_change_date timestamptz);
        INSERT INTO authentik_core_user (username, is_active, password_change_date) VALUES
          ('alice', true, '2026-12-01 10:00:00+00'), ('bob', true, NULL), ('off', false, '2026-12-02 01:02:03+00');
    """,
    'new': _new_layout(True),          # 2026.11.1: the user column is still there, and empty
    'dropped': _new_layout(False),     # a later Authentik that drops it
}


class Cluster:
    def __init__(self, sockdir, datadir):
        self.sockdir, self.datadir = sockdir, datadir

    def psql(self, db, *args, stdin=None):
        env = dict(os.environ, PGHOST=self.sockdir, PGPORT='54327', PGUSER='authentik')
        r = subprocess.run([os.path.join(PG_BIN, 'psql'), '-d', db, '-v', 'ON_ERROR_STOP=1', *args],
                           input=stdin, capture_output=True, text=True, env=env, timeout=60)
        return r


@pytest.fixture(scope='module')
def cluster():
    if PG_BIN is None:
        if os.environ.get('CI'):
            pytest.fail('CI has no Postgres (initdb): this proof cannot run')
        pytest.skip('no local Postgres (initdb) to run the real query against')
    sockdir = tempfile.mkdtemp(prefix='pg3175', dir='/tmp')      # unix socket paths are short-limited
    datadir = os.path.join(sockdir, 'data')
    env = dict(os.environ)
    subprocess.run([os.path.join(PG_BIN, 'initdb'), '-D', datadir, '-U', 'authentik', '-A', 'trust'],
                   check=True, capture_output=True, env=env, timeout=120)
    subprocess.run([os.path.join(PG_BIN, 'pg_ctl'), '-D', datadir, '-w', '-l', os.path.join(sockdir, 'pg.log'),
                    '-o', f"-p 54327 -k {sockdir} -c listen_addresses=''", 'start'],
                   check=True, capture_output=True, env=env, timeout=120)
    c = Cluster(sockdir, datadir)
    try:
        for layout in LAYOUTS:
            assert c.psql('postgres', '-c', f'CREATE DATABASE {layout}').returncode == 0
            r = c.psql(layout, '-q', stdin=SCHEMA[layout])
            assert r.returncode == 0, r.stderr
        yield c
    finally:
        subprocess.run([os.path.join(PG_BIN, 'pg_ctl'), '-D', datadir, '-m', 'immediate', 'stop'],
                       capture_output=True, env=env, timeout=60)
        shutil.rmtree(sockdir, ignore_errors=True)


def snapshot_fn(cluster, layout, calls=None):
    """_ak_user_credential_snapshot as it is in app.py; `docker exec authentik-postgresql-1 psql ...`
    runs the same psql arguments against the scratch database of this layout."""
    def run(cmd, **kw):
        if calls is not None:
            calls.append(list(cmd))
        assert cmd[:4] == ['docker', 'exec', 'authentik-postgresql-1', 'psql'], cmd
        r = cluster.psql(layout, *cmd[4 + 4:])       # drop: docker exec NAME psql -U authentik -d authentik
        return types.SimpleNamespace(returncode=r.returncode, stdout=r.stdout, stderr=r.stderr)
    ns = app_ns.load(
        '_ak_user_credential_snapshot',
        subprocess=types.SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired,
                                         DEVNULL=subprocess.DEVNULL),
        json=json, shlex=shlex,
        _sudo_wrap=lambda c: list(c),
        _broker_env_for=lambda t: {},
        _remote_authentik_cfg=lambda: None,
        _module_run_root=None)
    return ns['_ak_user_credential_snapshot']


def changed_users_fn():
    return app_ns.load('_ak_ldap_cache_changed_users', json=json, shlex=shlex)['_ak_ldap_cache_changed_users']


def set_password_date(cluster, layout, user, when):
    """What Authentik does when a password is set: the date moves, on the table its version uses."""
    if layout == 'old':
        sql = f"UPDATE authentik_core_user SET password_change_date = '{when}' WHERE username = '{user}';"
    else:
        sql = ("INSERT INTO authentik_stages_password_passworddevice (user_id, password, password_change_date) "
               f"SELECT id, 'x', '{when}' FROM authentik_core_user WHERE username = '{user}' "
               "ON CONFLICT (user_id) DO UPDATE SET password_change_date = EXCLUDED.password_change_date;")
    r = cluster.psql(layout, '-c', sql)
    assert r.returncode == 0, r.stderr


# ---- the proof: a password change shows up, on every layout ----------------------------------

@pytest.mark.parametrize('layout', LAYOUTS)
def test_a_changed_password_is_seen_and_queues_a_flush(cluster, layout):
    snap = snapshot_fn(cluster, layout)
    before = snap()
    assert before is not None and set(before) >= {'alice', 'bob', 'off'}
    set_password_date(cluster, layout, 'alice', '2027-01-02 08:41:11+00')
    after = snap()
    assert after['alice'] != before['alice']                 # the date moved: the watch can see it
    assert changed_users_fn()(before, after) == {'alice'}    # and exactly that user is flushed
    assert after['bob'] == before['bob']                     # nobody else changed


@pytest.mark.parametrize('layout', LAYOUTS)
def test_the_active_flag_is_still_read(cluster, layout):
    got = snapshot_fn(cluster, layout)()
    assert got['alice'][0] is True and got['off'][0] is False


@pytest.mark.parametrize('layout', ('new', 'dropped'))
def test_first_password_of_a_user_with_no_device_row_is_seen(cluster, layout):
    snap = snapshot_fn(cluster, layout)
    before = snap()
    assert before['nodevice'] == (True, 'None')              # no password set yet: no date
    set_password_date(cluster, layout, 'nodevice', '2027-01-02 09:00:00+00')
    after = snap()
    assert after['nodevice'][1] != 'None'
    assert changed_users_fn()(before, after) == {'nodevice'}


def test_the_new_layout_date_is_the_device_date_not_the_empty_user_column(cluster):
    got = snapshot_fn(cluster, 'new')()
    assert got['bob'][1].startswith('2026-12-0')             # bob's user column is empty; his device has a date
    assert 'None' not in got['bob'][1]


@pytest.mark.parametrize('layout', LAYOUTS)
def test_one_read_per_tick_on_every_layout(cluster, layout):
    calls = []
    assert snapshot_fn(cluster, layout, calls)() is not None
    assert len(calls) == 1                                   # no probe, no retry: the watch runs every 15 s


# ---- no database needed: the query text ------------------------------------------------------

def test_the_query_reads_the_password_device_table_and_reaches_the_user_column_only_through_json():
    sent = []

    def run(cmd, **kw):
        sent.append(list(cmd))
        return types.SimpleNamespace(returncode=0, stdout='{}\n', stderr='')
    ns = app_ns.load(
        '_ak_user_credential_snapshot',
        subprocess=types.SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired, DEVNULL=subprocess.DEVNULL),
        json=json, shlex=shlex, _sudo_wrap=lambda c: list(c), _broker_env_for=lambda t: {},
        _remote_authentik_cfg=lambda: None, _module_run_root=None)
    assert ns['_ak_user_credential_snapshot']() == {}
    [argv] = sent
    sql = argv[-1]
    assert argv[-2] == '-c'
    assert 'authentik_stages_password_passworddevice' in sql
    assert "to_jsonb(u)->>'password_change_date'" in sql     # a dropped user column is not a query error
    assert 'u.password_change_date' not in sql
