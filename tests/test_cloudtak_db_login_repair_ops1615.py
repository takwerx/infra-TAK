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
"""The CloudTAK repair fixes a database that refuses the .env password (ops #1615).

Found in a fresh-install test (ops #1529, Tue Dec 1, 2026). A CloudTAK Deploy failed while it pulled
images, so the database container was never made. TAK Portal's Marketplace job then started the stack
with its own compose command, which skips infra-TAK's override. CloudTAK's own compose file gives the
database the password `docker`, so the database was made with that. .env kept the strong password.
The console's repair recreated the containers with the override, said "repaired automatically", and
the api restarted for ever: password authentication failed for user "docker". Postgres reads
POSTGRES_PASSWORD only when it first makes its data volume, so no recreate can change it.

The repair now asks the database whether it takes the .env password, and when it does not, sets the
role to it (the sync Deploy and Update already run) and restarts the api.

Same fake box as the ops #197 tests, plus a fake postgis that keeps the role password it was made with.
The shipped functions are cut out of app.py.
"""

import os
import pathlib
import sys
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_cloudtak_autorepair_ops197 import Box, PINNED_MEDIA, _iso  # noqa: E402

import types  # noqa: E402

STRONG = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6'
PG = 'pgcid1'
REFUSED = ('psql: error: connection to server at "172.20.0.3", port 5432 failed: FATAL:  '
           'password authentication failed for user "docker"\n')


class PgBox(Box):
    """The ops #197 box plus a postgis whose role password is whatever it was first made with."""

    def __init__(self, home):
        super().__init__(home)
        (self.ct / '.env').write_text(f'CLOUDTAK_Mode=docker-compose\nPOSTGRES_PASSWORD={STRONG}\n')
        self.db_pw = 'docker'          # what CloudTAK's own compose file gave the database
        self.pg_present = True
        self.pg_ready = True
        self.sync_ok = True
        self.refuse_text = REFUSED
        self.restarted = []
        self.api_status = None         # None: 'restarting' while the database refuses .env, else 'running'

    def env_pw(self):
        for ln in (self.ct / '.env').read_text().splitlines():
            if ln.startswith('POSTGRES_PASSWORD='):
                return ln.split('=', 1)[1]
        return ''

    def fixed_stack(self):
        """Labels as the console's own recreate leaves them (the override is loaded)."""
        files = f'{self.ct}/docker-compose.yml,{self.ct}/docker-compose.override.yml'
        self.labels = {n: files for n in self.labels}
        self.media_image, self.api_ca, self.hls, self.upload = PINNED_MEDIA, True, True, True

    def run(self, argv, **kw):
        argv = list(argv)
        if argv[:2] == ['docker', 'inspect'] and argv[2:3] == ['cloudtak-api-1'] and '.State.Status' in argv[-1]:
            self.calls.append((argv, kw.get('cwd')))
            st = self.api_status or ('restarting' if self.db_pw != self.env_pw() else 'running')
            return types.SimpleNamespace(stdout=f'{st} {_iso(self.api_started)}\n', stderr='', returncode=0)
        if argv[:5] == ['docker', 'ps', '-q', '-f', 'name=postgis']:
            self.calls.append((argv, kw.get('cwd')))
            return types.SimpleNamespace(stdout=f'{PG}\n' if self.pg_present else '', stderr='', returncode=0)
        if argv[:3] == ['docker', 'ps', '-a'] and 'name=cloudtak-' in argv:
            self.calls.append((argv, kw.get('cwd')))
            return types.SimpleNamespace(
                stdout='cloudtak-api-1\ncloudtak-events-1\ncloudtak-postgis-1\ncloudtak-media-1\n',
                stderr='', returncode=0)
        if argv[:2] == ['docker', 'restart']:
            self.calls.append((argv, kw.get('cwd')))
            self.restarted.append(argv[2])
            if argv[2] == 'cloudtak-api-1':
                self.api_started = time.time()
            return types.SimpleNamespace(stdout='', stderr='', returncode=0)
        if argv[:4] == ['docker', 'exec', '-i', PG] and argv[4:5] == ['sh']:
            # the network-path login: `IFS= read -r PGPASSWORD; ... [pg_isready ...;] psql -h <ip> ... SELECT 1`
            self.calls.append((argv, kw.get('cwd')))
            script = argv[-1]
            if 'pg_isready' in script and not self.pg_ready:
                return types.SimpleNamespace(stdout='', stderr='', returncode=3)
            if (kw.get('input') or '').strip() == self.db_pw:
                return types.SimpleNamespace(stdout='1\n', stderr='', returncode=0)
            return types.SimpleNamespace(stdout='', stderr=self.refuse_text, returncode=2)
        if argv[:3] == ['docker', 'exec', PG]:
            self.calls.append((argv, kw.get('cwd')))      # the sync's pg_isready
            return types.SimpleNamespace(stdout='', stderr='', returncode=0 if self.pg_ready else 1)
        if argv[:4] == ['docker', 'exec', '-i', PG] and argv[4:5] == ['psql']:
            self.calls.append((argv, kw.get('cwd')))      # ALTER USER ... over stdin
            sql = kw.get('input') or ''
            if self.sync_ok and sql.startswith("ALTER USER docker WITH PASSWORD '"):
                self.db_pw = sql.split("'")[1]
                return types.SimpleNamespace(stdout='ALTER ROLE\n', stderr='', returncode=0)
            return types.SimpleNamespace(stdout='', stderr='ERROR: cannot alter\n', returncode=1)
        return super().run(argv, **kw)

    def ns(self):
        ns = super().ns()
        ns['_CT_DB_LOGIN_WAIT_S'] = 0            # no real waiting in a test (ignored on a commit without it)
        ns['_cloudtak_sync_postgis_password'] = (ns.get('_cloudtak_sync_postgis_password')
                                                 or self._missing)
        return ns

    @staticmethod
    def _missing(*a, **k):
        raise AssertionError('this commit has no postgis password sync in the repair')

    def drift(self):
        old = os.environ.get('HOME')
        os.environ['HOME'] = str(self.home)
        try:
            if not hasattr(self, '_ns'):
                self._ns = self.ns()
            return self._ns['_cloudtak_drift'](str(self.ct))
        finally:
            os.environ['HOME'] = old

    def alters(self):
        return [c for c, _ in self.calls if c[:4] == ['docker', 'exec', '-i', PG] and c[4:5] == ['psql']]

    def order(self):
        """The calls that matter, in the order they ran."""
        out = []
        for c, _ in self.calls:
            if c[:3] == ['docker', 'compose', 'up']:
                out.append('UP')
            elif c[:4] == ['docker', 'exec', '-i', PG] and c[4:5] == ['psql']:
                out.append('ALTER')
            elif c[:2] == ['docker', 'restart']:
                out.append('RESTART ' + c[2])
            elif c in (['HEAL'], ['UPLOAD'], ['ETL']):
                out.append(c[0])
        return out


@pytest.fixture
def pg(tmp_path):
    return PgBox(tmp_path)


# ── the check ────────────────────────────────────────────────────────────────

def test_a_database_that_refuses_the_env_password_is_drift(pg):
    pg.fixed_stack()                                   # the override is loaded: only the password is wrong
    d = pg.drift()
    assert d['db_login'] is False
    assert d['kind'] == 'db'
    assert 'database refuses the password in .env' in pg._ns['_cloudtak_drift_summary'](d)


def test_a_database_that_takes_the_password_is_not_drift(pg):
    pg.fixed_stack()
    pg.db_pw = STRONG
    d = pg.drift()
    assert d['db_login'] is True and d['kind'] == ''


@pytest.mark.parametrize('what', ['no postgis', 'not ready', 'other error', 'no password', 'quote in password'])
def test_when_it_cannot_tell_it_is_not_drift(pg, what):
    pg.fixed_stack()
    if what == 'no postgis':
        pg.pg_present = False
    elif what == 'not ready':
        pg.pg_ready = False
    elif what == 'other error':
        pg.refuse_text = 'psql: error: connection to server failed: Connection refused\n'
    elif what == 'no password':
        (pg.ct / '.env').write_text('CLOUDTAK_Mode=docker-compose\n')
    elif what == 'quote in password':
        (pg.ct / '.env').write_text("POSTGRES_PASSWORD=ab'cd\n")
    d = pg.drift()
    assert d['db_login'] is None and d['kind'] == '', what


def test_the_password_never_goes_in_a_command_line(pg):
    pg.fixed_stack()
    pg.drift()
    pg.request()
    pg.finish()
    assert pg.calls
    for argv, _ in pg.calls:
        assert STRONG not in ' '.join(str(a) for a in argv), argv


# ── the incident: a Deploy that failed, then a TAK Portal job ────────────────

def test_a_takportal_job_that_made_the_database_with_docker_is_repaired(pg):
    # labels show no override (what the job leaves) AND the database holds `docker`
    assert pg.drift()['kind'] == 'recreate' and pg.drift()['db_login'] is False
    assert pg.request()['state'] == 'repairing'
    pg.finish()
    assert pg.db_pw == STRONG                          # the role takes the .env password
    assert pg.drift()['db_login'] is True
    assert pg.record()['last']['result'] == 'repaired'
    assert 'cloudtak-api-1' in pg.restarted            # the api drops its failed login
    assert pg.request()['state'] == 'ok'
    # the database is set BEFORE the heals: they need a working api
    o = pg.order()
    assert o.index('UP') < o.index('ALTER') < o.index('HEAL')
    assert o.index('ALTER') < o.index('UPLOAD')
    assert o.index('ALTER') < o.index('ETL')


def test_the_repair_log_says_the_database_was_set(pg):
    pg.request()
    pg.finish()
    line = pg.guard_log[0][1]
    assert 'database login' in line and 'password in .env' in line


def test_a_database_only_fault_is_repaired_without_a_recreate(pg):
    pg.fixed_stack()                                   # override is loaded; the api crash-loops on the password
    assert pg.drift()['kind'] == 'db'
    r = pg.request()
    assert r['state'] == 'repairing', r                # a restarting api is the fault, not a reason to wait
    pg.finish()
    assert pg.ups() == []                              # a recreate cannot change a database
    assert pg.db_pw == STRONG
    assert pg.restarted == ['cloudtak-api-1', 'cloudtak-events-1']
    o = pg.order()
    assert o.index('ALTER') < o.index('UPLOAD') and o.index('ALTER') < o.index('ETL')
    assert pg.record()['last']['result'] == 'repaired'
    assert pg.request()['state'] == 'ok'


def test_a_crash_looping_api_that_docker_shows_as_young_and_running_is_repaired(pg):
    # nuc, Dec 1: the api restarts about every 30 s, so docker says "running" with an age under the
    # 90 s settle time almost every time the repair looks. It waited for ever ("started 21s ago").
    pg.fixed_stack()
    pg.api_status = 'running'
    pg.api_started = time.time() - 21
    r = pg.request()
    assert r['state'] == 'repairing', r
    pg.finish()
    assert pg.db_pw == STRONG
    assert pg.record()['last']['result'] == 'repaired'


def test_a_compose_run_still_holds_the_repair_back_while_the_database_is_refusing(pg):
    # someone is working on the stack (a TAK Portal job): the repair must not fight it
    pg.fixed_stack()
    pg.procs.append('docker compose -f docker-compose.yml -f docker-compose.marketplace.yml up -d --force-recreate api')
    r = pg.request()
    assert r['state'] == 'waiting' and r.get('busy') is True, r
    assert pg.alters() == []


def test_a_restarting_api_with_a_good_database_still_waits(pg):
    # unchanged behaviour: an api that is restarting for another reason is not a database repair
    pg.fixed_stack()
    pg.db_pw = STRONG
    pg.api_status = 'restarting'
    pg.hls = False                                     # some drift so the request gets as far as the wait
    r = pg.request()
    assert r['state'] == 'waiting' and 'not running' in r['detail']


def test_a_sync_that_does_not_take_is_a_failed_repair(pg):
    pg.fixed_stack()
    pg.sync_ok = False
    assert pg.request()['state'] == 'repairing'
    pg.finish()
    last = pg.record()['last']
    assert last['result'] == 'failed' and 'database' in last['detail']
    assert pg.restarted == []                          # nothing restarted over a failed sync


def test_a_database_that_takes_the_password_is_never_touched(pg):
    pg.db_pw = STRONG                                  # only the override drift
    assert pg.request()['state'] == 'repairing'
    pg.finish()
    assert pg.alters() == [] and pg.restarted == []
    assert pg.record()['last']['result'] == 'repaired'


def test_a_postgis_that_is_not_ready_is_not_altered(pg):
    pg.pg_ready = False                                # cannot tell: the repair must not guess
    pg.request()
    pg.finish()
    assert pg.alters() == [] and pg.restarted == []


# ── what stays as it was ─────────────────────────────────────────────────────

def test_the_console_start_path_does_not_ask_for_the_database_heal():
    app = (pathlib.Path(__file__).resolve().parent.parent / 'app.py').read_text(encoding='utf-8')
    # Guard Dog's repair passes db_heal=True; the startup path has its own postgis sync (v10.1.4 WS10)
    assert 'db_heal=True' in app
    start = app.index('def _startup_harden_cloudtak_ports')
    assert 'db_heal' not in app[start:start + 12000]
