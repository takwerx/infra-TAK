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
"""Provision Database creates PostGIS on a self-hosted external database too
(infra-TAK #865, contributor PR by @javexed; ops #1610).

TAK Server 5.8 no longer creates PostGIS in its own migrations. Provision Database used
to create it only when the host name looked like Azure or AWS RDS, so on a self-hosted
PostgreSQL SchemaManager died at V7 (`function addgeometrycolumn does not exist`) and the
deploy aborted with schema_version 0.

The real route function is cut out of app.py and run against a fake `psql` that behaves
like PostgreSQL does for CREATE EXTENSION (missing package, non-superuser admin, extension
already there). Azure and AWS RDS must behave exactly as before.
"""

import os
import pathlib
import re
import subprocess
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

SELF_HOSTED = '10.20.30.40'
SELF_HOSTED_DNS = 'pg01.lan.example.org'
RDS = 'tak.abc123.us-west-2.rds.amazonaws.com'
AZURE = 'tak-db.postgres.database.azure.com'


def _cut(name):
    return re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M).group(0)


def _const(name):
    return re.search(rf'^{name} = .*?(?=^\S)', APP, re.S | re.M).group(0)


class _FakePg:
    """Stands in for `psql` against one external PostgreSQL server.

    postgis_package: the server has the PostGIS package installed (CREATE EXTENSION can work)
    admin_super:     the admin user is a superuser (PostGIS is not a trusted extension)
    have:            extensions already present in the target database
    azure_allowed:   value of `show azure.extensions` (Azure only)
    """

    def __init__(self, postgis_package=True, admin_super=True, have=(), azure_allowed=None):
        self.postgis_package = postgis_package
        self.admin_super = admin_super
        self.have = set(have)
        self.azure_allowed = azure_allowed
        self.sql = []          # every statement the console sent, in order

    def run(self, argv, **kw):
        if argv[:1] == ['which']:
            return subprocess.CompletedProcess(argv, 0, stdout='/usr/bin/psql\n', stderr='')
        assert argv[0] == 'psql', argv
        sql = kw.get('input') or argv[argv.index('-c') + 1]
        user = argv[argv.index('-U') + 1]
        self.sql.append(sql)
        s = sql.strip()
        up = s.upper()
        if up.startswith('CREATE EXTENSION IF NOT EXISTS'):
            ext = s.rstrip(';').split()[-1]
            if ext in self.have:
                return self._ok('NOTICE:  extension "%s" already exists, skipping' % ext)
            if ext == 'postgis' and not self.postgis_package:
                return self._err('ERROR:  extension "postgis" is not available\n'
                                 'DETAIL:  Could not open extension control file '
                                 '"/usr/share/postgresql/18/extension/postgis.control": '
                                 'No such file or directory.')
            if ext == 'postgis' and not self.admin_super:
                return self._err('ERROR:  permission denied to create extension "postgis"\n'
                                 'HINT:  Must be superuser to create this extension.')
            self.have.add(ext)
            return self._ok('CREATE EXTENSION')
        if up.startswith('SHOW AZURE.EXTENSIONS'):
            if self.azure_allowed is None:
                return self._err('ERROR:  unrecognized configuration parameter "azure.extensions"')
            return self._ok(self.azure_allowed)
        if up.startswith('SELECT 1 FROM PG_DATABASE'):
            return self._ok('1')      # database cot already exists
        if up.startswith('SELECT 1 FROM PG_ROLES'):
            return self._ok('1')      # martiuser already exists
        return self._ok('OK')

    @staticmethod
    def _ok(out):
        return subprocess.CompletedProcess([], 0, stdout=out, stderr='')

    @staticmethod
    def _err(err):
        return subprocess.CompletedProcess([], 1, stdout='', stderr=err)

    def ext_calls(self):
        return [q for q in self.sql if 'CREATE EXTENSION' in q.upper()]


def _call(pg, host, admin_user='postgres', monkeypatch=None):
    """Run the real takserver_external_db_provision() as the console would."""
    body = {'db_host': host, 'db_port': 5432, 'db_name': 'cot', 'app_user': 'martiuser',
            'app_pass': 'S3cret-pass', 'admin_user': admin_user, 'admin_pass': 'adminpw'}
    ns = {
        'os': os, 're': re,
        'subprocess': types.SimpleNamespace(run=pg.run, CompletedProcess=subprocess.CompletedProcess,
                                            TimeoutExpired=subprocess.TimeoutExpired),
        'request': types.SimpleNamespace(get_json=lambda: dict(body)),
        'jsonify': lambda d: d,
        'load_settings': lambda: {},
        '_get_tak_deployment_config': lambda s: {'external_db': {}},
        '_normalize_tak_deployment_config': lambda c: c,
        '_deep_merge_dict': lambda a, b: a,
        '_distro_family': lambda: 'debian',
        '_pkg_install': lambda *a, **k: (True, ''),
    }
    exec(_const('_PG_IDENT_RE'), ns)
    exec(_const('_AZURE_EXTENSIONS_RECOMMENDED'), ns)
    exec(_const('_AZURE_EXTENSIONS_REQUIRED'), ns)
    exec(_cut('_azure_extensions_missing'), ns)
    exec(_cut('_azure_extensions_portal_hint'), ns)
    exec(_cut('_safe_migration_db_host'), ns)
    exec(_cut('takserver_external_db_provision'), ns)
    res = ns['takserver_external_db_provision']()
    status = 200
    if isinstance(res, tuple):
        res, status = res
    return res, status


# ── The bug (#865): self-hosted PostgreSQL ──────────────────────────────────────

@pytest.mark.parametrize('host', [SELF_HOSTED, SELF_HOSTED_DNS, 'localhost'])
def test_self_hosted_database_gets_postgis(host):
    pg = _FakePg()
    res, status = _call(pg, host)
    assert status == 200 and res['success'] is True, res
    assert 'postgis' in pg.have, 'PostGIS was never created: TAK 5.8 dies at schema V7'
    assert pg.ext_calls()[0] == 'CREATE EXTENSION IF NOT EXISTS postgis;'
    assert 'pgcrypto' in pg.have


def test_extension_is_created_in_the_target_database_before_the_schema_grants():
    pg = _FakePg()
    _call(pg, SELF_HOSTED)
    first_ext = next(i for i, q in enumerate(pg.sql) if 'CREATE EXTENSION' in q.upper())
    first_schema = next(i for i, q in enumerate(pg.sql) if 'GRANT ALL ON SCHEMA' in q.upper())
    assert first_ext < first_schema


def test_self_hosted_log_does_not_say_azure_or_rds():
    res, _ = _call(_FakePg(), SELF_HOSTED)
    text = '\n'.join(res['log'])
    assert 'PostgreSQL: creating the extensions TAK needs' in text
    assert 'Azure' not in text and 'RDS' not in text


def test_self_hosted_never_runs_the_azure_or_rds_steps():
    pg = _FakePg(azure_allowed=None)
    _call(pg, SELF_HOSTED)
    joined = '\n'.join(pg.sql).lower()
    assert 'azure' not in joined
    assert 'rds_superuser' not in joined


# ── Self-hosted states a customer can be in ─────────────────────────────────────

def test_self_hosted_without_the_postgis_package_stops_with_a_clear_message():
    pg = _FakePg(postgis_package=False)
    res, status = _call(pg, SELF_HOSTED)
    assert status == 400 and res['success'] is False
    err = res['error']
    assert 'postgresql-18-postgis-3' in err and 'postgis36_18' in err
    assert 'superuser' in err
    assert 'postgis.control' in err            # what the server really said is kept
    assert 'Azure' not in err and 'whitelisted' not in err.lower()
    # stops BEFORE the app user gets schema grants: nothing to deploy against
    assert not any('GRANT ALL ON SCHEMA' in q.upper() for q in pg.sql)


def test_self_hosted_admin_that_is_not_a_superuser_stops_with_a_clear_message():
    res, status = _call(_FakePg(admin_super=False), SELF_HOSTED, admin_user='tak_admin')
    assert status == 400
    assert 'permission denied' in res['error'] and 'superuser' in res['error']


def test_self_hosted_postgis_already_created_by_hand_passes_for_a_non_superuser_admin():
    pg = _FakePg(admin_super=False, have={'postgis', 'pgcrypto'})
    res, status = _call(pg, SELF_HOSTED, admin_user='tak_admin')
    assert status == 200 and res['success'] is True, res


def test_self_hosted_running_provision_twice_is_harmless():
    pg = _FakePg()
    assert _call(pg, SELF_HOSTED)[1] == 200
    assert _call(pg, SELF_HOSTED)[1] == 200
    assert pg.have == {'postgis', 'pgcrypto'}


def test_self_hosted_missing_pgcrypto_is_only_a_warning():
    pg = _FakePg()
    orig = pg.run

    def run(argv, **kw):
        if 'pgcrypto' in (kw.get('input') or ' '.join(argv)):
            return pg._err('ERROR:  extension "pgcrypto" is not available')
        return orig(argv, **kw)
    pg.run = run
    res, status = _call(pg, SELF_HOSTED)
    assert status == 200 and res['success'] is True
    assert any('pgcrypto' in line and 'Not available' in line for line in res['log'])


# ── Azure and AWS RDS behave exactly as before ──────────────────────────────────

def test_rds_still_gets_rds_superuser_and_postgis():
    pg = _FakePg()
    res, status = _call(pg, RDS)
    assert status == 200 and res['success'] is True
    assert 'GRANT rds_superuser TO martiuser;' in pg.sql
    assert 'postgis' in pg.have
    assert not any('azure' in q.lower() for q in pg.sql)
    assert any('AWS RDS: creating the extensions TAK needs' in line for line in res['log'])


def test_rds_failure_keeps_its_own_message():
    res, status = _call(_FakePg(postgis_package=False), RDS)
    assert status == 400
    assert 'Confirm the instance offers PostGIS for this engine version' in res['error']
    assert 'superuser' not in res['error'].split('Reported:')[0]


def test_azure_still_checks_the_allow_list():
    allowed = 'FUZZYSTRMATCH,POSTGIS,POSTGIS_TOPOLOGY,ADDRESS_STANDARDIZER,PGCRYPTO'
    pg = _FakePg(azure_allowed=allowed)
    res, status = _call(pg, AZURE)
    assert status == 200 and res['success'] is True
    assert 'GRANT azure_pg_admin TO martiuser;' in pg.sql
    assert 'show azure.extensions;' in pg.sql


def test_azure_missing_allow_list_entry_still_blocks():
    pg = _FakePg(azure_allowed='POSTGIS,PGCRYPTO')
    res, status = _call(pg, AZURE)
    assert status == 400
    assert res['missing_extensions'] == ['FUZZYSTRMATCH', 'POSTGIS_TOPOLOGY']


def test_azure_postgis_failure_keeps_the_portal_instructions():
    res, status = _call(_FakePg(postgis_package=False), AZURE)
    assert status == 400
    assert 'azure.extensions' in res['error'] and 'Azure Portal' in res['error']
