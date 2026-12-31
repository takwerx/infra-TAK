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
"""ops #2958: Restore Snapshot on an External / Managed DB box restores the MANAGED database.

It used to prepare and restore the LOCAL PostgreSQL. Now: nothing local is touched, a box that
cannot restore is refused before anything changes, and the restore is one transaction.
"""

import html
import os
import shutil
import stat
import subprocess
import tempfile
import threading

from test_takserver_rollback_safety_ops1337 import _Sub, _go, _load, _rollback_ns

EDB = {'host': 'db.example.net', 'port': 5432, 'name': 'cot', 'user': 'martiuser', 'password': 'new-pw'}

NEW = ('_tak_rollback_external_precheck', '_tak_rollback_external_db', '_tak_restore_dump_over_tcp',
       '_tak_external_cot_table_oid', '_tak_external_psql')

TOC = """;
; Archive created at 2026-12-29
3; 3079 20903 EXTENSION - pgcrypto
4435; 0 0 COMMENT - EXTENSION pgcrypto
2; 3079 19821 EXTENSION - postgis
226; 1259 20941 TABLE public schema_version martiuser
4428; 0 19999 TABLE DATA public spatial_ref_sys martiuser
4429; 0 20967 TABLE DATA public cot_router martiuser
4500; 0 0 ACL public TABLE cot_router martiuser
"""

# what the database's admin user owns, as the RDS and Azure dumps of the Dec 29 box run listed it
ADMIN_ENTRIES = [
    '6; 2615 2200 SCHEMA - public azure_pg_admin',
    '4501; 0 0 COMMENT - SCHEMA public pg_database_owner',
    '4502; 0 0 ACL - SCHEMA public azure_pg_admin',
    '4503; 0 0 ACL - SCHEMA public pg_database_owner',
    '4504; 0 0 ACL public TABLE spatial_ref_sys azuresu',
    '22; 0 0 ACL pg_catalog FUNCTION pg_replication_origin_advance(text, pg_lsn) azuresu',
    '4505; 0 0 ACL pg_catalog COLUMN pg_config.name azuresu',
    '2303; 826 19990 DEFAULT ACL public DEFAULT PRIVILEGES FOR SEQUENCES postgres',
    '2302; 826 19989 DEFAULT ACL public DEFAULT PRIVILEGES FOR TABLES takadmin',
]

SCRIPT = """--
\\restrict abc
SET statement_timeout = 0;
SET lock_timeout = 0;
SET transaction_timeout = 0;
DROP TABLE IF EXISTS public.schema_version;
CREATE TABLE public.schema_version (version text);
COPY public.schema_version (version) FROM stdin;
SET transaction_timeout = 0;
\\.
\\unrestrict abc
"""


def _cc(host='db.example.net', password='new-pw'):
    return (f'<Configuration><repository><connection url="jdbc:postgresql://{host}:5432/cot" '
            f'username="martiuser" password="{password}"/></repository></Configuration>')


def _exe(path, body):
    path.write_text('#!/bin/sh\n' + body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _fake_clients(tmp_path, *, restore_rc=0, psql_rc=0):
    """pg_restore and psql stand-ins that record what they were given."""
    d = tmp_path / 'bin'
    d.mkdir(exist_ok=True)
    (tmp_path / 'toc.in').write_text(TOC + '\n'.join(ADMIN_ENTRIES) + '\n')
    (tmp_path / 'script.in').write_text(SCRIPT)
    _exe(d / 'pg_restore', f'''
if [ "$1" = -l ]; then cat "{tmp_path}/toc.in"; exit 0; fi
while [ $# -gt 0 ]; do [ "$1" = -L ] && cp "$2" "{tmp_path}/toc.used"; shift; done
cat "{tmp_path}/script.in"
echo "pg_restore: error: could not read from input file: end of file" >&2
exit {restore_rc}
''')
    _exe(d / 'psql', f'''
echo "$@" > "{tmp_path}/psql.argv"
cat > "{tmp_path}/psql.stdin"
[ {psql_rc} = 0 ] || echo 'ERROR:  must be owner of table schema_version' >&2
exit {psql_rc}
''')
    return str(d / 'pg_restore')


# ── the restore itself ─────────────────────────────────────────────────────────────────────

def _pipe(tmp_path, **kw):
    ns = {'subprocess': subprocess, 'os': os, 're': __import__('re'), 'shutil': shutil,
          'tempfile': tempfile, 'threading': threading, '_cot_dump_timeout': lambda n: 60}
    _load(ns, ['_tak_restore_dump_over_tcp'], globs=['_PG_TOC_KEEP_AS_IS_RE'])
    dump = tmp_path / 'cot.pgdump'
    dump.write_bytes(b'PGDMP')
    return ns['_tak_restore_dump_over_tcp'](str(dump), EDB, _fake_clients(tmp_path, **kw))


def test_the_restore_is_one_transaction_and_leaves_extensions_alone(tmp_path):
    assert _pipe(tmp_path) is None
    sql = (tmp_path / 'psql.stdin').read_text().splitlines()
    assert sql[0] == 'BEGIN;' and sql[-1] == 'COMMIT;'
    assert "SET lock_timeout = '10min';" in sql and 'SET lock_timeout = 0;' not in sql
    # the header line is dropped (a server before 17 rejects it); the same text as data is kept
    assert sql.count('SET transaction_timeout = 0;') == 1
    assert sql.index('SET transaction_timeout = 0;') > sql.index('CREATE TABLE public.schema_version (version text);')
    used = (tmp_path / 'toc.used').read_text()
    assert 'EXTENSION' not in used and 'spatial_ref_sys' not in used
    assert 'TABLE public schema_version' in used and 'TABLE DATA public cot_router' in used
    argv = (tmp_path / 'psql.argv').read_text()
    assert '-h db.example.net' in argv and 'ON_ERROR_STOP=1' in argv and 'new-pw' not in argv


def test_what_the_database_admin_owns_is_not_replayed(tmp_path):
    # the app's database user may not replay these: "permission denied to change default privileges"
    assert _pipe(tmp_path) is None
    used = (tmp_path / 'toc.used').read_text().splitlines()
    assert [ln for ln in ADMIN_ENTRIES if ln in used] == []
    assert '4500; 0 0 ACL public TABLE cot_router martiuser' in used


def test_a_dump_that_cannot_be_read_to_the_end_is_never_committed(tmp_path):
    why = _pipe(tmp_path, restore_rc=1)
    assert why and 'end of file' in why
    assert 'COMMIT;' not in (tmp_path / 'psql.stdin').read_text()


def test_a_statement_the_server_refuses_is_reported(tmp_path):
    why = _pipe(tmp_path, psql_rc=3)
    assert why and 'must be owner of table schema_version' in why


# ── the rollback ───────────────────────────────────────────────────────────────────────────

def _ext(tmp_path, *, cc=None, major=(15, ''), restore=None, login_rc=0, sv=105, oids=(10, 20),
         schema_update=None):
    ns, sub, events = _rollback_ns(tmp_path, sub=_Sub(), meta={})
    (tmp_path / 'snapshots' / 'snap1' / 'CoreConfig.xml').write_text(cc if cc is not None else _cc())
    pg_restore = _fake_clients(tmp_path)
    did = []
    oid_seq = list(oids)

    def prepare(plog, who='rollback'):
        did.append('prepare local')
        return True

    def restore_stub(dump, edb, client):
        did.append(f"restore {edb['host']} {os.path.basename(dump)}")
        return restore

    def update(edb, pkg, say, log_lines):
        did.append('schema update')
        return schema_update

    sub.when('select 1', rc=login_rc)
    ns.update({
        'html': html,
        '_get_tak_deployment_config': lambda s: {'mode': 'external_db', 'external_db': dict(EDB)},
        '_tak_rollback_prepare_local_db': prepare,
        '_tak58_managed_pg_major': lambda edb: major,
        '_pg_client_bin': lambda name, m, plog=None: pg_restore,
        '_read_coreconfig': lambda p: open(p).read(),
        '_tak58_external_schema_version': lambda edb: sv,
        '_tak_external_schema_update': update,
        '_tak_min_schema_version': lambda v: 100,
    })
    _load(ns, NEW, optional=NEW)
    ns['_tak_restore_dump_over_tcp'] = restore_stub
    ns['_tak_external_cot_table_oid'] = lambda edb: oid_seq.pop(0) if oid_seq else None
    return ns, sub, events, did


def _untouched(events, did):
    return 'stop' not in events and not any(e.startswith('snapshot') for e in events) and not did


def test_external_db_restore_never_touches_the_local_database(tmp_path):
    ns, sub, events, did = _ext(tmp_path)
    (ok, err), lines = _go(ns)
    assert 'prepare local' not in did, 'the local database was prepared on an external_db box'
    assert not any('pg_restore --clean' in c for c in sub.calls), 'pg_restore ran against the local database'
    assert ok is True, (err, lines)
    assert did == ['restore db.example.net cot.pgdump']
    assert events[0].startswith('snapshot pre-rollback-') and 'stop' in events


def test_a_database_that_does_not_answer_is_refused_before_anything_changes(tmp_path):
    ns, sub, events, did = _ext(tmp_path, major=(None, 'connection timed out'))
    (ok, err), lines = _go(ns)
    assert ok is False and 'connection timed out' in err and 'Nothing was changed' in err
    assert _untouched(events, did), (events, did)


def test_a_client_that_cannot_block_psql_commands_is_refused(tmp_path):
    # psql before the \restrict releases would run a backslash command hidden in the dump
    ns, sub, events, did = _ext(tmp_path)
    sub.when('restrict probe', rc=1, err='invalid command \\restrict')
    (ok, err), lines = _go(ns)
    assert ok is False and 'too old' in err and 'Nothing was changed' in err
    assert _untouched(events, did), (events, did)


def test_a_snapshot_that_points_tak_at_another_database_is_refused(tmp_path):
    ns, sub, events, did = _ext(tmp_path, cc=_cc(host='127.0.0.1'))
    (ok, err), lines = _go(ns)
    assert ok is False
    assert 'connects TAK Server to 127.0.0.1:5432/cot' in err
    assert 'uses the managed database db.example.net:5432/cot' in err
    assert _untouched(events, did), (events, did)


def test_a_snapshot_with_a_password_that_no_longer_works_is_refused(tmp_path):
    ns, sub, events, did = _ext(tmp_path, cc=_cc(password='old-pw'), login_rc=2)
    (ok, err), lines = _go(ns)
    assert ok is False and 'password' in err and 'old-pw' not in err
    assert not any('old-pw' in c for c in sub.calls)
    assert _untouched(events, did), (events, did)


def test_a_restore_that_failed_is_not_reported_as_restored(tmp_path):
    ns, sub, events, did = _ext(tmp_path, restore='the managed database refused the restore')
    (ok, err), lines = _go(ns)
    assert ok is False and 'refused the restore' in err
    assert any('database NOT restored' in l for l in lines)


def test_a_dump_copy_that_failed_on_a_non_root_box_is_not_restored(tmp_path):
    ns, sub, events, did = _ext(tmp_path)
    ns.update({'_broker_should_route': lambda: True, '_broker_available': lambda: True,
               '_cot_copy_into_snapshot': lambda src, dst: (False, 'the copy did not finish')})
    (ok, err), lines = _go(ns)
    assert ok is False and 'the copy did not finish' in err
    assert not any(d.startswith('restore ') for d in did)


def test_a_restore_that_changed_nothing_is_not_reported_as_restored(tmp_path):
    ns, sub, events, did = _ext(tmp_path, oids=(10, 10))
    (ok, err), lines = _go(ns)
    assert ok is False and 'changed nothing' in err


def test_an_older_snapshot_gets_the_schema_update_on_the_managed_database(tmp_path):
    ns, sub, events, did = _ext(tmp_path, sv=99)
    (ok, err), lines = _go(ns)
    assert ok is True, (err, lines)
    assert did[-1] == 'schema update'
