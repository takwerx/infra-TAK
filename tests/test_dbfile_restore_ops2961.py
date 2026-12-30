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
"""Restore the data of the TAK database from a plain pg_dump file (ops #2961).

Covers modules/dbfile_restore.py: the scan of a hostile file, the script the console builds, the
preflight answer, the ticket registry, and (when a PostgreSQL 14+ server is installed on the
machine) a real psql run of a hostile file against a scratch cluster.
"""

import os
import re
import shutil
import socket
import subprocess
import sys
import time
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from modules import dbfile_restore as dr  # noqa: E402


# ------------------------------------------------------------------ helpers

GOOD = (
    "--\n-- PostgreSQL database dump\n--\n-- Dumped from database version 16.4\n"
    "-- Dumped by pg_dump version 16.4\n\n"
    "SET statement_timeout = 0;\nSELECT pg_catalog.set_config('search_path', '', false);\n"
    "CREATE TABLE public.t1 (id integer, name text);\n"
    "ALTER TABLE public.t1 OWNER TO martiuser;\n"
    "COPY public.schema_version (version, success) FROM stdin;\n"
    "10\tt\n12\tt\n13\tf\n\\.\n\n"
    "COPY public.t1 (id, name) FROM stdin;\n1\talpha\n2\tbeta\n\\.\n\n"
    "COPY public.\"T2\" (\"Id\", v) FROM stdin;\n7\tx\n\\.\n\n"
    "SELECT pg_catalog.setval('public.t1_id_seq', 5, true);\n"
)
GOOD = GOOD.replace("COPY public.schema_version (version, success)", "COPY public.schema_version (version, success)")


def write(tmp_path, text, name='dump.sql'):
    p = tmp_path / name
    data = text if isinstance(text, bytes) else text.encode('utf-8')
    p.write_bytes(data)
    job = tmp_path / ('job-' + name)
    job.mkdir(mode=0o700, exist_ok=True)
    return str(p), str(job)


def do_scan(tmp_path, text):
    src, job = write(tmp_path, text)
    return dr.scan(src, job), job


def refused(tmp_path, text, code):
    src, job = write(tmp_path, text)
    with pytest.raises(dr.DumpRefused) as ei:
        dr.scan(src, job)
    assert ei.value.code == code, (ei.value.code, str(ei.value))
    return ei.value


# ------------------------------------------------------------------ scan

def test_scan_good_file(tmp_path):
    plan, job = do_scan(tmp_path, GOOD)
    assert [(t['schema'], t['name'], t['rows']) for t in plan.tables] == [('public', 't1', 2), ('public', 'T2', 1)]
    assert plan.tables[1]['columns'] == ['Id', 'v']
    assert plan.skipped == ['public.schema_version']
    assert plan.dump_schema_version == 12                       # highest version with success = t
    assert plan.setvals == [{'schema': 'public', 'seq': 't1_id_seq', 'value': 5, 'called': True}]
    assert plan.pg_dump_version == '16.4'
    assert plan.ignored.get('CREATE') == 1 and plan.ignored.get('ALTER') == 1
    assert open(os.path.join(job, plan.tables[0]['file']), 'rb').read() == b'1\talpha\n2\tbeta\n'
    assert sorted(os.listdir(job)) == ['d0002.tsv', 'd0003.tsv']      # the skipped table has no data file
    assert oct(os.stat(os.path.join(job, 'd0002.tsv')).st_mode & 0o777) == '0o600'


def test_scan_ignores_everything_that_is_not_data(tmp_path):
    hostile = ("\\connect postgres\n\\! touch /tmp/pwned\nDROP DATABASE cot;\nDO $$ BEGIN PERFORM 1; END $$;\n"
               "CREATE EXTENSION plpython3u;\nALTER ROLE martiuser SUPERUSER;\nCOPY public.t1 (id) FROM stdin;\n1\n\\.\n"
               "COPY public.schema_version (version, success) FROM stdin;\n5\tt\n\\.\n")
    plan, job = do_scan(tmp_path, hostile)
    assert [t['name'] for t in plan.tables] == ['t1']
    assert plan.ignored['backslash-command'] == 2
    assert plan.ignored['DROP'] == 1 and plan.ignored['DO'] == 1 and plan.ignored['ALTER'] == 1


@pytest.mark.parametrize('bad_line', ['\\.x', '\\. ', '\\.\t', '\\.\\.', 'a\\.b', 'abc\\.', '\\.\\!'])
def test_scan_refuses_fake_copy_end(tmp_path, bad_line):
    text = GOOD.replace('1\talpha\n', '1\talpha\n' + bad_line + '\n')
    refused(tmp_path, text, 'copy_end')


def test_scan_accepts_escaped_backslash_before_dot(tmp_path):
    # \\. in COPY text is a backslash followed by a dot: data, not an end marker
    plan, job = do_scan(tmp_path, GOOD.replace('1\talpha\n', '1\ta\\\\.b\n'))
    assert plan.tables[0]['rows'] == 2
    assert open(os.path.join(job, 'd0002.tsv'), 'rb').read().startswith(b'1\ta\\\\.b\n')


@pytest.mark.parametrize('payload, code', [
    (b'1\tal\x00pha\n', 'bad_byte'),
    (b'1\talpha\r\n', 'bad_byte'),
    (b'1\t\xff\xfe\n', 'encoding'),
])
def test_scan_refuses_bad_bytes(tmp_path, payload, code):
    data = GOOD.encode().replace(b'1\talpha\n', payload)
    refused(tmp_path, data, code)


def test_scan_refuses_long_line(tmp_path, monkeypatch):
    monkeypatch.setattr(dr, 'MAX_LINE', 64)
    refused(tmp_path, GOOD.replace('1\talpha\n', '1\t' + 'x' * 200 + '\n'), 'line_too_long')


def test_scan_refuses_cut_off_file(tmp_path):
    refused(tmp_path, GOOD.split('COPY public."T2"')[0] + 'COPY public.t3 (id) FROM stdin;\n1\n', 'copy_open')


def test_scan_refuses_two_blocks_for_one_table(tmp_path):
    refused(tmp_path, GOOD + 'COPY public.t1 (id, name) FROM stdin;\n9\tz\n\\.\n', 'copy_twice')


def test_scan_refuses_insert_dumps(tmp_path):
    refused(tmp_path, GOOD + "INSERT INTO public.t1 VALUES (1, 'x');\n", 'inserts')


@pytest.mark.parametrize('hdr', [
    'COPY public.t1 FROM stdin;',                                  # no column list
    'COPY public.t1 (id) FROM stdin; DROP TABLE x;',               # trailing text
    'COPY public.t1 (id) FROM PROGRAM \'id\';',
    'COPY public.t1 (id) FROM stdin WITH (FORMAT binary);',
    'COPY public.t1 (id)  FROM stdin;',                            # not the exact pg_dump spacing
    'COPY t1 (id) FROM stdin;',                                    # no schema
    'COPY public.t1 (id, id) FROM stdin;',                         # same column twice
    'COPY public."a""b" (id) FROM stdin;',                         # quote inside a name
    'COPY public."a b" (id) FROM stdin;',                          # space inside a name
    'COPY public.t\u00e9 (id) FROM stdin;',                        # non-ASCII
    'COPY (SELECT 1) TO stdout;',
])
def test_scan_refuses_odd_copy_headers(tmp_path, hdr):
    refused(tmp_path, hdr + '\n1\n\\.\n', 'copy_header')


def test_scan_refuses_capital_unquoted_name(tmp_path):
    refused(tmp_path, 'COPY public.T1 (id) FROM stdin;\n1\n\\.\n', 'ident_case')


def test_scan_refuses_other_schema(tmp_path):
    refused(tmp_path, 'COPY pg_catalog.pg_authid (rolname) FROM stdin;\nx\n\\.\n', 'schema')
    refused(tmp_path, 'COPY other.t1 (id) FROM stdin;\n1\n\\.\n', 'schema')


def test_scan_refuses_file_without_data(tmp_path):
    refused(tmp_path, 'CREATE TABLE public.t (id int);\n', 'no_data')


def test_scan_does_not_follow_symlink(tmp_path):
    real = tmp_path / 'real.sql'
    real.write_text(GOOD)
    link = tmp_path / 'link.sql'
    link.symlink_to(real)
    job = tmp_path / 'j'
    job.mkdir()
    with pytest.raises(dr.DumpRefused):
        dr.scan(str(link), str(job))


def test_schema_version_parse():
    cols = ['version', 'success', 'x']
    rows = [['1', 't', ''], ['20', 'f', ''], ['7', 't', ''], ['x', 't', ''], ['99999999999', 't', '']]
    assert dr.parse_schema_version(cols, rows) == 7
    assert dr.parse_schema_version(['a'], [['1']]) is None


# ------------------------------------------------------------------ generated script

ALLOWED = [
    r'BEGIN;', r"SELECT 'XID=' \|\| pg_catalog\.txid_current\(\);",
    r'SET LOCAL statement_timeout = 0;', r"SET LOCAL lock_timeout = '60s';",
    r'SET LOCAL idle_in_transaction_session_timeout = 0;',
    r'TRUNCATE TABLE ("[A-Za-z_][A-Za-z0-9_]*"\."[A-Za-z_][A-Za-z0-9_]*")(, "[A-Za-z_][A-Za-z0-9_]*"\."[A-Za-z_][A-Za-z0-9_]*")*;',
    r"\\copy \"[A-Za-z_][A-Za-z0-9_]*\"\.\"[A-Za-z_][A-Za-z0-9_]*\" \(\"[A-Za-z_][A-Za-z0-9_]*\"(, \"[A-Za-z_][A-Za-z0-9_]*\")*\) FROM '/[A-Za-z0-9_./-]+/d[0-9]{4}\.tsv'",
    r"SELECT pg_catalog\.setval\('\"[A-Za-z_][A-Za-z0-9_]*\"\.\"[A-Za-z_][A-Za-z0-9_]*\"'::pg_catalog\.regclass, -?[0-9]+, (true|false)\);",
    r'DO \$infratak\$ BEGIN', r'END \$infratak\$;', r'COMMIT;',
    r"IF \(SELECT pg_catalog\.count\(\*\) FROM ONLY \"[A-Za-z_][A-Za-z0-9_]*\"\.\"[A-Za-z_][A-Za-z0-9_]*\"\) <> [0-9]+ THEN "
    r"RAISE EXCEPTION 'row count differs in table [A-Za-z_][A-Za-z0-9_]*'; END IF;",
]


def test_script_has_only_allowed_lines(tmp_path):
    plan, job = do_scan(tmp_path, GOOD)
    script = dr.build_script(plan, '/opt/tak/snapshots/infratak-dbfile-abc', {('public', 't1_id_seq')})
    for ln in script.splitlines():
        assert any(re.fullmatch(p, ln) for p in ALLOWED), ln
    assert script.count('TRUNCATE') == 1 and 'CASCADE' not in script
    assert script.index('BEGIN;') < script.index('XID=') < script.index('TRUNCATE') < script.index('COMMIT;')
    assert 'session_replication_role' not in script


def test_script_never_contains_file_text(tmp_path):
    marker = "UNIQUEROWTEXT-8e1f"
    text = GOOD.replace('1\talpha\n', '1\t' + marker + "'; DROP TABLE x; --\n")
    text += "DO $$ BEGIN RAISE EXCEPTION 'FILESQL-77'; END $$;\n\\! echo FILESHELL-55\n"
    plan, job = do_scan(tmp_path, text)
    script = dr.build_script(plan, '/opt/tak/snapshots/infratak-dbfile-abc', None)
    for needle in (marker, 'FILESQL-77', 'FILESHELL-55', 'DROP TABLE'):
        assert needle not in script


def test_script_skips_sequences_that_do_not_exist_live(tmp_path):
    plan, job = do_scan(tmp_path, GOOD)
    assert 'setval' not in dr.build_script(plan, '/opt/tak/s/j', set())
    assert 'setval' in dr.build_script(plan, '/opt/tak/s/j', None)


def test_script_moves_sequences_only_after_the_row_counts_matched(tmp_path):
    """A sequence is not rolled back, so a failed count check must not leave one moved (review of ops #2961)."""
    plan, job = do_scan(tmp_path, GOOD)
    script = dr.build_script(plan, '/opt/tak/s/j', None)
    assert script.index('END $infratak$;') < script.index('setval') < script.index('COMMIT;')


def test_scan_refuses_a_huge_schema_version_block(tmp_path, monkeypatch):
    monkeypatch.setattr(dr, 'MAX_SV_BYTES', 200)
    rows = ''.join('%d\tt\n' % i for i in range(100))
    refused(tmp_path, GOOD.replace('10\tt\n12\tt\n13\tf\n', rows), 'schema_version')


def test_scan_refuses_too_many_setval_lines(tmp_path, monkeypatch):
    monkeypatch.setattr(dr, 'MAX_SETVALS', 3)
    lines = ''.join("SELECT pg_catalog.setval('public.s%d_seq', 1, true);\n" % i for i in range(5))
    refused(tmp_path, GOOD + lines, 'too_many')


@pytest.mark.parametrize('bad', ['relative/dir', '/opt/tak/a b', "/opt/tak/a'b", '/opt/tak/../x', '/opt/tak/a;b', '/opt/tak/a\nb', '/opt/tak/$x'])
def test_script_refuses_odd_job_dir(tmp_path, bad):
    plan, job = do_scan(tmp_path, GOOD)
    with pytest.raises(dr.DumpRefused):
        dr.build_script(plan, bad)


def test_script_refuses_odd_names(tmp_path):
    plan, job = do_scan(tmp_path, GOOD)
    plan.tables[0]['name'] = 'a"b'
    with pytest.raises(dr.DumpRefused):
        dr.build_script(plan, '/opt/tak/s/j')


# ------------------------------------------------------------------ preflight

def _plan(tmp_path):
    plan, _ = do_scan(tmp_path, GOOD)
    return plan


def _rows(*rows):
    return '\n'.join('|'.join(r) for r in rows) + '\n'


def _ok_rows(extra=()):
    base = [('role', 'martiuser', 'false', 'false'),
            ('table', 't1', 'true', 'false'), ('table', 'T2', 'true', 'false'),
            ('column', 't1', 'id', 'false'), ('column', 't1', 'name', 'false'),
            ('column', 'T2', 'Id', 'false'), ('column', 'T2', 'v', 'false'),
            ('sequence', 't1_id_seq', '', ''), ('schema_version', '12', '', ''), ('free_db_bytes', '1000', '', '')]
    return _rows(*base, *extra)


def test_preflight_ok(tmp_path):
    problems, seqs, sv, size = dr.parse_preflight(_plan(tmp_path), _ok_rows())
    assert problems == [] and sv == 12 and size == 1000 and seqs == {('public', 't1_id_seq')}


@pytest.mark.parametrize('extra, word', [
    ((('member', 'rds_superuser', '', ''),), 'rds_superuser'),
    ((('trigger', 't1', 'trg', ''),), 'trigger'),
    ((('rule', 't1', 'r1', ''),), 'rule'),
    ((('child', 't1_2020', '', ''),), 'partition'),
    ((('fn_default', 't1', 'id', 'uuid_generate_v4'),), 'uuid_generate_v4'),
    ((('fn_check', 't1', 'c1', 'pg_read_file'),), 'pg_read_file'),
    ((('type', 't1', 'id', 'mytype'),), 'custom type'),
])
def test_preflight_refuses(tmp_path, extra, word):
    problems, *_ = dr.parse_preflight(_plan(tmp_path), _ok_rows(extra))
    assert problems and any(word in p for p in problems), problems


def test_preflight_refuses_superuser_and_createrole(tmp_path):
    plan = _plan(tmp_path)
    out = _ok_rows().replace('role|martiuser|false|false', 'role|martiuser|true|false')
    assert dr.parse_preflight(plan, out)[0]
    out = _ok_rows().replace('role|martiuser|false|false', 'role|martiuser|false|true')
    assert dr.parse_preflight(plan, out)[0]


def test_preflight_refuses_missing_table_column_owner_and_version(tmp_path):
    plan = _plan(tmp_path)
    assert dr.parse_preflight(plan, _ok_rows().replace('table|T2|true|false\n', ''))[0]
    assert dr.parse_preflight(plan, _ok_rows().replace('table|t1|true|false', 'table|t1|false|false'))[0]
    assert dr.parse_preflight(plan, _ok_rows().replace('table|t1|true|false', 'table|t1|true|true'))[0]
    assert dr.parse_preflight(plan, _ok_rows().replace('column|t1|name|false', 'column|t1|name|true'))[0]
    assert dr.parse_preflight(plan, _ok_rows().replace('schema_version|12', 'schema_version|13'))[0]
    assert dr.parse_preflight(plan, _ok_rows().replace('schema_version|12', 'schema_version|'))[0]
    plan.dump_schema_version = None
    assert dr.parse_preflight(plan, _ok_rows())[0]


def test_preflight_refuses_when_database_says_nothing(tmp_path):
    assert dr.parse_preflight(_plan(tmp_path), '')[0]


def test_space_needed():
    assert dr.space_needed(10, 100, False) == 110
    assert dr.space_needed(10, 100, True) == 130


# ------------------------------------------------------------------ text and process helpers

def test_clean_text_removes_controls_and_bidi_and_cuts():
    out = dr.clean_text('\n\x1b[31mERROR\u202e: ba\x07d\u200b\nsecond line')
    assert out == '[31mERROR: bad'                      # first line only, no ESC, bell, bidi or zero-width
    out = dr.clean_text('x' * 500 + '\x00' + 'y')
    assert out == 'x' * 300
    assert dr.clean_text('') == '' and dr.clean_text(None) == ''


def test_child_env_is_built_from_nothing(monkeypatch):
    for k in ('PGSERVICE', 'PGOPTIONS', 'PSQLRC', 'PGSYSCONFDIR', 'PGPASSFILE'):
        monkeypatch.setenv(k, 'evil')
    env = dr.child_env({'host': '127.0.0.1', 'password': 'pw'}, 'infratak-dbfile')
    assert set(env) == {'PATH', 'PGPASSWORD', 'PGCONNECT_TIMEOUT', 'PGCLIENTENCODING', 'PGAPPNAME', 'PGSSLMODE', 'LC_ALL', 'HOME'}
    assert env['PGSSLMODE'] == 'prefer'
    assert dr.child_env({'host': 'db.example.com', 'password': 'pw'}, 'x')['PGSSLMODE'] == 'require'
    assert dr.child_env({'host': 'db.example.com', 'password': 'pw', 'sslmode': 'verify-full'}, 'x')['PGSSLMODE'] == 'verify-full'


def test_psql_argv_has_fixed_flags():
    argv = dr.psql_argv('/usr/bin/psql', {'host': 'h', 'port': '5432', 'user': 'u', 'db': 'cot'}, ['-f', '/x/s.sql'])
    assert argv == ['/usr/bin/psql', '-X', '-q', '-w', '-v', 'ON_ERROR_STOP=1', '-h', 'h', '-p', '5432', '-U', 'u', '-d', 'cot', '-f', '/x/s.sql']
    with pytest.raises(ValueError):
        dr.psql_argv('/usr/bin/psql', {'host': 'h', 'port': 'x;y', 'user': 'u', 'db': 'cot'}, [])


def test_parse_xid():
    assert dr.parse_xid('noise\nXID=12345\nmore') == 12345
    assert dr.parse_xid('  ?column?  \n---\n XID=777 \n(1 row)') == 777          # psql pads in aligned output
    assert dr.parse_xid('XID=1x') is None and dr.parse_xid('') is None and dr.parse_xid(None) is None


# ------------------------------------------------------------------ tickets

def test_registry_single_use_and_expiry():
    now = [1000.0]
    r = dr.Registry(120, clock=lambda: now[0])
    t = r.issue(user='admin', nonce='n1')
    assert r.take(t, user='admin', nonce='n1')['user'] == 'admin'
    assert r.take(t, user='admin', nonce='n1') is None                    # single use
    t = r.issue(user='admin', nonce='n1')
    now[0] += 121
    assert r.take(t, user='admin', nonce='n1') is None                    # expired
    t = r.issue(user='admin', nonce='n1')
    assert r.take(t, user='admin', nonce='other') is None                 # other session
    assert r.take(t, user='admin', nonce='n1') is None                    # a wrong try burns it
    for junk in (None, '', 'x', 'a' * 43 + '!', 5):
        assert r.take(junk) is None


def test_job_dir_and_sweep(tmp_path):
    base = str(tmp_path / 'snap')
    a = dr.make_job_dir(base)
    assert oct(os.stat(a).st_mode & 0o777) == '0o700' and os.path.basename(a).startswith('infratak-dbfile-')
    (tmp_path / 'snap' / 'keep-me').mkdir()
    assert dr.sweep_old_job_dirs(base, max_age=3600) == 0
    assert dr.sweep_old_job_dirs(base, max_age=3600, now=time.time() + 7200) == 1
    assert os.path.isdir(str(tmp_path / 'snap' / 'keep-me')) and not os.path.exists(a)


# ------------------------------------------------------------------ real psql against a scratch cluster

def _find_pg_bin():
    for d in ('/opt/homebrew/opt/postgresql@16/bin', '/opt/homebrew/opt/postgresql@17/bin', '/usr/lib/postgresql/16/bin',
              '/usr/lib/postgresql/15/bin', '/usr/lib/postgresql/14/bin', '/usr/pgsql-16/bin', '/usr/pgsql-15/bin'):
        if os.path.exists(os.path.join(d, 'initdb')) and os.path.exists(os.path.join(d, 'psql')):
            return d
    return None


PGBIN = _find_pg_bin()
needs_pg = pytest.mark.skipif(PGBIN is None or os.geteuid() == 0, reason='no PostgreSQL binaries (or running as root)')


@pytest.fixture(scope='module')
def pg(tmp_path_factory):
    base = tmp_path_factory.mktemp('pg2961')
    data = str(base / 'data')
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    env = dict(os.environ, LC_ALL='C')
    subprocess.run([os.path.join(PGBIN, 'initdb'), '-D', data, '-U', 'postgres', '-A', 'trust', '-E', 'UTF8', '--locale=C'],
                   check=True, capture_output=True, env=env)
    subprocess.run([os.path.join(PGBIN, 'pg_ctl'), '-D', data, '-w', '-l', str(base / 'log'),
                    '-o', "-c listen_addresses=127.0.0.1 -c unix_socket_directories='' -p %d" % port, 'start'],
                   check=True, capture_output=True, env=env)
    conn = {'host': '127.0.0.1', 'port': port, 'user': 'postgres', 'db': 'postgres', 'password': 'x'}
    psql = os.path.join(PGBIN, 'psql')
    rc, out, err = dr.run_psql(psql, conn, ['-tA', '-c', 'CREATE ROLE martiuser LOGIN NOSUPERUSER'], str(base), 30)
    assert rc == 0, err
    try:
        yield psql, conn, base
    finally:
        subprocess.run([os.path.join(PGBIN, 'pg_ctl'), '-D', data, '-m', 'immediate', 'stop'], capture_output=True, env=env)


def sql(pg, text, db='postgres', user='postgres'):
    psql, conn, base = pg
    rc, out, err = dr.run_psql(psql, dict(conn, db=db, user=user), ['-tA', '-F', '|', '-c', text], str(base), 30)
    assert rc == 0, err
    return out.strip()


def _make_db(pg):
    psql, conn, base = pg
    sql(pg, 'DROP DATABASE IF EXISTS cot')
    sql(pg, 'CREATE DATABASE cot OWNER martiuser')
    sql(pg, "CREATE TABLE public.t1 (id serial PRIMARY KEY, name text); CREATE TABLE public.\"T2\" (\"Id\" int, v text);"
            "CREATE TABLE public.schema_version (version text, success boolean);"
            "INSERT INTO public.schema_version VALUES ('12', true);"
            "INSERT INTO public.t1 (name) VALUES ('live-old');", db='cot', user='martiuser')
    return dict(conn, db='cot', user='martiuser')


HOSTILE_ROWS = [
    "x'; DROP TABLE public.t1; --",
    "\\!touch HOSTILE_MARKER",
    "$$; SELECT 1; $$",
    "\\\\. not an end",           # data: backslash backslash dot (an escaped backslash then a dot)
    "tab\\there",
    "\\i /etc/passwd",
    "\\copy t1 from program 'touch HOSTILE_MARKER'",
    "unicode \u00e9\u4e2d",
]


@needs_pg
def test_real_psql_loads_hostile_rows_as_plain_data(pg, tmp_path):
    psql, _, base = pg
    conn = _make_db(pg)
    body = ''.join('%d\t%s\n' % (i + 1, r) for i, r in enumerate(HOSTILE_ROWS))
    dump = ("COPY public.schema_version (version, success) FROM stdin;\n12\tt\n\\.\n"
            "COPY public.t1 (id, name) FROM stdin;\n" + body + "\\.\n"
            "COPY public.\"T2\" (\"Id\", v) FROM stdin;\n1\tone\n\\.\n"
            "SELECT pg_catalog.setval('public.t1_id_seq', 40, true);\n"
            "\\! touch HOSTILE_MARKER\nDO $$ BEGIN DROP TABLE public.t1; END $$;\n")
    src, job = write(tmp_path, dump)
    plan = dr.scan(src, job)
    problems, seqs, sv, _ = dr.parse_preflight(plan, sql_rows_for(pg, plan, conn))
    assert problems == [], problems
    assert sv == 12
    script = dr.build_script(plan, job, seqs)
    spath = os.path.join(job, 'run.sql')
    with open(spath, 'w') as f:
        f.write(script)
    rc, out, err = dr.run_psql(psql, conn, ['-tA', '-f', spath], job, 60, app_name=dr.APP_NAME)
    assert rc == 0, err
    assert dr.parse_xid(out) is not None
    rows = sql(pg, 'SELECT id, name FROM public.t1 ORDER BY id', db='cot').splitlines()
    assert len(rows) == len(HOSTILE_ROWS)
    # COPY text format decodes \t and \\ ; compare what the server stored with what the file said
    assert rows[0] == "1|x'; DROP TABLE public.t1; --"
    assert rows[1].endswith('touch HOSTILE_MARKER') and rows[5] == '6|i /etc/passwd'
    assert rows[3] == '4|\\. not an end'
    assert sql(pg, "SELECT last_value FROM public.t1_id_seq", db='cot') == '40'
    assert sql(pg, 'SELECT count(*) FROM public."T2"', db='cot') == '1'
    assert sql(pg, "SELECT version FROM public.schema_version", db='cot') == '12'            # skipped table untouched
    for d in (job, str(base), os.getcwd(), '/tmp'):
        assert not os.path.exists(os.path.join(d, 'HOSTILE_MARKER'))


def sql_rows_for(pg, plan, conn):
    psql, _, base = pg
    rc, out, err = dr.run_psql(psql, conn, ['-tA', '-F', '|', '-c', dr.preflight_sql(plan)], str(base), 30)
    assert rc == 0, err
    return out


@needs_pg
def test_real_psql_rolls_back_when_the_row_count_check_fails(pg, tmp_path):
    psql, _, base = pg
    conn = _make_db(pg)
    dump = ("COPY public.t1 (id, name) FROM stdin;\n1\ta\n2\tb\n\\.\nCOPY public.schema_version (version, success) FROM stdin;\n12\tt\n\\.\n")
    src, job = write(tmp_path, dump)
    plan = dr.scan(src, job)
    plan.tables[0]['rows'] = 3                                   # make the in-transaction check fail
    script = dr.build_script(plan, job, None)
    spath = os.path.join(job, 'run.sql')
    open(spath, 'w').write(script)
    rc, out, err = dr.run_psql(psql, conn, ['-tA', '-f', spath], job, 60, app_name=dr.APP_NAME)
    assert rc != 0 and 'row count differs' in err
    xid = dr.parse_xid(out)
    assert xid is not None
    assert sql(pg, 'SELECT txid_status(%d)' % xid, db='cot') == 'aborted'
    assert sql(pg, 'SELECT name FROM public.t1', db='cot') == 'live-old'      # nothing changed
    assert dr.settle_state(psql, conn, str(base), xid, rc=rc, wait=10) == 'aborted'


@needs_pg
def test_real_psql_a_bad_column_stops_and_changes_nothing(pg, tmp_path):
    psql, _, base = pg
    conn = _make_db(pg)
    dump = "COPY public.t1 (id, nope) FROM stdin;\n1\ta\n\\.\n"
    src, job = write(tmp_path, dump)
    plan = dr.scan(src, job)
    open(os.path.join(job, 'run.sql'), 'w').write(dr.build_script(plan, job, None))
    rc, out, err = dr.run_psql(psql, conn, ['-tA', '-f', os.path.join(job, 'run.sql')], job, 60, app_name=dr.APP_NAME)
    assert rc != 0
    assert sql(pg, 'SELECT name FROM public.t1', db='cot') == 'live-old'


@needs_pg
def test_real_psql_settle_state_reports_committed(pg, tmp_path):
    psql, _, base = pg
    conn = _make_db(pg)
    src, job = write(tmp_path, "COPY public.t1 (id, name) FROM stdin;\n1\tnew\n\\.\n")
    plan = dr.scan(src, job)
    open(os.path.join(job, 'run.sql'), 'w').write(dr.build_script(plan, job, None))
    rc, out, err = dr.run_psql(psql, conn, ['-tA', '-f', os.path.join(job, 'run.sql')], job, 60, app_name=dr.APP_NAME)
    assert rc == 0
    assert dr.settle_state(psql, conn, str(base), dr.parse_xid(out), wait=10) == 'committed'
    assert dr.settle_state(psql, conn, str(base), 2 ** 60, rc=1, wait=10) == 'unknown'     # a number PostgreSQL does not know
    # no XID seen: only psql's own error exit (2, 3) counts as "nothing ran"; a timeout or kill is unknown
    assert dr.settle_state(psql, conn, str(base), None, rc=3, wait=10) == 'aborted'
    assert dr.settle_state(psql, conn, str(base), None, rc=124, wait=10) == 'unknown'
    assert dr.settle_state(psql, conn, str(base), None, rc=-9, wait=10) == 'unknown'


@needs_pg
def test_real_psql_preflight_flags_a_trigger_and_a_function_default(pg, tmp_path):
    psql, _, base = pg
    conn = _make_db(pg)
    sql(pg, "CREATE FUNCTION public.f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;"
            "CREATE TRIGGER trg BEFORE INSERT ON public.t1 FOR EACH ROW EXECUTE FUNCTION public.f();"
            "CREATE FUNCTION public.g() RETURNS text LANGUAGE sql AS $$ SELECT 'x' $$;"
            "ALTER TABLE public.\"T2\" ALTER COLUMN v SET DEFAULT public.g();", db='cot')
    src, job = write(tmp_path, GOOD)
    plan = dr.scan(src, job)
    problems, *_ = dr.parse_preflight(plan, sql_rows_for(pg, plan, conn))
    text = ' '.join(problems)
    assert 'trigger' in text and 'function g' in text, problems


@needs_pg
def test_real_psql_preflight_flags_a_privileged_connection(pg, tmp_path):
    psql, _, base = pg
    conn = dict(_make_db(pg), user='postgres')              # the cluster superuser
    src, job = write(tmp_path, GOOD)
    plan = dr.scan(src, job)
    problems, *_ = dr.parse_preflight(plan, sql_rows_for(pg, plan, conn))
    assert any('superuser' in p for p in problems), problems
    sql(pg, 'GRANT pg_write_server_files TO martiuser')
    try:
        problems, *_ = dr.parse_preflight(plan, sql_rows_for(pg, plan, dict(conn, user='martiuser')))
        assert any('pg_write_server_files' in p for p in problems), problems
    finally:
        sql(pg, 'REVOKE pg_write_server_files FROM martiuser')


@needs_pg
def test_real_psql_big_file_over_32_mib(pg, tmp_path):
    """Data paths must handle more than 32 MiB (broker reply cap, T&E invariant 9): the rows never
    travel through the console's stdout or a pipe; psql reads the data file itself."""
    psql, _, base = pg
    conn = _make_db(pg)
    row = 'x' * 1000
    n = 40000                                              # about 40 MB
    src = tmp_path / 'big.sql'
    with open(src, 'w') as f:
        f.write('COPY public.t1 (id, name) FROM stdin;\n')
        for i in range(1, n + 1):
            f.write('%d\t%s\n' % (i, row))
        f.write('\\.\n')
    job = tmp_path / 'bigjob'
    job.mkdir(mode=0o700)
    plan = dr.scan(str(src), str(job))
    assert plan.bytes > 32 * 1024 * 1024 and plan.tables[0]['rows'] == n
    open(job / 'run.sql', 'w').write(dr.build_script(plan, str(job), None))
    rc, out, err = dr.run_psql(psql, conn, ['-tA', '-f', str(job / 'run.sql')], str(job), 300, app_name=dr.APP_NAME)
    assert rc == 0, err
    assert len(out) < 1000                                  # only XID= came back to the console
    assert sql(pg, 'SELECT count(*) FROM public.t1', db='cot') == str(n)
