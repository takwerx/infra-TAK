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
"""ops #1664 — "move the database to a new Server One" must copy all of it, or say it failed.

The move restored the dump with `pg_restore --no-owner --role=martiuser`. martiuser is not a
superuser, so the dump's `CREATE EXTENSION postgis` was refused, cot_router (where each
position is stored) and every other PostGIS table failed with it, and the script still
printed RESTORE_OK because its only check was `select 1` as martiuser. On a TAK 5.8 pair:
70 tables before, 61 after, no PostGIS, no cot_router, and the move said it worked.

These pin:
  1. a real PostgreSQL round trip: a dump that holds an extension only a superuser may
     create, and a table that needs it, comes back whole (the extension, the table, its
     rows). dblink stands in for PostGIS: both are untrusted extensions. Skipped when this
     machine has no PostgreSQL server binaries.
  2. a pg_restore error gives RESTORE_FAIL, never RESTORE_OK;
  3. the counts (tables, extensions, cot_router rows) the move compares, read from the
     lines a real box printed;
  4. the move counts the old database before the dump, and compares before it points Core
     (or anything else) at the new host;
  5. the database user name never runs as a command on Server One: the restore script put
     it inside a double-quoted psql command, where shlex quoting does not stop `$(...)`.
     A name that is not a plain identifier is refused when the settings are saved, when the
     move starts, and where the script is built.

Helpers are cut out of app.py and run here (app.py cannot be imported in a test).
"""

import ast
import glob
import os
import pathlib
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import textwrap

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

HELPERS = ('_COT_FINGERPRINT_SQL', '_cot_fingerprint_sh', '_cot_fingerprint_parse',
           '_cot_fingerprint_problems', '_ssh_probe_error_text', '_ssh_probe',
           '_PG_IDENT_RE', '_tak_db_ident_error', '_two_server_restore_sh')
LOCAL = {'host': '127.0.0.1'}      # _ssh_probe runs the script with /bin/sh on this machine
PW = 'Mv7pw1664 x$y'


def _node(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return n
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets):
            return n
    return None


def _load(*names):
    """Cut the named top-level functions and constants out of app.py. A name the file does
    not have is left out, so a test fails on what it checks, not on the loader."""
    ns = {'os': os, 'subprocess': subprocess, 'shutil': shutil, 'shlex': shlex, 're': re,
          '_validate_ssh_target': lambda host, user, port: (True, '')}
    for n in names:
        node = _node(n)
        if node is not None:
            exec(compile(ast.get_source_segment(APP, node), f'app.py:{n}', 'exec'), ns)
    return ns


def _stub(folder, name, body):
    p = folder / name
    p.write_text('#!/bin/bash\n' + textwrap.dedent(body))
    p.chmod(0o755)
    return p


# ══ 1. a real PostgreSQL round trip ═════════════════════════════════════════════════

def _pg_bindir():
    """A folder with initdb, pg_ctl, psql, pg_dump and pg_restore of one PostgreSQL, whose
    install also has the dblink extension. None when this machine has none."""
    tools = ('initdb', 'pg_ctl', 'psql', 'pg_dump', 'pg_restore', 'pg_config')
    cands = sorted(glob.glob('/usr/lib/postgresql/*/bin'), reverse=True)
    cands += sorted(glob.glob('/opt/homebrew/opt/postgresql@*/bin'), reverse=True)
    cands += sorted(glob.glob('/usr/pgsql-*/bin'), reverse=True)
    if shutil.which('initdb'):
        cands.append(os.path.dirname(shutil.which('initdb')))
    for d in cands:
        if not all(os.access(os.path.join(d, t), os.X_OK) for t in tools if t != 'pg_config'):
            continue
        sharedirs = []
        if os.access(os.path.join(d, 'pg_config'), os.X_OK):
            r = subprocess.run([os.path.join(d, 'pg_config'), '--sharedir'], capture_output=True, text=True)
            sharedirs.append(r.stdout.strip())
        ver = re.search(r'postgresql[@/-]?(\d+)', d)
        if ver:
            sharedirs += [f'/usr/share/postgresql/{ver.group(1)}']
        if any(os.path.isfile(os.path.join(s, 'extension', 'dblink.control')) for s in sharedirs if s):
            return d
    return None


PG_BIN = _pg_bindir()
needs_pg = pytest.mark.skipif(
    PG_BIN is None or os.geteuid() == 0,
    reason='no PostgreSQL server binaries with dblink on this machine (or running as root)')


def _free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture
def server_one(tmp_path, monkeypatch):
    """A throwaway PostgreSQL cluster that plays the new Server One: superuser `postgres`
    over the local socket (peer auth on a real box, trust here), martiuser with a password
    over TCP 127.0.0.1, and a cot database with martiuser's data, dumped the way the move
    dumps the old Server One. `sudo -u postgres X` runs X as that superuser."""
    sock = tempfile.mkdtemp(prefix='itk1664', dir='/tmp')        # socket paths must be short
    data = tmp_path / 'data'
    port = _free_port()
    pg = lambda t: os.path.join(PG_BIN, t)
    subprocess.run([pg('initdb'), '-D', str(data), '-U', 'postgres', '--auth-local=trust',
                    '--auth-host=scram-sha-256', '-E', 'UTF8', '--no-locale'],
                   check=True, capture_output=True, text=True)
    log = tmp_path / 'pg.log'
    subprocess.run([pg('pg_ctl'), '-D', str(data), '-l', str(log), '-w', '-o',
                    f"-k {sock} -p {port} -c listen_addresses=127.0.0.1", 'start'],
                   check=True, capture_output=True, text=True)
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    _stub(bin_dir, 'sudo', '''
        [ "$1" = "-u" ] && shift 2
        PGUSER=postgres exec "$@"
    ''')
    monkeypatch.setenv('PATH', f'{bin_dir}{os.pathsep}{PG_BIN}{os.pathsep}{os.environ["PATH"]}')
    monkeypatch.setenv('PGHOST', sock)
    monkeypatch.setenv('PGPORT', str(port))
    for v in ('PGUSER', 'PGPASSWORD', 'PGDATABASE', 'PGSERVICE', 'PGSSLMODE'):
        monkeypatch.delenv(v, raising=False)

    def sql(stmt, db='postgres', user='postgres'):
        r = subprocess.run([pg('psql'), '-v', 'ON_ERROR_STOP=1', '-U', user, '-d', db, '-tAX', '-c', stmt],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        return r.stdout.strip()

    sql(f"CREATE ROLE martiuser LOGIN PASSWORD '{PW.replace(chr(39), chr(39) * 2)}'")
    sql('CREATE DATABASE cot OWNER martiuser')
    # What TAK's own setup does: the superuser makes the extension, martiuser the tables.
    sql('CREATE EXTENSION dblink', db='cot')
    sql('CREATE TABLE cot_router (id serial PRIMARY KEY, uid text NOT NULL, '
        'CHECK (CASE WHEN uid IS NOT NULL THEN true ELSE dblink_is_busy(uid) = 0 END))',
        db='cot', user='martiuser')
    sql("INSERT INTO cot_router (uid) SELECT 'ANDROID-' || g FROM generate_series(1, 25) g", db='cot', user='martiuser')
    sql('CREATE TABLE groups (id int PRIMARY KEY, name text)', db='cot', user='martiuser')
    sql("INSERT INTO groups VALUES (1, '__ANON__')", db='cot', user='martiuser')
    dump = tmp_path / 'cot_migrate_infra_tak.dump'
    subprocess.run([pg('pg_dump'), '-U', 'postgres', '-Fc', 'cot', '-f', str(dump)], check=True)
    old_fp = sql(_load(*HELPERS)['_COT_FINGERPRINT_SQL'], db='cot') if _node('_COT_FINGERPRINT_SQL') else ''
    try:
        yield {'port': port, 'dump': str(dump), 'sql': sql, 'old_fp': old_fp}
    finally:
        subprocess.run([pg('pg_ctl'), '-D', str(data), '-m', 'immediate', 'stop'], capture_output=True)
        shutil.rmtree(sock, ignore_errors=True)


def _restore(srv):
    ns = _load(*HELPERS)
    script = ns['_two_server_restore_sh'](srv['dump'], srv['port'], 'martiuser', 'cot')
    return ns, ns['_ssh_probe'](LOCAL, script, timeout=120, stdin_data=PW + '\n')


@needs_pg
def test_restore_brings_back_the_superuser_extension_and_the_table_that_needs_it(server_one):
    """The ops #1664 bug itself. Before the fix: RESTORE_OK, with no extension and no cot_router."""
    _ns, (ok, out) = _restore(server_one)
    sql = server_one['sql']
    restored = {
        'said': out.splitlines()[-1] if out else '',
        'dblink': sql("SELECT count(*) FROM pg_extension WHERE extname = 'dblink'", db='cot'),
        'cot_router': sql("SELECT to_regclass('public.cot_router') IS NOT NULL", db='cot'),
    }
    assert restored == {'said': 'RESTORE_OK', 'dblink': '1', 'cot_router': 't'}, out
    assert sql('SELECT count(*) FROM cot_router', db='cot') == '25'
    # Owned by martiuser as on the old server, so TAK (as martiuser) can still write to it.
    assert sql("SELECT tableowner FROM pg_tables WHERE tablename = 'cot_router'", db='cot') == 'martiuser'
    sql("INSERT INTO cot_router (uid) VALUES ('after-move')", db='cot', user='martiuser')
    assert sql('SELECT count(*) FROM cot_router', db='cot', user='martiuser') == '26'


@needs_pg
def test_restore_prints_counts_that_match_the_old_database(server_one):
    ns, (ok, out) = _restore(server_one)
    old = ns['_cot_fingerprint_parse'](server_one['old_fp'])
    new = ns['_cot_fingerprint_parse'](out)
    assert old == {'tables': 2, 'extensions': ['dblink', 'plpgsql'], 'cot_router_rows': 25}
    assert new == old
    assert ns['_cot_fingerprint_problems'](old, new) == []


@needs_pg
def test_a_restore_that_cannot_make_the_extension_says_restore_fail(server_one, tmp_path):
    """A new host whose PostgreSQL lacks the extension package: pg_restore fails, the whole
    restore rolls back, and the script says RESTORE_FAIL with pg_restore's own words."""
    _stub(pathlib.Path(os.environ['PATH'].split(os.pathsep)[0]), 'pg_restore', '''
        echo 'pg_restore: error: could not execute query: ERROR:  extension "postgis" is not available' >&2
        exit 1
    ''')
    _ns, (ok, out) = _restore(server_one)
    assert out.splitlines()[-1] == 'RESTORE_FAIL'
    assert 'ITK_RESTORE_RC=1' in out
    assert 'extension "postgis" is not available' in out


# ══ 2. the restore script, with stub commands ═══════════════════════════════════════

@pytest.fixture
def stubbed(tmp_path, monkeypatch):
    bin_dir = tmp_path / 'bin'
    rec = tmp_path / 'rec'
    bin_dir.mkdir()
    rec.mkdir()
    monkeypatch.setenv('PATH', f'{bin_dir}{os.pathsep}{os.environ["PATH"]}')
    monkeypatch.setenv('REC', str(rec))
    _stub(bin_dir, 'sudo', '''
        printf '%s\\n' "$*" >> "$REC/sudo.lines"
        [ "$1" = "-u" ] && shift 2
        exec "$@"
    ''')
    # psql: the count query prints a real box's answer; everything else prints 1.
    _stub(bin_dir, 'psql', '''
        case "$*" in *ITK_FP*) echo "${FP_SAYS-ITK_FP|70|pgcrypto,plpgsql,postgis|1234}"; exit 0 ;; esac
        echo 1
    ''')
    _stub(bin_dir, 'pg_restore', '''
        printf '%s\\n' "$@" > "$REC/pg_restore.argv"
        if [ -n "${RESTORE_SAYS-}" ]; then echo "$RESTORE_SAYS" >&2; exit 1; fi
    ''')
    return rec


def _run(stubbed):
    ns = _load(*HELPERS)
    script = ns['_two_server_restore_sh']('/tmp/cot_migrate_infra_tak.dump', 5432, 'martiuser', 'cot')
    ok, out = ns['_ssh_probe'](LOCAL, script, timeout=30, stdin_data=PW + '\n')
    return ns, out


def test_pg_restore_runs_as_postgres_keeping_owners_in_one_transaction(stubbed):
    _ns, out = _run(stubbed)
    assert out.splitlines()[-1] == 'RESTORE_OK', out
    argv = (stubbed / 'pg_restore.argv').read_text().split('\n')
    assert '--single-transaction' in argv
    assert '--no-owner' not in argv and not any(a.startswith('--role') for a in argv)
    lines = (stubbed / 'sudo.lines').read_text()
    assert re.search(r'^-u postgres pg_restore ', lines, re.M)
    assert 'CREATE DATABASE cot OWNER martiuser TEMPLATE template0;' in lines


def test_a_pg_restore_error_gives_restore_fail(stubbed, monkeypatch):
    monkeypatch.setenv('RESTORE_SAYS', 'pg_restore: error: could not execute query: ERROR:  '
                                       'permission denied to create extension "postgis"')
    _ns, out = _run(stubbed)
    assert out.splitlines()[-1] == 'RESTORE_FAIL'
    assert 'ITK_RESTORE_RC=1' in out and 'permission denied to create extension' in out


def test_the_script_hands_back_the_count_of_the_new_database(stubbed):
    ns, out = _run(stubbed)
    assert ns['_cot_fingerprint_parse'](out) == \
        {'tables': 70, 'extensions': ['pgcrypto', 'plpgsql', 'postgis'], 'cot_router_rows': 1234}


# ══ 3. the counts the move compares ═════════════════════════════════════════════════

# The two answers ops #1660's box gave (TAK 5.8, PostgreSQL 18.7): before the move's
# restore, and after it with the old script.
BEFORE = 'ITK_FP|70|pgcrypto,plpgsql,postgis|1234'
AFTER_THE_BUG = 'ITK_FP|61|pgcrypto,plpgsql|-1'


def test_the_counts_name_what_the_bug_lost():
    ns = _load(*HELPERS)
    old, new = ns['_cot_fingerprint_parse'](BEFORE), ns['_cot_fingerprint_parse'](AFTER_THE_BUG)
    assert ns['_cot_fingerprint_problems'](old, new) == [
        'the new database has 61 tables, the old one has 70',
        'extensions missing on the new Server One: postgis',
        'the cot_router table (stored positions) is missing on the new Server One',
    ]


def test_the_counts_catch_lost_rows_and_pass_a_whole_copy():
    ns = _load(*HELPERS)
    p, f = ns['_cot_fingerprint_parse'], ns['_cot_fingerprint_problems']
    assert f(p(BEFORE), p('ITK_FP|70|pgcrypto,plpgsql,postgis|1200')) == \
        ['cot_router has 1200 rows on the new Server One, 1234 on the old one']
    assert f(p(BEFORE), p(BEFORE)) == []
    # An old database that already lost cot_router (an earlier move) has no rows to lose.
    assert f(p(AFTER_THE_BUG), p(AFTER_THE_BUG)) == []


def test_no_count_is_never_a_pass():
    ns = _load(*HELPERS)
    p, f = ns['_cot_fingerprint_parse'], ns['_cot_fingerprint_problems']
    for junk in ('', 'psql: error: connection refused', 'ITK_FP|x|y|z', 'ITK_FP|70|postgis'):
        assert p(junk) is None, junk
    assert f(None, p(BEFORE)) == ['could not count the tables on the old Server One']
    assert f(p(BEFORE), None) == ['could not count the tables on the new Server One after the restore']
    # A psql warning line before the answer does not hide it.
    assert p('could not change directory to "/home/ubuntu": Permission denied\n' + BEFORE)['tables'] == 70


# ══ 4. the move uses all of it, in the right order ═══════════════════════════════════

def test_the_move_counts_first_and_compares_before_it_points_anything_at_the_new_host():
    src = ast.get_source_segment(APP, _node('run_takserver_two_server_db_migrate'))
    i = src.index
    # Counted after TAK is stopped (nothing writing) and before the dump.
    assert i("['systemctl', 'stop', 'takserver']") < i('_ssh_probe(old_s1_cfg, _cot_fingerprint_sh()') < i('pg_dump -Fc')
    # Compared right after the restore, before remote access, CoreConfig and settings change.
    assert i('_two_server_restore_sh(') < i('_cot_fingerprint_problems(old_fp, new_fp)') \
        < i('_setup_server_one(new_s1_cfg') < i("_write_priv('/opt/tak/CoreConfig.xml'") < i('save_settings(settings)')
    # A failed count stops the move, as an error.
    seg = src[i('_cot_fingerprint_problems(old_fp, new_fp)'):i('_setup_server_one(new_s1_cfg')]
    assert "'error': True" in seg and 'return' in seg
    seg = src[i('old_fp = _cot_fingerprint_parse('):i('pg_dump -Fc')]
    assert "'error': True" in seg and 'return' in seg


# ══ 5. the database user name never runs as a command ═════════════════════════════════

def test_a_db_user_with_command_substitution_is_refused_not_run(stubbed, tmp_path):
    """Red on the old builder: it quoted the name with shlex and put it inside
    "CREATE DATABASE cot OWNER ...", so the shell ran the $(...) on the new Server One."""
    ns = _load(*HELPERS)
    marker = tmp_path / 'ran'
    evil = f'martiuser$(touch {marker})'
    try:
        script = ns['_two_server_restore_sh']('/tmp/cot_migrate_infra_tak.dump', 5432, evil, 'cot')
    except ValueError as e:
        assert 'letters, digits and underscore' in str(e)
    else:
        ns['_ssh_probe'](LOCAL, script, timeout=30, stdin_data=PW + '\n')
    assert not marker.exists(), 'the database user name ran as a shell command'
    for bad in (evil, 'x`id`', 'a b', 'x;id', "x'y", 'x"y', '1abc', 'a-b', 'a' * 64):
        with pytest.raises(ValueError):
            ns['_two_server_restore_sh']('/tmp/d.dump', 5432, bad, 'cot')
        with pytest.raises(ValueError):
            ns['_two_server_restore_sh']('/tmp/d.dump', 5432, 'martiuser', bad)


def test_plain_names_pass_and_everything_else_is_named():
    ns = _load(*HELPERS)
    err = ns['_tak_db_ident_error']
    for good in ('martiuser', 'cot', '_x1', 'TAK_user', 'a' * 63):
        assert err({'database': {'user': good, 'name': good}}) is None, good
    assert err({}) is None and err({'database': {}}) is None     # unset = the defaults
    assert 'database user' in err({'database': {'user': '$(id)', 'name': 'cot'}})
    assert 'database name' in err({'database': {'user': 'martiuser', 'name': 'c-o-t'}})


def _save_client(saved):
    import flask
    ns = _load('_PG_IDENT_RE', '_tak_db_ident_error', '_tak_container_external_db_error',
               'takserver_save_deployment_config')
    ns.update({'jsonify': flask.jsonify, 'request': flask.request,
               '_tak_install_method': lambda: 'native',      # ops #2927: the save route asks the box type
               '_normalize_tak_deployment_config': lambda c: c,
               'load_settings': lambda: dict(saved), 'save_settings': saved.update})
    app = flask.Flask('ops1664')
    app.add_url_rule('/save', view_func=ns['takserver_save_deployment_config'], methods=['POST'])
    return app.test_client()


def test_saving_the_settings_refuses_a_name_that_is_not_plain():
    pytest.importorskip('flask')
    saved = {}
    c = _save_client(saved)
    r = c.post('/save', json={'config': {'mode': 'two_server',
                                          'database': {'user': 'martiuser$(id)', 'name': 'cot'}}})
    assert r.status_code == 400 and 'letters, digits and underscore' in r.get_json()['error']
    assert 'tak_deployment' not in saved
    r = c.post('/save', json={'config': {'mode': 'two_server',
                                          'database': {'user': 'martiuser', 'name': 'cot'}}})
    assert r.status_code == 200 and saved['tak_deployment']['database']['user'] == 'martiuser'


def test_every_route_that_saves_the_two_server_config_checks_the_name_first():
    for fn in ('takserver_save_deployment_config', 'takserver_two_server_ensure_ssh_key',
               'takserver_two_server_upload_ssh_key', 'takserver_two_server_open_db_firewall',
               'takserver_two_server_deploy_server_one', 'takserver_two_server_deploy_server_two'):
        src = ast.get_source_segment(APP, _node(fn))
        assert '_tak_db_ident_error(cfg)' in src, fn
        assert src.index('_tak_db_ident_error(cfg)') < src.index('save_settings('), fn


def test_the_move_checks_the_name_before_it_stops_tak_or_starts():
    src = ast.get_source_segment(APP, _node('takserver_two_server_migrate_database_start'))
    assert src.index('_tak_db_ident_error(') < src.index('threading.Thread(')
    src = ast.get_source_segment(APP, _node('run_takserver_two_server_db_migrate'))
    i = src.index
    assert i('_tak_db_ident_error(') < i("['systemctl', 'stop', 'takserver']")
    seg = src[i('_tak_db_ident_error('):i("['systemctl', 'stop', 'takserver']")]
    assert "'error': True" in seg and 'return' in seg
