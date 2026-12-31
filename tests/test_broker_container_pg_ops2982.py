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
"""Broker rulebook: only the console's own commands in its database containers (ops #2982).

`docker exec` into the TAK Server, Authentik and CloudTAK database containers passes only
the shapes the console sends. Three sets of rows:

  * REFUSED: a request the console never sends, each with a control that must pass.
  * SENT: every shape the console sends, this version and 10.0.8 to 10.5.1 (an old
    console runs with the new broker during an update). Must stay ALLOWED.
  * the calls read out of app.py itself, so a new `docker exec` call that the broker
    would refuse fails here and not on a customer box.

Nothing is executed: the rulebook is called directly.
"""

import ast
import base64
import hashlib
import importlib.util
import pathlib
import re
import subprocess
import time

import pytest

import app_ns

REPO = pathlib.Path(__file__).resolve().parent.parent


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_container_pg', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()
APP = ast.parse((REPO / 'app.py').read_text(encoding='utf-8'))

TAK, AK, CT = 'takserver-db', 'authentik-postgresql-1', 'cloudtak-postgis-1'
IDS = {'a1b2c3d4e5f6': '/' + TAK, 'b1b2c3d4e5f6': '/' + AK, 'c1b2c3d4e5f6': '/' + CT, 'd1b2c3d4e5f6': '/nodered'}
RPM, DEB = '/usr/pgsql-15/bin', '/usr/lib/postgresql/17/bin'
SQL = 'SELECT 1'


def _verdict(argv, stdin=None):
    b64 = None if stdin is None else base64.b64encode(stdin).decode()
    return B._evaluate({'op': 'exec', 'argv': argv, 'input_b64': b64})


@pytest.fixture(autouse=True)
def _ids(monkeypatch):
    """`docker inspect` by ID, without docker."""
    def get(path):
        name = IDS.get(path.split('/')[2])
        return {'Name': name} if name else None
    monkeypatch.setattr(B, '_docker_get', get)


def X(*a):
    return ['docker', 'exec', *a]


def PG(*a):
    return X('-u', 'postgres', TAK, *a)


def AKP(*a):
    return X(AK, 'psql', '-U', 'authentik', '-d', 'authentik', *a)


def CTP(*a):
    return X(CT, 'psql', '-U', 'docker', '-d', 'gis', *a)


def AKC(*a):
    return ['docker', 'compose', 'exec', '-T', 'postgresql', *a]


def _const(name):
    for n in APP.body:
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
            v = n.value
            if isinstance(v, ast.Call):         # _CLOUDTAK_ICON_HEAL_SQL: r"""...""".replace(...)
                v = v.func.value
            return ast.literal_eval(v)
    raise AssertionError(f'{name} is not in app.py')


WRAP = 'IFS= read -r PGPASSWORD; export PGPASSWORD; exec "$0" "$@"'
MARTI = ('-h', 'localhost', '-U', 'martiuser', '-d', 'cot')
CT_LOGIN = 'psql -h "$(hostname -i)" -U docker -d gis -tAc "SELECT 1"'
CT_PW = X('-i', CT, 'psql', '-U', 'docker', '-d', 'gis', '-v', 'ON_ERROR_STOP=1')
CT_URL = 'postgres://docker:p%40ss-w0rd@localhost:5432/gis'
CT_COUNT = "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public';"
ALTER = b"ALTER USER docker WITH PASSWORD 'abc123';\n"

DUMP_CMD = '/pg_dump -h localhost -U martiuser -d cot -Fc -f /tmp/cot_dbrefresh.pgdump 2>/tmp/cot_dbrefresh.err'
EXPORT_CMD = ('/pg_dump -h localhost -U martiuser -d cot --data-only --column-inserts --rows-per-insert=500 '
              '--on-conflict-do-nothing --disable-triggers -f /tmp/cot_data.sql 2>/tmp/cot_export.err')
IMPORT_CMD = ('/psql -h localhost -U martiuser -d cot -q -v ON_ERROR_STOP=0 -c "set synchronous_commit = off" '
              '-f /tmp/cot_data.sql >/tmp/cot_import.out 2>/tmp/cot_import.err')


def _detached(tag, cmd, old=False):
    pw = '' if old else f'PGPASSWORD="$(cat /tmp/{tag}.pw)"; rm -f /tmp/{tag}.pw; export PGPASSWORD; '
    return f'{pw}{cmd}; echo $? > /tmp/{tag}.rc'


HEALTH = '/opt/tak/health/takserver-db/critical_file_'
READABLE, WRITE = 'for f; do [ -r "$f" ] || echo "$f"; done', 'printf "%s" "$1" > "$2"'
LIST_BODY = ('# files\n\n/opt/tak/configure.sh\n'
             '# not in this image, skipped by infra-TAK: /usr/share/crypto-policies/back-ends/FIPS/openssl.config\n')
SUMS_BODY = 'a' * 64 + ' */opt/tak/configure.sh\n' + 'b' * 64 + ' */usr/share/crypto-policies/x.config\n'

SENT = [
    # TAK Server database, as postgres (_pg_exec)
    PG('psql', '-tAX', '-d', 'postgres', '-c', SQL), PG('psql', '-tAX', '-d', 'cot', '-p', '5432', '-c', SQL),
    PG('psql', 'cot', '-tAF', '\t', '-c', SQL), PG('psql', '-t', '-A', '-c', SQL),
    PG('psql', '-t', '-A', '-d', 'cot', '-c', SQL), PG('psql', '-q', '-d', 'postgres', '-c', SQL),
    PG('psql', '-tAc', "SELECT pg_database_size('cot')"), PG('createdb', '--owner=martiuser', 'cot'),
    # TAK Server database, default user
    *[X(TAK, *c) for b in (RPM, DEB) for c in (
        (b + '/postgres', '--version'), (b + '/pg_isready', '-q'), ('test', '-x', b + '/psql'),
        ('sh', '-c', b + '/pg_restore --list /tmp/cot_dbrefresh.pgdump | grep -vc "^;"; wc -c < /tmp/cot_dbrefresh.pgdump'))],
    X(TAK, 'df', '-P', '-B1', '/var/lib/postgresql/data'), X(TAK, 'df', '-P', '-B1', '/var/lib/pgsql/15/data'),
    X(TAK, 'head', '-c', '300', '/tmp/cot_dbrefresh.err'), X(TAK, 'head', '-c', '300', '/tmp/cot_export.err'),
    X(TAK, 'rm', '-f', '/tmp/cot_dbrefresh.pgdump', '/tmp/cot_dbrefresh.err'),
    X(TAK, 'rm', '-f', '/tmp/cot_data.sql'), X(TAK, 'wc', '-c', '/tmp/cot_data.sql'),
    X(TAK, 'grep', '-c', '^INSERT INTO', '/tmp/cot_data.sql'),
    *[X(TAK, *c) for t in ('cot_dbrefresh', 'cot_export', 'cot_import') for c in (
        ('rm', '-f', f'/tmp/{t}.rc'), ('rm', '-f', f'/tmp/{t}.pw'), ('cat', f'/tmp/{t}.rc'))],
    *[X('-i', TAK, 'sh', '-c', f'umask 077; cat > /tmp/{t}.pw') for t in ('cot_dbrefresh', 'cot_export', 'cot_import')],
    *[X('-d', TAK, 'sh', '-c', _detached(t, b + c)) for b in (RPM, DEB) for t, c in (
        ('cot_dbrefresh', DUMP_CMD), ('cot_export', EXPORT_CMD), ('cot_import', IMPORT_CMD))],
    X('-i', TAK, 'sh', '-c', WRAP, RPM + '/psql', *MARTI, '-tAX', '-c', SQL),
    X(TAK, 'sh', '-c', "grep -c 'ERROR' /tmp/cot_import.err; grep 'ERROR' /tmp/cot_import.err | cut -c1-150 "
                       "| sort | uniq -c | sort -rn | head -8"),
    X('-u', '0', TAK, 'sh', '-c', 'chown postgres:0 /tmp/cot_data.sql && chmod 640 /tmp/cot_data.sql'),
    X(TAK, 'sh', '-c', _const('_TAK_DB_STALE_LOCK_PROBE')),
    # the same, 10.2.0 to 10.3.0
    X('-e', 'PGPASSWORD=x y=z', TAK, RPM + '/psql', *MARTI, '-tAX', '-c', SQL),
    *[X('-d', '-e', 'PGPASSWORD=x', TAK, 'sh', '-c', _detached(t, RPM + c, old=True)) for t, c in (
        ('cot_export', EXPORT_CMD), ('cot_import', IMPORT_CMD))],
    # TAK Server database, the repair of the image's own health check (10.2.14 and later)
    X(TAK, 'cat', HEALTH + 'list.txt'), X(TAK, 'cat', HEALTH + 'checksums.txt'),
    X(TAK, 'bash', '-c', READABLE, '_', '/opt/tak/configure.sh', '/usr/share/x'),
    X(TAK, 'bash', '-c', WRITE, '_', LIST_BODY, HEALTH + 'list.txt'),
    X(TAK, 'bash', '-c', WRITE, '_', SUMS_BODY, HEALTH + 'checksums.txt'),
    X(TAK, 'sha256sum', '-c', HEALTH + 'checksums.txt'), X(TAK, 'sha256sum', '-b', '/usr/share/crypto-policies/x.config'),
    # Authentik database
    AKP('-tA', '-c', SQL), AKP('-t', '-A', '-c', SQL), AKP('-tAc', SQL), AKP('-tAF,', '-c', SQL),
    AKP('-tA', '-F', '|', '-c', SQL), AKP('-c', 'ALTER SYSTEM RESET ALL', '-c', 'SELECT pg_reload_conf()'),
    X(AK, 'psql', '-U', 'authentik', '-t', '-A', '-c', SQL), X(AK, 'psql', '-U', 'authentik', '-c', SQL),
    X('-i', AK, 'psql', '-U', 'authentik', '-d', 'authentik', '-tAc', SQL),
    *[X('-e', 'PGOPTIONS=' + o, AK, 'psql', '-U', 'authentik', '-d', 'authentik', '-c', SQL) for o in (
        '-c statement_timeout=0', '-c statement_timeout=10000', '-c lock_timeout=30000 -c statement_timeout=0')],
    X(AK, 'pg_isready', '-U', 'authentik'), AKC('pg_isready'), AKC('pg_isready', '-d', 'authentik', '-U', 'authentik'),
    AKC('psql', '-U', 'authentik', '-d', 'authentik', '-c', 'ALTER SYSTEM RESET ALL;'),
    AKC('psql', '-U', 'authentik', '-d', 'authentik', '-c', 'SELECT pg_reload_conf();'),
    # CloudTAK database
    CTP('-tAc', SQL), CTP('-c', SQL), CTP('-v', 'ON_ERROR_STOP=1', '-tAc', SQL),
    CTP('-v', 'ON_ERROR_STOP=1', '-c', _const('_CLOUDTAK_ICON_HEAL_SQL')),
    CTP('-c', "ALTER USER docker WITH PASSWORD 'abc'"),                                 # 10.1.85 to 10.3.0
    X('-i', 'c1b2c3d4e5f6', 'sh', '-c', 'IFS= read -r PGPASSWORD; export PGPASSWORD; ' + CT_LOGIN),
    X('-e', 'PGPASSWORD=x', 'c1b2c3d4e5f6', 'sh', '-c', CT_LOGIN),                      # 10.1.85 to 10.3.0
    X('c1b2c3d4e5f6', 'sh', '-c', 'pg_isready -h "$(hostname -i)" -U docker -q'),
    X(CT, 'sh', '-c', _const('_CT_POSTGIS_EXT_UPGRADE_SH')), X('-i', CT, 'sh', '-c', _const('_CT_DB_LOGIN_SH')),
    X(CT, 'pg_dump', '-d', CT_URL), X(CT, 'psql', '-d', CT_URL, '-t', '-c', CT_COUNT),   # cloudtak.sh update
    # found by its image: any database container by ID
    *[X(i, *c) for i in IDS for c in (('postgres', '--version'), ('pg_isready', '-q'))],
    # not one of the three containers: this rule says nothing
    X('nodered', 'sh', '-c', 'id'), X('d1b2c3d4e5f6', 'sh', '-c', 'id'), X('authentik-pgbouncer-1', 'sh', '-c', 'x'),
    X('-u', 'postgres', 'wo_db', 'sh', '-c', 'x'), X('tak-portal-postgres', 'psql', '-U', 'takportal', '-c', SQL),
    ['docker', 'compose', 'exec', '-T', 'api', 'sh', '-c', 'x'], ['docker', 'compose', 'exec', '-T', 'postgres', 'psql'],
]

# (what, request the console never sends, stdin, CONTROL: the nearest shape it does send)
C_PG, C_AK, C_CT = PG('psql', '-tAc', SQL), AKP('-tAc', SQL), CTP('-tAc', SQL)
OWN = X(TAK, 'cat', '/tmp/cot_export.rc')
H_WRITE = X(TAK, 'bash', '-c', WRITE, '_', LIST_BODY, HEALTH + 'list.txt')


def _sql(what, sql):
    return (what, PG('psql', '-tAc', sql), None, C_PG)


def _health(what, line, name='list.txt', body=LIST_BODY):
    def call(text):
        return X(TAK, 'bash', '-c', WRITE, '_', text, HEALTH + name)
    return (f'health: {what}, {name}', call(body + line + '\n'), None, call(body + '# files, 2 of them\n'))


def _sum(what, path):
    return (f'sha256sum: {what}', X(TAK, 'sha256sum', '-b', path), None,
            X(TAK, 'sha256sum', '-b', '/usr/share/crypto-policies/x.config'))


REFUSED = [
    ('shell as postgres', PG('bash', '-c', 'id'), None, C_PG),
    ('sh as postgres', PG('sh', '-c', 'id'), None, C_PG),
    ('attached -u', X('-upostgres', TAK, 'sh', '-c', 'id'), None, X('-upostgres', TAK, 'psql', '-tAc', SQL)),
    ('-u=', X('--user=postgres', TAK, 'sh', '-c', 'id'), None, X('--user=postgres', TAK, 'psql', '-tAc', SQL)),
    ('repeated -u', X('-u', '0', '-u', 'postgres', TAK, 'psql', '-tAc', SQL), None, C_PG),
    ('other OS user', X('-u', 'root', TAK, 'psql', '-tAc', SQL), None, C_PG),
    ('pg_dumpall', PG('pg_dumpall'), None, C_PG), ('dropdb', PG('dropdb', 'cot'), None, C_PG),
    ('pg_basebackup', PG('pg_basebackup', '-D', '/tmp/x'), None, C_PG),
    ('createdb, other owner', PG('createdb', '--owner=x', 'cot'), None, PG('createdb', '--owner=martiuser', 'cot')),
    ('createdb, other name', PG('createdb', '--owner=martiuser', 'x'), None, PG('createdb', '--owner=martiuser', 'cot')),
    ('psql by path', PG('/tmp/x/psql', '-c', SQL), None, C_PG),
    ('psql -f', PG('psql', '-f', '/tmp/x.sql'), None, C_PG), ('psql -o', PG('psql', '-o', '/tmp/x', '-c', SQL), None, C_PG),
    ('psql -tAo bundle', PG('psql', '-tAo/tmp/x', '-c', SQL), None, C_PG),
    ('psql long option', PG('psql', '--fil=/tmp/x.sql', '-c', SQL), None, C_PG),
    ('psql, no -c', X('-i', '-u', 'postgres', TAK, 'psql'), b'SELECT 1;', C_PG),
    ('psql, connection string', PG('psql', 'host=192.0.2.1 dbname=cot', '-c', SQL), None, PG('psql', 'cot', '-tAc', SQL)),
    ('psql -d connection string', PG('psql', '-d', 'service=x', '-c', SQL), None, C_PG),
    ('meta-command', PG('psql', '-c', '\\! id'), None, C_PG), ('meta-command, space', PG('psql', '-c', ' \n\\! id'), None, C_PG),
    ('COPY PROGRAM', PG('psql', '-c', "COPY (select 1) TO PROGRAM 'id'"), None, C_PG),
    ('COPY to a file', PG('psql', '-c', "copy t to '/tmp/x'"), None, C_PG),
    ('COPY from a file, E string', PG('psql', '-c', "COPY t\nFROM\nE'/etc/passwd'"), None, C_PG),
    ('COPY, nested comment', PG('psql', '-c', "COPY t FROM /* /* */ */ '/etc/passwd'"), None, C_PG),
    ('COPY, line comment', PG('psql', '-c', "COPY t FROM --x\n'/etc/passwd'"), None, C_PG),
    ('COPY in the second -c', PG('psql', '-c', SQL, '-c', "COPY t TO PROGRAM 'id'"), None, C_PG),
    ('file function', PG('psql', '-c', "select pg_read_file('/etc/passwd')"), None, C_PG),
    ('escaped name', PG('psql', '-c', "select U&\"pg\\005fread_file\"('/etc/passwd')"), None, C_PG),
    ('ALTER SYSTEM SET', PG('psql', '-c', "ALTER SYSTEM SET archive_command = 'id'"), None, C_PG),
    ('-e PATH', X('-e', 'PATH=/tmp/x', '-u', 'postgres', TAK, 'psql', '-c', SQL), None, C_PG),
    ('-e name only', X('-e', 'PGPASSWORD', TAK, 'cat', '/tmp/cot_export.rc'), None, X('-e', 'PGPASSWORD=x', TAK, 'cat', '/tmp/cot_export.rc')),
    ('-w', X('-w', '/tmp', '-u', 'postgres', TAK, 'psql', '-c', SQL), None, C_PG),
    ('leading slash', X('-u', 'postgres', '/' + TAK, 'sh', '-c', 'id'), None, X('-u', 'postgres', '/' + TAK, 'psql', '-tAc', SQL)),
    ('path in the name', X('-u', 'postgres', 'x/../' + TAK, 'sh', '-c', 'id'), None, C_PG),
    ('-- before the name', X('-u', 'postgres', '--', TAK, 'sh', '-c', 'id'), None, X('-u', 'postgres', '--', TAK, 'psql', '-tAc', SQL)),
    ('container exec', ['docker', 'container', 'exec', '-u', 'postgres', TAK, 'sh', '-c', 'id'], None, ['docker', 'container', *PG('psql', '-tAc', SQL)[1:]]),
    ('by ID', X('-u', 'postgres', 'a1b2c3d4e5f6', 'sh', '-c', 'id'), None, X('-u', 'postgres', 'a1b2c3d4e5f6', 'psql', '-tAc', SQL)),
    ('default user: psql', X(TAK, 'psql', '-c', SQL), None, C_PG), ('default user: shell', X(TAK, 'sh', '-c', 'id'), None, OWN),
    ('no command', X(TAK), None, OWN), ('cat another file', X(TAK, 'cat', '/etc/shadow'), None, OWN),
    ('cat, newline', X(TAK, 'cat', '/tmp/cot_export.rc\n'), None, OWN),
    ('rm another file', X(TAK, 'rm', '-f', '/var/lib/x'), None, X(TAK, 'rm', '-f', '/tmp/cot_data.sql')),
    ('wrapper, other program', X('-i', TAK, 'sh', '-c', WRAP, '/bin/sh', '-c', 'id'), None, X('-i', TAK, 'sh', '-c', WRAP, RPM + '/psql', *MARTI, '-tAX', '-c', SQL)),
    ('wrapper, COPY PROGRAM', X('-i', TAK, 'sh', '-c', WRAP, RPM + '/psql', *MARTI, '-tAX', '-c', "copy t to program 'id'"), None, X('-i', TAK, 'sh', '-c', WRAP, RPM + '/psql', *MARTI, '-tAX', '-c', SQL)),
    ('uid 0: shell', X('-u', '0', TAK, 'sh', '-c', 'id'), None, OWN), ('uid 0: own command', X('-u', '0', TAK, 'cat', '/tmp/cot_export.rc'), None, OWN),
    ('detached: other script', X('-d', TAK, 'sh', '-c', 'id'), None, X('-d', TAK, 'sh', '-c', _detached('cot_export', RPM + EXPORT_CMD))),
    ('detached: more text', X('-d', TAK, 'sh', '-c', _detached('cot_export', RPM + EXPORT_CMD) + '; id'), None, X('-d', TAK, 'sh', '-c', _detached('cot_export', RPM + EXPORT_CMD))),
    ('detached: wrong tag', X('-d', TAK, 'sh', '-c', _detached('cot_import', RPM + EXPORT_CMD)), None, X('-d', TAK, 'sh', '-c', _detached('cot_import', RPM + IMPORT_CMD))),
    ('health: other script', X(TAK, 'bash', '-c', 'id', '_', 'x'), None, X(TAK, 'bash', '-c', READABLE, '_', 'x')),
    ('health: write elsewhere', X(TAK, 'bash', '-c', WRITE, '_', LIST_BODY, '/opt/tak/health/takserver-db/health_check.sh'), None, H_WRITE),
    ('health: one word more', X(*H_WRITE[2:], 'x'), None, H_WRITE), ('health: as postgres', PG(*H_WRITE[3:]), None, H_WRITE),
    ('health: list line runs a program', X(TAK, 'bash', '-c', WRITE, '_', '/x -o -v a[$(id)]\n', HEALTH + 'list.txt'), None, H_WRITE),
    ('health: sums, other text', X(TAK, 'bash', '-c', WRITE, '_', 'id\n', HEALTH + 'checksums.txt'), None, X(TAK, 'bash', '-c', WRITE, '_', SUMS_BODY, HEALTH + 'checksums.txt')),
    ('health: sha256sum -c elsewhere', X(TAK, 'sha256sum', '-c', '/tmp/x'), None, X(TAK, 'sha256sum', '-c', HEALTH + 'checksums.txt')),
    ('Authentik: health repair', X(AK, 'cat', HEALTH + 'list.txt'), None, X(TAK, 'cat', HEALTH + 'list.txt')),
    ('Authentik: shell', X(AK, 'bash', '-c', 'id'), None, C_AK), ('Authentik: compose shell', AKC('bash', '-c', 'id'), None, AKC('pg_isready')),
    ('Authentik: compose by index', ['docker', 'compose', 'exec', '--index', '1', '-T', 'postgresql', 'pg_isready'], None, AKC('pg_isready')),
    ('Authentik: pg_isready host', X(AK, 'pg_isready', '-h', '192.0.2.1'), None, X(AK, 'pg_isready', '-U', 'authentik')),
    ('Authentik: other user', X(AK, 'psql', '-U', 'postgres', '-c', SQL), None, C_AK), ('Authentik: no user', X(AK, 'psql', '-c', SQL), None, C_AK),
    ('Authentik: second -U', AKP('-U', 'x', '-c', SQL), None, C_AK), ('Authentik: as root', X('-u', '0', AK, 'psql', '-U', 'authentik', '-c', SQL), None, C_AK),
    ('Authentik: COPY PROGRAM', AKP('-c', "COPY (select 1) TO PROGRAM 'id'"), None, C_AK),
    ('Authentik: pg_restore', X('-i', AK, 'pg_restore', '-U', 'authentik', '-d', 'authentik'), b'x', C_AK),
    ('Authentik: other PGOPTIONS', X('-e', 'PGOPTIONS=-c session_preload_libraries=x', AK, 'psql', '-U', 'authentik', '-c', SQL), None, X('-e', 'PGOPTIONS=-c statement_timeout=0', AK, 'psql', '-U', 'authentik', '-c', SQL)),
    ('CloudTAK: shell', X(CT, 'bash', '-c', 'id'), None, C_CT), ('CloudTAK: by ID', X('c1b2c3d4e5f6', 'bash', '-c', 'id'), None, C_CT),
    ('CloudTAK: COPY PROGRAM', CTP('-c', "COPY (select 1) TO PROGRAM 'id'"), None, C_CT),
    ('CloudTAK: other -v', CTP('-v', 'x=1', '-c', SQL), None, CTP('-v', 'ON_ERROR_STOP=1', '-c', SQL)),
    ('CloudTAK: cloudtak.sh restore', X('-i', CT, 'psql', '-d', CT_URL), b'SELECT 1;', X(CT, 'pg_dump', '-d', CT_URL)),
    ('CloudTAK: count, other SQL', X(CT, 'psql', '-d', CT_URL, '-t', '-c', SQL), None, X(CT, 'psql', '-d', CT_URL, '-t', '-c', CT_COUNT)),
    ('CloudTAK: dump elsewhere', X(CT, 'pg_dump', '-d', 'postgres://a:b@192.0.2.1:5432/gis'), None, X(CT, 'pg_dump', '-d', CT_URL)),
    ('CloudTAK: dump to a file', X(CT, 'pg_dump', '-d', CT_URL, '-f', '/tmp/x'), None, X(CT, 'pg_dump', '-d', CT_URL)),
    ('CloudTAK: stdin, other SQL', CT_PW, b"COPY (select 1) TO PROGRAM 'id';\n", C_CT),
    ('CloudTAK: stdin, second statement', CT_PW, ALTER + b'\\! id\n', C_CT),
    ('CloudTAK: stdin, none', CT_PW, None, C_CT),
    # Security's follow-ups on PR 1355: SQL that loads code or changes the server's settings
    _sql('CREATE EXTENSION', 'CREATE EXTENSION adminpack'),
    _sql('CREATE EXTENSION, any name', 'create\n extension if not exists x'),
    _sql('CREATE EXTENSION, comment', 'create/**/extension x'),
    _sql('CREATE EXTENSION, line comment', 'create --x\nextension x'),
    _sql('CREATE EXTENSION after a comment mark in a string', "select '--'; create extension x"),
    _sql('CREATE EXTENSION between two marks in strings', "select '/*'; create extension x; select '*/'"),
    _sql('CREATE EXTENSION in a DO block', "do $$ begin execute 'create extension x'; end $$"),
    _sql('ALTER EXTENSION', 'alter extension x update'),
    _sql('LOAD', "LOAD '/tmp/x.so'"), _sql('LOAD, no space', "load'/tmp/x.so'"), _sql('LOAD, E string', "load E'/tmp/x'"),
    _sql('LOAD, dollar quotes', 'load $$/tmp/x$$'), _sql('LOAD, comment', "load/**/'/tmp/x'"),
    _sql('LOAD in a DO block', "do $$ begin execute 'load ''/tmp/x'''; end $$"),
    _sql('ALTER SYSTEM, comment', "alter system/**/set archive_command = 'id'"),
    _sql('ALTER SYSTEM, comment before SYSTEM', "alter/**/system set archive_command = 'id'"),
    _sql('ALTER SYSTEM RESET in the TAK database', 'ALTER SYSTEM RESET ALL'),
    _sql('SET dynamic_library_path', "set dynamic_library_path = '/tmp'"),
    _sql('set_config', "select set_config('dynamic_library_path', '/tmp', false)"),
    _sql('preload for a role', "alter role martiuser set session_preload_libraries = 'x'"),
    _sql('preload, local', "set local_preload_libraries = 'x'"),
    _sql('adminpack function', "select adminpack.pg_file_write('/tmp/x', 'y', false)"),
    _sql('pg_file_write', "select pg_file_write('/tmp/x', 'y', false)"),
    _sql('file_fdw', 'create server s foreign data wrapper file_fdw'),
    _sql('pltclu', "do language pltclu 'exec id'"), _sql('pg_stat_file', "select pg_stat_file('/etc/passwd')"),
    _sql('pg_ls_*', 'select pg_ls_logdir()'),
    _sql('LANGUAGE C', "create function f() returns int as '/tmp/x', 'f' language c"),
    _sql('LANGUAGE C, quoted', "create function f() returns int as '/tmp/x', 'f' language'C'"),
    _sql('LANGUAGE C, name in quotes', "create function f() returns int as '/tmp/x', 'f' language\"c\""),
    _sql('LANGUAGE C, comment', "create function f() returns int as '/tmp/x', 'f' language/**/c"),
    _sql('LANGUAGE internal', "create function f(oid, text) returns int language internal as 'be_lo_export'"),
    _sql('replication slot', "select pg_create_logical_replication_slot('s', '/tmp/x')"),
    ('Authentik: CREATE EXTENSION', AKP('-c', 'create extension x'), None, C_AK),
    ('Authentik: ALTER SYSTEM RESET and more', AKP('-c', "ALTER SYSTEM RESET ALL; ALTER SYSTEM SET x = 'y'"), None,
     AKP('-c', 'ALTER SYSTEM RESET ALL')),
    ('Authentik: ALTER SYSTEM RESET, one setting', AKP('-c', 'ALTER SYSTEM RESET x'), None, AKP('-c', 'ALTER SYSTEM RESET ALL')),
    ('CloudTAK: LOAD', CTP('-c', "load '/tmp/x'"), None, C_CT),
    ('CloudTAK: ALTER SYSTEM RESET', CTP('-c', 'ALTER SYSTEM RESET ALL'), None, C_CT),
    # a comment line of the health files holds no shell characters
    *[_health(f'comment with {c}', f'# a {c} b', n, b) for c in ('$(id)', '`id`', '"', "'", ';', '&', '|', '<', '>', '(', ')', '\t', '\u00e9')
      for n, b in (('list.txt', LIST_BODY), ('checksums.txt', SUMS_BODY))],
    # sha256sum -b: a file of the image, not of /opt/tak
    _sum('/opt/tak', '/opt/tak/x'), _sum('/opt/tak itself', '/opt/tak'), _sum('two slashes', '//opt/tak/x'),
    _sum('two slashes inside', '/opt//tak/x'), _sum('parent', '/../opt/tak/x'), _sum('parent inside', '/usr/../opt/tak/x'),
    _sum('dot', '/./opt/tak/x'), _sum('dot inside', '/opt/./tak/x'), _sum('/proc', '/proc/self/root/opt/tak/x'),
    _sum('not absolute', 'opt/tak/x'),
]


@pytest.mark.parametrize('what,argv,stdin,control', REFUSED, ids=[r[0] for r in REFUSED])
def test_request_the_console_never_sends_is_refused(what, argv, stdin, control):
    assert _verdict(control)[0] == 'ALLOW', 'the control must pass'
    assert _verdict(argv, stdin)[0] == 'DENY'


@pytest.mark.parametrize('argv', SENT, ids=[f'{i}-{"_".join(a[2:5])[:50]}' for i, a in enumerate(SENT)])
def test_shape_the_console_sends_is_allowed(argv):
    assert _verdict(argv) == ('ALLOW', '')


def test_password_statement_on_standard_input():
    assert _verdict(CT_PW, ALTER)[0] == 'ALLOW'
    assert B._evaluate({'op': 'exec', 'argv': CT_PW, 'input_b64': '***'})[0] == 'DENY'


def test_unreadable_container_id_is_refused(monkeypatch):
    def get(path):
        raise B.Denied('no answer')
    monkeypatch.setattr(B, '_docker_get', get)
    assert _verdict(X('a1b2c3d4e5f6', 'pg_isready', '-q'))[0] == 'DENY'
    assert _verdict(C_PG)[0] == 'ALLOW'         # by name: no docker call


def test_refusal_does_not_repeat_sql_or_a_password():
    for argv, stdin in ((PG('psql', '-c', "COPY t TO PROGRAM 's3cret'"), None), (CT_PW, b"x 's3cret'"),
                        (X('-e', 'X=s3cret', TAK, 'psql'), None), (X(CT, 'pg_dump', '-d', 'postgres://a:s3cret@x/y'), None)):
        verdict, reason = _verdict(argv, stdin)
        assert verdict == 'DENY' and 's3cret' not in reason


def test_sql_check_is_fast_on_long_text():
    t = time.monotonic()
    for text in ('copy ' * 25000, 'copy t from ' + '/**/ ' * 25000, 'copy ' + 'to   ' * 25000, 'copy to' + ' ' * 120000,
                 *['/**/' + w * 25000 for w in ('create ', 'alter ', 'load ', 'language ', '/**/', '-- ')],
                 *[w + ' ' * 120000 for w in ('create', 'alter', 'load', 'language')]):
        B._pgx_sql_denied(text)
    _verdict(X(TAK, 'sha256sum', '-b', '/a/.' * 30000))
    _verdict(X(TAK, 'bash', '-c', WRITE, '_', '# ' + 'a ' * 60000 + '$', HEALTH + 'list.txt'))
    assert time.monotonic() - t < 2


@pytest.mark.parametrize('name,kind', [('_TAK_DB_STALE_LOCK_PROBE', 'tak'), ('_CT_POSTGIS_EXT_UPGRADE_SH', 'cloudtak'),
                                       ('_CT_DB_LOGIN_SH', 'cloudtak')])
def test_script_in_app_py_has_its_hash_in_the_broker(name, kind):
    """Changed the script? ADD the new hash to _PGX_SCRIPT_SHA256 and keep the old one."""
    assert hashlib.sha256(_const(name).encode()).hexdigest() in B._PGX_SCRIPT_SHA256[kind]


# ---- the calls in app.py itself -------------------------------------------------------
_VARS = {'pgbin': RPM, 'd': RPM, 'dump': '/tmp/cot_dbrefresh.pgdump', 'err': '/tmp/cot_dbrefresh.err',
         'path': '/var/lib/postgresql/data', '_TAK58_EXPORT_IN_CONTAINER': '/tmp/cot_data.sql',
         'TAK_DB_CONTAINER': TAK, '_CT_DB_CONTAINER': CT}


def _text(node):
    if isinstance(node, ast.Constant):
        return str(node.value)
    if isinstance(node, ast.JoinedStr):
        return ''.join(_text(v) for v in node.values)
    if isinstance(node, ast.FormattedValue):
        return _text(node.value)
    if isinstance(node, ast.Subscript):         # f['pgbin']
        return _VARS.get(_text(node.slice), SQL)
    if isinstance(node, ast.Name):
        if node.id in ('_TAK_DB_STALE_LOCK_PROBE', '_CT_POSTGIS_EXT_UPGRADE_SH', '_CT_DB_LOGIN_SH'):
            return _const(node.id)
        return _VARS.get(node.id, SQL)
    return SQL


def test_each_call_in_app_py_is_allowed():
    calls = []
    for n in ast.walk(APP):
        if isinstance(n, ast.List) and [getattr(e, 'value', None) for e in n.elts[:2]] == ['docker', 'exec']:
            argv = [_text(e) for e in n.elts]
            if {TAK, AK, CT} & set(argv):
                calls.append((n.lineno, argv))
    assert len(calls) > 40
    bad = []
    for line, argv in calls:
        if argv[-4:] == ['-U', 'authentik', '-d', 'authentik']:
            argv = argv + ['-c', SQL]           # a base list: the caller adds -c
        if argv[-1] == AK or argv[-1] == TAK or argv[-1] == CT:
            continue                            # a base list: the caller adds the command
        if _verdict(argv)[0] != 'ALLOW':
            bad.append((line, _verdict(argv)[1]))
    assert not bad, bad


def test_health_check_repair_is_allowed():
    """The repair puts the container name in a variable, so the scan above cannot see its
    calls. Run it on a fake container and ask the broker about each call it makes."""
    files = {'list.txt': '/opt/tak/configure.sh\n/usr/share/gone.config\n/usr/share/new.config\n',
             'checksums.txt': 'a' * 64 + ' */opt/tak/configure.sh\n' + 'b' * 64 + ' */usr/share/new.config\n'}
    calls = []

    def run(argv, **kw):
        if argv[:2] != ['docker', 'exec']:
            return subprocess.CompletedProcess(argv, 0, 'true\n', '')
        name, cmd, out, rc = argv[2], argv[3:], '', 0
        if name == TAK:
            calls.append(argv)
        key = cmd[-1].rsplit('critical_file_', 1)[-1]
        if cmd[0] == 'cat':
            out, rc = files.get(key, ''), 0 if key in files else 1
        elif cmd[0] == 'bash' and cmd[2] == READABLE:
            out = '/usr/share/gone.config\n'
        elif cmd[0] == 'bash' and name == TAK:
            files[key] = cmd[4]
        elif cmd[:2] == ['sha256sum', '-c']:
            out, rc = '/opt/tak/configure.sh: OK\n/usr/share/new.config: FAILED\n', 1
        elif cmd[:2] == ['sha256sum', '-b']:
            out = 'c' * 64 + ' *' + cmd[2] + '\n'
        return subprocess.CompletedProcess(argv, rc, out, '')

    fake = type('S', (), {'run': staticmethod(run), 'CompletedProcess': subprocess.CompletedProcess})
    ns = app_ns.load('_tak_repair_container_healthchecks', subprocess=fake, _sudo_wrap=lambda a: a)
    assert ns['_tak_repair_container_healthchecks']() is True
    assert len(calls) == 7 and 'c' * 64 in files['checksums.txt']       # each kind of call was made
    assert [c[3:6] for c in calls if _verdict(c)[0] != 'ALLOW'] == []


# Functions that take the container from a variable, and may reach a database container. Their
# shapes are in SENT. `_stack_*` and `_tak_rollback`: a root console only, no broker. The last
# line: another container (TAK Portal's own database, CloudTAK's API).
_VARIABLE_CONTAINER = {
    '_pg_container_version', '_pg_wait_healthy', '_cloudtak_sync_postgis_password', '_cloudtak_db_login',
    '_cloudtak_postgis_extensions_upgrade', '_authentik_fix_ldap_flow_recursion', '_tak58_container_run_detached',
    '_tak58_container_pgbin', '_tak58_container_psql', '_tak58_container_export', '_tak58_container_import',
    '_tak_repair_container_healthchecks', '_stack_pg_dump_priv', '_stack_pg_swap_restore', '_stack_restore', '_tak_rollback',
    '_diag_takportal_authentik', '_idp_bridge_portal_db', 'run_cloudtak_redeploy',
}
_PG_WORD = re.compile(r'postgis|postgres|psql|pg_|\bcot\b|_TAK58_EXPORT|_CT_DB|cot_|TAK_DB|_TAK_HEALTH_DIRS')


def test_no_new_database_call_with_the_container_in_a_variable():
    """A new one? Add its shape to the broker and to SENT, then its function here."""
    found = set()
    for fn in APP.body:
        if not isinstance(fn, ast.FunctionDef):
            continue
        for n in ast.walk(fn):
            if isinstance(n, ast.List) and [getattr(e, 'value', None) for e in n.elts[:2]] == ['docker', 'exec']:
                rest = [e for e in n.elts[2:] if not (isinstance(e, ast.Constant) and str(e.value) in ('-i', '-d', '-u', '0', 'postgres'))]
                if rest and isinstance(rest[0], ast.Name) and rest[0].id.islower() and _PG_WORD.search(ast.unparse(fn)):
                    found.add(fn.name)
    assert '_tak_repair_container_healthchecks' in found
    assert found <= _VARIABLE_CONTAINER, found - _VARIABLE_CONTAINER
