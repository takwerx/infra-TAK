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
"""Restoring an Authentik dump must replace the database, not lay it over the old one (ops #1751).

`pg_restore --clean --if-exists` removes only the objects that are IN the dump. A database that a newer
Authentik release family migrated keeps its newer tables, 2026.8.7 then starts, and the next Update
fails with `relation "authentik_admin_systemsettings" already exists` (found on a real box, ops #1742).

The broker's `stack_pg_restore` op (non-root consoles) and the console's own fallback (root consoles)
now restore into a NEW database and swap it in only when it worked. Both run here against a model of
the Postgres container that keeps what `--clean` really does: a table that is not in the dump stays.
"""

import ast
import importlib.util
import json
import pathlib
import subprocess as _real_subprocess
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
CONTAINER = 'authentik-postgresql-1'

OLD_TABLES = {'authentik_core_user', 'authentik_core_group', 'django_migrations'}
NEW_TABLES = {'authentik_admin_systemsettings'}                   # only 2026.11 has this one


class FakePg:
    """Databases as {name: {'tables': set, 'migrations': int}}. Understands the few statements the
    restore sends. `pg_restore --clean` drops the dump's tables and makes them again, and leaves any
    other table alone, as Postgres does."""

    def __init__(self, live_tables, live_migrations=4, restore_rc=0):
        self.dbs = {'postgres': {'tables': set(), 'migrations': 0},
                    'authentik': {'tables': set(live_tables), 'migrations': live_migrations}}
        self.calls, self.restore_rc = [], restore_rc

    def run(self, argv, stdin=None, **kw):
        a = [str(x) for x in argv]
        self.calls.append(a)
        out = lambda rc=0, o='', e='': _real_subprocess.CompletedProcess(a, rc, o if kw.get('text') else o.encode(),
                                                                          e if kw.get('text') else e.encode())
        assert a[1] == 'exec', a
        rest = a[2:]
        if rest[0] == '-i':
            rest = rest[1:]
        cmd = rest[1]
        if cmd == 'psql':
            db = rest[rest.index('-d') + 1]
            sqls = [rest[i + 1] for i, x in enumerate(rest) if x == '-c']
            for sql in sqls:
                r = self.sql(db, sql)
                if r is not None:
                    return out(1, '', r)
            if sqls and sqls[-1].startswith('SELECT count'):
                return out(0, '%d\n' % self.dbs[db]['migrations'])
            return out()
        if cmd == 'pg_restore':
            return self.pg_restore(rest, stdin, out)
        raise AssertionError(a)

    def sql(self, db, sql):
        w = sql.split()
        if sql.startswith('DROP DATABASE IF EXISTS'):
            self.dbs.pop(w[4], None)
        elif sql.startswith('DROP DATABASE'):
            if w[2] not in self.dbs:
                return 'database "%s" does not exist' % w[2]
            del self.dbs[w[2]]
        elif sql.startswith('CREATE DATABASE'):
            self.dbs[w[2]] = {'tables': set(), 'migrations': 0}
        elif sql.startswith('ALTER DATABASE'):
            if w[2] not in self.dbs or w[5] in self.dbs:
                return 'cannot rename'
            self.dbs[w[5]] = self.dbs.pop(w[2])
        elif sql.startswith('SELECT count'):
            if db not in self.dbs:
                return 'database "%s" does not exist' % db
        return None

    def pg_restore(self, rest, stdin, out):
        target = rest[rest.index('-d') + 1]
        data = stdin.read() if stdin else b''
        try:
            dump = json.loads(data)
        except ValueError:
            return out(1, '', 'pg_restore: error: input file does not appear to be a valid archive')
        if self.restore_rc not in (0, 1):
            return out(self.restore_rc, '', 'pg_restore: error: out of memory')
        db = self.dbs[target]
        clean = '--clean' in rest
        db['tables'] = (db['tables'] if clean else set()) | set(dump['tables'])
        db['migrations'] = dump['migrations']
        return out(self.restore_rc)


def _dump(tmp_path, tables=OLD_TABLES, migrations=3):
    d = tmp_path / 'authentik-family-move-20261203-201500'
    d.mkdir()
    f = d / 'authentik.pgdump'
    f.write_text(json.dumps({'tables': sorted(tables), 'migrations': migrations}))
    (d / 'authentik.pgdump.hmac').write_text('good\n')
    return f


# ── the broker (non-root consoles) ───────────────────────────────────────────

def _broker(monkeypatch, tmp_path, fake):
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops1751', REPO / 'broker' / 'takwerx_broker.py')
    B = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(B)
    monkeypatch.setattr(B, 'STACK_BACKUP_DIR', str(tmp_path))
    monkeypatch.setattr(B, '_dump_hmac', lambda p: 'good')
    monkeypatch.setattr(B.shutil, 'which', lambda *a, **k: 'docker')
    monkeypatch.setattr(B.subprocess, 'run', fake.run)
    return B


def _restore(B, path, container=CONTAINER):
    return B._do_stack_pg_restore({'op': 'stack_pg_restore', 'container': container, 'path': str(path), 'timeout': 60})


def test_broker_restore_over_a_migrated_database_leaves_no_newer_table(monkeypatch, tmp_path):
    """The exact path from the issue: the box moved to 2026.11 (extra table), the dump is the one
    from before the move. After the restore the database is the dump, nothing else."""
    pg = FakePg(OLD_TABLES | NEW_TABLES, live_migrations=9)
    B = _broker(monkeypatch, tmp_path, pg)
    resp = _restore(B, _dump(tmp_path))
    assert resp['ok'], resp
    assert pg.dbs['authentik']['tables'] == OLD_TABLES            # no authentik_admin_systemsettings left
    assert pg.dbs['authentik']['migrations'] == 3
    assert 'authentik_restore' not in pg.dbs                      # the working copy is gone after the rename


def test_broker_failed_restore_leaves_the_live_database_as_it_was(monkeypatch, tmp_path):
    pg = FakePg(OLD_TABLES | NEW_TABLES, live_migrations=9, restore_rc=2)
    B = _broker(monkeypatch, tmp_path, pg)
    resp = _restore(B, _dump(tmp_path))
    assert not resp['ok'] and 'live database was not changed' in resp['error'], resp
    assert pg.dbs['authentik'] == {'tables': OLD_TABLES | NEW_TABLES, 'migrations': 9}
    assert 'authentik_restore' not in pg.dbs
    assert not any('DROP DATABASE authentik' in ' '.join(c) for c in pg.calls)


def test_broker_dump_without_authentik_migrations_is_not_swapped_in(monkeypatch, tmp_path):
    pg = FakePg(OLD_TABLES | NEW_TABLES, live_migrations=9)
    B = _broker(monkeypatch, tmp_path, pg)
    resp = _restore(B, _dump(tmp_path, tables={'some_other_table'}, migrations=0))
    assert not resp['ok'] and 'no Authentik migrations' in resp['error'], resp
    assert pg.dbs['authentik']['migrations'] == 9 and 'authentik_restore' not in pg.dbs


def test_broker_other_databases_still_restore_with_clean(monkeypatch, tmp_path):
    pg = FakePg(set())
    B = _broker(monkeypatch, tmp_path, pg)
    pg.dbs['takportal'] = {'tables': {'x'}, 'migrations': 0}
    resp = _restore(B, _dump(tmp_path), container='tak-portal-postgres')
    assert resp['ok'], resp
    argv = pg.calls[-1]
    assert '--clean' in argv and '--if-exists' in argv
    assert not any('CREATE DATABASE' in ' '.join(c) for c in pg.calls)


# ── the console (root consoles, no broker) ───────────────────────────────────

def _console(fake):
    src = (REPO / 'app.py').read_text(encoding='utf-8')
    tree = ast.parse(src)
    want = {'_stack_pg_swap_restore', 'STACK_BACKUP_PG_CONTAINERS', 'STACK_BACKUP_SWAP_RESTORE'}
    parts = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in want:
            parts[node.name] = ast.get_source_segment(src, node)
        elif isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', None) in want:
            parts[node.targets[0].id] = ast.get_source_segment(src, node)
    assert '_stack_pg_swap_restore' in parts, 'the console has no swap restore'
    ns = {'subprocess': types.SimpleNamespace(run=fake.run, DEVNULL=-3, PIPE=-1,
                                              TimeoutExpired=_real_subprocess.TimeoutExpired)}
    exec(compile('\n\n'.join(parts[n] for n in sorted(parts)), 'app.py', 'exec'), ns)
    return ns


def test_console_restore_over_a_migrated_database_leaves_no_newer_table(tmp_path):
    pg = FakePg(OLD_TABLES | NEW_TABLES, live_migrations=9)
    ns = _console(pg)
    resp = ns['_stack_pg_swap_restore'](CONTAINER, str(_dump(tmp_path)))
    assert resp['ok'], resp
    assert pg.dbs['authentik']['tables'] == OLD_TABLES and pg.dbs['authentik']['migrations'] == 3
    assert 'authentik_restore' not in pg.dbs


def test_console_failed_restore_leaves_the_live_database_as_it_was(tmp_path):
    pg = FakePg(OLD_TABLES | NEW_TABLES, live_migrations=9, restore_rc=2)
    ns = _console(pg)
    resp = ns['_stack_pg_swap_restore'](CONTAINER, str(_dump(tmp_path)))
    assert not resp['ok'] and 'live database was not changed' in resp['error']
    assert pg.dbs['authentik'] == {'tables': OLD_TABLES | NEW_TABLES, 'migrations': 9}


def test_console_routes_only_the_authentik_database_through_the_swap():
    ns = _console(FakePg(set()))
    assert ns['STACK_BACKUP_SWAP_RESTORE'] == frozenset({CONTAINER})
    app = (REPO / 'app.py').read_text(encoding='utf-8')
    assert "elif container in STACK_BACKUP_SWAP_RESTORE:" in app and "_stack_pg_swap_restore(container, path" in app
