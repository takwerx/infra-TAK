# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreasjohansson (TAKWERX)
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
"""Restore the DATA of TAK's `cot` database from an uploaded plain pg_dump file (ops #2961).

The file is attacker-controlled text. This module never runs it. It READS the file only to find
two kinds of line, and builds a NEW script from checked pieces:

  * `COPY "schema"."table" ("col", ...) FROM stdin;` blocks. The rows go to a data file of our own
    (one per table). The script reads them with `\\copy ... FROM '<job dir>/dNNNN.tsv'`, so no
    file text is ever part of the script psql reads.
  * `SELECT pg_catalog.setval('schema.seq', N, true|false);` lines (numbers and names only).

Every other line of the dump (CREATE, ALTER, GRANT, `\\connect`, DO, functions...) is counted and
dropped. The schema comes from the TAK Server that is installed. So what reaches psql is only
console text, identifiers that match [A-Za-z_][A-Za-z0-9_]*, whole numbers, and file names the
console made. See ops #2961 for the design and its three Security reviews.

Pure helpers: no import from app.py, no network. The one process it starts is psql (run_psql).
"""
import os
import re
import secrets
import stat
import subprocess
import tempfile
import threading
import time
import unicodedata

MAX_LINE = 16 * 1024 * 1024          # one line of the file (a COPY row can be large: bytea, geometry)
MAX_BLOCKS = 20000                   # COPY blocks in one file
MAX_SV_BYTES = 1024 * 1024           # schema_version rows are kept in memory: 1 MiB at most
MAX_SETVALS = 50000                  # setval lines in one file (each one stays in memory)
MAX_FILE = 2 * 1024 * 1024 * 1024    # same as the console's request cap
TICKET_TTL = 120                     # seconds a password ticket is valid
STAGED_TTL = 3600                    # seconds an uploaded file is kept
APP_NAME = 'infratak-dbfile'         # psql application_name of the restore session
CTL_APP_NAME = 'infratak-dbfile-ctl'

# Tables in the dump that are NOT restored: kept as they are in the live database.
SKIP_TABLES = frozenset({('public', 'schema_version'), ('public', 'spatial_ref_sys')})
ONLY_SCHEMA = 'public'

# Roles that must not be held by the connected user (planted data must not run with more power).
RISKY_ROLES = ('rds_superuser', 'azure_pg_admin', 'cloudsqlsuperuser', 'pg_execute_server_program',
               'pg_write_server_files', 'pg_read_server_files', 'pg_write_all_data')


class DumpRefused(Exception):
    """The file (or the database) is refused. `code` is a short reason code for the audit line;
    str(exc) is a plain sentence for the admin."""

    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


# --------------------------------------------------------------------------- scan

_ID = r'(?:"[A-Za-z_][A-Za-z0-9_]*"|[A-Za-z_][A-Za-z0-9_]*)'
_COPY_RE = re.compile(r'COPY (?P<sch>%s)\.(?P<tbl>%s) \((?P<cols>%s(?:, %s)*)\) FROM stdin;'
                      % (_ID, _ID, _ID, _ID), re.ASCII)
_SETVAL_RE = re.compile(r"SELECT pg_catalog\.setval\('(?P<sch>%s)\.(?P<seq>%s)', "
                        r"(?P<val>-?[0-9]{1,19}), (?P<called>true|false)\);" % (_ID, _ID), re.ASCII)
_PAIR_RE = re.compile(rb'\\.')       # a backslash and the byte after it, left to right (\\ is one pair)
_VERSION_RE = re.compile(rb'^-- Dumped (?:from database|by pg_dump) version ([0-9][0-9.]{0,15})')
_INT_RE = re.compile(r'^[0-9]{1,9}$')


def _ident(tok, what):
    """'"Name"' -> 'Name'; an unquoted name must already be lower case (the server folds it)."""
    if tok.startswith('"'):
        return tok[1:-1]
    if tok != tok.lower():
        raise DumpRefused('ident_case', 'The file has the name %s %r in capitals without quotes. '
                          'It was not made by pg_dump.' % (what, tok[:40]))
    return tok


class Plan:
    """What the scan found. Plain data, safe to show (names are [A-Za-z0-9_] only)."""

    def __init__(self):
        self.tables = []             # dicts: schema, name, columns, rows, file (basename)
        self.setvals = []            # dicts: schema, seq, value, called
        self.skipped = []            # 'schema.table' names that are kept as they are
        self.ignored = {}            # first word -> count of lines that were dropped
        self.dump_schema_version = None
        self.pg_dump_version = ''
        self.bytes = 0
        self.lines = 0

    def summary(self):
        return {
            'tables': [{'name': '%s.%s' % (t['schema'], t['name']), 'rows': t['rows']} for t in self.tables],
            'rows': sum(t['rows'] for t in self.tables),
            'skipped': list(self.skipped),
            'sequences': len(self.setvals),
            'ignored': dict(self.ignored),
            'dump_schema_version': self.dump_schema_version,
            'pg_dump_version': self.pg_dump_version,
            'bytes': self.bytes,
        }


def _count_ignored(plan, line):
    first = line.split(b' ', 1)[0][:12]
    if first.startswith(b'\\'):
        word = 'backslash-command'
    elif first.startswith(b'--') or not first.strip():
        return
    else:
        try:
            word = first.decode('ascii').upper().rstrip(';')
        except UnicodeDecodeError:
            word = 'other'
        if not re.fullmatch(r'[A-Z_]{1,12}', word or ''):
            word = 'other'
    plan.ignored[word] = plan.ignored.get(word, 0) + 1


def _open_new(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb')


def scan(src_path, job_dir):
    """Read the dump at src_path; write data files into job_dir; return a Plan.
    Raises DumpRefused with a plain reason. Nothing from the file is kept except what is
    described in the module docstring."""
    plan = Plan()
    seen = set()
    try:
        fd = os.open(src_path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise DumpRefused('open', 'The uploaded file is gone. Upload it again.')
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise DumpRefused('not_file', 'The upload is not a regular file.')
        plan.bytes = st.st_size
        cur = None                   # open COPY block: dict
        out = None
        lineno = 0
        while True:
            raw = f.readline(MAX_LINE + 1)
            if not raw:
                break
            lineno += 1
            if len(raw) > MAX_LINE and not raw.endswith(b'\n'):
                raise DumpRefused('line_too_long', 'Line %d of the file is longer than %d MiB.'
                                  % (lineno, MAX_LINE >> 20))
            line = raw[:-1] if raw.endswith(b'\n') else raw
            if cur is not None:
                # inside a COPY block: DATA until a line that is exactly \.
                if line == b'\\.':
                    if out is not None:
                        out.close()
                    cur['closed'] = True
                    if cur['sv'] is not None:
                        plan.dump_schema_version = parse_schema_version(
                            cur['columns'], [r.decode('utf-8').split('\t') for r in cur['sv']])
                    if cur['keep']:
                        plan.tables.append({'schema': cur['schema'], 'name': cur['name'],
                                            'columns': cur['columns'], 'rows': cur['rows'],
                                            'file': cur['file']})
                    else:
                        plan.skipped.append('%s.%s' % (cur['schema'], cur['name']))
                    cur = None
                    out = None
                    continue
                if b'\x00' in line or b'\r' in line:
                    raise DumpRefused('bad_byte', 'Line %d of the file has a NUL or carriage-return '
                                      'byte inside table data. It is not a pg_dump COPY file.' % lineno)
                if line.startswith(b'\\.'):
                    raise DumpRefused('copy_end', 'Line %d looks like an end-of-data marker but is not '
                                      'exactly "\\.". The file is refused.' % lineno)
                for m in _PAIR_RE.finditer(line):
                    if m.group(0) == b'\\.':
                        raise DumpRefused('copy_end', 'Line %d has an end-of-data marker inside a row. '
                                          'The file is refused.' % lineno)
                try:
                    line.decode('utf-8')
                except UnicodeDecodeError:
                    raise DumpRefused('encoding', 'Line %d is not valid UTF-8.' % lineno)
                cur['rows'] += 1
                if cur['sv'] is not None:
                    cur['sv_bytes'] = cur.get('sv_bytes', 0) + len(line)
                    if cur['rows'] > 100000 or cur['sv_bytes'] > MAX_SV_BYTES:
                        raise DumpRefused('schema_version', 'The schema_version table in the file is too big.')
                    cur['sv'].append(line)
                if out is not None:
                    out.write(line + b'\n')
                continue

            # outside a COPY block
            plan.lines += 1
            if lineno <= 40 and not plan.pg_dump_version:
                m = _VERSION_RE.match(line)
                if m:
                    plan.pg_dump_version = m.group(1).decode('ascii')
            if line.startswith(b'INSERT INTO '):
                raise DumpRefused('inserts', 'Line %d is an INSERT statement. The file was made with '
                                  '--inserts. Only the normal COPY format is supported.' % lineno)
            if line.startswith(b'COPY '):
                try:
                    text = line.decode('ascii')
                except UnicodeDecodeError:
                    raise DumpRefused('copy_header', 'Line %d: a COPY line has a name that is not plain '
                                      'ASCII.' % lineno)
                m = _COPY_RE.fullmatch(text)
                if not m:
                    raise DumpRefused('copy_header', 'Line %d: this COPY line is not in the form pg_dump '
                                      'writes (schema.table, a column list, FROM stdin).' % lineno)
                schema = _ident(m.group('sch'), 'of a schema')
                name = _ident(m.group('tbl'), 'of a table')
                columns = [_ident(c, 'of a column') for c in m.group('cols').split(', ')]
                if len(set(columns)) != len(columns):
                    raise DumpRefused('copy_header', 'Line %d: a column is named twice.' % lineno)
                key = (schema, name)
                if key in seen:
                    raise DumpRefused('copy_twice', 'The table %s.%s has two data blocks in the file.'
                                      % (schema, name))
                seen.add(key)
                if len(seen) > MAX_BLOCKS:
                    raise DumpRefused('too_many', 'The file has more than %d tables.' % MAX_BLOCKS)
                keep = key not in SKIP_TABLES
                if keep and schema != ONLY_SCHEMA:
                    raise DumpRefused('schema', 'The table %s.%s is not in schema "public". Only '
                                      'tables in "public" can be restored.' % (schema, name))
                fname = 'd%04d.tsv' % len(seen)
                cur = {'schema': schema, 'name': name, 'columns': columns, 'rows': 0, 'keep': keep,
                       'file': fname, 'closed': False, 'sv': [] if key == ('public', 'schema_version') else None}
                out = _open_new(os.path.join(job_dir, fname)) if keep else None
                continue
            m = _SETVAL_RE.fullmatch(line.decode('ascii', 'replace')) if line.startswith(b'SELECT pg_catalog.setval(') else None
            if m:
                if len(plan.setvals) >= MAX_SETVALS:
                    raise DumpRefused('too_many', 'The file has more than %d sequence lines.' % MAX_SETVALS)
                plan.setvals.append({'schema': _ident(m.group('sch'), 'of a schema'),
                                     'seq': _ident(m.group('seq'), 'of a sequence'),
                                     'value': int(m.group('val')), 'called': m.group('called') == 'true'})
                continue
            _count_ignored(plan, line)
        if cur is not None:
            if out is not None:
                out.close()
            raise DumpRefused('copy_open', 'The file ends inside a data block (no "\\." line). '
                              'It is cut off.')
    if not plan.tables:
        raise DumpRefused('no_data', 'The file has no table data to restore (no COPY blocks for the '
                          'TAK tables).')
    return plan


def parse_schema_version(columns, rows):
    """Highest whole-number `version` whose `success` is t, from the COPY rows of schema_version
    (already split by tab). None when it cannot be read."""
    try:
        iv, isu = columns.index('version'), columns.index('success')
    except ValueError:
        return None
    best = None
    for r in rows:
        if len(r) <= max(iv, isu):
            continue
        if r[isu] == 't' and _INT_RE.match(r[iv]):
            v = int(r[iv])
            best = v if best is None or v > best else best
    return best



# --------------------------------------------------------------------------- script

_SAFE_PATH_RE = re.compile(r'^/[A-Za-z0-9_./-]+$')
_NAME_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')


def _q(name):
    if not _NAME_RE.match(name):
        raise DumpRefused('ident', 'internal: a name did not pass the name check')
    return '"%s"' % name


def build_script(plan, job_dir, live_sequences=None):
    """The ONE script psql reads. Console text, checked names, whole numbers, and file names the
    console made. `live_sequences` is a set of (schema, name) that exist live; setval lines for
    other sequences are left out."""
    if not _SAFE_PATH_RE.match(job_dir) or '..' in job_dir.split('/'):
        raise DumpRefused('path', 'The working folder name is not a plain path.')
    L = ['BEGIN;',
         "SELECT 'XID=' || pg_catalog.txid_current();",
         'SET LOCAL statement_timeout = 0;',
         "SET LOCAL lock_timeout = '60s';",
         'SET LOCAL idle_in_transaction_session_timeout = 0;']
    L.append('TRUNCATE TABLE ' + ', '.join('%s.%s' % (_q(t['schema']), _q(t['name'])) for t in plan.tables) + ';')
    for t in plan.tables:
        if not re.fullmatch(r'd[0-9]{4}\.tsv', t['file']):
            raise DumpRefused('path', 'internal: bad data file name')
        L.append('\\copy %s.%s (%s) FROM \'%s/%s\''
                 % (_q(t['schema']), _q(t['name']), ', '.join(_q(c) for c in t['columns']), job_dir, t['file']))
    L.append('DO $infratak$ BEGIN')
    for t in plan.tables:
        L.append("IF (SELECT pg_catalog.count(*) FROM ONLY %s.%s) <> %d THEN "
                 "RAISE EXCEPTION 'row count differs in table %s'; END IF;"
                 % (_q(t['schema']), _q(t['name']), int(t['rows']), t['name']))
    L.append('END $infratak$;')
    # sequences are not rolled back, so they move only after every row count matched
    for s in plan.setvals:
        if live_sequences is not None and (s['schema'], s['seq']) not in live_sequences:
            continue
        L.append("SELECT pg_catalog.setval('%s.%s'::pg_catalog.regclass, %d, %s);"
                 % (_q(s['schema']), _q(s['seq']), int(s['value']), 'true' if s['called'] else 'false'))
    L.append('COMMIT;')
    return '\n'.join(L) + '\n'


# --------------------------------------------------------------------------- preflight (read only)

def _lit(s):
    if not _NAME_RE.match(s):
        raise DumpRefused('ident', 'internal: a name did not pass the name check')
    return "'%s'" % s


def preflight_sql(plan):
    """One SELECT that returns tagged rows 'kind|a|b|c'. Console text; the only inserted values are
    names that matched [A-Za-z_][A-Za-z0-9_]*."""
    names = ', '.join(_lit(t['name']) for t in plan.tables)
    seqs = ', '.join(_lit(s['seq']) for s in plan.setvals) or "''"
    roles = ', '.join("'%s'" % r for r in RISKY_ROLES)
    ext_ok = ("(SELECT e.oid FROM pg_catalog.pg_extension e WHERE e.extname = 'postgis')")
    return f"""
WITH RECURSIVE tgt AS (
  SELECT c.oid, c.relname, c.relkind, c.relowner, c.relrowsecurity
  FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relname IN ({names}) AND c.relkind IN ('r', 'p')
), fam(oid, root) AS (
  SELECT oid, oid FROM tgt
  UNION
  SELECT i.inhrelid, f.root FROM pg_catalog.pg_inherits i JOIN fam f ON i.inhparent = f.oid
)
SELECT 'role', r.rolname, r.rolsuper::text, (r.rolcreaterole OR r.rolbypassrls)::text
  FROM pg_catalog.pg_roles r WHERE r.rolname = current_user
UNION ALL
SELECT 'member', r.rolname, '', '' FROM pg_catalog.pg_roles r
  WHERE r.rolname IN ({roles}) AND pg_catalog.pg_has_role(current_user, r.oid, 'member')
UNION ALL
SELECT 'table', t.relname, (pg_catalog.pg_get_userbyid(t.relowner) = current_user)::text, t.relrowsecurity::text FROM tgt t
UNION ALL
SELECT 'column', c.relname, a.attname, (a.attgenerated <> '')::text
  FROM pg_catalog.pg_attribute a JOIN tgt c ON c.oid = a.attrelid WHERE a.attnum > 0 AND NOT a.attisdropped
UNION ALL
SELECT 'child', c.relname, '', '' FROM fam f JOIN pg_catalog.pg_class c ON c.oid = f.oid WHERE f.oid NOT IN (SELECT oid FROM tgt)
UNION ALL
SELECT 'trigger', c.relname, t.tgname, '' FROM pg_catalog.pg_trigger t JOIN fam f ON f.oid = t.tgrelid
  JOIN pg_catalog.pg_class c ON c.oid = f.oid WHERE NOT t.tgisinternal
UNION ALL
SELECT 'rule', c.relname, r.rulename, '' FROM pg_catalog.pg_rewrite r JOIN fam f ON f.oid = r.ev_class
  JOIN pg_catalog.pg_class c ON c.oid = f.oid WHERE r.rulename <> '_RETURN'
UNION ALL
SELECT 'fn_default', c.relname, a.attname, p.proname
  FROM pg_catalog.pg_attrdef d JOIN fam f ON f.oid = d.adrelid JOIN pg_catalog.pg_class c ON c.oid = f.oid
  JOIN pg_catalog.pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
  JOIN pg_catalog.pg_depend dep ON dep.classid = 'pg_catalog.pg_attrdef'::pg_catalog.regclass AND dep.objid = d.oid
       AND dep.refclassid = 'pg_catalog.pg_proc'::pg_catalog.regclass
  JOIN pg_catalog.pg_proc p ON p.oid = dep.refobjid JOIN pg_catalog.pg_namespace pn ON pn.oid = p.pronamespace
  WHERE pn.nspname <> 'pg_catalog'
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend e WHERE e.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass
         AND e.objid = p.oid AND e.deptype = 'e' AND e.refobjid = {ext_ok})
UNION ALL
SELECT 'fn_check', c.relname, k.conname, COALESCE(p.proname, o.oprname)
  FROM pg_catalog.pg_constraint k JOIN fam f ON f.oid = k.conrelid JOIN pg_catalog.pg_class c ON c.oid = f.oid
  JOIN pg_catalog.pg_depend dep ON dep.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass AND dep.objid = k.oid
  LEFT JOIN pg_catalog.pg_proc p ON dep.refclassid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND p.oid = dep.refobjid
  LEFT JOIN pg_catalog.pg_operator o ON dep.refclassid = 'pg_catalog.pg_operator'::pg_catalog.regclass AND o.oid = dep.refobjid
  WHERE k.contype = 'c'
    AND ((p.oid IS NOT NULL AND p.pronamespace <> 'pg_catalog'::pg_catalog.regnamespace)
      OR (o.oid IS NOT NULL AND o.oprnamespace <> 'pg_catalog'::pg_catalog.regnamespace))
UNION ALL
SELECT 'type', c.relname, a.attname, ty.typname
  FROM pg_catalog.pg_attribute a JOIN tgt c ON c.oid = a.attrelid
  JOIN pg_catalog.pg_type ty ON ty.oid = a.atttypid
  WHERE a.attnum > 0 AND NOT a.attisdropped AND ty.typnamespace <> 'pg_catalog'::pg_catalog.regnamespace
    AND ty.typtype <> 'e'
    AND NOT (ty.typtype = 'b' AND EXISTS (SELECT 1 FROM pg_catalog.pg_depend e WHERE e.classid = 'pg_catalog.pg_type'::pg_catalog.regclass
         AND e.objid = ty.oid AND e.deptype = 'e' AND e.refobjid = {ext_ok}))
UNION ALL
SELECT 'sequence', s.relname, '', '' FROM pg_catalog.pg_class s JOIN pg_catalog.pg_namespace n ON n.oid = s.relnamespace
  WHERE n.nspname = 'public' AND s.relkind = 'S' AND s.relname IN ({seqs})
UNION ALL
SELECT 'schema_version', COALESCE((SELECT max(version::text::int)::text FROM public.schema_version
  WHERE success AND version::text ~ '^[0-9]{{1,9}}$'), ''), '', ''
UNION ALL
SELECT 'free_db_bytes', pg_catalog.pg_database_size(pg_catalog.current_database())::text, '', ''
""".strip() + '\n'


def parse_preflight(plan, stdout):
    """Check the preflight rows. Returns (problems, live_sequences, live_schema_version, db_bytes).
    problems is a list of plain sentences; empty = go ahead."""
    problems = []
    rows = [ln.split('|') for ln in (stdout or '').splitlines() if ln.strip()]
    kinds = {}
    for r in rows:
        r = (r + ['', '', ''])[:4]
        kinds.setdefault(r[0], []).append(r[1:])
    role = kinds.get('role', [])
    if not role:
        problems.append('The database did not say who the TAK database user is.')
    else:
        if role[0][1] == 'true':
            problems.append('The TAK database user is a superuser. A restore as a superuser is refused '
                            'because rows from a file could then run with that power.')
        if role[0][2] == 'true':
            problems.append('The TAK database user can create roles or bypass row security. '
                            'The restore is refused.')
    for m in kinds.get('member', []):
        problems.append('The TAK database user has the powerful role "%s". The restore is refused.' % m[0])
    live = {r[0]: r for r in kinds.get('table', [])}
    for t in plan.tables:
        r = live.get(t['name'])
        if not r:
            problems.append('The table public.%s is in the file but not in this TAK Server database. '
                            'Install the same TAK Server version first.' % t['name'])
            continue
        if r[1] != 'true':
            problems.append('The table public.%s is not owned by the TAK database user.' % t['name'])
        if r[2] == 'true':
            problems.append('The table public.%s uses row-level security.' % t['name'])
    cols = {}
    for r in kinds.get('column', []):
        cols.setdefault(r[0], {})[r[1]] = r[2] == 'true'
    for t in plan.tables:
        have = cols.get(t['name'])
        if have is None:
            continue
        for c in t['columns']:
            if c not in have:
                problems.append('The column %s of table %s is in the file but not in this database. '
                                'The file is from a different TAK Server version.' % (c, t['name']))
            elif have[c]:
                problems.append('The column %s of table %s is a generated column.' % (c, t['name']))
    for r in kinds.get('child', []):
        problems.append('The table %s is a child or partition of a restored table and is not in the file.' % r[0])
    for r in kinds.get('trigger', []):
        problems.append('The table %s has a trigger (%s). A restore would run it with the file rows.' % (r[0], r[1]))
    for r in kinds.get('rule', []):
        problems.append('The table %s has a rule (%s).' % (r[0], r[1]))
    for r in kinds.get('fn_default', []):
        problems.append('Column %s.%s uses the function %s outside the standard set.' % (r[0], r[1], r[2]))
    for r in kinds.get('fn_check', []):
        problems.append('Table %s has a check (%s) that uses %s outside the standard set.' % (r[0], r[1], r[2]))
    for r in kinds.get('type', []):
        problems.append('Column %s.%s has the custom type %s.' % (r[0], r[1], r[2]))
    seqs = {('public', r[0]) for r in kinds.get('sequence', [])}
    live_sv = None
    for r in kinds.get('schema_version', []):
        live_sv = int(r[0]) if r[0].isdigit() else None
    if live_sv is None:
        problems.append('This database has no readable TAK schema version.')
    elif plan.dump_schema_version is None:
        problems.append('The file has no readable schema_version table (it is not a full TAK database dump).')
    elif plan.dump_schema_version != live_sv:
        problems.append('The file is from TAK schema version %d. This TAK Server is on version %d. '
                        'Install the same TAK Server version, restore, then update.'
                        % (plan.dump_schema_version, live_sv))
    db_bytes = 0
    for r in kinds.get('free_db_bytes', []):
        db_bytes = int(r[0]) if r[0].isdigit() else 0
    # keep one line per problem kind readable
    return problems[:30], seqs, live_sv, db_bytes


def space_needed(file_bytes, db_bytes, same_fs_as_local_pg):
    """Bytes of free space the job needs on its folder's filesystem (data files + snapshot dump +
    database and WAL growth when the local PostgreSQL shares the filesystem)."""
    need = file_bytes + db_bytes
    if same_fs_as_local_pg:
        need += 2 * file_bytes
    return need


# --------------------------------------------------------------------------- psql runner

def clean_text(s, limit=300):
    """First non-empty line of a psql message, with control, format and line-separator characters
    removed, cut to `limit`. Server errors can echo file data, so only this is ever shown."""
    for ln in (s or '').splitlines():
        ln = ''.join(ch for ch in ln if unicodedata.category(ch)[0] != 'C' and unicodedata.category(ch) not in ('Zl', 'Zp'))
        ln = ln.strip()
        if ln:
            return ln[:limit]
    return ''


def child_env(conn, app_name):
    """Environment for psql built from nothing: no PGSERVICE, PGOPTIONS, PSQLRC, PGSYSCONFDIR."""
    host = conn.get('host') or ''
    ssl = conn.get('sslmode') or ('prefer' if host in ('127.0.0.1', 'localhost', '::1') else 'require')
    return {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
            'PGPASSWORD': conn['password'], 'PGCONNECT_TIMEOUT': '10', 'PGCLIENTENCODING': 'UTF8',
            'PGAPPNAME': app_name, 'PGSSLMODE': ssl, 'LC_ALL': 'C.UTF-8', 'HOME': conn.get('home') or '/nonexistent'}


def psql_argv(psql, conn, tail):
    return [psql, '-X', '-q', '-w', '-v', 'ON_ERROR_STOP=1', '-h', str(conn['host']), '-p', str(int(conn['port'])),
            '-U', conn['user'], '-d', conn['db']] + list(tail)


def run_psql(psql, conn, tail, work_dir, timeout, app_name=CTL_APP_NAME):
    """Run psql with `tail` (for example ['-tA', '-F', '|', '-c', SQL] or ['-f', SCRIPT]). stdout and
    stderr go to files in work_dir and only the first 64 KiB of each is read back. Returns
    (returncode, stdout, stderr); returncode 124 means timeout, 127 means psql did not start."""
    so = os.path.join(work_dir, 'out.%s' % secrets.token_hex(4))
    se = os.path.join(work_dir, 'err.%s' % secrets.token_hex(4))
    try:
        with _open_new(so) as fo, _open_new(se) as fe:
            try:
                p = subprocess.Popen(psql_argv(psql, conn, tail), stdin=subprocess.DEVNULL, stdout=fo, stderr=fe,
                                     env=child_env(conn, app_name), cwd=work_dir, close_fds=True)
            except OSError:
                return 127, '', 'could not start psql'
            try:
                rc = p.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
                rc = 124
        with open(so, 'rb') as a, open(se, 'rb') as b:
            return rc, a.read(65536).decode('utf-8', 'replace'), b.read(65536).decode('utf-8', 'replace')
    finally:
        for pth in (so, se):
            try:
                os.unlink(pth)
            except OSError:
                pass


_XID_RE = re.compile(r'^[ \t]*XID=([0-9]{1,18})[ \t]*$', re.M)


def parse_xid(stdout):
    m = _XID_RE.search(stdout or '')
    return int(m.group(1)) if m else None


TERMINATE_SQL = ("SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity "
                 "WHERE application_name = '%s' AND pid <> pg_catalog.pg_backend_pid();" % APP_NAME)
ALIVE_SQL = ("SELECT pg_catalog.count(*) FROM pg_catalog.pg_stat_activity WHERE application_name = '%s';" % APP_NAME)


def xid_status_sql(xid):
    return 'SELECT pg_catalog.txid_status(%d);' % int(xid)


def settle_state(psql, conn, work_dir, xid, rc=None, wait=30):
    """After a failed or timed-out restore session: end it, wait until it is gone, then ask
    PostgreSQL what happened to the transaction. Returns 'committed', 'aborted' or 'unknown'.
    `rc` is the exit code of the restore psql (124 = timeout). When no XID was seen, the answer
    is 'aborted' only if psql itself stopped with its own error exit (2 = no connection, 3 = a
    script error, which comes before any change); a timeout or a kill gives 'unknown'."""
    run_psql(psql, conn, ['-tA', '-c', TERMINATE_SQL], work_dir, 20)
    gone = False
    t0 = time.time()
    while True:
        r, out, _ = run_psql(psql, conn, ['-tA', '-c', ALIVE_SQL], work_dir, 20)
        if r == 0 and out.strip() == '0':
            gone = True
            break
        if time.time() - t0 >= wait:
            break
        time.sleep(2)
    if not gone:
        return 'unknown'
    if xid is None:
        return 'aborted' if rc in (2, 3) else 'unknown'
    r, out, _ = run_psql(psql, conn, ['-tA', '-c', xid_status_sql(xid)], work_dir, 20)
    word = out.strip()
    if r == 0 and word in ('committed', 'aborted'):
        return word
    return 'unknown'


# --------------------------------------------------------------------------- tickets and staged files

class Registry:
    """In-memory single-use tokens. The console runs with one worker, so memory is enough."""

    def __init__(self, ttl, clock=time.time):
        self._d = {}
        self._ttl = ttl
        self._clock = clock
        self._lock = threading.Lock()

    def issue(self, **info):
        tok = secrets.token_urlsafe(32)
        with self._lock:
            self._sweep()
            self._d[tok] = dict(info, created=self._clock())
        return tok

    def _sweep(self):
        now = self._clock()
        for k in [k for k, v in self._d.items() if now - v['created'] > self._ttl]:
            self._d.pop(k, None)

    def take(self, tok, **must_match):
        """Return the info and remove the token, or None (unknown, expired, or not matching).
        A wrong match also removes it: one try."""
        if not isinstance(tok, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', tok):
            return None
        with self._lock:
            self._sweep()
            v = self._d.pop(tok, None)
        if v is None:
            return None
        for k, want in must_match.items():
            if v.get(k) != want:
                return None
        return v

    def peek(self, tok, **must_match):
        if not isinstance(tok, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', tok):
            return None
        with self._lock:
            self._sweep()
            v = self._d.get(tok)
        if v is None or any(v.get(k) != want for k, want in must_match.items()):
            return None
        return v

    def drop_all(self):
        with self._lock:
            vals = list(self._d.values())
            self._d.clear()
        return vals


def make_job_dir(base):
    """New 0700 folder under `base` (a disk folder, not /tmp)."""
    os.makedirs(base, mode=0o700, exist_ok=True)
    return tempfile.mkdtemp(prefix='infratak-dbfile-', dir=base)


def sweep_old_job_dirs(base, max_age=STAGED_TTL, now=None):
    """Remove infratak-dbfile-* folders older than max_age. Returns the number removed."""
    import shutil
    now = now or time.time()
    n = 0
    try:
        names = os.listdir(base)
    except OSError:
        return 0
    for nm in names:
        if not nm.startswith('infratak-dbfile-'):
            continue
        p = os.path.join(base, nm)
        try:
            st = os.lstat(p)
            if stat.S_ISDIR(st.st_mode) and now - st.st_mtime > max_age:
                shutil.rmtree(p, ignore_errors=True)
                n += 1
        except OSError:
            pass
    return n
