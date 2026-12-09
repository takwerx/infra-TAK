# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Michael Leckliter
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
"""No database dump or archive comes back through `docker exec` stdout.

⚠️ **Why.** On a non-root console `docker` is the broker shim. The broker returns a command's
WHOLE stdout, base64-encoded, in ONE reply capped at 32 MiB (`MAX_MSG`). Anything bigger fails
with exit 126 "takwerx_broker: ERROR: response exceeds MAX_MSG". Test boxes have small data, so
T&E never sees it; customers do:

* Node-RED full-stack backup tar (test12, 26.7 MB) — fixed with the `stack_nodered_tar` op.
* ATLAS Update backup `pg_dump` (CORAZ, Dec 5 2026) — blocked the customer's update. PR #951.

⚠️ **The rule.** A `docker exec` command list may not run a dump/archive program that writes to
stdout. Write to a file instead: a broker file op (`stack_pg_dump`, `pg_dump`,
`stack_nodered_tar`), or a file staged in the container and read back in parts
(`atlas_backup.read_staged_dump`). In a `sh -c` script, the dump must go to a file (`>` or `-f`).

The check reads every list literal, not only the call, because the ATLAS bug built its command
in a helper (`dump_argv`) and the call site only saw a variable.
"""

import ast
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
FILES = [ROOT / 'app.py'] + sorted((ROOT / 'modules').glob('*.py'))

DUMP_PROGRAMS = {'pg_dump', 'pg_dumpall', 'mongodump', 'mysqldump', 'tar'}
DUMP_IN_SCRIPT = re.compile(r'\b(pg_dump|pg_dumpall|mongodump|mysqldump)\b|\btar\s+-?c')
TO_FILE = re.compile(r'>|\s-f\s|\s--file[= ]|\s-cf\s+[^-\s]|\s-czf\s+[^-\s]')

#: (file name, enclosing function): reviewed exceptions. Each writes stdout to a FILE opened in
#: Python and runs only on a ROOT console (the non-root branch uses a broker file op).
ALLOWED = {
    ('app.py', '_stack_pg_dump_priv'),
}


def _strings(node):
    return [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def _program(s):
    """'pg_dump' from 'pg_dump' or '/usr/lib/postgresql/16/bin/pg_dump'."""
    return s.rsplit('/', 1)[-1]


def violations_in(source, name):
    tree = ast.parse(source)
    parents = {}
    for p in ast.walk(tree):
        for c in ast.iter_child_nodes(p):
            parents[c] = p

    def enclosing(n):
        while n in parents:
            n = parents[n]
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return n.name
        return ''

    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.List):
            continue
        items = [e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else None
                 for e in node.elts]
        if 'docker' not in items or 'exec' not in items:
            continue
        bad = any(i is not None and _program(i) in DUMP_PROGRAMS for i in items)
        if not bad:
            for s in _strings(node):
                if DUMP_IN_SCRIPT.search(s) and not TO_FILE.search(s):
                    bad = True
        if bad and (name, enclosing(node)) not in ALLOWED:
            out.append('%s:%d (%s)' % (name, node.lineno, enclosing(node) or '<module>'))
    return out


def test_no_dump_or_archive_comes_back_through_docker_exec_stdout():
    found = []
    for f in FILES:
        found += violations_in(f.read_text(encoding='utf-8'), f.name)
    assert not found, (
        'docker exec sends a dump/archive to stdout. On a non-root console the broker returns '
        'it in ONE reply capped at 32 MiB, so real data fails with "response exceeds MAX_MSG". '
        'Write to a file (broker file op, or stage in the container and read back in parts with '
        'atlas_backup.read_staged_dump):\n  ' + '\n  '.join(found))


def test_the_guard_catches_the_atlas_bug_shape():
    """The exact code that blocked CORAZ: the list is built in a helper, not at the call."""
    old = (
        "def dump_argv(container):\n"
        "    return ['docker', 'exec', container, 'pg_dump', '-U', DB_USER,\n"
        "            '-d', DB_NAME, '--no-owner']\n")
    assert violations_in(old, 'atlas_backup.py')


def test_the_guard_catches_a_tar_and_a_script_to_stdout():
    tar = "x = ['docker', 'exec', 'nodered', 'tar', '-cf', '-', 'data']\n"
    script = "x = ['docker', 'exec', c, 'sh', '-c', 'pg_dump -U u db']\n"
    assert violations_in(tar, 'm.py')
    assert violations_in(script, 'm.py')


def test_the_guard_passes_a_dump_to_a_file():
    staged = "x = ['docker', 'exec', c, 'sh', '-c', 'pg_dump -U \"$1\" -d \"$2\" > \"$3\"', 'sh']\n"
    flag = "x = ['docker', 'exec', c, 'sh', '-c', 'pg_dump -Fc -f /tmp/x.dump cot']\n"
    read = "x = ['docker', 'exec', c, 'sh', '-c', 'dd if=\"$1\" bs=\"$2\" skip=\"$3\" count=1']\n"
    for src in (staged, flag, read):
        assert not violations_in(src, 'm.py'), src
