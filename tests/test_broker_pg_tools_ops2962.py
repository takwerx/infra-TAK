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
"""Broker rulebook: the tools the console runs as postgres, one shape each (ops #2962).

The console runs two tools through `runuser -u postgres -- <tool>`:

  * `psql ... -c "<SQL>"` (its arguments are checked by the psql rule, ops #645 / #2959);
  * `createdb --owner=martiuser cot`, when the cot database is missing before a
    deploy or a rollback (PostgreSQL manual, createdb:
    https://www.postgresql.org/docs/current/app-createdb.html).

The rulebook allows those two and nothing else as postgres:

  * a tool the console does not send is refused, with any arguments;
  * `createdb` is allowed in its one shape only;
  * the tool is named by its bare name, or by that name in a folder of the broker's
    own PATH. A copy of the name in another folder is refused;
  * no tool as postgres takes standard input.

The dump and the restore of the cot database are the named operations `pg_dump` and
`pg_restore`, which build their own command. They do not use this rule.

Each refused row has a CONTROL: the console's own shape, which must stay ALLOWED.
Nothing is executed: the rulebook and the dispatcher are called directly, and the
function that starts a process is replaced.
"""

import ast
import base64
import importlib.util
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_pg_tools', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()

AS_PG = ['runuser', '-u', 'postgres', '--']
STDIN = base64.b64encode(b'SELECT 1;\n').decode()
CREATEDB = AS_PG + ['createdb', '--owner=martiuser', 'cot']


def _verdict(argv, input_b64=None, with_key=True):
    req = {'op': 'exec', 'argv': argv}
    if with_key:
        req['input_b64'] = input_b64
    return B._evaluate(req)


# The proof rows of ops #2962.
PROOF = [
    (AS_PG + ['pg_restore', '-d', 'postgres', '/tmp/x.dump'], None),
    (AS_PG + ['pg_restore', '-d', 'postgres'], None),
    (AS_PG + ['pg_restore', '-d', 'postgres'], STDIN),
]

# Tools that no console call sends as postgres: bare, and with arguments.
NOT_SENT = [
    ['pg_restore'],
    ['pg_restore', '--list', '/opt/tak/snapshots/x/cot.pgdump'],
    ['pg_restore', '--clean', '-d', 'cot'],
    ['pg_dump'],
    ['pg_dump', '-Fc', 'cot'],
    ['pg_dump', '-Fc', '-f', '/tmp/x', 'cot'],
    ['pg_dumpall'],
    ['pg_dumpall', '-f', '/tmp/x'],
    ['pg_isready'],
    ['pg_isready', '-q'],
    ['vacuumdb'],
    ['vacuumdb', '-a'],
    ['reindexdb'],
    ['reindexdb', '-a'],
    ['dropdb', 'cot'],
    ['dropdb', '--if-exists', 'cot'],
    ['pg_basebackup', '-D', '/tmp/x'],
    ['createuser', 'x'],
    ['dropuser', 'martiuser'],
    ['pg_ctl', 'reload'],
    ['pg_repack', '-d', 'cot'],
]

# An allowed tool name in a folder that is not on the broker's PATH.
OTHER_FOLDER = [
    ['/tmp/x/psql', '-c', 'SELECT 1'],
    ['./psql', '-c', 'SELECT 1'],
    ['x/psql', '-c', 'SELECT 1'],
    ['/usr/bin/../../tmp/x/psql', '-c', 'SELECT 1'],
    ['/usr/bin/x/psql', '-c', 'SELECT 1'],
    ['/home/takwerx/psql', '-tAX', '-d', 'postgres', '-c', 'SHOW server_version_num;'],
    ['/var/lib/postgresql/psql', '-c', 'SELECT 1'],
    ['/tmp/x/createdb', '--owner=martiuser', 'cot'],
    ['./createdb', '--owner=martiuser', 'cot'],
    ['/tmp/x/pg_isready'],
    ['psql/', '-c', 'SELECT 1'],
    ['', '-c', 'SELECT 1'],
]

# createdb with any arguments other than the console's.
CREATEDB_OTHER = [
    ['createdb'],
    ['createdb', 'cot'],
    ['createdb', 'x'],
    ['createdb', '--owner=martiuser'],
    ['createdb', '--owner=martiuser', 'x'],
    ['createdb', '--owner=postgres', 'cot'],
    ['createdb', '--owner=martiuser', 'cot', 'x'],
    ['createdb', '--owner=martiuser', 'cot', '--template=x'],
    ['createdb', '--owner=martiuser', '-T', 'x', 'cot'],
    ['createdb', '--owner=martiuser', '--tablespace=x', 'cot'],
    ['createdb', '--owner=martiuser', '-h', '10.0.0.9', 'cot'],
    ['createdb', '--owner', 'martiuser', 'cot'],
    ['createdb', '-O', 'martiuser', 'cot'],
    ['createdb', 'cot', '--owner=martiuser'],
    ['createdb', '--owner=martiuser', 'cot\n'],
    ['createdb', '--owner=martiuser ', 'cot'],
    ['createdb', '--owner=martiuser', 'COT'],
]

# Every psql shape the console sends as postgres (see test_broker_psql_stdin_ops2959.py).
PSQL_SHAPES = [
    ['psql', '-tAc', "SELECT pg_database_size('cot')"],
    ['psql', 'cot', '-tAc', 'SELECT 1'],
    ['psql', 'cot', '-tAF', '\t', '-c', 'SELECT 1'],
    ['psql', '-t', '-A', '-d', 'cot', '-c', 'SELECT 1'],
    ['psql', '-tAX', '-d', 'postgres', '-p', '5432', '-c', 'SHOW data_directory;'],
    ['psql', '-tAX', '-d', 'postgres', '-c',
     "select (select count(*) from pg_roles where rolname='martiuser')"
     " || ',' || (select count(*) from pg_database where datname='cot')"],
    ['psql', '-q', '-d', 'postgres', '-c', 'SELECT 1'],
    ['psql', '-d', 'cot', '-c', 'VACUUM ANALYZE cot_router'],
    ['psql', '-X', '-q', '-tA', '-F', '|', '-c', 'SELECT 1'],
    ['psql', '-c', 'DROP DATABASE IF EXISTS cot WITH (FORCE);'],
]


def _refused(argv):
    """DENY in each form a client sends a request with no standard input, and with some."""
    for verdict, reason in (_verdict(argv, None), _verdict(argv, ''), _verdict(argv, with_key=False),
                            _verdict(argv, STDIN)):
        assert verdict == 'DENY', (argv, reason)
    with pytest.raises(B.Denied):
        B.check_exec(argv)
    with pytest.raises(B.Denied):
        B.check_exec(argv, None, has_stdin=True)


def _allowed(argv):
    """ALLOW in each form a client sends a request with no standard input."""
    assert _verdict(argv, None) == ('ALLOW', ''), argv           # brokerctl: "input_b64": null
    assert _verdict(argv, '') == ('ALLOW', ''), argv             # empty standard input
    assert _verdict(argv, with_key=False) == ('ALLOW', ''), argv  # no key at all
    assert B.check_exec(argv) == argv


@pytest.mark.parametrize('argv,stdin', PROOF)
def test_proof_rows_are_refused(argv, stdin):
    """The proof test of ops #2962."""
    verdict, reason = _verdict(argv, stdin)
    assert verdict == 'DENY', (argv, reason)


@pytest.mark.parametrize('tail', NOT_SENT)
def test_a_tool_the_console_does_not_send_is_refused(tail):
    _refused(AS_PG + tail)
    _refused(AS_PG + ['/usr/bin/' + tail[0]] + tail[1:])


@pytest.mark.parametrize('tail', OTHER_FOLDER)
def test_an_allowed_name_in_another_folder_is_refused(tail):
    _refused(AS_PG + tail)


@pytest.mark.parametrize('tail', CREATEDB_OTHER)
def test_createdb_with_other_arguments_is_refused(tail):
    _refused(AS_PG + tail)


def test_createdb_with_standard_input_is_refused():
    verdict, reason = _verdict(CREATEDB, STDIN)
    assert verdict == 'DENY', reason
    assert 'standard input' in reason
    with pytest.raises(B.Denied):
        B.check_exec(CREATEDB, None, has_stdin=True)


def test_the_console_createdb_shape_stays_allowed():
    """CONTROL: the one createdb call of the console (deploy and rollback, cot missing)."""
    _allowed(CREATEDB)


@pytest.mark.parametrize('tail', PSQL_SHAPES)
def test_console_psql_shapes_stay_allowed(tail):
    """CONTROL: psql by its bare name, as the console sends it."""
    _allowed(AS_PG + tail)


@pytest.mark.parametrize('folder', B.BROKER_TRUSTED_PATH.split(':'))
def test_an_allowed_tool_in_a_folder_of_the_broker_path_stays_allowed(folder):
    """CONTROL: the same file that the bare name starts, named with its folder."""
    _allowed(AS_PG + [folder + '/psql', '-tAX', '-d', 'postgres', '-c', 'SHOW server_version_num;'])
    _allowed(AS_PG + [folder + '/createdb', '--owner=martiuser', 'cot'])
    # the argument rules are the same with a folder
    _refused(AS_PG + [folder + '/psql', '-d', 'cot'])
    _refused(AS_PG + [folder + '/psql', '-f', '/tmp/x.sql'])
    _refused(AS_PG + [folder + '/createdb', 'x'])


def test_the_allowed_tools_are_these_two():
    assert set(B._PG_AS_POSTGRES) == {'psql', 'createdb'}


def test_other_accounts_and_other_refusals_are_not_changed():
    """CONTROL: the rule for the other accounts, and the older refusals as postgres."""
    for argv in (
        ['runuser', '-u', 'mediamtx', '--', 'python3', '-I', '-', '/opt/mediamtx-webeditor/users.json'],
        ['runuser', '-u', 'tak', '--', 'sh', '-c', B.LE_JKS_WRITE_SH, 'sh', B.LE_JKS],
    ):
        assert _verdict(argv, STDIN) == ('ALLOW', ''), argv
    for tail in (['bash'], ['sh', '-c', 'id'], ['psql', '-f', '/tmp/x.sql'], ['psql', '-c', '\\o |id'],
                 ['psql'], ['psql', '-d', 'cot']):
        _refused(AS_PG + tail)
    for argv in (['runuser', '-u', 'postgres', 'psql', '-c', 'SELECT 1'],
                 ['runuser', '-u', 'postgres', '--'],
                 ['runuser', '-l', 'postgres', '-c', 'createdb --owner=martiuser cot']):
        _refused(argv)


# ---- the console's calls: each one must be a shape the rulebook allows ----

_CALL = re.compile(r"\b_(?:cot_)?pg_exec\(\s*(\[[^\]]*\])")
_DEF_OR_PROSE = re.compile(r"\b_(?:cot_)?pg_exec\(\s*(?:args\b|\)|\[\s*\.\.\.)")


def _console_calls():
    """(file, line, tool, list text) for each `_pg_exec([...` / `_cot_pg_exec([...` call."""
    out = []
    for path in [REPO / 'app.py'] + sorted((REPO / 'modules').glob('*.py')):
        src = path.read_text(encoding='utf-8')
        for m in re.finditer(r"\b_(?:cot_)?pg_exec\(", src):
            line = src.count('\n', 0, m.start()) + 1
            if _DEF_OR_PROSE.match(src, m.start()):
                continue
            lm = _CALL.match(src, m.start())
            assert lm, f'{path.name}:{line}: the tool of this call is not a list written in place'
            tool = re.match(r"\[\s*'([^']+)'", lm.group(1))
            assert tool, f'{path.name}:{line}: the tool of this call is not a plain name'
            out.append((path.name, line, tool.group(1), lm.group(1)))
    return out


def test_each_console_call_names_an_allowed_tool():
    """A new console call of another tool as postgres must come with its own rule."""
    calls = _console_calls()
    assert len(calls) >= 10, calls
    tools = {tool for _, _, tool, _ in calls}
    assert 'psql' in tools and 'createdb' in tools, tools
    for name, line, tool, _ in calls:
        assert tool in B._PG_AS_POSTGRES, f'{name}:{line}: `{tool}` as postgres has no broker rule'


def test_each_console_createdb_call_is_the_allowed_shape():
    seen = 0
    for name, line, tool, text in _console_calls():
        if tool != 'createdb':
            continue
        seen += 1
        _allowed(AS_PG + ast.literal_eval(text))
    assert seen >= 1


# ---- the dispatcher ----

class _Calls:
    def __init__(self):
        self.audit = []
        self.ran = []


@pytest.fixture
def dispatch(monkeypatch):
    """The real dispatcher, with the audit log and the process start replaced."""
    calls = _Calls()
    monkeypatch.setattr(B, 'audit', lambda peer, op, summary, verdict, detail='': calls.audit.append((op, verdict, detail)))
    monkeypatch.setattr(B, '_do_exec', lambda req: calls.ran.append(req) or {'ok': True, 'rc': 0})
    return calls


def test_enforce_mode_refuses_and_starts_nothing(dispatch, monkeypatch):
    monkeypatch.setattr(B, 'ENFORCE', True)
    for argv, stdin in PROOF:
        reply = B._dispatch({'op': 'exec', 'argv': argv, 'input_b64': stdin}, None)
        assert reply.get('ok') is False and reply.get('code') == 'DENIED', reply
    assert dispatch.ran == []
    assert [v for _, v, _ in dispatch.audit] == ['DENY'] * len(PROOF)
    # CONTROL: the console's shape runs
    reply = B._dispatch({'op': 'exec', 'argv': CREATEDB, 'input_b64': None}, None)
    assert reply.get('ok') is True, reply
    assert len(dispatch.ran) == 1
    assert [v for _, v, _ in dispatch.audit][-1] == 'ALLOW'


def test_audit_mode_records_it(dispatch, monkeypatch):
    """Audit mode still runs the request, and the log shows the refusal that enforce mode makes."""
    monkeypatch.setattr(B, 'ENFORCE', False)
    B._dispatch({'op': 'exec', 'argv': PROOF[0][0], 'input_b64': None}, None)
    assert [v for _, v, _ in dispatch.audit] == ['WOULD-DENY']


def test_dry_run_check_reports_the_refusal(dispatch):
    """`op: check` (the self-test's dry run) gives the same verdict and starts nothing."""
    reply = B._dispatch({'op': 'check', 'req': {'op': 'exec', 'argv': PROOF[0][0], 'input_b64': None}}, None)
    assert reply.get('verdict') == 'DENY', reply
    assert dispatch.ran == []
