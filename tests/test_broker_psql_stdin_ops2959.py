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
"""Broker rulebook: `psql` as postgres is inline SQL only (ops #2959).

The console runs `runuser -u postgres -- psql ... -c "<SQL>"` and nothing else. The
rulebook reads the `-c` text. It cannot read text that arrives on standard input, so:

  * a `psql` request as postgres must have `-c`. With `-c`, psql does not read
    commands from standard input (PostgreSQL manual, psql, option `-c`:
    https://www.postgresql.org/docs/current/app-psql.html);
  * a `psql` request as postgres that carries standard input (`input_b64`) is refused.

Each refused row has a CONTROL: the console's own shape, which must stay ALLOWED.
Nothing is executed: the rulebook and the dispatcher are called directly, and the
function that starts a process is replaced.
"""

import base64
import importlib.util
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_psql_stdin', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()

PSQL = ['runuser', '-u', 'postgres', '--', 'psql']
STDIN = base64.b64encode(b'SELECT 1;\n').decode()


def _verdict(argv, input_b64=None, with_key=True):
    req = {'op': 'exec', 'argv': argv}
    if with_key:
        req['input_b64'] = input_b64
    return B._evaluate(req)


# psql as postgres with no -c: psql would take its commands from standard input.
NO_C = [
    PSQL,
    PSQL + ['-d', 'cot'],
    PSQL + ['cot'],
    PSQL + ['-dcot'],
    PSQL + ['-tAX', '-d', 'postgres'],
    PSQL + ['-q', '-t', '-A', '-p', '5432'],
    PSQL + ['-tAF', '|', 'cot'],
    ['runuser', '-u', 'postgres', '--', '/usr/bin/psql', '-d', 'cot'],
]

# Every psql shape the console sends as postgres (_pg_exec / _cot_pg_exec call sites,
# the shell lines, the client feed module, the audit logs). Each one has -c.
CONSOLE_SHAPES = [
    PSQL + ['-tAc', "SELECT pg_database_size('cot')"],
    PSQL + ['cot', '-tAc', 'SELECT 1'],
    PSQL + ['cot', '-tAc', 'SELECT count(*) FROM groups'],
    PSQL + ['cot', '-tAF', '\t', '-c', 'SELECT 1'],
    PSQL + ['cot', '-tA', '-c', 'SELECT 1'],
    PSQL + ['-t', '-A', '-d', 'cot', '-c', 'SELECT 1'],
    PSQL + ['-t', '-A', '-c', "SELECT COALESCE(pg_database_size('cot'), 0);"],
    PSQL + ['-tAX', '-d', 'postgres', '-p', '5432', '-c', 'SHOW data_directory;'],
    PSQL + ['-tAX', '-d', 'postgres', '-c', 'SHOW server_version_num;'],
    PSQL + ['-q', '-d', 'postgres', '-c', 'SELECT 1'],
    PSQL + ['-d', 'cot', '-c', 'VACUUM ANALYZE cot_router'],
    PSQL + ['-X', '-q', '-tA', '-F', '|', '-c', 'SELECT 1'],
    PSQL + ['-c', 'DROP DATABASE IF EXISTS cot WITH (FORCE);'],
    PSQL + ['-c', 'DROP USER IF EXISTS martiuser;'],
    PSQL + ['-cSELECT 1'],
]


@pytest.mark.parametrize('argv', NO_C)
def test_psql_without_c_and_with_stdin_is_refused(argv):
    """The proof test of ops #2959: no -c, SQL on standard input."""
    verdict, reason = _verdict(argv, STDIN)
    assert verdict == 'DENY', (argv, reason)


@pytest.mark.parametrize('argv', NO_C)
def test_psql_without_c_is_refused_with_no_stdin_too(argv):
    """Not only `input_b64`: a psql with no -c reads whatever standard input it gets."""
    assert _verdict(argv)[0] == 'DENY', argv
    assert _verdict(argv, with_key=False)[0] == 'DENY', argv
    with pytest.raises(B.Denied):
        B.check_exec(argv)


@pytest.mark.parametrize('argv', CONSOLE_SHAPES)
def test_psql_with_c_and_with_stdin_is_refused(argv):
    """With -c, standard input is only COPY data. No console call sends any: refuse it."""
    verdict, reason = _verdict(argv, STDIN)
    assert verdict == 'DENY', (argv, reason)
    assert 'standard input' in reason


@pytest.mark.parametrize('argv', CONSOLE_SHAPES)
def test_console_psql_shapes_stay_allowed(argv):
    """CONTROL: the same shapes with no standard input, in each form a client sends it."""
    assert _verdict(argv, None) == ('ALLOW', ''), argv           # brokerctl: "input_b64": null
    assert _verdict(argv, '') == ('ALLOW', ''), argv             # empty standard input
    assert _verdict(argv, with_key=False) == ('ALLOW', ''), argv  # no key at all
    assert B.check_exec(argv) == argv


def test_other_stdin_shapes_are_not_changed():
    """CONTROL: the by-design standard-input shapes of other accounts still pass."""
    for argv in (
        ['runuser', '-u', 'mediamtx', '--', 'python3', '-I', '-', '/opt/mediamtx-webeditor/users.json'],
        ['runuser', '-u', 'tak', '--', 'sh', '-c', B.LE_JKS_WRITE_SH, 'sh', B.LE_JKS],
    ):
        assert _verdict(argv, STDIN) == ('ALLOW', ''), argv


def test_older_refusals_do_not_depend_on_stdin():
    """The older psql refusals hold with and without standard input."""
    for argv in (
        PSQL + ['-f', '/tmp/x.sql'],
        PSQL + ['-c', '\\o |id'],
        PSQL + ['-c', "COPY t TO PROGRAM 'id'"],
        ['runuser', '-u', 'postgres', '--', 'bash'],
    ):
        assert _verdict(argv)[0] == 'DENY', argv
        assert _verdict(argv, STDIN)[0] == 'DENY', argv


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
    reply = B._dispatch({'op': 'exec', 'argv': PSQL + ['-d', 'cot'], 'input_b64': STDIN}, None)
    assert reply.get('ok') is False and reply.get('code') == 'DENIED', reply
    assert dispatch.ran == []
    assert [v for _, v, _ in dispatch.audit] == ['DENY']
    # CONTROL: the console's shape runs
    reply = B._dispatch({'op': 'exec', 'argv': PSQL + ['-d', 'cot', '-c', 'SELECT 1'], 'input_b64': None}, None)
    assert reply.get('ok') is True, reply
    assert len(dispatch.ran) == 1
    assert [v for _, v, _ in dispatch.audit] == ['DENY', 'ALLOW']


def test_audit_mode_records_it(dispatch, monkeypatch):
    """Audit mode still runs the request, and the log shows the refusal that enforce mode makes."""
    monkeypatch.setattr(B, 'ENFORCE', False)
    B._dispatch({'op': 'exec', 'argv': PSQL + ['-d', 'cot'], 'input_b64': STDIN}, None)
    assert [v for _, v, _ in dispatch.audit] == ['WOULD-DENY']


def test_dry_run_check_reports_the_refusal(dispatch):
    """`op: check` (the self-test's dry run) gives the same verdict and starts nothing."""
    reply = B._dispatch({'op': 'check', 'req': {'op': 'exec', 'argv': PSQL + ['-d', 'cot'], 'input_b64': STDIN}}, None)
    assert reply.get('verdict') == 'DENY', reply
    assert dispatch.ran == []
