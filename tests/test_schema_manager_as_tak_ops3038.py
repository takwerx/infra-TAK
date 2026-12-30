# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #3038: TAK's SchemaManager must be able to read CoreConfig.xml on a managed-database box.

Field: TAK Server 5.7 to 5.8 with an external database. CoreConfig.xml is 0640 tak:tak and the
console runs as `takwerx`, so `java -jar SchemaManager.jar upgrade` failed with "Permission
denied", the schema stayed on 99 and TAK stayed stopped. The call runs as `tak` now, and the
root broker must accept exactly that command."""

import ast
import importlib.util
import os
import pathlib
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
JAR = '/opt/tak/db-utils/SchemaManager.jar'
ARGV = ['runuser', '-u', 'tak', '--', 'java', '-jar', JAR, 'upgrade']

_spec = importlib.util.spec_from_file_location('_broker3038', REPO / 'broker' / 'takwerx_broker.py')
B = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(B)

FUNCS = {n.name: ast.get_source_segment(APP, n) for n in ast.parse(APP).body
         if isinstance(n, ast.FunctionDef)}


def _run_helper(uid, routed):
    """The real helper and the real _sudo_wrap; returns (argv, kwargs) of the one command."""
    seen = []
    n = {
        'os': types.SimpleNamespace(getuid=lambda: uid, environ={}),
        'subprocess': types.SimpleNamespace(run=lambda cmd, **kw: seen.append((cmd, kw))),
        '_broker_should_route': lambda: routed, '_broker_available': lambda: routed,
        '_sys': types.SimpleNamespace(executable='/usr/bin/python3'),
        '_BROKER_CLIENT_PYFLAGS': ['-I', '-S'], '_BROKER_CLIENT': '/x/takwerx_brokerctl.py',
    }
    for name in ('_sudo_wrap', '_broker_env_for', '_tak_schema_manager_managed'):
        exec(compile(FUNCS[name], 'app.py:' + name, 'exec'), n)
    n['_tak_schema_manager_managed'](3600)
    assert len(seen) == 1
    return seen[0]


def test_non_root_console_command_passes_the_broker_rules():
    cmd, kw = _run_helper(uid=1001, routed=True)
    argv = cmd[cmd.index('--') + 1:]
    assert argv == ARGV
    assert B.check_exec(argv, kw['cwd']) == argv
    # without this the broker stops the command at its 600 s default
    assert kw['env']['TAKWERX_BROKER_TIMEOUT'] == '3598'
    assert kw['timeout'] == 3600 and not kw.get('shell')


def test_root_console_runs_the_same_command_as_tak_directly():
    cmd, kw = _run_helper(uid=0, routed=False)
    assert cmd == ARGV and kw['cwd'] == '/opt/tak'


@pytest.mark.parametrize('cwd', [None, '', '/', '/tmp', '/opt/tak/', '/opt/tak/db-utils',
                                 '/home/takwerx'])
def test_broker_refuses_any_other_working_folder(cwd):
    with pytest.raises(B.Denied):
        B.check_exec(list(ARGV), cwd)


@pytest.mark.parametrize('argv', [
    ARGV[:-1],
    ARGV[:-1] + ['purge'],
    ARGV + ['-url', 'jdbc:postgresql://example.invalid/cot'],
    ARGV[:4] + ['java', '-jar', '/tmp/SchemaManager.jar', 'upgrade'],
    ARGV[:4] + ['java', '-cp', '/tmp', '-jar', JAR, 'upgrade'],
    ARGV[:4] + ['/tmp/java', '-jar', JAR, 'upgrade'],
    ['runuser', '-u', 'postgres', '--'] + ARGV[4:],
    ['runuser', '-u', 'root', '--'] + ARGV[4:],
    ARGV[4:],
], ids=['no-verb', 'purge', 'extra-url', 'other-jar', 'classpath', 'other-java', 'postgres',
        'root', 'java-as-root'])
def test_broker_refuses_every_other_shape(argv):
    with pytest.raises(B.Denied):
        B.check_exec(list(argv), '/opt/tak')


@pytest.mark.parametrize('fn', ['run_takserver_58_migration', '_tak_external_schema_update',
                                'run_takserver_deploy'])
def test_each_managed_schema_step_uses_the_helper(fn):
    assert '_tak_schema_manager_managed(' in FUNCS[fn]


def test_no_schema_step_runs_the_jar_as_the_console_user():
    assert f'cd /opt/tak && java -jar {JAR}' not in APP
