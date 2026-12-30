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
import shlex
import subprocess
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


def _run_helper(uid, routed, container=False):
    """The real helper and the real _sudo_wrap; returns (argv, kwargs) of the one command."""
    seen = []
    n = {
        'os': types.SimpleNamespace(getuid=lambda: uid, environ={}, path=os.path),
        'subprocess': types.SimpleNamespace(run=lambda cmd, **kw: seen.append((cmd, kw)),
                                            PIPE=subprocess.PIPE, STDOUT=subprocess.STDOUT),
        'shlex': shlex, 'TAK_CONTAINER': 'takserver', '_tak_is_container': lambda: container,
        '_broker_should_route': lambda: routed, '_broker_available': lambda: routed,
        '_sys': types.SimpleNamespace(executable='/usr/bin/python3'),
        '_BROKER_CLIENT_PYFLAGS': ['-I', '-S'], '_BROKER_CLIENT': '/x/takwerx_brokerctl.py',
    }
    for name in ('_sudo_wrap', '_broker_env_for', '_tak_jar_argv', '_tak_schema_upgrade_run'):
        exec(compile(FUNCS[name], 'app.py:' + name, 'exec'), n)
    n['_tak_schema_upgrade_run'](3600)
    assert len(seen) == 1
    return seen[0]


def test_non_root_console_command_passes_the_broker_rules():
    cmd, kw = _run_helper(uid=1001, routed=True)
    assert '--' in cmd, f'the jar ran as the console account, which cannot read CoreConfig.xml: {cmd}'
    argv = cmd[cmd.index('--') + 1:]
    assert argv == ARGV
    assert B.check_exec(argv, kw['cwd']) == argv
    # without this the broker stops the command at its 600 s default
    assert kw['env']['TAKWERX_BROKER_TIMEOUT'] == '3598'
    assert kw['timeout'] == 3600 and not kw.get('shell')


def test_root_console_runs_the_same_command_as_tak_directly():
    cmd, kw = _run_helper(uid=0, routed=False)
    assert cmd == ARGV and kw['cwd'] == '/opt/tak'


@pytest.mark.parametrize('uid', [0, 1001])
def test_docker_tak_still_runs_the_jar_in_the_container(uid):
    cmd, _kw = _run_helper(uid=uid, routed=bool(uid), container=True)
    assert cmd[:3] == ['docker', 'exec', 'takserver'] and 'runuser' not in cmd[-1]


@pytest.mark.parametrize('cwd', [None, '', '/', '/tmp', '/opt/tak/', '/opt/tak/db-utils',
                                 '/home/takwerx'])
def test_broker_refuses_any_other_working_folder(cwd):
    with pytest.raises(B.Denied):
        B.check_exec(list(ARGV), cwd)


def test_broker_refuses_standard_input():
    with pytest.raises(B.Denied):
        B.check_exec(list(ARGV), '/opt/tak', has_stdin=True)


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
