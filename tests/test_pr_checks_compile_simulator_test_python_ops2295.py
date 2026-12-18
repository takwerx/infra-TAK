# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #2295: code the tests import must compile on the Python the tests run on.

PR 1116 (ops #2287) put an f-string with the same quote inside its braces in simulator/engine/core.py. That
is legal on Python 3.12 only (PEP 701). The `compile` job passed, because it compiled simulator/ with 3.12
(the container's Python). The `pytest` job failed about 24 minutes later: it runs on 3.10 and
tests/test_simulator_test_video_ops2287.py imports simulator/engine (SyntaxError: f-string: expecting '}').
The same trap hit before (ops #1823, and the 3.9 f-string backslash lesson).

What must hold, read from the workflow as text (no YAML library needed):
  * the `compile` job compiles simulator/ with the same Python the `pytest` job uses, so the error shows in
    seconds and not after the whole test suite;
  * the container's own Python (3.12) is still checked, so a construct that is too old for the container
    fails too.
And the checker itself must fail a 3.12-only f-string when it runs on an older Python.
"""
import pathlib
import re
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PR_CHECKS = ROOT / '.github' / 'workflows' / 'pr-checks.yml'
COMPILE_CHECK = ROOT / '.github' / 'ci' / 'compile_check.py'


def _code():
    text = PR_CHECKS.read_text(encoding='utf-8')
    return '\n'.join(l for l in text.splitlines() if not l.lstrip().startswith('#'))


def _job(name):
    """The text of one top-level job under `jobs:` (from `  name:` to the next job key)."""
    m = re.search(r'^  %s:\s*\n((?:(?:    .*)?\n)+)' % re.escape(name), _code() + '\n', re.M)
    assert m, f'pr-checks.yml has no job named {name}'
    return m.group(1)


def _steps(job_text):
    """The steps of a job, in order, as ('python', version) and ('run', command) pairs."""
    steps = []
    py = None
    for line in job_text.splitlines():
        m = re.match(r"\s+python-version:\s*'?([0-9.]+)'?\s*$", line)
        if m:
            py = m.group(1)
            steps.append(('python', py))
            continue
        m = re.match(r'\s+- run:\s*(.+?)\s*$', line)
        if m:
            steps.append(('run', m.group(1)))
    return steps


def _simulator_compile_pythons():
    """Python versions that run `compile_check.py --only simulator/` in the compile job, in order."""
    current = None
    seen = []
    for kind, value in _steps(_job('compile')):
        if kind == 'python':
            current = value
        elif 'compile_check.py --only simulator/' in value:
            seen.append(current)
    return seen


def _pytest_python():
    versions = [v for k, v in _steps(_job('pytest')) if k == 'python']
    assert len(versions) == 1, f'pytest job should set one Python, got {versions}'
    return versions[0]


def test_simulator_is_compiled_on_the_python_pytest_runs_on():
    pytest_py = _pytest_python()
    assert pytest_py in _simulator_compile_pythons(), (
        f'the pytest job runs on Python {pytest_py} and imports simulator/, but the compile job only checks '
        f'simulator/ on {_simulator_compile_pythons()} (ops #2295)')


def test_simulator_is_still_compiled_on_the_container_python():
    dockerfile = (ROOT / 'simulator' / 'Dockerfile').read_text(encoding='utf-8')
    m = re.search(r'^FROM\s+python:(\d+\.\d+)', dockerfile, re.M)
    assert m, 'simulator/Dockerfile has no FROM python:X.Y line'
    assert m.group(1) in _simulator_compile_pythons(), (
        f'simulator/ runs in python:{m.group(1)} but the compile job does not check it on that Python')


def test_each_simulator_check_follows_its_own_python_setup():
    """A run line must come after a setup-python step, or it runs on whatever the runner has."""
    assert all(v for v in _simulator_compile_pythons())


# What 3.12 accepts and 3.10 rejects: the same quote mark inside an f-string's braces (PEP 701).
THREE_TWELVE_ONLY = "d = {'k': 1}\nprint(f\"{d[\"k\"]}\")\n"


def _compile_check_in_scratch_repo(tmp_path):
    (tmp_path / 'simulator').mkdir()
    (tmp_path / 'simulator' / 'new.py').write_text(THREE_TWELVE_ONLY, encoding='utf-8')
    for cmd in (['git', 'init', '-q'], ['git', 'add', '-A']):
        subprocess.run(cmd, cwd=tmp_path, check=True)
    return subprocess.run([sys.executable, '-I', str(COMPILE_CHECK), '--only', 'simulator/'],
                          cwd=tmp_path, capture_output=True, text=True)


@pytest.mark.skipif(sys.version_info >= (3, 12), reason='this Python accepts the 3.12-only f-string')
def test_compile_check_fails_a_312_only_fstring_on_an_older_python(tmp_path):
    proc = _compile_check_in_scratch_repo(tmp_path)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert '::error file=simulator/new.py' in proc.stdout
    assert '1 failed' in proc.stdout
