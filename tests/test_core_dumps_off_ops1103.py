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
"""ops #1103 (Lynis KRNL-5820): core dumps off for logins and setuid programs.

The console writes `* hard core 0` to /etc/security/limits.d and `fs.suid_dumpable = 0` to
/etc/sysctl.d, and sets the kernel value now. It never writes `kernel.core_pattern` (the broker
refuses it: a `|cmd` value runs a command as root on every crash). The function runs from the
shipped app.py text; the broker rules are read from the shipped broker.
"""

import ast
import importlib.util
import pathlib
import subprocess
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

_FUNCS = ('_ensure_core_dumps_off',)
_CONSTS = ('CORE_DUMPS_LIMITS_PATH', 'CORE_DUMPS_SYSCTL_PATH',
           'CORE_DUMPS_LIMITS_TEXT', 'CORE_DUMPS_SYSCTL_TEXT')


class Box:
    """A fake box: which directories exist, what files hold, what the kernel says."""

    def __init__(self, dirs=('/etc', '/etc/security', '/etc/security/limits.d', '/etc/sysctl.d'),
                 files=None, suid='2', sysctl_rc=0, platform='linux', write_error=None):
        self.dirs = set(dirs)
        self.files = dict(files or {})
        self.suid = suid
        self.sysctl_rc = sysctl_rc
        self.platform = platform
        self.write_error = write_error
        self.writes = []
        self.made = []
        self.commands = []

    def ns(self):
        box = self

        class _Path:
            isdir = staticmethod(lambda p: p in box.dirs)
            dirname = staticmethod(lambda p: p.rsplit('/', 1)[0] or '/')

        def read_priv(path):
            if path not in box.files:
                raise FileNotFoundError(path)
            return box.files[path]

        def write_priv(path, content, mode='w', perm=None):
            if box.write_error:
                raise box.write_error
            box.files[path] = content
            box.writes.append((path, content, perm))

        def makedirs_priv(path, mode=None, exist_ok=True):
            box.dirs.add(path)
            box.made.append(path)

        def run(cmd, **kw):
            box.commands.append(list(cmd))
            if cmd[-2:] == ['-w', 'fs.suid_dumpable=0'] and box.sysctl_rc == 0:
                box.suid = '0'
            return types.SimpleNamespace(returncode=box.sysctl_rc, stdout='', stderr='boom' if box.sysctl_rc else '')

        def fake_open(path, *a, **kw):
            import io
            if path != '/proc/sys/fs/suid_dumpable' or box.suid is None:
                raise FileNotFoundError(path)
            return io.StringIO(box.suid + '\n')

        ns = {
            'os': types.SimpleNamespace(path=_Path),
            '_sys': types.SimpleNamespace(platform=box.platform),
            'subprocess': types.SimpleNamespace(run=run),
            '_sudo_wrap': lambda cmd: ['SUDO'] + list(cmd),
            '_read_priv': read_priv, '_write_priv': write_priv, '_makedirs_priv': makedirs_priv,
            'open': fake_open,
        }
        for node in TREE.body:
            if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
                exec(ast.get_source_segment(APP, node), ns)
            elif isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') in _CONSTS:
                exec(ast.get_source_segment(APP, node), ns)
        missing = [n for n in _FUNCS + _CONSTS if n not in ns]
        assert not missing, f'ops #1103 core-dump helpers missing from app.py: {missing}'
        return ns


def _run(box, logs=None):
    ns = box.ns()
    out = ns['_ensure_core_dumps_off']((logs.append if logs is not None else (lambda m: None)))
    return ns, out


# ── what lands on a box that has neither file ────────────────────────────────

def test_writes_both_files_and_sets_the_kernel_value():
    box = Box()
    ns, changed = _run(box)
    assert changed == ['limits', 'sysctl', 'suid_dumpable']
    assert box.files['/etc/security/limits.d/99-infra-tak-nocore.conf'] == ns['CORE_DUMPS_LIMITS_TEXT']
    assert box.files['/etc/sysctl.d/99-infra-tak-nocore.conf'] == ns['CORE_DUMPS_SYSCTL_TEXT']
    assert all(perm == 0o644 for _p, _c, perm in box.writes)
    assert box.commands == [['SUDO', 'sysctl', '-w', 'fs.suid_dumpable=0']]
    assert box.suid == '0'


def test_the_two_files_say_what_lynis_and_the_kernel_need():
    ns = Box().ns()
    limits = [l for l in ns['CORE_DUMPS_LIMITS_TEXT'].splitlines() if l and not l.startswith('#')]
    sysctl = [l for l in ns['CORE_DUMPS_SYSCTL_TEXT'].splitlines() if l and not l.startswith('#')]
    # limits.d wildcards skip root, so root has its own line (box check, test12: a root ssh login stayed unlimited)
    assert limits == ['* hard core 0', 'root hard core 0']
    assert sysctl == ['fs.suid_dumpable = 0']


def test_never_writes_core_pattern_in_a_file_or_a_command():
    """The broker refuses kernel.core_pattern (a pipe value runs a command as root on a crash)."""
    ns = Box().ns()
    for text in (ns['CORE_DUMPS_LIMITS_TEXT'], ns['CORE_DUMPS_SYSCTL_TEXT']):
        assert all('core_pattern' not in l for l in text.splitlines() if not l.startswith('#'))
    box = Box()
    _run(box)
    assert not any('core_pattern' in ' '.join(c) for c in box.commands)


# ── a box that already has it ────────────────────────────────────────────────

def test_second_run_changes_nothing():
    box = Box()
    _run(box)
    box.writes.clear()
    box.commands.clear()
    _ns, changed = _run(box)
    assert changed == []
    assert box.writes == [] and box.commands == []


def test_a_changed_file_is_put_back_and_the_kernel_is_left_alone_when_already_zero():
    box = Box(suid='0')
    _run(box)
    box.files['/etc/security/limits.d/99-infra-tak-nocore.conf'] = '* soft core unlimited\n'
    box.writes.clear()
    _ns, changed = _run(box)
    assert changed == ['limits']
    assert box.commands == []


# ── boxes that differ ────────────────────────────────────────────────────────

def test_no_etc_security_means_no_limits_file_and_no_invented_directory():
    box = Box(dirs=('/etc', '/etc/sysctl.d'))
    _ns, changed = _run(box)
    assert changed == ['sysctl', 'suid_dumpable']
    assert box.made == []
    assert '/etc/security/limits.d/99-infra-tak-nocore.conf' not in box.files


def test_limits_d_is_created_when_etc_security_exists_without_it():
    box = Box(dirs=('/etc', '/etc/security', '/etc/sysctl.d'))
    _ns, changed = _run(box)
    assert box.made == ['/etc/security/limits.d']
    assert 'limits' in changed


def test_not_linux_does_nothing():
    box = Box(platform='darwin')
    _ns, changed = _run(box)
    assert changed == [] and box.writes == [] and box.commands == []


def test_kernel_without_suid_dumpable_is_left_alone():
    box = Box(suid=None)
    _ns, changed = _run(box)
    assert changed == ['limits', 'sysctl']
    assert box.commands == []


# ── failures never raise ─────────────────────────────────────────────────────

def test_a_refused_write_is_logged_and_never_raised():
    box = Box(write_error=PermissionError('broker write denied'))
    logs = []
    _ns, changed = _run(box, logs)
    assert changed == []
    assert any('skipped (non-fatal)' in m for m in logs)


def test_a_failed_sysctl_is_logged_and_not_counted_as_changed():
    box = Box(sysctl_rc=1)
    logs = []
    _ns, changed = _run(box, logs)
    assert 'suid_dumpable' not in changed
    assert any('failed' in m for m in logs)


# ── wiring and the broker rules it depends on ────────────────────────────────

def test_the_console_start_runs_it():
    fn = next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == '_startup_migrations')
    assert '_ensure_core_dumps_off()' in ast.get_source_segment(APP, fn)


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops1103', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_broker_lets_a_non_root_console_write_both_files_and_run_the_sysctl():
    B = _broker()
    ns = Box().ns()
    for p in (ns['CORE_DUMPS_LIMITS_PATH'], ns['CORE_DUMPS_SYSCTL_PATH']):
        B._path_allowed(p)
    B._check_sysctl(['sysctl', '-w', 'fs.suid_dumpable=0'])


def test_the_broker_still_refuses_core_pattern():
    B = _broker()
    with pytest.raises(B.Denied):
        B._check_sysctl(['sysctl', '-w', 'kernel.core_pattern=|/bin/false'])
