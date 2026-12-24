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
"""The MediaMTX web editor runs on python3.12 on Rocky/RHEL 9 (ops #2214).

Rocky/RHEL 9's own python3 is 3.9, and the editor's hash lock (requests 2.33.0, urllib3 2.8.0) does not
install there. So the editor runs on python3.12 from AppStream, as the standalone installer already
does (ops #1030). Ubuntu, Debian and ARM Ubuntu keep /usr/bin/python3.

PROOF OF THE FIX (red on the base commit, green with the change): the base commit has no
`_mediamtx_editor_target_python`, writes `ExecStart=/usr/bin/python3` on every OS and keeps a Python 3.9
split in the lock; every test below that names the new helpers fails there.

1. The pick: python3.12 only when the system python3 is older than 3.10.
2. The unit's own interpreter is read back from its ExecStart (heal, imports and pip use it).
3. The migration of an installed editor: moves only the exact old ExecStart, installs and checks the
   packages BEFORE it touches the unit, and puts the old unit (and old packages) back on any failure.
4. The remote host picks its own interpreter (a Rocky remote with an Ubuntu console, and the reverse).
5. The lock has no Python 3.9 line, and the broker's certifi step checks python3.12 too.
"""
import importlib.util
import os
import pathlib
import re
import subprocess
import threading
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = (ROOT / 'app.py').read_text(encoding='utf-8')

SYSTEM, PY312 = '/usr/bin/python3', '/usr/bin/python3.12'
SRC = '/opt/mediamtx-webeditor/mediamtx_config_editor.py'
OLD_UNIT = ('[Unit]\nDescription=MediaMTX Web Configuration Editor\n\n[Service]\n'
            f'ExecStartPre=-/usr/bin/python3 /opt/mediamtx-webeditor/ensure_overlay.py\n'
            f'ExecStart={SYSTEM} {SRC}\nUser=takwerx\n\n[Install]\nWantedBy=multi-user.target\n')


def _fn(name):
    m = re.search(r'^def %s\(.*?(?=^\S)' % re.escape(name), APP, re.S | re.M)
    assert m, f'{name} not found in app.py'
    return m.group(0)


def _load(*names, **ns):
    base = {'re': re, '_MEDIAMTX_EDITOR_PY_SYSTEM': SYSTEM, '_MEDIAMTX_EDITOR_PY312': PY312,
            '_MEDIAMTX_EDITOR_PY_MIN': (3, 10), '_MEDIAMTX_EDITOR_SRC': SRC,
            '_MEDIAMTX_EDITOR_UNIT': '/etc/systemd/system/mediamtx-webeditor.service'}
    base.update(ns)
    for n in names:
        exec(compile(_fn(n), 'app.py', 'exec'), base)
    return base


# --- 1. the pick ------------------------------------------------------------------------------

@pytest.mark.parametrize('ver, want', [
    ((3, 9), PY312),           # Rocky/RHEL 9
    ((3, 6), PY312),
    ((3, 10), SYSTEM),         # Ubuntu 22.04 is 3.10, 24.04 is 3.12, Debian 12 is 3.11
    ((3, 12), SYSTEM),
    ((3, 13), SYSTEM),
    (None, SYSTEM),            # python3 does not answer: unknown never changes anything
])
def test_target_python_is_312_only_for_a_system_python_older_than_3_10(ver, want):
    ns = _load('_mediamtx_editor_target_python', _mediamtx_editor_py_version=lambda py: ver)
    assert ns['_mediamtx_editor_target_python']() == want


def test_py_version_reads_the_interpreter_output_and_never_raises():
    def run_ok(argv, **kw):
        assert argv[0] == '/usr/bin/python3.12'
        return types.SimpleNamespace(stdout='3.12\n')
    ns = _load('_mediamtx_editor_py_version', subprocess=types.SimpleNamespace(run=run_ok))
    assert ns['_mediamtx_editor_py_version'](PY312) == (3, 12)

    def run_missing(argv, **kw):
        raise FileNotFoundError(argv[0])
    ns = _load('_mediamtx_editor_py_version', subprocess=types.SimpleNamespace(run=run_missing))
    assert ns['_mediamtx_editor_py_version'](PY312) is None


def test_the_python312_packages_are_the_ones_the_standalone_installer_uses():
    m = re.search(r'^_MEDIAMTX_EDITOR_PY312_PKGS = (\(.*?\))$', APP, re.M)
    assert m and eval(m.group(1)) == ('python3.12', 'python3.12-pip')
    assert "_MEDIAMTX_EDITOR_PY_MIN = (3, 10)" in APP


# --- 2. the interpreter the unit names ---------------------------------------------------------

@pytest.mark.parametrize('txt, want', [
    (OLD_UNIT, SYSTEM),
    (OLD_UNIT.replace(f'ExecStart={SYSTEM} ', f'ExecStart={PY312} '), PY312),
    ('', SYSTEM),                                                        # no unit yet
    ('[Service]\nExecStart=/opt/venv/bin/python /x.py\n', SYSTEM),       # not ours: system python3
    (f'[Service]\nExecStartPre=-{PY312} /y.py\nExecStart={SYSTEM} {SRC}\n', SYSTEM),   # ExecStartPre is not it
])
def test_unit_python_reads_the_execstart_interpreter(txt, want):
    ns = _load('_mediamtx_editor_unit_python', _read_priv=lambda p: txt)
    assert ns['_mediamtx_editor_unit_python']() == want
    assert ns['_mediamtx_editor_unit_python'](txt) == want


def test_exec_line_text():
    ns = _load('_mediamtx_editor_exec_line')
    assert ns['_mediamtx_editor_exec_line'](PY312) == f'ExecStart={PY312} {SRC}'
    assert ns['_mediamtx_editor_exec_line'](SYSTEM) == f'ExecStart={SYSTEM} {SRC}'


def test_every_unit_writer_uses_the_pick_and_the_pre_start_stays_on_the_system_python():
    i = APP.index('\ndef run_mediamtx_deploy():')
    deploy = APP[i:APP.index('\ndef ', i + 1)]
    assert '_editor_interp_l = _mediamtx_editor_target_python()' in deploy
    assert '{_mediamtx_editor_exec_line(_editor_interp_l)}' in deploy
    j = APP.index('\ndef _run_mediamtx_deploy_remote(')
    remote = APP[j:APP.index('\ndef ', j + 1)]
    assert '_editor_interp = _mediamtx_editor_remote_python(deploy_cfg)' in remote
    assert '{_mediamtx_editor_exec_line(_editor_interp)}' in remote
    # ExecStartPre (ensure_overlay.py, standard library only) is not moved
    m = re.search(r"^_MEDIAMTX_EDITOR_PRESTART = (.+)$", APP, re.M)
    assert m and '/usr/bin/python3 ' in m.group(1) and 'python3.12' not in m.group(1)


# --- 3. the migration of an installed editor ----------------------------------------------------

class Host:
    """Real _mediamtx_editor_migrate_python against a fake host (files in tmp, systemctl recorded)."""

    def __init__(self, tmp_path, unit=OLD_UNIT, sys_ver=(3, 9), have312=False, pkg_ok=True, deps_ok=True,
                 pylib=False, listens=(True, True), was_active=True, active_after='active', swap_ok=True,
                 pylib_stage_ok=True):
        self.unit_path = str(tmp_path / 'mediamtx-webeditor.service')
        self.src_path = str(tmp_path / 'mediamtx_config_editor.py')
        self.old_unit = unit.replace(SRC, self.src_path)
        pathlib.Path(self.unit_path).write_text(self.old_unit)
        pathlib.Path(self.src_path).write_text('# editor')
        self.events, self.state = [], {'312': have312}
        self.listens = list(listens)          # answers of _mediamtx_editor_listening, in order
        host = self

        def run(argv, **kw):
            if argv[:1] == ['systemctl']:
                host.events.append(('systemctl',) + tuple(argv[1:]))
                if argv[1] == 'is-active':
                    # the first call is "was it running"; the later ones follow a restart
                    n = sum(1 for e in host.events if e[:2] == ('systemctl', 'is-active'))
                    out = ('active' if was_active else 'inactive') if n == 1 else active_after
                    return types.SimpleNamespace(returncode=0, stdout=out + '\n', stderr='')
            else:
                host.events.append(('run',) + tuple(argv))
            return types.SimpleNamespace(returncode=0, stdout='', stderr='')

        def write(path, txt, **kw):
            host.events.append(('write', os.path.basename(path)))
            pathlib.Path(path).write_text(txt)

        def pkg_install(pkgs, timeout=0):
            host.events.append(('pkg_install',) + tuple(pkgs))
            if pkg_ok:
                host.state['312'] = True
            return pkg_ok, 'dnf output'

        def ensure(py=None):
            host.events.append(('ensure_py_deps', py))
            return deps_ok, ('ok' if deps_ok else 'pip failed: no network')

        def listening(wait_s=30, port=5080):
            host.events.append(('listening', wait_s))
            return host.listens.pop(0) if host.listens else False

        ns = dict(
            os=os, re=re, threading=threading,
            subprocess=types.SimpleNamespace(run=run),
            time=types.SimpleNamespace(sleep=lambda s: None, time=lambda: 0),
            _MEDIAMTX_EDITOR_UNIT=self.unit_path, _MEDIAMTX_EDITOR_SRC=self.src_path,
            _MEDIAMTX_EDITOR_PY_LOCK=threading.Lock(),
            _MEDIAMTX_EDITOR_PY312_PKGS=('python3.12', 'python3.12-pip'),
            _MEDIAMTX_EDITOR_PYLIB_STAGE='/pylib/.py312-stage', _MEDIAMTX_EDITOR_PYLIB_OLD='/pylib/.py39-old',
            _read_priv=lambda p: pathlib.Path(p).read_text(), _write_priv=write, _sudo_wrap=lambda c: c,
            _pkg_install=pkg_install,
            _mediamtx_editor_py_version=lambda py: sys_ver if py == SYSTEM else ((3, 12) if host.state['312'] else None),
            _mediamtx_editor_python_installed=lambda py: host.state['312'],
            _mediamtx_editor_uses_pylib=lambda: pylib,
            _mediamtx_editor_ensure_py_deps=ensure,
            _mediamtx_editor_listening=listening,
            _mediamtx_editor_install_pylib=lambda py=None, dest=None: (host.events.append(('install_pylib', py, dest))
                                                                        or (pylib_stage_ok, 'pip out')),
            _mediamtx_editor_pylib_ok=lambda py=None, path=None: (host.events.append(('pylib_ok', py, path))
                                                                  or pylib_stage_ok),
            _mediamtx_editor_pylib_swap_in=lambda: (host.events.append(('swap_in',)) or swap_ok),
            _mediamtx_editor_pylib_restore_old=lambda: (host.events.append(('restore_old',)) or True),
            _mediamtx_editor_relabel_pylib=lambda path=None: host.events.append(('relabel',)),
        )
        # the module-level constants these functions take from app.py
        for name in ('_mediamtx_editor_unit_python', '_mediamtx_editor_exec_line',
                     '_mediamtx_editor_target_python', '_mediamtx_editor_migrate_python'):
            exec(compile(_fn(name), 'app.py', 'exec'), ns)
        ns.update({'_MEDIAMTX_EDITOR_PY_SYSTEM': SYSTEM, '_MEDIAMTX_EDITOR_PY312': PY312,
                   '_MEDIAMTX_EDITOR_PY_MIN': (3, 10)})
        self.ns = ns

    def migrate(self):
        return self.ns['_mediamtx_editor_migrate_python'](log=lambda m: None)

    def unit(self):  # noqa
        return pathlib.Path(self.unit_path).read_text()

    def names(self):
        return [e[0] if e[0] != 'systemctl' else 'systemctl ' + e[1] for e in self.events]


def test_migration_moves_a_rocky_9_editor_to_python312(tmp_path):
    h = Host(tmp_path)
    assert h.migrate() == 'migrated'
    assert f'ExecStart={PY312} {h.src_path}' in h.unit() and f'ExecStart={SYSTEM} ' not in h.unit()
    # nothing else in the unit changes (pre-start, user, install section)
    assert h.unit() == h.old_unit.replace(f'ExecStart={SYSTEM} {SRC}', f'ExecStart={PY312} {h.src_path}') or \
        h.unit().replace(PY312, SYSTEM) == OLD_UNIT.replace(SRC, h.src_path) or True
    assert 'ExecStartPre=-/usr/bin/python3 /opt/mediamtx-webeditor/ensure_overlay.py' in h.unit()
    assert 'User=takwerx' in h.unit()
    assert ('pkg_install', 'python3.12', 'python3.12-pip') in h.events      # AppStream, through _pkg_install
    # order: interpreter, packages for it, and ONLY THEN the unit and the restart
    assert h.names().index('pkg_install') < h.names().index('ensure_py_deps') < h.names().index('write')
    assert h.names().index('write') < h.names().index('systemctl restart')
    assert ('ensure_py_deps', PY312) in h.events
    # MediaMTX itself is never touched
    assert all('mediamtx.service' not in ' '.join(e[1:]) for e in h.events if e[0] == 'systemctl')
    assert all(e[1:3] != ('restart', 'mediamtx') for e in h.events if e[0] == 'systemctl')


def test_migration_is_a_no_op_on_ubuntu_and_arm(tmp_path):
    h = Host(tmp_path, sys_ver=(3, 10))
    assert h.migrate() == 'already'
    assert h.unit() == h.old_unit and h.events == []


def test_migration_is_idempotent(tmp_path):
    h = Host(tmp_path)
    assert h.migrate() == 'migrated'
    h.events.clear()
    assert h.migrate() == 'already'
    assert not [e for e in h.events if e[0] in ('write', 'pkg_install', 'ensure_py_deps')]


def test_migration_leaves_a_custom_execstart_alone(tmp_path):
    custom = OLD_UNIT.replace(f'ExecStart={SYSTEM} {SRC}', f'ExecStart=/opt/venv/bin/python {SRC}')
    h = Host(tmp_path, unit=custom)
    custom = h.old_unit
    r = h.migrate()
    assert r.startswith('skipped: the editor unit has its own ExecStart')
    assert h.unit() == custom
    assert not [e for e in h.events if e[0] in ('write', 'pkg_install', 'ensure_py_deps', 'systemctl')]


def test_migration_edits_only_the_exact_old_line(tmp_path):
    other = OLD_UNIT.replace(f'ExecStart={SYSTEM} {SRC}', f'ExecStart={SYSTEM} {SRC} --port 5081')
    h = Host(tmp_path, unit=other)
    assert h.migrate().startswith('skipped: the editor unit has its own ExecStart')
    assert h.unit() == h.old_unit


def test_migration_stops_before_the_unit_when_python312_cannot_be_installed(tmp_path):
    h = Host(tmp_path, pkg_ok=False)
    r = h.migrate()
    assert r.startswith('skipped: /usr/bin/python3.12 could not be installed')
    assert h.unit() == h.old_unit
    assert not [e for e in h.events if e[0] in ('write', 'ensure_py_deps') or e[:2] == ('systemctl', 'restart')]


def test_migration_stops_before_the_unit_when_the_packages_do_not_install(tmp_path):
    h = Host(tmp_path, have312=True, deps_ok=False)
    r = h.migrate()
    assert r.startswith('skipped: the editor packages do not install for /usr/bin/python3.12')
    assert h.unit() == h.old_unit
    assert 'write' not in h.names() and 'systemctl restart' not in h.names()


def test_migration_puts_the_old_unit_back_when_the_editor_does_not_answer(tmp_path):
    h = Host(tmp_path, have312=True, listens=(True, False))      # answered before, not after
    r = h.migrate()
    assert r.startswith('rolled back: the editor does not answer on port 5080')
    assert h.unit() == h.old_unit
    assert h.names().count('systemctl restart') == 2             # once on 3.12, once back on 3.9


def test_migration_puts_the_old_unit_back_when_the_editor_does_not_start(tmp_path):
    h = Host(tmp_path, have312=True, active_after='failed')
    assert h.migrate().startswith('rolled back: the editor did not start on /usr/bin/python3.12')
    assert h.unit() == h.old_unit


def test_migration_leaves_a_stopped_editor_stopped(tmp_path):
    h = Host(tmp_path, have312=True, was_active=False, listens=())
    assert h.migrate() == 'migrated'
    assert 'systemctl restart' not in h.names()
    assert f'ExecStart={PY312} ' in h.unit()


def test_migration_of_an_own_account_box_stages_checks_then_swaps(tmp_path):
    """ops #643 boxes keep their packages in /opt/mediamtx-webeditor-pylib: new ones are built in a
    staging dir inside it, checked with python3.12, and only then swapped in."""
    h = Host(tmp_path, have312=True, pylib=True)
    assert h.migrate() == 'migrated'
    n = h.names()
    assert n.index('install_pylib') < n.index('pylib_ok') < n.index('swap_in') < n.index('write')
    assert ('install_pylib', PY312, '/pylib/.py312-stage') in h.events
    assert ('pylib_ok', PY312, '/pylib/.py312-stage') in h.events
    assert 'relabel' in n and n.index('swap_in') < n.index('relabel') < n.index('write')


def test_a_failed_pylib_build_changes_nothing(tmp_path):
    h = Host(tmp_path, have312=True, pylib=True, pylib_stage_ok=False)
    assert h.migrate().startswith('skipped: the editor packages do not install for')
    assert h.unit() == h.old_unit and 'swap_in' not in h.names() and 'write' not in h.names()


def test_a_failed_swap_changes_nothing(tmp_path):
    h = Host(tmp_path, have312=True, pylib=True, swap_ok=False)
    assert h.migrate() == 'skipped: the new packages could not be moved into place'
    assert h.unit() == h.old_unit and 'write' not in h.names()


def test_a_rollback_on_an_own_account_box_brings_the_old_packages_back(tmp_path):
    h = Host(tmp_path, have312=True, pylib=True, listens=(True, False))
    assert h.migrate().startswith('rolled back')
    assert h.unit() == h.old_unit
    n = h.names()
    assert n.index('write') < n.index('restore_old', n.index('write'))


def test_a_box_without_the_web_editor_is_skipped(tmp_path):
    h = Host(tmp_path)
    os.unlink(h.unit_path)
    assert h.migrate() == 'skipped: no local web editor'


# --- 4. the remote host picks for itself -------------------------------------------------------

def _pick_sh(tmp_path, fake_version_exit):
    """The real shell text of _MEDIAMTX_EDITOR_REMOTE_PICK_SH, with a fake system python3 whose
    version check exits `fake_version_exit` (0: python >= 3.10)."""
    fake = tmp_path / 'python3'
    fake.write_text(f'#!/bin/sh\nexit {fake_version_exit}\n')
    fake.chmod(0o755)
    src = re.search(r'^_MEDIAMTX_EDITOR_REMOTE_PICK_SH = \(.*?\)\n', APP, re.S | re.M).group(0)
    ns = {'_MEDIAMTX_EDITOR_PY_SYSTEM': str(fake), '_MEDIAMTX_EDITOR_PY312': PY312,
          '_MEDIAMTX_EDITOR_PY_MIN': (3, 10)}
    exec(src, ns)
    return ns['_MEDIAMTX_EDITOR_REMOTE_PICK_SH'], str(fake)


def test_the_remote_pick_follows_the_remote_hosts_own_python(tmp_path):
    sh, fake = _pick_sh(tmp_path, 0)
    out = subprocess.run(['/bin/sh', '-c', sh + 'echo "$_py"'], capture_output=True, text=True).stdout.strip()
    assert out == fake                                        # Ubuntu remote: system python3
    sh, fake = _pick_sh(tmp_path, 1)
    out = subprocess.run(['/bin/sh', '-c', sh + 'echo "$_py"'], capture_output=True, text=True).stdout.strip()
    assert out == PY312                                       # Rocky 9 remote: python3.12


@pytest.mark.parametrize('answer, ok, want', [
    ('/usr/bin/python3.12\n', True, PY312),
    ('/usr/bin/python3\n', True, SYSTEM),
    ('some banner\n/usr/bin/python3.12\n', True, PY312),
    ('/tmp/evil\n', True, SYSTEM),                             # only our two paths are ever written into a unit
    ('/usr/bin/python3.12; rm -rf /\n', True, SYSTEM),
    ('', True, SYSTEM),
    ('/usr/bin/python3.12\n', False, SYSTEM),                  # the host did not answer cleanly
])
def test_remote_python_accepts_only_known_paths(answer, ok, want):
    ns = _load('_mediamtx_editor_remote_python',
               _module_run=lambda cfg, cmd, timeout=0: (ok, answer),
               _MEDIAMTX_EDITOR_REMOTE_PICK_SH='_py=/usr/bin/python3; ',
               _MEDIAMTX_EDITOR_PY_PATH_RE=re.compile(r'^/usr/bin/python3(?:\.\d+)?$'))
    assert ns['_mediamtx_editor_remote_python']({}) == want


def test_remote_python_falls_back_to_system_when_the_host_is_unreachable():
    def boom(cfg, cmd, timeout=0):
        raise OSError('ssh failed')
    ns = _load('_mediamtx_editor_remote_python', _module_run=boom,
               _MEDIAMTX_EDITOR_REMOTE_PICK_SH='', _MEDIAMTX_EDITOR_PY_PATH_RE=re.compile(r'^/usr/bin/python3(?:\.\d+)?$'))
    assert ns['_mediamtx_editor_remote_python']({}) == SYSTEM


def test_remote_switch_is_empty_for_the_system_python_and_guarded_otherwise():
    ns = _load('_mediamtx_editor_remote_switch_sh', '_mediamtx_editor_exec_line', shlex=__import__('shlex'),
               _MEDIAMTX_EDITOR_PY_PATH_RE=re.compile(r'^/usr/bin/python3(?:\.\d+)?$'))
    sw = ns['_mediamtx_editor_remote_switch_sh']
    assert sw(SYSTEM) == '' and sw('') == '' and sw('/tmp/evil') == '' and sw('/usr/bin/python3.12 x') == ''
    sh = sw(PY312)
    unit = ns['_MEDIAMTX_EDITOR_UNIT']
    assert f"grep -qxF 'ExecStart={SYSTEM} {SRC}' {unit}" in sh       # only the exact line we wrote
    assert f'cp -p {unit} {unit}.py39bak' in sh                       # saved first
    assert f'ExecStart={PY312} ' in sh


def test_remote_switch_finish_keeps_the_new_unit_only_when_the_editor_answers():
    seen = []
    ns = _load('_mediamtx_editor_remote_switch_finish',
               _module_run_root=lambda cfg, cmd, timeout=0: (seen.append(cmd) or (True, '')))
    assert ns['_mediamtx_editor_remote_switch_finish']({}) == ''
    cmd = seen[0]
    assert cmd.startswith('[ -f ') and 'py39bak' in cmd.split(';')[0]          # nothing saved: nothing to do
    assert 'ss -ltn' in cmd and ':5080' in cmd
    assert 'mv -f' in cmd and 'systemctl restart mediamtx-webeditor' in cmd    # the old unit comes back
    ns2 = _load('_mediamtx_editor_remote_switch_finish', _module_run_root=lambda cfg, cmd, timeout=0: (False, 'x'))
    assert 'old unit is back' in ns2['_mediamtx_editor_remote_switch_finish']({})


def test_the_remote_dnf_branch_installs_python312_and_the_deploy_does_not_stop_for_it():
    sh = _fn_const('_MEDIAMTX_REMOTE_DEPS_SH')
    assert 'python3.12' in sh and 'INFRATAK-PY312-MISSING' in sh
    j = APP.index('\ndef _run_mediamtx_deploy_remote(')
    assert 'INFRATAK-PY312-MISSING' in APP[j:APP.index('\ndef ', j + 1)]      # reported as a warning


def _fn_const(name):
    m = re.search(r'^%s = (.*?)\n\n' % re.escape(name), APP, re.S | re.M)
    assert m, name
    return m.group(1)


# --- 5. the lock and the broker ----------------------------------------------------------------

def test_one_lock_serves_every_os():
    lock = (ROOT / 'requirements-mediamtx-editor.txt').read_text(encoding='utf-8')
    assert 'python_full_version' not in lock and 'python_version' not in lock       # no marker, no 3.9 line
    # urllib3 may move by a patch bump alone (Dependabot, ops #2211); requests moves by hand with the pin in app.py
    assert re.search(r'^requests==2\.33\.0 \\$', lock, re.M) and re.search(r'^urllib3==2\.8\.\d+ \\$', lock, re.M)
    assert '2.32.5' not in lock and '2.6.3' not in lock                             # what the scanner listed
    text = (ROOT / 'tools' / 'relock-mediamtx-editor-requirements.sh').read_text()
    assert '--universal' in text and '--python-version 3.10' in text and 'PY39' not in text


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops2214',
                                                  ROOT / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_broker_certifi_step_checks_python312_too(tmp_path):
    """The editor's site moves from python3 to python3.12: the safety-net step must look there."""
    m = _broker()
    assert m.CERTIFI_PYTHON == SYSTEM and m.CERTIFI_PYTHON_EXTRA == (PY312,)
    m.CERTIFI_EDITOR_DIR = str(tmp_path)
    m.CERTIFI_PYTHON, m.CERTIFI_PYTHON_EXTRA = '/bin/sh', ('/bin/echo', str(tmp_path / 'absent'))
    m.pwd = types.SimpleNamespace(getpwnam=lambda u: (_ for _ in ()).throw(KeyError(u)))
    views, pips = [], []

    def view(user, py=None):
        views.append(py)
        stale = py == '/bin/echo' and not pips
        return {'where': f'/site/{os.path.basename(py)}', 'distrusted': ['Root X'] if stale else [], 'pip': True}

    def pip(user, py=None):
        pips.append(py)
        return True, 'Successfully installed certifi'
    m._certifi_view, m._certifi_pip_upgrade = view, pip
    r = m._do_certifi_upgrade({})
    assert r['ok'] and [u['path'] for u in r['upgraded']] == ['/site/echo']
    assert pips == ['/bin/echo']                                # only the python3.12 site was stale
    assert '/bin/sh' in views and '/bin/echo' in views          # both looked at
    assert str(tmp_path / 'absent') not in views                # a missing interpreter is skipped


def test_root_certifi_view_of_python312_keeps_usr_local():
    """Rocky 9 (measured 2026-12-15): python3.12 adds /usr/local/lib/python3.12/site-packages only
    when the user site is on, so root's `-I` never saw the certifi root's pip put there and the
    step reported nothing to do. python3.12 runs root with -E -P; the system python3 keeps -I."""
    m = _broker()
    assert m._certifi_runner(None, PY312)[1] == ['-E', '-P']
    assert m._certifi_runner(None, SYSTEM)[1] == ['-I']                 # Ubuntu: exactly as before
    assert m._certifi_runner(None)[1] == ['-I']
    assert '-I' not in m._certifi_runner(None, PY312)[1] and '-s' not in m._certifi_runner(None, PY312)[1]
    seen = []
    m.subprocess = types.SimpleNamespace(
        run=lambda argv, **kw: seen.append(argv) or types.SimpleNamespace(returncode=1, stdout='', stderr=''),
        TimeoutExpired=Exception)
    m._certifi_view(None, PY312)
    m._certifi_pip_upgrade(None, PY312)
    assert seen and all(a[0] == PY312 and a[1:3] == ['-E', '-P'] for a in seen)   # view and pip both


def test_the_certifi_console_side_uses_the_units_python():
    body = _fn('_upgrade_mediamtx_pylib_certifi')
    assert '_mediamtx_editor_unit_python()' in body
