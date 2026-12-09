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
"""Install steps work in a private folder that is new each time (ops #1871).

The MediaMTX deploy downloads, checks and unpacks in its own folder (mkdtemp, mode 0700), and
the file it installs is the file it checked. The download step of the real deploy runs here
against stand-ins for wget, tar and install; nothing leaves pytest's temp folder.
"""

import hashlib
import io
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = (ROOT / 'app.py').read_text(encoding='utf-8')

GOOD = b'\x7fELF' + b'the program upstream published' * 64
OTHER = b'#!/bin/sh\necho a different file\n'
VERSION = '9.9.9'
ARCH = 'amd64'
TARBALL = f'mediamtx_v{VERSION}_linux_{ARCH}.tar.gz'


def _fn(name):
    """Source of one top-level function of app.py, up to the next top-level def (the deploy
    functions hold config templates that start in column 0)."""
    i = APP.index(f'\ndef {name}(')
    return APP[i + 1:APP.index('\ndef ', i + 1) + 1]


def _has(name):
    return f'\ndef {name}(' in APP


def _tarball(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tf:
        for name, data in members:
            if data is None:                       # a link, not a file
                ti = tarfile.TarInfo(name)
                ti.type = tarfile.SYMTYPE
                ti.linkname = '/etc/hostname'
                tf.addfile(ti)
                continue
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _sums(blob, name=TARBALL):
    return f'{hashlib.sha256(blob).hexdigest()} *{name}\n0000 other-file\n'


# ── the download step of the real local deploy ───────────────────────────────

def _download_step(old_folder):
    """The 'Step 3' block of run_mediamtx_deploy as a function. A fixed work folder in the
    source (the old layout) is pointed at `old_folder`, so the test never writes outside its
    own temp folder."""
    body = _fn('run_mediamtx_deploy')
    a = body.index('# Step 3: Download and install binary')
    b = body.index('# Step 4: Write config')
    block = body[body.rfind('\n', 0, a) + 1:body.rfind('\n', 0, b) + 1]
    block = re.sub(r"'/tmp/[A-Za-z0-9_.-]+'", repr(str(old_folder)), block)
    return 'def step(version, mtx_arch, plog):\n' + textwrap.indent(textwrap.dedent(block), '    ') + '    return "ok"\n'


class Stage:
    """Stand-ins for the commands the step runs, and a second account that was there first."""

    def __init__(self, tmp_path, tar_blob, sums_text):
        self.temp = tmp_path / 'tmp'
        self.temp.mkdir()
        self.old_folder = self.temp / 'mediamtx_install'      # made first by another account
        self.old_folder.mkdir(mode=0o777)
        self.dest = tmp_path / 'usr-local-bin-mediamtx'
        self.tar_blob, self.sums_text = tar_blob, sums_text
        self.log, self.status, self.installed_from = [], {}, None

    def run(self, cmd, *a, **kw):
        argv = cmd if isinstance(cmd, list) else shlex.split(cmd)
        if argv[0] == 'wget':
            out = pathlib.Path(argv[argv.index('-O') + 1])
            out.write_bytes(self.sums_text.encode() if out.name == 'checksums.sha256' else self.tar_blob)
            return subprocess.CompletedProcess(argv, 0, '', '')
        if argv[0] == 'tar':
            r = subprocess.run(argv, capture_output=True)
            self._other_account_swaps()
            return r
        if argv[0] == 'install':
            self._other_account_swaps()
            self.installed_from = pathlib.Path(argv[-2])
            shutil.copyfile(argv[-2], self.dest)
            return subprocess.CompletedProcess(argv, 0, '', '')
        if argv[0] == 'rm':
            return subprocess.run(argv, capture_output=True)
        raise AssertionError(f'unexpected command: {argv}')

    def _other_account_swaps(self):
        """What the owner of a folder can do: put another file under the same name."""
        target = self.old_folder / 'mediamtx'
        if target.exists():
            target.unlink()
            target.write_bytes(OTHER)

    def go(self, monkeypatch):
        monkeypatch.setattr(tempfile, 'tempdir', str(self.temp))
        ns = {'os': os, 'subprocess': type('S', (), {'run': self.run, 'CompletedProcess': subprocess.CompletedProcess}),
              'tempfile': tempfile, 'shutil': shutil, 'hashlib': hashlib, 're': re,
              'mediamtx_deploy_status': self.status, '_sudo_wrap': lambda argv: argv,
              '_distro_family': lambda: 'debian', '_run_priv_chain': lambda *a, **k: None}
        if _has('_mediamtx_checked_binary'):
            exec(compile(_fn('_mediamtx_checked_binary'), 'app.py', 'exec'), ns)
        exec(compile(_download_step(self.old_folder), 'app.py', 'exec'), ns)
        return ns['step'](VERSION, ARCH, self.log.append)


def test_deploy_installs_the_file_it_checked_and_never_uses_a_folder_that_was_already_there(tmp_path, monkeypatch):
    blob = _tarball([('mediamtx', GOOD), ('mediamtx.yml', b'x: 1\n'), ('LICENSE', b'MIT\n')])
    st = Stage(tmp_path, blob, _sums(blob))
    assert st.go(monkeypatch) == 'ok', st.log
    assert st.dest.read_bytes() == GOOD, 'the installed file is not the file whose checksum was checked'
    assert list(st.old_folder.iterdir()) == [], 'the deploy worked in a folder it did not make'
    assert st.old_folder not in st.installed_from.parents
    work = st.installed_from.parent
    assert work.parent == st.temp and work.name.startswith('mediamtx-install-')
    assert not work.exists(), 'the work folder was left behind'
    assert not st.status.get('error')


def test_the_work_folder_is_private_while_the_deploy_uses_it(tmp_path, monkeypatch):
    blob = _tarball([('mediamtx', GOOD)])
    st = Stage(tmp_path, blob, _sums(blob))
    seen = {}
    real = st.run

    def run(cmd, *a, **kw):
        if isinstance(cmd, list) and cmd[0] == 'install':
            d = pathlib.Path(cmd[-2]).parent
            seen['mode'] = stat.S_IMODE(d.stat().st_mode)
            seen['names'] = sorted(p.name for p in d.iterdir())
        return real(cmd, *a, **kw)

    st.run = run
    assert st.go(monkeypatch) == 'ok', st.log
    assert seen['mode'] == 0o700
    assert seen['names'] == ['checksums.sha256', 'mediamtx', TARBALL]


@pytest.mark.parametrize('case', ['mismatch', 'not-listed', 'no-program', 'link', 'not-a-program'])
def test_a_download_that_does_not_check_out_installs_nothing(tmp_path, monkeypatch, case):
    blob = _tarball([('mediamtx', GOOD)])
    sums = _sums(blob)
    if case == 'mismatch':
        sums = _sums(blob + b'x')
    elif case == 'not-listed':
        sums = _sums(blob, name='another.tar.gz')
    elif case == 'no-program':
        blob = _tarball([('LICENSE', b'MIT\n')])
        sums = _sums(blob)
    elif case == 'link':
        blob = _tarball([('mediamtx', None)])
        sums = _sums(blob)
    elif case == 'not-a-program':
        blob = _tarball([('mediamtx', OTHER)])
        sums = _sums(blob)
    st = Stage(tmp_path, blob, sums)
    st.go(monkeypatch)
    assert st.status.get('error') is True, st.log
    assert not st.dest.exists(), 'something was installed'
    assert [p for p in st.temp.iterdir() if p != st.old_folder] == [], 'the work folder was left behind'


def test_a_failed_install_step_stops_the_deploy(tmp_path, monkeypatch):
    blob = _tarball([('mediamtx', GOOD)])
    st = Stage(tmp_path, blob, _sums(blob))
    real = st.run
    st.run = lambda cmd, *a, **kw: (subprocess.CompletedProcess(cmd, 1, '', 'install: cannot create regular file')
                                   if isinstance(cmd, list) and cmd[0] == 'install' else real(cmd, *a, **kw))
    assert st.go(monkeypatch) is None
    assert st.status.get('error') is True
    assert any('Could not install /usr/local/bin/mediamtx' in line for line in st.log)


def test_no_work_folder_means_a_clear_error_and_no_download(tmp_path, monkeypatch):
    blob = _tarball([('mediamtx', GOOD)])
    st = Stage(tmp_path, blob, _sums(blob))
    calls = []
    st.run = lambda cmd, *a, **kw: calls.append(cmd)

    def no_folder(*a, **k):
        raise OSError(28, 'No space left on device')

    monkeypatch.setattr(tempfile, 'mkdtemp', no_folder)
    assert st.go(monkeypatch) is None
    assert st.status.get('error') is True and calls == []
    assert any('private work folder' in line for line in st.log)


# ── the web editor download, and the same steps on a remote host ─────────────

FIXED_TMP_FOLDER = re.compile(r"""/tmp/mediamtx_(?:install|editor_clone)\b""")


@pytest.mark.parametrize('fn', ['run_mediamtx_deploy', '_run_mediamtx_deploy_remote'])
def test_the_deploy_names_no_fixed_work_folder(fn):
    assert not FIXED_TMP_FOLDER.search(_fn(fn))
    assert 'cd /tmp' not in _fn(fn)


def test_local_editor_download_uses_its_own_new_folder_and_removes_it():
    body = _fn('run_mediamtx_deploy')
    a = body.index('webeditor_src = None')
    part = body[a:body.index('Clean up clone dir now that copy is done') + 200]
    assert "clone_root = tempfile.mkdtemp(prefix='mediamtx-editor-')" in part
    assert "clone_dir = os.path.join(clone_root, 'clone')" in part
    assert 'exist_ok=True)\n                # 90s' not in part and 'os.mkdir(clone_dir, 0o700)' in part
    assert "os.path.join(clone_root, 'mediamtx_config_editor.py')" in part       # the raw-file fallback
    assert 'shutil.rmtree(clone_root, ignore_errors=True)' in part


def _remote_workdir():
    ns = {}
    src = APP[APP.index('\n_MEDIAMTX_REMOTE_WORKDIR_SH = ') + 1:APP.index('\ndef _mediamtx_checked_binary(')]
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns['_mediamtx_in_remote_workdir']


@pytest.mark.skipif(not _has('_mediamtx_in_remote_workdir'), reason='base branch: no helper yet')
@pytest.mark.parametrize('inner,rc', [('pwd > "$OUT"; stat -c %a . >> "$OUT" 2>/dev/null || stat -f %Lp . >> "$OUT"', 0),
                                      ('pwd > "$OUT"; false', 1), ('pwd > "$OUT"; exit 7', 7)])
def test_remote_step_runs_in_a_new_private_folder_and_removes_it(tmp_path, inner, rc):
    out = tmp_path / 'out'
    r = subprocess.run(['sh', '-c', _remote_workdir()(inner)], env=dict(os.environ, OUT=str(out)),
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == rc, r.stderr
    lines = out.read_text().split()
    assert re.fullmatch(r'(/private)?/tmp/infratak-mtx\.[A-Za-z0-9]{8}', lines[0])
    assert not os.path.exists(lines[0]), 'the folder was left on the host'
    if rc == 0:
        assert lines[1] == '700'


def test_remote_binary_step_checks_unpacks_and_installs_inside_the_private_folder():
    body = _fn('_run_mediamtx_deploy_remote')
    i = body.index('cmd = _mediamtx_in_remote_workdir(')
    step = body[i:body.index('ok, out = _module_run_root(deploy_cfg, cmd, timeout=120', i)]
    assert step.index('sha256sum --check --status') < step.index('tar -xzf {tarball} mediamtx &&')
    assert 'install -m 0755 -o root -g root mediamtx /usr/local/bin/mediamtx' in step
    assert 'restorecon /usr/local/bin/mediamtx' in step
    assert '/tmp' not in step.replace('left behind in /tmp', '')


def test_remote_editor_is_cloned_checked_and_copied_in_one_root_command():
    body = _fn('_run_mediamtx_deploy_remote')
    i = body.index('ok, _clone_out = _module_run_root(deploy_cfg, _mediamtx_in_remote_workdir(')
    call = body[i:body.index('\n    if ok:', i)]
    assert "_mediamtx_editor_clone_cmd('clone') + ' && '" in call
    assert "'cp clone/config-editor/mediamtx_config_editor.py /opt/mediamtx-webeditor/'" in call
    assert body.count('_mediamtx_editor_clone_cmd(') == 1
