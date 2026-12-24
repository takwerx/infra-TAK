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
"""ops #2605: copy, move, remove and make-folder steps below the TAK Server folder.

A `cp`, `mv`, `rm`, `mkdir`, `rmdir` and `install` on a path below /opt/tak open each
name one at a time and do not resolve a name through a symbolic link. A link at a folder
name, or at the name that is copied to, moved or made, is refused and nothing changes.
`rm` takes a link away as a link. Each shape the console sends today still works.
"""

import base64
import errno
import importlib.util
import os
import pathlib
import stat as _stat

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _broker():
    spec = importlib.util.spec_from_file_location(
        'takwerx_broker_ops2605', str(REPO / 'broker' / 'takwerx_broker.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()


@pytest.fixture
def tree(tmp_path, monkeypatch):
    """A stand-in TAK folder, and a folder outside it that no step may change."""
    root = tmp_path / 'tak'
    (root / 'certs' / 'files').mkdir(parents=True)
    (root / 'CoreConfig.xml').write_text('<old/>\n')
    (root / 'certs' / 'files' / 'ca.pem').write_text('ca\n')
    out = tmp_path / 'outside'
    (out / 'keep').mkdir(parents=True)
    (out / 'keep' / 'inner').write_text('inner\n')
    (out / 'target').write_text('untouched\n')
    os.chmod(out / 'target', 0o600)
    (out / 'src').write_text('<new/>\n')
    monkeypatch.setattr(B, 'TAK_TREE_ROOT', str(root), raising=False)
    return root, out


def _exec(argv, cwd=None):
    req = {'op': 'exec', 'argv': [str(a) for a in argv]}
    if cwd:
        req['cwd'] = str(cwd)
    resp = B._do_exec(req)
    return resp['returncode'], base64.b64decode(resp['stderr_b64']).decode()


def _untouched(out):
    t = out / 'target'
    return (t.read_text() == 'untouched\n' and _stat.S_IMODE(t.stat().st_mode) == 0o600
            and sorted(p.name for p in out.iterdir()) == ['keep', 'src', 'target']
            and sorted(p.name for p in (out / 'keep').iterdir()) == ['inner'])


def _mode(p):
    return _stat.S_IMODE(os.lstat(str(p)).st_mode)


# ── cp ───────────────────────────────────────────────────────────────────────

def test_cp_to_a_link_is_refused(tree):
    root, out = tree
    os.symlink(str(out / 'target'), str(root / 'CoreConfig.example.copy'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['cp', out / 'src', root / 'CoreConfig.example.copy'])
    assert _untouched(out)
    assert os.path.islink(str(root / 'CoreConfig.example.copy'))


def test_cp_p_to_a_link_is_refused(tree):
    root, out = tree
    os.unlink(str(root / 'CoreConfig.xml'))
    os.symlink(str(out / 'target'), str(root / 'CoreConfig.xml'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['cp', '-p', out / 'src', root / 'CoreConfig.xml'])
    assert _untouched(out)


def test_cp_through_a_folder_link_is_refused(tree):
    root, out = tree
    os.symlink(str(out / 'keep'), str(root / 'lib'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['cp', out / 'src', root / 'lib' / 'plugin.jar'])
    assert _untouched(out)


def test_cp_to_a_folder_that_is_a_link_is_refused(tree):
    root, out = tree
    os.symlink(str(out / 'keep'), str(root / 'lib'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['cp', out / 'src', root / 'lib'])
    assert _untouched(out)


def test_cp_with_dotdot_is_refused(tree):
    root, out = tree
    with pytest.raises(B.Denied, match=r'"\.\."'):
        _exec(['cp', out / 'src', str(root) + '/certs/../../outside/target'])
    assert _untouched(out)


def test_cp_with_an_unknown_option_is_refused(tree):
    root, out = tree
    with pytest.raises(B.Denied, match='option not allowed'):
        _exec(['cp', '--remove-destination', out / 'src', root / 'CoreConfig.xml'])
    assert (root / 'CoreConfig.xml').read_text() == '<old/>\n'


def test_cp_to_a_file_with_a_second_hard_link_is_refused(tree, monkeypatch):
    root, out = tree
    monkeypatch.setattr(B, '_hardlinks_protected', lambda: False)
    os.unlink(str(root / 'CoreConfig.xml'))
    os.link(str(out / 'target'), str(root / 'CoreConfig.xml'))
    with pytest.raises(B.Denied, match='hard link'):
        _exec(['cp', out / 'src', root / 'CoreConfig.xml'])
    assert (out / 'target').read_text() == 'untouched\n'


def test_cp_from_a_link_below_the_folder_is_refused(tree):
    root, out = tree
    os.symlink(str(out / 'target'), str(root / 'certs' / 'files' / 'ca-old.pem'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['cp', root / 'certs' / 'files' / 'ca-old.pem', root / 'certs' / 'files' / 'x.pem'])
    assert not (root / 'certs' / 'files' / 'x.pem').exists()
    assert _untouched(out)


def test_cp_recursive_onto_a_link_inside_is_refused(tree):
    root, out = tree
    dst = root / 'certs' / 'files.rb-new'
    (dst / 'files').mkdir(parents=True)
    os.symlink(str(out / 'target'), str(dst / 'files' / 'ca.pem'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['cp', '-rp', root / 'certs' / 'files', dst])
    assert _untouched(out)


def test_cp_writes_an_existing_file_in_place(tree):
    root, out = tree
    dst = root / 'CoreConfig.xml'
    os.chmod(dst, 0o640)
    ino = dst.stat().st_ino
    rc, err = _exec(['cp', out / 'src', dst])
    assert (rc, err) == (0, '')
    assert dst.read_text() == '<new/>\n'
    assert dst.stat().st_ino == ino and _mode(dst) == 0o640


def test_cp_gives_a_new_file_the_mode_of_the_source(tree):
    root, out = tree
    os.chmod(out / 'src', 0o600)
    rc, _ = _exec(['cp', out / 'src', root / 'certs' / 'files' / 'key.pem'])
    assert rc == 0
    assert (root / 'certs' / 'files' / 'key.pem').read_text() == '<new/>\n'
    assert _mode(root / 'certs' / 'files' / 'key.pem') == 0o600


def test_cp_p_keeps_mode_and_time(tree):
    root, out = tree
    os.chmod(out / 'src', 0o640)
    os.utime(out / 'src', (1000000000, 1000000000))
    rc, _ = _exec(['cp', '-p', out / 'src', root / 'CoreConfig.xml'])
    assert rc == 0
    st = (root / 'CoreConfig.xml').stat()
    assert _stat.S_IMODE(st.st_mode) == 0o640 and int(st.st_mtime) == 1000000000


def test_cp_into_a_folder_and_into_the_tak_folder_itself(tree):
    root, out = tree
    (root / 'lib').mkdir()
    (out / 'b.jar').write_text('b\n')
    assert _exec(['cp', out / 'src', out / 'b.jar', root / 'lib'])[0] == 0
    assert sorted(p.name for p in (root / 'lib').iterdir()) == ['b.jar', 'src']
    assert _exec(['cp', out / 'b.jar', str(root) + '/'])[0] == 0
    assert (root / 'b.jar').read_text() == 'b\n'
    os.unlink(str(out / 'b.jar'))


def test_cp_recursive_copies_a_tree_and_keeps_links_as_links(tree):
    root, out = tree
    files = root / 'certs' / 'files'
    (files / 'sub').mkdir()
    (files / 'sub' / 'k.key').write_text('k\n')
    os.chmod(files / 'sub' / 'k.key', 0o600)
    os.chmod(files / 'sub', 0o750)
    os.symlink(str(out / 'target'), str(files / 'sub' / 'ln'))
    new = root / 'certs' / 'files.rb-new'
    rc, err = _exec(['cp', '-rp', files, new])
    assert (rc, err) == (0, '')
    assert (new / 'ca.pem').read_text() == 'ca\n'
    assert (new / 'sub' / 'k.key').read_text() == 'k\n'
    assert _mode(new / 'sub' / 'k.key') == 0o600 and _mode(new / 'sub') == 0o750
    assert os.readlink(str(new / 'sub' / 'ln')) == str(out / 'target')
    assert _untouched(out)


def test_cp_without_r_leaves_a_folder_and_reports_it(tree):
    root, out = tree
    rc, err = _exec(['cp', root / 'certs' / 'files', root / 'certs' / 'copy'])
    assert rc == 1 and 'omitting directory' in err
    assert not (root / 'certs' / 'copy').exists()


def test_cp_of_a_missing_file_reports_it(tree):
    root, out = tree
    rc, err = _exec(['cp', out / 'none', root / 'CoreConfig.xml'])
    assert rc == 1 and 'cp:' in err
    assert (root / 'CoreConfig.xml').read_text() == '<old/>\n'


# ── mv ───────────────────────────────────────────────────────────────────────

def test_mv_to_a_link_is_refused(tree):
    root, out = tree
    os.symlink(str(out / 'keep'), str(root / 'certs' / 'files' / 'takserver-le.jks'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['mv', out / 'src', root / 'certs' / 'files' / 'takserver-le.jks'])
    assert _untouched(out)


def test_mv_through_a_folder_link_is_refused(tree):
    root, out = tree
    os.rename(str(root / 'certs'), str(root / 'certs.real'))
    os.symlink(str(out / 'keep'), str(root / 'certs'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['mv', '-f', out / 'src', root / 'certs' / 'takserver-le.jks'])
    assert _untouched(out)


def test_mv_of_a_link_below_the_folder_is_refused(tree):
    root, out = tree
    os.symlink(str(out / 'keep'), str(root / 'certs' / 'files.rb-new'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['mv', root / 'certs' / 'files.rb-new', root / 'certs' / 'files2'])
    assert os.path.islink(str(root / 'certs' / 'files.rb-new'))
    assert not (root / 'certs' / 'files2').exists()
    assert _untouched(out)


def test_mv_swaps_folders_and_replaces_a_file(tree):
    root, out = tree
    certs = root / 'certs'
    (certs / 'files.rb-new').mkdir()
    (certs / 'files.rb-new' / 'new.pem').write_text('n\n')
    assert _exec(['mv', certs / 'files', certs / 'files.rb-old']) == (0, '')
    assert _exec(['mv', certs / 'files.rb-new', certs / 'files']) == (0, '')
    assert sorted(p.name for p in certs.iterdir()) == ['files', 'files.rb-old']
    assert (certs / 'files' / 'new.pem').read_text() == 'n\n'
    assert _exec(['mv', '-f', out / 'src', root / 'CoreConfig.xml']) == (0, '')
    assert (root / 'CoreConfig.xml').read_text() == '<new/>\n'
    assert not (out / 'src').exists()
    (out / 'src').write_text('<new/>\n')


def test_mv_into_a_folder_and_no_clobber(tree):
    root, out = tree
    (root / 'certs' / 'x.pem').write_text('x\n')
    assert _exec(['mv', root / 'certs' / 'x.pem', root / 'certs' / 'files'])[0] == 0
    assert (root / 'certs' / 'files' / 'x.pem').read_text() == 'x\n'
    (root / 'a').write_text('a\n')
    assert _exec(['mv', '-n', root / 'a', root / 'CoreConfig.xml'])[0] == 0
    assert (root / 'CoreConfig.xml').read_text() == '<old/>\n' and (root / 'a').exists()


def test_mv_from_a_different_filesystem(tree, monkeypatch):
    """The move falls back to a copy and one rename when the two folders are on
    different filesystems (/tmp to /opt/tak)."""
    root, out = tree
    work = out.parent / 'work'
    (work / 'd').mkdir(parents=True)
    (work / 'takserver-le.jks').write_text('jks\n')
    os.chmod(work / 'takserver-le.jks', 0o640)
    (work / 'd' / 'f').write_text('f\n')
    real = os.rename
    state = {'n': 0}

    def fake(src, dst, **kw):
        if kw.get('src_dir_fd') != kw.get('dst_dir_fd'):
            state['n'] += 1
            raise OSError(errno.EXDEV, 'Invalid cross-device link')
        return real(src, dst, **kw)

    monkeypatch.setattr(B.os, 'rename', fake)
    files = root / 'certs' / 'files'
    assert _exec(['mv', work / 'takserver-le.jks', str(files) + '/']) == (0, '')
    assert _exec(['mv', work / 'd', files / 'd']) == (0, '')
    assert state['n'] == 2
    assert (files / 'takserver-le.jks').read_text() == 'jks\n'
    assert _mode(files / 'takserver-le.jks') == 0o640
    assert (files / 'd' / 'f').read_text() == 'f\n'
    assert sorted(p.name for p in work.iterdir()) == []
    assert sorted(p.name for p in files.iterdir()) == ['ca.pem', 'd', 'takserver-le.jks']


# ── rm ───────────────────────────────────────────────────────────────────────

def test_rm_rf_through_a_folder_link_is_refused(tree):
    root, out = tree
    os.rename(str(root / 'certs'), str(root / 'certs.real'))
    os.symlink(str(out), str(root / 'certs'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['rm', '-rf', root / 'certs' / 'keep'])
    assert _untouched(out)


def test_rm_takes_a_link_away_as_a_link(tree):
    root, out = tree
    os.symlink(str(out / 'target'), str(root / 'CoreConfig.copy.xml'))
    os.symlink(str(out / 'keep'), str(root / 'certs' / 'files.rb-old'))
    assert _exec(['rm', '-f', root / 'CoreConfig.copy.xml']) == (0, '')
    assert _exec(['rm', '-rf', root / 'certs' / 'files.rb-old']) == (0, '')
    assert not os.path.lexists(str(root / 'CoreConfig.copy.xml'))
    assert not os.path.lexists(str(root / 'certs' / 'files.rb-old'))
    assert _untouched(out)


def test_rm_rf_does_not_go_into_a_link_inside_the_tree(tree):
    root, out = tree
    files = root / 'certs' / 'files'
    (files / 'sub').mkdir()
    os.symlink(str(out / 'keep'), str(files / 'sub' / 'ln'))
    os.symlink(str(out / 'target'), str(files / 'ln2'))
    assert _exec(['rm', '-rf', files]) == (0, '')
    assert not files.exists()
    assert _untouched(out)


def test_rm_shapes(tree):
    root, out = tree
    files = root / 'certs' / 'files'
    (files / 'a.csr').write_text('a\n')
    (files / 'b.csr').write_text('b\n')
    assert _exec(['rm', '-f', files / 'a.csr', files / 'b.csr', files / 'none.csr']) == (0, '')
    assert sorted(p.name for p in files.iterdir()) == ['ca.pem']
    rc, err = _exec(['rm', files / 'none.csr'])
    assert rc == 1 and 'No such file' in err
    rc, err = _exec(['rm', '-f', files])
    assert rc == 1 and 'Is a directory' in err and files.is_dir()
    assert _exec(['rm', '-f', root / 'no-folder' / 'x']) == (0, '')
    with pytest.raises(B.Denied, match='option not allowed'):
        _exec(['rm', '--no-preserve-root', '-rf', files])
    assert files.is_dir()


# ── mkdir, rmdir ─────────────────────────────────────────────────────────────

def test_mkdir_p_through_a_folder_link_is_refused(tree):
    root, out = tree
    os.symlink(str(out / 'keep'), str(root / 'snapshots'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['mkdir', '-p', root / 'snapshots' / 'snap-1' / 'certs'])
    assert _untouched(out)


def test_mkdir_p_on_a_link_is_refused(tree):
    root, out = tree
    os.symlink(str(out / 'keep'), str(root / 'snapshots'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['mkdir', '-p', root / 'snapshots'])
    assert _untouched(out)


def test_mkdir_shapes(tree):
    root, out = tree
    assert _exec(['mkdir', '-p', root / 'snapshots' / 's1' / 'certs', root / 'lib']) == (0, '')
    assert (root / 'snapshots' / 's1' / 'certs').is_dir() and (root / 'lib').is_dir()
    assert _exec(['mkdir', '-p', root / 'lib']) == (0, '')
    rc, err = _exec(['mkdir', root / 'lib'])
    assert rc == 1 and 'File exists' in err
    assert _exec(['mkdir', '-p', '--mode=0700', root / 'conf' / 'plugins']) == (0, '')
    assert _mode(root / 'conf' / 'plugins') == 0o700
    assert _exec(['mkdir', '-m750', root / 'one']) == (0, '')
    assert _mode(root / 'one') == 0o750


def test_rmdir_shapes(tree):
    root, out = tree
    (root / 'empty').mkdir()
    assert _exec(['rmdir', root / 'empty']) == (0, '')
    assert not (root / 'empty').exists()
    rc, err = _exec(['rmdir', root / 'certs'])
    assert rc == 1 and 'rmdir:' in err
    assert _exec(['rmdir', '--ignore-fail-on-non-empty', root / 'certs']) == (0, '')
    os.symlink(str(out), str(root / 'ln'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['rmdir', root / 'ln' / 'keep'])
    with pytest.raises(B.Denied, match='option not allowed'):
        _exec(['rmdir', '-p', root / 'certs' / 'files'])
    assert _untouched(out)


# ── install ──────────────────────────────────────────────────────────────────

def test_install_to_a_link_is_refused(tree):
    root, out = tree
    dst = root / 'certs' / 'files' / 'takserver-le.jks'
    os.symlink(str(out / 'target'), str(dst))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['install', '-m', '640', out / 'src', dst])
    assert os.path.islink(str(dst))
    assert _untouched(out)


def test_install_through_a_folder_link_is_refused(tree):
    root, out = tree
    os.rename(str(root / 'certs' / 'files'), str(root / 'certs' / 'files.real'))
    os.symlink(str(out / 'keep'), str(root / 'certs' / 'files'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['install', '-m', '640', out / 'src', root / 'certs' / 'files' / 'takserver-le.jks'])
    assert _untouched(out)


def test_install_sets_owner_and_mode_and_replaces_the_file(tree):
    root, out = tree
    dst = root / 'certs' / 'files' / 'takserver-le.jks'
    dst.write_text('old\n')
    rc, err = _exec(['install', '-o', os.getuid(), '-g', os.getgid(), '-m', '640', out / 'src', dst])
    assert (rc, err) == (0, '')
    assert dst.read_text() == '<new/>\n' and _mode(dst) == 0o640
    assert sorted(p.name for p in dst.parent.iterdir()) == ['ca.pem', 'takserver-le.jks']
    assert _exec(['install', '-D', '-m0600', out / 'src', root / 'a' / 'b' / 'f']) == (0, '')
    assert _mode(root / 'a' / 'b' / 'f') == 0o600
    assert _exec(['install', out / 'src', root / 'a']) == (0, '')
    assert _mode(root / 'a' / 'src') == 0o755
    with pytest.raises(B.Denied, match='option not allowed'):
        _exec(['install', '-d', root / 'c'])


# ── what is not handled here ─────────────────────────────────────────────────

def test_commands_with_no_name_below_the_folder_are_not_handled(tree):
    root, out = tree
    step = B._tak_tree_file_step
    assert step('cp', ['cp', str(out / 'src'), str(out / 'x')], None) is None
    # A copy FROM the folder is handled now too: the source name is opened the same
    # careful way (tests/test_tak_tree_edit_read_steps_ops2610.py).
    assert step('cp', ['cp', '-p', str(root / 'CoreConfig.xml'), str(out / 'x')], None) is not None
    assert (out / 'x').read_text() == '<old/>\n'
    (out / 'x').unlink()
    assert step('rm', ['rm', '-rf', str(root)], None) is None
    assert step('rm', ['rm', '-rf', str(out / 'x')], None) is None
    assert step('mkdir', ['mkdir', '-p', str(root)], None) is None
    assert step('mv', ['mv', str(out / 'a'), str(out / 'b')], None) is None
    assert step('install', ['install', '-m', '644', str(out / 'src'), str(out / 'x')], None) is None
    assert step('cp', ['cp', str(out / 'src'), 7], None) is None
    assert _untouched(out)


# ── a console that runs as root (no broker): the same step, through app.py ──

APP = (REPO / 'app.py').read_text(encoding='utf-8')


class _RootOs:
    path = os.path
    made = []

    @staticmethod
    def getuid():
        return 0

    @classmethod
    def makedirs(cls, path, exist_ok=False):
        cls.made.append(path)


def _sudo_wrap_ns(script):
    import shutil
    import sys
    src = APP[APP.index('def _sudo_wrap('):APP.index('# The one lock every ufw call')]
    ns = {'os': _RootOs, 'shutil': shutil, '_sys': sys, '_BROKER_SCRIPT': script,
          '_BROKER_CLIENT': '/x/brokerctl.py', '_BROKER_CLIENT_PYFLAGS': ['-I', '-S'],
          '_UFW_LOCK_PATH': '/run/infratak-ufw.lock', '_TAK_TREE_ROOT': '/opt/tak',
          '_broker_should_route': lambda: False, '_broker_available': lambda: False}
    exec(compile(src, 'app_sudo_wrap_slice', 'exec'), ns)
    return ns


def test_root_console_sends_the_six_tools_to_the_same_step():
    import sys
    script = str(REPO / 'broker' / 'takwerx_broker.py')
    wrap = _sudo_wrap_ns(script)['_sudo_wrap']
    head = [sys.executable, '-I', script, 'tak-tree', '--']
    jks = '/opt/tak/certs/files/takserver-le.jks'
    for cmd in (['cp', '/opt/tak/CoreConfig.example.xml', '/opt/tak/CoreConfig.xml'],
                ['cp', '-p', '/var/snap/CoreConfig.xml', '/opt/tak/CoreConfig.xml'],
                ['cp', '-rp', '/opt/tak/certs/files', '/opt/tak/certs/files.rb-new'],
                ['/usr/bin/cp', '/tmp/a.jar', '/opt/tak/lib/a.jar'],
                ['mv', '/tmp/w/takserver-le.jks', '/opt/tak/certs/files/'],
                ['rm', '-rf', '/opt/tak/certs/files.rb-old'],
                ['rm', '-f', '/opt/tak/CoreConfig.xml.backup'],
                ['mkdir', '-p', '/opt/tak/snapshots/s1'],
                ['rmdir', '/opt/tak/webcontent/x'],
                ['install', '-o', 'tak', '-g', 'tak', '-m', '640', '/tmp/j', jks],
                ['cp', 'a.pem', 'b.pem'],                             # relative: the step decides
                ['rm', '-f', '/etc/../opt/tak/x']):
        assert wrap(cmd) == head + cmd, cmd
    for cmd in (['cp', '/tmp/a', '/etc/b'], ['cp', '-a', '/var/lib/a', '/var/lib/b'],
                ['mv', '-f', '/etc/a.new', '/etc/a'], ['rm', '-rf', '/var/lib/x'],
                ['mkdir', '-p', '/etc/caddy/sites'], ['rmdir', '/var/x'],
                ['install', '-m', '644', '-o', 'root', '-g', 'root', '/tmp/a', '/etc/b'],
                ['install', '-m644', '/tmp/a', '/etc/b'],
                ['systemctl', 'restart', 'takserver']):
        assert wrap(cmd) == cmd, cmd
    # no broker script on the box: as before, rather than a command that cannot start
    old = _sudo_wrap_ns('/nonexistent/takwerx_broker.py')['_sudo_wrap']
    assert old(['rm', '-f', jks]) == ['rm', '-f', jks]


def test_root_console_makes_a_folder_below_the_tak_folder_through_the_step():
    script = str(REPO / 'broker' / 'takwerx_broker.py')
    ns = _sudo_wrap_ns(script)
    ran = []

    class _Sub:
        @staticmethod
        def run(argv, **kw):
            ran.append(list(argv))

    ns['subprocess'] = _Sub
    src = APP[APP.index('def _makedirs_priv('):APP.index('def _stack_pg_dump_priv(')]
    exec(compile(src, 'app_makedirs_slice', 'exec'), ns)
    _RootOs.made[:] = []
    ns['_makedirs_priv']('/opt/tak/certs/files')
    assert ran and ran[0][-5:] == ['tak-tree', '--', 'mkdir', '-p', '/opt/tak/certs/files']
    assert _RootOs.made == []
    ns['_makedirs_priv']('/etc/caddy/sites')
    assert len(ran) == 1 and _RootOs.made == ['/etc/caddy/sites']


class _Stdin:
    def __init__(self):
        import io
        self.buffer = io.BytesIO(b'')

    def isatty(self):
        return False


def _cli(monkeypatch, argv):
    import sys
    monkeypatch.setattr(B.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(sys, 'stdin', _Stdin())
    return B.main(['tak-tree', '--'] + [str(a) for a in argv])


def test_root_console_step_refuses_a_link_and_runs_normal_names(tree, monkeypatch, capsysbinary):
    root, out = tree
    files = root / 'certs' / 'files'
    os.symlink(str(out / 'target'), str(files / 'takserver-le.jks'))
    os.symlink(str(out / 'keep'), str(root / 'snapshots'))
    for argv in (['cp', out / 'src', files / 'takserver-le.jks'],
                 ['install', '-m', '640', out / 'src', files / 'takserver-le.jks'],
                 ['mv', out / 'src', root / 'snapshots' / 'x'],
                 ['mkdir', '-p', root / 'snapshots' / 's1'],
                 ['rm', '-rf', root / 'snapshots' / 'inner'],
                 ['cp', '--no-such-option', out / 'src', files / 'x']):
        assert _cli(monkeypatch, argv) == 126, argv
        assert b'takwerx_broker: DENIED:' in capsysbinary.readouterr().err, argv
        assert _untouched(out), argv
    assert _cli(monkeypatch, ['cp', out / 'src', files / 'new.pem']) == 0
    assert (files / 'new.pem').read_text() == '<new/>\n'
    assert _cli(monkeypatch, ['rm', '-f', files / 'new.pem', files / 'takserver-le.jks']) == 0
    assert sorted(p.name for p in files.iterdir()) == ['ca.pem']
    assert _cli(monkeypatch, ['rm', files / 'none']) == 1
    assert b'No such file' in capsysbinary.readouterr().err
    # no name below the folder: the tool itself runs, as before
    assert _cli(monkeypatch, ['cp', out / 'src', out / 'keep' / 'copy']) == 0
    assert (out / 'keep' / 'copy').read_text() == '<new/>\n'


def test_a_relative_name_is_resolved_from_the_working_folder(tree):
    root, out = tree
    os.symlink(str(out / 'target'), str(root / 'certs' / 'files' / 'x.pem'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['cp', str(out / 'src'), 'x.pem'], cwd=root / 'certs' / 'files')
    assert _exec(['cp', str(out / 'src'), 'y.pem'], cwd=root / 'certs' / 'files') == (0, '')
    assert (root / 'certs' / 'files' / 'y.pem').read_text() == '<new/>\n'
    assert _untouched(out)


def test_the_tak_folder_itself_may_be_a_link(tree, tmp_path, monkeypatch):
    """Container TAK Server: /opt/tak is a link to the bundle folder. The steps work
    below it, and a link at a name below it is refused as on a native box."""
    root, out = tree
    link = tmp_path / 'opt-tak'
    os.symlink(str(root), str(link))
    monkeypatch.setattr(B, 'TAK_TREE_ROOT', str(link), raising=False)
    files = link / 'certs' / 'files'
    assert _exec(['cp', out / 'src', files / 'a.pem']) == (0, '')
    assert _exec(['mkdir', '-p', link / 'snapshots' / 's1']) == (0, '')
    assert _exec(['mv', files / 'a.pem', link / 'snapshots' / 's1' / 'a.pem']) == (0, '')
    assert (root / 'snapshots' / 's1' / 'a.pem').read_text() == '<new/>\n'
    assert _exec(['rm', '-rf', link / 'snapshots']) == (0, '')
    assert not (root / 'snapshots').exists()
    os.symlink(str(out / 'target'), str(files / 'takserver-le.jks'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['cp', out / 'src', files / 'takserver-le.jks'])
    assert _untouched(out)


# ── a console that runs as root: plain shell lines of the deploy and certificate steps ──

class _UserOs(_RootOs):
    @staticmethod
    def getuid():
        return 1000


class _Runs:
    """Stand-in for subprocess: keeps each call."""

    def __init__(self):
        self.calls = []

    def run(self, cmd, **kw):
        self.calls.append((cmd, kw))
        return 'ran'


def _line_ns(script, os_mod=_RootOs):
    import shlex
    ns = _sudo_wrap_ns(script)
    ns.update(os=os_mod, shlex=shlex, subprocess=_Runs())
    src = APP[APP.index('def _tak_file_line_argv('):APP.index('_BROKER_SHIM_DIR = ')]
    exec(compile(src, 'app_shell_line_slice', 'exec'), ns)
    return ns


_SCRIPT = str(REPO / 'broker' / 'takwerx_broker.py')
_F = '/opt/tak/certs/files'
_PLAIN_LINES = (
    (f'cp {_F}/ca.pem {_F}/ca-old.pem', ['cp', _F + '/ca.pem', _F + '/ca-old.pem']),
    ('cp -p /var/snap/CoreConfig.xml /opt/tak/CoreConfig.xml',
     ['cp', '-p', '/var/snap/CoreConfig.xml', '/opt/tak/CoreConfig.xml']),
    ('cp /opt/tak/CoreConfig.example.xml /opt/tak/CoreConfig.xml',
     ['cp', '/opt/tak/CoreConfig.example.xml', '/opt/tak/CoreConfig.xml']),
    (f'cp -rp {_F} {_F}.rb-new', ['cp', '-rp', _F, _F + '.rb-new']),
    (f'mv -f {_F}.rb-new {_F}', ['mv', '-f', _F + '.rb-new', _F]),
    (f'rm -rf {_F}', ['rm', '-rf', _F]),
    (f"rm -f '{_F}/takserver-le.jks'", ['rm', '-f', _F + '/takserver-le.jks']),
    ('rm -f /opt/tak/CoreConfig.xml.backup', ['rm', '-f', '/opt/tak/CoreConfig.xml.backup']),
    (f'mkdir -p {_F}', ['mkdir', '-p', _F]),
    # ops #2610: a plain chown, chmod or sed line takes the step too (they were in
    # _OTHER_LINES before)
    (f'chown -h tak:tak {_F}/ca.pem', ['chown', '-h', 'tak:tak', _F + '/ca.pem']),
    (f'sed -i s/a/b/ {_F}/x', ['sed', '-i', 's/a/b/', _F + '/x']),
)
_OTHER_LINES = (
    f'cp {_F}/a {_F}/b 2>&1',
    f'cp {_F}/a {_F}/b && chmod 600 {_F}/b',
    f'rm -f {_F}/a; true',
    f'rm -f {_F}/*.csr',
    f'cp $SRC {_F}/b',
    f'cp ~/a {_F}/b',
    '[ -f /opt/tak/CoreConfig.xml ] || cp /opt/tak/CoreConfig.example.xml /opt/tak/CoreConfig.xml',
    f"cp '{_F}/a {_F}/b",                                  # a quote that does not close
    'cp /tmp/a /etc/b',                                    # no name below the folder
    f'grep -q x {_F}/ca.pem',                              # not one of the tools of the step
    f"docker run --rm -v /srv/tak:/opt/tak:z --entrypoint bash takserver -c 'cp {_F}/a {_F}/b' 2>&1",
    'systemctl restart takserver',
)


def test_root_console_sends_a_plain_file_line_to_the_same_step():
    import sys
    line = _line_ns(_SCRIPT)['_tak_file_line_argv']
    head = [sys.executable, '-I', _SCRIPT, 'tak-tree', '--']
    for cmd, argv in _PLAIN_LINES:
        assert line(cmd) == head + argv, cmd
    for cmd in _OTHER_LINES:
        assert line(cmd) is None, cmd
    assert line(None) is None and line(['rm', '-rf', _F]) is None


def test_a_file_line_is_as_before_where_the_console_is_not_root_or_has_no_step():
    user = _line_ns(_SCRIPT, _UserOs)['_tak_file_line_argv']
    old = _line_ns('/nonexistent/takwerx_broker.py')['_tak_file_line_argv']
    for cmd, _argv in _PLAIN_LINES:
        assert user(cmd) is None, cmd
        assert old(cmd) is None, cmd


def test_a_plain_file_line_becomes_the_line_that_runs_the_step():
    import shlex
    import sys
    head = [sys.executable, '-I', _SCRIPT, 'tak-tree', '--']
    root = _line_ns(_SCRIPT)['_tak_file_line']
    user = _line_ns(_SCRIPT, _UserOs)['_tak_file_line']
    old = _line_ns('/nonexistent/takwerx_broker.py')['_tak_file_line']
    for cmd, argv in _PLAIN_LINES:
        got = root(cmd)
        assert isinstance(got, str) and shlex.split(got) == head + argv, cmd
        assert user(cmd) == cmd and old(cmd) == cmd, cmd
    for cmd in _OTHER_LINES:
        assert root(cmd) == cmd and user(cmd) == cmd, cmd
    # a name with a space stays one word on the new line
    got = root(f"rm -f '{_F}/my cert.pem'")
    assert shlex.split(got) == head + ['rm', '-f', _F + '/my cert.pem']


def test_certificate_steps_keep_the_container_form_of_a_line():
    """Container TAK Server: a certificate step's file line runs inside the image, as
    before. Native on a root console: the same line goes to the step. Not root: no change."""
    import shlex
    import sys
    head = [sys.executable, '-I', _SCRIPT, 'tak-tree', '--']
    start = APP.index('def _rotate_tak_cert_cmd(')
    src = APP[start:APP.index('\ndef ', start + 1)]
    lines = (f'cp {_F}/ca.pem {_F}/ca-old.pem', f'mv -f {_F}.rb-new {_F}',
             f'rm -rf {_F}.rb-old', f'mkdir -p {_F}')
    for os_mod in (_RootOs, _UserOs):
        for container in (True, False):
            ns = {'os': os_mod, 'shlex': shlex, 'TAK_CONTAINER': 'takserver',
                  '_tak_is_container': lambda c=container: c,
                  '_tak_file_line': _line_ns(_SCRIPT, os_mod)['_tak_file_line']}
            exec(compile(src, 'app_rotate_cmd_slice', 'exec'), ns)
            for cmd in lines:
                got = ns['_rotate_tak_cert_cmd'](cmd)
                if container:
                    assert got.startswith('docker run --rm ') and got.endswith(' 2>&1'), cmd
                    assert shlex.quote(cmd) in got, cmd
                elif os_mod is _RootOs:
                    assert shlex.split(got) == head + cmd.split(), cmd
                else:
                    assert got == cmd, cmd
            # lines the function does not change stay as they are
            for cmd in (f'cp {_F}/ca.pem {_F}/ca-old.pem 2>&1', 'echo done'):
                if not container:
                    assert ns['_rotate_tak_cert_cmd'](cmd) == cmd, cmd
    # each certificate step gives its line to this function before it runs it
    assert APP.count('cmd = _rotate_tak_cert_cmd(cmd)') == 5
    assert APP.count('r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=120)') >= 5


def test_the_certificate_line_function_needs_no_new_name_where_the_console_is_not_root():
    """Older tests run this function with their own short list of names."""
    import shlex
    start = APP.index('def _rotate_tak_cert_cmd(')
    src = APP[start:APP.index('\ndef ', start + 1)]
    for container in (True, False):
        ns = {'os': _UserOs, 'shlex': shlex, 'TAK_CONTAINER': 'takserver',
              '_tak_is_container': lambda c=container: c}
        exec(compile(src, 'app_rotate_cmd_slice', 'exec'), ns)
        assert ns['_rotate_tak_cert_cmd']('echo done') == 'echo done'
        if not container:
            assert ns['_rotate_tak_cert_cmd'](f'rm -rf {_F}.rb-old') == f'rm -rf {_F}.rb-old'


def _run_cmd_ns(result, has_file=False, uid=0):
    """run_cmd and the CoreConfig.xml seed from app.py, with `result` in place of the run."""
    import datetime as _dt
    import subprocess
    import types
    log, lines = [], []

    def _run(cmd, **kw):
        assert kw.get('shell') is True
        lines.append(cmd)
        return result

    fake_os = types.SimpleNamespace(path=types.SimpleNamespace(isfile=lambda p: has_file),
                                    getuid=lambda: uid)
    fake_sub = types.SimpleNamespace(run=_run, TimeoutExpired=subprocess.TimeoutExpired)
    ns = {'deploy_log': log, 'log_step': log.append, 'datetime': _dt.datetime,
          'subprocess': fake_sub, 'os': fake_os, '_tak_is_container': lambda: False,
          '_broker_shim_env': lambda: None, '_tak_reap_aux_jvms': lambda step: None}
    if uid == 0:
        ns['_tak_file_line'] = lambda cmd: 'STEP ' + cmd
    src = APP[APP.index('\ndef run_cmd('):APP.index('\ndef wait_for_package_lock(')]
    exec(compile(src, 'app_run_cmd_slice', 'exec'), ns)
    return ns, log, lines


def test_run_cmd_gives_its_line_to_the_step_on_a_root_console_only():
    cp = 'cp /opt/tak/CoreConfig.example.xml /opt/tak/CoreConfig.xml'
    ns, log, lines = _run_cmd_ns(_done(0))
    assert ns['run_cmd'](cp, check=False) is True and lines == ['STEP ' + cp]
    # not root: the line is as before, and the new name is not needed
    ns, log, lines = _run_cmd_ns(_done(0), uid=1000)
    assert ns['run_cmd'](cp, check=False) is True and lines == [cp] and log == []


def _done(code, err=''):
    import subprocess
    return subprocess.CompletedProcess('x', code, '', err)


def test_run_cmd_shows_a_refused_link_also_where_a_failure_is_not_an_error():
    refused = 'takwerx_broker: DENIED: /opt/tak/CoreConfig.xml is a symbolic link; not copied'
    cp = 'cp /opt/tak/CoreConfig.example.xml /opt/tak/CoreConfig.xml'
    ns, log, lines = _run_cmd_ns(_done(126, refused + '\n'))
    assert ns['run_cmd'](cp, check=False, quiet=True) is True
    assert lines == ['STEP ' + cp] and log == ['  ✗ ' + refused]
    # with check: one failure line and the reason, once
    ns, log, _ = _run_cmd_ns(_done(126, refused + '\n'))
    assert ns['run_cmd'](cp) is False
    assert log == ['✗ Command failed (exit 126)', '  ✗ ' + refused]
    # a different refusal, and a plain failure, stay silent without check, as before
    for res in (_done(126, 'takwerx_broker: DENIED: sed: not on the list\n'),
                _done(1, "rm: cannot remove '/opt/tak/x': No such file or directory\n"),
                _done(0)):
        ns, log, _ = _run_cmd_ns(res)
        assert ns['run_cmd']('rm -f /opt/tak/CoreConfig.xml.backup', check=False, quiet=True) is True
        assert log == []


def test_coreconfig_seed_is_one_plain_copy_and_only_when_there_is_no_file():
    cp = 'cp /opt/tak/CoreConfig.example.xml /opt/tak/CoreConfig.xml'
    ns, log, lines = _run_cmd_ns(_done(0), has_file=True)
    ns['_seed_coreconfig_from_example']()
    assert lines == [] and log == ['Seeding CoreConfig.xml from example...']
    ns, log, lines = _run_cmd_ns(_done(0), has_file=False)
    ns['_seed_coreconfig_from_example']()
    assert lines == ['STEP ' + cp] and log == ['Seeding CoreConfig.xml from example...']
    assert line_is_plain(cp)
    assert APP.count('_seed_coreconfig_from_example()') == 3          # the def's own text + 2 deploys
    assert '|| cp /opt/tak/CoreConfig.example.xml' not in APP
    assert "run_cmd('rm -f /opt/tak/CoreConfig.xml.backup', check=False" in APP


def line_is_plain(cmd):
    return _line_ns(_SCRIPT)['_tak_file_line_argv'](cmd) is not None
