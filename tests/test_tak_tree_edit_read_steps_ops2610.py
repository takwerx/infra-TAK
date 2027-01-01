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
"""ops #2610: edit, read, link and time steps below the TAK Server folder.

A `sed`, `cat`, `touch` and `ln` on a path below /opt/tak, the `read` op, and a `cp` or
`install` that only reads from there open each name one at a time and do not resolve a
name through a symbolic link. A link at a folder name or at the name itself is refused
and nothing changes. On a container install the folder that /opt/tak points at is the
same tree. Each shape the console sends today still works.
"""

import base64
import importlib.util
import os
import pathlib
import stat as _stat

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _broker():
    spec = importlib.util.spec_from_file_location(
        'takwerx_broker_ops2610', str(REPO / 'broker' / 'takwerx_broker.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()


@pytest.fixture
def tree(tmp_path, monkeypatch):
    """A stand-in TAK folder, and a folder outside it that no step may change or read."""
    root = tmp_path / 'tak'
    (root / 'certs' / 'files').mkdir(parents=True)
    (root / 'CoreConfig.xml').write_text('<old/>\n')
    os.chmod(root / 'CoreConfig.xml', 0o640)
    (root / 'CoreConfig.example.xml').write_text('<old/>\n<keep/>\n')
    (root / 'certs' / 'files' / 'ca.pem').write_text('ca\n')
    out = tmp_path / 'outside'
    (out / 'keep').mkdir(parents=True)
    (out / 'keep' / 'inner').write_text('inner\n')
    (out / 'target').write_text('<old/> secret\n')
    os.chmod(out / 'target', 0o600)
    (out / 'src').write_text('<new/>\n')
    monkeypatch.setattr(B, 'TAK_TREE_ROOT', str(root), raising=False)
    return root, out


def _run(argv, cwd=None, stdin=None):
    req = {'op': 'exec', 'argv': [str(a) for a in argv]}
    if cwd:
        req['cwd'] = str(cwd)
    if stdin is not None:
        req['input_b64'] = base64.b64encode(stdin).decode()
    resp = B._do_exec(req)
    return (resp['returncode'], base64.b64decode(resp['stdout_b64']).decode(),
            base64.b64decode(resp['stderr_b64']).decode())


def _untouched(out):
    t = out / 'target'
    return (t.read_text() == '<old/> secret\n'
            and _stat.S_IMODE(t.stat().st_mode) == 0o600
            and sorted(p.name for p in out.iterdir()) == ['keep', 'src', 'target']
            and sorted(p.name for p in (out / 'keep').iterdir()) == ['inner'])


def _mode(p):
    return _stat.S_IMODE(os.lstat(str(p)).st_mode)


def _no_hardlink_guard(monkeypatch):
    """A kernel that lets an account hard-link a file it cannot write."""
    monkeypatch.setattr(B, '_hardlinks_protected', lambda: False)


def _link_folder(root, out):
    """certs/files becomes a link to a folder outside the tree."""
    os.rename(str(root / 'certs' / 'files'), str(root / 'certs' / 'files.real'))
    os.symlink(str(out / 'keep'), str(root / 'certs' / 'files'))


# ── sed -i ───────────────────────────────────────────────────────────────────

def test_sed_in_place_on_a_link_is_refused(tree):
    root, out = tree
    os.unlink(str(root / 'CoreConfig.xml'))
    os.symlink(str(out / 'target'), str(root / 'CoreConfig.xml'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _run(['sed', '-i', 's/old/new/', root / 'CoreConfig.xml'])
    assert _untouched(out)
    assert os.path.islink(str(root / 'CoreConfig.xml'))


def test_sed_in_place_below_a_linked_folder_is_refused(tree):
    root, out = tree
    _link_folder(root, out)
    with pytest.raises(B.Denied, match='certs/files is a symbolic link'):
        _run(['sed', '-i', 's/inner/changed/', root / 'certs' / 'files' / 'inner'])
    assert _untouched(out)


def test_sed_in_place_on_a_hard_link_is_refused(tree, monkeypatch):
    root, out = tree
    _no_hardlink_guard(monkeypatch)
    os.unlink(str(root / 'CoreConfig.xml'))
    os.link(str(out / 'target'), str(root / 'CoreConfig.xml'))
    with pytest.raises(B.Denied, match='more than one hard link'):
        _run(['sed', '-i', 's/old/new/', root / 'CoreConfig.xml'])
    assert (out / 'target').read_text() == '<old/> secret\n'


def test_sed_in_place_changes_the_file_and_keeps_its_mode(tree):
    root, out = tree
    rc, so, err = _run(['sed', '-i', 's/old/new/', root / 'CoreConfig.xml'])
    assert (rc, so, err) == (0, '', '')
    assert (root / 'CoreConfig.xml').read_text() == '<new/>\n'
    assert _mode(root / 'CoreConfig.xml') == 0o640
    assert (root / 'CoreConfig.xml').stat().st_uid == os.getuid()
    assert sorted(p.name for p in root.iterdir()) == [
        'CoreConfig.example.xml', 'CoreConfig.xml', 'certs']      # no temp file is left
    assert _untouched(out)


def test_sed_in_place_with_the_script_on_stdin_and_two_files(tree):
    """The shape of the deploy step: `sed -i -f /dev/stdin <file> <file>`."""
    root, out = tree
    rc, _, err = _run(['sed', '-i', '-f', '/dev/stdin', root / 'CoreConfig.xml',
                       root / 'CoreConfig.example.xml'], stdin=b's/old/new/\n')
    assert (rc, err) == (0, '')
    assert (root / 'CoreConfig.xml').read_text() == '<new/>\n'
    assert (root / 'CoreConfig.example.xml').read_text() == '<new/>\n<keep/>\n'


def test_sed_in_place_second_file_a_link_changes_nothing(tree):
    root, out = tree
    os.unlink(str(root / 'CoreConfig.example.xml'))
    os.symlink(str(out / 'target'), str(root / 'CoreConfig.example.xml'))
    with pytest.raises(B.Denied, match='CoreConfig.example.xml is a symbolic link'):
        _run(['sed', '-i', 's/old/new/', root / 'CoreConfig.xml',
              root / 'CoreConfig.example.xml'])
    assert (root / 'CoreConfig.xml').read_text() == '<old/>\n'      # the first one too
    assert _untouched(out)


def test_sed_in_place_with_e_options_and_a_file_outside(tree):
    root, out = tree
    rc, _, err = _run(['sed', '-i', '-e', 's/old/new/', '-e', 's/new/newer/',
                       root / 'CoreConfig.xml'])
    assert (rc, err) == (0, '')
    assert (root / 'CoreConfig.xml').read_text() == '<newer/>\n'


def test_sed_in_place_with_a_backup_suffix_is_refused(tree):
    root, out = tree
    for opt in ('-i.bak', '--in-place=.bak', '--follow-symlinks'):
        with pytest.raises(B.Denied, match='option not allowed'):
            _run(['sed', opt, '-e', 's/old/new/', root / 'CoreConfig.xml'])
    assert (root / 'CoreConfig.xml').read_text() == '<old/>\n'
    assert not (root / 'CoreConfig.xml.bak').exists()


def test_sed_in_place_on_a_missing_file(tree):
    root, out = tree
    rc, _, err = _run(['sed', '-i', 's/old/new/', root / 'nope.xml'])
    assert rc != 0
    assert "can't read %s: No such file or directory" % (root / 'nope.xml') in err
    assert not (root / 'nope.xml').exists()


def test_sed_with_a_bad_script_leaves_the_file(tree):
    root, out = tree
    rc, _, err = _run(['sed', '-i', 's/old/new', root / 'CoreConfig.xml'])
    assert rc != 0 and err
    assert (root / 'CoreConfig.xml').read_text() == '<old/>\n'


def test_sed_to_stdout_reads_no_link(tree):
    root, out = tree
    rc, so, err = _run(['sed', '-n', 's/old/new/p', root / 'CoreConfig.xml'])
    assert (rc, so, err) == (0, '<new/>\n', '')
    os.symlink(str(out / 'target'), str(root / 'leak'))
    with pytest.raises(B.Denied, match='leak is a symbolic link; not read'):
        _run(['sed', '-n', 'p', root / 'leak'])


def test_sed_script_file_below_the_tree_is_refused(tree):
    root, out = tree
    (root / 'script.sed').write_text('s/old/new/\n')
    with pytest.raises(B.Denied, match='script'):
        _run(['sed', '-i', '-f', root / 'script.sed', root / 'CoreConfig.xml'])
    assert (root / 'CoreConfig.xml').read_text() == '<old/>\n'


def test_sed_outside_the_tree_is_not_handled(tree):
    root, out = tree
    assert B._tak_tree_exec(['sed', '-i', 's/a/b/', str(out / 'src')], '/', None, 10,
                            None) is None


# ── cat ──────────────────────────────────────────────────────────────────────

def test_cat_of_a_link_is_refused(tree):
    root, out = tree
    os.symlink(str(out / 'target'), str(root / 'certs' / 'files' / 'admin.pem'))
    with pytest.raises(B.Denied, match='admin.pem is a symbolic link; not read'):
        _run(['cat', root / 'certs' / 'files' / 'admin.pem'])


def test_cat_below_a_linked_folder_is_refused(tree):
    root, out = tree
    _link_folder(root, out)
    with pytest.raises(B.Denied, match='certs/files is a symbolic link'):
        _run(['cat', root / 'certs' / 'files' / 'inner'])


def test_cat_of_a_hard_link_is_refused(tree, monkeypatch):
    root, out = tree
    _no_hardlink_guard(monkeypatch)
    os.link(str(out / 'target'), str(root / 'leak'))
    with pytest.raises(B.Denied, match='more than one hard link; not read'):
        _run(['cat', root / 'leak'])


def test_cat_gives_the_files(tree):
    root, out = tree
    rc, so, err = _run(['cat', root / 'CoreConfig.xml', root / 'certs' / 'files' / 'ca.pem'])
    assert (rc, so, err) == (0, '<old/>\nca\n', '')


def test_cat_of_a_missing_file_names_it(tree):
    root, out = tree
    rc, so, err = _run(['cat', root / 'nope', root / 'CoreConfig.xml'])
    assert rc == 1 and so == '<old/>\n'
    assert err == 'cat: %s: No such file or directory\n' % (root / 'nope')
    rc, so, err = _run(['cat', root / 'nope'])
    assert (rc, so) == (1, '')
    assert err == 'cat: %s: No such file or directory\n' % (root / 'nope')


# ── the read op ──────────────────────────────────────────────────────────────

def test_read_op_of_a_link_is_refused(tree):
    root, out = tree
    os.symlink(str(out / 'target'), str(root / 'leak'))
    with pytest.raises(B.Denied, match='leak is a symbolic link; not read'):
        B._do_read({'op': 'read', 'path': str(root / 'leak')})


def test_read_op_below_a_linked_folder_is_refused(tree):
    root, out = tree
    _link_folder(root, out)
    with pytest.raises(B.Denied, match='certs/files is a symbolic link'):
        B._do_read({'op': 'read', 'path': str(root / 'certs' / 'files' / 'inner')})


def test_read_op_of_a_hard_link_is_refused(tree, monkeypatch):
    root, out = tree
    _no_hardlink_guard(monkeypatch)
    os.link(str(out / 'target'), str(root / 'leak'))
    with pytest.raises(B.Denied, match='more than one hard link; not read'):
        B._do_read({'op': 'read', 'path': str(root / 'leak')})


def test_read_op_gives_the_file_and_a_miss(tree):
    root, out = tree
    resp = B._do_read({'op': 'read', 'path': str(root / 'CoreConfig.xml')})
    assert resp == {'ok': True, 'content_b64': base64.b64encode(b'<old/>\n').decode()}
    assert B._do_read({'op': 'read', 'path': str(root / 'nope')}) == {
        'ok': False, 'code': 'ENOENT', 'error': 'not found'}
    # a file that is not in the TAK folder is read as before, also through a link
    os.symlink(str(out / 'src'), str(out / 'keep' / 'to-src'))
    resp = B._do_read({'op': 'read', 'path': str(out / 'keep' / 'to-src')})
    assert base64.b64decode(resp['content_b64']) == b'<new/>\n'


# ── cp and install that only read from the tree ──────────────────────────────

def test_cp_from_a_link_in_the_tree_is_refused(tree):
    root, out = tree
    os.symlink(str(out / 'target'), str(root / 'certs' / 'files' / 'ca.pem.old'))
    with pytest.raises(B.Denied, match='ca.pem.old is a symbolic link; not copied'):
        _run(['cp', '-p', root / 'certs' / 'files' / 'ca.pem.old', out / 'keep' / 'copy'])
    assert not (out / 'keep' / 'copy').exists()


def test_cp_from_below_a_linked_folder_is_refused(tree):
    root, out = tree
    _link_folder(root, out)
    with pytest.raises(B.Denied, match='certs/files is a symbolic link'):
        _run(['cp', root / 'certs' / 'files' / 'inner', out / 'copy'])
    assert not (out / 'copy').exists()


def test_cp_from_a_hard_link_in_the_tree_is_refused(tree, monkeypatch):
    root, out = tree
    _no_hardlink_guard(monkeypatch)
    os.link(str(out / 'target'), str(root / 'leak'))
    with pytest.raises(B.Denied, match='more than one hard link; not copied'):
        _run(['cp', root / 'leak', out / 'keep' / 'copy'])
    assert not (out / 'keep' / 'copy').exists() or (out / 'keep' / 'copy').read_text() == ''


def test_cp_from_the_tree_to_a_file_outside_works(tree):
    root, out = tree
    rc, _, err = _run(['cp', '-p', root / 'CoreConfig.xml', out / 'keep' / 'copy'])
    assert (rc, err) == (0, '')
    assert (out / 'keep' / 'copy').read_text() == '<old/>\n'
    assert _mode(out / 'keep' / 'copy') == 0o640
    # into a folder, and onto a file that is there
    rc, _, err = _run(['cp', root / 'certs' / 'files' / 'ca.pem', out / 'keep'])
    assert (rc, err) == (0, '') and (out / 'keep' / 'ca.pem').read_text() == 'ca\n'
    rc, _, err = _run(['cp', root / 'certs' / 'files' / 'ca.pem', out / 'keep' / 'copy'])
    assert (rc, err) == (0, '') and (out / 'keep' / 'copy').read_text() == 'ca\n'


def test_cp_from_the_tree_follows_a_link_outside_as_cp_does(tree):
    """The name copied to is not in the TAK folder: a link there is the operator's."""
    root, out = tree
    os.symlink(str(out / 'src'), str(out / 'keep' / 'to-src'))
    rc, _, err = _run(['cp', root / 'CoreConfig.xml', out / 'keep' / 'to-src'])
    assert (rc, err) == (0, '')
    assert (out / 'src').read_text() == '<old/>\n'
    assert os.path.islink(str(out / 'keep' / 'to-src'))


def test_cp_r_from_the_tree_copies_a_link_as_a_link(tree):
    root, out = tree
    os.symlink(str(out / 'target'), str(root / 'certs' / 'files' / 'planted'))
    rc, _, err = _run(['cp', '-a', str(root / 'certs' / 'files') + '/.', out / 'keep'])
    assert (rc, err) == (0, '')
    assert os.readlink(str(out / 'keep' / 'planted')) == str(out / 'target')
    assert (out / 'keep' / 'ca.pem').read_text() == 'ca\n'


def test_install_from_a_link_in_the_tree_is_refused(tree):
    root, out = tree
    os.symlink(str(out / 'target'), str(root / 'leak'))
    with pytest.raises(B.Denied, match='leak is a symbolic link; not copied'):
        _run(['install', '-m', '644', root / 'leak', out / 'keep' / 'copy'])
    assert not (out / 'keep' / 'copy').exists()


def test_install_from_the_tree_to_a_file_outside_works(tree):
    root, out = tree
    rc, _, err = _run(['install', '-m', '600', root / 'CoreConfig.xml',
                       out / 'keep' / 'copy'])
    assert (rc, err) == (0, '')
    assert (out / 'keep' / 'copy').read_text() == '<old/>\n'
    assert _mode(out / 'keep' / 'copy') == 0o600


# ── touch ────────────────────────────────────────────────────────────────────

def test_touch_of_a_link_is_refused(tree):
    root, out = tree
    os.symlink(str(out / 'new-name'), str(root / 'placeholder'))
    with pytest.raises(B.Denied, match='placeholder is a symbolic link'):
        _run(['touch', root / 'placeholder'])
    assert _untouched(out)                      # no file was made through the link


def test_touch_below_a_linked_folder_is_refused(tree):
    root, out = tree
    _link_folder(root, out)
    with pytest.raises(B.Denied, match='certs/files is a symbolic link'):
        _run(['touch', root / 'certs' / 'files' / 'placeholder'])
    assert _untouched(out)


def test_touch_makes_a_file_and_sets_the_time(tree):
    root, out = tree
    rc, _, err = _run(['touch', root / 'placeholder'])
    assert (rc, err) == (0, '')
    assert (root / 'placeholder').read_bytes() == b''
    os.utime(str(root / 'CoreConfig.xml'), (1000, 1000))
    rc, _, err = _run(['touch', root / 'CoreConfig.xml'])
    assert (rc, err) == (0, '')
    assert (root / 'CoreConfig.xml').stat().st_mtime > 1000
    assert (root / 'CoreConfig.xml').read_text() == '<old/>\n'
    rc, _, err = _run(['touch', '-c', root / 'not-made'])
    assert (rc, err) == (0, '') and not (root / 'not-made').exists()


def test_touch_in_a_missing_folder_names_it(tree):
    root, out = tree
    rc, _, err = _run(['touch', root / 'nope' / 'x'])
    assert rc == 1
    assert err == "touch: cannot touch '%s': No such file or directory\n" % (root / 'nope' / 'x')


# ── ln -s ────────────────────────────────────────────────────────────────────

def test_ln_below_a_linked_folder_is_refused(tree):
    root, out = tree
    _link_folder(root, out)
    with pytest.raises(B.Denied, match='certs/files is a symbolic link'):
        _run(['ln', '-s', '/somewhere', root / 'certs' / 'files' / 'new'])
    assert _untouched(out)


def test_ln_into_a_link_to_a_folder_is_refused(tree):
    """`ln -s X <link to a folder>` makes the new link in that folder."""
    root, out = tree
    os.symlink(str(out / 'keep'), str(root / 'current'))
    with pytest.raises(B.Denied, match='current is a symbolic link'):
        _run(['ln', '-s', '/somewhere/x', root / 'current'])
    with pytest.raises(B.Denied, match='current is a symbolic link'):
        _run(['ln', '-sf', '/somewhere/x', root / 'current'])
    assert _untouched(out)


def test_ln_makes_and_replaces_a_link(tree):
    root, out = tree
    rc, _, err = _run(['ln', '-s', '/somewhere/a', root / 'current'])
    assert (rc, err) == (0, '') and os.readlink(str(root / 'current')) == '/somewhere/a'
    rc, _, err = _run(['ln', '-s', '/somewhere/b', root / 'current'])
    assert rc == 1 and 'File exists' in err
    assert os.readlink(str(root / 'current')) == '/somewhere/a'
    rc, _, err = _run(['ln', '-sfn', str(out / 'keep'), root / 'current'])
    assert (rc, err) == (0, '') and os.readlink(str(root / 'current')) == str(out / 'keep')
    rc, _, err = _run(['ln', '-sfn', '/somewhere/c', root / 'current'])
    assert (rc, err) == (0, '') and os.readlink(str(root / 'current')) == '/somewhere/c'
    assert _untouched(out)
    # into a real folder: the new link gets the last name of what it points at
    rc, _, err = _run(['ln', '-s', '/somewhere/ca.crt', root / 'certs'])
    assert (rc, err) == (0, '')
    assert os.readlink(str(root / 'certs' / 'ca.crt')) == '/somewhere/ca.crt'


def test_ln_hard_link_below_the_tree_is_refused(tree):
    root, out = tree
    with pytest.raises(B.Denied, match='symbolic'):
        _run(['ln', out / 'target', root / 'hard'])
    assert not (root / 'hard').exists()


def test_ln_of_the_tak_folder_itself_is_not_handled(tree):
    """`ln -sfn <bundle> /opt/tak` (container install): the name is in /opt, not below."""
    root, out = tree
    assert B._tak_tree_exec(['ln', '-sfn', str(out / 'keep'), str(root)], '/', None, 10,
                            None) is None


# ── a container install: /opt/tak is a link to the bundle folder ─────────────

@pytest.fixture
def bundle(tree, tmp_path, monkeypatch):
    root, out = tree
    link = tmp_path / 'opt-tak'
    os.symlink(str(root), str(link))
    monkeypatch.setattr(B, 'TAK_TREE_ROOT', str(link), raising=False)
    return root, out, link


def test_real_bundle_path_cp_to_a_link_is_refused(bundle):
    root, out, link = bundle
    os.unlink(str(root / 'CoreConfig.xml'))
    os.symlink(str(out / 'target'), str(root / 'CoreConfig.xml'))
    with pytest.raises(B.Denied, match='symbolic link'):
        _run(['cp', out / 'src', root / 'CoreConfig.xml'])
    assert _untouched(out)


def test_real_bundle_path_below_a_linked_folder_is_refused(bundle):
    root, out, link = bundle
    _link_folder(root, out)
    with pytest.raises(B.Denied, match='certs/files is a symbolic link'):
        _run(['cp', out / 'src', root / 'certs' / 'files' / 'inner'])
    with pytest.raises(B.Denied, match='certs/files is a symbolic link'):
        _run(['chown', '-R', '%d:%d' % (os.getuid(), os.getgid()),
              root / 'certs' / 'files' / 'inner'])
    with pytest.raises(B.Denied, match='certs/files is a symbolic link'):
        _run(['rm', '-rf', root / 'certs' / 'files' / 'inner'])
    with pytest.raises(B.Denied, match='certs/files is a symbolic link'):
        B._do_write({'op': 'write', 'path': str(root / 'certs' / 'files' / 'inner'),
                     'content_b64': base64.b64encode(b'x').decode()})
    assert _untouched(out)


def test_real_bundle_path_steps_still_work(bundle):
    root, out, link = bundle
    rc, _, err = _run(['cp', '-p', out / 'src', root / 'CoreConfig.xml'])
    assert (rc, err) == (0, '') and (root / 'CoreConfig.xml').read_text() == '<new/>\n'
    rc, _, err = _run(['cp', '-a', str(root / 'certs' / 'files') + '/.', out / 'keep'])
    assert (rc, err) == (0, '') and (out / 'keep' / 'ca.pem').read_text() == 'ca\n'
    rc, _, err = _run(['mkdir', '-p', root / 'certs' / 'files' / 'a' / 'b'])
    assert (rc, err) == (0, '') and (root / 'certs' / 'files' / 'a' / 'b').is_dir()
    # the same tree by its /opt/tak name
    rc, so, err = _run(['cat', link / 'CoreConfig.xml'])
    assert (rc, so, err) == (0, '<new/>\n', '')


def test_roots_with_no_link_is_one_folder(tree):
    root, out = tree
    assert B._tak_tree_roots() == [str(root)]
    assert B._tak_tree_parts(str(out / 'src')) is None


# ── the root console's command (tak-tree) ────────────────────────────────────

def test_cli_reads_the_script_of_a_sed_from_stdin(tree, monkeypatch, capsys):
    import io
    root, out = tree

    class _In:
        buffer = io.BytesIO(b's/old/new/\n')

        @staticmethod
        def isatty():
            return False

    monkeypatch.setattr(B.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(B.sys, 'stdin', _In)
    rc = B.cli_tak_tree(['--', 'sed', '-i', '-f', '/dev/stdin', str(root / 'CoreConfig.xml')])
    assert rc == 0
    assert (root / 'CoreConfig.xml').read_text() == '<new/>\n'
    os.unlink(str(root / 'CoreConfig.xml'))
    os.symlink(str(out / 'target'), str(root / 'CoreConfig.xml'))
    _In.buffer = io.BytesIO(b's/old/new/\n')
    assert B.cli_tak_tree(['--', 'sed', '-i', '-f', '/dev/stdin',
                           str(root / 'CoreConfig.xml')]) == 126
    assert 'DENIED' in capsys.readouterr().err and 'symbolic link' not in out.name
    assert _untouched(out)
