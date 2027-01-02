"""ops #2610: TAK Server folder, tighter file handling for the snapshot upload.

Root console path (the non-root path is in test_snapshot_upload_nonroot_ops2888.py). It saves the upload in a folder of its own
outside the TAK Server folder, checks the archive, and writes it into a NEW snapshot
folder itself, one name at a time, with no link followed:

  * the archive holds one top folder (the label) with plain files and folders; a link,
    a special file, a second top folder, the same file twice or a bad label is refused
    and nothing is written;
  * a link at the snapshots folder name is refused with an error that names it;
  * a label that is in use is never merged into: the upload gets a new name;
  * a failure in the middle leaves no half-made snapshot folder.

The tests run the real route and helpers from app.py (text slices, with Flask and the
box stubbed out) on folders below tmp_path.
"""
import errno
import io
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _slice(start, end):
    a = APP.index(start)
    return APP[a:APP.index(end, a)]


def _func_src(name):
    m = re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M)
    return m.group(0) if m else ''


_ROUTE_END = "@app.route('/api/takserver/snapshot/<label>', methods=['DELETE'])"
_ROUTE_START = "@app.route('/api/takserver/snapshot/upload', methods=['POST'])"
_HAS_FIX = 'def _tak_snapshot_unpack(' in APP


class _Upload:
    def __init__(self, data, filename='snap.tar.gz'):
        self.data, self.filename, self.saved = data, filename, []

    def save(self, path):
        self.saved.append((path, stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode)))
        with open(path, 'wb') as f:
            f.write(self.data)


class _App:
    @staticmethod
    def route(*a, **k):
        return lambda f: f


class _Run:
    """Stands in for subprocess: records each call, runs nothing."""
    PIPE, DEVNULL = subprocess.PIPE, subprocess.DEVNULL

    def __init__(self):
        self.calls = []

    def run(self, argv, **kw):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, 1, b'' if not kw.get('text') else '',
                                           b'' if not kw.get('text') else '')


class _Os:
    """The os module, with single calls replaced for one test."""
    def __init__(self, **over):
        self._over = over

    def __getattr__(self, name):
        if name in self._over:
            return self._over[name]
        return getattr(os, name)


class _Box:
    def __init__(self, tmp_path, routed=False, os_mod=os):
        self.tree = tmp_path / 'opt' / 'tak'
        self.tree.mkdir(parents=True)
        self.snaps = self.tree / 'snapshots'
        self.tmp = tmp_path / 'tmp'
        self.tmp.mkdir()
        self.run = _Run()
        self.settings = {}
        self.locked = []
        tf_mod = type('T', (), {'mkdtemp': staticmethod(
            lambda prefix='': tempfile.mkdtemp(prefix=prefix, dir=str(self.tmp)))})
        from datetime import datetime
        ns = {
            'os': os_mod, 're': re, 'errno': errno, '_stat': stat, 'time': time,
            'shutil': shutil, 'tempfile': tf_mod, 'subprocess': self.run,
            'datetime': datetime, 'app': _App, 'login_required': lambda f: f,
            'jsonify': lambda d: d, 'request': None,
            '_require_admin_password': lambda data=None: (
                None if (data or {}).get('password') == 'pw'
                else ({'ok': False, 'error': 'Invalid admin password'}, 403)),
            '_broker_should_route': lambda: routed, '_broker_available': lambda: routed,
            'load_settings': lambda: self.settings,
            'save_settings': lambda s: self.settings.update(s),
            '_tak_ca_private_lockdown': lambda **kw: self.locked.append(kw),
            '_TAK_TREE_ROOT': str(self.tree), 'SNAPSHOT_DIR': str(self.snaps),
            '_SNAPSHOT_LABEL_RE': re.compile(r'^[A-Za-z0-9._-]+$'),
        }
        for n in ('_safe_archive_name', '_safe_tar_check', '_tak_tree_parts',
                  '_tak_tree_open_parent'):
            exec(compile(_func_src(n), f'app.py:{n}', 'exec'), ns)
        start = 'def _tak_snapshot_dir_fd(' if _HAS_FIX else _ROUTE_START
        exec(compile(_slice(start, _ROUTE_END), 'app.py:snapshot-upload', 'exec'), ns)
        self.ns = ns

    def upload(self, data, filename='snap.tar.gz'):
        self.up = _Upload(data, filename)
        self.ns['request'] = type('R', (), {'files': {'file': self.up},
                                            'form': {'admin_password': 'pw'}})
        out = self.ns['takserver_snapshot_upload_api']()
        return out if isinstance(out, tuple) else (out, 200)


def _archive(members):
    """A .tar.gz from [(name, kind, data_or_link, mode), ...]; kind: file, dir, sym, hard,
    fifo."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tf:
        for name, kind, val, mode in members:
            ti = tarfile.TarInfo(name)
            ti.mode, ti.mtime = mode, 1700000000
            ti.uid, ti.gid, ti.uname, ti.gname = 4242, 4343, 'no-such-user-x', 'no-such-group-x'
            if kind == 'file':
                ti.size = len(val)
                tf.addfile(ti, io.BytesIO(val))
                continue
            ti.type = {'dir': tarfile.DIRTYPE, 'sym': tarfile.SYMTYPE, 'hard': tarfile.LNKTYPE,
                       'fifo': tarfile.FIFOTYPE}[kind]
            ti.linkname = val or ''
            tf.addfile(ti)
    return buf.getvalue()


_GOOD = [
    ('snap1', 'dir', None, 0o755),
    ('snap1/CoreConfig.xml', 'file', b'<Configuration/>', 0o640),
    ('snap1/cot.pgdump', 'file', b'PGDMP' + b'\x00' * 3000, 0o600),
    ('snap1/certs', 'dir', None, 0o750),
    ('snap1/certs/ca.pem', 'file', b'-----BEGIN CERTIFICATE-----\n', 0o644),
    ('snap1/certs/ca-do-not-share.key', 'file', b'key', 0o4600),
]


def _tree(root):
    out = {}
    for dp, dns, fns in os.walk(str(root)):
        for n in dns + fns:
            p = os.path.join(dp, n)
            out[os.path.relpath(p, str(root))] = stat.S_IMODE(os.lstat(p).st_mode)
    return out


def _mode(p):
    return stat.S_IMODE(os.lstat(str(p)).st_mode)


# ── the correct case ──────────────────────────────────────────────────────────────────

def test_a_snapshot_archive_lands_in_a_new_folder_with_its_files_and_modes(tmp_path):
    box = _Box(tmp_path)
    out, code = box.upload(_archive(_GOOD))
    assert code == 200 and out.get('ok') is True, out
    assert out['label'] == 'snap1'
    snap = box.snaps / 'snap1'
    assert (snap / 'CoreConfig.xml').read_bytes() == b'<Configuration/>'
    assert (snap / 'cot.pgdump').read_bytes() == b'PGDMP' + b'\x00' * 3000
    assert (snap / 'certs' / 'ca.pem').read_bytes() == b'-----BEGIN CERTIFICATE-----\n'
    assert _mode(snap / 'CoreConfig.xml') == 0o640
    assert _mode(snap / 'cot.pgdump') == 0o600
    assert _mode(snap / 'certs') == 0o750
    assert _mode(snap) == 0o755
    assert int(os.stat(str(snap / 'CoreConfig.xml')).st_mtime) == 1700000000
    # a setuid bit in the archive does not reach the box
    assert _mode(snap / 'certs' / 'ca-do-not-share.key') == 0o600
    assert box.settings['tak_snapshots'][0]['label'] == 'snap1'
    assert box.settings['tak_snapshots'][0]['source'] == 'uploaded'
    assert box.locked and box.locked[0]['cert_dir'] == str(snap / 'certs')
    assert box.locked[0]['live'] is False


def test_no_tar_runs_and_the_upload_is_saved_outside_the_tak_folder(tmp_path):
    box = _Box(tmp_path)
    out, code = box.upload(_archive(_GOOD))
    assert code == 200, out
    assert not [c for c in box.run.calls if isinstance(c, list) and c and c[0] == 'tar']
    (saved, folder_mode), = box.up.saved
    assert not saved.startswith(str(box.tree) + os.sep)
    assert folder_mode == 0o700
    assert os.listdir(str(box.tmp)) == []           # the saved upload is gone again


def test_folders_the_archive_does_not_list_are_made_too(tmp_path):
    box = _Box(tmp_path)
    out, code = box.upload(_archive([
        ('snap2/CoreConfig.xml', 'file', b'x', 0o640),
        ('snap2/certs/files/ca.pem', 'file', b'y', 0o644),
    ]))
    assert code == 200, out
    snap = box.snaps / 'snap2'
    assert (snap / 'certs' / 'files' / 'ca.pem').read_bytes() == b'y'
    assert _mode(snap) == 0o755 and _mode(snap / 'certs') == 0o755


def test_the_snapshots_folder_is_made_when_it_is_missing(tmp_path):
    box = _Box(tmp_path)
    assert not box.snaps.exists()
    out, code = box.upload(_archive(_GOOD))
    assert code == 200, out
    assert box.snaps.is_dir() and not box.snaps.is_symlink()


def test_a_label_in_use_is_never_merged_into(tmp_path):
    box = _Box(tmp_path)
    old = box.snaps / 'snap1'
    old.mkdir(parents=True)
    (old / 'CoreConfig.xml').write_bytes(b'old')
    out, code = box.upload(_archive(_GOOD))
    assert code == 200, out
    assert re.fullmatch(r'snap1_\d{6}', out['label'])
    assert (old / 'CoreConfig.xml').read_bytes() == b'old'
    assert sorted(os.listdir(str(old))) == ['CoreConfig.xml']
    assert (box.snaps / out['label'] / 'CoreConfig.xml').read_bytes() == b'<Configuration/>'
    assert box.settings['tak_snapshots'][0]['label'] == out['label']


def test_the_owner_in_the_archive_is_set_by_root_and_only_on_what_is_below_the_new_folder(tmp_path):
    chowns = []

    def _fstat(fd):
        vals = list(os.fstat(fd))
        vals[4] = 0                                 # st_uid: the stand-in root made it
        return os.stat_result(vals)

    box = _Box(tmp_path, os_mod=_Os(geteuid=lambda: 0, fstat=_fstat,
                                    fchown=lambda fd, u, g: chowns.append((u, g))))
    out, code = box.upload(_archive(_GOOD))
    assert code == 200, out
    # 5 members below the top folder (3 files + certs + 1 file): unknown names fall back
    # to the numbers in the archive. The new folder itself stays the console's.
    assert chowns == [(4242, 4343)] * 5


def test_a_known_owner_name_wins_over_the_number(tmp_path):
    if not _HAS_FIX:
        pytest.fail('_tak_snapshot_member_ids does not exist')
    import grp
    import pwd
    me, mygrp = pwd.getpwuid(os.getuid()), grp.getgrgid(os.getgid())
    box = _Box(tmp_path)
    m = tarfile.TarInfo('x')
    m.uid, m.gid, m.uname, m.gname = 4242, 4343, me.pw_name, mygrp.gr_name
    assert box.ns['_tak_snapshot_member_ids'](m, {}) == (me.pw_uid, mygrp.gr_gid)
    m.uname, m.gname = 'no-such-user-x', ''
    assert box.ns['_tak_snapshot_member_ids'](m, {}) == (4242, 4343)


# ── what is refused: nothing is written ───────────────────────────────────────────────

@pytest.mark.parametrize('extra, word', [
    ([('snap1/certs/l', 'sym', 'ca.pem', 0o777)], 'symbolic link'),
    ([('snap1/l', 'sym', '/etc/shadow', 0o777)], 'link'),
    ([('snap1/certs/h', 'hard', 'snap1/certs/ca.pem', 0o644)], 'hard link'),
    ([('snap1/pipe', 'fifo', None, 0o644)], 'special file'),
    ([('other/CoreConfig.xml', 'file', b'x', 0o644)], 'more than one top folder'),
    ([('snap1/CoreConfig.xml', 'file', b'again', 0o644)], 'twice'),
    ([('snap1/certs/ca.pem/x', 'file', b'x', 0o644)], 'a file and a folder'),
    ([('snap1/../../etc/x', 'file', b'x', 0o644)], 'unsafe path'),
])
def test_an_archive_with_a_member_that_is_not_a_plain_file_or_folder_is_refused(tmp_path, extra, word):
    box = _Box(tmp_path)
    box.snaps.mkdir()
    out, code = box.upload(_archive(_GOOD + extra))
    assert code == 400 and out.get('ok') is False, out
    assert word in out['error'], out
    assert os.listdir(str(box.snaps)) == []         # nothing was written
    assert not box.settings and not box.locked
    assert os.listdir(str(box.tmp)) == []


@pytest.mark.parametrize('members, word', [
    ([('my snap/CoreConfig.xml', 'file', b'x', 0o644)], 'not a valid label'),
    ([('CoreConfig.xml', 'file', b'x', 0o644)], 'not inside a snapshot folder'),
    ([('snap1/readme.txt', 'file', b'x', 0o644)], 'does not appear to be a TAK Server snapshot'),
])
def test_an_archive_that_is_not_one_snapshot_folder_is_refused(tmp_path, members, word):
    box = _Box(tmp_path)
    box.snaps.mkdir()
    out, code = box.upload(_archive(members))
    assert code == 400 and out.get('ok') is False, out
    assert word in out['error'], out
    assert os.listdir(str(box.snaps)) == []
    assert not box.settings


def test_a_file_that_is_not_an_archive_is_refused(tmp_path):
    box = _Box(tmp_path)
    out, code = box.upload(b'not a tar file at all')
    assert code == 400 and 'Invalid tar.gz archive' in out['error'], out
    assert not box.snaps.exists() or os.listdir(str(box.snaps)) == []


def test_a_link_at_the_snapshots_folder_name_is_refused_and_named(tmp_path):
    box = _Box(tmp_path)
    outside = tmp_path / 'outside'
    outside.mkdir()
    os.symlink(str(outside), str(box.snaps))
    out, code = box.upload(_archive(_GOOD))
    assert code == 500 and out.get('ok') is False, out
    assert str(box.snaps) in out['error'] and 'symbolic link' in out['error'], out
    assert os.listdir(str(outside)) == []           # nothing went through the link
    assert not box.settings
    assert os.listdir(str(box.tmp)) == []


def test_a_link_at_the_label_name_is_not_written_through(tmp_path):
    box = _Box(tmp_path)
    box.snaps.mkdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    os.symlink(str(outside), str(box.snaps / 'snap1'))
    out, code = box.upload(_archive(_GOOD))
    assert code == 200, out
    assert out['label'] != 'snap1'
    assert os.listdir(str(outside)) == []
    assert os.path.islink(str(box.snaps / 'snap1'))  # left as it was
    assert (box.snaps / out['label'] / 'CoreConfig.xml').is_file()


def test_a_failure_in_the_middle_leaves_no_half_made_snapshot(tmp_path):
    n = {'writes': 0}

    def _write(fd, data):
        n['writes'] += 1
        if n['writes'] == 2:
            raise OSError(errno.ENOSPC, 'No space left on device')
        return os.write(fd, data)

    box = _Box(tmp_path, os_mod=_Os(write=_write))
    out, code = box.upload(_archive(_GOOD))
    assert code == 500 and out.get('ok') is False, out
    assert 'No space left' in out['error'], out
    assert os.listdir(str(box.snaps)) == []
    assert not box.settings
    assert os.listdir(str(box.tmp)) == []


# ── the source keeps the shape ────────────────────────────────────────────────────────

def test_the_route_has_no_tar_extract_and_no_file_step_by_name_in_the_tak_folder():
    route = _slice(_ROUTE_START, _ROUTE_END)
    assert "'-xzf'" not in route and 'extractall' not in route
    assert 'os.makedirs(SNAPSHOT_DIR' not in route
    assert "dest_path + '.tmp.tar.gz'" not in route
    assert '_tak_snapshot_unpack(tmp_path)' in route
    unpack = _func_src('_tak_snapshot_unpack')
    assert '_safe_tar_check(tf, SNAPSHOT_DIR)' in unpack
    assert 'O_NOFOLLOW' in unpack and 'O_EXCL' in unpack
    assert unpack.index('_SNAPSHOT_LABEL_RE.fullmatch(top)') < unpack.index('os.mkdir(label')
