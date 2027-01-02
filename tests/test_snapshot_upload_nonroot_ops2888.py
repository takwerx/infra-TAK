"""ops #2888: Upload Snapshot on a non-root console.

The console cannot write below the TAK Server folder. It unpacks the upload in a folder of its
own with the same checked unpacker a root console uses, and the broker copies the files into a
NEW snapshot folder. The commands here run through the broker's own rule check and exec code.

The upload asks for the console password. A restore gives CoreConfig.xml the owner TAK Server
needs, and on a non-root console it refuses a database file the broker did not sign before
anything changes.
"""
import base64
import importlib.util
import os
import shutil
import subprocess

import pytest

from test_snapshot_upload_ops2610 import REPO, _Box, _Upload, _archive, _GOOD, _mode
from test_takserver_rollback_safety_ops1337 import _Sub, _go, _rollback_ns


def _broker():
    spec = importlib.util.spec_from_file_location(
        'takwerx_broker_ops2888', str(REPO / 'broker' / 'takwerx_broker.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()


class _Brokered:
    """Stands in for subprocess: each command is checked and run by the broker code."""
    CompletedProcess = subprocess.CompletedProcess

    def __init__(self, fail=None):
        self.calls, self.fail = [], fail

    def run(self, argv, **kw):
        if argv[0] not in ('mkdir', 'chmod', 'cp', 'rm'):
            return subprocess.CompletedProcess(argv, 1, '', '')     # the version probe
        self.calls.append(list(argv))
        if argv[0] == self.fail:
            return subprocess.CompletedProcess(argv, 1, '', 'No space left on device')
        B.check_exec(list(argv))
        r = B._do_exec({'op': 'exec', 'argv': list(argv)})
        return subprocess.CompletedProcess(
            argv, r['returncode'], '', base64.b64decode(r['stderr_b64']).decode())


@pytest.fixture
def make_box(tmp_path, monkeypatch):
    def _make(fail=None):
        box = _Box(tmp_path, routed=True)
        monkeypatch.setattr(B, 'TAK_TREE_ROOT', str(box.tree), raising=False)
        monkeypatch.setattr(B, 'PATH_ALLOW', B.PATH_ALLOW + (str(box.tree) + '/',))
        box.run = _Brokered(fail)
        box.ns['subprocess'] = box.run
        box.ns['_sudo_wrap'] = lambda c: list(c)
        return box
    return _make


def test_a_non_root_console_takes_an_uploaded_snapshot(make_box):
    box = make_box()
    dump = b'PGDMP' + os.urandom(33 * 1024 * 1024)
    members = [m if m[0] != 'snap1/cot.pgdump' else (m[0], m[1], dump, m[3]) for m in _GOOD]
    out, code = box.upload(_archive(members))
    assert code == 200 and out.get('ok') is True, out
    snap = box.snaps / 'snap1'
    assert (snap / 'cot.pgdump').read_bytes() == dump
    assert (snap / 'CoreConfig.xml').read_bytes() == b'<Configuration/>'
    assert (snap / 'certs' / 'ca.pem').read_bytes() == b'-----BEGIN CERTIFICATE-----\n'
    assert _mode(snap) == 0o755 and _mode(snap / 'certs') == 0o755
    assert _mode(snap / 'cot.pgdump') == 0o600
    assert _mode(snap / 'certs' / 'ca-do-not-share.key') == 0o600   # setuid bit gone
    assert box.settings['tak_snapshots'][0]['label'] == 'snap1'
    assert os.listdir(str(box.tmp)) == []
    # the new folder is closed to other accounts before the first file goes in
    cmds = [' '.join(c[:2]) for c in box.run.calls]
    assert cmds.index('chmod 700') < next(i for i, c in enumerate(box.run.calls) if c[0] == 'cp')


def test_a_non_root_console_drops_group_and_other_write_bits(make_box):
    box = make_box()
    members = [m if m[0] != 'snap1/CoreConfig.xml' else (m[0], m[1], m[2], 0o666) for m in _GOOD]
    out, code = box.upload(_archive(members))
    assert code == 200, out
    assert _mode(box.snaps / 'snap1' / 'CoreConfig.xml') == 0o644


def test_a_label_in_use_gets_a_new_folder_on_a_non_root_console(make_box):
    box = make_box()
    old = box.snaps / 'snap1'
    old.mkdir(parents=True)
    (old / 'CoreConfig.xml').write_bytes(b'old')
    out, code = box.upload(_archive(_GOOD))
    assert code == 200, out
    assert out['label'] != 'snap1'
    assert sorted(os.listdir(str(old))) == ['CoreConfig.xml']
    assert (box.snaps / out['label'] / 'cot.pgdump').is_file()


def test_a_failed_copy_leaves_no_half_made_snapshot_on_a_non_root_console(make_box):
    box = make_box(fail='cp')
    out, code = box.upload(_archive(_GOOD))
    assert code == 500 and 'No space left' in out['error'], out
    assert os.listdir(str(box.snaps)) == []
    assert not box.settings
    assert os.listdir(str(box.tmp)) == []


def test_a_box_without_tak_server_is_refused_and_gets_no_tak_folder(make_box):
    box = make_box()
    shutil.rmtree(str(box.tree))
    out, code = box.upload(_archive(_GOOD))
    assert code == 400 and 'not installed' in out['error'], out
    assert not box.tree.exists() and box.run.calls == []


def test_a_full_disk_is_refused_before_anything_is_written(make_box):
    box = make_box()
    fake = type('S', (), {'disk_usage': staticmethod(
        lambda p: type('U', (), {'free': 50 * 1024 * 1024})()), 'rmtree': shutil.rmtree})
    box.ns['shutil'] = fake
    out, code = box.upload(_archive(_GOOD))
    assert code == 400 and 'free disk space' in out['error'], out
    assert box.run.calls == [] and not box.snaps.exists()


@pytest.mark.parametrize('routed', [False, True])
def test_an_upload_without_the_console_password_is_refused(tmp_path, routed):
    box = _Box(tmp_path, routed=routed)
    up = _Upload(_archive(_GOOD))
    for form in ({}, {'admin_password': 'wrong'}):
        box.ns['request'] = type('R', (), {'files': {'file': up}, 'form': form})
        out, code = box.ns['takserver_snapshot_upload_api']()
        assert code == 403, out
    assert up.saved == [] and not box.snaps.exists()


def test_the_password_check_needs_no_file(tmp_path):
    box = _Box(tmp_path)
    box.ns['request'] = type('R', (), {'files': {}, 'form': {'admin_password': 'pw', 'check': '1'}})
    assert box.ns['takserver_snapshot_upload_api']() == {'ok': True}
    assert not box.snaps.exists()


# ── the restore ───────────────────────────────────────────────────────────────────────

def test_a_restored_coreconfig_is_given_to_the_tak_account(tmp_path):
    ns, sub, events = _rollback_ns(tmp_path, meta={'db_schema_version': 105})
    (ok, err), lines = _go(ns)
    assert ok is True, (err, lines)
    copy = next(i for i, c in enumerate(sub.calls) if c.startswith('cp -p') and 'CoreConfig' in c)
    assert sub.calls[copy + 1] == 'chown -h tak:tak /opt/tak/CoreConfig.xml', sub.calls


def _non_root(ns, answer):
    asked = []
    ns['_broker_should_route'] = ns['_broker_available'] = lambda: True

    def _request(req, timeout=600):
        asked.append(req)
        return dict(answer) if req.get('list_only') else {'ok': True, 'returncode': 0,
                                                          'stdout_b64': '', 'stderr_b64': ''}
    ns['_broker_request'] = _request
    return asked


def test_a_database_file_the_broker_did_not_sign_is_refused_before_anything_changes(tmp_path):
    ns, sub, events = _rollback_ns(tmp_path, sub=_Sub(), meta={'db_schema_version': 105})
    asked = _non_root(ns, {'ok': False, 'code': 'DENIED',
                           'error': 'dump failed authenticity check'})
    (ok, err), lines = _go(ns)
    assert ok is False and 'Nothing was changed' in err, (ok, err)
    assert events == [] and sub.calls == []
    assert [r['list_only'] for r in asked] == [True]
