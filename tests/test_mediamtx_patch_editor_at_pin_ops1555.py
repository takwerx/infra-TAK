# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #1555: "Patch web editor" still stopped MediaMTX on every press when the web editor was at the
version this console pins (v2.1.17).

ops #1387 let the first pass leave MediaMTX running, but only for an editor NEWER than the pin. For an
editor AT the pin the pass raised at once ("the refresh writes the file"), so every press stopped
MediaMTX, rewrote the same files and started it again: a live stream dropped each time. That is the
editor every fresh install has.

Now the quiet pass works out the text the refresh WOULD leave (the pinned download, the console's patch
steps, then the editor's own start-up script, which adds the overlay hook and the no-cache header every
time the editor starts) and compares it with the file on the box. Equal: nothing to write, MediaMTX stays
up. Different (or anything cannot be worked out): the old stopping path, as before.

The app.py code runs for real against a real temporary folder; the start-up script is the real
MEDIAMTX_ENSURE_OVERLAY_SCRIPT, run by a test-side runner that does not use the code under test.
"""
import ast
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import types

import pytest

from test_mediamtx_patch_keeps_streams_ops1387 import APP, Box, ENSURE, _TREE, _fn, OVERLAY_SRC

PIN = 'v2.1.17'


def _const(name):
    for node in _TREE.body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', '') == name for t in node.targets):
            ns = {}
            exec(compile(ast.get_source_segment(APP, node), 'app.py', 'exec'), ns)
            return ns[name]
    raise KeyError(name)


REAL_ENSURE = _const('MEDIAMTX_ENSURE_OVERLAY_SCRIPT')
PIN_EDITOR = '''import os
from flask import Flask
CURRENT_VERSION = "v2.1.17"
app = Flask(__name__)
MEDIAMTX_API = 'http://127.0.0.1:9997'

@app.route('/shared/<token>')
def shared_stream_page(token):
    return token

@app.route('/shared-hls/<token>/<path:p>')
def shared_hls_proxy(token, p):
    return p

@app.route('/api/share-links')
def api_share_links_list():
    return '[]'

@app.route('/api/share-links/generate', methods=['POST'])
def api_share_links_generate():
    return '{}'

@app.route('/api/share-links/revoke', methods=['POST'])
def api_share_links_revoke():
    return '{}'

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
'''
# what the download step does to the pinned text before the patch chain
FETCHED = PIN_EDITOR.replace('port=5000', 'port=5080').replace('9997', '9898').replace("host='0.0.0.0'", "host='127.0.0.1'")


def run_prestart(folder):
    """What the editor unit's ExecStartPre does: the real script, on the real folder's files."""
    folder = pathlib.Path(folder)
    script = folder / '_prestart_runner.py'
    script.write_text(REAL_ENSURE.replace('/opt/mediamtx-webeditor', str(folder)))
    env = {k: v for k, v in os.environ.items() if k != 'MEDIAMTX_EDITOR_REMOTE'}
    r = subprocess.run([sys.executable, '-I', '-X', 'utf8', str(script)], env=env, capture_output=True, timeout=60)
    script.unlink()
    assert r.returncode == 0, r.stderr


def make_box(tmp_path, monkeypatch, *, disk, download=PIN_EDITOR, prestart=True, **kw):
    """A box whose editor file is `disk`, with the real patch chain and the real start-up script."""
    box = Box(tmp_path, monkeypatch, editor_version='2.1.17', pinned_download=download,
              ensure=REAL_ENSURE, **kw)
    for name in ('_mediamtx_editor_endpoint_patch', '_mediamtx_editor_broker_deps_patch',
                 '_mediamtx_editor_logstream_patch'):
        exec(compile(_fn(name), 'app.py', 'exec'), box.ns)
    for node in _TREE.body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', '') == '_V2_PING_HELPER' for t in node.targets):
            exec(compile(ast.get_source_segment(APP, node), 'app.py', 'exec'), box.ns)
    box.ns['MEDIAMTX_ENSURE_OVERLAY_SCRIPT'] = REAL_ENSURE
    (box.ed / 'mediamtx_config_editor.py').write_text(disk)
    os.chmod(box.ed / 'ensure_overlay.py', 0o755)
    (box.ed / 'ensure_overlay.py').write_text(REAL_ENSURE)
    os.chmod(box.ed / 'ensure_overlay.py', 0o755)
    return box


def settled_editor(tmp_path_factory_dir):
    """The editor file after a press and the editor's own restart: pinned download, patch chain,
    start-up script. Built here without the code under test."""
    d = pathlib.Path(tmp_path_factory_dir)
    d.mkdir(exist_ok=True)
    ns = {'re': __import__('re')}
    for name in ('_mediamtx_editor_endpoint_patch', '_mediamtx_editor_broker_deps_patch',
                 '_mediamtx_editor_logstream_patch'):
        exec(compile(_fn(name), 'app.py', 'exec'), ns)
    for node in _TREE.body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', '') == '_V2_PING_HELPER' for t in node.targets):
            exec(compile(ast.get_source_segment(APP, node), 'app.py', 'exec'), ns)
    t = ns['_mediamtx_editor_logstream_patch'](ns['_mediamtx_editor_broker_deps_patch'](
        ns['_mediamtx_editor_endpoint_patch'](FETCHED)))
    (d / 'mediamtx_config_editor.py').write_text(t)
    (d / 'mediamtx_ldap_overlay.py').write_text(OVERLAY_SRC)
    run_prestart(d)
    return (d / 'mediamtx_config_editor.py').read_text()


@pytest.fixture
def settled(tmp_path):
    return settled_editor(tmp_path / 'settled')


# ── the headline: an editor at the pin, files already matching ─────────────────────────────

def test_press_at_the_pin_with_matching_files_leaves_mediamtx_running(tmp_path, monkeypatch, settled):
    box = make_box(tmp_path, monkeypatch, disk=settled)
    before = {p.name: p.read_bytes() for p in box.ed.iterdir()}
    out = box.patch()
    assert out['success'] is True
    assert not box.stopped_mediamtx(), 'an editor at the pin with matching files must not stop MediaMTX'
    assert out['mediamtx_stopped'] is False
    assert 'MediaMTX was not stopped' in out['message']
    assert not box.writes_to_folder()
    assert out['editor_version'] == '2.1.17'
    assert {p.name: p.read_bytes() for p in box.ed.iterdir()} == before
    assert any(e[0] == 'root' and 'systemctl restart mediamtx-webeditor' in e[1] for e in box.events)


def test_two_presses_in_a_row_after_a_fresh_install_never_stop_mediamtx_the_second_time(tmp_path, monkeypatch):
    """The box case from ops #1555: the file a fresh install leaves is not what a press leaves, so
    the first press writes (ops #1877: only the web editor stops, MediaMTX keeps running). Once the editor has restarted, every later
    press finds the files equal and must leave MediaMTX alone."""
    box = make_box(tmp_path, monkeypatch, disk=FETCHED)           # installer file: no patch chain, no overlay hook
    first = box.patch()
    assert first['success'] is True and first['mediamtx_stopped'] is False and box.kinds().count('reclaim') == 1
    box.events.clear()
    run_prestart(box.ed)                                           # the editor restarted: its start-up script ran
    for press in (2, 3):
        out = box.patch()
        assert out['success'] is True, press
        assert out['mediamtx_stopped'] is False, f'press {press} stopped MediaMTX'
        assert not box.stopped_mediamtx(), press
        assert not box.writes_to_folder(), press
        box.events.clear()


def test_a_press_before_the_editor_restarted_is_quiet_too(tmp_path, monkeypatch):
    """The file holds the patched text but the start-up script has not run on it yet: nothing to write."""
    box = make_box(tmp_path, monkeypatch, disk=FETCHED)
    box.patch()                                                    # full path: writes the patched text
    box.events.clear()
    out = box.patch()                                              # (no restart ran the start-up script)
    assert out['mediamtx_stopped'] is False and not box.stopped_mediamtx()
    assert not box.writes_to_folder()


# ── anything that is not a match takes the write path (ops #1877: MediaMTX is never stopped by it) ───────────────────────────────

def test_a_hand_edited_editor_at_the_pin_is_rewritten_on_the_old_path(tmp_path, monkeypatch, settled):
    box = make_box(tmp_path, monkeypatch, disk=settled + '\n# edited by hand\n')
    out = box.patch()
    assert out['success'] is True and out['mediamtx_stopped'] is False and box.kinds().count('reclaim') == 1
    assert box.kinds().count('reclaim') == 1
    assert box.kinds().index('reclaim') < box.kinds().index('write')
    assert 'edited by hand' not in (box.ed / 'mediamtx_config_editor.py').read_text()


def test_an_older_editor_is_rewritten_on_the_old_path(tmp_path, monkeypatch, settled):
    box = make_box(tmp_path, monkeypatch, disk=settled.replace('v2.1.17', 'v2.1.14'))
    out = box.patch()
    assert out['mediamtx_stopped'] is False and box.kinds().count('reclaim') == 1
    assert 'v2.1.17' in (box.ed / 'mediamtx_config_editor.py').read_text()


def test_a_planted_link_still_takes_the_old_path_at_the_pin(tmp_path, monkeypatch, settled):
    box = make_box(tmp_path, monkeypatch, disk=settled)
    (box.ed / 'planted').symlink_to('/etc/hostname')
    out = box.patch()
    assert out['mediamtx_stopped'] is False and box.kinds().count('reclaim') == 1


def test_a_stale_overlay_file_still_takes_the_old_path_at_the_pin(tmp_path, monkeypatch, settled):
    box = make_box(tmp_path, monkeypatch, disk=settled, overlay='# a stale overlay\n')
    out = box.patch()
    assert out['mediamtx_stopped'] is False and box.kinds().count('reclaim') == 1
    assert (box.ed / 'mediamtx_ldap_overlay.py').read_text() == OVERLAY_SRC


def test_when_the_expected_file_cannot_be_worked_out_the_old_path_runs(tmp_path, monkeypatch, settled):
    box = make_box(tmp_path, monkeypatch, disk=settled)

    def boom(src):
        raise RuntimeError('cannot tell')
    box.ns['_mediamtx_editor_after_prestart'] = boom
    out = box.patch()
    assert out['success'] is True
    assert out['mediamtx_stopped'] is False and box.kinds().count('reclaim') == 1, 'ops #1877: a write never stops MediaMTX'
    assert box.writes_to_folder()


def test_a_failing_start_up_script_runs_the_old_path(tmp_path, monkeypatch, settled):
    box = make_box(tmp_path, monkeypatch, disk=settled)
    broken = 'import sys\nsys.exit(3)\n'
    box.ns['MEDIAMTX_ENSURE_OVERLAY_SCRIPT'] = broken
    (box.ed / 'ensure_overlay.py').write_text(broken)              # so only the preview differs
    os.chmod(box.ed / 'ensure_overlay.py', 0o755)
    out = box.patch()
    assert out['success'] is True
    assert out['mediamtx_stopped'] is False and box.kinds().count('reclaim') == 1   # the compare could not run: the write path, MediaMTX stays up (ops #1877)


# ── a download that fails is handled as the full path handles it ───────────────────────────

def test_an_offline_box_keeps_its_file_and_says_so(tmp_path, monkeypatch, settled):
    box = make_box(tmp_path, monkeypatch, disk=settled, download=None)
    out = box.patch()
    assert out['success'] is True
    assert out['editor_refreshed'] is False
    assert 'could not be downloaded' in out['message'] and 'file on the box was kept' in out['message']
    assert out['mediamtx_stopped'] is False and not box.writes_to_folder()
    assert (box.ed / 'mediamtx_config_editor.py').read_text() == settled


def test_a_download_that_is_not_an_editor_is_never_written(tmp_path, monkeypatch, settled):
    box = make_box(tmp_path, monkeypatch, disk=settled, download='<html>404: Not Found</html>')
    out = box.patch()
    assert 'not refreshed' in out['message']
    assert (box.ed / 'mediamtx_config_editor.py').read_text() == settled


def test_a_newer_editor_is_still_left_alone_and_quiet(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, editor_version='2.1.20', pinned_download=PIN_EDITOR)
    out = box.patch()
    assert out['success'] is True and out['mediamtx_stopped'] is False
    assert ('download',) not in box.events
    assert 'newer than the v2.1.17' in out['message']


# ── the helpers ────────────────────────────────────────────────────────────────────────────

def _prestart_fn(monkeypatch=None):
    ns = {'os': os, 'tempfile': tempfile, 'shutil': __import__('shutil'), 'subprocess': subprocess,
          'MEDIAMTX_ENSURE_OVERLAY_SCRIPT': REAL_ENSURE}
    exec(compile(_fn('_mediamtx_editor_after_prestart'), 'app.py', 'exec'), ns)
    return ns['_mediamtx_editor_after_prestart'], ns


def test_after_prestart_equals_what_the_unit_script_leaves(tmp_path):
    fn, _ = _prestart_fn()
    d = tmp_path / 'ed'
    d.mkdir()
    (d / 'mediamtx_config_editor.py').write_text(FETCHED)
    (d / 'mediamtx_ldap_overlay.py').write_text('x')
    run_prestart(d)
    want = (d / 'mediamtx_config_editor.py').read_text()
    assert want != FETCHED and '# --- infra-TAK LDAP overlay ---' in want and 'infra-TAK no-cache' in want
    assert fn(FETCHED) == want
    assert fn(want) == want, 'the start-up script is a no-op on a file it already patched'


def _prestart_fn_in_private_tmp(tmp_path):
    """ops #1735: the same function, but its temp folders are made inside a folder only this test
    owns. CI runs pytest with -n 2, so a test beside this one can make its own mtx-preview-* folder
    in the shared system temp folder at any moment; a before/after listing of that shared folder
    then differs for a reason that has nothing to do with this function. The stand-in is local to
    the function's own globals, so no other test sees it (no process-wide tempfile patch)."""
    fn, ns = _prestart_fn()
    private = tmp_path / 'private-tmp'
    private.mkdir()
    ns['tempfile'] = types.SimpleNamespace(
        mkdtemp=lambda prefix='tmp': tempfile.mkdtemp(prefix=prefix, dir=str(private)))
    return fn, ns, private


def test_after_prestart_touches_nothing_outside_its_own_folder(tmp_path):
    fn, _, private = _prestart_fn_in_private_tmp(tmp_path)
    fn(FETCHED)
    assert list(private.iterdir()) == [], 'the temp folder is removed'


def test_after_prestart_ignores_a_preview_folder_another_test_makes_at_the_same_time(tmp_path):
    """ops #1735 proof: a second test makes its own mtx-preview-* folder in the shared system temp
    folder while the function runs (here from inside the start-up script run, the worst moment).
    The old check listed the shared folder before and after and failed on that stranger. This one
    looks only at its own folder, so it passes, and the stranger's folder is left untouched."""
    fn, ns, private = _prestart_fn_in_private_tmp(tmp_path)
    stranger = []
    real_run = subprocess.run

    def run_while_a_stranger_works(*a, **kw):
        stranger.append(pathlib.Path(tempfile.mkdtemp(prefix='mtx-preview-x')))
        return real_run(*a, **kw)

    ns['subprocess'] = types.SimpleNamespace(run=run_while_a_stranger_works)
    try:
        assert fn(FETCHED)
        assert list(private.iterdir()) == [], 'the temp folder is removed'
        assert stranger and stranger[0].is_dir(), 'the other test\'s folder is not touched'
    finally:
        for p in stranger:
            shutil.rmtree(p, ignore_errors=True)


def test_after_prestart_refuses_when_the_remote_flag_is_set(monkeypatch):
    fn, _ = _prestart_fn()
    monkeypatch.setenv('MEDIAMTX_EDITOR_REMOTE', '1')
    with pytest.raises(RuntimeError):
        fn(FETCHED)


def test_after_prestart_raises_when_the_script_fails():
    fn, ns = _prestart_fn()
    ns['MEDIAMTX_ENSURE_OVERLAY_SCRIPT'] = 'import sys\nsys.exit(3)\n'
    with pytest.raises(RuntimeError):
        fn(FETCHED)


# ── source-level guards ────────────────────────────────────────────────────────────────────

def test_the_preview_and_the_quiet_pass_write_nothing():
    for name in ('_mediamtx_editor_preview', '_mediamtx_editor_fetch_pinned', '_mediamtx_editor_after_prestart'):
        body = _fn(name)
        assert '_write_priv' not in body and "'/opt/mediamtx-webeditor/" not in body.replace(
            "replace('/opt/mediamtx-webeditor', d)", ''), name


def test_the_route_does_not_raise_on_the_quiet_pass_just_because_the_version_is_not_newer():
    rec = _fn('mediamtx_recovery')
    assert "raise _MtxReclaimNeeded('editor refresh')" not in rec
    assert '_mediamtx_editor_preview(deploy_cfg)' in rec
