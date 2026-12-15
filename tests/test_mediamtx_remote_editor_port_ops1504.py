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
"""ops #1504: the web editor on a REMOTE MediaMTX host keeps 5080 / 9898 after its own Update.

The editor's own Update (Versions tab) puts upstream's file back: port 5000, MediaMTX API on
9997. The local unit re-patches it at every start (ensure_overlay.py, GH #330). The remote unit
had no such line, so a remote host's editor moved off 5080 (Caddy on the console answered 502)
and lost the API (no streams in the editor). Patch web editor also forced host='127.0.0.1' on
the remote file, but the console's Caddy reaches that editor over the network.

The real ensure_overlay.py runs here against upstream-shaped files, and the real unit-edit
shell runs under sh (GNU sed) against a unit file, so the tests look at what the host ends up
with, not at which strings were sent.
"""

import ast
import pathlib
import re
import shlex
import shutil
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

UPSTREAM = '''import os
from flask import Flask
app = Flask(__name__)

def paths():
    return 'http://localhost:9997/v3/paths/list'

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
'''

# What a remote deploy before this change wrote (no pre-start, no remote flag).
OLD_REMOTE_UNIT = '''[Unit]
Description=MediaMTX Web Configuration Editor
After=network.target mediamtx.service

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/mediamtx-webeditor/mediamtx_config_editor.py
WorkingDirectory=/opt/mediamtx-webeditor
Environment=PORT=5080
Environment=MEDIAMTX_API_URL=http://127.0.0.1:9898
Restart=always
RestartSec=5
User=takwerx

[Install]
WantedBy=multi-user.target
'''


def _const(name):
    for n in TREE.body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets):
            return ast.literal_eval(n.value)
    raise AssertionError(f'{name} was renamed or removed')


def _fn_src(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


def _run_ensure_overlay(tmp_path, editor_text=UPSTREAM, remote=False, port='5080'):
    """Run the real script on `editor_text`; return the file afterwards."""
    d = tmp_path / 'webeditor'
    d.mkdir(exist_ok=True)
    (d / 'mediamtx_config_editor.py').write_text(editor_text)
    script = _const('MEDIAMTX_ENSURE_OVERLAY_SCRIPT').replace('/opt/mediamtx-webeditor', str(d))
    (tmp_path / 'ensure_overlay.py').write_text(script)
    env = {'PATH': '/usr/bin:/bin', 'PORT': port}
    if remote:
        env['MEDIAMTX_EDITOR_REMOTE'] = '1'
    r = subprocess.run([sys.executable, '-I', str(tmp_path / 'ensure_overlay.py')],
                       capture_output=True, text=True, timeout=30, env=env)
    assert r.returncode == 0, r.stderr
    return (d / 'mediamtx_config_editor.py').read_text()


# ── ensure_overlay.py on a remote host ─────────────────────────────────────

def test_remote_editor_keeps_all_addresses_and_gets_port_and_api_back(tmp_path):
    """The editor's own Update brought back upstream's file; the host's pre-start fixes it."""
    out = _run_ensure_overlay(tmp_path, remote=True)
    assert "host='0.0.0.0'" in out and "127.0.0.1" not in out.split('if __name__')[1]
    assert 'port=int(os.environ.get("PORT", 5080))' in out and 'port=5000' not in out
    assert '9997' not in out and 'localhost:9898' in out
    ast.parse(out)


def test_remote_pre_start_changes_nothing_twice(tmp_path):
    once = _run_ensure_overlay(tmp_path, remote=True)
    assert _run_ensure_overlay(tmp_path, editor_text=once, remote=True) == once


def test_remote_pre_start_never_rewrites_a_hand_edited_address(tmp_path):
    """An operator who put the editor on a VPN address (ops #1501) keeps it."""
    mine = UPSTREAM.replace("host='0.0.0.0'", "host='10.8.0.1'")
    out = _run_ensure_overlay(tmp_path, editor_text=mine, remote=True)
    assert "host='10.8.0.1'" in out and "host='127.0.0.1'" not in out


def test_local_editor_is_still_bound_to_loopback(tmp_path):
    """Nothing changes for a local MediaMTX: no flag, loopback as before (GH #330)."""
    out = _run_ensure_overlay(tmp_path, remote=False)
    assert "app.run(host='127.0.0.1', port=int(os.environ.get(\"PORT\", 5080)), debug=False)" in out
    assert '9997' not in out


# ── the remote unit ────────────────────────────────────────────────────────

def _gnu_sed():
    try:
        r = subprocess.run(['sed', '--version'], capture_output=True, text=True, timeout=10)
    except OSError:
        return False
    return r.returncode == 0 and 'GNU' in r.stdout


needs_gnu_sed = pytest.mark.skipif(
    not _gnu_sed(), reason='the remote host runs GNU sed; this machine has BSD sed (run on Linux)')


def _unit_fix(tmp_path, unit_text):
    """Run the helper's shell on a unit file the way the remote host does; return the file."""
    ns = {'shlex': shlex,
          '_MEDIAMTX_EDITOR_PRESTART': _const('_MEDIAMTX_EDITOR_PRESTART'),
          '_MEDIAMTX_EDITOR_REMOTE_ENV': _const('_MEDIAMTX_EDITOR_REMOTE_ENV')}
    exec(compile(_fn_src('_mediamtx_remote_unit_prestart_sh'), 'app.py', 'exec'), ns)
    unit = tmp_path / 'mediamtx-webeditor.service'
    unit.write_text(unit_text)
    r = subprocess.run(['sh', '-c', ns['_mediamtx_remote_unit_prestart_sh'](str(unit)) + 'true'],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return unit.read_text()


@needs_gnu_sed
def test_patch_gives_an_old_remote_unit_the_pre_start_and_the_flag(tmp_path):
    out = _unit_fix(tmp_path, OLD_REMOTE_UNIT)
    lines = out.split('\n')
    i = lines.index('ExecStart=/usr/bin/python3 /opt/mediamtx-webeditor/mediamtx_config_editor.py')
    assert lines[i - 1] == _const('_MEDIAMTX_EDITOR_PRESTART')
    assert out.count('ensure_overlay.py') == 1
    assert lines[lines.index('[Service]') + 1] == _const('_MEDIAMTX_EDITOR_REMOTE_ENV')
    assert out.count(_const('_MEDIAMTX_EDITOR_REMOTE_ENV')) == 1
    assert 'Environment=PORT=5080' in out and 'MEDIAMTX_API_URL=http://127.0.0.1:9898' in out


@needs_gnu_sed
def test_patch_leaves_a_current_remote_unit_as_it_is(tmp_path):
    once = _unit_fix(tmp_path, OLD_REMOTE_UNIT)
    assert _unit_fix(tmp_path, once) == once


def test_the_remote_deploy_writes_the_pre_start_and_the_flag_into_its_unit():
    src = _fn_src('_run_mediamtx_deploy_remote')
    unit = next(ln for ln in src.split('\n') if ln.lstrip().startswith('editor_svc = '))
    assert '{_prestart_line}{_mediamtx_editor_exec_line(_editor_interp)}' in unit        # pre-start right before ExecStart
    assert '{_MEDIAMTX_EDITOR_REMOTE_ENV}' in unit      # the flag the script reads
    assert 'Environment=PORT=5080' in unit
    # the script is on the host before the unit that names it, and the host's own account
    # takes the folder over afterwards (_mediamtx_remote_editor_prepare chowns it)
    assert src.index('/opt/mediamtx-webeditor/ensure_overlay.py') < src.index('editor_svc = ')
    assert src.index('editor_svc = ') < src.index('_mediamtx_remote_editor_prepare(')


def test_a_unit_without_the_script_has_no_pre_start_line():
    """A host that could not take the script must still start its editor: no dangling line."""
    src = _fn_src('_run_mediamtx_deploy_remote')
    assert re.search(r"_prestart_line = \(_MEDIAMTX_EDITOR_PRESTART \+ '\\n'\) if _ov_staged else ''", src)


# ── Patch web editor on a remote host ──────────────────────────────────────

def test_patch_no_longer_forces_loopback_on_a_remote_editor():
    src = _fn_src('mediamtx_recovery')
    # the sed that turned host='0.0.0.0' into host='127.0.0.1' on the host is gone
    assert 's/host=' not in src
    # port and API stay (they are the two the remote deploy sets too)
    assert "s/port=5000/port=5080/" in src and "s/9997/9898/g" in src


def test_patch_adds_the_pre_start_to_a_remote_unit():
    src = _fn_src('mediamtx_recovery')
    assert '_mediamtx_remote_unit_prestart_sh(_tp_unit)' in src


def test_ensure_overlay_only_skips_loopback_when_the_unit_says_remote():
    script = _const('MEDIAMTX_ENSURE_OVERLAY_SCRIPT')
    assert "os.environ.get('MEDIAMTX_EDITOR_REMOTE') != '1'" in script
    assert _const('_MEDIAMTX_EDITOR_REMOTE_ENV') == 'Environment=MEDIAMTX_EDITOR_REMOTE=1'


@pytest.mark.skipif(shutil.which('sh') is None, reason='needs sh')
def test_helper_text_is_one_safe_line_of_shell():
    ns = {'shlex': shlex,
          '_MEDIAMTX_EDITOR_PRESTART': _const('_MEDIAMTX_EDITOR_PRESTART'),
          '_MEDIAMTX_EDITOR_REMOTE_ENV': _const('_MEDIAMTX_EDITOR_REMOTE_ENV')}
    exec(compile(_fn_src('_mediamtx_remote_unit_prestart_sh'), 'app.py', 'exec'), ns)
    text = ns['_mediamtx_remote_unit_prestart_sh']('/etc/systemd/system/mediamtx-webeditor.service')
    assert '\n' not in text and text.rstrip().endswith(';')
    assert subprocess.run(['sh', '-n', '-c', text + 'true']).returncode == 0
