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
"""MediaMTX web editor pin v2.1.22 -> v2.1.24 (ops #1866).

infra-TAK ships MediaMTX 1.22.1. From 1.22.0 MediaMTX deprecates the `readers` list on a path and
sends `readerCount`. The pinned editor v2.1.22 counted viewers from the old list, so a box could show
wrong viewer numbers. v2.1.24 (mediamtx-installer ops #1648, #1601; T&E ops #1697) fixes that, starts
quietly after a Rollback and warns about path settings that MediaMTX 1.22 refuses.

1. The pin is the v2.1.24 tag's COMMIT (never the annotated tag object).
2. The editor at that commit is v2.1.24 and has the three changes this pin is for.
3. The viewer count code of the real pinned editor gives the right number for a MediaMTX 1.22 answer
   (readerCount), a 1.21 answer (a readers list) and an old numeric answer. The v2.1.22 editor fails this.
4. The config warnings of the real pinned editor name an RTSP:// redirect and a password in a
   sourceRedirect or fallback, and stay quiet for a clean config.
5. The console's real start-up script (ensure_overlay.py), run on the real pinned editor: loopback bind,
   port 5080, API port 9898 everywhere (including the new readers call), share endpoints stamped once,
   a second run changes nothing, valid Python. A remote editor keeps its address (ops #1504).
6. "Patch web editor" with this pin: an editor on v2.1.22 or older is refreshed, one on a newer version
   (the operator used the editor's own Update) is left alone (ops #1341).

Parts 2 to 5 fetch the editor from GitHub and skip when it cannot be reached.
"""
import ast
import os
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

V2_1_24_COMMIT = 'f0b1c90260fd8ce9f1082d7cc8645f723069a261'
V2_1_24_TAG_OBJECT = '1a61c58a57b5ca770c0dbdaeaac56d2f1a9a48b4'
V2_1_22_COMMIT = '45b80931a27c56d7a1dd157987f468b746beda45'
ENDPOINTS = ('shared_stream_page_core', 'shared_hls_proxy_core', 'api_share_links_list_core',
             'api_share_links_generate_core', 'api_share_links_revoke_core')


def _const(name):
    for node in TREE.body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f'{name} not found at module level in app.py')


_EDITOR_CACHE = {}


def _editor_at_pin():
    sha = _const('MEDIAMTX_EDITOR_SHA')
    if sha in _EDITOR_CACHE:
        return _EDITOR_CACHE[sha]
    url = ('https://raw.githubusercontent.com/takwerx/mediamtx-installer/%s/config-editor/mediamtx_config_editor.py'
           % sha)
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            _EDITOR_CACHE[sha] = r.read().decode('utf-8')
    except (urllib.error.URLError, OSError) as e:
        pytest.skip('cannot reach raw.githubusercontent.com: %s' % e)
    return _EDITOR_CACHE[sha]


def _editor_namespace(src, names):
    """Run only the named top-level functions and constants of the real editor file (no Flask, no server)."""
    tree = ast.parse(src)
    keep = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            keep.append(node)
        elif isinstance(node, ast.Assign) and any(getattr(t, 'id', None) in names for t in node.targets):
            keep.append(node)
    found = {n.name for n in keep if isinstance(n, ast.FunctionDef)} | {
        t.id for n in keep if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    missing = set(names) - found
    assert not missing, 'the pinned editor has no %s' % ', '.join(sorted(missing))
    ns = {}
    exec(compile(ast.Module(body=keep, type_ignores=[]), 'mediamtx_config_editor.py', 'exec'), ns)
    return ns


# --- 1. the pin ---------------------------------------------------------------------------------

def _version_tuple(ref):
    return tuple(int(x) for x in ref.lstrip('vV').split('.'))


def test_editor_pin_is_v2_1_24_or_newer_and_a_commit_ops1866():
    # The pin moved on to v2.1.26 in ops #2199 (tests/test_mediamtx_editor_pin_ops2199.py); what v2.1.24
    # brought stays in every newer editor, so these checks hold for any pin from v2.1.24 up.
    ref = _const('MEDIAMTX_EDITOR_REF')
    assert _version_tuple(ref) >= (2, 1, 24), ref
    assert re.fullmatch(r'[0-9a-f]{40}', _const('MEDIAMTX_EDITOR_SHA'))
    assert _const('MEDIAMTX_EDITOR_SHA') != V2_1_24_TAG_OBJECT   # raw.githubusercontent answers 404 for a tag object
    if ref == 'v2.1.24':
        assert _const('MEDIAMTX_EDITOR_SHA') == V2_1_24_COMMIT


# --- 2. what the pinned editor has ---------------------------------------------------------------

def test_pinned_editor_has_the_v2_1_24_changes_pulled_in_ops1866():
    src = _editor_at_pin()
    assert 'CURRENT_VERSION = "%s"' % _const('MEDIAMTX_EDITOR_REF') in src
    assert 'def path_reader_count(' in src                  # viewer counts follow MediaMTX 1.22 (ops #1648)
    assert 'def mediamtx_122_config_warnings(' in src       # warnings for settings 1.22 refuses
    assert 'def venv_refresh_for_rollback(' in src          # quiet start after a Rollback (ops #1601)
    assert "'charset-normalizer': '3.5.3'" in src
    # kept from v2.1.22 (ops #1501): the listen call keeps its fixed text, because infra-TAK edits that text
    assert 'def install_listen_override(' in src
    assert "app.run(host='0.0.0.0', port=5000, debug=False)" in src


# --- 3. viewer counts ----------------------------------------------------------------------------

def test_viewer_count_follows_mediamtx_1_22_and_1_21_ops1866():
    ns = _editor_namespace(_editor_at_pin(), ('path_reader_count', 'READER_TYPE_NAMES', 'reader_type_name'))
    count = ns['path_reader_count']
    # MediaMTX 1.22.1 (what infra-TAK ships): readerCount, the readers list is gone or deprecated
    assert count({'name': 'cam1', 'readerCount': 3}) == 3
    assert count({'name': 'cam1', 'readerCount': 0, 'readers': [{'type': 'hlsMuxer'}]}) == 0   # the new field wins
    assert count({'name': 'cam1', 'readerCount': 2, 'readers': [{'type': 'a'}, {'type': 'b'}, {'type': 'c'}]}) == 2
    # MediaMTX 1.21.x: only the readers list
    assert count({'name': 'cam1', 'readers': [{'type': 'hlsMuxer'}, {'type': 'rtspSession'}]}) == 2
    assert count({'name': 'cam1', 'readers': []}) == 0
    # an older answer with a plain number, and answers that carry neither
    assert count({'name': 'cam1', 'readers': 4}) == 4
    assert count({'name': 'cam1'}) == 0
    assert count(None) == 0 and count({'readerCount': True}) == 0
    # viewer types: the 1.22 names and the 1.21 names
    name = ns['reader_type_name']
    assert name('hlsSession') == 'HLS' and name('hlsMuxer') == 'HLS'
    assert name('rtspsSession') == 'RTSPS' and name('webRTCSession') == 'WebRTC'
    assert name('somethingNew') == 'SOMETHINGNEW' and name(None) == 'UNKNOWN'


# --- 4. config warnings --------------------------------------------------------------------------

def test_config_warnings_name_what_mediamtx_1_22_refuses_ops1866():
    ns = _editor_namespace(_editor_at_pin(), ('mediamtx_122_config_warnings',))
    warn = ns['mediamtx_122_config_warnings']
    assert warn({'paths': {'cam': {'sourceRedirect': 'rtsp://10.0.0.5:8554/cam'},
                           'cam2': {'fallback': '/other'}}, 'pathDefaults': {}}) == []
    upper = warn({'paths': {'cam': {'sourceRedirect': 'RTSP://10.0.0.5:8554/cam'}}})
    assert len(upper) == 1 and 'cam' in upper[0] and 'upper case' in upper[0]
    password = warn({'paths': {'cam': {'fallback': 'rtsp://user:secret@10.0.0.5/cam'}}})
    assert len(password) == 1 and 'user name or password' in password[0]
    assert 'secret' not in password[0]                       # the warning never repeats the password
    both = warn({'pathDefaults': {'sourceRedirect': 'RTSP://u:p@host/x'}})
    assert len(both) == 2
    assert warn(None) == [] and warn({'paths': 'broken'}) == []   # never raises


# --- 5. the console's start-up patch on the real pinned editor ----------------------------------

def _ensure_overlay_script(dest_dir):
    """The console's real ensure_overlay.py (MEDIAMTX_ENSURE_OVERLAY_SCRIPT), pointed at a scratch folder."""
    script = _const('MEDIAMTX_ENSURE_OVERLAY_SCRIPT')
    assert '/opt/mediamtx-webeditor' in script
    path = pathlib.Path(dest_dir) / 'ensure_overlay.py'
    path.write_text(script.replace('/opt/mediamtx-webeditor', str(dest_dir)), encoding='utf-8')
    return path


def _run_ensure(path, remote=False):
    env = {k: v for k, v in os.environ.items() if k not in ('PORT', 'LDAP_ENABLED', 'MEDIAMTX_EDITOR_REMOTE')}
    if remote:
        env['MEDIAMTX_EDITOR_REMOTE'] = '1'
    r = subprocess.run([sys.executable, '-I', str(path)], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr   # the pre-start script must never fail the editor start


def test_start_up_patch_on_the_real_pinned_editor_ops1866(tmp_path):
    src = _editor_at_pin()
    editor = tmp_path / 'mediamtx_config_editor.py'
    editor.write_text(src, encoding='utf-8')
    (tmp_path / 'mediamtx_ldap_overlay.py').write_text((ROOT / 'mediamtx_ldap_overlay.py').read_text(encoding='utf-8'),
                                                      encoding='utf-8')
    script = _ensure_overlay_script(tmp_path)

    _run_ensure(script)
    once = editor.read_text(encoding='utf-8')

    # local editor: loopback and port 5080, none of the upstream defaults left
    assert "app.run(host='127.0.0.1', port=int(os.environ.get(\"PORT\", 5080)), debug=False)" in once
    assert "app.run(host='0.0.0.0', port=5000" not in once
    # the API is on 9898 in every call, including the new readers call (it goes through _mtx_api_get)
    assert '9997' not in once and 'localhost:9898/v3/paths/list' in once
    assert "requests.get('http://localhost:9898' + path" in once
    assert "_mtx_api_get('/v3/paths/readers/list?path='" in once
    # the overlay hook and the no-cache hook are in
    assert '# --- infra-TAK LDAP overlay ---' in once and '# --- infra-TAK no-cache ---' in once
    # each share endpoint is stamped exactly once, and nothing else is
    for ep in ENDPOINTS:
        assert once.count("endpoint='" + ep + "'") == 1, ep
    assert len(re.findall(r"endpoint='[a-z_]+_core'", once)) == len(ENDPOINTS)
    # still valid Python (an editor that does not compile is a crash loop)
    ast.parse(once)

    # a second start changes nothing
    _run_ensure(script)
    assert editor.read_text(encoding='utf-8') == once


def test_start_up_patch_keeps_a_remote_editors_address_ops1866(tmp_path):
    src = _editor_at_pin()
    editor = tmp_path / 'mediamtx_config_editor.py'
    editor.write_text(src, encoding='utf-8')
    script = _ensure_overlay_script(tmp_path)
    _run_ensure(script, remote=True)
    out = editor.read_text(encoding='utf-8')
    assert "host='0.0.0.0'" in out and "host='127.0.0.1'" not in out
    assert '9997' not in out
    ast.parse(out)


# --- 6. Patch web editor with this pin ------------------------------------------------------------

def _pin_fns():
    wanted = {'_mediamtx_version_tuple', '_mediamtx_editor_newer_than_pin'}
    body = [n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name in wanted]
    assert {n.name for n in body} == wanted
    ns = {'re': re, 'MEDIAMTX_EDITOR_REF': _const('MEDIAMTX_EDITOR_REF')}
    exec(compile(ast.Module(body=body, type_ignores=[]), 'app.py', 'exec'), ns)
    return ns['_mediamtx_editor_newer_than_pin']


@pytest.mark.parametrize('installed,newer', [
    ('v2.1.17', False),        # a box from before the 10.4.13 pin: Patch moves it up to the pin
    ('v2.1.22', False),        # the previous pin: Patch moves it up to the pin
    ('v2.1.23', False),
    ('v2.1.24', False),        # the pin before ops #2199: Patch moves it up to the pin
    ('v2.1.25', False),        # an editor between the old pin and the new one: Patch moves it up to the pin
    ('v2.1.26', False),        # the pin before ops #2586: Patch moves it up to the pin
    ('v2.1.27', False),        # the pin before v2.1.28 (ops #2586): Patch moves it up to the pin
    ('v2.1.28', False),        # at the pin: not newer
    ('v2.1.29', True),         # the operator used the editor's own Update: Patch leaves it alone
    ('v2.2.0', True),
    ('v2.1.29-dev', True),
    ('v2.1.28-dev', False),
    ('v2.1.26-dev', False),
    ('main', False), ('', False), ('unknown', False),   # unreadable: Patch refreshes as it always did
])
def test_patch_web_editor_keeps_a_newer_editor_and_moves_an_older_one_ops1866(installed, newer):
    assert _pin_fns()(installed) is newer
