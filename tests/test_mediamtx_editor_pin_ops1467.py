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
"""MediaMTX web editor pin v2.1.17 -> v2.1.22 (ops #1467); the pin is v2.1.24 since ops #1866.

v2.1.22 is the first editor release that T&E (mediamtx-installer ops #1429) passed as one unit
after v2.1.17. Moving the console's pin brings these to every console box:
  - viewer limits and the 24 hour cap of old share links (editor v2.1.21; the console's own
    overlay already has the same cap since 10.4.9, and both share one marker file);
  - the settings file for editor address and port (editor v2.1.22, mediamtx-installer ops #1501).
    The console's start-up patch must still turn the editor's listen call into 127.0.0.1 and
    port 5080, and the editor must come up with every infra-TAK patch applied.

1. The pin is the v2.1.22 tag's COMMIT (never the annotated tag object).
2. The editor at that commit is v2.1.22 and has what this release is pulled in for.
3. The console's real start-up script (ensure_overlay.py), run on the real pinned editor: loopback
   bind, port 5080, API port 9898, all five share endpoints stamped once, a second run changes
   nothing, and the file is still valid Python.
4. The editor's share-link cap marker is the same file as the overlay's (so the cap runs once).

Parts 2 to 4 fetch the editor from GitHub and skip when it cannot be reached.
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

V2_1_22_COMMIT = '45b80931a27c56d7a1dd157987f468b746beda45'
V2_1_22_TAG_OBJECT = '1592cd8022281433f1ffa967c79a31c8502913b1'
ENDPOINTS = ('shared_stream_page_core', 'shared_hls_proxy_core', 'api_share_links_list_core',
             'api_share_links_generate_core', 'api_share_links_revoke_core')


def _const(name):
    for node in TREE.body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f'{name} not found at module level in app.py')


def _editor_at_pin():
    url = ('https://raw.githubusercontent.com/takwerx/mediamtx-installer/%s/config-editor/mediamtx_config_editor.py'
           % _const('MEDIAMTX_EDITOR_SHA'))
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            return r.read().decode('utf-8')
    except (urllib.error.URLError, OSError) as e:
        pytest.skip('cannot reach raw.githubusercontent.com: %s' % e)


def _version_tuple(ref):
    return tuple(int(x) for x in ref.lstrip('vV').split('.'))


def test_editor_pin_is_v2_1_22_or_newer_and_a_commit_ops1467():
    # The pin moved on to v2.1.24 in ops #1866 (tests/test_mediamtx_editor_pin_ops1866.py); what
    # v2.1.22 brought stays in every newer editor, so these checks hold for any pin from v2.1.22 up.
    ref = _const('MEDIAMTX_EDITOR_REF')
    assert _version_tuple(ref) >= (2, 1, 22), ref
    assert re.fullmatch(r'[0-9a-f]{40}', _const('MEDIAMTX_EDITOR_SHA'))
    assert _const('MEDIAMTX_EDITOR_SHA') != V2_1_22_TAG_OBJECT   # raw.githubusercontent answers 404 for a tag object
    if ref == 'v2.1.22':
        assert _const('MEDIAMTX_EDITOR_SHA') == V2_1_22_COMMIT


def test_pin_is_not_older_than_the_viewer_limits_ops1467():
    # v2.1.21 brought the share-link viewer limits and the 24 hour cap. A pin below it hands a
    # new box an editor that makes share links which never end.
    assert _version_tuple(_const('MEDIAMTX_EDITOR_REF')) >= (2, 1, 21)


def test_pinned_editor_has_the_v2_1_22_features_ops1467():
    src = _editor_at_pin()
    assert 'CURRENT_VERSION = "%s"' % _const('MEDIAMTX_EDITOR_REF') in src
    # kept from v2.1.17 (ops #900/#940): the share-link player start fix
    assert 'def hls_live_sync_count():' in src
    # v2.1.21: links carry limits_version and the editor runs the 24 hour cap of old links
    assert 'SHARE_LINKS_LIMITS_VERSION' in src and "'limits_version': SHARE_LINKS_LIMITS_VERSION" in src
    assert 'share_links_capped.json' in src
    # v2.1.22 (ops #1501): the listen call keeps its fixed text, because infra-TAK edits that text
    assert 'def install_listen_override(' in src
    assert "app.run(host='0.0.0.0', port=5000, debug=False)" in src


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


def test_start_up_patch_on_the_real_pinned_editor_ops1467(tmp_path):
    src = _editor_at_pin()
    editor = tmp_path / 'mediamtx_config_editor.py'
    editor.write_text(src, encoding='utf-8')
    (tmp_path / 'mediamtx_ldap_overlay.py').write_text((ROOT / 'mediamtx_ldap_overlay.py').read_text(encoding='utf-8'),
                                                      encoding='utf-8')
    script = _ensure_overlay_script(tmp_path)

    _run_ensure(script)
    once = editor.read_text(encoding='utf-8')

    # local editor: loopback and port 5080, the API on 9898, none of the upstream defaults left
    assert "app.run(host='127.0.0.1', port=int(os.environ.get(\"PORT\", 5080)), debug=False)" in once
    assert "app.run(host='0.0.0.0', port=5000" not in once
    assert '9997' not in once and 'localhost:9898/v3/paths/list' in once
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


def test_start_up_patch_keeps_a_remote_editors_address_ops1467(tmp_path):
    # ops #1504: on a remote MediaMTX host the console reaches the editor over the network.
    src = _editor_at_pin()
    editor = tmp_path / 'mediamtx_config_editor.py'
    editor.write_text(src, encoding='utf-8')
    script = _ensure_overlay_script(tmp_path)
    _run_ensure(script, remote=True)
    out = editor.read_text(encoding='utf-8')
    assert "host='0.0.0.0'" in out and "host='127.0.0.1'" not in out
    assert '9997' not in out
    ast.parse(out)


def test_editor_and_overlay_share_one_cap_marker_file_ops1467():
    # Both run the "give old never-ending links 24 hours" step once. They only do it once between
    # them if they name the same marker file; otherwise a link an admin made on purpose after the
    # first run would be capped by the second.
    src = _editor_at_pin()
    editor_marker = re.search(r"^SHARE_LINKS_CAP_MARKER_FILE\s*=\s*'([^']+)'", src, re.M)
    editor_links = re.search(r"^SHARE_LINKS_FILE\s*=\s*'([^']+)'", src, re.M)
    assert editor_marker and editor_links
    overlay = (ROOT / 'mediamtx_ldap_overlay.py').read_text(encoding='utf-8')
    assert re.search(r"^SHARE_LINKS_CAP_MARKER_FILE\s*=\s*os\.path\.join\(os\.path\.dirname\(os\.path\.abspath\(__file__\)\), "
                     r"'share_links_capped\.json'\)", overlay, re.M)
    # the overlay file sits next to the editor file in /opt/mediamtx-webeditor
    assert editor_marker.group(1) == '/opt/mediamtx-webeditor/share_links_capped.json'
    assert editor_links.group(1) == '/opt/mediamtx-webeditor/share_links.json'
