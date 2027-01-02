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
"""MediaMTX web editor pin v2.1.24 -> v2.1.26 (moved on to v2.1.28 in ops #2586, see the end of this note), and the editor's Python packages (ops #2199).

Editor v2.1.25 (mediamtx-installer ops #1861) makes six routes that change settings admin-only: they
answer a viewer account with a JSON 403 (the page already hides those controls). Editor v2.1.26 fixes the SRT passphrase in the
test tools and refuses a Write Queue Size MediaMTX does not accept (it made MediaMTX restart in a loop).
The same PR moves requests 2.32.5 -> 2.33.0 and urllib3 2.6.3 -> 2.8.0 in the hash lock (12 OSV advisories).

1. The pin is the v2.1.26 tag's COMMIT (never the annotated tag object).
2. PROOF OF THE FIX: each of the six routes of the pinned editor sits behind admin_api_required. The same
   check finds all six unguarded in the v2.1.24 editor (red on the old pin, green on the new one).
3. The real admin_api_required: a viewer gets a JSON 403, an admin passes, a signed-out request goes to login
   (v2.1.28: a signed-out fetch of an /api/ route gets JSON 401, a browser opening the URL still gets login).
4. The whole pinned editor (when ruamel.yaml and requests are installed): a viewer is refused on the six
   routes and changes nothing; an admin's save and delete still work; the viewer page still loads.
5. The Write Queue Size check of the pinned editor accepts the seven sizes MediaMTX accepts and refuses the rest.
6. The editor lock (ops #2214 replaced the Python 3.9 split): one unmarked line per package, requests 2.33.0 and
   urllib3 2.8.0, and the pins in app.py match the lock.

Parts 2 to 5 fetch the editor from GitHub and skip when it cannot be reached.
"""
import ast
import os
import pathlib
import re
import subprocess
import sys
import types
import urllib.error
import urllib.request

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
LOCK = (ROOT / 'requirements-mediamtx-editor.txt').read_text(encoding='utf-8')

V2_1_26_COMMIT = 'f85f07827e018b9ca0b158ea7c0eb46d360483fe'
V2_1_26_TAG_OBJECT = '95508a9888e8336a83ff47444b86845bdc57e793'
V2_1_24_COMMIT = 'f0b1c90260fd8ce9f1082d7cc8645f723069a261'   # the editor before the fix: red side of the proof

# (route text as written after @app.route(, method fragment that must be in that line or absent for GET)
ADMIN_ROUTES = (
    "'/api/recordings/settings', methods=['POST']",
    "'/api/recordings/delete/<filename>', methods=['POST']",
    "'/api/protocols/toggle', methods=['POST']",
    "'/api/public-access/toggle', methods=['POST']",
    "'/api/teststream-viewer/toggle', methods=['POST']",
    "'/api/srt-passphrase/toggle', methods=['POST']",
)


def _const(name):
    for node in TREE.body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f'{name} not found at module level in app.py')


def _version_tuple(ref):
    return tuple(int(x) for x in ref.lstrip('vV').split('.'))


_CACHE = {}


def _fetch_editor(sha):
    if sha in _CACHE:
        return _CACHE[sha]
    url = ('https://raw.githubusercontent.com/takwerx/mediamtx-installer/%s/config-editor/mediamtx_config_editor.py'
           % sha)
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            _CACHE[sha] = r.read().decode('utf-8')
    except (urllib.error.URLError, OSError) as e:
        pytest.skip('cannot reach raw.githubusercontent.com: %s' % e)
    return _CACHE[sha]


def _editor_at_pin():
    return _fetch_editor(_const('MEDIAMTX_EDITOR_SHA'))


def _decorators_of_routes(src):
    """{route text: [decorator names under it]} for the six admin routes of an editor file."""
    lines = src.splitlines()
    found = {}
    for i, line in enumerate(lines):
        if not line.startswith('@app.route('):
            continue
        text = line[len('@app.route('):].rstrip().rstrip(')')
        if text in ADMIN_ROUTES:
            decs = []
            j = i + 1
            while lines[j].startswith('@'):
                decs.append(lines[j][1:].strip())
                j += 1
            found[text] = decs
    return found


def _unguarded(src):
    """The admin routes of an editor file that are not behind admin_api_required."""
    found = _decorators_of_routes(src)
    assert set(found) == set(ADMIN_ROUTES), 'routes missing from the editor: %s' % (set(ADMIN_ROUTES) - set(found))
    return sorted(r for r, decs in found.items() if 'admin_api_required' not in decs)


# --- 1. the pin ---------------------------------------------------------------------------------

def test_editor_pin_is_v2_1_26_or_newer_and_a_commit_ops2199():
    ref = _const('MEDIAMTX_EDITOR_REF')
    assert _version_tuple(ref) >= (2, 1, 26), ref        # v2.1.25 adds the role checks, v2.1.26 is the one we pin
    assert re.fullmatch(r'[0-9a-f]{40}', _const('MEDIAMTX_EDITOR_SHA'))
    assert _const('MEDIAMTX_EDITOR_SHA') != V2_1_26_TAG_OBJECT   # raw.githubusercontent answers 404 for a tag object
    if ref == 'v2.1.26':
        assert _const('MEDIAMTX_EDITOR_SHA') == V2_1_26_COMMIT


def test_pinned_editor_has_the_v2_1_25_and_26_changes_ops2199():
    src = _editor_at_pin()
    assert 'CURRENT_VERSION = "%s"' % _const('MEDIAMTX_EDITOR_REF') in src
    assert 'def admin_api_required(' in src                  # v2.1.25: viewers refused on admin saves (ops #1861)
    assert 'def config_write_queue_size(' in src             # v2.1.26: Write Queue Size MediaMTX accepts (ops #1884)
    # kept from earlier pins: infra-TAK edits these exact texts at every console start
    assert 'def install_listen_override(' in src
    assert "app.run(host='0.0.0.0', port=5000, debug=False)" in src


# --- 2. proof of the fix: the six routes ----------------------------------------------------------

def test_all_six_admin_routes_of_the_pinned_editor_are_admin_only_ops2199():
    assert _unguarded(_editor_at_pin()) == []


def test_the_check_finds_the_unguarded_routes_in_the_old_editor_ops2199():
    """Red side: the v2.1.24 editor has all six routes on @login_required alone."""
    old = _fetch_editor(V2_1_24_COMMIT)
    assert sorted(_unguarded(old)) == sorted(ADMIN_ROUTES)


# --- 3. the real decorator -----------------------------------------------------------------------

def _decorator_app(src):
    flask = pytest.importorskip('flask')
    from functools import wraps
    # v2.1.28 (ops #2586) answers a signed-out fetch of an /api/ route with JSON 401 through two small helpers
    # and a message constant; take them from the same file so the real decorator runs as written.
    wanted = {'admin_api_required', '_wants_a_page', '_api_signed_out', 'SIGNED_OUT_MESSAGE'}
    body = []
    for n in ast.parse(src).body:
        if isinstance(n, ast.FunctionDef) and n.name in wanted:
            body.append(n)
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', None) in wanted for t in n.targets):
            body.append(n)
    assert {getattr(n, 'name', None) or n.targets[0].id for n in body} == wanted
    ns = {'wraps': wraps, 'session': flask.session, 'redirect': flask.redirect, 'url_for': flask.url_for,
          'jsonify': flask.jsonify, 'request': flask.request}
    exec(compile(ast.Module(body=body, type_ignores=[]), 'mediamtx_config_editor.py', 'exec'), ns)
    app = flask.Flask('t')
    app.secret_key = 'test'

    @app.route('/login')
    def login():
        return 'login'

    @app.route('/save', methods=['POST'])
    @app.route('/api/save', methods=['POST', 'GET'])
    @ns['admin_api_required']
    def save():
        return flask.jsonify({'success': True})
    return app


def _client(app, role):
    c = app.test_client()
    if role:
        with c.session_transaction() as s:
            s['logged_in'] = True
            s['role'] = role
    return c


def test_admin_api_required_refuses_a_viewer_with_json_403_ops2199():
    app = _decorator_app(_editor_at_pin())
    r = _client(app, 'viewer').post('/save')
    assert r.status_code == 403
    assert r.get_json() == {'success': False, 'error': 'Admin privileges required'}
    c = app.test_client()                                   # signed in, no role at all
    with c.session_transaction() as s:
        s['logged_in'] = True
    assert c.post('/save').status_code == 403


def test_admin_api_required_lets_an_admin_through_and_sends_signed_out_to_login_ops2199():
    app = _decorator_app(_editor_at_pin())
    r = _client(app, 'admin').post('/save')
    assert r.status_code == 200 and r.get_json() == {'success': True}
    r = _client(app, None).post('/save')                    # not an /api/ path: still the login page
    assert r.status_code == 302 and '/login' in r.headers['Location']
    # v2.1.28 (ops #2586): the page's fetch of an /api/ route gets JSON it can show, a browser opening the URL
    # still gets the login page.
    r = _client(app, None).post('/api/save')
    assert r.status_code == 401 and r.get_json()['success'] is False and 'sign-in' in r.get_json()['error']
    r = _client(app, None).get('/api/save', headers={'Accept': 'text/html'})
    assert r.status_code == 302 and '/login' in r.headers['Location']


# --- 4. the whole pinned editor ------------------------------------------------------------------

CONFIG = """logLevel: info
rtsp: yes
hls: yes
rtmp: yes
srt: yes
webrtc: no
pathDefaults:
  record: no
paths:
  all_others:
"""

# (url, JSON body): the body a real admin click sends
ROUTE_CALLS = (
    ('/api/recordings/settings', {'enabled': True, 'retention': '72h'}),
    ('/api/recordings/delete/clip1.ts', None),
    ('/api/protocols/toggle', {'protocol': 'rtsp', 'enabled': False}),
    ('/api/public-access/toggle', None),
    ('/api/teststream-viewer/toggle', None),
    ('/api/srt-passphrase/toggle', {'enabled': True}),
)


@pytest.fixture
def editor(tmp_path, monkeypatch):
    for mod in ('flask', 'ruamel.yaml', 'requests', 'psutil'):
        pytest.importorskip(mod)
    sandbox = str(tmp_path)
    src = _editor_at_pin().replace('/usr/local/', sandbox + '/usr/local/').replace('/opt/', sandbox + '/opt/')
    os.makedirs(sandbox + '/usr/local/etc', exist_ok=True)
    os.makedirs(sandbox + '/opt/mediamtx-webeditor', exist_ok=True)
    mod = types.ModuleType('mediamtx_editor_under_test_ops2199')
    mod.__file__ = 'mediamtx_config_editor.py'
    monkeypatch.setitem(sys.modules, mod.__name__, mod)
    exec(compile(src, 'mediamtx_config_editor.py', 'exec'), mod.__dict__)
    mod.app.config['TESTING'] = True
    pathlib.Path(mod.CONFIG_FILE).write_text(CONFIG)
    os.makedirs(mod.RECORDINGS_DIR, exist_ok=True)
    rec = pathlib.Path(mod.RECORDINGS_DIR) / 'clip1.ts'
    rec.write_bytes(b'video')
    ran = []
    done = subprocess.CompletedProcess([], 0, stdout='', stderr='')
    monkeypatch.setattr(mod, 'mtx_restart_checked', lambda *a, **k: None)
    for name in ('run', 'check_output', 'check_call', 'call'):
        monkeypatch.setattr(subprocess, name, lambda *a, **k: ran.append(a) or done)
    monkeypatch.setattr(os, 'system', lambda *a: ran.append(a) or 0)
    return mod, rec, ran


def _call(mod, role, url, body):
    c = mod.app.test_client()
    if role:
        with c.session_transaction() as s:
            s['logged_in'] = True
            s['role'] = role
            s['username'] = role + '-user'
    return c.post(url, json=body) if body is not None else c.post(url)


def test_viewer_is_refused_on_each_route_and_changes_nothing_ops2199(editor):
    mod, rec, ran = editor
    for url, body in ROUTE_CALLS:
        r = _call(mod, 'viewer', url, body)
        assert r.status_code == 403, url
        assert r.get_json() == {'success': False, 'error': 'Admin privileges required'}, url
    assert pathlib.Path(mod.CONFIG_FILE).read_text() == CONFIG
    assert rec.exists(), 'a viewer deleted a recording'
    assert ran == [], 'a viewer made the editor run a command'


def test_admin_save_and_delete_still_work_ops2199(editor):
    mod, rec, ran = editor
    r = _call(mod, 'admin', '/api/recordings/settings', {'enabled': True, 'retention': '72h'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert 'record: yes' in pathlib.Path(mod.CONFIG_FILE).read_text()
    r = _call(mod, 'admin', '/api/protocols/toggle', {'protocol': 'rtsp', 'enabled': False})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert 'rtsp: no' in pathlib.Path(mod.CONFIG_FILE).read_text()
    assert _call(mod, 'admin', '/api/recordings/delete/clip1.ts', None).status_code == 200
    assert not rec.exists()


def test_signed_out_goes_to_login_and_the_viewer_page_still_loads_ops2199(editor):
    mod, rec, ran = editor
    for url, body in ROUTE_CALLS:
        r = _call(mod, None, url, body)
        # v2.1.28 (ops #2586): the page's fetch gets JSON 401 with a sentence it can show, never the login page
        assert r.status_code == 401, url
        assert r.get_json()['success'] is False and 'sign-in' in r.get_json()['error'], url
    c = mod.app.test_client()
    with c.session_transaction() as s:
        s['logged_in'] = True
        s['role'] = 'viewer'
        s['username'] = 'viewer-user'
    r = c.get('/')
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    for marker in ('id="public-access-toggle"', 'id="teststream-viewer-toggle"', 'onclick="saveRecordingSettings()"'):
        assert marker not in html, marker


# --- 5. Write Queue Size (v2.1.26) -----------------------------------------------------------------

def _wq_namespace():
    src = _editor_at_pin()
    keep = []
    for node in ast.parse(src).body:
        if isinstance(node, ast.FunctionDef) and node.name == 'config_write_queue_size':
            keep.append(node)
        elif isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == 'WRITE_QUEUE_SIZES' for t in node.targets):
            keep.append(node)
        elif isinstance(node, ast.ClassDef) and node.name == 'SettingRefused':   # v2.1.28 raises this (a ValueError)
            keep.append(node)
    ns = {}
    exec(compile(ast.Module(body=keep, type_ignores=[]), 'mediamtx_config_editor.py', 'exec'), ns)
    return ns


@pytest.mark.parametrize('good', ['64', '128', '256', '512', '1024', '2048', '4096', 512, ' 1024 '])
def test_write_queue_size_accepts_what_mediamtx_accepts_ops2199(good):
    assert _wq_namespace()['config_write_queue_size'](good) == str(good).strip()


@pytest.mark.parametrize('bad', ['640', '576', '100', '63', '0', '8192', '-512', '512.0', '0512', 'abc', '', ' ', None,
                                 '512\nrunOnInit: x'])
def test_write_queue_size_refuses_what_makes_mediamtx_loop_ops2199(bad):
    with pytest.raises(ValueError):
        _wq_namespace()['config_write_queue_size'](bad)


# --- 6. the editor lock ----------------------------------------------------------------------------

def _lock_lines(name):
    """[(version, marker or '')] for every entry of one package in the lock."""
    return [(m.group(1), (m.group(2) or '').strip())
            for m in re.finditer(r"^%s==([\w.]+)(?: ; ([^\\\n]+?))? \\$" % re.escape(name), LOCK, re.M)]


def urllib3_lock_ok(lock_text):
    """ops #2211: urllib3 sits in the lock only as a transitive pin, so Dependabot moves it (2.8.0 -> 2.8.1, PR 1159)
    and app.py has no pin to move with it. The lock must hold ONE unmarked urllib3 line on the 2.8 line (2.8.0 is
    the first release that closes the advisories ops #2199 lists; a major or minor jump gets its own issue and test).
    Returns True when the lock text holds exactly that."""
    lines = [(m.group(1), (m.group(2) or '').strip())
             for m in re.finditer(r"^urllib3==([\w.]+)(?: ; ([^\\\n]+?))? \\$", lock_text, re.M)]
    return len(lines) == 1 and lines[0][1] == '' and re.fullmatch(r'2\.8\.\d+', lines[0][0]) is not None


def test_lock_has_one_line_per_package_no_python_3_9_split_ops2214():
    """ops #2214: the editor runs on Python 3.10+ on every OS (python3.12 on Rocky/RHEL 9), so ONE lock serves
    all of them: requests 2.33.0 and urllib3 2.8.x, no Python marker, no 3.9 line (the scanner listed those).
    ops #2211: urllib3 may move by a patch bump (Dependabot) without a test edit; requests moves by hand with app.py."""
    assert dict((m, v) for v, m in _lock_lines('requests')) == {'': '2.33.0'}
    assert urllib3_lock_ok(LOCK)
    assert 'python_full_version' not in LOCK and '2.32.5' not in LOCK and '2.6.3' not in LOCK


@pytest.mark.parametrize('lock,ok', [
    ('urllib3==2.8.0 \\\n    --hash=sha256:aa\n', True),                      # the old pin
    ('urllib3==2.8.1 \\\n    --hash=sha256:aa\n', True),                      # Dependabot's patch bump (PR 1159)
    ('urllib3==2.8.12 \\\n    --hash=sha256:aa\n', True),                     # two-digit patch
    ('requests==2.33.0 \\\n    --hash=sha256:aa\n', False),                   # missing
    ('', False),                                                              # empty
    ('urllib3==2.7.9 \\\n    --hash=sha256:aa\n', False),                     # downgrade below the advisories fix
    ('urllib3==2.6.3 \\\n    --hash=sha256:aa\n', False),                     # the pin ops #2199 replaced
    ('urllib3==2.9.0 \\\n    --hash=sha256:aa\n', False),                     # a minor jump needs its own test
    ('urllib3==3.0.0 \\\n    --hash=sha256:aa\n', False),                     # a major jump needs its own test
    ('urllib3==2.8.1 ; python_full_version < "3.10" \\\n    --hash=sha256:aa\n', False),   # a Python marker
    ('urllib3==2.8.0 \\\n    --hash=sha256:aa\nurllib3==2.8.1 \\\n    --hash=sha256:bb\n', False),  # two lines
])
def test_urllib3_lock_check_takes_a_patch_bump_and_nothing_else_ops2211(lock, ok):
    assert urllib3_lock_ok(lock) is ok


def test_app_pins_match_the_lock_ops2199():
    pkgs = _const('_MEDIAMTX_EDITOR_PY_PKGS')
    assert 'requests==2.33.0' in pkgs                       # 12 advisories: requests 2.32.5 -> 2.33.0, urllib3 -> 2.8.0
    assert 'PY39_PINS' not in APP                           # ops #2214: no Python 3.9 split any more
    for p in pkgs:
        name, ver = p.split('==')
        assert (ver, '') in _lock_lines(name.replace('.', '-').lower() if name == 'ruamel.yaml' else name.lower()), p


def test_relock_script_has_no_python_3_9_split_ops2214():
    text = (ROOT / 'tools' / 'relock-mediamtx-editor-requirements.sh').read_text()
    assert 'PY39' not in text and '--python-version 3.10' in text
