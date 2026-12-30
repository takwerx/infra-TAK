# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Ryan Fridlich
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
"""The MeshRelay pin and the /setup Caddy exception (ops #2484).

MeshRelay v4.19.0 added setup invites: an admin makes a one-use phone setup link, and the phone
user opens /setup on the dashboard host with no session. This file tests the text the module
writes for that: the exception is there only with Authentik and only for v4.19.0 or later (older
installs get today's block, byte for byte); it names exactly /setup and /setup/*, GET and HEAD
only; it sits after the header strip and before forward_auth; /guest, /guest/* and /ws/guest
stay closed; and Update and Rollback write the Caddyfile again. That Caddy parses the block,
and what the live server answers to each path, are box tests.
"""

import importlib.util
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


D = _load('test_meshrelay_directory_shared_setup', 'tests/test_meshrelay_directory.py')
M = D.M

STRIP = 'request_header -X-Authentik-*'
AK = '127.0.0.1:9090'
FA = ['        request_header -X-Authentik-Meta-App',
      f'        forward_auth {AK} {{',
      '            uri /outpost.goauthentik.io/auth/caddy',
      '            copy_headers X-Authentik-Meta-App',
      '            header_up X-Forwarded-Host {http.request.hostport}',
      '            header_up X-Forwarded-Proto {http.request.scheme}',
      '        }',
      '        @ak_other_app not header X-Authentik-Meta-App meshrelay',
      '        respond @ak_other_app "Sign-in was checked for another application." 403',
      '        request_header -X-Authentik-Meta-App']
WEB = f'reverse_proxy 127.0.0.1:{M.WEB_PORT}'

TODAY = '\n'.join([
    '# MeshRelay PTT server dashboard (ops #973)',
    'mr.example.test {',
    '    route {',
    f'        {STRIP}',
    '        RESCUE',
    f'        reverse_proxy /outpost.goauthentik.io/* {AK}',
] + FA + [
    f'        {WEB}',
    '    }',
    '}',
    '',
])


def _site(authentik=True, enroll=False, setup=False, **kw):
    lines = []
    args = (lines, 'mr.example.test', authentik, AK, STRIP, lambda url: lines.append('        RESCUE'),
            'https://mr.example.test/', FA)
    if 'no_kwarg' in kw:
        M.append_caddy_vhost(*args)
    else:
        M.append_caddy_vhost(*args, enroll=enroll, setup=setup)
    return lines


def _defs(text):
    return dict(re.findall(r'^\s+(@\S+) \{\n((?:\s+[a-z_]+ [^\n]*\n)+)\s+\}', text, re.M))


# ── the pin ─────────────────────────────────────────────────────────────────────────────────────

def test_the_pin_is_v4_25_0_with_all_three_hashes_filled():
    assert M.RELEASE['tag'] == 'v4.25.0'
    assert M.pin_problem(arch='amd64') == '' and M.pin_problem(arch='arm64') == ''


# ── the version gate ────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('tag,expected', [
    ('v4.15.0', False), ('v4.15.1', False), ('v4.16.0', False), ('v4.18.9', False),
    ('v4.19.0', True), ('v4.20.0', True), ('v4.21.3', True), ('v5.0.0', True),
    ('', False), (None, False), ('main', False), ('latest', False), ('garbage', False),
])
def test_setup_page_ok_boundaries(tag, expected):
    assert M.SETUP_MIN_VERSION == 'v4.19.0'
    assert M.setup_page_ok({}, tag) is expected


def test_the_pin_has_the_page():
    assert M.setup_page_ok({}, M.RELEASE['tag'])


# ── where the exception is written ──────────────────────────────────────────────────────────────

def test_older_installs_keep_todays_block_byte_for_byte():
    assert '\n'.join(_site()) == TODAY
    assert '\n'.join(_site(no_kwarg=True)) == TODAY
    assert '\n'.join(_site(enroll=False, setup=False)) == TODAY


def test_the_enroll_block_is_unchanged_when_setup_is_off():
    with_enroll = '\n'.join(_site(enroll=True))
    assert M.SETUP_MATCHER not in with_enroll and '/setup' not in with_enroll


def test_without_authentik_the_site_stays_a_503_even_for_a_new_version():
    for setup in (False, True):
        text = '\n'.join(_site(authentik=False, setup=setup))
        assert ' 503' in text and 'reverse_proxy' not in text and 'setup' not in text


def test_the_matcher_names_exactly_setup_and_setup_star_get_and_head_only():
    text = '\n'.join(_site(setup=True))
    defs = _defs(text)
    assert set(defs) == {M.SETUP_MATCHER}
    assert [ln.strip() for ln in defs[M.SETUP_MATCHER].splitlines()] == [
        'method GET HEAD', 'path /setup /setup/*']
    assert M.SETUP_PATHS == ('/setup', '/setup/*')
    assert text.count(f'handle {M.SETUP_MATCHER} {{') == 1
    # a POST, a PUT or a DELETE is not matched: no method other than GET and HEAD is named
    assert not re.search(r'method .*(POST|PUT|DELETE|PATCH|OPTIONS)', text)


def test_the_exception_comes_after_the_header_strip_and_before_forward_auth():
    lines = [ln.strip() for ln in _site(setup=True)]
    strip, start = lines.index(STRIP), lines.index(f'{M.SETUP_MATCHER} {{')
    handle, fa = lines.index(f'handle {M.SETUP_MATCHER} {{'), lines.index(f'forward_auth {AK} {{')
    assert strip < start < handle < fa
    assert lines[lines.index('route {') + 1] == STRIP
    assert lines[handle + 1] == WEB and lines[handle + 2] == '}'


def test_with_the_enroll_page_too_both_exceptions_sit_before_forward_auth():
    lines = [ln.strip() for ln in _site(enroll=True, setup=True)]
    fa = next(i for i, ln in enumerate(lines) if ln.startswith('forward_auth '))
    before = lines[lines.index('route {') + 1:fa]
    handles = [ln for ln in before if ln.startswith('handle ')]
    assert handles == [f'handle {M.ENROLL_MATCHER} {{', f'handle {M.ENROLL_ASSETS_MATCHER} {{',
                       f'handle {M.OIDC_CALLBACK_MATCHER} {{', f'handle {M.SETUP_MATCHER} {{']


def test_nothing_else_in_the_site_skips_forward_auth():
    lines = [ln.strip() for ln in _site(setup=True)]
    fa = next(i for i, ln in enumerate(lines) if ln.startswith('forward_auth '))
    before = lines[lines.index('route {') + 1:fa]
    proxies = [ln for ln in before if ln.startswith(('reverse_proxy', 'handle', 'respond', 'file_server',
                                                      'redir', 'rewrite', 'route ', 'php_fastcgi'))]
    assert proxies == [f'reverse_proxy /outpost.goauthentik.io/* {AK}', f'handle {M.SETUP_MATCHER} {{', WEB]
    assert [ln.split()[0] for ln in before if ln.startswith('@')] == [M.SETUP_MATCHER]
    after = [ln for ln in lines[fa:] if ln.startswith(('reverse_proxy', 'handle'))]
    assert after == [WEB]


def test_setup_does_not_open_the_guest_paths():
    """/guest, /guest/* and /ws/guest (web guests, v4.17.0) have an exception of their own, see
    tests/test_meshrelay_guest.py."""
    for kw in ({'setup': True}, {'enroll': True, 'setup': True}):
        text = '\n'.join(_site(**kw))
        assert 'guest' not in text
    src = open(M.__file__, encoding='utf-8').read()
    assert not re.search(r"^\s*(SETUP|ENROLL)\w*\s*=.*guest", src, re.M)


def test_no_wildcard_catches_more_than_setup():
    for path in M.SETUP_PATHS:
        assert path == '/setup' or path == '/setup/*'
    text = '\n'.join(_site(setup=True))
    # the only path patterns written for the exception are the two; /setupx has no match
    paths = re.findall(r'^\s+path (.*)$', text, re.M)
    assert paths == ['/setup /setup/*']


# ── what v4.21.0 to v4.23.1 added: nothing of it skips the sign-on, nothing is lost on the way ─────

@pytest.mark.parametrize('path', [
    '/bodycam', '/bodycam.js', '/bodycam-player.js',                     # the pop-out viewer (v4.21.0)
    '/api/dispatch/bodycam', '/api/dispatch/bodycam/stream',             # its data and its WebSocket
    '/api/my-agency/handsets', '/api/my-agency/handset-profile', '/api/my-agency/handset-profile/clear',
    '/api/session/agency', '/api/users/someone/sso-dispatch', '/login.html',
])
def test_the_newer_pages_stay_behind_the_sign_on(path):
    """Every path pattern written before forward_auth is read the way Caddy reads it: exact, or a
    prefix when it ends in *. None may match, so the request goes through forward_auth and then the
    one upstream line, which carries WebSockets as it does for /ws/dispatch."""
    text = '\n'.join(_site(enroll=True, setup=True))
    before, after = text.split(f'forward_auth {AK} {{')
    patterns = [p for ln in re.findall(r'^\s+path (.*)$', before, re.M) for p in ln.split()]
    assert '/setup/*' in patterns and '/enroll' in patterns
    for p in patterns:
        assert not (path.startswith(p[:-1]) if p.endswith('*') else path == p), p
    assert after.count(WEB) == 1


def test_the_agency_a_browser_tab_works_in_reaches_the_server():
    """The dashboard names it in the X-MeshRelay-Agency header, and in ?session_agency= on a
    WebSocket (v4.22.0). The site removes X-Authentik-* headers only, and rewrites no address."""
    text = '\n'.join(_site(enroll=True, setup=True))
    removed = re.findall(r'^\s+(?:request_header|header_up) -(\S+)', text, re.M)
    assert removed and all(h.startswith('X-Authentik-') for h in removed)
    assert not re.search(r'^\s+(?:rewrite|uri strip|uri replace|uri query|redir)\b', text, re.M)


# ── the caller ──────────────────────────────────────────────────────────────────────────────────

def test_the_caller_hands_in_the_installed_version_and_the_builder_reads_no_state():
    i = APP.index('mod_registry.meshrelay.append_caddy_vhost(')
    call = APP[i:APP.index('\n\n', i)]
    assert "setup=mod_registry.meshrelay.setup_page_ok(" in call
    assert "enroll=mod_registry.meshrelay.enroll_page_ok(" in call
    assert call.count("(settings.get('meshrelay') or {}).get('tag', '')") == 4
    src = open(M.__file__, encoding='utf-8').read()
    body = src[src.index('def append_caddy_vhost('):src.index('\n\n\n', src.index('def append_caddy_vhost('))]
    assert 'load_settings' not in body and 'ctx' not in body


def test_the_module_adds_no_console_route_for_the_page():
    src = open(M.__file__, encoding='utf-8').read()
    assert 'add_url_rule' not in src and '.route(' not in src


def test_the_reason_it_is_safe_and_the_path_rules_are_written_down_next_to_the_matcher():
    src = open(M.__file__, encoding='utf-8').read()
    note = src[src.index('# Setup invites (MeshRelay v4.19.0'):src.index("SETUP_MIN_VERSION = ")]
    for word in ('GET and HEAD', 'five files', 'connect-src', 'after #', 'UDP 5000', '/setup/../api/users',
                 '/setupx', '/SETUP', 'GUEST_PATHS'):
        assert word in note, word


# ── Update and Rollback write the Caddyfile again ───────────────────────────────────────────────

@pytest.fixture
def box(monkeypatch):
    web = D._pin(monkeypatch, 'v4.16.0')
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    monkeypatch.setattr(M, 'time', D.types.SimpleNamespace(sleep=lambda s: None))
    monkeypatch.setattr(M, '_selinux_enforcing', lambda: False)
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    return D.Box(web)


def _ctx(b, seen):
    ctx = b.ctx()
    ctx['generate_caddyfile'] = lambda s: seen.append(('gen', M.setup_page_ok(s, (s.get('meshrelay') or {}).get('tag'))))
    ctx['_caddy_reload'] = lambda plog=None: seen.append(('reload',)) or True
    return ctx


def test_update_to_v4_20_0_and_rollback_to_v4_16_0_rewrite_the_caddyfile(box, monkeypatch):
    seen = []
    job = {'running': True, 'complete': False, 'error': False, 'log': []}
    M.deploy(_ctx(box, seen), job, {})
    assert job['complete'] and seen == [('gen', False), ('reload',)]
    D._pin(monkeypatch, 'v4.20.0', box.web)
    seen.clear()
    r = M.update(_ctx(box, seen), plog=lambda m: None)
    assert r.get('success'), r
    assert box.settings['meshrelay']['tag'] == 'v4.20.0' and box.settings['meshrelay']['previous'] == 'v4.16.0'
    assert seen == [('gen', True), ('reload',)]
    seen.clear()
    M.rollback(_ctx(box, seen), plog=lambda m: None)
    assert box.settings['meshrelay']['tag'] == 'v4.16.0'
    assert seen == [('gen', False), ('reload',)]   # the older server has no page: the block is gone
