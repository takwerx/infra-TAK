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
"""MeshRelay self-service phone setup (/enroll): the one Caddy path exception in the MeshRelay site.

MeshRelay v4.16.0 serves /enroll and /enroll/* to ordinary users, who sign in there through the
server's own OIDC client. The rest of the MeshRelay host stays behind the admins-only forward_auth.
Tested here on the text the module writes: the exception is there only with Authentik and only for
v4.16.0 or later (older installs get today's block, byte for byte); it sits after the header strip
and before forward_auth; its matcher names exactly /enroll and /enroll/*; nothing else in the site
skips forward_auth; Update and Rollback write the Caddyfile again; and the module adds no console
route (the exception is a Caddy route to the MeshRelay server, not a Flask route). That Caddy parses
the block is a box test (`caddy adapt`), as for the other sites.

The page's sign-in comes back at GET /api/oidc/callback, the dashboard sign-on's one redirect, so
that exact path (GET only) is opened too, in its own matcher, and the console's Authentik access
converge lets ordinary users authorize the meshrelay-oidc client (never the meshrelay forward-auth
application).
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


D = _load('test_meshrelay_directory_shared_enroll', 'tests/test_meshrelay_directory.py')
M = D.M

STRIP = 'request_header -X-Authentik-*'
AK = '127.0.0.1:9090'
# The shape _caddy_forward_auth_lines() writes with the application lock (ops #1108).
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

# The MeshRelay site as it was before the exception (Authentik, rescue stub, the lines above).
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


def _site(authentik=True, enroll=False, **kw):
    lines = []
    args = (lines, 'mr.example.test', authentik, AK, STRIP, lambda url: lines.append('        RESCUE'),
            'https://mr.example.test/', FA)
    if 'no_kwarg' in kw:
        M.append_caddy_vhost(*args)
    else:
        M.append_caddy_vhost(*args, enroll=enroll)
    return lines


# ── where the exception is written ────────────────────────────────────────────────────────────

def test_older_installs_keep_todays_block_byte_for_byte():
    assert '\n'.join(_site(enroll=False)) == TODAY
    assert '\n'.join(_site(no_kwarg=True)) == TODAY


def test_without_authentik_the_site_stays_a_503_even_for_a_new_version():
    for enroll in (False, True):
        text = '\n'.join(_site(authentik=False, enroll=enroll))
        assert ' 503' in text and 'reverse_proxy' not in text and 'enroll' not in text


def test_with_authentik_and_the_page_the_matcher_names_exactly_enroll_and_enroll_star():
    lines = _site(enroll=True)
    text = '\n'.join(lines)
    defs = re.findall(r'^\s+(@\S+) \{\n((?:\s+[a-z_]+ [^\n]*\n)+)\s+\}', text, re.M)
    assert defs[0] == (M.ENROLL_MATCHER, '            path /enroll /enroll/*\n')
    assert M.ENROLL_PATHS == ('/enroll', '/enroll/*')
    assert text.count(f'handle {M.ENROLL_MATCHER} {{') == 1


def test_the_exception_comes_after_the_header_strip_and_before_forward_auth():
    lines = [ln.strip() for ln in _site(enroll=True)]
    strip, start = lines.index(STRIP), lines.index(f'{M.ENROLL_MATCHER} {{')
    handle, fa = lines.index(f'handle {M.ENROLL_MATCHER} {{'), lines.index(f'forward_auth {AK} {{')
    assert strip < start < handle < fa
    # the header strip is the first line of the route: it covers the excepted paths too
    assert lines[lines.index('route {') + 1] == STRIP
    # the upstream of the exception is the loopback dashboard port, nothing else
    assert lines[handle + 1] == WEB and lines[handle + 2] == '}'


def test_nothing_else_in_the_site_skips_forward_auth():
    """Every line before forward_auth that sends a request somewhere is one of: the outpost's own
    paths, the rescue page (the console's, stubbed here), the /enroll handle, the page's two files
    (/style.css and /logo.png), or the sign-in return (GET /api/oidc/callback) that page needs."""
    lines = [ln.strip() for ln in _site(enroll=True)]
    fa = next(i for i, ln in enumerate(lines) if ln.startswith('forward_auth '))
    before = lines[lines.index('route {') + 1:fa]
    proxies = [ln for ln in before if ln.startswith(('reverse_proxy', 'handle', 'respond', 'file_server',
                                                      'redir', 'rewrite', 'route ', 'php_fastcgi'))]
    assert proxies == [f'reverse_proxy /outpost.goauthentik.io/* {AK}',
                       f'handle {M.ENROLL_MATCHER} {{', WEB,
                       f'handle {M.ENROLL_ASSETS_MATCHER} {{', WEB,
                       f'handle {M.OIDC_CALLBACK_MATCHER} {{', WEB]
    matchers = [ln.split()[0] for ln in before if ln.startswith('@')]
    assert matchers == [M.ENROLL_MATCHER, M.ENROLL_ASSETS_MATCHER, M.OIDC_CALLBACK_MATCHER]
    # after forward_auth: only the lock's refusal and the dashboard
    after = [ln for ln in lines[fa:] if ln.startswith(('reverse_proxy', 'handle'))]
    assert after == [WEB]


def test_the_page_gate_is_the_v4_16_0_gate():
    assert M.DIR_MIN_VERSION == 'v4.16.0'
    assert not M.enroll_page_ok({}, 'v4.15.0')
    assert not M.enroll_page_ok({}, 'v4.15.1')
    assert not M.enroll_page_ok({}, '')
    assert M.enroll_page_ok({}, 'v4.16.0')
    assert M.enroll_page_ok({}, 'v4.17.2')


def test_the_caller_hands_in_the_installed_version_and_the_builder_reads_no_state():
    i = APP.index('mod_registry.meshrelay.append_caddy_vhost(')
    call = APP[i:APP.index('\n\n', i)]
    assert "enroll=mod_registry.meshrelay.enroll_page_ok(" in call
    assert "(settings.get('meshrelay') or {}).get('tag', '')" in call
    src = open(M.__file__, encoding='utf-8').read()
    body = src[src.index('def append_caddy_vhost('):src.index('\n\n\n', src.index('def append_caddy_vhost('))]
    assert 'load_settings' not in body and 'ctx' not in body


def test_the_path_tricks_are_written_down_next_to_the_matcher():
    src = open(M.__file__, encoding='utf-8').read()
    note = src[src.index('# Self-service phone setup (MeshRelay v4.16.0'):src.index("ENROLL_MATCHER = ")]
    for trick in ('/enroll/../api/users', '/enroll%2f..', '//enroll', '/enrollx', '/ENROLL'):
        assert trick in note, trick


# ── Update and Rollback write the Caddyfile again ─────────────────────────────────────────────

@pytest.fixture
def box(monkeypatch):
    web = D._pin(monkeypatch, 'v4.15.0')
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    monkeypatch.setattr(M, 'time', D.types.SimpleNamespace(sleep=lambda s: None))
    monkeypatch.setattr(M, '_selinux_enforcing', lambda: False)
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    return D.Box(web)


def _ctx(b, seen):
    ctx = b.ctx()
    ctx['generate_caddyfile'] = lambda s: seen.append(('gen', M.enroll_page_ok(s, (s.get('meshrelay') or {}).get('tag'))))
    ctx['_caddy_reload'] = lambda plog=None: seen.append(('reload',)) or True
    return ctx


def test_update_to_the_page_version_and_rollback_from_it_rewrite_the_caddyfile(box, monkeypatch):
    seen = []
    job = {'running': True, 'complete': False, 'error': False, 'log': []}
    M.deploy(_ctx(box, seen), job, {})
    assert job['complete'] and seen == [('gen', False), ('reload',)]
    D._pin(monkeypatch, 'v4.16.0', box.web)
    seen.clear()
    r = M.update(_ctx(box, seen), plog=lambda m: None)
    assert r.get('success'), r
    assert seen == [('gen', True), ('reload',)]
    seen.clear()
    M.rollback(_ctx(box, seen), plog=lambda m: None)
    assert box.settings['meshrelay']['tag'] == 'v4.15.0'
    assert seen == [('gen', False), ('reload',)]


def test_a_caddy_failure_never_fails_the_update(box, monkeypatch):
    M.deploy(box.ctx(), {'log': []}, {})
    D._pin(monkeypatch, 'v4.16.0', box.web)
    ctx = box.ctx()

    def boom(s):
        raise RuntimeError('caddy broke')
    ctx['generate_caddyfile'] = boom
    logs = []
    r = M.update(ctx, plog=logs.append)
    assert r.get('success'), r
    assert any('Caddy could not be refreshed' in m for m in logs)


# ── no console route ──────────────────────────────────────────────────────────────────────────

def test_the_module_adds_no_console_route_for_the_page_and_every_route_needs_a_login():
    """The exception is a Caddy route to the MeshRelay server. On the console every MeshRelay route
    is registered through init_registry, which wraps each view in login_required."""
    import modules
    saved, saved_ctx = dict(modules.MODULES), modules._CTX
    try:
        modules.MODULES.clear()
        M.register({'x': 1})
        rules = []

        class FakeApp:
            def add_url_rule(self, url, endpoint=None, view_func=None, methods=None):
                rules.append((url, view_func))

        def login_required(f):
            def wrapped(*a, **k):
                return f(*a, **k)
            wrapped.login_required = True
            return wrapped

        modules.init_registry(FakeApp(), {'x': 1}, login_required)
        assert rules and all(getattr(v, 'login_required', False) for _, v in rules)
        assert not [u for u, _ in rules if 'enroll' in u or '/oidc' in u]
    finally:
        modules.MODULES.clear()
        modules.MODULES.update(saved)
        modules._CTX = saved_ctx
    src = open(M.__file__, encoding='utf-8').read()
    assert 'add_url_rule' not in src and '.route(' not in src


# ── the page's two files (/style.css and /logo.png), ops #2317 ──────────────────────────────────

def _defs(text):
    return dict(re.findall(r'^\s+(@\S+) \{\n((?:\s+[a-z_]+ [^\n]*\n)+)\s+\}', text, re.M))


def test_the_page_files_are_exactly_style_css_and_logo_png_get_and_head_only():
    """The /enroll page links /style.css and /logo.png from the site root. Without a matcher for
    them they got the Authentik redirect and the page showed with no styles and no logo."""
    defs = _defs('\n'.join(_site(enroll=True)))
    assert M.ENROLL_ASSET_PATHS == ('/style.css', '/logo.png')
    assert [ln.strip() for ln in defs[M.ENROLL_ASSETS_MATCHER].splitlines()] == [
        'method GET HEAD', 'path /style.css /logo.png']
    # exact paths: no wildcard, nothing else of the site's files (app.js, login.html, favicon)
    body = defs[M.ENROLL_ASSETS_MATCHER]
    assert '*' not in body
    for other in ('app.js', 'login.html', 'favicon.ico', 'index.html', 'dispatch', 'vendor', '/api'):
        assert other not in body, other


def test_the_page_files_go_to_the_loopback_dashboard_after_the_strip_and_before_forward_auth():
    lines = [ln.strip() for ln in _site(enroll=True)]
    strip = lines.index(STRIP)
    start = lines.index(f'{M.ENROLL_ASSETS_MATCHER} {{')
    handle = lines.index(f'handle {M.ENROLL_ASSETS_MATCHER} {{')
    fa = lines.index(f'forward_auth {AK} {{')
    assert strip < start < handle < fa
    assert lines[handle + 1] == WEB and lines[handle + 2] == '}'


def test_the_page_files_are_written_only_with_the_page_and_authentik():
    assert M.ENROLL_ASSETS_MATCHER not in '\n'.join(_site(enroll=False))
    assert 'style.css' not in '\n'.join(_site(enroll=False))
    assert 'style.css' not in '\n'.join(_site(authentik=False, enroll=True))


@pytest.mark.parametrize('asset', ['/style.css', '/logo.png'])
def test_a_signed_out_request_for_each_page_file_reaches_the_server_before_forward_auth(asset):
    """The proof test for ops #2317, written with plain text only (no module constant), so it is
    red on a module that has no such matcher: the file must be handled by the loopback server in a
    handle that comes before forward_auth. Without it, forward_auth answers the 302 to Authentik."""
    lines = [ln.strip() for ln in _site(enroll=True)]
    fa = lines.index(f'forward_auth {AK} {{')
    names = [m.group(1) for ln in lines if (m := re.match(r'^(@\S+) \{$', ln))]
    served = []
    for name in names:
        start = lines.index(f'{name} {{')
        block = lines[start + 1:lines.index('}', start)]
        if f'path {asset}' in block or any(b.startswith('path ') and asset in b.split() for b in block):
            h = lines.index(f'handle {name} {{')
            served.append((h, lines[h + 1]))
    assert served, f'{asset} has no matcher: signed-out requests get the Authentik redirect'
    assert all(h < fa and target == WEB for h, target in served)


def test_the_page_matches_the_files_the_enroll_page_loads():
    """The MeshRelay server writes the page's <link> and <img> itself (self_enroll.go). If a future
    MeshRelay page loaded a third root file, this list must grow: this test names today's two."""
    assert set(M.ENROLL_ASSET_PATHS) == {'/style.css', '/logo.png'}


# ── the sign-in return the page needs (GET /api/oidc/callback) ──────────────────────────────────

def test_the_sign_in_return_is_its_own_matcher_get_only_exact_path():
    text = '\n'.join(_site(enroll=True))
    defs = dict(re.findall(r'^\s+(@\S+) \{\n((?:\s+[a-z_]+ [^\n]*\n)+)\s+\}', text, re.M))
    assert set(defs) == {M.ENROLL_MATCHER, M.ENROLL_ASSETS_MATCHER, M.OIDC_CALLBACK_MATCHER}
    assert [ln.strip() for ln in defs[M.OIDC_CALLBACK_MATCHER].splitlines()] == ['method GET',
                                                                                 'path /api/oidc/callback']
    assert M.OIDC_CALLBACK == '/api/oidc/callback'
    assert '/enroll' not in defs[M.OIDC_CALLBACK_MATCHER]
    lines = [ln.strip() for ln in _site(enroll=True)]
    assert (lines.index(f'handle {M.ENROLL_MATCHER} {{') < lines.index(f'handle {M.OIDC_CALLBACK_MATCHER} {{')
            < lines.index(f'forward_auth {AK} {{'))
    h = lines.index(f'handle {M.OIDC_CALLBACK_MATCHER} {{')
    assert lines[h + 1] == WEB and lines[h + 2] == '}'


def test_the_sign_in_return_is_written_only_with_the_page():
    assert M.OIDC_CALLBACK_MATCHER not in '\n'.join(_site(enroll=False))
    assert M.OIDC_CALLBACK_MATCHER not in '\n'.join(_site(authentik=False, enroll=True))


def test_dashboard_sign_in_start_and_login_page_stay_behind_forward_auth():
    """Only the return is opened: /api/oidc/login (the only way to start a dashboard sign-in) and
    /login.html (where a refused one lands) match neither matcher."""
    text = '\n'.join(_site(enroll=True))
    for path in ('/api/oidc/login', '/api/oidc/config', '/login.html', '/api/oidc/*', '/api/*'):
        assert ' ' + path + '\n' not in text and ' ' + path + ' ' not in text, path


def _access_policies(apps, bindings):
    """Run app.py's _ensure_app_access_policies against a fake Authentik, with the agency admins'
    rule for the dashboard switched off (test_meshrelay_access.py covers it on)."""
    import json
    import types
    import urllib.error

    class Resp:
        status = 200

        def __init__(self, data):
            self.data = data

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps(self.data).encode()

    seen = {'deleted': [], 'created': []}

    def urlopen(req, timeout=None):
        path, method = req.full_url.split('/api/v3/')[1], req.get_method()
        if method == 'DELETE':
            seen['deleted'].append(path)
            pk = path.split('/')[2]
            for k in bindings:
                bindings[k] = [b for b in bindings[k] if b['pk'] != pk]
            return Resp({})
        if method == 'POST':
            body = json.loads(req.data)
            seen['created'].append(body['target'])
            bindings[body['target']].append({'pk': 'new-%d' % len(seen['created']), 'policy': 'P',
                                             'policy_obj': {'name': 'Allow authentik Admins'}})
            return Resp({})
        if path.startswith('core/groups/'):
            return Resp({'results': [{'name': 'authentik Admins', 'pk': 'g'}]})
        if path.startswith('policies/all/'):
            return Resp({'results': [{'name': 'Allow authentik Admins', 'pk': 'P'}]})
        if path.startswith('policies/expression/?name='):
            return Resp({'results': []})
        if path.startswith('core/applications/'):
            return Resp({'results': apps})
        if path.startswith('providers/ldap/'):
            return Resp({'results': []})
        if path.startswith('policies/bindings/?target='):
            return Resp({'results': list(bindings.get(path.split('target=')[1].split('&')[0], []))})
        raise AssertionError('unexpected: %s %s' % (method, path))

    start = APP.index('def _ensure_app_access_policies(')
    src = APP[start:APP.index('\n\n\ndef ', start + 10)]
    ns = {'__name__': 'mrtest', 'json': json, 'urllib': urllib, 'W1_MFA_POLICY_NAME': 'infratak-require-mfa',
          'REMOTE_ASSIST_OIDC_SLUG': 'remote-assist-oidc',
          '_atlas_access': types.SimpleNamespace(is_access_binding=lambda b: False),
          'mod_registry': types.SimpleNamespace(meshrelay=M),
          'load_settings': lambda: {M.ACCESS_AUTO_KEY: False},
          '_uaslog_access': __import__('modules.uaslog_access', fromlist=['x'])}
    import urllib.request
    real = urllib.request.urlopen
    urllib.request.urlopen = urlopen
    try:
        exec(src, ns)
        logs = []
        ok = ns['_ensure_app_access_policies']('http://ak', {}, logs.append)
    finally:
        urllib.request.urlopen = real
    return ok, seen, logs


def test_ordinary_users_may_authorize_the_oidc_client_but_not_the_forward_auth_app():
    apps = [{'pk': 'a-oidc', 'slug': M.OIDC_SLUG, 'name': 'MeshRelay OIDC', 'provider': 3},
            {'pk': 'a-fa', 'slug': 'meshrelay', 'name': 'MeshRelay', 'provider': 2}]
    # a box where default-deny already ran after a MeshRelay Deploy: the OIDC client holds the binding
    bindings = {'a-oidc': [{'pk': 'b-oidc', 'policy': 'P', 'policy_obj': {'name': 'Allow authentik Admins'}}],
                'a-fa': []}
    ok, seen, logs = _access_policies(apps, bindings)
    assert ok is True
    assert seen['deleted'] == ['policies/bindings/b-oidc/'] and bindings['a-oidc'] == []
    assert seen['created'] == ['a-fa'], 'the forward-auth application stays admins only'
    # a second run changes nothing
    ok, seen, logs = _access_policies(apps, bindings)
    assert ok is True and seen == {'deleted': [], 'created': []}


def test_the_allowlist_names_the_oidc_slug_only():
    i = APP.index('def _ensure_app_access_policies(')
    body = APP[i:APP.index('\n\n\ndef ', i + 10)]
    assert M.OIDC_SLUG == 'meshrelay-oidc'
    assert "user_visible_slugs.append('meshrelay-oidc')" in body
    lists = [ln for ln in body.splitlines() if 'user_visible_slugs' in ln and ('=' in ln or 'append' in ln)]
    assert lists and not [ln for ln in lists if "'meshrelay'" in ln]
    assert "if app_slug == 'meshrelay-oidc':" in body


def test_the_oidc_application_stays_off_the_users_launcher():
    src = open(M.__file__, encoding='utf-8').read()
    body = src[src.index('def ensure_oidc_app('):src.index('def remove_oidc_app(')]
    assert "'meta_launch_url': 'blank://blank'" in body
