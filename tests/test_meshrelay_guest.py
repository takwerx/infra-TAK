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
"""The web guest Caddy exception (MeshRelay v4.17.0: /guest and /ws/guest).

A guest scans an event's QR code and talks from the browser, with no account. When an administrator
has switched it on (off by default), the page and its WebSocket skip forward_auth; nothing else does.
This file tests the setting and the text the module writes. The paths the server really answers are in
docs/PLATFORM_REFERENCE.md."""

import functools
import importlib.util
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


U = _load('test_meshrelay_upload_shared_site', 'tests/test_meshrelay_upload.py')
S, M, D = U.S, U.M, U.D
ON, OFF = {M.GUEST_KEY: True}, {M.GUEST_KEY: False}
NOW = 'v4.25.1'
EVERY = {'enroll': True, 'setup': True, 'upload': True, 'guest': True}
BLOCK = [f'{M.GUEST_MATCHER} {{', 'method GET HEAD', 'path /guest /guest/*', '}',
         f'handle {M.GUEST_MATCHER} {{', S.WEB, '}',
         f'{M.GUEST_SOCKET_MATCHER} {{', 'method GET', 'path /ws/guest', '}',
         f'handle {M.GUEST_SOCKET_MATCHER} {{', S.WEB, '}']


@pytest.mark.parametrize('tag,expected', [
    ('v4.15.0', False), ('v4.16.9', False), ('v4.17.0', True), ('v4.23.1', True), ('v4.25.0', True),
    (M.UNKNOWN_TAG, False), ('', False), (None, False), ('main', False),
])
def test_switched_on_only_a_version_with_the_page_gets_the_block(tag, expected):
    assert M.guest_page_ok(ON, tag) is expected
    assert M.guest_page_ok({}, tag) is False and M.guest_page_ok(OFF, tag) is False


@pytest.mark.parametrize('settings', [
    {}, OFF, None, [], 'x', {'meshrelay': {M.GUEST_KEY: True}},
    *({M.GUEST_KEY: v} for v in (None, 0, 1, '', 'true', 'on', 'false', [True], {'on': True}))])
def test_missing_or_anything_but_true_reads_as_off(settings):
    assert M.guest_page_on(settings) is False and M.guest_page_ok(settings, NOW) is False


@pytest.mark.parametrize('settings,tag,block', [
    ({}, NOW, False), (OFF, NOW, False), (ON, NOW, True), ({M.GUEST_KEY: 'true'}, NOW, False),
    (ON, 'v4.16.9', False), (ON, M.UNKNOWN_TAG, False)],
    ids=['missing', 'off', 'on', 'garbage', 'on, too old', 'on, version unknown'])
def test_the_caddyfile_text_for_each_setting(settings, tag, block):
    text = '\n'.join(U._site(guest=M.guest_page_ok(settings, tag)))
    if not block:
        assert text == S.TODAY and 'guest' not in text
        return
    head, tail = S.TODAY.split(S.FA[0], 1)
    assert text == head + '''        # MeshRelay web guests: a guest event's page and its socket, the event's code lets people in
        @meshrelay_guest {
            method GET HEAD
            path /guest /guest/*
        }
        handle @meshrelay_guest {
            reverse_proxy 127.0.0.1:%d
        }
        @meshrelay_guest_socket {
            method GET
            path /ws/guest
        }
        handle @meshrelay_guest_socket {
            reverse_proxy 127.0.0.1:%d
        }
''' % (M.WEB_PORT, M.WEB_PORT) + S.FA[0] + tail


def test_the_handset_upload_does_not_need_the_setting():
    for settings in ({}, OFF, ON):
        assert M.handset_upload_ok(settings, NOW) is True


def test_without_it_the_site_is_unchanged_and_with_it_only_this_block_is_new():
    assert '\n'.join(U._site(guest=False)) == S.TODAY
    old, new = U._site(enroll=True, setup=True, upload=True), U._site(**EVERY)
    assert 'guest' not in '\n'.join(old)
    at = next(i for i, ln in enumerate(new) if 'web guests' in ln)
    assert [ln.strip() for ln in new[at + 1:at + 1 + len(BLOCK)]] == BLOCK
    assert new[:at] + new[at + 1 + len(BLOCK):] == old


def test_the_exception_comes_after_the_header_strip_and_before_forward_auth():
    lines = [ln.strip() for ln in U._site(guest=True)]
    assert lines.index(S.STRIP) < lines.index(BLOCK[0]) < lines.index(BLOCK[11]) < lines.index(f'forward_auth {S.AK} {{')


def test_without_authentik_the_site_stays_a_503():
    text = '\n'.join(U._site(authentik=False, **EVERY))
    assert ' 503' in text and 'reverse_proxy' not in text and 'guest' not in text


@pytest.mark.parametrize('path', ['/guest', '/guest/guest.js', '/guest/guest-worklet.js', '/guest/guest.css',
                                  '/guest/logo.png', '/ws/guest'])
def test_everything_the_page_loads_skips_the_sign_on_with_get_only(path):
    assert U._skips_sign_on('GET', path, **EVERY)
    assert not U._skips_sign_on('GET', path, enroll=True, setup=True, upload=True)
    for method in ('POST', 'PUT', 'DELETE', 'PATCH', 'CONNECT'):
        assert not U._skips_sign_on(method, path, **EVERY), method


@pytest.mark.parametrize('path', ['/', '/guestx', '/guests', '/ws', '/ws/', '/ws/guest/', '/ws/guestx', '/ws/dispatch',
                                  '/api/guest-events', '/api/guest-events/channels', '/api/guest-events/agencies',
                                  '/api/users', '/dispatch', '/command', '/login.html'])
def test_nothing_near_it_skips_the_sign_on(path):
    for method in ('GET', 'HEAD', 'POST', 'PUT'):
        assert not U._skips_sign_on(method, path, **EVERY), method


def test_the_caller_hands_in_the_settings_and_the_installed_version():
    i = S.APP.index('mod_registry.meshrelay.append_caddy_vhost(')
    assert re.search(r"guest=mod_registry\.meshrelay\.guest_page_ok\(\s*settings, "
                     r"\(settings\.get\('meshrelay'\) or \{\}\)\.get\('tag', ''\)\)", S.APP[i:S.APP.index('\n\n', i)])


def test_no_exception_depends_on_the_security_posture():
    """Hardened asks everybody who signs in at Authentik for MFA. These requests come from people and
    phones that are not in Authentik; which paths are open follows the installed version alone."""
    src = open(M.__file__, encoding='utf-8').read()
    for name in ('setup_page_ok', 'handset_upload_ok', 'guest_page_ok', 'append_caddy_vhost'):
        i = src.index(f'def {name}(')
        assert 'harden' not in src[i:src.index('\n\n\n', i)].lower(), name


# ── the switch on the MeshRelay page ──────────────────────────────────────────────────

class Site(D.Box):
    """The fake box, with a Caddyfile that is really written from the settings. `refuse`: Caddy rejects
    a new file that has the block, so the console keeps the old one and raises nothing."""

    def __init__(self, web, tag=NOW, **settings):
        super().__init__(web)
        self.settings.update({'meshrelay': {'tag': tag, 'arch': 'amd64'}}, **settings)
        self.refuse = self.stuck = False
        self.reload_ok = True
        self.reloads = 0
        self._ctx, self.audits = None, []
        self.files[M.UNIT_PATH] = [M.unit_text(), 'root', 0o644]
        self.files[M.CONFIG_PATH] = [M.seed_config_text(), 'ptt', 0o600]
        self.gen(self.settings)

    def gen(self, s):
        text = '\n'.join(U._site(guest=M.guest_page_ok(s, (s.get('meshrelay') or {}).get('tag', ''))))
        if self.stuck or (self.refuse and M.GUEST_MATCHER in text):
            return text
        self.files[M.CADDYFILE] = [text, 'root', 0o644]
        return text

    def reload(self, plog=None):
        self.reloads += 1
        return self.reload_ok

    def ctx(self):
        if self._ctx is None:
            self._ctx = dict(super().ctx(), generate_caddyfile=self.gen, _caddy_reload=self.reload,
                             audit=lambda event, detail='', force=False: self.audits.append((event, detail)))
        return self._ctx

    @property
    def open(self):
        return M.GUEST_MATCHER in self.files[M.CADDYFILE][0]


@pytest.fixture
def site(monkeypatch):
    web = D._pin(monkeypatch, NOW)
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    monkeypatch.setattr(M, 'time', D.types.SimpleNamespace(sleep=lambda s: None))
    monkeypatch.setattr(M, '_selinux_enforcing', lambda: False)
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    monkeypatch.setattr(M, 'job_state', lambda k: {'running': False})
    monkeypatch.setattr(M, 'detect', lambda ctx: {'installed': True, 'running': True})
    return functools.partial(Site, web)


def _switch(b, body, **kw):
    """POST through the registry's own route set-up, signed in unless `signed_in` is False."""
    flask = pytest.importorskip('flask')
    got = {}
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(M, 'register_module', lambda d: got.update(d))
        M.register(b.ctx())
    reg = importlib.import_module('modules')

    def login_required(view):
        @functools.wraps(view)
        def inner(*a, **k):
            if not kw.get('signed_in', True):
                return flask.jsonify({'error': 'Unauthorized', 'login_required': True}), 401
            return view(*a, **k)
        return inner
    app = flask.Flask('t')
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(reg, 'MODULES', {'meshrelay': got})
        mp.setattr(reg, '_CTX', None)
        reg.init_registry(app, b.ctx(), login_required)
    r = getattr(app.test_client(), kw.get('method', 'post'))('/api/meshrelay/guest-page', json=body)
    return r.status_code, r.get_json(silent=True)


def test_switching_it_on_and_off_writes_the_caddyfile_and_reloads_at_once(site):
    b = site()
    assert not b.open
    assert _switch(b, {'on': True}) == (200, {'success': True, 'on': True})
    assert b.settings[M.GUEST_KEY] is True and b.open and b.reloads == 1
    assert _switch(b, {'on': False}) == (200, {'success': True, 'on': False})
    assert b.settings[M.GUEST_KEY] is False and not b.open and b.reloads == 2
    assert b.audits == [('meshrelay_guest_page', 'on'), ('meshrelay_guest_page', 'off')]


def test_the_route_needs_a_sign_in_and_takes_post_only(site):
    b = site()
    assert _switch(b, {'on': True}, signed_in=False)[0] == 401
    assert _switch(b, {'on': True}, method='get')[0] == 405
    assert M.GUEST_KEY not in b.settings and not b.open and b.reloads == 0


def test_the_route_is_under_the_same_origin_check():
    """app.py checks the origin of every POST to /api/ except the paths it names."""
    i = S.APP.index("if not _same_origin_ok():\n                return jsonify({'error': 'CSRF")
    check = S.APP[S.APP.rindex('if request.method in', 0, i):i]
    assert "startswith('/api/')" in check and 'meshrelay' not in check


@pytest.mark.parametrize('body', [None, [], {}, {'on': 'true'}, {'on': 1}, {'on': None}, 'on'])
def test_anything_but_true_or_false_is_refused(site, body):
    b = site()
    assert _switch(b, body)[0] == 400
    assert M.GUEST_KEY not in b.settings and b.reloads == 0


def test_it_waits_for_a_running_deploy_or_update(site, monkeypatch):
    b = site()
    monkeypatch.setattr(M, 'job_state', lambda k: {'running': True})
    assert _switch(b, {'on': True})[0] == 409
    monkeypatch.setattr(M, 'job_state', lambda k: {'running': False})
    with M._BUSY:
        assert _switch(b, {'on': True})[0] == 409
    assert M.GUEST_KEY not in b.settings
    assert _switch(b, {'on': True})[0] == 200 and not M._BUSY.locked()


@pytest.mark.parametrize('tag', ['v4.16.9', M.UNKNOWN_TAG])
def test_an_older_version_cannot_switch_it_on_but_can_switch_it_off(site, tag):
    b = site(tag=tag)
    code, r = _switch(b, {'on': True})
    assert code == 409 and 'needs MeshRelay v4.17.0 or later' in r['error'] and tag in r['error']
    assert M.GUEST_KEY not in b.settings and b.reloads == 0
    assert M.set_guest_page(b.ctx(), True)[0] is False and M.GUEST_KEY not in b.settings
    b.settings[M.GUEST_KEY] = True
    assert _switch(b, {'on': False}) == (200, {'success': True, 'on': False})


def test_not_installed_is_refused(site, monkeypatch):
    b = site()
    monkeypatch.setattr(M, 'detect', lambda ctx: {'installed': False, 'running': False})
    assert _switch(b, {'on': True})[0] == 409 and M.GUEST_KEY not in b.settings


def test_when_caddy_refuses_the_new_file_it_says_so_and_stays_off(site):
    b = site()
    b.refuse = True
    assert _switch(b, {'on': True}) == (500, {'success': False, 'on': False, 'error': M.GUEST_ON_FAILED})
    assert b.settings[M.GUEST_KEY] is False and not b.open
    assert b.audits == [('meshrelay_guest_page', 'switching on failed')]


def test_when_the_reload_fails_the_setting_is_off_and_the_page_is_not_called_closed(site):
    b = site()
    b.reload_ok = False
    assert _switch(b, {'on': True}) == (500, {'success': False, 'on': False, 'error': M.GUEST_MAYBE_OPEN})
    assert b.settings[M.GUEST_KEY] is False and not b.open


def test_when_switching_off_fails_the_setting_stays_off_and_it_says_the_page_may_be_open(site):
    b = site(**ON)
    b.stuck = True
    assert _switch(b, {'on': False}) == (500, {'success': False, 'on': False, 'error': M.GUEST_MAYBE_OPEN})
    assert b.settings[M.GUEST_KEY] is False and b.open and b.reloads == 0
    b.stuck = False
    b.gen(b.settings)                      # the next time anything writes the Caddyfile
    assert not b.open


def test_an_exception_never_reaches_the_reply(site):
    b = site()
    b.ctx()['generate_caddyfile'] = lambda s: (_ for _ in ()).throw(RuntimeError('/srv/secret-path'))
    code, r = _switch(b, {'on': True})
    assert code == 500 and r['error'] == M.GUEST_MAYBE_OPEN and b.settings[M.GUEST_KEY] is False
    b.ctx()['save_settings'] = lambda s: (_ for _ in ()).throw(RuntimeError('/srv/secret-path'))
    assert _switch(b, {'on': True}) == (500, {'success': False, 'error': M.GUEST_FAILED_REPLY})
    assert not M._BUSY.locked()


# ── it survives what rewrites the MeshRelay record ────────────────────────────────────

def _quiet(m):
    pass


def _redeploy(b):
    M.deploy(b.ctx(), {'running': True, 'complete': False, 'error': False, 'log': []}, {})


@pytest.mark.parametrize('settings', [{}, OFF, ON], ids=['missing', 'off', 'on'])
def test_update_rollback_and_redeploy_keep_the_setting(site, settings):
    b = site(tag='v4.23.1', **settings)
    want = settings == ON
    kept = lambda: b.settings.get(M.GUEST_KEY) == settings.get(M.GUEST_KEY) and b.open is want
    assert kept()
    assert M.update(b.ctx(), plog=_quiet)['success'] and b.settings['meshrelay']['tag'] == NOW and kept()
    M.rollback(b.ctx(), plog=_quiet)
    assert b.settings['meshrelay']['tag'] == 'v4.23.1' and kept()
    _redeploy(b)
    assert b.settings['meshrelay']['tag'] == NOW and kept()


def test_an_update_from_an_older_version_never_opens_it_by_itself(site):
    b = site(tag='v4.16.0')
    assert M.update(b.ctx(), plog=_quiet)['success'] and not b.open


def test_a_not_vetted_install_keeps_the_setting(site):
    b = site(tag='v4.23.1', **ON)
    assert M.update(b.ctx(), plog=_quiet, release=dict(M.RELEASE, tag='v4.26.0'))['success']
    assert b.settings['meshrelay']['tag'] == 'v4.26.0' and b.settings[M.GUEST_KEY] is True and b.open


def test_a_rollback_below_the_page_closes_it_and_the_next_update_opens_it_again(site):
    b = site(tag='v4.16.0', **ON)
    assert not b.open
    assert M.update(b.ctx(), plog=_quiet)['success'] and b.open
    M.rollback(b.ctx(), plog=_quiet)
    assert not b.open and b.settings[M.GUEST_KEY] is True
    assert M.update(b.ctx(), plog=_quiet)['success'] and b.open


@pytest.mark.parametrize('keep_data', [True, False])
def test_uninstall_removes_the_setting(site, keep_data):
    b = site(**ON)
    saved = []
    b.ctx()['save_settings'] = lambda s: saved.append(dict(s))
    M.uninstall(b.ctx(), {}, {'keep_data': keep_data})
    assert M.GUEST_KEY not in saved[-1]


def test_the_setting_is_declared(site):
    got = {}
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(M, 'register_module', lambda d: got.update(d))
        M.register(site().ctx())
    assert M.GUEST_KEY in got['settings_keys']


# ── the page ──────────────────────────────────────────────────────────────────────────

P = _load('test_meshrelay_page_shared_guest', 'tests/test_meshrelay_page.py')


def _box(settings, tag):
    html = P._render(mr_guest=M.guest_page_state(settings, tag))
    return re.search(r'<input type="checkbox" id="mrGuest"[^>]*>', html).group(0), html


@pytest.mark.parametrize('settings,tag,checked,disabled,line', [
    ({}, NOW, False, False, 'The setting is off.'),
    (OFF, NOW, False, False, 'The setting is off.'),
    (ON, NOW, True, False, 'The setting is on.'),
    ({}, 'v4.16.0', False, True, 'The guest page needs MeshRelay v4.17.0 or later. The installed version is v4.16.0.'),
    (ON, 'v4.16.0', True, False, 'The setting is on, but the guest page stays closed. The guest page needs MeshRelay v4.17.0 or later.'),
    ({}, '', False, True, 'The installed version is unknown.')])
def test_the_page_shows_the_switch_and_why_it_cannot_be_used(settings, tag, checked, disabled, line):
    box, html = _box(settings, tag)
    assert (' checked' in box, ' disabled' in box) == (checked, disabled)
    assert line in html
    assert ("Lets people with a guest event's code open the guest page without the sign-on. "
            "Off: the page stays behind the sign-on.") in html


def test_the_page_route_passes_the_state_and_an_install_page_has_no_switch():
    page = S.APP[S.APP.index('def meshrelay_page():'):]
    assert 'mr_guest=mr.guest_page_state(settings, _mr_installed)' in page[:page.index('\n\n')]
    html = P._render(meshrelay={'installed': False}, mr_guest=M.guest_page_state({}, ''))
    assert 'id="mrGuest"' not in html
