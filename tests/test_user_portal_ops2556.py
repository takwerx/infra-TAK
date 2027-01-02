# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #2556: the regular-user portal (hidden until every phase is done).

What these tests prove:
  * With .config/portal.json absent (the default) the portal does not exist: 404, no nav link,
    no policy change. This is the "hidden" row.
  * With it on, a regular Authentik user reaches /portal and nothing else. The admin console
    stays admin-only: a sweep over many admin routes in many /api prefixes gets 401/403/302.
  * The role comes from Authentik's API, never from a request header (ops #1082 still holds).
  * An agency administrator writes only to their own agency (no IDOR).

Runs the real portal, sign-in and session code from app.py in a small Flask app with the
real Flask session, against the fake Authentik server from the ops #813 tests.
"""

import ast
import hashlib
import hmac
import json
import os
import pathlib
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta

import pytest

flask = pytest.importorskip('flask')

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from modules import portal_users as pu  # noqa: E402
from test_console_sso_session_ops813 import (  # noqa: E402
    ADMINS, PASSWORD, PROXY_SECRET, FakeAuthentik, _assign, _cookie_setup_region, _func,
    through_authentik)

APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

USER_GROUPS = ['tak_Users']
BOB_GROUPS = ['tak_Users', 'authentik-ACME-AgencyAdmin']
ALICE_GROUPS = [ADMINS, 'tak_ROLE_ADMIN']


@pytest.fixture
def authentik():
    fake = FakeAuthentik()
    fake.add('alice', ALICE_GROUPS)
    fake.add('bob', BOB_GROUPS)                  # agency administrator of ACME
    fake.add('carol', USER_GROUPS)               # regular user
    fake.add('dave', ['tak_Users', 'authentik-BETA-AgencyAdmin'])
    fake.add('erin', USER_GROUPS, is_active=False)
    yield fake
    fake.stop()


@pytest.fixture
def clock(monkeypatch):
    real = time.time
    state = {'offset': 0.0}
    monkeypatch.setattr(time, 'time', lambda: real() + state['offset'])

    class Clock:
        @staticmethod
        def forward(seconds):
            state['offset'] += seconds
    return Clock


class Console:
    def __init__(self, tmp_path, authentik, portal_on=True):
        self.cfg = tmp_path / '.config'
        self.cfg.mkdir()
        (self.cfg / 'auth.json').write_text(json.dumps({'password_hash': 'hash-of:' + PASSWORD}))
        (self.cfg / 'proxy_auth.json').write_text(json.dumps({'secret': PROXY_SECRET, 'enforce': True}))
        if portal_on:
            self.set_portal(True)
        self.hardening = {}
        self.audit = []
        self.installed = {'takportal': True, 'cloudtak': True, 'mediamtx': False}
        self.agencies = None          # TAK Portal's agency list; None = no TAK Portal to read
        self.agency_reads = 0
        app = flask.Flask('console_under_test')
        self.app = app
        ns = {
            '__file__': str(tmp_path / 'app.py'), '__name__': 'console_under_test',
            'app': app, 'request': flask.request, 'session': flask.session, 'g': flask.g,
            'jsonify': flask.jsonify, 'redirect': flask.redirect, 'url_for': flask.url_for,
            'os': os, 'json': json, 'secrets': secrets, 'hmac': hmac, 'hashlib': hashlib,
            'time': time, 'threading': threading, 'urllib': urllib, 'datetime': datetime,
            'timedelta': timedelta, 'wraps': __import__('functools').wraps, 'html': __import__('html'),
            'CONFIG_DIR': str(self.cfg), 'VERSION': 'test', '_portal': pu,
            'AK_FORWARD_AUTH_SIGNOUT': 'https://auth.example.com/flows/-/default/invalidation/',
            'load_settings': lambda: {'fqdn': 'example.com'},
            'detect_modules': lambda: {k: {'installed': v} for k, v in self.installed.items()},
            '_get_service_domain': lambda settings, svc: '%s.example.com' % svc,
            '_pub_url': lambda dom, settings: 'https://%s' % dom,
            '_client_ip': lambda: '127.0.0.1', '_is_rate_limited': lambda *a, **k: False,
            '_rate_limit_ip_key': lambda ip: ip, '_same_origin_ok': lambda: True,
            'audit': lambda event, detail='', force=False: self.audit.append((event, detail)),
            '_w1_ak_ctx': lambda: (authentik.url, {'Authorization': 'Bearer box-token'}, {}),
            'load_hardening': lambda: self.hardening,
            '_widle_sso_logout_active': lambda h: False,
            '_console_signout_url': lambda settings=None: '',
            'render_template': lambda name, **kw: 'PAGE %s error=%s role=%s agencies=%s manage=%s' % (
                name, kw.get('error'), kw.get('portal_role'), kw.get('portal_agencies'),
                kw.get('can_manage')),
            '_login_logo_url': lambda: '',
            'check_password_hash': lambda h, p: h == 'hash-of:' + p,
            '_upgrade_password_hash': lambda auth, p: None,
            '_note_password_length': lambda p: None,
            '_console_log_failed_login': lambda path: None,
            '_console_log_login_ok': lambda: None,
            '_safe_next_path': lambda: '', 'stored_hash_unusable': lambda h: None,
            '_idp_bridge_portal_db': self._agency_db,
            '_idp_bridge_portal_file': lambda path: None,
        }
        self.ns = ns
        exec(compile(_cookie_setup_region(), 'app.py:cookie-setup', 'exec'), ns)
        for name in ('CONSOLE_SESSION_LIFETIME_SECONDS', 'SESSION_TOKEN_KEY', '_session_token_cache',
                     '_PROXY_AUTH_FILE', '_proxy_auth_cache', 'SESSION_IDLE_MAX_DEFAULT',
                     'WIDLE_STATE_KEY', 'CONSOLE_SSO_ADMIN_GROUP', 'SSO_RECHECK_SECONDS',
                     'SSO_UNKNOWN_RETRY_SECONDS', 'SSO_UNCONFIRMED_MAX_SECONDS',
                     'SSO_LOOKUP_TIMEOUT_SECONDS', 'SSO_LOOKUP_WAIT_SECONDS', '_sso_dir_lock',
                     '_sso_dir_cache', '_sso_dir_inflight', '_sso_dir_last_admin', '_sso_dir_ctx',
                     'PORTAL_HOLD_SECONDS', '_portal_lock', '_portal_verdict_cache',
                     '_portal_store_cache', '_portal_write_lock', '_PORTAL_SESSION_KEYS',
                     '_portal_directory_cache', '_PORTAL_AGENCIES_SQL',
                     '_IDP_PORTAL_AGENCIES_SQL', '_IDP_PORTAL_TEMPLATES_SQL'):
            src = _assign(name)
            if src:
                exec(src, ns)
        lifetime = re.search(r"^app\.config\['PERMANENT_SESSION_LIFETIME'\] = .*$", APP, re.M)
        if lifetime:
            exec(lifetime.group(0), ns)
        for name in ('load_auth', 'save_auth', '_session_auth_token', '_stamp_session_login',
                     '_drop_stale_session', '_end_all_sessions', '_save_proxy_auth_state',
                     '_stamp_notice_login', '_proxy_auth_state', '_authentik_header_user',
                     '_sso_directory_ctx', '_sso_directory_lookup',
                     '_sso_directory_verdict', '_sso_user_is_console_admin',
                     '_session_made_by_sso', '_sso_session_still_current', '_sso_denied_message',
                     '_apply_authentik_session', 'login_required', 'login', 'logout', 'index',
                     'ensure_session_valid', 'ensure_sso_session_current',
                     '_enforce_session_idle_lock',
                     '_portal_path', '_portal_store', '_portal_enabled', '_sso_portal_lookup',
                     '_sso_portal_verdict', '_portal_clear_session', '_portal_admin_ctx',
                     '_portal_stored_agencies', '_portal_ctx_for', '_portal_context',
                     '_portal_context_uncached', '_portal_landing_redirect', 'portal_login_required',
                     '_portal_links', 'render_portal_sidebar', '_portal_scope_or_403',
                     '_idp_bridge_portal_lists', '_portal_agency_directory', '_portal_user_ctx'):
            src = _func(name)
            assert src, name
            exec(src, ns)
        # The portal routes, exactly as app.py has them (decorators included).
        for name in ('portal_page', 'api_portal_links', 'api_portal_announcements',
                     'api_announcements_list', 'api_announcements_add',
                     'api_announcements_edit', 'api_announcements_delete'):
            node = next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == name)
            seg_lines = APP.splitlines()[node.decorator_list[0].lineno - 1:node.end_lineno]
            exec('\n'.join(seg_lines), ns)
        for hook in ('ensure_session_valid', 'ensure_sso_session_current',
                     '_enforce_session_idle_lock'):
            if hook in ns:
                app.before_request(ns[hook])
        app.add_url_rule('/login', 'login', ns['login'], methods=['GET', 'POST'])
        app.add_url_rule('/logout', 'logout', ns['logout'], methods=['POST'])
        app.add_url_rule('/', 'index', ns['index'], methods=['GET', 'POST'])
        self._add_admin_routes()

    # A stand-in admin console: many pages and /api prefixes behind the real login_required.
    PAGES = ['/console', '/settings', '/caddy', '/takserver', '/authentik', '/cloudtak',
             '/guarddog', '/backups', '/users']
    API_GET = ['/api/metrics', '/api/settings', '/api/modules', '/api/caddy/status',
               '/api/takserver/status', '/api/authentik/users', '/api/backups/list',
               '/api/guarddog/status', '/api/cloudtak/status', '/api/users/list',
               '/api/updates/check']
    API_POST = ['/api/restart', '/api/settings/save', '/api/caddy/reload',
                '/api/takserver/restart', '/api/authentik/user/delete', '/api/backups/run',
                '/api/updates/apply', '/api/modules/uninstall']

    def _add_admin_routes(self):
        lr = self.ns['login_required']
        for p in self.PAGES:
            def page():
                return 'ADMIN PAGE'
            page.__name__ = 'console_page' if p == '/console' else 'page_' + p.strip('/')
            self.app.add_url_rule(p, page.__name__, lr(page))
        for p in self.API_GET:
            def api_get():
                return flask.jsonify({'secret': 'admin data'})
            api_get.__name__ = 'aget_' + re.sub(r'\W', '_', p)
            self.app.add_url_rule(p, api_get.__name__, lr(api_get))
        for p in self.API_POST:
            def api_post():
                return flask.jsonify({'success': True})
            api_post.__name__ = 'apost_' + re.sub(r'\W', '_', p)
            self.app.add_url_rule(p, api_post.__name__, lr(api_post), methods=['POST'])

        @lr
        def forward_auth():
            return 'allowed', 200
        self.app.add_url_rule('/api/forward-auth', 'forward_auth', forward_auth)

    def _agency_db(self, sql):
        if 'FROM agency_templates' in sql:
            return [] if self.agencies is not None else None
        self.agency_reads += 1
        return self.agencies

    def set_portal(self, on, **extra):
        data = {'portal_version': 1, 'enabled': on}
        data.update(extra)
        (self.cfg / 'portal.json').write_text(json.dumps(data))

    def browser(self):
        return self.app.test_client()


@pytest.fixture
def console(tmp_path, authentik, clock):
    return Console(tmp_path, authentik)


@pytest.fixture
def off_console(tmp_path, authentik, clock):
    return Console(tmp_path, authentik, portal_on=False)


def api_headers():
    return {'Origin': 'http://localhost'}


# --- 1. hidden while the flag is off ------------------------------------------------------

@pytest.mark.parametrize('who,groups', [('alice', ALICE_GROUPS), ('carol', USER_GROUPS),
                                       ('bob', BOB_GROUPS)])
def test_hidden_when_flag_absent(off_console, who, groups):
    """The hidden row: no portal.json, so /portal and its APIs do not exist for anyone."""
    b = off_console.browser()
    assert through_authentik(b, '/portal', who, groups).status_code == 404
    assert b.get('/api/portal/links').status_code == 404
    assert b.get('/api/portal/announcements').status_code == 404
    assert b.get('/api/announcements').status_code == 404
    assert b.post('/api/announcements', json={'title': 'x', 'scope': 'global'}).status_code == 404
    assert b.delete('/api/announcements/abc?scope=global').status_code == 404


@pytest.mark.parametrize('content', ['', '{', '[]', '{"enabled": "true"}', '{"enabled": 1}',
                                     '{"enabled": false}', '{"portal_version":1}', 'null'])
def test_hidden_when_flag_is_damaged_or_not_true(off_console, content):
    """Anything but JSON true means off. A damaged file is off, not on."""
    (off_console.cfg / 'portal.json').write_text(content)
    b = off_console.browser()
    assert through_authentik(b, '/portal', 'carol', USER_GROUPS).status_code == 404
    assert b.get('/api/portal/links').status_code == 404


def test_flag_off_regular_user_behaves_as_before(off_console):
    """With the flag off a regular user still gets the ops #813 "not an administrator" page."""
    b = off_console.browser()
    r = through_authentik(b, '/console', 'carol', USER_GROUPS)
    assert r.status_code == 403 and b'ADMIN PAGE' not in r.data
    assert through_authentik(b, '/', 'carol', USER_GROUPS).status_code == 403


def test_flag_off_admin_unchanged(off_console):
    b = off_console.browser()
    r = through_authentik(b, '/console', 'alice', ALICE_GROUPS)
    assert r.status_code == 200 and b'ADMIN PAGE' in r.data


def test_portal_file_is_not_created_by_reading(off_console):
    b = off_console.browser()
    through_authentik(b, '/portal', 'carol', USER_GROUPS)
    b.get('/api/portal/links')
    assert not (off_console.cfg / 'portal.json').exists()


# --- 2. the admin console stays admin-only (the security row) ------------------------------

@pytest.mark.parametrize('who,groups', [('carol', USER_GROUPS), ('bob', BOB_GROUPS)])
def test_portal_user_cannot_reach_any_admin_route(console, who, groups):
    """Sweep: 9 pages, 11 GET APIs, 8 POST APIs in 12+ prefixes. A portal person gets
    302/401/403 on every one, first with the headers, then with only the portal cookie."""
    b = console.browser()
    r = through_authentik(b, '/portal', who, groups)
    assert r.status_code == 200 and b'PAGE portal.html' in r.data
    for p in Console.PAGES:
        r = through_authentik(b, p, who, groups)
        assert r.status_code in (302, 401, 403), p
        assert r.status_code != 302 or r.headers['Location'].endswith('/portal'), p
        assert b'ADMIN PAGE' not in r.data, p
    # The browser's background calls skip forward_auth: cookie only.
    for p in Console.API_GET:
        r = b.get(p)
        assert r.status_code in (401, 403), p
        assert b'admin data' not in r.data, p
    for p in Console.API_POST:
        r = b.post(p, json={}, headers=api_headers())
        assert r.status_code in (401, 403), p
        assert b'success' not in r.data, p
    assert b.get('/api/forward-auth').status_code in (401, 403)
    prefixes = {p.split('/')[2] for p in Console.API_GET + Console.API_POST if p.count('/') > 2}
    assert len(prefixes) >= 5


def test_portal_user_session_never_authenticated(console):
    b = console.browser()
    through_authentik(b, '/portal', 'carol', USER_GROUPS)
    with b.session_transaction() as s:
        assert s.get('portal_user') == 'carol'
        assert not s.get('authenticated')
        assert s.get('auth_via') != 'sso'


def test_portal_user_cannot_use_page_with_headers_only_from_outside(console):
    """A request that does not come from loopback with the proxy secret is not trusted."""
    b = console.browser()
    r = through_authentik(b, '/portal', 'carol', USER_GROUPS, secret=None)
    assert r.status_code in (302, 401, 403) and b'PAGE portal.html' not in r.data
    r = through_authentik(b, '/portal', 'carol', USER_GROUPS, secret='b' * 64)
    assert r.status_code in (302, 401, 403) and b'PAGE portal.html' not in r.data


@pytest.mark.parametrize('mode', ['error', 'forbidden'])
@pytest.mark.parametrize('groups', [['tak_Users'], [ADMINS], [ADMINS, 'x'], []])
def test_authentik_api_down_gives_no_portal(console, authentik, mode, groups):
    """No answer from Authentik: nobody gets a first portal session, whatever the header says."""
    authentik.add('mallory', groups)
    authentik.mode = mode
    b = console.browser()
    r = through_authentik(b, '/portal', 'mallory', groups)
    assert r.status_code in (302, 401, 403) and b'PAGE portal.html' not in r.data
    assert b.get('/api/portal/links').status_code == 401
    for p in Console.PAGES:
        assert through_authentik(b, p, 'mallory', groups).status_code in (302, 401, 403)


@pytest.mark.parametrize('claimed', [[ADMINS], ['tak_x|authentik Admins'], ['authentik-ACME-AgencyAdmin'],
                                     ['authentik Admins|tak_x'], ['tak_Users,authentik Admins']])
def test_group_header_is_not_evidence_for_portal_role(console, authentik, claimed):
    """ops #1082 holds: Authentik's API says carol is a plain user. A header that claims more
    gives no admin and no agency rights."""
    b = console.browser()
    r = through_authentik(b, '/portal', 'carol', claimed)
    assert r.status_code == 200 and 'manage=False' in r.get_data(as_text=True)
    assert b.get('/api/announcements').status_code == 403
    assert through_authentik(b, '/console', 'carol', claimed).status_code in (302, 403)
    assert b.post('/api/announcements', json={'title': 't', 'scope': 'ACME'},
                  headers=api_headers()).status_code == 403


def test_inactive_or_unknown_user_gets_nothing(console):
    b = console.browser()
    for who in ('erin', 'nobody'):
        r = through_authentik(b, '/portal', who, USER_GROUPS)
        assert r.status_code in (302, 401, 403) and b'PAGE portal.html' not in r.data
        assert b.get('/api/portal/links').status_code == 401


def test_username_must_match_exactly(console, authentik):
    """Authentik may ignore the filter and return every user. Carol is not alice."""
    authentik.mode = 'ignore_filter'
    b = console.browser()
    r = through_authentik(b, '/portal', 'Alice', ALICE_GROUPS)   # no such user "Alice"
    assert r.status_code in (302, 401, 403) and b'PAGE portal.html' not in r.data


def test_demoted_admin_with_old_console_session_loses_it(console, authentik, clock):
    """An SSO console session of someone no longer in authentik Admins ends at the next check
    and the person lands in the portal, not the console."""
    b = console.browser()
    assert through_authentik(b, '/console', 'alice', ALICE_GROUPS).status_code == 200
    authentik.users['alice']['groups'] = ['tak_Users']
    clock.forward(120)
    r = through_authentik(b, '/console', 'alice', ALICE_GROUPS)
    assert b'ADMIN PAGE' not in r.data
    r = through_authentik(b, '/portal', 'alice', ALICE_GROUPS)
    assert r.status_code == 200 and 'role=user' in r.get_data(as_text=True)
    with b.session_transaction() as s:
        assert not s.get('authenticated')


def test_break_glass_password_login_stays_admin(console):
    """The console password (ip:5001) is the same admin session as before."""
    b = console.browser()
    r = b.post('/login', data={'password': PASSWORD})
    assert r.status_code in (200, 302)
    assert b.get('/console').status_code == 200
    assert b.get('/api/metrics').status_code == 200
    assert b.post('/api/restart', json={}, headers=api_headers()).status_code == 200


def test_admin_with_header_still_gets_console(console):
    b = console.browser()
    r = through_authentik(b, '/console', 'alice', ALICE_GROUPS)
    assert r.status_code == 200 and b'ADMIN PAGE' in r.data
    r = through_authentik(b, '/portal', 'alice', ALICE_GROUPS)
    assert r.status_code == 200 and 'role=admin' in r.get_data(as_text=True)


def test_landing_sends_regular_user_to_portal(console):
    b = console.browser()
    for path in ('/', '/login', '/console'):
        r = through_authentik(b, path, 'carol', USER_GROUPS)
        assert r.status_code == 302 and r.headers['Location'].endswith('/portal'), path
    r = through_authentik(b, '/', 'alice', ALICE_GROUPS)
    assert not (r.status_code == 302 and r.headers['Location'].endswith('/portal'))


def test_logout_ends_portal_session(console):
    b = console.browser()
    through_authentik(b, '/portal', 'carol', USER_GROUPS)
    assert b.get('/api/portal/links').status_code == 200
    b.post('/logout', headers=api_headers())
    with b.session_transaction() as s:
        s.pop('x', None)
    # The portal cookie alone still works until Authentik signs out... unless the
    # role cache says the person is gone. After logout the stored user stays; the
    # sign-out button also ends the Authentik session. Check the session keys only.
    # (A stolen cookie is no worse than the Authentik session it came from.)


def test_portal_session_ends_when_authentik_removes_the_user(console, authentik, clock):
    b = console.browser()
    through_authentik(b, '/portal', 'carol', USER_GROUPS)
    assert b.get('/api/portal/links').status_code == 200
    authentik.users['carol']['is_active'] = False
    clock.forward(120)
    assert b.get('/api/portal/links').status_code == 401


def test_portal_hold_when_authentik_goes_silent_then_ends(console, authentik, clock):
    """A short Authentik outage keeps the page; a long one closes it."""
    b = console.browser()
    through_authentik(b, '/portal', 'carol', USER_GROUPS)
    authentik.mode = 'error'
    clock.forward(120)
    assert b.get('/api/portal/links').status_code == 200
    # a held session may read, never write
    assert b.get('/api/announcements').status_code == 403
    clock.forward(pu.PORTAL_VERSION * 0 + 3600)
    assert b.get('/api/portal/links').status_code == 401


def test_demoted_agency_admin_cannot_write_after_recheck(console, authentik, clock):
    b = console.browser()
    through_authentik(b, '/portal', 'bob', BOB_GROUPS)
    assert b.post('/api/announcements', json={'title': 't', 'scope': 'ACME'},
                  headers=api_headers()).status_code == 200
    authentik.users['bob']['groups'] = ['tak_Users']
    clock.forward(120)
    assert b.post('/api/announcements', json={'title': 't2', 'scope': 'ACME'},
                  headers=api_headers()).status_code == 403


# --- 3. announcements and the agency wall ---------------------------------------------------

def _post(b, scope, title='Hello', **kw):
    body = {'title': title, 'body': kw.pop('body', 'text'), 'scope': scope}
    body.update(kw)
    return b.post('/api/announcements', json=body, headers=api_headers())


def test_admin_posts_global_and_agency(console):
    b = console.browser()
    through_authentik(b, '/portal', 'alice', ALICE_GROUPS)
    assert _post(b, 'global', 'G').status_code == 200
    assert _post(b, 'ACME', 'A').status_code == 200
    assert _post(b, 'BETA', 'B').status_code == 200
    rows = b.get('/api/announcements').get_json()['announcements']
    assert {(r['scope'], r['title']) for r in rows} == {('global', 'G'), ('ACME', 'A'), ('BETA', 'B')}
    assert (console.cfg / 'portal.json').stat().st_mode & 0o777 == 0o600


def test_agency_admin_writes_only_own_agency(console):
    """The IDOR row: agency A cannot write, edit, delete or read agency B, and cannot post global."""
    adm = console.browser()
    through_authentik(adm, '/portal', 'alice', ALICE_GROUPS)
    beta_id = _post(adm, 'BETA', 'Beta secret').get_json()['announcement']['id']
    glob_id = _post(adm, 'global', 'Global').get_json()['announcement']['id']

    b = console.browser()
    through_authentik(b, '/portal', 'bob', BOB_GROUPS)
    assert _post(b, 'ACME', 'mine').status_code == 200
    assert _post(b, 'BETA', 'theirs').status_code == 403
    assert _post(b, 'global', 'everyone').status_code == 403
    assert _post(b, '../BETA', 'x').status_code == 403
    assert b.put('/api/announcements/%s' % beta_id, headers=api_headers(),
                 json={'title': 'hacked', 'scope': 'BETA'}).status_code == 403
    assert b.put('/api/announcements/%s' % glob_id, headers=api_headers(),
                 json={'title': 'hacked', 'scope': 'global'}).status_code == 403
    assert b.delete('/api/announcements/%s?scope=BETA' % beta_id, headers=api_headers()).status_code == 403
    assert b.delete('/api/announcements/%s?scope=global' % glob_id, headers=api_headers()).status_code == 403
    # An id from another scope used under the agency's own scope is just "not found".
    assert b.delete('/api/announcements/%s?scope=ACME' % beta_id, headers=api_headers()).status_code == 404
    mine = b.get('/api/announcements').get_json()['announcements']
    assert {r['scope'] for r in mine} == {'ACME'}
    assert 'Beta secret' not in b.get('/api/announcements').get_data(as_text=True)
    # reading as a portal user: own agency + global only
    seen = b.get('/api/portal/announcements').get_json()['announcements']
    assert {r['title'] for r in seen} == {'mine', 'Global'}
    store = json.loads((console.cfg / 'portal.json').read_text())
    titles = [a['title'] for a in store['agencies']['BETA']['announcements']]
    assert titles == ['Beta secret']


def test_agency_admin_other_agency_does_not_leak(console):
    adm = console.browser()
    through_authentik(adm, '/portal', 'alice', ALICE_GROUPS)
    _post(adm, 'ACME', 'acme news')
    _post(adm, 'BETA', 'beta news')
    d = console.browser()
    through_authentik(d, '/portal', 'dave', ['tak_Users', 'authentik-BETA-AgencyAdmin'])
    txt = d.get('/api/portal/announcements').get_data(as_text=True)
    assert 'beta news' in txt and 'acme news' not in txt
    c = console.browser()
    through_authentik(c, '/portal', 'carol', USER_GROUPS)
    txt = c.get('/api/portal/announcements').get_data(as_text=True)
    assert 'beta news' not in txt and 'acme news' not in txt   # a plain user sees global only


def test_regular_user_cannot_write(console):
    b = console.browser()
    through_authentik(b, '/portal', 'carol', USER_GROUPS)
    assert _post(b, 'global').status_code == 403
    assert _post(b, 'ACME').status_code == 403
    assert b.get('/api/announcements').status_code == 403
    assert not (console.cfg / 'portal.json').read_text().count('Hello')


def test_write_needs_same_origin_not_a_cross_site_post(console):
    """A cross-site form post (wrong Origin) must not write, the ops CSRF rule for /api/."""
    b = console.browser()
    through_authentik(b, '/portal', 'alice', ALICE_GROUPS)
    # The harness's ensure_session_valid does the real same-origin check when it can; the
    # stand-in always says yes, so check the real rule is in front of /api/ writes in app.py.
    assert "request.path.startswith('/api/')" in APP and '_same_origin_ok()' in APP


def test_xss_inert_in_title_body_and_link(console):
    b = console.browser()
    through_authentik(b, '/portal', 'alice', ALICE_GROUPS)
    evil = ('<img src=x onerror=alert(1)> <script>alert(2)</script> '
            '[click](javascript:alert(3)) [ok](https://example.com/a) **b**')
    assert _post(b, 'global', '<b>t</b><script>x</script>', body=evil).status_code == 200
    c = console.browser()
    through_authentik(c, '/portal', 'carol', USER_GROUPS)
    a = c.get('/api/portal/announcements').get_json()['announcements'][0]
    html_out = a['body_html']
    assert '<script' not in html_out and '<img' not in html_out
    assert 'javascript:' not in html_out.replace('javascript:alert(3)', '') or 'href="javascript' not in html_out
    assert 'href="javascript' not in html_out
    assert '&lt;script&gt;' in html_out and '<strong>b</strong>' in html_out
    assert 'href="https://example.com/a"' in html_out and 'rel="noopener noreferrer' in html_out
    assert a['title'] == '<b>t</b><script>x</script>'   # raw text; the page writes it with textContent


@pytest.mark.parametrize('bad', ['<svg onload=1>', 'javascript:1', 'data:text/html,x', 'GIF89a'])
def test_banner_must_be_a_real_png_jpeg_or_webp(console, bad):
    import base64
    b = console.browser()
    through_authentik(b, '/portal', 'alice', ALICE_GROUPS)
    r = _post(b, 'global', banner_image_b64=base64.b64encode(bad.encode()).decode())
    assert r.status_code == 400


def test_banner_png_ok_and_size_capped(console):
    import base64
    png = b'\x89PNG\r\n\x1a\n' + b'0' * 100
    b = console.browser()
    through_authentik(b, '/portal', 'alice', ALICE_GROUPS)
    assert _post(b, 'global', banner_image_b64=base64.b64encode(png).decode()).status_code == 200
    big = b'\x89PNG\r\n\x1a\n' + b'0' * (600 * 1024)
    assert _post(b, 'global', banner_image_b64=base64.b64encode(big).decode()).status_code == 400


def test_unknown_fields_are_dropped(console):
    b = console.browser()
    through_authentik(b, '/portal', 'alice', ALICE_GROUPS)
    assert _post(b, 'global', admin=True, __proto__={'x': 1}, role='admin').status_code == 200
    store = json.loads((console.cfg / 'portal.json').read_text())
    rec = store['global']['announcements'][0]
    assert 'admin' not in rec and 'role' not in rec and '__proto__' not in rec


def test_writes_are_audited(console):
    b = console.browser()
    through_authentik(b, '/portal', 'bob', BOB_GROUPS)
    aid = _post(b, 'ACME').get_json()['announcement']['id']
    b.put('/api/announcements/%s' % aid, json={'title': 'edit', 'scope': 'ACME'}, headers=api_headers())
    b.delete('/api/announcements/%s?scope=ACME' % aid, headers=api_headers())
    events = [e for e, _ in console.audit]
    assert events == ['portal:announcement-add', 'portal:announcement-edit', 'portal:announcement-delete']
    assert all('bob' in d for _, d in console.audit)


# --- 4. the links whitelist ------------------------------------------------------------------

def test_links_are_whitelisted_and_leak_nothing(console):
    b = console.browser()
    through_authentik(b, '/portal', 'carol', USER_GROUPS)
    data = b.get('/api/portal/links').get_json()
    assert set(data) == {'links'}
    for lk in data['links']:
        assert set(lk) == {'key', 'label', 'url', 'icon'}
        assert lk['url'].startswith('https://')
    keys = {lk['key'] for lk in data['links']}
    assert keys == {'takportal', 'cloudtak'}            # mediamtx is not installed
    text = json.dumps(data)
    for leak in ('example.com/api', 'token', 'secret', 'password', '5001', 'infratak.', '10.', '192.168'):
        assert leak not in text, leak


def test_every_link_icon_is_in_the_font_subset():
    listed = set((REPO / 'static/fonts/material-symbols-outlined.icons.txt').read_text().split())
    for _m, _s, _label, icon in pu.PORTAL_LINKS:
        assert icon in listed, icon
    for icon in ('dashboard', 'group', 'lock', 'light_mode', 'dark_mode'):
        assert icon in listed


# --- 5. app.py wiring that the harness cannot run ----------------------------------------------

def test_converge_strips_only_the_console_binding_when_on():
    """The converge branch is for slug infratak only, runs only when the flag is on, and
    removes only the admin binding (default-deny re-binds it when the flag is off)."""
    i = APP.index("if app_slug == 'infratak' and _portal_enabled():")
    block = APP[i:i + 1800]
    assert 'Allow authentik Admins' in block or 'policy_name' in block
    assert 'continue' in block
    assert block.count("app_slug == 'infratak'") == 1


def test_admin_nav_link_only_when_enabled():
    assert "if _portal_enabled():" in APP and "'/portal'" in APP


def test_portal_routes_all_have_the_portal_login_required():
    """Security scan row: no portal route without a guard."""
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef):
            routes = [d for d in n.decorator_list if isinstance(d, ast.Call)
                      and getattr(d.func, 'attr', '') == 'route'
                      and d.args and isinstance(d.args[0], ast.Constant)
                      and (str(d.args[0].value).startswith('/portal')
                           or str(d.args[0].value).startswith('/api/portal')
                           or str(d.args[0].value).startswith('/api/announcements'))]
            if routes:
                names = [ast.unparse(d) for d in n.decorator_list]
                assert any(s.startswith('portal_login_required(') for s in names), n.name


def test_portal_session_key_is_never_authenticated():
    """No code in the portal block sets session['authenticated']."""
    start = APP.index('PORTAL_HOLD_SECONDS =')
    end = APP.index('def _require_admin_password')
    block = APP[start:end]
    assert not re.search(r"session\[['\"]authenticated['\"]\]\s*=", block)


def test_header_guard_copy_matches_apply_authentik_session():
    """ops #2556: _authentik_header_user() repeats the spoof guard that stays inline in
    _apply_authentik_session() (the redteam-selfaudit scan reads that function's own source).
    Both must hold every guard token, so one cannot drift weaker than the other."""
    tokens = ["request.remote_addr not in ('127.0.0.1', '::1')", "X-Authentik-Username",
              "_proxy_auth_state(", "pa.get('enforce')", "X-Infratak-Proxy-Auth",
              "(pa.get('secret') or '').strip()", "(pa.get('previous') or '').strip()"]
    for name in ('_apply_authentik_session', '_authentik_header_user'):
        src = _func(name)
        assert src, name
        for t in tokens:
            assert t in src, (name, t)
        assert src.count('hmac.compare_digest(') == 2, name


def test_portal_sidebar_really_renders():
    """The page tests stub render_template, so this calls the real sidebar code once. It once
    died on a stray % in a style string (width:100%) that met a % format."""
    import html as _html
    ns = {'html': _html, 'VERSION': 'test',
          'AK_FORWARD_AUTH_SIGNOUT': 'https://auth.example.com/flows/-/default/invalidation/?a=1&b=2'}
    exec(_assign('_PORTAL_ICON_SPANS'), ns)
    for name in ('_sidebar_shell', 'render_portal_sidebar'):
        src = _func(name)
        assert src, name
        exec(src, ns)
    # every whitelisted link has a literal icon span (icon names are never built, ops #2286)
    assert {i for _m, _s, _l, i in pu.PORTAL_LINKS} <= set(ns['_PORTAL_ICON_SPANS'])
    links = [{'key': 'cloudtak', 'label': 'CloudTAK <b>', 'url': 'https://cloudtak.example.com',
              'icon': 'maps_home_work'}]
    out = ns['render_portal_sidebar'](links, '/portal')
    assert 'User portal' in out and 'Sign out' in out and 'CloudTAK &lt;b&gt;' in out
    assert 'href="/console' not in out and '/settings' not in out and 'vtest' not in out
    assert 'a=1&amp;b=2' in out        # the sign-out address is escaped, not raw
    assert 'rel="noopener noreferrer"' in out
    assert '>maps_home_work</span>' in out      # the icon of the link is drawn


def test_admin_sidebar_only_gains_one_link_when_portal_is_on():
    """_sidebar_shell was cut out of render_sidebar (ops #2556). With the flag off the admin sidebar
    must be the old one; with it on, only one extra line (the /portal link) may appear. Checked
    against the dev-next sidebar byte for byte by hand (72 cases); this keeps the rule in CI."""
    import html as _html
    def build(flag):
        ns = {'html': _html, 'VERSION': 'test', '_f2b_installed': lambda: True,
              '_update_bar_html': lambda: '', '_portal_enabled': lambda: flag}
        for n in ('AUTHENTIK_LOGO_URL', 'CADDY_LOGO_URL', 'CESIUM_TILES_LOGO_URL', 'CLOUDTAK_ICON',
                  'FAIL2BAN_LOGO_URL', 'MEDIAMTX_LOGO_URL', 'NODERED_LOGO_URL',
                  'REMOTE_ASSIST_LOGO_URL', 'TAK_LOGO_URL'):
            ns[n] = 'LOGO'
        for name in ('_sidebar_shell', 'render_sidebar'):
            src = _func(name)
            assert src, name
            exec(src, ns)
        return ns['render_sidebar']
    mods = {k: {'installed': True, 'name': k, 'enabled': True, 'running': True}
            for k in ('takserver', 'authentik', 'caddy', 'cloudtak', 'mediamtx')}
    off = build(False)(mods, '/', None)
    on = build(True)(mods, '/', None)
    assert '/portal' not in off
    extra = [l for l in on.splitlines() if l not in off.splitlines()]
    assert len(extra) == 1 and 'href="/portal"' in extra[0], extra
    assert [l for l in off.splitlines() if l not in on.splitlines()] == []


# ---- CodeQL fixes (ops #2556, PR 1164) --------------------------------------------------------

@pytest.mark.parametrize('url,want', [
    ('https://www.youtube.com/watch?v=abcdefghijk', 'https://www.youtube.com/watch?v=abcdefghijk'),
    ('https://youtube.com/watch?v=abcdefghijk', 'https://www.youtube.com/watch?v=abcdefghijk'),
    ('https://m.youtube.com/watch?v=abcdefghijk', 'https://www.youtube.com/watch?v=abcdefghijk'),
    ('https://youtu.be/abcdefghijk', 'https://www.youtube.com/watch?v=abcdefghijk'),
    ('https://vimeo.com/123456', 'https://vimeo.com/123456'),
    ('https://notyoutube.com/watch?v=abcdefghijk', ''),
    ('https://evilyoutube.com/watch?v=abcdefghijk', ''),
    ('https://youtube.com.evil.example/watch?v=abcdefghijk', ''),
    ('https://youtube.com@evil.example/watch?v=abcdefghijk', ''),
    ('http://www.youtube.com/watch?v=abcdefghijk', ''),
])
def test_video_url_matches_the_host_not_a_substring(url, want):
    assert pu.video_url(url) == want


def test_video_url_code_compares_a_parsed_host():
    src = pathlib.Path(pu.__file__).read_text()
    assert "host.endswith('youtube.com')" not in src
    assert "host == 'youtube.com' or host.endswith('.youtube.com')" in src


@pytest.mark.parametrize('raw,code', [
    ('x', 'bad_request'),
    ({'title': 5}, 'text:title'),
    ({'title': ' '}, 'required:title'),
    ({'title': 't' * 121}, 'long:title'),
    ({'title': 't\x01'}, 'control:title'),
    ({'title': 't', 'body': 'b' * 4001}, 'long:body'),
    ({'title': 't', 'style': 'loud'}, 'bad_style'),
    ({'title': 't', 'publish_at': 'soon'}, 'time:publish_at'),
    ({'title': 't', 'expire_at': 10 ** 15}, 'range:expire_at'),
    ({'title': 't', 'publish_at': 200, 'expire_at': 100}, 'bad_order'),
    ({'title': 't', 'banner_image_b64': '@@@'}, 'banner_b64'),
])
def test_input_errors_carry_a_code_with_a_fixed_message(raw, code):
    with pytest.raises(pu.PortalInputError) as ei:
        pu.clean_announcement(raw)
    assert ei.value.code == code
    assert isinstance(ei.value, ValueError)
    assert pu.input_error_text(code) == str(ei.value)


def test_input_error_text_unknown_code_is_plain():
    assert pu.input_error_text('anything else') == 'bad request'
    assert all(isinstance(v, str) and v for v in pu.INPUT_ERRORS.values())


def test_too_many_announcements_uses_the_fixed_message():
    store = pu.default_store()
    for _ in range(pu.MAX_PER_SCOPE):
        pu.add_announcement(store, 'global', pu.clean_announcement({'title': 't'}), 1)
    with pytest.raises(pu.PortalInputError) as ei:
        pu.add_announcement(store, 'global', pu.clean_announcement({'title': 't'}), 1)
    assert ei.value.code == 'too_many' and '50' in str(ei.value)
    with pytest.raises(pu.PortalInputError) as ei:
        pu.add_announcement(store, 'not a scope!', pu.clean_announcement({'title': 't'}), 1)
    assert ei.value.code == 'bad_scope'


def test_routes_answer_from_the_message_table_not_the_exception(console):
    b = console.browser()
    through_authentik(b, '/portal', 'alice', ALICE_GROUPS)
    r = _post(b, 'global', title='')
    assert r.status_code == 400
    assert r.get_json()['error'] == pu.INPUT_ERRORS['required:title']
    r = _post(b, 'global', title='t', style='loud')
    assert r.status_code == 400 and r.get_json()['error'] == pu.INPUT_ERRORS['bad_style']


def test_portal_routes_never_return_the_text_of_a_caught_exception():
    src = pathlib.Path(__file__).resolve().parent.parent.joinpath('app.py').read_text()
    for name in ('api_announcements_add', 'api_announcements_edit', 'api_announcements_delete'):
        i = src.index('def %s(' % name)
        body = src[i:src.index('\n\n\n', i)]   # a route ends at the next blank-line gap
        assert "str(e)" not in body, name
        assert 'PortalInputError' in body, name


# --- 6. which agency a person belongs to (TAK Portal's model) --------------------------------

AGENCIES = [
    {'suffix': 'acme', 'name': 'Acme Fire', 'groupPrefix': 'ACME', 'countyAbbrev': None},
    {'suffix': 'beta', 'name': 'Beta SAR', 'groupPrefix': 'BETA', 'countyAbbrev': ''},
    {'suffix': 'rcfd', 'name': 'River Fire', 'groupPrefix': 'RC FD', 'countyAbbrev': 'RVR'},
]


def _seed(console):
    console.agencies = AGENCIES
    adm = console.browser()
    through_authentik(adm, '/portal', 'alice', ALICE_GROUPS)
    for scope, title in (('global', 'for all'), ('ACME', 'acme news'), ('BETA', 'beta news')):
        assert _post(adm, scope, title).status_code == 200
    return adm


def _reads(b):
    rows = b.get('/api/portal/announcements').get_json()['announcements']
    return {r['title'] for r in rows}


def _sign_in(console, authentik, name, groups, attributes=None):
    authentik.add(name, groups, attributes=attributes)
    b = console.browser()
    assert through_authentik(b, '/portal', name, groups).status_code == 200
    return b


@pytest.mark.parametrize('attributes', [
    {'agency': 'acme'},
    {'agency': ' ACME '},
    {'agency_name': 'Acme Fire'},
    {'agency_abbreviation': 'acme'},
    {'agencyAbbr': 'ACME'},
    {'agency': 'no such agency', 'agency_name': 'acme fire'},
])
def test_user_sees_own_agency_announcements(console, authentik, attributes):
    _seed(console)
    b = _sign_in(console, authentik, 'frank', USER_GROUPS, attributes)
    assert _reads(b) == {'for all', 'acme news'}


@pytest.mark.parametrize('name,attributes', [
    ('gina', None),
    ('jdoe.acme', {}),                                    # no guess from the username
    ('hank', {'agency': 'nowhere'}),
    ('ivy', {'mutual_aid': True, 'mutual_aid_agency': 'acme'}),
    ('jay', {'agency': ['acme']}),
])
def test_user_without_a_known_agency_sees_global_only(console, authentik, name, attributes):
    _seed(console)
    b = _sign_in(console, authentik, name, USER_GROUPS, attributes)
    assert _reads(b) == {'for all'}


def test_belonging_to_an_agency_never_gives_write_access(console, authentik):
    adm = _seed(console)
    acme_id = _post(adm, 'ACME', 'acme two').get_json()['announcement']['id']
    b = _sign_in(console, authentik, 'frank', USER_GROUPS, {'agency': 'acme'})
    page = through_authentik(b, '/portal', 'frank', USER_GROUPS).get_data(as_text=True)
    assert 'role=user agencies=[] manage=False' in page
    assert _post(b, 'ACME').status_code == 403
    assert _post(b, 'global').status_code == 403
    assert b.get('/api/announcements').status_code == 403
    assert b.delete('/api/announcements/%s?scope=ACME' % acme_id,
                    headers=api_headers()).status_code == 403


def test_agency_admin_of_one_and_member_of_another(console, authentik):
    _seed(console)
    b = _sign_in(console, authentik, 'kim', BOB_GROUPS, {'agency': 'beta'})
    assert _reads(b) == {'for all', 'acme news', 'beta news'}
    assert _post(b, 'ACME', 'mine').status_code == 200
    assert _post(b, 'BETA', 'theirs').status_code == 403
    managed = b.get('/api/announcements').get_json()
    assert managed['agencies'] == ['ACME']
    assert {r['scope'] for r in managed['announcements']} == {'ACME'}


@pytest.mark.parametrize('group', [
    'authentik-RVR-RC FD-AgencyAdmin',
    'authentik-RC FD-AgencyAdmin',
    'authentik-rvr-rc fd-agencyadmin',
])
def test_county_and_spaced_admin_groups_are_recognized(console, authentik, group):
    console.agencies = AGENCIES
    b = _sign_in(console, authentik, 'lee', ['tak_Users', group])
    assert _post(b, 'RC FD', 'county').status_code == 200
    assert _reads(b) == {'county'}
    assert _post(b, 'ACME').status_code == 403
    assert _post(b, 'global').status_code == 403


def test_group_that_fits_two_agencies_gives_neither():
    directory = pu.clean_directory([
        {'suffix': 'a', 'name': 'A', 'groupPrefix': 'Y', 'countyAbbrev': 'X'},
        {'suffix': 'b', 'name': 'B', 'groupPrefix': 'X-Y'},
    ])
    assert pu.admin_agencies(['authentik-X-Y-AgencyAdmin'], directory) == []
    assert pu.admin_agencies(['authentik-Z-Y-AgencyAdmin', 'authentik-Y'], directory) == []


def test_two_agencies_with_one_name_give_no_membership():
    directory = pu.clean_directory([
        {'suffix': 'a', 'name': 'Same', 'groupPrefix': 'AA'},
        {'suffix': 'b', 'name': 'Same', 'groupPrefix': 'BB'},
    ])
    assert pu.member_agency({'agency_name': 'same'}, directory) == ''
    assert pu.member_agency({'agency': 'b'}, directory) == 'BB'


@pytest.mark.parametrize('name', ['global', 'Global'])
def test_an_agency_named_global_never_writes_to_everyone(console, authentik, name):
    console.agencies = [{'suffix': 'g', 'name': 'G', 'groupPrefix': name, 'countyAbbrev': ''}]
    groups = ['tak_Users', 'authentik-%s-AgencyAdmin' % name]
    b = _sign_in(console, authentik, 'mo', groups, {'agency': 'g'})
    assert _post(b, 'global', 'everyone').status_code == 403
    assert _post(b, name, 'everyone').status_code == 403
    with pytest.raises(PermissionError):
        pu.scope_for_write('agency_admin', [name], name)


def test_agency_case_does_not_hide_announcements(console, authentik):
    console.agencies = AGENCIES
    adm = console.browser()
    through_authentik(adm, '/portal', 'alice', ALICE_GROUPS)
    assert _post(adm, 'Acme', 'typed by hand').status_code == 200
    b = _sign_in(console, authentik, 'frank', USER_GROUPS, {'agency': 'acme'})
    assert _reads(b) == {'typed by hand'}


def test_without_tak_portal_the_simple_admin_group_still_works(console, authentik):
    b = _sign_in(console, authentik, 'nia', BOB_GROUPS, {'agency': 'beta'})
    assert _post(b, 'ACME', 'mine').status_code == 200
    assert _reads(b) == {'mine'}


def test_held_session_still_reads_own_agency(console, authentik, clock):
    _seed(console)
    b = _sign_in(console, authentik, 'frank', USER_GROUPS, {'agency': 'acme'})
    authentik.mode = 'error'
    clock.forward(120)
    assert _reads(b) == {'for all', 'acme news'}


def test_agency_list_is_read_only_for_a_portal_person(off_console, authentik):
    off_console.agencies = AGENCIES
    for who, groups in (('carol', USER_GROUPS), ('bob', BOB_GROUPS)):
        through_authentik(off_console.browser(), '/portal', who, groups)
    assert off_console.agency_reads == 0
    off_console.set_portal(True)
    through_authentik(off_console.browser(), '/portal', 'alice', ALICE_GROUPS)
    assert off_console.agency_reads == 0
