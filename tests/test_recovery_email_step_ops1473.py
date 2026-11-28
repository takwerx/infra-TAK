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
"""Fresh-install step: set the akadmin and webadmin recovery emails, each typed twice (ops #1473).

akadmin and webadmin are born with made-up emails, so "Forgot password?" reaches nobody. The TAK
Server page now shows a card that asks for a real address for each account, typed twice, with a
green check when the two match. The card saves through the SAME route the Authentik page uses
(`/api/authentik/admin-email`); that route gains one optional field, `email_confirm`, so the
server refuses a mismatch too.

Server tests run the real functions from app.py against a fake Authentik. Page tests run the
card's own JavaScript (the pure functions between the RE-PURE markers) in node.
"""

import ast
import json
import pathlib
import re
import shutil
import subprocess
import threading
import time
import types
import urllib.request

import pytest
from flask import Flask, jsonify, request

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
PAGE = (REPO / 'templates' / 'takserver.html').read_text(encoding='utf-8')
TREE = ast.parse(APP)
FUNCS = {n.name: n for n in TREE.body if isinstance(n, ast.FunctionDef)}
ASSIGNS = {}
for _n in TREE.body:
    if isinstance(_n, ast.Assign) and len(_n.targets) == 1 and isinstance(_n.targets[0], ast.Name):
        ASSIGNS[_n.targets[0].id] = _n

FQDN = 'tak.example.org'


def _src(node):
    return ast.get_source_segment(APP, node)


class World:
    """Fake Authentik users + a settings dict shared by every stub."""

    def __init__(self, webadmin_email=f'webadmin@{FQDN}', akadmin_email='admin@takwerx.local', settings=None):
        self.users = {'webadmin': {'pk': 7, 'username': 'webadmin', 'email': webadmin_email},
                      'akadmin': {'pk': 8, 'username': 'akadmin', 'email': akadmin_email}}
        self.settings = {'fqdn': FQDN}
        self.settings.update(settings or {})
        self.patches = []
        self.audits = []

    def ak_get(self, ak_url, path, headers):
        m = re.search(r'username=(\w+)', path)
        u = self.users.get(m.group(1)) if m else None
        return {'results': [dict(u)] if u else []}

    def ak_call(self, url, headers=None, data=None, method='GET', **kw):
        pk = int(re.search(r'/users/(\d+)/', url).group(1))
        body = json.loads(data.decode())
        self.patches.append((pk, method, body))
        for u in self.users.values():
            if u['pk'] == pk:
                u.update(body)


@pytest.fixture
def mod(monkeypatch):
    world = World()
    flask_app = Flask(__name__)
    g = {
        'json': json, 'time': time, 're': re, 'threading': threading, 'os': __import__('os'),
        'request': request, 'jsonify': jsonify, 'login_required': lambda f: f,
        'AK_ACTION_NEEDED': 'Action needed:',
        'load_settings': lambda: dict(world.settings),
        'save_settings': lambda s: setattr(world, 'settings', dict(s)),
        '_w1_ak_ctx': lambda: ('http://ak.test', {'Authorization': 'x'}, dict(world.settings)),
        '_w1_ak_get': world.ak_get,
        '_ak_api_call': world.ak_call,
        '_get_authentik_base_url': lambda s: 'https://auth.example.org',
        'audit': lambda ev, detail='', force=False: world.audits.append((ev, detail)),
    }
    for name in ('_AUTHENTIK_RECOVERABLE_USERS', '_AK_ADMIN_PLACEHOLDER_EMAILS', '_AK_ADMIN_EMAIL_RE',
                 'WEBADMIN_EMAIL_CACHE_S', 'WEBADMIN_EMAIL_REMIND_S', '_webadmin_email_lock',
                 '_webadmin_email_state'):
        exec(_src(ASSIGNS[name]), g)
    for name in ('_ak_admin_email_is_placeholder', 'authentik_admin_email_api', '_webadmin_email_status'):
        exec(_src(FUNCS[name]), g)
    real_exists = g['os'].path.exists
    monkeypatch.setattr(g['os'].path, 'exists', lambda p: True if p == '/opt/tak' else real_exists(p))

    def post(body):
        with flask_app.test_request_context('/x', method='POST', json=body):
            rv = g['authentik_admin_email_api']()
        resp, code = (rv if isinstance(rv, tuple) else (rv, 200))
        return code, resp.get_json()

    return types.SimpleNamespace(world=world, g=g, post=post)


# ---- server: the typed-twice check ---------------------------------------------------------------

def test_matching_pair_is_saved_for_both_accounts(mod):
    for user, addr in (('akadmin', 'chief@agency.gov'), ('webadmin', 'ops@agency.gov')):
        code, body = mod.post({'user': user, 'email': addr, 'email_confirm': addr})
        assert code == 200 and body['success'] is True
    assert mod.world.users['akadmin']['email'] == 'chief@agency.gov'
    assert mod.world.users['webadmin']['email'] == 'ops@agency.gov'
    # only the email field is written
    assert all(set(body) == {'email'} for _pk, _m, body in mod.world.patches)


def test_a_mismatch_is_refused_and_writes_nothing(mod):
    code, body = mod.post({'user': 'webadmin', 'email': 'chief@agency.gov', 'email_confirm': 'chief@agency.org'})
    assert code == 400 and body['success'] is False and 'match' in body['message']
    assert mod.world.patches == []
    assert mod.world.users['webadmin']['email'] == f'webadmin@{FQDN}'


@pytest.mark.parametrize('confirm', ['', None, '   '])
def test_an_empty_confirmation_is_a_mismatch(mod, confirm):
    code, body = mod.post({'user': 'webadmin', 'email': 'chief@agency.gov', 'email_confirm': confirm})
    assert code == 400 and mod.world.patches == []


def test_whitespace_around_a_matching_pair_is_ignored(mod):
    code, _ = mod.post({'user': 'webadmin', 'email': ' chief@agency.gov ', 'email_confirm': 'chief@agency.gov'})
    assert code == 200
    assert mod.world.users['webadmin']['email'] == 'chief@agency.gov'


def test_the_matching_pair_still_has_to_be_a_real_address(mod):
    for addr in ('admin@takwerx.local', f'webadmin@{FQDN}', 'not-an-address'):
        code, body = mod.post({'user': 'webadmin', 'email': addr, 'email_confirm': addr})
        assert code == 400 and body['success'] is False
    assert mod.world.patches == []


def test_the_authentik_page_call_without_a_confirmation_still_works(mod):
    # The Authentik page sends no email_confirm; it must behave exactly as before.
    code, body = mod.post({'user': 'webadmin', 'email': 'chief@agency.gov'})
    assert code == 200 and body['success'] is True


def test_banner_state_clears_after_the_webadmin_save_and_not_after_akadmin(mod):
    assert mod.g['_webadmin_email_status'](force=True)['needs_action'] is True
    mod.post({'user': 'akadmin', 'email': 'it@agency.gov', 'email_confirm': 'it@agency.gov'})
    assert mod.g['_webadmin_email_status']()['needs_action'] is True     # akadmin save leaves it alone
    mod.post({'user': 'webadmin', 'email': 'chief@agency.gov', 'email_confirm': 'chief@agency.gov'})
    assert mod.g['_webadmin_email_status']()['needs_action'] is False    # forced fresh by the save


def test_a_box_with_real_emails_is_not_overwritten_by_a_replay_of_the_step(mod):
    # The card only lists made-up addresses. A stale tab that posts anyway gets a refusal and
    # nothing is written (the Authentik page, which sends no email_confirm, still changes it).
    mod.world.users['webadmin']['email'] = 'real@agency.gov'
    mod.world.users['akadmin']['email'] = 'it@agency.gov'
    for user in ('webadmin', 'akadmin'):
        code, body = mod.post({'user': user, 'email': 'other@agency.gov', 'email_confirm': 'other@agency.gov'})
        assert code == 409 and body['success'] is False and 'already has' in body['message']
    assert mod.world.patches == []
    code, _ = mod.post({'user': 'webadmin', 'email': 'other@agency.gov'})       # Authentik page path
    assert code == 200 and mod.world.users['webadmin']['email'] == 'other@agency.gov'


def test_a_kept_webadmin_address_is_not_overwritten_by_the_step(mod):
    # The operator said this made-up-looking address receives mail (webadmin_email_ack).
    mod.world.settings['webadmin_email_ack'] = f'webadmin@{FQDN}'
    code, body = mod.post({'user': 'webadmin', 'email': 'other@agency.gov', 'email_confirm': 'other@agency.gov'})
    assert code == 409 and mod.world.patches == []


# ---- server: which accounts the status read marks (email_ack) ------------------------------------

@pytest.fixture
def status(monkeypatch):
    world = World()

    class _Resp:
        def __init__(self, body):
            self._b = body

        def read(self):
            return json.dumps(self._b).encode()

    def fake_urlopen(req, timeout=0):
        m = re.search(r'search=(\w+)', req.full_url)
        u = world.users.get(m.group(1)) if m else None
        return _Resp({'results': [dict(u, is_active=True, is_superuser=True)] if u else []})

    monkeypatch.setattr(urllib.request, 'urlopen', fake_urlopen)
    g = {
        'json': json, 're': re, 'load_settings': lambda: dict(world.settings),
        '_get_authentik_env_value': lambda s, k: 'tok',
        '_get_authentik_api_url': lambda s: 'http://ak.test',
        '_authentik_smtp_configured': lambda: False,
    }
    for name in ('_AUTHENTIK_RECOVERABLE_USERS', '_AK_ADMIN_PLACEHOLDER_EMAILS'):
        exec(_src(ASSIGNS[name]), g)
    for name in ('_ak_admin_email_is_placeholder', '_get_authentik_admin_accounts_status'):
        exec(_src(FUNCS[name]), g)
    return types.SimpleNamespace(world=world, run=lambda: g['_get_authentik_admin_accounts_status']())


def _by_user(res):
    return {a['username']: a for a in res['accounts']}


def test_status_marks_both_made_up_emails_and_no_ack(status):
    acc = _by_user(status.run())
    assert acc['akadmin']['email_placeholder'] is True and acc['akadmin']['email_ack'] is False
    assert acc['webadmin']['email_placeholder'] is True and acc['webadmin']['email_ack'] is False


def test_status_marks_a_kept_webadmin_address_as_acknowledged(status):
    status.world.settings['webadmin_email_ack'] = f'webadmin@{FQDN}'
    acc = _by_user(status.run())
    assert acc['webadmin']['email_ack'] is True


def test_a_changed_address_rearms_the_ack(status):
    status.world.settings['webadmin_email_ack'] = f'webadmin@{FQDN}'
    status.world.users['webadmin']['email'] = f'webadmin@other.{FQDN}'
    assert _by_user(status.run())['webadmin']['email_ack'] is False


def test_akadmin_is_never_acknowledged(status):
    status.world.settings['webadmin_email_ack'] = 'admin@takwerx.local'
    assert _by_user(status.run())['akadmin']['email_ack'] is False


def test_status_reports_smtp_so_the_card_can_warn(status):
    assert status.run()['smtp_configured'] is False


# ---- page: the card's own JavaScript, run in node -------------------------------------------------

def _node():
    node = shutil.which('node')
    if node is None:
        pytest.skip('no node on PATH, so the card JavaScript is unexercised')
    return node


def _pure_js():
    m = re.search(r'/\*RE-PURE-START\*/(.*?)/\*RE-PURE-END\*/', PAGE, re.S)
    assert m, 'the card lost its RE-PURE markers'
    return m.group(1)


def _run_js(expr):
    prog = _pure_js() + '\nconsole.log(JSON.stringify(' + expr + '));\n'
    r = subprocess.run([_node(), '-'], input=prog, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-1500:]
    return json.loads(r.stdout)


def test_green_check_only_when_both_entries_match_and_look_like_an_email():
    out = _run_js("""{
      ok:   reRowOk('chief@agency.gov', 'chief@agency.gov'),
      pad:  reRowOk(' chief@agency.gov ', 'chief@agency.gov'),
      diff: reRowOk('chief@agency.gov', 'chief@agency.org'),
      empty:reRowOk('', ''),
      half: reRowOk('chief@agency.gov', ''),
      bad:  reRowOk('chief', 'chief'),
      sp:   reRowOk('a b@agency.gov', 'a b@agency.gov'),
      semi: reRowOk('a@b.com;id', 'a@b.com;id'),
      nodot:reRowOk('a@localhost', 'a@localhost'),
      long: reRowOk('a'.repeat(250)+'@example.org', 'a'.repeat(250)+'@example.org'),
      case: reRowOk('Chief@Agency.gov', 'chief@agency.gov')
    }""")
    assert out == {'ok': True, 'pad': True, 'diff': False, 'empty': False, 'half': False, 'bad': False,
                   'sp': False, 'semi': False, 'nodot': False, 'long': False, 'case': False}


def test_the_card_asks_only_about_accounts_with_a_made_up_email():
    out = _run_js("""{
      both: reNeeds({available:true, accounts:[
        {username:'akadmin', exists:true, email_placeholder:true, email_ack:false},
        {username:'webadmin', exists:true, email_placeholder:true, email_ack:false}]}),
      real: reNeeds({available:true, accounts:[
        {username:'akadmin', exists:true, email_placeholder:false, email_ack:false},
        {username:'webadmin', exists:true, email_placeholder:false, email_ack:false}]}),
      kept: reNeeds({available:true, accounts:[
        {username:'akadmin', exists:true, email_placeholder:false, email_ack:false},
        {username:'webadmin', exists:true, email_placeholder:true, email_ack:true}]}),
      noweb: reNeeds({available:true, accounts:[
        {username:'akadmin', exists:true, email_placeholder:true, email_ack:false},
        {username:'webadmin', exists:false}]}),
      shell: reNeeds({available:true, source:'ak-shell', accounts:[
        {username:'akadmin', exists:true, is_active:true}, {username:'webadmin', exists:true, is_active:true}]}),
      err: reNeeds({available:true, accounts:[
        {username:'akadmin', exists:true, error:'Authentik API 403', email_placeholder:true}]}),
      down: reNeeds({available:false, error:'x', accounts:[]}),
      junk: reNeeds(null),
      stranger: reNeeds({available:true, accounts:[{username:'bob', exists:true, email_placeholder:true}]})
    }""")
    assert out == {'both': ['akadmin', 'webadmin'], 'real': [], 'kept': [], 'noweb': ['akadmin'],
                   'shell': [], 'err': [], 'down': [], 'junk': [], 'stranger': []}


def test_rows_html_holds_two_boxes_per_account_and_nothing_hostile():
    out = _run_js("""{
      html: reRowsHtml(['akadmin', 'webadmin']),
      hostile: reRowsHtml(['x\\');pwn();//', '<img src=x onerror=pwn()>', 'akadmin']),
      none: reRowsHtml([])
    }""")
    html = out['html']
    for u in ('akadmin', 'webadmin'):
        assert f'id="re-{u}-1"' in html and f'id="re-{u}-2"' in html and f'id="re-{u}-ok"' in html
    assert 'value=' not in html                       # never pre-fills the made-up address
    assert out['none'] == ''
    # a name outside the two protected accounts is dropped, not rendered
    assert 'pwn' not in out['hostile'] and '<img' not in out['hostile']
    assert 'id="re-akadmin-1"' in out['hostile']


# ---- page: wiring ---------------------------------------------------------------------------------

def test_the_card_sits_at_the_top_of_the_installed_view_behind_the_authentik_check():
    # Top of the page (above Controls), not below the long LDAP card where a new user would
    # not scroll to it, and only when Authentik is installed.
    card = PAGE.index('id="recovery-email-step"')
    gate = PAGE.rfind("{% if modules.get('authentik', {}).get('installed') %}", 0, card)
    assert gate > PAGE.index('id="tak-signer-row"')
    assert card < PAGE.index('<div class="section-title" style="margin-top:20px">Controls</div>')
    assert card < PAGE.index('LDAP Connected to Authentik')


def test_the_card_starts_hidden_and_the_save_button_starts_off():
    assert re.search(r'id="recovery-email-step" style="display:none', PAGE)
    assert re.search(r'id="re-save-btn" disabled', PAGE)


def test_the_card_saves_through_the_existing_route_and_sends_the_second_copy():
    js = PAGE[PAGE.index('id="recovery-email-step-js"'):]
    js = js[:js.index('</script>')]
    assert "fetch('/api/authentik/admin-email'" in js
    assert 'email_confirm' in js
    assert "fetch('/api/authentik/admin-accounts'" in js
    assert 'onclick=' not in js and 'oninput=' not in js        # handlers are attached in script


def test_the_card_has_no_second_save_route():
    routes = re.findall(r"@app\.route\('(/api/authentik/[^']*email[^']*)'", APP)
    assert sorted(routes) == ['/api/authentik/admin-email', '/api/authentik/webadmin-email-confirm',
                              '/api/authentik/webadmin-email-status']


def test_the_card_stores_nothing_in_settings():
    js = PAGE[PAGE.index('id="recovery-email-step-js"'):]
    js = js[:js.index('</script>')]
    assert 'localStorage' not in js and 'sessionStorage' not in js
    body = _src(FUNCS['authentik_admin_email_api'])
    assert 'save_settings' not in body
