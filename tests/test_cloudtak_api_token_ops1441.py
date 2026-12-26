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
"""The CloudTAK API token TAK Portal needs (ops #1441).

TAK Portal installs CloudTAK plugins through CloudTAK's admin API and needs a token. The console
mints it (a short-lived JWT of a real CloudTAK admin makes CloudTAK create an `etl.` token) and puts
it into TAK Portal's own CloudTAK setting by running the portal's OWN `saveToken` inside its
container. Security's conditions (Nov 28: 1 to 9; Dec 1: S1 to S8) are the tests below.

The script that runs in the portal container is the shipped one (`_CLOUDTAK_API_PORTAL_JS`), run
with node against a stand-in TAK Portal tree built in a temp folder. The stand-in has the same
contract as TAK Portal 2.1.x (verified on its source): settings.json with a `v1:` AES-256-GCM
key in the same file, `saveToken` that checks the `etl.` shape and encrypts, an atomic
`saveSettings`, and an outbound guard that lets only configured or explicitly allowed hosts through.
CloudTAK and the console's settings are faked.
"""

import ast
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

pytestmark = pytest.mark.skipif(shutil.which('node') is None, reason='these tests run the shipped script with node')

MARK = 'MARKERTOKEN1441'
URL = 'https://map.example.org'
OPERATOR = 'etl.OPERATORS.PASTED.TOKEN'

# ── a stand-in for TAK Portal 2.1.x (the parts the script touches) ───────────────────────────
_SETTINGS_SERVICE = r"""
const fs = require('fs'), path = require('path');
const SETTINGS_PATH = path.join(__dirname, '..', 'data', 'settings.json');
function getSettings() { return JSON.parse(fs.readFileSync(SETTINGS_PATH, 'utf8')); }
function saveSettings(s) { const tmp = SETTINGS_PATH + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(s, null, 2)); fs.renameSync(tmp, SETTINGS_PATH); }
module.exports = { SETTINGS_PATH, getSettings, saveSettings };
"""
_CRYPTO = r"""
const crypto = require('crypto'), fs = require('fs'); const S = require('./settings.service');
function key() { return Buffer.from(JSON.parse(fs.readFileSync(S.SETTINGS_PATH, 'utf8')).MUTUAL_AID_ENCRYPTION_KEY, 'hex'); }
function encryptSecret(t) { if (!t) return ''; const iv = crypto.randomBytes(12); const c = crypto.createCipheriv('aes-256-gcm', key(), iv);
  const e = Buffer.concat([c.update(String(t), 'utf8'), c.final()]); return 'v1:' + iv.toString('base64') + ':' + c.getAuthTag().toString('base64') + ':' + e.toString('base64'); }
function decryptSecret(s) { s = String(s || ''); if (!s) return ''; if (!s.startsWith('v1:')) return s; const p = s.split(':');
  const d = crypto.createDecipheriv('aes-256-gcm', key(), Buffer.from(p[1], 'base64')); d.setAuthTag(Buffer.from(p[2], 'base64'));
  return Buffer.concat([d.update(Buffer.from(p[3], 'base64')), d.final()]).toString('utf8'); }
module.exports = { encryptSecret, decryptSecret };
"""
_API = r"""
const S = require('./settings.service'), C = require('./cryptoSecrets'), fs = require('fs'), path = require('path');
function saveToken(token) {
  const clean = String(token || '').trim().replace(/^Bearer\s+/i, '');
  if (fs.existsSync(path.join(__dirname, '..', 'data', 'refuse-save'))) throw new Error('refused ' + clean);
  if (clean && !/^etl\.[A-Za-z0-9._-]+$/.test(clean)) { const e = new Error('That does not look like a CloudTAK API token'); e.name = 'CloudtakApiError'; throw e; }
  S.saveSettings({ ...S.getSettings(), CLOUDTAK_API_TOKEN: clean ? C.encryptSecret(clean) : '' });
}
module.exports = { saveToken };
"""
_OUTBOUND = r"""
const fs = require('fs'), path = require('path');
const d = path.join(__dirname, '..', 'data');
async function guardedFetch(url, init, opts) {
  const calls = path.join(d, 'reach-calls.json');
  const list = fs.existsSync(calls) ? JSON.parse(fs.readFileSync(calls, 'utf8')) : [];
  list.push({ url, allowHosts: (opts && opts.allowHosts) || [], method: init && init.method });
  fs.writeFileSync(calls, JSON.stringify(list));
  const r = JSON.parse(fs.readFileSync(path.join(d, 'reach.json'), 'utf8'));
  if (!r.ok) { const e = new Error('connect failed to ' + url); e.code = r.code; throw e; }
  return { status: r.status };
}
module.exports = { guardedFetch };
"""


def _node(portal, js, stdin=''):
    r = subprocess.run(['node', '-e', js], input=stdin, capture_output=True, text=True, timeout=60, cwd=portal)
    assert r.returncode == 0, r.stderr
    return r.stdout


class Portal:
    """A stand-in TAK Portal folder: services/ + data/settings.json."""

    def __init__(self, root, supported=True):
        self.dir = str(root)
        os.makedirs(os.path.join(self.dir, 'services'))
        os.makedirs(os.path.join(self.dir, 'data'))
        for name, src in (('settings.service.js', _SETTINGS_SERVICE), ('cryptoSecrets.js', _CRYPTO),
                          ('outboundUrl.js', _OUTBOUND)) + ((('cloudtakApi.service.js', _API),) if supported else ()):
            (root / 'services' / name).write_text(src)
        self.write_settings({'MUTUAL_AID_ENCRYPTION_KEY': 'ab' * 32, 'CLOUDTAK_API_URL': '', 'CLOUDTAK_API_TOKEN': '',
                             'CLOUDTAK_URL': 'https://map.example.org', 'AUTHENTIK_TOKEN': 'keep-me', 'OTHER': 'keep'})
        self.reach(True)

    def settings(self):
        return json.loads(pathlib.Path(self.dir, 'data', 'settings.json').read_text())

    def raw_settings(self):
        return pathlib.Path(self.dir, 'data', 'settings.json').read_text()

    def write_settings(self, s):
        pathlib.Path(self.dir, 'data', 'settings.json').write_text(json.dumps(s, indent=2))

    def reach(self, ok, code='ENOTFOUND'):
        pathlib.Path(self.dir, 'data', 'reach.json').write_text(json.dumps({'ok': ok, 'status': 200, 'code': code}))

    def reach_calls(self):
        p = pathlib.Path(self.dir, 'data', 'reach-calls.json')
        return json.loads(p.read_text()) if p.exists() else []

    def refuse_saves(self, on=True):
        p = pathlib.Path(self.dir, 'data', 'refuse-save')
        p.write_text('1') if on else p.unlink()

    def token(self):
        """The saved token, decrypted by the stand-in's own code."""
        return _node(self.dir, "const c=require('./services/cryptoSecrets'),s=require('./services/settings.service');"
                               "process.stdout.write(c.decryptSecret(s.getSettings().CLOUDTAK_API_TOKEN||''))")

    def roll_back(self):
        """TAK Portal goes back to a version older than 2.1.0 by hand: no API connection, its settings file stays as it was."""
        pathlib.Path(self.dir, 'services', 'cloudtakApi.service.js').unlink()

    def roll_forward(self):
        """TAK Portal comes forward to 2.1.x again, with the settings it kept."""
        pathlib.Path(self.dir, 'services', 'cloudtakApi.service.js').write_text(_API)

    def paste(self, token, url=None):
        """An admin pastes a token (and maybe an address) in TAK Portal's own settings page."""
        js = ("const a=require('./services/cloudtakApi.service'),s=require('./services/settings.service');"
              "const i=JSON.parse(require('fs').readFileSync(0,'utf8'));if(i.token)a.saveToken(i.token);"
              "if(i.url)s.saveSettings({...s.getSettings(),CLOUDTAK_API_URL:i.url});")
        _node(self.dir, js, json.dumps({'token': token, 'url': url or ''}))


@pytest.fixture
def portal(tmp_path):
    return Portal(tmp_path / 'portal')


# ── the console side, faked CloudTAK and settings, the real script on the stand-in portal ─────

CONSOLE_NAMES = (
    '_cloudtak_api_hands_off', '_cloudtak_api_fp', '_cloudtak_api_cert_problem', '_cloudtak_api_portal', '_cloudtak_api_headers',
    '_cloudtak_api_rows', '_cloudtak_api_delete_rows', '_cloudtak_api_gone', '_cloudtak_api_gone_saved', '_cloudtak_api_ours_fps', '_cloudtak_api_portal_req',
    '_cloudtak_api_plan', '_cloudtak_api_foreign', '_cloudtak_api_is_good', '_cloudtak_api_set',
    '_cloudtak_api_mint', '_cloudtak_api_take_back', '_cloudtak_api_ensure', '_cloudtak_api_remove',
    '_cloudtak_admin_token', '_caddy_local_ca',
)
CONSOLE_CONSTS = ('CLOUDTAK_API_TOKEN_NAME', 'CLOUDTAK_API_MIN_VERSION', '_CLOUDTAK_API_BASE',
                  '_CLOUDTAK_API_SSL_MODES', '_CLOUDTAK_API_STATE_KEY', '_CLOUDTAK_API_LAST_KEY', '_CLOUDTAK_API_GONE_KEY',
                  '_CLOUDTAK_API_FP_RE', '_CLOUDTAK_API_LOCK', '_CLOUDTAK_API_FOREIGN', '_CLOUDTAK_API_PORTAL_JS')


class Box:
    """CloudTAK and the console's settings, faked, with a log of everything printed, audited, saved,
    run and read, so the marker-token test can read all of it. TAK Portal is the stand-in folder."""

    def __init__(self, portal, admins=('alice', 'bob'), version='14.4.1', fqdn='example.org',
                 ssl_mode='fqdn', remote=False, secret='SIGNINGSECRET', cert_problem='',
                 api_up=True, mint_ok=True, verify_ok=True, portal_running=True):
        self.portal = portal
        self.admins = list(admins)
        self.version = version
        self.settings = {'fqdn': fqdn, 'ssl_mode': ssl_mode}
        self.remote = remote
        self.secret = secret
        self.cert_problem = cert_problem
        self.api_up = api_up
        self.mint_ok = mint_ok
        self.verify_ok = verify_ok
        self.portal_running = portal_running
        self.rows = {}                    # id -> {'username', 'token', 'name'}
        self.next_id = 1
        self.seq = 0
        self.calls = []                   # (method, path, who)
        self.events = []                  # ordered: mint, verify, portal:<action>, delete:<id>
        self.printed = []
        self.audits = []
        self.saves = []
        self.argvs = []                   # every command line handed to the portal container
        self.child_out = []               # everything the portal script printed
        self.crash = None
        self.operator_token = 'etl.OPERATORS.OWN'
        self.portal_dir = str(pathlib.Path(portal.dir).parent)            # a directory that exists
        self.rows[0] = {'username': 'alice', 'token': self.operator_token, 'name': 'my own'}

    # -- fakes ---------------------------------------------------------------------------
    def jwt_email(self, headers):
        seg = headers['Authorization'].split(' ', 1)[1].split('.')[1]
        import base64
        return json.loads(base64.urlsafe_b64decode(seg + '=' * (-len(seg) % 4)))['email']

    def request(self, method, url, payload=None, timeout=25, headers=None):
        path = url.split('127.0.0.1:5000', 1)[1]
        bearer = headers['Authorization'].split(' ', 1)[1]
        if bearer.startswith('etl.'):                       # the new token itself, as TAK Portal would use it
            self.calls.append((method, path, 'token'))
            assert method == 'GET' and path == '/api/user?limit=1', (method, path)
            self.events.append('verify')
            good = self.verify_ok and any(r['token'] == bearer for r in self.rows.values())
            return (True, 200, {'items': []}) if good else (False, 401, {'message': 'bad token'})
        email = self.jwt_email(headers)
        self.calls.append((method, path, email))
        if not self.api_up:
            return False, 0, {'message': 'connection refused'}
        if method == 'GET' and path == '/api/server':
            return True, 200, {'status': 'configured', 'version': self.version}
        if method == 'POST' and path == '/api/profile/token':
            assert email in self.admins, 'a token is made for a real admin profile'
            assert payload == {'name': 'TAK Portal (infra-TAK)'}
            self.events.append('mint')
            if not self.mint_ok:
                return False, 500, {'message': 'broken'}
            self.seq += 1
            tok = f'etl.{MARK}.n{self.seq}.sig'
            i = self.next_id
            self.next_id += 1
            self.rows[i] = {'username': email, 'token': tok, 'name': payload['name']}
            return True, 200, {'id': i, 'name': payload['name'], 'token': tok}
        m = re.fullmatch(r'/api/profile/token/(\d+)', path)
        if method == 'DELETE' and m:
            row = self.rows.get(int(m.group(1)))
            if not row or row['username'] != email:
                return False, 403, {'message': 'only your own'}
            self.events.append(f'delete:{m.group(1)}')
            del self.rows[int(m.group(1))]
            return True, 200, {'status': 200}
        raise AssertionError((method, path))

    def postgis(self, sql):
        assert 'profile_tokens' in sql
        assert "name = 'TAK Portal (infra-TAK)'" in sql
        rows = [(i, r) for i, r in self.rows.items() if r['name'] == 'TAK Portal (infra-TAK)']
        m = re.search(r"= '([0-9a-f]{64})'", sql)
        if m:
            rows = [(i, r) for i, r in rows if hashlib.sha256(r['token'].encode()).hexdigest() == m.group(1)]
        m = re.search(r"<> '([0-9a-f]{64})'", sql)
        if m:
            rows = [(i, r) for i, r in rows if hashlib.sha256(r['token'].encode()).hexdigest() != m.group(1)]
        return [{'id': i, 'username': r['username'], 'fp': hashlib.sha256(r['token'].encode()).hexdigest()}
                for i, r in rows]

    def run(self, argv, input=None, capture_output=True, text=True, timeout=60):
        """The `docker exec -i ... node -e SCRIPT` call: run SCRIPT with node on the stand-in portal."""
        self.argvs.append(list(argv))
        if self.crash:
            raise OSError(self.crash)
        assert argv[:3] == ['docker', 'exec', '-i'] and argv[-3] == 'node' and argv[-2] == '-e', argv
        self.events.append('portal:' + json.loads(input or '{}').get('action', '?'))
        r = subprocess.run(['node', '-e', argv[-1]], input=input, capture_output=True, text=True, timeout=60,
                           cwd=self.portal.dir)
        self.child_out.append(r.stdout + r.stderr)
        return r

    def ns(self):
        ns = {
            'os': os, 're': re, 'json': json, 'hashlib': hashlib, 'hmac': __import__('hmac'),
            'time': __import__('time'), 'ssl': __import__('ssl'), 'socket': __import__('socket'),
            'threading': __import__('threading'), '_b64': __import__('base64'),
            'subprocess': types.SimpleNamespace(run=self.run),
            'load_settings': lambda: json.loads(json.dumps(self.settings)),
            'save_settings': self._save,
            'audit': lambda ev, detail='', force=False: self.audits.append((ev, detail)),
            'print': lambda *a, **k: self.printed.append(' '.join(str(x) for x in a)),
            '_sudo_wrap': lambda cmd: list(cmd),
            '_takportal_web_container': lambda: {'id': 'webid'} if self.portal_running else None,
            '_takportal_dir': lambda: self.portal_dir,
            '_get_cloudtak_deployment_config': lambda s: {'target_mode': 'remote' if self.remote else 'local'},
            '_cloudtak_signing_secret': lambda: self.secret,
            '_cloudtak_running_version': lambda d: self.version,
            '_cloudtak_admin_users': lambda: list(self.admins),
            '_cloudtak_request_json': self.request,
            '_cloudtak_postgis_json': self.postgis,
        }
        consts = [n for n in TREE.body if isinstance(n, ast.Assign)
                  and any(isinstance(t, ast.Name) and t.id in CONSOLE_CONSTS for t in n.targets)]
        for n in consts:
            exec(ast.get_source_segment(APP, n), ns)
        for n in TREE.body:
            if isinstance(n, ast.FunctionDef) and n.name in CONSOLE_NAMES:
                exec(ast.get_source_segment(APP, n), ns)
        ns['_cloudtak_api_cert_problem'] = lambda host: self.cert_problem
        return ns

    def _save(self, s):
        self.saves.append(json.dumps(s))
        self.settings = json.loads(json.dumps(s))

    def ours(self):
        return {i: r for i, r in self.rows.items() if r['name'] == 'TAK Portal (infra-TAK)'}

    def everything(self, *extra):
        """Every place the console could leak a token: its log, audit lines, saved settings, the
        command lines and the script's own output, and the answers. (The portal's own settings.json is
        separate: it holds the token, encrypted.)"""
        return '\n'.join([json.dumps(self.settings), *self.saves, *self.printed,
                          *[f'{a}|{b}' for a, b in self.audits], *[' '.join(a) for a in self.argvs],
                          *self.child_out, *[str(x) for x in extra]])


@pytest.fixture
def box(portal):
    return lambda **kw: Box(portal, **kw)


def _ensure(b, why='test', **kw):
    return b.ns()['_cloudtak_api_ensure'](why, **kw)


# ── the script that runs inside the portal container (S1, S2, S3, S4) ────────────────────────

JS = ast.literal_eval(next(ast.get_source_segment(APP, n).split('=', 1)[1].strip()
                           for n in TREE.body if isinstance(n, ast.Assign)
                           and any(isinstance(t, ast.Name) and t.id == '_CLOUDTAK_API_PORTAL_JS' for t in n.targets)))


def _js(portal, **req):
    r = subprocess.run(['node', '-e', JS], input=json.dumps(req), capture_output=True, text=True, timeout=60,
                       cwd=portal.dir)
    assert r.returncode == 0, r.stderr
    lines = r.stdout.strip().splitlines()
    assert len(lines) == 1, r.stdout
    return json.loads(lines[0]), r.stdout + r.stderr


def _fp(t):
    return hashlib.sha256(t.encode()).hexdigest()


def test_the_script_saves_through_the_portals_own_code_encrypted(portal):
    """S3: saveToken checks and encrypts; the value on disk is `v1:`, not the token, and reads back."""
    token = f'etl.{MARK}.abc.xyz'
    before = portal.settings()
    ans, out = _js(portal, action='save', token=token, url=URL, ours_fps=[])
    assert ans == {'ok': True, 'saved': True, 'error': ''}
    after = portal.settings()
    assert after['CLOUDTAK_API_TOKEN'].startswith('v1:') and token not in portal.raw_settings()
    assert portal.token() == token and after['CLOUDTAK_API_URL'] == URL
    # S1: nothing but the two keys moved
    assert {k for k in after if after[k] != before.get(k)} == {'CLOUDTAK_API_URL', 'CLOUDTAK_API_TOKEN'}
    assert MARK not in out                                           # S2: the script printed no token


def test_the_script_answers_with_yes_or_no_never_the_token(portal):
    portal.paste(OPERATOR, 'https://elsewhere.example.com')
    for action in ('probe', 'save', 'clear'):
        ans, out = _js(portal, action=action, token=f'etl.{MARK}.x', url=URL, ours_fps=[])
        assert OPERATOR not in out and MARK not in out and 'v1:' not in out
        assert all(isinstance(v, (bool, str)) for v in ans.values()), ans


def test_a_token_that_does_not_look_like_one_is_refused_by_the_portals_check(portal):
    ans, _ = _js(portal, action='save', token='not-a-token', url=URL, ours_fps=[])
    assert ans['ok'] is False and 'CloudtakApiError' in ans['error'] and portal.settings()['CLOUDTAK_API_TOKEN'] == ''


def test_a_pasted_token_is_never_replaced_or_cleared(portal):
    """S4: the saved token is ours only when its hash is in ours_fps (compared inside the container)."""
    portal.paste(OPERATOR)
    before = portal.raw_settings()
    ans, _ = _js(portal, action='save', token=f'etl.{MARK}.x', url=URL, ours_fps=[_fp('etl.something.else')])
    assert ans == {'ok': True, 'foreign': True}
    ans, _ = _js(portal, action='clear', url=URL, ours_fps=[_fp('etl.something.else')])
    assert ans['cleared'] is False and ans['foreign'] is True
    assert portal.raw_settings() == before and portal.token() == OPERATOR
    # and with its hash on the list it IS ours
    ans, _ = _js(portal, action='probe', url=URL, ours_fps=[_fp(OPERATOR)])
    assert ans['ours'] is True and ans['has_token'] is True


def test_a_pasted_address_is_never_replaced_even_with_no_token(portal):
    portal.paste('', 'https://my-own-cloudtak.example.com')
    ans, _ = _js(portal, action='save', token=f'etl.{MARK}.x', url=URL, ours_fps=[])
    assert ans == {'ok': True, 'foreign': True}
    assert portal.settings()['CLOUDTAK_API_URL'] == 'https://my-own-cloudtak.example.com' and portal.token() == ''


def test_an_address_we_set_earlier_may_move_with_the_name(portal):
    portal.paste(f'etl.{MARK}.old', 'https://map.old-name.org')
    ans, _ = _js(portal, action='save', token=f'etl.{MARK}.new', url=URL, old_url='https://map.old-name.org',
                 ours_fps=[_fp(f'etl.{MARK}.old')])
    assert ans['saved'] is True and portal.token() == f'etl.{MARK}.new' and portal.settings()['CLOUDTAK_API_URL'] == URL


def test_a_token_the_portal_cannot_decrypt_is_left_alone(portal):
    s = portal.settings()
    s['CLOUDTAK_API_TOKEN'] = 'v1:AAAA:BBBB:CCCC'
    portal.write_settings(s)
    ans, _ = _js(portal, action='probe', url=URL, ours_fps=[_fp('x')])
    assert ans['has_token'] is True and ans['readable'] is False and ans['ours'] is False
    ans, _ = _js(portal, action='save', token=f'etl.{MARK}.x', url=URL, ours_fps=[_fp('x')])
    assert ans.get('foreign') is True and portal.settings()['CLOUDTAK_API_TOKEN'] == 'v1:AAAA:BBBB:CCCC'


def test_a_portal_without_the_api_connection_says_unsupported_and_changes_nothing(tmp_path):
    p = Portal(tmp_path / 'old', supported=False)
    before = p.raw_settings()
    ans, _ = _js(p, action='save', token=f'etl.{MARK}.x', url=URL, ours_fps=[])
    assert ans == {'ok': True, 'supported': False} and p.raw_settings() == before


def test_the_reach_check_allows_only_the_name_it_checks(portal):
    ans, _ = _js(portal, action='reach', url=URL, ours_fps=[])
    assert ans['reach'] is True
    call = portal.reach_calls()[-1]
    assert call['url'] == URL + '/api/server' and call['allowHosts'] == ['map.example.org'] and call['method'] == 'GET'
    portal.reach(False, 'CERT_HAS_EXPIRED')
    ans, _ = _js(portal, action='reach', url=URL, ours_fps=[])
    assert ans['reach'] is False and ans['code'] == 'CERT_HAS_EXPIRED'
    assert portal.token() == '' and portal.settings()['CLOUDTAK_API_URL'] == ''           # a probe saves nothing


# ── the console flow ────────────────────────────────────────────────────────────────────────────

def test_the_token_is_made_for_a_real_admin_and_saved_in_the_portal(box, portal):
    b = box()
    r = _ensure(b)
    assert r['status'] == 'minted'
    ours = b.ours()
    assert len(ours) == 1 and next(iter(ours.values()))['username'] == 'alice'
    tok = next(iter(ours.values()))['token']
    assert portal.token() == tok and portal.settings()['CLOUDTAK_API_URL'] == URL
    assert portal.settings()['CLOUDTAK_API_TOKEN'].startswith('v1:') and tok not in portal.raw_settings()
    st = b.settings['cloudtak_api_state']
    assert st['owner'] == 'alice' and st['token_fp'] == _fp(tok) and tok not in json.dumps(b.settings)
    assert ('cloudtak:takportal-token', 'saved in TAK Portal') in b.audits
    assert not [c for c in b.calls if 'login' in c[1]]                  # no password and no login call
    # S1: every other portal key is untouched
    s = portal.settings()
    assert s['AUTHENTIK_TOKEN'] == 'keep-me' and s['OTHER'] == 'keep' and s['MUTUAL_AID_ENCRYPTION_KEY'] == 'ab' * 32


def test_the_new_token_is_checked_against_cloudtak_before_it_is_saved(box, portal):
    b = box(verify_ok=False)
    r = _ensure(b)
    assert r['status'] == 'error' and 'did not accept' in r['reason']
    assert not b.ours() and portal.token() == '' and 'portal:save' not in b.events
    assert 'cloudtak_api_state' not in b.settings


def test_a_refused_new_token_keeps_the_old_token_the_state_and_says_why(box, portal):
    """Lead gap 2 (ops #1441): a CloudTAK that refuses the new token (a fork with another token format)
    leaves the saved token, our row and our state as they were, and shows one plain line."""
    b = box()
    assert _ensure(b, 'start')['status'] == 'minted'
    old, old_state, raw = portal.token(), json.dumps(b.settings['cloudtak_api_state']), portal.raw_settings()
    old_rows = {i: r['token'] for i, r in b.ours().items()}
    saves = b.events.count('portal:save')
    b.secret = 'A-NEW-SECRET'          # a re-make is due ...
    b.verify_ok = False                # ... and CloudTAK refuses what it made
    r = _ensure(b, 'periodic')
    assert r['status'] == 'error' and 'did not accept' in r['reason'] and r['final'] is False
    assert portal.token() == old and portal.raw_settings() == raw and b.events.count('portal:save') == saves
    assert {i: x['token'] for i, x in b.ours().items()} == old_rows                       # only the new row went
    assert json.dumps(b.settings['cloudtak_api_state']) == old_state
    last = b.settings['cloudtak_api_last']
    assert last['status'] == 'error' and 'did not accept' in last['reason'] and '\n' not in last['reason']


@pytest.mark.parametrize('modules', [['takportal'], ['cloudtak'], ['authentik', 'cloudtak', 'takportal']])
def test_hands_off_means_nothing_is_made_saved_or_deleted_on_its_own(box, portal, modules):
    """Lead gap 1 (ops #1441, ops #1273): with TAK Portal or CloudTAK switched to hands off, the periodic
    check, the start hook and the kicks make no token, write no portal setting and delete nothing, even
    when the portal's setting was wiped. The button still works (the operator asked)."""
    b = box()
    assert _ensure(b, 'start')['status'] == 'minted'
    portal.write_settings({**portal.settings(), 'CLOUDTAK_API_URL': '', 'CLOUDTAK_API_TOKEN': ''})   # wiped
    b.settings['hands_off_modules'] = modules
    wiped, rows, mints, events = portal.raw_settings(), dict(b.ours()), b.events.count('mint'), len(b.events)
    for why in ('periodic', 'console start', 'cloudtak update', 'cloudtak deploy', 'takportal install'):
        r = _ensure(b, why)
        assert r['status'] == 'skipped' and r['final'] is True and 'hands off' in r['reason']
    assert portal.raw_settings() == wiped and b.ours() == rows and b.events.count('mint') == mints
    assert len(b.events) == events                                   # no portal call, no CloudTAK write, nothing
    assert 'hands off' in b.settings['cloudtak_api_last']['reason']  # the Console card says why
    assert _ensure(b, 'button', force=True)['status'] == 'minted'    # the button is the operator asking
    assert portal.token() != ''


def test_authentik_alone_hands_off_does_not_stop_the_token(box, portal):
    b = box()
    b.settings['hands_off_modules'] = ['authentik']
    assert _ensure(b, 'start')['status'] == 'minted'


@pytest.mark.parametrize('junk', ['takportal', {'takportal': True}, [7, None], None, 5])
def test_a_wrong_hands_off_value_reads_as_not_hands_off(box, portal, junk):
    b = box()
    b.settings['hands_off_modules'] = junk
    assert _ensure(b, 'start')['status'] == 'minted'


def test_the_operators_own_cloudtak_token_is_never_touched(box):
    b = box()
    _ensure(b)
    _ensure(b, 'button', force=True)
    b.ns()['_cloudtak_api_remove']('takportal uninstall')
    assert [r['token'] for r in b.rows.values() if r['name'] == 'my own'] == [b.operator_token]
    assert not [c for c in b.calls if c[0] == 'DELETE' and c[1].endswith('/0')]


def test_a_good_token_is_kept_no_second_mint(box, portal):
    b = box()
    assert _ensure(b, 'start')['status'] == 'minted'
    first = portal.raw_settings()
    posts = b.events.count('mint')
    for why in ('periodic', 'cloudtak update', 'cloudtak deploy'):
        assert _ensure(b, why)['status'] == 'kept'
    assert b.events.count('mint') == posts and portal.raw_settings() == first and len(b.ours()) == 1


def test_a_changed_signing_secret_replaces_the_token_and_deletes_the_old_one(box, portal):
    b = box()
    _ensure(b, 'start')
    old = portal.token()
    b.secret = 'A-NEW-SECRET'
    assert _ensure(b, 'periodic')['status'] == 'minted'
    new = portal.token()
    assert new != old and [r['token'] for r in b.ours().values()] == [new]


def test_a_token_an_operator_deleted_in_cloudtak_is_made_again(box, portal):
    b = box()
    _ensure(b, 'start')
    for i in list(b.ours()):
        del b.rows[i]
    assert _ensure(b, 'periodic')['status'] == 'minted'
    assert len(b.ours()) == 1 and portal.token() == next(iter(b.ours().values()))['token']


def test_a_demoted_or_deleted_owner_moves_the_token_to_another_admin(box, portal):
    b = box()
    _ensure(b, 'start')
    assert next(iter(b.ours().values()))['username'] == 'alice'
    b.admins = ['bob']
    assert _ensure(b, 'periodic')['status'] == 'minted'
    ours = b.ours()
    assert len(ours) == 1 and next(iter(ours.values()))['username'] == 'bob' and portal.token() == next(iter(ours.values()))['token']


def test_a_new_cloudtak_version_re_makes_the_token(box, portal):
    b = box()
    _ensure(b, 'start')
    b.version = '14.5.0'
    assert _ensure(b, 'cloudtak update')['status'] == 'minted'
    assert b.settings['cloudtak_api_state']['version'] == '14.5.0' and len(b.ours()) == 1


# S5: the 10-minute check looks at the portal side too

def test_a_wiped_portal_setting_is_written_again(box, portal):
    b = box()
    _ensure(b, 'start')
    s = portal.settings()
    s.update(CLOUDTAK_API_TOKEN='', CLOUDTAK_API_URL='')              # a settings wipe, restore or reset
    portal.write_settings(s)
    r = _ensure(b, 'periodic')
    assert r['status'] == 'minted'
    assert portal.token() == next(iter(b.ours().values()))['token'] and len(b.ours()) == 1
    assert portal.settings()['CLOUDTAK_API_URL'] == URL


def test_a_restored_older_settings_file_with_our_old_token_is_replaced(box, portal):
    b = box()
    _ensure(b, 'start')
    stale = portal.raw_settings()
    _ensure(b, 'button', force=True)                                  # token 2 now; the portal file is rolled back to token 1's
    pathlib.Path(portal.dir, 'data', 'settings.json').write_text(stale)
    r = _ensure(b, 'periodic')
    assert r['status'] == 'minted'
    assert portal.token() == next(iter(b.ours().values()))['token'] and len(b.ours()) == 1


def test_our_state_lost_but_the_portal_holds_our_token_it_is_still_ours(box, portal):
    """A rollback or a restore of the console's settings drops our state; the token row in CloudTAK still
    names it, so it is ours, and it is replaced, not mistaken for an admin's own."""
    b = box()
    _ensure(b, 'start')
    b.settings.pop('cloudtak_api_state')
    r = _ensure(b, 'periodic')
    assert r['status'] == 'minted'
    assert len(b.ours()) == 1 and portal.token() == next(iter(b.ours().values()))['token']


def test_a_portal_rolled_back_and_forward_again_gets_a_new_token_not_a_dead_one(box, portal):
    """ops #1705: the portal goes back to 2.0.43 (cannot be cleared), the console takes its token back and
    deletes the row, the portal comes forward with the old token text. That text is ours and dead: it is replaced."""
    b = box()
    assert _ensure(b, 'start')['status'] == 'minted'
    dead = portal.token()
    portal.roll_back()
    r = _ensure(b, 'periodic')
    assert r['status'] == 'removed' and not b.ours()
    assert portal.token() == dead                                   # 2.0.43 has no way to clear it
    assert 'cloudtak_api_state' not in b.settings
    portal.roll_forward()
    r = _ensure(b, 'periodic')
    assert r['status'] == 'minted', r
    assert len(b.ours()) == 1 and portal.token() == next(iter(b.ours().values()))['token'] != dead
    assert portal.settings()['CLOUDTAK_API_URL'] == URL
    assert 'cloudtak_api_gone' not in b.settings                    # folded into the state once replaced
    assert _ensure(b, 'periodic')['status'] == 'kept'
    assert dead not in b.everything() and MARK not in json.dumps(b.settings)


def test_a_rollback_that_took_the_token_back_also_remembers_it_after_cloudtak_uninstall(box, portal):
    b = box()
    _ensure(b, 'start')
    dead = portal.token()
    portal.roll_back()
    ok, _e = b.ns()['_cloudtak_api_remove']('cloudtak uninstall')
    assert ok and 'cloudtak_api_state' not in b.settings and portal.token() == dead
    b.rows = {k: v for k, v in b.rows.items() if k not in b.ours()}     # the uninstall took CloudTAK's database with it
    portal.roll_forward()
    assert _ensure(b, 'periodic')['status'] == 'minted' and portal.token() != dead


def test_an_admin_token_pasted_while_the_portal_was_rolled_back_is_still_never_replaced(box, portal):
    b = box()
    _ensure(b, 'start')
    portal.roll_back()
    _ensure(b, 'periodic')
    portal.roll_forward()
    portal.paste(OPERATOR)                                           # the admin pastes his own after coming forward
    r = _ensure(b, 'periodic')
    assert r['status'] == 'skipped' and 'its own' in r['reason']
    assert portal.token() == OPERATOR and not b.ours() and b.events.count('mint') == 1


def test_a_portal_token_we_never_made_stays_foreign_even_after_a_rollback_of_ours(box, portal):
    """What we remember is hashes of OUR tokens only: another token on the portal is not ours."""
    b = box()
    _ensure(b, 'start')
    portal.roll_back()
    _ensure(b, 'periodic')
    portal.roll_forward()
    portal.paste('etl.SOME.OTHER.TOKEN')
    r = _ensure(b, 'periodic')
    assert r['status'] == 'skipped' and portal.token() == 'etl.SOME.OTHER.TOKEN'


# S4 on the console side

def test_a_token_an_admin_pasted_is_never_overwritten_and_nothing_is_made(box, portal):
    portal.paste(OPERATOR)
    b = box()
    for why, kw in (('start', {}), ('periodic', {}), ('button', {'force': True})):
        r = _ensure(b, why, **kw)
        assert r['status'] == 'skipped' and r['final'] is True and 'its own' in r['reason']
    assert portal.token() == OPERATOR and not b.ours() and b.events.count('mint') == 0
    assert 'portal:save' not in b.events and 'cloudtak_api_state' not in b.settings


def test_an_address_an_admin_set_is_never_overwritten(box, portal):
    portal.paste('', 'https://my-own-cloudtak.example.com')
    b = box()
    r = _ensure(b)
    assert r['status'] == 'skipped' and 'its own' in r['reason'] and not b.ours()
    assert portal.settings()['CLOUDTAK_API_URL'] == 'https://my-own-cloudtak.example.com'


def test_an_admin_who_pastes_his_own_token_later_wins_and_ours_is_deleted(box, portal):
    b = box()
    _ensure(b, 'start')
    portal.paste(OPERATOR)                                             # the admin takes over
    r = _ensure(b, 'periodic')
    assert r['status'] == 'skipped' and 'its own' in r['reason']
    assert portal.token() == OPERATOR and not b.ours() and 'cloudtak_api_state' not in b.settings


# S6: the order, and what a failure leaves behind

def test_rotation_saves_and_checks_the_new_token_before_the_old_one_goes(box, portal):
    b = box()
    _ensure(b, 'start')
    old_id = next(iter(b.ours()))
    old_tok = portal.token()
    b.events.clear()
    r = _ensure(b, 'button', force=True)
    assert r['status'] == 'minted'
    ev = b.events
    assert ev.index('mint') < ev.index('verify') < ev.index('portal:save') < ev.index(f'delete:{old_id}'), ev
    assert portal.token() != old_tok and [r['token'] for r in b.ours().values()] == [portal.token()]


def test_a_save_the_portal_refuses_deletes_the_new_token_and_keeps_the_old_one_everywhere(box, portal):
    b = box()
    _ensure(b, 'start')
    old_tok, old_state = portal.token(), dict(b.settings['cloudtak_api_state'])
    portal.refuse_saves()
    r = _ensure(b, 'button', force=True)
    assert r['status'] == 'error' and 'could not be saved' in r['reason']
    assert [x['token'] for x in b.ours().values()] == [old_tok] and portal.token() == old_tok
    assert b.settings['cloudtak_api_state'] == old_state
    assert MARK not in r['reason']                                     # the portal's error text had the token in it


def test_cloudtak_uninstall_clears_the_portal_setting_only_if_it_holds_ours(box, portal):
    b = box()
    _ensure(b, 'start')
    ok, _e = b.ns()['_cloudtak_api_remove']('cloudtak uninstall')
    assert ok and portal.token() == '' and portal.settings()['CLOUDTAK_API_URL'] == ''
    assert 'cloudtak_api_state' not in b.settings
    # box test, Tue Dec 1: the Console card kept saying "kept" after the uninstall. It now says removed.
    last = b.settings['cloudtak_api_last']
    assert last['status'] == 'removed' and 'taken away' in last['reason'] and last['why'] == 'cloudtak uninstall'
    # an admin's own token and address stay
    portal.paste(OPERATOR, 'https://my-own-cloudtak.example.com')
    ok, _e = b.ns()['_cloudtak_api_remove']('cloudtak uninstall')
    assert ok and portal.token() == OPERATOR and portal.settings()['CLOUDTAK_API_URL'] == 'https://my-own-cloudtak.example.com'


def test_when_the_token_must_go_the_portal_setting_and_our_rows_go_with_it(box, portal):
    b = box()
    _ensure(b, 'start')
    b.admins = []                                                      # no admin left to own a token
    r = _ensure(b, 'periodic')
    assert r['status'] == 'removed'
    assert portal.token() == '' and portal.settings()['CLOUDTAK_API_URL'] == '' and not b.ours()
    assert 'cloudtak_api_state' not in b.settings


def test_tak_portal_uninstall_deletes_our_rows_and_state_and_needs_no_portal(box, portal):
    b = box()
    _ensure(b, 'start')
    b.portal_running = False                                           # the container is gone
    b.argvs.clear()
    ok, _e = b.ns()['_cloudtak_api_remove']('takportal uninstall')
    assert ok and not b.ours() and 'cloudtak_api_state' not in b.settings and b.argvs == []


# S7: the gates

@pytest.mark.parametrize('kw,why', [
    ({'version': '14.1.9'}, 'older than 14.2.0'),
    ({'version': '13.124.0'}, 'older than 14.2.0'),
    ({'remote': True}, 'another host'),
    ({'ssl_mode': 'self-signed'}, 'no https name'),
    ({'ssl_mode': 'internal'}, 'does not trust'),             # this server's own CA
    ({'fqdn': ''}, 'no https name'),
    ({'cert_problem': 'The certificate for map.example.org is not valid (self-signed).'}, 'not valid'),
    ({'admins': ()}, 'no admin'),
    ({'secret': ''}, 'not installed'),
])
def test_no_token_when_it_must_not_exist(box, portal, kw, why):
    b = box(**kw)
    r = _ensure(b, 'start')
    assert r['status'] == 'skipped' and r['final'] is True and why.lower() in r['reason'].lower()
    assert not b.ours() and b.events.count('mint') == 0 and portal.token() == ''
    assert portal.settings()['CLOUDTAK_API_URL'] == ''


def test_a_portal_older_than_2_1_0_gets_nothing(tmp_path):
    p = Portal(tmp_path / 'old', supported=False)
    b = Box(p)
    r = _ensure(b, 'start')
    assert r['status'] == 'skipped' and r['final'] is True and 'older than 2.1.0' in r['reason']
    assert not b.ours() and b.events.count('mint') == 0 and json.loads(p.raw_settings())['CLOUDTAK_API_TOKEN'] == ''


def test_a_portal_that_cannot_reach_the_name_gets_no_token_and_is_tried_again(box, portal):
    portal.reach(False, 'ENOTFOUND')
    b = box()
    r = _ensure(b, 'start')
    assert r['status'] == 'skipped' and r['final'] is False and 'cannot reach https://map.example.org' in r['reason']
    assert 'ENOTFOUND' in r['reason'] and b.events.count('mint') == 0 and not b.ours() and portal.token() == ''
    assert portal.reach_calls()[-1]['url'] == 'https://map.example.org/api/server'
    portal.reach(True)
    assert _ensure(b, 'periodic')['status'] == 'minted'


def test_the_address_handed_over_is_the_https_name_never_the_local_one(box, portal):
    b = box()
    _ensure(b)
    assert portal.settings()['CLOUDTAK_API_URL'] == 'https://map.example.org'
    assert '127.0.0.1' not in portal.raw_settings() and 'http://' not in portal.settings()['CLOUDTAK_API_URL']


def test_a_cloudtak_that_is_down_changes_nothing(box, portal):
    b = box()
    _ensure(b, 'start')
    before = portal.raw_settings()
    b.api_up = False
    r = _ensure(b, 'periodic')
    assert r['status'] == 'skipped' and r['final'] is False
    assert portal.raw_settings() == before and b.settings['cloudtak_api_state']


def test_a_portal_that_is_not_running_changes_nothing_and_is_tried_again(box, portal):
    b = box()
    _ensure(b, 'start')
    b.portal_running = False
    r = _ensure(b, 'periodic')
    assert r['status'] == 'skipped' and r['final'] is False and b.settings['cloudtak_api_state']


def test_a_box_without_tak_portal_or_cloudtak_makes_no_portal_call_at_all(box):
    b = box()
    b.portal_dir = '/nonexistent/TAK-Portal'
    r = _ensure(b, 'periodic')
    assert r['status'] == 'skipped' and b.argvs == [] and b.calls == []
    b = box(secret='')
    _ensure(b, 'periodic')
    assert b.argvs == [] and b.calls == []


def test_cloudtak_refusing_the_mint_is_reported_with_the_status_only(box, portal):
    b = box(mint_ok=False)
    r = _ensure(b, 'start')
    assert r['status'] == 'error' and 'HTTP 500' in r['reason'] and portal.token() == ''


# S2: the token is nowhere it must not be

def test_the_marker_token_is_in_no_console_log_audit_setting_argv_output_or_answer(box, portal):
    answers = []
    for kw in ({}, {'mint_ok': False}, {'api_up': False}, {'version': '14.0.0'}, {'verify_ok': False}):
        b = box(**kw)
        answers += [_ensure(b, 'start'), _ensure(b, 'periodic'), _ensure(b, 'button', force=True)]
        portal.refuse_saves()
        answers.append(_ensure(b, 'button', force=True))
        portal.refuse_saves(False)
        answers += [b.ns()['_cloudtak_api_remove']('cloudtak uninstall')]
        assert MARK not in b.everything(*answers), kw
    # the portal's own file holds it encrypted only
    b = box()
    _ensure(b)
    assert MARK not in portal.raw_settings() and 'v1:' in portal.raw_settings()


def test_the_token_goes_in_on_stdin_only(box, portal):
    seen = []
    b = box()
    real = b.run

    def spy(argv, input=None, **kw):
        seen.append((list(argv), input))
        return real(argv, input=input, **kw)

    ns = b.ns()
    ns['subprocess'] = types.SimpleNamespace(run=spy)
    assert ns['_cloudtak_api_ensure']('test')['status'] == 'minted'
    saves = [(a, i) for a, i in seen if json.loads(i or '{}').get('action') == 'save']
    assert len(saves) == 1
    argv, stdin = saves[0]
    token = portal.token()
    assert MARK in stdin and token in stdin
    assert all(token not in a for a in argv) and not [a for a in argv if a.startswith('-e') and '=' in a]
    assert argv[:5] == ['docker', 'exec', '-i', '-w', '/usr/src/app']            # no -e KEY=value, no env


def test_a_portal_call_that_crashes_or_prints_garbage_never_echoes_its_text(box, portal):
    b = box()
    b.crash = 'boom ' + MARK
    ns = b.ns()
    r = ns['_cloudtak_api_ensure']('test')
    assert r['status'] == 'skipped' and MARK not in json.dumps(r) and 'OSError' in r['reason']
    ans, why = ns['_cloudtak_api_portal']({'action': 'probe'})
    assert ans is None and MARK not in why
    b.crash = None
    ns['subprocess'] = types.SimpleNamespace(run=lambda argv, **kw: types.SimpleNamespace(
        stdout='garbage ' + MARK + '\n', stderr='', returncode=1))
    ans, why = ns['_cloudtak_api_portal']({'action': 'probe'})
    assert ans is None and MARK not in why and 'exit 1' in why
    ns['subprocess'] = types.SimpleNamespace(run=lambda argv, **kw: types.SimpleNamespace(
        stdout=json.dumps({'ok': False, 'error': 'TAK Portal refused: CloudtakApiError'}) + '\n', stderr='', returncode=0))
    ans, why = ns['_cloudtak_api_portal']({'action': 'save'})
    assert ans is None and why == 'TAK Portal refused: CloudtakApiError'


# ── routes and source guards ────────────────────────────────────────────────────────────────────

def test_the_status_route_returns_no_token_and_no_hash():
    src = APP[APP.index('def cloudtak_takportal_token_status_api'):]
    src = src[:src.index('@app.route')]
    assert 'token_fp' not in src and "'token'" not in src and 'secret' not in src.lower()


def test_the_remint_route_answers_only_a_message():
    src = APP[APP.index('def cloudtak_takportal_token_remint_api'):]
    src = src[:src.index('@app.route')]
    assert '@login_required' in APP[APP.index("'/api/cloudtak/takportal-token/remint'"):][:200]
    assert 'r.get(\'reason\')' in src and "'token'" not in src


def test_every_new_route_needs_a_login():
    for route in ("'/api/cloudtak/takportal-token', methods=['GET']",
                  "'/api/cloudtak/takportal-token/remint', methods=['POST']"):
        i = APP.index(route)
        assert APP[i:i + 200].count('@login_required') == 1, route


def _repo_py():
    for base in ('modules', 'scripts', 'broker'):
        for p in (REPO / base).rglob('*'):
            if p.is_file() and p.suffix in ('.py', '.sh'):
                yield p
    yield REPO / 'app.py'


def test_infra_tak_never_writes_the_plugin_list_or_the_proxy_allowlist():
    """The handoff's must-not-undo list: TAK Portal owns `GET /api/plugin` bundles and merges
    `proxy::whitelist` itself. Nothing of ours may write either."""
    bad = []
    for p in _repo_py():
        text = p.read_text(encoding='utf-8', errors='replace')
        for m in re.finditer(r'proxy::(whitelist|enabled)|/api/plugin(?!s)', text):
            bad.append(f'{p.relative_to(REPO)}: {m.group(0)}')
    assert bad == []


def test_there_is_no_root_file_and_no_broker_op_for_the_token():
    """S8: no file without a reader. The broker op and /etc/infratak/cloudtak-api.json are not in this release;
    they come back only with a reviewed helper that reads them."""
    bad = []
    for p in _repo_py():
        text = p.read_text(encoding='utf-8', errors='replace')
        for needle in ('cloudtak-api.json', "'cloudtak_api'", '"cloudtak_api"', '_check_cloudtak_api', '_do_cloudtak_api'):
            if needle in text:
                bad.append(f'{p.relative_to(REPO)}: {needle}')
    assert bad == []


def test_the_two_portal_keys_are_written_only_by_the_script_never_by_a_second_writer():
    """S1: infra-TAK's settings writer (`_takportal_write_settings_json`) is the one `docker cp` of
    settings.json; the token script uses the portal's own code. The keys are in no settings dict,
    so no other push can seed, overwrite or clear them."""
    code = '\n'.join(l for l in APP.splitlines() if not l.lstrip().startswith('#'))
    start = code.index("_CLOUDTAK_API_PORTAL_JS = r'''")
    end = code.index("'''", start + 40) + 3
    outside = code[:start] + code[end:]
    assert not re.search(r'CLOUDTAK_API_(TOKEN|URL)\b', outside)
    body = next(ast.get_source_segment(APP, n) for n in TREE.body
                if isinstance(n, ast.FunctionDef) and n.name == '_cloudtak_api_portal')
    assert 'docker\', \'cp' not in body and 'settings.json' not in body
    assert JS.count('saveToken(') == 2 and 'writeFileSync' not in JS and 'renameSync' not in JS


def test_the_console_signs_with_a_real_admin_email_and_never_logs_in():
    block = APP[APP.index('# ── ops #1441: the CloudTAK API token'):APP.index("def _tak_ca_bundle(cert_dir")]
    code = '\n'.join(l for l in block.splitlines() if not l.lstrip().startswith('#'))
    assert '/api/login' not in code and 'password' not in code.lower()
    assert "email=owner" in block
    assert 'infra-tak-console' not in block
    assert block.count("CLOUDTAK_API_TOKEN_NAME") >= 3        # the one token name: nothing else is ever deleted


def test_every_hook_call_in_an_existing_flow_is_inside_a_try():
    """A new name used inside an old flow broke older tests that run those flows with a small
    namespace (NameError, the 10.4.x lesson). Each call site is wrapped so a missing name can never
    stop TAK Portal setup, a CloudTAK deploy or a CloudTAK update."""
    lines = [l for l in APP.splitlines()]

    def before(i):
        j = i - 1
        while lines[j].lstrip().startswith('#'):
            j -= 1
        return lines[j].strip()
    sites = [i for i, l in enumerate(lines) if '_cloudtak_api_kick_safe(' in l and not l.lstrip().startswith('def ')]
    assert len(sites) == 3
    for i in sites:
        assert before(i) == 'try:', lines[i]
    for needle in ("_cloudtak_api_remove('takportal uninstall')", "_cloudtak_api_remove('cloudtak uninstall')"):
        i = next(j for j, l in enumerate(lines) if needle in l)
        assert before(i) == 'try:', needle


def test_the_certificate_check_never_allows_tls_1_0_or_1_1():
    """CodeQL: ssl.create_default_context() alone allows TLS 1.0 and 1.1 on an older Python."""
    src = next(ast.get_source_segment(APP, n) for n in TREE.body
               if isinstance(n, ast.FunctionDef) and n.name == '_cloudtak_api_cert_problem')
    made = []

    class Ctx:
        minimum_version = None

    def create_default_context():
        made.append(Ctx())
        return made[-1]

    def refuse(*a, **k):
        raise OSError('no network in this test')

    fake_ssl = types.SimpleNamespace(create_default_context=create_default_context,
                                     SSLCertVerificationError=type('SSLCertVerificationError', (Exception,), {}),
                                     TLSVersion=types.SimpleNamespace(TLSv1_2='TLS 1.2'))
    ns = {'ssl': fake_ssl, 'socket': types.SimpleNamespace(create_connection=refuse)}
    exec(src, ns)
    assert ns['_cloudtak_api_cert_problem']('map.example.org') == ''
    assert len(made) == 1 and made[0].minimum_version == 'TLS 1.2'
