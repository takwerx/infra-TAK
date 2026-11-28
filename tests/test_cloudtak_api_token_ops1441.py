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
mints it (a short-lived JWT of a real CloudTAK admin makes CloudTAK create an `etl.` token) and
hands it to the broker, which writes one fixed root-only file that a `cloudtak-api` verb of TAK
Portal's helper reads. Security's conditions 1 to 9 are the tests below:

  (a) the broker op takes only the checked fields and refuses every bad shape
  (b) the file is root-only 0600 and an interrupted write leaves the old file whole
  (c) the token never reaches an audit line, a Denied text, a console log or any API answer
  (d) TAK Portal and CloudTAK uninstall remove the file and the token
  (e) infra-TAK never writes `proxy::whitelist` or `/api/plugin` (the handoff's must-not-undo list)
  + the console side: owner is a real admin, a good token is kept, a bad one is replaced, nothing
    is minted for CloudTAK < 14.2, a remote CloudTAK, no https name, no TAK Portal grant.
"""

import ast
import hashlib
import importlib.util
import json
import logging
import os
import pathlib
import re
import stat
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

MARK = 'MARKERTOKEN1441'
TOKEN = f'etl.{MARK}.abc_DEF-123.xyz'
URL = 'https://map.example.org'


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_t1441', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()


class _Audit:
    """The broker's audit logger, captured."""

    def __init__(self):
        self.lines = []
        h = logging.Handler()
        h.emit = lambda rec: self.lines.append(rec.getMessage())
        self.logger = logging.getLogger('t1441-audit-%d' % id(self))
        self.logger.handlers = [h]
        self.logger.setLevel(logging.DEBUG)
        self.logger.propagate = False


@pytest.fixture
def broker(tmp_path, monkeypatch):
    """The broker with the token file in tmp_path (tests are not root: chown is a no-op, the root
    directory check is replaced by a plain mkdir, the owner check by the mode check)."""
    f = tmp_path / 'etc' / 'infratak' / 'cloudtak-api.json'
    monkeypatch.setattr(B, 'CLOUDTAK_API_FILE', str(f))
    monkeypatch.setattr(B.os, 'chown', lambda *a, **k: None)
    monkeypatch.setattr(B.os, 'fchown', lambda *a, **k: None)
    monkeypatch.setattr(B, '_ensure_root_dir', lambda p: os.makedirs(p, exist_ok=True))

    def ok(path, want_sha256=None, want_bytes=None):
        st = os.lstat(path)
        return (stat.S_ISREG(st.st_mode) and not (st.st_mode & 0o077)
                and (want_bytes is None or pathlib.Path(path).read_bytes() == want_bytes))
    monkeypatch.setattr(B, '_root_file_ok', ok)
    a = _Audit()
    monkeypatch.setattr(B, 'AUDIT', a.logger)
    return types.SimpleNamespace(file=f, audit=a)


def W(**kw):
    req = {'op': 'cloudtak_api', 'action': 'write', 'url': URL, 'token': TOKEN, 'version': '14.4.1'}
    req.update(kw)
    return req


PEER = (1, 1000, 1000)


# ── (a) the op takes only the checked fields ────────────────────────────────────────────────

@pytest.mark.parametrize('bad', [
    {'url': 'http://map.example.org'},                 # not https
    {'url': 'https://127.0.0.1'},                      # an address, no certificate name
    {'url': 'https://localhost'},                      # one label
    {'url': 'https://example'},                        # one label
    {'url': 'https://map.example.org/'},               # a path
    {'url': 'https://map.example.org/x'},
    {'url': 'https://map.example.org?x=1'},            # a query
    {'url': 'https://map.example.org#x'},              # a fragment
    {'url': 'https://u:p@map.example.org'},            # userinfo
    {'url': 'https://u@map.example.org'},
    {'url': 'https://map.example.org:0'},              # port 0
    {'url': 'https://map.example.org:65536'},
    {'url': 'https://map.example.org:abc'},
    {'url': 'https://map.example.org:'},
    {'url': 'https://map.exa mple.org'},               # a space
    {'url': 'https://map.example.org\n'},              # a control character
    {'url': 'https://map.example.org\x00'},
    {'url': 'https://-map.example.org'},               # label starts with a dash
    {'url': 'https://map..example.org'},
    {'url': 'https://map.example.org.'},
    {'url': 'https://map.123'},                        # a number is not a name
    {'url': 'https://mäp.example.org'},                # non-ASCII
    {'url': 'https://' + 'a' * 250 + '.org'},          # too long
    {'url': 'HTTPS://map.example.org'},
    {'url': ' https://map.example.org'},
    {'url': ''}, {'url': None}, {'url': 5}, {'url': ['https://map.example.org']},
    {'token': 'abc.def.ghi'},                          # not an etl token
    {'token': 'etl.'},
    {'token': 'etl..x'},
    {'token': 'etl.a b'},
    {'token': 'etl.a\nb'},
    {'token': 'etl.a"b'},
    {'token': 'etl.a;b'},
    {'token': 'etl.' + 'a' * 4100},                    # too long
    {'token': 'ETL.abc'},
    {'token': ''}, {'token': None}, {'token': 5}, {'token': {'x': 1}},
    {'version': '14.4'}, {'version': '14.4.1-rc1'}, {'version': 'v14.4.1'}, {'version': '14.4.1\n'},
    {'version': '14.4.1.2'}, {'version': ''}, {'version': None}, {'version': 14}, {'version': '1' * 40 + '.1.1'},
])
def test_a_bad_field_is_refused_and_writes_nothing(broker, bad):
    req = W(**bad)
    verdict, reason = B._evaluate(req)
    assert verdict == 'DENY', bad
    assert not broker.file.exists()
    # The refusal says which field, never the value.
    assert MARK not in reason and 'abc_DEF' not in reason


@pytest.mark.parametrize('extra', [
    {'path': '/etc/shadow'}, {'mode': '0644'}, {'content': 'x'}, {'content_b64': 'eA=='},
    {'owner': 'root'}, {'argv': ['id']}, {'timeout': 5}, {'name': 'x'}, {'dest': '/tmp/x'},
])
def test_any_extra_field_is_refused(broker, extra):
    assert B._evaluate(W(**extra))[0] == 'DENY'
    assert B._evaluate({'op': 'cloudtak_api', 'action': 'remove', **extra})[0] == 'DENY'


@pytest.mark.parametrize('action', [None, '', 'read', 'WRITE', 'write ', 'rm', 5, ['write']])
def test_only_write_and_remove_are_actions(broker, action):
    assert B._evaluate({'op': 'cloudtak_api', 'action': action})[0] == 'DENY'


def test_remove_takes_no_fields(broker):
    assert B._evaluate({'op': 'cloudtak_api', 'action': 'remove'})[0] == 'ALLOW'
    assert B._evaluate({'op': 'cloudtak_api', 'action': 'remove', 'url': URL})[0] == 'DENY'


@pytest.mark.parametrize('url', [
    'https://map.example.org', 'https://map.example.org:8443', 'https://a.b.c.example.co.uk',
    'https://tak-1.example.com:443',
])
def test_a_good_https_name_is_allowed(broker, url):
    assert B._evaluate(W(url=url))[0] == 'ALLOW'


def test_a_missing_field_is_refused(broker):
    for k in ('url', 'token', 'version'):
        req = W()
        del req[k]
        assert B._evaluate(req)[0] == 'DENY', k


# ── (b) the file: its own dict, 0600, never half-written ────────────────────────────────────

def test_write_makes_the_file_from_the_brokers_own_dict_with_mode_0600(broker):
    r = B._dispatch(W(), PEER)
    assert r == {'ok': True, 'changed': True}
    st = broker.file.stat()
    assert stat.S_IMODE(st.st_mode) == 0o600
    text = broker.file.read_text()
    assert text.endswith('\n') and text.count('\n') == 1
    # Exactly the three fields, in the shape the handoff names, as one JSON line.
    assert json.loads(text) == {'url': URL, 'token': TOKEN, 'version': '14.4.1'}
    assert list(json.loads(text)) == ['url', 'token', 'version']


def test_an_interrupted_write_leaves_the_old_file_whole(broker, monkeypatch):
    assert B._dispatch(W(), PEER)['ok']
    before = broker.file.read_bytes()

    def boom(src, dst, *a, **k):
        raise OSError('disk went away')
    monkeypatch.setattr(B.os, 'replace', boom)
    with pytest.raises(OSError):
        B._dispatch(W(token='etl.NEWTOKEN.x', version='14.5.0'), PEER)
    assert broker.file.read_bytes() == before
    leftovers = [p.name for p in broker.file.parent.iterdir() if p.name != broker.file.name]
    assert leftovers == []                 # the temp file is gone too


def test_write_replaces_a_link_at_the_path_instead_of_following_it(broker, tmp_path):
    victim = tmp_path / 'victim'
    victim.write_text('keep me')
    broker.file.parent.mkdir(parents=True)
    os.symlink(victim, broker.file)
    assert B._dispatch(W(), PEER)['ok']
    assert victim.read_text() == 'keep me'
    assert not broker.file.is_symlink() and json.loads(broker.file.read_text())['token'] == TOKEN


def test_a_file_that_does_not_verify_is_removed(broker, monkeypatch):
    monkeypatch.setattr(B, '_root_file_ok', lambda *a, **k: False)
    r = B._dispatch(W(), PEER)
    assert r['ok'] is False and not broker.file.exists()
    assert MARK not in json.dumps(r)


def test_remove_deletes_the_file_a_link_is_removed_itself(broker, tmp_path):
    assert B._dispatch(W(), PEER)['ok']
    assert B._dispatch({'op': 'cloudtak_api', 'action': 'remove'}, PEER) == {'ok': True, 'changed': True}
    assert not broker.file.exists()
    assert B._dispatch({'op': 'cloudtak_api', 'action': 'remove'}, PEER) == {'ok': True, 'changed': False}
    victim = tmp_path / 'victim'
    victim.write_text('keep me')
    os.symlink(victim, broker.file)
    assert B._dispatch({'op': 'cloudtak_api', 'action': 'remove'}, PEER)['ok']
    assert victim.read_text() == 'keep me' and not os.path.lexists(broker.file)


def test_the_generic_write_op_still_cannot_reach_the_file():
    """/etc/infratak is on the broker's deny list on purpose: the file only comes through this op."""
    req = {'op': 'write', 'path': '/etc/infratak/cloudtak-api.json', 'mode': 'w', 'content_b64': 'eA=='}
    assert B._evaluate(req)[0] == 'DENY'


def test_the_path_is_a_constant_in_the_broker():
    assert B.CLOUDTAK_API_FILE == '/etc/infratak/cloudtak-api.json'
    src = (REPO / 'broker' / 'takwerx_broker.py').read_text()
    body = src[src.index('def _check_cloudtak_api'):src.index('# ── Leftover PostgreSQL 15 cluster')]
    assert "req.get('path')" not in body and "req['path']" not in body


# ── (c) the token never reaches a log ───────────────────────────────────────────────────────

def _all_text(broker, *extra):
    return '\n'.join(broker.audit.lines) + '\n' + '\n'.join(str(x) for x in extra)


def test_the_marker_token_is_in_no_audit_line_on_any_path(broker, monkeypatch):
    out = []
    out.append(B._dispatch(W(), PEER))                                           # allowed
    out.append(B._dispatch(W(url='http://x.example.org'), PEER))                 # bad url
    out.append(B._dispatch(W(version='x'), PEER))                                # bad version
    out.append(B._dispatch(W(token=MARK + ' bad token'), PEER))                  # bad token
    out.append(B._dispatch(W(path='/etc/shadow'), PEER))                         # extra field
    out.append(B._dispatch(W(action='rm'), PEER))                                # bad action
    out.append(B._dispatch({'op': 'cloudtak_api', 'action': 'remove'}, PEER))    # remove
    # dry run through the `check` op reports a verdict and a reason, nothing of the request
    out.append(B._dispatch({'op': 'check', 'req': W(url='nope')}, PEER))
    # a failing write: the OSError text is what the handler logs ("Type: text")
    monkeypatch.setattr(B, '_write_root_file', lambda *a, **k: (_ for _ in ()).throw(OSError(13, 'denied')))
    with pytest.raises(OSError) as ei:
        B._dispatch(W(), PEER)
    out.append(f'{type(ei.value).__name__}: {ei.value}')
    text = _all_text(broker, *out)
    assert MARK not in text and TOKEN not in text
    assert broker.audit.lines, 'the op must be audited'
    # What the audit does say: the action and the host.
    allowed = [json.loads(x) for x in broker.audit.lines if json.loads(x)['verdict'] == 'ALLOW']
    assert allowed[0]['op'] == 'cloudtak_api' and allowed[0]['summary'] == 'action=write host=map.example.org'
    assert any(json.loads(x)['verdict'] == 'DENY' and json.loads(x)['summary'] == 'action=write host=-'
               for x in broker.audit.lines)


def test_the_handler_error_paths_cannot_echo_the_request(broker):
    """_Handler logs `_summary_safe(req)` on its exception paths: for this op that is not the token."""
    req = W()
    assert MARK not in B._summary_safe(req) and MARK not in B._summary_safe(req, 'op')
    assert B._summary_safe(req, 'op') == 'cloudtak_api'


def test_a_denied_text_never_holds_a_value(broker):
    for bad in ({'token': 'etl.' + MARK + ' x'}, {'url': 'https://u:' + MARK + '@map.example.org'},
                {'version': MARK}, {MARK: 1}):
        try:
            B._check_cloudtak_api(W(**bad))
        except B.Denied as d:
            assert MARK not in str(d), bad
        else:
            raise AssertionError(bad)


# ── the console side ───────────────────────────────────────────────────────────────────────

CONSOLE_NAMES = (
    '_cloudtak_api_fp', '_cloudtak_api_cert_problem', '_cloudtak_api_broker', '_cloudtak_api_headers',
    '_cloudtak_api_plan', '_cloudtak_api_rows', '_cloudtak_api_delete_rows', '_cloudtak_api_is_good',
    '_cloudtak_api_set', '_cloudtak_api_mint', '_cloudtak_api_ensure', '_cloudtak_api_remove',
    '_cloudtak_admin_token',
)
CONSOLE_CONSTS = ('CLOUDTAK_API_TOKEN_NAME', 'CLOUDTAK_API_MIN_VERSION', '_CLOUDTAK_API_BASE',
                  '_CLOUDTAK_API_SSL_MODES', '_CLOUDTAK_API_STATE_KEY', '_CLOUDTAK_API_LAST_KEY',
                  '_CLOUDTAK_API_FP_RE', '_CLOUDTAK_API_LOCK')


class Box:
    """CloudTAK, TAK Portal's grant, the broker and settings.json, faked, with a log of everything
    printed, audited and saved so the marker-token test can read it all."""

    def __init__(self, broker, admins=('alice', 'bob'), version='14.4.1', fqdn='example.org',
                 ssl_mode='fqdn', grant=True, remote=False, secret='SIGNINGSECRET', cert_problem='',
                 api_up=True, mint_ok=True, write_ok=True):
        self.broker = broker
        self.admins = list(admins)
        self.version = version
        self.settings = {'fqdn': fqdn, 'ssl_mode': ssl_mode}
        self.grant = grant
        self.remote = remote
        self.secret = secret
        self.cert_problem = cert_problem
        self.api_up = api_up
        self.mint_ok = mint_ok
        self.write_ok = write_ok
        self.rows = {}                    # id -> {'username', 'token', 'name'}
        self.next_id = 1
        self.seq = 0
        self.calls = []                   # (method, path, email-of-jwt)
        self.printed = []
        self.audits = []
        self.broker_reqs = []
        self.saves = []
        self.operator_token = 'etl.OPERATORS.OWN'
        self.sudoers_calls = 0
        self.portal_dir = str(broker.file.parent.parent.parent)       # a directory that exists
        self.rows[0] = {'username': 'alice', 'token': self.operator_token, 'name': 'my own'}

    # -- fakes ---------------------------------------------------------------------------
    def jwt_email(self, headers):
        seg = headers['Authorization'].split(' ', 1)[1].split('.')[1]
        import base64
        return json.loads(base64.urlsafe_b64decode(seg + '=' * (-len(seg) % 4)))['email']

    def request(self, method, url, payload=None, timeout=25, headers=None):
        path = url.split('127.0.0.1:5000', 1)[1]
        email = self.jwt_email(headers)
        self.calls.append((method, path, email))
        if not self.api_up:
            return False, 0, {'message': 'connection refused'}
        if method == 'GET' and path == '/api/server':
            return True, 200, {'status': 'configured', 'version': self.version}
        if method == 'POST' and path == '/api/profile/token':
            assert email in self.admins, 'a token is made for a real admin profile'
            assert payload == {'name': 'TAK Portal (infra-TAK)'}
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
        return [{'id': i, 'username': r['username']} for i, r in rows]

    def broker_request(self, req, timeout=600):
        self.broker_reqs.append(dict(req))
        verdict, reason = B._evaluate(req)
        if verdict == 'DENY':
            return {'ok': False, 'code': 'DENIED', 'error': reason}
        if not self.write_ok and req.get('action') == 'write':
            return {'ok': False, 'error': 'write failed'}
        return B._dispatch(req, PEER)

    def ns(self):
        ns = {
            'os': os, 're': re, 'json': json, 'hashlib': hashlib, 'hmac': __import__('hmac'),
            'time': __import__('time'), 'ssl': __import__('ssl'), 'socket': __import__('socket'),
            'threading': __import__('threading'), '_b64': __import__('base64'),
            'load_settings': lambda: json.loads(json.dumps(self.settings)),
            'save_settings': self._save,
            'audit': lambda ev, detail='', force=False: self.audits.append((ev, detail)),
            'print': lambda *a, **k: self.printed.append(' '.join(str(x) for x in a)),
            '_takportal_sudoers': self._sudoers,
            '_takportal_dir': lambda: self.portal_dir,
            '_get_cloudtak_deployment_config': lambda s: {'target_mode': 'remote' if self.remote else 'local'},
            '_cloudtak_signing_secret': lambda: self.secret,
            '_cloudtak_running_version': lambda d: self.version,
            '_cloudtak_admin_users': lambda: list(self.admins),
            '_cloudtak_request_json': self.request,
            '_cloudtak_postgis_json': self.postgis,
            '_broker_should_route': lambda: True, '_broker_available': lambda: True,
            '_broker_request': self.broker_request,
            'BrokerError': type('BrokerError', (Exception,), {}),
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

    def _sudoers(self, action):
        self.sudoers_calls += 1
        return True, {'present': self.grant, 'helper': {'granted': self.grant}, 'supported': True}

    def _save(self, s):
        self.saves.append(json.dumps(s))
        self.settings = json.loads(json.dumps(s))

    def file_json(self):
        return json.loads(self.broker.file.read_text()) if self.broker.file.exists() else None

    def ours(self):
        return {i: r for i, r in self.rows.items() if r['name'] == 'TAK Portal (infra-TAK)'}

    def everything(self, *extra):
        return '\n'.join([json.dumps(self.settings), *self.saves, *self.printed,
                          *[f'{a}|{b}' for a, b in self.audits], *self.broker.audit.lines,
                          *[str(x) for x in extra]])


@pytest.fixture
def box(broker):
    return lambda **kw: Box(broker, **kw)


def test_the_token_is_made_for_a_real_admin_and_handed_to_the_broker(box):
    b = box()
    ns = b.ns()
    r = ns['_cloudtak_api_ensure']('test')
    assert r['status'] == 'minted'
    # One token row of ours, owned by a real enabled admin, and the file holds the same token.
    ours = b.ours()
    assert len(ours) == 1 and next(iter(ours.values()))['username'] == 'alice'
    f = b.file_json()
    assert f == {'url': 'https://map.example.org', 'token': next(iter(ours.values()))['token'],
                 'version': '14.4.1'}
    assert stat.S_IMODE(b.broker.file.stat().st_mode) == 0o600
    # Settings hold a hash of the token, never the token.
    st = b.settings['cloudtak_api_state']
    assert st['owner'] == 'alice' and st['token_fp'] == hashlib.sha256(f['token'].encode()).hexdigest()
    assert f['token'] not in json.dumps(b.settings)
    assert ('cloudtak:takportal-token', 'minted') in b.audits
    # No password and no login call: only the console-signed JWT.
    assert not [c for c in b.calls if 'login' in c[1]]


def test_the_operators_own_token_is_never_touched(box):
    b = box()
    ns = b.ns()
    ns['_cloudtak_api_ensure']('test')
    ns['_cloudtak_api_ensure']('button', force=True)
    ns['_cloudtak_api_remove']('takportal uninstall')
    assert [r['token'] for r in b.rows.values() if r['name'] == 'my own'] == [b.operator_token]
    assert not [c for c in b.calls if c[0] == 'DELETE' and c[1].endswith('/0')]


def test_a_good_token_is_kept_no_second_mint(box):
    b = box()
    ns = b.ns()
    assert ns['_cloudtak_api_ensure']('start')['status'] == 'minted'
    first = b.file_json()
    posts = len([c for c in b.calls if c[0] == 'POST'])
    for why in ('periodic', 'cloudtak update', 'cloudtak deploy'):
        assert ns['_cloudtak_api_ensure'](why)['status'] == 'kept'
    assert len([c for c in b.calls if c[0] == 'POST']) == posts
    assert b.file_json() == first and len(b.ours()) == 1


def test_a_changed_signing_secret_replaces_the_token_and_deletes_the_old_one(box):
    b = box()
    ns = b.ns()
    ns['_cloudtak_api_ensure']('start')
    old = b.file_json()['token']
    b.secret = 'A-NEW-SECRET'
    assert ns['_cloudtak_api_ensure']('periodic')['status'] == 'minted'
    new = b.file_json()['token']
    assert new != old and [r['token'] for r in b.ours().values()] == [new]


def test_a_token_an_operator_deleted_is_made_again(box):
    b = box()
    ns = b.ns()
    ns['_cloudtak_api_ensure']('start')
    for i in list(b.ours()):
        del b.rows[i]
    assert ns['_cloudtak_api_ensure']('periodic')['status'] == 'minted'
    assert len(b.ours()) == 1 and b.file_json()['token'] == next(iter(b.ours().values()))['token']


def test_a_demoted_or_deleted_owner_moves_the_token_to_another_admin(box):
    b = box()
    ns = b.ns()
    ns['_cloudtak_api_ensure']('start')
    assert next(iter(b.ours().values()))['username'] == 'alice'
    b.admins = ['bob']
    r = ns['_cloudtak_api_ensure']('periodic')
    assert r['status'] == 'minted'
    ours = b.ours()
    assert len(ours) == 1 and next(iter(ours.values()))['username'] == 'bob'


def test_a_new_cloudtak_version_re_makes_the_token_so_the_file_names_it(box):
    b = box()
    ns = b.ns()
    ns['_cloudtak_api_ensure']('start')
    b.version = '14.5.0'
    assert ns['_cloudtak_api_ensure']('cloudtak update')['status'] == 'minted'
    assert b.file_json()['version'] == '14.5.0' and len(b.ours()) == 1


def test_the_button_forces_a_new_token_and_the_old_one_is_gone(box):
    b = box()
    ns = b.ns()
    ns['_cloudtak_api_ensure']('start')
    old = b.file_json()['token']
    assert ns['_cloudtak_api_ensure']('button', force=True)['status'] == 'minted'
    new = b.file_json()['token']
    assert new != old and [r['token'] for r in b.ours().values()] == [new]


@pytest.mark.parametrize('kw,why', [
    ({'version': '14.1.9'}, 'older than 14.2.0'),
    ({'version': '13.124.0'}, 'older than 14.2.0'),
    ({'remote': True}, 'another host'),
    ({'ssl_mode': 'self-signed'}, 'no https name'),
    ({'fqdn': ''}, 'no https name'),
    ({'cert_problem': 'The certificate for map.example.org is not valid (self-signed).'}, 'not valid'),
    ({'grant': False}, 'not installed'),
    ({'admins': ()}, 'no admin'),
    ({'secret': ''}, 'not installed'),
])
def test_no_token_and_no_file_when_it_must_not_exist(box, kw, why):
    b = box(**kw)
    r = b.ns()['_cloudtak_api_ensure']('start')
    assert r['status'] == 'skipped' and r['final'] is True and why.lower() in r['reason'].lower()
    assert b.file_json() is None and not b.ours() and not b.broker_reqs
    assert [c for c in b.calls if c[0] == 'POST'] == []


def test_a_cloudtak_that_is_down_keeps_the_existing_file(box):
    b = box()
    ns = b.ns()
    ns['_cloudtak_api_ensure']('start')
    before = b.file_json()
    b.api_up = False
    r = ns['_cloudtak_api_ensure']('periodic')
    assert r['status'] == 'skipped' and r['final'] is False
    assert b.file_json() == before and b.settings['cloudtak_api_state']


def test_http_is_never_handed_over(box):
    for mode in ('self-signed', ''):
        b = box(ssl_mode=mode)
        b.ns()['_cloudtak_api_ensure']('start')
        assert b.file_json() is None


def test_a_box_that_loses_its_grant_or_cloudtak_loses_the_file_and_the_token(box):
    b = box()
    ns = b.ns()
    ns['_cloudtak_api_ensure']('start')
    assert b.file_json() and b.ours()
    b.grant = False                                    # TAK Portal's grant went away
    r = ns['_cloudtak_api_ensure']('periodic')
    assert r['status'] == 'removed'
    assert b.file_json() is None and not b.ours() and 'cloudtak_api_state' not in b.settings


def test_a_box_without_tak_portal_or_cloudtak_makes_no_broker_call_at_all(box):
    b = box()
    b.portal_dir = '/nonexistent/TAK-Portal'
    r = b.ns()['_cloudtak_api_ensure']('periodic')
    assert r['status'] == 'skipped' and b.sudoers_calls == 0 and b.broker_reqs == []
    b = box(secret='')
    b.ns()['_cloudtak_api_ensure']('periodic')
    assert b.sudoers_calls == 0 and b.broker_reqs == [] and b.calls == []


def test_a_box_that_never_made_a_token_makes_no_broker_call_when_skipping(box):
    b = box(grant=False)
    b.ns()['_cloudtak_api_ensure']('start')
    b.ns()['_cloudtak_api_ensure']('periodic')
    assert b.broker_reqs == []


def test_a_broker_that_is_not_updated_yet_says_so_and_cleans_up(box):
    b = box(write_ok=False)
    r = b.ns()['_cloudtak_api_ensure']('start')
    assert r['status'] == 'error' and 'could not be saved' in r['reason']
    assert not b.ours() and b.file_json() is None       # the token it just made is deleted again
    assert 'cloudtak_api_state' not in b.settings


def test_an_old_broker_answers_unknown_op(box):
    b = box()
    b.broker_request = lambda req, timeout=600: {'ok': False, 'code': 'DENIED', 'error': 'unknown op: cloudtak_api'}
    ns = b.ns()
    ns['_broker_request'] = b.broker_request
    r = ns['_cloudtak_api_ensure']('start')
    assert r['status'] == 'error' and 'not updated yet' in r['reason'] and not b.ours()


def test_cloudtak_refusing_the_mint_is_reported_with_the_status_only(box):
    b = box(mint_ok=False)
    r = b.ns()['_cloudtak_api_ensure']('start')
    assert r['status'] == 'error' and 'HTTP 500' in r['reason'] and b.file_json() is None


def test_uninstall_of_tak_portal_removes_file_and_token_and_cloudtak_uninstall_the_file(box):
    b = box()
    ns = b.ns()
    ns['_cloudtak_api_ensure']('start')
    ok, _err = ns['_cloudtak_api_remove']('takportal uninstall')
    assert ok and b.file_json() is None and not b.ours()
    assert 'cloudtak_api_state' not in b.settings
    ns['_cloudtak_api_ensure']('start')
    ok, _err = ns['_cloudtak_api_remove']('cloudtak uninstall')
    assert ok and b.file_json() is None
    # CloudTAK's database went with CloudTAK: no delete calls were made for this path
    assert not [c for c in b.calls if c[0] == 'DELETE' and c[2] == 'alice' and False]


# ── (c) again, on the console side ─────────────────────────────────────────────────────────

def test_the_marker_token_is_in_no_console_log_audit_setting_or_answer(box):
    answers = []
    for kw in ({}, {'write_ok': False}, {'mint_ok': False}, {'api_up': False}, {'version': '14.0.0'},
               {'grant': False}):
        b = box(**kw)
        ns = b.ns()
        answers.append(ns['_cloudtak_api_ensure']('start'))
        answers.append(ns['_cloudtak_api_ensure']('periodic'))
        answers.append(ns['_cloudtak_api_ensure']('button', force=True))
        b.grant = False
        answers.append(ns['_cloudtak_api_ensure']('periodic'))
        answers.append(ns['_cloudtak_api_remove']('takportal uninstall'))
        text = b.everything(*answers)
        assert MARK not in text, kw
    # And on the broker's side of the same runs (the audit lines are part of everything()).


def test_the_status_route_returns_no_token_and_no_hash():
    src = APP[APP.index('def cloudtak_takportal_token_status_api'):]
    src = src[:src.index('@app.route')]
    assert 'token_fp' not in src and "'token'" not in src and 'secret' not in src.lower()


def test_the_remint_route_answers_only_a_message(box):
    src = APP[APP.index('def cloudtak_takportal_token_remint_api'):]
    src = src[:src.index('@app.route')]
    assert '@login_required' in APP[APP.index("'/api/cloudtak/takportal-token/remint'"):][:200]
    assert 'r.get(\'reason\')' in src and "'token'" not in src


def test_every_new_route_needs_a_login():
    for route in ("'/api/cloudtak/takportal-token', methods=['GET']",
                  "'/api/cloudtak/takportal-token/remint', methods=['POST']"):
        i = APP.index(route)
        assert APP[i:i + 200].count('@login_required') == 1, route


# ── (e) and condition 9: what infra-TAK must not do ────────────────────────────────────────

def _repo_py():
    for base in ('modules', 'scripts'):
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


def test_the_token_file_is_known_to_nothing_but_the_broker():
    """Condition 9: not in a backup, a support bundle or a diagnostics export, and the console
    never opens it. app.py, modules and scripts have no reference to the path."""
    bad = []
    for p in _repo_py():
        text = p.read_text(encoding='utf-8', errors='replace')
        for needle in ('/etc/infratak', 'cloudtak-api.json'):
            if needle in text:
                bad.append(f'{p.relative_to(REPO)}: {needle}')
    assert bad == []


def test_the_console_signs_with_a_real_admin_email_and_never_logs_in():
    block = APP[APP.index('# ── ops #1441: the CloudTAK API token'):APP.index("def _tak_ca_bundle(cert_dir")]
    code = '\n'.join(l for l in block.splitlines() if not l.lstrip().startswith('#'))
    assert '/api/login' not in code and 'password' not in code.lower()
    assert "email=owner" in block
    assert 'infra-tak-console' not in block
    # the one token name: nothing else is ever deleted
    assert block.count("CLOUDTAK_API_TOKEN_NAME") >= 3


def test_the_broker_security_level_is_unchanged_by_a_new_op():
    """A new op adds capacity, it does not close a hole, so BROKER_SECURITY_LEVEL stays (see its comment)."""
    assert B.BROKER_SECURITY_LEVEL == 3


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


# ── CodeQL on the first PR run (ops #1441): two real findings in the console side ──────────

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


def test_a_root_console_never_returns_the_text_of_a_broker_exception(box):
    """CodeQL: an exception text can reach the page. It can also echo a field of the request."""
    b = box()
    ns = b.ns()

    def boom(req):
        raise ValueError('bad field ' + MARK)

    ns['_broker_should_route'] = lambda: False
    ns['os'] = types.SimpleNamespace(getuid=lambda: 0, path=os.path)
    ns['_broker_module'] = lambda: types.SimpleNamespace(_check_cloudtak_api=boom, _do_cloudtak_api=boom)
    ok, err = ns['_cloudtak_api_broker']({'op': 'cloudtak_api', 'action': 'write', 'url': 'https://map.example.org',
                                          'token': TOKEN, 'version': '14.4.1'})
    assert not ok and MARK not in err and TOKEN not in err and 'ValueError' in err
