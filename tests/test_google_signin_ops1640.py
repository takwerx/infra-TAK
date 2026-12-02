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
"""Google sign-in for deputies (ops #1640): Connect and Disconnect on the Authentik page.

app.py cannot be imported in a test, so the functions are cut out of it and run: the code under
test is the shipped text. Authentik is a fake that follows what the P0 spike saw on test6
(Authentik 2026.8.7): list endpoints filter by name, slug or target, deleting a flow deletes its
bindings, a source keeps whatever matching mode and flows it was saved with.

The gate is the policy text Connect writes into Authentik. It is run here against a fake Authentik
user with the same names the spike used (request.user, request.context['oauth_userinfo']), one case
per refusal in the Security review (N1 to N4, N6).
"""

import ast
import json
import pathlib
import re
import sys
import types
import urllib.error

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(APP)

_NAMES = {
    '_GsiError', '_gsi_names', '_gsi_version_ok', '_gsi_normalize_domains', '_gsi_gate_expression',
    '_gsi_ak_client', '_gsi_list', '_gsi_get_or_none', '_gsi_first', '_gsi_authentik_version',
    '_gsi_redirect_base', '_gsi_preflight', '_gsi_ptr', '_gsi_set_policy_binding', '_gsi_set_stage_binding',
    '_gsi_id_stage', '_gsi_patch_id_stage', '_gsi_connect', '_gsi_disconnect', '_gsi_agency_state',
    'GSI_SUFFIX_RE', 'GSI_DOMAIN_RE', 'GSI_CLIENT_ID_RE', 'GSI_SECRET_RE', 'GSI_MFA_STAGE',
    'GSI_LOGIN_STAGE', 'GSI_ID_STAGE', 'GSI_MAX_DOMAINS',
}


def _ns(**extra):
    ns = {'json': json, 're': re, 'urllib': __import__('urllib'),
          'datetime': __import__('datetime').datetime}
    ns['urllib'].error = urllib.error
    ns['urllib'].parse = __import__('urllib.parse', fromlist=['parse'])
    found = set()
    for node in _TREE.body:
        names = []
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        for n in names:
            if n in _NAMES:
                exec(compile(ast.Module(body=[node], type_ignores=[]), f'app.py:{n}', 'exec'), ns)
                found.add(n)
    assert found == _NAMES, f'missing in app.py: {sorted(_NAMES - found)}'
    ns.update(extra)
    return ns


# ---------------------------------------------------------------------------------------------
# A fake Authentik
# ---------------------------------------------------------------------------------------------

class FakeAk:
    KEYS = {'policies/expression': 'pk', 'flows/instances': 'slug', 'flows/bindings': 'pk',
            'policies/bindings': 'pk', 'sources/oauth': 'slug', 'stages/identification': 'pk',
            'stages/authenticator/validate': 'pk', 'stages/user_login': 'pk', 'core/users': 'pk'}

    def __init__(self, version='2026.8.7', users=None):
        self.n = 0
        self.version = version
        self.settings = {'default_user_change_email': False}
        self.store = {k: {} for k in self.KEYS}
        self.calls = []
        self.fail = None          # (method, path prefix) -> raise HTTP 400
        self.mfa = self._add('stages/authenticator/validate', {'name': 'default-authentication-mfa-validation'})
        self.login = self._add('stages/user_login', {'name': 'default-source-authentication-login'})
        self.idstage = self._add('stages/identification', {
            'name': 'default-authentication-identification', 'sources': [], 'show_source_labels': False,
            'user_fields': ['email', 'username']})
        for u in (users or []):
            self._add('core/users', u)

    def _add(self, kind, obj):
        self.n += 1
        obj = dict(obj)
        obj.setdefault('pk', f'{kind.split("/")[-1][:3]}-{self.n}')
        if kind == 'flows/instances':
            obj['policybindingmodel_ptr_id'] = 'ptr-' + obj['pk']      # what Authentik 2026.8.7 returns
        self.store[kind][obj[self.KEYS[kind]]] = obj
        return obj

    def _split(self, path):
        path, _, q = path.partition('?')
        query = dict(p.split('=', 1) for p in q.split('&') if '=' in p)
        parts = path.strip('/').split('/')
        for k in sorted(self.KEYS, key=len, reverse=True):
            kp = k.split('/')
            if parts[:len(kp)] == kp:
                return k, parts[len(kp):], query
        return None, parts, query

    def _view(self, kind, o):
        o = json.loads(json.dumps(o))
        if kind == 'flows/bindings':
            st = self.store['stages/authenticator/validate'].get(o['stage']) or \
                self.store['stages/user_login'].get(o['stage']) or {'name': '?'}
            o['stage_obj'] = {'name': st['name']}
        return o

    def __call__(self, method, path, body=None):
        self.calls.append((method, path.split('?')[0]))
        if self.fail and method == self.fail[0] and path.startswith(self.fail[1]):
            raise self.err(400)
        if path == 'admin/version/':
            return {'version_current': self.version}
        if path == 'admin/settings/':
            return dict(self.settings)
        kind, rest, q = self._split(path)
        if kind is None:
            raise self.err(404)
        key = self.KEYS[kind]
        rows = self.store[kind]
        if method == 'GET' and not rest:
            res = list(rows.values())
            for fk, fv in q.items():
                if fk in ('page', 'page_size', 'include_groups'):
                    continue
                fv = __import__('urllib.parse', fromlist=['x']).unquote(fv)
                if kind == 'policies/bindings' and fk == 'target' and not fv.startswith('ptr-'):
                    raise self.err(400)      # Authentik: "Select a valid choice" for a flow pk (test6)
                res = [r for r in res if str(r.get(fk)) == fv or r.get(fk) == fv]
            return {'results': [self._view(kind, r) for r in res], 'pagination': {'next': 0}}
        if method == 'POST' and not rest:
            body = dict(body)
            if kind == 'sources/oauth':
                assert body.get('enrollment_flow') in (None, '') or True
                body.setdefault('pk', f'src-{self.n + 1}')
            if kind in ('flows/instances', 'sources/oauth') and body.get(key) in rows:
                raise self.err(400)
            if kind == 'policies/bindings' and not str(body.get('target')).startswith('ptr-'):
                body['target'] = 'ptr-' + str(body['target'])      # a POST takes either and stores the id
            return self._view(kind, self._add(kind, body))
        ident = rest[0] if rest else None
        obj = rows.get(ident)
        if obj is None:
            for r in rows.values():
                if r.get('pk') == ident:
                    obj = r
        if obj is None:
            raise self.err(404)
        if method == 'GET':
            return self._view(kind, obj)
        if method in ('PATCH', 'PUT'):
            if kind == 'stages/identification' and not body.get('user_fields') and not body.get('sources'):
                raise self.err(400)      # Authentik validates only what is sent (test6, 2026.8.7)
            if method == 'PUT':
                keep = {key: obj[key], 'pk': obj['pk']}
                obj.clear()
                obj.update(keep)
            obj.update(json.loads(json.dumps(body)))
            return self._view(kind, obj)
        if method == 'DELETE':
            del rows[obj[key]]
            if kind == 'flows/instances':           # Authentik removes the bindings with the flow
                for k2, tgt in (('flows/bindings', obj['pk']), ('policies/bindings', obj['policybindingmodel_ptr_id'])):
                    for pk in [p for p, b in self.store[k2].items() if b.get('target') == tgt]:
                        del self.store[k2][pk]
            return {}
        raise AssertionError((method, path))

    def err(self, code):
        mod = sys.modules[__name__]
        return mod.HTTPErr(code)


class HTTPErr(Exception):
    def __init__(self, code):
        self.code = code


def _client(fake):
    """The fake raises HTTPErr; wrap it the way _gsi_ak_client wraps the real HTTP errors."""
    ns = _ns()

    def ak(method, path, body=None):
        try:
            return fake(method, path, body)
        except HTTPErr as e:
            raise ns['_GsiError'](f'Authentik refused {method} {path.split("?")[0]} (HTTP {e.code})', 502, e.code)
    return ak, ns


GOOD = {'agency': 'cacor', 'email': 'dep@takps.org', 'hd': 'takps.org'}
SECRET = 'GOCSPX-super-secret-value-123'
CLIENT = '1234567890-abcdef.apps.googleusercontent.com'


def _user(name='1234.cacor', email='dep@takps.org', agency='cacor', **kw):
    d = {'username': name, 'email': email, 'attributes': {'agency': agency}, 'is_active': True,
         'type': 'internal'}
    d.update(kw)
    return d


def _connect(fake, cfg=None, domains=('takps.org',), secret=SECRET):
    ak, ns = _client(fake)
    return ak, ns, ns['_gsi_connect'](ak, 'https://authentik.example.org', 'cacor', list(domains), CLIENT,
                                      secret, cfg if cfg is not None else {'agencies': {}})


# ---------------------------------------------------------------------------------------------
# The gate (policy text) against a fake Authentik user
# ---------------------------------------------------------------------------------------------

class _Q:
    def __init__(self, n):
        self.n = n

    def count(self):
        return self.n


def _run_gate(user, info, agency='cacor', domains=('takps.org',), same_email_users=1, groups=None,
              broken_rel=()):
    """Run the policy text the way Authentik does: as a function body that returns True or False."""
    ns = _ns()
    expr = ns['_gsi_gate_expression'](agency, list(domains))

    class _Rel:
        def __init__(self, names):
            self.names = names

        def values_list(self, *a, **k):
            return list(self.names)

    class U:
        pk = 'u1'
        type = 'internal'
        is_active = True
        is_superuser = False
        attributes = {'agency': 'cacor'}
        email = 'dep@takps.org'

    u = U()
    for k, v in (user or {}).items():
        setattr(u, k, v)
    for rel in ('ak_groups', 'groups'):
        if rel not in broken_rel:
            setattr(u, rel, _Rel((groups or {}).get(rel, [])))
    models = types.ModuleType('authentik.core.models')
    models.UserTypes = types.SimpleNamespace(INTERNAL='internal')
    models.User = types.SimpleNamespace(objects=types.SimpleNamespace(
        filter=lambda **k: _Q(same_email_users)))
    saved = {k: sys.modules.get(k) for k in ('authentik', 'authentik.core', 'authentik.core.models')}
    sys.modules['authentik'] = types.ModuleType('authentik')
    sys.modules['authentik.core'] = types.ModuleType('authentik.core')
    sys.modules['authentik.core.models'] = models
    msgs = []
    try:
        body = '\n'.join('    ' + ln for ln in expr.splitlines())
        env = {}
        exec('def _gate(request, ak_logger, ak_message):\n' + body, env)
        req = types.SimpleNamespace(user=u if user is not None else None,
                                    context={'oauth_userinfo': info})
        logger = types.SimpleNamespace(info=lambda *a, **k: msgs.append(('log', a, k)))
        out = env['_gate'](req, logger, lambda m: msgs.append(('msg', m)))
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
    return out, msgs


def test_gate_lets_in_the_agency_deputy_with_a_verified_google_account():
    ok, _ = _run_gate({}, {'email': 'dep@takps.org', 'hd': 'takps.org', 'verified_email': True})
    assert ok is True


INFO = {'email': 'dep@takps.org', 'hd': 'takps.org', 'verified_email': True}


@pytest.mark.parametrize('why,user,info,kw', [
    ('no matched user', None, INFO, {}),
    ('inactive', {'is_active': False}, INFO, {}),
    ('service account', {'type': 'service_account'}, INFO, {}),
    ('superuser', {'is_superuser': True}, INFO, {}),
    ('authentik Admins (ak_groups)', {}, INFO, {'groups': {'ak_groups': ['authentik Admins']}}),
    ('authentik Admins (groups)', {}, INFO, {'groups': {'groups': ['authentik Admins']}}),
    ('tak_ROLE_ADMIN', {}, INFO, {'groups': {'groups': ['tak_ROLE_ADMIN']}}),
    ('other agency', {'attributes': {'agency': 'bse'}}, INFO, {}),
    ('no agency at all', {'attributes': {}}, INFO, {}),
    ('email not verified', {}, dict(INFO, verified_email=False), {}),
    ('email verified flag missing', {}, {k: v for k, v in INFO.items() if k != 'verified_email'}, {}),
    ('wrong Workspace domain (hd)', {}, dict(INFO, hd='evil.org'), {}),
    ('personal Google account (no hd)', {}, {'email': 'dep@takps.org', 'verified_email': True}, {}),
    ('email differs in case', {'email': 'Dep@takps.org'}, INFO, {}),
    ('email differs in value', {'email': 'someone.else@takps.org'}, INFO, {}),
    ('email domain outside the agency', {'email': 'dep@evil.org'}, dict(INFO, email='dep@evil.org'), {}),
    ('same email on two users (N1)', {}, INFO, {'same_email_users': 2}),
    ('cannot read the groups (fail closed)', {}, INFO, {'broken_rel': ('ak_groups', 'groups')}),
])
def test_gate_refuses(why, user, info, kw):
    ok, msgs = _run_gate(user, info, **kw)
    assert ok is False, why
    assert any(m[0] == 'msg' for m in msgs)


def test_gate_reads_groups_from_either_relation_and_needs_only_one():
    # 2026.8 has User.groups, older Authentik has ak_groups. One missing must not open the gate.
    assert _run_gate({}, INFO, broken_rel=('ak_groups',))[0] is True
    assert _run_gate({}, INFO, broken_rel=('groups',))[0] is True
    assert _run_gate({}, INFO, groups={'ak_groups': ['authentik Admins']}, broken_rel=('groups',))[0] is False
    assert _run_gate({}, INFO, groups={'groups': ['authentik Admins']}, broken_rel=('ak_groups',))[0] is False


def test_gate_never_logs_an_email_address():
    ok, msgs = _run_gate({}, dict(INFO, hd='evil.org'))
    assert ok is False
    assert 'dep@takps.org' not in json.dumps(msgs, default=str)


def test_gate_text_cannot_be_made_to_carry_code_through_the_agency_or_domain():
    ns = _ns()
    for bad in ('x"\nimport os\n#', 'a b', "a'b", ''):
        with pytest.raises(ns['_GsiError']):
            ns['_gsi_gate_expression'](bad, ['takps.org'])
    for bad in (['takps.org"]\nimport os\n#'], ['a b.org'], []):
        with pytest.raises(ns['_GsiError']):
            ns['_gsi_gate_expression']('cacor', bad)
    expr = ns['_gsi_gate_expression']('cacor', ['takps.org', 'sheriff.takps.org'])
    ast.parse('def f(request, ak_logger, ak_message):\n' + '\n'.join('    ' + ln for ln in expr.splitlines()))


# ---------------------------------------------------------------------------------------------
# Version gate (Security: GHSA-jw8g-8f5p-9pwm)
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize('ver,ok', [
    ('2026.8.7', True), ('2026.8.9', True), ('2026.11.0', True), ('2026.11.0-rc2', True), ('2027.2.1', True),
    ('2026.8.6', False), ('2026.8.0', False), ('2026.5.9', True), ('2026.5.10', True), ('2026.5.8', False),
    ('2026.2.4', False), ('2025.12.9', False), ('2026.6.1', False), ('latest', False), ('', False),
    (None, False), ('v2026.8.7', True),
])
def test_version_gate(ver, ok):
    assert _ns()['_gsi_version_ok'](ver) is ok


# ---------------------------------------------------------------------------------------------
# Connect
# ---------------------------------------------------------------------------------------------

def test_connect_makes_the_safe_source_gate_flow_and_second_step():
    fake = FakeAk(users=[_user()])
    ak, ns, (summary, cfg) = _connect(fake)
    src = fake.store['sources/oauth']['google-cacor']
    flow = fake.store['flows/instances']['google-signin-cacor']
    pol = next(iter(fake.store['policies/expression'].values()))
    # the three settings that keep Google from making users or skipping the gate
    assert src['user_matching_mode'] == 'email_link'
    assert not src['enrollment_flow']
    assert src['authentik_flow' if False else 'authentication_flow'] == flow['pk']
    assert src['provider_type'] == 'google' and src['enabled'] is True
    # the gate: bound to the flow, deny on error, denies when the policy is false
    pb = [b for b in fake.store['policies/bindings'].values() if b['target'] == flow['policybindingmodel_ptr_id']]
    assert len(pb) == 1 and pb[0]['policy'] == pol['pk']
    assert pb[0]['failure_result'] is False and pb[0]['negate'] is False and pb[0]['enabled'] is True
    assert pol['execution_logging'] is True
    assert 'AGENCY = "cacor"' in pol['expression'] and 'DOMAINS = ["takps.org"]' in pol['expression']
    # Authentik's own second step runs before the login stage
    sb = sorted((b['order'], fake.store['stages/authenticator/validate'].get(b['stage'], fake.store['stages/user_login'].get(b['stage']))['name'])
                for b in fake.store['flows/bindings'].values() if b['target'] == flow['pk'])
    assert sb == [(30, 'default-authentication-mfa-validation'), (100, 'default-source-authentication-login')]
    # on the login page, with labels so two agencies can be told apart
    assert src['pk'] in fake.idstage['sources'] and fake.idstage['show_source_labels'] is True
    assert summary['redirect_uri'] == 'https://authentik.example.org/source/oauth/callback/google-cacor/'
    assert cfg['agencies']['cacor']['domains'] == ['takps.org']
    assert cfg['login_page'] == {'prev_show_source_labels': False}


def test_the_client_secret_goes_to_authentik_only():
    fake = FakeAk(users=[_user()])
    ak, ns, (summary, cfg) = _connect(fake)
    assert fake.store['sources/oauth']['google-cacor']['consumer_secret'] == SECRET
    assert SECRET not in json.dumps(summary) and SECRET not in json.dumps(cfg)
    # no audit(), print() or log line in the new code names the secret
    start = APP.index('# ═══ ops #1640 — Google sign-in for deputies')
    block = APP[start:APP.index('def _run_authentik_deploy_remote')]
    for ln in block.splitlines():
        if re.search(r'\b(audit|print|logging|logger\.\w+|plog|jsonify)\(', ln):
            assert 'client_secret' not in ln and 'consumer_secret' not in ln, ln


def test_an_authentik_error_never_carries_what_was_sent():
    """Authentik can echo a rejected field in its 400 body, and one field is the client secret."""
    ns = _ns()
    body = json.dumps({'consumer_secret': [SECRET]}).encode()

    def boom(*a, **k):
        import io
        raise urllib.error.HTTPError('http://ak', 400, 'bad', {}, io.BytesIO(body))
    ns['_ak_api_call'] = boom
    ak = ns['_gsi_ak_client']('http://ak', {})
    with pytest.raises(ns['_GsiError']) as e:
        ak('POST', 'sources/oauth/', {'consumer_secret': SECRET})
    assert SECRET not in e.value.msg and '400' in e.value.msg


def test_older_authentik_is_refused_and_nothing_is_made():
    fake = FakeAk(version='2026.8.6', users=[_user()])
    ak, ns = _client(fake)
    with pytest.raises(ns['_GsiError']) as e:
        ns['_gsi_connect'](ak, 'https://a.example.org', 'cacor', ['takps.org'], CLIENT, SECRET, {'agencies': {}})
    assert '2026.8.7' in e.value.msg
    assert not any(m != 'GET' for m, _p in fake.calls)


def test_two_users_with_one_email_stop_connect():
    fake = FakeAk(users=[_user(), _user(name='5678.cacor', email='DEP@takps.org')])
    ak, ns = _client(fake)
    with pytest.raises(ns['_GsiError']) as e:
        ns['_gsi_connect'](ak, 'https://a.example.org', 'cacor', ['takps.org'], CLIENT, SECRET, {'agencies': {}})
    assert 'more than one' in e.value.msg
    assert not any(m != 'GET' for m, _p in fake.calls)


def test_the_same_email_on_a_user_of_another_agency_also_stops_connect():
    """N1: the matcher searches ALL users by email, not only this agency's."""
    fake = FakeAk(users=[_user(), _user(name='9.bse', email='dep@takps.org', agency='bse')])
    ak, ns = _client(fake)
    with pytest.raises(ns['_GsiError']):
        ns['_gsi_connect'](ak, 'https://a.example.org', 'cacor', ['takps.org'], CLIENT, SECRET, {'agencies': {}})


def test_users_who_can_change_their_own_email_stop_connect():
    fake = FakeAk(users=[_user()])
    fake.settings['default_user_change_email'] = True
    ak, ns = _client(fake)
    with pytest.raises(ns['_GsiError']) as e:
        ns['_gsi_connect'](ak, 'https://a.example.org', 'cacor', ['takps.org'], CLIENT, SECRET, {'agencies': {}})
    assert 'change' in e.value.msg and not any(m != 'GET' for m, _p in fake.calls)


def test_preflight_warns_about_capital_letters_missing_emails_and_other_domains():
    fake = FakeAk(users=[_user(), _user(name='2.cacor', email='Cap@takps.org'), _user(name='3.cacor', email=''),
                         _user(name='4.cacor', email='x@elsewhere.org')])
    ak, ns = _client(fake)
    res = ns['_gsi_preflight'](ak, 'cacor', ['takps.org'])
    assert res['blockers'] == [] and res['agency_users'] == 4
    text = ' '.join(res['warnings'])
    assert '2.cacor' in text and '3.cacor' in text and '4.cacor' in text and '1234.cacor' not in text


def test_a_source_this_console_did_not_make_is_not_taken_over():
    fake = FakeAk(users=[_user()])
    fake._add('sources/oauth', {'slug': 'google-cacor', 'name': 'by hand', 'user_matching_mode': 'identifier'})
    ak, ns = _client(fake)
    with pytest.raises(ns['_GsiError']) as e:
        ns['_gsi_connect'](ak, 'https://a.example.org', 'cacor', ['takps.org'], CLIENT, SECRET, {'agencies': {}})
    assert 'did not make' in e.value.msg
    assert fake.store['sources/oauth']['google-cacor']['user_matching_mode'] == 'identifier'


def test_missing_second_step_stage_means_no_connect():
    fake = FakeAk(users=[_user()])
    fake.store['stages/authenticator/validate'].clear()
    ak, ns = _client(fake)
    with pytest.raises(ns['_GsiError']) as e:
        ns['_gsi_connect'](ak, 'https://a.example.org', 'cacor', ['takps.org'], CLIENT, SECRET, {'agencies': {}})
    assert 'second step' in e.value.msg
    assert not any(m != 'GET' for m, _p in fake.calls)


def test_connect_twice_changes_nothing_and_updates_the_gate_and_secret():
    fake = FakeAk(users=[_user()])
    ak, ns, (summary, cfg) = _connect(fake)
    counts = {k: len(v) for k, v in fake.store.items()}
    summary2, cfg2 = ns['_gsi_connect'](ak, 'https://authentik.example.org', 'cacor', ['takps.org', 'sheriff.takps.org'],
                                        CLIENT, 'NEW-secret-value-999', cfg)
    assert {k: len(v) for k, v in fake.store.items()} == counts
    assert fake.store['sources/oauth']['google-cacor']['consumer_secret'] == 'NEW-secret-value-999'
    pol = next(iter(fake.store['policies/expression'].values()))
    assert '"sheriff.takps.org"' in pol['expression']
    assert fake.idstage['sources'].count(fake.store['sources/oauth']['google-cacor']['pk']) == 1
    assert cfg2['login_page']['prev_show_source_labels'] is False


def test_a_failed_connect_leaves_nothing_behind_and_keeps_what_was_there():
    fake = FakeAk(users=[_user()])
    keep = fake._add('policies/expression', {'name': 'somebody-elses', 'expression': 'return True'})
    before = {k: set(v) for k, v in fake.store.items()}
    fake.fail = ('POST', 'sources/oauth')
    ak, ns = _client(fake)
    with pytest.raises(ns['_GsiError']):
        ns['_gsi_connect'](ak, 'https://a.example.org', 'cacor', ['takps.org'], CLIENT, SECRET, {'agencies': {}})
    assert {k: set(v) for k, v in fake.store.items()} == before
    assert keep['pk'] in fake.store['policies/expression']
    assert fake.idstage['sources'] == [] and fake.idstage['show_source_labels'] is False


def test_a_source_that_comes_back_with_unsafe_settings_is_not_accepted():
    fake = FakeAk(users=[_user()])
    orig = fake.__call__

    class Unsafe(FakeAk):
        def __call__(self, method, path, body=None):
            if method == 'POST' and path == 'sources/oauth/':
                body = dict(body, user_matching_mode='identifier')   # Authentik "forgets" the safe mode
            return FakeAk.__call__(self, method, path, body)
    fake.__class__ = Unsafe
    ak, ns = _client(fake)
    with pytest.raises(ns['_GsiError']) as e:
        ns['_gsi_connect'](ak, 'https://a.example.org', 'cacor', ['takps.org'], CLIENT, SECRET, {'agencies': {}})
    assert 'safe settings' in e.value.msg
    assert fake.store['sources/oauth'] == {}


# ---------------------------------------------------------------------------------------------
# Status, Disconnect
# ---------------------------------------------------------------------------------------------

def test_status_reads_authentik_not_the_file():
    fake = FakeAk(users=[_user()])
    ak, ns, (summary, cfg) = _connect(fake)
    rec = cfg['agencies']['cacor']
    assert ns['_gsi_agency_state'](ak, 'cacor', rec)['state'] == 'on'
    assert ns['_gsi_agency_state'](ak, 'bse', None) == {'state': 'off', 'problems': []}
    # somebody gives the source a way to make users, or drops the gate: the card must say broken
    fake.store['sources/oauth']['google-cacor']['enrollment_flow'] = 'some-flow'
    st = ns['_gsi_agency_state'](ak, 'cacor', rec)
    assert st['state'] == 'broken' and any('make new users' in p for p in st['problems'])
    fake.store['sources/oauth']['google-cacor']['enrollment_flow'] = None
    fake.store['policies/bindings'].clear()
    st = ns['_gsi_agency_state'](ak, 'cacor', rec)
    assert st['state'] == 'broken' and any('not bound' in p for p in st['problems'])


def test_disconnect_removes_everything_and_puts_the_login_page_back():
    fake = FakeAk(users=[_user()])
    ak, ns, (summary, cfg) = _connect(fake)
    before_users = json.dumps(fake.store['core/users'], sort_keys=True)
    cfg2 = ns['_gsi_disconnect'](ak, 'cacor', cfg)
    assert fake.store['sources/oauth'] == {} and fake.store['flows/instances'] == {}
    assert fake.store['policies/expression'] == {} and fake.store['policies/bindings'] == {}
    assert fake.store['flows/bindings'] == {}
    assert fake.idstage['sources'] == [] and fake.idstage['show_source_labels'] is False
    assert cfg2 == {'agencies': {}}
    assert json.dumps(fake.store['core/users'], sort_keys=True) == before_users      # nobody was touched


def test_disconnect_one_agency_leaves_the_other_and_the_labels():
    fake = FakeAk(users=[_user(), _user(name='1.bse', email='a@bse.gov', agency='bse')])
    ak, ns = _client(fake)
    _s1, cfg = ns['_gsi_connect'](ak, 'https://a.example.org', 'cacor', ['takps.org'], CLIENT, SECRET, {'agencies': {}})
    _s2, cfg = ns['_gsi_connect'](ak, 'https://a.example.org', 'bse', ['bse.gov'], CLIENT, SECRET, cfg)
    assert len(fake.idstage['sources']) == 2
    cfg = ns['_gsi_disconnect'](ak, 'cacor', cfg)
    assert list(fake.store['sources/oauth']) == ['google-bse']
    assert fake.idstage['sources'] == [fake.store['sources/oauth']['google-bse']['pk']]
    assert fake.idstage['show_source_labels'] is True and list(cfg['agencies']) == ['bse']
    cfg = ns['_gsi_disconnect'](ak, 'bse', cfg)
    assert fake.idstage['sources'] == [] and fake.idstage['show_source_labels'] is False


def test_disconnect_finishes_a_half_made_connect_and_is_safe_to_repeat():
    fake = FakeAk(users=[_user()])
    ak, ns, (summary, cfg) = _connect(fake)
    del fake.store['flows/instances']['google-signin-cacor']        # half gone
    cfg = ns['_gsi_disconnect'](ak, 'cacor', cfg)
    assert fake.store['sources/oauth'] == {} and fake.store['policies/expression'] == {}
    assert ns['_gsi_disconnect'](ak, 'cacor', cfg) == {'agencies': {}}     # nothing left: still fine


def test_disconnect_never_deletes_a_stranger_with_a_similar_name():
    fake = FakeAk(users=[_user()])
    fake._add('sources/oauth', {'slug': 'google-other', 'name': 'x', 'user_matching_mode': 'identifier'})
    ak, ns, (summary, cfg) = _connect(fake)
    ns['_gsi_disconnect'](ak, 'cacor', cfg)
    assert list(fake.store['sources/oauth']) == ['google-other']


# ---------------------------------------------------------------------------------------------
# Input rules
# ---------------------------------------------------------------------------------------------

def test_domains_are_cleaned_and_checked():
    ns = _ns()
    n = ns['_gsi_normalize_domains']
    assert n('Takps.org, @sheriff.takps.org  takps.org') == ['takps.org', 'sheriff.takps.org']
    for bad in ('', 'localhost', 'a b', 'x/y.org', 'one.org,two.org,three.org,four.org,five.org,six.org'):
        with pytest.raises(ns['_GsiError']):
            n(bad)


def test_google_key_shapes():
    ns = _ns()
    assert ns['GSI_CLIENT_ID_RE'].match(CLIENT) and not ns['GSI_CLIENT_ID_RE'].match('abc')
    assert not ns['GSI_CLIENT_ID_RE'].match(CLIENT + ' x')
    assert ns['GSI_SECRET_RE'].match(SECRET) and not ns['GSI_SECRET_RE'].match('has space in it')


@pytest.mark.parametrize('base,ok', [
    ('https://authentik.example.org', True), ('http://authentik.example.org', False),
    ('http://10.1.2.3:9090', False), ('https://10.1.2.3', False), ('https://localhost', False),
])
def test_google_needs_an_https_address_with_a_name(base, ok):
    ns = _ns(_get_authentik_base_url=lambda s: base)
    assert ns['_gsi_redirect_base']({})[1] is ok


# ---------------------------------------------------------------------------------------------
# The card on the Authentik page
# ---------------------------------------------------------------------------------------------

def test_the_card_talks_only_to_routes_that_exist_and_never_stores_the_secret():
    html = (REPO / 'templates' / 'authentik.html').read_text(encoding='utf-8')
    i = html.index('id="gsi-card"')
    js = html[html.index('// ── Google sign-in (ops #1640)'):html.index('// ── Collapsible sections')]
    card = html[i:html.index('{% endif %}', i)] + js
    urls = set(re.findall(r"/api/authentik/google-signin/[a-z-]+", card))
    assert urls == {'/api/authentik/google-signin/status', '/api/authentik/google-signin/check',
                    '/api/authentik/google-signin/connect', '/api/authentik/google-signin/disconnect'}
    for u in urls:
        assert f"@app.route('{u}'" in APP, u
    assert 'type="password"' in card and 'autocomplete="new-password"' in card
    assert 'localStorage' not in card and 'sessionStorage' not in card
    assert 'login_required' in APP[APP.index("@app.route('/api/authentik/google-signin/connect'"):][:120]


# ---------------------------------------------------------------------------------------------
# Security read of the draft (ops #1640, Dec 2): each case below fails on the first draft
# ---------------------------------------------------------------------------------------------

def test_connect_stops_when_authentik_settings_cannot_be_read():
    """The 'users can change their own email' check must fail closed: a read error is a blocker."""
    fake = FakeAk(users=[_user()])
    fake.fail = ('GET', 'admin/settings/')
    ak, ns = _client(fake)
    with pytest.raises(ns['_GsiError']) as e:
        ns['_gsi_connect'](ak, 'https://a.example.org', 'cacor', ['takps.org'], CLIENT, SECRET, {'agencies': {}})
    assert 'could not be read' in e.value.msg
    assert not any(m != 'GET' for m, _p in fake.calls)      # nothing was made


def test_status_says_broken_when_the_gate_policy_was_edited_in_authentik():
    fake = FakeAk(users=[_user()])
    ak, ns, (summary, cfg) = _connect(fake)
    rec = cfg['agencies']['cacor']
    assert ns['_gsi_agency_state'](ak, 'cacor', rec)['state'] == 'on'
    next(iter(fake.store['policies/expression'].values()))['expression'] = 'return True'
    st = ns['_gsi_agency_state'](ak, 'cacor', rec)
    assert st['state'] == 'broken' and any('gate policy was changed' in p for p in st['problems'])


def test_disconnect_succeeds_when_only_the_label_restore_is_refused():
    """Everything is already removed when the cosmetic label PATCH fails: no error, no stuck state."""
    fake = FakeAk(users=[_user()])
    ak, ns, (summary, cfg) = _connect(fake)

    def picky(method, path, body=None):
        if method == 'PATCH' and path.startswith('stages/identification/') and 'show_source_labels' in (body or {}):
            raise ns['_GsiError']('Authentik refused PATCH (HTTP 400)', 502, 400)
        return ak(method, path, body)
    cfg2 = ns['_gsi_disconnect'](picky, 'cacor', cfg)
    assert cfg2 == {'agencies': {}}
    assert fake.store['sources/oauth'] == {} and fake.store['flows/instances'] == {}
    assert fake.store['policies/expression'] == {}


@pytest.mark.parametrize('raw', [5, {'a': 'b.org'}, 12.5, True])
def test_domains_of_the_wrong_type_are_a_clean_refusal_not_a_crash(raw):
    ns = _ns()
    with pytest.raises(ns['_GsiError']):
        ns['_gsi_normalize_domains'](raw)


def test_the_routes_accept_only_a_json_object_body():
    for name in ('google_signin_check_api', 'google_signin_connect_api', 'google_signin_disconnect_api'):
        m = re.search(r'def %s\(\):.*?(?=\n@app\.route|\Z)' % name, APP, re.S)
        assert m, name
        assert 'd = d if isinstance(d, dict) else {}' in m.group(0), name
