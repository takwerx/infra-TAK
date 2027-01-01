# SPDX-License-Identifier: AGPL-3.0-or-later
"""A step that makes an Authentik application also applies the access policy to it, at once.

ops #3130. app.py cannot be imported in a test, so the functions are cut out of it and run
against an in-memory Authentik.
"""

import ast
import io
import json
import os
import pathlib
import time
import types
import urllib.error
import urllib.parse
import urllib.request

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
POLICY = 'Allow authentik Admins'

COLLECTIONS = ('flows/instances', 'providers/proxy', 'providers/oauth2', 'providers/ldap',
               'providers/all', 'core/applications', 'core/groups', 'core/users', 'policies/all',
               'policies/group_membership', 'policies/expression', 'policies/bindings',
               'crypto/certificatekeypairs', 'propertymappings/provider/scope',
               'propertymappings/scope', 'propertymappings/all', 'outposts/instances')


class FakeAuthentik:
    def __init__(self):
        self.data = {c: [] for c in COLLECTIONS}
        self.events = []
        self.n = 0
        self.data['flows/instances'] = [
            {'pk': 'flow-auth', 'slug': 'default-provider-authorization-implicit-consent',
             'designation': 'authorization'},
            {'pk': 'flow-inv', 'slug': 'default-invalidation-flow', 'designation': 'invalidation'},
        ]
        self.data['core/groups'] = [{'pk': 'grp-admins', 'name': 'authentik Admins'}]
        self.data['crypto/certificatekeypairs'] = [
            {'pk': 'cert-1', 'name': 'authentik Self-signed Certificate'}]
        self.data['core/applications'] = [
            {'pk': 'app-other', 'slug': 'operator-app', 'name': 'Operator app', 'provider': None}]
        scopes = [{'pk': f'scope-{s}', 'scope_name': s, 'name': s,
                   'managed': f'goauthentik.io/providers/oauth2/scope-{s}'}
                  for s in ('openid', 'email', 'profile', 'offline_access')]
        self.data['propertymappings/provider/scope'] = scopes
        self.data['propertymappings/scope'] = scopes

    def _err(self, url, code):
        return urllib.error.HTTPError(url, code, 'err', {}, io.BytesIO(b'{}'))

    def _store(self, coll):
        return 'policies/all' if coll.startswith('policies/') and coll != 'policies/bindings' else coll

    def urlopen(self, req, timeout=None, **kw):
        url = req.full_url
        method = req.get_method()
        parsed = urllib.parse.urlsplit(url)
        path = parsed.path.split('/api/v3/', 1)[1].strip('/')
        query = dict(urllib.parse.parse_qsl(parsed.query))
        coll = next((c for c in sorted(COLLECTIONS, key=len, reverse=True)
                     if path == c or path.startswith(c + '/')), None)
        if coll is None:
            raise self._err(url, 404)
        ident = path[len(coll):].strip('/')
        coll = self._store(coll)
        items = self.data[coll]
        body = json.loads(req.data.decode()) if req.data else None
        if ident:
            item = next((i for i in items if ident in (str(i.get('pk')), i.get('slug'))), None)
            if item is None:
                raise self._err(url, 404)
            if method in ('PATCH', 'PUT'):
                item.update(body)
            if method == 'DELETE':
                items.remove(item)
            return io.BytesIO(json.dumps(item).encode())
        if method == 'POST':
            key = 'slug' if coll == 'core/applications' else 'name'
            if coll != 'policies/bindings' and any(i.get(key) == body.get(key) for i in items):
                raise self._err(url, 400)
            self.n += 1
            new = dict(body, pk=self.n if coll.startswith('providers/') else f'pk-{self.n}')
            if coll.startswith('providers/'):
                new.setdefault('client_id', f'cid-{self.n}')
                new.setdefault('client_secret', 'x')
            items.append(new)
            if coll == 'policies/bindings':
                slug = next((a['slug'] for a in self.data['core/applications']
                             if a['pk'] == body['target']), body['target'])
                self.events.append(('bind', slug))
            return io.BytesIO(json.dumps(new).encode())
        found = list(items)
        for k in ('target', 'designation', 'slug', 'name', 'scope_name', 'managed'):
            if k in query:
                found = [i for i in found if i.get(k) == query[k]]
        if 'name__iexact' in query:
            found = [i for i in found if i.get('name', '').lower() == query['name__iexact'].lower()]
        if 'search' in query:
            needle = query['search'].lower()
            found = [i for i in found if needle in i.get('name', '').lower()]
        return io.BytesIO(json.dumps({'results': found, 'pagination': {'next': 0}}).encode())

    def bound_slugs(self):
        policy = {p['pk'] for p in self.data['policies/all'] if p.get('name') == POLICY}
        apps = {a['pk']: a['slug'] for a in self.data['core/applications']}
        return {apps[b['target']] for b in self.data['policies/bindings'] if b['policy'] in policy}


def _top_level(kind, name):
    for node in TREE.body:
        if kind is ast.FunctionDef and isinstance(node, kind) and node.name == name:
            return ast.get_source_segment(APP, node)
        if kind is ast.Assign and isinstance(node, kind) and any(
                getattr(t, 'id', None) == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} was renamed or removed')


@pytest.fixture
def ak(monkeypatch):
    fake = FakeAuthentik()
    monkeypatch.setattr(urllib.request, 'urlopen', fake.urlopen)
    return fake


def _load(ak, name):
    """Return (function, log) with app.py's helpers stubbed and the real binding step."""
    log = []
    settings = {'fqdn': 'example.test'}
    ns = {
        '__name__': 'cut', 'json': json,
        # the repair step reads Authentik's .env file; this box has none
        'os': types.SimpleNamespace(environ=os.environ, path=types.SimpleNamespace(
            expanduser=lambda p: p, exists=lambda p: True, join=os.path.join)),
        'detect_modules': lambda **k: {},
        'urllib': urllib,
        'time': types.SimpleNamespace(time=time.time, monotonic=time.monotonic, sleep=lambda s: None),
        'load_settings': lambda: settings,
        '_get_authentik_api_url': lambda *a, **k: 'http://ak.test',
        '_get_authentik_env_value': lambda *a, **k: 'tok',
        '_get_authentik_base_url': lambda *a, **k: 'https://ak.example.test',
        '_get_service_domain': lambda s, m: f'{m}.example.test',
        '_pub_hostport': lambda host, *a, **k: host,
        '_caddy_https_port': lambda *a, **k: 443,
        '_proxy_session_validity_to_write': lambda *a, **k: 'hours=24',
        '_get_fedhub_deployment_config': lambda *a, **k: {'deployed': True, 'target_mode': 'remote',
                                                         'remote': {'host': 'hub.example.test'}},
        '_is_module_deployed': lambda *a, **k: True,
        '_webodm_apply_oidc_local_settings': lambda *a, **k: True,
        '_ak_admin_account_email': lambda *a, **k: 'admin@example.test',
        '_portal_enabled': lambda *a, **k: False,
        '_outpost_add_providers_safe': lambda url, h, pks, plog=None: ak.events.append(('outpost', tuple(pks))),
        'W1_MFA_POLICY_NAME': 'infratak-require-mfa',
        'REMOTE_ASSIST_OIDC_SLUG': 'eud-remote-assist',
        '_atlas_access': types.SimpleNamespace(is_access_binding=lambda b: False),
        '_uaslog_access': __import__('modules.uaslog_access', fromlist=['x']),
    }
    for const in ('_PROXY_SESSION_VALIDITY', '_AUTHENTIK_PROXY_CHAIN_SERVICES'):
        exec(_top_level(ast.Assign, const), ns)
    for fn in ('_ak_api_call', '_ensure_app_access_policies', name):
        exec(compile(_top_level(ast.FunctionDef, fn), 'app.py', 'exec'), ns)
    return ns[name], log


def _by_token(fn, log):
    fn('example.test', 'tok', log.append, 'flow-auth', 'flow-inv')


def _with_settings(fn, log):
    fn('example.test', 'tok', log.append, 'flow-auth', 'flow-inv', {'fqdn': 'example.test'})


def _by_settings(fn, log):
    fn({'fqdn': 'example.test'}, log.append)


def _heal(fn, log):
    fn(log.append, {'fqdn': 'example.test'})


CASES = [
    ('_ensure_authentik_fedhub_proxy_app', _by_token, {'federation-hub'}),
    ('_ensure_authentik_fedhub_oauth_app', _by_settings, {'fedhub'}),
    ('_ensure_authentik_console_app', _by_token, {'infratak'}),
    ('_ensure_authentik_webodm_app', _with_settings, {'webodm', 'webodm-oidc'}),
    ('_ensure_authentik_tvr_app', _by_token, {'tak-video-restreamer'}),
    ('_ensure_authentik_meshrelay_app', _by_token, {'meshrelay'}),
    ('_ensure_authentik_netbird_app', _by_settings, {'netbird'}),
    ('_heal_authentik_proxy_chain_all_services', _heal, {'infratak', 'node-red', 'federation-hub'}),
]


@pytest.mark.parametrize('name,call,admin_apps', CASES, ids=[c[0] for c in CASES])
def test_new_admin_application_is_bound_at_once(ak, name, call, admin_apps):
    fn, log = _load(ak, name)
    call(fn, log)
    made = {a['slug'] for a in ak.data['core/applications']}
    assert admin_apps <= made, log
    # exactly these: user-facing apps stay open, and no other app is changed
    assert ak.bound_slugs() == admin_apps, log
    # an app behind the outpost is bound before the outpost starts to serve it
    for i, (kind, value) in enumerate(ak.events):
        if kind == 'outpost':
            served = {a['slug'] for a in ak.data['core/applications'] if a.get('provider') in value}
            assert served & admin_apps <= {v for k, v in ak.events[:i] if k == 'bind'}, ak.events


def test_run_again_adds_no_second_binding(ak):
    fn, log = _load(ak, '_ensure_authentik_fedhub_proxy_app')
    _by_token(fn, log)
    _by_token(fn, log)
    assert len(ak.data['policies/bindings']) == 1, log


# Functions that name the application collection but need no call of their own.
NO_CALL_NEEDED = {
    'app.py:run_takportal_deploy': 'TAK Portal is open to all signed-in users',
    'app.py:_sync_authentik_takportal_provider_url': 'TAK Portal is open to all signed-in users',
    'app.py:_repair_ldap_outpost_token': 'LDAP must stay open for device sign-in',
    'meshrelay.py:ensure_oidc_app': 'phone setup sign-in is open to all signed-in users',
    'atlas.py:ensure_authentik_app': 'binds its own policy',
    'uaslog.py:ensure_sign_in': 'binds its own policy',
}


def _application_writers():
    for path in [REPO / 'app.py', *sorted((REPO / 'modules').glob('*.py'))]:
        tree = TREE if path.name == 'app.py' else ast.parse(path.read_text(encoding='utf-8'))
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef):
                continue
            # the collection URL (where a new application is POSTed), not .../applications/{slug}/
            in_front = {id(part) for c in ast.walk(node) if isinstance(c, ast.JoinedStr)
                        for part in c.values[:-1]}
            if not any(isinstance(c, ast.Constant) and isinstance(c.value, str) and id(c) not in in_front
                       and c.value.endswith('core/applications/') for c in ast.walk(node)):
                continue
            calls = {c.func.id for c in ast.walk(node)
                     if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)}
            yield f'{path.name}:{node.name}', '_ensure_app_access_policies' in calls


def test_every_application_writer_applies_the_access_policy():
    writers = dict(_application_writers())
    assert len(writers) >= len(CASES), writers
    missing = sorted(n for n, binds in writers.items() if not binds and n not in NO_CALL_NEEDED)
    assert not missing, (f'{missing}: call _ensure_app_access_policies(..., only_slugs=...) after the '
                         'application is made, or add the function to NO_CALL_NEEDED with the reason')
    assert not sorted(set(NO_CALL_NEEDED) - set(writers)), 'remove stale NO_CALL_NEEDED entries'
