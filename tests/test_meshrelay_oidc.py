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
"""MeshRelay dashboard sign-on: an Authentik OAuth2/OpenID provider and application for MeshRelay.

Tested against the fake console and fake Authentik of test_meshrelay_directory.py, with the OAuth2
endpoints added: a fresh deploy creates one confidential provider (strict callback, grant type
authorization_code, a signing key, openid/email/profile) and the application meshrelay-oidc with
no binding; the secret goes to a 600 `ptt` file next to the directory token and never into the
unit, the logs, the settings or a command; a re-run creates nothing and never rotates the secret;
a domain change moves the callback; an older MeshRelay, no Authentik or the switch off writes
nothing; uninstall removes the application, the provider and the file. That Authentik accepts what
is sent is a box test (tools/ssotest/oidcapp_check.py).
"""

import importlib.util
import json
import pathlib
import shlex
import urllib.parse

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


D = _load('test_meshrelay_directory_shared', 'tests/test_meshrelay_directory.py')
B = D.B
M = D.M

SECRET = 'S3cretS3cretS3cret' * 7
ISSUER = 'https://authentik.example.org/application/o/meshrelay-oidc/'
CALLBACK = 'https://meshrelay.example.org/api/oidc/callback'


class FakeAuthentikOIDC(D.FakeAuthentik):
    """The directory fake plus flows, signing keys, scope mappings, OAuth2 providers and
    applications. Records every call; a PATCH that names the client ID or secret fails."""

    def __init__(self, signing_keys=True):
        super().__init__()
        self.providers, self.apps, self.patches = {}, {}, []
        self.certs = ([{'pk': 'cert-other', 'name': 'aaa other'},
                       {'pk': 'cert-ak', 'name': 'authentik Self-signed Certificate'}] if signing_keys else [])
        self.secret_n = 0

    def __call__(self, path, method='GET', data=None):
        u = urllib.parse.urlsplit(path)
        p, q = u.path.strip('/'), dict(urllib.parse.parse_qsl(u.query))
        parts = p.split('/')
        if p == 'flows/instances':
            self.calls.append((method, path))
            if q.get('designation') == 'authorization':
                return 200, {'results': [{'pk': 'flow-explicit', 'slug': 'default-provider-authorization-explicit-consent'},
                                         {'pk': 'flow-implicit', 'slug': 'default-provider-authorization-implicit-consent'}]}
            return 200, {'results': [{'pk': 'flow-inv-provider', 'slug': 'default-provider-invalidation-flow'},
                                     {'pk': 'flow-inv', 'slug': 'default-invalidation-flow'}]}
        if p == 'crypto/certificatekeypairs':
            self.calls.append((method, path))
            return 200, {'results': list(self.certs)}
        if p == 'propertymappings/provider/scope':
            self.calls.append((method, path))
            return 200, {'results': [
                {'pk': 'map-custom-email', 'scope_name': 'email', 'managed': None},
                {'pk': 'map-email', 'scope_name': 'email', 'managed': 'goauthentik.io/providers/oauth2/scope-email'},
                {'pk': 'map-offline', 'scope_name': 'offline_access',
                 'managed': 'goauthentik.io/providers/oauth2/scope-offline_access'},
                {'pk': 'map-openid', 'scope_name': 'openid', 'managed': 'goauthentik.io/providers/oauth2/scope-openid'},
                {'pk': 'map-profile', 'scope_name': 'profile', 'managed': 'goauthentik.io/providers/oauth2/scope-profile'}]}
        if parts[:2] == ['providers', 'oauth2']:
            self.calls.append((method, path))
            if len(parts) == 2 and method == 'GET':
                return 200, {'results': [{'pk': x['pk'], 'name': x['name']} for x in self.providers.values()
                                         if x['name'] == q.get('name')]}
            if len(parts) == 2 and method == 'POST':
                assert 'client_secret' not in data and 'client_id' not in data
                self.secret_n += 1
                x = dict(data, pk=self._pk(), client_id=f'cid{self.n}abc', client_secret=f'{SECRET}{self.secret_n}',
                         sub_mode='hashed_user_id')
                self.providers[x['pk']] = x
                return 201, dict(x)
            pk = int(parts[2])
            if pk not in self.providers:
                return 404, None
            if method == 'PATCH':
                assert 'client_secret' not in data and 'client_id' not in data, 'the secret must never be sent'
                self.patches.append(dict(data))
                self.providers[pk].update(data)
                return 200, dict(self.providers[pk])
            if method == 'DELETE':
                del self.providers[pk]
                return 204, None
            return 200, dict(self.providers[pk])
        if parts[:2] == ['core', 'applications']:
            self.calls.append((method, path))
            if len(parts) == 2 and method == 'POST':
                self.apps[data['slug']] = dict(data)
                return 201, dict(data)
            a = self.apps.get(parts[2])
            if not a:
                return 404, None
            if method == 'PATCH':
                a.update(data)
                return 200, dict(a)
            if method == 'DELETE':
                del self.apps[parts[2]]
                return 204, None
            return 200, dict(a)
        if p.startswith('policies/'):
            raise AssertionError('the sign-on application must not get a policy or group binding')
        return super().__call__(path, method, data)


class OrgBox(D.Box):
    """A box on example.org whose service names follow its fqdn (a domain change moves them)."""

    def __init__(self, web, **kw):
        kw.setdefault('fqdn', 'example.org')
        kw.setdefault('ak', FakeAuthentikOIDC())
        super().__init__(web, **kw)

    def ctx(self):
        c = super().ctx()
        c['_get_service_domain'] = lambda s, k: f'{k}.{s["fqdn"]}' if (s.get('fqdn') or '') else ''
        return c


@pytest.fixture
def box(monkeypatch):
    web = D._pin(monkeypatch)
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    monkeypatch.setattr(M, 'time', D.types.SimpleNamespace(sleep=lambda s: None))
    monkeypatch.setattr(M, '_selinux_enforcing', lambda: False)
    return OrgBox(web)


def _oidc_env(unit):
    return [ln for ln in unit.splitlines()
            if ln.startswith(('Environment=' + M.OIDC_ENV_PREFIX, 'Environment="' + M.OIDC_ENV_PREFIX))]


def _secret_writes(b):
    return sum(1 for e in b.events if e[:2] == ['WRITE', M.DIR_SECRETS + '/.oidc-client-secret.new'])


def _the_provider(ak):
    assert len(ak.providers) == 1
    return next(iter(ak.providers.values()))


# ── fresh deploy ─────────────────────────────────────────────────────────────────────────────

def test_a_fresh_deploy_creates_the_provider_and_the_application(box):
    D._deploy(box)
    prov = _the_provider(box.ak)
    assert prov['name'] == M.OIDC_PROVIDER and prov['client_type'] == 'confidential'
    assert prov['redirect_uris'] == [{'matching_mode': 'strict', 'url': CALLBACK}]
    assert prov['grant_types'] == ['authorization_code']
    assert prov['signing_key'] == 'cert-ak'                       # RS256: Authentik's own key
    assert prov['property_mappings'] == ['map-openid', 'map-email', 'map-profile']   # the managed ones
    assert prov['authorization_flow'] == 'flow-implicit' and prov['invalidation_flow'] == 'flow-inv'
    assert prov['sub_mode'] == 'hashed_user_id' and 'sub_mode' not in [k for c in box.ak.patches for k in c]
    app = box.ak.apps[M.OIDC_SLUG]
    assert app == {'name': M.OIDC_APP, 'slug': 'meshrelay-oidc', 'provider': prov['pk'],
                   'meta_launch_url': 'blank://blank'}
    assert M.OIDC_SLUG != 'meshrelay'                             # the forward-auth application's slug
    assert box.settings[M.OIDC_KEY] == {'issuer': ISSUER, 'client_id': prov['client_id'], 'redirect': CALLBACK}


def test_the_unit_gets_the_five_lines_and_the_group_line_is_quoted(box):
    D._deploy(box)
    cid = _the_provider(box.ak)['client_id']
    assert _oidc_env(box.unit()) == [
        f'Environment=MESHRELAY_OIDC_ISSUER={ISSUER}',
        f'Environment=MESHRELAY_OIDC_CLIENT_ID={cid}',
        'Environment=MESHRELAY_OIDC_CLIENT_SECRET_FILE=/opt/meshrelay/secrets/oidc-client-secret',
        f'Environment=MESHRELAY_OIDC_REDIRECT_URL={CALLBACK}',
        'Environment="MESHRELAY_OIDC_SUPER_ADMIN_GROUPS=authentik Admins"',
    ]


def test_the_quoted_group_line_is_one_assignment_with_the_space_kept():
    line = M.oidc_env_lines({'issuer': ISSUER, 'client_id': 'abc', 'redirect': CALLBACK})[-1]
    assert line == 'Environment="MESHRELAY_OIDC_SUPER_ADMIN_GROUPS=authentik Admins"'
    # systemd splits Environment= like a shell word list: one quoted word, one assignment
    assert shlex.split(line.split('=', 1)[1]) == ['MESHRELAY_OIDC_SUPER_ADMIN_GROUPS=authentik Admins']
    # unquoted, the same value would set the variable to "authentik" and add a bare word "Admins"
    assert len(shlex.split(f'MESHRELAY_OIDC_SUPER_ADMIN_GROUPS={M.OIDC_SUPER_ADMIN_GROUPS}')) == 2


def test_broker_accepts_the_unit_with_both_sets_of_lines():
    oidc = {'issuer': ISSUER, 'client_id': 'cid1abc', 'redirect': CALLBACK}
    B._check_unit_write(M.UNIT_PATH, M.unit_text(directory={'url': 'http://127.0.0.1:9090'}, oidc=oidc).encode(), 'w')
    B._check_unit_write(M.UNIT_PATH, M.unit_text(oidc=oidc).encode(), 'w')


@pytest.mark.parametrize('bad', [{'issuer': ISSUER + '\nEnvironment=X=1'},
                                 {'issuer': 'http://authentik.example.org/application/o/meshrelay-oidc/'},
                                 {'issuer': 'https://authentik.example.org/application/o/other/'},
                                 {'client_id': 'a b'}, {'client_id': 'a"b'}, {'client_id': ''},
                                 {'redirect': 'https://meshrelay.example.org/elsewhere'},
                                 {'redirect': CALLBACK + '%0a'}])
def test_an_unsafe_value_is_refused(bad):
    with pytest.raises(ValueError):
        M.oidc_env_lines({'issuer': ISSUER, 'client_id': 'cid1abc', 'redirect': CALLBACK, **bad})


# ── the secret file ──────────────────────────────────────────────────────────────────────────

def test_the_secret_file_is_600_owned_by_ptt_next_to_the_directory_token(box):
    D._deploy(box)
    content, owner, mode = box.files[M.OIDC_SECRET_PATH]
    assert (content.strip(), owner, mode) == (SECRET + '1', 'ptt', 0o600)
    assert M.OIDC_SECRET_PATH == '/opt/meshrelay/secrets/oidc-client-secret'
    assert not M.OIDC_SECRET_PATH.startswith(M.DATA_DIR + '/')   # outside the app's writable path
    tmp = M.DIR_SECRETS + '/.oidc-client-secret.new'
    w = box.events.index(['WRITE', tmp, 0o600, 'atomic'])
    c = box.events.index(['chown', '-h', 'ptt:ptt', tmp])
    m = box.events.index(['mv', '-f', tmp, M.OIDC_SECRET_PATH])
    assert w < c < m and tmp not in box.files


def test_broker_allows_every_command_the_secret_file_needs():
    tmp = M.DIR_SECRETS + '/.oidc-client-secret.new'
    for argv in (['rm', '-f', tmp], ['chown', '-h', 'ptt:ptt', tmp], ['mv', '-f', tmp, M.OIDC_SECRET_PATH],
                 ['stat', '-c', '%F %U %a', M.OIDC_SECRET_PATH], ['rm', '-f', M.OIDC_SECRET_PATH, tmp]):
        assert B._evaluate({'op': 'exec', 'argv': argv})[0] == 'ALLOW', argv
    assert B._evaluate({'op': 'write', 'path': tmp, 'mode': 'w', 'content_b64': ''})[0] == 'ALLOW'
    assert B._evaluate({'op': 'read', 'path': M.OIDC_SECRET_PATH})[0] == 'ALLOW'


def test_the_secret_is_never_in_the_unit_the_logs_the_settings_or_a_command(box):
    D._deploy(box)
    secret = box.files[M.OIDC_SECRET_PATH][0].strip()
    others = {k: v for k, v in box.files.items() if k != M.OIDC_SECRET_PATH}
    blob = '\n'.join(D._log()) + json.dumps(box.settings) + repr(box.cmds()) + repr(others)
    assert secret not in blob


# ── re-run, domain change ────────────────────────────────────────────────────────────────────

def test_a_re_run_creates_nothing_and_never_rotates_the_secret(box):
    D._deploy(box)
    first = box.files[M.OIDC_SECRET_PATH][0]
    writes = _secret_writes(box)
    oidc_posts = [c for c in box.ak.calls if c[0] == 'POST' and c[1].startswith(('providers/', 'core/applications'))]
    D._deploy(box)
    assert box.files[M.OIDC_SECRET_PATH][0] == first and _secret_writes(box) == writes
    assert [c for c in box.ak.calls if c[0] == 'POST' and c[1].startswith(('providers/', 'core/applications'))] \
        == oidc_posts
    assert box.ak.patches == [] and len(box.ak.providers) == 1 and len(box.ak.apps) == 1
    assert any('secret file unchanged' in m for m in D._log())


def test_a_domain_change_moves_the_callback_and_keeps_the_client(box):
    D._deploy(box)
    prov = _the_provider(box.ak)
    cid, writes = prov['client_id'], _secret_writes(box)
    box.settings['fqdn'] = 'new.example.org'
    D._deploy(box)
    assert box.ak.patches == [{'redirect_uris': [{'matching_mode': 'strict',
                                                  'url': 'https://meshrelay.new.example.org/api/oidc/callback'}]}]
    assert _the_provider(box.ak)['client_id'] == cid and _secret_writes(box) == writes
    env = _oidc_env(box.unit())
    assert 'Environment=MESHRELAY_OIDC_ISSUER=https://authentik.new.example.org/application/o/meshrelay-oidc/' in env
    assert 'Environment=MESHRELAY_OIDC_REDIRECT_URL=https://meshrelay.new.example.org/api/oidc/callback' in env


def test_a_widened_or_broken_provider_is_put_back_without_a_new_secret(box):
    D._deploy(box)
    prov = _the_provider(box.ak)
    prov.update(client_type='public', grant_types=[], signing_key=None, property_mappings=['map-openid'])
    D._deploy(box)
    assert _the_provider(box.ak)['client_secret'] == SECRET + '1'
    assert prov['client_type'] == 'confidential' and prov['grant_types'] == ['authorization_code']
    assert prov['signing_key'] == 'cert-ak'
    assert prov['property_mappings'] == ['map-openid', 'map-email', 'map-profile']


def test_a_hand_made_application_is_adopted_not_duplicated(box):
    ak = box.ak
    st, made = ak('providers/oauth2/', 'POST', {'name': 'hand made', 'client_type': 'confidential',
                                                 'redirect_uris': [], 'grant_types': ['authorization_code'],
                                                 'signing_key': 'cert-ak', 'authorization_flow': 'flow-implicit',
                                                 'invalidation_flow': 'flow-inv',
                                                 'property_mappings': ['map-openid', 'map-email', 'map-profile']})
    ak('core/applications/', 'POST', {'name': 'MeshRelay', 'slug': M.OIDC_SLUG, 'provider': made['pk']})
    D._deploy(box)
    assert list(ak.providers) == [made['pk']]                      # no second provider
    assert box.files[M.OIDC_SECRET_PATH][0].strip() == made['client_secret']
    assert ak.providers[made['pk']]['redirect_uris'] == [{'matching_mode': 'strict', 'url': CALLBACK}]


def test_update_puts_the_lines_into_the_installed_unit_and_keeps_the_operators_lines(box, monkeypatch):
    D._pin(monkeypatch, 'v4.15.0', box.web)
    D._deploy(box)
    assert _oidc_env(box.unit()) == []
    box.files[M.UNIT_PATH][0] = box.unit().replace('UMask=0077', 'UMask=0077\nEnvironment=OPERATOR=1')
    D._pin(monkeypatch, 'v4.16.0', box.web)
    r = M.update(box.ctx(), plog=lambda m: None)
    assert r.get('success'), r
    assert len(_oidc_env(box.unit())) == 5 and 'Environment=OPERATOR=1' in box.unit()
    assert box.unit().count('MESHRELAY_OIDC_SUPER_ADMIN_GROUPS') == 1


def test_the_lines_are_replaced_never_doubled_and_removed_when_gone():
    one = M.unit_text(oidc={'issuer': ISSUER, 'client_id': 'cid1abc', 'redirect': CALLBACK})
    twice = M.unit_with_oidc_env(one + '\n', {'issuer': ISSUER, 'client_id': 'cid2abc', 'redirect': CALLBACK})
    assert len(_oidc_env(twice)) == 5 and 'CLIENT_ID=cid2abc' in twice and 'cid1abc' not in twice
    gone = M.unit_with_oidc_env(one, None)
    assert _oidc_env(gone) == [] and 'ReadWritePaths=' in gone


# ── skipped: older MeshRelay, no Authentik, switched off, no signing key ──────────────────────

def test_an_older_meshrelay_gets_nothing(box, monkeypatch):
    D._pin(monkeypatch, 'v4.15.0', box.web)
    D._deploy(box)
    assert _oidc_env(box.unit()) == [] and box.ak.calls == []
    assert M.OIDC_SECRET_PATH not in box.files and M.OIDC_KEY not in box.settings


def test_the_test_box_override_also_covers_sign_on(box, monkeypatch):
    D._pin(monkeypatch, 'v4.15.0', box.web)
    box.settings[M.DIR_ANY_VERSION_KEY] = True
    D._deploy(box)
    assert len(_oidc_env(box.unit())) == 5


def test_without_authentik_nothing_is_set_up_and_authentik_is_never_called(box):
    box.ak_token = ''
    D._deploy(box)
    assert _oidc_env(box.unit()) == [] and box.ak.calls == []
    assert M.OIDC_SECRET_PATH not in box.files and M.OIDC_KEY not in box.settings


def test_the_switch_off_writes_nothing_and_leaves_authentik_alone(box):
    D._deploy(box)
    box.ak.calls.clear()
    box.settings[M.OIDC_AUTO_KEY] = False
    D._deploy(box)
    assert _oidc_env(box.unit()) == [] and M.OIDC_SECRET_PATH not in box.files
    assert M.OIDC_KEY not in box.settings
    assert not any(p.startswith(('providers/', 'core/applications')) for _, p in box.ak.calls)
    assert len(box.ak.providers) == 1                              # not deleted: only uninstall does that


def test_without_a_signing_key_nothing_is_created_and_the_deploy_goes_on(box):
    box.ak = FakeAuthentikOIDC(signing_keys=False)
    D._deploy(box)
    assert box.ak.providers == {} and box.ak.apps == {}
    assert _oidc_env(box.unit()) == [] and M.OIDC_SECRET_PATH not in box.files
    assert any('Dashboard sign-on not set up' in m and 'HS256' in m for m in D._log())
    assert len(D._env(box.unit())) == 2                            # the directory connection is unaffected


def test_without_a_domain_there_is_no_issuer(box):
    box.settings['fqdn'] = ''
    assert M.oidc_urls(box.ctx(), box.settings) == ('', '')


# ── uninstall ────────────────────────────────────────────────────────────────────────────────

def test_uninstall_removes_the_application_the_provider_and_the_file(box):
    D._deploy(box)
    r = M.uninstall(box.ctx(), {}, {})
    assert r['success']
    assert box.ak.apps == {} and box.ak.providers == {}
    assert M.OIDC_SECRET_PATH not in box.files and M.OIDC_KEY not in box.settings
    assert any('Dashboard sign-on removed from Authentik' in s for s in r['steps'])


def test_the_settings_keys_are_declared():
    src = (REPO / 'modules/meshrelay.py').read_text(encoding='utf-8')
    decl = src[src.index("'settings_keys':"):]
    assert 'OIDC_KEY, OIDC_AUTO_KEY]' in decl[:300]


# ── the shipped pin: Update from v4.15.0, then Rollback ───────────────────────────────────────

def test_update_from_v4150_to_the_pin_sets_both_up_and_rollback_leaves_lines_v4150_ignores(monkeypatch):
    """The pin is v4.20.0 (v4.16.0 was the first release with the directory sync and sign-on). An Update from
    v4.15.0 saves the account files, writes both sets of unit lines, and records v4.15.0 as the
    version to go back to. Rollback puts the account files back and leaves the unit alone: v4.15.0
    reads no MESHRELAY_DIRECTORY_* variable, and its sign-on needs MESHRELAY_OIDC_CLIENT_SECRET,
    which the unit never has (only the _FILE path v4.16.0 reads), so it logs that SSO is incomplete
    and keeps the password login (MeshRelayServer oidc.go at v4.15.0, oidcConfigFromEnv)."""
    assert M.RELEASE['tag'] == 'v4.20.0'           # the shipped pin, not a test pin
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    monkeypatch.setattr(M, 'time', D.types.SimpleNamespace(sleep=lambda s: None))
    monkeypatch.setattr(M, '_selinux_enforcing', lambda: False)
    box = OrgBox(D._web_tar())
    box.files[M.CONFIG_PATH] = [M.seed_config_text(), 'ptt', 0o600]
    monkeypatch.setitem(M.RELEASE, 'assets', {'amd64': ('ptt-server-linux', D.hashlib.sha256(D.GOOD_BIN).hexdigest())})
    monkeypatch.setitem(M.RELEASE, 'web', ('web.tar.gz', D.hashlib.sha256(box.web).hexdigest()))
    box.settings['meshrelay'] = {'tag': 'v4.15.0', 'arch': 'amd64'}
    box.files[M.UNIT_PATH] = [M.unit_text(), 'root', 0o644]
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    r = M.update(box.ctx(), plog=lambda m: None)
    assert r.get('success'), r
    assert box.settings['meshrelay']['tag'] == 'v4.20.0' and box.settings['meshrelay']['previous'] == 'v4.15.0'
    assert len(_oidc_env(box.unit())) == 5 and len(D._env(box.unit())) == 2
    cmds = box.cmds()
    saved = [e for e in cmds if e[:2] == ['cp', '-P'] and e[-1].startswith(M.DATA_BACKUP + '/')]
    swap = cmds.index(['cp', next(e[1] for e in cmds if e[:1] == ['cp'] and e[-1] == M.BIN_PATH
                                  and e[1] != M.BACKUP_DIR + '/ptt-server'), M.BIN_PATH])
    assert {e[-1].rsplit('/', 1)[1] for e in saved} == set(M.DATA_BACKUP_FILES)
    assert max(cmds.index(e) for e in saved) < swap, 'the account files are saved before the swap'
    unit_after_update = box.unit()
    box.events.clear()
    M.rollback(box.ctx(), plog=lambda m: None)
    assert box.settings['meshrelay']['tag'] == 'v4.15.0'
    restored = [e for e in box.cmds() if e[:2] == ['mv', '-f'] and e[-1].startswith(M.DATA_DIR + '/')]
    assert {e[-1].rsplit('/', 1)[1] for e in restored} == set(M.DATA_BACKUP_FILES)
    assert box.unit() == unit_after_update
    assert not [ln for ln in box.unit().splitlines() if ln.startswith('Environment=MESHRELAY_OIDC_CLIENT_SECRET=')]
    assert 'MESHRELAY_DIRECTORY_SYNC' not in box.unit()
