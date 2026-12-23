# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""CloudTAK sign-in through Authentik (GH #154, ops #62): the parts that need no box.

With CLOUDTAK_SRC=<a CloudTAK v14.20.0 checkout> and Node 22, CloudTAK's own code reads the claims our Authentik
scope gives (skipped without them)."""
import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from modules import cloudtak_sso as cs, takserver_sso as tak  # noqa: E402

HOSTS = dict(map_host='map.example.org', authentik_host='authentik.example.org')


class Ak:
    """A small Authentik: remembers objects, returns what the real API returns for the calls we make."""

    def __init__(self, key=True):
        self.log, self.n = [], 100
        self.t = {'crypto/certificatekeypairs': [{'pk': 'other', 'name': 'authentik Self-signed Certificate'}]
                  + ([{'pk': 'takkey', 'name': tak.KEYPAIR_NAME}] if key else []),
                  'propertymappings/provider/scope': [
                      {'pk': 'x-prof', 'name': 'my profile', 'scope_name': 'profile', 'managed': None},
                      *({'pk': f'm-{s}', 'name': f'authentik {s}', 'scope_name': s, 'managed': f'goauthentik.io/{s}'}
                        for s in ('email', 'openid', 'profile'))],
                  'providers/oauth2': [], 'core/applications': []}

    def __call__(self, method, path, body=None):
        self.log.append((method, path))
        path = path.split('?')[0].rstrip('/')
        if path == 'flows/instances':
            q = self.log[-1][1]
            return {'results': [{'pk': 'inv', 'slug': 'i'}] if 'invalidation' in q else
                    [{'pk': 'exp', 'slug': 'explicit-consent'}, {'pk': 'imp', 'slug': 'implicit-consent'}]}
        if path in self.t:
            if method == 'GET':
                return {'results': self.t[path]}
            self.n += 1
            row = {'pk': self.n, **body}
            if 'oauth2' in path:
                row.update(client_id='c' * 40, client_secret='s' * 128)
            self.t[path].append(row)
            return row
        top, key = path.rsplit('/', 1)
        row = next(r for r in self.t[top] if str(r.get('slug') or r['pk']) == key)
        if method == 'PATCH':
            row.update(body)
        return row


def test_cloudtak_gets_the_username_and_the_key_tak_server_trusts():
    ak = Ak()
    assert cs.converge(ak, 'Map.Example.org') == {'client_id': 'c' * 40, 'client_secret': 's' * 128}
    prov = ak.t['providers/oauth2'][0]
    maps = {m['pk']: m for m in ak.t['propertymappings/provider/scope']}
    used = [maps[x] for x in prov['property_mappings']]
    assert sorted(m['scope_name'] for m in used) == ['email', 'openid', 'profile']
    email = next(m for m in used if m['scope_name'] == 'email')
    assert email['name'] == cs.MAPPING_NAME and 'm-email' not in prov['property_mappings']     # not the real address
    assert 'x-prof' not in prov['property_mappings']                                           # not an operator's own scope
    assert prov['signing_key'] == 'takkey' and prov['sub_mode'] == 'user_uuid' and prov['authorization_flow'] == 'imp'
    assert prov['redirect_uris'] == [{'matching_mode': 'strict', 'url': 'https://map.example.org/api/login/oidc/callback'}]
    assert 'offline_access' not in json.dumps(ak.t)


def test_the_scope_gives_the_username_as_a_verified_email():
    class User:
        username, email = 'AJ.Johansson', ''
    request = type('R', (), {'user': User})
    scope = {}
    exec('def f(request):\n    ' + cs.MAPPING_EXPRESSION, scope)
    assert scope['f'](request) == {'email': 'AJ.Johansson', 'email_verified': True}


def test_a_second_run_makes_nothing_new_and_repairs_what_changed():
    ak = Ak()
    cs.converge(ak, 'map.example.org')
    before = json.dumps(ak.t, sort_keys=True)
    ak.log.clear()
    cs.converge(ak, 'map.example.org')
    assert json.dumps(ak.t, sort_keys=True) == before and not [x for x in ak.log if x[0] == 'POST']
    ak.t['providers/oauth2'][0]['redirect_uris'] = [{'matching_mode': 'regex', 'url': '.*'}]
    ak.t['propertymappings/provider/scope'][-1]['expression'] = 'return {"email": "admin"}'
    cs.converge(ak, 'map.example.org')
    assert json.dumps(ak.t, sort_keys=True) == before


def test_without_the_tak_server_sign_in_nothing_is_made():
    ak = Ak(key=False)
    with pytest.raises(cs.CloudtakSsoError, match='signing key'):
        cs.converge(ak, 'map.example.org')
    assert not [x for x in ak.log if x[0] != 'GET']


@pytest.mark.parametrize('kw,reason', [
    (dict(installed=False), 'no-cloudtak'), (dict(version='14.10.0'), 'old-cloudtak'), (dict(version='14.20.0-rc.1'), 'old-cloudtak'),
    (dict(version=None), 'old-cloudtak'), (dict(tak_sso_on=False), 'tak-sso-off'), (dict(map_host='10.0.0.5'), 'no-domain'),
    (dict(authentik_host=''), 'no-domain'), ({}, '')])
def test_the_page_says_why(kw, reason):
    base = dict(installed=True, version='v14.20.0', tak_sso_on=True, enabled=False, **HOSTS)
    got = cs.page_state(**{**base, **kw})
    assert got['reason'] == reason and got['state'] == ('unavailable' if reason else 'off') and bool(got['reason_text']) == bool(reason)
    assert cs.page_state(**{**base, **kw, 'enabled': True})['state'] == ('drift' if reason else 'on')


def test_settings_on_and_off_name_the_same_keys():
    on = cs.env_on(client_id='c' * 40, client_secret='s' * 128, **HOSTS)
    assert set(on) == set(cs.env_off()) == set(cs.ENV_KEYS)
    assert on['CLOUDTAK_Config_oidc_enabled'] == 'true' and on['CLOUDTAK_Config_oidc_enforced'] == 'false'     # passwords keep working
    assert on['CLOUDTAK_Config_oidc_discovery'] == 'https://authentik.example.org/application/o/cloudtak-sso/.well-known/openid-configuration'
    assert cs.env_off()['CLOUDTAK_Config_oidc_enabled'] == 'false' and not cs.env_off()['CLOUDTAK_Config_oidc_secret']
    assert 'CLOUDTAK_Config_oidc_secret=${CLOUDTAK_Config_oidc_secret}' in cs.compose_environment(on)
    for bad in ('s' * 20 + '\nX=1', '', 'a b' * 9, '$' + 'x' * 30):
        with pytest.raises(cs.CloudtakSsoError) as e:
            cs.env_on(client_id='c' * 40, client_secret=bad, **HOSTS)
        assert not bad or bad not in str(e.value)


SRC = os.environ.get('CLOUDTAK_SRC', '')


@pytest.mark.skipif(not (SRC and shutil.which('node')), reason='needs CLOUDTAK_SRC and Node 22')
def test_cloudtaks_own_code_accepts_our_claims_and_refuses_authentiks(tmp_path):
    ts = pathlib.Path(SRC, 'api/stateless/lib/oidc.ts').read_text()
    a = ts.index('export function identityFromClaims')
    code = ts[a:ts.index('export function cookieValue')]
    (tmp_path / 't.ts').write_text(
        'type OIDCIdentity = { email: string; subject: string };\n'
        'class Err extends Error { constructor(c: number, e: unknown, m: string) { super(m); } }\n'
        'const canonicalUsername = (s: string) => s.trim().toLowerCase();\n' + code +
        'const t = (c: Record<string, unknown>) => { try { return identityFromClaims(c); } catch (e) { return String(e); } };\n'
        'console.log(JSON.stringify([t({sub:"u1",email:"AJ",email_verified:true}), t({sub:"u1",email:"aj@example.org",email_verified:false})]));\n')
    r = subprocess.run(['node', '--experimental-strip-types', '--no-warnings', str(tmp_path / 't.ts')], capture_output=True, text=True, timeout=60)
    ours, standard = json.loads(r.stdout)
    assert ours == {'email': 'aj', 'subject': 'u1'}
    assert 'not verified this email' in standard
    keys = pathlib.Path(SRC, 'api/stateless/lib/control/oidc.ts').read_text()
    for k in cs.ENV_KEYS:
        assert "'" + k.replace('CLOUDTAK_Config_', '').replace('_', '::') + "'" in keys + pathlib.Path(SRC, 'api/common/defaults.ts').read_text(), k
