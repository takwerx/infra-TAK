# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""CloudTAK sign-in through Authentik (GH #154, ops #62): the parts that need no box.

With CLOUDTAK_SRC=<a CloudTAK v14.20.0 checkout> and Node 22, CloudTAK's own code reads the claims our Authentik
scope gives (skipped without them)."""
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import textwrap
import threading
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import app_ns  # noqa: E402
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
        if method == 'DELETE':
            self.t[top].remove(row)
            return {}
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


def _claims(signing_in, everybody):
    """Runs the Authentik expression for one user, against a user table that matches as `iexact` does."""
    class Rows:
        def __init__(self, names):
            self.names = names

        def exclude(self, pk):
            return Rows({k: v for k, v in self.names.items() if k != pk})

        def filter(self, username__iexact):
            return Rows({k: v for k, v in self.names.items() if v.upper() == username__iexact.upper()})

        def exists(self):
            return bool(self.names)

    class User:
        objects = Rows(dict(enumerate(everybody)))

        def __init__(self, pk):
            self.pk, self.username, self.email = pk, everybody[pk], ''

    scope = {}
    exec('def f(request):\n' + textwrap.indent(cs.MAPPING_EXPRESSION, '    '), scope)
    return scope['f'](type('R', (), {'user': User(everybody.index(signing_in))}))


def test_the_scope_gives_the_username_as_a_verified_email():
    assert _claims('AJ.Johansson', ['AJ.Johansson', 'someone']) == {'email': 'AJ.Johansson', 'email_verified': True}


@pytest.mark.parametrize('signing_in, everybody', [
    ('JSmith', ['jsmith', 'JSmith']),
    ('jsmith', ['jsmith', 'JSmith']),
    ('Kim', ['kim', 'Kim']),                 # the Kelvin sign: lowercase makes it a plain k
])
def test_two_accounts_that_differ_only_in_capitals_get_no_sign_in(signing_in, everybody):
    """CloudTAK lowercases the name, so these two would share one CloudTAK account (seen on test12, ops #62)."""
    assert _claims(signing_in, everybody)['email_verified'] is False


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
    (dict(authentik_host=''), 'no-domain'), (dict(local=False), 'remote'), (dict(standard_port=False), 'odd-port'), ({}, '')])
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
    lines = cs.compose_environment()
    assert '      CLOUDTAK_Config_oidc_secret: "${CLOUDTAK_Config_oidc_secret:-}"\n' in lines
    assert '      CLOUDTAK_Config_oidc_enabled: "${CLOUDTAK_Config_oidc_enabled:-false}"\n' in lines and lines.count('\n') == len(cs.ENV_KEYS)
    for bad in ('s' * 20 + '\nX=1', '', 'a b' * 9, '$' + 'x' * 30):
        with pytest.raises(cs.CloudtakSsoError) as e:
            cs.env_on(client_id='c' * 40, client_secret=bad, **HOSTS)
        assert not bad or bad not in str(e.value)


# ── app.py, with a fake box ───────────────────────────────────────────────────

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
class Box:
    def __init__(self, home, version='14.20.0', tak_on=True, mode='local', up_rc=0):
        self.ct = home / 'CloudTAK'
        self.ct.mkdir()
        self.env = self.ct / '.env'
        self.env.write_text('SigningSecret=keep-me\nCLOUDTAK_Config_media_url=https://video.example.org\n')
        self.ak, self.settings, self.log, self.ups, self.refresh = Ak(), {'tak_sso': {'enabled': tak_on}}, [], [], (False, 'current')
        self.version, self.mode, self.up_rc, self.policies = version, mode, up_rc, 0
        ns = {'os': os, 'json': json, 'time': types.SimpleNamespace(sleep=lambda s: None), 'subprocess': subprocess, 'threading': threading, '_ctsso': cs,
              'load_settings': lambda: json.loads(json.dumps(self.settings)), 'save_settings': lambda s: setattr(self, 'settings', json.loads(json.dumps(s))),
              '_get_cloudtak_deployment_config': lambda s: {'target_mode': self.mode}, 'detect_modules': lambda: {'cloudtak': {'installed': True}},
              '_get_cloudtak_version_info': lambda: {'version': self.version}, '_get_service_domain': lambda s, k: HOSTS['map_host'],
              '_get_authentik_host': lambda s: HOSTS['authentik_host'], '_caddy_https_port': lambda s=None: 443,
              '_tak_sso_setting': lambda s=None: self.settings.get('tak_sso') or {}, '_tak_sso_why': lambda e: type(e).__name__ + ': ' + str(e),
              '_tak_sso_ak': lambda s: ('http://ak', {}), '_tak_sso_api': lambda u, h, m, p, b=None: self.ak(m, p, b),
              '_ensure_app_access_policies': lambda *a: setattr(self, 'policies', self.policies + 1), '_ct_sso_lock': threading.Lock(),
              '_open_secret_w': lambda p: open(p, 'w'), '_ct_sso_check_link': lambda plog, h, **k: True,
              '_cloudtak_refresh_override': lambda plog=None: self.refresh,
              '_broker_compose': lambda d, a, timeout=0: self.ups.append(a) or types.SimpleNamespace(returncode=self.up_rc, stdout='', stderr='')}
        self.ns = app_ns.load('_cloudtak_env_read', '_ct_sso_converge', '_ct_sso_turn_off', **ns)

    def on(self, **kw):
        return self.ns['_ct_sso_converge'](self.log.append, **{'turn_on': True, **kw})

    def off(self, **kw):
        return self.ns['_ct_sso_turn_off'](self.log.append, **kw)

    def keys(self):
        return self.ns['_cloudtak_env_read'](str(self.env))


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    return tmp_path


def test_on_then_off_gives_the_box_back(home):
    b = Box(home)
    before = json.dumps(b.ak.t, sort_keys=True)
    assert b.on() == {'ok': True, 'changed': True, 'message': 'on'}
    k = b.keys()
    assert k['CLOUDTAK_Config_oidc_enabled'] == 'true' and k['CLOUDTAK_Config_oidc_secret'] == 's' * 128 and k['SigningSecret'] == 'keep-me'
    assert b.settings['cloudtak_sso'] == {'enabled': True, 'managed': True} and b.ups == ['up -d --no-deps api'] and b.policies == 1
    assert 's' * 128 not in '\n'.join(b.log) and 's' * 128 not in json.dumps(b.settings)
    assert b.off()['ok']
    k = b.keys()
    assert k['CLOUDTAK_Config_oidc_enabled'] == 'false' and not k['CLOUDTAK_Config_oidc_secret'] and k['SigningSecret'] == 'keep-me'
    assert json.dumps(b.ak.t, sort_keys=True) == before
    assert b.settings['cloudtak_sso']['enabled'] is False and b.settings['cloudtak_sso']['managed'] is True


def test_a_console_restart_does_not_restart_cloudtak(home):
    b = Box(home)
    b.on()
    b.ups.clear()
    assert b.on(turn_on=False) == {'ok': True, 'changed': False, 'message': 'already on'} and b.ups == []


def test_a_box_that_never_used_it_is_not_touched(home):
    b = Box(home)
    text = b.env.read_text()
    assert b.on(turn_on=False)['message'] == 'off' and b.off()['message'] == 'was off'
    assert b.env.read_text() == text and not b.ak.log and not b.ups and 'cloudtak_sso' not in b.settings


@pytest.mark.parametrize('kw', [dict(version='14.10.0'), dict(tak_on=False), dict(mode='remote')])
def test_a_box_that_cannot_have_it_is_not_touched(home, kw):
    b = Box(home, **kw)
    text = b.env.read_text()
    assert not b.on()['ok'] and b.env.read_text() == text and not b.ak.log and 'cloudtak_sso' not in b.settings


def test_authentik_down_changes_nothing_in_cloudtak(home):
    b = Box(home)
    b.ns['_tak_sso_api'] = lambda *a: (_ for _ in ()).throw(OSError('refused'))
    r = b.on()
    assert not r['ok'] and r['message'].startswith('Authentik') and not b.ups and 'cloudtak_sso' not in b.settings


def test_a_failed_turn_off_still_says_on(home):
    b = Box(home)
    b.on()
    b.up_rc = 1
    assert not b.off()['ok'] and b.settings['cloudtak_sso']['enabled'] is True


def test_cloudtak_uninstalled_cleans_authentik(home):
    b = Box(home)
    b.on()
    b.ups.clear()
    assert b.off(cloudtak_gone=True)['ok'] and not b.ups and not b.ak.t['providers/oauth2'] and b.settings['cloudtak_sso']['managed'] is False


def test_the_link_check():
    chk = app_ns.load('_ct_sso_check_link', subprocess=subprocess, time=types.SimpleNamespace(sleep=lambda s: None))['_ct_sso_check_link']
    say, no = (lambda m: None), (lambda s: None)
    assert chk(say, 'ak.example.org', sleep=no, run=lambda: '302 https://ak.example.org/application/o/authorize/?x=1')
    assert not chk(say, 'ak.example.org', sleep=no, run=lambda: '302 https://ak.example.org.evil.example/')
    assert not chk(say, 'ak.example.org', wait_s=20, sleep=no, run=lambda: '')
    # CloudTAK sends a failure back to its own login page: that is a redirect too, and it is not a success
    assert not chk(say, 'ak.example.org', sleep=no, run=lambda: '302 http://127.0.0.1:5000/login?sso_error=x')


def _override(settings, mode='local', meshrelay=''):
    import yaml
    mrct = types.SimpleNamespace(cloudtak_csp_source=lambda s, hostport: meshrelay)
    ns = {'os': os, 're': re, '_ctsso': cs, '_mrct': mrct, '_pub_hostport': lambda *a: '', '_get_service_domain': lambda s, svc: '',
          '_ct_is_remote': lambda s: mode == 'remote', 'CONFIG_DIR': '/nonexistent', 'MEDIA_INFRA_IMAGE': 'm:1', 'POSTGIS_IMAGE': 'p:1', 'POSTGIS_IMAGE_ARM64': 'p:2',
          'INFRATAK_DOCKER_NETWORK': 'infratak', '_get_takserver_host': lambda s: '', '_cloudtak_video_host_pin': lambda s: 'video.example.org:10.0.0.9',
          '_cloudtak_stream_host_pin': lambda s: '', '_cloudtak_webrtc_wanted': lambda s, d=None: False, '_get_authentik_host': lambda s: HOSTS['authentik_host'],
          '_get_cloudtak_deployment_config': lambda s: {'target_mode': mode}, '_cloudtak_caddy_bind_ip': lambda s: '10.0.0.9', '_host_arch': lambda: 'amd64',
          '_container_ca_trust': lambda node=False: ('', '')}
    text = app_ns.load('_cloudtak_build_override_yml', **ns)['_cloudtak_build_override_yml'](settings)
    return text, yaml.safe_load(text)['services']['api']


def test_the_override_changes_only_when_the_button_was_used():
    plain, _api = _override({})
    assert 'oidc' not in plain and HOSTS['authentik_host'] not in plain
    text, api = _override({'cloudtak_sso': {'enabled': True, 'managed': True}})
    assert api['environment']['CLOUDTAK_Config_oidc_client'] == '${CLOUDTAK_Config_oidc_client:-}'
    assert HOSTS['authentik_host'] + ':10.0.0.9' in api['extra_hosts'] and 'video.example.org:10.0.0.9' in api['extra_hosts']
    off, api = _override({'cloudtak_sso': {'enabled': False, 'managed': True}})
    assert api['environment']['CLOUDTAK_Config_oidc_enabled'] == '${CLOUDTAK_Config_oidc_enabled:-false}' and HOSTS['authentik_host'] not in off
    assert 'oidc' not in _override({'cloudtak_sso': {'enabled': True, 'managed': True}}, mode='remote')[0]


def test_the_override_holds_single_sign_on_and_meshrelay_together():
    _text, api = _override({'cloudtak_sso': {'enabled': True, 'managed': True}}, meshrelay='wss://mr.example.org')
    assert api['environment']['CLOUDTAK_Config_oidc_client'] == '${CLOUDTAK_Config_oidc_client:-}'
    assert api['environment']['NGINX_CSP_CONNECT_SRC'] == 'wss://mr.example.org'


def test_every_user_may_open_it_and_the_routes_need_a_login():
    assert f"user_visible_slugs.append('{cs.SLUG}')" in APP and f"if app_slug == '{cs.SLUG}':" in APP
    for r in ('status', 'enable', 'disable'):
        i = APP.index(f"@app.route('/api/cloudtak/sso/{r}'")
        assert APP[i:].splitlines()[1] == '@login_required'


def test_tak_server_sign_in_off_takes_cloudtak_with_it():
    src = APP[APP.index('\ndef _tak_sso_turn_off('):]
    assert src.index('_ct_sso_turn_off(') < src.index('_read_coreconfig()') < src.index("crypto/certificatekeypairs/{k['pk']}")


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
