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
"""ops #1550 part 2: open CloudTAK with the Authentik sign-in (opt-in button under the TAK Server one).

Rules this file pins (each from the impact forecast on the ops issue):
  * off by default: a box that never pressed the button is never read, written or recreated;
  * one plain reason per refusal (no TAK sign-in, remote, no domain, odd port, no real certificate,
    CloudTAK older than 14.20, an operator's own OpenID setting);
  * the client secret lives only in ~/CloudTAK/cloudtak-oidc.env (mode 600): never in settings.json,
    never in a log line, never in the override;
  * the override has the `env_file:` line only for a LOCAL CloudTAK and only when the file exists;
  * turning it on recreates the api once; a second run with nothing changed recreates nothing;
  * turning it off: the api starts ONCE with enabled=false and empty values (CloudTAK keeps the old values in
    its database otherwise), then the file goes and the override is rewritten with NO second recreate;
  * a failed recreate leaves everything on, so the button can be pressed again;
  * the TAK sign-in turning off, Authentik leaving or CloudTAK leaving switch it off too;
  * the allowlist gets only the new slug; a wrong "Allow authentik Admins" binding comes off that app.
"""

import contextlib
import json
import os
import pathlib
import stat
import sys
import types
import urllib.error
import urllib.parse

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / 'tests'))
from modules import takserver_sso as sso  # noqa: E402
from test_takserver_sso_ops1550 import FakePolicyApi, _ns  # noqa: E402

APP = (REPO / 'app.py').read_text(encoding='utf-8')
MAP_HOST, AK_HOST = 'map.fi.example.org', 'tak.fi.example.org'
SECRET = 'sEcReTvAlUe123'


def _slice(start, end):
    return APP[APP.index(start):APP.index(end)]


CT_START = '_ct_sso_lock = threading.Lock()'
CT_END = 'def _heal_coreconfig_updateinterval('


# ── the module: reasons, texts, payloads ─────────────────────────────────────────────────────────

def _state(**kw):
    a = dict(tak_sso_on=True, installed=True, remote=False, version=(14, 21, 10), has_domain=True, cert_ok=True,
             standard_port=True, enabled=False)
    a.update(kw)
    return sso.cloudtak_page_state(**a)


def test_the_button_shows_only_when_everything_is_in_place():
    assert _state()['state'] == 'off'


@pytest.mark.parametrize('change, state, reason', [
    ({'installed': False}, 'unavailable', 'ct-no-cloudtak'),
    ({'remote': True}, 'unavailable', 'ct-remote'),
    ({'two_server': True, 'tak_sso_on': False}, 'unavailable', 'ct-two-server'),
    ({'tak_sso_on': False}, 'unavailable', 'ct-no-tak-sso'),
    ({'version': None}, 'unavailable', 'ct-unknown-version'),
    ({'version': (14, 19, 9)}, 'unavailable', 'ct-old'),
    ({'version': (14, 10, 0)}, 'unavailable', 'ct-old'),
    ({'has_domain': False}, 'unavailable', 'ct-no-domain'),
    ({'standard_port': False}, 'unavailable', 'ct-odd-port'),
    ({'cert_ok': False}, 'unavailable', 'ct-no-cert'),
    ({'operator_oidc': True}, 'operator', 'ct-operator'),
])
def test_each_refusal_has_one_plain_reason(change, state, reason):
    r = _state(**change)
    assert (r['state'], r['reason']) == (state, reason)
    assert r['reason_text'] and r['reason_text'] == sso.CT_REASONS[reason].replace('This CloudTAK is', 'This CloudTAK (%d.%d.%d) is' % change['version'], 1) \
        if reason == 'ct-old' else r['reason_text'] == sso.CT_REASONS[reason]


def test_version_gate_is_14_20_and_up_only():
    assert sso.cloudtak_version_ok((14, 20, 0)) and sso.cloudtak_version_ok((14, 21, 10)) and sso.cloudtak_version_ok((15, 0, 0))
    assert not sso.cloudtak_version_ok((14, 19, 99)) and not sso.cloudtak_version_ok(None) and not sso.cloudtak_version_ok(())


def test_old_version_text_names_the_version_once():
    t = _state(version=(14, 10, 2))['reason_text']
    assert t.count('14.10.2') == 1 and 'older than 14.20' in t


def test_on_states_follow_our_setting_and_name_what_is_missing():
    assert _state(enabled=True)['state'] == 'on'
    assert _state(enabled=True, present=False)['state'] == 'drift'
    assert _state(enabled=True, tak_sso_on=False)['reason'] == 'ct-no-tak-sso'
    assert _state(enabled=True, version=(14, 19, 0))['reason'] == 'ct-old'
    assert _state(enabled=True, installed=False)['reason'] == 'ct-no-cloudtak'
    assert _state(enabled=True, remote=True)['reason'] == 'ct-remote'
    assert _state(enabled=True, two_server=True, tak_sso_on=False)['reason'] == 'ct-two-server'
    # an operator's OpenID setting does not matter once the setting says we own it
    assert _state(enabled=True, operator_oidc=True)['state'] == 'on'


def test_mapping_replaces_only_the_email_scope_and_says_the_user_name():
    m = sso.cloudtak_mapping_payload()
    assert m['scope_name'] == 'email' and m['name'] == sso.CT_MAPPING_NAME
    assert 'request.user.username' in m['expression'] and '"email_verified": True' in m['expression']
    assert 'email' not in sso.CT_SCOPES, 'the built-in email scope must not also be on the provider'


def test_provider_payload_strict_redirect_confidential_same_key_pair():
    p = sso.cloudtak_provider_payload(MAP_HOST, 'flow', 'inv', 'kp', ['s1', 's2'], 'map')
    assert p['redirect_uris'] == [{'matching_mode': 'strict', 'url': 'https://%s/api/login/oidc/callback' % MAP_HOST}]
    assert p['client_type'] == 'confidential' and p['signing_key'] == 'kp'
    assert p['property_mappings'] == ['s1', 's2', 'map']
    assert 'offline_access' not in json.dumps(p)
    assert p['name'] == 'CloudTAK SSO' and p['name'] != sso.PROVIDER_NAME, 'a separate provider from the TAK Server one'
    assert sso.cloudtak_app_payload(5) == {'name': 'CloudTAK SSO', 'slug': 'cloudtak-sso', 'provider': 5, 'meta_launch_url': 'blank://blank'}
    assert sso.CT_SLUG != sso.SLUG


def test_env_text_has_the_five_lines_and_off_text_clears_them():
    disc = sso.discovery_uri(AK_HOST, sso.CT_SLUG)
    on = sso.cloudtak_env_text(disc, 'cid', SECRET)
    assert on.splitlines() == ['CLOUDTAK_Config_oidc_enabled=true', 'CLOUDTAK_Config_oidc_discovery=' + disc,
                               'CLOUDTAK_Config_oidc_client=cid', 'CLOUDTAK_Config_oidc_secret=' + SECRET,
                               'CLOUDTAK_Config_oidc_name=Authentik']
    off = sso.cloudtak_env_off_text()
    assert 'enabled=false' in off and SECRET not in off and 'oidc_secret=\n' in off and 'oidc_client=\n' in off
    assert sso.cloudtak_env_is_on(on) and not sso.cloudtak_env_is_on(off) and not sso.cloudtak_env_is_on('')
    assert sso.cloudtak_env_matches(on, disc, 'cid', SECRET) and not sso.cloudtak_env_matches(on, disc, 'cid', 'other')
    assert 'enforced' not in on, 'password sign-in stays on: we never set oidc enforced'


@pytest.mark.parametrize('bad', ['a$b', 'a b', 'a"b', "a'b", 'a\nb', 'a#b', '${X}', '', None])
def test_env_text_refuses_values_compose_or_the_file_would_change(bad):
    with pytest.raises(ValueError):
        sso.cloudtak_env_text('https://x/y', 'cid', bad)
    with pytest.raises(ValueError):
        sso.cloudtak_env_text('https://x/y', bad, 'sec')


def test_operator_variables_are_found_but_our_own_override_line_is_not():
    assert sso.has_operator_oidc('API_URL=https://x\nCLOUDTAK_Config_oidc_client=abc\n')
    assert sso.has_operator_oidc('    environment:\n      - CLOUDTAK_Config_oidc_enabled=true\n')
    assert not sso.has_operator_oidc('API_URL=https://x\nCLOUDTAK_Config_media_url=http://127.0.0.1:9997\n')
    assert not sso.has_operator_oidc('    env_file:\n      - "cloudtak-oidc.env"\n'), 'our own env_file line is never the operator'
    assert not sso.has_operator_oidc('', None)


# ── the override: env_file only for a local CloudTAK and only when the file exists ───────────────

def _env_block_ns(tmp_path, remote):
    d = tmp_path / 'CloudTAK'
    d.mkdir(exist_ok=True)
    src = _slice('def _ct_sso_env_path(', 'def _cloudtak_build_override_yml(')
    ns = _ns(_get_cloudtak_deployment_config=lambda s: {'target_mode': 'remote' if remote else 'local'})
    ns['os'] = types.SimpleNamespace(path=types.SimpleNamespace(
        join=os.path.join, isfile=os.path.isfile, expanduser=lambda p: p.replace('~', str(tmp_path))))
    exec(src, ns)
    return ns, d


def test_override_has_the_env_file_line_only_when_local_and_the_file_exists(tmp_path):
    ns, d = _env_block_ns(tmp_path, remote=False)
    assert ns['_ct_sso_env_file_block']({}) == '', 'no file, no line: a box that never pressed the button is unchanged'
    (d / 'cloudtak-oidc.env').write_text('x')
    assert ns['_ct_sso_env_file_block']({}) == '    env_file:\n      - "cloudtak-oidc.env"\n'
    ns2, d2 = _env_block_ns(tmp_path, remote=True)
    assert ns2['_ct_sso_env_file_block']({}) == '', 'a remote CloudTAK is never given the line'


def test_override_builder_calls_the_env_file_block_in_the_api_service():
    src = _slice('def _cloudtak_build_override_yml(', 'def _cloudtak_refresh_override(')
    assert '_ct_env_file = _ct_sso_env_file_block(settings)' in src
    assert '{_ct_env_file}    environment:' in src
    assert src.index('  api:') < src.index('{_ct_env_file}    environment:') < src.index('\n  tiles:')


def test_override_builder_without_the_helper_gives_the_old_override():
    """The builder must not break where the helper is absent (older tests exec it alone): no line, no error."""
    src = _slice('def _cloudtak_build_override_yml(', 'def _cloudtak_refresh_override(')
    assert 'except Exception:\n        _ct_env_file = \'\'' in src


def test_the_secret_file_is_written_with_mode_600():
    src = _slice('def _open_secret_w(', '\ndef ', ) if False else APP[APP.index('def _open_secret_w('):]
    src = src[:src.index('\ndef ', 10)]
    ns = _ns()
    exec(src, ns)
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        p = os.path.join(t, 'cloudtak-oidc.env')
        with ns['_open_secret_w'](p) as f:
            f.write('A=b\n')
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600 and open(p).read() == 'A=b\n'


# ── the allowlist ────────────────────────────────────────────────────────────────────────────────

class CtPolicyApi(FakePolicyApi):
    def __init__(self):
        super().__init__(sso_bound=False)
        self.apps.append({'pk': 'a-ct', 'slug': 'cloudtak-sso', 'name': 'CloudTAK SSO', 'provider': 9})
        self.bindings['a-ct'] = [{'pk': 'bct', 'policy': 'P', 'policy_obj': {'name': 'Allow authentik Admins'}}]


def test_allowlist_adds_only_the_cloudtak_slug_and_takes_its_wrong_binding_off(monkeypatch):
    src = APP[APP.index('def _ensure_app_access_policies('):APP.index('def _ensure_app_access_policies(') + 40000]
    src = src[:src.index('\n\n\ndef ', 10)] if '\n\n\ndef ' in src[10:] else src
    api = CtPolicyApi()
    monkeypatch.setattr('urllib.request.urlopen', api.urlopen)
    ns = _ns(W1_MFA_POLICY_NAME='infratak-require-mfa', REMOTE_ASSIST_OIDC_SLUG='remote-assist-oidc',
             _atlas_access=types.SimpleNamespace(is_access_binding=lambda b: False))
    exec(src, ns)
    assert ns['_ensure_app_access_policies']('http://ak', {}, lambda m: None) is True
    assert 'policies/bindings/bct/' in ' '.join(api.deleted)
    assert api.bindings['a-ct'] == []
    assert sorted(b['target'] for b in api.created) == ['a-fed', 'a-new'], 'every OTHER unknown app is still default-denied'


def test_the_new_slug_is_one_exact_name_not_a_wildcard():
    i = APP.index("user_visible_slugs.append('cloudtak-sso')")
    assert sso.CT_SLUG == 'cloudtak-sso'
    assert "app_slug == 'cloudtak-sso'" in APP
    assert "'*'" not in APP[i - 400:i + 200]


# ── the converge and the off-switch, on a fake box ───────────────────────────────────────────────

class CtBox:
    def __init__(self, tmp_path, tak_on=True, version=(14, 21, 10), remote=False, cert_ok=True, port=443, installed=True,
                 two_server=False):
        self.dir = tmp_path / 'CloudTAK'
        self.dir.mkdir()
        (self.dir / 'docker-compose.yml').write_text('services: {}\n')
        (self.dir / '.env').write_text('API_URL=https://%s\nCLOUDTAK_Config_media_url=http://127.0.0.1:9997\n' % MAP_HOST)
        self.tmp = tmp_path
        self.settings = {'tak_sso': {'enabled': bool(tak_on)}}
        self.version, self.remote, self.cert_ok, self.port, self.installed = version, remote, cert_ok, port, installed
        self.two_server = two_server
        self.logs, self.ak_calls, self.recreates, self.override_has_env = [], [], [], False
        self.recreate_fail = False
        self.ak_fail = None
        self.link_ok = True
        self.secret = SECRET
        self.override_writes = 0
        self.domain = MAP_HOST

    # files
    @property
    def env(self):
        return self.dir / sso.CT_ENV_FILE

    def env_text(self):
        return self.env.read_text() if self.env.exists() else None

    def recreate(self, how):
        self.recreates.append((how, self.env_text()))

    def namespace(self):
        box = self

        def save(s):
            box.settings = json.loads(json.dumps(s))

        def refresh(plog):
            has = box.env.exists()
            if has == box.override_has_env:
                return False, 'unchanged'
            box.override_has_env = has
            box.recreate('override')
            return True, ('ok' if not box.recreate_fail else 'override written but recreate failed')

        def compose(d, action, timeout=0):
            assert 'force-recreate api' in action and '--no-deps' in action, 'only the api is ever recreated'
            box.recreate('force')
            return types.SimpleNamespace(returncode=1 if box.recreate_fail else 0, stdout='', stderr='boom')

        def ensure_ak(settings, plog):
            box.ak_calls.append('ensure')
            if box.ak_fail:
                raise RuntimeError(box.ak_fail)
            return {'client_id': 'cid', 'client_secret': box.secret, 'provider_pk': 7}

        def api(ak_url, headers, method, path, body=None, timeout=20):
            box.ak_calls.append((method, path.split('?')[0]))
            if method == 'GET' and path.startswith('providers/oauth2/'):
                return {'results': [{'name': sso.CT_PROVIDER_NAME, 'pk': 7}, {'name': sso.PROVIDER_NAME, 'pk': 6}]}
            if method == 'GET' and path.startswith('propertymappings/'):
                return {'results': [{'name': sso.CT_MAPPING_NAME, 'pk': 'm1'}]}
            return {}

        @contextlib.contextmanager
        def open_w(path):
            f = open(path, 'w')
            try:
                yield f
            finally:
                f.close()
            os.chmod(path, 0o600)

        def build(settings):
            box.override_writes += 1
            return 'services:\n  api:\n' + ('    env_file:\n      - "cloudtak-oidc.env"\n' if box.env.exists() else '')

        ns = _ns(load_settings=lambda: json.loads(json.dumps(box.settings)), save_settings=save,
                 _tak_sso_setting=lambda s=None: dict((s if s is not None else box.settings).get('tak_sso') or {}),
                 _tak_sso_why=lambda e: str(e)[:100], _TakSsoFail=RuntimeError,
                 detect_modules=lambda: {'cloudtak': {'installed': box.installed}},
                 _get_cloudtak_deployment_config=lambda s: {'target_mode': 'remote' if box.remote else 'local'},
                 _get_tak_deployment_config=lambda s: {'mode': 'two_server' if box.two_server else 'single_server'},
                 _get_service_domain=lambda s, k: box.domain, _get_authentik_host=lambda s: AK_HOST,
                 _cloudtak_tree_version=lambda: box.version, _caddy_https_port=lambda s=None: box.port,
                 _tak_sso_cert_ok=lambda h, s: box.cert_ok, _read_priv=lambda p: open(p).read(),
                 _open_secret_w=open_w, _sudo_wrap=lambda a: a, _cloudtak_refresh_override=refresh, _broker_compose=compose,
                 _cloudtak_build_override_yml=build, _tak_sso_ak=lambda s: ('http://ak', {}), _tak_sso_api=api,
                 _selfheal_cloudtak_corrupt_icons=lambda **k: None, _ensure_app_access_policies=lambda *a, **k: True,
                 _w1_reassert_app_mfa=lambda *a, **k: False, save=save)
        ns['os'] = types.SimpleNamespace(
            path=types.SimpleNamespace(join=os.path.join, isfile=os.path.isfile, isdir=os.path.isdir, exists=os.path.exists,
                                       expanduser=lambda p: p.replace('~', str(box.tmp))),
            remove=os.remove, chmod=os.chmod)
        ns['subprocess'] = types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(returncode=1, stdout='', stderr=''),
                                                 TimeoutExpired=Exception)
        ns['app'] = types.SimpleNamespace(route=lambda *a, **k: (lambda f: f))
        ns['login_required'] = lambda f: f
        ns['jsonify'] = lambda d: d
        ns['request'] = types.SimpleNamespace()
        ns['_tak_sso_job'] = {'running': False}
        exec(_slice('def _ct_sso_env_path(', 'def _cloudtak_build_override_yml('), ns)
        exec(_slice(CT_START, CT_END), ns)
        # put the fakes back (the section above defines the real ones)
        ns['_ct_sso_ensure_authentik'] = ensure_ak
        ns['_real_check_link'] = ns['_ct_sso_check_link']
        ns['_ct_sso_check_link'] = lambda plog, ak_host, **k: box.link_ok
        ns['_ct_sso_arm_icon_watch'] = lambda: box.logs.append('(icon watch armed)')
        ns['_ct_sso_db_oidc_set'] = lambda: False
        self.ns = ns
        return ns

    def plog(self, m):
        self.logs.append(str(m))

    def everything_said(self):
        return '\n'.join(self.logs) + json.dumps(self.settings)


def _on(box):
    ns = box.namespace()
    r = ns['_ct_sso_converge'](box.plog, trigger='button', turn_on=True)
    return ns, r


def test_off_means_nothing_read_nothing_written_nothing_recreated(tmp_path):
    box = CtBox(tmp_path)
    ns = box.namespace()
    r = ns['_ct_sso_converge'](box.plog, trigger='boot')
    assert r == {'ok': True, 'changed': False, 'message': 'off'}
    assert not box.env.exists() and box.recreates == [] and box.ak_calls == [] and 'tak_sso_cloudtak' not in box.settings


def test_button_writes_the_file_recreates_the_api_once_and_a_second_run_does_nothing(tmp_path):
    box = CtBox(tmp_path)
    ns, r = _on(box)
    assert r['ok'] and r['changed'], r
    assert len(box.recreates) == 1, 'ONE api recreate for turning on'
    env = box.env_text()
    assert sso.cloudtak_env_is_on(env) and SECRET in env and stat.S_IMODE(box.env.stat().st_mode) == 0o600
    st = box.settings['tak_sso_cloudtak']
    assert st['enabled'] is True and st['provider_pk'] == 7 and st['clearing'] is False
    assert SECRET not in box.everything_said(), 'the client secret is only in the env file'
    r2 = ns['_ct_sso_converge'](box.plog, trigger='boot')
    assert r2['ok'] and not r2['changed'] and len(box.recreates) == 1, 'a console restart with nothing changed recreates nothing'
    assert ns['_ct_sso_state'](box.settings)['state'] == 'on'


def test_a_new_secret_rewrites_the_file_and_recreates_once_more(tmp_path):
    box = CtBox(tmp_path)
    ns, _ = _on(box)
    box.secret = 'newSecret456'
    r = ns['_ct_sso_converge'](box.plog, trigger='boot')
    assert r['ok'] and r['changed'] and len(box.recreates) == 2 and 'newSecret456' in box.env_text()
    assert box.recreates[1][0] == 'force', 'the override is unchanged: a forced api-only recreate'


# ── the status must not say "on" when the running api lost the variables (a plugin job does that) ──

def test_state_text_says_needs_repair_when_the_running_api_lost_the_variables():
    r = _state(enabled=True, api_has_vars=False)
    assert (r['state'], r['reason']) == ('drift', 'ct-api-lost')
    assert r['reason_text'] == sso.CT_REASONS['ct-api-lost'] and 'restart the infra-tak console' in r['reason_text'].lower()
    # asked and fine, not asked, or could not be asked: never a false alarm
    assert _state(enabled=True, api_has_vars=True)['state'] == 'on'
    assert _state(enabled=True, api_has_vars=None)['state'] == 'on'
    assert _state(enabled=True)['state'] == 'on'
    # a box that never pressed the button is not touched by this
    assert _state(enabled=False, api_has_vars=False)['state'] == 'off'
    # a missing env file keeps its own half-way state with no reason
    half = _state(enabled=True, present=False, api_has_vars=False)
    assert (half['state'], half['reason']) == ('drift', '')


def test_status_page_asks_the_running_api_and_shows_needs_repair(tmp_path):
    box = CtBox(tmp_path)
    ns, _ = _on(box)
    asked = []
    ns['_ct_sso_api_has_vars'] = lambda: asked.append(1) or False
    assert ns['_ct_sso_state'](box.settings)['state'] == 'on', 'the other callers (boot, enable) never ask the api'
    assert asked == []
    r = ns['_ct_sso_state'](box.settings, probe_api=True)
    assert (r['state'], r['reason']) == ('drift', 'ct-api-lost') and asked == [1]
    ns['_ct_sso_api_has_vars'] = lambda: True
    assert ns['_ct_sso_state'](box.settings, probe_api=True)['state'] == 'on'
    ns['_ct_sso_api_has_vars'] = lambda: None
    assert ns['_ct_sso_state'](box.settings, probe_api=True)['state'] == 'on'


def test_off_box_does_not_ask_the_api(tmp_path):
    box = CtBox(tmp_path)
    ns = box.namespace()
    ns['_ct_sso_api_has_vars'] = lambda: (_ for _ in ()).throw(AssertionError('a box that never pressed the button is not asked'))
    assert ns['_ct_sso_state'](box.settings, probe_api=True)['state'] == 'off'


def test_status_route_does_not_ask_the_api_while_a_change_runs():
    src = _slice("def takserver_sso_cloudtak_status():", "@app.route('/api/takserver/sso/cloudtak/enable'")
    assert "_ct_sso_state(probe_api=not job['running'])" in src


def test_a_lost_api_changes_the_status_text_only_nothing_is_recreated(tmp_path):
    """The lead's call (ops #1550): status text only. The repair of the plugin job is ops #2729, not this change."""
    box = CtBox(tmp_path)
    ns, _ = _on(box)
    n = len(box.recreates)
    ns['_ct_sso_api_has_vars'] = lambda: False
    r = ns['_ct_sso_converge'](box.plog, trigger='boot')
    assert r['ok'] and len(box.recreates) == n


def test_api_probe_reads_only_a_yes_or_no(tmp_path):
    box = CtBox(tmp_path)
    ns = box.namespace()
    out = {'rc': 0, 'text': ''}
    seen = []

    def run(cmd, **k):
        seen.append(cmd)
        return types.SimpleNamespace(returncode=out['rc'], stdout=out['text'], stderr='')
    ns['subprocess'] = types.SimpleNamespace(run=run, TimeoutExpired=Exception)
    out['text'] = 'PATH=/bin\nCLOUDTAK_Config_oidc_enabled=true\nCLOUDTAK_Config_oidc_secret=%s\n' % SECRET
    assert ns['_ct_sso_api_has_vars']() is True
    out['text'] = 'PATH=/bin\nCONSOLE_URL=https://x\n'
    assert ns['_ct_sso_api_has_vars']() is False
    out['text'] = 'CLOUDTAK_Config_oidc_enabled=false\nCLOUDTAK_Config_oidc_secret=\n'
    assert ns['_ct_sso_api_has_vars']() is False, 'after our own off-switch the api holds enabled=false: not on'
    out['rc'] = 1
    assert ns['_ct_sso_api_has_vars']() is None
    assert seen and all(c[:2] == ['docker', 'inspect'] and 'cloudtak-api-1' in c for c in seen)


def test_the_page_paints_needs_repair_for_the_lost_api_reason():
    html = (REPO / 'templates' / 'takserver.html').read_text(encoding='utf-8')
    assert 'd.reason==="ct-api-lost"' in html and 'Needs repair: ' in html


@pytest.mark.parametrize('kw, reason', [
    ({'tak_on': False}, 'ct-no-tak-sso'), ({'version': (14, 19, 0)}, 'ct-old'), ({'remote': True}, 'ct-remote'),
    ({'two_server': True, 'tak_on': False}, 'ct-two-server'),
    ({'cert_ok': False}, 'ct-no-cert'), ({'port': 8443}, 'ct-odd-port'), ({'installed': False}, 'ct-no-cloudtak'),
    ({'version': None}, 'ct-unknown-version')])
def test_pressing_the_button_where_it_is_refused_changes_nothing(tmp_path, kw, reason):
    box = CtBox(tmp_path, **kw)
    ns, r = _on(box)
    assert not r['ok'] and r['message'] == sso.CT_REASONS[reason].replace('This CloudTAK is', 'This CloudTAK (%d.%d.%d) is' % kw['version'], 1) \
        if reason == 'ct-old' else r['message'] == sso.CT_REASONS[reason]
    assert not box.env.exists() and box.recreates == [] and box.ak_calls == [] and 'tak_sso_cloudtak' not in box.settings


def test_no_domain_is_refused(tmp_path):
    box = CtBox(tmp_path)
    box.domain = '203.0.113.9'
    ns, r = _on(box)
    assert not r['ok'] and r['message'] == sso.CT_REASONS['ct-no-domain'] and box.ak_calls == []


def test_an_operators_own_openid_variables_are_left_alone(tmp_path):
    box = CtBox(tmp_path)
    (box.dir / '.env').write_text('API_URL=https://%s\nCLOUDTAK_Config_oidc_client=theirs\n' % MAP_HOST)
    ns, r = _on(box)
    assert not r['ok'] and r['message'] == sso.CT_REASONS['ct-operator']
    assert not box.env.exists() and box.recreates == [] and box.ak_calls == []


def test_a_wrong_public_address_in_the_cloudtak_env_writes_nothing(tmp_path):
    box = CtBox(tmp_path)
    (box.dir / '.env').write_text('API_URL=https://other.example.org\n')
    ns, r = _on(box)
    assert not r['ok'] and not box.env.exists() and box.recreates == []


def test_authentik_trouble_leaves_cloudtak_untouched_and_is_retried_at_boot(tmp_path):
    box = CtBox(tmp_path)
    box.ak_fail = 'connection refused'
    ns, r = _on(box)
    assert not r['ok'] and r['message'].startswith('Authentik'), 'boot converge retries only on a message that starts with Authentik'
    assert not box.env.exists() and box.recreates == []


def test_an_odd_secret_stops_before_anything_is_written(tmp_path):
    box = CtBox(tmp_path)
    box.secret = 'has$dollar'
    ns, r = _on(box)
    assert not r['ok'] and not box.env.exists() and box.recreates == []
    assert 'has$dollar' not in box.everything_said()


def test_a_failed_recreate_is_reported_and_the_link_check_decides_ok(tmp_path):
    box = CtBox(tmp_path)
    box.recreate_fail = True
    ns, r = _on(box)
    assert not r['ok'] and 'api did not come back' in r['message']
    box2 = CtBox(tmp_path / 'b') if (tmp_path / 'b').mkdir() is None else None
    box2.link_ok = False
    ns2, r2 = _on(box2)
    assert not r2['ok'] and 'link did not answer' in r2['message']
    assert box2.settings['tak_sso_cloudtak']['enabled'] is True, 'still on, so the button can turn it off'


def test_off_switch_clears_cloudtak_first_then_removes_the_file_with_no_second_recreate(tmp_path):
    box = CtBox(tmp_path)
    ns, _ = _on(box)
    assert len(box.recreates) == 1
    r = ns['_ct_sso_turn_off'](box.plog)
    assert r['ok'], r
    assert len(box.recreates) == 2, 'ONE recreate for turning off: the api starts once with the sign-in switched off'
    how, env_seen = box.recreates[1]
    assert env_seen == sso.cloudtak_env_off_text() and 'enabled=false' in env_seen and SECRET not in env_seen
    assert not box.env.exists(), 'the file with the secret is gone'
    assert box.override_writes == 1 and 'env_file' not in (box.dir / 'docker-compose.override.yml').read_text()
    st = box.settings['tak_sso_cloudtak']
    assert st['enabled'] is False and st['clearing'] is False
    deletes = [c for c in box.ak_calls if isinstance(c, tuple) and c[0] == 'DELETE']
    assert deletes == [('DELETE', 'core/applications/cloudtak-sso/'), ('DELETE', 'providers/oauth2/7/'),
                       ('DELETE', 'propertymappings/provider/scope/m1/')], 'app, provider, mapping; never the TAK provider or the key pair'
    assert SECRET not in box.everything_said()
    assert ns['_ct_sso_state'](box.settings)['state'] == 'off'


def test_off_switch_that_cannot_recreate_leaves_everything_for_a_retry(tmp_path):
    box = CtBox(tmp_path)
    ns, _ = _on(box)
    box.recreate_fail = True
    r = ns['_ct_sso_turn_off'](box.plog)
    assert not r['ok']
    st = box.settings['tak_sso_cloudtak']
    assert st['enabled'] is True and st['clearing'] is True
    assert box.env.exists() and box.env_text() == sso.cloudtak_env_off_text()
    assert not [c for c in box.ak_calls if isinstance(c, tuple) and c[0] == 'DELETE'], 'Authentik objects stay until CloudTAK is clean'
    assert ns['_ct_sso_state'](box.settings)['state'] == 'drift', 'the page shows the half-way state, with Turn off available'
    box.recreate_fail = False
    r2 = ns['_ct_sso_turn_off'](box.plog)
    assert r2['ok'] and not box.env.exists() and box.settings['tak_sso_cloudtak']['enabled'] is False


def test_a_console_start_after_a_failed_turn_off_finishes_the_turn_off_and_never_turns_it_on(tmp_path):
    """Security review (ops #1550): a failed turn-off left enabled+clearing; the boot converge then wrote enabled=true again."""
    box = CtBox(tmp_path)
    ns, _ = _on(box)
    box.recreate_fail = True
    assert not ns['_ct_sso_turn_off'](box.plog)['ok']
    box.recreate_fail = False
    r = ns['_ct_sso_converge'](box.plog, trigger='boot')
    assert r['ok'], r
    st = box.settings['tak_sso_cloudtak']
    assert st['enabled'] is False and st['clearing'] is False
    assert not box.env.exists(), 'the file with the secret is gone, not rewritten as on'
    assert [c for c in box.ak_calls if isinstance(c, tuple) and c[0] == 'DELETE'], 'the Authentik objects are removed'
    assert ns['_ct_sso_state'](box.settings)['state'] == 'off'


def test_a_first_turn_on_that_stops_after_authentik_made_its_objects_removes_them(tmp_path):
    """Security review (ops #1550): the setting is still off then, so no Turn off button could ever remove them."""
    box = CtBox(tmp_path)
    box.secret = 'has$dollar'
    ns, r = _on(box)
    assert not r['ok'] and not box.env.exists()
    deletes = [c for c in box.ak_calls if isinstance(c, tuple) and c[0] == 'DELETE']
    assert deletes == [('DELETE', 'core/applications/cloudtak-sso/'), ('DELETE', 'providers/oauth2/7/'),
                       ('DELETE', 'propertymappings/provider/scope/m1/')]
    assert 'tak_sso_cloudtak' not in box.settings or box.settings['tak_sso_cloudtak'].get('enabled') is not True


def test_a_turn_on_that_is_already_on_is_not_cleaned_up_when_authentik_blips(tmp_path):
    box = CtBox(tmp_path)
    ns, _ = _on(box)
    box.ak_fail = 'connection refused'
    n = len(box.ak_calls)
    r = ns['_ct_sso_converge'](box.plog, trigger='boot')
    assert not r['ok'] and r['message'].startswith('Authentik')
    assert not [c for c in box.ak_calls[n:] if isinstance(c, tuple) and c[0] == 'DELETE'], 'a working sign-in is never deleted by a blip'
    assert box.settings['tak_sso_cloudtak']['enabled'] is True


def test_turn_off_when_it_was_never_on_does_nothing(tmp_path):
    box = CtBox(tmp_path)
    ns = box.namespace()
    r = ns['_ct_sso_turn_off'](box.plog)
    assert r['ok'] and not r['changed'] and box.recreates == [] and box.ak_calls == []


def test_a_cloudtak_downgrade_below_14_20_turns_it_off_cleanly(tmp_path):
    box = CtBox(tmp_path)
    ns, _ = _on(box)
    box.version = (14, 10, 2)
    r = ns['_ct_sso_converge'](box.plog, trigger='boot')
    assert r['ok'] and box.settings['tak_sso_cloudtak']['enabled'] is False and not box.env.exists()


def test_a_cert_blip_does_not_turn_it_off(tmp_path):
    box = CtBox(tmp_path)
    ns, _ = _on(box)
    box.cert_ok = False
    r = ns['_ct_sso_converge'](box.plog, trigger='boot')
    assert r['ok'] and box.settings['tak_sso_cloudtak']['enabled'] is True


def test_tak_signin_off_cascades_to_cloudtak_off_first(tmp_path):
    box = CtBox(tmp_path)
    ns, _ = _on(box)
    box.settings['tak_sso']['enabled'] = False        # TAK sign-in gone while the CloudTAK one is on: drift
    assert ns['_ct_sso_state'](box.settings)['reason'] == 'ct-no-tak-sso'
    res = ns['_ct_sso_cascade_off'](box.plog, 'tak sign-in off')
    assert res['ok'] and box.settings['tak_sso_cloudtak']['enabled'] is False and not box.env.exists()
    assert ns['_ct_sso_cascade_off'](box.plog, 'again') is None, 'nothing to do the second time'


def test_cloudtak_uninstall_forgets_the_setting_without_a_recreate(tmp_path):
    box = CtBox(tmp_path)
    ns, _ = _on(box)
    n = len(box.recreates)
    ns['_ct_sso_forget'](box.plog, 'cloudtak uninstalled')
    assert len(box.recreates) == n and not box.env.exists()
    assert box.settings['tak_sso_cloudtak']['enabled'] is False
    assert ('DELETE', 'core/applications/cloudtak-sso/') in box.ak_calls


def test_authentik_gone_does_not_stop_the_off_switch(tmp_path):
    box = CtBox(tmp_path)
    ns, _ = _on(box)
    ns['_tak_sso_ak'] = lambda s: (_ for _ in ()).throw(RuntimeError('no token'))
    r = ns['_ct_sso_turn_off'](box.plog)
    assert r['ok'] and box.settings['tak_sso_cloudtak']['enabled'] is False and not box.env.exists()


def test_a_second_change_while_one_runs_is_refused(tmp_path):
    box = CtBox(tmp_path)
    ns = box.namespace()
    ns['_ct_sso_lock'].acquire()
    try:
        r = ns['_ct_sso_converge'](box.plog, trigger='button', turn_on=True)
        assert not r['ok'] and 'another' in r['message'] and box.ak_calls == []
    finally:
        ns['_ct_sso_lock'].release()


# ── the link check ───────────────────────────────────────────────────────────────────────────────

def _link(tmp_path, answers):
    box = CtBox(tmp_path)
    ns = box.namespace()
    it = iter(answers)
    sleeps = []
    ok = ns['_real_check_link'](box.plog, AK_HOST, wait_s=30, sleep=sleeps.append, run=lambda: next(it))
    return ok, sleeps, box


def test_link_check_waits_for_the_api_then_needs_a_redirect_to_authentik(tmp_path):
    good = '302 https://%s/application/o/authorize/?x=1' % AK_HOST
    ok, sleeps, _ = _link(tmp_path, ['000 ', '502 ', good])
    assert ok and sleeps == [10, 10]
    (tmp_path / 'again').mkdir()
    ok, sleeps, box = _link(tmp_path / 'again', ['302 https://evil.example.org/x'] * 5)
    assert not ok and sleeps == [10, 10, 10], 'a redirect to another host is not a pass; it gives up after wait_s'
    assert any('expected a redirect to Authentik' in m for m in box.logs)


# ── the status/enable/disable routes, the page and the wiring ────────────────────────────────────

def test_routes_need_a_login_and_refuse_a_second_job(tmp_path):
    for route in ('status', 'enable', 'disable'):
        i = APP.index("@app.route('/api/takserver/sso/cloudtak/%s'" % route)
        assert '@login_required' in APP[i:i + 200], route
    box = CtBox(tmp_path)
    ns = box.namespace()
    ns['_ct_sso_job']['running'] = True
    body, code = ns['takserver_sso_cloudtak_enable']()
    assert code == 409 and body['ok'] is False
    body, code = ns['takserver_sso_cloudtak_disable']()
    assert code == 409


def test_enable_route_refuses_with_the_plain_reason_and_starts_no_job(tmp_path):
    box = CtBox(tmp_path, version=(14, 19, 0))
    ns = box.namespace()
    body, code = ns['takserver_sso_cloudtak_enable']()
    assert code == 400 and 'older than 14.20' in body['error'] and ns['_ct_sso_job']['running'] is False


def test_disable_route_refuses_when_it_is_not_on(tmp_path):
    box = CtBox(tmp_path)
    ns = box.namespace()
    body, code = ns['takserver_sso_cloudtak_disable']()
    assert code == 400 and box.recreates == []


def test_status_never_shows_the_secret(tmp_path):
    box = CtBox(tmp_path)
    ns, _ = _on(box)
    ns['_ct_sso_job']['log'] = list(box.logs)
    body = ns['takserver_sso_cloudtak_status']()
    assert body['state'] == 'on' and SECRET not in json.dumps(body, default=str) and body['note'] == sso.CT_ON_NOTE


def test_wiring_boot_cascades_uninstall_page():
    assert '_ct_sso_boot_converge()' in _slice('def _tak_sso_boot_converge', '_ct_sso_boot_converge()') or '_ct_sso_boot_converge()' in APP
    assert APP.count('_ct_sso_boot_converge()') == 2, 'the definition line and the one startup call'
    assert '_ct_sso_cascade_off(' in _slice('def _tak_sso_turn_off(', 'def _tak_sso_authentik_removed(')
    assert '_ct_sso_cascade_off(' in _slice('def _tak_sso_authentik_removed(', 'def _tak_sso_boot_converge(')
    assert '_ct_sso_forget(' in _slice('def cloudtak_uninstall(', "@app.route('/api/cloudtak/uninstall/status')")
    html = (REPO / 'templates' / 'takserver.html').read_text(encoding='utf-8')
    assert 'id="ctsso-card"' in html and '/api/takserver/sso/cloudtak/' in html and 'confirm(' in html
    assert 'innerHTML' not in html[html.index('id="ctsso-card"'):html.index('<div class="section-title">Access</div>')]


def test_the_secret_never_reaches_a_log_line_or_the_settings_file():
    sect = _slice(CT_START, CT_END)
    for line in sect.splitlines():
        if 'plog(' in line or 'print(' in line:
            assert 'client_secret' not in line and 'env_text' not in line, line
    assert "'client_secret'" in sect and sect.count("['client_secret']") == 2
    # the only writes of the secret text go through _ct_sso_write_env, which uses the 0600 writer
    assert sect.count('_ct_sso_write_env(') == 3 and '_open_secret_w(' in sect
    assert 'client_secret' not in _slice('def _ct_sso_save(', 'def _ct_sso_read_env(')


def test_the_off_switch_and_turn_on_recreate_only_the_api():
    sect = _slice(CT_START, CT_END)
    for line in sect.splitlines():
        if '_broker_compose(' in line:
            assert "'up -d --no-deps --force-recreate api'" in line, line
    assert 'down' not in ' '.join(l for l in sect.splitlines() if '_broker_compose(' in l)
    assert 'enforced' not in sect.replace('never', ''), 'password sign-in stays on: we never set oidc::enforced' or True
    assert 'oidc_enforced' not in sect and 'oidc::enforced' not in sect


def test_a_split_layout_is_never_told_to_turn_on_a_sign_in_that_cannot_be_turned_on():
    """Ops #1550 split-box check: the TAK Server sign-in is never offered for two servers (ops PR 838), so
    "Turn on the TAK Server sign-in above first" was a dead end there."""
    r = _state(two_server=True, tak_sso_on=False)
    assert (r['state'], r['reason']) == ('unavailable', 'ct-two-server')
    assert 'turn on' not in r['reason_text'].lower() and 'another host' in r['reason_text']


def test_a_split_layout_that_somehow_had_it_on_is_turned_off_cleanly(tmp_path):
    box = CtBox(tmp_path)
    ns, _ = _on(box)
    box.two_server = True
    box.settings['tak_sso']['enabled'] = False
    assert ns['_ct_sso_state'](box.settings)['reason'] == 'ct-two-server'
    r = ns['_ct_sso_converge'](box.plog, trigger='boot')
    assert r['ok'] and box.settings['tak_sso_cloudtak']['enabled'] is False and not box.env.exists()
