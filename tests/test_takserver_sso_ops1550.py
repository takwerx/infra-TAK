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
"""ops #1550: one Authentik sign-in for the TAK Server admin page and WebTAK (opt-in button).

Rules this file pins (each from the plan in ops #1506 and Security's conditions):
  * off by default: a box that never pressed the button is never read, written or restarted;
  * one `<oauth>` block, written by text insert, nothing else in CoreConfig.xml changes (byte for byte);
  * the schema gate: no block when the TAK Server schema has no OpenID discovery element;
  * the group pattern is anchored: only a name that STARTS with tak_ counts (hostile names give no admin);
  * the TAK provider has its OWN signing key pair, one exact redirect address, confidential client;
  * the text fallback that rewrites <auth> refuses when an <oauth> exists; the LDAP writer keeps it;
  * the allowlist gets only the new slug and a wrong "Allow authentik Admins" binding is taken off that app;
  * the secret is scrubbed from every copy when it is turned off;
  * ownership is our saved setting, never the XML (an operator's own block is left alone).
"""

import json
import pathlib
import sys
import types
import urllib.error

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from modules import takserver_sso as sso  # noqa: E402

APP = (REPO / 'app.py').read_text(encoding='utf-8')

FEATURES_58 = {'discovery': True, 'admin_group': True}
FEATURES_57 = {'discovery': True, 'admin_group': False}
TAK_HOST, AK_HOST = 'takserver.fi.example.org', 'tak.fi.example.org'

CC = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Configuration xmlns="http://bbn.com/marti/xml/config">
    <network multicastTTL="5">
        <input _name="stdssl" protocol="tls" port="8089"/>
    </network>
    <auth default="ldap" x509groups="true" x509addAnonymous="false">
        <ldap url="ldap://127.0.0.1:389" userstring="cn={username},ou=users,dc=takldap" adminGroup="ROLE_ADMIN"/>
        <File location="UserAuthenticationFile.xml"/>
    </auth>
    <submission ignoreStaleMessages="false"/>
</Configuration>
'''

XSD_58 = '''<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="auth">
    <xs:complexType><xs:sequence>
      <xs:element name="ldap" minOccurs="0"><xs:complexType>
        <xs:attribute name="adminGroup" type="xs:string"/>
      </xs:complexType></xs:element>
      <xs:element name="File" minOccurs="0"><xs:complexType/></xs:element>
      <xs:element ref="oauth" minOccurs="0"/>
    </xs:sequence></xs:complexType>
  </xs:element>
  <xs:element name="oauth">
    <xs:complexType><xs:sequence>
      <xs:element name="openIdDiscoveryConfiguration" minOccurs="0" maxOccurs="unbounded"><xs:complexType>
        <xs:attribute name="configurationUri" type="xs:string" use="required"/>
      </xs:complexType></xs:element>
    </xs:sequence>
    <xs:attribute name="groupprefix" type="xs:string"/>
    <xs:attribute name="groupNameExtractorRegex" type="xs:string"/>
    <xs:attribute name="usernameClaim" type="xs:string"/>
    <xs:attribute name="useTakServerLoginPage" type="xs:boolean"/>
    <xs:attribute name="adminGroup" type="xs:string"/>
    </xs:complexType>
  </xs:element>
</xs:schema>
'''
# 5.7: the same, but <oauth> has no adminGroup (the <ldap> element still does: that must not fool the reader)
XSD_57 = XSD_58.replace('    <xs:attribute name="adminGroup" type="xs:string"/>\n    </xs:complexType>\n  </xs:element>\n</xs:schema>',
                        '    </xs:complexType>\n  </xs:element>\n</xs:schema>')
XSD_NO_REGEX_ATTR = XSD_58.replace('    <xs:attribute name="groupNameExtractorRegex" type="xs:string"/>\n', '')
XSD_NAMED_TYPE = XSD_58.replace('<xs:element name="oauth">\n    <xs:complexType>', '<xs:element name="oauth" type="oauthType"/>\n  <xs:complexType name="oauthType">', 1).replace(
    '    </xs:complexType>\n  </xs:element>\n</xs:schema>', '    </xs:complexType>\n</xs:schema>')
XSD_OLD = XSD_57.replace('openIdDiscoveryConfiguration', 'somethingElse')


def block(features=FEATURES_58, secret='s3cret'):
    return sso.build_block(features, TAK_HOST, AK_HOST, 'client-id-1', secret)


# ── the version gate ─────────────────────────────────────────────────────────────────────────────

def test_schema_gate_reads_only_the_oauth_element():
    assert sso.schema_features(XSD_58) == {'discovery': True, 'admin_group': True}
    assert sso.schema_features(XSD_57) == {'discovery': True, 'admin_group': False}, 'ldap adminGroup must not count'
    assert sso.schema_features(XSD_OLD) == {'discovery': False, 'admin_group': False}
    for junk in ('', 'not xml', None, '<a><b/></a>'):
        assert sso.schema_features(junk) == {'discovery': False, 'admin_group': False}


def test_old_schema_never_gets_a_block():
    with pytest.raises(sso.SsoConfigError):
        sso.build_block(sso.schema_features(XSD_OLD), TAK_HOST, AK_HOST, 'id', 'secret')


def test_57_block_has_no_admin_group_attribute():
    b57 = block(FEATURES_57)
    assert 'adminGroup' not in b57
    assert 'adminGroup="ROLE_ADMIN"' in block(FEATURES_58)


# ── the block and the text ───────────────────────────────────────────────────────────────────────

def test_block_has_the_anchored_pattern_and_the_exact_attributes():
    cur = sso.parse_block(sso.insert_block(CC, block()))
    assert cur['oauth'] == {
        'useTakServerLoginPage': 'true', 'usernameClaim': 'preferred_username', 'groupprefix': 'tak_',
        'groupNameExtractorRegex': '^tak_(.*)$', 'adminGroup': 'ROLE_ADMIN'}
    assert cur['discovery']['redirectUri'] == 'https://%s/login/redirect' % TAK_HOST
    assert cur['discovery']['configurationUri'] == 'https://%s/application/o/tak-server-sso/.well-known/openid-configuration' % AK_HOST
    assert cur['discovery']['clientId'] == 'client-id-1' and cur['discovery']['name'] == 'Authentik'


def test_insert_changes_nothing_else_and_remove_gives_the_original_back():
    new = sso.insert_block(CC, block())
    assert new != CC and new.count('<oauth') == 1
    assert sso.remove_blocks(new) == CC, 'remove must restore the file byte for byte'
    # the oauth block is the last child of <auth>, after <File/> (schema order)
    assert new.index('<File ') < new.index('<oauth') < new.index('</auth>')


def test_insert_is_idempotent_and_replaces_a_block_with_a_new_secret():
    once = sso.insert_block(CC, block())
    assert sso.insert_block(once, block()) == once
    twice = sso.insert_block(once, block(secret='other'))
    assert twice.count('<oauth') == 1 and 'secret="other"' in twice and 's3cret' not in twice


def test_two_blocks_are_an_error_and_are_not_silently_merged():
    two = CC.replace('</auth>', '<oauth a="1"/><oauth a="2"/></auth>')
    with pytest.raises(sso.SsoConfigError):
        sso.parse_block(two)
    # insert replaces all of them with one
    assert sso.insert_block(two, block()).count('<oauth') == 1


def test_a_block_in_a_comment_is_not_a_block():
    c = CC.replace('<File ', '<!-- <oauth foo="1"/> --><File ')
    assert not sso.has_oauth(c) and sso.text_fallback_allowed(c)
    assert sso.insert_block(c, block()).count('<!-- <oauth') == 1


def test_no_auth_block_is_an_error():
    with pytest.raises(sso.SsoConfigError):
        sso.insert_block('<Configuration><network/></Configuration>', block())


def test_namespace_prefixed_oauth_is_found():
    c = CC.replace('</auth>', '<ns0:oauth a="1"><ns0:x/></ns0:oauth></auth>')
    assert sso.has_oauth(c) and sso.remove_blocks(c).count('oauth') == 0


def test_hostile_names_and_values_cannot_break_the_xml():
    for bad in ('a"b.example.org', 'x.example.org/evil', '10.1.2.3', 'localhost', 'a b.example.org', '', 'x..y', '<x>.example.org'):
        assert not sso.is_public_host(bad), bad
        with pytest.raises(sso.SsoConfigError):
            sso.build_block(FEATURES_58, bad, AK_HOST, 'id', 's')
    nasty = 'p"/><evil x="1'
    out = sso.insert_block(CC, sso.build_block(FEATURES_58, TAK_HOST, AK_HOST, 'id', nasty))
    assert sso.parse_block(out)['discovery']['secret'] == nasty and out.count('<evil') == 0


def test_block_matches_only_the_exact_wanted_block():
    cur = sso.insert_block(CC, block())
    assert sso.block_matches(cur, FEATURES_58, TAK_HOST, AK_HOST, 'client-id-1', 's3cret')
    assert not sso.block_matches(cur, FEATURES_58, TAK_HOST, AK_HOST, 'client-id-1', 'rotated')
    assert not sso.block_matches(cur, FEATURES_58, TAK_HOST, 'other.example.org', 'client-id-1', 's3cret')
    assert not sso.block_matches(CC, FEATURES_58, TAK_HOST, AK_HOST, 'client-id-1', 's3cret')


def test_auth_default_stays_ldap_and_x509_token_auth_is_never_on():
    assert sso.auth_stays_ldap(sso.insert_block(CC, block()))
    assert not sso.auth_stays_ldap(CC.replace('default="ldap"', 'default="file"'))
    assert not sso.auth_stays_ldap(CC.replace('<auth ', '<auth x509tokenAuth="true" '))
    assert 'x509tokenAuth' not in block() and 'enforced' not in block()


# ── the group pattern (Security condition 2) ─────────────────────────────────────────────────────

# 'tak_ROLE_ADMIN\n' is not listed: Authentik trims the ends of a group name (verified on a box, Nov 30: a second group
# named 'tak_ROLE_ADMIN\n', 'tak_ROLE_ADMIN\r' or '\ttak_ROLE_ADMIN' is refused as "already exists"), so it cannot exist apart.
@pytest.mark.parametrize('name', ['x,tak_ROLE_ADMIN', 'Xtak_ROLE_ADMIN', 'tak_ROLE_ADMIN,x', 'tak_ROLE_ADMIN ',
                                  'TAK_ROLE_ADMIN', 'tak_role_admin', ' tak_ROLE_ADMIN', 'authentik Admins', 'ROLE_ADMIN'])
def test_hostile_group_names_never_give_admin(name):
    assert not sso.is_admin_from_claims([name])
    assert not sso.is_admin_from_claims(['tak_Alpha Crew', name])


def test_the_real_admin_group_and_real_names():
    assert sso.is_admin_from_claims(['tak_ROLE_ADMIN'])
    assert sso.is_admin_from_claims(['authentik Admins', 'tak_Alpha Crew', 'tak_ROLE_ADMIN'])
    # real names equal what the LDAP pattern (cn=tak_(.*?)(?:,|$)) gives, so the same TAK groups come out
    assert sso.tak_group_from_claim('tak_Alpha Crew') == 'Alpha Crew'
    assert sso.tak_group_from_claim('authentik Admins') is None


# ── Authentik payloads ───────────────────────────────────────────────────────────────────────────

def test_provider_payload_is_confidential_own_key_one_exact_redirect():
    p = sso.provider_payload(TAK_HOST, 'flow', 'inv', 'OUR-KEY', ['m1', 'm2', 'm3'])
    assert p['client_type'] == 'confidential' and p['signing_key'] == 'OUR-KEY'
    assert p['redirect_uris'] == [{'matching_mode': 'strict', 'url': 'https://%s/login/redirect' % TAK_HOST}]
    assert p['grant_types'] == ['authorization_code', 'refresh_token']   # never empty, never client_credentials
    assert p['sub_mode'] == 'user_username' and p['name'] == 'TAK Server SSO'
    assert 'offline_access' not in json.dumps(p)
    assert sso.app_payload('pk')['meta_launch_url'] == 'blank://blank' and sso.SLUG == 'tak-server-sso'
    assert sso.KEYPAIR_NAME != 'authentik Self-signed Certificate'


def test_self_rename_is_turned_off_only_when_on():
    assert sso.self_service_off({'default_user_change_username': True, 'default_user_change_email': True}) == {
        'default_user_change_username': False, 'default_user_change_email': False}
    assert sso.self_service_off({'default_user_change_username': False, 'default_user_change_email': True}) == {'default_user_change_email': False}
    assert sso.self_service_off({'default_user_change_username': False, 'default_user_change_email': False}) == {}


# ── what the page shows ──────────────────────────────────────────────────────────────────────────

def _page(**kw):
    base = dict(tak_installed=True, authentik_installed=True, ldap_connected=True, two_server=False, has_domain=True,
                cert_ok=True, features=FEATURES_58, cc_text=CC, enabled=False)
    base.update(kw)
    return sso.page_state(**base)


def test_page_state_reasons():
    assert _page()['state'] == 'off'
    for kw, reason in (({'tak_installed': False}, 'no-takserver'), ({'authentik_installed': False}, 'no-authentik'),
                       ({'ldap_connected': False}, 'no-ldap'), ({'has_domain': False}, 'no-domain'),
                       ({'cert_ok': False}, 'no-cert'), ({'features': {'discovery': False, 'admin_group': False}}, 'no-schema'),
                       ({'two_server': True}, 'two-server'), ({'admin_group_present': False}, 'no-admin-group'),
                       ({'standard_port': False}, 'odd-port')):
        r = _page(**kw)
        assert r['state'] == 'unavailable' and r['reason'] == reason and r['reason_text'], kw


def test_ownership_comes_from_our_setting_not_from_the_xml():
    mine = sso.insert_block(CC, block())
    assert _page(cc_text=mine, enabled=True)['state'] == 'on'
    op = _page(cc_text=mine, enabled=False)           # same bytes, but we never wrote it
    assert op['state'] == 'operator' and op['reason'] == 'operator-oauth'
    assert _page(cc_text=CC, enabled=True)['state'] == 'drift'


def test_57_says_admins_keep_their_old_login():
    assert 'Admins keep' in _page(features=FEATURES_57)['admin_note']
    assert _page(features=FEATURES_58)['admin_note'] == ''


# ── app.py: the LDAP writers and the oauth block ─────────────────────────────────────────────────

def _slice(start, end):
    return APP[APP.index(start):APP.index(end)]


def _ns(**extra):
    ns = {'__name__': 'ssotest', 'json': json, 'time': __import__('time'), 'os': __import__('os'), 'urllib': __import__('urllib'),
          'ssl': __import__('ssl'), 'socket': __import__('socket'), 'subprocess': __import__('subprocess'),
          'threading': __import__('threading'), '_sso': sso, 'CORECONFIG_PATH': '/opt/tak/CoreConfig.xml'}
    ns.update(extra)
    return ns


def test_text_fallback_refuses_when_an_oauth_block_exists_and_still_works_without():
    src = _slice('def _apply_coreconfig_ldap_auth_text(', 'def _tak_sso_setting(').split('\n# ═══')[0]
    # the slice runs from the fallback to the start of the single sign-on section
    src = src[:src.index('# ═══')] if '# ═══' in src else src
    wrote = []
    with_oauth = sso.insert_block(CC, block())
    for content, expect_ok in ((with_oauth, False), (CC, True)):
        ns = _ns(TAK_LDAP_UPDATE_INTERVAL_SECONDS=300, _read_coreconfig=lambda p, c=content: c, _write_priv=lambda p, t: wrote.append(t))
        exec(src, ns)
        ok, msg = ns['_apply_coreconfig_ldap_auth_text']('/opt/tak/CoreConfig.xml', '127.0.0.1', 'pw', plog=lambda m: None)
        assert ok is expect_ok, msg
    assert len(wrote) == 1 and '<oauth' not in wrote[0], 'refused writer must not write; plain writer still does'


def test_et_writer_keeps_the_oauth_block():
    src = _slice('def _apply_coreconfig_ldap_auth_et(', 'def _apply_coreconfig_ldap_auth_text(')
    seen = {}
    with_oauth = sso.insert_block(CC, block())
    store = {'text': with_oauth}

    def wp(path, text):
        store['text'] = text
        seen['wrote'] = True
    ns = _ns(TAK_LDAP_UPDATE_INTERVAL_SECONDS='300', _tak_is_container=lambda: False, _read_coreconfig=lambda p: store['text'],
             _read_priv=lambda p: store['text'], _write_priv=wp, _apply_coreconfig_ldap_auth_text=lambda *a, **k: (False, 'fallback used'))
    exec(src, ns)
    ok, msg = ns['_apply_coreconfig_ldap_auth_et']('/opt/tak/CoreConfig.xml', '127.0.0.1', 'ldappw')
    assert ok, msg
    assert seen.get('wrote') and store['text'].count('oauth') >= 2, 'the ElementTree writer must keep the <oauth> block'
    assert 'adm_ldapservice' in store['text']


# ── app.py: the converge, turn-off and the Authentik side, with fakes ────────────────────────────

SECTION_START = '_tak_sso_lock = threading.Lock()'
SECTION_END = 'def _heal_coreconfig_updateinterval('


class Box:
    """A fake box: one CoreConfig.xml text, a settings dict, copies on disk, a restart counter, an Authentik that answers."""

    def __init__(self, cc=CC, enabled=False, cert_ok=True, features=FEATURES_58, copies=None):
        self.cc, self.settings, self.restarts, self.writes, self.logs = cc, {}, 0, [], []
        if enabled:
            self.settings['tak_sso'] = {'enabled': True}
        self.cert_ok, self.features, self.copies = cert_ok, features, dict(copies or {})
        self.ak = {'client_id': 'cid', 'client_secret': 'sec1', 'fingerprint': 'fp1', 'raise': None}
        self.reads = 0
        self.ak_calls = []
        self.link_ok, self.restart_ok = True, True
        self.private_calls = []

    def namespace(self):
        box = self

        def read_cc(path=None):
            box.reads += 1
            return box.cc

        def write_priv(path, text, **kw):
            box.writes.append(path)
            if path == '/opt/tak/CoreConfig.xml':
                box.cc = text
            else:
                box.copies[path] = text

        def save(s):
            box.settings = json.loads(json.dumps(s))

        def ensure_ak(settings, features, plog):
            box.ak_calls.append('ensure')
            if box.ak['raise']:
                raise RuntimeError(box.ak['raise'])
            return dict(box.ak, provider_pk=1, keypair_pk='k')

        def restart(plog, tag):
            box.restarts += 1
            return box.restart_ok

        ns = _ns(load_settings=lambda: json.loads(json.dumps(box.settings)), save_settings=save, _tak_sso_features=lambda: box.features,
                 _get_takserver_host=lambda s: TAK_HOST, _get_authentik_host=lambda s: AK_HOST, _tak_sso_cert_ok=lambda h, s: box.cert_ok,
                 _read_coreconfig=read_cc, _write_priv=write_priv, _tak_restart_and_wait=restart, _tak_sso_check_link=lambda p, h: box.link_ok,
                 _read_priv=lambda p: box.copies[p], _write_coreconfig_copy=lambda p, t: box.copies.__setitem__(p, t),
                 detect_modules=lambda: {}, _coreconfig_has_ldap=lambda: True, _get_tak_deployment_config=lambda s: {},
                 _get_authentik_env_value=lambda s, k: 'tok', _get_authentik_api_url=lambda s: 'http://ak', _caddy_https_port=lambda s=None: 443,
                 _ensure_app_access_policies=lambda *a, **k: True, _w1_reassert_app_mfa=lambda *a, **k: False,
                 _get_authentik_deployment=None)
        ns['app'] = types.SimpleNamespace(route=lambda *a, **k: (lambda f: f))
        ns['login_required'] = lambda f: f
        ns['jsonify'] = lambda *a, **k: (a, k)
        ns['request'] = types.SimpleNamespace()
        src = _slice(SECTION_START, SECTION_END)
        exec(src, ns)
        # exec above re-defined these; put the fakes back (the Authentik calls have their own test below)
        ns['_tak_sso_ensure_authentik'] = ensure_ak
        ns['_tak_sso_features'] = lambda: box.features
        ns['_tak_sso_cert_ok'] = lambda h, s: box.cert_ok
        ns['_tak_sso_check_link'] = lambda p, h: box.link_ok
        ns['_tak_sso_keep_private'] = lambda plog: box.private_calls.append(1)
        ns['os'] = types.SimpleNamespace(**{k: getattr(__import__('os'), k) for k in ('path', 'listdir', 'getuid')})
        ns['os'].listdir = lambda d: (sorted({p.rsplit('/', 1)[1] for p in box.copies if p.rsplit('/', 1)[0] == d})
                                      if d != '/opt/tak/snapshots' else [])
        ns['os'].path = types.SimpleNamespace(join=__import__('os').path.join, dirname=__import__('os').path.dirname,
                                              islink=lambda p: False, isfile=lambda p: p in box.copies)
        return ns


def plog_to(box):
    return lambda m: box.logs.append(m)


def test_off_means_nothing_read_nothing_written_no_restart():
    box = Box()
    ns = box.namespace()
    r = ns['_tak_sso_converge'](plog_to(box), trigger='boot')
    assert r['message'] == 'off' and not r['changed']
    assert box.reads == 0 and box.writes == [] and box.restarts == 0 and box.ak_calls == []


def test_button_writes_the_block_once_restarts_once_and_a_second_run_does_nothing():
    box = Box()
    ns = box.namespace()
    r = ns['_tak_sso_converge'](plog_to(box), trigger='button', turn_on=True)
    assert r['ok'] and r['changed'] and box.restarts == 1 and box.writes == ['/opt/tak/CoreConfig.xml']
    assert sso.parse_block(box.cc)['discovery']['clientId'] == 'cid' and box.settings['tak_sso']['enabled'] is True
    assert 'sec1' not in json.dumps(box.settings), 'the client secret must never be in settings.json'
    assert sso.remove_blocks(box.cc) == CC, 'only the block was added'
    r2 = ns['_tak_sso_converge'](plog_to(box), trigger='boot')
    assert r2['ok'] and not r2['changed'] and box.restarts == 1 and len(box.writes) == 1, 'console restart with no change: no TAK restart'


def test_secret_change_rewrites_once_and_a_key_change_restarts_without_a_rewrite():
    box = Box()
    ns = box.namespace()
    ns['_tak_sso_converge'](plog_to(box), turn_on=True)
    box.ak['client_secret'] = 'sec2'
    r = ns['_tak_sso_converge'](plog_to(box))
    assert r['changed'] and box.restarts == 2 and 'sec2' in box.cc and 'sec1' not in box.cc
    box.ak['fingerprint'] = 'fp2'
    r = ns['_tak_sso_converge'](plog_to(box))
    assert r['changed'] and box.restarts == 3 and len(box.writes) == 2, 'a new signing key needs a TAK restart and no rewrite'
    assert box.settings['tak_sso']['key_fp'] == 'fp2'


def test_a_writer_that_dropped_the_block_is_put_right_with_one_restart():
    box = Box()
    ns = box.namespace()
    ns['_tak_sso_converge'](plog_to(box), turn_on=True)
    box.cc = CC            # e.g. a regex writer rewrote <auth>
    r = ns['_tak_sso_converge'](plog_to(box), trigger='ldap-apply')
    assert r['changed'] and sso.has_oauth(box.cc) and box.restarts == 2


def test_operators_own_block_is_left_alone():
    own = sso.insert_block(CC, block(secret='their-own'))
    box = Box(cc=own)
    ns = box.namespace()
    r = ns['_tak_sso_converge'](plog_to(box), turn_on=True)
    assert not r['ok'] and box.writes == [] and box.restarts == 0 and box.ak_calls == []
    assert 'did not write' in ' '.join(box.logs)
    # and turning off never removes it
    r = ns['_tak_sso_turn_off'](plog_to(box))
    assert r['message'] == 'was off' and box.cc == own and box.restarts == 0


@pytest.mark.parametrize('kw', [{'cert_ok': False}, {'features': {'discovery': False, 'admin_group': False}}])
def test_no_real_certificate_or_old_schema_writes_nothing(kw):
    box = Box(**kw)
    ns = box.namespace()
    r = ns['_tak_sso_converge'](plog_to(box), turn_on=True)
    assert not r['ok'] and box.writes == [] and box.restarts == 0 and box.ak_calls == []


def test_authentik_trouble_leaves_coreconfig_untouched():
    box = Box()
    box.ak['raise'] = 'Authentik is down'
    ns = box.namespace()
    r = ns['_tak_sso_converge'](plog_to(box), turn_on=True)
    assert not r['ok'] and box.writes == [] and box.restarts == 0 and box.cc == CC


def test_a_bad_read_back_restores_the_file():
    box = Box()
    ns = box.namespace()
    real = ns['_write_priv']

    def bad_write(path, text, **kw):
        real(path, text.replace('default="ldap"', 'default="file"') if '<oauth' in text else text)
    ns['_write_priv'] = bad_write
    r = ns['_tak_sso_converge'](plog_to(box), turn_on=True)
    assert not r['ok'] and box.cc == CC and box.restarts == 0
    assert not box.settings.get('tak_sso', {}).get('enabled'), 'a first-time enable that was undone must not stay on'


def test_the_setting_is_saved_before_the_write_so_a_crash_never_leaves_an_operator_looking_block():
    box = Box()
    ns = box.namespace()
    real = ns['_write_priv']

    def crash(path, text, **kw):
        real(path, text)          # the block lands on disk ...
        raise RuntimeError('console killed right after the write')
    ns['_write_priv'] = crash
    r = ns['_tak_sso_converge'](plog_to(box), turn_on=True)
    assert not r['ok'] and sso.has_oauth(box.cc)
    assert box.settings['tak_sso']['enabled'] is True, 'ours, so Turn off can still remove it'
    ns['_write_priv'] = real
    assert ns['_tak_sso_turn_off'](plog_to(box))['ok'] and box.cc == CC


def test_turn_off_removes_block_scrubs_every_copy_restarts_once():
    mine = sso.insert_block(CC, block())
    box = Box(cc=mine, enabled=True, copies={
        '/opt/tak/CoreConfig.xml.infratak-prev': mine, '/opt/tak/CoreConfig.xml.pre-ldap.bak': CC,
        '/opt/tak/CoreConfig.xml.bak-le': mine})
    ns = box.namespace()
    r = ns['_tak_sso_turn_off'](plog_to(box))
    assert r['ok'] and r['changed'] and box.restarts == 1
    assert box.cc == CC and not any(sso.has_oauth(t) for t in box.copies.values()), 'no copy may keep the secret'
    assert box.settings['tak_sso']['enabled'] is False and box.settings['tak_sso']['key_fp'] == ''


def test_uninstalling_authentik_turns_it_off_and_a_box_that_never_used_it_is_untouched():
    mine = sso.insert_block(CC, block())
    box = Box(cc=mine, enabled=True)
    ns = box.namespace()
    r = ns['_tak_sso_authentik_removed'](plog_to(box))
    assert r['ok'] and box.cc == CC and box.restarts == 1
    fresh = Box()
    ns2 = fresh.namespace()
    assert ns2['_tak_sso_authentik_removed'](plog_to(fresh)) is None and fresh.writes == [] and fresh.restarts == 0


class FakeAk:
    """The slice of the Authentik API the converge uses."""

    def __init__(self, self_rename=True, provider=True):
        self.calls = []
        self.keypairs = [{'pk': 'shared-1', 'name': 'authentik Self-signed Certificate'}]
        self.providers = [{'pk': 7, 'name': 'TAK Server SSO'}] if provider else []
        self.apps = []
        self.settings = {'default_user_change_username': self_rename, 'default_user_change_email': self_rename}

    def __call__(self, ak_url, headers, method, path, body=None, timeout=20):
        self.calls.append((method, path, body))
        if path.startswith('flows/instances/?designation=authorization'):
            return {'results': [{'pk': 'f1', 'slug': 'default-provider-authorization-implicit-consent'}]}
        if path.startswith('flows/instances/?designation=invalidation'):
            return {'results': [{'pk': 'f2', 'slug': 'inv'}]}
        if path.startswith('propertymappings/provider/scope'):
            return {'results': [{'pk': 'm-' + s, 'scope_name': s} for s in ('openid', 'profile', 'email', 'offline_access')]}
        if path.startswith('crypto/certificatekeypairs/generate'):
            self.keypairs.append({'pk': 'own-1', 'name': body['common_name']})
            return {}
        if path.startswith('crypto/certificatekeypairs/?'):
            return {'results': list(self.keypairs)}
        if path.startswith('crypto/certificatekeypairs/') and path.endswith('view_certificate/'):
            return {'data': 'PEM-OF-' + path.split('/')[2]}
        if path.startswith('providers/oauth2/?'):
            return {'results': list(self.providers)}
        if method == 'POST' and path == 'providers/oauth2/':
            self.providers.append({'pk': 9, 'name': body['name']})
            return {'pk': 9}
        if method == 'PATCH' and path.startswith('providers/oauth2/'):
            return {}
        if method == 'GET' and path.startswith('providers/oauth2/'):
            return {'client_id': 'CID', 'client_secret': 'SEC'}
        if method == 'POST' and path == 'core/applications/':
            if self.apps:
                raise urllib.error.HTTPError('u', 400, 'exists', {}, None)
            self.apps.append(body)
            return {}
        if method == 'PATCH' and path.startswith('core/applications/'):
            return {}
        if method == 'GET' and path == 'admin/settings/':
            return dict(self.settings)
        if method == 'PATCH' and path == 'admin/settings/':
            self.settings.update(body)
            return {}
        raise AssertionError('unexpected Authentik call: %s %s' % (method, path))


def _ensure_ns(fake):
    box = Box()
    ns = box.namespace()
    ns['_tak_sso_api'] = fake
    src = _slice(SECTION_START, SECTION_END)
    # re-exec only the real _tak_sso_ensure_authentik against the fake API
    ns2 = dict(ns)
    exec(src, ns2)
    ns2['_tak_sso_api'] = fake
    return ns2


@pytest.mark.parametrize('existing_provider', [True, False])
def test_authentik_side_uses_its_own_key_one_redirect_and_turns_self_rename_off(existing_provider):
    fake = FakeAk(provider=existing_provider)
    ns = _ensure_ns(fake)
    out = ns['_tak_sso_ensure_authentik']({}, FEATURES_58, lambda m: None)
    assert out['client_id'] == 'CID' and out['client_secret'] == 'SEC' and out['keypair_pk'] == 'own-1'
    sent = [b for m, p, b in fake.calls if p.startswith('providers/oauth2/') and m in ('POST', 'PATCH')]
    assert sent and all(b['signing_key'] == 'own-1' for b in sent), 'never the shared self-signed pair'
    assert all(b['redirect_uris'] == [{'matching_mode': 'strict', 'url': 'https://%s/login/redirect' % TAK_HOST}] for b in sent)
    assert all('m-offline_access' not in b['property_mappings'] for b in sent)
    assert fake.settings == {'default_user_change_username': False, 'default_user_change_email': False}
    assert out['fingerprint'] == sso.key_fingerprint('PEM-OF-own-1')


def test_a_second_run_makes_no_second_key_pair_and_no_settings_patch():
    fake = FakeAk(provider=False)
    ns = _ensure_ns(fake)
    ns['_tak_sso_ensure_authentik']({}, FEATURES_58, lambda m: None)
    fake.calls.clear()
    ns['_tak_sso_ensure_authentik']({}, FEATURES_58, lambda m: None)
    assert not [c for c in fake.calls if 'generate' in c[1]]
    assert not [c for c in fake.calls if c[0] == 'PATCH' and c[1] == 'admin/settings/']


# ── the access converge: allowlist and the wrong binding ─────────────────────────────────────────

class FakeResp:
    def __init__(self, data):
        self.data = data

    def read(self):
        return json.dumps(self.data).encode()


class FakePolicyApi:
    def __init__(self, sso_bound=True):
        self.deleted, self.created = [], []
        self.apps = [
            {'pk': 'a-portal', 'slug': 'tak-portal', 'name': 'TAK Portal', 'provider': 1},
            {'pk': 'a-sso', 'slug': 'tak-server-sso', 'name': 'TAK Server SSO', 'provider': 6},
            {'pk': 'a-fed', 'slug': 'fedhub', 'name': 'Federation Hub', 'provider': 5},
            {'pk': 'a-new', 'slug': 'some-new-module', 'name': 'New', 'provider': 8},
        ]
        self.bindings = {'a-sso': [{'pk': 'b1', 'policy': 'P', 'policy_obj': {'name': 'Allow authentik Admins'}}] if sso_bound else [],
                         'a-fed': [], 'a-new': [], 'a-portal': []}

    def urlopen(self, req, timeout=None):
        url, method = req.full_url, req.get_method()
        path = url.split('/api/v3/')[1]
        if method == 'DELETE':
            self.deleted.append(path)
            pk = path.split('/')[2]
            for k in self.bindings:
                self.bindings[k] = [b for b in self.bindings[k] if b['pk'] != pk]
            return FakeResp({})
        if method == 'POST':
            body = json.loads(req.data)
            self.created.append(body)
            self.bindings[{a['pk']: a['pk'] for a in self.apps}[body['target']]].append(
                {'pk': 'new-%d' % len(self.created), 'policy': body['policy'], 'policy_obj': {'name': 'Allow authentik Admins'}})
            return FakeResp({})
        if path.startswith('core/groups/'):
            return FakeResp({'results': [{'name': 'authentik Admins', 'pk': 'g'}]})
        if path.startswith('policies/all/'):
            return FakeResp({'results': [{'name': 'Allow authentik Admins', 'pk': 'P'}]})
        if path.startswith('core/applications/'):
            return FakeResp({'results': self.apps})
        if path.startswith('providers/ldap/'):
            return FakeResp({'results': []})
        if path.startswith('policies/bindings/?target='):
            return FakeResp({'results': list(self.bindings.get(path.split('target=')[1].split('&')[0], []))})
        raise AssertionError('unexpected: %s %s' % (method, path))


def test_allowlist_adds_only_the_new_slug_and_takes_the_wrong_binding_off(monkeypatch):
    src = APP[APP.index('def _ensure_app_access_policies('):APP.index('def _ensure_app_access_policies(') + 40000]
    src = src[:src.index('\n\n\ndef ', 10)] if '\n\n\ndef ' in src[10:] else src
    api = FakePolicyApi()
    monkeypatch.setattr('urllib.request.urlopen', api.urlopen)
    ns = _ns(W1_MFA_POLICY_NAME='infratak-require-mfa', REMOTE_ASSIST_OIDC_SLUG='remote-assist-oidc',
             _atlas_access=types.SimpleNamespace(is_access_binding=lambda b: False),
             _uaslog_access=__import__('modules.uaslog_access', fromlist=['x']))
    exec(src, ns)
    logs = []
    assert ns['_ensure_app_access_policies']('http://ak', {}, logs.append) is True
    assert api.deleted == ['policies/bindings/b1/'], 'the wrong Allow authentik Admins binding came off the TAK sign-in app'
    targets = sorted(b['target'] for b in api.created)
    assert targets == ['a-fed', 'a-new'], 'default-deny still binds every OTHER unknown app, and never the TAK sign-in app'
    assert api.bindings['a-sso'] == []
    # a second run changes nothing more
    api.deleted.clear(); api.created.clear()
    assert ns['_ensure_app_access_policies']('http://ak', {}, logs.append) is True
    assert api.deleted == [] and api.created == []


def test_allowlist_is_not_a_wildcard():
    m = APP.index("user_visible_slugs = ['tak-portal', 'stream', 'mediamtx', 'ldap', 'tak-server-sso']")
    assert sso.SLUG == 'tak-server-sso' and "app_slug == 'tak-server-sso'" in APP
    assert m > 0
    assert "'*'" not in APP[m:m + 400] and 'all apps' not in APP[m:m + 200].lower()


# ── wiring guards ────────────────────────────────────────────────────────────────────────────────

def test_wiring_boot_uninstall_ldap_writer_and_routes_exist():
    assert '_tak_sso_boot_converge()' in APP
    assert '_tak_sso_authentik_removed(' in _slice('def authentik_uninstall(', "@app.route('/api/authentik/reputation/status')")
    ldap = APP[APP.index('def _apply_ldap_to_coreconfig('):]
    assert '_tak_sso_reassert_async(' in ldap[:ldap.index('\ndef ', 10)]
    for route in ('/api/takserver/sso/status', '/api/takserver/sso/enable', '/api/takserver/sso/disable'):
        i = APP.index("@app.route('%s'" % route)
        assert '@login_required' in APP[i:i + 200], route + ' must need a login'
    html = (REPO / 'templates' / 'takserver.html').read_text(encoding='utf-8')
    assert 'id="sso-card"' in html and '/api/takserver/sso/' in html


def test_the_converge_is_the_only_writer_of_oauth_and_never_logs_the_secret():
    sect = _slice(SECTION_START, SECTION_END)
    assert APP.count('_sso.build_block(') == 1 and APP.count('_sso.insert_block(') == 1
    assert sect.count('_sso.build_block(') == 1
    for line in sect.splitlines():
        if 'plog(' in line or 'print(' in line:
            assert 'client_secret' not in line and "['secret']" not in line, line


def test_docker_and_native_restart_go_through_the_one_helper():
    sect = _slice(SECTION_START, SECTION_END)
    assert sect.count('_tak_restart_and_wait(') == 2 and 'systemctl' not in sect and 'docker restart' not in sect


def _boot_ns(results, enabled=True):
    box = Box(enabled=enabled)
    ns = box.namespace()
    calls, sleeps = [], []
    seq = iter(results)

    class _T:
        def __init__(self, target=None, **kw):
            self.target = target

        def start(self):
            self.target()      # run the thread body inline
    ns['threading'] = types.SimpleNamespace(Thread=_T, Lock=__import__('threading').Lock)
    ns['time'] = types.SimpleNamespace(sleep=lambda s: sleeps.append(s), time=__import__('time').time)
    ns['_tak_sso_converge'] = lambda say, trigger='boot', turn_on=False: calls.append(trigger) or next(seq)
    return ns, calls, sleeps


def test_boot_converge_asks_again_while_authentik_is_late_then_stops():
    ns, calls, sleeps = _boot_ns([{'ok': False, 'message': 'Authentik: down'}, {'ok': False, 'message': 'Authentik: down'}, {'ok': True, 'message': 'on'}])
    ns['_tak_sso_boot_converge']()
    assert calls == ['boot'] * 3 and sleeps[0] == 90 and sleeps[1:] == [120, 120]


def test_boot_converge_does_not_loop_on_a_problem_retrying_cannot_fix():
    ns, calls, _ = _boot_ns([{'ok': False, 'message': 'The Authentik address does not have a certificate that browsers trust'}])
    ns['_tak_sso_boot_converge']()
    assert calls == ['boot'], 'only an Authentik that is not ready is retried'


def test_boot_converge_is_silent_when_the_button_is_off():
    ns, calls, sleeps = _boot_ns([], enabled=False)
    ns['_tak_sso_boot_converge']()
    assert calls == [] and sleeps == []


# ── review findings (independent read of the diff, Nov 30) ───────────────────────────────────────

def test_schema_gate_needs_every_attribute_we_write_and_follows_a_named_type():
    assert sso.schema_features(XSD_NO_REGEX_ATTR)['discovery'] is False, 'a schema without groupNameExtractorRegex would stop TAK at start'
    assert sso.schema_features(XSD_NAMED_TYPE) == {'discovery': True, 'admin_group': True}


def test_removing_the_block_keeps_a_comment_on_the_same_line_and_other_text():
    mine = block()
    one_line = CC.replace('<File location="UserAuthenticationFile.xml"/>', '<File location="UserAuthenticationFile.xml"/>\n        <!-- keep me -->' + mine.replace('\n            ', '').replace('\n        ', '') + '<!-- and me -->')
    assert sso.has_oauth(one_line)
    out = sso.remove_blocks(one_line)
    assert '<!-- keep me -->' in out and '<!-- and me -->' in out and '<oauth' not in out
    # a block alone on its line takes its line with it (so insert and remove round-trip)
    assert sso.remove_blocks(sso.insert_block(CC, mine)) == CC


def test_a_greater_than_sign_inside_an_attribute_value_does_not_hide_a_block():
    tricky = CC.replace('</auth>', '<oauth secret="a>b" x=\'c>d\'/>\n    </auth>')
    assert sso.has_oauth(tricky)
    assert sso.insert_block(tricky, block()).count('<oauth') == 1, 'the operator block is replaced, never doubled'
    open_form = CC.replace('</auth>', '<oauth secret="a>b"><authServer n="1"/></oauth>\n    </auth>')
    assert len(sso.find_blocks(open_form)) == 1 and sso.remove_blocks(open_form) == CC


def test_crlf_files_keep_their_line_endings_around_the_block():
    crlf = CC.replace('\n', '\r\n')
    out = sso.insert_block(crlf, block())
    assert sso.has_oauth(out) and sso.remove_blocks(out).replace('\r\n', '\n') == CC


def test_a_failed_restart_is_owed_and_done_at_the_next_converge():
    box = Box()
    ns = box.namespace()
    box.restart_ok = False
    r = ns['_tak_sso_converge'](plog_to(box), turn_on=True)
    assert not r['ok'] and box.restarts == 1 and box.settings['tak_sso']['restart_pending'] is True
    box.restart_ok = True
    r = ns['_tak_sso_converge'](plog_to(box), trigger='boot')
    assert r['ok'] and box.restarts == 2 and len(box.writes) == 1, 'restart again, no second write'
    assert box.settings['tak_sso']['restart_pending'] is False
    r = ns['_tak_sso_converge'](plog_to(box), trigger='boot')
    assert not r['changed'] and box.restarts == 2


def test_a_file_that_cannot_take_the_block_changes_nothing_and_leaves_no_setting_behind():
    box = Box(cc='<Configuration><network/><auth default="ldap"/></Configuration>')
    ns = box.namespace()
    r = ns['_tak_sso_converge'](plog_to(box), turn_on=True)
    assert not r['ok'] and box.writes == [] and box.restarts == 0
    assert not box.settings.get('tak_sso', {}).get('enabled'), 'no drift state: the button is still on offer'


def test_the_file_is_read_again_after_the_authentik_calls():
    box = Box()
    ns = box.namespace()
    other_writer = sso.insert_block(CC, block(secret='x')).replace('<network ', '<network note="changed by another writer" ')
    first = {'n': 0}
    real_read = ns['_read_coreconfig']

    def read(path=None):
        first['n'] += 1
        return real_read(path)
    ns['_read_coreconfig'] = read
    ens = ns['_tak_sso_ensure_authentik']

    def ens_and_other_writer(settings, features, plog):
        box.cc = CC.replace('<network ', '<network note="changed by another writer" ')   # another writer ran meanwhile
        return ens(settings, features, plog)
    ns['_tak_sso_ensure_authentik'] = ens_and_other_writer
    r = ns['_tak_sso_converge'](plog_to(box), turn_on=True)
    assert r['ok'] and 'changed by another writer' in box.cc and sso.has_oauth(box.cc), 'the other writer\'s change must survive'


def test_turn_off_still_cleans_authentik_when_tak_does_not_come_back():
    mine = sso.insert_block(CC, block())
    box = Box(cc=mine, enabled=True)
    ns = box.namespace()
    box.restart_ok = False
    deleted = []
    ns['_tak_sso_ak'] = lambda s: ('http://ak', {})
    ns['_tak_sso_api'] = lambda u, h, m, p, b=None, timeout=20: (deleted.append((m, p)) or ({'results': [{'name': 'TAK Server SSO', 'pk': 3}]} if m == 'GET' else {}))
    r = ns['_tak_sso_turn_off'](plog_to(box))
    assert not r['ok'] and r['changed'] and box.cc == CC
    assert ('DELETE', 'core/applications/tak-server-sso/') in deleted and ('DELETE', 'providers/oauth2/3/') in deleted
    assert box.settings['tak_sso']['enabled'] is False


def test_two_quick_clicks_start_one_job():
    box = Box()
    ns = box.namespace()
    started = []
    ns['threading'] = types.SimpleNamespace(Thread=lambda target=None, **kw: types.SimpleNamespace(start=lambda: started.append(target)),
                                            Lock=__import__('threading').Lock)
    ns['_tak_sso_job_lock'] = __import__('threading').Lock()
    assert ns['_tak_sso_run_job']('enable') is True
    assert ns['_tak_sso_run_job']('enable') is False and len(started) == 1
    assert ns['_tak_sso_job']['running'] is True


def test_uninstall_waits_for_a_busy_lock_but_a_click_does_not():
    src = _slice('def _tak_sso_turn_off(', 'def _tak_sso_authentik_removed(')
    assert 'acquire(timeout=lock_wait)' in src and 'acquire(blocking=False)' in src
    assert "lock_wait=300" in _slice('def _tak_sso_authentik_removed(', 'def _tak_sso_boot_converge(')


def test_the_sign_in_link_check_waits_for_a_slow_tak_start_and_stops_on_a_real_refusal():
    box = Box()
    ns = box.namespace()
    chk = ns['_tak_sso_check_link_real'] if '_tak_sso_check_link_real' in ns else None
    src = _slice('def _tak_sso_check_link(', 'def _tak_sso_scrub_copies(')
    ns2 = _ns()
    exec(src, ns2)
    check = ns2['_tak_sso_check_link']
    logs, sleeps = [], []
    # Docker TAK: no answer for a while (ports open, Java not up), then the redirect
    answers = iter(['000 '] * 6 + ['302 https://' + AK_HOST + '/application/o/authorize/'])
    assert check(logs.append, AK_HOST, run=lambda: next(answers), sleep=sleeps.append) is True
    assert len(sleeps) == 6 and 'after 60 s' in logs[-1]
    # TAK refusing the address: 500 three times in a row ends the wait at once
    logs.clear(); sleeps.clear()
    assert check(logs.append, AK_HOST, run=lambda: '500 ', sleep=sleeps.append) is False
    assert len(sleeps) == 2 and 'HTTP 500' in logs[-1]
    # never up: gives up after wait_s
    sleeps.clear()
    assert check(lambda m: None, AK_HOST, wait_s=30, run=lambda: '000 ', sleep=sleeps.append) is False and len(sleeps) == 3
    # a redirect that does not go to Authentik is not a pass
    assert check(lambda m: None, AK_HOST, run=lambda: '302 https://elsewhere.example.org/', sleep=sleeps.append) is False


def test_no_exception_text_reaches_an_answer_and_the_tls_check_has_a_floor():
    """CodeQL (PR 859): exception text put in a JSON answer or the job log the page shows is a stack-trace exposure.
    The converge code describes an exception with fixed words (_tak_sso_why) and keeps the detail in the journal."""
    sect = _slice(SECTION_START, SECTION_END)
    why = sect[sect.index('def _tak_sso_why('):sect.index('def _tak_sso_setting(')]
    rest = sect.replace(why, '')
    for line in rest.splitlines():
        assert 'str(e)' not in line and 'str(_e)' not in line and 'e.read(' not in line, line
    assert 'ssl.TLSVersion.TLSv1_2' in rest
    assert "str(_sso_e)" not in APP and "str(_sso_res" not in APP


def test_the_file_and_its_copies_are_kept_at_640_while_the_block_is_on():
    """TAK 5.7's package ships CoreConfig.xml at 674 (seen on a 5.7 box): with the sign-in secret in it that is world readable."""
    box = Box()
    ns = box.namespace()
    ns['_tak_sso_converge'](plog_to(box), turn_on=True)
    assert len(box.private_calls) >= 2, 'after the write and after the restart'
    n = len(box.private_calls)
    ns['_tak_sso_converge'](plog_to(box), trigger='boot')
    assert len(box.private_calls) == n + 1, 'also on the no-change path'
    # the helper itself, against a real file
    import os as _os, stat as _st, tempfile
    d = tempfile.mkdtemp()
    live = _os.path.join(d, 'CoreConfig.xml')
    open(live, 'w').write(CC)
    _os.chmod(live, 0o674)
    src = _slice('def _tak_sso_keep_private(', "def _tak_sso_converge(")
    ran = []
    ns2 = _ns(CORECONFIG_PATH=live, _stat=_st, _sudo_wrap=lambda c: c,
              _tighten_coreconfig_copies=lambda log: ran.append('copies'),
              _tak_sso_why=lambda e: 'x')
    ns2['subprocess'] = types.SimpleNamespace(run=lambda cmd, **k: (_os.chmod(cmd[-1], 0o640), types.SimpleNamespace(returncode=0))[1])
    exec(src, ns2)
    ns2['_tak_sso_keep_private'](lambda m: None)
    assert _st.S_IMODE(_os.stat(live).st_mode) == 0o640 and ran == ['copies']
