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
"""One Authentik sign-in for the TAK Server admin page and WebTAK (ops #1550; plan in ops #1506).

TAK Server (5.7 and 5.8) can sign a person in through an OpenID Connect provider. infra-TAK points it at
Authentik with ONE `<oauth>` block inside `<auth>` in CoreConfig.xml, written only after an operator
presses the button on the TAK Server page. This file holds the parts that need no box: what the block
looks like, how it is put into (and taken out of) the file text, which TAK Server versions may have it,
which Authentik group names mean what, and what the page may say. app.py does the Authentik calls, the
file write and the TAK Server restart.

No import of app.py and no network: every function takes text or plain values.

Facts this file relies on (✅ = seen on a box, ops #1506 and #1550; 📖 = TAK Server 5.7 and 5.8 CoreConfig.xsd):
  * 📖 `<oauth>` is the LAST child of `<auth>` (order: ldap, File, oauth); `openIdDiscoveryConfiguration` is
    in the 5.7 and 5.8 schema; `adminGroup` inside `<oauth>` is in the 5.8 schema only.
  * ✅ TAK checks the token's signature only. It accepts a token made for ANOTHER Authentik app when that
    app signs with the same key pair (200), and refuses a token signed by another key pair (401) and an
    expired token (302). So the TAK provider needs its OWN key pair, never the one other apps use.
  * ✅ TAK refuses a discovery address whose certificate it cannot trust (HTTP 500 on /login/auth); it
    accepts plain http. So only the public https name is ever written, and only when it has a real certificate.
  * ✅ With groupprefix="tak_" and groupNameExtractorRegex="^tak_(.*)$" a user in `tak_ROLE_ADMIN` gets
    ROLE_ADMIN, and a user in `x,tak_ROLE_ADMIN`, `Xtak_ROLE_ADMIN` or `tak_ROLE_ADMIN,x` does not.
"""

import re
import xml.etree.ElementTree as ET
from xml.sax.saxutils import quoteattr

SLUG = 'tak-server-sso'                 # the Authentik application (hidden from the launcher)
PROVIDER_NAME = 'TAK Server SSO'
KEYPAIR_NAME = 'infra-TAK TAK Server SSO signing key'    # its own pair: shared with no other app
OAUTH_NAME = 'Authentik'                # <openIdDiscoveryConfiguration name>: the link is /login/auth?server=Authentik
GROUP_PREFIX = 'tak_'
GROUP_REGEX = '^tak_(.*)$'              # anchored: a group name only counts when it STARTS with tak_
ADMIN_GROUP = 'ROLE_ADMIN'
USERNAME_CLAIM = 'preferred_username'   # = the LDAP cn = the Authentik username (email can be empty)
GRANT_TYPES = ['authorization_code', 'refresh_token']    # an empty list kills every login on Authentik 2024+
SCOPES = ('openid', 'profile', 'email')
SETTING = 'tak_sso'                     # key in the console's settings.json (never holds the client secret)

# Plain-words reasons the button is not offered (shown on the TAK Server page).
REASONS = {
    'no-takserver': 'TAK Server is not installed on this box.',
    'no-authentik': 'Authentik is not installed. Install it first; then this button appears.',
    'no-ldap': 'TAK Server is not connected to Authentik LDAP yet. Press "Connect TAK Server to LDAP" first.',
    'no-domain': 'This box has no domain name. Single sign-on needs a public name with a real certificate for Authentik.',
    'no-cert': ('The Authentik address does not have a certificate that browsers and TAK Server trust '
                '(for example a self-signed one). TAK Server refuses it, so sign-in would fail. '
                'Give Authentik a real certificate first.'),
    'no-schema': 'This TAK Server version does not support single sign-on (OpenID Connect).',
    'no-admin-group': ('The TAK admin group (tak_ROLE_ADMIN) is missing in Authentik. '
                       'Press "Resync LDAP to TAK Server" first.'),
    'operator-oauth': ('TAK Server already has an OAuth sign-in block that infra-TAK did not write. '
                       'infra-TAK leaves it alone and writes nothing.'),
    'two-server': 'TAK Server runs on another host here. Single sign-on is not offered for that layout yet.',
    'odd-port': 'Caddy on this box does not use the standard HTTPS port (443). Single sign-on is not offered for that setup yet.',
    'unreadable': 'infra-TAK could not read the TAK Server configuration file.',
}


class SsoConfigError(Exception):
    """The CoreConfig text cannot take the block (no <auth>, it would not parse, two blocks, ...)."""


# --------------------------------------------------------------------------------------------------
# TAK Server version gate
# --------------------------------------------------------------------------------------------------

_NEEDED_OAUTH_ATTRS = ('usernameClaim', 'groupprefix', 'groupNameExtractorRegex', 'useTakServerLoginPage')


def schema_features(xsd_text):
    """What this TAK Server's CoreConfig.xsd allows: {'discovery': bool, 'admin_group': bool}.

    Reads the top-level `oauth` element of the schema only (the `ldap` element also has an `adminGroup`
    attribute, which says nothing about `<oauth>`). 'discovery' is True only when the element has
    `openIdDiscoveryConfiguration` AND every attribute we write on `<oauth>` (a schema without one of them
    would stop TAK Server at start). Anything unreadable gives both False: write nothing."""
    out = {'discovery': False, 'admin_group': False}
    try:
        root = ET.fromstring(xsd_text)
    except (ET.ParseError, TypeError, ValueError):
        return out
    local = lambda el: el.tag.rsplit('}', 1)[-1]
    types = {el.get('name'): el for el in root if local(el) == 'complexType'}
    for el in root:
        if local(el) != 'element' or el.get('name') != 'oauth':
            continue
        scope = [el]
        if el.get('type') and el.get('type').rsplit(':', 1)[-1] in types:
            scope.append(types[el.get('type').rsplit(':', 1)[-1]])
        has_disc, attrs = False, set()
        for top in scope:
            for sub in top.iter():
                if local(sub) == 'element' and sub.get('name') == 'openIdDiscoveryConfiguration':
                    has_disc = True
                if local(sub) == 'attribute' and sub.get('name'):
                    attrs.add(sub.get('name'))
        out['discovery'] = has_disc and all(a in attrs for a in _NEEDED_OAUTH_ATTRS)
        out['admin_group'] = 'adminGroup' in attrs
        break
    return out


# --------------------------------------------------------------------------------------------------
# Names and the block
# --------------------------------------------------------------------------------------------------

_HOST_RE = re.compile(r'^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$')
_IPV4_RE = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')


def is_public_host(name):
    """True for a DNS name (lowercase letters, digits, dots, hyphens; at least one dot) that is not an IP address.

    This is also what keeps a quote, a bracket or a slash out of the XML: no other name is ever written."""
    n = (name or '').strip().lower()
    return bool(_HOST_RE.match(n)) and not _IPV4_RE.match(n)


def redirect_uri(tak_host):
    return 'https://%s/login/redirect' % tak_host.strip().lower()


def discovery_uri(authentik_host, slug=SLUG):
    return 'https://%s/application/o/%s/.well-known/openid-configuration' % (authentik_host.strip().lower(), slug)


def desired_attrs(features, tak_host, authentik_host, client_id, client_secret):
    """The two attribute dicts of the block: ({oauth attrs}, {discovery attrs}). Order is the write order."""
    oauth = {
        'useTakServerLoginPage': 'true',
        'usernameClaim': USERNAME_CLAIM,
        'groupprefix': GROUP_PREFIX,
        'groupNameExtractorRegex': GROUP_REGEX,
    }
    if features.get('admin_group'):
        oauth['adminGroup'] = ADMIN_GROUP
    disc = {
        'name': OAUTH_NAME,
        'clientId': client_id,
        'secret': client_secret,
        'redirectUri': redirect_uri(tak_host),
        'configurationUri': discovery_uri(authentik_host),
    }
    return oauth, disc


def build_block(features, tak_host, authentik_host, client_id, client_secret):
    """The `<oauth>` element as text. Every value goes through quoteattr; names must pass is_public_host."""
    if not (features.get('discovery') and is_public_host(tak_host) and is_public_host(authentik_host)):
        raise SsoConfigError('block not allowed: schema or host name check failed')
    if not client_id or not client_secret:
        raise SsoConfigError('block not allowed: client id or secret missing')
    oauth, disc = desired_attrs(features, tak_host, authentik_host, client_id, client_secret)
    oa = ' '.join('%s=%s' % (k, quoteattr(v)) for k, v in oauth.items())
    da = ' '.join('%s=%s' % (k, quoteattr(v)) for k, v in disc.items())
    return '<oauth %s>\n            <openIdDiscoveryConfiguration %s/>\n        </oauth>' % (oa, da)


# --------------------------------------------------------------------------------------------------
# Finding, inserting and removing the block in CoreConfig.xml text (byte-for-byte elsewhere)
# --------------------------------------------------------------------------------------------------

_COMMENT_RE = re.compile(r'<!--.*?-->', re.S)
# <oauth ...>...</oauth> or <oauth .../>, with or without a namespace prefix (TAK 5.7 can write ns0:).
# The tag head walks quoted values whole, so a ">" inside an attribute value does not end it early.
_OAUTH_RE = re.compile(r'<(?P<p>[A-Za-z][\w-]*:)?oauth(?=[\s/>])(?:"[^"]*"|\'[^\']*\'|[^>"\'])*?(?:/>|>.*?</(?P=p)?oauth\s*>)', re.S)
_AUTH_CLOSE_RE = re.compile(r'</(?:[A-Za-z][\w-]*:)?auth\s*>')


def _mask_comments(text):
    """Same length, comments blanked: a block inside a comment is not a block."""
    return _COMMENT_RE.sub(lambda m: ' ' * len(m.group(0)), text)


def _widen(text, s, e):
    """Take the element's own line with it, but only when the line holds nothing else.

    A comment or other text on the same line stays where it is."""
    ls = text.rfind('\n', 0, s) + 1
    if not text[ls:s].strip():
        le = text.find('\n', e)
        le = len(text) if le < 0 else le
        if not text[e:le].strip():
            return ls, min(le + 1, len(text))
    return s, e


def find_blocks(cc_text):
    """[(start, end)] of every real `<oauth>` element in the text (widened to its own line when it has one)."""
    masked = _mask_comments(cc_text)
    return [_widen(cc_text, m.start(), m.end()) for m in _OAUTH_RE.finditer(masked)]


def has_oauth(cc_text):
    return bool(find_blocks(cc_text))


def remove_blocks(cc_text):
    """The text without any `<oauth>` element. Nothing else changes."""
    out, last = [], 0
    for s, e in find_blocks(cc_text):
        out.append(cc_text[last:s])
        last = e
    out.append(cc_text[last:])
    return ''.join(out)


def _parse_ok(text):
    try:
        ET.fromstring(text)
        return True
    except ET.ParseError:
        return False


def insert_block(cc_text, block):
    """CoreConfig text with `block` as the last child of `<auth>`, replacing any block already there.

    Raises SsoConfigError when there is no `<auth>...</auth>`, or when the result would not parse or would
    not hold exactly one `<oauth>`. The text outside the block is not touched."""
    base = remove_blocks(cc_text)
    masked = _mask_comments(base)
    closes = list(_AUTH_CLOSE_RE.finditer(masked))
    if len(closes) != 1:
        raise SsoConfigError('CoreConfig.xml has %d <auth> blocks with a body; expected exactly one' % len(closes))
    m = closes[0]
    line_start = base.rfind('\n', 0, m.start()) + 1
    lead = base[line_start:m.start()]
    if lead.strip():
        # </auth> shares its line with other text: put the block on its own line just before it
        new = base[:m.start()] + '\n        ' + block + '\n' + base[m.start():]
    else:
        # </auth> is alone on its line: the block goes on the line above it, one level deeper
        new = base[:line_start] + lead + '    ' + block + '\n' + base[line_start:]
    if not _parse_ok(new) or len(find_blocks(new)) != 1:
        raise SsoConfigError('the result would not be valid CoreConfig.xml with exactly one <oauth>')
    return new


def parse_block(cc_text):
    """{'oauth': {...}, 'discovery': {...}} for the one `<oauth>` in the text, or None. Raises on two."""
    blocks = find_blocks(cc_text)
    if not blocks:
        return None
    if len(blocks) > 1:
        raise SsoConfigError('CoreConfig.xml holds %d <oauth> blocks' % len(blocks))
    s, e = blocks[0]
    try:
        el = ET.fromstring(re.sub(r'<(/?)[A-Za-z][\w-]*:', r'<\1', cc_text[s:e].strip()))
    except ET.ParseError:
        return {'oauth': {}, 'discovery': {}, 'unreadable': True}
    disc = {}
    for ch in el:
        if ch.tag.rsplit('}', 1)[-1] == 'openIdDiscoveryConfiguration':
            disc = dict(ch.attrib)
            break
    return {'oauth': dict(el.attrib), 'discovery': disc}


def block_matches(cc_text, features, tak_host, authentik_host, client_id, client_secret):
    """True when the file already holds exactly the block we would write (so there is nothing to do)."""
    try:
        cur = parse_block(cc_text)
    except SsoConfigError:
        return False
    if not cur or cur.get('unreadable'):
        return False
    oauth, disc = desired_attrs(features, tak_host, authentik_host, client_id, client_secret)
    return cur['oauth'] == oauth and cur['discovery'] == disc


def text_fallback_allowed(cc_text):
    """False when a regex rewrite of `<auth>` would throw an `<oauth>` away: the writer must refuse and log."""
    return not has_oauth(cc_text)


def auth_stays_ldap(cc_text):
    """True when `<auth default="ldap">` is as before and nothing turned on x509tokenAuth (never wanted here)."""
    masked = _mask_comments(cc_text)
    m = re.search(r'<(?:[A-Za-z][\w-]*:)?auth\b([^>]*)>', masked)
    if not m:
        return False
    attrs = m.group(1)
    if re.search(r'\bx509tokenAuth\s*=\s*["\']true["\']', attrs, re.I):
        return False
    return bool(re.search(r'\bdefault\s*=\s*["\']ldap["\']', attrs))


# --------------------------------------------------------------------------------------------------
# Which Authentik group names mean what (a model of TAK's rule, for the tests; the box test is the proof)
# --------------------------------------------------------------------------------------------------

def tak_group_from_claim(name):
    """The TAK group a `groups` claim entry becomes, or None when TAK ignores it.

    groupprefix limits it to names that start with tak_; the anchored regex then keeps the rest of the name
    whole. `x,tak_ROLE_ADMIN` and `Xtak_ROLE_ADMIN` do not start with tak_, so they never become ROLE_ADMIN."""
    if not isinstance(name, str) or not name.startswith(GROUP_PREFIX):
        return None
    m = re.search(GROUP_REGEX, name)
    return m.group(1) if m else None


def is_admin_from_claims(groups):
    return any(tak_group_from_claim(g) == ADMIN_GROUP for g in groups or [])


# --------------------------------------------------------------------------------------------------
# Authentik payloads
# --------------------------------------------------------------------------------------------------

def provider_payload(tak_host, flow_pk, inv_flow_pk, keypair_pk, scope_pks):
    """The OAuth2 provider, always written whole (fleet-uniform: the target, never max(cur, target)).

    One exact redirect address; confidential client; its own signing key pair; no `offline_access`."""
    return {
        'name': PROVIDER_NAME,
        'authorization_flow': flow_pk,
        'invalidation_flow': inv_flow_pk,
        'client_type': 'confidential',
        'redirect_uris': [{'matching_mode': 'strict', 'url': redirect_uri(tak_host)}],
        'signing_key': keypair_pk,
        'property_mappings': list(scope_pks),
        'sub_mode': 'user_username',
        'issuer_mode': 'per_provider',
        'include_claims_in_id_token': True,
        'grant_types': list(GRANT_TYPES),
    }


def app_payload(provider_pk):
    return {'name': PROVIDER_NAME, 'slug': SLUG, 'provider': provider_pk, 'meta_launch_url': 'blank://blank'}


def self_service_off(settings_obj):
    """The Authentik admin-settings PATCH that turns self-rename off, or {} when both are already off.

    A user who can change their own username or email in Authentik could become another TAK user, because
    TAK keys on `preferred_username`."""
    patch = {}
    for key in ('default_user_change_username', 'default_user_change_email'):
        if (settings_obj or {}).get(key) is not False:
            patch[key] = False
    return patch


def key_fingerprint(cert_pem):
    import hashlib
    return hashlib.sha256((cert_pem or '').strip().encode()).hexdigest()


# --------------------------------------------------------------------------------------------------
# What the page shows
# --------------------------------------------------------------------------------------------------

def page_state(tak_installed, authentik_installed, ldap_connected, two_server, has_domain, cert_ok, features,
               cc_text, enabled, admin_group_present=True, standard_port=True):
    """{'state', 'reason', 'reason_text', 'admin_note'} for the TAK Server page and the status route.

    state: 'unavailable' (no button; reason says why), 'off' (button: turn on), 'on' (button: turn off),
    'operator' (the operator's own block; nothing is written), 'drift' (on, but the file no longer holds our block).
    Ownership comes from `enabled` (our saved setting), never from the value in the file."""
    def out(state, reason='', admin_note=''):
        return {'state': state, 'reason': reason, 'reason_text': REASONS.get(reason, ''), 'admin_note': admin_note}

    present = bool(cc_text) and has_oauth(cc_text)
    admin_note = ''
    if features.get('discovery') and not features.get('admin_group'):
        admin_note = ('This TAK Server version (5.7) signs regular users in with Authentik. Admins keep the '
                      'certificate or password login here; admin sign-in works on TAK Server 5.8.')
    if enabled:
        return out('on' if present else 'drift', '', admin_note)
    if not tak_installed:
        return out('unavailable', 'no-takserver')
    if present:
        return out('operator', 'operator-oauth')
    if two_server:
        return out('unavailable', 'two-server')
    if not authentik_installed:
        return out('unavailable', 'no-authentik')
    if not ldap_connected:
        return out('unavailable', 'no-ldap')
    if not has_domain:
        return out('unavailable', 'no-domain')
    if not standard_port:
        return out('unavailable', 'odd-port')
    if not features.get('discovery'):
        return out('unavailable', 'no-schema')
    if not cert_ok:
        return out('unavailable', 'no-cert')
    if not admin_group_present:
        return out('unavailable', 'no-admin-group')
    return out('off', '', admin_note)


# ==================================================================================================
# CloudTAK sign-in with the same Authentik (ops #1550, part 2; opt-in, off by default)
# ==================================================================================================
#
# CloudTAK 14.20 and newer has OpenID Connect built in. It reads `CLOUDTAK_Config_oidc_*` from its api
# container's environment (upstream turns each `CLOUDTAK_Config_a_b` into the setting `a::b` and writes it to
# its database at every start; removing a variable later does NOT take the setting back out of the database).
# The sign-in sends the user's token to the TAK Server `<oauth>` trust above and asks TAK for a client
# certificate, so the CloudTAK provider signs with the SAME key pair as the TAK provider (✅ spike, Dec 23).
#
# Facts (✅ = seen on a box, Dec 23 spike on CloudTAK 14.20.3; re-checked on 14.21.10 before this ships):
#   * a TAK Portal user has no email, and CloudTAK refuses a sign-in without one;
#   * Authentik's built-in `email` scope says `email_verified: false`, and CloudTAK refuses that;
#   * CloudTAK names the TAK certificate by the email, and TAK refuses a certificate whose name is not the
#     sign-in name. So the CloudTAK provider (only that one) gets its own `email` scope that returns the user
#     name as the email, verified. Every other Authentik app keeps the normal `email` scope;
#   * the redirect address is https://<CloudTAK name>/api/login/oidc/callback; Caddy needs no new rule.

CT_SLUG = 'cloudtak-sso'                  # the Authentik application (hidden from the launcher)
CT_PROVIDER_NAME = 'CloudTAK SSO'
CT_MAPPING_NAME = 'infra-TAK CloudTAK SSO email'
CT_SETTING = 'tak_sso_cloudtak'           # key in settings.json (never holds the client secret)
CT_MIN_VERSION = (14, 20, 0)              # the first CloudTAK with built-in OpenID Connect
CT_ENV_FILE = 'cloudtak-oidc.env'         # in the CloudTAK folder, mode 600: the only place the secret is written
CT_BUTTON_NAME = 'Authentik'              # the text on CloudTAK's sign-in button
CT_SCOPES = ('openid', 'profile')         # the `email` scope is replaced by CT_EMAIL_EXPRESSION
CT_EMAIL_EXPRESSION = 'return {"email": request.user.username, "email_verified": True}'
CT_ENV_PREFIX = 'CLOUDTAK_Config_oidc_'
CT_ENV_KEYS = ('enabled', 'discovery', 'client', 'secret', 'name')

CT_REASONS = {
    'ct-no-cloudtak': 'CloudTAK is not installed on this box.',
    'ct-remote': 'CloudTAK runs on another host here. Authentik sign-in for CloudTAK is not offered for that layout yet.',
    'ct-two-server': ('TAK Server runs on another host here. Authentik sign-in for CloudTAK is not offered '
                      'for that layout yet.'),
    'ct-no-tak-sso': ('Turn on the TAK Server sign-in above first. CloudTAK uses the same sign-in to get its '
                      'TAK Server certificate.'),
    'ct-unknown-version': 'infra-TAK could not read the CloudTAK version.',
    'ct-old': ('This CloudTAK is older than 14.20 and has no Authentik sign-in. '
               'Update CloudTAK first; then this button appears.'),
    'ct-operator': ('CloudTAK already has an OpenID sign-in that infra-TAK did not write. '
                    'infra-TAK leaves it alone and writes nothing.'),
    'ct-api-lost': ('The running CloudTAK api does not have the Authentik sign-in settings. '
                    'A CloudTAK plugin job can cause this. '
                    'Restart the infra-TAK console to put them back.'),
    'ct-no-domain': 'CloudTAK has no domain name here. Authentik sign-in needs a public name with a real certificate.',
    'ct-no-cert': ('The CloudTAK address does not have a certificate that browsers trust (for example a '
                   'self-signed one). Give it a real certificate first.'),
    'ct-odd-port': ('Caddy on this box does not use the standard HTTPS port (443). Authentik sign-in for '
                    'CloudTAK is not offered for that setup yet.'),
}


def cloudtak_redirect_uri(map_host):
    return 'https://%s/api/login/oidc/callback' % map_host.strip().lower()


def cloudtak_mapping_payload():
    """The scope mapping that replaces the built-in `email` scope on the CloudTAK provider only."""
    return {'name': CT_MAPPING_NAME, 'scope_name': 'email', 'expression': CT_EMAIL_EXPRESSION}


def cloudtak_provider_payload(map_host, flow_pk, inv_flow_pk, keypair_pk, scope_pks, mapping_pk):
    """The CloudTAK OAuth2 provider, written whole every time (the target, never max(cur, target)).

    Same signing key pair as the TAK provider (TAK checks the signature only); one exact redirect address;
    confidential client; `openid` + `profile` from Authentik and OUR `email` scope; no `offline_access`."""
    return {
        'name': CT_PROVIDER_NAME,
        'authorization_flow': flow_pk,
        'invalidation_flow': inv_flow_pk,
        'client_type': 'confidential',
        'redirect_uris': [{'matching_mode': 'strict', 'url': cloudtak_redirect_uri(map_host)}],
        'signing_key': keypair_pk,
        'property_mappings': list(scope_pks) + [mapping_pk],
        'sub_mode': 'user_username',
        'issuer_mode': 'per_provider',
        'include_claims_in_id_token': True,
        'grant_types': list(GRANT_TYPES),
    }


def cloudtak_app_payload(provider_pk):
    return {'name': CT_PROVIDER_NAME, 'slug': CT_SLUG, 'provider': provider_pk, 'meta_launch_url': 'blank://blank'}


_ENV_VALUE_RE = re.compile(r'^[A-Za-z0-9._~+/=:-]*$')


def cloudtak_env_text(discovery, client_id, client_secret, name=CT_BUTTON_NAME):
    """The env file text that turns the sign-in ON (compose `env_file` format: KEY=value, one per line).

    A value with a `$`, a quote, a space or a line break would be changed by compose or would break the file,
    so it is refused (Authentik's ids and secrets are letters and digits)."""
    vals = {'enabled': 'true', 'discovery': discovery, 'client': client_id, 'secret': client_secret, 'name': name}
    for k, v in vals.items():
        if not isinstance(v, str) or (k != 'name' and not v) or not _ENV_VALUE_RE.match(v):
            raise ValueError('value for %s cannot go in the env file' % k)
    return ''.join('%s%s=%s\n' % (CT_ENV_PREFIX, k, vals[k]) for k in CT_ENV_KEYS)


def cloudtak_env_off_text():
    """The env file text for ONE api start that takes the sign-in back out of CloudTAK's database.

    CloudTAK keeps the last value it saw, so removing the variables is not enough: it must start once with
    enabled=false and empty values (the secret is blanked in its database too)."""
    return ''.join('%s%s=%s\n' % (CT_ENV_PREFIX, k, 'false' if k == 'enabled' else '') for k in CT_ENV_KEYS)


def cloudtak_env_is_on(text):
    return bool(re.search(r'(?m)^%senabled=true\s*$' % re.escape(CT_ENV_PREFIX), text or ''))


def cloudtak_env_matches(text, discovery, client_id, client_secret, name=CT_BUTTON_NAME):
    try:
        return (text or '').strip() == cloudtak_env_text(discovery, client_id, client_secret, name).strip()
    except ValueError:
        return False


def has_operator_oidc(*texts):
    """True when any of the given file texts (CloudTAK's .env, its override) sets a CloudTAK OpenID variable.

    Our own variables live in CT_ENV_FILE, which is never passed here, so a hit is the operator's own."""
    return any(re.search(r'(?m)^\s*-?\s*["\']?%s' % re.escape(CT_ENV_PREFIX), t or '') for t in texts)


def cloudtak_version_ok(version):
    """True for a (major, minor, patch) tuple at or above CT_MIN_VERSION."""
    return bool(version) and tuple(version) >= CT_MIN_VERSION


def cloudtak_page_state(tak_sso_on, installed, remote, version, has_domain, cert_ok, standard_port, enabled,
                        present=True, operator_oidc=False, api_has_vars=None, two_server=False):
    """{'state', 'reason', 'reason_text'} for the CloudTAK button under the TAK Server sign-in.

    `two_server`: TAK Server runs on another host. The TAK Server sign-in is never offered then, so "turn it on
    first" would be a dead end: say 'ct-two-server' instead (ops #1550, split-box check).

    state: 'unavailable' (no button; reason says why), 'off' (button: turn on), 'on' (button: turn off),
    'operator' (the operator's own OpenID setting; nothing is written), 'drift' (on, but a part is missing).
    Ownership comes from `enabled` (our saved setting). `present`: our env file is in place.
    `api_has_vars`: does the RUNNING api hold our variables? False = it runs without them (reason 'ct-api-lost':
    the status must not say "on" then). None = not asked or could not be asked: never a false alarm."""
    def out(state, reason=''):
        text = CT_REASONS.get(reason, '')
        if reason == 'ct-old' and version:
            text = text.replace('This CloudTAK is', 'This CloudTAK (%d.%d.%d) is' % tuple(version), 1)
        return {'state': state, 'reason': reason, 'reason_text': text}

    if enabled:
        if two_server:
            return out('drift', 'ct-two-server')
        if not tak_sso_on:
            return out('drift', 'ct-no-tak-sso')
        if not installed:
            return out('drift', 'ct-no-cloudtak')
        if remote:
            return out('drift', 'ct-remote')
        if version and not cloudtak_version_ok(version):
            return out('drift', 'ct-old')
        if not present:
            return out('drift')
        if api_has_vars is False:
            return out('drift', 'ct-api-lost')
        return out('on')
    if not installed:
        return out('unavailable', 'ct-no-cloudtak')
    if remote:
        return out('unavailable', 'ct-remote')
    if two_server:
        return out('unavailable', 'ct-two-server')
    if not tak_sso_on:
        return out('unavailable', 'ct-no-tak-sso')
    if not version:
        return out('unavailable', 'ct-unknown-version')
    if not cloudtak_version_ok(version):
        return out('unavailable', 'ct-old')
    if operator_oidc:
        return out('operator', 'ct-operator')
    if not has_domain:
        return out('unavailable', 'ct-no-domain')
    if not standard_port:
        return out('unavailable', 'ct-odd-port')
    if not cert_ok:
        return out('unavailable', 'ct-no-cert')
    return out('off')


CT_ON_NOTE = ('CloudTAK shows an "Authentik" button on its sign-in page. The password sign-in stays on. '
              'Signing in with Authentik does not make anyone a CloudTAK admin. '
              'If you disable a user in Authentik, they can stay signed in to CloudTAK for up to 1 hour.')
