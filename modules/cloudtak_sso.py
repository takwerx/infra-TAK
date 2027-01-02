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
"""CloudTAK sign-in through Authentik (GH #154, ops #62). CloudTAK v14.20.0 is the first release that has it.

This file holds the parts that need no box: which boxes may have it, what the Authentik provider looks like,
which settings CloudTAK gets, and `converge()`, which takes the Authentik calls as a function. app.py (_ct_sso_*)
does the rest. A CloudTAK older than MIN_VERSION hides the card.

Facts this file relies on (read in the code of CloudTAK v14.20.0 and @tak-ps/node-tak 12.44.0, Dec 22, 2026;
sign-in, certificate and the capital-letter case seen on a box Dec 29 with CloudTAK v14.21.0):
  * CloudTAK names the user by the `email` claim, in lowercase, and refuses a login when `email_verified` is
    not true (api/stateless/lib/oidc.ts identityFromClaims). It never looks at `preferred_username`.
  * It then asks TAK Server for a certificate with the user's access token. TAK Server takes the user name from
    the token and wants the same name in the certificate request (node-tak credentials.ts). TAK Server on our
    boxes reads `preferred_username` = the LDAP name (modules/takserver_sso.py USERNAME_CLAIM).
  * So with Authentik's standard `email` claim the two names differ: no certificate, no login. And if it did
    work, everyone would get a second, empty CloudTAK profile beside the one they have now.
    Our provider has an `email` scope of its OWN that gives the username, marked verified. Only this provider
    uses it; the real address in Authentik does not change.
  * TAK Server must trust the token. It checks the signature only (ops #1506), so this provider signs with the key
    pair of the TAK Server sign-in (ops #1550), and that sign-in must be on first.
  * CloudTAK reads CLOUDTAK_Config_oidc_* at every start and saves each value over the one in its settings page.
  * With `enforced`, only CloudTAK system administrators can use a password, at /login?local=true. We never turn
    it on: password login stays as it is.

A username with capital letters works: CloudTAK makes the profile in lowercase and TAK Server gives the
certificate. Two Authentik users whose names differ only in capitals get no single sign-on (neither of them),
because CloudTAK would put both into one account. Password sign-in is not changed.
"""

import re

from modules import takserver_sso as _tak

MIN_VERSION = (14, 20, 0)
SLUG = 'cloudtak-sso'                       # app.py _ensure_app_access_policies must list it for all users
PROVIDER_NAME = 'CloudTAK SSO'
MAPPING_NAME = 'infra-TAK CloudTAK username (as email)'
MAPPING_EXPRESSION = '''name = request.user.username
# CloudTAK lowercases the name, so accounts that differ only in capitals would share one CloudTAK account
others = request.user.__class__.objects.exclude(pk=request.user.pk)
twin = any([others.filter(username__iexact=n).exists() for n in (name, name.lower())])
return {"email": name, "email_verified": not twin}'''
SCOPES = 'openid profile email'
ENV_PREFIX = 'CLOUDTAK_Config_oidc_'
ENV_KEYS = tuple(ENV_PREFIX + k for k in ('enabled', 'enforced', 'name', 'discovery', 'client', 'secret', 'redirect', 'scopes'))

REASONS = {
    'no-cloudtak': 'CloudTAK is not installed on this box.',
    'old-cloudtak': 'This needs CloudTAK 14.20.0 or newer. Update CloudTAK first.',
    'tak-sso-off': ('Turn on "Sign in with Authentik" on the TAK Server page first. CloudTAK gets each user\'s '
                    'certificate from TAK Server with that sign-in.'),
    'remote': 'CloudTAK runs on another host here. This sign-in is not offered for that layout yet.',
    'odd-port': 'Caddy on this box does not use the standard HTTPS port (443). This sign-in is not offered for that setup yet.',
    'no-domain': 'CloudTAK needs a public name with a real certificate for single sign-on.',
}
_ID_RE = re.compile(r'[A-Za-z0-9_-]{16,256}')


class CloudtakSsoError(Exception):
    """The Authentik side is not as needed. The text never holds the client secret."""


def version_tuple(text):
    m = re.fullmatch(r'v?(\d+)\.(\d+)\.(\d+)', (text or '').strip())       # a release candidate does not count
    return tuple(int(x) for x in m.groups()) if m else None


def page_state(installed, version, tak_sso_on, map_host, authentik_host, enabled, local=True, standard_port=True):
    """{'state': 'unavailable' | 'off' | 'on' | 'drift', 'reason', 'reason_text'}.

    'drift': it was turned on, and something it needs is gone (the page must say so, not hide it)."""
    v = version_tuple(version)
    reason = ('no-cloudtak' if not installed else 'remote' if not local else 'old-cloudtak' if not v or v < MIN_VERSION
              else 'no-domain' if not (_tak.is_public_host(map_host) and _tak.is_public_host(authentik_host))
              else 'odd-port' if not standard_port else 'tak-sso-off' if not tak_sso_on else '')
    state = ('drift' if reason else 'on') if enabled else ('unavailable' if reason else 'off')
    return {'state': state, 'reason': reason, 'reason_text': REASONS.get(reason, '')}


def redirect_uri(map_host):
    return f'https://{map_host.strip().lower()}/api/login/oidc/callback'


def mapping_payload():
    return {'name': MAPPING_NAME, 'scope_name': 'email', 'description': '', 'expression': MAPPING_EXPRESSION}


def provider_payload(map_host, flow_pk, inv_flow_pk, keypair_pk, scope_pks):
    """Always written whole. `sub` is the user's Authentik id: CloudTAK links a profile to it, and a deleted
    user whose name is given to somebody else must not get the old profile."""
    return {
        'name': PROVIDER_NAME,
        'authorization_flow': flow_pk,
        'invalidation_flow': inv_flow_pk,
        'client_type': 'confidential',
        'redirect_uris': [{'matching_mode': 'strict', 'url': redirect_uri(map_host)}],
        'signing_key': keypair_pk,
        'property_mappings': list(scope_pks),
        'sub_mode': 'user_uuid',
        'issuer_mode': 'per_provider',
        'include_claims_in_id_token': True,
        'grant_types': ['authorization_code'],
    }


def converge(api, map_host):
    """Makes the Authentik side exactly as wanted and returns {'client_id', 'client_secret'}. Safe to run again.

    `api(method, path, body=None)` returns the JSON answer and raises on an HTTP error (app.py _tak_sso_api)."""
    if not _tak.is_public_host(map_host):
        raise CloudtakSsoError('CloudTAK has no public name')

    def named(path, name):
        return next((r for r in (api('GET', path) or {}).get('results', []) if r.get('name') == name), None)

    key = named('crypto/certificatekeypairs/?page_size=100&has_key=true', _tak.KEYPAIR_NAME)
    if not key:
        raise CloudtakSsoError('the TAK Server sign-in is not set up in Authentik (its signing key is missing)')
    flows = api('GET', 'flows/instances/?designation=authorization&ordering=slug').get('results', [])
    flow = next((f['pk'] for f in flows if 'implicit' in f.get('slug', '')), flows[0]['pk'] if flows else None)
    inv = api('GET', 'flows/instances/?designation=invalidation&ordering=slug').get('results', [])
    if not flow or not inv:
        raise CloudtakSsoError('Authentik has no authorization or invalidation flow yet')
    scopes = api('GET', 'propertymappings/provider/scope/?page_size=200&ordering=scope_name').get('results', [])
    base = {}
    for s in scopes:
        if s.get('scope_name') in ('openid', 'profile') and s.get('managed'):     # Authentik's own, never an operator's copy
            base.setdefault(s['scope_name'], s['pk'])
    if len(base) != 2:
        raise CloudtakSsoError('Authentik is missing the openid or profile scope')
    mine = next((s for s in scopes if s.get('name') == MAPPING_NAME), None)
    if mine is None:
        mine = api('POST', 'propertymappings/provider/scope/', mapping_payload())
    elif any(mine.get(k) != v for k, v in mapping_payload().items() if k != 'description'):
        api('PATCH', f"propertymappings/provider/scope/{mine['pk']}/", mapping_payload())
    body = provider_payload(map_host, flow, inv[0]['pk'], key['pk'], [base['openid'], base['profile'], mine['pk']])
    prov = named('providers/oauth2/?page_size=100&search=CloudTAK', PROVIDER_NAME)
    pk = prov['pk'] if prov else api('POST', 'providers/oauth2/', body)['pk']
    if prov:
        api('PATCH', f'providers/oauth2/{pk}/', body)
    apps = api('GET', f'core/applications/?superuser_full_list=true&slug={SLUG}').get('results', [])
    app = next((a for a in apps if a.get('slug') == SLUG), None)
    # The tile on the user's Authentik page opens CloudTAK: that is what GH #154 asks for
    want = {'provider': pk, 'meta_launch_url': f'https://{map_host.strip().lower()}/'}
    if app is None:
        api('POST', 'core/applications/', {'name': 'CloudTAK', 'slug': SLUG, **want})
    elif any(app.get(k) != v for k, v in want.items()):
        api('PATCH', f'core/applications/{SLUG}/', want)
    got = api('GET', f'providers/oauth2/{pk}/')
    if not got.get('client_id') or not got.get('client_secret'):
        raise CloudtakSsoError('Authentik gave the provider no client id or secret')
    return {'client_id': got['client_id'], 'client_secret': got['client_secret']}


def env_on(map_host, authentik_host, client_id, client_secret):
    """The lines for CloudTAK's .env. Ids and names are checked: nothing here can add a second line."""
    if not (_tak.is_public_host(map_host) and _tak.is_public_host(authentik_host)):
        raise CloudtakSsoError('a public name is missing')
    if not (_ID_RE.fullmatch(client_id or '') and _ID_RE.fullmatch(client_secret or '')):
        raise CloudtakSsoError('the client id or secret has a form we do not write')
    return dict(zip(ENV_KEYS, ('true', 'false', 'Authentik', _tak.discovery_uri(authentik_host, SLUG), client_id,
                               client_secret, redirect_uri(map_host), SCOPES)))


def env_off():
    """Turning it off must be written, not left out: CloudTAK keeps the last value in its database."""
    return dict(zip(ENV_KEYS, ('false', 'false', '', '', '', '', '', '')))


def compose_environment():
    """Lines for the `api` service in docker-compose.override.yml, each value taken from .env. A missing value means off."""
    return ''.join(f'      {k}: "${{{k}:-{"false" if k.endswith(("_enabled", "_enforced")) else ""}}}"\n' for k in ENV_KEYS)


def remove(api):
    """Takes our application, provider and scope out of Authentik; nothing else. A thing that is gone is fine."""
    for path, name in (('core/applications/?superuser_full_list=true&page_size=100', None),
                       ('providers/oauth2/?page_size=100&search=CloudTAK', PROVIDER_NAME),
                       ('propertymappings/provider/scope/?page_size=200', MAPPING_NAME)):
        for row in (api('GET', path) or {}).get('results', []):
            if name is None and row.get('slug') == SLUG:
                api('DELETE', f'core/applications/{SLUG}/')
            elif name is not None and row.get('name') == name:
                api('DELETE', f"{path.split('?')[0]}{row['pk']}/")
