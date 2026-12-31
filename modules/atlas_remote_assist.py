# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Michael Leckliter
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
# infra-TAK — link ATLAS to EUD Remote Assist (GH #1025, ops #2036)
"""The pure part of linking ATLAS to EUD Remote Assist.

ATLAS (2.34.0 and later) can open a Remote Assist session on a device from the
device's page. Remote Assist (3.5.0 and later) accepts it. Both stay off until
they share a secret:

* Remote Assist: `ATLAS_TENANTS=[{"id":"atlas","secret":"..."}]` in its `.env`.
  One tenant per ATLAS deployment; ids are `[a-z0-9-]` (not first), at most 63
  characters; every secret is 32+ characters and unique.
  https://github.com/cfd2474/EUD_Remote_Assist_Portal/blob/main/docs/atlas-integration.md
* ATLAS: `TAKMDM_REMOTE_ASSIST_URL` and `TAKMDM_REMOTE_ASSIST_SECRET` in the
  deployment's `.env`.

⚠️ **Pure by design.** Nothing here touches a disk, a container or the network,
so every decision (which tenant, which secret, what the file says afterwards) is
testable without a box. The console (`app.py`, `_atlas_remote_assist_converge`)
does the reading, the writing and the restarts.

⚠️ **One tenant and one secret per ATLAS deployment, not one for the box.** The
Remote Assist doc says "one tenant per ATLAS deployment" and "unique" secrets,
and a device never moves from one tenant to another. A box with agency
deployments therefore gets `atlas` for the plain deployment and
`atlas-<slug>` for each agency, each with its own secret. The tenant id is
derived from the slug, which never changes, so a device stays in its tenant.
"""
import ipaddress
import json
import re
import secrets as _secrets

#: The ATLAS `.env` names, as ATLAS 2.34.0 reads them.
ATLAS_URL_KEY = 'TAKMDM_REMOTE_ASSIST_URL'
ATLAS_SECRET_KEY = 'TAKMDM_REMOTE_ASSIST_SECRET'
#: The Remote Assist `.env` name, as Remote Assist 3.5.0 reads it.
RA_TENANTS_KEY = 'ATLAS_TENANTS'

#: The console settings key: `{tenant id: secret}` for the tenants WE made.
#: ⚠️ This is the ownership record. A tenant in Remote Assist's `.env` whose id is
#: not here was added by the operator, and is never changed or removed.
SECRETS_KEY = 'atlas_remote_assist_secrets'

PLAIN_TENANT = 'atlas'
MIN_SECRET = 32
_TENANT_RE = re.compile(r'^[a-z0-9][a-z0-9-]{0,62}$')
#: ⚠️ Narrower than Remote Assist allows, on purpose: the value goes unquoted
#: into two `.env` files and a JSON string, so no quote, `$`, `#`, backslash or
#: space may ever be in it. A hand-added secret outside this set is not adopted;
#: a new one is made instead.
_SECRET_RE = re.compile(r'^[A-Za-z0-9._~-]{%d,256}$' % MIN_SECRET)


def tenant_id(inst):
    """The Remote Assist tenant id for an ATLAS deployment.

    The plain deployment is `atlas` (what the Remote Assist doc uses). An agency
    deployment is `atlas-<slug>`; the slug is lowercase letters only (see
    `atlas_instances`), so the id always satisfies Remote Assist's rule.
    """
    slug = ((inst or {}).get('slug') or '').strip()
    tid = PLAIN_TENANT + ('-' + slug if slug else '')
    if not _TENANT_RE.match(tid):
        raise ValueError('not a usable tenant id: %r' % tid)
    return tid


def valid_secret(value):
    return isinstance(value, str) and bool(_SECRET_RE.match(value))


def make_secret():
    """64 hex characters (256 bits). Remote Assist asks for 32 or more."""
    return _secrets.token_hex(32)


def usable_host(host):
    """True when `host` is a name a device and a browser can use for the link.

    ⚠️ An IP address, an empty value or a bare label is no usable name: the link
    would be `https://remote.<fqdn>` and the portal has no such name. Left off,
    with the reason logged, instead of written wrong.
    """
    h = (host or '').strip().lower()
    if h.startswith('[') or h.count(':') > 1:
        return False
    # ⚠️ The link URL goes unquoted into an `.env` file: only host-name characters
    # (and an optional :port) may be in it. A space, quote, `$`, `#` or a newline is refused.
    if not re.match(r'^[a-z0-9][a-z0-9.-]*(:[0-9]{1,5})?$', h):
        return False
    h = h.split(':')[0]
    if not h or '.' not in h:
        return False
    try:
        ipaddress.ip_address(h)
        return False
    except ValueError:
        return True


def parse_tenants(raw):
    """`(entries, ok)` for the text of `ATLAS_TENANTS`.

    `ok` is False when the text is not a JSON list of objects. The caller must
    then leave the file alone: it is the operator's, and we cannot tell what in
    it is theirs.
    """
    text = (raw or '').strip()
    if not text:
        return [], True
    try:
        data = json.loads(text)
    except ValueError:
        return [], False
    if not isinstance(data, list) or not all(isinstance(e, dict) for e in data):
        return [], False
    return data, True


def render_tenants(entries):
    """The `ATLAS_TENANTS` value for a list of entries ('' when empty = off)."""
    if not entries:
        return ''
    return json.dumps(entries, separators=(',', ':'))


def merge_tenants(existing, wanted, owned_ids):
    """The tenant list after our change.

    `existing`: entries now in the file. `wanted`: `{id: secret}` we want present.
    `owned_ids`: every id we made earlier (the settings record).

    * An entry whose id is wanted gets our secret (in place, so the file does
      not reorder and a no-change run writes nothing).
    * An entry whose id is owned but no longer wanted is dropped (its ATLAS
      deployment is gone).
    * Every other entry is the operator's and is kept exactly as it is.
    * A wanted id not in the file is appended.
    """
    out, seen = [], set()
    for entry in existing:
        tid = entry.get('id')
        if tid in wanted:
            out.append(dict(entry, id=tid, secret=wanted[tid]))
            seen.add(tid)
        elif tid in owned_ids:
            continue
        else:
            out.append(entry)
    for tid in sorted(wanted):
        if tid not in seen:
            out.append({'id': tid, 'secret': wanted[tid]})
    return out


def pick_secret(tid, saved, existing_entries, atlas_value):
    """The secret for tenant `tid`, never making a new one when one is in use.

    Order: the one we saved; then the one the operator already put in Remote
    Assist for that id; then the one the operator already put in ATLAS; else a
    new one. A value that is not safe to write (see `valid_secret`) is skipped.
    """
    if valid_secret((saved or {}).get(tid)):
        return saved[tid]
    for entry in existing_entries or ():
        if entry.get('id') == tid and valid_secret(entry.get('secret')):
            return entry['secret']
    if valid_secret(atlas_value):
        return atlas_value
    return make_secret()


def env_get(body, key):
    """The last value of `key` in an `.env` text, or ''. Quotes are stripped."""
    value = ''
    for line in (body or '').splitlines():
        k, sep, v = line.partition('=')
        if sep and k.strip() == key:
            value = v.strip().strip('"\'')
    return value


def env_set(body, key, value):
    """`.env` text with `key` set to `value`, one line, others untouched.

    Replaces every line of that key with one (a duplicate key would make the
    last one win silently). Adds the line at the end when it is missing.
    """
    out, done = [], False
    for line in (body or '').splitlines():
        if line.split('=', 1)[0].strip() == key and '=' in line:
            if not done:
                out.append('%s=%s' % (key, value))
                done = True
            continue
        out.append(line)
    if not done:
        out.append('%s=%s' % (key, value))
    return '\n'.join(out) + '\n'
