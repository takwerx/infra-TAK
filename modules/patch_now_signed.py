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
"""The signed patch-now list (ops #377 list, signed form).

Guard Dog mails "patch now" for the security fixes this list names. The list lives in
takwerx/infratak-etl-catalog (patch-now.json + patch-now.json.sig), signed with the same offline
Ed25519 key as the ETL catalog, the TAK Portal verified file and the tested TAK Server file. It is
written by `pipeline/patch-now` in the ops repo.

It is data, never code: it only drives the patch-now email. app.py checks each advisory entry
with _patch_now_parse; this module checks the file around them and the signature.

Pure helpers only: no network, no app.py import. app.py fetches the two files and calls
accept_fetched(); everything that reads the result calls cached().

Rules, in one place (same as modules/takserver_tested.py):
  * a fetched file is used only when its signature verifies against the pinned public key;
  * its serial must never go down (a replayed older file is a rollback and is refused);
  * it must say `"kind": "patch-now"`, so a file signed with the same key for something else is
    never taken for it;
  * it carries an `expires` date (UTC, YYYY-MM-DD). A fetched file past its date is refused, so an
    old signed file replayed to a box goes stale. A file a box already accepted keeps working
    (app.py stops using it when no fresh copy came in for PATCH_NOW_FEED_MAX_AGE_S).
  * "nothing listed" is a signed file with "advisories": []. A missing file is "unreadable".
"""
import datetime as _dt
import json as _json
import os
import re as _re

from . import etlrunner as _etl

PN_REPO = _etl.CATALOG_REPO                  # takwerx/infratak-etl-catalog
PN_BRANCH = _etl.CATALOG_BRANCH
PN_FILE = 'patch-now.json'
PN_SCHEMA = 1
PN_KIND = 'patch-now'
PN_MAX_BYTES = 256 * 1024
COMMIT_RE = _etl.SHA_RE
EXPIRES_RE = _re.compile(r'^\d{4}-\d{2}-\d{2}$', _re.ASCII)


def parse(raw):
    """bytes -> dict, or ValueError. Checks the file shape only; the signature is checked apart
    and each advisory entry is checked by app._patch_now_parse."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > PN_MAX_BYTES:
        raise ValueError('patch-now list is too large')
    try:
        d = _json.loads(bytes(raw).decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        raise ValueError('patch-now list is not JSON')
    if not isinstance(d, dict) or d.get('schema') != PN_SCHEMA:
        raise ValueError('patch-now list schema is not supported')
    if d.get('kind') != PN_KIND:
        raise ValueError('patch-now list is not of kind patch-now')
    if serial_of(d) <= 0:
        raise ValueError('patch-now list has no serial')
    if expires_on(d) is None:
        raise ValueError('patch-now list has no valid expires date')
    if not isinstance(d.get('advisories'), list):
        raise ValueError('patch-now list advisories are not a list')
    return d


def _date(v):
    if not isinstance(v, str) or not EXPIRES_RE.fullmatch(v):
        return None
    try:
        return _dt.date.fromisoformat(v)
    except ValueError:
        return None


def expires_on(d):
    return _date(d.get('expires')) if isinstance(d, dict) else None


def is_expired(d, today=None):
    exp = expires_on(d)
    if exp is None:
        return True
    return (today or _dt.datetime.now(_dt.timezone.utc).date()) > exp


def serial_of(d):
    s = d.get('serial') if isinstance(d, dict) else None
    return s if isinstance(s, int) and not isinstance(s, bool) and s > 0 else 0


def accept_fetched(raw, sig, floor, pubkey_path=_etl.CATALOG_PUBKEY, today=None):
    """(dict, '') when a fetched list may replace the cache, else (None, reason). `floor` is the
    highest serial this box has accepted: anything lower is a rollback. The same serial again is
    accepted (it proves the list is still current)."""
    try:
        d = parse(raw)
    except ValueError as e:
        return None, str(e)
    if not _etl.verify_signature(raw, sig, pubkey_path):
        return None, 'signature does not verify'
    if serial_of(d) < floor:
        return None, f'serial {serial_of(d)} is older than {floor} (rollback refused)'
    if is_expired(d, today):
        return None, f'expired on {d["expires"]} (an old signed list is not accepted as new)'
    return d, ''


def cached(cache_dir, pubkey_path=_etl.CATALOG_PUBKEY):
    """The cached list in `cache_dir`, or None unless its signature still verifies (checked again
    on every read, so a file edited on disk after it was cached is never trusted)."""
    if not cache_dir:
        return None
    cp = os.path.join(cache_dir, PN_FILE)
    try:
        with open(cp, 'rb') as f:
            raw = f.read(PN_MAX_BYTES + 1)
        with open(cp + '.sig', 'rb') as f:
            sig = f.read(4096)
        d = parse(raw)
    except (OSError, ValueError):
        return None
    return d if _etl.verify_signature(raw, sig, pubkey_path) else None
