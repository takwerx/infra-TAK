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
"""The newest TAK Server version that passed our install and update tests (ops #1119).

tak.gov needs a login, so a box cannot ask it which TAK Server is newest. What we can say, and
what customers want to hear, is "we installed this version and updated to it, and both worked".
That statement lives in a small signed file in takwerx/infratak-etl-catalog
(takserver-tested.json + takserver-tested.json.sig), signed with the same offline Ed25519 key as
the ETL catalog and the TAK Portal verified file. It is written by `pipeline/takserver-tested` in
the ops repo, and only after a passing fresh install and a passing update for that exact version.

It is data, never code. It does not pick what a box installs: TAK Server packages still come from
the operator's own tak.gov download. It only drives two messages: the "Latest we tested" line on
the TAK Server page and one Guard Dog email per tested version.

Pure helpers only: no network, no app.py import. app.py fetches the two files and calls
accept_fetched(); everything that reads the result calls cached().

Rules, in one place (same as modules/takportal_verified.py):
  * a fetched file is used only when its signature verifies against the pinned public key;
  * its serial must never go down (a replayed older file is a rollback and is refused);
  * it must say `"kind": "takserver-tested"`, so a file signed with the same key for something else
    is never taken for it;
  * it carries an `expires` date (UTC, YYYY-MM-DD). A fetched file past its date is refused, so an
    old signed file replayed to a new box goes stale. A file a box already accepted keeps working.
"""
import datetime as _dt
import json as _json
import os
import re as _re

from . import etlrunner as _etl

TESTED_REPO = _etl.CATALOG_REPO              # takwerx/infratak-etl-catalog
TESTED_BRANCH = _etl.CATALOG_BRANCH
TESTED_FILE = 'takserver-tested.json'
TESTED_SCHEMA = 1
TESTED_KIND = 'takserver-tested'
TESTED_MAX_BYTES = 16 * 1024
MAX_LINES = 8                                # 5.7, 5.8, 5.9 and room to grow
TESTED_CHECK_SEC = 1800                      # same cadence as the TAK Portal verified file
COMMIT_RE = _etl.SHA_RE
EXPIRES_RE = _re.compile(r'^\d{4}-\d{2}-\d{2}$', _re.ASCII)
# 5.8-RELEASE104 (what dpkg and rpm show) or 5.8-RELEASE-104 (what tak.gov file names show).
VERSION_RE = _re.compile(r'^(\d+)\.(\d+)-RELEASE-?(\d+)$', _re.ASCII)   # ASCII: \d must not match other scripts' digits
TAK_GOV_URL = 'https://tak.gov/products/tak-server'


def normalize(version):
    """'5.8-RELEASE-104' and '5.8-RELEASE104' both become '5.8-RELEASE104'; '' when it is neither."""
    m = VERSION_RE.fullmatch(str(version or '').strip())
    return f'{m.group(1)}.{m.group(2)}-RELEASE{m.group(3)}' if m else ''


def version_tuple(version):
    """(5, 8, 104) for '5.8-RELEASE104'. Finds the version inside a longer string too (a dpkg
    version can carry a suffix). None when no TAK Server release version is in it."""
    s = str(version or '').strip()
    m = VERSION_RE.fullmatch(s) or _re.search(r'(\d+)\.(\d+)-RELEASE-?(\d+)', s, _re.ASCII)
    return tuple(int(g) for g in m.groups()) if m else None


def parse(raw):
    """bytes -> dict, or ValueError. Checks shape only; the signature is checked apart."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > TESTED_MAX_BYTES:
        raise ValueError('tested-version file is too large')
    try:
        d = _json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        raise ValueError('tested-version file is not JSON')
    if not isinstance(d, dict) or d.get('schema') != TESTED_SCHEMA:
        raise ValueError('tested-version file schema is not supported')
    if d.get('kind') != TESTED_KIND:
        raise ValueError('tested-version file is not of kind takserver-tested')
    serial = d.get('serial')
    if not isinstance(serial, int) or isinstance(serial, bool) or serial <= 0:
        raise ValueError('tested-version file has no serial')
    if expires_on(d) is None:
        raise ValueError('tested-version file has no valid expires date')
    v = d.get('version')
    if not isinstance(v, str) or not normalize(v) or normalize(v) != v:
        raise ValueError('tested-version file has no valid version')
    if d.get('installs') is not True or d.get('updates') is not True:
        raise ValueError('tested-version file does not say both the install and the update passed')
    if _date(d.get('tested')) is None:
        raise ValueError('tested-version file has no valid tested date')
    _check_lines(d)
    return d


def _check_record(r):
    """One per-line record (same fields as the top level, no schema, kind, serial or expires)."""
    if not isinstance(r, dict):
        raise ValueError('tested-version file has a bad line record')
    v = r.get('version')
    if not isinstance(v, str) or not normalize(v) or normalize(v) != v:
        raise ValueError('tested-version file has a line with no valid version')
    if r.get('installs') is not True or r.get('updates') is not True:
        raise ValueError('tested-version file has a line that does not say both the install and the update passed')
    if _date(r.get('tested')) is None:
        raise ValueError('tested-version file has a line with no valid tested date')
    if 'security' in r and not isinstance(r['security'], bool):
        raise ValueError('tested-version file has a line with a bad security flag')


def _check_lines(d):
    """The optional `lines` list (ops #2852): one record per TAK Server line (5.7, 5.8, 5.9), so a box
    on an older line hears about the tested build of its own line. Shape only. A bad list makes the
    whole file refused, never half used. Old files have no `lines` and keep working."""
    if 'lines' not in d:
        return
    lines = d['lines']
    if not isinstance(lines, list) or len(lines) > MAX_LINES:
        raise ValueError('tested-version file has a bad lines list')
    seen = set()
    for r in lines:
        _check_record(r)
        key = version_tuple(r['version'])[:2]
        if key in seen:
            raise ValueError('tested-version file lists one line twice')
        seen.add(key)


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
    """(dict, '') when a fetched file may replace the cache, else (None, reason). `floor` is the
    highest serial this box has accepted: anything lower is a rollback."""
    try:
        d = parse(raw)
    except ValueError as e:
        return None, str(e)
    if not _etl.verify_signature(raw, sig, pubkey_path):
        return None, 'signature does not verify'
    if serial_of(d) < floor:
        return None, f'serial {serial_of(d)} is older than {floor} (rollback refused)'
    if is_expired(d, today):
        return None, f'expired on {d["expires"]} (an old signed file is not accepted as new)'
    return d, ''


def cached(cache_dir, pubkey_path=_etl.CATALOG_PUBKEY):
    """The cached file in `cache_dir`, or None unless its signature still verifies (checked again
    on every read, so a file edited on disk after it was cached is never trusted)."""
    if not cache_dir:
        return None
    cp = os.path.join(cache_dir, TESTED_FILE)
    try:
        with open(cp, 'rb') as f:
            raw = f.read(TESTED_MAX_BYTES + 1)
        with open(cp + '.sig', 'rb') as f:
            sig = f.read(4096)
        d = parse(raw)
    except (OSError, ValueError):
        return None
    return d if _etl.verify_signature(raw, sig, pubkey_path) else None


def record_for(installed, record):
    """The tested record for the TAK Server line the box runs (ops #2852), or None.

    A file with a `lines` list answers per line: the record whose 5.x matches the installed 5.x, and
    None when the file has no record for that line, the top level included (the page and the mail then say nothing: a 5.8 box
    is never told to take 5.9 as if it were a patch). A file with no `lines` (every file before
    ops #2852) is one record for its own line only (a box on another line hears nothing). The top-level record is also
    the 5.9 record in a file with `lines`, so a box on an older infra-TAK reads the same thing."""
    if not isinstance(record, dict):
        return None
    lines = record.get('lines')
    have = version_tuple(installed)
    if not isinstance(lines, list):
        # The old single record is for its own line only: a 5.7 box is never told about a 5.8 build.
        # A box whose version cannot be read still gets it (the page shows the tested version, no state).
        top = version_tuple(record.get('version'))
        return record if have is None or top is None or top[:2] == have[:2] else None
    if have is None:
        return None
    for r in lines:
        want = version_tuple(r.get('version')) if isinstance(r, dict) else None
        if want is not None and want[:2] == have[:2]:
            return r
    top = version_tuple(record.get('version'))      # the top level is a record too, for its own line
    return record if top is not None and top[:2] == have[:2] else None


def page_state(installed, record):
    """What the TAK Server page shows next to the installed version.

    {tested, tested_date, state, security}   state is one of
      'unknown'  no signed file yet, or the installed version cannot be read, or the file has no
                 record for the line the box runs: say nothing.
      'current'  the box runs the tested version, or a newer one (a newer one is not tested by us).
      'behind'   the box runs an older version than the one we tested (same line).
    A box that runs a NEWER version than the tested one gets state 'newer': the page says we have
    not tested it yet, and never calls it behind. `security` is True when the record says the build
    carries security fixes (optional field, False when absent)."""
    out = {'tested': '', 'tested_date': '', 'state': 'unknown', 'security': False}
    record = record_for(installed, record)
    if not isinstance(record, dict) or not record.get('version'):
        return out
    out['tested'] = record['version']
    out['tested_date'] = record.get('tested') or ''
    out['security'] = record.get('security') is True
    have, want = version_tuple(installed), version_tuple(record['version'])
    if have is None or want is None:
        return out
    out['state'] = 'behind' if have < want else ('current' if have == want else 'newer')
    return out


def pending_item(installed, record, how):
    """The Guard Dog "pending update" item for a box that runs an older TAK Server than the one we
    tested for its line, or None. Shape matches app._collect_pending_updates items. The identity is
    the tested version, so the mail goes out once per tested version and never repeats."""
    st = page_state(installed, record)
    if st['state'] != 'behind':
        return None
    record = record_for(installed, record)
    v = record['version']
    line = '.'.join(str(n) for n in version_tuple(v)[:2])
    summary = f'A new TAK Server release for {line} is out: {v}.'
    if st['security']:
        summary += ' It fixes security problems.'
    return {
        'key': 'takserver-tested', 'label': 'TAK Server', 'installed': str(installed).strip(), 'target': v,
        'identity': v, 'tested_new': True, 'line': line,
        'summary': summary,
        'detail': [f'Your server runs {str(installed).strip()}. We tested the install and the update of {v}.',
                   f'Get it from tak.gov ({TAK_GOV_URL}), upload it on the TAK Server page, '
                   'then click Update TAK Server.'],
        'how': how,
    }
