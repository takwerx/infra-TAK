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
"""Keep a box's own MediaMTX login rules across Remove and Deploy (ops #1273, public #739).

An operator can run MediaMTX with `authMethod: http` (an external auth service decides who may
publish and read) or `authMethod: jwt`. Remove deletes /usr/local/etc/mediamtx.yml, and the next
Deploy writes a generated file with `authMethod: internal`. With the switch ON, Remove saves the
operator's login keys and Deploy puts them back into the generated file.

Only these top-level keys are carried, and only when authMethod is http or jwt:
  authMethod, authHTTPAddress, authHTTPExclude, authJWTJWKS, authJWTJWKSFingerprint,
  authJWTClaimKey, authJWTExclude, authJWTInHTTPQuery
`authInternalUsers` is never carried: the generated hlsviewer password is new at each deploy.
The exclude list always keeps `api`, `metrics` and `pprof`, so infra-TAK and the web editor can
still reach the API on 127.0.0.1 (the same three the generated file excludes).
Key names: https://github.com/bluenviron/mediamtx/blob/main/mediamtx.yml (authentication section).

Pure helpers (no import from app.py). Every function fails closed: bad or odd input gives back the
generated text unchanged, so a Deploy never writes a file MediaMTX would refuse.
"""
import re

KEEP_KEY = 'mediamtx_keep_login'       # settings.json: bool, default OFF
SAVED_KEY = 'mediamtx_login_saved'    # settings.json: the saved text (str), written by Remove

CARRIED = ('authMethod', 'authHTTPAddress', 'authHTTPExclude', 'authJWTJWKS',
           'authJWTJWKSFingerprint', 'authJWTClaimKey', 'authJWTExclude', 'authJWTInHTTPQuery')
KEEP_METHODS = ('http', 'jwt')
REQUIRED_EXCLUDE = ('api', 'metrics', 'pprof')
_EXCLUDE_KEY = {'http': 'authHTTPExclude', 'jwt': 'authJWTExclude'}

_KEY_LINE = re.compile(r'^([A-Za-z][A-Za-z0-9_]*):(?:[ \t]|$)')
MAX_BYTES = 8192


def _yaml():
    try:
        import yaml
        return yaml
    except Exception:
        return None


def is_on(settings):
    return (settings or {}).get(KEEP_KEY) is True


def _blocks(text):
    """[(key_or_None, text)] split at top-level keys. A comment or blank line belongs to the block
    above it. Text before the first key has key None."""
    out = []
    for line in (text or '').splitlines(keepends=True):
        m = _KEY_LINE.match(line)
        if m:
            out.append([m.group(1), line])
        elif out:
            out[-1][1] += line
        else:
            out.append([None, line])
    return [(k, t) for k, t in out]


def _load(text):
    y = _yaml()
    if y is None:
        return None
    try:
        doc = y.safe_load(text)
    except Exception:
        return None
    return doc if isinstance(doc, dict) else None


def extract(yml_text):
    """The operator's login keys as text, or '' when there is nothing to keep (authMethod internal
    or missing, a file that does not parse, a block too large)."""
    if not isinstance(yml_text, str) or not yml_text.strip():
        return ''
    doc = _load(yml_text)
    if not doc or str(doc.get('authMethod') or '').strip().lower() not in KEEP_METHODS:
        return ''
    kept = ''.join(t if t.endswith('\n') else t + '\n'
                   for k, t in _blocks(yml_text) if k in CARRIED)
    if not kept or len(kept.encode('utf-8')) > MAX_BYTES:
        return ''
    saved = _load(kept)
    if not saved or str(saved.get('authMethod') or '').strip().lower() not in KEEP_METHODS:
        return ''
    return kept


def _with_excludes(kept, method):
    """`kept` with the exclude list for `method` holding api, metrics and pprof. Returns None if the
    text cannot be fixed safely."""
    y = _yaml()
    key = _EXCLUDE_KEY[method]
    doc = _load(kept)
    if y is None or doc is None:
        return None
    cur = doc.get(key)
    if cur is None:
        cur = []
    if not isinstance(cur, list) or not all(isinstance(e, dict) for e in cur):
        return None
    have = {str(e.get('action')) for e in cur if not e.get('path')}
    if all(a in have for a in REQUIRED_EXCLUDE) and key in doc and doc.get(key) is not None:
        return kept
    fixed = list(cur) + [{'action': a} for a in REQUIRED_EXCLUDE if a not in have]
    block = y.safe_dump({key: fixed}, default_flow_style=False, sort_keys=False)
    parts = [(k, t) for k, t in _blocks(kept) if k != key]
    return ''.join(t for _k, t in parts) + block


def _carried_text(text):
    return ''.join(t if t.endswith('\n') else t + '\n'
                   for k, t in _blocks(text) if k in CARRIED)


def _splice(base, carried):
    """`base` with its carried-key blocks replaced by `carried`, at the place of the first one.
    None when `base` has no carried key."""
    out, placed = [], False
    for k, t in _blocks(base):
        if k in CARRIED:
            if not placed:
                out.append(carried)
                placed = True
            continue   # the old block of a carried key is dropped (comments in it go with it)
        out.append(t)
    return ''.join(out) if placed else None


def fallback(current_yml, generated_yml):
    """`current_yml` (what is on the box after the deploy steps) with the carried keys put back to
    the generated ones. Used when MediaMTX does not start with the operator's rules: later deploy
    steps (TLS paths, CloudTAK read user) stay. Returns `current_yml` on any doubt."""
    if not isinstance(current_yml, str) or not isinstance(generated_yml, str):
        return current_yml
    gen = _carried_text(generated_yml)
    new = _splice(current_yml, gen) if gen else None
    if new is None or _load(new) is None:
        return current_yml
    return new


def apply(generated_yml, kept):
    """`generated_yml` with the generated auth keys replaced by `kept`. Returns (text, applied).
    On any doubt returns (generated_yml, False)."""
    if not isinstance(generated_yml, str) or not isinstance(kept, str) or not kept.strip():
        return generated_yml, False
    kdoc = _load(kept)
    method = str((kdoc or {}).get('authMethod') or '').strip().lower()
    if method not in KEEP_METHODS:
        return generated_yml, False
    # Only the carried keys are read from the saved text; anything else in it is dropped.
    kept_only = ''.join(t if t.endswith('\n') else t + '\n'
                        for k, t in _blocks(kept) if k in CARRIED)
    kept_only = _with_excludes(kept_only, method)
    if not kept_only:
        return generated_yml, False
    new = _splice(generated_yml, kept_only)
    if new is None:
        return generated_yml, False
    ndoc = _load(new)
    if not ndoc or str(ndoc.get('authMethod') or '').strip().lower() != method:
        return generated_yml, False
    gdoc = _load(generated_yml)
    if gdoc is None:   # the generated file itself does not parse: change nothing
        return generated_yml, False
    # nothing but the carried keys may differ from the generated file
    for k in set(gdoc) | set(ndoc):
        if k in CARRIED:
            continue
        if gdoc.get(k) != ndoc.get(k):
            return generated_yml, False
    return new, True


def method_of(text):
    """'http', 'jwt' or '' for a saved text or a whole file."""
    doc = _load(text or '')
    m = str((doc or {}).get('authMethod') or '').strip().lower()
    return m if m in KEEP_METHODS else ''
