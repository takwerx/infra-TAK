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
"""Regular-user portal for infratak.<fqdn> (ops #2556; plan PLAN-v10.6.0-user-portal-mobile).

Everything here is pure logic: no import of app.py, no network, no Flask. app.py does the
Authentik call, the session and the routes. This file holds:

  * the on/off flag and the saved announcements (`.config/portal.json`, mode 600),
  * which Authentik groups mean which portal role (admin / agency_admin / user),
  * the write-scope rule (who may write to which agency; the agency is NEVER taken from the
    request, only from the groups Authentik reported for the signed-in person),
  * which agency a person belongs to (TAK Portal's user attributes; read access only),
  * the announcement checker and the text renderer (escape first; links https only;
    video links only for a short list of hosts),
  * the list of links a regular user may see (a whitelist: label, address, icon).

The portal is OFF unless `portal.json` says `"enabled": true`. A missing, empty or damaged
file means OFF.
"""

import base64
import html
import json
import os
import re
import secrets
import tempfile
import urllib.parse

PORTAL_VERSION = 1

# Authentik names (TAK Portal's group model): authentik-<ABBR>-AgencyAdmin, or
# authentik-<COUNTY>-<ABBR>-AgencyAdmin. Only the one-word short form can be read without
# TAK Portal's agency list; every other form is matched against that list.
# ✅ Authentik's own admin group is "authentik Admins" (app.py: CONSOLE_SSO_ADMIN_GROUP).
ADMIN_GROUP = 'authentik Admins'
AGENCY_ADMIN_RE = re.compile(r'authentik-([A-Za-z0-9_]{1,24})-AgencyAdmin')
# TAK Portal's abbreviation characters (letters, numbers, space, dash, underscore), trimmed.
AGENCY_RE = re.compile(r'[A-Za-z0-9_-](?:[A-Za-z0-9 _-]{0,62}[A-Za-z0-9_-])?')

MAX_TITLE = 120
MAX_BODY = 4000
MAX_BANNER_BYTES = 512 * 1024
MAX_PER_SCOPE = 50
STYLES = ('info', 'warn', 'urgent')
MAX_EPOCH = 4102444800  # 2100-01-01

# Links a regular user may be shown. Key = detect_modules() key. Value = (service key for the
# public name, label, material icon). Nothing else ever reaches the page.
PORTAL_LINKS = (
    ('takportal', 'takportal', 'TAK Portal', 'group'),
    ('cloudtak', 'cloudtak_map', 'CloudTAK', 'maps_home_work'),
    ('mediamtx', 'mediamtx', 'Video streams', 'visibility'),
    ('tak_video_restreamer', 'tak_video_restreamer', 'Video restreamer', 'visibility'),
    ('webodm', 'webodm', 'WebODM', 'flightsmode'),
    ('remote_assist', 'remote_assist', 'EUD Remote Assist', 'shield'),
    ('netbird', 'netbird', 'NetBird VPN', 'https'),
)
PORTAL_LINK_KEYS = frozenset(k for k, _s, _l, _i in PORTAL_LINKS)

VIDEO_HOSTS = ('youtube.com', 'www.youtube.com', 'm.youtube.com', 'youtu.be',
               'vimeo.com', 'www.vimeo.com')


# ---------------------------------------------------------------- store ----

def default_store():
    return {'version': PORTAL_VERSION, 'enabled': False,
            'global': {'announcements': []}, 'agencies': {}}


def _clean_store(raw):
    """Keep only the shape we know. `enabled` is true only for the JSON value true."""
    st = default_store()
    if not isinstance(raw, dict):
        return st
    st['enabled'] = raw.get('enabled') is True
    g = raw.get('global')
    if isinstance(g, dict) and isinstance(g.get('announcements'), list):
        st['global']['announcements'] = [a for a in g['announcements'] if isinstance(a, dict)]
    ag = raw.get('agencies')
    if isinstance(ag, dict):
        for abbr, blk in ag.items():
            if (is_agency(abbr) and isinstance(blk, dict)
                    and isinstance(blk.get('announcements'), list)):
                st['agencies'][abbr] = {'announcements': [a for a in blk['announcements']
                                                          if isinstance(a, dict)]}
    return st


def load_store(path):
    """The saved portal file, or the OFF default when it is missing, empty or damaged."""
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return _clean_store(json.load(f))
    except (OSError, ValueError):
        return default_store()


def save_store(path, store):
    """Atomic write, mode 600."""
    data = json.dumps(_clean_store(store), indent=2, sort_keys=True)
    d = os.path.dirname(path) or '.'
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.portal.', dir=d)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(data)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def is_enabled(store):
    return isinstance(store, dict) and store.get('enabled') is True


# ------------------------------------------------------------- agencies ----

def is_agency(abbr):
    """A usable agency abbreviation. 'global' is the everyone list, never an agency."""
    return (isinstance(abbr, str) and AGENCY_RE.fullmatch(abbr) is not None
            and abbr.lower() != 'global')


def clean_directory(rows):
    """TAK Portal's agency rows -> [{suffix, name, abbr, county}], or None when not read."""
    if not isinstance(rows, list):
        return None
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        suffix = str(r.get('suffix') or '').strip().lower()
        abbr = str(r.get('groupPrefix') or '').strip() or suffix
        if is_agency(abbr):
            out.append({'suffix': suffix, 'name': str(r.get('name') or '').strip().lower(),
                        'abbr': abbr, 'county': str(r.get('countyAbbrev') or '').strip()})
    return out


def admin_agencies(group_names, directory=None):
    """The agencies these groups administer. This is the only source of write access.

    A group name that fits two agencies (county X + abbreviation Y, and abbreviation X-Y)
    gives neither."""
    forms, known = {}, {}
    for a in directory or []:
        known[a['abbr'].lower()] = a['abbr']
        names = ['authentik-%s-agencyadmin' % a['abbr']]
        if a['county']:
            names.append('authentik-%s-%s-agencyadmin' % (a['county'], a['abbr']))
        for n in names:
            forms.setdefault(n.lower(), set()).add(a['abbr'])
    out = set()
    for n in group_names:
        hits = forms.get(n.lower())
        if hits:
            if len(hits) == 1:
                out.update(hits)
            continue
        m = AGENCY_ADMIN_RE.fullmatch(n)
        if m and is_agency(m.group(1)):
            out.add(known.get(m.group(1).lower(), m.group(1)))
    return sorted(out)


def member_agency(attributes, directory):
    """The abbreviation of the agency a person belongs to, or ''. Read access only.

    Same order as TAK Portal's resolveAgencySuffixFromUser: attribute `agency`, then
    `agency_name`, then `agency_abbreviation`. Its last step, a guess from the username, is
    left out: a wrong guess would show another agency's announcements."""
    if not isinstance(attributes, dict) or not directory:
        return ''

    def text(*keys):
        for k in keys:
            v = attributes.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip().lower()
        return ''

    for field, want in (('suffix', text('agency')), ('name', text('agency_name')),
                        ('abbr', text('agency_abbreviation', 'agencyAbbreviation',
                                      'agencyAbbr', 'agencyabbr'))):
        if want:
            hits = {a['abbr'] for a in directory if a[field].lower() == want}
            if len(hits) == 1:      # two agencies with one name: neither
                return hits.pop()
    return ''


# ---------------------------------------------------------------- roles ----

def role_from_user(user, directory=None):
    """(verdict, agencies) from one Authentik user object (core/users/ with include_groups).
    `agencies` are the ones the person administers; `directory` is clean_directory().

    verdict: 'admin' | 'agency_admin' | 'user' | 'denied' | 'unknown'.
    'denied' is a clear no (not a user, deactivated, service account). 'unknown' means the
    answer cannot be trusted (no group list): the caller opens nothing for it."""
    if not isinstance(user, dict) or user.get('is_active') is not True:
        return 'denied', []
    if str(user.get('type') or '') in ('service_account', 'internal_service_account'):
        return 'denied', []
    if user.get('is_superuser') is True:
        return 'admin', []
    groups = user.get('groups_obj')
    if not isinstance(groups, list):
        return 'unknown', []
    names = [g.get('name') for g in groups if isinstance(g, dict) and isinstance(g.get('name'), str)]
    if ADMIN_GROUP in names:
        return 'admin', []
    agencies = admin_agencies(names, directory)
    return ('agency_admin' if agencies else 'user'), agencies


def scope_for_write(role, agencies, requested):
    """Which block may this person write to? Returns 'global' or an agency abbreviation.

    The abbreviation comes from `agencies` (read from Authentik by the server), never from
    the request alone: `requested` must be one of them. Raises PermissionError otherwise."""
    requested = (requested or '').strip() if isinstance(requested, str) else ''
    if role == 'admin':
        if requested in ('', 'global'):
            return 'global'
        if is_agency(requested):
            return requested
        raise PermissionError('bad scope')
    if role == 'agency_admin':
        owned = [a for a in agencies or [] if is_agency(a)]
        if requested == '' and len(owned) == 1:
            return owned[0]
        if requested in owned:
            return requested
        raise PermissionError('not your agency')
    raise PermissionError('not allowed')


# ---------------------------------------------------------- announcements ----

# Every message a caller can see is written here. A route answers from this table by code, so the
# reply never carries the text of a caught exception (CodeQL py/stack-trace-exposure).
INPUT_ERRORS = {
    'bad_request': 'bad request',
    'bad_scope': 'bad scope',
    'bad_style': 'style must be info, warn or urgent',
    'bad_order': 'expire_at must be after publish_at',
    'banner_big': 'banner image is too big (max 512 KB)',
    'banner_b64': 'banner image is not valid base64',
    'banner_kind': 'banner image must be PNG, JPEG or WebP',
    'too_many': 'at most %d announcements per list' % MAX_PER_SCOPE,
}
for _f, _lim in (('title', MAX_TITLE), ('body', MAX_BODY)):
    INPUT_ERRORS['text:' + _f] = '%s must be text' % _f
    INPUT_ERRORS['required:' + _f] = '%s is required' % _f
    INPUT_ERRORS['long:' + _f] = '%s is too long (max %d)' % (_f, _lim)
    INPUT_ERRORS['control:' + _f] = '%s has control characters' % _f
for _f in ('publish_at', 'expire_at'):
    INPUT_ERRORS['time:' + _f] = '%s must be a time in seconds' % _f
    INPUT_ERRORS['range:' + _f] = '%s is out of range' % _f


class PortalInputError(ValueError):
    """A request field the portal refuses. `code` is a key of INPUT_ERRORS."""

    def __init__(self, code):
        super().__init__(INPUT_ERRORS[code])
        self.code = code


def input_error_text(code):
    """The fixed message for a code. An unknown code gives 'bad request'."""
    return INPUT_ERRORS.get(code, INPUT_ERRORS['bad_request'])


def _clean_text(s, limit, name, required=True):
    if not isinstance(s, str):
        raise PortalInputError('text:' + name)
    s = s.replace('\r\n', '\n').replace('\r', '\n').strip()
    if required and not s:
        raise PortalInputError('required:' + name)
    if len(s) > limit:
        raise PortalInputError('long:' + name)
    if re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', s):
        raise PortalInputError('control:' + name)
    return s


def _epoch(v, name):
    if v in (None, '', 0):
        return None
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise PortalInputError('time:' + name)
    v = int(v)
    if not 0 < v <= MAX_EPOCH:
        raise PortalInputError('range:' + name)
    return v


def image_kind(raw):
    """'png' | 'jpeg' | 'webp' from the first bytes, else ''. SVG is never accepted."""
    if raw[:8] == b'\x89PNG\r\n\x1a\n':
        return 'png'
    if raw[:3] == b'\xff\xd8\xff':
        return 'jpeg'
    if raw[:4] == b'RIFF' and raw[8:12] == b'WEBP':
        return 'webp'
    return ''


def check_banner(b64):
    """Validated base64 text or '' (no banner). Raises ValueError for anything else."""
    if b64 in (None, ''):
        return ''
    if not isinstance(b64, str) or len(b64) > MAX_BANNER_BYTES * 4 // 3 + 8:
        raise PortalInputError('banner_big')
    try:
        raw = base64.b64decode(b64, validate=True)
    except Exception:
        raise PortalInputError('banner_b64')
    if len(raw) > MAX_BANNER_BYTES:
        raise PortalInputError('banner_big')
    if not image_kind(raw):
        raise PortalInputError('banner_kind')
    return b64


def clean_announcement(raw, now=None):
    """The announcement the server will store, built field by field from the request.
    Unknown fields are dropped. Raises ValueError with a plain message."""
    if not isinstance(raw, dict):
        raise PortalInputError('bad_request')
    style = raw.get('style') or 'info'
    if style not in STYLES:
        raise PortalInputError('bad_style')
    pub = _epoch(raw.get('publish_at'), 'publish_at')
    exp = _epoch(raw.get('expire_at'), 'expire_at')
    if pub and exp and exp <= pub:
        raise PortalInputError('bad_order')
    return {
        'title': _clean_text(raw.get('title'), MAX_TITLE, 'title'),
        'body': _clean_text(raw.get('body', ''), MAX_BODY, 'body', required=False),
        'style': style,
        'pinned': raw.get('pinned') is True,
        'publish_at': pub,
        'expire_at': exp,
        'banner_image_b64': check_banner(raw.get('banner_image_b64')),
    }


def _block(store, scope, create=False):
    if scope == 'global':
        return store['global']
    if not is_agency(scope):
        raise PortalInputError('bad_scope')
    if create:
        return store['agencies'].setdefault(scope, {'announcements': []})
    return store['agencies'].get(scope)


def add_announcement(store, scope, ann, now):
    blk = _block(store, scope, create=True)
    if len(blk['announcements']) >= MAX_PER_SCOPE:
        raise PortalInputError('too_many')
    rec = dict(ann, id=secrets.token_hex(6), created_at=int(now))
    blk['announcements'].append(rec)
    return rec


def replace_announcement(store, scope, ann_id, ann):
    blk = _block(store, scope)
    for i, cur in enumerate((blk or {}).get('announcements', [])):
        if cur.get('id') == ann_id:
            rec = dict(ann, id=ann_id, created_at=cur.get('created_at') or 0)
            blk['announcements'][i] = rec
            return rec
    return None


def delete_announcement(store, scope, ann_id):
    blk = _block(store, scope)
    if not blk:
        return False
    before = len(blk['announcements'])
    blk['announcements'] = [a for a in blk['announcements'] if a.get('id') != ann_id]
    return len(blk['announcements']) != before


def _live(a, now):
    pub, exp = a.get('publish_at'), a.get('expire_at')
    if pub and now < pub:
        return False
    if exp and now >= exp:
        return False
    return True


def banner_src(a):
    b64 = a.get('banner_image_b64') or ''
    if not b64:
        return ''
    try:
        kind = image_kind(base64.b64decode(b64, validate=True))
    except Exception:
        return ''
    return f'data:image/{kind};base64,{b64}' if kind else ''


def public_view(a, scope, now=None):
    """What the page may get for one announcement. The body is already safe HTML."""
    return {'id': str(a.get('id') or ''), 'scope': scope, 'title': str(a.get('title') or ''),
            'body_html': render_body(str(a.get('body') or '')),
            'style': a.get('style') if a.get('style') in STYLES else 'info',
            'pinned': a.get('pinned') is True, 'banner_src': banner_src(a),
            'publish_at': a.get('publish_at'), 'expire_at': a.get('expire_at'),
            'created_at': a.get('created_at') or 0}


def visible_announcements(store, agencies, now, include_unpublished=False):
    """Global announcements plus those of the agencies in `agencies` (the ones the person
    belongs to or administers), live now, pinned first, then newest first. TAK Portal treats
    abbreviations without regard to case, so this does too."""
    out = []
    scopes = [('global', store['global'])]
    wanted = {a.lower() for a in agencies or [] if is_agency(a)}
    scopes += [(abbr, blk) for abbr, blk in sorted(store['agencies'].items())
               if abbr.lower() in wanted]
    for scope, blk in scopes:
        for a in blk.get('announcements', []):
            if include_unpublished or _live(a, now):
                out.append(public_view(a, scope))
    out.sort(key=lambda v: (not v['pinned'], -int(v['created_at'] or 0)))
    return out


def manageable_announcements(store, role, agencies, now):
    """For the authoring list: everything the person may edit, drafts and expired included."""
    if role == 'admin':
        scopes = [('global', store['global'])] + sorted(store['agencies'].items())
    elif role == 'agency_admin':
        scopes = [(a, store['agencies'][a]) for a in sorted(set(agencies or []))
                  if a in store['agencies']]
    else:
        return []
    out = []
    for scope, blk in scopes:
        for a in blk.get('announcements', []):
            v = public_view(a, scope)
            v['raw_body'] = str(a.get('body') or '')
            v['live'] = _live(a, now)
            out.append(v)
    return out


# ------------------------------------------------------------- rendering ----

_LINK_RE = re.compile(r'\[([^\]\n]{1,200})\]\((https://[^\s()<>]{1,500})\)')
_BOLD_RE = re.compile(r'\*\*([^*\n]{1,300})\*\*')
_ITAL_RE = re.compile(r'(?<![*\w])\*([^*\n]{1,300})\*(?![*\w])')
_VIDEO_RE = re.compile(r'!video\((https://[^\s()<>]{1,300})\)')


def safe_https_url(url):
    """The URL (unescaped text) when it is https with a host and no user info, else ''."""
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return ''
    if u.scheme != 'https' or not u.hostname or u.username or u.password:
        return ''
    if re.search(r'[\x00-\x20\x7f"\'<>\\`]', url):
        return ''
    return url


def video_url(url):
    """A canonical watch address for an allowed video host, else ''."""
    url = safe_https_url(url)
    if not url:
        return ''
    u = urllib.parse.urlsplit(url)
    host = (u.hostname or '').lower()
    if host not in VIDEO_HOSTS:
        return ''
    if host == 'youtu.be':
        vid = u.path.strip('/').split('/')[0]
    elif host == 'youtube.com' or host.endswith('.youtube.com'):
        vid = (urllib.parse.parse_qs(u.query).get('v') or [''])[0]
    else:
        vid = u.path.strip('/').split('/')[0]
        if not vid.isdigit():
            return ''
        return f'https://vimeo.com/{vid}'
    if not re.fullmatch(r'[A-Za-z0-9_-]{6,20}', vid or ''):
        return ''
    return f'https://www.youtube.com/watch?v={vid}'


def _inline(text):
    """Escape everything, then add the few tags we allow. Links are held out while bold and
    italic run, so a `*` inside an address cannot open a tag inside the attribute."""
    held = []

    def hold(m):
        label, raw_url = m.group(1), html.unescape(m.group(2))
        url = safe_https_url(raw_url)
        if not url:
            return m.group(0)
        held.append('<a href="%s" target="_blank" rel="noopener noreferrer nofollow">%s</a>'
                    % (html.escape(url, quote=True), label))
        return '\x00%d\x00' % (len(held) - 1)

    def hold_video(m):
        url = video_url(html.unescape(m.group(1)))
        if not url:
            return m.group(0)
        held.append('<a class="portal-video" href="%s" target="_blank" '
                    'rel="noopener noreferrer nofollow">&#9654; Watch video</a>'
                    % html.escape(url, quote=True))
        return '\x00%d\x00' % (len(held) - 1)

    t = html.escape(text, quote=True)
    t = _VIDEO_RE.sub(hold_video, t)
    t = _LINK_RE.sub(hold, t)
    t = _BOLD_RE.sub(r'<strong>\1</strong>', t)
    t = _ITAL_RE.sub(r'<em>\1</em>', t)
    return re.sub(r'\x00(\d+)\x00', lambda m: held[int(m.group(1))], t)


def render_body(text):
    """Markdown subset -> safe HTML: paragraphs, `- ` lists, **bold**, *italic*,
    [label](https://...), !video(https://youtu.be/ID). All other text is escaped.
    NUL bytes never reach here (clean_announcement refuses them), but strip them anyway."""
    text = (text or '').replace('\x00', '')
    out, items = [], []

    def flush_list():
        if items:
            out.append('<ul>' + ''.join('<li>%s</li>' % _inline(i) for i in items) + '</ul>')
            items.clear()

    para = []

    def flush_para():
        if para:
            out.append('<p>%s</p>' % '<br>'.join(_inline(p) for p in para))
            para.clear()

    for line in text.split('\n'):
        s = line.strip()
        if not s:
            flush_list()
            flush_para()
        elif s.startswith('- '):
            flush_para()
            items.append(s[2:].strip())
        else:
            flush_list()
            para.append(s)
    flush_list()
    flush_para()
    return ''.join(out)


# ----------------------------------------------------------------- links ----

def build_links(installed, url_of):
    """The whitelist payload: [{key, label, url, icon}]. `installed` maps a detect_modules()
    key to True/False; `url_of(service_key)` gives the public https address or ''.
    A module that is not installed, or has no public name, is left out."""
    out = []
    for mod_key, svc_key, label, icon in PORTAL_LINKS:
        if installed.get(mod_key) is not True:
            continue
        url = safe_https_url(url_of(svc_key) or '')
        if url:
            out.append({'key': mod_key, 'label': label, 'url': url, 'icon': icon})
    return out
