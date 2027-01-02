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
"""Wazuh severe-alert email (ops #1421, phase 2 step 2d-b). Pure Python: no I/O, no clock, no network.

The mail goes through the Guard Dog path (Email Relay on localhost:25) to the Guard Dog alert address.
This file only decides WHAT to mail and WHAT the mail says:

  * Only priority 1 alerts ("Look first") are mailed. `wazuh_alerts` makes level 12 and up priority 1 always.
  * The body is built from the infra-TAK rule table sentences. Wazuh's own rule text, `full_log`, callsigns
    and client addresses never enter the mail. The few outside values (server name, rule id, level, time)
    are cut down to a small safe alphabet, so no line break, direction mark or link can come in with them.
  * Plain text, no links. A subject has only our words, a number and the server name.
  * Caps (fleet constants): 1 mail per 15 minutes, 8 alerts per mail, 6 mails per day.
"""

import hashlib
import math
import re

MIN_GAP_S = 900            # one mail per 15 minutes
PER_MAIL = 8               # alerts listed in one mail
PER_DAY = 6                # mails per day
PER_DAY_NEW = 3            # extra mails per day, only for a kind of alert (rule + server) not mailed today
MAX_PAIRS = 60             # kinds remembered for the day
VIEW_FULL = 190            # the broker shows at most 200 lines; this many means the view is full
NOTE_GAP = ('Some alerts may have been missed: more alerts came in since the last look than this console can '
            'read at once. Open the Wazuh server page in the infra-TAK console and look at the full list.')
NOTE_DROPPED = 'Some alert lines were too long to read here. Open the Wazuh server page and look at the full list.'
NOTE_RESERVE = ('The daily mail limit was reached. This mail lists only alerts of a kind not mailed today. '
                'Open the Wazuh server page for the rest.')
SEEN_KEEP = 600            # alert ids remembered; the broker hands us at most 200 lines
STATE_VERSION = 1

_NAME_OK = re.compile(r'[^A-Za-z0-9._-]')
_TIME_OK = re.compile(r'[^0-9T:.+\-Z ]')
_ID_OK = re.compile(r'[^0-9.]')


def safe_token(value, cap=64):
    """Letters, digits, dot, dash, underscore only; anything else becomes '?'. Never a line break."""
    s = value if isinstance(value, str) else ('' if value is None else str(value))
    return _NAME_OK.sub('?', s)[:cap]


def safe_time(value):
    s = value if isinstance(value, str) else ''
    return _TIME_OK.sub('', s)[:40]


def safe_number(value, cap=12):
    s = value if isinstance(value, str) else ('' if value is None else str(value))
    return _ID_OK.sub('', s)[:cap]


def alert_key(row):
    """A stable name for one alert row. The Wazuh alert id when it has one, else time, rule and agent."""
    i = safe_number(row.get('id'), 40)
    if i:
        return 'i' + i
    return 't%s|%s|%s' % (safe_time(row.get('time')), safe_number(row.get('rule')), safe_token(row.get('agent'), 64))


def new_state():
    return {'v': STATE_VERSION, 'init': False, 'seen': [], 'last_mail': 0.0, 'day': '', 'day_count': 0,
            'held_key': '', 'cap_notice': '', 'pairs': [], 'extra': 0}


def load_state(raw):
    """A state from stored JSON. Anything wrong gives a fresh one, which only sends nothing on the next
    sweep (it records the start line first). Never raises."""
    if not isinstance(raw, dict) or raw.get('v') != STATE_VERSION:
        return new_state()
    seen = raw.get('seen')
    if not isinstance(seen, list) or not all(isinstance(x, str) and len(x) <= 160 for x in seen):
        return new_state()
    try:
        last = float(raw.get('last_mail', 0.0))
        cnt = int(raw.get('day_count', 0))
        extra = int(raw.get('extra', 0))
    except (TypeError, ValueError, OverflowError):
        return new_state()
    if not math.isfinite(last):          # NaN and Infinity are not times
        return new_state()
    day = raw.get('day')
    if not isinstance(day, str) or len(day) > 10 or not isinstance(raw.get('init'), bool):
        return new_state()
    pairs = raw.get('pairs')
    if not isinstance(pairs, list) or not all(isinstance(x, str) and len(x) <= 160 for x in pairs):
        pairs = []
    held, notice = raw.get('held_key'), raw.get('cap_notice')
    return {'v': STATE_VERSION, 'init': raw['init'], 'seen': seen[-SEEN_KEEP:], 'last_mail': last,
            'day': day, 'day_count': max(0, cnt),
            'held_key': held if isinstance(held, str) and len(held) <= 40 else '',
            'cap_notice': notice if isinstance(notice, str) and len(notice) <= 10 else '',
            'pairs': pairs[-MAX_PAIRS:], 'extra': max(0, extra)}


def severe(rows):
    """The rows to mail about: priority 1 only, newest first as given."""
    return [r for r in (rows or []) if isinstance(r, dict) and r.get('priority') == 1]


def pair_key(row):
    """One kind of alert: the rule on one server."""
    return '%s|%s' % (safe_number(row.get('rule')), safe_token(row.get('agent'), 64))


def set_key(rows, gap=False):
    """A short name for a set of alerts to mail, so one held set is not offered to Guard Dog again each sweep."""
    h = hashlib.sha1('\n'.join(sorted(alert_key(r) for r in rows or [])).encode('utf-8', 'replace'))
    return ('g' if gap else 'a') + h.hexdigest()[:30]


def missed(state, rows, truncated=False):
    """True when the view of the alerts moved past everything we remembered: more alerts came in since the
    last look than this console can see, so a severe alert may have left the view without a mail (Security,
    2d-b item 1). The view is full when it holds about 200 lines, or when the broker says it cut the file
    short (`truncated`: the byte limit, which long lines reach well before 200 lines)."""
    st = load_state(state)
    keys = {alert_key(r) for r in (rows or []) if isinstance(r, dict)}
    full = len(keys) >= VIEW_FULL or bool(truncated)
    return bool(st['init'] and st['seen'] and keys and full and not (keys & set(st['seen'])))


def _new_day(st, today):
    if st['day'] != today:
        st['day'], st['day_count'], st['extra'], st['pairs'], st['cap_notice'] = today, 0, 0, [], ''


def decide(state, rows, now, today, truncated=False):
    """What to do for this sweep. Returns (action, rows_to_mail, new_state).

    action: 'init' (first sweep: remember what is there, send nothing), 'nothing', 'wait' (inside the 15
    minutes), 'day-cap', 'cap-notice' (the one "limit reached" mail of the day), or 'send'. At the day cap
    a 'send' lists only kinds of alert (rule + server) not mailed today, up to PER_DAY_NEW times. The state
    returned is what to store NOW; after a successful send the caller uses `after_send`."""
    st = load_state(state)
    keys = [alert_key(r) for r in (rows or []) if isinstance(r, dict)]
    if not st['init']:
        st['init'] = True
        st['seen'] = keys[-SEEN_KEEP:]
        return 'init', [], st
    seen = set(st['seen'])
    fresh = [r for r in severe(rows) if alert_key(r) not in seen]
    gap = missed(st, rows, truncated)
    if not fresh and not gap:
        # nothing severe: remember the view, so a long quiet spell is not mistaken for a gap
        st['seen'] = sorted(seen | set(keys))[-SEEN_KEEP:]
        return 'nothing', [], st
    _new_day(st, today)
    if now - st['last_mail'] < MIN_GAP_S and now >= st['last_mail']:
        return 'wait', fresh, st
    if st['day_count'] >= PER_DAY:
        novel = [r for r in fresh if pair_key(r) not in st['pairs']]
        if novel and st['extra'] < PER_DAY_NEW:
            return 'send', novel, st
        if st['cap_notice'] != today:
            return 'cap-notice', fresh, st
        return 'day-cap', fresh, st
    return 'send', fresh, st


def after_send(state, rows, fresh, now, today):
    """State after a mail went out: every alert in view is remembered, so the ones we left out of the list
    ("and N more") are not mailed again."""
    st = load_state(state)
    st['seen'] = sorted(set(st['seen']) | {alert_key(r) for r in (rows or []) if isinstance(r, dict)})[-SEEN_KEEP:]
    st['last_mail'] = float(now)
    _new_day(st, today)
    if st['day_count'] >= PER_DAY:
        st['extra'] += 1
    else:
        st['day_count'] += 1
    st['pairs'] = (st['pairs'] + [pair_key(r) for r in (fresh or []) if isinstance(r, dict)])[-MAX_PAIRS:]
    st['held_key'] = ''
    return st


def after_cap_notice(state, now, today):
    st = load_state(state)
    _new_day(st, today)
    st['last_mail'] = float(now)
    st['cap_notice'] = today
    st['held_key'] = ''
    return st


def cap_subject(ident):
    return 'Wazuh: daily alert mail limit reached on %s' % (safe_token(ident, 80) or 'your server')


def cap_body(ident):
    return '\n'.join([
        'Wazuh alert mail from %s reached its limit of %d mails today.' % (safe_token(ident, 80) or 'your server', PER_DAY),
        '',
        'More alerts may follow. Until tomorrow (UTC) this console mails only up to %d more mails, and only about '
        'a kind of alert it has not mailed today.' % PER_DAY_NEW,
        'Open the Wazuh server page in the infra-TAK console to see every alert.',
        'This mail uses the Guard Dog alert address and its pause setting.'])


def subject(count, ident):
    n = int(count)
    if n == 0:
        return 'Wazuh: some alerts may have been missed on %s' % (safe_token(ident, 80) or 'your server')
    return 'Wazuh: %d alert%s to look at first on %s' % (n, '' if n == 1 else 's', safe_token(ident, 80) or 'your server')


def _one(i, r):
    lvl = r.get('level')
    lvl = lvl if isinstance(lvl, int) and not isinstance(lvl, bool) else 0
    rid = safe_number(r.get('rule'))
    if r.get('source') == 'wazuh':
        # no plain text for this rule yet: say only what we know. Wazuh's own words are not mailed.
        title = 'Wazuh raised a serious alert'
        what = 'Wazuh rated it %d on a scale of 0 to 15. This console has no plain text for rule %s yet.' % (lvl, rid or '?')
        why = 'A rating this high means Wazuh thinks something needs attention.'
        todo = 'Open the Wazuh server page and read the alert details.'
    else:
        title, what = str(r.get('title') or ''), str(r.get('what') or '')
        why, todo = str(r.get('why') or ''), str(r.get('todo') or '')
    return [
        '%d. %s' % (i, title),
        '   What happened: %s' % what,
        '   Why it matters: %s' % why,
        '   What to do: %s' % todo,
        # dots are written [.] so a mail program does not turn a host name into a link
        '   Server: %s. Wazuh rule %s, level %d. Time: %s' % (
            safe_token(r.get('agent')).replace('.', '[.]') or '?', rid or '?', lvl, safe_time(r.get('time')) or '?'),
        '',
    ]


def body(rows, ident, notes=()):
    """The plain-text mail. `rows` are severe rows, newest first. `notes` are fixed sentences from this file."""
    n = len(rows)
    shown = rows[:PER_MAIL]
    who = safe_token(ident, 80) or 'your server'
    out = (['Wazuh found %d alert%s that need a look first on %s.' % (n, '' if n == 1 else 's', who), ''] if n
           else ['Wazuh may have missed some alerts on %s.' % who, ''])
    for i, r in enumerate(shown, 1):
        out.extend(_one(i, r))
    if n > len(shown):
        out.append('And %d more. Open the Wazuh server page in the infra-TAK console to see them.' % (n - len(shown)))
        out.append('')
    for note in notes:
        if note in (NOTE_GAP, NOTE_DROPPED, NOTE_RESERVE):
            out.extend([note, ''])
    out.append('Open the Wazuh server page in the infra-TAK console for the full list.')
    out.append('This mail uses the Guard Dog alert address and its pause setting. It is sent at most once every '
               '15 minutes.')
    return '\n'.join(out)
