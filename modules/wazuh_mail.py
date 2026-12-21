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

import re

MIN_GAP_S = 900            # one mail per 15 minutes
PER_MAIL = 8               # alerts listed in one mail
PER_DAY = 6                # mails per day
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
    return {'v': STATE_VERSION, 'init': False, 'seen': [], 'last_mail': 0.0, 'day': '', 'day_count': 0}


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
    except (TypeError, ValueError, OverflowError):
        return new_state()
    day = raw.get('day')
    if not isinstance(day, str) or len(day) > 10 or not isinstance(raw.get('init'), bool):
        return new_state()
    return {'v': STATE_VERSION, 'init': raw['init'], 'seen': seen[-SEEN_KEEP:], 'last_mail': last,
            'day': day, 'day_count': max(0, cnt)}


def severe(rows):
    """The rows to mail about: priority 1 only, newest first as given."""
    return [r for r in (rows or []) if isinstance(r, dict) and r.get('priority') == 1]


def decide(state, rows, now, today):
    """What to do for this sweep. Returns (action, rows_to_mail, new_state).

    action: 'init' (first sweep: remember what is there, send nothing), 'nothing', 'wait' (inside the 15
    minutes), 'day-cap', or 'send'. The state returned is what to store NOW; after a successful send the
    caller uses `after_send`."""
    st = load_state(state)
    keys = [alert_key(r) for r in (rows or []) if isinstance(r, dict)]
    if not st['init']:
        st['init'] = True
        st['seen'] = keys[-SEEN_KEEP:]
        return 'init', [], st
    seen = set(st['seen'])
    fresh = [r for r in severe(rows) if alert_key(r) not in seen]
    # keep the memory in step with what the broker shows, so it never grows
    if not fresh:
        return 'nothing', [], st
    if st['day'] != today:
        st['day'], st['day_count'] = today, 0
    if now - st['last_mail'] < MIN_GAP_S and now >= st['last_mail']:
        return 'wait', fresh, st
    if st['day_count'] >= PER_DAY:
        return 'day-cap', fresh, st
    return 'send', fresh, st


def after_send(state, rows, fresh, now, today):
    """State after a mail went out: every alert in view is remembered, so the ones we left out of the list
    ("and N more") are not mailed again."""
    st = load_state(state)
    st['seen'] = sorted(set(st['seen']) | {alert_key(r) for r in (rows or []) if isinstance(r, dict)})[-SEEN_KEEP:]
    st['last_mail'] = float(now)
    if st['day'] != today:
        st['day'], st['day_count'] = today, 0
    st['day_count'] += 1
    return st


def subject(count, ident):
    n = int(count)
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
        '   Server: %s. Wazuh rule %s, level %d. Time: %s' % (safe_token(r.get('agent')) or '?', rid or '?', lvl,
                                                              safe_time(r.get('time')) or '?'),
        '',
    ]


def body(rows, ident):
    """The plain-text mail. `rows` are severe rows, newest first."""
    n = len(rows)
    shown = rows[:PER_MAIL]
    out = ['Wazuh found %d alert%s that need a look first on %s.' % (n, '' if n == 1 else 's',
                                                                      safe_token(ident, 80) or 'your server'), '']
    for i, r in enumerate(shown, 1):
        out.extend(_one(i, r))
    if n > len(shown):
        out.append('And %d more. Open the Wazuh server page in the infra-TAK console to see them.' % (n - len(shown)))
        out.append('')
    out.append('Open the Wazuh server page in the infra-TAK console for the full list.')
    out.append('This mail uses the Guard Dog alert address and its pause setting. It is sent at most once every '
               '15 minutes.')
    return '\n'.join(out)
