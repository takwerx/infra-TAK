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
"""Wazuh alerts in plain words (ops #1421, phase 2 step 2d-a).

Pure Python, no I/O. `explain()` turns one Wazuh alert (rule id, level, rule text, rule groups) into four
short lines the operator can read: what happened, why it matters, what to do, and a priority.

Look-up order (first hit wins): the exact rule id, then a pattern in Wazuh's rule text, then the rule
group, then Wazuh's own words. There is no AI model. Every sentence the page shows comes from the tables
below, never from log text. The only outside text that passes through is Wazuh's rule description and the
agent name, both cleaned and capped (`clean`).

Priority: 1 = look first, 2 = check soon, 3 = routine. The table gives a priority, and the alert's level can
only RAISE it, never lower it (`_floor`): level 12 and up is always priority 1, level 10 and up is at least
priority 2. So a wrong table entry can never hide a severe alert. "Nothing to do" is used only on the
explicit list `NOTHING_TO_DO` (ids that are normal on a working server).

Rule ids and groups below: CHECK each one against the pinned 4.14.11 ruleset on a box before the module is
un-hidden (`grep -rn 'rule id="ID"' /var/ossec/ruleset/rules` in the manager container). A wrong id only
means the alert falls through to the group or Wazuh's words; it is never wrong advice about another id.
"""

import re
import unicodedata

PRIORITY_NAMES = {1: 'Look first', 2: 'Check soon', 3: 'Routine'}

# Characters that change how text looks or reads without being visible: controls (Cc), format characters
# (Cf: zero width, left-to-right and right-to-left marks and overrides, isolates, BOM), line and paragraph
# separators (Zl, Zp) and private use (Co). Removed from every outside string.
_BAD_CATEGORIES = ('Cc', 'Cf', 'Zl', 'Zp', 'Co', 'Cs', 'Cn')


def clean(value, cap):
    """Outside text for the page: a plain string, no hidden or direction characters, one line, capped."""
    if value is None:
        return ''
    s = value if isinstance(value, str) else str(value)
    s = ''.join(' ' if ch in '\t\n\r' else ch for ch in s)
    s = ''.join(ch for ch in s if unicodedata.category(ch) not in _BAD_CATEGORIES)
    s = re.sub(r' {2,}', ' ', s).strip()
    return s[:cap]


def _row(kind, title, what, why, todo, priority):
    return {'kind': kind, 'title': title, 'what': what, 'why': why, 'todo': todo, 'priority': priority}


# ── 1. exact rule id ─────────────────────────────────────────────────────────────
BY_ID = {
    # watched files (file-change watch, group syscheck)
    '550': _row('file', 'A watched file changed',
                'A file that Wazuh watches has new content.',
                'Changes to system files can be an update, or a break-in.',
                'If you did not change it or update the server, find out who did.', 2),
    '553': _row('file', 'A watched file was deleted',
                'A file that Wazuh watches is gone.',
                'An attacker can delete a file to hide traces. An update can also remove it.',
                'If you did not remove it or update the server, find out who did.', 2),
    '554': _row('file', 'A new file in a watched folder',
                'A new file appeared in a folder that Wazuh watches.',
                'New files in system folders are normal after an update, and rare otherwise.',
                'If you did not install anything, check what the file is.', 2),
    '513': _row('rootcheck', 'Wazuh found a sign of a hidden attack tool',
                'The rootkit check found something that looks wrong.',
                'Some attack tools hide from normal tools. The check can also be wrong.',
                'Open the details and check the named file or process on that server.', 1),
    '510': _row('rootcheck', 'Wazuh found a sign of a hidden attack tool',
                'The rootkit check found something that looks wrong.',
                'Some attack tools hide from normal tools. The check can also be wrong.',
                'Open the details and check the named file or process on that server.', 1),
    # sign-in guessing on SSH
    '5710': _row('login', 'Sign-in with a user name that does not exist',
                 'Someone tried to sign in over SSH with a user name this server does not have.',
                 'Programs on the internet try common names all day. It is a sign that SSH is reachable from outside.',
                 'One or two are normal. Many in a row is guessing. Check that only keys, not passwords, work for SSH.', 3),
    '5716': _row('login', 'A failed SSH sign-in',
                 'Someone gave a wrong password or key for SSH.',
                 'A single failure is often a typing mistake. Many in a row is guessing.',
                 'If you know the user, nothing to do. If many come from one address, block that address.', 3),
    '5712': _row('login', 'Many failed SSH sign-ins in a short time',
                 'Someone tried to guess an SSH password many times.',
                 'A guess that works gives full control of the server.',
                 'Check that SSH accepts keys only. Block the address that sends the guesses.', 1),
    '5763': _row('login', 'Many failed SSH sign-ins in a short time',
                 'Someone tried to guess an SSH password many times.',
                 'A guess that works gives full control of the server.',
                 'Check that SSH accepts keys only. Block the address that sends the guesses.', 1),
    # sudo
    '5402': _row('admin', 'A user became root with sudo',
                 'A user ran a command as root.',
                 'This is normal when an administrator works on the server.',
                 'Nothing to do if you know who it was.', 3),
    '5403': _row('admin', 'A user used sudo for the first time',
                 'A user ran a root command for the first time.',
                 'A new user with root rights can be a new administrator, or an attacker.',
                 'Check that you know this user.', 2),
    # packages (common after every update of a TAK box)
    '2902': _row('package', 'A package was installed',
                 'A software package was installed on the server.',
                 'Normal during an update. If nobody updated the server, it can be an attacker.',
                 'Nothing to do if you updated or installed software.', 3),
    '2903': _row('package', 'A package was removed',
                 'A software package was removed from the server.',
                 'Normal during an update. If nobody updated the server, it can be an attacker.',
                 'Nothing to do if you updated or removed software.', 3),
    '2904': _row('package', 'A package install did not finish',
                 'A package was left half installed.',
                 'The software may not work, and the next update can fail.',
                 'Finish it on the server: sudo dpkg --configure -a', 2),
    # sessions
    '5501': _row('session', 'A user signed in',
                 'A user opened a login session.',
                 'Normal when you or your team work on the server.',
                 'Nothing to do if you know the user.', 3),
    '5502': _row('session', 'A user signed out',
                 'A user closed a login session.',
                 'Normal when you or your team work on the server.',
                 'Nothing to do.', 3),
    # Wazuh itself
    '222': _row('wazuh', 'The Wazuh watcher could not restart',
                'The Wazuh agent on a server did not restart after a new setting.',
                'That server may send no alerts until it runs again.',
                'Check the agent on that server and restart it.', 2),
}

# ids on which "Nothing to do" is the honest answer; the test checks this list against BY_ID
NOTHING_TO_DO = frozenset({'5402', '5501', '5502', '2902', '2903'})

# ── 2. pattern in Wazuh's rule text (case does not matter) ───────────────────────
BY_PATTERN = (
    (re.compile(r'brute force|multiple (?:failed|authentication)|too many (?:failed|authentication)', re.I),
     _row('login', 'Many failed sign-ins in a short time',
          'Someone tried to guess a password many times.',
          'A guess that works gives access to the server or to a service on it.',
          'Check which service it is. Block the address that sends the guesses.', 1)),
    (re.compile(r'authentication fail|failed (?:log ?on|login|password|attempt)|invalid user|non-existent user|'
                r'login failed', re.I),
     _row('login', 'A failed sign-in',
          'Someone gave a wrong password or user name.',
          'A single failure is often a typing mistake. Many in a row is guessing.',
          'If you know the user, nothing to do. If many come from one address, block that address.', 3)),
    (re.compile(r'log(?:s)? (?:file )?(?:was |were )?(?:cleared|deleted|truncated)|audit log.*(?:cleared|stopped)', re.I),
     _row('tamper', 'A log file was cleared',
          'A log file on a server was emptied or removed.',
          'Attackers clear logs to hide what they did.',
          'Check who did it. Look at the other logs of that server.', 1)),
)

# ── 3. rule group (Wazuh's own labels; the first group in this order that matches wins) ─
BY_GROUP = (
    ('rootcheck', _row('rootcheck', 'Wazuh found a sign of a hidden attack tool',
                       'The rootkit check found something that looks wrong.',
                       'Some attack tools hide from normal tools. The check can also be wrong.',
                       'Open the details and check the named file or process on that server.', 1)),
    ('logs_cleared', _row('tamper', 'A log file was cleared',
                          'A log file on a server was emptied or removed.',
                          'Attackers clear logs to hide what they did.',
                          'Check who did it. Look at the other logs of that server.', 1)),
    ('attack', _row('attack', 'A sign of an attack',
                    'Wazuh matched a pattern that attackers use.',
                    'It may be a real attack or a harmless scan.',
                    'Open the details. Check the server and the address that sent it.', 2)),
    ('web_scan', _row('attack', 'Someone scanned the web server',
                      'A program asked a web server for many pages that do not exist.',
                      'Scans look for weak spots. They are common on the internet.',
                      'A few are normal. Many from one address: block it.', 3)),
    ('authentication_failures', _row('login', 'Many failed sign-ins in a short time',
                                     'Someone tried to guess a password many times.',
                                     'A guess that works gives access to the server or to a service on it.',
                                     'Check which service it is. Block the address that sends the guesses.', 1)),
    ('authentication_failed', _row('login', 'A failed sign-in',
                                   'Someone gave a wrong password or user name.',
                                   'A single failure is often a typing mistake. Many in a row is guessing.',
                                   'If you know the user, nothing to do. If many come from one address, block it.', 3)),
    ('invalid_login', _row('login', 'A failed sign-in',
                           'Someone gave a user name that does not exist.',
                           'Programs on the internet try common names all day.',
                           'One or two are normal. Many in a row is guessing.', 3)),
    ('adduser', _row('account', 'A user account was added',
                     'A new user account exists on a server.',
                     'A new account can be a new teammate, or a way for an attacker to come back.',
                     'Check that you know this account.', 2)),
    ('account_changed', _row('account', 'A user account changed',
                             'A user account on a server was changed.',
                             'Account changes can give someone more rights.',
                             'Check that you know who changed it.', 2)),
    ('group_changed', _row('account', 'A user group changed',
                           'The members of a group on a server changed.',
                           'Group changes can give someone more rights.',
                           'Check that you know who changed it.', 2)),
    ('syscheck', _row('file', 'A watched file changed',
                      'A file that Wazuh watches changed.',
                      'Changes to system files can be an update, or a break-in.',
                      'If you did not change it or update the server, find out who did.', 2)),
    ('sca', _row('checklist', 'Security checklist result',
                 'The security checklist (CIS) found a setting that differs from the guide.',
                 'Each item is a hardening step. Most are not urgent.',
                 'Not urgent. Read the item when you harden the server.', 3)),
    ('dpkg', _row('package', 'A package change',
                  'Software was installed, removed or changed on a server.',
                  'Normal during an update. If nobody updated the server, check it.',
                  'Check that you updated or installed software.', 3)),
    ('sudo', _row('admin', 'A user ran a command as root',
                  'A user used sudo.',
                  'Normal when an administrator works on the server.',
                  'Check that you know who it was.', 3)),
    ('pam', _row('session', 'A sign-in event',
                 'A user session opened or closed.',
                 'Normal when people work on the server.',
                 'Check that you know the user.', 3)),
)

MAX_GROUPS = 8


def _floor(level):
    """Lowest number (most urgent) the level forces. 99 means the level forces nothing."""
    if level >= 12:
        return 1
    if level >= 10:
        return 2
    return 99


def _level_priority(level):
    """Priority for a rule we know nothing about: the level alone decides."""
    if level >= 12:
        return 1
    if level >= 7:
        return 2
    return 3


def explain(rule_id, level, description, groups):
    """One alert in plain words. Inputs are already cleaned. Returns a dict with kind, title, what, why,
    todo, priority, source ('id', 'pattern', 'group' or 'wazuh'). Never raises."""
    rid = rule_id if isinstance(rule_id, str) else ''
    lvl = level if isinstance(level, int) and not isinstance(level, bool) else 0
    desc = description if isinstance(description, str) else ''
    grp = [g for g in (groups or []) if isinstance(g, str)]

    hit, source = BY_ID.get(rid), 'id'
    if hit is None:
        for pat, row in BY_PATTERN:
            if pat.search(desc):
                hit, source = row, 'pattern'
                break
    if hit is None:
        for name, row in BY_GROUP:
            if name in grp:
                hit, source = row, 'group'
                break
    if hit is None:
        return {'kind': 'other', 'title': 'Wazuh raised an alert', 'what': desc or 'No description.',
                'why': 'Wazuh rated it %d on a scale of 0 to 15. This page has no plain text for this rule yet.' % lvl,
                'todo': 'Open the details. If you do not know why it happened, check the server named in the row.',
                'priority': _level_priority(lvl), 'source': 'wazuh'}
    out = dict(hit)
    out['priority'] = min(hit['priority'], _floor(lvl))
    out['source'] = source
    # "Nothing to do" is only honest on the explicit list, and never when the level says look.
    if out['priority'] < hit['priority'] and out['todo'].startswith('Nothing to do'):
        out['todo'] = 'Open the details. Wazuh rated this higher than normal.'
    return out
