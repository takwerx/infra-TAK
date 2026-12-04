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
"""Per-module "hands off" switch (ops #1273, public #739).

With the switch ON for a module, infra-TAK does not change that module on its own: no
post-update auto-deploy, no startup heal or converge steps for it, and Guard Dog does not restart
it (Guard Dog still looks, and still mails). A button the operator presses on the module's own page
still works: the switch stops what runs without anyone asking.

Pure helpers only (no import from app.py). settings.json holds the list under `hands_off_modules`;
Guard Dog's shell scripts read the same names from /var/lib/takguard/hands-off (written by the
console, see app.py `_hands_off_sync_guarddog`).
"""

SETTINGS_KEY = 'hands_off_modules'
GUARDDOG_FILE = '/var/lib/takguard/hands-off'

# key -> the name on the page. The three the operator asked about first; a module is added by
# adding it here AND wiring its automatic paths in app.py.
MODULES = {'authentik': 'Authentik', 'takportal': 'TAK Portal', 'cloudtak': 'CloudTAK'}


def current(settings):
    """The set of module keys that are hands-off. Unknown names and a wrong type are ignored."""
    raw = (settings or {}).get(SETTINGS_KEY)
    if not isinstance(raw, (list, tuple, set)):
        return set()
    return {k for k in raw if isinstance(k, str) and k in MODULES}


def is_on(settings, key):
    return key in current(settings)


def with_state(settings, key, on):
    """New sorted list for settings[SETTINGS_KEY] with `key` switched on or off. Raises KeyError for
    a module that has no switch."""
    if key not in MODULES:
        raise KeyError(key)
    cur = current(settings)
    (cur.add if on else cur.discard)(key)
    return sorted(cur)


def guarddog_file_text(settings):
    """The file Guard Dog reads: one module key per line, empty when nothing is switched on."""
    return ''.join(f'{k}\n' for k in sorted(current(settings)))
