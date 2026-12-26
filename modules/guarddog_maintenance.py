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
"""Guard Dog maintenance mode (ops #2276, public #1108).

The operator plans work on the box (stops CloudTAK, changes Authentik, moves a database). Stopping
the Guard Dog timers does not stop a run that already started: that run restarted what the
operator had stopped on purpose. Maintenance mode is one switch with an END TIME. The console
writes the end time (epoch seconds) to /var/lib/takguard/maintenance. Every Guard Dog watcher that
changes something stands down while now < end time, and a watcher already running checks again
right before each restart or start. When the time passes, Guard Dog works as before.

Pure helpers only (no import from app.py). The shell side is `gd_maintenance` in
scripts/guarddog/_gd-tak-lib.sh and the 3-line check at the top of each watcher; both use the
same rules as `active_until` below (a test keeps them in step):
  - the file holds one number (epoch seconds); anything else means "not in maintenance"
  - 10 digits at most; a number that is not in the future means "not in maintenance"
  - a number more than MAX_HOURS + 1 hour ahead means "not in maintenance" (a bad clock or a hand
    edit cannot silence Guard Dog for long)
"""
import re

GUARDDOG_FILE = '/var/lib/takguard/maintenance'
# What the page offers. The API takes any whole number of hours from 1 to MAX_HOURS.
CHOICES_HOURS = (1, 4, 8, 24, 72)
MAX_HOURS = 72
# The shell side ignores a value this far ahead (MAX_HOURS + 1 hour of slack, in seconds).
MAX_AHEAD_SECONDS = (MAX_HOURS + 1) * 3600
# Marker the installed watchers carry once they know about maintenance mode.
SCRIPT_MARKER = '/var/lib/takguard/maintenance'


def parse_until(text):
    """Epoch seconds from the file text, or None when the text is not a valid end time."""
    if not isinstance(text, str):
        return None
    digits = re.sub(r'[^0-9]', '', text[:12])
    if not digits or len(digits) > 10:
        return None
    return int(digits)


def active_until(text, now):
    """The end time (epoch) when maintenance is on at `now`, else None."""
    until = parse_until(text)
    if until is None or until <= now or until > now + MAX_AHEAD_SECONDS:
        return None
    return until


def clean_hours(value):
    """Whole hours 1..MAX_HOURS from the request, or None. A bool, float, text or out-of-range
    number is refused (no silent rounding of a time that stops monitoring)."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 1 or value > MAX_HOURS:
        return None
    return value


def file_text(now, hours):
    """The text the console writes: one number and a newline."""
    return f"{int(now) + int(hours) * 3600}\n"


def status(text, now, scripts_ready=True):
    """What the API and page show. `text` is the file text or None when there is no file."""
    until = active_until(text, now) if text is not None else None
    return {
        'active': until is not None,
        'until': until,
        'seconds_left': (until - int(now)) if until else 0,
        'max_hours': MAX_HOURS,
        'choices_hours': list(CHOICES_HOURS),
        'scripts_ready': bool(scripts_ready),
    }
