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
"""Guard Dog's boot script starts the modules with short gaps (ops #1877).

After the 8089 client gate opened, tak-post-start.sh used to start TAK Portal, CloudTAK,
Node-RED and MediaMTX one by one with fixed sleeps: 10 + (30 + 15) + (30 + 15) + (10 + 5) = 115 s
(146 s on test6 with the session settle). test6 took 10.6 minutes from the reboot command to
every module up; the T&E rule is 10 minutes. Nothing in those four waits for Authentik or for
the next module. The gaps are now 10, 15, 5 and 5 s, in the same order.

This reads the module section of the REAL script (steps 4 to 7) and adds up its sleeps.
"""

import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
POST = (REPO / 'scripts' / 'guarddog' / 'tak-post-start.sh').read_text()


def _modules_section():
    a = POST.index('# ── 4. Start TAK Portal ──')
    b = POST.index('# ── 8. Late LDAP group check')
    return POST[a:b]


def _gap_vars():
    return {m.group(1): int(m.group(2))
            for m in re.finditer(r'^(_GAP_[A-Z]+)=(\d+)', POST, re.M)}


def _sleep_total(section):
    gaps = _gap_vars()
    total = 0
    for m in re.finditer(r'^\s*sleep\s+(\S+)', section, re.M):
        arg = m.group(1)
        if arg.startswith('$'):
            total += gaps[arg.lstrip('$').strip('{}')]
        else:
            total += int(arg)
    return total


def test_module_starts_wait_at_most_45_seconds_in_total():
    # Before: 115 s of sleeping in these four steps.
    assert _sleep_total(_modules_section()) <= 45


def test_no_module_waits_30_seconds_any_more():
    sec = _modules_section()
    assert not re.search(r'^\s*sleep\s+30\b', sec, re.M)
    assert max(_gap_vars().values()) <= 15


def test_modules_start_in_the_same_order():
    sec = _modules_section()
    order = [sec.index(x) for x in ('docker start tak-portal', 'cd "$CT_DIR" && docker compose up -d',
                                    'cd "$NR_DIR" && docker compose up -d', 'systemctl start mediamtx')]
    assert order == sorted(order)


def test_gate_is_still_released_before_the_modules_start():
    assert POST.index('release_client_gate\n\nif [ $_api_ready -eq 0 ]') < POST.index('# ── 4. Start TAK Portal ──')


def test_hands_off_and_missing_modules_are_still_skipped():
    sec = _modules_section()
    for who in ('takportal', 'cloudtak'):
        assert f'gd_hands_off {who}' in sec
    assert 'CloudTAK not installed, skipping' in sec
    assert 'Node-RED not installed, skipping' in sec
    assert 'MediaMTX not installed, skipping' in sec
