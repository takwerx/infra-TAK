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
"""A TAK Server RPM (Rocky, RHEL) has no takserver-messaging or takserver-api unit (ops #2065).

nuc (Rocky 9.9, TAK 5.8 RPM), Thu Dec 10: Guard Dog found a phone with no groups, tried
`systemctl restart takserver-messaging`, and got "Unit takserver-messaging.service not found". The RPM has
ONE unit, takserver.service, that starts every process from one shell line (checked on nuc: LoadState
not-found for takserver-messaging and takserver-api, loaded for takserver). The .deb (Ubuntu, ARM) has one
unit per process (checked on test6: loaded). Now systemd is asked first (`systemctl show -p LoadState`):
only `not-found` skips the per-process restart. infra-TAK #1087 (Mon Dec 14): the groupless heal no
longer restarts messaging alone on any TAK, so it no longer asks; the API-only restart still does.
"""

import re
import subprocess
import types
from pathlib import Path

from test_tak_ldap_recycle import APP, Box, HOUR, T0, _src
from test_groupless_client_ops1039 import checker, run_until, stuck_named_box, sess

GD = Path(__file__).resolve().parent.parent / 'scripts' / 'guarddog'


def _asker(state, rc=0, boom=None):
    """`_tak_unit_not_found` with a fake systemctl that answers `state`."""
    calls = []

    def run(cmd, **kw):
        calls.append(list(cmd))
        if boom:
            raise boom
        return subprocess.CompletedProcess(cmd, rc, stdout=state, stderr='')
    ns = {'subprocess': types.SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired)}
    exec(compile(_src('_tak_unit_not_found'), 'app.py:_tak_unit_not_found', 'exec'), ns)
    return ns['_tak_unit_not_found'], calls


def test_only_not_found_means_there_is_no_unit():
    gone, calls = _asker('not-found\n')
    assert gone('takserver-messaging') is True
    assert calls == [['systemctl', 'show', '-p', 'LoadState', '--value', 'takserver-messaging.service']]
    for state in ('loaded\n', 'masked\n', 'error\n', '', 'stub\n'):
        assert _asker(state)[0]('takserver-messaging') is False, state


def test_a_systemctl_that_cannot_answer_keeps_the_old_behaviour():
    assert _asker('not-found\n', rc=1)[0]('takserver-api') is False
    assert _asker('', boom=FileNotFoundError('systemctl'))[0]('takserver-api') is False
    assert _asker('', boom=subprocess.TimeoutExpired('systemctl', 15))[0]('takserver-api') is False


def test_the_question_is_read_only_and_never_goes_through_sudo_or_a_shell():
    src = _src('_tak_unit_not_found')
    assert 'shell=True' not in src and 'sudo' not in src.replace('no sudo', '')


# ── the groupless heal: a clean TAK restart on both (infra-TAK #1087) ───────────────────
# ops #2065 first sent an alert and restarted nothing on an RPM TAK, because it could not restart messaging
# alone there. infra-TAK #1087 (ops #2223) never restarts messaging alone (it leaves the other JVMs with
# stopped Ignite caches): the heal restarts all of TAK cleanly, which works on the RPM's one unit too.

def test_rpm_tak_phone_with_no_groups_gets_the_clean_restart_and_no_failed_restart():
    box = stuck_named_box(rpm=True)
    tick = checker(box)
    out = run_until(tick, 'restart')
    assert 'restart' in out
    assert box.clean_restarts() == [['systemctl', 'start', 'takserver']]
    assert box.messaging_restarts() == [] and box.restarts() == []
    assert [k for k, _d, _a in box.msg_alerts] == ['restarted']
    assert not any('could not be restarted' in l or 'runs as one service' in l for l in box.log)


def test_deb_tak_with_the_units_gets_the_same_clean_restart():
    box = stuck_named_box(messaging_restart='fixes')
    tick = checker(box)
    out = run_until(tick, 'restart')
    assert 'restart' in out
    assert box.clean_restarts() == [['systemctl', 'start', 'takserver']]
    assert box.messaging_restarts() == [] and box.restarts() == []
    assert [k for k, _d, _a in box.msg_alerts] == ['restarted']


def test_rpm_heal_never_tries_a_messaging_restart():
    box = stuck_named_box(messaging_restart='unavailable', tak_ldap_ok=False, stuck_cache=())
    box.subs = [s for s in box.subs if s['_cn'] != 'takdev-emu'] + [sess(16, 'takdev-emu', (), unmapped=True)]
    box.request('PgBouncer image swap')
    assert box.recycle() is True
    assert box.messaging_restarts() == []
    assert len(box.restarts() + box.clean_restarts()) == 1


def test_api_only_restart_is_not_due_on_an_rpm_tak_and_still_due_on_a_deb():
    rpm = Box(tak_start=T0 - HOUR, api_restart='unavailable').ns()
    deb = Box(tak_start=T0 - HOUR, api_restart='fixes').ns()
    st = {'https_broken_since': T0}
    assert rpm['_tak_api_restart_due'](st, False, T0) is False
    assert deb['_tak_api_restart_due'](st, False, T0) is True


def test_the_one_service_alert_is_gone():
    """infra-TAK #1087: an RPM TAK is healed by the clean restart, so the "runs as one service" mail is gone."""
    assert "'oneunit'" not in APP and 'runs as one service' not in APP


# ── the boot-time restart in tak-post-start.sh ─────────────────────────────────────────

def test_post_start_restarts_the_whole_unit_when_the_box_has_no_messaging_unit():
    text = (GD / 'tak-post-start.sh').read_text()
    i = text.index('Config ready but messaging crashed')
    block = text[i:i + 900]
    assert 'systemctl show -p LoadState --value takserver-messaging.service' in block
    assert block.index('\n          gd_tak_restart') < block.index('\n          service takserver-messaging start')
    assert re.search(r'gd_is_container \|\| \[ "\$\(systemctl show -p LoadState --value takserver-messaging\.service '
                     r'2>/dev/null\)" = "not-found" \]; then\n\s+# .*\n\s+gd_tak_restart\n\s+else\n\s+'
                     r'service takserver-messaging start', block)
