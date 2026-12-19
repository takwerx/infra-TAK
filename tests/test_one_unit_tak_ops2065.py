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
only `not-found` skips the per-process restart, and the mail says the real cause.
"""

import re
import subprocess
import types
from pathlib import Path

from test_tak_ldap_recycle import APP, Box, HOUR, T0, _src
from test_groupless_client_ops1039 import checker, run_until, stuck_named_box, sess, _alert_ns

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


# ── the proof: an RPM box (no units) ────────────────────────────────────────────────────

def test_rpm_tak_phone_with_no_groups_gets_a_true_alert_and_no_failed_restart():
    box = stuck_named_box(messaging_restart='unavailable')
    tick = checker(box)
    out = run_until(tick, 'alert')
    assert 'alert' in out
    assert box.messaging_restarts() == [] and box.restarts() == []
    assert [k for k, _d, _a in box.msg_alerts] == ['oneunit']
    assert any('runs as one service' in l for l in box.log)
    assert not any('could not be restarted' in l for l in box.log)


def test_deb_tak_with_the_units_still_gets_only_messaging_restarted():
    box = stuck_named_box(messaging_restart='fixes')
    tick = checker(box)
    out = run_until(tick, 'restart')
    assert 'restart' in out
    assert box.messaging_restarts() == [['systemctl', 'restart', 'takserver-messaging']]
    assert box.restarts() == []
    assert [k for k, _d, _a in box.msg_alerts] == ['restarted']


def test_rpm_heal_goes_straight_to_the_old_full_restart_and_claims_nothing():
    box = stuck_named_box(messaging_restart='unavailable', tak_ldap_ok=False, stuck_cache=())
    box.subs = [s for s in box.subs if s['_cn'] != 'takdev-emu'] + [sess(16, 'takdev-emu', (), unmapped=True)]
    box.request('PgBouncer image swap')
    assert box.recycle() is True
    assert box.restarts() == [['systemctl', 'restart', 'takserver']]
    assert box.messaging_restarts() == []
    assert not box.settings.get('tak_messaging_heal', {}).get('restart_epoch')


def test_api_only_restart_is_not_due_on_an_rpm_tak_and_still_due_on_a_deb():
    rpm = Box(tak_start=T0 - HOUR, api_restart='unavailable').ns()
    deb = Box(tak_start=T0 - HOUR, api_restart='fixes').ns()
    st = {'https_broken_since': T0}
    assert rpm['_tak_api_restart_due'](st, False, T0) is False
    assert deb['_tak_api_restart_due'](st, False, T0) is True


# ── the mail ────────────────────────────────────────────────────────────────────────────

def test_the_mail_names_the_true_cause_in_plain_words():
    sent, settings = [], {'guarddog_alert_email': 'ops@example.org'}
    ns, clock = _alert_ns(sent, settings)
    ns['_tak_messaging_alert'](lambda *_: None, 'oneunit', '1 client(s) had no groups: takdev-emu')
    subj, body = sent[0]
    assert 'TAK Server needs a restart' in subj and 'box1' in subj
    assert 'runs as one service' in body and 'did not restart anything' in body
    assert 'Open the TAK Server page and restart TAK Server' in body
    assert 'not found' not in body and 'systemctl' not in body and 'takserver-messaging' not in body
    # at most hourly, like the other alerts that restart nothing
    ns['_tak_messaging_alert'](lambda *_: None, 'oneunit', 'again')
    assert len(sent) == 1
    clock.now += ns['_TAK_MESSAGING_ALERT_GAP_S']
    ns['_tak_messaging_alert'](lambda *_: None, 'oneunit', 'again')
    assert len(sent) == 2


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
