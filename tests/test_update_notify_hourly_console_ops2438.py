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
"""The hourly check mails a new console release; a full sweep does not mail it twice (ops #2438).

infra-TAK 10.5.1 (a security release) came out Sat Dec 19, 6:08 AM PT. garesponder, on the main
channel, had no "Security update pending" mail for it ten hours later. The hourly check between the
6 hour sweeps read only the patch-now sources, so a release that came out just after a full sweep
waited for the next one. The hourly check now also reads the newest console release (main channel
only) and mails it once. A full sweep or a later hourly check sees it as already mailed.

The functions are cut out of app.py and run with GitHub, the mail relay and the clock faked.
"""

import json
import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from test_update_notify_retry_ops1305 import _sweep_ns  # noqa: E402

CONSOLE_1051 = {'label': 'infra-TAK console', 'installed': 'v10.4.14-alpha', 'target': 'v10.5.1-alpha',
                'identity': 'v10.5.1-alpha', 'how': 'Console page → Update Now.',
                'security': ['v10.5.1-alpha is a security release: Update Now path']}
SAVED_1050 = {'console': 'v10.5.0-alpha+security'}


def _run(console, state, fast, channel='main', relay_answer=True, calls_console=None):
    n, sent, saved = _sweep_ns(console, state)
    logged = []
    n['print'] = lambda *a, **k: logged.append(' '.join(str(x) for x in a))
    n['load_settings'] = lambda: {'guarddog_alert_email': 'ops@example.com', 'fqdn': 'tak.example.com',
                                  'console_port': 5001, 'update_channel': channel}
    n['_guarddog_send_alert_email_via_relay'] = lambda to, subj, body: (
        sent.append((subj, body)) or relay_answer)
    if calls_console is not None:
        inner = n['_console_pending_update']
        n['_console_pending_update'] = lambda s: (calls_console.append(1), inner(s))[1]
    return n['_update_notify_check_once'](fast=fast), sent, saved, logged


# ── the bug: the hourly check never looked at the console release ─────────────

def test_hourly_check_mails_a_new_console_release_after_the_old_one():
    r, sent, saved, _ = _run(CONSOLE_1051, dict(SAVED_1050), fast=True)
    assert r['emailed'] is True and len(sent) == 1
    subj, body = sent[0]
    assert subj.startswith('🔒 Security update pending on garesponder')
    assert 'v10.4.14-alpha → v10.5.1-alpha' in body
    assert saved[-1]['console'] == 'v10.5.1-alpha+security'


def test_the_same_release_is_not_mailed_again_by_the_next_hourly_check():
    _, sent, saved, _ = _run(CONSOLE_1051, dict(SAVED_1050), fast=True)
    again, sent2, _, _ = _run(CONSOLE_1051, json.loads(json.dumps(saved[-1])), fast=True)
    assert len(sent) == 1 and sent2 == [] and again['emailed'] is False


def test_a_full_sweep_after_the_hourly_mail_sends_no_second_mail():
    _, sent, saved, _ = _run(CONSOLE_1051, dict(SAVED_1050), fast=True)
    state = json.loads(json.dumps(saved[-1]))
    r, sent2, saved2, _ = _run(CONSOLE_1051, state, fast=False)
    assert len(sent) == 1 and sent2 == [] and r['emailed'] is False
    assert (saved2[-1] if saved2 else state)['console'] == 'v10.5.1-alpha+security'


def test_a_full_sweep_first_then_the_hourly_check_sends_one_mail_in_all():
    _, sent, saved, _ = _run(CONSOLE_1051, dict(SAVED_1050), fast=False)
    r, sent2, _, _ = _run(CONSOLE_1051, json.loads(json.dumps(saved[-1])), fast=True)
    assert len(sent) == 1 and sent2 == [] and r['emailed'] is False


def test_the_hourly_check_keeps_the_other_saved_entries():
    state = dict(SAVED_1050, **{'marketplace:abc': 'v1.2.0', '_os_security_seen': {'x': 1}})
    _, _, saved, _ = _run(CONSOLE_1051, state, fast=True)
    for k in ('marketplace:abc', '_os_security_seen'):
        assert saved[-1][k] == state[k]


# ── what must not change ──────────────────────────────────────────────────────

def test_a_dev_channel_box_does_not_read_the_console_in_the_hourly_check():
    # dev identity is the newest commit: an hourly mail per dev commit would be noise
    calls = []
    r, sent, saved, _ = _run(CONSOLE_1051, {}, fast=True, channel='dev', calls_console=calls)
    assert calls == [] and sent == [] and r['emailed'] is False


def test_the_full_sweep_still_reads_the_console_on_dev():
    calls = []
    _run(CONSOLE_1051, {}, fast=False, channel='dev', calls_console=calls)
    assert calls == [1]


def test_github_unreadable_in_the_hourly_check_mails_and_saves_nothing():
    r, sent, saved, logged = _run(OSError('HTTP Error 403'), dict(SAVED_1050), fast=True)
    assert sent == [] and r['emailed'] is False and saved == []
    assert any('console check failed' in m for m in logged)


def test_up_to_date_box_gets_no_hourly_mail():
    r, sent, saved, logged = _run(None, dict(SAVED_1050), fast=True)
    assert sent == [] and r['emailed'] is False
    assert not any('hourly check:' in m for m in logged)     # quiet hour, quiet journal


def test_mail_held_back_by_the_pause_is_not_saved_as_mailed_in_the_hourly_check():
    r, sent, saved, logged = _run(CONSOLE_1051, dict(SAVED_1050), fast=True, relay_answer=False)
    assert len(sent) == 1 and r['emailed'] is False
    assert all(s.get('console') != 'v10.5.1-alpha+security' for s in saved)
    assert any('mail=held back' in m for m in logged)
    # after the pause the next hourly check mails it
    again, sent2, saved2, _ = _run(CONSOLE_1051, dict(SAVED_1050), fast=True)
    assert again['emailed'] is True and saved2[-1]['console'] == 'v10.5.1-alpha+security'


# ── the journal line ──────────────────────────────────────────────────────────

def test_a_full_sweep_logs_one_summary_line():
    _, _, _, logged = _run(CONSOLE_1051, dict(SAVED_1050), fast=False)
    lines = [m for m in logged if 'full sweep:' in m]
    assert len(lines) == 1
    assert '1 pending, 1 new, console=v10.5.1-alpha+security, mail=sent' in lines[0]


def test_a_full_sweep_with_nothing_new_still_logs_its_line():
    _, _, _, logged = _run(CONSOLE_1051, {'console': 'v10.5.1-alpha+security'}, fast=False)
    assert any('full sweep: 1 pending, 0 new, console=v10.5.1-alpha+security, mail=none needed' in m
               for m in logged)


def test_the_log_line_names_a_source_that_could_not_be_read():
    _, _, _, logged = _run(OSError('HTTP Error 403'), dict(SAVED_1050), fast=False)
    assert any('full sweep:' in m and 'console=none pending' in m and 'unreadable=console' in m
               for m in logged)
