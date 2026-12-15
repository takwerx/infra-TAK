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
"""An "Update pending" mail the relay helper did NOT send is not recorded as mailed (ops #1845).

10.4.13 (security) came out Fri Dec 4, 7:22 PM PT. garesponder got no "Security update pending"
mail for it, nor for 10.4.11 or 10.4.12. Found in the code: `_guarddog_send_alert_email_via_relay`
returns False, without raising, when the operator's notification pause is on (and when it has no
valid address). `_update_notify_check_once` ignored that answer, set `emailed = True`, and saved the
release as already mailed. So a paused box lost the mail for good: the release never mailed again
after the pause ended.

The functions are cut out of app.py and run with GitHub, the mail relay and the clock faked.
"""

import json
import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from test_update_notify_retry_ops1305 import CONSOLE_1048, _sweep_ns  # noqa: E402


def _run(console, state, relay_answer):
    """Run one sweep with a relay helper that answers `relay_answer` (True sent, False held back
    by the pause, or an exception to raise)."""
    n, sent, saved = _sweep_ns(console, state)
    calls = []

    def relay(to, subj, body):
        calls.append((subj, body))
        if isinstance(relay_answer, Exception):
            raise relay_answer
        return relay_answer

    n['_guarddog_send_alert_email_via_relay'] = relay
    logged = []
    n['print'] = lambda *a, **k: logged.append(' '.join(str(x) for x in a))
    return n['_update_notify_check_once'](), calls, saved, logged


# ── the bug: a paused box ─────────────────────────────────────────────────────

def test_mail_held_back_by_the_pause_is_not_recorded_as_mailed():
    state = {'console': 'v10.4.7-alpha+security'}
    r, calls, saved, _ = _run(CONSOLE_1048, state, relay_answer=False)
    assert len(calls) == 1                       # the sweep did try
    assert r['emailed'] is False                 # and nothing went out
    # nothing saved, or the saved state does not say 10.4.8 was mailed
    assert all(s.get('console') != 'v10.4.8-alpha+security' for s in saved)


def test_after_the_pause_ends_the_same_release_is_mailed():
    state = {'console': 'v10.4.7-alpha+security'}
    _, _, saved, _ = _run(CONSOLE_1048, state, relay_answer=False)
    state_after_pause = saved[-1] if saved else state
    r, calls, saved2, _ = _run(CONSOLE_1048, state_after_pause, relay_answer=True)
    assert r['emailed'] is True and len(calls) == 1
    assert 'v10.4.8-alpha' in calls[0][1]
    assert saved2[-1]['console'] == 'v10.4.8-alpha+security'


def test_held_back_mail_is_looked_at_again_soon_and_says_so_in_the_journal():
    r, _, _, logged = _run(CONSOLE_1048, {}, relay_answer=False)
    assert r.get('retry_soon') is True
    assert any('update-notify' in m and 'not sent' in m for m in logged)


# ── what did not change ───────────────────────────────────────────────────────

def test_a_mail_that_went_out_is_still_recorded_and_not_repeated():
    r, calls, saved, logged = _run(CONSOLE_1048, {'console': 'v10.4.7-alpha+security'}, relay_answer=True)
    assert r['emailed'] is True and 'retry_soon' not in r
    assert saved[-1]['console'] == 'v10.4.8-alpha+security'
    again, calls2, _, _ = _run(CONSOLE_1048, json.loads(json.dumps(saved[-1])), relay_answer=True)
    assert calls2 == [] and again['emailed'] is False


def test_a_relay_that_raises_is_still_not_recorded_as_mailed():
    r, _, saved, logged = _run(CONSOLE_1048, {}, relay_answer=RuntimeError('relay down'))
    assert r['emailed'] is False and r.get('retry_soon') is True
    assert saved == []
    assert any('email send failed' in m for m in logged)


# ── the contract the fix leans on: the REAL helper says False when the pause is on ─────────────

def test_the_real_relay_helper_returns_false_when_paused_and_true_when_it_sends(monkeypatch):
    import re
    import types
    app = (pathlib.Path(__file__).resolve().parent.parent / 'app.py').read_text(encoding='utf-8')
    src = re.search(r'^def _guarddog_send_alert_email_via_relay\(.*?(?=^\S)', app, re.S | re.M).group(0)
    smtp_calls = []

    class FakeSMTP:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def sendmail(self, *a):
            smtp_calls.append(a)

    import smtplib
    monkeypatch.setattr(smtplib, 'SMTP', FakeSMTP)
    state = {'paused': True}
    n = {'_gd_alerts_pause_state': lambda: (state['paused'], ''),
         '_gd_quiet_state': lambda: (False, 0, ''),
         'load_settings': lambda: {'email_relay': {'from_addr': 'noreply@example.com'}},
         '_safe_alert_emails': lambda v: [v] if v else [],
         'print': lambda *a, **k: None}
    exec(compile(src, 'app.py', 'exec'), n)
    send = n['_guarddog_send_alert_email_via_relay']
    assert send('ops@example.com', 'subject', 'body') is False and smtp_calls == []
    state['paused'] = False
    assert send('ops@example.com', 'subject', 'body') is True and len(smtp_calls) == 1
