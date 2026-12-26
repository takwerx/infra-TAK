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
"""ops #1421, phase 2 step 2d-b: the email for severe Wazuh alerts (modules/wazuh_mail.py and the sweep in
modules/wazuh_server.py). Each test fails on the base branch, where modules/wazuh_mail.py does not exist.
"""

import ast
import email
import json
import os
import pathlib
import re
import stat
from email.mime.text import MIMEText

import pytest

import modules.wazuh_alerts as W   # noqa: E402
import modules.wazuh_mail as M     # noqa: E402
import modules.wazuh_server as S   # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

DAY = '2026-12-20'
T0 = 1_800_000_000.0


def line(i, level=12, rule='5710', desc='sshd: attempt', agent='srv1', groups=None, **extra):
    d = {'id': '1800000000.%d' % i, 'timestamp': '2026-12-20T21:00:%02d.000-0800' % (i % 60),
         'rule': {'id': rule, 'level': level, 'description': desc, 'groups': groups or ['syslog']},
         'agent': {'name': agent}, 'full_log': 'CALLSIGN-SECRET from 198.51.100.7'}
    d.update(extra)
    return json.dumps(d)


class Console:
    def __init__(self, tmp_path, lines=None, to='ops@example.org', installed=True, mail=None):
        self.settings = {'fqdn': 'tak.example.org', 'server_ip': '203.0.113.9'}
        if installed:
            self.settings['wazuh_server'] = {'server': 'tak.example.org', 'version': S.PIN_VERSION}
        self.lines = lines if lines is not None else []
        self.to = to
        self.sent, self.audits, self.calls = [], [], []
        self.fail = False
        self.hold = False
        self.dropped = 0
        self.view_limit = 200          # lines the fake broker returns; a byte cut gives fewer
        self.truncated = None          # None: the broker does not say (an old broker); True/False as it says
        self.repeats = []
        self.ctx = {'load_settings': lambda: self.settings, 'save_settings': lambda s: None,
                    '_wazuh_server_op': self._op, 'audit': lambda e, d='': self.audits.append((e, d)),
                    'CONFIG_DIR': str(tmp_path), '_wazuh_alert_mail': mail or self._mail}

    def _op(self, req, timeout):
        self.calls.append(req['action'])
        r = {'ok': True, 'lines': list(self.lines)[-self.view_limit:], 'dropped': self.dropped}   # the broker shows the last 200
        if self.truncated is not None:
            r['truncated'] = self.truncated
        return r

    def _mail(self, subject, body, repeat=False):
        self.repeats.append(repeat)
        if self.fail:
            raise OSError('smtp down')
        if not self.to:
            return 'no-recipient'
        if self.hold:
            return 'held'
        self.sent.append((subject, body))
        return 'sent'


@pytest.fixture(autouse=True)
def _clean():
    S._MAIL_MEM.clear()
    yield
    S._MAIL_MEM.clear()


def sweep(c, minutes=0):
    return S.mail_sweep(c.ctx, now=T0 + minutes * 60, today=DAY)


# ── what is picked ────────────────────────────────────────────────────────────────

def test_only_priority_one_alerts_are_mailed(tmp_path):
    c = Console(tmp_path, [line(1, level=3, rule='99999')])
    assert sweep(c) == 'init'
    c.lines += [line(2, level=3, rule='99998'), line(3, level=8, rule='99997'), line(4, level=12, rule='99996')]
    assert sweep(c, 1) == 'sent'
    assert len(c.sent) == 1
    assert c.sent[0][0].startswith('Wazuh: 1 alert to look at first on tak.example.org')
    assert 'level 12' in c.sent[0][1] and 'level 8' not in c.sent[0][1] and 'level 3' not in c.sent[0][1]


def test_a_level_twelve_alert_is_mailed_even_when_the_table_calls_it_routine(tmp_path):
    # 5502 is on the "nothing to do" list; the level floor makes it priority 1, so it is mailed
    c = Console(tmp_path, [])
    sweep(c)
    c.lines = [line(1, level=13, rule='5502', desc='PAM: Login session closed.')]
    assert sweep(c, 1) == 'sent'


def test_the_first_sweep_sends_nothing_about_old_alerts(tmp_path):
    c = Console(tmp_path, [line(i, level=14) for i in range(1, 30)])
    assert sweep(c) == 'init'
    assert c.sent == []
    assert sweep(c, 30) == 'nothing' and c.sent == []        # still nothing new later
    st = json.loads((tmp_path / S.MAIL_STATE_FILE).read_text())
    assert len(st['seen']) == 29 and st['init'] is True


def test_the_same_alert_is_never_mailed_twice(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    c.lines = [line(1, level=14)]
    assert sweep(c, 1) == 'sent'
    assert sweep(c, 60) == 'nothing' and sweep(c, 600) == 'nothing'
    assert len(c.sent) == 1


def test_the_state_survives_a_restart(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    c.lines = [line(1, level=14)]
    sweep(c, 1)
    S._MAIL_MEM.clear()                       # the console restarted: only the file is left
    assert sweep(c, 60) == 'nothing' and len(c.sent) == 1


# ── caps ──────────────────────────────────────────────────────────────────────────

def test_one_mail_per_fifteen_minutes_and_the_rest_go_in_the_next(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    c.lines = [line(1, level=14)]
    assert sweep(c, 1) == 'sent'
    c.lines.append(line(2, level=14))
    assert sweep(c, 5) == 'wait' and len(c.sent) == 1
    assert sweep(c, 17) == 'sent' and len(c.sent) == 2
    assert 'Wazuh: 1 alert to look' in c.sent[1][0]


def test_eight_alerts_per_mail_and_the_count_of_the_rest(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    c.lines = [line(i, level=14) for i in range(1, 21)]
    assert sweep(c, 1) == 'sent'
    subject, body = c.sent[0]
    assert subject.startswith('Wazuh: 20 alerts')
    assert len(re.findall(r'^\d+\. ', body, re.M)) == M.PER_MAIL
    assert 'And 12 more.' in body
    assert sweep(c, 40) == 'nothing'                 # those 12 were told about, not mailed again


def test_six_mails_a_day_at_most(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    n = 0
    for k in range(1, 10):
        c.lines.append(line(k, level=14))
        r = sweep(c, 20 * k)
        n += r == 'sent'
    assert n == M.PER_DAY == len(c.sent) - 1
    assert 'limit' in c.sent[-1][0], 'the seventh mail is the one limit notice'
    assert r == 'day-cap'
    # the next day the held alerts go out in one mail
    assert S.mail_sweep(c.ctx, now=T0 + 20 * 60 * 10, today='2026-12-21') == 'sent'


# ── what the mail says ────────────────────────────────────────────────────────────

HOSTILE = ['evil\r\nBcc: attacker@example.org', 'a b', 'x‮evil', 'http://evil.example/login', '<a href=x>',
           'A' * 5000, 'zero​width', '${jndi:ldap://x}', 'name; rm -rf /', 'agent\x00nul']


@pytest.mark.parametrize('bad', HOSTILE)
def test_no_outside_text_gets_into_the_subject_or_a_header(tmp_path, bad):
    c = Console(tmp_path, [])
    sweep(c)
    c.lines = [json.dumps({'id': bad, 'timestamp': bad, 'rule': {'id': bad, 'level': 14, 'description': bad,
                                                                    'groups': [bad]}, 'agent': {'name': bad},
                           'full_log': bad})]
    assert sweep(c, 1) == 'sent'
    subject, body = c.sent[0]
    msg = MIMEText(body, 'plain', 'utf-8')
    msg['Subject'] = subject
    msg['To'] = 'ops@example.org'
    parsed = email.message_from_string(msg.as_string())
    assert set(k.lower() for k in parsed.keys()) == {'content-type', 'mime-version', 'content-transfer-encoding',
                                                       'subject', 'to'}
    assert '\n' not in subject and '\r' not in subject
    assert 'evil' not in subject and 'http' not in subject
    for ch in (' ', '‮', '​', '\x00', '\r'):
        assert ch not in body
    assert 'Bcc' not in body.replace('\n', ' ').split('Server:')[0]
    # the agent name is cleaned to letters, digits, dot, dash, underscore: the letters of 'jndi' may stay, the
    # syntax around them may not
    assert '://' not in body and '<a' not in body and '${' not in body and '{' not in body and 'rm -rf' not in body
    assert len(body) < 6000


def test_the_body_has_our_words_only_never_wazuh_text_or_the_log(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    c.lines = [line(1, level=14, rule='5710', desc='SOME-WAZUH-TEXT-SHOULD-NOT-APPEAR'),
               line(2, level=14, rule='424242', desc='UNKNOWN-RULE-TEXT-SHOULD-NOT-APPEAR')]
    sweep(c, 1)
    body = c.sent[0][1]
    for needle in ('SOME-WAZUH-TEXT', 'UNKNOWN-RULE-TEXT', 'CALLSIGN', '198.51.100.7', 'full_log', 'syslog'):
        assert needle not in body
    assert 'rule 424242' in body and 'no plain text for rule 424242 yet' in body
    row = S.parse_alerts([line(1, level=14, rule='5710')])[0]
    assert row['title'] in body and row['todo'] in body


def test_the_rule_table_has_no_link_so_a_mail_never_has_one(tmp_path):
    for row in list(W.BY_ID.values()) + [r for _p, r in W.BY_PATTERN] + [r for _n, r in W.BY_GROUP]:
        for k in ('title', 'what', 'why', 'todo'):
            assert '://' not in row[k] and 'www.' not in row[k] and '@' not in row[k], row[k]
    c = Console(tmp_path, [])
    sweep(c)
    c.lines = [line(i, level=14, rule=rid) for i, rid in enumerate(sorted(W.BY_ID), 1)][:8]
    sweep(c, 1)
    assert '://' not in c.sent[0][1] and 'www.' not in c.sent[0][1]


def test_the_helpers_cut_outside_text_to_a_safe_alphabet():
    assert M.safe_token('a\r\nb c;d', 64) == 'a??b?c?d'
    assert M.safe_token('x' * 500) == 'x' * 64
    assert M.safe_time('2026-12-20T21:00:00.000-0800') == '2026-12-20T21:00:00.000-0800'
    assert '\n' not in M.safe_time('2026\r\n12') and 'B' not in M.safe_time('2026B')
    assert M.safe_number('5710; drop') == '5710'
    assert M.safe_token(None) == '' and M.safe_number(None) == ''


# ── when nothing is sent, and why ─────────────────────────────────────────────────

def test_no_server_installed_reads_nothing_and_sends_nothing(tmp_path):
    c = Console(tmp_path, [line(1, level=14)], installed=False)
    assert sweep(c) == 'not-installed'
    assert c.calls == [] and c.sent == [] and not (tmp_path / S.MAIL_STATE_FILE).exists()


def test_no_guard_dog_address_sends_nothing_and_does_not_mark_the_alert_sent(tmp_path):
    c = Console(tmp_path, [], to='')
    sweep(c)
    c.lines = [line(1, level=14)]
    assert sweep(c, 1) == 'no-recipient' and c.sent == []
    c.to = 'ops@example.org'                         # the operator sets an address later
    assert sweep(c, 2) == 'sent' and len(c.sent) == 1


def test_a_pause_or_quiet_window_holds_the_mail_and_it_goes_after(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    c.lines = [line(1, level=14)]
    c.hold = True
    assert sweep(c, 1) == 'held' and c.sent == []
    c.hold = False
    assert sweep(c, 2) == 'sent' and len(c.sent) == 1


def test_a_failed_send_is_retried_and_is_not_counted(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    c.lines = [line(1, level=14)]
    c.fail = True
    assert sweep(c, 1) == 'send-failed'
    assert sweep(c, 2) == 'send-failed'
    c.fail = False
    assert sweep(c, 3) == 'sent' and len(c.sent) == 1
    st = json.loads((tmp_path / S.MAIL_STATE_FILE).read_text())
    assert st['day_count'] == 1


def test_a_broken_read_or_a_broken_seam_never_raises(tmp_path):
    c = Console(tmp_path, [line(1, level=14)])
    c.ctx['_wazuh_server_op'] = lambda req, t: {'ok': False, 'error': 'no folder'}
    assert sweep(c) == 'read-failed'
    c.ctx['_wazuh_server_op'] = lambda req, t: (_ for _ in ()).throw(RuntimeError('boom'))
    assert sweep(c) == 'read-failed'
    c.ctx['load_settings'] = lambda: (_ for _ in ()).throw(ValueError('x'))
    assert sweep(c) == 'error'


@pytest.mark.parametrize('raw', ['{', '[]', '{"v": 9}', '{"v": 1, "init": true, "seen": "x"}',
                                 '{"v": 1, "init": true, "seen": [1], "last_mail": 0, "day": "", "day_count": 0}',
                                 '{"v": 1, "init": "yes", "seen": []}', '\x00\x01'])
def test_a_corrupt_state_file_starts_over_and_sends_nothing(tmp_path, raw):
    c = Console(tmp_path, [line(i, level=14) for i in range(1, 6)])
    (tmp_path / S.MAIL_STATE_FILE).write_text(raw)
    assert sweep(c) == 'init' and c.sent == []


def test_a_state_file_that_cannot_be_written_does_not_cause_a_mail_every_sweep(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    c.lines = [line(1, level=14)]
    real = S._mail_state_write

    def broken(ctx, state):
        S._MAIL_MEM[S._mail_state_path(ctx)] = M.load_state(state)
        return False
    S._mail_state_write = broken
    try:
        assert sweep(c, 1) == 'sent'
        assert sweep(c, 30) == 'nothing' and len(c.sent) == 1
    finally:
        S._mail_state_write = real


def test_the_state_file_is_private_and_uninstall_removes_it(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    p = tmp_path / S.MAIL_STATE_FILE
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    c.ctx['_wazuh_server_op'] = lambda req, t: {'ok': True, 'steps': []}
    c.ctx['save_settings'] = lambda s: None
    c.ctx['os_type'] = lambda: 'debian'
    r = S.uninstall(c.ctx, {}, {})
    assert r['success'] and not p.exists()
    assert not [f for f in os.listdir(tmp_path) if f.startswith('.wazuh-mail-')]


# ── how it is wired ───────────────────────────────────────────────────────────────

def test_the_thread_starts_only_with_the_seam_and_only_once(monkeypatch):
    started = []
    monkeypatch.setattr(S.threading, 'Thread', lambda **kw: type('T', (), {'start': lambda self: started.append(kw)})())
    monkeypatch.setitem(S._MAIL_THREAD, 'started', False)
    assert S.start_mail_sweep({'CONFIG_DIR': '/x'}) is False and started == []
    assert S.start_mail_sweep({'_wazuh_alert_mail': lambda s, b: 'sent'}) is True
    assert S.start_mail_sweep({'_wazuh_alert_mail': lambda s, b: 'sent'}) is False
    assert len(started) == 1 and started[0]['daemon'] is True


def test_the_console_seam_uses_the_guard_dog_path_and_its_address():
    m = re.search(r'^def _wazuh_alert_mail\(.*?(?=^\S)', APP, re.S | re.M).group(0)
    assert "load_settings().get('guarddog_alert_email')" in m
    assert '_guarddog_send_alert_email_via_relay(' in m and 'force' not in m      # the pause rules apply
    assert "'_wazuh_alert_mail': _wazuh_alert_mail" in APP


def test_the_mail_adds_no_route_no_port_no_shell_and_no_broker_verb():
    for f in ('modules/wazuh_mail.py',):
        src = (REPO / f).read_text(encoding='utf-8')
        for bad in ('subprocess', 'os.system', 'socket', 'smtplib', 'open(', 'requests', 'urllib', '@app.route'):
            assert bad not in src, (f, bad)
    assert "'/api/wazuh-server/" not in (REPO / 'modules/wazuh_mail.py').read_text(encoding='utf-8')
    srv = (REPO / 'modules/wazuh_server.py').read_text(encoding='utf-8')
    assert srv.count("'url': '/api/wazuh-server/") == 10          # nine routes before 2d-b, plus open-dashboard (2a-ii)


def test_the_two_mail_files_stay_in_step_with_the_alert_rows():
    row = S.parse_alerts([line(1, level=14)])[0]
    for k in ('id', 'time', 'level', 'rule', 'agent', 'title', 'what', 'why', 'todo', 'priority', 'source'):
        assert k in row


# ── Security's read of 2d-b (ops #1422, comment 7906337073) ──────────────────────

def test_item1_a_severe_alert_pushed_out_of_the_view_by_300_low_alerts_is_reported_as_possibly_missed(tmp_path):
    c = Console(tmp_path, [line(0, level=3, rule='99999')])
    assert sweep(c) == 'init'
    c.lines += [line(1, level=14, rule='99990')] + [line(i, level=3, rule='99999') for i in range(2, 302)]
    assert sweep(c, 20) == 'sent'
    subj, text = c.sent[-1]
    assert 'may have been missed' in subj and M.NOTE_GAP in text
    assert 'CALLSIGN' not in text
    # the gap is closed by that mail: the same view says nothing the next time
    assert sweep(c, 40) == 'nothing'


def test_item1_a_long_quiet_spell_is_not_mistaken_for_a_gap(tmp_path):
    c = Console(tmp_path, [line(0, level=3, rule='99999')])
    sweep(c)
    n = 1
    for k in range(1, 8):                         # 150 low alerts between looks: never a full view of new lines
        c.lines += [line(n + i, level=3, rule='99999') for i in range(150)]
        n += 150
        assert sweep(c, 5 * k) == 'nothing'
    assert c.sent == []


def test_item1_a_gap_with_a_new_severe_alert_lists_it_and_says_alerts_may_be_missed(tmp_path):
    c = Console(tmp_path, [line(0, level=3, rule='99999')])
    sweep(c)
    c.lines += [line(i, level=3, rule='99999') for i in range(1, 260)] + [line(900, level=14, rule='99990')]
    assert sweep(c, 20) == 'sent'
    assert 'Wazuh found 1 alert' in c.sent[-1][1] and M.NOTE_GAP in c.sent[-1][1]


def test_item1_long_lines_that_hit_the_byte_limit_still_report_a_gap_when_the_broker_says_truncated(tmp_path):
    # ~2 KB lines: the 256 KB byte limit shows about 120 lines, far under the 190 the old rule needed
    c = Console(tmp_path, [line(0, level=3, rule='99999', pad='x' * 2000)])
    c.truncated = False
    assert sweep(c) == 'init'
    c.lines += [line(1, level=14, rule='99990', pad='x' * 2000)] + [line(i, level=3, rule='99999', pad='x' * 2000)
                                                                      for i in range(2, 302)]
    c.view_limit, c.truncated = 120, True              # the severe alert (line 1) is not in the view any more
    assert sweep(c, 20) == 'sent'
    subj, text = c.sent[-1]
    assert 'may have been missed' in subj and M.NOTE_GAP in text


def test_item1_a_short_view_that_still_overlaps_what_was_seen_is_not_a_gap(tmp_path):
    c = Console(tmp_path, [line(i, level=3, rule='99999', pad='x' * 2000) for i in range(100)])
    c.truncated = True
    assert sweep(c) == 'init'
    c.lines += [line(i, level=3, rule='99999', pad='x' * 2000) for i in range(100, 130)]
    c.view_limit = 120
    assert sweep(c, 20) == 'nothing' and c.sent == []


def test_item1_without_the_flag_a_short_view_is_judged_as_before(tmp_path):
    c = Console(tmp_path, [line(0, level=3, rule='99999')])
    assert sweep(c) == 'init'
    c.lines += [line(1, level=14, rule='99990')] + [line(i, level=3, rule='99999') for i in range(2, 122)]
    c.view_limit = 100                                  # an old broker: no flag, fewer than 190 lines
    assert sweep(c, 20) == 'nothing' and c.sent == []


def test_item1_the_flag_is_only_true_with_the_true_value(tmp_path):
    c = Console(tmp_path, [line(0, level=3, rule='99999')])
    sweep(c)
    c.lines += [line(i, level=3, rule='99999') for i in range(1, 50)]
    c.truncated = 'yes'                                # not a bool: never read as a cut
    c.view_limit = 20
    assert sweep(c, 20) == 'nothing'


def test_item2_six_sends_then_a_seventh_severe_alert_is_not_silent(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    for k in range(1, 7):
        c.lines.append(line(k, level=14, rule='5712'))
        assert sweep(c, 20 * k) == 'sent'
    assert len(c.sent) == M.PER_DAY
    c.lines.append(line(7, level=14, rule='5712'))
    assert sweep(c, 20 * 7) == 'cap-notice'
    assert 'limit' in c.sent[-1][0] and 'CALLSIGN' not in c.sent[-1][1]
    assert ('wazuh_server_alert_mail', 'daily-limit notice') in c.audits
    c.lines.append(line(8, level=14, rule='5712'))
    assert sweep(c, 20 * 8) == 'day-cap' and len(c.sent) == M.PER_DAY + 1, 'one notice a day, not one a sweep'


def test_item2_a_new_kind_of_alert_still_gets_through_after_the_cap_but_the_repeated_kind_does_not(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    for k in range(1, 7):
        c.lines.append(line(k, level=14, rule='5712', agent='srv1'))
        sweep(c, 20 * k)
    c.lines.append(line(50, level=14, rule='5712', agent='srv1'))          # the same kind: not new
    assert sweep(c, 140) == 'cap-notice'
    c.lines.append(line(51, level=14, rule='87105', agent='srv2'))         # a new kind
    assert sweep(c, 160) == 'sent'
    assert 'level 14' in c.sent[-1][1] and 'rule 87105' in c.sent[-1][1] and 'rule 5712' not in c.sent[-1][1]
    assert M.NOTE_RESERVE in c.sent[-1][1]
    for k in range(3):                                                      # the extra budget is small
        c.lines.append(line(60 + k, level=14, rule='9%d' % k, agent='srv3'))
        sweep(c, 180 + 20 * k)
    assert len(c.sent) <= M.PER_DAY + 1 + M.PER_DAY_NEW


def test_item3_a_line_too_long_to_read_adds_one_fixed_sentence_to_the_mail(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    c.dropped = 2
    c.lines.append(line(1, level=14))
    assert sweep(c, 20) == 'sent' and M.NOTE_DROPPED in c.sent[-1][1]


def test_item4_a_host_name_as_the_agent_name_is_not_a_link_in_the_mail(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    c.lines.append(line(1, level=14, agent='www.example.com'))
    assert sweep(c, 20) == 'sent'
    text = c.sent[-1][1]
    assert 'www[.]example[.]com' in text and 'www.example.com' not in text


def test_item5_a_deeply_nested_line_is_skipped_and_the_sweep_goes_on(tmp_path):
    deep = '[' * 100000 + ']' * 100000
    assert S.parse_alerts([deep, line(1, level=14)]) and len(S.parse_alerts([deep])) == 0
    c = Console(tmp_path, [])
    sweep(c)
    c.lines += [deep, line(1, level=14)]
    assert sweep(c, 20) == 'sent'
    (tmp_path / S.MAIL_STATE_FILE).write_text(deep)                          # a hostile state file is a fresh state
    S._MAIL_MEM.clear()
    assert S._mail_state_read(c.ctx)['init'] is False               # no raise; a fresh state


def test_item6_a_held_set_is_offered_to_guard_dog_once_then_only_asked_about(tmp_path):
    c = Console(tmp_path, [])
    sweep(c)
    c.lines.append(line(1, level=14))
    c.hold = True
    for k in range(1, 6):
        assert sweep(c, k) == 'held'
    assert c.repeats == [False, True, True, True, True]
    # the window ends: the same set goes out, with a normal call
    c.hold = False
    assert sweep(c, 10) == 'sent' and c.repeats[-1] is True and len(c.sent) == 1
    c.lines.append(line(2, level=14))
    c.hold = True
    assert sweep(c, 40) == 'held' and c.repeats[-1] is False, 'a new set is a new offer'


def test_item6_the_seam_makes_no_hold_record_for_a_repeat():
    blk = APP.split('def _wazuh_alert_mail(')[1].split('\n\n\n')[0]
    assert 'repeat' in blk and blk.index('repeat') < blk.index('_guarddog_send_alert_email_via_relay')
    assert '_gd_quiet_hold' not in blk


def test_item6_a_repeat_in_a_hold_window_makes_no_second_hold_record_and_a_first_offer_does():
    tree = ast.parse(APP)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_wazuh_alert_mail')
    st = {'paused': True, 'quiet': False, 'sent': []}

    def relay(to, subj, body):
        st['sent'].append(subj)                  # in the real app this is where the hold record is made
        return not (st['paused'] or st['quiet'])
    ns = {'load_settings': lambda: {'guarddog_alert_email': 'ops@example.org'},
          '_safe_alert_emails': lambda v: bool(v),
          '_gd_alerts_pause_state': lambda: (st['paused'], ''), '_gd_quiet_state': lambda: (st['quiet'], ''),
          '_guarddog_send_alert_email_via_relay': relay}
    exec(compile(ast.Module([fn], []), 'app.py', 'exec'), ns)
    mail = ns['_wazuh_alert_mail']
    assert mail('s', 'b') == 'held' and st['sent'] == ['s'], 'the first offer goes to Guard Dog, which holds it'
    for _ in range(3):
        assert mail('s', 'b', repeat=True) == 'held'
    assert st['sent'] == ['s'], 'a repeat in the same hold window makes no second hold record'
    st['paused'], st['quiet'] = False, True
    assert mail('s', 'b', repeat=True) == 'held' and st['sent'] == ['s'], 'the quiet window holds the same way'
    st['quiet'] = False
    assert mail('s', 'b', repeat=True) == 'sent' and st['sent'] == ['s', 's'], 'the window ended: the set goes out'


def test_item7_nan_and_infinity_are_not_times_and_a_sweep_in_an_uninstall_writes_nothing(tmp_path):
    for bad in (float('nan'), float('inf')):
        raw = M.new_state()
        raw['init'] = True
        raw['last_mail'] = bad
        assert M.load_state(raw) == M.new_state()
    c = Console(tmp_path, [])
    sweep(c)
    state_file = tmp_path / S.MAIL_STATE_FILE
    assert state_file.exists()
    c.lines.append(line(1, level=14))
    state_file.unlink()
    S._MAIL_MEM.clear()
    orig = S._saved
    calls = {'n': 0}

    def saved_then_gone(ctx):
        calls['n'] += 1
        return orig(ctx) if calls['n'] == 1 else None       # uninstalled while the sweep ran
    S._saved = saved_then_gone
    try:
        sweep(c, 20)
    finally:
        S._saved = orig
    assert not state_file.exists(), 'the sweep must not bring the state file back after an uninstall'
