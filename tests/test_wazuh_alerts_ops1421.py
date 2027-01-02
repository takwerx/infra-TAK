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
"""ops #1421, phase 2 step 2d-a: Wazuh alerts in plain words (modules/wazuh_alerts.py and parse_alerts).

Each test fails on the base branch, where modules/wazuh_alerts.py does not exist (the import below fails).
"""

import json
import pathlib
import re

import pytest

import modules.wazuh_alerts as W   # noqa: E402
import modules.wazuh_server as S   # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
TEMPLATE = (REPO / 'templates' / 'wazuh_server.html').read_text(encoding='utf-8')

ROW_KEYS = {'id', 'time', 'level', 'rule', 'text', 'agent', 'groups', 'kind', 'title', 'what', 'why', 'todo',
            'priority', 'priority_name', 'source'}
TEXT_FIELDS = ('time', 'rule', 'text', 'agent', 'kind', 'title', 'what', 'why', 'todo', 'priority_name', 'source')


def line(rid='1', level=3, desc='d', groups=None, agent='a', ts='t', **extra):
    rule = {'id': rid, 'level': level, 'description': desc}
    if groups is not None:
        rule['groups'] = groups
    return json.dumps(dict({'timestamp': ts, 'rule': rule, 'agent': {'name': agent}}, **extra))


def one(**kw):
    rows = S.parse_alerts([line(**kw)])
    assert len(rows) == 1
    return rows[0]


# ── the table ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('rid', sorted(W.BY_ID))
def test_each_seed_id_gets_four_plain_lines_and_a_priority(rid):
    r = one(rid=rid, level=3)
    assert r['source'] == 'id'
    for k in ('title', 'what', 'why', 'todo'):
        assert r[k], k
        assert len(r[k]) < 200, k
    assert r['priority'] in (1, 2, 3)
    assert r['priority_name'] == W.PRIORITY_NAMES[r['priority']]


def test_look_up_order_is_id_then_wording_then_group_then_wazuh_text():
    # id beats wording and group
    r = one(rid='5402', desc='brute force', groups=['rootcheck'])
    assert r['source'] == 'id' and r['kind'] == 'admin'
    # wording beats group
    r = one(rid='99999', desc='Multiple failed logins', groups=['rootcheck'])
    assert r['source'] == 'pattern' and r['kind'] == 'login'
    # group beats Wazuh text
    r = one(rid='99999', desc='something odd', groups=['syscheck'])
    assert r['source'] == 'group' and r['kind'] == 'file'
    # nothing known: Wazuh's own words, level decides
    r = one(rid='99999', desc='something odd', groups=['zzz'])
    assert r['source'] == 'wazuh' and r['what'] == 'something odd'


def test_a_custom_rule_id_falls_back_and_never_takes_the_advice_of_another_id():
    r = one(rid='100001', level=4, desc='my own rule', groups=[])
    assert r['source'] == 'wazuh' and r['priority'] == 3
    assert 'Nothing to do' not in r['todo']


def test_the_level_can_raise_the_priority_but_never_lower_it():
    assert one(rid='5502', level=12)['priority'] == 1
    assert one(rid='5502', level=10)['priority'] == 2
    assert one(rid='5502', level=9)['priority'] == 3
    # a table entry of 2 stays 2 at a low level, and goes to 1 at level 12
    assert one(rid='550', level=3)['priority'] == 2
    assert one(rid='550', level=12)['priority'] == 1
    # a table entry of 1 is never lowered by a low level
    assert one(rid='5712', level=2)['priority'] == 1
    # unknown rule: level alone
    assert [one(rid='x', level=n, desc='q')['priority'] for n in (0, 6, 7, 11, 12, 15)] == [3, 3, 2, 2, 1, 1]


def test_nothing_to_do_is_only_on_the_explicit_list_and_never_on_a_raised_alert():
    said = {rid for rid, row in W.BY_ID.items() if row['todo'].startswith('Nothing to do')}
    assert said == set(W.NOTHING_TO_DO)
    for _, row in W.BY_PATTERN:
        assert not row['todo'].startswith('Nothing to do')
    for _, row in W.BY_GROUP:
        assert not row['todo'].startswith('Nothing to do')
    for rid in W.NOTHING_TO_DO:
        r = one(rid=rid, level=12)
        assert r['priority'] == 1 and not r['todo'].startswith('Nothing to do')


def test_priority_one_alerts_never_say_it_is_routine():
    for rid, row in W.BY_ID.items():
        if row['priority'] == 1:
            assert one(rid=rid, level=0)['priority'] == 1


# ── hostile text ─────────────────────────────────────────────────────────────────

HOSTILE = ('<script>alert(1)</script>‮evil‬​\x00\x1b[31m end\ttab\nline ' + 'x' * 5000)


def test_html_control_and_direction_characters_are_removed_and_text_is_capped_in_every_field():
    r = one(rid=HOSTILE, level=5, desc=HOSTILE, groups=[HOSTILE] * 20, agent=HOSTILE, ts=HOSTILE)
    for k in TEXT_FIELDS:
        v = r[k]
        assert isinstance(v, str), k
        assert not re.search(r'[\x00-\x1f\x7f​-‏ -‮⁦-⁩﻿]', v), k
    assert len(r['text']) <= 200 and len(r['agent']) <= 64 and len(r['rule']) <= 12 and len(r['time']) <= 40
    assert len(r['groups']) <= W.MAX_GROUPS and all(len(g) <= 40 for g in r['groups'])
    assert '\n' not in r['text'] and '\t' not in r['text']


def test_clean_handles_odd_types():
    assert W.clean(None, 5) == '' and W.clean(12345678, 4) == '1234'
    assert W.clean(['a'], 20) == "['a']" and W.clean('a  \t b', 10) == 'a b'


def test_the_plain_sentences_never_contain_text_from_the_log():
    r = one(rid='5710', level=5, desc='Attempt to login using a non-existent user', agent='box1',
            groups=['syslog', 'sshd'], **{'full_log': 'sshd: Invalid user CALLSIGN from 1.2.3.4',
                                          'data': {'srcip': '1.2.3.4', 'srcuser': 'CALLSIGN'}})
    blob = json.dumps(r)
    assert 'CALLSIGN' not in blob and '1.2.3.4' not in blob and 'full_log' not in blob and '"data"' not in blob


# ── odd input ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('rule', [None, 'x', 7, [], {'id': None}, {'id': {'a': 1}}, {'level': 1e999},
                                  {'level': 'high'}, {'level': -5}, {'level': 10 ** 40}, {'level': True},
                                  {'level': [1]}, {'groups': 'syscheck'}, {'groups': [1, None, {}, 'sca']},
                                  {'groups': {'a': 1}}, {'description': 5}, {'description': ['a']}])
def test_wrong_types_in_rule_never_crash_and_rows_keep_the_same_keys(rule):
    for agent in ({}, {'name': None}, {'name': 5}, {'name': ['a']}):
        rows = S.parse_alerts([json.dumps({'rule': rule, 'agent': agent, 'timestamp': 3})])
        for r in rows:
            assert set(r) == ROW_KEYS
            assert 0 <= r['level'] <= 15 and r['priority'] in (1, 2, 3)
            assert all(isinstance(r[k], str) for k in TEXT_FIELDS)


def test_json_line_that_is_not_an_object_is_skipped():
    assert S.parse_alerts(['[1,2]', '"x"', '5', 'null', 'not json', '', None, 7]) == []
    assert S.parse_alerts(None) == []


def test_every_row_has_the_same_keys_and_a_group_row_is_found():
    rows = S.parse_alerts([line(rid='1', groups=['sca']), line(rid='2', desc='x'), line(rid='5712')])
    assert all(set(r) == ROW_KEYS for r in rows)
    assert {r['source'] for r in rows} == {'id', 'group', 'wazuh'}


def test_newest_first_and_the_row_cap_is_100():
    lines = [line(rid=str(i), ts='t%d' % i) for i in range(500)]
    rows = S.parse_alerts(lines)
    assert len(rows) == 100 and rows[0]['time'] == 't499'
    assert len(S.parse_alerts(lines, limit=3)) == 3


def test_a_line_cut_at_the_size_cap_is_skipped():
    full = line(rid='5712', desc='x' * 100)
    assert len(S.parse_alerts([full[:40], full])) == 1


# ── the page ─────────────────────────────────────────────────────────────────────

def _alerts_js():
    m = re.search(r'function drawAlerts\(\)\{.*?\n\}\n', TEMPLATE, re.S)
    assert m, 'drawAlerts not found'
    return m.group(0)


def test_the_page_puts_alert_text_in_with_textcontent_only():
    js = _alerts_js()
    assert 'innerHTML' not in js and 'insertAdjacentHTML' not in js and 'outerHTML' not in js
    # every line that reads a field of an alert row must put it in through a safe sink
    safe = ('textContent', 'createTextNode', 'pill(', 'alertLine(', '.filter(', 'priority')
    lines = js.splitlines()
    for i, ln in enumerate(lines):
        if re.search(r'\br\.\w+', ln):
            stmt = ln + (lines[i + 1] if i + 1 < len(lines) else '')   # a statement can span two lines
            assert any(k in stmt for k in safe), 'unsafe use of an alert field: ' + ln.strip()
    assert 'innerHTML' not in TEMPLATE and 'insertAdjacentHTML' not in TEMPLATE
    start = TEMPLATE.index('function loadAlerts')
    end = TEMPLATE.index('function drawAlerts')
    assert 'innerHTML' not in TEMPLATE[start:end]
    assert 'full_log' not in TEMPLATE


def test_the_page_has_the_hide_routine_box_and_the_details_block():
    assert 'id="hideRoutine"' in TEMPLATE and 'Hide routine alerts' in TEMPLATE
    assert "createElement('details')" in _alerts_js()
    assert 'priority === 3' in _alerts_js()


def test_only_the_wazuh_page_calls_the_alerts_route():
    hits = []
    for p in list(REPO.glob('templates/*.html')) + list(REPO.glob('static/**/*.js')):
        if '/api/wazuh-server/alerts' in p.read_text(encoding='utf-8', errors='replace'):
            hits.append(p.name)
    assert hits == ['wazuh_server.html'], hits
