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
"""The broker's start reads its whole audit history; it must do so fast and give the same answer.

v10.4.0 T&E: 210 MB of audit logs held the start for 17-37 s, longer than the console waits (30 s).
The answer decides when a box may enforce, so each line must count exactly as it did before.
"""

import importlib.util
import json
import pathlib
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
NOW = 1_797_000_000.0


@pytest.fixture
def m(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location('takwerx_broker_audit_scan', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, 'AUDIT_LOG', str(tmp_path / 'audit.log'))
    return mod


def _line(t, verdict='ALLOW', ms=123):
    return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t)) + ',%03d ' % ms + json.dumps(
        {'op': 'exec', 'verdict': verdict}) + '\n'


GOOD = '2026-12-01 10:20:30,123 {"verdict": "ALLOW"}\n'
ODD = ['', '\n', 'Traceback (most recent call last):\n', '  File "x.py", line 1\n', '2026-12-01\n', GOOD[:16], GOOD[:18],
       GOOD[:19], '2026-12-01 10:20:60,1 x\n', '2026-12-01 10:20:61 x\n', '2026-12-01 10:20:62 x\n', '2026-12-01 10:20:99 x\n',
       '2026-12-01 10:20: 5 x\n', '2026-12-01 10:20:5, x\n', '2026-12-01 10:20:\u0663\u0664 x\n', '2026-12-01 10:20:\u00b2\u00b2 x\n',
       '2026-12-01 10:20-30 x\n', '2026-13-01 10:20:30 x\n', '2026-02-30 10:20:30 x\n', '2026-12-01 25:20:30 x\n',
       '2026-12-01 10:77:30 x\n', '2026-12-01T10:20:30 x\n', '0000-00-00 00:00:00 x\n']


@pytest.mark.parametrize('tz', ['UTC', 'America/Los_Angeles', 'Australia/Lord_Howe'])
def test_every_line_gives_the_same_time_as_before(m, monkeypatch, tz):
    monkeypatch.setenv('TZ', tz)
    time.tzset()
    try:
        read = m._audit_ts_reader()
        for odd in ODD:   # each odd line after a good one, and a good one after each
            for line in (GOOD, odd, GOOD):
                assert read(line) == m._audit_line_ts(line), (tz, line)
        for t in range(int(NOW) - 370 * 86400, int(NOW), 9 * 60 + 7):   # a year: both clock changes
            line = _line(t)
            assert read(line) == m._audit_line_ts(line), (tz, line)
    finally:
        monkeypatch.undo()
        time.tzset()


def test_the_gate_still_sees_a_refusal_in_any_rotated_file(m, tmp_path):
    day = 86400
    (tmp_path / 'audit.log.2').write_text(_line(NOW - 9 * day) + 'Traceback\n' + _line(NOW - 8 * day))
    (tmp_path / 'audit.log').write_text(_line(NOW - 60))
    assert m._audit_clean_window(NOW)[0] is True
    (tmp_path / 'audit.log.1').write_text(_line(NOW - day, 'WOULD-DENY') + _line(NOW - day))
    clean, why, since = m._audit_clean_window(NOW)
    assert clean is False and since is None and why.startswith('WOULD-DENY seen 24.0h ago')
    (tmp_path / 'audit.log.1').write_text(_line(NOW - 5 * day, 'WOULD-DENY'))
    assert m._audit_clean_window(NOW)[2] == time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(NOW - 5 * day))


def test_little_or_no_history_is_not_clean(m, tmp_path):
    assert m._audit_clean_window(NOW) == (False, 'no audit history yet', None)
    (tmp_path / 'audit.log').write_text('no time here\n')
    assert m._audit_clean_window(NOW)[1] == 'no audit history yet'
    (tmp_path / 'audit.log').write_text(_line(NOW - 3600))
    assert m._audit_clean_window(NOW)[1].startswith('audit history spans only 1.0h')


def test_the_date_is_parsed_once_a_minute_not_once_a_line(m, tmp_path, monkeypatch):
    calls, real = [], m._audit_line_ts
    monkeypatch.setattr(m, '_audit_line_ts', lambda line: calls.append(1) or real(line))
    start = NOW - NOW % 60 - 86400
    (tmp_path / 'audit.log').write_text(''.join(_line(start + i // 50) for i in range(6000)))   # 2 minutes
    m._audit_clean_window(NOW)
    assert len(calls) == 2
