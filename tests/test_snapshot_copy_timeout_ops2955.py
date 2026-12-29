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
"""A split-server or external-DB snapshot copies a big dump into the snapshot folder (ops #2955).

Field (NCTAK): snapshots of 16 GB with db_dump=False, then snapshots of 0.8 MB with
db_dump=False. The last step of both remote-database branches ran
`cp <temp dump> <snapshot>/cot.pgdump` through the broker with a fixed 120 s limit and no
broker limit. A multi-GB copy timed out in the console, db_dump stayed False, the broker's own
cp went on, and the half file stayed in the snapshot. Nothing recorded why, so nobody could
tell the 16 GB case from the 0.8 MB case.
"""

import pathlib
import re
import subprocess

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TEMPLATE = (REPO / 'templates' / 'takserver.html').read_text(encoding='utf-8')
GB = 1 << 30


def _cut(name, src=APP):
    return re.search(rf'^def {name}\(.*?(?=^\S)', src, re.S | re.M).group(0)


def _const(name):
    return eval(re.search(rf'^{name} = (.+)$', APP, re.M).group(1))


def _ns(run):
    """The copy helpers cut out of app.py, with subprocess.run replaced by `run`."""
    class _SP:
        TimeoutExpired = subprocess.TimeoutExpired
        CompletedProcess = subprocess.CompletedProcess
    _SP.run = staticmethod(run)
    ns = {'subprocess': _SP, 'os': __import__('os'),
          '_sudo_wrap': lambda argv: ['brokerctl', 'exec', '--'] + list(argv)}
    for k in ('_COT_COPY_MIN_S', '_COT_COPY_S_PER_GB', '_COT_COPY_MAX_S',
              '_COT_DUMP_MIN_S', '_COT_DUMP_S_PER_GB', '_COT_DUMP_MAX_S'):
        ns[k] = _const(k)
    body = ''.join(_cut(n) for n in ('_cot_copy_timeout', '_snap_dump_error', '_cot_copy_into_snapshot',
                                     '_broker_env_for', '_cot_dump_window_text', '_cotdb_fmt_bytes'))
    exec(compile(body, 'app.py', 'exec'), ns)
    return ns


def test_copy_limit_follows_the_dump_size():
    t = _ns(lambda *a, **k: None)['_cot_copy_timeout']
    assert t(0) == 120 and t(None) == 120          # small dump: the old 2 minutes
    assert t(16 * GB) == 120 + 16 * 60             # NCTAK 16 GB: 18 minutes, not 2
    assert t(10_000 * GB) == 7200                  # capped at the broker's own maximum


def test_copy_gives_the_broker_the_same_limit(tmp_path):
    src = tmp_path / 'cot.tmp'
    src.write_bytes(b'x' * 1024)
    seen = {}

    def run(argv, **kw):
        seen.update(argv=argv, **kw)
        return subprocess.CompletedProcess(argv, 0, b'', b'')

    ok, why = _ns(run)['_cot_copy_into_snapshot'](str(src), '/var/snap/cot.pgdump')
    assert ok and why == ''
    assert seen['argv'][-3:] == ['cp', str(src), '/var/snap/cot.pgdump']
    assert seen['timeout'] == 120
    assert seen['env']['TAKWERX_BROKER_TIMEOUT'] == '118'   # the broker stops just before the console does


def test_a_timed_out_copy_removes_the_half_file_and_says_why(tmp_path):
    src = tmp_path / 'cot.tmp'
    src.write_bytes(b'x' * 1024)
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        if 'cp' in argv:
            raise subprocess.TimeoutExpired(argv, kw['timeout'])
        return subprocess.CompletedProcess(argv, 0, b'', b'')

    ok, why = _ns(run)['_cot_copy_into_snapshot'](str(src), '/var/snap/cot.pgdump')
    assert not ok
    assert 'did not finish within' in why
    assert calls[-1][-3:] == ['rm', '-f', '/var/snap/cot.pgdump']   # the partial file is gone


def test_a_failed_copy_returns_the_cp_error(tmp_path):
    src = tmp_path / 'cot.tmp'
    src.write_bytes(b'x')

    def run(argv, **kw):
        if 'cp' in argv:
            return subprocess.CompletedProcess(argv, 1, b'', b'cp: No space left on device\n')
        return subprocess.CompletedProcess(argv, 0, b'', b'')

    ok, why = _ns(run)['_cot_copy_into_snapshot'](str(src), '/var/snap/cot.pgdump')
    assert not ok and 'No space left on device' in why


def test_first_reason_wins_and_is_one_short_line():
    f = _ns(lambda *a, **k: None)['_snap_dump_error']
    meta = {}
    f(meta, 'first\nreason   ' + 'x' * 500)
    f(meta, 'second')
    assert '\n' not in meta['db_dump_error'] and len(meta['db_dump_error']) <= 300
    assert meta['db_dump_error'].startswith('first reason')


def _snapshot_src():
    return re.search(r'^def _tak_snapshot\(.*?(?=^def )', APP, re.S | re.M).group(0)


def test_both_remote_branches_use_the_sized_copy():
    body = _snapshot_src()
    assert body.count('_cot_copy_into_snapshot(') == 2          # split-server and external-DB
    assert not re.search(r"\['cp', _tmp_dump, pg_dump_path\]", body)   # no fixed 120 s cp left


def test_every_way_to_end_with_no_database_records_a_reason():
    body = _snapshot_src()
    step4 = body[body.index('# 4. PostgreSQL cot dump'):body.index('# 5. Certificates')]
    # copy failed (2), pg_dump failed (2), not verified, no client, broker empty, broker failed,
    # root timeout, root failed, and the outer handler
    assert step4.count('_snap_dump_error(meta') >= 10


def test_diagnostics_and_snapshot_list_show_the_reason():
    assert "no database because: " in APP and "sn.get('db_dump_error')" in APP
    assert 's.db_dump===false' in TEMPLATE and 's.db_dump_error' in TEMPLATE
