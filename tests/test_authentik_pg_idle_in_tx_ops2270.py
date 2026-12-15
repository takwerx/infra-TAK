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
"""ops #2270 (infra-TAK #1101): the Postgres idle_in_transaction_session_timeout of 300s killed
Authentik's long startup transaction on CPU-starved hosts, and Authentik then crash-looped.
The fleet value is now 1800s, in every RAM tier, in the remote deploy template, in the drift
check and in the runtime probe. Fleet-uniform: one constant, no per-box override.
"""

import datetime
import os
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

WANT_S = 1800
RAM_TIERS = [(1000, 'minimum-safe tier'), (4096, '4GB tier'), (8192, '8GB tier'),
             (16384, '16GB tier'), (49152, 'enterprise (48GB+)')]


def _ladder_ns():
    """Exec the constants + RAM ladder block of app.py (same method as test_side_notes_ops347)."""
    start = APP.index('_AUTHENTIK_PG_COMMAND_ENTERPRISE = (')
    end = APP.index('# v0.9.28-alpha: enterprise scaling — PgBouncer tier.')
    ns = {'re': re}
    exec(compile(APP[start:end], 'app.py', 'exec'), ns)
    return ns


def _cut(name):
    return re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M).group(0)


def _idle_in_tx(cmd):
    return re.findall(r'idle_in_transaction_session_timeout=(\d+)s', cmd)


# ── every tier carries the new value ─────────────────────────────────────────────────

@pytest.mark.parametrize('ram_mb, label', RAM_TIERS)
def test_every_ram_tier_gets_1800s_idle_in_transaction(ram_mb, label):
    cmd, lbl = _ladder_ns()['_authentik_pg_command_for_ram'](ram_mb)
    assert lbl == label
    assert _idle_in_tx(cmd) == [str(WANT_S)]
    assert 'idle_in_transaction_session_timeout=300s' not in cmd


def test_probe_failure_tier_also_gets_it():
    cmd, _ = _ladder_ns()['_authentik_pg_command_for_ram'](0)
    assert _idle_in_tx(cmd) == [str(WANT_S)]


def test_the_constant_equals_the_value_in_both_commands():
    ns = _ladder_ns()
    assert ns['_AUTHENTIK_PG_IDLE_IN_TX_TIMEOUT_S'] == WANT_S
    for cmd in (ns['_AUTHENTIK_PG_COMMAND_ENTERPRISE'], ns['_AUTHENTIK_PG_COMMAND_TAIL']):
        assert _idle_in_tx(cmd) == [str(ns['_AUTHENTIK_PG_IDLE_IN_TX_TIMEOUT_S'])]


def test_only_idle_in_transaction_changed_idle_session_stays_300s():
    # idle_session_timeout reaps leaked connections (v0.9.23); it must NOT follow this change.
    cmd, _ = _ladder_ns()['_authentik_pg_command_for_ram'](16384)
    assert re.findall(r'idle_session_timeout=(\d+)s', cmd) == ['300']
    assert re.findall(r'statement_timeout=(\d+)s', cmd) == ['120']


# ── remote deploy template ───────────────────────────────────────────────────────────

def test_remote_template_command_line_matches_enterprise_exactly():
    # The remote deploy does compose.replace('command: ' + ENTERPRISE, 'command: ' + tier_cmd).
    # If the literal drifts from the constant, the replace silently does nothing and every
    # remote box keeps the enterprise 12GB tuning.
    enterprise = _ladder_ns()['_AUTHENTIK_PG_COMMAND_ENTERPRISE']
    assert ('    command: ' + enterprise + '\n') in APP


def test_no_postgres_command_in_app_still_has_300s_idle_in_transaction():
    # Any "-c idle_in_transaction_session_timeout=300s" left in app.py is a writer that would
    # put the crash-loop value back. Comments that quote the old value use "=300s kills".
    assert not re.search(r"-c idle_in_transaction_session_timeout=300s", APP)


# ── runtime probe ────────────────────────────────────────────────────────────────────

def test_runtime_probe_expects_the_constant_not_300s():
    assert 'ms_expected = _AUTHENTIK_PG_IDLE_IN_TX_TIMEOUT_S * 1000' in APP
    assert 'ms_expected = 300000' not in APP


# ── drift check ──────────────────────────────────────────────────────────────────────

class _Stop(Exception):
    pass


def _run_drift(tmp_path, monkeypatch, idle_s):
    """Run _authentik_fix_pg_idle_timeout against a compose file that carries idle_s.
    Returns (result, plog_lines, saved_settings). Stops (raises _Stop inside) at the first step
    after drift detection, so no docker/compose call is ever reached."""
    ns = _ladder_ns()
    cmd, _lbl = ns['_authentik_pg_command_for_ram'](31900)  # 16GB tier
    cmd = cmd.replace('idle_in_transaction_session_timeout=%ds' % WANT_S,
                      'idle_in_transaction_session_timeout=%ds' % idle_s)
    ak = tmp_path / 'authentik'
    ak.mkdir()
    (ak / 'docker-compose.yml').write_text('services:\n  postgresql:\n    command: ' + cmd + '\n')
    monkeypatch.setattr(os.path, 'expanduser',
                        lambda p: str(tmp_path / p[2:]) if p.startswith('~/') else p)
    logs, saved = [], {}

    def plog(msg):
        logs.append(msg)
        if 'drift detected' in msg:
            raise _Stop()

    ns.update({
        'os': os, 'datetime': datetime.datetime if hasattr(datetime, 'datetime') else datetime,
        'plog': plog, '_local_ram_mb': lambda: 31900,
        'load_settings': lambda: {}, 'save_settings': lambda s: saved.update(s),
    })
    # `datetime.utcnow()` is called as a name in app.py, so give it the class.
    ns['datetime'] = datetime.datetime
    exec(compile(_cut('_authentik_fix_pg_idle_timeout'), 'app.py', 'exec'), ns)
    try:
        res = ns['_authentik_fix_pg_idle_timeout'](plog)
    except _Stop:
        res = 'drift'
    return res, logs, saved


def test_compose_at_1800s_is_current_and_a_noop(tmp_path, monkeypatch):
    res, logs, saved = _run_drift(tmp_path, monkeypatch, WANT_S)
    assert res is False
    assert any('idempotent' in m and 'idle_in_transaction=1800s' in m for m in logs)
    assert saved['authentik_pg_idle_timeout_fix']['last_value'] == '1800s'


def test_compose_at_300s_is_drift_and_gets_rewritten(tmp_path, monkeypatch):
    # This is every box that installed before the fix. It must be healed on Update / console start.
    res, logs, _ = _run_drift(tmp_path, monkeypatch, 300)
    assert res == 'drift'
    drift = [m for m in logs if 'drift detected' in m][0]
    assert 'idle_in_transaction_session_timeout=300s→1800s' in drift


@pytest.mark.parametrize('old', [30, 600, 3600])
def test_any_other_value_is_drift_too_no_max_no_override(tmp_path, monkeypatch, old):
    # Fleet-uniform: a bigger operator value is also rewritten to the constant (no max(cur, target)).
    res, logs, _ = _run_drift(tmp_path, monkeypatch, old)
    assert res == 'drift'
    assert 'idle_in_transaction_session_timeout=%ds→1800s' % old in \
        [m for m in logs if 'drift detected' in m][0]
