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
"""NetBird 0.84: the SQL app.py runs against NetBird's store.db still fits the 0.84 layout (ops #1522).

app.py talks to NetBird's own database in two places: the card's peer count with no PAT
(_netbird_peer_stats_from_db) and the account gates that hide admin menus
(_netbird_finalize_account_store). Both name tables and columns that belong to NetBird, so a pin
bump can break them with no error (the card just shows no count). The stores here have the layout
a clean 0.84.0 deploy writes, read off a real 0.84.0 store.db (Mon Nov 30, 2026): peers has
meta_system_hardware_uuid and NO peer_status_connected column; peer_connections and
management_instances exist; account_onboardings, accounts and users hold the gate columns.
The functions are cut out of app.py and run, so the code under test is the shipped text.
"""

import ast
import os
import pathlib
import sqlite3
import subprocess

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _fn(name, **extra):
    parts = [ast.get_source_segment(APP, n) for n in ast.parse(APP).body
             if isinstance(n, ast.FunctionDef) and n.name == name]
    assert len(parts) == 1, f'{name} was renamed or removed'
    ns = {'os': os, 'subprocess': subprocess, 'NETBIRD_INSTALL_DIR': '/nonexistent',
          '_sudo_wrap': lambda c: c}
    ns.update(extra)
    exec(compile(parts[0], 'app.py', 'exec'), ns)
    return ns[name]


def _store_084(tmp_path, instance_age=None, connected=()):
    data = tmp_path / 'data'
    data.mkdir(parents=True)
    conn = sqlite3.connect(data / 'store.db')
    conn.execute('CREATE TABLE peers (id TEXT PRIMARY KEY, account_id TEXT, meta_system_hardware_uuid TEXT)')
    conn.execute('CREATE TABLE management_instances (id TEXT PRIMARY KEY, hostname TEXT, '
                 'started_at DATETIME, last_seen DATETIME)')
    conn.execute('CREATE TABLE peer_connections (peer_id TEXT PRIMARY KEY, account_id TEXT, '
                 'instance_id TEXT, session_started_at INTEGER, last_seen DATETIME)')
    conn.execute('CREATE TABLE account_onboardings (account_id TEXT, onboarding_flow_pending INTEGER, '
                 'signup_form_pending INTEGER)')
    conn.execute('CREATE TABLE accounts (id TEXT, settings_extra_user_approval_required INTEGER)')
    conn.execute('CREATE TABLE users (id TEXT, role TEXT, pending_approval INTEGER)')
    conn.executemany("INSERT INTO peers VALUES (?, 'acc', 'uuid')", [('p1',), ('p2',)])
    if instance_age is not None:
        conn.execute("INSERT INTO management_instances VALUES ('i1', 'h', CURRENT_TIMESTAMP, "
                     "datetime('now', ?))", (f'-{instance_age} seconds',))
        conn.executemany("INSERT INTO peer_connections VALUES (?, 'acc', 'i1', 0, NULL)",
                         [(p,) for p in connected])
    conn.execute("INSERT INTO account_onboardings VALUES ('acc', 1, 1)")
    conn.execute("INSERT INTO accounts VALUES ('acc', 1)")
    conn.executemany("INSERT INTO users VALUES (?, ?, 1)", [('u1', 'owner'), ('u2', 'admin'), ('u3', 'user')])
    conn.commit()
    conn.close()
    return str(tmp_path)


def test_084_store_counts_connected_peers_from_the_connection_tables(tmp_path):
    nb = _store_084(tmp_path, instance_age=5, connected=('p1', 'p2'))
    assert _fn('_netbird_peer_stats_from_db')(nb) == {'total': 2, 'connected': 2}


def test_084_store_counts_only_the_peer_the_live_instance_holds(tmp_path):
    nb = _store_084(tmp_path, instance_age=5, connected=('p1',))
    assert _fn('_netbird_peer_stats_from_db')(nb) == {'total': 2, 'connected': 1}


def test_084_store_without_a_live_instance_fails_soft_not_with_a_crash(tmp_path):
    # no heartbeat in 5 minutes and no old peer_status_connected column: the read gives None, so the
    # callers fall back to the management API (the card never raises).
    nb = _store_084(tmp_path, instance_age=900, connected=('p1',))
    assert _fn('_netbird_peer_stats_from_db')(nb) is None


def test_084_store_account_gates_are_cleared_for_owner_and_admin_only(tmp_path):
    nb = _store_084(tmp_path, instance_age=5, connected=('p1',))
    logs = []
    fn = _fn('_netbird_finalize_account_store', NETBIRD_INSTALL_DIR=nb)
    assert fn(logs.append) is True, logs
    conn = sqlite3.connect(os.path.join(nb, 'data', 'store.db'))
    assert conn.execute('SELECT onboarding_flow_pending, signup_form_pending FROM account_onboardings').fetchall() == [(0, 0)]
    assert conn.execute('SELECT settings_extra_user_approval_required FROM accounts').fetchall() == [(0,)]
    assert dict(conn.execute('SELECT id, pending_approval FROM users').fetchall()) == {'u1': 0, 'u2': 0, 'u3': 1}
