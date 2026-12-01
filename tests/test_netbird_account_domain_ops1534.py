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
"""ops #1534: the NetBird account made by 0.80.0 or older has an empty domain.

Field (test boxes, real browser): on a box whose NetBird was first deployed on 0.80.0, the first
person who signed in with "Continue with Authentik" got a SECOND, empty account (the "Get started"
wizard, none of the peers; the server logged "embedded IdP requires a single account, found 2").
On a box built on 0.82.1 the same sign-in joined the one account as a normal user. The two layouts
differ only in the store: the old account row has domain '' and domain_category '', the newer one
has domain 'netbird.selfhosted', category 'private', is_domain_primary_account 1 (NetBird looks the
account up by exactly those three columns).

_heal_netbird_account_domain sets them on the ONE old account. app.py cannot be imported in a test,
so the function is cut out of it and run on a real sqlite file: the code under test is the shipped
text. A read-only store stands in for "owned by root" on a non-root console; the fake broker chown
makes it writable again, the way a real chown to the console user does.
"""

import ast
import os
import pathlib
import re
import sqlite3
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_FUNCS = {'_heal_netbird_account_domain'}
_OLD = ('acc-old', '', '', 0)  # a 0.80.0 account: empty domain, empty category, not primary


def _make_store(nb_dir, accounts):
    data = nb_dir / 'data'
    data.mkdir(parents=True)
    db = data / 'store.db'
    conn = sqlite3.connect(db)
    conn.executescript(
        'CREATE TABLE accounts (id TEXT PRIMARY KEY, domain TEXT, domain_category TEXT, '
        'is_domain_primary_account NUMERIC);'
        'CREATE INDEX idx_accounts_domain ON accounts(domain);'
    )
    conn.executemany('INSERT INTO accounts VALUES (?,?,?,?)', accounts)
    conn.commit()
    conn.close()
    return db


def _load(nb_dir, monkeypatch, uid=1000):
    tree = ast.parse(APP)
    parts = [ast.get_source_segment(APP, n) for n in tree.body
             if (isinstance(n, ast.FunctionDef) and n.name in _FUNCS)
             or (isinstance(n, ast.Assign) and any(getattr(t, 'id', '') == 'NETBIRD_SELFHOSTED_DOMAIN'
                                                    for t in n.targets))]
    assert len(parts) == len(_FUNCS) + 1, 'the function or its domain constant is missing from app.py'
    calls = []

    def fake_run(argv, *a, **k):
        calls.append(list(argv))
        if argv[:2] == ['broker', 'chown']:
            os.chmod(argv[3], 0o644)
        return subprocess.CompletedProcess(argv, 0, '', '')

    monkeypatch.setattr(subprocess, 'run', fake_run)
    monkeypatch.setattr(os, 'getuid', lambda: uid)
    monkeypatch.setattr(os, 'getgid', lambda: uid)
    ns = {
        'os': os, 'subprocess': subprocess,
        'NETBIRD_INSTALL_DIR': str(nb_dir),
        '_sudo_wrap': lambda argv: ['broker'] + list(argv),
    }
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    return ns['_heal_netbird_account_domain'], calls


def _rows(db):
    conn = sqlite3.connect(f'file:{db}?mode=ro', uri=True)
    try:
        return conn.execute('SELECT id, domain, domain_category, is_domain_primary_account '
                            'FROM accounts ORDER BY id').fetchall()
    finally:
        conn.close()


def test_old_account_gets_the_domain_newer_versions_give_it(tmp_path, monkeypatch):
    db = _make_store(tmp_path, [_OLD])
    heal, calls = _load(tmp_path, monkeypatch, uid=0)
    logs = []
    assert heal(logs.append) is True
    # the three columns NetBird's account lookup needs
    assert _rows(db) == [('acc-old', 'netbird.selfhosted', 'private', 1)]
    assert any('netbird.selfhosted' in m for m in logs)
    assert calls == []  # root console: no broker call


def test_null_domain_counts_as_empty(tmp_path, monkeypatch):
    db = _make_store(tmp_path, [('acc-old', None, None, 0)])
    heal, _ = _load(tmp_path, monkeypatch, uid=0)
    assert heal() is True
    assert _rows(db) == [('acc-old', 'netbird.selfhosted', 'private', 1)]


def test_second_run_changes_nothing(tmp_path, monkeypatch):
    db = _make_store(tmp_path, [_OLD])
    heal, _ = _load(tmp_path, monkeypatch, uid=0)
    assert heal() is True
    assert heal() is False
    assert _rows(db) == [('acc-old', 'netbird.selfhosted', 'private', 1)]


def test_account_that_already_has_a_domain_is_never_touched(tmp_path, monkeypatch):
    """A box built on 0.82.1 or newer, or an owner who signed in on 0.83+, already has it."""
    for dom, cat, prim in (('netbird.selfhosted', 'private', 1), ('example.org', 'public', 0)):
        d = tmp_path / dom
        d.mkdir()
        db = _make_store(d, [('acc-new', dom, cat, prim)])
        os.chmod(db, 0o444)  # would need a chown if the function tried to write
        heal, calls = _load(d, monkeypatch)
        assert heal() is False
        assert _rows(db) == [('acc-new', dom, cat, prim)]
        assert calls == [], 'a healthy box must not be chowned or written'


def test_two_accounts_are_left_alone_and_said_so(tmp_path, monkeypatch):
    """Someone already signed in with Authentik: never merge, never pick one."""
    accounts = [_OLD, ('acc-second', 'netbird.selfhosted', 'private', 1)]
    db = _make_store(tmp_path, accounts)
    heal, calls = _load(tmp_path, monkeypatch, uid=0)
    logs = []
    assert heal(logs.append) is False
    assert _rows(db) == sorted(accounts)
    assert any('2 accounts' in m for m in logs)
    assert calls == []


def test_two_old_accounts_are_left_alone(tmp_path, monkeypatch):
    accounts = [_OLD, ('acc-other', '', '', 0)]
    db = _make_store(tmp_path, accounts)
    heal, _ = _load(tmp_path, monkeypatch, uid=0)
    assert heal() is False
    assert _rows(db) == sorted(accounts)


def test_non_root_console_takes_the_store_through_the_broker_first(tmp_path, monkeypatch):
    db = _make_store(tmp_path, [_OLD])
    os.chmod(db, 0o444)  # root-owned 644 stand-in: the console cannot write it
    heal, calls = _load(tmp_path, monkeypatch, uid=1001)
    assert heal() is True
    assert ['broker', 'chown', '1001:1001', str(db)] in calls
    assert _rows(db) == [('acc-old', 'netbird.selfhosted', 'private', 1)]


def test_no_store_or_no_accounts_table_is_a_quiet_no_op(tmp_path, monkeypatch):
    heal, calls = _load(tmp_path, monkeypatch, uid=0)
    assert heal() is False  # NetBird not installed / no store yet
    data = tmp_path / 'data'
    data.mkdir()
    sqlite3.connect(data / 'store.db').close()  # empty file: store not migrated yet
    logs = []
    assert heal(logs.append) is False  # must not raise
    assert calls == []


def test_empty_store_with_no_account_is_left_alone(tmp_path, monkeypatch):
    db = _make_store(tmp_path, [])
    heal, _ = _load(tmp_path, monkeypatch, uid=0)
    assert heal() is False
    assert _rows(db) == []


def test_domain_constant_is_the_one_netbird_hard_wires():
    """management/server DefaultSelfHostedDomain, used by the combined server (no setting)."""
    m = re.search(r"^NETBIRD_SELFHOSTED_DOMAIN\s*=\s*'([^']+)'", APP, re.M)
    assert m and m.group(1) == 'netbird.selfhosted'


@pytest.mark.parametrize('anchor, label', [
    ("_heal_netbird_account_domain(lambda m: print(f\"Startup migration: {m}\", flush=True))",
     'console start (also runs after Update Now)'),
    ("_heal_netbird_account_domain(plog)", 'the end of NetBird Deploy'),
    ("_heal_netbird_account_domain()  # ops #1534", 'the NetBird card Update button'),
])
def test_heal_is_called_where_an_old_store_is_met(anchor, label):
    assert anchor in APP, f'the account-domain heal is not called from {label}'
