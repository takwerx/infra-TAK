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
"""Behavior of the full-stack backup size (ops #2218, PR 1042).

test_stack_backup_size_counts_tak_snapshot.py reads the source text. This one RUNS the real
`_stack_backup`, `_stack_backup_index_add` and `_stack_backup_space_needed` from app.py with
a fake TAK snapshot, and checks the numbers the Guard Dog page and the free-disk check use.
"""
import ast
import datetime
import json
import os
import pathlib
import re
import shutil
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parent.parent
MB = 1024 * 1024
SNAPSHOT_MB = 416.4          # a real test12 snapshot: cot.pgdump, CoreConfig, certs
WANT = ('_STACK_BACKUP_LABEL_RE', 'STACK_BACKUP_MIN_FREE', '_stack_backup_space_needed',
        '_stack_backup', '_stack_backup_index_add', '_sha256_path')


def _console(tmp_path, snap):
    """The real functions from app.py, with the box (disk, TAK, settings) replaced."""
    src = (REPO / 'app.py').read_text(encoding='utf-8')
    parts = {}
    for node in ast.parse(src).body:
        if isinstance(node, ast.FunctionDef) and node.name in WANT:
            parts[node.name] = ast.get_source_segment(src, node)
        elif isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', None) in WANT:
            parts[node.targets[0].id] = ast.get_source_segment(src, node)
    assert set(parts) == set(WANT), set(WANT) - set(parts)
    settings = {'stack_backups': []}
    dest_root = tmp_path / 'backups'
    cfg = tmp_path / 'config'
    cfg.mkdir()

    def _write(path, text, perm=0o600):
        pathlib.Path(path).write_text(text)

    ns = {
        'os': os, 'json': json, 're': re, 'time': time, 'shutil': shutil, 'tempfile': tempfile,
        'datetime': datetime.datetime, 'hashlib': __import__('hashlib'),
        'VERSION': 'test', 'STACK_BACKUP_DIR': str(dest_root), 'SNAPSHOT_DIR': str(tmp_path / 'snapshots'),
        'CONFIG_DIR': str(cfg), '_FREE_SPACE_BACKUPS_HINT': '',
        'load_settings': lambda: settings, 'save_settings': lambda s: settings.update(s),
        'detect_modules': lambda fresh=False: {'takserver': {'installed': True}},
        '_read_priv': lambda p: '', '_distro_family': lambda: 'debian',
        '_makedirs_priv': lambda p, mode=0o700: os.makedirs(p, exist_ok=True),
        '_write_priv': _write, '_stack_backup_free_bytes': lambda: 500 * 1024 * MB,
        '_tak_snapshot': lambda label, plog=None: snap(label),
        '_takportal_dir': lambda: str(tmp_path / 'no-takportal'),
        '_sudo_wrap': lambda argv: argv, '_chmod_priv': lambda p, mode: None,
        '_read_priv_bytes': lambda p: b'', '_stack_pg_dump_priv': None, '_stack_nodered_tar_priv': None,
    }
    exec(compile('\n\n'.join(parts[n] for n in WANT), 'app.py', 'exec'), ns)
    return ns, settings


def _good_snapshot(label):
    return True, {'size_mb': SNAPSHOT_MB, 'db_dump': True}


def test_backup_total_counts_the_tak_snapshot(tmp_path):
    ns, settings = _console(tmp_path, _good_snapshot)
    ok, m = ns['_stack_backup']('stack-t1', plog=lambda x: None)
    assert ok, m
    part = next(p for p in m['parts'] if p['name'] == 'takserver')
    assert part['size'] == int(SNAPSHOT_MB * MB), 'the snapshot part must carry its size'
    assert m['size'] >= int(SNAPSHOT_MB * MB), 'the backup total must include the snapshot'
    ns['_stack_backup_index_add'](m)
    assert settings['stack_backups'][-1]['size'] == m['size']      # what the Guard Dog list shows


def test_next_backup_needs_twice_the_real_size(tmp_path):
    ns, settings = _console(tmp_path, _good_snapshot)
    ok, m = ns['_stack_backup']('stack-t2', plog=lambda x: None)
    ns['_stack_backup_index_add'](m)
    # 2x the 416 MB snapshot is below the 2 GB floor: the floor still wins, never less than it.
    assert ns['_stack_backup_space_needed']() == max(ns['STACK_BACKUP_MIN_FREE'], 2 * m['size'])
    assert m['size'] > 400 * MB


def test_big_snapshot_raises_the_free_disk_need_above_the_floor(tmp_path):
    ns, settings = _console(tmp_path, lambda label: (True, {'size_mb': 3000, 'db_dump': True}))
    ok, m = ns['_stack_backup']('stack-t3', plog=lambda x: None)
    ns['_stack_backup_index_add'](m)
    assert ns['_stack_backup_space_needed']() == 2 * 3000 * MB      # was the 2 GB floor before the fix


def test_missing_cot_dump_is_incomplete_but_still_sized(tmp_path):
    ns, settings = _console(tmp_path, lambda label: (True, {'size_mb': 12.0, 'db_dump': False}))
    ok, m = ns['_stack_backup']('stack-t4', plog=lambda x: None)
    assert not ok and m['failed'] == ['takserver']
    assert next(p for p in m['parts'] if p['name'] == 'takserver')['size'] == int(12.0 * MB)


def test_failed_snapshot_stays_size_zero(tmp_path):
    ns, settings = _console(tmp_path, lambda label: (False, 'pg_dump: connection refused'))
    ok, m = ns['_stack_backup']('stack-t5', plog=lambda x: None)
    assert not ok and m['size'] == 0


def test_old_index_entry_without_size_falls_back_to_the_floor(tmp_path):
    ns, settings = _console(tmp_path, _good_snapshot)
    settings['stack_backups'] = [{'label': 'stack-old', 'created': '2026-10-01T00:00:00Z', 'ok': True}]
    assert ns['_stack_backup_space_needed']() == ns['STACK_BACKUP_MIN_FREE']
    settings['stack_backups'] = [{'label': 'stack-old', 'ok': True, 'size': None}]
    assert ns['_stack_backup_space_needed']() == ns['STACK_BACKUP_MIN_FREE']
