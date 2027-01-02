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
"""Snapshot download: the URL value never goes into a command (ops #2610, CodeQL).

1. The snapshot name in every command comes from the console's own snapshot list
   (settings 'tak_snapshots'). The URL value only picks the entry. A folder that is on
   disk but not in the list is "not found" (py/command-line-injection).
2. A failed staging copy does not send the exception text to the browser
   (py/stack-trace-exposure). The detail goes to the console log.
3. The label rule allows a leading '-'. tar gets '--' before the name, so a snapshot
   named '-I...' is a folder name, never a tar option.

The route runs for real (Flask test client, real tar); only the console's helpers are stubbed.
"""

import ast
import io
import os
import pathlib
import re
import subprocess
import tarfile

import pytest

flask = pytest.importorskip('flask')
werk = pytest.importorskip('werkzeug.security')

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
ADMIN_PASSWORD = 'console-password-2610'  # made-up test value  gitleaks:allow
DASH_LABEL = '-Ino-such-program-ops2610'
INNER_DETAIL = 'INNER-DETAIL-ops2610 /opt/tak/snapshots/.dl-x'


def _func(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    return None


class _Harness:
    def __init__(self, tmp_path, registered, broker=False, sudo_fails_on=None):
        self.snapshots = tmp_path / 'snapshots'
        self.snapshots.mkdir()
        self.priv = []
        auth = {'password_hash': werk.generate_password_hash(ADMIN_PASSWORD)}

        def _sudo_wrap(cmd):
            cmd = list(cmd)
            self.priv.append(cmd)
            if sudo_fails_on and cmd[0] == sudo_fails_on:
                raise RuntimeError(INNER_DETAIL)
            if cmd[0] == 'chown':
                return ['true']
            return cmd

        self.ns = {
            'os': os, 're': re, 'jsonify': flask.jsonify, 'request': flask.request,
            'SNAPSHOT_DIR': str(self.snapshots),
            '_SNAPSHOT_LABEL_RE': re.compile(r'^[A-Za-z0-9._-]+$'),
            'load_settings': lambda: {'tak_snapshots': [{'label': x} for x in registered]},
            '_sudo_wrap': _sudo_wrap,
            '_broker_should_route': lambda: broker, '_broker_available': lambda: broker,
            'load_auth': lambda: auth, 'check_password_hash': werk.check_password_hash,
            'stored_hash_unusable': lambda h: '',
            'audit': lambda ev, detail='', **kw: None,
            '_backup_encryption_prepare': lambda: (None, None),   # ops #2979: no key saved
        }
        for name in ('_validate_snapshot_label', '_require_admin_password',
                     '_registered_snapshot_label', 'takserver_snapshot_download_api'):
            src = _func(name)
            if src is None and name == '_registered_snapshot_label':
                continue                     # before the fix: the route runs as it is
            assert src, f'{name} was renamed or removed'
            exec(compile(src, 'app.py', 'exec'), self.ns)
        app = flask.Flask('ops2610')
        app.add_url_rule('/api/takserver/snapshot/<label>/download',
                         view_func=self.ns['takserver_snapshot_download_api'], methods=['POST'])
        self.client = app.test_client()

    def snapshot(self, label):
        d = self.snapshots / label
        (d / 'config').mkdir(parents=True)
        (d / 'config' / 'CoreConfig.xml').write_text('<Configuration/>\n')
        return d

    def download(self, label, password=ADMIN_PASSWORD, **form):
        return self.client.post(f'/api/takserver/snapshot/{label}/download',
                                data={'admin_password': password, **form})


@pytest.fixture
def popens(monkeypatch):
    """Every command the route starts with Popen (the route imports subprocess itself)."""
    seen, real = [], subprocess.Popen

    def _rec(args, *a, **kw):
        seen.append(list(args))
        return real(args, *a, **kw)
    monkeypatch.setattr(subprocess, 'Popen', _rec)
    return seen


# ── 1. allow-list: the command name comes from the console's snapshot list ───────────────────

def test_a_folder_that_is_not_in_the_snapshot_list_is_not_found_and_starts_no_command(tmp_path, popens):
    h = _Harness(tmp_path, registered=['pre-upgrade-1'])
    h.snapshot('pre-upgrade-1')
    h.snapshot('stray-folder')
    r = h.download('stray-folder')
    r.get_data()
    assert r.status_code == 404, r.status_code
    assert r.get_json() == {'error': 'Snapshot not found'}
    assert popens == []
    assert h.download('stray-folder', check='1').status_code == 404


def test_a_listed_snapshot_still_downloads_as_a_full_archive(tmp_path, popens):
    h = _Harness(tmp_path, registered=['pre-upgrade-1'])
    h.snapshot('pre-upgrade-1')
    assert h.download('pre-upgrade-1', check='1').get_json() == {'ok': True}
    r = h.download('pre-upgrade-1')
    assert r.status_code == 200
    names = tarfile.open(fileobj=io.BytesIO(r.get_data()), mode='r:gz').getnames()
    assert 'pre-upgrade-1/config/CoreConfig.xml' in names, names
    assert popens and popens[-1][-1] == 'pre-upgrade-1'


def test_the_password_check_still_comes_before_the_list_so_names_do_not_leak(tmp_path):
    h = _Harness(tmp_path, registered=['pre-upgrade-1'])
    h.snapshot('pre-upgrade-1')
    assert h.download('stray-folder', password='wrong').status_code == 403
    assert h.download('pre-upgrade-1', password='wrong').status_code == 403


def test_a_listed_entry_that_is_on_no_disk_is_not_found(tmp_path, popens):
    h = _Harness(tmp_path, registered=['pre-upgrade-1'])
    assert h.download('pre-upgrade-1').status_code == 404
    assert popens == []


# ── 2. no exception text to the browser ──────────────────────────────────────────────────────

def test_a_failed_staging_copy_sends_no_exception_text(tmp_path, popens, capsys):
    h = _Harness(tmp_path, registered=['pre-upgrade-1'], broker=True, sudo_fails_on='mkdir')
    h.snapshot('pre-upgrade-1')
    r = h.download('pre-upgrade-1')
    body = r.get_data(as_text=True)
    assert r.status_code == 500, r.status_code
    assert 'INNER-DETAIL' not in body and '/opt/tak' not in body and 'RuntimeError' not in body, body
    assert 'error' in r.get_json()
    assert not [c for c in popens if c[0] == 'tar']
    assert 'INNER-DETAIL-ops2610' in capsys.readouterr().out    # the operator still finds the reason
    assert ['rm', '-rf', str(h.snapshots / '.dl-pre-upgrade-1')] in h.priv


def test_the_staged_download_still_works_on_the_non_root_console(tmp_path, popens):
    h = _Harness(tmp_path, registered=['pre-upgrade-1'], broker=True)
    h.snapshot('pre-upgrade-1')
    r = h.download('pre-upgrade-1')
    assert r.status_code == 200
    names = tarfile.open(fileobj=io.BytesIO(r.get_data()), mode='r:gz').getnames()
    assert 'pre-upgrade-1/config/CoreConfig.xml' in names, names
    assert not (h.snapshots / '.dl-pre-upgrade-1').exists()    # cleaned up after the stream


# ── 3. a leading '-' is a name, not a tar option ─────────────────────────────────────────────

def test_a_snapshot_named_with_a_leading_dash_downloads_as_that_folder(tmp_path, popens):
    h = _Harness(tmp_path, registered=[DASH_LABEL])
    h.snapshot(DASH_LABEL)
    r = h.download(DASH_LABEL)
    assert r.status_code == 200
    data = r.get_data()
    tar_argv = popens[-1]
    assert tar_argv[0] == 'tar' and tar_argv[-2:] == ['--', DASH_LABEL], tar_argv
    names = tarfile.open(fileobj=io.BytesIO(data), mode='r:gz').getnames()
    assert f'{DASH_LABEL}/config/CoreConfig.xml' in names, names
