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
"""ops #3139 (TAK-Portal #357): tell TAK Portal's CloudTAK Marketplace which files we edit.

TAK Portal's update helper (wrap-git-pull.sh, Portal 2.1.19 and newer) stops on any edited CloudTAK
file it did not make, unless an outside installer lists the file in
`cloudtak-marketplace-plugins/_host/external/<name>.touched` (one repo-relative path per line).
infra-TAK writes `infra-tak.touched` after its patches, on every deploy and update, for a
CloudTAK on this server and on a remote host.
"""

import ast
import os
import pathlib
import re
import shlex
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

NAMES = ('_CLOUDTAK_TILES_DOCKERFILE', '_CLOUDTAK_EVENTS_DOCKERFILE', '_CLOUDTAK_SERVER_ROUTE_FILES',
         '_CLOUDTAK_TOUCHED_DIR', '_CLOUDTAK_TOUCHED_NAME', '_CLOUDTAK_TOUCHED_CANDIDATES',
         '_cloudtak_git_at', '_cloudtak_write_touched_record')

pytestmark = pytest.mark.skipif(not shutil.which('git'), reason='git not installed')


def _load(ssh=None):
    src = ''.join(ast.get_source_segment(APP, n) + '\n\n' for n in TREE.body
                  if (isinstance(n, ast.FunctionDef) and n.name in NAMES)
                  or (isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in NAMES for t in n.targets)))
    ns = {'os': os, 'subprocess': subprocess, 'shlex': shlex}
    if ssh is not None:
        ns['_ssh_probe'] = ssh
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns


FILES = ('docker-compose.yml', 'tasks/pmtiles/Dockerfile.compose', 'tasks/events/Dockerfile',
         'api/stateless/routes/server.ts', 'api/routes/server.ts', 'package.json', 'README.md')


def _git(ct, *args):
    subprocess.run(['git', '-C', str(ct), '-c', 'user.name=t', '-c', 'user.email=t@t', *args],
                   check=True, capture_output=True, timeout=60)


def _box(tmp_path):
    """A CloudTAK checkout with every candidate file tracked and clean."""
    ct = tmp_path / 'CloudTAK'
    for rel in FILES:
        f = ct.joinpath(*rel.split('/'))
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text('upstream ' + rel + '\n')
    _git(ct, 'init', '-q')
    _git(ct, 'add', '-A')
    _git(ct, 'commit', '-q', '-m', 'upstream')
    return ct


def _edit(ct, rel):
    with open(ct.joinpath(*rel.split('/')), 'a') as fh:
        fh.write('# edited\n')


def _record(ct):
    return ct / 'cloudtak-marketplace-plugins' / '_host' / 'external' / 'infra-tak.touched'


def test_records_the_three_files_portal_stopped_on(tmp_path):
    """The customer's case: Portal named exactly these three."""
    ct = _box(tmp_path)
    for rel in ('docker-compose.yml', 'tasks/pmtiles/Dockerfile.compose', 'api/stateless/routes/server.ts'):
        _edit(ct, rel)
    assert _load()['_cloudtak_write_touched_record'](str(ct)) == [
        'docker-compose.yml', 'tasks/pmtiles/Dockerfile.compose', 'api/stateless/routes/server.ts']
    assert _record(ct).read_text() == ('docker-compose.yml\ntasks/pmtiles/Dockerfile.compose\n'
                                       'api/stateless/routes/server.ts\n')
    assert oct(_record(ct).stat().st_mode & 0o777) == '0o644'


def test_every_edited_file_we_patch_is_listed(tmp_path):
    """Portal stops on ANY edited tracked file that is not listed: list all five (arm64 events too)."""
    ct = _box(tmp_path)
    for rel in FILES[:5]:
        _edit(ct, rel)
    names = _load()['_cloudtak_write_touched_record'](str(ct))
    assert sorted(names) == sorted(FILES[:5])


def test_only_files_that_differ_are_listed(tmp_path):
    ct = _box(tmp_path)
    _edit(ct, 'docker-compose.yml')
    assert _load()['_cloudtak_write_touched_record'](str(ct)) == ['docker-compose.yml']
    assert _record(ct).read_text() == 'docker-compose.yml\n'


def test_an_edit_we_do_not_own_is_never_listed(tmp_path):
    """The operator's own edit to another file must still stop Portal (never hide it)."""
    ct = _box(tmp_path)
    _edit(ct, 'docker-compose.yml')
    _edit(ct, 'package.json')
    _edit(ct, 'README.md')
    (ct / 'untracked.txt').write_text('x')
    _load()['_cloudtak_write_touched_record'](str(ct))
    assert _record(ct).read_text() == 'docker-compose.yml\n'


def test_untracked_candidate_is_not_listed(tmp_path):
    """Portal keeps only tracked files; an untracked one would be a line for nothing."""
    ct = _box(tmp_path)
    _git(ct, 'rm', '-q', '-f', 'tasks/events/Dockerfile')
    _git(ct, 'commit', '-q', '-m', 'file dropped upstream')
    (ct / 'tasks' / 'events').mkdir(parents=True, exist_ok=True)
    (ct / 'tasks' / 'events' / 'Dockerfile').write_text('a file git does not track\n')
    _edit(ct, 'docker-compose.yml')
    _load()['_cloudtak_write_touched_record'](str(ct))
    assert _record(ct).read_text() == 'docker-compose.yml\n'


def test_no_edits_writes_nothing_and_removes_a_stale_record(tmp_path):
    ct = _box(tmp_path)
    fn = _load()['_cloudtak_write_touched_record']
    assert fn(str(ct)) == []
    assert not (ct / 'cloudtak-marketplace-plugins').exists()
    _edit(ct, 'docker-compose.yml')
    fn(str(ct))
    assert _record(ct).exists()
    _git(ct, 'checkout', '-q', '--', 'docker-compose.yml')
    assert fn(str(ct)) == []
    assert not _record(ct).exists()


def test_not_a_checkout_writes_nothing(tmp_path):
    ct = tmp_path / 'CloudTAK'
    ct.mkdir()
    assert _load()['_cloudtak_write_touched_record'](str(ct)) is None
    assert _load()['_cloudtak_write_touched_record'](str(tmp_path / 'missing')) is None
    assert not (ct / 'cloudtak-marketplace-plugins').exists()


def test_idempotent_and_keeps_other_files_in_the_folder(tmp_path):
    ct = _box(tmp_path)
    _edit(ct, 'docker-compose.yml')
    fn = _load()['_cloudtak_write_touched_record']
    fn(str(ct))
    other = ct / 'cloudtak-marketplace-plugins' / '_host' / 'external' / 'other.touched'
    other.write_text('api/routes/x.ts\n')
    (ct / 'cloudtak-marketplace-plugins' / '_host' / 'wrap-git-pull.sh').write_text('#!/bin/bash\n')
    before = _record(ct).stat().st_mtime_ns
    assert fn(str(ct)) == ['docker-compose.yml']
    assert _record(ct).stat().st_mtime_ns == before      # no rewrite when nothing changed
    assert other.read_text() == 'api/routes/x.ts\n'      # we never touch another installer's record
    assert (ct / 'cloudtak-marketplace-plugins' / '_host' / 'wrap-git-pull.sh').exists()
    assert not list((ct / 'cloudtak-marketplace-plugins' / '_host' / 'external').glob('*.tmp'))


def test_lines_pass_the_portal_path_rules(tmp_path):
    """Portal's safe_rel: no leading / or -, no .., only [A-Za-z0-9._/@+-]; name [A-Za-z0-9._-]+."""
    ns = _load()
    assert re.fullmatch(r'[A-Za-z0-9._-]+', ns['_CLOUDTAK_TOUCHED_NAME'].rsplit('.touched', 1)[0])
    assert ns['_CLOUDTAK_TOUCHED_NAME'].endswith('.touched')
    for p in ns['_CLOUDTAK_TOUCHED_CANDIDATES']:
        assert re.fullmatch(r'[A-Za-z0-9._/@+-]+', p) and not p.startswith(('/', '-')) and '..' not in p


def test_candidates_cover_every_file_our_patches_edit():
    """If a new patch edits another tracked file, it must be in the list or Portal stops on it."""
    ns = _load()
    cand = set(ns['_CLOUDTAK_TOUCHED_CANDIDATES'])
    assert {'docker-compose.yml', 'compose.yaml', 'tasks/pmtiles/Dockerfile.compose',
            'tasks/events/Dockerfile', 'api/stateless/routes/server.ts', 'api/routes/server.ts'} <= cand
    # every file name a _patch_cloudtak_* function opens is a candidate
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name.startswith('_patch_cloudtak_'):
            seg = ast.get_source_segment(APP, n)
            for lit in re.findall(r"'((?:[\w.-]+/)*[\w.-]*(?:Dockerfile[\w.]*|\.ya?ml|\.ts))'", seg):
                if lit in ('api/common/access.ts',):   # only read: the tiles build COPYs it, we do not edit it
                    continue
                assert lit in cand or lit.startswith('docker-compose.override'), (n.name, lit)


def test_remote_host_gets_the_same_record(tmp_path, monkeypatch):
    """A remote CloudTAK: the same list, written over ssh (here: a local shell with HOME set)."""
    home = tmp_path / 'home'
    home.mkdir()
    ct = _box(home)
    for rel in ('docker-compose.yml', 'tasks/pmtiles/Dockerfile.compose'):
        _edit(ct, rel)
    calls = []

    def fake_ssh(cfg, cmd='echo ok', timeout=15, stdin_data=None):
        calls.append(cmd)
        r = subprocess.run(['sh', '-c', cmd], capture_output=True, text=True, timeout=60, input=stdin_data,
                           env=dict(os.environ, HOME=str(home)))
        return (r.returncode == 0), ((r.stdout if r.returncode == 0 else (r.stdout + r.stderr)) or '').strip()

    ns = _load(ssh=fake_ssh)
    assert ns['_cloudtak_write_touched_record'](None, remote_cfg={'host': 'x'}) == [
        'docker-compose.yml', 'tasks/pmtiles/Dockerfile.compose']
    assert _record(ct).read_text() == 'docker-compose.yml\ntasks/pmtiles/Dockerfile.compose\n'
    assert oct(_record(ct).stat().st_mode & 0o777) == '0o644'
    assert oct(_record(ct).parent.stat().st_mode & 0o777) == '0o755'
    assert not list(_record(ct).parent.glob('*.tmp'))
    # the remote commands hold no edit text, only fixed names
    assert all('edited' not in c for c in calls)
    # no edits left: the remote record goes away
    _git(ct, 'checkout', '-q', '--', '.')
    assert ns['_cloudtak_write_touched_record'](None, remote_cfg={'host': 'x'}) == []
    assert not _record(ct).exists()


def test_a_failed_write_never_raises(tmp_path):
    ct = _box(tmp_path)
    _edit(ct, 'docker-compose.yml')
    (ct / 'cloudtak-marketplace-plugins').write_text('a file, not a folder')
    logs = []
    assert _load()['_cloudtak_write_touched_record'](str(ct), logs.append) is None
    assert any('non-fatal' in m for m in logs)


def test_all_four_patch_sites_write_the_record():
    """Deploy and Update, local and remote, each call it after the patches (a fifth site would be a fix)."""
    calls = [m.start() for m in re.finditer(r'_cloudtak_write_touched_record\(', APP)]
    defs = APP.index('def _cloudtak_write_touched_record(') + len('def ')
    sites = [c for c in calls if c != defs]
    assert len(sites) == 4
    ctx = [APP[max(0, s - 400):s] for s in sites]
    assert sum('remote_cfg=remote_cfg' in APP[s:s + 90] for s in sites) == 2
    # local deploy and local update: right after the port-hardening patch
    assert sum('compose' in c.lower() and 'port' in c.lower() for c in ctx) >= 2
