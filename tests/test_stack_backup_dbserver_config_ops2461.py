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
"""Split install: the full-stack backup also keeps the database server's own config (ops #2461, plan item W7).

Before this, a backup of a split box held the cot dump and nothing else from Server One: no postgresql.conf, no
pg_hba.conf, no TLS files, no firewall rules. The remote script is RUN here against a fake PostgreSQL folder.
"""
import ast
import base64
import io
import json
import os
import pathlib
import shlex
import subprocess
import sys
import tarfile

import pytest

from test_stack_backup_size_behavior_ops2218 import _console, _good_snapshot

REPO = pathlib.Path(__file__).resolve().parent.parent
SRC = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(SRC)
KEY = b'made-up db key text\n'


def _take(*names):
    out = []
    for n in TREE.body:
        if (isinstance(n, ast.FunctionDef) and n.name in names) or \
                (isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', '') in names):
            out.append(ast.get_source_segment(SRC, n))
    assert len(out) == len(names)
    return '\n\n'.join(out)


@pytest.fixture
def server_one(tmp_path):
    """A fake database server: PostgreSQL's files, a stub for runuser, and ufw's saved rules."""
    pg, stubs = tmp_path / 'pg', tmp_path / 'bin'
    pg.mkdir()
    stubs.mkdir()
    (pg / 'postgresql.conf').write_text('ssl = on\n')
    (pg / 'pg_hba.conf').write_text('hostssl cot martiuser 10.0.0.2/32 scram-sha-256\n')
    (pg / 'infratak-db.crt').write_text('made-up certificate\n')
    (pg / 'infratak-db.key').write_bytes(KEY)
    (stubs / 'runuser').write_text(f'''#!/bin/sh
case "$*" in
  *config_file*) echo "{pg}/postgresql.conf" ;;
  *hba_file*) echo "{pg}/pg_hba.conf" ;;
  *data_directory*) echo "{pg}" ;;
esac
''')
    (pg / 'user.rules').write_text('-A ufw-user-input -p tcp --dport 5432 -s 10.0.0.2 -j ACCEPT\n')
    for f in stubs.iterdir():
        f.chmod(0o755)
    return pg, stubs


def _reader(stubs, target=('s1', ''), user='root', answer=None, rules='/nonexistent'):
    """The real _stack_s1_pgconfig. SSH is replaced by a local shell that sees the stubs first."""
    sent = []

    def ssh(cfg, cmd, timeout=15, stdin_data=None):
        sent.append(cmd)
        if answer is not None:
            return answer
        argv = shlex.split(cmd)
        assert argv[:3] == ['/usr/bin/python3', '-I', '-c']
        argv[3] = argv[3].replace('/etc/ufw/user.rules', str(rules)).replace('/etc/firewalld', '/nonexistent')
        r = subprocess.run([sys.executable] + argv[1:], capture_output=True, text=True, timeout=60,
                           env={'PATH': f'{stubs}:/usr/bin:/bin'})
        return r.returncode == 0, 'login banner\n' + r.stdout.strip()
    ns = {'json': json, '_b64': base64, 'shlex': shlex, '_ssh_probe': ssh,
          '_dbserver_target': lambda: ({'host': '10.0.0.3', 'ssh_user': user}, '') if target[0] else (None, target[1]),
          '_dbserver_priv': lambda s1: '' if s1['ssh_user'] == 'root' else 'sudo -n '}
    exec(_take('_S1_PGCONFIG_PY', '_S1_PGCONFIG_NAMES', '_stack_s1_pgconfig'), ns)
    ns['sent'] = sent
    return ns


def test_reads_the_config_the_tls_files_and_the_firewall(server_one):
    files, missing = _reader(server_one[1], rules=server_one[0] / 'user.rules')['_stack_s1_pgconfig']()
    assert missing == []
    assert files['postgresql.conf'] == b'ssl = on\n' and files['infratak-db.key'] == KEY
    assert b'5432' in files['ufw-user.rules'] and set(files) == {
        'postgresql.conf', 'pg_hba.conf', 'infratak-db.crt', 'infratak-db.key', 'ufw-user.rules'}


def test_a_link_is_never_followed(server_one, tmp_path):
    """The folder belongs to the postgres account: a link there must not make root read another file."""
    pg, stubs = server_one
    secret = tmp_path / 'root-only'
    secret.write_text('must not leave the box')
    for name in ('infratak-db.key', 'pg_hba.conf'):
        (pg / name).unlink()
        (pg / name).symlink_to(secret)
    files, missing = _reader(stubs)['_stack_s1_pgconfig']()
    assert 'infratak-db.key' not in files and missing == ['pg_hba.conf']
    assert all(b'must not leave' not in v for v in files.values())


def test_pipes_and_huge_files_do_not_hang_or_fill_the_backup(server_one):
    pg, stubs = server_one
    (pg / 'infratak-db.crt').unlink()
    os.mkfifo(pg / 'infratak-db.crt')
    (pg / 'postgresql.conf').write_bytes(b'#' * 300000)
    files, missing = _reader(stubs)['_stack_s1_pgconfig']()
    assert 'infratak-db.crt' not in files and missing == ['postgresql.conf']


def test_no_tls_files_is_normal(server_one):
    pg, stubs = server_one
    (pg / 'infratak-db.crt').unlink()
    (pg / 'infratak-db.key').unlink()
    assert _reader(stubs)['_stack_s1_pgconfig']()[1] == []


def test_one_box_install_asks_nobody(server_one):
    ns = _reader(server_one[1], target=(None, 'this is not a split install'))
    assert ns['_stack_s1_pgconfig']() is None and ns['sent'] == []


def test_non_root_ssh_user_goes_through_sudo_without_a_prompt():
    ns = _reader('', user='ubuntu', answer=(False, 'sudo: a password is required'))
    with pytest.raises(RuntimeError, match='did not answer'):
        ns['_stack_s1_pgconfig']()
    assert ns['sent'][0].startswith('sudo -n /usr/bin/python3 -I -c ')


@pytest.mark.parametrize('out', ['', 'hello', 'INFRATAK-PGCONFIG {bad', 'INFRATAK-PGCONFIG []',
                                 'INFRATAK-PGCONFIG {"files": {"infratak-db.key": "%s"' % base64.b64encode(KEY).decode()])
def test_a_bad_answer_is_an_error_without_the_content(out):
    with pytest.raises(RuntimeError) as e:
        _reader('', answer=(True, out))['_stack_s1_pgconfig']()
    assert base64.b64encode(KEY).decode() not in str(e.value) and e.value.__cause__ is None


def _backup(tmp_path, monkeypatch, pgconfig):
    ns, _settings = _console(tmp_path, _good_snapshot)
    ns['subprocess'] = subprocess
    ns['_stack_s1_pgconfig'] = pgconfig
    log = []
    ok, m = ns['_stack_backup']('stack-w7', plog=log.append)
    return ok, m, '\n'.join(log), pathlib.Path(ns['STACK_BACKUP_DIR']) / 'stack-w7'


def test_the_backup_holds_the_part(tmp_path, monkeypatch):
    ok, m, log, dest = _backup(tmp_path, monkeypatch, lambda: ({'pg_hba.conf': b'x\n', 'infratak-db.key': KEY}, []))
    assert ok and 'warnings' not in m
    part = next(p for p in m['parts'] if p['name'] == 'serverone-pgconfig.tar.gz')
    assert part['kind'] == 'reference' and part['ok'] and len(part['sha256']) == 64
    with tarfile.open(fileobj=io.BytesIO((dest / part['name']).read_bytes())) as tf:
        assert tf.extractfile('infratak-db.key').read() == KEY and all(i.mode == 0o600 for i in tf)
    assert KEY.decode().strip() not in log


@pytest.mark.parametrize('got', [RuntimeError('the database server did not answer'), ({}, ['postgresql.conf', 'pg_hba.conf'])])
def test_a_problem_is_a_warning_and_never_blocks_an_upgrade(tmp_path, monkeypatch, got):
    def pgconfig():
        if isinstance(got, Exception):
            raise got
        return got
    ok, m, log, _dest = _backup(tmp_path, monkeypatch, pgconfig)
    assert ok and m['ok'] and m['failed'] == []
    assert m['warnings'] and 'WARNING' in log


def test_one_box_backup_is_unchanged(tmp_path, monkeypatch):
    ok, m, _log, _dest = _backup(tmp_path, monkeypatch, lambda: None)
    assert ok and [p['name'] for p in m['parts']] == ['takserver'] and 'warnings' not in m


def test_a_restore_never_writes_it_to_a_live_database_server():
    body = _take('_stack_restore')
    assert "p['kind'] == 'config'" in body and "p['kind'] == 'reference'" in body
    assert 'serverone' not in _take('_stack_restore_targets')


def test_every_name_the_reader_uses_exists_in_app_py():
    """The tests above hand the function its names. app.py imports base64 as _b64: check the real module."""
    fn = next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == '_stack_s1_pgconfig')
    top = {a.asname or a.name for n in TREE.body if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
    used = {n.value.id for n in ast.walk(fn) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)}
    assert {'json', '_b64', 'shlex'} <= top and not {'base64'} & used
