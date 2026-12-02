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
"""RHEL two-server Update: the "database is up" check on Server One really runs (ops #1685).

The Update button upgrades the core and the database package, then asks Server One:
"is PostgreSQL running and is the cot database there?" The question is a shell string that
starts with `_PG_REMOTE_PGSVC_SH`, which ends in `done; true`. The old code joined the next
command with a space, so the shell ran `true sudo -u postgres psql ...`: no output, no PG_OK,
and a good upgrade was called "Database upgrade failed" with TAK Server left stopped.

The older tests of this update fake that constant as `true`, so they could not see it. These
tests use the real constant, take the exact text the Update sends over SSH, and run it in a
real shell with stub `sudo`, `psql` and `systemctl` on PATH.
"""
import importlib.util
import os
import pathlib
import re
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
HARNESS = REPO / 'tests' / 'test_takserver_update_paths_ops1336.py'


def _harness():
    spec = importlib.util.spec_from_file_location('update_paths_ops1336_harness', HARNESS)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sent_check_texts(monkeypatch):
    """Run the RHEL two-server update with the REAL pgsvc constant and return every command it
    sent over SSH that waits for PG_OK, together with the run's status."""
    h = _harness()
    sent = []
    orig_load = h._load

    def load(names, extra=None, consts=()):
        extra = dict(extra or {})
        extra.pop('_PG_REMOTE_PGSVC_SH', None)          # use the real one from app.py
        extra['TAK_PG_MAJORS'] = (15, 18)
        ssh = extra['_ssh_probe']

        def spy(cfg, cmd, timeout=15):
            sent.append(cmd)
            return ssh(cfg, cmd, timeout)
        extra['_ssh_probe'] = spy
        return orig_load(names, extra, tuple(consts) + ('_PG_REMOTE_PGSVC_SH',))

    monkeypatch.setattr(h, '_load', load)
    events, status, text = h._split_run('run_takserver_upgrade_two_server_rhel')
    return [c for c in sent if 'PG_OK' in c], status, text


def _server_one(tmp_path, cot_listed=True, pg_active=True):
    """A fake Server One: stub sudo/psql/systemctl first on PATH, PostgreSQL 18 installed."""
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    (bindir / 'sudo').write_text(
        '#!/bin/sh\n'
        '# sudo -u USER CMD... or sudo CMD...: drop the sudo part, run the command\n'
        'if [ "$1" = "-u" ]; then shift 2; fi\n'
        'exec "$@"\n')
    (bindir / 'psql').write_text(
        '#!/bin/sh\n'
        + ('echo " cot       | martiuser | UTF8"\necho " postgres  | postgres  | UTF8"\n' if cot_listed
           else 'echo " postgres  | postgres  | UTF8"\n'))
    (bindir / 'systemctl').write_text(
        '#!/bin/sh\n'
        'case "$1" in\n'
        '  list-unit-files) echo "postgresql-18.service enabled enabled";;\n'
        '  is-active) ' + ('exit 0' if pg_active else 'echo inactive; exit 3') + ';;\n'
        'esac\n')
    for f in bindir.iterdir():
        f.chmod(0o755)
    return {'PATH': str(bindir) + os.pathsep + os.environ.get('PATH', ''), 'HOME': str(tmp_path)}


def _run_check(cmd, env):
    return subprocess.run(['bash', '-c', cmd], env=env, capture_output=True, text=True, timeout=30)


def test_the_update_sends_exactly_one_database_check(monkeypatch):
    texts, status, log = _sent_check_texts(monkeypatch)
    assert len(texts) == 1, texts


def test_the_check_the_update_sends_says_pg_ok_when_postgres_is_up_and_cot_exists(monkeypatch, tmp_path):
    (text,) = _sent_check_texts(monkeypatch)[0]
    r = _run_check(text, _server_one(tmp_path))
    assert 'PG_OK' in r.stdout, f'stdout={r.stdout!r} stderr={r.stderr!r} text={text!r}'


def test_the_check_says_nothing_when_the_cot_database_is_missing(monkeypatch, tmp_path):
    (text,) = _sent_check_texts(monkeypatch)[0]
    r = _run_check(text, _server_one(tmp_path, cot_listed=False))
    assert 'PG_OK' not in r.stdout


def test_the_check_says_nothing_when_postgres_is_not_running(monkeypatch, tmp_path):
    (text,) = _sent_check_texts(monkeypatch)[0]
    r = _run_check(text, _server_one(tmp_path, pg_active=False))
    assert 'PG_OK' not in r.stdout


def test_no_command_is_built_by_gluing_the_pg_shell_constants_on_with_a_space():
    """The two constants end in `; true`. Anything after them must follow a `;`."""
    bad = re.findall(r"_PG_REMOTE_PG(?:SVC|DATA)_SH\s*\+\s*' '", APP)
    assert bad == []
