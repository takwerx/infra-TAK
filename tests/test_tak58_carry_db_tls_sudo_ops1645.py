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
"""infra-TAK #886 / ops #1645: the two-server 5.8 migration carries the database TLS even when
Server One's SSH user is not root.

tak.gov's database package leaves postgresql.conf postgres:postgres 0600 inside a 0700 data
directory. `_tak58_s1_carry_db_tls` ran its first `grep -l ... 2>/dev/null` and its `[ -f cert ]`
checks as the plain SSH user, so on a sudo user the grep got "Permission denied", the error was
thrown away, and "nothing to carry" was counted as success. TAK then started with no TLS on the
new cluster and failed with "The server does not support SSL".

These tests cut the real function out of app.py and run the command it sends over SSH in bash,
with a fake `sudo`, `grep`, `id` and `psql` that behave like a box where the old config is only
readable by root. They fail on the base branch and pass with the fix.
"""

import ast
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(APP)


def _src(name):
    for node in _TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    return None


def _load(extra=None):
    n = {'re': re, 'shlex': shlex, 'os': os}
    for fn in ('_tak58_db_tls_expected', '_tak58_s1_carry_db_tls'):
        src = _src(fn)
        if src:
            exec(compile(src, 'app.py:' + fn, 'exec'), n)
    n.update(extra or {})           # fakes go in AFTER the real functions are defined
    return n


# ── a fake Server One, as a directory of shell shims ─────────────────────────────────────────

_FAKE_SUDO = r'''#!/bin/bash
echo "$*" >> "$FAKE_LOG"
while [ "${1:-}" = "-u" ]; do shift 2; done
if [ "${1:-}" = install ]; then
  shift; args=()
  while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2;; *) args+=("$1"); shift;; esac; done
  ROOT=1 exec install "${args[@]}"
fi
ROOT=1 exec "$@"
'''

_FAKE_ID = r'''#!/bin/bash
if [ -n "${ROOT:-}" ]; then echo 0; else echo 1000; fi
'''

# `grep -l` over the Debian/RHEL globs finds the OLD conf, but only for root. Reading anything in
# the old cluster's folder as the SSH user is "Permission denied", exactly like a 0700 data dir.
_FAKE_GREP = r'''#!/bin/bash
if [ -z "${ROOT:-}" ]; then
  for a in "$@"; do
    case "$a" in
      /etc/postgresql/*|/var/lib/pgsql/*|"$FAKE_OLD"/*) echo "grep: $a: Permission denied" >&2; exit 2;;
    esac
  done
fi
if [ "${1:-}" = "-l" ]; then
  [ "${FAKE_HAS_BLOCK:-1}" = 1 ] && echo "$FAKE_OLD/postgresql.conf"
  [ "${FAKE_HAS_BLOCK:-1}" = 1 ] && exit 0
  exit 1
fi
exec /usr/bin/grep "$@"
'''

_FAKE_PSQL = r'''#!/bin/bash
q="$*"
case "$q" in
  *"SHOW config_file"*)  [ -n "${FAKE_NEWCONF:-}" ] && echo "$FAKE_NEWCONF";;
  *"SHOW hba_file"*)     [ -n "${FAKE_NEWHBA:-}" ] && echo "$FAKE_NEWHBA";;
  *"SHOW data_directory"*) [ -n "${FAKE_NEWDATA:-}" ] && echo "$FAKE_NEWDATA";;
  *"SHOW server_version"*) echo "18.1";;
  *"current_setting('ssl')"*) echo "${FAKE_NEWSSL:-off}";;
  *"select 1"*) echo 1;;
esac
exit 0
'''

_FAKE_NOOP = '#!/bin/bash\nexit 0\n'


def _gnu_sed():
    try:
        return 'GNU' in subprocess.run(['sed', '--version'], capture_output=True, text=True).stdout
    except Exception:
        return False


class _Box:
    """A Server One whose old PostgreSQL files only root can read."""

    def __init__(self, tmp_path, new_ssl='off', has_block=True, full=False):
        self.tmp = tmp_path
        self.bin = tmp_path / 'bin'
        self.bin.mkdir()
        self.log = tmp_path / 'sudo.log'
        self.log.write_text('')
        self.old = tmp_path / 'old'
        self.new = tmp_path / 'new'
        self.old.mkdir()
        self.new.mkdir()
        (self.old / 'postgresql.conf').write_text(
            "ssl = on # infra-TAK-dbtls\n"
            "ssl_cert_file = '%s/db.crt' # infra-TAK-dbtls\n"
            "ssl_key_file = '%s/db.key' # infra-TAK-dbtls\n" % (self.old, self.old))
        (self.old / 'db.crt').write_text('CERT')
        (self.old / 'db.key').write_text('KEY')
        (self.old / 'pg_hba.conf').write_text('hostssl all all 10.0.0.5/32 scram-sha-256\n')
        (self.new / 'postgresql.conf').write_text("port = 5432\n")
        (self.new / 'pg_hba.conf').write_text("local all all peer")
        (self.new / 'data').mkdir()
        for name, body in (('sudo', _FAKE_SUDO), ('id', _FAKE_ID), ('grep', _FAKE_GREP),
                           ('psql', _FAKE_PSQL), ('pg_ctlcluster', _FAKE_NOOP),
                           ('systemctl', _FAKE_NOOP), ('sleep', _FAKE_NOOP)):
            p = self.bin / name
            p.write_text(body)
            p.chmod(p.stat().st_mode | stat.S_IEXEC)
        self.env = dict(os.environ, PATH='%s:%s' % (self.bin, os.environ['PATH']),
                        FAKE_LOG=str(self.log), FAKE_OLD=str(self.old),
                        FAKE_HAS_BLOCK='1' if has_block else '0', FAKE_NEWSSL=new_ssl)
        if full:
            self.env.update(FAKE_NEWCONF=str(self.new / 'postgresql.conf'),
                            FAKE_NEWHBA=str(self.new / 'pg_hba.conf'),
                            FAKE_NEWDATA=str(self.new / 'data'))
        self.sent = []

    def ssh_probe(self, host_cfg, cmd, timeout=15):
        """What SSH does: the remote login shell runs the command string as the SSH user."""
        self.sent.append(cmd)
        env = dict(self.env)
        if host_cfg.get('ssh_user') == 'root':
            env['ROOT'] = '1'
        r = subprocess.run(['bash', '-c', cmd], capture_output=True, text=True, env=env, timeout=60)
        return r.returncode == 0, (r.stdout or '').strip()

    def sudo_calls(self):
        return [l for l in self.log.read_text().splitlines() if l.strip()]


def _run(box, ssh_user='takadmin', expected=False):
    said = []
    n = _load({'_ssh_probe': box.ssh_probe, '_tak58_db_tls_expected': lambda: expected})
    ok = n['_tak58_s1_carry_db_tls']({'host': 'db1', 'ssh_user': ssh_user}, said.append)
    return ok, '\n'.join(said)


# ── 1. the reported bug: a sudo SSH user ─────────────────────────────────────────────────────

def test_a_non_root_ssh_user_finds_the_old_tls_block_instead_of_nothing_to_carry(tmp_path):
    """Base: the grep runs as the SSH user, gets Permission denied and says 'nothing to carry'.
    Fixed: the script runs as root, finds the block and goes on to ask the new cluster."""
    box = _Box(tmp_path)           # no FAKE_NEWCONF: the new cluster "cannot be asked"
    ok, text = _run(box)
    assert 'nothing to carry' not in text, text
    assert 'could not ask the new cluster' in text, text   # it got past the OLDCONF check
    assert ok is False


def test_the_whole_script_is_sent_to_run_as_root_for_a_sudo_user(tmp_path):
    box = _Box(tmp_path)
    _run(box)
    first = box.sudo_calls()[0]
    assert first.startswith('bash -c '), box.sudo_calls()


def test_a_root_ssh_user_does_not_need_sudo_for_the_outer_shell(tmp_path):
    box = _Box(tmp_path)
    _run(box, ssh_user='root')
    assert box.sudo_calls() == [] or not box.sudo_calls()[0].startswith('bash -c '), box.sudo_calls()


@pytest.mark.skipif(not _gnu_sed(), reason='the script uses GNU sed -i (Ubuntu and Rocky Server One)')
def test_a_non_root_ssh_user_gets_the_tls_carried_and_ssl_on(tmp_path):
    box = _Box(tmp_path, new_ssl='on', full=True)
    ok, text = _run(box)
    assert ok is True, text
    assert 'Database TLS restored' in text
    conf = (box.new / 'postgresql.conf').read_text()
    assert 'ssl = on # infra-TAK-dbtls' in conf
    assert (box.new / 'data' / 'db.crt').read_text() == 'CERT'
    assert (box.new / 'data' / 'db.key').read_text() == 'KEY'
    hba = (box.new / 'pg_hba.conf').read_text()
    assert 'local all all peer\nhostssl all all 10.0.0.5/32 scram-sha-256' in hba   # newline guard


# ── 2. "nothing to carry" is only success when TLS is not wanted ─────────────────────────────

def test_nothing_to_carry_is_a_failure_when_coreconfig_wants_tls_and_ssl_is_off(tmp_path):
    box = _Box(tmp_path, new_ssl='off', has_block=False)
    ok, text = _run(box, expected=True)
    assert ok is False
    assert 'not "nothing to carry"' in text


def test_nothing_to_carry_is_fine_when_the_box_never_used_database_tls(tmp_path):
    box = _Box(tmp_path, new_ssl='off', has_block=False)
    ok, text = _run(box, expected=False)
    assert ok is True and 'nothing to carry' in text


def test_nothing_to_carry_is_fine_when_the_new_cluster_already_has_ssl_on(tmp_path):
    """TLS set up by hand (no infra-TAK marker): the running server decides, not the marker."""
    box = _Box(tmp_path, new_ssl='on', has_block=False)
    ok, text = _run(box, expected=True)
    assert ok is True, text


# ── 3. a retry: the new cluster already carries the block ────────────────────────────────────

def test_a_retry_where_the_new_cluster_already_carries_the_block_reports_the_real_ssl_state(tmp_path):
    box = _Box(tmp_path, new_ssl='on', full=True)
    box.env['FAKE_NEWCONF'] = str(box.old / 'postgresql.conf')    # grep -l finds the NEW conf
    ok, text = _run(box)
    assert ok is True, text


def test_a_retry_with_ssl_off_is_still_a_failure(tmp_path):
    box = _Box(tmp_path, new_ssl='off', full=True)
    box.env['FAKE_NEWCONF'] = str(box.old / 'postgresql.conf')
    ok, text = _run(box)
    assert ok is False


# ── 4. what "TLS expected" means ─────────────────────────────────────────────────────────────

def _expected(settings_pem='', coreconfig=''):
    n = {'re': re}
    exec(compile(_src('_tak58_db_tls_expected'), 'app.py', 'exec'), n)
    n['load_settings'] = lambda: {}
    n['_get_tak_deployment_config'] = lambda s: {'database': {'ssl_root_cert_pem': settings_pem}}
    n['_read_priv'] = lambda p: coreconfig
    return n['_tak58_db_tls_expected']()


def test_tls_is_expected_from_coreconfig_or_a_saved_certificate():
    assert _expected(coreconfig='<connection sslEnabled="true" sslMode="verify-full"/>') is True
    assert _expected(settings_pem='-----BEGIN CERTIFICATE-----\nAAA\n') is True
    assert _expected(coreconfig='<connection/>') is False
    assert _expected() is False
