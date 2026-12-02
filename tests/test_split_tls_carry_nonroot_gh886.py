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
"""Two-server 5.8 migration: the database TLS reaches the new cluster with a non-root SSH user (gh #886).

`_tak58_s1_carry_db_tls` runs its script on Server One as the configured SSH user. With a
non-root user that has sudo, the first reads ran without sudo: takserver-setup-db.sh leaves
postgresql.conf 0600 postgres, and on RHEL the whole data directory is 0700, so the search found
nothing, the step said "nothing to carry", and that counted as success. TAK then came up against
a PostgreSQL 18 cluster with ssl off and could not connect (CoreConfig: verify-full).

The real script runs here against a sandbox laid out like Server One, where everything under the
PostgreSQL directories is unreadable unless the command goes through sudo, as on the real box:
1. With a Debian or a RHEL layout, the TLS block, the cert and key and the hostssl rule all reach
   the new cluster, and the step reports TLSCARRY-SSL=on.
2. "Nothing to carry" is a failure when CoreConfig has TAK connect with TLS, and still a success
   when it does not.
"""

import ast
import os
import pathlib
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

CORECONFIG_TLS = ('<connection url="jdbc:postgresql://10.0.0.2:5432/cot" username="martiuser" '
                  'password="x" sslEnabled="true" sslMode="verify-full" '  # gitleaks:allow
                  'sslRootCert="/opt/tak/certs/files/takdb-root.crt"/>')
CORECONFIG_PLAIN = ('<connection url="jdbc:postgresql://10.0.0.2:5432/cot" username="martiuser" '
                    'password="x"/>')  # gitleaks:allow
HOSTSSL = 'hostssl all all 10.0.0.1/32 scram-sha-256'


def _cut(name):
    # By the parser, not a regex: this function's shell script has lines in column 0.
    for node in ast.parse(APP).body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return '\n'.join(APP.splitlines()[node.lineno - 1:node.end_lineno]) + '\n'
    return None


# A stand-in for sudo: root can read the locked paths, nobody else can. The paths open for the
# length of each sudo'd command (counted, so a pipeline of two sudo commands is safe) and close
# again after it.
FAKE_SUDO = r'''#!/bin/bash
while [ $# -gt 0 ]; do case "$1" in -u) shift 2 ;; -n|-E|-H) shift ;; *) break ;; esac; done
# Parents are listed first: open in that order, lock again in reverse.
_set() { if [ "$1" = 0000 ]; then tac "$SB/.locked"; else cat "$SB/.locked"; fi | while read -r p; do chmod "$1" "$p"; done; }
exec 9>"$SB/.lock"
flock 9; n=$(cat "$SB/.open" 2>/dev/null || echo 0); [ "$n" = 0 ] && _set 0700; echo $((n + 1)) > "$SB/.open"; flock -u 9
"$@"; rc=$?
flock 9; n=$(( $(cat "$SB/.open") - 1 )); echo "$n" > "$SB/.open"; [ "$n" = 0 ] && _set 0000; flock -u 9
exit $rc
'''

# psql answers for the NEW cluster, the way `sudo -u postgres psql -c 'SHOW …'` does on the box.
FAKE_PSQL = r'''#!/bin/bash
q="${@: -1}"
case "$q" in
  *config_file*)    echo "$NEWCONF" ;;
  *hba_file*)       echo "$NEWHBA" ;;
  *data_directory*) echo "$NEWDATA" ;;
  *server_version*) echo "18.1" ;;
  *"current_setting('ssl')"*) grep -q "^ssl = on" "$NEWCONF" && echo on || echo off ;;
  *) echo 1 ;;
esac
'''

# `install -o postgres -g postgres` needs root; the ownership is not what is under test.
FAKE_INSTALL = r'''#!/bin/bash
a=(); while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) a+=("$1"); shift ;; esac; done
exec "$REAL_INSTALL" "${a[@]}"
'''


def _write(path, text, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)


@pytest.fixture
def server_one(tmp_path):
    """Builds a Server One sandbox and returns (build, run). `build(layout, tls)` lays it out;
    `run(coreconfig)` runs the real _tak58_s1_carry_db_tls against it."""
    if not shutil.which('flock'):
        pytest.skip('flock is needed for the sudo stand-in')
    sb = tmp_path / 'sb'
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    for name, body in (('sudo', FAKE_SUDO), ('psql', FAKE_PSQL), ('install', FAKE_INSTALL),
                       ('pg_ctlcluster', '#!/bin/bash\nexit 0\n'), ('sleep', '#!/bin/bash\nexit 0\n')):
        _write(bindir / name, body, 0o755)
    state = {}

    def build(layout, tls=True):
        if layout == 'debian':
            old_conf = sb / 'etc/postgresql/15/main/postgresql.conf'
            old_data = sb / 'var/lib/postgresql/15/main'
            new_conf = sb / 'etc/postgresql/18/main/postgresql.conf'
            new_data = sb / 'var/lib/postgresql/18/main'
        else:
            old_data = sb / 'var/lib/pgsql/15/data'
            old_conf = old_data / 'postgresql.conf'
            new_data = sb / 'var/lib/pgsql/18/data'
            new_conf = new_data / 'postgresql.conf'
        block = (f"ssl = on # infra-TAK-dbtls\n"
                 f"ssl_cert_file = '{old_data}/infratak-db.crt' # infra-TAK-dbtls\n"
                 f"ssl_key_file = '{old_data}/infratak-db.key' # infra-TAK-dbtls\n"
                 f"password_encryption = scram-sha-256 # infra-TAK-dbtls\n") if tls else ''
        _write(old_conf, "listen_addresses = '*'\n" + block, 0o600)
        _write(old_conf.parent / 'pg_hba.conf', 'local all all peer\n' + (HOSTSSL + '\n' if tls else ''), 0o600)
        _write(old_data / 'infratak-db.crt', 'CERT\n')
        _write(old_data / 'infratak-db.key', 'KEY\n', 0o600)  # gitleaks:allow
        _write(new_conf, "listen_addresses = '*'\n", 0o600)
        # PG15's pg_hba had no trailing newline on the real box; keep that here.
        _write(new_conf.parent / 'pg_hba.conf', 'host all martiuser 0.0.0.0/0 md5', 0o600)
        new_data.mkdir(parents=True, exist_ok=True)
        # What only root may read: the two configs and their rules on Debian, the data
        # directories (0700 postgres) on both. Parents first.
        if layout == 'debian':
            locked = [old_data, new_data, old_conf, old_conf.parent / 'pg_hba.conf',
                      new_conf, new_conf.parent / 'pg_hba.conf']
        else:
            locked = [sb / 'var/lib/pgsql', old_data, new_data]
        (sb / '.locked').write_text(''.join(f'{p}\n' for p in locked))
        state.update(new_conf=new_conf, new_hba=new_conf.parent / 'pg_hba.conf', new_data=new_data,
                     locked=locked)
        for p in reversed(locked):
            p.chmod(0)

    def run(coreconfig=CORECONFIG_TLS):
        env = dict(os.environ, SB=str(sb), PATH=f'{bindir}:{os.environ["PATH"]}',
                   REAL_INSTALL=shutil.which('install'), NEWCONF=str(state['new_conf']),
                   NEWHBA=str(state['new_hba']), NEWDATA=str(state['new_data']))

        def probe(s1, script, timeout=300):
            script = (script.replace('/etc/postgresql', f'{sb}/etc/postgresql')
                            .replace('/var/lib/pgsql', f'{sb}/var/lib/pgsql'))
            r = subprocess.run(['bash', '-s'], input=script, capture_output=True, text=True,
                               env=env, timeout=60)
            return r.returncode == 0, r.stdout + r.stderr

        said = []
        n = {'_ssh_probe': probe, '_read_priv': lambda path: coreconfig}
        exec(compile(_cut('_tak58_s1_carry_db_tls'), 'app.py:_tak58_s1_carry_db_tls', 'exec'), n)
        ok = n['_tak58_s1_carry_db_tls']({'host': 'server-one'}, said.append)
        return ok, '\n'.join(said)

    def opened(path):
        for p in state.get('locked', []):
            p.chmod(0o700)
        return path.read_text()

    yield build, run, state, opened
    for p in state.get('locked', []):
        if p.exists():
            p.chmod(0o700)


@pytest.mark.skipif(os.geteuid() == 0, reason='as root nothing is unreadable, so this proves nothing')
@pytest.mark.parametrize('layout', ['debian', 'rhel'])
def test_tls_reaches_the_new_cluster_with_a_non_root_ssh_user(server_one, layout):
    build, run, state, opened = server_one
    build(layout)
    ok, said = run()
    assert ok, said
    assert 'TLSCARRY-SSL=on' in said, said
    conf = opened(state['new_conf'])
    assert 'ssl = on # infra-TAK-dbtls' in conf
    assert f"ssl_cert_file = '{state['new_data']}/infratak-db.crt' # infra-TAK-dbtls" in conf
    assert f"ssl_key_file = '{state['new_data']}/infratak-db.key' # infra-TAK-dbtls" in conf
    assert (state['new_data'] / 'infratak-db.crt').read_text() == 'CERT\n'
    assert (state['new_data'] / 'infratak-db.key').read_text() == 'KEY\n'
    hba = opened(state['new_hba']).splitlines()
    assert HOSTSSL in hba
    assert 'host all martiuser 0.0.0.0/0 md5' in hba  # the newline guard kept the rules apart


def test_nothing_to_carry_is_a_failure_when_tak_connects_with_tls(server_one):
    build, run, state, opened = server_one
    build('debian', tls=False)
    ok, said = run(CORECONFIG_TLS)
    assert 'nothing to carry' in said
    assert ok is False, said


def test_nothing_to_carry_is_still_fine_without_tls(server_one):
    build, run, state, opened = server_one
    build('debian', tls=False)
    ok, said = run(CORECONFIG_PLAIN)
    assert 'nothing to carry' in said
    assert ok is True, said
