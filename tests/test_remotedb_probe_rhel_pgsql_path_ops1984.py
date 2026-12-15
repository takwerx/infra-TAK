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
"""The remote-DB watch finds pg_isready on a Rocky/RHEL database host (ops #1984).

Field (found in the 10.4.14 T&E): a Rocky 9 database host with PostgreSQL 18 from PGDG
has its tools in /usr/pgsql-18/bin, which is not in the SSH user's PATH. The probe ran
`command -v pg_isready`, found nothing, and the watch logged "pg_isready not found in PATH
on Server One" every 2 minutes and sent the "management channel degraded" alert after
three probes, while the database was healthy.

The REAL script runs here. Its ssh is a stub that runs the REAL remote command in a local
sandbox that has a PATH with no PostgreSQL tools, and the absolute /usr/pgsql-* and
/usr/lib/postgresql paths are pointed into the sandbox.
"""

import os
import pathlib
import shutil
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
WATCH = (REPO / 'scripts' / 'guarddog' / 'tak-remotedb-watch.sh').read_text()

SSH_STUB = r'''#!/bin/bash
SB="%(sb)s"
cmd="${@: -1}"
cmd="${cmd//\/usr\/pgsql-/$SB/usr/pgsql-}"
cmd="${cmd//\/usr\/lib\/postgresql/$SB/usr/lib/postgresql}"
exec %(env)s -i PATH="$SB/rbin" %(bash)s -c "$cmd"
'''

# pg_isready that says "accepting" and records which copy answered
FAKE_ISREADY = '''#!/bin/sh
echo "$0" >> "%(sb)s/isready_used"
echo "/var/run/postgresql:5432 - accepting connections"
exit 0
'''
FAKE_PSQL = '#!/bin/sh\necho "$0" >> "%(sb)s/psql_used"\nexit 0\n'
# sudo -n -u USER CMD...: run CMD (a bare name is looked up in the remote PATH, as sudo would)
FAKE_SUDO = '#!/bin/sh\nshift 3\nexec "$@"\n'


def _put(path, text, **kw):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text % kw if kw else text)
    path.chmod(0o755)


@pytest.fixture
def host(tmp_path):
    sb = tmp_path / 'sb'
    rbin = sb / 'rbin'              # the SSH user's PATH on Server One: no PostgreSQL tools
    rbin.mkdir(parents=True)
    for tool in ('ls', 'sort', 'tr'):
        os.symlink(shutil.which(tool), rbin / tool)
    _put(rbin / 'sudo', FAKE_SUDO)

    stubs = tmp_path / 'bin'
    stubs.mkdir()
    gd = tmp_path / 'gd'
    gd.mkdir()
    _put(stubs / 'ssh', SSH_STUB, sb=sb, env=shutil.which('env'), bash=shutil.which('bash'))
    (stubs / 'timeout').write_text('#!/bin/sh\nexit 0\n')        # TCP probe: the port is open
    (stubs / 'timeout').chmod(0o755)
    _put(stubs / 'sleep', '#!/bin/sh\nexit 0\n')
    _put(gd / 'send-alert-email.sh', '#!/bin/sh\necho "$1" >> %s/alerts\n' % tmp_path)
    key = tmp_path / 'key'
    key.write_text('k')
    script = (WATCH.replace('/var/lib/takguard', str(tmp_path / 'state'))
                   .replace('/var/log/takguard', str(tmp_path / 'log'))
                   .replace('/opt/tak-guarddog/', str(gd) + '/')
                   .replace('DB_HOST_PLACEHOLDER', 'db1')
                   .replace('DB_PORT_PLACEHOLDER', '5432')
                   .replace('SSH_KEY_PLACEHOLDER', str(key))
                   .replace('SSH_USER_PLACEHOLDER', 'takwerx')
                   .replace('EXTERNAL_DB_PLACEHOLDER', '')
                   .replace('ALERT_EMAIL_PLACEHOLDER', ''))
    assert '/var/lib/takguard' not in script and '/opt/tak-guarddog' not in script
    sp = tmp_path / 'tak-remotedb-watch.sh'
    sp.write_text(script)

    class H:
        def install(self, where, tools=('pg_isready', 'psql')):
            for t in tools:
                _put(sb / where / t, FAKE_ISREADY if t == 'pg_isready' else FAKE_PSQL, sb=sb)

        def run(self, times=3):
            env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs}
            for _ in range(times):
                r = subprocess.run(['bash', str(sp)], capture_output=True, text=True, env=env, timeout=60)
                assert r.returncode == 0, r.stderr
            log = tmp_path / 'log' / 'restarts.log'
            alerts = tmp_path / 'alerts'
            used = sb / 'isready_used'
            psql = sb / 'psql_used'
            return {
                'log': log.read_text() if log.exists() else '',
                'alerts': alerts.read_text() if alerts.exists() else '',
                'state': (tmp_path / 'state' / 'remotedb_state').read_text()
                if (tmp_path / 'state' / 'remotedb_state').exists() else '',
                'isready': used.read_text() if used.exists() else '',
                'psql': psql.read_text() if psql.exists() else '',
            }
    return H()


def test_rocky_host_with_tools_only_in_usr_pgsql_is_healthy(host):
    host.install('usr/pgsql-18/bin')                 # PGDG on Rocky 9: not in PATH
    r = host.run(times=4)                            # past the 3-in-a-row alert point
    assert 'not found' not in r['log'] and 'degraded' not in r['log']
    assert r['alerts'] == ''
    assert 'mgmt_degraded' not in r['state']
    assert '/usr/pgsql-18/bin/pg_isready' in r['isready'] or 'pgsql-18/bin/pg_isready' in r['isready']
    assert 'pgsql-18/bin/psql' in r['psql']          # sudo's bare `psql` was 127, the lookup answered


def test_newest_pgsql_version_is_used_when_two_are_installed(host):
    host.install('usr/pgsql-9.6/bin')
    host.install('usr/pgsql-17/bin')
    host.install('usr/pgsql-18/bin')
    r = host.run(times=1)
    assert 'pgsql-18/bin/pg_isready' in r['isready']
    assert 'pgsql-17' not in r['isready'] and 'pgsql-9.6' not in r['isready']


def test_debian_style_versioned_dir_is_found_too(host):
    host.install('usr/lib/postgresql/18/bin')        # Ubuntu host whose PATH lacks the tools
    r = host.run(times=4)
    assert 'not found' not in r['log'] and r['alerts'] == ''
    assert 'postgresql/18/bin/pg_isready' in r['isready']


def test_tool_in_path_is_still_used_first(host):
    host.install('rbin')                             # Ubuntu: pg_isready and psql in PATH
    host.install('usr/pgsql-18/bin')
    r = host.run(times=1)
    assert '/rbin/pg_isready' in r['isready'] and 'pgsql-18' not in r['isready']


def test_no_pg_isready_anywhere_still_degrades_and_says_where_it_looked(host):
    r = host.run(times=4)                            # a host with no PostgreSQL client at all
    assert 'pg_isready not found on Server One' in r['log']
    assert '/usr/pgsql-*/bin' in r['log']
    assert 'mgmt_degraded' in r['state'] or 'degraded' in r['log']
    assert r['alerts'] != ''                         # the alert is not hidden when it is real
