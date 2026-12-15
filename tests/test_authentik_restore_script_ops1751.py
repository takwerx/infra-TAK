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
"""scripts/authentik-restore-dump.sh: the one command that goes back after a failed Authentik move (ops #1751).

The script runs for real, in bash, against a fake `docker` that keeps the Postgres model of
tests/test_authentik_swap_restore_ops1751.py in a JSON file between calls. It needs GNU tools
(`realpath -e`, `stat -c`, `sed -i -E`) like every box it runs on, so it is skipped on macOS.
"""

import importlib.util
import json
import os
import pathlib
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != 'linux', reason='the script is for Linux hosts (GNU realpath, stat, sed)')

HERE = pathlib.Path(__file__).resolve().parent
SCRIPT = HERE.parent / 'scripts' / 'authentik-restore-dump.sh'

FAKE_DOCKER = r'''#!%(python)s
import json, os, sys
sys.path.insert(0, %(tests)r)
from test_authentik_swap_restore_ops1751 import FakePg

STATE = os.environ['FAKE_STATE']
st = json.load(open(STATE))
pg = FakePg(set())
pg.dbs = {k: {'tables': set(v['tables']), 'migrations': v['migrations']} for k, v in st['dbs'].items()}
pg.restore_rc = st.get('restore_rc', 0)
args = sys.argv[1:]

def save():
    st['dbs'] = {k: {'tables': sorted(v['tables']), 'migrations': v['migrations']} for k, v in pg.dbs.items()}
    json.dump(st, open(STATE, 'w'))

def log(what):
    st.setdefault('log', []).append(what)

if args[:1] == ['ps']:
    if 'name=^authentik-postgresql-1$' in args:
        print('authentik-postgresql-1')
    else:
        print('Up 5 seconds (healthy)')
elif args[:1] == ['inspect']:
    print(st['dir'])
elif args[:2] == ['compose', 'config'] and '--format' in args:
    # ops #1871: the compose model as JSON. A test can give its own, one for after the stop, or a failure.
    if st.get('config_rc'):
        sys.exit(st['config_rc'])
    stopped = any(l.startswith('stop') for l in st.get('log', []))
    model = (st.get('model_after_stop') if stopped else None) or st.get('model') or {
        'services': {
            'postgresql': {'volumes': [{'type': 'volume', 'source': 'database', 'target': '/var/lib/postgresql/data'}]},
            'server': {'volumes': [{'type': 'bind', 'source': st['dir'] + '/media', 'target': '/media'}]},
            'worker': {'user': 'root', 'security_opt': ['no-new-privileges:true'],
                       'volumes': [{'type': 'bind', 'source': st['dir'] + '/certs', 'target': '/certs'}]}},
        'volumes': {'database': {'name': 'authentik_database', 'driver': 'local'}}}
    print(json.dumps(model))
elif args[:2] == ['compose', 'config']:
    print('\n'.join(['postgresql', 'redis', 'server', 'worker', 'ldap', 'pgbouncer']))
elif args[:2] == ['compose', 'stop']:
    log('stop ' + ' '.join(args[2:]))
elif args[:2] == ['compose', 'up']:
    env = open(os.path.join(st['dir'], '.env')).read() if os.path.exists(os.path.join(st['dir'], '.env')) else ''
    tag = [l.split('=', 1)[1] for l in env.splitlines() if l.startswith('AUTHENTIK_TAG=')]
    log('up ' + (tag[0] if tag else '?'))
elif args[:1] == ['exec']:
    rest = args[1:]
    if rest[0] == '-i':
        rest = rest[1:]
    cmd = rest[1]
    if cmd == 'printenv':
        print('authentik')
    elif cmd == 'pg_dump':
        db = pg.dbs[rest[-1]]
        sys.stdout.write(json.dumps({'tables': sorted(db['tables']), 'migrations': db['migrations']}))
    elif cmd == 'pg_restore' and '--list' in rest:
        data = json.loads(sys.stdin.read())
        print('; Archive created')
        for t in data['tables']:
            print('1; TABLE public %%s authentik' %% t)
        if data['migrations']:
            print('2; TABLE DATA public django_migrations authentik')
        # A real Authentik dump lists thousands of entries AFTER the first match. `echo | grep -q` then
        # quits early, echo gets SIGPIPE and `pipefail` fails the check (found on a real box, ops #1751).
        for i in range(30000):
            print('%%d; 1259 %%d TABLE public pad_table_%%d authentik' %% (i + 10, i + 20000, i))
    else:
        r = pg.run(['docker'] + args, stdin=sys.stdin.buffer, text=True)
        sys.stdout.write(r.stdout or '')
        sys.stderr.write(r.stderr or '')
        save()
        sys.exit(r.returncode)
save()
'''

OLD = {'authentik_core_user', 'authentik_core_group', 'django_migrations'}
NEW = {'authentik_admin_systemsettings'}


class Box:
    def __init__(self, tmp, live=OLD | NEW, live_migrations=9, restore_rc=0, premove=True, tag_in_env='2026.11.0'):
        self.tmp = tmp
        self.root = tmp / 'backups'
        self.dir = tmp / 'authentik'
        self.bin = tmp / 'bin'
        for d in (self.root, self.dir, self.bin):
            d.mkdir()
        self.label = self.root / 'authentik-family-move-20261203-201500'
        self.label.mkdir()
        self.dump = self.label / 'authentik.pgdump'
        self.dump.write_text(json.dumps({'tables': sorted(OLD), 'migrations': 3}))
        if premove:
            (self.label / 'premove.json').write_text(json.dumps({'from': '2026.8.7', 'to': '2026.11.0'}))
        (self.dir / 'docker-compose.yml').write_text(
            'image: ghcr.io/goauthentik/server:${AUTHENTIK_TAG:-%s}\n' % tag_in_env)
        (self.dir / '.env').write_text('PG_PASS=x\nAUTHENTIK_TAG=%s\n' % tag_in_env)
        self.state = tmp / 'state.json'
        self.state.write_text(json.dumps({
            'dbs': {'postgres': {'tables': [], 'migrations': 0},
                    'authentik': {'tables': sorted(live), 'migrations': live_migrations}},
            'dir': str(self.dir), 'restore_rc': restore_rc, 'log': []}))
        docker = self.bin / 'docker'
        docker.write_text(FAKE_DOCKER % {'python': sys.executable, 'tests': str(HERE)})
        docker.chmod(0o755)

    def run(self, *args, dump=None):
        env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ['PATH'], FAKE_STATE=str(self.state),
                   AK_RESTORE_BACKUP_ROOT=str(self.root), AK_RESTORE_ROOT_CHECK='skip', PYTHONDONTWRITEBYTECODE='1')
        return subprocess.run(['bash', str(SCRIPT), *args, str(dump or self.dump)], env=env,
                              capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)

    def st(self):
        return json.loads(self.state.read_text())

    def live(self):
        d = self.st()['dbs']['authentik']
        return set(d['tables']), d['migrations']


def test_restore_over_a_migrated_database_leaves_the_dump_and_sets_the_tag_back(tmp_path):
    box = Box(tmp_path)
    r = box.run('--yes')
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.live() == (OLD, 3)                                   # no authentik_admin_systemsettings
    assert 'authentik_restore' not in box.st()['dbs']
    assert 'AUTHENTIK_TAG=2026.8.7' in (box.dir / '.env').read_text()
    assert 'AUTHENTIK_TAG:-2026.8.7}' in (box.dir / 'docker-compose.yml').read_text()
    log = box.st()['log']
    assert log[0] == 'stop server worker ldap pgbouncer' and log[-1] == 'up 2026.8.7', log
    kept = list(box.root.glob('authentik-before-restore-*/authentik.pgdump'))
    assert len(kept) == 1 and json.loads(kept[0].read_text())['tables'] == sorted(OLD | NEW)   # the way back from the restore
    assert json.loads((box.label / 'restored.json').read_text())['tag'] == '2026.8.7'


def test_a_failed_restore_leaves_the_live_database_and_starts_authentik_again(tmp_path):
    box = Box(tmp_path, restore_rc=2)
    r = box.run('--yes')
    assert r.returncode != 0 and 'live database' in (r.stdout + r.stderr)
    assert box.live() == (OLD | NEW, 9)
    assert 'authentik_restore' not in box.st()['dbs']
    assert 'AUTHENTIK_TAG=2026.11.0' in (box.dir / '.env').read_text()       # tag untouched
    assert box.st()['log'][-1].startswith('up'), box.st()['log']             # not left stopped
    assert not (box.label / 'restored.json').exists()


def test_check_changes_nothing(tmp_path):
    box = Box(tmp_path)
    r = box.run('--check')
    assert r.returncode == 0 and 'the dump is good' in r.stdout
    assert box.live() == (OLD | NEW, 9) and box.st()['log'] == []
    assert list(box.root.glob('authentik-before-restore-*')) == []


def test_without_premove_json_it_asks_for_the_version(tmp_path):
    box = Box(tmp_path, premove=False)
    r = box.run('--yes')
    assert r.returncode != 0 and '--tag' in r.stderr and box.st()['log'] == []
    r = box.run('--yes', '--tag', '2026.8.7')
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'AUTHENTIK_TAG=2026.8.7' in (box.dir / '.env').read_text()


def test_keep_tag_leaves_the_pin_alone(tmp_path):
    box = Box(tmp_path, premove=False)
    r = box.run('--yes', '--keep-tag')
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'AUTHENTIK_TAG=2026.11.0' in (box.dir / '.env').read_text()


@pytest.mark.parametrize('bad_tag', ['latest', '2026.8', '2026.8.7; rm -rf /', '$(id)'])
def test_a_tag_that_is_not_a_version_is_refused(tmp_path, bad_tag):
    box = Box(tmp_path)
    r = box.run('--yes', '--tag', bad_tag)
    assert r.returncode != 0 and 'not an Authentik version' in r.stderr and box.st()['log'] == []


def test_a_file_outside_the_backup_folder_is_refused(tmp_path):
    box = Box(tmp_path)
    stray = tmp_path / 'authentik.pgdump'
    stray.write_text(box.dump.read_text())
    r = box.run('--yes', dump=stray)
    assert r.returncode != 0 and 'must be' in r.stderr and box.live() == (OLD | NEW, 9)


def test_a_symlink_out_of_the_backup_folder_is_refused(tmp_path):
    box = Box(tmp_path)
    stray = tmp_path / 'elsewhere.pgdump'
    stray.write_text(box.dump.read_text())
    link = box.label / 'authentik-link.pgdump'
    link.symlink_to(stray)
    r = box.run('--yes', dump=link)
    assert r.returncode != 0 and 'must be' in r.stderr and box.live() == (OLD | NEW, 9)


def test_a_dump_that_is_not_authentik_is_refused(tmp_path):
    box = Box(tmp_path)
    box.dump.write_text(json.dumps({'tables': ['some_table'], 'migrations': 0}))
    r = box.run('--yes')
    assert r.returncode != 0 and 'django_migrations' in r.stderr and box.st()['log'] == []


def test_without_an_answer_it_changes_nothing(tmp_path):
    box = Box(tmp_path)
    r = box.run()            # stdin is closed: no 'restore' typed
    assert r.returncode != 0 and 'Nothing was changed' in r.stderr
    assert box.live() == (OLD | NEW, 9) and box.st()['log'] == []
