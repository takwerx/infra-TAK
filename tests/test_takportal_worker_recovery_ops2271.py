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
"""Guard Dog brings back the TAK Portal 2.x worker, and only says "ok" when it runs (ops #2271).

infra-TAK #1102: `tak-portal-worker` is its own container. When it exited and `docker compose
up -d` failed, the watcher ran `docker start tak-portal` (the web container, already running),
logged "recovered ... ok" and mailed "restarted" — the worker stayed down for 9 hours.

The REAL tak-takportal-watch.sh and _gd-tak-lib.sh run in a sandbox against a fake `docker`
(JSON state file) that also answers `compose config --services` and `compose up -d`.
"""

import json
import os
import pathlib
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
GD = REPO / 'scripts' / 'guarddog'
LIB = (GD / '_gd-tak-lib.sh').read_text()
TP_WATCH = (GD / 'tak-takportal-watch.sh').read_text()

FAKE_DOCKER = '''#!%(py)s -I
import json, re, sys
state, calls, cfgf = %(state)r, %(calls)r, %(cfg)r
a = sys.argv[1:]
open(calls, 'a').write('docker ' + ' '.join(a) + '\\n')
cs = json.load(open(state))
cfg = json.load(open(cfgf))
def save():
    json.dump(cs, open(state, 'w'))
if a[:2] == ['compose', 'config']:
    print('\\n'.join(cfg['services']))
    sys.exit(0)
if a[:2] == ['compose', 'up']:
    if cfg['up_rc']:
        print('compose: dependency failed to start', file=sys.stderr)
        sys.exit(cfg['up_rc'])
    for c in cs:
        if c['labels'].get('com.docker.compose.service') in cfg['up_starts'] and c['name'] not in cfg['stuck']:
            c['state'] = 'running'
    save()
    sys.exit(0)
if a[:1] == ['ps']:
    flt = [x.split('=', 1) for i, x in enumerate(a) if i and a[i - 1] == '--filter']
    fmt = a[a.index('--format') + 1]
    for c in cs:
        ok = True
        for k, v in flt:
            if k == 'label':
                lk, lv = v.split('=', 1)
                ok = ok and c['labels'].get(lk) == lv
            elif k == 'name':
                ok = ok and re.search(v, c['name']) is not None
        if ok:
            print(fmt.replace('{{.ID}}', c['id']).replace('{{.Names}}', c['name']).replace('{{.State}}', c['state']))
    sys.exit(0)
if a[:1] == ['start']:
    c = next((c for c in cs if c['name'] == a[1] or c['id'] == a[1]), None)
    if c is None:
        print('Error: No such container: ' + a[1], file=sys.stderr)
        sys.exit(1)
    if c['name'] not in cfg['stuck']:      # a container that crashes again straight away stays exited
        c['state'] = 'running'
    save()
    sys.exit(0)
sys.exit(0)
'''

SERVICES = ['postgres', 'tak-portal', 'tak-portal-worker']


def _c(cid, name, service, state, project='tak-portal'):
    return {'id': cid, 'name': name, 'state': state,
            'labels': {'com.docker.compose.project': project, 'com.docker.compose.service': service,
                       'com.docker.compose.oneoff': 'False'}}


def portal(postgres='running', web='running', worker='running'):
    out = []
    for cid, name, svc, st in (('aaaaaaaaaaaa', 'tak-portal-postgres', 'postgres', postgres),
                               ('bbbbbbbbbbbb', 'tak-portal', 'tak-portal', web),
                               ('cccccccccccc', 'tak-portal-worker', 'tak-portal-worker', worker)):
        if st is not None:
            out.append(_c(cid, name, svc, st))
    return out


@pytest.fixture
def box(tmp_path):
    calls, state, cfg = tmp_path / 'calls.log', tmp_path / 'containers.json', tmp_path / 'cfg.json'
    stubs, gd, logs, proc = tmp_path / 'bin', tmp_path / 'gd', tmp_path / 'logs', tmp_path / 'proc'
    home, sdir = tmp_path / 'home', tmp_path / 'state'
    for d in (stubs, gd, proc, home / 'TAK-Portal', sdir):
        d.mkdir(parents=True)
    (home / 'TAK-Portal' / 'docker-compose.yml').write_text('services: {}\n')
    (proc / 'uptime').write_text('99999.00 1.00\n')
    (proc / 'loadavg').write_text('0.50 0.40 0.30 1/999 1234\n')
    mail = tmp_path / 'mail.txt'

    def sandbox(src):
        return (src.replace('/opt/tak-guarddog/', str(gd) + '/')
                   .replace('/var/lib/takguard', str(sdir))
                   .replace('/var/lib/takwerx-console', str(tmp_path / 'ak-state'))
                   .replace('/var/log/takguard', str(logs))
                   .replace('/proc/', str(proc) + '/')
                   .replace('/tmp/', str(tmp_path) + '/')
                   .replace('/home/*/', str(tmp_path / 'nohome') + '/*/')
                   .replace('/root/', str(tmp_path / 'noroot') + '/'))

    (gd / '_gd-tak-lib.sh').write_text(sandbox(LIB))
    (gd / 'send-alert-email.sh').write_text('#!/bin/sh\n{ echo "SUBJECT: $1"; cat; } > %s\n' % mail)
    (stubs / 'docker').write_text(FAKE_DOCKER % {'py': sys.executable, 'state': str(state),
                                                 'calls': str(calls), 'cfg': str(cfg)})
    (stubs / 'pgrep').write_text('#!/bin/sh\nexit 1\n')
    (stubs / 'nproc').write_text('#!/bin/sh\necho 8\n')
    for name in ('sleep', 'logger'):
        (stubs / name).write_text('#!/bin/sh\nexit 0\n')
    for f in stubs.iterdir():
        f.chmod(0o755)
    (gd / 'send-alert-email.sh').chmod(0o755)

    class Box:
        pass
    b = Box()
    b.mail, b.calls = mail, calls

    def setup(containers, up_rc=1, up_starts=(), stuck=(), services=SERVICES, fails=2):
        state.write_text(json.dumps(containers))
        cfg.write_text(json.dumps({'services': list(services), 'up_rc': up_rc,
                                   'up_starts': list(up_starts), 'stuck': list(stuck)}))
        calls.write_text('')
        (sdir / 'takportal.failcount').write_text('%d\n' % fails)     # this tick is the 3rd failure

    def names():
        return {c['name']: c['state'] for c in json.loads(state.read_text())}

    def starts():
        return [l.split(' ', 2)[2] for l in calls.read_text().splitlines() if l.startswith('docker start ')]

    def run():
        sp = tmp_path / 'takportal-watch.sh'
        sp.write_text(sandbox(TP_WATCH))
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs, 'HOME': str(home),
               'GD_STACK_OWNER': str(os.getuid())}
        r = subprocess.run(['bash', str(sp)], capture_output=True, text=True, env=env, timeout=60)
        assert r.returncode == 0, r.stderr
        p = logs / 'restarts.log'
        return p.read_text() if p.exists() else ''

    b.setup, b.names, b.starts, b.run = setup, names, starts, run
    return b


def test_the_worker_is_started_when_compose_fails(box):
    # The field report: web and Postgres run, the worker exited, `compose up -d` fails.
    box.setup(portal(worker='exited'))
    log = box.run()
    assert box.names()['tak-portal-worker'] == 'running'
    assert box.starts() == ['cccccccccccc']                     # only what was down; web is not touched
    assert 'recovered via' in log and log.rstrip().endswith('ok')
    assert 'SUBJECT: Guard Dog: TAK Portal restarted on' in box.mail.read_text()


def test_postgres_is_started_before_the_worker(box):
    box.setup(portal(postgres='exited', worker='exited'))
    box.run()
    assert box.starts() == ['aaaaaaaaaaaa', 'cccccccccccc']
    assert set(box.names().values()) == {'running'}


def test_a_worker_that_keeps_exiting_is_reported_as_failed_not_ok(box):
    box.setup(portal(worker='exited'), stuck=['tak-portal-worker'])
    log = box.run()
    mail = box.mail.read_text()
    assert 'FAILED' in log and 'still not running: tak-portal-worker' in log
    assert 'SUBJECT: Guard Dog: could not restart TAK Portal on' in mail
    assert 'FAILED' in mail and 'still not running: tak-portal-worker' in mail
    assert 'restarted on' not in mail


def test_compose_that_succeeds_but_leaves_the_worker_down_is_failed(box):
    box.setup(portal(worker='exited'), up_rc=0, up_starts=['tak-portal-worker'], stuck=['tak-portal-worker'])
    log = box.run()
    assert 'FAILED' in log and 'restarted on' not in box.mail.read_text()
    assert box.starts() == []                                   # compose worked: no second, blind start


def test_compose_that_works_needs_no_direct_start(box):
    box.setup(portal(worker='exited'), up_rc=0, up_starts=['tak-portal-worker'])
    log = box.run()
    assert box.names()['tak-portal-worker'] == 'running'
    assert box.starts() == []
    assert 'recovered via docker compose up -d' in log and 'restarted on' in box.mail.read_text()


def test_a_missing_container_is_failed_because_only_compose_can_create_it(box):
    box.setup(portal(worker=None))
    log = box.run()
    assert 'no container for tak-portal-worker' in log and 'FAILED' in log
    assert box.starts() == []
    assert 'could not restart TAK Portal' in box.mail.read_text()


def test_portal_1x_single_container_is_still_started(box):
    box.setup([{'id': 'dddddddddddd', 'name': 'tak-portal', 'state': 'exited', 'labels': {}}], services=[])
    log = box.run()
    assert box.names() == {'tak-portal': 'running'}
    assert box.starts() == ['dddddddddddd'] or box.starts() == ['tak-portal']
    assert 'recovered via' in log


def test_nothing_is_done_before_the_third_failed_check(box):
    box.setup(portal(worker='exited'), fails=0)
    box.run()
    assert box.starts() == [] and box.names()['tak-portal-worker'] == 'exited'
