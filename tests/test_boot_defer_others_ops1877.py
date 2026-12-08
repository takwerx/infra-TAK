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
"""The boot scripts keep the other containers out of TAK Server's and Authentik's start (ops #1877).

test6 (37 containers, 12 cores): 10.3 to 10.6 minutes from the reboot command to every module up.
The same boot with its 22 other module containers (WebODM, ATLAS MDM, EUD Remote Assist, NetBird,
Print) kept from starting: 7.6 minutes. tak-boot-sequencer.sh now stops every container it does not
order itself, tak-post-start.sh starts them as its last step.

The REAL _gd-tak-lib.sh functions run in a sandbox; docker is a stub that keeps a small container list.
"""

import os
import pathlib
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
GD = REPO / 'scripts' / 'guarddog'
LIB = (GD / '_gd-tak-lib.sh').read_text()
SEQ = (GD / 'tak-boot-sequencer.sh').read_text()
POST = (GD / 'tak-post-start.sh').read_text()

# name|state|compose working dir. `docker ps -q` prints the ids of running ones; inspect answers per id.
DOCKER_STUB = '''#!/bin/bash
echo "docker $*" >> %(calls)s
db=%(db)s
case "$1" in
  ps) awk -F'|' '$2=="running"{print "id-" $1}' $db ;;
  inspect)
    case "$2" in
      -f)
        fmt="$3"; shift 3
        for id in "$@"; do n="${id#id-}"; line=$(awk -F'|' -v n="$n" '$1==n' $db)
          [ -n "$line" ] || continue
          case "$fmt" in
            *State.Running*) [ "$(echo "$line" | cut -d'|' -f2)" = running ] && echo true || echo false ;;
            *) echo "$id|/$n|$(echo "$line" | cut -d'|' -f3)" ;;
          esac
        done ;;
      *) grep -q "^$2|" $db || exit 1 ;;
    esac ;;
  stop) shift; [ "$1" = -t ] && shift 2; for n in "$@"; do sed -i.bak "s/^$n|running|/$n|exited|/" $db; done ;;
  start) shift; for n in "$@"; do grep -q "^$n|" $db || continue; [ -e %(nostart)s/$n ] && continue; sed -i.bak "s/^$n|exited|/$n|running|/" $db; done ;;
esac
exit 0
'''

CONTAINERS = [
    ('authentik-server-1', 'running', '/h/authentik'),
    ('authentik-ldap-1', 'running', '/h/authentik'),
    ('tak-portal', 'running', '/h/TAK-Portal'),
    ('tak-portal-postgres', 'running', '/h/TAK-Portal'),
    ('cloudtak-api-1', 'running', '/h/CloudTAK'),
    ('cloudtak-print', 'running', '/h/print'),
    ('nodered', 'running', '/h/node-red'),
    ('wo_db', 'running', '/h/webodm'),
    ('wo_nodeodm', 'running', '/h/webodm'),
    ('takmdm-api-1', 'running', '/h/atlas'),
    ('netbird-server', 'running', ''),
    ('eud-remote-assist-web-1', 'running', '/h/eud'),
    ('hand-stopped-one', 'exited', '/h/other'),
]


@pytest.fixture
def box(tmp_path):
    calls = tmp_path / 'calls.log'
    db = tmp_path / 'containers.db'
    nostart = tmp_path / 'nostart'
    nostart.mkdir()
    stubs = tmp_path / 'bin'
    stubs.mkdir()
    (stubs / 'docker').write_text(DOCKER_STUB % {'calls': calls, 'db': db, 'nostart': nostart})
    (stubs / 'docker').chmod(0o755)
    lib = tmp_path / 'lib.sh'
    lib.write_text(LIB)
    deferred = tmp_path / 'state' / 'boot-deferred'

    def put(rows=CONTAINERS):
        db.write_text(''.join('%s|%s|%s\n' % r for r in rows))

    def run(script, mode='native'):
        conf = tmp_path / 'guarddog.conf'
        conf.write_text('{"tak_mode": "%s"}' % mode)
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs, 'GD_CONF_FILE': str(conf),
               'GD_BOOT_DEFERRED': str(deferred), 'HOME': str(tmp_path)}
        r = subprocess.run(['bash', '-c', 'source %s\n%s' % (lib, script)], capture_output=True, text=True, env=env, timeout=60)
        return r.stdout.strip(), r.stderr, calls.read_text() if calls.exists() else ''

    def state():
        return dict(l.split('|')[:2] for l in db.read_text().splitlines())

    put()
    run.put, run.state, run.deferred, run.nostart = put, state, deferred, nostart
    return run


def test_only_the_other_containers_are_stopped(box):
    out, err, calls = box('gd_boot_defer_others /h/authentik /h/CloudTAK /h/node-red')
    assert out == '5', (out, err)
    st = box.state()
    for n in ('wo_db', 'wo_nodeodm', 'takmdm-api-1', 'netbird-server', 'eud-remote-assist-web-1', 'cloudtak-print'):
        pass
    stopped = sorted(n for n, s in st.items() if s == 'exited')
    assert stopped == sorted(['eud-remote-assist-web-1', 'hand-stopped-one', 'netbird-server', 'takmdm-api-1', 'wo_db', 'wo_nodeodm'])
    for n in ('authentik-server-1', 'authentik-ldap-1', 'tak-portal', 'tak-portal-postgres', 'cloudtak-api-1', 'cloudtak-print', 'nodered'):
        assert st[n] == 'running', n
    assert sorted(box.deferred.read_text().split()) == sorted(['eud-remote-assist-web-1', 'netbird-server', 'takmdm-api-1', 'wo_db', 'wo_nodeodm'])


def test_a_hand_stopped_container_is_never_started(box):
    box('gd_boot_defer_others /h/authentik /h/CloudTAK /h/node-red')
    out, err, calls = box('gd_boot_start_deferred')
    assert out == '5'
    assert box.state()['hand-stopped-one'] == 'exited'
    assert all(s == 'running' for n, s in box.state().items() if n != 'hand-stopped-one')
    assert not box.deferred.exists()


def test_the_list_is_written_before_anything_is_stopped(box):
    out, err, calls = box('gd_boot_defer_others /h/authentik')
    # the stub logs docker calls; the file exists by the time the stop ran (it is written first)
    assert box.deferred.exists()
    assert 'docker stop -t 10' in calls


def test_docker_tak_is_left_alone(box):
    out, err, calls = box('gd_boot_defer_others /h/authentik', mode='container')
    assert out == ''
    assert 'docker stop' not in calls and not box.deferred.exists()


def test_a_box_with_nothing_else_stops_nothing(box):
    box.put([r for r in CONTAINERS if r[0] in ('authentik-server-1', 'cloudtak-api-1', 'nodered', 'tak-portal')])
    out, err, calls = box('gd_boot_defer_others /h/authentik /h/CloudTAK /h/node-red')
    assert out == '' and 'docker stop' not in calls and not box.deferred.exists()


def test_names_an_earlier_dead_boot_left_are_started_too(box):
    """The boot script died last time: its list is still there, its containers are stopped."""
    box.deferred.parent.mkdir(parents=True)
    box.deferred.write_text('wo_db\nwo_worker\n')
    box.put([('wo_db', 'exited', '/h/webodm'), ('wo_worker', 'exited', '/h/webodm'), ('netbird-server', 'running', '')])
    box('gd_boot_defer_others /h/authentik')
    assert sorted(box.deferred.read_text().split()) == ['netbird-server', 'wo_db', 'wo_worker']
    out, err, calls = box('gd_boot_start_deferred')
    assert out == '3' and set(box.state().values()) == {'running'}


def test_a_container_that_will_not_start_stays_on_the_list(box):
    box('gd_boot_defer_others /h/authentik /h/CloudTAK /h/node-red')
    (box.nostart / 'wo_db').write_text('')
    out, err, calls = box('gd_boot_start_deferred')
    assert out == '4'
    assert box.deferred.read_text().split() == ['wo_db']


def test_a_container_removed_in_the_meantime_is_dropped(box):
    box('gd_boot_defer_others /h/authentik /h/CloudTAK /h/node-red')
    box.put([r for r in CONTAINERS if r[0] != 'wo_db'])
    out, err, calls = box('gd_boot_start_deferred')
    assert not box.deferred.exists()


def test_the_scripts_call_them_in_the_right_places():
    # the sequencer defers after its own stops; post-start starts them last and on every way out
    assert SEQ.index('gd_boot_defer_others') > SEQ.index('Node-RED stopped')
    assert POST.index('trap _cleanup EXIT') < POST.index('start_deferred_containers\n_log "Boot sequence complete')
    assert '_cleanup() { release_client_gate; start_deferred_containers; }' in POST
    assert POST.rindex('start_deferred_containers') < POST.index('Boot sequence complete')
