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
"""The boot scripts keep the heavy optional modules out of TAK Server's and Authentik's start (ops #1877).

test6 (37 containers, 12 cores): 10.3 to 10.6 minutes from the reboot command to every module up.
The same boot with its 22 other module containers (WebODM, ATLAS MDM, EUD Remote Assist, NetBird,
Print) kept from starting: 7.6 minutes. tak-boot-sequencer.sh now stops the containers of a LIST of
optional modules (WebODM, ATLAS MDM, EUD Remote Assist, Print, the simulators: the lead's call, ops #1877),
tak-post-start.sh starts them as its last step. NetBird, MeshRelay, a customer's own containers and anything
else it does not know are never touched.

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

# name|state|compose working dir|label infratak.boot|image. `docker ps -q` prints the ids of running ones; inspect answers per id.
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
            *) echo "$id|/$n|$(echo "$line" | cut -d'|' -f3)|$(echo "$line" | cut -d'|' -f4)|$(echo "$line" | cut -d'|' -f5)" ;;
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
    # ordered by the boot sequencer itself, or never on the list
    ('authentik-server-1', 'running', '/h/authentik', '', 'ghcr.io/goauthentik/server'),
    ('authentik-ldap-1', 'running', '/h/authentik', '', 'ghcr.io/goauthentik/ldap'),
    ('tak-portal', 'running', '/h/TAK-Portal', '', 'tak-portal'),
    ('tak-portal-postgres', 'running', '/h/TAK-Portal', '', 'postgres'),
    ('cloudtak-api-1', 'running', '/h/CloudTAK', '', 'cloudtak'),
    ('nodered', 'running', '/h/node-red', '', 'nodered/node-red'),
    ('takserver', 'running', '', '', 'takserver'),
    ('takserver-db', 'running', '', '', 'takserver-db'),
    # not on the list: a remote way in, a relay, a customer's own container, a label that says early
    ('netbird-server', 'running', '', '', 'netbirdio/management'),
    ('meshrelay-server', 'running', '/h/mesh', '', 'meshrelay'),
    ('customer-app', 'running', '/h/customer', '', 'acme/app'),
    ('wo_early', 'running', '/h/early', 'early', 'opendronemap/nodeodm'),
    # on the list
    ('cloudtak-print', 'running', '/h/print', '', 'cloudtak-print'),
    ('wo_db', 'running', '/h/webodm', '', 'postgis/postgis'),
    ('wo_nodeodm', 'running', '/h/webodm', '', 'opendronemap/nodeodm'),
    ('webapp', 'running', '/h/webodm', '', 'opendronemap/webodm_webapp'),
    ('takmdm-api-1', 'running', '/h/atlas', '', 'atlas'),
    ('eud-remote-assist-web-1', 'running', '/h/eud', '', 'eud'),
    ('tak-simulator', 'running', '/h/sim', '', 'tak-simulator'),
    ('opted-in', 'running', '/h/opt', 'late', 'whatever'),
    # stopped by hand: never started
    ('hand-stopped-one', 'exited', '/h/other', '', 'x'),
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
        # a row is (name, state, working dir, label, image); the db has five fields
        db.write_text(''.join('%s|%s|%s|%s|%s\n' % tuple(list(r) + [''] * (5 - len(r))) for r in rows))

    def run(script, mode='native'):
        conf = tmp_path / 'guarddog.conf'
        conf.write_text('{"tak_mode": "%s"}' % mode)
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs, 'GD_CONF_FILE': str(conf),
               'GD_BOOT_DEFERRED': str(deferred), 'HOME': str(tmp_path), 'GD_BOOT_START_GAP': '0'}
        r = subprocess.run(['bash', '-c', 'source %s\n%s' % (lib, script)], capture_output=True, text=True, env=env, timeout=60)
        return r.stdout.strip(), r.stderr, calls.read_text() if calls.exists() else ''

    def state():
        return dict(l.split('|')[:2] for l in db.read_text().splitlines())

    put()
    run.put, run.state, run.deferred, run.nostart, run.calls = put, state, deferred, nostart, calls
    return run


LIST = ['cloudtak-print', 'eud-remote-assist-web-1', 'opted-in', 'takmdm-api-1', 'tak-simulator', 'webapp', 'wo_db', 'wo_nodeodm']


def test_only_the_optional_modules_on_the_list_are_stopped(box):
    out, err, calls = box('gd_boot_defer_others /h/authentik /h/CloudTAK /h/node-red')
    assert out == str(len(LIST)), (out, err)
    st = box.state()
    stopped = sorted(n for n, s in st.items() if s == 'exited' and n != 'hand-stopped-one')
    assert stopped == sorted(LIST)
    # never touched: the ordered stacks, TAK's own containers, NetBird (the remote way in), MeshRelay, a customer's own
    # container, anything this list does not name, the label opt-out
    for n in ('authentik-server-1', 'authentik-ldap-1', 'tak-portal', 'tak-portal-postgres', 'cloudtak-api-1', 'nodered',
              'netbird-server', 'meshrelay-server', 'customer-app', 'takserver', 'takserver-db', 'wo_early'):
        assert st[n] == 'running', n
    assert sorted(box.deferred.read_text().split()) == sorted(LIST)


def test_print_in_the_cloudtak_stack_is_left_to_the_cloudtak_start(box):
    box.put([('cloudtak-print', 'running', '/h/CloudTAK', '', 'cloudtak-print'), ('cloudtak-api-1', 'running', '/h/CloudTAK', '', 'cloudtak')])
    out, err, calls = box('gd_boot_defer_others /h/CloudTAK')
    assert out == '' and 'docker stop' not in calls


def test_webodms_web_container_is_found_by_its_image_not_its_name(box):
    box.put([('webapp', 'running', '/h/webodm', '', 'opendronemap/webodm_webapp:latest'), ('webapp-of-a-customer', 'running', '/h/c', '', 'acme/app')])
    out, err, calls = box('gd_boot_defer_others')
    assert out == '1' and box.state() == {'webapp': 'exited', 'webapp-of-a-customer': 'running'}


def test_a_hand_stopped_container_is_never_started(box):
    box('gd_boot_defer_others /h/authentik /h/CloudTAK /h/node-red')
    out, err, calls = box('gd_boot_start_deferred')
    assert out == str(len(LIST))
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
    box.put([r for r in CONTAINERS if r[0] in ('authentik-server-1', 'cloudtak-api-1', 'nodered', 'tak-portal', 'takserver')])
    out, err, calls = box('gd_boot_defer_others /h/authentik /h/CloudTAK /h/node-red')
    assert out == '' and 'docker stop' not in calls and not box.deferred.exists()


def test_names_an_earlier_dead_boot_left_are_started_too(box):
    """The boot script died last time: its list is still there, its containers are stopped."""
    box.deferred.parent.mkdir(parents=True)
    box.deferred.write_text('wo_db\nwo_worker\n')
    box.put([('wo_db', 'exited', '/h/webodm', '', 'postgis'), ('wo_worker', 'exited', '/h/webodm', '', 'w'), ('wo_broker', 'running', '/h/webodm', '', 'redis')])
    box('gd_boot_defer_others /h/authentik')
    assert sorted(box.deferred.read_text().split()) == ['wo_broker', 'wo_db', 'wo_worker']
    out, err, calls = box('gd_boot_start_deferred')
    assert out == '3' and set(box.state().values()) == {'running'}


def test_a_container_that_will_not_start_stays_on_the_list(box):
    box('gd_boot_defer_others /h/authentik /h/CloudTAK /h/node-red')
    (box.nostart / 'wo_db').write_text('')
    out, err, calls = box('gd_boot_start_deferred')
    assert out == str(len(LIST) - 1)
    assert box.deferred.read_text().split() == ['wo_db']


def test_a_container_removed_in_the_meantime_is_dropped(box):
    box('gd_boot_defer_others /h/authentik /h/CloudTAK /h/node-red')
    box.put([r for r in CONTAINERS if r[0] != 'wo_db'])
    out, err, calls = box('gd_boot_start_deferred')
    assert not box.deferred.exists()


def test_taks_own_containers_are_never_deferred_even_if_the_mode_read_failed(box):
    # guarddog.conf unreadable at boot: the mode falls back to native. TAK's containers are skipped by name anyway.
    box.put([('takserver', 'running', '', '', 't'), ('takserver-db', 'running', '', '', 'd'), ('wo_db', 'running', '/h/webodm', '', 'p')])
    out, err, calls = box('GD_CONF_FILE=/nonexistent; gd_boot_defer_others')
    assert box.state() == {'takserver': 'running', 'takserver-db': 'running', 'wo_db': 'exited'}


def test_a_hostile_line_in_the_saved_list_cannot_become_a_docker_option(box):
    box.deferred.parent.mkdir(parents=True)
    box.deferred.write_text('-a\n--rm\nwo_db\n$(touch pwned)\n')
    box.put([('wo_db', 'exited', '/h/webodm', '', 'p')])
    out, err, calls = box('gd_boot_start_deferred')
    assert out == '1'
    starts = [l for l in calls.splitlines() if l.startswith('docker start')]
    assert starts == ['docker start -- wo_db']
    assert not (box.deferred.parent / 'pwned').exists()


def test_containers_start_a_few_at_a_time(box):
    rows = [('wo_%02d' % i, 'running', '/h/webodm', '', 'p') for i in range(10)]
    box.put(rows)
    box('gd_boot_defer_others')
    out, err, calls = box('gd_boot_start_deferred')
    assert out == '10'
    sizes = [len(l.split()) - 3 for l in calls.splitlines() if l.startswith('docker start')]
    assert sizes == [4, 4, 2], sizes


def test_the_process_watch_starts_what_post_start_never_did():
    watch = (GD / 'tak-process-watch.sh').read_text()
    assert 'gd_boot_start_deferred' in watch and 'activating' in watch
    assert watch.index('gd_boot_start_deferred') < watch.index('MIN_UPTIME_SECS=900')


def test_the_scripts_call_them_in_the_right_places():
    # the sequencer defers after its own stops; post-start starts them last and on every way out
    assert SEQ.index('gd_boot_defer_others') > SEQ.index('Node-RED stopped')
    assert POST.index('trap _cleanup EXIT') < POST.index('start_deferred_containers\n_log "Boot sequence complete')
    assert '_cleanup() { release_client_gate; start_deferred_containers; }' in POST
    assert POST.rindex('start_deferred_containers') < POST.index('Boot sequence complete')


def test_java_25_is_not_called_wrong_for_tak_59():
    """A 5.9 boot said "NON-17 JVM ... enrollments WILL fail": Java 25 is what 5.9 needs (ops #1877)."""
    a = SEQ.index("*'version \"25.'*")
    seg = SEQ[a:a + 1100]
    assert '5.9*' in seg and 'runs on Java 25' in seg
    assert 'NON-17 JVM' in seg           # an old TAK on Java 25 still gets the warning
