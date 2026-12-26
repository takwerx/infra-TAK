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
"""Boot order: a container that is gone must not leave the later modules stopped.

docker-stagger.service stops every container and then starts them in one && chain.
`docker start a b` exits 1 when a does not exist, so one missing Authentik container ended the
chain: TAK Portal and CloudTAK stayed stopped after a reboot, and the unit was marked failed
(v10.4.0 T&E). These tests run the unit's own script with a stand-in `docker`.
"""

import importlib.util
import os
import pathlib
import shlex
import subprocess

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('gh756', HERE / 'test_boot_stagger_docker_restart_gh756.py')
G = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(G)

DOCKER = '''#!/bin/bash
verb=$1; shift
[ "$verb" = compose ] && { [ -z "$COMPOSE_FAILS" ]; exit; }
rc=0
for c in "$@"; do
  case " $GONE " in *" $c "*) echo "No such container: $c" >&2; rc=1 ;; *) echo "$verb $c" >> "$LOG" ;; esac
done
exit $rc
'''


def _written(refuse=0):
    writes = []

    class BrokerError(Exception):
        pass

    def write_priv(path, text):
        writes.append(text)
        if len(writes) <= refuse:
            raise BrokerError('step not allowed')

    chains = G._run_writer(write_priv, BrokerError)
    return writes, chains


def _boot(tmp_path, unit, gone='', compose_fails=''):
    """Run the unit's script: (exit code, containers started, output)."""
    script = shlex.split(dict((k, v) for _, k, v in G._keys(unit))['ExecStart'])[2]
    script = script.replace('/root/TAK-Portal', str(tmp_path))
    for name, text in (('docker', DOCKER), ('sleep', '#!/bin/bash\n')):
        (tmp_path / name).write_text(text)
        (tmp_path / name).chmod(0o755)
    log = tmp_path / 'log'
    log.write_text('')
    r = subprocess.run(['/bin/bash', '-c', script], capture_output=True, text=True, timeout=60,
                       env={'PATH': f'{tmp_path}:{os.environ["PATH"]}', 'LOG': str(log), 'GONE': gone,
                            'COMPOSE_FAILS': compose_fails})
    return r.returncode, [x[6:] for x in log.read_text().splitlines() if x.startswith('start ')], r.stdout


def test_one_missing_container_does_not_stop_the_rest(tmp_path):
    rc, started, out = _boot(tmp_path, _written()[0][0], gone='authentik-server-1')
    assert rc == 0 and {'authentik-postgresql-1', 'authentik-worker-1', 'cloudtak-api-1'} <= set(started), out
    assert 'Not every Authentik container started' in out and 'Not every CloudTAK' not in out
    assert out.rstrip().endswith('Boot order done')


def test_a_tak_portal_that_does_not_start_does_not_stop_cloudtak(tmp_path):
    rc, started, out = _boot(tmp_path, _written()[0][0], gone='tak-portal', compose_fails='1')
    assert rc == 0 and 'tak-portal-worker' in started and 'cloudtak-api-1' in started
    assert 'Not every TAK Portal container started' in out


def test_a_normal_boot_says_nothing_extra(tmp_path):
    rc, started, out = _boot(tmp_path, _written()[0][0])
    assert rc == 0 and 'Not every' not in out and started[0] == 'authentik-postgresql-1'


def test_the_old_shape_shows_the_fault(tmp_path):
    """The unit an older broker still gets: this is what a box did before."""
    rc, started, _ = _boot(tmp_path, _written(refuse=1)[0][1], gone='authentik-server-1')
    assert rc == 1 and 'cloudtak-api-1' not in started


def test_the_broker_takes_every_shape_and_nothing_else():
    writes, chains = _written(refuse=2)
    assert len(writes) == 3 and chains
    assert [G._broker_write(w)[0] for w in writes] == ['ALLOW'] * 3
    note = ' || echo "Not every Authentik container started"'
    assert note in writes[0] and 'Not every' not in writes[1] and 'timeout 120' in writes[1]
    for bad in (' || id', ' || echo "$(id)"', ' || echo "Not every x; id container started"',
                note + ' || id', note + '; id'):
        assert G._broker_write(writes[0].replace(note, bad))[0] == 'DENY', bad


def test_a_broker_that_refuses_everything_leaves_the_unit_alone():
    writes, chains = _written(refuse=9)
    assert len(writes) == 3 and not chains
