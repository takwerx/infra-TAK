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
"""WebODM 4.1.0 → 4.1.1 (ops #1526): streaming meshes (NXT), cache headers, undo/redo fix.

Upstream v4.1.0...v4.1.1 has no database migration, no requirements change and no change to the
docker-compose.yml it ships. The image only gains a `cnxt` binary, a worker task that writes
`model.nxt` into the media cache, and cache headers. So a box already on PostgreSQL 18 moves to the
new image with no backup and no stop of the database, a box still on 3.3.1 reaches 4.1.1 through the
same 3.x → 4.x path, and a box that already runs a NEWER WebODM is never moved down to this pin.
Only the webapp and worker tags change.
"""

import importlib.util
import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('wo579', HERE / 'test_webodm_v4_upgrade_ops579.py')
wo579 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wo579)

WEBAPP_411 = 'webodm/webodm_webapp:4.1.1'


def _on(version):
    """A box that took WebODM `version` (PostgreSQL 18 already)."""
    box = wo579.Box(pg='18')
    box.compose = wo579.OLD.replace('webodm_webapp:3.3.1', f'webodm_webapp:{version}')
    return box


def _flat(box):
    return ' '.join(' '.join(map(str, c[1])) for c in box.calls)


def test_pin_is_4_1_1_and_only_webapp_and_worker_follow_it():
    _, ns = wo579._run(wo579.Box(pg='18'))
    imgs = ns['WEBODM_IMAGES']
    assert ns['WEBODM_VERSION'] == '4.1.1'
    assert imgs['wo_webapp'] == imgs['wo_worker'] == WEBAPP_411
    # the other images keep their own pins (upstream's compose for 4.1.1 still names webodm_db:18)
    assert re.fullmatch(r'webodm/webodm_db:18@sha256:[0-9a-f]{64}', imgs['wo_db'])
    assert re.fullmatch(r'redis:\d+\.\d+\.\d+-alpine', imgs['wo_broker'])
    assert re.fullmatch(r'webodm/nodeodx:\d+\.\d+\.\d+', imgs['wo_nodeodm'])


def test_boxes_on_400_401_410_update_to_411_without_backup_or_database_stop():
    for version in ('4.0.0', '4.0.1', '4.1.0'):
        box = _on(version)
        status, _ = wo579._run(box)
        assert status['complete'] and not status['error'], (version, status['log'])
        imgs = wo579._images(box.running_images)
        assert imgs['wo_webapp'] == imgs['wo_worker'] == WEBAPP_411, version
        flat = _flat(box)
        assert 'pg_dumpall' not in flat and 'docker stop' not in flat and 'du -sk' not in flat, version


def test_box_on_331_reaches_411_through_the_upgrade_path():
    box = wo579.Box()
    status, _ = wo579._run(box)
    assert status['complete'] and not status['error'], status['log']
    assert wo579._images(box.running_images)['wo_webapp'] == WEBAPP_411
    # the 9.5 dump is still made, and before the new containers start
    assert any('pg_dumpall' in ' '.join(c[1]) for c in box.calls if c[0] == 'run')
    assert box.events.index('dump') < box.events.index('write') < box.events.index('up')


def test_leftover_pending_compose_from_a_killed_update_does_not_block_411():
    """A console killed during an earlier pull leaves docker-compose.pending.yml behind (ops #1328)."""
    box = _on('4.1.0')
    box.pending = 'services: {stale: true}\n'
    status, _ = wo579._run(box)
    assert status['complete'] and not status['error'], status['log']
    assert wo579._images(box.running_images)['wo_webapp'] == WEBAPP_411
    assert box.pull_files and box.pull_files[-1].endswith('docker-compose.pending.yml')


def test_box_already_on_411_is_never_moved_back_to_410():
    """A rollback of the console to the release that pins 4.1.0 must leave a 4.1.1 box alone
    (ops #1307): the pin move checks the image first."""
    _, ns = wo579._run(wo579.Box(pg='18'))
    ns['WEBODM_IMAGES'] = dict(ns['WEBODM_IMAGES'], wo_webapp='webodm/webodm_webapp:4.1.0',
                               wo_worker='webodm/webodm_webapp:4.1.0')
    compose = wo579.OLD.replace('webodm_webapp:3.3.1', 'webodm_webapp:4.1.1')
    kept = []
    out = ns['_webodm_pin_images'](compose, kept=kept)
    assert wo579._images(out)['wo_webapp'] == wo579._images(out)['wo_worker'] == WEBAPP_411
    assert {svc for svc, _ in kept} == {'wo_webapp', 'wo_worker'}


def test_box_on_a_newer_webodm_than_the_pin_is_left_alone():
    """Data written by a NEWER WebODM (a later release the operator pulled) is not read by 4.1.1."""
    _, ns = wo579._run(wo579.Box(pg='18'))
    compose = wo579.OLD.replace('webodm_webapp:3.3.1', 'webodm_webapp:4.2.0')
    kept = []
    out = ns['_webodm_pin_images'](compose, kept=kept)
    assert wo579._images(out)['wo_webapp'] == wo579._images(out)['wo_worker'] == 'webodm/webodm_webapp:4.2.0'
    assert {svc for svc, _ in kept} == {'wo_webapp', 'wo_worker'}
