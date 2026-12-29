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
"""ops #1748: WebODM Deploy / Reapply never moves a newer WebODM back to this console's pin.

Update has had this rule since ops #1307. Reapply wrote the compose from the template, so a box
on a newer WebODM whose console was rolled back to a release that pins an older one went back to
the pin over data the newer one may have migrated (seen on a Rocky 9 test box, Thu Dec 3, 2026).

These tests run the real `_run_webodm_deploy` and `_run_webodm_deploy_remote` on the fake box
of the ops #579 / #1328 tests and read the compose that was written and started.
"""

import pathlib
import sys
import time
import urllib.request

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_webodm_v4_upgrade_ops579 as wo579  # noqa: E402
import test_webodm_reapply_db_upgrade_ops1328 as wo1328  # noqa: E402


@pytest.fixture(autouse=True)
def _no_real_waiting(monkeypatch):
    # the deploy's readiness loop sleeps and probes http://127.0.0.1 (same fixture as ops #1328)
    # shared-sleep-ok: a no-op that records nothing, so another thread's sleep cannot land in any list (ops #1446)
    monkeypatch.setattr(time, 'sleep', lambda s: None)

    def _refused(*a, **k):
        raise OSError('connection refused')
    monkeypatch.setattr(urllib.request, 'urlopen', _refused)


NEWER = 'webodm/webodm_webapp:4.9.9'   # a WebODM above any pin this console will ever carry


def _box(webapp=NEWER, db=None, broker='redis:8.12.2-alpine'):
    """A box whose database is already on 18 and whose compose holds the given images."""
    box = wo579.Box(pg='18')
    txt = wo579.OLD.replace('webodm/webodm_webapp:3.3.1', webapp)
    if db:
        txt = txt.replace('webodm/webodm_db@sha256:03f18ec0089325ec2b8975ba1781277bcdc212b6d86c9de33f6409d313e90430', db)
    box.compose = txt.replace('redis:8.10.2-alpine', broker)
    return box


@pytest.fixture(params=['local', 'remote'])
def reapply(request, tmp_path):
    def _go(box, has_compose=True):
        if request.param == 'local':
            return wo1328._deploy_local(box, has_compose=has_compose, tmp=tmp_path)
        return wo1328._deploy_remote(box, has_compose=has_compose)
    return _go


def test_reapply_keeps_a_webapp_and_worker_newer_than_the_pin(reapply):
    """The proof test: red on dev (the pin written over a newer WebODM), green with the fix."""
    box = _box(NEWER)
    status, ns = reapply(box)
    assert status['complete'] and not status['error'], status['log']
    assert ns['WEBODM_VERSION'] != '4.9.9', 'the test assumes a console that pins below 4.9.9'
    got = wo579._images(box.running_images)
    assert got['wo_webapp'] == got['wo_worker'] == NEWER, got
    assert any(f'Kept wo_webapp on {NEWER}' in m and 'newer than the tested pin' in m
               for m in status['log']), status['log']


def test_reapply_still_moves_the_broker_and_nodeodm_to_their_pins(reapply):
    box = _box(NEWER, broker='redis:7.0.10')
    status, ns = reapply(box)
    got = wo579._images(box.running_images)
    assert got['wo_broker'] == ns['WEBODM_IMAGES']['wo_broker']
    assert got['wo_nodeodm'] == ns['WEBODM_IMAGES']['wo_nodeodm']


def test_reapply_keeps_a_newer_postgres_major(reapply):
    box = _box('webodm/webodm_webapp:4.1.0', db='webodm/webodm_db:19')
    status, ns = reapply(box)
    assert status['complete'] and not status['error'], status['log']
    got = wo579._images(box.running_images)
    assert got['wo_db'] == 'webodm/webodm_db:19'
    assert got['wo_webapp'] == ns['WEBODM_IMAGES']['wo_webapp']   # the webapp is older than the pin: it still moves up


@pytest.mark.parametrize('webapp', [
    'webodm/webodm_webapp:4.1.2',     # on the pin (4.1.2 today): a no-op, as before
    'webodm/webodm_webapp:4.1.1',     # older
    'webodm/webodm_webapp:4.1.0',     # older
    'webodm/webodm_webapp:4.0.1',     # older: moves up to the pin, as before
    'webodm/webodm_webapp:4.0.0',
    'webodm/webodm_webapp:latest',    # floating: the compose cannot say, so the pin is written, as before
    'webodm/webodm_webapp',
])
def test_reapply_still_writes_the_pin_when_the_box_is_not_ahead(reapply, webapp):
    box = _box(webapp)
    status, ns = reapply(box)
    assert status['complete'] and not status['error'], status['log']
    got = wo579._images(box.running_images)
    assert got['wo_webapp'] == got['wo_worker'] == ns['WEBODM_IMAGES']['wo_webapp'], got
    assert not any(m.startswith('Kept ') for m in status['log']), status['log']


def test_a_first_deploy_has_no_old_compose_and_writes_the_pins(reapply):
    box = _box(NEWER)
    status, ns = reapply(box, has_compose=False)
    assert status['complete'] and not status['error'], status['log']
    got = wo579._images(box.running_images)
    assert got['wo_webapp'] == ns['WEBODM_IMAGES']['wo_webapp'], got


def test_the_helper_leaves_the_new_compose_alone_without_an_old_one():
    ns = wo579._run(wo579.Box(pg='18'))[1]
    fn = ns['_webodm_keep_newer_images']
    new = wo579.OLD
    for old in (None, '', '   \n'):
        assert fn(old, new) == new
