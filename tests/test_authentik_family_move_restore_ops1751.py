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
"""A way back after a failed Authentik family move (ops #1751, found by the 2026.11.0 test, ops #1742).

Before a move across a release family (2026.8.7 to 2026.11.0) the Update button dumps the database.
The new image then migrates it one way, so a failed move leaves the dump as the only way back. Three
things were wrong:
  1. the error said only where a dump is, not that it is the one to use, nor how to put it back;
  2. every press took a NEW dump, so after a failed retry the newest file was a dump of the already
     migrated database (a restore point that breaks the box);
  3. a plain `pg_restore --clean` over the migrated database leaves the new tables behind. The next
     Update then fails with `relation ... already exists`. That is fixed in the restore command and
     the broker (tests below, and tests/test_authentik_restore_script_ops1751.py).

app.py cannot be imported in a test, so the update route is cut out of it and run against the same
fake Docker host as tests/test_authentik_update_real_version_ops1331.py.
"""

import importlib.util
import json
import os
import pathlib
import subprocess as _real_subprocess

import pytest

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('ak1331', str(HERE / 'test_authentik_update_real_version_ops1331.py'))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

VETTED = '2026.8.7'      # the box starts here (the old pin); the move goes to NEW
NEW = base.VETTED      # the current pin, 2026.11.1: a move across the 2026.8 to 2026.11 family
SCRIPT = '/opt/infratak/scripts/authentik-restore-dump.sh'   # BASE_DIR in the harness is /opt/infratak


class MovingBox(base.Box):
    """A box where the new image can fail to start (`fail_up_on`: the 0-based numbers of the
    `docker compose up -d` calls that fail; a failed update makes a second `up` to roll back, so
    one failed press uses two numbers) or the registry can fail before anything started
    (`compose_pull_fails`)."""

    def __init__(self, home, fail_up_on=(), compose_pull_fails=False, up_silent=False, **kw):
        kw.setdefault('running', VETTED)
        kw.setdefault('env', VETTED)
        kw.setdefault('compose', VETTED)
        super().__init__(home, **kw)
        self.fail_up_on, self.compose_pull_fails, self.up_silent = set(fail_up_on), compose_pull_fails, up_silent
        self.up_calls = 0

    def run(self, argv, **k):
        a = list(argv)
        if a[:3] == ['docker', 'compose', 'up']:
            n, self.up_calls = self.up_calls, self.up_calls + 1
            if n in self.fail_up_on:
                self.events.append('up')
                self.running = None
                return _real_subprocess.CompletedProcess(a, 1, '', 'Error: the new image could not start')
            if self.up_silent:                       # exit 0, but no server runs
                self.events.append('up')
                self.running = None
                return _real_subprocess.CompletedProcess(a, 0, '', '')
        if a[:3] == ['docker', 'compose', 'pull'] and self.compose_pull_fails:
            self.events.append('compose-pull')
            return _real_subprocess.CompletedProcess(a, 1, '', 'Error: registry did not answer')
        return super().run(argv, **k)


def press(box, monkeypatch, home, store, files=None):
    return base.run_update(box, monkeypatch, home, channel='dev', dev_latest=NEW, store=store, files=files, vetted=NEW)


# ── 1. the failed-move message ────────────────────────────────────────────────

def test_failed_move_names_the_dump_and_says_drop_and_recreate(tmp_path, monkeypatch):
    box = MovingBox(tmp_path, fail_up_on={0})
    body, status, _ = press(box, monkeypatch, tmp_path, {})
    assert status == 500, body
    err = body['error']
    assert box.dumps and box.dumps[0] in err                      # names the dump
    assert 'drop the database and make it again' in err            # what to do
    assert 'Do not restore over the changed database' in err      # what not to do
    assert SCRIPT in err and box.dumps[0] in err.split(SCRIPT)[1]  # the one command, with that dump


def test_failed_move_message_is_given_when_no_server_comes_back(tmp_path, monkeypatch):
    """The later exits (no server after the update, wrong version) carry it too."""
    box = MovingBox(tmp_path, up_silent=True)
    body, status, _ = press(box, monkeypatch, tmp_path, {})
    assert status == 500 and 'did not come back up' in body['error'], body
    assert 'Do not restore over the changed database' in body['error'] and box.dumps[0] in body['error']


def test_the_dump_gets_a_sidecar_that_says_which_version_wrote_it(tmp_path, monkeypatch):
    box = MovingBox(tmp_path)
    body, status, _ = press(box, monkeypatch, tmp_path, {})
    assert status == 200 and body.get('success'), body
    assert len(box.sidecars) == 1
    path, text = box.sidecars[0]
    assert os.path.dirname(path) == os.path.dirname(box.dumps[0])
    meta = json.loads(text)
    assert meta['from'] == VETTED and meta['to'] == NEW


# ── 2. a retry keeps the FIRST dump ───────────────────────────────────────────

def test_retry_after_a_started_move_keeps_the_first_dump(tmp_path, monkeypatch):
    store = {}
    box = MovingBox(tmp_path, fail_up_on={0})
    body1, status1, _ = press(box, monkeypatch, tmp_path, store)
    assert status1 == 500
    first = box.dumps[0]
    body2, status2, steps = press(box, monkeypatch, tmp_path, store)
    assert status2 == 200 and body2.get('success'), body2         # the retry works (the fake image starts)
    assert box.dumps == [first]                                    # no second dump of the migrated database
    assert store['authentik_premove']['dump'] == first
    assert 'keep the dump from the first press of this move' in steps


def test_second_failure_still_names_the_first_dump(tmp_path, monkeypatch):
    store = {}
    box = MovingBox(tmp_path, fail_up_on={0, 2})
    press(box, monkeypatch, tmp_path, store)
    first = box.dumps[0]
    body, status, _ = press(box, monkeypatch, tmp_path, store)
    assert status == 500 and box.dumps == [first]
    assert first in body['error'] and 'Do not restore over the changed database' in body['error']


def test_retry_after_a_failure_before_the_new_image_started_takes_a_fresh_dump(tmp_path, monkeypatch):
    """`compose pull` failed, so the database was never touched: an old dump would only be older."""
    store = {}
    box = MovingBox(tmp_path, compose_pull_fails=True)
    body1, status1, _ = press(box, monkeypatch, tmp_path, store)
    assert status1 == 500 and len(box.dumps) == 1
    assert store['authentik_premove']['started'] is False
    box.compose_pull_fails = False
    body2, status2, _ = press(box, monkeypatch, tmp_path, store)
    assert status2 == 200, body2
    assert len(box.dumps) == 2                                     # a fresh dump
    assert store['authentik_premove']['dump'] == box.dumps[1]


def test_a_dump_that_was_restored_is_not_kept_for_the_next_move(tmp_path, monkeypatch):
    """The restore command leaves restored.json beside the dump. The database is then older than
    anything done since, so the next press dumps again."""
    store = {}
    box = MovingBox(tmp_path, fail_up_on={0})
    press(box, monkeypatch, tmp_path, store)
    first = box.dumps[0]
    files = {os.path.join(os.path.dirname(first), 'restored.json'): '{"restored": true}'}
    body, status, _ = press(box, monkeypatch, tmp_path, store, files=files)
    assert status == 200, body
    assert len(box.dumps) == 2 and store['authentik_premove']['dump'] == box.dumps[1]


def test_a_dump_from_a_different_move_is_not_kept(tmp_path, monkeypatch):
    store = {'authentik_premove': {'dump': '/var/lib/infratak-backups/authentik-family-move-old/authentik.pgdump',
                                   'from': '2026.5.9', 'to': VETTED, 'started': True}}
    box = MovingBox(tmp_path)
    body, status, _ = press(box, monkeypatch, tmp_path, store)
    assert status == 200, body
    assert len(box.dumps) == 1 and store['authentik_premove']['from'] == VETTED


# ── 3. nothing changes inside a release family ───────────────────────────────

def test_an_update_inside_one_family_takes_no_dump_and_leaves_no_marker(tmp_path, monkeypatch):
    store = {}
    box = MovingBox(tmp_path, running='2026.11.0', env='2026.11.0', compose='2026.11.0')
    body, status, _ = base.run_update(box, monkeypatch, tmp_path, channel='main', store=store)
    assert status == 200 and body.get('success'), body
    assert box.dumps == [] and box.sidecars == [] and 'authentik_premove' not in store


def test_a_failed_dump_still_stops_the_move_and_leaves_no_marker(tmp_path, monkeypatch):
    store = {}
    box = MovingBox(tmp_path, dump_fails=True)
    body, status, _ = press(box, monkeypatch, tmp_path, store)
    assert status == 500 and 'Nothing was changed' in body['error']
    assert 'authentik_premove' not in store and box.mutations() == ['dump']


@pytest.mark.parametrize('dump,frm,to', [
    ('/var/lib/infratak-backups/authentik-family-move-20261203-201500/authentik.pgdump', '2026.8.7', '2026.11.1'),
])
def test_the_hint_says_what_to_do_and_what_not_to(dump, frm, to):
    assert '_ak_restore_hint' in base.PARTS
    ns = {'os': os, 'BASE_DIR': '/opt/infratak'}
    exec(base.PARTS['_operator_script_path'], ns)   # ops #1875: the hint asks it for the path
    exec(base.PARTS['_ak_restore_hint'], ns)
    text = ns['_ak_restore_hint'](dump, frm, to)
    assert dump in text and SCRIPT in text and frm in text and to in text
    assert 'drop the database and make it again' in text and 'Do not restore over' in text
