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
"""A repair that waited for a TAK Portal job reads the stack again before it repairs (ops #1716).

Seen on the 10.4.12 candidate (Ubuntu 22.04 update run): a Marketplace Install job ended and the
console started a repair for an `upload` drift while the job still had its rebuild to run. Pass 1 could
not apply the upload limit (the api was restarting), so the repair waited for the job's rebuild. That took
8 minutes and recreated the stack on TAK Portal's own compose file. Pass 2 then used the drift read BEFORE
the wait (`upload`), healed only that, and ended `failed: still drifted after the repair: created without
infra-TAK's compose override`. CloudTAK video stayed broken and the 15 minute failure hold turned away
every later ask.

Now the repair reads the drift again once the job is over, so pass 2 repairs what the job really left.

Same fake box as the ops #197 and ops #1018 tests.
"""

import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_cloudtak_autorepair_ops197 import APP, Box, PINNED_MEDIA  # noqa: E402

HELPER = ('/bin/bash /usr/local/libexec/tak-portal/marketplace-helper '
          'rebuild /home/takwerx/CloudTAK api')


class LateRebuildBox(Box):
    """The stack is under infra-TAK's override with only the upload limit gone (the first repair is of
    kind `upload`). The first upload heal fails (the api is restarting). TAK Portal's rebuild is then on
    the process list for `looks` looks and, when it ends, leaves the stack on TAK Portal's own compose file."""

    def __init__(self, home, looks=4):
        super().__init__(home)
        override = f'{self.ct}/docker-compose.yml,{self.ct}/docker-compose.override.yml'
        self.labels = {n: override for n in self.labels}          # no `recreate` drift yet
        self.media_image, self.api_ca, self.hls, self.upload = PINNED_MEDIA, True, True, False
        self.looks = looks
        self.job_running = 0
        self.job_runs = 0
        self.first_upload_heal = True

    def run(self, argv, **kw):
        if list(argv)[:2] == ['ps', '-eo'] and self.job_running > 0:
            self.job_running -= 1
            self.procs.append(HELPER)
            try:
                return super().run(argv, **kw)
            finally:
                self.procs.remove(HELPER)
                if self.job_running == 0:
                    self.takportal_recreate()                      # the rebuild ends on the stock compose file
        return super().run(argv, **kw)

    def upload_heal(self, plog=None, remote_cfg=None, wait=False):
        if self.first_upload_heal:
            self.first_upload_heal = False
            self.calls.append((['UPLOAD'], None))
            self.job_runs += 1
            self.job_running = self.looks                          # the job's rebuild starts now
            return False                                           # "upload limit not applied (no answer)"
        return super().upload_heal(plog, remote_cfg, wait)


@pytest.fixture
def box(tmp_path):
    return LateRebuildBox(tmp_path)


def _run_repair(box):
    assert box.request()['state'] == 'repairing'
    box.finish()


def test_a_job_that_recreates_the_stack_during_the_wait_is_repaired_from_a_fresh_read(box):
    # Proof test (ops #1716): on the base commit pass 2 heals the old `upload` drift only and the repair
    # ends `failed: still drifted ... created without infra-TAK's compose override`.
    _run_repair(box)
    assert box.job_runs == 1
    last = box.record()['last']
    assert last['result'] == 'repaired', last
    assert len(box.ups()) == 1, 'pass 2 recreates the stack with infra-TAK override'
    assert box.media_image == PINNED_MEDIA and box.api_ca is True and box.hls is True and box.upload is True
    assert any('another job changed CloudTAK during the repair' in l for l in box.logs)
    assert box.request()['state'] == 'ok'
    assert box.mails == []


def test_a_stack_the_job_left_clean_ends_the_repair_at_once(box):
    # The job's rebuild leaves the stack as it needs to be: the fresh read shows no drift, so no more
    # healing and no failure.
    original = box.takportal_recreate

    def clean_recreate():
        original()
        override = f'{box.ct}/docker-compose.yml,{box.ct}/docker-compose.override.yml'
        box.labels = {n: override for n in box.labels}
        box.media_image, box.api_ca, box.hls, box.upload = PINNED_MEDIA, True, True, True
    box.takportal_recreate = clean_recreate
    _run_repair(box)
    assert box.record()['last']['result'] == 'repaired'
    assert box.ups() == []


def test_a_failed_fresh_read_keeps_the_old_drift_and_never_does_less(box):
    ns = box.ns()
    box._ns = ns
    real = ns['_cloudtak_drift']
    state = {'n': 0}

    def flaky(ct_dir):
        state['n'] += 1
        if box.job_runs and box.job_running == 0 and not state.get('failed_once'):
            state['failed_once'] = True
            raise OSError('docker did not answer')
        return real(ct_dir)
    ns['_cloudtak_drift'] = flaky
    _run_repair(box)
    assert not any('repair error' in l for l in box.logs), 'a failed read is not an error'
    assert any('repairing again (pass 2)' in l for l in box.logs), 'pass 2 still runs from the earlier drift'
    assert box.upload is True, 'it never does less than the earlier drift asked for'


def test_the_repair_reads_the_drift_again_after_the_wait():
    src = APP[APP.index('def _cloudtak_autorepair_run'):APP.index('def _cloudtak_autorepair_notify')]
    wait = src.index('_cloudtak_autorepair_await_quiet(_log)')
    after_wait = src[wait:src.index('if not why:', wait)]
    assert '_cloudtak_drift(ct_dir)' in after_wait, 'the drift must be read again once the job is over'
