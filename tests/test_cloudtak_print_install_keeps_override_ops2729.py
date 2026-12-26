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
"""A Marketplace install of a container plugin (Print) no longer leaves CloudTAK without infra-TAK's override (ops #2729).

Found on a fresh-install box (ops #1550): a TAK Portal Marketplace install of Print left the CloudTAK
api without the override (no sign-in vars, no CONSOLE_URL, no console CA, no host entries) for at
least six minutes, and Guard Dog did not heal it. Two causes inside infra-TAK, both covered here:

1. TAK Portal installs Print with its own `.ctak-runtime-plugin.sh` and a plain
   `docker compose -f <base> -f docker-compose.plugin-print.yml up -d --build`. The console did not
   see that as a Marketplace job, so its repair used the 3-an-hour loop budget. After two or three
   installs the budget was gone ("3 automatic repairs in the last hour, so Guard Dog stopped trying").
2. TAK Portal's CSP step can delete the `COMPOSE_FILE` line from `.env` (it drops absolute entries it
   cannot find as relative paths). Any later bare `docker compose` then skips the override. The
   console now puts the line back when the stack is quiet and a repair is asked for.

The root cause of (2) is in TAK Portal (outside this repo). These tests cover what infra-TAK does.
Same fake box as the ops #197 / #850 / #1358 tests; the shipped functions are cut out of app.py.
"""

import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_cloudtak_jobend_repair_ops850 import box, HELPER  # noqa: E402,F401
from test_cloudtak_repair_job_budget_ops1358 import end_job  # noqa: E402
from test_cloudtak_autorepair_ops197 import PINNED_MEDIA, TAKPORTAL_BUILD, _converged  # noqa: E402

# What `ps` shows during a Print install (TAK Portal 2.1.13, .ctak-runtime-plugin.sh):
PRINT_SCRIPT = '/bin/bash /home/takwerx/CloudTAK/.ctak-runtime-plugin.sh /home/takwerx/CloudTAK /home/takwerx/CloudTAK/print print'
PRINT_COMPOSE = ('docker compose --progress=plain -f /home/takwerx/CloudTAK/docker-compose.yml '
                 '-f /home/takwerx/CloudTAK/docker-compose.plugin-print.yml up -d --build print')
# What infra-TAK itself runs to start Print (app.py): not a Marketplace job.
INFRATAK_PRINT = ('docker compose -f /home/takwerx/CloudTAK/docker-compose.yml '
                  '-f /home/takwerx/CloudTAK/docker-compose.plugin-print.yml '
                  '-f /home/takwerx/CloudTAK/docker-compose.infratak-print.yml up -d print')


def _env(box):
    return (box.ct / '.env').read_text()


def _compose_file(box):
    for line in _env(box).splitlines():
        if line.startswith('COMPOSE_FILE='):
            return line.split('=', 1)[1]
    return None


# ── 1. a Print install is a Marketplace job ──────────────────────────────────

def test_a_print_install_counts_as_a_stack_change_and_infratak_own_print_start_does_not(box):
    rx = box._ns['_CLOUDTAK_PORTAL_JOB_RE']
    for hit in (PRINT_SCRIPT, PRINT_COMPOSE):
        assert rx.search(hit), hit
    for miss in (INFRATAK_PRINT, 'docker compose logs -f print', 'sleep 30',
                 'docker compose -f docker-compose.yml up -d'):
        assert not rx.search(miss), miss


def test_five_print_installs_in_an_hour_are_all_repaired(box):
    st, t = {}, 1000.0
    for n in range(5):
        r = end_job(box, st, t, proc=PRINT_COMPOSE)
        assert r['state'] == 'repairing', (n, r)       # base: the fourth is refused ("3 automatic repairs")
        assert all('docker-compose.override.yml' in f for f in box.labels.values()), n
        assert box.media_image == PINNED_MEDIA
        t += 600
    assert len(box.ups()) == 5
    rec = box.record()
    assert len(rec['job_attempts']) == 5 and 'attempts' not in rec     # the loop budget is untouched


def test_the_old_limit_stays_for_a_portal_build_with_no_plugin_file(box):
    # The ops #1358 rule is unchanged: a bare TAK Portal build line (no helper, no plugin file) is not a job.
    st, t = {}, 1000.0
    states = [(end_job(box, st, t + 600 * n, proc=TAKPORTAL_BUILD) or {}).get('state') for n in range(4)]
    assert states == ['repairing'] * 3 + ['rate_limited']
    assert 'job_attempts' not in box.record()


# ── 2. COMPOSE_FILE is put back ──────────────────────────────────────────────

def test_a_missing_compose_file_line_is_put_back_when_the_stack_is_quiet(box):
    # TAK Portal's CSP step removed the line. Nothing drifts in the containers yet.
    _converged(box)
    assert _compose_file(box) is None
    assert box.request()['state'] == 'ok'
    cf = _compose_file(box)
    assert cf is not None
    assert str(box.ct / 'docker-compose.override.yml') in cf.split(':')       # the override is in it again
    assert str(box.ct / 'docker-compose.yml') in cf.split(':')
    assert str(box.ct / 'docker-compose.custom.yml') in cf.split(':')          # the operator file stays last
    assert cf.split(':')[-1].endswith('docker-compose.custom.yml')
    assert box.ups() == []                    # a restored line alone recreates nothing


def test_the_compose_file_line_is_left_alone_while_a_job_runs(box):
    _converged(box)
    box.procs.append(PRINT_COMPOSE)
    box.request()
    assert _compose_file(box) is None          # TAK Portal is mid-job: do not touch its files


def test_a_repair_after_a_print_install_recreates_with_the_override(box):
    # The whole chain on the fake box: the Print install recreated the api without the override and
    # the line is gone. The repair must put the override back (labels and CA), through the job budget.
    assert _compose_file(box) is None
    r = end_job(box, {}, 1000.0, proc=PRINT_COMPOSE)
    assert r['state'] == 'repairing'
    assert box.api_ca is True and box.media_image == PINNED_MEDIA
    assert all('docker-compose.override.yml' in f for f in box.labels.values())
    assert 'docker-compose.override.yml' in _compose_file(box)
    assert box.record()['last']['result'] == 'repaired'
