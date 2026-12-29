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
"""Guard Dog CoT size email: once a day at critical, and a failed read forgets nothing (ops #2944).

The script runs for real against a fake database, once for each way it reaches one:
on this server, over SSH (split server) and over TCP (managed database).
"""

import json
import os
import pathlib
import subprocess
import sys
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
WATCH = (REPO / 'scripts' / 'guarddog' / 'tak-cotdb-watch.sh').read_text()

GB = 1024 ** 3
DAY = 86400

FAKE_PSQL = r'''
import json, os, sys

model = json.load(open(os.environ['FAKE_MODEL']))
sql = sys.argv[1]
if 'pg_database_size' in sql:
    if model['size'] is None:
        sys.exit(2)
    print(model['size'])
elif 'cr.servertime' in sql:
    print('SET\n%d' % model['oldest'])
elif 'min(servertime)' in sql:
    # A statement timeout still prints the SET tag, then fails.
    if model['oldest'] is None:
        print('SET')
        sys.exit(1)
    print('SET\n%d' % model['oldest'])
'''


@pytest.fixture(params=['local', 'split', 'managed'])
def watch(request, tmp_path):
    mode = request.param
    gd, state, bin_dir = tmp_path / 'gd', tmp_path / 'state', tmp_path / 'bin'
    for d in (gd, state, bin_dir):
        d.mkdir()
    (tmp_path / 'fake_psql.py').write_text(FAKE_PSQL)
    psql = '%s %s' % (sys.executable, tmp_path / 'fake_psql.py')
    if mode == 'managed':
        lib = ('gd_db_is_managed() { return 0; }\n'
               'gd_db_host() { echo db.example.com; }\n'
               'gd_remote_psql_scalar() { %s "$1"; }\n' % psql)
    elif mode == 'local':
        lib = ('gd_psql_present() { return 0; }\n'
               'gd_psql_scalar() { %s "$1"; }\n'
               'gd_db_shell() { return 1; }\n' % psql)
    else:
        lib = ''
        (gd / 'guarddog.conf').write_text(json.dumps({'two_server': True, 'db_host': '192.0.2.10'}))
        (tmp_path / 'key').write_text('')
        # ssh runs its last argument here; sudo hands the SQL after -c to the fake database.
        (bin_dir / 'ssh').write_text('#!/bin/bash\n'
                                     'cmd="${@: -1}"\n'
                                     'case "$cmd" in *psql*) bash -c "$cmd" ;; esac\n')
        (bin_dir / 'sudo').write_text('#!/bin/bash\n'
                                      'while [ "$1" != "-c" ]; do shift; done\n'
                                      'exec %s "$2"\n' % psql)
        (bin_dir / 'ssh').chmod(0o755)
        (bin_dir / 'sudo').chmod(0o755)
    (gd / '_gd-tak-lib.sh').write_text(lib)
    (gd / 'server_identifier').write_text('box\n')
    (gd / 'send-alert-email.sh').write_text('#!/bin/sh\necho "$1" >> %s\ncat >/dev/null\n'
                                           % (tmp_path / 'mail'))
    (gd / 'send-alert-email.sh').chmod(0o755)
    policy = tmp_path / 'retention-policy.yml'
    policy.write_text('dataRetentionMap:\n  cot: 86400\n')
    script = (WATCH.replace('/opt/tak-guarddog/', str(gd) + '/')
                   .replace('/opt/tak/conf/retention/retention-policy.yml', str(policy))
                   .replace('/var/lib/takguard', str(state))
                   .replace('/var/log/takguard', str(tmp_path / 'log'))
                   .replace('SSH_KEY_PLACEHOLDER', str(tmp_path / 'key')))
    (tmp_path / 'watch.sh').write_text(script)

    def run(size_gb, oldest=3600):
        """One timer run. None for either value means that read fails. Returns new subjects."""
        model = {'size': None if size_gb is None else int(size_gb * GB), 'oldest': oldest}
        (tmp_path / 'model.json').write_text(json.dumps(model))
        mail = tmp_path / 'mail'
        before = mail.read_text().splitlines() if mail.exists() else []
        r = subprocess.run(['bash', str(tmp_path / 'watch.sh')], capture_output=True, text=True,
                           env={'PATH': '%s:/usr/bin:/bin' % bin_dir,
                                'FAKE_MODEL': str(tmp_path / 'model.json')}, timeout=60)
        assert r.returncode == 0, r.stderr
        after = mail.read_text().splitlines() if mail.exists() else []
        return after[len(before):]

    def hours_pass(hours):
        for p in state.iterdir():
            t = p.stat().st_mtime - hours * 3600
            os.utime(p, (t, t))

    run.hours_pass = hours_pass
    return run


def _levels(subjects):
    return [s.split('(')[1].split(')')[0] for s in subjects if 'Database Size Alert' in s]


def test_critical_emails_once_a_day_not_every_run(watch):
    sent = []
    for _ in range(8):                    # two days of 6-hour runs
        sent += watch(47)
        watch.hours_pass(6)
    assert _levels(sent) == ['CRITICAL', 'CRITICAL']


def test_warning_to_critical_emails_at_once(watch):
    assert _levels(watch(30)) == ['WARNING']
    watch.hours_pass(6)
    assert _levels(watch(41)) == ['CRITICAL']


def test_weekly_repack_dip_does_not_restart_the_emails(watch):
    assert _levels(watch(47)) == ['CRITICAL']
    watch.hours_pass(6)
    assert watch(39) == []
    watch.hours_pass(6)
    assert watch(41) == []


def test_below_warning_size_starts_over(watch):
    watch(47)
    watch.hours_pass(6)
    assert watch(10) == []
    watch.hours_pass(6)
    assert _levels(watch(47)) == ['CRITICAL']


def test_failed_size_read_keeps_the_latches(watch):
    watch(47)
    watch.hours_pass(6)
    assert _levels(watch(None)) == []
    watch.hours_pass(6)
    assert watch(47) == []


def test_failed_age_read_keeps_the_first_look(watch):
    assert watch(1, oldest=5 * DAY) == []          # first look: note it
    watch.hours_pass(6)
    assert watch(1, oldest=None) == []             # timeout: proves nothing either way
    watch.hours_pass(6)
    sent = watch(1, oldest=5 * DAY)
    assert [s for s in sent if 'retention is not deleting' in s]


def test_failed_age_read_does_not_repeat_the_stall_email(watch):
    watch(1, oldest=5 * DAY)
    watch.hours_pass(6)
    assert watch(1, oldest=5 * DAY)
    watch.hours_pass(6)
    assert watch(1, oldest=None) == []
    watch.hours_pass(6)
    assert watch(1, oldest=5 * DAY) == []
