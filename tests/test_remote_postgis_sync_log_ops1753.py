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
"""The remote postgis password sync log no longer says "was out of sync" on every run (ops #1753).

On a fresh remote CloudTAK cell the update log said `postgis role password converged to .env value
(was out of sync)`. The remote script always runs ALTER USER and then logs in over the network; it never
prints INSYNC, so it cannot know the password had drifted. The line was printed on every remote run. Now
the log says what was done and seen. The result (True for a verified login, False otherwise) is unchanged."""

import ast
import pathlib

APP = (pathlib.Path(__file__).resolve().parent.parent / 'app.py').read_text(encoding='utf-8')
REMOTE = {'host': '10.9.9.9', 'ssh_user': 'root', 'ssh_port': 22}


def _sync(verdict):
    node = next(n for n in ast.parse(APP).body
                if isinstance(n, ast.FunctionDef) and n.name == '_cloudtak_sync_postgis_password')
    lines = []
    ns = {'_ssh_probe': lambda cfg, cmd, timeout=15, **kw: (True, verdict)}
    exec(compile(ast.get_source_segment(APP, node), 'app.py:sync', 'exec'), ns)
    ok = ns['_cloudtak_sync_postgis_password'](plog=lines.append, remote_cfg=REMOTE)
    return ok, '\n'.join(lines)


def test_remote_sync_that_logs_in_says_what_it_did_not_that_it_was_out_of_sync():
    ok, log = _sync('SYNCED')
    assert ok is True
    assert 'out of sync' not in log
    assert 'verified over the network path' in log


def test_remote_sync_that_cannot_log_in_still_fails_and_says_so():
    ok, log = _sync('FAILED')
    assert ok is False
    assert 'inconclusive (FAILED)' in log


def test_the_remote_script_cannot_print_insync_so_no_line_may_wait_for_it():
    # If the script ever learns to tell "already in sync" from "changed", add that verdict and its line together.
    assert "'INSYNC'" not in APP and 'echo INSYNC' not in APP
