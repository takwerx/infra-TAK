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
"""claude-code-action 1.0.294 starts sessions in auto mode unless told otherwise (ops #1879).

Security read the 46 commits (ops #1859): the only change in behavior is that default.
The `claude` job (the worker started by an @claude comment) must keep the permission mode
it had before the bump, so the bump does not change what a worker may do.
"""

import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = REPO / '.github' / 'workflows' / 'claude-worker.yml'


def _claude_job_args():
    text = WORKFLOW.read_text(encoding='utf-8')
    # the `claude:` job runs from its own header to the next top-level job
    # (two-space indent); take its `claude_args: >-` block
    job = re.search(r'^  claude:\n(.*?)(?=^  \S|\Z)', text, re.M | re.S)
    assert job, 'claude job not found in claude-worker.yml'
    args = re.search(r'claude_args: >-\n((?:[ ]{12}\S.*\n)+)', job.group(1))
    assert args, 'claude_args block not found in the claude job'
    return args.group(1)


def test_claude_job_pins_accept_edits_permission_mode():
    assert '--permission-mode acceptEdits' in _claude_job_args()


def test_claude_job_never_asks_for_auto_or_bypass_mode():
    args = _claude_job_args()
    assert 'bypassPermissions' not in args
    assert '--dangerously-skip-permissions' not in args
    assert re.search(r'--permission-mode\s+auto\b', args) is None
