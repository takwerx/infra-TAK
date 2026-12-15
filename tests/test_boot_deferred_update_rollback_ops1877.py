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
"""Update Now and Rollback start the containers a dead boot left stopped (ops #1877).

The boot sequencer stops WebODM, ATLAS MDM, Print and the like for the first minutes of a boot and
saves their names in /var/lib/takguard/boot-deferred; tak-post-start.sh starts them last. If the boot
died in between, the list stays and the containers stay stopped. The scripts of 10.4.13 and older do not
read the list, so a Rollback to them would leave those containers down. The console that is still the
newer one starts what is on the list before it moves to another version.
"""

import ast
import pathlib
import re
import subprocess
import time
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text()
TREE = ast.parse(APP)


def _src(name, kind):
    for node in TREE.body:
        if isinstance(node, kind) and (getattr(node, 'name', None) == name
                                       or any(getattr(t, 'id', '') == name for t in getattr(node, 'targets', []))):
            return ast.get_source_segment(APP, node)
    raise KeyError(name)


class World:
    """The helper from app.py, with the box faked: the list file, systemctl and docker."""

    def __init__(self, listing, post_start_state='inactive', priv_read_fails=False):
        self.listing = listing
        self.post_start_state = post_start_state
        self.priv_read_fails = priv_read_fails
        self.docker_calls = []
        self.written = []
        self.sleeps = []

        def read_priv(path):
            if self.priv_read_fails:
                raise OSError('no such file')
            assert path == '/var/lib/takguard/boot-deferred'
            return self.listing

        def write_priv(path, content, **kw):
            self.written.append((path, content))

        def run(cmd, **kw):
            if cmd[:2] == ['systemctl', 'show']:
                return types.SimpleNamespace(stdout=self.post_start_state + '\n', stderr='', returncode=0)
            assert cmd[:2] == ['docker', 'start'], cmd
            self.docker_calls.append(cmd[2:])
            return types.SimpleNamespace(stdout='\n'.join(cmd[2:]) + '\n', stderr='', returncode=0)

        fake_subprocess = types.SimpleNamespace(run=run)
        fake_time = types.SimpleNamespace(sleep=lambda s: self.sleeps.append(s))
        self.ns = {'re': re, 'subprocess': fake_subprocess, 'time': fake_time,
                   '_read_priv': read_priv, '_write_priv': write_priv, '_sudo_wrap': lambda c: list(c)}
        exec(compile(_src('_BOOT_DEFERRED_FILE', ast.Assign), 'app.py', 'exec'), self.ns)
        exec(compile(_src('_BOOT_DEFERRED_NAME_RE', ast.Assign), 'app.py', 'exec'), self.ns)
        exec(compile(_src('_start_boot_deferred_containers', ast.FunctionDef), 'app.py', 'exec'), self.ns)

    def run(self):
        return self.ns['_start_boot_deferred_containers']()


def test_a_dead_boots_list_is_started_four_at_a_time_and_emptied():
    w = World('webodm-app-1\natlas-mdm\neud-portal\nprint-1\nsim-1\n')
    assert w.run() == 5
    assert w.docker_calls == [['atlas-mdm', 'eud-portal', 'print-1', 'sim-1'], ['webodm-app-1']]
    assert w.sleeps == [3], 'a gap between groups, the April 10 firewall rule'
    assert w.written == [('/var/lib/takguard/boot-deferred', '')]


def test_no_list_means_nothing_is_touched():
    for listing in ('', '\n', None):
        w = World(listing)
        assert w.run() == 0 and not w.docker_calls and not w.written
    w = World('x', priv_read_fails=True)
    assert w.run() == 0 and not w.docker_calls and not w.written


def test_a_name_that_is_not_a_container_name_never_reaches_docker():
    w = World('good-1\n--rm\n-v /:/x\n$(id)\nbad name\n;ls\n')
    assert w.run() == 1
    assert w.docker_calls == [['good-1']]


def test_a_boot_that_is_still_starting_keeps_its_own_order():
    w = World('webodm-app-1\n', post_start_state='activating')
    assert w.run() == 0 and not w.docker_calls and not w.written


def _before(src, a, b):
    assert src.count(a) == 1 and b in src, (a, b)
    return src.index(a) < src.index(b)       # b: its first use


def test_update_now_and_rollback_start_the_list_before_they_move_the_version():
    run = _src('_update_apply_run', ast.FunctionDef)
    assert _before(run, '_start_boot_deferred_containers()', "checkout = _git(['checkout', '--force', target_ref]")
    rb = APP[APP.index("# What the older release will need (read from git, before anything moves)."):]
    rb = rb[:rb.index("# 3. ops #917")]
    assert _before(rb, '_start_boot_deferred_containers()', "_rollback_git(console_dir, ['checkout', '--force', target])")


def test_a_failure_in_the_helper_never_blocks_the_click():
    run = _src('_update_apply_run', ast.FunctionDef)
    i = run.index('_start_boot_deferred_containers()')
    assert 'try:' in run[i - 60:i] and 'except Exception' in run[i:i + 120]
