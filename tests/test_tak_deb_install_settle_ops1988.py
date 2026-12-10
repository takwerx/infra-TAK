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
"""ops #1988 — the TAK Server deploy stopped with "FATAL: TAK Server did not install (dpkg state:
'install ok half-configured')" seconds before dpkg finished a good install. The console's 600 s
limit on `apt-get install` fired while apt was still configuring the package; the console stopped
its own shell, apt kept the dpkg lock, the dpkg fallback died on that lock, and the deploy read the
half-configured state as a failure.

Now, after a failed or timed-out install step, the deploy waits for apt and dpkg to end and reads
the package state before it falls back or reports FATAL.

The helpers are cut out of app.py and run against fakes (no root, no apt): the code under test is
the shipped text. The order of the steps in the deploy is checked on the shipped source.
"""

import ast
import pathlib
import re
import subprocess
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

NAMES = ('TAK_APT_SETTLE_WAIT', 'TAK_APT_SETTLE_POLL', '_tak_pkg_state', '_apt_or_dpkg_busy',
         '_tak_apt_settle')


def _segment(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found at module level in app.py')


class Box:
    """A fake box. `busy_polls` is how many times apt/dpkg is seen running before it ends;
    `state_after` is the dpkg status text once it has ended; `tree` says /opt/tak was unpacked."""

    def __init__(self, busy_polls, state_after, tree=True, state_during='install ok half-configured',
                 lsof_works=True):
        self.busy_polls = busy_polls
        self.state_after = state_after
        self.state_during = state_during
        self.tree = tree
        self.lsof_works = lsof_works
        self.polls = 0
        self.slept = 0
        self.log = []
        self.pgrep_calls = 0
        ns = {
            'os': SimpleNamespace(path=SimpleNamespace(exists=self._exists)),
            'time': SimpleNamespace(sleep=self._sleep),
            'subprocess': SimpleNamespace(run=self._run, CompletedProcess=subprocess.CompletedProcess,
                                          TimeoutExpired=subprocess.TimeoutExpired),
            '_apt_lock_held': self._lock_held,
        }
        for n in NAMES:
            exec(_segment(n), ns)
        self.ns = ns

    def _lock_held(self):
        if not self.lsof_works:
            return False        # lsof missing: _apt_lock_held fails open
        self.polls += 1
        return self.polls <= self.busy_polls

    def _sleep(self, s):
        self.slept += s
        if not self.lsof_works:
            self.polls += 1     # time passes the same way when only pgrep can see apt

    def _exists(self, p):
        return self.tree if p == '/opt/tak/CoreConfig.example.xml' else True

    def _run(self, argv, **kw):
        if isinstance(argv, list) and argv[0] == 'pgrep':
            self.pgrep_calls += 1
            alive = self.polls <= self.busy_polls and self.busy_polls > 0
            return subprocess.CompletedProcess(argv, 0 if alive else 1, '1234\n' if alive else '', '')
        if isinstance(argv, str) and 'dpkg-query' in argv:
            during = self.polls <= self.busy_polls and self.busy_polls > 0
            return subprocess.CompletedProcess(argv, 0, self.state_during if during else self.state_after, '')
        raise AssertionError(f'unexpected command {argv!r}')


def test_wait_then_installed_is_not_a_failure():
    """The box of ops #1988: apt still configuring after the limit, then `install ok installed`."""
    b = Box(busy_polls=3, state_after='install ok installed')
    st, ok = b.ns['_tak_apt_settle'](b.log.append)
    assert ok is True and st == 'install ok installed'
    assert b.slept >= 3 * b.ns['TAK_APT_SETTLE_POLL'] - 5
    assert any('waiting' in m for m in b.log)


def test_state_is_read_only_after_apt_ended():
    """Reading at once would give half-configured: the state read must come after the wait."""
    b = Box(busy_polls=2, state_after='install ok installed')
    st, ok = b.ns['_tak_apt_settle'](b.log.append)
    assert 'half-configured' not in st and ok


def test_nothing_running_returns_at_once_without_logging():
    b = Box(busy_polls=0, state_after='install ok installed')
    st, ok = b.ns['_tak_apt_settle'](b.log.append)
    assert ok and b.slept == 0 and b.log == []


def test_real_failure_is_still_a_failure():
    """apt ended and left the package unconfigured: not installed, so the fallback and FATAL still run."""
    b = Box(busy_polls=1, state_after='install ok half-configured')
    st, ok = b.ns['_tak_apt_settle'](b.log.append)
    assert ok is False and 'half-configured' in st


def test_installed_without_the_tree_is_not_installed():
    """An empty /opt/tak is what a failed unpack leaves behind (v10.1 dev-4 finding)."""
    b = Box(busy_polls=0, state_after='install ok installed', tree=False)
    st, ok = b.ns['_tak_apt_settle'](b.log.append)
    assert ok is False


def test_not_registered_reads_as_not_installed():
    b = Box(busy_polls=0, state_after='')
    st, ok = b.ns['_tak_apt_settle'](b.log.append)
    assert ok is False and st == ''


def test_wait_is_bounded():
    """A stuck apt must not hold the deploy forever: after max_wait the state is read as it is."""
    b = Box(busy_polls=10 ** 9, state_after='install ok installed')
    st, ok = b.ns['_tak_apt_settle'](b.log.append, max_wait=20, poll=5)
    assert b.slept == 20
    assert any('still running after 20s' in m for m in b.log)


def test_box_without_lsof_is_still_waited_for():
    """_apt_lock_held fails open when lsof is missing; the process check must still see apt."""
    b = Box(busy_polls=3, state_after='install ok installed', lsof_works=False)
    st, ok = b.ns['_tak_apt_settle'](b.log.append)
    assert ok is True and b.pgrep_calls >= 3 and b.slept > 0


def test_busy_check_never_raises():
    ns = {'subprocess': SimpleNamespace(run=lambda *a, **k: (_ for _ in ()).throw(OSError('no pgrep'))),
          '_apt_lock_held': lambda: False}
    exec(_segment('_apt_or_dpkg_busy'), ns)
    assert ns['_apt_or_dpkg_busy']() is False


# ---- the order of the steps in the shipped deploy ------------------------------------------------

def _deploy_install_block():
    start = APP.index("r1 = run_cmd(f'DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y --allow-downgrades {pkg}")
    end = APP.index('log_step("✓ TAK Server installed")', start)
    return APP[start:end]


def test_deploy_waits_before_the_dpkg_fallback():
    blk = _deploy_install_block()
    wait = blk.index('_tak_apt_settle(')
    fallback = blk.index('dpkg -i {pkg}')
    assert wait < fallback, 'the wait for apt must come before the dpkg fallback that needs the lock'


def test_deploy_skips_the_fallback_when_apt_finished_the_install():
    blk = _deploy_install_block()
    assert re.search(r'if not _ok1:\s*\n\s*log_step\("  apt-get failed', blk)
    assert '_ok1 = bool(r1)' in blk


def test_deploy_reads_the_final_state_after_waiting():
    blk = _deploy_install_block()
    final = blk.index('_pkg_state, _tak_installed = _tak_apt_settle(log_step)')
    fatal = blk.index('FATAL: TAK Server did not install (dpkg state')
    reinstall = blk.index('apt-get install --reinstall')
    assert reinstall < final < fatal
    # the old direct read, taken before any wait, is gone
    assert '_pkg_state = subprocess.run(' not in blk
