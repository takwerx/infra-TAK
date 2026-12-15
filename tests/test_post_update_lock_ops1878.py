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
"""A root-owned stale post-update lock in /tmp no longer skips the whole auto-deploy (ops #1878).

The console took /tmp/takwerx-post-update.lock before it ran the post-update deploy (Node-RED
flow sync, compose hardening, Authentik and TAK Portal reconfigure). A root-owned leftover from a
root-era deploy cannot be removed by the non-root console (sticky /tmp), and the broker refuses
that path (``DENIED: path not in allow-list``), so the deploy was skipped with one journal line.

The lock now lives in the console's own state dir, and a stale lock that still cannot be removed
no longer skips the deploy. These tests lift the real functions out of app.py (no import of app)
and run them; the box-level proof (a real root-owned file on a non-root box) is in the PR.
"""

import ast
import os
import pathlib
import time

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
BROKER = (REPO / 'broker' / 'takwerx_broker.py').read_text(encoding='utf-8')

OLD_LOCK = '/tmp/takwerx-post-update.lock'


def _lift(funcs, assigns=()):
    parts = []
    for node in ast.parse(APP).body:
        if isinstance(node, ast.FunctionDef) and node.name in funcs:
            parts.append(ast.get_source_segment(APP, node))
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1
              and getattr(node.targets[0], 'id', None) in assigns):
            parts.append(ast.get_source_segment(APP, node))
    return '\n\n'.join(parts)


class _RootOwnedOs:
    """The real os, except that unlink of the named paths fails like a root-owned file in sticky
    /tmp does for the takwerx user (EPERM)."""

    def __init__(self, stuck):
        self._stuck = set(stuck)

    def unlink(self, path, *a, **k):
        if str(path) in self._stuck:
            raise PermissionError(1, 'Operation not permitted', str(path))
        return os.unlink(path, *a, **k)

    def __getattr__(self, name):
        return getattr(os, name)


def _ns(stuck=()):
    n = {'os': _RootOwnedOs(stuck), 'time': time}
    exec(compile(_lift({'_post_update_lock_path', '_post_update_lock_acquire', '_post_update_in_progress'},
                       {'_POST_UPDATE_STATE_DIR'}), 'app.py', 'exec'), n)
    return n


# --- where the lock lives ----------------------------------------------------------------------

def test_lock_is_in_the_console_state_dir_when_it_is_writable(tmp_path):
    n = _ns()
    assert n['_post_update_lock_path'](state_dir=str(tmp_path)) == str(tmp_path / 'post-update.lock')


def test_lock_falls_back_to_a_uid_named_tmp_file_when_the_state_dir_is_missing(tmp_path):
    n = _ns()
    got = n['_post_update_lock_path'](state_dir=str(tmp_path / 'nope'), tmp_dir=str(tmp_path), uid=1001)
    assert got == str(tmp_path / 'takwerx-post-update-1001.lock')


def test_the_default_lock_is_never_the_old_fixed_tmp_name():
    n = _ns()
    assert n['_post_update_lock_path']() != OLD_LOCK
    assert n['_post_update_lock_path'](state_dir='/does/not/exist').startswith('/tmp/takwerx-post-update-')


# --- taking the lock ---------------------------------------------------------------------------

def _logs():
    out = []
    return out, out.append


def test_a_free_lock_is_taken_and_names_pid_and_version(tmp_path):
    n = _ns()
    lock = tmp_path / 'post-update.lock'
    out, log = _logs()
    assert n['_post_update_lock_acquire'](str(lock), '10.4.15-alpha', log, my_pid=4242) is True
    assert lock.read_text() == '4242 10.4.15-alpha\n'
    assert out == []


def test_a_live_young_holder_keeps_the_lock(tmp_path):
    n = _ns()
    lock = tmp_path / 'post-update.lock'
    lock.write_text('4242 10.4.14-alpha\n')
    out, log = _logs()
    assert n['_post_update_lock_acquire'](str(lock), '10.4.15-alpha', log, pid_alive=lambda p: True) is False
    assert lock.read_text() == '4242 10.4.14-alpha\n'


def test_a_dead_holder_lock_is_replaced(tmp_path):
    n = _ns()
    lock = tmp_path / 'post-update.lock'
    lock.write_text('4242 10.4.14-alpha\n')
    out, log = _logs()
    assert n['_post_update_lock_acquire'](str(lock), '10.4.15-alpha', log, pid_alive=lambda p: False,
                                          my_pid=7) is True
    assert lock.read_text() == '7 10.4.15-alpha\n'


def test_a_live_holder_older_than_30_minutes_is_stale(tmp_path):
    n = _ns()
    lock = tmp_path / 'post-update.lock'
    lock.write_text('4242 10.4.14-alpha\n')
    old = time.time() - 3600
    os.utime(lock, (old, old))
    out, log = _logs()
    assert n['_post_update_lock_acquire'](str(lock), '10.4.15-alpha', log, pid_alive=lambda p: True,
                                          my_pid=7) is True
    assert lock.read_text() == '7 10.4.15-alpha\n'


def test_an_unreadable_lock_file_counts_as_stale(tmp_path):
    n = _ns()
    lock = tmp_path / 'post-update.lock'
    lock.write_text('not a pid\n')
    out, log = _logs()
    assert n['_post_update_lock_acquire'](str(lock), '10.4.15-alpha', log, my_pid=7) is True
    assert lock.read_text() == '7 10.4.15-alpha\n'


# --- the bug itself ----------------------------------------------------------------------------

def test_a_stale_lock_that_cannot_be_removed_does_not_skip_the_deploy(tmp_path):
    """Root-owned file, dead PID, takwerx cannot unlink it: before the fix this returned the
    SKIPPING path. Now the deploy runs and the journal says why."""
    lock = tmp_path / 'post-update.lock'
    lock.write_text('4242 10.4.14-alpha\n')
    n = _ns(stuck=[str(lock)])
    out, log = _logs()
    assert n['_post_update_lock_acquire'](str(lock), '10.4.15-alpha', log, pid_alive=lambda p: False) is True
    assert len(out) == 1 and 'could not be removed' in out[0] and 'runs without it' in out[0]
    assert lock.read_text() == '4242 10.4.14-alpha\n'      # untouched, as a root-owned file would be


def test_a_root_owned_leftover_at_the_old_tmp_path_is_never_looked_at(tmp_path):
    """The real box case: the old file stays in /tmp, unremovable. The new path is a different
    file in a dir the console owns, so the lock is simply taken."""
    old = tmp_path / 'tmp' / 'takwerx-post-update.lock'
    old.parent.mkdir()
    old.write_text('4242 10.4.13-alpha\n')
    state = tmp_path / 'state'
    state.mkdir()
    n = _ns(stuck=[str(old)])
    lock = n['_post_update_lock_path'](state_dir=str(state))
    assert lock != str(old)
    out, log = _logs()
    assert n['_post_update_lock_acquire'](lock, '10.4.15-alpha', log, my_pid=7) is True
    assert out == [] and (state / 'post-update.lock').read_text() == '7 10.4.15-alpha\n'


def test_a_lock_that_cannot_be_created_still_skips_this_boot(tmp_path):
    n = _ns()
    out, log = _logs()
    assert n['_post_update_lock_acquire'](str(tmp_path / 'no-dir' / 'post-update.lock'), '1', log) is False
    assert out and 'lock unavailable' in out[0]


# --- the Update Now check reads the same file --------------------------------------------------

def test_update_now_check_reads_the_new_lock(tmp_path, monkeypatch):
    n = _ns()
    lock = tmp_path / 'post-update.lock'
    lock.write_text(f'{os.getpid()} 10.4.15-alpha\n')
    n['_post_update_lock_path'] = lambda *a, **k: str(lock)
    assert isinstance(n['_post_update_in_progress'](), int)
    lock.write_text('999999 10.4.15-alpha\n')
    assert n['_post_update_in_progress'](pid_alive=lambda p: False) is None


# --- source checks: the dead fallback and the old path are gone --------------------------------

def _auto_deploy_src():
    i = APP.index('def _post_update_auto_deploy')
    j = APP.index('\ndef ', i + 10)
    return APP[i:j]


def test_auto_deploy_uses_the_helpers_and_not_the_old_tmp_path():
    src = _auto_deploy_src()
    assert OLD_LOCK not in src
    assert '_post_update_lock_path()' in src and '_post_update_lock_acquire(' in src


def test_no_code_asks_the_broker_to_remove_a_tmp_post_update_lock():
    """The broker refuses /tmp paths (DENIED: path not in allow-list), so that fallback was dead code."""
    assert "'rm', '-f', lock_path" not in APP
    assert 'takwerx-post-update' not in BROKER
    assert OLD_LOCK not in APP.replace("'/tmp/takwerx-post-update-%d.lock'", '')


def test_the_broker_still_refuses_tmp_so_the_lock_must_not_live_there():
    """If someone widens the broker to /tmp, this reminds them why the lock moved (ops #1878)."""
    assert "'/tmp/'" not in BROKER.split('PATH_ALLOW = (', 1)[1].split('ROOT_MODULE_DIRS', 1)[0]
