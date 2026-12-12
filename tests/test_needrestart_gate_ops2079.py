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
"""Ubuntu's daily update must not restart the console in the middle of a deploy (ops #2079).

Found by the relay test (Thu Dec 10, 2026): on a fresh Ubuntu 24.04 box apt-daily-upgrade ran
while modules deployed, and needrestart ran `systemctl restart takwerx-broker.service
takwerx-console.service`. The console runs deploys in its own process, so each restart killed
them (three restarts in four minutes; "deploy stopped without finishing").

The fix is a script at /etc/needrestart/restart.d/<unit>. needrestart runs it INSTEAD of
`systemctl restart <unit>` (needrestart source, sub restart_cmd). The REAL script is cut out of
app.py and run under bash with systemctl / ps / curl / logger / systemd-run stubbed on PATH, so
what is checked is what a box runs.
"""

import ast
import os
import pathlib
import stat
import subprocess
import time

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
BROKER = (ROOT / 'broker' / 'takwerx_broker.py').read_text(encoding='utf-8')

UNITS = ('takwerx-console.service', 'takwerx-broker.service')


def _const(name):
    tree = ast.parse(APP)
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                getattr(t, 'id', None) == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f'{name} not found in app.py')


def _func_source(name):
    tree = ast.parse(APP)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found in app.py')


SCRIPT = _const('_NEEDRESTART_GATE_SCRIPT')

SAFE_TRUE = '{"reason":null,"safe":true}'
SAFE_FALSE = '{"reason":"takserver deploy running","safe":false}'


@pytest.fixture
def box(tmp_path):
    """A fake box. run(unit, safe, ...) runs the script as needrestart would, with no arguments."""
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    rd = tmp_path / 'restart.d'
    rd.mkdir()
    calls = tmp_path / 'calls'
    for unit in UNITS:
        (rd / unit).write_text(SCRIPT)
        (rd / unit).chmod(0o755)

    def stub(name, body):
        p = bindir / name
        p.write_text('#!/bin/bash\n' + body)
        p.chmod(p.stat().st_mode | stat.S_IXUSR)

    stub('systemctl',
         'echo "systemctl $*" >> "$CALLS"\n'
         'if [ "$1" = show ]; then echo "$FAKE_MAIN_PID"; fi\n'
         'exit 0\n')
    stub('ps', '[ -n "$FAKE_UPTIME" ] && printf "  %s\\n" "$FAKE_UPTIME"\nexit 0\n')
    stub('curl', 'echo "curl $*" >> "$CALLS"\nprintf "%s" "$FAKE_SAFE"\nexit 0\n')
    stub('logger', 'exit 0\n')
    stub('systemd-run', 'echo "systemd-run $*" >> "$CALLS"\nexit "${FAKE_SDRUN_RC:-0}"\n')

    def run(unit='takwerx-console.service', safe=SAFE_TRUE, uptime=86400, args=(),
            sdrun_rc=0):
        if calls.exists():
            calls.unlink()
        env = dict(os.environ,
                   PATH=f'{bindir}:{os.environ["PATH"]}',
                   CALLS=str(calls),
                   FAKE_MAIN_PID='4242',
                   FAKE_UPTIME=str(uptime),
                   FAKE_SAFE=safe,
                   FAKE_SDRUN_RC=str(sdrun_rc))
        r = subprocess.run(['bash', str(rd / unit), *map(str, args)], env=env,
                           capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr
        log = calls.read_text() if calls.exists() else ''
        return r.stdout, log

    return run


def _restarted(log, unit='takwerx-console.service'):
    return f'systemctl restart {unit}' in log


# --- the bug: a restart while a deploy runs -------------------------------------------------

@pytest.mark.parametrize('unit', UNITS)
def test_restart_is_held_back_while_a_deploy_runs(box, unit):
    out, log = box(unit=unit, safe=SAFE_FALSE)
    assert not _restarted(log, unit), 'the update killed a running deploy'
    assert 'held back' in out and 'takserver deploy running' in out


def test_held_back_restart_is_retried_later(box):
    out, log = box(safe=SAFE_FALSE)
    assert 'systemd-run' in log
    assert '--on-active=600' in log
    assert '/etc/needrestart/restart.d/takwerx-console.service retry 1 ' in log


def test_the_gate_asks_the_console_the_nightly_timer_asks(box):
    out, log = box(safe=SAFE_TRUE)
    assert '/api/console/restart-safe' in log


# --- the box is idle: the patched libraries still reach the console and broker --------------

@pytest.mark.parametrize('unit', UNITS)
def test_idle_box_is_restarted(box, unit):
    out, log = box(unit=unit, safe=SAFE_TRUE)
    assert _restarted(log, unit)
    assert 'systemd-run' not in log


def test_wedged_console_is_restarted(box):
    # An old console that does not answer is wedged: a restart is what it needs.
    out, log = box(safe='', uptime=86400)
    assert _restarted(log)


def test_console_still_starting_up_is_not_restarted(box):
    # ops #171: a console 20 s into boot does not answer yet; it is not wedged.
    out, log = box(safe='', uptime=20)
    assert not _restarted(log)
    assert 'still starting up' in out
    assert 'systemd-run' in log


# --- retries --------------------------------------------------------------------------------

def test_retry_restarts_once_the_box_is_idle(box):
    long_ago = int(time.time()) - 3600
    out, log = box(safe=SAFE_TRUE, uptime=7200, args=('retry', 3, long_ago))
    assert _restarted(log)


def test_retry_keeps_holding_while_still_busy_and_counts_up(box):
    long_ago = int(time.time()) - 3600
    out, log = box(safe=SAFE_FALSE, uptime=7200, args=('retry', 3, long_ago))
    assert not _restarted(log)
    assert f'retry 4 {long_ago}' in log          # the first deferral time is kept


def test_retry_does_nothing_when_the_unit_was_restarted_meanwhile(box):
    # Update Now or the nightly restart already loaded the new libraries.
    long_ago = int(time.time()) - 3600
    out, log = box(safe=SAFE_TRUE, uptime=60, args=('retry', 3, long_ago))
    assert not _restarted(log)
    assert 'nothing more to do' in out


def test_retry_gives_up_after_twelve_hours(box):
    long_ago = int(time.time()) - 13 * 3600
    out, log = box(safe=SAFE_FALSE, uptime=86400 * 2, args=('retry', 72, long_ago))
    assert not _restarted(log)
    assert 'systemd-run' not in log
    assert 'gave up' in out


def test_a_second_hold_while_a_retry_waits_is_harmless(box):
    out, log = box(safe=SAFE_FALSE, sdrun_rc=1)   # systemd-run: unit already exists
    assert not _restarted(log)
    assert 'already waiting' in out


def test_script_refuses_other_unit_names(tmp_path):
    p = tmp_path / 'sshd.service'
    p.write_text(SCRIPT)
    r = subprocess.run(['bash', str(p)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 1


# --- the console puts the scripts in place --------------------------------------------------

class Disk:
    def __init__(self, tmp_path, exists=True):
        self.dir = tmp_path / 'restart.d'
        if exists:
            self.dir.mkdir()
        self.writes = []

    def ensure(self):
        disk = self

        def _write_priv(path, content, perm=None, **kw):
            disk.writes.append((path, perm))
            pathlib.Path(path).write_text(content)
            os.chmod(path, perm if perm is not None else 0o644)

        def _read_priv(path):
            return pathlib.Path(path).read_text()

        ns = {'os': os, 'pathlib': pathlib, '_write_priv': _write_priv, '_read_priv': _read_priv,
              '_NEEDRESTART_RESTART_D': str(self.dir),
              '_NEEDRESTART_GATED_UNITS': UNITS,
              '_NEEDRESTART_GATE_SCRIPT': SCRIPT}
        exec(compile(_func_source('_ensure_needrestart_gate'), 'app.py', 'exec'), ns)
        return ns['_ensure_needrestart_gate']()


def test_console_start_installs_both_scripts_executable(tmp_path):
    d = Disk(tmp_path)
    msg = d.ensure()
    assert 'installed' in msg
    for unit in UNITS:
        f = d.dir / unit
        assert f.read_text() == SCRIPT
        assert os.access(f, os.X_OK), 'needrestart ignores a restart.d file that is not executable'


def test_second_console_start_changes_nothing(tmp_path):
    d = Disk(tmp_path)
    d.ensure()
    d.writes.clear()
    assert d.ensure() == ''
    assert d.writes == []


def test_an_older_or_hand_edited_script_is_replaced(tmp_path):
    d = Disk(tmp_path)
    d.ensure()
    (d.dir / UNITS[0]).write_text('#!/bin/sh\nsystemctl restart "$0"\n')
    d.writes.clear()
    d.ensure()
    assert [w[0] for w in d.writes] == [str(d.dir / UNITS[0])]
    assert (d.dir / UNITS[0]).read_text() == SCRIPT


def test_a_script_that_lost_its_execute_bit_is_repaired(tmp_path):
    d = Disk(tmp_path)
    d.ensure()
    os.chmod(d.dir / UNITS[1], 0o644)
    d.ensure()
    assert os.access(d.dir / UNITS[1], os.X_OK)


def test_box_without_needrestart_is_left_alone(tmp_path):
    d = Disk(tmp_path, exists=False)      # Rocky/RHEL, or a minimal Ubuntu image
    assert d.ensure() == ''
    assert d.writes == []
    assert not d.dir.exists()


def test_other_needrestart_scripts_are_not_touched(tmp_path):
    d = Disk(tmp_path)
    (d.dir / 'dbus.service').write_text('# distro file\n')
    d.ensure()
    assert (d.dir / 'dbus.service').read_text() == '# distro file\n'


# --- wiring ---------------------------------------------------------------------------------

def test_every_console_start_runs_the_ensure():
    boot = APP.index('_ensure_console_restart_timer(s)')
    assert '_ensure_needrestart_gate()' in APP[boot:boot + 2500]


def test_the_non_root_console_may_write_them_through_the_broker():
    for unit in UNITS:
        path = f"/etc/needrestart/restart.d/{unit}"
        # allowed as an exact path, classed as a root-run asset, and listed with the others
        assert BROKER.count(f"'{path}'") >= 3, path


def test_the_job_scripts_override_still_excludes_our_own_job_units():
    # The GH #880 conf.d override is unchanged: job units are never restarted, the console and
    # broker are gated by restart.d instead (a restart that is only held back, never skipped).
    assert 'infratak-(kernel-patch|os-upgrade|updates|pg-update)' in APP
    assert 'takwerx-console' not in APP.split('_TAK_HOLDS_SH = (')[1].split('\n\n')[0]
