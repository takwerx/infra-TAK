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
"""TAK Server same-major update on a box where takserver is apt-held (GH #880).

Field, 10.4.11-alpha, Ubuntu 24.04, non-root console: takserver was `hi` (hold,
installed) and the update 5.8-RELEASE92 -> RELEASE105 stopped three times with
"E: Held packages were changed and -y was used without --allow-change-held-packages"
(exit 100). GH #761 gave the flag only to the 5.7 -> 5.8 migration;
_tak_upgrade_apt_install (single server and two-server core) never had it.
The function is cut out of app.py and run with apt and dpkg faked.
"""

import importlib.util
import os
import pathlib
import re
import shlex
import subprocess as _real_subprocess
import threading
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _cut(name):
    m = re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M)
    return m.group(0) if m else ''


def _run(held, pkg_file='takserver_5.8-RELEASE105_all.deb', rc=0, timeout=False,
         set_ok=True):
    """Run _tak_upgrade_apt_install against a fake apt/dpkg. Returns (rc, cmd, calls, log)."""
    state = {'sel': 'hold' if held else 'install'}
    calls, seen, log = [], {}, []

    def fake_run(argv, *a, **k):
        calls.append((list(argv), k.get('input')))
        out = ''
        if argv[:2] == ['dpkg-query', '-W']:
            out = state['sel'] + ' ok installed'
        if argv == ['dpkg', '--set-selections'] and set_ok:
            pkg, sel = (k.get('input') or '').split()
            state['sel'] = sel
        return _real_subprocess.CompletedProcess(argv, 0, out, '')

    class _P:
        def __init__(self, cmd, **kw):
            seen['cmd'] = cmd
            # apt clears the hold as it upgrades (measured on test12, 2026-10-11) when the
            # flag is there; without it apt refuses with exit 100 and changes nothing.
            words = cmd.split()
            if state['sel'] == 'hold' and '--allow-change-held-packages' not in words:
                self.returncode = 100
            else:
                state['sel'] = 'install'
                self.returncode = rc
            self.stdout = types.SimpleNamespace(readline=lambda: '')

        def wait(self, timeout=None):
            if seen.get('timeout'):
                raise TimeoutError('apt timed out')
            return self.returncode

        def kill(self):
            pass

    seen['timeout'] = timeout
    n = {
        'os': os, 're': re, 'shlex': shlex, 'threading': threading,
        'subprocess': types.SimpleNamespace(run=fake_run, Popen=_P, PIPE=-1, STDOUT=-2,
                                            TimeoutExpired=TimeoutError),
        '_pgdg_gis_pin_ensure': lambda log_fn=None: True,
        '_sudo_wrap': lambda argv: argv,
    }
    exec(re.search(r'^_DEB_PKG_NAME_RE = .*$', APP, re.M).group(0)
         if re.search(r'^_DEB_PKG_NAME_RE = .*$', APP, re.M) else '', n)
    for fn in ('_tak_deb_package_name', '_dpkg_pkg_is_held', '_dpkg_pkg_unhold',
               '_tak_upgrade_apt_install'):
        src = _cut(fn)
        if src:
            exec(compile(src, 'app.py:' + fn, 'exec'), n)
    try:
        out = n['_tak_upgrade_apt_install']('/tmp', pkg_file, log)
    except TimeoutError:
        out = 'timeout'
    return out, seen.get('cmd', ''), calls, log, state


def _broker():
    spec = importlib.util.spec_from_file_location(
        'takwerx_broker_gh880', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_held_takserver_update_installs():
    # Red on the base branch: apt exit 100, as in the field report.
    rc, cmd, _, _, _ = _run(held=True)
    assert '--allow-change-held-packages' in cmd.split()
    assert rc == 0


def test_hold_that_was_there_is_cleared():
    # ops #1877: TAK comes from a file, so nothing needs the hold; it used to be put back, which kept
    # a hold an older release's patch job had left behind on the box for good.
    _, _, calls, log, state = _run(held=True)
    assert (['dpkg', '--set-selections'], 'takserver install\n') in calls
    assert not any(inp == 'takserver hold\n' for _, inp in calls)
    assert state['sel'] == 'install'
    assert any('apt hold on takserver is cleared' in l for l in log)


def test_no_hold_is_added_on_a_box_without_one():
    rc, cmd, calls, _, state = _run(held=False)
    assert rc == 0 and '--allow-change-held-packages' in cmd.split()
    assert not any(c == ['dpkg', '--set-selections'] for c, _ in calls)
    assert state['sel'] == 'install'


def test_hold_stays_when_apt_fails_or_times_out():
    """A refused or failed update changed nothing: the hold is not touched (security review, ops #1877)."""
    for kw in ({'rc': 1}, {'timeout': True}):
        _, _, calls, log, _ = _run(held=True, **kw)
        assert not any(c == ['dpkg', '--set-selections'] for c, _ in calls)
        assert not any('apt hold on takserver is cleared' in l for l in log)


def test_two_server_core_package_hold_is_its_own_name():
    _, _, calls, _, state = _run(held=True, pkg_file='takserver-core_5.8-RELEASE105_all.deb')
    assert (['dpkg', '--set-selections'], 'takserver-core install\n') in calls
    assert state['sel'] == 'install'


def test_a_failed_hold_clear_is_logged_not_raised():
    """dpkg refuses the selection change: the log says so and gives the one command that clears it."""
    log = []
    held = {'on': True}

    def fake_run(argv, *a, **k):
        if argv[:2] == ['dpkg-query', '-W']:
            return _real_subprocess.CompletedProcess(argv, 0, 'hold ok installed' if held['on'] else 'install ok installed', '')
        return _real_subprocess.CompletedProcess(argv, 1, '', 'dpkg: busy')

    n = {'subprocess': types.SimpleNamespace(run=fake_run), '_sudo_wrap': lambda argv: argv}
    for fn in ('_dpkg_pkg_is_held', '_dpkg_pkg_unhold'):
        exec(compile(_cut(fn), 'app.py:' + fn, 'exec'), n)
    assert n['_dpkg_pkg_unhold']('takserver', log) is False
    assert any('Could not clear the apt hold on takserver' in l and 'sudo apt-mark unhold takserver' in l for l in log)


@pytest.mark.parametrize('name,want', [
    ('takserver_5.8-RELEASE105_all.deb', 'takserver'),
    ('takserver_5.8-RELEASE105_all_1.deb', 'takserver'),
    ('takserver-core_5.8-RELEASE105_all.deb', 'takserver-core'),
    ('/opt/uploads/takserver-database_5.8-RELEASE105_all.deb', 'takserver-database'),
    ('TAK Server.deb', ''),
    ('_x.deb', ''),
    ('takserver;rm -rf_1.deb', ''),
])
def test_package_name_from_file_name(name, want):
    n = {'re': re}
    exec(re.search(r'^_DEB_PKG_NAME_RE = .*$', APP, re.M).group(0), n)
    exec(compile(_cut('_tak_deb_package_name'), 'app.py', 'exec'), n)
    assert n['_tak_deb_package_name'](name) == want


def test_broker_allows_the_exact_install_and_hold_commands():
    # A non-root console sends both through the broker; a refusal there is the GH #761 trap.
    B = _broker()
    _, cmd, _, _, _ = _run(held=True)
    words = shlex.split(cmd)
    words = words[words.index('apt-get'):]
    assert words[-1] == '2>&1'
    B.check_exec(words[:-1])
    B.check_exec(['dpkg', '--set-selections'])
