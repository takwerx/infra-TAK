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
"""A normal TAK Server update (5.8-R92 -> R105) on a box where takserver is apt-held.

Field, Dec 1: the update stopped with "E: Held packages were changed and -y was used
without --allow-change-held-packages" (exit 100). The 5.8 migration got the flag in #117;
the normal update path (_tak_upgrade_apt_install) never did. It now passes the flag and
puts back a hold that was there before. The functions are cut out of app.py and run with
the package manager faked.
"""

import ast
import os
import pathlib
import re
import shlex
import subprocess as _real_subprocess
import threading

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _segment(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found at module level in app.py')


class _Proc:
    def __init__(self, rc):
        self.returncode = rc
        self.stdout = iter_lines(['Setting up takserver ...\n'])

    def wait(self, timeout=None):
        return self.returncode


class iter_lines:
    def __init__(self, lines):
        self._l = list(lines)

    def readline(self):
        return self._l.pop(0) if self._l else ''


def _load(held, deb_pkg='takserver', apt_rc=0):
    calls = {'popen': [], 'set_selections': []}

    class _R:
        def __init__(self, rc=0, out=''):
            self.returncode, self.stdout, self.stderr = rc, out, ''

    def run(cmd, input=None, **kw):
        if cmd[:2] == ['dpkg-deb', '-f']:
            return _R(0, deb_pkg + '\n')
        if cmd[:2] == ['dpkg-query', '-W']:
            p = cmd[-1]
            return _R(0, ('hold ok installed' if p in held else 'install ok installed'))
        if cmd[-2:] == ['dpkg', '--set-selections'] or cmd == ['dpkg', '--set-selections']:
            calls['set_selections'].append(input)
            return _R(0)
        return _R(0)

    class _SP:
        PIPE = _real_subprocess.PIPE
        STDOUT = _real_subprocess.STDOUT
        TimeoutExpired = _real_subprocess.TimeoutExpired

        @staticmethod
        def Popen(cmd, **kw):
            calls['popen'].append(cmd)
            return _Proc(apt_rc)

    _SP.run = staticmethod(run)

    ns = {'subprocess': _SP, 'os': os, 're': re, 'shlex': shlex, 'threading': threading,
          '_sudo_wrap': lambda c: c, '_pgdg_gis_pin_ensure': lambda log: None}
    for n in ('_tak_deb_package_names', '_tak_dpkg_is_held',
              '_tak_upgrade_apt_install_run', '_tak_upgrade_apt_install'):
        exec(_segment(n), ns)
    return ns, calls


def test_flag_is_always_passed():
    ns, calls = _load(held=set())
    log = []
    assert ns['_tak_upgrade_apt_install']('/tmp/x', 'takserver_5.8-RELEASE105_all.deb', log) == 0
    assert '--allow-change-held-packages' in calls['popen'][0]
    assert '--allow-downgrades' in calls['popen'][0]
    assert calls['set_selections'] == []          # nothing held, nothing put back


def test_held_takserver_is_put_back():
    ns, calls = _load(held={'takserver'})
    log = []
    assert ns['_tak_upgrade_apt_install']('/tmp/x', 'takserver_5.8-RELEASE105_all.deb', log) == 0
    assert calls['set_selections'] == ['takserver hold\n']
    assert any('on hold' in line for line in log)


def test_hold_put_back_when_apt_fails():
    ns, calls = _load(held={'takserver'}, apt_rc=100)
    assert ns['_tak_upgrade_apt_install']('/tmp/x', 'takserver_5.8-RELEASE105_all.deb', []) == 100
    assert calls['set_selections'] == ['takserver hold\n']


def test_split_core_package_hold_put_back():
    ns, calls = _load(held={'takserver-core'}, deb_pkg='takserver-core')
    ns['_tak_upgrade_apt_install']('/tmp/x', 'takserver-core_5.8-RELEASE105_all.deb', [])
    assert calls['set_selections'] == ['takserver-core hold\n']


def test_bad_package_name_from_deb_is_ignored():
    ns, _ = _load(held=set(), deb_pkg='evil; rm -rf /')
    assert ns['_tak_deb_package_names']('/tmp/x', 'a.deb') == ['takserver']


def test_broker_allows_the_flag():
    broker = (ROOT / 'broker' / 'takwerx_broker.py').read_text(encoding='utf-8')
    assert "'--allow-change-held-packages'" in broker
