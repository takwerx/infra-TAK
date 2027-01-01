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
"""fail2ban Install after a hand removal brings the package back (ops #1718).

The console remembers `settings.fail2ban_setup.last_outcome == 'applied'`. Only its own
Uninstall clears that. After `apt-get purge fail2ban` the Install route found the marker,
logged "idempotent-noop (already applied)", skipped the package step and ended `ok: false`
with no reason. The shipped function now trusts the marker only while the package is there.
"""

import ast
import pathlib
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _func(name):
    for n in ast.walk(TREE):
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


class Box:
    def __init__(self, package_present, marker):
        self.package = package_present
        self.settings = {
            'pkg_mgr': 'apt',
            'authentik_trusted_proxy_cidrs_fix': {'last_outcome': 'applied'},
        }
        if marker:
            self.settings['fail2ban_setup'] = {
                'last_outcome': 'applied', 'guarddog_hook': 'applied_v4',
                'takserver_filter': 'applied'}
        self.pkg_calls = 0


def _run(box):
    log = []

    def pkg_install(name, log_fn=None, epel=False):
        box.pkg_calls += 1
        box.package = True
        return True, ''

    class _Path:
        @staticmethod
        def exists(p):
            return True   # ~/authentik/.env is there

        @staticmethod
        def expanduser(p):
            return p

    ns = {
        'os': types.SimpleNamespace(path=_Path()),
        'load_settings': lambda: box.settings,
        'save_settings': lambda s: box.settings.update(s) if s is not box.settings else None,
        '_f2b_installed': lambda: box.package,
        '_pkg_ensure_epel': lambda log_fn=None: True,
        '_pkg_install': pkg_install,
    }
    exec(_func('_fail2ban_install_and_configure'), ns)
    try:
        ns['_fail2ban_install_and_configure'](log.append)
    except Exception:
        pass   # the steps after the package (jails, services) are not faked
    return log


def test_stale_marker_after_hand_removal_still_runs_the_package_step():
    """The reported case. Red on base: the marker made Install skip the package."""
    box = Box(package_present=False, marker=True)
    log = _run(box)
    assert box.pkg_calls == 1, log
    assert box.package, log
    assert not any('idempotent-noop' in l for l in log), log
    assert any('removed by hand' in l for l in log), log


def test_stale_marker_is_dropped_so_hook_and_filter_files_are_rewritten():
    box = Box(package_present=False, marker=True)
    _run(box)
    # the old hook/filter markers must be gone, or those files stay missing after the purge
    assert 'guarddog_hook' not in box.settings.get('fail2ban_setup', {}), box.settings
    assert 'takserver_filter' not in box.settings.get('fail2ban_setup', {}), box.settings


def test_installed_box_with_marker_is_still_a_noop():
    box = Box(package_present=True, marker=True)
    log = _run(box)
    assert box.pkg_calls == 0, log
    assert any('idempotent-noop' in l for l in log), log
    assert box.settings['fail2ban_setup']['guarddog_hook'] == 'applied_v4'


def test_box_that_never_had_fail2ban_installs_as_before():
    box = Box(package_present=False, marker=False)
    log = _run(box)
    assert box.pkg_calls == 1, log
    assert not any('removed by hand' in l for l in log), log


def test_failed_install_route_says_why_in_plain_words():
    """A failed Install must not end with no reason (ops #1718)."""
    route = _func('fail2ban_install_api')
    i = route.index('if not ok1 and not _f2b_is_available():')
    assert 'Install failed' in route[i:i + 400], route[i:i + 400]
