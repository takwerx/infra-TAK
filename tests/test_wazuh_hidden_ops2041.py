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
"""ops #2041: Wazuh (agent and server) is hidden in a release until the whole module is done.

AJ, Thu Dec 10, 2026: "we are not releasing wazuh until it complete". With no marker file in
the config folder, load_all() imports the two Wazuh files but registers neither, so every place
that keys off the registry (page route, /api/wazuh routes, nav entry, Console card, deploy
button, Guard Dog update row, uninstall step, start-up lock-down) finds nothing.
Each test fails on the base branch, where load_all registers both.
"""

import pathlib
import pkgutil

import pytest

import modules as reg

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


@pytest.fixture
def only_wazuh(monkeypatch):
    """load_all() over just the two Wazuh files, on a clean registry."""
    monkeypatch.setattr(reg, 'MODULES', {})
    monkeypatch.setattr(reg, '_JOBS', {})
    monkeypatch.setattr(reg, '_LOCKS', {})
    monkeypatch.setattr(reg, '_CTX', None)
    monkeypatch.setattr(pkgutil, 'iter_modules',
                        lambda path=None, prefix='': iter([(None, 'wazuh', False),
                                                           (None, 'wazuh_server', False)]))
    return reg


def test_no_marker_means_neither_wazuh_module_is_registered(only_wazuh, tmp_path):
    loaded = only_wazuh.load_all({'CONFIG_DIR': str(tmp_path)})
    assert loaded == []
    assert 'wazuh' not in only_wazuh.MODULES
    assert 'wazuh_server' not in only_wazuh.MODULES


def test_no_config_folder_in_ctx_is_also_hidden(only_wazuh):
    assert only_wazuh.load_all({}) == []
    assert only_wazuh.MODULES == {}


def test_the_marker_file_brings_both_back_for_a_dev_box(only_wazuh, tmp_path):
    (tmp_path / reg.PREVIEW_MARKER).write_text('')
    loaded = only_wazuh.load_all({'CONFIG_DIR': str(tmp_path)})
    assert sorted(loaded) == ['wazuh', 'wazuh_server']
    assert set(only_wazuh.MODULES) == {'wazuh', 'wazuh_server'}


def test_a_marker_that_is_a_folder_does_not_count(only_wazuh, tmp_path):
    (tmp_path / reg.PREVIEW_MARKER).mkdir()
    assert only_wazuh.load_all({'CONFIG_DIR': str(tmp_path)}) == []


def test_the_files_stay_imported_so_the_rest_of_app_py_never_hits_an_attribute_error(only_wazuh, tmp_path):
    only_wazuh.load_all({'CONFIG_DIR': str(tmp_path)})
    import modules.wazuh  # noqa: F401
    import modules.wazuh_server  # noqa: F401
    assert hasattr(reg, 'wazuh') and hasattr(reg, 'wazuh_server')


def test_only_wazuh_is_hidden():
    assert tuple(reg.HIDDEN_UNTIL_COMPLETE) == ('wazuh', 'wazuh_server')


def test_every_wazuh_place_in_app_py_keys_off_the_registry():
    """Nothing in app.py shows or runs Wazuh unless the module is registered or reads as installed."""
    assert "if not mod_registry.MODULES.get('wazuh'):\n        abort(404)" in APP
    assert "if not mod_registry.MODULES.get('wazuh_server'):\n        abort(404)" in APP
    assert "_wz_desc = mod_registry.MODULES.get('wazuh')\n    if _wz_desc:" in APP
    assert "_ws_desc = mod_registry.MODULES.get('wazuh_server')\n    if _ws_desc:" in APP
    assert "wzm = modules.get('wazuh', {})\n    if wzm.get('installed'):" in APP
    assert "wsm = modules.get('wazuh_server', {})\n    if wsm.get('installed'):" in APP
    assert "if not modules.get(key, {}).get('installed'):\n            continue" in APP
    assert "if mod_registry.MODULES.get('wazuh'):\n            mod_registry.wazuh.reassert" in APP
