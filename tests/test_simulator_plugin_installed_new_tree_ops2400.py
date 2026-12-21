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
"""The Simulator page sees the CloudTAK panel on CloudTAK 13.102.0 and later (ops #2400).

Found in the 10.5.0 T&E (ops #2277): "Install CloudTAK plugin" worked and the log said
"Plugin installed successfully", then the page showed Install again and never "Open in
CloudTAK". `modules/simulator.py` looked in ~/CloudTAK/api/web/plugins/taksim. CloudTAK 13.102.0
moved the web app to app/, and the installer (`_cloudtak_plugins_dir`) writes to
app/plugins/taksim.

Proof test: test_new_tree_plugin_is_seen fails on the base (the page looks in api/web) and
passes with the fix. app.py cannot be imported in a test, so the two path functions are cut out
of it, the same way the other CloudTAK tests do.
"""

import ast
import os
import pathlib
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

import modules.simulator as simmod  # noqa: E402

APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _installer_funcs():
    """The installer's own `_cloudtak_web_dir` and `_cloudtak_plugins_dir`, cut out of app.py."""
    want = {'_cloudtak_web_dir', '_cloudtak_plugins_dir'}
    src = [ast.get_source_segment(APP, n) for n in TREE.body
           if isinstance(n, ast.FunctionDef) and n.name in want]
    assert len(src) == 2, 'installer path functions not found in app.py'
    ns = {'os': os}
    exec('\n\n'.join(src), ns)
    return ns


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    (tmp_path / 'CloudTAK').mkdir()
    return tmp_path / 'CloudTAK'


def _ctx(with_seam=True):
    ctx = {'detect_modules': lambda: {'cloudtak': {'installed': True}}}
    if with_seam:
        ctx['_cloudtak_plugins_dir'] = _installer_funcs()['_cloudtak_plugins_dir']
    return ctx


def _state(ctx):
    return simmod._cloudtak_state(ctx, {'fqdn': 'example.test'})


def _new_tree(ct, plugin=False):
    (ct / 'app' / 'src').mkdir(parents=True)
    if plugin:
        (ct / 'app' / 'plugins' / 'taksim').mkdir(parents=True)


def _old_tree(ct, plugin=False):
    (ct / 'api' / 'web' / 'src').mkdir(parents=True)
    if plugin:
        (ct / 'api' / 'web' / 'plugins' / 'taksim').mkdir(parents=True)


def test_new_tree_plugin_is_seen(home):
    """CloudTAK >= 13.102.0: the installer wrote app/plugins/taksim, so the page says installed."""
    _new_tree(home, plugin=True)
    assert _state(_ctx())['plugin_installed'] is True


def test_new_tree_plugin_is_seen_without_the_seam(home):
    _new_tree(home, plugin=True)
    assert _state(_ctx(with_seam=False))['plugin_installed'] is True


def test_old_tree_plugin_is_still_seen(home):
    """CloudTAK before 13.102.0: unchanged, api/web/plugins/taksim."""
    _old_tree(home, plugin=True)
    assert _state(_ctx())['plugin_installed'] is True
    assert _state(_ctx(with_seam=False))['plugin_installed'] is True


@pytest.mark.parametrize('builder', [_new_tree, _old_tree])
def test_no_plugin_means_install_is_offered(home, builder):
    builder(home)
    assert _state(_ctx())['plugin_installed'] is False
    assert _state(_ctx(with_seam=False))['plugin_installed'] is False


def test_no_cloudtak_folder_is_not_installed(home):
    (home).rmdir()
    assert _state(_ctx())['plugin_installed'] is False
    assert _state(_ctx(with_seam=False))['plugin_installed'] is False


def test_a_stale_copy_in_the_old_folder_does_not_count_on_the_new_tree(home):
    """The page reads the folder Vite reads. A leftover api/web copy is never bundled."""
    _new_tree(home)
    (home / 'api' / 'web' / 'plugins' / 'taksim').mkdir(parents=True)
    assert _state(_ctx())['plugin_installed'] is False
    assert _state(_ctx(with_seam=False))['plugin_installed'] is False


def test_a_file_named_taksim_is_not_a_plugin(home):
    _new_tree(home)
    (home / 'app' / 'plugins').mkdir()
    (home / 'app' / 'plugins' / 'taksim').write_text('x')
    assert _state(_ctx())['plugin_installed'] is False


def test_a_failing_seam_means_not_installed_not_a_crash(home):
    def boom(_):
        raise RuntimeError('x')
    ctx = _ctx()
    ctx['_cloudtak_plugins_dir'] = boom
    assert _state(ctx)['plugin_installed'] is False


def test_the_console_hands_the_installers_function_to_modules():
    """The seam is the installer's own function, not a second copy of the rule."""
    ctx_assign = [n for n in TREE.body if isinstance(n, ast.Assign)
                  and any(getattr(t, 'id', '') == '_MODULE_CTX' for t in n.targets)]
    assert ctx_assign, '_MODULE_CTX not found in app.py'
    d = ctx_assign[0].value
    pairs = {k.value: v.id for k, v in zip(d.keys, d.values)
             if isinstance(k, ast.Constant) and isinstance(v, ast.Name)}
    assert pairs.get('_cloudtak_plugins_dir') == '_cloudtak_plugins_dir'


def test_the_page_no_longer_hardcodes_the_old_folder():
    src = (REPO / 'modules' / 'simulator.py').read_text(encoding='utf-8')
    assert 'SIM_CLOUDTAK_PLUGIN_DIR' not in src
    assert "expanduser('~/CloudTAK/api/web" not in src
