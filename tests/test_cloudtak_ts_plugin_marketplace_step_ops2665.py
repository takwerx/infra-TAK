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
"""A failed Update names the way out for a Marketplace plugin whose build fails tsc (ops #2665).

Field (box test12, 2026-12-24): CloudTAK 14.21.0 with Dispatcher 1.8.6 updated to 14.21.2. CloudTAK
14.21.1 changed `Auth.is_connection`, so `plugin-takcad.ts(273,70): error TS2345` stopped the api
image build. The running CloudTAK stayed up (same container, no restart), the log named
tak-dispatcher, but its way out said "update (or remove) that plugin on the CloudTAK page". That
page lists only our own plugin (TAK Simulator). Dispatcher comes from the TAK Portal Marketplace,
so the operator looked in the wrong place. The lint hint already gave the right step (ops #1532).

app.py cannot be imported in a test, so the functions are cut out of it.
"""

import ast
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_FUNCS = {'_cloudtak_build_failure_hint', '_cloudtak_plugin_owning_route', '_cloudtak_update_failed_note'}
_CONSTS = {'_CT_PLUGIN_STEP_PREFIX', '_CT_REPEATABLE_CAUSES'}

TS_LINE = ("#70 46.57 stateless/routes/plugin-takcad.ts(273,70): error TS2345: "
           "Argument of type '{}' is not assignable to parameter of type 'number'.")
STEP_API = ('target api: failed to solve: process "/bin/sh -c npm run lint     && npm run build" '
            'did not complete successfully: exit code: 2')
OWN = [{'key': 'taksim', 'name': 'TAK Simulator', 'install_dir': 'taksim'}]


def _ns(plugins):
    tree = ast.parse(APP)
    parts = []
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and n.name in _FUNCS:
            parts.append(ast.get_source_segment(APP, n))
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in _CONSTS for t in n.targets):
            parts.append(ast.get_source_segment(APP, n))
    assert len(parts) == len(_FUNCS) + len(_CONSTS), 'a function or constant under test was renamed or removed'
    ns = {'re': re, 'os': __import__('os'), 'CLOUDTAK_PLUGINS': plugins}
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    return ns


def _ct(tmp_path, owners):
    """A CloudTAK folder whose .plugin-src has one staging dir per owner: {dir: route file}."""
    for d, route in owners.items():
        p = tmp_path / '.plugin-src' / d / 'server'
        p.mkdir(parents=True)
        (p / route).write_text('// plugin route\n')
    return str(tmp_path)


def _run(tmp_path, owners, lines=(TS_LINE, STEP_API), plugins=OWN):
    ns = _ns(plugins)
    hints = ns['_cloudtak_build_failure_hint'](list(lines), _ct(tmp_path, owners))
    log = []
    ns['_cloudtak_update_failed_note'](log.append, hints)
    return '\n'.join(hints), '\n'.join(log)


def test_a_marketplace_plugin_gets_the_tak_portal_step(tmp_path):
    hint, _ = _run(tmp_path, {'tak-dispatcher': 'plugin-takcad.ts'})
    assert 'Plugin(s) to fix: tak-dispatcher' in hint
    assert ('To update: open TAK Portal → CloudTAK Marketplace, uninstall tak-dispatcher, '
            'then press Update again.') in hint
    assert 'on the CloudTAK page' not in hint
    assert 'Install it again when its author supports this CloudTAK version.' in hint
    assert 'Your running CloudTAK was NOT touched' in hint


def test_the_footer_ends_on_the_step_not_on_fix_the_cause(tmp_path):
    _, footer = _run(tmp_path, {'tak-dispatcher': 'plugin-takcad.ts'})
    assert 'Do the step above, then press Update again.' in footer
    assert 'still running on the previous build' in footer
    assert 'just run Update again' not in footer


def test_our_own_plugin_keeps_the_cloudtak_page_line(tmp_path):
    hint, footer = _run(tmp_path, {'taksim': 'plugin-taksim.ts'},
                        lines=("#70 4.5 stateless/routes/plugin-taksim.ts(9,1): error TS18047: x is null", STEP_API))
    assert 'Plugin(s) to fix: TAK Simulator' in hint
    assert 'Fix: update (or remove) that plugin on the CloudTAK page, then retry.' in hint
    assert 'TAK Portal' not in hint
    assert 'same way' in footer


def test_one_of_each_names_both_places(tmp_path):
    hint, _ = _run(tmp_path, {'tak-dispatcher': 'plugin-takcad.ts', 'taksim': 'plugin-taksim.ts'},
                   lines=(TS_LINE, "#70 4.5 stateless/routes/plugin-taksim.ts(9,1): error TS18047: x is null"))
    assert 'uninstall tak-dispatcher, then press Update again' in hint
    assert 'TAK Simulator: update or remove it on the CloudTAK page.' in hint


def test_an_owner_that_cannot_be_found_keeps_the_old_line(tmp_path):
    hint, footer = _run(tmp_path, {})
    assert 'Plugin(s) to fix' not in hint
    assert 'Fix: update (or remove) that plugin on the CloudTAK page, then retry.' in hint
    assert 'same way' in footer


def test_the_hint_still_never_raises():
    assert _ns(OWN)['_cloudtak_build_failure_hint']([None]) == []
