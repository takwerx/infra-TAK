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
"""ops #1523: CloudTAK 14.21.1 refuses to start with a plugin route that has no `security` line.

Up to 14.21.0 a route that said nothing was covered by a default (api.ts: security bearerAuth).
14.21.1 removed that default. Seen on a fresh Ubuntu 22.04 box, 2026-12-24: after the Marketplace
deployed cam-depot, cloudtak-api-1 restarted in a loop with
"GET /cam-depot/states must declare security when securityHandlers are set". The image build and the
lint had passed. Update now stops before it changes anything and names the plugins.
"""

import ast
import os
import pathlib
import re
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

NAMES = ('_CT_STRICT_SECURITY_VERSION', '_CT_PLUGIN_ROUTES_SCAN_SH', '_cloudtak_version_tuple',
         '_cloudtak_plugin_routes_without_security', '_cloudtak_plugin_security_blockers',
         '_cloudtak_plugin_blocker_lines')

OLD_STYLE = """export default async function router(schema: Schema, config: ConfigStateless) {
    await schema.get('/cam-depot/states', {
        name: 'Cam Depot States',
        res: Type.Object({}),
    }, async (req, res) => { res.json({}); });
    await schema.post('/cam-depot/sync', {
        name: 'Cam Depot Sync',
    }, async (req, res) => { res.json({}); });
}
"""
NEW_STYLE = """export default async function router(schema: Schema, config: ConfigStateless) {
    await schema.get('/d4h/people', {
        name: 'D4H People',
        security: Auth.security(),
        res: Type.Object({}),
    }, async (req, res) => { res.json({}); });
    await schema.get('/d4h/public', {
        name: 'D4H Public',
        security: [],
    }, async (req, res) => { res.json({}); });
}
"""


def _load():
    src = ''.join(ast.get_source_segment(APP, n) + '\n\n' for n in TREE.body
                  if (isinstance(n, ast.FunctionDef) and n.name in NAMES)
                  or (isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in NAMES for t in n.targets)))
    ns = {'os': os, 're': re, '_ssh_probe': lambda *a, **k: (False, '')}
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns


def _tree(tmp_path, files):
    base = tmp_path / 'CloudTAK' / 'api' / 'stateless' / 'routes'
    base.mkdir(parents=True)
    (base / 'server.ts').write_text("schema.get('/x', { name: 'x' }, async () => {});\n")  # upstream file: ignored
    for n, txt in files.items():
        (base / n).write_text(txt)
    return str(tmp_path / 'CloudTAK')


def test_proof_old_style_plugin_blocks_14_21_1_and_14_21_2(tmp_path):
    """Red on base: no such guard existed, the Update went on and the api crash-looped."""
    ct = _tree(tmp_path, {'plugin-cam-depot.ts': OLD_STYLE})
    fn = _load()['_cloudtak_plugin_security_blockers']
    assert fn(ct, 'v14.21.1') == ['cam-depot']
    assert fn(ct, 'v14.21.2') == ['cam-depot']


@pytest.mark.parametrize('target', ['v14.5.2', 'v14.10.0', 'v14.20.4', 'v14.21.0', '', 'garbage'])
def test_older_targets_and_unreadable_targets_are_not_blocked(tmp_path, target):
    ct = _tree(tmp_path, {'plugin-cam-depot.ts': OLD_STYLE})
    assert _load()['_cloudtak_plugin_security_blockers'](ct, target) == []


def test_plugin_that_declares_security_is_fine(tmp_path):
    ct = _tree(tmp_path, {'plugin-d4h.ts': NEW_STYLE})
    assert _load()['_cloudtak_plugin_security_blockers'](ct, 'v14.21.2') == []


def test_only_the_bad_plugins_are_named(tmp_path):
    ct = _tree(tmp_path, {'plugin-d4h.ts': NEW_STYLE, 'plugin-dispatcher.ts': OLD_STYLE,
                          'plugin-print.ts': OLD_STYLE, 'notes.txt': 'x'})
    assert _load()['_cloudtak_plugin_security_blockers'](ct, 'v14.21.2') == ['dispatcher', 'print']


def test_a_plugin_with_no_routes_is_fine(tmp_path):
    ct = _tree(tmp_path, {'plugin-quiet.ts': 'export default async function router() {}\n'})
    assert _load()['_cloudtak_plugin_security_blockers'](ct, 'v14.21.2') == []


def test_missing_tree_is_not_an_error(tmp_path):
    assert _load()['_cloudtak_plugin_security_blockers'](str(tmp_path / 'nope'), 'v14.21.2') == []


def test_message_names_plugins_and_says_nothing_changes():
    ns = _load()
    txt = ' '.join(ns['_cloudtak_plugin_blocker_lines'](['cam-depot', 'print'], 'v14.21.2'))
    assert 'cam-depot, print' in txt and 'changes nothing' in txt and '14.21.2' in txt


@pytest.mark.skipif(not shutil.which('grep'), reason='grep not installed')
def test_remote_script_names_the_same_plugins(tmp_path):
    _tree(tmp_path, {'plugin-d4h.ts': NEW_STYLE, 'plugin-dispatcher.ts': OLD_STYLE, 'plugin-print.ts': OLD_STYLE})
    sh = _load()['_CT_PLUGIN_ROUTES_SCAN_SH']
    r = subprocess.run(['sh', '-c', sh], env=dict(os.environ, HOME=str(tmp_path)),
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ['plugin-dispatcher.ts', 'plugin-print.ts']


def _body(name):
    return next(ast.get_source_segment(APP, n) for n in TREE.body
                if isinstance(n, ast.FunctionDef) and n.name == name)


def test_update_stops_before_the_disk_check_and_any_checkout():
    body = _body('run_cloudtak_update')
    guard = body.index('_cloudtak_plugin_security_blockers(')
    assert guard < body.index('_cloudtak_update_space_problem(')
    assert guard < body.index('checkout_cmd = ')
    tail = body[guard:guard + 900]
    assert 'Nothing was changed' in tail and "'error': True" in tail and 'return' in tail


def test_preview_and_button_use_the_same_check():
    assert "'plugin_blockers': blockers" in _body('cloudtak_update_preview_api')
    assert 'pv.plugin_blockers' in APP
