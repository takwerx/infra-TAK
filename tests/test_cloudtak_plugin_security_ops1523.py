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
         '_cloudtak_plugin_blocker_lines', '_CT_PLUGIN_MARKETPLACE_NAMES', '_CT_PLUGIN_DISPLAY_NAMES', '_cloudtak_plugin_in_marketplace_copy',
         # the route-block rule (second change on ops #1523, Dec 24): absent from the first guard
         '_CT_PLUGIN_ROUTE_RE', '_CT_PLUGIN_HELPER_DEF_RE', '_CT_PLUGIN_SPREAD_RE',
         '_CT_PLUGIN_ROUTES_SCAN_AWK', '_cloudtak_plugin_file_lacks_security')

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
    assert 'Cam Depot, print' in txt and 'changes nothing' in txt and '14.21.2' in txt


def test_advice_updates_first_and_removes_last_ops2943():
    """ops #2943: the newest copy of each plugin passes the scan, so the first step is the Marketplace update."""
    lines = _load()['_cloudtak_plugin_blocker_lines'](['cam-depot'], 'v14.21.10')
    txt = ' '.join(lines)
    assert 'Queue All Updates' in txt and 'press CloudTAK Update again' in txt
    assert txt.index('Queue All Updates') < txt.index('Remove a plugin')
    assert 'or wait for its new version' not in txt


def test_names_are_the_marketplace_names_ops2943():
    ns = _load()
    names = ['addressing', 'cam-depot', 'crosstak', 'dispatcher', 'sidebar-config', 'takcad', 'terrain-data-downloader']
    txt = ' '.join(ns['_cloudtak_plugin_blocker_lines'](names, 'v14.21.10'))
    # three Dispatcher route files are one plugin in the Marketplace
    assert txt.count('Dispatcher') == 2 and 'Sidebar Configurator' in txt and 'Terrain Data Downloader' in txt
    for route in ('addressing', 'takcad', 'sidebar-config', 'terrain-data-downloader'):
        assert route not in txt


def test_plugin_not_from_marketplace_gets_its_own_line_ops2943(tmp_path):
    ns = _load()
    ct = _tree(tmp_path, {'plugin-cam-depot.ts': OLD_STYLE, 'plugin-hazcmdr.ts': OLD_STYLE})
    ct = pathlib.Path(ct)
    copy = ct / 'cloudtak-marketplace-plugins' / 'crosstak' / 'core-integration' / 'api' / 'stateless' / 'routes'
    copy.mkdir(parents=True)
    (copy / 'plugin-crosstak.ts').write_text(OLD_STYLE)
    lines = ns['_cloudtak_plugin_blocker_lines'](['cam-depot', 'hazcmdr'], 'v14.21.10', str(ct))
    assert len(lines) == 3
    assert 'hazcmdr did not come from the Marketplace' in lines[2]
    assert 'hazcmdr' not in lines[1] and 'Cam Depot' in lines[1]
    # a Marketplace copy that holds the route file keeps it in the Marketplace line
    (copy / 'plugin-hazcmdr.ts').write_text(OLD_STYLE)
    lines = ns['_cloudtak_plugin_blocker_lines'](['hazcmdr'], 'v14.21.10', str(ct))
    assert len(lines) == 2 and 'did not come from' not in ' '.join(lines)


def test_proof_qpd_is_named_quick_point_dropper_ops3139(tmp_path):
    """ops #3139 (infra-TAK #1407). Red on base: the dialog said only `qpd`, a name the operator cannot find in the
    Marketplace (it lists "Quick Point Dropper"). The words change, the path does not: a qpd put in by hand
    still gets the 'did not come from the Marketplace' line."""
    ns = _load()
    # names only (remote CloudTAK: no directory to look in)
    txt = ' '.join(ns['_cloudtak_plugin_blocker_lines'](['qpd'], 'v14.21.10'))
    assert 'Quick Point Dropper (qpd)' in txt and 'Queue All Updates' in txt
    # a qpd the Marketplace installed keeps the Marketplace line
    ct = pathlib.Path(_tree(tmp_path, {'plugin-qpd.ts': OLD_STYLE}))
    copy = ct / 'cloudtak-marketplace-plugins' / 'quick-point-dropper' / 'core-integration' / 'api' / 'stateless' / 'routes'
    copy.mkdir(parents=True)
    (copy / 'plugin-qpd.ts').write_text(OLD_STYLE)
    lines = ns['_cloudtak_plugin_blocker_lines'](['qpd'], 'v14.21.10', str(ct))
    assert len(lines) == 2 and 'Quick Point Dropper (qpd)' in lines[0] and 'did not come from' not in ' '.join(lines)
    # a qpd put in by hand is still told to update the way it was installed
    (copy / 'plugin-qpd.ts').unlink()
    lines = ns['_cloudtak_plugin_blocker_lines'](['qpd'], 'v14.21.10', str(ct))
    assert len(lines) == 2 and 'Quick Point Dropper (qpd) did not come from the Marketplace' in lines[1]
    assert 'Queue All Updates' not in ' '.join(lines)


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


# ── The guard must also accept `...routeSecurity()` (Plugins lead ask, ops #1523, Dec 24, 2026) ─────
# The first guard counted lines that start with `security:`. A fixed plugin writes `...routeSecurity()`
# in each route, so it counted 0 and Update stopped on a box whose plugins were all fine.
# tests/fixtures/cloudtak_plugin_routes/ holds the route definitions of the real plugin files (handler
# bodies removed): the four fixed ones (open fix branches of Dispatcher, CrossTAK, HAZCMDR, RapidSOS)
# and the three that still lack security (cam-depot and sidebar-configurator before their fix,
# terrain-data-downloader). The route counts below are the ones the Plugins lead gave.
FIXTURES = REPO / 'tests' / 'fixtures' / 'cloudtak_plugin_routes'
FIXED = {'dispatcher': 17, 'crosstak': 18, 'hazcmdr': 13, 'rapidsos': 10}
NOT_FIXED = {'cam-depot': 6, 'terrain-data-downloader': 8, 'sidebar-configurator': 3}
_ROUTE = re.compile(r'schema\.(?:get|post|put|patch|delete)[ \t]*\(')


def _old_guard_names(txt):
    """The first guard, as it was on this branch before the change: more routes than `security:` lines."""
    return len(re.findall(r'schema\.(?:get|post|put|patch|delete)\s*\(', txt)) > \
        len(re.findall(r'^\s*security\s*:', txt, re.M))


def _fixture_tree(tmp_path, names):
    base = tmp_path / 'CloudTAK' / 'api' / 'stateless' / 'routes'
    base.mkdir(parents=True)
    for n in names:
        shutil.copy(FIXTURES / f'plugin-{n}.ts', base / f'plugin-{n}.ts')
    return str(tmp_path / 'CloudTAK')


@pytest.mark.parametrize('name,routes', {**FIXED, **NOT_FIXED}.items())
def test_fixtures_are_the_real_route_files(name, routes):
    txt = (FIXTURES / f'plugin-{name}.ts').read_text(encoding='utf-8')
    assert len(_ROUTE.findall(txt)) == routes


def test_proof_the_first_guard_named_every_fixed_plugin():
    """Red on base: this is the fault. The old count names all four fixed plugins and stops Update."""
    for n in FIXED:
        assert _old_guard_names((FIXTURES / f'plugin-{n}.ts').read_text(encoding='utf-8')) is True, n


@pytest.mark.parametrize('name', sorted(FIXED))
def test_proof_a_fixed_plugin_is_not_named_on_14_21_x(tmp_path, name):
    """Green with the fix. Red on base: the old guard returns [name]."""
    ct = _fixture_tree(tmp_path, [name])
    fn = _load()['_cloudtak_plugin_security_blockers']
    for target in ('v14.21.1', 'v14.21.2', 'v14.21.3', 'v14.21.10'):
        assert fn(ct, target) == [], (name, target)


@pytest.mark.parametrize('name', sorted(NOT_FIXED))
def test_a_plugin_without_security_is_still_named(tmp_path, name):
    ct = _fixture_tree(tmp_path, [name])
    fn = _load()['_cloudtak_plugin_security_blockers']
    assert fn(ct, 'v14.21.10') == [name]


def test_all_seven_together_name_exactly_the_three(tmp_path):
    ct = _fixture_tree(tmp_path, [*FIXED, *NOT_FIXED])
    assert _load()['_cloudtak_plugin_security_blockers'](ct, 'v14.21.10') == sorted(NOT_FIXED)


@pytest.mark.skipif(not shutil.which('awk'), reason='awk not installed')
def test_remote_awk_agrees_with_python_on_the_real_route_files(tmp_path):
    """The remote box runs the awk; the local tree runs the Python. Both must name the same plugins."""
    _fixture_tree(tmp_path, [*FIXED, *NOT_FIXED])
    ns = _load()
    r = subprocess.run(['sh', '-c', ns['_CT_PLUGIN_ROUTES_SCAN_SH']], env=dict(os.environ, HOME=str(tmp_path)),
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert sorted(r.stdout.split()) == sorted(f'plugin-{n}.ts' for n in NOT_FIXED)


def _both(tmp_path, txt):
    """(python names it, awk names it) for one route file."""
    base = tmp_path / 'CloudTAK' / 'api' / 'stateless' / 'routes'
    base.mkdir(parents=True)
    (base / 'plugin-x.ts').write_text(txt)
    ns = _load()
    py = ns['_cloudtak_plugin_file_lacks_security'](txt)
    r = subprocess.run(['sh', '-c', ns['_CT_PLUGIN_ROUTES_SCAN_SH']], env=dict(os.environ, HOME=str(tmp_path)),
                       capture_output=True, text=True, timeout=30)
    return py, r.stdout.split() == ['plugin-x.ts']


ROUTE_TS = "export default async function router(schema: Schema) {\n%s}\n"
ONE = "    await schema.get('/x/%s', {\n        name: 'X',\n%s        description: 'x',\n    }, async () => {});\n"


@pytest.mark.skipif(not shutil.which('awk'), reason='awk not installed')
@pytest.mark.parametrize('label,txt,named', [
    ('security on the line', ROUTE_TS % ONE % ('a', "        security: Auth.security({}),\n"), False),
    ('security after other keys on one line', ROUTE_TS % ONE % ('a', "        name2: 1, security: [],\n"), False),
    ('spread helper with security in its name', ROUTE_TS % ONE % ('a', "        ...routeSecurity(),\n"), False),
    ('no security at all', ROUTE_TS % ONE % ('a', ""), True),
    ('one of two routes has none', ROUTE_TS % (ONE % ('a', "        ...routeSecurity(),\n") + ONE % ('b', "")), True),
    ('only a comment says security:', ROUTE_TS % ONE % ('a', "        // security: Auth.security({})\n"), True),
    ('spread of a helper that has no security', "function opts() {\n    return { x: 1 };\n}\n\n"
        + ROUTE_TS % ONE % ('a', "        ...opts(),\n"), True),
    ('spread of a local helper that returns security', "function byeOpts() {\n    return { security: [] };\n}\n\n"
        + ROUTE_TS % ONE % ('a', "        ...byeOpts(),\n"), False),
    ('security helper later in the file is not the last route', ROUTE_TS % (ONE % ('a', "") ) +
        "\nconst later = { security: [] };\n", True),
])
def test_rule_cases_python_and_awk_agree(tmp_path, label, txt, named):
    assert _both(tmp_path, txt) == (named, named), label
