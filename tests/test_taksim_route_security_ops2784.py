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
"""Every TAK Simulator CloudTAK route declares `security` (ops #2784, same fault as ops #2663).

CloudTAK 14.21.1 removed the default sign-in (`security`) that each route used to get. A route with
no `security` stops the API at start-up ("GET /plugins/taksim/status must declare security when
securityHandlers are set") and the API restarts in a loop. CloudTAK older than 14.10 has no
`Auth.security`; there nothing may be declared, because the route gets the default itself.

Proof test: test_every_route_declares_security fails on the base (no route declares security) and
passes with the fix.

The route file is run for real under Node, with small stand-ins for CloudTAK's Schema and Auth, so the
test sees what CloudTAK would see when it loads the file: the options of each route. Each stand-in Auth
is tiny on purpose; the real `Auth.security` (14.22.1) is checked by the nightly route-load check.
"""

import json
import pathlib
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
ROUTE_FILE = REPO / 'cloudtak-plugins' / 'taksim' / 'server' / 'plugin-taksim.ts'

# The routes the panel calls (cloudtak-plugins/taksim/plugin): 3 reads and 7 director actions.
EXPECTED = {
    ('get', '/plugins/taksim/status'),
    ('get', '/plugins/taksim/state'),
    ('get', '/plugins/taksim/scenarios'),
} | {('post', f'/plugins/taksim/{p}') for p in ('live', 'run', 'cmd', 'save', 'pause', 'resume', 'stop')}

RUNNER = r"""
import { pathToFileURL } from 'node:url';
const mod = await import(pathToFileURL(process.argv[2]).href);
const routes = [];
const schema = {
    get: async (path, opts) => { routes.push({ method: 'get', path, opts }); },
    post: async (path, opts) => { routes.push({ method: 'post', path, opts }); },
};
await mod.default(schema, {});
process.stdout.write(JSON.stringify(routes));
"""

# CloudTAK 14.21.1+: Auth.security exists. 'None' = CloudTAK before 14.10: no such method.
AUTH_WITH = """
export default class Auth {
    static security(opts = {}) { return [{ userAuthHeader: opts.admin ? ['admin'] : [] }]; }
    static async is_auth() { return {}; }
    static async as_user() { return {}; }
}
"""
AUTH_WITHOUT = """
export default class Auth {
    static async is_auth() { return {}; }
    static async as_user() { return {}; }
}
"""

STUBS = {
    '@sinclair/typebox': "export const Type = new Proxy({}, { get: () => () => ({}) });\n",
    '@openaddresses/batch-schema': "export default class Schema {}\n",
    '@openaddresses/batch-error': "export default class Err { static respond() {} }\n",
}


def _load_routes(tmp_path, auth_src):
    """Run the real route file under Node and return what it registers."""
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed')
    (tmp_path / 'package.json').write_text('{"type":"module"}')
    for name, src in STUBS.items():
        d = tmp_path / 'node_modules' / name
        d.mkdir(parents=True)
        (d / 'package.json').write_text(json.dumps({'name': name, 'type': 'module', 'main': 'index.js'}))
        (d / 'index.js').write_text(src)
    routes_dir = tmp_path / 'api' / 'stateless' / 'routes'
    routes_dir.mkdir(parents=True)
    (tmp_path / 'api' / 'common').mkdir(parents=True)
    (tmp_path / 'api' / 'common' / 'auth.js').write_text(auth_src)
    shutil.copy(ROUTE_FILE, routes_dir / 'plugin-taksim.ts')
    (tmp_path / 'run.mjs').write_text(RUNNER)
    r = subprocess.run(
        [node, '--experimental-strip-types', '--no-warnings', str(tmp_path / 'run.mjs'),
         str(routes_dir / 'plugin-taksim.ts')],
        capture_output=True, text=True, timeout=60, cwd=str(tmp_path))
    assert r.returncode == 0, f'route file did not load under node: {r.stderr[-800:]}'
    return json.loads(r.stdout)


def test_every_route_declares_security(tmp_path):
    """CloudTAK 14.21.1+: each route must carry a non-empty `security` or the API will not start."""
    routes = _load_routes(tmp_path, AUTH_WITH)
    assert {(r['method'], r['path']) for r in routes} == EXPECTED
    missing = [f"{r['method'].upper()} {r['path']}" for r in routes if not r['opts'].get('security')]
    assert not missing, f'routes with no security (CloudTAK 14.21.1+ stops the API): {missing}'
    for r in routes:
        # users only, as Auth.is_auth in the handler expects; the admin flip stays in the handler
        assert r['opts']['security'] == [{'userAuthHeader': []}], r['path']


def test_no_security_declared_on_cloudtak_without_auth_security(tmp_path):
    """CloudTAK before 14.10 has no Auth.security: declare nothing, the route gets the default there."""
    routes = _load_routes(tmp_path, AUTH_WITHOUT)
    assert {(r['method'], r['path']) for r in routes} == EXPECTED
    declared = [r['path'] for r in routes if 'security' in r['opts']]
    assert not declared, f'security declared where CloudTAK has no Auth.security: {declared}'


def test_route_options_are_otherwise_unchanged(tmp_path):
    """The panel still gets the same names, groups and (for the writes) a body schema."""
    routes = _load_routes(tmp_path, AUTH_WITH)
    for r in routes:
        assert r['opts']['group'] == 'TAKSim', r['path']
        assert r['opts']['name'].startswith('TAK Simulator'), r['path']
        assert 'res' in r['opts'], r['path']
        assert ('body' in r['opts']) == (r['method'] == 'post'), r['path']
