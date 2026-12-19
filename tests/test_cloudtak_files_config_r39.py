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
"""ops #1924: CloudTAK must connect to TAK Server 5.9-RELEASE-39 (and still to R24 and older).

R39 moved the file-config endpoint from `/files/api/config` to `/Marti/api/files/config` and
answers 404 on the old one. CloudTAK's `PATCH /api/server` calls node-tak `Files.config()`
(the old path) when it is sent a cert, so on R39 the first-run setup fails with "TAK Server
resource not found" and every sign-in says "Server has not been configured".
infra-TAK now makes that one line try the old path first and the new path on an error, after
every checkout (Deploy and Update, local and remote CloudTAK host).
"""

import ast
import os
import pathlib
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

# api/stateless/routes/server.ts at CloudTAK v14.10.0 (PATCH /api/server), excerpt
UPSTREAM_TS = """            if (req.body.auth) {
                const api = await TAKAPI.init(
                    new URL(String(req.body.api)),
                    new APIAuthCertificate(req.body.auth.cert, req.body.auth.key),
                );

                const config = await api.Files.config();
                if (config.uploadSizeLimit === undefined) {
                    throw new Err(400, null, 'Could not connect to TAK Server');
                }
            }
"""

NAMES = ('_CLOUDTAK_SERVER_ROUTE_FILES', '_CLOUDTAK_FILES_CONFIG_OLD', '_CLOUDTAK_FILES_CONFIG_NEW',
         '_CLOUDTAK_REMOTE_FILES_CONFIG_PERL', '_patch_cloudtak_files_config')


def _load():
    src = ''.join(ast.get_source_segment(APP, n) + '\n\n' for n in TREE.body
                  if (isinstance(n, ast.FunctionDef) and n.name in NAMES)
                  or (isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in NAMES for t in n.targets)))
    ns = {'os': os}
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns


def _box(tmp_path, rel='api/stateless/routes/server.ts', ts=UPSTREAM_TS):
    ct = tmp_path / 'CloudTAK'
    f = ct.joinpath(*rel.split('/'))
    f.parent.mkdir(parents=True)
    f.write_text(ts)
    return ct, f


def test_adds_the_r39_fallback(tmp_path):
    ct, f = _box(tmp_path)
    ns = _load()
    assert ns['_patch_cloudtak_files_config'](str(ct)) is True
    new = f.read_text()
    assert '/Marti/api/files/config' in new
    # the old path is still tried first
    assert new.index('api.Files.config()') < new.index('/Marti/api/files/config')
    assert new == UPSTREAM_TS.replace(ns['_CLOUDTAK_FILES_CONFIG_OLD'], ns['_CLOUDTAK_FILES_CONFIG_NEW'])
    assert "throw new Err(400, null, 'Could not connect to TAK Server')" in new


def test_idempotent(tmp_path):
    ct, f = _box(tmp_path)
    fn = _load()['_patch_cloudtak_files_config']
    fn(str(ct))
    once = f.read_text()
    assert fn(str(ct)) is False
    assert f.read_text() == once


def test_pre_split_route_path(tmp_path):
    ct, f = _box(tmp_path, rel='api/routes/server.ts')
    assert _load()['_patch_cloudtak_files_config'](str(ct)) is True
    assert '/Marti/api/files/config' in f.read_text()


def test_unknown_source_is_left_alone(tmp_path):
    fn = _load()['_patch_cloudtak_files_config']
    ct, f = _box(tmp_path, ts='const config = await api.Files.config(1);\n')
    assert fn(str(ct)) is False
    assert f.read_text() == 'const config = await api.Files.config(1);\n'
    assert fn(str(tmp_path / 'missing')) is False


@pytest.mark.skipif(not shutil.which('perl'), reason='perl not installed')
def test_remote_perl_matches_the_local_patch(tmp_path):
    ct, f = _box(tmp_path)
    ns = _load()
    env = dict(os.environ, HOME=str(tmp_path))
    for _ in range(2):  # second run must change nothing
        r = subprocess.run(['sh', '-c', ns['_CLOUDTAK_REMOTE_FILES_CONFIG_PERL']], env=env,
                           capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr
        assert f.read_text() == UPSTREAM_TS.replace(ns['_CLOUDTAK_FILES_CONFIG_OLD'],
                                                    ns['_CLOUDTAK_FILES_CONFIG_NEW'])


@pytest.mark.skipif(not shutil.which('node'), reason='node not installed')
@pytest.mark.parametrize('old_ok,new_ok,want', [
    (True, False, 'old'),       # R24 and older: old path answers, new path never asked
    (False, True, 'new'),       # R39: old path 404, new path answers
    (False, False, 'rejected'),  # neither answers: the error reaches the caller
])
def test_patched_expression_behaves(tmp_path, old_ok, new_ok, want):
    """Run the patched line against a fake TAK API (JS, types stripped by hand)."""
    expr = _load()['_CLOUDTAK_FILES_CONFIG_NEW']
    js_expr = expr.replace('const config: { uploadSizeLimit?: number } =', 'const config =') \
                  .replace(' as { uploadSizeLimit?: number }', '').replace(
                  'as { uploadSizeLimit?: number }', '')
    script = f"""
const seen = [];
const api = {{
  url: 'https://tak.example:8443',
  Files: {{ config: async () => {{ seen.push('old'); if (!{str(old_ok).lower()}) throw new Error('404'); return {{ uploadSizeLimit: 1 }}; }} }},
  fetch: async (u) => {{ seen.push('new:' + u.pathname); if (!{str(new_ok).lower()}) throw new Error('404'); return {{ uploadSizeLimit: 2 }}; }},
}};
(async () => {{
  try {{ {js_expr} console.log(JSON.stringify({{ r: config.uploadSizeLimit, seen }})); }}
  catch (e) {{ console.log(JSON.stringify({{ r: 'rejected', seen }})); }}
}})();
"""
    out = subprocess.run(['node', '-e', script], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    import json
    got = json.loads(out.stdout)
    if want == 'old':
        assert got == {'r': 1, 'seen': ['old']}
    elif want == 'new':
        assert got == {'r': 2, 'seen': ['old', 'new:/Marti/api/files/config']}
    else:
        assert got['r'] == 'rejected'


def _body(name):
    return ast.get_source_segment(APP, next(
        n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == name))


def test_update_applies_it_before_the_build():
    body = _body('run_cloudtak_update')
    assert body.index('_patch_cloudtak_files_config(cloudtak_dir)') < body.index("f'{dcc} build --no-cache'")
    assert body.index('_CLOUDTAK_REMOTE_FILES_CONFIG_PERL') < \
        body.index('build_cmd = f"cd ~/CloudTAK && {dcc} build --no-cache"')


def test_deploy_applies_it_before_the_build():
    body = _body('run_cloudtak_deploy')
    assert body.index('_patch_cloudtak_files_config(cloudtak_dir)') < \
        body.index("_sudo_wrap(['docker', 'compose', 'build', '--no-cache'])")
    assert body.index('_CLOUDTAK_REMOTE_FILES_CONFIG_PERL') < body.index('"docker compose build --no-cache && "')
