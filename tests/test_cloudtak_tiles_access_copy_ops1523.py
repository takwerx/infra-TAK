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
"""ops #1523: CloudTAK 14.21.1 and 14.21.2 do not build the tiles image as shipped.

tasks/pmtiles/test/access.test.ts loads ../../../api/common/access.ts, but Dockerfile.compose
copies only api/derived-types.d.ts into the image. `npm run test` fails with ERR_MODULE_NOT_FOUND
(file:///workspace/api/common/access.ts), the build stops and the Update rolls back. Seen on a
fresh Ubuntu 22.04 box, 14.10.0 -> 14.21.2, 2026-12-24. infra-TAK adds one COPY line after every
checkout, only when the test and the source file both exist.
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

# tasks/pmtiles/Dockerfile.compose at CloudTAK v14.21.2, verbatim
UPSTREAM_DF = """FROM node:26-alpine3.24

EXPOSE 5002

ENV APP_ROOT=/workspace

WORKDIR $APP_ROOT/tasks/pmtiles

RUN apk add --no-cache gcompat

COPY tasks/pmtiles/package*.json ./
COPY api/derived-types.d.ts $APP_ROOT/api/derived-types.d.ts

RUN npm install

COPY tasks/pmtiles/ ./

RUN npm run lint \\
    && npm run test \\
    && npm run build

CMD ["npm", "run", "prod"]
"""
COPY_LINE = 'COPY api/common/access.ts $APP_ROOT/api/common/access.ts\n'
PATCHED_DF = UPSTREAM_DF.replace(
    'COPY api/derived-types.d.ts $APP_ROOT/api/derived-types.d.ts\n',
    'COPY api/derived-types.d.ts $APP_ROOT/api/derived-types.d.ts\n' + COPY_LINE)

NAMES = ('_CLOUDTAK_TILES_DOCKERFILE', '_CLOUDTAK_TILES_ACCESS_TEST', '_CLOUDTAK_TILES_ACCESS_SRC',
         '_CLOUDTAK_TILES_ACCESS_COPY', '_CLOUDTAK_TILES_DERIVED_RE',
         '_CLOUDTAK_REMOTE_TILES_ACCESS_PERL', '_patch_cloudtak_tiles_access_copy')


def _load():
    src = ''.join(ast.get_source_segment(APP, n) + '\n\n' for n in TREE.body
                  if (isinstance(n, ast.FunctionDef) and n.name in NAMES)
                  or (isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in NAMES for t in n.targets)))
    ns = {'os': os, 're': re}
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns


def _box(tmp_path, with_test=True, with_src=True, df=UPSTREAM_DF):
    ct = tmp_path / 'CloudTAK'
    (ct / 'tasks' / 'pmtiles' / 'test').mkdir(parents=True)
    (ct / 'api' / 'common').mkdir(parents=True)
    (ct / 'tasks' / 'pmtiles' / 'Dockerfile.compose').write_text(df)
    (ct / 'api' / 'derived-types.d.ts').write_text('export {};\n')
    if with_test:
        (ct / 'tasks' / 'pmtiles' / 'test' / 'access.test.ts').write_text('// imports ../../../api/common/access.ts\n')
    if with_src:
        (ct / 'api' / 'common' / 'access.ts').write_text('export const x = 1;\n')
    return ct


def _df(ct):
    return (ct / 'tasks' / 'pmtiles' / 'Dockerfile.compose').read_text()


def _image_has_access_ts(dockerfile):
    """What the image holds after the COPY lines: does /workspace/api/common/access.ts exist?"""
    return any(re.match(r'COPY\s+api/common/access\.ts\s+\$APP_ROOT/api/common/access\.ts\s*$', ln)
               for ln in dockerfile.splitlines())


def test_proof_stock_dockerfile_leaves_access_ts_out_of_the_image(tmp_path):
    """Red on base: the stock file lacks the source the test imports. Green with the patch."""
    ct = _box(tmp_path)
    assert not _image_has_access_ts(_df(ct))
    assert _load()['_patch_cloudtak_tiles_access_copy'](str(ct)) is True
    assert _image_has_access_ts(_df(ct))


def test_copy_line_lands_right_after_the_derived_types_copy(tmp_path):
    ct = _box(tmp_path)
    _load()['_patch_cloudtak_tiles_access_copy'](str(ct))
    assert _df(ct) == PATCHED_DF


def test_idempotent(tmp_path):
    ct = _box(tmp_path)
    fn = _load()['_patch_cloudtak_tiles_access_copy']
    assert fn(str(ct)) is True
    assert fn(str(ct)) is False
    assert _df(ct) == PATCHED_DF


@pytest.mark.parametrize('with_test,with_src', [(False, True), (True, False), (False, False)])
def test_older_tags_keep_their_dockerfile(tmp_path, with_test, with_src):
    """No test, or no source file: a COPY line would break the build. Change nothing."""
    ct = _box(tmp_path, with_test=with_test, with_src=with_src)
    assert _load()['_patch_cloudtak_tiles_access_copy'](str(ct)) is False
    assert _df(ct) == UPSTREAM_DF


def test_missing_checkout_is_not_an_error(tmp_path):
    assert _load()['_patch_cloudtak_tiles_access_copy'](str(tmp_path / 'nope')) is False


def test_works_with_the_live_test_and_arm64_patches_applied(tmp_path):
    """The other tiles patches edit the same file: the order must not matter."""
    df = UPSTREAM_DF.replace('FROM node:26-alpine3.24', 'FROM node:26-bookworm-slim').replace(
        '    && npm run test \\\n', '    && NODE_OPTIONS=--test-skip-pattern=live.network npm run test \\\n')
    ct = _box(tmp_path, df=df)
    assert _load()['_patch_cloudtak_tiles_access_copy'](str(ct)) is True
    assert _df(ct) == df.replace('$APP_ROOT/api/derived-types.d.ts\n',
                                 '$APP_ROOT/api/derived-types.d.ts\n' + COPY_LINE, 1)
    assert _df(ct).count(COPY_LINE) == 1


@pytest.mark.skipif(not shutil.which('perl'), reason='perl not installed')
def test_remote_perl_matches_the_local_patch(tmp_path):
    ct = _box(tmp_path)
    cmd = _load()['_CLOUDTAK_REMOTE_TILES_ACCESS_PERL']
    env = dict(os.environ, HOME=str(tmp_path))
    for _ in range(2):  # second run must change nothing
        r = subprocess.run(['sh', '-c', cmd], env=env, capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr
        assert _df(ct) == PATCHED_DF


@pytest.mark.skipif(not shutil.which('perl'), reason='perl not installed')
def test_remote_perl_leaves_older_tags_alone(tmp_path):
    ct = _box(tmp_path, with_test=False)
    cmd = _load()['_CLOUDTAK_REMOTE_TILES_ACCESS_PERL']
    env = dict(os.environ, HOME=str(tmp_path))
    r = subprocess.run(['sh', '-c', cmd], env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert _df(ct) == UPSTREAM_DF


def _body(name):
    return next(ast.get_source_segment(APP, n) for n in TREE.body
                if isinstance(n, ast.FunctionDef) and n.name == name)


def test_every_checkout_path_applies_the_patch_before_the_build():
    """Local and remote, Deploy and Update: 4 call sites, each next to the live-test skip."""
    assert APP.count('_patch_cloudtak_tiles_access_copy(cloudtak_dir)') == 2
    assert APP.count('_CLOUDTAK_REMOTE_TILES_ACCESS_PERL, timeout=30') == 2
    for m in re.finditer(r'_patch_cloudtak_tiles_live_tests\(cloudtak_dir\)', APP):
        assert '_patch_cloudtak_tiles_access_copy(cloudtak_dir)' in APP[m.start():m.start() + 900]
