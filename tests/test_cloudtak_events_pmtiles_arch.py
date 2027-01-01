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
"""ops #2721: CloudTAK GeoTIFF import must not fail on ARM64 with `pmtiles convert failed to spawn`.

Upstream's tasks/events/Dockerfile downloads go-pmtiles with the file name hard-coded to
`Linux_x86_64`. In the aarch64 events image that binary cannot run. infra-TAK now makes the
download name follow the build machine (`uname -m`), after every checkout.
Proof test: test_arm64_build_does_not_ship_the_x86_64_pmtiles (red while the patch is missing).
"""

import ast
import os
import pathlib
import re
import shutil
import stat
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

# tasks/events/Dockerfile at CloudTAK v14.21.10 (the download step), verbatim
UPSTREAM_DF = """FROM node:26-alpine3.24

ENV APP_ROOT=/workspace
WORKDIR $APP_ROOT/tasks/events

RUN apk add --no-cache curl gdal gdal-tools gcompat

RUN export VERSION_PMTILES='1.28.3' \\
    && curl -L "https://github.com/protomaps/go-pmtiles/releases/download/v${VERSION_PMTILES}/go-pmtiles_${VERSION_PMTILES}_Linux_x86_64.tar.gz" > /tmp/pmtiles.tar.gz \\
    && tar -xzvf /tmp/pmtiles.tar.gz \\
    && mv pmtiles /usr/local/bin/

CMD ["npm", "run", "prod"]
"""
# The same step as one line, the way the pre-14.21 files wrote it.
UPSTREAM_DF_ONE_LINE = (
    "RUN export VERSION_PMTILES='1.28.3' && curl -L "
    "\"https://github.com/protomaps/go-pmtiles/releases/download/v${VERSION_PMTILES}/"
    "go-pmtiles_${VERSION_PMTILES}_Linux_x86_64.tar.gz\" > /tmp/pmtiles.tar.gz && "
    "tar -xzvf /tmp/pmtiles.tar.gz && mv pmtiles /usr/local/bin/\n"
)

NAMES = ('_CLOUDTAK_EVENTS_DOCKERFILE', '_CLOUDTAK_PMTILES_ARCH_SH', '_CLOUDTAK_PMTILES_X86_RE',
         '_CLOUDTAK_REMOTE_PMTILES_ARCH_PERL', '_patch_cloudtak_events_pmtiles_arch')


def _load(arch='amd64'):
    missing = [n for n in NAMES if not any(
        (isinstance(x, ast.FunctionDef) and x.name == n)
        or (isinstance(x, ast.Assign) and any(getattr(t, 'id', '') == n for t in x.targets))
        for x in TREE.body)]
    assert not missing, 'app.py has no ' + ', '.join(missing) + ' (ops #2721 patch missing)'
    src = ''.join(ast.get_source_segment(APP, n) + '\n\n' for n in TREE.body
                  if (isinstance(n, ast.FunctionDef) and n.name in NAMES)
                  or (isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in NAMES for t in n.targets)))
    ns = {'os': os, 're': re, '_host_arch': lambda: arch}
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns


def _box(tmp_path, df=UPSTREAM_DF):
    ct = tmp_path / 'CloudTAK'
    (ct / 'tasks' / 'events').mkdir(parents=True)
    (ct / 'tasks' / 'events' / 'Dockerfile').write_text(df)
    return ct


def _df(ct):
    return (ct / 'tasks' / 'events' / 'Dockerfile').read_text()


def _fake_uname(tmp_path, machine):
    """A `uname` that answers like a machine of this arch, first on PATH."""
    d = tmp_path / ('bin-' + machine)
    d.mkdir()
    u = d / 'uname'
    u.write_text('#!/bin/sh\n[ "$1" = "-m" ] && echo %s || echo Linux\n' % machine)
    u.chmod(u.stat().st_mode | stat.S_IEXEC)
    return d


def _asset_for(df_text, tmp_path, machine):
    """Run the download step's URL the way the image build's shell does; return the file name."""
    m = re.search(r'curl -L "([^"]+)"', df_text)
    assert m, 'no curl line in the Dockerfile'
    env = dict(os.environ, PATH=str(_fake_uname(tmp_path, machine)) + os.pathsep + os.environ['PATH'])
    r = subprocess.run(['sh', '-c', 'VERSION_PMTILES=1.28.3; echo "%s"' % m.group(1)],
                       env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip().rsplit('/', 1)[-1]


def test_arm64_build_does_not_ship_the_x86_64_pmtiles(tmp_path):
    """The proof test for ops #2721."""
    ct = _box(tmp_path)
    _load('arm64')['_patch_cloudtak_events_pmtiles_arch'](str(ct))
    assert 'Linux_x86_64' not in _df(ct)
    assert _asset_for(_df(ct), tmp_path, 'aarch64') == 'go-pmtiles_1.28.3_Linux_arm64.tar.gz'


def test_arm64_patch_changes_only_the_download_name(tmp_path):
    ct = _box(tmp_path)
    assert _load('arm64')['_patch_cloudtak_events_pmtiles_arch'](str(ct)) is True
    assert _df(ct).replace('$(uname -m | sed s/aarch64/arm64/)', 'x86_64') == UPSTREAM_DF


def test_patched_file_still_gives_the_x86_asset_on_an_x86_builder(tmp_path):
    ct = _box(tmp_path)
    _load('arm64')['_patch_cloudtak_events_pmtiles_arch'](str(ct))
    assert _asset_for(_df(ct), tmp_path, 'x86_64') == 'go-pmtiles_1.28.3_Linux_x86_64.tar.gz'


def test_one_line_run_step(tmp_path):
    ct = _box(tmp_path, df='FROM node:26-alpine3.24\n' + UPSTREAM_DF_ONE_LINE)
    assert _load('arm64')['_patch_cloudtak_events_pmtiles_arch'](str(ct)) is True
    assert _asset_for(_df(ct), tmp_path, 'aarch64') == 'go-pmtiles_1.28.3_Linux_arm64.tar.gz'


def test_idempotent(tmp_path):
    ct = _box(tmp_path)
    fn = _load('arm64')['_patch_cloudtak_events_pmtiles_arch']
    assert fn(str(ct)) is True
    once = _df(ct)
    assert fn(str(ct)) is False
    assert _df(ct) == once


def test_x86_box_file_is_left_alone(tmp_path):
    ct = _box(tmp_path)
    assert _load('amd64')['_patch_cloudtak_events_pmtiles_arch'](str(ct)) is False
    assert _df(ct) == UPSTREAM_DF


def test_noop_when_upstream_fixes_the_file_or_file_missing(tmp_path):
    fn = _load('arm64')['_patch_cloudtak_events_pmtiles_arch']
    fixed = UPSTREAM_DF.replace('x86_64', '${ARCH}')
    ct = _box(tmp_path, df=fixed)
    assert fn(str(ct)) is False
    assert _df(ct) == fixed
    assert fn(str(tmp_path / 'missing')) is False


@pytest.mark.skipif(not shutil.which('perl'), reason='perl not installed')
def test_remote_perl_matches_the_local_patch(tmp_path):
    """Remote hosts: the console does not know their arch, so the same edit goes to every host."""
    ns = _load('arm64')
    ct = _box(tmp_path)
    ns['_patch_cloudtak_events_pmtiles_arch'](str(ct))
    local = _df(ct)
    (tmp_path / 'CloudTAK' / 'tasks' / 'events' / 'Dockerfile').write_text(UPSTREAM_DF)
    env = dict(os.environ, HOME=str(tmp_path))
    for _ in range(2):  # the second run must change nothing
        r = subprocess.run(['sh', '-c', ns['_CLOUDTAK_REMOTE_PMTILES_ARCH_PERL']], env=env,
                           capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr
        assert _df(ct) == local


@pytest.mark.skipif(not shutil.which('perl'), reason='perl not installed')
def test_remote_perl_exits_zero_when_file_is_missing(tmp_path):
    (tmp_path / 'CloudTAK').mkdir()
    env = dict(os.environ, HOME=str(tmp_path))
    r = subprocess.run(['sh', '-c', _load()['_CLOUDTAK_REMOTE_PMTILES_ARCH_PERL']], env=env,
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr


def _body(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(name + ' not found')


@pytest.mark.parametrize('fn,build', [
    ('run_cloudtak_update', "f'{dcc} build --no-cache'"),
    ('run_cloudtak_deploy', "_sudo_wrap(['docker', 'compose', 'build', '--no-cache'])"),
])
def test_local_patch_runs_before_the_image_build(fn, build):
    body = _body(fn)
    patch = body.find('_patch_cloudtak_events_pmtiles_arch(cloudtak_dir)')
    assert patch != -1, fn + ' never patches the events Dockerfile'
    assert body.find(build) != -1, build
    assert patch < body.find(build), fn + ' patches the events Dockerfile after the build'


@pytest.mark.parametrize('fn,build', [
    ('run_cloudtak_update', 'build --no-cache'),
    ('run_cloudtak_deploy', 'build --no-cache'),
])
def test_remote_patch_runs_before_the_image_build(fn, build):
    body = _body(fn)
    patch = body.find('_CLOUDTAK_REMOTE_PMTILES_ARCH_PERL')
    assert patch != -1, fn + ' never patches the remote events Dockerfile'
    assert patch < body.rfind(build), fn + ' patches the remote events Dockerfile after the build'
