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
"""CloudTAK Update pulls the tiles base image too (ops #1998).

On arm64 CloudTAK's tiles service builds from tasks/pmtiles/Dockerfile.compose, patched to
`node:*-bookworm-slim`. The pre-build pull only read Dockerfiles at the top of the checkout
and one folder down, so that base was never pulled: an arm64 box that had cached an older
`node:26-bookworm-slim` rebuilt tiles on it for ever, and the Node security flag could not
clear (arm64 box test, Dec 9: tiles stayed on 26.14.0 after an Update with Docker Hub open).
"""

import os
import pathlib
import re
import subprocess
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
HELPER = APP[APP.index('_DOCKERFILE_FROM_RE = '):APP.index('def _remote_assist_compose_files(')]
TILES = os.path.join('tasks', 'pmtiles', 'Dockerfile.compose')


def _ns():
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    fake = types.SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired)
    n = {'subprocess': fake, 'os': os, 're': re, 'print': lambda *a, **k: None}
    exec(compile(HELPER, 'app.py', 'exec'), n)
    return n, calls


def _cloudtak(d):
    """CloudTAK's layout (v14.5.x): the web image at the top, task images one folder down,
    tiles two folders down with the arm64 base patched in."""
    for sub in ('tasks/events', 'tasks/retention', 'tasks/pmtiles'):
        (d / sub).mkdir(parents=True, exist_ok=True)
    (d / 'Dockerfile').write_text(
        'FROM alpine:3.24 AS data\nFROM node:26-alpine3.24 AS node\nFROM nginx:alpine3.24\n')
    (d / 'tasks/events/Dockerfile').write_text('FROM node:26-alpine3.24 AS build\nFROM node:26-alpine3.24 AS runtime\n')
    (d / 'tasks/retention/Dockerfile').write_text('FROM node:26-alpine3.24\n')
    (d / 'tasks/pmtiles/Dockerfile').write_text('FROM public.ecr.aws/lambda/nodejs:26\n')
    (d / TILES).write_text('FROM node:26-bookworm-slim\nRUN npm ci\n')
    return str(d)


def test_tiles_base_is_found_when_the_extra_file_is_named(tmp_path):
    n, _ = _ns()
    d = _cloudtak(tmp_path)
    assert 'node:26-bookworm-slim' not in n['_dockerfile_base_images'](d)   # the old blind spot
    assert n['_dockerfile_base_images'](d, (TILES,)) == [
        'alpine:3.24', 'node:26-alpine3.24', 'nginx:alpine3.24', 'node:26-bookworm-slim']


def test_the_tiles_base_is_pulled(tmp_path):
    n, calls = _ns()
    assert n['_pull_base_images'](_cloudtak(tmp_path), extra_dockerfiles=(TILES,)) == []
    assert ['docker', 'pull', 'node:26-bookworm-slim'] in calls


def test_a_missing_extra_file_is_ignored(tmp_path):
    n, calls = _ns()
    (tmp_path / 'Dockerfile').write_text('FROM node:22-alpine\n')
    assert n['_pull_base_images'](str(tmp_path), extra_dockerfiles=(TILES,)) == []
    assert calls == [['docker', 'pull', 'node:22-alpine']]


def test_both_cloudtak_builds_pass_the_tiles_dockerfile():
    """Deploy and Update must both pull it; the other callers (TAK Portal, Remote Assist) do not need it."""
    calls = re.findall(r'_pull_base_images\(cloudtak_dir[^\n]*\)', APP)
    assert len(calls) == 2, calls
    assert all('extra_dockerfiles=(_CLOUDTAK_TILES_DOCKERFILE,)' in c for c in calls), calls
    assert "_CLOUDTAK_TILES_DOCKERFILE = os.path.join('tasks', 'pmtiles', 'Dockerfile.compose')" in APP
