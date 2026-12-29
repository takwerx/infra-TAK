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
"""CloudTAK's postgis container must not keep a host publish of 5433 (ops #2872).

Upstream CloudTAK now ships the postgis ports line as the unquoted
`- 127.0.0.1:5433:5432`. The removal in _patch_cloudtak_compose_ports() matched only
`"5433:5432"`, so the loopback publish stayed on every box with a new CloudTAK (found by
the Security lead in ops #2782). Both forms must be removed, and the patch must stay
idempotent and leave the neighbouring services alone.
"""

import ast
import os
import pathlib
import re
import shlex
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

TEMPLATE = """services:
    api:
        restart: 'always'
        ports:
            - "5000:5000"

    postgis:
        image: postgis/postgis:17-3.4-alpine
        restart: 'always'
        ports:
            - {PORT_LINE}
        environment:
            - POSTGRES_DB=gis

    store:
        image: dxflrs/garage:v1.0.1
        ports:
            - "9000:9000"
            - "9002:9002"
        volumes:
            - .docker-garage/data:/var/lib/garage/data
"""


def _load(*names):
    src = ''
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name in names:
            src += ast.get_source_segment(APP, n) + '\n\n'
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in names for t in n.targets):
            src += ast.get_source_segment(APP, n) + '\n\n'
    ns = {'os': os, 're': re, 'shlex': shlex, 'subprocess': subprocess, '_host_arch': lambda: 'amd64'}
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns['_patch_cloudtak_compose_ports']


def _run(tmp_path, text, fname='docker-compose.yml'):
    patch = _load('_CT_MEDIA_STREAM_PORTS', '_cloudtak_media_listen_patch', '_patch_cloudtak_compose_ports')
    (tmp_path / fname).write_text(text)
    first = patch(str(tmp_path))
    out = (tmp_path / fname).read_text()
    second = patch(str(tmp_path))
    assert (tmp_path / fname).read_text() == out
    return first, second, out


def _postgis(text):
    return re.search(r'(?ms)^    postgis:\n.*?(?=^    \S|\Z)', text).group(0)


@pytest.mark.parametrize('line', [
    '127.0.0.1:5433:5432',                  # upstream CloudTAK today (unquoted)
    '"127.0.0.1:5433:5432"',
    "'127.0.0.1:5433:5432'",
    '"5433:5432"',                          # older upstream (quoted)
    '5433:5432',
    '"0.0.0.0:5433:5432"',
    '127.0.0.1:5433:5432/tcp',
    '127.0.0.1:5433:5432   # loopback only',
])
def test_postgis_publish_removed(tmp_path, line):
    first, second, out = _run(tmp_path, TEMPLATE.replace('{PORT_LINE}', line))
    assert first is True and second is False
    pg = _postgis(out)
    assert '5433' not in pg and 'ports:' not in pg
    assert 'loopback only' not in out
    # the rest of the postgis service is intact
    assert 'image: postgis/postgis:17-3.4-alpine' in pg
    assert '- POSTGRES_DB=gis' in pg
    assert 'restart: \'always\'' in pg


def test_neighbours_follow_the_port_policy(tmp_path):
    _, _, out = _run(tmp_path, TEMPLATE.replace('{PORT_LINE}', '127.0.0.1:5433:5432'))
    assert '"127.0.0.1:5000:5000"' in out            # api: Tier 3, loopback
    assert '"127.0.0.1:9002:9002"' in out            # store 9002: Tier 3, loopback
    assert '9000:9000' not in out                    # store 9000: Tier 4, removed
    assert '- .docker-garage/data:/var/lib/garage/data' in out


def test_other_5433_like_ports_are_not_touched(tmp_path):
    for line in ('127.0.0.1:5433:54320', '127.0.0.1:15433:5432', '127.0.0.1:5434:5432'):
        text = TEMPLATE.replace('{PORT_LINE}', line)
        _, _, out = _run(tmp_path, text)
        assert line in _postgis(out), line


def test_compose_yaml_name_is_patched_too(tmp_path):
    first, second, out = _run(tmp_path, TEMPLATE.replace('{PORT_LINE}', '127.0.0.1:5433:5432'), fname='compose.yaml')
    assert first is True and second is False
    assert '5433' not in out


def test_already_unpublished_is_a_no_op(tmp_path):
    text = TEMPLATE.replace('        ports:\n            - {PORT_LINE}\n', '')
    text = text.replace('"5000:5000"', '"127.0.0.1:5000:5000"').replace('"9000:9000"\n            - ', '')
    text = text.replace('"9002:9002"', '"127.0.0.1:9002:9002"')
    first, second, out = _run(tmp_path, text)
    assert first is False and second is False
    assert out == text
