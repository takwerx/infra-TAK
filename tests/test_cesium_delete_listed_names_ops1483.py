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
"""The Cesium Tiles page can delete every dataset folder it lists (ops #1483).

The page lists each folder that holds a tileset.json, whatever its name. Delete used to
accept only letters, digits, `_` and `-`, so a folder made by hand with a space, a dot, a
quote or brackets was listed and could not be removed. Delete now takes any one folder name
that is a direct child of the tiles folder, and nothing else.

The list function and the delete route are run with their own source from app.py, in a temp
dir, with Flask and the box stubbed out.
"""

import glob
import os
import pathlib
import re
import shutil

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

ODD_NAMES = [
    "o'brien data (old).v2",
    'two words',
    'v1.2.3',
    '[brackets] {braces}',
    'quote"double',
    '.hidden-set',
    'Ünïcode-ñame',
    '-leading-dash',
    'semi;colon&amp',
    'back\\slash',
]


def _func_src(name):
    m = re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M)
    return m.group(0) if m else ''


def _run(tmp_path):
    """Return (list_fn, delete_fn, tiles_dir) built from app.py's own source."""
    ct = tmp_path / 'cesium-tiles'
    ct.mkdir()
    ns = {
        'os': os, 're': re, 'shutil': shutil, 'glob': glob,
        '_cesium_dir': lambda: str(ct),
        'jsonify': lambda d: d,
        'load_settings': lambda: {},
    }
    for n in ('_cesium_list_datasets', 'cesium_tiles_delete'):
        src = _func_src(n)
        assert src, f'{n}() not found in app.py'
        exec(compile(src, f'app.py:{n}', 'exec'), ns)
    return ns['_cesium_list_datasets'], ns['cesium_tiles_delete'], ct


def _make(ct, name):
    d = ct / name
    d.mkdir()
    (d / 'tileset.json').write_text('{}')
    (d / 'sub').mkdir()
    (d / 'sub' / 'a.b3dm').write_bytes(b'x')
    return d


def _names(lst):
    return sorted(d['name'] for d in lst({}))


@pytest.mark.parametrize('name', ODD_NAMES)
def test_every_listed_name_can_be_deleted(tmp_path, name):
    lst, delete, ct = _run(tmp_path)
    keep = _make(ct, 'plain-keep')
    odd = _make(ct, name)
    assert name in _names(lst)                       # the page lists it
    res = delete(name)
    assert res['success'] is True, res               # and Delete removes it
    assert not odd.exists()
    assert keep.is_dir() and (keep / 'tileset.json').exists()   # no neighbour touched
    assert name not in [d['name'] for d in res['datasets']]


def test_safe_names_still_delete(tmp_path):
    lst, delete, ct = _run(tmp_path)
    d = _make(ct, 'City_3D-tiles2')
    assert delete('City_3D-tiles2')['success'] is True
    assert not d.exists()


def test_missing_name_says_not_found(tmp_path):
    _, delete, ct = _run(tmp_path)
    res = delete('nope')
    assert res['success'] is False and res['error'] == 'Dataset not found'


@pytest.mark.parametrize('name', ['', '.', '..', '../x', 'a/b', '/etc', '..\x00', 'x\x00y',
                                  './', '../cesium-tiles'])
def test_hostile_names_are_refused_and_nothing_goes(tmp_path, name):
    _, delete, ct = _run(tmp_path)
    keep = _make(ct, 'keep')
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'precious.txt').write_text('data')
    (tmp_path / 'x').mkdir()
    res = delete(name)
    assert res['success'] is False, res
    assert ct.is_dir() and keep.is_dir()
    assert (outside / 'precious.txt').read_text() == 'data'
    assert (tmp_path / 'x').is_dir()


def test_symlink_is_removed_but_never_followed(tmp_path):
    _, delete, ct = _run(tmp_path)
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'tileset.json').write_text('{}')
    (outside / 'precious.txt').write_text('data')
    os.symlink(outside, ct / 'link set')
    res = delete('link set')
    assert res['success'] is True, res
    assert not os.path.lexists(ct / 'link set')
    assert (outside / 'precious.txt').read_text() == 'data'      # target untouched
    assert (outside / 'tileset.json').exists()


def test_tiles_dir_that_is_itself_a_link_still_works(tmp_path):
    """An operator who moved ~/cesium-tiles to a bigger disk and linked it back."""
    real = tmp_path / 'bigdisk'
    real.mkdir()
    _, delete, ct = _run(tmp_path)
    ct.rmdir()
    os.symlink(real, ct)
    d = _make(real, 'my set')
    assert delete('my set')['success'] is True
    assert not d.exists() and real.is_dir()


def test_failure_to_remove_answers_json_not_a_500(tmp_path, monkeypatch):
    _, delete, ct = _run(tmp_path)
    d = _make(ct, 'locked set')

    def boom(path, *a, **k):
        raise PermissionError(13, 'Permission denied', str(path))

    monkeypatch.setattr(shutil, 'rmtree', boom)
    res = delete('locked set')
    assert res['success'] is False
    assert res['error'].startswith('Could not delete')
    assert 'Permission' not in res['error'] and str(tmp_path) not in res['error']
    assert d.exists()


def test_route_and_page_still_wired():
    """The route keeps its login guard and its URL; the page still calls it."""
    m = re.search(r"@app\.route\('/api/cesium-tiles/datasets/<name>', methods=\['DELETE'\]\)\n@login_required\ndef cesium_tiles_delete\(", APP)
    assert m, 'delete route lost its @login_required or URL'
    tpl = (REPO / 'templates' / 'cesium_tiles.html').read_text(encoding='utf-8')
    assert "'/api/cesium-tiles/datasets/'+encodeURIComponent(name)" in tpl
