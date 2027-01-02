# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""~/map-packs (ops #2463): what may come in, what goes out, and who may delete it."""
import io
import json
import os
import pathlib
import stat
import sys
import types
import zipfile

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from modules import map_packs as mp  # noqa: E402
from simulator.fmv import ao  # noqa: E402


@pytest.fixture
def packs(tmp_path):
    p = mp.Packs(str(tmp_path / 'map-packs'))
    ao.fictional(os.path.join(p.ready(), 'p1'), pixels=16, grid=5)
    return p


def files(packs, name='p1'):
    d = pathlib.Path(packs.folder, name)
    return {f.name: f.read_bytes() for f in d.iterdir()}


def zipped(entries):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
        for n, data in entries.items() if isinstance(entries, dict) else entries:
            z.writestr(n, data)
    b.seek(0)
    return b


def left(packs):
    return sorted(os.listdir(packs.folder))


def test_the_folder_is_private_and_the_list_says_where_the_map_comes_from(packs):
    assert stat.S_IMODE(os.stat(packs.folder).st_mode) == 0o700
    p = packs.list()[0]
    assert p['name'] == 'p1' and p['source'] and p['license'] and len(p['date']) == 10 and p['bounds']['west'] < p['center'][1] < p['bounds']['east']
    m = packs.check('p1')
    assert {'bounds', 'source', 'license', 'attribution', 'date', 'sha256'} <= set(m) and set(m['sha256']) == set(files(packs)) - {'manifest.json'}


def test_a_map_goes_out_and_comes_back_the_same(packs):
    before = files(packs)
    with packs.export('p1') as f:
        raw = f.read()
    packs.delete('p1')
    assert packs.import_zip(io.BytesIO(raw), 'other') == 'other' and files(packs, 'other') == before and left(packs) == ['other']
    d = json.loads(before['manifest.json'])
    assert packs.import_zip(zipped({**before, 'manifest.json': json.dumps({**d, 'name': 'from-manifest'})})) == 'from-manifest'
    d.pop('date')                       # a map of an older version
    assert packs.import_zip(zipped({**before, 'manifest.json': json.dumps(d)}), 'old') == 'old'


def test_an_upload_on_python_3_9_and_3_10_comes_in(packs):
    b = zipped(files(packs))
    old = types.SimpleNamespace(read=b.read, seek=b.seek, tell=b.tell)      # tempfile.SpooledTemporaryFile has no seekable() before 3.11
    assert packs.import_zip(old, 'new') == 'new' and files(packs, 'new') == files(packs)


def _bad(b):
    m = json.loads(b['manifest.json'])
    pic = m['imagery']
    man = lambda **k: {**b, 'manifest.json': json.dumps({**m, **k})}
    return {
        'path': {**b, '../x': b'1'}, 'absolute': {**b, '/etc/x': b'1'}, 'deep': {f'a/b/{n}': v for n, v in b.items()}, 'other file': {**b, 'run.sh': b'1'},
        'two places': {**{n: v for n, v in b.items() if n != 'terrain.f32'}, 'x/terrain.f32': b['terrain.f32']},
        'two pictures': {**b, 'imagery.jpg': b'\xff\xd8\xff', 'imagery.png': b'\x89PNG\r\n\x1a\n'},
        'no heights': {n: v for n, v in b.items() if n != 'terrain.f32'}, 'no manifest': {n: v for n, v in b.items() if n != 'manifest.json'},
        'not a picture': {**b, pic: b'<svg onload=alert(1)>'}, 'changed heights': {**b, 'terrain.f32': b['terrain.f32'][:-1] + b'\x01'},
        'bad json': {**b, 'manifest.json': b'{'}, 'list': {**b, 'manifest.json': b'[]'}, 'no license': man(license=''), 'other picture': man(imagery='../../x.png'),
        'nan bounds': man(bounds={'west': 'nan', 'south': 1, 'east': 2, 'north': 3}), 'bomb': {**b, 'manifest.json': b' ' * (mp.FILES['manifest.json'] + 1)},
    }


@pytest.mark.parametrize('what', ['path', 'absolute', 'deep', 'other file', 'two places', 'two pictures', 'no heights', 'no manifest', 'not a picture', 'changed heights',
                                  'bad json', 'list', 'no license', 'other picture', 'nan bounds', 'bomb'])
def test_a_bad_zip_is_refused_and_leaves_nothing(packs, tmp_path, what):
    z = zipped(_bad(files(packs))[what])
    for name in ('new', ''):
        z.seek(0)
        with pytest.raises(mp.Refused):
            packs.import_zip(z, name)
    assert left(packs) == ['p1'] and not packs.reserved and sorted(p.name for p in tmp_path.iterdir()) == ['map-packs']


def test_a_big_file_stops_by_its_real_size(packs, monkeypatch):
    monkeypatch.setitem(mp.FILES, 'terrain.f32', 10)
    with pytest.raises(mp.Refused, match='too big'):
        packs.import_zip(zipped(files(packs)), 'new')
    assert left(packs) == ['p1']


@pytest.mark.parametrize('raw', [b'', b'no zip', b'PK\x03\x04' + b'x' * 100])
def test_not_a_zip(packs, raw):
    with pytest.raises(mp.Refused, match='not a zip'):
        packs.import_zip(io.BytesIO(raw), 'new')


def test_names_count_and_disk(packs, monkeypatch):
    z = files(packs)
    for name in ('p1', '../x', 'A', 'a b', 'x' * 41, '.'):
        with pytest.raises(mp.Refused):
            packs.import_zip(zipped(z), name)
    monkeypatch.setattr(mp, 'MAX_PACKS', 1)
    with pytest.raises(mp.Refused, match='maps already'):
        packs.import_zip(zipped(z), 'new')
    monkeypatch.setattr(mp, 'MAX_PACKS', 20)
    monkeypatch.setattr(mp.shutil, 'disk_usage', lambda p: types.SimpleNamespace(free=10))
    with pytest.raises(mp.Refused, match='disk'):
        packs.import_zip(zipped(z), 'new')
    assert left(packs) == ['p1']


def test_what_a_stopped_download_left_is_cleaned(packs):
    os.makedirs(os.path.join(packs.folder, 'new.part'))
    os.makedirs(os.path.join(packs.folder, 'new'))
    os.symlink('/nowhere', os.path.join(packs.folder, 'other'))
    assert [p['name'] for p in packs.list()] == ['p1']
    assert packs.import_zip(zipped(files(packs)), 'new') == 'new' and packs.import_zip(zipped(files(packs)), 'other') == 'other'
    assert left(packs) == ['new', 'other', 'p1']


def test_two_jobs_cannot_make_the_same_map(packs):
    seen = []

    def make_pack(folder, name, lat, lon, km, say):
        with pytest.raises(mp.Refused, match='already'):
            packs.import_zip(zipped(files(packs)), name)
        seen.append(name)
        raise ao.PackError('no picture')
    packs._usgs = lambda: types.SimpleNamespace(make_pack=make_pack)
    with pytest.raises(ValueError, match='no picture'):
        packs.make('new', 1, 2, 3)
    assert seen == ['new'] and not packs.reserved


def test_a_damaged_map_is_named(packs):
    f = pathlib.Path(packs.folder, 'p1', 'terrain.f32')
    f.write_bytes(f.read_bytes()[:-4] + b'\0\0\x20\x41')
    for do in (packs.check, packs.export):
        with pytest.raises(mp.Refused, match='damaged'):
            do('p1')
    assert left(packs) == ['p1']


def test_only_the_files_of_a_map_are_served(packs, tmp_path):
    (tmp_path / 'secret').write_text('s')
    d = pathlib.Path(packs.folder, 'p1')
    (d / 'x.txt').write_text('x')
    assert packs.file('p1', 'terrain.f32') == str(d / 'terrain.f32')
    for name, which in (('p1', 'x.txt'), ('p1', '../../secret'), ('..', 'secret'), ('p1/..', 'manifest.json'), ('', 'manifest.json'), ('p2', 'manifest.json')):
        assert packs.file(name, which) is None
    (d / 'imagery.jpg').unlink(missing_ok=True)
    (d / 'imagery.jpg').symlink_to(tmp_path / 'secret')
    assert packs.file('p1', 'imagery.jpg') is None


def test_a_map_in_use_stays(packs):
    packs.guards['simulator'] = lambda: 'A job is running.'
    with pytest.raises(mp.Refused, match='running'):
        packs.delete('p1')
    packs.guards['simulator'] = lambda: ''
    packs.delete('p1')
    with pytest.raises(mp.Refused, match='not there'):
        packs.delete('p1')


@pytest.mark.parametrize('first,second', [('simulator', 'cesium'), ('cesium', 'simulator')])
def test_the_last_module_takes_the_maps_away(packs, first, second):
    on = {'simulator': True, 'cesium': True}
    for n in on:
        packs.users[n] = lambda n=n: on[n]
    assert packs.release(first) is False and packs.list()
    on[first] = False
    assert packs.release(second) is True and not os.path.exists(packs.folder)
    assert packs.release(second) is False
