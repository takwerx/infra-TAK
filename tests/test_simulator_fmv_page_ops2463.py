# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Synthetic drone video on the Simulator page (ops #2463): the API, the job rules and the USGS map download.

No network: the USGS answers here are made by hand after the ArcGIS REST documentation. A real answer was not seen."""
import json
import pathlib
import struct
import subprocess
import sys
import time
import types
import urllib.error
import urllib.parse
import zlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from modules import map_packs, simulator_fmv as sf  # noqa: E402
from simulator.engine import scenario as sc  # noqa: E402
from simulator.fmv import ao, usgs  # noqa: E402

JPG = b'\xff\xd8\xff' + b'x' * 50000


class Box:
    def __init__(self, tmp):
        self.home = tmp / 'tak-simulator'
        (self.home / 'scenarios').mkdir(parents=True)
        for n in ('drone-patrol', 'wildfire-ia', 'load-test'):
            (self.home / 'scenarios' / f'{n}.json').write_bytes((REPO / 'simulator' / 'scenarios' / f'{n}.json').read_bytes())
        self.calls, self.rc, self.alive = [], 0, False
        self.packs = map_packs.Packs(str(tmp / 'map-packs'), usgs=lambda: usgs)
        self.f = sf.Fmv(str(self.home), str(REPO / 'simulator'), '9.9.9', self.packs, self.compose, self.docker,
                        lambda raw, name: sc.validate_bytes(raw, name, sc.MAX_STORED_BYTES))
        self.packs.guards['simulator'] = self.f.busy

    def compose(self, d, action, timeout):
        self.calls.append((pathlib.Path(d).name, action))
        return types.SimpleNamespace(returncode=self.rc, stdout='', stderr='boom' if self.rc else '')

    def docker(self, args):
        self.calls.append(('docker', ' '.join(args)))
        return types.SimpleNamespace(returncode=0, stdout='abc\n' if self.alive and args[0] == 'ps' else '', stderr='')

    def wait(self):
        for _ in range(200):
            if not self.f.work:
                return self.f.job()
            time.sleep(0.02)
        raise AssertionError('still working')

    def ready(self):
        self.f.build()
        assert self.wait()['state'] == 'idle'
        self.calls.clear()
        return self

    def pack(self, name='p1'):
        ao.fictional(str(pathlib.Path(self.packs.ready()) / name), pixels=16, grid=5)
        return self

    def video(self, name='sim-a', unit='uas1'):
        r = self.home / 'scenarios/fmv'
        r.mkdir(exist_ok=True)
        (r / f'{name}.ts').write_bytes(b'G' * 188)
        (r / f'{name}.jpg').write_bytes(JPG)
        (r / f'{name}.json').write_text(json.dumps({'name': name, 'unit': unit, 'seconds': 10, 'center': [34.0, -117.0], 'bytes': 188}))
        return self

    def job(self, **kw):
        (self.home / 'scenarios/fmv').mkdir(exist_ok=True)
        (self.home / 'scenarios/fmv/job.json').write_text(json.dumps({'state': 'running', 'at': time.time(), 'message': '5 of 10 frames', **kw}))


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def test_nothing_is_built_until_the_operator_asks(box):
    s = box.f.state()
    assert (s['image'], s['job']['state'], s['videos'], s['packs']) == ('missing', 'idle', [], []) and not box.calls
    box.pack()
    with pytest.raises(sf.Refused, match='Set up'):
        box.f.render({'name': 'a', 'scenario': 'drone-patrol', 'unit': 'uas1', 'pack': 'p1'})


def test_setup_builds_the_shipped_source_in_a_closed_container(box):
    import yaml
    box.ready()
    c = yaml.safe_load((box.home / 'fmv/docker-compose.yml').read_text())
    s = c['services']['fmv']
    assert c['name'] == 'tak-simulator-fmv' and s['image'] == 'infratak/tak-simulator-fmv:9.9.9'
    assert s['network_mode'] == 'none' and s['read_only'] is True and s['cap_drop'] == ['ALL'] and s['restart'] == 'no' and 'ports' not in s
    assert (s['cpu_shares'], s['oom_score_adj']) == (2, 1000)      # TAK Server goes first
    assert (s['mem_limit'], s['cpus']) == ('3g', 2) and s['volumes'] == ['../scenarios:/scenarios', f'{box.packs.folder}:/packs']
    assert (box.home / 'fmv/build/fmv/Dockerfile').is_file() and (box.home / 'fmv/build/engine/sim.py').is_file()
    box.f.version = '9.9.10'                 # a console update: the old image does not know the new code
    assert box.f.state()['image'] == 'missing'


def test_a_failed_build_says_why_and_is_not_ready(box):
    box.rc = 1
    box.f.build()
    j = box.wait()
    assert j['state'] == 'failed' and 'boom' in j['message'] and box.f.state()['image'] == 'missing'


def test_a_full_disk_is_refused(box, monkeypatch):
    monkeypatch.setattr(sf.shutil, 'disk_usage', lambda p: types.SimpleNamespace(free=2 * 1024 ** 3))
    with pytest.raises(sf.Refused, match='disk'):
        box.f.build()


GOOD = {'name': 'sim-a', 'scenario': 'drone-patrol', 'unit': 'uas1', 'pack': 'p1'}


def test_render_starts_one_container_with_checked_words(box):
    box.pack().ready()
    box.f.render({**GOOD, 'seconds': '20', 'size': '960x540', 'look': 'ir'})
    where, cmd = box.calls[-1]
    assert where == 'fmv' and cmd == (
        'run -d --rm --name tak-simulator-fmv fmv --status /scenarios/fmv/job.json --scenario /scenarios/drone-patrol.json --unit uas1 '
        '--pack /packs/p1 --out /scenarios/fmv --name sim-a --size 960x540 --look ir --fps 30 --seconds 20')
    assert box.f.job()['state'] == 'running' and box.f.job()['name'] == 'sim-a'
    with pytest.raises(sf.Refused, match='Another job'):
        box.f.render({**GOOD, 'name': 'sim-b'})


@pytest.mark.parametrize('bad', [{'name': 'A'}, {'name': 'a b'}, {'name': 'a --out /etc'}, {'name': ''}, {'scenario': '../x'}, {'scenario': 'nope'}, {'unit': 'gcs'},
                                 {'unit': 'uas1 --x'}, {'pack': 'p2'}, {'pack': '../..'}, {'size': '9000x9000'}, {'look': 'x'}, {'seconds': '1e9'},
                                 {'seconds': '4'}, {'seconds': '5; id'}, {'name': None}, {'scenario': 7}])
def test_bad_requests_start_nothing(box, bad):
    box.pack().ready()
    with pytest.raises(sf.Refused):
        box.f.render({**GOOD, **bad})
    assert not [c for c in box.calls if 'run ' in c[1]] and box.f.job()['state'] == 'idle'


def test_the_options_we_send_are_options_the_renderer_has():
    out = subprocess.run([sys.executable, '-m', 'fmv.make', '--help'], cwd=REPO / 'simulator', capture_output=True, text=True).stdout
    for o in ('--status', '--scenario', '--unit', '--pack', '--out', '--name', '--size', '--look', '--fps', '--seconds', '--fictional'):
        assert o in out


def test_job_that_died_and_job_that_is_only_slow(box):
    box.job(at=time.time() - 3600, name='sim-a')
    assert box.f.job()['state'] == 'failed'
    box.alive = True
    assert box.f.job()['state'] == 'running'
    box.job(state='failed', message='uas1 leaves the map pack after 12 s')
    assert box.f.job() == {'state': 'failed', 'kind': 'video', 'name': '', 'message': 'uas1 leaves the map pack after 12 s'}


def test_cancel_cleans_up(box):
    box.pack().ready()
    box.f.render(GOOD)
    (box.home / 'scenarios/fmv/sim-a.ts.part').write_text('x')
    box.f.cancel()
    assert ('docker', 'rm -f tak-simulator-fmv') in box.calls and box.f.job()['state'] == 'idle'
    assert not list((box.home / 'scenarios/fmv').glob('*.part')) and box.packs.list()


def test_use_makes_a_copy_the_engine_accepts(box):
    box.video()
    src = box.home / 'scenarios/drone-patrol.json'      # its own home location is not where the video was made
    src.write_text(json.dumps({**json.loads(src.read_text()), 'center': {'lat': 36.16, 'lon': -86.78}}))
    before = src.read_bytes()
    r = box.f.use('sim-a', 'drone-patrol', 'upload-')
    doc = sc.validate_bytes((box.home / 'scenarios' / f"{r['saved']}.json").read_bytes(), max_bytes=sc.MAX_STORED_BYTES)
    assert next(e for e in doc['entities'] if e['id'] == 'uas1')['video'] == {'stream': 'uas1', 'asset': 'sim-a'}
    assert doc['center'] == {'lat': 34.0, 'lon': -117.0} and r['center'] == [34.0, -117.0] and 'sim-a' in doc['title'] and (box.home / 'scenarios/drone-patrol.json').read_bytes() == before
    with pytest.raises(sf.Refused, match='no unit'):
        box.f.use('sim-a', 'load-test', 'upload-')
    with pytest.raises(sf.Refused):
        box.f.use('sim-z', 'drone-patrol', 'upload-')


def test_a_unit_without_a_stream_gets_one_mediamtx_lets_in(box):
    import modules.simulator as m
    d = json.loads((box.home / 'scenarios/drone-patrol.json').read_text())
    next(e for e in d['entities'] if e.get('video')).pop('video')
    (box.home / 'scenarios/x.json').write_text(json.dumps(d))
    name = 'sim-' + 'a' * 36
    box.video(name)
    s = json.loads((box.home / 'scenarios' / (box.f.use(name, 'x', 'upload-')['saved'] + '.json')).read_text())
    stream = next(e['video']['stream'] for e in s['entities'] if e.get('video'))
    import re
    assert re.fullmatch(m.SIM_PUBLISH_PATH_RE.lstrip('~'), stream), stream


def test_cameras_lists_units_that_can_look(box):
    c = {x['scenario']: [u['id'] for u in x['units']] for x in box.f.cameras()}
    assert c['drone-patrol'] == ['uas1'] and 'load-test' not in c


# ── the routes ────────────────────────────────────────────────────────────────

@pytest.fixture
def web(box):
    flask = pytest.importorskip('flask')
    app = flask.Flask('t')
    for r in sf.routes(lambda: box.f, 'upload-'):
        app.add_url_rule(r['url'], r['endpoint'], r['view'], methods=r['methods'])
    return app.test_client()


def test_routes(box, web):
    box.video().pack()
    assert web.get('/api/simulator/fmv').get_json()['videos'][0]['name'] == 'sim-a'
    assert web.get('/api/simulator/fmv/cameras').get_json()['scenarios']
    r = web.get('/api/simulator/fmv/videos/sim-a.ts')
    assert r.status_code == 200 and r.data == b'G' * 188 and 'attachment' in r.headers['Content-Disposition'] and r.headers['X-Content-Type-Options'] == 'nosniff'
    assert web.get('/api/simulator/fmv/videos/sim-a.jpg').mimetype == 'image/jpeg'
    for p in ('sim-a.json', 'sim-b.ts', '..%2f..%2fdrone-patrol.json', 'job.json', 'packs.ts'):
        assert web.get('/api/simulator/fmv/videos/' + p).status_code == 404, p
    r = web.post('/api/simulator/fmv/videos', json={'name': 'X'})
    assert r.status_code == 400 and 'lowercase' in r.get_json()['error']
    assert web.post('/api/simulator/fmv/videos', data='[1]', content_type='application/json').status_code == 400
    assert web.delete('/api/simulator/fmv/videos/sim-a').get_json() == {'ok': True} and not box.f.videos()
    assert web.delete('/api/simulator/fmv/videos/sim-a').status_code == 400
    assert web.delete('/api/simulator/fmv/maps/p1').status_code == 200 and not box.packs.list()


def test_every_route_goes_through_the_console_login():
    src = (REPO / 'modules' / '__init__.py').read_text()
    i = src.index("desc.get('extra_routes'")
    assert 'login_required' in src[i:i + 900]


# ── USGS ──────────────────────────────────────────────────────────────────────

def tiff(w, h, f, tiled=False, packing=1, order='<', bits=32):
    vals = [f(r, c) for r in range(h) for c in range(w)]
    if tiled:
        bw = bh = 128
        blocks = [b''.join(struct.pack(order + 'f', vals[r * w + c] if r < h and c < w else 0.0) for r in range(r0, r0 + bh) for c in range(c0, c0 + bw))
                  for r0 in range(0, h, bh) for c0 in range(0, w, bw)]
    else:
        bh = 7
        blocks = [struct.pack(f'{order}{len(x)}f', *x) for x in (vals[r * w:(r + bh) * w] for r in range(0, h, bh))]
    if packing != 1:
        blocks = [zlib.compress(b) for b in blocks]
    body, offs = b'', []
    for b in blocks:
        offs.append(8 + len(body))
        body += b
    arrays = 8 + len(body)
    n = len(blocks)
    body += struct.pack(f'{order}{n}I', *offs) + struct.pack(f'{order}{n}I', *map(len, blocks))
    ref = (lambda k: (arrays + 4 * n * k) if n > 1 else (offs[0], len(blocks[0]))[k])
    tags = [(256, 4, 1, w), (257, 4, 1, h), (258, 3, 1, bits), (259, 3, 1, packing), (277, 3, 1, 1), (339, 3, 1, 3)]
    tags += [(322, 3, 1, 128), (323, 3, 1, 128), (324, 4, n, ref(0)), (325, 4, n, ref(1))] if tiled else [(273, 4, n, ref(0)), (278, 3, 1, bh), (279, 4, n, ref(1))]
    ifd = struct.pack(order + 'H', len(tags))
    for t, k, c, v in sorted(tags):
        ifd += struct.pack(order + 'HHI', t, k, c) + (struct.pack(order + 'HH', v, 0) if k == 3 else struct.pack(order + 'I', v))
    return (b'II' if order == '<' else b'MM') + struct.pack(order + 'HI', 42, 8 + len(body)) + body + ifd + bytes(4)


@pytest.mark.parametrize('kw', [{}, {'tiled': True}, {'packing': 8}, {'tiled': True, 'packing': 32946}, {'order': '>'}])
def test_heights_are_read(kw):
    f = lambda r, c: r * 1000.0 + c
    assert list(usgs.read_float_tiff(tiff(150, 140, f, **kw), 150, 140)) == [f(r, c) for r in range(140) for c in range(150)]


@pytest.mark.parametrize('data', [b'', b'<html>no</html>', tiff(20, 20, lambda r, c: 1.0, packing=5), tiff(20, 20, lambda r, c: 1.0, bits=16), tiff(20, 20, lambda r, c: 1.0)[:300],
                                  tiff(21, 20, lambda r, c: 1.0)])
def test_heights_we_cannot_read_are_refused(data):
    with pytest.raises(ao.PackError):
        usgs.read_float_tiff(data, 20, 20)


class Usgs:
    def __init__(self, height=lambda r, c: 300.0 + r, pic=JPG, geoid=b'{"geoidHeight": -32.5}', shift=0.0, host=None):
        self.height, self.pic, self.geoid, self.shift, self.host, self.asked = height, pic, geoid, shift, host, []

    def __call__(self, url):
        self.asked.append(url)
        u = urllib.parse.urlsplit(url)
        q = dict(urllib.parse.parse_qsl(u.query))
        if 'geoid' in url:
            return self.geoid
        if 'exportImage' in url:
            w, s, e, n = map(float, q['bbox'].split(','))
            px = list(map(int, q['size'].split(',')))
            assert abs(px[0] / px[1] - (e - w) / (n - s)) < 0.02          # or ArcGIS would widen the area
            return json.dumps({'href': f"http://{self.host or u.netloc}/out/{px[0]}x{px[1]}.{q['format']}", 'width': px[0], 'height': px[1],
                               'extent': {'xmin': w + self.shift, 'ymin': s, 'xmax': e, 'ymax': n, 'spatialReference': {'wkid': 4326}}}).encode()
        assert u.scheme == 'https'
        if url.endswith('jpg'):
            return self.pic
        return tiff(*map(int, u.path.rsplit('/', 1)[1].split('.')[0].split('x')), self.height)


def test_a_pack_from_usgs(tmp_path):
    g = Usgs()
    p = usgs.make_pack(str(tmp_path / 'a'), 'a', 34.05, -117.25, 3, get=g)
    assert abs(p.geoid + 32.5) < 1e-9 and p.geoid_known and p.manifest['license'] == 'public domain'
    assert p.msl(p.north, p.west) == 300.0 and p.msl(p.south, p.east) == 300.0 + p.rows - 1        # north row first
    lat, lon = p.center
    assert abs(lat - 34.05) < 1e-9 and abs(lon + 117.25) < 1e-9 and sorted(f.name for f in (tmp_path / 'a').iterdir()) == ['imagery.jpg', 'manifest.json', 'terrain.f32']
    assert len(g.asked) == 5


@pytest.mark.parametrize('kw,msg', [(dict(height=lambda r, c: -3.4e38), 'United States'), (dict(pic=b'\xff\xd8\xff'), 'United States'), (dict(shift=0.01), 'different area'),
                                    (dict(host='evil.example'), 'another address')])
def test_a_bad_answer_leaves_no_pack(tmp_path, kw, msg):
    with pytest.raises(ao.PackError, match=msg):
        usgs.make_pack(str(tmp_path / 'a'), 'a', 34.05, -117.25, 3, get=Usgs(**kw))
    assert not list(tmp_path.iterdir())


class Flaky:
    """Usgs that fails the first `fails` calls with `err`, then answers."""
    def __init__(self, fails, err):
        self.real, self.fails, self.err, self.calls = Usgs(), fails, err, 0

    def __call__(self, url):
        self.calls += 1
        if self.calls <= self.fails:
            raise self.err(url)
        return self.real(url)


def _http(code):
    return lambda url: urllib.error.HTTPError(url, code, 'Gateway Time-out', {}, None)


@pytest.mark.parametrize('err', [_http(504), _http(503), lambda url: urllib.error.URLError(TimeoutError('timed out')), lambda url: TimeoutError('timed out')])
def test_a_busy_usgs_is_tried_again(tmp_path, err):
    # ops #2463: the first real download got 504 Gateway Time-out from the NAIP server, and one 504 stopped the whole map
    g, waits, said = Flaky(2, err), [], []
    p = usgs.make_pack(str(tmp_path / 'a'), 'a', 34.05, -117.25, 3, log=said.append, get=g, sleep=waits.append)
    assert p.manifest['license'] == 'public domain' and waits == list(usgs.RETRY_WAIT_S) and g.calls == 5 + 2
    assert sum('busy' in s for s in said) == 2


def test_usgs_busy_three_times_gives_up_with_no_pack(tmp_path):
    g, waits = Flaky(3, _http(504)), []
    with pytest.raises(ao.PackError, match='did not answer'):
        usgs.make_pack(str(tmp_path / 'a'), 'a', 34.05, -117.25, 3, get=g, sleep=waits.append)
    assert g.calls == 3 and waits == list(usgs.RETRY_WAIT_S) and not list(tmp_path.iterdir())


@pytest.mark.parametrize('err', [_http(404), _http(400), lambda url: urllib.error.URLError('Name or service not known')])
def test_a_usgs_error_that_waiting_cannot_fix_stops_at_once(tmp_path, err):
    g, waits = Flaky(1, err), []
    with pytest.raises(ao.PackError, match='did not answer'):
        usgs.make_pack(str(tmp_path / 'a'), 'a', 34.05, -117.25, 3, get=g, sleep=waits.append)
    assert g.calls == 1 and waits == [] and not list(tmp_path.iterdir())


def test_unknown_sea_level_is_said_and_not_guessed(tmp_path):
    sys.path.insert(0, str(REPO / 'simulator'))
    from fmv import ao as ao2, pose
    usgs.make_pack(str(tmp_path / 'a'), 'a', 34.05, -117.25, 3, get=Usgs(geoid=b'<html>'))
    p = ao2.Pack(str(tmp_path / 'a'))
    f = pose.view(p, {'lat': 34.05, 'lon': -117.25, 'hae': 900.0, 'heading': 0.0, 'azimuth': 0.0, 'elevation': -45.0, 'hfov': 40.0}, 1280, 720)
    assert not p.geoid_known and f['alt_hae'] is None and f['center_hae'] is None and f['alt_msl'] == 900.0


def test_the_page_downloads_a_map_in_the_background(box, monkeypatch):
    monkeypatch.setattr(usgs, 'make_pack', lambda folder, name, lat, lon, km, log, get=Usgs(), real=usgs.make_pack: real(folder, name, lat, lon, km, log, get))
    box.f.new_pack({'name': 'st-1', 'kind': 'usgs', 'lat': '34.05', 'lon': '-117.25', 'km': '2'})
    assert box.wait()['state'] == 'idle' and box.packs.list()[0]['name'] == 'st-1'
    for bad in ({'name': 'st-1'}, {'name': 'x', 'lat': 'a', 'lon': 1}, {'name': 'x', 'lat': 34, 'lon': -117, 'km': 50}, {'name': 'x', 'lat': 'nan', 'lon': 1}, {'name': '../x'}):
        with pytest.raises(sf.Refused):
            box.f.new_pack({'kind': 'usgs', **bad})
