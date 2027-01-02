# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Synthetic FMV (ops #2463): KLV encoder, transport-stream muxer, camera geometry, playout.

The packets are read back with a decoder written here from the ST 0601 text, and with `stanag4609`
(PyPI) and mediamtx-installer's klv-to-cot.py when they are present (STANAG4609 installed, KLV_TO_COT=path).
Proof test: test_the_picture_shows_the_place_the_metadata_names renders a map whose colors are
positions and compares pixels with KLV. It needs Chromium and CesiumJS (FMV_CHROMIUM, FMV_CESIUM) and is
skipped without them.
"""
import importlib.util
import io
import json
import math
import os
import pathlib
import re
import shutil
import socket
import struct
import subprocess
import sys
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / 'simulator'))

from engine import asset as pl, scenario as sc  # noqa: E402
from fmv import ao, klv, make, pose, render, tsmux  # noqa: E402

PRESET = REPO / 'simulator' / 'scenarios' / 'drone-patrol.json'


@pytest.fixture(scope='module')
def pack(tmp_path_factory):
    return ao.fictional(str(tmp_path_factory.mktemp('pack')), pixels=64, grid=33)


@pytest.fixture(scope='module')
def doc():
    return sc.validate_bytes(PRESET.read_bytes())


# ── a decoder that shares nothing with klv.py ─────────────────────────────────

def decode(pkt):
    assert pkt[:16].hex() == '060e2b34020b01010e01030101000000'
    n, i = pkt[16], 17
    if n & 0x80:
        i, n = 17 + (n & 0x7F), int.from_bytes(pkt[17:17 + (n & 0x7F)], 'big')
    assert i + n == len(pkt)
    tags, order = {}, []
    while i < len(pkt):
        tag, size = pkt[i], pkt[i + 1]
        assert tag < 128 and size < 128
        tags[tag] = pkt[i + 2:i + 2 + size]
        order.append(tag)
        i += 2 + size
    total = 0
    for k, b in enumerate(pkt[:-2]):
        total = (total + (b << 8 if k % 2 == 0 else b)) & 0xFFFF
    assert total == int.from_bytes(tags[1], 'big')
    assert order[0] == 2 and order[-1] == 1 and len(set(order)) == len(order)
    return tags


def s32(b, limit):
    return struct.unpack('>i', b)[0] * limit / 0x7FFFFFFF


def u16(b, lo, hi):
    return lo + struct.unpack('>H', b)[0] * (hi - lo) / 65535


def meters(a, b):
    from engine import geo
    return geo.gc_distance_m(*a, *b)


# ── KLV ───────────────────────────────────────────────────────────────────────

def test_a_packet_carries_the_fields_and_says_it_is_simulated():
    t = decode(klv.encode({'time_us': 1797987360123456, 'mission': 'uas1', 'lat': 34.05, 'lon': -117.25, 'alt_msl': 451.0,
                           'alt_hae': 420.0, 'heading': 271.5, 'hfov': 45.0, 'rel_elevation': -30.0, 'center_lat': 34.051,
                           'center_lon': -117.251, 'corners': [(34.052, -117.252), (34.052, -117.25), (34.0505, -117.25), (34.0505, -117.252)]}))
    assert int.from_bytes(t[2], 'big') == 1797987360123456
    assert t[3] == b'SIM-uas1' and t[10] == b'SIMULATED'
    assert abs(s32(t[13], 90) - 34.05) < 1e-7 and abs(s32(t[14], 180) + 117.25) < 1e-7
    assert abs(u16(t[15], -900, 19000) - 451) < 0.2 and abs(u16(t[75], -900, 19000) - 420) < 0.2
    assert abs(u16(t[5], 0, 360) - 271.5) < 0.01 and abs(u16(t[16], 0, 180) - 45) < 0.01
    assert abs(s32(t[19], 180) + 30) < 1e-6
    assert abs(s32(t[82], 90) - 34.052) < 1e-7 and abs(s32(t[89], 180) + 117.252) < 1e-7
    assert abs(struct.unpack('>h', t[26])[0] * 0.075 / 32767 - 0.001) < 3e-6


def test_nobody_can_remove_the_simulated_mark():
    for m in (None, '', 'REAL', 'SIM-x'):
        t = decode(klv.encode({'time_us': 1, 'mission': m, 'platform': 'MQ-9'}))
        assert t[3].startswith(b'SIM-') and not t[3].startswith(b'SIM-SIM-') and t[10] == b'SIMULATED'


def test_out_of_range_values_are_limited_and_never_the_error_code():
    t = decode(klv.encode({'time_us': 1, 'lat': -95.0, 'lon': -180.0, 'alt_msl': 99999, 'pitch': -40.0, 'heading': -10.0}))
    assert t[13] != b'\x80\0\0\0' and t[14] != b'\x80\0\0\0' and t[6] != b'\x80\0'
    assert t[15] == b'\xff\xff' and abs(u16(t[5], 0, 360) - 350) < 0.01


def test_far_corners_leave_out_the_offsets_and_keep_the_full_positions():
    t = decode(klv.encode({'time_us': 1, 'center_lat': 34.0, 'center_lon': -117.0, 'corners': [(34.2, -117), (34, -117), (34, -117), (34, -117)]}))
    assert 26 not in t and abs(s32(t[82], 90) - 34.2) < 1e-6


# ── transport stream ──────────────────────────────────────────────────────────

def _video_ts(frames=30, fps=30, gap=3):
    """A tiny hand-made transport stream: PAT, PMT and one PES for each frame."""
    def section(pid, body):
        s = body[:1] + struct.pack('>H', 0xB000 | (len(body) - 3 + 4)) + body[3:]
        s = b'\0' + s + struct.pack('>I', tsmux.crc32(s))
        return struct.pack('>BHB', 0x47, 0x4000 | pid, 0x10) + s + b'\xff' * (184 - len(s))
    out = [section(0, b'\0\0\0\0\1\xc1\0\0' + struct.pack('>HH', 1, 0xF000)),
           section(0x1000, b'\2\0\0\0\1\xc1\0\0' + struct.pack('>HHBHH', 0xE100, 0xF000, 0x1B, 0xE100, 0xF000))]
    cc = 0
    for n in range(frames):
        pes = bytearray(tsmux.klv_pes(b'\xab' * 300, 126000 + n * 90000 // fps))
        pes[3] = 0xE0
        rows, cc = tsmux.packetize(0x100, bytes(pes), cc)
        out += rows
    return b''.join(out)


def _klv_track(path):
    rows = pathlib.Path(path).read_bytes()
    rows = [rows[i:i + 188] for i in range(0, len(rows), 188)]
    out, cc = [], None
    for p in rows:
        assert p[0] == 0x47 and len(p) == 188
        if tsmux.pid_of(p) != tsmux.KLV_PID:
            continue
        assert cc is None or p[3] & 15 == (cc + 1) & 15, 'continuity counter'
        cc = p[3] & 15
        if p[1] & 0x40:
            out.append([tsmux.pes_pts(p), tsmux.payload(p)])
        else:
            out[-1][1] += tsmux.payload(p)
    for r in out:
        assert r[1][:4] == b'\0\0\1\xbd' and struct.unpack('>H', r[1][4:6])[0] == len(r[1]) - 6
        r[1] = r[1][14:]
    return out


def test_every_packet_goes_in_on_the_video_clock(tmp_path):
    (tmp_path / 'v.ts').write_bytes(_video_ts())
    want = [(n / 10, klv.encode({'time_us': n, 'mission': 'x' * 100 * (n % 2)})) for n in range(10)]
    assert tsmux.add_klv(str(tmp_path / 'v.ts'), str(tmp_path / 'a.ts'), want) == 10
    got = _klv_track(tmp_path / 'a.ts')
    assert [g[1] for g in got] == [w[1] for w in want]
    assert [g[0] for g in got] == [126000 + n * 9000 for n in range(10)]


def test_the_program_table_names_the_klv_stream(tmp_path):
    (tmp_path / 'v.ts').write_bytes(_video_ts())
    tsmux.add_klv(str(tmp_path / 'v.ts'), str(tmp_path / 'a.ts'), [])
    pmt = tsmux.payload((tmp_path / 'a.ts').read_bytes()[188:376])
    n = struct.unpack('>H', pmt[2:4])[0] & 0xFFF
    sec = pmt[1:4 + n]
    assert tsmux.crc32(sec) == 0 and sec.endswith(bytes([0x06]) + struct.pack('>HH', 0xE000 | tsmux.KLV_PID, 0xF006) + b'\x05\x04KLVA' + sec[-4:])


def test_packets_of_every_size_are_stuffed_right():
    for n in range(1, 400):
        rows, _ = tsmux.packetize(0x1F0, bytes(range(1, 256)) * 2 if n == 0 else b'\x5a' * n, 0)
        assert all(len(r) == 188 for r in rows) and b''.join(map(tsmux.payload, rows)) == b'\x5a' * n, n


def test_a_damaged_video_is_refused(tmp_path):
    (tmp_path / 'v.ts').write_bytes(b'\x47' + b'x' * 300)
    with pytest.raises(ValueError):
        tsmux.add_klv(str(tmp_path / 'v.ts'), str(tmp_path / 'a.ts'), [])


# ── map pack ──────────────────────────────────────────────────────────────────

def test_a_changed_pack_is_refused(tmp_path, pack):
    d = tmp_path / 'p'
    shutil.copytree(pack.folder, d)
    ao.Pack(str(d))
    (d / 'terrain.f32').write_bytes(b'\0' * (33 * 33 * 4))
    with pytest.raises(ao.PackError):
        ao.Pack(str(d))
    m = json.loads((pathlib.Path(pack.folder) / 'manifest.json').read_text())
    for change in ({'imagery': '../../etc/passwd'}, {'geoid_m': 'x'}, {'terrain': {'rows': 1e9, 'cols': 2}},
                   {'bounds': {**m['bounds'], 'west': 0}}):
        (d / 'manifest.json').write_text(json.dumps({**m, **change}))
        with pytest.raises(ao.PackError):
            ao.Pack(str(d))


# ── camera ────────────────────────────────────────────────────────────────────

def test_earth_math_round_trip():
    for p in ((34.0, -117.0, 420.0), (-61.5, 179.9, 9000.0), (0.0, 0.0, -20.0), (84.0, 10.0, 3000.0)):
        q = pose.geodetic(*pose.ecef(*p))
        assert abs(q[0] - p[0]) < 1e-9 and abs(q[1] - p[1]) < 1e-9 and abs(q[2] - p[2]) < 1e-3


def test_straight_down_and_45_degrees(pack):
    lat, lon = pack.center
    g = pack.hae(lat, lon)
    la, lo, h, s = pose.hit(pack, lat, lon, g + 200, pose.look(0, -90, 0, 0))
    assert meters((la, lo), (lat, lon)) < 0.01 and abs(s - 200) < 0.1 and abs(h - g) < 0.1
    flat = ao.Pack(pack.folder)
    flat.grid = type(flat.grid)('f', [100.0] * len(flat.grid))
    la, lo, h, s = pose.hit(flat, lat, lon, 400.0, pose.look(90, -45, 0, 0))
    assert lo > lon and abs(meters((la, lo), (lat, lon)) - 300) < 1.5 and abs(s - 300 * math.sqrt(2)) < 0.5
    assert pose.hit(flat, lat, lon, 400.0, pose.look(90, 5, 0, 0)) is None


def test_the_flight_is_the_engines_flight(doc, pack):
    """The positions are the ones the engine's own Entity gives for the same path."""
    import random
    from engine import geo, sim
    poses = pose.flight(doc, 'uas1', pack.center, 60, 30)
    e = sim.Entity(next(x for x in doc['entities'] if x['id'] == 'uas1'), 'u', random.Random(5), {})
    for n in range(300):
        e.advance(0.2, (n + 1) * 0.2, random.Random(5))
        if n % 25 == 24 and n < 299:
            p = poses[(n + 1) * 6]
            assert meters((p['lat'], p['lon']), geo.to_latlon(pack.center, *e.pos)) < 3.0


def test_the_camera_turns_and_never_jumps(doc, pack):
    poses = pose.flight(doc, 'uas1', pack.center, 120, 30)
    for a, b in zip(poses, poses[1:]):
        assert abs((b['azimuth'] - a['azimuth'] + 180) % 360 - 180) <= pose.TURN_DEG_S / 30 + 1e-6
    assert len({round(p['azimuth']) for p in poses}) > 20


def test_default_length_is_one_lap(doc):
    assert abs(pose.one_lap({'kind': 'orbit', 'radius_m': 100, 'speed_mps': 10}) - 62.83) < 0.01
    path = next(x for x in doc['entities'] if x['id'] == 'uas1')['path']
    p = pose.flight(doc, 'uas1', (34.0, -117.0), pose.one_lap(path) + 1, 10)
    assert meters((p[0]['lat'], p[0]['lon']), (p[round(pose.one_lap(path) * 10)]['lat'], p[round(pose.one_lap(path) * 10)]['lon'])) < 15


def test_impossible_flights_stop_before_the_render(doc, pack):
    with pytest.raises(ValueError, match='under the ground'):
        make.plan(doc, 'uas1', pack, pack.center, 5, 10, 'hae')          # 120 m above the ellipsoid, ground is near 370 m
    with pytest.raises(ValueError, match='leaves the map pack'):
        make.plan(doc, 'uas1', pack, (34.017, -117.0), 5, 10, 'ground')
    with pytest.raises(ValueError, match='no unit'):
        make.plan(doc, 'nope', pack, pack.center, 5, 10, 'ground')
    with pytest.raises(ValueError, match='no sensor'):
        make.plan(doc, 'gcs', pack, pack.center, 5, 10, 'ground')


def test_all_tags_of_the_plan_are_in_every_packet(doc, pack):
    poses = make.plan(doc, 'uas1', pack, pack.center, 20, 30, 'ground')
    rows = make.metadata(pack, poses, 30, 1280, 720, 'sim-x', 1.7e9)
    assert len(rows) == 200
    need = {2, 3, 5, 6, 7, 10, 13, 14, 15, 16, 17, 18, 19, 21, 23, 24, 25, 65, *range(26, 34), *range(82, 90)}
    for (t, pkt), p in zip(rows, poses[::3]):
        d = decode(pkt)
        assert need <= set(d)
        assert meters((s32(d[13], 90), s32(d[14], 180)), (p['lat'], p['lon'])) < 0.1
        assert int.from_bytes(d[2], 'big') == round((1.7e9 + t) * 1e6)
    _outside_decoders(rows, poses[::3])


def _outside_decoders(rows, poses):
    if os.environ.get('KLV_TO_COT'):
        spec = importlib.util.spec_from_file_location('klv_to_cot', os.environ['KLV_TO_COT'])
        k = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(k)
        for (_t, pkt), p in zip(rows, poses):
            assert k._checksum_ok(pkt)
            n, i = k._ber_len(pkt, 16)
            got = k._to_sample(k._parse_local_set(pkt[i:i + n]))
            assert meters((got['platform']['lat'], got['platform']['lon']), (p['lat'], p['lon'])) < 0.2
            assert abs(got['sensor']['rel_el_deg'] - p['elevation']) < 1e-3
    if importlib.util.find_spec('stanag4609'):
        import stanag4609
        packets = list(stanag4609.iter_klv(io.BytesIO(b''.join(r[1] for r in rows))))
        assert len(packets) == len(rows)
        for pk in packets:
            got = stanag4609.decode_uas_local_set(pk)            # strict: checksum, time stamp and version are checked
            assert not got.issues, got.issues


# ── playout in the engine ─────────────────────────────────────────────────────

def _doc(**v):
    d = json.loads(PRESET.read_text())
    next(e for e in d['entities'] if e.get('video'))['video'].update(v)
    return json.dumps(d).encode()


def test_a_scenario_may_name_a_video_and_old_ones_still_work():
    assert [e['video'] for e in sc.validate_bytes(PRESET.read_bytes())['entities'] if e['video']] == [{'stream': 'uas1'}]
    d = sc.validate_bytes(_doc(asset='sim-uas1'))
    assert next(e for e in d['entities'] if e['video'])['video'] == {'stream': 'uas1', 'asset': 'sim-uas1'}
    for bad in ('../x', 'a/b', 'A', '', '-x', 'x.ts', 5):
        with pytest.raises(sc.ScenarioError):
            sc.validate_bytes(_doc(asset=bad))


class _Proc:
    def __init__(self, argv, **kw):
        assert isinstance(argv, list) and kw['shell'] is False
        self.argv, self.dead = argv, False
        self.preset = os.read(kw['pass_fds'][0], 999).decode() if 'pass_fds' in kw else None

    def poll(self):
        return 0 if self.dead else None

    def terminate(self):
        self.dead = True

    def wait(self, timeout=None):
        return 0


def _pubs(tmp_path, srt='srt://host.docker.internal:8890'):
    procs, logs = [], []
    p = pl.AssetPublishers('rtsp://host.docker.internal:8554', 'simulator', 's3cret', logs.append, asset_dir=str(tmp_path), srt=srt,
                         popen=lambda a, **k: procs.append(_Proc(a, **k)) or procs[-1])
    return p, procs, logs


def test_the_video_is_copied_over_srt_with_its_metadata(tmp_path):
    (tmp_path / 'sim-uas1.ts').write_bytes(b'x')
    p, procs, logs = _pubs(tmp_path)
    assert p.ensure('uas1', 'sim-uas1')
    a = procs[0].argv
    assert a[a.index('-i') + 1] == str(tmp_path / 'sim-uas1.ts') and a[a.index('-stream_loop') + 1] == '-1'
    assert a[a.index('-c') + 1] == 'copy' and '0:d?' in a and '-copy_unknown' in a
    assert a[-1] == 'srt://host.docker.internal:8890?mode=caller&pkt_size=1316'
    assert a[a.index('-fpre') + 1].startswith('/dev/fd/') and 's3cret' not in ' '.join(a)
    assert procs[0].preset == 'streamid=publish:uas1:simulator:s3cret\n'
    assert not any('s3cret' in x for x in logs) and 's3cret' not in repr(p.status())
    procs[0].dead = True                       # MediaMTX restarted: watch() has only the stream name
    p._next_try.clear()
    p.watch()
    assert len(procs) == 2 and procs[1].argv[-1] == a[-1] and procs[1].preset == procs[0].preset


def test_a_login_cannot_add_an_ffmpeg_option():
    assert pl.login_preset('uas1') == b'streamid=publish:uas1\n'
    assert pl.login_preset('uas1', 'u', 'p=a#s s') == b'streamid=publish:uas1:u:p=a#s s\n'
    for bad in ('x\nmode=listener', 'x\r', 'x\0', 'x' * 500):
        with pytest.raises(ValueError):
            pl.login_preset('uas1', 'u', bad)
    with pytest.raises(ValueError):
        pl.login_preset('../x', 'u', 'p')


def _ffmpeg_has_srt():
    f = shutil.which('ffmpeg')
    return bool(f) and ' srt' in subprocess.run([f, '-hide_banner', '-protocols'], capture_output=True, text=True).stdout


@pytest.mark.skipif(not (os.path.isdir('/proc/self/fd') and _ffmpeg_has_srt()), reason='needs Linux and ffmpeg with SRT')
def test_real_ffmpeg_sends_the_login_and_no_process_list_shows_it(tmp_path):
    ts, log = tmp_path / 'sim-uas1.ts', tmp_path / 'listener.log'
    subprocess.run(['ffmpeg', '-loglevel', 'error', '-f', 'lavfi', '-i', 'testsrc2=size=160x120:rate=10', '-t', '2',
                    '-c:v', 'mpeg2video', '-f', 'mpegts', str(ts)], check=True, timeout=60)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    with open(log, 'w') as out:
        server = subprocess.Popen(['ffmpeg', '-loglevel', 'verbose', '-nostdin', '-i', f'srt://127.0.0.1:{port}?mode=listener',
                                   '-t', '1', '-f', 'null', '-'], stdout=out, stderr=out)
    p = pl.AssetPublishers('rtsp://127.0.0.1:8554', 'simulator', 'p%4=a#ss', lambda m: None, asset_dir=str(tmp_path),
                           srt=f'srt://127.0.0.1:{port}')
    try:
        time.sleep(1)
        assert p.ensure('uas1', 'sim-uas1')
        time.sleep(1)
        pid = p._procs['uas1'].pid
        seen = pathlib.Path(f'/proc/{pid}/cmdline').read_bytes() + pathlib.Path(f'/proc/{pid}/environ').read_bytes()
        assert b'sim-uas1.ts' in seen and b'p%4=a#ss' not in seen
        assert server.wait(timeout=30) == 0, log.read_text()
    finally:
        p.stop()
        server.kill()
    assert 'accept streamid [publish:uas1:simulator:p%4=a#ss]' in log.read_text()


@pytest.mark.parametrize('make_file,srt', [(False, 'srt://h:8890'), (True, ''), (True, 'srt://h:8890?x=1')])
def test_without_the_video_or_a_way_in_the_test_picture_plays(tmp_path, make_file, srt):
    if make_file:
        (tmp_path / 'sim-uas1.ts').write_bytes(b'x')
    p, procs, logs = _pubs(tmp_path, srt)
    assert p.ensure('uas1', 'sim-uas1')
    assert 'lavfi' in procs[0].argv and any('test picture' in x for x in logs)


def test_a_link_out_of_the_folder_is_not_played(tmp_path):
    (tmp_path / 'secret').write_text('x')
    (tmp_path / 'fmv').mkdir()
    (tmp_path / 'fmv' / 'sim-a.ts').symlink_to(tmp_path / 'secret')
    assert pl.asset_file(str(tmp_path / 'fmv'), 'sim-a') is None
    assert pl.asset_file(str(tmp_path / 'fmv'), '../secret') is None


# ── the marker on the map and the video ───────────────────────────────────────

class _Clock:
    """The time the engine and the publishers see. The test moves it."""
    now = 1000.0
    time = staticmethod(time.time)

    def monotonic(self):
        return self.now

    def sleep(self, s):
        pass


class _Lane:
    exercise = False

    def __init__(self):
        self.out = []

    def send(self, xml, block=False):
        self.out.append(xml if isinstance(xml, str) else xml.decode())
        return True


SECONDS = 20.0


@pytest.fixture
def flown(tmp_path, monkeypatch, doc, pack):
    """fly(seconds): the real run loop steps with a 20 s video of uas1, on a clock the test owns."""
    from engine import sim
    clock = _Clock()
    for m in (pl, pl.video, sim):
        monkeypatch.setattr(m, 'time', clock, raising=False)
    poses = make.plan(doc, 'uas1', pack, pack.center, SECONDS, 30, 'ground')
    side = {'unit': 'uas1', 'center': list(pack.center), 'seconds': SECONDS, 'track': make.track(poses, 30)}
    (tmp_path / 'sim-uas1.ts').write_bytes(b'x')
    (tmp_path / 'sim-uas1.json').write_text(json.dumps(side))

    class Flown:
        def __init__(self):
            self.pubs, self.procs, self.logs = _pubs(tmp_path)
            self.poses, self.clock, self.side, self.folder = poses, clock, side, tmp_path
            self.raw = _doc(asset='sim-uas1')
            self.build()

        def build(self, center=pack.center, tempo=1.0, duration=600):
            d = sc.validate_bytes(self.raw)
            d['duration_s'], d['loop'] = duration, True
            self.lane = _Lane()
            self.run = sim.Run(d, {'center': center, 'tempo': tempo, 'loop': None, 'params': {'max_msgs_per_sec': 50}},
                               {k: self.lane for k in ('1', '2', '3')}, self.logs.append, 'rtsp://stream.x:8554', publishers=self.pubs)
            self.unit = self.run.by_id['uas1']

        def fly(self, seconds, check=None):
            r = self.run
            for _ in range(round(seconds * 10)):
                clock.now += 0.1
                r.sim_t += 0.1 * r.tempo
                r._advance(0.1 * r.tempo)
                r._emit_due()
                if check:
                    check()
                if r.sim_t >= r.duration:
                    r._reset_loop()

        def off(self):
            """Meters, height difference and camera angle between the marker and the frame that plays now."""
            t = (clock.now - self.pubs._started['uas1']) % SECONDS
            p = poses[min(len(poses) - 1, int(t * 30))]
            r, e = self.run, self.unit
            az = r._sensor_base(e) + r._beam_t(e) * e.spec['sensor']['sweep_deg_s']
            return (meters(r._ent_latlon(e), (p['lat'], p['lon'])), abs(r._ent_hae(e) - p['hae']), abs((az - p['azimuth'] + 180) % 360 - 180))
    return Flown()


@pytest.mark.parametrize('tempo,duration', [(1.0, 600), (1.0, 33), (4.0, 600)])
def test_the_marker_stays_with_the_picture(flown, tempo, duration):
    """PROOF. 20 s video: past four video loops, past scenario restarts, and with a faster scenario. Without the fix the
    marker is hundreds of meters away after the first loop."""
    flown.build(tempo=tempo, duration=duration)
    flown.fly(10)                                          # the publisher has lived long enough by now
    worst = [0.0, 0.0, 0.0]

    def check():
        worst[:] = map(max, worst, flown.off())
    flown.fly(80, check)
    assert flown.run.loops_done == (2 if duration == 33 else 0)
    assert worst[0] < 5.0 and worst[1] < 1.0 and worst[2] < 15.0, worst
    # and the same on the wire
    lat, lon, hae = (float(re.search(rf' {k}=[\'"]([-\d.]+)', [x for x in flown.lane.out if '-uas1"' in x or "-uas1'" in x][-1]).group(1)) for k in ('lat', 'lon', 'hae'))
    assert min(meters((lat, lon), (p['lat'], p['lon'])) for p in flown.poses) < 5.0 and hae > flown.unit.spec['hae_m'] + 100


@pytest.mark.parametrize('sweep,old_video', [(0, False), (6, False), (0, True)])
def test_the_picture_and_the_cone_look_at_the_orbit_center(flown, pack, sweep, old_video):
    """PROOF. `aim: orbit_center`: the video looks at the center too, and the cone on the wire is the video's. A video
    made before the engine knew `aim` looks along the heading, so its cone does the same."""
    from engine import geo
    d = json.loads(flown.raw)
    u = next(e for e in d['entities'] if e['id'] == 'uas1')
    u['path'] = {'kind': 'orbit', 'center': [50, -30], 'radius_m': 400, 'speed_mps': 20}
    u['sensor'].update(aim='orbit_center', sweep_deg_s=sweep)
    flown.raw = json.dumps(d).encode()
    flown.poses[:] = make.plan(sc.validate_bytes(flown.raw), 'uas1', pack, pack.center, SECONDS, 30, 'ground')
    mid = geo.to_latlon(pack.center, 50, -30)
    for p in flown.poses[::50]:
        to_mid = geo.gc_bearing_deg(p['lat'], p['lon'], *mid)
        assert abs((p['azimuth'] - sweep * p['t'] - to_mid + 180) % 360 - 180) < 0.5
    rows = make.track(flown.poses, 30)
    flown.side['track'] = [r[:5] for r in rows] if old_video else rows
    (flown.folder / 'sim-uas1.json').write_text(json.dumps(flown.side))
    flown.build()
    flown.fly(10)
    worst = [0.0]

    def check():
        flown.run._emit_pli(flown.unit)
        cone = float(re.search(r'<sensor[^>]* azimuth=[\'"]([-\d.]+)', flown.lane.out[-1]).group(1))
        p = flown.poses[min(len(flown.poses) - 1, int((flown.clock.now - flown.pubs._started['uas1']) % SECONDS * 30))]
        want = p['heading'] if old_video else p['azimuth']
        worst[0] = max(worst[0], abs((cone - want + 180) % 360 - 180))
    flown.fly(50, check)
    assert worst[0] < 3.0, worst


def test_a_pause_and_a_new_publisher_keep_them_together(flown):
    flown.fly(12)
    flown.clock.now += 41.3                                # paused: the run loop does nothing, the video plays on
    flown.fly(0.1)
    assert flown.off()[0] < 5.0
    flown.procs[0].dead = True                             # MediaMTX restarted
    before = flown.run._ent_latlon(flown.unit)
    flown.fly(1)
    assert meters(before, flown.run._ent_latlon(flown.unit)) < 40          # no jump while it is away
    flown.pubs.watch()
    assert len(flown.procs) == 2
    flown.fly(6)
    assert flown.off()[0] < 5.0


def _alone(flown):
    """The place the unit has when nothing but the engine's own motion moves it."""
    return meters(flown.run._latlon(flown.unit.pos), flown.run._ent_latlon(flown.unit)) == 0 and flown.unit.abs_hae is None and flown.unit.video_t is None


@pytest.mark.parametrize('why', ['refused', 'no file', 'old video', 'other unit', 'other center', 'no publisher'])
def test_without_a_fitting_video_the_unit_moves_by_itself(flown, why):
    if why == 'no file':
        (flown.folder / 'sim-uas1.ts').unlink()
    if why in ('old video', 'other unit'):
        s = dict(flown.side, unit='uas2') if why == 'other unit' else {k: v for k, v in flown.side.items() if k != 'track'}
        (flown.folder / 'sim-uas1.json').write_text(json.dumps(s))
    if why == 'other center':
        flown.build(center=(flown.run.center[0] + 0.01, flown.run.center[1]))
    if why == 'no publisher':
        flown.run.publishers = None

    def check():
        if why == 'refused':
            for p in flown.procs:
                p.dead = True
            flown.pubs.watch()
        assert _alone(flown)
    flown.fly(100, check)
    assert flown.unit.speed > 0 and flown.unit.spec['hae_m'] == 120
    assert sum('flight data' in x for x in flown.logs) == (why == 'old video')
    assert sum('was made for the center' in x for x in flown.logs) == (why == 'other center')


@pytest.mark.parametrize('cmd', [{'op': 'alt', 'hae_m': 900}, {'op': 'hold'}, {'op': 'orbit', 'radius_m': 200, 'speed_mps': 20}])
def test_the_director_takes_the_unit_from_its_video(flown, cmd):
    flown.fly(30)
    here, high = flown.run._ent_latlon(flown.unit), flown.run._ent_hae(flown.unit)
    r = flown.run
    r._apply(sc.validate_cmd({**cmd, 'id': 'uas1'}, r._plane, set(r.by_id), set(), {'1'}, r.doc['defaults']))
    assert meters(here, flown.run._ent_latlon(flown.unit)) < 0.5                    # no jump
    assert flown.run._ent_hae(flown.unit) == pytest.approx(cmd.get('hae_m', high))
    flown.fly(8)
    assert _alone(flown) and flown.unit.video_free
    assert meters(here, flown.run._ent_latlon(flown.unit)) < (1 if cmd['op'] == 'hold' else 8 * 45)


def test_a_wrong_flight_file_is_not_used(tmp_path):
    (tmp_path / 'sim-a.ts').write_bytes(b'x')
    good = {'unit': 'uas1', 'center': [34.0, -117.0], 'seconds': 2.0, 'track': [[0, 34.0, -117.0, 500, 359], [1, 34.001, -117.0, 510, 1], [1.9, 34.002, -117, 520, 5]]}

    def load(text):
        (tmp_path / 'sim-a.json').write_text(text)
        return pl.load_track(str(tmp_path), 'sim-a')
    t = load(json.dumps(good))
    lat, lon, hae, heading, speed, look = pl.track_at(t, 0.5)
    assert (round(lat, 5), round(lon, 5), hae, heading % 360, look % 360) == (34.0005, -117.0, 505, 0, 0) and 110 < speed < 112
    assert pl.track_at(t, 1.99)[:3] == pytest.approx((34.002, -117, 520)) and pl.track_at(dict(t, rows=t['rows'][:1]), 1.0)[4] == 0
    r = good['track']
    for bad in ({'track': []}, {'track': None}, {'track': [r[1], r[0]]}, {'track': [r[1]]}, {'track': [r[0], r[0]]}, {'track': [r[0][:4]]}, {'track': [r[0] + [361]]}, {'track': [r[0] + [None]]}, {'track': [r[0] + [1, 2]]}, {'track': [[0, 91, 0, 0, 0]]},
                {'track': [[0, float('nan'), 0, 0, 0]]}, {'track': [[0, 1, 1, float('inf'), 0]]}, {'track': [[0, '1', 1, 1, 0]]}, {'track': [[0, True, 1, 1, 0]]},
                {'track': [r[0], [2.5, 34, -117, 0, 0]]}, {'track': [r[0]] * 10001}, {'seconds': 0}, {'seconds': 1e9}, {'unit': 7}, {'center': [1]}, {'center': 'ab'}):
        assert load(json.dumps({**good, **bad})) is None, bad
    for text in ('', '[]', '{', '[' * 100000, json.dumps(good) + ' ' * pl.TRACK_MAX_BYTES):
        assert load(text) is None
    (tmp_path / 'other').write_text(json.dumps(good))
    (tmp_path / 'sim-a.json').unlink()
    (tmp_path / 'sim-a.json').symlink_to(tmp_path / 'other')
    assert pl.load_track(str(tmp_path), 'sim-a') is None and pl.load_track(str(tmp_path), '../sim-a') is None


# ── image ─────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('kernel', ('allows', 'refuses', 'not Linux'))
def test_the_render_steps_back_before_it_starts(monkeypatch, tmp_path, kernel):
    did = []

    def policy(pid, kind, param):
        if kernel == 'refuses':
            raise PermissionError(1, 'no')
        did.append(('policy', pid, kind))
    monkeypatch.setattr(os, 'SCHED_IDLE', 5, raising=False)
    monkeypatch.setattr(os, 'sched_param', lambda n: n, raising=False)
    monkeypatch.setattr(os, 'sched_setscheduler', policy, raising=False)
    if kernel == 'not Linux':
        monkeypatch.delattr(os, 'sched_setscheduler')
    monkeypatch.setattr(os, 'nice', lambda n: did.append(('nice', n)))
    monkeypatch.setattr(ao, 'fictional', lambda d: did.append('work') or ao.Pack)
    monkeypatch.setattr(ao.Pack, 'folder', 'x', raising=False)
    assert make.main(['--fictional', str(tmp_path)]) == 0
    assert did == [('policy', 0, 5) if kernel == 'allows' else ('nice', 19), 'work']


def test_the_image_also_builds_right_without_buildx():
    """Docker without buildx ignores a heredoc body: the build passed and CesiumJS was missing."""
    for name in ('Dockerfile', 'fmv/Dockerfile'):
        text = (REPO / 'simulator' / name).read_text()
        assert '<<' not in text, name
    assert 'COPY fmv/get_cesium.py' in text and 'test -s /opt/cesium/Cesium.js' in text


def test_cesium_is_checked_before_it_is_unpacked(tmp_path):
    import base64
    import hashlib
    import tarfile

    from fmv import get_cesium

    def tgz(names):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode='w:gz') as t:
            for n in names:
                i = tarfile.TarInfo(n)
                i.size = 1
                t.addfile(i, io.BytesIO(b'x'))
        return b.getvalue(), base64.b64encode(hashlib.sha512(b.getvalue()).digest()).decode()
    pre = 'package/Build/Cesium/'
    data, sha = tgz([pre + 'Cesium.js', pre + 'Workers/a.js', pre + '../../../evil.js', 'package/LICENSE.md', 'package/Source/no.js'])
    with pytest.raises(ValueError, match='checksum'):
        get_cesium.unpack(data, str(tmp_path / 'a'))
    assert not (tmp_path / 'a').exists()
    get_cesium.unpack(data, str(tmp_path / 'b'), sha)
    assert sorted(str(f.relative_to(tmp_path)) for f in tmp_path.rglob('*') if f.is_file()) == ['b/Cesium.js', 'b/LICENSE.md', 'b/Workers/a.js']
    data, sha = tgz([pre + 'Workers/a.js'])
    with pytest.raises(ValueError, match='Cesium.js'):
        get_cesium.unpack(data, str(tmp_path / 'c'), sha)


# ── renderer ──────────────────────────────────────────────────────────────────

def test_the_page_loads_nothing_from_outside():
    for f in (REPO / 'simulator' / 'fmv' / 'page').iterdir():
        assert 'https://' not in f.read_text().replace('https://www.gnu.org', '') and 'http://' not in f.read_text(), f


@pytest.mark.skipif(not (os.path.isfile(os.path.join(render.CESIUM, 'Cesium.js')) and shutil.which(render.CHROMIUM) and shutil.which('ffmpeg')),
                    reason='needs Chromium, CesiumJS and ffmpeg')
def test_the_picture_shows_the_place_the_metadata_names(tmp_path, doc):
    """The map is painted with 32 color waves each way, so a color gives a position to about 0.5 m. Center and
    corners, on hills. Red before the canvas size fix: the corners were up to 46 m off and the center was right."""
    d, px, size = tmp_path / 'pack', 2048, 2400.0
    base = ao.fictional(str(d), size_m=size, pixels=16, grid=65)
    wave = [round(255 * (1 - abs(1 - i / px * 32 % 2))) for i in range(px)]
    ao.write_png(str(d / 'imagery.png'), px, px, (b''.join(bytes((wave[i], wave[px - 1 - j], 128)) for i in range(px)) for j in range(px)))
    p = ao.write_pack(str(d), 'waves', base.manifest['bounds'], 65, 65, base.grid, 'imagery.png', 't', 't', 't', geoid_m=-32.0)
    poses, got = make.plan(doc, 'uas1', p, p.center, 86, 1, 'ground')[::17], []
    render.frames({'width': 640, 'height': 360, 'png': True, 'bounds': p.manifest['bounds'], 'terrain': p.manifest['terrain'],
                   'geoid': p.geoid, 'imagery': p.imagery, 'attribution': '', 'look': 'color', 'reticle': False, 'label': False,
                   'poses': poses}, p.folder, lambda n, png: got.append(png))
    assert len(got) == len(poses) == 6
    b, worst = p.manifest['bounds'], 0.0
    for ps, png in zip(poses, got):
        rgb = subprocess.run(['ffmpeg', '-v', 'error', '-i', '-', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-'], input=png, capture_output=True, check=True).stdout
        f, tx = pose.view(p, ps, 640, 360), math.tan(math.radians(ps['hfov']) / 2)
        want = [(320, 180, f['center_lat'], f['center_lon'])]
        for x, y in ((40, 40), (600, 40), (600, 320), (40, 320)):
            q = pose.hit(p, ps['lat'], ps['lon'], ps['hae'], pose.look(ps['azimuth'], ps['elevation'], tx * (x + .5 - 320) / 320, tx * (179.5 - y) / 320))
            want.append((x, y, q[0], q[1]))
        for x, y, lat, lon in want:
            o = (y * 640 + x) * 3
            for f_, c in (((lon - b['west']) / (b['east'] - b['west']), rgb[o]), ((lat - b['south']) / (b['north'] - b['south']), rgb[o + 1])):
                worst = max(worst, size * min(abs((2 * m + sign * c / 255) / 32 - f_) for m in range(-1, 18) for sign in (1, -1)))
    assert worst < 2.0, f'{worst:.1f} m'
