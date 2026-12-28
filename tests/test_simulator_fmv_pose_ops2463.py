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
"""The synthetic FMV camera pose and footprint (ops #2463).

The pose comes from the scenario engine's own path. On flat ground the geometry has closed
forms: the frame center is at slant range AGL / sin(depression), and the stabilized gimbal's
ST 0601 relative angles must give back the same look when a decoder applies them to the
platform attitude.
"""

import math
import pathlib
import random

import pytest

from simulator.fmv import klv, pose

REPO = pathlib.Path(__file__).resolve().parent.parent
PATROL = REPO / 'simulator' / 'scenarios' / 'drone-patrol.json'
CENTER = (39.328, -120.183)


def _flat(h=1800.0):
    lat, lon = CENTER
    return pose.Terrain([h] * 4, 2, 2, lon - 0.05, lat - 0.05, lon + 0.05, lat + 0.05)


def test_terrain_bilinear_pixel_centers_and_edges():
    t = pose.Terrain([0.0, 10.0, 20.0, 30.0], 2, 2, 0.0, 0.0, 2.0, 2.0)   # row 0 is north
    assert t.height(1.5, 0.5) == pytest.approx(0.0)
    assert t.height(1.5, 1.5) == pytest.approx(10.0)
    assert t.height(0.5, 0.5) == pytest.approx(20.0)
    assert t.height(1.0, 1.0) == pytest.approx(15.0)
    assert t.height(5.0, -5.0) == pytest.approx(0.0)                   # outside: edge value
    with pytest.raises(ValueError):
        pose.Terrain([0.0] * 3, 2, 2, 0, 0, 1, 1)


def test_relative_angles_level_platform():
    az, el, rr = pose.relative_angles(90.0, 0.0, 0.0, 90.0, -30.0)
    assert az == pytest.approx(0.0, abs=1e-9) or az == pytest.approx(360.0)
    assert el == pytest.approx(-30.0)
    assert rr == pytest.approx(0.0, abs=1e-9) or rr == pytest.approx(360.0)


def test_relative_angles_give_back_the_look():
    rng = random.Random(2463)
    for _ in range(200):
        yaw, pitch, roll = rng.uniform(0, 360), rng.uniform(-15, 15), rng.uniform(-45, 45)
        look_az, look_el = rng.uniform(0, 360), rng.uniform(-89, -5)
        rel_az, rel_el, _ = pose.relative_angles(yaw, pitch, roll, look_az, look_el)
        got = pose.look_from_relative(yaw, pitch, roll, rel_az, rel_el)
        want = pose.look_enu(look_az, look_el)
        assert all(abs(a - b) < 1e-9 for a, b in zip(got, want))


def test_vfov_from_hfov_and_aspect():
    assert pose.vfov_for(45.0, 1280, 720) == pytest.approx(26.2310, abs=1e-3)


def test_load_scenario_takes_the_file_name():
    assert pose.load_scenario(str(PATROL))['name'] == 'drone-patrol'


@pytest.fixture(scope='module')
def flat_run():
    doc = pose.load_scenario(str(PATROL))
    return pose.timeline(doc, CENTER, _flat(), fps=30, seconds=4, start_us=1_000_000)


def test_timeline_flat_ground_geometry(flat_run):
    spec, frames = flat_run
    assert spec['id'] == 'uas1'
    assert len(frames) == 120
    hae = float(spec['hae_m'])
    el = float(spec['sensor']['elevation'])
    for f in frames:
        assert f['alt'] == pytest.approx(1800.0 + hae)
        assert f['range'] == pytest.approx(hae / math.sin(math.radians(-el)), abs=0.05)
        assert f['center'][2] == pytest.approx(1800.0)
        k = math.cos(math.radians(f['lat']))
        east = [(c[1] - f['lon']) * k for c in f['corners']]
        north = [c[0] - f['lat'] for c in f['corners']]
        a = math.radians(f['look_az'])
        fwd = [e * math.sin(a) + n * math.cos(a) for e, n in zip(east, north)]
        right = [e * math.cos(a) - n * math.sin(a) for e, n in zip(east, north)]
        ul, ur, lr, ll = range(4)
        assert fwd[ul] > fwd[ll] and fwd[ur] > fwd[lr]               # far edge first (UL, UR)
        assert right[ul] < right[ur] and right[ll] < right[lr]       # left before right


def test_timeline_time_and_heading_are_smooth(flat_run):
    _, frames = flat_run
    for a, b in zip(frames, frames[1:]):
        assert b['time_us'] - a['time_us'] in (33333, 33334)
        turn = abs((b['heading'] - a['heading'] + 180) % 360 - 180)
        assert turn <= pose.TURN_DEG_S / 30 + 1e-9
    assert frames[0]['time_us'] == 1_000_000


def test_klv_fields_encode(flat_run):
    spec, frames = flat_run
    pkt = klv.encode(pose.klv_fields(frames[10], 'SIM-drone-patrol-uas1', spec['callsign']))
    items, ok = klv.decode(pkt)
    assert ok
    assert items[3] == b'SIM-drone-patrol-uas1' and items[10] == b'SIMULATED'
    assert klv.unmap_value(13, items[13]) == pytest.approx(frames[10]['lat'], abs=1e-6)
    assert klv.unmap_value(23, items[23]) == pytest.approx(frames[10]['center'][0], abs=1e-6)
