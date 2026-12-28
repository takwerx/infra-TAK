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
"""The drone's pose for every video frame (ops #2463).

The path comes from the simulator engine itself (scenario.validate + sim.Entity.advance), so the
video flies the same track as the CoT the engine sends. Frame n is the pose at t = n / fps; the
renderer and the KLV both read the same pose, so the picture and the position data agree.

On top of the engine path this adds what a real aircraft and gimbal would show:
  * heading turns at most TURN_DEG_S (the engine turns at a waypoint in one step); roll is the
    bank of a level turn at that rate, atan(v * omega / g);
  * altitude (MSL) is the 3DEP ground under the drone + the scenario hae_m, low-passed with
    ALT_TAU_S so it does not jump with each hill; pitch follows the climb;
  * the gimbal is stabilized: it looks at the drone's heading + the sensor azimuth offset and the
    sensor elevation, with the horizon level. The ST 0601 sensor relative angles are that look
    taken back into the aircraft's body frame (yaw, pitch, roll);
  * the frame center and the four corners are the camera rays on the 3DEP ground.
The local plane is the engine's (geo.to_latlon around the AO center); at the few km of an AO the
flat-plane error is under a meter.
"""
import copy
import math
import os
import random

from simulator.engine import geo, scenario, sim

G = 9.80665
TURN_DEG_S = 15.0
ALT_TAU_S = 6.0
STEP_M = 4.0
MAX_RAY_M = 15000.0


class Terrain:
    """Bilinear heights from a north-up grid of float32 meters (row 0 = north edge). Pixel
    centers are at west + (i + 0.5) * dx, as the USGS exportImage grid. Outside: edge value."""

    def __init__(self, heights, width, height, west, south, east, north):
        if len(heights) != width * height:
            raise ValueError('grid size does not match')
        self.h, self.w, self.n = heights, width, height
        self.west, self.south, self.east, self.north = west, south, east, north

    def height(self, lat, lon):
        fx = (lon - self.west) / (self.east - self.west) * self.w - 0.5
        fy = (self.north - lat) / (self.north - self.south) * self.n - 0.5
        fx = min(max(fx, 0.0), self.w - 1.0)
        fy = min(max(fy, 0.0), self.n - 1.0)
        x0, y0 = int(fx), int(fy)
        x1, y1 = min(x0 + 1, self.w - 1), min(y0 + 1, self.n - 1)
        ax, ay = fx - x0, fy - y0
        h = self.h
        top = h[y0 * self.w + x0] * (1 - ax) + h[y0 * self.w + x1] * ax
        bot = h[y1 * self.w + x0] * (1 - ax) + h[y1 * self.w + x1] * ax
        return top * (1 - ay) + bot * ay


def look_enu(az_deg, el_deg):
    a, e = math.radians(az_deg), math.radians(el_deg)
    return (math.cos(e) * math.sin(a), math.cos(e) * math.cos(a), math.sin(e))


def _cross(a, b):
    return (a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0])


def _dot(a, b):
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]


def _norm(a):
    n = math.sqrt(_dot(a, a))
    return (a[0] / n, a[1] / n, a[2] / n)


def body_to_ned(yaw, pitch, roll):
    """The 3x3 matrix Rz(yaw) Ry(pitch) Rx(roll), degrees, aerospace order (body x forward,
    y right, z down; NED world)."""
    cy, sy = math.cos(math.radians(yaw)), math.sin(math.radians(yaw))
    cp, sp = math.cos(math.radians(pitch)), math.sin(math.radians(pitch))
    cr, sr = math.cos(math.radians(roll)), math.sin(math.radians(roll))
    return ((cy * cp, cy * sp * sr - sy * cr, cy * sp * cr + sy * sr),
            (sy * cp, sy * sp * sr + cy * cr, sy * sp * cr - cy * sr),
            (-sp, cp * sr, cp * cr))


def _mul(m, v):
    return tuple(_dot(row, v) for row in m)


def _mul_t(m, v):
    return tuple(m[0][i] * v[0] + m[1][i] * v[1] + m[2][i] * v[2] for i in range(3))


def _enu_to_ned(v):
    return (v[1], v[0], -v[2])


def _ned_to_enu(v):
    return (v[1], v[0], -v[2])


def relative_angles(yaw, pitch, roll, look_az, look_el):
    """ST 0601 tags 18, 19, 20 (degrees) for a level-horizon look (look_az, look_el) from a
    platform at (yaw, pitch, roll)."""
    r = body_to_ned(yaw, pitch, roll)
    d = _mul_t(r, _enu_to_ned(look_enu(look_az, look_el)))
    az = math.degrees(math.atan2(d[1], d[0])) % 360.0
    el = math.degrees(math.asin(max(-1.0, min(1.0, -d[2]))))
    a = math.radians(az)
    y0 = (-math.sin(a), math.cos(a), 0.0)                       # camera right after az, el
    la = math.radians(look_az)
    want = _mul_t(r, _enu_to_ned((math.cos(la), -math.sin(la), 0.0)))
    rr = math.degrees(math.atan2(_dot(_cross(y0, want), d), _dot(y0, want))) % 360.0
    return az, el, rr


def look_from_relative(yaw, pitch, roll, rel_az, rel_el):
    """The ENU look of the boresight from ST 0601 platform and sensor relative angles (the
    inverse used by the tests and by any decoder)."""
    a, e = math.radians(rel_az), math.radians(rel_el)
    d_body = (math.cos(e) * math.cos(a), math.cos(e) * math.sin(a), -math.sin(e))
    return _ned_to_enu(_mul(body_to_ned(yaw, pitch, roll), d_body))


def ray_hit(terrain, center, origin_en, alt, d, max_m=MAX_RAY_M):
    """The first point where the ray from (east, north, alt) along ENU d meets the ground:
    (lat, lon, ground_m, range_m), or None when it does not within max_m."""
    if d[2] >= 0:
        return None

    def above(s):
        e, n = origin_en[0] + d[0] * s, origin_en[1] + d[1] * s
        lat, lon = geo.to_latlon(center, e, n)
        return alt + d[2] * s - terrain.height(lat, lon)

    lo, s = 0.0, STEP_M
    if above(0.0) <= 0:
        return None
    while s <= max_m:
        if above(s) <= 0:
            hi = s
            for _ in range(30):
                mid = (lo + hi) / 2
                if above(mid) > 0:
                    lo = mid
                else:
                    hi = mid
            e, n = origin_en[0] + d[0] * hi, origin_en[1] + d[1] * hi
            lat, lon = geo.to_latlon(center, e, n)
            return lat, lon, terrain.height(lat, lon), hi
        lo, s = s, s + STEP_M
    return None


def vfov_for(hfov_deg, width, height):
    return math.degrees(2 * math.atan(math.tan(math.radians(hfov_deg) / 2) * height / width))


def pick_entity(doc, entity_id=None):
    """The entity to fly: the one named, else the first with a video block."""
    for spec in doc['entities']:
        if (entity_id and spec['id'] == entity_id) or (not entity_id and spec.get('video')):
            return spec
    raise ValueError(f'no entity {entity_id!r} with a video stream' if entity_id else 'no entity has a video block')


def timeline(doc, center, terrain, fps=30, seconds=60.0, entity_id=None, width=1280, height=720,
             start_us=0, t0=0.0):
    """One pose dict per frame. `doc` is a validated scenario; `center` is (lat, lon) of the AO.
    Every entity is built in order with the engine's seeded rng, as sim.Run does, so the chosen
    one starts as it does in a live run."""
    rng = random.Random(doc['name'])
    ents = [sim.Entity(spec, f'SIM-{doc["name"]}-{spec["id"]}', rng, doc['areas']) for spec in doc['entities']]
    spec = pick_entity(doc, entity_id)
    ent = ents[[s['id'] for s in doc['entities']].index(spec['id'])]
    sensor = spec.get('sensor') or {}
    hfov = float(sensor.get('fov', 45.0))
    hfov = min(max(hfov, 1.0), 120.0)
    vfov = vfov_for(hfov, width, height)
    look_el = float(sensor.get('elevation', -30.0))
    look_el = min(max(look_el, -89.0), -5.0)
    az_off = float(sensor.get('azimuth', 0.0) or 0.0)
    hae = float(spec.get('hae_m') or 0.0)
    dt = 1.0 / fps
    t = 0.0
    # run the engine up to t0 (a later start in the scenario)
    while t + 1e-9 < t0:
        ent.advance(dt, t, rng)
        t += dt
    heading = None
    alt = None
    frames = []
    n_frames = int(round(seconds * fps))
    for n in range(n_frames):
        if n:
            ent.advance(dt, t, rng)
            t += dt
        e, nn = ent.pos
        lat, lon = geo.to_latlon(center, e, nn)
        ground = terrain.height(lat, lon)
        target_alt = ground + hae
        speed = float(ent.speed or 0.0)
        if heading is None:
            # the engine's first heading is its random start one until the first step: start the
            # video on the heading of that first step (a copy, so the path does not change)
            probe, probe_rng = copy.deepcopy(ent), random.Random()
            probe_rng.setstate(rng.getstate())
            probe.advance(dt, t, probe_rng)
            heading, alt, turn, climb = probe.heading % 360.0, target_alt, 0.0, 0.0
        else:
            diff = (ent.heading - heading + 540.0) % 360.0 - 180.0
            turn = max(-TURN_DEG_S * dt, min(TURN_DEG_S * dt, diff))
            heading = (heading + turn) % 360.0
            new_alt = alt + (target_alt - alt) * min(1.0, dt / ALT_TAU_S)
            climb = (new_alt - alt) / dt
            alt = new_alt
            turn = turn / dt
        roll = math.degrees(math.atan(speed * math.radians(turn) / G)) if speed else 0.0
        roll = max(-45.0, min(45.0, roll))
        pitch = math.degrees(math.atan2(climb, speed)) if speed > 0.5 else 0.0
        pitch = max(-15.0, min(15.0, pitch))
        look_az = (heading + az_off) % 360.0
        rel_az, rel_el, rel_roll = relative_angles(heading, pitch, roll, look_az, look_el)
        f = look_enu(look_az, look_el)
        la = math.radians(look_az)
        right = (math.cos(la), -math.sin(la), 0.0)
        up = _cross(right, f)
        tx, ty = math.tan(math.radians(hfov) / 2), math.tan(math.radians(vfov) / 2)
        hit = ray_hit(terrain, center, (e, nn), alt, f)
        corners = []
        for sx, sy in ((-1, 1), (1, 1), (1, -1), (-1, -1)):     # ST 0601 order: UL, UR, LR, LL
            d = _norm(tuple(f[i] + sx * tx * right[i] + sy * ty * up[i] for i in range(3)))
            c = ray_hit(terrain, center, (e, nn), alt, d)
            corners.append((c[0], c[1]) if c else None)
        frames.append({
            'n': n, 't': round(t, 6), 'time_us': int(start_us + round(t * 1e6)),
            'lat': lat, 'lon': lon, 'alt': alt, 'ground': ground,
            'heading': heading, 'pitch': pitch, 'roll': roll,
            'look_az': look_az, 'look_el': look_el,
            'rel_az': rel_az, 'rel_el': rel_el, 'rel_roll': rel_roll,
            'hfov': hfov, 'vfov': vfov,
            'center': (hit[0], hit[1], hit[2]) if hit else None,
            'range': hit[3] if hit else None,
            'corners': corners,
        })
    return spec, frames


def klv_fields(frame, mission_id, callsign):
    """The ST 0601 tags of one frame (klv.encode input)."""
    fc = frame['center']
    out = {
        2: frame['time_us'],
        3: mission_id,
        5: frame['heading'], 6: frame['pitch'], 7: frame['roll'],
        10: 'SIMULATED',
        11: 'EO', 12: 'WGS-84',
        13: frame['lat'], 14: frame['lon'], 15: frame['alt'],
        16: frame['hfov'], 17: frame['vfov'],
        18: frame['rel_az'], 19: frame['rel_el'], 20: frame['rel_roll'],
        59: callsign,
    }
    if fc:
        out.update({21: frame['range'], 23: fc[0], 24: fc[1], 25: fc[2]})
    else:
        out.update({23: None, 24: None})
    for i, c in enumerate(frame['corners']):
        lat_t, lon_t = 82 + 2 * i, 83 + 2 * i
        off_lat, off_lon = 26 + 2 * i, 27 + 2 * i
        if c is None or fc is None:
            out.update({lat_t: c[0] if c else None, lon_t: c[1] if c else None, off_lat: None, off_lon: None})
        else:
            out.update({lat_t: c[0], lon_t: c[1], off_lat: c[0] - fc[0], off_lon: c[1] - fc[1]})
    return out


def load_scenario(path_or_doc, name=None):
    if isinstance(path_or_doc, dict):
        return scenario.validate(path_or_doc, name=name)
    if name is None:            # the engine names a scenario by its file name (scenario.NAME_RE)
        name = os.path.splitext(os.path.basename(path_or_doc))[0]
    with open(path_or_doc, 'rb') as fh:
        raw = fh.read()
    return scenario.validate_bytes(raw, name=name, max_bytes=scenario.MAX_STORED_BYTES)
