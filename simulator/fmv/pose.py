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
"""Where the simulated camera is and what it sees at each moment (ops #2463).

The flight is the Simulator's own: the same Entity class that makes the CoT moves here with one
step for each video frame. The picture and the KLV both come from this list, so they cannot drift
apart. WGS84 throughout; the ground is the map pack's height grid.
"""
import math
import random

from engine import geo, sim

A, F = 6378137.0, 1 / 298.257223563
E2 = F * (2 - F)
MAX_SECONDS = 900
TURN_DEG_S = 25.0               # a waypoint turn is instant in the engine; a camera needs a real turn
MAX_LOOK_M = 30000.0


def ecef(lat, lon, h):
    la, lo = math.radians(lat), math.radians(lon)
    n = A / math.sqrt(1 - E2 * math.sin(la) ** 2)
    return (n + h) * math.cos(la) * math.cos(lo), (n + h) * math.cos(la) * math.sin(lo), (n * (1 - E2) + h) * math.sin(la)


def geodetic(x, y, z):
    p = math.hypot(x, y)
    la = math.atan2(z, p * (1 - E2))
    for _ in range(4):
        n = A / math.sqrt(1 - E2 * math.sin(la) ** 2)
        h = p / math.cos(la) - n
        la = math.atan2(z, p * (1 - E2 * n / (n + h)))
    return math.degrees(la), math.degrees(math.atan2(y, x)), h


def _enu_to_ecef(lat, lon, e, n, u):
    la, lo = math.radians(lat), math.radians(lon)
    sa, ca, so, co = math.sin(la), math.cos(la), math.sin(lo), math.cos(lo)
    return -so * e - sa * co * n + ca * co * u, co * e - sa * so * n + ca * so * u, ca * n + sa * u


def look(azimuth, elevation, px, py):
    """East/north/up direction of a picture point. px, py: right and up, as tangents of the angle."""
    a, el = math.radians(azimuth), math.radians(elevation)
    fwd = (math.sin(a) * math.cos(el), math.cos(a) * math.cos(el), math.sin(el))
    right = (math.cos(a), -math.sin(a), 0.0)
    up = (-math.sin(a) * math.sin(el), -math.cos(a) * math.sin(el), math.cos(el))
    v = [fwd[i] + px * right[i] + py * up[i] for i in range(3)]
    n = math.sqrt(sum(c * c for c in v))
    return tuple(c / n for c in v)


def hit(pack, lat, lon, hae, direction, step=20.0):
    """Where the ray meets the ground: (lat, lon, hae, meters), or None (sky, or too far)."""
    ox, oy, oz = ecef(lat, lon, hae)
    dx, dy, dz = _enu_to_ecef(lat, lon, *direction)

    def at(s):
        la, lo, h = geodetic(ox + dx * s, oy + dy * s, oz + dz * s)
        return la, lo, h, h - pack.hae(la, lo)
    lo_s = 0.0
    if at(0.0)[3] <= 0:
        return None
    while lo_s < MAX_LOOK_M:
        hi_s = lo_s + step
        if at(hi_s)[3] <= 0:
            for _ in range(20):
                mid = (lo_s + hi_s) / 2
                lo_s, hi_s = (lo_s, mid) if at(mid)[3] <= 0 else (mid, hi_s)
            la, lo, h, _g = at(hi_s)
            return la, lo, h, hi_s
        lo_s = hi_s
    return None


def one_lap(path):
    """Seconds for one lap of a path that repeats, so that the video loops without a jump. None if it does not."""
    if not path.get('speed_mps'):
        return None
    if path['kind'] == 'orbit':
        return 2 * math.pi * path['radius_m'] / path['speed_mps']
    if path['kind'] == 'waypoints' and path['loop']:
        p = path['points']
        return sum(geo.dist(p[i - 1], p[i]) for i in range(len(p))) / path['speed_mps'] + path['pause_s'] * len(p)
    return None


def flight(doc, entity_id, center, seconds, fps, seed=0, step=1):
    """One pose for each frame, from the entity's first moment. The heading is the platform's; the
    camera looks along it, or at the orbit's center (`aim`), and adds the sensor's sweep. `step`: only frames 0, step, 2*step... are returned."""
    spec = next((e for e in doc['entities'] if e['id'] == entity_id), None)
    if spec is None:
        raise ValueError(f'no unit with id {entity_id!r}')
    if not spec.get('sensor'):
        raise ValueError(f'{entity_id} has no sensor, so there is no camera to look through')
    rng = random.Random(seed)
    ent = sim.Entity(spec, f'fmv-{entity_id}', rng, doc.get('areas') or {})
    s, t0, dt, out, heading = spec['sensor'], spec['spawn_at_s'], 1.0 / fps, [], None
    for n in range(int(round(seconds * fps))):
        lat, lon = ent.abs_ll or geo.to_latlon(center, *ent.pos)
        to_center = sim.Run._center_bearing(ent)      # from the place of this frame
        ent.advance(dt, t0 + (n + 1) * dt, rng)       # the first step also sets the first heading
        if heading is None:
            heading = ent.heading
        turn = (ent.heading - heading + 180.0) % 360.0 - 180.0
        heading = (heading + max(-TURN_DEG_S * dt, min(TURN_DEG_S * dt, turn))) % 360.0
        look = heading if to_center is None else to_center
        if n % step == 0:
            out.append({'t': n / fps, 'lat': lat, 'lon': lon,
                        'hae': float(ent.abs_hae if ent.abs_hae is not None else spec['hae_m']),
                        'heading': heading, 'look': look, 'azimuth': (look + s['sweep_deg_s'] * n / fps) % 360.0,
                        'elevation': float(s['elevation']), 'hfov': float(s['fov'])})
    return out


def vfov(hfov, width, height):
    return math.degrees(2 * math.atan(math.tan(math.radians(hfov) / 2) * height / width))


def view(pack, p, width, height):
    """What the camera sees at pose `p`: the ST 0601 fields for klv.encode()."""
    tx = math.tan(math.radians(p['hfov']) / 2)
    ty = tx * height / width
    f = {'lat': p['lat'], 'lon': p['lon'], 'alt_hae': p['hae'], 'alt_msl': p['hae'] - pack.geoid,
         'heading': p['heading'], 'pitch': 0.0, 'roll': 0.0, 'hfov': p['hfov'], 'vfov': vfov(p['hfov'], width, height),
         'rel_azimuth': p['azimuth'] - p['heading'], 'rel_elevation': p['elevation'], 'rel_roll': 0.0,
         'sensor_name': 'EO', 'coord_system': 'Geodetic WGS84'}
    mid = hit(pack, p['lat'], p['lon'], p['hae'], look(p['azimuth'], p['elevation'], 0, 0))
    if mid:
        f.update(center_lat=mid[0], center_lon=mid[1], center_hae=mid[2], center_alt_msl=mid[2] - pack.geoid,
                 slant_range=mid[3], target_width=2 * tx * mid[3])
        c = [hit(pack, p['lat'], p['lon'], p['hae'], look(p['azimuth'], p['elevation'], px, py))
             for px, py in ((-tx, ty), (tx, ty), (tx, -ty), (-tx, -ty))]
        if all(c):
            f['corners'] = [(q[0], q[1]) for q in c]
    if not pack.geoid_known:            # heights above sea level are right; above the ellipsoid they would be a guess
        f['alt_hae'] = f['center_hae'] = None
    return f
