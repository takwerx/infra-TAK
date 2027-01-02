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
"""Map packs (ops #2463). One pack is one folder that needs no internet:

    manifest.json   name, bounds, terrain grid, source, license, attribution, date (when the pack was made), sha256 of each file
    imagery.png/jpg one picture that covers `bounds` (north up, plain lat/lon)
    terrain.f32     little-endian float32 heights in meters above sea level, row 0 = north edge

`fictional()` makes a pack of a place that does not exist, for tests and demos.
"""
import array
import hashlib
import json
import math
import os
import random
import re
import struct
import sys
import time
import zlib

NAME_RE = re.compile(r'[a-z0-9][a-z0-9-]{0,63}')
IMAGERY = ('imagery.png', 'imagery.jpg')
MAX_GRID = 4096


class PackError(ValueError):
    pass


def _sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def _num(d, k, lo, hi):
    v = d.get(k)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
        raise PackError(f'{k} is not a number from {lo} to {hi}')
    return float(v)


class Pack:
    """A checked pack. A damaged or changed file is refused before anything is rendered."""

    def __init__(self, folder):
        self.folder = folder
        try:
            with open(os.path.join(folder, 'manifest.json'), encoding='utf-8') as f:
                m = json.load(f)
            b, t = m['bounds'], m['terrain']
            self.west, self.east = _num(b, 'west', -180, 180), _num(b, 'east', -180, 180)
            self.south, self.north = _num(b, 'south', -85, 85), _num(b, 'north', -85, 85)
            self.rows, self.cols = int(_num(t, 'rows', 2, MAX_GRID)), int(_num(t, 'cols', 2, MAX_GRID))
            # height above the ellipsoid = height above sea level + geoid_m; null = nobody knows it for this pack
            self.geoid_known = m['geoid_m'] is not None
            self.geoid = _num(m, 'geoid_m', -120, 120) if self.geoid_known else 0.0
            self.imagery, files = m['imagery'], m['sha256']
            self.name, self.attribution = str(m['name']), str(m['attribution'])
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            raise PackError(f'map pack manifest: {e}') from None
        if self.west >= self.east or self.south >= self.north:
            raise PackError('bounds are empty')
        if self.imagery not in IMAGERY:
            raise PackError('imagery must be imagery.png or imagery.jpg')
        for name in (self.imagery, 'terrain.f32'):
            p = os.path.join(folder, name)
            if not os.path.isfile(p) or not isinstance(files, dict) or files.get(name) != _sha(p):
                raise PackError(f'{name} is missing or does not match its checksum')
        self.manifest = m
        self.grid = array.array('f')
        with open(os.path.join(folder, 'terrain.f32'), 'rb') as f:
            self.grid.frombytes(f.read())
        if sys.byteorder == 'big':
            self.grid.byteswap()
        if len(self.grid) != self.rows * self.cols:
            raise PackError('terrain.f32 has the wrong size')
        if not all(-500 <= h <= 9000 for h in self.grid):
            raise PackError('terrain.f32 has a height that is not real')

    @property
    def center(self):
        return (self.south + self.north) / 2, (self.west + self.east) / 2

    def contains(self, lat, lon):
        return self.south <= lat <= self.north and self.west <= lon <= self.east

    def msl(self, lat, lon):
        """Ground height above sea level; outside the pack: the height at its edge (the page does the same)."""
        y = min(1.0, max(0.0, (self.north - lat) / (self.north - self.south))) * (self.rows - 1)
        x = min(1.0, max(0.0, (lon - self.west) / (self.east - self.west))) * (self.cols - 1)
        r, c = min(int(y), self.rows - 2), min(int(x), self.cols - 2)
        fy, fx, i = y - r, x - c, r * self.cols + c
        g = self.grid
        return ((g[i] * (1 - fx) + g[i + 1] * fx) * (1 - fy)
                + (g[i + self.cols] * (1 - fx) + g[i + self.cols + 1] * fx) * fy)

    def hae(self, lat, lon):
        return self.msl(lat, lon) + self.geoid


def write_png(path, width, height, rows):
    """`rows` yields one bytes object of width*3 for each line."""
    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
    z = zlib.compressobj(6)
    raw = b''.join(z.compress(b'\x00' + r) for r in rows) + z.flush()
    with open(path, 'wb') as f:
        f.write(b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0))
                + chunk(b'IDAT', raw) + chunk(b'IEND', b''))


def write_pack(folder, name, bounds, rows, cols, heights, imagery, source, license_, attribution, geoid_m=0.0):
    """Writes terrain.f32 and manifest.json next to the picture that is already in `folder`."""
    a = array.array('f', heights)
    if sys.byteorder == 'big':
        a.byteswap()
    with open(os.path.join(folder, 'terrain.f32'), 'wb') as f:
        f.write(a.tobytes())
    m = {'name': name, 'bounds': bounds, 'terrain': {'rows': rows, 'cols': cols}, 'geoid_m': geoid_m,
         'imagery': imagery, 'source': source, 'license': license_, 'attribution': attribution,
         'date': time.strftime('%Y-%m-%d', time.gmtime()),
         'sha256': {n: _sha(os.path.join(folder, n)) for n in (imagery, 'terrain.f32')}}
    with open(os.path.join(folder, 'manifest.json'), 'w', encoding='utf-8') as f:
        json.dump(m, f, indent=1)
    return Pack(folder)


def _noise(rng, n):
    g = [[rng.random() for _ in range(n + 1)] for _ in range(n + 1)]

    def at(u, v):
        x, y = u * n, v * n
        i, j = min(int(x), n - 1), min(int(y), n - 1)
        fx, fy = x - i, y - j
        fx, fy = fx * fx * (3 - 2 * fx), fy * fy * (3 - 2 * fy)
        return (g[j][i] * (1 - fx) + g[j][i + 1] * fx) * (1 - fy) + (g[j + 1][i] * (1 - fx) + g[j + 1][i + 1] * fx) * fy
    return at


def fictional(folder, center=(34.0, -117.0), size_m=4000.0, pixels=2048, grid=129, seed=1):
    """A made-up place: hills, fields, trees, a road grid and roofs. No real imagery."""
    os.makedirs(folder, exist_ok=True)
    rng = random.Random(seed)
    lat0, lon0 = center
    dlat = math.degrees(size_m / 2 / 6371008.8)
    dlon = dlat / math.cos(math.radians(lat0))
    bounds = {'west': lon0 - dlon, 'east': lon0 + dlon, 'south': lat0 - dlat, 'north': lat0 + dlat}
    hill, bump, tone, tree, fine = _noise(rng, 4), _noise(rng, 14), _noise(rng, 9), _noise(rng, 90), _noise(rng, 400)
    heights = [300 + 110 * hill(c / (grid - 1), r / (grid - 1)) + 14 * bump(c / (grid - 1), r / (grid - 1))
               for r in range(grid) for c in range(grid)]
    block = 200.0                                    # meters between roads
    roofs = {}
    for bx in range(int(size_m / block) + 1):
        for by in range(int(size_m / block) + 1):
            if rng.random() < 0.55:
                roofs[bx, by] = [(rng.uniform(20, 160), rng.uniform(20, 160), rng.uniform(10, 26), rng.uniform(8, 18),
                                  rng.choice(((176, 84, 66), (150, 150, 156), (196, 188, 172), (96, 104, 118)))) for _ in range(6)]

    def lines():
        step = size_m / pixels
        for j in range(pixels):
            v, y = j / pixels, j * step
            by, my = divmod(y, block)
            line = bytearray()
            for i in range(pixels):
                u, x = i / pixels, i * step
                bx, mx = divmod(x, block)
                f = fine(u, v) * 22 - 11
                if mx < 9 or my < 9:
                    k = 205 if (4 <= mx < 5.5 and y % 12 < 6) or (4 <= my < 5.5 and x % 12 < 6) else 92 + f / 2
                    rgb = (k, k, k)
                else:
                    t = tone(u, v)
                    rgb = (96 + 74 * t + f, 112 + 34 * t + f, 62 + 26 * t + f)
                    if tree(u, v) > 0.72:
                        rgb = (38 + f, 66 + f, 34 + f)
                    for rx, ry, w, h, col in roofs.get((int(bx), int(by)), ()):
                        if rx <= mx < rx + w and ry <= my < ry + h:
                            rgb = col if mx - rx < w / 2 else tuple(c * 0.8 for c in col)
                line += bytes(min(255, max(0, int(c))) for c in rgb)
            yield bytes(line)
    write_png(os.path.join(folder, 'imagery.png'), pixels, pixels, lines())
    return write_pack(folder, 'fictional', bounds, grid, grid, heights, 'imagery.png', 'generated by infra-TAK',
                      'public domain (CC0)', 'Fictional terrain, infra-TAK')
