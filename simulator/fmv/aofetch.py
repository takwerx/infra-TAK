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
"""Build an AO pack (imagery + elevation for one area) from USGS public-domain services (ops #2463).

  python3 -m simulator.fmv.aofetch OUT_DIR --lat 39.328 --lon -120.183 --east-m 1400 --north-m 1000

The pack is a folder: manifest.json, naip_R_C.jpg tiles (USGS NAIP Imagery, about 0.6 m) and
dem.f32 (USGS 3DEP, float32 meters, north-up, row 0 = north). The manifest has the bounds, the
source URLs, the license (public domain, US Government work), the attribution text the video
shows, the date fetched and the sha256 of each file. US areas only (NAIP and 3DEP cover the US).

Safety: only the two fixed USGS https hosts are ever asked (no link from a reply is followed);
each download has a timeout and a size limit; OUT_DIR is the only place written. No key or
account is needed.
"""
import argparse
import concurrent.futures
import datetime
import hashlib
import json
import math
import os
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from simulator.engine import geo

NAIP = 'https://imagery.nationalmap.gov/arcgis/rest/services/USGSNAIPImagery/ImageServer/exportImage'
DEM = 'https://elevation.nationalmap.gov/arcgis/rest/services/3DEPElevation/ImageServer/exportImage'
ALLOWED_HOSTS = {'imagery.nationalmap.gov', 'elevation.nationalmap.gov'}
ATTRIBUTION = 'Imagery: USGS, USDA, The National Map: Orthoimagery (NAIP). Elevation: USGS 3DEP.'
LICENSE = 'Public domain (US Government work, USGS The National Map)'
MAX_TILE_PX = 2500
MAX_BYTES = 64 * 1024 * 1024
TIMEOUT_S = 240
FORMAT = 1
UA = 'infra-TAK-simulator-fmv/1'


def _get(url, timeout=TIMEOUT_S):
    host = urllib.parse.urlsplit(url).hostname
    if not url.startswith('https://') or host not in ALLOWED_HOSTS:
        raise ValueError(f'refused: {host} is not a USGS host this tool uses')
    req = urllib.request.Request(url, headers={'User-Agent': UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError('download too big')
    return data


def export(base, bbox, width, height, fmt, extra, tries=4, sleep=time.sleep):
    """exportImage straight to the image (f=image). The pixel size is chosen with the aspect of
    the bbox, so the service keeps the bbox as asked. The USGS servers give 502/503 under load:
    try again after 5, 15, 45 s."""
    q = {'bbox': ','.join(f'{v:.7f}' for v in bbox), 'bboxSR': 4326, 'imageSR': 4326,
         'size': f'{width},{height}', 'format': fmt, 'f': 'image'}
    q.update(extra)
    url = base + '?' + urllib.parse.urlencode(q)
    for k in range(tries):
        try:
            return _get(url), tuple(bbox), width, height
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            code = getattr(exc, 'code', None)
            if k == tries - 1 or (code is not None and code < 500):
                raise
            sleep(5 * 3 ** k)


def read_tiff_f32(data):
    """(width, height, [float]) from an uncompressed single-band float32 TIFF (strips or tiles)."""
    bo = {b'II': '<', b'MM': '>'}.get(data[:2])
    if not bo or struct.unpack(bo + 'H', data[2:4])[0] != 42:
        raise ValueError('not a TIFF')
    ifd = struct.unpack(bo + 'I', data[4:8])[0]
    n = struct.unpack(bo + 'H', data[ifd:ifd + 2])[0]
    sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 16: 8}
    codes = {1: 'B', 3: 'H', 4: 'I', 16: 'Q'}
    tags = {}
    for i in range(n):
        e = ifd + 2 + 12 * i
        tag, typ, cnt = struct.unpack(bo + 'HHI', data[e:e + 8])
        size = sizes.get(typ, 1) * cnt
        off = e + 8 if size <= 4 else struct.unpack(bo + 'I', data[e + 8:e + 12])[0]
        if typ in codes:
            tags[tag] = list(struct.unpack(f'{bo}{cnt}{codes[typ]}', data[off:off + size]))
    w, h = tags[256][0], tags[257][0]
    if tags.get(258, [32])[0] != 32 or tags.get(339, [3])[0] != 3 or tags.get(277, [1])[0] != 1:
        raise ValueError('not a single-band float32 TIFF')
    if tags.get(259, [1])[0] != 1:
        raise ValueError('compressed TIFF is not supported (ask for compression None)')
    out = [0.0] * (w * h)
    if 322 in tags:                                  # tiles
        tw, th = tags[322][0], tags[323][0]
        across = (w + tw - 1) // tw
        for k, (off, cnt) in enumerate(zip(tags[324], tags[325])):
            vals = struct.unpack(f'{bo}{cnt // 4}f', data[off:off + cnt - cnt % 4])
            ty, tx = divmod(k, across)
            for r in range(th):
                y = ty * th + r
                if y >= h:
                    break
                for c in range(tw):
                    x = tx * tw + c
                    if x < w:
                        out[y * w + x] = vals[r * tw + c]
    else:                                            # strips
        pos = 0
        for off, cnt in zip(tags[273], tags[279]):
            vals = struct.unpack(f'{bo}{cnt // 4}f', data[off:off + cnt - cnt % 4])
            take = min(len(vals), w * h - pos)
            out[pos:pos + take] = vals[:take]
            pos += take
    return w, h, out


def fill_nodata(vals):
    """3DEP marks no data with a huge negative value: put the lowest real height there."""
    good = [v for v in vals if math.isfinite(v) and -1000.0 < v < 9000.0]
    if not good:
        raise ValueError('the elevation has no data here')
    low = min(good)
    return [v if (math.isfinite(v) and -1000.0 < v < 9000.0) else low for v in vals]


def _sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def bounds_for(lat, lon, east_m, north_m):
    south, west = geo.to_latlon((lat, lon), -east_m, -north_m)
    north, east = geo.to_latlon((lat, lon), east_m, north_m)
    return west, south, east, north


def build(out_dir, lat, lon, east_m, north_m, naip_m=0.6, dem_m=4.0, name='ao', log=print):
    os.makedirs(out_dir, exist_ok=True)
    west, south, east, north = bounds_for(lat, lon, east_m, north_m)
    px_w, px_h = int(math.ceil(2 * east_m / naip_m)), int(math.ceil(2 * north_m / naip_m))
    cols, rows = int(math.ceil(px_w / MAX_TILE_PX)), int(math.ceil(px_h / MAX_TILE_PX))
    jobs = []
    for r in range(rows):
        for c in range(cols):
            tw = west + (east - west) * c / cols
            te = west + (east - west) * (c + 1) / cols
            tn = north - (north - south) * r / rows
            ts = north - (north - south) * (r + 1) / rows
            jobs.append((r, c, (tw, ts, te, tn), int(math.ceil(px_w / cols)), int(math.ceil(px_h / rows))))

    def one(job):
        r, c, bbox, w, h = job
        log(f'NAIP tile {r},{c}: {w}x{h} px')
        data, ext, rw, rh = export(NAIP, bbox, w, h, 'jpg', {'bandIds': '0,1,2', 'interpolation': 'RSP_BilinearInterpolation'})
        if data[:3] != b'\xff\xd8\xff':
            raise RuntimeError('NAIP did not send a JPEG')
        fn = f'naip_{r}_{c}.jpg'
        with open(os.path.join(out_dir, fn), 'wb') as fh:
            fh.write(data)
        return {'file': fn, 'west': ext[0], 'south': ext[1], 'east': ext[2], 'north': ext[3], 'width': rw, 'height': rh}

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        tiles = list(pool.map(one, jobs))

    dw, dh = int(math.ceil(2 * east_m / dem_m)), int(math.ceil(2 * north_m / dem_m))
    log(f'3DEP grid: {dw}x{dh}')
    data, ext, rw, rh = export(DEM, (west, south, east, north), dw, dh, 'tiff',
                               {'pixelType': 'F32', 'compression': 'None', 'interpolation': 'RSP_BilinearInterpolation'})
    w, h, vals = read_tiff_f32(data)
    vals = fill_nodata(vals)
    with open(os.path.join(out_dir, 'dem.f32'), 'wb') as fh:
        fh.write(struct.pack(f'<{len(vals)}f', *vals))
    for t in tiles:
        t['sha256'] = _sha(os.path.join(out_dir, t['file']))
    manifest = {
        'format': FORMAT, 'name': name,
        'center': {'lat': lat, 'lon': lon},
        'bounds': {'west': west, 'south': south, 'east': east, 'north': north},
        'imagery': tiles,
        'elevation': {'file': 'dem.f32', 'width': w, 'height': h, 'west': ext[0], 'south': ext[1],
                      'east': ext[2], 'north': ext[3], 'encoding': 'float32 little-endian, row 0 north, meters',
                      'vertical': 'NAVD88 (used as MSL)', 'min_m': min(vals), 'max_m': max(vals),
                      'sha256': _sha(os.path.join(out_dir, 'dem.f32'))},
        'source': {'imagery': NAIP, 'elevation': DEM},
        'license': LICENSE, 'attribution': ATTRIBUTION,
        'fetched': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
    }
    with open(os.path.join(out_dir, 'manifest.json'), 'w') as fh:
        json.dump(manifest, fh, indent=1)
    return manifest


def load(pack_dir, verify=True):
    """(manifest, pose.Terrain) for a pack; with verify, every file's sha256 must match."""
    from simulator.fmv.pose import Terrain
    with open(os.path.join(pack_dir, 'manifest.json')) as fh:
        m = json.load(fh)
    if m.get('format') != FORMAT:
        raise ValueError('unknown AO pack format')
    files = [t['file'] for t in m['imagery']] + [m['elevation']['file']]
    for fn in files:
        if os.path.basename(fn) != fn:
            raise ValueError('bad file name in the manifest')
    if verify:
        for t in m['imagery'] + [m['elevation']]:
            if _sha(os.path.join(pack_dir, t['file'])) != t['sha256']:
                raise ValueError(f'{t["file"]}: sha256 does not match the manifest')
    e = m['elevation']
    with open(os.path.join(pack_dir, e['file']), 'rb') as fh:
        raw = fh.read()
    vals = list(struct.unpack(f'<{e["width"] * e["height"]}f', raw))
    return m, Terrain(vals, e['width'], e['height'], e['west'], e['south'], e['east'], e['north'])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('out_dir')
    ap.add_argument('--lat', type=float, required=True)
    ap.add_argument('--lon', type=float, required=True)
    ap.add_argument('--east-m', type=float, default=1400.0)
    ap.add_argument('--north-m', type=float, default=1000.0)
    ap.add_argument('--naip-m', type=float, default=0.6)
    ap.add_argument('--dem-m', type=float, default=4.0)
    ap.add_argument('--name', default='ao')
    a = ap.parse_args(argv)
    if not (100 <= a.east_m <= 10000 and 100 <= a.north_m <= 10000):
        ap.error('east-m and north-m must be 100 to 10000')
    m = build(a.out_dir, a.lat, a.lon, a.east_m, a.north_m, a.naip_m, a.dem_m, a.name,
              log=lambda s: print(s, file=sys.stderr, flush=True))
    print(json.dumps({'bounds': m['bounds'], 'tiles': len(m['imagery']), 'dem': [m['elevation']['width'], m['elevation']['height']]}))


if __name__ == '__main__':
    main()
