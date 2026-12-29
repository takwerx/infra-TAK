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
"""Makes a map pack from USGS data (ops #2463): NAIP aerial pictures and 3DEP heights. Both are public domain and
cover the United States only. Runs in the console; the renderer itself never uses the internet.

The answers of both services are checked: the area they really sent, the picture size, and that there are heights. USGS
returns a different area without an error when the shape of the picture and the shape of the area do not fit.
"""
import array
import json
import math
import os
import re
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

from . import ao

NAIP = 'https://imagery.nationalmap.gov/arcgis/rest/services/USGSNAIPImagery/ImageServer'
DEM = 'https://elevation.nationalmap.gov/arcgis/rest/services/3DEPElevation/ImageServer'
GEOID = 'https://geodesy.noaa.gov/api/geoid/ght'
MIN_KM, MAX_KM = 1.0, 10.0
MAX_PIXELS = 4000               # the most one NAIP answer has
MAX_BYTES = 120 * 1024 * 1024
# The NAIP server often answers 504 Gateway Time-out to one export and then works (seen Mon Dec 28, 2026, ops #2463).
BUSY_CODES = (500, 502, 503, 504)
RETRY_WAIT_S = (10, 30)         # the waits between three tries


class _SameHost(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl)[:2] != urllib.parse.urlsplit(req.full_url)[:2]:
            raise ao.PackError('the map service sent us to another address')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url, timeout=180):
    with urllib.request.build_opener(_SameHost).open(urllib.request.Request(url, headers={'User-Agent': 'infra-TAK'}), timeout=timeout) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ao.PackError('the map service sent too much')
    return data


def _busy(e):
    """True for an error that a later try can fix: the server was busy or the line was slow."""
    if isinstance(e, urllib.error.HTTPError):
        return e.code in BUSY_CODES
    if isinstance(e, urllib.error.URLError):
        return isinstance(e.reason, (TimeoutError, ConnectionError))
    return isinstance(e, (TimeoutError, ConnectionError))


def with_retry(get, log=lambda s: None, sleep=time.sleep):
    """`get`, tried again after a wait when the server is busy. Any other error stops at once."""
    def fetch(url):
        for n, wait in enumerate((*RETRY_WAIT_S, None)):
            try:
                return get(url)
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if wait is None or not _busy(e):
                    raise
                log(f'The USGS map service is busy. Trying again in {wait} s (try {n + 2} of {len(RETRY_WAIT_S) + 1}) ...')
                sleep(wait)
    return fetch


def area(lat, lon, km):
    """A square on the ground, as degrees."""
    dlat = math.degrees(km * 500 / 6371008.8)
    dlon = dlat / math.cos(math.radians(lat))
    return {'west': lon - dlon, 'east': lon + dlon, 'south': lat - dlat, 'north': lat + dlat}


def _export(service, b, width, height, extra, get):
    """One exportImage call: first the description (f=json), then the file it names."""
    q = {'bbox': f"{b['west']!r},{b['south']!r},{b['east']!r},{b['north']!r}", 'bboxSR': 4326, 'imageSR': 4326, 'size': f'{width},{height}', 'f': 'json', **extra}
    try:
        d = json.loads(get(f'{service}/exportImage?{urllib.parse.urlencode(q)}'))
        if d.get('error'):
            raise ao.PackError(f"the map service said: {str(d['error'].get('message'))[:120]}")
        e, href = d['extent'], str(d['href'])
        ok = d['width'] == width and d['height'] == height and all(
            abs(e[k] - b[n]) < (b['east'] - b['west']) / width for k, n in (('xmin', 'west'), ('xmax', 'east'), ('ymin', 'south'), ('ymax', 'north')))
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        if isinstance(e, ao.PackError):
            raise
        raise ao.PackError('the map service gave an answer we do not understand') from None
    if not ok:
        raise ao.PackError('the map service sent a different area than we asked for')
    if href.startswith('http://'):
        href = 'https://' + href[7:]
    if urllib.parse.urlsplit(href)[:2] != urllib.parse.urlsplit(service)[:2]:
        raise ao.PackError('the map service sent us to another address')
    return get(href)


def read_float_tiff(data, width, height):
    """A one-band float32 TIFF (strips or tiles; plain or deflate) as an array of heights, north row first."""
    try:
        order = {b'II': '<', b'MM': '>'}[data[:2]]
        if struct.unpack(order + 'H', data[2:4])[0] != 42:
            raise ValueError
        at = struct.unpack(order + 'I', data[4:8])[0]
        n, tags = struct.unpack(order + 'H', data[at:at + 2])[0], {}
        for i in range(n):
            tag, kind, count, raw = struct.unpack(order + 'HHI4s', data[at + 2 + 12 * i:at + 14 + 12 * i])
            size = {1: 1, 3: 2, 4: 4}.get(kind)
            if size is None:
                continue
            if size * count > 4:
                off = struct.unpack(order + 'I', raw)[0]
                raw = data[off:off + size * count]
            tags[tag] = struct.unpack(f'{order}{count}{ {1: "B", 3: "H", 4: "I"}[kind] }', raw[:size * count])
        one = lambda t, d=None: tags[t][0] if t in tags else d
        if (one(256), one(257)) != (width, height) or one(258) != 32 or one(277, 1) != 1 or one(339) != 3 or one(317, 1) != 1:
            raise ValueError
        packing = one(259, 1)
        if packing not in (1, 8, 32946):
            raise ao.PackError(f'the heights came in a packing we cannot read ({packing})')
        tiled = 322 in tags
        bw, bh = (one(322), one(323)) if tiled else (width, one(278, height))
        offs, sizes = (tags[324], tags[325]) if tiled else (tags[273], tags[279])
        out, across = array.array('f', bytes(4 * width * height)), -(-width // bw)
        if len(offs) != across * -(-height // bh):
            raise ValueError
        for k, (o, s) in enumerate(zip(offs, sizes)):
            block = data[o:o + s] if packing == 1 else zlib.decompress(data[o:o + s])
            r0, c0 = k // across * bh, k % across * bw
            for r in range(min(bh, height - r0)):
                m = min(bw, width - c0)
                out[(r0 + r) * width + c0:(r0 + r) * width + c0 + m] = array.array('f', struct.unpack(f'{order}{m}f', block[r * bw * 4:(r * bw + m) * 4]))
        return out
    except ao.PackError:
        raise
    except (ValueError, KeyError, IndexError, TypeError, struct.error, zlib.error):
        raise ao.PackError('the heights are not in a form we can read') from None


def geoid_height(lat, lon, get):
    """NOAA's height of sea level above the ellipsoid here, or None when it does not answer (the pack then says unknown)."""
    try:
        v = float(json.loads(get(f'{GEOID}?lat={lat:.6f}&lon={lon:.6f}'))['geoidHeight'])
        return v if -120 <= v <= 120 else None
    except Exception:  # noqa: BLE001: only the two ellipsoid heights in the metadata depend on it
        return None


def make_pack(folder, name, lat, lon, km, log=lambda s: None, get=_open, sleep=time.sleep):
    """Downloads one pack into `folder`, which must not exist yet. All or nothing."""
    if not (-85 < lat < 85 and -180 < lon < 180 and MIN_KM <= km <= MAX_KM):
        raise ao.PackError(f'the area must be {MIN_KM:g} to {MAX_KM:g} km wide')
    get = with_retry(get, log, sleep)
    b = area(lat, lon, km)
    ratio = (b['east'] - b['west']) / (b['north'] - b['south'])         # picture shape = area shape, or USGS changes the area
    w, h = (MAX_PIXELS, round(MAX_PIXELS / ratio)) if ratio >= 1 else (round(MAX_PIXELS * ratio), MAX_PIXELS)
    cols = min(512, max(64, round(km * 100)))                           # about 10 m between heights
    rows = max(2, round(cols / ratio))
    tmp = folder + '.part'
    try:
        os.makedirs(tmp)
        log('Downloading aerial pictures (USGS NAIP) ...')
        pic = _export(NAIP, b, w, h, {'format': 'jpg', 'compressionQuality': 90, 'interpolation': 'RSP_BilinearInterpolation'}, get)
        if pic[:3] != b'\xff\xd8\xff' or len(pic) < 40000:
            raise ao.PackError('there is no USGS picture of this place (it covers the United States only)')
        with open(os.path.join(tmp, 'imagery.jpg'), 'wb') as f:
            f.write(pic)
        log('Downloading heights (USGS 3DEP) ...')
        dem = read_float_tiff(_export(DEM, b, cols, rows, {'format': 'tiff', 'pixelType': 'F32', 'compression': 'None',
                                                           'interpolation': 'RSP_BilinearInterpolation'}, get), cols, rows)
        bad = sum(1 for v in dem if not -500 <= v <= 9000)
        if bad > len(dem) // 100:
            raise ao.PackError('there are no USGS heights for this place (they cover the United States only)')
        if bad:
            good = sorted(v for v in dem if -500 <= v <= 9000)
            dem = [v if -500 <= v <= 9000 else good[0] for v in dem]
        geoid = geoid_height(lat, lon, get)
        ao.write_pack(tmp, name, b, rows, cols, dem, 'imagery.jpg', 'USGS NAIP and USGS 3DEP', 'public domain', 'Imagery: USGS / USDA NAIP', geoid)
        os.rename(tmp, folder)
        log('Map ready.')
        return ao.Pack(folder)
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        raise ao.PackError(f'the USGS map service did not answer ({re.sub(chr(10), " ", str(getattr(e, "reason", e) or type(e).__name__))[:100]})') from None
    finally:
        if os.path.isdir(tmp):
            for n in os.listdir(tmp):
                os.unlink(os.path.join(tmp, n))
            os.rmdir(tmp)
