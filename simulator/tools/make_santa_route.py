# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Make Santa's route (simulator/tools/santa_route.json) from Natural Earth populated places.

Natural Earth is public domain (https://www.naturalearthdata.com/about/terms-of-use/). The
input is the 1:10m "populated places" shapefile zip, version 5.1.2:

    https://naciscdn.org/naturalearth/10m/cultural/ne_10m_populated_places.zip
    sha256 cd149186f03d2603e0410da399b980a4357d0ac32d3a2305a49ed3dffcc41d7b

    python3 -I simulator/tools/make_santa_route.py <ne_10m_populated_places.zip> simulator/tools/santa_route.json

How the route is made (NORAD's published method: start at the International Date Line, fly
west, arrive about 9 PM to midnight local time):
  * stops: every country and territory at its capital; one stop per US state and Canadian
    province or territory (its biggest place); more cities in big countries (EXTRA).
  * time: each stop's real UTC offset on Dec 24 (IANA time zone from Natural Earth). Stops
    with the same offset share a slot that starts at 21:00 local; inside the slot they are
    flown in a short open tour and timed by distance.
  * the escort join-up (rp) off Cape Cod comes between the southern and northern parts of
    the UTC-5 slot, so the jets meet Santa before the US East Coast.
Only stdlib. The output is reviewed and committed; build_santa.py turns it into the scenario.
"""
import hashlib
import io
import json
import math
import struct
import sys
import zipfile
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

NE_SHA256 = 'cd149186f03d2603e0410da399b980a4357d0ac32d3a2305a49ed3dffcc41d7b'
YEAR = 2026
LOCAL_ARRIVAL_H = 21            # each slot starts at 9 PM local
SLOT_MAX_S = 3600               # a slot is at most one hour long
R = 6371008.8
POLE = (84.5, 0.0)
RP = (41.4, -68.0)              # escort join-up, off Cape Cod
LAUNCH_LEAD_S = 1500            # wheels up 25 min before the first stop
T0_LEAD_S = 60                  # the clock starts one minute before wheels up
HOME_S = 3600                   # last stop to the Pole

# Not named, not flown: disputed or breakaway areas (naming them in a kids' tracker takes a
# side) and places with no people. Santa still flies over these areas on his way.
SKIP_ADM0 = {'Northern Cyprus', 'Somaliland', 'Western Sahara', 'Falkland Islands', 'Antarctica',
             'South Georgia and the Islands', 'Heard Island and McDonald Islands',
             'French Southern and Antarctic Lands', 'Siachen Glacier', 'Kashmir', 'Baikonur',
             'Cyprus No Mans Area', 'Bir Tawil', 'Brazilian Island', 'Southern Patagonian Ice Field',
             'Spratly Islands', 'Clipperton Island', 'Ashmore and Cartier Islands',
             'Coral Sea Islands', 'Indian Ocean Territories', 'Bajo Nuevo Bank', 'Serranilla Bank',
             'Scarborough Reef', 'Dhekelia', 'Akrotiri', 'USNB Guantanamo Bay', 'Kermadec Islands',
             'Chatham Islands', 'Svalbard and Jan Mayen Islands', 'United States Minor Outlying Islands'}
# Natural Earth name -> the name chat uses
COUNTRY_NAME = {
    'United States of America': 'the United States', 'United Kingdom': 'the United Kingdom',
    'Democratic Republic of the Congo': 'DR Congo', 'Republic of Congo': 'the Republic of the Congo',
    'Hong Kong S.A.R.': 'Hong Kong', 'Macau S.A.R': 'Macau', 'The Bahamas': 'the Bahamas',
    'United Republic of Tanzania': 'Tanzania', 'Republic of Serbia': 'Serbia',
    'Federated States of Micronesia': 'Micronesia', 'United States Virgin Islands': 'the U.S. Virgin Islands',
    'British Virgin Islands': 'the British Virgin Islands', 'Cayman Islands': 'the Cayman Islands',
    'Turks and Caicos Islands': 'the Turks and Caicos Islands', 'Cook Islands': 'the Cook Islands',
    'Faroe Islands': 'the Faroe Islands', 'Marshall Islands': 'the Marshall Islands',
    'Solomon Islands': 'the Solomon Islands', 'Northern Mariana Islands': 'the Northern Mariana Islands',
    'Philippines': 'the Philippines', 'Netherlands': 'the Netherlands', 'Czechia': 'Czechia',
    'eSwatini': 'Eswatini', 'Ivory Coast': "Cote d'Ivoire", 'Gambia': 'the Gambia',
    'Central African Republic': 'the Central African Republic', 'Dominican Republic': 'the Dominican Republic',
    'United Arab Emirates': 'the United Arab Emirates', 'Vatican': 'Vatican City', 'Aland': 'the Aland Islands',
    'Saint Barthelemy': 'Saint Barthelemy', 'Pitcairn Islands': 'the Pitcairn Islands',
    'Georgia': 'Georgia (the country)', 'Maldives': 'the Maldives', 'Comoros': 'the Comoros', 'Seychelles': 'the Seychelles',
}
# More stops in big countries: (Natural Earth country, extra cities, min km apart)
EXTRA = {
    'Russia': (13, 700), 'China': (11, 500), 'India': (9, 400), 'Brazil': (8, 500),
    'Australia': (6, 600), 'Indonesia': (6, 500), 'Mexico': (5, 350), 'Argentina': (4, 500),
    'Japan': (4, 300), 'Kazakhstan': (3, 500), 'Nigeria': (3, 300), 'South Africa': (3, 400),
    'Democratic Republic of the Congo': (3, 500), 'Iran': (3, 400), 'Pakistan': (3, 400),
    'Germany': (3, 250), 'France': (3, 300), 'United Kingdom': (3, 250), 'Italy': (3, 300),
    'Spain': (2, 300), 'Turkey': (3, 350), 'Egypt': (2, 300), 'Saudi Arabia': (2, 400),
    'Algeria': (2, 400), 'Colombia': (3, 250), 'Peru': (2, 400), 'Chile': (3, 400),
    'Philippines': (3, 300), 'Vietnam': (2, 400), 'Thailand': (2, 300), 'Ukraine': (2, 300),
    'Ethiopia': (2, 300), 'Sudan': (2, 400), 'Mongolia': (2, 500), 'New Zealand': (2, 300),
    'Venezuela': (2, 300), 'Poland': (2, 250), 'South Korea': (2, 200), 'Bolivia': (2, 300),
    'Kenya': (2, 300), 'Morocco': (2, 300), 'Angola': (2, 400), 'Tanzania': (2, 400),
    'United Republic of Tanzania': (2, 400), 'Greenland': (1, 300), 'Papua New Guinea': (1, 300),
}
SUB_NATIONAL = {'US': 'state', 'CA': 'province'}   # one stop per state / province
TZ_FILL = {'Sanaa': 'Asia/Aden', 'Damascus': 'Asia/Damascus', 'Tripoli': 'Africa/Tripoli',
           'Moscow': 'Europe/Moscow'}


def read_dbf(data):
    n = struct.unpack('<I', data[4:8])[0]
    hl, rl = struct.unpack('<HH', data[8:12])
    fields, pos = [], 32
    while data[pos] != 0x0D:
        d = data[pos:pos + 32]
        fields.append((d[:11].split(b'\0')[0].decode().lower(), chr(d[11]), d[16]))
        pos += 32
    rows = []
    for i in range(n):
        rec = data[hl + i * rl: hl + (i + 1) * rl]
        if rec[:1] == b'*':
            continue
        row, p = {}, 1
        for name, typ, ln in fields:
            v = rec[p:p + ln].decode('utf-8', 'replace').strip()
            p += ln
            if typ in 'NF':
                try:
                    v = float(v) if v else None
                except ValueError:
                    v = None
            row[name] = v
        rows.append(row)
    return rows


def gc_m(a, b):
    p1, p2 = math.radians(a[0]), math.radians(b[0])
    dl = math.radians(b[1] - a[1])
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * R * math.asin(min(1.0, math.sqrt(h)))


def tour(points, start):
    """Open path through `points` from the one nearest `start`: nearest neighbour, then 2-opt."""
    if len(points) <= 2:
        return sorted(points, key=lambda p: gc_m(start, (p['lat'], p['lon'])))
    left = list(points)
    cur = min(left, key=lambda p: gc_m(start, (p['lat'], p['lon'])))
    path = [cur]
    left.remove(cur)
    while left:
        cur = min(left, key=lambda p: gc_m((path[-1]['lat'], path[-1]['lon']), (p['lat'], p['lon'])))
        path.append(cur)
        left.remove(cur)

    def d(i, j):
        return gc_m((path[i]['lat'], path[i]['lon']), (path[j]['lat'], path[j]['lon']))
    better = True
    while better:
        better = False
        for i in range(1, len(path) - 1):
            for j in range(i + 1, len(path)):
                old = d(i - 1, i) + (d(j, j + 1) if j + 1 < len(path) else 0)
                new = d(i - 1, j) + (d(i, j + 1) if j + 1 < len(path) else 0)
                if new < old - 1:
                    path[i:j + 1] = reversed(path[i:j + 1])
                    better = True
    return path


def offset_s(tz):
    """UTC offset of `tz` at 9 PM local on Dec 24 (winter in the north, summer in the south)."""
    z = ZoneInfo(tz)
    return int(datetime(YEAR, 12, 24, LOCAL_ARRIVAL_H, tzinfo=z).utcoffset().total_seconds())


def _iso6709(txt):
    """'+4230-07115' / '+422231-0710600' -> (lat, lon) degrees."""
    i = max(txt.rfind('+'), txt.rfind('-'))
    out = []
    for part, dd in ((txt[:i], 2), (txt[i:], 3)):
        sign, digits = (-1 if part[0] == '-' else 1), part[1:]
        deg, mins = int(digits[:dd]), int(digits[dd:dd + 2])
        sec = int(digits[dd + 2:dd + 4]) if len(digits) > dd + 2 else 0
        out.append(sign * (deg + mins / 60 + sec / 3600))
    return tuple(out)


def zone_table(path='/usr/share/zoneinfo/zone.tab'):
    """IANA zone -> (country code, (lat, lon)), from the system's tz database table."""
    out = {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            if line.strip() and not line.startswith('#'):
                cc, coord, tz = line.rstrip('\n').split('\t')[:3]
                out[tz.strip()] = (cc, _iso6709(coord))
    return out


def fix_zones(rows):
    """Natural Earth's `timezone` is wrong on some rows (Prague: America/Chicago, San
    Salvador: Asia/Manila). A zone that zone.tab gives to another country is replaced by the
    zone of the nearest place in the same country whose zone is right. Returns the fix count."""
    zt = zone_table()
    zc = {tz: v[0] for tz, v in zt.items()}
    for r in rows:
        if not r.get('timezone') and r['name'] in TZ_FILL:
            r['timezone'] = TZ_FILL[r['name']]

    def ok(r):
        tz = r.get('timezone')
        return bool(tz) and zc.get(tz) == r.get('iso_a2')
    good = {}
    for r in rows:
        if ok(r):
            good.setdefault(r.get('iso_a2'), []).append(r)
    fixed = 0
    for r in rows:
        if ok(r):
            continue
        here = (r['latitude'], r['longitude'])
        same = good.get(r.get('iso_a2')) or []
        zones = [tz for tz, (cc, _) in zt.items() if cc == r.get('iso_a2')] or list(zt)
        if same:
            near = min(same, key=lambda x: gc_m(here, (x['latitude'], x['longitude'])))
            r['timezone'] = near['timezone']
        else:                        # no right row in the country: the nearest zone of the table
            r['timezone'] = min(zones, key=lambda tz: gc_m(here, zt[tz][1]))
        fixed += 1
    return fixed


ADM0_FIX = {'Necw Zealand': 'New Zealand'}   # typos in the Natural Earth table
NAME_FIX = {'Shenyeng': 'Shenyang', 'Komsomolsk na Amure': 'Komsomolsk-on-Amur'}
STATE_NAME = {'Québec': 'Quebec', 'District of Columbia': 'Washington D.C.'}
EXTRA_MIN_POP = 250_000         # an extra city is a real city (Natural Earth gives a Siberian
                                # village 'Noginsk' the population of the Noginsk near Moscow)


def pick_stops(rows):
    for r in rows:
        r['adm0name'] = ADM0_FIX.get(r['adm0name'], r['adm0name'])
    rows = [r for r in rows if r.get('timezone') and r['adm0name'] not in SKIP_ADM0]
    by_c = {}
    for r in rows:
        by_c.setdefault(r['adm0name'], []).append(r)
    stops = []

    def add(r, name, kind, country):
        stops.append({'name': name, 'kind': kind, 'country': country, 'lat': round(r['latitude'], 4),
                      'lon': round(r['longitude'], 4), 'tz': r['timezone'], 'pop': int(r['pop_max'] or 0)})
    for c, places in sorted(by_c.items()):
        places.sort(key=lambda r: -(r['pop_max'] or 0))
        cname = COUNTRY_NAME.get(c, c)
        iso = places[0].get('iso_a2')
        if iso in SUB_NATIONAL:
            seen = set()
            for r in places:
                a1 = r.get('adm1name') or ''
                if a1 and a1 not in seen:
                    seen.add(a1)
                    add(r, STATE_NAME.get(a1, a1), 'state', cname)
            continue
        cap = [r for r in places if r.get('adm0cap') == 1 and 'capital' in (r.get('featurecla') or '').lower()] \
            or [r for r in places if r.get('adm0cap') == 1] or places
        chosen = [cap[0]]
        n_extra, km = EXTRA.get(c, (0, 0))
        names = [r['name'] for r in places]
        for r in places:
            if len(chosen) > n_extra:
                break
            if (r['pop_max'] or 0) < EXTRA_MIN_POP or names.count(r['name']) > 1:
                continue
            if all(gc_m((r['latitude'], r['longitude']), (x['latitude'], x['longitude'])) > km * 1000 for x in chosen):
                chosen.append(r)
        if len(chosen) == 1:
            add(chosen[0], cname, 'country', cname)
        else:
            for r in chosen:
                add(r, f'{NAME_FIX.get(r["name"], r["name"])} ({cname})', 'city', cname)
    return stops


def schedule(stops):
    for s in stops:
        s['off'] = offset_s(s['tz'])
    offs = sorted({s['off'] for s in stops}, reverse=True)
    day = datetime(YEAR, 12, 24, tzinfo=timezone.utc).timestamp()
    order, prev, meta = [], POLE, {}
    for k, o in enumerate(offs):
        grp = [s for s in stops if s['off'] == o]
        start = day + LOCAL_ARRIVAL_H * 3600 - o
        nxt = day + LOCAL_ARRIVAL_H * 3600 - offs[k + 1] if k + 1 < len(offs) else start + SLOT_MAX_S
        span = max(600, min(SLOT_MAX_S, nxt - start) - 120)
        if o == -5 * 3600:                       # the escort slot: south, join-up, then north
            south = tour([s for s in grp if s['lat'] < 30], prev)
            north = [s for s in grp if s['lat'] >= 30]
            ma = min(north, key=lambda s: gc_m(RP, (s['lat'], s['lon'])))
            rp = {'name': 'RP', 'kind': 'rp', 'lat': RP[0], 'lon': RP[1]}
            path = south + [rp] + tour(north, (ma['lat'], ma['lon']))
        else:
            path = tour(grp, prev)
        legs = [gc_m(prev, (path[0]['lat'], path[0]['lon']))]
        legs += [gc_m((a['lat'], a['lon']), (b['lat'], b['lon'])) for a, b in zip(path, path[1:])]
        # the hop from the last slot is flown inside this slot: stops are timed by distance
        # from where Santa left, so the first stop comes a little after 9 PM, never in a jump
        total, run = sum(legs) or 1.0, 0.0
        for i, s in enumerate(path):
            run += legs[i]
            s['t'] = round(start + span * run / total, 1)
            if s['kind'] == 'rp':
                meta['t_rp'] = s['t']
        order += path
        prev = (path[-1]['lat'], path[-1]['lon'])
    hi = [s for s in order if s['name'] == 'Hawaii']
    meta['t_hi'] = hi[0]['t'] if hi else order[-1]['t']
    meta['t_launch'] = order[0]['t'] - LAUNCH_LEAD_S
    meta['t0'] = meta['t_launch'] - T0_LEAD_S
    meta['t_end'] = order[-1]['t'] + HOME_S
    meta['rp'] = list(RP)
    return order, meta


def main(src, dst):
    blob = open(src, 'rb').read()
    got = hashlib.sha256(blob).hexdigest()
    if got != NE_SHA256:
        sys.exit(f'{src}: sha256 {got} is not the pinned Natural Earth 5.1.2 zip')
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        dbf = next(n for n in z.namelist() if n.endswith('.dbf'))
        rows = read_dbf(z.read(dbf))
    print(f'time zones fixed from zone.tab: {fix_zones(rows)}')
    stops = pick_stops(rows)
    order, meta = schedule(stops)
    meta['source'] = 'Natural Earth 1:10m populated places 5.1.2 (public domain)'
    out = {'meta': meta, 'stops': [{k: s[k] for k in ('name', 'kind', 't', 'lat', 'lon', 'tz') if k in s}
                                   | ({'country': s['country']} if 'country' in s else {}) for s in order]}
    with open(dst, 'w') as f:
        json.dump(out, f, indent=0, ensure_ascii=False)
        f.write('\n')
    kinds = {}
    for s in order:
        kinds[s['kind']] = kinds.get(s['kind'], 0) + 1
    print(f'{dst}: {len(order)} stops {kinds}, first {order[0]["name"]}, last {order[-1]["name"]}, '
          f'{(meta["t_end"] - meta["t0"]) / 3600:.1f} h')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
