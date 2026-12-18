# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Build simulator/scenarios/santa-tracker.json from a Santa stop list (PLAN v10.5.0 S-W4).

Input: a plan JSON with `meta` (t0, t_launch, t_rp, t_hi, t_end as UNIX times), `track`
(`alt` sampled every `meta.dt` seconds from t0) and `stops` ([{name, t, lat, lon, kind}],
kind = country | state | rp | …). Only `country`, `state` and `rp` stops are used; any other
kind (a private landing point, for example) is dropped, so the route never goes there.

Output: one scenario — SANTA on a `track` path from the North Pole, round the world in
time order, back to the Pole; two elves flying ahead of him; two escort fighters over the
US leg; chat to All Chat Rooms. Standard library only:

    python3 simulator/tools/build_santa.py PLAN.json simulator/scenarios/santa-tracker.json
"""
import json
import math
import os
import sys
from datetime import datetime, timezone

# Not 90°: flat maps (ATAK, CloudTAK) stop near 85°, and a unit at the pole is drawn nowhere
POLE = (84.5, 0.0)
KEEP_KINDS = ('country', 'state', 'rp')
# The plan has one stop for all of Canada (New Brunswick, timed between the Caribbean and
# Mexico). It is replaced by the 13 provinces and territories, at their capitals, each put
# between the two US states of its time zone it fits between (AJ, test12 Dec 18).
CANADA = (   # (after, before, [(name, lat, lon), ...])
    ('ME', 'VT', [('New Brunswick', 45.9636, -66.6431), ('Prince Edward Island', 46.2382, -63.1311),
                  ('Nova Scotia', 44.6488, -63.5752), ('Newfoundland and Labrador', 47.5615, -52.7126),
                  ('Nunavut', 63.7467, -68.5170), ('Quebec', 46.8139, -71.2080)]),
    ('NY', 'NJ', [('Ontario', 45.4215, -75.6972)]),
    ('MN', 'ND', [('Manitoba', 49.8951, -97.1384), ('Saskatchewan', 50.4452, -104.6189)]),
    ('MT', 'ID', [('Alberta', 53.5461, -113.4938), ('Northwest Territories', 62.4540, -114.3718)]),
    ('WA', 'OR', [('British Columbia', 48.4284, -123.3656)]),
    ('CA', 'AK', [('Yukon', 60.7212, -135.0568)]),
)
CANADA_NAMES = {n for _, _, chain in CANADA for n, _, _ in chain}
# The plan's map has countries only: territories are not on it (AJ: "when does puerto rico get
# delivered?" - never). Each is put where it adds the least flying (cheapest insertion), so it
# lands between its neighbours. Capital or main town. The Falklands are left out (disputed).
TERRITORIES = (
    ('Puerto Rico', 18.4655, -66.1057), ('U.S. Virgin Islands', 18.3419, -64.9307),
    ('Guam', 13.4443, 144.7937), ('Northern Mariana Islands', 15.2123, 145.7545),
    ('American Samoa', -14.2756, -170.7020), ('Bermuda', 32.2949, -64.7814),
    ('Cayman Islands', 19.2869, -81.3674), ('Turks and Caicos Islands', 21.4612, -71.1419),
    ('British Virgin Islands', 18.4207, -64.6400), ('Anguilla', 18.2206, -63.0686),
    ('Montserrat', 16.7425, -62.1874), ('Guadeloupe', 16.2411, -61.5331), ('Martinique', 14.6161, -61.0588),
    ('French Guiana', 4.9224, -52.3135), ('Reunion', -20.8823, 55.4504), ('Mayotte', -12.7806, 45.2279),
    ('New Caledonia', -22.2758, 166.4580), ('French Polynesia', -17.5516, -149.5585),
    ('Cook Islands', -21.2367, -159.7777), ('Niue', -19.0544, -169.8672), ('Faroe Islands', 62.0079, -6.7900),
    ('Gibraltar', 36.1408, -5.3536),
    ('Saint Pierre and Miquelon', 46.7811, -56.1764), ('Saint Helena', -15.9244, -5.7181),
)
TERRITORY_NAMES = {n for n, _, _ in TERRITORIES}


def add_territories(stops):
    """Insert each territory between the two stops where it adds the least distance; its
    time is half way between them (smooth() then re-times by distance). Never before the
    first stop or after the last."""
    out = list(stops)
    for name, lat, lon in TERRITORIES:
        best = None
        for i in range(len(out) - 1):
            a, b = out[i], out[i + 1]
            if a['kind'] == 'rp':
                continue                       # the escorts join at the rp: nothing right after it
            here = (lat, lon)
            extra = gc_m((a['lat'], a['lon']), here) + gc_m(here, (b['lat'], b['lon'])) \
                - gc_m((a['lat'], a['lon']), (b['lat'], b['lon']))
            if best is None or extra < best[0]:
                best = (extra, i)
        i = best[1]
        out.insert(i + 1, {'name': name, 'kind': 'country', 'lat': lat, 'lon': lon,
                           't': (out[i]['t'] + out[i + 1]['t']) / 2})
    return out


def add_canada(stops):
    """Drop the plan's single 'Canada' stop; add the provinces and territories, spread
    evenly in time between their two US neighbours (smooth() then re-times them by distance)."""
    out = [x for x in stops if x['name'] != 'Canada']
    byname = {x['name']: x for x in out}
    for after, before, chain in CANADA:
        if after not in byname or before not in byname:
            continue
        ta, tb = byname[after]['t'], byname[before]['t']
        for i, (name, lat, lon) in enumerate(chain, 1):
            out.append({'name': name, 'kind': 'state', 'lat': lat, 'lon': lon,
                        't': ta + (tb - ta) * i / (len(chain) + 1)})
    return sorted(out, key=lambda x: x['t'])
SMOOTH_BLOCK_S = int(os.environ.get('SANTA_SMOOTH_BLOCK_S', 2 * 3600))   # see smooth()
ELF_PREP_LEAD_S = 3600          # LITTLE DRUMMER BOY (prep elf) flies 60:00 ahead of Santa
ELF_LZ_LEAD_S = 3510            # TREE SKIRT (landing elf) flies 58:30 ahead
ESCORT_SIDE_M = 20_000          # escorts fly on Santa's wings: 20 km to his left and right,
ESCORT_BACK_M = 5_000           # 5 km behind him, square to his heading (not a fixed lat offset)
ESCORT_TURN_S = 10              # each leg starts and ends with a wing point, 10 s from the stop
ESCORT_WAIT_S = 900             # the jets are on the map, waiting at the join-up, 15 min early
CHAT_EVERY_S = 1200             # a "next stop" chat every 20 min of the trip
HQ_TALK = (                     # JINGLE BELLE at North Pole HQ, used in turn
    'Sleigh is on schedule. Weather is good along the route.',
    'Reindeer status green. Rudolph has the lead.',
    'Gift count is on track. Keep it moving, team.',
    'Nice list confirmed for the next sector.',
    'Headwinds ahead. Santa, add two minutes to your next leg.',
    'Command center is all eyes on you. Great work, elves.',
    'Airspace over {stop} is clear. Santa, you are cleared through.',
    'Air traffic over {stop} is holding for the sleigh. Clear airspace ahead.',
    'Cocoa break at HQ. Do not tell Santa.',
    'It is a bit foggy out there. Glad we have Rudolph and his red nose to guide the way.',
    'Mrs. Claus says to wear your scarf, Santa. It is cold up high.',
    'Toy shop reports the sack is still half full. Plenty of presents left.',
    'Comet and Cupid are asking for a carrot break. Request denied. Keep flying.',
    'Snow line ahead. Reindeer, keep your hooves warm.',
    'Northern lights are bright tonight. Beautiful view from HQ.',
    'Workshop is quiet. Every elf is watching the map.',
    'Santa, the naughty list is checked twice. You are good to go.',
    'Sleigh bells are loud and clear on our end.',
    'Roger that, Santa. Your track is solid on the TAK Server. HQ has you.',
    'Roger, elves. HQ sees both of you on the TAK Server. Good spacing.',
    'Gingerbread is out of the oven at HQ. Save some room, Santa.',
    'Blitzen reports a tailwind. Enjoy the free speed.',
    'Weather check: light snow and a full moon. Perfect sleigh weather.',
)
US_STATES = dict(zip(
    'AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ '
    'NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY DC'.split(),
    ['Alabama', 'Alaska', 'Arizona', 'Arkansas', 'California', 'Colorado', 'Connecticut', 'Delaware',
     'Florida', 'Georgia', 'Hawaii', 'Idaho', 'Illinois', 'Indiana', 'Iowa', 'Kansas', 'Kentucky',
     'Louisiana', 'Maine', 'Maryland', 'Massachusetts', 'Michigan', 'Minnesota', 'Mississippi',
     'Missouri', 'Montana', 'Nebraska', 'Nevada', 'New Hampshire', 'New Jersey', 'New Mexico',
     'New York', 'North Carolina', 'North Dakota', 'Ohio', 'Oklahoma', 'Oregon', 'Pennsylvania',
     'Rhode Island', 'South Carolina', 'South Dakota', 'Tennessee', 'Texas', 'Utah', 'Vermont',
     'Virginia', 'Washington', 'West Virginia', 'Wisconsin', 'Wyoming', 'Washington DC']))
# The plan uses short map names; chat uses full names. None = Santa flies there, the chat
# does not name it (breakaway regions: naming them in a kids' tracker takes a side).
DISPLAY = {
    'Antigua and Barb.': 'Antigua and Barbuda', 'Bosnia and Herz.': 'Bosnia and Herzegovina',
    'Central African Rep.': 'the Central African Republic', 'Dem. Rep. Congo': 'DR Congo',
    'Dominican Rep.': 'the Dominican Republic', 'Eq. Guinea': 'Equatorial Guinea',
    'Marshall Is.': 'the Marshall Islands', 'S. Sudan': 'South Sudan', 'Solomon Is.': 'the Solomon Islands',
    'St. Kitts and Nevis': 'Saint Kitts and Nevis', 'St. Vin. and Gren.': 'Saint Vincent and the Grenadines',
    'Bahamas': 'the Bahamas', 'U.S. Virgin Islands': 'the U.S. Virgin Islands',
    'Northern Mariana Islands': 'the Northern Mariana Islands', 'Cayman Islands': 'the Cayman Islands',
    'Turks and Caicos Islands': 'the Turks and Caicos Islands', 'British Virgin Islands': 'the British Virgin Islands',
    'Cook Islands': 'the Cook Islands', 'Faroe Islands': 'the Faroe Islands', 'Northwest Territories': 'the Northwest Territories', 'N. Cyprus': None, 'Somaliland': None,
}


def show(name):
    """The name chat uses for a plan stop (None: not named)."""
    return US_STATES.get(name) or DISPLAY.get(name, name)


def join_places(names):
    """'A, B and C'; only commas when a name has 'and' in it (Trinidad and Tobago)."""
    if len(names) == 1:
        return names[0]
    if any(' and ' in n for n in names):
        return ', '.join(names)
    return ', '.join(names[:-1]) + ' and ' + names[-1]


DELIVERY_GROUP_S = 300          # stops within 5 min of the first share one "delivered" line
DELIVERY_MAX = 6                # at most this many places in one line
DELIVERY_GAP_S = 120            # at least 2 min between two "delivered" lines
DELIVERY_TALK = (               # (sender, text), used in turn; {places} = "A, B and C"
    ('santa', 'Presents delivered: {places}. Ho ho ho!'),
    ('hq', 'HQ copies. {places}: delivered.'),
    ('santa', 'Stockings filled in {places}.'),
    ('hq', 'Delivery confirmed in {places}. Nice list is happy.'),
    ('santa', '{places}: done. The cookies were great.'),
    ('hq', 'Gifts are under the trees in {places}.'),
    ('santa', 'All quiet in {places}. Presents are out.'),
    ('hq', 'Roger, Santa. {places} checked off the list.'),
)
CROSSING_GAP_S = 3 * 3600       # at most one equator call every 3 h of the trip
CROSSING_TALK = {
    'equator': ('Santa, you are crossing the equator. Welcome to the {side} half of the world.',
                'Equator crossing confirmed. Reindeer, watch the heat down there.'),
    'dateline': ('Santa is crossing the International Date Line. It is yesterday over there. Keep going.',),
    'prime': ('Crossing the prime meridian. Longitude zero. Nice and straight, Santa.',),
}


def crossings(pts):
    """(t, kind, side) where Santa's track crosses the equator, the date line or the
    prime meridian. Times are interpolated between two track points."""
    out = []
    for a, b in zip(pts, pts[1:]):
        if (a[1] > 0) != (b[1] > 0) and abs(a[1]) < 30:
            f = abs(a[1]) / (abs(a[1]) + abs(b[1]))
            out.append((a[0] + f * (b[0] - a[0]), 'equator', 'south' if b[1] < 0 else 'north'))
        if abs(b[2] - a[2]) > 180:
            out.append(((a[0] + b[0]) / 2, 'dateline', ''))
        elif a[2] * b[2] < 0 and a[1] < 80:
            f = abs(a[2]) / (abs(a[2]) + abs(b[2]))
            out.append((a[0] + f * (b[0] - a[0]), 'prime', ''))
    return out


ELF_TALK = (                    # (sender, text), used in turn between the stop calls
    ('elf2', 'Rooftop is clear. Landing zone marked.'),
    ('elf1', 'House is prepped. Stockings hung, everyone asleep.'),
    ('elf2', 'This is soo tinsel!'),
    ('elf1', 'Cookies and milk confirmed on the table.'),
    ('elf2', 'Snow on the roof. Landing lights are on.'),
    ('elf1', 'One kid is still awake. Holding until lights out.'),
    ('elf2', 'All quiet. Bring him in.'),
    ('elf1', 'Dog is asleep by the fire. Approach is clear.'),
    ('elf2', 'Chimney is clear. No fire in the fireplace.'),
    ('elf1', 'Tree is lit and the presents spot is ready.'),
    ('elf2', 'Found a note for Santa. It says please bring a puppy.'),
    ('elf1', 'Carrots out for the reindeer. Dasher will be happy.'),
    ('elf2', 'Mistletoe on the porch. Landing lights are on.'),
    ('elf1', 'Cat on the roof. Moving it to the porch. Stand by.'),
    ('elf2', 'Rooftop has fresh snow. Soft landing for the sleigh.'),
    ('elf1', 'Cookie count is good. Chocolate chip, his favorite.'),
)
OCEAN_LEG_M = 600_000           # legs longer than this get a mid point at cruise altitude
CRUISE_HAE_M = 7620.0           # 25,000 ft
LAND_HAE_M = 1524.0             # 5,000 ft over a stop
R = 6371008.8
# The real NORAD Tracks Santa phone line (public; staffed on Dec 24, 4 AM to midnight MST per
# NORAD's announcements). Re-check noradsanta.org each year before Christmas Eve.
HOTLINE = '1-877-HI-NORAD (1-877-446-6723)'
HOTLINE_DIAL = '1-877-446-6723'     # on SANTA's contact: ATAK shows it with a call button
# Stops the source plan flies outside the night (Central America at about 0600 local, Mexico
# at about 2000): UTC offset in hours. They are moved into the North America sweep at about
# NIGHT_LOCAL_H local time, where the detour from the route is shortest.
RETIME = {'Mexico': -6, 'Guatemala': -6, 'Belize': -6, 'El Salvador': -6, 'Honduras': -6,
          'Nicaragua': -6, 'Costa Rica': -6}
NIGHT_LOCAL_H = 22.5
RETIME_WINDOW_S = 2 * 3600       # look for the splice point within ±2 h of that time
RETIME_SPEED_MPS = 3000.0        # the detour gets this much time; every later stop moves later by it


def gc_m(a, b):
    p1, p2 = math.radians(a[0]), math.radians(b[0])
    dl = math.radians(b[1] - a[1])
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * R * math.asin(min(1.0, math.sqrt(h)))


def gc_bearing(a, b):
    p1, p2 = math.radians(a[0]), math.radians(b[0])
    dl = math.radians(b[1] - a[1])
    y = math.sin(dl) * math.cos(p2)
    x = math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(dl)
    return math.degrees(math.atan2(y, x)) % 360


def gc_dest(a, brg, d):
    p1, l1, b, dr = math.radians(a[0]), math.radians(a[1]), math.radians(brg), d / R
    p2 = math.asin(math.sin(p1) * math.cos(dr) + math.cos(p1) * math.sin(dr) * math.cos(b))
    l2 = l1 + math.atan2(math.sin(b) * math.sin(dr) * math.cos(p1), math.cos(dr) - math.sin(p1) * math.sin(p2))
    return math.degrees(p2), (math.degrees(l2) + 540) % 360 - 180


def wing(pt, heading, side):
    """Where an escort sits for Santa at `pt` flying `heading`: side +1 = right, -1 = left."""
    back = gc_dest((pt[1], pt[2]), (heading + 180) % 360, ESCORT_BACK_M)
    return gc_dest(back, (heading + 90 * side) % 360, ESCORT_SIDE_M)


def gc_mid(a, b):
    p1, l1, p2, l2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    x = math.cos(p1) * math.cos(l1) + math.cos(p2) * math.cos(l2)
    y = math.cos(p1) * math.sin(l1) + math.cos(p2) * math.sin(l2)
    z = math.sin(p1) + math.sin(p2)
    return math.degrees(math.atan2(z, math.hypot(x, y))), math.degrees(math.atan2(y, x))


def retime(stops, plan_t0):
    """Move the RETIME stops into the night: as one group, nearest-neighbor ordered, spliced
    between the two consecutive stops (within ±RETIME_WINDOW_S of the target time) where the
    detour is shortest. Their times are spread over that gap by distance."""
    group = [s for s in stops if s['name'] in RETIME]
    rest = [s for s in stops if s['name'] not in RETIME]
    if not group:
        return stops, None, 0.0
    # the night of Dec 24 at that offset, as a UNIX time
    day = datetime.fromtimestamp(plan_t0, timezone.utc).replace(hour=0, minute=0, second=0)
    target = day.timestamp() + (NIGHT_LOCAL_H - RETIME[group[0]['name']]) * 3600
    best = None
    for i in range(len(rest) - 1):
        a, b = rest[i], rest[i + 1]
        if abs((a['t'] + b['t']) / 2 - target) > RETIME_WINDOW_S or a['kind'] == 'rp' or b['kind'] == 'rp':
            continue
        todo, cur, order = list(group), (a['lat'], a['lon']), []
        while todo:
            n = min(todo, key=lambda s: gc_m(cur, (s['lat'], s['lon'])))
            order.append(n)
            todo.remove(n)
            cur = (n['lat'], n['lon'])
        path = [(a['lat'], a['lon'])] + [(s['lat'], s['lon']) for s in order] + [(b['lat'], b['lon'])]
        legs = [gc_m(p, q) for p, q in zip(path, path[1:])]
        detour = sum(legs) - gc_m(path[0], path[-1])
        if best is None or detour < best[0]:
            best = (detour, i, order, legs)
    if best is None:
        return stops, None, 0.0
    _, i, order, legs = best
    a, b = rest[i], rest[i + 1]
    total, run = sum(legs), 0.0
    shift = max(0.0, total / RETIME_SPEED_MPS - (b['t'] - a['t']))
    span = (b['t'] - a['t']) + shift
    placed = []
    for s, leg in zip(order, legs):
        run += leg
        placed.append(dict(s, t=a['t'] + span * run / total))
    after = [dict(s, t=s['t'] + shift) for s in rest[i + 1:]]
    print(f'retimed {len(order)} stops between {a["name"]} and {b["name"]} '
          f'(+{best[0] / 1000:.0f} km detour, {datetime.fromtimestamp(placed[0]["t"], timezone.utc):%H:%MZ}'
          f'–{datetime.fromtimestamp(placed[-1]["t"], timezone.utc):%H:%MZ})')
    print(f'  later stops move {shift / 60:.0f} min later')
    return rest[:i + 1] + placed + after, b['t'], shift


def smooth(stops, block_s):
    """Even out Santa's speed. The plan flies about 630 m/s between close stops and up to
    5 km/s on long legs, so on the map he goes slow, fast, slow, fast. Anchor stops keep
    their time: the first, the last, the escort join-up (rp) and the first stop of each
    `block_s` of the trip. Between two anchors the stops are re-timed by distance, so the
    speed is the same for the whole block and each stop moves less than one block."""
    if len(stops) < 3:
        return stops
    t_first = stops[0]['t']
    anchors, next_block = {0, len(stops) - 1}, t_first
    for i, st in enumerate(stops):
        if st['kind'] == 'rp':
            anchors.add(i)
        if st['t'] >= next_block:
            anchors.add(i)
            next_block = st['t'] + block_s
    anchors = sorted(anchors)
    out = [dict(st) for st in stops]
    for i, j in zip(anchors, anchors[1:]):
        legs = [gc_m((stops[k]['lat'], stops[k]['lon']), (stops[k + 1]['lat'], stops[k + 1]['lon']))
                for k in range(i, j)]
        total = sum(legs)
        if total <= 0:
            continue
        span, run = stops[j]['t'] - stops[i]['t'], 0.0
        for k in range(i + 1, j):
            run += legs[k - i - 1]
            out[k]['t'] = stops[i]['t'] + span * run / total
    return out


def hhmmz(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime('%H%MZ')


def r(x, n=5):
    return round(x, n)


def main(src, dst):
    plan = json.load(open(src))
    m = plan['meta']
    t0_epoch = math.floor(m['t0'] / 60) * 60          # the clock starts on a whole minute
    t0 = datetime.fromtimestamp(t0_epoch, timezone.utc)

    def rel(epoch):
        return r(epoch - t0_epoch, 1)

    stops = sorted((s for s in plan['stops'] if s['kind'] in KEEP_KINDS), key=lambda s: s['t'])
    stops, shift_from, shift = retime(stops, m['t0'])
    stops = add_canada(stops)
    stops = add_territories(stops)
    stops = smooth(stops, SMOOTH_BLOCK_S)

    def shifted_meta(key):           # a plan time after the splice point moves with the stops
        t = m[key]
        return t + shift if shift_from is not None and t >= shift_from else t
    dropped = sum(1 for x in plan['stops'] if x['kind'] not in KEEP_KINDS)
    t_launch, t_end = rel(m['t_launch']), rel(shifted_meta('t_end'))

    # ── Santa's track: Pole → stops → Pole ──
    pts = [[0.0, POLE[0], POLE[1], 0.0], [t_launch, POLE[0], POLE[1], 0.0]]
    for s in stops:
        prev = pts[-1]
        here = (s['lat'], s['lon'])
        t = rel(s['t'])
        if t <= prev[0]:
            continue
        if gc_m((prev[1], prev[2]), here) > OCEAN_LEG_M:
            mid = gc_mid((prev[1], prev[2]), here)
            pts.append([r((prev[0] + t) / 2, 1), r(mid[0]), r(mid[1]), CRUISE_HAE_M])
        pts.append([t, r(here[0]), r(here[1]), LAND_HAE_M])
    last_stop_t = pts[-1][0]
    mid = gc_mid((pts[-1][1], pts[-1][2]), POLE)
    pts.append([r((last_stop_t + t_end) / 2, 1), r(mid[0]), r(mid[1]), CRUISE_HAE_M])
    pts.append([t_end, POLE[0], POLE[1], 0.0])
    duration = int(t_end + 600)

    def shifted(lead):
        out = [[r(p[0] - lead, 1)] + p[1:] for p in pts if p[0] - lead > 0]
        return out

    def escort(side, t_from, t_to):
        """An escort's track on Santa's wing. Each leg of Santa's track gives two points: one
        just after its start and one just before its end, both square to that leg's heading,
        so the jet holds its place along the leg and swings round with him at a stop."""
        legs = [(a, b) for a, b in zip(pts, pts[1:]) if t_from <= a[0] and b[0] <= t_to and b[0] > a[0]]
        out = []
        for a, b in legs:
            hdg = gc_bearing((a[1], a[2]), (b[1], b[2]))
            span = b[0] - a[0]
            times = (a[0] + ESCORT_TURN_S, b[0] - ESCORT_TURN_S) if span > 3 * ESCORT_TURN_S else (a[0],)
            for t in times:
                f = (t - a[0]) / span          # 10 s into a leg: a straight line is close enough
                lat, lon = wing([t, a[1] + (b[1] - a[1]) * f, a[2] + (b[2] - a[2]) * f], hdg, side)
                t = r(t, 1)
                if not out or t > out[-1][0]:
                    out.append([t, r(lat), r(lon), a[3] if f < 0.5 else b[3]])
        return out

    t_rp = rel(m['t_rp'])
    t_detach = rel(shifted_meta('t_hi'))
    entities = [
        {'id': 'santa', 'callsign': 'SANTA', 'type': 'a-f-G-U-C', 'team': 'Red', 'role': 'Team Lead',
         'path': {'kind': 'track', 'points': pts}, 'interval_s': 2, 'stale_s': 60, 'phone': HOTLINE_DIAL, 'contact': True,
         'remarks': ('Santa Claus, sleigh and nine reindeer. Simulated for the holidays. '
                     f'Kids: call NORAD Tracks Santa at {HOTLINE} on Dec 24 (4 AM to midnight '
                     'Mountain Time), or see noradsanta.org.')},
        # Command at the North Pole: a White HQ user that does not move.
        {'id': 'hq', 'callsign': 'JINGLE BELLE', 'type': 'a-f-G-U-C', 'team': 'White', 'role': 'HQ',
         'contact': True, 'interval_s': 10, 'stale_s': 60,
         'path': {'kind': 'track', 'points': [[0, POLE[0], POLE[1], 0.0], [t_end, POLE[0], POLE[1], 0.0]]},
         'remarks': 'North Pole Christmas Eve command center. Runs the flight from the Pole.'},
        # The elves are team members like a real ATAK user: a Green team dot, listed in Contacts.
        {'id': 'elf1', 'callsign': 'LITTLE DRUMMER BOY', 'type': 'a-f-G-U-C', 'team': 'Green',
         'role': 'Team Lead', 'contact': True,
         'path': {'kind': 'track', 'points': shifted(ELF_PREP_LEAD_S)}, 'interval_s': 5, 'stale_s': 60,
         'spawn_at_s': t_launch, 'despawn_at_s': r(last_stop_t - ELF_PREP_LEAD_S, 1),
         'remarks': 'Prep elf: gets each house ready, 60 minutes ahead of Santa.'},
        {'id': 'elf2', 'callsign': 'TREE SKIRT', 'type': 'a-f-G-U-C', 'team': 'Green', 'contact': True,
         'path': {'kind': 'track', 'points': shifted(ELF_LZ_LEAD_S)}, 'interval_s': 5, 'stale_s': 60,
         'spawn_at_s': t_launch, 'despawn_at_s': r(last_stop_t - ELF_LZ_LEAD_S, 1),
         'remarks': 'Landing elf: marks the rooftop for the sleigh, 58 minutes ahead of Santa.'},
    ]
    esc = escort(1, t_rp, t_detach)
    esc_on, esc_off = r(t_rp - ESCORT_WAIT_S, 1), esc[-1][0] if esc else t_detach
    if len(esc) >= 2:
        for i, side in ((1, -1), (2, 1)):           # JINGLE 1 on the left wing, JINGLE 2 on the right
            trk = escort(side, t_rp, t_detach)
            trk.insert(0, [esc_on] + trk[0][1:])    # waiting on station at the join-up point
            entities.append({
                'id': f'escort{i}', 'callsign': f'JINGLE {i}', 'type': 'a-f-A-M-F-F',
                'path': {'kind': 'track', 'points': trk},
                'interval_s': 2, 'stale_s': 30, 'spawn_at_s': esc_on, 'despawn_at_s': esc_off,
                'remarks': 'Holiday escort over North America.'})
    on_map = {e['id']: (e.get('spawn_at_s', 0), e.get('despawn_at_s', float('inf'))) for e in entities}
    visit_t = [(rel(st['t']), st['name']) for st in stops if st['kind'] in ('country', 'state')]

    def next_stop(t):
        """The stop Santa reaches next after time t (what HQ talks about then)."""
        return next((show(n) for vt, n in visit_t if vt > t and show(n)), None)

    # ── chat ──
    events = []

    def chat(t, who, text):
        lo, hi = on_map.get(who, (0, float('inf')))
        if not lo <= t <= hi:            # a unit talks only while it is on the map
            return
        if 0 <= t < duration:
            events.append({'at_s': r(t, 1), 'kind': 'chat', 'from': who, 'text': text.upper()})

    nstops = sum(1 for s in stops if s['kind'] in ('country', 'state'))
    chat(10, 'hq', 'North Pole HQ is up. All stations, radio check.')
    chat(30, 'santa', f'Sleigh is loaded. {nstops} stops tonight. Reindeer are hot.')
    chat(t_launch - 20, 'elf1', f'Prep team is moving. First stop {stops[0]["name"]} at {hhmmz(stops[0]["t"])}.')
    chat(t_launch - 60, 'hq', 'Santa, you are cleared for takeoff. Have a good flight.')
    chat(t_launch, 'santa', 'Wheels up from the North Pole.')
    chat(t_launch + 15, 'hq', 'Roger that, Santa. HQ has got you. Tracking you on the TAK Server.')
    chat(t_launch + 30, 'elf2', 'This is soo tinsel!')
    chat(t_launch + 60, 'elf1', f'Kids: want to ask where Santa is? Call NORAD Tracks Santa at {HOTLINE}.')
    nxt = t_launch + CHAT_EVERY_S
    called, slot = set(), [0]
    for s in stops:
        t = rel(s['t'])
        if s['kind'] == 'rp':
            chat(t - 900, 'hq', 'JINGLE flight, this is HQ. Santa is inbound over the Atlantic. '
                                'Join-up point is off Cape Cod.')
            chat(t - 840, 'escort1', 'HQ, JINGLE 1. Two jets airborne, on station at the join-up point.')
            chat(t - 300, 'santa', 'Five minutes to the join-up point. Escorts, call when you see me.')
            chat(t - 120, 'escort2', 'JINGLE 2. Tally ho. One sleigh, nine reindeer and a red nose.')
            chat(t, 'escort1', 'JINGLE 1 and 2 have the sleigh. Escort is on.')
            chat(t + 30, 'hq', 'Roger that. HQ has all three of you on the TAK Server.')
            chat(t + 90, 'santa', 'Good to see you, JINGLE. Stay out of Rudolph\'s glare. Ho ho ho.')
            chat(t + 150, 'hq', 'Escort, welcome to the team. Bring him safe across America.')
            chat(t + 1800, 'escort2', 'JINGLE 2. All quiet. The reindeer are faster than we are. Do not tell the Air Force.')
            chat(t + 5400, 'escort1', 'JINGLE 1. Still on his wing. Santa just waved at us.')
            continue
        first = s['name'] not in called and bool(show(s['name']))   # one call per stop
        called.add(s['name'])
        while nxt < t:
            n = slot[0]
            slot[0] += 1
            if first:
                chat(nxt, ('santa', 'elf1', 'elf2')[n % 3],
                     f'Next stop {show(s["name"])}, time over target {hhmmz(s["t"])}.')
                first = False
            if n % 4 == 0:                       # some elf talk between the stop calls
                who, text = ELF_TALK[(n // 4) % len(ELF_TALK)]
                chat(nxt + 90, who, text)
            if n % 5 == 2:                       # and a word from HQ now and then
                where = next_stop(nxt + 300)
                line = HQ_TALK[(n // 5) % len(HQ_TALK)]
                if where or '{stop}' not in line:
                    chat(nxt + 300, 'hq', line.format(stop=where))
            nxt += CHAT_EVERY_S
    # every country and state, named once it is delivered: stops close in time share a line
    groups, cur = [], []
    for vt, n in visit_t:
        if not show(n):
            continue
        if cur and (vt - cur[0][0] > DELIVERY_GROUP_S or len(cur) >= DELIVERY_MAX):
            groups.append(cur)
            cur = []
        cur.append((vt, n))
    if cur:
        groups.append(cur)
    said_at = -DELIVERY_GAP_S
    for k, g in enumerate(groups):
        t = max(g[-1][0] + 20, said_at + DELIVERY_GAP_S)
        who, text = DELIVERY_TALK[k % len(DELIVERY_TALK)]
        chat(t, who, text.format(places=join_places([show(n) for _, n in g])))
        said_at = t
    t_ca = next((vt for vt, n in visit_t if n in CANADA_NAMES), None)
    if t_ca is not None:
        chat(t_ca - 60, 'hq', 'Santa is over Canada. Hello and bonjour to all the kids in Canada!')
    # the Atlantic: the first long leg from Africa west to the Americas
    for i, (a, b) in enumerate(zip(pts, pts[1:])):
        if a[2] > -26 and b[2] < -32 and abs(a[1]) < 60:
            land = next((p for p in pts[i + 1:] if p[3] == LAND_HAE_M), b)
            chat(a[0] + 60, 'santa', 'Feet wet over the Atlantic. Long water crossing, no rooftops for a while.')
            chat(a[0] + 120, 'hq', 'Roger, Santa. HQ has you over the ocean on the TAK Server. Reindeer, pace yourselves.')
            chat(a[0] + 240, 'elf2', 'Landing team is already on the other side. The Americas are ready for you.')
            chat(land[0] - 120, 'santa', 'Feet dry. Hello, Americas.')
            break
    last, said = {}, {}
    for t, kind, side in crossings(pts):
        if kind == 'equator' and t - last.get(kind, -CROSSING_GAP_S) < CROSSING_GAP_S:
            continue
        if kind == 'prime' and kind in last:
            continue
        lines = CROSSING_TALK[kind]
        chat(t, 'hq', lines[said.get(kind, 0) % len(lines)].format(side=side))
        last[kind], said[kind] = t, said.get(kind, 0) + 1
    chat(esc_off - 60, 'escort1', 'JINGLE flight is detaching. Merry Christmas, Santa.')
    chat(esc_off + 30, 'hq', 'Escort, thanks for the help. HQ has Santa from here.')
    chat(last_stop_t + 60, 'santa', 'Last stop is done. Heading home to the North Pole.')
    chat(last_stop_t + 90, 'hq', 'Roger that, Santa. We have you on the TAK Server all the way home.')
    chat(t_end - 30, 'hq', 'Welcome home, Santa. Mission complete. Merry Christmas, everyone.')
    chat(t_end - 60, 'santa', 'Sleigh is down at the North Pole. Merry Christmas to all, and to all a good night.')
    events.sort(key=lambda e: e['at_s'])

    doc = {
        'name': 'santa-tracker',
        'title': 'Santa Tracker',
        'story': ('Santa flies from the North Pole around the world on Christmas Eve, visiting about '
                  f'{nstops} countries and states near 2100-2300 local time, then flies home. Two elves fly '
                  'ahead of him, two escorts join him over North America, and the team talks in chat. '
                  'Start Live on Dec 24 to follow the real clock, or pick a start time and a fast tempo '
                  'to rehearse. Route points: Natural Earth country and state centroids.'),
        'version': 2,
        'duration_s': duration,
        'loop': False,
        'default_tempo': 1,
        'clock': {'month': t0.month, 'day': t0.day, 'time_utc': t0.strftime('%H:%M:%S')},
        'defaults': {'interval_s': 5, 'stale_s': 60, 'team': 'Red', 'role': 'Team Member', 'lane': '1'},
        'entities': entities,
        'events': events,
    }
    with open(dst, 'w') as f:
        json.dump(doc, f, separators=(',', ':'))
        f.write('\n')
    print(f'{dst}: {len(pts)} track points, {len(entities)} units, {len(events)} chats, '
          f'{duration / 3600:.1f} h, clock {doc["clock"]}, dropped {dropped} stop(s) of other kinds')
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # python3 -I leaves it out
    import check_santa                   # every place / time call-out against the track
    checked, problems = check_santa.check(json.loads(json.dumps(doc)), plan)
    print(f'call-outs checked: {checked}, problems: {len(problems)}')
    for p in problems:
        print('  ', p)
    if problems:
        sys.exit('call-outs do not match the track: fix the builder before using this file')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
