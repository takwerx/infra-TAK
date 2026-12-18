# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Build simulator/scenarios/santa-tracker.json from Santa's route (PLAN v10.5.0).

Input: simulator/tools/santa_route.json, made by make_santa_route.py from Natural Earth
(public domain): `meta` (t0, t_launch, t_rp, t_hi, t_end as UNIX times) and `stops`
([{name, kind, t, lat, lon, tz, country}], kind = country | state | city | rp).

Output: one scenario — SANTA on a `track` path from the North Pole, round the world in
time order, back to the Pole; two elves flying ahead of him; two escort fighters from the
join-up off Cape Cod to Hawaii; HQ at the Pole; chat to All Chat Rooms. check_santa.py
checks every call-out against the track and the build fails on a problem. Stdlib only:

    python3 -I simulator/tools/build_santa.py simulator/tools/santa_route.json simulator/scenarios/santa-tracker.json
"""
import json
import math
import os
import sys
from datetime import datetime, timezone

# Not 90°: flat maps (ATAK, CloudTAK) stop near 85°, and a unit at the pole is drawn nowhere
POLE = (84.5, 0.0)
KEEP_KINDS = ('country', 'state', 'city', 'rp')
STOP_KINDS = ('country', 'state', 'city')     # a place kids live (not the escort join-up)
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


# Chat names countries, US states and Canadian provinces, never a city (AJ Dec 18: "city
# (country) was getting out of hand in the chat"): Santa still flies to every city; the chat
# says its country.
COUNTRY_CHAT = {
    'Georgia (the country)': 'the country of Georgia', 'Congo (Brazzaville)': 'the Republic of the Congo',
    'Congo (Kinshasa)': 'DR Congo', 'Guinea Bissau': 'Guinea-Bissau',
}


def chat_name(stop):
    """The place the chat names for a plan stop: the state or province, else the country
    (None: not named)."""
    if stop['kind'] == 'state':
        return show(stop['name'])
    c = stop.get('country') or stop['name']
    return COUNTRY_CHAT.get(c, show(c))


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
    if not m.get('source'):
        sys.exit(f'{src}: not a route from make_santa_route.py (no meta.source)')
    stops = smooth(stops, SMOOTH_BLOCK_S)   # 37 speed jumps -> 7; arrivals stay 8-11 PM local

    dropped = sum(1 for x in plan['stops'] if x['kind'] not in KEEP_KINDS)
    t_launch, t_end = rel(m['t_launch']), rel(m['t_end'])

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
    t_detach = rel(m['t_hi'])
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
    visit_t = [(rel(st['t']), chat_name(st)) for st in stops if st['kind'] in STOP_KINDS]

    def next_stop(t):
        """The stop Santa reaches next after time t (what HQ talks about then)."""
        return next((n for vt, n in visit_t if vt > t and n), None)

    # ── chat ──
    events = []

    def chat(t, who, text):
        lo, hi = on_map.get(who, (0, float('inf')))
        if not lo <= t <= hi:            # a unit talks only while it is on the map
            return
        if 0 <= t < duration:
            events.append({'at_s': r(t, 1), 'kind': 'chat', 'from': who, 'text': text.upper()})

    nstops = sum(1 for s in stops if s['kind'] in STOP_KINDS)
    chat(10, 'hq', 'North Pole HQ is up. All stations, radio check.')
    chat(30, 'santa', f'Sleigh is loaded. {nstops} stops tonight. Reindeer are hot.')
    chat(t_launch - 20, 'elf1', f'Prep team is moving. First stop {chat_name(stops[0])} at {hhmmz(stops[0]["t"])}.')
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
        cname = chat_name(s)
        first = cname not in called and bool(cname)   # one call per country, when he first gets there
        called.add(cname)
        while nxt < t:
            n = slot[0]
            slot[0] += 1
            if first:
                chat(nxt, ('santa', 'elf1', 'elf2')[n % 3],
                     f'Next stop {cname}, time over target {hhmmz(s["t"])}.')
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
    # every country, named once after Santa's last stop there: countries close in time share a line
    done = {}
    for vt, n in visit_t:
        if n:
            done[n] = vt
    groups, cur = [], []
    for n, vt in sorted(done.items(), key=lambda x: x[1]):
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
        chat(t, who, text.format(places=join_places([n for _, n in g])))
        said_at = t
    ca = {x['name'] for x in stops if x.get('country') == 'Canada'}
    t_ca = next((vt for vt, n in visit_t if n in ca), None)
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
        'story': (f'Santa flies west from the Date Line on Christmas Eve: {nstops} stops (every country, '
                  'big cities, US states, Canadian provinces), each about 9 PM local. Elves fly ahead, '
                  'jets escort him from Cape Cod to Hawaii, HQ talks from the Pole, and chat names each '
                  'country delivered. Start Live to start by itself on Dec 24, or pick hours into the trip '
                  'to rehearse. Places: Natural Earth.'),
        'version': 2,
        'duration_s': duration,
        'loop': False,
        'default_tempo': 1,
        'clock': {'month': t0.month, 'day': t0.day, 'time_utc': t0.strftime('%H:%M:%S')},
        'defaults': {'interval_s': 5, 'stale_s': 60, 'team': 'Red', 'role': 'Team Member', 'lane': '1'},
        'entities': entities,
        'events': events,
    }
    # the engine's own validator first: a file it refuses never gets written
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    from simulator.engine import scenario as sc
    try:
        sc.validate(json.loads(json.dumps(doc)))
    except sc.ScenarioError as e:
        sys.exit(f'the engine refuses this scenario: {e.errors[:5]}')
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
