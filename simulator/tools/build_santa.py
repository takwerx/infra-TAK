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
checks every call-out against the track and the build fails on a problem. Stdlib only.

2027 (ops #2558): five FARP stops (FARP_NAMES) where he lands (hae 0) and waits FARP_HOLD_S, each a fixed
one-point unit on the map; a climb and descent on every leg over ROOF_LEG_M (leg_profile) instead of
two heights. The stops after a FARP are re-timed so the arrival times at the join-up and later stay.

    python3 -I simulator/tools/build_santa.py simulator/tools/santa_route.json simulator/scenarios/santa-tracker.json
"""
import bisect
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
MID_HAE_M = 3048.0              # 10,000 ft on a leg of 50 to 600 km
ROOF_LEG_M = 50_000             # a leg shorter than this stays at LAND_HAE_M (no climb)
CLIMB_FRAC, CLIMB_FRAC_MID = 0.15, 0.20      # where a long / mid leg reaches cruise (and leaves it at 1 - frac)
# FARPs (PLAN-santa-2027 S2-W1): Santa lands five times, holds FARP_HOLD_S on the ground, and the
# stops after it are re-timed so the trip catches up within FARP_CATCHUP_S (every other stop time holds)
FARP_NAMES = ('FARP COCOA', 'FARP COOKIE', 'FARP NOG', 'FARP TINSEL', 'FARP MISTLETOE')
FARP_HOLD_S = 600
FARP_CATCHUP_S = 7200
FARP_APPROACH_M = 10_000        # the descent starts, and the climb ends, 10 km from the pad
FARP_LEG_M = 20_000             # a FARP needs 20 km of leg on both sides
FARP_APPROACH_HAE_M = 300.0     # 1,000 ft on final and on the climb out
FARP_TYPE = 'a-f-G-I'           # friendly ground installation; a fixed one-point `track` unit (`marker` events take
                                # plane offsets from the run center, not lat/lon, so they cannot sit on a world stop)
R = 6371008.8
# The real NORAD Tracks Santa phone line (public; staffed on Dec 24, 4 AM to midnight MST per
# NORAD's announcements). Re-check noradsanta.org each year before Christmas Eve.
HOTLINE = '1-877-HI-NORAD (1-877-446-6723)'
CHAT_ROOM = 'OPERATION SILENT NIGHT'             # every chat goes to its own room, never All Chat Rooms (AJ, Dec 18)
HOTLINE_DIAL = '1-877-446-6723'     # on SANTA's contact: ATAK shows it with a call button

# ── v2 cast (show ideas from the friend's v2, Dec 18; numbers re-made here on our route) ──
NM = 1852.0
KT = NM / 3600.0
FT = 0.3048
HQ_POS = (84.42, -1.0)          # JINGLE BELLE: beside Santa's parking spot, not on it (AJ)
ARTIC_POS = (84.45, 2.0)        # ARTIC10, White (Santa is the only Red): the TOC at the Pole (runs the launch)
FROSTY_POS = (84.55, -2.0)      # FROSTY99, Green: the Pole landing zone
HUNTRESS_POS = (43.2336, -75.4070)   # east air defense sector, Rome NY
BIGFOOT_POS = (47.1376, -122.4760)   # west air defense sector, JBLM WA
OTIS = (41.6584, -70.5214)
AR_AXIS, AR_LEG_NM, AR_R_NM, TANKER_KT, TANKER_FT = 60.0, 50.0, 10.0, 330.0, 25000.0
TANKER_ON_S = 2700              # tanker and jets on the AR track 45 min before the join-up
TANKER_OFF_S = 1500             # tanker leaves for Otis 25 min after it
TRAIL_NM = (3.0, 6.0)           # JINGLE 1 and 2 in trail behind the tanker
AW_FT, AW_KT, AW_LEG_NM, AW_R_NM, AW_RTB_KT = 29000.0, 420.0, 40.0, 15.0, 450.0
AW_SQUAWK = 1225
AW_ATL = (40.5, -64.0)          # NOMAN08 waits here for the join-up, then moves to mid-US
AW_CONUS = (38.0, -100.0)
ORBIT_STEP_S = 30
BASES = [('EIELSON', 64.6656, -147.1014), ('ELMENDORF', 61.2506, -149.8064), ('HICKAM', 21.3187, -157.9225),
         ('ANDERSEN', 13.584, 144.93), ('KADENA', 26.3516, 127.7692), ('YOKOTA', 35.7485, 139.3487),
         ('MISAWA', 40.7032, 141.3686), ('OSAN', 37.0906, 127.0303), ('DIEGO GARCIA', 7.3133, 72.4108),
         ('AL UDEID', 25.1173, 51.315), ('INCIRLIK', 37.0021, 35.4259), ('CAMP LEMONNIER', 11.5473, 43.1595),
         ('RAMSTEIN', 49.4369, 7.6003), ('AVIANO', 46.0319, 12.5965), ('ROTA', 36.6452, -6.3494),
         ('LAJES', 38.7618, -27.0908), ('PITUFFIK', 76.5312, -68.7032), ('GUANTANAMO', 19.9065, -75.2072),
         ('TINKER', 35.4147, -97.3864), ('TRAVIS', 38.2627, -121.9275)]


def cardinal(h):
    return ('NORTH', 'NORTHEAST', 'EAST', 'SOUTHEAST', 'SOUTH', 'SOUTHWEST', 'WEST',
            'NORTHWEST')[int(((h + 22.5) % 360) // 45)] + 'BOUND'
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


def racetrack(c, axis, t_on, t_off, kt, leg_nm, r_nm, hae_m, step=ORBIT_STEP_S):
    """A left-hand oval around point c as timed track points [t, lat, lon, hae]. The long
    legs run along `axis`; one lap is 2 legs and 2 half-circles flown at `kt`."""
    L, Rr, v = leg_nm * NM, r_nm * NM, kt * KT
    per = 2 * L + 2 * math.pi * Rr
    out, t = [], float(t_on)
    while True:
        s = ((t - t_on) * v) % per
        if s < L:
            x, y = -L / 2 + s, -Rr
        elif s < L + math.pi * Rr:
            a = -math.pi / 2 + (s - L) / Rr
            x, y = L / 2 + Rr * math.cos(a), Rr * math.sin(a)
        elif s < 2 * L + math.pi * Rr:
            x, y = L / 2 - (s - L - math.pi * Rr), Rr
        else:
            a = math.pi / 2 + (s - 2 * L - math.pi * Rr) / Rr
            x, y = -L / 2 + Rr * math.cos(a), Rr * math.sin(a)
        p = gc_dest(gc_dest(c, axis, x), (axis - 90) % 360, y)
        out.append([r(t, 1), r(p[0]), r(p[1]), hae_m])
        if t >= t_off:
            return out
        t = min(t + step, t_off)


def fly(p0, p1, t0, kt, hae_m):
    """A straight flight p0 -> p1 at `kt`: two track points (the engine flies the great circle)."""
    t1 = t0 + gc_m(p0, p1) / (kt * KT)
    return [[r(t0, 1), r(p0[0]), r(p0[1]), hae_m], [r(t1, 1), r(p1[0]), r(p1[1]), hae_m]]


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


def gc_frac(a, b, f):
    """The point a fraction f of the way from a to b along the great circle."""
    d = gc_m(a, b) / R
    if d < 1e-9:
        return a
    p1, l1, p2, l2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    ka, kb = math.sin((1 - f) * d) / math.sin(d), math.sin(f * d) / math.sin(d)
    x = ka * math.cos(p1) * math.cos(l1) + kb * math.cos(p2) * math.cos(l2)
    y = ka * math.cos(p1) * math.sin(l1) + kb * math.cos(p2) * math.sin(l2)
    z = ka * math.sin(p1) + kb * math.sin(p2)
    return math.degrees(math.atan2(z, math.hypot(x, y))), math.degrees(math.atan2(y, x))


def leg_profile(leg_m):
    """The climb, cruise and descent of one leg as [(fraction of the leg, hae_m)]: nothing under
    ROOF_LEG_M (he stays at LAND_HAE_M), cruise at MID_HAE_M up to OCEAN_LEG_M, CRUISE_HAE_M above."""
    if leg_m < ROOF_LEG_M:
        return []
    long_leg = leg_m > OCEAN_LEG_M
    f, hae = (CLIMB_FRAC, CRUISE_HAE_M) if long_leg else (CLIMB_FRAC_MID, MID_HAE_M)
    return [(f, hae), (1 - f, hae)]


def pick_farps(stops, avoid=None):
    """{index in stops: FARP name}: one stop near each 1/6, 2/6 ... 5/6 of the trip (a place kids
    live, never the first, the last or the join-up, with FARP_LEG_M of leg on both sides and a minute
    of time on both sides, and never while the jets fly on his wing: `avoid` is that (from, to) in
    epoch seconds). The same route always gives the same five."""
    n = len(stops)

    def ok(i):
        s = stops[i]
        if not 0 < i < n - 1 or s['kind'] not in STOP_KINDS:
            return False
        if avoid and avoid[0] <= s['t'] <= avoid[1]:
            return False
        here, a, b = (s['lat'], s['lon']), stops[i - 1], stops[i + 1]
        return (gc_m((a['lat'], a['lon']), here) >= FARP_LEG_M and gc_m(here, (b['lat'], b['lon'])) >= FARP_LEG_M
                and s['t'] - a['t'] >= 60 and b['t'] - s['t'] >= 60)

    t_a, t_b = stops[0]['t'], stops[-1]['t']
    chosen = []
    for k in range(1, len(FARP_NAMES) + 1):
        target = t_a + (t_b - t_a) * k / (len(FARP_NAMES) + 1)
        cand = [i for i in range(n) if ok(i) and i not in chosen]
        chosen.append(min(cand, key=lambda i: abs(stops[i]['t'] - target)))
    return dict(zip(chosen, FARP_NAMES))


def add_farp_holds(stops, farps):
    """Mark each FARP stop (`farp` name, `hold_s`) and re-time the stops after it. Santa arrives at the
    FARP at its own time and leaves `hold_s` later; the stops from there to the next anchor (the join-up,
    or FARP_CATCHUP_S later, or the last stop) are squeezed in the time that is left, so the anchor keeps
    its time and the speed in between goes up by hold / span (7 % at most)."""
    out = [dict(s) for s in stops]
    for k, name in sorted(farps.items()):       # in time order: an earlier FARP has already shifted the later stops
        t_k = out[k]['t']
        j = next((x for x in range(k + 1, len(out)) if out[x]['kind'] == 'rp' or out[x]['t'] >= t_k + FARP_CATCHUP_S),
                 len(out) - 1)
        span = out[j]['t'] - t_k
        hold = min(float(FARP_HOLD_S), span * 0.2)
        out[k]['farp'], out[k]['hold_s'] = name, hold
        for x in range(k + 1, j):
            out[x]['t'] = t_k + hold + (out[x]['t'] - t_k) * (span - hold) / span
    return out


def leg_points(a, here, t, into_farp=False, out_of_farp=False):
    """The points between track point `a` and the stop at `here` (arrival time t): the climb and the
    descent of leg_profile(). Into a FARP the descent ends at an approach point (FARP_APPROACH_HAE_M);
    out of a FARP the climb starts at one. The two end points are not in the list."""
    leg_m = gc_m((a[1], a[2]), here)
    span = t - a[0]
    lo, hi, fr = 0.0, 1.0, []
    if out_of_farp:
        lo = min(0.4, FARP_APPROACH_M / leg_m)
        fr.append((lo, FARP_APPROACH_HAE_M))
    if into_farp:
        hi = max(0.6, 1 - FARP_APPROACH_M / leg_m)
        fr.append((hi, FARP_APPROACH_HAE_M))
    fr += [x for x in leg_profile(leg_m) if lo + 0.01 < x[0] < hi - 0.01]
    out = []
    for f, hae in sorted(fr):
        tt = round(a[0] + f * span, 1)
        if tt > (out[-1][0] if out else a[0]) and tt < t:
            lat, lon = gc_frac((a[1], a[2]), here, f)
            out.append([tt, round(lat, 5), round(lon, 5), hae])
    return out


def hhmmz(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime('%H%MZ')


def r(x, n=5):
    return round(x, n)


def main(src, dst):
    plan = json.load(open(src))
    m = plan['meta']
    t0_epoch = math.floor(min(m['t0'], m['t_launch'] - 1800) / 60) * 60   # whole minute, 30 min for the Pole launch talk
    t0 = datetime.fromtimestamp(t0_epoch, timezone.utc)

    def rel(epoch):
        return r(epoch - t0_epoch, 1)

    stops = sorted((s for s in plan['stops'] if s['kind'] in KEEP_KINDS), key=lambda s: s['t'])
    if not m.get('source'):
        sys.exit(f'{src}: not a route from make_santa_route.py (no meta.source)')
    stops = smooth(stops, SMOOTH_BLOCK_S)   # 37 speed jumps -> 7; arrivals stay 8-11 PM local
    farps = pick_farps(stops, (m['t_rp'] - 2 * FARP_CATCHUP_S, m['t_hi'] + 1800))   # none near the join-up (its call-outs
    # need Santa on time) or while the jets fly with him
    stops = add_farp_holds(stops, farps)    # five stops where he lands and waits; the stops after shift

    dropped = sum(1 for x in plan['stops'] if x['kind'] not in KEEP_KINDS)
    t_launch, t_end = rel(m['t_launch']), rel(m['t_end'])

    # ── Santa's track: Pole → stops → Pole ──
    pts = [[0.0, POLE[0], POLE[1], 0.0], [t_launch, POLE[0], POLE[1], 0.0]]
    farp_at = []                    # (name, lat, lon, touchdown_s, liftoff_s)
    lifted = False                  # the last point is a FARP liftoff: the next leg starts with a climb
    for s in stops:
        prev = pts[-1]
        here = (s['lat'], s['lon'])
        t = rel(s['t'])
        if t <= prev[0]:
            continue
        pts += leg_points(prev, here, t, into_farp=bool(s.get('farp')), out_of_farp=lifted)
        lifted = False
        if s.get('farp'):
            up = r(t + s['hold_s'], 1)
            pts += [[t, r(here[0]), r(here[1]), 0.0], [up, r(here[0]), r(here[1]), 0.0]]
            farp_at.append((s['farp'], here[0], here[1], t, up))
            lifted = True
        else:
            pts.append([t, r(here[0]), r(here[1]), LAND_HAE_M])
    if len(farp_at) != len(farps):
        sys.exit(f'only {len(farp_at)} of {len(farps)} FARP stops made it onto the track')
    last_stop_t = pts[-1][0]
    pts += leg_points(pts[-1], POLE, t_end)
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
        out, hdg = [], 0.0
        for a, b in legs:
            if (a[1], a[2]) != (b[1], b[2]):      # a hold (FARP) has no heading: keep the last one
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
         'path': {'kind': 'track', 'points': [[0, HQ_POS[0], HQ_POS[1], 0.0], [t_end, HQ_POS[0], HQ_POS[1], 0.0]]},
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
    def fixed(pos):
        return {'kind': 'track', 'points': [[0, pos[0], pos[1], 0.0], [t_end, pos[0], pos[1], 0.0]]}

    entities += [
        {'id': 'artic', 'callsign': 'ARTIC10', 'type': 'a-f-G-U-C', 'team': 'White', 'role': 'HQ',
         'contact': True, 'interval_s': 10, 'stale_s': 60, 'path': fixed(ARTIC_POS),
         'remarks': 'Tactical operations center at the North Pole. Runs the launch and the AWACS.'},
        {'id': 'frosty', 'callsign': 'FROSTY99', 'type': 'a-f-G-U-C', 'team': 'Green', 'role': 'Team Lead',
         'contact': True, 'interval_s': 10, 'stale_s': 60, 'path': fixed(FROSTY_POS),
         'remarks': 'North Pole landing zone, runway 18.'},
        {'id': 'huntress', 'callsign': 'HUNTRESS', 'type': 'a-f-G-U-C', 'team': 'Blue', 'role': 'HQ',
         'interval_s': 10, 'stale_s': 60, 'path': fixed(HUNTRESS_POS),
         'remarks': 'East air defense sector, Rome NY. Simulated.'},
        {'id': 'bigfoot', 'callsign': 'BIGFOOT', 'type': 'a-f-G-U-C', 'team': 'Blue', 'role': 'HQ',
         'interval_s': 10, 'stale_s': 60, 'path': fixed(BIGFOOT_POS),
         'remarks': 'West air defense sector, JBLM WA. Simulated.'},
    ]
    # FARPs: a fixed one-point unit on the ground where he lands (a `marker` event sits on a plane
    # offset from the run centre, it cannot sit on a world lat/lon). It is on the map from 10 minutes
    # before the landing to 5 minutes after the liftoff.
    for k, (name, lat, lon, t_down, t_up) in enumerate(farp_at, 1):
        entities.append({'id': f'farp{k}', 'callsign': name, 'type': FARP_TYPE, 'team': 'Green',
                         'interval_s': 10, 'stale_s': 60,
                         'path': {'kind': 'track', 'points': [[0, r(lat), r(lon), 0.0]]},
                         'spawn_at_s': r(t_down - FARP_HOLD_S, 1), 'despawn_at_s': r(t_up + 300, 1),
                         'remarks': 'Forward arming and refuelling point. Santa lands here for cocoa, '
                                    'a hay bale for the reindeer and a rest. Simulated.'})
    times = [p[0] for p in pts]

    def santa_at(t):
        """Santa's nearest track point at t, and his heading on that leg."""
        i = min(max(bisect.bisect_left(times, t), 1), len(pts) - 1)
        a, b = pts[i - 1], pts[i]
        p = a if t - a[0] < b[0] - t else b
        return p, gc_bearing((a[1], a[2]), (b[1], b[2])) if (a[1], a[2]) != (b[1], b[2]) else 0.0

    # ── the tanker on the AR track at the join-up point, the jets in trail behind it ──
    rp_stop = next(s for s in stops if s['kind'] == 'rp')
    rp_ll = (rp_stop['lat'], rp_stop['lon'])
    tk_on, tk_off = t_rp - TANKER_ON_S, t_rp + TANKER_OFF_S
    tk = racetrack(rp_ll, AR_AXIS, tk_on, tk_off, TANKER_KT, AR_LEG_NM, AR_R_NM, TANKER_FT * FT)
    tk_home = fly((tk[-1][1], tk[-1][2]), OTIS, tk_off, TANKER_KT, TANKER_FT * FT)
    tk_land = tk_home[-1][0]
    entities.append({'id': 'tanker', 'callsign': 'KRINGL25', 'type': 'a-f-A-M-F-K',
                     'path': {'kind': 'track', 'points': tk + tk_home[1:]},
                     'interval_s': 2, 'stale_s': 30, 'spawn_at_s': tk_on, 'despawn_at_s': tk_land,
                     'remarks': 'Holiday tanker on the East Coast AR track. Home base Otis.'})
    esc = escort(1, t_rp, t_detach)
    esc_off = esc[-1][0] if esc else t_detach
    if len(esc) >= 2:
        for i, side in ((1, -1), (2, 1)):           # JINGLE 1 on the left wing, JINGLE 2 on the right
            lag = TRAIL_NM[i - 1] * NM / (TANKER_KT * KT)
            trail = [[r(p[0] + lag, 1)] + p[1:] for p in tk if p[0] + lag <= t_rp - 120]
            trk = trail + escort(side, t_rp, t_detach)
            entities.append({
                'id': f'escort{i}', 'callsign': f'JINGLE {i}', 'type': 'a-f-A-M-F-F',
                'path': {'kind': 'track', 'points': trk},
                'interval_s': 2, 'stale_s': 30, 'spawn_at_s': trk[0][0], 'despawn_at_s': esc_off,
                'remarks': 'Holiday escort over North America.'})

    # ── AWACS: NOMAN01-07 fly an oval on Santa's route, each hands him to the next and
    #    flies home to the nearest US base; NOMAN08 waits off the join-up, then works mid-US ──
    aw_b = [t_launch, t_launch + 5760.0]
    step = (t_rp - aw_b[1]) / 7.0
    aw_b += [aw_b[1] + step * k for k in range(1, 8)]    # NOMANk owns aw_b[k-1]..aw_b[k]; NOMAN08 from aw_b[7]
    aw = {}                                         # k -> (spawn, land, base name)
    for k in range(1, 9):
        on = max(0.0, (t_launch - 3600) if k == 1 else aw_b[k - 1] - 1800)
        if k < 8:
            c = santa_at(t_launch + 1500 if k == 1 else (aw_b[k - 1] + aw_b[k]) / 2)[0][1:3]
            orbit = racetrack(c, 90.0, on, aw_b[k] + 120, AW_KT, AW_LEG_NM, AW_R_NM, AW_FT * FT)
            last = (orbit[-1][1], orbit[-1][2])
            base = min(BASES, key=lambda x: gc_m(last, (x[1], x[2])))
            trk = orbit + fly(last, (base[1], base[2]), orbit[-1][0], AW_RTB_KT, AW_FT * FT)[1:]
        else:
            o1 = racetrack(AW_ATL, 90.0, on, t_rp + 900, AW_KT, AW_LEG_NM, AW_R_NM, AW_FT * FT)
            hop = fly((o1[-1][1], o1[-1][2]), AW_CONUS, o1[-1][0], AW_RTB_KT, AW_FT * FT)
            o2 = racetrack(AW_CONUS, 90.0, hop[-1][0], max(t_detach, hop[-1][0] + 60), AW_KT,
                           AW_LEG_NM, AW_R_NM, AW_FT * FT)
            base = next(x for x in BASES if x[0] == 'TINKER')
            trk = o1 + o2 + fly((o2[-1][1], o2[-1][2]), (base[1], base[2]), o2[-1][0], AW_RTB_KT, AW_FT * FT)[1:]
        aw[k] = (trk[0][0], trk[-1][0], base[0])
        entities.append({'id': f'noman{k}', 'callsign': f'NOMAN{k:02d}', 'type': 'a-f-A-M-F-R-W',
                         'path': {'kind': 'track', 'points': trk}, 'interval_s': 5, 'stale_s': 60,
                         'spawn_at_s': trk[0][0], 'despawn_at_s': trk[-1][0],
                         'remarks': f'Holiday AWACS, GIFTBOX {k:02d}. Home base {base[0]}.'})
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
            events.append({'at_s': r(t, 1), 'kind': 'chat', 'from': who, 'text': text.upper(), 'room': CHAT_ROOM})

    def next_visit(t):
        return next(((vt, n) for vt, n in visit_t if vt > t and n), (None, None))

    def tot(t):
        """'NEXT STOP X, TOT 0845Z' for the stop Santa reaches next after t (empty at the end)."""
        vt, n = next_visit(t)
        return f'NEXT STOP {n}, TOT {hhmmz(t0_epoch + vt)}' if n else 'HEADING HOME'

    def status(t):
        p, h = santa_at(t)
        return f'{cardinal(h)} HEADING {int(round(h)) % 360:03d}, ANGELS {round(p[3] / FT / 1000)}'

    def launch(chat):
        tl = t_launch
        for dt_, who, text in (
                (-1500, 'artic', 'SANTA, ARTIC10. RADIO CHECK ON GREEN SAT.'),
                (-1485, 'santa', 'ARTIC10, SANTA. LIMA CHARLIE, HOW ME?'),
                (-1470, 'artic', 'SANTA, ARTIC10. FIVE BY FIVE.'),
                (-1200, 'artic', 'FROSTY99, ARTIC10. RADIO CHECK, LZ STATUS.'),
                (-1185, 'frosty', 'ARTIC10, FROSTY99. LIMA CHARLIE. LZ IS GREEN, RUNWAY 18 SWEPT AND LIT.'),
                (-600, 'artic', 'SANTA, ARTIC10. HAVE YOU LIMA CHARLIE, ADVISE STATUS.'),
                (-585, 'santa', 'ARTIC10, SANTA. LIMA CHARLIE. THE MAIDS ARE MILKING AND THE GOLDEN RINGS '
                                'ARE LOADED. READY TO LIFT.'),
                (-570, 'artic', 'SANTA, ARTIC10. COPY ALL. STAND BY FOR EXECUTE.'),
                (-120, 'artic', 'ALL PLAYERS, ARTIC10. EXECUTE, EXECUTE, EXECUTE. SANTA PUSH 237.65 FOR FROSTY99.'),
                (-105, 'santa', 'ARTIC10, SANTA. COPY EXECUTE. PUSHING 237.65 FOR FROSTY99.'),
                (-90, 'frosty', 'ARTIC10, FROSTY99. COPY EXECUTE. SANTA IS WITH ME, LZ IS CLEAR.'),
                (-60, 'santa', 'FROSTY99, SANTA. READY TO LIFT.'),
                (-45, 'frosty', 'SANTA, FROSTY99. WINDS 180 AT 12, RUNWAY 18 CLEARED TO LIFT. THE SKY IS YOURS.'),
                (-30, 'santa', 'FROSTY99, SANTA. CLEARED TO LIFT, RUNWAY 18.'),
                (0, 'santa', 'FROSTY99, SANTA. SKIDS UP.'),
                (40, 'frosty', 'SANTA, FROSTY99. PUSH TAD25, CONTACT NOMAN01.'),
                (49, 'santa', 'PUSH TAD25, SANTA.'),
                (75, 'santa', f'NOMAN01, SANTA. CHECKING IN, {status(tl + 75)}. {tot(tl + 75)}.'),
                (90, 'noman1', 'SANTA, NOMAN01. RADAR CONTACT, GIFTBOX 01. PICTURE CLEAN.'),
                (130, 'artic', f'SANTA, ARTIC10. TOC SHOWS YOU AIRBORNE {hhmmz(t0_epoch + tl)}. GOOD HUNTING.')):
            chat(tl + dt_, who, text)

    def v2_talk(chat):
        # AWACS: one picture call per stretch, a handoff at each boundary, RTB and landing
        for k in range(1, 9):
            mid = (aw_b[k - 1] + (aw_b[k] if k < 8 else t_rp)) / 2
            if k < 8 or mid > t_launch:
                chat(mid, f'noman{k}', f'SANTA, NOMAN{k:02d}. PICTURE CLEAN, CLEAR INTO GIFTBOX {k:02d}. {tot(mid)}.')
                chat(mid + 12, 'santa', f'NOMAN{k:02d}, SANTA. COPY, {status(mid + 12)}.')
            if k < 8:
                t, n2 = aw_b[k], k + 1
                chat(t, f'noman{k}', f'SANTA, NOMAN{k:02d}. PUSH TAD{24 + n2}, CONTACT NOMAN{n2:02d}.')
                chat(t + 9, 'santa', f'PUSH TAD{24 + n2}, SANTA.')
                chat(t + 16, f'noman{k}', f'NOMAN{n2:02d}, NOMAN{k:02d}. HANDOFF, SANTA ONE BY SLEIGH HEAVY, '
                                          f'SQUAWK {AW_SQUAWK}, {status(t + 16)}. PICTURE CLEAN.')
                chat(t + 26, f'noman{n2}', f'NOMAN{k:02d}, NOMAN{n2:02d}. RADAR CONTACT, SANTA IS MINE.')
                chat(t + 110, f'noman{k}', f'ARTIC10, NOMAN{k:02d}. SANTA IS WITH NOMAN{n2:02d}. '
                                           f'NOMAN{k:02d} RTB {aw[k][2]}.')
                chat(t + 122, 'artic', f'NOMAN{k:02d}, ARTIC10. COPY, THANKS FOR THE WATCH. SAFE RTB.')
            chat(aw[k][1], f'noman{k}', f'ARTIC10, NOMAN{k:02d}. LANDED {aw[k][2]}. NOMAN{k:02d} IS DOWN AND SAFE.')
        # the tanker and the east sector up to the join-up
        rp = hhmmz(t0_epoch + t_rp)
        for dt_, who, text in (
                (60, 'tanker', 'HUNTRESS, KRINGL25. ESTABLISHED, EAST COAST AR TRACK, FLIGHT LEVEL 250. '
                               'TWO RECEIVERS IN TRAIL.'),
                (75, 'huntress', f'KRINGL25, HUNTRESS. RADAR CONTACT. SANTA TOT THE RP {rp}.'),
                (300, 'escort1', 'KRINGL25, JINGLE 1. PRE-CONTACT.'),
                (310, 'tanker', 'JINGLE 1, KRINGL25. CLEARED CONTACT.'),
                (400, 'escort1', 'JINGLE 1. CONTACT, TAKING GAS.'),
                (700, 'escort2', 'KRINGL25, JINGLE 2. PRE-CONTACT.'),
                (710, 'tanker', 'JINGLE 2, KRINGL25. CLEARED CONTACT.'),
                (800, 'escort2', 'JINGLE 2. CONTACT, TAKING GAS.'),
                (1200, 'tanker', 'HUNTRESS, KRINGL25. JINGLE 1 AND 2 ARE TOPPED OFF. COOKIES FOR THE BOOM OPERATOR.'),
                (1500, 'huntress', f'JINGLE 1, HUNTRESS. SANTA TOT THE RP {rp}, 20 MINUTES. PICTURE CLEAN.'),
                (1515, 'escort1', f'HUNTRESS, JINGLE 1. COPY {rp}.'),
                (2100, 'huntress', f'JINGLE 1, HUNTRESS. SANTA TOT THE RP {rp}, 10 MINUTES. SANTA IS {status(t_rp - 600)}.'),
                (2400, 'huntress', 'JINGLE FLIGHT, HUNTRESS. SANTA 5 MINUTES, BEARING 060 FOR 40, PICTURE CLEAN.'),
                (2760, 'huntress', 'ALL PLAYERS, HUNTRESS. JOIN-UP COMPLETE. EAST SECTOR HAS THE PICTURE.')):
            chat(tk_on + dt_, who, text)
        chat(tk_off, 'tanker', 'HUNTRESS, KRINGL25. OFF STATION, RTB OTIS. MERRY CHRISTMAS.')
        chat(tk_land, 'tanker', 'HUNTRESS, KRINGL25. LANDED OTIS. KRINGL25 IS DOWN AND SAFE.')
        # east to west: HUNTRESS hands Santa to BIGFOOT when he crosses 100 W
        t_west = next((p[0] for p in pts if p[0] > t_rp and p[2] < -100), None)
        if t_west and t_west < t_detach:
            chat(t_west, 'huntress', 'BIGFOOT, HUNTRESS. SANTA IS CROSSING 100 WEST. HE IS YOURS.')
            chat(t_west + 15, 'bigfoot', 'HUNTRESS, BIGFOOT. CONTACT. WEST SECTOR HAS SANTA. MERRY CHRISTMAS, EAST.')
        # BIGFOOT and NOMAN08 every 30 min over the US
        t, n = t_rp + 1800, 0
        while t < t_detach - 600:
            who = 'bigfoot' if t_west and t >= t_west else 'huntress'
            name = 'BIGFOOT' if who == 'bigfoot' else 'HUNTRESS'
            chat(t, who, f'NOMAN08, {name}. SANTA {tot(t)}. SECTOR HAS THE PICTURE.')
            if n % 2 == 0:
                chat(t + 15, 'noman8', f'{name}, NOMAN08. COPY, SANTA ON TIME, PICTURE CLEAN.')
            t, n = t + 1800, n + 1
        chat(t_end - 900, 'frosty', 'ARTIC10, FROSTY99. LZ IS GREEN. COCOA IS HOT, RUNWAY 18 STANDING BY.')
        chat(t_end - 885, 'artic', 'FROSTY99, ARTIC10. COPY, KEEP IT WARM.')
        chat(t_end - 120, 'santa', 'FROSTY99, SANTA. SKIDS DOWN, RUNWAY 18. THE REINDEER ARE HOME.')

    nstops = sum(1 for s in stops if s['kind'] in STOP_KINDS)
    chat(10, 'hq', 'North Pole HQ is up. All stations, radio check.')
    chat(30, 'santa', f'Sleigh is loaded. {nstops} stops tonight. Reindeer are hot.')
    chat(t_launch - 20, 'elf1', f'Prep team is moving. First stop {chat_name(stops[0])} at {hhmmz(stops[0]["t"])}.')
    launch(chat)
    chat(t_launch + 30, 'elf2', 'This is soo tinsel!')
    chat(t_launch + 60, 'elf1', f'Kids: want to ask where Santa is? Call NORAD Tracks Santa at {HOTLINE}.')
    nxt = t_launch + CHAT_EVERY_S
    called, slot = set(), [0]
    for s in stops:
        t = rel(s['t'])
        if s['kind'] == 'rp':
            chat(t - 900, 'hq', 'JINGLE flight, this is HQ. Santa is inbound over the Atlantic. '
                                'Join-up point is off Cape Cod.')
            chat(t - 840, 'escort1', 'HQ, JINGLE 1. Two jets on the tanker track with KRINGL25, ready for the join-up.')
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
                     f'Next stop {cname}, TOT {hhmmz(s["t"])}.')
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
            land = next((p for p in pts[i + 1:] if p[3] <= LAND_HAE_M), b)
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
    v2_talk(chat)
    # FARPs: Santa calls the pad 5 minutes out, the pad answers, he reports down and again before the lift.
    # (No place or time words here: check_santa matches those against the track.)
    for k, (name, _lat, _lon, t_down, t_up) in enumerate(farp_at, 1):
        pad = f'farp{k}'
        chat(t_down - 300, 'santa', f'HQ, SANTA. {name} IN 5 MINUTES. REQUEST A WARM PAD AND A MUG OF COCOA.')
        chat(t_down - 270, 'hq', f'SANTA, HQ. {name} IS READY. PAD IS CLEAR, HAY IS OUT FOR THE REINDEER.')
        chat(t_down - 240, pad, f'SANTA, {name}. PAD IS LIT, WIND CALM. CLEAR TO LAND.')
        chat(t_down + 15, 'santa', f'{name}, SANTA. SKIDS DOWN. REINDEER ARE EATING, ELVES ARE REFUELING.')
        chat(t_down + 60, pad, f'SANTA, {name}. COOKIES ARE ON THE SLEIGH. TAKE YOUR TIME.')
        chat(t_up - 20, 'santa', f'{name}, SANTA. LOADED AND READY. LIFTING NOW.')
        chat(t_up + 10, pad, f'SANTA, {name}. YOU ARE OFF THE PAD. MERRY CHRISTMAS.')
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
