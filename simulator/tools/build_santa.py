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
import sys
from datetime import datetime, timezone

POLE = (90.0, 0.0)
KEEP_KINDS = ('country', 'state', 'rp')
CHANNEL = 'tak_XMAS'
ELF_PREP_LEAD_S = 3600          # LITTLE HELPER 1 flies 60:00 ahead of Santa
ELF_LZ_LEAD_S = 3510            # LITTLE HELPER 2 flies 58:30 ahead
ESCORT_OFFSET_DEG = 0.06        # escorts sit about 6–7 km either side of Santa
CHAT_EVERY_S = 1200             # a "next stop" chat every 20 min of the trip
OCEAN_LEG_M = 600_000           # legs longer than this get a mid point at cruise altitude
CRUISE_HAE_M = 7620.0           # 25,000 ft
LAND_HAE_M = 1524.0             # 5,000 ft over a stop
R = 6371008.8


def gc_m(a, b):
    p1, p2 = math.radians(a[0]), math.radians(b[0])
    dl = math.radians(b[1] - a[1])
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * R * math.asin(min(1.0, math.sqrt(h)))


def gc_mid(a, b):
    p1, l1, p2, l2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    x = math.cos(p1) * math.cos(l1) + math.cos(p2) * math.cos(l2)
    y = math.cos(p1) * math.sin(l1) + math.cos(p2) * math.sin(l2)
    z = math.sin(p1) + math.sin(p2)
    return math.degrees(math.atan2(z, math.hypot(x, y))), math.degrees(math.atan2(y, x))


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
    dropped = len(plan['stops']) - len(stops)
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

    def offset(lat_off, t_from, t_to):
        out = [[p[0], r(max(-90.0, min(90.0, p[1] + lat_off))), p[2], p[3]] for p in pts if t_from <= p[0] <= t_to]
        return out

    t_rp = rel(m['t_rp'])
    t_detach = rel(m['t_hi'])
    entities = [
        {'id': 'santa', 'callsign': 'SANTA', 'type': 'a-f-G-U-C', 'team': 'Red', 'role': 'Team Lead',
         'path': {'kind': 'track', 'points': pts}, 'interval_s': 2, 'stale_s': 60,
         'remarks': 'Santa Claus, sleigh and nine reindeer. Simulated for the holidays.'},
        {'id': 'elf1', 'callsign': 'LITTLE HELPER 1', 'type': 'a-f-G-U-C', 'team': 'Green',
         'path': {'kind': 'track', 'points': shifted(ELF_PREP_LEAD_S)}, 'interval_s': 5, 'stale_s': 60,
         'spawn_at_s': t_launch, 'despawn_at_s': r(last_stop_t - ELF_PREP_LEAD_S, 1),
         'remarks': 'Elf advance team: gets each stop ready, 60 minutes ahead of Santa.'},
        {'id': 'elf2', 'callsign': 'LITTLE HELPER 2', 'type': 'a-f-G-U-C', 'team': 'Green',
         'path': {'kind': 'track', 'points': shifted(ELF_LZ_LEAD_S)}, 'interval_s': 5, 'stale_s': 60,
         'spawn_at_s': t_launch, 'despawn_at_s': r(last_stop_t - ELF_LZ_LEAD_S, 1),
         'remarks': 'Elf landing team: marks the rooftops, 58 minutes ahead of Santa.'},
    ]
    esc = offset(0, t_rp, t_detach)
    if len(esc) >= 2:
        for i, lat_off in ((1, ESCORT_OFFSET_DEG), (2, -ESCORT_OFFSET_DEG)):
            entities.append({
                'id': f'escort{i}', 'callsign': f'JINGLE {i}', 'type': 'a-f-A-M-F-F',
                'path': {'kind': 'track', 'points': offset(lat_off, t_rp, t_detach)},
                'interval_s': 2, 'stale_s': 30, 'spawn_at_s': esc[0][0], 'despawn_at_s': esc[-1][0],
                'remarks': 'Holiday escort over North America.'})

    # ── chat ──
    events = []

    def chat(t, who, text):
        if 0 <= t < duration:
            events.append({'at_s': r(t, 1), 'kind': 'chat', 'from': who, 'text': text.upper()})

    nstops = sum(1 for s in stops if s['kind'] in ('country', 'state'))
    chat(30, 'santa', f'Sleigh is loaded. {nstops} stops tonight. Reindeer are hot.')
    chat(t_launch - 20, 'elf1', f'Advance team is moving. First stop {stops[0]["name"]} at {hhmmz(stops[0]["t"])}.')
    chat(t_launch, 'santa', 'Wheels up from the North Pole.')
    nxt = t_launch + CHAT_EVERY_S
    for s in stops:
        t = rel(s['t'])
        if s['kind'] == 'rp':
            chat(t - 300, 'santa', 'Five minutes to the join-up point. Escorts, call when you see me.')
            chat(t, 'escort1', 'JINGLE 1 and 2 have the sleigh. Escort is on.')
            continue
        while nxt < t:
            chat(nxt, 'santa' if (len(events) % 2) else 'elf1',
                 f'Next stop {s["name"]}, time over target {hhmmz(s["t"])}.')
            nxt += CHAT_EVERY_S
    chat(t_detach, 'escort1', 'JINGLE flight is detaching. Merry Christmas, Santa.')
    chat(last_stop_t + 60, 'santa', 'Last stop is done. Heading home to the North Pole.')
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
        'channel': CHANNEL,
        'defaults': {'interval_s': 5, 'stale_s': 60, 'team': 'Red', 'role': 'Team Member', 'lane': '1'},
        'entities': entities,
        'events': events,
    }
    with open(dst, 'w') as f:
        json.dump(doc, f, separators=(',', ':'))
        f.write('\n')
    print(f'{dst}: {len(pts)} track points, {len(entities)} units, {len(events)} chats, '
          f'{duration / 3600:.1f} h, clock {doc["clock"]}, dropped {dropped} stop(s) of other kinds')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
