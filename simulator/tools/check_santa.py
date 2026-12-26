# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check every Santa Tracker chat line that names a place or a time against Santa's track:
chat names countries, US states and Canadian provinces (never a city): "next stop X, TOT HHMMZ" names the country of the
stop he reaches next and the right time, "airspace over X" the country of his next stop,
"delivered" names each country once, after his last stop there, the equator / date line / prime meridian calls come
where he crosses them, the Atlantic and escort calls come where and when they happen, and
no unit talks while it is not on the map. build_santa.py runs it and fails on a problem.

    python3 -I simulator/tools/check_santa.py simulator/scenarios/santa-tracker.json simulator/tools/santa_route.json
"""
import bisect
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'simulator', 'tools'))
from simulator.engine import geo  # noqa: E402
import build_santa as B  # noqa: E402


def check(scen, plan):
    ck = scen['clock']
    t0 = datetime(2026, ck['month'], ck['day'], *map(int, ck['time_utc'].split(':')), tzinfo=timezone.utc)
    ents = {e['id']: e for e in scen['entities']}
    S = ents['santa']['path']['points']
    stops = {}
    for s in plan['stops']:
        stops.setdefault(s['name'], (s['lat'], s['lon']))
    cname = {x['name']: B.chat_name(x) for x in plan['stops'] if x['kind'] in B.STOP_KINDS}
    countries = {c.upper(): c for c in cname.values() if c}
    names = [x['name'] for x in plan['stops']]
    dup = sorted({n for n in names if names.count(n) > 1})
    if dup:
        raise SystemExit(f'two stops share a name, chat cannot tell them apart: {dup}')

    def at(p, t):
        ts = [x[0] for x in p]
        i = max(1, min(len(p) - 1, bisect.bisect(ts, t)))
        a, b = p[i - 1], p[i]
        f = 0 if b[0] == a[0] else min(1, max(0, (t - a[0]) / (b[0] - a[0])))
        return tuple(geo.gc_interpolate(a[1], a[2], b[1], b[2], f))[:2]   # what the engine does

    visits = []      # (t, name) of every stop on Santa's track
    for p in S:
        for n, (la, lo) in stops.items():
            if abs(p[1] - la) < 0.001 and abs(p[2] - lo) < 0.001:
                if not visits or visits[-1][1] != n:    # a FARP hold gives two points: keep the arrival
                    visits.append((p[0], n))
                break
    vt = [v[0] for v in visits]

    cvisits = [(t, cname[n]) for t, n in visits if cname.get(n)]   # (t, country) of every stop
    cvt = [v[0] for v in cvisits]
    last_in = {}
    for t, c in cvisits:
        last_in[c] = t

    def resolve(txt):
        """The country the text names, or None."""
        return countries.get(txt.strip().upper())

    def split_places(txt):
        """'A, B AND C' -> [A, B, C]; a name with AND in it (TRINIDAD AND TOBAGO) stays whole."""
        parts = [x.strip() for x in txt.split(', ')]
        last = parts.pop()
        if not resolve(last) and ' AND ' in last:
            for i in range(len(last)):
                if last.startswith(' AND ', i) and resolve(last[:i]) and resolve(last[i + 5:]):
                    parts += [last[:i], last[i + 5:]]
                    break
            else:
                parts.append(last)
        else:
            parts.append(last)
        return parts

    delivery_res = [re.compile('^' + re.escape(text.upper()).replace(re.escape('{PLACES}'), '(?P<p>.+)') + '$')
                    for _, text in B.DELIVERY_TALK]
    delivered = {}

    problems, checked = [], 0
    def bad(ev, why): problems.append(f"{ev['at_s']/3600:6.2f}h {ev['from']:8} {ev['text'][:70]} -> {why}")

    for ev in scen['events']:
        if ev['kind'] != 'chat': continue
        tx, t = ev['text'], ev['at_s']
        m = re.match(r'(?:NEXT STOP|FIRST STOP) (.+?),? (?:TIME OVER TARGET|TOT|AT) (\d{4})Z', tx) or \
            re.match(r'PREP TEAM IS MOVING\. FIRST STOP (.+?) AT (\d{4})Z', tx)
        m2 = re.match(r'(?:AIRSPACE|AIR TRAFFIC) OVER (.+?) IS', tx)
        md = next((x.match(tx) for x in delivery_res if x.match(tx)), None)
        if md:
            checked += 1
            for place in split_places(md.group('p')):
                c = resolve(place)
                if not c:
                    bad(ev, f'{place}: not a country on the route'); continue
                if not t - 1200 <= last_in[c] <= t:
                    bad(ev, f'{place}: Santa\'s last stop there is at {last_in[c]/3600:.2f}h, '
                            'not in the 20 min before this line')
                delivered[c] = delivered.get(c, 0) + 1
            continue
        if m or m2:
            checked += 1
            c = resolve((m or m2).group(1))
            if not c: bad(ev, 'unknown country'); continue
            i = bisect.bisect_right(cvt, t)
            if i >= len(cvisits): bad(ev, 'no stop after this'); continue
            nxt_t, nxt = cvisits[i]
            if nxt != c:
                bad(ev, f'Santa\'s next stop is in {nxt} at {nxt_t/3600:.2f}h')
            elif m:
                real = (t0 + timedelta(seconds=nxt_t)).strftime('%H%M')
                if abs(int(real[:2])*60+int(real[2:]) - (int(m.group(2)[:2])*60+int(m.group(2)[2:]))) % 1440 > 1:
                    bad(ev, f'says {m.group(2)}Z, Santa is there at {real}Z')
            continue
        lat0, lon0 = at(S, t - 120); lat1, lon1 = at(S, t + 120)
        if 'EQUATOR' in tx:
            checked += 1
            if (lat0 > 0) == (lat1 > 0): bad(ev, f'not at the equator (lat {lat0:.1f} -> {lat1:.1f})')
            if 'SOUTH HALF' in tx and lat1 > 0: bad(ev, 'goes north, text says south')
            if 'NORTH HALF' in tx and lat1 < 0: bad(ev, 'goes south, text says north')
        elif 'DATE LINE' in tx:
            checked += 1
            if abs(lon1 - lon0) < 180 and min(abs(abs(lon0)-180), abs(abs(lon1)-180)) > 3: bad(ev, f'lon {lon0:.1f} -> {lon1:.1f}')
        elif 'PRIME MERIDIAN' in tx:
            checked += 1
            if (lon0 > 0) == (lon1 > 0) and min(abs(lon0), abs(lon1)) > 1: bad(ev, f'lon {lon0:.1f} -> {lon1:.1f}')
        elif 'FEET WET' in tx or 'OVER THE OCEAN' in tx or 'OTHER SIDE' in tx:
            checked += 1
            la, lo = at(S, t)
            if not (-45 < lo < -15): bad(ev, f'Santa at {la:.1f},{lo:.1f}, not over the Atlantic')
        elif 'FEET DRY' in tx:
            checked += 1
            la, lo = at(S, t + 120)
            if not (-55 < lo < -34 and -10 < la < 6): bad(ev, f'Santa at {la:.1f},{lo:.1f}, not at the Brazil coast')
        elif 'JOIN-UP' in tx or 'TALLY HO' in tx or 'HAVE THE SLEIGH' in tx or 'ALL THREE OF YOU' in tx or 'GOOD TO SEE YOU, JINGLE' in tx or 'ON STATION' in tx:
            checked += 1
            la, lo = at(S, t)
            d = geo.gc_distance_m(la, lo, 41.4, -68.0) / 1000
            joined = ents['escort1']['spawn_at_s']
            if 'HAVE THE SLEIGH' in tx or 'ALL THREE' in tx or 'GOOD TO SEE' in tx:
                if not (joined - 5 <= t) : bad(ev, 'escort not there yet')
            elif d > 3000: bad(ev, f'Santa is {d:.0f} km from the join-up')
        elif 'DETACHING' in tx or 'THANKS FOR THE HELP' in tx:
            checked += 1
            if abs(t - ents['escort1']['despawn_at_s']) > 120: bad(ev, 'not at the escort detach time')
        elif 'JINGLE' in tx and ev['from'].startswith('escort'):
            checked += 1
            if not (ents['escort1']['spawn_at_s'] <= t <= ents['escort1']['despawn_at_s']): bad(ev, 'escort is not on the map then')
        elif 'LAST STOP IS DONE' in tx or 'ALL THE WAY HOME' in tx:
            checked += 1
            if abs(t - visits[-1][0]) > 300: bad(ev, f'last stop is at {visits[-1][0]/3600:.2f}h')
        elif 'SLEIGH IS DOWN' in tx or 'WELCOME HOME' in tx:
            checked += 1
            la, lo = at(S, t)
            if la < 84: bad(ev, f'Santa is at {la:.1f},{lo:.1f}, not home')
        elif 'WHEELS UP' in tx or 'CLEARED FOR TAKEOFF' in tx or 'HQ HAS GOT YOU' in tx:
            checked += 1
            la, lo = at(S, t - 60) ; la2, lo2 = at(S, t + 300)
            if not (la >= 84 and la2 < 84.5 or la2 >= 84): bad(ev, 'not at takeoff')
        # sender on the map when it talks
        e = ents.get(ev['from'])
        if e and not (e.get('spawn_at_s', 0) - 1 <= t <= e.get('despawn_at_s', 1e9) + 1):
            bad(ev, f'{ev["from"]} is not on the map at that time')

    # bedtime: Santa reaches each stop between 8 PM and midnight by its own clock (NORAD:
    # "between 9:00 p.m. and midnight"; an hour of slack for the even-speed re-timing)
    from zoneinfo import ZoneInfo
    tz_of = {x['name']: x.get('tz') for x in plan['stops']}
    for vt, n in visits:
        if tz_of.get(n):
            checked += 1
            local = (t0 + timedelta(seconds=vt)).astimezone(ZoneInfo(tz_of[n]))
            if not (local.hour >= 20 or (local.hour == 0 and local.minute == 0)):
                problems.append(f'{vt / 3600:6.2f}h {n}: Santa arrives {local.strftime("%H:%M")} local, '
                                f'not between 20:00 and midnight')
    # heights: never below the ground or above cruise (the engine allows 30000 m)
    for p in S:
        if not 0.0 <= p[3] <= B.CRUISE_HAE_M:
            problems.append(f'{p[0] / 3600:6.2f}h Santa is at {p[3]} m, want 0 to {B.CRUISE_HAE_M:.0f}')
    # FARPs: each is a fixed unit on a stop; Santa lands there (hae 0) and lifts off from the same spot later
    farp_units = [e for e in scen['entities'] if e['id'].startswith('farp')]
    if len(farp_units) != len(B.FARP_NAMES):
        problems.append(f'{len(farp_units)} FARP units, want {len(B.FARP_NAMES)}')
    for e in farp_units:
        checked += 1
        la, lo = e['path']['points'][0][1:3]
        if not any(abs(la - sl) < 0.001 and abs(lo - sn) < 0.001 for sl, sn in stops.values()):
            problems.append(f'{e["callsign"]}: not on a stop')
        here = [p for p in S if abs(p[1] - la) < 0.001 and abs(p[2] - lo) < 0.001]
        if len(here) != 2 or here[0][3] != 0.0 or here[1][3] != 0.0 or not 60 <= here[1][0] - here[0][0] <= 7200:
            problems.append(f'{e["callsign"]}: Santa does not land there and wait (points: {here})')
        elif not (e['spawn_at_s'] < here[0][0] and here[1][0] < e['despawn_at_s']):
            problems.append(f'{e["callsign"]}: not on the map for the whole landing')
    for c, vt in last_in.items():            # every country is delivered once, none twice
        if delivered.get(c, 0) != 1:
            problems.append(f'{vt / 3600:6.2f}h {c}: named in {delivered.get(c, 0)} delivered lines, want 1')
    called = [ev for ev in scen['events'] if ev['kind'] == 'chat' and ev['text'].startswith('NEXT STOP ')]
    said = [re.match(r'NEXT STOP (.+?), (?:TIME|TOT)', ev['text']).group(1) for ev in called]
    if len(said) != len(set(said)):
        problems.append(f'a country gets two next-stop calls: {sorted({x for x in said if said.count(x) > 1})}')
    return checked, problems


if __name__ == '__main__':
    scen = json.load(open(sys.argv[1]))
    checked, problems = check(scen, json.load(open(sys.argv[2])))
    print(f'checked {checked} place/time call-outs out of {sum(1 for e in scen["events"] if e["kind"]=="chat")} chats')
    print(f'{len(problems)} problem(s)')
    for p in problems: print('  ', p)
    sys.exit(1 if problems else 0)
