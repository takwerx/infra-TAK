# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Write the Santa flight as a CloudTAK timeline file (PLAN santa-2027, S2-W3, ops #2558).

Input: simulator/scenarios/santa-tracker.json. Output: one JSON list, one entry per big moment of the flight
(launch, each FARP landing and liftoff, the escort join-up and detach, the landing at the Pole), in the
field names of CloudTAK's CoreEvent timeline (`POST /core/entity/:entity/timeline`, `PUT` for a bulk
upsert; CloudTAK v13.124.0): `occurred` (UTC date-time, the real Dec 24 time), `body`, `metadata`,
`external_id`. The `external_id` is stable (`santa-2027-NN`), so a second upload updates the entries
and never doubles them.

This tool only writes a file. It never calls CloudTAK and never reads a password. Pushing the file is
S2-W4 and needs a CloudTAK with CoreEvents; the wrapper of the bulk `PUT` body is not tested here.

Contract for a replay (not applied here, named so nobody forgets): the TAK Server `cot` and `geochat`
retention TTLs must cover 26 hours (see TAK-BUG-mission-cot-retention-2026-08-16.md; geochat was
86400 s), and the mission goes on the BOTH channel, never on a `_READ` group.

    python3 -I simulator/tools/santa_timeline.py simulator/scenarios/santa-tracker.json /tmp/santa-timeline.json [--year=2027]
"""
import json
import sys
from datetime import datetime, timedelta, timezone

YEAR = 2027
ID_PREFIX = 'santa-2027-'
FIELDS = ('external_id', 'occurred', 'body', 'metadata')    # the only keys an entry has


def _chat_time(events, needle):
    """The time of the first chat line that has `needle` in it, or exit."""
    for ev in events:
        if ev['kind'] == 'chat' and needle in ev['text']:
            return ev['at_s']
    sys.exit(f'no chat line with "{needle}": the scenario changed, fix santa_timeline.py')


def build(scen, year=YEAR):
    """The timeline entries of one scenario, in time order."""
    ck = scen['clock']
    h, mi, s = map(int, ck['time_utc'].split(':'))
    t0 = datetime(year, ck['month'], ck['day'], h, mi, s, tzinfo=timezone.utc)
    ents = {e['id']: e for e in scen['entities']}
    santa = ents['santa']['path']['points']
    rows = [(santa[1][0], 'launch', 'Santa lifts off from the North Pole.', {})]
    for e in scen['entities']:
        if not e['id'].startswith('farp'):
            continue
        la, lo = e['path']['points'][0][1:3]
        here = [p for p in santa if abs(p[1] - la) < 0.001 and abs(p[2] - lo) < 0.001]
        if len(here) != 2:
            sys.exit(f'{e["callsign"]}: Santa does not land and lift off there')
        meta = {'callsign': e['callsign'], 'lat': la, 'lon': lo}
        rows.append((here[0][0], 'farp-landing', f'Santa lands at {e["callsign"]}.', meta))
        rows.append((here[1][0], 'farp-liftoff', f'Santa lifts off from {e["callsign"]}.', meta))
    rows.append((_chat_time(scen['events'], 'ESCORT IS ON'), 'escort-join', 'The jets join Santa off Cape Cod.', {}))
    rows.append((ents['escort1']['despawn_at_s'], 'escort-detach', 'The jets leave Santa.', {}))
    rows.append((santa[-1][0], 'landing', 'Santa lands at the North Pole.', {}))
    rows.sort(key=lambda r: r[0])
    out = []
    for n, (at_s, kind, body, meta) in enumerate(rows, 1):
        out.append({'external_id': f'{ID_PREFIX}{n:02d}',
                    'occurred': (t0 + timedelta(seconds=at_s)).strftime('%Y-%m-%dT%H:%M:%S.000Z'),
                    'body': body, 'metadata': dict(meta, kind=kind, at_s=at_s)})
    return out


if __name__ == '__main__':
    args = [a for a in sys.argv[1:] if not a.startswith('--year')]
    year = next((int(a.split('=')[1]) for a in sys.argv[1:] if a.startswith('--year=')), YEAR)
    if len(args) != 2:
        sys.exit(__doc__)
    entries = build(json.load(open(args[0])), year)
    with open(args[1], 'w') as f:
        json.dump(entries, f, indent=1)
        f.write('\n')
    print(f'{args[1]}: {len(entries)} timeline entries, {entries[0]["occurred"]} to {entries[-1]["occurred"]}')
