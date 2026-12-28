"""Santa 2027 early work (ops #2558, PLAN-santa-2027): five FARP stops where Santa lands and waits, a climb
and descent on every long leg, and the timeline file for a CloudTAK replay."""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'simulator', 'tools'))

from simulator.engine import cot, geo  # noqa: E402
from simulator.engine import scenario as sc  # noqa: E402
from simulator.engine.sim import Run  # noqa: E402

import build_santa as B  # noqa: E402
import santa_timeline as T  # noqa: E402

SANTA = os.path.join(ROOT, 'simulator', 'scenarios', 'santa-tracker.json')
ROUTE = os.path.join(ROOT, 'simulator', 'tools', 'santa_route.json')


class FakeLane:
    def __init__(self, lid, channel='tak_XMAS', exercise=False):
        self.id, self.channel, self.exercise = lid, channel, exercise
        self.sent = []

    def send(self, xml, block=False):
        self.sent.append(xml.decode() if isinstance(xml, bytes) else xml)
        return True

    def stats(self):
        return {}

    def stop(self):
        pass


@pytest.fixture(scope='module')
def doc():
    return json.load(open(SANTA))


def _ent(doc, eid):
    return next(e for e in doc['entities'] if e['id'] == eid)


def _farps(doc):
    return sorted((e for e in doc['entities'] if e['id'].startswith('farp')), key=lambda e: e['spawn_at_s'])


def _landing(doc, farp):
    la, lo = farp['path']['points'][0][1:3]
    return [p for p in _ent(doc, 'santa')['path']['points'] if abs(p[1] - la) < 0.001 and abs(p[2] - lo) < 0.001]


def _run(doc, lane, start_s):
    params = {'center': (0.0, 0.0), 'tempo': 1, 'loop': None, 'start_s': start_s,
              'params': {'max_msgs_per_sec': 5000}}
    return Run(sc.validate(json.loads(json.dumps(doc))), params, {'1': lane}, lambda m: None)


def _step(run, seconds, dt=10.0):
    for _ in range(int(seconds / dt)):
        run.sim_t += dt
        run._advance(dt)
        run._emit_due()
        run._fire_events()


# ── 1. five FARPs with a landing ──
def test_five_farps_each_with_a_landing_and_a_wait(doc):
    farps = _farps(doc)
    assert [f['callsign'] for f in farps] == [n for n in B.FARP_NAMES] or \
        sorted(f['callsign'] for f in farps) == sorted(B.FARP_NAMES)
    assert all(f['type'] == B.FARP_TYPE for f in farps)
    for f in farps:
        here = _landing(doc, f)
        assert len(here) == 2, f['callsign']                        # touchdown and liftoff, at the same spot
        assert here[0][3] == 0.0 and here[1][3] == 0.0              # on the ground
        assert 60 <= here[1][0] - here[0][0] <= B.FARP_HOLD_S + 1
        assert (here[0][1], here[0][2]) == (here[1][1], here[1][2])
        assert f['spawn_at_s'] < here[0][0] and here[1][0] < f['despawn_at_s']
        assert len(f['path']['points']) == 1                        # a fixed unit on the world lat/lon


def test_farps_are_never_the_first_or_last_stop_or_in_the_escort_window(doc):
    route = json.load(open(ROUTE))
    t_rp, t_hi = route['meta']['t_rp'], route['meta']['t_hi']
    # the builder picks on the smoothed stop times, so the test does too
    stops = B.smooth(sorted((s for s in route['stops'] if s['kind'] in B.KEEP_KINDS), key=lambda s: s['t']),
                     B.SMOOTH_BLOCK_S)
    for f in _farps(doc):
        la, lo = f['path']['points'][0][1:3]
        s = next(x for x in stops if abs(x['lat'] - la) < 0.001 and abs(x['lon'] - lo) < 0.001)
        assert s['kind'] in B.STOP_KINDS and s is not stops[0] and s is not stops[-1]
        assert not (t_rp - 2 * B.FARP_CATCHUP_S <= s['t'] <= t_hi + 1800)


def test_the_engine_gives_speed_zero_on_the_pad_and_the_unit_sits_still(doc):
    f = _farps(doc)[0]
    down, up = (p[0] for p in _landing(doc, f))
    run = _run(doc, FakeLane('1'), down + 30)
    _step(run, 100)
    santa = next(e for e in run.entities if e.spec['id'] == 'santa')
    assert santa.speed == 0.0
    la, lo = f['path']['points'][0][1:3]
    assert geo.gc_distance_m(*santa.abs_ll, la, lo) < 5
    assert run.sim_t < up


def test_the_farp_unit_is_on_the_map_only_around_the_landing(doc):
    f = _farps(doc)[1]
    down, up = (p[0] for p in _landing(doc, f))
    early = _run(doc, FakeLane('1'), f['spawn_at_s'] - 300)
    _step(early, 100)
    assert not any(f['callsign'] in x for x in early.lanes['1'].sent)
    late = _run(doc, FakeLane('1'), down + 20)
    _step(late, 100)
    assert any(f['callsign'] in x and 'a-f-G-I' in x for x in late.lanes['1'].sent)


# ── 2. heights ──
def test_heights_climb_and_descend_inside_the_limits(doc):
    pts = _ent(doc, 'santa')['path']['points']
    assert all(0.0 <= p[3] <= B.CRUISE_HAE_M for p in pts)
    assert {B.MID_HAE_M, B.CRUISE_HAE_M, B.FARP_APPROACH_HAE_M, 0.0, B.LAND_HAE_M} <= {p[3] for p in pts}
    # no profile point has the height of a rooftop stop, so the Atlantic call-out still finds the landing
    assert all(p[3] != B.LAND_HAE_M for p in pts if p[3] in (B.MID_HAE_M, B.CRUISE_HAE_M))
    # no jump from the ground to cruise in one step: a climb to cruise spans at least 10 km of track
    # (Santa flies several km per second, so the test counts distance, not seconds)
    for a, b in zip(pts, pts[1:]):
        if abs(b[3] - a[3]) >= B.CRUISE_HAE_M * 0.9:
            assert geo.gc_distance_m(a[1], a[2], b[1], b[2]) >= B.FARP_APPROACH_M, (a, b)


def test_leg_profile_by_length():
    assert B.leg_profile(B.ROOF_LEG_M - 1) == []                                   # a roof hop stays flat
    assert B.leg_profile(B.ROOF_LEG_M + 1) == [(B.CLIMB_FRAC_MID, B.MID_HAE_M), (1 - B.CLIMB_FRAC_MID, B.MID_HAE_M)]
    assert B.leg_profile(B.OCEAN_LEG_M + 1) == [(B.CLIMB_FRAC, B.CRUISE_HAE_M), (1 - B.CLIMB_FRAC, B.CRUISE_HAE_M)]


def test_leg_points_are_in_time_order_inside_the_leg():
    a = [100.0, 0.0, 0.0, 0.0]
    for km in (21, 49, 51, 300, 700, 5000):
        here = (0.0, km / 111.19)
        for into, out in ((False, False), (True, False), (False, True), (True, True)):
            if (into or out) and km < B.FARP_LEG_M / 1000:
                continue
            pts = B.leg_points(a, here, 1100.0, into, out)
            ts = [a[0]] + [p[0] for p in pts] + [1100.0]
            assert ts == sorted(set(ts)), (km, into, out)
            assert all(0.0 <= p[3] <= B.CRUISE_HAE_M for p in pts)


def test_gc_frac_is_on_the_line_between_two_points():
    a, b = (10.0, 20.0), (50.0, 100.0)
    for f in (0.0, 0.25, 0.8, 1.0):
        p = B.gc_frac(a, b, f)
        assert abs(B.gc_m(a, p) - f * B.gc_m(a, b)) < 5
    assert B.gc_frac(a, a, 0.5) == a


# ── 3. limits ──
def test_the_scenario_is_inside_the_engine_limits(doc):
    raw = open(SANTA).read()
    assert len(doc['events']) <= sc.MAX_EVENTS
    assert len(doc['entities']) <= sc.MAX_ENTITIES
    assert len(raw.encode()) < sc.MAX_DOC_BYTES
    for e in doc['entities']:
        if e['path']['kind'] == 'track':
            assert len(e['path']['points']) <= sc.MAX_TRACK_POINTS
            assert all(p[3] <= sc.MAX_HAE_M for p in e['path']['points'] if len(p) > 3)
    sc.validate(json.loads(raw))


# ── 4. the EXERCISE rule (ops #2399) still holds for a FARP ──
def test_a_farp_on_an_exercise_channel_gets_ex_and_the_remark(doc):
    f = _farps(doc)[0]
    down = _landing(doc, f)[0][0]
    run = _run(doc, FakeLane('1', 'tak_OPS', exercise=True), down - 60)
    _step(run, 100)
    mine = [x for x in run.lanes['1'].sent if f'uid="SIM-santa-tracker-{f["id"]}"' in x]     # the unit's own CoT
    assert mine and all(f'callsign="EX-{f["callsign"]}"' in x and 'EXERCISE' in x for x in mine)


def test_a_farp_on_a_fun_channel_loses_only_the_label(doc):
    f = _farps(doc)[0]
    down = _landing(doc, f)[0][0]
    run = _run(doc, FakeLane('1', 'tak_XMAS', exercise=False), down - 60)
    _step(run, 100)
    mine = [x for x in run.lanes['1'].sent if f'uid="SIM-santa-tracker-{f["id"]}"' in x]
    assert mine and all(f'callsign="{f["callsign"]}"' in x and 'EX-' not in x for x in mine)
    assert all('EXERCISE' not in cot.strip_exercise_remark(x) for x in mine)


# ── 5. arrival times ──
def test_stops_before_the_join_up_arrive_when_the_route_says_or_up_to_the_holds_later():
    route = json.load(open(ROUTE))
    m = route['meta']
    stops = sorted((s for s in route['stops'] if s['kind'] in B.KEEP_KINDS), key=lambda s: s['t'])
    smooth = B.smooth(stops, B.SMOOTH_BLOCK_S)
    farps = B.pick_farps(smooth, (m['t_rp'] - 2 * B.FARP_CATCHUP_S, m['t_hi'] + 1800))
    held = B.add_farp_holds(smooth, farps)
    assert len(farps) == 5 and sorted(farps.values()) == sorted(B.FARP_NAMES)
    for a, b in zip(smooth, held):
        assert a['name'] == b['name']
        assert 0 <= b['t'] - a['t'] <= len(farps) * B.FARP_HOLD_S + 1       # later, never earlier, never by more than the holds
    assert next(s for s in held if s['kind'] == 'rp')['t'] == next(s for s in smooth if s['kind'] == 'rp')['t']
    assert held[-1]['t'] == smooth[-1]['t']                                 # the Pole run is not squeezed
    assert [s['t'] for s in held] == sorted(s['t'] for s in held)           # still in time order


def test_the_builder_is_deterministic_and_the_shipped_file_is_current(tmp_path):
    out = tmp_path / 'again.json'
    B.main(ROUTE, str(out))
    assert out.read_text() == open(SANTA).read()


# ── 6. every other scenario still validates ──
def test_every_scenario_still_validates():
    folder = os.path.join(ROOT, 'simulator', 'scenarios')
    names = [f for f in sorted(os.listdir(folder)) if f.endswith('.json')]
    assert names
    for f in names:
        sc.validate(json.load(open(os.path.join(folder, f))))


# ── 7. the timeline file ──
def test_timeline_has_stable_ids_ordered_times_and_only_cloudtak_fields(doc):
    a, b = T.build(doc), T.build(doc)
    assert a == b                                                           # the same file every time (an upload is an upsert)
    assert all(set(e) == set(T.FIELDS) for e in a)
    ids = [e['external_id'] for e in a]
    assert ids == [f'santa-2027-{n:02d}' for n in range(1, len(a) + 1)] and len(set(ids)) == len(ids)
    occ = [e['occurred'] for e in a]
    assert occ == sorted(occ) and occ[0].startswith('2027-12-24') and occ[-1].startswith('2027-12-25')
    kinds = [e['metadata']['kind'] for e in a]
    assert kinds.count('farp-landing') == 5 and kinds.count('farp-liftoff') == 5
    assert kinds[0] == 'launch' and kinds[-1] == 'landing' and 'escort-join' in kinds


def test_timeline_has_no_secret_or_address(doc):
    raw = json.dumps(T.build(doc)).lower()
    for bad in ('password', 'token', 'bearer', 'http://', 'https://'):
        assert bad not in raw
