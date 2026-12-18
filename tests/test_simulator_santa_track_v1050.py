"""Santa Tracker (PLAN v10.5.0 S-W1…S-W4): the `track` path kind, the clock / start offset,
the scenario channel hint, and the shipped santa-tracker scenario."""
import json
import os
import re
import sys
from datetime import datetime, timezone

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from simulator.engine import core, geo  # noqa: E402
from simulator.engine import scenario as sc  # noqa: E402
from simulator.engine.sim import Run  # noqa: E402

SANTA = os.path.join(ROOT, 'simulator', 'scenarios', 'santa-tracker.json')


class FakeLane:
    def __init__(self, lid, channel='tak_XMAS', exercise=False):
        self.id, self.channel, self.exercise = lid, channel, exercise
        self.sent = []

    def send(self, xml, block=False):
        self.sent.append(xml)
        return True

    def stats(self):
        return {}

    def stop(self):
        pass


def _doc(points, **extra):
    d = {'title': 't', 'duration_s': 1000,
         'entities': [{'id': 'u', 'callsign': 'U', 'type': 'a-f-G-U-C',
                       'path': {'kind': 'track', 'points': points}}]}
    d.update(extra)
    return d


def _run(doc, start_s=0.0, tempo=1):
    params = {'center': (0.0, 0.0), 'tempo': tempo, 'loop': None, 'start_s': start_s,
              'params': {'max_msgs_per_sec': 5000}}
    return Run(doc, params, {'1': FakeLane('1')}, lambda m: None)


# ── S-W1 validator ──
def test_track_validates_and_round_trips():
    d = sc.validate(_doc([[0, 10, 20], [100, 11, 21, 500]]))
    assert d['entities'][0]['path']['points'] == [[0.0, 10.0, 20.0], [100.0, 11.0, 21.0, 500.0]]
    sc.validate(json.loads(json.dumps(d)))          # the normalized document reloads


@pytest.mark.parametrize('pts,msg', [
    ([[0, 10, 20], [0, 11, 21]], 'strictly increasing'),
    ([[0, 91, 20]], 'out of range'),
    ([[0, 10, 200]], 'out of range'),
    ([[0, 10]], 'must be'),
    ([], 'between'),
])
def test_track_rejects_bad_points(pts, msg):
    with pytest.raises(sc.ScenarioError) as ex:
        sc.validate(_doc(pts))
    assert msg in ' '.join(ex.value.errors)


def test_track_unit_cannot_carry_a_sensor():
    d = _doc([[0, 10, 20]])
    d['entities'][0]['sensor'] = {'fov': 60}
    with pytest.raises(sc.ScenarioError):
        sc.validate(d)


def test_old_scenarios_still_validate():
    folder = os.path.join(ROOT, 'simulator', 'scenarios')
    for f in sorted(os.listdir(folder)):
        if f.endswith('.json'):
            sc.validate(json.load(open(os.path.join(folder, f))))


# ── S-W1 engine ──
def test_track_unit_moves_on_the_great_circle_by_time():
    doc = sc.validate(_doc([[0, 0, 0, 0], [100, 0, 90, 1000]]))
    run = _run(doc)
    e = run.entities[0]
    run.sim_t = 50.0
    run._advance(0.1)
    assert e.abs_ll == pytest.approx((0.0, 45.0), abs=1e-6)
    assert e.abs_hae == pytest.approx(500.0)
    assert e.heading == pytest.approx(90.0, abs=1e-6)
    assert e.speed == pytest.approx(geo.gc_distance_m(0, 0, 0, 90) / 100)   # far above 400 m/s: no cap
    run.sim_t = 500.0
    run._advance(0.1)
    assert e.abs_ll == (0.0, 90.0) and e.speed == 0.0                       # holds the last point


def test_track_unit_reports_absolute_position_not_the_run_center():
    doc = sc.validate(_doc([[0, -33.9, 151.2]]))
    run = _run(doc)
    run.center = (40.0, -105.0)
    e = run.entities[0]
    e.alive = True
    run._emit_pli(e)
    xml = run.lanes['1'].sent[-1]
    xml = xml.decode() if isinstance(xml, bytes) else xml
    assert re.search(r'lat="-33\.9', xml) and re.search(r'lon="151\.2', xml)


def test_a_plane_unit_still_reports_from_the_run_center():
    # regression: _ent_latlon once called itself for every non-track unit (RecursionError)
    doc = sc.validate({'title': 't', 'duration_s': 100, 'entities': [
        {'id': 'p', 'callsign': 'P', 'type': 'a-f-G-U-C', 'path': {'kind': 'static', 'at': [0, 0]}}]})
    run = _run(doc)
    run.center = (40.0, -105.0)
    e = run.entities[0]
    assert run._ent_latlon(e) == pytest.approx((40.0, -105.0))
    assert run._entity_state(e)['lat'] == pytest.approx(40.0)


# ── S-W2 start offset and clock ──
def test_start_offset_skips_past_events_and_places_track_units():
    doc = sc.validate(_doc([[0, 0, 0], [1000, 0, 10]], events=[
        {'at_s': 10, 'kind': 'chat', 'from': 'u', 'text': 'old'},
        {'at_s': 600, 'kind': 'chat', 'from': 'u', 'text': 'new'}]))
    run = _run(doc, start_s=500.0)
    assert run.sim_t == 500.0
    assert run.events[run.ev_idx]['text'] == 'new'                     # 'old' is skipped, not fired
    assert run.entities[0].abs_ll[1] == pytest.approx(5.0, abs=0.01)


def test_resolve_start_live_and_offset():
    doc = {'duration_s': 120000, 'clock': {'month': 12, 'day': 24, 'time_utc': '03:40:00'}}
    rs = core.Engine._resolve_start
    assert rs(3600, doc) == 3600.0
    assert rs('live', doc, datetime(2026, 12, 24, 4, 40, tzinfo=timezone.utc)) == 3600.0
    with pytest.raises(sc.ScenarioError) as ex:
        rs('live', doc, datetime(2026, 12, 17, tzinfo=timezone.utc))
    assert '2026-12-24 03:40 UTC' in ' '.join(ex.value.errors)
    with pytest.raises(sc.ScenarioError):
        rs('live', {'duration_s': 100}, datetime(2026, 12, 24, tzinfo=timezone.utc))
    with pytest.raises(sc.ScenarioError):
        rs(200000, doc)


def test_run_params_accept_start_and_fast_tempo():
    p = sc.validate_run_params({'scenario': 'x', 'center': {'lat': 0, 'lon': 0}, 'tempo': 600,
                                'start': 'live', 'lanes': {'1': {'channel': 'tak_XMAS'}}}, {'1'})
    assert p['start'] == 'live' and p['tempo'] == 600
    with pytest.raises(sc.ScenarioError):
        sc.validate_run_params({'scenario': 'x', 'center': {'lat': 0, 'lon': 0}, 'start': 'soon',
                                'lanes': {'1': {'channel': 'tak_XMAS'}}}, {'1'})


# ── S-W3 / S-W4 the shipped scenario ──
def test_santa_scenario_is_valid_and_global():
    d = sc.validate(json.load(open(SANTA)))
    s = sc.summarize(d)
    assert s['global'] and s['clock']['month'] == 12
    assert 'channel' not in json.load(open(SANTA))           # the operator picks the channel
    assert d['duration_s'] > 86400                                    # longer than the old 24 h cap
    santa = d['entities'][0]['path']['points']
    assert santa[0][1] == 84.5 and santa[-1][1] == 84.5               # Pole to Pole, drawn on a flat map


def test_santa_scenario_has_no_private_stop():
    raw = open(SANTA).read().lower()
    assert 'paso' not in raw and '35.6358' not in raw and '-120.675' not in raw
    route = open(os.path.join(ROOT, 'simulator', 'tools', 'santa_route.json')).read().lower()
    assert 'paso' not in route and '35.6358' not in route and '-120.675' not in route


def test_santa_rehearsal_runs_and_chats():
    d = sc.validate(json.load(open(SANTA)))
    run = _run(d, start_s=43200.0, tempo=600)
    for _ in range(50):
        run.sim_t += 60.0
        run._advance(60.0)
        run._emit_due()
        run._fire_events()
    sent = [x.decode() if isinstance(x, bytes) else x for x in run.lanes['1'].sent]
    assert any('SANTA' in x for x in sent)
    assert any('b-t-f' in x for x in sent)                           # a chat went out
    lat, lon = run.entities[0].abs_ll
    assert -90 <= lat <= 90 and -180 <= lon <= 180


def test_santa_carries_the_hotline_as_a_contact_phone():
    d = sc.validate(json.load(open(SANTA)))
    assert d['entities'][0]['phone'] == '1-877-446-6723'
    run = _run(d, start_s=3600.0)
    e = run.entities[0]
    e.alive = True
    run._emit_pli(e)
    xml = run.lanes['1'].sent[-1]
    xml = xml.decode() if isinstance(xml, bytes) else xml
    assert re.search(r'<contact [^>]*phone="1-877-446-6723"', xml)
    assert re.search(r'<contact [^>]*endpoint="\*:-1:stcp"', xml)   # listed under ATAK Contacts


def test_phone_is_checked():
    d = _doc([[0, 10, 20]])
    d['entities'][0]['phone'] = '555-0100; rm -rf'
    with pytest.raises(sc.ScenarioError):
        sc.validate(d)


# ── fun channels: no EX-, no EXERCISE label, no typed confirm (console-written list only) ──
from simulator.engine import cot  # noqa: E402
from simulator.engine.lane import Lane  # noqa: E402


def test_strip_exercise_remark():
    x = cot.pli_event('u', 'a-f-G-U-C', 'SANTA', 1, 2, 0, 0, 0, 'Red', 'Team Lead', 60, remarks='Ho ho ho')
    assert 'EXERCISE' in x
    y = cot.strip_exercise_remark(x)
    assert 'EXERCISE' not in y and '<remarks>Ho ho ho</remarks>' in y
    bare = cot.strip_exercise_remark(cot.pli_event('u', 'a-f-G-U-C', 'S', 1, 2, 0, 0, 0, 'Red', 'Team Lead', 60))
    assert 'EXERCISE' not in bare


def test_fun_lane_strips_and_an_exercise_lane_never_does():
    fun = Lane('1', 'tak_XMAS', 'c', 'ca', 'h', dry_run=True, fun=True)
    assert fun.fun
    real = Lane('1', 'tak_OPS', 'c', 'ca', 'h', dry_run=True, exercise=True, fun=True)
    assert not real.fun                      # exercise wins: a real channel keeps its labels


def _engine(tmp_path, fun_list=None, lanes=None):
    certs = tmp_path / 'certs'
    certs.mkdir()
    (certs / 'lane-1.pem').write_text('x')
    (certs / 'lanes.json').write_text(json.dumps(lanes or {'1': 'tak_XMAS'}))
    if fun_list is not None:
        (certs / 'fun_channels.json').write_text(json.dumps(fun_list))
    scen = tmp_path / 'scen'
    scen.mkdir()
    (scen / 'santa-tracker.json').write_text(open(SANTA).read())
    cfg = core.config_from_env({'SIM_CERT_DIR': str(certs), 'SIM_SCENARIO_DIR': str(scen),
                                'SIM_DRY_RUN': '1', 'SIM_TAK_HOST': 'h'})
    return core.Engine(cfg)


def _payload(**kw):
    p = {'scenario': 'santa-tracker', 'center': {'lat': 0, 'lon': 0}, 'tempo': 600, 'start': 3600,
         'lanes': {'1': {'channel': 'tak_XMAS'}}}
    p.update(kw)
    return p


def test_engine_fun_channel_needs_no_confirm_and_has_no_ex_prefix(tmp_path):
    eng = _engine(tmp_path, ['tak_XMAS'])
    if not eng.lane_ids_available():
        pytest.skip('engine config names certs differently')
    res = eng.start_run(_payload())
    try:
        assert res['started'] and res['exercise'] == {'1': False}
        ln = eng.run.lanes['1']
        assert ln.fun and eng.run._callsign('1', 'SANTA') == 'SANTA'
    finally:
        eng.stop()


def test_engine_without_the_list_still_guards_the_channel(tmp_path):
    eng = _engine(tmp_path, None)
    if not eng.lane_ids_available():
        pytest.skip('engine config names certs differently')
    with pytest.raises(sc.ScenarioError):
        eng.start_run(_payload())            # no typed confirmation: refused, as before


def test_read_only_tak_portal_groups_are_never_a_lane_channel():
    # a lane in `<channel>_READ` sends to no one (test12, Dec 17: 'CA-COR XMAS_READ')
    import modules.simulator as simmod
    assert simmod._is_read_only_group('tak_CA-COR XMAS_READ')
    assert not simmod._is_read_only_group('tak_CA-COR XMAS')
    assert not simmod._is_read_only_group('tak_CA-COR XMAS_WRITE')
    src = open(os.path.join(ROOT, 'modules', 'simulator.py')).read()
    assert src.count('_is_read_only_group(') >= 4      # channel list, run, lane route, and the def


def test_a_saved_layout_keeps_phone_and_contact():
    d = sc.validate(json.load(open(SANTA)))
    run = _run(d, start_s=3600.0)
    run.entities[0].alive = True                                 # Save keeps the live units
    lay = run.layout_doc('Santa saved', 'santa-saved')
    santa = next(e for e in lay['entities'] if e['id'] == 'santa')
    assert santa['contact'] is True and santa['phone'] == '1-877-446-6723'
    assert santa['path']['kind'] == 'track'
    sc.validate(json.loads(json.dumps(lay)))                      # and it loads again


# ── S-W4: scheduled live start (the timer) ────────────────────────────────
def _ts(month, day, hh, mm=0, year=2026):
    return datetime(year, month, day, hh, mm, tzinfo=timezone.utc).timestamp()


def _sched_engine(tmp_path, now, fun_list=('tak_XMAS',)):
    import threading
    eng = _engine(tmp_path, list(fun_list) if fun_list is not None else None)
    if not eng.lane_ids_available():
        pytest.skip('engine config names certs differently')
    eng._now = lambda: now[0]
    eng._sched_thread = threading.current_thread()     # no background loop: the test ticks
    return eng


def test_live_start_while_closed_is_scheduled_and_saved(tmp_path):
    now = [_ts(12, 1, 12)]
    eng = _sched_engine(tmp_path, now)
    res = eng.start_run(_payload(start='live'))
    assert res['scheduled'] and not res['started'] and eng.run is None
    assert res['schedule']['opens_at'] == '2026-12-24 08:15 UTC'
    assert res['schedule']['channels'] == ['tak_XMAS']
    path = tmp_path / 'scen' / core.SCHEDULE_FILE
    assert path.is_file() and (path.stat().st_mode & 0o777) == 0o600
    assert eng.status()['state'] == 'scheduled'
    assert eng.schedule_tick() == 'waiting'
    assert [s['name'] for s in eng.list_scenarios() if s['name'].startswith('.')] == []


def test_schedule_starts_the_run_at_the_live_offset_and_stop_cancels_it(tmp_path):
    now = [_ts(12, 1, 12)]
    eng = _sched_engine(tmp_path, now)
    eng.start_run(_payload(start='live'))
    now[0] = _ts(12, 24, 10, 15)                        # two hours into the window
    assert eng.schedule_tick() == 'started'
    try:
        assert eng.run.state == 'running' and 7100 < eng.run.sim_t < 7300
        assert eng.schedule_tick() == 'running'         # never a second run
    finally:
        assert eng.stop()
    assert eng._schedule is None and not (tmp_path / 'scen' / core.SCHEDULE_FILE).exists()
    assert eng.schedule_tick() == 'none'                # operator Stop: it does not come back


def test_rebuild_stop_keeps_the_schedule_and_a_new_engine_picks_it_up(tmp_path):
    now = [_ts(12, 20, 8)]
    eng = _sched_engine(tmp_path, now)
    eng.start_run(_payload(start='live'))
    eng.stop(keep_schedule=True)                        # the console's rebuild
    assert eng._schedule is not None
    eng2 = core.Engine(eng.cfg)                         # the engine after a restart or reboot
    import threading
    eng2._now = lambda: now[0]
    eng2._sched_thread = threading.current_thread()
    assert eng2.resume_schedule() and eng2.status()['state'] == 'scheduled'
    now[0] = _ts(12, 26, 0)                             # window over while the engine was down
    eng3 = core.Engine(eng.cfg)
    eng3._now = lambda: now[0]
    eng3._sched_thread = threading.current_thread()
    assert not eng3.resume_schedule()
    assert not (tmp_path / 'scen' / core.SCHEDULE_FILE).exists()


def test_schedule_is_dropped_when_the_window_closes(tmp_path):
    now = [_ts(12, 1, 12)]
    eng = _sched_engine(tmp_path, now)
    eng.start_run(_payload(start='live'))
    now[0] = _ts(12, 25, 23)                            # 26 h trip: closed by now
    assert eng.schedule_tick() == 'closed' and eng.status()['state'] == 'idle'


def test_live_start_inside_the_window_runs_now_and_keeps_the_schedule(tmp_path):
    now = [_ts(12, 24, 9, 15)]
    eng = _sched_engine(tmp_path, now)
    res = eng.start_run(_payload(start='live'))
    try:
        assert res['started'] and res['schedule']['open']
        assert 3500 < eng.run.sim_t < 3700
    finally:
        eng.stop()


def test_a_schedule_is_checked_like_a_start(tmp_path):
    # a real channel without the typed confirmation is refused at arm time, not on Dec 24
    now = [_ts(12, 1, 12)]
    eng = _sched_engine(tmp_path, now, fun_list=None)
    with pytest.raises(sc.ScenarioError):
        eng.start_run(_payload(start='live'))
    assert eng._schedule is None and not (tmp_path / 'scen' / core.SCHEDULE_FILE).exists()


def test_rebuild_passes_keep_schedule_and_operator_stop_does_not():
    src = open(os.path.join(ROOT, 'modules', 'simulator.py')).read()
    assert "'/stop', {'keep_schedule': True}" in src
    assert "_passthrough('/stop', 'stop')" in src and "_ctl(settings, 'POST', path, {}" in src


def test_after_the_escort_join_up_santa_stays_over_north_america():
    # test12 Dec 18 (AJ): the hobby route flew from the Caribbean up to Canada and back down.
    # Now the UTC-5 slot is the south part, then the join-up off Cape Cod, then the north part.
    d = json.load(open(SANTA))
    pts = next(e for e in d['entities'] if e['id'] == 'santa')['path']['points']
    t_rp = next(p[0] for p in pts if p[1] == 41.4 and p[2] == -68.0)
    assert min(p[1] for p in pts if t_rp <= p[0] <= t_rp + 1800) > 30


def test_santa_speed_is_smooth_not_slow_fast_slow_fast():
    # test12 Dec 18 (AJ): the plan flew ~630 m/s between close stops and up to 5 km/s on long
    # legs, 48 times a jump of more than 1.5x from one leg to the next. smooth() evens it out.
    d = json.load(open(SANTA))
    pts = next(e for e in d['entities'] if e['id'] == 'santa')['path']['points']
    v = [geo.gc_distance_m(a[1], a[2], b[1], b[2]) / (b[0] - a[0])
         for a, b in zip(pts, pts[1:]) if b[0] > a[0] and a[1] != 84.5 and b[1] != 84.5]
    jumps = sum(1 for a, b in zip(v, v[1:]) if min(a, b) > 10 and max(a, b) / min(a, b) > 1.5)
    assert jumps <= 10 and max(v) < 10_000


def test_escorts_fly_on_his_wings_not_on_top_of_him():
    # test12 Dec 18 (AJ): a fixed ±0.06° latitude offset put both jets on Santa's line when
    # he flew north or south. Now they sit 20 km to his left and right, square to his heading.
    import bisect
    d = json.load(open(SANTA))
    tr = {e['id']: e['path']['points'] for e in d['entities']}

    def at(p, t):
        i = max(1, min(len(p) - 1, bisect.bisect([x[0] for x in p], t)))
        a, b = p[i - 1], p[i]
        f = 0 if b[0] == a[0] else min(1, max(0, (t - a[0]) / (b[0] - a[0])))
        return a[1] + (b[1] - a[1]) * f, a[2] + (b[2] - a[2]) * f
    e = tr['escort1']
    n = close = 0
    for t in range(int(e[0][0]), int(e[-1][0]), 10):
        s = at(tr['santa'], t)
        for k in ('escort1', 'escort2'):
            j = at(tr[k], t)
            n += 1
            close += geo.gc_distance_m(s[0], s[1], j[0], j[1]) < 15_000
    assert close / n < 0.03                      # only in the sharp turns at a stop


def test_every_unit_talks_only_while_it_is_on_the_map():
    # test12 Dec 18: the jets talked 15 min before they were on the map, an elf after it left
    d = json.load(open(SANTA))
    win = {e['id']: (e.get('spawn_at_s', 0), e.get('despawn_at_s', float('inf'))) for e in d['entities']}
    for ev in d['events']:
        if ev['kind'] == 'chat':
            lo, hi = win[ev['from']]
            assert lo <= ev['at_s'] <= hi, ev


def test_the_call_out_checker_is_wired_into_the_builder():
    src = open(os.path.join(ROOT, 'simulator', 'tools', 'build_santa.py')).read()
    assert 'check_santa.check(' in src and 'sys.exit(' in src


def test_every_country_gets_a_delivered_line_without_flooding_the_chat():
    # AJ Dec 18: "why dont we have colombia and all the other countries" — every country and
    # state is named once in a 'delivered' line (check_santa.py proves each one against the
    # track when the file is built); lines are 2 min apart at least.
    import importlib.util
    spec = importlib.util.spec_from_file_location('build_santa', os.path.join(ROOT, 'simulator', 'tools', 'build_santa.py'))
    B = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(B)
    d = json.load(open(SANTA))
    pats = [re.compile('^' + re.escape(t.upper()).replace(re.escape('{PLACES}'), '.+') + '$') for _, t in B.DELIVERY_TALK]
    lines = [e for e in d['events'] if e['kind'] == 'chat' and any(p.match(e['text']) for p in pats)]
    text = ' '.join(e['text'] for e in lines)
    assert len(lines) >= 100 and 'COLOMBIA' in text and 'MASSACHUSETTS' in text
    ts = [e['at_s'] for e in lines]
    assert all(b - a >= B.DELIVERY_GAP_S - 0.5 for a, b in zip(ts, ts[1:]))
    assert 'N. CYPRUS' not in text and 'SOMALILAND' not in text     # breakaway regions: not named


def test_canada_is_its_provinces_and_territories_not_one_stop():
    # AJ Dec 18: "he barely touched canada" — the hobby route had one stop for all of Canada
    d = json.load(open(SANTA))
    text = ' '.join(e['text'] for e in d['events'] if e['kind'] == 'chat')
    for name in ('NEW BRUNSWICK', 'PRINCE EDWARD ISLAND', 'NOVA SCOTIA', 'NEWFOUNDLAND AND LABRADOR',
                 'NUNAVUT', 'QUEBEC', 'ONTARIO', 'MANITOBA', 'SASKATCHEWAN', 'ALBERTA',
                 'NORTHWEST TERRITORIES', 'BRITISH COLUMBIA', 'YUKON'):
        assert name in text, name


def test_puerto_rico_and_the_territories_are_delivered():
    # AJ Dec 18: "when does puerto rico get delviered?" — never on the hobby route (countries only)
    d = json.load(open(SANTA))
    text = ' '.join(e['text'] for e in d['events'] if e['kind'] == 'chat').replace('SÃO', 'SAO')
    for name in ('PUERTO RICO', 'THE U.S. VIRGIN ISLANDS', 'GUAM', 'AMERICAN SAMOA', 'BERMUDA',
                 'RUSSIA', 'CHINA', 'INDIA', 'BRAZIL', 'COLOMBIA'):
        assert name in text, name


def test_chat_names_countries_states_and_provinces_never_a_city():
    # AJ Dec 18: "city (country) was getting out of hand in the chat" — Santa still flies to
    # every city; the chat names its country (each one once), a US state or a province.
    d = json.load(open(SANTA))
    chats = [e['text'] for e in d['events'] if e['kind'] == 'chat']
    text = ' '.join(chats)
    for city in ('MOSCOW', 'BEIJING', 'NEW DELHI', 'SAO PAULO', 'AUCKLAND', 'SHANGHAI'):
        assert city not in text, city
    assert not [c for c in chats if '(' in c and 'NORAD' not in c]
    assert 'THE COUNTRY OF GEORGIA' in text          # never mixed up with the state
    calls = [c.split(',')[0] for c in chats if c.startswith('NEXT STOP ')]
    assert len(calls) == len(set(calls))             # one next-stop call per place


def test_every_call_out_matches_the_track_and_every_stop_is_at_bedtime():
    # the route is in the repo now (Natural Earth, public domain), so CI runs the full check:
    # next-stop / delivered / crossing / escort call-outs against Santa's track, every stop
    # named once, and every stop reached between 8 PM and midnight by its own clock
    import importlib.util
    tools = os.path.join(ROOT, 'simulator', 'tools')
    sys.path.insert(0, tools)
    try:
        spec = importlib.util.spec_from_file_location('check_santa', os.path.join(tools, 'check_santa.py'))
        chk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(chk)
        route = json.load(open(os.path.join(tools, 'santa_route.json')))
        checked, problems = chk.check(json.load(open(SANTA)), route)
    finally:
        sys.path.remove(tools)
    assert checked > 600 and problems == []
    assert 'Natural Earth' in route['meta']['source']
