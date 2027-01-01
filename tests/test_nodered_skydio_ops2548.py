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
"""Skydio feed in the Node-RED catalog (ops #2548).

AJ asked for Skydio drones as a feed in infra-TAK Node-RED. This file proves the feed without a drone
and without a box: the REAL function bodies from template-functions.json run in node against a fake
Skydio (a fake `ws` and a fake `https`), and the page, deploy.sh and egress script are checked as text
or by running their own snippets.

It pins:
* the Manager polls api.skydio.com with the token in the Authorization header, opens one websocket per
  online drone, emits one CoT tick a second, and force-deletes a drone whose telemetry goes stale;
* the feed is named by the inject topic (Node-RED re-ids nodes on deploy), two feeds do not mix;
* the token never leaves the Manager: not in the payload, not in CoT, not in the config the page loads;
* a token that reaches the Builder anyway produces no CoT;
* CoT shape: drone, sensor point, launch point, footprints, markers, media, docks, delete events;
* video: a link only when the operator turned it on, day gives colour and night gives thermal;
* the config API keeps a stored token when the page saves a blank one, and every save and delete writes
  `skydio_configs` into the backup (the sacred save path);
* deploy.sh lists `skydio_configs` wherever it lists the other config keys, and adds `nodeWs` once;
* the egress script lets api.skydio.com and stream.skydio.com (443 and 322) through, with an opt-out;
* the committed generated files match what build-flows.js makes.

Not covered here (needs a real Skydio account and drone): the live websocket header name, and the
exact `media_files` / `marker_details` shapes. Those are marked Assumed in the PR.
"""

import base64
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
NR = REPO / 'nodered'
TEMPLATES = json.loads((NR / 'template-functions.json').read_text())

pytestmark = pytest.mark.skipif(shutil.which('node') is None, reason='node not installed')

TOKEN = 'SKYTOKEN-do-not-leak-0123456789'
TOKEN_ID = 'SKYTOKENID-do-not-leak-abcdef'

# ── node harnesses ──────────────────────────────────────────────────────────────────────────────────

# Runs a function-node body once. Captures node.send() calls, warnings and status.
FN_HARNESS = r'''
const fs = require('fs');
const spec = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const warns = [], sends = [], statuses = [];
const gctx = spec.global || {};
const ctx = (s) => ({ get: (k) => s[k], set: (k, v) => { s[k] = v; } });
const node = { warn: (w) => warns.push(String(w)), send: (m) => sends.push(m), status: (s) => statuses.push(s) };
if (spec.fs) gctx.fs = null;
const fn = new Function('msg', 'node', 'flow', 'global', 'setTimeout', spec.func);
const ret = fn(spec.msg, node, ctx({}), ctx(gctx), setTimeout);
delete gctx.fs;
console.log(JSON.stringify({ ret: ret === undefined ? null : ret, warns, sends, statuses, global: gctx }));
'''

# Runs the Manager many times against a fake Skydio. `steps` is a list of
# {dt: ms to advance the clock, topic: feed name, deliver: [{serial, d}] sockets to feed}.
MGR_HARNESS = r'''
const fs = require('fs');
const spec = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
let NOW = spec.start;
class FD extends Date { static now() { return NOW; } }
const requests = [], sockets = [], warns = [], statuses = [], results = [];
const routes = spec.routes || {};
const nodeHttps = {
  request(opts, cb) {
    requests.push({ host: opts.hostname, port: opts.port, path: opts.path, auth: (opts.headers || {}).Authorization });
    const handlers = {};
    const req = { on(ev, f) { handlers[ev] = f; return req; }, destroy() {}, end() {
      const key = Object.keys(routes).find((p) => opts.path.startsWith(p));
      const r = key ? routes[key] : { code: 200, body: { data: {} } };
      setImmediate(() => {
        const res = { statusCode: r.code, on(ev, f) { res['_' + ev] = f; return res; } };
        cb(res);
        // `cut`: the connection drops half way. Real Node then gives 'close' only: no 'end', no error.
        if (r.cut) { if (res._data) res._data(Buffer.from('{"da')); if (res._close) res._close(); return; }
        if (res._data) res._data(Buffer.from(JSON.stringify(r.body)));
        if (res._end) res._end();
        if (res._close) res._close();
      });
    } };
    return req;
  },
};
class FakeWS {
  constructor(url, opts) { this.url = url; this.opts = opts; this.h = {}; this.readyState = 1; this.terminated = false; sockets.push(this); }
  on(ev, f) { this.h[ev] = f; return this; }
  terminate() { this.terminated = true; this.readyState = 3; }
}
const g = spec.global || {};
if (!spec.noWs) g.nodeWs = FakeWS;
g.nodeHttps = nodeHttps;
const gctx = { get: (k) => g[k], set: (k, v) => { g[k] = v; } };
const node = { warn: (w) => warns.push(String(w)), send: () => {}, status: (s) => statuses.push(s) };
const fn = new Function('msg', 'node', 'flow', 'global', 'Date', spec.func);
const tick = async (topic) => {
  const out = fn({ topic: topic, payload: NOW }, node, { get() {}, set() {} }, gctx, FD);
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  return out;
};
(async () => {
  for (const st of spec.steps) {
    NOW += st.dt || 0;
    if (st.cfg) g.skydio_configs = st.cfg;
    for (const dv of (st.deliver || [])) {
      const s = sockets.filter((x) => x.url.indexOf('/data/' + dv.serial + '?') >= 0 && !x.terminated).pop();
      if (s && s.h.message) s.h.message(Buffer.from(JSON.stringify(dv.d)));
    }
    const out = await tick(st.topic);
    results.push(out === undefined ? null : out);
  }
  const reg = (g.nodeWs && g.nodeWs.__skydio) || {};
  console.log(JSON.stringify({
    results, requests, warns, statuses,
    sockets: sockets.map((s) => ({ url: s.url, auth: (s.opts.headers || {}).Authorization, terminated: s.terminated })),
    feeds: Object.keys(reg),
  }));
})();
'''


def _write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text)
    return p


def _run_fn(tmp_path, func, msg, global_ctx=None):
    h = _write(tmp_path, 'fn_harness.js', FN_HARNESS)
    s = _write(tmp_path, 'fn_spec.json', json.dumps({'func': func, 'msg': msg, 'global': global_ctx or {}}))
    out = subprocess.run(['node', str(h), str(s)], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def _run_mgr(tmp_path, steps, configs, routes=None, no_ws=False, start=1_800_000_000_000):
    h = _write(tmp_path, 'mgr_harness.js', MGR_HARNESS)
    base_routes = {
        '/api/v0/vehicles': {'code': 200, 'body': {'data': {'vehicles': []}}},
        '/api/v0/users': {'code': 200, 'body': {'data': {'users': []}}},
        '/api/v0/docks': {'code': 200, 'body': {'data': {'docks': []}}},
        '/api/v0/markers': {'code': 200, 'body': {'data': {'markers': []}}},
        '/api/v0/media_files': {'code': 200, 'body': {'data': {'media_files': []}}},
    }
    base_routes.update(routes or {})
    s = _write(tmp_path, 'mgr_spec.json', json.dumps({
        'func': TEMPLATES['skydio.manager']['func'], 'steps': steps, 'routes': base_routes, 'noWs': no_ws,
        'start': start, 'global': {'skydio_configs': configs},
    }))
    out = subprocess.run(['node', str(h), str(s)], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def _cfg(**kw):
    c = {'id': 'skydio_1', 'sourceType': 'skydio', 'configName': 'Fleet A', 'activated': True,
         'skydioToken': TOKEN, 'skydioTokenId': TOKEN_ID}
    c.update(kw)
    return c


SERIAL = 'SK1234'


def _veh(**kw):
    v = {'vehicle_serial': SERIAL, 'name': 'Alpha', 'is_online': True, 'flight_status': 'FLYING'}
    v.update(kw)
    return {'code': 200, 'body': {'data': {'vehicles': [v]}}}


def _tel(**kw):
    d = {'type': 'status', 'lat': 38.0, 'lon': -122.0, 'alt_msl': 100.0, 'alt_above_launch': 2.0,
         'alt_agl': 2.0, 'yaw': 0.0, 'speed': 3.0, 'battery': 0.8, 'nickname': 'Alpha'}
    d.update(kw)
    return d


def _events(out):
    return out['payload']['events'] if out else []


# ── Manager ─────────────────────────────────────────────────────────────────────────────────────────

def test_manager_without_config_or_token_makes_no_request(tmp_path):
    steps = [{'dt': 0, 'topic': 'Fleet A'}, {'dt': 1000, 'topic': 'Fleet A'}]
    r = _run_mgr(tmp_path, steps, [])
    assert r['requests'] == [] and r['sockets'] == []
    r = _run_mgr(tmp_path, steps, [_cfg(skydioToken='')])
    assert r['requests'] == [] and r['sockets'] == []
    r = _run_mgr(tmp_path, steps, [_cfg(activated=False)])
    assert r['requests'] == [] and r['sockets'] == []


def test_manager_polls_skydio_with_the_token_header_and_opens_a_socket_for_the_online_drone(tmp_path):
    other = {'vehicle_serial': 'OFF1', 'name': 'Asleep', 'is_online': False, 'flight_status': 'REST'}
    routes = {'/api/v0/vehicles': {'code': 200, 'body': {'data': {'vehicles': [_veh()['body']['data']['vehicles'][0], other]}}}}
    steps = [{'dt': 0, 'topic': 'Fleet A'}, {'dt': 1000, 'topic': 'Fleet A'}]
    r = _run_mgr(tmp_path, steps, [_cfg()], routes)
    assert r['requests'], 'no REST call was made'
    assert {q['host'] for q in r['requests']} == {'api.skydio.com'}
    assert {q['port'] for q in r['requests']} == {443}
    assert {q['auth'] for q in r['requests']} == {TOKEN}, 'raw token in Authorization, no Bearer prefix'
    paths = [q['path'] for q in r['requests']]
    assert any(p.startswith('/api/v0/vehicles?per_page=500&page_number=1') for p in paths)
    assert [s['url'] for s in r['sockets']] == ['wss://stream.skydio.com/data/%s?markerInfo=true' % SERIAL], \
        'one socket, for the online drone only'
    assert r['sockets'][0]['auth'] == TOKEN


def test_manager_emits_a_tick_with_launch_and_no_token_anywhere(tmp_path):
    steps = [{'dt': 0, 'topic': 'Fleet A'}, {'dt': 1000, 'topic': 'Fleet A'},
             {'dt': 1000, 'topic': 'Fleet A', 'deliver': [{'serial': SERIAL, 'd': _tel()}]}]
    r = _run_mgr(tmp_path, steps, [_cfg()], {'/api/v0/vehicles': _veh()})
    out = r['results'][2]
    assert out and out['topic'] == 'Fleet A'
    ev = [e for e in _events(out) if e['kind'] == 'tel']
    assert len(ev) == 1 and ev[0]['serial'] == SERIAL
    assert ev[0]['launch'] == {'lat': 38.0, 'lon': -122.0, 'alt_msl': 100.0}, 'launch captured near the ground'
    assert ev[0]['veh']['name'] == 'Alpha' and ev[0]['veh']['flight_status'] == 'FLYING'
    blob = json.dumps(out)
    assert TOKEN not in blob and TOKEN_ID not in blob and 'skydioToken' not in blob
    assert out['payload']['cfg']['configName'] == 'Fleet A'


def test_manager_sends_at_most_one_position_a_second(tmp_path):
    t1 = _tel()
    steps = [{'dt': 0, 'topic': 'Fleet A'}, {'dt': 1000, 'topic': 'Fleet A'},
             {'dt': 1000, 'topic': 'Fleet A', 'deliver': [{'serial': SERIAL, 'd': t1}]},
             {'dt': 300, 'topic': 'Fleet A', 'deliver': [{'serial': SERIAL, 'd': _tel(lat=38.0001)}]},
             {'dt': 800, 'topic': 'Fleet A', 'deliver': [{'serial': SERIAL, 'd': _tel(lat=38.0002)}]}]
    r = _run_mgr(tmp_path, steps, [_cfg()], {'/api/v0/vehicles': _veh()})
    tel = [[e for e in _events(o) if e['kind'] == 'tel'] for o in r['results']]
    assert len(tel[2]) == 1
    assert tel[3] == [], 'a second reading 300 ms later is held back'
    assert len(tel[4]) == 1 and tel[4][0]['tel']['lat'] == 38.0002


def test_manager_force_deletes_a_drone_whose_telemetry_stops(tmp_path):
    steps = [{'dt': 0, 'topic': 'Fleet A'}, {'dt': 1000, 'topic': 'Fleet A'},
             {'dt': 1000, 'topic': 'Fleet A', 'deliver': [{'serial': SERIAL, 'd': _tel()}]},
             {'dt': 9000, 'topic': 'Fleet A'}]
    r = _run_mgr(tmp_path, steps, [_cfg()], {'/api/v0/vehicles': _veh()})
    gone = [e for e in _events(r['results'][3]) if e['kind'] == 'gone']
    assert [g['serial'] for g in gone] == [SERIAL]
    assert r['sockets'][0]['terminated'] is True, 'the stale socket is closed'


def test_manager_ignores_a_reading_without_a_position(tmp_path):
    steps = [{'dt': 0, 'topic': 'Fleet A'}, {'dt': 1000, 'topic': 'Fleet A'},
             {'dt': 1000, 'topic': 'Fleet A', 'deliver': [
                 {'serial': SERIAL, 'd': {'type': 'status', 'alt_msl': 5}},
                 {'serial': SERIAL, 'd': {'type': 'marker', 'lat': 1.0, 'lon': 2.0}}]}]
    r = _run_mgr(tmp_path, steps, [_cfg()], {'/api/v0/vehicles': _veh()})
    assert r['results'][2] is None or not [e for e in _events(r['results'][2]) if e['kind'] == 'tel']


def test_manager_skips_a_drone_that_sits_on_the_ground(tmp_path):
    steps = [{'dt': 0, 'topic': 'Fleet A'}, {'dt': 1000, 'topic': 'Fleet A'},
             {'dt': 1000, 'topic': 'Fleet A', 'deliver': [{'serial': SERIAL, 'd': _tel(alt_above_launch=0.2)}]}]
    r = _run_mgr(tmp_path, steps, [_cfg()], {'/api/v0/vehicles': _veh(flight_status='REST')})
    assert not [e for e in _events(r['results'][2]) if e['kind'] == 'tel']


def test_two_feeds_stay_apart_and_the_feed_is_found_by_topic(tmp_path):
    cfgs = [_cfg(id='a', configName='Fleet A', skydioToken='TOKEN-AAA'),
            _cfg(id='b', configName='Fleet B', skydioToken='TOKEN-BBB')]
    steps = [{'dt': 0, 'topic': 'Fleet B'}, {'dt': 1000, 'topic': 'Fleet B'}]
    r = _run_mgr(tmp_path, steps, cfgs, {'/api/v0/vehicles': _veh()})
    assert {q['auth'] for q in r['requests']} == {'TOKEN-BBB'}, 'Fleet B ticks use only Fleet B config'
    assert r['feeds'] == ['f:Fleet B']
    steps = [{'dt': 0, 'topic': 'Fleet A'}, {'dt': 1000, 'topic': 'Fleet B'}]
    r = _run_mgr(tmp_path, steps, cfgs, {'/api/v0/vehicles': _veh()})
    assert {q['auth'] for q in r['requests']} == {'TOKEN-AAA', 'TOKEN-BBB'}
    assert sorted(r['feeds']) == ['f:Fleet A', 'f:Fleet B']


def test_a_feed_that_stops_ticking_has_its_sockets_swept(tmp_path):
    cfgs = [_cfg(id='a', configName='Fleet A'), _cfg(id='b', configName='Fleet B')]
    steps = [{'dt': 0, 'topic': 'Fleet A'}, {'dt': 1000, 'topic': 'Fleet A'},
             {'dt': 40000, 'topic': 'Fleet B'}]
    r = _run_mgr(tmp_path, steps, cfgs, {'/api/v0/vehicles': _veh()})
    first = [s for s in r['sockets']][0]
    assert first['terminated'] is True, 'the dead feed socket was closed by the next feed'
    assert r['feeds'] == ['f:Fleet B']


def test_a_rejected_token_shows_a_red_status_and_backs_off(tmp_path):
    routes = {'/api/v0/vehicles': {'code': 401, 'body': {'error': 'nope'}}}
    steps = [{'dt': 0, 'topic': 'Fleet A'}, {'dt': 1000, 'topic': 'Fleet A'}, {'dt': 5000, 'topic': 'Fleet A'}]
    r = _run_mgr(tmp_path, steps, [_cfg()], routes)
    assert any(s.get('fill') == 'red' and 'rejected' in s.get('text', '') for s in r['statuses']), r['statuses']
    n_vehicles = len([q for q in r['requests'] if q['path'].startswith('/api/v0/vehicles')])
    assert n_vehicles == 1, 'after a 401 the poll waits a minute, it does not hammer the API'
    assert TOKEN not in json.dumps(r['warns'])


def test_a_reply_cut_half_way_does_not_stop_the_poll_for_good(tmp_path):
    steps = [{'dt': 0, 'topic': 'Fleet A'}] + [{'dt': 6000, 'topic': 'Fleet A'}] * 3
    r = _run_mgr(tmp_path, steps, [_cfg()], {'/api/v0/vehicles': {'code': 200, 'cut': True, 'body': {}}})
    n = len([q for q in r['requests'] if q['path'].startswith('/api/v0/vehicles')])
    assert n == 4, 'the vehicle list is asked for again every 5 s'
    assert [w for w in r['warns'] if 'connection closed early' in w]


def test_missing_ws_module_gives_a_plain_status_not_a_crash(tmp_path):
    r = _run_mgr(tmp_path, [{'dt': 0, 'topic': 'Fleet A'}], [_cfg()], no_ws=True)
    assert r['requests'] == []
    assert any('Update' in s.get('text', '') for s in r['statuses']), r['statuses']


def test_deactivating_the_feed_deletes_what_was_plotted(tmp_path):
    steps = [{'dt': 0, 'topic': 'Fleet A'}, {'dt': 1000, 'topic': 'Fleet A'},
             {'dt': 1000, 'topic': 'Fleet A', 'deliver': [{'serial': SERIAL, 'd': _tel()}]},
             {'dt': 1000, 'topic': 'Fleet A', 'cfg': [_cfg(activated=False)]}]
    r = _run_mgr(tmp_path, steps, [_cfg()], {'/api/v0/vehicles': _veh()})
    assert [e for e in _events(r['results'][2]) if e['kind'] == 'tel']
    gone = [e for e in _events(r['results'][3]) if e['kind'] == 'gone']
    assert [g['serial'] for g in gone] == [SERIAL], 'switching the feed off removes the drone from the map'
    assert r['sockets'][0]['terminated'] is True
    n = len(r['requests'])
    r2 = _run_mgr(tmp_path, steps + [{'dt': 6000, 'topic': 'Fleet A'}], [_cfg()], {'/api/v0/vehicles': _veh()})
    assert len(r2['requests']) == n, 'no more REST calls once the feed is off'


# ── Builder ─────────────────────────────────────────────────────────────────────────────────────────

def _build(tmp_path, events, cfg=None, now=1_781_000_000_000):
    c = {'configName': 'Fleet A'}
    c.update(cfg or {})
    r = _run_fn(tmp_path, TEMPLATES['skydio.builder']['func'], {'payload': {'now': now, 'cfg': c, 'events': events}})
    return r


def _xml(sends):
    return [ET.fromstring(s['_rawCotXml']) for s in sends]


def _by_uid(sends):
    return {e.get('uid'): e for e in _xml(sends)}


def _tel_event(**tel):
    return {'kind': 'tel', 'serial': SERIAL, 'tel': _tel(**tel), 'withShapes': True,
            'launch': {'lat': 38.0, 'lon': -122.0, 'alt_msl': 100.0},
            'veh': {'name': 'Alpha', 'flight_status': 'FLYING', 'health': 'GOOD', 'charging': False, 'battery_pct': 80},
            'pilotLast': ''}


def test_builder_drone_event_shape(tmp_path):
    r = _build(tmp_path, [_tel_event(gimbal_pitch=-0.5236, gimbal_yaw=0.0)])
    assert r['ret'] is None
    evs = _by_uid(r['sends'])
    d = evs['skydio-' + SERIAL]
    assert d.get('type') == 'a-f-A-M-H-Q'
    pt = d.find('point')
    assert float(pt.get('lat')) == pytest.approx(38.0) and float(pt.get('lon')) == pytest.approx(-122.0)
    assert float(pt.get('hae')) == pytest.approx(69.5), 'MSL 100 m plus the default geoid offset of -30.5'
    start, stale = d.get('start'), d.get('stale')
    assert start < stale and stale.startswith('2026-')
    assert d.find('detail/contact').get('callsign') == 'Alpha'
    assert d.find('detail/track') is not None
    sensor = d.find('detail/sensor')
    assert sensor is not None and sensor.get('elevation') == '-30' and sensor.get('fov') == '60'
    assert d.find('detail/__nodered').get('flow') == 'Fleet A'
    assert 'Battery: 80%' in d.find('detail/remarks').text
    assert 'skydio-' + SERIAL + '-launch' in evs and evs['skydio-' + SERIAL + '-launch'].get('type') == 'b-m-p-s-m'


def test_builder_sensor_point_from_the_camera_tilt(tmp_path):
    # 45 degrees down from 100 m above ground: about 100 m ahead, bearing from gimbal_yaw 0 rad = east (90 deg)
    r = _build(tmp_path, [_tel_event(gimbal_pitch=-0.785398, gimbal_yaw=0.0, alt_agl=100.0)])
    spi = _by_uid(r['sends'])['skydio-' + SERIAL + '-spi']
    assert spi.get('type') == 'b-m-p-s-p-i'
    p = spi.find('point')
    assert float(p.get('lat')) == pytest.approx(38.0, abs=1e-4)
    assert float(p.get('lon')) - (-122.0) == pytest.approx(100 / (111320 * 0.788), rel=0.05)


def test_builder_missing_altitude_gives_the_unknown_hae(tmp_path):
    ev = _tel_event()
    del ev['tel']['alt_msl']
    r = _build(tmp_path, [ev])
    assert float(_by_uid(r['sends'])['skydio-' + SERIAL].find('point').get('hae')) == 9999999.0


def test_builder_gone_sends_six_force_deletes(tmp_path):
    r = _build(tmp_path, [{'kind': 'gone', 'serial': SERIAL, 'name': 'Alpha'}], now=1_781_000_000_000)
    evs = _xml(r['sends'])
    assert len(evs) == 6
    for e in evs:
        assert e.get('type') == 't-x-d-d'
        assert e.find('detail/__forcedelete') is not None
        assert e.get('uid').endswith('-del-1781000000000')
    linked = sorted(e.find('detail/link').get('uid') for e in evs)
    base = 'skydio-' + SERIAL
    assert linked == sorted([base, base + '-spi', base + '-launch', base + '-fov-color', base + '-fov-thermal', base + '-path'])


def test_builder_footprints_and_path(tmp_path):
    def corner(la, lo):
        return {'latitude': la, 'longitude': lo, 'altitude_msl': 10.0}
    proj = {'top_left': corner(38.001, -122.001), 'top_right': corner(38.001, -121.999),
            'bottom_right': corner(37.999, -121.999), 'bottom_left': corner(37.999, -122.001),
            'center': corner(38.0, -122.0)}
    ev = _tel_event(camera_projections=proj, ir_camera_projections=proj,
                    mission={'name': 'M1', 'state': 'RUN'}, trajectory=[[38.0, -122.0, 100], [38.001, -122.0, 100]])
    evs = _by_uid(_build(tmp_path, [ev])['sends'])
    base = 'skydio-' + SERIAL
    for k in ('-fov-color', '-fov-thermal', '-path'):
        assert evs[base + k].get('type') == 'u-d-f', k
    assert len(evs[base + '-fov-color'].findall('detail/link')) == 5, 'four corners and the closing point'
    # footprints off
    evs2 = _by_uid(_build(tmp_path, [ev], {'showFootprints': False})['sends'])
    assert base + '-fov-color' not in evs2 and base + '-path' in evs2
    evs3 = _by_uid(_build(tmp_path, [ev], {'showTrajectory': False})['sends'])
    assert base + '-path' not in evs3
    # without a shape tick no shapes go out
    ev_noshape = dict(ev, withShapes=False)
    evs4 = _by_uid(_build(tmp_path, [ev_noshape])['sends'])
    assert set(evs4) <= {base, base + '-spi'}


DAY = 1_782_072_000_000    # 2026-06-21 20:00 UTC: about 13:00 local at lon -122, sun high
NIGHT = 1_782_032_400_000  # 2026-06-21 09:00 UTC: about 02:00 local at lon -122, sun below the horizon

VIDEO = {'videoEnabled': True, 'videoHost': 'stream.example.org', 'viewerUser': 'viewer', 'viewerPass': 'pw-1'}


def _video(sends):
    d = _by_uid(sends)['skydio-' + SERIAL]
    v = d.find('detail/__video')
    return v.get('url') if v is not None else None


def test_video_colour_by_day_thermal_by_night(tmp_path):
    day = _build(tmp_path, [_tel_event()], VIDEO, now=DAY)
    night = _build(tmp_path, [_tel_event()], VIDEO, now=NIGHT)
    assert _video(day['sends']) == 'rtsp://viewer:pw-1@stream.example.org:8554/skydio_%s_color' % SERIAL
    assert _video(night['sends']) == 'rtsp://viewer:pw-1@stream.example.org:8554/skydio_%s_thermal' % SERIAL


def test_video_falls_back_to_the_stream_that_is_live(tmp_path):
    streams = [{'name': 'color', 'live': False}, {'name': 'thermal', 'live': True}]
    r = _build(tmp_path, [_tel_event(streams=streams)], VIDEO, now=DAY)
    assert _video(r['sends']).endswith('_thermal')


def test_video_is_off_unless_the_operator_turned_it_on(tmp_path):
    assert _video(_build(tmp_path, [_tel_event()], {}, now=DAY)['sends']) is None
    for missing in ('videoHost', 'viewerUser', 'viewerPass'):
        cfg = dict(VIDEO, **{missing: ''})
        assert _video(_build(tmp_path, [_tel_event()], cfg, now=DAY)['sends']) is None, missing
    cfg = dict(VIDEO, videoEnabled=False)
    assert _video(_build(tmp_path, [_tel_event()], cfg, now=DAY)['sends']) is None


def test_video_link_uses_the_port_and_encodes_the_password(tmp_path):
    cfg = dict(VIDEO, videoPort=9554, viewerPass='a@b:c/d')
    url = _video(_build(tmp_path, [_tel_event()], cfg, now=DAY)['sends'])
    assert url == 'rtsp://viewer:a%40b%3Ac%2Fd@stream.example.org:9554/skydio_' + SERIAL + '_color'


def test_the_skydio_token_is_never_in_the_cot(tmp_path):
    cfg = dict(VIDEO)
    r = _build(tmp_path, [_tel_event(), {'kind': 'gone', 'serial': SERIAL}], cfg, now=DAY)
    blob = json.dumps(r['sends'])
    assert TOKEN not in blob and TOKEN_ID not in blob and 'skydioToken' not in blob and 'rtsps://' not in blob


def test_builder_refuses_a_payload_that_carries_a_token(tmp_path):
    for key in ('skydioToken', 'skydioTokenId'):
        r = _build(tmp_path, [_tel_event()], {key: TOKEN})
        assert r['sends'] == [], key
        assert r['warns'] and 'token' in r['warns'][0]
        assert TOKEN not in json.dumps(r['warns'])


def test_builder_hostile_text_stays_well_formed(tmp_path):
    evil = '"><evil a="1"/>&<'
    ev = _tel_event(nickname=evil)
    ev['pilotLast'] = evil
    ev['veh']['name'] = evil
    r = _build(tmp_path, [ev, {'kind': 'marker', 'm': {'uuid': 'u/1', 'latitude': 1.0, 'longitude': 2.0, 'title': evil,
                                                       'description': evil}}], {'configName': evil})
    for e in _xml(r['sends']):
        assert not list(e.iter('evil')), 'injected element'
    assert len(r['sends']) >= 3


def test_builder_marker_media_and_dock(tmp_path):
    events = [
        {'kind': 'marker', 'm': {'uuid': 'm1', 'latitude': 38.1, 'longitude': -122.1, 'title': 'Fire', 'type': 'POI',
                                 'marker_details': {'subject_latitude': 38.2, 'subject_longitude': -122.2}}},
        {'kind': 'media', 'f': {'uuid': 'f1', 'latitude': 38.3, 'longitude': -122.3, 'filename': 'a.jpg',
                                'download_url': 'https://example.org/a.jpg?sig=1&x=2'}},
        {'kind': 'dock', 'dock': {'dock_serial': 'D1', 'dock_name': 'Dock', 'is_online': True,
                                  'location': {'latitude': 38.4, 'longitude': -122.4, 'elevation': 10.0}}},
        {'kind': 'marker', 'm': {'uuid': 'm2'}},  # no position: skipped, no crash
    ]
    r = _build(tmp_path, events)
    evs = _by_uid(r['sends'])
    assert evs['skydio-marker-m1'].get('type') == 'b-m-p-s-m'
    assert evs['skydio-marker-m1-subject'].get('type') == 'a-u-G'
    assert evs['skydio-media-f1'].get('type') == 'b-i-x-i'
    assert evs['skydio-media-f1'].find('detail/link').get('url') == 'https://example.org/a.jpg?sig=1&x=2'
    assert evs['skydio-dock-D1'].get('type') == 'a-f-G-I-B'
    assert 'skydio-marker-m2' not in evs
    assert r['warns'] == []


def test_the_shared_xml_step_passes_raw_cot_through(tmp_path):
    raw = '<event version="2.0" uid="x"/>'
    r = _run_fn(tmp_path, TEMPLATES['shared.cot_to_xml']['func'], {'_rawCotXml': raw, 'payload': {}})
    ret = r['ret']
    assert ret and ret['payload']['type'] == 'Buffer'
    assert bytes(ret['payload']['data']).decode() == raw


# ── config API: save, load, delete ──────────────────────────────────────────────────────────────────

@pytest.fixture(scope='module')
def built(tmp_path_factory):
    d = tmp_path_factory.mktemp('nr_build')
    shutil.copy(NR / 'build-flows.js', d / 'build-flows.js')
    shutil.copy(NR / 'configurator.html', d / 'configurator.html')
    r = subprocess.run(['node', str(d / 'build-flows.js')], cwd=d, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    flows = json.loads((d / 'flows.json').read_text())
    return {'dir': d, 'flows': flows, 'by_id': {n['id']: n for n in flows},
            'templates': json.loads((d / 'template-functions.json').read_text()),
            'html': (d / 'configurator.html').read_text(encoding='utf-8')}


def test_config_api_routes_exist_and_are_wired(built):
    names = {(n.get('method'), n.get('url')) for n in built['flows'] if n.get('type') == 'http in'}
    assert ('post', '/skydio/config/save') in names
    assert ('get', '/skydio/config/load') in names
    assert ('post', '/skydio/config/delete') in names
    for n in built['flows']:
        if n.get('z') == 'flow_skydio_cfg' and n.get('type') in ('http in', 'function'):
            assert n['wires'][0], n['id'] + ' is not wired to anything'


def test_load_never_returns_the_token(tmp_path, built):
    load = built['by_id']['flow_skydio_cfg_fn_load']['func']
    r = _run_fn(tmp_path, load, {}, {'skydio_configs': [_cfg(), _cfg(id='x', configName='B', skydioToken='')]})
    cfgs = r['ret']['payload']['configs']
    assert TOKEN not in json.dumps(cfgs) and TOKEN_ID not in json.dumps(cfgs)
    assert [c['hasToken'] for c in cfgs] == [True, False]
    assert 'skydioToken' not in cfgs[0]
    # the stored configs are untouched
    assert r['global']['skydio_configs'][0]['skydioToken'] == TOKEN


def test_save_with_a_blank_token_keeps_the_stored_one(tmp_path, built):
    save = built['by_id']['flow_skydio_cfg_fn_save']['func']
    stored = [_cfg()]
    new = {'id': 'skydio_1', 'sourceType': 'skydio', 'configName': 'Fleet A', 'activated': True, 'showDocks': False}
    r = _run_fn(tmp_path, save, {'payload': new}, {'skydio_configs': stored})
    cfgs = r['global']['skydio_configs']
    assert len(cfgs) == 1 and cfgs[0]['skydioToken'] == TOKEN and cfgs[0]['skydioTokenId'] == TOKEN_ID
    assert cfgs[0]['showDocks'] is False, 'the new settings are saved'
    # a typed token replaces it
    new2 = dict(new, skydioToken='NEW-TOKEN', skydioTokenId='NEW-ID')
    r2 = _run_fn(tmp_path, save, {'payload': new2}, {'skydio_configs': cfgs})
    assert r2['global']['skydio_configs'][0]['skydioToken'] == 'NEW-TOKEN'


def test_save_adds_a_second_feed_and_backs_up_every_config_kind(tmp_path, built):
    save = built['by_id']['flow_skydio_cfg_fn_save']['func']
    other = {'arcgis_configs': [{'configName': 'KeepMe', 'sourceType': 'kml'}],
             'pp_configs': [{'configName': 'PP1'}], 'skydio_configs': [_cfg()]}
    new = {'id': 'skydio_2', 'sourceType': 'skydio', 'configName': 'Fleet B', 'skydioToken': 'T2'}
    r = _run_fn(tmp_path, save, {'payload': new}, other)
    assert r['ret']['payload'] == {'ok': True, 'configCount': 2}
    snap = r['global']['ctx_backups'][0]
    assert [c['configName'] for c in snap['skydio_configs']] == ['Fleet A', 'Fleet B']
    assert snap['arcgis_configs'] == other['arcgis_configs'] and snap['pp_configs'] == other['pp_configs']
    assert r['global']['arcgis_configs'] == other['arcgis_configs'], 'other feeds untouched'


def test_save_without_an_id_is_refused(tmp_path, built):
    save = built['by_id']['flow_skydio_cfg_fn_save']['func']
    r = _run_fn(tmp_path, save, {'payload': {'configName': 'x'}}, {'skydio_configs': [_cfg()]})
    assert r['ret']['payload']['ok'] is False
    assert len(r['global']['skydio_configs']) == 1


def test_delete_removes_only_that_feed_and_backs_up(tmp_path, built):
    delete = built['by_id']['flow_skydio_cfg_fn_del']['func']
    cfgs = [_cfg(), _cfg(id='skydio_2', configName='Fleet B')]
    r = _run_fn(tmp_path, delete, {'payload': {'id': 'skydio_1'}}, {'skydio_configs': cfgs})
    assert [c['id'] for c in r['global']['skydio_configs']] == ['skydio_2']
    assert [c['id'] for c in r['global']['ctx_backups'][0]['skydio_configs']] == ['skydio_2']
    r2 = _run_fn(tmp_path, delete, {'payload': {}}, {'skydio_configs': cfgs})
    assert r2['ret']['payload']['ok'] is False and len(r2['global']['skydio_configs']) == 2


@pytest.mark.parametrize('bad', [
    {'videoHost': 'a b'}, {'videoHost': 'host/../x'}, {'videoHost': "h'><x"}, {'videoPort': '99999'}, {'videoPort': '0'},
    {'videoPort': 'abc'}, {'viewerUser': 'a b'}, {'viewerUser': 'any'}, {'viewerUser': 'x' * 65},
    {'viewerPass': 'short'}, {'viewerPass': 'long-enough\n- user: any'}, {'viewerPass': 'p@ss/word:1234'},
])
def test_save_refuses_bad_video_values_on_the_server(tmp_path, built, bad):
    # ops #2548: the browser checks can be skipped by calling the endpoint directly
    save = built['by_id']['flow_skydio_cfg_fn_save']['func']
    stored = [_cfg()]
    new = dict({'id': 'skydio_1', 'sourceType': 'skydio', 'configName': 'Fleet A'}, **bad)
    r = _run_fn(tmp_path, save, {'payload': new}, {'skydio_configs': stored})
    assert r['ret']['payload']['ok'] is False
    assert r['global']['skydio_configs'] == stored, 'nothing is stored on a refusal'


def test_save_accepts_good_video_values(tmp_path, built):
    save = built['by_id']['flow_skydio_cfg_fn_save']['func']
    new = {'id': 'skydio_1', 'sourceType': 'skydio', 'configName': 'Fleet A', 'videoEnabled': True,
           'videoHost': 'tak.example.org', 'videoPort': 8554, 'viewerUser': 'skyviewer', 'viewerPass': 'viewer-pass-9'}
    r = _run_fn(tmp_path, save, {'payload': new}, {'skydio_configs': [_cfg()]})
    assert r['ret']['payload']['ok'] is True
    assert r['global']['skydio_configs'][0]['videoHost'] == 'tak.example.org'


def test_photo_links_are_off_unless_the_operator_turned_them_on(tmp_path):
    # ops #2548: a pre-signed photo link opens for anyone who holds the CoT, so it is opt-in
    steps = [{'dt': 0, 'topic': 'Fleet A'}, {'dt': 1000, 'topic': 'Fleet A'}]
    off = _run_mgr(tmp_path, steps, [_cfg()])
    assert not any('media_files' in q['path'] for q in off['requests'])
    assert not any('pre_signed' in q['path'] for q in off['requests'])
    on = _run_mgr(tmp_path, steps, [_cfg(showMedia=True)])
    assert any('media_files' in q['path'] for q in on['requests'])


def test_page_photos_checkbox_starts_off_and_the_name_goes_in_as_text(built):
    html = built['html']
    assert 'id="skShowMedia" checked' not in html
    assert 'cfg.showMedia === true' in html
    # a config name with "$&" must come out as typed (a replacement STRING would expand it)
    assert ".replace(/__CONFIG_NAME__/g, function () { return safeName; })" in html

# ── engine tab ──────────────────────────────────────────────────────────────────────────────────────

def _engine_template(html):
    m = re.search(r'__SKYDIO_ENGINE_TAB_TEMPLATE_START__ \*/\nvar SKYDIO_ENGINE_TAB_TEMPLATE = '
                  r'decodeURIComponent\(escape\(atob\("([A-Za-z0-9+/=]+)"\)\)\);\n/\* __SKYDIO_ENGINE_TAB_TEMPLATE_END__', html)
    assert m, 'Skydio engine template missing from configurator.html'
    return base64.b64decode(m.group(1))


def test_generated_files_in_repo_match_the_build(built):
    for k in ('skydio.manager', 'skydio.builder', 'shared.cot_to_xml'):
        assert TEMPLATES[k] == built['templates'][k], k + ' differs: run `node nodered/build-flows.js`'
    assert _engine_template((NR / 'configurator.html').read_text(encoding='utf-8')) == _engine_template(built['html'])


def test_engine_template_wiring_and_feed_naming(built):
    nodes = json.loads(_engine_template(built['html']).decode('utf-8'))
    byk = {n.get('_templateKey'): n for n in nodes if n.get('_templateKey')}
    assert set(byk) == {'skydio.manager', 'skydio.builder', 'shared.cot_to_xml'}
    inject = [n for n in nodes if n['type'] == 'inject'][0]
    assert inject['topic'] == '__CONFIG_NAME__' and inject['repeat'] == '1' and inject['once'] is True
    tcp = [n for n in nodes if n['type'] == 'tcp out'][0]
    assert tcp['host'] == 'host.docker.internal' and tcp['tls'] == 'tls_tak'
    # the chain inject -> manager -> builder -> xml -> tcp
    ids = [inject['id'], byk['skydio.manager']['id'], byk['skydio.builder']['id'], byk['shared.cot_to_xml']['id'], tcp['id']]
    by_id = {n['id']: n for n in nodes}
    for a, b in zip(ids, ids[1:]):
        assert b in by_id[a]['wires'][0], a + ' -> ' + b
    # no feed id or name is baked into any function body
    for k, n in byk.items():
        assert '__FEED_ID__' not in n['func'] and '__CONFIG_NAME__' not in n['func'], k


def test_template_function_bodies_are_valid_javascript(tmp_path):
    for k in ('skydio.manager', 'skydio.builder'):
        p = tmp_path / (k + '.js')
        p.write_text('(function(msg,node,flow,global,Date){\n' + TEMPLATES[k]['func'] + '\n})')
        r = subprocess.run(['node', '--check', str(p)], capture_output=True, text=True)
        assert r.returncode == 0, k + ': ' + r.stderr


def test_deploy_sh_syncs_the_skydio_template_keys():
    text = (NR / 'deploy.sh').read_text()
    # deploy.sh refreshes live engine tabs by _templateKey from template-functions.json
    assert 'template-functions.json' in text
    for k in ('skydio.manager', 'skydio.builder'):
        assert k in TEMPLATES and TEMPLATES[k]['func'], k


# ── persistence (deploy.sh) ─────────────────────────────────────────────────────────────────────────

def test_deploy_sh_lists_skydio_configs_wherever_it_lists_the_other_keys():
    text = (NR / 'deploy.sh').read_text()
    # every place that names pp_configs as a config list must also name skydio_configs
    pp_lines = [ln for ln in text.splitlines() if 'pp_configs' in ln and "'tc_configs'" in ln]
    assert pp_lines, 'test lost its anchor'
    for ln in pp_lines:
        assert 'skydio_configs' in ln, ln
    assert "'skydio_configs': 'array'" in text, 'type guard for the key'
    assert 'skydio=' in text, 'the snapshot log line counts it'
    assert 'skydio_configs: uw(d.skydio_configs) || []' in text, 'the browser-side restore reads it'


def test_deploy_sh_writes_the_backup_file_private():
    text = (NR / 'deploy.sh').read_text()
    assert 'mode: 0o600' in text or '0o600' in text
    assert 'latest.json' in text


def test_deploy_sh_copy_of_latest_json_is_private_and_not_a_symlink_target():
    # ops #2548: latest.json holds the Skydio token; the temp copy in /tmp must be 0600 and fresh
    text = (NR / 'deploy.sh').read_text()
    i = text.index('/data/config-backups/latest.json "$NR_WORK/_nr_latest.json"')
    block = text[i - 400:i + 300]
    # fresh: the run's own new mktemp folder (ops #3018), so no old file or link can be there
    assert 'NR_WORK="$(mktemp -d /tmp/nr_deploy.XXXXXX)"' in text
    assert '( umask 077;' in block                                # the docker-exec fallback obeys the umask
    assert 'chmod 600 "$NR_WORK/_nr_latest.json"' in block


def _nodews_snippet():
    """The python heredoc in deploy.sh that adds nodeWs to settings.js."""
    text = (NR / 'deploy.sh').read_text()
    at = text.index('nodeWs: (function()')
    start = text.rindex("<< 'PYEOF'", 0, at)
    start = text.index('\n', start) + 1
    end = text.index('\nPYEOF\n', at)
    return text[start:end] + '\n'


def test_nodews_is_added_to_settings_js_once(tmp_path):
    snippet = _nodews_snippet()
    settings = tmp_path / 'settings.js'
    settings.write_text('module.exports = {\n  functionGlobalContext: {\n    nodeHttps: require("https"),\n  },\n  other: 1\n};\n')
    for env_name in ('NR_SETTINGS_HOST',):
        pass
    script = tmp_path / 'edit.py'
    script.write_text(snippet)
    env = {'NR_SETTINGS_HOST': str(settings), 'PATH': '/usr/bin:/bin'}
    first = subprocess.run(['python3', '-I', str(script), str(settings)], capture_output=True, text=True, env=env)
    assert first.returncode == 0, first.stderr
    after = settings.read_text()
    assert after.count('nodeWs') == 1
    assert after.index('nodeWs') > after.index('functionGlobalContext')
    assert 'nodeHttps: require("https")' in after, 'existing entries kept'
    # run the guard the way deploy.sh does: skip when the key is already there
    assert "grep -q 'nodeWs'" in (NR / 'deploy.sh').read_text(), 'deploy.sh must skip the edit when nodeWs is already there'


# ── page JavaScript ─────────────────────────────────────────────────────────────────────────────────

def _page_harness():
    spec = importlib.util.spec_from_file_location('cfg_escape_harness', REPO / 'tests' / 'test_nodered_configurator_escape_ops897.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _page(steps, fetches=None):
    mod = _page_harness()
    fetches = dict({'/skydio/config/save': {'ok': True}, '/skydio/config/delete': {'ok': True}}, **(fetches or {}))
    program = (mod.BROWSER + '__fetch = ' + json.dumps(fetches) + ';\n' + mod._page_script() +
               '\n;(async function(){\n'
               '  await new Promise(function(r){ __realSetTimeout(r, 150); });\n'
               '  var __posts = []; var __tabs = [];\n'
               '  window.scrollTo = function(){};\n'
               '  var __f0 = fetch; fetch = function(u, o){ if (o && o.body) __posts.push([String(u), o.body]); return __f0(u, o); };\n'
               '  ensureSkydioEngineTab = async function(n, p){ __tabs.push(["ensure", n, p]); return true; };\n'
               + steps +
               '\n  await new Promise(function(r){ __realSetTimeout(r, 100); });\n'
               '})().catch(function(e){ console.log("__ERR__" + (e && e.stack || e)); process.exit(3); });\n')
    r = subprocess.run(['node', '-'], input=program, capture_output=True, text=True, timeout=120)
    lines = [ln for ln in r.stdout.splitlines() if ln.startswith('__OUT__')]
    assert lines, (r.stdout[-1500:], r.stderr[-1500:])
    return json.loads(lines[-1][len('__OUT__'):])


def _fill(**kw):
    ids = {'id': 'skConfigId', 'name': 'skConfigName', 'token': 'skToken', 'tokenId': 'skTokenId',
           'host': 'skVideoHost', 'user': 'skViewerUser', 'pass': 'skViewerPass', 'port': 'skCotStreamPort'}
    js = ''
    for k, v in kw.items():
        if k == 'video':
            js += "document.getElementById('skVideoEnabled').checked = %s;\n" % ('true' if v else 'false')
        else:
            js += "document.getElementById('%s').value = %s;\n" % (ids[k], json.dumps(v))
    return js


SAVED_POSTS = "__posts.filter(function(p){ return p[0] === '/skydio/config/save'; })"


def test_page_saves_a_skydio_config_with_the_token_and_activates():
    steps = _fill(name='Fleet A', token=TOKEN, tokenId=TOKEN_ID, port='8089') + r'''
      await saveSkydioConfig(true);
      var s = %s[0];
      __out({ saved: s ? JSON.parse(s[1]) : null, tabs: __tabs, status: document.getElementById('skydioDeployStatus').textContent });
    ''' % SAVED_POSTS
    out = _page(steps, {'/skydio/config/load': {'configs': []}})
    c = out['saved']
    assert c['sourceType'] == 'skydio' and c['configName'] == 'Fleet A' and c['activated'] is True
    assert c['skydioToken'] == TOKEN and c['skydioTokenId'] == TOKEN_ID
    assert c['videoEnabled'] is False and c['id'].startswith('skydio_')
    assert out['tabs'] == [['ensure', 'Fleet A', 8089]]
    assert 'Saved' in out['status']


def test_page_refuses_to_save_without_a_token():
    steps = _fill(name='Fleet A') + r'''
      await saveSkydioConfig(true);
      __out({ saved: %s.length, tabs: __tabs, status: document.getElementById('skydioDeployStatus').textContent });
    ''' % SAVED_POSTS
    out = _page(steps, {'/skydio/config/load': {'configs': []}})
    assert out['saved'] == 0 and out['tabs'] == [] and 'token' in out['status'].lower()


def test_page_blank_token_on_a_saved_feed_sends_no_token():
    steps = r'''
      _skydioConfigs = [{ id: 'skydio_9', configName: 'Fleet A', hasToken: true }];
    ''' + _fill(id='skydio_9', name='Fleet A') + r'''
      await saveSkydioConfig(false);
      var s = %s[0];
      __out({ saved: s ? JSON.parse(s[1]) : null, tabs: __tabs });
    ''' % SAVED_POSTS
    out = _page(steps, {'/skydio/config/load': {'configs': [{'id': 'skydio_9', 'configName': 'Fleet A', 'hasToken': True}]}})
    c = out['saved']
    assert c and c['id'] == 'skydio_9' and 'skydioToken' not in c and 'skydioTokenId' not in c
    assert out['tabs'] == [], 'saved without activate: no engine tab is made'


@pytest.mark.parametrize('kw,ok', [
    ({'video': True, 'host': 'stream.example.org', 'user': 'viewer', 'pass': 'pw-1'}, True),
    ({'video': True, 'host': '', 'user': 'viewer', 'pass': 'pw-1'}, False),
    ({'video': True, 'host': 'stream.example.org', 'user': '', 'pass': 'pw-1'}, False),
    ({'video': True, 'host': 'stream.example.org', 'user': 'viewer', 'pass': ''}, False),
    ({'video': True, 'host': 'stream.example.org', 'user': 'viewer', 'pass': 'a@b/c'}, False),
    ({'video': True, 'host': 'stream example', 'user': 'viewer', 'pass': 'pw-1'}, False),
    ({'video': False, 'host': '', 'user': '', 'pass': ''}, True),
])
def test_page_video_settings_are_checked(kw, ok):
    steps = _fill(name='Fleet A', token=TOKEN, **kw) + r'''
      await saveSkydioConfig(false);
      __out({ n: %s.length, status: document.getElementById('skydioDeployStatus').textContent });
    ''' % SAVED_POSTS
    out = _page(steps, {'/skydio/config/load': {'configs': []}})
    assert (out['n'] == 1) is ok, out


def test_page_delete_drops_the_tab_before_the_config():
    steps = r'''
      _skydioConfigs = [{ id: 'skydio_9', configName: 'Fleet A', hasToken: true }];
      var order = [];
      _dropFeedTabFirst = async function(prefix, cfg){ order.push('tab:' + prefix + cfg.configName); return true; };
      var __f1 = fetch; fetch = function(u, o){ if (String(u) === '/skydio/config/delete') order.push('delete'); return __f1(u, o); };
      await deleteSkydioConfig('skydio_9');
      __out({ order: order });
    '''
    out = _page(steps, {'/skydio/config/load': {'configs': []}})
    assert out['order'] == ['tab:Skydio: Fleet A', 'delete']


def test_page_wipe_guard_counts_skydio_feeds():
    html = (NR / 'configurator.html').read_text(encoding='utf-8')
    m = re.search(r'function _cfgKinds\(\) \{(.*?)\n\}', html, flags=re.S)
    assert m and "key: 'skydio'" in m.group(1) and "'/skydio/config/load'" in m.group(1) \
        and "restoreField: 'skydio_count'" in m.group(1), '_cfgKinds does not list Skydio feeds'
    # the restore endpoint must answer with the count the guard reads
    assert 'skydio_count' in (NR / 'build-flows.js').read_text()


# ── egress script ───────────────────────────────────────────────────────────────────────────────────

EGRESS = REPO / 'scripts' / 'nodered-egress-firewall.sh'


def _dryrun(tmp_path, extra_env=None, dests=None):
    """Run the script's dryrun with stubs for docker and DNS, so the rule list can be read.
    `dests` replaces the empty ALLOW_DESTS=() line (macOS bash 3.2 cannot loop an empty array under set -u)."""
    text = EGRESS.read_text()
    if dests is not None:
        assert 'ALLOW_DESTS=()' in text
        text = text.replace('ALLOW_DESTS=()', 'ALLOW_DESTS=(' + ' '.join('"%s"' % d for d in dests) + ')', 1)
    stub = tmp_path / 'stub'
    stub.mkdir(exist_ok=True)
    (stub / 'docker').write_text('#!/bin/sh\ncase "$*" in *Gateway*) echo 172.17.0.1;; *) echo 172.17.0.2;; esac\n')
    (stub / 'getent').write_text('#!/bin/sh\necho "93.184.216.34 STREAM $2"\n')
    for f in stub.iterdir():
        f.chmod(0o755)
    env = {'PATH': str(stub) + ':/usr/bin:/bin:/opt/homebrew/bin', 'EUID': '0'}
    env.update(extra_env or {})
    script = tmp_path / 'egress.sh'
    script.write_text(text)
    return subprocess.run(['bash', str(script), 'dryrun'], capture_output=True, text=True, env=env, timeout=60)


def _names_host(text, host):
    """True when `host` appears in `text` as a whole host name (not inside a longer one)."""
    return re.search(r'(?<![\w.])' + re.escape(host) + r'(?![\w-])', text) is not None


def test_egress_script_is_valid_bash():
    r = subprocess.run(['bash', '-n', str(EGRESS)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_egress_allows_the_skydio_hosts_on_443_and_322(tmp_path):
    if not shutil.which('bash'):
        pytest.skip('no bash')
    r = _dryrun(tmp_path)
    out = r.stdout + r.stderr
    assert r.returncode == 0, out
    assert _names_host(out, 'api.skydio.com') and _names_host(out, 'stream.skydio.com'), out
    api_rules = [ln for ln in out.splitlines() if _names_host(ln, 'api.skydio.com') and 'iptables' in ln]
    stream_rules = [ln for ln in out.splitlines() if _names_host(ln, 'stream.skydio.com') and 'iptables' in ln]
    assert api_rules and all('443' in ln for ln in api_rules)
    assert stream_rules and any('322' in ln for ln in stream_rules) and any('443' in ln for ln in stream_rules)
    assert not any('322' in ln for ln in api_rules), 'port 322 is for the stream host only'


def test_egress_skydio_can_be_left_out(tmp_path):
    r = _dryrun(tmp_path, {'NODERED_EGRESS_NO_SKYDIO': '1'}, dests=['example.org'])
    out = r.stdout + r.stderr
    assert r.returncode == 0, out
    assert _names_host(out, 'example.org') or '93.184.216.34' in out
    assert 'skydio' not in out.lower()


def test_egress_rejects_a_bad_port_list(tmp_path):
    r = _dryrun(tmp_path, {'NODERED_EGRESS_NO_SKYDIO': '1'}, dests=['example.org:44x'])
    out = r.stdout + r.stderr
    assert r.returncode == 1 and 'bad port list' in out, out
