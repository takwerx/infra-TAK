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
"""GeoJSON link feeds in the Node-RED configurator (ops #1366, infra-TAK #771).

Field request: a user has a public GeoJSON link (the NSW Rural Fire Service major-incidents list:
points, plus burn-area polygons nested inside GeometryCollections) and wants it on the TAK map the way
an ArcGIS or KML link already is. This file proves the new feed type end to end without a box:

* the REAL function bodies from template-functions.json (what deploy.sh syncs into live engine tabs)
  turn GeoJSON text into the ArcGIS-style features the shared Parse & build CoT function reads;
* a bad answer (HTML page, empty body, HTTP error) never reads as "the feed is now empty";
* a point plus an area in one GeoJSON feature become two CoT items with distinct, stable UIDs;
* the shared parse function gives the SAME UIDs as before for every feed that has no GeoJSON in it;
* fn_save (the sacred save path) keeps a GeoJSON config apart from a KML or ArcGIS config;
* the committed generated files match what build-flows.js makes, and the page JavaScript saves a
  GeoJSON config with sourceType geojson and picks the GeoJSON engine template.

Box proof (backup, save, redeploy, container restart, old feeds kept) is in the ops #1366 thread.
"""

import importlib.util
import json
import pathlib
import shutil
import subprocess
import base64
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
NR = REPO / 'nodered'
TEMPLATES = json.loads((NR / 'template-functions.json').read_text())

pytestmark = pytest.mark.skipif(shutil.which('node') is None, reason='node not installed')

FN_HARNESS = r'''
const fs = require('fs');
const spec = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const warns = [];
const gctx = spec.global || {}, fctx = spec.flow || {};
const ctx = (s) => ({ get: (k) => s[k], set: (k, v) => { s[k] = v; } });
const node = { warn: (w) => warns.push(String(w)), send: () => {} };
const fn = new Function('msg', 'node', 'flow', 'global', 'setTimeout', spec.func);
const ret = fn(spec.msg, node, ctx(fctx), ctx(gctx), setTimeout);
console.log(JSON.stringify({ ret: ret === undefined ? null : ret, warns, global: gctx }));
'''


def _run(tmp_path, func, msg, global_ctx=None):
    h = tmp_path / 'fn_harness.js'
    h.write_text(FN_HARNESS)
    s = tmp_path / 'fn_spec.json'
    s.write_text(json.dumps({'func': func, 'msg': msg, 'global': global_ctx or {}}))
    out = subprocess.run(['node', str(h), str(s)], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def _convert(tmp_path, payload, status=200, cfg=None):
    msg = {'_config': cfg or {'configName': 'T', 'sourceType': 'geojson'}, 'statusCode': status,
           'payload': payload if isinstance(payload, str) else json.dumps(payload)}
    r = _run(tmp_path, TEMPLATES['geojson.to_features']['func'], msg)
    return r['ret'], r['warns']


def _ring_ccw(x, y, d=0.01):
    """GeoJSON (RFC 7946) outer ring: counter-clockwise, closed."""
    return [[x, y], [x + d, y], [x + d, y + d], [x, y + d], [x, y]]


def _area2x(r):
    return sum(r[k][0] * r[k + 1][1] - r[k + 1][0] * r[k][1] for k in range(len(r) - 1))


def feat(geom, **props):
    return {'type': 'Feature', 'geometry': geom, 'properties': props}


# The NSW RFS major-incidents shape the reporter sent: some incidents are a bare Point, some are a
# GeometryCollection of a Point and a nested GeometryCollection holding the burn-area Polygon(s).
RFS_LIKE = {
    'type': 'FeatureCollection',
    'features': [
        feat({'type': 'Point', 'coordinates': [150.8, -35.0]}, title='ONE', guid='g1',
             description='ALERT LEVEL: Advice <br />STATUS: Under control <br />SIZE: 410 ha'),
        feat({'type': 'GeometryCollection', 'geometries': [
            {'type': 'Point', 'coordinates': [151.0, -33.0]},
            {'type': 'GeometryCollection', 'geometries': [
                {'type': 'Polygon', 'coordinates': [_ring_ccw(151.0, -33.0)]},
                {'type': 'Polygon', 'coordinates': [_ring_ccw(151.1, -33.1)]},
            ]}]}, title='TWO', guid='g2'),
    ],
}


# ── conversion ─────────────────────────────────────────────────────────────────────────────────────

def test_rfs_shape_points_and_nested_polygons(tmp_path):
    ret, warns = _convert(tmp_path, RFS_LIKE)
    feats = ret['payload']['features']
    # incident ONE: 1 point. incident TWO: 1 point + 1 area record (2 rings) = 2 records.
    assert len(feats) == 3, feats
    assert ret['_arcgisStatus'] == 200
    by = {}
    for f in feats:
        by.setdefault(f['attributes']['guid'], []).append(f)
    one = by['g1'][0]
    assert one['geometry'] == {'x': 150.8, 'y': -35.0} and '_uidSuffix' not in one
    two = {('x' in f['geometry']): f for f in by['g2']}
    assert two[True]['geometry'] == {'x': 151.0, 'y': -33.0}
    assert '_uidSuffix' not in two[True], 'the point keeps the plain UID so a polygon appearing later does not rename it'
    assert two[False]['_uidSuffix'] == '-area'
    rings = two[False]['geometry']['rings']
    assert len(rings) == 2
    for r in rings:
        assert r[0] == r[-1], 'closed'
        assert _area2x(r) <= 0, 'outer rings must be clockwise for the shared parse function'


def test_description_blob_becomes_fields_and_text_is_clean(tmp_path):
    ret, _ = _convert(tmp_path, RFS_LIKE)
    a = [f for f in ret['payload']['features'] if f['attributes']['guid'] == 'g1'][0]['attributes']
    assert a['ALERT LEVEL'] == 'Advice' and a['STATUS'] == 'Under control' and a['SIZE'] == '410 ha'
    assert '<' not in a['description'] and 'ALERT LEVEL: Advice | STATUS: Under control' in a['description']
    assert a['OBJECTID'] == 0


def test_multipolygon_hole_dropped_and_line_and_multipoint(tmp_path):
    hole_cw = list(reversed(_ring_ccw(0.002, 0.002, 0.004)))
    doc = {'type': 'FeatureCollection', 'features': [
        feat({'type': 'MultiPolygon', 'coordinates': [[_ring_ccw(0, 0), hole_cw], [_ring_ccw(1, 1)]]}, n='mp'),
        feat({'type': 'LineString', 'coordinates': [[0, 0], [1, 1], [2, 1]]}, n='ln'),
        feat({'type': 'MultiPoint', 'coordinates': [[5, 5], [6, 6]]}, n='mpt'),
        feat({'type': 'GeometryCollection', 'geometries': [
            {'type': 'Point', 'coordinates': [7, 7]}, {'type': 'LineString', 'coordinates': [[7, 7], [8, 8]]}]}, n='mix'),
    ]}
    ret, _ = _convert(tmp_path, doc)
    f = {}
    for x in ret['payload']['features']:
        f.setdefault(x['attributes']['n'], []).append(x)
    assert len(f['mp']) == 1 and len(f['mp'][0]['geometry']['rings']) == 2, 'two outer rings, hole left out'
    assert all(_area2x(r) <= 0 for r in f['mp'][0]['geometry']['rings'])
    assert f['ln'][0]['geometry']['paths'] == [[[0, 0], [1, 1], [2, 1]]] and '_uidSuffix' not in f['ln'][0]
    assert sorted(x['_uidSuffix'] for x in f['mpt']) == ['-pt0', '-pt1']
    assert {x.get('_uidSuffix') for x in f['mix']} == {None, '-line'}


def test_properties_flatten_and_feature_id(tmp_path):
    doc = {'type': 'FeatureCollection', 'features': [
        {'type': 'Feature', 'id': 'abc', 'geometry': {'type': 'Point', 'coordinates': [1, 2]},
         'properties': {'a': {'b': {'c': 1}}, 'arr': [1, 'x'], 'nil': None, 'ok': True, '__proto__': {'x': 1}}}]}
    ret, _ = _convert(tmp_path, doc)
    a = ret['payload']['features'][0]['attributes']
    assert a['a.b.c'] == 1 and a['arr'] == '1, x' and a['nil'] == '' and a['ok'] is True and a['id'] == 'abc'
    assert '__proto__' not in a and 'x' not in a


def test_bad_coordinates_skipped_not_crashing(tmp_path):
    doc = {'type': 'FeatureCollection', 'features': [
        feat({'type': 'Point', 'coordinates': [500000, 6000000]}, n='projected'),
        feat({'type': 'Point', 'coordinates': ['a', 'b']}, n='text'),
        feat(None, n='nogeom'),
        feat({'type': 'Point', 'coordinates': [10, 20]}, n='good'),
    ]}
    ret, warns = _convert(tmp_path, doc)
    assert [f['attributes']['n'] for f in ret['payload']['features']] == ['good']
    assert any('outside longitude/latitude' in w for w in warns)
    assert ret['_arcgisStatus'] == 200


@pytest.mark.parametrize('single', [
    {'type': 'Feature', 'geometry': {'type': 'Point', 'coordinates': [1, 2]}, 'properties': {'n': 1}},
    {'type': 'Point', 'coordinates': [1, 2]},
])
def test_single_feature_and_bare_geometry_accepted(tmp_path, single):
    ret, _ = _convert(tmp_path, single)
    assert len(ret['payload']['features']) == 1


def test_empty_collection_is_ok_but_empty(tmp_path):
    ret, _ = _convert(tmp_path, {'type': 'FeatureCollection', 'features': []})
    assert ret['payload'] == {'features': []} and ret['_arcgisStatus'] == 200


def test_hostile_property_text_does_not_stall_the_event_loop(tmp_path):
    """Property text is somebody else's data. CodeQL flagged an exponential-backtracking pattern in the
    text clean-up (js/redos); a long run of ' | ' or of '<a' must now finish in well under a second."""
    import time
    doc = {'type': 'FeatureCollection', 'features': [
        feat({'type': 'Point', 'coordinates': [1, 2]}, bars=' | ' * 200000 + 'x<br />', tags='<a' * 300000,
             br='<' + ' ' * 200000 + 'br', ok='A: 1 <br />B: 2'),
    ]}
    t0 = time.perf_counter()
    ret, _ = _convert(tmp_path, doc)
    took = time.perf_counter() - t0
    a = ret['payload']['features'][0]['attributes']
    assert took < 8, took
    assert a['ok'] == 'A: 1 | B: 2' and a['A'] == '1' and a['B'] == '2'
    assert a['bars'].strip(' |').startswith('x') or 'x' in a['bars']


# ── a bad answer must never read as "feed emptied" ─────────────────────────────────────────────────

@pytest.mark.parametrize('body', [
    '<html><body>Service unavailable</body></html>',
    '<?xml version="1.0"?><kml></kml>',
    '',
    '   ',
    '{"type": "FeatureCollection", "features": [',
    '[1, 2, 3]',
    '{"type": "Topology"}',
])
def test_not_geojson_gives_502_and_warning(tmp_path, body):
    ret, warns = _convert(tmp_path, body)
    assert ret['payload'] == {'features': []}
    assert ret['_arcgisStatus'] == 502 and ret['statusCode'] == 502
    assert warns and 'T:' in warns[0]


def test_http_error_keeps_status(tmp_path):
    ret, warns = _convert(tmp_path, '{"type":"FeatureCollection","features":[]}', status=404)
    assert ret['_arcgisStatus'] == 404 and ret['payload'] == {'features': []}
    assert any('HTTP 404' in w for w in warns)


def test_reconcile_skips_deletes_for_bad_answer():
    """The shared reconcile only deletes when the poll was a clean 200 with features in it."""
    src = TEMPLATES['arcgis.reconcile']['func']
    assert "var arcgisOk = !msg._arcgisStatus || msg._arcgisStatus === 200;" in src
    assert 'skipping deletes' in src


def test_build_url_only_for_geojson_configs(tmp_path):
    f = TEMPLATES['geojson.build_url']['func']
    ok = _run(tmp_path, f, {'payload': {'sourceType': 'geojson', 'configName': 'X',
                                         'source': {'geojsonUrl': ' https://e.example/a.geojson '}}})['ret']
    assert ok['url'] == 'https://e.example/a.geojson' and ok['method'] == 'GET'
    assert 'geo+json' in ok['headers']['Accept']
    assert _run(tmp_path, f, {'payload': {'sourceType': 'kml', 'source': {'networkLinkUrl': 'https://e/x'}}})['ret'] is None
    assert _run(tmp_path, f, {'payload': {'sourceType': 'geojson', 'configName': 'X', 'source': {}}})['ret'] is None


# ── shared Parse & build CoT: the one touched line ─────────────────────────────────────────────────

def _parse_cot(tmp_path, features, id_fields=('guid',)):
    cfg = {'configName': 'RFS', 'sourceType': 'geojson', 'source': {'geojsonUrl': 'x'},
           'mapping': {'idField': id_fields[0], 'idFields': list(id_fields)},
           'style': {'strokeColor': '#FF0000', 'fillColor': '#FF0000', 'fillAlpha': 33, 'strokeWeight': 3,
                     'labelFields': ['title'], 'labelField': 'title'},
           'uidPrefix': 'geojson-', 'ttlValue': 0, 'ttlUnit': 'hours', 'missionName': 'M', 'pollInterval': 5}
    msg = {'_config': cfg, 'statusCode': 200, 'payload': {'features': features}, 'takSettings': {'serverUrl': 'h'}}
    r = _run(tmp_path, TEMPLATES['arcgis.parse_cot']['func'], msg)
    return [f['uid'] for f in r['ret']['_features']]


def test_parse_cot_uids_unchanged_without_suffix(tmp_path):
    """ArcGIS and KML features never carry _uidSuffix, so their UIDs are exactly what they were."""
    feats = [
        {'attributes': {'guid': 'a1', 'title': 'x'}, 'geometry': {'x': 1, 'y': 2}},
        {'attributes': {'guid': 'a 2/3', 'title': 'y'}, 'geometry': {'rings': [[[0, 0], [0, 1], [1, 1], [1, 0], [0, 0]]]}},
        {'attributes': {'guid': 'a4', 'title': 'z'}, 'geometry': {'paths': [[[0, 0], [1, 1]], [[2, 2], [3, 3]]]}},
    ]
    assert _parse_cot(tmp_path, feats) == ['geojson-a1', 'geojson-a_2_3', 'geojson-a4-p0', 'geojson-a4-p1']


def test_parse_cot_suffix_keeps_point_and_area_apart(tmp_path):
    feats = [
        {'attributes': {'guid': 'g', 'title': 't'}, 'geometry': {'x': 1, 'y': 2}},
        {'attributes': {'guid': 'g', 'title': 't'}, '_uidSuffix': '-area',
         'geometry': {'rings': [[[0, 0], [0, 1], [1, 1], [1, 0], [0, 0]], [[5, 5], [5, 6], [6, 6], [6, 5], [5, 5]]]}},
    ]
    uids = _parse_cot(tmp_path, feats)
    assert uids == ['geojson-g', 'geojson-g-area-r0', 'geojson-g-area-r1']
    assert len(set(uids)) == len(uids)


def test_rfs_like_through_converter_then_parse_has_no_duplicate_uids(tmp_path):
    ret, _ = _convert(tmp_path, RFS_LIKE)
    uids = _parse_cot(tmp_path, ret['payload']['features'])
    assert len(uids) == 4 and len(set(uids)) == 4, uids


# ── configurator Fetch route and the save path (built in a scratch copy: build-flows.js writes files) ──

@pytest.fixture(scope='module')
def built(tmp_path_factory):
    d = tmp_path_factory.mktemp('nr_build')
    shutil.copy(NR / 'build-flows.js', d / 'build-flows.js')
    shutil.copy(NR / 'configurator.html', d / 'configurator.html')
    r = subprocess.run(['node', str(d / 'build-flows.js')], cwd=d, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    flows = json.loads((d / 'flows.json').read_text())
    return {'dir': d, 'flows': {n['id']: n for n in flows},
            'templates': json.loads((d / 'template-functions.json').read_text()),
            'html': (d / 'configurator.html').read_text(encoding='utf-8')}


def test_generated_files_in_repo_match_the_build(built):
    for k in ('geojson.build_url', 'geojson.to_features', 'arcgis.parse_cot'):
        assert TEMPLATES[k] == built['templates'][k], k + ' differs: run `node nodered/build-flows.js`'

    def block(html):
        m = re.search(r'__GEOJSON_ENGINE_TAB_TEMPLATE_START__ \*/\nvar GEOJSON_ENGINE_TAB_TEMPLATE = '
                      r'decodeURIComponent\(escape\(atob\("([A-Za-z0-9+/=]+)"\)\)\);\n/\* __GEOJSON_ENGINE_TAB_TEMPLATE_END__', html)
        assert m, 'GeoJSON engine template missing from configurator.html'
        return base64.b64decode(m.group(1))
    assert block((NR / 'configurator.html').read_text(encoding='utf-8')) == block(built['html'])


def test_geojson_engine_template_wiring(built):
    html = (NR / 'configurator.html').read_text(encoding='utf-8')
    m = re.search(r'var GEOJSON_ENGINE_TAB_TEMPLATE = decodeURIComponent\(escape\(atob\("([A-Za-z0-9+/=]+)"\)\)\);', html)
    nodes = json.loads(base64.b64decode(m.group(1)).decode('utf-8'))
    names = {n['id']: n for n in nodes}
    assert names['__FEED_ID___build_gj']['wires'] == [['__FEED_ID___http_gj']]
    assert names['__FEED_ID___http_gj']['wires'] == [['__FEED_ID___parse_gj']]
    assert names['__FEED_ID___parse_gj']['wires'] == [['__FEED_ID___parse']], 'ends in the shared Parse & build CoT'
    assert names['__FEED_ID___load']['wires'] == [['__FEED_ID___build_gj']]
    assert not any(n['id'].endswith('_build_q') or n['id'].endswith('_http_ag') for n in nodes), 'ArcGIS query chain removed'
    assert 'Polling GeoJSON' in names['__FEED_ID___load']['func']
    assert "cfg.sourceType !== 'geojson'" in names['__FEED_ID___load']['func']
    keys = {n['_templateKey'] for n in nodes if n.get('_templateKey')}
    assert {'geojson.build_url', 'geojson.to_features', 'arcgis.parse_cot', 'arcgis.reconcile'} <= keys


def test_deploy_sh_syncs_every_geojson_function_name():
    sh = (NR / 'deploy.sh').read_text()
    for name, key in (('Build GeoJSON URL', 'geojson.build_url'), ('GeoJSON to Feature JSON', 'geojson.to_features')):
        assert "'%s': { geojson: '%s' }" % (name, key) in sh
        assert key in TEMPLATES
    for m in re.finditer(r"geojson: '([a-z_.]+)'", sh):
        assert m.group(1) in TEMPLATES or m.group(1) == 'kml.fn_elevate', m.group(1)
    assert "tabTypes[n.z] = 'geojson'" in sh


def test_fetch_route_nodes_wired(built):
    f = built['flows']
    assert f['hi_geojson_fetch']['url'] == '/arcgis-tak/geojson/fetch' and f['hi_geojson_fetch']['method'] == 'post'
    assert f['hi_geojson_fetch']['wires'] == [['fn_geojson_prep']]
    assert f['fn_geojson_prep']['wires'] == [['hr_geojson_main'], ['ho_geojson_fetch']]
    assert f['hr_geojson_main']['ret'] == 'txt' and f['hr_geojson_main']['wires'] == [['fn_geojson_parse']]
    assert f['fn_geojson_parse']['wires'] == [['ho_geojson_fetch']]


@pytest.mark.parametrize('url,ok', [
    ('https://e.example/a.geojson', True), ('http://e.example/a', True),
    ('file:///etc/passwd', False), ('ftp://e/x', False), ('javascript:alert(1)', False), ('', False), ('https://a b', False),
])
def test_fetch_prep_accepts_only_http_links(tmp_path, built, url, ok):
    r = _run(tmp_path, built['flows']['fn_geojson_prep']['func'], {'payload': {'url': url}})['ret']
    if ok:
        assert r[0]['url'] == url and r[1] is None
    else:
        assert r[0] is None and 'error' in r[1]['payload']


def test_fetch_parse_lists_fields_and_counts(tmp_path, built):
    msg = {'statusCode': 200, 'payload': json.dumps(RFS_LIKE)}
    p = _run(tmp_path, built['flows']['fn_geojson_parse']['func'], msg)['ret']['payload']
    assert p['ok'] and p['featureCount'] == 2 and p['points'] == 2 and p['areas'] == 1 and p['lines'] == 0
    assert {'title', 'guid', 'ALERT LEVEL', 'STATUS', 'OBJECTID'} <= set(p['keys'])
    assert len(p['samples']) == 2


@pytest.mark.parametrize('msg,needle', [
    ({'statusCode': 404, 'payload': 'nope'}, 'HTTP 404'),
    ({'statusCode': 200, 'payload': '<html>login</html>'}, 'Not GeoJSON'),
    ({'statusCode': 200, 'payload': json.dumps({'type': 'FeatureCollection', 'features': [feat(None)]})}, 'No features with usable geometry'),
])
def test_fetch_parse_errors_are_plain(tmp_path, built, msg, needle):
    p = _run(tmp_path, built['flows']['fn_geojson_parse']['func'], msg)['ret']['payload']
    assert needle in p['error'] and 'ok' not in p


def test_fn_save_keeps_geojson_apart_from_kml_and_arcgis(tmp_path, built):
    """The save path is sacred: a GeoJSON save must not replace a KML or ArcGIS entry, and must be
    replaced only by a GeoJSON save of the same name."""
    save = built['flows']['fn_save']['func']
    existing = [
        {'sourceType': 'kml', 'configName': 'Same', 'source': {'networkLinkUrl': 'https://k'}},
        {'sourceType': 'arcgis', 'configName': 'AG', 'source': {'serviceUrl': 'https://a/FeatureServer', 'layerId': 0}},
        {'sourceType': 'faa_tfr', 'configName': 'TFR'},
    ]
    gj = {'sourceType': 'geojson', 'configName': 'Same', 'source': {'geojsonUrl': 'https://g/1'}}
    r = _run(tmp_path, save, {'payload': gj}, {'arcgis_configs': json.loads(json.dumps(existing))})
    cfgs = r['global']['arcgis_configs']
    assert [c['sourceType'] for c in cfgs] == ['kml', 'arcgis', 'faa_tfr', 'geojson'], 'old configs untouched, new one appended'
    assert cfgs[:3] == existing
    gj2 = dict(gj, source={'geojsonUrl': 'https://g/2'})
    r2 = _run(tmp_path, save, {'payload': gj2}, {'arcgis_configs': cfgs})
    c2 = r2['global']['arcgis_configs']
    assert len(c2) == 4 and c2[3]['source']['geojsonUrl'] == 'https://g/2' and c2[:3] == existing
    assert r2['ret']['payload']['configCount'] == 4
    # the backup the save writes carries the GeoJSON config too
    assert r2['global']['ctx_backups'][0]['arcgis_configs'][3]['sourceType'] == 'geojson'


# ── page JavaScript ────────────────────────────────────────────────────────────────────────────────

def _page_harness():
    spec = importlib.util.spec_from_file_location('cfg_escape_harness', REPO / 'tests' / 'test_nodered_configurator_escape_ops897.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _page(steps):
    mod = _page_harness()
    program = (mod.BROWSER + '__fetch = {};\n' + mod._page_script() +
               '\n;(async function(){\n'
               '  await new Promise(function(r){ __realSetTimeout(r, 150); });\n'
               '  var __posts = []; var __tpl = [];\n'
               '  window.scrollTo = function(){};\n'
               '  var __f0 = fetch; fetch = function(u, o){ if (o && o.body) __posts.push([String(u), o.body]); return __f0(u, o); };\n'
               '  ensureEngineTab = function(n, t){ __tpl.push([n, t === GEOJSON_ENGINE_TAB_TEMPLATE ? "geojson" : (t === KML_ENGINE_TAB_TEMPLATE ? "kml" : "other")]); };\n'
               + steps +
               '\n  await new Promise(function(r){ __realSetTimeout(r, 100); });\n'
               '})().catch(function(e){ console.log("__ERR__" + (e && e.stack || e)); process.exit(3); });\n')
    r = subprocess.run(['node', '-'], input=program, capture_output=True, text=True, timeout=120)
    lines = [ln for ln in r.stdout.splitlines() if ln.startswith('__OUT__')]
    assert lines, (r.stdout[-1500:], r.stderr[-1500:])
    return json.loads(lines[-1][len('__OUT__'):])


def test_page_saves_a_geojson_config_and_picks_the_geojson_template():
    steps = r'''
      pickSourceType('geojson');
      var panel = document.getElementById('kmlSteps').style.display;
      var title = document.getElementById('kmlStep1Title').textContent;
      var prefix = document.getElementById('kmlUidPrefix').value;
      document.getElementById('kmlNetworkLinkUrl').value = 'https://www.rfs.nsw.gov.au/feeds/majorIncidents.json';
      document.getElementById('kmlConfigName').value = 'RFS NSW';
      document.getElementById('kmlMissionName').value = 'RFS Mission';
      document.getElementById('kmlDataSyncEnabled').checked = true;
      await generateKmlConfig();
      var save = __posts.filter(function(p){ return p[0] === '/arcgis-tak/config/save'; })[0];
      __out({ panel: panel, title: title, prefix: prefix, saved: save ? JSON.parse(save[1]) : null, tpl: __tpl });
    '''
    out = _page(steps)
    assert out['panel'] == 'block' and 'GeoJSON' in out['title'] and out['prefix'] == 'geojson-'
    c = out['saved']
    assert c['sourceType'] == 'geojson' and c['source']['geojsonUrl'].endswith('majorIncidents.json')
    assert 'networkLinkUrl' not in c['source']
    assert c['mapping']['idFields'] == ['OBJECTID'] and c['uidPrefix'] == 'geojson-' and c['missionName'] == 'RFS Mission'
    assert out['tpl'] == [['RFS NSW', 'geojson']]


def test_page_kml_save_is_unchanged():
    steps = r'''
      pickSourceType('kml');
      var prefix = document.getElementById('kmlUidPrefix').value;
      document.getElementById('kmlNetworkLinkUrl').value = 'https://e.example/o.kml';
      document.getElementById('kmlConfigName').value = 'K1';
      document.getElementById('kmlMissionName').value = 'KM';
      document.getElementById('kmlDataSyncEnabled').checked = true;
      await generateKmlConfig();
      var save = __posts.filter(function(p){ return p[0] === '/arcgis-tak/config/save'; })[0];
      __out({ prefix: prefix, saved: save ? JSON.parse(save[1]) : null, tpl: __tpl });
    '''
    out = _page(steps)
    c = out['saved']
    assert c['sourceType'] == 'kml' and c['source']['networkLinkUrl'] == 'https://e.example/o.kml'
    assert 'geojsonUrl' not in c['source'] and c['mapping']['idFields'] == ['name'] and c['uidPrefix'] == 'kml-'
    assert out['prefix'] == 'kml-' and out['tpl'] == [['K1', 'kml']]


def test_page_refuses_a_geojson_link_that_is_not_http():
    steps = r'''
      pickSourceType('geojson');
      document.getElementById('kmlNetworkLinkUrl').value = 'file:///etc/passwd';
      document.getElementById('kmlMissionName').value = 'M';
      await generateKmlConfig();
      __out({ posts: __posts.map(function(p){ return p[0]; }), msg: document.getElementById('kmlSaveStatus').textContent });
    '''
    out = _page(steps)
    assert out['posts'] == [] and 'http' in out['msg']


def test_page_lists_and_reopens_a_saved_geojson_config():
    steps = r'''
      __fetch['/arcgis-tak/geojson/fetch'] = { ok: true, keys: ['guid', 'title'], samples: [{ guid: 'g', title: 't' }], featureCount: 1, points: 1, areas: 0, lines: 0 };
      __fetch['/arcgis-tak/config/load'] = { configs: [] };
      var c = { sourceType: 'geojson', configName: 'RFS NSW', missionName: 'RFS Mission', uidPrefix: 'geojson-', pollInterval: 7,
                source: { geojsonUrl: 'https://e.example/x.geojson' },
                mapping: { idField: 'guid', idFields: ['guid'] }, style: { strokeColor: '#00FF00', fillColor: '#00FF00', fillAlpha: 20 },
                dataSyncEnabled: true };
      _savedConfigs = [c];
      await selectConfig(0);
      __out({ type: _sourceType, url: document.getElementById('kmlNetworkLinkUrl').value, poll: document.getElementById('kmlPollInterval').value,
              prefix: document.getElementById('kmlUidPrefix').value, panel: document.getElementById('kmlSteps').style.display,
              idFields: state.idFields.slice() });
    '''
    out = _page(steps)
    assert out['type'] == 'geojson' and out['url'] == 'https://e.example/x.geojson'
    assert str(out['poll']) == '7' and out['prefix'] == 'geojson-' and out['panel'] == 'block' and out['idFields'] == ['guid']


def test_page_shows_hostile_geojson_field_names_and_values_as_text():
    """A GeoJSON file is somebody else's data: its property names and values must reach the page as text."""
    steps = r'''
      var bad = '<img src=x onerror=pwn()>';
      var bad2 = "x');pwn();//";
      __fetch['/arcgis-tak/geojson/fetch'] = { ok: true, keys: [bad, bad2, 'guid'],
        samples: [{}], featureCount: 1, points: 1, areas: 0, lines: 0 };
      __fetch['/arcgis-tak/geojson/fetch'].samples[0][bad] = bad;
      __fetch['/arcgis-tak/geojson/fetch'].samples[0][bad2] = '"><script>pwn()</script>';
      __fetch['/arcgis-tak/geojson/fetch'].samples[0].guid = 'g1';
      pickSourceType('geojson');
      document.getElementById('kmlNetworkLinkUrl').value = 'https://e.example/x.geojson';
      await fetchKmlFields();
      __out({ pwned: __pwned });
    '''
    out = _page(steps)
    assert out['pwned'] == 0
    blob = ' '.join(out['html'].values()) + ' '.join(out['made'])
    assert 'kml_idFieldsAvailable' in out['html'] and 'kmlSampleData' in out['html']
    assert '<img' not in blob and '<script' not in blob, blob[:400]
    assert '&lt;img' in blob
    assert "onclick=\"addIdField(&quot;" in out['html']['kml_idFieldsAvailable'] or 'addIdField(&quot;' in out['html']['kml_idFieldsAvailable']

