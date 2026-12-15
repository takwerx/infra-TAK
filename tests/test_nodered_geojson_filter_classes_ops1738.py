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
"""GeoJSON feeds get a source filter and a class mapping (ops #1738, infra-TAK #917).

A reporter builds fire feeds in Node-RED and shows map icons by fire type and status there. The
GeoJSON link form put one icon on every point. It now has the same two optional steps the ArcGIS
form has: a source filter (keep only some values of a field) and a class mapping (an icon and color
per value of a field).

What this file proves without a box:

* the REAL function bodies from template-functions.json: the filter keeps exactly the chosen values,
  a feed saved before this (no filter, or filter {null,null}) gives exactly the items it gave before,
  hostile values (`__proto__`, `constructor`) cannot break it;
* the Fetch route lists each field's distinct values with counts and the kinds of shape that hold
  them, capped, and without polluting Object.prototype;
* the shared Parse & build CoT function turns a class mapping into a different icon per value for
  GeoJSON items, and unmapped values keep the one-icon look they had;
* the page: the two steps move into the GeoJSON panel and back out, Fetch fills them, the saved
  config carries `filter`, `classField` and `classes`, re-opening restores them, and ArcGIS and KML
  saves are unchanged.

Box proof (Update Now from 10.4.12 with a saved feed, mission contents, CloudTAK) is in the ops #1738 thread.
"""

import importlib.util
import json
import pathlib
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
NR = REPO / 'nodered'
TEMPLATES = json.loads((NR / 'template-functions.json').read_text())

pytestmark = pytest.mark.skipif(shutil.which('node') is None, reason='node not installed')


def _load(name):
    spec = importlib.util.spec_from_file_location(name, REPO / 'tests' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


GJ = _load('test_nodered_geojson_feeds_ops1366')   # its harness: _run, _page, feat, RFS_LIKE ...
_run, _page, feat = GJ._run, GJ._page, GJ.feat


def _pt(x, y):
    return {'type': 'Point', 'coordinates': [x, y]}


# Three fires: two bush fires (one is a point with a burn area), one grass fire; status differs.
FIRES = {
    'type': 'FeatureCollection',
    'features': [
        feat(_pt(150.0, -35.0), guid='a', title='A', type='Bush Fire', status='Going'),
        feat({'type': 'GeometryCollection', 'geometries': [
            _pt(151.0, -33.0), {'type': 'Polygon', 'coordinates': [GJ._ring_ccw(151.0, -33.0)]}]},
            guid='b', title='B', type='Bush Fire', status='Out'),
        feat(_pt(152.0, -34.0), guid='c', title='C', type='Grass Fire', status='Going'),
        feat(_pt(153.0, -34.0), guid='d', title='D', type='Hazard Reduction'),   # no status at all
    ],
}


def _to_features(tmp_path, payload, cfg):
    cfg = dict({'configName': 'T', 'sourceType': 'geojson'}, **cfg)
    msg = {'_config': cfg, 'statusCode': 200, 'payload': json.dumps(payload)}
    r = _run(tmp_path, TEMPLATES['geojson.to_features']['func'], msg)
    return r['ret'], r['warns']


def _guids(ret):
    return sorted(f['attributes']['guid'] for f in ret['payload']['features'])


# ── the filter (engine) ────────────────────────────────────────────────────────────────────────────

def test_filter_keeps_only_the_chosen_values_and_both_parts_of_a_feature(tmp_path):
    ret, warns = _to_features(tmp_path, FIRES, {'filter': {'field': 'type', 'values': ['Bush Fire']}})
    # fire b is a point AND an area: both pieces stay, both share its properties
    assert _guids(ret) == ['a', 'b', 'b']
    assert ret['_arcgisStatus'] == 200
    assert any('source filter kept 3 of 5' in w for w in warns), warns


def test_filter_with_two_values_and_a_value_with_spaces(tmp_path):
    ret, _ = _to_features(tmp_path, FIRES, {'filter': {'field': 'type', 'values': [' Grass Fire ', 'Hazard Reduction']}})
    assert _guids(ret) == ['c', 'd']


def test_filter_drops_a_feature_that_has_no_such_field(tmp_path):
    ret, _ = _to_features(tmp_path, FIRES, {'filter': {'field': 'status', 'values': ['Going']}})
    assert _guids(ret) == ['a', 'c']          # d has no status, b is 'Out'


def test_filter_is_exact_not_fuzzy(tmp_path):
    ret, _ = _to_features(tmp_path, FIRES, {'filter': {'field': 'type', 'values': ['bush fire', 'Bush']}})
    assert _guids(ret) == []


@pytest.mark.parametrize('flt', [None, {}, {'field': None, 'values': None}, {'field': 'type', 'values': None},
                                 {'field': 'type', 'values': []}, {'field': None, 'values': ['Bush Fire']}])
def test_a_feed_with_no_filter_gives_exactly_what_it_gave_before(tmp_path, flt):
    """Feeds saved by 10.4.12 have filter {field: null, values: null}. They must not change."""
    base, _ = _to_features(tmp_path, FIRES, {})
    cfg = {} if flt is None else {'filter': flt}
    ret, warns = _to_features(tmp_path, FIRES, cfg)
    assert ret['payload'] == base['payload'] and len(ret['payload']['features']) == 5
    assert not any('source filter' in w for w in warns)


def test_filter_to_nothing_returns_an_empty_list_with_a_good_status(tmp_path):
    ret, warns = _to_features(tmp_path, FIRES, {'filter': {'field': 'type', 'values': ['Flood']}})
    assert ret['payload'] == {'features': []} and ret['_arcgisStatus'] == 200
    assert any('kept 0 of 5' in w for w in warns)


def test_hostile_filter_values_and_properties_do_not_break_the_filter(tmp_path):
    payload = {'type': 'FeatureCollection', 'features': [
        feat(_pt(1, 2), guid='h1', type='constructor'),
        feat(_pt(1, 3), guid='h2', type='__proto__'),
        feat(_pt(1, 4), guid='h3', type='toString'),
        feat(_pt(1, 5), guid='h4', type='Bush Fire'),
    ]}
    ret, _ = _to_features(tmp_path, payload, {'filter': {'field': 'type', 'values': ['Bush Fire']}})
    assert _guids(ret) == ['h4']
    ret, _ = _to_features(tmp_path, payload, {'filter': {'field': 'type', 'values': ['__proto__', 'constructor']}})
    assert _guids(ret) == ['h1', 'h2']


# ── distinct values for the form (Fetch route) ─────────────────────────────────────────────────────

@pytest.fixture(scope='module')
def built(tmp_path_factory):
    return _build(tmp_path_factory)


def _build(tmp_path_factory):
    d = tmp_path_factory.mktemp('nr_build_1738')
    shutil.copy(NR / 'build-flows.js', d / 'build-flows.js')
    shutil.copy(NR / 'configurator.html', d / 'configurator.html')
    r = subprocess.run(['node', str(d / 'build-flows.js')], cwd=d, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    flows = json.loads((d / 'flows.json').read_text())
    return {'flows': {n['id']: n for n in flows}, 'templates': json.loads((d / 'template-functions.json').read_text())}


def _fetch_route(tmp_path, built, payload):
    msg = {'statusCode': 200, 'payload': json.dumps(payload)}
    return _run(tmp_path, built['flows']['fn_geojson_parse']['func'], msg)['ret']['payload']


def test_fetch_lists_distinct_values_with_counts_and_shape_kinds(tmp_path, built):
    p = _fetch_route(tmp_path, built, FIRES)
    d = {k: {v[0]: v[1:] for v in rows} for k, rows in p['distinct'].items()}
    assert d['type']['Bush Fire'] == [3, 'PA']          # two fires = three map items: fire b is a point plus an area
    assert d['type']['Grass Fire'] == [1, 'P'] and d['type']['Hazard Reduction'] == [1, 'P']
    assert d['status'] == {'Going': [2, 'P'], 'Out': [2, 'PA']}
    assert p['distinctTruncated'] == []


def test_fetch_caps_values_per_field_and_skips_long_text(tmp_path, built):
    feats = [feat(_pt(1, 2), guid='g%d' % i, note='x' * 300, big='v%d' % i) for i in range(250)]
    p = _fetch_route(tmp_path, built, {'type': 'FeatureCollection', 'features': feats})
    assert len(p['distinct']['big']) == 200 and 'big' in p['distinctTruncated']
    assert 'note' not in p['distinct']                   # 300-character values are text, not classes


def test_fetch_distinct_cannot_pollute_object_prototype(tmp_path, built):
    payload = {'type': 'FeatureCollection', 'features': [
        feat(_pt(1, 2), guid='p', type='__proto__', constructor='x'),
        feat(_pt(1, 3), guid='q', type='constructor'),
    ]}
    p = _fetch_route(tmp_path, built, payload)
    assert p['ok'] and {v[0] for v in p['distinct']['type']} == {'__proto__', 'constructor'}
    # check Object.prototype directly after the function ran
    assert 'function gjDistinct' in built['flows']['fn_geojson_parse']['func']
    prog = ("var out = new Function('msg','node','flow','global',"
            + json.dumps(built['flows']['fn_geojson_parse']['func'])
            + ")({statusCode:200,payload:" + json.dumps(json.dumps(payload)) + "},{warn:function(){}},{},{});"
            "console.log(JSON.stringify([({}).n, ({}).k, Object.prototype.hasOwnProperty('n')]));")
    r = subprocess.run(['node', '-e', prog], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == [None, None, False]


# ── class mapping (shared Parse & build CoT, unchanged) ────────────────────────────────────────────

def _cot_for(tmp_path, payload, classes, class_field='type'):
    ret, _ = _to_features(tmp_path, payload, {})
    cfg = {'configName': 'RFS', 'sourceType': 'geojson', 'source': {'geojsonUrl': 'x'},
           'mapping': {'idField': 'guid', 'idFields': ['guid']},
           'style': {'strokeColor': '#FF0000', 'fillColor': '#FF0000', 'fillAlpha': 33, 'strokeWeight': 3,
                     'labelFields': ['title'], 'labelField': 'title'},
           'classField': class_field, 'classes': classes,
           'uidPrefix': 'geojson-', 'ttlValue': 0, 'ttlUnit': 'hours', 'missionName': 'M', 'pollInterval': 5}
    msg = {'_config': cfg, 'statusCode': 200, 'payload': ret['payload'], 'takSettings': {'serverUrl': 'h'}}
    r = _run(tmp_path, TEMPLATES['arcgis.parse_cot']['func'], msg)
    return {f['uid']: f for f in r['ret']['_features']}, r['ret']


def _dump(o):
    return json.dumps(o)


def test_class_mapping_gives_each_fire_type_its_own_icon(tmp_path):
    classes = {
        'Bush Fire': {'enabled': True, 'cotType': 'a-u-G', 'iconsetpath': 'SET/Fire/bush.png', 'geometryType': 'Mixed'},
        'Grass Fire': {'enabled': True, 'cotType': 'a-u-G', 'iconsetpath': 'SET/Fire/grass.png', 'geometryType': 'Point'},
        '_default': {'enabled': True, 'cotType': '', 'iconsetpath': '', 'geometryType': 'Mixed'},
    }
    feats, ret = _cot_for(tmp_path, FIRES, classes)
    blob = _dump(ret)
    assert 'SET/Fire/bush.png' in blob and 'SET/Fire/grass.png' in blob
    uid = {u: _dump(f) for u, f in feats.items()}
    assert 'bush.png' in uid['geojson-a'] and 'grass.png' not in uid['geojson-a']
    assert 'grass.png' in uid['geojson-c'] and 'bush.png' not in uid['geojson-c']
    # the unmapped type keeps the plain look: no icon at all
    assert 'iconsetpath' not in uid['geojson-d']


def test_class_mapping_can_hide_a_type(tmp_path):
    classes = {'Grass Fire': {'enabled': False}, '_default': {'enabled': True, 'cotType': '', 'iconsetpath': ''}}
    feats, _ = _cot_for(tmp_path, FIRES, classes)
    assert 'geojson-c' not in feats and 'geojson-a' in feats


def test_a_mixed_class_without_a_cot_type_keeps_areas_as_areas(tmp_path):
    """The form leaves cotType empty for a class that holds points and areas; one CoT type would hit both."""
    classes = {'Bush Fire': {'enabled': True, 'cotType': '', 'iconsetpath': 'SET/Fire/bush.png', 'geometryType': 'Mixed'},
               '_default': {'enabled': True, 'cotType': '', 'iconsetpath': ''}}
    feats, _ = _cot_for(tmp_path, FIRES, classes)
    point = _dump(feats['geojson-b'])
    area = [f for u, f in feats.items() if u.startswith('geojson-b-area')]
    assert 'a-u-G' in point and 'bush.png' in point
    assert area and all('u-d-f' in _dump(a) and 'a-u-G' not in _dump(a) for a in area)


# ── page JavaScript ────────────────────────────────────────────────────────────────────────────────

FETCH_ANSWER = {
    'ok': True, 'keys': ['OBJECTID', 'guid', 'status', 'title', 'type'],
    'samples': [{'guid': 'a', 'title': 'A', 'type': 'Bush Fire', 'status': 'Going'}],
    'featureCount': 4, 'points': 4, 'areas': 1, 'lines': 0,
    'distinct': {
        'type': [['Bush Fire', 2, 'PA'], ['Grass Fire', 1, 'P'], ['Hazard Reduction', 1, 'P']],
        'status': [['Going', 2, 'P'], ['Out', 1, 'PA']],
    },
    'distinctTruncated': [],
}


def test_page_steps_move_into_the_geojson_panel_and_back():
    steps = r'''
      var moved = [];
      var kmlStep3 = document.getElementById('kmlStep3');
      var kids = [];
      kmlStep3.parentNode = { insertBefore: function(n){ kids.push(n.id); } };
      var step4 = document.getElementById('step4');
      var back = [];
      step4.parentNode = { insertBefore: function(n){ back.push(n.id); } };
      pickSourceType('geojson');
      var gj = { kids: kids.slice(), n3b: document.getElementById('step3bNum').textContent,
                 n3c: document.getElementById('step3cNum').textContent, n3: document.getElementById('kmlStep3Num').textContent,
                 help: document.getElementById('gjFilterHelp').style.display };
      pickSourceType('arcgis');
      var ag = { back: back.slice(), n3b: document.getElementById('step3bNum').textContent,
                 n3c: document.getElementById('step3cNum').textContent, n3: document.getElementById('kmlStep3Num').textContent,
                 help: document.getElementById('gjFilterHelp').style.display };
      __out({ gj: gj, ag: ag });
    '''
    out = _page(steps)
    assert out['gj']['kids'] == ['step3b', 'step3c'] and out['gj']['help'] == ''
    assert (out['gj']['n3b'], out['gj']['n3c'], out['gj']['n3']) == ('3.', '4.', '5.')
    assert out['ag']['back'][-2:] == ['step3b', 'step3c'] and out['ag']['help'] == 'none'
    assert (out['ag']['n3b'], out['ag']['n3c'], out['ag']['n3']) == ('3b.', '3c.', '3.')


_PAGE_FLOW = r'''
  __fetch['/arcgis-tak/geojson/fetch'] = %s;
  pickSourceType('geojson');
  document.getElementById('kmlNetworkLinkUrl').value = 'https://e.example/fires.geojson';
  document.getElementById('kmlConfigName').value = 'Fires';
  document.getElementById('kmlMissionName').value = 'Fire Mission';
  document.getElementById('kmlDataSyncEnabled').checked = true;
  await fetchKmlFields();
''' % json.dumps(FETCH_ANSWER)


def _saved(out):
    save = [p for p in out['posts'] if p[0] == '/arcgis-tak/config/save'][0]
    return json.loads(save[1])


def test_page_fetch_fills_the_filter_and_class_lists_and_the_config_carries_them():
    steps = _PAGE_FLOW + r'''
      var enabled = ['step3b', 'step3c'].map(function(id){ return !!document.getElementById(id).classList; });
      document.getElementById('filterField').value = 'type';
      await fetchDistinct();
      var offered = state.distinctValues.slice();
      var counts = document.getElementById('distinctValues').innerHTML;
      filterToggle({ checked: true, closest: function(){ return { classList: { add: function(){}, remove: function(){} } }; } }, 0);
      document.getElementById('filterInput').value = 'Flood';
      addManualFilter();
      document.getElementById('classField').value = 'type';
      await fetchClassValues();
      var cls = JSON.parse(JSON.stringify(state.classMappings));
      pickIcon('SET/Fire/bush.png', 'a-u-G', 'Bush', '');   // no class chosen yet: ignored
      _iconPickerCallback = 'Bush Fire';
      pickIcon('SET/Fire/bush.png', 'a-f-G-U-C', 'Bush', 'QUJD');
      _iconPickerCallback = 'Grass Fire';
      pickIcon('SET/Fire/grass.png', 'a-f-G-U-C', 'Grass', 'QUJD');
      await generateKmlConfig();
      __out({ offered: offered, counts: counts, cls: cls, posts: __posts, mapped: JSON.parse(JSON.stringify(state.classMappings)) });
    '''
    out = _page(steps)
    assert out['offered'] == ['Bush Fire', 'Grass Fire', 'Hazard Reduction']
    assert 'Bush Fire (2)' in out['counts']
    # a class that holds points and areas starts with an automatic CoT type; point-only classes too
    assert out['cls']['Bush Fire']['geometryType'] == 'Mixed' and out['cls']['Grass Fire']['geometryType'] == 'Point'
    assert out['cls']['_default']['cotType'] == '' and out['cls']['_default']['geometryType'] == 'Mixed'
    c = _saved(out)
    assert c['sourceType'] == 'geojson'
    assert c['filter'] == {'field': 'type', 'values': ['Bush Fire', 'Flood']}
    assert c['classField'] == 'type'
    assert c['classes']['Bush Fire']['iconsetpath'] == 'SET/Fire/bush.png'
    assert c['classes']['Bush Fire']['cotType'] == '', 'a mixed class must not get a point CoT type from its icon'
    assert c['classes']['Grass Fire']['cotType'] == 'a-f-G-U-C', 'a point-only class takes the icon CoT type like ArcGIS'
    assert 'color' not in c['classes']['Bush Fire'], 'unset colors inherit the step 2 style'


def test_page_no_filter_no_classes_saves_exactly_what_10_4_12_saved():
    steps = _PAGE_FLOW + r'''
      await generateKmlConfig();
      __out({ posts: __posts });
    '''
    c = _saved(_page(steps))
    assert c['filter'] == {'field': None, 'values': None}
    assert c['classField'] is None and c['classes'] is None


def test_page_everything_ticked_is_no_filter():
    steps = _PAGE_FLOW + r'''
      document.getElementById('filterField').value = 'status';
      await fetchDistinct();
      filterSelectAll();
      await generateKmlConfig();
      __out({ posts: __posts });
    '''
    c = _saved(_page(steps))
    assert c['filter'] == {'field': 'status', 'values': None}


def test_page_reopening_a_saved_feed_restores_filter_and_classes():
    steps = r'''
      __fetch['/arcgis-tak/geojson/fetch'] = %s;
      __fetch['/arcgis-tak/config/load'] = { configs: [] };
      var c = { sourceType: 'geojson', configName: 'Fires', missionName: 'FM', uidPrefix: 'geojson-', pollInterval: 5,
                source: { geojsonUrl: 'https://e.example/fires.geojson' },
                mapping: { idField: 'guid', idFields: ['guid'] }, style: { strokeColor: '#FF0000', fillColor: '#FF0000' },
                filter: { field: 'type', values: ['Bush Fire', 'Flood'] },
                classField: 'status', classes: { Going: { enabled: true, cotType: '', iconsetpath: 'S/g.png', geometryType: 'Point' },
                                                  Gone: { enabled: true, cotType: '', iconsetpath: '', geometryType: 'Mixed' } },
                dataSyncEnabled: true };
      _savedConfigs = [c];
      await selectConfig(0);
      __out({ ff: state.filterField, sel: state.selectedValues, manual: state.manualSources, cf: state.classField,
              cv: state.classValues, cm: Object.keys(state.classMappings).sort(),
              going: state.classMappings.Going.iconsetpath, out: state.classMappings.Out });
    ''' % json.dumps(FETCH_ANSWER)
    out = _page(steps)
    assert out['ff'] == 'type' and out['sel'] == ['Bush Fire'] and out['manual'] == ['Flood']
    assert out['cf'] == 'status'
    # the file's current values plus the saved ones (Gone is not in the file now, Out is new)
    assert out['cv'] == ['Going', 'Gone', 'Out']
    assert out['going'] == 'S/g.png' and out['out']['enabled'] is True
    assert out['cm'] == ['Going', 'Gone', 'Out', '_default']


def test_page_hostile_values_never_become_markup_or_break_the_lists():
    answer = dict(FETCH_ANSWER)
    answer['distinct'] = {'type': [['<img src=x onerror=pwn()>', 1, 'P'], ['__proto__', 1, 'P'], ["x');pwn();//", 1, 'P']]}
    steps = r'''
      __fetch['/arcgis-tak/geojson/fetch'] = %s;
      pickSourceType('geojson');
      document.getElementById('kmlNetworkLinkUrl').value = 'https://e.example/x.geojson';
      await fetchKmlFields();
      document.getElementById('filterField').value = 'type';
      await fetchDistinct();
      document.getElementById('classField').value = 'type';
      await fetchClassValues();
      toggleClassPanel(state.classValues[0]);
      __out({ vals: state.distinctValues, classes: Object.keys(state.classMappings).sort() });
    ''' % json.dumps(answer)
    out = _page(steps)
    assert out['pwned'] == 0
    blob = ' '.join(out['html'].values())
    assert '<img' not in blob and '&lt;img' in blob
    assert '__proto__' not in out['vals'] and '__proto__' not in out['classes']


def test_page_arcgis_and_kml_saves_are_unchanged_by_the_new_steps():
    steps = r'''
      pickSourceType('kml');
      document.getElementById('kmlNetworkLinkUrl').value = 'https://e.example/o.kml';
      document.getElementById('kmlConfigName').value = 'K1';
      document.getElementById('kmlMissionName').value = 'KM';
      document.getElementById('kmlDataSyncEnabled').checked = true;
      await generateKmlConfig();
      __out({ posts: __posts, moved: document.getElementById('step3bNum').textContent });
    '''
    out = _page(steps)
    c = _saved(out)
    assert c['sourceType'] == 'kml' and c['filter'] == {'field': None, 'values': None}
    assert c['classField'] is None and c['classes'] is None
    assert out['moved'] == '3b.', 'the ArcGIS numbering is untouched for KML'


def test_page_switching_the_class_field_drops_the_old_fields_icons():
    """Found on the aws-arm box (ops #1738, Dec 7): icons picked for status values were saved under classField type."""
    steps = _PAGE_FLOW + r'''
      document.getElementById('classField').value = 'status';
      await fetchClassValues();
      _iconPickerCallback = 'Going';
      pickIcon('SET/Fire/going.png', 'a-f-G-U-C', 'Going', 'QUJD');
      document.getElementById('classField').value = 'status';
      await fetchClassValues();                                  // same field again: the icon stays
      var same = JSON.parse(JSON.stringify(state.classMappings));
      document.getElementById('classField').value = 'type';
      await fetchClassValues();
      await generateKmlConfig();
      __out({ same: same, posts: __posts });
    '''
    out = _page(steps)
    assert out['same']['Going']['iconsetpath'] == 'SET/Fire/going.png'
    c = _saved(out)
    assert c['classField'] == 'type'
    assert sorted(c['classes']) == ['Bush Fire', 'Grass Fire', 'Hazard Reduction', '_default'], sorted(c['classes'])
