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
"""An ETL on hold stays uninstallable (operator, v10.4.0 T&E, 2026-11-15).

etl-arcgis: a security report sent to the COE on 2026-11-09 (ticket #979) held it. The COE fixed
the problem in v7.34.0, the diff was reviewed and the ETL ran on a box (ops #899, 2026-11-17),
so the hold is lifted and the catalog offers v7.35.1 or newer. It must never go back to a
version before 7.35.1. The tests ask for "at least the fixed release", not an exact pin, so a
later signed catalog bump does not break them.

etl-cotrip-signs and etl-cotrip-weather (ops #833, 2026-11-16): their Dockerfile security report
went to the COE the same day. The COE fixed it in etl-cotrip-signs v4.16.1 and etl-cotrip-weather
v3.15.1. Both diffs were reviewed and both ETLs ran on a box (ops #2203, 2026-12-14), so those
holds are lifted too. The tests ask for "at least the fixed release", not an exact pin."""

import importlib.util
import json
import pathlib
import shutil
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from modules import etlrunner as etl  # noqa: E402

HOLDS = json.loads((REPO / 'modules' / 'etlrunner' / 'holds.json').read_text())['holds']
HOLDS_FILE = REPO / 'modules' / 'etlrunner' / 'holds.json'
# Held for the COE security report of 2026-11-09 until the COE fixed them upstream (ops #2203).
# Each must stay out of holds.json and must never be offered at a version before the fix.
COTRIP_FIXED = {'etl-cotrip-signs': (4, 16, 1), 'etl-cotrip-weather': (3, 15, 1)}
COE_FIXED = list(COTRIP_FIXED)
STAND_IN_HOLD = 'On hold: a stand-in reason used only by these tests.'
# etl-arcgis was held too until the COE fixed it upstream (v7.34.0 and later; ops #899).
ARCGIS_FIXED_VERSION = (7, 35, 1)                                   # the release reviewed and run on a box (ops #899)


def _load(name):
    spec = importlib.util.spec_from_file_location(name, REPO / 'tools' / f'{name}.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _semver(v):
    return tuple(int(x) for x in v.split('.'))


def test_arcgis_is_not_held_and_the_catalog_offers_the_fixed_release():
    assert 'etl-arcgis' not in HOLDS
    e = next(x for x in etl.bundled_catalog()['entries'] if x['prefix'] == 'etl-arcgis')
    assert e['reviewed'] and 'note' not in e
    assert etl.installable(e) == (True, '')
    assert _semver(e['version']) >= ARCGIS_FIXED_VERSION
    # the sha belongs to the ref it names: the entry's own files are served from that sha
    assert e['ref'] == 'v' + e['version']
    assert len(e['sha']) == 40 and e['sha'] in e['logo'] and e['sha'] in e['readme']


def test_arcgis_pin_is_never_older_than_the_security_fix():
    e = next(x for x in etl.bundled_catalog()['entries'] if x['prefix'] == 'etl-arcgis')
    assert _semver(e['version']) >= (7, 34, 0)      # the COE security fix


def test_every_held_entry_in_the_bundle_is_unreviewed():
    for e in etl.bundled_catalog()['entries']:
        if e['prefix'] in HOLDS:
            assert e['reviewed'] is None


def _stand_in_holds(tmp_path, *prefixes):
    f = tmp_path / 'holds.json'
    f.write_text(json.dumps({'holds': {p: STAND_IN_HOLD for p in prefixes}}))
    return f


def test_sync_keeps_a_held_entry_unreviewed(tmp_path):
    sync = _load('etl_catalog_sync')
    ents = [{'prefix': 'etl-held-example', 'reviewed': '2026-11-09 /module-scan'},
            {'prefix': 'etl-geojson', 'reviewed': '2026-11-09 /module-scan'}]
    sync.apply_holds(ents, path=str(_stand_in_holds(tmp_path, 'etl-held-example')))
    assert ents[0]['reviewed'] is None and ents[0]['note'] == STAND_IN_HOLD
    assert ents[1]['reviewed'] == '2026-11-09 /module-scan' and 'note' not in ents[1]


def test_review_tool_does_not_mark_a_held_entry_reviewed_on_a_pass(tmp_path, monkeypatch):
    rev = _load('etl_catalog_review')
    cat = tmp_path / 'catalog.json'
    (tmp_path / 'holds.json').write_text(json.dumps({'holds': {'etl-arcgis': 'held'}}))
    cat.write_text(json.dumps({'schema': 1, 'serial': 1, 'entries': [
        {'prefix': 'etl-arcgis', 'sha': 'a' * 40, 'reviewed': None},
        {'prefix': 'etl-geojson', 'sha': 'b' * 40, 'reviewed': None}]}))
    res = tmp_path / 'scan.json'
    res.write_text(json.dumps({'results': [
        {'prefix': 'etl-arcgis', 'verdict': 'PASS', 'sha': 'a' * 40, 'head_verified': True},
        {'prefix': 'etl-geojson', 'verdict': 'PASS', 'sha': 'b' * 40, 'head_verified': True}]}))
    monkeypatch.setattr(rev, 'CATALOG', str(cat))
    monkeypatch.setattr(sys, 'argv', ['x', '--date', '2026-11-16', str(res)])
    rev.main()
    out = {e['prefix']: e for e in json.loads(cat.read_text())['entries']}
    assert out['etl-arcgis']['reviewed'] is None and out['etl-arcgis']['note'] == 'held'
    assert out['etl-geojson']['reviewed'] == '2026-11-16 /module-scan'


# ── ops #2203: etl-cotrip-signs v4.16.1 and etl-cotrip-weather v3.15.1 ─────────────────────────

def test_the_cotrip_signs_and_weather_holds_are_lifted():
    for prefix in COE_FIXED:
        assert prefix not in HOLDS, f'{prefix} is fixed upstream and must not be held'
    assert HOLDS == {}


@pytest.mark.parametrize('prefix', COE_FIXED)
def test_the_catalog_offers_the_fixed_cotrip_release(prefix):
    e = next(x for x in etl.bundled_catalog()['entries'] if x['prefix'] == prefix)
    assert e['reviewed'] and 'note' not in e
    assert etl.installable(e) == (True, '')
    assert _semver(e['version']) >= COTRIP_FIXED[prefix]
    assert e['ref'] == 'v' + e['version']
    assert len(e['sha']) == 40 and e['sha'] in e['logo'] and e['sha'] in e['readme']


def test_the_other_cotrip_etls_and_arcgis_are_not_held():
    for prefix in ('etl-arcgis', 'etl-cotrip-incidents', 'etl-cotrip-plows', 'etl-cotrip-cameras'):
        assert prefix not in HOLDS


def test_sync_still_holds_an_entry_listed_in_a_holds_file(tmp_path):
    """The hold mechanism stays for the next COE report: a listed ETL is unreviewed, the rest are not."""
    sync = _load('etl_catalog_sync')
    reviewed = '2026-11-09 /module-scan'
    ents = [{'prefix': p, 'reviewed': reviewed} for p in COE_FIXED + ['etl-arcgis']]
    sync.apply_holds(ents, path=str(_stand_in_holds(tmp_path, 'etl-cotrip-signs')))
    assert ents[0]['reviewed'] is None and ents[0]['note'] == STAND_IN_HOLD
    for e in ents[1:]:
        assert e['reviewed'] == reviewed and 'note' not in e


def test_sync_with_the_real_holds_file_keeps_the_fixed_cotrip_etls_reviewed():
    sync = _load('etl_catalog_sync')
    reviewed = '2026-12-14 /module-scan'
    ents = [{'prefix': p, 'reviewed': reviewed} for p in COE_FIXED + ['etl-arcgis', 'etl-cotrip-incidents']]
    sync.apply_holds(ents, path=str(HOLDS_FILE))
    for e in ents:
        assert e['reviewed'] == reviewed and 'note' not in e


def test_review_tool_marks_the_fixed_cotrip_etls_reviewed_on_a_pass(tmp_path, monkeypatch):
    rev = _load('etl_catalog_review')
    prefixes = COE_FIXED + ['etl-arcgis', 'etl-cotrip-incidents']
    shutil.copy(HOLDS_FILE, tmp_path / 'holds.json')           # the real list, not a stand-in
    cat = tmp_path / 'catalog.json'
    cat.write_text(json.dumps({'schema': 1, 'serial': 1, 'entries': [
        {'prefix': p, 'sha': 'a' * 40, 'reviewed': None} for p in prefixes]}))
    res = tmp_path / 'scan.json'
    res.write_text(json.dumps({'results': [
        {'prefix': p, 'verdict': 'PASS', 'sha': 'a' * 40, 'head_verified': True} for p in prefixes]}))
    monkeypatch.setattr(rev, 'CATALOG', str(cat))
    monkeypatch.setattr(sys, 'argv', ['x', '--date', '2026-12-14', str(res)])
    rev.main()
    out = {e['prefix']: e for e in json.loads(cat.read_text())['entries']}
    for p in prefixes:
        assert out[p]['reviewed'] == '2026-12-14 /module-scan' and 'note' not in out[p]


# ── ops #899: an operator who has the old etl-arcgis installed hears about the new one ────────

def test_guard_dog_tells_an_operator_with_the_old_arcgis_to_update():
    catalog = etl.load_catalog()
    items, _known = etl.notify_items(catalog, {'etl-arcgis': ['7.33.0']}, {'etl-arcgis'})
    mine = [i for i in items if i['key'] == 'etl:etl-arcgis']
    assert len(mine) == 1
    entry = next(x for x in catalog if x['prefix'] == 'etl-arcgis')
    assert _semver(entry['version']) >= ARCGIS_FIXED_VERSION
    assert mine[0]['installed'] == 'v7.33.0' and mine[0]['target'] == 'v' + entry['version']
    assert _semver(mine[0]['target'].lstrip('v')) >= ARCGIS_FIXED_VERSION
    assert mine[0]['identity'] == entry['sha']
    assert 'Update' in mine[0]['how']


@pytest.mark.parametrize('prefix,old', [('etl-cotrip-signs', '4.14.0'), ('etl-cotrip-weather', '3.13.0')])
def test_guard_dog_tells_an_operator_with_the_old_cotrip_etl_to_update(prefix, old):
    """A box that installed the ETL before the hold (ops #2203) is offered the fixed release."""
    catalog = etl.load_catalog()
    items, _known = etl.notify_items(catalog, {prefix: [old]}, {prefix})
    mine = [i for i in items if i['key'] == f'etl:{prefix}']
    assert len(mine) == 1
    entry = next(x for x in catalog if x['prefix'] == prefix)
    assert _semver(entry['version']) >= COTRIP_FIXED[prefix]
    assert mine[0]['installed'] == 'v' + old and mine[0]['target'] == 'v' + entry['version']
    assert _semver(mine[0]['target'].lstrip('v')) >= COTRIP_FIXED[prefix]
    assert mine[0]['identity'] == entry['sha']
    assert 'Update' in mine[0]['how']


@pytest.mark.parametrize('prefix', COE_FIXED)
def test_guard_dog_stays_quiet_when_the_fixed_cotrip_etl_is_installed(prefix):
    catalog = etl.load_catalog()
    entry = next(x for x in catalog if x['prefix'] == prefix)
    items, _known = etl.notify_items(catalog, {prefix: [entry['version']]}, {prefix})
    assert not [i for i in items if i['key'] == f'etl:{prefix}']
