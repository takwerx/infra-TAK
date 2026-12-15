"""ops #1868: a Node-RED ArcGIS feed whose source renumbers its rows must not add and delete every item.

Seen on test12 (POWER-OUTAGES): the source layer is rebuilt about every 15 minutes and OBJECTID starts again
from a new, higher number. The feed used OBJECTID as the item id, so all ~30 items looked new: they were
added, the old copies were deleted 30 minutes later, and it repeated. Parse & build CoT now gives an item
whose id is new but whose content equals an item that vanished in the same poll its old UID, and Reconcile
saves the content fingerprints (`_featureFps`) it needs for that.

nodered/test-id-restart.js runs the real engine functions from template-functions.json against a model of
the source and of the TAK mission. It is the proof test: on dev, Scenario 1 fails (the mission doubles
30 -> 60 -> 90); with the fix it passes.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

NODERED = Path(__file__).resolve().parent.parent / 'nodered'

pytestmark = pytest.mark.skipif(shutil.which('node') is None, reason='node not installed')


def test_id_restart_harness_passes():
    r = subprocess.run(['node', 'test-id-restart.js'], cwd=NODERED, capture_output=True, text=True, timeout=180)
    out = r.stdout + r.stderr
    assert 'PASS  no PUT after poll 0 (nothing added across 3 renumberings)' in out, out
    assert 'PASS  no DELETE across 3 renumberings' in out, out
    assert 'PASS  all 11,000 keep their UID, nothing added or deleted' in out, out
    assert ' 0 failed' in out, out
    assert r.returncode == 0, out


def test_reconcile_harness_still_passes():
    r = subprocess.run(['node', 'test-reconcile.js'], cwd=NODERED, capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stdout + r.stderr


def test_shipped_templates_carry_the_row_id_match():
    tf = json.loads((NODERED / 'template-functions.json').read_text())
    parse = tf['arcgis.parse_cot']['func']
    reconcile = tf['arcgis.reconcile']['func']
    # Parse: id-free fingerprint per item, match step, and a safe fallback
    assert '_fp: djb2(_fpf' in parse
    assert "flow.get('_featureFps'" in parse
    assert 'row-id match skipped' in parse
    # the item hash itself must NOT change, or every item is re-sent on Update Now
    assert "var _hash = djb2(hp.join('|'));" in parse
    # Reconcile saves the fingerprints next to the hashes, per layer
    assert "flow.set('_featureFps' + (msg._layerPrefix" in reconcile


def test_generated_files_match_build_flows():
    """configurator.html carries the engine template; it must be what build-flows.js makes."""
    import base64
    html = (NODERED / 'configurator.html').read_text()
    start = html.index('/* __ENGINE_TAB_TEMPLATE_START__ */')
    end = html.index('/* __ENGINE_TAB_TEMPLATE_END__ */')
    b64 = html[start:end].split('atob("', 1)[1].split('")', 1)[0]
    nodes = json.loads(base64.b64decode(b64).decode('utf-8'))
    funcs = {n['_templateKey']: n['func'] for n in nodes if n.get('_templateKey')}
    tf = json.loads((NODERED / 'template-functions.json').read_text())
    assert funcs['arcgis.parse_cot'] == tf['arcgis.parse_cot']['func']
    assert funcs['arcgis.reconcile'] == tf['arcgis.reconcile']['func']
