"""ops #1775: after an engine tab rebuild (empty flow context) items already in the mission
must still get the feed's current style.

Reconcile treats an empty flow context as a cold start and seeds the hashes of items the
mission already holds without streaming them. If the style changed (new icon, color, class
mapping) before the rebuild, those items kept their old CoT until the 6 hour keepalive.
Now the cold start poll still sends nothing, but the seeded items are due for the normal
keepalive re-stream (25 per poll), so they are refreshed within a few polls.

Runs the existing harness nodered/test-reconcile.js (Scenario 10 is the proof test: it fails
on the old function, 0 of 80 items re-sent) and checks the shipped template carries the fix.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

NODERED = Path(__file__).resolve().parent.parent / 'nodered'

pytestmark = pytest.mark.skipif(shutil.which('node') is None, reason='node not installed')


def test_reconcile_harness_passes_including_cold_start_restream():
    r = subprocess.run(['node', 'test-reconcile.js'], cwd=NODERED, capture_output=True, text=True, timeout=120)
    out = r.stdout + r.stderr
    assert 'Scenario 10' in out, out
    assert 'PASS  every held item is re-streamed within 4 polls' in out, out
    assert r.returncode == 0, out


def test_shipped_template_leaves_seeded_items_due_for_keepalive():
    tf = json.loads((NODERED / 'template-functions.json').read_text())
    func = tf['arcgis.reconcile']['func']
    assert 'lastStreamed[uid] = 0;' in func
    # the cold start poll itself must still not stream (no burst)
    assert '&& !coldStart' in func
    # keepalive cap stays
    assert 'REFRESH_MAX_PER_POLL = 25' in func


def test_cold_start_seed_no_longer_starts_keepalive_clock_now():
    src = (NODERED / 'build-flows.js').read_text()
    assert 'seeded, not streamed — start its clock now' not in src
