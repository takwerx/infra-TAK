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
"""A 316 KB scenario upload was shown as "document larger than 1000 kB" (GH #986).

The upload route checks the file (under the 1 MB cap for what a user sends), then writes the
*checked* document, with every default filled in, to ~/tak-simulator/scenarios/upload-<hex>.json.
The scenario list reads that file back under the same 1 MB cap. A 2001-unit upload of 316 KB
becomes 865 KB compact and 1.03 MB pretty-printed, so the saved copy was refused on the way back
in and the card showed "Invalid: document larger than 1000 kB".

The fix: a file read back from the scenarios folder has its own, higher cap (MAX_STORED_BYTES),
and the upload and Save-layout writes use compact JSON. What a user sends stays capped at 1 MB.
"""

import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from simulator.engine import scenario as sc  # noqa: E402

AREAS = ('north_west', 'north_east', 'south_west', 'south_east')
TEAMS = ('Cyan', 'Magenta', 'Green', 'Red')


def _load_test_doc(units=2000):
    """Same shape as the file in the report: explicit units, each a random walk in an area."""
    ents = [{'id': 'ops', 'callsign': 'LOAD OPS', 'type': 'a-f-G-U-C', 'team': 'White', 'role': 'HQ',
             'interval_s': 10, 'path': {'kind': 'static', 'at': [0, 0]}}]
    for i in range(units):
        ents.append({'id': f'u{i}', 'callsign': f'{TEAMS[i % 4].upper()} {i // 4:03d}',
                     'type': 'a-f-G-U-C', 'team': TEAMS[i % 4], 'lane': str(i % 4 + 1),
                     'path': {'kind': 'random_walk', 'area': AREAS[i % 4],
                              'speed_mps': 1.1, 'turn_deg_s': 30}})
    return {
        'title': 'Load test 2000 units', 'story': 'Report shape.', 'version': 1,
        'duration_s': 1800, 'loop': False, 'default_tempo': 1,
        'defaults': {'interval_s': 5, 'stale_s': 30, 'team': 'Cyan', 'role': 'Team Member', 'lane': '1'},
        'areas': {a: [[-8500 + 5000 * n, 3500], [-3500, 3500], [-3500, 8500], [-8500, 8500]]
                  for n, a in enumerate(AREAS)},
        'entities': ents, 'events': [],
    }


def _upload():
    return json.dumps(_load_test_doc()).encode('utf-8')


def _saved_pretty(raw):
    """What the upload route used to write: the checked document, indent=1."""
    doc = sc.validate_bytes(raw, 'upload')
    doc['name'] = 'upload-2c862df4'
    return json.dumps(doc, indent=1).encode('utf-8')


def test_fixture_is_the_reported_case():
    """The upload is under 1 MB; the old saved copy of it is over 1 MB (that is the bug)."""
    raw = _upload()
    assert len(raw) < sc.MAX_DOC_BYTES
    assert len(_saved_pretty(raw)) > sc.MAX_DOC_BYTES


def test_old_saved_copy_loads_back_under_stored_cap():
    """Proof test: fails on the base branch ('document larger than 1000 kB'), passes with the fix."""
    saved = _saved_pretty(_upload())
    doc = sc.validate_bytes(saved, 'upload-2c862df4', sc.MAX_STORED_BYTES)
    assert len(doc['entities']) == 2001
    assert doc['name'] == 'upload-2c862df4'


def test_compact_write_is_smaller_and_still_valid():
    """Both writers (console upload, engine Save layout) use compact JSON."""
    raw = _upload()
    doc = sc.validate_bytes(raw, 'upload')
    doc['name'] = 'upload-2c862df4'
    compact = json.dumps(doc, separators=(',', ':')).encode('utf-8')
    assert len(compact) < len(_saved_pretty(raw))
    assert sc.validate_bytes(compact, 'upload-2c862df4', sc.MAX_STORED_BYTES)['name'] == 'upload-2c862df4'


def test_what_a_user_sends_is_still_capped_at_1mb():
    """The higher cap is for our own files only."""
    big = b' ' * (sc.MAX_DOC_BYTES + 1)
    with pytest.raises(sc.ScenarioError) as e:
        sc.validate_bytes(big, 'upload')
    assert e.value.errors == ['document larger than 1000 kB']


def test_stored_cap_is_still_bounded():
    big = b' ' * (sc.MAX_STORED_BYTES + 1)
    with pytest.raises(sc.ScenarioError) as e:
        sc.validate_bytes(big, 'upload-x', sc.MAX_STORED_BYTES)
    assert e.value.errors == [f'document larger than {sc.MAX_STORED_BYTES // 1000} kB']


def test_every_reader_of_the_scenarios_folder_uses_the_stored_cap():
    """The console list, the engine list and the engine run-start all read saved files back.
    A reader left on the 1 MB cap would show a valid file as Invalid again."""
    for rel in ('modules/simulator.py', 'simulator/engine/core.py'):
        src = (ROOT / rel).read_text(encoding='utf-8')
        # the upload route's own call (`raw, 'upload'`) checks what a user sent: it keeps 1 MB
        calls = [ln for ln in src.splitlines() if 'validate_bytes(' in ln and "'upload')" not in ln]
        assert calls, rel
        for ln in calls:
            assert 'MAX_STORED_BYTES' in ln, f'{rel}: {ln.strip()}'


def test_upload_route_writes_compact_json():
    src = (ROOT / 'modules' / 'simulator.py').read_text(encoding='utf-8')
    assert 'json.dump(doc, fh, indent=1)' not in src
    assert "json.dump(doc, fh, separators=(',', ':'))" in src
    core = (ROOT / 'simulator' / 'engine' / 'core.py').read_text(encoding='utf-8')
    assert 'indent=1' not in core
