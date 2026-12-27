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
"""CloudTAK events worker: uploaded map files read local files (GHSA-fw4q-9p2x-mxvg, ops #2661).

A signed-in CloudTAK user could upload a VRT file renamed to .shp, .gdb or .tif. GDAL followed it
and the events worker read a text file on its own disk, or fetched an internal web address, and
the user could download the result. Affects CloudTAK 13.72.6 to 14.20.3. Fixed in 14.20.4.
GHSA-8fg2-h3h3-r2hr (details of a private basemap shown to other users) is fixed in 14.21.1 and
rides the same pin move.

Three halves, all offline:
  * a box on a CloudTAK below the fix is told that updating fixes it (the red card flag and the
    Guard Dog mail read KNOWN_SECURITY_RELEASES; the card never asks GitHub);
  * neither pin infra-TAK ships (the offline fallback and the ceiling) may be below the fix, so a
    Deploy or Update never installs the hole. The ceiling also stays at or above 14.21.9
    (the first release without the basemap attribution hole, ops #1523);
  * a later edit cannot drop the entries: the first half fails on the base code, where the table
    has neither entry.

The hole itself is shown with the events image on a real box (a renamed VRT on 14.10.0 returns the
file, on 14.21.12 it does not). That check needs Docker and the network, so it is not in this suite.

app.py cannot be imported in a test, so the functions are cut out of it.
"""

import ast
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

VRT_FIXED = '14.20.4'          # first upstream CloudTAK tag that refuses a renamed VRT
VRT_LAST_BAD = '14.20.3'
BASEMAP_FIXED = '14.21.1'      # GHSA-8fg2-h3h3-r2hr
CEILING_FLOOR = '14.21.9'      # first tag past GHSA-h89j-98gw-5vh3 (ops #1523)


def _cut(name):
    return re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M).group(0)


def _const(name):
    # a multi-line tuple's closing paren sits in column 0: it ends the constant, not the cut
    return re.search(rf'^{name} = .*?(?=^(?!\))\S)', APP, re.S | re.M).group(0)


def _top_level(name):
    for node in ast.parse(APP).body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f'{name} not found in app.py')


def _ns():
    ns = {'re': re}
    src = '\n'.join([_const('KNOWN_SECURITY_RELEASES')] +
                    [_cut(x) for x in ('_semver_tuple', '_known_security_fixed_by', '_card_security_update')])
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns


def _ver(text):
    return tuple(int(x) for x in text.lstrip('vV').split('.'))


def _entries(ns, ghsa):
    return [e for e in ns['KNOWN_SECURITY_RELEASES']
            if e['component'] == 'cloudtak' and ghsa in e['reason']]


def _hits(ns, ghsa, installed, target):
    return [h for h in ns['_known_security_fixed_by']('cloudtak', installed, target) if ghsa in h]


def test_table_names_the_vrt_advisory_at_the_first_fixed_tag():
    entries = _entries(_ns(), 'GHSA-fw4q-9p2x-mxvg')
    assert len(entries) == 1, 'KNOWN_SECURITY_RELEASES lost the CloudTAK VRT entry (ops #2661)'
    assert entries[0]['fixed_in'] == VRT_FIXED


def test_table_names_the_private_basemap_advisory():
    entries = _entries(_ns(), 'GHSA-8fg2-h3h3-r2hr')
    assert len(entries) == 1, 'KNOWN_SECURITY_RELEASES lost the CloudTAK private basemap entry (ops #2661)'
    assert entries[0]['fixed_in'] == BASEMAP_FIXED


def test_old_cloudtak_is_told_to_update_for_the_vrt_hole():
    ns = _ns()
    # (installed, target, flagged)
    cases = [
        ('13.72.6', '14.21.12', True),     # first affected tag
        ('13.127.0', '14.21.12', True),    # the old offline fallback
        ('14.10.0', '14.21.12', True),     # the pin this issue started from
        (VRT_LAST_BAD, '14.21.12', True),  # last affected tag
        (VRT_LAST_BAD, VRT_FIXED, True),   # update to exactly the first fixed tag
        (VRT_FIXED, '14.21.12', False),    # first fixed tag: nothing to flag
        ('14.21.12', '14.21.12', False),
        ('14.10.0', '14.20.3', False),     # target does not reach the fix
        ('14.10.0-beta', '14.21.12', False),   # unparseable: claim nothing
        ('', '14.21.12', False),
    ]
    for installed, target, flagged in cases:
        hits = _hits(ns, 'GHSA-fw4q-9p2x-mxvg', installed, target)
        assert bool(hits) is flagged, (installed, target, hits)


def test_old_cloudtak_is_told_to_update_for_the_private_basemap_hole():
    ns = _ns()
    cases = [
        ('14.20.4', '14.21.12', True),
        ('14.21.0', '14.21.12', True),
        ('14.21.0', BASEMAP_FIXED, True),
        (BASEMAP_FIXED, '14.21.12', False),
        ('14.21.0', '14.21.0', False),
    ]
    for installed, target, flagged in cases:
        hits = _hits(ns, 'GHSA-8fg2-h3h3-r2hr', installed, target)
        assert bool(hits) is flagged, (installed, target, hits)


def test_red_card_names_the_vrt_advisory_for_a_box_on_14_10_0():
    ns = _ns()
    text = ns['_card_security_update']('cloudtak', {'update_available': True, 'version': 'v14.10.0',
                                                    'latest': 'v14.21.12'})
    assert 'GHSA-fw4q-9p2x-mxvg' in text and text.endswith('Press Update.')
    # a box on the first fixed tag with an update waiting gets no VRT sentence
    text = ns['_card_security_update']('cloudtak', {'update_available': True, 'version': 'v14.20.4',
                                                    'latest': 'v14.21.12'})
    assert 'GHSA-fw4q-9p2x-mxvg' not in text


def test_other_components_are_not_flagged():
    ns = _ns()
    for comp in ('takportal', 'mediamtx', 'authentik', 'plugin:dispatcher'):
        for ghsa in ('GHSA-fw4q-9p2x-mxvg', 'GHSA-8fg2-h3h3-r2hr'):
            assert not [h for h in ns['_known_security_fixed_by'](comp, '1.0.0', '99.0.0') if ghsa in h]


def test_no_shipped_pin_is_below_the_vrt_fix():
    for pin in ('CLOUDTAK_VETTED_RELEASE', 'CLOUDTAK_MAX_VERSION'):
        value = _top_level(pin)
        assert _ver(value) >= _ver(VRT_FIXED), (
            f'{pin} = {value} is below CloudTAK {VRT_FIXED}: a signed-in user could upload a renamed '
            'VRT and read files on the events worker (GHSA-fw4q-9p2x-mxvg, ops #2661)')


def test_ceiling_stays_past_the_basemap_attribution_hole():
    value = _top_level('CLOUDTAK_MAX_VERSION')
    assert _ver(value) >= _ver(CEILING_FLOOR), (
        f'CLOUDTAK_MAX_VERSION = {value} is below {CEILING_FLOOR} (ops #1523, ops #2661)')


def test_the_bad_tag_is_one_patch_below_the_fixed_one():
    # keeps the two constants in this file honest about each other
    assert _ver(VRT_LAST_BAD) < _ver(VRT_FIXED) and _ver(VRT_FIXED) == (14, 20, 4)
