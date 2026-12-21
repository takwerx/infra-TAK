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
"""CloudTAK handlebars 4.7.10 (GHSA-8r5x-fm3f-whwj, GHSA-p8wg-vrv2-v86f, ops #2361).

infra-TAK builds CloudTAK from an upstream tag, so the tag's package-lock.json decides which
handlebars the API runs. Measured on every upstream tag (Dec 17, 2026): 13.100.0 to 13.108.0 lock
handlebars 4.7.9 (critical advisories, fixed in 4.7.10), 13.108.1 and every later tag lock 4.7.10.

Two halves, both offline:
  * a box on a CloudTAK below 13.108.1 is told that updating fixes handlebars (the red card flag
    and the Guard Dog mail read KNOWN_SECURITY_RELEASES);
  * neither pin infra-TAK ships (the offline fallback and the ceiling) may be below 13.108.1, so a
    Deploy or Update never installs the old handlebars.

Without the table entry the first half fails on the base code. The library hole itself is shown
with a throwaway npm install of handlebars 4.7.9 and 4.7.10 (ops #2361: object AST and
allowProtoMethodsByDefault run injected code on 4.7.9 and are refused on 4.7.10). That check needs
the network, so it is not part of this suite.

app.py cannot be imported in a test, so the functions are cut out of it.
"""

import ast
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

FIRST_SAFE = '13.108.1'           # first upstream CloudTAK tag that locks handlebars 4.7.10
LAST_VULNERABLE = '13.108.0'      # last tag that locks handlebars 4.7.9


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


def _handlebars_entries(ns):
    return [e for e in ns['KNOWN_SECURITY_RELEASES']
            if e['component'] == 'cloudtak' and 'GHSA-8r5x-fm3f-whwj' in e['reason']]


def test_table_names_both_handlebars_advisories_at_the_first_safe_tag():
    entries = _handlebars_entries(_ns())
    assert len(entries) == 1, 'KNOWN_SECURITY_RELEASES lost the CloudTAK handlebars entry (ops #2361)'
    assert entries[0]['fixed_in'] == FIRST_SAFE
    assert 'GHSA-p8wg-vrv2-v86f' in entries[0]['reason']


@pytest.mark.parametrize('installed, target, flagged', [
    ('13.100.0', '14.10.0', True),     # oldest tag with handlebars 4.7.9
    ('13.108.0', '14.10.0', True),     # last tag with 4.7.9
    ('13.108.0', '13.108.1', True),    # update to exactly the first safe tag
    ('13.54.3', '14.10.0', True),      # older still
    ('13.108.1', '14.10.0', False),    # first safe tag: nothing to flag
    ('13.127.0', '14.10.0', False),
    ('14.10.0', '14.10.0', False),
    ('13.100.0', '13.108.0', False),   # target does not reach the fix
    ('13.108.0-beta', '14.10.0', False),   # unparseable: claim nothing
    ('', '14.10.0', False),
])
def test_old_cloudtak_is_told_to_update(installed, target, flagged):
    ns = _ns()
    hits = [h for h in ns['_known_security_fixed_by']('cloudtak', installed, target) if 'handlebars' in h]
    assert bool(hits) is flagged, hits


def test_red_card_names_handlebars_for_a_box_on_4_7_9():
    ns = _ns()
    text = ns['_card_security_update']('cloudtak', {'update_available': True, 'version': 'v13.108.0',
                                                    'latest': 'v14.10.0'})
    assert 'handlebars' in text and 'GHSA-8r5x-fm3f-whwj' in text and text.endswith('Press Update.')
    # a box on a safe tag with an update waiting gets no handlebars sentence
    text = ns['_card_security_update']('cloudtak', {'update_available': True, 'version': 'v13.108.1',
                                                    'latest': 'v14.10.0'})
    assert 'handlebars' not in text


def test_other_components_are_not_flagged():
    ns = _ns()
    for comp in ('takportal', 'mediamtx', 'authentik', 'plugin:dispatcher'):
        assert not [h for h in ns['_known_security_fixed_by'](comp, '1.0.0', '99.0.0') if 'handlebars' in h]


@pytest.mark.parametrize('pin', ['CLOUDTAK_VETTED_RELEASE', 'CLOUDTAK_MAX_VERSION'])
def test_no_shipped_pin_is_below_the_first_handlebars_4_7_10_tag(pin):
    value = _top_level(pin)
    assert _ver(value) >= _ver(FIRST_SAFE), (
        f'{pin} = {value} is below CloudTAK {FIRST_SAFE}: that build locks handlebars 4.7.9 '
        '(GHSA-8r5x-fm3f-whwj, GHSA-p8wg-vrv2-v86f, ops #2361)')


def test_the_vulnerable_tag_is_one_patch_below_the_safe_one():
    # keeps the two constants in this file honest about each other
    assert _ver(LAST_VULNERABLE) < _ver(FIRST_SAFE) and _ver(FIRST_SAFE) == (13, 108, 1)
