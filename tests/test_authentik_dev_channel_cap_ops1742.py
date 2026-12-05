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
"""The dev channel stops at the vetted Authentik family until the next one passes its test (ops #1742).

Authentik 2026.11.0 migrates the database one way and its LDAP outpost image has no wget. Dev used
to track upstream-latest, so a dev box pressing Update jumped to a family nobody had tested.
The cap is the family of AUTHENTIK_VETTED_RELEASE, so it lifts by itself in the PR that moves the pin.

What each test protects:
  - a dev box on the vetted family, or a fresh dev install, is NOT offered the next family;
  - a dev box already on the next family (final or rc) is never capped and never sent backwards;
  - patches inside the vetted family still flow;
  - the version badge agrees with the Update button (no badge that the button then refuses);
  - moving the pin to the next family lifts the cap with no other edit.

app.py cannot be imported in a test, so the functions are cut out of it and run as shipped.
"""

import ast
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_FUNCS = {'_ak_ver_tuple', '_ak_upgrade_hop', '_get_authentik_target_release'}
_CONSTS = {'AUTHENTIK_VETTED_RELEASE', 'AUTHENTIK_DEV_RELEASE', 'AUTHENTIK_UPGRADE_STEPS'}


def _nodes():
    out = {}
    for node in ast.parse(APP).body:
        if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
            out[node.name] = ast.get_source_segment(APP, node)
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1
              and getattr(node.targets[0], 'id', None) in _CONSTS):
            out[node.targets[0].id] = ast.get_source_segment(APP, node)
    assert set(out) == _FUNCS | _CONSTS, 'a name under test was renamed or removed'
    return out


NODES = _nodes()
VETTED = ast.literal_eval(ast.parse(NODES['AUTHENTIK_VETTED_RELEASE']).body[0].value)
FAMILY = tuple(int(x) for x in re.findall(r'\d+', VETTED))[:2]


def _target(installed, latest, channel='dev', vetted=None, **kw):
    ns = {'re': re, 'load_settings': lambda: {'update_channel': channel},
          '_get_authentik_latest_release_tag': lambda use_cache=True: latest}
    src = '\n\n'.join(NODES.values())
    if vetted:
        src += '\nAUTHENTIK_VETTED_RELEASE = %r\n' % vetted
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns['_get_authentik_target_release']({'update_channel': channel}, installed=installed, **kw)


# The next family after the vetted one, written so the test still means something after the pin moves.
NEXT = '%d.%d.0' % (FAMILY[0], FAMILY[1] + 3) if FAMILY[1] < 9 else '%d.2.0' % (FAMILY[0] + 1)


def test_a_dev_box_on_the_vetted_family_is_not_offered_the_next_family():
    assert _target(VETTED, NEXT) == VETTED


def test_a_dev_box_on_an_older_patch_of_the_vetted_family_gets_the_vetted_patch_only():
    assert _target('2026.8.4', NEXT, vetted='2026.8.7') == '2026.8.7'


def test_a_fresh_dev_install_starts_on_the_vetted_release():
    assert _target(None, NEXT) == VETTED


def test_a_dev_box_a_family_behind_still_hops_through_the_vetted_release():
    assert _target('2026.5.7', NEXT, vetted='2026.8.7') == '2026.8.7'


def test_patches_inside_the_vetted_family_still_flow_on_dev():
    fam = '%d.%d' % FAMILY
    assert _target(VETTED, fam + '.99') == fam + '.99'


@pytest.mark.parametrize('installed,latest', [
    ('2026.11.0', '2026.11.1'), ('2026.11.0-rc2', '2026.11.0'), ('2026.11.0-rc3', '2026.11.0'),
    ('2026.11.1', '2026.11.1'), ('2027.2.0', '2027.2.0'),
])
def test_a_box_already_on_a_newer_family_is_never_capped_or_sent_backwards(installed, latest):
    # The vetted line is 2026.8 on purpose: these installs are already newer than it.
    assert _target(installed, latest, vetted='2026.8.7') == latest


def test_an_rc_box_still_moves_to_its_final_release():
    assert _target('2026.11.0-rc2', '2026.11.0', vetted='2026.8.7') == '2026.11.0'


def test_a_newer_patch_of_the_vetted_family_is_kept_not_downgraded():
    assert _target('2026.8.9', '2026.11.0', vetted='2026.8.7') == '2026.8.9'


def test_main_channel_is_unchanged():
    assert _target('2026.8.4', '2026.11.0', channel='main', vetted='2026.8.7') == '2026.8.7'


def test_the_cap_lifts_when_the_vetted_pin_moves_to_the_next_family():
    assert _target('2026.8.7', '2026.11.0', vetted='2026.11.0') == '2026.11.0'
    assert _target(None, '2026.11.1', vetted='2026.11.0') == '2026.11.1'


def test_offline_dev_falls_back_to_the_vetted_family():
    assert _target(VETTED, None) == VETTED


def test_hop_false_keeps_the_cap_but_not_the_family_hop():
    # The version badge asks for the channel target and hops on its own.
    assert _target('2026.5.7', NEXT, vetted='2026.8.7', hop=False) == '2026.8.7'
    assert _target('2026.11.0', '2026.11.1', vetted='2026.8.7', hop=False) == '2026.11.1'


def test_the_badge_asks_with_the_running_version():
    # Without `installed` a box on 2026.11.0 would be told the target is 2026.8.7.
    fn = next(n for n in ast.parse(APP).body if isinstance(n, ast.FunctionDef) and n.name == '_get_authentik_version_info')
    src = ast.get_source_segment(APP, fn)
    assert "out['final_target'] = _get_authentik_target_release(_s, installed=out['version'] or None, hop=False)" in src


def test_the_remote_update_asks_again_with_the_version_the_host_really_runs():
    fn = next(n for n in ast.parse(APP).body if isinstance(n, ast.FunctionDef) and n.name == 'authentik_control')
    src = ast.get_source_segment(APP, fn)
    assert "latest = _get_authentik_target_release(settings, installed=_cur['tag'])" in src
    assert src.index("installed=_cur['tag']") < src.index('Refusing to downgrade Authentik on')
