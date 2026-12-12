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
"""The TAK Portal card says "security update" for the 2.1.8 release itself (ops #2018, round 2).

10.4.15 T&E (fi-20261210-175649, item 13): the Guard Dog mail was right, but the module card
showed a red flag only for the Node.js gap, never for the security release the Update button
offers. The card now reads the same KNOWN_SECURITY_RELEASES table as the mail: when installed
-> latest crosses a listed release, `/api/modules/version` carries `security_update`, the console
card shows a red "Security update" flag, and the TAK Portal page says "security update" beside
"v2.1.8 available". The card only reads the table (it polls every 30 s: no GitHub call).

Red on dev: every test that reads `security_update` / `_card_security_update` (the helper and the
field do not exist there).
"""
import ast
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
CONSOLE = (ROOT / 'templates' / 'console.html').read_text(encoding='utf-8')
TAKPORTAL = (ROOT / 'templates' / 'takportal.html').read_text(encoding='utf-8')
_TREE = ast.parse(APP).body
_FNS = {n.name: n for n in _TREE if isinstance(n, ast.FunctionDef)}
REASON = 'a flaw that let agency admins change Global Admins and raise their own rights'
REASON_219 = ('denial-of-service fixes in a library TAK Portal uses (protobufjs), and Live Map '
              "and Data Packages now limited to the user's own channels")


def _src(name):
    return ast.get_source_segment(APP, _FNS[name])


def _table():
    for n in _TREE:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', '') == 'KNOWN_SECURITY_RELEASES' for t in n.targets):
            return ast.literal_eval(n.value)
    raise AssertionError('KNOWN_SECURITY_RELEASES not found')


def _ns():
    import re as _re
    ns = {'re': _re, 'print': lambda *a, **k: None, 'KNOWN_SECURITY_RELEASES': _table()}
    for fn in ('_semver_tuple', '_known_security_fixed_by', '_card_security_update'):
        exec(compile(_src(fn), 'app.py', 'exec'), ns)
    return ns


def _flag(key, version, latest, update=True, **extra):
    return _ns()['_card_security_update'](key, dict({'version': version, 'latest': latest,
                                                      'update_available': update}, **extra))


@pytest.mark.parametrize('installed', ['2.1.7', '2.1.0', '2.0.43', '1.4.9'])
def test_a_portal_below_2_1_8_with_2_1_8_on_offer_gets_the_security_flag(installed):
    s = _flag('takportal', installed, '2.1.8')
    assert s == f'Security update: {REASON} (fixed in v2.1.8). Press Update.'


def test_the_card_flag_uses_the_same_sentence_as_the_mail():
    assert REASON in _flag('takportal', '2.1.7', '2.1.8')
    assert _ns()['_known_security_fixed_by']('takportal', '2.1.7', '2.1.8') == [f'{REASON} (fixed in v2.1.8)']


def test_a_target_below_2_1_8_a_portal_on_2_1_8_and_no_update_get_no_flag():
    assert _flag('takportal', '2.1.5', '2.1.7') == ''
    assert _flag('takportal', '2.1.8', '2.1.8', update=False) == ''
    assert _flag('takportal', '2.1.7', '2.1.8', update=False) == ''
    assert _flag('takportal', '2.1.9', '2.1.9', update=False) == ''


def test_a_beta_or_dev_channel_a_fork_and_unreadable_versions_claim_nothing():
    assert _flag('takportal', '2.1.7', '2.1.8', channel='beta') == ''
    assert _flag('authentik', '2026.8.4', '2026.8.7', channel='dev') == ''
    assert _flag('cloudtak', '13.100.0', '13.113.0', source={'custom': True}) == ''
    assert _flag('takportal', '', '2.1.8') == ''
    assert _flag('takportal', 'abc1234', '2.1.8') == ''
    assert _flag('takportal', '2.1.7', None) == ''
    assert _ns()['_card_security_update']('takportal', None) == ''


def test_a_portal_on_2_1_8_with_2_1_9_on_offer_gets_the_security_flag():
    # ops #2018 (lead, Fri Dec 11): TAK Portal 2.1.9 is a security release too
    assert _flag('takportal', '2.1.8', '2.1.9') == f'Security update: {REASON_219} (fixed in v2.1.9). Press Update.'


@pytest.mark.parametrize('installed', ['2.1.7', '2.0.43'])
def test_a_portal_below_2_1_8_offered_2_1_9_gets_both_reasons(installed):
    assert _flag('takportal', installed, '2.1.9') == (
        f'Security update: {REASON} (fixed in v2.1.8); {REASON_219} (fixed in v2.1.9). Press Update.')


def test_a_portal_on_2_1_9_gets_no_flag():
    assert _flag('takportal', '2.1.9', '2.1.9', update=False) == ''
    assert _flag('takportal', '2.1.9', '2.1.9') == ''        # nothing newer on offer: nothing to say


def test_the_version_api_carries_security_update_for_2_1_9():
    info = {'version': '2.1.8', 'update_available': True, 'latest': '2.1.9', 'channel': 'release'}
    out = _versions({'takportal': info})['takportal']
    assert out['security_update'] == f'Security update: {REASON_219} (fixed in v2.1.9). Press Update.'
    done = {'version': '2.1.9', 'update_available': False, 'latest': '2.1.9', 'channel': 'release'}
    assert 'security_update' not in _versions({'takportal': done})['takportal']


def test_other_modules_with_a_known_release_are_flagged_the_same_way():
    assert _flag('cloudtak', '13.100.0', '13.113.0').startswith('Security update: ')
    assert _flag('webodm', '3.9.0', '4.0.0').startswith('Security update: ')
    assert _flag('nodered', '4.0.0', '5.0.0') == ''          # nothing listed: nothing claimed
    assert _flag('mediamtx', '1.10.0', '1.11.0') == ''


def _versions(infos, installed=None):
    ns = {'re': re, 'print': lambda *a, **k: None, 'VERSION': '10.4.15', 'update_cache': {},
          'KNOWN_SECURITY_RELEASES': _table(),
          'detect_modules': lambda: {k: {'installed': k in (infos if installed is None else installed)} for k in list(infos)},
          '_get_takportal_version_info': lambda fresh=False: infos['takportal'],
          '_node_card_gaps': lambda: {}, '_safe_module_version_info': lambda k, i: i,
          '_module_release_notes_url': lambda k, i: ''}
    for fn in ('_semver_tuple', '_known_security_fixed_by', '_card_security_update', 'get_all_module_versions'):
        exec(compile(_src(fn), 'app.py', 'exec'), ns)
    return ns['get_all_module_versions']()


def test_the_version_api_carries_security_update_for_the_card():
    info = {'version': '2.1.7', 'update_available': True, 'latest': '2.1.8', 'channel': 'release'}
    out = _versions({'takportal': info})['takportal']
    assert out['security_update'] == f'Security update: {REASON} (fixed in v2.1.8). Press Update.'
    assert out['update_available'] is True and out['latest'] == '2.1.8'     # the update badge is untouched
    assert 'security_update' not in info                                    # the helper's cached dict is not changed


def test_the_version_api_has_no_security_update_when_nothing_qualifies():
    for info in ({'version': '2.1.8', 'update_available': False, 'latest': '2.1.8', 'channel': 'release'},
                 {'version': '2.1.5', 'update_available': True, 'latest': '2.1.7', 'channel': 'release'}):
        assert 'security_update' not in _versions({'takportal': info})['takportal']


def test_a_module_that_is_not_installed_gets_no_flag():
    info = {'version': '2.1.7', 'update_available': True, 'latest': '2.1.8', 'channel': 'release'}
    assert 'takportal' not in _versions({'takportal': info}, installed=[])


def test_the_console_card_shows_the_red_security_flag_with_escaped_text():
    m = re.search(r"if\(d\.security_update\)(.*?)\n", CONSOLE)
    assert m, 'console card JS does not read d.security_update'
    line = m.group(1)
    assert 'escapeHtml(d.security_update)' in line and 'Security update' in line and 'var(--red)' in line
    assert 'innerHTML' not in line


def test_the_takportal_page_says_security_update_beside_the_available_version():
    assert 'portal_security_update' in APP
    assert TAKPORTAL.count('{% if portal_security_update %}') == TAKPORTAL.count('v{{ portal_latest }} available')
    assert 'security update</span>' in TAKPORTAL
