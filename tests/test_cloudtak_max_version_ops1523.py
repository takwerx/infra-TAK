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
"""infra-TAK holds CloudTAK at 14.22.4, the newest version tested (ops #1523).

CloudTAK 14.6.0 (Nov 30, 2026) added "Go Live" (a personal stream from a phone). It was held back
while Go Live could not publish on our stack and the camera link stayed on the position report after
"Stop Streaming". Go Live now goes through Caddy and port 8189 (ops #1813) and upstream fixed Stop,
so Deploy and the Update button took up to 14.10.0 (tested Dec 7, 2026). Dec 24, 2026: the ceiling moved to
14.21.12 because the CloudTAK security fixes (GHSA-fw4q-9p2x-mxvg in 14.20.4, GHSA-8fg2-h3h3-r2hr in 14.21.1) exist
only in newer versions. Dec 28, 2026: the ceiling moved to 14.22.2 (a security hardening release; 14.21.13 does not build).
Dec 29, 2026: it moved to 14.22.3 (handlebars swapped for the hardened @tak-ps/handlebars 4.8.0).
Dec 30, 2026: it moved to 14.22.4 (a Layer token with only mission:read could read a Mission's features, logs and archive;
an outgoing Layer filter whose query fails now withholds the feature; the P12 password leaves the openssl command line).
It is NOT 14.21.3: GHSA-h89j-98gw-5vh3 (stored XSS through a Basemap attribution plus a blob
route that serves an uploaded file as a same-origin script) affects v14.18.0 to v14.21.8 and is fixed in 14.21.9.
The ceiling must never sit inside that range. Newer releases stay out until the same tests pass for them.

Without the ceiling the lookup returns the newest release, so every test below that names v14.22.4
fails on the base code. A box that already runs a newer CloudTAK (it holds forward-only database
migrations) is never moved back: the version card shows no update and the never-downgrade guards
end Update and Deploy with "newer than the version we test".

app.py cannot be imported in a test, so the functions are cut out of it.
"""

import ast
import io
import json
import os
import pathlib
import re
import subprocess
import urllib.request

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_FUNCS = {'_get_cloudtak_latest_release_tag', '_cloudtak_latest_tag_from_git',
          '_get_cloudtak_target_release_tag', '_cloudtak_newest_allowed_tag',
          '_get_cloudtak_version_info', '_cloudtak_tag_for_minio_store', '_cloudtak_needs_minio_hop',
          '_cloudtak_tag_major', '_cloudtak_minio_hop_tag', '_cloudtak_version_is_newer',
          '_tak_build_is_5_8_105', '_cloudtak_max_version', '_cloudtak_guard_note'}


def _top_level(name):
    for node in ast.parse(APP).body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f'{name} not found in app.py')


def _ns(installed=None, tak=''):
    """The lookup functions. `installed` is the CloudTAK version the box runs (None: no CloudTAK).
    `tak` is the TAK Server package version on this host ('' = none; ops #1523 guard for 5.8-RELEASE105)."""
    tree = ast.parse(APP)
    body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in _FUNCS]
    assert {n.name for n in body} == _FUNCS
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        text = ' '.join(argv) if isinstance(argv, list) else str(argv)
        if 'ps' in text and 'docker' in text:
            return _Proc('abc123\n' if installed else '', 0)
        if 'exec' in text:
            return _Proc(installed or '', 0)
        return _Proc('', 128)

    ns = {'re': re, 'json': json, 'os': os,
          'subprocess': type('S', (), {'run': staticmethod(fake_run), 'TimeoutExpired': Exception}),
          'CLOUDTAK_VETTED_RELEASE': _top_level('CLOUDTAK_VETTED_RELEASE'),
          'CLOUDTAK_MAX_MAJOR': _top_level('CLOUDTAK_MAX_MAJOR'),
          # Tolerant on purpose: on the base code the constant does not exist, and the tests must
          # then fail on the behaviour (14.6.0 offered), not on a missing name.
          'CLOUDTAK_MAX_VERSION': _top_level('CLOUDTAK_MAX_VERSION') if 'CLOUDTAK_MAX_VERSION' in APP else '99.0.0',
          'CLOUDTAK_MINIO_HOP_MAJOR': 13,
          'CLOUDTAK_MAX_VERSION_TAK105': _top_level('CLOUDTAK_MAX_VERSION_TAK105'),
          '_get_takserver_version_info': lambda: {'version': tak},
          'load_settings': lambda: {'update_channel': 'main'},
          '_sudo_wrap': lambda argv: argv,
          '_cloudtak_release_cache': {'tag': None, 'ts': 0}}
    exec(compile(ast.Module(body=body, type_ignores=[]), 'app.py', 'exec'), ns)
    return ns


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _Proc:
    def __init__(self, out, rc=0):
        self.stdout, self.returncode, self.stderr = out, rc, ''


# What GitHub could say once a release newer than the ceiling is out. Newest first, as GitHub sends it.
RELEASES = [
    {'tag_name': 'v14.23.0', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.22.5', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.22.4', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.22.3', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.22.2', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.22.1', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.22.0', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.21.13', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.21.12', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.21.10', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.21.9', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.21.3', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.21.2', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.21.1', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.20.4', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.17.4', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.10.0', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.9.0', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.5.2', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.5.1', 'draft': False, 'prerelease': False},
    {'tag_name': 'v14.1.1', 'draft': False, 'prerelease': False},
    {'tag_name': 'v13.128.0', 'draft': False, 'prerelease': False},
]

LS_REMOTE = '\n'.join('x\trefs/tags/' + t for t in
                      ['v13.128.0', 'v14.1.1', 'v14.5.1', 'v14.5.2', 'v14.9.0', 'v14.10.0', 'v14.17.4', 'v14.20.4',
                       'v14.21.1', 'v14.21.2', 'v14.21.3', 'v14.21.9', 'v14.21.10', 'v14.21.12', 'v14.21.13', 'v14.22.0', 'v14.22.1', 'v14.22.2', 'v14.22.3', 'v14.22.4', 'v14.22.5', 'v14.23.0', 'nightly'])


def _api_returns(monkeypatch, payload):
    monkeypatch.setattr(urllib.request, 'urlopen',
                        lambda req, timeout=None: _Resp(json.dumps(payload).encode()))


def _api_refuses(monkeypatch):
    """GitHub's API refuses us; `git ls-remote` is the second source."""
    def boom(req, timeout=None):
        raise OSError('HTTP Error 403: rate limit exceeded')
    monkeypatch.setattr(urllib.request, 'urlopen', boom)


def test_ceiling_is_14_21_10_and_under_the_major_cap():
    assert _top_level('CLOUDTAK_MAX_VERSION') == '14.22.4'
    # the security fixes: events-worker file read and URL fetch (14.20.4), private basemap data (14.21.1)
    assert tuple(int(x) for x in _top_level('CLOUDTAK_MAX_VERSION').split('.')) >= (14, 21, 1)
    ceiling = tuple(int(x) for x in _top_level('CLOUDTAK_MAX_VERSION').split('.'))
    # GHSA-h89j-98gw-5vh3 (Basemap attribution XSS + blob served as script): v14.18.0 to v14.21.8 are affected.
    # Compared as numbers, so 14.22.4 is above 14.21.9 (a text compare would put it below).
    assert ceiling >= (14, 21, 9)
    assert not ((14, 18, 0) <= ceiling <= (14, 21, 8))
    assert ceiling[0] <= _top_level('CLOUDTAK_MAX_MAJOR')
    # the offline pin must stay under the ceiling, or an offline Deploy would install above it
    pin = tuple(int(x) for x in _top_level('CLOUDTAK_VETTED_RELEASE').split('.'))
    assert pin <= ceiling


def test_release_list_never_gives_a_release_above_the_ceiling(monkeypatch):
    ns = _ns()
    _api_returns(monkeypatch, RELEASES)
    assert ns['_get_cloudtak_latest_release_tag'](use_cache=False) == 'v14.22.4'
    assert ns['_cloudtak_release_cache']['tag'] == 'v14.22.4'


def test_git_fallback_never_gives_a_release_above_the_ceiling(monkeypatch):
    ns = _ns()
    _api_refuses(monkeypatch)
    ns['subprocess'].run = staticmethod(lambda argv, **kw: _Proc(LS_REMOTE))
    assert ns['_cloudtak_latest_tag_from_git']() == 'v14.22.4'
    assert ns['_get_cloudtak_latest_release_tag'](use_cache=False) == 'v14.22.4'


def test_deploy_and_update_targets_are_14_21_10(monkeypatch):
    ns = _ns()
    _api_returns(monkeypatch, RELEASES)
    assert ns['_get_cloudtak_target_release_tag'](use_cache=False) == 'v14.22.4'
    assert ns['_get_cloudtak_target_release_tag'](use_cache=False, allow_fallback=False) == 'v14.22.4'


def test_a_later_14_21_patch_and_14_22_x_stay_out_until_the_ceiling_is_raised():
    pick = _ns()['_cloudtak_newest_allowed_tag']
    assert pick(['v14.23.0', 'v14.22.5', 'v14.22.4', 'v14.22.3', 'v14.22.1', 'v14.21.2', 'v14.21.1', 'v14.10.0']) == 'v14.22.4'
    assert pick(['v14.22.5', 'v14.22.4', 'v14.22.3', 'v14.21.9']) == 'v14.22.4'
    # 14.22.4 sorts above 14.21.12 and 14.21.9 as a number (a text compare gets this wrong)
    assert pick(['v14.21.9', 'v14.22.4', 'v14.21.12', 'v14.21.2']) == 'v14.22.4'
    # 14.22.4 missing from the list: the next one down
    assert pick(['v14.23.0', 'v14.22.3', 'v14.22.2']) == 'v14.22.3'
    assert pick(['v14.23.0', 'v14.22.2', 'v14.22.1']) == 'v14.22.2'
    assert pick(['v14.23.0', 'v14.22.1', 'v14.22.0']) == 'v14.22.1'
    assert pick(['v14.23.0', 'v14.21.9', 'v14.21.3']) == 'v14.21.9'
    assert pick(['v14.23.0', 'v14.21.2', 'v14.21.1']) == 'v14.21.2'
    assert pick(['v14.23.0', 'v14.23.1', 'v15.0.0']) is None
    # older releases still count: a box is never skipped past what we tested
    assert pick(['v14.23.0', 'v14.5.1', 'v13.128.0']) == 'v14.5.1'


def test_the_13_stop_for_an_old_minio_box_is_not_changed(monkeypatch):
    ns = _ns()
    _api_returns(monkeypatch, RELEASES)
    assert ns['_cloudtak_tag_for_minio_store']('v14.22.4', True) == ('v13.128.0', True)
    assert ns['_cloudtak_tag_for_minio_store']('v14.22.4', False) == ('v14.22.4', False)


# --- what the console shows on each kind of box -------------------------------------------------

def _card(monkeypatch, installed):
    ns = _ns(installed)
    _api_returns(monkeypatch, RELEASES)
    monkeypatch.setattr(os.path, 'isdir', lambda p: False)
    return ns['_get_cloudtak_version_info']()


def test_box_on_14_23_0_is_not_offered_a_downgrade(monkeypatch):
    info = _card(monkeypatch, '14.23.0')
    assert info['version'] == '14.23.0'
    assert info['latest'] == '14.22.4'
    assert info['update_available'] is False


def test_box_on_14_5_2_the_old_pin_is_offered_14_21_2(monkeypatch):
    info = _card(monkeypatch, '14.5.2')
    assert info['latest'] == '14.22.4' and info['update_available'] is True


def test_box_on_14_1_1_is_offered_14_21_2(monkeypatch):
    info = _card(monkeypatch, '14.1.1')
    assert info['latest'] == '14.22.4' and info['update_available'] is True


def test_box_on_13_x_is_offered_14_21_2(monkeypatch):
    info = _card(monkeypatch, '13.128.0')
    assert info['latest'] == '14.22.4' and info['update_available'] is True


def test_box_on_14_7_0_is_offered_14_21_2(monkeypatch):
    # boxes that went to 14.6.x or 14.7.0 by hand move forward, never back
    info = _card(monkeypatch, '14.7.0')
    assert info['latest'] == '14.22.4' and info['update_available'] is True


def test_box_on_14_21_12_is_offered_14_22_2(monkeypatch):
    # the pin of the release before this one: Update moves it to the new ceiling
    info = _card(monkeypatch, '14.21.12')
    assert info['latest'] == '14.22.4' and info['update_available'] is True


def test_box_on_14_22_3_is_offered_14_22_4(monkeypatch):
    # the pin of the release before this one: Update moves it to the new ceiling
    info = _card(monkeypatch, '14.22.3')
    assert info['latest'] == '14.22.4' and info['update_available'] is True


def test_box_on_14_22_4_is_current(monkeypatch):
    info = _card(monkeypatch, '14.22.4')
    assert info['latest'] == '14.22.4' and info['update_available'] is False


def test_never_downgrade_guard_stops_update_and_deploy_on_a_newer_box():
    # Update and local/remote Deploy all call this with the running version and the target tag
    is_newer = _ns()['_cloudtak_version_is_newer']
    assert is_newer('14.23.0', 'v14.22.4') is True
    assert is_newer('14.22.5', 'v14.22.4') is True
    assert is_newer('14.22.4', 'v14.22.4') is False
    assert is_newer('14.22.3', 'v14.22.4') is False
    assert is_newer('14.21.12', 'v14.22.4') is False
    assert is_newer('14.5.2', 'v14.22.4') is False
    assert is_newer('', 'v14.22.4') is False
    guarded = [m.start() for m in re.finditer(r'_cloudtak_version_is_newer\(', APP)]
    assert len(guarded) >= 3  # the definition and the two Deploy calls
    assert 'is newer than the version we test' in APP
