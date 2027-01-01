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
"""TAK Server 5.8 build 105 keeps CloudTAK at 14.21.12 (ops #1523, Dec 31, 2026).

CloudTAK 14.22.x ships node-tak 12.54.0. Its Files.config() asks /Marti/api/files/config first and falls back to
/files/api/config only on a 404. TAK 105 answers 400, so the first-run PATCH /api/server fails on a fresh Deploy.
14.21.12 (node-tak 12.48.0) uses the old path. Every other TAK build keeps CLOUDTAK_MAX_VERSION.

Red on the base: the guard does not exist there (the functions are missing and the pick stays 14.22.4).
app.py cannot be imported in a test, so the functions are cut out of it (same way as test_cloudtak_max_version_ops1523.py).
"""

import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_cloudtak_max_version_ops1523 as base  # noqa: E402

RELEASES = base.RELEASES


def _pick(monkeypatch, tak, use_cache=False):
    ns = base._ns(tak=tak)
    base._api_returns(monkeypatch, RELEASES)
    return ns, ns['_get_cloudtak_latest_release_tag'](use_cache=use_cache)


@pytest.mark.parametrize('tak', ['5.8-RELEASE105', '5.8-RELEASE-105', 'takserver_5.8-RELEASE105_all.deb', 'takserver-5.8-RELEASE105.noarch'])
def test_tak_105_is_held_at_14_21_12(monkeypatch, tak):
    ns, tag = _pick(monkeypatch, tak)
    assert tag == 'v14.21.12'
    assert ns['_get_cloudtak_target_release_tag'](use_cache=False) == 'v14.21.12'
    assert ns['_get_cloudtak_target_release_tag'](use_cache=False, allow_fallback=False) == 'v14.21.12'


@pytest.mark.parametrize('tak', ['5.8-RELEASE116', '5.8-RELEASE104', '5.8-RELEASE106', '5.8-RELEASE1050', '5.8-RELEASE10',
                                 '5.9-RELEASE105', '5.7-RELEASE105', '15.8-RELEASE105', '5.7-RELEASE43', 'hardened-5.8-RELEASE75',
                                 '', 'garbage'])
def test_every_other_tak_build_keeps_the_normal_ceiling(monkeypatch, tak):
    ns, tag = _pick(monkeypatch, tak)
    assert tag == 'v14.22.4'
    assert ns['_tak_build_is_5_8_105'](tak) is False


def test_unreadable_tak_server_never_blocks_a_deploy(monkeypatch):
    ns = base._ns()

    def boom():
        raise OSError('dpkg-query broke')
    ns['_get_takserver_version_info'] = boom
    base._api_returns(monkeypatch, RELEASES)
    assert ns['_cloudtak_max_version']() == base._top_level('CLOUDTAK_MAX_VERSION')
    assert ns['_get_cloudtak_latest_release_tag'](use_cache=False) == 'v14.22.4'


def test_git_fallback_holds_the_guard_too(monkeypatch):
    ns = base._ns(tak='5.8-RELEASE105')
    base._api_refuses(monkeypatch)
    ns['subprocess'].run = staticmethod(lambda argv, **kw: base._Proc(base.LS_REMOTE))
    assert ns['_cloudtak_latest_tag_from_git']() == 'v14.21.12'
    assert ns['_get_cloudtak_latest_release_tag'](use_cache=False) == 'v14.21.12'


def test_a_cached_14_22_4_is_not_served_after_the_box_turns_out_to_be_105(monkeypatch):
    ns = base._ns(tak='')
    base._api_returns(monkeypatch, RELEASES)
    assert ns['_get_cloudtak_latest_release_tag'](use_cache=False) == 'v14.22.4'
    assert ns['_get_cloudtak_latest_release_tag'](use_cache=True) == 'v14.22.4'      # the cache answers
    ns['_get_takserver_version_info'] = lambda: {'version': '5.8-RELEASE105'}       # TAK 105 is installed now
    assert ns['_get_cloudtak_latest_release_tag'](use_cache=True) == 'v14.21.12'


def test_stale_cache_above_the_ceiling_is_not_used_when_lookups_fail(monkeypatch):
    ns = base._ns(tak='')
    base._api_returns(monkeypatch, RELEASES)
    assert ns['_get_cloudtak_latest_release_tag'](use_cache=False) == 'v14.22.4'
    ns['_get_takserver_version_info'] = lambda: {'version': '5.8-RELEASE105'}
    base._api_refuses(monkeypatch)
    ns['subprocess'].run = staticmethod(lambda argv, **kw: base._Proc('', 128))
    assert ns['_get_cloudtak_latest_release_tag'](use_cache=False) is None   # not the 14.22.4 in the cache


def test_the_offline_pin_is_under_the_105_ceiling():
    pin = tuple(int(x) for x in base._top_level('CLOUDTAK_VETTED_RELEASE').split('.'))
    ceil = tuple(int(x) for x in base._top_level('CLOUDTAK_MAX_VERSION_TAK105').split('.'))
    assert pin <= ceil <= tuple(int(x) for x in base._top_level('CLOUDTAK_MAX_VERSION').split('.'))
    # never inside GHSA-h89j-98gw-5vh3 (v14.18.0 to v14.21.8)
    assert not ((14, 18, 0) <= ceil <= (14, 21, 8))


def test_card_on_105_offers_no_downgrade_and_names_14_21_12(monkeypatch):
    ns = base._ns('14.22.4', tak='5.8-RELEASE105')
    base._api_returns(monkeypatch, RELEASES)
    monkeypatch.setattr(base.os.path, 'isdir', lambda p: False)
    info = ns['_get_cloudtak_version_info']()
    assert info['version'] == '14.22.4' and info['latest'] == '14.21.12'
    assert info['update_available'] is False          # a configured box is never moved down


def test_card_on_105_from_14_5_2_offers_14_21_12(monkeypatch):
    ns = base._ns('14.5.2', tak='5.8-RELEASE105')
    base._api_returns(monkeypatch, RELEASES)
    monkeypatch.setattr(base.os.path, 'isdir', lambda p: False)
    info = ns['_get_cloudtak_version_info']()
    assert info['latest'] == '14.21.12' and info['update_available'] is True


def test_console_page_says_it_in_plain_words():
    on = base._ns(tak='5.8-RELEASE105')['_cloudtak_guard_note']()
    assert '14.21.12' in on and '5.8 build 105' in on and '14.22.4' in on
    assert 'different host' in on                      # the remote TAK Server gap is said, not hidden
    assert base._ns(tak='5.8-RELEASE116')['_cloudtak_guard_note']() == ''
    assert base._ns(tak='')['_cloudtak_guard_note']() == ''
    app = base.APP
    assert "cloudtak_guard_note=_cloudtak_guard_note()" in app
    html = (base.REPO / 'templates' / 'cloudtak.html').read_text(encoding='utf-8')
    assert '{% if cloudtak_guard_note %}' in html and '{{ cloudtak_guard_note }}' in html
