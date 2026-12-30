# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Ryan Fridlich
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
"""The web guest Caddy exception (MeshRelay v4.17.0: /guest and /ws/guest).

A guest scans an event's QR code and talks from the browser, with no account. The page and its
WebSocket skip forward_auth; nothing else does. This file tests the text the module writes. The
paths the server really answers are in docs/PLATFORM_REFERENCE.md."""

import importlib.util
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


U = _load('test_meshrelay_upload_shared_site', 'tests/test_meshrelay_upload.py')
S, M = U.S, U.M
EVERY = {'enroll': True, 'setup': True, 'upload': True, 'guest': True}
BLOCK = [f'{M.GUEST_MATCHER} {{', 'method GET HEAD', 'path /guest /guest/*', '}',
         f'handle {M.GUEST_MATCHER} {{', S.WEB, '}',
         f'{M.GUEST_SOCKET_MATCHER} {{', 'method GET', 'path /ws/guest', '}',
         f'handle {M.GUEST_SOCKET_MATCHER} {{', S.WEB, '}']


@pytest.mark.parametrize('tag,expected', [
    ('v4.15.0', False), ('v4.16.9', False), ('v4.17.0', True), ('v4.23.1', True), ('v4.25.0', True),
    (M.UNKNOWN_TAG, False), ('', False), (None, False), ('main', False),
])
def test_only_a_version_with_the_page_gets_the_block(tag, expected):
    assert M.guest_page_ok({}, tag) is expected


def test_without_it_the_site_is_unchanged_and_with_it_only_this_block_is_new():
    assert '\n'.join(U._site(guest=False)) == S.TODAY
    old, new = U._site(enroll=True, setup=True, upload=True), U._site(**EVERY)
    assert 'guest' not in '\n'.join(old)
    at = next(i for i, ln in enumerate(new) if 'web guests' in ln)
    assert [ln.strip() for ln in new[at + 1:at + 1 + len(BLOCK)]] == BLOCK
    assert new[:at] + new[at + 1 + len(BLOCK):] == old


def test_the_exception_comes_after_the_header_strip_and_before_forward_auth():
    lines = [ln.strip() for ln in U._site(guest=True)]
    assert lines.index(S.STRIP) < lines.index(BLOCK[0]) < lines.index(BLOCK[11]) < lines.index(f'forward_auth {S.AK} {{')


def test_without_authentik_the_site_stays_a_503():
    text = '\n'.join(U._site(authentik=False, **EVERY))
    assert ' 503' in text and 'reverse_proxy' not in text and 'guest' not in text


@pytest.mark.parametrize('path', ['/guest', '/guest/guest.js', '/guest/guest-worklet.js', '/guest/guest.css',
                                  '/guest/logo.png', '/ws/guest'])
def test_everything_the_page_loads_skips_the_sign_on_with_get_only(path):
    assert U._skips_sign_on('GET', path, **EVERY)
    assert not U._skips_sign_on('GET', path, enroll=True, setup=True, upload=True)
    for method in ('POST', 'PUT', 'DELETE', 'PATCH', 'CONNECT'):
        assert not U._skips_sign_on(method, path, **EVERY), method


@pytest.mark.parametrize('path', ['/', '/guestx', '/guests', '/ws', '/ws/', '/ws/guest/', '/ws/guestx', '/ws/dispatch',
                                  '/api/guest-events', '/api/guest-events/channels', '/api/guest-events/agencies',
                                  '/api/users', '/dispatch', '/command', '/login.html'])
def test_nothing_near_it_skips_the_sign_on(path):
    for method in ('GET', 'HEAD', 'POST', 'PUT'):
        assert not U._skips_sign_on(method, path, **EVERY), method


def test_the_caller_hands_in_the_installed_version():
    i = S.APP.index('mod_registry.meshrelay.append_caddy_vhost(')
    assert 'guest=mod_registry.meshrelay.guest_page_ok(' in S.APP[i:S.APP.index('\n\n', i)]


def test_no_exception_depends_on_the_security_posture():
    """Hardened asks everybody who signs in at Authentik for MFA. These requests come from people and
    phones that are not in Authentik; which paths are open follows the installed version alone."""
    src = open(M.__file__, encoding='utf-8').read()
    for name in ('setup_page_ok', 'handset_upload_ok', 'guest_page_ok', 'append_caddy_vhost'):
        i = src.index(f'def {name}(')
        assert 'harden' not in src[i:src.index('\n\n\n', i)].lower(), name
