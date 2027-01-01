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
"""The /handset-upload Caddy exception (MeshRelay v4.25.0, body cam videos from a handset).

A handset sends a recording with PUT /handset-upload and a one-time token. It has no session, so
that one request skips forward_auth. This file tests the text the module writes. How Caddy reads
it, and long bodies with pauses, are in docs/PLATFORM_REFERENCE.md."""

import importlib.util
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


S = _load('test_meshrelay_setup_shared_site', 'tests/test_meshrelay_setup_ops2484.py')
D, M = S.D, S.M
BLOCK = [f'{M.UPLOAD_MATCHER} {{', 'method PUT', 'path /handset-upload', '}',
         f'handle {M.UPLOAD_MATCHER} {{', S.WEB, '}']


def _site(authentik=True, **kw):
    lines = []
    M.append_caddy_vhost(lines, 'mr.example.test', authentik, S.AK, S.STRIP,
                         lambda url: lines.append('        RESCUE'), 'https://mr.example.test/', S.FA, **kw)
    return lines


def _skips_sign_on(method, path, **kw):
    """Does this request match an exception written before forward_auth, read as Caddy reads it?"""
    before = '\n'.join(_site(**kw)).split(f'forward_auth {S.AK} {{')[0]
    for body in S._defs(before).values():
        d = dict(ln.split(None, 1) for ln in body.strip().splitlines() for ln in [ln.strip()])
        if 'method' in d and method not in d['method'].split():
            continue
        if any(path.startswith(p[:-1]) if p.endswith('*') else path == p for p in d['path'].split()):
            return True
    return False


@pytest.mark.parametrize('tag,expected', [
    ('v4.16.0', False), ('v4.23.1', False), ('v4.24.0', False), ('v4.24.9', False),
    ('v4.25.0', True), ('v4.25.1', True), ('v4.26.0', True), ('v5.0.0', True),
    (M.UNKNOWN_TAG, False), ('', False), (None, False), ('main', False),
])
def test_only_a_version_that_takes_uploads_gets_the_block(tag, expected):
    assert M.handset_upload_ok({}, tag) is expected


def test_without_it_the_site_is_unchanged():
    assert '\n'.join(_site()) == S.TODAY
    assert '\n'.join(_site(upload=False)) == S.TODAY
    old = _site(enroll=True, setup=True)
    new = _site(enroll=True, setup=True, upload=True)
    assert 'handset' not in '\n'.join(old)
    at = next(i for i, ln in enumerate(new) if 'body cam videos' in ln)
    assert [ln.strip() for ln in new[at + 1:at + 1 + len(BLOCK)]] == BLOCK
    assert new[:at] + new[at + 1 + len(BLOCK):] == old          # that block and nothing else


def test_the_exception_comes_after_the_header_strip_and_before_forward_auth():
    lines = [ln.strip() for ln in _site(upload=True)]
    assert (lines.index(S.STRIP) < lines.index(BLOCK[0]) < lines.index(BLOCK[4])
            < lines.index(f'forward_auth {S.AK} {{'))


def test_without_authentik_the_site_stays_a_503():
    text = '\n'.join(_site(authentik=False, enroll=True, setup=True, upload=True))
    assert ' 503' in text and 'reverse_proxy' not in text and 'handset' not in text


def test_exactly_one_request_skips_the_sign_on():
    every = {'enroll': True, 'setup': True, 'upload': True}
    assert _skips_sign_on('PUT', '/handset-upload', **every)
    assert not _skips_sign_on('PUT', '/handset-upload', enroll=True, setup=True)
    for method in ('GET', 'HEAD', 'POST', 'DELETE', 'PATCH', 'OPTIONS'):
        assert not _skips_sign_on(method, '/handset-upload', **every), method
    for path in ('/', '/handset-upload/', '/handset-upload/x', '/handset-uploads', '/api/users',
                 '/api/my-agency/handsets/video', '/api/my-agency/handsets/video/fetch',
                 '/api/my-agency/handsets/video/file/abc', '/api/my-agency/handsets/people',
                 '/api/my-agency/handsets/assign', '/api/my-agency/callsign', '/api/adhoc-groups',
                 '/login.html', '/ws/dispatch'):
        for method in ('GET', 'PUT', 'POST'):
            assert not _skips_sign_on(method, path, **every), (method, path)


def test_nothing_limits_the_body_or_takes_the_token_away():
    text = '\n'.join(_site(enroll=True, setup=True, upload=True))
    assert not re.search(r'request_body|request_buffers|max_size|timeout|Authorization', text)


def test_the_caller_hands_in_the_installed_version():
    i = S.APP.index('mod_registry.meshrelay.append_caddy_vhost(')
    assert 'upload=mod_registry.meshrelay.handset_upload_ok(' in S.APP[i:S.APP.index('\n\n', i)]


def test_the_unit_sets_no_upload_address_and_the_recordings_stay_in_the_data_folder():
    """The app's default folder is `handset_video` in its working directory, and its default address
    is the one the admin's browser uses."""
    unit = M.unit_text()
    assert f'WorkingDirectory={M.DATA_DIR}' in unit and f'ReadWritePaths={M.DATA_DIR}' in unit
    assert 'MESHRELAY_HANDSET' not in unit and 'handset' not in M.seed_config_text()


@pytest.mark.parametrize('previous,after', [('v4.23.1', 'v4.23.1'), (None, M.UNKNOWN_TAG)])
def test_update_opens_the_path_and_rollback_closes_it(monkeypatch, previous, after):
    web = D._pin(monkeypatch, 'v4.23.1')
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    monkeypatch.setattr(M, 'time', D.types.SimpleNamespace(sleep=lambda s: None))
    monkeypatch.setattr(M, '_selinux_enforcing', lambda: False)
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    b, seen = D.Box(web), []
    ctx = b.ctx()
    ctx['generate_caddyfile'] = lambda s: seen.append(M.handset_upload_ok(s, s['meshrelay']['tag']))
    ctx['_caddy_reload'] = lambda plog=None: True
    M.deploy(ctx, {'running': True, 'complete': False, 'error': False, 'log': []}, {})
    assert seen == [False]
    D._pin(monkeypatch, 'v4.25.0', web)
    r = M.update(ctx, plog=lambda m: None)
    assert r.get('success'), r
    assert seen == [False, True]
    if previous is None:
        b.settings['meshrelay'].pop('previous')
    M.rollback(ctx, plog=lambda m: None)
    assert b.settings['meshrelay']['tag'] == after and seen == [False, True, False]
