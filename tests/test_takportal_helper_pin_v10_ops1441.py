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
"""TAK Portal 2.1.0 / 2.1.1 marketplace helper (version 10) is pinned (ops #1441).

TAK Portal 2.1.x reads the CloudTAK token that this console mints through the helper's read-only
`cloudtak-api` verb. Versions 6 and 7 of the helper also had `self-install` (replace the root
helper with a staged copy), so they stayed unpinned; version 8 removed it. Version 10 is the file
in both 2.1.0 and 2.1.1. Until its hash is pinned a box on 2.1.x keeps the older helper, and the
portal cannot read the token (it still works with a pasted token).

The fixture is the exact file from the upstream tag (AGPL-3.0, same as this repo):
tests/fixtures/takportal-marketplace-helper-2.1.1.
"""

import hashlib
import importlib.util
import json
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
FIX = REPO / 'tests' / 'fixtures'

SHA_V10 = '52bf1a5060bdc6aca862a9cc0c8afe6d4e7ece9f99d3dc1f4078bb280688499a'
SHA_2039 = '11b953ada3cfe5dad8c37ec599fa759449841e8afef9ff7de7aeef025e00bd30'


@pytest.fixture()
def b():
    spec = importlib.util.spec_from_file_location('takwerx_broker_t1441h', REPO / 'broker' / 'takwerx_broker.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _helper():
    return (FIX / 'takportal-marketplace-helper-2.1.1').read_bytes()


def _portal(tmp_path, monkeypatch, b, version, helper):
    home = tmp_path / 'home'
    d = home / 'TAK-Portal'
    (d / 'host-helpers').mkdir(parents=True, exist_ok=True)
    (d / 'package.json').write_text(json.dumps({'version': version}))
    (d / 'host-helpers' / 'marketplace-helper').write_bytes(helper)
    monkeypatch.setattr(b.pwd, 'getpwnam', lambda u: type('P', (), {'pw_dir': str(home)})())


def test_fixture_is_the_upstream_file():
    assert hashlib.sha256(_helper()).hexdigest() == SHA_V10
    assert b'HELPER_VERSION=10\n' in _helper()


def test_version_10_hash_is_pinned_and_the_old_one_stays(b):
    assert SHA_V10 in b.TAKPORTAL_HELPER_SHA256
    assert SHA_2039 in b.TAKPORTAL_HELPER_SHA256


def test_the_pinned_file_has_no_self_install():
    # Versions 6 and 7 could replace the root helper with a staged copy. A pinned file must not.
    src = _helper().decode()
    assert 'self-install' not in src
    assert 'cmd_self_install' not in src
    assert 'SELF_INSTALL' not in src


def test_the_only_new_verb_is_the_read_only_cloudtak_api():
    new = _helper().decode()
    old = (FIX / 'takportal-marketplace-helper-2.0.39').read_text()

    def verbs(text):
        import re
        # The case arm at the bottom: `    verb)` lines.
        return set(re.findall(r'^    ([a-z][a-z-]+)\)\s*$|^    ([a-z][a-z-]+)\) cmd_', text, re.M))

    def flat(s):
        return {a or c for a, c in s}

    assert flat(verbs(new)) - flat(verbs(old)) == {'cloudtak-api'}
    assert not (flat(verbs(old)) - flat(verbs(new)))


def test_cloudtak_api_refuses_unsafe_files():
    # The reader only prints a root-owned, mode 0600 (or tighter) regular file under a chain of
    # root-owned directories with no links; it never prints on a refusal.
    src = _helper().decode()
    for needle in ('file is a link', 'file is not owned by root', 'file mode must be 0600 or tighter',
                   'unsafe directory chain', 'not a regular file', 'file changed while reading'):
        assert needle in src, needle


def test_portal_2_1_1_with_the_real_helper_gets_the_grant(b, tmp_path, monkeypatch):
    helper = _helper()
    _portal(tmp_path, monkeypatch, b, '2.1.1', helper)
    d = b._takportal_decide()
    assert d['variant'] == 'hardened'
    assert d['helper_bytes'] == helper
    assert d['helper_unreviewed'] is False and d['helper_reason'] == ''


def test_any_other_bytes_are_still_refused(b, tmp_path, monkeypatch):
    for tampered in (_helper() + b'\n# extra\n', _helper().replace(b'cloudtak-api', b'cloudtak-apx', 1),
                     b'#!/bin/bash\nrm -rf /\n'):
        _portal(tmp_path, monkeypatch, b, '2.1.1', tampered)
        d = b._takportal_decide()
        assert d['helper_bytes'] is None
        assert d['helper_unreviewed'] is True and 'not reviewed' in d['helper_reason']


def test_installed_version_5_helper_is_replaced_by_the_portals_version_10(b, monkeypatch):
    on_disk = {'data': (FIX / 'takportal-marketplace-helper-2.0.39').read_bytes()}

    def fake_root_file_ok(path, want_sha256=None, want_bytes=None):
        if want_bytes is not None:
            return on_disk['data'] == want_bytes
        return hashlib.sha256(on_disk['data']).hexdigest() in (want_sha256 or ())

    monkeypatch.setattr(b, '_root_file_ok', fake_root_file_ok)
    assert b._takportal_helper_ok()
    assert not b._takportal_helper_current({'helper_bytes': _helper()})
    on_disk['data'] = _helper()
    assert b._takportal_helper_ok()
    assert b._takportal_helper_current({'helper_bytes': _helper()})
