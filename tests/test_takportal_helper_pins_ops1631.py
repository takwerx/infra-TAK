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
"""TAK Portal marketplace helper version 11 is pinned; version 10 is not (ops #1631).

Helper version 10 (TAK Portal 2.1.0 and 2.1.1, sha256 52bf1a50...) runs `git -C <CloudTAK checkout>
-c safe.directory='*' ls-files` as ROOT in the checkout the portal's SSH user owns. Git runs the program
named in that repo's own .git/config (core.fsmonitor), so a taken-over portal went from the portal user
to root through `rm-plugin`. Helper version 11 (TAK Portal main 2b21127, sha256 77220d3a...) runs git as
the owner of .git (setpriv, env -i) and no longer follows links in the plugin folders.

The broker installs a helper as root only when its sha256 is on TAKPORTAL_HELPER_SHA256. This file
checks the list, the grant decision, and (as root, in CI only) what the helper really does.

Fixtures are the exact upstream files (AGPL-3.0, same as this repo):
  takportal-marketplace-helper-v11-77220d3a        TAK Portal main 2b21127, pinned
  takportal-marketplace-helper-v10-52bf1a50        TAK Portal 2.1.0 / 2.1.1, NOT pinned (git as root)
  takportal-marketplace-helper-v11draft-d81cc43c   an earlier build that also printed version 11, NOT pinned
"""

import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
FIX = REPO / 'tests' / 'fixtures'

SHA_V11 = '77220d3afaaabef5bbbf31a716afc8372438fa84fd06bc2fb993e4ae4aa58c77'
SHA_V11_DRAFT_PREFIX = 'd81cc43c'
SHA_V10_PREFIX = '52bf1a50'
SHA_2039 = '11b953ada3cfe5dad8c37ec599fa759449841e8afef9ff7de7aeef025e00bd30'
OLDER_PINNED = (
    'c240a12aa8978e106c94c0303a0e116f3e08dff0ba7c6a9273c0422ad92e3bb4',   # 2.0.19-2.0.22
    '4d093f4b834bda8ad712c5df4155929dd9b40f4d14ecded0cdd01b84d14c4559',   # 2.0.29/2.0.30
    '0eb07556d0d3618574ce4b135bf8866fca269c053c67f61c8e0ad97defa26cb6',   # 2.0.31
    '5996839d6d663e3f1c6230a7d64c8f2580e8776b6be1ee708e9f02eec8b86d58',   # 2.0.32
    'd6e9238bbc09f6dda594f5e365b3daaf32a225a42f1bf0ad46201a4dc794ac04',   # 2.0.33
    '4dfeacd03abfb6c3b41add51936255e48fdf370988891d0b65f66ac5db4234e3',   # 2.0.34 to 2.0.38
    SHA_2039,                                                            # 2.0.39 and later 2.0.x (version 5)
)


@pytest.fixture()
def b():
    spec = importlib.util.spec_from_file_location('takwerx_broker_t1631', REPO / 'broker' / 'takwerx_broker.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _fx(name):
    return (FIX / name).read_bytes()


def _v11():
    return _fx('takportal-marketplace-helper-v11-77220d3a')


def _v10():
    return _fx('takportal-marketplace-helper-v10-52bf1a50')


def _v5():
    return _fx('takportal-marketplace-helper-2.0.39')


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _portal(tmp_path, monkeypatch, b, version, helper):
    home = tmp_path / 'home'
    d = home / 'TAK-Portal'
    (d / 'host-helpers').mkdir(parents=True, exist_ok=True)
    (d / 'package.json').write_text(json.dumps({'version': version}))
    (d / 'host-helpers' / 'marketplace-helper').write_bytes(helper)
    monkeypatch.setattr(b.pwd, 'getpwnam', lambda u: type('P', (), {'pw_dir': str(home)})())


def test_fixtures_are_the_upstream_files():
    assert _sha(_v11()) == SHA_V11
    assert _sha(_v10()).startswith(SHA_V10_PREFIX)
    assert _sha(_fx('takportal-marketplace-helper-v11draft-d81cc43c')).startswith(SHA_V11_DRAFT_PREFIX)
    assert b'HELPER_VERSION=11' in _v11()
    assert b'HELPER_VERSION=10' in _v10()


def test_v11_helper_hash_is_pinned(b):
    assert SHA_V11 in b.TAKPORTAL_HELPER_SHA256


def test_older_reviewed_hashes_stay_pinned_and_nothing_else_got_pinned(b):
    for h in OLDER_PINNED:
        assert h in b.TAKPORTAL_HELPER_SHA256
    assert set(b.TAKPORTAL_HELPER_SHA256) == set(OLDER_PINNED) | {SHA_V11}


def test_v10_helper_stays_unpinned(b):
    # It runs git as root in a user-owned checkout. Pinning it again would hand the portal user root.
    assert _sha(_v10()) not in b.TAKPORTAL_HELPER_SHA256


def test_earlier_v11_draft_stays_unpinned(b):
    draft = _fx('takportal-marketplace-helper-v11draft-d81cc43c')
    assert _sha(draft) not in b.TAKPORTAL_HELPER_SHA256


# --- git may only run as the owner of the repo -------------------------------------------------

_GIT_CALL = re.compile(r'(^|[\s;&|(`$])git\s+(-C|-c|--|ls-files|status|rev-parse|config|log|diff)\b')


def _git_calls_outside_run_as_owner(text):
    """Lines of a helper script that start git without going through run_as_owner_of."""
    bad = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith('#') or 'command -v git' in s:
            continue
        if _GIT_CALL.search(s) and 'run_as_owner_of' not in s:
            bad.append(s)
    return bad


def test_v11_runs_git_only_through_run_as_owner_of():
    text = _v11().decode()
    assert _git_calls_outside_run_as_owner(text) == []
    # the wrapper really drops to the owner and clears the environment
    body = text.split('run_as_owner_of() {', 1)[1].split('\n}\n', 1)[0]
    assert 'setpriv --reuid=' in body and '--clear-groups' in body
    assert 'env -i' in body and 'GIT_CONFIG_NOSYSTEM=1' in body


def test_the_guard_flags_version_10_which_runs_git_as_root():
    # Proof the check can fail: the same scan on the version 10 file finds the root git call.
    assert _git_calls_outside_run_as_owner(_v10().decode()) != []


def test_v11_never_deletes_or_copies_by_checkout_path_name():
    # rm-plugin and install-plugin act on "./name" from inside a folder the helper entered itself.
    text = _v11().decode()
    rm = text.split('cmd_rm_plugin() {', 1)[1].split('\n}\n', 1)[0]
    inst = text.split('cmd_install_plugin() {', 1)[1].split('\n}\n', 1)[0]
    assert 'rm -rf "$target"' not in rm and 'rm -rf -- "./$dest"' in rm
    assert 'cp -a' not in inst and 'tar -cf -' in inst and 'tar -xf -' in inst


# --- what the broker does with each helper -------------------------------------------------------

def test_portal_with_the_v11_helper_gets_the_grant(b, tmp_path, monkeypatch):
    helper = _v11()
    _portal(tmp_path, monkeypatch, b, '2.1.2', helper)
    d = b._takportal_decide()
    assert d['variant'] == 'hardened'
    assert d['helper_bytes'] == helper
    assert d['helper_unreviewed'] is False and d['helper_reason'] == ''


def test_portal_2_1_1_with_the_v10_helper_is_refused(b, tmp_path, monkeypatch):
    _portal(tmp_path, monkeypatch, b, '2.1.1', _v10())
    d = b._takportal_decide()
    assert d['helper_bytes'] is None
    assert d['helper_unreviewed'] is True and 'not reviewed' in d['helper_reason']


def test_any_other_bytes_are_still_refused(b, tmp_path, monkeypatch):
    for tampered in (_v11() + b'\n# extra\n',
                     _v11().replace(b'--clear-groups', b'', 1),
                     _v11().replace(b'run_as_owner_of "$real/.git" ', b'', 1),
                     _fx('takportal-marketplace-helper-v11draft-d81cc43c')):
        _portal(tmp_path, monkeypatch, b, '2.1.2', tampered)
        d = b._takportal_decide()
        assert d['helper_bytes'] is None
        assert d['helper_unreviewed'] is True


def test_box_on_v5_moves_to_v11_when_the_portal_ships_it(b, monkeypatch):
    on_disk = {'data': _v5()}

    def fake_root_file_ok(path, want_sha256=None, want_bytes=None):
        if want_bytes is not None:
            return on_disk['data'] == want_bytes
        return _sha(on_disk['data']) in (want_sha256 or ())

    monkeypatch.setattr(b, '_root_file_ok', fake_root_file_ok)
    assert b._takportal_helper_ok()
    assert not b._takportal_helper_current({'helper_bytes': _v11()})
    on_disk['data'] = _v11()
    assert b._takportal_helper_current({'helper_bytes': _v11()})


def test_box_on_v5_with_a_v10_portal_keeps_the_v5_grant(b, tmp_path, monkeypatch):
    # 2.1.0 and 2.1.1: nothing moves, the grant stays on the pinned v5 helper.
    on_disk = {'data': _v5()}

    def fake_root_file_ok(path, want_sha256=None, want_bytes=None):
        if want_bytes is not None:
            return on_disk['data'] == want_bytes
        return _sha(on_disk['data']) in (want_sha256 or ())

    monkeypatch.setattr(b, '_root_file_ok', fake_root_file_ok)
    _portal(tmp_path, monkeypatch, b, '2.1.1', _v10())
    d = b._takportal_decide()
    assert d['helper_bytes'] is None
    assert b._takportal_helper_current(d)          # v5 is still "the pinned helper that is installed"
    assert b._takportal_helper_ok()


def test_rollback_to_a_list_without_v11_leaves_the_helper_out_of_the_grant(b, monkeypatch):
    # Known consequence, written down on purpose: an older console does not know v11. With v11 installed,
    # its grant has no helper line until the console (or the portal) moves forward again. Nothing is deleted.
    on_disk = {'data': _v11()}

    def fake_root_file_ok(path, want_sha256=None, want_bytes=None):
        if want_bytes is not None:
            return on_disk['data'] == want_bytes
        return _sha(on_disk['data']) in (want_sha256 or ())

    monkeypatch.setattr(b, '_root_file_ok', fake_root_file_ok)
    # same host-independent binary lookup as tests/test_takportal_sudoers_hardened_ops217.py
    monkeypatch.setattr(b, '_sudoers_safe_binaries', lambda name: {
        'cat': ['/usr/bin/cat'], 'tee': ['/usr/bin/tee'], 'bash': ['/usr/bin/bash'],
        'systemctl': ['/usr/bin/systemctl'], 'setpriv': ['/usr/bin/setpriv'], 'visudo': ['/usr/sbin/visudo'],
    }.get(name, []))
    # this release: v11 is known, so the grant carries the helper
    assert b._takportal_helper_ok()
    assert b.TAKPORTAL_HELPER in b._takportal_sudoers_text(user='takwerx', variant='hardened',
                                                         helper=b._takportal_helper_ok())
    # the older list: v11 is not known, so the grant has no helper line
    monkeypatch.setattr(b, 'TAKPORTAL_HELPER_SHA256', frozenset(OLDER_PINNED))
    assert not b._takportal_helper_ok()
    text = b._takportal_sudoers_text(user='takwerx', variant='hardened', helper=b._takportal_helper_ok())
    assert b.TAKPORTAL_HELPER not in text


# --- what the helper really does (root only; CI runner or a test VM) -----------------------------

SCRIPT = REPO / 'tests' / 'helper_behaviour_ops1631.sh'


def _can_run_as_root():
    if not sys.platform.startswith('linux'):
        return False
    if not (os.environ.get('GITHUB_ACTIONS') == 'true' or os.environ.get('INFRATAK_ROOT_HELPER_TESTS') == '1'):
        return False
    for tool in ('useradd', 'userdel', 'runuser', 'visudo', 'setpriv', 'git', 'tar', 'bash'):
        if shutil.which(tool) is None and not os.path.exists(f'/usr/sbin/{tool}'):
            return False
    if os.geteuid() == 0:
        return True
    return subprocess.run(['sudo', '-n', 'true'], capture_output=True).returncode == 0


def _run_helper_test(fixture):
    cmd = ['bash', str(SCRIPT), str(FIX / fixture)]
    if os.geteuid() != 0:
        cmd = ['sudo', '-n'] + cmd
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    return r.returncode, r.stdout + r.stderr


needs_root = pytest.mark.skipif(not _can_run_as_root(),
                                reason='root helper test: runs in CI or with INFRATAK_ROOT_HELPER_TESTS=1 on a scratch Linux box')


@needs_root
def test_v11_helper_passes_the_root_behaviour_test():
    rc, out = _run_helper_test('takportal-marketplace-helper-v11-77220d3a')
    assert rc == 0, out
    assert 'FAIL' not in out and 'T1 user-planted core.fsmonitor did not run as root' in out


@needs_root
def test_v10_helper_fails_the_same_test_with_root_running_the_users_program():
    rc, out = _run_helper_test('takportal-marketplace-helper-v10-52bf1a50')
    assert 'FAIL  T1 user-planted core.fsmonitor ran as ROOT' in out, out
    assert 'FAIL  T3a' in out and 'FAIL  T5b' in out, out


@needs_root
def test_v5_helper_fails_the_link_checks():
    rc, out = _run_helper_test('takportal-marketplace-helper-2.0.39')
    assert 'FAIL  T3a' in out and 'FAIL  T5b' in out, out
