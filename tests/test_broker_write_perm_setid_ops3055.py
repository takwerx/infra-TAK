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
"""The broker `write` op refuses a setuid or setgid file mode (ops #3055).

The broker runs as root, so a file it creates is root-owned. A `perm` of 0o4755 on a
program the console wrote is a root shell. These tests check four layers:
  1. `_evaluate` (the ENFORCE verdict) denies the bad `perm` for every allowed path
  2. `_do_write`, `_atomic_replace` and `_tak_tree_write` refuse it too (permissive mode runs a
     WOULD-DENY write, and a direct caller must not get the bit either)
  3. a bad type is refused: int("2541") is 0o4755, and fchmod keeps only 12 bits
  4. the modes the console uses (0600, 0640, 0644, 0700, 0755) and "no perm" still work
"""

import base64
import importlib.util
import os
import pathlib
import stat

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops3055', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()

# Paths the broker allows a write to, one per kind of check it runs.
ALLOWED_PATHS = ['/opt/tak/certs/files/x', '/var/lib/takguard/x']
CONSOLE_MODES = [0o600, 0o640, 0o644, 0o700, 0o755]
SETID_MODES = [0o4755, 0o2755, 0o6755, 0o4000, 0o2000, 0o6000, 0o4711, 0o4555]
ODD_MODES = [0o14755, 0o10000, 0o777777, -1, -0o644, '2541', '0o4755', '644', 2541.0, 420.0, True, False, [0o644], {}]


def _req(path, perm, **extra):
    req = {'op': 'write', 'path': path, 'mode': 'w',
           'content_b64': base64.b64encode(b'#!/bin/sh\nid\n').decode(), 'perm': perm}
    req.update(extra)
    return req


# ---- 1. the ENFORCE verdict ---------------------------------------------------------------------------------

@pytest.mark.parametrize('path', ALLOWED_PATHS)
@pytest.mark.parametrize('perm', SETID_MODES)
def test_evaluate_denies_a_setuid_or_setgid_perm(path, perm):
    assert B._evaluate(_req(path, perm))[0] == 'DENY', (path, oct(perm))


@pytest.mark.parametrize('perm', ODD_MODES, ids=repr)
def test_evaluate_denies_a_perm_that_is_not_a_plain_mode(perm):
    assert B._evaluate(_req('/opt/tak/certs/files/x', perm))[0] == 'DENY', perm


@pytest.mark.parametrize('perm', SETID_MODES)
def test_evaluate_denies_the_bit_with_atomic_and_append(perm):
    assert B._evaluate(_req('/opt/tak/certs/files/x', perm, atomic=True))[0] == 'DENY'
    assert B._evaluate(_req('/opt/tak/certs/files/x', perm, mode='a'))[0] == 'DENY'


@pytest.mark.parametrize('perm', CONSOLE_MODES + [None])
@pytest.mark.parametrize('path', ALLOWED_PATHS)
def test_evaluate_allows_the_modes_the_console_uses(path, perm):
    req = _req(path, perm)
    if perm is None:
        del req['perm']
    assert B._evaluate(req)[0] == 'ALLOW', (path, perm)


# ---- 2. the write itself (permissive mode, and a direct caller) ------------------------------------------------

@pytest.mark.parametrize('perm', SETID_MODES)
def test_do_write_refuses_the_bit_and_writes_nothing(tmp_path, perm):
    target = tmp_path / 'prog'
    with pytest.raises(B.Denied):
        B._do_write(_req(str(target), perm))
    assert not target.exists()


@pytest.mark.parametrize('perm', SETID_MODES)
def test_do_write_leaves_an_existing_file_whole(tmp_path, perm):
    target = tmp_path / 'prog'
    target.write_text('keep me')
    os.chmod(target, 0o644)
    for extra in ({}, {'atomic': True}):
        with pytest.raises(B.Denied):
            B._do_write(_req(str(target), perm, **extra))
    assert target.read_text() == 'keep me' and stat.S_IMODE(target.stat().st_mode) == 0o644
    assert [p.name for p in tmp_path.iterdir()] == ['prog']        # no temp file left


@pytest.mark.parametrize('perm', SETID_MODES)
def test_atomic_replace_refuses_the_bit(tmp_path, perm):
    target = tmp_path / 'prog'
    with pytest.raises(B.Denied):
        B._atomic_replace(str(target), b'x', perm)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize('perm', SETID_MODES)
@pytest.mark.parametrize('atomic', [False, True])
def test_tak_tree_write_refuses_the_bit(tmp_path, monkeypatch, perm, atomic):
    monkeypatch.setattr(B, 'TAK_TREE_ROOT', str(tmp_path))
    opened = []
    monkeypatch.setattr(B, '_tak_tree_open_parent', lambda p: opened.append(p) or (_ for _ in ()).throw(AssertionError('opened')))
    with pytest.raises(B.Denied):
        B._tak_tree_write(str(tmp_path / 'prog'), b'x', perm=perm, atomic=atomic)
    assert opened == [] and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize('perm', ODD_MODES, ids=repr)
def test_do_write_refuses_a_perm_that_is_not_a_plain_mode(tmp_path, perm):
    target = tmp_path / 'prog'
    with pytest.raises(B.Denied):
        B._do_write(_req(str(target), perm))
    assert not target.exists()


# ---- 4. nothing the console does today is lost -----------------------------------------------------------------

@pytest.mark.parametrize('atomic', [False, True])
@pytest.mark.parametrize('perm', CONSOLE_MODES)
def test_do_write_still_sets_the_console_modes(tmp_path, perm, atomic):
    target = tmp_path / 'f'
    assert B._do_write(_req(str(target), perm, atomic=atomic)) == {'ok': True}
    assert stat.S_IMODE(target.stat().st_mode) == perm
    assert target.read_bytes() == b'#!/bin/sh\nid\n'


@pytest.mark.parametrize('perm', CONSOLE_MODES)
def test_do_write_still_sets_the_modes_on_an_existing_file(tmp_path, perm):
    target = tmp_path / 'f'
    target.write_text('old')
    os.chmod(target, 0o600)
    B._do_write(_req(str(target), perm))
    assert stat.S_IMODE(target.stat().st_mode) == perm and target.read_bytes() == b'#!/bin/sh\nid\n'


@pytest.mark.parametrize('atomic', [False, True])
def test_do_write_without_perm_is_unchanged(tmp_path, atomic):
    target = tmp_path / 'f'
    req = _req(str(target), None, atomic=atomic)
    del req['perm']
    assert B._do_write(req) == {'ok': True}
    assert target.read_bytes() == b'#!/bin/sh\nid\n'
    assert not stat.S_IMODE(target.stat().st_mode) & 0o6000


def test_the_sticky_bit_is_not_the_subject_of_this_change():
    # the ask is setuid and setgid; no console call site sets sticky, and on a file it does nothing
    assert B._write_perm(0o1644) == 0o1644
    assert B._write_perm(0o7777 & ~0o6000) == 0o1777


def test_write_perm_returns_none_for_none_and_the_int_otherwise():
    assert B._write_perm(None) is None
    assert B._write_perm(0) == 0
    assert [B._write_perm(m) for m in CONSOLE_MODES] == CONSOLE_MODES
