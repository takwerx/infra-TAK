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
"""A box that moved off root must be able to write ATLAS's renewal folder again.

A root console hands `secrets/renewal` to uid 1000 (the image's user). The move
to a non-root console re-owns `root:root` files only, so the folder stayed with
uid 1000: every update logged `Operation not permitted`, left a superuser API
token behind, and the revocation copy went stale, so ATLAS refused every renewal.
"""

import importlib.util
import os
import pathlib
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))

from modules import atlas_renewal as ar  # noqa: E402
import modules.atlas as atlas  # noqa: E402
from test_atlas_renewal import (  # noqa: E402,F401
    PLAIN, FakeAuthentik, _ctx, _ensure, ak, deployment)

ME = 996


class Box:
    """Who owns what, and a broker that can change it."""

    def __init__(self, dirpath):
        self.sdir = str(dirpath / ar.SECRETS_DIR)
        self.parent = os.path.dirname(self.sdir)
        self.foreign, self.ran, self.refuse = set(), [], False

    def strand(self):
        os.makedirs(self.sdir, exist_ok=True)
        self.foreign = {self.parent, self.sdir}

    def run(self, argv, **kw):
        assert argv[0] == 'BROKER', 'every chown goes through _sudo_wrap'
        self.ran.append(argv[1:])
        if self.refuse:
            return types.SimpleNamespace(returncode=1, stdout='', stderr='denied by broker')
        target = argv[-1]
        self.foreign = {p for p in self.foreign if p != target and
                        not ('-R' in argv and p.startswith(target + '/'))}
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')


@pytest.fixture
def box(deployment, monkeypatch):  # noqa: F811
    b = Box(deployment)
    monkeypatch.setattr(ar, '_uid', lambda: ME)
    monkeypatch.setattr(ar, '_foreign', lambda path, me: path in b.foreign)
    monkeypatch.setattr(ar.subprocess, 'run', b.run)
    return b


def ctx(**kw):
    return dict(_ctx(), _sudo_wrap=lambda argv: ['BROKER'] + list(argv), **kw)


class Compose:
    def __init__(self, rc=0):
        self.rc, self.calls = rc, []

    def __call__(self, action):
        self.calls.append(action)
        return types.SimpleNamespace(returncode=self.rc, stdout='', stderr='boom')


def _converge(deployment, compose, inst=PLAIN):  # noqa: F811
    log = []
    out = ar.converge(ctx(), inst, str(deployment), atlas.write_env_value, compose, log.append)
    return out, log


# ------------------------------------------------------------ update and deploy

def test_an_update_hands_the_folder_back_and_finishes(deployment, ak, box):  # noqa: F811
    box.strand()
    result, log = _ensure(deployment, ak, ctx=ctx())
    assert result['ready'] is True and not box.foreign
    assert any('handed back' in line for line in log)
    assert len(ak.tokens) == 1


def test_a_folder_that_cannot_be_repaired_costs_no_token(deployment, ak, box):  # noqa: F811
    box.strand()
    box.refuse = True
    result, log = _ensure(deployment, ak, ctx=ctx())
    assert result['ready'] is False and ak.calls == []
    assert 'could not be handed back' in log[-1] and 'denied by broker' in log[-1]


def test_a_failed_write_deletes_the_new_token_and_keeps_the_old(deployment, ak, monkeypatch):  # noqa: F811
    _ensure(deployment, ak)
    old = set(ak.tokens)
    real = ar.ensure_account
    monkeypatch.setattr(ar, 'ensure_account', lambda api, inst: real(api, inst, now=lambda: 5))

    def fail(*a, **k):
        raise PermissionError(1, 'Operation not permitted')
    monkeypatch.setattr(ar, 'write_files', fail)
    result, log = _ensure(deployment, ak)
    assert result['ready'] is False and 'Operation not permitted' in log[-1]
    assert set(ak.tokens) == old


def test_a_token_whose_key_cannot_be_read_is_deleted(deployment, ak):  # noqa: F811
    def opener(req, timeout=None):
        if req.full_url.endswith('/view_key/'):
            raise OSError('gateway timeout')
        return ak(req, timeout)
    result, _ = _ensure(deployment, opener)
    assert result['ready'] is False and ak.tokens == {}


def test_turning_it_off_removes_the_account_even_when_the_folder_is_stuck(deployment, ak, box):  # noqa: F811
    _ensure(deployment, ak, ctx=ctx())
    box.strand()
    box.refuse = True
    log = []
    ar.disable(ctx(), PLAIN, str(deployment), Compose(), log.append, opener=ak)
    assert ak.users == {} and ak.tokens == {}
    assert any(line.startswith('Token file not deleted') for line in log)


# ---------------------------------------------------- the loop, with no Update

def _stranded(deployment, box):  # noqa: F811
    box.strand()
    (pathlib.Path(box.sdir) / ar.TOKEN_FILE).write_text('t')
    with open(deployment / '.env', 'a') as fh:
        fh.write('%s=1000\n' % ar.ENV_UID)


def test_the_loop_repairs_the_folder_and_moves_the_container(deployment, box):  # noqa: F811
    _stranded(deployment, box)
    compose = Compose()
    assert _converge(deployment, compose)[0] is True
    assert not box.foreign and compose.calls == ['up -d renewal']
    assert '%s=%d\n' % (ar.ENV_UID, ME) in (deployment / '.env').read_text()
    # And then nothing: this runs every five minutes.
    ran = len(box.ran)
    assert _converge(deployment, compose) == (False, [])
    assert len(box.ran) == ran and compose.calls == ['up -d renewal']


def test_a_folder_fixed_by_hand_still_moves_the_container(deployment, box):  # noqa: F811
    _stranded(deployment, box)
    box.foreign = set()
    compose = Compose()
    _converge(deployment, compose)
    assert box.ran == [] and compose.calls == ['up -d renewal']


def test_a_container_that_does_not_restart_is_tried_again(deployment, box):  # noqa: F811
    _stranded(deployment, box)
    bad = Compose(rc=1)
    _, log = _converge(deployment, bad)
    assert 'did not restart' in log[-1]
    assert '%s=1000\n' % ar.ENV_UID in (deployment / '.env').read_text()
    good = Compose()
    _converge(deployment, good)
    assert good.calls == ['up -d renewal']


def test_a_refused_repair_leaves_the_container_alone(deployment, box):  # noqa: F811
    _stranded(deployment, box)
    box.refuse = True
    compose = Compose()
    _, log = _converge(deployment, compose)
    assert compose.calls == [] and 'could not be handed back' in log[-1]


def test_it_does_nothing_when_off_never_set_up_or_root(deployment, box, monkeypatch):  # noqa: F811
    compose = Compose()
    assert _converge(deployment, compose) == (False, [])        # no folder yet
    _stranded(deployment, box)
    assert _converge(deployment, compose, dict(PLAIN, renewal_disabled=True)) == (False, [])
    monkeypatch.setattr(ar, '_uid', lambda: 0)
    assert _converge(deployment, compose) == (False, [])
    assert box.ran == [] and compose.calls == []


def test_a_link_is_never_followed(deployment, box, tmp_path):  # noqa: F811
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.mkdir()
    (deployment / 'secrets').mkdir()
    os.symlink(elsewhere, box.sdir)
    box.foreign = {box.sdir}
    with pytest.raises(RuntimeError, match='is a link'):
        ar.repair_ownership(ctx(), str(deployment), print)
    assert box.ran == []


@pytest.mark.parametrize('busy', [None, 'one', 'all', 'removal', 'deploy', 'rehome'])
def test_the_tick_repairs_before_it_copies_but_not_during_another_job(tmp_path, monkeypatch, busy):
    order = []
    monkeypatch.setattr(atlas, 'load_instances', lambda c: [PLAIN])
    monkeypatch.setattr(atlas, 'compose_projects_present', lambda c: set())
    monkeypatch.setattr(atlas, 'instance_is_built', lambda *a: True)
    monkeypatch.setattr(atlas, 'instance_paths', lambda c, i: {'dir': str(tmp_path)})
    monkeypatch.setattr(atlas, '_update_slot', lambda i=None: {'running': busy == 'one'})
    monkeypatch.setitem(atlas._update_all_status, 'running', busy == 'all')
    monkeypatch.setattr(atlas, '_removal_slot', lambda i=None: {'running': busy == 'removal'})
    monkeypatch.setattr(atlas, 'job_state', lambda key: {'running': busy == 'deploy'})
    monkeypatch.setattr(atlas, '_rehome_running', busy == 'rehome', raising=False)
    monkeypatch.setattr(ar, 'converge', lambda *a: order.append('repair'))
    monkeypatch.setattr(ar, 'refresh_revocations', lambda *a: order.append('copy'))
    atlas.revocation_tick({}, print)
    assert order == (['copy'] if busy else ['repair', 'copy'])


@pytest.mark.parametrize('fails', [False, True])
def test_the_root_era_move_says_it_is_running(tmp_path, monkeypatch, fails):
    seen = []

    def unit(*a, **k):
        seen.append(getattr(atlas, '_rehome_running', False))
        if fails:
            raise OSError('disk full')
        return 'skipped'
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setattr(atlas.os, 'getuid', lambda: ME)
    monkeypatch.setattr(atlas, 'root_era_units', lambda: [('takmdm', '/root/atlas/default')])
    monkeypatch.setattr(atlas, '_rehome_unit', unit)
    atlas.rehome_root_era({})
    assert seen == [True] and atlas._rehome_running is False


# ------------------------------------------------------------------ the broker

def test_the_broker_accepts_exactly_these_chowns():
    spec = importlib.util.spec_from_file_location('takwerx_broker_renewal',
                                                  ROOT / 'broker' / 'takwerx_broker.py')
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    owner = '%s:%s' % (b.BROKER_USER, b.BROKER_USER)
    for slug in ('default', 'corona'):
        secrets = '%s/atlas/%s/secrets' % (b._NONROOT_HOME, slug)
        b._check_chown(['chown', '-h', owner, secrets])
        b._check_chown(['chown', '-R', '-h', owner, secrets + '/renewal'])
    with pytest.raises(b.Denied):
        b._check_chown(['chown', '-R', '-h', owner, '/etc'])
