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
"""ops #1103 STIG plan, item 2: noexec on /tmp and /var/tmp (Hardened posture only, control W10_tmpexec).

The broker part runs from the shipped broker with the mounts and the marker faked. The console
part runs from the shipped app.py text against a fake broker.
"""

import ast
import importlib.util
import os
import pathlib
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops1103_tmpx',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()

MOUNTS_NOSUID = {
    '/tmp': {'rw', 'nosuid', 'nodev', 'relatime'},
    '/var/tmp': {'rw', 'nosuid', 'nodev', 'relatime'},
    '/dev/shm': {'rw', 'nosuid', 'nodev'},
}


# ── the plan ─────────────────────────────────────────────────────────────────

def test_plan_without_noexec_is_what_it_was():
    assert B._nosuid_plan(['/tmp', '/var/tmp'], MOUNTS_NOSUID) == []


def test_plan_adds_noexec_to_the_named_folders_only():
    plan = B._nosuid_plan(['/tmp', '/var/tmp', '/dev/shm'], MOUNTS_NOSUID, noexec=('/tmp', '/var/tmp'))
    assert plan == [['mount', '-o', 'remount,bind,nosuid,nodev,noexec', '/tmp'],
                    ['mount', '-o', 'remount,bind,nosuid,nodev,noexec', '/var/tmp']]


def test_plan_is_idempotent_once_noexec_is_there():
    mounts = {d: set(o) | {'noexec'} for d, o in MOUNTS_NOSUID.items()}
    assert B._nosuid_plan(['/tmp', '/var/tmp'], mounts, noexec=('/tmp', '/var/tmp')) == []


def test_plan_binds_a_folder_that_is_not_a_mount_point_with_noexec():
    plan = B._nosuid_plan(['/tmp'], {}, noexec=('/tmp',))
    assert plan == [['mount', '--rbind', '/tmp', '/tmp'],
                    ['mount', '-o', 'remount,bind,nosuid,nodev,noexec', '/tmp']]


# ── the marker decides ───────────────────────────────────────────────────────

def test_no_marker_means_no_noexec_folders(tmp_path):
    assert B._tmp_noexec_dirs(marker=str(tmp_path / 'none'), targets=['/tmp', '/var/tmp', '/home/x']) == ()


def test_the_marker_names_only_tmp_and_var_tmp(tmp_path):
    m = tmp_path / 'tmp-noexec'
    m.write_text('x')
    assert B._tmp_noexec_dirs(marker=str(m), targets=['/home/x', '/tmp', '/var/tmp', '/dev/shm']) == ('/tmp', '/var/tmp')


def test_a_link_is_not_a_marker(tmp_path):
    real = tmp_path / 'real'
    real.write_text('x')
    link = tmp_path / 'link'
    link.symlink_to(real)
    assert B._tmp_noexec_wanted(str(link)) is False


class FakeRun:
    def __init__(self, rc=0):
        self.cmds, self.rc = [], rc

    def __call__(self, argv, **kw):
        self.cmds.append(argv)
        return types.SimpleNamespace(returncode=self.rc, stdout='', stderr='boom' if self.rc else '')


def _patch_mounts(monkeypatch, mounts):
    monkeypatch.setattr(B, '_mountinfo', lambda text=None: mounts)
    monkeypatch.setattr(B, '_nosuid_targets', lambda: ['/tmp', '/var/tmp', '/dev/shm', '/home/takwerx'])
    monkeypatch.setattr(B, '_nosuid_selinux_block', lambda *a, **k: None)


def test_apply_writes_the_marker_and_remounts_both_folders(tmp_path, monkeypatch):
    marker = tmp_path / 'state' / 'tmp-noexec'
    mounts = {k: set(v) for k, v in MOUNTS_NOSUID.items()}
    mounts['/home/takwerx'] = {'rw', 'nosuid', 'nodev'}
    _patch_mounts(monkeypatch, mounts)
    monkeypatch.setattr(B, 'TMP_NOEXEC_MARKER', str(marker))
    run = FakeRun()

    def fake_run(argv, **kw):
        r = run(argv, **kw)
        for a in argv:        # the real mount would set the flag; the fake does the same
            if a in ('/tmp', '/var/tmp') and 'noexec' in argv[2]:
                mounts[a].add('noexec')
        return r
    monkeypatch.setattr(B.subprocess, 'run', fake_run)
    r = B._do_tmp_noexec({'action': 'apply'})
    assert r['ok'] is True and r['marker'] is True
    assert marker.is_file() and (marker.stat().st_mode & 0o777) == 0o600
    assert [c[-1] for c in run.cmds] == ['/tmp', '/var/tmp']
    assert all('noexec' in c[2] for c in run.cmds)
    assert all(v['noexec'] for v in r['dirs'].values())


def test_apply_reports_failure_when_a_mount_fails(tmp_path, monkeypatch):
    marker = tmp_path / 'tmp-noexec'
    _patch_mounts(monkeypatch, {k: set(v) for k, v in MOUNTS_NOSUID.items()})
    monkeypatch.setattr(B, 'TMP_NOEXEC_MARKER', str(marker))
    monkeypatch.setattr(B.subprocess, 'run', FakeRun(rc=32))
    r = B._do_tmp_noexec({'action': 'apply'})
    assert r['ok'] is False and r['error']


def test_apply_waits_when_the_selinux_module_is_too_old(tmp_path, monkeypatch):
    marker = tmp_path / 'tmp-noexec'
    _patch_mounts(monkeypatch, {})
    monkeypatch.setattr(B, '_nosuid_selinux_block', lambda *a, **k: 'module too old')
    monkeypatch.setattr(B, 'TMP_NOEXEC_MARKER', str(marker))
    run = FakeRun()
    monkeypatch.setattr(B.subprocess, 'run', run)
    r = B._do_tmp_noexec({'action': 'apply'})
    assert r['ok'] is True and r['pending'] == 'module too old' and run.cmds == []
    assert marker.is_file()


def test_revert_removes_the_marker_and_puts_exec_back(tmp_path, monkeypatch):
    marker = tmp_path / 'tmp-noexec'
    marker.write_text('x')
    mounts = {d: set(o) | {'noexec'} for d, o in MOUNTS_NOSUID.items() if d != '/dev/shm'}
    _patch_mounts(monkeypatch, mounts)
    monkeypatch.setattr(B, 'TMP_NOEXEC_MARKER', str(marker))
    run = FakeRun()
    monkeypatch.setattr(B.subprocess, 'run', run)
    r = B._do_tmp_noexec({'action': 'revert'})
    assert r['ok'] is True and not marker.exists()
    assert [c[2] for c in run.cmds] == ['remount,bind,exec,nosuid,nodev'] * 2
    assert [c[-1] for c in run.cmds] == ['/tmp', '/var/tmp']


def test_revert_on_a_box_that_never_had_it_does_nothing(tmp_path, monkeypatch):
    _patch_mounts(monkeypatch, {k: set(v) for k, v in MOUNTS_NOSUID.items()})
    monkeypatch.setattr(B, 'TMP_NOEXEC_MARKER', str(tmp_path / 'none'))
    run = FakeRun()
    monkeypatch.setattr(B.subprocess, 'run', run)
    assert B._do_tmp_noexec({'action': 'revert'})['ok'] is True and run.cmds == []


def test_the_boot_unit_reads_the_marker(tmp_path, monkeypatch):
    marker = tmp_path / 'tmp-noexec'
    marker.write_text('x')
    mounts = {k: set(v) for k, v in MOUNTS_NOSUID.items()}
    mounts['/home/takwerx'] = {'rw', 'nosuid', 'nodev'}
    _patch_mounts(monkeypatch, mounts)
    monkeypatch.setattr(B, 'TMP_NOEXEC_MARKER', str(marker))
    run = FakeRun()
    ok, lines = B._apply_nosuid_mounts(run=run)
    assert ok and [c[-1] for c in run.cmds] == ['/tmp', '/var/tmp']
    marker.unlink()
    run2 = FakeRun()
    B._apply_nosuid_mounts(run=run2)
    assert run2.cmds == []        # no marker: nosuid,nodev only, nothing to change


# ── the op's door ────────────────────────────────────────────────────────────

@pytest.mark.parametrize('action', ['status', 'apply', 'revert'])
def test_the_op_allows_its_three_actions(action):
    assert B._evaluate({'op': 'tmp_noexec', 'action': action})[0] == 'ALLOW'


@pytest.mark.parametrize('extra', [{'action': 'delete'}, {'action': 'apply', 'path': '/etc/passwd'},
                                   {'action': 'apply', 'dirs': ['/']}, {}])
def test_the_op_refuses_anything_else(extra):
    req = dict({'op': 'tmp_noexec'}, **extra)
    assert B._evaluate(req)[0] == 'DENY'


def test_the_console_cannot_write_the_marker():
    assert B.TMP_NOEXEC_MARKER.startswith('/var/lib/takwerx-broker/')
    assert any(B.TMP_NOEXEC_MARKER.startswith(p) for p in B.PATH_DENY_PREFIX)


def test_the_op_is_in_the_audited_list():
    src = (REPO / 'broker' / 'takwerx_broker.py').read_text(encoding='utf-8')
    assert "'access_harden', 'tmp_noexec'," in src and "return _do_tmp_noexec(req)" in src


# ── the console side ─────────────────────────────────────────────────────────

_FUNCS = ('_tx_call', '_tx_apply', '_tx_revert', '_tx_verify', '_hardening_control_w10',
          '_ensure_tmp_noexec')


class Console:
    def __init__(self, reply, hardened=True, platform='linux'):
        self.reply, self.hardened, self.platform = reply, hardened, platform
        self.sent = []
        self.h = {'posture': 'hardened'} if hardened else {}
        self.saved = 0

    def ns(self):
        me = self

        class BrokerError(Exception):
            pass

        def request(req, timeout=0):
            me.sent.append(req)
            return me.reply(req) if callable(me.reply) else me.reply

        def save(h):
            me.saved += 1

        ns = {'_sys': types.SimpleNamespace(platform=me.platform), 'os': os,
              '_broker_should_route': lambda: True, '_broker_available': lambda: True,
              '_broker_request': request, 'BrokerError': BrokerError,
              'is_hardened': lambda: me.hardened, 'load_hardening': lambda: me.h,
              'save_hardening': save}
        for node in TREE.body:
            if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
                exec(ast.get_source_segment(APP, node), ns)
        missing = [n for n in _FUNCS if n not in ns]
        assert not missing, f'ops #1103 W10 helpers missing from app.py: {missing}'
        return ns


GOOD = {'ok': True, 'marker': True, 'blocked': None,
        'dirs': {'/tmp': {'mounted': True, 'noexec': True}, '/var/tmp': {'mounted': True, 'noexec': True}}}


def test_console_sends_the_action_and_nothing_else():
    c = Console(dict(GOOD))
    ns = c.ns()
    h = {}
    assert ns['_tx_apply'](h, lambda m: None) is True
    assert c.sent == [{'op': 'tmp_noexec', 'action': 'apply'}] and 'W10_tmpexec' in h['applied']
    ns['_tx_revert'](h, lambda m: None)
    assert c.sent[-1] == {'op': 'tmp_noexec', 'action': 'revert'} and 'W10_tmpexec' not in h['applied']


def test_an_older_broker_is_called_too_old_not_broken():
    c = Console({'ok': False, 'code': 'DENIED', 'error': 'unknown op: tmp_noexec'})
    logs = []
    assert c.ns()['_tx_apply']({}, logs.append) is False
    assert 'broker too old, restart pending' in logs[0]


def test_a_standard_box_gets_nothing():
    c = Console(dict(GOOD), hardened=False)
    assert c.ns()['_ensure_tmp_noexec'](lambda m: None) is False and c.sent == []


def test_a_hardened_box_that_verifies_is_left_alone():
    c = Console(dict(GOOD))
    c.h['applied'] = {'W10_tmpexec': {}}
    assert c.ns()['_ensure_tmp_noexec'](lambda m: None) is False
    assert [s['action'] for s in c.sent] == ['status']


def test_a_hardened_box_without_noexec_gets_it_and_is_saved():
    state = {'on': False}

    def reply(req):
        if req['action'] == 'apply':
            state['on'] = True
            return dict(GOOD)
        return dict(GOOD) if state['on'] else dict(GOOD, dirs={'/tmp': {'mounted': True, 'noexec': False}})

    c = Console(reply)
    c.h['applied'] = {'W9_access': {}}
    assert c.ns()['_ensure_tmp_noexec'](lambda m: None) is True
    assert c.saved == 1 and 'W10_tmpexec' in c.h['applied']


def test_the_startup_step_never_raises_on_an_old_broker_and_saves_nothing():
    c = Console({'ok': False, 'code': 'DENIED', 'error': 'unknown op: tmp_noexec'})
    lines = []
    assert c.ns()['_ensure_tmp_noexec'](lines.append) is False
    assert c.saved == 0 and 'NOT applied' in lines[-1]


@pytest.mark.parametrize('patch,word', [
    ({'marker': False}, 'marker missing'),
    ({'dirs': {'/tmp': {'noexec': True}, '/var/tmp': {'noexec': False}}}, '/var/tmp not noexec'),
])
def test_verify_names_what_is_wrong(patch, word):
    c = Console(dict(GOOD, **patch))
    ok, why = c.ns()['_tx_verify']({'applied': {'W10_tmpexec': {}}})
    assert ok is False and word in why


def test_verify_accepts_a_wait_for_selinux():
    c = Console(dict(GOOD, blocked='module too old', dirs={}))
    assert c.ns()['_tx_verify']({'applied': {'W10_tmpexec': {}}})[0] is True


def test_verify_is_false_when_it_was_never_applied():
    assert Console(dict(GOOD)).ns()['_tx_verify']({})[0] is False


def test_not_linux_does_nothing_and_does_not_fail():
    c = Console(dict(GOOD), platform='darwin')
    assert c.ns()['_tx_apply']({}, lambda m: None) is True and c.sent == []


def test_w10_runs_after_w9_and_before_w1_which_stays_last():
    block = ast.get_source_segment(APP, next(n for n in TREE.body if isinstance(n, ast.FunctionDef)
                                             and n.name == '_hardening_registry'))
    order = [ln.strip().rstrip(',') for ln in block.splitlines() if ln.strip().startswith('_hardening_control_')]
    assert order.index('_hardening_control_w9()') < order.index('_hardening_control_w10()') \
        < order.index('_hardening_control_w1()') == len(order) - 1


def test_the_startup_converge_is_wired_in_after_access_hardening():
    assert APP.index('_ensure_access_hardening()') < APP.index('_ensure_tmp_noexec()')
