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
"""ops #1103 STIG plan, W12: the console home folder is mode 750 (Hardened posture, control W12_home_mode).

The broker part runs from the shipped broker against a real folder in a temp directory with a
fake account. The console part runs from the shipped app.py text against a fake broker.
"""

import ast
import importlib.util
import os
import pathlib
import types

import pytest

import app_ns

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops1103_home',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()


def _mk(tmp_path, mode, name='takwerx'):
    """A fake /home with one account folder at `mode`. Returns (home_root, home, getpw)."""
    root = tmp_path / 'home'
    root.mkdir(exist_ok=True)
    home = root / name
    home.mkdir()
    os.chmod(home, mode)
    pw = types.SimpleNamespace(pw_name=name, pw_dir=str(home), pw_uid=os.getuid())
    return str(root), str(home), (lambda n: pw)


def _target(tmp_path, mode):
    root, home, getpw = _mk(tmp_path, mode)
    return home, B._home_mode_target(getpw=getpw, home_root=root)


def _mode(path):
    return os.stat(path).st_mode & 0o7777


# ── the target ───────────────────────────────────────────────────────────────

def test_the_target_is_the_account_home(tmp_path):
    home, t = _target(tmp_path, 0o755)
    assert t == (home, '')


def test_no_account_means_no_target():
    def nobody(n):
        raise KeyError(n)
    home, why = B._home_mode_target(getpw=nobody)
    assert home == '' and 'root install' in why


def test_a_home_outside_home_is_not_a_target(tmp_path):
    root, home, _ = _mk(tmp_path, 0o755)
    pw = types.SimpleNamespace(pw_name='takwerx', pw_dir='/root', pw_uid=0)
    assert B._home_mode_target(getpw=lambda n: pw, home_root=root)[0] == ''
    pw = types.SimpleNamespace(pw_name='takwerx', pw_dir=home + '/../takwerx', pw_uid=os.getuid())
    assert B._home_mode_target(getpw=lambda n: pw, home_root=root)[0] == ''


def test_a_link_is_not_a_target(tmp_path):
    root = tmp_path / 'home'
    root.mkdir()
    real = tmp_path / 'real'
    real.mkdir()
    (root / 'takwerx').symlink_to(real)
    pw = types.SimpleNamespace(pw_name='takwerx', pw_dir=str(root / 'takwerx'), pw_uid=os.getuid())
    home, why = B._home_mode_target(getpw=lambda n: pw, home_root=str(root))
    assert home == '' and 'plain folder' in why


def test_a_home_owned_by_someone_else_is_not_a_target(tmp_path):
    root, home, _ = _mk(tmp_path, 0o755)
    pw = types.SimpleNamespace(pw_name='takwerx', pw_dir=home, pw_uid=os.getuid() + 12345)
    h, why = B._home_mode_target(getpw=lambda n: pw, home_root=root)
    assert h == '' and 'not owned' in why


# ── apply and revert on a real folder ────────────────────────────────────────

@pytest.mark.parametrize('before,after', [(0o755, 0o750), (0o775, 0o750), (0o777, 0o750),
                                          (0o705, 0o700), (0o770, 0o750), (0o751, 0o750)])
def test_apply_clears_group_write_and_other_bits(tmp_path, before, after):
    home, t = _target(tmp_path, before)
    state = str(tmp_path / 'state' / 'home-mode.json')
    r = B._home_mode_apply(state, t)
    assert r['ok'] is True and r['tight'] is True and r['mode'] == '%o' % after
    assert _mode(home) == after
    assert (os.stat(state).st_mode & 0o777) == 0o600


@pytest.mark.parametrize('mode', [0o750, 0o700, 0o740, 0o500])
def test_a_home_that_is_tight_already_is_not_touched_and_leaves_no_state(tmp_path, mode):
    home, t = _target(tmp_path, mode)
    state = tmp_path / 'state' / 'home-mode.json'
    r = B._home_mode_apply(str(state), t)
    assert r['ok'] is True and _mode(home) == mode and not state.exists()


def test_apply_twice_is_the_same_as_once(tmp_path):
    home, t = _target(tmp_path, 0o755)
    state = str(tmp_path / 'home-mode.json')
    B._home_mode_apply(state, t)
    B._home_mode_apply(state, t)
    assert _mode(home) == 0o750
    B._home_mode_revert(state, t)
    assert _mode(home) == 0o755


@pytest.mark.parametrize('before', [0o755, 0o775, 0o705])
def test_revert_puts_the_exact_old_mode_back(tmp_path, before):
    home, t = _target(tmp_path, before)
    state = tmp_path / 'home-mode.json'
    B._home_mode_apply(str(state), t)
    r = B._home_mode_revert(str(state), t)
    assert _mode(home) == before and not state.exists() and r['reverted'] is True


def test_revert_leaves_a_mode_the_operator_set_by_hand(tmp_path):
    home, t = _target(tmp_path, 0o755)
    state = tmp_path / 'home-mode.json'
    B._home_mode_apply(str(state), t)
    os.chmod(home, 0o700)
    r = B._home_mode_revert(str(state), t)
    assert _mode(home) == 0o700 and not state.exists() and 'by hand' in r['note']


def test_revert_on_a_box_that_never_had_it_does_nothing(tmp_path):
    home, t = _target(tmp_path, 0o755)
    r = B._home_mode_revert(str(tmp_path / 'none.json'), t)
    assert r['ok'] is True and _mode(home) == 0o755


def test_revert_ignores_a_state_file_for_another_folder(tmp_path):
    home, t = _target(tmp_path, 0o755)
    state = tmp_path / 'home-mode.json'
    state.write_text('{"path": "/home/other", "old": 493, "new": 488}')
    B._home_mode_revert(str(state), t)
    assert _mode(home) == 0o755


def test_a_broken_state_file_is_not_trusted(tmp_path):
    home, t = _target(tmp_path, 0o750)
    state = tmp_path / 'home-mode.json'
    state.write_text('{"path": "x"')
    B._home_mode_revert(str(state), t)
    assert _mode(home) == 0o750


def test_apply_keeps_the_owner_and_the_group_members_in(tmp_path):
    """750 keeps rwx for the owner and r-x for the group; the owner can still use the folder."""
    home, t = _target(tmp_path, 0o755)
    B._home_mode_apply(str(tmp_path / 's.json'), t)
    assert _mode(home) & 0o750 == 0o750
    assert os.access(home, os.R_OK | os.W_OK | os.X_OK)


def test_no_target_means_apply_and_status_say_not_applicable(tmp_path):
    t = ('', 'no takwerx account (root install)')
    assert B._home_mode_apply(str(tmp_path / 's.json'), t)['applicable'] is False
    assert B._home_mode_status(str(tmp_path / 's.json'), t)['applicable'] is False
    assert B._home_mode_revert(str(tmp_path / 's.json'), t)['ok'] is True


def test_status_reports_tight_and_changed(tmp_path):
    home, t = _target(tmp_path, 0o755)
    state = str(tmp_path / 's.json')
    s = B._home_mode_status(state, t)
    assert s['tight'] is False and s['changed'] is False and s['mode'] == '755'
    B._home_mode_apply(state, t)
    s = B._home_mode_status(state, t)
    assert s['tight'] is True and s['changed'] is True and s['mode'] == '750'


# ── the op's door ────────────────────────────────────────────────────────────

@pytest.mark.parametrize('action', ['status', 'apply', 'revert'])
def test_the_op_allows_its_three_actions(action):
    assert B._evaluate({'op': 'home_mode', 'action': action})[0] == 'ALLOW'


@pytest.mark.parametrize('extra', [{'action': 'delete'}, {'action': 'apply', 'path': '/etc'},
                                   {'action': 'apply', 'mode': 0o777}, {'action': 'apply', 'user': 'root'}, {}])
def test_the_op_refuses_anything_else(extra):
    req = dict({'op': 'home_mode'}, **extra)
    assert B._evaluate(req)[0] == 'DENY'


def test_the_console_cannot_write_the_state():
    assert B.HOME_MODE_STATE.startswith('/var/lib/takwerx-broker/')
    assert any(B.HOME_MODE_STATE.startswith(p) for p in B.PATH_DENY_PREFIX)


def test_the_op_is_in_the_audited_list_and_dispatched():
    src = (REPO / 'broker' / 'takwerx_broker.py').read_text(encoding='utf-8')
    assert "'epel_repos', 'home_mode'," in src and "return _do_home_mode(req)" in src
    assert "op in ('tmp_noexec', 'epel_repos', 'home_mode')" in src


def test_the_op_takes_no_path_from_the_caller():
    import inspect
    assert 'req.get' not in inspect.getsource(B._home_mode_target)
    assert B.BROKER_USER == 'takwerx'


# ── the console side ─────────────────────────────────────────────────────────

_FUNCS = ('_hm_call', '_hm_apply', '_hm_revert', '_hm_verify', '_hardening_control_w12',
          '_ensure_home_mode')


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

        stubs = {'_sys': types.SimpleNamespace(platform=me.platform), 'os': os,
                 '_broker_should_route': lambda: True, '_broker_available': lambda: True,
                 '_broker_request': request, 'BrokerError': BrokerError,
                 'is_hardened': lambda: me.hardened, 'load_hardening': lambda: me.h,
                 'save_hardening': save}
        ns = app_ns.load(*_FUNCS, **stubs)
        missing = [n for n in _FUNCS if n not in ns]
        assert not missing, f'ops #1103 W12 helpers missing from app.py: {missing}'
        return ns


GOOD = {'ok': True, 'applicable': True, 'path': '/home/takwerx', 'mode': '750', 'tight': True, 'changed': True}
LOOSE = dict(GOOD, mode='755', tight=False, changed=False)
NOT_NEEDED = {'ok': True, 'applicable': False, 'reason': 'no takwerx account (root install)'}


def test_console_sends_the_action_and_nothing_else():
    c = Console(dict(GOOD))
    ns = c.ns()
    h = {}
    assert ns['_hm_apply'](h, lambda m: None) is True
    assert c.sent == [{'op': 'home_mode', 'action': 'apply'}] and 'W12_home_mode' in h['applied']
    ns['_hm_revert'](h, lambda m: None)
    assert c.sent[-1] == {'op': 'home_mode', 'action': 'revert'} and 'W12_home_mode' not in h['applied']


def test_an_older_broker_is_called_too_old_not_broken():
    c = Console({'ok': False, 'code': 'DENIED', 'error': 'unknown op: home_mode'})
    logs = []
    assert c.ns()['_hm_apply']({}, logs.append) is False
    assert 'broker too old, restart pending' in logs[0]


def test_a_root_install_is_not_applicable_and_passes():
    c = Console(dict(NOT_NEEDED))
    ns = c.ns()
    h = {}
    assert ns['_hm_apply'](h, lambda m: None) is True and h['applied']['W12_home_mode'] == {'applicable': False}
    assert ns['_hm_verify'](h)[0] is True


def test_a_standard_box_gets_nothing():
    c = Console(dict(GOOD), hardened=False)
    assert c.ns()['_ensure_home_mode'](lambda m: None) is False and c.sent == []


def test_a_hardened_box_that_verifies_is_left_alone():
    c = Console(dict(GOOD))
    c.h['applied'] = {'W12_home_mode': {}}
    assert c.ns()['_ensure_home_mode'](lambda m: None) is False
    assert [s['action'] for s in c.sent] == ['status']


def test_a_hardened_box_with_a_loose_home_gets_750_and_is_saved():
    state = {'on': False}

    def reply(req):
        if req['action'] == 'apply':
            state['on'] = True
            return dict(GOOD)
        return dict(GOOD) if state['on'] else dict(LOOSE)

    c = Console(reply)
    c.h['applied'] = {'W11_epel': {}}
    assert c.ns()['_ensure_home_mode'](lambda m: None) is True
    assert c.saved == 1 and 'W12_home_mode' in c.h['applied']


def test_the_startup_step_never_raises_on_an_old_broker_and_saves_nothing():
    c = Console({'ok': False, 'code': 'DENIED', 'error': 'unknown op: home_mode'})
    lines = []
    assert c.ns()['_ensure_home_mode'](lines.append) is False
    assert c.saved == 0 and 'NOT applied' in lines[-1]


def test_verify_names_what_is_wrong():
    c = Console(dict(LOOSE))
    ok, why = c.ns()['_hm_verify']({'applied': {'W12_home_mode': {}}})
    assert ok is False and 'mode 755' in why


def test_verify_says_not_applied_before_apply():
    ok, why = Console(dict(GOOD)).ns()['_hm_verify']({})
    assert ok is False and 'not applied' in why


def test_the_control_is_in_the_registry_before_the_auth_flip():
    assert "_hardening_control_w12()," in APP
    reg = APP[APP.index('def _hardening_registry'):]
    reg = reg[:reg.index('\n\n')]
    assert reg.index('_hardening_control_w12()') < reg.index('_hardening_control_w1()')


def test_the_startup_migration_is_wired_in_at_console_start():
    assert '_ensure_home_mode()' in APP
