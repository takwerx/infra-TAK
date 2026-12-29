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
"""ops #1103 STIG plan, item 1: EPEL off in the Hardened posture (control W11_epel, broker op epel_repos).

The broker part runs from the shipped broker against a folder of fake .repo files. The console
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
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops1103_epel',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()

EPEL = """[epel]
name=Extra Packages for Enterprise Linux 9 - $basearch
metalink=https://mirrors.fedoraproject.org/metalink?repo=epel-9&arch=$basearch
enabled=1
gpgcheck=1

[epel-debuginfo]
name=EPEL debuginfo
enabled=0

[epel-source]
name=EPEL source
metalink=https://example.invalid/x
"""
CRB = "[crb]\nname=CRB\nenabled=1\n"


def _repos(tmp_path, **files):
    d = tmp_path / 'yum.repos.d'
    d.mkdir()
    for name, text in files.items():
        (d / (name.replace('_', '-') + '.repo')).write_text(text)
    return d


def _args(tmp_path, d):
    return dict(repo_dir=str(d), state=str(tmp_path / 'state' / 'epel-off.json'))


# ── the file edit ────────────────────────────────────────────────────────────

def test_a_section_without_an_enabled_line_counts_as_enabled():
    secs = {r: en for r, en, _h, _i in B._epel_sections(EPEL)}
    assert secs == {'epel': True, 'epel-debuginfo': False, 'epel-source': True}


def test_setting_enabled_changes_only_the_named_sections():
    new = B._epel_set(EPEL + CRB, {'epel', 'epel-source'}, 0)
    secs = {r: en for r, en, _h, _i in B._epel_sections(new)}
    assert secs == {'epel': False, 'epel-debuginfo': False, 'epel-source': False, 'crb': True}
    assert 'metalink=https://mirrors.fedoraproject.org/metalink?repo=epel-9&arch=$basearch' in new
    assert new.count('enabled=') == 4   # one was added to epel-source, none doubled


def test_a_file_without_a_final_newline_is_handled():
    new = B._epel_set("[epel]\nname=x", {'epel'}, 0)
    assert new == "[epel]\nenabled=0\nname=x"


# ── apply, status, revert ────────────────────────────────────────────────────

def test_apply_turns_off_every_enabled_epel_repo_and_nothing_else(tmp_path):
    d = _repos(tmp_path, epel=EPEL, crb=CRB)
    st = B._epel_apply(**_args(tmp_path, d))
    assert st['ok'] is True and st['enabled'] == []
    assert st['changed'] == ['epel', 'epel-source']
    assert 'enabled=1' in (d / 'crb.repo').read_text()


def test_apply_keeps_the_file_mode(tmp_path):
    d = _repos(tmp_path, epel=EPEL)
    os.chmod(d / 'epel.repo', 0o640)
    B._epel_apply(**_args(tmp_path, d))
    assert (d / 'epel.repo').stat().st_mode & 0o777 == 0o640


def test_apply_twice_changes_nothing_more_and_keeps_the_record(tmp_path):
    d = _repos(tmp_path, epel=EPEL)
    a = _args(tmp_path, d)
    B._epel_apply(**a)
    once = (d / 'epel.repo').read_text()
    st = B._epel_apply(**a)
    assert (d / 'epel.repo').read_text() == once
    assert st['changed'] == ['epel', 'epel-source']


def test_revert_turns_back_on_only_what_apply_turned_off(tmp_path):
    d = _repos(tmp_path, epel=EPEL)
    a = _args(tmp_path, d)
    B._epel_apply(**a)
    st = B._epel_revert(**a)
    secs = {r: en for r, en, _h, _i in B._epel_sections((d / 'epel.repo').read_text())}
    assert secs == {'epel': True, 'epel-debuginfo': False, 'epel-source': True}   # debuginfo was the operator's
    assert st['state'] is False and not os.path.exists(a['state'])


def test_revert_on_a_box_that_never_had_it_changes_nothing(tmp_path):
    d = _repos(tmp_path, epel=EPEL)
    B._epel_revert(**_args(tmp_path, d))
    assert (d / 'epel.repo').read_text() == EPEL


def test_a_repo_the_operator_turned_off_after_apply_stays_off(tmp_path):
    d = _repos(tmp_path, epel=EPEL)
    a = _args(tmp_path, d)
    B._epel_apply(**a)
    B._epel_revert(**a)
    # the operator now turns epel-source off, and W11 is applied and reverted again
    (d / 'epel.repo').write_text(B._epel_set((d / 'epel.repo').read_text(), {'epel-source'}, 0))
    B._epel_apply(**a)
    B._epel_revert(**a)
    secs = {r: en for r, en, _h, _i in B._epel_sections((d / 'epel.repo').read_text())}
    assert secs['epel'] is True and secs['epel-source'] is False


def test_a_box_with_no_epel_has_nothing_to_do(tmp_path):
    d = _repos(tmp_path, crb=CRB)
    st = B._epel_apply(**_args(tmp_path, d))
    assert st['ok'] is True and st['repos'] == {} and st['state'] is False


def test_a_state_file_cannot_point_outside_the_repo_folder(tmp_path):
    d = _repos(tmp_path, epel=EPEL)
    outside = tmp_path / 'victim.repo'
    outside.write_text('[epel]\nenabled=0\n')
    a = _args(tmp_path, d)
    os.makedirs(os.path.dirname(a['state']))
    pathlib.Path(a['state']).write_text('{"files": {"../victim.repo": ["epel"], "x/y.repo": ["epel"]}}')
    B._epel_revert(**a)
    assert outside.read_text() == '[epel]\nenabled=0\n'


def test_a_repo_file_that_is_a_link_is_left_alone(tmp_path):
    d = _repos(tmp_path)
    real = tmp_path / 'real.repo'
    real.write_text(EPEL)
    (d / 'epel.repo').symlink_to(real)
    B._epel_apply(**_args(tmp_path, d))
    assert real.read_text() == EPEL


def test_the_op_does_nothing_on_a_host_without_yum_repos(tmp_path, monkeypatch):
    monkeypatch.setattr(B, 'EPEL_REPO_DIR', str(tmp_path / 'none'))
    r = B._do_epel_repos({'action': 'apply'})
    assert r['ok'] is True and r['skipped'] and r['enabled'] == []


def test_the_op_runs_the_three_actions(tmp_path, monkeypatch):
    d = _repos(tmp_path, epel=EPEL)
    monkeypatch.setattr(B, 'EPEL_REPO_DIR', str(d))
    monkeypatch.setattr(B, 'EPEL_STATE', str(tmp_path / 's' / 'e.json'))
    assert B._do_epel_repos({'action': 'status'})['enabled'] == ['epel', 'epel-source']
    assert B._do_epel_repos({'action': 'apply'})['enabled'] == []
    assert B._do_epel_repos({'action': 'revert'})['enabled'] == ['epel', 'epel-source']


# ── the op's door ────────────────────────────────────────────────────────────

@pytest.mark.parametrize('action', ['status', 'apply', 'revert'])
def test_the_op_allows_its_three_actions(action):
    assert B._evaluate({'op': 'epel_repos', 'action': action})[0] == 'ALLOW'


@pytest.mark.parametrize('extra', [{'action': 'delete'}, {'action': 'apply', 'path': '/etc/passwd'},
                                   {'action': 'apply', 'repo': 'epel'}, {}])
def test_the_op_refuses_anything_else(extra):
    assert B._evaluate(dict({'op': 'epel_repos'}, **extra))[0] == 'DENY'


def test_the_console_cannot_write_the_state_file():
    assert any(B.EPEL_STATE.startswith(p) for p in B.PATH_DENY_PREFIX)


def test_the_op_is_in_the_audited_list_and_dispatched():
    src = (REPO / 'broker' / 'takwerx_broker.py').read_text(encoding='utf-8')
    assert "'epel_repos', 'wazuh_agent'" in src and 'return _do_epel_repos(req)' in src


# ── the console side ─────────────────────────────────────────────────────────

_FUNCS = ('_ep_call', '_ep_apply', '_ep_revert', '_ep_verify', '_hardening_control_w11',
          '_epel_flag', '_ensure_epel_off')


class Console:
    def __init__(self, reply, hardened=True, platform='linux', applied=None):
        self.reply, self.hardened, self.platform = reply, hardened, platform
        self.sent = []
        self.h = {'posture': 'hardened'} if hardened else {}
        if applied is not None:
            self.h['applied'] = applied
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

        import re
        ns = {'_sys': types.SimpleNamespace(platform=me.platform), 'os': os, 're': re,
              '_broker_should_route': lambda: True, '_broker_available': lambda: True,
              '_broker_request': request, 'BrokerError': BrokerError,
              'is_hardened': lambda: me.hardened, 'load_hardening': lambda: me.h,
              'save_hardening': save}
        for node in TREE.body:
            if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
                exec(ast.get_source_segment(APP, node), ns)
        missing = [n for n in _FUNCS if n not in ns]
        assert not missing, f'ops #1103 W11 helpers missing from app.py: {missing}'
        return ns


OFF = {'ok': True, 'repos': {'epel': False}, 'enabled': [], 'changed': ['epel'], 'state': True}
ON = dict(OFF, repos={'epel': True}, enabled=['epel'], state=False, changed=[])


def test_console_sends_the_action_and_nothing_else():
    c = Console(dict(OFF))
    ns, h = c.ns(), {}
    assert ns['_ep_apply'](h, lambda m: None) is True
    assert c.sent == [{'op': 'epel_repos', 'action': 'apply'}] and h['applied']['W11_epel'] == {'repos': ['epel']}
    ns['_ep_revert'](h, lambda m: None)
    assert c.sent[-1] == {'op': 'epel_repos', 'action': 'revert'} and 'W11_epel' not in h['applied']


def test_an_older_broker_is_called_too_old_not_broken():
    c = Console({'ok': False, 'code': 'DENIED', 'error': 'unknown op: epel_repos'})
    logs = []
    assert c.ns()['_ep_apply']({}, logs.append) is False
    assert 'broker too old, restart pending' in logs[0]


def test_a_standard_box_gets_nothing():
    c = Console(dict(OFF), hardened=False)
    assert c.ns()['_ensure_epel_off'](lambda m: None) is False and c.sent == []


def test_a_hardened_box_with_epel_on_gets_it_turned_off_and_is_saved():
    state = {'off': False}

    def reply(req):
        if req['action'] == 'apply':
            state['off'] = True
        return dict(OFF) if state['off'] else dict(ON)

    c = Console(reply, applied={'W9_access': {}})
    assert c.ns()['_ensure_epel_off'](lambda m: None) is True
    assert c.saved == 1 and 'W11_epel' in c.h['applied']


def test_a_hardened_box_that_verifies_is_left_alone():
    c = Console(dict(OFF), applied={'W11_epel': {}})
    assert c.ns()['_ensure_epel_off'](lambda m: None) is False
    assert [s['action'] for s in c.sent] == ['status']


def test_an_epel_repo_that_came_back_is_turned_off_again():
    state = {'off': False}

    def reply(req):
        if req['action'] == 'apply':
            state['off'] = True
        return dict(OFF) if state['off'] else dict(ON)

    c = Console(reply, applied={'W11_epel': {}})   # applied before, but the database step added EPEL again
    assert c.ns()['_ensure_epel_off'](lambda m: None) is True


def test_the_startup_step_never_raises_on_an_old_broker_and_saves_nothing():
    c = Console({'ok': False, 'code': 'DENIED', 'error': 'unknown op: epel_repos'})
    lines = []
    assert c.ns()['_ensure_epel_off'](lines.append) is False
    assert c.saved == 0 and 'NOT applied' in lines[-1]


def test_verify_names_the_repo_that_is_still_on():
    ok, why = Console(dict(ON)).ns()['_ep_verify']({'applied': {'W11_epel': {}}})
    assert ok is False and 'epel' in why


def test_verify_is_false_when_it_was_never_applied():
    assert Console(dict(OFF)).ns()['_ep_verify']({})[0] is False


def test_ubuntu_has_nothing_to_do_and_does_not_fail():
    c = Console({'ok': True, 'skipped': 'no yum repos on this host', 'repos': {}, 'enabled': [], 'changed': []})
    ns = c.ns()
    h = {}
    assert ns['_ep_apply'](h, lambda m: None) is True
    assert ns['_ep_verify'](h) == (True, 'not applicable on this host')


def test_not_linux_does_nothing_and_does_not_fail():
    c = Console(dict(OFF), platform='darwin')
    assert c.ns()['_ep_apply']({}, lambda m: None) is True and c.sent == []


# ── --enablerepo=epel only where W11 turned EPEL off ─────────────────────────

def test_the_flag_is_empty_unless_w11_is_applied_and_an_epel_repo_exists(tmp_path):
    d = tmp_path / 'r'
    d.mkdir()
    (d / 'epel.repo').write_text(EPEL)
    (d / 'crb.repo').write_text(CRB)
    assert Console({}, applied={}).ns()['_epel_flag'](str(d)) == ''                  # Standard
    assert Console({}, applied={'W11_epel': {}}).ns()['_epel_flag'](str(d)) == '--enablerepo=epel '
    d2 = tmp_path / 'r2'
    d2.mkdir()
    (d2 / 'crb.repo').write_text(CRB)
    assert Console({}, applied={'W11_epel': {}}).ns()['_epel_flag'](str(d2)) == ''   # no [epel]: dnf may refuse the id
    assert Console({}, applied={'W11_epel': {}}).ns()['_epel_flag'](str(tmp_path / 'none')) == ''   # Ubuntu


def test_the_flag_is_empty_on_a_broken_state(tmp_path):
    c = Console({}, applied={'W11_epel': {}})
    ns = c.ns()
    ns['load_hardening'] = lambda: 1 / 0
    assert ns['_epel_flag'](str(tmp_path)) == ''


def test_every_local_tak_server_dnf_call_names_epel_and_fail2ban_asks_for_it():
    needles = [
        "dnf install -y {_epel_flag()}./{core_pkg}",
        "dnf install -y {_epel_flag()}{shlex.quote(rpm_path)}",
        "dnf reinstall -y {_epel_flag()}{shlex.quote(rpm_path)}",
        "dnf install -y {_epel_flag()}{shlex.quote(core_rpm_path)}",
        "dnf install -y {_epel_flag()}{pkg} 2>&1",
        "dnf reinstall -y {_epel_flag()}{pkg}",
        "_pkg_install('fail2ban', log_fn=plog, epel=True)",
        "_ep = ['--enablerepo=epel'] if (epel and _epel_flag()) else []",
    ]
    assert [n for n in needles if n not in APP] == []


def test_w11_runs_after_w10_and_before_w1_which_stays_last():
    block = ast.get_source_segment(APP, next(n for n in TREE.body if isinstance(n, ast.FunctionDef)
                                             and n.name == '_hardening_registry'))
    order = [ln.strip().rstrip(',') for ln in block.splitlines() if ln.strip().startswith('_hardening_control_')]
    assert order.index('_hardening_control_w10()') < order.index('_hardening_control_w11()') \
        < order.index('_hardening_control_w1()') == len(order) - 1


def test_the_startup_step_runs_after_the_noexec_step():
    assert APP.index('_ensure_tmp_noexec()\n') < APP.index('_ensure_epel_off()\n')
