# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #2648: a LOCAL Federation Hub deploy must allow SSH before `ufw --force enable`.

The local branch of the hub deploy's Firewall step ran `ufw allow 9101/9102/9103/tcp` and then
`ufw --force enable`. On a box where ufw was OFF, ufw's default input policy (DROP) then dropped every new
SSH connection (found on fi-20261224-041442, Ubuntu 22.04: 55 `[UFW BLOCK] DPT=22` lines, the first 8 seconds
after the enable). The remote branch already allowed 22/tcp.

These tests are red on the base commit (the helpers do not exist, and the local branch has no SSH allow) and
green with the fix. They run the real command list against a fake `ufw`, with the sudo strip a non-root console
applies. What they do NOT cover: a real ufw, a real broker, a real box (the box test does that).
"""
import ast
import os
import pathlib
import re
import stat
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP_SRC = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP_SRC)


def _node_source(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP_SRC, n)
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return ast.get_source_segment(APP_SRC, n)
    return None


def _ns(*names):
    ns = {'os': os, 're': re}
    for name in names:
        src = _node_source(name)
        assert src, f'{name} is not in app.py'
        exec(src, ns)
    return ns


def _ports(files, dropins=None):
    """_fedhub_local_sshd_ports against a fake /etc/ssh: `files` maps path -> text."""
    ns = _ns('_fedhub_local_sshd_ports')

    def read(path):
        if path not in files:
            raise FileNotFoundError(path)
        return files[path]

    def listdir(path):
        if dropins is None:
            raise FileNotFoundError(path)
        return dropins
    return ns['_fedhub_local_sshd_ports'](read=read, listdir=listdir)


# ---- (a) which ports sshd listens on --------------------------------------------------------------------

def test_no_port_line_means_22():
    assert _ports({'/etc/ssh/sshd_config': '# Port 22\nPermitRootLogin no\n'}) == [22]


def test_unreadable_config_means_22():
    assert _ports({}) == [22]


def test_configured_port_is_used_and_22_is_not_added():
    assert _ports({'/etc/ssh/sshd_config': 'Port 2222\n'}) == [2222]


def test_two_port_lines_both_count():
    assert _ports({'/etc/ssh/sshd_config': 'Port 22\nPort 2222\n'}) == [22, 2222]


def test_dropin_port_counts():
    files = {'/etc/ssh/sshd_config': 'Include /etc/ssh/sshd_config.d/*.conf\n',
             '/etc/ssh/sshd_config.d/50-port.conf': 'Port 2200 # moved\n'}
    assert _ports(files, dropins=['50-port.conf', 'README']) == [2200]


def test_bad_port_values_are_skipped():
    assert _ports({'/etc/ssh/sshd_config': 'Port abc\nPort 0\nPort 70000\nPort 2201\n'}) == [2201]


# ---- (b) SSH is allowed before enable, only while ufw is off ---------------------------------------------

def _fn():
    return _ns('_fedhub_local_sshd_ports', '_fedhub_local_ssh_before_enable')['_fedhub_local_ssh_before_enable']


def _run_with(status_out):
    calls = []

    def run(cfg, cmd, timeout=None):
        calls.append(cmd)
        return True, status_out
    return run, calls


def _allow_with(fail_on=()):
    got = []

    def allow(port, proto='tcp'):
        got.append(port)
        return (port not in fail_on), ''
    return allow, got


def test_ufw_off_allows_every_ssh_port_in_order():
    run, calls = _run_with('ufw-off\n')
    allow, got = _allow_with()
    assert _fn()({}, run, allow, ssh_ports=[22, 2222]) == ([22, 2222], True)
    assert got == [22, 2222]
    assert len(calls) == 1 and 'ufw status' in calls[0] and '^Status: active' in calls[0]


def test_ufw_already_active_gets_no_new_rule():
    run, _calls = _run_with('ufw-active\n')
    allow, got = _allow_with()
    assert _fn()({}, run, allow, ssh_ports=[22]) == ([], True)
    assert got == []


def test_a_status_check_that_says_nothing_counts_as_off():
    """An empty answer (the broker refused `ufw status`, ufw is not installed) must allow SSH, never skip it."""
    run, _calls = _run_with('')
    allow, got = _allow_with()
    assert _fn()({}, run, allow, ssh_ports=[22]) == ([22], True)
    assert got == [22]


def test_a_failed_allow_says_not_ok_and_stops():
    run, _calls = _run_with('ufw-off')
    allow, got = _allow_with(fail_on=(22,))
    assert _fn()({}, run, allow, ssh_ports=[22, 2222]) == ([], False)
    assert got == [22]


def test_ports_come_from_sshd_when_none_are_given():
    ns = _ns('_fedhub_local_sshd_ports', '_fedhub_local_ssh_before_enable')
    ns['_read_priv'] = lambda path: 'Port 2222\n' if path == '/etc/ssh/sshd_config' else ''
    run, _calls = _run_with('ufw-off')
    allow, got = _allow_with()
    assert ns['_fedhub_local_ssh_before_enable']({}, run, allow) == ([2222], True)


# ---- (c) the real status command, against a fake ufw, with the non-root sudo strip --------------------------------

@pytest.fixture
def fakebin(tmp_path):
    """A PATH dir with a `ufw` that answers `status` from a state file, and a pass-through `sudo`."""
    b = tmp_path / 'bin'
    b.mkdir()
    state = tmp_path / 'state'
    ufw = b / 'ufw'
    ufw.write_text('#!/bin/sh\n'
                   'if [ "$1" = status ]; then echo "Status: $(cat %s)"; fi\n'
                   'exit 0\n' % state)
    sudo = b / 'sudo'
    sudo.write_text('#!/bin/sh\nexec "$@"\n')
    for f in (ufw, sudo):
        f.chmod(f.stat().st_mode | stat.S_IXUSR)
    return b, state


def _real_status_answer(fakebin, ufw_state, nonroot):
    b, state = fakebin
    state.write_text(ufw_state)
    fns = _ns('_SHELL_CMD_START', '_NONROOT_SUDO_RE', '_NONROOT_SUDO_TAK_RE', '_module_nonroot_shell_line',
              '_fedhub_local_sshd_ports', '_fedhub_local_ssh_before_enable')
    env = dict(os.environ)
    env['PATH'] = f'{b}:{env["PATH"]}'

    def run(cfg, cmd, timeout=None):
        line = fns['_module_nonroot_shell_line'](cmd) if nonroot else cmd
        r = subprocess.run(line, shell=True, capture_output=True, text=True, env=env, timeout=30)
        assert r.returncode == 0, (line, r.stdout, r.stderr)
        return True, r.stdout
    allow, got = _allow_with()
    result = fns['_fedhub_local_ssh_before_enable']({}, run, allow, ssh_ports=[22])
    return result, got


@pytest.mark.parametrize('nonroot', [True, False])
def test_real_status_command_ufw_off_allows_ssh(fakebin, nonroot):
    assert _real_status_answer(fakebin, 'inactive', nonroot) == (([22], True), [22])


@pytest.mark.parametrize('nonroot', [True, False])
def test_real_status_command_ufw_active_allows_nothing(fakebin, nonroot):
    assert _real_status_answer(fakebin, 'active', nonroot) == (([], True), [])


# ---- (d) the deploy uses it, and enable runs only behind it ----------------------------------------------------

def _local_branch_code():
    start = APP_SRC.index("plog('━━━ Firewall (UFW) ━━━')")
    end = APP_SRC.index("plog('━━━ Verify ━━━')", start)
    step = APP_SRC[start:end]
    remote, local = step.split('        else:\n', 1)
    code = '\n'.join(ln for ln in local.splitlines() if not ln.lstrip().startswith('#'))
    return remote, code


def test_deploy_allows_ssh_first_and_enable_is_behind_the_ok_flag():
    _remote, code = _local_branch_code()
    call = code.index('_fedhub_local_ssh_before_enable(cfg, _module_run, _fw_allow)')
    gate = code.index('if _ssh_ok:')
    enable = code.index('ufw --force enable')
    assert call < gate < enable
    assert code.count('ufw --force enable') == 1
    # ops #2844: the 9101-9103 rules come from one helper (per peer address), not a broad `ufw allow` loop
    assert '_fedhub_federation_ports_step(' in code
    assert call < code.index('_fedhub_federation_ports_step(') < gate


def test_remote_branch_is_unchanged_and_still_allows_ssh_first():
    remote, _code = _local_branch_code()
    assert 'ufw allow 22/tcp' in remote
