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
"""ops #1621: the remote Authentik Deploy and the host firewall of the second server.

1. The deploy's firewall step used to allow only `22/tcp` and then run `ufw --force enable`. On a
   second server whose sshd listens on another port (2222) with ufw installed but off, the next SSH
   run from the console was refused. The step now turns the firewall on with the shared helper
   (`_module_fw_ensure_active`, ops #630), which allows the configured SSH port AND the port the
   session came in on first, and the rules shell no longer enables anything.
2. The firewall step ends with a reload. On a firewalld on the iptables backend a reload can clear
   DOCKER-USER, so the port lock (ops #631) is written once more after that step.

The shells run for real against stand-in `sudo` / `ufw` binaries; the deploy wiring is checked on
the source.
"""

import ast
import ipaddress
import os
import pathlib
import re
import stat
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
_SH = '/bin/sh'

_FUNCS = ('_remote_console_ssh_ip', '_remote_console_allow_ips', '_remote_authentik_host_fw_sh',
          '_remote_authentik_host_fw', '_remote_fw_ensure_sh')
_CONSTS = ('REMOTE_AUTHENTIK_HOST_FW_PORTS', '_REMOTE_SUDO_SH', '_DOCKER_NOT_BRIDGE_SH')


def _ns(module_run=None, fw_active=None):
    ns = {'ipaddress': ipaddress, 'AK_ACTION_NEEDED': 'Action needed:',
          '_module_run': module_run or (lambda *a, **k: (True, 'INFRATAK_FW ufw on')),
          '_fedhub_caddy_source_ip': lambda s: None,
          '_remote_module_peer_ips': lambda s, own: [],
          '_module_fw_ensure_active': fw_active or (lambda cfg, log_fn=None: (True, 'ufw', 'active'))}
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
            exec(ast.get_source_segment(APP, node), ns)
        elif isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') in _CONSTS:
            exec(ast.get_source_segment(APP, node), ns)
    missing = [n for n in _FUNCS + _CONSTS if n not in ns]
    assert not missing, f'ops #1621 helpers missing from app.py: {missing}'
    return ns


def _func_src(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found in app.py')


# ── the rules shell never turns a firewall on and never picks the SSH port ───

def test_rules_shell_does_not_allow_port_22_or_enable_ufw():
    """Proof test (fails on dev and on PR 843's branch): this is the line that cut the console's SSH
    to a box with sshd on 2222."""
    sh = _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9'])
    assert 'allow 22' not in sh
    assert '--force enable' not in sh
    assert 'ufw enable' not in sh
    assert 'enable --now' not in sh


def test_rules_shell_takes_no_enable_argument():
    with pytest.raises(TypeError):
        _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9'], enable=True)


# ── the wrapper turns the firewall on first, with the shared helper ──────────

def _run_wrapper(enable, fw_active):
    order = []

    def run(cfg, cmd, timeout=120, log_fn=None):
        if cmd.startswith('echo "SSHSRC'):
            return True, 'SSHSRC 10.0.0.9'
        order.append('rules')
        return True, 'INFRATAK_FW ufw on'

    def active(cfg, log_fn=None):
        order.append('ensure_active')
        return fw_active(cfg, log_fn)

    log = []
    ns = _ns(run, active)
    cfg = {'target_mode': 'remote', 'remote': {'host': '10.0.0.15', 'ssh_port': 2222}}
    ips = ns['_remote_authentik_host_fw'](cfg, {}, log.append, enable=enable)
    return order, log, ips


def test_deploy_turns_the_firewall_on_before_it_writes_the_rules():
    order, log, ips = _run_wrapper(True, lambda c, l: (True, 'ufw', 'turned on'))
    assert order == ['ensure_active', 'rules']
    assert ips == ['10.0.0.9']


def test_update_config_does_not_turn_the_firewall_on():
    """A box already in service keeps its firewall on or off as the operator left it."""
    order, _log, _ips = _run_wrapper(False, lambda c, l: (True, 'ufw', 'active'))
    assert order == ['rules']


def test_deploy_still_writes_the_rules_and_says_so_when_the_firewall_cannot_be_turned_on():
    order, log, ips = _run_wrapper(True, lambda c, l: (False, 'ufw', 'ufw is installed but off and could '
                                                       'not be turned on (the SSH user needs root or passwordless sudo)'))
    assert order == ['ensure_active', 'rules']
    assert ips == ['10.0.0.9']
    assert any(m.lstrip().startswith('⚠') and 'not on' in m and 'port lock' in m for m in log), log


# ── the real pair of shells on a box with sshd on 2222 and ufw off ───────────

def _stand_in_box(tmp_path, tools):
    """A box where ufw is installed and OFF. `sudo` logs every call and flips ufw to active when it
    sees `ufw --force enable`. Returns (bin dir, calls log)."""
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    log = tmp_path / 'calls.log'
    state = tmp_path / 'ufw-active'
    sudo = bindir / 'sudo'
    sudo.write_text(
        f'#!{_SH}\n'
        'if [ "$1" = "-n" ]; then shift; fi\n'
        'case "$1 $2" in\n'
        f'  "ufw status") [ -f "{state}" ] && echo "Status: active" || echo "Status: inactive"; exit 0;;\n'
        'esac\n'
        f'echo "$@" >> "{log}"\n'
        f'[ "$1 $2 $3" = "ufw --force enable" ] && : > "{state}"\n'
        'exit 0\n')
    sudo.chmod(sudo.stat().st_mode | stat.S_IEXEC)
    for tool in tools:
        f = bindir / tool
        f.write_text(f'#!{_SH}\nexit 0\n')
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    for name in ('grep', 'id'):
        os.symlink(subprocess.run(['which', name], capture_output=True, text=True).stdout.strip(),
                   bindir / name)
    return bindir, log


def _run(bindir, sh, ssh_connection):
    env = {'PATH': str(bindir)}
    if ssh_connection:
        env['SSH_CONNECTION'] = ssh_connection
    r = subprocess.run([_SH, '-c', sh], capture_output=True, text=True, timeout=30, env=env)
    assert r.returncode == 0, r.stderr
    return r.stdout


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
@pytest.mark.parametrize('ssh_port,session_port', [(2222, 2222), (22, 2222), (2222, 22)])
def test_sshd_on_another_port_stays_reachable_when_the_deploy_turns_ufw_on(tmp_path, ssh_port, session_port):
    """The customer state of ops #1621: ufw installed but off, sshd on a port that is not 22. The
    deploy's two shells, in the order the deploy runs them, must allow the SSH port (the setting
    AND the session's own port) before ufw is enabled, and nothing after that may close it."""
    ns = _ns()
    bindir, log = _stand_in_box(tmp_path, ['ufw'])
    out = _run(bindir, ns['_remote_fw_ensure_sh'](ssh_port), f'10.0.0.9 51000 10.0.0.15 {session_port}')
    assert 'FW_STATE=active BE=ufw NOW=1' in out
    _run(bindir, ns['_remote_authentik_host_fw_sh'](['10.0.0.9']), None)
    calls = log.read_text().splitlines()
    enable_at = calls.index('ufw --force enable')
    for port in {ssh_port, session_port}:
        assert f'ufw allow {port}/tcp' in calls[:enable_at], (port, calls)
    assert calls.count('ufw --force enable') == 1, 'turned on once, by the shared helper'
    after = calls[enable_at + 1:]
    assert not [c for c in after if re.search(r'ufw (deny|delete)[^0-9]*(%s)/tcp' % '|'.join(
        str(p) for p in {ssh_port, session_port}), c)], 'the rules never touch the SSH port'
    assert 'ufw allow from 10.0.0.9 to any port 389 proto tcp' in after


# ── the deploy: lock, firewall step, lock again ─────────────────────────────

def test_deploy_writes_the_port_lock_again_after_the_firewall_step():
    """Fix 2: the firewall step ends with a reload; the lock is written after it."""
    src = _func_src('_run_authentik_deploy_remote')
    guards = [m.start() for m in re.finditer(r'_remote_authentik_port_guard\(deploy_cfg, settings', src)]
    assert len(guards) == 2, 'once before the containers start, once after the firewall step'
    fw = src.index('_remote_authentik_host_fw(deploy_cfg, settings, plog)')
    assert guards[0] < src.index('docker compose up -d') < fw < guards[1]
    assert guards[1] < src.index('_authentik_fix_trusted_proxy_cidrs(plog)')


def test_deploy_says_so_when_the_second_lock_fails():
    src = _func_src('_run_authentik_deploy_remote')
    tail = src[src.index('_remote_authentik_host_fw(deploy_cfg, settings, plog)'):]
    assert 'if not _ak_guard2_ok' in tail and 'Update config' in tail[:tail.index('_authentik_fix_trusted_proxy_cidrs')]


def test_the_deploy_no_longer_opens_only_port_22_before_ufw_enable():
    """No inline firewall command is left in the deploy; every firewall step goes through the
    shared helpers."""
    src = _func_src('_run_authentik_deploy_remote')
    assert 'ufw allow 22' not in src and '--force enable' not in src and 'ufw enable' not in src
    assert 'ufw allow 22' not in _func_src('_remote_authentik_host_fw_sh')
    assert '_module_fw_ensure_active(deploy_cfg, log_fn=plog)' in _func_src('_remote_authentik_host_fw')
