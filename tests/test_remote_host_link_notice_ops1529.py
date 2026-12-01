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
"""ops #1529: modules on a remote host. Page notes about the link, and source-scoped host
firewall rules for a remote Authentik.

- The remote Authentik box's own firewall (ufw / firewalld) gets the port guard's address list
  (the console as the box sees it over SSH, Settings → Server IP, peer module hosts). No
  address: no allow rule. A rule for 389/636/9090 that names no source is removed.
- The Authentik, CloudTAK and Node-RED pages say at "On a remote host (SSH)" that the link
  needs a private network, and show a banner when the saved remote host is a public address.
The pure helpers run for real (the shell too, against stand-in ufw / firewall-cmd binaries);
the deploy wiring is checked on the source.
"""

import ast
import ipaddress
import os
import pathlib
import shutil
import stat
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
TEMPLATES = REPO / 'templates'

_CONSTS = ('REMOTE_AUTHENTIK_HOST_FW_PORTS',)
_FUNCS = ('_remote_console_ssh_ip', '_remote_console_allow_ips', '_remote_authentik_host_fw_sh',
          '_remote_authentik_host_fw', '_remote_link_address_kind', '_remote_link_public_host')
_SH = '/bin/sh'


def _ns(module_run=None, server_ip=None, settings=None, peers=()):
    ns = {'ipaddress': ipaddress, 'AK_ACTION_NEEDED': 'Action needed:',
          '_module_run': module_run or (lambda *a, **k: (True, '')),
          '_fedhub_caddy_source_ip': lambda s: server_ip,
          '_remote_module_peer_ips': lambda s, own: list(peers),
          'load_settings': lambda: settings or {},
          '_get_module_deployment_config': lambda s, k: {
              'target_mode': (s.get(k) or {}).get('target_mode', 'local'),
              'remote': {'host': ((s.get(k) or {}).get('remote') or {}).get('host', '')}}}
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
            exec(ast.get_source_segment(APP, node), ns)
        elif isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') in _CONSTS:
            exec(ast.get_source_segment(APP, node), ns)
    missing = [n for n in _FUNCS + _CONSTS if n not in ns]
    assert not missing, f'ops #1529 helpers missing from app.py: {missing}'
    return ns


def _func_src(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found in app.py')


def _ssh_says(src):
    def run(cfg, cmd, timeout=120, log_fn=None):
        assert cmd.startswith('echo "SSHSRC'), cmd
        return True, f'SSHSRC {src}'
    return run


# ── the address list ─────────────────────────────────────────────────────────

def test_allow_list_is_the_ssh_source_server_ip_and_peers():
    ips = _ns(_ssh_says('10.0.0.9'), server_ip='198.51.100.7')['_remote_console_allow_ips'](
        {'target_mode': 'remote'}, {}, extra_allow=['10.0.0.20', '10.0.0.9'])
    assert ips == ['10.0.0.20', '10.0.0.9', '198.51.100.7']


def test_allow_list_works_with_no_server_ip():
    """Settings → Server IP is empty: the SSH session still names the console."""
    ips = _ns(_ssh_says('10.0.0.9'), server_ip=None)['_remote_console_allow_ips'](
        {'target_mode': 'remote'}, {})
    assert ips == ['10.0.0.9']


@pytest.mark.parametrize('junk', ['', '$(reboot)', '10.0.0.9; reboot', 'fe80::1', '10.0.0.9/0',
                                  'console.example.com', '999.1.1.1'])
def test_allow_list_drops_everything_that_is_not_an_ipv4_address(junk):
    ips = _ns(_ssh_says(junk), server_ip=None)['_remote_console_allow_ips'](
        {'target_mode': 'remote'}, {}, extra_allow=[junk])
    assert ips == []


# ── the firewall shell ───────────────────────────────────────────────────────

def test_firewall_shell_scopes_every_port_to_each_address():
    sh = _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9', '198.51.100.7'])
    for ip in ('10.0.0.9', '198.51.100.7'):
        for p in (389, 636, 9090):
            assert f'ufw allow from {ip} to any port {p} proto tcp' in sh
            assert (f'--add-rich-rule="rule family=ipv4 source address={ip} '
                    f'port port={p} protocol=tcp accept"') in sh


@pytest.mark.parametrize('ips', [[], ['10.0.0.9']])
def test_firewall_shell_names_a_source_in_every_allow_rule(ips):
    sh = _ns()['_remote_authentik_host_fw_sh'](ips)
    for p in (389, 636, 9090, 9443):
        assert f'ufw allow {p}/tcp' not in sh, p
        assert f'--add-port={p}/tcp' not in sh, p
    assert 'ufw allow 22/tcp' in sh, 'SSH stays open before ufw is enabled'


def test_firewall_shell_with_no_address_adds_no_allow_rule():
    sh = _ns()['_remote_authentik_host_fw_sh']([])
    assert 'add-rich-rule' not in sh
    # the one `allow from` left is the box's own Docker bridges ("$_s"), never a fixed address
    assert [w.split()[0] for w in sh.split('allow from ')[1:]] == ['"$_s"']
    for p in (389, 636, 9090, 9443):
        assert f'ufw deny {p}/tcp' in sh


def test_firewall_shell_removes_rules_that_name_no_source():
    sh = _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9'])
    for p in (389, 636, 9090):
        assert f'ufw delete allow {p}/tcp' in sh
        assert f'firewall-cmd --permanent --remove-port={p}/tcp' in sh


def test_firewall_shell_puts_each_deny_after_the_allow_rules():
    """ufw takes the first match: a deny from an earlier deploy must not sit above a new allow."""
    sh = _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9'])
    for p in (389, 636, 9090):
        drop = sh.index(f'ufw delete deny {p}/tcp')
        allow = sh.index(f'ufw allow from 10.0.0.9 to any port {p} proto tcp')
        deny = sh.index(f'ufw deny {p}/tcp')
        assert drop < allow < deny, p


@pytest.mark.parametrize('bad', ['10.0.0.9; reboot', '$(reboot)', '10.0.0.0/8', 'host', ''])
def test_firewall_shell_refuses_what_is_not_an_ipv4_address(bad):
    with pytest.raises(ValueError):
        _ns()['_remote_authentik_host_fw_sh']([bad])


def _run_sh_with_stand_ins(tmp_path, sh, tools, state='on', docker_nets=None):
    """Run the shell with stand-in `sudo` and firewall tools. Returns (calls, stdout): the
    rule commands `sudo` was asked to run, and what the shell printed. `sudo ufw status` and
    `systemctl is-active firewalld` (the two state questions) answer as `state` says.
    `docker_nets` is {network id: what `docker network inspect` prints for it}: the box's
    Docker bridge networks. None is a box where `docker` answers nothing. The two docker
    questions are reads, so they are not in `calls`."""
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    log = tmp_path / 'calls.log'
    nets = docker_nets or {}
    for i, (net, subnets) in enumerate(nets.items()):
        (tmp_path / f'net-{i}').write_text(subnets + '\n')
    sudo = bindir / 'sudo'
    sudo.write_text(
        f'#!{_SH}\n'
        'case "$1 $2" in\n'
        f'  "ufw status") [ "{state}" = on ] && echo "Status: active" || echo "Status: inactive"; exit 0;;\n'
        'esac\n'
        'if [ "$1 $2 $3" = "docker network ls" ]; then\n'
        + ''.join(f'  echo {net}\n' for net in nets) +
        '  exit 0\nfi\n'
        'if [ "$1 $2 $3" = "docker network inspect" ]; then\n'
        '  for last; do :; done\n'
        '  case "$last" in\n'
        + ''.join(f'    {net}) while IFS= read -r l; do printf "%s\\n" "$l"; done < "{tmp_path}/net-{i}";;\n'
                  for i, net in enumerate(nets)) +
        '  esac\n  exit 0\nfi\n'
        f'echo "$@" >> "{log}"\n')
    sudo.chmod(sudo.stat().st_mode | stat.S_IEXEC)
    for tool in tools:
        f = bindir / tool
        f.write_text(f'#!{_SH}\nexit 0\n')
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    systemctl = bindir / 'systemctl'
    systemctl.write_text(f'#!{_SH}\n[ "{state}" = on ] && exit 0 || exit 3\n')
    systemctl.chmod(systemctl.stat().st_mode | stat.S_IEXEC)
    os.symlink(shutil.which('grep'), bindir / 'grep')
    r = subprocess.run([_SH, '-c', sh], capture_output=True, text=True, timeout=30,
                       env={'PATH': str(bindir)})   # stand-ins only: a real ufw on this box is not found
    assert r.returncode == 0, r.stderr
    return (log.read_text().splitlines() if log.exists() else []), r.stdout.splitlines()


def _run_with_stand_ins(tmp_path, sh, tools):
    return _run_sh_with_stand_ins(tmp_path, sh, tools)[0]


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_firewall_shell_runs_on_a_ufw_box(tmp_path):
    calls = _run_with_stand_ins(tmp_path, _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9']), ['ufw'])
    assert calls[0] == 'ufw allow 22/tcp'
    assert 'ufw allow from 10.0.0.9 to any port 389 proto tcp' in calls
    assert 'ufw allow from 10.0.0.9 to any port 9090 proto tcp' in calls
    assert calls[-2:] == ['ufw --force enable', 'ufw reload']
    assert not [c for c in calls if c.startswith('firewall-cmd')], 'no firewalld on this box'
    assert not [c for c in calls if c.startswith('ufw allow') and ' from ' not in c
                and c != 'ufw allow 22/tcp'], 'every allow rule names a source'


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_firewall_shell_runs_on_a_firewalld_box(tmp_path):
    calls = _run_with_stand_ins(tmp_path, _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9']),
                                ['firewall-cmd'])
    assert not [c for c in calls if c.startswith('ufw')], 'no ufw on this box'
    assert 'firewall-cmd --permanent --remove-port=389/tcp' in calls
    assert ('firewall-cmd --permanent --add-rich-rule=rule family=ipv4 source address=10.0.0.9 '
            'port port=636 protocol=tcp accept') in calls
    assert calls[-1] == 'firewall-cmd --reload'
    assert not [c for c in calls if '--add-port' in c], 'every allow rule names a source'


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_firewall_shell_is_harmless_on_a_box_with_no_firewall(tmp_path):
    assert _run_with_stand_ins(tmp_path, _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9']), []) == []


_BRIDGE_RULE = 'ufw allow from {} to any port 389,636,9090 proto tcp'


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
@pytest.mark.parametrize('enable', [True, False])
def test_firewall_shell_lets_the_box_own_docker_bridges_in(tmp_path, enable):
    """Box result 8 (two-VM cell, Tue Dec 1, 2026): with the old rule that named no source, a
    container on the second server reached Authentik on that box's own address through ufw.
    Update config removed that rule and added the denies, and the container got no answer.
    The port guard lets the box's own Docker bridges in; ufw must do the same, above the deny."""
    sh = _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9'], enable=enable)
    calls, _out = _run_sh_with_stand_ins(
        tmp_path, sh, ['ufw'],
        docker_nets={'aaa111': '172.17.0.0/16', 'bbb222': '172.18.0.0/16 fd00:18::/64', 'ccc333': ''})
    for subnet in ('172.17.0.0/16', '172.18.0.0/16'):
        rule = _BRIDGE_RULE.format(subnet)
        assert calls.count(rule) == 1, (subnet, calls)
        for p in (389, 636, 9090):
            assert calls.index(f'ufw delete deny {p}/tcp') < calls.index(rule) < calls.index(f'ufw deny {p}/tcp'), p
    assert not [c for c in calls if 'fd00' in c], 'an IPv6 subnet gets no rule'
    # the console's own rules are the same lines as before
    for p in (389, 636, 9090):
        assert f'ufw allow from 10.0.0.9 to any port {p} proto tcp' in calls
    assert not [c for c in calls if c.startswith('ufw allow') and ' from ' not in c
                and c != 'ufw allow 22/tcp'], 'every allow rule names a source'


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
@pytest.mark.parametrize('bad', ['fd00:18::/64', '0.0.0.0/0', '10.0.0.0/4', '172.18.0.0/16/1',
                                 '172.18.0.0/16;reboot', '$(reboot)', '`reboot`', '172.18.0.0',
                                 '172.18/16', 'bridge', '-h', '172.18.0.0/16|reboot'])
def test_firewall_shell_skips_a_docker_answer_that_is_not_a_plain_ipv4_subnet(tmp_path, bad):
    calls, _out = _run_sh_with_stand_ins(
        tmp_path, _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9']), ['ufw'],
        docker_nets={'aaa111': bad, 'bbb222': '172.19.0.0/16'})
    froms = [c for c in calls if c.startswith('ufw allow from ')]
    assert froms == [f'ufw allow from 10.0.0.9 to any port {p} proto tcp' for p in (389, 636, 9090)] \
        + [_BRIDGE_RULE.format('172.19.0.0/16')], froms
    assert not [c for c in calls if 'reboot' in c]
    assert calls[-2:] == ['ufw --force enable', 'ufw reload'], 'the rest of the shell still ran'


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_firewall_shell_with_no_docker_answer_writes_the_rules_it_wrote_before(tmp_path):
    calls, out = _run_sh_with_stand_ins(tmp_path, _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9']), ['ufw'])
    assert [c for c in calls if c.startswith('ufw allow from ')] == [
        f'ufw allow from 10.0.0.9 to any port {p} proto tcp' for p in (389, 636, 9090)]
    assert [c for c in calls if c.startswith('ufw deny ')] == [f'ufw deny {p}/tcp' for p in (389, 636, 9090, 9443)]
    assert out == ['INFRATAK_FW ufw on']


def test_firewall_shell_asks_docker_only_inside_the_ufw_part():
    """firewalld is not changed: Docker puts its bridges in its own `docker` zone there."""
    sh = _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9'])
    ufw_part, fwd_part = sh.split('command -v firewall-cmd', 1)
    assert ufw_part.count('docker network ls -q --filter driver=bridge') == 1
    assert 'docker' not in fwd_part


def test_update_config_shell_leaves_ufw_on_or_off_as_it_is():
    """enable=False (Update config on a box deployed earlier): rules only, no `ufw enable`."""
    sh = _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9'], enable=False)
    assert 'ufw --force enable' not in sh and 'ufw allow 22/tcp' not in sh
    assert 'ufw allow from 10.0.0.9 to any port 389 proto tcp' in sh
    assert 'ufw delete allow 9090/tcp' in sh and 'ufw deny 9090/tcp' in sh
    on = _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9'])
    assert 'ufw --force enable' in on and 'ufw allow 22/tcp' in on, 'the deploy turns ufw on, as before'


def _remote_box(sent, ssh_src='10.0.0.9', fw_ok=True, fw_out='Rule added\nINFRATAK_FW ufw on'):
    """A stand-in remote host. `fw_out` is what the firewall shell prints there: by default a
    box with ufw turned on."""
    def run(cfg, cmd, timeout=120, log_fn=None):
        sent.append((cmd, timeout))
        if cmd.startswith('echo "SSHSRC'):
            return True, f'SSHSRC {ssh_src}'
        return fw_ok, fw_out if fw_ok else 'ssh: connect to host 10.0.0.15 port 22: Connection timed out'
    return run


def test_wrapper_writes_the_rules_for_console_and_peers_and_says_so():
    sent, log = [], []
    ips = _ns(_remote_box(sent), server_ip='198.51.100.7', peers=['10.0.0.20'])['_remote_authentik_host_fw'](
        {'target_mode': 'remote'}, {}, log.append)
    assert ips == ['10.0.0.20', '10.0.0.9', '198.51.100.7']
    cmd, timeout = sent[-1]
    assert timeout >= 90, 'a dozen ufw calls need more than the old 20 seconds'
    for ip in ips:
        assert f'ufw allow from {ip} to any port 9090 proto tcp' in cmd
    assert len(log) == 1 and log[0].startswith('✓') and '10.0.0.9' in log[0]


def test_wrapper_with_no_address_writes_no_allow_rule_and_warns():
    sent, log = [], []
    ips = _ns(_remote_box(sent, ssh_src=''), server_ip=None)['_remote_authentik_host_fw'](
        {'target_mode': 'remote'}, {}, log.append)
    assert ips == []
    # no allow rule for a fixed address; the box's own Docker bridges ("$_s") are the one left
    assert [w.split()[0] for w in sent[-1][0].split('allow from ')[1:]] == ['"$_s"']
    assert len(log) == 1 and log[0].startswith('⚠') and 'Server IP' in log[0]


def test_wrapper_says_when_the_rules_were_not_written():
    """The result is checked: a failed run is never logged as hardened."""
    sent, log = [], []
    ips = _ns(_remote_box(sent, fw_ok=False))['_remote_authentik_host_fw'](
        {'target_mode': 'remote'}, {}, log.append)
    assert ips is None
    assert len(log) == 1 and log[0].startswith('⚠') and 'hardened' not in log[0]


def test_wrapper_passes_enable_through():
    sent = []
    _ns(_remote_box(sent))['_remote_authentik_host_fw']({'target_mode': 'remote'}, {}, lambda m: None, enable=False)
    assert 'ufw --force enable' not in sent[-1][0]


# ── the log line says what is true on the remote host ───────────────────────

@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
@pytest.mark.parametrize('tools,state,said', [
    (['ufw'], 'on', ['INFRATAK_FW ufw on']),
    (['ufw'], 'off', ['INFRATAK_FW ufw off']),
    (['firewall-cmd'], 'on', ['INFRATAK_FW firewalld on']),
    (['firewall-cmd'], 'off', ['INFRATAK_FW firewalld off']),
    (['ufw', 'firewall-cmd'], 'on', ['INFRATAK_FW ufw on', 'INFRATAK_FW firewalld on']),
    ([], 'on', []),
])
def test_firewall_shell_says_which_tool_it_found_and_if_it_is_on(tmp_path, tools, state, said):
    for enable in (True, False):
        sub = tmp_path / str(enable)
        sub.mkdir()
        _calls, out = _run_sh_with_stand_ins(
            sub, _ns()['_remote_authentik_host_fw_sh'](['10.0.0.9'], enable=enable), tools, state=state)
        assert [ln for ln in out if ln.startswith('INFRATAK_FW')] == said


def _wrapper_log(fw_out, enable=True, ssh_src='10.0.0.9'):
    sent, log = [], []
    out = _ns(_remote_box(sent, ssh_src=ssh_src, fw_out=fw_out), server_ip=None)['_remote_authentik_host_fw'](
        {'target_mode': 'remote'}, {}, log.append, enable=enable)
    assert len(log) == 1
    return out, log[0]


def test_wrapper_says_hardened_only_when_a_firewall_is_on():
    out, line = _wrapper_log('Rule added\nINFRATAK_FW ufw on')
    assert out == ['10.0.0.9'] and line.startswith('✓ Firewall hardened (ufw)')
    out, line = _wrapper_log('success\nINFRATAK_FW firewalld on')
    assert out == ['10.0.0.9'] and line.startswith('✓ Firewall hardened (firewalld)')


@pytest.mark.parametrize('fw_out', ['', 'bash: line 1: something else', 'INFRATAK_FW iptables on',
                                    'INFRATAK_FW ufw maybe'])
def test_wrapper_on_a_box_with_no_firewall_tool_does_not_say_hardened(fw_out):
    out, line = _wrapper_log(fw_out)
    assert out is None
    assert 'No ufw or firewalld' in line and 'port lock' in line
    assert '✓' not in line and 'hardened' not in line
    assert '⚠' not in line and '✗' not in line, 'a state of the box, not a failed step of Update config'


@pytest.mark.parametrize('fw_out,name', [('INFRATAK_FW ufw off', 'ufw'), ('INFRATAK_FW firewalld off', 'firewalld')])
def test_wrapper_says_when_the_firewall_is_off(fw_out, name):
    """Update config leaves ufw off if it was off: the rules are there, but nothing applies them."""
    out, line = _wrapper_log(fw_out, enable=False)
    assert out == ['10.0.0.9']
    assert f'{name} is off' in line and '10.0.0.9' in line
    assert '✓' not in line and 'hardened' not in line and '⚠' not in line


# ── a console that reaches the remote host on a private address ──────────────
# Settings → Server IP is the console's PUBLIC address. A rule made from it alone would shut
# out a console that reaches the remote host on a private address (same VPC, a VPN).

_PRIVATE, _PUBLIC = '10.0.0.9', '198.51.100.7'


@pytest.mark.parametrize('answer,ip', [
    ((True, f'SSHSRC {_PRIVATE}'), _PRIVATE),
    ((True, f'Welcome to the box\nSSHSRC {_PRIVATE}'), _PRIVATE),     # a login banner first
    ((True, 'SSHSRC'), ''),                                           # $SSH_CLIENT is empty
    ((True, 'SSHSRC 2001:db8::5'), ''),                               # the session went over IPv6
    ((True, 'SSHSRC 10.0.0.9; reboot'), ''),
    ((False, 'ssh: connect to host 10.0.0.15 port 22: Connection timed out'), ''),
    ((False, ''), ''), ((True, None), ''),
])
def test_ssh_ip_is_the_address_the_remote_host_sees_or_nothing(answer, ip):
    ns = _ns(lambda cfg, cmd, timeout=120, log_fn=None: answer)
    assert ns['_remote_console_ssh_ip']({'target_mode': 'remote'}) == ip


def test_ssh_and_the_module_traffic_go_to_the_same_remote_host():
    """Why the SSH source is the right one: Caddy's upstream, the console's API calls and the
    SSH run all take `remote.host` of the same deployment config."""
    assert "cfg.get('remote', {}).get('host')" in _func_src('_get_authentik_upstream')
    assert '_get_authentik_upstream(settings)' in _func_src('_get_authentik_api_url')
    assert "_ssh_probe(remote, cmd, timeout=timeout)" in _func_src('_module_run')
    assert "host_cfg.get('host')" in _func_src('_ssh_probe')


@pytest.mark.parametrize('enable', [True, False])
def test_console_on_a_private_address_keeps_its_way_in(enable):
    """The lead's case (ops #1529): the rule names the private address the remote host sees,
    beside Server IP, and each allow sits above the deny for its port."""
    sent, log = [], []
    ips = _ns(_remote_box(sent, ssh_src=_PRIVATE), server_ip=_PUBLIC)['_remote_authentik_host_fw'](
        {'target_mode': 'remote'}, {}, log.append, enable=enable)
    assert ips == [_PRIVATE, _PUBLIC]
    cmd = sent[-1][0]
    for p in (389, 636, 9090):
        allow = cmd.index(f'ufw allow from {_PRIVATE} to any port {p} proto tcp')
        assert cmd.index(f'ufw delete deny {p}/tcp') < allow < cmd.index(f'ufw deny {p}/tcp'), p
        assert (f'--add-rich-rule="rule family=ipv4 source address={_PRIVATE} '
                f'port port={p} protocol=tcp accept"') in cmd
    assert len(log) == 1 and log[0].startswith('✓') and _PRIVATE in log[0]


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_console_on_a_private_address_on_a_ufw_box(tmp_path):
    """Run for real against a stand-in ufw: the private address gets its allow rules, and no
    deny for a port runs before them."""
    sent = []
    _ns(_remote_box(sent, ssh_src=_PRIVATE), server_ip=_PUBLIC)['_remote_authentik_host_fw'](
        {'target_mode': 'remote'}, {}, lambda m: None, enable=False)
    calls = _run_with_stand_ins(tmp_path, sent[-1][0], ['ufw'])
    for p in (389, 636, 9090):
        assert calls.index(f'ufw allow from {_PRIVATE} to any port {p} proto tcp') < calls.index(f'ufw deny {p}/tcp')


@pytest.mark.parametrize('ssh_answer', [
    (True, 'SSHSRC'),                      # no $SSH_CLIENT in the session
    (True, 'SSHSRC 2001:db8::5'),          # the session went over IPv6
    (False, 'ssh: connect to host 10.0.0.15 port 22: Connection timed out'),
])
@pytest.mark.parametrize('server_ip', [_PUBLIC, None])
def test_update_config_leaves_the_firewall_alone_when_ssh_does_not_show_the_console(ssh_answer, server_ip):
    """Proof test (ops #1529, private-address console): a box in service never gets a rule set
    made from Server IP alone. Nothing is written, nothing is removed, one line says so."""
    sent, log = [], []

    def run(cfg, cmd, timeout=120, log_fn=None):
        sent.append(cmd)
        return ssh_answer if cmd.startswith('echo "SSHSRC') else (True, '')

    out = _ns(run, server_ip=server_ip, peers=['10.0.0.20'])['_remote_authentik_host_fw'](
        {'target_mode': 'remote'}, {}, log.append, enable=False)
    assert out is None
    assert [c for c in sent if not c.startswith('echo "SSHSRC')] == [], 'no firewall command was sent'
    assert len(log) == 1 and 'left as they are' in log[0] and 'hardened' not in log[0]
    # Update config counts a ⚠ line as a failed step unless it is tagged as a note
    # (run_authentik_deploy.plog). No retry clears SSH over IPv6, so this one is a note.
    assert '⚠' in log[0] and 'Action needed:' in log[0]


def test_deploy_with_no_ssh_address_stays_closed_to_everyone_but_server_ip():
    """A Deploy starts Authentik from empty and turns ufw on, so there is no rule to keep: it
    never opens the ports to everyone (the old fallback). Server IP alone is what dev wrote."""
    sent, log = [], []
    ips = _ns(_remote_box(sent, ssh_src=''), server_ip=_PUBLIC)['_remote_authentik_host_fw'](
        {'target_mode': 'remote'}, {}, log.append)
    assert ips == [_PUBLIC]
    for p in (389, 636, 9090):
        assert f'ufw allow {p}/tcp' not in sent[-1][0]
        assert f'ufw allow from {_PUBLIC} to any port {p} proto tcp' in sent[-1][0]


def test_the_wrapper_asks_the_ssh_session_once():
    sent = []
    _ns(_remote_box(sent))['_remote_authentik_host_fw']({'target_mode': 'remote'}, {}, lambda m: None)
    assert len([c for c, _t in sent if c.startswith('echo "SSHSRC')]) == 1


# ── the deploy uses it ───────────────────────────────────────────────────────

def test_remote_authentik_deploy_scopes_ldap_and_admin_ports_to_the_console():
    """Proof test: every host firewall rule the deploy writes for 389, 636 and 9090 names a
    source address, taken from the port guard's kinds of sources."""
    src = _func_src('_run_authentik_deploy_remote')
    for p in (389, 636, 9090):
        assert f'ufw allow {p}/tcp' not in src, p
        assert f'--add-port={p}/tcp' not in src, p
    assert 'left public' not in src
    assert '_remote_authentik_host_fw(deploy_cfg, settings, plog)' in src
    wrapper = _func_src('_remote_authentik_host_fw')
    assert "_remote_module_peer_ips(settings, 'authentik_deployment')" in wrapper
    assert '_remote_authentik_host_fw_sh(ips, enable=enable)' in wrapper


def test_update_config_gives_an_earlier_box_the_same_rules_without_turning_ufw_on():
    """A new Deploy starts Authentik from empty, so Update config is the road for a box
    that is already deployed."""
    src = _func_src('_run_authentik_reconfigure_remote')
    guard = src.index('_remote_authentik_port_guard(deploy_cfg, settings')
    fw = src.index('_remote_authentik_host_fw(deploy_cfg, settings, plog, enable=False)')
    # The host firewall step ends with a firewall reload. The port guard is written after it,
    # so the guard has the last word; both are done before the containers come up.
    assert fw < guard < src.index('docker compose up -d')


def test_remote_authentik_deploy_still_locks_ports_before_the_containers_start():
    """The host firewall is the second gate. The port guard (ops #631) stays the first."""
    src = _func_src('_run_authentik_deploy_remote')
    assert src.index('_remote_authentik_port_guard(deploy_cfg, settings') < src.index('docker compose up -d')


# ── what the pages say ───────────────────────────────────────────────────────

@pytest.mark.parametrize('host,kind', [
    ('', ''), ('  ', ''),
    ('10.0.0.15', 'private'), ('172.31.4.9', 'private'), ('192.168.1.20', 'private'),
    ('127.0.0.1', 'private'), ('169.254.10.1', 'private'),
    ('100.64.0.7', 'private'),            # VPN overlay range (Tailscale, NetBird)
    ('fd12:3456::1', 'private'), ('[fd12:3456::1]', 'private'),
    ('8.8.8.8', 'public'), ('52.14.201.7', 'public'), ('2606:4700:4700::1111', 'public'),
    ('authentik.example.com', 'name'), ('ak-host', 'name'), ('10.0.0', 'name'),
])
def test_address_kind(host, kind):
    assert _ns()['_remote_link_address_kind'](host) == kind


def _settings(mode, host):
    return {'authentik_deployment': {'target_mode': mode, 'remote': {'host': host}}}


def test_public_host_is_named_only_for_a_remote_module_on_a_public_address():
    f = lambda s: _ns(settings=s)['_remote_link_public_host']('authentik_deployment')
    assert f(_settings('remote', '52.14.201.7')) == '52.14.201.7'
    assert f(_settings('remote', '10.0.0.15')) == ''
    assert f(_settings('remote', 'authentik.example.com')) == ''
    assert f(_settings('local', '52.14.201.7')) == '', 'a saved host with a local target is not in use'
    assert f({}) == ''


def test_public_host_never_raises():
    ns = _ns()

    def boom():
        raise RuntimeError('settings unreadable')
    ns['load_settings'] = boom
    assert ns['_remote_link_public_host']('authentik_deployment') == ''


def test_the_helper_is_a_jinja_global():
    assert "app.jinja_env.globals['remote_link_public_host'] = _remote_link_public_host" in APP


@pytest.mark.parametrize('page,key,name', [
    ('authentik.html', 'authentik_deployment', 'Authentik'),
    ('cloudtak.html', 'cloudtak_deployment', 'CloudTAK'),
    ('nodered.html', 'nodered_deployment', 'Node-RED'),
])
def test_each_page_has_the_note_and_the_banner(page, key, name):
    t = (TEMPLATES / page).read_text(encoding='utf-8')
    imp = t.index("{% from '_remote_link_notice.html' import remote_link_note, remote_link_warning %}")
    banner = t.index("{{ remote_link_warning('%s', '%s') }}" % (key, name))
    note = t.index('{{ remote_link_note() }}')
    fields = t.index('-remote-fields" style="display:')
    assert imp < banner < fields < note, 'banner at the top of the page, note inside the remote fields'
    assert t.index('{% block content %}') < banner


def _env(**globals_):
    jinja2 = pytest.importorskip('jinja2')
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES)), autoescape=True)
    env.globals.update(globals_)
    return env


_USE = ("{% from '_remote_link_notice.html' import remote_link_note, remote_link_warning %}"
        "{{ remote_link_warning('authentik_deployment', 'Authentik') }}|{{ remote_link_note() }}")


def test_banner_shows_for_a_public_host_and_names_it():
    out = _env(remote_link_public_host=lambda key: '52.14.201.7').from_string(_USE).render()
    banner, note = out.split('|')
    assert 'Authentik runs on 52.14.201.7, a public address' in banner
    assert 'not encrypted' in banner and 'private network' in banner
    assert 'not encrypted' in note and 'private network' in note


def test_no_banner_for_a_private_host_but_the_note_stays():
    out = _env(remote_link_public_host=lambda key: '').from_string(_USE).render()
    banner, note = out.split('|')
    assert banner.strip() == ''
    assert 'not encrypted' in note


def test_banner_escapes_the_host():
    out = _env(remote_link_public_host=lambda key: '<script>x</script>').from_string(_USE).render()
    assert '<script>' not in out and '&lt;script&gt;' in out


def test_partial_renders_without_the_global():
    """A renderer with no app behind it (the template checks) must not fail on the banner."""
    out = _env().from_string(_USE).render()
    assert out.split('|')[0].strip() == ''


def test_install_doc_says_the_link_is_not_encrypted():
    doc = (REPO / 'docs' / 'INSTALL.md').read_text(encoding='utf-8')
    assert 'The link between the two servers is not encrypted. Use a private network.' in doc
