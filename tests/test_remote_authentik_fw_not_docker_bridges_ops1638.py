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
"""ops #1638: the remote Authentik host's ufw rule for Docker bridges goes by name (`br-+`).

ops #1529 added `allow in on docker0` and `allow in on br-+` for 389, 636 and 9090. `br-+` takes every
interface whose name starts with `br-`, also a bridge an operator made (the network card can be a
member of it). On a host where Docker does not forward the packet (Docker's `iptables` setting off) the
port lock never sees it and the rule let that whole network in. The fix: ufw first refuses each
docker0 / br-* interface that Docker does not list as its own bridge, above the two bridge rules.

These tests run the real shell under sh. `ufw` is a stand-in that keeps the rules IN ORDER the way ufw
does (an existing rule is not added again, a delete takes it out, `ufw show added` prints each as the
command that makes it); `docker` answers like Docker; /sys/class/net is a folder the test fills. Then
the rule list is read the way the kernel reads it: the first rule that matches a packet decides.
"""

import ast
import ipaddress
import os
import pathlib
import re
import shutil
import stat
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
_SH = '/bin/sh'

_CONSTS = ('REMOTE_AUTHENTIK_HOST_FW_PORTS', '_DOCKER_NOT_BRIDGE_SH', '_REMOTE_SUDO_SH')
_FUNCS = ('_remote_console_ssh_ip', '_remote_console_allow_ips', '_remote_authentik_host_fw_sh',
          '_remote_authentik_host_fw')

NET_DEFAULT = 'dddddddddddd' + '1' * 52     # the default network: bridge name docker0
NET_A = 'a1b2c3d4e5f6' + '0' * 52           # its bridge is br-a1b2c3d4e5f6
CONSOLE = '10.0.0.9'
PEER = '10.0.0.20'
PORTS = 'port 389,636,9090 proto tcp'
PRINTED = 'to any ' + PORTS      # how `ufw show added` prints a rule that was added `to 0.0.0.0/0`

# ufw stand-in. State: one rule per line in $UFWSTATE, in the order ufw checks them.
_FAKE_UFW = r'''#!/bin/sh
echo "ufw $*" >> "$LOG"
touch "$UFWSTATE"
# Real ufw (0.36.1, seen on a box, ops #1638) prints a rule added `to 0.0.0.0/0` as `to any`, and
# takes the `0.0.0.0/0` form again in `delete`. The state keeps the printed form.
canon() { printf '%s\n' "ufw $*" | sed 's# to 0\.0\.0\.0/0 # to any #'; }
case "$1" in
  allow|deny)
    r=$(canon "$@"); grep -qxF -- "$r" "$UFWSTATE" || echo "$r" >> "$UFWSTATE"; exit 0;;
  delete)
    shift
    r=$(canon "$@"); grep -vxF -- "$r" "$UFWSTATE" > "$UFWSTATE.new"; cat "$UFWSTATE.new" > "$UFWSTATE"; exit 0;;
  show) echo "Added user rules (see 'ufw status' for running firewall):"; cat "$UFWSTATE"; exit 0;;
  status) echo "Status: active"; exit 0;;
esac
exit 0
'''
# sudo: run the command, say so to the tools that ask who runs them.
_FAKE_SUDO = '''#!/bin/sh
echo "sudo $*" >> "$LOG"
[ "$1" = "-n" ] && shift
VIA_SUDO=1 exec "$@"
'''
# docker: `network ls` prints the ids, `network inspect` prints "<id> <bridge name or nothing>".
# $STATE.needsudo: the SSH user is not in the docker group; $STATE.fail: Docker gives no answer.
_FAKE_DOCKER = r'''#!/bin/sh
echo "docker $*" >> "$LOG"
[ -f "$STATE.fail" ] && exit 1
[ -f "$STATE.needsudo" ] && [ -z "$VIA_SUDO" ] && { echo "permission denied" >&2; exit 1; }
[ "$1 $2" = "-H unix:///var/run/docker.sock" ] || exit 1
shift 2
case "$1" in
  version) exit 0;;
  network)
    case "$2" in
      ls) cat "$STATE.ls"; exit 0;;
      inspect) cat "$STATE.inspect"; exit 0;;
    esac;;
esac
exit 1
'''
_FAKE_SLEEP = '''#!/bin/sh
echo "sleep $*" >> "$LOG"
exit 0
'''


def _ns(module_run=None):
    ns = {'ipaddress': ipaddress, 're': re, 'AK_ACTION_NEEDED': 'Action needed:',
          '_module_run': module_run or (lambda *a, **k: (True, '')),
          '_fedhub_caddy_source_ip': lambda s: None,
          '_remote_module_peer_ips': lambda s, own: [],
          '_module_fw_ensure_active': lambda cfg, log_fn=None: (True, 'ufw', 'active')}
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
            exec(ast.get_source_segment(APP, node), ns)
        elif isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') in _CONSTS:
            exec(ast.get_source_segment(APP, node), ns)
    missing = [n for n in _FUNCS + _CONSTS if n not in ns]
    assert not missing, f'helpers missing from app.py: {missing}'
    return ns


class Box:
    """A stand-in remote host: a folder with fake tools and a rule file, and a way to run the
    firewall shell on it (more than once, the way Update config does)."""

    def __init__(self, tmp_path, ifaces, networks=(), docker='ok', rules=()):
        self.tmp = tmp_path
        bindir = tmp_path / 'bin'
        bindir.mkdir()
        for tool in ('sed', 'grep', 'tr', 'cat', 'touch', 'rm', 'mkdir'):
            (bindir / tool).symlink_to(shutil.which(tool))
        fakes = {'ufw': _FAKE_UFW, 'sudo': _FAKE_SUDO, 'sleep': _FAKE_SLEEP}
        if docker != 'missing':
            fakes['docker'] = _FAKE_DOCKER
        for tool, text in fakes.items():
            (bindir / tool).write_text(text)
            (bindir / tool).chmod(0o755)
        self.net = tmp_path / 'net'
        self.net.mkdir()
        for name in ifaces:
            (self.net / name).mkdir()
        self.state = tmp_path / 'state'
        (tmp_path / 'state.ls').write_text(''.join(f'{i}\n' for i, _ in networks))
        (tmp_path / 'state.inspect').write_text(''.join(f'{i} {b}\n' for i, b in networks))
        if docker == 'fails':
            (tmp_path / 'state.fail').write_text('')
        if docker == 'needs sudo':
            (tmp_path / 'state.needsudo').write_text('')
        self.rule_file = tmp_path / 'ufw.rules'
        self.rule_file.write_text(''.join(f'{r}\n' for r in rules))
        self.log = tmp_path / 'log'

    def run(self, ips=(CONSOLE,)):
        sh = _ns()['_remote_authentik_host_fw_sh'](list(ips))
        sh = sh.replace('/sys/class/net', str(self.net))
        env = {'PATH': str(self.tmp / 'bin'), 'LOG': str(self.log), 'STATE': str(self.state),
               'UFWSTATE': str(self.rule_file)}
        r = subprocess.run([_SH, '-c', sh], env=env, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr
        return r

    def rules(self):
        return [ln for ln in self.rule_file.read_text().splitlines() if ln]

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []


def _first_match(rules, iface, src, port):
    """What ufw does with a TCP packet that comes in on `iface` from `src` for `port`, read the
    way the kernel reads the rules: the first rule that matches decides, and nothing matching is
    refused (ufw's default for incoming). Returns 'allow' or 'deny'."""
    for r in rules:
        m = re.match(r'^ufw (allow|deny) (.*)$', r)
        verb, rest = m.group(1), m.group(2)
        if (m2 := re.match(r'^(\d+)/tcp$', rest)):
            hit = int(m2.group(1)) == port
        elif (m2 := re.match(r'^from (\S+) to any port (\d+) proto tcp$', rest)):
            hit = src == m2.group(1) and port == int(m2.group(2))
        elif (m2 := re.match(r'^in on (\S+) to any port ([\d,]+) proto tcp$', rest)):
            name = m2.group(1)
            on_if = iface.startswith(name[:-1]) if name.endswith('+') else iface == name
            hit = on_if and str(port) in m2.group(2).split(',')
        else:
            hit = False     # `allow 22/tcp` and the like: not one of our ports
        if hit:
            return verb
    return 'deny'


STOCK = [(NET_DEFAULT, 'docker0'), (NET_A, '')]
# What a box has after ops #1529 (PR 843): the rules before the fix, in the order that script wrote them.
OLD_843_RULES = (['ufw allow 22/tcp']
                 + [f'ufw allow from {CONSOLE} to any port {p} proto tcp' for p in (389, 636, 9090)]
                 + [f'ufw allow in on docker0 {PRINTED}', f'ufw allow in on br-+ {PRINTED}']
                 + [f'ufw deny {p}/tcp' for p in (389, 636, 9090, 9443)])


def _assert_stock_access(rules):
    """The cases that must work on every host, with or without an operator bridge."""
    for port in (389, 636, 9090):
        assert _first_match(rules, 'eth0', CONSOLE, port) == 'allow', 'the console'
        assert _first_match(rules, 'eth0', '203.0.113.5', port) == 'deny', 'a stranger on the network card'
        # PR 843's case: a container on a Docker network of the box calls the box's own address
        assert _first_match(rules, 'docker0', '172.17.0.2', port) == 'allow'
        assert _first_match(rules, 'br-a1b2c3d4e5f6', '172.18.0.2', port) == 'allow'
    assert _first_match(rules, 'eth0', '203.0.113.5', 9443) == 'deny'


# ── the behaviour ────────────────────────────────────────────────────────────

@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_a_stranger_on_an_operator_bridge_is_refused(tmp_path):
    """The hole: the network card is a member of br-lan (an operator's bridge). A packet from a
    stranger comes in on br-lan and the `br-+` allow rule took it. Now it is refused first."""
    box = Box(tmp_path, ['docker0', 'br-a1b2c3d4e5f6', 'br-lan', 'eth0'], STOCK)
    box.run()
    rules = box.rules()
    for port in (389, 636, 9090):
        assert _first_match(rules, 'br-lan', '203.0.113.5', port) == 'deny', port
        assert _first_match(rules, 'br-lan', CONSOLE, port) == 'allow', 'the console still gets in'
    _assert_stock_access(rules)


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_the_same_stranger_got_in_with_the_rules_of_the_first_version(tmp_path):
    """Why the test above matters: the rule list ops #1529 wrote (before this fix) lets br-lan in."""
    assert _first_match(OLD_843_RULES, 'br-lan', '203.0.113.5', 9090) == 'allow'
    assert _first_match(OLD_843_RULES, 'eth0', '203.0.113.5', 9090) == 'deny'


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_a_host_with_only_docker_bridges_gets_no_deny_rule(tmp_path):
    box = Box(tmp_path, ['docker0', 'br-a1b2c3d4e5f6', 'eth0', 'lo'], STOCK)
    r = box.run()
    assert not [x for x in box.rules() if ' deny in on ' in x]
    assert 'INFRATAK_FWDENY' not in r.stdout
    _assert_stock_access(box.rules())
    assert not any(c.startswith('sleep') for c in box.calls()), 'nothing to look at twice'


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_the_deny_rule_sits_above_the_bridge_rules_and_below_the_consoles(tmp_path):
    box = Box(tmp_path, ['docker0', 'br-a1b2c3d4e5f6', 'br-lan', 'eth0'], STOCK)
    box.run(ips=[CONSOLE, PEER])
    rules = box.rules()
    deny = rules.index(f'ufw deny in on br-lan {PRINTED}')
    for ip in (CONSOLE, PEER):
        for p in (389, 636, 9090):
            assert rules.index(f'ufw allow from {ip} to any port {p} proto tcp') < deny
    assert deny < rules.index(f'ufw allow in on docker0 {PRINTED}')
    assert deny < rules.index(f'ufw allow in on br-+ {PRINTED}')
    assert rules.index(f'ufw allow in on br-+ {PRINTED}') < rules.index('ufw deny 9090/tcp')


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_a_box_that_already_has_the_old_rules_ends_in_the_right_order(tmp_path):
    """Update config on a box deployed with ops #1529: the bridge rules are already there, above
    where a new deny would go. They are taken out and put back below it."""
    box = Box(tmp_path, ['docker0', 'br-a1b2c3d4e5f6', 'br-lan', 'eth0'], STOCK, rules=OLD_843_RULES)
    box.run()
    rules = box.rules()
    assert _first_match(rules, 'br-lan', '203.0.113.5', 9090) == 'deny'
    _assert_stock_access(rules)
    assert not [c for c in box.calls() if 'enable' in c], 'the shell leaves ufw on or off as it is'
    assert rules.count(f'ufw allow in on br-+ {PRINTED}') == 1


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_a_second_run_leaves_the_same_rules_in_the_same_order(tmp_path):
    box = Box(tmp_path, ['docker0', 'br-a1b2c3d4e5f6', 'br-lan', 'br-ex', 'eth0'], STOCK, rules=OLD_843_RULES)
    box.run(ips=[CONSOLE, PEER])
    first = box.rules()
    box.run(ips=[CONSOLE, PEER])
    assert box.rules() == first


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_a_deny_rule_for_an_interface_that_is_gone_is_removed(tmp_path):
    stale = f'ufw deny in on br-gone {PRINTED}'
    box = Box(tmp_path, ['docker0', 'br-a1b2c3d4e5f6', 'eth0'], STOCK, rules=OLD_843_RULES[:5] + [stale])
    box.run()
    assert stale not in box.rules()
    _assert_stock_access(box.rules())


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_a_deny_rule_for_an_interface_that_is_a_docker_bridge_now_is_removed(tmp_path):
    """br-a1b2c3d4e5f6 was refused when Docker did not list it (an older run, a name guess); Docker
    lists it now, so the box's own containers on it must get in again."""
    stale = f'ufw deny in on br-a1b2c3d4e5f6 {PRINTED}'
    box = Box(tmp_path, ['docker0', 'br-a1b2c3d4e5f6', 'eth0'], STOCK, rules=OLD_843_RULES[:3] + [stale])
    box.run()
    assert stale not in box.rules()
    _assert_stock_access(box.rules())


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_only_the_rules_of_these_ports_are_touched(tmp_path):
    """An operator's own `deny in on` rule for another port, and a rule for these ports with no
    interface, stay."""
    mine = ['ufw deny in on br-ops to 0.0.0.0/0 port 22 proto tcp', 'ufw allow in on eth1 to any port 8080 proto tcp']
    box = Box(tmp_path, ['docker0', 'eth0'], STOCK, rules=mine)
    box.run()
    assert all(r in box.rules() for r in mine)


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_docker_name_rules_stay_for_docker_networks_with_a_name_of_their_own(tmp_path):
    box = Box(tmp_path, ['docker0', 'br-cloudtak-etl', 'br-0123456789ab', 'eth0'],
              [(NET_DEFAULT, 'docker0'), (NET_A, 'br-cloudtak-etl'), ('0123456789ab' + 'f' * 52, '<no value>')])
    box.run()
    assert not [x for x in box.rules() if ' deny in on ' in x]
    assert _first_match(box.rules(), 'br-cloudtak-etl', '172.20.0.2', 9090) == 'allow'


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_the_ssh_user_that_is_not_in_the_docker_group_uses_sudo_for_docker(tmp_path):
    box = Box(tmp_path, ['docker0', 'br-a1b2c3d4e5f6', 'br-lan', 'eth0'], STOCK, docker='needs sudo')
    box.run()
    rules = box.rules()
    assert _first_match(rules, 'br-lan', '203.0.113.5', 9090) == 'deny'
    assert _first_match(rules, 'br-a1b2c3d4e5f6', '172.18.0.2', 9090) == 'allow', 'Docker was asked, not guessed'
    assert 'sudo -n docker -H unix:///var/run/docker.sock network ls -q --no-trunc --filter driver=bridge' in box.calls()


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
@pytest.mark.parametrize('docker', ['fails', 'missing'])
def test_docker_gives_no_answer_then_the_name_decides(tmp_path, docker):
    """Docker's own names (docker0, br- and 12 hex, br-cloudtak-etl) stay in, any other br-* is refused."""
    box = Box(tmp_path, ['docker0', 'br-a1b2c3d4e5f6', 'br-cloudtak-etl', 'br-lan', 'eth0'], STOCK, docker=docker)
    box.run()
    rules = box.rules()
    assert _first_match(rules, 'br-lan', '203.0.113.5', 9090) == 'deny'
    assert _first_match(rules, 'docker0', '172.17.0.2', 9090) == 'allow'
    assert _first_match(rules, 'br-cloudtak-etl', '172.20.0.2', 9090) == 'allow'
    assert _first_match(rules, 'br-a1b2c3d4e5f6', '172.18.0.2', 9090) == 'allow'


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_a_name_ufw_cannot_take_safely_gets_no_rule_and_the_run_goes_on(tmp_path):
    box = Box(tmp_path, ['docker0', 'br-a+', 'br-lan', 'br-x;y', 'eth0'], STOCK)
    r = box.run()
    rules = box.rules()
    assert f'ufw deny in on br-lan {PRINTED}' in rules
    assert not [x for x in rules if 'br-a+' in x or ';' in x]
    assert 'INFRATAK_FWDENY br-lan' in r.stdout
    assert r.stdout.strip().splitlines()[-1] == 'INFRATAK_FW ufw on', 'the run ended its normal way'


@pytest.mark.skipif(not os.path.exists(_SH), reason='needs /bin/sh')
def test_the_look_comes_before_the_first_ufw_change(tmp_path):
    """No gap with the bridge rules out of the list while the shell waits for Docker."""
    box = Box(tmp_path, ['docker0', 'br-a1b2c3d4e5f6', 'br-lan', 'eth0'], STOCK, rules=OLD_843_RULES)
    box.run()
    calls = box.calls()
    first_ufw = next(i for i, c in enumerate(calls) if c.startswith('sudo ufw') or c.startswith('ufw'))
    assert all(not c.startswith('ufw') for c in calls[:first_ufw])
    last_docker = max(i for i, c in enumerate(calls) if 'docker ' in c)
    last_sleep = max(i for i, c in enumerate(calls) if c.startswith('sleep'))
    assert last_docker < first_ufw and last_sleep < first_ufw


# ── firewalld, and what the console says ─────────────────────────────────────

def test_the_firewalld_part_has_no_interface_rule():
    sh = _ns()['_remote_authentik_host_fw_sh']([CONSOLE])
    ufw_part, fwd_part = sh.split('command -v firewall-cmd', 1)
    assert ' deny in on ' in ufw_part
    for word in (' in on ', 'docker', 'NOTDOCKER', 'br-'):
        assert word not in fwd_part, word


def test_the_console_log_names_what_was_refused():
    """The deploy log tells the operator which interface is refused. The names come from the
    remote box, so only what an interface name can hold is shown."""
    log = []

    def module_run(cfg, cmd, timeout=120, log_fn=None):
        if cmd.startswith('echo "SSHSRC'):
            return True, f'SSHSRC {CONSOLE}'
        assert timeout >= 240, 'asking Docker twice can take a while'
        return True, ('INFRATAK_FWDENY br-lan\nINFRATAK_FWDENY $(reboot)\nINFRATAK_FWDENY <b>x</b>\n'
                      'INFRATAK_FWDENY br-ex\nINFRATAK_FW ufw on')

    ips = _ns(module_run)['_remote_authentik_host_fw']({'target_mode': 'remote'}, {}, log.append)
    assert ips == [CONSOLE]
    warn = [m for m in log if 'not a Docker bridge' in m]
    assert len(warn) == 1 and 'br-ex, br-lan' in warn[0]
    assert 'reboot' not in warn[0] and '<b>' not in warn[0]
    assert any(m.startswith('✓ Firewall hardened') for m in log)
    # An Update config run ends "partial" when a line has a warning sign (seen on a box): the
    # refusal is the protection working, the port lock's own line is the warning.
    assert '⚠' not in warn[0] and '✗' not in warn[0]


def test_no_refused_interface_no_extra_log_line():
    log = []

    def module_run(cfg, cmd, timeout=120, log_fn=None):
        return True, (f'SSHSRC {CONSOLE}' if cmd.startswith('echo "SSHSRC') else 'INFRATAK_FW ufw on')

    _ns(module_run)['_remote_authentik_host_fw']({'target_mode': 'remote'}, {}, log.append)
    assert len(log) == 1 and log[0].startswith('✓ Firewall hardened')


def test_the_shared_look_is_the_port_guards_look():
    """One shell, two users: the port lock and ufw refuse the same interfaces."""
    ns = _ns()
    ns['_PORT_GUARD_NAME_RE'] = re.compile(r'^[a-z0-9]{1,16}$')
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_docker_port_guard_files':
            exec(ast.get_source_segment(APP, node), ns)
    guard = ns['_docker_port_guard_files']('authentik', [9090], [CONSOLE])[0]
    assert ns['_DOCKER_NOT_BRIDGE_SH'] in guard
    assert ns['_DOCKER_NOT_BRIDGE_SH'] in ns['_remote_authentik_host_fw_sh']([CONSOLE])
