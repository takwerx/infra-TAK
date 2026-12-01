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
"""ops #1628: the remote-host port guard keeps access for Docker's own bridges only.

The guard returns for `-i docker0` and `-i br-+` so the box's own containers keep access. Those
rules go by interface name. The script asks Docker which bridges belong to its networks and
refuses a docker0 / br-* interface that is not one of them, before the name rules.

These tests run the real script under sh. iptables, ip6tables, docker and sleep are stand-ins on
a PATH that holds nothing else, and /sys/class/net is a folder the test fills.
"""

import ast
import base64
import ipaddress
import pathlib
import re
import shutil
import subprocess

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

_NAMES = ('_docker_port_guard_files', '_remote_docker_port_guard')
NET_A = 'a1b2c3d4e5f6' + '0' * 52          # a Docker network id; its bridge is br-a1b2c3d4e5f6
NET_B = '0123456789ab' + 'f' * 52
NET_DEFAULT = 'dddddddddddd' + '1' * 52     # the default network: bridge name docker0

_FAKE_FW = r'''#!/bin/sh
echo "$(basename "$0") $*" >> "$LOG"
case "$*" in *" -S "*) exit 0;; *" -C "*) exit 1;; esac
exit 0
'''
# docker: `network ls` prints the ids, `network inspect` prints "<id> <bridge name or nothing>".
# A file "$STATE.inspect.first" is used for the first inspect only (a bridge not listed yet).
_FAKE_DOCKER = r'''#!/bin/sh
echo "docker $*" >> "$LOG"
[ -f "$STATE.fail" ] && exit 1
case "$1 $2" in
  "network ls") cat "$STATE.ls"; exit 0;;
  "network inspect")
    if [ -f "$STATE.inspect.first" ] && [ ! -f "$STATE.inspect.seen" ]; then
      touch "$STATE.inspect.seen"; cat "$STATE.inspect.first"
    else cat "$STATE.inspect"; fi
    exit 0;;
esac
exit 1
'''
_FAKE_SLEEP = '#!/bin/sh\necho "sleep $*" >> "$LOG"\n'


def _ns(module_run=None):
    ns = {'re': re, 'ipaddress': ipaddress, '_b64': base64,
          '_module_run': module_run or (lambda *a, **k: (True, '')),
          '_fedhub_caddy_source_ip': lambda s: '203.0.113.10'}
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name in _NAMES:
            exec(ast.get_source_segment(APP, node), ns)
        elif isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') == '_PORT_GUARD_NAME_RE':
            exec(ast.get_source_segment(APP, node), ns)
    missing = [n for n in _NAMES if n not in ns]
    assert not missing, f'port guard helpers missing from app.py: {missing}'
    return ns


def _run(tmp_path, *, ifaces, networks=None, docker='ok', first_inspect=None):
    """Run the guard for port 9090 with console 203.0.113.10. `ifaces`: names in /sys/class/net.
    `networks`: [(id, bridge name or '')] Docker lists. docker: 'ok', 'fails' or 'missing'.
    Returns (CompletedProcess, [logged calls])."""
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    for tool in ('sed', 'grep', 'tr', 'cat', 'basename', 'touch'):
        (bindir / tool).symlink_to(shutil.which(tool))
    fakes = {'iptables': _FAKE_FW, 'ip6tables': _FAKE_FW, 'sleep': _FAKE_SLEEP}
    if docker != 'missing':
        fakes['docker'] = _FAKE_DOCKER
    for tool, text in fakes.items():
        (bindir / tool).write_text(text)
        (bindir / tool).chmod(0o755)
    net = tmp_path / 'net'
    net.mkdir()
    for name in ifaces:
        (net / name).mkdir()
    state = tmp_path / 'state'
    networks = networks or []

    def _inspect(rows):
        return ''.join(f'{i} {b}\n' for i, b in rows)
    (tmp_path / 'state.ls').write_text(''.join(f'{i}\n' for i, _ in networks))
    (tmp_path / 'state.inspect').write_text(_inspect(networks))
    if first_inspect is not None:
        (tmp_path / 'state.inspect.first').write_text(_inspect(first_inspect))
    if docker == 'fails':
        (tmp_path / 'state.fail').write_text('')
    marker = tmp_path / 'if_inet6'
    marker.write_text('')
    script = _ns()['_docker_port_guard_files']('guard', [9090], ['203.0.113.10'])[0]
    script = script.replace('/sys/class/net', str(net)).replace('/proc/net/if_inet6', str(marker))
    (tmp_path / 'guard.sh').write_text(script)
    env = {'PATH': str(bindir), 'LOG': str(tmp_path / 'log'), 'STATE': str(state)}
    r = subprocess.run([shutil.which('sh'), str(tmp_path / 'guard.sh')], env=env, capture_output=True, text=True)
    log = (tmp_path / 'log').read_text().splitlines() if (tmp_path / 'log').exists() else []
    return r, log


def _chain(log, tool):
    """The rules appended to the guard chain, in order, without the common prefix."""
    pre = f'{tool} -w -A INFRATAK-GUARD '
    return [c[len(pre):] for c in log if c.startswith(pre)]


_V4_AS_BEFORE = ['-s 203.0.113.10 -j RETURN', '-i docker0 -j RETURN', '-i br-+ -j RETURN', '-j DROP']
_V6_AS_BEFORE = ['-i lo -j RETURN', '-i docker0 -j RETURN', '-i br-+ -j RETURN',
                 '-p tcp -j REJECT --reject-with tcp-reset']
_STOCK = [(NET_DEFAULT, 'docker0'), (NET_A, '')]


def test_a_host_with_only_docker_bridges_gets_the_same_rules_as_before(tmp_path):
    r, log = _run(tmp_path, ifaces=['docker0', 'br-a1b2c3d4e5f6', 'eth0', 'lo'], networks=_STOCK)
    assert r.returncode == 0, r.stderr
    assert _chain(log, 'iptables') == _V4_AS_BEFORE
    assert _chain(log, 'ip6tables') == _V6_AS_BEFORE
    assert r.stderr == ''
    assert not any(c.startswith('sleep') for c in log), 'nothing to look at twice'


def test_an_operator_bridge_is_refused_before_the_name_match(tmp_path):
    """br-lan is not a Docker bridge: what comes in on it is dropped (IPv4) and reset (IPv6).
    The console's own address still passes first."""
    r, log = _run(tmp_path, ifaces=['docker0', 'br-a1b2c3d4e5f6', 'br-lan', 'eth0'], networks=_STOCK)
    assert r.returncode == 0, r.stderr
    assert _chain(log, 'iptables') == ['-s 203.0.113.10 -j RETURN', '-i br-lan -j DROP',
                                       '-i docker0 -j RETURN', '-i br-+ -j RETURN', '-j DROP']
    assert _chain(log, 'ip6tables') == ['-i lo -j RETURN', '-i br-lan -p tcp -j REJECT --reject-with tcp-reset',
                                        '-i docker0 -j RETURN', '-i br-+ -j RETURN',
                                        '-p tcp -j REJECT --reject-with tcp-reset']
    assert 'br-lan is not a Docker bridge, refused' in r.stderr


def test_every_interface_the_name_match_takes_is_checked(tmp_path):
    """br-+ also takes a VLAN on the operator's bridge, and docker0 can be an operator's own
    bridge on a Docker whose default network is off."""
    r, log = _run(tmp_path, ifaces=['docker0', 'br-ex', 'br-lan.100', 'br-a1b2c3d4e5f6'],
                  networks=[(NET_A, '')])
    assert r.returncode == 0, r.stderr
    v4 = _chain(log, 'iptables')
    for name in ('docker0', 'br-ex', 'br-lan.100'):
        assert f'-i {name} -j DROP' in v4
        assert v4.index(f'-i {name} -j DROP') < v4.index('-i br-+ -j RETURN')
    assert '-i br-a1b2c3d4e5f6 -j DROP' not in v4


def test_a_docker_network_with_its_own_bridge_name_is_not_refused(tmp_path):
    r, log = _run(tmp_path, ifaces=['docker0', 'br-own', 'br-0123456789ab'],
                  networks=[(NET_DEFAULT, 'docker0'), (NET_A, 'br-own'), (NET_B, '<no value>')])
    assert r.returncode == 0, r.stderr
    assert _chain(log, 'iptables') == _V4_AS_BEFORE
    assert _chain(log, 'ip6tables') == _V6_AS_BEFORE


def test_a_bridge_docker_has_not_listed_yet_gets_a_second_look(tmp_path):
    """Docker makes the interface a moment before it lists the network. Refusing it would cut the
    new network's containers off, so the script looks again after a pause."""
    r, log = _run(tmp_path, ifaces=['docker0', 'br-0123456789ab'],
                  networks=[(NET_DEFAULT, 'docker0'), (NET_B, '')],
                  first_inspect=[(NET_DEFAULT, 'docker0')])
    assert r.returncode == 0, r.stderr
    assert _chain(log, 'iptables') == _V4_AS_BEFORE
    assert log.count('sleep 2') == 1
    # the chain is made (or flushed) only after both looks: the old rules hold meanwhile
    first_fw = next(i for i, c in enumerate(log) if c.startswith('iptables '))
    assert first_fw > max(i for i, c in enumerate(log) if c.startswith('docker '))


def test_docker_gives_no_answer_then_the_name_decides(tmp_path):
    """Docker's own names (docker0, br- and 12 hex) stay, any other br-* is refused. The guard is
    built either way."""
    for docker in ('fails', 'missing'):
        d = tmp_path / docker
        d.mkdir()
        r, log = _run(d, ifaces=['docker0', 'br-a1b2c3d4e5f6', 'br-lan', 'br-a1b2c3d4e5fg'], docker=docker)
        assert r.returncode == 0, r.stderr
        v4 = _chain(log, 'iptables')
        assert v4[0] == '-s 203.0.113.10 -j RETURN' and v4[-3:] == _V4_AS_BEFORE[-3:]
        assert sorted(v4[1:-3]) == ['-i br-a1b2c3d4e5fg -j DROP', '-i br-lan -j DROP']
        assert 'Docker did not list its networks' in r.stderr


def test_no_such_interface_then_docker_is_not_asked(tmp_path):
    r, log = _run(tmp_path, ifaces=['eth0', 'lo'], networks=_STOCK)
    assert r.returncode == 0, r.stderr
    assert not any(c.startswith('docker ') for c in log)
    assert _chain(log, 'iptables') == _V4_AS_BEFORE


def test_the_console_log_names_what_was_refused():
    """The deploy log tells the operator which interface is refused. The names come from the
    remote box, so only what an interface name can hold is shown."""
    sent, logged = [], []

    def module_run(cfg, cmd, timeout=None):
        sent.append(cmd)
        if 'SSHSRC' in cmd:
            return True, 'SSHSRC 203.0.113.10\n'
        return True, 'GUARD_OK had=yes\nNOTDOCKER br-lan\nNOTDOCKER $(reboot)\nNOTDOCKER <b>x</b>\n'

    ok, first = _ns(module_run)['_remote_docker_port_guard'](
        {'target_mode': 'remote'}, {}, 'authentik', [9090], log_fn=logged.append)
    assert (ok, first) == (True, False)
    assert "iptables -w -S INFRATAK-AUTHENTIK 2>/dev/null | sed -n 's/^-A [^ ]* -i \\([^ ]*\\) -j DROP$/NOTDOCKER \\1/p'" in sent[-1]
    warn = [m for m in logged if 'not a Docker bridge' in m]
    assert len(warn) == 1 and 'br-lan' in warn[0]
    assert 'reboot' not in warn[0] and '<b>' not in warn[0]


def test_no_refused_interface_no_extra_log_line():
    logged = []
    _ns(lambda cfg, cmd, timeout=None: (True, 'SSHSRC 203.0.113.10\nGUARD_OK had=yes\n'))[
        '_remote_docker_port_guard']({'target_mode': 'remote'}, {}, 'authentik', [9090], log_fn=logged.append)
    assert len(logged) == 1 and 'locked to the console' in logged[0]
