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

# iptables / ip6tables: log the call. `-S <guard chain>` fails while the chain was never made
# (a file "$STATE.nochain" says the box just booted; -N takes it away).
_FAKE_FW = r'''#!/bin/sh
echo "$(basename "$0") $*" >> "$LOG"
case "$*" in
  *" -S INFRATAK-GUARD") [ -f "$STATE.nochain" ] && exit 1; exit 0;;
  *" -N INFRATAK-GUARD") rm -f "$STATE.nochain"; exit 0;;
  *" -S "*) exit 0;;
  *" -C "*) exit 1;;
esac
exit 0
'''
# docker: `network ls` prints the ids, `network inspect` prints "<id> <bridge name or nothing>".
# A file "$STATE.inspect.first" is used for the first inspect only (a bridge not listed yet).
_FAKE_DOCKER = r'''#!/bin/sh
echo "docker $*" >> "$LOG"
[ -f "$STATE.fail" ] && exit 1
[ "$1 $2" = "-H unix:///var/run/docker.sock" ] || exit 1
shift 2
case "$1 $2" in
  "network ls") cat "$STATE.ls"; exit 0;;
  "network inspect")
    [ -f "$STATE.inspectfail" ] && exit 1
    if [ -f "$STATE.inspect.first" ] && [ ! -f "$STATE.inspect.seen" ]; then
      touch "$STATE.inspect.seen"; cat "$STATE.inspect.first"
    else cat "$STATE.inspect"; fi
    exit 0;;
esac
exit 1
'''
# sleep: no wait. A file "$STATE.late" names an interface that turns up during the pause.
_FAKE_SLEEP = '''#!/bin/sh
echo "sleep $*" >> "$LOG"
[ -f "$STATE.late" ] && mkdir -p "$(cat "$STATE.late")"
exit 0
'''


def _ns(module_run=None):
    ns = {'re': re, 'ipaddress': ipaddress, '_b64': base64,
          '_module_run': module_run or (lambda *a, **k: (True, '')),
          '_fedhub_caddy_source_ip': lambda s: '203.0.113.10'}
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name in _NAMES:
            exec(ast.get_source_segment(APP, node), ns)
        elif isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') in ('_PORT_GUARD_NAME_RE', '_DOCKER_NOT_BRIDGE_SH'):
            exec(ast.get_source_segment(APP, node), ns)
    missing = [n for n in _NAMES if n not in ns]
    assert not missing, f'port guard helpers missing from app.py: {missing}'
    return ns


def _run(tmp_path, *, ifaces, networks=None, docker='ok', first_inspect=None, booted=False, late=None):
    """Run the guard for port 9090 with console 203.0.113.10. `ifaces`: names in /sys/class/net.
    `networks`: [(id, bridge name or '')] Docker lists. docker: 'ok', 'fails' or 'missing'.
    Returns (CompletedProcess, [logged calls])."""
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    for tool in ('sed', 'grep', 'tr', 'cat', 'basename', 'touch', 'rm', 'mkdir'):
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
    if docker == 'inspect fails':
        (tmp_path / 'state.inspectfail').write_text('')
    if booted:
        (tmp_path / 'state.nochain').write_text('')
    if late:
        (tmp_path / 'state.late').write_text(str(net / late))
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
    """The guard chain as the calls leave it: -F empties it, -A appends, -I <n> puts a rule at
    place n. Rules without the common prefix."""
    rules = []
    for c in log:
        if c == f'{tool} -w -F INFRATAK-GUARD':
            rules = []
        elif c.startswith(f'{tool} -w -A INFRATAK-GUARD '):
            rules.append(c.split('INFRATAK-GUARD ', 1)[1])
        elif c.startswith(f'{tool} -w -I INFRATAK-GUARD '):
            n, rule = c.split('INFRATAK-GUARD ', 1)[1].split(' ', 1)
            rules.insert(int(n) - 1, rule)
    return rules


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
    # a chain that exists is flushed only after both looks: the old rules hold meanwhile
    flush = next(i for i, c in enumerate(log) if c.startswith('iptables -w -N '))
    assert flush > max(i for i, c in enumerate(log) if c.startswith('docker '))


def test_an_interface_that_turns_up_between_the_two_looks_is_not_refused(tmp_path):
    """Only a name both looks give is refused: br-late may be a bridge Docker is just making."""
    r, log = _run(tmp_path, ifaces=['docker0', 'br-lan'], networks=[(NET_DEFAULT, 'docker0')], late='br-late')
    assert r.returncode == 0, r.stderr
    v4 = _chain(log, 'iptables')
    assert '-i br-lan -j DROP' in v4 and '-i br-late -j DROP' not in v4


def test_first_run_after_boot_builds_the_guard_before_it_asks_docker(tmp_path):
    """No chain yet: the ports are already published, so the guard and its jumps go in first and
    the refusals after. The chain ends the same as on a later run."""
    r, log = _run(tmp_path, ifaces=['docker0', 'br-a1b2c3d4e5f6', 'br-lan', 'br-ex'], networks=_STOCK, booted=True)
    assert r.returncode == 0, r.stderr
    first_docker = next(i for i, c in enumerate(log) if c.startswith('docker '))
    built = [i for i, c in enumerate(log) if c == 'iptables -w -A INFRATAK-GUARD -j DROP'
             or ' -I DOCKER-USER ' in c or ' -I INPUT ' in c
             or c == 'ip6tables -w -A INFRATAK-GUARD -p tcp -j REJECT --reject-with tcp-reset']
    assert len(built) >= 4
    assert built and max(built) < first_docker
    assert _chain(log, 'iptables') == ['-s 203.0.113.10 -j RETURN', '-i br-ex -j DROP', '-i br-lan -j DROP',
                                       '-i docker0 -j RETURN', '-i br-+ -j RETURN', '-j DROP']
    assert _chain(log, 'ip6tables') == ['-i lo -j RETURN', '-i br-ex -p tcp -j REJECT --reject-with tcp-reset',
                                        '-i br-lan -p tcp -j REJECT --reject-with tcp-reset',
                                        '-i docker0 -j RETURN', '-i br-+ -j RETURN',
                                        '-p tcp -j REJECT --reject-with tcp-reset']
    later = tmp_path / 'later'
    later.mkdir()
    _, log2 = _run(later, ifaces=['docker0', 'br-a1b2c3d4e5f6', 'br-lan', 'br-ex'], networks=_STOCK)
    assert _chain(log2, 'iptables') == _chain(log, 'iptables')
    assert _chain(log2, 'ip6tables') == _chain(log, 'ip6tables')


def test_first_run_after_boot_on_a_host_with_only_docker_bridges(tmp_path):
    r, log = _run(tmp_path, ifaces=['docker0', 'br-a1b2c3d4e5f6'], networks=_STOCK, booted=True)
    assert r.returncode == 0, r.stderr
    assert _chain(log, 'iptables') == _V4_AS_BEFORE
    assert _chain(log, 'ip6tables') == _V6_AS_BEFORE


def test_docker_gives_no_answer_then_the_name_decides(tmp_path):
    """Docker's own names (docker0, br- and 12 hex) stay, any other br-* is refused. The guard is
    built either way."""
    for docker in ('fails', 'missing', 'inspect fails'):
        d = tmp_path / docker.replace(' ', '-')
        d.mkdir()
        r, log = _run(d, ifaces=['docker0', 'br-a1b2c3d4e5f6', 'br-lan', 'br-a1b2c3d4e5fg', 'br-cloudtak-etl'],
                      networks=_STOCK, docker=docker)
        assert r.returncode == 0, r.stderr
        v4 = _chain(log, 'iptables')
        assert v4[0] == '-s 203.0.113.10 -j RETURN' and v4[-3:] == _V4_AS_BEFORE[-3:]
        assert sorted(v4[1:-3]) == ['-i br-a1b2c3d4e5fg -j DROP', '-i br-lan -j DROP']
        assert 'Docker did not list its networks' in r.stderr
        if docker != 'missing':
            assert sum(c.startswith('docker ') for c in log) >= 3, 'three tries before the name decides'


def test_a_name_that_ends_in_plus_gets_no_rule(tmp_path):
    """iptables reads a last + as a wildcard: `-i br-a+ -j DROP` would take Docker's br-a1b2... too."""
    r, log = _run(tmp_path, ifaces=['docker0', 'br-a1b2c3d4e5f6', 'br-a+', 'br-lan'], networks=_STOCK)
    assert r.returncode == 0, r.stderr
    v4 = _chain(log, 'iptables')
    assert '-i br-lan -j DROP' in v4 and not any('br-a+' in rule for rule in v4)
    assert 'ends in +' in r.stderr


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
    # the listing sits inside the && chain, after the OK line: a failed step still ends non-zero
    m = re.search(r"&& \{ echo \"GUARD_OK had=\$had\"; \$S (iptables -w -S INFRATAK-AUTHENTIK 2>/dev/null \| sed -n '[^']+'); true; \}$", sent[-1])
    assert m, sent[-1][-300:]
    # and it reads real `iptables -S` output: only this guard's own per-interface DROP lines
    listing = ('-N INFRATAK-AUTHENTIK\n-A INFRATAK-AUTHENTIK -s 203.0.113.10/32 -j RETURN\n'
               '-A INFRATAK-AUTHENTIK -i br-lan -j DROP\n-A INFRATAK-AUTHENTIK -i docker0 -j RETURN\n'
               '-A INFRATAK-AUTHENTIK -i br-+ -j RETURN\n-A INFRATAK-AUTHENTIK -j DROP\n')
    sed = m.group(1).split('| ', 1)[1]
    out = subprocess.run([shutil.which('sh'), '-c', sed], input=listing, capture_output=True, text=True)
    assert out.stdout == 'NOTDOCKER br-lan\n'
    warn = [m for m in logged if 'not a Docker bridge' in m]
    assert len(warn) == 1 and 'br-lan' in warn[0]
    assert 'reboot' not in warn[0] and '<b>' not in warn[0]


def test_no_refused_interface_no_extra_log_line():
    logged = []
    _ns(lambda cfg, cmd, timeout=None: (True, 'SSHSRC 203.0.113.10\nGUARD_OK had=yes\n'))[
        '_remote_docker_port_guard']({'target_mode': 'remote'}, {}, 'authentik', [9090], log_fn=logged.append)
    assert len(logged) == 1 and 'locked to the console' in logged[0]


def test_a_failed_install_still_reports_failure_with_its_reason():
    logged = []

    def module_run(cfg, cmd, timeout=None):
        if 'SSHSRC' in cmd:
            return True, 'SSHSRC 203.0.113.10\n'
        return False, 'sudo: a password is required'

    ok, first = _ns(module_run)['_remote_docker_port_guard'](
        {'target_mode': 'remote'}, {}, 'authentik', [9090], log_fn=logged.append)
    assert (ok, first) == (False, False)
    assert any('Could not lock' in m and 'a password is required' in m for m in logged)
