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
"""ops #1741: the remote-host port guard also sits in the `raw` table.

On Rocky/RHEL 9 with Docker 29 a `firewall-cmd --reload` makes Docker put its own FORWARD jump
ahead of DOCKER-USER for 0.6 to 2 s. In that time the guard in DOCKER-USER sees nothing and a
guarded port answers any address (measured: 20 of 20 reloads). The same allow-list in
`raw` PREROUTING runs before NAT and before every FORWARD rule, so a reload does not change it.

These tests run the real script under sh. iptables, ip6tables, docker and sleep are stand-ins on
a PATH that holds nothing else, and /sys/class/net is a folder the test fills. The window itself
can only be shown on a real host: 20 reloads on a Rocky 9 remote host, a stranger probing four
ports every 0.1 s. Guard as on dev: 1,747 of 4,800 probes connected, 20 of 20 reloads. With the raw
twin: 0 of 4,800 (Dec 3, 2026, ops #1741).
"""

import ast
import base64
import ipaddress
import pathlib
import re
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

_FUNCS = ('_docker_port_guard_files', '_remote_docker_port_guard')
_CONSTS = ('_PORT_GUARD_NAME_RE', '_DOCKER_NOT_BRIDGE_SH')
NET_A = 'a1b2c3d4e5f6' + '0' * 52          # a Docker network id; its bridge is br-a1b2c3d4e5f6
NET_DEFAULT = 'dddddddddddd' + '1' * 52     # the default network: bridge name docker0
_STOCK = [(NET_DEFAULT, 'docker0'), (NET_A, '')]
CONSOLE = '203.0.113.10'
JUMP = '-p tcp --dport {} --tcp-flags SYN,RST,ACK SYN ! -i lo -j INFRATAK-GUARD-RAW'

# iptables / ip6tables: log the call.
#   "$STATE.nochain": the filter chain was never made (the box just booted); -N takes it away.
#   "$STATE.noraw":   the kernel has no raw table: every `-t raw` call fails.
#   "$STATE.rawfail": the raw table is there, but adding a rule to a raw chain fails.
#   "$STATE.rawpre":  what `-t raw -S PREROUTING` prints (jumps an earlier run left).
#   "$STATE.present": every `-C` finds its rule (for the installer's check).
_FAKE_FW = r'''#!/bin/sh
echo "$(basename "$0") $*" >> "$LOG"
case "$*" in
  *" -t raw "*)
    [ -f "$STATE.noraw" ] && exit 3
    case "$*" in
      *" -S PREROUTING") [ -f "$STATE.rawpre" ] && cat "$STATE.rawpre"; exit 0;;
      *" -A "*) [ -f "$STATE.rawfail" ] && exit 4; exit 0;;
      *" -C "*) [ -f "$STATE.present" ] && exit 0; exit 1;;
    esac
    exit 0;;
  *" -S INFRATAK-GUARD") [ -f "$STATE.nochain" ] && exit 1; exit 0;;
  *" -N INFRATAK-GUARD") rm -f "$STATE.nochain"; exit 0;;
  *" -S "*) exit 0;;
  *" -C "*) [ -f "$STATE.present" ] && exit 0; exit 1;;
esac
exit 0
'''
_FAKE_DOCKER = r'''#!/bin/sh
echo "docker $*" >> "$LOG"
[ "$1 $2" = "-H unix:///var/run/docker.sock" ] || exit 1
shift 2
case "$1 $2" in
  "network ls") cat "$STATE.ls"; exit 0;;
  "network inspect") cat "$STATE.inspect"; exit 0;;
esac
exit 1
'''
_FAKE_SLEEP = '''#!/bin/sh
echo "sleep $*" >> "$LOG"
exit 0
'''


def _ns(module_run=None):
    ns = {'re': re, 'ipaddress': ipaddress, '_b64': base64,
          '_module_run': module_run or (lambda *a, **k: (True, '')),
          '_fedhub_caddy_source_ip': lambda s: CONSOLE}
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
            exec(ast.get_source_segment(APP, node), ns)
        elif isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') in _CONSTS:
            exec(ast.get_source_segment(APP, node), ns)
    missing = [n for n in _FUNCS + _CONSTS if n not in ns]
    assert not missing, f'port guard helpers missing from app.py: {missing}'
    return ns


def _bin(tmp_path):
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    for tool in ('sed', 'grep', 'tr', 'cat', 'basename', 'touch', 'rm', 'mkdir'):
        (bindir / tool).symlink_to(shutil.which(tool))
    for tool, text in {'iptables': _FAKE_FW, 'ip6tables': _FAKE_FW, 'sleep': _FAKE_SLEEP,
                       'docker': _FAKE_DOCKER}.items():
        (bindir / tool).write_text(text)
        (bindir / tool).chmod(0o755)
    return bindir


def _run(tmp_path, *, ifaces=('docker0', 'br-a1b2c3d4e5f6', 'eth0', 'lo'), ports=(9090,), allow=(CONSOLE,),
         booted=False, noraw=False, rawfail=False, rawpre=None):
    """Run the guard. Returns (CompletedProcess, [logged calls])."""
    bindir = _bin(tmp_path)
    net = tmp_path / 'net'
    net.mkdir()
    for name in ifaces:
        (net / name).mkdir()
    (tmp_path / 'state.ls').write_text(''.join(f'{i}\n' for i, _ in _STOCK))
    (tmp_path / 'state.inspect').write_text(''.join(f'{i} {b}\n' for i, b in _STOCK))
    for flag, on in (('nochain', booted), ('noraw', noraw), ('rawfail', rawfail)):
        if on:
            (tmp_path / f'state.{flag}').write_text('')
    if rawpre is not None:
        (tmp_path / 'state.rawpre').write_text(rawpre)
    marker = tmp_path / 'if_inet6'
    marker.write_text('')
    script = _ns()['_docker_port_guard_files']('guard', list(ports), list(allow))[0]
    script = script.replace('/sys/class/net', str(net)).replace('/proc/net/if_inet6', str(marker))
    (tmp_path / 'guard.sh').write_text(script)
    env = {'PATH': str(bindir), 'LOG': str(tmp_path / 'log'), 'STATE': str(tmp_path / 'state')}
    r = subprocess.run([shutil.which('sh'), str(tmp_path / 'guard.sh')], env=env, capture_output=True, text=True)
    log = (tmp_path / 'log').read_text().splitlines() if (tmp_path / 'log').exists() else []
    return r, log


def _chain(log, prefix, chain):
    """A chain as the calls leave it: -F empties it, -A appends, -I <n> puts a rule at place n."""
    rules = []
    for c in log:
        if c == f'{prefix} -F {chain}':
            rules = []
        elif c.startswith(f'{prefix} -A {chain} '):
            rules.append(c.split(f'{chain} ', 1)[1])
        elif c.startswith(f'{prefix} -I {chain} '):
            n, rule = c.split(f'{chain} ', 1)[1].split(' ', 1)
            rules.insert(int(n) - 1, rule)
    return rules


def _filter(log):
    return _chain(log, 'iptables -w', 'INFRATAK-GUARD')


def _raw(log):
    return _chain(log, 'iptables -w -t raw', 'INFRATAK-GUARD-RAW')


def test_the_raw_chain_holds_the_same_rules_in_the_same_order(tmp_path):
    r, log = _run(tmp_path)
    assert r.returncode == 0, r.stderr
    assert _raw(log) == ['-s 203.0.113.10 -j RETURN', '-i docker0 -j RETURN', '-i br-+ -j RETURN', '-j DROP']
    assert _raw(log) == _filter(log)
    assert r.stderr == ''


def test_every_port_gets_one_jump_from_raw_prerouting(tmp_path):
    r, log = _run(tmp_path, ports=(9090, 389, 636))
    assert r.returncode == 0, r.stderr
    for port in (9090, 389, 636):
        assert log.count(f'iptables -w -t raw -I PREROUTING {JUMP.format(port)}') == 1
        # asked first, so a second run adds no second jump
        asked = log.index(f'iptables -w -t raw -C PREROUTING {JUMP.format(port)}')
        assert asked < log.index(f'iptables -w -t raw -I PREROUTING {JUMP.format(port)}')


def test_the_jump_takes_new_connections_only_and_never_loopback(tmp_path):
    """`raw` runs before connection tracking. A match on the port alone would also drop the reply
    packets of an outgoing connection whose source port is the guarded number (a WebODM port in
    the ephemeral range, or a host with a widened ip_local_port_range). So: SYN without ACK."""
    r, log = _run(tmp_path, ports=(8765,))
    assert r.returncode == 0, r.stderr
    jumps = [c for c in log if ' PREROUTING ' in c and (' -I ' in c or ' -A ' in c)]
    assert jumps == ['iptables -w -t raw -I PREROUTING -p tcp --dport 8765 --tcp-flags SYN,RST,ACK SYN ! -i lo '
                     '-j INFRATAK-GUARD-RAW']


def test_containers_on_the_box_keep_access_and_an_operator_bridge_does_not(tmp_path):
    """Raw PREROUTING also sees what DOCKER-USER never saw (packets for the box itself), so the
    bridge rules matter more here: a container that calls a published port comes in on docker0
    or br-*. br-lan is not Docker's: refused, before the name rules, in both chains."""
    r, log = _run(tmp_path, ifaces=('docker0', 'br-a1b2c3d4e5f6', 'br-lan', 'eth0'))
    assert r.returncode == 0, r.stderr
    assert _raw(log) == ['-s 203.0.113.10 -j RETURN', '-i br-lan -j DROP',
                         '-i docker0 -j RETURN', '-i br-+ -j RETURN', '-j DROP']
    assert _raw(log) == _filter(log)


def test_first_run_after_boot_ends_with_the_same_raw_chain(tmp_path):
    """After a boot the raw table is empty. The guard and its jumps go in at once (both tables),
    the refusals after Docker was asked, at the same place."""
    r, log = _run(tmp_path, ifaces=('docker0', 'br-a1b2c3d4e5f6', 'br-lan', 'br-ex'), allow=(CONSOLE, '10.0.0.5'),
                  booted=True)
    assert r.returncode == 0, r.stderr
    first_docker = next(i for i, c in enumerate(log) if c.startswith('docker '))
    assert log.index('iptables -w -t raw -A INFRATAK-GUARD-RAW -j DROP') < first_docker
    assert log.index(f'iptables -w -t raw -I PREROUTING {JUMP.format(9090)}') < first_docker
    assert _raw(log) == ['-s 10.0.0.5 -j RETURN', '-s 203.0.113.10 -j RETURN', '-i br-ex -j DROP', '-i br-lan -j DROP',
                         '-i docker0 -j RETURN', '-i br-+ -j RETURN', '-j DROP']
    assert _raw(log) == _filter(log)


def test_no_console_address_drops_for_every_source_in_raw_too(tmp_path):
    r, log = _run(tmp_path, allow=())
    assert r.returncode == 0, r.stderr
    assert _raw(log) == ['-i docker0 -j RETURN', '-i br-+ -j RETURN', '-j DROP']


def test_one_of_the_two_chains_holds_at_every_moment_of_a_rewrite(tmp_path):
    """The filter chain is whole again (its DROP is back) before the raw chain is emptied."""
    r, log = _run(tmp_path)
    assert r.returncode == 0, r.stderr
    filter_whole = log.index('iptables -w -A INFRATAK-GUARD -j DROP')
    raw_emptied = log.index('iptables -w -t raw -N INFRATAK-GUARD-RAW')
    assert filter_whole < raw_emptied


def test_a_port_taken_off_the_list_loses_its_raw_jump(tmp_path):
    """A remote CloudTAK whose domain is removed opens 5000 again; a WebODM port can change.
    Only this guard's own jumps are removed."""
    left = ('-P PREROUTING ACCEPT\n'
            '-A PREROUTING ! -i lo -p tcp -m tcp --dport 9090 --tcp-flags SYN,RST,ACK SYN -j INFRATAK-GUARD-RAW\n'
            '-A PREROUTING ! -i lo -p tcp -m tcp --dport 5000 --tcp-flags SYN,RST,ACK SYN -j INFRATAK-GUARD-RAW\n'
            '-A PREROUTING ! -i lo -p tcp -m tcp --dport 1514 -j INFRATAK-WAZUHEV-RAW\n'
            '-A PREROUTING ! -i lo -p tcp -m tcp --dport 5002 --tcp-flags SYN,RST,ACK SYN -j INFRATAK-GUARD-RAW2\n'
            '-A PREROUTING -d 172.18.0.2/32 ! -i br-a1b2c3d4e5f6 -j DROP\n')
    r, log = _run(tmp_path, rawpre=left)
    assert r.returncode == 0, r.stderr
    removed = [c for c in log if c.startswith('iptables -w -t raw -D ')]
    assert removed == [f'iptables -w -t raw -D PREROUTING {JUMP.format(5000)}']


def test_a_host_with_no_raw_table_keeps_the_old_guard_and_says_so(tmp_path):
    r, log = _run(tmp_path, noraw=True)
    assert r.returncode == 0, r.stderr
    assert 'no raw table' in r.stderr and 'DOCKER-USER only' in r.stderr
    assert [c for c in log if ' -t raw ' in c] == ['iptables -w -t raw -S PREROUTING']
    assert _filter(log) == ['-s 203.0.113.10 -j RETURN', '-i docker0 -j RETURN', '-i br-+ -j RETURN', '-j DROP']
    assert any(' -I DOCKER-USER ' in c for c in log)
    assert any(c.startswith('ip6tables -w -I INPUT ') for c in log), 'the IPv6 part still runs'


def test_no_raw_table_on_the_first_run_after_boot(tmp_path):
    r, log = _run(tmp_path, ifaces=('docker0', 'br-lan'), noraw=True, booted=True)
    assert r.returncode == 0, r.stderr
    assert [c for c in log if ' -t raw ' in c] == ['iptables -w -t raw -S PREROUTING']
    assert '-i br-lan -j DROP' in _filter(log)


def test_a_raw_rule_that_cannot_be_written_fails_the_guard(tmp_path):
    """The table is there but a rule is refused: the unit must fail, so the deploy says so."""
    r, log = _run(tmp_path, rawfail=True)
    assert r.returncode != 0


def test_ipv6_is_left_as_it_was(tmp_path):
    """ops #672: IPv6 stays on its INPUT rule. Nothing of the raw twin goes to ip6tables."""
    r, log = _run(tmp_path, ifaces=('docker0', 'br-a1b2c3d4e5f6', 'br-lan'))
    assert r.returncode == 0, r.stderr
    v6 = [c for c in log if c.startswith('ip6tables ')]
    assert v6 and not any(' -t raw ' in c or 'RAW' in c or 'PREROUTING' in c for c in v6)
    assert _chain(log, 'ip6tables -w', 'INFRATAK-GUARD') == [
        '-i lo -j RETURN', '-i br-lan -p tcp -j REJECT --reject-with tcp-reset',
        '-i docker0 -j RETURN', '-i br-+ -j RETURN', '-p tcp -j REJECT --reject-with tcp-reset']
    assert 'ip6tables -w -I INPUT -p tcp --dport 9090 -j INFRATAK-GUARD' in log


def test_the_raw_chain_name_fits_iptables():
    files = _ns()['_docker_port_guard_files']
    for name in ('authentik', 'cloudtak', 'nodered', 'webodm'):
        script = files(name, [9090], [CONSOLE])[0]
        m = re.search(r'^CR=(\S+)$', script, re.M)
        assert m and m.group(1) == f'INFRATAK-{name.upper()}-RAW' and len(m.group(1)) <= 28
    files('a' * 15, [9090], [CONSOLE])
    with pytest.raises(ValueError):
        files('a' * 16, [9090], [CONSOLE])


# ---- the installer (_remote_docker_port_guard): it checks the raw twin after each install ----

def _installer(out, ports=(9090, 389)):
    sent, logged = [], []

    def module_run(cfg, cmd, timeout=None):
        sent.append(cmd)
        if 'SSHSRC' in cmd:
            return True, f'SSHSRC {CONSOLE}\n'
        return True, out

    res = _ns(module_run)['_remote_docker_port_guard'](
        {'target_mode': 'remote'}, {}, 'authentik', list(ports), log_fn=logged.append)
    return res, sent[-1], logged


def _raw_check(cmd):
    m = re.search(r'&& (\{ if \$S iptables -w -t raw -S PREROUTING >/dev/null 2>&1; then .*?; fi; \}) && \{ echo "GUARD_OK', cmd)
    assert m, cmd[-700:]
    return m.group(1)


def test_the_installer_checks_every_raw_jump_and_the_closing_drop():
    _, cmd, _ = _installer('GUARD_OK had=yes\n')
    check = _raw_check(cmd)
    for port in (9090, 389):
        assert (f'$S iptables -w -t raw -C PREROUTING -p tcp --dport {port} --tcp-flags SYN,RST,ACK SYN ! -i lo '
                '-j INFRATAK-AUTHENTIK-RAW') in check
    assert '$S iptables -w -t raw -C INFRATAK-AUTHENTIK-RAW -j DROP' in check
    # after the unit ran, and before the line that says the guard is in force
    assert cmd.index('systemctl restart infratak-port-guard-authentik.service') < cmd.index(check) < cmd.index('GUARD_OK')


@pytest.mark.parametrize('state,want_rc,want_out', [
    ('present', 0, 'GUARD_OK\n'),            # raw table there, rules there
    (None, 1, ''),                           # raw table there, a rule is missing: not OK
    ('noraw', 0, 'GUARD_NORAW\nGUARD_OK\n'),  # no raw table: said, and the old guard counts
])
def test_the_installers_raw_check_under_sh(tmp_path, state, want_rc, want_out):
    _, cmd, _ = _installer('GUARD_OK had=yes\n')
    bindir = _bin(tmp_path)
    if state:
        (tmp_path / f'state.{state}').write_text('')
    env = {'PATH': str(bindir), 'LOG': str(tmp_path / 'log'), 'STATE': str(tmp_path / 'state')}
    r = subprocess.run([shutil.which('sh'), '-c', f'S=""; {_raw_check(cmd)} && echo GUARD_OK'],
                       env=env, capture_output=True, text=True)
    assert (r.returncode, r.stdout) == (want_rc, want_out), r.stderr


def test_the_console_log_says_when_the_host_has_no_raw_table():
    (ok, first), _, logged = _installer('GUARD_NORAW\nGUARD_OK had=yes\n')
    assert (ok, first) == (True, False)
    said = [m for m in logged if 'no raw table' in m]
    assert len(said) == 1 and 'DOCKER-USER only' in said[0] and 'firewall reload' in said[0]
    assert '⚠' not in said[0], 'a ⚠ ends every deploy to this host as partial'


def test_no_extra_log_line_on_a_host_with_the_raw_table():
    _, _, logged = _installer('GUARD_OK had=yes\n')
    assert len(logged) == 1 and 'locked to the console' in logged[0]
