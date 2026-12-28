"""ops #1495: one relay carries more than one box, each box on its own public IP.

TAK's streaming port 8089 sends no SNI, so a relay cannot tell two boxes apart by name.
The only thing that differs is the address the client dialled. Box 1 keeps today's rules
(they match ANY destination address); boxes 2..N get rules that also match
`-d <their own relay private IP>` and sit ABOVE box 1's catch-all.

These tests run the real bootstrap script (sourced, not executed) against a fake iptables
that keeps rules in a file, so they check the exact arguments the relay would pass to
iptables, in order. The golden file `fixtures/relay_slot1_rules.txt` was made by running
the PRE-change script (v10.4.8, the one every existing relay runs) through the same fakes:
box 1's rules must never change, byte for byte.

ops #2242 added tcp+udp 8189 and 8190 to the golden file, and nothing else: a new forwarded port is
the only reason this file may change, and every rule already in it stays as it was.
"""
import json
import os
import pathlib
import stat
import sys
import subprocess
import textwrap

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
BOOT = REPO / 'scripts' / 'connectivity-anchor-bootstrap.sh'
GOLDEN = pathlib.Path(__file__).resolve().parent / 'fixtures' / 'relay_slot1_rules.txt'

KEY_A = 'A' * 43 + '='
KEY_B = 'B' * 43 + '='
KEY_C = 'C' * 43 + '='
PRIMARY = '10.0.0.17'      # the relay's own main private address (box 1)
IP2 = '10.0.0.60'          # second private IP -> box 2's public IP
IP3 = '10.0.0.61'

FAKE_IPTABLES = r'''#!%PY% -S
import json, os, sys
f = os.environ['FAKE_STATE']
st = json.load(open(f))
a = sys.argv[1:]
table = 'filter'
if a and a[0] == '-t':
    table = a[1]; a = a[2:]
op, rest = a[0], a[1:]
rules = st['rules'].setdefault(table, {})
if op == '-S':
    for ch, rs in rules.items():
        if rest and rest[0] != ch:
            continue
        for r in rs:
            print('-A %s %s' % (ch, r))
    sys.exit(0)
chain, rest = rest[0], rest[1:]
if op == '-I' and rest and rest[0].isdigit():
    rest = rest[1:]
rule = ' '.join(rest)
lst = rules.setdefault(chain, [])
if op == '-C':
    sys.exit(0 if rule in lst else 1)
if op == '-I':
    lst.insert(0, rule)
elif op == '-A':
    lst.append(rule)
elif op == '-D':
    if rule not in lst:
        sys.exit(1)
    lst.remove(rule)
json.dump(st, open(f, 'w'))
'''

FAKE_IP = r'''#!%PY% -S
import json, os, sys
f = os.environ['FAKE_STATE']
st = json.load(open(f))
a = sys.argv[1:]
if a[:2] == ['-o', '-4']:
    a = a[2:]
if a[:3] == ['route', 'show', 'to']:
    print('default via 10.0.0.1 dev ens3 proto dhcp src %s metric 100' % os.environ['FAKE_PRIMARY'])
elif a[:2] == ['route', 'get']:
    print('1.1.1.1 via 10.0.0.1 dev ens3 src %s uid 0' % os.environ['FAKE_PRIMARY'])
elif a[:2] == ['addr', 'show']:
    for ad in [os.environ['FAKE_PRIMARY']] + st['addrs']:
        print('2: ens3    inet %s/24 brd 10.0.0.255 scope global ens3' % ad)
elif a[:2] == ['addr', 'add']:
    st['addrs'].append(a[2].split('/')[0])
    json.dump(st, open(f, 'w'))
elif a[:2] == ['addr', 'del']:
    ad = a[2].split('/')[0]
    if ad in st['addrs']:
        st['addrs'].remove(ad)
    json.dump(st, open(f, 'w'))
'''

FAKE_WG = r'''#!%PY% -S
import os, sys
open(os.environ['FAKE_STATE'] + '.wg', 'a').write(' '.join(sys.argv[1:]) + '\n')
'''

FAKE_NOOP = '#!/bin/sh\nexit 0\n'
FAKE_ID = '#!/bin/sh\necho 0\n'
FAKE_CURL = '#!/bin/sh\necho 203.0.113.9\n'


_BASE_STATE = None


class Relay:
    """A scratch relay: fake tools on PATH, fake iptables state, real bootstrap script."""

    def __init__(self, tmp, script=BOOT):
        self.tmp = pathlib.Path(tmp)
        self.script = pathlib.Path(script)
        bindir = self.tmp / 'bin'
        bindir.mkdir()
        for name, body in (('iptables', FAKE_IPTABLES), ('ip', FAKE_IP), ('wg', FAKE_WG),
                           ('id', FAKE_ID), ('curl', FAKE_CURL), ('systemctl', FAKE_NOOP),
                           ('netfilter-persistent', FAKE_NOOP), ('service', FAKE_NOOP),
                           ('sysctl', FAKE_NOOP)):
            p = bindir / name
            p.write_text(body.replace('%PY%', sys.executable))
            p.chmod(p.stat().st_mode | stat.S_IEXEC)
        self.state = self.tmp / 'state.json'
        self.reset_rules()
        self.wgdir = self.tmp / 'wg'
        self.wgdir.mkdir()
        (self.wgdir / 'anchor.pub').write_text('RELAYPUB' + 'x' * 35 + '=\n')
        (self.wgdir / 'wg0.conf').write_text('[Interface]\nAddress = 172.31.99.1/24\n')
        self.slots = self.tmp / 'slots'
        self.env = dict(os.environ,
                        PATH='%s:%s' % (bindir, os.environ['PATH']),
                        FAKE_STATE=str(self.state), FAKE_PRIMARY=PRIMARY,
                        WG_DIR=str(self.wgdir), SLOTS_FILE=str(self.slots),
                        IPS_HELPER=str(self.tmp / 'ips-helper'), SYSTEMD_DIR=str(self.tmp / 'systemd'))
        (self.tmp / 'systemd').mkdir()

    def ready(self):
        """Box 1's rules in place, as on any existing relay (cached: building them takes seconds)."""
        global _BASE_STATE
        if _BASE_STATE is None:
            self.run('apply_forward_rules')
            _BASE_STATE = self.state.read_text()
        else:
            self.state.write_text(_BASE_STATE)

    def reset_rules(self):
        self.state.write_text(json.dumps({'rules': {}, 'addrs': []}))

    def run(self, snippet, check=True):
        cmd = 'set -euo pipefail; source "%s"; %s' % (self.script, snippet)
        r = subprocess.run(['bash', '-c', cmd], env=self.env, capture_output=True, text=True, timeout=60)
        if check and r.returncode != 0:
            raise AssertionError('relay command failed (%s):\n%s\n%s' % (snippet, r.stdout, r.stderr))
        return r

    def dump(self):
        out = []
        for t in ('nat', 'filter'):
            r = subprocess.run(['bash', '-c', 'iptables -t %s -S' % t], env=self.env,
                               capture_output=True, text=True)
            out.append('# %s' % t)
            out.extend(r.stdout.splitlines())
        return '\n'.join(out) + '\n'

    def rules(self, table, chain):
        return json.loads(self.state.read_text())['rules'].get(table, {}).get(chain, [])

    def addrs(self):
        return json.loads(self.state.read_text())['addrs']

    def wg_calls(self):
        p = pathlib.Path(str(self.state) + '.wg')
        return p.read_text().splitlines() if p.exists() else []


@pytest.fixture
def relay(tmp_path):
    return Relay(tmp_path)


# ── box 1 is untouched ─────────────────────────────────────────────────────────

#: Forwards added AFTER v10.4.8 on purpose: one DNAT and one FORWARD ACCEPT line per port. The
#: golden rules stay byte-identical around them. ops #115: Traccar tracker ports (TRACCAR_PORTS).
_TRACCAR_PORTS = (5093, 5011, 5020, 5004, 5013, 5023, 5027)
ADDED_AFTER_V10_4_8 = (
    ['-A PREROUTING -p tcp --dport %d -j DNAT --to-destination 172.31.99.2:%d' % (p, p)
     for p in _TRACCAR_PORTS]
    + ['-A FORWARD -d 172.31.99.2 -p tcp --dport %d -j ACCEPT' % p for p in _TRACCAR_PORTS]
)


def test_box1_rules_are_byte_identical_to_the_v10_4_8_script(relay):
    """The golden file is what the OLD script wrote. A relay with one box must keep it, plus only
    the forwards listed in ADDED_AFTER_V10_4_8."""
    relay.run('apply_forward_rules')
    lines = relay.dump().splitlines(keepends=True)
    added = [ln.rstrip('\n') for ln in lines if ln.rstrip('\n') in ADDED_AFTER_V10_4_8]
    assert added == ADDED_AFTER_V10_4_8, 'the deliberate post-v10.4.8 forwards are missing or moved'
    rest = ''.join(ln for ln in lines if ln.rstrip('\n') not in ADDED_AFTER_V10_4_8)
    assert rest == GOLDEN.read_text(), (
        'box 1 rules changed. Existing relays would be re-asserted with different rules.')


def test_setup_rerun_leaves_box1_rules_identical(relay):
    relay.run('apply_forward_rules')
    first = relay.dump()
    relay.run('apply_forward_rules')
    relay.run('apply_forward_rules')
    assert relay.dump() == first


def test_old_form_add_box_is_unchanged(relay):
    """`add-box <key>` with no flag is slot 1: tunnel .2, no slot file, no NIC address."""
    r = relay.run('cmd_add_box %s' % KEY_A)
    assert 'Address = 172.31.99.2/24' in r.stdout
    assert 'Slot: 1' in r.stdout and 'Tunnel IP: 172.31.99.2' in r.stdout
    assert 'Relay private IP' not in r.stdout
    assert 'set wg0 peer %s allowed-ips 172.31.99.2/32' % KEY_A in relay.wg_calls()
    assert not relay.slots.exists()
    assert relay.addrs() == []
    conf = (relay.wgdir / 'wg0.conf').read_text()
    assert conf.count('PublicKey = %s' % KEY_A) == 1
    relay.run('cmd_add_box %s' % KEY_A)          # re-run adds no second peer block
    assert (relay.wgdir / 'wg0.conf').read_text().count('PublicKey = %s' % KEY_A) == 1


# ── box 2 ──────────────────────────────────────────────────────────────────────

def test_second_box_gets_slot_2_and_its_own_tunnel_address(relay):
    relay.ready()
    r = relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    assert 'Slot: 2' in r.stdout
    assert 'Tunnel IP: 172.31.99.3' in r.stdout
    assert 'Relay private IP: %s' % IP2 in r.stdout
    assert 'Address = 172.31.99.3/24' in r.stdout
    assert 'set wg0 peer %s allowed-ips 172.31.99.3/32' % KEY_B in relay.wg_calls()
    assert IP2 in relay.addrs()
    line = relay.slots.read_text().rstrip('\n').split('\t')
    assert line == ['2', '172.31.99.3', IP2, KEY_B]
    assert oct(relay.slots.stat().st_mode & 0o777) == '0o600'


def test_second_box_rules_match_only_its_own_address(relay):
    """Every DNAT to box 2 carries `-d <its IP>`; box 1's stay catch-all."""
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    pre = relay.rules('nat', 'PREROUTING')
    to_box2 = [r for r in pre if 'DNAT' in r and '172.31.99.3' in r]
    to_box1 = [r for r in pre if 'DNAT' in r and '172.31.99.2' in r]
    assert to_box2 and to_box1
    assert all(r.startswith('-d %s ' % IP2) for r in to_box2)
    assert not any('-d ' in r for r in to_box1)
    # same ports for both boxes
    ports = lambda rs: sorted(r.split('--dport ')[1].split(' ')[0] + r.split('-p ')[1].split(' ')[0] for r in rs)
    assert ports(to_box2) == ports(to_box1)
    # 8089 is the port with no SNI: box 2's rule must come BEFORE box 1's catch-all
    i2 = next(i for i, r in enumerate(pre) if '-p tcp --dport 8089 ' in r and '172.31.99.3' in r)
    i1 = next(i for i, r in enumerate(pre) if '-p tcp --dport 8089 ' in r and '172.31.99.2' in r)
    assert i2 < i1


def test_second_box_has_its_own_forward_and_masquerade_and_return_rules(relay):
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    post = relay.rules('nat', 'POSTROUTING')
    assert '-o wg0 -d 172.31.99.3 -j MASQUERADE' in post
    assert '-o wg0 -d 172.31.99.2 -j MASQUERADE' in post
    fwd = relay.rules('filter', 'FORWARD')
    assert '-d 172.31.99.3 -p tcp --dport 8089 -j ACCEPT' in fwd
    assert '-s 172.31.99.3 -m state --state ESTABLISHED,RELATED -j ACCEPT' in fwd


def test_adding_box_2_leaves_every_box1_rule_in_place_and_in_order(relay):
    relay.ready()
    before = relay.dump()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    after = relay.dump()
    before_lines = [l for l in before.splitlines()]
    kept = [l for l in after.splitlines() if l in set(before_lines)]
    assert kept == before_lines, 'a box 1 rule was lost or reordered by adding box 2'


def test_add_box_is_repeatable_for_the_same_key_and_ip(relay):
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    first = relay.dump()
    slots = relay.slots.read_text()
    r = relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    assert 'Slot: 2' in r.stdout
    assert relay.dump() == first
    assert relay.slots.read_text() == slots
    assert (relay.wgdir / 'wg0.conf').read_text().count('PublicKey = %s' % KEY_B) == 1


def test_third_box_gets_slot_3(relay):
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    r = relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_C, IP3))
    assert 'Slot: 3' in r.stdout and 'Tunnel IP: 172.31.99.4' in r.stdout


@pytest.mark.parametrize('bad, why', [
    ('203.0.113.50', 'not a private'),
    ('8.8.8.8', 'not a private'),
    ('172.31.99.9', 'tunnel network'),
    (PRIMARY, 'MAIN address'),
    ('10.0.0.999', 'not an IPv4'),
    ('banana', 'not an IPv4'),
    ('10.0.0', 'not an IPv4'),
    ('', 'needs'),
])
def test_refuses_an_address_that_would_break_box_1_or_does_not_exist(relay, bad, why):
    relay.ready()
    before = relay.dump()
    r = relay.run('cmd_add_box %s --public-ip-private-addr "%s"' % (KEY_B, bad), check=False)
    assert r.returncode != 0
    assert why in r.stdout
    assert relay.dump() == before
    assert not relay.slots.exists()


@pytest.mark.parametrize('bad, why', [
    ('10.0.0.1', 'gateway'),                  # the subnet's gateway (also the default route's "via")
    ('10.0.0.0', 'network or broadcast'),
    ('10.0.0.255', 'network or broadcast'),
    ('10.0.1.60', 'outside the relay card'),  # private, but another subnet
    ('192.168.1.50', 'outside the relay card'),
    ('172.20.4.4', 'outside the relay card'),
])
def test_refuses_the_gateway_the_network_or_broadcast_address_and_other_subnets(relay, bad, why):
    """Security change a (ops #1495): the address is put on the relay's card. The gateway would
    cut the relay off from its route and every box behind it would go offline."""
    relay.ready()
    before = relay.dump()
    r = relay.run('cmd_add_box %s --public-ip-private-addr "%s"' % (KEY_B, bad), check=False)
    assert r.returncode != 0
    assert why in r.stdout
    assert relay.dump() == before
    assert not relay.slots.exists()
    assert relay.addrs() == []


def test_refuses_when_the_cards_subnet_cannot_be_read(relay):
    """Fail closed: if the relay's card cannot be read, nothing is added."""
    relay.ready()
    before = relay.dump()
    broken = relay.tmp / 'bin' / 'ip'
    broken.write_text('#!/bin/sh\nexit 1\n')
    r = relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2), check=False)
    assert r.returncode != 0 and 'cannot be checked' in r.stdout
    assert relay.dump() == before and not relay.slots.exists()


def test_a_normal_second_ip_in_the_cards_subnet_is_still_accepted(relay):
    relay.ready()
    for ip in ('10.0.0.2', '10.0.0.60', '10.0.0.254'):
        r = relay.run('slot_ip_ok %s' % ip, check=False)
        assert r.returncode == 0, r.stdout


def test_refuses_an_ip_that_belongs_to_another_box(relay):
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    before = relay.dump()
    r = relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_C, IP2), check=False)
    assert r.returncode != 0 and 'already belongs to another box' in r.stdout
    assert relay.dump() == before


def test_refuses_to_move_a_box_to_a_different_ip_without_remove(relay):
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    r = relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP3), check=False)
    assert r.returncode != 0 and 'remove-box' in r.stdout


def test_refuses_a_malformed_key_and_extra_options(relay):
    r = relay.run('cmd_add_box short --public-ip-private-addr %s' % IP2, check=False)
    assert r.returncode != 0 and 'WireGuard public key' in r.stdout
    r = relay.run('cmd_add_box %s --nope' % KEY_B, check=False)
    assert r.returncode != 0 and 'Unknown option' in r.stdout


def test_a_full_relay_says_so(relay):
    relay.ready()
    lines = ''.join('%d\t172.31.99.%d\t10.1.%d.5\tKEY%d\n' % (n, n + 1, n, n) for n in range(2, 17))
    relay.slots.write_text(lines)
    r = relay.run('cmd_add_box %s --public-ip-private-addr 10.0.0.9' % KEY_B, check=False)
    assert r.returncode != 0 and 'already carries 16 boxes' in r.stdout


# ── setup re-run, upgrades, rollback ───────────────────────────────────────────

def test_setup_rerun_restores_box_2_rules_that_went_missing(relay):
    """A relay rebuilt from its slot file (rules lost) gets box 2 back from `setup`."""
    relay.run('apply_forward_rules')
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    full = relay.dump()
    relay.reset_rules()
    relay.run('apply_forward_rules')
    # The udp/51820 REDIRECT lands in a different spot on a rebuild; it shares no port with
    # a box rule, so only the SET of rules and each box's own order must match.
    assert sorted(relay.dump().splitlines()) == sorted(full.splitlines())
    pre = relay.rules('nat', 'PREROUTING')
    i2 = next(i for i, r in enumerate(pre) if '-p tcp --dport 8089 ' in r and '172.31.99.3' in r)
    i1 = next(i for i, r in enumerate(pre) if '-p tcp --dport 8089 ' in r and '172.31.99.2' in r)
    assert i2 < i1


def test_a_new_forwarded_port_lands_above_box_1_for_every_box(relay):
    """A later release adds a port. The new box 1 catch-all is inserted on top, so box 2's rule
    for the same port must be inserted after it (above it), or box 2's traffic goes to box 1."""
    relay.run('apply_forward_rules')
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    relay.run('FWD_PORTS="$FWD_PORTS 9999"; apply_forward_rules')
    pre = relay.rules('nat', 'PREROUTING')
    i2 = next(i for i, r in enumerate(pre) if '--dport 9999 ' in r and '172.31.99.3' in r)
    i1 = next(i for i, r in enumerate(pre) if '--dport 9999 ' in r and '172.31.99.2' in r)
    assert i2 < i1


def test_old_relay_with_no_slot_file_is_not_given_one_by_setup(relay):
    relay.run('apply_forward_rules')
    assert not relay.slots.exists()
    assert relay.addrs() == []


def test_the_address_survives_a_reboot_via_a_unit(relay):
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    helper = pathlib.Path(relay.env['IPS_HELPER'])
    assert helper.exists() and os.access(helper, os.X_OK)
    text = helper.read_text()
    assert str(relay.slots) in text and 'ip addr add' in text
    unit = (relay.tmp / 'systemd' / 'takwerx-relay-ips.service').read_text()
    assert 'ExecStart=%s' % helper in unit and 'WantedBy=multi-user.target' in unit
    # and the helper really re-adds the address on a fresh card
    relay.reset_rules()
    r = subprocess.run(['sh', str(helper)], env=relay.env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert relay.addrs() == [IP2]


def test_remove_box_returns_the_relay_to_what_it_was(relay):
    relay.ready()
    base_dump = relay.dump()
    base_conf = (relay.wgdir / 'wg0.conf').read_text().rstrip()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    assert relay.dump() != base_dump
    r = relay.run('cmd_remove_box %s' % KEY_B)
    assert 'Removed box slot 2' in r.stdout
    assert relay.dump() == base_dump
    assert (relay.wgdir / 'wg0.conf').read_text().rstrip() == base_conf
    assert relay.slots.read_text() == ''
    assert relay.addrs() == []
    assert 'set wg0 peer %s remove' % KEY_B in relay.wg_calls()


def test_remove_box_leaves_the_other_boxes_alone(relay):
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_C, IP3))
    pre_c = [r for r in relay.rules('nat', 'PREROUTING') if '172.31.99.4' in r]
    relay.run('cmd_remove_box %s' % KEY_B)
    assert [r for r in relay.rules('nat', 'PREROUTING') if '172.31.99.4' in r] == pre_c
    assert not [r for r in relay.rules('nat', 'PREROUTING') if '172.31.99.3' in r]
    conf = (relay.wgdir / 'wg0.conf').read_text()
    assert KEY_B not in conf and KEY_C in conf
    assert relay.slots.read_text().startswith('3\t172.31.99.4\t%s\t%s' % (IP3, KEY_C))
    # slot 2 is free again and the next box takes it
    r = relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    assert 'Slot: 2' in r.stdout


def test_remove_box_for_a_key_that_is_not_there_changes_nothing(relay):
    relay.ready()
    before = relay.dump()
    r = relay.run('cmd_remove_box %s' % KEY_B)
    assert 'nothing changed' in r.stdout and relay.dump() == before


def test_the_script_can_still_be_run_directly_and_prints_usage(relay):
    r = subprocess.run(['bash', str(BOOT)], env=relay.env, capture_output=True, text=True)
    assert r.returncode == 1 and 'add-box <pubkey> [--public-ip-private-addr IP]' in r.stdout


def test_status_lists_the_extra_boxes(relay):
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    r = relay.run('cmd_status')
    assert 'slot 2  172.31.99.3  %s' % IP2 in r.stdout


# ══ security conditions from the lead (ops #1495, Sun Nov 29, 8:03 AM PT) ═════════

ISOLATION = '-i wg0 -o wg0 -j DROP'


def test_no_box_can_reach_another_box_through_the_relay(relay):
    """Condition 1: traffic in on wg0 and out on wg0 is dropped, and the drop stays FIRST."""
    relay.ready()
    assert ISOLATION not in relay.rules('filter', 'FORWARD')      # a one-box relay is unchanged
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    assert relay.rules('filter', 'FORWARD')[0] == ISOLATION
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_C, IP3))
    fwd = relay.rules('filter', 'FORWARD')
    assert fwd[0] == ISOLATION and fwd.count(ISOLATION) == 1      # still first, not doubled
    relay.run('apply_forward_rules')                                # setup again
    fwd = relay.rules('filter', 'FORWARD')
    assert fwd[0] == ISOLATION and fwd.count(ISOLATION) == 1


def test_the_isolation_drop_goes_when_the_last_extra_box_goes(relay):
    relay.ready()
    base = relay.dump()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_C, IP3))
    relay.run('cmd_remove_box %s' % KEY_B)
    assert relay.rules('filter', 'FORWARD')[0] == ISOLATION         # box C is still extra
    relay.run('cmd_remove_box %s' % KEY_C)
    assert relay.dump() == base


def test_setup_restores_the_isolation_drop_with_the_slot_rules(relay):
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    relay.reset_rules()
    relay.run('apply_forward_rules')
    assert relay.rules('filter', 'FORWARD')[0] == ISOLATION


def test_each_peer_may_only_use_its_own_tunnel_address(relay):
    """Condition 1, part 2: the relay's wg peer for box B is its own /32, never a range."""
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_C, IP3))
    peers = [c for c in relay.wg_calls() if c.startswith('set wg0 peer')]
    assert peers == ['set wg0 peer %s allowed-ips 172.31.99.3/32' % KEY_B,
                     'set wg0 peer %s allowed-ips 172.31.99.4/32' % KEY_C]
    conf = (relay.wgdir / 'wg0.conf').read_text()
    assert conf.count('AllowedIPs = 172.31.99.3/32') == 1 and conf.count('AllowedIPs = 172.31.99.4/32') == 1
    assert '/24' not in conf.split('[Peer]', 1)[1]


def test_masquerade_and_forward_rules_name_only_the_boxs_own_tunnel_address(relay):
    """Condition 2: nothing a box 2+ owns matches another box's address."""
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    own = [r for r in relay.rules('nat', 'POSTROUTING') + relay.rules('filter', 'FORWARD') if '172.31.99.3' in r]
    assert own
    assert not [r for r in own if '172.31.99.2' in r or '172.31.99.4' in r]
    assert all('-d %s ' % IP2 in r for r in relay.rules('nat', 'PREROUTING') if 'DNAT' in r and '172.31.99.3' in r)


@pytest.mark.parametrize('bad', [
    'short', 'A' * 43, 'A' * 44, 'A' * 43 + '==', 'A' * 42 + ';=', 'A' * 43 + '=; touch /tmp/pwned',
    '$(touch /tmp/pwned)' + 'A' * 24 + '=', 'A' * 20 + '\n' + 'A' * 22 + '=', '../' + 'A' * 40 + '=',
])
def test_a_key_that_is_not_a_wireguard_key_never_reaches_a_command_or_a_file(relay, bad):
    """Condition 4: checked on both add-box paths and on remove-box, before anything is used."""
    relay.ready()
    before = relay.dump()
    for call in ("cmd_add_box '%s'" % bad,
                 "cmd_add_box '%s' --public-ip-private-addr %s" % (bad, IP2),
                 "cmd_remove_box '%s'" % bad):
        r = relay.run(call, check=False)
        assert r.returncode != 0 and 'WireGuard public key' in r.stdout, call
    assert relay.dump() == before and not relay.slots.exists()
    assert not [c for c in relay.wg_calls() if 'pwned' in c]
    assert 'pwned' not in (relay.wgdir / 'wg0.conf').read_text()
    assert not pathlib.Path('/tmp/pwned').exists()


@pytest.mark.parametrize('bad', ['', '0', '1', '17', '99', 'x', '2; id', '-3', '2 3', '$(id)', '１２'])
def test_a_place_number_must_be_a_whole_number_in_range(relay, bad):
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    before = relay.dump()
    r = relay.run("cmd_remove_slot '%s'" % bad, check=False)
    assert r.returncode != 0 and 'whole number from 2 to 16' in r.stdout
    assert relay.dump() == before


def test_address_option_cannot_smuggle_a_command(relay):
    relay.ready()
    for bad in ('10.0.0.60; touch /tmp/pwned2', '10.0.0.60 && id', '$(id)', '`id`', '10.0.0.60\n10.0.0.61'):
        r = relay.run("cmd_add_box %s --public-ip-private-addr '%s'" % (KEY_B, bad), check=False)
        assert r.returncode != 0, bad
    assert not pathlib.Path('/tmp/pwned2').exists() and not relay.slots.exists()


def test_list_boxes_and_remove_slot_work_by_number(relay):
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_C, IP3))
    out = relay.run('cmd_list_boxes').stdout.splitlines()
    assert out == ['BOX\t2\t172.31.99.3\t%s\t%s' % (IP2, KEY_B[:8]), 'BOX\t3\t172.31.99.4\t%s\t%s' % (IP3, KEY_C[:8])]
    assert KEY_B not in '\n'.join(out)                  # only the start of a key is ever listed
    r = relay.run('cmd_remove_slot 2')
    assert 'Removed box slot 2' in r.stdout
    assert relay.run('cmd_list_boxes').stdout.splitlines() == ['BOX\t3\t172.31.99.4\t%s\t%s' % (IP3, KEY_C[:8])]
    r = relay.run('cmd_remove_slot 2', check=False)
    assert r.returncode != 0 and 'No box has place 2' in r.stdout


# ══ the console side: a box joins a relay that already has a box ═══════════════
import ast
import ipaddress
import re
import tempfile
import threading
import types

APP = (REPO / 'app.py').read_text(encoding='utf-8')

_CONSOLE_CONSTS = ('_CONN_WG_IF', '_CONN_BOX_WG_IP', '_CONN_ANCHOR_WG_IP', '_CONN_WG_KEY_RE', '_CONN_TUNNEL_IP_RE',
                   '_CONN_RELAY_ERR_RE', '_CONN_ANCHOR_BOOTSTRAP_COMMIT', '_CONN_ANCHOR_BOOTSTRAP_SHA256',
                   '_CONN_ANCHOR_BOOTSTRAP_RAW', '_CONN_ANCHOR_KEY_PATH', '_CONN_SSH_USER_RE',
                   '_connectivity_provision_status', '_CONN_BOX_LINE_RE', '_CONN_BOX_KEY_PATH', '_CONN_BOX_KEY_PUB_RE')
_CONSOLE_FUNCS = ('_conn_forget_relay_key', '_startup_forget_relay_key_on_extra_box', '_run_connectivity_join_inner', '_conn_relay_admin',
                  'connectivity_anchor_boxes_api', 'connectivity_anchor_boxes_remove_api', '_conn_wg_conf_path', '_conn_box_wg_ip', '_conn_validate_join_inputs', '_conn_relay_error',
                  '_conn_relay_remove_box', '_run_connectivity_join', '_conn_prov_log',
                  '_ct_video_bind_addrs', 'connectivity_anchor_disconnect_api',
                  '_conn_validate_anchor_inputs', '_conn_reassert_relay',
                  '_rollback_relay_slot_hazard', '_rollback_relay_slot_hazard_here',
                  '_conn_forget_box_key', '_conn_make_box_key', '_conn_authorize_box_key')


def _console():
    """The relay-join functions out of app.py, run against fakes for ssh, settings and tunnel."""
    parts = []
    for n in ast.parse(APP).body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) in _CONSOLE_CONSTS for t in n.targets):
            parts.append(ast.get_source_segment(APP, n))
        if isinstance(n, ast.FunctionDef) and n.name in _CONSOLE_FUNCS:
            parts.append(ast.get_source_segment(APP, n))
    saved = {}
    ns = {
        're': re, 'os': os, 'ipaddress': ipaddress, 'saved': saved,
        'app': types.SimpleNamespace(route=lambda *a, **k: (lambda f: f)),
        'login_required': lambda f: f,
        'jsonify': lambda d: d,
        'request': types.SimpleNamespace(get_json=lambda silent=True: ns['_posted']),
        '_posted': {},
        'load_settings': lambda: dict(saved.get('settings', {})),
        'save_settings': lambda s: saved.__setitem__('settings', dict(s)),
        '_run_priv_chain': lambda *a, **k: None,
        # ops #2350: every relay step now asks Caddy to take the new bind; the real helper is tested in
        # test_relay_caddy_bind_ops2350.py, so here it only records that it was asked.
        'threading': threading, 'caddy_bind_calls': [],
        '_conn_apply_caddy_bind': lambda *a, **k: ns['caddy_bind_calls'].append(1) or ('skipped', ''),
        # ops #2749: disconnect takes the return-route script off (tested in test_relay_return_routes_broker_ops2749.py)
        'rr_removed': [],
        '_conn_remove_return_routes': lambda: ns['rr_removed'].append(1) or True,
    }
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    # the uploaded relay key exists on a real box by the time any of this runs
    keyfile = pathlib.Path(tempfile.mkdtemp(prefix='relaykey-')) / 'infratak_anchor'
    keyfile.write_text('key')
    ns['_CONN_ANCHOR_KEY_PATH'] = str(keyfile)
    ns['_CONN_JOIN_MARKER_PATH'] = str(keyfile) + '.join-pending'
    # ops #2280: the box makes its own small relay key during Join. Keep it in the temp folder
    # and do not run ssh-keygen here (the new test file covers the real key).
    ns['_CONN_BOX_KEY_PATH'] = str(keyfile.parent / 'infratak_relay_box')
    ns['_conn_make_box_key'] = lambda: ('AAAAC3NzaC1lZDI1NTE5AAAAI' + 'k' * 43, '')
    return ns


RELAY_PUB = 'R' * 43 + '='
BOX_PRIV = 'P' * 43 + '='
BOX_PUB = 'B' * 43 + '='
SETUP_OUT = 'ok\n  WireGuard public key : %s\n' % RELAY_PUB


def _fake_relay(replies, calls):
    """A fake `_conn_anchor_ssh`: the first reply whose key is in the command wins."""
    def ssh(ip, user, cmd, timeout=180):
        calls.append(cmd)
        for needle, reply in replies:
            if needle in cmd:
                return reply
        return True, ''
    return ssh


def _join(replies, configure_ok=True):
    calls, configured = [], []
    c = _console()
    c['_conn_anchor_ssh'] = _fake_relay(replies, calls)
    c['_conn_gen_box_keypair'] = lambda: (True, BOX_PRIV, BOX_PUB, '')

    def configure(anchor_ip, anchor_pubkey, wg_port, box_wg_ip=None, keypair=None):
        configured.append(dict(anchor_ip=anchor_ip, anchor_pubkey=anchor_pubkey, wg_port=wg_port,
                               box_wg_ip=box_wg_ip, keypair=keypair))
        return (True, keypair[1], '') if configure_ok else (False, '', 'wg-quick failed')
    c['_conn_configure_box_tunnel'] = configure
    c['_connectivity_provision_status'].update({'running': True, 'complete': False, 'error': '', 'log': []})
    c['_run_connectivity_join']('203.0.113.9', 'ubuntu', '203.0.113.50', '10.0.0.60')
    return c, calls, configured


HAPPY = [
    ('echo relay-reachable', (True, 'relay-reachable')),
    ('listen-port', (True, '443')),
    ('bash ~/connectivity-anchor-bootstrap.sh setup', (True, SETUP_OUT)),
    ('add-box', (True, 'Slot: 2\nTunnel IP: 172.31.99.3\nRelay private IP: 10.0.0.60\n')),
]


def test_join_gets_its_address_from_the_relay_and_saves_it():
    c, calls, configured = _join(HAPPY)
    st = c['_connectivity_provision_status']
    assert st['error'] == '' and st['complete'] is True
    s = c['saved']['settings']['connectivity_anchor']
    assert s['slot'] == 2 and s['box_wg_ip'] == '172.31.99.3'
    assert s['public_ip'] == '203.0.113.50' and s['relay_private_addr'] == '10.0.0.60'
    assert s['anchor_ip'] == '203.0.113.9' and s['anchor_pubkey'] == RELAY_PUB
    assert s['wg_port'] == 443 and s['box_pubkey'] == BOX_PUB
    assert configured == [dict(anchor_ip='203.0.113.9', anchor_pubkey=RELAY_PUB, wg_port=443,
                               box_wg_ip='172.31.99.3', keypair=(BOX_PRIV, BOX_PUB))]
    assert any('add-box %s --public-ip-private-addr 10.0.0.60' % BOX_PUB in x for x in calls)
    assert not any('remove-box' in x for x in calls)


def _key_after(replies, configure_ok=True):
    """Run a join and report whether the relay login is still on this box afterwards."""
    holder = {}
    calls, configured = [], []
    c = _console()
    keyfile = pathlib.Path(c['_CONN_ANCHOR_KEY_PATH'])
    assert keyfile.exists()
    c['_conn_anchor_ssh'] = _fake_relay(replies, calls)
    c['_conn_gen_box_keypair'] = lambda: (True, BOX_PRIV, BOX_PUB, '')
    c['_conn_configure_box_tunnel'] = (lambda *a, **k: (True, BOX_PUB, '')) if configure_ok else (lambda *a, **k: (False, '', 'wg-quick failed'))
    c['_connectivity_provision_status'].update({'running': True, 'complete': False, 'error': '', 'log': []})
    c['_run_connectivity_join']('203.0.113.9', 'ubuntu', '203.0.113.50', '10.0.0.60')
    return keyfile.exists(), c, calls


def test_a_box_that_joins_keeps_no_login_to_the_relay():
    """Condition 3: the relay login is a general key. Box 2+ uses it once and deletes it,
    so a compromised box 2 cannot rewrite the relay or cut off box 1."""
    still_there, c, calls = _key_after(HAPPY)
    assert c['_connectivity_provision_status']['error'] == ''
    assert still_there is False
    assert 'ssh_user' not in c['saved']['settings']['connectivity_anchor']


def test_the_login_is_deleted_also_when_the_join_fails():
    for replies, ok in ((HAPPY, False),
                        (HAPPY[:3] + [('add-box', (False, '✗ nope'))], True),
                        ([HAPPY[0], ('listen-port', (False, 'x'))], True),
                        (HAPPY[:3] + [('add-box', (True, 'Slot: 1\nTunnel IP: 172.31.99.2\n'))], True)):
        still_there, c, calls = _key_after(replies, configure_ok=ok)
        assert still_there is False
        assert c['_connectivity_provision_status']['error']


def _startup_with(settings, marker=False):
    c = _console()
    c['saved']['settings'] = settings
    keyfile = pathlib.Path(c['_CONN_ANCHOR_KEY_PATH'])
    if marker:
        pathlib.Path(c['_CONN_JOIN_MARKER_PATH']).write_text('join in progress\n')
    c['_startup_forget_relay_key_on_extra_box']()
    return keyfile.exists(), pathlib.Path(c['_CONN_JOIN_MARKER_PATH']).exists()


def test_startup_deletes_the_relay_login_of_a_box_in_slot_2_or_more():
    """Security change b (ops #1495): a restart or power loss in the middle of a join skips the
    `finally`; the next start-up must still remove the general relay login from box 2+."""
    for slot in (2, 3, 16, '2'):
        key_there, _ = _startup_with({'connectivity_anchor': {'anchor_ip': '203.0.113.9', 'slot': slot}})
        assert key_there is False, 'slot %r kept the relay login' % (slot,)


def test_startup_deletes_the_login_when_a_join_was_cut_off_before_the_slot_was_saved():
    key_there, marker = _startup_with({}, marker=True)
    assert key_there is False and marker is False


def test_startup_keeps_the_login_of_box_1_and_of_a_box_with_no_relay_yet():
    """Box 1 (slot 1, or no slot as on every old release) re-asserts the relay and needs its key."""
    for settings in ({'connectivity_anchor': {'anchor_ip': '203.0.113.9'}},
                     {'connectivity_anchor': {'anchor_ip': '203.0.113.9', 'slot': 1}},
                     {'connectivity_anchor': {'anchor_ip': '203.0.113.9', 'slot': 'junk'}},
                     {}):
        key_there, _ = _startup_with(settings)
        assert key_there is True, settings


def test_a_finished_join_leaves_no_marker_behind():
    still_there, c, calls = _key_after(HAPPY)
    assert not pathlib.Path(c['_CONN_JOIN_MARKER_PATH']).exists()
    still_there, c, calls = _key_after(HAPPY, configure_ok=False)
    assert not pathlib.Path(c['_CONN_JOIN_MARKER_PATH']).exists()


def test_the_console_runs_the_key_cleanup_at_start_up_before_the_relay_re_assert():
    i = APP.index('_startup_forget_relay_key_on_extra_box()\n')
    j = APP.index('target=_startup_reassert_relay')
    assert 0 < i < j


def test_a_box_with_no_relay_login_cannot_reach_the_relay_at_all():
    """A box 2+ (no key file) cannot list or free places, and a re-assert is not offered."""
    c = _console()
    c['saved']['settings'] = {'connectivity_anchor': {'anchor_ip': '203.0.113.9', 'slot': 2, 'box_wg_ip': '172.31.99.3'}}
    c['_conn_anchor_ssh'] = lambda *a, **k: (_ for _ in ()).throw(AssertionError('ssh must not be tried'))
    ok, out, err = c['_conn_relay_admin']('list-boxes')
    assert ok is False and 'Only the first box' in err
    c['saved']['settings'] = {'connectivity_anchor': {'anchor_ip': '203.0.113.9'}}      # box 1 but key gone
    pathlib.Path(c['_CONN_ANCHOR_KEY_PATH']).unlink()
    ok, out, err = c['_conn_relay_admin']('list-boxes')
    assert ok is False and 'login is not on this box' in err


def test_the_first_box_lists_and_frees_places_with_fixed_commands_only():
    c = _console()
    c['saved']['settings'] = {'connectivity_anchor': {'anchor_ip': '203.0.113.9', 'ssh_user': 'opc'}}
    calls = []
    out = 'BOX\t2\t172.31.99.3\t10.0.0.60\tBBBBBBBB\nBOX\t3\t172.31.99.4\t10.0.0.61\tCCCCCCCC\ngarbage line\n'
    c['_conn_anchor_ssh'] = lambda ip, user, cmd, timeout=180: (calls.append((user, cmd)) or (True, out))
    r = c['connectivity_anchor_boxes_api']()
    assert r == {'success': True, 'boxes': [
        {'slot': 2, 'tunnel_ip': '172.31.99.3', 'relay_private_ip': '10.0.0.60'},
        {'slot': 3, 'tunnel_ip': '172.31.99.4', 'relay_private_ip': '10.0.0.61'}]}
    assert calls == [('opc', 'sudo bash ~/connectivity-anchor-bootstrap.sh list-boxes')]
    calls.clear()
    c['_posted'] = {'slot': '3'}
    r = c['connectivity_anchor_boxes_remove_api']()
    assert r['success'] is True and 'Release that box' in r['note']
    assert calls == [('opc', 'sudo bash ~/connectivity-anchor-bootstrap.sh remove-slot 3')]


def test_freeing_a_place_takes_only_a_whole_number_from_2_to_16():
    c = _console()
    c['saved']['settings'] = {'connectivity_anchor': {'anchor_ip': '203.0.113.9'}}
    c['_conn_anchor_ssh'] = lambda *a, **k: (_ for _ in ()).throw(AssertionError('ssh must not be tried'))
    for bad in ('1', '17', '0', '-2', 'x', '2; id', '', None, 2.5e9, '$(id)'):
        c['_posted'] = {'slot': bad}
        r, status = c['connectivity_anchor_boxes_remove_api']()
        assert status == 400 and r['success'] is False, bad


def test_an_old_relay_script_is_reported_as_needing_an_update():
    c = _console()
    c['saved']['settings'] = {'connectivity_anchor': {'anchor_ip': '203.0.113.9'}}
    c['_conn_anchor_ssh'] = lambda *a, **k: (False, 'Usage: x {setup|add-box <pubkey>|status}')
    r, status = c['connectivity_anchor_boxes_api']()
    assert status == 400 and 'needs updating' in r['error']


def test_join_runs_setup_on_the_relays_own_port_not_one_the_operator_typed():
    """Another port would send the relay's alternate-port redirect to the wrong place and
    strand the box already on it."""
    _c, calls, _cfg = _join(HAPPY)
    setup = next(x for x in calls if 'bash ~/connectivity-anchor-bootstrap.sh setup' in x)
    assert 'WG_PORT=443 ' in setup and 'sha256sum -c' in setup


def test_join_stops_when_an_old_relay_script_hands_out_box_1s_address():
    """An old script ignores --public-ip-private-addr and answers slot 1 / .2. Using it
    would put this box in box 1's place."""
    old = HAPPY[:3] + [('add-box', (True, 'Slot: 1\nTunnel IP: 172.31.99.2\n'))]
    c, calls, configured = _join(old)
    assert 'did not give this box its own tunnel address' in c['_connectivity_provision_status']['error']
    assert configured == [] and 'settings' not in c['saved']
    assert any('remove-box %s' % BOX_PUB in x for x in calls)


def test_join_shows_the_relays_own_reason_when_it_refuses():
    refuse = HAPPY[:3] + [('add-box', (False, '✗ 10.0.0.60 already belongs to another box on this relay (slot 2). Run remove-box.'))]
    c, calls, configured = _join(refuse)
    err = c['_connectivity_provision_status']['error']
    assert 'already belongs to another box' in err and err.startswith('The relay would not add this box')
    assert configured == [] and 'settings' not in c['saved']
    assert not any('remove-box' in x for x in calls)       # nothing was added, nothing to free


def test_join_frees_the_slot_when_the_box_side_fails():
    c, calls, configured = _join(HAPPY, configure_ok=False)
    assert c['_connectivity_provision_status']['error'] == 'wg-quick failed'
    assert 'settings' not in c['saved']
    assert any('remove-box %s' % BOX_PUB in x for x in calls)


def test_join_needs_a_relay_that_already_runs_a_tunnel():
    none = [HAPPY[0], ('listen-port', (False, 'Unable to access interface'))]
    c, calls, configured = _join(none)
    assert 'no running tunnel' in c['_connectivity_provision_status']['error']
    assert not any('connectivity-anchor-bootstrap.sh setup' in x for x in calls)


@pytest.mark.parametrize('bad', ['172.31.99.250', '172.31.99.1', '172.31.99.2'])
def test_join_never_trusts_a_tunnel_address_outside_the_box_range(bad):
    out = HAPPY[:3] + [('add-box', (True, 'Slot: 2\nTunnel IP: %s\n' % bad))]
    c, calls, configured = _join(out)
    assert configured == [] and 'settings' not in c['saved']


@pytest.mark.parametrize('pub, priv, ok', [
    ('129.146.3.150', '10.0.0.60', True),
    ('8.8.4.4', '192.168.1.5', True),
    ('8.8.4.4', '172.20.1.5', True),
    ('10.0.0.5', '10.0.0.60', False),          # public IP must be public
    ('203.0.113.50', '10.0.0.60', False),      # documentation range: not a real public address
    ('129.146.3.150', '8.8.8.8', False),       # private IP must be private
    ('129.146.3.150', '172.31.99.7', False),   # not the tunnel network
    ('129.146.3.150', '127.0.0.1', False),
    ('129.146.3.150', '169.254.169.254', False),
    ('2001:db8::1', '10.0.0.60', False),
    ('129.146.3.150', 'fd00::5', False),
    ('129.146.3.150; id', '10.0.0.60', False),
    ('129.146.3.150', '10.0.0.60 && id', False),
    ('', '10.0.0.60', False),
    ('129.146.3.150', '', False),
])
def test_join_inputs_are_checked_before_anything_reaches_a_shell(pub, priv, ok):
    c = _console()
    good, res = c['_conn_validate_join_inputs'](pub, priv)
    assert good is ok
    if ok:
        assert res == (pub, priv)
    else:
        assert isinstance(res, str) and res


def test_tunnel_address_defaults_to_box_1_and_is_range_checked():
    f = _console()['_conn_box_wg_ip']
    assert f({}) == '172.31.99.2' and f(None) == '172.31.99.2'
    assert f({'anchor_ip': '203.0.113.9'}) == '172.31.99.2'          # a box saved by an older release
    assert f({'box_wg_ip': '172.31.99.3'}) == '172.31.99.3'
    assert f({'box_wg_ip': '172.31.99.17'}) == '172.31.99.17'
    for bad in ('172.31.99.18', '172.31.99.1', '172.31.99.0', '10.0.0.2', 'x', '172.31.99.2; id', '172.31.99.3x'):
        assert f({'box_wg_ip': bad}) == '172.31.99.2', bad


def test_caddy_video_listener_binds_this_boxs_own_tunnel_address():
    f = _console()['_ct_video_bind_addrs']
    box2 = {'connectivity_anchor': {'anchor_ip': '203.0.113.9', 'box_wg_ip': '172.31.99.3'}}
    assert f(box2, '10.10.10.51') == '10.10.10.51 172.31.99.3'
    assert f(box2, '172.31.99.3') == '172.31.99.3'
    assert f({'connectivity_anchor': {'anchor_ip': '203.0.113.9'}}, '10.10.10.51') == '10.10.10.51 172.31.99.2'


def test_disconnect_of_a_shared_box_says_how_to_free_its_place_and_its_ip():
    c = _console()
    c['_conn_anchor_ssh'] = lambda *a, **k: (_ for _ in ()).throw(AssertionError('a box 2+ must not use ssh'))
    c['saved']['settings'] = {'connectivity_anchor': {
        'anchor_ip': '203.0.113.9', 'slot': 2, 'box_pubkey': BOX_PUB, 'box_wg_ip': '172.31.99.3'}}
    r = c['connectivity_anchor_disconnect_api']()
    assert r['success'] is True and r['relay_slot_freed'] is False
    assert 'first box' in r['relay_note'] and 'release this box' in r['relay_note']
    assert 'connectivity_anchor' not in c['saved']['settings']


def test_disconnect_of_box_1_or_an_older_box_is_unchanged():
    c = _console()
    c['_conn_anchor_ssh'] = lambda *a, **k: (_ for _ in ()).throw(AssertionError('no relay call on disconnect'))
    c['saved']['settings'] = {'connectivity_anchor': {
        'anchor_ip': '203.0.113.9', 'box_pubkey': BOX_PUB, 'ssh_user': 'ubuntu'}}
    r = c['connectivity_anchor_disconnect_api']()
    assert r == {'success': True}
    assert pathlib.Path(c['_CONN_ANCHOR_KEY_PATH']).exists()       # box 1 keeps its login, as before
    assert c['rr_removed'] == [1]                                  # ops #2749: the script goes too


def test_verify_probes_this_boxs_own_public_address():
    """The path a client takes to box 2 is its own public IP, not the relay's main address."""
    assert "result['target'] = anchor.get('public_ip') or anchor['anchor_ip']" in APP


def test_join_route_refuses_when_a_relay_is_already_set():
    before, body = APP.split('def connectivity_anchor_join_api():', 1)
    body = body.split('\n\n\n', 1)[0]
    assert "load_settings().get('connectivity_anchor')" in body and '409' in body
    assert before.rstrip().endswith('@login_required')


def _tunnel_conf(**kw):
    """Run the real _conn_configure_box_tunnel against fakes and return (result, conf text)."""
    parts = []
    for n in ast.parse(APP).body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) in (
                '_CONN_WG_IF', '_CONN_BOX_WG_IP', '_CONN_ANCHOR_WG_IP', '_CONN_WG_KEY_RE', '_CONN_TUNNEL_IP_RE',
                '_CONN_RETURN_ROUTES_PATH', '_CONN_RETURN_ROUTES_SCRIPT')
                for t in n.targets):
            parts.append(ast.get_source_segment(APP, n))
        if isinstance(n, ast.FunctionDef) and n.name in ('_conn_wg_conf_path', '_conn_gen_box_keypair',
                                                         '_conn_configure_box_tunnel', '_conn_box_tunnel_conf',
                                                         '_conn_install_return_routes', '_conn_ensure_iptables',
                                                         '_conn_rr_broker'):
            parts.append(ast.get_source_segment(APP, n))
    written = {}

    def priv_chain(chains, mode='and'):
        if chains and chains[0][0] == 'install':
            written['conf'] = pathlib.Path(chains[0][-2]).read_text()
        return types.SimpleNamespace(returncode=0, stderr='')
    ns = {'re': re, 'os': os, 'shutil': types.SimpleNamespace(which=lambda n: '/usr/bin/wg'),
          'tempfile': tempfile, 'subprocess': subprocess, '_run_priv_chain': priv_chain, '_pkg_install': lambda x: None,
          '_broker_should_route': lambda: False}
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    res = ns['_conn_configure_box_tunnel']('203.0.113.9', RELAY_PUB, 443, keypair=(BOX_PRIV, BOX_PUB), **kw)
    return res, written.get('conf', '')


def test_box_tunnel_config_uses_the_address_the_relay_gave():
    res, conf = _tunnel_conf(box_wg_ip='172.31.99.3')
    assert res == (True, BOX_PUB, '')
    assert 'Address = 172.31.99.3/24' in conf and 'Address = 172.31.99.2' not in conf
    # ops #2095: replies to outside clients go back into the tunnel, so the peer may carry any address,
    # but Table = off keeps the box's own routes (its default route stays on the LAN).
    assert 'AllowedIPs = 0.0.0.0/0' in conf and 'Table = off' in conf
    assert 'Endpoint = 203.0.113.9:443' in conf and 'MTU = 1280' in conf and 'PersistentKeepalive = 25' in conf


def test_box_tunnel_config_falls_back_to_the_old_file_when_the_script_cannot_be_installed():
    """ops #2095: no return-route script, no return routes: the tunnel must still come up the old way."""
    parts = []
    for n in ast.parse(APP).body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) in (
                '_CONN_WG_IF', '_CONN_BOX_WG_IP', '_CONN_ANCHOR_WG_IP', '_CONN_WG_KEY_RE', '_CONN_TUNNEL_IP_RE',
                '_CONN_RETURN_ROUTES_PATH', '_CONN_RETURN_ROUTES_SCRIPT') for t in n.targets):
            parts.append(ast.get_source_segment(APP, n))
        if isinstance(n, ast.FunctionDef) and n.name in ('_conn_wg_conf_path', '_conn_configure_box_tunnel',
                                                         '_conn_box_tunnel_conf', '_conn_install_return_routes',
                                                         '_conn_ensure_iptables', '_conn_rr_broker'):
            parts.append(ast.get_source_segment(APP, n))
    written = []

    def priv_chain(chains, mode='and'):
        if chains and chains[0][0] == 'install':
            written.append(pathlib.Path(chains[0][-2]).read_text())
            rc = 1 if 'takwerx-relay-return-routes' in chains[0][-1] else 0
            return types.SimpleNamespace(returncode=rc, stderr='denied')
        return types.SimpleNamespace(returncode=0, stderr='')
    ns = {'re': re, 'os': os, 'shutil': types.SimpleNamespace(which=lambda n: '/usr/bin/wg'),
          'tempfile': tempfile, 'subprocess': subprocess, '_run_priv_chain': priv_chain, '_pkg_install': lambda x: None,
          '_broker_should_route': lambda: False}
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    res = ns['_conn_configure_box_tunnel']('203.0.113.9', RELAY_PUB, 443, keypair=(BOX_PRIV, BOX_PUB))
    assert res[0] is True
    assert 'AllowedIPs = 172.31.99.1/32' in written[-1] and 'PostUp' not in written[-1] and 'Table' not in written[-1]


def test_box_tunnel_config_default_is_box_1s_address():
    res, conf = _tunnel_conf()
    assert res[0] is True and 'Address = 172.31.99.2/24' in conf


def test_box_tunnel_config_refuses_an_address_outside_the_tunnel_network():
    for bad in ('10.0.0.3', '172.31.99.3/24\nPostUp = id', '172.31.99.', 'x'):
        res, conf = _tunnel_conf(box_wg_ip=bad)
        assert res[0] is False and conf == '', bad


# ── found on the first cloud relay (Azure, Ubuntu 22.04): rules gone after a reboot ─────────────

def _persist_env(relay, with_netfilter):
    """PATH holds only the fakes, so a netfilter-persistent on the machine running the test is not seen."""
    bindir = relay.tmp / 'bin'
    log = relay.tmp / 'apt.log'
    apt = bindir / 'apt-get'
    apt.write_text('#!/bin/sh\necho "$@" >> %s\n' % log)
    apt.chmod(apt.stat().st_mode | stat.S_IEXEC)
    if not with_netfilter:
        (bindir / 'netfilter-persistent').unlink()
    relay.env['PATH'] = '%s:/usr/bin:/bin' % bindir
    return log


def test_setup_refreshes_the_package_list_before_it_installs_iptables_persistent(relay):
    """A fresh image had no list for universe: the install failed unseen and the rules were gone
    after the first reboot. The list is refreshed first, then the package is asked for."""
    log = _persist_env(relay, with_netfilter=False)
    relay.run('ensure_persistence')
    calls = log.read_text().splitlines()
    assert calls[0].startswith('update'), calls
    assert any(c.startswith('install') and c.endswith('iptables-persistent') for c in calls[1:]), calls


def test_setup_leaves_the_package_list_alone_when_the_rules_can_already_be_saved(relay):
    log = _persist_env(relay, with_netfilter=True)
    relay.run('ensure_persistence')
    assert not log.exists() or log.read_text() == ''


def test_setup_says_so_when_the_rules_cannot_be_saved(relay):
    _persist_env(relay, with_netfilter=False)         # the fake apt-get installs nothing
    r = relay.run('ensure_persistence')
    assert 'gone after a reboot' in r.stdout and r.returncode == 0


# ── Rollback of a box that shares a relay as box 2 or later ───────────────────────────────────

def test_rollback_warns_a_box_that_shares_a_relay_as_box_2():
    f = _console()['_rollback_relay_slot_hazard']
    msg = f({'connectivity_anchor': {'anchor_ip': '203.0.113.9', 'slot': 2, 'box_wg_ip': '172.31.99.3'}}, 'Version v10.4.10-alpha')
    assert 'box 2' in msg and 'Version v10.4.10-alpha' in msg and 'Update Now' in msg and '9997' in msg
    assert 'box 3' in f({'connectivity_anchor': {'anchor_ip': '203.0.113.9', 'slot': 3}}, 'x')


def test_rollback_says_nothing_to_a_box_that_is_alone_on_its_relay_or_has_no_relay():
    f = _console()['_rollback_relay_slot_hazard']
    assert f({}, 'x') == '' and f(None, 'x') == ''
    assert f({'connectivity_anchor': {'anchor_ip': '203.0.113.9'}}, 'x') == ''                      # an older box: no slot field
    assert f({'connectivity_anchor': {'anchor_ip': '203.0.113.9', 'slot': 1}}, 'x') == ''
    assert f({'connectivity_anchor': {'slot': 2}}, 'x') == ''                                       # no relay set
    assert f({'connectivity_anchor': {'anchor_ip': '203.0.113.9', 'slot': 'x'}}, 'x') == ''


def test_the_rollback_screen_and_the_rollback_itself_both_carry_the_relay_warning():
    assert '_rollback_relay_slot_hazard_here(label)) if h]' in APP                                    # the preview
    assert 'relay_hazard = _rollback_relay_slot_hazard_here(f\'Version {label}\')' in APP
    assert '[redis_hazard, print_hazard, relay_hazard])' in APP                                       # the message after the rollback
