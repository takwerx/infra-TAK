"""ops #2095: behind a relay, fail2ban never banned an outside client.

The relay MASQUERADEd every forwarded TCP connection, so every outside client reached the box
as 172.31.99.1 (the relay), and 172.31.99.0/24 is on every jail's never-ban list. Fix: the relay
can forward a box's TCP with the client's own address (`keep-source`), and the box sends replies
back into the tunnel (return routes in its tunnel file). The box changes FIRST: a relay that
skips MASQUERADE for a box without return routes leaves every connection without a reply (lab,
scenario S8). The real-kernel proof is the Docker lab in work/ops/2095-lab (18 checks); these tests
cover the same files without a kernel.
"""
import ast
import os
import pathlib
import re
import subprocess
import sys
import threading

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_relay_multi_box_ops1495 import Relay, KEY_A, KEY_B, IP2  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = REPO / 'app.py'
_SRC = APP.read_text()
_TREE = ast.parse(_SRC)


def _grab(names):
    out = []
    for n in _TREE.body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) in names for t in n.targets):
            out.append(ast.get_source_segment(_SRC, n))
        elif isinstance(n, ast.FunctionDef) and n.name in names:
            out.append(ast.get_source_segment(_SRC, n))
    return '\n'.join(out)


def _ns(names, **stubs):
    ns = {'re': re, 'os': os, 'threading': threading, 'time': __import__('time')}
    ns.update(stubs)
    exec(_grab(names), ns)
    return ns


CONF_NAMES = {'_CONN_RETURN_ROUTES_PATH', '_CONN_RETURN_ROUTES_SCRIPT', '_CONN_ANCHOR_WG_IP',
              '_CONN_OLD_CONF_RE', '_conn_box_tunnel_conf', '_conn_parse_old_tunnel_conf'}
PRIV = 'P' * 43 + '='
PUB = 'Q' * 43 + '='

# The exact file every release before this one wrote (copied from the old f-string, not rebuilt).
OLD_CONF = (
    '[Interface]\nAddress = 172.31.99.2/24\nMTU = 1280\nPrivateKey = %s\n\n'
    '[Peer]\nPublicKey = %s\nEndpoint = 203.0.113.5:51820\nAllowedIPs = 172.31.99.1/32\n'
    'PersistentKeepalive = 25\n' % (PRIV, PUB))


@pytest.fixture(scope='module')
def conf_ns():
    return _ns(CONF_NAMES)


# ── the box's tunnel file ──────────────────────────────────────────────────────

def test_old_form_is_byte_identical_to_what_earlier_releases_wrote(conf_ns):
    got = conf_ns['_conn_box_tunnel_conf']('172.31.99.2', PRIV, PUB, '203.0.113.5', 51820, return_routes=False)
    assert got == OLD_CONF


def test_new_form_has_return_routes_and_does_not_take_the_default_route(conf_ns):
    new = conf_ns['_conn_box_tunnel_conf']('172.31.99.2', PRIV, PUB, '203.0.113.5', 51820)
    path = conf_ns['_CONN_RETURN_ROUTES_PATH']
    assert 'Table = off\n' in new, 'without Table = off wg-quick would move the whole box into the tunnel'
    assert 'PostUp = %s up\n' % path in new and 'PostDown = %s down\n' % path in new
    assert 'AllowedIPs = 0.0.0.0/0\n' in new
    assert 'AllowedIPs = 172.31.99.1/32' not in new
    assert 'MTU = 1280\n' in new and 'PersistentKeepalive = 25\n' in new


def test_parse_reads_only_the_exact_old_file(conf_ns):
    parse = conf_ns['_conn_parse_old_tunnel_conf']
    assert parse(OLD_CONF) == {'box_wg_ip': '172.31.99.2', 'priv': PRIV, 'anchor_pubkey': PUB,
                               'anchor_ip': '203.0.113.5', 'wg_port': 51820}
    assert parse(OLD_CONF + 'PostUp = something the operator added\n') is None
    assert parse(OLD_CONF.replace('MTU = 1280', 'MTU = 1380')) is None
    assert parse(OLD_CONF.replace('172.31.99.1/32', '172.31.99.1/32, 10.0.0.0/8')) is None
    assert parse('') is None and parse(None) is None


def test_parse_does_not_take_a_file_that_already_has_return_routes(conf_ns):
    new = conf_ns['_conn_box_tunnel_conf']('172.31.99.2', PRIV, PUB, '203.0.113.5', 51820)
    assert conf_ns['_conn_parse_old_tunnel_conf'](new) is None


def test_second_box_tunnel_address_round_trips(conf_ns):
    old = conf_ns['_conn_box_tunnel_conf']('172.31.99.4', PRIV, PUB, '203.0.113.5', 443, return_routes=False)
    assert conf_ns['_conn_parse_old_tunnel_conf'](old)['box_wg_ip'] == '172.31.99.4'


# ── the return-route script ────────────────────────────────────────────────────

def test_script_is_valid_sh_and_never_fails_the_tunnel(conf_ns, tmp_path):
    f = tmp_path / 'rr.sh'
    f.write_text(conf_ns['_CONN_RETURN_ROUTES_SCRIPT'])
    assert subprocess.run(['/bin/sh', '-n', str(f)]).returncode == 0
    # No iptables on PATH: it says so on stderr and still exits 0, so wg-quick brings the tunnel up.
    r = subprocess.run(['/bin/sh', str(f), 'up'], env={'PATH': str(tmp_path)}, capture_output=True, text=True)
    assert r.returncode == 0
    assert 'iptables is missing' in r.stderr


def test_script_down_removes_everything_up_adds(conf_ns):
    text = conf_ns['_CONN_RETURN_ROUTES_SCRIPT']
    up = text.split('up)')[1].split('down)')[0]
    down = text.split('down)')[1]
    adds = sorted(re.findall(r'^\s+add (.*)$', up, re.M))
    dels = sorted(re.findall(r'^\s+del (.*)$', down, re.M))
    assert len(adds) == 5 and adds == dels, 'every rule added on up must be removed on down'
    assert 'ip -4 rule del' in down and 'route flush table' in down
    # Strict rp_filter must keep working: the mark is consulted for the source check.
    assert 'src_valid_mark=1' in up
    # Only connections from outside the tunnel get the mark: the relay's own traffic does not.
    assert '! -s $TUN' in up


# ── the relay script (real script, fake iptables) ──────────────────────────────

@pytest.fixture
def relay(tmp_path):
    r = Relay(tmp_path)
    r.keepsrc = tmp_path / 'keepsrc'
    r.env['KEEPSRC_FILE'] = str(r.keepsrc)
    return r


def _post(relay):
    return relay.rules('nat', 'POSTROUTING')


def test_default_relay_has_no_return_rule(relay):
    relay.run('apply_forward_rules')
    assert not any('RETURN' in r for r in _post(relay))
    assert any('MASQUERADE' in r for r in _post(relay))


def test_keep_source_puts_tcp_return_above_masquerade_and_guards_spoofing(relay):
    relay.ready()
    relay.run('cmd_keep_source 172.31.99.2')
    post = _post(relay)
    ret = [i for i, r in enumerate(post) if 'RETURN' in r]
    masq = [i for i, r in enumerate(post) if 'MASQUERADE' in r]
    assert ret and masq and ret[0] < masq[0], 'the TCP exemption must come BEFORE MASQUERADE'
    assert '-p tcp' in post[ret[0]] and '-d 172.31.99.2' in post[ret[0]]
    assert any('-s 172.31.99.0/24' in r and '! -i wg0' in r and r.endswith('-j DROP')
               for r in relay.rules('filter', 'FORWARD')), 'spoofed tunnel sources must be dropped'
    assert relay.keepsrc.read_text().split() == ['172.31.99.2']


def test_keep_source_twice_changes_nothing(relay):
    relay.ready()
    relay.run('cmd_keep_source 172.31.99.2')
    first = relay.dump()
    relay.run('cmd_keep_source 172.31.99.2')
    assert relay.dump() == first
    assert relay.keepsrc.read_text().split() == ['172.31.99.2']


def test_a_setup_rerun_keeps_the_box_on_keep_source(relay):
    """The console re-asserts the relay after every update; that must not undo the switch."""
    relay.ready()
    relay.run('cmd_keep_source 172.31.99.2')
    first = relay.dump()
    relay.run('apply_forward_rules')
    assert relay.dump() == first


def test_mask_source_puts_the_old_behaviour_back(relay):
    relay.ready()
    before = relay.dump()
    relay.run('cmd_keep_source 172.31.99.2')
    relay.run('cmd_mask_source 172.31.99.2')
    assert not any('RETURN' in r for r in _post(relay))
    assert any('MASQUERADE' in r for r in _post(relay))
    assert relay.keepsrc.read_text().split() == []
    # only the spoof guard stays (harmless), everything else is what it was
    assert relay.dump().replace('-A FORWARD ! -i wg0 -s 172.31.99.0/24 -j DROP\n', '') == before


def test_keep_source_refuses_addresses_the_relay_never_gave_out(relay):
    relay.ready()
    for bad in ('', '8.8.8.8', '172.31.99.1', '172.31.99.0', '172.31.99.18', '172.31.99.9', '172.31.99.2;id', '172.31.99.3'):
        r = relay.run('cmd_keep_source "%s"' % bad, check=False)
        assert r.returncode != 0, bad
    assert not relay.keepsrc.exists() or relay.keepsrc.read_text().strip() == ''
    assert not any('RETURN' in r for r in _post(relay))


def test_second_box_keeps_its_own_masquerade_when_box_one_switches(relay):
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    relay.run('cmd_keep_source 172.31.99.2')
    rets = [r for r in _post(relay) if 'RETURN' in r]
    assert len(rets) == 1 and '-d 172.31.99.2' in rets[0]
    assert any('MASQUERADE' in r and '-d 172.31.99.3' in r for r in _post(relay))


def test_second_box_can_switch_by_its_slot_tunnel_address(relay):
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    relay.run('cmd_keep_source 172.31.99.3')
    rets = [r for r in _post(relay) if 'RETURN' in r]
    assert len(rets) == 1 and '-d 172.31.99.3' in rets[0]


def test_removing_a_box_forgets_its_keep_source_entry(relay):
    relay.ready()
    relay.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))
    relay.run('cmd_keep_source 172.31.99.3')
    relay.run('cmd_remove_box %s' % KEY_B)
    assert relay.keepsrc.read_text().split() == []
    assert not any('RETURN' in r for r in _post(relay))


def test_dispatch_and_usage_name_the_new_commands(relay):
    text = (REPO / 'scripts' / 'connectivity-anchor-bootstrap.sh').read_text()
    assert 'keep-source) cmd_keep_source' in text and 'mask-source) cmd_mask_source' in text
    r = relay.run('main bogus', check=False)
    assert 'keep-source' in r.stdout and 'mask-source' in r.stdout


# ── the console flow: box first, relay second, check, put back on failure ──────

ENABLE_NAMES = {'_conn_keep_source_record', '_conn_keep_source_enable', '_conn_box_wg_ip',
                '_CONN_TUNNEL_IP_RE', '_CONN_BOX_WG_IP', '_CONN_KEEP_SRC_LOCK', '_CONN_KEEP_SRC_PORTS', '_CONN_KEEP_SRC_PRE_TRIES'}


class Console:
    def __init__(self, anchor=None, **over):
        self.calls = []
        self.settings = {'connectivity_anchor': anchor if anchor is not None else
                         {'anchor_ip': '203.0.113.5', 'slot': 1, 'ssh_user': 'ubuntu'}}
        self.over = over
        probes = list(over.get('probes', [True, True]))

        def probe(target):
            self.calls.append('probe')
            return probes.pop(0) if probes else probes_default

        probes_default = over.get('probe_default', True)

        def ssh(ip, user, cmd, timeout=0):
            self.calls.append('ssh ' + cmd.split('bootstrap.sh ')[-1])
            return over.get('ssh', (True, 'ok'))

        def move(log):
            self.calls.append('move')
            return over.get('move', (True, ''))

        def live():
            self.calls.append('live')
            return over.get('live', (True, ''))

        self.ns = _ns(ENABLE_NAMES,
                      load_settings=lambda: self.settings,
                      save_settings=lambda s: self.settings.update(s),
                      _conn_move_box_to_return_routes=move,
                      _conn_return_routes_live=live,
                      _conn_keep_source_probe=probe,
                      _conn_anchor_ssh=ssh,
                      _conn_relay_error=lambda out: (out or '')[:100],
                      _CONN_SSH_USER_RE=re.compile(r'^[a-z_][a-z0-9_-]{0,31}$'),
                      _CONN_ANCHOR_KEY_PATH=over.get('key', str(REPO / 'app.py')))
        self.ns['time'] = type('T', (), {'sleep': staticmethod(lambda s: None), 'time': staticmethod(__import__('time').time)})

    def run(self):
        return self.ns['_conn_keep_source_enable']()

    @property
    def anchor(self):
        return self.settings['connectivity_anchor']


def test_enable_order_is_box_then_relay_then_check():
    c = Console()
    state, note = c.run()
    assert state == 'on' and note == ''
    assert c.calls == ['move', 'live', 'probe', 'ssh keep-source 172.31.99.2', 'probe']
    assert c.anchor['keep_source'] == 'on'


def test_relay_is_never_touched_when_the_box_cannot_take_the_return_routes():
    c = Console(move=(False, 'The tunnel file was changed by hand, so it was left alone.'))
    state, note = c.run()
    assert state == 'off' and 'by hand' in note
    assert c.calls == ['move'] and not any(x.startswith('ssh') for x in c.calls)
    assert c.anchor['keep_source'] == 'off'


def test_relay_is_never_touched_when_the_routes_are_not_live():
    c = Console(live=(False, 'The return route is not in place on this box.'))
    state, _ = c.run()
    assert state == 'off' and not any(x.startswith('ssh') for x in c.calls)


def test_relay_is_never_touched_when_the_relay_does_not_answer_before_the_switch():
    c = Console(probes=[], probe_default=False)
    state, note = c.run()
    assert state == 'off' and 'did not answer' in note
    assert c.calls.count('probe') == 8
    assert not any(x.startswith('ssh') for x in c.calls)


def test_a_slow_tunnel_gets_time_before_the_switch():
    # fresh install: the first tunnel traffic can come some seconds late
    c = Console(probes=[False, False, False, True, True])
    state, note = c.run()
    assert state == 'on' and note == ''
    assert c.calls.count('probe') == 5
    assert c.calls.index('ssh keep-source 172.31.99.2') > 3


def test_relay_is_put_back_when_the_check_after_the_switch_fails():
    c = Console(probes=[True, False, False, False])
    state, note = c.run()
    assert state == 'off' and 'put back' in note
    assert c.calls[-1] == 'ssh mask-source 172.31.99.2'
    assert 'ssh keep-source 172.31.99.2' in c.calls


def test_a_second_box_on_a_shared_relay_is_left_alone():
    c = Console(anchor={'anchor_ip': '203.0.113.5', 'slot': 2, 'box_wg_ip': '172.31.99.3'})
    state, note = c.run()
    assert state == 'off' and 'box 2 or later' in note
    assert c.calls == []


def test_old_relay_script_says_update_the_relay():
    c = Console(ssh=(False, 'Usage: connectivity-anchor-bootstrap.sh {setup|...}'))
    state, note = c.run()
    assert state == 'off' and 'Update Relay' in note


def test_no_relay_login_on_this_box_changes_nothing_on_the_relay():
    c = Console(key='/nonexistent/relay.key')
    state, note = c.run()
    assert state == 'off' and 'login' in note
    assert not any(x.startswith('ssh') for x in c.calls)


def test_startup_switches_after_reassert_and_only_when_not_already_on():
    names = {'_startup_reassert_relay', '_CONN_ANCHOR_BOOTSTRAP_SHA256'}

    def run(anchor, reassert_ok=True):
        calls = []
        ns = _ns(names,
                 load_settings=lambda: {'connectivity_anchor': anchor},
                 _CONN_ANCHOR_KEY_PATH=str(APP),
                 _conn_reassert_relay=lambda: (calls.append('reassert') or (reassert_ok, 'x')),
                 _conn_refresh_return_routes=lambda log: (calls.append('refresh') or (True, '')),
                 _conn_keep_source_enable=lambda: (calls.append('enable') or ('on', '')))
        ns['_CONN_ANCHOR_BOOTSTRAP_SHA256'] = 'new'
        ns['_startup_reassert_relay']()
        return calls

    base = {'anchor_ip': '203.0.113.5', 'slot': 1}
    assert run(dict(base, bootstrap_sha='old')) == ['reassert', 'enable']
    assert run(dict(base, bootstrap_sha='new')) == ['enable']
    # ops #2242: a box switched by an earlier release gets the new return-route script, once, at startup
    assert run(dict(base, bootstrap_sha='new', keep_source='on')) == ['refresh']
    assert run(dict(base, bootstrap_sha='old', keep_source='on'), reassert_ok=False) == ['reassert']
    assert run(dict(base, bootstrap_sha='old'), reassert_ok=False) == ['reassert'], 'relay not updated: do not switch'
    assert run(dict(base, bootstrap_sha='new', slot=2)) == []


def test_a_box_that_never_had_a_relay_is_not_touched():
    names = {'_startup_reassert_relay', '_CONN_ANCHOR_BOOTSTRAP_SHA256'}
    calls = []
    ns = _ns(names, load_settings=lambda: {}, _CONN_ANCHOR_KEY_PATH=str(APP),
             _conn_reassert_relay=lambda: calls.append('r'), _conn_keep_source_enable=lambda: calls.append('e'))
    ns['_startup_reassert_relay']()
    assert calls == []


# ── iptables on the box (Rocky 9 may not have it) ──────────────────────────────

def _ensure(has_iptables_before, install_works):
    state = {'have': has_iptables_before, 'installed': []}

    def which(name):
        return '/usr/sbin/iptables' if state['have'] else None

    def pkg(pkgs):
        state['installed'].append(pkgs)
        if install_works:
            state['have'] = True
    ns = _ns({'_conn_ensure_iptables'}, shutil=type('S', (), {'which': staticmethod(which)}),
             _pkg_install=pkg)
    ns['os'] = type('O', (), {'path': type('P', (), {'exists': staticmethod(lambda p: False)})})
    return ns['_conn_ensure_iptables'](), state['installed']


def test_iptables_is_installed_through_pkg_install_when_missing():
    assert _ensure(False, True) == (True, [['iptables']])


def test_iptables_present_installs_nothing():
    assert _ensure(True, True) == (True, [])


def test_iptables_that_cannot_be_installed_means_no_return_routes():
    ok, installed = _ensure(False, False)
    assert ok is False and installed == [['iptables']]


# ── the console must not list the mangle table (its broker allows no iptables) ──
# CI (tests/test_broker_escapes_ops645.py) refused `iptables -t mangle -S` in app.py. The
# return-route script itself says whether its rules are in, in a state file the console reads.

FAKE_IPTABLES = r'''#!/bin/sh
# Fake iptables for the test: keeps the rules in $FAKE_RULES. Handles -t T -C/-A/-D/-S.
[ "$1" = "-t" ] && shift 2
act="$1"; shift
case "$act" in
  -C) grep -qxF -- "$*" "$FAKE_RULES" ;;
  -A) echo "$*" >> "$FAKE_RULES" ;;
  -D) grep -vxF -- "$*" "$FAKE_RULES" > "$FAKE_RULES.n"; mv "$FAKE_RULES.n" "$FAKE_RULES" ;;
  -S) cat "$FAKE_RULES" ;;
esac
'''


def _run_script(conf_ns, tmp_path, verb, fake_iptables=FAKE_IPTABLES):
    bindir = tmp_path / 'bin'
    bindir.mkdir(exist_ok=True)
    for name, body in (('iptables', fake_iptables), ('ip', '#!/bin/sh\nexit 0\n'), ('sysctl', '#!/bin/sh\nexit 0\n')):
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    state = tmp_path / 'ok'
    rules = tmp_path / 'rules'
    rules.touch()
    script = tmp_path / 'rr.sh'
    text = conf_ns['_CONN_RETURN_ROUTES_SCRIPT']
    assert 'STATE=/run/takwerx-relay-return-routes.ok' in text
    script.write_text(text.replace('STATE=/run/takwerx-relay-return-routes.ok', 'STATE=%s' % state))
    env = {'PATH': '%s:/usr/bin:/bin' % bindir, 'FAKE_RULES': str(rules)}
    r = subprocess.run(['/bin/sh', str(script), verb], env=env, capture_output=True, text=True)
    return r, state, rules, script, env


def test_script_up_writes_the_state_file_only_when_all_five_rules_are_in(conf_ns, tmp_path):
    r, state, rules, script, env = _run_script(conf_ns, tmp_path, 'up')
    assert r.returncode == 0
    assert state.read_text().strip() == 'ok' and oct(state.stat().st_mode & 0o777) == '0o644'
    assert len(rules.read_text().splitlines()) == 5
    # down removes the rules and the state file; a second down is quiet
    d = subprocess.run(['/bin/sh', str(script), 'down'], env=env, capture_output=True, text=True)
    assert d.returncode == 0 and not state.exists() and rules.read_text().strip() == ''


def test_script_up_leaves_no_state_file_when_iptables_cannot_add_the_rules(conf_ns, tmp_path):
    broken = '#!/bin/sh\n[ "$3" = "-S" ] || [ "$4" = "-S" ] && exit 0\nexit 1\n'
    r, state, rules, script, env = _run_script(conf_ns, tmp_path, 'up', fake_iptables=broken)
    assert r.returncode == 0, 'the tunnel must still come up'
    assert not state.exists()


def test_return_routes_live_never_calls_iptables_and_reads_the_state_file(tmp_path):
    seen = []

    def run(cmd, **kw):
        seen.append(list(cmd))
        out = {'rule': 'lookup main suppress_prefixlength 0\nlookup 5959', 'route': 'default dev wg0'}
        key = 'rule' if 'rule' in cmd else 'route'
        return type('R', (), {'stdout': out[key], 'returncode': 0})()

    state = tmp_path / 'ok'
    ns = _ns({'_conn_return_routes_live', '_CONN_RETURN_ROUTES_STATE'},
             subprocess=type('S', (), {'run': staticmethod(run)}),
             _sudo_wrap=lambda c: list(c), _CONN_WG_IF='wg0')
    ns['_CONN_RETURN_ROUTES_STATE'] = str(state)
    assert ns['_conn_return_routes_live']()[0] is False, 'no state file: rules not in'
    state.write_text('ok\n')
    assert ns['_conn_return_routes_live']() == (True, '')
    assert seen and not any('iptables' in c for c in seen), 'the broker allows no iptables call from the console'


# ── ops #2242: forwarded container ports (Go Live 8189/8190) behind the relay ──────
# Real-kernel proof: the kept home relay box (fi-20261216-005312). tcp 8189 from outside timed out
# until `ip rule add fwmark 0x990000/0xff0000 lookup main suppress_prefixlength 0 priority 5958`;
# then it connected. Without the rule the marked, DNAT-ed packet was routed by table 5959
# (default dev wg0) to the container address and dropped. These tests cover the files without a kernel.

SUPPRESS = 'fwmark $MARK/$MASK lookup main suppress_prefixlength 0'


def test_script_sends_marked_packets_for_known_networks_to_the_main_table_first(conf_ns):
    text = conf_ns['_CONN_RETURN_ROUTES_SCRIPT']
    up = text.split('up)')[1].split('down)')[0]
    down = text.split('down)')[1]
    assert 'ip -4 rule add %s priority $((TABLE - 1))' % SUPPRESS in up
    assert 'ip -4 rule del %s' % SUPPRESS in down
    # the suppress rule must be BEFORE the table-5959 rule (lower priority number) or it never matches
    assert up.index(SUPPRESS) < up.index('lookup $TABLE priority $TABLE')


def test_script_up_and_down_run_the_suppress_rule_once_and_clean_up(conf_ns, tmp_path):
    log = tmp_path / 'ip.log'
    state = {'rules': ''}
    ipbin = tmp_path / 'ipbin'
    ipbin.mkdir()
    # a tiny fake `ip` that keeps a rule list, so "show" reflects "add" and "del"
    (ipbin / 'ip').write_text(
        '#!/bin/sh\nL=%s; R=%s.rules; touch $R\necho "$@" >> $L\n'
        'case "$2" in\n'
        '  rule) case "$3" in\n'
        '    show) cat $R ;;\n'
        '    add) shift 3; echo "$*" | sed "s/ priority [0-9]*//" >> $R ;;\n'
        '    del) shift 3; grep -vxF "$(echo "$*")" $R > $R.n; mv $R.n $R ;;\n'
        '  esac ;;\n'
        'esac\nexit 0\n' % (log, log))
    (ipbin / 'ip').chmod(0o755)
    # iptables says "rule not there" (exit 1): the script's del loops end at once
    for n, code in (('iptables', 1), ('sysctl', 0)):
        (ipbin / n).write_text('#!/bin/sh\nexit %d\n' % code)
        (ipbin / n).chmod(0o755)
    script = tmp_path / 'rr.sh'
    script.write_text(conf_ns['_CONN_RETURN_ROUTES_SCRIPT'].replace(
        'STATE=/run/takwerx-relay-return-routes.ok', 'STATE=%s' % (tmp_path / 'ok')))
    env = {'PATH': '%s:/usr/bin:/bin' % ipbin}
    for _ in range(2):  # twice: idempotent
        assert subprocess.run(['/bin/sh', str(script), 'up'], env=env).returncode == 0
    adds = [l for l in log.read_text().splitlines() if l.startswith('-4 rule add')]
    assert sorted(adds) == [
        '-4 rule add fwmark 0x990000/0xff0000 lookup 5959 priority 5959',
        '-4 rule add fwmark 0x990000/0xff0000 lookup main suppress_prefixlength 0 priority 5958',
    ], 'each rule is added once, the second up adds nothing'
    assert subprocess.run(['/bin/sh', str(script), 'down'], env=env).returncode == 0
    assert (tmp_path / 'ip.log.rules').read_text().strip() == '', 'down removes both rules'


def test_return_routes_live_says_older_when_the_suppress_rule_is_missing(tmp_path):
    state = tmp_path / 'ok'
    state.write_text('ok\n')

    def run(cmd, **kw):
        out = {'rule': 'from all fwmark 0x990000/0xff0000 lookup 5959', 'route': 'default dev wg0'}
        return type('R', (), {'stdout': out['rule' if 'rule' in cmd else 'route'], 'returncode': 0})()

    ns = _ns({'_conn_return_routes_live', '_CONN_RETURN_ROUTES_STATE'},
             subprocess=type('S', (), {'run': staticmethod(run)}),
             _sudo_wrap=lambda c: list(c), _CONN_WG_IF='wg0')
    ns['_CONN_RETURN_ROUTES_STATE'] = str(state)
    ok, why = ns['_conn_return_routes_live']()
    assert ok is False and 'older' in why and 'Go Live' in why


def _refresh(installed, install_ok=True, fresh=True, read_error=False):
    calls = []

    def read(path):
        if read_error:
            raise OSError('denied')
        return installed

    ns = _ns({'_conn_refresh_return_routes', '_CONN_RETURN_ROUTES_PATH', '_CONN_RETURN_ROUTES_SCRIPT'},
             _read_priv=read,
             _conn_install_return_routes=lambda: (calls.append('install') or install_ok),
             _run_priv_chain=lambda cmds, mode='and', **kw: calls.append(cmds[0]),
             _conn_tunnel_fresh=lambda: fresh, _CONN_WG_IF='wg0')
    r = ns['_conn_refresh_return_routes'](lambda m: calls.append('log'))
    return r, calls, ns


def test_refresh_does_nothing_when_the_box_already_has_the_current_script():
    ns = _ns({'_CONN_RETURN_ROUTES_PATH', '_CONN_RETURN_ROUTES_SCRIPT'})
    r, calls, _ = _refresh(ns['_CONN_RETURN_ROUTES_SCRIPT'])
    assert r == (True, '') and calls == []


def test_refresh_replaces_an_old_script_and_restarts_the_tunnel_once():
    r, calls, _ = _refresh('#!/bin/sh\n# the 10.4 script\n')
    assert r == (True, '')
    assert calls == ['install', 'log', ['systemctl', 'restart', 'wg-quick@wg0']]


def test_refresh_reports_a_tunnel_that_does_not_come_back_and_a_script_that_cannot_be_written():
    r, calls, _ = _refresh('old', fresh=False)
    assert r[0] is False and 'did not come back' in r[1]
    r, calls, _ = _refresh('old', install_ok=False)
    assert r[0] is False and calls == ['install'], 'no restart when the new script is not on the box'
    r, calls, _ = _refresh('old', read_error=True)
    assert r[0] is False and calls == []


def test_a_box_that_already_has_return_routes_is_refreshed_not_skipped():
    src = _grab({'_conn_move_box_to_return_routes'})
    assert "return _conn_refresh_return_routes(log_fn)" in src
