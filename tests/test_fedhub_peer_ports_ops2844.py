# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #2844: Federation Hub ports 9101-9103 must not be open to all addresses before federation is set up.

Base (dev) behaviour: the hub deploy ran `ufw allow 9101/tcp 9102/tcp 9103/tcp` (Anywhere) on both the local
and the remote branch, and start.sh seeded the same three ports as "public by design" on RHEL.
With the fix the console keeps a peer list (`fedhub_peers`), a fresh hub is 'locked' (ports closed until a
peer is listed), and a hub the console already knew stays 'open' until the operator locks it.

The proof tests (test_deploy_*, test_start_sh_*) are red on dev (the loops are in the source) and green with
the fix. The rest run the real helper functions (ast-extracted from app.py) against fakes. What they do NOT
cover: a real ufw/firewalld, a real hub, a real peer (the box test does that).
"""
import ast
import ipaddress
import os
import pathlib
import re
import shlex
import sys
import threading

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / 'tests'))

import app_ns  # noqa: E402
APP_SRC = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP_SRC)


def _node_source(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP_SRC, n)
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return ast.get_source_segment(APP_SRC, n)
    return None


def _ns(names, **extra):
    # app_ns finds every other app.py name a function uses; a stub passed here always wins.
    return app_ns.load(*names, os=os, re=re, ipaddress=ipaddress, shlex=shlex, threading=threading, **extra)


NORM = ('_FEDHUB_FED_PORTS', '_FEDHUB_PEERS_MAX', '_fedhub_normalize_peers')


def _norm(raw):
    return _ns(NORM)['_fedhub_normalize_peers'](raw)


# ---- proof tests: red on dev ------------------------------------------------------------------------------

def _deploy_firewall_step():
    start = APP_SRC.index("plog('━━━ Firewall (UFW) ━━━')")
    end = APP_SRC.index("plog('━━━ Verify ━━━')", start)
    return APP_SRC[start:end]


def test_deploy_firewall_step_has_no_broad_9101_9103_allow():
    step = '\n'.join(ln for ln in _deploy_firewall_step().splitlines() if not ln.lstrip().startswith('#'))
    assert not re.search(r"ufw allow (9101|9102|9103)", step)
    assert not re.search(r"['\"]910[123]/tcp['\"]", step)
    assert step.count('_fedhub_federation_ports_step(') == 2  # remote branch and local branch


def test_start_sh_does_not_seed_fed_hub_ports_as_public():
    sh = (REPO / 'start.sh').read_text(encoding='utf-8')
    for line in sh.splitlines():
        if 'for _p in' in line:
            assert not re.search(r'\b910[123]\b', line), line


def test_fed_ports_are_not_public_by_design_anywhere_in_start_sh():
    sh = (REPO / 'start.sh').read_text(encoding='utf-8')
    code = '\n'.join(ln for ln in sh.splitlines() if not ln.lstrip().startswith('#'))
    assert not re.search(r'--add-port=910[123]/tcp', code)
    assert not re.search(r'\b9101 9102 9103\b', code)


def test_no_other_broad_allow_of_fed_ports_in_app():
    """No bare `ufw allow 9101`-style rule or `_fw_allow(9101..)` call outside the helper that opens 'open' mode."""
    for m in re.finditer(r"(ufw allow\s+910[123]|_fw_allow\(\s*910[123])", APP_SRC):
        line = APP_SRC[:m.start()].count('\n') + 1
        pytest.fail(f'broad allow of a federation port in app.py line {line}')


# ---- (a) peer list input ----------------------------------------------------------------------------------

def test_empty_input_is_an_empty_list():
    assert _norm('') == ([], [])
    assert _norm(None) == ([], [])
    assert _norm([]) == ([], [])


def test_ipv4_ipv6_and_cidr_are_accepted():
    peers, errs = _norm('203.0.113.7, 198.51.100.0/24\n2001:db8::5')
    assert errs == []
    assert peers == ['203.0.113.7', '198.51.100.0/24', '2001:db8::5']


def test_host_prefix_is_dropped_and_host_bits_are_cleared():
    assert _norm(['203.0.113.7/32'])[0] == ['203.0.113.7']
    assert _norm(['198.51.100.9/24'])[0] == ['198.51.100.0/24']


def test_duplicates_are_dropped_and_order_is_kept():
    assert _norm('10.0.0.2 10.0.0.1 10.0.0.2/32')[0] == ['10.0.0.2', '10.0.0.1']


@pytest.mark.parametrize('bad', ['abc', '999.1.1.1', '1.2.3', 'example.com', '1.2.3.4/33'])
def test_invalid_entries_are_reported(bad):
    peers, errs = _norm(bad)
    assert peers == [] and len(errs) == 1


@pytest.mark.parametrize('wide', ['0.0.0.0/0', '::/0', '10.0.0.0/7', '2001::/15'])
def test_networks_wider_than_the_limit_are_refused(wide):
    peers, errs = _norm(wide)
    assert peers == [] and 'Too wide' in errs[0]


def test_limit_networks_are_accepted():
    assert _norm('10.0.0.0/8 2001:db8::/16')[0] == ['10.0.0.0/8', '2001::/16']  # host bits are cleared


@pytest.mark.parametrize('evil', ['1.2.3.4;reboot', '1.2.3.4$(id)', '`id`', "1.2.3.4'", '1.2.3.4&&ls', '1.2.3.4|x'])
def test_shell_metacharacters_never_get_through(evil):
    peers, errs = _norm(evil)
    assert errs  # the API answers 400 for any error, so nothing is applied
    for p in peers:  # and whatever did parse is a plain address
        ipaddress.ip_network(p)
        assert re.fullmatch(r'[0-9a-f.:/]+', p)


def test_more_than_the_maximum_is_an_error():
    many = ' '.join('10.1.%d.%d' % (i // 250, i % 250 + 1) for i in range(65))
    peers, errs = _norm(many)
    assert len(peers) == 65 and any('At most' in e for e in errs)


def test_non_list_input_is_an_error():
    assert _norm(5)[1]


# ---- (b) mode -------------------------------------------------------------------------------------------

def _mode(settings, registered):
    return _ns(('_fedhub_peers_mode',))['_fedhub_peers_mode'](settings, registered)


def test_fresh_hub_is_locked():
    assert _mode({}, False) == 'locked'


def test_hub_known_before_the_change_stays_open_until_locked():
    assert _mode({}, True) == 'open'


def test_stored_mode_wins():
    assert _mode({'fedhub_peers_mode': 'locked'}, True) == 'locked'
    assert _mode({'fedhub_peers_mode': 'open'}, False) == 'open'


def test_garbage_stored_mode_is_ignored():
    assert _mode({'fedhub_peers_mode': 'x'}, True) == 'open'
    assert _mode({'fedhub_peers_mode': 'x'}, False) == 'locked'


# ---- (c) the rule commands ------------------------------------------------------------------------------

class Rec:
    def __init__(self, backend='ufw', ok=True):
        self.cmds, self.local, self.backend, self.ok = [], [], backend, ok

    def run(self, cfg, cmd, timeout=None):
        self.cmds.append(cmd)
        return self.ok, ''

    def allow_from(self, src, port, proto='tcp'):
        self.local.append(('allow', src, port, proto))
        return True, ''

    def remove_from(self, src, port, proto='tcp'):
        self.local.append(('remove', src, port, proto))
        return True, ''


def _fw_from(rec):
    return _ns(('_module_fw_from',), _module_run=rec.run, _fw_allow_from=rec.allow_from,
               _fw_remove_from=rec.remove_from, _REMOTE_SUDO_SH='S=; ',
               _module_fw_ensure_active=lambda cfg, log_fn=None: (True, rec.backend, ''),
               _module_fw_backend=lambda cfg, log_fn=None: rec.backend)['_module_fw_from']


def test_local_target_uses_the_console_shim():
    rec = Rec()
    f = _fw_from(rec)
    assert f({'target_mode': 'local'}, 'allow', '203.0.113.7', 9101)[0]
    assert f({}, 'remove', '198.51.100.0/24', 9102)[0]
    assert rec.local == [('allow', '203.0.113.7', 9101, 'tcp'), ('remove', '198.51.100.0/24', 9102, 'tcp')]
    assert rec.cmds == []


def test_remote_ufw_command_is_source_scoped():
    rec = Rec('ufw')
    f = _fw_from(rec)
    f({'target_mode': 'remote'}, 'allow', '203.0.113.7', 9102)
    f({'target_mode': 'remote'}, 'remove', '203.0.113.7', 9102)
    assert 'ufw allow from 203.0.113.7 to any port 9102 proto tcp' in rec.cmds[0]
    assert 'ufw --force delete allow from 203.0.113.7 to any port 9102 proto tcp' in rec.cmds[1]


def test_remote_firewalld_command_is_a_rich_rule():
    rec = Rec('firewalld')
    f = _fw_from(rec)
    f({'target_mode': 'remote'}, 'allow', '203.0.113.0/24', 9103)
    f({'target_mode': 'remote'}, 'allow', '2001:db8::5', 9103)
    f({'target_mode': 'remote'}, 'remove', '203.0.113.0/24', 9103)
    assert '--add-rich-rule' in rec.cmds[0] and 'source address="203.0.113.0/24"' in rec.cmds[0]
    assert 'family="ipv4"' in rec.cmds[0] and '--reload' in rec.cmds[0]
    assert 'family="ipv6"' in rec.cmds[1]
    assert '--remove-rich-rule' in rec.cmds[2]


def test_remote_with_no_firewall_is_not_an_error():
    rec = Rec(backend=None)
    f = _ns(('_module_fw_from',), _module_run=rec.run, _REMOTE_SUDO_SH='',
            _module_fw_ensure_active=lambda cfg, log_fn=None: (True, None, ''),
            _module_fw_backend=lambda cfg, log_fn=None: None)['_module_fw_from']
    assert f({'target_mode': 'remote'}, 'allow', '203.0.113.7', 9101)[0]
    assert rec.cmds == []


def test_remote_allow_fails_when_the_firewall_cannot_be_turned_on():
    rec = Rec()
    f = _ns(('_module_fw_from',), _module_run=rec.run, _REMOTE_SUDO_SH='',
            _module_fw_ensure_active=lambda cfg, log_fn=None: (False, None, 'no sudo'))['_module_fw_from']
    ok, msg = f({'target_mode': 'remote'}, 'allow', '203.0.113.7', 9101)
    assert not ok and 'no sudo' in msg and rec.cmds == []


@pytest.mark.parametrize('src', ['1.2.3.4;reboot', 'a b', '$(id)', ''])
def test_bad_source_never_reaches_a_command(src):
    rec = Rec()
    ok, _m = _fw_from(rec)({'target_mode': 'remote'}, 'allow', src, 9101)
    assert not ok and rec.cmds == [] and rec.local == []


# ---- (d) apply order --------------------------------------------------------------------------------------

def _apply(fail_from=(), fail_broad=False):
    events = []

    def fw_from(cfg, verb, src, port, proto='tcp', log_fn=None):
        events.append((verb, src, port))
        return (src not in fail_from), ('boom' if src in fail_from else '')

    def fw(cfg, verb, port, proto='tcp', log_fn=None):
        events.append(('broad-' + verb, port))
        return (not fail_broad), ('boom' if fail_broad else '')
    ns = _ns(NORM + ('_fedhub_apply_peer_rules', '_fedhub_open_all_ports'),
             _module_fw_from=fw_from, _module_fw=fw)
    return ns, events


def test_peers_are_allowed_before_the_broad_rule_is_removed():
    ns, ev = _apply()
    ok, problems = ns['_fedhub_apply_peer_rules']({}, ['10.0.0.1', '10.0.0.2'], close_broad=True)
    assert ok and problems == []
    last_peer = max(i for i, e in enumerate(ev) if e[0] == 'allow')
    first_broad = min(i for i, e in enumerate(ev) if e[0] == 'broad-remove')
    assert last_peer < first_broad
    assert [e for e in ev if e[0] == 'broad-remove'] == [('broad-remove', 9101), ('broad-remove', 9102), ('broad-remove', 9103)]


def test_broad_rule_stays_when_a_peer_rule_fails():
    ns, ev = _apply(fail_from=('10.0.0.2',))
    ok, problems = ns['_fedhub_apply_peer_rules']({}, ['10.0.0.1', '10.0.0.2'], close_broad=True)
    assert not ok and len(problems) == 3
    assert not [e for e in ev if e[0].startswith('broad-')]


def test_save_without_lock_never_touches_the_broad_rule():
    ns, ev = _apply()
    ok, _p = ns['_fedhub_apply_peer_rules']({}, ['10.0.0.1'], close_broad=False)
    assert ok and not [e for e in ev if e[0].startswith('broad-')]


def test_removed_peers_are_closed_and_kept_peers_are_not_touched():
    ns, ev = _apply()
    ns['_fedhub_apply_peer_rules']({}, ['10.0.0.2'], old_peers=['10.0.0.1', '10.0.0.2'])
    assert [e for e in ev if e[0] == 'remove'] == [('remove', '10.0.0.1', p) for p in (9101, 9102, 9103)]


def test_empty_peers_with_lock_closes_everything():
    ns, ev = _apply()
    ok, _p = ns['_fedhub_apply_peer_rules']({}, [], close_broad=True)
    assert ok and [e[0] for e in ev] == ['broad-remove'] * 3


def test_a_failed_broad_close_is_reported():
    ns, _ev = _apply(fail_broad=True)
    ok, problems = ns['_fedhub_apply_peer_rules']({}, [], close_broad=True)
    assert not ok and len(problems) == 3


def test_open_all_opens_the_three_ports():
    ns, ev = _apply()
    assert ns['_fedhub_open_all_ports']({})[0]
    assert ev == [('broad-allow', 9101), ('broad-allow', 9102), ('broad-allow', 9103)]


# ---- (e) the deploy step ------------------------------------------------------------------------------

def _step(settings, registered, saved=None):
    ns, ev = _apply()
    logs = []

    def save(s):
        if saved is not None:
            saved.append(dict(s))
    app_ns.load('_fedhub_peers_mode', '_fedhub_federation_ports_step', ns=ns,
                load_settings=lambda: {}, save_settings=save)
    result = ns['_fedhub_federation_ports_step']({}, settings, registered, logs.append)
    return result, ev, logs


def test_fresh_deploy_with_no_peers_opens_nothing():
    mode, ev, logs = _step({}, False)
    assert mode == 'locked'
    assert not [e for e in ev if e[0] in ('allow', 'broad-allow')]
    assert [e for e in ev if e[0] == 'broad-remove']
    assert any('closed' in l for l in logs)


def test_fresh_deploy_with_peers_opens_only_the_peers():
    mode, ev, _l = _step({'fedhub_peers': ['10.0.0.1']}, False)
    assert mode == 'locked'
    assert [e for e in ev if e[0] == 'allow'] == [('allow', '10.0.0.1', p) for p in (9101, 9102, 9103)]
    assert not [e for e in ev if e[0] == 'broad-allow']


def test_fresh_deploy_stores_the_locked_mode():
    saved = []
    _step({}, False, saved)
    assert saved and saved[-1].get('fedhub_peers_mode') == 'locked'


def test_update_of_a_known_hub_keeps_the_broad_rule_and_says_so():
    mode, ev, logs = _step({}, True)
    assert mode == 'open'
    assert [e for e in ev if e[0] == 'broad-allow'] == [('broad-allow', p) for p in (9101, 9102, 9103)]
    assert not [e for e in ev if e[0] == 'broad-remove']
    assert any('ALL addresses' in l for l in logs)


def test_locked_known_hub_stays_locked_on_update():
    mode, ev, _l = _step({'fedhub_peers_mode': 'locked', 'fedhub_peers': ['10.0.0.1']}, True)
    assert mode == 'locked'
    assert not [e for e in ev if e[0] == 'broad-allow']


# ---- (f) probe parser ------------------------------------------------------------------------------------

def _parse(text):
    return _ns(('_FEDHUB_FED_PORTS', '_fedhub_parse_federation_probe'))['_fedhub_parse_federation_probe'](text)


UFW_BROAD = """##UFW
Status: active

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
9101/tcp                   ALLOW       Anywhere
9102/tcp                   ALLOW       Anywhere
9103/tcp                   ALLOW       Anywhere
9101/tcp (v6)              ALLOW       Anywhere (v6)
##FWDSTATE
##FWDPORTS
##FWDRICH
##EST
##END
"""

UFW_SCOPED = """##UFW
Status: active

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
9101/tcp                   ALLOW       203.0.113.7
9102/tcp                   ALLOW       203.0.113.7
9103/tcp                   ALLOW       203.0.113.7
9102/tcp                   ALLOW       198.51.100.0/24
##FWDSTATE
##FWDPORTS
##FWDRICH
##EST
ESTAB 0 0 10.0.0.5:9102 203.0.113.7:51234
ESTAB 0 0 [::ffff:10.0.0.5]:9102 [::ffff:198.51.100.4]:40000
ESTAB 0 0 127.0.0.1:9101 127.0.0.1:55555
##END
"""


def test_parse_ufw_all_addresses():
    p = _parse(UFW_BROAD)
    assert p['filtering'] and p['backend'] == 'ufw'
    assert p['broad'] == [9101, 9102, 9103] and p['scoped'] == {}


def test_parse_ufw_scoped_and_connected():
    p = _parse(UFW_SCOPED)
    assert p['broad'] == []
    assert p['scoped']['9101'] == ['203.0.113.7']
    assert p['scoped']['9102'] == ['203.0.113.7', '198.51.100.0/24']
    assert p['connected'] == ['203.0.113.7', '198.51.100.4']


def test_parse_ufw_port_range():
    p = _parse('##UFW\nStatus: active\n9100:9103/tcp ALLOW Anywhere\n##END\n')
    assert p['broad'] == [9101, 9102, 9103]


def test_parse_ufw_off_means_not_filtering():
    p = _parse('##UFW\nStatus: inactive\n##END\n')
    assert not p['filtering'] and p['backend'] is None and p['broad'] == []


def test_parse_firewalld_ports_and_rich_rules():
    p = _parse('##UFW\n##FWDSTATE\nrunning\n##FWDPORTS\n22/tcp 9101-9103/tcp\n##FWDRICH\n##END\n')
    assert p['backend'] == 'firewalld' and p['broad'] == [9101, 9102, 9103]
    rich = ('##FWDSTATE\nrunning\n##FWDPORTS\n22/tcp\n##FWDRICH\n'
            'rule family="ipv4" source address="203.0.113.7" port port="9101" protocol="tcp" accept\n##END\n')
    p = _parse(rich)
    assert p['broad'] == [] and p['scoped'] == {'9101': ['203.0.113.7']}


def test_parse_empty_output():
    p = _parse('')
    assert not p['filtering'] and p['broad'] == [] and p['connected'] == []


# ---- (g) wiring ---------------------------------------------------------------------------------------------

def test_the_api_routes_and_startup_thread_exist():
    assert "@app.route('/api/fedhub/peers', methods=['GET'])" in APP_SRC
    assert "@app.route('/api/fedhub/peers', methods=['POST'])" in APP_SRC
    assert 'threading.Thread(target=_startup_converge_fedhub_peer_rules, daemon=True).start()' in APP_SRC


def test_both_peers_routes_need_login():
    for name in ('fedhub_peers_get_api', 'fedhub_peers_set_api'):
        i = APP_SRC.index('def %s(' % name)
        assert '@login_required' in APP_SRC[max(0, i - 120):i]


def test_open_all_keeps_the_saved_peer_list():
    # box test: an emptied text box + "Open to all" cleared the list but left the per-peer rules in the
    # firewall; a later Lock then never removed them
    i = APP_SRC.index('def fedhub_peers_set_api(')
    body = APP_SRC[i:APP_SRC.index("@app.route('/api/fedhub/control'", i)]
    j = body.index("if action == 'open_all':")
    assert 'peers = old_peers' in body[j:j + 400]
    assert j < body.index("if action == 'lock' and not peers")


def test_startup_thread_only_acts_on_a_locked_hub():
    body = _node_source('_startup_converge_fedhub_peer_rules')
    assert "fedhub_peers_mode') != 'locked'" in body


def test_template_has_the_peers_card():
    t = (REPO / 'templates' / 'fedhub.html').read_text(encoding='utf-8')
    for needle in ('fedhub-peers-card', "fedhubPeersSend('lock')", "fedhubPeersSend('open_all')", '/api/fedhub/peers'):
        assert needle in t
