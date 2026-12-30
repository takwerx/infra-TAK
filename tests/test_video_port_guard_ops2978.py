"""ops #2978: Docker publishes CloudTAK's video ports past ufw and firewalld, so closing or limiting one on
the Firewall page must also be applied in DOCKER-USER, and a deploy must not open a closed port again."""
import ast
import importlib.util
import ipaddress
import json
import os
import pathlib
import subprocess
import sys
import textwrap
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
APP = (REPO / 'app.py').read_text()
_TREE = ast.parse(APP)

_APP_NAMES = {
    'CLOUDTAK_FW_STREAM', 'CLOUDTAK_FW_WEBRTC', 'CLOUDTAK_FW_WEBRTC_ALT', '_VIDEO_LIMITS_KEY', '_VIDEO_ERROR_KEY',
    '_video_docker_ports', '_video_port_limits', '_video_ports_closed', '_video_guard_call', '_video_port_apply',
    '_video_port_reply', '_video_source_change', '_video_rule_parse', '_video_port_limits_clear',
    '_video_port_lines', 'firewall_open_port_api', 'firewall_close_port_api', 'firewall_restrict_source_api',
    'firewall_delete_rule_api', '_cloudtak_open_stream_ports', '_UFW_STATUS_ROW_RE', '_ufw_ipv4_parity_heal',
}


class Box:
    """A server with a local CloudTAK: the real route functions over an in-memory firewall and broker."""

    def __init__(self, installed=True, target='local', reply=None, rows=(), backend='ufw'):
        self.settings, self.sent, self.allowed = {}, [], []
        self.reply = reply or {'ok': True}
        self.rows = list(rows)
        ns = {
            'os': os, 'ipaddress': ipaddress, 'json': json, 're': __import__('re'),
            'load_settings': lambda: json.loads(json.dumps(self.settings)),
            'save_settings': lambda s: self.settings.update(json.loads(json.dumps(s))),
            '_get_cloudtak_deployment_config': lambda s: {'target_mode': target},
            'detect_modules': lambda: {'cloudtak': {'installed': installed}},
            '_broker_should_route': lambda: True, '_broker_available': lambda: True,
            '_broker_request': self._broker,
            'jsonify': lambda body: body,
            '_fw_clean_comment': lambda c: (True, ''), '_fw_label_set': lambda *a: None,
            '_fw_labels_prune': lambda st: None,
            '_firewall_status_local': lambda: {'supported': True, 'rules_numbered': list(self.rows)},
            '_fw_allow': lambda port, proto, **kw: (self.allowed.append((port, proto)) or True, ''),
            '_fw_remove': lambda port, proto: (True, ''),
            '_fw_backend': lambda: backend, '_sudo_wrap': lambda a: a,
            'subprocess': types.SimpleNamespace(run=lambda *a, **k: None),
            '_cloudtak_webrtc_wanted': lambda s: True, '_cloudtak_webrtc_remote_video': lambda s: False,
            '_cloudtak_webrtc_ice_port': lambda: 8189, 'CLOUDTAK_WEBRTC_ICE_PORT': 8189,
        }
        for node in _TREE.body:
            if isinstance(node, ast.FunctionDef):
                name = node.name
            elif isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                name = node.targets[0].id
            else:
                continue
            if name in _APP_NAMES:
                exec(ast.get_source_segment(APP, node), ns)   # decorators are not included
        self.ns = ns

    def _broker(self, req, timeout=None):
        self.sent.append(json.loads(json.dumps(req)))
        return self.reply

    def post(self, route, **body):
        self.ns['request'] = types.SimpleNamespace(is_json=True, json=body)
        return self.ns[route]()

    def close(self, port=8189, proto='udp'):
        return self.post('firewall_close_port_api', port=port, protocol=proto)

    def open(self, port=8189, proto='udp'):
        return self.post('firewall_open_port_api', port=port, protocol=proto)

    def restrict(self, source, action='allow', port=8189, proto='udp'):
        return self.post('firewall_restrict_source_api', source=source, action=action, port=port, protocol=proto)

    def rules(self):
        return {(r['port'], r['proto']): (r['closed'], r['allow'], r['deny']) for r in self.sent[-1]['rules']}


def test_closing_a_video_port_closes_it_at_docker():
    box = Box()
    reply = box.close()
    assert box.sent and box.sent[-1]['op'] == 'video_port_guard'
    assert box.rules() == {(8189, 'udp'): (True, [], [])}
    assert reply['success'] and 'closed too' in reply['message'] and 'warning' not in reply


def test_a_deploy_does_not_open_a_closed_video_port():
    box = Box()
    box.close(18554, 'tcp')
    box.ns['_cloudtak_open_stream_ports'](lambda m: None)
    assert (18554, 'tcp') not in box.allowed
    assert {(18554, 'udp'), (11935, 'tcp'), (8189, 'udp')} <= set(box.allowed)


def test_the_startup_repair_does_not_open_a_closed_video_port():
    # The Delete button removes one family, so the (v6) row stays and the repair sees a "lost" IPv4 rule.
    box = Box(rows=['[ 1] 8189/udp ALLOW IN Anywhere'])
    box.post('firewall_delete_rule_api', number=1)
    status = ('Status: active\n\n8189/udp (v6)  ALLOW  Anywhere (v6)\n'
              '8189/tcp (v6)  ALLOW  Anywhere (v6)\n')
    added = []

    def run(argv, **kw):
        if argv != ['ufw', 'status']:
            added.append(argv)
        return subprocess.CompletedProcess(argv, 0, status, '')
    box.ns['subprocess'] = types.SimpleNamespace(run=run)
    box.ns['_ufw_ipv4_parity_heal'](lambda m: None)
    assert added == [['ufw', 'allow', '8189/tcp']]


def test_nothing_saved_changes_nothing():
    box = Box()
    box.ns['_cloudtak_open_stream_ports'](lambda m: None)
    assert set(box.allowed) == {(18554, 'tcp'), (18554, 'udp'), (11935, 'tcp'), (18890, 'udp'),
                                (8189, 'tcp'), (8189, 'udp')}
    assert box.sent == [] and box.settings == {}


def test_open_lifts_the_close():
    box = Box()
    box.close()
    reply = box.open()
    assert box.rules() == {}
    assert 'open again' in reply['message']


def test_allowed_addresses_on_a_closed_port():
    box = Box()
    box.close()
    reply = box.restrict('203.0.113.7')
    assert box.rules() == {(8189, 'udp'): (True, ['203.0.113.7/32'], [])}
    assert 'except 203.0.113.7/32' in reply['message']


def test_open_after_an_allowed_address_says_open_again():
    box = Box()
    box.close()
    box.restrict('203.0.113.7')
    reply = box.open()
    assert 'open again' in reply['message'] and 'warning' not in reply


def test_allow_on_an_open_port_says_it_is_still_open():
    reply = Box().restrict('203.0.113.7')
    assert reply['warning'] and 'still open to every address' in reply['message']


def test_deny_then_allow_moves_the_address():
    box = Box()
    box.restrict('198.51.100.9', 'deny')
    assert box.rules() == {(8189, 'udp'): (False, [], ['198.51.100.9/32'])}
    box.restrict('198.51.100.9', 'allow')
    assert box.rules()[(8189, 'udp')] == (False, ['198.51.100.9/32'], [])


def test_firewalld_keeps_the_allow_rule_under_a_deny_rule():
    box = Box(backend='firewalld')
    box.close()
    box.restrict('203.0.113.7')
    reply = box.restrict('203.0.113.7', 'deny')
    assert box.rules() == {(8189, 'udp'): (True, ['203.0.113.7/32'], ['203.0.113.7/32'])}
    assert 'stays refused' in reply['message'] and 'except' not in reply['message']
    assert box.ns['_video_port_lines'](box.settings) == ['8189/udp  closed']
    box.rows = ['[ 1] 8189/udp                   DENY IN     203.0.113.7']
    box.ns['_firewall_status_local'] = lambda: {'supported': True, 'rules_numbered': list(box.rows),
                                                'rules_meta': [{'kind': 'rich', 'value': 'rule'}]}
    reply = box.post('firewall_delete_rule_api', number=1)
    assert box.rules() == {(8189, 'udp'): (True, ['203.0.113.7/32'], [])}
    assert 'except 203.0.113.7/32' in reply['message']


def test_deleting_the_open_rule_closes_the_port():
    box = Box(rows=['[ 1] 22/tcp                     ALLOW IN    Anywhere',
                    '[ 2] 8189/udp                   ALLOW IN    Anywhere'])
    box.post('firewall_delete_rule_api', number=2)
    assert box.rules() == {(8189, 'udp'): (True, [], [])}


def test_deleting_an_allowed_address_rule_removes_it():
    box = Box()
    box.close()
    box.restrict('203.0.113.7')
    box.rows = ['[ 1] 8189/udp                   ALLOW IN    203.0.113.7']
    box.post('firewall_delete_rule_api', number=1)
    assert box.rules() == {(8189, 'udp'): (True, [], [])}


@pytest.mark.parametrize('box,port', [(Box(), 22), (Box(installed=False), 8189), (Box(target='remote'), 8189)])
def test_other_ports_and_servers_without_a_local_cloudtak_are_left_alone(box, port):
    reply = box.close(port, 'udp')
    assert reply['message'] == f'Closed {port}/udp'
    assert box.sent == [] and box.settings == {}


@pytest.mark.parametrize('answer,words', [
    ({'ok': False, 'error': 'the iptables command is missing on this server'}, 'iptables command is missing'),
    ({'ok': False, 'code': 'ERR', 'error': 'unknown op: video_port_guard'}, 'older than this console'),
])
def test_a_guard_that_cannot_be_set_is_said_out_loud(answer, words):
    box = Box(reply=answer)
    reply = box.close()
    assert reply['warning'] and 'STAYS OPEN' in reply['message'] and words in reply['message']
    lines = box.ns['_video_port_lines'](box.settings)
    assert any(line.startswith('WARNING') and words in line for line in lines)


def test_cloudtak_uninstall_forgets_the_choice():
    box = Box()
    box.close()
    box.ns['_video_port_limits_clear'](lambda m: None)
    assert box.sent[-1]['rules'] == [] and box.settings['cloudtak_video_port_limits'] == {}
    assert '_video_port_limits_clear(_log)' in APP.split('def _cloudtak_close_firewall')[1].split('\ndef ')[0]


# ── broker ──

def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops2978', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rule(port=8189, proto='udp', closed=True, allow=(), deny=()):
    return {'port': port, 'proto': proto, 'closed': closed, 'allow': list(allow), 'deny': list(deny)}


def _req(*rules):
    return {'op': 'video_port_guard', 'rules': list(rules)}


def test_broker_ports_are_the_ports_cloudtak_publishes():
    ns = Box().ns
    assert set(_broker().VPG_PORTS) == set(ns['_video_docker_ports']())


@pytest.mark.parametrize('req', [
    {'op': 'video_port_guard'},
    {'op': 'video_port_guard', 'rules': None},
    {'op': 'video_port_guard', 'rules': '8189'},
    {'op': 'video_port_guard', 'rules': [], 'script': 'id'},
    _req(_rule(port=22, proto='tcp')),
    _req(_rule(port='8189')),
    _req(_rule(port=True)),
    _req(_rule(proto='sctp')),
    _req(_rule(closed='yes')),
    _req(_rule(), _rule()),
    _req({'port': 8189, 'proto': 'udp', 'closed': True}),
    _req(_rule(allow=['$(id)'])),
    _req(_rule(deny=[''])),
    _req(_rule(deny=['fe80::1%eth0;id'])),
    _req(_rule(allow=['10.0.0.1'] * 65)),
    _req(dict(_rule(), allow='10.0.0.1')),
])
def test_broker_refuses_anything_else(req):
    b = _broker()
    with pytest.raises(b.Denied):
        b._check_video_port_guard(req)
    assert b._evaluate(req)[0] != 'ALLOW'


def test_broker_allows_the_op():
    b = _broker()
    assert b._evaluate(_req())[0] == 'ALLOW'
    assert b._evaluate(_req(_rule(allow=['203.0.113.0/24', '2001:db8::/32'])))[0] == 'ALLOW'


_FAKE_IPTABLES = '''\
import json, os, sys
state_path = os.environ['FAKE_STATE']
state = json.load(open(state_path)) if os.path.exists(state_path) else {}
args = sys.argv[1:]
tool = os.environ['FAKE_TOOL']
table = 'filter'
args = [a for a in args if a != '-w']
if args[0] == '-t':
    table, args = args[1], args[2:]
op, chain, rule = args[0], args[1], ' '.join(args[2:])
key = f'{tool} {table} {chain}'
builtin = chain in ('PREROUTING', 'INPUT')
rc = 0
if op == '-N':
    rc = 1 if key in state else 0
    state.setdefault(key, [])
elif key not in state and not builtin:
    rc = 1
elif op in ('-A', '-I') and 'tcp-reset' in rule and '-p tcp' not in rule:
    rc = 4                  # the kernel refuses a TCP reset on a rule that does not match TCP
elif op == '-F':
    state[key] = []
elif op == '-X':
    state.pop(key)
elif op == '-A':
    state.setdefault(key, []).append(rule)
elif op == '-I':
    state.setdefault(key, []).insert(0, rule)
elif op == '-C':
    rc = 0 if rule in state.get(key, []) else 1
elif op == '-D':
    state[key].remove(rule)
json.dump(state, open(state_path, 'w'))
sys.exit(rc)
'''


def _run_script(tmp_path, rules):
    b = _broker()
    script, _unit = b._vpg_files(b._vpg_rules(_req(*rules)))
    bindir, netdir = tmp_path / 'bin', tmp_path / 'net'
    bindir.mkdir(exist_ok=True)
    for name in ('br-lan', 'br-0123456789ab', 'br-cloudtak-etl'):
        (netdir / name).mkdir(parents=True, exist_ok=True)
    (tmp_path / 'if_inet6').write_text('')
    (tmp_path / 'fake.py').write_text(_FAKE_IPTABLES)
    for tool in ('iptables', 'ip6tables'):
        wrapper = bindir / tool
        wrapper.write_text(textwrap.dedent(f'''\
            #!{sys.executable} -I
            import os, runpy
            os.environ['FAKE_TOOL'] = {tool!r}
            runpy.run_path({str(tmp_path / "fake.py")!r}, run_name='__main__')
            '''))
        wrapper.chmod(0o755)
    script = script.replace('/sys/class/net/', f'{netdir}/').replace('/proc/net/if_inet6', str(tmp_path / 'if_inet6'))
    path = tmp_path / 'guard.sh'
    path.write_text(script)
    env = {'PATH': f'{bindir}:/usr/bin:/bin', 'FAKE_STATE': str(tmp_path / 'state.json')}
    r = subprocess.run(['sh', str(path)], env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    return json.loads((tmp_path / 'state.json').read_text())


def test_guard_script_closes_then_reopens(tmp_path):
    rules = [_rule(allow=['203.0.113.7', '2001:db8::7']), _rule(11935, 'tcp', False, deny=['198.51.100.9'])]
    _run_script(tmp_path, rules)
    state = _run_script(tmp_path, rules)           # a second run (reboot, Docker restart) adds nothing
    chain = state['iptables filter INFRATAK-V8189U']
    assert chain == ['-s 203.0.113.7/32 -j RETURN', '-i br-lan -j DROP', '-i docker0 -j RETURN',
                     '-i br-+ -j RETURN', '-j DROP']
    assert state['iptables raw INFRATAK-V8189U-RAW'] == chain
    assert state['iptables filter DOCKER-USER'].count(
        '-p udp -m conntrack --ctorigdstport 8189 --ctdir ORIGINAL -j INFRATAK-V8189U') == 1
    assert len(state['iptables filter DOCKER-USER']) == 2 and len(state['iptables raw PREROUTING']) == 2
    assert state['iptables filter INFRATAK-V11935T'] == ['-s 198.51.100.9/32 -j DROP']
    assert state['ip6tables filter INFRATAK-V8189U'][:2] == ['-i lo -j RETURN', '-s 2001:db8::7/128 -j RETURN']
    assert state['ip6tables filter INPUT'] == ['-p udp --dport 8189 -j INFRATAK-V8189U']

    state = _run_script(tmp_path, [])
    assert not [k for k in state if 'INFRATAK' in k]
    assert not [r for rules_ in state.values() for r in rules_ if 'INFRATAK' in r]


def test_guard_script_closes_a_tcp_port_on_both_families(tmp_path):
    state = _run_script(tmp_path, [_rule(8189, 'tcp'), _rule(18890, 'udp')])
    assert state['ip6tables filter INFRATAK-V8189T'][-1] == '-p tcp -j REJECT --reject-with tcp-reset'
    assert state['ip6tables filter INFRATAK-V18890U'][-1] == '-j DROP'   # the ports after a TCP one are set too
    assert state['iptables filter INFRATAK-V8189T'][-1] == '-j DROP'


class _Run:
    returncode, stdout, stderr = 0, '', ''


def _stub_broker(tmp_path, backend='iptables'):
    b = _broker()
    calls = []
    b.VPG_SCRIPT, b.VPG_UNIT = str(tmp_path / 'guard'), str(tmp_path / 'guard.service')
    b._wsrv_atomic_root_file = lambda path, data, mode: pathlib.Path(path).write_text(data)
    b._wazuh_run = lambda argv, timeout=120: (calls.append(argv[1]) or _Run(), '')
    b._wsrv_docker = lambda args, timeout=120: (types.SimpleNamespace(returncode=0, stdout=backend + '\n'), '')
    b.shutil = types.SimpleNamespace(which=lambda *a, **k: '/usr/sbin/iptables')
    return b, calls


def test_broker_leaves_an_unused_server_alone(tmp_path):
    b, calls = _stub_broker(tmp_path)
    assert b._do_video_port_guard(_req()) == {'ok': True, 'active': []}
    assert calls == [] and not os.path.exists(b.VPG_UNIT)


def test_broker_installs_and_removes_the_unit(tmp_path):
    b, calls = _stub_broker(tmp_path)
    assert b._do_video_port_guard(_req(_rule())) == {'ok': True, 'active': ['8189/udp']}
    assert calls == ['daemon-reload', 'enable', 'restart'] and os.path.exists(b.VPG_UNIT)
    calls.clear()
    assert b._do_video_port_guard(_req()) == {'ok': True, 'active': []}
    assert calls == ['daemon-reload', 'restart', 'disable', 'daemon-reload']
    assert not os.path.exists(b.VPG_SCRIPT) and not os.path.exists(b.VPG_UNIT)


def test_broker_says_so_when_docker_uses_nftables(tmp_path):
    b, calls = _stub_broker(tmp_path, backend='nftables')
    result = b._do_video_port_guard(_req(_rule()))
    assert not result['ok'] and 'nftables' in result['error'] and calls == []
