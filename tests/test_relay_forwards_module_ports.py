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
"""Every public port a module opens reaches relays and the docs (v10.2.9, GH #92).

GH #62 (8448, EUD Remote Assist) and GH #92 (8449, ATLAS MDM) were the same bug: a
module opened a device port in the box firewall and wrote it into an enrolment QR, and
the relay bootstrap forwarded everything except that port. The tablet timed out while
the admin side on 443 looked healthy. Same reporter both times. Writing the general
check below found the same gap for TAK Video Restreamer's and CloudTAK's video ports.

The rule these tests enforce is docs/MODULE-DEVELOPMENT.md section 9.3: a public port
is in the module's `ports`, the relay's forward lists, RELAY-SETUP.md (table and the
paste-in rule JSON), the Tier 1 table in docs/PORTS.md and DDNS-SETUP.md's router table.

ops #2296 adds the rest of the firewall story: the paste MERGES (adds only the missing
rules, keeps every other rule, is safe to run twice), the paste, the step 3 table and the
relay table in docs/PORTS.md list the same ports, and the per-setup tables in PORTS.md agree.
"""

import ast
import hashlib
import json
import os
import pathlib
import re
import subprocess
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
ATLAS = (REPO / 'modules' / 'atlas.py').read_text(encoding='utf-8')
BOOTSTRAP_PATH = 'scripts/connectivity-anchor-bootstrap.sh'
BOOTSTRAP = (REPO / BOOTSTRAP_PATH).read_text(encoding='utf-8')
RELAY_DOC = (REPO / 'docs' / 'RELAY-SETUP.md').read_text(encoding='utf-8')
DDNS_DOC = (REPO / 'docs' / 'DDNS-SETUP.md').read_text(encoding='utf-8')
PORTS_DOC = (REPO / 'docs' / 'PORTS.md').read_text(encoding='utf-8')

# Public ports a relay deliberately does not carry. Each one needs its reason.
NOT_RELAYED = {
    8000: "MediaMTX RTP over UDP: our MediaMTX ships rtspTransports [tcp], so no client negotiates it",
    8001: "MediaMTX RTCP over UDP: same as 8000",
}


def _app_const(name):
    for n in ast.parse(APP).body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets):
            return ast.literal_eval(n.value)
    raise AssertionError('%s not found in app.py' % name)


def _bootstrap_defaults():
    """VAR -> default for every `VAR="${VAR:-default}"` line in the bootstrap."""
    return dict(re.findall(r'^(\w+)="\$\{\w+:-([^}]*)\}"', BOOTSTRAP, re.M))


def _relay_tcp_forwards():
    """FWD_PORTS as the bootstrap expands it with no overrides in the environment."""
    defaults = _bootstrap_defaults()
    fwd = re.search(r'^FWD_PORTS="([^"]+)"', BOOTSTRAP, re.M).group(1)
    ports = set()
    for var in re.findall(r'\$(\w+)', fwd):
        ports.update(int(p) for p in defaults[var].split())
    return ports


def _relay_udp_forwards():
    """UDP_FWD_PORTS plus the CoTURN media range, as the bootstrap expands them."""
    defaults = _bootstrap_defaults()
    ports = {int(p) for p in defaults['UDP_FWD_PORTS'].split()}
    for r in defaults['RA_UDP_RANGE'].split():
        lo, hi = (int(x) for x in r.split(':'))
        ports.update(range(lo, hi + 1))
    return ports


def _ingress_rules():
    block = re.search(r"cat > wanted\.json <<'EOF'\n(.*?)\nEOF", RELAY_DOC, re.S).group(1)
    return json.loads(block)


def _ingress_ports(proto):
    key, number = ('tcpOptions', '6') if proto == 'tcp' else ('udpOptions', '17')
    ports = set()
    for r in _ingress_rules():
        if r['protocol'] == number:
            rng = r[key]['destinationPortRange']
            ports.update(range(rng['min'], rng['max'] + 1))
    return ports


def _table_ports(markdown):
    """Ports named in the Port column (the second) of every markdown table row.

    `8000/8001` reads as both ports, and `3479 / 50000–50050` as 3479 plus the range."""
    ports = set()
    for line in markdown.splitlines():
        if not line.startswith('|'):
            continue
        cells = [c.strip() for c in line.strip().strip('|').split('|')]
        if len(cells) < 2:
            continue
        cell = cells[1].replace('*', '')
        for lo, hi in re.findall(r'(\d+)\s*[–-]\s*(\d+)', cell):
            ports.update(range(int(lo), int(hi) + 1))
        cell = re.sub(r'(\d+)\s*[–-]\s*(\d+)', ' ', cell)
        ports.update(int(p) for p in re.findall(r'\d+', cell))
    return ports


def _readme_tier1():
    return PORTS_DOC.split('## Tier 1', 1)[1].split('\n## ', 1)[0]


def _declared_module_ports():
    """(module, port, proto) for every port in a Marketplace module manifest's `ports`.

    Read with ast rather than imported, since modules expect the console's ctx. A
    manifest is a dict with both `ports` and `deploy`. Module-level constants are
    resolved, so `f'{DEVICE_PORT}/tcp'` reads as '8449/tcp'."""
    found = []
    for path in sorted((REPO / 'modules').glob('*.py')):
        tree = ast.parse(path.read_text(encoding='utf-8'))
        consts = {}
        for n in tree.body:
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        consts[t.id] = n.value.value
        for node in ast.walk(tree):
            if not isinstance(node, ast.Dict):
                continue
            keys = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
            if 'ports' not in keys or 'deploy' not in keys or not isinstance(keys['ports'], ast.List):
                continue
            for elt in keys['ports'].elts:
                spec = eval(compile(ast.Expression(elt), str(path), 'eval'), {}, dict(consts))
                port, proto = spec.split('/')
                found.append((path.stem, int(port), proto))
    return found


DECLARED = _declared_module_ports()


def test_atlas_port_in_app_matches_the_module():
    module_port = int(re.search(r'^DEVICE_PORT = (\d+)$', ATLAS, re.M).group(1))
    assert _app_const('ATLAS_DEVICE_PORT') == module_port == 8449


def test_relay_forwards_every_module_device_port():
    fwd = _relay_tcp_forwards()
    assert {80, 443, 8089, 8443, 8446, 5001} <= fwd
    assert _app_const('REMOTE_ASSIST_DEVICE_PORT') in fwd     # GH #62
    assert _app_const('ATLAS_DEVICE_PORT') in fwd             # GH #92


def test_the_manifest_scan_finds_the_modules_that_open_ports():
    """Guards the scan itself: if it ever finds nothing, the per-port test below passes
    vacuously."""
    got = set(DECLARED)
    assert ('atlas', 8449, 'tcp') in got
    assert {('tvr', 8555, 'tcp'), ('tvr', 1935, 'tcp'), ('tvr', 8890, 'udp')} <= got


@pytest.mark.parametrize('module,port,proto', DECLARED)
def test_every_declared_module_port_reaches_relays_and_the_docs(module, port, proto):
    relayed = _relay_tcp_forwards() if proto == 'tcp' else _relay_udp_forwards()
    assert port in relayed, '%s: %d/%s is in no relay forward list (%s)' % (module, port, proto, BOOTSTRAP_PATH)
    assert port in _table_ports(RELAY_DOC), '%s: %d missing from the port table in docs/RELAY-SETUP.md' % (module, port)
    assert port in _ingress_ports(proto), '%s: %d/%s missing from the wanted.json block in docs/RELAY-SETUP.md' % (module, port, proto)
    assert port in _table_ports(_readme_tier1()), '%s: %d missing from the docs/PORTS.md Tier 1 ports table' % (module, port)
    assert port in _table_ports(DDNS_DOC), '%s: %d missing from the router table in docs/DDNS-SETUP.md' % (module, port)


def test_every_readme_public_port_is_relayed():
    """Built-in services (TAK Server, MediaMTX, CloudTAK, Remote Assist) have no manifest,
    so the Tier 1 table in docs/PORTS.md is their list. CloudTAK's video ports were public there
    and forwarded by no relay until v10.2.9."""
    relayed = _relay_tcp_forwards() | _relay_udp_forwards()
    missing = sorted(_table_ports(_readme_tier1()) - relayed - set(NOT_RELAYED))
    assert not missing, 'docs/PORTS.md Tier 1 ports no relay forwards: %s' % missing


def test_relay_guide_opens_every_forwarded_port_in_the_cloud_firewall():
    assert '| TCP | 8449 |' in RELAY_DOC
    assert _relay_tcp_forwards() <= _ingress_ports('tcp')
    assert _relay_udp_forwards() <= _ingress_ports('udp')
    # The paste merges, so the guide no longer states a fixed rule count (a list holds the
    # operator's own rules too). The paste itself prints what it added.
    assert 'you should see' not in RELAY_DOC


def _fake_os(existing=()):
    """Just enough of `os` for _conn_verify_ports: only the paths in `existing` exist."""
    path = types.SimpleNamespace(
        join=os.path.join,
        isdir=lambda p: False,
        expanduser=lambda p: p.replace('~', '/home/takwerx', 1),
        exists=lambda p: p in existing,
    )
    return types.SimpleNamespace(path=path)


def _verify_ports(settings, **overrides):
    parts = []
    for n in ast.parse(APP).body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) in (
                '_CONN_VERIFY_PORTS', 'ATLAS_DEVICE_PORT', 'REMOTE_ASSIST_DEVICE_PORT',
                'CLOUDTAK_VIDEO_CONTROL_PORT')
                for t in n.targets):
            parts.append(ast.get_source_segment(APP, n))
        if isinstance(n, ast.FunctionDef) and n.name == '_conn_verify_ports':
            parts.append(ast.get_source_segment(APP, n))
    ns = {
        'os': _fake_os(),
        'REMOTE_ASSIST_INSTALL_DIR': '/nonexistent/eud-remote-assist',
        '_get_module_deployment_config': lambda s, k: s.get(k),
        '_get_cloudtak_deployment_config': lambda s: s.get('cloudtak_deployment') or {},
        '_caddy_https_port': lambda s=None: (s or {}).get('caddy_https_port') or 443,
        '_caddy_http_port': lambda s=None: (s or {}).get('caddy_http_port') or 80,
    }
    ns.update(overrides)
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    return {p: (label, req) for p, label, req in ns['_conn_verify_ports'](settings)}


def test_verify_probes_8449_only_when_atlas_is_installed():
    assert 8449 not in _verify_ports({})
    label, required = _verify_ports({'atlas_enabled': True})[8449]
    assert required and 'ATLAS' in label


def test_verify_probes_tvr_streaming_ports_only_when_tvr_is_installed():
    assert not {8554, 8555, 1935} & set(_verify_ports({}))
    assert {8554, 8555, 1935} <= set(_verify_ports({'tak_video_restreamer_enabled': True}))


def test_verify_probes_cloudtak_video_only_for_a_local_cloudtak():
    local = _fake_os(existing={'/home/takwerx/CloudTAK/docker-compose.yml'})
    assert not {18554, 11935} & set(_verify_ports({}))
    assert {18554, 11935} <= set(_verify_ports({}, os=local))
    remote = {'cloudtak_deployment': {'target_mode': 'remote'}}
    assert not {18554, 11935} & set(_verify_ports(remote, os=local))


def test_verify_probes_cloudtak_video_control_port_9997_for_a_local_cloudtak():
    """ops #473: CloudTAK forces :9997 onto every media URL, so opening a video from a CoT
    marker calls https://<video name>:9997. Nothing probed it, and the relay did not carry
    it, so nuc said "Failed to generate proxy stream" with the stream itself healthy."""
    local = _fake_os(existing={'/home/takwerx/CloudTAK/docker-compose.yml'})
    assert 9997 not in _verify_ports({})
    label, required = _verify_ports({}, os=local)[9997]
    assert required and 'video control' in label
    remote = {'cloudtak_deployment': {'target_mode': 'remote'}}
    assert 9997 not in _verify_ports(remote, os=local)


def test_verify_probes_the_go_live_media_port_for_a_local_cloudtak_with_go_live():
    """ops #2242: Go Live behind a relay needs tcp 8189 (8190 when the stand-alone MediaMTX holds
    8189) through the relay. The Connectivity check never probed it, so it stayed green while Go
    Live showed no video. Probed only when this box's CloudTAK has Go Live (14.6.0 and newer),
    is local, and has a video name (_cloudtak_webrtc_wanted); never for older CloudTAK."""
    local = _fake_os(existing={'/home/takwerx/CloudTAK/docker-compose.yml'})
    go_live = dict(os=local, _cloudtak_webrtc_wanted=lambda s: True,
                   _cloudtak_webrtc_ice_port=lambda: 8189)
    label, required = _verify_ports({}, **go_live)[8189]
    assert required and 'Go Live' in label
    # CloudTAK older than 14.6.0, or no video name: nothing to probe.
    older = dict(os=local, _cloudtak_webrtc_wanted=lambda s: False,
                 _cloudtak_webrtc_ice_port=lambda: 8189)
    assert 8189 not in _verify_ports({}, **older) and 8190 not in _verify_ports({}, **older)
    # No CloudTAK on this box at all.
    assert 8189 not in _verify_ports({}, **{k: v for k, v in go_live.items() if k != 'os'})
    # Stand-alone MediaMTX holds 8189: the media container carries Go Live on 8190, so probe that.
    alt = dict(go_live, _cloudtak_webrtc_ice_port=lambda: 8190)
    ports = _verify_ports({}, **alt)
    assert 8190 in ports and 8189 not in ports
    # CloudTAK on a second server: the relay forwards to this box, not to that host.
    remote = {'cloudtak_deployment': {'target_mode': 'remote'}}
    assert 8189 not in _verify_ports(remote, **go_live)


def test_blocked_go_live_port_names_update_relay_and_the_cloud_firewall_ports():
    """ops #2242: the red line for 8189/8190 tells the operator the two steps: Update Relay, and
    tcp and udp 8189 and 8190 in the relay's cloud firewall."""
    hints = _app_const('_CONN_BLOCKED_HINTS')
    for port in (8189, 8190):
        hint = hints[port]
        assert 'Go Live' in hint
        assert 'Update Relay' in hint
        assert 'TCP and UDP' in hint and '8189' in hint and '8190' in hint
        assert 'cloud firewall' in hint


def _run_verify(settings, blocked=(), **overrides):
    """Run the real _run_connectivity_verify with a relay and a fake TCP probe.

    `blocked` ports answer red from the relay's public address (the cloud firewall drops them)
    and green on 127.0.0.1 (the service listens on the box). Returns the stored result."""
    names = ('_CONN_VERIFY_PORTS', 'ATLAS_DEVICE_PORT', 'REMOTE_ASSIST_DEVICE_PORT',
             'CLOUDTAK_VIDEO_CONTROL_PORT', '_CONN_BLOCKED_HINTS', '_connectivity_verify_status')
    funcs = ('_conn_verify_ports', '_run_connectivity_verify')
    parts = []
    for n in ast.parse(APP).body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) in names for t in n.targets):
            parts.append(ast.get_source_segment(APP, n))
        if isinstance(n, ast.FunctionDef) and n.name in funcs:
            parts.append(ast.get_source_segment(APP, n))

    def fake_tcp(host, port, timeout=5):
        if host != '127.0.0.1' and port in blocked:
            return {'state': 'red', 'ms': timeout * 1000, 'detail': 'timed out'}
        return {'state': 'green', 'ms': 1, 'detail': ''}

    local = _fake_os(existing={'/home/takwerx/CloudTAK/docker-compose.yml'})
    ns = {
        'os': local, 'time': __import__('time'),
        'REMOTE_ASSIST_INSTALL_DIR': '/nonexistent/eud-remote-assist',
        '_get_module_deployment_config': lambda s, k: s.get(k),
        '_get_cloudtak_deployment_config': lambda s: s.get('cloudtak_deployment') or {},
        '_caddy_https_port': lambda s=None: 443,
        '_caddy_http_port': lambda s=None: 80,
        '_cloudtak_webrtc_wanted': lambda s: True,
        '_cloudtak_webrtc_ice_port': lambda: 8189,
        '_conn_verify_tcp': fake_tcp,
    }
    ns.update(overrides)
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    settings = dict(settings, connectivity_anchor={'anchor_ip': '10.8.0.1', 'public_ip': '203.0.113.9'})
    ns['_run_connectivity_verify'](settings)
    st = ns['_connectivity_verify_status']
    assert st['complete'] and not st['error'], st
    return st['result']


@pytest.mark.parametrize('port', [8189, 8190])
def test_connectivity_check_goes_red_when_go_live_media_port_is_blocked_at_the_relay(port):
    """ops #2242 (lead, Thu Dec 17, 2026): behind a relay, a blocked 8189 (8190 with a stand-alone
    MediaMTX) must turn the Connectivity check red with the Update Relay and cloud firewall hint,
    and green when the port is open. Before ops #2242 the port was not probed, so it stayed green."""
    ice = dict(_cloudtak_webrtc_ice_port=lambda: port)
    blocked = _run_verify({}, blocked={port}, **ice)
    probe = blocked['ports'][str(port)]
    assert probe['state'] == 'red' and probe['required']
    assert probe['local_listener'] is True
    assert 'Update Relay' in probe['hint'] and 'cloud firewall' in probe['hint']
    assert blocked['all_green'] is False and blocked['required_red'] == 1
    other = 8190 if port == 8189 else 8189
    assert str(other) not in blocked['ports'], 'only the port Go Live really uses is probed'
    opened = _run_verify({}, blocked=set(), **ice)
    assert opened['ports'][str(port)]['state'] == 'green'
    assert opened['all_green'] is True and opened['required_red'] == 0


def test_connectivity_check_says_deploy_first_when_nothing_listens_on_the_go_live_port():
    """A red 8189 with nothing listening on the box is a module problem, not a relay one: the
    hint must not send the operator to the cloud firewall."""
    def no_listener(host, port, timeout=5):
        return {'state': 'red', 'ms': 1, 'detail': 'refused'} if port == 8189 else \
            {'state': 'green', 'ms': 1, 'detail': ''}
    res = _run_verify({}, _conn_verify_tcp=no_listener)
    probe = res['ports']['8189']
    assert probe['state'] == 'red' and probe['local_listener'] is False
    assert 'deploy the module' in probe['hint'] and 'cloud firewall' not in probe['hint']


def test_relay_forwards_and_documents_cloudtak_video_control_port():
    assert _app_const('CLOUDTAK_VIDEO_CONTROL_PORT') == 9997
    assert 9997 in _relay_tcp_forwards()
    assert 9997 in _table_ports(RELAY_DOC) and 9997 in _ingress_ports('tcp')
    assert 9997 in _table_ports(_readme_tier1()) and 9997 in _table_ports(DDNS_DOC)


def test_blocked_9997_says_what_breaks_in_plain_words():
    hints = _app_const('_CONN_BLOCKED_HINTS')
    assert 'Failed to generate proxy stream' in hints[9997]
    assert 'Update Relay' in hints[9997] and '9997' in hints[9997]
    assert 'probe[\'hint\'] = _CONN_BLOCKED_HINTS.get(port)' in APP


def _bind_addrs(settings, lan_ip):
    src = ''
    for n in ast.parse(APP).body:
        # ops #1495: the box's own tunnel address comes from _conn_box_wg_ip (box 1 still .2).
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) in ('_CONN_BOX_WG_IP', '_CONN_TUNNEL_IP_RE')
                                             for t in n.targets):
            src += ast.get_source_segment(APP, n) + '\n'
        if isinstance(n, ast.FunctionDef) and n.name in ('_ct_video_bind_addrs', '_conn_box_wg_ip'):
            src += ast.get_source_segment(APP, n) + '\n'
    ns = {'re': re}
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns['_ct_video_bind_addrs'](settings, lan_ip)


def test_caddy_video_listener_also_binds_the_tunnel_address_when_a_relay_is_set():
    """The relay DNATs :9997 to the box's tunnel address; a listener bound to the LAN
    address alone never sees it."""
    assert _bind_addrs({}, '10.10.10.51') == '10.10.10.51'
    assert _bind_addrs({'connectivity_anchor': {}}, '10.10.10.51') == '10.10.10.51'
    relayed = {'connectivity_anchor': {'anchor_ip': '203.0.113.9'}}
    assert _bind_addrs(relayed, '10.10.10.51') == '10.10.10.51 172.31.99.2'
    assert _bind_addrs(relayed, '172.31.99.2') == '172.31.99.2'
    assert "bind {_ct_video_bind_addrs(settings, ct_bind_ip)}" in APP
    assert '0.0.0.0' not in _bind_addrs(relayed, '10.10.10.51')


def test_pinned_bootstrap_is_the_one_in_this_tree():
    """app.py fetches the bootstrap from a pinned commit and checks its SHA-256. Editing
    the script without bumping both means relays never get the edit (the 8448 fix needed
    a follow-up commit for exactly this)."""
    commit = _app_const('_CONN_ANCHOR_BOOTSTRAP_COMMIT')
    digest = _app_const('_CONN_ANCHOR_BOOTSTRAP_SHA256')
    assert hashlib.sha256((REPO / BOOTSTRAP_PATH).read_bytes()).hexdigest() == digest
    state = _pin_state(REPO, commit)
    if state in ('no-git', 'shallow'):
        pytest.skip('cannot check the pin here (%s)' % state)
    assert state == 'ok', (
        'the pinned bootstrap commit %s is %s. "Update Relay" fetches raw.githubusercontent.com at this '
        'commit, so the relay gets a 404 once the commit is gone (a squash merge orphans a branch commit). '
        'Re-pin to a commit that is on dev or next; the script hash does not change.' % (commit[:7], state))
    pinned = subprocess.run(['git', '-C', str(REPO), 'show', '%s:%s' % (commit, BOOTSTRAP_PATH)],
                            capture_output=True, timeout=30)
    assert pinned.returncode == 0
    assert hashlib.sha256(pinned.stdout).hexdigest() == digest


def _pin_state(repo, commit, head='HEAD'):
    """ops #2242: 'ok' | 'missing' (commit not in the repo) | 'not-ancestor' (in the repo but not on
    this branch's history) | 'shallow' | 'no-git'. No network."""
    def git(*a):
        return subprocess.run(['git', '-C', str(repo)] + list(a), capture_output=True, text=True, timeout=30)
    try:
        shallow = git('rev-parse', '--is-shallow-repository')
        if shallow.returncode != 0:
            return 'no-git'
        if shallow.stdout.strip() == 'true':
            return 'shallow'
        if git('cat-file', '-e', commit + '^{commit}').returncode != 0:
            return 'missing'
        return 'ok' if git('merge-base', '--is-ancestor', commit, head).returncode == 0 else 'not-ancestor'
    except (OSError, subprocess.TimeoutExpired):
        return 'no-git'


def test_a_pin_that_is_not_on_the_branch_is_caught(tmp_path):
    """ops #2242: the pin pointed at a branch commit that the squash merge orphaned. The pin test skipped
    ('not in this clone') and stayed green. Prove the check now fails for that shape of pin."""
    def git(*a):
        subprocess.run(['git', '-C', str(tmp_path)] + list(a), check=True, capture_output=True, timeout=30)
    try:
        git('init', '-q', '-b', 'dev')
    except (OSError, subprocess.CalledProcessError):
        pytest.skip('git is not available')
    git('config', 'user.email', 'ci@example.invalid')
    git('config', 'user.name', 'ci')
    (tmp_path / 'f').write_text('1')
    git('add', 'f')
    git('commit', '-q', '-m', 'base')
    git('checkout', '-q', '-b', 'feature')
    (tmp_path / 'f').write_text('2')
    git('commit', '-q', '-am', 'on the feature branch only')
    orphan = subprocess.run(['git', '-C', str(tmp_path), 'rev-parse', 'HEAD'], capture_output=True,
                            text=True, check=True).stdout.strip()
    git('checkout', '-q', 'dev')
    (tmp_path / 'f').write_text('2')
    git('commit', '-q', '-am', 'squash of the feature branch')   # same bytes, other commit
    on_branch = subprocess.run(['git', '-C', str(tmp_path), 'rev-parse', 'HEAD'], capture_output=True,
                               text=True, check=True).stdout.strip()
    assert _pin_state(tmp_path, on_branch) == 'ok'
    assert _pin_state(tmp_path, orphan) == 'not-ancestor'
    assert _pin_state(tmp_path, 'b509d8f75b032bec948ee8de47e97b409041c7dd') == 'missing'


def _extra_port_section():
    return RELAY_DOC.split('### Opening one more port', 1)[1].split('\n### ', 1)[0]


def test_relay_doc_explains_opening_one_more_port():
    """GH #389: a user following the Oracle guide could not tell how to open one more port.
    The section has to give the dialog steps, warn about the Source/Destination trap, and
    say that the relay only carries the listed ports (opening Oracle's end is not enough)."""
    assert '### Opening one more port' in RELAY_DOC
    sec = _extra_port_section()
    assert 'Add Ingress Rules' in sec
    assert '**Destination** Port Range' in sec
    assert 'only the ports in that table' in sec


def test_relay_doc_extra_port_section_leaves_the_parsed_blocks_alone():
    """The port table and the wanted.json block are what the tests above read. The new
    section must not add a table row or a second rules block that would change them."""
    sec = _extra_port_section()
    assert not any(line.startswith('|') for line in sec.splitlines())
    assert 'cat > wanted.json' not in sec


def _paste_section():
    return RELAY_DOC.split('### The fast way', 1)[1].split('\n### ', 1)[0]


ONE_LINE = 'After every infra-TAK update, run the paste again, then press Update Relay.'


def test_relay_doc_has_one_line_for_existing_relays_not_dated_notes():
    """ops #442 and ops #2242 each added a "Set your relay up before <month>" note under the
    paste, and every new port would add another. ops #2296: one line replaces them. The paste
    merges, so running it again is safe and adds whatever the update needs."""
    sec = _paste_section()
    assert ONE_LINE in sec
    assert 'Set your relay up before' not in RELAY_DOC
    assert 'REPLACES the ingress list' not in RELAY_DOC
    assert sec.index(ONE_LINE) > sec.index('**Paste 2')
    assert RELAY_DOC.index(ONE_LINE) < RELAY_DOC.index('### The manual way')


def test_ports_doc_and_release_rule_carry_the_same_line():
    assert ONE_LINE in PORTS_DOC
    dev = (REPO / 'docs' / 'MODULE-DEVELOPMENT.md').read_text(encoding='utf-8')
    assert '`Firewall:` line' in dev and 'docs/PORTS.md' in dev


def test_9997_is_on_every_port_list_the_note_points_at():
    """The note says Paste 2 adds 9997 and the rest of the docs agree: the guide's table, the
    paste-in rules, the Tier 1 table in docs/PORTS.md and the router guide all carry TCP 9997."""
    assert 9997 in _table_ports(RELAY_DOC)
    assert 9997 in _ingress_ports('tcp')
    assert 9997 in _table_ports(PORTS_DOC)
    assert 9997 in _table_ports(DDNS_DOC)
    assert 'Opening one more port' in RELAY_DOC


WEBRTC_ICE_PORTS = (8189, 8190)


@pytest.mark.parametrize('port', WEBRTC_ICE_PORTS)
def test_relay_forwards_and_documents_webrtc_ice_ports(port):
    """ops #2242: MediaMTX "WebRTC over TCP" (8189/tcp) and CloudTAK Go Live ICE media (8189, or
    8190 when a stand-alone MediaMTX holds 8189) are public on the box but no relay forwarded
    them, so WebRTC over TCP broke behind a relay. 8189 is in no module manifest, so the
    manifest scan above cannot catch it: this test names the ports."""
    assert port in _relay_tcp_forwards(), '%d/tcp is in no relay forward list (%s)' % (port, BOOTSTRAP_PATH)
    assert port in _relay_udp_forwards(), '%d/udp is in no relay forward list (%s)' % (port, BOOTSTRAP_PATH)
    assert port in _ingress_ports('tcp'), '%d/tcp missing from the wanted.json block in docs/RELAY-SETUP.md' % port
    assert port in _ingress_ports('udp'), '%d/udp missing from the wanted.json block in docs/RELAY-SETUP.md' % port
    assert port in _table_ports(RELAY_DOC), '%d missing from the port table in docs/RELAY-SETUP.md' % port
    assert port in _table_ports(_readme_tier1()), '%d missing from the docs/PORTS.md Tier 1 table' % port
    assert port in _table_ports(DDNS_DOC), '%d missing from the router table in docs/DDNS-SETUP.md' % port


def test_webrtc_ice_ports_match_the_cloudtak_constants():
    """The ports the relay carries are the ones CloudTAK Go Live opens on the box."""
    assert (_app_const('CLOUDTAK_WEBRTC_ICE_PORT'), _app_const('CLOUDTAK_WEBRTC_ICE_PORT_ALT')) == WEBRTC_ICE_PORTS


# ---------------------------------------------------------------------------
# ops #2296: one source for the firewall ports, and a paste that merges.
# ---------------------------------------------------------------------------

TUNNEL_ONLY = {('udp', 51820), ('udp', 443)}   # WireGuard to the relay: the box never opens these


def _expand(proto_text, port_text):
    """{(proto, port)} for one table row. `TCP + UDP` is both; `50000–50050` is the range."""
    protos = {p.lower() for p in re.findall(r'TCP|UDP', proto_text.upper())}
    port_text = port_text.replace('*', '')
    ports = set()
    for lo, hi in re.findall(r'(\d+)\s*[–-]\s*(\d+)', port_text):
        ports.update(range(int(lo), int(hi) + 1))
    port_text = re.sub(r'(\d+)\s*[–-]\s*(\d+)', ' ', port_text)
    ports.update(int(p) for p in re.findall(r'\d+', port_text))
    return {(proto, port) for proto in protos for port in ports}


def _rows(markdown):
    for line in markdown.splitlines():
        if line.startswith('|'):
            yield [c.strip() for c in line.strip().strip('|').split('|')]


def _paste_pairs():
    pairs = set()
    for r in _ingress_rules():
        proto = {'6': 'tcp', '17': 'udp'}[r['protocol']]
        rng = r[proto + 'Options']['destinationPortRange']
        pairs.update((proto, n) for n in range(rng['min'], rng['max'] + 1))
    return pairs


def _step3_pairs():
    sec = RELAY_DOC.split('## 3. Open the ports', 1)[1].split('\n###', 1)[0]
    pairs = set()
    for cells in _rows(sec):
        if len(cells) >= 2 and re.search(r'TCP|UDP', cells[0].upper()) and re.search(r'\d', cells[1]):
            pairs |= _expand(cells[0], cells[1])
    return pairs


def _ports_section(heading):
    return PORTS_DOC.split('### ' + heading, 1)[1].split('\n### ', 1)[0].split('\n## ', 1)[0]


def _ports_table_pairs(heading):
    """Port is the second column and Protocol the third in every PORTS.md setup table."""
    pairs = set()
    for cells in _rows(_ports_section(heading)):
        if len(cells) >= 3 and re.search(r'TCP|UDP', cells[2].upper()):
            pairs |= _expand(cells[2], cells[1])
    return pairs


RELAY_H = 'Behind a connectivity relay'
ROUTER_H = 'Home router'
ENTERPRISE_H = 'Enterprise or cloud firewall'


def test_paste_step3_table_and_ports_doc_list_the_same_ports():
    """ops #2296: one source for the ports. The paste, the step 3 table and the relay table in
    docs/PORTS.md name the same ports and protocols, so adding a port in one place and not the
    others fails here and not on an operator's relay."""
    paste, step3, relay = _paste_pairs(), _step3_pairs(), _ports_table_pairs(RELAY_H)
    assert len(paste) > 60, 'the paste parse found almost nothing, so this test would pass for nothing'
    assert paste == step3, 'paste vs step 3 table differ: %s' % sorted(paste ^ step3)
    assert paste == relay, 'paste vs docs/PORTS.md relay table differ: %s' % sorted(paste ^ relay)


@pytest.mark.parametrize('heading', [ROUTER_H, ENTERPRISE_H])
def test_router_and_enterprise_tables_list_every_port_the_relay_table_does_but_the_tunnel(heading):
    assert _ports_table_pairs(heading) == _ports_table_pairs(RELAY_H) - TUNNEL_ONLY


def test_the_relay_carries_every_port_the_paste_opens_but_the_tunnel():
    tcp, udp = _relay_tcp_forwards(), _relay_udp_forwards()
    for proto, port in sorted(_paste_pairs() - TUNNEL_ONLY):
        assert port in (tcp if proto == 'tcp' else udp), '%d/%s is opened by the paste but no relay forwards it' % (port, proto)


def test_tier1_ports_match_the_setup_tables():
    tier1 = _table_ports(_readme_tier1()) - set(NOT_RELAYED)
    relay_ports = {p for _, p in _ports_table_pairs(RELAY_H)} - {51820}
    assert tier1 == relay_ports, sorted(tier1 ^ relay_ports)


def test_every_setup_table_row_says_how_it_was_proved():
    for heading in (RELAY_H, ROUTER_H, ENTERPRISE_H):
        rows = [c for c in _rows(_ports_section(heading)) if len(c) >= 3 and re.search(r'TCP|UDP', c[2].upper())]
        assert rows, heading
        for cells in rows:
            assert len(cells) == 5, (heading, cells)
            assert cells[3] and cells[4], (heading, cells)
            assert any(k in cells[4] for k in ('probes', 'Relay lab', 'not proven yet')), (heading, cells)
    outbound = [c for c in _rows(_ports_section('Outbound ports the box needs')) if len(c) >= 6 and 'TCP' in c[2] or 'UDP' in c[2]]
    assert len(outbound) >= 8
    assert {'80 / 443', '53', '123'} <= {c[1] for c in outbound}


# --- the merge, run for real against a fake `oci` ---------------------------------------

FAKE_OCI = r'''#!%(python)s
import json, os, sys
state_path = os.environ['FAKE_OCI_STATE']
state = json.load(open(state_path))
args = sys.argv[1:]
def opt(name):
    return args[args.index(name) + 1] if name in args else None
def kebab(k):
    out = ''
    for ch in k:
        out += ('-' + ch.lower()) if ch.isupper() else ch
    return out
def conv(x):
    return {kebab(k): conv(v) if isinstance(v, dict) else v for k, v in x.items()}
def to_kebab(rule):
    out = conv(rule)
    for k in ('icmp-options', 'tcp-options', 'udp-options'):
        out.setdefault(k, None)
    for k in ('tcp-options', 'udp-options'):
        if out[k] is not None:
            out[k].setdefault('source-port-range', None)
    return out
with open(state['log'], 'a') as log:
    log.write(' '.join(args) + '\n')
if args[:3] == ['network', 'security-list', 'get']:
    out = {'data': {'id': opt('--security-list-id'), 'display-name': 'Default Security List for TAK-RELAY-VCN',
                    'ingress-security-rules': state['rules'], 'egress-security-rules': state['egress']},
           'etag': state['etag']}
    print(json.dumps(out))
    if state.get('race'):               # somebody else edits the list after this read
        state['etag'] = state['etag'] + 'x'
        json.dump(state, open(state_path, 'w'))
    sys.exit(0)
if args[:3] == ['network', 'security-list', 'update']:
    if opt('--if-match') is not None and opt('--if-match') != state['etag']:
        sys.stderr.write('ServiceError: 412 IncorrectState, if-match does not match the etag\n')
        sys.exit(1)
    text = open(opt('--ingress-security-rules')[len('file://'):]).read()
    rules = json.loads(text)
    def check(x):                        # the real CLI takes camelCase keys in a file, not kebab-case
        if isinstance(x, dict):
            for k, v in x.items():
                if '-' in k or v is None:
                    sys.stderr.write('ServiceError: 400 InvalidParameter %%s\n' %% k)
                    sys.exit(1)
                check(v)
        elif isinstance(x, list):
            for i in x:
                check(i)
    check(rules)
    state['rules'] = [to_kebab(r) for r in rules]      # REPLACES the whole list, like Oracle
    state['etag'] = state['etag'] + 'u'
    json.dump(state, open(state_path, 'w'))
    print(json.dumps({'data': {'ingress-security-rules': state['rules']}, 'etag': state['etag']}))
    sys.exit(0)
sys.stderr.write('fake oci: unsupported %%s\n' %% args)
sys.exit(2)
'''

SL_LINE = 'SL=ocid1.securitylist.oc1.phx.aaaaaaaaTESTTESTTEST'


def _paste2_block():
    sec = RELAY_DOC.split('**Paste 2', 1)[1]
    return sec.split('```bash\n', 1)[1].split('\n```', 1)[0]


def _rule(proto, lo, hi=None, source='0.0.0.0/0', description='x'):
    key = {'tcp': 'tcpOptions', 'udp': 'udpOptions'}[proto]
    return {'source': source, 'sourceType': 'CIDR_BLOCK', 'protocol': {'tcp': '6', 'udp': '17'}[proto],
            'isStateless': False, 'description': description,
            key: {'destinationPortRange': {'min': lo, 'max': hi or lo}}}


def _base_rules():
    return [
        _rule('tcp', 22, description='SSH (console relay setup)'),
        {'source': '0.0.0.0/0', 'sourceType': 'CIDR_BLOCK', 'protocol': '1', 'isStateless': False,
         'description': 'ICMP path MTU', 'icmpOptions': {'type': 3, 'code': 4}},
        {'source': '10.0.0.0/16', 'sourceType': 'CIDR_BLOCK', 'protocol': '1', 'isStateless': False,
         'description': 'ICMP intra-VCN', 'icmpOptions': {'type': 3}},
    ]


def _without(rules, *pairs):
    out = []
    for r in rules:
        proto = {'6': 'tcp', '17': 'udp'}[r['protocol']]
        rng = r[proto + 'Options']['destinationPortRange']
        if (proto, rng['min']) in pairs and rng['min'] == rng['max']:
            continue
        out.append(r)
    return out


class _FakeRelay:
    def __init__(self, tmp_path, monkeypatch, rules, race=False):
        self.dir = tmp_path
        bindir = tmp_path / 'bin'
        bindir.mkdir()
        exe = bindir / 'oci'
        exe.write_text(FAKE_OCI % {'python': __import__('sys').executable}, encoding='utf-8')
        exe.chmod(0o755)
        self.state = tmp_path / 'oci-state.json'
        self.log = tmp_path / 'oci.log'
        self.write(rules, race)
        work = tmp_path / 'cloudshell'
        work.mkdir()
        self.work = work
        self.env = dict(os.environ, PATH='%s:%s' % (bindir, os.environ['PATH']), FAKE_OCI_STATE=str(self.state))

    def write(self, rules, race=False):
        self.state.write_text(json.dumps({
            'rules': [self._kebab(r) for r in rules], 'egress': [{'protocol': 'all', 'destination': '0.0.0.0/0'}],
            'etag': 'e1', 'log': str(self.log), 'race': race}), encoding='utf-8')

    @staticmethod
    def _kebab(rule):
        def k(name):
            return ''.join('-' + c.lower() if c.isupper() else c for c in name)
        def conv(x):
            return {k(a): conv(b) if isinstance(b, dict) else b for a, b in x.items()}
        out = conv(rule)
        for key in ('icmp-options', 'tcp-options', 'udp-options'):
            out.setdefault(key, None)
        for key in ('tcp-options', 'udp-options'):
            if out[key]:
                out[key].setdefault('source-port-range', None)
        return out

    def paste(self, sl_line=SL_LINE):
        # Cloud Shell: Paste 1 sets a shell variable, Paste 2 runs in the same shell.
        r = subprocess.run(['bash', '-c', sl_line + '\n' + _paste2_block()], cwd=str(self.work), env=self.env,
                           capture_output=True, text=True, timeout=60)
        return r

    def rules(self):
        return json.loads(self.state.read_text(encoding='utf-8'))['rules']

    def updates(self):
        return [l for l in self.log.read_text(encoding='utf-8').splitlines() if ' update ' in ' %s ' % l] if self.log.exists() else []


def _key(kebab_rule):
    """A rule as (protocol, source, low, high): enough to say two rules are the same one."""
    for opt in ('tcp-options', 'udp-options'):
        if kebab_rule.get(opt):
            d = kebab_rule[opt]['destination-port-range']
            return (kebab_rule['protocol'], kebab_rule['source'], d['min'], d['max'])
    return (kebab_rule['protocol'], kebab_rule['source'], None, None)


@pytest.fixture
def relay_missing_webrtc(tmp_path, monkeypatch):
    """A list as an operator set it up before 8189/8190 joined the guide, plus a rule of their own."""
    wanted = json.loads(re.search(r"cat > wanted\.json <<'EOF'\n(.*?)\nEOF", RELAY_DOC, re.S).group(1))
    rules = _base_rules() + _without(wanted, ('tcp', 8189), ('udp', 8189), ('tcp', 8190), ('udp', 8190))
    mine = _rule('udp', 9999, source='198.51.100.0/24', description='my own rule')
    rules.append(mine)
    return _FakeRelay(tmp_path, monkeypatch, rules), mine


def test_paste_adds_only_the_missing_rules_and_the_second_run_adds_nothing(relay_missing_webrtc):
    relay, mine = relay_missing_webrtc
    before = relay.rules()
    first = relay.paste()
    assert first.returncode == 0, first.stdout + first.stderr
    added = [l for l in first.stdout.splitlines() if l.startswith('Added: ')]
    assert sorted(l.split('  ')[0] for l in added) == ['Added: TCP 8189', 'Added: TCP 8190', 'Added: UDP 8189', 'Added: UDP 8190']
    assert 'Added 4 rules' in first.stdout and 'ingress-backup-' in first.stdout
    after = relay.rules()
    assert len(after) == len(before) + 4
    assert after[:len(before)] == before, 'the existing rules must keep their order and content'
    assert _key(relay._kebab(mine)) in [_key(r) for r in after], 'the operator\'s own rule must survive'
    assert len(relay.updates()) == 1 and '--if-match e1' in relay.updates()[0]
    saved = json.loads(next(relay.work.glob('ingress-backup-*.json')).read_text(encoding='utf-8'))
    assert len(saved) == len(before), 'the backup is the list as it was before the paste'

    second = relay.paste()
    assert second.returncode == 0, second.stdout + second.stderr
    assert 'Nothing to add' in second.stdout and 'Added' not in second.stdout
    assert relay.rules() == after, 'the second run must not change the list'
    assert len(relay.updates()) == 1, 'the second run must not call update at all'


def test_paste_on_a_bare_list_adds_every_rule_once(tmp_path, monkeypatch):
    relay = _FakeRelay(tmp_path, monkeypatch, _base_rules())
    first = relay.paste()
    assert first.returncode == 0, first.stdout + first.stderr
    wanted_count = len(_ingress_rules())
    assert 'Added %d rules' % wanted_count in first.stdout
    got = {p for r in relay.rules() for p in _pairs_of(r)} - {('tcp', 22)}   # 22 is the base list's own SSH rule
    assert got == _paste_pairs()
    assert 'Nothing to add' in relay.paste().stdout


def _pairs_of(kebab_rule):
    for proto, opt in (('tcp', 'tcp-options'), ('udp', 'udp-options')):
        if kebab_rule.get(opt):
            d = kebab_rule[opt]['destination-port-range']
            for n in range(d['min'], d['max'] + 1):
                yield (proto, n)


def test_paste_leaves_a_port_alone_when_the_operator_limited_it_to_some_addresses(tmp_path, monkeypatch):
    wanted = json.loads(re.search(r"cat > wanted\.json <<'EOF'\n(.*?)\nEOF", RELAY_DOC, re.S).group(1))
    scoped = _rule('tcp', 8089, source='203.0.113.7/32', description='only our office')
    rules = _base_rules() + [scoped] + [w for w in wanted if not (w['protocol'] == '6' and w['tcpOptions']['destinationPortRange']['min'] == 8089)]
    relay = _FakeRelay(tmp_path, monkeypatch, rules)
    out = relay.paste()
    assert out.returncode == 0, out.stdout + out.stderr
    assert 'Nothing to add' in out.stdout, 'a limited rule must not be widened to the whole internet'
    assert len(relay.updates()) == 0


def test_paste_counts_a_wide_port_range_as_covering_the_ports_inside_it(tmp_path, monkeypatch):
    wanted = json.loads(re.search(r"cat > wanted\.json <<'EOF'\n(.*?)\nEOF", RELAY_DOC, re.S).group(1))
    rest = [w for w in wanted if not (w['protocol'] == '17' and w['udpOptions']['destinationPortRange']['min'] == 50000)]
    relay = _FakeRelay(tmp_path, monkeypatch, _base_rules() + rest + [_rule('udp', 50000, 50010), _rule('udp', 50011, 50100)])
    out = relay.paste()
    assert 'Nothing to add' in out.stdout, out.stdout + out.stderr


def test_paste_stops_when_somebody_else_edits_the_list_while_it_runs(tmp_path, monkeypatch):
    relay = _FakeRelay(tmp_path, monkeypatch, _base_rules(), race=True)
    before = relay.rules()
    out = relay.paste()
    assert out.returncode != 0
    assert '412' in out.stderr
    assert relay.rules() == before, 'a stale write must not change the list'


def test_paste_warns_when_the_list_has_no_ssh_rule_but_does_not_add_one(tmp_path, monkeypatch):
    relay = _FakeRelay(tmp_path, monkeypatch, _base_rules()[1:])
    out = relay.paste()
    assert out.returncode == 0, out.stdout + out.stderr
    assert 'no SSH rule' in out.stdout
    assert (('tcp', 22) not in {p for r in relay.rules() for p in _pairs_of(r)})


def test_paste_refuses_without_the_ocid(tmp_path, monkeypatch):
    relay = _FakeRelay(tmp_path, monkeypatch, _base_rules())
    out = relay.paste(sl_line='SL=')
    assert out.returncode != 0 and 'Paste 1' in out.stderr
    assert not relay.log.exists(), 'no oci call before the OCID is checked'
