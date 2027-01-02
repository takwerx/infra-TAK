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
"""DDNS card, plan item W4a: the port-forward step spelled out for this router (ops #2555).

Still hidden with the rest of the module (tests/test_ddns_ops2555.py holds that proof for this route too).
"""
import json
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from modules import ddns  # noqa: E402
from test_ddns_ops2555 import _call, _routes  # noqa: E402

PAGE = (ROOT / 'templates' / 'connectivity.html').read_text(encoding='utf-8')
HOME = {'gateway': '192.168.4.1', 'gateway_iface': 'eth0',
        'interfaces': [{'iface': 'eth0', 'ip': '192.168.4.34', 'prefix': 22}, {'iface': 'docker0', 'ip': '172.17.0.1', 'prefix': 16}]}
BASE = [(443, 'Web', True), (8089, 'TAK', True)]


@pytest.mark.parametrize('title,server,name', [
    ('EdgeOS', 'Server', 'Ubiquiti EdgeRouter'), ('UniFi OS', '', 'Ubiquiti UniFi'), ('NETGEAR Router R7000', '', 'Netgear'),
    ('ASUS Login', 'httpd/2.0', 'ASUS'), ('Archer AX55', '', 'TP-Link'), ('TP-LINK', '', 'TP-Link'),
    ('Linksys Smart Wi-Fi', '', 'Linksys'), ('pfSense - Login', 'nginx', 'pfSense'), ('Login | OPNsense', '', 'OPNsense'),
    ('RouterOS router configuration page', '', 'MikroTik'), ('OpenWrt - LuCI', '', 'OpenWrt'), ('FRITZ!Box', '', 'FRITZ!Box')])
def test_known_routers(title, server, name):
    r = ddns.match_router({'title': title, 'server': server})
    assert r['name'] == name and r['reserve'] and r['forward']


@pytest.mark.parametrize('fp', [{}, None, {'error': 'timed out'}, {'title': 'Login', 'server': 'nginx'},
                                {'title': 'Pegasus portal', 'server': ''}, {'title': None, 'server': None}])
def test_an_unknown_router_is_never_guessed(fp):
    assert ddns.match_router(fp) is None


def test_text_from_the_router_is_never_passed_on():
    evil = {'title': 'NETGEAR <script>alert(1)</script>', 'server': 'x"onload="y'}
    out = json.dumps(ddns.router_steps(HOME, evil, BASE))
    assert 'Netgear' in out and 'script' not in out and 'onload' not in out


def test_rows_say_exactly_what_to_type():
    out = ddns.router_steps(HOME, {}, BASE)
    assert out['gateway'] == '192.168.4.1' and out['lan_ip'] == '192.168.4.34'
    assert out['rows'] == [{'port': '443', 'proto': 'TCP', 'label': 'Web', 'target': '192.168.4.34:443'},
                           {'port': '8089', 'proto': 'TCP', 'label': 'TAK', 'target': '192.168.4.34:8089'}]


def test_udp_ports_come_with_their_module_and_only_then():
    def got(*ports):
        return {(r['port'], r['proto']) for r in ddns.forward_rows([(p, 'x', True) for p in ports], '10.0.0.5')}
    assert got(8089) == {('8089', 'TCP')}
    assert ('8890', 'UDP') in got(8554, 8322)
    assert ('18890', 'UDP') in got(18554)
    assert got(8189) == {('8189', 'TCP + UDP')}
    assert got(8448) == {('8448', 'TCP'), ('3479', 'TCP + UDP'), ('50000-50050', 'UDP')}


@pytest.mark.parametrize('ifaces,want', [
    ([('eth0', '10.0.0.9', 24), ('eth0', '192.168.4.34', 24)], '192.168.4.34'),   # two addresses: the router's subnet
    ([('eth0', '10.0.0.9', 24), ('eth0', '10.1.0.9', 24)], ''),                    # cannot tell: say so, do not guess
    ([('wlan0', '192.168.4.40', 24)], ''), ([], '')])
def test_lan_address_is_the_one_the_router_sees(ifaces, want):
    local = dict(HOME, interfaces=[{'iface': i, 'ip': ip, 'prefix': p} for i, ip, p in ifaces])
    assert ddns.lan_ip(local) == want
    assert ddns.forward_rows(BASE, want)[0]['target'] == ('%s:443' % want if want else '')


@pytest.mark.parametrize('gw', ['8.8.8.8', '', None, 'javascript:alert(1)', '127.0.0.1'])
def test_no_link_to_anything_but_a_private_router(gw):
    assert ddns.router_steps(dict(HOME, gateway=gw), {}, BASE)['gateway'] == ''


def test_the_route_uses_the_consoles_own_port_list(tmp_path, monkeypatch):
    monkeypatch.setattr(ddns, 'UI_ENABLED', True)
    routes, ns = _routes(tmp_path)
    ns.update(_conn_local_network=lambda log: HOME, _conn_gateway_fingerprint=lambda gw, log: {'title': 'EdgeOS'},
              _conn_verify_ports=lambda s: BASE, load_settings=lambda: {}, _conn_is_cloud=lambda: False)
    r, code = _call(routes, '/api/connectivity/ddns/router-steps')
    assert code == 200 and r.body['router']['name'] == 'Ubiquiti EdgeRouter' and len(r.body['rows']) == 2 and r.body['cloud'] is False


@pytest.mark.skipif(shutil.which('node') is None, reason='node is not installed')
@pytest.mark.parametrize('cloud', [False, True])
def test_the_page_shows_reserve_then_forward_then_verify(cloud):
    fn = re.search(r'^function ddnsRenderRouter\(.*?^\}', PAGE, re.S | re.M).group(0)
    data = dict(ddns.router_steps(HOME, {'title': 'EdgeOS'}, BASE), cloud=cloud)
    js = r'''
function el(tag){return {tag,kids:[],style:{},_t:'',set textContent(v){this._t=v;this.kids=[];},
  get textContent(){return this._t+this.kids.map(k=>k.textContent).join('|');}, appendChild(k){this.kids.push(k);}};}
const document={createElement:el}; const box=el('div');
''' + fn + '\nddnsRenderRouter(box,' + json.dumps(data) + ');\nconsole.log(JSON.stringify({t:box.textContent,d:box.style.display}));'
    r = subprocess.run(['node', '-e', js], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    o = json.loads(r.stdout)
    if cloud:
        assert o == {'t': '', 'd': 'none'}
        return
    t = o['t']
    assert t.index('reserve this box') < t.index('add one port forward') < t.index('press Verify Reachability')
    assert 'http://192.168.4.1' in t and '192.168.4.34:8089' in t and 'Map Static IP' in t
