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
"""ops #1935: the Caddy DNS check showed every name red on a box behind a cloud gateway.

Behind an Azure App Gateway (or any WAF or proxy) the names point at the gateway, and
the box's own outbound address is a NAT gateway, so the names match neither server_ip
nor a NIC address. With a custom certificate Caddy never asks Let's Encrypt, so a name
does not have to point at this box. Such a name is now `front` (a front door): shown in
a neutral colour, never "points elsewhere / fix the A records".
"""

import re

from test_dns_precheck_ops125 import BOX, TEMPLATE, TYPO, _gate, _load, _resolver, _row, _settings

GATEWAY = '203.0.113.9'     # the cloud gateway the names point at
NAME = 'infratak.cmd.takserver.us'
NAMES = {NAME: [GATEWAY], 'takserver.cmd.takserver.us': [GATEWAY]}


def test_custom_cert_names_on_a_gateway_are_a_front_door_not_a_mismatch():
    ns = _load()
    res = ns['_dns_precheck'](_settings(ssl_mode='custom'), {}, resolve=_resolver(NAMES))
    assert res['ok'] is True
    assert res['problems'] == []
    assert res['message'] == ''                       # nothing says "fix the A records"
    assert res['custom_cert'] is True
    assert _row(res, NAME)['status'] == 'front'
    assert _row(res, 'takserver.cmd.takserver.us')['status'] == 'front'


def test_same_names_without_a_custom_certificate_are_still_a_mismatch():
    """Let's Encrypt mode needs the name on this box, so the check must keep saying so."""
    ns = _load()
    for mode in ({}, {'ssl_mode': 'fqdn'}):
        res = ns['_dns_precheck'](_settings(**mode), {}, resolve=_resolver(NAMES))
        assert res['ok'] is False
        assert res['custom_cert'] is False
        assert _row(res, NAME)['status'] == 'mismatch'
        assert 'Fix the A record' in res['message']


def test_custom_cert_name_that_points_at_this_box_is_still_ok():
    ns = _load()
    res = ns['_dns_precheck'](_settings(ssl_mode='custom'), {}, resolve=_resolver({NAME: [BOX]}))
    assert _row(res, NAME)['status'] == 'ok'
    assert res['ok'] is True


def test_custom_cert_split_horizon_name_stays_local():
    ns = _load()
    res = ns['_dns_precheck'](_settings(ssl_mode='custom'), {}, resolve=_resolver({NAME: ['192.168.1.50']}),
                              local_ips={'192.168.1.50'})
    assert _row(res, NAME)['status'] == 'local'


def test_custom_cert_behind_a_relay_stays_relay():
    ns = _load()
    s = _settings(ssl_mode='custom', connectivity_anchor={'anchor_ip': '203.0.113.40', 'wg_port': 443})
    res = ns['_dns_precheck'](s, {}, resolve=_resolver({NAME: ['203.0.113.40']}))
    assert _row(res, NAME)['status'] == 'relay'


def test_custom_cert_installed_module_name_on_the_gateway_does_not_block():
    ns = _load(installed=('takserver', 'authentik'))
    names = {h: [GATEWAY] for h in ('infratak.cmd.takserver.us', 'takserver.cmd.takserver.us', 'tak.cmd.takserver.us')}
    res = ns['_dns_precheck'](_settings(ssl_mode='custom'), {}, resolve=_resolver(names))
    assert res['ok'] is True and res['problems'] == []
    assert all(r['status'] == 'front' for r in res['hosts'] if r['ips'])


def test_custom_cert_a_typo_is_not_flagged_as_an_error_to_fix():
    """With a custom certificate there is no Let's Encrypt request to fail, so a name on
    some other address (a typo or a gateway: this check cannot tell) is only information."""
    ns = _load()
    res = ns['_dns_precheck'](_settings(ssl_mode='custom'), {}, resolve=_resolver({NAME: [TYPO]}))
    assert res['ok'] is True
    assert _row(res, NAME)['status'] == 'front'


def test_custom_cert_unresolvable_name_is_listed_but_does_not_block():
    ns = _load()
    res = ns['_dns_precheck'](_settings(ssl_mode='custom'), {}, resolve=_resolver({}))
    assert _row(res, NAME)['status'] == 'missing'
    assert res['ok'] is True and res['message'] == ''


def test_gate_still_skips_a_custom_certificate():
    ns = _load()
    blocked, res = _gate(ns, _settings(ssl_mode='custom'), {}, table=NAMES)
    assert blocked is None


def test_page_shows_the_front_door_status_in_a_neutral_colour():
    m = re.search(r"front:\['([^']+)','([^']+)'\]", TEMPLATE)
    assert m, 'caddy.html has no "front" status'
    assert 'front door' in m.group(1)
    assert 'red' not in m.group(2) and 'yellow' not in m.group(2)
    assert 'A record' not in m.group(1)


def test_page_explains_custom_certificate_instead_of_asking_for_a_record():
    fn = TEMPLATE.split('function renderDnsCheck', 1)[1].split('\nfunction ', 1)[0]
    assert 'res.custom_cert' in fn
    assert re.search(r"settings\.get\('ssl_mode'\) == 'custom'", TEMPLATE)
