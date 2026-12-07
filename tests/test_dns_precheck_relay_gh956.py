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
"""GH #956: the Caddy DNS pre-check stopped every fresh install behind a relay.

Behind a relay the A records point at the relay's public address, and the relay
forwards 80/443 to the box, so Let's Encrypt works. The pre-check compared each
name to server_ip (the box's own cloud address) only, so it said "points to
<relay>, but this server is <box>" and stopped the Caddy deploy. A name that
points at THIS box's relay address now passes. A box that shares a relay (slot
2+, ops #1495) is reached on its own public_ip there; the relay's main address
reaches box 1, so a name on it is still wrong for box 2.
"""

import pathlib

from test_dns_precheck_ops125 import BOX, TEMPLATE, _gate, _load, _resolver, _row, _segment, _settings

ROOT = pathlib.Path(__file__).resolve().parents[1]
RELAY = '203.0.113.40'        # relay's main address (anchor_ip)
RELAY_BOX2 = '203.0.113.41'   # second public address on the same relay (public_ip of box 2)
NAME = 'infratak.cmd.takserver.us'


def _relayed(**anchor):
    a = {'anchor_ip': RELAY, 'anchor_pubkey': 'x' * 43 + '=', 'wg_port': 443}
    a.update(anchor)
    return _settings(connectivity_anchor=a)


def test_name_on_the_relay_passes_for_a_box_connected_before_10_4_13():
    """The reporter's state: one box on a relay, A record on the relay. Only anchor_ip saved."""
    ns = _load()
    res = ns['_dns_precheck'](_relayed(), {}, resolve=_resolver({NAME: [RELAY]}))
    assert res['ok'] is True, res['message']
    assert res['message'] == '' and res['problems'] == []
    assert _row(res, NAME)['status'] == 'relay'
    assert res['relay_ip'] == RELAY


def test_gate_lets_the_caddy_deploy_start_with_no_skip_flag():
    ns = _load()
    blocked, res = _gate(ns, _relayed(), {}, table={NAME: [RELAY]})
    assert blocked is None
    assert res['ok'] is True


def test_box_one_with_public_ip_saved_passes():
    ns = _load()
    res = ns['_dns_precheck'](_relayed(public_ip=RELAY, slot=1), {}, resolve=_resolver({NAME: [RELAY]}))
    assert res['ok'] is True
    assert _row(res, NAME)['status'] == 'relay'


def test_box_two_on_a_shared_relay_passes_on_its_own_public_ip():
    ns = _load()
    res = ns['_dns_precheck'](_relayed(public_ip=RELAY_BOX2, slot=2, box_wg_ip='172.31.99.3'), {},
                              resolve=_resolver({NAME: [RELAY_BOX2]}))
    assert res['ok'] is True
    assert _row(res, NAME)['status'] == 'relay'


def test_box_two_with_the_name_on_the_relays_main_address_still_stops():
    """The relay's main address reaches box 1. Box 2 would never get its certificate."""
    ns = _load()
    res = ns['_dns_precheck'](_relayed(public_ip=RELAY_BOX2, slot=2), {}, resolve=_resolver({NAME: [RELAY]}))
    assert res['ok'] is False
    assert _row(res, NAME)['status'] == 'mismatch'
    assert res['message'].startswith(f"{NAME} points to {RELAY}, but this server's relay is {RELAY_BOX2}.")


def test_missing_record_behind_a_relay_says_to_point_at_the_relay():
    ns = _load()
    res = ns['_dns_precheck'](_relayed(), {}, resolve=_resolver({}))
    assert res['ok'] is False
    assert res['message'].startswith(f'{NAME} has no DNS A record. Create one pointing to {RELAY}.')


def test_name_on_the_box_itself_still_passes_with_a_relay():
    ns = _load()
    res = ns['_dns_precheck'](_relayed(), {}, resolve=_resolver({NAME: [BOX]}))
    assert res['ok'] is True
    assert _row(res, NAME)['status'] == 'ok'


def test_no_relay_is_unchanged():
    """A name on some other address, no relay: the ops #125 stop, word for word."""
    ns = _load()
    res = ns['_dns_precheck'](_settings(), {}, resolve=_resolver({NAME: [RELAY]}))
    assert res['ok'] is False
    assert res['relay_ip'] == ''
    assert res['message'].startswith(f'{NAME} points to {RELAY}, but this server is {BOX}.')


def test_relay_ip_needs_a_server_ip_no_more():
    """server_ip unknown but the relay is known: a name on the relay is still a pass."""
    ns = _load()
    s = _relayed()
    s['server_ip'] = ''
    res = ns['_dns_precheck'](s, {}, resolve=_resolver({NAME: [RELAY]}))
    assert _row(res, NAME)['status'] == 'relay'


def test_relay_public_ip_reads_only_a_real_address():
    ns = _load()
    f = ns['_relay_public_ip']
    assert f({}) == ''
    assert f(None) == ''
    assert f({'connectivity_anchor': 'junk'}) == ''
    assert f({'connectivity_anchor': {}}) == ''
    assert f({'connectivity_anchor': {'public_ip': RELAY}}) == ''        # no relay without anchor_ip
    assert f({'connectivity_anchor': {'anchor_ip': 'relay.example; rm -rf /'}}) == ''
    assert f({'connectivity_anchor': {'anchor_ip': RELAY}}) == RELAY
    assert f({'connectivity_anchor': {'anchor_ip': RELAY, 'public_ip': RELAY_BOX2}}) == RELAY_BOX2
    assert f({'connectivity_anchor': {'anchor_ip': RELAY, 'public_ip': 'junk'}}) == ''


def test_caddy_page_shows_the_relay_status_and_address():
    assert "relay:['✓ points to this server’s relay','var(--green)']" in TEMPLATE
    assert "res.relay_ip" in TEMPLATE


def test_diagnostics_marks_a_name_on_the_relay():
    seg = _segment('_diag_section_connectivity')
    assert "_relay_public_ip(settings) in ips" in seg
    assert seg.index('_relay_public_ip(settings) in ips') < seg.index("'   <-- not server_ip '")
