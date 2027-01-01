# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ETL Runner: an ETL cannot reach a service on the same box, even when the box's own LAN address is
on the egress allow-list (ops #2497, found in ops #2227).

That is the W5 design: the allow-list opens the forward path (DOCKER-USER -> TAKWERX-ETL) only, and
traffic to the box's own addresses goes through INPUT -> TAKWERX-ETL-IN, which rejects everything but
established traffic. The fix for an admin is a plain sentence on the page, so the pins are:
  * the allow-list form on the CloudTAK page says an ETL cannot reach a service on this same server,
    including by this server's own LAN address;
  * the rule set still does what that sentence says (no allow entry ever reaches INPUT, even one
    that covers an address of the box);
  * the template still parses, so the new text cannot hide the ETL card.
"""
import importlib.util
import pathlib
import re

import jinja2

ROOT = pathlib.Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / 'templates' / 'cloudtak.html'
BROKER = ROOT / 'broker' / 'takwerx_broker.py'


def _broker():
    spec = importlib.util.spec_from_file_location('tb_etl_same_box_test', BROKER)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _form_text():
    html = TEMPLATE.read_text()
    m = re.search(r'id="ct-etl-net-form".*?</div>\s*<div style="margin-top:6px">', html, re.S)
    assert m, 'the allow-list form is gone from templates/cloudtak.html'
    return re.sub(r'<[^>]+>', ' ', m.group(0))


def test_allow_form_says_a_service_on_the_same_server_is_out_of_reach():
    text = ' '.join(_form_text().split())
    assert 'same server' in text
    assert "own LAN address" in text
    assert 'another host' in text
    # the old, true sentences stay
    assert 'cloud metadata address stay blocked' in text
    assert 'Private addresses only' in text


def test_no_allow_entry_reaches_input_even_for_an_address_of_the_box():
    m = _broker()
    # 192.168.10.5 stands for the box's own LAN address; the covering /24 and the host /32 both count.
    for raw in (['192.168.10.5'], ['192.168.10.0/24'], ['10.0.0.0/8', '192.168.0.0/16', '172.16.0.0/12']):
        allow = m._etl_egress_allow_norm(raw)
        fwd, inp, _tag = m._etl_egress_specs(4, allow)
        for net in allow:                      # the entry does open the forward path ...
            assert ['-d', net, '-j', 'RETURN'] in fwd
        body = [r for r in inp if r[:2] != ['-m', 'comment']]
        assert body == [['-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'RETURN'],
                        ['-j', 'REJECT', '--reject-with', 'icmp-admin-prohibited']], body


def test_template_still_parses():
    jinja2.Environment().parse(TEMPLATE.read_text())
