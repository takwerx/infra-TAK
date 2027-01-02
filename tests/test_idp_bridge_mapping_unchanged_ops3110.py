# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Identity Bridge: an unchanged username mapping is not written again (ops #3110).

Authentik's API strips the ends of the expression text when it saves it. The generated text ends with a
newline, so an exact compare wrote the mapping on every 5-minute sync.
"""
import re
import urllib.parse

import pytest

import app_ns

SLUG = 'acme-scim'
AGENCY = {'suffix': '123', 'name': 'ACME PD', 'groupPrefix': 'AC', 'color': 'Blue',
          'usernameTokenPlacement': 'suffix'}
BRIDGES = [{}, {'name_last_first': True}]


class FakeAuthentik:
    """Stores the expression stripped, as Authentik's serializer does (DRF trim_whitespace)."""

    def __init__(self):
        self.mapping, self.writes, self.attached = None, [], []

    def list(self, url, headers, path):
        return [dict(self.mapping)] if self.mapping else []

    def json(self, url, headers, path, body=None, method='GET'):
        if path.startswith('sources/scim/'):
            if method == 'PATCH':
                self.attached = body['user_property_mappings']
            return {'slug': SLUG, 'user_property_mappings': list(self.attached)}
        self.writes.append(method)
        self.mapping = {'pk': 'pm1', 'name': body['name'], 'expression': body['expression'].strip()}
        return dict(self.mapping)


def ensure(ak, bridge):
    ns = app_ns.load('_idp_ensure_property_mapping', re=re, urllib=urllib,
                     _idp_ak_list=ak.list, _idp_ak_json=ak.json)
    return ns['_idp_ensure_property_mapping']('http://ak', {}, SLUG, AGENCY,
                                              {'username_field': 'externalId', **bridge})


@pytest.mark.parametrize('bridge', BRIDGES)
def test_second_run_writes_nothing(bridge):
    ak = FakeAuthentik()
    assert ensure(ak, bridge) == (True, 'mapping created, attached to source')
    stored = ak.mapping['expression']
    for _ in range(2):
        assert ensure(ak, bridge) == (True, 'mapping already current')
    assert ak.writes == ['POST'] and ak.mapping['expression'] == stored


def test_a_real_change_is_written_once():
    ak = FakeAuthentik()
    ensure(ak, {})
    ak.writes.clear()
    assert ensure(ak, {'name_last_first': True}) == (True, 'mapping updated')
    assert ensure(ak, {'name_last_first': True}) == (True, 'mapping already current')
    assert ak.writes == ['PATCH'] and 'familyName' in ak.mapping['expression']


def test_a_hand_edit_is_put_back_once():
    ak = FakeAuthentik()
    ensure(ak, {})
    good = ak.mapping['expression']
    ak.mapping['expression'] = good + '\n# edited by hand'
    ak.writes.clear()
    assert ensure(ak, {}) == (True, 'mapping updated')
    assert ensure(ak, {}) == (True, 'mapping already current')
    assert ak.writes == ['PATCH'] and ak.mapping['expression'] == good
