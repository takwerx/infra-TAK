# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Identity Bridge: names as "Last, First", off by default (ops #3090, infra-TAK #1384).

Entra ID sends the whole name as name.formatted ("Jane Doe"), so TAK Portal took all of it as the last
name in callsigns.
"""
import copy
import json
import re
import textwrap
import types
import urllib.parse
from datetime import datetime

import pytest

import app_ns

SLUG = 'acme-scim'
AGENCY = {'suffix': '123', 'name': 'ACME PD', 'groupPrefix': 'AC', 'color': 'Blue',
          'usernameTokenPlacement': 'suffix'}
JANE = {'userName': 'jane@acme.test', 'externalId': '42',
        'name': {'givenName': 'Jane', 'familyName': 'Doe', 'formatted': 'Jane Doe'}}
UNUSABLE_NAMES = [None, 'Jane Doe', {}, {'givenName': 'Jane'}, {'familyName': 'Doe'},
                  {'givenName': ' ', 'familyName': 'Doe'}, {'givenName': 'Jane', 'familyName': None},
                  {'givenName': 7, 'familyName': 'Doe'}]


def mapping(data, **bridge):
    """Run the generated property mapping the way authentik does: a function body over `data`."""
    ns = app_ns.load('_idp_property_mapping_expression', re=re)
    expr = ns['_idp_property_mapping_expression'](AGENCY, {'username_field': 'externalId', **bridge})
    scope = {}
    exec('def _m(data):\n' + textwrap.indent(expr, '    '), scope)
    return expr, scope['_m'](data)


def test_mapping_gives_last_first_when_on():
    assert mapping(JANE, name_last_first=True)[1] == {'username': '42.123', 'name': 'Doe, Jane'}


@pytest.mark.parametrize('setting', [{}, {'name_last_first': False}, {'name_last_first': None},
                                     {'name_last_first': ''}, {'name_last_first': 'false'}])
def test_mapping_is_unchanged_when_off(setting):
    expr, out = mapping(JANE, **setting)
    assert out == {'username': '42.123'}
    assert expr == mapping(JANE)[0] and 'familyName' not in expr


@pytest.mark.parametrize('name', UNUSABLE_NAMES)
def test_mapping_leaves_the_name_alone_without_both_parts(name):
    assert mapping({**JANE, 'name': name}, name_last_first=True)[1] == {'username': '42.123'}


class FakeAuthentik:
    def __init__(self):
        self.users, self.scim_users, self.writes = {}, [], []

    def add_user(self, pk, scim=JANE, from_source=True, attributes=None):
        self.users[pk] = {'pk': pk, 'username': f'u{pk}', 'name': 'Jane Doe', 'is_active': True,
                          'attributes': attributes or {}}
        if from_source:
            self.scim_users.append({'user': pk, 'attributes': scim})

    def list(self, url, headers, path):
        if path.startswith('sources/scim_users/'):
            return copy.deepcopy(self.scim_users)
        if path.startswith('core/users/?attributes='):
            return [copy.deepcopy(u) for u in self.users.values()
                    if (u['attributes'].get('idp_bridge') or {}).get('source') == SLUG]
        return []

    def json(self, url, headers, path, body=None, method='GET'):
        pk = int(path.split('/')[2])
        if method == 'PATCH':
            self.writes.append((pk, sorted(body)))
            self.users[pk].update(copy.deepcopy(body))
        return copy.deepcopy(self.users[pk])


def run(ak, **bridge):
    ns = app_ns.load(
        '_idp_bridge_reconcile', json=json, re=re, urllib=urllib, datetime=datetime,
        _w1_ak_ctx=lambda: ('http://ak', {}, {}),
        _idp_bridge_portal_lists=lambda: ([AGENCY], []),
        _idp_ak_list=ak.list, _idp_ak_json=ak.json,
        _idp_username_preview=lambda *a: '',
        _idp_ensure_property_mapping=lambda *a: (True, 'ok'),
        _idp_token_ambiguity=lambda *a: [],
        _idp_converge_usernames=lambda *a: {})
    return ns['_idp_bridge_reconcile'](SLUG, {'agency_suffix': '123', 'scim_source_slug': SLUG, **bridge})


def test_sync_sets_the_name_of_users_already_there_once():
    ak = FakeAuthentik()
    ak.add_user(1)
    status = run(ak, name_last_first=True)
    assert ak.users[1]['name'] == 'Doe, Jane' and status['names_set'] == 1
    assert ak.users[1]['attributes']['agency'] == '123'

    ak.writes.clear()
    again = run(ak, name_last_first=True)
    assert ak.writes == [] and again['names_set'] == 0


@pytest.mark.parametrize('setting', [{}, {'name_last_first': False}])
def test_sync_writes_no_name_when_off(setting):
    ak = FakeAuthentik()
    ak.add_user(1)
    status = run(ak, **setting)
    assert ak.users[1]['name'] == 'Jane Doe' and status['names_set'] == 0
    assert all('name' not in keys for _, keys in ak.writes)


@pytest.mark.parametrize('name', UNUSABLE_NAMES)
def test_sync_leaves_the_name_alone_without_both_parts(name):
    ak = FakeAuthentik()
    ak.add_user(1, scim={**JANE, 'name': name})
    assert run(ak, name_last_first=True)['names_set'] == 0
    assert ak.users[1]['name'] == 'Jane Doe'


def test_sync_skips_pinned_users_and_users_this_source_did_not_send():
    ak = FakeAuthentik()
    ak.add_user(1, attributes={'idp_bridge': {'pinned': True}})
    ak.add_user(2, from_source=False, attributes={'idp_bridge': {'source': SLUG}})
    assert run(ak, name_last_first=True)['names_set'] == 0
    assert [ak.users[p]['name'] for p in (1, 2)] == ['Jane Doe', 'Jane Doe']


@pytest.mark.parametrize('body,saved', [({}, True), ({'name_last_first': True}, True),
                                        ({'name_last_first': False}, False),
                                        ({'name_last_first': ''}, False)])
def test_save_and_status_keep_the_setting(body, saved):
    store = {'bridges': {SLUG: {'agency_suffix': '123', 'name_last_first': True}}}
    ns = app_ns.load(
        'idp_bridge_save_api', 'idp_bridge_status_api', re=re,
        request=types.SimpleNamespace(get_json=lambda **kw: {'slug': SLUG, **body}), jsonify=lambda d: d,
        threading=types.SimpleNamespace(Thread=lambda **kw: types.SimpleNamespace(start=lambda: None)),
        _idp_bridges_load=lambda: store, _idp_bridges_save=lambda cfg: None,
        _idp_bridge_portal_lists=lambda: ([], []))
    assert ns['idp_bridge_save_api']() == {'ok': True}
    assert ns['idp_bridge_status_api']()['bridges'][SLUG]['name_last_first'] is saved


def test_status_reports_off_for_a_bridge_without_the_setting():
    ns = app_ns.load(
        'idp_bridge_status_api', jsonify=lambda d: d, _idp_bridge_portal_lists=lambda: ([], []),
        _idp_bridges_load=lambda: {'bridges': {SLUG: {'agency_suffix': '123'}}})
    assert ns['idp_bridge_status_api']()['bridges'][SLUG]['name_last_first'] is False


@pytest.mark.parametrize('existing,expected', [(None, False), ({'name_last_first': True}, True)])
def test_connect_agency_again_keeps_the_setting(existing, expected):
    store = {'bridges': {'ac-scim': dict(existing)}} if existing else {'bridges': {}}
    installed = []
    ns = app_ns.load(
        'idp_bridge_create_api', re=re, json=json, urllib=urllib, datetime=datetime,
        request=types.SimpleNamespace(get_json=lambda **kw: {'agency_suffix': '123'}), jsonify=lambda d: d,
        threading=types.SimpleNamespace(Thread=lambda **kw: types.SimpleNamespace(start=lambda: None)),
        _w1_ak_ctx=lambda: ('http://ak', {}, {}),
        _idp_bridge_portal_lists=lambda: ([AGENCY], []),
        _idp_ak_json=lambda *a, **kw: {'slug': 'ac-scim'},
        _idp_token_ambiguity=lambda *a: [],
        _idp_ensure_property_mapping=lambda *a: (installed.append(a[4]), (True, 'ok'))[1],
        _get_authentik_base_url=lambda s: 'https://ak.test',
        _idp_bridges_load=lambda: copy.deepcopy(store),
        _idp_bridges_save=lambda cfg: store.update(cfg))
    assert ns['idp_bridge_create_api']()['ok'] is True
    assert installed[0]['name_last_first'] is expected
    assert store['bridges']['ac-scim']['name_last_first'] is expected


def test_page_has_the_option_and_saves_it():
    page = (app_ns.APP_PATH.parent / 'templates' / 'authentik.html').read_text(encoding='utf-8')
    assert 'id="idpb-lastfirst-' in page and 'name_last_first:!!(lfEl&&lfEl.checked)' in page
