# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Identity Bridge: synced users who arrive with no group (ops #3090, infra-TAK #1384).

Entra ID Free cannot push groups. Those users were skipped, so they got no agency info and TAK Portal
offered no templates for them.
"""
import copy
import json
import re
import types
import urllib.parse
from datetime import datetime

import pytest

import app_ns

SLUG = 'acme-scim'
AGENCY = {'suffix': '123', 'name': 'ACME PD', 'groupPrefix': 'AC', 'color': 'Blue',
          'usernameTokenPlacement': 'suffix'}
TEMPLATES = [
    {'name': 'Baseline', 'agencySuffix': '123', 'role': 'Team Member', 'groups': ['tak_Main']},
    {'name': 'Command', 'agencySuffix': '123', 'role': 'HQ', 'groups': ['tak_Command']},
    {'name': 'Elsewhere', 'agencySuffix': '999', 'role': 'HQ', 'groups': ['tak_Command']},
]
AGENCY_ATTRS = {'agency': '123', 'agency_name': 'ACME PD', 'agency_abbreviation': 'AC',
                'agency_color': 'Blue'}


class FakeAuthentik:
    def __init__(self):
        self.users = {}
        self.groups = {10: {'pk': 10, 'name': 'tak_Main', 'users': []},
                       11: {'pk': 11, 'name': 'tak_Command', 'users': []},
                       20: {'pk': 20, 'name': 'AD-Command', 'users': []}}
        self.scim_users, self.scim_groups = [], [20]
        self.fail = []          # (method, path prefix) that raise
        self.writes = []

    def add_user(self, pk, from_source=True, active=True, attributes=None):
        self.users[pk] = {'pk': pk, 'username': f'u{pk}', 'is_active': active,
                          'attributes': attributes or {}}
        if from_source:
            self.scim_users.append(pk)

    def attrs(self, pk):
        return self.users[pk]['attributes']

    def channels(self, pk):
        return sorted(g['name'] for g in self.groups.values()
                      if g['name'].startswith('tak_') and pk in g['users'])

    def _check(self, method, path):
        if any(method == m and path.startswith(p) for m, p in self.fail):
            raise RuntimeError('HTTP 502')

    def list(self, url, headers, path):
        self._check('GET', path)
        if path.startswith('sources/scim_groups/'):
            return [{'group_obj': {'pk': g, 'name': self.groups[g]['name']}} for g in self.scim_groups]
        if path.startswith('sources/scim_users/'):
            return [{'user': pk} for pk in self.scim_users]
        if path.startswith('core/users/?attributes='):
            return [copy.deepcopy(u) for u in self.users.values()
                    if (u['attributes'].get('idp_bridge') or {}).get('source') == SLUG]
        name = urllib.parse.unquote(path.split('?name=')[1].split('&')[0])
        return [copy.deepcopy(g) for g in self.groups.values() if g['name'] == name]

    def json(self, url, headers, path, body=None, method='GET'):
        self._check(method, path)
        kind, pk = path.split('/')[1], int(path.split('/')[2])
        if method == 'GET':
            return copy.deepcopy((self.users if kind == 'users' else self.groups)[pk])
        self.writes.append((method, path))
        if method == 'PATCH':
            self.users[pk].update(copy.deepcopy(body))
        elif path.endswith('/add_user/'):
            self.groups[pk]['users'].append(body['pk'])
        else:
            self.groups[pk]['users'].remove(body['pk'])
        return {}


def run(ak, **bridge):
    ns = app_ns.load(
        '_idp_bridge_reconcile', json=json, re=re, urllib=urllib, datetime=datetime,
        _w1_ak_ctx=lambda: ('http://ak', {}, {}),
        _idp_bridge_portal_lists=lambda: ([AGENCY], TEMPLATES),
        _idp_ak_list=ak.list, _idp_ak_json=ak.json,
        _idp_username_preview=lambda *a: '',
        _idp_ensure_property_mapping=lambda *a: (True, 'ok'),
        _idp_token_ambiguity=lambda *a: [],
        _idp_converge_usernames=lambda *a: {pk: f'B{pk}' for pk in ak.scim_users})
    cfg = {'agency_suffix': '123', 'scim_source_slug': SLUG, 'map': {'AD-Command': 'Command'}}
    cfg.update(bridge)
    return ns['_idp_bridge_reconcile'](SLUG, cfg)


def test_user_with_no_group_gets_agency_info_and_no_channels():
    ak = FakeAuthentik()
    ak.add_user(1)
    status = run(ak)
    attrs = ak.attrs(1)
    assert {k: attrs.get(k) for k in AGENCY_ATTRS} == AGENCY_ATTRS
    assert attrs['badge_number'] == 'B1'
    assert 'current_template' not in attrs and 'role' not in attrs
    assert ak.channels(1) == []
    assert (status['no_group'], status['left_group'], status['changed']) == (1, 0, 1)
    assert not any('no longer' in w for w in status['warnings'])

    ak.writes.clear()
    again = run(ak)
    assert ak.writes == [] and (again['no_group'], again['changed']) == (1, 0)


@pytest.mark.parametrize('setting', [{}, {'no_group_template': ''}, {'no_group_template': None}])
def test_template_is_off_unless_set(setting):
    ak = FakeAuthentik()
    ak.add_user(1)
    run(ak, default_template='Baseline', **setting)
    assert ak.channels(1) == [] and ak.attrs(1)['agency'] == '123'


@pytest.mark.parametrize('existing', [{}, {'current_template': ''}])
def test_template_applied_once_then_admin_changes_stay(existing):
    ak = FakeAuthentik()
    ak.add_user(1, attributes=dict(existing))
    run(ak, no_group_template='Baseline')
    assert ak.channels(1) == ['tak_Main']
    assert ak.attrs(1)['current_template'] == 'Baseline' and ak.attrs(1)['role'] == 'Team Member'

    # A TAK Portal admin removes the channel and changes the role.
    ak.groups[10]['users'].remove(1)
    ak.attrs(1).update(current_template='Manual Group Selection', role='Medic')
    ak.writes.clear()
    run(ak, no_group_template='Baseline')
    assert ak.writes == [] and ak.channels(1) == []
    assert ak.attrs(1)['current_template'] == 'Manual Group Selection' and ak.attrs(1)['role'] == 'Medic'

    # Even a cleared template is not a second grant.
    del ak.attrs(1)['current_template']
    run(ak, no_group_template='Baseline')
    assert ak.channels(1) == []


@pytest.mark.parametrize('held', ['Command', 'Manual Group Selection'])
def test_user_who_already_has_a_template_keeps_it(held):
    ak = FakeAuthentik()
    ak.add_user(1, attributes={'current_template': held, 'role': 'HQ'})
    run(ak, no_group_template='Baseline')
    assert ak.channels(1) == [] and ak.attrs(1)['current_template'] == held


def test_template_turned_on_later_reaches_users_already_stamped():
    ak = FakeAuthentik()
    ak.add_user(1)
    run(ak)
    run(ak, no_group_template='Baseline')
    assert ak.channels(1) == ['tak_Main']


def test_group_arrives_later_then_leaves():
    ak = FakeAuthentik()
    ak.add_user(1)
    run(ak, no_group_template='Baseline')

    ak.groups[20]['users'].append(1)
    status = run(ak, no_group_template='Baseline')
    assert ak.channels(1) == ['tak_Command'] and ak.attrs(1)['current_template'] == 'Command'
    assert 'no_group' not in ak.attrs(1)['idp_bridge'] and status['no_group'] == 0

    ak.groups[20]['users'].remove(1)
    ak.writes.clear()
    status = run(ak, no_group_template='Baseline')
    assert ak.writes == [] and ak.channels(1) == ['tak_Command']
    assert (status['no_group'], status['left_group']) == (0, 1)


def test_user_who_lost_a_group_before_this_release_is_untouched():
    ak = FakeAuthentik()
    old = {'idp_bridge': {'source': SLUG, 'applied_template': 'Command'}}
    ak.add_user(1, attributes=copy.deepcopy(old))
    status = run(ak, no_group_template='Baseline')
    assert ak.writes == [] and ak.attrs(1) == old
    assert (status['no_group'], status['left_group']) == (0, 1)


@pytest.mark.parametrize('failing', [
    ('GET', 'sources/scim_groups/'), ('GET', 'core/groups/20/'), ('GET', 'sources/scim_users/')])
def test_a_failed_read_never_counts_as_no_group(failing):
    ak = FakeAuthentik()
    ak.add_user(1, attributes={'idp_bridge': {'source': SLUG, 'no_group': True}})
    ak.add_user(2)
    ak.fail = [failing]
    status = run(ak, no_group_template='Baseline')
    assert ak.writes == [] and status['no_group'] == 0


def test_user_not_pushed_by_this_source_is_not_touched():
    ak = FakeAuthentik()
    ak.add_user(1, from_source=False)
    run(ak, no_group_template='Baseline')
    assert ak.writes == []


def test_user_of_another_agency_is_left_alone():
    ak = FakeAuthentik()
    ak.add_user(1, attributes={'agency': '999'})
    status = run(ak, no_group_template='Baseline')
    assert ak.writes == [] and status['no_group'] == 0
    assert any('another agency' in w for w in status['warnings'])


def test_pinned_user_is_left_alone():
    ak = FakeAuthentik()
    ak.add_user(1, attributes={'idp_bridge': {'pinned': True}})
    run(ak, no_group_template='Baseline')
    assert ak.writes == []


def test_inactive_user_gets_agency_info_but_no_channels():
    ak = FakeAuthentik()
    ak.add_user(1, active=False)
    run(ak, no_group_template='Baseline')
    assert ak.attrs(1)['agency'] == '123' and ak.channels(1) == []


def test_template_colour_is_not_overwritten():
    ak = FakeAuthentik()
    ak.add_user(1, attributes={'agency': '123', 'agency_color': 'Red'})
    run(ak)
    assert ak.attrs(1)['agency_color'] == 'Red'


@pytest.mark.parametrize('name', ['Deleted', 'Elsewhere'])
def test_template_not_of_this_agency_gives_no_channels(name):
    ak = FakeAuthentik()
    ak.add_user(1)
    status = run(ak, no_group_template=name)
    assert ak.channels(1) == [] and ak.attrs(1)['agency'] == '123'
    assert any(name in w for w in status['warnings'])


def test_missing_template_group_is_retried():
    ak = FakeAuthentik()
    ak.add_user(1)
    main = ak.groups.pop(10)
    status = run(ak, no_group_template='Baseline')
    assert 'current_template' not in ak.attrs(1) and any('tak_Main' in w for w in status['warnings'])
    ak.groups[10] = main
    run(ak, no_group_template='Baseline')
    assert ak.channels(1) == ['tak_Main'] and ak.attrs(1)['current_template'] == 'Baseline'


def test_failed_channel_add_is_retried():
    ak = FakeAuthentik()
    ak.add_user(1)
    ak.fail = [('POST', 'core/groups/10/add_user/')]
    run(ak, no_group_template='Baseline')
    ak.fail = []
    run(ak, no_group_template='Baseline')
    assert ak.channels(1) == ['tak_Main'] and ak.attrs(1)['current_template'] == 'Baseline'


def test_setting_is_saved_and_reported():
    store = {'bridges': {SLUG: {'agency_suffix': '123'}}}
    body = {'slug': SLUG, 'no_group_template': '  Baseline  '}
    ns = app_ns.load(
        'idp_bridge_save_api', 'idp_bridge_status_api', re=re,
        request=types.SimpleNamespace(get_json=lambda **kw: body), jsonify=lambda d: d,
        threading=types.SimpleNamespace(Thread=lambda **kw: types.SimpleNamespace(start=lambda: None)),
        _idp_bridges_load=lambda: store, _idp_bridges_save=lambda cfg: None,
        _idp_bridge_portal_lists=lambda: ([], []))
    assert ns['idp_bridge_save_api']() == {'ok': True}
    assert ns['idp_bridge_status_api']()['bridges'][SLUG]['no_group_template'] == 'Baseline'
