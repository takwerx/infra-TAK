# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Ryan Fridlich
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
"""Who gets past Authentik to the MeshRelay dashboard.

app.py's real access converge runs here, with the module, against a fake Authentik that also decides
who may open an application: no binding = everyone, engine mode any / all, enabled and negate. The
fake evaluates the policy expression itself with a stand-in for ak_is_group_member. That Authentik
decides the same way is a box test. MeshRelay v4.23.0 and later get the wide rule (every active
person), older ones the narrow one (role groups); most tests run on both.
"""

import importlib.util
import io
import json
import pathlib
import sys
import types
import urllib.error
import urllib.parse
import urllib.request

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / 'tests'))

import app_ns  # noqa: E402  (app.py cannot be imported in a test; the shared loader, ops #2816)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


O = _load('test_meshrelay_oidc_shared', 'tests/test_meshrelay_oidc.py')
D, M, APP = O.D, O.M, O.D.APP

ADMINS = 'Allow authentik Admins'
MFA = 'infratak-require-mfa'
ADMIN = ['authentik Admins']
AGENCY_ADMIN = ['authentik-EXAMPLE-EX-AgencyAdmin', 'tak_EX']
DISPATCHER = ['meshrelay-ex-dispatch']
SUPER = ['meshrelay-super-admins']
ORDINARY = ['tak_EX', 'svc-meshrelay-directory', 'AgencyAdmin-EX']
LET_IN = (ADMIN, AGENCY_ADMIN, DISPATCHER, SUPER)
OLD, NEW = 'v4.22.0', 'v4.23.0'
both_rules = pytest.mark.parametrize('tag', [OLD, NEW])


class FakeAuthentik(O.FakeAuthentikOIDC):
    """The sign-on fake plus applications, policies and bindings. `apps` rows get a pk and an
    engine mode; `refuse` is a set of (method, path prefix) answered with HTTP 500."""

    def __init__(self):
        super().__init__()
        self.policies = {'P-adm': {'pk': 'P-adm', 'name': ADMINS,
                                   'expression': 'return ak_is_group_member(request.user, name="authentik Admins")'},
                         'P-mfa': {'pk': 'P-mfa', 'name': MFA, 'expression': 'return request.user.mfa'}}
        self.bindings, self.refuse = [], set()

    def add_app(self, slug, *policy_pks, mode='any'):
        self.apps[slug] = {'slug': slug, 'name': slug, 'provider': 1, 'policy_engine_mode': mode}
        for p in policy_pks:
            self.bind(slug, p)

    def bind(self, slug, policy_pk, **kw):
        self.bindings.append(dict({'pk': f'b{self._pk()}', 'target': 'pk-' + slug, 'policy': policy_pk,
                                   'enabled': True, 'negate': False}, **kw))

    def bound(self, slug):
        return sorted(self.policies[b['policy']]['name'] for b in self.bindings if b['target'] == 'pk-' + slug)

    def writes(self):
        return [c for c in self.calls if c[0] != 'GET']

    def admits(self, slug, groups, mfa=True, active=True, kind='internal'):
        def member(user, **q):
            (key, want), = q.items()
            return any({'name': g == want, 'name__endswith': g.endswith(want),
                        'name__startswith': g.startswith(want)}[key] for g in user.groups)

        request = types.SimpleNamespace(user=types.SimpleNamespace(groups=groups, mfa=mfa, is_active=active,
                                                                   type=kind))
        votes = []
        for b in self.bindings:
            if b['target'] == 'pk-' + slug and b['enabled']:
                ns = {'ak_is_group_member': member}
                body = self.policies[b['policy']]['expression'].replace('\n', '\n    ')
                exec('def rule(request):\n    ' + body, ns)
                votes.append(bool(ns['rule'](request)) != b['negate'])
        if not votes:
            return True
        return all(votes) if self.apps[slug]['policy_engine_mode'] == 'all' else any(votes)

    def __call__(self, path, method='GET', data=None):
        u = urllib.parse.urlsplit(path)
        p, q = u.path.strip('/'), dict(urllib.parse.parse_qsl(u.query))
        parts = p.split('/')
        if any(method == m and p.startswith(x) for m, x in self.refuse):
            self.calls.append((method, path))
            return 500, None
        if p == 'core/groups' and 'search' in q:
            return 200, {'results': [{'pk': 'g', 'name': 'authentik Admins'}]}
        if p == 'providers/ldap':
            return 200, {'results': []}
        if p == 'core/applications' and method == 'GET':
            return 200, {'results': [dict(a, pk='pk-' + s) for s, a in self.apps.items()]}
        if p == 'policies/bindings':
            self.calls.append((method, path))
            if method == 'POST':
                assert data['policy'] in self.policies
                self.bindings.append(dict(data, pk=f'b{self._pk()}'))
                return 201, {}
            return 200, {'results': [dict(b, policy_obj={'name': self.policies[b['policy']]['name']})
                                     for b in self.bindings
                                     if b['target'] == q.get('target', b['target'])
                                     and b['policy'] == q.get('policy', b['policy'])]}
        if parts[:2] == ['policies', 'bindings']:
            self.calls.append((method, path))
            self.bindings = [b for b in self.bindings if b['pk'] != parts[2]]
            return 204, None
        if parts[:2] in (['policies', 'all'], ['policies', 'expression']):
            self.calls.append((method, path))
            if method == 'POST':
                pk = f'P{self._pk()}'
                self.policies[pk] = dict(data, pk=pk)
                return 201, dict(self.policies[pk])
            if method == 'PATCH':
                self.policies[parts[2]].update(data)
                return 200, dict(self.policies[parts[2]])
            if method == 'DELETE':                       # its bindings go with it
                del self.policies[parts[2]]
                self.bindings = [b for b in self.bindings if b['policy'] != parts[2]]
                return 204, None
            return 200, {'results': [dict(x) for x in self.policies.values()
                                     if x['name'] == q.get('name', q.get('search'))]}
        if method == 'POST' and p == 'core/applications':
            data = dict(data, policy_engine_mode='any')
        if method == 'DELETE' and parts[:2] == ['core', 'applications']:
            self.bindings = [b for b in self.bindings if b['target'] != 'pk-' + parts[2]]
        return super().__call__(path, method, data)

    def urlopen(self, req, timeout=None):
        st, data = self(req.full_url.split('/api/v3/')[1], req.get_method(),
                        json.loads(req.data) if req.data else None)
        if st >= 400:
            raise urllib.error.HTTPError(req.full_url, st, 'refused', {}, io.BytesIO(b''))
        r = io.BytesIO(b'' if data is None else json.dumps(data).encode())
        r.status = st
        return r


def _converge(ak, tag=NEW, settings=None):
    """app.py's _ensure_app_access_policies, cut out of app.py, against the fake."""
    if settings is None:
        settings = {'meshrelay': {'tag': tag}}
    none = types.SimpleNamespace(is_access_binding=lambda b: False, stale_admins_bindings=lambda b: [])
    ns = app_ns.load('_ensure_app_access_policies', json=json, W1_MFA_POLICY_NAME=MFA,
                     REMOTE_ASSIST_OIDC_SLUG='remote-assist-oidc', _atlas_access=none, _uaslog_access=none,
                     _portal_enabled=lambda: False, mod_registry=types.SimpleNamespace(meshrelay=M),
                     load_settings=lambda: settings)
    logs = []
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(urllib.request, 'urlopen', ak.urlopen)
        ok = ns['_ensure_app_access_policies']('http://ak', {}, logs.append)
    return ok, logs


def _gate_is_right(ak, tag=NEW):
    assert all(ak.admits('meshrelay', g) for g in LET_IN)
    for groups in (ORDINARY, []):
        assert ak.admits('meshrelay', groups) is (tag == NEW)
        assert not ak.admits('meshrelay', groups, active=False)
        for kind in ('service_account', 'internal_service_account', 'external'):
            assert not ak.admits('meshrelay', groups, kind=kind)


# ── the console's converge ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('start', [(), ('P-adm',)], ids=['no binding yet', 'admins only'])
@both_rules
def test_the_gate_admits_the_people_the_installed_version_can_sort_out(start, tag):
    ak = FakeAuthentik()
    ak.add_app('meshrelay', *start)
    assert ak.admits('meshrelay', AGENCY_ADMIN) is (not start)
    ok, logs = _converge(ak, tag)
    assert ok is True, logs
    assert ak.bound('meshrelay') == [M.ACCESS_POLICY, ADMINS]
    assert ak.apps['meshrelay']['policy_engine_mode'] == 'any'
    _gate_is_right(ak, tag)


@pytest.mark.parametrize('tag,wide', [('v4.23.0', True), ('v4.23.1', True), ('v5.0.0', True), ('v4.22.9', False),
                                      ('v4.9.0', False), ('', False), (None, False), ('not a version', False)])
def test_only_a_known_version_from_v4230_on_opens_the_gate_to_everyone(tag, wide):
    assert M.access_for_everyone(tag) is wide


def test_the_two_plain_expressions_are_the_ones_checked_on_a_real_authentik():
    assert M.ACCESS_EXPRESSION == 'return request.user.is_active and request.user.type == "internal"'
    assert M.ACCESS_EXPRESSION_GROUPS == HAND_MADE


@pytest.mark.parametrize('mode', ['any', 'all'])
def test_the_expression_follows_the_version_in_place_up_and_down(mode):
    ak = FakeAuthentik()
    ak.add_app('meshrelay', 'P-adm', mode=mode)
    _converge(ak, OLD)
    _gate_is_right(ak, OLD)
    bindings = json.dumps(ak.bindings)
    pk = next(p['pk'] for p in ak.policies.values() if p['name'] == M.ACCESS_POLICY)
    for tag in (NEW, OLD):
        ak.calls.clear()
        assert _converge(ak, tag)[0] is True
        assert ak.writes() == [('PATCH', f'policies/expression/{pk}/')]
        assert json.dumps(ak.bindings) == bindings
        _gate_is_right(ak, tag)
        ak.calls.clear()
        assert _converge(ak, tag)[0] is True and ak.writes() == []


def test_a_hardened_box_keeps_an_administrator_whose_account_is_not_internal():
    ak = FakeAuthentik()
    ak.add_app('meshrelay', 'P-adm', mode='all')
    _converge(ak)
    assert ak.admits('meshrelay', ADMIN, kind='external') and not ak.admits('meshrelay', ORDINARY, kind='external')


HAND_MADE = ('return (\n'
             '    ak_is_group_member(request.user, name__endswith="-AgencyAdmin")\n'
             '    or ak_is_group_member(request.user, name__startswith="meshrelay-")\n'
             ')')


def _hand_made(ak, expression=HAND_MADE):
    """A box where an operator already made the policy and bound it beside the admins one."""
    ak.policies['P-hand'] = {'pk': 'P-hand', 'name': 'Allow MeshRelay roles', 'expression': expression}
    if 'meshrelay' not in ak.apps:
        ak.add_app('meshrelay')
    ak.bindings = [b for b in ak.bindings if b['target'] != 'pk-meshrelay']
    ak.bind('meshrelay', 'P-adm', order=0)
    ak.bind('meshrelay', 'P-hand', order=10)


def test_a_policy_and_binding_made_by_hand_are_adopted_and_nothing_changes():
    ak = FakeAuthentik()
    _hand_made(ak)
    ak.add_app(M.OIDC_SLUG)
    before = json.dumps([ak.policies, ak.bindings, ak.apps], sort_keys=True)
    ok, logs = _converge(ak, OLD)
    assert ok is True, logs
    assert ak.writes() == []
    assert json.dumps([ak.policies, ak.bindings, ak.apps], sort_keys=True) == before
    assert ak.bound(M.OIDC_SLUG) == []
    _gate_is_right(ak, OLD)


@pytest.mark.parametrize('expression', [HAND_MADE, 'return ak_is_group_member(request.user, name="other")'])
def test_an_adopted_policy_with_another_expression_is_updated_not_doubled(expression):
    ak = FakeAuthentik()
    _hand_made(ak, expression)
    assert _converge(ak)[0] is True
    assert [m for m, _ in ak.writes()] == ['PATCH']
    assert [p['pk'] for p in ak.policies.values() if p['name'] == M.ACCESS_POLICY] == ['P-hand']
    _gate_is_right(ak)


@both_rules
def test_a_second_run_writes_nothing(tag):
    ak = FakeAuthentik()
    ak.add_app('meshrelay', 'P-adm')
    _converge(ak, tag)
    ak.calls.clear()
    assert _converge(ak, tag)[0] is True
    assert ak.writes() == []
    _gate_is_right(ak, tag)


@both_rules
def test_a_hardened_box_keeps_mfa_and_its_engine_mode(tag):
    """Under `all` two bindings mean "both": administrators only at best, nobody with the group rule."""
    ak = FakeAuthentik()
    ak.add_app('meshrelay', 'P-adm', 'P-mfa', mode='all')
    assert _converge(ak, tag)[0] is True
    assert ak.apps['meshrelay']['policy_engine_mode'] == 'all'
    assert ak.bound('meshrelay') == [M.ACCESS_POLICY, MFA]
    _gate_is_right(ak, tag)
    assert not any(ak.admits('meshrelay', g, mfa=False) for g in LET_IN + (ORDINARY,))


@both_rules
def test_switching_the_hardened_posture_on_and_off_after_the_two_bindings(tag):
    ak = FakeAuthentik()
    _hand_made(ak)
    ak.apps['meshrelay']['policy_engine_mode'] = 'all'
    ak.bind('meshrelay', 'P-mfa')
    assert not any(ak.admits('meshrelay', g) for g in LET_IN)          # what the refit is for
    assert _converge(ak, tag)[0] is True
    assert ak.bound('meshrelay') == [M.ACCESS_POLICY, MFA]
    _gate_is_right(ak, tag)
    ak.calls.clear()
    assert _converge(ak, tag)[0] is True and ak.writes() == []
    ak.apps['meshrelay']['policy_engine_mode'] = 'any'                 # what the revert does
    ak.bindings = [b for b in ak.bindings if b['policy'] != 'P-mfa']
    _gate_is_right(ak, tag)
    assert _converge(ak, tag)[0] is True
    assert ak.bound('meshrelay') == [M.ACCESS_POLICY, ADMINS]
    _gate_is_right(ak, tag)
    ak.calls.clear()
    assert _converge(ak, tag)[0] is True and ak.writes() == []


def test_the_hardening_steps_refit_the_gate_once_the_engine_mode_is_all():
    for fn in ('_w1_apply_mfa', '_w1_reassert_app_mfa'):
        body = APP[APP.index(f'def {fn}('):]
        body = body[:body.index('\ndef ', 10)]
        hook = body.index("if slug == 'meshrelay':")
        assert body.index("{'policy_engine_mode': 'all'}") < hook
        assert '_ensure_app_access_policies(ak_url, ak_headers' in body[hook:hook + 250]


def test_on_a_hardened_box_the_new_binding_is_there_before_the_old_one_goes():
    ak = FakeAuthentik()
    ak.add_app('meshrelay', 'P-adm', mode='all')
    _converge(ak)
    writes = [(m, p.split('/')[1]) for m, p in ak.writes()]
    assert writes == [('POST', 'expression'), ('POST', 'bindings'), ('DELETE', 'bindings')]


@pytest.mark.parametrize('refuse', [('POST', 'policies/expression'), ('GET', 'policies/expression')])
def test_when_authentik_refuses_the_app_ends_up_admins_only_and_the_run_reports_it(refuse):
    ak = FakeAuthentik()
    ak.add_app('meshrelay')
    ak.refuse = {refuse}
    ok, logs = _converge(ak)
    assert ok is False and any('could NOT set' in m for m in logs)
    assert ak.bound('meshrelay') == [ADMINS]
    assert ak.admits('meshrelay', ADMIN) and not ak.admits('meshrelay', AGENCY_ADMIN)


def test_a_changed_expression_is_put_back():
    ak = FakeAuthentik()
    ak.add_app('meshrelay')
    _converge(ak)
    next(p for p in ak.policies.values() if p['name'] == M.ACCESS_POLICY)['expression'] = 'return True'
    assert ak.admits('meshrelay', ORDINARY, active=False)
    assert _converge(ak)[0] is True
    _gate_is_right(ak)


def test_a_binding_switched_off_by_hand_leaves_the_app_admins_only():
    ak = FakeAuthentik()
    ak.add_app('meshrelay')
    _converge(ak)
    next(b for b in ak.bindings if ak.policies[b['policy']]['name'] == M.ACCESS_POLICY)['enabled'] = False
    assert _converge(ak)[0] is True
    assert ak.bound('meshrelay') == [M.ACCESS_POLICY, ADMINS]
    assert ak.admits('meshrelay', ADMIN) and not ak.admits('meshrelay', AGENCY_ADMIN)


OFF = {'meshrelay': {'tag': NEW}, M.ACCESS_AUTO_KEY: False}


def test_the_switch_off_puts_the_admins_policy_back_and_removes_ours():
    ak = FakeAuthentik()
    ak.add_app('meshrelay', mode='all')
    _converge(ak)
    ak.calls.clear()
    assert _converge(ak, settings=OFF)[0] is True
    assert ak.bound('meshrelay') == [ADMINS]
    assert M.ACCESS_POLICY not in [p['name'] for p in ak.policies.values()]
    assert [(m, p.split('/')[1]) for m, p in ak.writes()][:2] == [('POST', 'bindings'), ('DELETE', 'bindings')]
    ak.calls.clear()
    assert _converge(ak, settings=OFF)[0] is True and ak.writes() == []


@pytest.mark.parametrize('start', [(), ('P-adm',)], ids=['no binding', 'admins only from an older console'])
def test_the_sign_on_application_is_never_narrowed(start):
    """meshrelay-oidc stays without a binding: the policy as its only binding would turn away the
    ordinary users who sign in on the phone setup page."""
    ak = FakeAuthentik()
    ak.add_app('meshrelay')
    ak.add_app(M.OIDC_SLUG, *start)
    assert _converge(ak)[0] is True
    assert ak.bound(M.OIDC_SLUG) == []
    assert all(ak.admits(M.OIDC_SLUG, g) for g in LET_IN + (ORDINARY,))


def test_other_applications_stay_admins_only():
    ak = FakeAuthentik()
    ak.add_app('meshrelay')
    ak.add_app('node-red')
    _converge(ak)
    assert ak.bound('node-red') == [ADMINS]


# ── Deploy, Update, Uninstall ────────────────────────────────────────────────────────────────

@pytest.fixture
def box(monkeypatch):
    web = D._pin(monkeypatch)
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    monkeypatch.setattr(M, 'time', types.SimpleNamespace(sleep=lambda s: None))
    monkeypatch.setattr(M, '_selinux_enforcing', lambda: False)
    b = O.OrgBox(web, ak=FakeAuthentik())
    plain = b.ctx

    def ctx():
        def app(*a, **k):
            if 'meshrelay' not in b.ak.apps:
                b.ak.add_app('meshrelay')
            return True

        def deregister(s, slug, name, plog=None):
            b.ak(f'core/applications/{slug}/', 'DELETE')
            return True

        c = plain()
        c.update(_ensure_authentik_meshrelay_app=app, _deregister_authentik_proxy_app=deregister,
                 _ensure_app_access_policies=lambda url, headers, plog=None: _converge(b.ak, settings=b.settings)[0])
        return c

    b.ctx = ctx
    return b


@both_rules
def test_deploy_sets_the_gate_without_a_console_restart(box, monkeypatch, tag):
    D._pin(monkeypatch, tag, box.web)
    D._deploy(box)
    _gate_is_right(box.ak, tag)
    assert box.ak.bound(M.OIDC_SLUG) == []
    D._deploy(box)
    assert box.ak.bound('meshrelay') == [M.ACCESS_POLICY, ADMINS]


@both_rules
def test_update_sets_the_gate_on_a_box_that_was_admins_only(box, monkeypatch, tag):
    D._pin(monkeypatch, 'v4.15.0', box.web)
    D._deploy(box)
    box.ak.bindings = []
    box.ak.bind('meshrelay', 'P-adm')
    D._pin(monkeypatch, tag, box.web)
    r = M.update(box.ctx(), plog=lambda m: None)
    assert r.get('success'), r
    _gate_is_right(box.ak, tag)


def test_update_across_v4230_widens_the_gate_and_rollback_narrows_it_again(box, monkeypatch):
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    D._pin(monkeypatch, OLD, box.web)
    D._deploy(box)
    _gate_is_right(box.ak, OLD)
    D._pin(monkeypatch, NEW, box.web)
    r = M.update(box.ctx(), plog=lambda m: None)
    assert r.get('success'), r
    _gate_is_right(box.ak, NEW)
    M.rollback(box.ctx(), plog=lambda m: None)
    assert box.settings['meshrelay']['tag'] == OLD
    _gate_is_right(box.ak, OLD)
    assert [p['name'] for p in box.ak.policies.values()].count(M.ACCESS_POLICY) == 1
    assert box.ak.bound(M.OIDC_SLUG) == []


@pytest.mark.parametrize('mode', ['any', 'all'])
def test_rollback_with_no_recorded_previous_narrows_the_gate_without_a_console_restart(box, monkeypatch, mode):
    """Nothing says which version the backup holds, so the gate falls back to the role groups. An
    Update opens it again."""
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    D._pin(monkeypatch, NEW, box.web)
    D._deploy(box)
    box.ak.apps['meshrelay']['policy_engine_mode'] = mode
    _converge(box.ak, settings=box.settings)
    _gate_is_right(box.ak, NEW)
    assert 'previous' not in box.settings['meshrelay']
    M.rollback(box.ctx(), plog=lambda m: None)
    assert box.settings['meshrelay']['tag'] == M.UNKNOWN_TAG
    _gate_is_right(box.ak, M.UNKNOWN_TAG)
    assert M.update(box.ctx(), plog=lambda m: None).get('success')
    _gate_is_right(box.ak, NEW)


def test_a_failed_update_leaves_the_gate_of_the_running_version(box, monkeypatch):
    """The box went v4.22.0 -> v4.23.0, then an Update to a newer one fails and is put back. It runs
    v4.23.0, so the gate stays wide."""
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    D._pin(monkeypatch, OLD, box.web)
    D._deploy(box)
    D._pin(monkeypatch, NEW, box.web)
    assert M.update(box.ctx(), plog=lambda m: None).get('success')
    assert box.settings['meshrelay']['previous'] == OLD
    D._pin(monkeypatch, 'v4.24.0', box.web)
    monkeypatch.setattr(M, 'health', lambda ctx: (False, 'no answer'))
    assert not M.update(box.ctx(), plog=lambda m: None).get('success')
    assert box.settings['meshrelay']['tag'] == NEW
    _gate_is_right(box.ak, NEW)


def test_update_changes_no_access_object_where_the_policy_was_made_by_hand(box, monkeypatch):
    D._pin(monkeypatch, 'v4.16.0', box.web)
    D._deploy(box)
    box.ak.policies = {k: p for k, p in box.ak.policies.items() if p['name'] != M.ACCESS_POLICY}
    _hand_made(box.ak)
    before = json.dumps([box.ak.policies, box.ak.bindings, box.ak.apps], sort_keys=True)
    box.ak.calls.clear()
    D._pin(monkeypatch, 'v4.17.0', box.web)
    r = M.update(box.ctx(), plog=lambda m: None)
    assert r.get('success'), r
    assert [c for c in box.ak.writes() if 'policies/' in c[1]] == []
    assert json.dumps([box.ak.policies, box.ak.bindings, box.ak.apps], sort_keys=True) == before
    assert box.ak.bound(M.OIDC_SLUG) == []


def test_a_failing_access_step_does_not_fail_the_deploy(box):
    ctx = box.ctx()

    def boom(*a, **k):
        raise RuntimeError('no answer')

    box.ctx = lambda: dict(ctx, _ensure_app_access_policies=boom)
    D._deploy(box)
    assert any('Access policies not checked' in m for m in D._log())


def test_uninstall_removes_the_binding_and_the_policy(box):
    D._deploy(box)
    r = M.uninstall(box.ctx(), {}, {})
    assert r['success'] and any("'Allow MeshRelay roles' removed" in s for s in r['steps'])
    assert box.ak.bindings == [] and M.ACCESS_POLICY not in [p['name'] for p in box.ak.policies.values()]


def test_uninstall_keeps_the_policy_while_something_else_uses_it(box):
    D._deploy(box)
    pk = next(p['pk'] for p in box.ak.policies.values() if p['name'] == M.ACCESS_POLICY)
    box.ak.add_app('other', pk)
    r = M.uninstall(box.ctx(), {}, {})
    assert r['success'] and box.ak.bound('other') == [M.ACCESS_POLICY]


def test_uninstall_never_opens_an_application_that_could_not_be_removed(box):
    D._deploy(box)
    box.ak.refuse = {('DELETE', 'core/applications/meshrelay')}
    r = M.uninstall(box.ctx(), {}, {})
    assert r['success'] and any('kept: its application is still' in s for s in r['steps'])
    _gate_is_right(box.ak, OLD)


def test_the_console_hands_the_converge_to_the_module():
    assert "'_ensure_app_access_policies': _ensure_app_access_policies," in APP
    src = (REPO / 'modules/meshrelay.py').read_text(encoding='utf-8')
    assert 'ACCESS_AUTO_KEY,' in src[src.index("'settings_keys':"):][:300]
