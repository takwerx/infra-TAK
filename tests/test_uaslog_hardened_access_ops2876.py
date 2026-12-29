# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Michael Leckliter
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
"""Hardened must not lock the members of a TAK UAS Log group out of their site (ops #2876).

⚠️ **The reported failure** (ops #2727, three home boxes). With the Hardened posture applied only
authentik administrators could open TAK UAS Log. A member of the instance's group got "Permission
denied". The application held three bindings, and Hardened sets `policy_engine_mode=all`, where every
binding is a requirement:

    TAK UAS Log access: main   (order 0)   administrators OR the group
    Allow authentik Admins     (order 0)   administrators only   <- the one that must not be there
    infratak-require-mfa       (order 10)

The console's boot converge (`_ensure_app_access_policies`) already refused to ADD the admins binding
beside our access binding. It never REMOVED one an earlier build had left, and its "already bound"
test even counted that old binding as done. Standard mode (`any`) hid it: either policy passing is
enough. ATLAS has a swap for this (ops #919); TAK UAS Log had none.

Every test asks the customer's question, **who gets in?** `can_open` is Authentik's decision modelled
from its documented rule: `any` admits when one binding passes, `all` only when every one passes.
"""
import ast
import json
import pathlib
import re
import sys
import urllib.request

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))

from modules import uaslog_access as access  # noqa: E402
from test_atlas_agency_admins import FakeAuthentik  # noqa: E402

ALLOW = 'Allow authentik Admins'
MFA = 'infratak-require-mfa'
ADMINS = 'authentik Admins'
SLUG = 'tak-uas-log'
MAIN = 'tak-uas-log-main'
_MEMBER = re.compile(r'name=("(?:[^"\\]|\\.)*")')


def can_open(fake, mode, groups, mfa):
    """Would Authentik let this user into the application? See the module docstring."""
    live = [b for b in fake.bindings if b.get('enabled', True)]
    if not live:
        return True  # ⚠️ Authentik shows an unbound application to everyone.
    passed = []
    for b in sorted(live, key=lambda b: b.get('order', 0)):
        pol = (b.get('policy_obj') or {}).get('name')
        if pol == ALLOW:
            ok = ADMINS in groups
        elif pol == MFA:
            ok = mfa
        else:
            policy = next(p for p in fake.policies if p['pk'] == b['policy'])
            ok = any(json.loads(q) in groups for q in _MEMBER.findall(policy['expression']))
        passed.append(ok != bool(b.get('negate')))
    return all(passed) if mode == 'all' else any(passed)


def _binding(pk, policy, name, order, **extra):
    return dict({'pk': pk, 'policy': policy, 'group': None, 'order': order, 'enabled': True,
                 'negate': False, 'policy_obj': {'name': name}}, **extra)


def box(*, with_admins=True, with_mfa=True, **access_extra):
    """The state of the 10.5.2 T&E boxes: our access policy, an old admins binding, MFA."""
    policies = [{'pk': 'p-allow', 'name': ALLOW, 'expression': ''},
                {'pk': 'p-mfa', 'name': MFA, 'expression': ''},
                {'pk': 'p-main', 'name': access.policy_name('main'),
                 'expression': access.build_expression([ADMINS, MAIN])}]
    bindings = [_binding('b-main', 'p-main', access.policy_name('main'), 0, **access_extra)]
    if with_admins:
        bindings.append(_binding('b-allow', 'p-allow', ALLOW, 0))
    if with_mfa:
        bindings.append(_binding('b-mfa', 'p-mfa', MFA, 10))
    return ConvergeAuthentik(
        groups=[{'name': ADMINS, 'is_superuser': True, 'pk': 'g-root'}],
        apps={SLUG: {'pk': 'app-pk'}}, policies=policies, bindings=bindings)


class _Resp:
    def __init__(self, payload):
        self._p = json.dumps(payload).encode()

    def read(self):
        return self._p


class _Get:
    def __init__(self, url):
        self.full_url = url
        self.data = None
        self.method = 'GET'


class ConvergeAuthentik(FakeAuthentik):
    """The extra reads the boot converge makes, for one TAK UAS Log application."""

    def open(self, req, timeout=None):
        url = req.full_url
        if 'policies/all/' in url:
            return super().open(_Get(url.replace('policies/all/', 'policies/expression/')), timeout)
        if 'core/applications/?' in url:
            self.calls.append(('GET', url))
            return _Resp({'results': [{'pk': 'app-pk', 'slug': SLUG, 'name': 'TAK UAS Log',
                                       'provider': 7}]})
        if 'providers/ldap/' in url:
            self.calls.append(('GET', url))
            return _Resp({'results': []})
        return super().open(req, timeout)


_APP_SRC = (ROOT / 'app.py').read_text(encoding='utf-8')


def _converge():
    """`_ensure_app_access_policies`, cut out of app.py (which cannot be imported in a test)."""
    tree = ast.parse(_APP_SRC)
    src = next(ast.get_source_segment(_APP_SRC, n) for n in tree.body
               if isinstance(n, ast.FunctionDef) and n.name == '_ensure_app_access_policies')
    from modules import atlas_access
    ns = {'json': json, '_atlas_access': atlas_access, '_uaslog_access': access,
          'REMOTE_ASSIST_OIDC_SLUG': 'eud-remote-assist', 'W1_MFA_POLICY_NAME': MFA}
    exec(src, ns)
    return ns['_ensure_app_access_policies']


@pytest.fixture
def authentik(monkeypatch):
    def install(fake):
        monkeypatch.setattr(urllib.request, 'urlopen', fake.open)
        return fake
    return install


def run_converge(log=None):
    return _converge()('http://ak', {}, plog=log.append if log is not None else (lambda m: None))


# --------------------------------------------------------------------------- #
# Who gets in
# --------------------------------------------------------------------------- #

def test_a_group_member_who_is_not_an_administrator_gets_in_on_a_hardened_box(authentik):
    """⚠️ **The reported case.** Group member, MFA device, application in `all` mode. It was
    "Permission denied" on every box of ops #2727."""
    fake = authentik(box())
    assert not can_open(fake, 'all', {MAIN}, mfa=True), 'the box must start in the reported state'

    run_converge()

    assert can_open(fake, 'all', {MAIN}, mfa=True)


def test_administrators_still_get_in_and_strangers_do_not(authentik):
    fake = authentik(box())

    run_converge()

    assert can_open(fake, 'all', {ADMINS}, mfa=True)
    assert not can_open(fake, 'all', {'tak-uas-log-agency'}, mfa=True)   # the other site's group
    assert not can_open(fake, 'all', {'some-other-group'}, mfa=True)
    assert not can_open(fake, 'all', set(), mfa=True)


def test_the_mfa_requirement_is_not_weakened(authentik):
    """⚠️ Hardened means MFA: a member with no device is refused, and so is an administrator."""
    fake = authentik(box())

    run_converge()

    assert not can_open(fake, 'all', {MAIN}, mfa=False)
    assert not can_open(fake, 'all', {ADMINS}, mfa=False)
    assert any(b['pk'] == 'b-mfa' for b in fake.bindings)


def test_the_standard_posture_gives_the_same_answers(authentik):
    fake = authentik(box(with_mfa=False))

    run_converge()

    assert can_open(fake, 'any', {MAIN}, mfa=False)
    assert can_open(fake, 'any', {ADMINS}, mfa=False)
    assert not can_open(fake, 'any', {'some-other-group'}, mfa=False)
    assert not can_open(fake, 'any', set(), mfa=False)


# --------------------------------------------------------------------------- #
# What the converge does, and what it must not do
# --------------------------------------------------------------------------- #

def test_only_the_admins_binding_goes(authentik):
    fake = authentik(box())

    run_converge()

    assert sorted(b['policy_obj']['name'] for b in fake.bindings) == sorted(
        [access.policy_name('main'), MFA])


def test_a_second_run_changes_nothing(authentik):
    """It runs at every console start, so it has to settle."""
    fake = authentik(box())
    run_converge()
    before = json.dumps(fake.bindings, sort_keys=True)
    fake.posted.clear()
    fake.deleted.clear()

    run_converge()

    assert json.dumps(fake.bindings, sort_keys=True) == before
    assert not fake.posted and not fake.deleted


@pytest.mark.parametrize('switched_off', [{'enabled': False}, {'negate': True}])
def test_the_admins_binding_stays_while_our_binding_is_not_in_force(authentik, switched_off):
    """⚠️ Safety: Authentik shows an application with no working binding to every signed-in user.
    The admins binding goes only when our access binding is in force in the same list."""
    fake = authentik(box(**switched_off))

    run_converge()

    assert any(b['pk'] == 'b-allow' for b in fake.bindings)
    assert not can_open(fake, 'all', set(), mfa=True)


def test_an_application_with_no_access_binding_still_gets_the_admins_binding(authentik):
    """The default-deny is unchanged for every other application."""
    fake = box(with_admins=False)
    fake.bindings = [b for b in fake.bindings if b['pk'] == 'b-mfa']
    authentik(fake)

    run_converge()

    assert sorted(b['policy_obj']['name'] for b in fake.bindings) == sorted([ALLOW, MFA])
    assert not can_open(fake, 'all', {MAIN}, mfa=True)


def test_the_access_binding_is_never_removed(authentik):
    fake = authentik(box())

    run_converge()

    assert not any('b-main' in url for url in fake.deleted)
    assert any(b['pk'] == 'b-main' for b in fake.bindings)


def test_a_failed_removal_is_logged_and_does_not_stop_the_converge(authentik, monkeypatch):
    fake = authentik(box())
    real_open = fake.open

    def open_(req, timeout=None):
        if getattr(req, 'method', None) == 'DELETE':
            raise OSError('boom')
        return real_open(req, timeout)
    monkeypatch.setattr(urllib.request, 'urlopen', open_)
    logged = []

    assert run_converge(logged) is not None

    assert any('could not remove' in m for m in logged)
    assert any(b['pk'] == 'b-allow' for b in fake.bindings)   # still there: retried at the next start


# --------------------------------------------------------------------------- #
# The module's helper
# --------------------------------------------------------------------------- #

def test_the_helper_names_the_binding_only_beside_ours():
    ours = _binding('b1', 'p1', access.policy_name('main'), 0)
    admins = _binding('b2', 'p2', ALLOW, 0)
    mfa = _binding('b3', 'p3', MFA, 10)

    assert access.stale_admins_bindings([ours, admins, mfa]) == [admins]
    assert access.stale_admins_bindings([admins, mfa]) == []
    assert access.stale_admins_bindings([]) == []
    assert access.stale_admins_bindings([dict(ours, enabled=False), admins]) == []
    assert access.stale_admins_bindings([dict(ours, negate=True), admins]) == []
    assert access.stale_admins_bindings([ours, dict(admins, enabled=False)]) == []
