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
"""TAK UAS Log: who may open one instance, as one Authentik policy per application.

The policy is this module's own and shares nothing with ATLAS's: changing who may open
one never changes the other.

One policy holds the whole "administrators OR this instance's group". Two separate
bindings would mean the same under Authentik's `any` engine mode, but the Hardened
posture sets `all` (so that the MFA binding is required too), and there two bindings
mean "must be in both groups".

A policy is bound and read back before the binding it replaces is removed: Authentik
shows an application with no binding to every signed-in user.
"""
import json
import re
import urllib.error
import urllib.parse
import urllib.request

# app.py's boot converge (`_ensure_app_access_policies`) knows our bindings by this prefix,
# and must not add its admins-only binding beside them.
POLICY_PREFIX = 'TAK UAS Log access: '
ADMIN_GROUP = 'authentik Admins'
ALLOW_ADMINS_POLICY = 'Allow authentik Admins'
BINDING_ORDER = 0        # before the MFA binding (10)

_NAME_RE = re.compile(r'name=("(?:[^"\\]|\\.)*")')


class AccessError(RuntimeError):
    """The application could not be restricted. The caller must not publish it."""


class Api:
    """The few Authentik calls this module needs. `urlopen` is looked up per call so a
    test can replace it."""

    def __init__(self, url, token):
        self.url = url.rstrip('/')
        self.headers = {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}

    def call(self, path, data=None, method=None):
        req = urllib.request.Request(
            self.url + '/api/v3/' + path, headers=self.headers, method=method,
            data=json.dumps(data).encode() if data is not None else None)
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read().decode()
        return json.loads(body) if body else {}

    def results(self, path):
        return self.call(path).get('results', [])

    def find(self, path, field, value):
        """The row whose `field` is exactly `value`; Authentik's filters may match more."""
        rows = self.results('%s?%s=%s&page_size=100' % (path, field, urllib.parse.quote(value)))
        return next((r for r in rows if r.get(field) == value), None)


def policy_name(iid):
    return POLICY_PREFIX + iid


def build_expression(groups):
    return 'return ' + ' or '.join(
        'ak_is_group_member(request.user, name=%s)' % json.dumps(g) for g in groups)


def parse_groups(expression):
    return [json.loads(q) for q in _NAME_RE.findall(expression or '')]


def is_ours(expression):
    """False once somebody rewrote the expression by hand: it is then left alone."""
    return (expression or '') == build_expression(parse_groups(expression))


def _in_force(binding):
    return bool(binding.get('enabled', True)) and not binding.get('negate')


def is_access_binding(binding):
    name = (binding.get('policy_obj') or {}).get('name') or ''
    return name.startswith(POLICY_PREFIX) and _in_force(binding)


def stale_admins_bindings(bindings):
    """The in-force "Allow authentik Admins" bindings of an application that has its own
    access binding in force; none for any other application.

    That binding was bound by an earlier build or console start. Beside our policy it is
    one more requirement under the Hardened posture's `all` mode, and it turns every
    member of the instance's group away who is not an administrator (ops #2876). Our
    policy already admits the administrators, so nothing is lost by removing it.
    Nothing is returned unless our binding is in force in the same list: an application
    without one keeps the binding."""
    if not any(is_access_binding(b) for b in bindings):
        return []
    return [b for b in bindings
            if _in_force(b) and (b.get('policy_obj') or {}).get('name') == ALLOW_ADMINS_POLICY]


def admin_group(api):
    """Authentik's administrators, also when an operator renamed the group."""
    people = [g['name'] for g in api.results('core/groups/?page_size=200&include_users=false')
              if g.get('is_superuser') and g.get('name')
              # a service account's superuser group is never the people's group
              and not g['name'].startswith(('ATLAS certificate renewal', 'svc-'))]
    if ADMIN_GROUP in people or not people:
        return ADMIN_GROUP
    return people[0]


def ensure_group(api, name):
    """Make the group when it is missing. True when it was made."""
    if api.find('core/groups/', 'name', name):
        return False
    api.call('core/groups/', {'name': name, 'is_superuser': False}, method='POST')
    return True


def _bindings(api, app_pk):
    return api.results('policies/bindings/?target=%s&page_size=100' % app_pk)


def ensure(api, app_slug, iid, group, plog):
    """Restrict the application to administrators or `group`. Raises AccessError when it is
    not restricted afterwards. Groups an operator added to the policy are kept."""
    name = policy_name(iid)
    app_pk = api.call('core/applications/%s/' % app_slug)['pk']
    policy = api.find('policies/expression/', 'name', name)
    if policy and not is_ours(policy.get('expression')):
        raise AccessError('the policy "%s" was changed by hand in Authentik. Make it a plain list '
                          'of groups again, or delete it, then try again' % name)
    admins = admin_group(api)
    groups = [admins, group]
    for g in parse_groups(policy.get('expression')) if policy else []:
        # the old default name must not admit whoever makes a group with that name later
        if g not in groups and not (g == ADMIN_GROUP and admins != ADMIN_GROUP):
            groups.append(g)
    expression = build_expression(groups)
    if policy is None:
        policy = api.call('policies/expression/', {
            'name': name, 'expression': expression, 'execution_logging': False}, method='POST')
        plog('  ✓ Access policy "%s" created' % name)
    elif policy.get('expression') != expression:
        api.call('policies/expression/%s/' % policy['pk'], {'expression': expression}, method='PATCH')
        plog('  ✓ Access policy "%s" updated' % name)

    def ours(rows):
        return [b for b in rows if str(b.get('policy')) == str(policy['pk'])]

    rows = _bindings(api, app_pk)
    if ours(rows) and not any(_in_force(b) for b in ours(rows)):
        raise AccessError('the policy "%s" is switched off on this application in Authentik. '
                          'Enable its binding there, then try again' % name)
    if not ours(rows):
        api.call('policies/bindings/', {
            'target': app_pk, 'policy': policy['pk'], 'order': BINDING_ORDER,
            'negate': False, 'enabled': True, 'timeout': 30}, method='POST')
        rows = _bindings(api, app_pk)
        if not any(_in_force(b) for b in ours(rows)):
            raise AccessError('the policy "%s" did not stay on the application' % name)
    for b in stale_admins_bindings(rows):
        api.call('policies/bindings/%s/' % b['pk'], method='DELETE')
    plog('  ✓ Sign-in is limited to: ' + ', '.join(groups))
    return groups


def remove(api, app_slug, iid):
    """Delete the policy, but only once its application is gone: deleting a policy deletes
    its binding, and an application without one is open to every signed-in user."""
    policy = api.find('policies/expression/', 'name', policy_name(iid))
    if not policy:
        return False
    try:
        api.call('core/applications/%s/' % app_slug)
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    else:
        raise AccessError('the application is still in Authentik, so its access policy is kept')
    api.call('policies/expression/%s/' % policy['pk'], method='DELETE')
    return True
