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
"""A containerd security update is marked as a security update (ops #2814).

containerd lists ONE GitHub advisory for all its release branches, with one range per
branch: `>= 2.0.0, < 2.0.15, >= 2.3.0, < 2.3.9, >= 2.4.0, < 2.4.4`, and patched versions
`2.4.4, 2.3.9, 2.0.15`. The range parser read that as one AND of every bound, which no
version satisfies, so a box on containerd.io 2.4.3 was never told that 2.4.4 fixes
CVE-2026-156993 (high). The advisory rows below are copies of the live ones (Dec 28, 2026).
The functions are cut out of app.py and run with GitHub faked.
"""

import json
import pathlib
import re
import time
import urllib.request

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
PKG = 'github.com/containerd/containerd/v2'


def _cut(name):
    return re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M).group(0)


def _const(name):
    return re.search(rf'^{name} = .*?(?=^[^\s)\]}}])', APP, re.S | re.M).group(0)


def _ns():
    n = {'re': re, 'json': json, 'time': time, 'print': lambda *a, **k: None,
         '_MANAGED_PKG_IMPACT': []}
    src = '\n'.join([_const('THIRD_PARTY_ADVISORY_REPOS'), _const('_third_party_adv_cache'),
                     _const('_OS_INSTALL_HOW'), _const('_THIRD_PARTY_HOW')]
                    + [_cut(x) for x in ('_semver_tuple', '_version_in_range', '_gh_advisories',
                                         '_upstream_version', '_pkg_restart_impact',
                                         '_third_party_security_items')])
    exec(compile(src, 'app.py', 'exec'), n)
    return n


def _adv(ghsa, cve, sev, rng, patched, summary):
    return {'ghsa_id': ghsa, 'cve_id': cve, 'severity': sev, 'state': 'published',
            'summary': summary,
            'vulnerabilities': [{'package': {'ecosystem': 'go', 'name': PKG},
                                 'vulnerable_version_range': rng, 'patched_versions': patched}]}


LIVE = [
    _adv('GHSA-pg7v-24wh-2qrv', 'CVE-2026-156994', 'medium',
         '>= 2.0.13, < 2.0.15, >= 2.3.6, < 2.3.9, >= 2.4.0, < 2.4.4', '2.4.4, 2.3.9, 2.0.15',
         'excessive resource consumption when pulling an image with repetitive manifests'),
    _adv('GHSA-mg9q-2m7w-vv47', 'CVE-2026-156993', 'high',
         '>= 2.0.0, < 2.0.15, >= 2.3.0, < 2.3.9, >= 2.4.0, < 2.4.4', '2.4.4, 2.3.9, 2.0.15',
         'arbitrary host binary execution during container checkpoint restore'),
    _adv('GHSA-old1', 'CVE-2026-154490', 'medium',
         '>= 2.2.0, < 2.2.10, >= 2.3.0, < 2.3.7, >= 2.4.0, < 2.4.2', '2.2.10, 2.3.7, 2.4.2',
         'an older flaw, fixed in 2.4.2'),
    # the live critical row is written with no comma between the bounds of one branch
    _adv('GHSA-old2', 'CVE-2026-95837', 'critical',
         '>= 2.1.0 < 2.2.7,  >= 2.3.0 < 2.3.4', '>= 2.2.7, >= 2.3.4', 'an old critical flaw'),
]


class _Resp:
    def __init__(self, body):
        self._b = body

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def github(monkeypatch):
    monkeypatch.setattr(urllib.request, 'urlopen',
                        lambda req, timeout=None: _Resp(json.dumps(LIVE).encode()))


@pytest.mark.parametrize('ver, spec, want', [
    # the live containerd range: one clause per branch
    ('2.4.3', '>= 2.0.0, < 2.0.15, >= 2.3.0, < 2.3.9, >= 2.4.0, < 2.4.4', True),
    ('2.4.4', '>= 2.0.0, < 2.0.15, >= 2.3.0, < 2.3.9, >= 2.4.0, < 2.4.4', False),
    ('2.3.8', '>= 2.0.0, < 2.0.15, >= 2.3.0, < 2.3.9, >= 2.4.0, < 2.4.4', True),
    ('2.0.14', '>= 2.0.0, < 2.0.15, >= 2.3.0, < 2.3.9, >= 2.4.0, < 2.4.4', True),
    ('2.2.5', '>= 2.0.0, < 2.0.15, >= 2.3.0, < 2.3.9, >= 2.4.0, < 2.4.4', False),   # gap between branches
    ('2.5.0', '>= 2.0.0, < 2.0.15, >= 2.3.0, < 2.3.9, >= 2.4.0, < 2.4.4', False),
    # no comma between the two bounds of a branch
    ('2.2.5', '>= 2.1.0 < 2.2.7,  >= 2.3.0 < 2.3.4', True),
    ('2.3.4', '>= 2.1.0 < 2.2.7,  >= 2.3.0 < 2.3.4', False),
    # a branch that starts with an upper bound
    ('1.9.0', '< 2.0.15, >= 2.3.0, < 2.3.9', True),
    ('2.1.0', '< 2.0.15, >= 2.3.0, < 2.3.9', False),
    # what worked before still works
    ('13.49.0', '<= 13.49.0', True), ('1.1.0', '>= 1.0, < 1.2.3', True),
    ('1.2.3', '>= 1.0, < 1.2.3', False), ('1.5.0', '> 1.0, < 1.5', False),
    # never a guess
    ('2.4.3', 'all versions', None), ('2.4.3', '>= 2.4.0, < 2.4.x', None), ('2.4.3', '', None),
])
def test_version_in_range_reads_one_clause_per_branch(ver, spec, want):
    assert _ns()['_version_in_range'](ver, spec) is want


def test_advisories_for_a_containerd_update_are_found(github):
    n = _ns()
    got = n['_gh_advisories']('containerd/containerd', '2.4.3', '2.4.4', packages=(PKG,))
    assert [(a['id'], a['severity']) for a in got] == [('CVE-2026-156994', 'medium'),
                                                       ('CVE-2026-156993', 'high')]


def test_nothing_is_claimed_when_the_box_is_already_fixed_or_the_target_is_not(github):
    n = _ns()
    f = n['_gh_advisories']
    assert f('containerd/containerd', '2.4.4', '2.4.5', packages=(PKG,)) == []     # past every range
    # 2.4.3 does not fix the two Dec 22 flaws and 2.4.2 had already fixed the older one
    assert f('containerd/containerd', '2.4.2', '2.4.3', packages=(PKG,)) == []
    # a 2.3 box moving to 2.3.8 gets the older fix (2.3.7) but is still below 2.3.9
    assert [a['id'] for a in f('containerd/containerd', '2.3.6', '2.3.8', packages=(PKG,))
            ] == ['CVE-2026-154490']
    assert [a['id'] for a in f('containerd/containerd', '2.3.6', '2.3.9', packages=(PKG,))
            ][:2] == ['CVE-2026-156994', 'CVE-2026-156993']


def test_patched_list_with_a_operator_per_branch(github):
    n = _ns()
    # ">= 2.2.7, >= 2.3.4": a 2.2 target needs 2.2.7, a 2.3 target needs 2.3.4
    got = n['_gh_advisories']('containerd/containerd', '2.2.5', '2.2.8', packages=(PKG,))
    assert 'CVE-2026-95837' in [a['id'] for a in got]
    got = n['_gh_advisories']('containerd/containerd', '2.2.5', '2.2.6', packages=(PKG,))
    assert 'CVE-2026-95837' not in [a['id'] for a in got]


def test_containerd_io_update_is_a_security_item_but_not_patch_now(github):
    """The customer-facing result: a pending containerd.io 2.4.3 → 2.4.4 gives a `3p:` item
    (the ordinary security mail, once per version), high is not critical so no urgent repeat."""
    n = _ns()
    unknown = set()
    items = n['_third_party_security_items'](
        [{'name': 'containerd.io', 'old': '2.4.3-1~ubuntu.24.04~noble',
          'new': '2.4.4-1~ubuntu.24.04~noble'}], unknown, now=100.0)
    assert unknown == set() and len(items) == 1
    it = items[0]
    assert it['key'] == '3p:containerd.io' and it['patch_now'] is False
    assert it['identity'] == '2.4.4+security'
    assert any('CVE-2026-156993 (high)' in line for line in it['security'])
    assert 'Install updates' in it['how']
    # a box with nothing newer pending is not mailed
    assert n['_third_party_security_items']([], set(), now=100.0) == []
