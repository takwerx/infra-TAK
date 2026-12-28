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
"""TAK Portal 2.1.8 is a security release, and the update mail and the card must say so (ops #2018).

2.1.8 (Dec 9, 2026) stops agency admins changing Global Admins or raising their own rights, and
moves the image onto Node.js 26.15.0. TAK Portal publishes no GitHub advisory, so Guard Dog's
mail listed "TAK Portal: v2.1.7 → v2.1.8" as an ordinary update, and the card showed no red flag
because `takportal` was still `upstream_pending` for the 2026-12-09 Node.js release.

Red on dev: the first test (no `takportal` entry in KNOWN_SECURITY_RELEASES) and the card test
(`takportal` in `upstream_pending`). Green with the entry and with the key removed.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import test_node_security_ops296 as node_t  # noqa: E402
import test_update_email_modules_ops608 as mail_t  # noqa: E402

REASON = 'a flaw that let agency admins change Global Admins and raise their own rights'
REASON_219 = ('denial-of-service fixes in a library TAK Portal uses (protobufjs), and Live Map '
              "and Data Packages now limited to the user's own channels")
SUBJECT = '🔒 Security update pending on tak-prod-1 — update this machine'


def _info(installed, latest, update=True):
    return {'version': installed, 'update_available': update, 'latest': latest}


def test_2_1_7_to_2_1_8_is_a_security_update_in_the_mail():
    pending, unknown = mail_t._items({'takportal': _info('2.1.7', '2.1.8')})
    assert not unknown and len(pending) == 1
    p = pending[0]
    assert p['security'] == [f'Fixes {REASON} (fixed in v2.1.8)']
    assert p['identity'] == '2.1.8+security'
    r, sent, saved = mail_t._sweep(pending, {})
    assert r['emailed'] is True and len(sent) == 1
    subj, body = sent[0]
    assert subj == SUBJECT
    assert body.startswith('SECURITY UPDATE: you should update this machine (tak-prod-1).')
    assert body.count('  • TAK Portal: v2.1.7 → v2.1.8') == 1
    assert f'      Fixes {REASON} (fixed in v2.1.8)' in body
    assert 'Fix it from the infra-TAK console: TAK Portal page → Update.' in body
    assert saved[-1]['takportal'] == '2.1.8+security'


@pytest.mark.parametrize('installed', ['2.1.7', '2.1.0', '2.0.9', '1.4.9'])
def test_every_older_portal_is_flagged_when_the_signed_target_is_2_1_8(installed):
    pending, _ = mail_t._items({'takportal': _info(installed, '2.1.8')})
    assert pending[0]['security'] == [f'Fixes {REASON} (fixed in v2.1.8)']


def test_a_target_that_does_not_reach_2_1_8_is_not_flagged():
    # the signed file decides what a box is offered: a box offered 2.1.7 is not told it is a security fix
    pending, _ = mail_t._items({'takportal': _info('2.1.5', '2.1.7')})
    assert len(pending) == 1 and 'security' not in pending[0]
    assert pending[0]['identity'] == '2.1.7'
    r, sent, _ = mail_t._sweep(pending, {})
    assert sent[0][0] == '⬆ Update pending on tak-prod-1'


def test_a_portal_already_on_2_1_8_or_newer_is_quiet():
    assert mail_t._items({'takportal': _info('2.1.8', '2.1.8', update=False)})[0] == []
    assert mail_t._items({'takportal': _info('2.1.9', '2.1.9', update=False)})[0] == []
    # a later release still passes 2.1.8 for a box below it (and 2.1.9 is listed too: ops #2018)
    pending, _ = mail_t._items({'takportal': _info('2.1.7', '2.1.9')})
    assert pending[0]['security'] == [f'Fixes {REASON} (fixed in v2.1.8)',
                                      f'Fixes {REASON_219} (fixed in v2.1.9)']


def test_a_box_already_mailed_the_plain_update_gets_one_more_mail_marked_security():
    pending, _ = mail_t._items({'takportal': _info('2.1.7', '2.1.8')})
    r, sent, saved = mail_t._sweep(pending, {'takportal': '2.1.8'})   # mailed before this fix
    assert r['emailed'] is True and sent[0][0] == SUBJECT
    # and not again once the security mail went out
    r2, sent2, _ = mail_t._sweep(pending, saved[-1])
    assert r2['emailed'] is False and sent2 == []


def test_2_1_8_to_2_1_9_is_a_security_update_in_the_mail():
    # ops #2018 (lead, Fri Dec 11): TAK Portal 2.1.9 lists two security items; a box on 2.1.8 is told so
    pending, unknown = mail_t._items({'takportal': _info('2.1.8', '2.1.9')})
    assert not unknown and len(pending) == 1
    p = pending[0]
    assert p['security'] == [f'Fixes {REASON_219} (fixed in v2.1.9)']
    assert p['identity'] == '2.1.9+security'
    r, sent, saved = mail_t._sweep(pending, {})
    assert r['emailed'] is True and len(sent) == 1
    subj, body = sent[0]
    assert subj == SUBJECT
    assert body.startswith('SECURITY UPDATE: you should update this machine (tak-prod-1).')
    assert body.count('  • TAK Portal: v2.1.8 → v2.1.9') == 1
    assert f'      Fixes {REASON_219} (fixed in v2.1.9)' in body
    assert REASON not in body                       # the 2.1.8 flaw is already fixed on this box
    assert saved[-1]['takportal'] == '2.1.9+security'


def test_a_portal_on_2_1_9_gets_no_mail_and_a_box_mailed_2_1_8_is_mailed_again_for_2_1_9():
    assert mail_t._items({'takportal': _info('2.1.9', '2.1.9', update=False)})[0] == []
    # a box mailed "2.1.8+security" earlier is told again when 2.1.9 is on offer (new identity)
    pending, _ = mail_t._items({'takportal': _info('2.1.8', '2.1.9')})
    r, sent, _ = mail_t._sweep(pending, {'takportal': '2.1.8+security'})
    assert r['emailed'] is True and sent[0][0] == SUBJECT


def test_a_target_between_the_two_releases_flags_only_2_1_8():
    pending, _ = mail_t._items({'takportal': _info('2.1.7', '2.1.8')})
    assert pending[0]['security'] == [f'Fixes {REASON} (fixed in v2.1.8)']


def test_no_mail_when_tak_portal_is_not_installed():
    ns = mail_t._ns({'takportal': _info('2.1.7', '2.1.8')})
    ns['detect_modules'] = lambda: {'takportal': {'installed': False}}
    assert ns['_module_update_items'](set()) == []


def test_the_entry_has_the_table_shape():
    n = mail_t._ns({})
    e = [x for x in n['KNOWN_SECURITY_RELEASES'] if x['component'] == 'takportal']
    assert e == [{'component': 'takportal', 'fixed_in': '2.1.8', 'reason': REASON},
                 {'component': 'takportal', 'fixed_in': '2.1.9', 'reason': REASON_219}]
    assert n['_semver_tuple']('2.1.8') is not None


# ── the card: Node.js 26.15.0 ships in 2.1.8, so `takportal` is no longer upstream_pending ──

def test_a_portal_still_on_node_26_13_1_gets_the_red_card_flag_and_26_15_0_clears_it():
    n = node_t._ns({})
    on_271 = {'takportal': {'tak-portal': 'v26.13.1', 'tak-portal-worker': 'v26.13.1'}}
    gaps = n['_node_security_gaps'](on_271)
    assert sorted(gaps) == ['takportal']
    # ops #2377: 26.13.1 is below 26.15.1 too (CVE-2026-143945)
    assert n['_node_card_flag'](gaps['takportal']) == (
        'Security update: Node.js on this module is out of date (v26.13.1, CVE-2026-143941, '
        'CVE-2026-143945). Press Update.')
    # ops #2377: 2.1.8 (Node 26.15.0) is flagged for the JSON.parse flaw; 2.1.11 (Node 26.15.1) clears it
    on_218 = {'takportal': {'tak-portal': 'v26.15.0', 'tak-portal-worker': 'v26.15.0'}}
    gaps = n['_node_security_gaps'](on_218)
    assert n['_node_card_flag'](gaps['takportal']) == (
        'Security update: Node.js on this module is out of date (v26.15.0, CVE-2026-143945). '
        'Press Update.')
    on_2111 = {'takportal': {'tak-portal': 'v26.15.1', 'tak-portal-worker': 'v26.15.1'}}
    assert n['_node_security_gaps'](on_2111) == {}


def test_the_mail_for_a_portal_on_node_26_13_1_names_the_node_release_once():
    old = dict(node_t.FIXED, **{'tak-portal': 'v26.13.1', 'tak-portal-worker': 'v26.13.1'})
    r, sent, saved = node_t._sweep(old, {})
    assert r['emailed'] is True and len(sent) == 1
    subj, body = sent[0]
    assert subj == SUBJECT
    assert body.count('  • Node.js inside TAK Portal is out of date') == 1
    assert 'TAK Portal is running Node.js v26.13.1. Newer Node.js fixes CVE-2026-143941' in body
    # ops #2377: the identity names the JSON.parse release too, so the box is mailed once for both
    assert saved[-1] == {'node:takportal': 'node-CVE-2026-143941+CVE-2026-143945'}


def test_only_print_stays_pending_so_its_update_never_promises_a_fix_it_cannot_give():
    # ops #2351: Node-RED 4.1.20-22 ships Node 22.24.0, so `nodered` left upstream_pending.
    # CloudTAK print still has no rebuilt image.
    # ops #2377: pick the 2026-12-09 entry by id; a later entry (CVE-2026-143945) follows it
    dec = [r for r in node_t._ns({})['NODE_SECURITY_RELEASES'] if r['id'] == 'CVE-2026-143941'][0]
    assert dec['upstream_pending'] == ('cloudtak-print',)
