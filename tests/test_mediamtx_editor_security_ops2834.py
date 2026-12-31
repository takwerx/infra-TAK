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
"""The Guard Dog "Update pending" mail marks MediaMTX web editor 2.1.29 as a security update
(ops #2834).

The web editor has no GitHub advisory list, so the mail showed an editor update as an ordinary
update. KNOWN_SECURITY_RELEASES now has a row for it. The row uses component `mediamtx`: that is
the module key the mail code asks with, for the MediaMTX binary and for the web editor. The
binary has 1.x versions, so the row (2.1.29) never matches a binary update. The row does nothing
until web editor 2.1.29 or newer is on offer.

Red on the base branch: every test that expects the security flag, and the two table tests (no
`mediamtx` row there). Green with the row.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import app_ns  # noqa: E402
import test_update_email_editor_notes_ops2953 as notes_t  # noqa: E402
import test_update_email_modules_ops608 as mail_t  # noqa: E402

REASON = "the web editor's access levels and limits, and how it shows page text"
LINE = f'Fixes {REASON} (fixed in v2.1.29)'
SUBJECT = '🔒 Security update pending on tak-prod-1 — update this machine'
PLAIN_SUBJECT = '⬆ Update pending on tak-prod-1'


def _info(editor=('2.1.29', '2.1.29'), binary=('1.22.1', '1.22.1')):
    """What the MediaMTX card reads. `editor` and `binary` are (installed, newest)."""
    b_up, e_up = binary[0] != binary[1], editor[0] != editor[1]
    return {'version': binary[0], 'latest': binary[1], 'binary_update_available': b_up,
            'update_available': b_up or e_up, 'editor_version': editor[0],
            'editor_latest': editor[1], 'editor_update_available': e_up}


def _pending(**kw):
    pending, unknown = mail_t._items({'mediamtx': _info(**kw)})
    assert not unknown
    return pending


def _mediamtx_rows(ns):
    return [e for e in ns['KNOWN_SECURITY_RELEASES'] if e['component'] == 'mediamtx']


# ── the web editor update is a security update ───────────────────────────────

def test_editor_2_1_28_to_2_1_29_is_a_security_update_in_the_mail():
    pending = _pending(editor=('2.1.28', '2.1.29'))
    assert [p['key'] for p in pending] == ['mediamtx-editor']
    p = pending[0]
    assert p['security'] == [LINE]
    assert p['identity'] == '2.1.29+security'
    r, sent, saved = mail_t._sweep(pending, {})
    assert r['emailed'] is True and len(sent) == 1
    subj, body = sent[0]
    assert subj == SUBJECT
    assert body.startswith('SECURITY UPDATE: you should update this machine (tak-prod-1).')
    assert body.count('  • MediaMTX web editor: v2.1.28 → v2.1.29') == 1
    assert f'      {LINE}' in body
    assert 'Fix it from the infra-TAK console: MediaMTX page → open the web editor' in body
    assert '→ System → Versions → Update Web Editor.' in body
    assert saved[-1]['mediamtx-editor'] == '2.1.29+security'


@pytest.mark.parametrize('installed', ['2.1.28', '2.1.26', '2.1.0', '2.0.9', '1.4.0'])
@pytest.mark.parametrize('newest', ['2.1.29', '2.1.30', '2.2.0', '3.0.0'])
def test_every_older_editor_is_flagged_when_the_offer_reaches_2_1_29(installed, newest):
    p = _pending(editor=(installed, newest))[0]
    assert p['security'] == [LINE] and p['identity'] == newest + '+security'


def test_an_offer_below_2_1_29_is_not_flagged():
    pending = _pending(editor=('2.1.26', '2.1.28'))
    assert len(pending) == 1 and 'security' not in pending[0]
    assert pending[0]['identity'] == '2.1.28'
    _, sent, _ = mail_t._sweep(pending, {})
    assert sent[0][0] == PLAIN_SUBJECT


def test_an_editor_on_2_1_29_or_newer_is_not_flagged():
    assert _pending(editor=('2.1.29', '2.1.29')) == []
    later = _pending(editor=('2.1.29', '2.1.30'))
    assert len(later) == 1 and 'security' not in later[0] and later[0]['identity'] == '2.1.30'


def test_a_box_already_mailed_the_plain_update_gets_one_more_mail_marked_security():
    pending = _pending(editor=('2.1.28', '2.1.29'))
    r, sent, saved = mail_t._sweep(pending, {'mediamtx-editor': '2.1.29'})   # mailed before the row
    assert r['emailed'] is True and sent[0][0] == SUBJECT
    r2, sent2, _ = mail_t._sweep(pending, saved[-1])                         # and not again
    assert r2['emailed'] is False and sent2 == []


def test_no_mail_when_mediamtx_is_not_installed():
    ns = mail_t._ns({'mediamtx': _info(editor=('2.1.28', '2.1.29'))})
    ns['detect_modules'] = lambda: {'mediamtx': {'installed': False}}
    assert ns['_module_update_items'](set()) == []


# ── the MediaMTX binary uses the same component and must not match ───────────

@pytest.mark.parametrize('installed,newest', [('1.20.0', '1.21.3'), ('1.22.1', '1.23.0'),
                                              ('1.9.3', '1.99.99'), ('0.23.8', '1.22.1')])
def test_a_1_x_binary_update_is_not_a_security_update(installed, newest):
    pending = _pending(binary=(installed, newest))
    assert [p['key'] for p in pending] == ['mediamtx']
    assert 'security' not in pending[0] and pending[0]['identity'] == newest
    _, sent, _ = mail_t._sweep(pending, {})
    assert sent[0][0] == PLAIN_SUBJECT and 'SECURITY' not in sent[0][1]
    ns = mail_t._ns({})
    assert ns['_known_security_fixed_by']('mediamtx', installed, newest) == []


def test_binary_and_editor_together_flag_only_the_editor():
    pending = _pending(editor=('2.1.28', '2.1.29'), binary=('1.22.1', '1.23.0'))
    by_key = {p['key']: p for p in pending}
    assert sorted(by_key) == ['mediamtx', 'mediamtx-editor']
    assert 'security' not in by_key['mediamtx'] and by_key['mediamtx']['identity'] == '1.23.0'
    assert by_key['mediamtx-editor']['security'] == [LINE]
    _, sent, saved = mail_t._sweep(pending, {})
    subj, body = sent[0]
    assert subj == SUBJECT
    sec, other = body.split('Other pending updates:')
    assert 'MediaMTX web editor: v2.1.28 → v2.1.29' in sec and LINE in sec
    assert '  • MediaMTX: v1.22.1 → v1.23.0' in other and LINE not in other
    assert saved[-1]['mediamtx'] == '1.23.0' and saved[-1]['mediamtx-editor'] == '2.1.29+security'


def test_the_binary_we_ship_is_below_every_mediamtx_row():
    # The binary and the web editor share the component `mediamtx`. That is safe only while
    # binary versions stay below the editor versions in the table. If this fails, give the web
    # editor its own component before the binary gets the editor's flag.
    ns = app_ns.load('MEDIAMTX_VETTED_RELEASE', 'KNOWN_SECURITY_RELEASES', '_semver_tuple')
    rows = _mediamtx_rows(ns)
    assert rows
    binary = ns['_semver_tuple'](ns['MEDIAMTX_VETTED_RELEASE'])
    assert binary is not None
    for e in rows:
        assert binary < ns['_semver_tuple'](e['fixed_in']), e


def test_the_console_card_is_not_flagged_for_mediamtx():
    # The card flag reads the binary versions, so the row puts no red flag on the MediaMTX card.
    ns = app_ns.load('_card_security_update', print=lambda *a, **k: None)
    assert ns['_card_security_update']('mediamtx', _info(binary=('1.22.1', '1.23.0'))) == ''
    assert ns['_card_security_update']('mediamtx', _info(editor=('2.1.28', '2.1.29'))) == ''


# ── together with the release notes (ops #2953) ──────────────────────────────

def test_the_flag_holds_when_the_release_list_cannot_be_read():
    ns = mail_t._ns({'mediamtx': _info(editor=('2.1.28', '2.1.29'))})

    def unreadable(url, *a, **k):
        raise RuntimeError('rate limited')

    ns['_gh_json_cached'] = unreadable
    unknown = set()
    pending = ns['_module_update_items'](unknown)
    assert not unknown and [p['key'] for p in pending] == ['mediamtx-editor']
    p = pending[0]
    assert p['security'] == [LINE] and p['identity'] == '2.1.29+security'
    assert p['release_url'].endswith('/releases/tag/v2.1.29')
    _, sent, _ = mail_t._sweep(pending, {})
    assert sent[0][0] == SUBJECT


def test_release_notes_with_a_security_section_and_the_row_are_both_shown():
    rel = notes_t._rel('v2.1.29', notes_t.SEC_BODY)
    p, _ = notes_t._items([rel, notes_t.REL_2_1_28], installed='2.1.28', latest='2.1.29', known=True)
    assert p['security'] == ['v2.1.29 is a security release: Security update for the web editor', LINE]
    assert p['identity'] == '2.1.29+security'


def test_the_release_notes_tests_run_without_the_row_by_default():
    # test_update_email_editor_notes_ops2953.py checks the release-notes path alone.
    p, _ = notes_t._items(notes_t.PLAIN_RELEASES, installed='2.1.28', latest='2.1.30')
    assert 'security' not in p
    p, _ = notes_t._items(notes_t.PLAIN_RELEASES, installed='2.1.28', latest='2.1.30', known=True)
    assert p['security'] == [LINE]


# ── the row ──────────────────────────────────────────────────────────────────

def test_the_row_has_the_table_shape():
    ns = mail_t._ns({})
    assert _mediamtx_rows(ns) == [{'component': 'mediamtx', 'fixed_in': '2.1.29', 'reason': REASON}]
    assert ns['_semver_tuple']('2.1.29') == (2, 1, 29)
    # no row uses the item key: the mail code asks with the module key
    assert not [e for e in ns['KNOWN_SECURITY_RELEASES'] if e['component'] == 'mediamtx-editor']
