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
"""The Guard Dog "Update pending" mail says what is in a MediaMTX web editor update (ops #2953).

Found in the MediaMTX 2.1.30 T&E: the mail gave the old and new editor version and how to update,
and nothing else. The console item in the same mail has a "New in this update" list. The editor
item now carries one plain line per mediamtx-installer release between the installed editor and
the target (newest first), the release link, and the security flag when a release in that range
has a Security section. An unreadable release list gives the link only and never claims security.
"""

import json
import pathlib
import re
import sys
import time
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import app_ns  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _table(name):
    return eval(re.search(rf'^{name} = (\(.*?^\))', APP, re.S | re.M).group(1), {})


def _load(*names, **stubs):
    # The shared loader finds every app.py name a function uses (ops #2816). A name the app does
    # not have yet is skipped, so on the base branch the tests fail on the missing mail text and
    # not on this setup.
    have = app_ns.default_index().names
    return app_ns.load(*[x for x in names if x in have], **stubs)


def _rel(tag, body, **kw):
    return dict({'tag_name': tag, 'body': body, 'draft': False, 'prerelease': False}, **kw)


SEC_BODY = ('## Security update for the MediaMTX web editor\n\nThe editor now checks the login on '
            'every call.\n\n## Security\n- Security update for the web editor.\n')
REL_2_1_30 = _rel('v2.1.30', '## Editor shows the stream health on the first page\n\nMore text.\n')
REL_2_1_29 = _rel('v2.1.29', '## The recording list opens faster\n\nMore text.\n')
REL_2_1_28 = _rel('v2.1.28', SEC_BODY)
REL_2_1_27 = _rel('v2.1.27', '## Update Web Editor keeps the page open\n')
REL_2_1_26 = _rel('v2.1.26', '## Older release the box already has\n')
PLAIN_RELEASES = [REL_2_1_30, REL_2_1_29, REL_2_1_27, REL_2_1_26]


def _info(installed, latest):
    return {'version': '1.20.0', 'latest': '1.20.0', 'binary_update_available': False,
            'update_available': False, 'editor_version': installed, 'editor_latest': latest,
            'editor_update_available': True}


def _items(releases, installed='2.1.26', latest='2.1.30', known=False):
    """The real `_module_update_items` with the editor's release list answered by `releases`
    (a list, an Exception, or None for "never read").

    These tests check the release-notes path alone, so the `mediamtx` rows of
    KNOWN_SECURITY_RELEASES are left out unless `known=True` (ops #2834: the web editor has a
    row; tests/test_mediamtx_editor_security_ops2834.py checks the row and both paths together)."""
    asked = []
    table = tuple(e for e in _table('KNOWN_SECURITY_RELEASES') if known or e['component'] != 'mediamtx')

    def gh_json(url, *a, **k):
        asked.append(url)
        if isinstance(releases, Exception):
            raise releases
        return releases

    info = _info(installed, latest)
    stubs = {
        're': re, 'print': lambda *a, **k: None,
        'detect_modules': lambda: {'mediamtx': {'installed': True}},
        '_get_mediamtx_version_info': lambda *a, **k: dict(info),
        '_gh_advisories_fixed_by': lambda repo, i, t: [],
        '_gh_json_cached': gh_json,
        'KNOWN_SECURITY_RELEASES': table,
        '_MODULE_UPDATE_ROWS': tuple(r for r in _table('_MODULE_UPDATE_ROWS') if r[0] == 'mediamtx'),
    }
    n = _load('_semver_tuple', '_apply_security_identity', '_known_security_fixed_by',
          '_module_update_info', '_module_update_candidates', '_module_update_items',
          '_security_section_summary', '_release_security_summary', '_release_notes_line',
          '_editor_release_info',
          '_SECURITY_RELEASE_HEADLINE_RE', '_SECURITY_SECTION_HEADING_RE',
          '_MD_MARKS_RE', 'MEDIAMTX_EDITOR_RELEASES_REPO', **stubs)
    unknown = set()
    items = n['_module_update_items'](unknown)
    assert [p['key'] for p in items] == ['mediamtx-editor'] and not unknown
    return items[0], asked


def _sweep(pending, state):
    sent, saved = [], []
    stubs = {
        'socket': types.SimpleNamespace(gethostname=lambda: 'box'),
        'load_settings': lambda: {'guarddog_alert_email': 'ops@example.com', 'fqdn': 'tak.example.com',
                                  'console_port': 5001, 'update_channel': 'main'},
        '_safe_alert_email_list': lambda v: v,
        '_gd_quiet_state': lambda: (False, 0, ''),
        '_guarddog_server_identifier': lambda s: 'tak-prod-1',
        '_update_notify_state_load': lambda: json.loads(json.dumps(state)),
        '_update_notify_state_save': lambda s: saved.append(s),
        '_guarddog_send_alert_email_via_relay': lambda to, subj, body: sent.append((subj, body)),
        'print': lambda *a, **k: None,
        'time': time,
        'PATCH_NOW_REPEAT_S': 24 * 3600,
        '_collect_patch_now_items': lambda feed, unknown, now=None: ([], feed),
        '_collect_pending_updates': lambda settings, seen=None, unknown=None, etl=None: (
            json.loads(json.dumps(pending))),
    }
    n = _load('_carried_by_unknown', '_update_notify_check_once', **stubs)
    return n['_update_notify_check_once'](), sent, saved


# ── the editor item carries the release lines ─────────────────────────────────

def test_editor_item_has_a_line_per_release_newest_first():
    p, asked = _items(PLAIN_RELEASES)
    assert p['release_notes'] == [
        'v2.1.30: Editor shows the stream health on the first page',
        'v2.1.29: The recording list opens faster',
        'v2.1.27: Update Web Editor keeps the page open',
    ]
    assert asked == ['https://api.github.com/repos/takwerx/mediamtx-installer/releases?per_page=50']


def test_editor_item_links_the_target_release():
    p, _ = _items(PLAIN_RELEASES)
    assert p['release_url'] == 'https://github.com/takwerx/mediamtx-installer/releases/tag/v2.1.30'


def test_range_is_after_installed_up_to_target():
    # 2.1.26 is installed: its notes are not new. 2.1.30 is newer than a target of 2.1.29.
    p, _ = _items(PLAIN_RELEASES, installed='2.1.26', latest='2.1.29')
    assert [n.split(':')[0] for n in p['release_notes']] == ['v2.1.29', 'v2.1.27']


def test_drafts_and_prereleases_are_left_out():
    rels = [_rel('v2.1.30', '## Draft notes', draft=True), _rel('v2.1.29', '## Beta notes', prerelease=True),
            REL_2_1_27]
    p, _ = _items(rels)
    assert p['release_notes'] == ['v2.1.27: Update Web Editor keeps the page open']


def test_a_security_release_in_range_marks_the_item():
    p, _ = _items([REL_2_1_30, REL_2_1_29, REL_2_1_28, REL_2_1_27, REL_2_1_26])
    assert p['security'] == ['v2.1.28 is a security release: Security update for the web editor']
    assert p['identity'] == '2.1.30+security'
    assert 'v2.1.28: Security update for the MediaMTX web editor' in p['release_notes']


def test_no_security_section_means_no_security_flag():
    p, _ = _items(PLAIN_RELEASES)
    assert 'security' not in p and p['identity'] == '2.1.30' and not p.get('security_unknown')


def test_a_security_release_the_box_already_has_does_not_count():
    # 2.1.28 is below the installed 2.1.28: not in range
    p, _ = _items([REL_2_1_30, REL_2_1_29, REL_2_1_28], installed='2.1.28', latest='2.1.30')
    assert 'security' not in p and p['identity'] == '2.1.30'


def test_newest_security_release_comes_first():
    rels = [_rel('v2.1.30', SEC_BODY), _rel('v2.1.28', SEC_BODY)]
    p, _ = _items(rels)
    assert [s.split(' ')[0] for s in p['security']] == ['v2.1.30', 'v2.1.28']


# ── an unreadable release list never claims security ─────────────────────────

@pytest.mark.parametrize('releases', [None, RuntimeError('rate limited'), {'message': 'API rate limit'}])
def test_unreadable_release_list_gives_the_link_and_unknown(releases):
    p, _ = _items(releases)
    assert p['release_url'].endswith('/releases/tag/v2.1.30')
    assert not p.get('release_notes') and 'security' not in p
    assert p['security_unknown'] is True
    assert p['identity'] == '2.1.30' and p['seen_ok'] == ['2.1.30', '2.1.30+security']


def test_readable_but_empty_list_still_links():
    p, _ = _items([])
    assert p['release_notes'] == [] and p['release_url'].endswith('/tag/v2.1.30')
    assert not p.get('security_unknown')


# ── the mail itself ───────────────────────────────────────────────────────────

def test_mail_says_what_is_new_in_the_editor_update():
    p, _ = _items([REL_2_1_30, REL_2_1_29, REL_2_1_27])
    r, sent, _ = _sweep([p], {})
    assert r['emailed'] is True and len(sent) == 1
    subj, body = sent[0]
    assert 'MediaMTX web editor' in body
    assert 'New in this update:' in body
    assert '- v2.1.30: Editor shows the stream health on the first page' in body
    assert body.index('v2.1.30:') < body.index('v2.1.29:') < body.index('v2.1.27:')


def test_security_editor_update_is_mailed_as_security():
    p, _ = _items([REL_2_1_30, REL_2_1_28, REL_2_1_27])
    _, sent, _ = _sweep([p], {})
    _, body = sent[0]
    assert 'v2.1.28 is a security release: Security update for the web editor' in body
    assert 'New in this update:' in body


def test_unreadable_list_mail_links_the_release():
    p, _ = _items(RuntimeError('rate limited'))
    _, sent, _ = _sweep([p], {})
    _, body = sent[0]
    assert 'New in this update: https://github.com/takwerx/mediamtx-installer/releases/tag/v2.1.30' in body


def test_mail_is_still_sent_once_per_update():
    p, _ = _items(PLAIN_RELEASES)
    r, sent, saved = _sweep([p], {})
    assert len(sent) == 1
    r, sent, _ = _sweep([p], saved[-1])
    assert r['emailed'] is False and not sent
