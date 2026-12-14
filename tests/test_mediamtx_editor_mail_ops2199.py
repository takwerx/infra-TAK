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
"""Guard Dog tells a box about the security update that carries MediaMTX editor v2.1.25/26 (ops #2199).

The MediaMTX editor comes with the console: the box updates the editor when the console updates. So the
"Security update pending" mail is made from the console release's notes. The release that carries this pin
must open its notes with the security headline. Then a box one release behind gets the mail, the mail names
the version and the exact step ("Console page \u2192 Update Now."), and the mail says nothing about what was
wrong (public text). The real _console_pending_update and the real sweep run here; only GitHub, the mail
relay and the saved state are stand-ins. Same shape as tests/test_mediamtx_share_links_mail_ops1272.py.
"""

import json
import pathlib
import re
import time
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _cut(name):
    return re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M).group(0)


def _const(name):
    return re.search(rf'^{name} = .*?(?=^\S)', APP, re.S | re.M).group(0)


def _exec(n, names, consts=()):
    exec(compile('\n'.join([_const(c) for c in consts] + [_cut(x) for x in names]), 'app.py', 'exec'), n)
    return n


NOTES_SECURITY = '## Security release: security update\n\nUpdate to get it.\n'
NOTES_PLAIN = '## Share link fixes\n\nSmall fixes.\n'


def _console_item(latest_notes, installed='10.4.14-alpha', tag='v10.4.15-alpha', channel='main'):
    rels = [{'tag_name': tag, 'draft': False, 'body': latest_notes},
            {'tag_name': 'v10.4.14-alpha', 'draft': False, 'body': NOTES_PLAIN}]
    n = {
        're': re, 'json': json, 'print': lambda *a, **k: None,
        'VERSION': installed, 'GITHUB_REPO': 'takwerx/infra-TAK',
        '_gh_latest_release_tag': lambda repo, fresh=False: tag,
        '_gh_json_cached': lambda url, *a, **k: rels,
    }
    _exec(n, ('_console_pending_update', '_release_security_summary', '_security_section_summary',
              '_release_notes_line', '_apply_security_identity'),
          consts=('_SECURITY_RELEASE_HEADLINE_RE', '_SECURITY_SECTION_HEADING_RE', '_MD_MARKS_RE'))
    c = n['_console_pending_update']({'update_channel': channel})
    # the same wrap _collect_pending_updates puts around the console's item
    return n['_apply_security_identity']({**c, 'key': 'console'})


def _sweep(pending, state):
    sent, saved = [], []
    n = {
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
        '_collect_pending_updates': lambda settings, seen=None, unknown=None, etl=None: json.loads(
            json.dumps(pending)),
    }
    _exec(n, ('_carried_by_unknown', '_update_notify_check_once'))
    return n['_update_notify_check_once'](), sent, saved


def test_a_box_one_release_behind_gets_the_security_mail_with_the_exact_step_ops2199():
    item = _console_item(NOTES_SECURITY)
    assert item['target'] == 'v10.4.15-alpha'
    assert item['security'] == ['v10.4.15-alpha is a security release: security update']
    assert item['how'] == 'Console page \u2192 Update Now.'
    r, sent, saved = _sweep([item], {})
    assert r['emailed'] is True and len(sent) == 1
    subj, body = sent[0]
    assert subj == '\U0001f512 Security update pending on tak-prod-1 \u2014 update this machine'
    assert 'v10.4.15-alpha' in body
    assert 'Console page \u2192 Update Now.' in body
    r2, sent2, _ = _sweep([item], saved[-1])                  # once only
    assert r2['emailed'] is False and sent2 == []


def test_the_mail_says_nothing_about_what_was_wrong_ops2199():
    item = _console_item(NOTES_SECURITY)
    r, sent, _ = _sweep([item], {})
    text = (sent[0][0] + sent[0][1]).lower()
    for word in ('viewer', 'curl', 'recording', 'protocol', 'passphrase', 'write queue', 'urllib3', 'requests'):
        assert word not in text, word


def test_release_notes_without_the_security_headline_make_a_plain_mail_ops2199():
    """The release that ships the editor pin must open its notes with the security headline."""
    item = _console_item(NOTES_PLAIN)
    assert not item.get('security')
    r, sent, _ = _sweep([item], {})
    assert not sent[0][0].startswith('\U0001f512 Security update pending')
