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
"""A CloudTAK on a second server says plainly that the TAK Portal Marketplace does not work there (ops #1753).

Seen on a fresh-install cell (--extra remote --remote-cloudtak, Ubuntu 22.04, TAK Portal 2.0.43): pressing Install
on a Marketplace plugin made TAK Portal's job look for CloudTAK on the console server. It ended
`DETECT_FAIL no CloudTAK checkout with api/package.json and a compose file` and changed nothing. The page gave no
hint. Correction the same day: with TAK Portal's own CloudTAK SSH button pressed, the job finds the remote CloudTAK
and stops at the missing Marketplace helper; with the helper added by hand the install completes. The note sits in the Plugins card that only a remote CloudTAK sees; a local CloudTAK's page is unchanged."""

import pathlib
import re

import jinja2

T = (pathlib.Path(__file__).resolve().parent.parent / 'templates' / 'cloudtak.html').read_text()


def _plugins_block():
    start = T.index('<!-- Plugins -->')
    end = T.index("{% elif cloudtak_plugins is defined %}", start)
    # the if/else around the Plugins card, up to (and closed after) the local branch's start
    return T[start:end] + '{% endif %}'


def _render(cfg):
    env = jinja2.Environment(autoescape=True)
    return env.from_string(_plugins_block()).render(cloudtak_cfg=cfg)


def test_remote_cloudtak_page_says_marketplace_does_not_work():
    html = _render({'target_mode': 'remote', 'remote': {'host': '10.0.0.15'}})
    m = re.search(r'<p id="ct-remote-marketplace-note".*?</p>', html, re.S)
    assert m, 'a remote CloudTAK page has no Marketplace note'
    text = re.sub(r'<[^>]+>', '', m.group(0))
    assert 'TAK Portal Marketplace needs extra setup with a remote CloudTAK' in text
    assert 'no CloudTAK checkout' in text            # the words TAK Portal's job ends with by default, so the operator can match them
    assert 'changes nothing on the remote host' in text
    assert 'Save SSH, generate key, and test' in text   # TAK Portal's own button that points its job at the remote host (verified 2.0.43)
    assert 'marketplace helper missing' in text         # where the job stops after that on 2.0.43
    assert 'does not work' not in text                  # it is not impossible: with the helper on the host the install completes (ops #1753)


def test_local_cloudtak_page_has_no_remote_note():
    for cfg in ({'target_mode': 'local'}, {}):
        html = _render(cfg)
        assert 'ct-remote-marketplace-note' not in html
        assert 'with a remote CloudTAK' not in html


def test_note_is_inside_the_remote_only_branch():
    # the note must come after the remote condition and before the local branch, never in the shared part of the page
    cond = T.index("{% if cloudtak_cfg.get('target_mode') == 'remote' %}", T.index('<!-- Plugins -->'))
    note = T.index('id="ct-remote-marketplace-note"')
    local = T.index('{% elif cloudtak_plugins is defined %}', cond)
    assert cond < note < local
    assert T.count('id="ct-remote-marketplace-note"') == 1
