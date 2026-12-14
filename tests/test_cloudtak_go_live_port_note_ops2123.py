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
"""A box that carries Go Live's media on port 8190 tells the operator to open it (ops #2123).

When the stand-alone MediaMTX serves WebRTC it holds host port 8189, so CloudTAK's media container uses
8190 (PR 1058). The console opens 8190 on the box firewall, but a firewall outside the box (a cloud
security group, network rules, a relay) is the operator's. If 8190 is closed there, Go Live sets up fine
and no video arrives, and the console used to say nothing.

The fix is text only: a plain warning on the CloudTAK Access card and in the Redeploy, Update and deploy
logs, only on a box that really uses 8190. A box on 8189 (no stand-alone WebRTC), an older CloudTAK, a
remote CloudTAK or a box with no video name gets no text.

app.py cannot be imported in a test, so the functions are cut out of it.
"""

import ast
import json
import os
import pathlib
import re

import jinja2

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TEMPLATE = (REPO / 'templates' / 'cloudtak.html').read_text(encoding='utf-8')
TREE = ast.parse(APP)

YES = 'webrtc: yes\nrtsp: yes\n'
NO = 'webrtc: no\nrtsp: yes\n'


def _cut(*names):
    src = ''
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name in names:
            src += ast.get_source_segment(APP, n) + '\n\n'
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in names for t in n.targets):
            src += ast.get_source_segment(APP, n) + '\n\n'
    return src


def _note(tmp_path, yml=YES, version='14.10.0', remote=False, domain='video.example.net', remote_flag=False):
    ct = tmp_path / 'CloudTAK'
    if version:
        (ct / 'api').mkdir(parents=True, exist_ok=True)
        (ct / 'api' / 'package.json').write_text(json.dumps({'name': 'cloudtak-api', 'version': version}))
    tmp_path.mkdir(parents=True, exist_ok=True)
    sa = tmp_path / 'mediamtx.yml'
    if yml is not None:
        sa.write_text(yml)
    cfg = {'target_mode': 'remote', 'remote': {'host': '203.0.113.9'}} if remote else {'target_mode': 'local'}
    ns = {'os': os, 're': re, 'json': json,
          '_get_cloudtak_deployment_config': lambda s: cfg,
          '_get_service_domain': lambda s, k: domain if k == 'cloudtak_video' else ''}
    # _cloudtak_webrtc_wanted calls _cloudtak_webrtc_remote_video and reads CLOUDTAK_REMOTE_GOLIVE_KEY (PR 1056):
    # leave either out and the call raises NameError, the note code returns '' and every row below goes quiet.
    exec(compile(_cut('CLOUDTAK_GOLIVE_MIN_VERSION', 'CLOUDTAK_WEBRTC_ICE_PORT', 'CLOUDTAK_WEBRTC_ICE_PORT_ALT',
                      'CLOUDTAK_STANDALONE_MEDIAMTX_YML', 'CLOUDTAK_GO_LIVE_PORT_NOTE', 'CLOUDTAK_REMOTE_GOLIVE_KEY',
                      '_cloudtak_tree_version', '_cloudtak_webrtc_local_video', '_cloudtak_webrtc_remote_video',
                      '_cloudtak_standalone_webrtc_on', '_cloudtak_webrtc_ice_port', '_cloudtak_webrtc_wanted',
                      '_cloudtak_go_live_port_note'),
                   'app.py', 'exec'), ns)
    ns['CLOUDTAK_STANDALONE_MEDIAMTX_YML'] = str(sa)
    settings = {'fqdn': 'example.net'}
    if remote_flag:
        settings[ns['CLOUDTAK_REMOTE_GOLIVE_KEY']] = True
    return ns['_cloudtak_go_live_port_note'](settings, str(ct))


# ---- when the text applies -----------------------------------------------------------------------

def test_note_on_a_box_that_uses_8190(tmp_path):
    for v in ('14.6.0', '14.10.0', '15.0.0'):
        note = _note(tmp_path / v, version=v)
        assert '8190' in note and 'tcp and udp' in note
        assert 'cloud firewall or relay' in note


def test_note_does_not_say_go_live_works():
    # The box side is set up, the outside side is not ours: the text must not claim success.
    m = re.search(r'^CLOUDTAK_GO_LIVE_PORT_NOTE = \((.*?)\)$', APP, re.M | re.S)
    text = ''.join(re.findall(r'"([^"]*)"', m.group(1)))
    assert 'until port 8190 is open from outside' in text
    assert 'works' not in text.lower() and 'ready' not in text.lower()


def test_no_note_when_the_box_uses_8189(tmp_path):
    assert _note(tmp_path / 'a', yml=NO) == ''               # stand-alone WebRTC off: media on 8189
    assert _note(tmp_path / 'b', yml=None) == ''             # no stand-alone MediaMTX file
    assert _note(tmp_path / 'c', yml='webrtcAddress: :8889\n') == ''


def test_no_note_without_go_live_here(tmp_path):
    assert _note(tmp_path / 'a', version='14.5.2') == ''     # the old pin has no Go Live
    assert _note(tmp_path / 'b', version=None) == ''         # no checkout to read
    assert _note(tmp_path / 'c', remote=True) == ''          # remote CloudTAK: not set up here
    assert _note(tmp_path / 'e', remote=True, remote_flag=True) == ''   # remote with Go Live on: still no note
    assert _note(tmp_path / 'd', domain='') == ''            # no video name: no WHIP route


# ---- the console page ----------------------------------------------------------------------------

def _access_card(note):
    marker = TEMPLATE.index('<!-- Access (only when install/deploy is complete) -->')
    start = TEMPLATE.rindex('{% if cloudtak.running and not deploying %}', 0, marker)
    end = TEMPLATE.index('<!-- v10.3.4 W9', marker)
    end = TEMPLATE.rindex('{% if cloudtak.running and not deploying %}', 0, end)
    tpl = jinja2.Environment(autoescape=True).from_string(TEMPLATE[start:end])   # Flask escapes the same way
    return tpl.render(settings={'fqdn': 'example.net', 'server_ip': '203.0.113.7'}, cloudtak={'running': True},
                      deploying=False, cloudtak_cfg={'target_mode': 'local', 'remote': {}},
                      cloudtak_go_live_needs_domain=False, cloudtak_go_live_port_note=note)


def test_card_shows_the_warning_only_when_there_is_one():
    note = 'Open port 8190 (tcp and udp) on your cloud firewall or relay.'
    assert 'id="ct-go-live-port-note"' in _access_card(note)
    assert note in _access_card(note)
    for off in ('', None):
        html = _access_card(off)
        assert 'ct-go-live-port-note' not in html and '8190' not in html


def test_card_text_is_escaped():
    assert '<script>' not in _access_card('<script>alert(1)</script>')


# ---- the logs and the wiring ---------------------------------------------------------------------

def test_page_view_passes_the_text_to_the_template():
    i = APP.index('def cloudtak_page():')
    j = APP.index("@app.route('/cloudtak/page.js')", i)
    assert 'cloudtak_go_live_port_note=_cloudtak_go_live_port_note(settings)' in APP[i:j]


def test_converge_logs_the_warning_after_the_route_is_loaded():
    # Redeploy and Update both end in _cloudtak_webrtc_converge
    i = APP.index('\ndef _cloudtak_webrtc_converge(')
    j = APP.index('\ndef ', i + 10)
    src = APP[i:j]
    assert src.index('Caddy route "') < src.index('_cloudtak_go_live_port_note(settings, cloudtak_dir)')
    assert 'plog("  ⚠ " + _note)' in src


def test_deploy_log_ends_with_the_warning_when_there_is_a_domain():
    i = APP.index('Video: https://video.{domain} (via standalone MediaMTX)')
    block = APP[i:i + 400]
    assert '_cloudtak_go_live_port_note(settings, cloudtak_dir)' in block
