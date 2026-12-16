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
"""Go Live's ICE port follows the stand-alone MediaMTX WebRTC switch while the console runs (ops #2266).

The split (ops #2123): the stand-alone MediaMTX keeps host port 8189; CloudTAK's media container carries
Go Live's ICE media on 8190 while /usr/local/etc/mediamtx.yml says `webrtc: yes`. The override was only
rebuilt on a console start or a CloudTAK Update, so switching WebRTC on in the MediaMTX editor left Go Live
on 8189, and MediaMTX crash-looped (`listen udp :8189: bind: address already in use`): every stream stopped.

The MediaMTX editor (mediamtx-installer PR #139, #140) makes a signal file next to the yml, keeps MediaMTX
running and waits up to 90 s for 8189 to be free; only then does it write `webrtc: yes`. A console thread now looks every 10 s and moves Go Live when the yml and the
override disagree, with the same refresh as console start (media container only, HLS heal, firewall).

app.py cannot be imported in a test, so the functions are cut out of it.
"""

import ast
import json
import os
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

YES = 'webrtc: yes\nrtsp: yes\n'
NO = 'webrtc: no\nrtsp: yes\n'


def override(ice):
    """A local override's media block as _cloudtak_build_override_yml writes it with Go Live."""
    ports = ''
    if ice:
        ports = ('    ports:\n'
                 '      - "127.0.0.1:18889:443"\n'
                 f'      - "{ice}:{ice}/tcp"\n'
                 f'      - "{ice}:{ice}/udp"\n')
    return ('services:\n'
            '  api:\n'
            '    environment:\n'
            '      CLOUDTAK_Config_media_url: "https://video.example.net"\n'
            '  media:\n'
            '    image: ghcr.io/dfpc-coe/media-infra:v9.16.0\n'
            '    environment:\n'
            '      MTX_WEBRTCADDRESS: ":443"\n'
            + ports)


def _cut(*names):
    src = ''
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name in names:
            src += ast.get_source_segment(APP, n) + '\n\n'
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in names for t in n.targets):
            src += ast.get_source_segment(APP, n) + '\n\n'
    return src


class Box:
    """The watch functions from app.py, with a CloudTAK checkout, a stand-alone yml and stubs around them."""

    def __init__(self, tmp_path, yml=YES, ice=8189, version='14.10.0', remote=False, domain='video.example.net',
                 hands_off=False, busy=None):
        home = tmp_path / 'home'
        self.ct = home / 'CloudTAK'
        (self.ct / 'api').mkdir(parents=True)
        (self.ct / 'api' / 'package.json').write_text(json.dumps({'name': 'cloudtak-api', 'version': version}))
        self.override_path = self.ct / 'docker-compose.override.yml'
        self.override_path.write_text(override(ice))
        self.sa = tmp_path / 'mediamtx.yml'
        self.sa.write_text(yml)
        self.calls = []
        self.logs = []
        self.settings_reads = 0
        self.refresh_result = None
        cfg = {'target_mode': 'remote', 'remote': {'host': '203.0.113.9'}} if remote else {'target_mode': 'local'}

        def load_settings():
            self.settings_reads += 1
            return {'fqdn': 'example.net'}

        def refresh(log):
            # What _cloudtak_refresh_override does: rebuild from the yml, recreate the media container.
            self.calls.append('refresh')
            if self.refresh_result is not None:
                return self.refresh_result
            self.override_path.write_text(override(self.ns['_cloudtak_webrtc_ice_port']()))
            return True, 'CloudTAK media container recreated with the new override'

        ns = {'os': os, 're': re, 'json': json,
              'load_settings': load_settings,
              '_get_cloudtak_deployment_config': lambda s: cfg,
              '_get_service_domain': lambda s, k: domain if k == 'cloudtak_video' else '',
              '_module_hands_off': lambda key, settings=None: hands_off,
              '_console_busy_reason': lambda: busy,
              '_cloudtak_refresh_override': refresh,
              '_cloudtak_open_stream_ports': lambda log=None: self.calls.append('firewall')}
        exec(compile(_cut('CLOUDTAK_GOLIVE_MIN_VERSION', 'CLOUDTAK_WEBRTC_ICE_PORT', 'CLOUDTAK_WEBRTC_ICE_PORT_ALT',
                          'CLOUDTAK_STANDALONE_MEDIAMTX_YML', 'CLOUDTAK_REMOTE_GOLIVE_KEY',
                          '_cloudtak_tree_version', '_cloudtak_webrtc_local_video', '_cloudtak_webrtc_remote_video',
                          '_cloudtak_standalone_webrtc_on', '_cloudtak_webrtc_ice_port', '_cloudtak_webrtc_wanted',
                          '_cloudtak_override_service_block', '_cloudtak_override_ice_port',
                          '_cloudtak_ice_move_due', '_cloudtak_ice_watch_tick'),
                     'app.py', 'exec'), ns)
        ns['CLOUDTAK_STANDALONE_MEDIAMTX_YML'] = str(self.sa)
        self.ns = ns
        self._home = str(home)

    def tick(self):
        old = os.environ.get('HOME')
        os.environ['HOME'] = self._home
        try:
            return self.ns['_cloudtak_ice_watch_tick'](self.logs.append)
        finally:
            if old is None:
                os.environ.pop('HOME', None)
            else:
                os.environ['HOME'] = old

    def ice(self):
        return self.ns['_cloudtak_override_ice_port'](self.override_path.read_text())


# ---- the override parser -------------------------------------------------------------------------

def test_parser_reads_the_ice_port_and_nothing_else(tmp_path):
    parse = Box(tmp_path).ns['_cloudtak_override_ice_port']
    assert parse(override(8189)) == 8189
    assert parse(override(8190)) == 8190
    assert parse(override(None)) is None                       # no Go Live in the override
    assert parse('') is None
    # A stream port in the media block (host port differs from the container port) is not ICE.
    assert parse(override(None) + '    ports:\n      - "18890:8890/udp"\n') is None


def test_parser_matches_the_override_builder():
    # The builder writes the ICE ports in exactly this form; keep the parser and the builder in step.
    assert "f'      - \"{_ice}:{_ice}/udp\"\\n'" in APP


# ---- the move ------------------------------------------------------------------------------------

def test_webrtc_switched_on_moves_go_live_to_8190(tmp_path):
    box = Box(tmp_path, yml=YES, ice=8189)
    assert box.tick() == 'moved'
    assert box.ice() == 8190
    assert box.calls == ['refresh', 'firewall']
    assert any('8189 is free' in m for m in box.logs)


def test_webrtc_switched_off_moves_go_live_back_to_8189(tmp_path):
    box = Box(tmp_path, yml=NO, ice=8190)
    assert box.tick() == 'moved'
    assert box.ice() == 8189
    assert box.calls == ['refresh', 'firewall']


# ---- the editor's signal file (mediamtx-installer PR #140) ----------------------------------------
# The editor asks before it writes `webrtc: yes`: MediaMTX reloads its yml by itself, so the flag in the yml
# while Go Live still held 8189 made MediaMTX exit and every stream stopped for a few seconds.

def _wanted(box, age=0):
    import time
    f = box.sa.parent / 'mediamtx-webrtc-wanted'
    f.write_text('1\n')
    t = time.time() - age
    os.utime(f, (t, t))
    return f


def test_signal_file_moves_go_live_before_the_yml_says_yes(tmp_path):
    box = Box(tmp_path, yml=NO, ice=8189)
    _wanted(box)
    assert box.tick() == 'moved'
    assert box.ice() == 8190
    assert box.sa.read_text() == NO                           # the watch never writes the editor's yml
    assert box.calls == ['refresh', 'firewall']


def test_signal_file_removed_with_the_yml_saying_yes_keeps_8190(tmp_path):
    box = Box(tmp_path, yml=NO, ice=8189)
    f = _wanted(box)
    assert box.tick() == 'moved'
    box.sa.write_text(YES)                                    # the editor writes the flag, then removes the file
    f.unlink()
    assert box.tick() == 'idle'
    assert box.ice() == 8190


def test_signal_file_removed_after_a_failed_switch_moves_go_live_back(tmp_path):
    box = Box(tmp_path, yml=NO, ice=8189)
    f = _wanted(box)
    assert box.tick() == 'moved'
    f.unlink()                                                # the switch failed: the yml still says no
    assert box.tick() == 'moved'
    assert box.ice() == 8189


def test_a_signal_file_left_from_a_stopped_editor_counts_as_off(tmp_path):
    box = Box(tmp_path, yml=NO, ice=8189)
    _wanted(box, age=301)
    assert box.tick() == 'idle'
    assert box.ice() == 8189
    on = box.ns['_cloudtak_standalone_webrtc_on']
    import time
    assert on(now=time.time() - 200) is True                  # the same file, 101 s old
    assert on(now=time.time() + 60) is False


def test_nothing_to_do_reads_no_settings_and_restarts_nothing(tmp_path):
    for yml, ice in ((YES, 8190), (NO, 8189)):
        box = Box(tmp_path / f'{ice}', yml=yml, ice=ice)
        for _ in range(3):
            assert box.tick() == 'idle'
        assert box.calls == [] and box.settings_reads == 0


def test_no_go_live_in_the_override_is_left_alone(tmp_path):
    box = Box(tmp_path, yml=YES, ice=None)
    assert box.tick() == 'idle'
    assert box.calls == []


def test_not_this_boxs_move(tmp_path):
    assert Box(tmp_path / 'r', remote=True).tick() == 'idle'                 # remote CloudTAK
    assert Box(tmp_path / 'v', version='14.5.2').tick() == 'idle'            # no Go Live in that CloudTAK
    assert Box(tmp_path / 'd', domain='').tick() == 'idle'                   # no video name
    box = Box(tmp_path / 'h', hands_off=True)                                # operator: hands off CloudTAK
    assert box.tick() == 'idle' and box.calls == []


def test_waits_while_the_console_is_busy(tmp_path):
    box = Box(tmp_path, busy='CloudTAK update in progress')
    assert box.tick() == 'busy'
    assert box.calls == [] and box.ice() == 8189


def test_no_cloudtak_here(tmp_path):
    box = Box(tmp_path)
    box.override_path.unlink()
    assert box.tick() == 'idle'


def test_a_move_that_fails_says_so(tmp_path):
    box = Box(tmp_path)
    box.refresh_result = (True, 'override written but the media recreate failed: no such service')
    box.override_path.write_text(override(8189))
    # The builder wrote 8190 but compose failed: reported, no firewall change.
    def refresh(log):
        box.calls.append('refresh')
        box.override_path.write_text(override(8190))
        return box.refresh_result
    box.ns['_cloudtak_refresh_override'] = refresh
    assert box.tick() == 'failed'
    assert 'firewall' not in box.calls
    box2 = Box(tmp_path / 'b')
    box2.refresh_result = (False, 'CloudTAK override already current')       # nothing was written
    assert box2.tick() == 'failed' and 'firewall' not in box2.calls


def test_an_error_never_escapes(tmp_path):
    box = Box(tmp_path)
    def boom(log):
        raise RuntimeError('docker is down')
    box.ns['_cloudtak_refresh_override'] = boom
    assert box.tick() == 'failed'
    assert any('docker is down' in m for m in box.logs)


# ---- wiring --------------------------------------------------------------------------------------

def test_the_watch_starts_with_the_console_and_backs_off_after_a_failure():
    assert re.search(r'^\s+_start_cloudtak_ice_watch\(\)$', APP, re.M)
    loop = _cut('_cloudtak_ice_watch_loop')
    assert "== 'failed'" in loop and 'CLOUDTAK_ICE_WATCH_RETRY' in loop
    assert re.search(r'^CLOUDTAK_ICE_WATCH_INTERVAL = 10\b', APP, re.M)
    start = _cut('_start_cloudtak_ice_watch')
    assert 'daemon=True' in start and "name='cloudtak-ice-watch'" in start
