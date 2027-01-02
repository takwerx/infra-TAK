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
"""CloudTAK "Go Live" (14.6.0 and newer) can reach the media server (ops #1813, infra-TAK #945).

Go Live publishes camera video from the browser with WHIP to https://<video host>:<MediaMTX
webrtcAddress port>/<path>/whip. The media container published no WebRTC port, so the browser's call
never connected and CloudTAK said "media server unreachable" (Firefox words it as a CORS error).

The fix: MediaMTX in the media container answers WebRTC on :443 inside the container (so the address has
no port), Caddy's video vhost sends /<path>/whip and /whep there, and the ICE media port 8189 is
published and allowed. All of it applies only where the CloudTAK checkout is 14.6.0 or newer, so a box
on the 14.5.2 pin keeps its override, its Caddyfile and its firewall exactly as they were.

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


def _cut(*names):
    src = ''
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name in names:
            src += ast.get_source_segment(APP, n) + '\n\n'
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in names for t in n.targets):
            src += ast.get_source_segment(APP, n) + '\n\n'
    return src


def _ns(tmp_path, version='14.7.0', remote=False, domain='video.example.net', standalone_yml=None, **extra):
    """The Go Live functions over a fake CloudTAK checkout (version=None: no checkout)."""
    ct = tmp_path / 'CloudTAK'
    if version:
        (ct / 'api').mkdir(parents=True, exist_ok=True)
        (ct / 'api' / 'package.json').write_text(json.dumps({'name': 'cloudtak-api', 'version': version}))
    sa = tmp_path / 'mediamtx.yml'
    if standalone_yml is not None:
        sa.write_text(standalone_yml)
    ns = {
        'os': os, 're': re, 'json': json,
        '_get_cloudtak_deployment_config': lambda s: {'target_mode': 'remote' if remote else 'local'},
        '_get_service_domain': lambda s, k: domain if k == 'cloudtak_video' else '',
        'load_settings': lambda: {'fqdn': 'example.net'},
        '_fw_allow': lambda port, proto: (opened.append((port, proto)) or (True, '')),
    }
    opened = []
    ns['opened'] = opened
    ns.update(extra)
    exec(compile(_cut('CLOUDTAK_FW_WEB', 'CLOUDTAK_FW_STREAM', 'CLOUDTAK_FW_LEGACY_ALLOW',
                      'CLOUDTAK_GOLIVE_MIN_VERSION', 'CLOUDTAK_WEBRTC_LOOPBACK_PORT',
                      'CLOUDTAK_WEBRTC_ICE_PORT', 'CLOUDTAK_WEBRTC_ICE_PORT_ALT', 'CLOUDTAK_FW_WEBRTC',
                      'CLOUDTAK_FW_WEBRTC_ALT', 'CLOUDTAK_FW_ALLOW', 'CLOUDTAK_STANDALONE_MEDIAMTX_YML',
                      'CLOUDTAK_REMOTE_GOLIVE_KEY',   # ops #2122
                      '_cloudtak_tree_version', '_cloudtak_webrtc_local_video', '_cloudtak_webrtc_remote_video',
                      '_cloudtak_standalone_webrtc_on', '_cloudtak_webrtc_ice_port', '_cloudtak_webrtc_wanted',
                      '_cloudtak_webrtc_caddy_lines', '_cloudtak_open_stream_ports'), 'app.py', 'exec'), ns)
    ns['CLOUDTAK_STANDALONE_MEDIAMTX_YML'] = str(sa)
    ns['_ct_dir'] = str(ct)
    ns['_tree_version'] = lambda: ns['_cloudtak_tree_version'](str(ct))
    ns['wanted'] = lambda settings=None: ns['_cloudtak_webrtc_wanted'](
        {'fqdn': 'example.net'} if settings is None else settings, str(ct))
    return ns


# ---- when the box wants Go Live's WebRTC ---------------------------------------------------------

def test_wanted_only_from_the_version_that_has_go_live(tmp_path):
    assert _ns(tmp_path, '14.5.2')['wanted']() is False        # the pin: untouched
    assert _ns(tmp_path, '14.5.99')['wanted']() is False
    assert _ns(tmp_path, '14.6.0')['wanted']() is True
    assert _ns(tmp_path, '14.7.0')['wanted']() is True
    assert _ns(tmp_path, '15.0.0')['wanted']() is True
    assert _ns(tmp_path, '13.128.0')['wanted']() is False


def test_not_wanted_without_a_checkout_or_with_an_unreadable_version(tmp_path):
    assert _ns(tmp_path / 'a', None)['wanted']() is False
    assert _ns(tmp_path / 'b', 'not-a-version')['wanted']() is False


def test_not_wanted_for_a_remote_cloudtak_or_without_a_video_name(tmp_path):
    assert _ns(tmp_path / 'a', '14.7.0', remote=True)['wanted']() is False
    assert _ns(tmp_path / 'b', '14.7.0', domain='')['wanted']() is False
    assert _ns(tmp_path / 'c', '14.7.0')['wanted']({'fqdn': ''}) is False   # IP-only box: no certificate


def test_wanted_also_when_the_standalone_mediamtx_serves_webrtc(tmp_path):
    # ops #2123: it used to be skipped here, so CloudTAK asked https://<video>:8889/<path>/whip, where the stand-alone
    # MediaMTX answers plain http (ERR_SSL_PROTOCOL_ERROR) and Go Live never went LIVE. It now gets the same setup.
    for i, yml in enumerate(('webrtc: yes\n', 'webrtc: true\n', 'webrtc: no\nwebrtcAddress: :8889\n',
                             'logLevel: info\n', None)):
        assert _ns(tmp_path / f'a{i}', '14.7.0', standalone_yml=yml)['wanted']() is True, yml
    # the version, remote and no-domain limits still apply on such a box
    assert _ns(tmp_path / 'b1', '14.5.2', standalone_yml='webrtc: yes\n')['wanted']() is False
    assert _ns(tmp_path / 'b2', '14.7.0', remote=True, standalone_yml='webrtc: yes\n')['wanted']() is False
    assert _ns(tmp_path / 'b3', '14.7.0', standalone_yml='webrtc: yes\n')['wanted']({'fqdn': ''}) is False


def test_ice_port_is_8189_unless_the_standalone_mediamtx_holds_it(tmp_path):
    ice = lambda p, yml: _ns(p, '14.7.0', standalone_yml=yml)['_cloudtak_webrtc_ice_port']()
    assert ice(tmp_path / 'a', 'webrtc: yes\n') == 8190
    assert ice(tmp_path / 'b', 'logLevel: info\nwebrtc: true\nwebrtcAddress: :8889\n') == 8190
    assert ice(tmp_path / 'c', 'webrtc: no\n') == 8189
    assert ice(tmp_path / 'd', 'logLevel: info\n') == 8189
    assert ice(tmp_path / 'e', None) == 8189                       # no stand-alone MediaMTX on the box
    assert ice(tmp_path / 'f', '# webrtc: yes\nwebrtc: no\n') == 8189   # a comment is not the setting
    assert ice(tmp_path / 'g', '  webrtc: yes\n') == 8189              # indented = a nested key, not the top-level one


# ---- the override file ---------------------------------------------------------------------------

def _override(tmp_path, wanted, ice=8189):
    """The real _cloudtak_build_override_yml with the Go Live decision set by `wanted` and the ICE port by `ice`."""
    ns = {
        'os': os, 're': re,
        '_get_takserver_host': lambda s: '',
        '_cloudtak_video_host_pin': lambda s: '',
        '_cloudtak_stream_host_pin': lambda s: '',
        '_get_cloudtak_deployment_config': lambda s: {'target_mode': 'local'},
        '_container_ca_trust': lambda node=False: ('', ''),
        '_host_arch': lambda: 'amd64',
        '_cloudtak_postgis_guard': lambda img, s, r: img,
        '_cloudtak_webrtc_wanted': lambda s, d=None: wanted,
        '_cloudtak_webrtc_ice_port': lambda: ice,
        'CLOUDTAK_WEBRTC_LOOPBACK_PORT': 18889, 'CLOUDTAK_WEBRTC_ICE_PORT': 8189,
        'MEDIA_INFRA_IMAGE': 'ghcr.io/dfpc-coe/media-infra:v9.15.1', '_cloudtak_media_image': lambda *a, **k: 'ghcr.io/dfpc-coe/media-infra:v9.15.1',
        'POSTGIS_IMAGE': 'postgis/postgis:17-3.4', 'POSTGIS_IMAGE_ARM64': 'imresamu/postgis:17-3.4',
        'INFRATAK_DOCKER_NETWORK': 'infratak',
        '_ensure_infratak_docker_network': lambda: None,
        'CONFIG_DIR': str(tmp_path),
    }
    exec(compile(_cut('_cloudtak_build_override_yml'), 'app.py', 'exec'), ns)
    return ns['_cloudtak_build_override_yml']({'fqdn': 'example.net'})


def _service(text, name):
    m = re.search(r'(?ms)^  ' + name + r':\n(.*?)(?=^  \S|^\S|\Z)', text)
    return m.group(1) if m else ''


def test_override_gives_media_the_webrtc_settings_when_wanted(tmp_path):
    text = _override(tmp_path, True)
    media = _service(text, 'media')
    assert 'MTX_WEBRTCADDRESS: ":443"' in media
    assert '"127.0.0.1:18889:443"' in media                    # loopback only: Caddy is the way in
    assert '"8189:8189/tcp"' in media and '"8189:8189/udp"' in media
    assert '0.0.0.0' not in media
    assert re.search(r'(?m)^    ports:\n', media)
    # nothing else grows a port or this setting
    for other in ('api', 'tiles', 'events', 'postgis'):
        body = _service(text, other)
        assert 'MTX_WEBRTCADDRESS' not in body and 'ports:' not in body
    # the file stays valid yaml-ish: no duplicate keys inside media
    for key in ('environment:', 'ports:', 'image:', 'extra_hosts:'):
        assert media.count('\n    ' + key) + (1 if media.startswith('    ' + key) else 0) <= 1


def test_override_moves_the_ice_port_when_the_standalone_mediamtx_holds_8189(tmp_path):
    # ops #2123: same WHIP/WHEP setup, but MediaMTX in the container listens for ICE on 8190 and 8190 is published
    text = _override(tmp_path, True, ice=8190)
    media = _service(text, 'media')
    assert 'MTX_WEBRTCADDRESS: ":443"' in media
    assert 'MTX_WEBRTCLOCALUDPADDRESS: ":8190"' in media and 'MTX_WEBRTCLOCALTCPADDRESS: ":8190"' in media
    assert '"127.0.0.1:18889:443"' in media
    assert '"8190:8190/tcp"' in media and '"8190:8190/udp"' in media
    assert '8189' not in media                                  # that port is the stand-alone MediaMTX's
    assert '0.0.0.0' not in media
    for key in ('environment:', 'ports:', 'image:', 'extra_hosts:'):
        assert media.count('\n    ' + key) + (1 if media.startswith('    ' + key) else 0) <= 1


def test_override_without_a_standalone_webrtc_keeps_8189_and_sets_no_local_address(tmp_path):
    media = _service(_override(tmp_path, True), 'media')
    assert 'MTX_WEBRTCLOCAL' not in media and '8190' not in media


def test_override_is_unchanged_for_a_box_that_does_not_want_it(tmp_path):
    text = _override(tmp_path, False)
    assert 'MTX_WEBRTCADDRESS' not in text
    assert '8189' not in text and '18889' not in text
    assert 'ports:' not in text              # compose ports for media stay the base file's (patched) lines
    assert 'API_URL: "http://api:5000"' in _service(text, 'media')


def test_wanted_and_unwanted_overrides_differ_only_in_the_media_block(tmp_path):
    on, off = _override(tmp_path, True), _override(tmp_path, False)
    assert on != off
    assert on.replace(_service(on, 'media'), '') == off.replace(_service(off, 'media'), '')


# ---- Caddy ---------------------------------------------------------------------------------------

def test_caddy_sends_whip_and_whep_to_the_media_container_and_the_rest_to_media_infra(tmp_path):
    lines = _ns(tmp_path)['_cloudtak_webrtc_caddy_lines']('127.0.0.1:9997')
    body = '\n'.join(lines)
    rx = re.search(r'path_regexp (\S+)', body).group(1)
    for ok in ('/5a7c2b95-8ddb-4fbf-a667-a604bea9d64d/whip', '/abc/whep',
               '/5a7c2b95-8ddb-4fbf-a667-a604bea9d64d/whip/3f9c', '/abc/whep/x/y'):
        assert re.search(rx, ok), ok
    for no in ('/stream/abc/index.m3u8', '/api/video/lease', '/abc/whipper', '/whip', '/a/b/whip'):
        assert not re.search(rx, no), no
    assert re.search(r'handle @cloudtak_webrtc \{\n\s+reverse_proxy 127\.0\.0\.1:18889\n\s+\}', body)
    assert re.search(r'handle \{\n\s+reverse_proxy 127\.0\.0\.1:9997\n\s+\}', body)
    # braces balance (a broken Caddyfile would take every site down)
    assert body.count('{') == body.count('}')


def test_caddyfile_uses_the_webrtc_route_only_when_wanted_and_keeps_the_old_line_otherwise():
    gen = next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == 'generate_caddyfile')
    src = ast.get_source_segment(APP, gen)
    i = src.index('lines.append(f"{ct_video} {{")')
    block = src[i:i + 700]
    assert '_cloudtak_webrtc_wanted(settings)' in block
    assert '_cloudtak_webrtc_caddy_lines(ct_up[\'video_api\'], ct_up.get(\'video_webrtc\'))' in block   # ops #2122
    assert 'lines.append(f"    reverse_proxy {ct_up[\'video_api\']}")' in block   # unchanged line, else-branch
    # the :9997 listener keeps its single reverse_proxy (CloudTAK's api calls it, never the browser)
    j = src.index('{ct_video_host}:9997 {{')
    assert '_cloudtak_webrtc' not in src[j:j + 600]


# ---- firewall ------------------------------------------------------------------------------------

def test_webrtc_port_is_opened_only_where_wanted(tmp_path):
    on = _ns(tmp_path / 'a', '14.7.0')
    on['load_settings'] = lambda: {'fqdn': 'example.net'}
    on['_cloudtak_webrtc_wanted'] = lambda s, d=None: True
    on['_cloudtak_open_stream_ports'](log=lambda m: None)
    assert (8189, 'tcp') in on['opened'] and (8189, 'udp') in on['opened']
    assert (18554, 'tcp') in on['opened']                       # the streaming ports are still opened

    off = _ns(tmp_path / 'b', '14.5.2')
    off['_cloudtak_webrtc_wanted'] = lambda s, d=None: False
    off['_cloudtak_open_stream_ports'](log=lambda m: None)
    assert not [p for p in off['opened'] if p[0] in (8189, 8190)]
    assert (18554, 'tcp') in off['opened']


def test_alt_ice_port_is_opened_instead_of_8189_when_the_standalone_mediamtx_holds_it(tmp_path):
    # ops #2123: 8189 is the stand-alone MediaMTX's (its own module opens it); CloudTAK opens 8190 only
    box = _ns(tmp_path, '14.7.0', standalone_yml='webrtc: yes\n')
    box['load_settings'] = lambda: {'fqdn': 'example.net'}
    box['_cloudtak_webrtc_wanted'] = lambda s, d=None: True
    box['_cloudtak_open_stream_ports'](log=lambda m: None)
    assert (8190, 'tcp') in box['opened'] and (8190, 'udp') in box['opened']
    assert not [p for p in box['opened'] if p[0] == 8189]
    assert (18554, 'tcp') in box['opened']


def test_uninstall_closes_the_webrtc_port_and_the_exposure_check_knows_it(tmp_path):
    ns = _ns(tmp_path)
    assert (8189, 'tcp') in ns['CLOUDTAK_FW_ALLOW'] and (8189, 'udp') in ns['CLOUDTAK_FW_ALLOW']
    known = next(n for n in TREE.body if isinstance(n, ast.Assign)
                 and any(getattr(t, 'id', '') == '_KNOWN_PUBLIC_PORTS' for t in n.targets))
    assert 8189 in ast.literal_eval(known.value)                 # else the Firewall page flags it as undeclared
    assert (8190, 'tcp') in ns['CLOUDTAK_FW_ALLOW'] and (8190, 'udp') in ns['CLOUDTAK_FW_ALLOW']   # ops #2123
    assert 8190 in ast.literal_eval(known.value)


def test_loopback_port_is_not_a_public_port(tmp_path):
    ns = _ns(tmp_path)
    assert all(p != ns['CLOUDTAK_WEBRTC_LOOPBACK_PORT'] for p, _ in ns['CLOUDTAK_FW_ALLOW'])


# ---- the Update button ---------------------------------------------------------------------------

def test_cloudtak_update_refreshes_the_override_and_converges_go_live():
    # the Update button does not restart the console, so it must do what the console start does
    start = APP.index('\ndef run_cloudtak_update():')
    src = APP[start:start + 80000]
    assert '_cloudtak_write_override_file(cloudtak_dir)' in src
    assert '_cloudtak_webrtc_converge(cloudtak_dir, plog)' in src
    # the override is written before the build and `up -d`; the converge runs after the media heal
    assert src.index('_cloudtak_write_override_file(cloudtak_dir)') < src.index('Step 3/3: Rebuilding and restarting')
    assert src.index('_cloudtak_media_hls_heal(plog=plog, remote_cfg=(remote_cfg if is_remote else None), wait=True)') \
        < src.index('_cloudtak_webrtc_converge(cloudtak_dir, plog)')
    # local branch only: the remote host's override and firewall are not part of this change
    j = src.index('_cloudtak_webrtc_converge(cloudtak_dir, plog)')
    assert 'if not is_remote:' in src[j - 200:j]


# ---- the Redeploy button (ops #2123) -------------------------------------------------------------

def test_redeploy_opens_the_go_live_media_port_and_loads_the_caddy_route():
    # Redeploy rewrites the override (ICE port 8189, or 8190 when the stand-alone MediaMTX holds 8189)
    # but does not restart the console: without this the new port stays closed on the host firewall
    # (seen on a box: media container on 8190, ufw had only 8189).
    start = APP.index('\ndef run_cloudtak_redeploy(')
    src = APP[start:start + 40000]
    j = src.rindex('_cloudtak_webrtc_converge(cloudtak_dir, plog)')
    assert j < src.index('✓ Update config & restart done")', j) < j + 400
    assert src.index('_cloudtak_media_hls_heal(plog=plog, wait=True)') < j
