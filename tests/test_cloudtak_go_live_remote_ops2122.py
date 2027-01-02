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
"""CloudTAK "Go Live" works when CloudTAK runs on a second server (ops #2122, follows ops #1813).

CloudTAK 14.6.0 and newer shows Go Live on every box. A remote CloudTAK got none of the setup the local
one gets (MTX_WEBRTCADDRESS :443, the Caddy route, port 8189), so CloudTAK built
https://video.<name>:8889/<path>/whip, nothing listened there, and the page said "Retrying: media server
unreachable" forever.

The fix: the console reads the CloudTAK version on the remote host (_cloudtak_webrtc_remote_sync) and saves
the answer; the remote media container then answers WebRTC on :443 inside the container, published as
18889 on the remote host (only the console may reach it: the port guard), 8189 (ICE) is public there, and
the console's Caddy sends <video host>/<path>/whip and /whep to <remote>:18889.

app.py cannot be imported in a test, so the functions are cut out of it.
"""

import ast
import base64
import json
import os
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

HOST = '192.0.2.70'


def _cut(*names):
    src = ''
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name in names:
            src += ast.get_source_segment(APP, n) + '\n\n'
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in names for t in n.targets):
            src += ast.get_source_segment(APP, n) + '\n\n'
    return src


def _cfg(remote=True, host=HOST):
    return {'target_mode': 'remote' if remote else 'local', 'remote': {'host': host if remote else ''}}


def _settings(flag=None, remote=True, fqdn='example.net', host=HOST):
    s = {'fqdn': fqdn, 'cloudtak_deployment': _cfg(remote, host)}
    if flag is not None:
        s['cloudtak_remote_go_live'] = flag
    return s


def _ns(probe=None, saved=None, **extra):
    """The remote Go Live functions. probe(cmd) -> (ok, out) stands in for the ssh to the remote host."""
    sent = []
    store = saved if saved is not None else {}

    def ssh(cfg, cmd, timeout=15, stdin_data=None):
        sent.append(cmd)
        return probe(cmd) if probe else (True, '')

    ns = {
        'os': os, 're': re, 'json': json, '_b64': base64,
        '_get_cloudtak_deployment_config': lambda s: s.get('cloudtak_deployment') or _cfg(False),
        '_get_service_domain': lambda s, k: 'video.example.net' if k == 'cloudtak_video' and s.get('fqdn') else '',
        '_ssh_probe': ssh,
        'load_settings': lambda: dict(store),
        'save_settings': lambda s: (store.clear(), store.update(s)),
        'sent': sent, 'store': store,
    }
    ns.update(extra)
    exec(compile(_cut('CLOUDTAK_GOLIVE_MIN_VERSION', 'CLOUDTAK_WEBRTC_LOOPBACK_PORT', 'CLOUDTAK_WEBRTC_ICE_PORT',
                      'CLOUDTAK_FW_WEBRTC', 'CLOUDTAK_STANDALONE_MEDIAMTX_YML', 'CLOUDTAK_REMOTE_GOLIVE_KEY',
                      '_CLOUDTAK_REMOTE_GOLIVE_PROBE',
                      '_cloudtak_webrtc_local_video', '_cloudtak_webrtc_remote_video', '_cloudtak_webrtc_wanted',
                      '_cloudtak_webrtc_remote_sync', '_cloudtak_webrtc_remote_unlocked',
                      '_cloudtak_webrtc_remote_override', '_cloudtak_webrtc_remote_converge',
                      '_cloudtak_override_service_block', '_cloudtak_webrtc_caddy_lines',
                      '_get_cloudtak_upstreams', 'REMOTE_CLOUDTAK_GUARD_PORTS',
                      '_remote_cloudtak_guard_ports'), 'app.py', 'exec'), ns)
    return ns


def _probe_for(version, standalone=False):
    """What the remote host prints for _CLOUDTAK_REMOTE_GOLIVE_PROBE."""
    def probe(cmd):
        assert 'api/package.json' in cmd
        out = f'"version": "{version}"' if version else ''
        return True, out + ('\nSA_WEBRTC=yes' if standalone else '')
    return probe


# ---- the decision: which remote CloudTAK gets Go Live ----------------------------------------------

def test_sync_wants_go_live_from_14_6_0_and_not_before():
    for ver, want in (('14.5.2', False), ('14.5.99', False), ('13.128.0', False), ('14.6.0', True),
                      ('14.10.0', True), ('15.0.0', True), ('', False)):
        ns = _ns(_probe_for(ver))
        s = _settings()
        assert ns['_cloudtak_webrtc_remote_sync'](s, {'host': HOST}) is want, ver
        assert bool(s.get('cloudtak_remote_go_live')) is want, ver


def test_sync_saves_the_answer_so_caddy_needs_no_ssh():
    ns = _ns(_probe_for('14.10.0'))
    s = _settings()
    ns['_cloudtak_webrtc_remote_sync'](s, {'host': HOST})
    assert ns['store']['cloudtak_remote_go_live'] is True           # on disk
    assert ns['_cloudtak_webrtc_wanted'](s) is True                  # and read back without ssh
    n = len(ns['sent'])
    ns['_cloudtak_webrtc_wanted'](s)
    assert len(ns['sent']) == n


def test_sync_refuses_a_remote_standalone_mediamtx_that_holds_the_ice_port():
    ns = _ns(_probe_for('14.10.0', standalone=True))
    s = _settings()
    assert ns['_cloudtak_webrtc_remote_sync'](s, {'host': HOST}) is False
    # the probe asks for the same file the local rule reads
    assert '/usr/local/etc/mediamtx.yml' in ns['_CLOUDTAK_REMOTE_GOLIVE_PROBE']


def test_sync_keeps_the_saved_answer_when_ssh_fails():
    ns = _ns(lambda cmd: (False, 'Connection timed out'))
    s = _settings(flag=True)
    assert ns['_cloudtak_webrtc_remote_sync'](s, {'host': HOST}) is True
    assert s['cloudtak_remote_go_live'] is True
    s2 = _settings(flag=False)
    assert ns['_cloudtak_webrtc_remote_sync'](s2, {'host': HOST}) is False


def test_sync_takes_go_live_away_after_a_downgrade():
    ns = _ns(_probe_for('14.5.2'))
    s = _settings(flag=True)
    assert ns['_cloudtak_webrtc_remote_sync'](s, {'host': HOST}) is False
    assert s['cloudtak_remote_go_live'] is False and ns['store']['cloudtak_remote_go_live'] is False


def test_box_without_a_domain_or_a_remote_host_is_untouched():
    for s in (_settings(fqdn=''), _settings(host=''), _settings(remote=False)):
        ns = _ns(_probe_for('14.10.0'))
        assert ns['_cloudtak_webrtc_remote_sync'](s, {'host': HOST}) is False
        assert ns['sent'] == []                                       # not even an ssh call
        assert 'cloudtak_remote_go_live' not in ns['store']           # nothing saved either


def test_the_saved_flag_alone_never_turns_go_live_on_for_a_box_without_a_domain():
    ns = _ns()
    assert ns['_cloudtak_webrtc_wanted'](_settings(flag=True, fqdn='')) is False
    assert ns['_cloudtak_webrtc_wanted'](_settings(flag=False)) is False
    assert ns['_cloudtak_webrtc_wanted'](_settings(flag=True)) is True


def test_a_failed_port_lock_takes_the_answer_back():
    ns = _ns()
    s = _settings(flag=True)
    ns['store'].update(s)
    ns['_cloudtak_webrtc_remote_unlocked'](s)
    assert s['cloudtak_remote_go_live'] is False and ns['store']['cloudtak_remote_go_live'] is False
    assert ns['_cloudtak_webrtc_wanted'](s) is False


# ---- Caddy ---------------------------------------------------------------------------------------

def test_upstreams_name_the_remote_webrtc_port():
    ns = _ns()
    up = ns['_get_cloudtak_upstreams'](_settings())
    assert up['video_webrtc'] == f'{HOST}:18889'
    assert up['video_api'] == f'{HOST}:9997'                          # the media-infra route is as it was
    assert 'video_webrtc' not in ns['_get_cloudtak_upstreams'](_settings(remote=False))


def test_caddy_route_points_at_the_remote_host_and_keeps_the_rest_on_media_infra():
    ns = _ns()
    body = '\n'.join(ns['_cloudtak_webrtc_caddy_lines'](f'{HOST}:9997', f'{HOST}:18889'))
    assert re.search(r'handle @cloudtak_webrtc \{\n\s+reverse_proxy 192\.0\.2\.70:18889\n\s+\}', body)
    assert re.search(r'handle \{\n\s+reverse_proxy 192\.0\.2\.70:9997\n\s+\}', body)
    assert body.count('{') == body.count('}')
    # a local box keeps its loopback upstream when none is given
    local = '\n'.join(ns['_cloudtak_webrtc_caddy_lines']('127.0.0.1:9997'))
    assert 'reverse_proxy 127.0.0.1:18889' in local


# ---- the override on the remote host ----------------------------------------------------------------

def _builder(tmp_path, settings, console_ice=8189):
    """The real _cloudtak_build_override_yml, with the Go Live answer coming from the saved flag."""
    wanted = _ns()['_cloudtak_webrtc_wanted']
    ns = {
        'os': os, 're': re,
        '_get_takserver_host': lambda s: '',
        '_cloudtak_video_host_pin': lambda s: '',
        '_cloudtak_stream_host_pin': lambda s: '',
        '_get_cloudtak_deployment_config': lambda s: s.get('cloudtak_deployment') or _cfg(False),
        '_container_ca_trust': lambda node=False: ('', ''),
        '_host_arch': lambda: 'amd64',
        '_cloudtak_postgis_guard': lambda img, s, r: img,
        '_cloudtak_webrtc_wanted': lambda s, d=None: wanted(s),
        '_cloudtak_webrtc_ice_port': lambda: console_ice,
        'CLOUDTAK_WEBRTC_LOOPBACK_PORT': 18889, 'CLOUDTAK_WEBRTC_ICE_PORT': 8189,
        'MEDIA_INFRA_IMAGE': 'ghcr.io/dfpc-coe/media-infra:v9.15.1', '_cloudtak_media_image': lambda *a, **k: 'ghcr.io/dfpc-coe/media-infra:v9.15.1',
        'POSTGIS_IMAGE': 'postgis/postgis:17-3.4', 'POSTGIS_IMAGE_ARM64': 'imresamu/postgis:17-3.4',
        'INFRATAK_DOCKER_NETWORK': 'infratak',
        '_ensure_infratak_docker_network': lambda: None,
        'CONFIG_DIR': str(tmp_path),
    }
    exec(compile(_cut('_cloudtak_build_override_yml'), 'app.py', 'exec'), ns)
    return ns['_cloudtak_build_override_yml'](settings)


def _service(text, name):
    m = re.search(r'(?ms)^  ' + name + r':\n(.*?)(?=^  \S|^\S|\Z)', text)
    return m.group(1) if m else ''


def test_remote_override_publishes_the_signalling_port_for_the_console_and_the_ice_port(tmp_path):
    media = _service(_builder(tmp_path, _settings(flag=True)), 'media')
    assert 'MTX_WEBRTCADDRESS: ":443"' in media
    assert '      - "18889:443"\n' in media                  # on every address: the console's Caddy calls it
    assert '127.0.0.1:18889' not in media
    assert '"8189:8189/tcp"' in media and '"8189:8189/udp"' in media


def test_remote_override_advertises_the_remote_host_for_ice(tmp_path):
    # media-infra adds video.<domain> (the console) on its own. Without the remote host's address the
    # browser's ICE only tried the console, where nothing listens on 8189, and Go Live timed out.
    media = _service(_builder(tmp_path, _settings(flag=True)), 'media')
    assert f'MTX_WEBRTCADDITIONALHOSTS: "{HOST}"' in media


def test_remote_override_adds_the_operators_public_ice_addresses_once(tmp_path):
    s = _settings(flag=True)
    s['cloudtak_webrtc_ice_hosts'] = f'203.0.113.9, {HOST} media.example.org,bad;host,"x'
    media = _service(_builder(tmp_path, s), 'media')
    assert f'MTX_WEBRTCADDITIONALHOSTS: "{HOST},203.0.113.9,media.example.org"' in media


def test_local_override_names_no_extra_ice_host(tmp_path):
    media = _service(_builder_local(tmp_path, _settings(remote=False)), 'media')
    assert 'MTX_WEBRTCADDITIONALHOSTS' not in media


def test_remote_override_ignores_this_consoles_standalone_mediamtx_port(tmp_path):
    # ops #2123 moves a LOCAL media container to 8190 when this box's stand-alone MediaMTX holds 8189.
    # That says nothing about the remote host: its override stays on 8189 (the remote sync skips a host
    # whose own stand-alone MediaMTX holds it).
    media = _service(_builder(tmp_path, _settings(flag=True), console_ice=8190), 'media')
    assert '"8189:8189/tcp"' in media and '8190' not in media and 'MTX_WEBRTCLOCAL' not in media


def test_remote_override_is_as_before_without_go_live(tmp_path):
    for flag in (None, False):
        text = _builder(tmp_path, _settings(flag=flag))
        assert 'MTX_WEBRTCADDRESS' not in text and '18889' not in text and '8189' not in text
        assert 'ports:' not in text


def test_local_override_keeps_the_signalling_port_on_loopback(tmp_path):
    text = _builder_local(tmp_path, _settings(remote=False))
    media = _service(text, 'media')
    assert '"127.0.0.1:18889:443"' in media and '      - "18889:443"' not in media


def _builder_local(tmp_path, settings):
    ns = {
        'os': os, 're': re,
        '_get_takserver_host': lambda s: '', '_cloudtak_video_host_pin': lambda s: '',
        '_cloudtak_stream_host_pin': lambda s: '',
        '_get_cloudtak_deployment_config': lambda s: _cfg(False),
        '_container_ca_trust': lambda node=False: ('', ''), '_host_arch': lambda: 'amd64',
        '_cloudtak_postgis_guard': lambda img, s, r: img, '_cloudtak_webrtc_wanted': lambda s, d=None: True,
        '_cloudtak_webrtc_ice_port': lambda: 8189,   # ops #2123: the local port rule, nothing stand-alone here
        'CLOUDTAK_WEBRTC_LOOPBACK_PORT': 18889, 'CLOUDTAK_WEBRTC_ICE_PORT': 8189,
        'MEDIA_INFRA_IMAGE': 'x/media:v1', '_cloudtak_media_image': lambda *a, **k: 'x/media:v1', 'POSTGIS_IMAGE': 'p:1', 'POSTGIS_IMAGE_ARM64': 'p:1',
        'INFRATAK_DOCKER_NETWORK': 'infratak', '_ensure_infratak_docker_network': lambda: None,
        'CONFIG_DIR': str(tmp_path),
    }
    exec(compile(_cut('_cloudtak_build_override_yml'), 'app.py', 'exec'), ns)
    return ns['_cloudtak_build_override_yml'](settings)


def _remote_file(files):
    """ssh stand-in for the override refresh: `cat` returns files['cur'], the write stores what was sent."""
    def probe(cmd):
        if cmd.startswith('cat ~/CloudTAK/docker-compose.override.yml'):
            return True, files.get('cur', '')
        m = re.search(r'echo (\S+) \| base64 -d > docker-compose\.override\.yml\.new', cmd)
        if m:
            files['written'] = base64.b64decode(m.group(1)).decode()
            return True, 'WROTE'
        return True, ''
    return probe


def _with_builder(ns, tmp_path):
    ns['_cloudtak_build_override_yml'] = lambda s: _builder(tmp_path, s)
    return ns


def test_update_changes_only_the_media_block_of_the_override_on_the_remote_host(tmp_path):
    old = _builder(tmp_path, _settings(flag=None)).replace('API_URL: "http://api:5000"\n  media:',
                                                          'API_URL: "http://api:5000"\n    # operator note\n  media:')
    files = {'cur': old}
    ns = _with_builder(_ns(_remote_file(files)), tmp_path)
    assert ns['_cloudtak_webrtc_remote_override'](_settings(flag=True), {'host': HOST}) is True
    new = files['written']
    assert 'MTX_WEBRTCADDRESS: ":443"' in _service(new, 'media')
    for other in ('api', 'tiles', 'events', 'postgis'):
        assert _service(new, other) == _service(old, other), other   # nothing else moved
    assert '# operator note' in new
    assert new.rstrip('\n').count('\n  media:\n') == 1


def test_update_writes_nothing_when_the_media_block_is_already_right(tmp_path):
    cur = _builder(tmp_path, _settings(flag=True))
    files = {'cur': cur}
    ns = _with_builder(_ns(_remote_file(files)), tmp_path)
    assert ns['_cloudtak_webrtc_remote_override'](_settings(flag=True), {'host': HOST}) is False
    assert 'written' not in files


def test_update_takes_the_webrtc_settings_out_again(tmp_path):
    files = {'cur': _builder(tmp_path, _settings(flag=True))}
    ns = _with_builder(_ns(_remote_file(files)), tmp_path)
    assert ns['_cloudtak_webrtc_remote_override'](_settings(flag=False), {'host': HOST}) is True
    assert 'MTX_WEBRTCADDRESS' not in files['written'] and '18889' not in files['written']


def test_update_with_no_override_file_writes_the_whole_current_one(tmp_path):
    files = {'cur': ''}
    ns = _with_builder(_ns(_remote_file(files)), tmp_path)
    assert ns['_cloudtak_webrtc_remote_override'](_settings(flag=True), {'host': HOST}) is True
    assert files['written'] == _builder(tmp_path, _settings(flag=True))


def test_update_keeps_the_override_when_it_cannot_be_read(tmp_path):
    ns = _with_builder(_ns(lambda cmd: (False, 'timeout')), tmp_path)
    assert ns['_cloudtak_webrtc_remote_override'](_settings(flag=True), {'host': HOST}) is False


# ---- the firewall on the remote host -------------------------------------------------------------

def test_converge_opens_the_ice_port_on_the_remote_host_and_reloads_caddy():
    calls, caddy = [], []
    ns = _ns(_module_fw=lambda cfg, verb, port, proto='tcp', log_fn=None: (calls.append((cfg['remote']['host'], verb, port, proto)) or (True, '')),
             generate_caddyfile=lambda s: caddy.append('gen'),
             _caddy_reload_if_changed=lambda plog=None: (caddy.append('reload') or (True, '')))
    logs = []
    ns['_cloudtak_webrtc_remote_converge'](_settings(flag=True), _cfg(), logs.append)
    assert calls == [(HOST, 'allow', 8189, 'tcp'), (HOST, 'allow', 8189, 'udp')]
    assert caddy == ['gen', 'reload']
    assert any('8189' in m for m in logs)


def test_converge_can_leave_caddy_to_the_caller():
    caddy = []
    ns = _ns(_module_fw=lambda *a, **k: (True, ''),
             generate_caddyfile=lambda s: caddy.append('gen'),
             _caddy_reload_if_changed=lambda plog=None: (caddy.append('reload') or (True, '')))
    ns['_cloudtak_webrtc_remote_converge'](_settings(flag=True), _cfg(), lambda m: None, caddy=False)
    assert caddy == []


def test_converge_does_nothing_without_go_live_and_says_so_when_the_port_cannot_open():
    calls = []
    ns = _ns(_module_fw=lambda *a, **k: (calls.append(a) or (True, '')),
             generate_caddyfile=lambda s: calls.append('gen'),
             _caddy_reload_if_changed=lambda plog=None: (True, ''))
    ns['_cloudtak_webrtc_remote_converge'](_settings(flag=False), _cfg(), lambda m: None)
    assert calls == []
    logs = []
    ns2 = _ns(_module_fw=lambda *a, **k: (False, 'ufw not active'),
              generate_caddyfile=lambda s: None, _caddy_reload_if_changed=lambda plog=None: (True, ''))
    ns2['_cloudtak_webrtc_remote_converge'](_settings(flag=True), _cfg(), logs.append)
    assert any('could not open' in m and '8189/tcp' in m for m in logs)       # a warning, never a raise


def test_the_console_firewall_is_not_touched_for_a_remote_cloudtak():
    src = re.search(r'^def _cloudtak_open_stream_ports\(.*?(?=^def )', APP, re.S | re.M).group(0)
    assert '_cloudtak_webrtc_remote_video' in src
    assert re.search(r'_cloudtak_webrtc_wanted\(_s\) and not _cloudtak_webrtc_remote_video\(_s\)', src)


# ---- the port guard -----------------------------------------------------------------------------------

def test_guard_locks_the_signalling_port_only_where_go_live_is_on():
    ns = _ns()
    on = ns['_remote_cloudtak_guard_ports'](_settings(flag=True))
    off = ns['_remote_cloudtak_guard_ports'](_settings(flag=False))
    assert 18889 in on and 18889 not in off
    assert 18889 not in ns['_remote_cloudtak_guard_ports'](_settings(flag=None))
    assert 8189 not in on                                  # ICE stays public: browsers connect to it
    assert 18889 not in ns['_remote_cloudtak_guard_ports'](_settings(flag=True, fqdn=''))   # no domain: no Go Live
    assert set(off) == set(ns['REMOTE_CLOUDTAK_GUARD_PORTS'])                           # the rest is as it was


# ---- wiring: every path that writes the remote override reads the version first ------------------

def _func_src(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found in app.py')


def _check_remote_writer(fn, prefix, relock_failure_handled):
    src = _func_src(fn)
    sync = '_cloudtak_webrtc_remote_sync(settings, remote_cfg, plog)'
    j = src.index(f"tempfile.mkdtemp(prefix='{prefix}')")
    # the version is read right before the override is built, after the env is ready
    assert 0 < j - src.rindex(sync, 0, j) < 700
    assert src.rindex('override_yml = _cloudtak_build_override_yml(settings)', 0, j) > src.rindex(sync, 0, j)
    # the lock comes after the sync and before the containers start
    guard = src.index('_remote_cloudtak_port_guard(cfg, settings, log_fn=plog)', j)
    assert guard < src.index('docker compose up -d', j)
    if relock_failure_handled:
        # a failed re-lock takes the signalling port out of the override again before `up -d`
        assert src.index('_cloudtak_webrtc_remote_unlocked(settings, plog)', guard) < src.index('docker compose up -d', guard)
    # it ends by opening the ICE port on the remote host, after the containers are up
    assert src.index('_cloudtak_webrtc_remote_converge(settings, cfg, plog, caddy=False)') > src.index('docker compose up -d', guard)


def test_remote_deploy_reads_the_version_before_the_override_and_locks_the_port_before_start():
    _check_remote_writer('run_cloudtak_deploy', 'cloudtak-remote-', relock_failure_handled=False)
    # a failed lock stops a Deploy anyway ("no lock = no start"), so no override rollback is needed there
    src = _func_src('run_cloudtak_deploy')
    assert 'if not _ct_guard_ok:' in src


def test_remote_update_config_reads_the_version_before_the_override_and_takes_it_back_if_the_lock_fails():
    _check_remote_writer('run_cloudtak_redeploy', 'cloudtak-reremote-', relock_failure_handled=True)


def test_remote_update_reads_the_version_locks_the_port_then_refreshes_the_override_before_up():
    src = _func_src('run_cloudtak_update')
    a = src.index('_cloudtak_webrtc_remote_sync(settings, remote_cfg, plog)')
    b = src.index('_remote_cloudtak_port_guard(cfg, settings, log_fn=plog)', a)
    c = src.index('_cloudtak_webrtc_remote_override(settings, remote_cfg, plog)', b)
    d = src.index('up -d', c)
    assert a < b < c < d
    assert '_cloudtak_webrtc_remote_unlocked(settings, plog)' in src[b:c]
    # after the media heal, the remote branch converges (the local one is the `if not is_remote:` above it)
    j = src.index('_cloudtak_webrtc_remote_converge(settings, cfg, plog)')
    assert src.index('_cloudtak_media_hls_heal(plog=plog, remote_cfg=(remote_cfg if is_remote else None), wait=True)') < j
    assert 'else:' in src[j - 60:j]


def test_console_update_gives_a_remote_cloudtak_that_has_go_live_its_settings_without_a_cloudtak_update():
    src = APP[APP.index('def _auto_cloudtak():'):][:6500]    # nested in the post-update runner, not a top-level def
    a = src.index('_cloudtak_webrtc_remote_sync(settings, remote_cfg, _wr_log)')
    b = src.index('_remote_cloudtak_port_guard(ct_cfg, settings, log_fn=_wr_log)', a)
    c = src.index('override_yml = _cloudtak_build_override_yml(settings)', b)
    assert a < b < c
    assert src.index('_cloudtak_webrtc_remote_converge(settings, ct_cfg, _wr_log)') > src.index("'cd ~/CloudTAK && docker compose up -d")
    assert '_cloudtak_media_hls_heal(plog=_wr_log, remote_cfg=remote_cfg, wait=True)' in src   # the recreate reverts HLS
