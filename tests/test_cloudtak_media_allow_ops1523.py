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
"""ops #1523 / #2677 — CloudTAK 14.21.3 refuses a video lease whose source is a private address.

14.21.3 closes the Docker Compose SSRF hole: a lease with source rtsp://10.x.x.x:8554 fails with
HTTP 400 "Blocked URL: blocked IP address" unless the host is in the CloudTAK setting
`media::proxy::allow`. infra-TAK runs CloudTAK with CLOUDTAK_Mode=docker-compose and no StackName,
so _cloudtak_media_allow_heal writes this box's address (and 127.0.0.1) into that setting at deploy,
restart and update time, and after every console start. It reads first and writes only what is
missing, keeps entries the operator added, and does nothing on a CloudTAK older than 14.21.3.

The first half runs the SHIPPED node script (_CT_MEDIA_ALLOW_JS, text taken from app.py) with node,
a faked `fetch` and a faked package.json. The second half runs the shipped Python heal with docker
faked. app.py cannot be imported in a test, so this reads the shipped text.
"""

import json
import pathlib
import re
import shutil
import subprocess
import threading

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

NODE = shutil.which('node')
needs_node = pytest.mark.skipif(not NODE, reason='node is not installed')

TOKEN = 'tok-SECRET-1523'  # gitleaks:allow (made-up value for the test)
HOSTS = ['10.10.10.206', '127.0.0.1']


def _func(name):
    m = re.search(rf"^def {name}\(.*?(?=^def |^[A-Za-z_]+ = |^@)", APP, re.M | re.S)
    assert m, f'{name} is gone: CloudTAK 14.21.3 refuses a video lease with a private-address source'
    return m.group(0)


def _js():
    m = re.search(r'^_CT_MEDIA_ALLOW_JS = r"""(.*?)"""\n', APP, re.M | re.S)
    assert m, 'the media allow script is gone'
    return m.group(1)


def _ns(**extra):
    ns = {'json': json, '_CT_MEDIA_ALLOW_JS': _js(),
          '_CLOUDTAK_MEDIA_ALLOW_MIN_VERSION': (14, 21, 3)}
    ns.update(extra)
    exec(_func('_cloudtak_media_allow_script'), ns)
    return ns


PRELUDE = r"""
const Module = require('module');
const origLoad = Module._load;
Module._load = (req, ...a) => req === '/home/etl/api/package.json' ? { version: process.env.CT_VER } : origLoad(req, ...a);
const calls = [];
let store = process.env.CT_ALLOW === 'unset' ? undefined : JSON.parse(process.env.CT_ALLOW);
global.fetch = async (url, opt) => {
  opt = opt || {};
  calls.push({ url: String(url), method: opt.method || 'GET', auth: (opt.headers || {}).Authorization, body: opt.body });
  const status = Number(process.env.CT_STATUS || 200);
  if (status !== 200) return { ok: false, status, json: async () => ({}) };
  if ((opt.method || 'GET') === 'PUT') { store = JSON.parse(opt.body)['media::proxy::allow']; return { ok: true, status: 200, json: async () => ({}) }; }
  return { ok: true, status: 200, json: async () => (store === undefined ? {} : { 'media::proxy::allow': store }) };
};
process.on('exit', () => process.stderr.write('\n@@' + JSON.stringify({ calls, store }) + '\n'));
"""


def _run_js(tmp_path, version, allow, status=200):
    script = _ns()['_cloudtak_media_allow_script'](TOKEN, HOSTS)
    f = tmp_path / 'allow.js'
    f.write_text(PRELUDE + script)
    env = {'CT_VER': version, 'CT_ALLOW': json.dumps(allow) if allow != 'unset' else 'unset',
           'CT_STATUS': str(status), 'PATH': '/usr/bin:/bin'}
    r = subprocess.run([NODE, str(f)], capture_output=True, text=True, timeout=30, env=env)
    assert r.returncode == 0, r.stderr
    seen = json.loads(r.stderr.split('@@')[-1])
    return r.stdout.strip(), seen['calls'], seen['store']


# ── the shipped script ────────────────────────────────────────────────────────

@needs_node
def test_empty_setting_gets_this_boxs_address_and_loopback(tmp_path):
    out, calls, store = _run_js(tmp_path, '14.21.3', [])
    assert out == 'SET 10.10.10.206,127.0.0.1'
    assert store == HOSTS
    put = [c for c in calls if c['method'] == 'PUT']
    assert len(put) == 1 and put[0]['url'].endswith('/api/config')
    assert put[0]['auth'] == 'Bearer ' + TOKEN
    assert list(json.loads(put[0]['body'])) == ['media::proxy::allow'], 'only this key is written (media::url stays)'


@needs_node
def test_a_setting_that_was_never_written_is_filled(tmp_path):
    out, _calls, store = _run_js(tmp_path, '14.21.3', 'unset')
    assert out.startswith('SET') and store == HOSTS


@needs_node
def test_writing_twice_changes_nothing(tmp_path):
    out, calls, store = _run_js(tmp_path, '14.21.3', HOSTS)
    assert out == 'OK' and store == HOSTS
    assert [c['method'] for c in calls] == ['GET'], 'a converged box is not written to'


@needs_node
def test_entries_the_operator_added_stay(tmp_path):
    out, _calls, store = _run_js(tmp_path, '14.21.5', ['cam.example.org', '127.0.0.1'])
    assert out == 'SET 10.10.10.206'
    assert store == ['cam.example.org', '127.0.0.1', '10.10.10.206']


@needs_node
@pytest.mark.parametrize('ver', ['14.10.0', '14.21.2', '13.127.0'])
def test_a_cloudtak_without_the_setting_is_left_alone(tmp_path, ver):
    out, calls, _store = _run_js(tmp_path, ver, [])
    assert out == 'OLD' and calls == []


@needs_node
@pytest.mark.parametrize('ver', ['14.21.3', '14.22.0', '15.0.0', '14.21.3-rc.1'])
def test_14_21_3_and_newer_are_healed(tmp_path, ver):
    assert _run_js(tmp_path, ver, [])[0].startswith('SET')


@needs_node
def test_a_refused_read_or_write_is_reported_not_hidden(tmp_path):
    out, calls, _store = _run_js(tmp_path, '14.21.3', [], status=401)
    assert out == 'FAIL GET 401' and [c['method'] for c in calls] == ['GET']


# ── the shipped Python heal, docker faked ────────────────────────────────────

class _Docker:
    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []
        self.inputs = []

    def run(self, argv, **kw):
        self.calls.append(list(argv))
        out = ''
        if argv[:2] == ['docker', 'ps']:
            out = 'cloudtak-api-1\n'
        elif argv[:2] == ['docker', 'exec'] and argv[-2:] == ['node', '-']:
            self.inputs.append(kw.get('input'))
            out = (self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]) + '\n'
        return subprocess.CompletedProcess(argv, 0, out, '')


def _heal(answers, wait=False, hosts=None, secret='the-signing-secret', remote=None, ssh=None):
    docker = _Docker(answers)
    sleeps = []

    class _Time:
        sleep = staticmethod(sleeps.append)

    ns = _ns(
        subprocess=type('S', (), {'run': staticmethod(docker.run), 'CompletedProcess': subprocess.CompletedProcess}),
        time=_Time, threading=threading,
        _sudo_wrap=lambda a: a,
        _b64=__import__('base64'),
        _ssh_probe=ssh or (lambda *a, **k: (True, '')),
        _cloudtak_signing_secret=lambda: secret,
        _cloudtak_admin_token=lambda s, email='x', ttl=300: 'TOKEN-FOR-' + s,
        _cloudtak_media_allow_hosts=lambda settings=None: HOSTS if hosts is None else hosts,
        _cloudtak_media_allow_lock=threading.Lock(),
    )
    exec(_func('_cloudtak_media_allow_heal'), ns)
    logs = []
    ok = ns['_cloudtak_media_allow_heal'](plog=logs.append, wait=wait, remote_cfg=remote)
    return ok, docker, logs, sleeps


def test_heal_writes_and_says_so():
    ok, docker, logs, _ = _heal(['SET 10.10.10.206,127.0.0.1'])
    assert ok is True
    assert len(docker.inputs) == 1
    assert 'TOKEN-FOR-the-signing-secret' in docker.inputs[0] and '10.10.10.206' in docker.inputs[0]
    assert any('media::proxy::allow' in l for l in logs)


def test_the_token_never_reaches_the_log_or_a_command_line():
    _ok, docker, logs, _ = _heal(['SET x'])
    assert not any('TOKEN-FOR' in l or 'the-signing-secret' in l for l in logs)
    assert not any('TOKEN-FOR' in ' '.join(c) for c in docker.calls)


def test_a_converged_box_is_silent():
    ok, _docker, logs, _ = _heal(['OK'])
    assert ok is True and logs == []


def test_an_old_cloudtak_is_silent_and_counts_as_converged():
    ok, _docker, logs, _ = _heal(['OLD'])
    assert ok is True and logs == []


def test_no_api_yet_is_false_and_waits_when_asked():
    ok, docker, logs, sleeps = _heal(['FAIL GET 502', 'FAIL GET 502', 'OK'], wait=True)
    assert ok is True and len(docker.inputs) == 3 and len(sleeps) == 2
    ok, docker, logs, _ = _heal(['FAIL GET 502'], wait=False)
    assert ok is False and len(docker.inputs) == 1 and logs == []


def test_a_failure_after_waiting_is_logged():
    ok, _docker, logs, _ = _heal(['FAIL PUT 400'], wait=True)
    assert ok is False and any('FAIL PUT 400' in l for l in logs)


def test_no_readable_secret_is_reported():
    ok, docker, logs, _ = _heal(['OK'], secret='')
    assert ok is False and docker.inputs == [] and logs


def test_nothing_to_allow_is_a_no_op():
    ok, docker, _logs, _ = _heal(['SET x'], hosts=[])
    assert ok is True and docker.calls == []


def test_remote_sends_the_script_on_stdin_never_in_the_command():
    seen = {}

    def ssh(cfg, cmd, timeout=15, stdin_data=None):
        if 'SigningSecret' in cmd:
            return True, 'remote-secret'
        seen['cmd'], seen['stdin'] = cmd, stdin_data
        return True, 'SET 10.10.10.206'

    ok, _docker, logs, _ = _heal(['unused'], remote={'host': 'ct.example.org'}, ssh=ssh)
    assert ok is True
    assert 'TOKEN-FOR' not in seen['cmd'] and 'remote-secret' not in seen['cmd']
    import base64
    assert 'TOKEN-FOR-remote-secret' in base64.b64decode(seen['stdin'].strip()).decode()
    assert any('media::proxy::allow' in l for l in logs)


def test_hosts_are_this_boxs_address_then_loopback_and_only_literal_addresses():
    for ip, want in (('10.10.10.206', ['10.10.10.206', '127.0.0.1']),
                     ('', ['127.0.0.1']),
                     ('not-an-ip; rm -rf /', ['127.0.0.1']),
                     ('127.0.0.1', ['127.0.0.1'])):
        ns = {'_cloudtak_caddy_bind_ip': lambda s, ip=ip: ip, 'load_settings': lambda: {},
              '_cloudtak_stream_host_pin': lambda s: ''}
        exec(_func('_cloudtak_media_allow_hosts'), ns)
        assert ns['_cloudtak_media_allow_hosts']({}) == want


def test_hosts_include_this_boxs_stream_name_when_the_media_container_pins_it():
    """media-infra v9.19.0's source guard compares the NAMED host with the list before it resolves it.
    The media container pins stream.<fqdn> to this box's address (ops #560), so a feed
    rtsp://stream.<fqdn>:8554/... needs the name on the list, not only the address (ops #1523)."""
    for pin, want in (('stream.example.org:10.10.10.206', ['10.10.10.206', '127.0.0.1', 'stream.example.org']),
                      ('Stream.Example.ORG:10.10.10.206', ['10.10.10.206', '127.0.0.1', 'stream.example.org']),
                      ('', ['10.10.10.206', '127.0.0.1']),                      # no pin, and no remote name
                      ('bad host;rm:10.10.10.206', ['10.10.10.206', '127.0.0.1']),   # not a host name: left out
                      ('nodots:10.10.10.206', ['10.10.10.206', '127.0.0.1'])):
        ns = {'_cloudtak_caddy_bind_ip': lambda s: '10.10.10.206', 'load_settings': lambda: {},
              '_cloudtak_stream_host_pin': lambda s, pin=pin: pin}
        exec(_func('_cloudtak_media_allow_hosts'), ns)
        assert ns['_cloudtak_media_allow_hosts']({}) == want, pin

    def boom(s):
        raise RuntimeError('settings unreadable')
    ns = {'_cloudtak_caddy_bind_ip': lambda s: '10.10.10.206', 'load_settings': lambda: {},
          '_cloudtak_stream_host_pin': boom}
    exec(_func('_cloudtak_media_allow_hosts'), ns)
    assert ns['_cloudtak_media_allow_hosts']({}) == ['10.10.10.206', '127.0.0.1']


def _stream_name_ns(mode='remote', mediamtx=True, domain='stream.example.org', fqdn='example.org', pin=''):
    """The remote stream-name helper and the hosts function, with the box facts faked."""
    class _Os:
        class path:
            @staticmethod
            def exists(p):
                return mediamtx and p == '/usr/local/bin/mediamtx'
    ns = {'os': _Os, '_get_cloudtak_deployment_config': lambda s: {'target_mode': mode},
          '_get_service_domain': lambda s, key: domain if key == 'mediamtx' else '',
          '_cloudtak_caddy_bind_ip': lambda s: '10.10.10.204',
          'load_settings': lambda: {'fqdn': fqdn},
          '_cloudtak_stream_host_pin': lambda s: pin}
    exec(_func('_cloudtak_stream_allow_name'), ns)
    exec(_func('_cloudtak_media_allow_hosts'), ns)
    return ns


def test_remote_cloudtak_allows_the_consoles_stream_name():
    """ops #1523, run fi-20261228-201510 (`--extra remote --remote-cloudtak`): the remote media container pulls
    rtsp://stream.<fqdn>:8554 and the name resolves to the console's private address. media-infra v9.19.0
    compares the NAME with the list, so the list needs the name, not only the console address."""
    ns = _stream_name_ns()
    s = {'fqdn': 'example.org'}
    assert ns['_cloudtak_stream_allow_name'](s) == 'stream.example.org'
    assert ns['_cloudtak_media_allow_hosts'](s) == ['10.10.10.204', '127.0.0.1', 'stream.example.org']
    # a custom stream domain and capitals: the list holds the lower-case name
    ns = _stream_name_ns(domain='Video.Example.ORG')
    assert ns['_cloudtak_media_allow_hosts']({'fqdn': 'example.org'})[-1] == 'video.example.org'


def test_stream_name_is_left_out_when_there_is_nothing_to_name():
    s = {'fqdn': 'example.org'}
    # a local CloudTAK: the pin gives the name, the remote helper must stay out of the way
    ns = _stream_name_ns(mode='local')
    assert ns['_cloudtak_stream_allow_name'](s) == ''
    assert ns['_cloudtak_media_allow_hosts'](s) == ['10.10.10.204', '127.0.0.1']
    ns = _stream_name_ns(mode='local', pin='stream.example.org:10.10.10.204')
    assert ns['_cloudtak_media_allow_hosts'](s) == ['10.10.10.204', '127.0.0.1', 'stream.example.org']
    # no MediaMTX on the console: no name to pull from
    assert _stream_name_ns(mediamtx=False)['_cloudtak_stream_allow_name'](s) == ''
    # no domain
    assert _stream_name_ns(domain='')['_cloudtak_stream_allow_name'](s) == ''
    assert _stream_name_ns()['_cloudtak_stream_allow_name']({}) == ''
    # a name that is not a host name is dropped by the hosts function
    ns = _stream_name_ns(domain='bad host;rm.example.org')
    assert ns['_cloudtak_media_allow_hosts'](s) == ['10.10.10.204', '127.0.0.1']


def test_a_settings_error_on_the_remote_name_never_stops_the_list():
    def boom(s):
        raise RuntimeError('settings unreadable')
    ns = _stream_name_ns()
    ns['_get_cloudtak_deployment_config'] = boom
    assert ns['_cloudtak_stream_allow_name']({'fqdn': 'example.org'}) == ''
    assert ns['_cloudtak_media_allow_hosts']({'fqdn': 'example.org'}) == ['10.10.10.204', '127.0.0.1']


def test_heal_holds_a_lock():
    body = _func('_cloudtak_media_allow_heal')
    assert '_cloudtak_media_allow_lock.acquire(' in body and '_cloudtak_media_allow_lock.release()' in body
    assert re.search(r'^_cloudtak_media_allow_lock = threading\.Lock\(\)', APP, re.M)


# ── wired in at deploy, restart, update and console start ────────────────────

def test_runs_with_the_upload_limit_heal_on_every_deploy_restart_and_update_path():
    lines = APP.splitlines()
    sites = [i for i, l in enumerate(lines) if re.match(r'\s+_cloudtak_upload_limit_heal\(plog=', l)]
    paired = [i for i in sites if '_cloudtak_media_allow_heal(' in lines[i + 1]]
    # deploy local + remote, restart local + remote, update (local and remote share one line)
    assert len(paired) >= 5, 'deploy, restart and update must all write the video allow-list'
    update = APP[APP.index('_cloudtak_postgis_extensions_upgrade(plog=plog, remote_cfg=(remote_cfg if is_remote else None))'):]
    assert '_cloudtak_media_allow_heal(plog=plog, remote_cfg=(remote_cfg if is_remote else None), wait=True)' in update[:1500]


def test_runs_after_every_console_start():
    start = APP[APP.index('def _startup_heal_cloudtak_etl_layer'):]
    start = start[:start.index('_startup_heal_cloudtak_etl_layer()\n')]
    assert '_cloudtak_media_allow_heal()' in start
    assert '_cloudtak_stack_busy_procs()' in start


def test_runs_after_the_stream_name_pin_is_made_by_the_mediamtx_link():
    """ops #1523: a fresh install deploys CloudTAK before MediaMTX, so the allow list is first written
    when there is no stream-name pin (no /usr/local/bin/mediamtx yet). The MediaMTX link converge
    makes the pin (_cloudtak_refresh_override) and must then write the allow list again, or
    media-infra v9.19.0 refuses rtsp://stream.<fqdn>:8554 (video check FAIL on all three platforms)."""
    body = _func('_mediamtx_converge_cloudtak_read')
    refresh = body.index('_cloudtak_refresh_override(_log)')
    heal = body.index('_cloudtak_media_allow_heal(plog=_log, wait=_ov_changed)')
    assert refresh < heal < body.index("cfg_path = '/usr/local/etc/mediamtx.yml'")
    # local CloudTAK only, and never while the operator has hands off the module
    guard = body.rindex('if not remote_mode', 0, refresh)
    assert guard < refresh and '_hands_off_skip' in body[guard:refresh]
    # a failure of the heal never stops the MediaMTX link
    assert 'allow-list skipped (non-fatal)' in body


def test_a_remote_cloudtak_gets_the_allow_list_again_when_the_mediamtx_link_converges():
    """ops #1523: on a fresh install the remote CloudTAK is deployed before MediaMTX exists, so its first
    list has no stream name. The MediaMTX link converge writes it again once MediaMTX is installed."""
    body = _func('_mediamtx_converge_cloudtak_read')
    assert 'elif (remote_mode and probe' in body, 'no remote-mode branch that writes the allow list'
    start = body.index('elif (remote_mode and probe')
    branch = body[start:body.index("cfg_path = '/usr/local/etc/mediamtx.yml'")]
    assert "os.path.exists('/usr/local/bin/mediamtx')" in branch
    assert "_hands_off_skip('cloudtak'" in branch
    assert "_cloudtak_media_allow_heal(plog=_log, remote_cfg=cfg.get('remote'), wait=False)" in branch
    assert 'Remote CloudTAK video allow-list skipped (non-fatal)' in branch


def test_the_setting_is_written_through_the_config_api_with_only_this_key():
    js = _js()
    assert "'/api/config" in js or "/api/config'" in js
    assert "'media::proxy::allow'" in js and 'PUT' in js
    assert 'media::url' not in js
