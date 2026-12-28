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
"""The TAK Simulator makes its own test video (ops #2287).

Every Simulator video (the drone feed `uas1`, CAM NORTH `cam-north`) stayed on "Buffering" in
CloudTAK: the scenario wrote a link, and nothing published the stream to MediaMTX. The engine
now runs one fixed-argument `ffmpeg` publisher per stream the running scenario names and stops it
with the scenario. MediaMTX gets one entry for it: its own user with a generated password,
`publish` only, on the Simulator's stream names only (never `all`).

Proof test: test_a_scenario_with_video_publishes_its_streams fails on the base (no publisher
code in the engine) and passes with the fix.
"""

import ast
import os
import pathlib
import re
import subprocess
import sys
import time
import types
from urllib.parse import quote

import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / 'simulator'))
sys.path.insert(0, str(REPO))

from engine import core, scenario as sc  # noqa: E402
from engine import video  # noqa: E402
import modules.simulator as simmod  # noqa: E402

APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


class FakeProc:
    def __init__(self, argv, **kw):
        self.argv = argv
        self.kw = kw
        self.dead = False
        self.terminated = False
        self.killed = False

    def poll(self):
        return 0 if self.dead else None

    def terminate(self):
        self.terminated = True
        self.dead = True

    def kill(self):
        self.killed = True
        self.dead = True

    def wait(self, timeout=None):
        return 0


def _pubs(base='rtsp://host.docker.internal:8554', user='', password='', **kw):
    procs, logs = [], []

    def popen(argv, **k):
        p = FakeProc(argv, **k)
        procs.append(p)
        return p
    return video.Publishers(base, user, password, logs.append, popen=popen, **kw), procs, logs


# ── the ffmpeg command: fixed list, strict names ──────────────────────────────

def test_argv_is_a_fixed_list_and_the_stream_is_its_last_part():
    argv = video.build_argv('uas1', 'rtsp://host.docker.internal:8554')
    assert isinstance(argv, list) and argv[0] == 'ffmpeg'
    assert argv[-1] == 'rtsp://host.docker.internal:8554/uas1'
    assert argv[argv.index('-f', argv.index('-i')) + 1] == 'rtsp'
    assert '-nostdin' in argv


def test_ffmpeg_gets_one_lavfi_input_one_protocol_set_and_one_thread():
    argv = video.build_argv('uas1', 'rtsp://host.docker.internal:8554')
    assert argv.count('-i') == 1 and argv[argv.index('-i') - 2:argv.index('-i') + 2] == ['-f', 'lavfi', '-i', argv[argv.index('-i') + 1]]
    assert argv[argv.index('-i') + 1].split('=')[0] in ('testsrc2', 'smptebars')
    assert argv[argv.index('-protocol_whitelist') + 1] == 'rtsp,tcp,rtp'
    assert argv[argv.index('-threads') + 1] == '1'
    assert not any('drawtext' in a or 'fontfile' in a or 'text=' in a for a in argv)   # no scenario text on screen


def test_bad_stream_names_never_reach_ffmpeg():
    for bad in ('', 'a b', 'a;b', 'a/b', '../x', '-f', '$(id)', 'a\nb', 'a' * 33, '`id`', 'a?x=1', 'ü',
                'UAS 1; rm -rf /', 'CAM NORTH', 'Cam', 'a_b', '-x', 'x\n', 'a:b@c'):
        assert not video.valid_stream(bad), bad
        try:
            video.build_argv(bad, 'rtsp://h:8554')
        except ValueError:
            pass
        else:
            raise AssertionError(f'built a command for {bad!r}')
    for good in ('uas1', 'cam-north', 'sim-a-9', 'a' * 32):
        assert video.valid_stream(good)


def test_bad_publish_urls_are_refused():
    for bad in ('', 'http://h:8554', 'rtsp://h:8554/x', 'rtsp://h:8554 -f x', 'rtsp://a@h:8554', 'rtsps://h:8555',
                'rtsp://h:8554;id', 'file:///etc/passwd', 'rtsp://'):
        assert not video.valid_base(bad), bad
    p, procs, logs = _pubs(base='rtsp://h:8554/../x')
    assert not p.enabled and p.ensure('uas1') is False and procs == []


def test_popen_gets_a_list_and_no_shell():
    p, procs, _ = _pubs()
    assert p.ensure('uas1')
    assert procs[0].kw.get('shell') is False and isinstance(procs[0].argv, list)
    src = (REPO / 'simulator' / 'engine' / 'video.py').read_text()
    assert 'shell=True' not in src and 'os.system' not in src and 'os.popen' not in src


def test_login_goes_to_the_local_relay_and_never_into_a_log():
    # ops #2332: the login is not in the ffmpeg arguments any more; the relay adds it.
    p, procs, logs = _pubs(user='publish', password='p@ss:w/rd#1')
    assert p.ensure('uas1')
    assert re.fullmatch(r'rtsp://127\.0\.0\.1:[0-9]+/uas1', procs[0].argv[-1])
    p.stop()
    assert all('p@ss' not in m and 'p%40ss' not in m for m in logs)
    assert 'p@ss' not in repr(p.status()) and 'publish' not in repr(p.status())


def test_a_failed_start_logs_without_the_password():
    def boom(argv, **k):
        raise OSError(f'cannot run {argv[-1]}')
    logs = []
    p = video.Publishers('rtsp://h:8554', 'publish', 'sekret', logs.append, popen=boom)
    assert p.ensure('uas1') is False
    assert logs and all('sekret' not in m for m in logs)


def test_the_password_is_in_no_log_line_no_status_and_no_page_text():
    """PROOF (Security 5): force a publish failure (start error, then a publisher that dies at
    once, over and over) and read everything the engine shows: log, publishers status, run status."""
    secret = 'S3cretPubPw9'
    logs = []

    def boom(argv, **k):
        raise OSError(f'cannot run {argv}')
    p = video.Publishers('rtsp://h:8554', 'simulator', secret, logs.append, popen=boom)
    assert p.ensure('uas1') is False
    q, procs, qlogs = _pubs(user='simulator', password=secret)
    run = _run_with_video(q)
    for _ in range(3):
        for e in run.entities:
            run._emit_pli(e)
        for x in procs:
            x.dead = True
        q.watch()
    shown = repr(logs) + repr(qlogs) + repr(q.status()) + repr(run.snapshot())
    import json
    shown += json.dumps(run.snapshot(), default=str)
    assert secret not in shown and quote(secret, safe='') not in shown
    assert not re.search(r'simulator:(?!\*\*\*)', shown)      # the login name may show; its password never
    assert any('stopped right after it started' in m for m in qlogs)     # the hint names no login


def test_a_hostile_callsign_or_stream_reaches_no_ffmpeg_argument():
    """PROOF (Security 3): scenario text is untrusted. A hostile callsign is never used in the
    command; a stream name that is valid for the scenario but not publishable gets no process."""
    import json
    from engine.sim import Run
    hostile = "x';$(id)`touch /tmp/pwn` \\n -f lavfi -i /etc/passwd"
    raw = json.loads((REPO / 'simulator' / 'scenarios' / 'drone-patrol.json').read_text())
    raw['entities'].append({'id': 'h1', 'callsign': hostile[:32], 'type': 'b-m-p-s-p-loc', 'team': 'Cyan',
                            'interval_s': 5, 'stale_s': 60, 'video': {'stream': 'Cam_North'},
                            'path': {'kind': 'static', 'at': [10, 10]}})
    doc = sc.validate(raw, 'hostile')
    p, procs, logs = _pubs()
    lane = types.SimpleNamespace(exercise=False, channel='tak_simulation', send=lambda *a, **k: True,
                                 flush=lambda **k: None, stop=lambda: None, connected=True, stats=lambda: {})
    run = Run(doc, {'center': (0.0, 0.0), 'tempo': 1.0, 'loop': None, 'params': {'max_msgs_per_sec': 50}},
              {'1': lane}, lambda m: None, 'rtsp://stream.x:8554', 'tak_simulation', publishers=p)
    for e in run.entities:
        run._emit_pli(e)
    streams = sorted(x.argv[-1].rsplit('/', 1)[1] for x in procs)
    assert streams == ['uas1']                                   # 'Cam_North' got no process
    assert all(hostile[:10] not in ' '.join(x.argv) for x in procs)
    assert any('not publishable' in m for m in logs)


# ── life cycle ────────────────────────────────────────────────────────────────

def test_one_publisher_per_stream_and_ensure_is_idempotent():
    p, procs, _ = _pubs()
    for _ in range(5):
        p.ensure('uas1')
    p.ensure('cam-north')
    assert [x.argv[-1].rsplit('/', 1)[1] for x in procs] == ['uas1', 'cam-north']
    assert p.status() == {'enabled': True, 'streams': ['cam-north', 'uas1']}


def test_stop_ends_every_publisher_and_nothing_starts_after_it():
    p, procs, _ = _pubs()
    p.ensure('uas1')
    p.ensure('cam-north')
    p.stop()
    assert all(x.terminated for x in procs)
    assert p.ensure('uas1') is False and len(procs) == 2
    p.stop()                                    # twice is fine
    assert p.status()['streams'] == []


def test_a_dead_publisher_is_started_again_with_a_back_off_not_in_a_tight_loop(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(video.time, 'monotonic', lambda: now[0])
    p, procs, _ = _pubs()
    p.ensure('uas1')
    procs[0].dead = True                        # MediaMTX restarted, ffmpeg exited
    assert p.ensure('uas1') is True and len(procs) == 2
    procs[1].dead = True
    assert p.ensure('uas1') is False and len(procs) == 2     # inside the back-off window
    now[0] += 60
    assert p.ensure('uas1') is True and len(procs) == 3


def test_no_more_than_the_cap_of_streams():
    p, procs, _ = _pubs(max_streams=2)
    assert p.ensure('a1') and p.ensure('a2') and not p.ensure('a3')
    assert len(procs) == 2


def _scenario_with_streams(n):
    import json
    raw = json.loads((REPO / 'simulator' / 'scenarios' / 'drone-patrol.json').read_text())
    for i in range(n):
        raw['entities'].append({'id': f'v{i}', 'callsign': f'V{i}', 'type': 'b-m-p-s-p-loc', 'team': 'Cyan',
                                'interval_s': 5, 'stale_s': 60, 'video': {'stream': f'cam-{i}'},
                                'path': {'kind': 'static', 'at': [10, 10]}})
    for e in raw['entities']:
        if e.get('video') and e['id'] != 'v0' and not e['id'].startswith('v'):
            e.pop('video')
    return raw


def test_a_scenario_that_names_more_than_eight_streams_is_refused_with_a_plain_message():
    """PROOF (Security 6): the cap is checked when the scenario is read, so no run starts."""
    sc.validate(_scenario_with_streams(8), 'eight')
    try:
        sc.validate(_scenario_with_streams(9), 'nine')
    except sc.ScenarioError as e:
        assert any('at most 8 test pictures' in m for m in e.errors), e.errors
    else:
        raise AssertionError('nine streams were accepted')
    # entities that share a stream count once
    raw = _scenario_with_streams(9)
    for e in raw['entities']:
        if e['id'].startswith('v'):
            e['video'] = {'stream': 'cam-0'}
    sc.validate(raw, 'shared')


def test_no_publish_url_means_links_only():
    p, procs, _ = _pubs(base='')
    assert not p.enabled and p.ensure('uas1') is False and procs == []


# ── engine wiring ─────────────────────────────────────────────────────────────

def test_config_reads_the_publish_settings():
    cfg = core.config_from_env({'SIM_VIDEO_RTSP_BASE': 'rtsp://stream.x:8554',
                                'SIM_VIDEO_PUBLISH_URL': 'rtsp://host.docker.internal:8554',
                                'SIM_VIDEO_PUBLISH_USER': 'publish', 'SIM_VIDEO_PUBLISH_PASS': 'pw'})
    assert (cfg['video_publish_url'], cfg['video_publish_user'], cfg['video_publish_pass']) == (
        'rtsp://host.docker.internal:8554', 'publish', 'pw')
    assert core.config_from_env({})['video_publish_url'] == ''


def _run_with_video(publishers):
    import json
    from engine.sim import Run
    raw = json.loads((REPO / 'simulator' / 'scenarios' / 'drone-patrol.json').read_text())
    raw['entities'].append({'id': 'cam', 'callsign': 'CAM NORTH', 'type': 'b-m-p-s-p-loc', 'team': 'Cyan',
                            'interval_s': 5, 'stale_s': 60, 'video': {'stream': 'cam-north'},
                            'path': {'kind': 'static', 'at': [10, 10]}})
    doc = sc.validate(raw, 'vid')
    params = {'center': (0.0, 0.0), 'tempo': 1.0, 'loop': None, 'params': {'max_msgs_per_sec': 50}}
    lane = types.SimpleNamespace(exercise=False, channel='tak_simulation', send=lambda *a, **k: True,
                                 flush=lambda **k: None, stop=lambda: None, connected=True,
                                 stats=lambda: {})
    return Run(doc, params, {'1': lane}, lambda m: None, 'rtsp://stream.x:8554', 'tak_simulation',
               publishers=publishers)


def test_a_scenario_with_video_publishes_its_streams():
    """PROOF: the links the scenario writes have a publisher behind them, and Stop ends them."""
    p, procs, _ = _pubs()
    run = _run_with_video(p)
    for e in run.entities:
        run._emit_pli(e)                        # what the run loop does for every entity
    assert sorted(x.argv[-1].rsplit('/', 1)[1] for x in procs) == ['cam-north', 'uas1']
    assert run._video_url(run.by_id['uas1']) == 'rtsp://stream.x:8554/uas1'
    run.state = 'running'
    run.stop('test')
    assert all(x.terminated for x in procs) and p.status()['streams'] == []


def test_no_publishers_object_keeps_the_old_behaviour():
    run = _run_with_video(None)
    assert run._video_url(run.by_id['uas1']) == 'rtsp://stream.x:8554/uas1'
    assert run.snapshot()['video'] == {'enabled': False, 'streams': []}


def test_the_dockerfile_installs_ffmpeg_from_the_pinned_base_and_checks_it():
    df = (REPO / 'simulator' / 'Dockerfile').read_text()
    assert re.search(r'^FROM python:3\.12-slim@sha256:[0-9a-f]{64}$', df, re.M)
    assert 'apt-get install -y --no-install-recommends ffmpeg' in df
    assert 'rm -rf /var/lib/apt/lists/*' in df
    assert df.index('ffmpeg') < df.index('USER 10001')
    assert 'curl' not in df and 'wget' not in df and 'http' not in df.split('FROM', 1)[1].replace('https://', '')


def test_the_container_has_process_and_memory_limits_and_keeps_its_lock_down():
    c = yaml.safe_load(simmod.SIM_DOCKER_COMPOSE.format(version='x', uid=1000, gid=1000, port=5090,
                                                       infratak_net='infratak'))['services']['simulator']
    assert c['pids_limit'] == 256 and c['mem_limit'] == '1g'
    assert c['read_only'] is True and c['cap_drop'] == ['ALL'] and c['security_opt'] == ['no-new-privileges:true']
    assert c['tmpfs'] == ['/tmp'] and not any('docker.sock' in v for v in c['volumes'])


# ── MediaMTX publish entry ────────────────────────────────────────────────────

import base64, hashlib  # noqa: E402
PW = 'f0e1d2c3b4a5968778695a4b3c2d1e0f'
PASS_HASH = 'sha256:' + base64.b64encode(hashlib.sha256(PW.encode()).digest()).decode()
PATH_RE = simmod.SIM_PUBLISH_PATH_RE

MTX = """logLevel: info
authMethod: internal
authInternalUsers:
- user: any
  ips: ['127.0.0.1', '::1']
  permissions:
  - action: read
  - action: publish
  - action: api
- user: ops
  pass: x
  permissions:
  - action: publish
authHTTPAddress:
"""


def _load(*names, **extra):
    src = ''
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name in names:
            src += ast.get_source_segment(APP, n) + '\n\n'
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in names for t in n.targets):
            src += ast.get_source_segment(APP, n) + '\n\n'
    ns = {'os': os, 're': re, 'subprocess': subprocess, '_sudo_wrap': lambda c: c}
    ns.update(extra)
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns


_SIM_NAMES = ('_MTX_SIM_PUBLISH_MARK', '_MTX_SIM_PUBLISH_USER', '_MTX_SIM_PUBLISH_PASS_RE',
              '_MTX_SIM_PUBLISH_PATH_RE', '_mediamtx_simulator_publish_patch')


def _patch(text, subnets, pass_hash=PASS_HASH, path_re=PATH_RE):
    ns = _load(*_SIM_NAMES)
    return ns['_mediamtx_simulator_publish_patch'](text, subnets, pass_hash, path_re)


def test_entry_is_its_own_user_with_a_password_publish_only_on_its_own_paths():
    """PROOF (Security 4): not `any`, not passwordless, not `all` paths."""
    out = _patch(MTX, ['172.18.0.0/16'])
    users = yaml.safe_load(out)['authInternalUsers']
    new = users[0]
    assert new['user'] == 'simulator' and new['user'] != 'any'
    assert new['pass'] == PASS_HASH and PW not in out                 # only the hash is in the yml
    assert new['ips'] == ['172.18.0.0/16']                            # second lock, not the only one
    assert len(new['permissions']) == 1 and new['permissions'][0]['action'] == 'publish'
    path = new['permissions'][0]['path']
    assert path == PATH_RE and path.startswith('~^') and path.endswith('$') and path != 'all'
    assert users[1:] == yaml.safe_load(MTX)['authInternalUsers']      # operator entries untouched


def test_no_entry_is_written_without_a_valid_password_hash_and_path_rule():
    """A missing or odd login or path never turns into a wider entry."""
    for h, r in (('', PATH_RE), (PASS_HASH, ''), ('plain', PATH_RE), (PASS_HASH, 'all'), (PASS_HASH, '~.+'),
                 (PASS_HASH, '~^.+$'), (PASS_HASH, "~^a$'\n- user: any"), (PASS_HASH, '~^a\n$')):
        assert _patch(MTX, ['172.18.0.0/16'], h, r) == MTX, (h, r)


def test_path_rule_covers_every_preset_stream_and_sim_names_and_nothing_else():
    import json
    rule = re.compile(PATH_RE[1:])
    names = set()
    for f in (REPO / 'simulator' / 'scenarios').glob('*.json'):
        for e in json.loads(f.read_text()).get('entities', []):
            if e.get('video'):
                names.add(e['video']['stream'])
    assert names and all(rule.search(n) for n in names), names
    assert set(simmod.SIM_PRESET_STREAMS) >= names
    for good in ('sim-a', 'sim-my-cam-2', 'sim-' + 'a' * 28):
        assert rule.search(good), good
    for bad in ('', 'all', 'sim-', 'sim', 'sim-' + 'a' * 29, 'front-door', 'tvr-main', 'uas10', 'xuas1',
                'uas1/x', 'cam-north2', 'Sim-a', 'sim-a\nx', 'live', 'cloudtak'):
        assert not rule.search(bad), bad
    assert all(video.valid_stream(n) for n in names)      # the engine can publish each one
    assert video.valid_stream('sim-' + 'a' * 28)


def test_entry_is_idempotent_follows_the_subnet_and_comes_out_again():
    once = _patch(MTX, ['172.18.0.0/16'])
    assert _patch(once, ['172.18.0.0/16']) == once
    moved = _patch(once, ['172.20.0.0/16'])
    assert moved.count('ops #2287') == 1 and '172.18' not in moved and '172.20.0.0/16' in moved
    assert _patch(moved, []) == MTX
    other = 'sha256:' + base64.b64encode(hashlib.sha256(b'other').digest()).decode()
    changed = _patch(once, ['172.18.0.0/16'], other)                   # a new password: one entry, new hash
    assert changed.count('ops #2287') == 1 and other in changed and PASS_HASH not in changed


def test_a_yml_without_the_user_list_is_never_touched():
    plain = 'logLevel: info\nrtsp: yes\n'
    assert _patch(plain, ['172.18.0.0/16']) == plain


def test_both_marker_entries_live_side_by_side():
    ns = _load('_MTX_CLOUDTAK_READ_MARK', '_mediamtx_cloudtak_read_patch', *_SIM_NAMES)
    both = ns['_mediamtx_simulator_publish_patch'](
        ns['_mediamtx_cloudtak_read_patch'](MTX, ['172.19.0.0/16']), ['172.18.0.0/16'], PASS_HASH, PATH_RE)
    users = yaml.safe_load(both)['authInternalUsers']
    assert {u['ips'][0]: u['permissions'][0]['action'] for u in users[:2]} == {
        '172.18.0.0/16': 'publish', '172.19.0.0/16': 'read'}
    back = ns['_mediamtx_simulator_publish_patch'](both, [])
    assert yaml.safe_load(back)['authInternalUsers'][0]['permissions'] == [{'action': 'read'}]
    assert back == ns['_mediamtx_cloudtak_read_patch'](MTX, ['172.19.0.0/16'])


def _converge_ns(tmp_path, subnets, active_after, calls, cfg_text=MTX):
    cfg = tmp_path / 'mediamtx.yml'
    cfg.write_text(cfg_text)
    state = {'restarts': 0}

    def run(cmd, **kw):
        calls.append(cmd)
        if 'restart' in cmd:
            state['restarts'] += 1
            return types.SimpleNamespace(returncode=0, stdout='', stderr='')
        if 'is-active' in cmd:
            ok = state['restarts'] == 0 or active_after(state['restarts'])
            return types.SimpleNamespace(returncode=0, stdout='active\n' if ok else 'failed\n', stderr='')
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    def write_priv(path, text):
        pathlib.Path(path).write_text(text)
    real_exists = os.path.exists
    fake_os = types.SimpleNamespace(
        path=types.SimpleNamespace(
            exists=lambda p: True if p in ('/usr/local/bin/mediamtx', '/usr/local/etc/mediamtx.yml')
            else real_exists(p),
            expanduser=lambda p: str(tmp_path / 'nohome' / p.lstrip('~/'))))
    real_open = open

    def fake_open(path, *a, **k):
        return real_open(cfg if path == '/usr/local/etc/mediamtx.yml' else path, *a, **k)
    ns = _load(*_SIM_NAMES, '_mediamtx_converge_simulator_publish',
               _b64=base64, hashlib=hashlib, os=fake_os, re=re, time=types.SimpleNamespace(sleep=lambda s: None),
               subprocess=types.SimpleNamespace(run=run), open=fake_open,
               _write_priv=lambda path, text, **kw: pathlib.Path(
                   str(cfg) + path[len('/usr/local/etc/mediamtx.yml'):]).write_text(text),
               _read_priv=lambda p: cfg.read_text(),
               _cloudtak_media_subnets=lambda container='x': subnets)
    return ns, cfg, state


def test_converge_writes_the_entry_restarts_once_and_is_quiet_when_current(tmp_path):
    calls = []
    ns, cfg, state = _converge_ns(tmp_path, ['172.18.0.0/16'], lambda n: True, calls)
    logs = []
    conv = ns['_mediamtx_converge_simulator_publish']
    assert conv(logs.append, password=PW, path_re=PATH_RE) is True
    text = cfg.read_text()
    assert 'ops #2287' in text and state['restarts'] == 1
    assert PASS_HASH in text and PW not in text and PW not in repr(logs)     # hash in the file, never the password
    assert conv(logs.append, password=PW, path_re=PATH_RE) is False          # idempotent
    assert state['restarts'] == 1
    assert (tmp_path / 'mediamtx.yml.bak-simulator').read_text() == MTX      # the old file is kept


def test_converge_without_a_login_writes_no_entry_and_removes_an_old_one(tmp_path):
    calls = []
    ns, cfg, state = _converge_ns(tmp_path, ['172.18.0.0/16'], lambda n: True, calls)
    conv = ns['_mediamtx_converge_simulator_publish']
    assert conv(lambda m: None) is False and cfg.read_text() == MTX and state['restarts'] == 0
    assert conv(lambda m: None, password=PW) is False and cfg.read_text() == MTX      # no path rule
    assert conv(lambda m: None, password=PW, path_re=PATH_RE) is True
    assert conv(lambda m: None) is True and cfg.read_text() == MTX                 # login lost: entry out


def test_converge_puts_the_old_file_back_when_mediamtx_will_not_start(tmp_path):
    calls = []
    ns, cfg, state = _converge_ns(tmp_path, ['172.18.0.0/16'], lambda n: False, calls)
    logs = []
    assert ns['_mediamtx_converge_simulator_publish'](logs.append, password=PW, path_re=PATH_RE) is False
    assert cfg.read_text() == MTX                       # the box keeps its streams
    assert state['restarts'] == 2                       # one try, one restore
    assert any('old file is back' in m for m in logs)


def test_converge_changes_nothing_when_docker_does_not_answer_or_mid_deploy(tmp_path):
    calls = []
    ns, cfg, state = _converge_ns(tmp_path, None, lambda n: True, calls)
    assert ns['_mediamtx_converge_simulator_publish'](lambda m: None, password=PW, path_re=PATH_RE) is False
    assert cfg.read_text() == MTX and state['restarts'] == 0


def test_converge_removes_the_entry_when_the_simulator_is_gone(tmp_path):
    calls = []
    with_entry = _patch(MTX, ['172.18.0.0/16'])
    ns, cfg, state = _converge_ns(tmp_path, [], lambda n: True, calls, cfg_text=with_entry)
    assert ns['_mediamtx_converge_simulator_publish'](lambda m: None) is True      # uninstall passes no login
    assert cfg.read_text() == MTX and 'simulator' not in cfg.read_text()


def test_mediamtx_is_never_restarted_when_the_operator_stopped_it(tmp_path):
    calls = []
    ns, cfg, state = _converge_ns(tmp_path, ['172.18.0.0/16'], lambda n: True, calls)
    ns['subprocess'].run = lambda cmd, **kw: (calls.append(cmd) or types.SimpleNamespace(
        returncode=3, stdout='inactive\n' if 'is-active' in cmd else '', stderr=''))
    assert ns['_mediamtx_converge_simulator_publish'](lambda m: None, password=PW, path_re=PATH_RE) is True
    assert not any('restart' in c for c in calls)


# ── module side: where to publish, rebuild at startup ─────────────────────────

def _ctx(modules, settings=None, calls=None):
    st = dict(settings or {})
    return {'detect_modules': lambda fresh=False: modules, 'load_settings': lambda: st,
            'save_settings': lambda s: st.update(s), 'VERSION': '10.6.0', '_st': st}


def test_target_mediamtx_on_this_box_uses_its_own_generated_login(monkeypatch):
    monkeypatch.setattr(simmod.os.path, 'exists', lambda p: True)
    ctx = _ctx({'mediamtx': {'installed': True}})
    t = simmod._publish_target(ctx, {})
    assert (t['mode'], t['url'], t['user']) == ('mediamtx', 'rtsp://host.docker.internal:8554', 'simulator')
    assert re.fullmatch(r'[0-9a-f]{32}', t['password']) and ctx['_st']['simulator_publish_password'] == t['password']
    assert simmod._publish_target(ctx, {})['password'] == t['password']        # generated once, then kept
    assert simmod._publish_password(_ctx({}), create=False) == ''               # reading never creates


def test_target_remote_mediamtx_is_links_only(monkeypatch):
    monkeypatch.setattr(simmod.os.path, 'exists', lambda p: False)
    t = simmod._publish_target(_ctx({'mediamtx': {'installed': True}}), {})
    assert t['mode'] == 'none' and t['url'] == ''


def test_target_tvr_uses_the_publish_user_and_this_boxes_password(monkeypatch):
    monkeypatch.setattr(simmod.os.path, 'exists', lambda p: False)
    t = simmod._publish_target(_ctx({'tak_video_restreamer': {'installed': True}}),
                               {'tak_video_restreamer_publish_password': 'ab12cd'})
    assert (t['mode'], t['user'], t['password']) == ('tvr', 'publish', 'ab12cd')
    # an odd password is never written into the env file
    t = simmod._publish_target(_ctx({'tak_video_restreamer': {'installed': True}}),
                               {'tak_video_restreamer_publish_password': 'a\nSIM_X=1'})
    assert t['mode'] == 'none'


def test_target_nothing_installed_is_links_only():
    assert simmod._publish_target(_ctx({}), {})['mode'] == 'none'


def test_env_file_carries_the_publish_settings_and_is_private(tmp_path, monkeypatch):
    monkeypatch.setattr(simmod, 'SIM_INSTALL_DIR', str(tmp_path))
    monkeypatch.setattr(simmod.os.path, 'exists', lambda p: False)
    ctx = _ctx({'tak_video_restreamer': {'installed': True}})
    ctx['_get_service_domain'] = lambda s, k: 'stream.example.org'
    logs = []
    simmod._write_env(ctx, {'fqdn': 'example.org', 'tak_video_restreamer_publish_password': 'ab12cd'},
                      'tok', '10.6.0', logs.append)
    env = (tmp_path / '.env').read_text()
    assert 'SIM_VIDEO_PUBLISH_URL=rtsp://host.docker.internal:8554\n' in env
    assert 'SIM_VIDEO_PUBLISH_USER=publish\n' in env and 'SIM_VIDEO_PUBLISH_PASS=ab12cd\n' in env
    assert oct((tmp_path / '.env').stat().st_mode & 0o777) == '0o600'
    assert all('ab12cd' not in m for m in logs)


def test_env_file_for_mediamtx_has_the_simulator_login_in_a_private_file(tmp_path, monkeypatch):
    monkeypatch.setattr(simmod, 'SIM_INSTALL_DIR', str(tmp_path))
    monkeypatch.setattr(simmod.os.path, 'exists', lambda p: p == '/usr/local/bin/mediamtx')
    ctx = _ctx({'mediamtx': {'installed': True}})
    ctx['_get_service_domain'] = lambda s, k: 'stream.example.org'
    logs = []
    simmod._write_env(ctx, {'fqdn': 'example.org'}, 'tok', '10.6.0', logs.append)
    pw = ctx['_st']['simulator_publish_password']
    env = (tmp_path / '.env').read_text()
    assert 'SIM_VIDEO_PUBLISH_USER=simulator\n' in env and f'SIM_VIDEO_PUBLISH_PASS={pw}\n' in env
    assert oct((tmp_path / '.env').stat().st_mode & 0o777) == '0o600'
    assert all(pw not in m for m in logs)


def test_sync_hands_the_login_and_the_path_rule_to_the_mediamtx_entry_and_uninstall_clears_it():
    seen = {}
    ctx = _ctx({}, {'simulator_publish_password': PW})
    ctx['_mediamtx_converge_simulator_publish'] = lambda log, password='', path_re='': seen.update(p=password, r=path_re) or True
    assert simmod._sync_publish_entry(ctx, lambda m: None) is True
    assert seen == {'p': PW, 'r': simmod.SIM_PUBLISH_PATH_RE}
    assert 'simulator_publish_password' in simmod.SIM_SETTINGS_KEYS      # uninstall pops it


def _startup_ctx(tmp_path, monkeypatch, have, tried=None, entry=None):
    monkeypatch.setattr(simmod, 'SIM_INSTALL_DIR', str(tmp_path))
    (tmp_path / 'docker-compose.yml').write_text('x')
    # built from the source this console ships (a missing or different fingerprint is an
    # older engine: see the Santa Tracker tests below)
    st = {'simulator_enabled': True, 'simulator_version': have, 'simulator_source_hash': simmod._source_hash()}
    if tried:
        st['simulator_auto_rebuild_version'] = tried
    ctx = _ctx({}, st)
    ctx['_mediamtx_converge_simulator_publish'] = entry or (lambda log, password='', path_re='': False)
    started = []
    monkeypatch.setattr(simmod, 'start_rebuild', lambda c: started.append(1) or True)
    return ctx, started


def test_startup_rebuilds_once_when_the_image_is_older_than_the_console(tmp_path, monkeypatch):
    ctx, started = _startup_ctx(tmp_path, monkeypatch, '10.5.0')
    assert simmod.converge_startup(ctx, lambda m: None) is True and started == [1]
    # ops #2287: the start only COUNTS the try; the "done" marker is saved by a rebuild that worked
    assert 'simulator_auto_rebuild_version' not in ctx['_st']
    assert ctx['_st']['simulator_auto_rebuild_tries'] == '10.6.0:1'
    # the rebuild failed (version still old): the next starts of the SAME console try again,
    # but only AUTO_REBUILD_MAX_TRIES times in all, never in a loop
    for _ in range(simmod.AUTO_REBUILD_MAX_TRIES - 1):
        assert simmod.converge_startup(ctx, lambda m: None) is True
    assert len(started) == simmod.AUTO_REBUILD_MAX_TRIES
    assert simmod.converge_startup(ctx, lambda m: None) is False and len(started) == simmod.AUTO_REBUILD_MAX_TRIES


def test_startup_does_not_rebuild_when_versions_match_and_engine_is_new(tmp_path, monkeypatch):
    seen = []
    ctx, started = _startup_ctx(tmp_path, monkeypatch, '10.6.0', entry=lambda log, password='', path_re='': seen.append(1) or True)
    monkeypatch.setattr(simmod, '_ctl', lambda *a, **k: (200, {'ok': True, 'test_video': True, 'video_login': 'relay'}))
    assert simmod.converge_startup(ctx, lambda m: None) is True
    assert started == [] and seen == [1]


def test_startup_rebuilds_once_when_versions_match_but_engine_is_old(tmp_path, monkeypatch):
    # nuc case: dev build, same version string, image built before the publisher code existed
    ctx, started = _startup_ctx(tmp_path, monkeypatch, '10.6.0')
    monkeypatch.setattr(simmod, '_ctl', lambda *a, **k: (200, {'ok': True, 'version': '10.6.0'}))
    assert simmod.converge_startup(ctx, lambda m: None) is True and started == [1]
    assert 'simulator_auto_rebuild_version' not in ctx['_st']
    # rebuild did not help: the try counter stops it on the same console version
    for _ in range(simmod.AUTO_REBUILD_MAX_TRIES):
        simmod.converge_startup(ctx, lambda m: None)
    assert len(started) == simmod.AUTO_REBUILD_MAX_TRIES


def test_startup_leaves_an_engine_that_does_not_answer_alone(tmp_path, monkeypatch):
    ctx, started = _startup_ctx(tmp_path, monkeypatch, '10.6.0')
    monkeypatch.setattr(simmod, '_ctl', lambda *a, **k: (0, {}))
    simmod.converge_startup(ctx, lambda m: None)
    assert started == [] and 'simulator_auto_rebuild_version' not in ctx['_st']


def test_engine_health_reports_the_test_video_capability():
    body = (REPO / 'simulator' / 'engine' / 'control.py').read_text()
    assert "'test_video': True" in body


def test_startup_does_nothing_without_a_simulator(tmp_path, monkeypatch):
    monkeypatch.setattr(simmod, 'SIM_INSTALL_DIR', str(tmp_path))
    ctx = _ctx({}, {})
    assert simmod.converge_startup(ctx, lambda m: None) is False


# ── ops #2287 (Rocky 9 update): the one automatic rebuild was lost ────────────
# After Update Now the console starts, the converge thread runs ~20 s later, and the post-update
# steps restart takwerx-broker in the same minute. `docker compose` then failed with "cannot reach
# broker", and the marker had been saved BEFORE the rebuild, so no later start tried again: the
# box kept an image without ffmpeg (video "Buffering") until someone pressed Rebuild Now.

BROKER_DOWN = 'takwerx_broker: cannot reach broker: broker unreachable: [Errno 2] No such file or directory\n'


def _res(rc=0, out='', err=''):
    return types.SimpleNamespace(returncode=rc, stdout=out, stderr=err)


def _rebuild_env(tmp_path, monkeypatch, compose, health, have='10.5.0'):
    """_run_rebuild with every box-touching step stubbed. `compose` is a list of results handed out
    one per `docker compose` call; `health` is what the engine answers after the build."""
    monkeypatch.setattr(simmod, 'SIM_INSTALL_DIR', str(tmp_path))
    for name in ('_stage_build_dir', '_copy_presets', '_write_env', '_write_compose', '_write_lanes_json',
                 '_ensure_network', '_sync_publish_entry'):
        monkeypatch.setattr(simmod, name, lambda *a, **k: None)
    monkeypatch.setattr(simmod, '_heal_and_reenroll', lambda *a, **k: False)
    monkeypatch.setattr(simmod, '_ctl', lambda *a, **k: (200, {}))
    monkeypatch.setattr(simmod, '_wait_healthy', lambda *a, **k: health)
    monkeypatch.setattr(simmod, '_link_cloudtak', lambda *a, **k: (False, 'no CloudTAK'))
    naps = []
    # The module gets its own time stand-in, so no other thread's sleep can land in `naps` (ops #1446).
    fake_time = types.SimpleNamespace(**{k: getattr(time, k) for k in ('time', 'strftime', 'gmtime', 'monotonic')},
                                      sleep=lambda n: naps.append(n))
    monkeypatch.setattr(simmod, 'time', fake_time)
    calls = []
    ctx = _ctx({}, {'simulator_enabled': True, 'simulator_version': have,
                    'simulator_auto_rebuild_tries': '10.6.0:1'})
    ctx['_broker_compose'] = lambda d, action, timeout=0: calls.append(action) or compose.pop(0)
    simmod._rebuild_status.update({'running': True, 'complete': False, 'error': False, 'log': []})
    return ctx, calls, naps


def test_a_rebuild_that_worked_saves_the_marker_and_clears_the_tries(tmp_path, monkeypatch):
    ctx, calls, _ = _rebuild_env(tmp_path, monkeypatch, [_res()], {'ok': True, 'test_video': True})
    simmod._run_rebuild(ctx)
    assert simmod._rebuild_status['complete'] is True
    assert ctx['_st']['simulator_auto_rebuild_version'] == '10.6.0'
    assert ctx['_st']['simulator_version'] == '10.6.0'
    assert 'simulator_auto_rebuild_tries' not in ctx['_st']


def test_a_failed_rebuild_never_saves_the_marker(tmp_path, monkeypatch):
    ctx, calls, naps = _rebuild_env(tmp_path, monkeypatch, [_res(1, '', 'build failed: no space left')], None)
    simmod._run_rebuild(ctx)
    assert simmod._rebuild_status['error'] and 'simulator_auto_rebuild_version' not in ctx['_st']
    assert len(calls) == 1 and naps == []                  # not a broker error: no retry


def test_a_rebuilt_engine_without_test_video_does_not_count_as_done(tmp_path, monkeypatch):
    ctx, _, _ = _rebuild_env(tmp_path, monkeypatch, [_res()], {'ok': True})
    simmod._run_rebuild(ctx)
    assert 'simulator_auto_rebuild_version' not in ctx['_st']
    assert ctx['_st']['simulator_auto_rebuild_tries'] == '10.6.0:1'      # kept: counts toward the limit


def test_the_rebuild_waits_for_the_broker_and_tries_again(tmp_path, monkeypatch):
    """The Rocky 9 failure: the broker is down at first, back on the retry."""
    ctx, calls, naps = _rebuild_env(tmp_path, monkeypatch,
                                    [_res(125, '', BROKER_DOWN), _res(125, '', BROKER_DOWN), _res(0, 'built')],
                                    {'ok': True, 'test_video': True})
    simmod._run_rebuild(ctx)
    assert len(calls) == 3 and naps == [simmod.REBUILD_BROKER_WAIT_SECS] * 2
    assert simmod._rebuild_status['complete'] is True
    assert ctx['_st']['simulator_auto_rebuild_version'] == '10.6.0'


def test_a_broker_that_stays_down_ends_in_an_error_with_no_marker(tmp_path, monkeypatch):
    n = simmod.REBUILD_BROKER_RETRIES + 1
    ctx, calls, naps = _rebuild_env(tmp_path, monkeypatch, [_res(125, '', BROKER_DOWN) for _ in range(n)], None)
    simmod._run_rebuild(ctx)
    assert len(calls) == n and len(naps) == simmod.REBUILD_BROKER_RETRIES      # bounded
    assert simmod._rebuild_status['error'] and 'simulator_auto_rebuild_version' not in ctx['_st']


def test_the_marker_is_saved_nowhere_before_the_rebuild_works():
    """Every writer of the marker, read from the source: only the rebuild's success path may save it.
    `converge_startup` and `start_rebuild` must not."""
    body = (REPO / 'modules' / 'simulator.py').read_text()
    for fn in ('def converge_startup(', 'def start_rebuild('):
        seg = body[body.index(fn):]
        seg = seg[:seg.index('\ndef ', 10)]
        assert "['simulator_auto_rebuild_version']" not in seg, fn
    seg = body[body.index('def _run_rebuild('):]
    seg = seg[:seg.index('\ndef ', 10)]
    assert seg.count("['simulator_auto_rebuild_version']") == 1
    assert seg.index("'test_video' in health") < seg.index("['simulator_auto_rebuild_version']")
    assert 'simulator_auto_rebuild_tries' in simmod.SIM_SETTINGS_KEYS and 'simulator_auto_rebuild_version' in simmod.SIM_SETTINGS_KEYS


def test_startup_tries_again_when_the_marker_says_done_but_the_engine_cannot_publish(tmp_path, monkeypatch):
    """A box left by the old code: marker = this version, image without ffmpeg."""
    ctx, started = _startup_ctx(tmp_path, monkeypatch, '10.6.0', tried='10.6.0')
    monkeypatch.setattr(simmod, '_ctl', lambda *a, **k: (200, {'ok': True, 'version': '10.6.0'}))
    assert simmod.converge_startup(ctx, lambda m: None) is True and started == [1]


def test_startup_does_not_count_a_try_when_a_rebuild_is_already_running(tmp_path, monkeypatch):
    ctx, started = _startup_ctx(tmp_path, monkeypatch, '10.5.0')
    monkeypatch.setattr(simmod, 'start_rebuild', lambda c: False)
    assert simmod.converge_startup(ctx, lambda m: None) is False
    assert 'simulator_auto_rebuild_tries' not in ctx['_st']


def test_hooks_are_wired_in_deploy_rebuild_uninstall_and_console_start():
    body = (REPO / 'modules' / 'simulator.py').read_text()
    for fn in ('def deploy(', 'def _run_rebuild(', 'def uninstall('):
        seg = body[body.index(fn):]
        seg = seg[:seg.index('\ndef ', 10)] if '\ndef ' in seg[10:] else seg
        assert '_sync_publish_entry(' in seg, fn
    assert "'_mediamtx_converge_simulator_publish': _mediamtx_converge_simulator_publish" in APP


def test_startup_converge_runs_after_the_module_registry_is_loaded():
    """Box test, Dec 15 (ops #2287): `_startup_migrations` runs BEFORE the module registry loads, so
    `mod_registry.simulator` did not exist there ("module 'modules' has no attribute 'simulator'")
    and Update Now never rebuilt the old image. The converge must start as a thread after
    `init_registry` (same as the Wazuh check), and must not sit in `_startup_migrations`."""
    mig = APP[APP.index('def _startup_migrations'):]
    mig = mig[:mig.index('\ndef ', 10)]
    assert 'converge_startup(' not in mig
    init = APP.index('mod_registry.init_registry(app, _MODULE_CTX, login_required)')
    hook = APP.index("threading.Thread(target=_simulator_video_converge_on_start, daemon=True, name='simulator-video-converge').start()")
    assert hook > init
    fn = APP[APP.index('def _simulator_video_converge_on_start'):hook]
    assert "mod_registry.MODULES.get('simulator')" in fn and 'converge_startup(mod_registry.get_ctx()' in fn
    assert 'except Exception' in fn         # never stops the console


def test_target_when_detection_fails_is_links_only_and_does_not_raise():
    def boom(fresh=False):
        raise RuntimeError('x')
    assert simmod._publish_target({'detect_modules': boom}, {})['mode'] == 'none'
    assert simmod._publish_target({}, {})['mode'] == 'none'


def test_resync_puts_the_entry_back_after_a_mediamtx_redeploy(tmp_path, monkeypatch):
    """Box test, Dec 15 (ops #2287): Remove then Deploy MediaMTX writes a new yml without the
    Simulator's entry, and nothing put it back until a console restart: scenarios ran with no video."""
    monkeypatch.setattr(simmod, 'SIM_INSTALL_DIR', str(tmp_path))
    (tmp_path / 'docker-compose.yml').write_text('x')
    seen = {}
    ctx = _ctx({}, {'simulator_enabled': True, 'simulator_publish_password': PW})
    ctx['_mediamtx_converge_simulator_publish'] = lambda log, password='', path_re='': seen.update(p=password, r=path_re) or True
    assert simmod.resync_publish_entry(ctx, lambda m: None) is True
    assert seen == {'p': PW, 'r': simmod.SIM_PUBLISH_PATH_RE}


def test_resync_does_nothing_without_a_simulator_and_never_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(simmod, 'SIM_INSTALL_DIR', str(tmp_path))     # no compose file here
    called = []
    ctx = _ctx({}, {'simulator_enabled': True})
    ctx['_mediamtx_converge_simulator_publish'] = lambda *a, **k: called.append(1) or True
    assert simmod.resync_publish_entry(ctx, lambda m: None) is False and not called
    assert simmod.resync_publish_entry({}, lambda m: None) is False


def test_mediamtx_deploy_calls_the_simulator_resync_before_it_reports_done():
    i = APP.index("mod_registry.simulator.resync_publish_entry(mod_registry.get_ctx(), plog)")
    seg = APP[APP.rindex('plog("━━━', 0, i):APP.index("mediamtx_deploy_status.update({'running': False, 'complete': True", i)]
    assert "_mediamtx_converge_cloudtak_read(plog)" in seg and 'except Exception' in seg
    assert "mod_registry.MODULES.get('simulator')" in seg


# ── same VERSION, new simulator source (Santa Tracker on test12, Dec 17) ──
def test_startup_rebuilds_when_the_source_changed_under_the_same_version(tmp_path, monkeypatch):
    ctx, started = _startup_ctx(tmp_path, monkeypatch, '10.6.0')
    ctx['_st']['simulator_source_hash'] = 'older-source'
    monkeypatch.setattr(simmod, '_ctl', lambda *a, **k: (200, {'ok': True, 'test_video': True}))
    assert simmod.converge_startup(ctx, lambda m: None) is True and started == [1]
    assert ctx['_st']['simulator_auto_rebuild_tries'].startswith('10.6.0+')


def test_startup_rebuilds_a_box_that_never_saved_a_source_fingerprint(tmp_path, monkeypatch):
    ctx, started = _startup_ctx(tmp_path, monkeypatch, '10.6.0')
    ctx['_st'].pop('simulator_source_hash')
    monkeypatch.setattr(simmod, '_ctl', lambda *a, **k: (200, {'ok': True, 'test_video': True}))
    assert simmod.converge_startup(ctx, lambda m: None) is True and started == [1]


def test_rebuild_now_shows_when_the_source_changed():
    ctx = _ctx({}, {'simulator_version': '10.6.0', 'simulator_source_hash': 'older-source'})
    ctx['VERSION'] = '10.6.0'
    assert simmod.get_version_info(ctx)['update_available'] is True
    ctx['_st']['simulator_source_hash'] = simmod._source_hash()
    assert simmod.get_version_info(ctx)['update_available'] is False
