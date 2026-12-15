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
now runs one fixed-argument `ffmpeg` publisher per stream the running scenario names, stops it
with the scenario, and MediaMTX gets one publish-only entry for the Simulator's Docker network.

Proof test: test_a_scenario_with_video_publishes_its_streams fails on the base (no publisher
code in the engine) and passes with the fix.
"""

import ast
import os
import pathlib
import re
import subprocess
import sys
import types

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


def test_bad_stream_names_never_reach_ffmpeg():
    for bad in ('', 'a b', 'a;b', 'a/b', '../x', '-f', '$(id)', 'a\nb', 'a' * 65, '`id`', 'a?x=1', 'ü'):
        assert not video.valid_stream(bad), bad
        try:
            video.build_argv(bad, 'rtsp://h:8554')
        except ValueError:
            pass
        else:
            raise AssertionError(f'built a command for {bad!r}')
    for good in ('uas1', 'cam-north', 'A_b-9'):
        assert video.valid_stream(good)


def test_bad_publish_urls_are_refused():
    for bad in ('', 'http://h:8554', 'rtsp://h:8554/x', 'rtsp://h:8554 -f x', 'rtsp://a@h:8554',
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


def test_login_goes_into_the_url_encoded_and_never_into_a_log():
    p, procs, logs = _pubs(user='publish', password='p@ss:w/rd#1')
    assert p.ensure('uas1')
    assert procs[0].argv[-1] == 'rtsp://publish:p%40ss%3Aw%2Frd%231@host.docker.internal:8554/uas1'
    assert all('p@ss' not in m and 'p%40ss' not in m for m in logs)
    assert 'p@ss' not in repr(p.status()) and 'publish' not in repr(p.status())


def test_a_failed_start_logs_without_the_password():
    def boom(argv, **k):
        raise OSError(f'cannot run {argv[-1]}')
    logs = []
    p = video.Publishers('rtsp://h:8554', 'publish', 'sekret', logs.append, popen=boom)
    assert p.ensure('uas1') is False
    assert logs and all('sekret' not in m for m in logs)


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


# ── MediaMTX publish entry ────────────────────────────────────────────────────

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


def _patch(text, subnets):
    ns = _load('_MTX_SIM_PUBLISH_MARK', '_mediamtx_simulator_publish_patch')
    return ns['_mediamtx_simulator_publish_patch'](text, subnets)


def test_entry_lets_the_simulator_network_publish_and_nothing_else():
    out = _patch(MTX, ['172.18.0.0/16'])
    users = yaml.safe_load(out)['authInternalUsers']
    new = users[0]
    assert new['user'] == 'any' and new['ips'] == ['172.18.0.0/16']
    assert new['permissions'] == [{'action': 'publish'}]
    assert users[1:] == yaml.safe_load(MTX)['authInternalUsers']      # operator entries untouched


def test_entry_is_idempotent_follows_the_subnet_and_comes_out_again():
    once = _patch(MTX, ['172.18.0.0/16'])
    assert _patch(once, ['172.18.0.0/16']) == once
    moved = _patch(once, ['172.20.0.0/16'])
    assert moved.count('ops #2287') == 1 and '172.18' not in moved and '172.20.0.0/16' in moved
    assert _patch(moved, []) == MTX


def test_a_yml_without_the_user_list_is_never_touched():
    plain = 'logLevel: info\nrtsp: yes\n'
    assert _patch(plain, ['172.18.0.0/16']) == plain


def test_both_marker_entries_live_side_by_side():
    ns = _load('_MTX_CLOUDTAK_READ_MARK', '_mediamtx_cloudtak_read_patch',
               '_MTX_SIM_PUBLISH_MARK', '_mediamtx_simulator_publish_patch')
    both = ns['_mediamtx_simulator_publish_patch'](
        ns['_mediamtx_cloudtak_read_patch'](MTX, ['172.19.0.0/16']), ['172.18.0.0/16'])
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
    ns = _load('_MTX_SIM_PUBLISH_MARK', '_mediamtx_simulator_publish_patch',
               '_mediamtx_converge_simulator_publish',
               os=fake_os, re=re, time=types.SimpleNamespace(sleep=lambda s: None),
               subprocess=types.SimpleNamespace(run=run), open=fake_open,
               _write_priv=lambda path, text: pathlib.Path(
                   str(cfg) + path[len('/usr/local/etc/mediamtx.yml'):]).write_text(text),
               _read_priv=lambda p: cfg.read_text(),
               _cloudtak_media_subnets=lambda container='x': subnets)
    return ns, cfg, state


def test_converge_writes_the_entry_restarts_once_and_is_quiet_when_current(tmp_path):
    calls = []
    ns, cfg, state = _converge_ns(tmp_path, ['172.18.0.0/16'], lambda n: True, calls)
    logs = []
    assert ns['_mediamtx_converge_simulator_publish'](logs.append) is True
    assert 'ops #2287' in cfg.read_text() and state['restarts'] == 1
    assert ns['_mediamtx_converge_simulator_publish'](logs.append) is False      # idempotent
    assert state['restarts'] == 1


def test_converge_puts_the_old_file_back_when_mediamtx_will_not_start(tmp_path):
    calls = []
    ns, cfg, state = _converge_ns(tmp_path, ['172.18.0.0/16'], lambda n: False, calls)
    logs = []
    assert ns['_mediamtx_converge_simulator_publish'](logs.append) is False
    assert cfg.read_text() == MTX                       # the box keeps its streams
    assert state['restarts'] == 2                       # one try, one restore
    assert any('old file is back' in m for m in logs)


def test_converge_changes_nothing_when_docker_does_not_answer_or_mid_deploy(tmp_path):
    calls = []
    ns, cfg, state = _converge_ns(tmp_path, None, lambda n: True, calls)
    assert ns['_mediamtx_converge_simulator_publish'](lambda m: None) is False
    assert cfg.read_text() == MTX and state['restarts'] == 0


def test_converge_removes_the_entry_when_the_simulator_is_gone(tmp_path):
    calls = []
    with_entry = _patch(MTX, ['172.18.0.0/16'])
    ns, cfg, state = _converge_ns(tmp_path, [], lambda n: True, calls, cfg_text=with_entry)
    assert ns['_mediamtx_converge_simulator_publish'](lambda m: None) is True
    assert cfg.read_text() == MTX


def test_mediamtx_is_never_restarted_when_the_operator_stopped_it(tmp_path):
    calls = []
    ns, cfg, state = _converge_ns(tmp_path, ['172.18.0.0/16'], lambda n: True, calls)
    ns['subprocess'].run = lambda cmd, **kw: (calls.append(cmd) or types.SimpleNamespace(
        returncode=3, stdout='inactive\n' if 'is-active' in cmd else '', stderr=''))
    assert ns['_mediamtx_converge_simulator_publish'](lambda m: None) is True
    assert not any('restart' in c for c in calls)


# ── module side: where to publish, rebuild at startup ─────────────────────────

def _ctx(modules, settings=None, calls=None):
    st = dict(settings or {})
    return {'detect_modules': lambda fresh=False: modules, 'load_settings': lambda: st,
            'save_settings': lambda s: st.update(s), 'VERSION': '10.6.0', '_st': st}


def test_target_mediamtx_on_this_box_publishes_without_a_login(monkeypatch):
    monkeypatch.setattr(simmod.os.path, 'exists', lambda p: True)
    t = simmod._publish_target(_ctx({'mediamtx': {'installed': True}}), {})
    assert t == {'mode': 'mediamtx', 'url': 'rtsp://host.docker.internal:8554', 'user': '', 'password': ''}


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


def _startup_ctx(tmp_path, monkeypatch, have, tried=None, entry=None):
    monkeypatch.setattr(simmod, 'SIM_INSTALL_DIR', str(tmp_path))
    (tmp_path / 'docker-compose.yml').write_text('x')
    st = {'simulator_enabled': True, 'simulator_version': have}
    if tried:
        st['simulator_auto_rebuild_version'] = tried
    ctx = _ctx({}, st)
    ctx['_mediamtx_converge_simulator_publish'] = entry or (lambda log: False)
    started = []
    monkeypatch.setattr(simmod, 'start_rebuild', lambda c: started.append(1) or True)
    return ctx, started


def test_startup_rebuilds_once_when_the_image_is_older_than_the_console(tmp_path, monkeypatch):
    ctx, started = _startup_ctx(tmp_path, monkeypatch, '10.5.0')
    assert simmod.converge_startup(ctx, lambda m: None) is True and started == [1]
    assert ctx['_st']['simulator_auto_rebuild_version'] == '10.6.0'
    # the rebuild failed (version still old): the next start of the SAME console never tries again
    assert simmod.converge_startup(ctx, lambda m: None) is False and started == [1]


def test_startup_does_not_rebuild_when_versions_match_and_engine_is_new(tmp_path, monkeypatch):
    seen = []
    ctx, started = _startup_ctx(tmp_path, monkeypatch, '10.6.0', entry=lambda log: seen.append(1) or True)
    monkeypatch.setattr(simmod, '_ctl', lambda *a, **k: (200, {'ok': True, 'test_video': True}))
    assert simmod.converge_startup(ctx, lambda m: None) is True
    assert started == [] and seen == [1]


def test_startup_rebuilds_once_when_versions_match_but_engine_is_old(tmp_path, monkeypatch):
    # nuc case: dev build, same version string, image built before the publisher code existed
    ctx, started = _startup_ctx(tmp_path, monkeypatch, '10.6.0')
    monkeypatch.setattr(simmod, '_ctl', lambda *a, **k: (200, {'ok': True, 'version': '10.6.0'}))
    assert simmod.converge_startup(ctx, lambda m: None) is True and started == [1]
    assert ctx['_st']['simulator_auto_rebuild_version'] == '10.6.0'
    # rebuild did not help: the marker stops a second try on the same console version
    assert simmod.converge_startup(ctx, lambda m: None) is False and started == [1]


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


def test_hooks_are_wired_in_deploy_rebuild_uninstall_and_console_start():
    body = (REPO / 'modules' / 'simulator.py').read_text()
    for fn in ('def deploy(', 'def _run_rebuild(', 'def uninstall('):
        seg = body[body.index(fn):]
        seg = seg[:seg.index('\ndef ', 10)] if '\ndef ' in seg[10:] else seg
        assert '_sync_publish_entry(' in seg, fn
    assert 'converge_startup(' in APP[APP.index('def _startup_migrations'):]
    assert "'_mediamtx_converge_simulator_publish': _mediamtx_converge_simulator_publish" in APP


def test_target_when_detection_fails_is_links_only_and_does_not_raise():
    def boom(fresh=False):
        raise RuntimeError('x')
    assert simmod._publish_target({'detect_modules': boom}, {})['mode'] == 'none'
    assert simmod._publish_target({}, {})['mode'] == 'none'
