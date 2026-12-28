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
"""Skydio live video through MediaMTX (ops #2548).

The Node-RED Skydio feed puts `rtsp://viewer:pass@<stream name>:8554/skydio_<serial>_<color|thermal>`
in the CoT. MediaMTX answers it with ONE regex path that pulls `rtsps://<id>:<secret>@stream.skydio.com:322/
<serial>/<color|thermal>` from Skydio on demand, and one read-only viewer user limited to those names.
Docs: https://apidocs.skydio.com/reference/rtsp-streaming.md

Proof test: test_block_adds_one_regex_path_and_one_read_only_user fails on the base (no such function)
and passes with the change.
"""

import ast
import base64
import hashlib
import os
import pathlib
import re
import threading
import types
import urllib.parse

import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

MTX = """logLevel: info
authMethod: internal
authInternalUsers:
- user: any
  ips: ['127.0.0.1', '::1']
  permissions:
  - action: read
  - action: publish
  - action: api
- user: hlsviewer
  pass: abcd1234
  ips: []
  permissions:
  - action: read
authHTTPAddress:
api: yes
apiAddress: 127.0.0.1:9898
rtspAddress: :8554

paths:
  teststream:
    record: no
  all_others:
  ~^live/(.+)$:
    runOnReady: ffmpeg -i rtsp://localhost:8554/live/$G1 -c copy -f rtsp rtsp://localhost:8554/$G1
    runOnReadyRestart: true
"""

TID = 'tok-id_123'
SECRET = 'S3cr3t/with+odd=chars!'
VUSER = 'skyviewer'
VPASS = 'viewer-pass-9'
PASS_HASH = 'sha256:' + base64.b64encode(hashlib.sha256(VPASS.encode()).digest()).decode()

_NAMES = ('_MTX_SKYDIO_USER_MARK', '_MTX_SKYDIO_PATH_MARK', '_MTX_SKYDIO_PATH_KEY', '_MTX_SKYDIO_USER_PATH',
          '_MTX_SKYDIO_SECRET_RE', '_MTX_SKYDIO_VIEWER_RE', '_MTX_SKYDIO_VIEWER_PASS_RE',
          '_MTX_SKYDIO_PATH_NAME', '_MTX_SKYDIO_LOCK', '_mediamtx_skydio_video_patch', '_mediamtx_skydio_yaml_ok')


def _load(*names, **extra):
    src = ''
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name in names:
            src += ast.get_source_segment(APP, n) + '\n\n'
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in names for t in n.targets):
            src += ast.get_source_segment(APP, n) + '\n\n'
    ns = {'os': os, 're': re, 'hashlib': hashlib, '_b64': base64, 'urllib': urllib, 'threading': threading,
          '_sudo_wrap': lambda c: c, 'yaml': yaml, 'time': types.SimpleNamespace(sleep=lambda s: None)}
    ns.update(extra)
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns


def _patch(text=MTX, tid=TID, secret=SECRET, user=VUSER, pw=VPASS):
    return _load(*_NAMES)['_mediamtx_skydio_video_patch'](text, tid, secret, user, pw)


# ── the text patch ────────────────────────────────────────────────────────────

def test_block_adds_one_regex_path_and_one_read_only_user():
    """PROOF: one on-demand path with $G1/$G2, one user that can only read Skydio names."""
    out = _patch()
    doc = yaml.safe_load(out)
    key = "~^skydio_([A-Za-z0-9-]+)_(color|thermal)$"
    assert key in doc['paths']
    p = doc['paths'][key]
    assert p['source'].startswith('rtsps://') and p['source'].endswith('@stream.skydio.com:322/$G1/$G2')
    assert p['sourceOnDemand'] is True
    user = doc['authInternalUsers'][0]
    assert user['user'] == VUSER and user['user'] != 'any'
    assert user['pass'] == PASS_HASH and VPASS not in out                 # only the hash is in the yml
    assert [x['action'] for x in user['permissions']] == ['read']          # not publish, not api
    assert user['permissions'][0]['path'] == "~^skydio_[A-Za-z0-9-]+_(color|thermal)$"


def test_operator_users_and_paths_are_untouched():
    doc = yaml.safe_load(_patch())
    base = yaml.safe_load(MTX)
    assert doc['authInternalUsers'][1:] == base['authInternalUsers']
    for k, v in base['paths'].items():
        assert doc['paths'][k] == v
    assert {k: v for k, v in doc.items() if k not in ('paths', 'authInternalUsers')} == \
           {k: v for k, v in base.items() if k not in ('paths', 'authInternalUsers')}


def test_the_token_is_percent_encoded_so_it_cannot_break_the_yaml():
    out = _patch(secret="a b:c@d/e\n- user: any", tid='id')                # not accepted: whitespace
    assert out == MTX
    out = _patch(secret='p@ss:w/rd#x%y', tid='i:d@x')
    src = yaml.safe_load(out)['paths']["~^skydio_([A-Za-z0-9-]+)_(color|thermal)$"]['source']
    m = re.fullmatch(r'rtsps://([^:@/]+):([^:@/]+)@stream\.skydio\.com:322/\$G1/\$G2', src)
    assert m, src
    assert urllib.parse.unquote(m.group(1)) == 'i:d@x' and urllib.parse.unquote(m.group(2)) == 'p@ss:w/rd#x%y'


def test_block_is_idempotent_follows_new_values_and_comes_out_again():
    once = _patch()
    assert _patch(once) == once
    again = _patch(once, secret='another-secret')
    assert again.count('ops #2548') == 2 and 'another-secret' in again and urllib.parse.quote(SECRET, safe='') not in again
    gone = _patch(again, tid='', secret='', user='', pw='')
    assert gone == MTX


def test_any_missing_or_odd_value_gives_no_block_and_removes_an_old_one():
    once = _patch()
    for kw in ({'tid': ''}, {'secret': ''}, {'user': ''}, {'pw': ''}, {'pw': 'short'}, {'user': 'a b'},
               {'user': "a'\n- user: any"}, {'pw': 'long-enough\n- user: any'}, {'tid': 'abc'}, {'secret': 'x y z q'}):
        assert _patch(MTX, **kw) == MTX, kw
        assert _patch(once, **kw) == MTX, kw
    assert 'skydio' not in _patch(once, tid='').lower()


def test_a_yml_without_the_lists_is_never_touched():
    plain = 'logLevel: info\nrtsp: yes\n'
    assert _patch(plain) == plain
    no_paths = MTX.split('paths:')[0]
    assert _patch(no_paths) == no_paths
    inline = MTX.replace('authInternalUsers:\n', 'authInternalUsers: []\nx:\n', 1)
    assert 'skydio' not in _patch(inline)


def test_the_path_regex_matches_what_the_builder_names_and_nothing_else():
    key = [k for k in yaml.safe_load(_patch())['paths'] if 'skydio' in k][0]
    rule = re.compile(key[1:])
    urule = re.compile("^skydio_[A-Za-z0-9-]+_(color|thermal)$")
    for good in ('skydio_X10-1234_color', 'skydio_ABC123_thermal', 'skydio_a-b_color'):
        assert rule.search(good) and urule.search(good), good
    for bad in ('skydio_', 'skydio__color', 'skydio_x_rgb', 'skydio_x_color2', 'xskydio_x_color',
                'skydio_x/y_color', 'skydio_x_color\nx', 'live/skydio_x_color', 'all'):
        assert not rule.search(bad) or '\n' in bad, bad
        assert not urule.search(bad) or '\n' in bad, bad
    # the group order is what `source` uses: $G1 serial, $G2 stream
    m = rule.search('skydio_X10-1234_thermal')
    assert m.group(1) == 'X10-1234' and m.group(2) == 'thermal'


def test_builder_path_names_fit_the_regex():
    """The Node-RED Builder writes /skydio_<serial>_<color|thermal>; the regex must accept it."""
    bf = (REPO / 'nodered' / 'build-flows.js').read_text(encoding='utf-8')
    assert "'/skydio_' + safe(serial) + '_' + pick" in bf
    rule = re.compile("^skydio_[A-Za-z0-9-]+_(color|thermal)$")
    assert rule.search('skydio_' + re.sub(r'[^A-Za-z0-9._-]', '_', 'X10-ABC123') + '_color')


# ── the converge step ─────────────────────────────────────────────────────────

def _converge_ns(tmp_path, active_after=lambda n: True, remote=False, cfg_text=MTX, exists=True):
    cfg = tmp_path / 'mediamtx.yml'
    cfg.write_text(cfg_text)
    state = {'restarts': 0, 'calls': [], 'writes': []}

    def run(cmd, **kw):
        state['calls'].append(cmd)
        if 'restart' in cmd:
            state['restarts'] += 1
            return types.SimpleNamespace(returncode=0, stdout='', stderr='')
        if 'is-active' in cmd:
            ok = state['restarts'] == 0 or active_after(state['restarts'])
            return types.SimpleNamespace(returncode=0, stdout='active\n' if ok else 'failed\n', stderr='')
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    def write_priv(path, text, perm=None):
        state['writes'].append((path, perm))
        pathlib.Path(str(cfg) + path[len('/usr/local/etc/mediamtx.yml'):]).write_text(text)
    real_exists = os.path.exists
    fake_os = types.SimpleNamespace(path=types.SimpleNamespace(
        exists=lambda p: exists if p in ('/usr/local/bin/mediamtx', '/usr/local/etc/mediamtx.yml') else real_exists(p)))
    ns = _load(*_NAMES, '_mediamtx_converge_skydio_video', os=fake_os, subprocess=types.SimpleNamespace(run=run),
               _write_priv=write_priv, _read_own_or_priv=lambda p: cfg.read_text(),
               _mediamtx_chown_yml=lambda p: None, load_settings=lambda: {},
               _get_module_deployment_config=lambda s, k: {'target_mode': 'remote' if remote else 'local'},
               _mediamtx_active_for=lambda s=10, settle=3: active_after(state['restarts']))
    return ns, cfg, state


def test_converge_writes_restarts_once_and_is_quiet_when_current(tmp_path):
    ns, cfg, state = _converge_ns(tmp_path)
    logs = []
    conv = ns['_mediamtx_converge_skydio_video']
    st, msg = conv(TID, SECRET, VUSER, VPASS, logs.append)
    assert st == 'changed' and state['restarts'] == 1
    text = cfg.read_text()
    assert 'skydio' in text and VPASS not in text
    blob = repr(logs) + msg
    assert SECRET not in blob and TID not in blob and VPASS not in blob       # never logged or returned
    assert ('/usr/local/etc/mediamtx.yml.bak-skydio', 0o600) in state['writes']  # the copy can hold a token
    assert ['rm', '-f', '/usr/local/etc/mediamtx.yml.bak-skydio'] in state['calls']  # ... and is deleted at the end
    assert conv(TID, SECRET, VUSER, VPASS, logs.append)[0] == 'unchanged'        # idempotent
    assert state['restarts'] == 1


def test_converge_removes_the_block_and_the_token_with_no_values(tmp_path):
    ns, cfg, state = _converge_ns(tmp_path)
    conv = ns['_mediamtx_converge_skydio_video']
    conv(TID, SECRET, VUSER, VPASS)
    assert conv()[0] == 'changed' and cfg.read_text() == MTX
    assert conv()[0] == 'unchanged'


def test_converge_puts_the_old_file_back_when_mediamtx_will_not_start(tmp_path):
    ns, cfg, state = _converge_ns(tmp_path, active_after=lambda n: False)
    logs = []
    st, msg = ns['_mediamtx_converge_skydio_video'](TID, SECRET, VUSER, VPASS, logs.append)
    assert st == 'failed' and 'old file is back' in msg
    assert cfg.read_text() == MTX                          # the box keeps its streams
    assert state['restarts'] == 2                          # one try, one restore
    assert any('reset-failed' in c for c in state['calls'])      # start-limit-hit (ops #1861)
    assert ['rm', '-f', '/usr/local/etc/mediamtx.yml.bak-skydio'] in state['calls']  # no old token left behind
    assert SECRET not in repr(logs) + msg


def test_converge_does_not_restart_a_mediamtx_the_operator_stopped(tmp_path):
    ns, cfg, state = _converge_ns(tmp_path)
    ns['subprocess'].run = lambda cmd, **kw: (state['calls'].append(cmd) or types.SimpleNamespace(
        returncode=3, stdout='inactive\n' if 'is-active' in cmd else '', stderr=''))
    assert ns['_mediamtx_converge_skydio_video'](TID, SECRET, VUSER, VPASS)[0] == 'changed'
    assert not any('restart' in c for c in state['calls'])


def test_converge_refuses_clearly_without_mediamtx_or_with_a_remote_one(tmp_path):
    ns, cfg, state = _converge_ns(tmp_path, exists=False)
    st, msg = ns['_mediamtx_converge_skydio_video'](TID, SECRET, VUSER, VPASS)
    assert st == 'skipped' and 'not installed' in msg and cfg.read_text() == MTX
    ns, cfg, state = _converge_ns(tmp_path, remote=True)
    st, msg = ns['_mediamtx_converge_skydio_video'](TID, SECRET, VUSER, VPASS)
    assert st == 'skipped' and 'remote' in msg and cfg.read_text() == MTX and state['restarts'] == 0


def test_converge_reports_a_layout_it_cannot_edit_and_changes_nothing(tmp_path):
    odd = 'logLevel: info\nrtsp: yes\n'
    ns, cfg, state = _converge_ns(tmp_path, cfg_text=odd)
    st, msg = ns['_mediamtx_converge_skydio_video'](TID, SECRET, VUSER, VPASS)
    assert st == 'failed' and cfg.read_text() == odd and state['restarts'] == 0


# ── the console route ─────────────────────────────────────────────────────────

def _route_ns(converge, body, lock=None):
    seen = {}

    def jsonify(d):
        return d

    req = types.SimpleNamespace(get_json=lambda silent=True: body)
    ns = _load(*_NAMES, 'mediamtx_skydio_video_api', app=types.SimpleNamespace(route=lambda *a, **k: (lambda f: f)),
               login_required=lambda f: f, request=req, jsonify=jsonify,
               _mediamtx_converge_skydio_video=lambda *a: seen.setdefault('args', a) and converge(*a),
               load_settings=lambda: {}, _get_service_domain=lambda s, k: 'stream.example.com')
    if lock is not None:
        ns['_MTX_SKYDIO_LOCK'] = lock
    return ns, seen


def _good_body(**kw):
    b = {'enable': True, 'token_id': TID, 'token_secret': SECRET, 'viewer_user': VUSER, 'viewer_pass': VPASS}
    b.update(kw)
    return b


def test_route_is_login_required_post_only_and_in_the_source():
    i = APP.index("@app.route('/api/mediamtx/skydio-video'")
    head = APP[i:i + 200]
    assert "methods=['POST']" in head and '@login_required' in head.split('\n')[1]


def test_route_enables_and_answers_with_the_stream_name_and_no_secret():
    ns, seen = _route_ns(lambda *a: ('changed', 'Skydio video is on in MediaMTX'), _good_body())
    out = ns['mediamtx_skydio_video_api']()
    assert out == {'ok': True, 'status': 'changed', 'message': 'Skydio video is on in MediaMTX',
                   'video_host': 'stream.example.com', 'rtsp_port': 8554}
    assert seen['args'] == (TID, SECRET, VUSER, VPASS)
    assert SECRET not in repr(out) and VPASS not in repr(out)


def test_route_disable_passes_no_values():
    ns, seen = _route_ns(lambda *a: ('changed', 'Skydio video is off in MediaMTX'),
                         {'enable': False, 'token_id': TID, 'token_secret': SECRET})
    assert ns['mediamtx_skydio_video_api']()['ok'] is True
    assert seen['args'] == ('', '', '', '')
    # a body with no `enable` is a removal, never a write
    ns, seen = _route_ns(lambda *a: ('unchanged', 'x'), {'token_id': TID, 'token_secret': SECRET})
    ns['mediamtx_skydio_video_api']()
    assert seen['args'] == ('', '', '', '')


def test_route_refuses_bad_input_with_400_before_touching_the_file():
    for kw in ({'token_id': ''}, {'token_secret': 'x y'}, {'viewer_user': 'a b'}, {'viewer_pass': 'short'},
               {'token_id': 5}, {'viewer_pass': None}):
        ns, seen = _route_ns(lambda *a: ('changed', ''), _good_body(**kw))
        out = ns['mediamtx_skydio_video_api']()
        assert isinstance(out, tuple) and out[1] == 400 and 'error' in out[0], kw
        assert 'args' not in seen, kw
        assert SECRET not in repr(out)


def test_route_answers_a_clear_refusal_not_a_500_when_mediamtx_is_missing():
    ns, seen = _route_ns(lambda *a: ('skipped', 'MediaMTX is not installed on this box'), _good_body())
    out = ns['mediamtx_skydio_video_api']()
    assert out[1] == 409 and 'not installed' in out[0]['error']
    ns, seen = _route_ns(lambda *a: ('failed', 'MediaMTX did not start with the Skydio video block; the old file is back'),
                         _good_body())
    out = ns['mediamtx_skydio_video_api']()
    assert out[1] == 500 and 'old file is back' in out[0]['error']


def test_route_refuses_a_second_change_while_one_runs():
    lock = threading.Lock()
    lock.acquire()
    ns, seen = _route_ns(lambda *a: ('changed', ''), _good_body(), lock=lock)
    out = ns['mediamtx_skydio_video_api']()
    assert out[1] == 409 and 'args' not in seen


# ── uninstall and the secrets rule ────────────────────────────────────────────

def test_node_red_uninstall_takes_the_block_out():
    i = APP.index('def nodered_uninstall():')
    body = APP[i:i + 9000]
    assert '_mediamtx_converge_skydio_video()' in body
    # called with no values = removal
    assert body.index('Node-RED container and data removed') < body.index('_mediamtx_converge_skydio_video()')


def test_no_log_line_in_the_skydio_code_prints_a_secret():
    start = APP.index('def _mediamtx_converge_skydio_video(')
    end = APP.index('def _startup_converge_mediamtx_moq():')
    code = APP[start:end]
    for needle in ('token_secret', 'viewer_pass', 'token_id'):
        for line in code.splitlines():
            if '_log(' in line or 'print(' in line or 'jsonify' in line:
                # `'on' if token_id else ...` only tests the value; it does not print it
                assert needle not in line.replace('if %s else' % needle, ''), line


# ── ops #2548 review fixes: YAML check before the write, quoted user, no "any" ─────────

def test_viewer_user_is_quoted_and_any_is_refused():
    out = _patch(user='null')
    doc = yaml.safe_load(out)
    ours = [u for u in doc['authInternalUsers'] if any(p.get('path') == "~^skydio_[A-Za-z0-9-]+_(color|thermal)$"
                                                       for p in u.get('permissions', []))]
    assert ours and ours[0]['user'] == 'null'                  # a string, never YAML null
    for bad in ('any', 'ANY', 'Any'):
        assert _patch(user=bad) == MTX                         # "any" would open the path to everybody


def test_yaml_check_accepts_our_block_and_nothing_else_changed():
    ok = _load(*_NAMES)['_mediamtx_skydio_yaml_ok']
    assert ok(MTX, _patch(), True)
    assert ok(_patch(), MTX, False)                            # removing is fine too


def test_yaml_check_refuses_broken_yaml_and_foreign_changes():
    ok = _load(*_NAMES)['_mediamtx_skydio_yaml_ok']
    good = _patch()
    assert not ok(MTX, good + '\n  : [broken', True)                          # not YAML
    doc = yaml.safe_load(good)
    doc['paths']['cam1'] = {'source': 'rtsp://evil'}                          # an operator path changed
    assert not ok(MTX, yaml.safe_dump(doc), True)
    assert not ok(MTX, MTX, True)                                              # enable, but no block
    assert not ok(good, good, False)                                           # disable, but block still there
    assert not ok(MTX, 'just a string', True)


def test_converge_writes_nothing_when_the_yaml_check_fails(tmp_path):
    ns, cfg, state = _converge_ns(tmp_path)
    ns['_mediamtx_skydio_yaml_ok'] = lambda cur, new, enabled: False
    st, msg = ns['_mediamtx_converge_skydio_video'](TID, SECRET, VUSER, VPASS)
    assert st == 'failed' and 'YAML check' in msg
    assert state['writes'] == [] and cfg.read_text() == MTX and state['restarts'] == 0


def test_converge_checks_the_file_even_when_mediamtx_is_stopped(tmp_path):
    ns, cfg, state = _converge_ns(tmp_path)
    ns['subprocess'].run = lambda cmd, **kw: (state['calls'].append(cmd) or types.SimpleNamespace(
        returncode=3, stdout='inactive\n' if 'is-active' in cmd else '', stderr=''))
    ns['_mediamtx_skydio_yaml_ok'] = lambda cur, new, enabled: False
    assert ns['_mediamtx_converge_skydio_video'](TID, SECRET, VUSER, VPASS)[0] == 'failed'
    assert cfg.read_text() == MTX                              # a stopped MediaMTX cannot catch a bad file, the check must


# ── ops #2548: the "Skydio video" card on the console Node-RED page ─────────────────────

def _state_ns(tmp_path, cfg_text, exists=True, remote=False):
    cfg = tmp_path / 'mediamtx.yml'
    cfg.write_text(cfg_text)
    real_exists = os.path.exists
    fake_os = types.SimpleNamespace(path=types.SimpleNamespace(
        exists=lambda p: exists if p in ('/usr/local/bin/mediamtx', '/usr/local/etc/mediamtx.yml') else real_exists(p)))
    return _load(*_NAMES, '_mediamtx_skydio_video_state', os=fake_os, _read_own_or_priv=lambda p: cfg.read_text(),
                 load_settings=lambda: {},
                 _get_module_deployment_config=lambda s, k: {'target_mode': 'remote' if remote else 'local'})


def test_card_state_is_off_without_the_block_and_on_with_it_and_holds_no_secret(tmp_path):
    ns = _state_ns(tmp_path, MTX)
    assert ns['_mediamtx_skydio_video_state']() == {'installed': True, 'remote': False, 'on': False, 'viewer_user': ''}
    ns = _state_ns(tmp_path, _patch())
    st = ns['_mediamtx_skydio_video_state']()
    assert st == {'installed': True, 'remote': False, 'on': True, 'viewer_user': VUSER}
    for secret in (TID, SECRET, VPASS, PASS_HASH):
        assert secret not in repr(st)


def test_card_state_after_off_is_off_and_a_second_off_changes_nothing(tmp_path):
    on_text = _patch()
    off_text = _patch(on_text, tid='', secret='', user='', pw='')
    assert off_text == MTX
    assert _patch(off_text, tid='', secret='', user='', pw='') == off_text            # idempotent
    ns = _state_ns(tmp_path, off_text)
    assert ns['_mediamtx_skydio_video_state']()['on'] is False
    # half a block (path without the user) is not shown as on
    half = on_text.replace(_load(*_NAMES)['_MTX_SKYDIO_USER_MARK'], '# not ours')
    ns = _state_ns(tmp_path, half)
    assert ns['_mediamtx_skydio_video_state']()['on'] is False


def test_card_state_survives_a_rollback_and_re_update_because_it_lives_in_the_file(tmp_path):
    # An Update Now or a rollback replaces code, never /usr/local/etc/mediamtx.yml. The state is
    # read from the file each time, so the same file gives the same card before and after.
    on_text = _patch()
    a = _state_ns(tmp_path, on_text)['_mediamtx_skydio_video_state']()
    b = _state_ns(tmp_path, on_text)['_mediamtx_skydio_video_state']()
    assert a == b and a['on'] is True
    assert _patch(on_text) == on_text                                              # re-save = no change


def test_card_state_reports_a_missing_or_remote_mediamtx_without_reading_the_file(tmp_path):
    assert _state_ns(tmp_path, MTX, exists=False)['_mediamtx_skydio_video_state']()['installed'] is False
    st = _state_ns(tmp_path, _patch(), remote=True)['_mediamtx_skydio_video_state']()
    assert st == {'installed': False, 'remote': True, 'on': False, 'viewer_user': ''}


def test_card_state_route_is_get_login_required_and_has_no_secret_field():
    i = APP.index("@app.route('/api/mediamtx/skydio-video', methods=['GET'])")
    head = APP[i:i + 200]
    assert '@login_required' in head.split('\n')[1]
    body = APP[i:APP.index('def _startup_converge_mediamtx_moq():')]
    for needle in ('token_secret', 'viewer_pass', 'token_id'):
        assert needle not in body
    ns = _load(*_NAMES, 'mediamtx_skydio_video_state_api',
               app=types.SimpleNamespace(route=lambda *a, **k: (lambda f: f)), login_required=lambda f: f,
               jsonify=lambda d: d, load_settings=lambda: {}, _get_service_domain=lambda s, k: 'stream.example.com',
               _mediamtx_skydio_video_state=lambda: {'installed': True, 'remote': False, 'on': True, 'viewer_user': VUSER})
    out = ns['mediamtx_skydio_video_state_api']()
    assert out == {'installed': True, 'remote': False, 'on': True, 'viewer_user': VUSER,
                   'video_host': 'stream.example.com', 'rtsp_port': 8554}
    ns['_mediamtx_skydio_video_state'] = lambda: {'installed': False, 'remote': False, 'on': False, 'viewer_user': ''}
    assert ns['mediamtx_skydio_video_state_api']()['video_host'] == ''


def test_page_has_the_card_inside_the_installed_branch_and_never_echoes_a_secret():
    page = (REPO / 'templates' / 'nodered.html').read_text(encoding='utf-8')
    card_at = page.index('id="skydio-video-card"')
    assert page.index('{% if nr.installed %}') < card_at < page.index('<div class="card"><div class="card-title">Deploy Node-RED</div>')
    card = page[card_at:page.index('id="logs-card"')]
    # token id, token secret and viewer password are password fields, never pre-filled
    for field in ('skydio-token-id', 'skydio-token-secret', 'skydio-viewer-pass'):
        assert re.search(r'<input type="password" id="%s"' % field, card), field
    assert 'value=' not in card and '{{' not in card
    # after Save the inputs are emptied and the page asks the state route (no secret) again
    js = page[page.index('function skydioMsg('):page.index('function saveNoderedTarget(')]
    assert 'skydioClear();skydioMsg(d.message' in js and 'skydioVideoLoad();' in js
    assert "'/api/mediamtx/skydio-video'" in js and "method:'POST'" in js and "credentials:'same-origin'" in js
    # the off button sends only {enable:false}: no field is read for it
    assert 'if(enable){body.token_id=' in js
    # the state answer shows the viewer user and host, never a token or password
    show = js[js.index('function skydioVideoShow('):js.index('function skydioVideoLoad(')]
    assert 'token' not in show and 'pass' not in show


def test_the_simulator_copy_of_mediamtx_yml_is_private_because_it_can_hold_the_token():
    """The Simulator step keeps `mediamtx.yml.bak-simulator`. With the Skydio block on, that copy holds
    the token secret, and it was written 0644 (every local user could read it). Seen on test12."""
    src = (pathlib.Path(__file__).resolve().parent.parent / 'app.py').read_text()
    calls = [l for l in src.splitlines() if ".bak-simulator'" in l and '_write_priv(' in l]
    assert len(calls) == 1
    assert 'perm=0o600' in calls[0] and 'atomic=True' in calls[0]
