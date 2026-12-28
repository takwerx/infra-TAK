# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Update Now behind a proxy with a short request timeout (ops #905, infra-TAK #905).

Field report: a console behind an Azure Application Gateway (20 s request timeout). Update Now ran
fetch, pre-check, checkout and the restart wait INSIDE the request, so the gateway cut it, answered
with its own HTML page, and the console page showed "Unexpected token '<' ... is not valid JSON"
although the update had worked.

Two halves, both tested here:
  * server: `/api/update/apply` answers at once (202 + job id) and the update runs in a thread; the
    result (including a pre-check refusal) is read from `/api/update/status`, which still works
    after the console restarted (the record is a file, the console start is told apart by `boot`).
  * page: `applyUpdate()` never reads a reply that is not JSON as JSON. It follows the status route
    instead, and ends with the real result.

The server tests reuse the ops #1329 harness: the real route code against a real git repository.
"""
import json
import pathlib
import re
import shutil
import subprocess
import threading
import time

import pytest

flask = pytest.importorskip('flask')

import test_update_now_preflight_ops1329 as h   # noqa: E402  (the harness: Box, OLD, NEW, ...)

ROOT = pathlib.Path(__file__).resolve().parents[1]
HTML = (ROOT / 'templates' / 'console.html').read_text(encoding='utf-8')


@pytest.fixture
def box(tmp_path):
    b = h.Box(tmp_path)
    b.write_release(h.NEW, app=h.APP_PY.format(v='1.0.1-alpha'),
                    req=f'pytest=={h._installed("pytest")}\n')
    return b


def _post(n, flask_app):
    with flask_app.test_request_context('/api/update/apply', method='POST'):
        resp = n['update_apply']()
    status = 200
    if isinstance(resp, tuple):
        resp, status = resp
    return resp.get_json(), status


def _status(n, flask_app):
    with flask_app.test_request_context('/api/update/status'):
        return n['update_status']().get_json()


# --- server --------------------------------------------------------------------------------------

def test_the_click_answers_at_once_while_the_update_is_still_working(box):
    """Proof test: on the old code this call took as long as the fetch; a 20 s proxy cut it."""
    gate = threading.Event()

    def slow_tag():
        gate.wait(30)          # the fetch + pre-check + restart wait, as one long step
        return h.NEW

    n = box.ns(_fetch_latest_tag_name=slow_tag)
    t0 = time.time()
    out, status = _post(n, box._flask)
    assert time.time() - t0 < 3, 'the click must not wait for the update'
    assert status == 202 and out['success'] is True and out['started'] is True and out['job'], out
    assert out['boot'] == n['_UPDATE_BOOT_ID']
    st = _status(n, box._flask)
    assert st['state'] == 'running' and st['job'] == out['job'] and st['version'] == '1.0.0-alpha', st
    assert box.head_tag() == h.OLD and not box.restarts          # nothing has happened yet
    gate.set()
    n['_UPDATE_JOB']['thread'].join(timeout=60)
    st = _status(n, box._flask)
    assert st['state'] == 'restarting' and st['result']['success'] is True, st
    assert st['result']['output'] == f'Updated to {h.NEW}'
    assert box.head_tag() == h.NEW and box.restarts


def test_the_job_times_each_phase_for_the_sidebar_status_bar(box):
    """The upgrade status bar's estimate comes from these: every phase the job passed is timed,
    kept on the record and in the box's history, and the record names the release it installs."""
    n = box.ns()
    _post(n, box._flask)
    n['_UPDATE_JOB']['thread'].join(timeout=60)
    rec = json.loads(pathlib.Path(n['_UPDATE_STATUS_PATH']).read_text())
    assert rec['state'] == 'restarting' and rec['phase'] == 'restart', rec
    assert rec['to_version'] == h.NEW and rec['from_version'] == '1.0.0-alpha'
    assert set(rec['phase_done']) == {'fetch', 'preflight', 'install'}, rec['phase_done']
    hist = json.loads(pathlib.Path(n['_UPDATE_DURATIONS_PATH']).read_text())
    assert set(hist) == {'fetch', 'preflight', 'install'} and all(len(v) == 1 for v in hist.values())


def test_a_pre_check_refusal_is_shown_in_plain_words_and_changes_nothing(box):
    box.write_release('v1.0.2-alpha', app='VERSION = "1.0.2-alpha"\ndef broken(:\n',
                      req=f'pytest=={h._installed("pytest")}\n')
    n = box.ns(_fetch_latest_tag_name=lambda: 'v1.0.2-alpha')
    out, status = _post(n, box._flask)
    assert status == 202
    n['_UPDATE_JOB']['thread'].join(timeout=60)
    st = _status(n, box._flask)
    assert st['state'] == 'failed', st
    assert 'safety check' in st['result']['error'] and 'app.py' in st['result']['error']
    assert box.head_tag() == h.OLD and not box.restarts
    assert not box.update_lock.exists(), 'a refused click must not keep the lock'


def test_a_second_click_during_the_update_is_told_it_is_already_in_progress(box):
    gate = threading.Event()
    n = box.ns(_fetch_latest_tag_name=lambda: (gate.wait(30), h.NEW)[1])
    out, status = _post(n, box._flask)
    assert status == 202
    again, status2 = _post(n, box._flask)
    assert status2 == 409 and again['in_progress'] is True and 'already in progress' in again['error'], again
    gate.set()
    n['_UPDATE_JOB']['thread'].join(timeout=60)
    assert box.head_tag() == h.NEW and len(box.restarts) == 1, 'the second click must not start a second update'


def test_a_restart_that_cannot_start_ends_as_failed_not_restarting(box):
    box.restart_argv = ['sh', '-c', 'echo "Failed to connect to bus" >&2; exit 1']
    n = box.ns()
    _post(n, box._flask)
    n['_UPDATE_JOB']['thread'].join(timeout=60)
    st = _status(n, box._flask)
    assert st['state'] == 'failed' and st['result'].get('restart_failed') is True, st


def test_the_new_console_reads_the_record_the_old_one_left(box):
    """The restart kills the old process. The new one (another boot id) must say how the job ended."""
    n = box.ns()
    _post(n, box._flask)
    n['_UPDATE_JOB']['thread'].join(timeout=60)
    assert _status(n, box._flask)['state'] == 'restarting'
    n['_UPDATE_BOOT_ID'] = 'a-new-console-start'        # what a restart does
    n['_UPDATE_JOB']['rec'] = None                       # and its memory is empty: only the file is left
    st = _status(n, box._flask)
    assert st['state'] == 'done' and st['boot'] == 'a-new-console-start', st


def test_a_console_restarted_in_the_middle_of_the_job_reports_interrupted(box):
    gate = threading.Event()
    n = box.ns(_fetch_latest_tag_name=lambda: (gate.wait(30), h.NEW)[1])
    _post(n, box._flask)
    n['_UPDATE_BOOT_ID'] = 'a-new-console-start'
    st = _status(n, box._flask)
    assert st['state'] == 'interrupted' and 'Click Update Now again' in st['error'], st
    gate.set()
    n['_UPDATE_JOB']['thread'].join(timeout=60)


def test_status_with_no_job_is_idle(box):
    n = box.ns()
    assert _status(n, box._flask)['state'] == 'idle'


def test_the_fast_refusals_still_answer_in_the_click(box):
    """Free space and the post-update lock refuse before any job starts, as before."""
    box.post_lock.write_text(f'{__import__("os").getpid()} 1.0.1-alpha\n')
    n = box.ns()
    out, status = _post(n, box._flask)
    assert status == 409 and out['in_progress'] is True and not n['_UPDATE_JOB']['thread']
    assert box.head_tag() == h.OLD


def test_the_status_route_needs_a_login():
    src = (ROOT / 'app.py').read_text(encoding='utf-8')
    i = src.index("@app.route('/api/update/status')")
    assert src[i:i + 120].split('\n')[1].strip() == '@login_required'


# --- page ----------------------------------------------------------------------------------------

NODE = shutil.which('node')


def _page_js():
    a = HTML.index('function _updateReset(btn)')
    b = HTML.index('// --- Update channel toggle ---')
    esc = re.search(r'^function escapeHtml\(s\)\{.*\}$', HTML, re.M).group(0)
    return esc + '\n' + HTML[a:b]


HARNESS = r'''
var out = {reloads: 0, timeouts: [], texts: [], fetches: []};
var els = {};
function el(id){ return els[id] || (els[id] = {id:id, style:{}, disabled:false, textContent:'', innerHTML:''}); }
var document = {getElementById: el};
var window = {location: {reload: function(){ out.reloads++; }}};
function setTimeout(fn, ms){ out.timeouts.push(ms); if (ms === 3000 || ms === 2000) { fn(); } return 0; }
var Date = {now: (function(){ var t = 0; return function(){ t += 1000; return t; }; })()};
function reply(kind, body){
  if (kind === 'html') return {headers:{get:function(){return 'text/html'}}, json:function(){ throw new SyntaxError("Unexpected token '<', \"<html> <h\"... is not valid JSON"); }};
  return {headers:{get:function(){return 'application/json'}}, json:function(){ return Promise.resolve(body); }};
}
var script = SCRIPT;
async function fetch(url, opts){
  out.fetches.push((opts && opts.method || 'GET') + ' ' + url);
  var step = script.shift();
  if (!step) throw new Error('script ran out at ' + url);
  if (step === 'down') throw new TypeError('Failed to fetch');
  return reply(step[0], step[1]);
}
(async function(){
  await applyUpdate();
  out.status = el('update-status').textContent; out.statusHtml = el('update-status').innerHTML;
  out.btn = {disabled: el('update-apply-btn').disabled, text: el('update-apply-btn').textContent};
  console.log(JSON.stringify(out));
})();
'''


def _run_page(script):
    js = ('var SCRIPT = ' + json.dumps(script) + ';\n' + _page_js().replace('async function applyUpdate', 'async function applyUpdate')
          + '\n' + HARNESS)
    # SCRIPT must exist before HARNESS reads it; the page functions only need the stand-ins below
    p = subprocess.run([NODE, '-e', js], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout.strip().splitlines()[-1])


needs_node = pytest.mark.skipif(not NODE, reason='node is not installed')
J = 'json'


@needs_node
def test_page_a_proxy_html_reply_is_never_read_as_json_and_the_real_result_is_shown():
    """The field report: POST answered with the proxy's HTML page; the update had worked."""
    r = _run_page([
        ['html', None],                                              # the proxy's 504 page
        [J, {'success': True, 'state': 'running', 'step': 'Installing the new release...', 'boot': 'b1', 'version': '1.0.0'}],
        'down',                                                      # console restarting: no answer
        [J, {'success': True, 'state': 'done', 'boot': 'b2', 'version': '1.0.1-alpha'}],
    ])
    assert 'Unexpected token' not in r['status'] and 'JSON' not in r['status'], r
    assert r['status'] == 'OK Updated to v1.0.1-alpha. Reloading...', r
    assert r['reloads'] == 1 and r['fetches'][0] == 'POST /api/update/apply'
    assert all(f.endswith('/api/update/status') for f in r['fetches'][1:])


@needs_node
def test_page_a_dropped_connection_follows_the_update_too():
    r = _run_page(['down', [J, {'state': 'done', 'boot': 'b2', 'version': '1.0.1-alpha'}]])
    assert r['status'].startswith('OK Updated to v1.0.1-alpha') and r['reloads'] == 1, r


@needs_node
def test_page_started_job_ends_with_the_new_version_after_the_restart():
    r = _run_page([
        [J, {'success': True, 'started': True, 'job': 'j1', 'boot': 'b1'}],
        [J, {'state': 'running', 'step': 'Checking the new release before installing it...', 'boot': 'b1'}],
        [J, {'state': 'restarting', 'boot': 'b1'}],
        'down', 'down',
        [J, {'state': 'done', 'boot': 'b2', 'version': '10.4.13-alpha'}],
    ])
    assert r['status'] == 'OK Updated to v10.4.13-alpha. Reloading...' and r['reloads'] == 1, r


@needs_node
def test_page_a_pre_check_refusal_shows_its_plain_message_and_frees_the_button():
    msg = 'The new release failed its safety check before anything was changed: app.py does not compile.'
    r = _run_page([
        [J, {'success': True, 'started': True, 'job': 'j1', 'boot': 'b1'}],
        [J, {'state': 'running', 'step': 'Checking the new release before installing it...', 'boot': 'b1'}],
        [J, {'state': 'failed', 'boot': 'b1', 'result': {'success': False, 'error': msg}}],
    ])
    assert r['status'] == 'Error: ' + msg, r
    assert r['btn'] == {'disabled': False, 'text': 'Update Now'} and r['reloads'] == 0


@needs_node
def test_page_a_second_click_still_gets_the_already_in_progress_message():
    msg = 'Update Now is already in progress (started ~40s ago). The console will restart automatically.'
    r = _run_page([[J, {'success': False, 'in_progress': True, 'started_seconds_ago': 40, 'error': msg}]])
    assert r['status'] == msg and r['btn']['disabled'] is True and 30000 in r['timeouts'], r


@needs_node
def test_page_a_console_that_restarted_mid_job_says_so():
    r = _run_page([[J, {'success': True, 'started': True, 'job': 'j1', 'boot': 'b1'}],
                   [J, {'state': 'interrupted', 'boot': 'b2', 'error': 'The console restarted before the update finished. Click Update Now again.'}]])
    assert 'Click Update Now again' in r['status'] and r['btn']['disabled'] is False, r


@needs_node
def test_page_a_hostile_error_text_stays_text():
    r = _run_page([[J, {'success': True, 'started': True, 'job': 'j1', 'boot': 'b1'}],
                   [J, {'state': 'failed', 'boot': 'b1', 'result': {'success': False, 'error': 'x<img src=1 onerror=pwn()>',
                                                                      'workaround': 'run <b>this</b>'}}]])
    assert '<img' not in r['statusHtml'] and '&lt;img' in r['statusHtml'], r


def test_the_page_has_no_unguarded_json_read_of_the_update_reply():
    a = HTML.index('async function applyUpdate()')
    body = HTML[a:HTML.index('// --- Update channel toggle ---')]
    for m in re.finditer(r'\.json\(\)', body):
        assert 'content-type' in body[max(0, m.start() - 160):m.start()], 'a .json() call with no content-type check'
