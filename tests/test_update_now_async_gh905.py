# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Issue #905: Update Now behind a proxy with a 20 s timeout.

/api/update/apply did all its work before it answered (~20 s on a field box). An Azure
Application Gateway (default backend timeout 20 s) cut the request and returned its own HTML
page. The update installed, but the page showed "Unexpected token '<' ... is not valid JSON".

Now /api/update/apply/start answers at once and runs the same update_apply body in a thread;
the page polls /api/update/apply/status. The restart can kill the process before the thread
writes its result, so /status works the result out from git HEAD.
"""
import ast
import functools
import pathlib
import re
import time

import pytest

flask = pytest.importorskip('flask')

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TPL = (REPO / 'templates' / 'console.html').read_text(encoding='utf-8')

_FUNCS = ['_update_job_read', '_update_job_write', '_update_console_head', '_update_response_payload',
          '_update_job_status', '_update_job_run', 'update_apply_start', 'update_apply_status']
_ASSIGNS = ['_UPDATE_JOB_STALE_S']


def _lift():
    parts, found = [], set()
    for node in ast.parse(APP).body:
        if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
            # Drop the @app.route / @login_required lines: the test registers its own.
            src = ast.get_source_segment(APP, node)
            parts.append(src)
            found.add(node.name)
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1
              and getattr(node.targets[0], 'id', None) in _ASSIGNS):
            parts.append(ast.get_source_segment(APP, node))
            found.add(node.targets[0].id)
    return '\n\n'.join(parts), set(_FUNCS + _ASSIGNS) - found


SRC, MISSING = _lift()


def test_the_lifted_names_exist():
    assert not MISSING


def _ns(tmp_path, apply_result, head_after=None):
    """Lift the code into a tiny Flask app. apply_result is what the fake update_apply returns."""
    import json, os, secrets, subprocess, threading
    app = flask.Flask('t905')
    heads = {'now': 'a' * 40}

    def login_required(f):
        @functools.wraps(f)
        def wrapper(*a, **k):
            return f(*a, **k)
        return wrapper

    def _update_apply_body():
        r = apply_result() if callable(apply_result) else apply_result
        if head_after:
            heads['now'] = head_after
        return r

    ns = {'app': app, 'json': json, 'os': os, 'secrets': secrets, 'subprocess': subprocess,
          'threading': threading, 'time': time, 'jsonify': flask.jsonify, 'request': flask.request,
          'VERSION': '1.0.0-alpha', 'print': lambda *a, **k: None, '__file__': str(tmp_path / 'app.py'),
          'update_apply': login_required(_update_apply_body),
          '_update_job_mem': {}, '_update_job_threads': {}}
    exec(SRC, ns)
    ns['_UPDATE_JOB_FILE'] = str(tmp_path / 'update-now-job.json')
    ns['_update_console_head'] = lambda d: heads['now']
    app.add_url_rule('/api/update/apply/start', 'start', ns['update_apply_start'], methods=['POST'])
    app.add_url_rule('/api/update/apply/status', 'status', ns['update_apply_status'])
    return ns, app


def _wait_done(client, job, limit=5.0):
    t0 = time.time()
    while time.time() - t0 < limit:
        s = client.get(f'/api/update/apply/status?job={job}').get_json()
        if s['state'] != 'running':
            return s
        time.sleep(0.05)
    raise AssertionError('job did not finish')


def test_start_answers_at_once_even_when_the_update_is_slow(tmp_path):
    def slow():
        time.sleep(1.0)
        return flask.jsonify({'success': True, 'output': 'Updated to v1.0.1-alpha'})
    ns, app = _ns(tmp_path, slow)
    c = app.test_client()
    t0 = time.time()
    r = c.post('/api/update/apply/start')
    assert r.status_code == 202 and time.time() - t0 < 0.5
    job = r.get_json()['job']
    s = c.get(f'/api/update/apply/status?job={job}').get_json()
    assert s['state'] == 'running'
    s = _wait_done(c, job)
    assert s['result'] == {'success': True, 'output': 'Updated to v1.0.1-alpha'}
    assert s['restarted'] is False


def test_a_refusal_with_a_status_code_reaches_the_page(tmp_path):
    ns, app = _ns(tmp_path, lambda: (flask.jsonify({'success': False, 'in_progress': True,
                                                     'error': 'already in progress'}), 409))
    c = app.test_client()
    job = c.post('/api/update/apply/start').get_json()['job']
    s = _wait_done(c, job)
    assert s['result']['in_progress'] is True and s['result']['success'] is False


def test_a_second_click_joins_the_running_job(tmp_path):
    def slow():
        time.sleep(0.5)
        return flask.jsonify({'success': True})
    ns, app = _ns(tmp_path, slow)
    c = app.test_client()
    j1 = c.post('/api/update/apply/start').get_json()
    j2 = c.post('/api/update/apply/start').get_json()
    assert j2['job'] == j1['job'] and j2.get('already_running')
    _wait_done(c, j1['job'])


def test_an_exception_in_the_update_is_a_result_not_a_hang(tmp_path):
    def boom():
        raise RuntimeError('kaboom')
    ns, app = _ns(tmp_path, boom)
    c = app.test_client()
    job = c.post('/api/update/apply/start').get_json()['job']
    s = _wait_done(c, job)
    assert s['result']['success'] is False and 'kaboom' in s['result']['error']


# --- The restart killed the thread before it wrote a result: /status in the new process -------

def _job(**kw):
    j = {'id': 'j1', 'state': 'running', 'started': 1000.0, 'pid': 111, 'from_version': '1.0.0-alpha',
         'from_head': 'a' * 40}
    j.update(kw)
    return j


def _status(**kw):
    ns = {'time': time}
    exec(SRC, ns)
    return ns['_update_job_status']


def test_new_process_and_head_moved_is_success():
    st = _status()
    out, save = st(_job(), 'j1', 222, False, 'b' * 40, '1.0.1-alpha', now=1030.0)
    assert out['state'] == 'done' and out['restarted'] is True
    assert out['result']['success'] is True and out['result']['output'] == 'Updated to v1.0.1-alpha'
    assert save['state'] == 'done'


def test_new_process_and_head_unchanged_is_a_failure():
    st = _status()
    out, _ = st(_job(), 'j1', 222, False, 'a' * 40, '1.0.0-alpha', now=1030.0)
    assert out['result']['success'] is False and 'Nothing was installed' in out['result']['error']


def test_same_process_live_thread_is_running():
    st = _status()
    out, save = st(_job(), 'j1', 111, True, 'a' * 40, '1.0.0-alpha', now=1030.0)
    assert out['state'] == 'running' and save is None


def test_a_stale_job_is_not_reported_as_running_forever():
    st = _status()
    out, _ = st(_job(), 'j1', 111, True, 'a' * 40, '1.0.0-alpha', now=1000.0 + 1300)
    assert out['state'] == 'done' and out['result']['success'] is False


def test_a_recorded_result_wins():
    st = _status()
    res = {'success': False, 'error': 'pip failed'}
    out, save = st(_job(state='done', result=res), 'j1', 222, False, 'b' * 40, '1.0.1-alpha')
    assert out['result'] == res and save is None


def test_an_unknown_job_says_unknown():
    st = _status()
    assert st(_job(), 'other', 111, True, '', '1.0.0-alpha')[0] == {'state': 'unknown'}
    assert st({}, '', 111, True, '', '1.0.0-alpha')[0] == {'state': 'unknown'}


# --- The page ------------------------------------------------------------------------------

def _apply_js():
    a = TPL.index('async function applyUpdate(')
    return TPL[a:TPL.index('// --- Update channel toggle ---', a)]


def test_the_page_starts_in_the_background_and_polls():
    js = _apply_js()
    assert "fetch('/api/update/apply/start'" in js
    assert '/api/update/apply/status?job=' in js
    assert "fetch('/api/update/apply'," not in js


def test_the_page_never_parses_a_reply_without_checking_it_is_json():
    js = _apply_js()
    # Every JSON read goes through _updReadJson, which checks the content type first.
    assert not re.search(r'\br\.json\(\)', js.replace('try{return await r.json()}', ''))
    helper = TPL[TPL.index('async function _updReadJson('):TPL.index('async function applyUpdate(')]
    assert "indexOf('application/json')" in helper


def test_no_update_button_posts_a_plain_form_to_the_slow_route():
    assert 'action="/api/update/apply"' not in TPL
    assert "applyUpdate(this,document.getElementById('srv-update-status'))" in TPL
