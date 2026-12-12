# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #1564: every Rollback button says first what the older release would break.

`/api/console/rollback/preview` already knows that releases before 10.4.9 put a floating Redis
back to 8.10.3, and that a Redis which saved its data as 8.12.0 then crash-loops and Authentik
sign-in stops (ops #1306 / #1330). Only the Console page asked for that warning. The Rollback
buttons on the Help page and on the Guard Dog page went straight to the password and did not.
(Found in the 10.4.11 T&E: a box on newer Redis data rolled back to 10.4.8 and nobody was told.)

These tests run each page's own JavaScript in node with a small stand-in for the browser. A pass
needs both halves: the warning reaches the person who presses the button, and it is shown as
text only (the answer is server text).
"""
import json
import pathlib
import re
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]

WARNING = ('Authentik redis on this server runs 8.12.0 on the floating tag "alpine". Version '
           'v10.4.8-alpha sets a floating redis back to 8.10.3-alpine, which cannot read what 8.12.0 '
           'saved, so redis would keep stopping and restarting until you press Update Now again. '
           'Authentik sign-in may fail if Authentik restarts before then.')

# The three places the console shows a Rollback button, and where each one's script lives.
UIS = ['templates/console.html', 'templates/help.html', 'static/guarddog.js']


def _read(rel):
    return (ROOT / rel).read_text(encoding='utf-8')


def _node():
    node = shutil.which('node')
    if node is None:
        pytest.skip('no node on PATH, so the page JavaScript is unexercised')
    return node


def _run(program):
    r = subprocess.run([_node(), '-'], input=program, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def _function(src, name):
    """A top-level function, from its first line to the closing brace in column 0."""
    lines = src.split('\n')
    for i, line in enumerate(lines):
        if re.match(r'(async\s+)?function\s+%s\s*\(' % re.escape(name), line):
            for j in range(i + 1, len(lines)):
                if lines[j].rstrip() == '}':
                    return '\n'.join(lines[i:j + 1])
    raise AssertionError('function %s not found' % name)


# A browser stand-in. Every fetch is recorded in order; the preview answers what the test sets.
BROWSER = r'''
var window = globalThis;
var __calls = [], __confirms = [], __els = {};
var __preview = %(preview)s;
function __el(id){
  if(!__els[id]) __els[id] = {id:id, innerHTML:'', textContent:'', value:'', disabled:false,
    style:{}, classList:{add:function(){}, remove:function(){}}, focus:function(){}};
  return __els[id];
}
var document = {
  getElementById: function(id){ return __el(id); },
  querySelector: function(){ return __el('btn'); }
};
function escapeHtml(s){ return String(s); }
function confirm(t){ __confirms.push(String(t)); return %(confirm)s; }
window.prompt = function(){ return 'pw'; };
function fetch(url){
  var key = String(url).split('?')[0];
  __calls.push(key);
  var reply = key === '/api/console/rollback/preview' ? __preview : {ok:true, message:'Rolled back.'};
  if(reply === 'FAIL') return Promise.reject(new Error('network'));
  return Promise.resolve({ok:true, status:200, json:function(){ return Promise.resolve(reply); }});
}
function __out(){
  var o = {calls: __calls, confirms: __confirms, els: {}};
  for(var k in __els) o.els[k] = {text: __els[k].textContent, html: __els[k].innerHTML, display: __els[k].style.display};
  console.log(JSON.stringify(o));
}
setTimeout = function(f, ms){ if(ms < 1000) f(); };
'''


def _program(src, fn, preview, confirm_answer='false', after=''):
    return ((BROWSER % {'preview': json.dumps(preview), 'confirm': confirm_answer})
            + _function(src, fn) + '\n' + after)


# ── 1. The three buttons ask for the preview before the password ─────────────────────────────

@pytest.mark.parametrize('rel', UIS)
def test_every_rollback_button_asks_for_the_preview(rel):
    text = _read(rel)
    assert '/api/console/rollback/preview' in text, rel + ' never asks what the older release would break'
    # The first Rollback function opens or confirms only after it has started that question.
    body = text[text.index('function doConsoleRollback('):]
    assert body.index('/api/console/rollback/preview') < body.index('/api/console/rollback\''), rel


# ── 2. Help page ─────────────────────────────────────────────────────────────────────────────

def test_help_page_confirm_carries_the_redis_warning_and_a_cancel_posts_nothing():
    src = _read('templates/help.html')
    out = _run(_program(src, 'doConsoleRollback', {'ok': True, 'message': WARNING}, 'false',
                        'doConsoleRollback().then(__out, __out);\n'))
    assert len(out['confirms']) == 1 and WARNING in out['confirms'][0], out['confirms']
    assert out['calls'] == ['/api/console/rollback/preview'], out['calls']   # cancel: no POST


def test_help_page_without_a_warning_asks_the_old_question_only():
    src = _read('templates/help.html')
    out = _run(_program(src, 'doConsoleRollback', {'ok': True, 'message': ''}, 'false',
                        'doConsoleRollback().then(__out, __out);\n'))
    assert out['confirms'] == ['Roll back console to the previous version?\n\n'
                               'The console will restart. You may see 502 briefly.']


@pytest.mark.parametrize('preview', ['FAIL', {'ok': False}])
def test_help_page_still_rolls_back_when_the_preview_cannot_answer(preview):
    src = _read('templates/help.html')
    out = _run(_program(src, 'doConsoleRollback', preview, 'true',
                        'setTimeout = function(){};\ndoConsoleRollback().then(__out, __out);\n'))
    assert out['calls'] == ['/api/console/rollback/preview', '/api/console/rollback'], out['calls']


# ── 3. Guard Dog page ────────────────────────────────────────────────────────────────────────

def test_guard_dog_modal_shows_the_redis_warning_as_text():
    src = _read('static/guarddog.js')
    bad = '<img src=x onerror=pwn()> ' + WARNING
    out = _run(_program(src, 'doConsoleRollback', {'ok': True, 'message': bad}, 'true',
                        'doConsoleRollback();\nsetImmediate(__out);\n'))
    warn = out['els']['gd-rollback-warn']
    assert warn['text'] == bad and warn['html'] == '', warn      # textContent only, never innerHTML
    assert warn['display'] == 'block'
    assert out['calls'] == ['/api/console/rollback/preview'], out['calls']


def test_guard_dog_modal_hides_an_old_warning_when_there_is_none_now():
    src = _read('static/guarddog.js')
    out = _run(_program(src, 'doConsoleRollback', {'ok': True, 'message': ''}, 'true',
                        "__el('gd-rollback-warn').textContent = 'old';\n"
                        "__el('gd-rollback-warn').style.display = 'block';\n"
                        'doConsoleRollback();\nsetImmediate(__out);\n'))
    warn = out['els']['gd-rollback-warn']
    assert warn['text'] == '' and warn['display'] == 'none', warn


def test_guard_dog_modal_still_opens_when_the_preview_cannot_answer():
    src = _read('static/guarddog.js')
    out = _run(_program(src, 'doConsoleRollback', 'FAIL', 'true',
                        'doConsoleRollback();\nsetImmediate(__out);\n'))
    assert out['els']['gd-rollback-warn']['display'] == 'none'


def test_guard_dog_page_has_the_warning_slot_inside_the_modal():
    html = _read('templates/guarddog.html')
    modal = html[html.index('id="gd-rollback-modal"'):]
    modal = modal[:modal.index('id="gd-rollback-msg"')]
    assert 'id="gd-rollback-warn"' in modal
    assert modal.index('id="gd-rollback-warn"') < modal.index('id="gd-rollback-password"')
