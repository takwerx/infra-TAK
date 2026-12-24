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
"""Three small feedback fixes on the TAK Server certificate screens (ops #2561).

1. Rotate and Root rotate: after a wrong console password the log box kept saying "Starting...".
2. Certificate signing Save: a value that caps to the current one came back as a red "No change applied".
3. Revoke Old CA: reloading the page in the middle of a revoke lost the log.

Items 1 and 3 are browser code, so they run the real functions from static/takserver.js in node with a
fake page. Item 2 runs the real route function from app.py with a fake CoreConfig.
"""

import ast
import json
import os
import pathlib
import re
import shutil
import subprocess
import textwrap

import flask
import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
JS = (REPO / 'static' / 'takserver.js').read_text(encoding='utf-8')

needs_node = pytest.mark.skipif(shutil.which('node') is None, reason='node is not installed')


# ── item 2: Certificate signing Save ─────────────────────────────────────────────────────────

CAP = 400


def _route_src(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


def _coreconfig(days):
    return f'<Configuration><certificateSigning><TAKServerCAConfig keystore="JKS" validityDays="{days}"/></certificateSigning></Configuration>'


@pytest.fixture
def box():
    state = {'cc': _coreconfig(CAP), 'writes': [], 'restarts': 0}

    def run(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 0, state['cc'], '')

    def write_priv(path, text):
        state['writes'].append(text)
        state['cc'] = text

    def systemctl(action):
        state['restarts'] += 1
        return 'true'

    sp = type('sp', (), {'run': staticmethod(run), 'CompletedProcess': subprocess.CompletedProcess})
    ns = {'os': type('o', (), {'path': type('p', (), {'exists': staticmethod(lambda p: True)})}),
          'subprocess': sp, 'jsonify': flask.jsonify, 'request': flask.request, 'login_required': lambda f: f,
          '_sudo_wrap': lambda a: a, '_write_priv': write_priv, '_tak_systemctl': systemctl,
          '_tak_issued_validity': lambda v: min(int(v), CAP), '_tak_issued_validity_cap': lambda: CAP}
    src = _route_src('takserver_security_config_post').replace('@login_required\n', '').replace(
        "@app.route('/api/takserver/security-config', methods=['POST'])\n", '')
    exec(compile(src, 'app.py', 'exec'), ns)
    app = flask.Flask('ops2561')
    app.add_url_rule('/api/takserver/security-config', view_func=ns['takserver_security_config_post'], methods=['POST'])
    return app.test_client(), state


def test_save_that_caps_to_the_current_value_says_already_at_the_cap(box):
    c, state = box
    r = c.post('/api/takserver/security-config', json={'validity_days': 3650})
    j = r.get_json()
    assert r.status_code == 200 and j['success'] is True and j['unchanged'] is True, j
    assert 'No change applied' not in json.dumps(j)
    assert j['message'] == f'Already at the cap ({CAP} days, what the intermediate CA has left). Nothing changed.'
    assert j['validity_days'] == CAP
    # nothing to write, so TAK Server is not restarted for nothing
    assert state['writes'] == [] and state['restarts'] == 0


def test_save_of_the_value_already_set_says_so_without_calling_it_a_cap(box):
    c, state = box
    j = c.post('/api/takserver/security-config', json={'validity_days': CAP}).get_json()
    assert j['success'] is True and j['unchanged'] is True
    assert j['message'] == f'Already set to {CAP} days. Nothing changed.'
    assert 'cap' not in j['message'].lower()
    assert state['writes'] == [] and state['restarts'] == 0


def test_a_real_change_still_writes_and_restarts(box):
    c, state = box
    j = c.post('/api/takserver/security-config', json={'validity_days': 90}).get_json()
    assert j['success'] is True and 'unchanged' not in j
    assert 'validityDays="90"' in state['cc'] and len(state['writes']) == 1 and state['restarts'] == 1
    assert j['message'].endswith('TAK Server restarted.')


def test_a_bad_value_is_still_refused(box):
    c, state = box
    for bad in (0, 3653, 'abc'):
        r = c.post('/api/takserver/security-config', json={'validity_days': bad})
        assert r.status_code == 400 and r.get_json()['error'], bad
    assert state['writes'] == [] and state['restarts'] == 0


def test_the_save_button_does_not_paint_an_unchanged_save_green():
    seg = JS[JS.index('async function saveSecurityConfig'):]
    seg = seg[:seg.index('\n}\n')]
    assert 'd.unchanged' in seg


# ── items 1 and 3: the browser code, run in node ─────────────────────────────────────────────

def _js_fn(name):
    """The source of one top-level function in takserver.js (they end with a `}` in column 0)."""
    m = re.search(r'^(async )?function ' + re.escape(name) + r'\(', JS, re.M)
    assert m, f'{name} was renamed or removed'
    first = JS[m.start():JS.index('\n', m.start())]
    if first.count('{') == first.count('}'):          # a one-line function
        return first
    return JS[m.start():JS.index('\n}\n', m.start()) + 2]


def _node(script):
    r = subprocess.run(['node', '-e', script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


# A tiny page: elements by id, a scripted fetch, and the few browser calls the functions make.
PAGE = textwrap.dedent("""
    function mkEl(t){return {style:{display:'none'},textContent:t===undefined?'':t,innerHTML:'',disabled:false,scrollTop:0,scrollHeight:0,value:''};}
    const els={};
    ['rotate-ca-log','rotate-ca-msg','rotate-ca-btn','rotate-root-log','rotate-root-msg','rotate-root-btn',
     'rotate-ca-name','rotate-root-name','rotate-root-int-name','revoke-ca-msg'].forEach(function(id){els[id]=mkEl();});
    els['rotate-ca-name'].value='INT-CA-02';els['rotate-root-name'].value='ROOT-CA-02';els['rotate-root-int-name'].value='INT-CA-02';
    const document={getElementById:function(id){return els[id]||null;}};
    var fetchCalls=[];var fetchReply=null;var timers=[];
    function fetch(url,opts){fetchCalls.push(url);var rep=typeof fetchReply==='function'?fetchReply(url):fetchReply;
      return rep instanceof Error?Promise.reject(rep):Promise.resolve({json:function(){return Promise.resolve(rep);}});}
    function setTimeout(fn,ms){timers.push(fn);return timers.length;}
    function confirm(){return true;}function prompt(){return 'wrong-password';}function alert(){}
    function validateCaName(){return true;}function _takRotateConfirmText(){return 'sure?';}
    function escapeHtml(s){return String(s);}
    var polled=0;function pollRotateLog(){polled++;}function pollRootRotateLog(){polled++;}
    function loadCAInfo(){}function loadCertExpiry(){}function loadTakSignerRow(){}function _caRotShowNotice(){}
""")


def _run_start_log(fn, log_id, msg_id, reply):
    fns = '\n'.join(_js_fn(n) for n in ('_takHideStartLog', fn))
    script = PAGE + fns + textwrap.dedent(f"""
        (async function(){{
          fetchReply={reply};
          await {fn}();
          const lg=els['{log_id}'],mg=els['{msg_id}'];
          console.log(JSON.stringify({{text:lg.textContent,display:lg.style.display,msg:mg.textContent,
            msgColor:mg.style.color||'',polled:polled,btnDisabled:els['{log_id.replace('log','btn')}'].disabled}}));
        }})();
    """)
    return _node(script)


@needs_node
@pytest.mark.parametrize('fn,log_id,msg_id', [('rotateIntCA', 'rotate-ca-log', 'rotate-ca-msg'),
                                              ('rotateRootCA', 'rotate-root-log', 'rotate-root-msg')])
def test_a_refused_start_does_not_leave_starting_in_the_log_box(fn, log_id, msg_id):
    out = _run_start_log(fn, log_id, msg_id, "{error:'Invalid admin password'}")
    assert out['text'] == '' and out['display'] == 'none', out         # cleared and hidden
    assert out['msg'] == 'Invalid admin password' and out['msgColor'] == 'var(--red)'
    assert out['btnDisabled'] is False and out['polled'] == 0          # the button is usable again, nothing polls


@needs_node
@pytest.mark.parametrize('fn,log_id,msg_id', [('rotateIntCA', 'rotate-ca-log', 'rotate-ca-msg'),
                                              ('rotateRootCA', 'rotate-root-log', 'rotate-root-msg')])
def test_a_failed_request_clears_the_log_box_too(fn, log_id, msg_id):
    out = _run_start_log(fn, log_id, msg_id, "new Error('network down')")
    assert out['text'] == '' and out['display'] == 'none', out
    assert out['msg'] == 'Error: network down'


@needs_node
@pytest.mark.parametrize('fn,log_id,msg_id', [('rotateIntCA', 'rotate-ca-log', 'rotate-ca-msg'),
                                              ('rotateRootCA', 'rotate-root-log', 'rotate-root-msg')])
def test_an_accepted_start_still_shows_starting_and_polls(fn, log_id, msg_id):
    out = _run_start_log(fn, log_id, msg_id, "{started:true}")
    assert out['text'] == 'Starting...\n' and out['display'] == 'block', out
    assert out['polled'] == 1 and out['btnDisabled'] is True


def _run_resume(reply):
    fns = '\n'.join(_js_fn(n) for n in ('pollRevokeLog', 'resumeRevokeLog'))
    script = PAGE + fns + textwrap.dedent(f"""
        (async function(){{
          fetchReply={reply};
          const flush=function(){{return new Promise(function(r){{setImmediate(r);}});}};   // setTimeout is faked, setImmediate is not
          await resumeRevokeLog();
          await flush();                        // let the poll that resume started finish its own fetch
          const first=fetchCalls.slice();
          for(let i=0;i<3&&timers.length;i++){{const t=timers.shift();t();await flush();}}
          console.log(JSON.stringify({{calls:first,allCalls:fetchCalls.length,log:els['rotate-ca-log'].textContent,
            display:els['rotate-ca-log'].style.display,msg:els['revoke-ca-msg'].textContent}}));
        }})();
    """)
    return _node(script)


@needs_node
def test_reload_in_the_middle_of_a_revoke_picks_the_log_back_up():
    out = _run_resume("{running:true,complete:false,error:false,message:'',log:['Revoking int-ca-99','Rebuilding truststore']}")
    assert out['calls'][0] == '/api/takserver/revoke-old-ca/status'
    assert out['allCalls'] >= 2, out          # resumed polling, did not just look once
    assert out['log'] == 'Revoking int-ca-99\nRebuilding truststore' and out['display'] == 'block'
    assert out['msg'] == 'Revoke in progress...'


@needs_node
def test_reload_while_cloudtak_signout_is_still_running_resumes_too():
    out = _run_resume("{running:false,complete:true,error:false,ct_running:true,message:'Revoked.',log:['done']}")
    assert out['allCalls'] >= 2 and out['log'] == 'done'


@needs_node
@pytest.mark.parametrize('reply', ["{running:false,complete:false,error:false,message:'',log:[]}",
                                   "{running:false,complete:true,error:false,message:'Revoked.',log:['old run']}",
                                   "new Error('offline')"])
def test_reload_with_no_revoke_running_shows_nothing_and_does_not_poll(reply):
    out = _run_resume(reply)
    assert out['allCalls'] == 1, out
    assert out['log'] == '' and out['display'] == 'none' and out['msg'] == ''


def test_the_page_resumes_only_where_the_revoke_card_exists():
    assert "if(document.getElementById('revoke-ca-msg')){resumeRevokeLog();}" in JS
