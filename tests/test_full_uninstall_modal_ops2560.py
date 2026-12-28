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
"""Full-uninstall modal: a done state and a password error that names the password (ops #2560).

ROADMAP: "full-uninstall modal has NO completion state" and "uninstall-modal error text says
only Invalid admin password".

1. The server error for a wrong password says it wants the console login password (the port
   5001 sign-in), not the akadmin, webadmin or certificate password.
2. When the run ends the modal shows the result, the red button stays off, the password and
   UNINSTALL fields are emptied and locked, and a Go to Marketplace button appears.
3. When the run ends with an error the modal shows it and lets the operator try again.
4. When the console connection drops mid-run (Caddy removal ends a connection made through
   the domain) the modal says so and keeps the red button off. It used to say "Error polling"
   and turn the button back on.

The JS runs in node against a small fake page (skipped when node is missing).
"""

import ast
import json
import pathlib
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
HELP = (REPO / 'templates' / 'help.html').read_text(encoding='utf-8')
NODE = shutil.which('node')


# ── 1. the server error ─────────────────────────────────────────────────────────

def _route_client(auth_hash):
    flask = pytest.importorskip('flask')
    security = pytest.importorskip('werkzeug.security')
    tree = ast.parse(APP)
    ns = {
        'jsonify': flask.jsonify, 'request': flask.request,
        'check_password_hash': security.check_password_hash,
        'load_auth': lambda: {'password_hash': auth_hash},
        'stored_hash_unusable': lambda h: None,
        'full_uninstall_status': {'running': False, 'done': False, 'error': None},
        'full_uninstall_log': [], 'run_full_uninstall': lambda: None,
        'threading': __import__('threading'),
    }
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') == 'UNINSTALL_ALL_BAD_PASSWORD':
            exec(compile(ast.Module([node], []), 'app.py', 'exec'), ns)
        if isinstance(node, ast.FunctionDef) and node.name == 'console_uninstall_all':
            node.decorator_list = []
            exec(compile(ast.Module([node], []), 'app.py', 'exec'), ns)
    app = flask.Flask('ops2560')
    app.add_url_rule('/api/console/uninstall-all', view_func=ns['console_uninstall_all'], methods=['POST'])
    return app.test_client(), ns


def test_wrong_password_error_names_the_console_login_password():
    security = pytest.importorskip('werkzeug.security')
    client, _ = _route_client(security.generate_password_hash('right-one-12345', method='pbkdf2:sha256'))
    r = client.post('/api/console/uninstall-all', json={'password': 'akadmin-pw', 'confirm': 'UNINSTALL'})
    assert r.status_code == 403
    err = r.get_json()['error']
    assert err != 'Invalid admin password'
    assert 'console login password' in err and '5001' in err
    for other in ('akadmin', 'webadmin', 'certificate'):
        assert other in err


def test_right_password_still_starts_the_run():
    security = pytest.importorskip('werkzeug.security')
    client, ns = _route_client(security.generate_password_hash('right-one-12345', method='pbkdf2:sha256'))
    r = client.post('/api/console/uninstall-all', json={'password': 'right-one-12345', 'confirm': 'uninstall'})
    assert r.status_code == 200 and r.get_json()['success'] is True
    assert ns['full_uninstall_status']['running'] is True


def test_modal_label_names_the_password_it_wants():
    assert 'Console login password' in HELP and 'Not the akadmin, webadmin or certificate password' in HELP


def test_disabled_modal_buttons_look_disabled():
    # the red button is off after the run; without this rule it still looked live (seen on a box, screenshot)
    assert '#full-uninstall-modal .btn:disabled{opacity:' in HELP


# ── 2-4. the modal JS, run in node ──────────────────────────────────────────────

_HARNESS = r'''
const fs = require('fs');
const [,, jsFile, scenario] = process.argv;
const src = fs.readFileSync(jsFile, 'utf8');
const els = {};
function el(id, extra) {
  els[id] = Object.assign({id, style: {}, value: '', textContent: '', disabled: false,
    classList: {add() {}, remove() {}}}, extra || {});
  return els[id];
}
['full-uninstall-modal','full-uninstall-password','full-uninstall-confirm','full-uninstall-confirm-check',
 'full-uninstall-pw-check','full-uninstall-msg','full-uninstall-progress','full-uninstall-log',
 'full-uninstall-result','full-uninstall-cancel','full-uninstall-submit','full-uninstall-marketplace']
  .forEach(i => el(i));
els['full-uninstall-cancel'].textContent = 'Cancel';
els['full-uninstall-marketplace'].style.display = 'none';
els['full-uninstall-password'].value = 'console-pw';
els['full-uninstall-confirm'].value = 'UNINSTALL';
global.document = {getElementById: id => els[id] || null};
global.window = {location: {href: ''}};
global.setTimeout = (fn) => { setImmediate(fn); return 1; };
global.clearTimeout = () => {};
let statusCalls = 0;
const statuses = {
  ok: [{running: true, log: ['a']}, {running: false, done: true, error: null, log: ['a', 'All services removed']}],
  err: [{running: true, log: ['a']}, {running: false, done: true, error: 'Uninstall timed out', log: ['a']}],
  idle: [{running: false, done: false, error: null, log: []}],
};
global.fetch = async (url) => {
  if (url === '/api/console/uninstall-all') {
    if (scenario === 'badpw') return {json: async () => ({error: 'Wrong password. console login password'})};
    return {json: async () => ({success: true})};
  }
  if (scenario === 'lost') { statusCalls++; throw new Error('network'); }
  const list = statuses[scenario]; const s = list[Math.min(statusCalls++, list.length - 1)];
  return {json: async () => s};
};
eval(src + '\n;global.__run = doFullUninstall;');
global.__run().then(() => new Promise(r => setTimeout(r, 0))).then(() => new Promise(r => setImmediate(r)))
  .then(() => new Promise(r => setImmediate(r))).then(() => new Promise(r => setImmediate(r)))
  .then(() => new Promise(r => setImmediate(r))).then(() => new Promise(r => setImmediate(r)))
  .then(() => new Promise(r => setImmediate(r))).then(() => new Promise(r => setImmediate(r)))
  .then(() => new Promise(r => setImmediate(r))).then(() => new Promise(r => setImmediate(r)))
  .then(() => {
    const out = {};
    for (const k of Object.keys(els)) out[k] = {display: els[k].style.display, text: els[k].textContent,
      value: els[k].value, disabled: els[k].disabled};
    out.href = global.window.location.href; out.statusCalls = statusCalls;
    console.log(JSON.stringify(out));
  });
'''


def _modal_js():
    """Every modal function, from fullUninstallPasswordInput to the end of doFullUninstall.
    The same slice works on the base template, so the base run fails on behaviour."""
    start = HELP.index('var fullUninstallPwValidateTimer')
    end = HELP.index('</script>', HELP.index('async function doFullUninstall'))
    return HELP[start:end]


def _run(tmp_path, scenario):
    if not NODE:
        pytest.skip('node not installed')
    js = tmp_path / 'modal.js'
    js.write_text(_modal_js(), encoding='utf-8')
    h = tmp_path / 'harness.js'
    h.write_text(_HARNESS, encoding='utf-8')
    out = subprocess.run([NODE, str(h), str(js), scenario], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_done_state_after_a_good_run(tmp_path):
    d = _run(tmp_path, 'ok')
    assert 'All services are removed' in d['full-uninstall-result']['text']
    assert d['full-uninstall-result']['display'] == 'block'
    assert d['full-uninstall-submit']['disabled'] is True          # no second click
    assert d['full-uninstall-password']['value'] == '' and d['full-uninstall-password']['disabled'] is True
    assert d['full-uninstall-confirm']['value'] == '' and d['full-uninstall-confirm']['disabled'] is True
    assert d['full-uninstall-marketplace']['display'] != 'none'
    assert d['full-uninstall-cancel']['text'] == 'Close' and d['full-uninstall-cancel']['disabled'] is False
    assert d['full-uninstall-progress']['display'] == 'none'
    assert d['href'] == ''                                          # no jump away from the result


def test_error_run_shows_the_error_and_allows_a_retry(tmp_path):
    d = _run(tmp_path, 'err')
    assert 'Uninstall timed out' in d['full-uninstall-result']['text']
    assert d['full-uninstall-submit']['disabled'] is False
    assert d['full-uninstall-password']['disabled'] is False
    assert d['full-uninstall-marketplace']['display'] == 'none'


def test_lost_connection_is_named_and_the_button_stays_off(tmp_path):
    d = _run(tmp_path, 'lost')
    t = d['full-uninstall-result']['text']
    assert 'Lost contact with the console' in t and 'Caddy' in t and '5001' in t
    assert 'Error polling' not in t and 'Error polling' not in d['full-uninstall-progress']['text']
    assert d['full-uninstall-submit']['disabled'] is True
    assert d['statusCalls'] == 5


def test_no_run_and_not_done_is_not_a_silent_hang(tmp_path):
    d = _run(tmp_path, 'idle')
    assert 'no uninstall is running' in d['full-uninstall-result']['text']


def test_wrong_password_from_the_server_is_shown_and_the_button_comes_back(tmp_path):
    d = _run(tmp_path, 'badpw')
    assert 'console login password' in d['full-uninstall-msg']['text']
    assert d['full-uninstall-submit']['disabled'] is False and d['full-uninstall-cancel']['disabled'] is False
