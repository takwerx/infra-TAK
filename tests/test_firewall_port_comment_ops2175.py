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
"""The Firewall page's open port form takes an optional comment (ops #2175, infra-TAK #1067).

The label is kept in infra-TAK's settings (`firewall_port_labels`) on every OS, because firewalld has
no port comments; on ufw the same text is also passed to `ufw allow ... comment`. Close port and
Delete rule drop the label with the rule. The tests run the real route and helper functions from
app.py against a fake ufw / firewalld, so a rename of any of them fails here.
"""

import ast
import pathlib
import re
import subprocess
import types

import pytest

flask = pytest.importorskip('flask')

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
JS = (REPO / 'static' / 'firewall.js').read_text(encoding='utf-8')
HTML = (REPO / 'templates' / 'firewall.html').read_text(encoding='utf-8')

FUNCS = ('_fw_clean_comment', '_fw_label_key', '_fw_labels_load', '_fw_label_set', '_fw_label_tokens',
         '_fw_labels_prune', '_fw_allow', '_fw_remove', 'firewall_status_api', 'firewall_open_port_api',
         'firewall_close_port_api', 'firewall_delete_rule_api',
         '_video_docker_ports', '_video_port_limits', '_video_port_apply', '_video_port_reply',
         '_video_rule_parse', '_video_port_lines')
# ops #2978: the routes also read these (none of the ports used here is a CloudTAK video port).
VIDEO_CONSTS = ('_VIDEO_LIMITS_KEY', '_VIDEO_ERROR_KEY', 'CLOUDTAK_FW_STREAM', 'CLOUDTAK_FW_WEBRTC',
                'CLOUDTAK_FW_WEBRTC_ALT')


def _src(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


def _const(name):
    for n in TREE.body:
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


class FakeBox:
    """A fake host firewall plus the settings file. backend is 'ufw' or 'firewalld'."""

    def __init__(self, backend, rules=None, enabled=True):
        self.backend = backend
        self.enabled = enabled
        self.rules = list(rules or [])         # ['22/tcp', ...] in order
        self.comments = {}                     # ufw native comments, rule -> text
        self.calls = []                        # every command line the code ran
        self.settings = {}

    # the commands the app runs
    def run(self, cmd, *a, **kw):
        cmd = list(cmd)
        self.calls.append(cmd)
        out = subprocess.CompletedProcess(cmd, 0, '', '')
        if cmd[0] == 'ufw':
            args = cmd[1:]
            if args[:1] == ['allow']:
                rule = args[1]
                if rule not in self.rules:
                    self.rules.append(rule)
                if args[2:3] == ['comment']:
                    self.comments[rule] = args[3]
            elif args[:3] == ['--force', 'delete', 'allow']:
                if args[3] in self.rules:
                    self.rules.remove(args[3])
                    self.comments.pop(args[3], None)
            elif args[:2] == ['--force', 'delete']:
                self.rules.pop(int(args[2]) - 1)
        elif cmd[0] == 'firewall-cmd':
            for a in cmd[1:]:
                if a.startswith('--add-port='):
                    rule = a.split('=', 1)[1]
                    if rule not in self.rules:
                        self.rules.append(rule)
                elif a.startswith('--remove-port='):
                    rule = a.split('=', 1)[1]
                    if rule in self.rules:
                        self.rules.remove(rule)
        return out

    def status(self):
        numbered = [f'[{i + 1:2d}] {r:<26}ALLOW IN    Anywhere' for i, r in enumerate(self.rules)]
        st = {'supported': True, 'enabled': self.enabled, 'rules': [n[5:] for n in numbered],
              'rules_numbered': numbered, 'raw': '', 'raw_numbered': ''}
        if self.backend == 'firewalld':
            st['rules_meta'] = [{'kind': 'port', 'value': r} for r in self.rules]
        return st


def _ns(box):
    ns = {
        're': re, 'subprocess': types.SimpleNamespace(run=box.run, CompletedProcess=subprocess.CompletedProcess),
        'request': flask.request, 'jsonify': flask.jsonify,
        '_fw_backend': lambda: box.backend,
        '_sudo_wrap': lambda c: list(c),
        '_firewall_status_local': box.status,
        'load_settings': lambda: box.settings,
        'save_settings': lambda s: box.settings.update(s),
    }
    exec(_const('_FW_COMMENT_MAX'), ns)
    exec(_const('_FW_COMMENT_RE'), ns)
    for name in VIDEO_CONSTS:
        exec(_const(name), ns)
    for name in FUNCS:
        exec(_src(name), ns)
    return ns


def _post(ns, fn, body):
    app = flask.Flask('t')
    with app.test_request_context(json=body):
        resp = ns[fn]()
    if isinstance(resp, tuple):
        return resp[1], resp[0].get_json()
    return resp.status_code, resp.get_json()


def _get(ns):
    with flask.Flask('t').test_request_context():
        return ns['firewall_status_api']().get_json()


@pytest.fixture(params=['ufw', 'firewalld'])
def box(request):
    return FakeBox(request.param, ['22/tcp', '5001/tcp'])


# ---- validation: empty, missing, too long, bad characters, normal ---------------------------------

@pytest.mark.parametrize('raw,ok,text', [
    (None, True, ''), ('', True, ''), ('   ', True, ''),
    ('Web dashboard', True, 'Web dashboard'),
    ('  Web   dashboard  ', True, 'Web dashboard'),
    ('Camera feed (north) 1/2, test: a-b_c.', True, 'Camera feed (north) 1/2, test: a-b_c.'),
    ('x' * 60, True, 'x' * 60),
    ('x' * 61, False, None),
    ("a'b", False, None), ('a"b', False, None), ('a;b', False, None), ('a`b', False, None),
    ('a$(id)', False, None), ('a\\b', False, None), ('a|b', False, None), ('a&b', False, None),
    ('-rf', False, None), ('--help', False, None), ('é', False, None), ('a<b>', False, None),
    (5, False, None), (['a'], False, None),
])
def test_comment_validation(raw, ok, text):
    ns = _ns(FakeBox('ufw'))
    got_ok, got = ns['_fw_clean_comment'](raw)
    assert got_ok is ok
    if ok:
        assert got == text
    else:
        assert got and isinstance(got, str)


def test_label_text_with_newline_is_collapsed_not_passed_on():
    ns = _ns(FakeBox('ufw'))
    assert ns['_fw_clean_comment']('a\nb\tc') == (True, 'a b c')


# ---- the argv the firewall gets --------------------------------------------------------------------

def test_ufw_gets_the_comment_as_one_list_argument():
    box = FakeBox('ufw')
    ns = _ns(box)
    ns['_fw_allow'](8080, 'tcp', comment='Web dashboard')
    assert box.calls == [['ufw', 'allow', '8080/tcp', 'comment', 'Web dashboard']]


def test_ufw_without_comment_runs_the_old_command():
    box = FakeBox('ufw')
    ns = _ns(box)
    ns['_fw_allow'](8080, 'tcp')
    ns['_fw_allow'](8081, 'udp', comment=None)
    assert box.calls == [['ufw', 'allow', '8080/tcp'], ['ufw', 'allow', '8081/udp']]


def test_firewalld_never_gets_the_comment():
    box = FakeBox('firewalld')
    ns = _ns(box)
    ns['_fw_allow'](8080, 'tcp', comment='Web dashboard')
    assert box.calls == [['firewall-cmd', '--zone=public', '--permanent', '--add-port=8080/tcp'],
                         ['firewall-cmd', '--reload']]


# ---- the routes -------------------------------------------------------------------------------------

def test_open_with_comment_saves_the_label_and_status_returns_it(box):
    ns = _ns(box)
    code, body = _post(ns, 'firewall_open_port_api', {'port': 8080, 'protocol': 'tcp', 'comment': 'Web dashboard'})
    assert code == 200 and body['success'], body
    assert '8080/tcp' in box.rules
    assert box.settings['firewall_port_labels'] == {'8080/tcp': 'Web dashboard'}
    assert _get(ns)['labels'] == {'8080/tcp': 'Web dashboard'}
    if box.backend == 'ufw':
        assert box.comments['8080/tcp'] == 'Web dashboard'


def test_open_without_comment_saves_no_label_and_keeps_an_old_one(box):
    ns = _ns(box)
    code, body = _post(ns, 'firewall_open_port_api', {'port': 9000, 'protocol': 'tcp'})
    assert code == 200 and body['success']
    assert 'firewall_port_labels' not in box.settings
    assert _get(ns)['labels'] == {}
    box.settings['firewall_port_labels'] = {'9000/tcp': 'Old name'}
    for body_in in ({'port': 9000, 'protocol': 'tcp'}, {'port': 9000, 'protocol': 'tcp', 'comment': ''},
                    {'port': 9000, 'protocol': 'tcp', 'comment': '   '}):
        code, _ = _post(ns, 'firewall_open_port_api', body_in)
        assert code == 200
    assert box.settings['firewall_port_labels'] == {'9000/tcp': 'Old name'}


@pytest.mark.parametrize('comment', ['x' * 61, "bad'quote", 'a;b', '--help', 7])
def test_open_refuses_a_bad_comment_and_opens_nothing(box, comment):
    ns = _ns(box)
    code, body = _post(ns, 'firewall_open_port_api', {'port': 8080, 'protocol': 'tcp', 'comment': comment})
    assert code == 400 and not body['success'] and body['error']
    assert box.calls == [] and '8080/tcp' not in box.rules
    assert 'firewall_port_labels' not in box.settings


def test_a_failed_open_saves_no_label():
    box = FakeBox('ufw')
    box.run = lambda cmd, *a, **kw: subprocess.CompletedProcess(cmd, 1, '', 'ERROR: boom')
    ns = _ns(box)
    code, body = _post(ns, 'firewall_open_port_api', {'port': 8080, 'protocol': 'tcp', 'comment': 'Web'})
    assert code == 500 and not body['success']
    assert 'firewall_port_labels' not in box.settings


def test_the_same_port_in_udp_has_its_own_label(box):
    ns = _ns(box)
    _post(ns, 'firewall_open_port_api', {'port': 5000, 'protocol': 'tcp', 'comment': 'API'})
    _post(ns, 'firewall_open_port_api', {'port': 5000, 'protocol': 'udp', 'comment': 'Voice'})
    assert box.settings['firewall_port_labels'] == {'5000/tcp': 'API', '5000/udp': 'Voice'}


def test_close_port_drops_only_that_label(box):
    ns = _ns(box)
    _post(ns, 'firewall_open_port_api', {'port': 8080, 'protocol': 'tcp', 'comment': 'Web dashboard'})
    _post(ns, 'firewall_open_port_api', {'port': 8081, 'protocol': 'tcp', 'comment': 'Other'})
    code, body = _post(ns, 'firewall_close_port_api', {'port': 8080, 'protocol': 'tcp'})
    assert code == 200 and body['success']
    assert '8080/tcp' not in box.rules
    assert box.settings['firewall_port_labels'] == {'8081/tcp': 'Other'}


def test_delete_rule_by_number_drops_its_label(box):
    ns = _ns(box)
    _post(ns, 'firewall_open_port_api', {'port': 8080, 'protocol': 'tcp', 'comment': 'Web dashboard'})
    number = box.rules.index('8080/tcp') + 1
    code, body = _post(ns, 'firewall_delete_rule_api', {'number': number})
    assert code == 200 and body['success'], body
    assert '8080/tcp' not in box.rules
    assert box.settings['firewall_port_labels'] == {}


def test_inactive_firewall_keeps_its_labels():
    box = FakeBox('ufw', ['22/tcp'], enabled=False)
    box.settings['firewall_port_labels'] = {'8080/tcp': 'Web dashboard'}
    ns = _ns(box)
    ns['_fw_labels_prune'](box.status())
    assert box.settings['firewall_port_labels'] == {'8080/tcp': 'Web dashboard'}


def test_label_tokens_read_every_row_shape_ufw_and_firewalld_print():
    ns = _ns(FakeBox('ufw'))
    rows = ['[ 1] 8080/tcp                    ALLOW IN    Anywhere',
            '8081/udp (v6)                ALLOW IN    Anywhere (v6)',
            '[ 3] 9000                       ALLOW IN    Anywhere',
            '[ 4] 22/tcp (v6)                ALLOW IN    Anywhere (v6)',
            'ssh                          ALLOW IN    Anywhere',
            '']
    assert ns['_fw_label_tokens'](rows) == {'8080/tcp', '8081/udp', '9000/tcp', '9000/udp', '22/tcp'}


def test_a_bad_settings_value_does_not_break_the_page():
    box = FakeBox('ufw')
    ns = _ns(box)
    for bad in ('nope', 5, ['x'], {'8080/tcp': 3, '9/tcp': ''}):
        box.settings['firewall_port_labels'] = bad
        assert _get(ns)['labels'] == {}
        code, _ = _post(ns, 'firewall_open_port_api', {'port': 8080, 'protocol': 'tcp', 'comment': 'Web'})
        assert code == 200
        assert box.settings['firewall_port_labels']['8080/tcp'] == 'Web'


# ---- the page --------------------------------------------------------------------------------------

def test_the_form_has_the_comment_box_and_the_script_sends_it_only_when_filled_in():
    assert re.search(r'<input[^>]*id="fw-comment"[^>]*maxlength="60"', HTML)
    assert 'if(comment) payload.comment=comment;' in JS
    assert "d.labels" in JS and 'FW_CUSTOM_LABELS' in JS
    # Close port reads port and protocol only, so a typed comment never reaches it.
    close = JS[JS.index('function fwClosePort'):JS.index('function fwRestrictSource')]
    assert 'comment' not in close


def test_the_script_puts_the_typed_label_before_the_built_in_one():
    import shutil
    node = shutil.which('node')
    if not node:
        pytest.skip('node not installed')
    # The script refreshes the page when it loads, so give it a page that does nothing.
    stub = ("var __el=new Proxy(function(){},{get:function(){return __el;},apply:function(){return __el;}});\n"
            "var document={getElementById:function(){return __el;},querySelector:function(){return __el;},"
            "querySelectorAll:function(){return [];},addEventListener:function(){}};\n"
            "var window={};function fetch(){return new Promise(function(){});}\n"
            "function setTimeout(){return 0;}function setInterval(){return 0;}\n")
    script = (
        stub + JS + "\nFW_CUSTOM_LABELS={'8080/tcp':'Web dashboard','443/tcp':'My own name'};\n"
        "var out=[fwAnnotateRule('[ 1] 8080/tcp   ALLOW IN  Anywhere'),"
        "fwAnnotateRule('[ 2] 8080/tcp (v6)   ALLOW IN  Anywhere (v6)'),"
        "fwAnnotateRule('[ 3] 443/tcp   ALLOW IN  Anywhere'),"
        "fwAnnotateRule('[ 4] 22/tcp   ALLOW IN  Anywhere'),"
        "fwAnnotateRule('[ 5] 7777/tcp   ALLOW IN  Anywhere'),"
        # ufw prints its own comment: the label must not show twice
        "fwAnnotateRule('[ 6] 8080/tcp   ALLOW IN  Anywhere   # Web dashboard')];\n"
        "console.log(JSON.stringify(out));\n")
    res = subprocess.run([node, '-e', script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    import json
    out = json.loads(res.stdout)
    assert out[0].endswith('[Web dashboard]')
    assert out[1].endswith('[Web dashboard]')
    assert out[2].endswith('[My own name]')
    assert out[3].endswith('[SSH]')
    assert '[' not in out[4].split('Anywhere')[-1]
    assert out[5] == '[ 6] 8080/tcp   ALLOW IN  Anywhere   # Web dashboard'
