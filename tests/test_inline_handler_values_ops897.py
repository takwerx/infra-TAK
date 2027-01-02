# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #897 (item 6): a value reaches an inline handler as an exact value, on every page.

Twenty handlers on six console pages still got their value with an HTML escape only (the browser
decodes the attribute before it runs the handler), or as a number that nothing checked:

  templates/authentik.html     Reactivate, recovery email Save, the bridge Hide button, the MFA
                               buttons (user number), the container cards
  templates/cloudtak.html      the container cards, the plugin Install / Update / Remove buttons
  templates/cesium_tiles.html  Copy URL and Delete of a dataset
  templates/console.html       the resource details button and its Refresh
  templates/guarddog.html      a service row
  templates/takportal.html     the container cards

Each value is made or limited by the console today. The tests keep the pages right when that
changes, in two parts:

  1. The page's own code (JavaScript in node, Jinja through Flask) gets hostile and plain values.
     A pass needs both halves: nothing else runs, and the page function gets the exact value.
  2. A sweep reads every page file and fails on a handler that takes a value in a way that is
     not an approved form and is not on the reviewed list below. Limit: it reads one line at a
     time, so a handler that is built across lines is not seen.
"""
import json
import pathlib
import re
import shutil
import subprocess
from html.parser import HTMLParser

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]

# Each way out: close the JavaScript string with a quote, through a backslash or through an
# entity, close the attribute with a quote, open a new element.
HOSTILE = [
    "x');pwn();//",
    'x");pwn();//',
    "x\\');pwn();//",
    '&#39;);pwn();//',
    '&quot;);pwn();//',
    'x"onmouseover="pwn()',
    "x'onmouseover='pwn()",
    '<img/src=x/onerror=pwn()>',
    'a"b<c>&d\'e\\f',
    "o'brien data (old).v2",
]
PLAIN = ['akadmin', 'authentik-server-1', 'tak-portal', 'la-county-scim', 'console']

BROWSER = r'''
var window = globalThis;
var __els = {}, __fetch = {}, __pwned = 0;
function pwn(){ __pwned++; }
function __el(id){
  if(!__els[id]) __els[id] = {id:id, innerHTML:'', textContent:'', title:'', value:'', disabled:false,
    style:{}, classList:{add:function(){}, remove:function(){}},
    setAttribute:function(){}, getAttribute:function(){ return null; }, scrollIntoView:function(){}};
  return __els[id];
}
var document = { getElementById: function(id){ return __el(id); } };
function fetch(url){
  var key = String(url).split('?')[0];
  return Promise.resolve({ok:true, status:200, json:function(){ return Promise.resolve(__fetch[key]); }});
}
function __out(){
  var o = {pwned: __pwned, html: {}};
  for(var k in __els) o.html[k] = __els[k].innerHTML;
  console.log(JSON.stringify(o));
}
'''


def _node():
    node = shutil.which('node')
    if node is None:
        pytest.skip('no node on PATH, so the page JavaScript is unexercised')
    return node


def _run(program):
    r = subprocess.run([_node(), '-'], input=program, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def _read(rel):
    return (ROOT / rel).read_text(encoding='utf-8')


def _function(src, name, required=True):
    """A function, from its first line to the closing brace at the same indent (or the whole
    line when it is written on one line)."""
    lines = src.split('\n')
    for i, line in enumerate(lines):
        m = re.match(r'(\s*)(async\s+)?function\s+%s\s*\(' % re.escape(name), line)
        if m:
            if line.rstrip().endswith('}') and line.count('{') == line.count('}'):
                return line
            for j in range(i + 1, len(lines)):
                if lines[j].rstrip() == m.group(1) + '}':
                    return '\n'.join(lines[i:j + 1])
    assert not required, 'function %s not found' % name
    return ''


class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags, self.text = [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


def _parse(html):
    p = _Page()
    p.feed(html)
    p.close()
    return p


def _handlers(page, function_name=None):
    """The code of each inline handler (already decoded, as the browser has it)."""
    out = []
    for _, attrs in page.tags:
        for k, v in attrs.items():
            if k.startswith('on') and v is not None and (function_name is None or function_name + '(' in v):
                out.append(v)
    return out


def _run_handlers(handlers, function_names):
    """Run each inline handler as the browser does. Returns, per handler, the calls it made to
    the named page functions and how often it ran pwn()."""
    stubs = ''.join('function %s(){ __calls.push([%s].concat([].slice.call(arguments))); }\n'
                    % (n, json.dumps(n)) for n in function_names)
    program = ('var __res = [];\n' + json.dumps(handlers) + '.forEach(function(code){\n'
               '  var __calls = [], __pwned = 0, __err = null;\n'
               '  function pwn(){ __pwned++; }\n'
               '  var event = {stopPropagation: function(){}};\n'
               '  var document = {getElementById: function(){ return {style: {}}; }};\n' + stubs +
               '  try { eval(code); } catch(e) { __err = String(e); }\n'
               '  __res.push({calls: __calls, pwned: __pwned, err: __err});\n'
               '});\nconsole.log(JSON.stringify(__res));\n')
    return _run(program)


def _helpers(src, *names):
    """Page helpers. A helper this change adds is loaded only when the tree has it: on the old
    code the old functions run and the tests fail on what they return."""
    return '\n'.join(_function(src, n, required=False) for n in names) + '\n'


# ── 1. Authentik page: Reactivate and recovery email Save ─────────────────────────────────────

def _admin_accounts_html(username, active):
    src = _read('templates/authentik.html')
    program = (BROWSER + _helpers(src, 'escapeHtml', 'jsArg') + _function(src, 'adminEmailRow') + '\n'
               + _function(src, 'refreshAdminAccounts') + '\n'
               + '__fetch["/api/authentik/admin-accounts"] = %s;\n' % json.dumps({
                   'available': True, 'smtp_configured': True, 'source': 'api',
                   'accounts': [{'username': username, 'exists': True, 'is_active': active,
                                 'is_superuser': True, 'email': 'ops@example.com', 'email_placeholder': False}]})
               + 'refreshAdminAccounts().then(__out, __out);\n')
    out = _run(program)
    assert out['pwned'] == 0
    return out['html']['admin-accounts-rows']


@pytest.mark.parametrize('username', HOSTILE + PLAIN)
def test_admin_account_buttons_get_the_exact_username(username):
    page = _parse(_admin_accounts_html(username, active=False))
    assert {t for t, _ in page.tags} == {'div', 'span', 'button', 'input'}, page.tags
    for tag, attrs in page.tags:
        assert set(attrs) <= {'style', 'type', 'id', 'onclick', 'value', 'placeholder', 'autocomplete'}, (tag, attrs)
    assert username in page.text
    # reactivateAdmin() and saveAdminEmail() find these by the exact username.
    ids = [a['id'] for _, a in page.tags if 'id' in a]
    assert ids == ['reactivate-%s-btn' % username, 'admin-email-' + username,
                   'admin-email-%s-btn' % username, 'admin-email-%s-msg' % username], ids
    got = _run_handlers(_handlers(page), ['reactivateAdmin', 'saveAdminEmail'])
    assert got == [{'calls': [['reactivateAdmin', username]], 'pwned': 0, 'err': None},
                   {'calls': [['saveAdminEmail', username]], 'pwned': 0, 'err': None}], got


def test_active_admin_account_has_no_reactivate_button():
    page = _parse(_admin_accounts_html('webadmin', active=True))
    got = _run_handlers(_handlers(page), ['reactivateAdmin', 'saveAdminEmail'])
    assert got == [{'calls': [['saveAdminEmail', 'webadmin']], 'pwned': 0, 'err': None}], got


# ── 2. Authentik page: the MFA buttons take a user number ─────────────────────────────────────

BAD_PK = ['1);pwn();//', "1');pwn();//", '1,pwn()', '0||pwn()', 'pwn()', '<img/src=x/onerror=pwn()>', None, '', -4]


def _mfa_program(body):
    src = _read('templates/authentik.html')
    return (BROWSER + 'var __msgs = [];\nfunction mfaMsg(m){ __msgs.push(m); }\nfunction mfaSearch(){}\n'
            + _helpers(src, 'escapeHtml', 'mfaPk') + _function(src, 'renderMfaRow') + '\n'
            + _function(src, 'mfaConfirm') + '\n' + _function(src, 'mfaReset') + '\n' + body)


def _mfa_row(pk):
    out = _run(_mfa_program('__el("row").innerHTML = renderMfaRow(%s); __out();\n' % json.dumps(
        {'pk': pk, 'username': 'alice', 'email': 'a@example.com', 'is_active': True, 'device_count': 1,
         'devices': [{'label': 'TOTP'}]})))
    assert out['pwned'] == 0
    return _parse(out['html']['row'])


def _confirm_box(out):
    """The HTML of the one confirm box the page filled (the old code names it after the raw value)."""
    boxes = [h for k, h in out['html'].items() if k.endswith('-confirm') and h]
    assert len(boxes) == 1, out['html']
    return boxes[0]


@pytest.mark.parametrize('pk', [7, '7', 123456])
def test_mfa_row_gives_the_user_number_as_a_number(pk):
    page = _mfa_row(pk)
    assert [a['id'] for _, a in page.tags if 'id' in a] == ['mfa-u-%d' % int(pk), 'mfa-u-%d-btn' % int(pk),
                                                           'mfa-u-%d-confirm' % int(pk)]
    got = _run_handlers(_handlers(page), ['mfaConfirm'])
    assert got == [{'calls': [['mfaConfirm', int(pk)]], 'pwned': 0, 'err': None}], got


@pytest.mark.parametrize('pk', BAD_PK)
def test_mfa_row_never_puts_text_into_the_handler(pk):
    page = _mfa_row(pk)
    assert {t for t, _ in page.tags} == {'div', 'span', 'button'}, page.tags
    got = _run_handlers(_handlers(page), ['mfaConfirm'])
    assert len(got) == 1 and got[0]['pwned'] == 0 and got[0]['err'] is None, got
    assert got[0]['calls'] == [['mfaConfirm', 1 if str(pk).startswith('1') else 0]], got


@pytest.mark.parametrize('pk', [7] + BAD_PK)
def test_mfa_confirm_panel_handlers_take_a_number_only(pk):
    want = 7 if pk == 7 else (1 if str(pk).startswith('1') else 0)
    out = _run(_mfa_program('mfaConfirm(%s); __out();\n' % json.dumps(pk)))
    assert out['pwned'] == 0
    page = _parse(_confirm_box(out))
    assert {t for t, _ in page.tags} <= {'label', 'input', 'strong', 'em', 'button'}, page.tags
    got = _run_handlers(_handlers(page), ['mfaReset'])
    assert [g['pwned'] for g in got] == [0, 0, 0] and [g['err'] for g in got] == [None, None, None], got
    assert [g['calls'] for g in got] == [[], [['mfaReset', want]], []], got


@pytest.mark.parametrize('pk', [7] + BAD_PK)
def test_mfa_revoke_anyway_handlers_take_a_number_only(pk):
    want = 7 if pk == 7 else (1 if str(pk).startswith('1') else 0)
    out = _run(_mfa_program(
        '__el("mfa-u-%d").getAttribute = function(){ return "alice"; };\n' % want
        + '__fetch["/api/authentik/mfa/reset"] = {warning: "no-force-enroll", message: "No enrol stage"};\n'
        + 'mfaReset(%s).then(__out, __out);\n' % json.dumps(pk)))
    assert out['pwned'] == 0
    page = _parse(_confirm_box(out))
    got = _run_handlers(_handlers(page), ['mfaReset'])
    assert got == [{'calls': [['mfaReset', want, True]], 'pwned': 0, 'err': None},
                   {'calls': [], 'pwned': 0, 'err': None}], got


# ── 3. Authentik page: the Hide button of a bridge result ─────────────────────────────────────

@pytest.mark.parametrize('slug', HOSTILE + PLAIN)
def test_bridge_hide_button_gets_the_exact_slug(slug):
    src = _read('templates/authentik.html')
    program = (BROWSER + 'var holdRender = false;\nfunction _idpbShowPanel(){ throw new Error("no box"); }\n'
               + _helpers(src, 'escapeHtml', 'jsArg', 'esc', 'escAttr') + _function(src, '_idpbShowIn') + '\n'
               + '_idpbShowIn(%s, "<b>token</b>"); __out();\n' % json.dumps(slug))
    out = _run(program)
    assert out['pwned'] == 0
    page = _parse(out['html']['idpb-out-' + slug])
    assert [t for t, _ in page.tags] == ['button', 'b'], page.tags
    assert set(page.tags[0][1]) == {'onclick', 'style'}, page.tags
    got = _run_handlers(_handlers(page), ['idpbHideIn'])
    assert got == [{'calls': [['idpbHideIn', slug]], 'pwned': 0, 'err': None}], got


# ── 4. Console page: Refresh of the resource details ──────────────────────────────────────────

@pytest.mark.parametrize('host_id', HOSTILE + PLAIN)
def test_resource_refresh_button_gets_the_exact_host_id(host_id):
    src = _read('templates/console.html')
    program = (BROWSER + _helpers(src, 'escapeHtml', 'jsArg') + _function(src, 'renderResourceBreakdown') + '\n'
               + 'renderResourceBreakdown(__el("box"), {error: "no data"}, %s); __out();\n' % json.dumps(host_id))
    out = _run(program)
    assert out['pwned'] == 0
    page = _parse(out['html']['box'])
    assert [t for t, _ in page.tags] == ['button', 'br', 'span'], page.tags
    assert set(page.tags[0][1]) == {'onclick', 'style'}, page.tags
    got = _run_handlers(_handlers(page), ['refreshResourceBreakdown'])
    assert got == [{'calls': [['refreshResourceBreakdown', host_id]], 'pwned': 0, 'err': None}], got


# ── 5. Handlers the server writes (Jinja) ─────────────────────────────────────────────────────

def _env():
    """The template environment the console has: Flask's, with autoescape and its tojson."""
    flask = pytest.importorskip('flask')
    return flask.Flask('ops897', template_folder=str(ROOT / 'templates')).jinja_env


# template, page function, the variable and field that hold the value, the other arguments
JINJA_HANDLERS = [
    ('authentik.html', 'filterLogs', 'c', 'name', [[]]),
    ('cloudtak.html', 'filterLogs', 'c', 'name', [[]]),
    ('cloudtak.html', 'ctPluginAction', 'p', 'key', [['update'], ['remove'], ['install']]),
    ('cesium_tiles.html', 'copyUrl', 'ds', 'url', [[]]),
    ('cesium_tiles.html', 'deleteDataset', 'ds', 'name', [[]]),
    ('console.html', 'toggleResourceBreakdown', 'host', 'id', [[]]),
    ('guarddog.html', 'gdToggleService', 'svc', 'id', [[]]),
    ('takportal.html', 'filterLogs', 'c', 'service', [[]]),
]


def _opening_tags(template, function_name):
    """The source of each opening tag whose inline handler calls the function with a Jinja value."""
    tags = []
    for line in _read('templates/' + template).split('\n'):
        for m in re.finditer(r'\bon[a-z]+="[^"]*\b%s\([^"]*\{\{[^"]*"' % re.escape(function_name), line):
            start = line.rfind('<', 0, m.start())
            end = line.find('>', m.end() - 1)
            assert start >= 0 and end >= 0, line[:200]
            tags.append(line[start:end + 1])
    return tags


@pytest.mark.parametrize('case', JINJA_HANDLERS, ids=lambda c: '%s:%s' % (c[0], c[1]))
@pytest.mark.parametrize('value', HOSTILE + PLAIN)
def test_server_written_handler_gets_the_exact_value(case, value):
    template, fn, var, field, rests = case
    tags = _opening_tags(template, fn)
    assert len(tags) == len(rests), (template, fn, tags)
    row = {'name': 'n', 'service': 's', 'status': 'Up 3 hours (healthy)', 'key': 'k', 'url': 'https://x/t.json',
           'id': 'i', 'installed': True, 'update_available': True}
    row[field] = value
    html = _env().from_string(''.join(tags)).render(**{var: row})
    page = _parse(html)
    assert len(page.tags) == len(tags), page.tags
    for tag, attrs in page.tags:
        assert set(attrs) <= {'class', 'id', 'style', 'onclick', 'title', 'type'}, (tag, attrs)
    got = _run_handlers(_handlers(page, fn), [fn])
    assert got == [{'calls': [[fn, value] + rest], 'pwned': 0, 'err': None} for rest in rests], got


@pytest.mark.parametrize('case', JINJA_HANDLERS, ids=lambda c: '%s:%s' % (c[0], c[1]))
def test_server_written_handler_renders_when_the_value_is_missing(case):
    """A missing field must give an empty value, not a page error (console.html holds Update Now
    and Rollback)."""
    template, fn, var, _field, rests = case
    html = _env().from_string(''.join(_opening_tags(template, fn))).render(**{var: {'status': ''}})
    got = _run_handlers(_handlers(_parse(html), fn), [fn])
    assert got == [{'calls': [[fn, ''] + rest], 'pwned': 0, 'err': None} for rest in rests], got


@pytest.mark.parametrize('template', sorted({c[0] for c in JINJA_HANDLERS}))
def test_changed_templates_compile(template):
    _env().get_template(template)


# ── 6. The sweep: every page file, every inline handler that takes a value ────────────────────

PAGE_FILES = (sorted(str(p.relative_to(ROOT)) for p in (ROOT / 'templates').glob('*.html'))
              + sorted(str(p.relative_to(ROOT)) for p in (ROOT / 'static').glob('*.js'))
              + ['nodered/configurator.html', 'mediamtx_ldap_overlay.py'])

_HANDLER = re.compile(r'''\bon[a-z]+=(\\?["'])''')
_VALUE = re.compile(r'''['"]\s*\+\s*([^+]+?)\s*\+\s*\\?['"]|\$\{([^}]*)\}|\{\{([^}]*)\}\}''')

# Approved forms. JavaScript: the value as a JSON string, HTML-escaped. Jinja: the same.
_APPROVED = [
    re.compile(r'^_?jsArg\(.*\)$'),
    re.compile(r'^f2bArg\(.*\)$'),
    re.compile(r'^esc\(JSON\.stringify\(.*\)\)$'),
    re.compile(r'^.*\|\s*tojson\s*\|\s*forceescape$'),
    re.compile(r"^\(\s*\w+\s*\?\s*'\w*'\s*:\s*'\w*'\s*\)$"),      # one of two words from the page code
]

# Reviewed by hand (ops #897). file -> expression -> why it cannot carry text from data.
REVIEWED = {
    'nodered/configurator.html': {
        've': 'set from _jsArg() (checked below)',
        'esc': 'set from _jsArg() (checked below)',
        'i': 'a loop index',
        'setter': 'a function name from the page code',
        'clearer': 'a function name from the page code',
        'c.hex': 'a colour from the ATAK_COLORS list in the page code',
    },
    'templates/connectivity.html': {
        'j': 'a loop index',
        'isCur': 'true or false',
        'jurl': 'set from jsArg() (checked below)',
    },
    'templates/authentik.html': {
        'pk': 'set from mfaPk(), a number (checked below)',
    },
    'templates/hardening.html': {
        # optRow() builds the handler from a function name the page code gives it:
        # only setKeysOnly and setPamPolicy, never data.
        'fn': 'a fixed function name from the page code (setKeysOnly or setPamPolicy)',
    },
    'mediamtx_ldap_overlay.py': {
        # The sign-out link: a fixed handler. The "+" is inside its own script.
        'h': 'fixed handler text, no value from data',
        'encodeURIComponent(window.location.origin': 'fixed handler text, no value from data',
    },
}


def _handler_values(rel):
    """(line number, handler text, value expression) for each value a handler takes."""
    found = []
    for n, line in enumerate(_read(rel).split('\n'), 1):
        for m in _HANDLER.finditer(line):
            quote, rest = m.group(1), line[m.end():]
            end = rest.find(quote)
            while end > 0 and len(quote) == 1 and rest[end - 1] == '\\':
                end = rest.find(quote, end + 1)
            text = rest if end < 0 else rest[:end]
            for a, b, c in _VALUE.findall(text):
                found.append((n, text, (a or b or c).strip()))
    return found


def test_sweep_sees_the_handlers():
    """A guard for the sweep itself: if its patterns stop matching, it must not pass on nothing."""
    counts = {rel: len(_handler_values(rel)) for rel in PAGE_FILES}
    assert sum(counts.values()) >= 100, counts
    for rel in ('templates/authentik.html', 'templates/fail2ban.html', 'templates/takserver.html',
                'static/takserver.js', 'nodered/configurator.html', 'mediamtx_ldap_overlay.py'):
        assert counts[rel] >= 3, (rel, counts[rel])


@pytest.mark.parametrize('rel', PAGE_FILES)
def test_every_handler_value_is_in_an_approved_form(rel):
    bad = []
    for n, text, expr in _handler_values(rel):
        if any(p.match(expr) for p in _APPROVED) or expr in REVIEWED.get(rel, {}):
            continue
        bad.append('%s:%d: %s   in handler: %s' % (rel, n, expr, text[:120]))
    assert not bad, ('An inline handler takes a value in a form that is not approved. Use jsArg(value) in '
                     'page JavaScript or {{ value|tojson|forceescape }} in a template. If the value cannot '
                     'come from data, add it to REVIEWED in this file with the reason.\n' + '\n'.join(bad))


def _assignments(src, name):
    return re.findall(r'\b(?:var|let|const)\s+%s\s*=\s*([^;]+);' % re.escape(name), src)


def test_reviewed_variables_are_set_the_way_the_list_says():
    cfg = _read('nodered/configurator.html')
    assert _assignments(cfg, 've') and all(a.startswith('_jsArg(') for a in _assignments(cfg, 've'))
    assert _assignments(cfg, 'esc') and all(a.startswith('_jsArg(') for a in _assignments(cfg, 'esc'))
    conn = _read('templates/connectivity.html')
    assert _assignments(conn, 'jurl') and all(a.startswith('jsArg(') for a in _assignments(conn, 'jurl'))
    ak = _read('templates/authentik.html')
    assert re.search(r'var pk = mfaPk\(u\.pk\);', _function(ak, 'renderMfaRow'))
    for fn in ('mfaConfirm', 'mfaReset'):
        body = _function(ak, fn).split('\n')
        assert body[1].strip() == 'pk = mfaPk(pk);', (fn, body[1])
