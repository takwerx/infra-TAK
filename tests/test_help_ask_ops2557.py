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
"""Help "Ask" box (v10.6.0 S1-S5, ops #2557): hidden, honest, and it never leaks.

The five promises these tests keep:
  1. HIDDEN: with HELP_ASK_VISIBLE False there is no card, every route answers 404, and nothing is
     logged. Un-hiding is blocked until every article says `reviewed: true`.
  2. NO MATCH is an answer: an out-of-scope question returns none, never a best guess.
  3. NO LEAK: no secret, password, token or other user's data appears in any response.
  4. NO INJECTION: a check input is validated and never put in a shell string.
  5. The report link carries the question and article ids only, no diagnostics.
"""

import ast
import calendar
import json
import pathlib
import re
import sys
import threading
import time
import urllib.parse

import pytest

flask = pytest.importorskip('flask')
jinja2 = pytest.importorskip('jinja2')

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
ARTICLES = REPO / 'help' / 'articles'

import help_ask  # noqa: E402
import help_checks  # noqa: E402

START = APP.index('# ── v10.6.0 (S1–S5, ops #2557): Help → Ask box')
END = APP.index('# ── v10.2.1 (W3): Help → Diagnostics')
SECTION = APP[START:END]

CANARY_PW = 'CanaryPassw0rd-2557-AAAA'
CANARY_TOKEN = 'CanaryTokenValue-2557-BBBB'
CANARY_KEY = 'CanaryApiKeyValue-2557-CCCC'
CANARY_HASH = 'pbkdf2:sha256:CanaryHash2557DDDD'
OTHER_USER = 'jsmith-other-user'
OTHER_IP = '198.51.100.77'
FQDN = 'canary-host.example.org'
SERVER_IP = '192.0.2.55'


def _assign(name):
    for n in TREE.body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets):
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


def _func(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


class Box:
    """The Ask section of app.py, run against a stand-in box."""

    def __init__(self, tmp_path, visible=True, require_reviewed=False):
        self.tmp = tmp_path
        self.config = tmp_path / 'config'
        self.config.mkdir()
        self.runs = []
        self.settings = {'fqdn': FQDN, 'server_ip': SERVER_IP, 'os_name': 'Ubuntu 22.04', 'arch': 'amd64',
                         'webadmin_password': CANARY_PW, 'authentik_token': CANARY_TOKEN,
                         'some_api_key': CANARY_KEY}
        self.run_output = {}
        app = flask.Flask('t')
        app.secret_key = 'x'
        self.app = app
        ns = {
            'os': __import__('os'), 're': re, 'time': time, 'threading': threading,
            'shutil': __import__('shutil'), 'urllib': urllib, 'json': json,
            'session': flask.session, 'request': flask.request, 'jsonify': flask.jsonify, 'app': app,
            'login_required': lambda f: f, 'BASE_DIR': str(REPO), 'CONFIG_DIR': str(self.config),
            'VERSION': '10.6.0-alpha', 'load_settings': lambda: self.settings,
            'detect_modules': lambda: {'cloudtak': {'name': 'CloudTAK', 'installed': True, 'running': True},
                                       'fail2ban': {'name': 'Fail2ban', 'installed': True, 'running': True},
                                       'caddy': {'name': 'Caddy', 'installed': True, 'running': False}},
            '_caddy_https_port': lambda s=None: 443,
            '_diag_cmd': self._diag_cmd, '_diag_cert_enddate': lambda pem: 'notAfter=Jan  1 00:00:00 2030 GMT',
            '_diag_tail': lambda p, n=0: None, '_get_webadmin_defaults': lambda s: ('webadmin', s['webadmin_password']),
            '_fetch_latest_tag_name': lambda: 'v10.6.0-alpha',
            '_get_authentik_env_content': lambda s: '', 'sys': sys,
        }
        exec(_assign('_DIAG_SECRET_KEY_RE'), ns)
        exec(_func('_diag_secret_values'), ns)
        exec(_func('_diag_redact'), ns)
        exec(SECTION, ns)
        ns['HELP_ASK_VISIBLE'] = visible
        ns['HELP_ASK_REQUIRE_REVIEWED'] = require_reviewed
        self.ns = ns
        self.client = app.test_client()

    def _diag_cmd(self, argv, timeout=20, priv=True, stdin=None):
        self.runs.append(list(argv))
        return self.run_output.get(argv[0], '')

    def post(self, url, body=None):
        return self.client.post(url, json=body if body is not None else {})

    def get(self, url):
        return self.client.get(url)


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


@pytest.fixture
def hidden_box(tmp_path):
    return Box(tmp_path, visible=False, require_reviewed=True)


# ── 1. hidden until done ──────────────────────────────────────────────────────

def test_repo_ships_hidden():
    assert re.search(r'^HELP_ASK_VISIBLE = False\b', APP, re.M), 'the Ask box must ship hidden'
    assert re.search(r'^HELP_ASK_REQUIRE_REVIEWED = True\b', APP, re.M)


def test_unhide_blocked_until_every_article_reviewed():
    """Flipping HELP_ASK_VISIBLE to True fails this test while any article is a draft."""
    visible = re.search(r'^HELP_ASK_VISIBLE = (True|False)\b', APP, re.M).group(1) == 'True'
    arts, skipped = help_ask.load_articles(str(ARTICLES))
    assert not skipped, skipped
    if visible:
        assert re.search(r'^HELP_ASK_REQUIRE_REVIEWED = True\b', APP, re.M)
        drafts = sorted(a['id'] for a in arts.values() if not a['reviewed'])
        assert not drafts, f'operator has not approved: {drafts}'


def test_hidden_card_is_not_rendered():
    env = jinja2.Environment(autoescape=True)
    tpl = (REPO / 'templates' / 'help.html').read_text(encoding='utf-8')
    assert '{% if help_ask_visible %}' in tpl
    # Render only the Ask pieces: cut the card and the script out and render each with the flag off/on.
    card = tpl[tpl.index('{% if help_ask_visible %}'):tpl.index('{% endif %}', tpl.index('help-ask-card')) + len('{% endif %}')]
    assert 'help-ask-card' not in env.from_string(card).render(help_ask_visible=False)
    assert 'help-ask-card' in env.from_string(card).render(help_ask_visible=True)
    js_start = tpl.index('{% if help_ask_visible %}<script>')
    js = tpl[js_start:tpl.index('</script>{% endif %}', js_start) + len('</script>{% endif %}')]
    assert env.from_string(js).render(help_ask_visible=False).strip() == ''


def test_card_sits_above_report_an_issue():
    tpl = (REPO / 'templates' / 'help.html').read_text(encoding='utf-8')
    assert tpl.index('id="help-ask-card"') < tpl.index('id="report-issue-card"')


def test_page_passes_the_flag():
    assert "help_ask_visible=_help_ask_enabled()" in APP


@pytest.mark.parametrize('method,url', [('post', '/api/help/ask'), ('get', '/api/help/article/cloudtak-admin-bootstrap-user'),
                                        ('post', '/api/help/check/module-down'), ('post', '/api/help/feedback')])
def test_hidden_routes_answer_404_and_log_nothing(hidden_box, method, url):
    b = hidden_box
    r = getattr(b, method)(url, {'question': 'i cant get to the admin section in cloudtak', 'input': '',
                                   'id': 'x', 'helped': False} if method == 'post' else None) if method == 'post' \
        else b.get(url)
    assert r.status_code == 404
    assert not (b.config / 'help-ask.log').exists()
    assert b.runs == [], 'a hidden Ask box must not run a command'
    assert b.ns['_HELP_ASK_STATE']['tried'] is False, 'a hidden Ask box must not even load the library'


# ── every route needs a login ─────────────────────────────────────────────────

@pytest.mark.parametrize('route', ['/api/help/ask', '/api/help/article/<article_id>',
                                   '/api/help/check/<check_id>', '/api/help/feedback'])
def test_every_ask_route_is_login_required(route):
    m = re.search(r"@app\.route\('" + re.escape(route) + r"'[^\n]*\)\n@login_required\ndef ", APP)
    assert m, f'{route} needs @login_required directly under @app.route'


# ── S1: the library ───────────────────────────────────────────────────────────

def test_every_article_parses_and_is_product_only():
    arts, skipped = help_ask.load_articles(str(ARTICLES))
    assert not skipped, skipped
    assert len(arts) >= 6
    ip = re.compile(r'\b\d{1,3}(?:\.\d{1,3}){3}\b')
    for a in arts.values():
        text = a['body'] + ' '.join(a['phrasings'])
        assert not ip.search(text), f"{a['id']}: an article must not hold an IP address"
        assert not re.search(r'[\w.]+@[\w.]+\.\w+', text), f"{a['id']}: no e-mail address"
        assert not re.search(r'(?i)password\s*=\s*\S|password:\s*[A-Za-z0-9]{12,}', text), f"{a['id']}: no password value"
        for c in a['checks']:
            assert c in help_checks.REGISTRY, f"{a['id']} names an unknown check {c}"


def test_article_modules_are_real_module_ids():
    real = set(re.findall(r"^    modules\['([a-z0-9_]+)'\] = ", APP, re.M))
    for a in help_ask.load_articles(str(ARTICLES))[0].values():
        for m in a['modules']:
            assert m in real, f"{a['id']}: {m} is not a module id"


def test_malformed_article_is_skipped_not_fatal(tmp_path):
    good = (ARTICLES / 'disk-almost-full.md').read_text(encoding='utf-8')
    (tmp_path / 'disk-almost-full.md').write_text(good, encoding='utf-8')
    (tmp_path / 'broken.md').write_text('no front matter here', encoding='utf-8')
    (tmp_path / 'wrong-name.md').write_text(good, encoding='utf-8')          # id does not match file name
    head, rest = good.split('phrasings:\n', 1)
    lines = rest.split('\n')
    few = head.replace('id: disk-almost-full', 'id: few') + 'phrasings:\n' + '\n'.join(
        [ln for ln in lines if ln.startswith('  - ')][:3] + [ln for ln in lines if not ln.startswith('  - ')])
    (tmp_path / 'few.md').write_text(few, encoding='utf-8')
    logged = []
    arts, skipped = help_ask.load_articles(str(tmp_path), log=logged.append)
    assert list(arts) == ['disk-almost-full']
    assert {n for n, _ in skipped} == {'broken.md', 'wrong-name.md', 'few.md'} and len(logged) == 3
    assert help_ask.load_articles(str(tmp_path / 'missing'))[0] == {}


# ── S3: the matcher ───────────────────────────────────────────────────────────

@pytest.fixture(scope='module')
def index():
    return help_ask.Index(help_ask.load_articles(str(ARTICLES))[0])


ALL_MODULES = {'cloudtak', 'fail2ban', 'caddy', 'authentik'}


def test_a2_known_question_finds_its_article(index):
    r = help_ask.match(index, 'i cant get to the admin section in cloudtak', ALL_MODULES)
    assert r['matches'][0]['id'] == 'cloudtak-admin-bootstrap-user' and not r['none']


@pytest.mark.parametrize('q', ['how do i bake sourdough bread', 'what is the weather today', 'tell me a joke',
                               'who won the football game', 'password', '', '   ', 'zzzz qqqq'])
def test_a3_out_of_scope_is_no_match(index, q):
    r = help_ask.match(index, q, ALL_MODULES)
    assert r['none'] is True and r['matches'] == []


@pytest.mark.parametrize('q', [
    'Cloudtak not updating',                                   # one shared word (cloudtak)
    'CloudTAK External Video Issue',                           # one shared word (cloudtak)
    'Uploading snapping.pmtiles to cloudtak',                  # one shared word (cloudtak)
    'how do i add a second admin to authentik',                # one shared word (admin)
    'why is video lagging in cloudtak',                        # one shared word (cloudtak)
    'how do i add a new user to tak server',                   # "tak" and "server" are product words
])
def test_s3_one_shared_word_is_not_a_match(index, q):
    """ops #2557 S3: 15 of 33 questions with no article got a related article on one shared word."""
    assert help_ask.HELP_MATCH_MIN_WORDS == 2
    r = help_ask.match(index, q, ALL_MODULES)
    assert r['none'] is True and r['matches'] == [], r


def test_s3_product_words_never_count_as_shared_words(index):
    assert all(index.shared_words('tak server infra tak', aid) == 0 for aid in index.articles)
    # two different words count as two, even when both fold to one token (disk, full)
    assert index.shared_words('tak server disk full', 'disk-almost-full') == 2
    assert index.shared_words('disk disk disk', 'disk-almost-full') == 1


@pytest.mark.parametrize('q,aid', [
    ('updates fail and df shows 100 percent', 'disk-almost-full'),
    ('how do i free up disk space on the box', 'disk-almost-full'),
    ('CloudTAK API not answering (HTTP 502).', 'module-stopped'),
    ('TAK Portal is Unavailable', 'module-stopped'),
    ('TAK Portal keeps restarting', 'module-stopped'),
    ('i cant get to the admin section in cloudtak', 'cloudtak-admin-bootstrap-user'),
])
def test_s3_two_words_still_find_the_article(index, q, aid):
    r = help_ask.match(index, q, ALL_MODULES)
    assert r['matches'] and r['matches'][0]['id'] == aid, r


def test_s3_every_phrasing_passes_the_two_word_rule(index):
    for aid, a in index.articles.items():
        for p in a['phrasings']:
            assert index.shared_words(p, aid) >= help_ask.HELP_MATCH_MIN_WORDS, (aid, p)


def test_every_phrasing_finds_its_own_article_first(index):
    for aid, a in index.articles.items():
        for p in a['phrasings']:
            r = help_ask.match(index, p, ALL_MODULES)
            assert r['matches'] and r['matches'][0]['id'] == aid, (aid, p, r)


def test_answers_only_come_from_the_library(index):
    for q in ['cloudtak admin', 'disk full', 'certificate', 'update', 'blocked ip', 'module stopped', 'x']:
        for m in help_ask.match(index, q, ALL_MODULES)['matches']:
            assert m['id'] in index.articles and m['title'] == index.articles[m['id']]['title']


def test_articles_for_modules_not_installed_are_filtered(index):
    r = help_ask.match(index, 'i cant get to the admin section in cloudtak', {'caddy'})
    assert all(m['id'] != 'cloudtak-admin-bootstrap-user' for m in r['matches'])
    r = help_ask.match(index, 'my ip is blocked by fail2ban', set())
    assert all(m['id'] != 'ip-banned-by-fail2ban' for m in r['matches'])


def test_user_audience_articles_never_show_in_the_admin_console(index):
    a = dict(index.articles['disk-almost-full'], id='user-only', audience='user')
    ix = help_ask.Index({'user-only': a})
    assert help_ask.match(ix, 'the disk is full', set())['none']


def test_question_is_capped():
    assert len(help_ask.tokens('word ' * 5000)) == 5000          # tokens() itself is not the cap …
    ix = help_ask.Index(help_ask.load_articles(str(ARTICLES))[0])
    assert help_ask.match(ix, 'nonsense ' * 5000 + 'disk full', ALL_MODULES)['none']   # … match() truncates first


# ── S4: rendering ─────────────────────────────────────────────────────────────

def test_renderer_escapes_everything():
    out = help_ask.render_markdown('## <script>alert(1)</script>\n\n<img src=x onerror=alert(1)> **bold** `<b>`\n\n'
                                   '- [link](javascript:alert(1))\n- <a href="x">y</a>\n\n1. one\n2. two\n')
    assert '<script' not in out and '<img' not in out and '<a ' not in out and '<a>' not in out
    assert '&lt;script&gt;' in out and '&lt;img' in out and '<strong>bold</strong>' in out
    assert not re.search(r'<(?!/?(?:h3|p|ul|ol|li|strong|code)\b)', out), out


def test_every_article_renders_with_only_allowed_tags(index):
    for a in index.articles.values():
        out = help_ask.render_markdown(a['body'])
        assert out and not re.search(r'<(?!/?(?:h3|p|ul|ol|li|strong|code)\b)', out), a['id']


# ── the local log ─────────────────────────────────────────────────────────────

def test_log_holds_a_hash_only(tmp_path):
    p = tmp_path / 'ask.log'
    q = 'my password is hunter2 and my user is alice'
    help_ask.log_event(str(p), q, 'disk-almost-full', 4.2, True)
    line = p.read_text()
    rec = json.loads(line)
    assert set(rec) == {'t', 'q', 'id', 'score', 'helped'}
    for word in ('hunter2', 'alice', 'password'):
        assert word not in line
    assert re.fullmatch(r'[0-9a-f]{16}', rec['q'])


# ── S2: the checks ────────────────────────────────────────────────────────────

def test_registry_has_the_starter_checks():
    assert set(help_checks.REGISTRY) >= {'cloudtak-admin-user', 'f2b-banned', 'cert-expiry', 'module-down',
                                         'ldap-49-recent', 'guarddog-red', 'disk-full', 'version-behind'}


def test_checks_module_imports_nothing_from_the_console():
    tree = ast.parse((REPO / 'help_checks.py').read_text(encoding='utf-8'))
    mods = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    mods |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert mods <= {'calendar', 'ipaddress', 're', 'time'}, mods
    assert 'subprocess' not in (REPO / 'help_checks.py').read_text(encoding='utf-8').replace('# ', '')


@pytest.mark.parametrize('bad', ['x; id', '$(id)', '`id`', 'a b', '../etc', 'x' * 65, 'a|b', "a'b", 'a\nb'])
def test_a6_bad_input_is_rejected_before_any_check_runs(bad):
    called = []
    ctx = {'run': lambda *a, **k: called.append(a) or '', 'bootstrap_user': 'webadmin'}
    for cid in ('cloudtak-admin-user', 'f2b-banned'):
        r = help_checks.run_check(cid, bad, ctx)
        assert r['ok'] is False and 'error' in r
    assert called == []


def test_input_is_never_in_a_command():
    seen = []
    ctx = {'run': lambda argv, timeout=10: seen.append(argv) or 'Jail list: sshd\nBanned IP list: 203.0.113.9', }
    r = help_checks.run_check('f2b-banned', '203.0.113.9', ctx)
    assert r['status'] == 'problem'
    assert all(isinstance(a, list) and '203.0.113.9' not in ' '.join(a) for a in seen)
    assert help_checks.run_check('f2b-banned', '999.1.1.1', ctx)['ok'] is False
    assert help_checks.run_check('module-down', 'anything', {})['ok'] is False        # takes no input


def test_a_check_that_crashes_is_unknown_not_a_500():
    r = help_checks.run_check('disk-full', '', {'disk': lambda p: (_ for _ in ()).throw(RuntimeError('boom'))})
    assert r['ok'] and r['status'] == 'unknown'
    assert help_checks.run_check('no-such-check', '', {})['ok'] is False


def test_missing_facts_are_unknown_never_a_guess():
    for cid in help_checks.REGISTRY:
        r = help_checks.run_check(cid, '', {})
        assert r['ok'] and r['status'] == 'unknown', cid


def test_cloudtak_admin_check_names_no_one():
    ctx = {'bootstrap_user': 'webadmin'}
    ok = help_checks.run_check('cloudtak-admin-user', 'WebAdmin', ctx)
    bad = help_checks.run_check('cloudtak-admin-user', OTHER_USER, ctx)
    assert ok['status'] == 'ok' and bad['status'] == 'problem'
    assert 'webadmin' not in json.dumps(bad).lower() and OTHER_USER not in json.dumps(bad)


def test_f2b_without_input_gives_a_count_not_a_list():
    ctx = {'run': lambda argv, timeout=10: 'Jail list: sshd, recidive' if argv == ['fail2ban-client', 'status']
           else f'Banned IP list: {OTHER_IP} 198.51.100.78'}
    r = help_checks.run_check('f2b-banned', '', ctx)
    assert r['status'] == 'problem' and OTHER_IP not in json.dumps(r) and '2 IP' in json.dumps(r)
    assert help_checks.run_check('f2b-banned', '192.0.2.1', ctx)['status'] == 'ok'


def test_cert_disk_module_version_results():
    now = calendar.timegm(time.strptime('2030-01-01', '%Y-%m-%d'))
    ctx = {'now': lambda: now, 'tls_enddates': lambda: [('a', 'notAfter=Jan 10 00:00:00 2030 GMT  subject=x'),
                                                         ('b', 'notAfter=Jan  1 00:00:00 2031 GMT')]}
    r = help_checks.run_check('cert-expiry', '', ctx)
    assert r['status'] == 'problem' and 'a: 9 day(s) left' in r['evidence'][0] and 'b: 365' in r['evidence'][1]
    assert help_checks.run_check('disk-full', '', {'disk': lambda p: (100, 95)})['status'] == 'problem'
    assert help_checks.run_check('disk-full', '', {'disk': lambda p: (100, 10)})['status'] == 'ok'
    mods = {'a': {'name': 'A', 'installed': True, 'running': False}, 'b': {'name': 'B', 'installed': False}}
    assert help_checks.run_check('module-down', '', {'modules': lambda: mods})['evidence'] == ['not running: A']
    assert help_checks.run_check('version-behind', '', {'version': '10.5.2-alpha', 'latest_version': lambda: 'v10.6.0'})['status'] == 'problem'
    assert help_checks.run_check('version-behind', '', {'version': '10.6.0', 'latest_version': lambda: 'v10.6.0'})['status'] == 'ok'


# ── S4: the routes, visible state (a stand-in box) ────────────────────────────

def test_ask_flow_end_to_end(box):
    r = box.post('/api/help/ask', {'question': 'i cant get to the admin section in cloudtak'}).get_json()
    assert r['none'] is False and r['matches'][0]['id'] == 'cloudtak-admin-bootstrap-user'
    a = box.get('/api/help/article/cloudtak-admin-bootstrap-user').get_json()
    assert 'webadmin' in a['html'] and a['checks'][0]['id'] == 'cloudtak-admin-user' and a['checks'][0]['input'] == 'username'
    c = box.post('/api/help/check/cloudtak-admin-user', {'input': 'webadmin'}).get_json()
    assert c['status'] == 'ok'
    f = box.post('/api/help/feedback', {'question': 'q', 'id': 'cloudtak-admin-bootstrap-user', 'helped': False}).get_json()
    assert 'ticket_url' in f


def test_a3_through_the_route(box):
    r = box.post('/api/help/ask', {'question': 'how do i bake sourdough bread'}).get_json()
    assert r['none'] is True and r['matches'] == []
    assert 'ticket_url' in r


@pytest.mark.parametrize('body', [{}, {'question': ''}, {'question': 5}, {'question': 'x' * 501}, {'question': ['a']}])
def test_bad_questions_are_400(box, body):
    assert box.post('/api/help/ask', body).status_code == 400


def test_article_ids_are_validated(box):
    for bad in ['..%2f..%2fetc%2fpasswd', 'UPPER', 'a' * 65, 'x.y', 'no-such-article']:
        assert box.get('/api/help/article/' + bad).status_code in (400, 404)
    assert box.post('/api/help/check/UPPER', {}).status_code == 400
    assert box.post('/api/help/check/no-such-check', {}).status_code == 404


def test_a6_injection_through_the_route(box):
    r = box.post('/api/help/check/f2b-banned', {'input': 'x; id'})
    assert r.status_code == 400 and 'error' in r.get_json()
    assert box.runs == []


def test_rate_limit_per_session(box):
    codes = [box.post('/api/help/ask', {'question': 'disk full'}).status_code for _ in range(12)]
    assert codes[:10] == [200] * 10 and codes[10:] == [429, 429]


def test_route_log_has_no_question_text(box):
    box.post('/api/help/ask', {'question': 'secret-question-text about the disk being full, no space left'})
    line = (box.config / 'help-ask.log').read_text()
    assert 'secret-question-text' not in line and 'disk-almost-full' in line


def test_feedback_validates(box):
    for body in [{}, {'question': 'q', 'id': 'nope', 'helped': True}, {'question': 'q', 'id': 'disk-almost-full', 'helped': 'yes'},
                 {'question': '', 'id': 'disk-almost-full', 'helped': True}]:
        assert box.post('/api/help/feedback', body).status_code == 400


def test_unreviewed_drafts_are_not_served_when_review_is_required(tmp_path):
    b = Box(tmp_path, visible=True, require_reviewed=True)
    assert b.ns['_help_ask_enabled']() is False                    # every shipped article is still a draft
    assert b.post('/api/help/ask', {'question': 'disk full'}).status_code == 404


# ── the half-finished update ──────────────────────────────────────────────────

def test_missing_library_files_cannot_break_the_console(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, 'help_ask', None)             # import help_ask -> ImportError
    b = Box(tmp_path, visible=True)
    assert b.ns['_help_ask_lib']() is None and b.ns['_help_ask_enabled']() is False
    assert b.post('/api/help/ask', {'question': 'disk full'}).status_code == 404


def test_empty_article_folder_hides_the_box(tmp_path):
    b = Box(tmp_path, visible=True)
    b.ns['_HELP_ASK_DIR'] = str(tmp_path / 'none')
    assert b.ns['_help_ask_enabled']() is False


# ── NO LEAK: the proof test (stand-in box; the real-box run is in the PR) ─────

def _all_responses(b):
    """Drive every route and check with every secret-bearing fact the stand-in box has."""
    b.run_output = {
        'fail2ban-client': f'Jail list: sshd\nBanned IP list: {OTHER_IP}\npassword={CANARY_PW}',
        'docker': f'invalid credentials user {OTHER_USER} password={CANARY_PW} token: {CANARY_TOKEN} Bearer {CANARY_KEY}12345',
        'openssl': '',
    }
    out = []
    for q in ['i cant get to the admin section in cloudtak', 'my ip is blocked', 'disk is full', 'certificate expired',
              'a module stopped', 'how do i update', 'forgot the console password', 'sourdough']:
        r = b.post('/api/help/ask', {'question': q})
        out.append(r.get_data(as_text=True))
        for m in (r.get_json().get('matches') or []):
            out.append(b.get('/api/help/article/' + m['id']).get_data(as_text=True))
            for c in help_checks.list_checks():
                for val in ('', 'webadmin', OTHER_USER, '203.0.113.9') if c['input'] == 'username' else \
                        ('', '203.0.113.9') if c['input'] == 'ip' else ('',):
                    b.ns['_HELP_ASK_STATE']  # keep the session under the per-minute limit:
                    with b.client.session_transaction() as s:
                        s.pop('help_ask_t', None)
                    out.append(b.post('/api/help/check/' + c['id'], {'input': val}).get_data(as_text=True))
            out.append(b.post('/api/help/feedback', {'question': q, 'id': m['id'], 'helped': False}).get_data(as_text=True))
        with b.client.session_transaction() as s:
            s.pop('help_ask_t', None)
    return '\n'.join(out)


def test_no_secret_or_other_users_data_in_any_response(box):
    blob = _all_responses(box)
    assert len(blob) > 2000, 'the test must really exercise the routes'
    for canary in (CANARY_PW, CANARY_TOKEN, CANARY_KEY, CANARY_HASH):
        assert canary not in blob, f'{canary} leaked'
    assert OTHER_USER not in blob, "another user's name leaked"
    assert OTHER_IP not in blob, "another address leaked"
    assert FQDN not in blob and SERVER_IP not in blob


def test_checks_pass_evidence_through_the_redactor(box):
    box.run_output = {'docker': f'invalid credentials password={CANARY_PW}'}
    ctx = box.ns['_help_ask_ctx'](box.settings)
    assert CANARY_PW not in ctx['redact'](f'x password={CANARY_PW} y')
    r = help_checks.run_check('ldap-49-recent', '', dict(ctx, run=lambda a, t=0: f'invalid credentials password={CANARY_PW}'))
    assert CANARY_PW not in json.dumps(r)


def test_ctx_never_carries_the_password(box):
    ctx = box.ns['_help_ask_ctx'](box.settings)
    assert ctx['bootstrap_user'] == 'webadmin'
    assert CANARY_PW not in json.dumps({k: v for k, v in ctx.items() if isinstance(v, str)})


# ── S5: the report link ───────────────────────────────────────────────────────

def test_a7_ticket_url_has_question_and_ids_only(box):
    r = box.post('/api/help/ask', {'question': 'how do i bake sourdough bread'}).get_json()
    url = r['ticket_url']
    assert url.startswith('https://github.com/takwerx/infra-TAK/issues/new?')
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    what = qs['what'][0]
    assert 'bake sourdough bread' in what and 'Articles shown: none' in what
    assert qs['template'] == ['bug_report.yml'] and qs['version'] == ['v10.6.0-alpha']
    for private in (FQDN, SERVER_IP, CANARY_PW, CANARY_TOKEN, OTHER_IP, OTHER_USER):
        assert private not in url
    f = box.post('/api/help/feedback', {'question': 'q one', 'id': 'disk-almost-full', 'helped': False}).get_json()
    assert 'Articles shown: disk-almost-full' in urllib.parse.parse_qs(urllib.parse.urlparse(f['ticket_url']).query)['what'][0]
    yes = box.post('/api/help/feedback', {'question': 'q one', 'id': 'disk-almost-full', 'helped': True}).get_json()
    assert 'ticket_url' not in yes


def test_ticket_skeleton_equals_the_help_page_link(box):
    """The Ask link must start from exactly what the Report-an-issue card builds."""
    tpl = (REPO / 'templates' / 'help.html').read_text(encoding='utf-8')
    start = tpl.index("{%- set _issue_platform")
    end = tpl.index("{%- set report_issue_url")
    end = tpl.index('\n', end)
    env = jinja2.Environment(autoescape=True)
    macro = env.from_string(tpl[start:end] + '{{ report_issue_url }}')
    page = macro.render(settings=box.settings, version='10.6.0-alpha')
    page = page.replace('&amp;', '&').replace('&#34;', '"')
    page_what = urllib.parse.parse_qs(urllib.parse.urlparse(page).query)['what'][0]
    assert page_what == box.ns['_help_report_base_what'](box.settings)


def test_ticket_text_is_capped_and_ids_checked():
    t = help_ask.ticket_what('base\n', 'q' * 5000, ['ok-id', '../bad', 'UP'])
    assert len(t) < 700 and 'ok-id' in t and '../bad' not in t and 'UP' not in t
