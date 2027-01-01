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
"""Guard Dog maintenance mode, the console side (GH #1108, ops #2276).

Covers the pure helper (modules/guarddog_maintenance.py), the three /api/guarddog/maintenance
routes, the CloudTAK auto-repair answer during maintenance, and the Guard Dog page card and its
JavaScript. The shell side is in tests/test_guarddog_maintenance_ops2276.py.

app.py cannot be imported in a test. The helpers and routes are cut out of it with `ast` and run
with stand-ins (the pattern of tests/test_hands_off_ops1273.py).
"""

import ast
import copy
import json
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from modules import guarddog_maintenance as gdm  # noqa: E402

APP = (ROOT / 'app.py').read_text()
TREE = ast.parse(APP)
NOW = 1_800_000_000.0


# ── the pure helper ──────────────────────────────────────────────────────────

def test_parse_until_takes_one_number_of_ten_digits_or_less():
    assert gdm.parse_until('1800003600\n') == 1800003600
    assert gdm.parse_until('1800003600') == 1800003600
    assert gdm.parse_until('0\n') == 0
    for bad in ('', '\n', 'soon', '-', None, 5, b'1800003600', '9' * 11, '9' * 20):
        assert gdm.parse_until(bad) is None, bad


def test_parse_until_reads_only_the_first_12_characters_like_the_shell():
    assert gdm.parse_until('1800003600\n1') is None         # 11 digits: two numbers run together
    assert gdm.parse_until('1800003600 soon') == 1800003600
    assert gdm.parse_until('-5') == 5                       # same as `tr -cd 0-9` on the shell side


def test_active_only_for_a_future_time_inside_the_cap():
    assert gdm.active_until('%d\n' % (NOW + 3600), NOW) == int(NOW + 3600)
    assert gdm.active_until('%d\n' % NOW, NOW) is None                      # the end time itself is over
    assert gdm.active_until('%d\n' % (NOW - 1), NOW) is None
    assert gdm.active_until('0\n', NOW) is None
    assert gdm.active_until(None, NOW) is None
    assert gdm.active_until('%d\n' % (NOW + 72 * 3600), NOW) is not None
    assert gdm.active_until('%d\n' % (NOW + 73 * 3600), NOW) is not None    # one hour of slack
    assert gdm.active_until('%d\n' % (NOW + 73 * 3600 + 1), NOW) is None    # a bad clock or a hand edit


def test_clean_hours_refuses_everything_but_a_whole_number_1_to_72():
    for good in (1, 4, 8, 24, 72):
        assert gdm.clean_hours(good) == good
    for bad in (0, -1, 73, 1000, 1.5, 4.0, '4', 'four', None, True, False, [4], {}):
        assert gdm.clean_hours(bad) is None, bad


def test_file_text_is_one_number_and_a_newline():
    assert gdm.file_text(NOW, 4) == '%d\n' % (NOW + 4 * 3600)
    assert gdm.parse_until(gdm.file_text(NOW, 72)) == int(NOW) + 72 * 3600
    assert gdm.active_until(gdm.file_text(NOW, 72), NOW) is not None


def test_status_shape():
    off = gdm.status(None, NOW)
    assert off == {'active': False, 'until': None, 'seconds_left': 0, 'max_hours': 72,
                   'choices_hours': [1, 4, 8, 24, 72], 'scripts_ready': True}
    on = gdm.status('%d\n' % (NOW + 5400), NOW, scripts_ready=False)
    assert on['active'] is True and on['until'] == int(NOW + 5400) and on['seconds_left'] == 5400
    assert on['scripts_ready'] is False
    assert gdm.status('0\n', NOW)['active'] is False


# ── the app.py helpers and routes ────────────────────────────────────────────

def _func(name):
    for n in ast.walk(TREE):
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return n
    raise AssertionError(f'{name} not found')


def _src(name, strip_decorators=False):
    node = _func(name)
    if strip_decorators:
        node = copy.deepcopy(node)      # never change the shared tree: other tests read the decorators
        node.decorator_list = []
    return ast.unparse(node) if strip_decorators else ast.get_source_segment(APP, node)


class _Req:
    def __init__(self, body):
        self._body = body

    def get_json(self, silent=False):
        return self._body


class _Console:
    """The app.py pieces the maintenance code uses, as stand-ins."""

    def __init__(self, files=None, installed=True, fail_write=False, now=NOW):
        self.files = dict(files or {})
        self.installed = installed
        self.fail_write = fail_write
        self.now = now
        self.writes, self.audits, self.printed = [], [], []
        self.body = None
        outer = self

        class _P:
            @staticmethod
            def exists(p):
                return outer.installed if p == '/opt/tak-guarddog' else p in outer.files

        class _OS:
            path = _P

        class _Time:
            @staticmethod
            def time():
                return outer.now

        def read(p):
            if p not in outer.files:
                raise FileNotFoundError(p)
            return outer.files[p]

        def write(p, c, mode='w', perm=None, atomic=None):
            if outer.fail_write:
                raise PermissionError('nope')
            outer.writes.append((p, c, perm))
            outer.files[p] = c

        self.ns = {
            '_gdm': gdm, 'os': _OS, 'time': _Time, '_read_priv': read, '_write_priv': write,
            'audit': lambda e, d='': outer.audits.append((e, d)),
            'print': lambda *a, **k: outer.printed.append(' '.join(map(str, a))),
            'jsonify': lambda d: d,
            'request': type('R', (), {'get_json': lambda s, silent=False: outer.body})(),
        }
        for n in ('_guarddog_maintenance_text', '_guarddog_maintenance_active',
                  '_guarddog_maintenance_scripts_ready', '_guarddog_maintenance_status'):
            exec(compile(_src(n), 'app.py', 'exec'), self.ns)
        for n in ('guarddog_maintenance_get', 'guarddog_maintenance_set', 'guarddog_maintenance_end'):
            exec(compile(_src(n, strip_decorators=True), 'app.py', 'exec'), self.ns)

    def get(self):
        return self.ns['guarddog_maintenance_get']()

    def post(self, body):
        self.body = body
        return self.ns['guarddog_maintenance_set']()

    def delete(self):
        return self.ns['guarddog_maintenance_end']()


NEW_SCRIPTS = {'/opt/tak-guarddog/tak-cloudtak-watch.sh': 'x /var/lib/takguard/maintenance y',
               '/opt/tak-guarddog/tak-process-watch.sh': 'x /var/lib/takguard/maintenance y'}
OLD_SCRIPTS = {'/opt/tak-guarddog/tak-cloudtak-watch.sh': 'old script',
               '/opt/tak-guarddog/tak-process-watch.sh': 'old script'}


def test_get_reports_off_without_a_file():
    c = _Console(NEW_SCRIPTS)
    st = c.get()
    assert st['active'] is False and st['scripts_ready'] is True


def test_post_writes_an_end_time_of_now_plus_the_hours():
    c = _Console(NEW_SCRIPTS)
    out = c.post({'hours': 4})
    assert out['success'] is True and out['active'] is True
    assert out['until'] == int(NOW) + 4 * 3600 and out['seconds_left'] == 4 * 3600
    assert c.writes == [(gdm.GUARDDOG_FILE, '%d\n' % (NOW + 4 * 3600), 0o644)]
    assert c.audits == [('guarddog:maintenance', 'on for 4h')]
    assert any('Guard Dog maintenance: ON for 4 h' in p for p in c.printed)
    assert c.get()['active'] is True


@pytest.mark.parametrize('body', [{}, None, {'hours': 0}, {'hours': 73}, {'hours': -1}, {'hours': 'four'},
                                  {'hours': '4'}, {'hours': 1.5}, {'hours': True}, {'hours': None}, {'hours': [4]}])
def test_post_refuses_a_bad_or_missing_time_and_writes_nothing(body):
    c = _Console(NEW_SCRIPTS)
    out, code = c.post(body)
    assert code == 400 and 'hours' in out['error']
    assert c.writes == [] and c.audits == []
    assert c.get()['active'] is False


def test_delete_ends_it_now_with_a_past_time():
    c = _Console(NEW_SCRIPTS)
    c.post({'hours': 8})
    out = c.delete()
    assert out['success'] is True and out['active'] is False
    assert c.writes[-1] == (gdm.GUARDDOG_FILE, '0\n', 0o644)
    assert c.audits[-1] == ('guarddog:maintenance', 'ended by operator')
    assert c.get()['active'] is False


def test_the_end_time_passes_by_itself():
    c = _Console(NEW_SCRIPTS)
    c.post({'hours': 1})
    c.now = NOW + 3599
    assert c.get()['active'] is True
    c.now = NOW + 3600
    assert c.get()['active'] is False


def test_a_second_post_replaces_the_end_time():
    c = _Console(NEW_SCRIPTS)
    c.post({'hours': 1})
    c.now = NOW + 600
    out = c.post({'hours': 24})
    assert out['until'] == int(NOW + 600) + 24 * 3600


def test_status_warns_when_the_installed_scripts_are_old():
    c = _Console(OLD_SCRIPTS)
    assert c.get()['scripts_ready'] is False
    c = _Console({'/opt/tak-guarddog/tak-cloudtak-watch.sh': 'old', '/opt/tak-guarddog/tak-process-watch.sh': 'new /var/lib/takguard/maintenance'})
    assert c.get()['scripts_ready'] is False          # any old watcher is a warning
    assert _Console(NEW_SCRIPTS).get()['scripts_ready'] is True
    # a script that is not installed is skipped; none seen at all is not "ready"
    assert _Console({'/opt/tak-guarddog/tak-cloudtak-watch.sh': 'x /var/lib/takguard/maintenance'}).get()['scripts_ready'] is True
    assert _Console({}).get()['scripts_ready'] is False


def test_a_garbage_file_reads_as_off():
    for junk in ('', 'abc', '99999999999999', '-3\n'):
        c = _Console(dict(NEW_SCRIPTS, **{gdm.GUARDDOG_FILE: junk}))
        assert c.get()['active'] is False, junk
        assert c.ns['_guarddog_maintenance_active']() is None


def test_active_helper_never_raises():
    c = _Console(NEW_SCRIPTS)
    c.ns['_read_priv'] = lambda p: (_ for _ in ()).throw(RuntimeError('broker down'))
    assert c.ns['_guarddog_maintenance_active']() is None


def test_write_failure_is_a_500_without_a_path_or_a_trace():
    c = _Console(NEW_SCRIPTS, fail_write=True)
    out, code = c.post({'hours': 4})
    assert code == 500 and out == {'error': 'Could not write the maintenance end time.'}
    out, code = c.delete()
    assert code == 500 and out == {'error': 'Could not end maintenance mode.'}
    assert c.audits == []


def test_all_three_routes_say_so_when_guard_dog_is_not_installed():
    c = _Console(installed=False)
    for call in (c.get, c.delete):
        out, code = call()
        assert code == 400 and out == {'error': 'Guard Dog is not installed'}
    out, code = c.post({'hours': 4})
    assert code == 400 and c.writes == []


def test_every_maintenance_route_needs_a_login():
    seen = set()
    for n in ast.walk(TREE):
        if isinstance(n, ast.FunctionDef) and n.name.startswith('guarddog_maintenance_'):
            deco = [ast.unparse(d) for d in n.decorator_list]
            assert 'login_required' in deco, n.name
            route = next(d for d in deco if d.startswith('app.route'))
            assert "'/api/guarddog/maintenance'" in route
            seen.add(re.search(r"methods=\['(\w+)'\]", route).group(1))
    assert seen == {'GET', 'POST', 'DELETE'}


def test_the_cloudtak_auto_repair_answers_ok_and_changes_nothing_in_maintenance():
    fn = _func('_cloudtak_autorepair_request')
    body = fn.body
    # the checks are the first two statements after the docstring: nothing runs before them
    i = next(k for k, s in enumerate(body) if isinstance(s, ast.If) and '_module_hands_off' in ast.unparse(s.test))
    j = i + 1
    assert '_guarddog_maintenance_active' in ast.unparse(body[j].test)
    assert "'state': 'ok'" in ast.unparse(body[j].body[0])
    assert 'nothing was changed' in ast.unparse(body[j].body[0])
    ns = {'_module_hands_off': lambda m: False, '_guarddog_maintenance_active': lambda: 1800003600}
    exec(compile(ast.get_source_segment(APP, fn), 'app.py', 'exec'), ns)
    want = {'state': 'ok', 'detail': 'Guard Dog maintenance mode is ON: nothing was changed'}
    assert ns['_cloudtak_autorepair_request']() == want
    assert ns['_cloudtak_autorepair_request'](job=True) == want


# ── the console's own CloudTAK actors wait during maintenance (lead addition, ops #2276) ─────────

def _helpers(until=None, hands_off=False):
    """_maintenance_skip and _cloudtak_standdown cut out of app.py, with stand-ins."""
    printed, hands = [], []
    ns = {'_guarddog_maintenance_active': lambda: until, 'print': lambda *a, **k: printed.append(' '.join(map(str, a))),
          '_hands_off_skip': lambda key, what: (hands.append((key, what)) or hands_off)}
    for n in ('_maintenance_skip', '_cloudtak_standdown'):
        exec(compile(_src(n), 'app.py', 'exec'), ns)
    return ns, printed, hands


def test_maintenance_skip_says_so_once_and_answers_true_only_while_on():
    ns, printed, _ = _helpers(until=1800003600)
    assert ns['_maintenance_skip']('the media heal') is True
    assert len(printed) == 1 and 'maintenance mode is on' in printed[0] and 'the media heal' in printed[0]
    ns, printed, _ = _helpers(until=None)
    assert ns['_maintenance_skip']('the media heal') is False and printed == []


def test_cloudtak_standdown_is_hands_off_or_maintenance():
    ns, _, hands = _helpers(until=None, hands_off=False)
    assert ns['_cloudtak_standdown']('x') is False and hands == [('cloudtak', 'x')]
    ns, _, _ = _helpers(until=None, hands_off=True)
    assert ns['_cloudtak_standdown']('x') is True
    ns, _, _ = _helpers(until=1800003600, hands_off=False)
    assert ns['_cloudtak_standdown']('x') is True


@pytest.mark.parametrize('fn,what', [
    ('_startup_harden_cloudtak_ports', 'the CloudTAK port hardening'),
    ('_startup_heal_cloudtak_media_hls', 'the CloudTAK media heal'),
    ('_startup_heal_cloudtak_etl_layer', 'the CloudTAK ETL layer heal'),
    ('_selfheal_cloudtak_corrupt_icons', 'the CloudTAK icon self-heal'),
])
def test_the_cloudtak_self_heals_stand_down_before_they_touch_anything(fn, what):
    node = _func(fn)
    body = [b for b in node.body if not (isinstance(b, ast.Expr) and isinstance(getattr(b, 'value', None), ast.Constant))]
    first = body[0]
    assert isinstance(first, ast.If) and '_cloudtak_standdown' in ast.unparse(first.test), fn
    assert what in ast.unparse(first.test)
    assert isinstance(first.body[0], ast.Return)


def test_the_etl_runner_start_up_and_hooks_converge_wait():
    src = _src('_etlrunner_hooks_loop')
    assert re.search(r"_maintenance_skip\('the ETL Runner start-up converge'\)", src)
    # the hooks converge edits the Caddy route and reloads Caddy: gated by the same switch
    assert re.search(r"_etlrunner_hooks_converge\(\)", src)
    gate = src.index('_guarddog_maintenance_active()')
    assert gate < src.index('_etlrunner_hooks_converge()')
    # and the startup converge call is inside the skip's `if not`
    assert src.index("_maintenance_skip('the ETL Runner start-up converge')") < src.index('_etlrunner_startup_converge()')


def test_the_ice_watch_and_the_api_token_check_wait():
    ice = _src('_cloudtak_ice_watch_tick')
    assert re.search(r"_module_hands_off\('cloudtak', settings\) or _guarddog_maintenance_active\(\)", ice)
    assert ice.index('_guarddog_maintenance_active()') < ice.index('_console_busy_reason()')
    assert "_maintenance_skip('the CloudTAK API token check')" in APP
    i = APP.index("_maintenance_skip('the CloudTAK API token check')")
    assert '_cloudtak_api_ensure(' in APP[i:i + 200]


def _run_autorepair(maint_on_at_pass=0):
    """Run the real _cloudtak_autorepair_run with stand-ins. Maintenance turns on at the given pass."""
    calls, saved, logs = [], [], []
    state = {'pass': -1}

    def active():
        state['pass'] += 1
        return 1800003600 if state['pass'] >= maint_on_at_pass else None

    rec = {}
    ns = {
        '_guarddog_maintenance_active': active,
        'CLOUDTAK_AUTOREPAIR_PASSES': 3,
        'print': lambda *a, **k: logs.append(' '.join(map(str, a))),
        'time': type('T', (), {'time': staticmethod(lambda: 1.0)}),
        '_cloudtak_drift_summary': lambda d: 'drift',
        '_cloudtak_autorepair_record': lambda: rec,
        '_cloudtak_autorepair_record_save': lambda r: saved.append(dict(r)),
        '_cloudtak_autorepair_lock': __import__('threading').Lock(),
        'cloudtak_autorepair_status': {'running': True, 'detail': 'x'},
    }
    # any change to the box would call one of these: they all record and fail the test
    for name in ('_cloudtak_recreate_and_heal', '_cloudtak_db_login_heal', '_cloudtak_media_heal',
                 '_cloudtak_etl_layer_heal', '_cloudtak_upload_limit_heal', '_cloudtak_autorepair_notify',
                 '_cloudtak_print_heal', '_ct_recreate_clear'):
        ns[name] = (lambda n: (lambda *a, **k: calls.append(n)))(name)
    exec(compile(_src('_cloudtak_autorepair_run'), 'app.py', 'exec'), ns)
    ns['_cloudtak_autorepair_run']('/tmp/ct', {'kind': 'recreate', 'db_login': True})
    return calls, saved, logs, ns


def test_a_repair_already_running_stops_before_its_next_change_and_is_not_a_failure():
    calls, saved, logs, ns = _run_autorepair(maint_on_at_pass=0)
    assert calls == []                                       # it changed nothing
    assert saved and saved[-1]['last']['result'] == 'stood_down'
    assert saved[-1]['last']['result'] != 'failed'           # a failure holds the repair and sends the mail
    assert any('maintenance mode is on' in l for l in logs)
    assert ns['cloudtak_autorepair_status'] == {'running': False, 'detail': ''}


def test_the_repair_does_not_mail_or_log_a_repaired_line_when_it_stood_down():
    calls, _, logs, _ = _run_autorepair(maint_on_at_pass=0)
    assert '_cloudtak_autorepair_notify' not in calls
    assert not any('repaired —' in l or 'repair failed' in l for l in logs)


def test_only_a_failed_result_holds_the_next_repair():
    """The one reader of the stored result: 'failed' holds the next repair for the fail hold. 'stood_down' does not."""
    reads = re.findall(r"last\.get\('result'\)\s*(==|!=|in)\s*([^:\n]+):", APP)
    assert reads == [('==', "'failed' and now - float(last.get('at') or 0) < CLOUDTAK_AUTOREPAIR_FAIL_HOLD_S")] or \
        all(op == '==' and "'failed'" in rest for op, rest in reads), reads


def test_nothing_else_in_app_py_writes_the_maintenance_file():
    """Writers: the two routes, plus the one helper of the pg_dump file restore job (ops #2961).
    The file name appears nowhere else as a write target."""
    users = [m.start() for m in re.finditer(r'_gdm\.GUARDDOG_FILE', APP)]
    inside = [ln for ln in APP.splitlines() if '_gdm.GUARDDOG_FILE' in ln]
    writers = [ln for ln in inside if '_write_priv' in ln]
    assert len(writers) == 3, writers
    assert users
    # the restore job reaches the file only through its one helper
    helper = re.search(r'def _dbf_guarddog_write\(text\):\n(?:    .*\n)+', APP)
    assert helper and '_write_priv(_gdm.GUARDDOG_FILE, text' in helper.group(0)
    job = re.search(r'def _dbfile_restore_steps\(.*?\n(?=\S)', APP, re.S)
    assert job and 'GUARDDOG_FILE' not in job.group(0) and '_write_priv' not in job.group(0)


# ── the page ─────────────────────────────────────────────────────────────────

HTML = (ROOT / 'templates' / 'guarddog.html').read_text()
JS = (ROOT / 'static' / 'guarddog.js').read_text()


def test_the_card_has_every_element_the_script_uses_and_sits_inside_the_installed_block():
    for id_ in ('gd-maint-section', 'gd-maint-banner', 'gd-maint-state', 'gd-maint-warn',
                'gd-maint-start-row', 'gd-maint-end-btn', 'gd-maint-msg'):
        assert 'id="%s"' % id_ in HTML, id_
        assert id_ in JS or id_ == 'gd-maint-section'
    for h in gdm.CHOICES_HOURS:
        assert 'gdMaintStart(%d)' % h in HTML
    assert 'gdMaintEnd()' in HTML
    card = HTML.index('id="gd-maint-section"')
    assert HTML.rfind('{% if gd.installed %}', 0, card) > HTML.rfind('{% endif %}', 0, card)
    assert HTML.index('{% endif %}', card) > card
    assert 'no repair alerts' in HTML


def _function(src, name):
    lines = src.split('\n')
    for i, line in enumerate(lines):
        if re.match(r'function\s+%s\s*\(' % re.escape(name), line):
            for j in range(i, len(lines)):
                if lines[j].rstrip() == '}' or (j == i and lines[j].rstrip().endswith('}')):
                    return '\n'.join(lines[i:j + 1])
    raise AssertionError('function %s not found' % name)


def _node():
    node = shutil.which('node')
    if node is None:
        pytest.skip('no node on PATH, so the page JavaScript is unexercised')
    return node


def _run_js(program):
    r = subprocess.run([_node(), '-'], input=program, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


DOM = r'''
var __els = {}, __calls = [];
function __el(id){ if(!__els[id]) __els[id]={id:id,innerHTML:'',textContent:'',style:{}}; return __els[id]; }
var document = {getElementById:function(id){return __el(id);}};
function gdEsc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;');}
var __reply = null;
function fetch(url,opt){ __calls.push({url:url,method:(opt&&opt.method)||'GET',body:(opt&&opt.body)||null});
  return Promise.resolve({json:function(){return Promise.resolve(__reply);}}); }
'''


def _js_program(body):
    fns = '\n'.join(_function(JS, n) for n in ('gdMaintView', 'gdMaintRender', 'gdMaintLoad', 'gdMaintCall',
                                                'gdMaintStart', 'gdMaintEnd'))
    return DOM + fns + '\n' + body


def test_view_for_off_on_and_old_scripts():
    out = _run_js(_js_program('''
console.log(JSON.stringify([
  gdMaintView({active:false,choices_hours:[1,4,8,24,72],scripts_ready:true}),
  gdMaintView({active:true,until:1800003600,seconds_left:5400,scripts_ready:true}),
  gdMaintView({active:false,scripts_ready:false}),
  gdMaintView(null)]));'''))
    off, on, old, nul = out
    assert off['active'] is False and 'off' in off['line'] and off['warn'] == ''
    assert [b['hours'] for b in off['hoursButtons']] == [1, 4, 8, 24, 72]
    assert off['hoursButtons'][0]['label'] == '1 hour' and off['hoursButtons'][1]['label'] == '4 hours'
    assert on['active'] is True and 'ON' in on['line'] and '1h 30m left' in on['line']
    assert 'no repair alerts' in on['line']
    assert 'older than this page' in old['warn']
    assert nul['active'] is False and nul['warn'] == ''


def test_render_toggles_the_banner_the_buttons_and_the_warning():
    out = _run_js(_js_program('''
gdMaintRender({active:true,until:1800003600,seconds_left:600,scripts_ready:false});
var a = JSON.parse(JSON.stringify(__els));
gdMaintRender({active:false,scripts_ready:true});
console.log(JSON.stringify({on:a, off:__els}));'''))
    on, off = out['on'], out['off']
    assert on['gd-maint-banner']['style']['display'] == 'block'
    assert on['gd-maint-end-btn']['style']['display'] == ''
    assert on['gd-maint-start-row']['style']['display'] == 'none'
    assert on['gd-maint-warn']['style']['display'] == 'block' and on['gd-maint-warn']['textContent']
    assert off['gd-maint-banner']['style']['display'] == 'none'
    assert off['gd-maint-end-btn']['style']['display'] == 'none'
    assert off['gd-maint-start-row']['style']['display'] == 'flex'
    assert off['gd-maint-warn']['style']['display'] == 'none'


def test_the_buttons_send_hours_and_end_sends_delete():
    out = _run_js(_js_program('''
__reply = {success:true, active:true, until:1800003600, seconds_left:3600, scripts_ready:true};
gdMaintStart('4');
Promise.resolve().then(function(){return Promise.resolve();}).then(function(){
  __reply = {success:true, active:false, scripts_ready:true};
  gdMaintEnd();
  return new Promise(function(r){setTimeout(r,10);});
}).then(function(){ console.log(JSON.stringify({calls:__calls, msg:__els['gd-maint-msg'].textContent})); });'''))
    assert out['calls'][0] == {'url': '/api/guarddog/maintenance', 'method': 'POST', 'body': '{"hours":4}'}
    assert out['calls'][1] == {'url': '/api/guarddog/maintenance', 'method': 'DELETE', 'body': None}
    assert 'ended' in out['msg']


def test_an_error_from_the_server_is_shown_and_does_not_change_the_card():
    out = _run_js(_js_program('''
__reply = {error:'Say how many hours, a whole number from 1 to 72.'};
gdMaintStart(99);
new Promise(function(r){setTimeout(r,10);}).then(function(){
  console.log(JSON.stringify({msg:__els['gd-maint-msg'].textContent, state:__el('gd-maint-state').innerHTML}));});'''))
    assert 'Say how many hours' in out['msg']
    assert out['state'] == ''


# ── the post-update sweep that starts stopped services waits too (found on test6, ops #2276) ─────
# A box trial showed the console starting a CloudTAK container the operator had stopped on purpose,
# 8 minutes into maintenance: the post-update chain sweeps every stopped infra container.

def _sweep(until):
    calls, logged = [], []

    class _SP:
        TimeoutExpired = subprocess.TimeoutExpired

        @staticmethod
        def run(cmd, *a, **k):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout='cloudtak-api-1\texited\n', stderr='')

    ns = {'subprocess': _SP, '_sudo_wrap': lambda c: c, '_hands_off_container': lambda n: False,
          '_maintenance_skip': lambda what: bool(until), 'plog': logged.append}
    exec(compile(_src('_post_update_service_recovery_sweep'), 'app.py', 'exec'), ns)
    return ns['_post_update_service_recovery_sweep'], calls, logged


def test_the_post_update_sweep_starts_nothing_during_maintenance():
    sweep, calls, logged = _sweep(until=1800003600)
    assert sweep(logged.append) == {'containers_started': [], 'units_started': [], 'errors': []}
    assert calls == []                                  # no docker ps, no docker start, no systemctl
    assert any('maintenance' in l for l in logged)


def test_the_post_update_sweep_still_starts_a_stopped_container_when_maintenance_is_off():
    sweep, calls, _ = _sweep(until=None)
    out = sweep(lambda *_: None)
    assert ['docker', 'start', 'cloudtak-api-1'] in calls
    assert out['containers_started'] == ['cloudtak-api-1']


# The post-update CloudTAK redeploy runs `docker compose up -d` in ~/CloudTAK. On test6 (trial 3) it
# started the CloudTAK API container 4 minutes into maintenance, 3 seconds after the sweep fix.

def test_the_post_update_cloudtak_redeploy_stands_down_before_it_runs_compose_up():
    node = _func('_auto_cloudtak')
    body = [b for b in node.body if not (isinstance(b, ast.Expr) and isinstance(getattr(b, 'value', None), ast.Constant))]
    first = body[0]
    assert isinstance(first, ast.If), ast.unparse(first)
    assert '_cloudtak_standdown' in ast.unparse(first.test)
    assert 'the post-update CloudTAK redeploy' in ast.unparse(first.test)
    assert isinstance(first.body[0], ast.Return)
    src = ast.unparse(node)
    assert src.index('_cloudtak_standdown') < src.index("'compose', 'up'")
