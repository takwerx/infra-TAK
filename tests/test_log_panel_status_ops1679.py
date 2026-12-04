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
"""Module log panels say what is true NOW, and read history as history (ops #1679, part 2).

Part 1 (test_log_panel_times_ops1679.py) gave every line a time. Part 2 is what AJ called the main
fix: on Wed Dec 2, 2026 a customer read TAK Portal's `ECONNREFUSED` lines, thirteen hours old and
written while TAK Server updated, as a live fault. So:

  1. a row above the pane tests TAK Server from INSIDE the Portal container right now (8089 and
     8443): green when it works, red only when the check fails now;
  2. an error written inside a TAK Server update or a Guard Dog restart gets a gray "Expected" note;
  3. consecutive identical lines collapse to one line with a count and a time range.

The real node script is run against real TCP ports. The routes are taken from app.py and run with a
fake `subprocess.run`.
"""

import ast
import importlib.util
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import threading
import time
import types
import urllib.error

import pytest

flask = pytest.importorskip('flask')

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _load(name, fname):
    spec = importlib.util.spec_from_file_location(name, REPO / 'modules' / fname)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


logtimes = _load('logtimes_ops1679b', 'logtimes.py')
logstatus = _load('logstatus_ops1679b', 'logstatus.py')

HAS_NODE = bool(shutil.which('node'))

# ── 3. collapse repeats ─────────────────────────────────────────────────────────────────────────

ERR = '[socket] error: connect ECONNREFUSED 172.17.0.1:8089'


def _raw(t, msg=ERR, prefix=''):
    return '%s2026-12-02T%s.5Z %s' % (prefix, t, msg)


def test_identical_lines_collapse_to_one_with_a_count_and_a_range():
    lines = [_raw('02:30:11'), _raw('02:30:41'), _raw('02:34:03')]
    out = logtimes.format_lines(lines)
    assert out['entries'] == ['2026-12-02 02:30:11Z ' + ERR + ' ×3, 02:30:11Z-02:34:03Z']
    assert out['last_line_at'] == '2026-12-02T02:34:03Z'


def test_a_single_line_is_not_marked():
    assert logtimes.format_lines([_raw('02:30:11')])['entries'] == ['2026-12-02 02:30:11Z ' + ERR]


def test_only_consecutive_identical_lines_collapse():
    lines = [_raw('02:30:11'), _raw('02:30:12', 'other'), _raw('02:30:13')]
    assert len(logtimes.format_lines(lines)['entries']) == 3


def test_the_same_message_from_two_services_is_not_one_line():
    lines = [_raw('02:30:11', prefix='tak-portal  | '), _raw('02:30:12', prefix='tak-portal-db  | ')]
    assert len(logtimes.format_lines(lines)['entries']) == 2


def test_blank_lines_never_collapse():
    assert logtimes.format_lines(['', '', '']) ['entries'] == ['', '', '']


def test_lines_without_a_time_collapse_without_a_range():
    out = logtimes.format_lines(['npm ERR! boom', 'npm ERR! boom'])
    assert out['entries'] == ['npm ERR! boom ×2']


def test_a_run_over_midnight_shows_both_dates():
    lines = ['2026-12-01T23:59:58Z x', '2026-12-02T00:00:02Z x']
    assert logtimes.format_lines(lines)['entries'] == [
        '2026-12-01 23:59:58Z x ×2, 2026-12-01 23:59:58Z-2026-12-02 00:00:02Z']


def test_collapse_can_be_turned_off():
    assert len(logtimes.format_lines([_raw('02:30:11'), _raw('02:30:12')], collapse=False)['entries']) == 2


def test_no_windows_means_no_tags_key():
    assert 'tags' not in logtimes.format_lines([_raw('02:30:11')])


# ── 2. restart windows and the gray note ────────────────────────────────────────────────────────

HIST = [
    {'id': 'a', 'started': '2026-12-02 02:30:00 UTC', 'finished': '2026-12-02 02:33:30 UTC', 'result': 'ok'},
    {'id': 'b', 'started': 'garbage', 'finished': '2026-12-01 01:00:00 UTC', 'result': 'ok'},
    {'id': 'c'},
    'not a dict',
]


def _ts(date, t):
    import calendar
    return calendar.timegm(time.strptime(date + ' ' + t, '%Y-%m-%d %H:%M:%S'))


def test_update_history_becomes_windows_and_skips_torn_entries():
    w = logtimes.windows_from_update_history(HIST)
    assert len(w) == 1
    assert w[0]['start'] == _ts('2026-12-02', '02:30:00') and w[0]['end'] == _ts('2026-12-02', '02:33:30')
    assert w[0]['what'] == 'TAK Server update'


def test_a_running_update_ends_now():
    now = _ts('2026-12-02', '03:00:00')
    w = logtimes.windows_from_update_history(
        [{'started': '2026-12-02 02:55:00 UTC', 'finished': '2026-12-02 02:56:00 UTC', 'result': 'running'}], now=now)
    assert w[0]['end'] == now


def test_no_history_is_no_windows():
    assert logtimes.windows_from_update_history([]) == []
    assert logtimes.windows_from_update_history(None) == []


GD = [
    '2026-12-02T10:00:00Z | restart | 8089 unhealthy | no msg process | load=1 | mem_free=2 | msg_pid=na',
    '2026-12-02T10:05:00Z | restart | CloudTAK container not up — restarting',
    '2026-12-02T10:06:00Z | SKIP | 8089 unhealthy but daily restart cap (3) reached',
    'Wed Dec  2 10:07:00 UTC 2026: CoT DB free-space alert sent',
    '', 'junk',
]


def test_guard_dog_restart_of_tak_server_is_a_window_and_nothing_else_is():
    w = logtimes.windows_from_guarddog_log(GD)
    assert len(w) == 1 and w[0]['start'] == _ts('2026-12-02', '10:00:00')
    assert w[0]['what'] == 'Guard Dog restart of TAK Server'
    assert logtimes.windows_from_guarddog_log(None) == []


def test_error_inside_the_update_window_gets_the_note():
    w = logtimes.windows_from_update_history(HIST)
    out = logtimes.format_lines([_raw('02:30:11'), _raw('02:30:12')], windows=w)
    assert out['tags'] == ['During TAK Server update, 02:30-02:33 UTC. Expected.']
    assert out['entries'][0].endswith('×2, 02:30:11Z-02:30:12Z')   # lines are marked, never hidden


def test_note_covers_the_reconnect_time_after_the_update_and_no_longer():
    w = logtimes.windows_from_update_history(HIST)          # ends 02:33:30, plus 180 s
    inside = logtimes.format_lines([_raw('02:36:29', 'connect ECONNREFUSED x')], windows=w)
    outside = logtimes.format_lines([_raw('02:36:31', 'connect ECONNREFUSED x')], windows=w)
    before = logtimes.format_lines([_raw('02:29:59', 'connect ECONNREFUSED x')], windows=w)
    assert inside['tags'][0] and outside['tags'] == [None] and before['tags'] == [None]


def test_the_note_never_goes_on_a_line_that_is_not_an_error():
    w = logtimes.windows_from_update_history(HIST)
    out = logtimes.format_lines([_raw('02:31:00', 'Server started on port 3000')], windows=w)
    assert out['tags'] == [None]


def test_an_error_thirteen_hours_later_has_no_note():
    w = logtimes.windows_from_update_history(HIST)
    out = logtimes.format_lines(['2026-12-02T15:30:11Z ' + ERR], windows=w)
    assert out['tags'] == [None]


def test_tags_line_up_with_entries_after_collapse():
    w = logtimes.windows_from_update_history(HIST)
    lines = [_raw('02:30:11'), _raw('02:30:12'), _raw('09:00:00', 'ok'), _raw('09:00:01', 'fail again')]
    out = logtimes.format_lines(lines, windows=w)
    assert len(out['entries']) == len(out['tags']) == 3
    assert [bool(t) for t in out['tags']] == [True, False, False]


# ── 1. the status rows ──────────────────────────────────────────────────────────────────────────

def _reach(host='takserver.example.com', **ports):
    errs = {p: e for p, e in (ports.pop('errors', {}) or {}).items()}
    return json.dumps({'host': host, 'ports': {str(p): v for p, v in ports.items()}, 'errors': errs})


def test_both_ports_open_is_green():
    r = logstatus.portal_reach_row(_reach(**{'8089': True, '8443': True}))
    assert r['state'] == 'ok'
    assert r['text'] == 'TAK Server reachable from TAK Portal: 8089 ✓  8443 ✓'


def test_a_port_that_fails_now_is_red_and_says_why():
    r = logstatus.portal_reach_row(_reach(**{'8089': False, '8443': True, 'errors': {'8089': 'ECONNREFUSED'}}))
    assert r['state'] == 'fail'
    assert '8089 ✗ (ECONNREFUSED)' in r['text'] and '8443 ✓' in r['text']


def test_a_timeout_is_red():
    r = logstatus.portal_reach_row(_reach(**{'8089': False, '8443': False, 'errors': {'8089': 'timeout', '8443': 'timeout'}}))
    assert r['state'] == 'fail' and r['text'].count('(timeout)') == 2


@pytest.mark.parametrize('out', ['', 'not json', '[]', '"x"', 'null'])
def test_an_answer_we_cannot_read_is_gray_never_red(out):
    assert logstatus.portal_reach_row(out)['state'] == 'unknown'


def test_no_tak_url_in_the_portal_is_gray():
    assert logstatus.portal_reach_row(json.dumps({'host': '', 'ports': {}, 'errors': {}}))['state'] == 'unknown'


def test_a_missing_port_answer_is_gray():
    assert logstatus.portal_reach_row(_reach(**{'8089': True}))['state'] == 'unknown'


def test_error_text_from_the_container_cannot_inject_into_the_row():
    r = logstatus.portal_reach_row(_reach(**{'8089': False, '8443': True, 'errors': {'8089': '<img src=x onerror=1>'}}))
    assert '<' not in r['text']


def test_the_script_may_print_noise_before_its_json():
    r = logstatus.portal_reach_row('warning: something\n' + _reach(**{'8089': True, '8443': True}))
    assert r['state'] == 'ok'


PS = ('cloudtak-api-1|Up 3 hours (healthy)\ncloudtak-tiles-1|Up 3 hours\ncloudtak-events-1|Up 3 hours\n'
      'cloudtak-store-1|Up 3 hours\ncloudtak-media-1|Up 3 hours\nsomething-else|Up 1 hour\n')


def test_cloudtak_all_up_is_green():
    r = logstatus.cloudtak_row(PS)
    assert r['state'] == 'ok' and r['text'] == 'CloudTAK containers: 5 of 5 running'


def test_cloudtak_with_a_stopped_container_is_red_and_names_it():
    r = logstatus.cloudtak_row(PS.replace('cloudtak-media-1|Up 3 hours', 'cloudtak-media-1|Exited (1) 2 minutes ago'))
    assert r['state'] == 'fail' and 'cloudtak-media-1' in r['text'] and '4 of 5' in r['text']


def test_cloudtak_containers_that_do_not_exist_here_are_not_counted():
    r = logstatus.cloudtak_row('cloudtak-api-1|Up 1 hour\ncloudtak-store-1|Up 1 hour\n')
    assert r['state'] == 'ok' and '2 of 2' in r['text']


def test_cloudtak_not_installed_is_gray():
    assert logstatus.cloudtak_row('')['state'] == 'unknown'
    assert logstatus.cloudtak_row('cloudtak-media-1|Up 1 hour')['state'] == 'unknown'


def test_authentik_rows():
    assert logstatus.authentik_row(200)['state'] == 'ok'
    assert logstatus.authentik_row(204)['state'] == 'ok'
    assert logstatus.authentik_row(503)['state'] == 'fail'
    r = logstatus.authentik_row(None, 'URLError')
    assert r['state'] == 'fail' and 'URLError' in r['text']
    assert '<' not in logstatus.authentik_row(None, '<b>')['text']


# ── the node script, run for real against real ports ────────────────────────────────────────────

def _free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _run_script(settings_text, ports, tmp_path):
    f = tmp_path / 'settings.json'
    f.write_text(settings_text)
    r = subprocess.run(['node', '-e', logstatus.PORTAL_REACH_SCRIPT, str(f)] + [str(p) for p in ports],
                       capture_output=True, text=True, timeout=20)
    assert r.returncode == 0, r.stderr
    return r.stdout


@pytest.mark.skipif(not HAS_NODE, reason='node is not installed')
def test_script_sees_an_open_port_and_a_closed_port(tmp_path):
    srv = socket.socket()
    srv.bind(('127.0.0.1', 0))
    srv.listen(5)
    up, down = srv.getsockname()[1], _free_port()
    try:
        out = _run_script(json.dumps({'TAK_URL': 'https://localhost:8443/Marti'}), [up, down], tmp_path)
    finally:
        srv.close()
    d = json.loads(out)
    assert d['host'] == 'localhost'
    assert d['ports'][str(up)] is True and d['ports'][str(down)] is False
    assert d['errors'][str(down)] == 'ECONNREFUSED' and str(up) not in d['errors']


@pytest.mark.skipif(not HAS_NODE, reason='node is not installed')
def test_script_row_goes_green_then_red_when_the_server_stops(tmp_path, monkeypatch):
    monkeypatch.setattr(logstatus, 'TAK_PORTS', (0, 0))      # the row builder reads the two real ports below
    srv1, srv2 = socket.socket(), socket.socket()
    for s in (srv1, srv2):
        s.bind(('127.0.0.1', 0))
        s.listen(5)
    p1, p2 = srv1.getsockname()[1], srv2.getsockname()[1]
    monkeypatch.setattr(logstatus, 'TAK_PORTS', (p1, p2))
    cfg = json.dumps({'TAK_URL': 'https://localhost:8443/Marti'})
    green = logstatus.portal_reach_row(_run_script(cfg, [p1, p2], tmp_path))
    srv2.close()                                              # TAK Server stops
    red = logstatus.portal_reach_row(_run_script(cfg, [p1, p2], tmp_path))
    srv1.close()
    assert green['state'] == 'ok' and red['state'] == 'fail' and 'ECONNREFUSED' in red['text']


@pytest.mark.skipif(not HAS_NODE, reason='node is not installed')
@pytest.mark.parametrize('settings', ['', '{', '[]', '{}', json.dumps({'TAK_URL': 'not a url'}),
                                      json.dumps({'TAK_URL': 'https://your-tak-server:8443/Marti'})])
def test_script_without_a_usable_tak_url_says_so_and_does_not_hang(settings, tmp_path):
    t = time.time()
    out = _run_script(settings, [_free_port()], tmp_path)
    assert json.loads(out)['host'] == '' or settings.count('your-tak-server')
    assert logstatus.portal_reach_row(out)['state'] == 'unknown'
    assert time.time() - t < 10


def test_script_is_fixed_text_with_no_request_data_in_it():
    s = logstatus.PORTAL_REACH_SCRIPT
    assert '%' not in s and '{host}' not in s
    assert 'writeFile' not in s and 'exec' not in s and 'child_process' not in s     # reads one file, opens two sockets


# ── the routes, taken from app.py ───────────────────────────────────────────────────────────────

def _src(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


def _assign(name):
    for n in TREE.body:
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


class Fake:
    def __init__(self, stdout='', returncode=0, exc=None):
        self.stdout, self.returncode, self.exc = stdout, returncode, exc
        self.calls = []

    def run(self, cmd, **kw):
        self.calls.append((cmd, kw))
        if self.exc:
            raise self.exc
        return types.SimpleNamespace(stdout=self.stdout, stderr='', returncode=self.returncode)


def _status_ns(fake, **extra):
    ns = {
        'subprocess': fake, 'os': os, 're': re, 'time': time, 'threading': threading, 'json': json,
        'jsonify': flask.jsonify, 'request': flask.request, 'login_required': lambda f: f,
        '_sudo_wrap': lambda c: list(c), '_logstatus': logstatus, '_logtimes': logtimes,
        'urllib': types.SimpleNamespace(request=None, error=urllib.error),
        'load_settings': lambda: {},
        '_TAKPORTAL_SETTINGS_PATH': '/usr/src/app/data/settings.json',
        '_AK_LOCAL_HEALTH_URL': 'http://127.0.0.1:9090/-/health/live/',
    }
    for n in ('_LOGSTATUS_TTL_S', '_logstatus_locks', '_logstatus_cache'):
        exec(_assign(n), ns)
    exec(_src('_logstatus_once'), ns)
    ns.update(extra)
    return ns


def _client(ns, name, rule):
    app = flask.Flask('ops1679b-' + name)
    exec(compile(_src(name), 'app.py', 'exec'), ns)
    app.add_url_rule(rule, view_func=ns[name], methods=['GET'])
    return app.test_client()


def _portal(fake, running=True):
    return _client(_status_ns(fake, _takportal_web_container=lambda: {'id': 'abc123'} if running else None),
                   'takportal_reach_status', '/api/takportal/reach')


def test_portal_route_runs_the_check_inside_the_portal_container_without_a_shell():
    fake = Fake(_reach(**{'8089': True, '8443': True}))
    body = _portal(fake).get('/api/takportal/reach').get_json()
    assert body['state'] == 'ok' and body['text'].startswith('TAK Server reachable from TAK Portal')
    (cmd, kw), = fake.calls
    assert isinstance(cmd, list) and cmd[:5] == ['docker', 'exec', 'abc123', 'node', '-e']
    assert cmd[5] == logstatus.PORTAL_REACH_SCRIPT
    assert cmd[6:] == ['/usr/src/app/data/settings.json', '8089', '8443']
    assert kw.get('shell') in (None, False) and kw['timeout'] <= 10


def test_portal_route_is_gray_when_the_portal_is_not_running():
    fake = Fake()
    body = _portal(fake, running=False).get('/api/takportal/reach').get_json()
    assert body['state'] == 'unknown' and 'not running' in body['text'] and fake.calls == []


@pytest.mark.parametrize('fake', [
    Fake('', returncode=1),
    Fake('', returncode=127),
    Fake(exc=subprocess.TimeoutExpired('docker', 10)),
    Fake(exc=OSError('docker went away')),
])
def test_a_check_that_fails_to_run_is_gray_and_the_route_still_answers(fake):
    r = _portal(fake).get('/api/takportal/reach')
    assert r.status_code == 200 and r.get_json()['state'] == 'unknown'


def test_portal_route_goes_red_when_tak_server_is_down_now():
    fake = Fake(_reach(**{'8089': False, '8443': False, 'errors': {'8089': 'ECONNREFUSED', '8443': 'ECONNREFUSED'}}))
    body = _portal(fake).get('/api/takportal/reach').get_json()
    assert body['state'] == 'fail' and 'NOT reachable' in body['text']


def test_many_browsers_cost_one_docker_call_in_three_seconds():
    fake = Fake(_reach(**{'8089': True, '8443': True}))
    c = _portal(fake)
    for _ in range(5):
        c.get('/api/takportal/reach')
    assert len(fake.calls) == 1


def test_a_stale_answer_is_not_reused_after_the_cache_time():
    fake = Fake(_reach(**{'8089': True, '8443': True}))
    ns = _status_ns(fake, _takportal_web_container=lambda: {'id': 'abc123'})
    c = _client(ns, 'takportal_reach_status', '/api/takportal/reach')
    c.get('/api/takportal/reach')
    ns['_logstatus_cache']['takportal'] = (time.time() - 10, ns['_logstatus_cache']['takportal'][1])
    c.get('/api/takportal/reach')
    assert len(fake.calls) == 2


def test_cloudtak_route_reads_docker_ps_only():
    fake = Fake(PS)
    ns = _status_ns(fake, _get_cloudtak_deployment_config=lambda s: {'target_mode': 'local'})
    body = _client(ns, 'cloudtak_live_status', '/api/cloudtak/status').get('/api/cloudtak/status').get_json()
    assert body['state'] == 'ok'
    (cmd, _), = fake.calls
    assert cmd[:3] == ['docker', 'ps', '-a'] and 'exec' not in cmd


def test_cloudtak_on_another_host_shows_no_row_and_runs_nothing():
    fake = Fake(PS)
    ns = _status_ns(fake, _get_cloudtak_deployment_config=lambda s: {'target_mode': 'remote', 'remote': {'host': 'h'}})
    body = _client(ns, 'cloudtak_live_status', '/api/cloudtak/status').get('/api/cloudtak/status').get_json()
    assert body['state'] == 'none' and fake.calls == []


def _authentik(opener, mode='local'):
    fake = Fake()
    req = types.SimpleNamespace(urlopen=opener)
    ns = _status_ns(fake, _get_module_deployment_config=lambda s, k: {'target_mode': mode, 'remote': {'host': 'h'}})
    ns['urllib'] = types.SimpleNamespace(request=req, error=urllib.error)
    return _client(ns, 'authentik_live_status', '/api/authentik/status'), fake


class _Resp:
    def __init__(self, status):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_authentik_route_asks_the_ready_check_and_goes_green():
    seen = []
    def opener(url, timeout=None):
        seen.append((url, timeout))
        return _Resp(200)
    c, _ = _authentik(opener)
    assert c.get('/api/authentik/status').get_json()['state'] == 'ok'
    assert seen == [('http://127.0.0.1:9090/-/health/ready/', 4)]


def test_authentik_route_red_on_503_and_on_no_answer():
    def http503(url, timeout=None):
        raise urllib.error.HTTPError(url, 503, 'x', {}, None)
    def refused(url, timeout=None):
        raise urllib.error.URLError('refused')
    assert _authentik(http503)[0].get('/api/authentik/status').get_json()['state'] == 'fail'
    assert _authentik(refused)[0].get('/api/authentik/status').get_json()['state'] == 'fail'


def test_authentik_on_another_host_shows_no_row():
    c, _ = _authentik(lambda url, timeout=None: _Resp(200), mode='remote')
    assert c.get('/api/authentik/status').get_json()['state'] == 'none'


# ── the log routes pass the windows ─────────────────────────────────────────────────────────────

def test_takportal_log_route_collapses_and_labels(tmp_path):
    (tmp_path / 'docker-compose.yml').write_text('services: {}\n')
    raw = '\n'.join(_raw(t, prefix='tak-portal  | ') for t in ('02:30:11', '02:30:41', '02:31:12')) + '\n' + \
          _raw('09:00:00', 'Listening on 3000', prefix='tak-portal  | ') + '\n'
    class F(Fake):
        PIPE = -1
        STDOUT = -2
    fake = F(raw)
    ns = {'subprocess': fake, 'os': os, '_takportal_dir': lambda: str(tmp_path), '_takportal_ref': lambda: 'tak-portal',
          'jsonify': flask.jsonify, 'request': flask.request, 'login_required': lambda f: f, 're': re,
          '_logtimes': logtimes, '_sudo_wrap': lambda c: list(c),
          '_tak_restart_windows': lambda: logtimes.windows_from_update_history(HIST)}
    ns['_takportal_compose'] = lambda args, timeout=120, portal_dir=None, **kw: fake.run(['docker', 'compose'] + list(args), **kw)
    app = flask.Flask('ops1679b-logs')
    exec(compile(_src('takportal_container_logs'), 'app.py', 'exec'), ns)
    app.add_url_rule('/api/takportal/logs', view_func=ns['takportal_container_logs'])
    body = app.test_client().get('/api/takportal/logs?lines=80').get_json()
    assert len(body['entries']) == 2 and '×3' in body['entries'][0]
    assert body['tags'][0] == 'During TAK Server update, 02:30-02:33 UTC. Expected.' and body['tags'][1] is None


def test_the_cloudtak_and_portal_routes_pass_windows_and_authentik_does_not_need_them():
    ct, portal, ak = _src('cloudtak_container_logs'), _src('takportal_container_logs'), _src('authentik_container_logs')
    assert ct.count('windows=_tak_restart_windows()') == 2
    assert 'windows=_tak_restart_windows()' in portal
    assert 'windows=' not in ak          # collapse only: Authentik does not depend on a TAK Server restart


def _windows_ns(history, tail, guarddog=True, read_priv=None):
    ns = {'time': time, 'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: guarddog)),
          '_logtimes': logtimes, '_tak_update_history': history, '_diag_tail': lambda p, n: tail,
          '_read_priv': read_priv or (lambda p: ''), '_GUARDDOG_RESTARTS_LOG': '/var/log/takguard/restarts.log'}
    for n in ('_RESTART_WINDOWS_TTL_S', '_restart_windows_cache'):
        exec(_assign(n), ns)
    exec(_src('_tak_restart_windows'), ns)
    return ns


def test_restart_windows_join_both_sources_and_are_cached():
    calls = []
    def hist():
        calls.append(1)
        return HIST
    ns = _windows_ns(hist, GD)
    w = ns['_tak_restart_windows']()
    assert {x['what'] for x in w} == {'TAK Server update', 'Guard Dog restart of TAK Server'}
    ns['_tak_restart_windows']()
    assert len(calls) == 1


def test_restart_windows_never_raise():
    def boom():
        raise OSError('disk gone')
    ns = _windows_ns(boom, None, read_priv=lambda p: (_ for _ in ()).throw(RuntimeError('broker denied')))
    assert ns['_tak_restart_windows']() == []


def test_a_box_without_guard_dog_does_not_ask_the_broker():
    asked = []
    ns = _windows_ns(lambda: [], None, guarddog=False, read_priv=lambda p: asked.append(p) or '')
    ns['_tak_restart_windows']()
    assert asked == []


# ── the root broker lets the check through ──────────────────────────────────────────────────────

def test_broker_allows_the_portal_check_and_the_cloudtak_ps():
    spec = importlib.util.spec_from_file_location('tb_ops1679b', REPO / 'broker' / 'takwerx_broker.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m._check_docker(['docker', 'exec', 'abc123', 'node', '-e', logstatus.PORTAL_REACH_SCRIPT,
                     '/usr/src/app/data/settings.json', '8089', '8443'], None)
    m._check_docker(['docker', 'ps', '-a', '--filter', 'name=cloudtak-', '--format', '{{.Names}}|{{.Status}}'], None)


# ── the page ────────────────────────────────────────────────────────────────────────────────────

def _tpl(name):
    return (REPO / 'templates' / name).read_text(encoding='utf-8')


def test_pages_have_the_row_and_start_it():
    assert 'id="portal-status-row"' in _tpl('takportal.html')
    assert "watchStatusRow('portal-status-row','/api/takportal/reach')" in _tpl('takportal.html')
    assert 'id="authentik-status-row"' in _tpl('authentik.html')
    assert "watchStatusRow('authentik-status-row','/api/authentik/status')" in _tpl('authentik.html')
    assert 'id="cloudtak-status-row"' in _tpl('cloudtak.html')
    assert 'watchStatusRow("cloudtak-status-row", "/api/cloudtak/status")' in _assign('CLOUDTAK_PAGE_JS')


def test_portal_page_draws_the_gray_note_under_its_line():
    assert 'addLogTag(el,d.tags[i])' in _tpl('takportal.html')
    assert 'd.tags[i]' in _assign('CLOUDTAK_PAGE_JS')


NODE_DOM = r"""
const fs = require('fs');
global.window = global;
global.navigator = {};
global.getComputedStyle = () => ({});
global.Node = { prototype: {} }; global.Element = { prototype: {} };
const kids = (el) => el.children;
function mk(tag) {
  return { tag, style: {}, children: [], textContent: '', appendChild(c) { this.children.push(c); return c; } };
}
const row = mk('div');
global.document = { hidden: false, getElementById: (id) => (id === 'row' ? row : null), createElement: mk,
                    createTextNode: (t) => t };
let answer = {};
global.fetch = () => Promise.resolve({ json: () => Promise.resolve(answer) });
const timers = [];
global.setInterval = (f, ms) => { timers.push(ms); return timers.length; };
eval(fs.readFileSync(process.argv[2], 'utf8'));
const tick = () => new Promise((r) => setImmediate(r));
(async () => {
  const out = {};
  for (const [k, a] of Object.entries({
    ok: { state: 'ok', text: 'TAK Server reachable from TAK Portal: 8089 ✓  8443 ✓' },
    fail: { state: 'fail', text: 'TAK Server NOT reachable from TAK Portal: 8089 ✗' },
    unknown: { state: 'unknown', text: 'Could not check.' },
    none: { state: 'none', text: '' },
  })) {
    answer = a;
    row._watching = false; row.children.length = 0;
    watchStatusRow('row', '/x');
    await tick(); await tick();
    out[k] = { display: row.style.display, border: row.style.borderLeftColor, text: row.children[0].textContent,
               when: row.children[1].textContent };
  }
  out.timers = timers.slice(0, 2);
  const parent = mk('div'); addLogTag(parent, 'During TAK Server update. Expected.');
  out.tag = parent.children[0].textContent; out.tagColor = parent.children[0].style.color;
  console.log(JSON.stringify(out));
})();
"""


@pytest.mark.skipif(not HAS_NODE, reason='node is not installed')
def test_status_row_script_green_red_gray_and_hidden(tmp_path):
    script = tmp_path / 'run.js'
    script.write_text(NODE_DOM)
    r = subprocess.run(['node', str(script), str(REPO / 'static' / 'log-tools.js')],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    o = json.loads(r.stdout)
    assert o['ok']['display'] == 'block' and 'green' in o['ok']['border'] and '8089 ✓' in o['ok']['text']
    assert o['ok']['when'] == '(checked just now)'
    assert o['fail']['display'] == 'block' and 'red' in o['fail']['border'] and 'NOT reachable' in o['fail']['text']
    assert o['unknown']['display'] == 'block' and 'red' not in o['unknown']['border']
    assert o['none']['display'] == 'none'
    assert o['timers'] == [30000, 5000]                  # asks again every 30 s; the label ages every 5 s
    assert o['tag'].endswith('Expected.') and 'text-dim' in o['tagColor']
