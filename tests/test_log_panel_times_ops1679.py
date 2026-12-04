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
"""Module log panels show the time of every line (ops #1679).

Wed Dec 2, 2026: a customer updated TAK Server. For the four minutes TAK Server restarted, TAK
Portal logged `ECONNREFUSED` to it, then reconnected and logged nothing more. Thirteen hours later
the customer opened the TAK Portal page, saw those lines at the bottom of the log pane, and
reported the box as broken. Nothing was wrong. The pane ran `docker compose logs --tail N` with no
`--timestamps`, so a quiet, healthy container kept its last errors at the bottom for ever, and a
Postgres line from a week earlier sat next to them with nothing to tell the two apart.

These tests run the real log routes (taken from app.py) with a fake `subprocess.run` that answers
the way Docker does with `--timestamps`. They check three things for every panel that reads a
container log: the command asks for `--timestamps`, every line comes back with a readable time,
and the response says when the newest line was written.
"""

import ast
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import types

import pytest

flask = pytest.importorskip('flask')

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

_spec = importlib.util.spec_from_file_location('logtimes_ops1679', REPO / 'modules' / 'logtimes.py')
logtimes = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(logtimes)

# what Docker prints with `docker logs --timestamps` (one line) and `docker compose logs --timestamps`
RAW_PLAIN = [
    '2026-12-02T02:30:11.123456789Z [socket] error: connect ECONNREFUSED 172.17.0.1:8089',
    '2026-12-02T02:30:41.5Z [TAK CERT LIST] failed: connect ECONNREFUSED 172.17.0.1:8443',
    '2026-12-02T02:34:50.000000001Z [socket] connected',
]
RAW_COMPOSE = [
    'tak-portal  | ' + RAW_PLAIN[0].split(' ', 1)[0] + ' ' + RAW_PLAIN[0].split(' ', 1)[1],
    'tak-portal-db  | 2026-11-25T08:00:00.000000000Z checkpoint complete',
    'tak-portal  | ' + RAW_PLAIN[2],
]
NEWEST = '2026-12-02T02:34:50Z'


# ── the formatter ───────────────────────────────────────────────────────────────────────────────

def test_plain_docker_line_gets_a_readable_time():
    text, when = logtimes.format_line(RAW_PLAIN[0])
    assert text == '2026-12-02 02:30:11Z [socket] error: connect ECONNREFUSED 172.17.0.1:8089'
    assert when.isoformat() == '2026-12-02T02:30:11+00:00'


def test_compose_prefix_is_kept_and_time_follows_it():
    text, _ = logtimes.format_line(RAW_COMPOSE[1])
    assert text == 'tak-portal-db  | 2026-11-25 08:00:00Z checkpoint complete'


def test_line_without_a_docker_time_is_unchanged():
    for line in ('Error response from daemon: No such container: x', '', '   ', 'npm ERR! boom',
                 'tak-portal  | no time here', '2026-12-02 02:30:11 already formatted'):
        assert logtimes.format_line(line) == (line, None)


def test_a_time_with_nothing_after_it_still_parses():
    text, when = logtimes.format_line('2026-12-02T02:30:11.1Z')
    assert text == '2026-12-02 02:30:11Z' and when is not None


def test_an_impossible_date_is_left_alone():
    line = '2026-13-45T25:61:61Z hello'
    assert logtimes.format_line(line) == (line, None)


def test_last_line_at_is_the_newest_time_not_the_last_line():
    out = logtimes.format_lines([RAW_PLAIN[2], 'no time', RAW_PLAIN[0]])
    assert out['last_line_at'] == NEWEST
    assert out['entries'][1] == 'no time'


def test_an_empty_log_has_no_last_line():
    assert logtimes.format_lines([]) == {'entries': [], 'last_line_at': None}
    assert logtimes.format_text('') == {'entries': [], 'last_line_at': None}
    assert logtimes.format_lines(['Error response from daemon: x'])['last_line_at'] is None


def test_format_text_splits_lines():
    out = logtimes.format_text('\n'.join(RAW_PLAIN) + '\n')
    assert len(out['entries']) == 3 and out['last_line_at'] == NEWEST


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


class FakeDocker:
    """subprocess.run that records every command and answers with canned output."""

    PIPE = -1
    STDOUT = -2

    def __init__(self, stdout):
        self.stdout = stdout
        self.calls = []

    def run(self, cmd, **kw):
        self.calls.append((cmd, kw))
        return types.SimpleNamespace(stdout=self.stdout, stderr='', returncode=0)

    @property
    def commands(self):
        """Every command as one string (a shell string stays as it is)."""
        return [c if isinstance(c, str) else ' '.join(c) for c, _ in self.calls]


def _client(name, ns, rule, view=None):
    app = flask.Flask('ops1679-' + name)
    ns.setdefault('jsonify', flask.jsonify)
    ns.setdefault('request', flask.request)
    ns.setdefault('login_required', lambda f: f)
    ns.setdefault('re', re)
    ns.setdefault('_logtimes', logtimes)
    ns.setdefault('_tak_restart_windows', lambda: [])      # part 2 (test_log_panel_status_ops1679.py) covers the labels
    ns.setdefault('_sudo_wrap', lambda cmd: list(cmd))
    exec(compile(_src(view or name), 'app.py', 'exec'), ns)
    app.add_url_rule(rule, view_func=ns[view or name], methods=['GET'])
    return app.test_client()


def _check(resp, fake, raw_lines):
    """The command asked for times, every line shows one, and the newest is reported."""
    assert resp.status_code == 200
    body = resp.get_json()
    assert any('--timestamps' in c for c in fake.commands), fake.commands
    shown = body.get('entries', body.get('lines'))
    assert shown, body
    for line in shown:
        assert re.search(r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}Z', line), line
        assert 'T02:' not in line and '.123456789Z' not in line, line
    assert body['last_line_at'] == NEWEST
    return body


def _takportal(fake, tmp_path):
    ns = {
        'subprocess': fake, 'os': os,
        '_takportal_dir': lambda: str(tmp_path),
        '_takportal_ref': lambda: 'tak-portal',
    }
    ns['_takportal_compose'] = lambda args, timeout=120, portal_dir=None, **kw: fake.run(
        ['docker', 'compose'] + list(args), cwd=str(tmp_path), timeout=timeout, **kw)
    return ns


def test_takportal_panel_shows_times_and_the_last_line(tmp_path):
    (tmp_path / 'docker-compose.yml').write_text('services: {}\n')
    fake = FakeDocker('\n'.join(RAW_COMPOSE) + '\n')
    ns = _takportal(fake, tmp_path)
    c = _client('takportal_container_logs', ns, '/api/takportal/logs')
    body = _check(c.get('/api/takportal/logs?lines=80'), fake, RAW_COMPOSE)
    assert body['entries'][0].startswith('tak-portal  | 2026-12-02 02:30:11Z ')
    # the Postgres line from a week earlier is told apart from the Portal errors by its date
    assert body['entries'][1].startswith('tak-portal-db  | 2026-11-25 08:00:00Z ')


def test_takportal_compose_command_asks_for_times(tmp_path):
    (tmp_path / 'docker-compose.yml').write_text('services: {}\n')
    fake = FakeDocker('\n'.join(RAW_COMPOSE))
    c = _client('takportal_container_logs', _takportal(fake, tmp_path), '/api/takportal/logs')
    c.get('/api/takportal/logs?lines=80&service=tak-portal')
    cmd = fake.calls[0][0]
    assert cmd[:3] == ['docker', 'compose', 'logs'] and '--timestamps' in cmd and '--no-color' in cmd
    assert cmd[-1] == 'tak-portal'


def test_takportal_fallback_without_compose_asks_for_times_too(tmp_path):
    fake = FakeDocker('\n'.join(RAW_PLAIN))              # no docker-compose.yml in the folder
    c = _client('takportal_container_logs', _takportal(fake, tmp_path), '/api/takportal/logs')
    body = _check(c.get('/api/takportal/logs'), fake, RAW_PLAIN)
    assert fake.calls[0][0][:3] == ['docker', 'logs', '--timestamps']
    assert body['entries'][0].endswith('ECONNREFUSED 172.17.0.1:8089')


def test_takportal_still_hides_npm_noise(tmp_path):
    fake = FakeDocker('\n'.join(RAW_PLAIN + ['2026-12-02T02:35:00Z npm error code ELIFECYCLE']))
    c = _client('takportal_container_logs', _takportal(fake, tmp_path), '/api/takportal/logs')
    body = c.get('/api/takportal/logs').get_json()
    assert not any('npm error' in e for e in body['entries'])
    assert body['last_line_at'] == NEWEST


def test_takportal_quiet_log_has_no_last_line(tmp_path):
    fake = FakeDocker('')
    c = _client('takportal_container_logs', _takportal(fake, tmp_path), '/api/takportal/logs')
    assert c.get('/api/takportal/logs').get_json() == {'entries': [], 'last_line_at': None}


def _cloudtak_ns(fake, settings, tmp_path, ssh=None):
    return {
        'subprocess': fake, 'os': types.SimpleNamespace(path=types.SimpleNamespace(
            expanduser=lambda p: str(tmp_path) if p == '~/CloudTAK' else p, join=os.path.join,
            exists=os.path.exists)),
        'load_settings': lambda: {}, '_get_cloudtak_deployment_config': lambda s: settings,
        '_ssh_probe': ssh or (lambda cfg, cmd, timeout=20: (True, '')),
    }


def test_cloudtak_local_compose_panel(tmp_path):
    (tmp_path / 'docker-compose.yml').write_text('services: {}\n')
    fake = FakeDocker('\n'.join(RAW_COMPOSE))
    c = _client('cloudtak_container_logs', _cloudtak_ns(fake, {'target_mode': 'local'}, tmp_path), '/l')
    _check(c.get('/l?lines=80'), fake, RAW_COMPOSE)
    assert fake.calls[0][0] == ['docker', 'compose', 'logs', '--timestamps', '--tail', '80']


def test_cloudtak_local_single_container_panel(tmp_path):
    fake = FakeDocker('\n'.join(RAW_PLAIN))
    c = _client('cloudtak_container_logs', _cloudtak_ns(fake, {'target_mode': 'local'}, tmp_path), '/l')
    _check(c.get('/l?container=cloudtak-api-1'), fake, RAW_PLAIN)
    assert fake.calls[0][0][:4] == ['docker', 'logs', '--timestamps', 'cloudtak-api-1']


def test_cloudtak_remote_panel_asks_for_times_over_ssh(tmp_path):
    seen = []

    def ssh(cfg, cmd, timeout=20):
        seen.append(cmd)
        return True, '\n'.join(RAW_COMPOSE)
    settings = {'target_mode': 'remote', 'remote': {'host': 'h'}}
    c = _client('cloudtak_container_logs', _cloudtak_ns(FakeDocker(''), settings, tmp_path, ssh), '/l')
    body = c.get('/l').get_json()
    assert 'docker compose logs --timestamps --tail 80' in seen[0]
    assert body['last_line_at'] == NEWEST
    c.get('/l?container=cloudtak-api-1')
    assert seen[1].startswith('docker logs --timestamps cloudtak-api-1 ')


def _authentik_ns(fake, settings, ssh=None, home=None):
    ns = {'subprocess': fake, 'load_settings': lambda: {}, 'os': types.SimpleNamespace(path=types.SimpleNamespace(
              expanduser=lambda p: str(home) if home else p)),
          '_get_module_deployment_config': lambda s, k: settings,
          '_ssh_probe': ssh or (lambda cfg, cmd, timeout=15: (True, ''))}
    exec(compile(_assign('_AK_CONTAINER_RE'), 'app.py', 'exec'), {'re': re}, ns)
    return ns


def test_authentik_local_panels(tmp_path):
    fake = FakeDocker('\n'.join(RAW_COMPOSE))
    c = _client('authentik_container_logs', _authentik_ns(fake, {}, home=tmp_path), '/l')
    _check(c.get('/l?lines=80'), fake, RAW_COMPOSE)
    assert fake.calls[0][0] == ['docker', 'compose', 'logs', '--timestamps', '--tail', '80']
    assert fake.calls[0][1]['cwd'] == str(tmp_path)
    c.get('/l?container=authentik-server-1')
    assert fake.calls[1][0][:3] == ['docker', 'logs', '--timestamps']


def test_authentik_without_its_folder_shows_an_empty_panel(tmp_path):
    class NoFolder(FakeDocker):
        def run(self, cmd, **kw):
            raise FileNotFoundError(kw.get('cwd'))
    c = _client('authentik_container_logs', _authentik_ns(NoFolder(''), {}, home=tmp_path / 'nope'), '/l')
    assert c.get('/l').get_json() == {'entries': [], 'last_line_at': None}


def test_authentik_remote_panel_asks_for_times_over_ssh():
    seen = []

    def ssh(cfg, cmd, timeout=15):
        seen.append(cmd)
        return True, '\n'.join(RAW_PLAIN)
    settings = {'target_mode': 'remote', 'remote': {'host': 'h'}}
    c = _client('authentik_container_logs', _authentik_ns(FakeDocker(''), settings, ssh), '/l')
    assert c.get('/l').get_json()['last_line_at'] == NEWEST
    c.get('/l?container=authentik-server-1')
    assert 'compose logs --timestamps --tail' in seen[0]
    assert seen[1].startswith('docker logs --timestamps authentik-server-1 ')


def test_nodered_panel(tmp_path):
    (tmp_path / 'docker-compose.yml').write_text('services: {}\n')
    fake = FakeDocker('\n'.join(RAW_COMPOSE) + '\n\n')
    ns = {'subprocess': fake, 'os': types.SimpleNamespace(path=types.SimpleNamespace(
        expanduser=lambda p: str(tmp_path), join=os.path.join, exists=os.path.exists))}
    c = _client('nodered_logs', ns, '/l')
    _check(c.get('/l'), fake, RAW_COMPOSE)


def test_netbird_panel(tmp_path):
    (tmp_path / 'docker-compose.yml').write_text('services: {}\n')
    fake = FakeDocker('\n'.join(RAW_COMPOSE))
    ns = {'subprocess': fake, 'os': os, 'NETBIRD_INSTALL_DIR': str(tmp_path)}
    # the route does `import subprocess as _sp` inside; point it at the fake
    import sys
    real = sys.modules['subprocess']
    sys.modules['subprocess'] = fake
    try:
        c = _client('netbird_logs_api', ns, '/l')
        body = c.get('/l').get_json()
    finally:
        sys.modules['subprocess'] = real
    assert any('--timestamps' in cmd for cmd in fake.commands)
    assert all(re.search(r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}Z', l) for l in body['lines'])
    assert body['last_line_at'] == NEWEST


def test_remote_assist_panel(tmp_path):
    fake = FakeDocker('\n'.join(RAW_COMPOSE))
    ns = {'subprocess': fake, 'os': os, 'REMOTE_ASSIST_INSTALL_DIR': str(tmp_path),
          '_remote_assist_compose_files': lambda d: 'compose.yml'}
    exec(compile(_src('_remote_assist_compose_cmd'), 'app.py', 'exec'), ns)
    import sys
    real = sys.modules['subprocess']
    sys.modules['subprocess'] = fake
    try:
        c = _client('remote_assist_logs_api', ns, '/l')
        resp = c.get('/l')
    finally:
        sys.modules['subprocess'] = real
    _check(resp, fake, RAW_COMPOSE)


def test_tvr_panel_asks_for_times():
    """The TAK Video Restreamer module reads its own log; same flag, same formatter."""
    src = (REPO / 'modules' / 'tvr.py').read_text(encoding='utf-8')
    view = src[src.index('def logs_view():'):src.index('def set_password_view')]
    assert "LOG_TIMESTAMPS_FLAG, '--tail', '200'" in view and 'format_lines(' in view
    assert 'LOG_TIMESTAMPS_FLAG' in src.split('def register', 1)[0]            # imported from logtimes


def test_every_module_log_panel_that_reads_docker_asks_for_times():
    """A new panel that reads `docker logs` / `docker compose logs --tail` and forgets the flag
    is the same bug again. Each of these routes is one of the panels this issue fixed."""
    panels = ['takportal_container_logs', 'cloudtak_container_logs', 'authentik_container_logs',
              'nodered_logs', 'netbird_logs_api', 'remote_assist_logs_api']
    for name in panels:
        body = _src(name)
        assert '--tail' in body, name
        assert '_logtimes.LOG_TIMESTAMPS_FLAG' in body, f'{name} does not ask Docker for --timestamps'
        assert '_logtimes.format_' in body, f'{name} does not format the times'


# ── the root broker lets the new flag through ───────────────────────────────────────────────────

def _broker():
    spec = importlib.util.spec_from_file_location('tb_ops1679', REPO / 'broker' / 'takwerx_broker.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.mark.parametrize('argv', [
    ['docker', 'compose', 'logs', '--no-color', '--timestamps', '--tail', '80', 'tak-portal'],
    ['docker', 'compose', 'logs', '--timestamps', '--tail', '80'],
    ['docker', 'compose', '-f', '/home/takwerx/node-red/docker-compose.yml', 'logs', '--timestamps', '--tail=80'],
    ['docker', 'logs', '--timestamps', 'tak-portal', '--tail', '80'],
    ['docker', 'logs', '--timestamps', '--tail', '200', 'tak-video-restreamer'],
])
def test_broker_allows_the_logs_calls_with_timestamps(argv):
    _broker()._check_docker(argv, None)


# ── the page ────────────────────────────────────────────────────────────────────────────────────

TEMPLATES = {name: (REPO / 'templates' / name).read_text(encoding='utf-8')
             for name in ('takportal.html', 'authentik.html', 'cloudtak.html')}


def test_pages_have_a_last_log_line_header_and_fill_it():
    for name, meta in (('takportal.html', 'container-log-meta'), ('authentik.html', 'container-log-meta'),
                       ('cloudtak.html', 'container-logs-meta')):
        html = TEMPLATES[name]
        assert 'id="%s"' % meta in html, name
        assert "showLastLogLine('%s',d.last_line_at)" % meta in html or name == 'cloudtak.html', name
    page_js = _assign('CLOUDTAK_PAGE_JS')
    assert 'showLastLogLine("container-logs-meta", d.last_line_at)' in page_js


@pytest.mark.skipif(not shutil.which('node'), reason='node is not installed')
def test_last_log_line_header_text(tmp_path):
    """Run the real log-tools.js helper: a 13 hour old line reads as old, a missing one clears."""
    script = tmp_path / 'run.js'
    script.write_text(r"""
const fs = require('fs');
const els = {};
global.window = global;
global.document = { getElementById: id => els[id] || null,
                    createElement: () => ({ style: {}, appendChild() {} }),
                    createTextNode: t => t };
global.navigator = {};
els['meta'] = { textContent: 'stale' };
global.getComputedStyle = () => ({});
global.Node = { prototype: {} }; global.Element = { prototype: {} };
eval(fs.readFileSync(process.argv[2], 'utf8'));
const out = {};
const hoursAgo = h => new Date(Date.now() - h * 3600e3).toISOString().replace(/\.\d+Z$/, 'Z');
showLastLogLine('meta', hoursAgo(13)); out.old = els.meta.textContent;
showLastLogLine('meta', hoursAgo(0.01)); out.fresh = els.meta.textContent;
showLastLogLine('meta', null); out.none = els.meta.textContent;
showLastLogLine('missing', hoursAgo(1));
console.log(JSON.stringify(out));
""")
    r = subprocess.run(['node', str(script), str(REPO / 'static' / 'log-tools.js')],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out['old'].startswith('Last log line: ') and '(13 h ago)' in out['old'] and 'UTC' in out['old']
    assert 's ago)' in out['fresh'] or 'min ago)' in out['fresh']
    assert out['none'] == ''
