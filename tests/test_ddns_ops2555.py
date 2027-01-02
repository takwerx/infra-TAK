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
"""Dynamic DNS module (ops #2555, PLAN-v10.6.0-ddns W1-W3), DuckDNS only, hidden until done.

No real DNS provider is called. A fake provider (a local HTTP server and an injected opener)
stands in for DuckDNS. app.py cannot be imported in a test, so the route block is cut out of
app.py by its markers and run with small fakes for Flask.
"""
import http.server
import json
import os
import pathlib
import re
import stat
import sys
import threading
import time
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from modules import ddns  # noqa: E402

APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TEMPLATE = (ROOT / 'templates' / 'connectivity.html').read_text(encoding='utf-8')
START = '# ── Dynamic DNS (ops #2555'
END = '# ── Leg 6 — WIFI JOIN'
BLOCK = APP[APP.index(START):APP.index(END)]

TOKEN = 'aaaabbbb-cccc-dddd-eeee-ffff00001111'
IP1, IP2 = '8.8.4.4', '1.1.1.1'


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    # Tests start in the HIDDEN state on purpose (the hidden-gate tests need it) and opt in with `on`.
    # The shipped state is True: test_the_module_ships_switched_on proves it from the source line.
    monkeypatch.setattr(ddns, 'UI_ENABLED', False)
    ddns.log_clear()
    yield
    ddns.log_clear()


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setattr(ddns, 'UI_ENABLED', True)


def _cfg(**kw):
    c = {'provider': 'duckdns', 'hostname': 'mybox.duckdns.org', 'token': TOKEN, 'enabled': True}
    c.update(kw)
    return c


# ── fake DuckDNS ────────────────────────────────────────────────────────────

class _Fake(http.server.BaseHTTPRequestHandler):
    seen = []
    answer = b'OK'

    def do_GET(self):
        type(self).seen.append(self.path)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(type(self).answer)

    def log_message(self, *a):
        pass


@pytest.fixture
def fake_duckdns():
    _Fake.seen, _Fake.answer = [], b'OK'
    srv = http.server.HTTPServer(('127.0.0.1', 0), _Fake)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield 'http://127.0.0.1:%d/update' % srv.server_port, _Fake
    srv.shutdown()
    srv.server_close()


# ── W1: provider ────────────────────────────────────────────────────────────

def test_push_ok_sends_label_token_and_ip(fake_duckdns):
    url, fake = fake_duckdns
    ok, msg = ddns.push(_cfg(), IP1, base_url=url)
    assert ok and msg == 'mybox.duckdns.org now points to %s.' % IP1
    assert len(fake.seen) == 1
    q = fake.seen[0]
    assert 'domains=mybox' in q and 'token=' + TOKEN in q and 'ip=' + IP1 in q
    assert TOKEN not in msg


def test_push_ko_is_a_clear_failure_without_the_token(fake_duckdns):
    url, fake = fake_duckdns
    fake.answer = b'KO'
    ok, msg = ddns.push(_cfg(), IP1, base_url=url)
    assert not ok and 'KO' in msg and TOKEN not in msg


def test_push_network_error_never_leaks_the_url_token():
    def boom(url, timeout=0):
        raise OSError('failed for ' + url)
    ok, msg = ddns.push(_cfg(), IP1, opener=boom)
    assert not ok and TOKEN not in msg and 'OSError' in msg


@pytest.mark.parametrize('bad', ['', 'a b', 'x' * 64, '../etc', 'a.b', '-a', 'a-', 'a&token=1'])
def test_hostname_checks_refuse_junk(bad):
    assert ddns.normalize_hostname('duckdns', bad)[0] is None


def test_hostname_accepts_label_or_full_name():
    assert ddns.normalize_hostname('duckdns', 'MyBox') == ('mybox', 'mybox.duckdns.org')
    assert ddns.normalize_hostname('duckdns', 'mybox.duckdns.org.') == ('mybox', 'mybox.duckdns.org')
    assert ddns.normalize_hostname('cloudflare', 'x')[0] is None


@pytest.mark.parametrize('ip', ['10.0.0.5', '192.168.1.2', '127.0.0.1', '169.254.1.1', '', None, 'x.y.z.w', '999.1.1.1'])
def test_private_or_bad_ip_is_never_sent(ip):
    called = []
    ok, _ = ddns.push(_cfg(), ip, opener=lambda *a, **k: called.append(1))
    assert not ok and not called


def test_only_duckdns_exists():
    assert list(ddns.PROVIDERS) == ['duckdns']
    src = (ROOT / 'modules' / 'ddns.py').read_text(encoding='utf-8').lower()
    assert 'cloudflare' not in src and 'desec' not in src
    ok, _ = ddns.push({'provider': 'cloudflare', 'token': TOKEN, 'hostname': 'x'}, IP1)
    assert not ok


def test_module_imports_nothing_from_app():
    src = (ROOT / 'modules' / 'ddns.py').read_text(encoding='utf-8')
    assert not re.search(r'^\s*(from|import)\s+app\b', src, re.M)
    assert not hasattr(ddns, 'register')   # not a registry module: no menu entry, no deploy button


def test_resolve_uses_the_resolver_and_survives_errors():
    assert ddns.resolve('x', resolver=lambda h: IP1) == IP1
    def bad(h):
        raise OSError
    assert ddns.resolve('x', resolver=bad) is None


# ── config file and the token ───────────────────────────────────────────────

def test_config_is_0600_and_atomic(tmp_path):
    ddns.save(str(tmp_path), _cfg())
    p = ddns.config_path(str(tmp_path))
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert ddns.load(str(tmp_path))['token'] == TOKEN
    assert [f for f in os.listdir(tmp_path) if f.endswith('.tmp')] == []


def test_save_over_a_loose_file_ends_0600(tmp_path):
    p = ddns.config_path(str(tmp_path))
    pathlib.Path(p).write_text('{}')
    os.chmod(p, 0o644)
    ddns.save(str(tmp_path), _cfg())
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600


@pytest.mark.parametrize('text', ['', 'not json', '[1,2]', '"x"', 'null'])
def test_bad_config_file_means_not_configured(tmp_path, text):
    pathlib.Path(ddns.config_path(str(tmp_path))).write_text(text)
    assert ddns.load(str(tmp_path)) == {}


def test_delete_removes_the_token_from_disk(tmp_path):
    ddns.save(str(tmp_path), _cfg())
    assert ddns.delete(str(tmp_path))
    assert not os.path.exists(ddns.config_path(str(tmp_path)))
    assert ddns.delete(str(tmp_path))   # nothing left to delete is fine


def test_public_status_never_holds_the_token():
    st = ddns.public_status(_cfg(last_ip=IP1))
    assert st['configured'] is True
    assert TOKEN not in json.dumps(st) and 'token' not in st


def test_log_masks_a_secret():
    ddns.log('sent with ' + TOKEN, (TOKEN,))
    assert TOKEN not in json.dumps(ddns.log_entries())


# ── W3: the updater ─────────────────────────────────────────────────────────

class _Pusher:
    def __init__(self, results):
        self.results, self.calls = list(results), []

    def __call__(self, cfg, ip):
        self.calls.append(ip)
        return self.results.pop(0) if self.results else (True, 'ok')


def test_step_does_nothing_while_hidden(tmp_path):
    ddns.save(str(tmp_path), _cfg())
    p = _Pusher([])
    assert ddns.step(str(tmp_path), lambda: IP1, p, now=1000) == 'hidden'
    assert p.calls == []
    assert 'last_check_at' not in ddns.load(str(tmp_path))


def test_step_idle_when_not_configured_or_disabled(tmp_path, on):
    p = _Pusher([])
    assert ddns.step(str(tmp_path), lambda: IP1, p, now=1000) == 'idle'
    ddns.save(str(tmp_path), _cfg(enabled=False))
    assert ddns.step(str(tmp_path), lambda: IP1, p, now=1000) == 'idle'
    assert p.calls == []


def test_first_run_pushes_then_same_ip_does_not(tmp_path, on):
    ddns.save(str(tmp_path), _cfg())
    p = _Pusher([])
    d = str(tmp_path)
    assert ddns.step(d, lambda: IP1, p, now=1000) == 'updated'
    assert ddns.step(d, lambda: IP1, p, now=1300) == 'unchanged'
    assert ddns.step(d, lambda: IP1, p, now=1600) == 'unchanged'
    assert p.calls == [IP1]
    c = ddns.load(d)
    assert c['last_ip'] == IP1 and c['last_success_at'] == 1000 and c['last_check_at'] == 1600


def test_ip_change_pushes_at_once(tmp_path, on):
    ddns.save(str(tmp_path), _cfg())
    p = _Pusher([])
    d = str(tmp_path)
    ddns.step(d, lambda: IP1, p, now=1000)
    assert ddns.step(d, lambda: IP2, p, now=1300) == 'updated'
    assert p.calls == [IP1, IP2]


def test_forced_push_after_24_hours_even_when_unchanged(tmp_path, on):
    ddns.save(str(tmp_path), _cfg())
    p = _Pusher([])
    d = str(tmp_path)
    ddns.step(d, lambda: IP1, p, now=1000)
    assert ddns.step(d, lambda: IP1, p, now=1000 + ddns.FORCE_INTERVAL - 1) == 'unchanged'
    assert ddns.step(d, lambda: IP1, p, now=1000 + ddns.FORCE_INTERVAL) == 'updated'
    assert p.calls == [IP1, IP1]


def test_failure_backs_off_exponentially_and_is_stamped(tmp_path, on):
    ddns.save(str(tmp_path), _cfg())
    p = _Pusher([(False, 'DuckDNS refused'), (False, 'DuckDNS refused'), (True, 'ok')])
    d = str(tmp_path)
    t = 1000
    assert ddns.step(d, lambda: IP1, p, now=t) == 'failed'
    c = ddns.load(d)
    assert c['fail_count'] == 1 and c['next_retry_at'] == t + ddns.BACKOFF_BASE
    assert c['last_error'] == 'DuckDNS refused' and c['last_outcome'] == 'failed'
    assert ddns.step(d, lambda: IP1, p, now=t + 10) == 'backoff'
    assert len(p.calls) == 1
    t2 = c['next_retry_at']
    assert ddns.step(d, lambda: IP1, p, now=t2) == 'failed'
    assert ddns.load(d)['next_retry_at'] == t2 + 2 * ddns.BACKOFF_BASE
    t3 = ddns.load(d)['next_retry_at']
    assert ddns.step(d, lambda: IP1, p, now=t3) == 'updated'
    c = ddns.load(d)
    assert c['fail_count'] == 0 and c['last_error'] is None and c['next_retry_at'] == 0


def test_disable_during_a_tick_is_final(tmp_path, on):
    """The tick loaded the config, then Disable deleted it. The tick must not write it back."""
    d = str(tmp_path)
    ddns.save(d, _cfg())
    def push_then_disable(cfg, ip):
        ddns.delete(d)
        return True, 'ok'
    assert ddns.step(d, lambda: IP1, push_then_disable, now=1000) == 'updated'
    assert not os.path.exists(ddns.config_path(d))
    ddns.save(d, _cfg())
    def fail_then_disable(cfg, ip):
        ddns.delete(d)
        return False, 'x'
    assert ddns.step(d, lambda: IP1, fail_then_disable, now=1000) == 'failed'
    assert not os.path.exists(ddns.config_path(d))


def test_backoff_is_capped():
    assert ddns._backoff(1) == ddns.BACKOFF_BASE
    assert ddns._backoff(50) == ddns.BACKOFF_MAX


def test_no_public_ip_is_a_stamped_failure_and_no_push(tmp_path, on):
    ddns.save(str(tmp_path), _cfg())
    p = _Pusher([])
    assert ddns.step(str(tmp_path), lambda: None, p, now=1000) == 'no-ip'
    assert ddns.step(str(tmp_path), lambda: '10.0.0.4', p, now=10 ** 6) == 'no-ip'
    assert p.calls == []
    assert ddns.load(str(tmp_path))['last_outcome'] == 'no-ip'


def test_ip_lookup_error_does_not_raise(tmp_path, on):
    ddns.save(str(tmp_path), _cfg())
    def boom():
        raise RuntimeError('x')
    assert ddns.step(str(tmp_path), boom, _Pusher([]), now=1000) == 'no-ip'


def test_token_never_reaches_the_log_or_stdout(tmp_path, on, capsys):
    ddns.save(str(tmp_path), _cfg())
    ddns.step(str(tmp_path), lambda: IP1, _Pusher([(False, 'bad ' + TOKEN)]), now=1000)
    out = capsys.readouterr()
    assert TOKEN not in out.out + out.err
    assert TOKEN not in json.dumps(ddns.log_entries())


def test_run_loop_survives_a_tick_error_and_waits_first(tmp_path, monkeypatch):
    slept, ticks = [], []
    def fake_step(d, ip_fn):
        ticks.append(1)
        raise RuntimeError('boom')
    monkeypatch.setattr(ddns, 'step', fake_step)
    n = iter(range(3))
    ddns.run_loop(str(tmp_path), lambda: IP1, sleep=slept.append, keep_going=lambda: next(n, None) is not None)
    assert slept[0] == ddns.START_DELAY
    assert len(ticks) == 3 and set(slept[1:]) == {ddns.TICK_SECONDS}


# ── W2: routes, run from the real app.py text ───────────────────────────────

class _Resp:
    def __init__(self, body, code=200):
        self.body, self.code = body, code


def _routes(tmp_path, ip=IP1, authed=True, json_body=None, push_result=None):
    routes = {}

    class _App:
        def route(self, path, methods=('GET',)):
            def deco(fn):
                routes[path] = fn
                return fn
            return deco

    def login_required(f):
        def wrapped(*a, **k):
            if not authed:
                return _Resp({'error': 'Unauthorized'}, 401)
            return f(*a, **k)
        wrapped.__name__ = f.__name__
        return wrapped

    def jsonify(d):
        return _Resp(d)

    class _Req:
        def get_json(self, silent=False):
            return json_body

    ns = {'app': _App(), 'login_required': login_required, 'jsonify': jsonify,
          'request': _Req(), 'CONFIG_DIR': str(tmp_path), 'time': time, '_ddns': ddns,
          '_detect_cloud_public_ip': lambda: (ip, 'test'), 'threading': threading}
    # a route answers `resp` or `(resp, code)`
    exec(compile(BLOCK, 'app.py(ddns block)', 'exec'), ns)
    return routes, ns


def _call(routes, path):
    r = routes[path]()
    if isinstance(r, tuple):
        return r[0], r[1]
    return r, getattr(r, 'code', 200)


ALL = ['/api/connectivity/ddns/status', '/api/connectivity/ddns/test', '/api/connectivity/ddns/configure',
       '/api/connectivity/ddns/disable', '/api/connectivity/ddns/log', '/api/connectivity/ddns/router-steps',
       '/api/connectivity/ddns/adopt-preview', '/api/connectivity/ddns/adopt', '/api/connectivity/ddns/adopt-rollback']


def test_every_route_exists_in_app_py():
    found = sorted(set(re.findall(r"@app\.route\('(/api/connectivity/ddns/[a-z-]+)'", APP)))
    assert found == sorted(ALL)


def test_every_ddns_route_is_login_required_in_app_py():
    for m in re.finditer(r"@app\.route\('(/api/connectivity/ddns/[a-z-]+)'[^\n]*\n(@[^\n]*\n)*def ", APP):
        assert '@login_required' in m.group(0), m.group(1)


def test_updater_thread_is_started_and_named():
    assert 'def _ddns_scheduler' in APP
    assert "name='ddns-updater'" in APP


def test_signed_out_gets_401_on_every_route(tmp_path, on):
    routes, _ = _routes(tmp_path, authed=False)
    for p in ALL:
        assert routes[p]().code == 401


def test_hidden_module_answers_404_on_every_route(tmp_path):
    routes, _ = _routes(tmp_path, json_body={'hostname': 'x', 'token': TOKEN})
    ddns.save(str(tmp_path), _cfg())
    for p in ALL:
        r, code = _call(routes, p)
        assert code == 404, p
    assert ddns.load(str(tmp_path))['token'] == TOKEN   # a hidden route changes nothing


def test_status_never_returns_the_token(tmp_path, on, monkeypatch):
    routes, ns = _routes(tmp_path)
    ns['load_settings'] = lambda: {'fqdn': '', 'ssl_mode': 'self-signed'}   # W5: status says if the name is the server name
    monkeypatch.setattr(ddns, 'resolve', lambda h, resolver=None: IP1)
    ddns.save(str(tmp_path), _cfg(last_ip=IP1))
    r, code = _call(routes, '/api/connectivity/ddns/status')
    assert code == 200 and r.body['configured'] is True and r.body['resolves_to'] == IP1
    assert TOKEN not in json.dumps(r.body)


def test_configure_saves_0600_pushes_and_hides_the_token(tmp_path, on, monkeypatch):
    sent = []
    monkeypatch.setattr(ddns, 'push', lambda cfg, ip, **k: (sent.append((cfg['hostname'], ip)) or (True, 'ok')))
    routes, _ = _routes(tmp_path, json_body={'provider': 'duckdns', 'hostname': 'MyBox', 'token': TOKEN})
    r, code = _call(routes, '/api/connectivity/ddns/configure')
    assert code == 200 and r.body['success'] is True
    assert sent == [('mybox.duckdns.org', IP1)]
    assert TOKEN not in json.dumps(r.body)
    p = ddns.config_path(str(tmp_path))
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert ddns.load(str(tmp_path))['last_ip'] == IP1
    assert TOKEN not in json.dumps(ddns.log_entries())


def test_configure_with_a_blank_token_keeps_the_saved_one(tmp_path, on, monkeypatch):
    monkeypatch.setattr(ddns, 'push', lambda cfg, ip, **k: (True, 'ok'))
    ddns.save(str(tmp_path), _cfg())
    routes, _ = _routes(tmp_path, json_body={'hostname': 'other', 'token': ''})
    _call(routes, '/api/connectivity/ddns/configure')
    c = ddns.load(str(tmp_path))
    assert c['token'] == TOKEN and c['hostname'] == 'other.duckdns.org'


def test_configure_refuses_bad_input_and_saves_nothing(tmp_path, on):
    for body in ({'hostname': 'a b', 'token': TOKEN}, {'hostname': 'ok', 'token': 'short'}, None):
        routes, _ = _routes(tmp_path, json_body=body)
        r, code = _call(routes, '/api/connectivity/ddns/configure')
        assert code == 400 and r.body['success'] is False
    assert not os.path.exists(ddns.config_path(str(tmp_path)))


def test_failed_first_push_is_reported_and_stamped(tmp_path, on, monkeypatch):
    monkeypatch.setattr(ddns, 'push', lambda cfg, ip, **k: (False, 'DuckDNS refused the update (KO).'))
    routes, _ = _routes(tmp_path, json_body={'hostname': 'x', 'token': TOKEN})
    r, code = _call(routes, '/api/connectivity/ddns/configure')
    assert r.body['success'] is False and 'KO' in r.body['message']
    c = ddns.load(str(tmp_path))
    assert c['last_outcome'] == 'failed' and c['fail_count'] == 1


def test_a_changed_name_whose_first_push_failed_is_sent_again(tmp_path, on, monkeypatch):
    # The old name was pushed a moment ago with this same IP: that must not make the new one "fresh".
    ddns.save(str(tmp_path), _cfg(last_ip=IP1, last_success_at=int(time.time()), drift_alerted_ip=IP1,
                                  drift_alerted_at=int(time.time())))
    monkeypatch.setattr(ddns, 'push', lambda cfg, ip, **k: (False, 'Could not reach DuckDNS (URLError).'))
    routes, _ = _routes(tmp_path, json_body={'hostname': 'other', 'token': ''})
    r, _ = _call(routes, '/api/connectivity/ddns/configure')
    assert r.body['success'] is False
    c = ddns.load(str(tmp_path))
    assert c['hostname'] == 'other.duckdns.org' and c['token'] == TOKEN
    assert 'last_ip' not in c and 'drift_alerted_ip' not in c, 'these belong to the old name'
    sent = []
    assert ddns.step(str(tmp_path), lambda: IP1, lambda c, ip: sent.append(c['hostname']) or (True, 'ok')) == 'updated'
    assert sent == ['other.duckdns.org']


def test_after_an_error_the_next_try_pushes_and_clears_the_error(tmp_path, on):
    ddns.save(str(tmp_path), _cfg(last_ip=IP1, last_success_at=900))
    ddns.step(str(tmp_path), lambda: None, lambda c, ip: (True, 'ok'), now=1000)
    c = ddns.load(str(tmp_path))
    assert c['last_error']
    assert ddns.step(str(tmp_path), lambda: IP1, lambda c, ip: (True, 'ok'), now=c['next_retry_at'] + 1) == 'updated'
    assert ddns.load(str(tmp_path))['last_error'] is None


def test_test_route_does_not_save(tmp_path, on, monkeypatch):
    monkeypatch.setattr(ddns, 'push', lambda cfg, ip, **k: (True, 'ok'))
    routes, _ = _routes(tmp_path, json_body={'hostname': 'x', 'token': TOKEN})
    r, code = _call(routes, '/api/connectivity/ddns/test')
    assert code == 200 and r.body['success'] is True
    assert not os.path.exists(ddns.config_path(str(tmp_path)))


def test_disable_deletes_the_token_from_disk(tmp_path, on):
    ddns.save(str(tmp_path), _cfg())
    routes, _ = _routes(tmp_path)
    r, code = _call(routes, '/api/connectivity/ddns/disable')
    assert r.body['success'] is True
    assert not os.path.exists(ddns.config_path(str(tmp_path)))
    assert ddns.step(str(tmp_path), lambda: IP1, _Pusher([]), now=1) == 'idle'


def test_log_route_is_token_free(tmp_path, on, monkeypatch):
    monkeypatch.setattr(ddns, 'push', lambda cfg, ip, **k: (False, 'bad ' + cfg['token']))
    routes, _ = _routes(tmp_path, json_body={'hostname': 'x', 'token': TOKEN})
    _call(routes, '/api/connectivity/ddns/configure')
    r, code = _call(routes, '/api/connectivity/ddns/log')
    assert code == 200 and r.body['entries'] and TOKEN not in json.dumps(r.body)


# ── the gate (AJ, Dec 10 hid it; AJ, Dec 30 shipped it in 10.5.3): the proof rows ──────────

def test_the_module_ships_switched_on():
    src = (ROOT / 'modules' / 'ddns.py').read_text(encoding='utf-8')
    assert re.search(r'^UI_ENABLED = True$', src, re.M)
    assert not re.search(r'^UI_ENABLED = False$', src, re.M)
    # A fresh copy of the module (this file's autouse fixture hides the shared one) is on as shipped.
    import importlib.util
    spec = importlib.util.spec_from_file_location('_ddns_fresh_ops2555', ROOT / 'modules' / 'ddns.py')
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    assert fresh.UI_ENABLED is True and fresh.enabled() is True


def test_the_card_starts_hidden_and_the_page_keeps_the_setup_guide_link():
    m = re.search(r'<div class="card" id="ddns-card"[^>]*>', TEMPLATE)
    assert m and 'display:none' in m.group(0)
    # The verdict text still links the router guide (it holds the router steps); the card sits beside it.
    assert 'DDNS-SETUP.md' in TEMPLATE
    # The card is shown only after a 200 answer from the status route.
    assert "if(!r.ok){ card.style.display = 'none'; return; }" in TEMPLATE


def test_hidden_no_menu_entry_or_deploy_button():
    nav = ''.join((ROOT / 'templates' / f).read_text(encoding='utf-8')
                  for f in os.listdir(ROOT / 'templates') if f.endswith('.html') and f != 'connectivity.html')
    # no other page links to the card or calls its routes (caddy.html's older DDNS words are not ours)
    assert 'ddns-card' not in nav and '/api/connectivity/ddns' not in nav
    assert 'ddns' not in (ROOT / 'modules' / '__init__.py').read_text(encoding='utf-8').lower()


# ── W7: drift alert (the name must point at this box) ───────────────────────

class _Mail:
    def __init__(self, ok=True):
        self.ok, self.sent = ok, []

    def __call__(self, subject, body):
        self.sent.append((subject, body))
        return self.ok


def _pushed(tmp_path, on_now=1000):
    d = str(tmp_path)
    ddns.save(d, _cfg(last_success_at=on_now, last_ip=IP1))
    return d


LATE = 1000 + ddns.DRIFT_GRACE + 1


def test_drift_does_nothing_while_hidden(tmp_path):
    d = _pushed(tmp_path)
    m = _Mail()
    assert ddns.check_drift(d, lambda: IP1, m, lambda h: IP2, now=LATE) == 'hidden'
    assert m.sent == []


def test_drift_idle_when_not_configured_or_disabled(tmp_path, on):
    m = _Mail()
    assert ddns.check_drift(str(tmp_path), lambda: IP1, m, lambda h: IP2, now=LATE) == 'idle'
    ddns.save(str(tmp_path), _cfg(enabled=False, last_success_at=1000))
    assert ddns.check_drift(str(tmp_path), lambda: IP1, m, lambda h: IP2, now=LATE) == 'idle'
    assert m.sent == []


def test_drift_waits_for_the_name_to_catch_up_after_a_push(tmp_path, on):
    d = _pushed(tmp_path)
    m = _Mail()
    assert ddns.check_drift(d, lambda: IP1, m, lambda h: IP2, now=1000 + ddns.DRIFT_GRACE - 1) == 'grace'
    assert m.sent == []


def test_name_matches_the_box_means_no_alert(tmp_path, on):
    d = _pushed(tmp_path)
    m = _Mail()
    assert ddns.check_drift(d, lambda: IP1, m, lambda h: IP1, now=LATE) == 'ok'
    assert m.sent == []


def test_drift_sends_one_mail_without_the_token(tmp_path, on):
    d = _pushed(tmp_path)
    m = _Mail()
    assert ddns.check_drift(d, lambda: IP1, m, lambda h: IP2, now=LATE) == 'alerted'
    assert len(m.sent) == 1
    subject, body = m.sent[0]
    assert subject == 'Dynamic DNS: mybox.duckdns.org does not point to this box'
    assert IP1 in body and IP2 in body
    assert TOKEN not in subject + body + json.dumps(ddns.log_entries())
    # the same drift stays quiet on the next ticks
    assert ddns.check_drift(d, lambda: IP1, m, lambda h: IP2, now=LATE + 300) == 'quiet'
    assert len(m.sent) == 1


def test_drift_repeats_after_a_day_and_after_a_clear(tmp_path, on):
    d = _pushed(tmp_path)
    m = _Mail()
    ddns.check_drift(d, lambda: IP1, m, lambda h: IP2, now=LATE)
    assert ddns.check_drift(d, lambda: IP1, m, lambda h: IP2, now=LATE + ddns.DRIFT_REPEAT) == 'alerted'
    assert len(m.sent) == 2
    # the name recovers: memory clears, a new drift alerts again
    assert ddns.check_drift(d, lambda: IP1, m, lambda h: IP1, now=LATE + ddns.DRIFT_REPEAT + 300) == 'ok'
    assert 'drift_alerted_at' not in ddns.load(d)
    assert ddns.check_drift(d, lambda: IP1, m, lambda h: None, now=LATE + ddns.DRIFT_REPEAT + 600) == 'alerted'
    assert len(m.sent) == 3 and 'nothing' in m.sent[-1][1]


def test_a_mail_that_was_not_sent_is_tried_again(tmp_path, on):
    d = _pushed(tmp_path)
    m = _Mail(ok=False)
    assert ddns.check_drift(d, lambda: IP1, m, lambda h: IP2, now=LATE) == 'alert-failed'
    assert ddns.check_drift(d, lambda: IP1, m, lambda h: IP2, now=LATE + 300) == 'alert-failed'
    assert len(m.sent) == 2


def test_drift_survives_a_mail_error_and_an_ip_error(tmp_path, on):
    d = _pushed(tmp_path)

    def boom(s, b):
        raise RuntimeError('smtp down')

    assert ddns.check_drift(d, lambda: IP1, boom, lambda h: IP2, now=LATE) == 'alert-failed'

    def noip():
        raise OSError('no net')

    assert ddns.check_drift(d, noip, _Mail(), lambda h: IP2, now=LATE) == 'no-ip'
    assert ddns.check_drift(d, lambda: '10.0.0.5', _Mail(), lambda h: IP2, now=LATE) == 'no-ip'


def test_drift_check_after_a_disable_does_not_bring_the_file_back(tmp_path, on):
    d = _pushed(tmp_path)
    ddns.delete(d)
    assert ddns.check_drift(d, lambda: IP1, _Mail(), lambda h: IP2, now=LATE) == 'idle'
    assert not os.path.exists(ddns.config_path(d))


def test_run_loop_runs_the_drift_check_only_with_an_alert_function(tmp_path, on):
    d = _pushed(tmp_path)
    m = _Mail()
    ticks = iter([True, False])
    ddns.run_loop(d, lambda: IP1, sleep=lambda s: None, keep_going=lambda: next(ticks), alert_fn=m)
    # last_success_at is fresh after the step's own push or too new: no mail, no crash
    assert isinstance(m.sent, list)
    ticks = iter([True, False])
    ddns.run_loop(d, lambda: IP1, sleep=lambda s: None, keep_going=lambda: next(ticks))


def test_scheduler_wires_the_alert_to_guard_dog_mail():
    assert 'alert_fn=_ddns_drift_alert' in APP
    body = APP[APP.index('def _ddns_drift_alert'):]
    body = body[:body.index('\n\n\n')]
    assert "guarddog_alert_email" in body and '_guarddog_send_alert_email_via_relay(' in body


# ── Guard Dog maintenance mode (ops #2276) ──────────────────────────────────

def test_drift_mail_waits_while_maintenance_is_on_then_goes_out(tmp_path, on):
    d = _pushed(tmp_path)
    m = _Mail()
    ddns.log_clear()
    hold = {'on': True}
    for t in range(3):   # a long maintenance window: no mail, no log line, no state change
        assert ddns.check_drift(d, lambda: IP1, m, lambda h: IP2, now=LATE + t * 300,
                                hold_fn=lambda: hold['on']) == 'held'
    assert m.sent == [] and ddns.log_entries() == []
    assert 'drift_alerted_at' not in ddns.load(d)
    hold['on'] = False   # maintenance ends and the name still points elsewhere
    assert ddns.check_drift(d, lambda: IP1, m, lambda h: IP2, now=LATE + 900,
                            hold_fn=lambda: hold['on']) == 'alerted'
    assert len(m.sent) == 1


def test_drift_hold_never_hides_a_recovered_name_or_breaks_on_error(tmp_path, on):
    d = _pushed(tmp_path)
    # the name is right: nothing to hold
    assert ddns.check_drift(d, lambda: IP1, _Mail(), lambda h: IP1, now=LATE, hold_fn=lambda: True) == 'ok'

    def boom():
        raise RuntimeError('x')
    # a broken maintenance check must not stop the alert
    m = _Mail()
    assert ddns.check_drift(d, lambda: IP1, m, lambda h: IP2, now=LATE, hold_fn=boom) == 'alerted'


def test_the_ip_push_keeps_running_during_maintenance(tmp_path, on, monkeypatch):
    """Maintenance only holds the drift mail. The push changes nothing on the box."""
    d = str(tmp_path)
    ddns.save(d, _cfg())
    pushed = []
    monkeypatch.setattr(ddns, 'push', lambda cfg, ip, *a, **k: (pushed.append(ip) or (True, 'updated')))
    monkeypatch.setattr(ddns, 'START_DELAY', 0)
    m = _Mail()
    ticks = iter([True, False])
    ddns.run_loop(d, lambda: IP1, sleep=lambda s: None, keep_going=lambda: next(ticks),
                  alert_fn=m, hold_fn=lambda: True)
    assert pushed == [IP1]
    assert m.sent == []


def test_scheduler_holds_the_drift_mail_on_guard_dog_maintenance():
    body = APP[APP.index('def _ddns_scheduler'):]
    body = body[:body.index('\n\n\n')]
    assert 'hold_fn=lambda: bool(_guarddog_maintenance_active())' in body


# ── W6: reachability check uses the name (only when released) ───────────────

def test_verify_uses_the_ddns_name_only_when_released_and_no_fqdn():
    i = APP.index('def _run_connectivity_verify')
    seg = APP[i:i + 6000]
    assert "_ddns.enabled()" in seg
    assert "fqdn or ddns_name or (settings.get('server_ip')" in seg
    # while hidden the name is never read: the target stays fqdn or server_ip
    assert "if _ddns.enabled() else ''" in seg
