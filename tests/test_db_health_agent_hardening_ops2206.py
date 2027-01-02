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
"""ops #2206 — the database server's health agent (port 8080) gets the same limits as the
console's health endpoint (ops #815): a thread per connection, a socket timeout, a deadline
for the whole request, caps on the connections served, a size limit on the request, and a
short-lived cache of the answer. The tests start the real server from the shipped file with
the PostgreSQL commands faked, and talk to it over real sockets."""

import json
import pathlib
import socket
import subprocess
import threading
import time
import types
import urllib.error
import urllib.request

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
AGENT = REPO / 'scripts' / 'guarddog' / 'tak-db-health-agent.py'


@pytest.fixture
def agent(monkeypatch):
    # Compiled here, not imported from its path: an import leaves scripts/guarddog/__pycache__
    # behind, and other tests read every entry of that folder as a script.
    mod = types.ModuleType('tak_db_health_agent_ops2206')
    exec(compile(AGENT.read_text(encoding='utf-8'), str(AGENT), 'exec'), mod.__dict__)
    calls = []
    behaviour = {'hang': False, 'delay': 0, 'cot': True}

    def fake_run(cmd, **kw):
        calls.append(list(cmd))
        if behaviour['delay']:
            time.sleep(behaviour['delay'])
        if behaviour['hang']:
            raise subprocess.TimeoutExpired(cmd, kw.get('timeout', 1))
        if cmd[0] == 'df':
            return types.SimpleNamespace(returncode=0, stdout='Use%\n 12%\n', stderr='')
        out = ' cot | postgres | UTF8\n' if behaviour['cot'] else ' other | postgres | UTF8\n'
        return types.SimpleNamespace(returncode=0, stdout=out, stderr='')

    monkeypatch.setattr(mod.subprocess, 'run', fake_run)
    shipped_timeout = mod.DBHealthHandler.timeout
    monkeypatch.setattr(mod.DBHealthHandler, 'timeout', 1, raising=False)
    server_cls = getattr(mod, 'DBHealthServer', None) or mod.HTTPServer
    server = server_cls(('127.0.0.1', 0), mod.DBHealthHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield types.SimpleNamespace(mod=mod, port=server.server_address[1], calls=calls,
                                behaviour=behaviour, shipped_timeout=shipped_timeout)
    threading.Thread(target=server.shutdown, daemon=True).start()
    server.socket.close()


def _get(port, path='/health', timeout=4, headers=None):
    req = urllib.request.Request('http://127.0.0.1:%d%s' % (port, path), headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b'null')
    except urllib.error.HTTPError as e:
        body = e.read()
        try:
            return e.code, json.loads(body)
        except ValueError:
            return e.code, body


def _closed_by_server(sock, within):
    sock.settimeout(within)
    try:
        return sock.recv(100) == b''
    except ConnectionResetError:
        return True
    except socket.timeout:
        return False


def _raw(port, payload, timeout=4):
    """Send bytes, return everything the server answers until it closes."""
    s = socket.create_connection(('127.0.0.1', port))
    s.settimeout(timeout)
    try:
        s.sendall(payload)
        data = b''
        while True:
            try:
                chunk = s.recv(4096)
            except (ConnectionResetError, socket.timeout):
                break
            if not chunk:
                break
            data += chunk
        return data
    finally:
        s.close()


# ── what the agent still does ───────────────────────────────────────────────

def test_health_answers_healthy_and_the_old_check_entry_point_still_works(agent):
    status, body = _get(agent.port)
    assert status == 200
    assert body['healthy'] is True and body['pg_ready'] is True and body['cot_db'] is True
    assert body['disk_ok'] is True and body['disk_pct'] == 12
    # the entry point the ops #132 test and older tooling call
    assert agent.mod.DBHealthHandler._check(None)['healthy'] is True


def test_health_says_503_when_the_cot_database_is_missing(agent):
    agent.behaviour['cot'] = False
    status, body = _get(agent.port)
    assert status == 503 and body['healthy'] is False and body['cot_db'] is False


def test_other_paths_are_404_and_head_works(agent):
    assert _get(agent.port, '/other')[0] == 404
    req = urllib.request.Request('http://127.0.0.1:%d/health' % agent.port, method='HEAD')
    with urllib.request.urlopen(req, timeout=4) as r:
        assert r.status == 200


def test_health_says_unhealthy_when_a_check_command_hangs(agent):
    agent.behaviour['hang'] = True
    started = time.time()
    status, body = _get(agent.port, timeout=10)
    assert status == 503 and body['healthy'] is False
    assert time.time() - started < 5


# ── the limits (the proof tests: all red on the single-thread, no-timeout agent) ──

def test_health_answers_while_another_caller_holds_a_connection_open(agent):
    idle = [socket.create_connection(('127.0.0.1', agent.port)) for _ in range(3)]
    try:
        idle[0].sendall(b'GET /health HTTP/1.1\r\nHost: x\r\n')        # never finishes
        started = time.time()
        status, _ = _get(agent.port, timeout=3)
        assert status == 200 and time.time() - started < 2
    finally:
        for s in idle:
            s.close()


def test_health_closes_a_connection_that_sends_nothing(agent):
    assert agent.shipped_timeout and 0 < agent.shipped_timeout <= 10, \
        'the shipped handler has no socket timeout'
    s = socket.create_connection(('127.0.0.1', agent.port))
    try:
        assert _closed_by_server(s, 4), 'a silent connection was kept open'
    finally:
        s.close()


def test_health_ends_a_connection_that_sends_a_byte_now_and_then(agent, monkeypatch):
    """The socket timeout is per read; only a deadline for the whole request stops this."""
    monkeypatch.setattr(agent.mod, 'REQUEST_DEADLINE_S', 1, raising=False)
    s = socket.create_connection(('127.0.0.1', agent.port))
    closed, started = False, time.time()
    try:
        while time.time() - started < 4 and not closed:
            try:
                s.sendall(b'G')
            except OSError:
                closed = True
                break
            closed = _closed_by_server(s, 0.3)
    finally:
        s.close()
    assert closed, 'a slow caller held its connection for 4 s'
    assert time.time() - started < 3


def test_health_keeps_its_answer_for_a_few_seconds(agent):
    for _ in range(25):
        assert _get(agent.port)[0] == 200
    assert len(agent.calls) <= 6, 'the checks ran for every request: %d commands' % len(agent.calls)


def test_health_runs_the_checks_again_after_the_cache_time(agent, monkeypatch):
    monkeypatch.setattr(agent.mod, 'CACHE_TTL_S', 0.2, raising=False)
    _get(agent.port)
    first = len(agent.calls)
    time.sleep(0.4)
    _get(agent.port)
    assert len(agent.calls) == 2 * first


def test_health_gives_the_last_answer_while_new_checks_run(agent, monkeypatch):
    monkeypatch.setattr(agent.mod, 'CACHE_TTL_S', 0.2, raising=False)
    assert _get(agent.port)[0] == 200
    time.sleep(0.3)
    agent.behaviour['delay'] = 0.5                 # the next set of checks takes 1.5 s
    slow = threading.Thread(target=_get, args=(agent.port, '/health', 8), daemon=True)
    slow.start()
    time.sleep(0.3)
    started = time.time()
    status, body = _get(agent.port, timeout=3)
    assert status == 200 and body['healthy'] is True
    assert time.time() - started < 0.5, "a caller waited for another caller's checks"
    slow.join(8)


def _wait_slots_empty(mod, seconds=3):
    end = time.time() + seconds
    while time.time() < end:
        if mod._slots == {'total': 0, 'by_address': {}}:
            return True
        time.sleep(0.1)
    return False


def test_health_caps_the_connections_of_one_outside_address(agent, monkeypatch):
    monkeypatch.setattr(agent.mod, '_is_loopback', lambda address: False, raising=False)
    monkeypatch.setattr(agent.mod, 'MAX_PER_ADDRESS', 1, raising=False)
    first = socket.create_connection(('127.0.0.1', agent.port))
    time.sleep(0.2)
    second = socket.create_connection(('127.0.0.1', agent.port))
    try:
        assert _closed_by_server(second, 0.6), 'a second connection from the address was served'
    finally:
        second.close()
        first.close()
    assert _wait_slots_empty(agent.mod)
    # This test makes the agent see an outside address, and an outside caller gets an answer
    # only with the agent's token. The check is still "the address is served again".
    token = 'the-token-of-the-console-' + 'a' * 18
    monkeypatch.setattr(agent.mod, '_CONF', {'token': token, 'bind': []})
    assert _get(agent.port, headers={'X-Guarddog-Token': token})[0] == 200


def test_health_caps_the_connections_it_serves_at_once(agent, monkeypatch):
    monkeypatch.setattr(agent.mod, 'MAX_CONNECTIONS', 2, raising=False)
    idle = [socket.create_connection(('127.0.0.1', agent.port)) for _ in range(2)]
    time.sleep(0.2)
    extra = socket.create_connection(('127.0.0.1', agent.port))
    try:
        assert _closed_by_server(extra, 0.6), 'the connection over the cap was served'
    finally:
        extra.close()
        for s in idle:
            s.close()
    assert _wait_slots_empty(agent.mod)
    assert _get(agent.port)[0] == 200


def test_a_too_long_request_line_is_refused(agent):
    data = _raw(agent.port, b'GET /' + b'a' * 5000 + b' HTTP/1.0\r\n\r\n')
    assert data.startswith(b'HTTP/1.0 414') or data.startswith(b'HTTP/1.1 414'), data[:60]


def test_a_too_large_header_block_is_refused(agent):
    big = b'GET /health HTTP/1.0\r\n' + b'X-A: ' + b'b' * 9000 + b'\r\n\r\n'
    data = _raw(agent.port, big)
    assert b' 431 ' in data.split(b'\r\n', 1)[0], data[:60]
    many = b'GET /health HTTP/1.0\r\n' + b''.join(b'X-%d: 1\r\n' % i for i in range(80)) + b'\r\n'
    assert b' 431 ' in _raw(agent.port, many).split(b'\r\n', 1)[0]


def test_a_normal_request_with_ordinary_headers_is_served(agent):
    req = (b'GET /health HTTP/1.1\r\nHost: db.example.org:8080\r\nUser-Agent: curl/8.5.0\r\n'
           b'Accept: */*\r\nConnection: close\r\n\r\n')
    data = _raw(agent.port, req)
    assert data.startswith(b'HTTP/1.0 200') or data.startswith(b'HTTP/1.1 200'), data[:60]
    assert b'"healthy": true' in data


def test_the_slots_are_all_given_back(agent):
    for _ in range(5):
        _get(agent.port)
    s = socket.create_connection(('127.0.0.1', agent.port))
    s.close()
    assert _wait_slots_empty(agent.mod)


def test_the_agent_listens_on_the_same_address_and_port_as_before():
    """An old console and the firewall rule from the deploy both assume 8080 on every
    interface; this change must not move it.

    The agent can now be told its addresses in its own file (written by a console that has
    the sign-in). With no file, which is what an old console leaves, it is 8080 on every
    interface as before. The port is the same in both cases."""
    src = AGENT.read_text(encoding='utf-8')
    assert 'ThreadingHTTPServer' in src and 'daemon_threads = True' in src
    assert 'serve(make_servers(listen_addresses()))' in src
    ns = {'__name__': 'tak_db_health_agent_listen'}
    exec(compile(src, str(AGENT), 'exec'), ns)
    assert ns['PORT'] == 8080
    assert ns['listen_addresses'](ns['load_conf']('/nonexistent/db-health-agent.conf')) == ['0.0.0.0']
    assert ns['make_servers'].__defaults__ == (8080,)
