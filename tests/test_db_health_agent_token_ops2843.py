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
"""ops #2843 — the database server's Guard Dog health agent (port 8080) has a sign-in.

A caller from the network must send the console's token; the box itself (127.0.0.1) needs
none. The console makes the token, installs it over SSH on standard input, sends it with
its check, and tells an agent that needs an update from a database that is down.

The agent tests start the real server from the shipped file and talk to it over real
sockets. The console tests run the real functions from app.py, loaded by name
(tests/app_ns.py); "Server One" is either a small fake, or a folder where the real SSH
command text runs in a real shell."""

import hashlib
import http.server
import ipaddress
import json
import os
import pathlib
import re
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import types
import urllib.error
import urllib.request

import pytest

import app_ns

REPO = pathlib.Path(__file__).resolve().parents[1]
AGENT = REPO / 'scripts' / 'guarddog' / 'tak-db-health-agent.py'
APP = (REPO / 'app.py').read_text(encoding='utf-8')
CURRENT = hashlib.sha256(AGENT.read_bytes()).hexdigest()

TOKEN = 'T0ken-of-this-console_' + 'a' * 21          # 43 characters, like token_urlsafe(32)
OTHER = 'T0ken-of-another-box_' + 'b' * 22
HEADER = 'X-Guarddog-Token'


# ─── the agent ───────────────────────────────────────────────────────────────

def _load_agent(name='tak_db_health_agent_ops2843'):
    # Compiled here, not imported from its path: an import leaves scripts/guarddog/__pycache__
    # behind, and other tests read every entry of that folder as a script.
    mod = types.ModuleType(name)
    exec(compile(AGENT.read_text(encoding='utf-8'), str(AGENT), 'exec'), mod.__dict__)
    return mod


def _serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


def _stop(server):
    threading.Thread(target=server.shutdown, daemon=True).start()
    server.socket.close()


@pytest.fixture
def agent(monkeypatch):
    mod = _load_agent()
    state = {'error': None}

    def fake_run(cmd, **kw):
        if cmd[0] == 'df':
            return types.SimpleNamespace(returncode=0, stdout='Use%\n 12%\n', stderr='')
        if state['error'] is not None:
            raise state['error']
        return types.SimpleNamespace(returncode=0, stdout=' cot | postgres | UTF8\n', stderr='')

    # Only the agent's own name `subprocess` is replaced: the shell tests below need the real one.
    monkeypatch.setitem(mod.__dict__, 'subprocess', types.SimpleNamespace(run=fake_run))
    if hasattr(mod, '_CONF'):
        monkeypatch.setattr(mod, '_CONF', {'token': TOKEN, 'bind': []})
    server = mod.DBHealthServer(('127.0.0.1', 0), mod.DBHealthHandler)
    port = _serve(server)

    def from_network():
        """The test can only connect from 127.0.0.1; make the agent see an outside address."""
        monkeypatch.setattr(mod, '_is_loopback', lambda address: False)

    yield types.SimpleNamespace(mod=mod, port=port, state=state, from_network=from_network,
                                monkeypatch=monkeypatch)
    _stop(server)


def _ask_all(port, token=None, path='/health', method='GET'):
    """(status, body, headers) of one request."""
    req = urllib.request.Request('http://127.0.0.1:%d%s' % (port, path), method=method,
                                 headers={} if token is None else {HEADER: token})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers


def _ask(port, token=None, path='/health', method='GET'):
    return _ask_all(port, token, path, method)[:2]


def test_a_network_caller_without_the_token_gets_no_health_data(agent):
    """The proof test: this request got the full answer before the change."""
    agent.from_network()
    status, body = _ask(agent.port)
    assert status == 401, 'a caller with no token was answered: %s %r' % (status, body[:80])
    assert b'pg_ready' not in body and b'disk' not in body and b'healthy' not in body


@pytest.mark.parametrize('sent', ['', ' ', 'wrong' * 8, TOKEN[:-1], TOKEN + 'x', TOKEN.lower(), OTHER])
def test_a_network_caller_with_a_wrong_token_is_refused(agent, sent):
    agent.from_network()
    status, body = _ask(agent.port, token=sent)
    assert status == 401 and b'pg_ready' not in body


def test_a_network_caller_with_the_token_gets_the_answer(agent):
    agent.from_network()
    status, body = _ask(agent.port, token=TOKEN)
    answer = json.loads(body)
    assert status == 200 and answer['healthy'] is True and answer['pg_ready'] is True
    assert answer['disk_pct'] == 12
    assert answer['agent_auth'] == 'token'          # how the console knows this agent has a sign-in
    assert TOKEN.encode() not in body


def test_the_box_itself_needs_no_token(agent):
    # The console's check over SSH and the database-server update check ask from 127.0.0.1.
    status, body = _ask(agent.port)
    assert status == 200 and json.loads(body)['healthy'] is True
    req = urllib.request.Request('http://127.0.0.1:%d/health' % agent.port, method='HEAD')
    with urllib.request.urlopen(req, timeout=5) as r:
        assert r.status == 200


def test_a_refused_caller_learns_nothing_from_the_path_or_the_method(agent):
    agent.from_network()
    assert _ask(agent.port, path='/other')[0] == 401
    assert _ask(agent.port, method='HEAD')[0] == 401
    assert _ask(agent.port, token='x' * 40, path='/other')[0] == 401
    # with the token everything is as before
    assert _ask(agent.port, token=TOKEN, path='/other')[0] == 404
    assert _ask(agent.port, token=TOKEN, method='HEAD')[0] == 200


@pytest.mark.parametrize('method', ['POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH'])
def test_a_method_the_agent_does_not_serve_gets_the_same_refusal(agent, method):
    agent.from_network()
    assert _ask(agent.port, method=method) == _ask(agent.port)
    assert _ask(agent.port, method=method)[0] == 401
    assert _ask(agent.port, token=OTHER, method=method)[0] == 401
    assert _ask(agent.port, token=TOKEN, method=method)[0] == 501      # with the token: as before


def test_no_answer_names_the_python_version(agent):
    agent.from_network()
    for token, method, want in ((TOKEN, 'GET', 200), (None, 'GET', 401), (None, 'POST', 401), (TOKEN, 'POST', 501)):
        status, _body, headers = _ask_all(agent.port, token=token, method=method)
        assert status == want
        server = headers.get('Server', '')
        assert server == 'tak-db-health', server
        assert 'Python' not in server and 'BaseHTTP' not in server


def test_a_start_does_not_look_up_a_name_for_the_address(monkeypatch):
    mod = _load_agent('tak_db_health_agent_ops2843_fqdn')

    def no_lookup(*a, **kw):
        raise AssertionError('the agent asked DNS for a name at its start')
    monkeypatch.setattr(mod.socket, 'getfqdn', no_lookup)
    monkeypatch.setattr(mod.socket, 'gethostbyaddr', no_lookup)
    try:
        servers = mod.make_servers(['127.0.0.1'], port=0)
    finally:
        monkeypatch.undo()
    try:
        assert [s.server_address[0] for s in servers] == ['127.0.0.1']
        assert servers[0].server_port == servers[0].server_address[1]
    finally:
        for s in servers:
            s.server_close()


FILES_WITH_NO_TOKEN = {
    'missing': None,
    'empty': '',
    'not json': 'token=' + TOKEN,
    'a list': '["%s"]' % TOKEN,
    'no token key': '{"bind": ["10.0.0.5"]}',
    'empty token': '{"token": ""}',
    'blank token': '{"token": "%s"}' % (' ' * 40),
    'short token': '{"token": "short"}',
    'token is a number': '{"token": 1234567890123456789012345678901234567890}',
    'token is null': '{"token": null}',
}


@pytest.mark.parametrize('case', sorted(FILES_WITH_NO_TOKEN))
def test_with_no_token_installed_no_network_caller_is_answered(agent, tmp_path, case):
    path = tmp_path / 'db-health-agent.conf'
    if FILES_WITH_NO_TOKEN[case] is not None:
        path.write_text(FILES_WITH_NO_TOKEN[case])
    conf = agent.mod.load_conf(str(path))
    assert conf['token'] == ''
    agent.monkeypatch.setattr(agent.mod, '_CONF', conf)
    # the box itself is still answered, and the answer says the agent has no token
    status, body = _ask(agent.port)
    assert status == 200 and json.loads(body)['agent_auth'] == 'unset'
    agent.from_network()
    for sent in (None, '', ' ' * 40, 'short', 'None', 'null', TOKEN):
        assert _ask(agent.port, token=sent)[0] == 401, 'answered with %r' % (sent,)


def test_a_token_in_the_file_is_the_one_that_works(agent, tmp_path):
    path = tmp_path / 'db-health-agent.conf'
    path.write_text(json.dumps({'token': OTHER, 'bind': []}) + '\n')
    agent.monkeypatch.setattr(agent.mod, '_CONF', agent.mod.load_conf(str(path)))
    agent.from_network()
    assert _ask(agent.port, token=OTHER)[0] == 200
    assert _ask(agent.port, token=TOKEN)[0] == 401


def test_an_error_answer_shows_no_program_path_and_no_account_name(agent):
    cmd = ['sudo', '-u', 'postgres', '/usr/lib/postgresql/15/bin/pg_isready', '-q']
    agent.state['error'] = subprocess.TimeoutExpired(cmd, 5)
    status, body = _ask(agent.port)
    answer = json.loads(body)
    assert status == 503 and answer['healthy'] is False
    assert answer['pg_ready_err'] == 'TimeoutExpired' and answer['cot_db_err'] == 'TimeoutExpired'
    assert b'/usr/lib' not in body and b'postgres' not in body and b'sudo' not in body


def test_the_listen_addresses_come_from_the_file(tmp_path):
    mod = _load_agent('tak_db_health_agent_ops2843_listen')
    path = tmp_path / 'db-health-agent.conf'
    path.write_text(json.dumps({'token': TOKEN, 'bind': [
        '10.0.0.5', '10.0.0.5', ' 192.168.7.9 ', '127.0.0.1', '0.0.0.0', '224.0.0.1',
        'db.example.org', '::1', '10.0.0.5; reboot', 7, None]}))
    conf = mod.load_conf(str(path))
    assert conf['bind'] == ['10.0.0.5', '192.168.7.9']
    assert mod.listen_addresses(conf) == ['127.0.0.1', '10.0.0.5', '192.168.7.9']
    # no address named: every address, as before
    assert mod.listen_addresses({'token': TOKEN, 'bind': []}) == ['0.0.0.0']
    assert mod.listen_addresses(mod.load_conf(str(tmp_path / 'missing'))) == ['0.0.0.0']
    for bad in ('{"bind": "10.0.0.5"}', '{"bind": {"a": 1}}', '{"bind": null}'):
        path.write_text(bad)
        assert mod.load_conf(str(path))['bind'] == []


def test_an_address_that_cannot_be_bound_does_not_stop_the_agent(monkeypatch, capsys):
    mod = _load_agent('tak_db_health_agent_ops2843_bind')
    real = mod.DBHealthServer

    class Picky(real):
        def __init__(self, address, handler):
            if address[0] == '203.0.113.9':
                raise OSError(99, 'Cannot assign requested address')
            super().__init__(address, handler)

    monkeypatch.setattr(mod, 'DBHealthServer', Picky)
    servers = mod.make_servers(['127.0.0.1', '203.0.113.9'], port=0)
    try:
        assert [s.server_address[0] for s in servers] == ['0.0.0.0']
        assert 'listening on every address' in capsys.readouterr().err
    finally:
        for s in servers:
            s.server_close()
    servers = mod.make_servers(['127.0.0.1'], port=0)
    try:
        assert [s.server_address[0] for s in servers] == ['127.0.0.1']
    finally:
        for s in servers:
            s.server_close()


def test_the_agent_starts_on_the_addresses_of_its_file():
    src = AGENT.read_text(encoding='utf-8')
    assert 'serve(make_servers(listen_addresses()))' in src
    assert 'hmac.compare_digest' in src


# ─── the console (real functions from app.py) ────────────────────────────────

CONSOLE_NAMES = frozenset({
    '_GD_AGENT_TOKEN_RE', '_gd_agent_token_lock', '_gd_agent_install_lock', '_gd_agent_note',
    '_gd_agent_token', '_gd_agent_conf_text', '_gd_agent_conf_install_sh', '_s1_health_agent_state',
    '_gd_agent_conf_for', '_s1_stage_health_agent', '_deploy_health_agent_to_server_one',
    '_refresh_health_agent_on_server_one', '_gd_agent_direct_probe', '_gd_agent_local_probe',
    '_gd_agent_check', '_gd_agent_monitor_check', '_gd_monitor_health_notes',
})


class Console:
    """The console side, with its .config in a temp folder and `probe` as its SSH."""

    def __init__(self, tmp_path, probe, config='.config', stage='/tmp/infratak-stg.AbCd1234', scp=None,
                 settings_host='10.0.0.5', agent_port=None):
        self.config_dir = tmp_path / config
        self.scps, self.released = [], []

        def scp_to_host(cfg, local, remote, timeout=120):
            self.scps.append((local, remote))
            return scp(local, remote) if scp else (True, '')

        def release(cfg):
            self.released.append(cfg)

        s1 = {'host': settings_host, 'ssh_key_path': '/root/.ssh/key'}
        self.ns = {
            'os': os, 're': re, 'json': json, 'hashlib': hashlib, 'secrets': secrets,
            'threading': threading, 'ipaddress': ipaddress, 'urllib': urllib,
            'BASE_DIR': str(REPO), 'CONFIG_DIR': str(self.config_dir),
            '_ssh_probe': probe, '_scp_to_host': scp_to_host,
            '_module_stage_dir': lambda cfg, log=None: stage, '_module_stage_release': release,
            'load_settings': lambda: {}, '_fedhub_caddy_source_ip': lambda settings: '10.0.0.2',
            '_remotedb_host_port_from_tak_settings': lambda: (settings_host, 5432),
            # The shape of the real step: an `if` that ends with `fi; `, not a link of a && chain.
            '_remote_healthagent_fw_step': lambda db_port, extra_src_ip='': 'if false; then :; fi; ',
            '_fw_warn_text': lambda out: '',
            '_get_tak_deployment_config': lambda settings: {'mode': 'two_server', 'server_one': s1},
        }
        if agent_port:
            # The console always asks port 8080; send it to the test's agent instead.
            def request(url, **kw):
                return urllib.request.Request(url.replace(':8080/', ':%d/' % agent_port), **kw)
            self.ns['urllib'] = types.SimpleNamespace(
                request=types.SimpleNamespace(Request=request, urlopen=urllib.request.urlopen),
                error=urllib.error)
        # The real functions, by name (tests/app_ns.py). The names set above stay as they are.
        app_ns.load(*sorted(CONSOLE_NAMES), ns=self.ns)
        self.token = self.ns['_gd_agent_token']
        self.deploy = self.ns['_deploy_health_agent_to_server_one']
        self.refresh = self.ns['_refresh_health_agent_on_server_one']
        self.check = self.ns['_gd_agent_check']

    @property
    def token_file(self):
        return self.config_dir / 'guarddog-agent-token'


class FakeServerOne:
    """Answers the console's SSH commands from memory."""

    def __init__(self, agent_sha=CURRENT, conf=None, address='10.0.0.5', reachable=True):
        self.agent_sha, self.conf, self.address, self.reachable = agent_sha, conf, address, reachable
        self.calls = []

    def probe(self, cfg, cmd='echo ok', timeout=15, stdin_data=None):
        self.calls.append((cmd, stdin_data))
        if not self.reachable:
            return False, 'Permission denied (publickey).'
        if cmd.startswith('sha256sum'):
            first = ('%s  /opt/tak-guarddog/tak-db-health-agent.py' % self.agent_sha) if self.agent_sha else 'NOT_INSTALLED'
            conf_sha = hashlib.sha256(self.conf.encode()).hexdigest() if self.conf is not None else ''
            return True, '%s\nCONF_SHA=%s\nS1_ADDR=%s' % (first, conf_sha, self.address)
        if 'IFS= read -r GDCONF' in cmd:
            self.conf = stdin_data
        if '/tak-db-health-agent.py /opt/tak-guarddog/tak-db-health-agent.py' in cmd:
            self.agent_sha = CURRENT
        return True, 'AGENT_OK'

    @property
    def cmds(self):
        return [cmd for cmd, _ in self.calls]


# the console's token: missing, empty, not a token, set

def test_the_console_makes_one_token_and_keeps_it_private(tmp_path):
    c = Console(tmp_path, probe=None)
    assert c.token() == ''                               # missing, and not asked to make one
    assert not c.token_file.exists()
    made = c.token(create=True)
    assert re.fullmatch(r'[A-Za-z0-9_-]{43}', made)
    assert stat.S_IMODE(c.token_file.stat().st_mode) == 0o600
    assert c.token() == made and c.token(create=True) == made
    assert os.listdir(c.config_dir) == ['guarddog-agent-token']      # no .new file left
    assert Console(tmp_path, probe=None, config='.config-of-another-box').token(create=True) != made


@pytest.mark.parametrize('saved', ['', '\n', 'short', 'x' * 200, 'two words ' * 5,
                                   '$(reboot)' + 'a' * 40, '"' + 'a' * 40 + '"'])
def test_a_saved_value_that_is_not_a_token_counts_as_none(tmp_path, saved):
    c = Console(tmp_path, probe=None)
    c.config_dir.mkdir()
    c.token_file.write_text(saved)
    c.token_file.chmod(0o644)
    assert c.token() == ''
    made = c.token(create=True)
    assert re.fullmatch(r'[A-Za-z0-9_-]{43}', made) and made != saved.strip()
    assert stat.S_IMODE(c.token_file.stat().st_mode) == 0o600


def test_a_saved_token_is_used_as_it_is(tmp_path):
    c = Console(tmp_path, probe=None)
    c.config_dir.mkdir()
    c.token_file.write_text(TOKEN + '\n')
    assert c.token() == TOKEN and c.token(create=True) == TOKEN


def test_the_file_for_the_agent_holds_the_token_and_plain_addresses_only(tmp_path):
    c = Console(tmp_path, probe=None)
    text = c.ns['_gd_agent_conf_text'](TOKEN, ['10.0.0.5', 'db.example.org', '', None, '10.0.0.5',
                                               '127.0.0.1', '0.0.0.0', '203.0.113.7', '10.0.0.5; reboot'])
    assert '\n' not in text and "'" not in text
    assert json.loads(text) == {'token': TOKEN, 'bind': ['10.0.0.5', '203.0.113.7']}
    assert json.loads(c.ns['_gd_agent_conf_text'](TOKEN)) == {'token': TOKEN, 'bind': []}
    # the agent reads what the console writes
    path = tmp_path / 'db-health-agent.conf'
    path.write_text(text + '\n')
    assert _load_agent('tak_db_health_agent_ops2843_conf').load_conf(str(path)) == \
        {'token': TOKEN, 'bind': ['10.0.0.5', '203.0.113.7']}


# deploy

def test_deploy_installs_the_token_and_never_puts_it_in_a_command(tmp_path):
    s1 = FakeServerOne(agent_sha='')
    c = Console(tmp_path, s1.probe)
    ok, msg = c.deploy({'host': '10.0.0.5'})
    assert ok and msg == 'Health agent deployed (port 8080/health for Guard Dog).'
    token = c.token()
    assert token and token not in msg
    assert all(token not in cmd for cmd in s1.cmds)
    cmd, sent = s1.calls[-1]
    assert sent == json.dumps({'bind': ['10.0.0.5'], 'token': token}, sort_keys=True,
                              separators=(',', ':')) + '\n'
    assert cmd.startswith('IFS= read -r GDCONF; ')
    # the token file is in place before the agent starts, and before the folder is relabelled
    assert cmd.index('db-health-agent.conf') < cmd.index('restorecon -RF /opt/tak-guarddog') \
        < cmd.index('systemctl restart tak-db-health.service')
    assert 'umask 077' in cmd and 'AGENT_OK' in cmd
    assert len(c.scps) == 1 and len(c.released) == 1


@pytest.mark.parametrize('host,seen,bind', [
    ('10.0.0.5', '10.0.0.5', ['10.0.0.5']),
    ('db.example.org', '10.0.0.5', ['10.0.0.5']),                  # a name is not an address
    ('203.0.113.7', '10.0.0.5', ['10.0.0.5', '203.0.113.7']),      # behind NAT: both
    ('db.example.org', '', []),                                    # nothing known: every address
    ('127.0.0.1', '127.0.0.1', []),
])
def test_the_agent_listens_where_the_console_reaches_it(tmp_path, host, seen, bind):
    s1 = FakeServerOne(agent_sha='', address=seen)
    c = Console(tmp_path, s1.probe, settings_host=host)
    assert c.deploy({'host': host})[0]
    assert json.loads(s1.conf)['bind'] == bind


def test_deploy_stops_when_server_one_does_not_answer(tmp_path):
    s1 = FakeServerOne(reachable=False)
    c = Console(tmp_path, s1.probe)
    ok, msg = c.deploy({'host': '10.0.0.5'})
    assert not ok and msg.startswith('Setup failed')
    assert len(s1.calls) == 1 and s1.calls[0][1] is None          # the token was not sent
    assert len(c.released) == 1                                   # the staging folder is removed


def test_deploy_stops_when_the_console_cannot_save_the_token(tmp_path):
    s1 = FakeServerOne(agent_sha='')
    c = Console(tmp_path, s1.probe)
    c.config_dir.write_text('a file where the folder should be')
    ok, msg = c.deploy({'host': '10.0.0.5'})
    assert not ok and 'could not save the health agent token' in msg
    assert s1.calls == [] and c.scps == []


def test_every_deploy_path_uses_the_one_deploy_function():
    assert APP.count('ExecStart=/usr/bin/python3 /opt/tak-guarddog/tak-db-health-agent.py') == 1
    body = re.search(r'^def run_guarddog_deploy\(.*?(?=^def |^@app\.route)', APP, re.S | re.M).group(0)
    assert '_deploy_health_agent_to_server_one(' in body


# update of an installed agent

def test_update_gives_a_current_agent_its_token_without_a_new_copy(tmp_path):
    s1 = FakeServerOne(agent_sha=CURRENT, conf=None)
    c = Console(tmp_path, s1.probe)
    changed, msg = c.refresh({'host': '10.0.0.5'})
    assert changed and msg == 'health agent sign-in updated on Server One'
    assert c.scps == [] and c.released == []
    assert json.loads(s1.conf)['token'] == c.token()
    cmd, sent = s1.calls[-1]
    assert c.token() not in cmd and c.token() in sent
    assert 'systemctl restart tak-db-health.service' in cmd and 'tak-db-health-agent.py' not in cmd
    # and then there is nothing more to do
    before = len(s1.calls)
    assert c.refresh({'host': '10.0.0.5'}) == (False, 'already current')
    assert len(s1.calls) == before + 1 and c.scps == []


def test_update_replaces_an_old_agent_and_installs_the_token(tmp_path):
    s1 = FakeServerOne(agent_sha='0' * 64, conf=None)
    c = Console(tmp_path, s1.probe)
    changed, msg = c.refresh({'host': '10.0.0.5'})
    assert changed and msg == 'health agent updated on Server One'
    assert len(c.scps) == 1 and len(c.released) == 1
    assert json.loads(s1.conf) == {'token': c.token(), 'bind': ['10.0.0.5']}
    assert not any(('ufw' in cmd or 'firewall-cmd' in cmd) for cmd in s1.cmds)
    assert all(c.token() not in cmd for cmd in s1.cmds)


@pytest.mark.parametrize('held', [
    json.dumps({'bind': ['10.0.0.5'], 'token': OTHER}, sort_keys=True, separators=(',', ':')) + '\n',
    json.dumps({'bind': ['10.9.9.9'], 'token': TOKEN}, sort_keys=True, separators=(',', ':')) + '\n',
    '', '{}\n',
])
def test_update_replaces_a_file_with_another_token_or_address(tmp_path, held):
    # a console that was restored or installed again, or a database server that moved
    s1 = FakeServerOne(agent_sha=CURRENT, conf=held)
    c = Console(tmp_path, s1.probe)
    c.config_dir.mkdir()
    c.token_file.write_text(TOKEN + '\n')
    assert c.refresh({'host': '10.0.0.5'})[0]
    assert json.loads(s1.conf) == {'token': TOKEN, 'bind': ['10.0.0.5']}


def test_update_does_not_install_an_agent_that_was_never_deployed(tmp_path):
    s1 = FakeServerOne(agent_sha='')
    c = Console(tmp_path, s1.probe)
    assert c.refresh({'host': '10.0.0.5'}) == (False, 'not installed on Server One')
    assert len(s1.calls) == 1 and c.scps == [] and not c.token_file.exists()


def test_update_says_so_when_server_one_does_not_answer(tmp_path):
    s1 = FakeServerOne(reachable=False)
    c = Console(tmp_path, s1.probe)
    changed, msg = c.refresh({'host': '10.0.0.5'})
    assert not changed and msg.startswith('could not check the agent on Server One')


# the same commands in a real shell

# chown, install and stat for a test that does not run as root. The owner has to follow the file
# through a real `mv`, so a file that root owns carries the time stamp ROOT_TIME; every other file
# belongs to account 1000. A folder is root's unless its path is in the list `folders-of-1000`.
ROOT_TIME = 946684800
_OWNER_TOOL = r'''#!%(python)s
import os, shutil, sys
LOG, FOLDERS, ROOT_TIME = %(log)r, %(folders)r, %(root_time)d
tool, args = os.path.basename(sys.argv[0]), sys.argv[1:]
held = open(FOLDERS).read().split() if os.path.exists(FOLDERS) else []
if tool != 'stat':
    with open(LOG, 'a') as f:
        f.write(' '.join([tool] + args) + '\n')

def give_to_root(path):
    if os.path.isdir(path):
        with open(FOLDERS, 'w') as f:
            f.write('\n'.join(h for h in held if h != path))
    else:
        os.utime(path, (ROOT_TIME, ROOT_TIME))

if tool == 'chown':
    assert args[0] in ('0:0', 'root:root') and len(args) == 2, args
    give_to_root(args[1])
elif tool == 'install':
    assert args[:6] == ['-o', 'root', '-g', 'root', '-m', '644'] and len(args) == 8, args
    src, dest = args[6:]
    if os.path.lexists(dest):
        os.unlink(dest)
    shutil.copyfile(src, dest)
    os.chmod(dest, 0o644)
    give_to_root(dest)
else:
    assert args[0] == '-c', args
    rc = 0
    for path in args[2:]:
        try:
            st = os.lstat(path)
        except OSError:
            rc = 1
            continue
        root = path not in held if os.path.isdir(path) else int(st.st_mtime) == ROOT_TIME
        print(args[1].replace('%%u', '0' if root else '1000').replace('%%f', '%%x' %% st.st_mode).replace('%%n', path))
    sys.exit(rc)
'''


class ShellServerOne:
    """Server One as a folder: the console's SSH command text runs here in a real shell.
    /opt/tak-guarddog and /etc/systemd/system are moved under the folder; sudo, systemctl,
    chown, install and stat are small stand-ins (the first four write down how they were called)."""

    def __init__(self, root):
        self.root = root
        self.opt = root / 'opt-tak-guarddog'
        self.units = root / 'units'
        self.stage = root / 'stage'
        self.log = root / 'argv.log'
        bin_dir = root / 'bin'
        for d in (self.units, self.stage, bin_dir):
            d.mkdir(parents=True)
        for name, text in (
                ('sudo', '#!/bin/bash\nprintf "sudo %%s\\n" "$*" >> "%s"\nexec "$@"\n' % self.log),
                ('systemctl', '#!/bin/bash\nprintf "systemctl %%s\\n" "$*" >> "%s"\n' % self.log)):
            (bin_dir / name).write_text(text)
            (bin_dir / name).chmod(0o755)
        for name in ('chown', 'install', 'stat'):
            (bin_dir / name).write_text(_OWNER_TOOL % {
                'python': sys.executable, 'log': str(self.log), 'folders': str(root / 'folders-of-1000'),
                'root_time': ROOT_TIME})
            (bin_dir / name).chmod(0o755)
        self.env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % bin_dir,
                    'SSH_CONNECTION': '10.0.0.2 50022 10.0.0.5 22', 'SSH_CLIENT': '10.0.0.2 50022 22'}
        self.cmds = []

    def probe(self, cfg, cmd='echo ok', timeout=15, stdin_data=None):
        self.cmds.append(cmd)
        local = cmd.replace('/opt/tak-guarddog', str(self.opt)).replace('/etc/systemd/system', str(self.units))
        assert '/opt/' not in local.replace(str(self.root), '') and '/etc/' not in local.replace(str(self.root), ''), \
            'this command would write outside the test folder'
        r = subprocess.run(['bash', '-c', local], input=stdin_data or '', capture_output=True, text=True,
                           timeout=30, env=self.env)
        if r.returncode == 0:
            return True, r.stdout.strip().replace(str(self.opt), '/opt/tak-guarddog').replace(
                str(self.units), '/etc/systemd/system')
        return False, (r.stderr + r.stdout).strip()

    def scp(self, local, remote):
        shutil.copy(local, remote)
        return True, ''

    @property
    def conf(self):
        return self.opt / 'db-health-agent.conf'

    def owner(self, path):
        """'root' or 'login' (the console's account there), for a file or folder of this Server One."""
        out = subprocess.run([str(self.root / 'bin' / 'stat'), '-c', '%u', str(path)],
                             capture_output=True, text=True, check=True).stdout.strip()
        return {'0': 'root', '1000': 'login'}[out]

    def console(self, tmp_path, **kw):
        return Console(tmp_path, self.probe, stage=str(self.stage), scp=self.scp, **kw)


@pytest.fixture
def shell_s1(tmp_path):
    if not shutil.which('sha256sum'):
        pytest.skip('this machine has no sha256sum (Server One always has it)')
    return ShellServerOne(tmp_path / 's1')


def test_in_a_real_shell_deploy_writes_the_token_file_for_root_only(shell_s1, tmp_path):
    c = shell_s1.console(tmp_path)
    ok, msg = c.deploy({'host': '10.0.0.5'})
    assert ok, msg
    token = c.token()
    assert shell_s1.conf.read_text() == json.dumps(
        {'bind': ['10.0.0.5'], 'token': token}, sort_keys=True, separators=(',', ':')) + '\n'
    assert stat.S_IMODE(shell_s1.conf.stat().st_mode) == 0o600
    assert not (shell_s1.opt / 'db-health-agent.conf.new').exists()
    assert (shell_s1.opt / 'tak-db-health-agent.py').read_bytes() == AGENT.read_bytes()
    assert 'tak-db-health-agent.py' in (shell_s1.units / 'tak-db-health.service').read_text()
    argv = shell_s1.log.read_text()
    assert token not in argv, 'the token was in an argument list'
    assert 'chown 0:0' in argv and 'systemctl restart tak-db-health.service' in argv
    # the agent reads the file the shell wrote
    assert _load_agent('tak_db_health_agent_ops2843_shell').load_conf(str(shell_s1.conf)) == \
        {'token': token, 'bind': ['10.0.0.5']}
    # and an Update right after has nothing to do
    assert c.refresh({'host': '10.0.0.5'}) == (False, 'already current')


def test_in_a_real_shell_update_brings_an_agent_from_an_older_version_along(shell_s1, tmp_path):
    shell_s1.opt.mkdir()
    (shell_s1.opt / 'tak-db-health-agent.py').write_text('# the agent of an older version\n')
    c = shell_s1.console(tmp_path)
    assert c.refresh({'host': '10.0.0.5'}) == (True, 'health agent updated on Server One')
    assert (shell_s1.opt / 'tak-db-health-agent.py').read_bytes() == AGENT.read_bytes()
    assert json.loads(shell_s1.conf.read_text())['token'] == c.token()
    assert stat.S_IMODE(shell_s1.conf.stat().st_mode) == 0o600
    assert c.token() not in shell_s1.log.read_text()
    assert c.refresh({'host': '10.0.0.5'}) == (False, 'already current')
    # another console (restored from a backup with no token): its Update installs its own token
    c2 = shell_s1.console(tmp_path, config='.config-restored')
    assert c2.refresh({'host': '10.0.0.5'}) == (True, 'health agent sign-in updated on Server One')
    assert json.loads(shell_s1.conf.read_text())['token'] == c2.token() != c.token()


@pytest.mark.parametrize('broken', ['systemctl', 'chown'])
def test_in_a_real_shell_a_failed_step_is_not_reported_as_deployed(shell_s1, tmp_path, broken):
    (shell_s1.root / 'bin' / broken).write_text('#!/bin/bash\necho "%s: it failed" >&2\nexit 1\n' % broken)
    c = shell_s1.console(tmp_path)
    ok, msg = c.deploy({'host': '10.0.0.5'})
    assert not ok and msg.startswith('Setup failed'), (ok, msg)
    assert c.token() not in msg


def test_in_a_real_shell_a_deploy_that_lost_its_token_installs_nothing(shell_s1, tmp_path):
    def probe(cfg, cmd='echo ok', timeout=15, stdin_data=None):
        return shell_s1.probe(cfg, cmd, timeout, stdin_data='' if stdin_data else stdin_data)
    c = Console(tmp_path, probe, stage=str(shell_s1.stage), scp=shell_s1.scp)
    ok, msg = c.deploy({'host': '10.0.0.5'})
    assert not ok and msg.startswith('Setup failed'), (ok, msg)
    assert not shell_s1.conf.exists()
    assert not (shell_s1.opt / 'tak-db-health-agent.py').exists()
    assert 'systemctl restart' not in (shell_s1.log.read_text() if shell_s1.log.exists() else '')


def test_in_a_real_shell_no_token_on_standard_input_installs_nothing(shell_s1, tmp_path):
    c = shell_s1.console(tmp_path)
    cmd = 'IFS= read -r GDCONF; ' + c.ns['_gd_agent_conf_install_sh']() + 'echo WROTE'
    ok, out = shell_s1.probe({}, cmd, stdin_data='')
    assert not ok and 'WROTE' not in out and not shell_s1.conf.exists()


def test_in_a_real_shell_the_state_command_reads_what_is_there(shell_s1, tmp_path):
    c = shell_s1.console(tmp_path)
    state = c.ns['_s1_health_agent_state']
    assert state({})[1] == {'installed': False, 'agent_sha': '', 'conf_sha': '', 'address': '10.0.0.5',
                            'wrong_owner': []}
    shell_s1.opt.mkdir()
    shutil.copy(AGENT, shell_s1.opt / 'tak-db-health-agent.py')
    shell_s1.conf.write_text('{"token":"%s"}\n' % TOKEN)
    ok, got, out = state({})
    assert ok and got == {'installed': True, 'agent_sha': CURRENT, 'address': '10.0.0.5',
                          'wrong_owner': ['/opt/tak-guarddog/tak-db-health-agent.py'],
                          'conf_sha': hashlib.sha256(shell_s1.conf.read_bytes()).hexdigest()}
    assert TOKEN not in out                       # a checksum of the file, never its text


# the Health Agent check of the Guard Dog page

NEW = {'healthy': True, 'agent_auth': 'token'}
OLD = {'healthy': True}                         # an agent from before this change
UNSET = {'healthy': True, 'agent_auth': 'unset'}
DOWN = {'healthy': False, 'agent_auth': 'token'}
NEVER = 'never asked'


@pytest.mark.parametrize('direct,local,want', [
    ((200, NEW), NEVER, (True, '')),                     # all good; no SSH call needed
    ((200, OLD), NEVER, (True, 'old')),                  # old agent answers anybody: update it
    ((200, UNSET), NEVER, (True, 'token')),
    ((401, {}), (200, NEW), (True, 'token')),            # the agent holds another token
    ((401, {}), (200, UNSET), (True, 'token')),          # new agent, token never installed
    ((401, {}), (None, {}), (False, 'refused')),         # refused and no SSH: red, with the reason
    ((None, {}), (200, NEW), (True, '')),                # 8080 closed by a cloud firewall
    ((None, {}), (200, OLD), (True, 'old')),
    ((None, {}), (200, UNSET), (True, 'token')),
    ((None, {}), (503, DOWN), (False, '')),              # the database is down: red
    ((503, DOWN), (503, DOWN), (False, '')),
    ((401, {}), (503, DOWN), (False, '')),
    ((None, {}), (0, {}), (False, '')),                  # the agent does not run
    ((None, {}), (None, {}), (False, '')),
])
def test_the_check_tells_an_agent_that_needs_an_update_from_a_database_that_is_down(tmp_path, direct, local, want):
    c = Console(tmp_path, probe=None)
    c.ns['_gd_agent_direct_probe'] = lambda host, token='', timeout=4: direct

    def local_probe(cfg):
        assert local != NEVER, 'the SSH check ran although the direct check gave the answer'
        return local
    c.ns['_gd_agent_local_probe'] = local_probe
    assert c.check('10.0.0.5', {'host': '10.0.0.5'}) == want


def test_the_check_reaches_the_real_agent_with_the_console_token(agent, tmp_path):
    agent.from_network()
    c = Console(tmp_path, probe=None, agent_port=agent.port)
    c.config_dir.mkdir()
    c.token_file.write_text(TOKEN + '\n')
    c.ns['_gd_agent_local_probe'] = lambda cfg: pytest.fail('no SSH call is needed')
    assert c.ns['_gd_agent_direct_probe']('127.0.0.1', TOKEN)[0] == 200
    assert c.check('127.0.0.1', {'host': '127.0.0.1'}) == (True, '')


def test_a_console_with_another_token_says_update_the_agent_not_database_down(agent, tmp_path):
    agent.from_network()
    for saved in (OTHER, None):                       # another token; no token at all
        c = Console(tmp_path, probe=None, agent_port=agent.port, config='.config-%s' % bool(saved))
        if saved:
            c.config_dir.mkdir()
            c.token_file.write_text(saved + '\n')
        assert c.ns['_gd_agent_direct_probe']('127.0.0.1', c.token()) == (401, {})
        c.ns['_gd_agent_local_probe'] = lambda cfg: (200, dict(NEW))
        assert c.check('127.0.0.1', {'host': '127.0.0.1'}) == (True, 'token')


def test_a_console_that_meets_an_old_agent_says_update_the_agent_not_database_down(tmp_path):
    """The agent of the last release: it answers with no token and has no mark."""
    class OldAgent(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'pg_ready': True, 'cot_db': True, 'disk_ok': True,
                                         'disk_pct': 12, 'healthy': True}).encode())

        def log_message(self, format, *args):
            pass

    server = http.server.HTTPServer(('127.0.0.1', 0), OldAgent)
    port = _serve(server)
    try:
        c = Console(tmp_path, probe=None, agent_port=port)
        c.token(create=True)
        assert c.check('127.0.0.1', {'host': '127.0.0.1'}) == (True, 'old')
    finally:
        _stop(server)


@pytest.mark.parametrize('ok,out,want', [
    (True, '{"healthy": true, "agent_auth": "token"}\n\n200', (200, {'healthy': True, 'agent_auth': 'token'})),
    (True, '{"healthy": true}\n200', (200, {'healthy': True})),
    (True, '{"healthy": false, "agent_auth": "unset"}\n503', (503, {'healthy': False, 'agent_auth': 'unset'})),
    (True, '000', (0, {})),                              # curl could not connect
    (True, 'Not Found\n404', (404, {})),
    (True, '[1]\n200', (200, {})),
    (True, '', (None, {})),
    (True, 'bash: curl: command not found', (None, {})),
    (False, 'Connection timed out', (None, {})),
])
def test_the_check_over_ssh_reads_the_status_and_the_answer(tmp_path, ok, out, want):
    cmds = []

    def probe(cfg, cmd='echo ok', timeout=15, stdin_data=None):
        cmds.append((cmd, stdin_data))
        return ok, out
    c = Console(tmp_path, probe)
    c.token(create=True)
    assert c.ns['_gd_agent_local_probe']({'host': '10.0.0.5'}) == want
    assert len(cmds) == 1 and 'http://127.0.0.1:8080/health' in cmds[0][0]
    assert c.token() not in cmds[0][0] and cmds[0][1] is None       # the box itself needs no token
    assert c.ns['_gd_agent_local_probe']({}) == (None, {}) and len(cmds) == 1


def test_a_box_with_no_remote_database_has_no_health_agent_answer(tmp_path):
    c = Console(tmp_path, probe=None)
    c.ns['_remotedb_host_port_from_tak_settings'] = lambda: ('', 0)
    if os.path.isfile('/opt/tak-guarddog/guarddog.conf'):
        pytest.skip('this machine has a Guard Dog install')
    assert c.ns['_gd_agent_monitor_check']() == (None, '')


@pytest.mark.parametrize('note,healthy,shown', [
    ('old', True, True), ('token', True, True), ('token', None, True),
    ('old', False, False), ('token', False, False), ('', True, False), ('', None, False), ('', False, False),
    # 'refused' is the reason of a red dot; with a value of another run it is not shown
    ('refused', False, True), ('refused', True, False), ('refused', None, False),
])
def test_the_page_gets_a_note_only_with_the_dot_colour_it_explains(tmp_path, note, healthy, shown):
    c = Console(tmp_path, probe=None)
    c.ns['_gd_agent_note']['note'] = note
    got = c.ns['_gd_monitor_health_notes']({'remotedb_agent': healthy, 'remotedb_tcp': True})
    assert ('remotedb_agent__note' in got) is shown
    assert got['remotedb_agent'] is healthy and got['remotedb_tcp'] is True
    if shown:
        assert got['remotedb_agent__note'] == note
    assert c.ns['_gd_monitor_health_notes']({'remotedb_tcp': True}) == {'remotedb_tcp': True}


def test_the_monitor_check_keeps_the_note_of_its_own_run():
    body = re.search(r"^        if monitor_id == 'remotedb_agent':\n.*?(?=^        if monitor_id == )",
                     APP, re.S | re.M).group(0)
    assert '_gd_agent_monitor_check()' in body and "_gd_agent_note['note'] = _note" in body
    api = re.search(r"^@app\.route\('/api/guarddog/monitor-health'\).*?(?=^@app\.route|^def )", APP, re.S | re.M)
    api_body = APP[api.start():APP.index('\n@app.route', api.end())]
    assert api_body.count('jsonify(_gd_monitor_health_notes(subset))') == 2
    assert 'jsonify(subset)' not in api_body


def test_the_page_shows_a_yellow_dot_and_says_what_to_click():
    page = (REPO / 'templates' / 'guarddog.html').read_text(encoding='utf-8')
    js = (REPO / 'static' / 'guarddog.js').read_text(encoding='utf-8')
    assert 'id="gd-agent-hint"' in page and '.guard-monitor-health.caution{' in page
    assert "h[mid+'__note']" in js
    # yellow only when the dot is not red: a red dot with a note stays red and gets the line below it
    assert "var warn=note&&v!==false;" in js and "(warn?'caution':" in js and "note?'caution'" not in js
    assert 'hint.textContent=gdAgentNoteText(note)' in js          # text, never HTML
    assert "hint.style.display=note?'':'none'" in js
    assert 'Deploy health agent' in js
    for note in ('old', 'token', 'refused'):                       # every note the console can send has a text
        assert "if(note==='%s')return '" % note in js


# console start: an installed agent is brought along

def _startup(monkeypatch, guarddog=True, mode='two_server', key=True, tmp_path=None, fail=False):
    key_path = tmp_path / 'key'
    if key:
        key_path.write_text('k')
    s1 = {'host': '10.0.0.5', 'ssh_key_path': str(key_path)}
    calls = []

    def refresh(cfg):
        calls.append(cfg)
        if fail:
            raise RuntimeError('ssh: connect to host 10.0.0.5 port 22: timed out')
        return True, 'health agent updated on Server One'

    fake_os = types.SimpleNamespace(path=types.SimpleNamespace(
        isdir=lambda p: guarddog and p == '/opt/tak-guarddog',
        exists=os.path.exists, expanduser=os.path.expanduser))
    ns = app_ns.load('_startup_refresh_server_one_health_agent', os=fake_os, load_settings=lambda: {},
                     _get_tak_deployment_config=lambda settings: {'mode': mode, 'server_one': s1},
                     _refresh_health_agent_on_server_one=refresh)
    ns['_startup_refresh_server_one_health_agent']()
    return calls


def test_console_start_updates_the_agent_of_a_two_server_install(monkeypatch, tmp_path, capsys):
    assert len(_startup(monkeypatch, tmp_path=tmp_path)) == 1
    assert 'health agent updated on Server One' in capsys.readouterr().out


@pytest.mark.parametrize('kw', [{'guarddog': False}, {'mode': 'single_server'}, {'key': False}])
def test_console_start_leaves_other_installs_alone(monkeypatch, tmp_path, kw):
    assert _startup(monkeypatch, tmp_path=tmp_path, **kw) == []


def test_console_start_goes_on_when_server_one_is_away(monkeypatch, tmp_path, capsys):
    assert len(_startup(monkeypatch, tmp_path=tmp_path, fail=True)) == 1
    out = capsys.readouterr().out
    assert 'non-fatal' in out and '10.0.0.5' not in out
    assert 'threading.Thread(target=_startup_refresh_server_one_health_agent, daemon=True).start()' in APP
