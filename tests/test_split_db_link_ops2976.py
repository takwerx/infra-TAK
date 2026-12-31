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
"""A failed database TLS step fails closed and is visible (ops #2976, part 1).

Before, a failed TLS setup on Server One added a plain `md5` access rule and the deploy went on
with only a log line. Now the deploy stops and adds no rule; a plain link is an explicit operator
choice that is written to the security log; and the Links check reports what each link does, with
a CA and name check. Each test runs the real function from app.py and fakes the system calls.
"""

import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import threading
import urllib.parse

import pytest

import app_ns

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'
STATE_FNS = ('_split_db_link_hosts', '_split_db_link_set', '_split_db_link_flags',
             '_split_db_link_failed', '_split_db_link_encrypted')


def _cut(name):
    m = re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M)
    assert m, name
    return m.group(0)


def _load(names, extra=None, tmp_path=None):
    stubs = {'os': os, 're': re, 'json': json, 'socket': socket, 'ssl': ssl, 'threading': threading,
             'urllib': urllib, 'print': lambda *a, **k: None, 'CONFIG_DIR': str(tmp_path or '/nonexistent'),
             '_valid_core_ip': lambda ip: bool(re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', ip or ''))}
    stubs.update(extra or {})
    return app_ns.load(*names, **stubs)


# ---- the deploy step ---------------------------------------------------------------------------

def _deploy_ns(tmp_path, tls_ok=False):
    seen = {'ssh': [], 'audit': [], 'state': []}

    def ssh(s1, cmd, timeout=15, stdin_data=None):
        seen['ssh'].append((cmd, stdin_data))
        return True, ''

    ns = _load(STATE_FNS + ('_server_one_tls_step', '_allow_server_one_plain_db'), {
        '_enable_server_one_db_tls': lambda s1, ip, db_password=None:
            (tls_ok, ['DB TLS: x'], PEM if tls_ok else ''),
        '_ssh_probe': ssh,
        '_server_one_core_ips': lambda s1, ip: [ip],
        '_split_db_tls_state': lambda v=None: seen['state'].append(v),
        'audit': lambda event, detail='', force=False: seen['audit'].append((event, detail, force)),
    }, tmp_path)
    return ns, seen


S1 = {'host': '10.0.0.5'}


def test_a_failed_tls_step_stops_the_deploy_and_adds_no_access_rule(tmp_path):
    ns, seen = _deploy_ns(tmp_path)
    log = []
    assert ns['_server_one_tls_step'](S1, '10.0.0.4', 'pw', log) is None
    assert seen['ssh'] == [], 'nothing may be written to Server One after the TLS step failed'
    assert 'No plain access rule' in log[-1]
    assert ns['_split_db_link_flags']('10.0.0.5') == {'failed': True, 'plain': False, 'plain_on': False}
    assert os.stat(tmp_path / 'split-db-link.json').st_mode & 0o777 == 0o600


def test_the_operator_choice_adds_a_scram_rule_and_is_written_to_the_security_log(tmp_path):
    ns, seen = _deploy_ns(tmp_path)
    ns['_split_db_link_set']('10.0.0.5', plain=True)
    log = []
    assert ns['_server_one_tls_step'](S1, '10.0.0.4', "p'w", log) == ''
    commands = '\n'.join(c for c, _ in seen['ssh'])
    assert '10.0.0.4/32    scram-sha-256' in commands
    assert 'md5' not in commands
    assert "p'w" not in commands and "p''w" not in commands      # the password goes on stdin only
    assert seen['audit'] == [('split_db_plain_link_used', 'server_one=10.0.0.5', True)]
    assert 'NOT encrypted' in log[-1]
    assert ns['_split_db_link_flags']('10.0.0.5') == {'failed': True, 'plain': True, 'plain_on': True}


def test_the_choice_for_one_server_one_does_not_open_another(tmp_path):
    ns, seen = _deploy_ns(tmp_path)
    ns['_split_db_link_set']('10.0.0.5', plain=True)
    assert ns['_server_one_tls_step']({'host': '10.0.0.6'}, '10.0.0.4', 'pw', []) is None
    assert seen['ssh'] == []


def test_a_failure_on_a_new_host_keeps_the_record_of_the_current_one(tmp_path):
    ns, _ = _deploy_ns(tmp_path)
    ns['_split_db_link_failed']('10.0.0.5')
    ns['_split_db_link_failed']('10.0.0.6')
    assert ns['_split_db_link_flags']('10.0.0.5')['failed']


def test_tls_success_clears_the_red_state_but_keeps_a_plain_rule_that_was_not_removed(tmp_path):
    ns, _ = _deploy_ns(tmp_path)
    ns['_split_db_link_set']('10.0.0.5', failed=True, plain=True, plain_on=True)
    ns['_split_db_link_encrypted']('10.0.0.5')
    assert ns['_split_db_link_flags']('10.0.0.5') == {'failed': False, 'plain': False, 'plain_on': True}
    ns['_split_db_link_encrypted']('10.0.0.5', plain_rule_removed=True)
    assert not ns['_split_db_link_flags']('10.0.0.5')['plain_on']


@pytest.mark.parametrize('flags, starts', [
    ({'plain_on': True}, True),
    ({'plain_on': True, 'plain': True, 'failed': True}, False),
    ({'plain_on': True, 'failed': True}, False),
    ({}, False),
])
def test_a_repaired_link_starts_the_pass_that_removes_the_plain_rule(tmp_path, flags, starts):
    started = []

    class Thread:
        def __init__(self, target, kwargs, daemon):
            self.args = (target, kwargs, daemon)

        def start(self):
            started.append(self.args)

    ns = _load(STATE_FNS + ('_split_db_close_plain_rule_later',), {
        'threading': type('T', (), {'Thread': Thread, 'get_ident': threading.get_ident}),
        '_migrate_split_db_tls': 'the pass', 'SPLIT_DB_TLS_POST_DEPLOY_TRIES': 4}, tmp_path)
    if flags:
        ns['_split_db_link_set']('10.0.0.5', **flags)
    log = []
    ns['_split_db_close_plain_rule_later']('10.0.0.5', log)
    assert started == ([('the pass', {'tries': 4}, True)] if starts else [])
    assert bool(log) is starts


def test_server_two_starts_that_pass_after_it_succeeds():
    body = APP[APP.index('def takserver_two_server_deploy_server_two('):]
    body = body[:body.index('\n@app.route')]
    assert re.search(r"_split_db_close_plain_rule_later\(db_host, log\)\s*\n\s*return jsonify\(\{'success': True", body)


@pytest.mark.parametrize('setup', ['_setup_server_one', '_setup_server_one_rhel'])
def test_both_server_one_paths_stop_when_the_tls_step_says_stop(setup):
    body = _cut(setup)
    assert re.search(r'if tls_pem is None:\s*\n\s*return False, log, db_password, \'\'', body)


def test_the_tls_step_writes_no_ssl_setting_without_both_certificate_files():
    scripts = []

    def ssh(s1, cmd, timeout=15, stdin_data=None):
        scripts.append(cmd)
        return True, 'CERT_FAILED'

    ns = _load(['_enable_server_one_db_tls'], {
        '_ssh_probe': ssh, '_server_one_core_ips': lambda s1, ip: [ip]})
    ok, _, pem = ns['_enable_server_one_db_tls'](S1, '10.0.0.4')
    assert (ok, pem) == (False, '')
    script = scripts[0]
    guard = script.index('test -s "$DATA/infratak-db.key"; } || { echo CERT_FAILED; exit 0; }')
    assert guard < script.index('ssl = on')


def test_server_two_refuses_while_the_last_tls_step_failed():
    body = APP[APP.index('def takserver_two_server_deploy_server_two('):]
    body = body[:body.index('\n@app.route')]
    assert re.search(r"_split_db_link_flags\(db_host\)\s*\n\s*if _link\['failed'\] and not _link\['plain'\]", body)


# ---- the Links check ---------------------------------------------------------------------------

def _openssl(*args):
    subprocess.run(['openssl', *args], check=True, capture_output=True)


def _make_ca(d, name):
    _openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=' + name,
             '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
             '-addext', 'keyUsage=critical,keyCertSign',
             '-keyout', str(d / (name + '.key')), '-out', str(d / (name + '.crt')))


def _make_leaf(d, ca, name, san, expired=False):
    _openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + name,
             '-keyout', str(d / (name + '.key')), '-out', str(d / (name + '.csr')))
    (d / (name + '.ext')).write_text(
        'subjectAltName=%s\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n' % san)
    index = d / (name + '.index')
    index.write_text('')
    (d / (name + '.cnf')).write_text(
        '[ca]\ndefault_ca=c\n[c]\ndatabase=%s\nnew_certs_dir=%s\ndefault_md=sha256\n'
        'policy=p\nrand_serial=yes\nunique_subject=no\n[p]\ncommonName=supplied\n' % (index, d))
    dates = (['-startdate', '20200101000000Z', '-enddate', '20200102000000Z'] if expired
             else ['-days', '2'])
    _openssl('ca', '-batch', '-notext', '-config', str(d / (name + '.cnf')), '-cert', str(d / (ca + '.crt')),
             '-keyfile', str(d / (ca + '.key')), '-in', str(d / (name + '.csr')),
             '-out', str(d / (name + '.crt')), '-extfile', str(d / (name + '.ext')), *dates)


@pytest.fixture(scope='module')
def certs(tmp_path_factory):
    if not shutil.which('openssl'):
        pytest.skip('openssl is not here')
    d = tmp_path_factory.mktemp('links')
    _make_ca(d, 'ca')
    _make_ca(d, 'other-ca')
    _make_leaf(d, 'ca', 'good', 'IP:127.0.0.1')
    _make_leaf(d, 'ca', 'wrong-name', 'DNS:elsewhere.example')
    _make_leaf(d, 'other-ca', 'wrong-ca', 'IP:127.0.0.1')
    _make_leaf(d, 'ca', 'expired', 'IP:127.0.0.1', expired=True)
    return d


def _serve(cert=None, key=None):
    """One-connection server on loopback: TLS with the given certificate, else plain bytes."""
    srv = socket.socket()
    srv.bind(('127.0.0.1', 0))
    srv.listen(1)

    def run():
        conn, _ = srv.accept()
        conn.settimeout(5)
        try:
            if cert:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(cert, key)
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1)
            else:
                conn.recv(1024)
                conn.sendall(b'HTTP/1.1 400 Bad Request\r\n\r\n')
                conn.close()
        except (OSError, ssl.SSLError):
            pass
        finally:
            srv.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


@pytest.mark.parametrize('leaf,result', [('good', 'ok'), ('wrong-name', 'cert'),
                                         ('wrong-ca', 'cert'), ('expired', 'cert')])
def test_the_probe_checks_the_ca_the_name_and_the_dates(certs, leaf, result):
    probe = _load(['_link_tls_probe'])['_link_tls_probe']
    port = _serve(str(certs / (leaf + '.crt')), str(certs / (leaf + '.key')))
    assert probe('127.0.0.1', port, cafile=str(certs / 'ca.crt')) == result


def test_the_probe_reports_a_plain_port_and_a_closed_port(certs):
    probe = _load(['_link_tls_probe'])['_link_tls_probe']
    assert probe('127.0.0.1', _serve(), cafile=str(certs / 'ca.crt')) == 'no-tls'
    closed = socket.socket()
    closed.bind(('127.0.0.1', 0))
    port = closed.getsockname()[1]
    closed.close()
    assert probe('127.0.0.1', port, timeout=1) == 'unreached'


@pytest.mark.parametrize('answer,state', [('2/2', 'encrypted'), ('2/1', 'plain'), ('2/0', 'plain'),
                                          ('0/0', 'unknown'), (None, 'unknown'), ('psql: error', 'unknown')])
def test_the_database_row_is_encrypted_only_when_every_remote_session_is(answer, state):
    cfg = {'mode': 'two_server', 'server_one': {'host': '10.0.0.5'}, 'database': {'name': 'cot'}}
    ns = _load(['_link_state_database'], {
        '_get_tak_deployment_config': lambda s: cfg,
        '_tak58_s1_sql': lambda s1, q, db=None, timeout=120: answer})
    assert ns['_link_state_database']({})[0] == state


def _web_ns(caddyfile, probe='ok'):
    seen = []

    def fake_probe(host, port, name=None, timeout=5, cafile=None):
        seen.append((host, port, name))
        return probe

    ns = _load(['_link_state_from_probe', '_link_state_web'], {
        '_link_remote_host': lambda s, k: '10.0.0.7', '_link_tls_probe': fake_probe,
        '_read_priv': lambda p: caddyfile, 'CADDYFILE_PATH': '/etc/caddy/Caddyfile'})
    return ns['_link_state_web'], seen


def test_the_web_rows_follow_what_caddy_sends():
    state, _ = _web_ns('a {\n reverse_proxy 10.0.0.7:1880 {\n }\n}\n')
    assert state({}, 'nodered_deployment', 1880)[0] == 'plain'
    state, seen = _web_ns('v {\n reverse_proxy https://10.0.0.7:5080 {\n  transport http {\n'
                          '   tls_server_name video.example.org\n  }\n }\n}\n')
    assert state({}, 'mediamtx_deployment', 5080)[0] == 'encrypted'
    assert seen == [('10.0.0.7', 5080, 'video.example.org')]
    state, _ = _web_ns('a {\n reverse_proxy 10.0.0.70:1880\n}\n', probe='no-tls')
    assert state({}, 'nodered_deployment', 1880)[0] == 'plain'        # .70 is not .7: the port is probed


def test_the_links_routes_need_a_sign_in_and_take_no_address_from_the_request():
    for route in ('/api/links/status', '/api/takserver/two-server/db-plain-link'):
        assert re.search(r"@app\.route\('%s', methods=\['(GET|POST)'\]\)\n@login_required\n" % route, APP)
    body = APP[APP.index('def split_links_status('):]
    body = body[:body.index('\n@app.route')]
    assert 'request.' not in body


def test_no_certificate_check_is_switched_off_in_the_links_code():
    start = APP.index('def takserver_two_server_db_plain_link(')
    block = APP[start:APP.index("@app.route('/api/takserver/two-server/runbook'")]
    assert not re.search(r'verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False|curl[^\n]*\s-k\b', block)


@pytest.mark.parametrize('page', ['takserver.html', 'console.html'])
def test_the_warning_and_its_button_show_before_tak_server_is_installed(page):
    # A new split deploy fails while TAK Server is not installed yet.
    src = (REPO / 'templates' / page).read_text(encoding='utf-8')
    src = re.sub(r'\{#.*?#\}', '', src, flags=re.S)
    assert src.count("{% include '_links_panel.html' %}") == 1
    before = src[:src.index("{% include '_links_panel.html' %}")]
    depth = 0
    for tag in re.findall(r'\{%-?\s*(if|endif|for|endfor)\b', before):
        depth += -1 if tag.startswith('end') else 1
    assert depth == 0, 'the panel must be outside every condition'
