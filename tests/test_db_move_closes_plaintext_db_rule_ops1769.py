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
"""Moving the database to a new Server One closes TAK's plaintext database rule (ops #1769).

After the TAK Server page's "move the database to a new Server One", the new host's pg_hba.conf
still held TAK's own `host all martiuser 0.0.0.0/0 md5` line, below infra-TAK's `hostssl` line,
so a `martiuser` login with sslmode=disable worked. The fresh two-server deploy (ops #1661), the
update (ops #1570) and the 5.8 migration (ops #1647) close that rule once the database shows an
encrypted TAK connection; the move never did, and the boot retrofit's marker already said done.

Each test cuts the real functions out of app.py and runs them with the system calls faked.
"""

import ast
import datetime
import os
import pathlib
import re
import shlex
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'
CORE_IP = '10.0.0.5'
OLD = {'host': 'old-db', 'ssh_user': 'ubuntu'}
NEW = {'host': 'new-db', 'ssh_user': 'ubuntu'}


TREE = ast.parse(APP)


def _cut(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    return None


class _Time:
    def __init__(self):
        self.now = 1000.0

    def time(self):
        return self.now

    def sleep(self, s):
        self.now += s


def _load(names, extra=None):
    n = {'os': os, 're': re, 'shlex': shlex, 'datetime': datetime.datetime, 'time': _Time(),
         '_sudo_wrap': lambda a: a, 'print': lambda *a, **k: None}
    n.update(extra or {})
    for fn in names:
        src = _cut(fn)
        if src:
            exec(compile(src, 'app.py:' + fn, 'exec'), n)
    # ops #1981: the stop path now also ends leftover plugin-manager and retention JVMs. Nothing runs here,
    # so the check is a stub and the real stop helper is loaded.
    n.setdefault('_tak_reap_aux_jvms', lambda *a, **k: {'killed': [], 'left': []})
    if '_tak_stop_and_reap' not in n:
        exec(compile(_cut('_tak_stop_and_reap'), 'app.py:_tak_stop_and_reap', 'exec'), n)
    return n


def _run_move(tls_pem=PEM, confirm=None, tmp='/tmp'):
    """Run the whole move to its end with every Server One answer faked. Returns
    (status, log text, order of the steps that matter, confirm calls)."""
    log, order, confirm_calls = [], [], []
    status = {'running': True, 'complete': False, 'error': False}
    settings = {}
    fp = {'tables': 70, 'extensions': ['postgis'], 'cot_router_rows': 5}

    def ssh(s1, cmd, timeout=15, stdin_data=None):
        if 'pg_dump' in cmd:
            return True, 'DUMP_OK'
        return True, 'RESTORE_OK'

    def run(cmd, *a, **kw):
        c = ' '.join(cmd) if not isinstance(cmd, str) else cmd
        if 'start takserver' in c:
            order.append('start-tak')
        if 'is-active takserver' in c:      # ops #1992: the move waits for the stop to show
            return types.SimpleNamespace(returncode=3, stdout='inactive\n', stderr='')
        return types.SimpleNamespace(returncode=0, stdout='<connection url="jdbc:postgresql://x/cot" password="p"/>',
                                     stderr='')

    def default_confirm(s1, ulog, expected, ok, core_ip, **kw):
        order.append('close-plaintext')
        confirm_calls.append((s1.get('host'), expected, ok, core_ip))
        return True

    n = _load(
        ['run_takserver_two_server_db_migrate', '_split_db_close_plaintext_after_move'],
        extra={
            'subprocess': types.SimpleNamespace(run=run),
            'tak_migrate_log': log, 'tak_migrate_status': status, 'UPLOAD_DIR': tmp,
            '_ssh_probe': ssh,
            '_tak_db_ident_error': lambda c: None,
            '_assert_uploaded_db_deb_matches_server_one': lambda *a, **k: (True, ''),
            '_cot_fingerprint_sh': lambda: 'true',
            '_cot_fingerprint_parse': lambda out: dict(fp),
            '_cot_fingerprint_problems': lambda old, new: [],
            '_scp_from_host': lambda s1, src, dst, timeout=0: (open(dst, 'wb').write(b'x' * 200) and True, ''),
            '_scp_to_host': lambda *a, **k: (True, ''),
            '_two_server_restore_sh': lambda *a, **k: 'true',
            '_setup_server_one': lambda s1, core_ip, port, a, b: (True, ['setup ok'], None, tls_pem),
            '_verify_server_one_db_password': lambda *a, **k: (True, ''),
            '_read_priv': lambda p: '<connection url="jdbc:postgresql://old-db:5432/cot" password="p"/>',
            '_write_priv': lambda p, c: None,
            'load_settings': lambda: settings, 'save_settings': lambda s: None,
            '_get_tak_deployment_config': lambda s: {'database': {}, 'server_one': {}},
            '_coreconfig_db_tls_converge': lambda cc, s: cc,
            '_coreconfig_set_db_password': lambda cc, pw, count=0: __import__('re').sub(r'(<connection[^>]*password=")([^"]*)(")', lambda m: m.group(1) + pw + m.group(3), cc, count=count),  # ops #2255 stand-in
            '_sync_guarddog_remote_db_from_settings': lambda s: (True, 'ok'),
            '_deploy_health_agent_to_server_one': lambda s1: (True, 'health agent ok'),
            '_split_db_confirm_tak_connected': confirm or default_confirm,
            # ops #1991: the move pauses Guard Dog's database checks (tests/test_db_move_pauses_guarddog_ops1991.py)
            '_dbserver_standdown_begin': lambda job: 1,
            '_dbserver_standdown_end': lambda **k: None,
        })
    n['run_takserver_two_server_db_migrate'](
        dict(OLD), dict(NEW), {'database': {'password': 'pw'}}, CORE_IP, 5432, 'martiuser', 'cot')
    return status, '\n'.join(log), order, confirm_calls


def test_the_move_closes_the_plaintext_rule_on_the_new_host_after_tak_starts(tmp_path):
    status, text, order, calls = _run_move(tmp=str(tmp_path))
    assert status['complete'] is True and status['error'] is False, text
    assert order == ['start-tak', 'close-plaintext'], order
    # the NEW host, with database TLS expected and in place, and the address the core arrives from
    assert calls == [('new-db', True, True, CORE_IP)], calls


def test_the_move_leaves_the_rule_when_the_new_host_has_no_database_tls(tmp_path):
    status, text, order, calls = _run_move(tls_pem='', tmp=str(tmp_path))
    assert status['complete'] is True, text
    assert calls == [], 'with no TLS the plaintext rule is the only way TAK connects: keep it'
    assert 'plaintext rule stays' in text


def test_a_failure_in_the_close_step_does_not_fail_the_move(tmp_path):
    def boom(*a, **k):
        raise RuntimeError('ssh dropped')
    status, text, order, calls = _run_move(confirm=boom, tmp=str(tmp_path))
    assert status['complete'] is True and status['error'] is False, text
    assert 'Could not close the plaintext database rule on new Server One' in text


def test_tak_not_connected_says_the_rule_was_not_closed(tmp_path):
    status, text, order, calls = _run_move(confirm=lambda *a, **k: False, tmp=str(tmp_path))
    assert status['complete'] is True, text
    assert 'was NOT closed' in text


def test_the_move_reaches_the_real_removal_script_on_the_new_server_one(tmp_path):
    """No stubbed close step: the ssh command that really goes to the NEW Server One deletes TAK's
    stock rule and the core's own plaintext rule, with a backup, after TAK showed an encrypted
    connection."""
    scripts = []

    def ssh(s1, cmd, timeout=15, stdin_data=None):
        scripts.append((s1.get('host'), cmd))
        if 'SRC=' in cmd:
            return True, 'SRC=' + CORE_IP
        if 'PLAINTEXT_REMOVED' in cmd:
            return True, 'PLAINTEXT_REMOVED=0\nSTOCK_REMOVED=1\nRESIDUAL_START\nRESIDUAL_END'
        if 'infratak-db.crt"' in cmd and 'sudo cat' in cmd:
            return True, PEM
        return True, 'SSL=on'

    log, status = [], {'running': True, 'complete': False, 'error': False}
    n = _load(
        ['_split_db_close_plaintext_after_move', '_split_db_confirm_tak_connected',
         '_enable_server_one_db_tls', '_server_one_core_ips'],
        extra={
            '_ssh_probe': ssh,
            '_tak58_s1_sql': lambda s1, q, db=None: ('2/2' if "|| '/'" in q else '2'),
            '_valid_core_ip': lambda ip: bool(re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', ip or '')),
            '_redact_db_secret': lambda o, p: o,
            '_split_db_link_encrypted': lambda *a: None,
        })
    ok = n['_split_db_close_plaintext_after_move'](dict(NEW), CORE_IP, PEM, log.append)
    text = '\n'.join(log)
    assert ok is True, text
    rm = [(h, s) for h, s in scripts if 'PLAINTEXT_REMOVED' in s]
    assert len(rm) == 1 and rm[0][0] == 'new-db', text
    assert '0\\.0\\.0\\.0/0' in rm[0][1] and 'takwerx-bak' in rm[0][1]
    assert "removed 1 of TAK Server's own stock" in text


def test_no_removal_while_some_tak_connection_is_not_encrypted():
    scripts = []

    def ssh(s1, cmd, timeout=15, stdin_data=None):
        scripts.append(cmd)
        return True, 'SSL=on'

    log = []
    n = _load(
        ['_split_db_close_plaintext_after_move', '_split_db_confirm_tak_connected',
         '_enable_server_one_db_tls', '_server_one_core_ips'],
        extra={
            '_ssh_probe': ssh,
            '_tak58_s1_sql': lambda s1, q, db=None: ('2/1' if "|| '/'" in q else '2'),
            '_valid_core_ip': lambda ip: True, '_redact_db_secret': lambda o, p: o,
        })
    n['_split_db_close_plaintext_after_move'](dict(NEW), CORE_IP, PEM, log.append)
    assert not [s for s in scripts if 'PLAINTEXT_REMOVED' in s]
    assert 'not encrypted' in '\n'.join(log)
