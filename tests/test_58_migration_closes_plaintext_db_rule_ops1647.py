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
"""Two-server 5.8 migration closes TAK's plaintext database rule (ops #1647).

After the migration, Server One's pg_hba.conf is TAK's own file with
`host all martiuser 0.0.0.0/0 md5`, and the TLS carry appends infra-TAK's `hostssl` rule at the
END. The plaintext rule matches first, so a `martiuser` login with sslmode=disable worked. The
same-version update already removes it once the database shows an encrypted TAK connection
(`_split_db_confirm_tak_connected`); the 5.8 migration never called that step.

Each test cuts the real function out of app.py and runs it with the system calls faked.
"""

import datetime
import json
import os
import pathlib
import re
import shlex
import types

from tak59_stubs import merge_tak59

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _cut(name):
    m = re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M)
    return m.group(0) if m else None


class _Time:
    def __init__(self):
        self.now = 1000.0

    def time(self):
        return self.now

    def sleep(self, s):
        self.now += s

    def strftime(self, fmt):
        return '20261201-040000'

    monotonic = time


class _Run:
    def __init__(self, handler):
        self.handler, self.calls = handler, []

    def __call__(self, cmd, *a, **kw):
        self.calls.append(cmd)
        out = self.handler(cmd)
        rc, so = out if isinstance(out, tuple) else (0, out or '')
        return types.SimpleNamespace(returncode=rc, stdout=so, stderr='')


def _load(names, extra=None, consts=()):
    n = {'os': os, 're': re, 'json': json, 'shlex': shlex, 'datetime': datetime.datetime,
         'time': _Time(), '_sudo_wrap': lambda a: a, 'print': lambda *a, **k: None}
    n.update(extra or {})
    merge_tak59(n)          # 10.5.0 T1/T2 helpers
    for c in consts:
        m = re.search(rf'^{c} = .*?(?=^\S)', APP, re.S | re.M)
        if m:
            exec(m.group(0), n)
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


PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'


def _migrate(tls_expected=True, tls_ok=True, confirm_raises=False, connected=True):
    """Run the whole 5.8 split migration to its end with Server One's answers faked."""
    log, order, confirm_calls = [], [], []
    status = {'running': True, 'complete': False, 'error': False}

    def handler(cmd):
        c = cmd if isinstance(cmd, str) else ' '.join(cmd)
        if 'rpm -q --qf' in c or 'dpkg-query' in c:
            return '5.8-RELEASE105'
        if 'systemctl start takserver' in c:
            order.append('start-tak')
        if 'ss -ltn' in c:
            return 'LISTEN 0 128 *:8089'
        return ''

    def sql(s1, q, db=None):
        return '2' if connected else '0'

    def carry(s1, say):
        order.append('carry-tls')
        return tls_ok

    def confirm(s1, ulog, expected, ok, core_ip, **kw):
        order.append('close-plaintext')
        confirm_calls.append((expected, ok, core_ip))
        if confirm_raises:
            raise RuntimeError('ssh dropped')
        return True

    n = _load(
        ['_tak_artifact_version', 'run_takserver_58_two_server_migration'],
        consts=('_TAK_VER_RE',),
        extra={
            'subprocess': types.SimpleNamespace(run=_Run(handler)),
            'upgrade_log': log, 'upgrade_status': status, 'TAK_PG_MAJOR': 18,
            '_distro_family': lambda: 'debian',
            '_tak58_s1_preflight': lambda s1, say: (True, {'already': True}),
            '_tak58_s1_sql': sql, '_tak58_s1_carry_db_tls': carry,
            '_split_db_keepalives_converge': lambda s1: ('ok', 'APPLIED=60/applied'),
            'SPLIT_DB_KEEPALIVE_FIX_VERSION': 2,
            'load_settings': lambda: {}, 'save_settings': lambda s: None,
            '_tak58_db_tls_expected_and_core_ip':
                lambda cfg: (tls_expected, '10.0.0.5' if tls_expected else None),
            '_split_db_confirm_tak_connected': confirm,
        })
    n['run_takserver_58_two_server_migration'](
        '/tmp/takserver-core_5.8-RELEASE105_all.deb',
        '/tmp/takserver-database_5.8-RELEASE105_all.deb', {'host': 'db1'}, {})
    return status, '\n'.join(log), order, confirm_calls


def test_migration_closes_the_plaintext_rule_after_tak_connected():
    status, text, order, calls = _migrate()
    assert status['complete'] is True and status['error'] is False, text
    assert order == ['carry-tls', 'start-tak', 'close-plaintext'], order
    assert calls == [(True, True, '10.0.0.5')]


def test_migration_leaves_pg_hba_alone_on_a_box_that_never_used_database_tls():
    status, text, order, calls = _migrate(tls_expected=False)
    assert status['complete'] is True, text
    assert calls == [] and 'close-plaintext' not in order


def test_migration_leaves_pg_hba_alone_when_the_tls_carry_failed():
    status, text, order, calls = _migrate(tls_ok=False)
    assert calls == []


def test_migration_does_not_touch_pg_hba_when_tak_never_connected():
    status, text, order, calls = _migrate(connected=False)
    assert status['error'] is True and calls == []


def test_a_failure_in_the_removal_step_does_not_fail_the_migration():
    status, text, order, calls = _migrate(confirm_raises=True)
    assert len(calls) == 1
    assert status['complete'] is True and status['error'] is False, text
    assert 'Could not close the plaintext database rule' in text


def test_the_migration_reaches_the_real_removal_script_on_server_one():
    """No stubbed removal step: the ssh command that really goes to Server One deletes TAK's stock
    rule and the core's own plaintext rule, and puts the hostssl rule above everything else."""
    log, scripts = [], []
    status = {'running': True, 'complete': False, 'error': False}

    def handler(cmd):
        c = cmd if isinstance(cmd, str) else ' '.join(cmd)
        if 'rpm -q --qf' in c or 'dpkg-query' in c:
            return '5.8-RELEASE105'
        if 'ss -ltn' in c:
            return 'LISTEN 0 128 *:8089'
        return ''

    def ssh(s1, cmd, timeout=15):
        scripts.append(cmd)
        if 'SRC=' in cmd:
            return True, 'SRC=10.0.0.5'
        if 'PLAINTEXT_REMOVED' in cmd:
            return True, 'PLAINTEXT_REMOVED=0\nSTOCK_REMOVED=1\nRESIDUAL_START\nRESIDUAL_END'
        if 'show ssl' in cmd:
            return True, 'SSL=on'
        if 'infratak-db.crt"' in cmd and 'sudo cat' in cmd:
            return True, PEM
        return True, ''

    def sql(s1, q, db=None):
        if 'pg_stat_ssl' in q and "|| '/'" in q:
            return '2/2'          # two TAK connections, both encrypted
        return '2'

    n = _load(
        ['_tak_artifact_version', 'run_takserver_58_two_server_migration',
         '_split_db_confirm_tak_connected', '_enable_server_one_db_tls',
         '_server_one_core_ips', '_tak58_db_tls_expected_and_core_ip'],
        consts=('_TAK_VER_RE',),
        extra={
            'subprocess': types.SimpleNamespace(run=_Run(handler)),
            'upgrade_log': log, 'upgrade_status': status, 'TAK_PG_MAJOR': 18,
            '_distro_family': lambda: 'debian',
            '_tak58_s1_preflight': lambda s1, say: (True, {'already': True}),
            '_tak58_s1_sql': sql, '_tak58_s1_carry_db_tls': lambda s1, say: True,
            '_split_db_keepalives_converge': lambda s1: ('ok', 'APPLIED=60/applied'),
            'SPLIT_DB_KEEPALIVE_FIX_VERSION': 2,
            'load_settings': lambda: {},
            'save_settings': lambda s: None,
            '_get_tak_deployment_config': lambda s: {'database': {'ssl_root_cert_pem': PEM}},
            '_read_priv': lambda p: '',
            '_resolve_core_ip': lambda s, c: '10.0.0.5',
            '_valid_core_ip': lambda ip: bool(re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', ip or '')),
            '_ssh_probe': ssh, '_redact_db_secret': lambda o, p: o,
            '_split_db_link_encrypted': lambda *a: None,
        })
    n['run_takserver_58_two_server_migration'](
        '/tmp/takserver-core_5.8-RELEASE105_all.deb',
        '/tmp/takserver-database_5.8-RELEASE105_all.deb', {'host': 'db1'}, {})
    text = '\n'.join(log)
    assert status['complete'] is True, text
    rm = [s for s in scripts if 'PLAINTEXT_REMOVED' in s]
    assert len(rm) == 1, text
    assert '0\\.0\\.0\\.0/0' in rm[0] and 'takwerx-bak' in rm[0]          # stock rule, with a backup
    hostssl = [s for s in scripts if 'hostssl all all 10.0.0.5' in s]
    assert hostssl, 'hostssl rule is put above the plaintext rule before it is removed'
    assert "removed 1 of TAK Server's own stock" in text


# ── the helper that decides whether the box used database TLS ──────────────────────────────

def _helper(cfg_pem='', tak_pem='', coreconfig='', core_ip='10.0.0.5', boom=False):
    def get_cfg(s):
        if boom:
            raise RuntimeError('settings unreadable')
        return {'database': {'ssl_root_cert_pem': cfg_pem}}

    n = _load(['_tak58_db_tls_expected_and_core_ip'],
              extra={'load_settings': lambda: {}, '_get_tak_deployment_config': get_cfg,
                     '_read_priv': lambda p: coreconfig, '_resolve_core_ip': lambda s, c: core_ip})
    return n['_tak58_db_tls_expected_and_core_ip']({'database': {'ssl_root_cert_pem': tak_pem}})


def test_helper_says_tls_for_a_saved_certificate():
    assert _helper(cfg_pem=PEM) == (True, '10.0.0.5')


def test_helper_says_tls_for_a_saved_certificate_in_the_passed_config():
    assert _helper(tak_pem=PEM) == (True, '10.0.0.5')


def test_helper_says_tls_when_coreconfig_demands_it():
    assert _helper(coreconfig='<connection sslEnabled="true" />') == (True, '10.0.0.5')


def test_helper_says_no_tls_for_a_box_that_never_had_it():
    assert _helper(coreconfig='<connection sslEnabled="false" />') == (False, None)


def test_helper_never_raises_and_then_says_no():
    assert _helper(boom=True) == (False, None)
