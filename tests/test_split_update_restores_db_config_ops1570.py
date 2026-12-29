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
"""Split pair TAK Server Update must leave TAK with its database (ops #1570).

T&E ops #1544 (split pair, 5.8-RELEASE84 to 5.8-RELEASE105): the takserver-database package rewrote
Server One's postgresql.conf and pg_hba.conf and dropped infra-TAK's TLS, keepalive and `hostssl`
lines. CoreConfig uses sslMode=verify-full, so TAK had no database, and the update still said
"complete". Each test cuts the real function out of app.py and runs it with the system calls faked:

1. After the database package and BEFORE TAK starts, the update puts the settings back (Ubuntu and
   Rocky update paths).
2. A box that was on TLS gets the TLS step; a box that never was is not switched to TLS by an update.
3. A certificate that had to be made again is saved and CoreConfig is re-stamped.
4. An update where TAK never reaches its database is NOT called complete.
5. A box where TAK is connected over TLS gets the stock plaintext rule closed again, and one with
   unencrypted TAK connections does not.
"""

import datetime
import json
import os
import pathlib
import re
import shlex
import types

import pytest

from tak59_stubs import merge_tak59

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
PEM = '-----BEGIN CERTIFICATE-----\nOLD\n-----END CERTIFICATE-----'
PEM2 = '-----BEGIN CERTIFICATE-----\nNEW\n-----END CERTIFICATE-----'
TWO = ['run_takserver_upgrade_two_server', 'run_takserver_upgrade_two_server_rhel']


def _cut(name):
    """The function's source, or None when app.py has no such function (so the same tests run
    against the base branch and fail on behaviour, not on a missing helper)."""
    m = re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M)
    return m.group(0) if m else None


class _Time:
    def __init__(self):
        self.now = 1000.0

    def time(self):
        return self.now

    def sleep(self, s):
        self.now += s

    monotonic = time


class _Run:
    def __init__(self, handler):
        self.handler = handler

    def __call__(self, cmd, *a, **kw):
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


# ── 1 and 4: the whole update, with the two new steps as the real code ────────────────────────

def _update(fn, tak_connections='3/3', restore=None, tls_cfg=None):
    """Run the real update function. `events` records the order of the steps that matter."""
    events, log = [], []
    status = {'running': True, 'complete': False, 'error': False}
    real = os.path.exists

    def handler(cmd):
        c = cmd if isinstance(cmd, str) else ' '.join(cmd)
        if 'is-active takserver' in c:
            return 'inactive'                       # ops #1996: the stop waits for systemd to say so
        if 'systemctl stop takserver' in c:
            events.append('tak-stop')
        if 'systemctl start takserver' in c or 'systemctl restart takserver' in c:
            events.append('tak-start')
        if c.startswith('rpm -qp --qf') or c.startswith('rpm -q --qf'):
            return '5.8-RELEASE105'
        return ''

    def ssh(cfg, cmd, timeout=15):
        if 'takserver-database' in cmd and ('dpkg-query' in cmd or 'rpm -q' in cmd):
            return True, '5.8-RELEASE105'
        if 'PG_OK' in cmd:
            return True, 'PG_OK'
        if 'apt-get install' in cmd or 'dnf -y install' in cmd:
            events.append('db-package')
        return True, ''

    def default_restore(s1, tak_cfg, ulog):
        events.append('restore')
        return True, True, '10.0.0.5'

    def sql(s1, q, db='postgres', timeout=120):
        events.append('ask-db')
        return tak_connections

    n = _load(
        ['_tak_release_key', '_tak_fmt_release', '_tak_remote_db_pkg_matches', '_tak_rpm_installed_matches',
         '_split_db_confirm_tak_connected', '_s1_db_apt_install_cmd', '_tak_stop_and_wait', '_tak_start_for_update',
         '_tak_s1_db_install', '_tak_s1_schema_step', fn],
        consts=('_TAK_RELEASE_RE',),
        extra={
            'subprocess': types.SimpleNamespace(run=_Run(handler), TimeoutExpired=TimeoutError),
            'upgrade_log': log, 'upgrade_status': status,
            '_tak58_s1_backup': lambda s1, say, kind='migration': '/var/lib/postgresql/x.dump',
            '_ssh_probe': ssh, '_tak58_s1_sql': sql,
            '_enable_server_one_db_tls': lambda *a, **k: (True, ['DB TLS: ok'], PEM),
            '_split_db_restore_after_db_package': restore or default_restore,
            '_scp_to_host': lambda *a, **k: (True, ''),
            'wait_for_unattended_upgrade_worker': lambda *a: None, 'wait_for_apt_lock': lambda *a: None,
            '_tak_upgrade_dpkg_configure_a': lambda *a, **k: True,
            '_tak_log_if_downgrade': lambda *a, **k: False,
            '_tak_upgrade_apt_install': lambda *a, **k: 0,
            '_tak_systemctl': lambda a: 'systemctl %s takserver' % a,
            '_tak_snapshot': lambda label, ulog: (True, {'db_dump': True}),
            '_tak_precheck_coreconfig': lambda *a, **k: True,     # ops #2776: the CoreConfig check has its own tests
            '_tak_downgrade_needs_dump': lambda name, snap: '',
            'load_settings': lambda: {}, 'save_settings': lambda s: None,
            '_read_priv': lambda p: '', '_read_coreconfig': lambda: '', '_write_priv': lambda *a, **k: None,
            '_coreconfig_db_tls_converge': lambda cc, *a: cc,
            '_fetch_db_password_from_server_one': lambda s1: ('', None),
            '_verify_server_one_db_password': lambda *a, **k: (True, ''),
            '_sanitize_coreconfig_name_entries': lambda: (False, ''),
            '_resync_ldap_credential_to_coreconfig': lambda: (False, ''),
            '_get_service_domain': lambda s, k: '', 'install_le_cert_on_8446': lambda *a, **k: True,
            '_get_authentik_env_content': lambda s: '', 'generate_caddyfile': lambda s: None,
            '_caddy_reload': lambda: None, '_verify_takserver_dpkg_ok': lambda ulog: True,
            '_broker_shim_env': lambda: {}, '_PG_REMOTE_PGSVC_SH': 'true',
        })
    n['os'] = types.SimpleNamespace(
        path=types.SimpleNamespace(exists=lambda p: True if p == '/opt/tak' else real(p),
                                   basename=os.path.basename, dirname=os.path.dirname,
                                   isfile=lambda p: False))
    n['time'].sleep = lambda s: n['time'].__dict__.__setitem__('now', n['time'].now + s)
    cfg = {'database': {'port': 5432, 'password': ''}}
    if fn.endswith('_rhel'):
        n[fn]('/tmp/takserver-core-5.8-RELEASE105.noarch.rpm',
              '/tmp/takserver-database-5.8-RELEASE105.noarch.rpm', {'host': 'db1'}, cfg)
    else:
        n[fn]('/tmp/takserver-core_5.8-RELEASE105_all.deb',
              '/tmp/takserver-database_5.8-RELEASE105_all.deb', {'host': 'db1'}, cfg)
    return events, status, '\n'.join(log)


@pytest.mark.parametrize('fn', TWO)
def test_update_puts_the_database_settings_back_after_the_package_and_before_tak_starts(fn):
    events, status, text = _update(fn)
    assert 'restore' in events, 'the update never restored the database settings: ' + text
    assert events.index('db-package') < events.index('restore') < events.index('tak-start')


@pytest.mark.parametrize('fn', TWO)
def test_update_that_leaves_tak_without_its_database_is_not_called_complete(fn):
    events, status, text = _update(fn, tak_connections='0/0')
    assert status['error'] is True and status['complete'] is False
    assert 'NOT connected' in text and 'two-server' not in text.lower().split('complete')[-1][:0]
    assert 'update complete' not in text


@pytest.mark.parametrize('fn', TWO)
def test_update_with_tak_connected_over_tls_completes(fn):
    events, status, text = _update(fn, tak_connections='4/4')
    assert status['complete'] is True and status['error'] is False, text
    assert 'ask-db' in events


# ── 2 and 3: the restore step itself ───────────────────────────────────────────────────────────

def _restore(cc='', saved_pem='', enable=None, core_ip='10.0.0.5', ka=('ok', 'APPLIED=60/applied')):
    written, saved, calls = [], [], []
    state = {'tak_deployment': {'mode': 'two_server', 'server_one': {'host': 'db1'},
                                'database': {'ssl_root_cert_pem': saved_pem} if saved_pem else {}}}

    def default_enable(s1, ip, db_password=None, remove_plaintext=False):
        calls.append(('tls', ip, remove_plaintext))
        return True, ['DB TLS: cert already present, ssl=on, hostssl %s/32 scram-sha-256 in pg_hba.' % ip], PEM

    n = _load(
        ['_split_db_restore_after_db_package'],
        extra={
            'load_settings': lambda: state, 'save_settings': lambda s: saved.append(json.loads(json.dumps(s))),
            '_get_tak_deployment_config': lambda s: s['tak_deployment'],
            '_resolve_core_ip': lambda s, c: core_ip,
            '_read_priv': lambda p: cc, '_write_priv': lambda p, t: written.append(t),
            '_enable_server_one_db_tls': enable or default_enable,
            '_coreconfig_db_tls_converge': lambda c, s=None: c.replace('OLDCERT', 'NEWCERT'),
            '_split_db_keepalives_converge': lambda s1: ka,
            'SPLIT_DB_KEEPALIVE_FIX_VERSION': 2,
        })
    log = []
    res = n['_split_db_restore_after_db_package']({'host': 'db1'}, {}, log.append)
    return res, calls, saved, written, '\n'.join(log)


def test_a_box_on_tls_gets_its_tls_step_and_keepalives_back():
    (expected, ok, ip), calls, saved, written, text = _restore(cc='<connection sslEnabled="true" sslMode="verify-full"/>',
                                                                saved_pem=PEM)
    assert expected is True and ok is True and ip == '10.0.0.5'
    assert calls == [('tls', '10.0.0.5', False)]          # restored, plaintext NOT removed yet
    assert 'keepalives are set' in text
    assert written == []                                   # same cert: CoreConfig untouched


def test_a_box_that_never_had_database_tls_is_not_switched_to_tls_by_an_update():
    (expected, ok, ip), calls, saved, written, text = _restore(cc='<connection/>', saved_pem='')
    assert expected is False and calls == []
    assert 'does not use database TLS yet' in text
    assert 'keepalives are set' in text                    # keepalives are fleet-uniform: always converged


def test_a_certificate_made_again_is_saved_and_coreconfig_is_restamped():
    def enable(s1, ip, db_password=None, remove_plaintext=False):
        return True, ['DB TLS: cert generated'], PEM2

    cc = '<connection sslEnabled="true" sslRootCert="OLDCERT"/>'
    (expected, ok, ip), calls, saved, written, text = _restore(cc=cc, saved_pem=PEM, enable=enable)
    assert ok is True
    assert saved and saved[-1]['tak_deployment']['database']['ssl_root_cert_pem'] == PEM2
    assert written and 'NEWCERT' in written[-1]


def test_a_failed_tls_restore_is_reported_and_keepalives_still_converge():
    def enable(s1, ip, db_password=None, remove_plaintext=False):
        return False, ['DB TLS: ssl did not report on after reload'], ''

    (expected, ok, ip), calls, saved, written, text = _restore(cc='sslEnabled="true"', saved_pem=PEM, enable=enable)
    assert expected is True and ok is False
    assert 'Could not put the database TLS back' in text and 'keepalives are set' in text


def test_an_unconfirmed_keepalive_setting_rearms_the_boot_retrofit():
    (expected, ok, ip), calls, saved, written, text = _restore(cc='', ka=('fail', ''))
    assert 'Could not confirm the database keepalive' in text
    assert saved and saved[-1]['split_db_keepalives_state'] == ''


# ── 5: the plaintext rule a package puts back ──────────────────────────────────────────────────

def _confirm(answers, tls_expected=True, tls_ok=True):
    calls, log = [], []
    it = iter(answers)

    def sql(s1, q, db='postgres', timeout=120):
        return next(it, answers[-1])

    def enable(s1, ip, db_password=None, remove_plaintext=False):
        calls.append(('tls', remove_plaintext))
        return True, ['DB TLS: removed 1 plaintext pg_hba line(s)'], PEM

    n = _load(['_split_db_confirm_tak_connected'],
              extra={'_tak58_s1_sql': sql, '_enable_server_one_db_tls': enable})
    n['time'].sleep = lambda s: None
    ok = n['_split_db_confirm_tak_connected']({'host': 'db1'}, log.append, tls_expected, tls_ok, '10.0.0.5',
                                              wait_s=30, step_s=15)
    return ok, calls, '\n'.join(log)


def test_waits_for_tak_to_reach_the_database_then_closes_the_plaintext_rule():
    ok, calls, text = _confirm(['0/0', '0/0', '3/3'])
    assert ok is True and calls == [('tls', True)]


def test_unencrypted_tak_connections_leave_the_plaintext_rule_alone():
    ok, calls, text = _confirm(['3/1'])
    assert ok is True and calls == [] and 'not encrypted' in text


def test_a_box_without_tls_is_never_touched_by_the_plaintext_cleanup():
    ok, calls, text = _confirm(['2/0'], tls_expected=False)
    assert ok is True and calls == []


def test_never_connected_returns_false_in_plain_words():
    ok, calls, text = _confirm(['0/0'])
    assert ok is False and calls == [] and 'NOT connected' in text and 'Step 0' in text
