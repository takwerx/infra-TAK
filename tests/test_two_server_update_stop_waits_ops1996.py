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
"""The two-server TAK Server update waits for TAK Server to stop (ops #1996).

TAK Server's unit allows 90 seconds to stop and uses all of them, then a SIGKILL, when it is
stopped soon after a restart (seen in ops #1992). Step 1 of both two-server updates (Ubuntu
.deb and Rocky/RHEL .rpm) ran `systemctl stop takserver` with `timeout=90`: the same 90 seconds,
so the stop could raise TimeoutExpired. The update then ended with a bare "timed out after 90
seconds" and TAK Server left stopped, and a stop that exited non-zero was not looked at at all.

Each test cuts the real function out of app.py and runs it with the system calls faked:

1. A stop that runs past its time limit, then ends (systemd kills it): the update goes on.
2. A stop that never ends: nothing is installed, TAK Server is started again, the message says so.
3. A stop that exits non-zero while TAK Server is still active: nothing is installed.
4. A quiet stop: unchanged, no warning.
5. After the stop, both updates end the leftover plugin-manager and retention JVMs before any package
   changes (ops #1981; the Rocky update did not), including after a stop that systemd ended with a kill
   (ops #2011: TAK 5.8 to 5.9 on Rocky 9, 2.5 minutes after the deploy).
"""

import subprocess
import types

import pytest

from test_takserver_update_paths_ops1336 import _Run, _load

FNS = ['run_takserver_upgrade_two_server', 'run_takserver_upgrade_two_server_rhel']


def _run(fn, stop='ok', states=('inactive',), start='ok', final_start='ok'):
    """Run one two-server update with faked calls.

    stop:   'ok'      `systemctl stop` returns 0
            'timeout' `systemctl stop` raises TimeoutExpired (the unit used its whole 90 seconds)
            'rc1'     `systemctl stop` returns 1
    start:  'ok'      `systemctl start` returns 0
            'timeout' `systemctl start` raises TimeoutExpired (the unit is still stopping, so the start waits)
    final_start: the start (Rocky: restart) at the very end, after the packages are in
            'ok'      returns 0
            'timeout' raises TimeoutExpired (the unit's own stop limit is 90 seconds; ops #1996, Rocky 9 pair)
            'rc1'     returns 1
    states: what `systemctl is-active takserver` prints, one per call; the last one repeats.
    """
    events, log = [], []
    status = {'running': True, 'complete': False, 'error': False}
    seen = {'n': 0}
    real_exists = __import__('os').path.exists

    def handler(cmd):
        c = cmd if isinstance(cmd, str) else ' '.join(cmd)
        if 'is-active takserver' in c or 'is-active' in c and 'takserver' in c:
            i = min(seen['n'], len(states) - 1)
            seen['n'] += 1
            return states[i]
        if 'stop takserver' in c:
            events.append('stop')
            if stop == 'timeout':
                raise subprocess.TimeoutExpired(c, 90)
            if stop == 'rc1':
                return 1, ''
            return ''
        if 'start takserver' in c:
            events.append('start')
            if 'install-core' in events and final_start == 'timeout':
                raise subprocess.TimeoutExpired(c, 240)
            if 'install-core' in events and final_start == 'rc1':
                return 1, ''
            if start == 'timeout':
                raise subprocess.TimeoutExpired(c, 120)
            return ''
        if c.startswith('dnf install -y') and 'takserver-core' in c:
            events.append('install-core')       # Rocky: the core rpm goes in through dnf
            return ''
        if c.startswith('rpm -qp --qf') or c.startswith('rpm -q --qf'):
            return '5.8-RELEASE105'
        return ''

    def ssh(cfg, cmd, timeout=15):
        if 'takserver-database' in cmd and ('dpkg-query' in cmd or 'rpm -q' in cmd):
            return True, '5.8-RELEASE105'
        if 'PG_OK' in cmd:
            return True, 'PG_OK'
        return True, ''

    def installed(*a, **k):
        events.append('install-core')
        return 0

    def dpkg(*a, **k):
        events.append('install-core')
        return True

    n = _load(
        ['_tak_release_key', '_tak_fmt_release', '_tak_remote_db_pkg_matches', '_tak_rpm_installed_matches',
         '_s1_db_apt_install_cmd', '_tak_stop_and_wait', '_tak_start_for_update',
         '_tak_s1_db_install', '_tak_s1_schema_step', fn],
        consts=('_TAK_RELEASE_RE',),
        extra={
            'subprocess': types.SimpleNamespace(run=_Run(handler), TimeoutExpired=subprocess.TimeoutExpired),
            'upgrade_log': log, 'upgrade_status': status,
            '_tak58_s1_backup': lambda s1, say, kind='migration': '/var/lib/postgresql/tak-pre-update-X.dump',
            '_ssh_probe': ssh, '_scp_to_host': lambda *a, **k: (True, ''),
            'wait_for_unattended_upgrade_worker': lambda *a: None, 'wait_for_apt_lock': lambda *a: None,
            '_tak_upgrade_dpkg_configure_a': dpkg,
            '_tak_log_if_downgrade': lambda *a, **k: False,
            '_tak_upgrade_apt_install': installed,
            '_tak_systemctl': lambda a: 'systemctl %s takserver' % a,
            # ops #1981: the end of the leftover plugin-manager and retention JVMs; here it only records that it ran
            '_tak_reap_aux_jvms': lambda *a, **k: events.append('reap') or {'killed': [], 'left': []},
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
            '_split_db_restore_after_db_package': lambda s1, cfg, ulog: (False, True, None),
            '_split_db_confirm_tak_connected': lambda *a, **k: True,
            'isfile': None,
        })
    n['os'] = types.SimpleNamespace(
        path=types.SimpleNamespace(exists=lambda p: True if p == '/opt/tak' else real_exists(p),
                                   basename=__import__('os').path.basename,
                                   dirname=__import__('os').path.dirname,
                                   isfile=lambda p: False))
    n['time'].sleep = lambda s: None
    cfg = {'database': {'port': 5432, 'password': ''}}
    if fn.endswith('_rhel'):
        n[fn]('/tmp/takserver-core-5.8-RELEASE105.noarch.rpm',
              '/tmp/takserver-database-5.8-RELEASE105.noarch.rpm', {'host': 'db1'}, cfg)
    else:
        n[fn]('/tmp/takserver-core_5.8-RELEASE105_all.deb',
              '/tmp/takserver-database_5.8-RELEASE105_all.deb', {'host': 'db1'}, cfg)
    return events, status, '\n'.join(log)


@pytest.mark.parametrize('fn', FNS)
def test_a_stop_that_uses_its_whole_limit_and_then_ends_does_not_end_the_update(fn):
    """The unit used its 90 seconds and systemd killed TAK Server: state goes deactivating, failed."""
    events, status, text = _run(fn, stop='timeout', states=('deactivating', 'deactivating', 'failed'))
    assert events.count('install-core') >= 1, text
    assert status['complete'] is True and status['error'] is False, text
    assert 'TAK Server stopped' in text and 'failed' in text


@pytest.mark.parametrize('fn', FNS)
def test_a_stop_that_never_ends_changes_nothing_and_starts_tak_server_again(fn):
    events, status, text = _run(fn, stop='timeout', states=('deactivating',))
    assert 'install-core' not in events, text
    assert status['error'] is True and status['complete'] is False
    assert events[-1] == 'start', events          # TAK Server is started again, not left down
    assert 'did not stop' in text and 'deactivating' in text
    assert 'nothing was changed' in text.lower()


@pytest.mark.parametrize('fn', FNS)
def test_a_stop_that_fails_while_tak_server_is_still_active_changes_nothing(fn):
    events, status, text = _run(fn, stop='rc1', states=('active',))
    assert 'install-core' not in events, text
    assert status['error'] is True and status['complete'] is False
    assert 'did not stop' in text and 'active' in text


@pytest.mark.parametrize('fn', FNS)
def test_a_quiet_stop_runs_the_update_as_before_with_no_warning(fn):
    events, status, text = _run(fn, stop='ok', states=('inactive',))
    assert status['complete'] is True and status['error'] is False, text
    assert '✓ TAK Server stopped' in text and 'did not return' not in text
    assert events.index('stop') < events.index('install-core')


@pytest.mark.parametrize('fn', FNS)
def test_a_start_that_waits_behind_the_stop_is_not_called_a_failure_to_start(fn):
    """The start is queued behind the unit's own stop; the command timing out does not cancel it."""
    events, status, text = _run(fn, stop='timeout', states=('deactivating',), start='timeout')
    assert 'install-core' not in events and status['error'] is True, text
    assert 'may still be starting' in text and 'Could not start' not in text


def test_ubuntu_update_still_ends_the_leftover_jvms_after_the_wait_ops1981():
    """ops #1981 ends the plugin-manager and retention JVMs after a stop. The wait added here must not drop it:
    the wait comes first (a stop that did not finish ends the update), then the reap, then Step 2."""
    import re
    src = open('app.py', encoding='utf-8').read()
    body = src[src.index('def run_takserver_upgrade_two_server('):]
    body = body[:body.index('Step 2/4')]
    assert body.index('_tak_stop_and_wait(') < body.index('_tak_reap_aux_jvms(ulog)')
    assert not re.search(r"subprocess\.run\(_sudo_wrap\(\['systemctl', 'stop', 'takserver'\]\)", body)


@pytest.mark.parametrize('fn', FNS)
def test_both_updates_end_the_leftover_jvms_after_the_stop_and_before_any_package_ops1981(fn):
    """The Rocky update had no reap after its stop. Order: stop, reap, then the core package."""
    events, status, text = _run(fn, stop='ok', states=('inactive',))
    assert status['complete'] is True, text
    assert events.index('stop') < events.index('reap') < events.index('install-core'), events


@pytest.mark.parametrize('fn', FNS)
def test_a_stop_ended_by_systemd_with_a_kill_still_gets_the_reap_before_any_package_ops2011(fn):
    """ops #2011: the stop used the unit's 90 seconds (TimeoutExpired), systemd killed it, the unit shows
    `failed` with no TAK process. The update goes on, and the leftover JVMs are still ended first."""
    events, status, text = _run(fn, stop='timeout', states=('deactivating', 'failed'))
    assert status['complete'] is True and status['error'] is False, text
    assert events.index('reap') < events.index('install-core'), events
    assert 'but TAK Server is now failed' in text


@pytest.mark.parametrize('fn', FNS)
def test_a_stop_that_never_ends_does_not_reap_or_install_ops1996(fn):
    events, status, text = _run(fn, stop='timeout', states=('deactivating',))
    assert 'reap' not in events and 'install-core' not in events, events


@pytest.mark.parametrize('fn', FNS)
def test_a_slow_last_start_does_not_end_a_finished_update_with_an_error_ops1996(fn):
    """Rocky 9 pair, stop killed by systemd: the packages were in and TAK Server came up, but the last
    `systemctl restart takserver` ran past its fixed 90 seconds and the update ended "Error: timed out"."""
    events, status, text = _run(fn, stop='timeout', states=('deactivating', 'failed'), final_start='timeout')
    assert events.count('install-core') >= 1, text
    assert status['complete'] is True and status['error'] is False, text
    assert 'did not return within' in text and 'bringing TAK Server up' in text
    assert 'Error:' not in text


@pytest.mark.parametrize('fn', FNS)
def test_a_last_start_that_exits_non_zero_is_written_to_the_log_and_the_checks_decide_ops1996(fn):
    events, status, text = _run(fn, stop='ok', states=('inactive',), final_start='rc1')
    assert 'The start command exited 1' in text
    assert status['complete'] is True, text      # the connection check after the wait is what fails or passes the update


@pytest.mark.parametrize('fn', FNS)
def test_a_quiet_last_start_writes_no_warning_ops1996(fn):
    events, status, text = _run(fn, stop='ok', states=('inactive',), final_start='ok')
    assert 'start command' not in text and status['complete'] is True, text
