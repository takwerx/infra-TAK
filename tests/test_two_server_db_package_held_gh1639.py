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
"""Two-server TAK Server update with takserver-database on apt hold (GH #1639).

Found while fixing GH #880 (takserver on hold stopped the same-major update with apt exit 100,
"Held packages were changed and -y was used without --allow-change-held-packages"). The
database package on Server One is installed over SSH with its own command, in two places:
step 3 of run_takserver_upgrade_two_server (Update TAK Server) and the Server One step of
run_takserver_58_two_server_migration. The Server One OS-upgrade job holds takserver-database and
keeps any hold it finds, so a hold that outlived a job would stop that install the same way. In the
update the core is already upgraded and TAK stopped when it happens.

Each test cuts the real function out of app.py and runs it. The command it sends to Server One is
then run in a REAL shell, with stub sudo / apt-get / apt-mark programs that behave like apt: a held
package without --allow-change-held-packages is refused with exit 100 and nothing changes; with
the flag apt clears the hold as it installs (measured on test12, 2026-10-11).
"""

import datetime
import os
import pathlib
import re
import shlex
import subprocess as sp
import types

import pytest

from tak59_stubs import merge_tak59

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
DB_DEB = 'takserver-database_5.8-RELEASE105_all.deb'


def _cut(name):
    """The function's source, or None when app.py has no such function."""
    m = re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M)
    return m.group(0) if m else None


def _load(names, extra=None, consts=()):
    n = {'os': os, 're': re, 'shlex': shlex, 'datetime': datetime.datetime,
         '_sudo_wrap': lambda a: a, 'print': lambda *a, **k: None}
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


# ── a Server One whose apt behaves like apt ───────────────────────────────────────────────────

_SUDO = '#!/bin/sh\nexec env "$@"\n'

_APT_GET = r'''#!/bin/sh
S="$STUBSTATE"
echo "apt-get $*" >> "$S/calls"
case " $* " in *" --allow-change-held-packages "*) flag=1 ;; *) flag=0 ;; esac
if [ "$(cat "$S/sel")" = hold ] && [ "$flag" = 0 ]; then
  echo "E: Held packages were changed and -y was used without --allow-change-held-packages"
  exit 100
fi
[ -n "$APT_KEEP_HOLD" ] || echo install > "$S/sel"          # apt clears the hold as it upgrades
if [ -n "$APT_FAIL" ]; then echo "E: simulated dpkg failure"; exit 100; fi
echo installed > "$S/installed"
echo "Setting up takserver-database"
exit 0
'''

_APT_MARK = r'''#!/bin/sh
S="$STUBSTATE"
echo "apt-mark $*" >> "$S/calls"
case "$1" in
  showhold) [ "$(cat "$S/sel")" = hold ] && echo takserver-database; [ -n "$OTHER_HOLD" ] && echo "$OTHER_HOLD"; exit 0 ;;
  hold) [ -n "$APTMARK_FAIL" ] && { echo "E: Permission denied"; exit 100; }
        echo hold > "$S/sel"; echo "$2 set on hold."; exit 0 ;;
  unhold) [ -n "$APTMARK_FAIL" ] && { echo "E: Permission denied"; exit 100; }
        echo install > "$S/sel"; echo "Canceled hold on $2."; exit 0 ;;
esac
exit 0
'''


class ServerOne:
    """Stub programs and state for one Server One. `run(cmd)` is what ssh would run there."""

    def __init__(self, tmp_path, held, apt_fail=False, aptmark_fail=False, other_hold='', keep_hold=False):
        self.dir = tmp_path / 'one'
        self.bin = self.dir / 'bin'
        self.bin.mkdir(parents=True)
        for name, body in (('sudo', _SUDO), ('apt-get', _APT_GET), ('apt-mark', _APT_MARK)):
            p = self.bin / name
            p.write_text(body)
            p.chmod(0o755)
        (self.dir / 'sel').write_text('hold' if held else 'install')
        (self.dir / 'calls').write_text('')
        self.env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}', STUBSTATE=str(self.dir),
                        APT_FAIL='1' if apt_fail else '', APTMARK_FAIL='1' if aptmark_fail else '', APT_KEEP_HOLD='1' if keep_hold else '',
                        OTHER_HOLD=other_hold)

    def run(self, cmd):
        r = sp.run(cmd, shell=True, capture_output=True, text=True, timeout=60, env=self.env)
        return r.returncode, (r.stdout or '') + (r.stderr or '')

    @property
    def selection(self):
        return (self.dir / 'sel').read_text().strip()

    @property
    def installed(self):
        return (self.dir / 'installed').exists()

    @property
    def calls(self):
        return (self.dir / 'calls').read_text().splitlines()


# ── the command itself ───────────────────────────────────────────────────────────────────────

def _cmd(name=DB_DEB):
    n = _load(['_s1_db_apt_install_cmd'])
    assert '_s1_db_apt_install_cmd' in n, 'app.py has no _s1_db_apt_install_cmd'
    return n['_s1_db_apt_install_cmd'](name)


def test_held_database_package_installs_and_the_hold_is_cleared(tmp_path):
    # ops #1877: the hold is no longer put back: the package comes from a file, nothing needs it
    s1 = ServerOne(tmp_path, held=True)
    rc, out = s1.run(_cmd())
    assert rc == 0, out
    assert s1.installed
    assert s1.selection == 'install'
    assert 'The apt hold on takserver-database is cleared' in out
    assert not [c for c in s1.calls if c.startswith('apt-mark hold')]
    assert any('--allow-change-held-packages' in c for c in s1.calls if c.startswith('apt-get'))


def test_database_package_not_on_hold_gets_no_hold(tmp_path):
    s1 = ServerOne(tmp_path, held=False)
    rc, out = s1.run(_cmd())
    assert rc == 0, out
    assert s1.installed and s1.selection == 'install'
    assert not [c for c in s1.calls if c.startswith('apt-mark hold')]
    assert 'apt hold' not in out


def test_a_hold_on_another_package_is_not_taken_for_a_hold_on_the_database_package(tmp_path):
    s1 = ServerOne(tmp_path, held=False, other_hold='takserver\ntakserver-database-extra')
    rc, out = s1.run(_cmd())
    assert rc == 0, out
    assert s1.selection == 'install'
    assert not [c for c in s1.calls if c.startswith('apt-mark hold')]


def test_the_hold_stays_when_the_install_fails_and_apts_exit_code_is_kept(tmp_path):
    s1 = ServerOne(tmp_path, held=True, apt_fail=True, keep_hold=True)
    rc, out = s1.run(_cmd())
    assert rc == 100, out                    # the caller's success test still sees apt's own result
    assert s1.selection == 'hold'            # a failed install changed nothing: the hold is left (ops #1877)
    assert 'simulated dpkg failure' in out and 'The apt hold on takserver-database is cleared' not in out
    assert not [c for c in s1.calls if c.startswith('apt-mark unhold')]


def test_a_clear_that_fails_is_said_and_does_not_fail_the_install(tmp_path):
    s1 = ServerOne(tmp_path, held=True, aptmark_fail=True, keep_hold=True)
    rc, out = s1.run(_cmd())
    assert rc == 0, out
    assert s1.installed
    assert 'Could not clear the apt hold on takserver-database' in out and 'sudo apt-mark unhold takserver-database' in out


def test_a_file_name_is_one_argument_never_shell_text(tmp_path):
    s1 = ServerOne(tmp_path, held=False)
    evil = 'takserver-database_5.8_all.deb; touch %s/pwned' % tmp_path
    rc, out = s1.run(_cmd(evil))
    assert not (tmp_path / 'pwned').exists()
    installs = [c for c in s1.calls if c.startswith('apt-get')]
    assert len(installs) == 1 and installs[0].endswith('./' + evil)


def test_the_script_runs_under_any_login_shell():
    cmd = _cmd()
    assert cmd.startswith('sh -c ')          # the SSH user's own shell only has to start sh


# ── the two real code paths send that command ────────────────────────────────────────────────

class _Run:
    def __init__(self, handler):
        self.handler = handler

    def __call__(self, cmd, *a, **kw):
        out = self.handler(cmd)
        rc, so = out if isinstance(out, tuple) else (0, out or '')
        return types.SimpleNamespace(returncode=rc, stdout=so, stderr='')


def _update(s1):
    """Run the real two-server Update (Ubuntu). Server One is the stub one above."""
    log, events = [], []
    status = {'running': True, 'complete': False, 'error': False}

    def handler(cmd):
        c = cmd if isinstance(cmd, str) else ' '.join(cmd)
        if 'is-active takserver' in c:
            return 'inactive'                       # ops #1996: the stop waits for systemd to say so
        if 'systemctl start takserver' in c:
            events.append('tak-start')
        return ''

    def ssh(cfg, cmd, timeout=15):
        if 'apt-get install' in cmd:
            events.append('db-package')
            rc, out = s1.run(cmd)
            return rc == 0, out
        if 'takserver-database' in cmd and ('dpkg-query' in cmd or 'rpm -q' in cmd):
            return True, '5.8-RELEASE105'
        if 'PG_OK' in cmd:
            return True, 'PG_OK'
        return True, ''

    n = _load(
        ['_tak_release_key', '_tak_fmt_release', '_tak_remote_db_pkg_matches', '_tak_rpm_installed_matches',
         '_split_db_confirm_tak_connected', '_s1_db_apt_install_cmd', '_tak_stop_and_wait', '_tak_start_for_update',
         '_tak_s1_db_install', '_tak_s1_schema_step',
         'run_takserver_upgrade_two_server'],
        consts=('_TAK_RELEASE_RE',),
        extra={
            'subprocess': types.SimpleNamespace(run=_Run(handler), TimeoutExpired=TimeoutError),
            'time': types.SimpleNamespace(time=lambda: 1000.0, sleep=lambda s: None),
            'upgrade_log': log, 'upgrade_status': status,
            '_tak58_s1_backup': lambda s1_, say, kind='migration': '/var/lib/postgresql/x.dump',
            '_ssh_probe': ssh, '_tak58_s1_sql': lambda *a, **k: '3/3',
            '_pg_ctl_cmd': lambda *a, **k: 'true', '_pg_isready_cmd': lambda *a, **k: 'true',
            '_enable_server_one_db_tls': lambda *a, **k: (True, [], ''),
            '_split_db_restore_after_db_package': lambda s1_, cfg, ulog: (True, True, '10.0.0.5'),
            '_scp_to_host': lambda *a, **k: (True, ''),
            'wait_for_unattended_upgrade_worker': lambda *a: None, 'wait_for_apt_lock': lambda *a: None,
            '_tak_upgrade_dpkg_configure_a': lambda *a, **k: True,
            '_tak_log_if_downgrade': lambda *a, **k: False,
            '_tak_upgrade_apt_install': lambda *a, **k: 0,
            '_tak_snapshot': lambda label, ulog: (True, {'db_dump': True}),
            '_tak_precheck_coreconfig': lambda *a, **k: True,     # ops #2776: the CoreConfig check has its own tests
            'load_settings': lambda: {}, 'save_settings': lambda s: None,
            '_read_priv': lambda p: '', '_read_coreconfig': lambda: '', '_write_priv': lambda *a, **k: None,
            '_coreconfig_db_tls_converge': lambda cc, *a: cc,
            '_fetch_db_password_from_server_one': lambda s1_: ('', None),
            '_verify_server_one_db_password': lambda *a, **k: (True, ''),
            '_sanitize_coreconfig_name_entries': lambda: (False, ''),
            '_resync_ldap_credential_to_coreconfig': lambda: (False, ''),
            '_get_service_domain': lambda s, k: '', 'install_le_cert_on_8446': lambda *a, **k: True,
            '_get_authentik_env_content': lambda s: '', 'generate_caddyfile': lambda s: None,
            '_caddy_reload': lambda: None, '_verify_takserver_dpkg_ok': lambda ulog: True,
        })
    real = os.path.exists
    n['os'] = types.SimpleNamespace(
        path=types.SimpleNamespace(exists=lambda p: True if p == '/opt/tak' else real(p),
                                   basename=os.path.basename, dirname=os.path.dirname,
                                   isfile=lambda p: False))
    n['run_takserver_upgrade_two_server'](
        '/tmp/takserver-core_5.8-RELEASE105_all.deb', '/tmp/' + DB_DEB,
        {'host': 'db1'}, {'database': {'port': 5432, 'password': ''}})
    return events, status, '\n'.join(log)


def test_update_with_the_database_package_on_hold_completes_and_clears_the_hold(tmp_path):
    s1 = ServerOne(tmp_path, held=True)
    events, status, text = _update(s1)
    assert status['complete'] is True and status['error'] is False, text
    assert s1.installed and s1.selection == 'install'
    assert 'tak-start' in events and events.index('db-package') < events.index('tak-start')
    assert 'Held packages were changed' not in text


def test_update_with_the_database_package_not_on_hold_is_unchanged(tmp_path):
    s1 = ServerOne(tmp_path, held=False)
    events, status, text = _update(s1)
    assert status['complete'] is True, text
    assert s1.installed and s1.selection == 'install'
    assert not [c for c in s1.calls if c.startswith('apt-mark hold')]


def _migration(s1):
    """Run the real 5.7 to 5.8 two-server migration as far as the Server One database package."""
    log, order = [], []
    status = {'running': True, 'complete': False, 'error': False}

    def handler(cmd):
        c = cmd if isinstance(cmd, str) else ' '.join(cmd)
        if 'dpkg-query' in c or 'rpm -q --qf' in c:
            return '5.8-RELEASE105'
        return ''

    def ssh(cfg, cmd, timeout=15):
        if 'apt-get install' in cmd:
            order.append('db-package')
            rc, out = s1.run(cmd)
            return True, out + '\nRC=%d' % rc     # the migration reads the output, not the exit code
        return True, ''

    def upgrade_db(s1_, say):
        order.append('upgrade-db')
        raise RuntimeError('stop here: the package step is what this test is about')

    n = _load(
        ['_tak_artifact_version', '_s1_db_apt_install_cmd', 'run_takserver_58_two_server_migration'],
        consts=('_TAK_VER_RE',),
        extra={
            'subprocess': types.SimpleNamespace(run=_Run(handler)),
            'time': types.SimpleNamespace(time=lambda: 1000.0, sleep=lambda s: None),
            'upgrade_log': log, 'upgrade_status': status, 'TAK_PG_MAJOR': 18,
            '_distro_family': lambda: 'debian',
            '_tak58_s1_preflight': lambda s1_, say: (True, {'already': False}),
            '_tak58_s1_backup': lambda s1_, say, kind='migration': '/var/lib/postgresql/x.dump',
            '_tak58_s1_sql': lambda *a, **k: '5',
            '_scp_to_host': lambda *a, **k: (True, ''), '_ssh_probe': ssh,
            '_tak58_s1_run_upgrade_db': upgrade_db,
        })
    n['run_takserver_58_two_server_migration'](
        '/tmp/takserver-core_5.8-RELEASE105_all.deb', '/tmp/' + DB_DEB, {'host': 'db1'}, {})
    return order, '\n'.join(log)


def test_migration_with_the_database_package_on_hold_installs_it_and_clears_the_hold(tmp_path):
    s1 = ServerOne(tmp_path, held=True)
    order, text = _migration(s1)
    assert order[:2] == ['db-package', 'upgrade-db'], text
    assert s1.installed and s1.selection == 'install'
    assert 'Held packages were changed' not in text and 'RC=0' in text


def test_migration_with_the_database_package_not_on_hold_adds_no_hold(tmp_path):
    s1 = ServerOne(tmp_path, held=False)
    order, text = _migration(s1)
    assert order[:2] == ['db-package', 'upgrade-db'], text
    assert s1.installed and s1.selection == 'install'
    assert not [c for c in s1.calls if c.startswith('apt-mark hold')]


# ── nothing else moved ───────────────────────────────────────────────────────────────────────

def test_no_other_database_install_site_lost_its_flags():
    # fresh Server One deploy is a new box (no hold) and keeps its plain install; the RHEL paths are dnf
    assert "apt-get install -y ./{db_pkg_name}" in APP
    assert 'dnf -y install ./{shlex.quote(db_name)}' in APP
    body = _cut('_s1_db_apt_install_cmd')
    assert '--allow-downgrades' in body and '--allow-change-held-packages' in body
