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
"""Server One opens its database port for every address it sees the core arrive from (ops #2216).

Found on a Rocky 9 two-server pair: the console was configured with its public address, but
Server One (same LAN) saw it arrive from its LAN address. The deploy wrote pg_hba for both
addresses but opened the firewalld DB port only for the configured one, so the preflight
said "CLOSED" and blamed "PostgreSQL not installed". The shell here runs for real under
`sh` against the fake ufw / firewalld / ss / rpm tools of the ops #630 tests.
"""

import subprocess

import pytest

from test_remote_firewall_active_ops630 import Box, _ns, _write

CONFIGURED = '198.51.100.20'   # Settings → Server IP (what the console is configured with)
LAN = '10.10.10.200'           # what Server One really sees ($SSH_CLIENT)


def _probe_with_src(box, src, calls):
    """_ssh_probe stand-in: the SRC probe answers like sshd's $SSH_CLIENT, firewall/ufw
    commands run on the fake box, everything else succeeds."""
    def ssh_probe(s1, cmd, timeout=15):
        calls.append(cmd)
        if 'echo "SRC=' in cmd:
            return (True, f'SRC={src}\n') if src is not None else (False, '')
        if 'firewall-cmd' in cmd or 'sudo ufw allow 22/tcp' in cmd:
            return box.run(cmd)
        if 'information_schema.tables' in cmd:
            return True, '1\n60'
        if 'pg_roles' in cmd or 'pg_database' in cmd:
            return True, '1\n1'
        if 'grep -ci postgres' in cmd:
            return True, '5'
        return True, 'ACTIVE=active PG_OK REPO_DONE EPEL_OK'
    return ssh_probe


def _names():
    return ('_valid_core_ip', '_server_one_core_ips', '_server_one_firewalld_db_rules')


def _rhel_ns(box, src, calls):
    return _ns(_names() + ('_setup_server_one_rhel',),
               ipaddress=__import__('ipaddress'),
               _ssh_probe=_probe_with_src(box, src, calls),
               _PG_REMOTE_PGDATA_SH='PGDATA=/var/lib/pgsql/18/data',
               _PG_REMOTE_PGSVC_SH='PGSVC=postgresql-18', _pg_keepalive_sh=lambda p: 'true',
               TAK_PG_MAJOR=18, _scp_to_host=lambda *a, **k: (True, ''),
               _fetch_db_password_from_server_one=lambda s1: ('pw', ''),
               _verify_server_one_db_password=lambda *a, **k: (True, ''),
               _server_one_tls_step=lambda *a, **k: 'PEM')


def _rich(ip, port=5432):
    return f"firewall-cmd --permanent --add-rich-rule=rule family='ipv4' source address='{ip}' port protocol='tcp' port='{port}' accept"


def _fwd_rules(box):
    out = []
    for c in box.calls():
        if c.startswith('firewall-cmd --permanent --add-rich-rule'):
            out.append(c)
    return out


# ── 1. the address list ────────────────────────────────────────────────────────────

def _ips(src, ok=True, configured=CONFIGURED):
    ns = _ns(_names(), ipaddress=__import__('ipaddress'),
             _ssh_probe=lambda s1, cmd, timeout=15: (ok, f'SRC={src}\n' if src is not None else ''))
    return ns['_server_one_core_ips']({'host': 'db'}, configured)


def test_core_ips_has_the_address_server_one_sees_and_the_configured_one():
    assert _ips(LAN) == [LAN, CONFIGURED]


def test_core_ips_same_address_once():
    assert _ips(CONFIGURED) == [CONFIGURED]


@pytest.mark.parametrize('bad', ['', 'not-an-ip', '1.2.3.4;rm -rf /', '10.0.0.1 && id', '::1'])
def test_core_ips_ignores_a_source_that_is_not_an_ipv4(bad):
    assert _ips(bad) == [CONFIGURED]


def test_core_ips_probe_failure_keeps_the_configured_address():
    assert _ips(LAN, ok=False) == [CONFIGURED]


# ── 2. Rocky / firewalld ───────────────────────────────────────────────────────────

def test_rocky_db_port_is_opened_for_the_address_server_one_sees(tmp_path):
    """dev: one rich rule, for the configured address only → 'No route to host' from the core."""
    box = Box(tmp_path, have=('firewall-cmd',), rhel=True, fwd_running=True)
    calls = []
    ns = _rhel_ns(box, LAN, calls)
    res = ns['_setup_server_one_rhel']({'host': 'db', 'ssh_port': 22}, CONFIGURED, 5432)
    assert res[0] is True, res[1]
    rules = _fwd_rules(box)
    assert _rich(LAN) in rules
    assert _rich(CONFIGURED) in rules


def test_rocky_same_address_gets_a_single_rule(tmp_path):
    box = Box(tmp_path, have=('firewall-cmd',), rhel=True, fwd_running=True)
    ns = _rhel_ns(box, CONFIGURED, [])
    res = ns['_setup_server_one_rhel']({'host': 'db', 'ssh_port': 22}, CONFIGURED, 5432)
    assert res[0] is True, res[1]
    assert _fwd_rules(box) == [_rich(CONFIGURED)]


def test_rocky_no_ssh_source_still_opens_the_configured_address(tmp_path):
    box = Box(tmp_path, have=('firewall-cmd',), rhel=True, fwd_running=True)
    ns = _rhel_ns(box, None, [])
    res = ns['_setup_server_one_rhel']({'host': 'db', 'ssh_port': 22}, CONFIGURED, 5432)
    assert res[0] is True, res[1]
    assert _fwd_rules(box) == [_rich(CONFIGURED)]


def test_rocky_custom_db_port_is_used_for_both_addresses(tmp_path):
    box = Box(tmp_path, have=('firewall-cmd',), rhel=True, fwd_running=True)
    ns = _rhel_ns(box, LAN, [])
    res = ns['_setup_server_one_rhel']({'host': 'db', 'ssh_port': 22}, CONFIGURED, 5433)
    assert res[0] is True, res[1]
    assert _rich(LAN, 5433) in _fwd_rules(box) and _rich(CONFIGURED, 5433) in _fwd_rules(box)


# ── 3. Ubuntu / ufw ────────────────────────────────────────────────────────────────

def test_ubuntu_db_port_is_allowed_for_the_address_server_one_sees(tmp_path):
    box = Box(tmp_path, have=('ufw',), ufw_active=True)
    calls = []
    probe = _probe_with_src(box, LAN, calls)
    ns = _ns(_names() + ('_setup_server_one',), ipaddress=__import__('ipaddress'),
             _ssh_probe=probe, _PG_CTL_SH='', _pg_keepalive_sh=lambda p: 'true',
             _pg_ctl_cmd=lambda *a, **k: 'true', TAK_PG_MAJOR=18,
             _PGDG_REMOTE_SETUP_SH='', _server_one_tls_step=lambda *a, **k: 'PEM',
             _fetch_db_password_from_server_one=lambda s1: ('pw', ''),
             _verify_server_one_db_password=lambda *a, **k: (True, ''),
             _scp_to_host=lambda *a, **k: (True, ''), _setup_server_one_rhel=None)
    # The distro probe must say Debian; the ufw step runs on the fake box.
    orig = ns['_ssh_probe']
    ns['_ssh_probe'] = lambda s1, cmd, timeout=15: (True, 'ubuntu debian') if 'os-release' in cmd else orig(s1, cmd, timeout)
    ns['_setup_server_one']({'host': 'db'}, CONFIGURED, 5432)
    rules = box.ufw_rules()
    assert f'allow from {LAN} to any port 5432 proto tcp' in rules
    assert f'allow from {CONFIGURED} to any port 5432 proto tcp' in rules
    assert box.ufw_verdict(LAN, 5432) == 'allow'
    assert box.ufw_verdict('192.0.2.99', 5432) == 'deny'


# ── 4. the preflight text ──────────────────────────────────────────────────────────

_SS = '#!/bin/sh\necho "LISTEN 0 244 0.0.0.0:5432 0.0.0.0:* users:((\\"postgres\\",pid=1,fd=5))"\n'
_RPM = '#!/bin/sh\necho "postgresql18-server-18.1-1PGDG.rhel9.x86_64"\n'
_FWC = '#!/bin/sh\n[ "$1" = "--list-rich-rules" ] && echo "rule family=\\"ipv4\\" source address=\\"198.51.100.20\\" port port=\\"5432\\" protocol=\\"tcp\\" accept"\nexit 0\n'


def _diag(tmp_path, tools):
    """Run the diagnosis on a fake box that has only `tools` (name → script)."""
    b = tmp_path / 'bin'
    b.mkdir()
    _write(b / 'sudo', '#!/bin/sh\nexec "$@"\n')
    for name, text in tools.items():
        _write(b / name, text)
    ns = _ns(('_server_one_db_diag_cmd',))
    # /usr/bin:/bin supplies grep and head, but must not supply dpkg, rpm, psql, ss.
    r = subprocess.run(['sh', '-c', ns['_server_one_db_diag_cmd'](5432)],
                       env={'PATH': f'{b}:/usr/bin:/bin'}, capture_output=True, text=True, timeout=20)
    return r.stdout


@pytest.fixture
def _no_system_pkg_tools():
    import shutil
    for t in ('dpkg', 'rpm', 'psql', 'ss', 'ufw', 'firewall-cmd'):
        if shutil.which(t, path='/usr/bin:/bin'):
            pytest.skip(f'{t} exists in /usr/bin or /bin here; the fake box cannot hide it')


def test_diag_on_rocky_with_postgres_listening_does_not_say_not_installed(tmp_path, _no_system_pkg_tools):
    """dev ran dpkg only: on Rocky the count was 0 → 'PostgreSQL not installed' (wrong)."""
    out = _diag(tmp_path, {'ss': _SS, 'rpm': _RPM, 'firewall-cmd': _FWC})
    assert 'not installed' not in out
    assert 'PostgreSQL is listening' in out
    assert 'firewalld:' in out and "198.51.100.20" in out
    assert 'firewall on Server One' in out


def test_diag_not_installed_is_still_said_when_it_is_true(tmp_path, _no_system_pkg_tools):
    out = _diag(tmp_path, {})
    assert 'PostgreSQL not installed on Server One' in out


def test_diag_installed_but_stopped(tmp_path, _no_system_pkg_tools):
    out = _diag(tmp_path, {'rpm': _RPM})
    assert 'installed but not listening on port 5432' in out
