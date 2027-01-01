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
"""ops #2842: a remote CloudTAK's map (5000) and tiles (5002) ports are on the port lock list
with a domain and without one.

- The list `_remote_cloudtak_guard_ports` returns holds 5000 and 5002 for every domain setting.
- The script the guard installs on the remote host locks both ports in DOCKER-USER, in the raw
  table and on IPv6, for the console and the other module hosts only.
- A host that an older version left with the short list gets both ports locked on the next run.
- With no domain the guard tells the operator what the box needs. With a domain it says nothing
  more than before.
- No message tells the operator to open port 5000 on the remote host.
The helpers and the guard script run for real (fake SSH, fake iptables).
"""

import ast
import base64
import ipaddress
import os
import pathlib
import re
import socket
import subprocess
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import app_ns  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

_CONSTS = ('_PORT_GUARD_NAME_RE', '_DOCKER_NOT_BRIDGE_SH', 'REMOTE_CLOUDTAK_GUARD_PORTS',
           '_REMOTE_MODULE_DEPLOYMENT_KEYS', 'SERVICE_DOMAIN_DEFAULTS',
           'CLOUDTAK_REMOTE_GOLIVE_KEY', 'CLOUDTAK_WEBRTC_LOOPBACK_PORT')
_FUNCS = ('_docker_port_guard_files', '_remote_docker_port_guard', '_remote_module_peer_ips',
          '_remote_cloudtak_port_guard', '_remote_cloudtak_guard_ports', '_get_service_domain',
          '_cloudtak_webrtc_remote_video', '_cloudtak_deploy_domain_problem')

NO_DOMAIN = {}
ONE_NAME_OF_THREE = {'cloudtak_map_domain': 'map.example.org'}
MAIN_NAME = {'fqdn': 'example.org'}
THREE_NAMES = {'cloudtak_map_domain': 'map.example.org', 'cloudtak_tiles_domain': 'tiles.example.org',
               'cloudtak_video_domain': 'video.example.org'}
REMOTE = {'cloudtak_deployment': {'target_mode': 'remote', 'remote': {'host': '192.0.2.70'}},
          'takportal_deployment': {'target_mode': 'remote', 'remote': {'host': '192.0.2.60'}}}


def _ns(module_run=None, server_ip='198.51.100.7'):
    # The shared loader (tests/app_ns.py, ops #2816) takes the helpers and constants from app.py.
    # The names below are stubs (no SSH, no settings file); a stub always wins.
    stubs = {'re': re, 'ipaddress': ipaddress, 'socket': socket, '_b64': base64, 'os': os,
             '_module_run': module_run or (lambda *a, **k: (True, '')),
             '_fedhub_caddy_source_ip': lambda s: server_ip,
             '_get_module_deployment_config': lambda s, k: {
                 'target_mode': (s.get(k) or {}).get('target_mode', 'local'),
                 'remote': {'host': ((s.get(k) or {}).get('remote') or {}).get('host', '')}},
             '_get_cloudtak_deployment_config': lambda s: {
                 'target_mode': (s.get('cloudtak_deployment') or {}).get('target_mode', 'local'),
                 'remote': {'host': ((s.get('cloudtak_deployment') or {}).get('remote') or {}).get('host', '')}}}
    try:
        ns = app_ns.load(*(_FUNCS + _CONSTS), **stubs)
    except (KeyError, NameError) as exc:
        raise AssertionError(f'ops #2842 helper missing from app.py: {exc}')
    missing = [n for n in _FUNCS + _CONSTS if n not in ns]
    assert not missing, f'ops #2842 helpers missing from app.py: {missing}'
    return ns


def _func_src(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found in app.py')


def _fake_remote(sent, guard_ok=True):
    def run(cfg, cmd, timeout=120, log_fn=None):
        sent.append(cmd)
        if cmd.startswith('echo "SSHSRC'):
            return True, 'SSHSRC 10.0.0.9'
        return (True, 'GUARD_OK had=yes') if guard_ok else (False, 'iptables: not found')
    return run


def _installed_script(install_cmd):
    return base64.b64decode(
        re.search(r'echo (\S+) \| base64 -d \| \$S tee /usr/local/sbin/', install_cmd).group(1)).decode()


def _guard(settings, guard_ok=True, target_mode='remote'):
    """Run the real remote CloudTAK guard against a fake host. -> (ok, script or '', log lines)."""
    sent, log = [], []
    ok, _first = _ns(_fake_remote(sent, guard_ok))['_remote_cloudtak_port_guard'](
        {'target_mode': target_mode}, {**REMOTE, **settings}, log_fn=log.append)
    installs = [c for c in sent if '/usr/local/sbin/infratak-port-guard-cloudtak' in c]
    return ok, (_installed_script(installs[-1]) if installs else ''), log


# ── the list ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('settings', [NO_DOMAIN, ONE_NAME_OF_THREE, MAIN_NAME, THREE_NAMES],
                         ids=['no-domain', 'one-name-of-three', 'main-name', 'three-names'])
def test_map_and_tiles_ports_are_on_the_lock_list_for_every_domain_setting(settings):
    ns = _ns()
    ports = ns['_remote_cloudtak_guard_ports'](settings)
    assert 5000 in ports and 5002 in ports, ports
    assert set(ns['REMOTE_CLOUDTAK_GUARD_PORTS']) <= set(ports), 'no port of the base list may be left out'


def test_base_list_holds_the_map_and_tiles_ports():
    ports = _ns()['REMOTE_CLOUDTAK_GUARD_PORTS']
    assert 5000 in ports and 5002 in ports


# ── the script the remote host gets ──────────────────────────────────────────

@pytest.mark.parametrize('settings', [NO_DOMAIN, ONE_NAME_OF_THREE, MAIN_NAME, THREE_NAMES],
                         ids=['no-domain', 'one-name-of-three', 'main-name', 'three-names'])
def test_installed_script_locks_map_and_tiles_in_every_table(settings):
    ok, script, _log = _guard(settings)
    assert ok
    for p in (5000, 5002):
        assert f'--ctorigdstport {p} --ctdir ORIGINAL -j "$C"' in script, f'DOCKER-USER jump for {p}'
        assert re.search(rf'iptables -w -t raw -C PREROUTING [^\n]*--dport {p}\b[^\n]* -j "\$CR"', script), \
            f'raw table jump for {p}'
        assert re.search(rf'ip6tables -w [^\n]*--dport {p}\b', script), f'IPv6 rule for {p}'
    # only the console (SSH source, Settings > Server IP) and the other module host get in
    allowed = set(re.findall(r'-s (\d+\.\d+\.\d+\.\d+) -j RETURN', script))
    assert allowed == {'10.0.0.9', '198.51.100.7', '192.0.2.60'}, allowed


# A fake iptables that keeps DOCKER-USER as `-A DOCKER-USER <spec>` lines (the way `iptables -S`
# prints them) and supports -C / -I / -D on it. Other chains and tables are accepted.
_FAKE_IPTABLES = r'''#!/bin/sh
[ "$1" = "-w" ] && shift
if [ "$1" = "-t" ]; then exit 0; fi
op="$1"; chain="$2"; shift 2
touch "$STATE"
if [ "$chain" != "DOCKER-USER" ]; then exit 0; fi
spec="$*"
case "$op" in
  -S) echo "-N DOCKER-USER"; cat "$STATE";;
  -C) grep -qxF -- "-A DOCKER-USER $spec" "$STATE";;
  -I) { echo "-A DOCKER-USER $spec"; cat "$STATE"; } > "$STATE.new" && mv "$STATE.new" "$STATE";;
  -D) awk -v l="-A DOCKER-USER $spec" '!d && $0 == l { d = 1; next } { print }' "$STATE" > "$STATE.new" \
        && cmp -s "$STATE" "$STATE.new" && exit 1; mv "$STATE.new" "$STATE";;
  -N) exit 0;;
esac
'''


def _locked_ports(tmp_path, script_text):
    """Run a guard script against the fake iptables. -> sorted ports that jump to the CloudTAK chain."""
    fake = tmp_path / 'bin' / 'iptables'
    if not fake.exists():
        fake.parent.mkdir()
        fake.write_text(_FAKE_IPTABLES)
        fake.chmod(0o755)
    state = tmp_path / 'docker-user'
    script = tmp_path / 'guard.sh'
    # the IPv4 DOCKER-USER rules are the subject: no IPv6 marker, none of this host's interfaces
    script.write_text(script_text.replace('/proc/net/if_inet6', str(tmp_path / 'no-ipv6'))
                      .replace('/sys/class/net', str(tmp_path / 'no-net')))
    env = {**os.environ, 'PATH': f'{fake.parent}:/usr/bin:/bin', 'STATE': str(state)}
    r = subprocess.run(['sh', str(script)], env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return sorted(int(re.search(r'--ctorigdstport (\d+)', ln).group(1))
                  for ln in state.read_text().splitlines() if ln.endswith('-j INFRATAK-CLOUDTAK'))


def test_host_with_the_older_short_list_gets_map_and_tiles_locked_on_the_next_run(tmp_path):
    ns = _ns()
    base = list(ns['REMOTE_CLOUDTAK_GUARD_PORTS'])
    # what a no-domain remote host held before this change: the list without 5000 and 5002
    older = [p for p in base if p not in (5000, 5002)]
    older_script = ns['_docker_port_guard_files']('cloudtak', older, ['203.0.113.10'])[0]
    before = _locked_ports(tmp_path, older_script)
    assert 5000 not in before and 5002 not in before
    # the next guard run (console start after Update Now, Update config, CloudTAK Update), still no domain
    ok, script, _log = _guard(NO_DOMAIN)
    assert ok
    after = _locked_ports(tmp_path, script)
    assert 5000 in after and 5002 in after, after
    assert after == sorted(base), 'every port of the list locked, once each'


# ── what the operator is told ────────────────────────────────────────────────

@pytest.mark.parametrize('settings', [NO_DOMAIN, ONE_NAME_OF_THREE], ids=['no-domain', 'one-name-of-three'])
def test_no_domain_box_is_told_what_it_needs(settings):
    ok, _script, log = _guard(settings)
    assert ok
    text = '\n'.join(log)
    assert 'no web address' in text and 'no domain' in text
    assert 'Caddy SSL page' in text and 'Update config' in text
    assert 'https://map.<your domain>' in text


@pytest.mark.parametrize('settings', [MAIN_NAME, THREE_NAMES], ids=['main-name', 'three-names'])
def test_box_with_a_domain_gets_no_extra_line(settings):
    ok, _script, log = _guard(settings)
    assert ok
    assert len(log) == 1 and 'locked to the console' in log[0], log
    assert '5000/5002' in log[0]


def test_failed_lock_reports_the_failure_and_not_the_domain_note():
    ok, _script, log = _guard(NO_DOMAIN, guard_ok=False)
    assert not ok
    assert any('Could not lock port' in ln for ln in log), log
    assert not any('no web address' in ln for ln in log), log


def test_local_cloudtak_is_untouched():
    ok, script, log = _guard(NO_DOMAIN, target_mode='local')
    assert ok and script == '' and log == []


def test_no_message_sends_the_operator_to_port_5000_on_the_remote_host():
    src = _func_src('run_cloudtak_deploy')
    remote = src[src.index("if target_mode == 'remote':"):src.index("# ops #360: stop before installing anything")]
    assert 'direct URL on port 5000' not in remote
    assert 'CloudTAK has no web address until a domain is set' in remote
