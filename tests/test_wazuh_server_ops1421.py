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
"""ops #1421, phase 2a: the Wazuh SERVER broker op `wazuh_server` (Security approval ops #1422,
Nov 28, 2026: Q1 to Q6, G1 to G6).

Every test fails on the base branch (there is no `wazuh_server` op there). What only a real box
can show (the containers start with these caps, ports 1514 and 1515 refuse an unlisted address,
the indexer goes read-only at the disk line, a reboot brings the containers back) is in the PR's
box-test list, not here.
"""

import importlib.util
import os
import pathlib
import re
import shutil
import time
import types

import pytest
import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _load('takwerx_broker_ops1421_server', 'broker/takwerx_broker.py')
HAS_OPENSSL = shutil.which('openssl') is not None

# What Docker Hub's manifest lists said on Dec 1, 2026. A pin that moves must be a reviewed change.
DIGESTS = {
    'manager': 'sha256:f7886406c49da4aa4fe3636f3e9e2d564c8b97c45e72c28d6c73f011114a2290',
    'indexer': 'sha256:0f2510adb97bd9fb7032138728c4cb71bc296824f6f399a7fd3412ff37b5dfcf',
    'dashboard': 'sha256:c4e3395ac49013d4d948ddbe90614927e6753462a6796c7deda393af94c3caf8',
}
DEFAULTS = ('admin', 'SecretPassword', 'kibanaserver', 'wazuh', 'wazuh-wui', 'MyS3cr37P450r.*-')


# ── fixed constants: images, ports, no privileges ────────────────────────────────

def test_the_three_images_are_pinned_by_version_and_digest():
    assert B.WSRV_VERSION == '4.14.12'
    for k, d in DIGESTS.items():
        assert B.WSRV_IMAGES[k].endswith(f':4.14.12@{d}')


def _compose():
    return yaml.safe_load(B._wsrv_compose_text())


def test_no_container_is_privileged_and_each_one_drops_every_capability_first():
    svcs = _compose()['services']
    assert set(svcs) == {'wazuh.indexer', 'wazuh.manager', 'wazuh.dashboard'}
    for name, s in svcs.items():
        assert not s.get('privileged'), name
        assert s.get('network_mode') is None and s.get('pid') is None and s.get('ipc') is None, name
        assert s['cap_drop'] == ['ALL'], name
        assert 'no-new-privileges:true' in s['security_opt'], name
        assert s.get('mem_limit') and s.get('cpus'), f'{name} has no memory or CPU limit'
        assert 'SYS_ADMIN' not in s.get('cap_add', []) and 'NET_ADMIN' not in s.get('cap_add', []), name
        # the three images come from one pinned table
        assert '@sha256:' in s['image'], name
    # box test, Dec 2, 2026: these two start with no capability at all; the manager needs exactly seven
    # (Security W3, Dec 3: FSETID and NET_BIND_SERVICE are dropped: removing them broke nothing we could name)
    assert 'cap_add' not in svcs['wazuh.indexer'] and 'cap_add' not in svcs['wazuh.dashboard']
    assert sorted(svcs['wazuh.manager']['cap_add']) == sorted(
        ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'KILL', 'SETGID', 'SETUID', 'SYS_CHROOT'])
    assert 'FSETID' not in svcs['wazuh.manager']['cap_add'] and 'NET_BIND_SERVICE' not in svcs['wazuh.manager']['cap_add']


def test_no_host_path_except_this_modules_own_folder_and_never_the_docker_socket():
    text = B._wsrv_compose_text()
    assert 'docker.sock' not in text
    for s in _compose()['services'].values():
        for v in s.get('volumes', []):
            src = v.split(':')[0]
            if src.startswith('/'):
                assert src.startswith(B.WSRV_HOME + '/'), v
                assert '..' not in src


def test_only_1514_and_1515_reach_the_host_and_the_dashboard_listens_on_loopback_only():
    published = []
    for name, s in _compose()['services'].items():
        for p in s.get('ports', []):
            published.append((name, p))
    flat = [p for _, p in published]
    assert sorted(flat) == ['0.0.0.0:1514:1514/tcp', '0.0.0.0:1515:1515/tcp', '127.0.0.1:5601:5601/tcp']
    text = B._wsrv_compose_text()
    for never in ('9200:', '55000:', '514:514', '"443:'):
        assert never not in text


def test_no_password_in_the_compose_file_or_the_environment_lines():
    text = B._wsrv_compose_text()
    low = text.lower()
    for word in ('password', 'secretpassword', 'wazuh-wui', 'kibanaserver'):
        assert word not in low, word
    assert 'env_file' not in low, 'docker inspect shows env_file values; use the mounted file and the wrapper'
    svcs = _compose()['services']
    for n in ('wazuh.manager', 'wazuh.dashboard'):
        assert svcs[n]['entrypoint'][:2] == ['/bin/bash', '-c'] and '/run/infratak/env' in svcs[n]['entrypoint'][2]
        assert any(v.endswith(':/run/infratak/env:ro') for v in svcs[n]['volumes'])
    for s in _compose()['services'].values():
        env = s.get('environment') or {}
        assert not [k for k in env if 'PASSWORD' in k.upper() or 'PASS' in k.upper() or 'KEY' == k.upper()]


def test_the_indexer_config_turns_the_disk_watermarks_on_with_absolute_numbers():
    cfg = yaml.safe_load(B._wsrv_opensearch_yml())
    assert cfg['cluster.routing.allocation.disk.threshold_enabled'] is True
    assert cfg['cluster.routing.allocation.disk.watermark.flood_stage'] == '10gb'
    assert cfg['cluster.routing.allocation.disk.watermark.high'] == '15gb'
    assert cfg['cluster.routing.allocation.disk.watermark.low'] == '20gb'
    assert cfg['plugins.security.allow_default_init_securityindex'] is True
    # OpenSearch ignores every watermark on a one-node cluster unless this is on (found on a real box)
    assert cfg['cluster.routing.allocation.disk.watermark.enable_for_single_data_node'] is True


def test_the_manager_config_needs_the_enrollment_password_and_has_no_active_response():
    conf = B._wsrv_ossec_conf()
    assert '<use_password>yes</use_password>' in conf
    assert '<use_password>no' not in conf
    for never in ('<active-response', '<command>', 'firewall-drop', 'disable-account', '<cluster>'):
        assert never not in conf
    assert '<port>1514</port>' in conf and '<port>1515</port>' in conf
    # the CVE database is about 11 GB on disk: off until the lead decides how to offer it
    assert re.search(r'<vulnerability-detection>\s*<enabled>no</enabled>\s*</vulnerability-detection>', conf)


def test_the_manager_never_calls_the_wazuh_update_service_by_itself():
    """Security W5 (ops #1421): Wazuh's default `update_check yes` makes the manager's API ask
    cti.wazuh.com for new versions at every start and daily. A closed-network server must not."""
    conf = B._wsrv_ossec_conf()
    glob = re.search(r'<global>(.*?)</global>', conf, re.S).group(1)
    assert re.search(r'<update_check>no</update_check>', glob)
    assert 'update_check>yes' not in conf
    # the other outside address in the manager config (the CVE feed) stays unset and off
    assert 'cti-url' not in conf and 'cti.wazuh.com' not in conf


# ── passwords ────────────────────────────────────────────────────────────────────

def test_a_new_password_is_long_mixed_and_never_one_wazuh_ships():
    seen = set()
    for _ in range(300):
        pw = B._wsrv_new_password()
        assert len(pw) >= 20
        assert any(c.isupper() for c in pw) and any(c.islower() for c in pw)
        assert any(c.isdigit() for c in pw) and any(c in '.-_*' for c in pw)
        assert not re.search(r'[\s"\'$#\\]', pw)         # safe in an env file and in YAML
        assert pw not in DEFAULTS and pw not in B.WSRV_DEFAULT_PASSWORDS
        seen.add(pw)
    assert len(seen) == 300


def test_every_default_wazuh_ships_is_on_the_refusal_list():
    for d in DEFAULTS:
        assert d in B.WSRV_DEFAULT_PASSWORDS


# ── the request gate ─────────────────────────────────────────────────────────────

GOOD_INSTALL = {'op': 'wazuh_server', 'action': 'install', 'server': '10.0.0.5', 'allow': ['10.0.0.5', '10.0.0.6']}


def test_a_good_request_passes_and_unknown_or_extra_fields_do_not():
    B._check_wazuh_server(GOOD_INSTALL)
    for bad in ({'op': 'wazuh_server', 'action': 'exec'},
                dict(GOOD_INSTALL, cmd='rm -rf /'),
                dict(GOOD_INSTALL, path='/etc/passwd'),
                {'op': 'wazuh_server', 'action': 'install'},
                {'op': 'wazuh_server', 'action': 'pull', 'image': 'wazuh/wazuh-manager:latest'},
                {'op': 'wazuh_server', 'action': 'pull', 'image': 'busybox'}):
        with pytest.raises(B.Denied):
            B._check_wazuh_server(bad)


@pytest.mark.parametrize('bad', ['0.0.0.0', '224.0.0.1', '169.254.1.1', '10.0.0.5/24', '10.0.0.5; ls', '010.0.0.5',
                                 '1.2.3', 'host.example.org', '::1', 5, None, '10.0.0.5\n-j ACCEPT', ' 10.0.0.5'])
def test_an_address_that_is_not_a_plain_ipv4_is_refused_everywhere(bad):
    for req in (dict(GOOD_INSTALL, allow=[bad]),
                {'op': 'wazuh_server', 'action': 'enroll_open', 'addresses': [bad]},
                {'op': 'wazuh_server', 'action': 'allow', 'addresses': [bad]}):
        with pytest.raises(B.Denied):
            B._check_wazuh_server(req)


def test_the_address_list_has_a_ceiling_no_repeats_and_enrollment_needs_one():
    ips = [f'10.1.{i // 250}.{i % 250 + 1}' for i in range(65)]
    with pytest.raises(B.Denied):
        B._check_wazuh_server({'op': 'wazuh_server', 'action': 'allow', 'addresses': ips})
    B._check_wazuh_server({'op': 'wazuh_server', 'action': 'allow', 'addresses': ips[:64]})
    with pytest.raises(B.Denied):
        B._check_wazuh_server({'op': 'wazuh_server', 'action': 'allow', 'addresses': ['10.0.0.5', '10.0.0.5']})
    with pytest.raises(B.Denied):
        B._check_wazuh_server({'op': 'wazuh_server', 'action': 'enroll_open', 'addresses': []})


@pytest.mark.parametrize('bad', ['a b', 'a"b', 'a;b', '', 'x' * 300, '../etc', 'a\nb', "a'b"])
def test_the_server_name_is_a_host_name_or_address_only(bad):
    with pytest.raises(B.Denied):
        B._check_wazuh_server(dict(GOOD_INSTALL, server=bad))


def test_deleting_the_alert_history_needs_the_typed_words():
    B._check_wazuh_server({'op': 'wazuh_server', 'action': 'uninstall'})
    B._check_wazuh_server({'op': 'wazuh_server', 'action': 'uninstall', 'purge': False})
    for req in ({'op': 'wazuh_server', 'action': 'uninstall', 'purge': True},
                {'op': 'wazuh_server', 'action': 'uninstall', 'purge': True, 'confirm': 'yes'},
                {'op': 'wazuh_server', 'action': 'uninstall', 'purge': 'true', 'confirm': B.WSRV_CONFIRM_PURGE}):
        with pytest.raises(B.Denied):
            B._check_wazuh_server(req)
    B._check_wazuh_server({'op': 'wazuh_server', 'action': 'uninstall', 'purge': True, 'confirm': B.WSRV_CONFIRM_PURGE})


def test_the_gate_and_the_audit_line_know_the_op_and_never_hold_a_password(monkeypatch):
    assert B._evaluate({'op': 'wazuh_server', 'action': 'status'})[0] == 'ALLOW'
    assert B._evaluate({'op': 'wazuh_server', 'action': 'exec'})[0] == 'DENY'
    seen = []
    monkeypatch.setattr(B, 'audit', lambda peer, op, summary, verdict, detail='': seen.append((op, summary, verdict, detail)))
    monkeypatch.setattr(B, '_do_wazuh_server', lambda req: {'ok': True, 'password': 'Sup3rS3cret-Pw'})
    r = B._dispatch({'op': 'wazuh_server', 'action': 'enroll_open', 'addresses': ['10.0.0.5']}, (0, 0, 0))
    assert r['ok'] is True
    flat = ' | '.join(' '.join(map(str, x)) for x in seen)
    assert 'wazuh_server' in flat and 'enroll_open' in flat and 'addresses=1' in flat
    assert 'Sup3rS3cret' not in flat and '10.0.0.5' not in flat


def test_a_denied_request_is_audited_and_never_runs(monkeypatch):
    seen, ran = [], []
    monkeypatch.setattr(B, 'audit', lambda peer, op, summary, verdict, detail='': seen.append(verdict))
    monkeypatch.setattr(B, '_do_wazuh_server', lambda req: ran.append(req) or {'ok': True})
    r = B._dispatch({'op': 'wazuh_server', 'action': 'allow', 'addresses': ['0.0.0.0']}, (0, 0, 0))
    assert r['ok'] is False and r['code'] == 'DENIED' and not ran and seen == ['DENY']


# ── the port guard ───────────────────────────────────────────────────────────────

def test_the_guard_lets_only_the_listed_addresses_through_and_drops_the_rest():
    script, unit = B._wsrv_guard_files(['10.0.0.9', '10.0.0.5'], ['10.0.0.7'])
    ev = script.split('INFRATAK-WAZUHEV')[1:]
    assert '-A INFRATAK-WAZUHEV -s 10.0.0.5 -j RETURN' in script
    assert '-A INFRATAK-WAZUHEV -s 10.0.0.9 -j RETURN' in script
    assert '-A INFRATAK-WAZUHENR -s 10.0.0.7 -j RETURN' in script
    assert '-A INFRATAK-WAZUHEV -j DROP' in script and '-A INFRATAK-WAZUHENR -j DROP' in script
    assert '10.0.0.7' not in ''.join(l for l in script.splitlines() if 'WAZUHEV' in l)
    assert '--ctorigdstport 1514' in script and '--ctorigdstport 1515' in script
    assert 'DOCKER-USER' in script and ev
    # Security W2: the same allow-list sits in raw PREROUTING (a firewalld reload makes Docker skip DOCKER-USER); lo is exempt
    assert 'iptables -w -t raw -I PREROUTING -p tcp --dport 1514 --tcp-flags SYN,RST,ACK SYN ! -i lo -j INFRATAK-WAZUHEV-RAW' in script
    assert 'iptables -w -t raw -I PREROUTING -p tcp --dport 1515 --tcp-flags SYN,RST,ACK SYN ! -i lo -j INFRATAK-WAZUHENR-RAW' in script
    assert 'iptables -w -t raw -A INFRATAK-WAZUHEV-RAW -s 10.0.0.5 -j RETURN' in script
    assert 'iptables -w -t raw -A INFRATAK-WAZUHENR-RAW -s 10.0.0.7 -j RETURN' in script
    assert 'iptables -w -t raw -A INFRATAK-WAZUHEV-RAW -j DROP' in script and 'iptables -w -t raw -A INFRATAK-WAZUHENR-RAW -j DROP' in script
    assert ' INPUT ' not in script, 'the INPUT path was tried first and did not close the gap (measured Dec 3)'
    # closed enrollment window: nothing listed, everything dropped
    script2, _ = B._wsrv_guard_files(['10.0.0.5'], [])
    assert 'WAZUHENR -s' not in script2 and '-A INFRATAK-WAZUHENR -j DROP' in script2
    assert 'Before=docker.service' in unit and 'PartOf=docker.service' in unit and 'RemainAfterExit=yes' in unit


def test_the_guard_never_writes_text_it_did_not_validate():
    for bad in ('10.0.0.5; reboot', '1.2.3.4 -j ACCEPT', 'x'):
        with pytest.raises(B.Denied):
            B._wsrv_guard_files([bad], [])
        with pytest.raises(B.Denied):
            B._wsrv_guard_files([], [bad])


# ── a scratch tree for the actions ───────────────────────────────────────────────

@pytest.fixture
def tree(tmp_path, monkeypatch):
    home = tmp_path / 'opt' / 'infratak-wazuh'
    home.parent.mkdir(parents=True)
    guard_dir = tmp_path / 'usr' / 'local' / 'sbin'
    unit_dir = tmp_path / 'etc' / 'systemd' / 'system'
    sysctl_dir = tmp_path / 'etc' / 'sysctl.d'
    for d in (guard_dir, unit_dir, sysctl_dir):
        d.mkdir(parents=True)
    paths = {'WSRV_HOME': str(home), 'WSRV_COMPOSE': str(home / 'compose.yml'),
             'WSRV_ALERTS': str(home / 'logs' / 'alerts' / 'alerts.json'),
             'WSRV_GUARD_SCRIPT': str(guard_dir / 'infratak-wazuh-guard'),
             'WSRV_GUARD_UNIT': str(unit_dir / B.WSRV_GUARD_UNIT_NAME),
             'WSRV_SYSCTL': str(sysctl_dir / '99-infratak-wazuh.conf'),
             'WSRV_CA_FILE': str(tmp_path / 'etc' / 'caddy-wazuh-dashboard-ca.pem')}
    for k, v in paths.items():
        monkeypatch.setattr(B, k, v)
    monkeypatch.setattr(B, '_WSRV_UID', os.getuid())
    monkeypatch.setattr(B.os, 'fchown', lambda *a, **k: None)
    monkeypatch.setattr(B.os, 'chown', lambda *a, **k: None)
    calls = []
    state = {'containers': '', 'hash_fail': False, 'rules_missing': False, 'rules_stuck': False,
             'fw_backend': 'iptables', 'no_iptables': False, 'login_ok': set(), 'no_curl': False}
    monkeypatch.setitem(B._WSRV_PROBE, 'at', 0.0)           # the default-login result is cached; start clean
    real_which = shutil.which
    monkeypatch.setattr(B.shutil, 'which', lambda name, *a, **k: (None if state['no_iptables'] else '/usr/sbin/iptables')
                        if name == 'iptables' else real_which(name, *a, **k))

    def fake_run(argv, timeout=120):
        calls.append(list(argv))
        out = ''
        rc = 0
        if argv[0] == 'docker' and argv[1] == 'info':
            out = (state['fw_backend'] + '\n') if any('FirewallBackend' in a for a in argv) else '27.3.1\n'
        elif argv[0] == 'iptables' and '-C' in argv:           # is the guard rule in force right now?
            rc = 1 if (state['rules_missing'] or (state.get('raw_missing') and 'raw' in argv)) else 0
        elif argv[:3] == ['systemctl', 'restart', B.WSRV_GUARD_UNIT_NAME]:   # the guard script runs again
            if not state['rules_stuck']:
                state['rules_missing'] = False
                state['raw_missing'] = False
        elif argv[:2] == ['docker', 'exec'] and 'curl' in argv:      # a default-login probe, run inside a container
            if state['no_curl']:
                rc = 126
            else:
                pair = argv[argv.index('-u') + 1]
                out = '200' if pair in state['login_ok'] else '401'
        elif argv[:2] == ['docker', 'exec'] and argv[3:] == ['cat', '/var/ossec/etc/client.keys']:
            out = state.get('client_keys', '')                  # the manager's agent list
        elif argv[:2] == ['docker', 'exec'] and argv[3:5] == ['/var/ossec/bin/manage_agents', '-r']:
            state.setdefault('removed', []).append(argv[5])
            rc = 1 if state.get('remove_fail') else 0
        elif argv[0] == 'docker' and argv[1] == 'ps':
            out = state['containers']
        elif argv[0] == 'docker' and argv[1] == 'run':          # the hash tool
            if state['hash_fail']:
                rc = 1
            out = '$2y$12$' + 'a' * 53
            out = '$2y$12$' + ('A1b2C3d4E5' * 6)[:53]
        elif argv[0] == 'systemctl' and argv[1] == 'is-active':
            out = 'active\n'
        if argv[0] == 'openssl':
            import subprocess
            exe = shutil.which('openssl')
            r = subprocess.run([exe] + argv[1:], capture_output=True, text=True, timeout=120, cwd='/')
            return r, ''
        return types.SimpleNamespace(returncode=rc, stdout=out, stderr='x' if rc else ''), ''

    monkeypatch.setattr(B, '_wazuh_run', fake_run)
    monkeypatch.setattr(B, '_wsrv_meminfo_mb', lambda: 16000)
    monkeypatch.setattr(B, '_wsrv_free_gb', lambda p: 200)
    monkeypatch.setattr(B, '_wsrv_port_busy', lambda p: False)
    monkeypatch.setattr(B.os, 'uname', lambda: types.SimpleNamespace(machine='x86_64'))
    return types.SimpleNamespace(home=home, calls=calls, state=state, tmp=tmp_path, paths=paths)


def _install(**kw):
    req = dict(GOOD_INSTALL, **kw)
    B._check_wazuh_server(req)
    return B._do_wazuh_server(req)


def _modes(home):
    return {str(p.relative_to(home)): oct(p.stat().st_mode & 0o777) for p in home.rglob('*') if p.is_file()}


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_install_makes_its_own_certificates_and_passwords_and_keeps_no_ca_key(tree):
    r = _install()
    assert r['ok'], r
    h = tree.home
    for f in ('root-ca.pem', 'indexer.pem', 'indexer-key.pem', 'admin.pem', 'admin-key.pem', 'manager.pem',
              'manager-key.pem', 'dashboard.pem', 'dashboard-key.pem'):
        assert (h / 'certs' / f).is_file(), f
    assert not list(h.rglob('root-ca.key')) and not list(h.rglob('*.csr')) and not list(h.rglob('*-temp.pem'))
    assert not list(h.glob('.build-*')), 'the private build folder was left behind'
    for key in ('indexer-key.pem', 'admin-key.pem', 'manager-key.pem', 'dashboard-key.pem'):
        assert oct((h / 'certs' / key).stat().st_mode & 0o777) == '0o400'
    modes = _modes(h)
    for secret in ('secrets/manager.env', 'secrets/admin.pw',
                   'config/manager/etc/authd.pass', 'config/manager/etc/sslmanager.key'):
        assert modes[secret] == '0o600', secret
    assert modes['secrets/dashboard.env'] == '0o400'     # read only, by the dashboard's own user
    assert oct((h / 'secrets').stat().st_mode & 0o777) == '0o700'
    envs = (h / 'secrets' / 'manager.env').read_text() + (h / 'secrets' / 'dashboard.env').read_text()
    for d in DEFAULTS:
        assert not re.search(rf'PASSWORD=\s*{re.escape(d)}\s*$', envs, re.M), d
    # the enrollment certificate is for the name the agents use
    import subprocess
    txt = subprocess.run(['openssl', 'x509', '-noout', '-text', '-in', str(h / 'config/manager/etc/sslmanager.cert')],
                         capture_output=True, text=True).stdout
    assert 'IP Address:10.0.0.5' in txt


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_no_password_reaches_a_command_line_the_compose_file_or_the_audit_summary(tree):
    assert _install()['ok']
    pws = set()
    for f in ('manager.env', 'dashboard.env'):
        for ln in (tree.home / 'secrets' / f).read_text().splitlines():
            if 'PASSWORD' in ln:
                pws.add(ln.split('=', 1)[1])
    assert len(pws) == 3
    argv_text = '\n'.join(' '.join(c) for c in tree.calls)
    compose_text = (tree.home / 'compose.yml').read_text()
    cfg = ''.join(p.read_text() for p in (tree.home / 'config').rglob('*') if p.is_file()
                  and p.name not in ('authd.pass', 'sslmanager.key'))
    for pw in pws:
        assert pw not in argv_text
        assert pw not in compose_text
        assert pw not in cfg.replace('"%s"' % pw, '')


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_the_hash_is_made_from_an_env_file_never_a_command_line_argument(tree):
    assert _install()['ok']
    runs = [c for c in tree.calls if c[:2] == ['docker', 'run']]
    assert len(runs) == 2
    for c in runs:
        assert '--env-file' in c and '--network' in c and 'none' in c
        assert '--cap-drop' in c and 'ALL' in c
        assert not any('WZ_HASH_PW=' in a and a != '-env' for a in c if '=' in a and not a.startswith('--'))


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_installing_again_changes_no_password_certificate_or_container(tree):
    assert _install()['ok']
    before = {k: (tree.home / k).read_bytes() for k in
              ('secrets/manager.env', 'secrets/admin.pw', 'certs/indexer.pem', 'certs/root-ca.pem',
               'config/manager/etc/sslmanager.cert', 'config/internal_users.yml')}
    ncalls = len([c for c in tree.calls if c[:2] == ['docker', 'run']])
    assert _install()['ok']
    after = {k: (tree.home / k).read_bytes() for k in before}
    assert after == before
    assert len([c for c in tree.calls if c[:2] == ['docker', 'run']]) == ncalls    # no new hash run
    # a changed server name gets a new enrollment certificate and nothing else new
    assert _install(server='10.0.0.99')['ok']
    assert (tree.home / 'config/manager/etc/sslmanager.cert').read_bytes() != before['config/manager/etc/sslmanager.cert']
    assert (tree.home / 'secrets/manager.env').read_bytes() == before['secrets/manager.env']


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_a_cut_off_install_leaves_nothing_the_next_run_would_trust(tree):
    tree.state['hash_fail'] = True
    r = _install()
    assert r['ok'] is False
    assert not (tree.home / 'secrets' / '.complete').exists()
    assert not list((tree.home / 'certs').glob('*')), 'a half-made certificate set was left in place'
    assert not list(tree.home.glob('.build-*'))
    tree.state['hash_fail'] = False
    assert _install()['ok'] is True and (tree.home / 'secrets' / '.complete').exists()


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_install_refuses_a_box_that_is_too_small_or_not_x86_and_changes_nothing(tree, monkeypatch):
    monkeypatch.setattr(B, '_wsrv_meminfo_mb', lambda: 5000)
    r = _install()
    assert r['ok'] is False and 'Use another server' in r['error'] and not tree.home.exists()
    monkeypatch.setattr(B, '_wsrv_meminfo_mb', lambda: 16000)
    monkeypatch.setattr(B, '_wsrv_free_gb', lambda p: 12)
    r = _install()
    assert r['ok'] is False and '30 GB' in r['error'] and not tree.home.exists()
    monkeypatch.setattr(B, '_wsrv_free_gb', lambda p: 200)
    monkeypatch.setattr(B.os, 'uname', lambda: types.SimpleNamespace(machine='aarch64'))
    r = _install()
    assert r['ok'] is False and 'not available' in r['error'] and not tree.home.exists()


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_install_never_touches_a_folder_it_did_not_make(tree):
    tree.home.mkdir()
    (tree.home / 'mine.txt').write_text('keep me')
    r = _install()
    assert r['ok'] is False and 'left alone' in r['error']
    assert (tree.home / 'mine.txt').read_text() == 'keep me' and not (tree.home / 'secrets').exists()


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_install_writes_the_sysctl_line_the_compose_file_and_the_guard(tree):
    assert _install()['ok']
    assert pathlib.Path(tree.paths['WSRV_SYSCTL']).read_text() == 'vm.max_map_count=262144\n'
    assert ['sysctl', '-w', 'vm.max_map_count=262144'] in tree.calls
    assert yaml.safe_load((tree.home / 'compose.yml').read_text())['name'] == 'infratak-wazuh'
    g = pathlib.Path(tree.paths['WSRV_GUARD_SCRIPT']).read_text()
    assert '-A INFRATAK-WAZUHEV -s 10.0.0.5 -j RETURN' in g and '-A INFRATAK-WAZUHEV -s 10.0.0.6 -j RETURN' in g
    assert 'WAZUHENR -s' not in g          # port 1515 starts closed to everybody
    assert ['systemctl', 'enable', B.WSRV_GUARD_UNIT_NAME] in tree.calls


# ── enrollment window ────────────────────────────────────────────────────────────

@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_enrollment_opens_for_named_addresses_and_closes_with_a_new_unknown_password(tree):
    assert _install()['ok']
    old = (tree.home / 'config/manager/etc/authd.pass').read_text().strip()
    r = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'enroll_open', 'addresses': ['10.0.0.5']})
    assert r['ok'] and r['password'] and r['password'] != old and 'BEGIN CERTIFICATE' in r['certificate']
    assert (tree.home / 'config/manager/etc/authd.pass').read_text().strip() == r['password']
    g = pathlib.Path(tree.paths['WSRV_GUARD_SCRIPT']).read_text()
    assert '-A INFRATAK-WAZUHENR -s 10.0.0.5 -j RETURN' in g
    st = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})
    assert st['enroll_open'] is True and 0 < st['enroll_seconds_left'] <= 900 and st['enroll_addresses'] == ['10.0.0.5']
    c = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'enroll_close'})
    assert c['ok'] and 'password' not in c
    now = (tree.home / 'config/manager/etc/authd.pass').read_text().strip()
    assert now not in (old, r['password'])
    g = pathlib.Path(tree.paths['WSRV_GUARD_SCRIPT']).read_text()
    assert 'WAZUHENR -s' not in g and '-A INFRATAK-WAZUHENR -j DROP' in g
    assert not (tree.home / 'secrets' / 'enroll-window').exists()
    assert B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})['enroll_open'] is False


KEYS = ('001 infratak-box 10.0.0.5 a1b2\n002 infratak-box2 any c3d4\n003 other-box 10.0.0.9 e5f6\n'
        '004 infratak-box 10.0.0.6 0a0b\n')


def _open_with(tree, keys=KEYS, **extra):
    tree.state['containers'] = RUNNING
    tree.state['client_keys'] = keys
    req = {'op': 'wazuh_server', 'action': 'enroll_open', 'addresses': ['10.0.0.5'], **extra}
    B._check_wazuh_server(req)
    return B._do_wazuh_server(req)


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_enroll_open_removes_only_the_agent_with_that_exact_name_ops2822(tree, monkeypatch):
    assert _install()['ok']
    monkeypatch.setattr(B, '_wsrv_restart_manager', lambda: (True, ''))
    r = _open_with(tree, replace_agent='infratak-box')
    assert r['ok'] and r['old_agent'] == 'removed 2'
    assert tree.state['removed'] == ['001', '004']              # not 002 (name starts the same), not 003


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_enroll_open_with_no_old_agent_or_no_name_removes_nothing_ops2822(tree, monkeypatch):
    assert _install()['ok']
    monkeypatch.setattr(B, '_wsrv_restart_manager', lambda: (True, ''))
    r = _open_with(tree, replace_agent='infratak-new')
    assert r['ok'] and r['old_agent'] == 'none' and 'removed' not in tree.state
    r = _open_with(tree)                                          # an old module sends no name
    assert r['ok'] and 'old_agent' not in r and 'removed' not in tree.state
    assert _open_with(tree, keys='', replace_agent='infratak-box')['old_agent'] == 'none'   # empty list


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_enroll_open_says_so_when_the_old_agent_cannot_be_removed_ops2822(tree, monkeypatch):
    assert _install()['ok']
    monkeypatch.setattr(B, '_wsrv_restart_manager', lambda: (True, ''))
    tree.state['remove_fail'] = True
    r = _open_with(tree, replace_agent='infratak-box')
    assert r['ok'] is False and 'infratak-box' in r['error'] and 'password' not in r


@pytest.mark.parametrize('bad', ['', '*', 'a b', '-x', 'a;b', '../x', 'a' * 64, 5, ['x'], None, '001\n002'])
def test_replace_agent_takes_one_plain_name_and_nothing_else_ops2822(bad):
    with pytest.raises(B.Denied):
        B._check_wazuh_server({'op': 'wazuh_server', 'action': 'enroll_open', 'addresses': ['10.0.0.5'],
                               'replace_agent': bad})
    B._check_wazuh_server({'op': 'wazuh_server', 'action': 'enroll_open', 'addresses': ['10.0.0.5'],
                           'replace_agent': 'infratak-box_1.a'})


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_a_window_nobody_closed_closes_itself_when_status_is_read(tree):
    assert _install()['ok']
    B._do_wazuh_server({'op': 'wazuh_server', 'action': 'enroll_open', 'addresses': ['10.0.0.5']})
    old = int(time.time()) - 16 * 60
    (tree.home / 'secrets' / 'enroll-window').write_text(f'{old}\n')
    st = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})
    assert st['enroll_open'] is False and st['enroll_closed_now'] is True
    assert 'WAZUHENR -s' not in pathlib.Path(tree.paths['WSRV_GUARD_SCRIPT']).read_text()


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_the_events_allow_list_can_change_without_touching_the_enrollment_list(tree):
    assert _install()['ok']
    B._do_wazuh_server({'op': 'wazuh_server', 'action': 'enroll_open', 'addresses': ['10.0.0.7']})
    r = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'allow', 'addresses': ['10.0.9.9']})
    assert r['ok']
    g = pathlib.Path(tree.paths['WSRV_GUARD_SCRIPT']).read_text()
    assert '-A INFRATAK-WAZUHEV -s 10.0.9.9 -j RETURN' in g and '-s 10.0.0.5' not in g
    assert '-A INFRATAK-WAZUHENR -s 10.0.0.7 -j RETURN' in g


# ── status: a shipped default password is a problem ─────────────────────────────

@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_status_names_a_file_that_holds_a_wazuh_default_password(tree):
    assert _install()['ok']
    assert B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})['problems'] == []
    p = tree.home / 'secrets' / 'manager.env'
    p.write_text(p.read_text() + 'API_PASSWORD=MyS3cr37P450r.*-\n')
    st = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})
    assert st['problems'] and 'secrets/manager.env' in st['problems'][0]


# ── Security W2 and W6 (ops #1422, Dec 2): the guard is checked live; the broker closes a window itself ──

RUNNING = ''.join(f'infratak-wazuh-{n}|running|Up 5 minutes\n' for n in ('indexer', 'manager', 'dashboard'))


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_status_asks_iptables_not_systemd_and_puts_back_rules_a_firewall_reload_removed(tree):
    assert _install()['ok']
    tree.state['containers'] = RUNNING
    st = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})
    assert st['guard_rules_missing'] == [] and st['guard_repaired'] is False and st['problems'] == []
    # Security W4 condition 2: status carries the pinned digests so the page can show them
    assert st['images'] == DIGESTS
    checks = [c for c in tree.calls if c[:1] == ['iptables'] and '-C' in c]
    assert any('--ctorigdstport' in c and '1514' in c for c in checks), 'no live check of the 1514 rule'
    assert any('--ctorigdstport' in c and '1515' in c for c in checks), 'no live check of the 1515 rule'
    assert any(c[-2:] == ['-j', 'DROP'] for c in checks), 'the closing DROP of the chain is not checked'
    for port in ('1514', '1515'):
        assert any(c[:6] == ['iptables', '-w', '-t', 'raw', '-C', 'PREROUTING'] and '--dport' in c and port in c for c in checks), \
            f'no live check of the raw PREROUTING jump for {port}'
    assert any(c[:5] == ['iptables', '-w', '-t', 'raw', '-C'] and c[-2:] == ['-j', 'DROP'] for c in checks), \
        'the closing DROP of the raw chain is not checked'
    # a firewall reload wipes the rules; the unit still says "active" (it is a one-shot)
    tree.state['rules_missing'] = True
    n = len([c for c in tree.calls if c[:3] == ['systemctl', 'restart', B.WSRV_GUARD_UNIT_NAME]])
    st = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})
    assert st['guard'] == 'active' and st['guard_repaired'] is True and st['guard_rules_missing'] == []
    assert len([c for c in tree.calls if c[:3] == ['systemctl', 'restart', B.WSRV_GUARD_UNIT_NAME]]) == n + 1
    assert st['problems'] == []


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_a_missing_raw_jump_alone_counts_as_a_missing_guard_and_is_put_back(tree):
    """Security W2 (ops #1422, Dec 3): the DOCKER-USER jumps can be in place while the raw PREROUTING ones are gone
    (that is the guard that holds while a firewalld reload makes Docker skip DOCKER-USER), so it must be seen and repaired too."""
    assert _install()['ok']
    tree.state.update(containers=RUNNING, raw_missing=True)
    st = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})
    assert st['guard_repaired'] is True and st['guard_rules_missing'] == [] and st['problems'] == []
    script = open(B.WSRV_GUARD_SCRIPT).read()
    assert '-t raw -I PREROUTING -p tcp --dport 1514 --tcp-flags SYN,RST,ACK SYN ! -i lo -j INFRATAK-WAZUHEV-RAW' in script


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_status_fails_loudly_when_the_guard_cannot_be_put_back(tree):
    assert _install()['ok']
    tree.state.update(containers=RUNNING, rules_missing=True, rules_stuck=True)
    st = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})
    assert st['guard_rules_missing'] == [1514, 1515] and st['guard_repaired'] is False
    assert st['problems'] and 'port guard is not in force for port 1514 and 1515' in st['problems'][0]


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_a_box_with_no_wazuh_containers_pays_no_iptables_call_and_gets_no_guard(tree):
    assert _install()['ok']
    tree.state['rules_missing'] = True                  # no containers: the guard is gone on purpose after Remove
    n = len([c for c in tree.calls if c[:1] == ['iptables']])
    st = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})
    assert st['guard_rules_missing'] == [] and st['guard_repaired'] is False
    assert len([c for c in tree.calls if c[:1] == ['iptables']]) == n


def test_install_is_refused_without_iptables_or_on_dockers_nftables_firewall(tree):
    tree.state['no_iptables'] = True
    r = _install()
    assert r['ok'] is False and 'iptables command is missing' in r['error'] and not tree.home.exists()
    tree.state.update(no_iptables=False, fw_backend='nftables')
    r = _install()
    assert r['ok'] is False and 'nftables' in r['error'] and not tree.home.exists()
    tree.state['fw_backend'] = 'iptables'
    assert B._do_wazuh_server({'op': 'wazuh_server', 'action': 'preflight'})['ok'] is True


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_the_broker_closes_an_expired_window_with_no_console_call_at_all(tree, monkeypatch):
    monkeypatch.setattr(B, '_wsrv_restart_manager', lambda: (True, ''))     # the real one waits up to 150 s
    assert _install()['ok']
    tree.state['containers'] = RUNNING
    B._do_wazuh_server({'op': 'wazuh_server', 'action': 'enroll_open', 'addresses': ['10.0.0.5']})
    g = pathlib.Path(tree.paths['WSRV_GUARD_SCRIPT'])
    assert 'WAZUHENR -s 10.0.0.5' in g.read_text()
    # still inside the 15 minutes: the watch leaves the window alone
    assert B._wsrv_watch_once()['enroll_open'] is True and 'WAZUHENR -s 10.0.0.5' in g.read_text()
    # the console is gone; 16 minutes later the broker's own pass closes it
    (tree.home / 'secrets' / 'enroll-window').write_text(f'{int(time.time()) - 16 * 60}\n')
    st = B._wsrv_watch_once()
    assert st['enroll_closed_now'] is True and 'WAZUHENR -s' not in g.read_text()
    assert not (tree.home / 'secrets' / 'enroll-window').exists()


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_the_broker_watch_puts_the_guard_back_without_the_console(tree):
    assert _install()['ok']
    tree.state.update(containers=RUNNING, rules_missing=True)
    st = B._wsrv_watch_once()
    assert st['guard_repaired'] is True and tree.state['rules_missing'] is False


def test_the_watch_costs_a_box_without_the_module_nothing_and_starts_once_with_the_broker(tree):
    n = len(tree.calls)
    assert B._wsrv_watch_once() is None and len(tree.calls) == n
    src = (REPO / 'broker' / 'takwerx_broker.py').read_text()
    assert re.search(r'^    _wsrv_watch_start\(\)', src, re.M), 'serve() does not start the Wazuh server watch'
    B._WSRV_WATCH['started'] = True
    assert B._wsrv_watch_start() is False


def test_every_capability_the_manager_keeps_has_its_failure_line_or_its_open_question_in_the_reference():
    """Security W3: a capability in the list with no recorded reason is a capability nobody can judge."""
    ref = (REPO / 'PLATFORM_REFERENCE.md').read_text()
    sec = ref[ref.index('## Wazuh server: manager, indexer, dashboard as containers'):]
    caps = _compose()['services']['wazuh.manager']['cap_add']
    assert len(caps) == 7
    for cap in caps + ['FSETID', 'NET_BIND_SERVICE']:       # the two dropped on Dec 3 keep their line (why they went)
        assert f'`{cap}`' in sec, f'PLATFORM_REFERENCE.md says nothing about the manager capability {cap}'


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_status_tries_every_shipped_default_login_inside_the_containers_and_fails_loudly(tree):
    """Security W1: the file check only reads our files; this asks the services themselves."""
    assert _install()['ok']
    tree.state['containers'] = RUNNING
    st = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})
    assert st['default_logins_working'] == [] and st['default_logins_unchecked'] == [] and st['problems'] == []
    probes = [c for c in tree.calls if c[:2] == ['docker', 'exec'] and 'curl' in c]
    tried = {c[c.index('-u') + 1] for c in probes}
    assert {'wazuh:wazuh', 'wazuh-wui:wazuh-wui', 'wazuh-wui:MyS3cr37P450r.*-', 'admin:admin',
            'admin:SecretPassword', 'kibanaserver:kibanaserver'} <= tried
    assert {c[2] for c in probes} == {'infratak-wazuh-manager', 'infratak-wazuh-indexer'}
    # one default login that works is a problem, named
    tree.state['login_ok'] = {'wazuh:wazuh'}
    B._WSRV_PROBE['at'] = 0.0
    st = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})
    assert st['default_logins_working'] == ['manager API wazuh']
    assert st['problems'] and 'default login still works: manager API wazuh' in st['problems'][0]


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_a_login_that_could_not_be_tried_is_unchecked_not_passed_and_is_tried_again_next_time(tree):
    assert _install()['ok']
    tree.state.update(containers=RUNNING, no_curl=True)
    st = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})
    assert st['default_logins_working'] == [] and len(st['default_logins_unchecked']) == 6
    assert B._WSRV_PROBE['at'] == 0.0, 'a half answer was cached for ten minutes'
    tree.state['no_curl'] = False
    st = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})
    assert st['default_logins_unchecked'] == [] and B._WSRV_PROBE['at'] > 0
    n = len([c for c in tree.calls if c[:2] == ['docker', 'exec'] and 'curl' in c])
    B._do_wazuh_server({'op': 'wazuh_server', 'action': 'status'})            # cached: no new probes inside ten minutes
    assert len([c for c in tree.calls if c[:2] == ['docker', 'exec'] and 'curl' in c]) == n


# ── G1: alerts.json is written by a container ───────────────────────────────────

def _alerts_dir(tree):
    d = tree.home / 'logs' / 'alerts'
    d.mkdir(parents=True)
    tree.home.chmod(0o750)
    return d


def test_alerts_are_read_from_a_plain_file_and_capped(tree):
    d = _alerts_dir(tree)
    lines = ['{"n":%d}' % i for i in range(500)] + ['x' * (B.WSRV_ALERTS_MAX_LINE + 5), '{"last":1}']
    (d / 'alerts.json').write_text('\n'.join(lines) + '\n')
    r = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'read_alerts'})
    assert r['ok'] and len(r['lines']) == 200 and r['lines'][-1] == '{"last":1}' and r['dropped'] >= 1
    assert all(len(x) <= B.WSRV_ALERTS_MAX_LINE for x in r['lines'])


def test_read_alerts_says_truncated_when_the_byte_limit_cut_the_file_even_with_few_lines(tree):
    d = _alerts_dir(tree)
    long_line = '{"pad":"' + 'x' * 2000 + '"}'
    (d / 'alerts.json').write_text('\n'.join([long_line] * 300) + '\n')           # about 600 KB, 300 lines
    r = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'read_alerts'})
    assert r['ok'] and r['truncated'] is True and len(r['lines']) < 190


def test_read_alerts_says_not_truncated_for_a_small_file_and_truncated_for_more_than_200_lines(tree):
    d = _alerts_dir(tree)
    (d / 'alerts.json').write_text('\n'.join('{"n":%d}' % i for i in range(50)) + '\n')
    assert B._do_wazuh_server({'op': 'wazuh_server', 'action': 'read_alerts'})['truncated'] is False
    (d / 'alerts.json').write_text('\n'.join('{"n":%d}' % i for i in range(250)) + '\n')
    assert B._do_wazuh_server({'op': 'wazuh_server', 'action': 'read_alerts'})['truncated'] is True


def test_a_big_file_is_read_only_from_its_end_and_never_in_full(tree):
    d = _alerts_dir(tree)
    with open(d / 'alerts.json', 'w') as f:
        for i in range(30000):
            f.write('{"n":%06d,"pad":"%s"}\n' % (i, 'p' * 40))
    r = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'read_alerts'})
    assert r['ok'] and r['lines'][-1].startswith('{"n":029999') and len(r['lines']) == 200
    assert all(x.startswith('{') and x.endswith('}') for x in r['lines'])    # no half line from the cut


def test_a_link_in_place_of_alerts_json_returns_nothing(tree):
    d = _alerts_dir(tree)
    secret = tree.tmp / 'root-only.txt'
    secret.write_text('TOP SECRET PASSWORD\n')
    (d / 'alerts.json').symlink_to(secret)
    r = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'read_alerts'})
    assert r['ok'] is False and 'TOP SECRET' not in str(r)


def test_a_link_in_place_of_a_folder_on_the_way_returns_nothing(tree):
    (tree.home).mkdir()
    tree.home.chmod(0o750)
    elsewhere = tree.tmp / 'elsewhere'
    (elsewhere / 'alerts').mkdir(parents=True)
    (elsewhere / 'alerts' / 'alerts.json').write_text('{"stolen":1}\n')
    (tree.home / 'logs').symlink_to(elsewhere)
    r = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'read_alerts'})
    assert r['ok'] is False and 'stolen' not in str(r)
    (tree.home / 'logs').unlink()
    (tree.home / 'logs').mkdir()
    (tree.home / 'logs' / 'alerts').symlink_to(elsewhere / 'alerts')
    r = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'read_alerts'})
    assert r['ok'] is False and 'stolen' not in str(r)


def test_a_folder_or_pipe_in_place_of_the_file_is_refused(tree):
    d = _alerts_dir(tree)
    (d / 'alerts.json').mkdir()
    assert B._do_wazuh_server({'op': 'wazuh_server', 'action': 'read_alerts'})['ok'] is False
    (d / 'alerts.json').rmdir()
    os.mkfifo(d / 'alerts.json')
    assert B._do_wazuh_server({'op': 'wazuh_server', 'action': 'read_alerts'})['ok'] is False


# ── disk: old manager logs go ────────────────────────────────────────────────────

def test_prune_removes_only_old_rotated_wazuh_logs_and_follows_no_link(tree):
    month = tree.home / 'logs' / 'alerts' / '2026' / 'Nov'
    month.mkdir(parents=True)
    tree.home.chmod(0o750)
    old = time.time() - 20 * 86400
    keep = {'ossec-alerts-30.json.gz', 'ossec-alerts-30.log.gz'}
    gone = {'ossec-alerts-01.json.gz', 'ossec-alerts-01.log.gz', 'ossec-alerts-01.json.sum'}
    for n in gone | keep | {'notes.txt', 'ossec-alerts-01.txt', 'ossec-alerts-01.json.gz\n'}:
        (month / n).write_text('x' * 100)
    for n in gone | {'notes.txt', 'ossec-alerts-01.txt', 'ossec-alerts-01.json.gz\n'}:
        os.utime(month / n, (old, old))
    outside = tree.tmp / 'outside'
    outside.mkdir()
    victim = outside / 'ossec-alerts-02.json.gz'
    victim.write_text('do not delete')
    os.utime(victim, (old, old))
    (tree.home / 'logs' / 'alerts' / '2026' / 'Dec').symlink_to(outside)
    r = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'prune'})
    assert r['ok'] and r['files'] == 3
    left = {p.name for p in month.iterdir()}
    assert left == keep | {'notes.txt', 'ossec-alerts-01.txt', 'ossec-alerts-01.json.gz\n'}   # a name with a trailing newline is not Wazuh's
    assert victim.exists()


# ── uninstall ────────────────────────────────────────────────────────────────────

@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_uninstall_keeps_the_alert_history_unless_purge_and_a_reinstall_finds_it(tree):
    assert _install()['ok']
    (tree.home / 'data' / 'indexer' / 'index.bin').write_text('history')
    pw = (tree.home / 'secrets' / 'admin.pw').read_text()
    (tree.home / 'compose.yml').write_text('x: 1\n')
    r = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'uninstall'})
    assert r['ok'] and (tree.home / 'data' / 'indexer' / 'index.bin').read_text() == 'history'
    assert not pathlib.Path(tree.paths['WSRV_GUARD_SCRIPT']).exists()
    assert not pathlib.Path(tree.paths['WSRV_GUARD_UNIT']).exists()
    assert not pathlib.Path(tree.paths['WSRV_SYSCTL']).exists()
    down = [c for c in tree.calls if c[:2] == ['docker', 'compose'] and 'down' in c]
    assert down and '-v' not in down[-1]
    assert _install()['ok']
    assert (tree.home / 'secrets' / 'admin.pw').read_text() == pw      # the same passwords as the history needs


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_uninstall_removes_the_ca_file_the_console_staged_for_caddy(tree):
    assert _install()['ok']
    ca = pathlib.Path(tree.paths['WSRV_CA_FILE'])
    ca.write_text('public certificate')
    (tree.home / 'compose.yml').write_text('x: 1\n')
    r = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'uninstall'})
    assert r['ok'] and not ca.exists()
    assert any('certificate file' in x for x in r['steps'])


def test_uninstall_with_nothing_installed_still_removes_a_stale_ca_file(tree, monkeypatch):
    ca = pathlib.Path(tree.paths['WSRV_CA_FILE'])
    ca.write_text('public certificate')
    monkeypatch.setattr(B, '_wsrv_containers', lambda: {})
    r = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'uninstall'})
    assert r['ok'] and r.get('nothing') is True and not ca.exists()


def test_uninstall_removes_a_link_in_place_of_the_ca_file_and_not_its_target(tree, monkeypatch, tmp_path):
    target = tmp_path / 'keep-me'
    target.write_text('private')
    ca = pathlib.Path(tree.paths['WSRV_CA_FILE'])
    ca.symlink_to(target)
    monkeypatch.setattr(B, '_wsrv_containers', lambda: {})
    assert B._do_wazuh_server({'op': 'wazuh_server', 'action': 'uninstall'})['ok']
    assert not ca.is_symlink() and target.read_text() == 'private'


@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_purge_removes_everything_this_module_made(tree):
    assert _install()['ok']
    r = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'uninstall', 'purge': True, 'confirm': B.WSRV_CONFIRM_PURGE})
    assert r['ok'] and not tree.home.exists()
    down = [c for c in tree.calls if c[:2] == ['docker', 'compose'] and 'down' in c]
    assert '-v' in down[-1]
    rms = [c for c in tree.calls if c[:3] == ['docker', 'image', 'rm']]
    assert len(rms) == 3
    assert B._do_wazuh_server({'op': 'wazuh_server', 'action': 'uninstall'}).get('nothing') is True


def test_the_guard_removal_undoes_exactly_the_jumps_the_guard_made(tree):
    B._wsrv_remove_guard()
    flat = [' '.join(c) for c in tree.calls]
    for chain, port in (('INFRATAK-WAZUHEV', 1514), ('INFRATAK-WAZUHENR', 1515)):
        assert any(f'-D DOCKER-USER -p tcp -m conntrack --ctorigdstport {port} --ctdir ORIGINAL -j {chain}' in c for c in flat)
        assert any(f'-t raw -D PREROUTING -p tcp --dport {port} --tcp-flags SYN,RST,ACK SYN ! -i lo -j {chain}-RAW' in c for c in flat)
        # a box that got the first 2a form (the port alone) has that jump taken away too
        assert any(f'-t raw -D PREROUTING -p tcp --dport {port} ! -i lo -j {chain}-RAW' in c for c in flat)
        assert any(f'-t raw -F {chain}-RAW' in c for c in flat) and any(f'-t raw -X {chain}-RAW' in c for c in flat)
        assert any(f'-F {chain}' in c for c in flat) and any(f'-X {chain}' in c for c in flat)


# ── the pieces the op depends on ─────────────────────────────────────────────────

def test_the_console_side_of_this_op_exists_in_the_dispatch_lists():
    src = (REPO / 'broker' / 'takwerx_broker.py').read_text()
    assert src.count("'wazuh_server'") >= 4      # gate, ops list, audit summary, dispatch

# ── found on a real box: a plain restart does not re-read the mounted files ─────

@pytest.mark.skipif(not HAS_OPENSSL, reason='openssl needed')
def test_a_new_enrollment_password_recreates_the_manager_never_just_restarts_it(tree, monkeypatch):
    """Red on a real box before this: `docker restart` left the OLD password in force (the image's
    init script fails at its second start), and the agent was told the password was wrong."""
    assert _install()['ok']
    tree.state['containers'] = ('infratak-wazuh-manager|running|Up 1 hour\n'
                                'infratak-wazuh-indexer|running|Up 1 hour\n'
                                'infratak-wazuh-dashboard|running|Up 1 hour\n')
    monkeypatch.setattr(B, '_wsrv_manager_ready', lambda seconds=150: True)
    tree.calls.clear()
    r = B._do_wazuh_server({'op': 'wazuh_server', 'action': 'enroll_open', 'addresses': ['10.0.0.5']})
    assert r['ok']
    flat = [' '.join(c) for c in tree.calls]
    assert any('compose' in c and '--force-recreate' in c and '--no-deps' in c and c.endswith('wazuh.manager') for c in flat)
    assert not any(c.startswith('docker restart') for c in flat)
    # and only the manager is touched, never the indexer (a recreate of the indexer is a data migration)
    assert not any('--force-recreate' in c and ('wazuh.indexer' in c or 'wazuh.dashboard' in c) for c in flat)


def test_a_changed_template_recreates_only_the_container_it_belongs_to():
    text = B._wsrv_compose_text()
    labels = {n: s['labels']['com.infratak.config'] for n, s in yaml.safe_load(text)['services'].items()}
    assert len(set(labels.values())) == 3 and all(re.fullmatch(r'[0-9a-f]{16}', v) for v in labels.values())
    # the label follows the file: a different manager config gives the manager a new label and nobody else
    import hashlib
    assert labels['wazuh.manager'] == hashlib.sha256(B._wsrv_ossec_conf().encode()).hexdigest()[:16]
    assert labels['wazuh.indexer'] == hashlib.sha256(B._wsrv_opensearch_yml().encode()).hexdigest()[:16]


def test_raw_guard_matches_new_connections_only_and_swaps_the_earlier_form():
    """Security (ops #1422, Dec 4): `raw` PREROUTING runs before connection tracking, so a rule on the port alone also
    drops the reply packets of an outgoing connection that leaves from that source port. The jump matches packets that
    ask for a NEW connection (SYN, not ACK, not RST), the same form as infra-TAK PR 921. A box that got the first form is
    offered Update (REVISION 3); the script puts the new jump in first and then removes the old one, so there is no gap and
    the chain never holds both."""
    script, _unit = B._wsrv_guard_files(['10.0.0.5'], ['10.0.0.7'])
    lines = script.splitlines()
    for port, chain in ((1514, 'INFRATAK-WAZUHEV'), (1515, 'INFRATAK-WAZUHENR')):
        new = f'-p tcp --dport {port} --tcp-flags SYN,RST,ACK SYN ! -i lo -j {chain}-RAW'
        old = f'-p tcp --dport {port} ! -i lo -j {chain}-RAW'
        assert B._wsrv_raw_rule(port, chain) == new and B._wsrv_raw_rule_old(port, chain) == old
        ins = [i for i, l in enumerate(lines) if f'-t raw -I PREROUTING {new}' in l]
        dele = [i for i, l in enumerate(lines) if f'-t raw -D PREROUTING {old}' in l]
        assert len(ins) == 1 and len(dele) == 1 and ins[0] < dele[0], 'the new jump must be in before the old one goes'
        # the only jump left in the chain after the old one is removed is the new form
        assert not [l for l in lines if '-I PREROUTING' in l and old in l]


def test_the_update_check_line_and_the_revision_move_together():
    """Security (ops #1422): the manager config must say `<update_check>no</update_check>` (off the call to
    cti.wazuh.com), and a box installed before that line was in the config is offered Update, which needs a higher
    REVISION. This fails if the rendered ossec.conf loses the line, or if the line is there and REVISION stayed at 1."""
    conf = B._wsrv_ossec_conf()
    assert '<update_check>no</update_check>' in conf and 'update_check>yes' not in conf
    from modules import wazuh_server as S
    assert S.REVISION >= 3, 'the rendered config or guard changed: a box installed earlier must be offered Update'
