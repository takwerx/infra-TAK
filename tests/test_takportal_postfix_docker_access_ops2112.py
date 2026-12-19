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
"""ops #2112 (GH #1048): the on-box TAK Portal sends through host Postfix, so port 25 must be
open to the Docker networks even on a box with no local Authentik.

Before: the firewall rule for port 25 came only from the Authentik SMTP step. A box with the
Email Relay and a local TAK Portal but a remote (or no) Authentik kept port 25 closed, and the
portal's mail timed out while the portal still said it was sent.
"""

import ipaddress
import json
import os
import pathlib
import re
import subprocess
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
sys.path.insert(0, str(ROOT))
import modules.emailrelay as er  # noqa: E402

# Docker bridge networks of a box with a TAK Portal: the default bridge, and the portal's own.
PORTAL_NETS = ['172.17.0.0/16', '172.20.0.0/16']
PORTAL_CONTAINER_IP = '172.20.0.5'
NEIGHBOR_IP = '172.28.4.9'     # inside the old /12 trust range, on no Docker network of this box
OLD_WIDE = 'mynetworks = 127.0.0.0/8 [::1]/128 172.16.0.0/12\ninet_interfaces = all\n'


def _cut(name):
    return re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M).group(0)


class _Run:
    def __init__(self, rc=0, out=''):
        self.returncode, self.stdout, self.stderr = rc, out, ''


def _docker(nets):
    """A `docker` that lists one bridge network per subnet; nets=None means Docker is silent."""
    def run(cmd, **kw):
        if nets is None:
            return _Run(1)
        if 'ls' in cmd:
            return _Run(0, '\n'.join(f'net{i}' for i in range(len(nets))))
        return _Run(0, '\n'.join(json.dumps([{'Subnet': n}]) for n in nets))
    return run


def _load(tmp_path, backend, main_cf=None, nets=PORTAL_NETS):
    cf = tmp_path / 'main.cf'
    if main_cf is not None:
        cf.write_text(main_cf)
    calls, fw, fw_rm = [], [], []

    def run(cmd, **kw):
        calls.append(list(cmd))
        return _Run(0)

    def fw_allow_from(src, port, proto='tcp'):
        fw.append((src, port))
        return True, ''

    def fw_remove_from(src, port, proto=None):
        fw_rm.append((src, port))
        return True, ''

    def write_priv(path, content, **kw):
        pathlib.Path(path).write_text(content)

    ns = {'os': os, 're': re, 'subprocess': type('S', (), {'run': staticmethod(run), 'PIPE': -1, 'STDOUT': -2}),
          '_sudo_wrap': lambda c: c, '_fw_backend': lambda: backend, '_fw_allow_from': fw_allow_from,
          '_fw_remove_from': fw_remove_from, '_write_priv': write_priv, '_POSTFIX_MAIN_CF': str(cf),
          'mod_registry': types.SimpleNamespace(emailrelay=er),
          '_MODULE_CTX': {'probe_run': _docker(nets), '_sudo_wrap': lambda c: c}}
    exec(_cut('_emailrelay_port25_open'), ns)
    exec(_cut('_ensure_host_postfix_open_to_docker'), ns)
    return ns, cf, calls, fw, fw_rm


def _trusted(cf_text):
    line = [ln for ln in cf_text.splitlines() if ln.startswith('mynetworks')][-1]
    return [ipaddress.ip_network(t.strip('[]').replace(']/', '/'), strict=False) for t in line.split('=', 1)[1].split()]


def _accepts(cf_text, ip):
    return any(ipaddress.ip_address(ip) in n for n in _trusted(cf_text))


@pytest.mark.parametrize('backend', ['ufw', 'firewalld'])
def test_port_25_opens_to_each_docker_network_only(tmp_path, backend):
    """The proof test: red on the base, where nothing opened port 25 without a local Authentik.
    ops #2206: one rule per Docker network of this box, then the old wide rule goes."""
    ns, cf, calls, fw, fw_rm = _load(tmp_path, backend, OLD_WIDE)
    assert ns['_ensure_host_postfix_open_to_docker']() is True
    assert fw == [(n, 25) for n in PORTAL_NETS]
    assert ('172.16.0.0/12', 25) in fw_rm


def test_portal_container_is_trusted_and_a_neighbor_is_not(tmp_path):
    """The customer action of #1048 (the portal container sends mail through host Postfix)
    still works after the #2206 hardening, and an address in the old range that is on no
    Docker network of this box is no longer trusted."""
    ns, cf, calls, fw, fw_rm = _load(tmp_path, 'ufw', OLD_WIDE)
    ns['_ensure_host_postfix_open_to_docker']()
    got = cf.read_text()
    assert _accepts(got, PORTAL_CONTAINER_IP)
    assert _accepts(got, '172.17.0.2')
    assert _accepts(got, '127.0.0.1')
    assert not _accepts(got, NEIGHBOR_IP)
    assert '172.16.0.0/12' not in got
    assert any(ipaddress.ip_address(PORTAL_CONTAINER_IP) in ipaddress.ip_network(s) for s, _p in fw)


def test_no_firewall_leaves_the_firewall_alone_and_does_not_fail(tmp_path):
    good = 'mynetworks = 127.0.0.0/8 [::1]/128 172.17.0.0/16 172.20.0.0/16\ninet_interfaces = all\n'
    ns, cf, calls, fw, fw_rm = _load(tmp_path, None, good)
    assert ns['_ensure_host_postfix_open_to_docker']() is True
    assert fw == [] and fw_rm == [] and calls == []


def test_main_cf_with_the_docker_networks_is_left_alone(tmp_path):
    text = 'mynetworks = 127.0.0.0/8 [::1]/128 172.17.0.0/16 172.20.0.0/16\ninet_interfaces = all\n'
    ns, cf, calls, fw, fw_rm = _load(tmp_path, 'ufw', text)
    ns['_ensure_host_postfix_open_to_docker']()
    assert cf.read_text() == text
    assert not any('postfix' in ' '.join(c) for c in calls)


def test_older_main_cf_gets_the_docker_networks_and_postfix_restarts(tmp_path):
    ns, cf, calls, fw, fw_rm = _load(tmp_path, 'ufw', 'inet_interfaces = localhost\nmynetworks = 127.0.0.0/8\nrelayhost = [x]:587\n')
    ns['_ensure_host_postfix_open_to_docker']()
    got = cf.read_text()
    assert 'mynetworks = 127.0.0.0/8 [::1]/128 172.17.0.0/16 172.20.0.0/16' in got
    assert 'inet_interfaces = all' in got
    assert got.count('mynetworks') == 1 and 'relayhost = [x]:587' in got
    assert ['systemctl', 'restart', 'postfix'] in calls


def test_missing_main_cf_still_opens_the_firewall(tmp_path):
    ns, cf, calls, fw, fw_rm = _load(tmp_path, 'ufw', None)
    ns['_ensure_host_postfix_open_to_docker']()
    assert fw == [(n, 25) for n in PORTAL_NETS]


def test_docker_silent_changes_nothing(tmp_path):
    """Docker gives no list: keep the old trust list and the old rule, say so, never raise."""
    ns, cf, calls, fw, fw_rm = _load(tmp_path, 'ufw', OLD_WIDE, nets=None)
    assert ns['_ensure_host_postfix_open_to_docker']() is False
    assert cf.read_text() == OLD_WIDE
    assert fw == [] and fw_rm == [] and calls == []


def test_errors_never_raise(tmp_path):
    ns, cf, calls, fw, fw_rm = _load(tmp_path, 'ufw', OLD_WIDE)
    ns['_fw_allow_from'] = lambda *a, **k: (_ for _ in ()).throw(RuntimeError('boom'))
    assert ns['_ensure_host_postfix_open_to_docker']() is False


def test_push_opens_the_door_only_for_the_host_postfix_path():
    body = _cut('_takportal_push_settings')
    assert '_ensure_host_postfix_open_to_docker' in body
    assert "_portal_email_settings(settings).get('SMTP_HOST') == 'host.docker.internal'" in body
    # the merged settings are JSON text (found on the box, test12): never call .get on them
    assert "_merged.get(" not in body
    # the door opens before the file is written to the container
    assert body.index('_ensure_host_postfix_open_to_docker') < body.index('_takportal_write_settings_json')


def _run_push(settings):
    """Run the real _takportal_push_settings with fakes; the merged settings are JSON TEXT, as on a box."""
    seen = []
    ns = {'_takportal_web_running': lambda: True, 'load_settings': lambda: settings,
          '_takportal_merged_settings_json': lambda s: '{"SMTP_HOST": "x"}',
          'TakPortalSettingsUnreadable': type('E', (Exception,), {}),
          '_takportal_write_settings_json': lambda m, plog=None: (seen.append('write') or (True, '')),
          '_takportal_restart': lambda: True,
          '_ensure_host_postfix_open_to_docker': lambda log=None: seen.append('open'),
          '_portal_email_settings': None}
    exec(_cut('_portal_email_settings'), ns)
    exec(_cut('_takportal_push_settings'), ns)
    assert ns['_takportal_push_settings'](plog=lambda m: seen.append('LOG ' + m)) is True
    return seen


RELAY = {'relay_host': 'r.example.org', 'relay_port': '587', 'smtp_user': 'u', 'smtp_pass': 'p',
         'from_addr': 'a@example.org', 'from_name': 'TAK'}


def test_push_with_an_on_box_portal_opens_the_door_before_writing():
    seen = _run_push({'email_relay': RELAY})
    assert [x for x in seen if not x.startswith('LOG')] == ['open', 'write']
    assert not [x for x in seen if x.startswith('LOG takportal settings push error')]


@pytest.mark.parametrize('settings', [{}, {'email_relay': RELAY, 'takportal_deployment': {'target_mode': 'remote'}}],
                         ids=['no-relay', 'remote-portal'])
def test_push_leaves_the_firewall_alone_when_the_portal_does_not_use_host_postfix(settings):
    seen = _run_push(settings)
    assert 'open' not in seen and 'write' in seen
