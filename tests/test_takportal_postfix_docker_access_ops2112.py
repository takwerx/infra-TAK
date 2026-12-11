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

import os
import pathlib
import re
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')


def _cut(name):
    return re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M).group(0)


class _Run:
    def __init__(self, rc=0):
        self.returncode, self.stdout, self.stderr = rc, '', ''


def _load(tmp_path, backend, main_cf=None, rule_present=False):
    cf = tmp_path / 'main.cf'
    if main_cf is not None:
        cf.write_text(main_cf)
    calls, fw = [], []

    def run(cmd, **kw):
        calls.append(list(cmd))
        if '--query-rich-rule' in ' '.join(cmd):
            return _Run(0 if rule_present else 1)
        return _Run(0)

    def fw_allow_from(src, port, proto='tcp'):
        fw.append((src, port))
        return True, ''

    def write_priv(path, content, **kw):
        pathlib.Path(path).write_text(content)

    ns = {'os': os, 're': re, 'subprocess': type('S', (), {'run': staticmethod(run), 'PIPE': -1, 'STDOUT': -2}),
          '_sudo_wrap': lambda c: c, '_fw_backend': lambda: backend, '_fw_allow_from': fw_allow_from,
          '_write_priv': write_priv, '_POSTFIX_MAIN_CF': str(cf)}
    exec(re.search(r"^_POSTFIX_DOCKER_SRC = .*$", APP, re.M).group(0), ns)
    exec(_cut('_ensure_host_postfix_open_to_docker'), ns)
    return ns, cf, calls, fw


@pytest.mark.parametrize('backend', ['ufw', 'firewalld'])
def test_port_25_opens_to_docker_networks_only(tmp_path, backend):
    """The proof test: red on the base, where nothing opened port 25 without a local Authentik."""
    ns, cf, calls, fw = _load(tmp_path, backend, 'mynetworks = 127.0.0.0/8 [::1]/128 172.16.0.0/12\ninet_interfaces = all\n')
    assert ns['_ensure_host_postfix_open_to_docker']() is True
    assert fw == [('172.16.0.0/12', 25)]


def test_firewalld_rule_already_there_is_not_added_or_reloaded(tmp_path):
    ns, cf, calls, fw = _load(tmp_path, 'firewalld', 'mynetworks = 172.16.0.0/12\ninet_interfaces = all\n', rule_present=True)
    ns['_ensure_host_postfix_open_to_docker']()
    assert fw == []


def test_no_firewall_changes_nothing_and_does_not_fail(tmp_path):
    ns, cf, calls, fw = _load(tmp_path, None, 'mynetworks = 172.16.0.0/12\ninet_interfaces = all\n')
    assert ns['_ensure_host_postfix_open_to_docker']() is True
    assert fw == [] and calls == []


def test_main_cf_with_docker_network_is_left_alone(tmp_path):
    text = 'mynetworks = 127.0.0.0/8 [::1]/128 172.16.0.0/12\ninet_interfaces = all\n'
    ns, cf, calls, fw = _load(tmp_path, 'ufw', text)
    ns['_ensure_host_postfix_open_to_docker']()
    assert cf.read_text() == text
    assert not any('postfix' in ' '.join(c) for c in calls)


def test_older_main_cf_without_docker_network_gets_it_and_postfix_restarts(tmp_path):
    ns, cf, calls, fw = _load(tmp_path, 'ufw', 'inet_interfaces = localhost\nmynetworks = 127.0.0.0/8\nrelayhost = [x]:587\n')
    ns['_ensure_host_postfix_open_to_docker']()
    got = cf.read_text()
    assert 'mynetworks = 127.0.0.0/8 [::1]/128 172.16.0.0/12' in got
    assert 'inet_interfaces = all' in got
    assert got.count('mynetworks') == 1 and 'relayhost = [x]:587' in got
    assert ['systemctl', 'restart', 'postfix'] in calls


def test_missing_main_cf_still_opens_the_firewall(tmp_path):
    ns, cf, calls, fw = _load(tmp_path, 'ufw', None)
    ns['_ensure_host_postfix_open_to_docker']()
    assert fw == [('172.16.0.0/12', 25)]


def test_errors_never_raise(tmp_path):
    ns, cf, calls, fw = _load(tmp_path, 'ufw', 'mynetworks = 172.16.0.0/12\n')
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
