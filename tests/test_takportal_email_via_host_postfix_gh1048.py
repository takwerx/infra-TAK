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
"""GH #1048 — a TAK Portal on this box sends email through host Postfix.

The Email Relay used to hand TAK Portal the relay's upstream host and login. Sent straight
from the container, that mail failed: the portal-only login went stale unnoticed, and with
the login off Google's relay answered 421 at EHLO, because nodemailer names itself after
the container ID. Authentik already goes through host Postfix; the portal now does too.
A portal on another host has no Postfix next to it and keeps the upstream relay.
"""

import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
FROM = 'noreply@example.org'


def _cut(name):
    return re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M).group(0)


def _portal_email(settings):
    ns = {}
    exec(_cut('_portal_email_settings'), ns)
    return ns['_portal_email_settings'](settings)


LOGIN_RELAY = {'relay_host': 'smtp-relay.example.org', 'relay_port': '587',
               'smtp_user': 'relay-user', 'smtp_pass': 'not-a-real-secret',  # gitleaks:allow
               'from_addr': FROM, 'from_name': 'TAK Admin'}
NO_LOGIN_RELAY = {'relay_host': 'smtp-relay.example.org', 'relay_port': '587',
                  'smtp_user': '', 'smtp_pass': '', 'smtp_auth': False,
                  'from_addr': FROM, 'from_name': 'TAK Admin'}


@pytest.mark.parametrize('relay', [LOGIN_RELAY, NO_LOGIN_RELAY], ids=['login', 'no-login'])
@pytest.mark.parametrize('deployment', [None, {}, {'target_mode': 'local'}, {'target_mode': ' Local '}],
                         ids=['absent', 'empty', 'local', 'local-unnormalised'])
def test_on_box_portal_sends_through_host_postfix(relay, deployment):
    """The proof test: red on dev, where SMTP_HOST was the upstream relay and its login."""
    settings = {'email_relay': relay}
    if deployment is not None:
        settings['takportal_deployment'] = deployment
    got = _portal_email(settings)
    assert got['EMAIL_ENABLED'] == 'true'
    assert got['SMTP_HOST'] == 'host.docker.internal'
    assert got['SMTP_PORT'] == '25'
    assert got['SMTP_SECURE'] == 'false'
    assert got['SMTP_USER'] == '' and got['SMTP_PASS'] == ''
    assert got['SMTP_FROM'] == f'TAK Admin <{FROM}>'


def test_on_box_portal_never_receives_the_relay_password():
    got = _portal_email({'email_relay': LOGIN_RELAY})
    assert 'not-a-real-secret' not in repr(got)  # gitleaks:allow


@pytest.mark.parametrize('mode', ['remote', 'REMOTE', ' remote '])
def test_remote_portal_keeps_the_upstream_relay(mode):
    got = _portal_email({'email_relay': LOGIN_RELAY, 'takportal_deployment': {'target_mode': mode}})
    assert got['SMTP_HOST'] == 'smtp-relay.example.org'
    assert got['SMTP_PORT'] == '587'
    assert got['SMTP_USER'] == 'relay-user'
    assert got['SMTP_PASS'] == 'not-a-real-secret'  # gitleaks:allow


def test_no_relay_still_turns_portal_email_off():
    got = _portal_email({'email_relay': {}})
    assert got['EMAIL_ENABLED'] == 'false'
    assert got['SMTP_HOST'] == ''


def test_portal_container_can_resolve_host_docker_internal():
    """The portal's compose override maps host.docker.internal to the host for every app
    service (web and worker), which the on-box SMTP_HOST depends on."""
    override = _cut('_write_takportal_override')
    assert '_extra_hosts = "      - \\"host.docker.internal:host-gateway\\"\\n"' in override
    loop = override[override.index('for _svc in _takportal_app_services('):]
    assert '"    extra_hosts:\\n"' in loop and '{_extra_hosts}' in loop


def test_postfix_accepts_the_portal_container():
    """Postfix must accept the portal container. The relay's main.cf block listens on all
    interfaces and trusts the Docker networks of this box (ops #2206: each subnet that exists,
    not the whole 172.16.0.0/12 range); the Authentik SMTP step and the portal push open
    port 25 to those same subnets in the firewall."""
    import ipaddress
    import sys
    sys.path.insert(0, str(ROOT))
    import modules.emailrelay as er
    nets = ['172.17.0.0/16', '172.20.0.0/16']      # the default bridge and the portal's own network
    portal_ip = ipaddress.ip_address('172.20.0.5')
    for auth in (True, False):
        block = er.render_main_cf_block('smtp-relay.example.org', '587', smtp_auth=auth, networks=nets)
        assert 'inet_interfaces = all' in block
        assert 'mynetworks = 127.0.0.0/8 [::1]/128 172.17.0.0/16 172.20.0.0/16' in block
        assert '172.16.0.0/12' not in block
        assert any(portal_ip in ipaddress.ip_network(n) for n in nets)
    assert "'from', '172.16.0.0/12'" not in APP
    # the portal push opens port 25 through the per-network helper, never a /12 rule
    body = _cut('_ensure_host_postfix_open_to_docker')
    assert '_emailrelay_port25_open(nets' in body and '_fw_allow_from(' not in body
