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
"""Diagnostics point at a TAK Portal address with the wrong domain.

Field report (bcg-tak): TAK URL and TAK Portal Public URL were typed as bcg-tac.com on a box whose
domain is bcg-tak.com. The report printed both, with nothing to say that they differ.
"""

import ast
import ipaddress
import pathlib
import socket
import types
import urllib.parse

import pytest

APP = (pathlib.Path(__file__).resolve().parent.parent / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
NAMES = ('TAKPORTAL_DOMAIN_KEYS', '_url_host_is_address', '_diag_takportal_address_notes')
BUILT = {'TAK_URL': 'https://takserver.ops1.bcg-tak.com:8443/Marti',
         'TAK_PORTAL_PUBLIC_URL': 'https://takportal.ops1.bcg-tak.com',
         'AUTHENTIK_PUBLIC_URL': 'https://authentik.ops1.bcg-tak.com'}


def _notes(existing, fqdn='ops1.bcg-tak.com', tak_here=True, resolves=(), built=BUILT):
    looked_up = []

    def getaddrinfo(name, port):
        looked_up.append(name)
        if name not in resolves:
            raise socket.gaierror(-2, 'Name or service not known')

    ns = {'urllib': urllib, 'ipaddress': ipaddress, 'socket': types.SimpleNamespace(getaddrinfo=getaddrinfo),
          'os': types.SimpleNamespace(path=types.SimpleNamespace(isdir=lambda p: tak_here))}
    body = [n for n in TREE.body if getattr(n, 'name', None) in NAMES
            or (isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', None) in NAMES)]
    assert len(body) == len(NAMES)
    exec(compile(ast.Module(body=body, type_ignores=[]), 'app.py', 'exec'), ns)
    return ns['_diag_takportal_address_notes']({'fqdn': fqdn}, existing, built), looked_up


def test_the_typed_domain_from_the_field_report_is_named():
    out, _ = _notes(dict(BUILT, TAK_URL='https://takserver.ops1.bcg-tac.com:8443/Marti',
                         TAK_PORTAL_PUBLIC_URL='https://takportal.ops1.bcg-tac.com'))
    assert out == [
        "  TAK_URL: takserver.ops1.bcg-tac.com   <-- does not resolve; not under this box's domain "
        'ops1.bcg-tak.com (typo?); infra-TAK uses takserver.ops1.bcg-tak.com',
        "  TAK_PORTAL_PUBLIC_URL: takportal.ops1.bcg-tac.com   <-- does not resolve; not under this box's "
        'domain ops1.bcg-tak.com (typo?); infra-TAK uses takportal.ops1.bcg-tak.com']


def test_the_right_addresses_say_nothing_and_look_nothing_up():
    assert _notes(BUILT) == ([], [])
    assert _notes({k: v.upper().replace('HTTPS', 'https') for k, v in BUILT.items()}) == ([], [])


@pytest.mark.parametrize('value', [None, '', '   ', 'not a url', 'http://[broken', 'http://10.0.0.5:3000',
                                   'https://host.docker.internal:8443/Marti'])
def test_an_empty_broken_or_numeric_address_is_left_to_the_other_line(value):
    assert _notes({'TAK_URL': value, 'TAK_PORTAL_PUBLIC_URL': value}) == ([], [])


def test_another_name_under_the_domain_is_not_called_a_typo():
    out, _ = _notes(dict(BUILT, TAK_URL='https://tak.ops1.bcg-tak.com:8443/Marti'), resolves=('tak.ops1.bcg-tak.com',))
    assert out == ['  TAK_URL: tak.ops1.bcg-tak.com   <-- infra-TAK uses takserver.ops1.bcg-tak.com']
    out, _ = _notes(dict(BUILT, TAK_URL='https://xops1.bcg-tak.com:8443/Marti'), resolves=('xops1.bcg-tak.com',))
    assert '(typo?)' in out[0]


def test_a_tak_server_on_another_box_can_have_any_name():
    there = dict(BUILT, TAK_URL='https://tak.county.gov:8443/Marti')
    assert _notes(there, tak_here=False, resolves=('tak.county.gov',))[0] == []
    assert _notes(there, tak_here=False)[0] == ['  TAK_URL: tak.county.gov   <-- does not resolve']


def test_a_box_without_a_domain():
    out, _ = _notes({'TAK_PORTAL_PUBLIC_URL': 'https://portal.example.org'}, fqdn='', resolves=('portal.example.org',),
                    built={'TAK_PORTAL_PUBLIC_URL': 'http://10.0.0.5:3000'})
    assert out == []


def test_the_report_prints_them():
    src = next(ast.get_source_segment(APP, n) for n in TREE.body if getattr(n, 'name', '') == '_diag_section_takportal')
    assert 'out.extend(_diag_takportal_address_notes(settings, existing, _takportal_build_settings_dict(settings)))' in src
