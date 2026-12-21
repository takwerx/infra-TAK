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
"""Broker: the keys of Caddy's own CA (ssl_mode `internal`) stay out of the console's reach.

The root and intermediate keys sign a certificate for any name, trusted by every device that
installed the root. /var/lib/caddy/ is on the allowlist for the Let's Encrypt certificate reads,
so the CA folder is denied as a whole, the two public certificates are readable, and recursive
operations on a folder above it are refused. Nothing is executed: the rulebook is called directly.
"""

import importlib.util
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_caddy_ca',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()
PKI = '/var/lib/caddy/.local/share/caddy/pki'
LOCAL = PKI + '/authorities/local'
LE = ('/var/lib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory/'
      'tak.example.com/tak.example.com')
H = '/home/takwerx'


@pytest.mark.parametrize('path', [LOCAL + '/root.key', LOCAL + '/intermediate.key', PKI,
                                  PKI + '/', LOCAL, LOCAL + '/../local/root.key'])
@pytest.mark.parametrize('readonly', [False, True])
def test_the_keys_and_the_folder_are_denied(path, readonly):
    with pytest.raises(B.Denied):
        B._path_allowed(path, readonly=readonly)


@pytest.mark.parametrize('name', ['root.crt', 'intermediate.crt'])
def test_the_public_certificates_are_readable(name):
    assert B._path_allowed(f'{LOCAL}/{name}', readonly=True) == f'{LOCAL}/{name}'


@pytest.mark.parametrize('name', ['root.crt', 'intermediate.crt'])
def test_the_public_certificates_are_not_writable(name):
    with pytest.raises(B.Denied):
        B._path_allowed(f'{LOCAL}/{name}')


ESCAPES = [
    ['cat', LOCAL + '/root.key'],
    ['cp', LOCAL + '/root.key', '/var/lib/takwerx-console/k'],
    ['cp', '-r', PKI, '/var/lib/takwerx-console/x'],
    ['cp', '-a', '/var/lib/caddy', '/var/lib/takwerx-console/x'],
    ['cp', '-rp', '/var/lib/caddy/.local/share/caddy', '/var/lib/takwerx-console/x'],
    ['cp', '-a', '/var/lib/takwerx-console/pki', '/var/lib/caddy/.local/share/caddy'],
    ['mv', '/var/lib/caddy/.local', '/var/lib/takwerx-console/x'],
    ['mv', LOCAL + '/root.key', '/var/lib/takwerx-console/k'],
    ['chmod', '-R', 'o+r', '/var/lib/caddy'],
    ['chmod', 'o+r', LOCAL + '/root.key'],
    ['chown', '-R', 'takwerx', '/var/lib/caddy/.local/share'],
    ['rm', '-rf', '/var/lib/caddy/.local/share/caddy'],
    ['docker', 'cp', '/var/lib/caddy', 'c:/x'],
    ['docker', 'cp', LOCAL + '/root.key', 'c:/x'],
]


@pytest.mark.parametrize('argv', ESCAPES, ids=lambda a: ' '.join(a)[:70])
def test_a_way_to_the_keys_is_refused(argv):
    with pytest.raises(B.Denied):
        B.check_exec(list(argv))


LEGIT = [
    # the console's own shapes on the Caddy data folder (MediaMTX and the TAK cert sync)
    ['chmod', 'g+rx', '/var/lib/caddy'],
    ['chmod', 'g+rx', '/var/lib/caddy/.local/share/caddy/certificates'],
    ['chmod', 'g+r', LE + '.crt', LE + '.key'],
    ['cp', LE + '.crt', '/var/lib/takwerx-console/le.crt'],
    ['cat', LE + '.crt'],
]


@pytest.mark.parametrize('argv', LEGIT, ids=lambda a: ' '.join(a)[:70])
def test_the_console_shapes_still_pass(argv):
    B.check_exec(list(argv))


def test_lets_encrypt_reads_still_pass():
    assert B._path_allowed(LE + '.key', readonly=True)
