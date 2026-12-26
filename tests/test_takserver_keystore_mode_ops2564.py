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
"""The TAK Server's own keystores are closed to everyone but TAK (ops #2564).

makeCert.sh gives takserver.p12 and takserver.jks mode 0644. Both hold the server's private key,
protected only by the keystore password. The signer switch and the names fix copy them with
`cp -p`, so their dated backups are 0644 too.

The CA file-mode step (ops #831) now closes them as well: native owner and group `tak`, mode 0640;
a TAK container keeps its group bits and loses the "other" bits. takserver.pem, takserver.csr,
takserver-le.jks and every client file keep their modes. The folder layout and the fixtures are
the ones of test_ca_private_key_ops831.py.
"""

import os

import pytest

pytest.importorskip('flask')

from test_ca_private_key_ops831 import (  # noqa: E402,F401  (the fixtures are used by name)
    _Harness, _func, _mode, cert_template, certs, h,
)

STAMP = '20261224-010101'
BACKUPS = [f'takserver.{ext}.{STAMP}' for ext in ('p12', 'jks', 'key')]
SERVER_KEYSTORES = ['takserver.p12', 'takserver.jks'] + BACKUPS
NOT_KEYSTORES = ['takserver.pem', 'takserver.csr', f'takserver.pem.{STAMP}', f'takserver.csr.{STAMP}',
                 'takserver-le.jks', 'takserver-trusted.pem', 'admin.p12', 'admin.jks']


@pytest.fixture
def server_certs(certs):
    """The folder as a box has it after a signer switch: takserver.jks next to the p12 (both
    0644, as makeCert.sh leaves them), and the dated backups `cp -p` made."""
    (certs / 'takserver.jks').write_bytes((certs / 'takserver.p12').read_bytes())
    for n in BACKUPS + [f'takserver.pem.{STAMP}', f'takserver.csr.{STAMP}']:
        src = n.split('.')[0] + '.' + n.split('.')[1]
        (certs / n).write_bytes((certs / src).read_bytes() if (certs / src).exists() else b'x')
    (certs / 'takserver.csr').write_bytes(b'-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n')
    (certs / f'takserver.csr.{STAMP}').write_bytes((certs / 'takserver.csr').read_bytes())
    (certs / 'takserver-le.jks').write_bytes(b'le')
    for n in SERVER_KEYSTORES + NOT_KEYSTORES:
        if (certs / n).exists() and not (certs / n).is_symlink():
            os.chmod(certs / n, 0o600 if n.endswith(('.key', f'.key.{STAMP}')) else 0o644)
    return certs


def test_native_the_server_keystores_and_their_backups_become_640(h, server_certs):
    fixed, left = h.lockdown()
    assert not left, left
    for n in ['takserver.p12', 'takserver.jks', f'takserver.p12.{STAMP}', f'takserver.jks.{STAMP}']:
        assert _mode(server_certs / n) == 0o640, f'{n} is {oct(_mode(server_certs / n))}'
    assert any(f.startswith('takserver.p12 644->640') for f in fixed), fixed
    assert any(f.startswith(f'takserver.jks.{STAMP} 644->640') for f in fixed), fixed


@pytest.mark.parametrize('name', NOT_KEYSTORES)
def test_native_everything_that_is_not_a_server_keystore_keeps_its_mode(h, server_certs, name):
    h.lockdown()
    assert _mode(server_certs / name) == 0o644


def test_native_only_tightens_and_leaves_a_clean_folder_alone(h, server_certs):
    os.chmod(server_certs / 'takserver.p12', 0o400)
    h.lockdown()
    assert _mode(server_certs / 'takserver.p12') == 0o400       # 0400 is tighter than 0640: not raised
    assert _mode(server_certs / 'takserver.key') == 0o600       # makeCert.sh already closed the key
    h.priv.clear()
    assert h.lockdown() == ([], [])
    assert not h.priv


def test_native_a_keystore_tak_does_not_own_is_given_to_tak_first(h, server_certs, monkeypatch):
    import pwd
    real = pwd.getpwnam
    monkeypatch.setattr(pwd, 'getpwnam',
                        lambda n: type('P', (), {'pw_uid': os.getuid() + 1})() if n == 'tak' else real(n))
    fixed, left = h.lockdown()
    path = str(server_certs / 'takserver.p12')
    assert ['chown', '-h', 'tak:tak', path] in h.priv
    # the test's chown does nothing: TAK keeps its read, the file is reported
    assert ['chmod', '640', path] not in h.priv
    assert _mode(path) == 0o644 and 'takserver.p12' in left


def test_a_link_with_a_keystore_name_is_never_followed(h, server_certs, tmp_path):
    outside = tmp_path / 'outside'
    outside.write_text('x')
    os.chmod(outside, 0o644)
    os.symlink(outside, server_certs / 'takserver.p12.evil')
    h.lockdown()
    assert _mode(outside) == 0o644
    assert not any(str(outside) in ' '.join(c) for c in h.priv), h.priv


def test_the_lockdown_opens_no_keystore(h, server_certs):
    h.lockdown()
    assert not h.priv_reads


def test_container_keeps_the_group_and_closes_other(server_certs, tmp_path):
    h = _Harness(server_certs, tmp_path, container=True)
    os.chmod(server_certs / 'takserver.p12', 0o664)             # _container_own_tree: g+rwX
    fixed, left = h.lockdown()
    assert not left, left
    assert _mode(server_certs / 'takserver.p12') == 0o660
    assert _mode(server_certs / 'takserver.jks') == 0o640
    assert not any(c[0] == 'chown' for c in h.priv)


def test_a_snapshot_copy_is_closed_without_an_owner_change(h, server_certs):
    fixed, left = h.lockdown(cert_dir=str(server_certs), live=False)
    assert not left
    assert _mode(server_certs / 'takserver.p12') == 0o640
    assert not any(c[0] == 'chown' for c in h.priv)


def test_the_startup_converge_reaches_the_live_folder(h, server_certs):
    fixed, left = h.ns['_tak_ca_private_lockdown_all'](lambda m: None)
    assert not left
    assert _mode(server_certs / 'takserver.jks') == 0o640


def test_the_server_keystores_stay_in_the_download_list(h, server_certs):
    """The lockdown is not a CA verdict: Browse Certificates still lists and serves them."""
    verdict = h.ns['_ca_private_files'](str(server_certs), deep=False)
    for n in SERVER_KEYSTORES:
        assert n not in verdict, n


@pytest.mark.parametrize('fn', ['takserver_server_cert_fix', 'takserver_server_cert_signer'])
def test_the_signer_switch_and_the_names_fix_close_the_keys_before_the_restart(fn):
    body = _func(fn)
    assert '_tak_ca_private_lockdown(' in body
    restart = body.index("Step 3/4: Restarting") if fn.endswith('signer') else body.index("Step 4/4: Restarting")
    assert body.index('close_keys()', body.index('def restore')) < restart
    # restore() copies the old files back with `cp -p`: it closes them again
    restore = body[body.index('def restore'):body.index('try:', body.index('def restore'))]
    assert 'close_keys()' in restore
