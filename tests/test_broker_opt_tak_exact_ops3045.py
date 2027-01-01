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
"""Broker path policy: the console may not write the jars and scripts the broker runs
below /opt/tak (ops #3045, found in infra-TAK PR 1369).

Before: the whole `/opt/tak/` folder was in PATH_ALLOW, so a taken-over console could
make root copy a file over `certs/makeCert.sh`, `federation-hub/jars/federation-hub-manager.jar`
or `db-utils/SchemaManager.jar`, which the broker then runs as `tak` (or as root). `tak`
can read CoreConfig.xml (database and keystore passwords).

After: only the names the console really writes are allowed (static scan of app.py in
ops #3045). Reads of the folder are unchanged. Nothing is executed here: the rulebook is
called directly, as in test_broker_escapes_ops645.py.
"""

import base64
import importlib.util
import os
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
H = '/home/takwerx'


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops3045',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()

# What the broker (or TAK Server, started by the broker's scripts) runs from /opt/tak.
RUN_PATHS = [
    '/opt/tak/certs/makeCert.sh',
    '/opt/tak/certs/makeRootCa.sh',
    '/opt/tak/federation-hub/certs/makeCert.sh',
    '/opt/tak/federation-hub/certs/makeRootCa.sh',
    '/opt/tak/federation-hub/jars/federation-hub-manager.jar',
    '/opt/tak/db-utils/SchemaManager.jar',
    '/opt/tak/db-utils/upgrade-db.sh',
    '/opt/tak/db-utils/takserver-setup-db.sh',
    '/opt/tak/utils/UserManager.jar',
    '/opt/tak/utils/tak-portal-repair-certs.sh',
    '/opt/tak/takserver-pm.jar',
    '/opt/tak/apply-selinux.sh',
]


def _write_req(path, content=b'#!/bin/sh\nid\n', mode='w'):
    return {'op': 'write', 'path': path, 'mode': mode,
            'content_b64': base64.b64encode(content).decode()}


def _verdict(req):
    return B._evaluate(req)[0]


# --- the proof: a jar or script write is refused ---------------------------------------

@pytest.mark.parametrize('path', RUN_PATHS)
def test_write_op_to_a_run_path_is_denied(path):
    assert _verdict(_write_req(path)) == 'DENY', path
    assert _verdict(_write_req(path, mode='a')) == 'DENY', path


@pytest.mark.parametrize('path', RUN_PATHS)
@pytest.mark.parametrize('argv', [
    ['cp', H + '/x', '@'],
    ['cp', '-p', H + '/x', '@'],
    ['install', '-m', '755', H + '/x', '@'],
    ['tee', '@'],
    ['mv', H + '/x', '@'],
    ['mv', '@', H + '/x'],
    ['chmod', '755', '@'],
    ['chown', 'tak:tak', '@'],
    ['rm', '-f', '@'],
    ['ln', '-sf', H + '/x', '@'],
    ['touch', '@'],
])
def test_exec_against_a_run_path_is_denied(path, argv):
    argv = [path if a == '@' else a for a in argv]
    with pytest.raises(B.Denied):
        B.check_exec(argv)


@pytest.mark.parametrize('argv', [
    # copied into the folder: the tool puts the file there under the source's own name
    ['cp', H + '/makeCert.sh', '/opt/tak/certs'],
    ['cp', H + '/makeCert.sh', '/opt/tak/certs/'],
    ['cp', '-p', H + '/SchemaManager.jar', '/opt/tak'],
    ['install', '-m', '755', H + '/makeCert.sh', '/opt/tak/certs'],
    ['mv', H + '/makeCert.sh', '/opt/tak/certs'],
    ['mv', H + '/apply-selinux.sh', '/opt/tak'],
    ['ln', '-sf', H + '/makeCert.sh', '/opt/tak/certs'],
])
def test_a_copy_into_a_bare_folder_is_denied(argv):
    with pytest.raises(B.Denied):
        B.check_exec(argv)


def test_the_whole_folder_is_not_in_the_write_list():
    assert '/opt/tak/' not in B.PATH_ALLOW
    assert '/opt/tak' not in B.PATH_ALLOW
    assert '/opt/tak/' not in B.PATH_CLASS and '/opt/tak/' not in B.PATH_CLASS_PENDING
    for p in B.PATH_ALLOW:
        assert not (p.startswith('/opt/tak/') and p.count('/') <= 3 and p != '/opt/tak/lib/'
                    and p not in ('/opt/tak/snapshots/',)), p


# --- what the console really writes stays allowed --------------------------------------

LEGIT_WRITE = [
    '/opt/tak/CoreConfig.xml',
    '/opt/tak/CoreConfig.xml.infratak-prev',
    '/opt/tak/CoreConfig.xml.bak-le',
    '/opt/tak/CoreConfig.xml.pre-ldap.bak',
    '/opt/tak/CoreConfig.xml.bak-simulator',
    '/opt/tak/CoreConfig.example.xml',
    '/opt/tak/UserAuthenticationFile.xml',
    '/opt/tak/setenv.sh',
    '/opt/tak/nodered-ctx-backup.json',
    '/opt/tak/certs/files/takserver.pem',
    '/opt/tak/certs/files/takserver-le.jks',
    '/opt/tak/certs/files/takdb-root.crt',
    '/opt/tak/certs/files/ca.pem.w1hold',
    '/opt/tak/certs/cert-metadata.sh',
    '/opt/tak/certs/cert-metadata.sh.original',
    '/opt/tak/certs/config.cfg',
    '/opt/tak/certs/keycloak.der',
    '/opt/tak/snapshots/2026-01-01/CoreConfig.xml',
    '/opt/tak/conf/plugins/my-plugin.yaml',
    '/opt/tak/lib/my-plugin.jar',
    '/opt/tak/federation-hub/configs/federation-hub-broker.yml',
    '/opt/tak/federation-hub/configs/federation-hub-ui.yml',
    '/opt/tak/federation-hub/policies/fedhub-install-placeholder',
    '/opt/tak/federation-hub/certs/cert-metadata.sh',
    '/opt/tak/federation-hub/certs/files/webadmin-fed.pem',
    '/opt/tak/federation-hub/logs/federation-hub-ui.log',
]


@pytest.mark.parametrize('path', LEGIT_WRITE)
def test_write_op_the_console_needs_is_allowed(path):
    # the 4 shell scripts have their text checked (ops #3049): a comment line is a valid text
    text = b'# x\n' if path in B._OPT_TAK_SCRIPTS else b'x'
    assert _verdict(_write_req(path, text)) == 'ALLOW', path


@pytest.mark.parametrize('path', LEGIT_WRITE + [p for p in RUN_PATHS if p != '/opt/tak/apply-selinux.sh']
                         + ['/opt/tak/retention-policy.yml', '/opt/tak/logs/takserver.log'])
def test_read_op_is_unchanged(path):
    assert B._evaluate({'op': 'read', 'path': path})[0] == 'ALLOW', path


@pytest.mark.parametrize('argv', [
    ['cp', '-p', '/opt/tak/CoreConfig.xml', '/opt/tak/CoreConfig.xml.bak-le'],
    ['cp', '-p', '/opt/tak/CoreConfig.xml', '/opt/tak/snapshots/x/CoreConfig.xml'],
    ['cp', '-rp', '/opt/tak/certs/files', '/opt/tak/snapshots/x/files'],
    ['cp', '-p', '/opt/tak/certs/files/ca.pem', '/opt/tak/certs/files/ca.pem.w1hold'],
    ['cp', H + '/p.jar', '/opt/tak/lib/p.jar'],
    ['cp', H + '/p.yaml', '/opt/tak/conf/plugins/p.yaml'],
    ['install', '-m', '600', '/tmp/nr_ctx_global.json', '/opt/tak/nodered-ctx-backup.json'],
    ['install', '-m', '640', H + '/c.xml', '/opt/tak/CoreConfig.xml'],
    ['cat', '/opt/tak/nodered-ctx-backup.json'],
    ['cat', '/opt/tak/CoreConfig.xml'],
    ['cat', '/opt/tak/db-utils/some-readme.txt'],
    ['chmod', '640', '/opt/tak/CoreConfig.xml'],
    ['chmod', '500', '/opt/tak/certs/cert-metadata.sh'],
    ['chmod', '600', '/opt/tak/certs/cert-metadata.sh'],
    ['chmod', '-R', 'g+rwX', '/opt/tak/certs/files'],
    ['chown', '-h', 'tak:tak', '/opt/tak/CoreConfig.xml'],
    ['chown', '-h', 'tak:tak', '/opt/tak/UserAuthenticationFile.xml'],
    ['chown', '-R', '-h', 'tak:tak', '/opt/tak/certs'],
    ['chown', '-R', '-h', 'tak:tak', '/opt/tak/certs/files'],
    ['mkdir', '-p', '/opt/tak/certs'],
    ['mkdir', '-p', '/opt/tak/certs/files'],
    ['mkdir', '-p', '/opt/tak/snapshots/x'],
    ['mkdir', '-p', '/opt/tak/lib'],
    ['mkdir', '-p', '/opt/tak/federation-hub/policies'],
    ['touch', '/opt/tak/federation-hub/policies/fedhub-install-placeholder'],
    ['mv', '-f', '/opt/tak/certs/files/a.p12', '/opt/tak/certs/files/b.p12'],
    ['rm', '-f', '/opt/tak/certs/files/a.p12'],
    ['rm', '-rf', '/opt/tak/snapshots/x'],
    # cert rotation parks takserver-le.* here and moves it back (app.py, Step 1/8)
    ['mkdir', '-p', '/opt/tak/certs/.le-keep'],
    ['mv', '/opt/tak/certs/files/takserver-le.jks', '/opt/tak/certs/.le-keep/takserver-le.jks'],
    ['mv', '/opt/tak/certs/.le-keep/takserver-le.jks', '/opt/tak/certs/files/takserver-le.jks'],
    ['rm', '-rf', '/opt/tak/certs/.le-keep'],
    ['rm', '-rf', '/opt/tak/certs/files'],
    ['rm', '-f', '/opt/tak/CoreConfig.xml.backup'],
    ['rm', '-f', '/opt/tak/lib/p.jar'],
    ['rm', '-f', '/opt/tak/conf/plugins/p.yaml'],
    ['rm', '-f', '/opt/tak/renew-letsencrypt.sh'],
    ['rm', '-rf', '/opt/tak'],
    ['ln', '-sfn', B.TAK_BUNDLE_DIR + '/tak', '/opt/tak'],
    # the postinst recovery: folders and names the package would unpack
    ['mkdir', '-p', '/opt/tak/config'],
    ['mkdir', '-p', '/opt/tak/messaging'],
    ['mkdir', '-p', '/opt/tak/db-utils'],
    ['rmdir', '/opt/tak/config/takserver-config'],
])
def test_exec_the_console_needs_is_allowed(argv):
    B.check_exec(argv)


# --- the postinst recovery stubs: one fixed text, a name that is not there yet ----------

STUB = ('#!/bin/sh\n'
        '# infra-TAK: placeholder until package files are restored — run: apt reinstall takserver .deb\n'
        'exit 0\n').encode()


def test_postinst_stub_write_is_allowed_only_in_its_one_shape(monkeypatch):
    monkeypatch.setattr(os.path, 'lexists', lambda p: False)
    for p in ('/opt/tak/config/takserver-config.sh', '/opt/tak/messaging/takserver-messaging.sh',
              '/opt/tak/utils/_infra_tak_placeholder_for_postinst.sh'):
        assert _verdict(_write_req(p, STUB)) == 'ALLOW', p
    # other text, an append, a name that is not a .sh, a path with ..
    assert _verdict(_write_req('/opt/tak/config/takserver-config.sh', STUB + b'id\n')) == 'DENY'
    assert _verdict(_write_req('/opt/tak/config/takserver-config.sh', b'#!/bin/sh\nid\n')) == 'DENY'
    assert _verdict(_write_req('/opt/tak/config/takserver-config.sh', STUB, mode='a')) == 'DENY'
    assert _verdict(_write_req('/opt/tak/config/x.jar', STUB)) == 'DENY'
    assert _verdict(_write_req('/opt/tak/config/../../etc/cron.d/x.sh', STUB)) == 'DENY'
    assert _verdict(_write_req('/etc/cron.d/x.sh', STUB)) == 'DENY'


def test_postinst_stub_never_replaces_a_file_that_is_there(monkeypatch):
    monkeypatch.setattr(os.path, 'lexists', lambda p: True)
    for p in ('/opt/tak/config/takserver-config.sh', '/opt/tak/certs/makeCert.sh',
              '/opt/tak/db-utils/upgrade-db.sh'):
        assert _verdict(_write_req(p, STUB)) == 'DENY', p


# --- the class table keeps one entry per allowed name -----------------------------------

def test_every_allowed_opt_tak_name_has_a_class():
    names = [p for p in set(B.PATH_ALLOW) | set(B.PATH_ALLOW_EXACT) if p.startswith('/opt/tak/')
             or p == '/opt/tak']
    assert names
    for p in names:
        assert p in B.PATH_CLASS, p
    # the name TAK loads code from stays listed as pending (ops #3048), not hidden
    assert '/opt/tak/lib/' in B.PATH_CLASS_PENDING
    # the shell scripts moved to the write-content check (ops #3049)
    for p in ('/opt/tak/setenv.sh', '/opt/tak/certs/cert-metadata.sh'):
        assert p in B._OPT_TAK_SCRIPTS and p not in B.PATH_CLASS_PENDING, p
