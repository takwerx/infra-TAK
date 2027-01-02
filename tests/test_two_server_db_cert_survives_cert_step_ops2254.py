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
"""A two-server core keeps its database root cert through the cert step (ops #2254).

On Rocky/RHEL the two-server core seeds CoreConfig.xml and stamps sslRootCert=
/opt/tak/certs/files/takdb-root.crt BEFORE the cert step. The cert step runs
`rm -rf /opt/tak/certs/files`, so TAK started with sslRootCert pointing at a missing file,
its JDBC pool failed, and 8443 never came up. Each test cuts the real function out of
app.py and runs it with the file system calls faked:

1. The helper writes the pinned cert when the file is gone, leaves a good file alone,
   and does nothing outside a two-server core.
2. The converge still stamps only when the cert is verifiably on disk.
3. The deploy (before TAK starts) and Rotate CA (before its restart) call the helper.
4. The split-DB TLS retrofit restarts TAK when it had to write the cert again.
"""

import os
import pathlib
import re
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'
PATH = '/opt/tak/certs/files/takdb-root.crt'


def _cut(name):
    m = re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M)
    return m.group(0) if m else None


class _Disk:
    """A fake privileged file system: path -> text. A missing path raises, like _read_priv."""

    def __init__(self, files=None, write_ok=True):
        self.files = dict(files or {})
        self.write_ok = write_ok
        self.writes = []
        self.dirs = []
        self.cmds = []

    def read(self, p):
        if p not in self.files:
            raise RuntimeError('No such file: ' + p)
        return self.files[p]

    def write(self, p, c):
        self.writes.append(p)
        if self.write_ok:
            self.files[p] = c

    def makedirs(self, p):
        self.dirs.append(p)

    def run(self, cmd, **kw):
        self.cmds.append(cmd)
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')


def _cfg(mode='two_server', pem=PEM, host='10.0.0.2'):
    return {'mode': mode, 'server_one': {'host': host}, 'database': {'ssl_root_cert_pem': pem}}


def _ns(disk, cfg):
    n = {'os': os, 're': re, 'TAK_DB_TLS_ROOTCERT_PATH': PATH,
         'load_settings': lambda: {}, '_get_tak_deployment_config': lambda s: cfg,
         '_read_priv': disk.read, '_write_priv': disk.write, '_makedirs_priv': disk.makedirs,
         '_sudo_wrap': lambda a: a, 'print': lambda *a, **k: None,
         'subprocess': types.SimpleNamespace(run=disk.run),
         'CONFIG_DIR': str(REPO / 'tests' / 'no-such-config')}  # ops #2976: no saved link choice
    for fn in ('_ensure_db_tls_rootcert', '_coreconfig_db_tls_converge'):
        src = _cut(fn)
        assert src, fn
        exec(compile(src, 'app.py:' + fn, 'exec'), n)
    return n


CC = ('<Configuration><repository><connection url="jdbc:postgresql://10.0.0.2:5432/cot" '
      'username="martiuser" password="x"/></repository></Configuration>')


# ---- the helper -------------------------------------------------------------------------------

def test_a_wiped_cert_file_is_written_again():
    disk = _Disk()  # the cert step removed the folder
    ns = _ns(disk, _cfg())
    assert ns['_ensure_db_tls_rootcert']({}) == 'written'
    assert disk.files[PATH].strip() == PEM
    assert os.path.dirname(PATH) in disk.dirs
    assert ['chown', '-h', 'tak:tak', PATH] in disk.cmds and ['chmod', '644', PATH] in disk.cmds


def test_a_good_cert_file_is_left_alone():
    disk = _Disk({PATH: PEM + '\n'})
    ns = _ns(disk, _cfg())
    assert ns['_ensure_db_tls_rootcert']({}) == 'ok'
    assert disk.writes == []


def test_a_different_cert_file_is_replaced_with_the_pinned_one():
    disk = _Disk({PATH: '-----BEGIN CERTIFICATE-----\nOLD\n-----END CERTIFICATE-----\n'})
    ns = _ns(disk, _cfg())
    assert ns['_ensure_db_tls_rootcert']({}) == 'written'
    assert disk.files[PATH].strip() == PEM


def test_a_single_server_or_a_box_without_a_captured_cert_is_not_touched():
    for cfg in (_cfg(mode='single'), _cfg(pem=''), _cfg(pem='not a cert')):
        disk = _Disk()
        assert _ns(disk, cfg)['_ensure_db_tls_rootcert']({}) == 'none'
        assert disk.writes == [] and disk.cmds == []


def test_a_write_that_does_not_stick_is_reported_not_raised():
    disk = _Disk(write_ok=False)
    assert _ns(disk, _cfg())['_ensure_db_tls_rootcert']({}) == 'failed'


# ---- the converge -----------------------------------------------------------------------------

def test_converge_stamps_after_it_restores_the_cert():
    disk = _Disk()
    out = _ns(disk, _cfg())['_coreconfig_db_tls_converge'](CC, {})
    assert 'sslRootCert="%s"' % PATH in out and 'sslMode="verify-full"' in out
    assert disk.files[PATH].strip() == PEM


def test_converge_does_not_stamp_when_the_cert_cannot_be_written():
    disk = _Disk(write_ok=False)
    out = _ns(disk, _cfg())['_coreconfig_db_tls_converge'](CC, {})
    assert 'sslRootCert' not in out


# ---- the wiring -------------------------------------------------------------------------------

def test_the_deploy_restores_the_cert_after_the_cert_step_and_before_tak_starts():
    wipe = APP.index("rm -rf /opt/tak/certs/files")
    call = APP.index('_db_cert = _ensure_db_tls_rootcert()')
    done = APP.index('log_step("✓ CoreConfig.xml configured")', call)
    assert wipe < call < done
    # nothing between the call and the "configured" line may start TAK
    assert 'systemctl start takserver' not in APP[call:done]


def test_rotate_ca_restores_the_cert_before_its_restart():
    m = re.search(r"_ensure_db_tls_rootcert\(\) == 'written':\s*log\([^\n]*\)\s*run\('systemctl restart takserver", APP)
    assert m, 'Rotate CA must restore the cert right before the takserver restart'


def test_the_retrofit_restarts_tak_when_it_wrote_the_cert_and_coreconfig_is_unchanged():
    m = re.search(r"elif cert_res == 'written':.*?systemctl', 'restart', 'takserver'", APP, re.S)
    assert m, 'the retrofit must restart TAK after it wrote the missing cert'
    # the converge call runs after the cert is ensured, so its stamp decision sees the file
    assert APP.index('cert_res = _ensure_db_tls_rootcert(s)') < APP.index('cc_new = _coreconfig_db_tls_converge(cc_orig, s)')
