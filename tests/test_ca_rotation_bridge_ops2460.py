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
"""v10.5.2 (ops #2460): Rotate Intermediate CA without the phone drop.

W1/W2  Rotate on an intermediate-signed box keeps 8089 on the OLD CA and makes a bridge cert A
       (the NEW key signed by OLD). A lives only in <NEW>-bridge.crt and the signing keystore's
       chain [A, OLD, Root]; keytool as tak, password on stdin.
W3/W4  Finish rotation moves 8089 to NEW (the cut), revokes OLD and sets the chain to [B, Root].
       (The Finish route and its order are tested with Revoke in test_ca_info_revoke_live_truststore_ops174.)
W5     The root CA key can be taken off the box (encrypted download), and Rotate / Switch to
       root-signed ask for it back. openssl runs on in-memory data; no password in argv.
"""

import ast
import importlib.util
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import time as _time
import types

import pytest

flask = pytest.importorskip('flask')

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
LINES = APP.splitlines(keepends=True)
TREE = ast.parse(APP)
CAPASS = 'atakatak'                      # the TAK certificate password the box keys are under
PASSPHRASE = 'correct horse battery'     # the admin's passphrase for the downloaded root key
OLD, NEW = 'INT-CA-05', 'INT-CA-06'


def _src(name):
    """A top-level def or assignment from app.py, without its decorators (line slice: fast)."""
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ''.join(LINES[n.lineno - 1:n.end_lineno])
        if isinstance(n, ast.Assign) and any(
                name in ([t.id] if isinstance(t, ast.Name) else [e.id for e in getattr(t, 'elts', [])
                                                                 if isinstance(e, ast.Name)])
                for t in n.targets):
            return ''.join(LINES[n.lineno - 1:n.end_lineno])
    raise AssertionError(f'{name} was renamed or removed')


def _load(ns, *names, replace=()):
    for name in names:
        src = _src(name)
        for a, b in replace:
            src = src.replace(a, b)
        exec(compile(src, 'app.py', 'exec'), ns)
    return ns


def _ssl(*args, cwd):
    subprocess.run(['openssl', *args], cwd=cwd, check=True, capture_output=True,
                   env=dict(os.environ, T_PW=CAPASS))


@pytest.fixture(scope='module')
def pki(tmp_path_factory):
    """Root (key encrypted with CAPASS, as makeRootCa.sh leaves it), OLD and NEW intermediates
    signed by the root (B = NEW.pem), bridge A = NEW's CSR signed by OLD, and server certs."""
    d = tmp_path_factory.mktemp('pki')
    ec = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256']
    (d / 'ca.ext').write_text('basicConstraints=critical,CA:TRUE,pathlen:0\n'
                              'keyUsage=critical,keyCertSign,cRLSign\n'
                              'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n')
    _ssl('req', '-x509', *ec, '-keyout', 'root-ca-do-not-share.key', '-passout', 'env:T_PW',
         '-subj', '/O=TAK/CN=ROOT-CA-01', '-days', '60', '-out', 'root-ca.pem', cwd=d)
    root = ['-CA', 'root-ca.pem', '-CAkey', 'root-ca-do-not-share.key', '-passin', 'env:T_PW']
    for name in (OLD, NEW):
        _ssl('req', '-new', *ec, '-nodes', '-keyout', f'{name}.key', '-subj', f'/O=TAK/CN={name}',
             '-out', f'{name}.csr', cwd=d)
        _ssl('x509', '-req', '-in', f'{name}.csr', *root, '-CAcreateserial', '-days', '30',
             '-extfile', 'ca.ext', '-out', f'{name}.pem', cwd=d)
    _ssl('x509', '-req', '-in', f'{NEW}.csr', '-CA', f'{OLD}.pem', '-CAkey', f'{OLD}.key',
         '-CAcreateserial', '-days', '30', '-extfile', 'ca.ext', '-out', 'A.crt', cwd=d)
    _ssl('req', '-new', *ec, '-nodes', '-keyout', 'srv.key', '-subj', '/CN=takserver', '-out', 'srv.csr', cwd=d)
    for tag, ca, key in (('old', f'{OLD}.pem', f'{OLD}.key'), ('new', f'{NEW}.pem', f'{NEW}.key')):
        _ssl('x509', '-req', '-in', 'srv.csr', '-CA', ca, '-CAkey', key, '-CAcreateserial', '-days', '30',
             '-out', f'srv-{tag}.pem', cwd=d)
    _ssl('x509', '-req', '-in', 'srv.csr', *root, '-CAcreateserial', '-days', '30', '-out', 'srv-root.pem', cwd=d)
    return d


def _files(pki, tmp_path, server='old', working=NEW):
    """A cert folder mid-rotation: ca.pem = the working CA, <CA>.pem = CA + root (makeCert.sh)."""
    d = tmp_path / 'files'
    d.mkdir()
    root = (pki / 'root-ca.pem').read_text()
    (d / 'root-ca.pem').write_text(root)
    (d / 'root-ca-do-not-share.key').write_bytes((pki / 'root-ca-do-not-share.key').read_bytes())
    for name in (OLD, NEW):
        (d / f'{name}.pem').write_text((pki / f'{name}.pem').read_text() + root)
        (d / f'{name}.csr').write_text((pki / f'{name}.csr').read_text())
        (d / f'{name}-signing.jks').write_bytes(b'jks')
    (d / 'ca.pem').write_text((pki / f'{working}.pem').read_text())
    (d / 'takserver.pem').write_text((pki / f'srv-{server}.pem').read_text())
    return d


def _cert_ns(**extra):
    ns = {'os': os, 're': re, 'shlex': shlex, 'subprocess': subprocess,
          '_read_priv': lambda p: open(p).read(), '_read_priv_bytes': lambda p: open(p, 'rb').read(),
          '_exists_priv': os.path.exists}
    ns.update(extra)
    return _load(ns, '_pem_dn', '_dn_cn')


# ── W1: which way Rotate goes ────────────────────────────────────────────────────────────────

def _plan(bridge=None, keystore='certs/files/takserver.jks', mode='intermediate', old_jks=True):
    ns = {'os': os, '_ca_rotation_bridge': lambda: bridge or {},
          '_read_priv': lambda p: 'coreconfig', '_tak_coreconfig_keystore': lambda xml: keystore,
          '_tak_server_cert_mode': lambda d: mode, '_exists_priv': lambda p: old_jks}
    return _load(ns, '_rotate_bridge_plan')['_rotate_bridge_plan']('/certs', OLD)


def test_intermediate_signed_8089_takes_the_bridge():
    assert _plan() == ('bridge', '')


def test_root_signed_and_custom_8089_keep_todays_flow():
    assert _plan(mode='root') == ('keep', '')
    assert _plan(keystore='certs/files/takserver-le.jks', mode='unknown') == ('keep', '')


def test_rotate_is_refused_with_a_reason_and_no_change():
    for kw, words in (({'bridge': {'phase': 'bridge'}}, 'already open'),
                      ({'mode': 'unknown'}, 'not signed by this server'),
                      ({'old_jks': False}, f'{OLD}-signing.jks is not in')):
        plan, why = _plan(**kw)
        assert plan == 'refuse' and words in why, (kw, why)


# ── the bridge state: 10.5.1 windows are not bridges ─────────────────────────────────────────

def test_mode_reads_bridge_only_while_a_bridge_window_names_the_issuer(pki, tmp_path):
    d = _files(pki, tmp_path, server='old')
    st = {}
    ns = _cert_ns(_ca_rotation_state_load=lambda: st)
    _load(ns, '_ca_rotation_bridge', '_tak_server_cert_mode')
    mode = ns['_tak_server_cert_mode']
    assert mode(str(d)) == 'unknown'
    st.update(old_ca_cn=OLD, new_ca_cn=NEW, rotated_at=1)          # a 10.5.1 window: no phase
    assert ns['_ca_rotation_bridge']() == {} and mode(str(d)) == 'unknown'
    st['phase'] = 'bridge'
    assert ns['_ca_rotation_bridge']() == st and mode(str(d)) == 'bridge'
    (d / 'takserver.pem').write_text((pki / 'srv-new.pem').read_text())
    assert mode(str(d)) == 'intermediate'
    (d / 'takserver.pem').write_text((pki / 'srv-root.pem').read_text())
    assert mode(str(d)) == 'root'


# ── W2: the bridge certificate and the signing chain ─────────────────────────────────────────

class FakeKeytool:
    """keytool as the box's tak user would answer: -gencert writes `gencert`, -list shows `chain`."""

    def __init__(self, pki, gencert='A.crt', chain=('A.crt', f'{OLD}.pem', 'root-ca.pem'), fail=()):
        self.pki, self.gencert, self.chain, self.fail, self.calls = pki, gencert, chain, fail, []

    def __call__(self, argv, stdin=None, timeout=120):
        self.calls.append((list(argv), stdin))
        op = next(a for a in argv if a.startswith('-') and a != '-alias')
        if op in self.fail:
            return False, 'keytool error: java.lang.Exception: Failed'
        if op == '-gencert':
            shutil.copy(self.pki / self.gencert, argv[argv.index('-outfile') + 1])
        if op == '-list':
            return True, ''.join(f'Certificate[{i + 1}]:\n' + (self.pki / c).read_text()
                                 for i, c in enumerate(self.chain))
        return True, 'Certificate reply was installed in keystore'


def _build(pki, d, kt):
    log = []
    ns = _cert_ns()
    _load(ns, '_signing_jks_chain', '_rotate_bridge_build')
    ok = ns['_rotate_bridge_build'](str(d), OLD, NEW, CAPASS, 30, kt, log.append)
    return ok, log


def test_bridge_is_made_by_keytool_with_the_password_on_stdin_only(pki, tmp_path):
    d = _files(pki, tmp_path)
    before = {p.name for p in d.iterdir()}
    kt = FakeKeytool(pki)
    ok, log = _build(pki, d, kt)
    assert ok, log
    ops = [next(a for a in argv if a.startswith('-')) for argv, _ in kt.calls]
    assert ops == ['-gencert', '-importcert', '-list']
    for argv, stdin in kt.calls:
        assert argv[0] == 'keytool' and not any(CAPASS in a for a in argv), argv
        assert stdin.startswith(CAPASS + '\n')
    gen = kt.calls[0][0]
    assert gen[gen.index('-keystore') + 1].endswith(f'{OLD}-signing.jks')
    assert gen[gen.index('-infile') + 1].endswith(f'{NEW}.csr')
    assert 'BasicConstraints:critical=ca:true,pathlen:0' in gen
    imp_argv, imp_in = kt.calls[1]
    assert imp_argv[imp_argv.index('-keystore') + 1].endswith(f'{NEW}-signing.jks')
    a_pem = (pki / 'A.crt').read_text().strip()
    assert imp_in.index(a_pem) < imp_in.index((pki / f'{OLD}.pem').read_text().strip())
    # ATLAS bundles every CA .pem in the folder: A is only <NEW>-bridge.crt, never a .pem
    assert {p.name for p in d.iterdir()} - before == {f'{NEW}-bridge.crt'}


def test_a_chain_that_did_not_take_the_bridge_fails_the_rotate(pki, tmp_path):
    ok, log = _build(pki, _files(pki, tmp_path), FakeKeytool(pki, chain=(f'{NEW}.pem', 'root-ca.pem')))
    assert not ok and 'does not hold [bridge' in '\n'.join(log)


def test_a_bridge_signed_by_the_wrong_ca_is_refused(pki, tmp_path):
    ok, log = _build(pki, _files(pki, tmp_path), FakeKeytool(pki, gencert=f'{NEW}.pem'))   # B, not A
    assert not ok and 'does not name the expected CAs' in '\n'.join(log)


def test_bridge_build_stops_on_a_keytool_error_or_missing_file(pki, tmp_path):
    d = _files(pki, tmp_path)
    ok, log = _build(pki, d, FakeKeytool(pki, fail=('-importcert',)))
    assert not ok and 'could not set the bridge chain' in '\n'.join(log)
    (d / f'{OLD}-signing.jks').unlink()
    kt = FakeKeytool(pki)
    ok, log = _build(pki, d, kt)
    assert not ok and kt.calls == [] and f'{OLD}-signing.jks not found' in '\n'.join(log)


# ── W2 on a non-root box: the broker runs the console's -gencert, and only that shape ────────

TAK_FILES = '/opt/tak/certs/files'
AS_TAK = ['runuser', '-u', 'tak', '--']


@pytest.fixture(scope='module')
def broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops2460', REPO / 'broker' / 'takwerx_broker.py')
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    return b


def _console_gencert(pki, tmp_path):
    """The -gencert argv the console builds in Rotate, with the box's real cert folder."""
    d = _files(pki, tmp_path)
    kt = FakeKeytool(pki)
    ok, log = _build(pki, d, kt)
    assert ok, log
    return [a.replace(str(d), TAK_FILES) for a in kt.calls[0][0]]


def test_broker_allows_the_bridge_gencert_the_console_sends(pki, tmp_path, broker):
    """Proof test (ops #2541 broker rule allowed only -list/-import*/-delete as tak, so Rotate on
    a non-root box with the broker on enforce failed at Step 3). The console's argv passes."""
    argv = AS_TAK + _console_gencert(pki, tmp_path)
    assert argv[5] == '-gencert' and f'{TAK_FILES}/{OLD}-signing.jks' in argv
    assert broker.check_exec(list(argv)) == argv


def _swap(argv, old, new):
    i = argv.index(old)
    return argv[:i] + [new] + argv[i + 1:]


@pytest.mark.parametrize('change', [
    lambda a: _swap(a, '-rfc', '-J-Dx=1'),                                     # JVM option
    lambda a: a + ['-providerpath', '/tmp/x.jar'],                             # extra option
    lambda a: a[:-2],                                                          # one extension gone
    lambda a: _swap(a, 'KeyUsage:critical=keyCertSign,cRLSign', 'KeyUsage=digitalSignature'),
    lambda a: _swap(a, 'BasicConstraints:critical=ca:true,pathlen:0', 'BasicConstraints:critical=ca:true'),
    lambda a: _swap(a, 'SHA256withRSA', 'MD5withRSA'),
    lambda a: _swap(a, '30', '0'), lambda a: _swap(a, '30', '30d'), lambda a: _swap(a, '30', '-J-x'),
    lambda a: _swap(a, OLD.lower(), 'root'),                                   # alias not the keystore's CA
    lambda a: _swap(a, f'{TAK_FILES}/{OLD}-signing.jks', f'{TAK_FILES}/root-ca.jks'),
    lambda a: _swap(a, f'{TAK_FILES}/{OLD}-signing.jks', f'/tmp/{OLD}-signing.jks'),
    lambda a: _swap(a, f'{TAK_FILES}/{OLD}-signing.jks', f'{TAK_FILES}/../x/{OLD}-signing.jks'),
    lambda a: _swap(a, f'{TAK_FILES}/{NEW}.csr', f'{TAK_FILES}/sub/{NEW}.csr'),
    lambda a: _swap(a, f'{TAK_FILES}/{NEW}-bridge.crt', f'{TAK_FILES}/{NEW}.pem'),       # never a .pem
    lambda a: _swap(a, f'{TAK_FILES}/{NEW}-bridge.crt', f'{TAK_FILES}/{OLD}-bridge.crt'),
    lambda a: _swap(a, f'{TAK_FILES}/{NEW}-bridge.crt', f'/etc/{NEW}-bridge.crt'),
    lambda a: _swap(a, f'{TAK_FILES}/{NEW}-bridge.crt', f'{TAK_FILES}/..-bridge.crt'),
    lambda a: a[:5] + a[7:9] + a[5:7] + a[9:],                                 # same words, other order
    lambda a: _swap(a, '-rfc', '-storepass'),
])
def test_broker_refuses_every_other_gencert(pki, tmp_path, broker, change):
    argv = AS_TAK + change(_console_gencert(pki, tmp_path))
    with pytest.raises(broker.Denied):
        broker.check_exec(argv)


def test_gencert_shape_gives_no_new_command_to_root_or_postgres(pki, tmp_path, broker):
    gen = _console_gencert(pki, tmp_path)
    for argv in (['runuser', '-u', 'root', '--'] + gen, ['runuser', '-u', 'postgres', '--'] + gen,
                 AS_TAK + ['/tmp/keytool'] + gen[1:], ['keytool'] + gen[1:]):
        with pytest.raises(broker.Denied):
            broker.check_exec(argv)


def _keytool_runs():
    if shutil.which('keytool') is None:
        return False
    try:   # macOS has a /usr/bin/keytool stub that fails with no Java installed
        return subprocess.run(['keytool', '-help'], capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@pytest.mark.skipif(not _keytool_runs(), reason='keytool (Java) not installed')
def test_real_keytool_makes_the_bridge_with_the_allowed_argv(tmp_path, broker):
    """The allowed argv, word for word, makes a CA certificate with real keytool: subject NEW,
    issuer OLD, CA:TRUE pathlen 0, keyCertSign. Password only on stdin."""
    run = lambda *a, **kw: subprocess.run(['keytool', *a], cwd=tmp_path, capture_output=True,  # noqa: E731
                                          text=True, **kw)
    for name in (OLD, NEW):
        r = run('-genkeypair', '-alias', name.lower(), '-keyalg', 'RSA', '-keysize', '2048', '-dname',
                f'CN={name}', '-validity', '30', '-keystore', f'{name}-signing.jks', '-storetype', 'JKS',
                '-ext', 'bc:c=ca:true', input=f'{CAPASS}\n{CAPASS}\n{CAPASS}\n{CAPASS}\n')
        assert r.returncode == 0, r.stderr + r.stdout
    r = run('-certreq', '-alias', NEW.lower(), '-keystore', f'{NEW}-signing.jks', '-file', f'{NEW}.csr',
            input=f'{CAPASS}\n')
    assert r.returncode == 0, r.stderr + r.stdout
    argv = ['keytool', '-gencert', '-alias', OLD.lower(), '-keystore', f'{TAK_FILES}/{OLD}-signing.jks',
            '-infile', f'{TAK_FILES}/{NEW}.csr', '-outfile', f'{TAK_FILES}/{NEW}-bridge.crt', '-rfc',
            '-validity', '30', '-sigalg', 'SHA256withRSA',
            '-ext', 'BasicConstraints:critical=ca:true,pathlen:0', '-ext', 'KeyUsage:critical=keyCertSign,cRLSign']
    assert broker.check_exec(AS_TAK + argv) == AS_TAK + argv
    r = run(*[a.replace(f'{TAK_FILES}/', '') for a in argv[1:]], input=f'{CAPASS}\n')
    assert r.returncode == 0, r.stderr + r.stdout
    if shutil.which('openssl'):
        txt = subprocess.run(['openssl', 'x509', '-in', str(tmp_path / f'{NEW}-bridge.crt'), '-noout', '-text'],
                             capture_output=True, text=True, check=True).stdout
        assert f'Subject: CN={NEW}' in txt.replace(' = ', '=') and f'Issuer: CN={OLD}' in txt.replace(' = ', '=')
        assert re.search(r'CA:TRUE, pathlen:0', txt) and 'Certificate Sign' in txt


# ── W3: unbridge and the cut─────────────────────────────────────────────────────────────────

def _shell(cmd):
    if 'systemctl' in cmd:
        return True
    return subprocess.run(cmd, shell=True, capture_output=True).returncode == 0


def test_unbridge_sets_new_then_root_and_deletes_the_bridge_file(pki, tmp_path):
    d = _files(pki, tmp_path)
    (d / f'{NEW}-bridge.crt').write_text((pki / 'A.crt').read_text())
    kt, log = FakeKeytool(pki, chain=(f'{NEW}.pem', 'root-ca.pem')), []
    ns = _load(_cert_ns(), '_signing_jks_chain', '_ca_rotation_unbridge')
    assert ns['_ca_rotation_unbridge'](str(d), NEW, CAPASS, _shell, kt, log.append), log
    argv, stdin = kt.calls[0]
    assert '-importcert' in argv and not any(CAPASS in a for a in argv)
    assert stdin.startswith(CAPASS + '\n') and (pki / f'{NEW}.pem').read_text().strip() in stdin
    assert (pki / 'A.crt').read_text().strip() not in stdin
    assert not (d / f'{NEW}-bridge.crt').exists()


def test_unbridge_that_still_reads_the_bridge_chain_fails_and_keeps_the_file(pki, tmp_path):
    d = _files(pki, tmp_path)
    (d / f'{NEW}-bridge.crt').write_text('A')
    ns = _load(_cert_ns(), '_signing_jks_chain', '_ca_rotation_unbridge')
    log = []
    assert not ns['_ca_rotation_unbridge'](str(d), NEW, CAPASS, _shell, FakeKeytool(pki), log.append)
    assert (d / f'{NEW}-bridge.crt').exists() and 'does not hold' in '\n'.join(log)


def _cut(pki, d, issued='new', live=True):
    clock = [_time.time()]

    def tick():
        clock[0] += 50
        return clock[0]

    ns = _cert_ns(time=types.SimpleNamespace(strftime=_time.strftime, time=tick, sleep=lambda s: None))
    calls = []

    def issue(settings, signer, log, run, cert_dir, bridge_cut=False):
        calls.append((signer, bridge_cut))
        (d / 'takserver.pem').write_text((pki / f'srv-{issued}.pem').read_text())
        return True

    want = ns['_pem_dn']((pki / f'{NEW}.pem').read_text(), 'subject')
    ns['_tak_server_cert_issue'] = issue
    ns['_tak_server_cert_live_issuer'] = lambda: want if live else 'CN=' + OLD
    _load(ns, '_ca_rotation_cut')
    log = []
    ok, stamp = ns['_ca_rotation_cut'](str(d), {}, _shell, log.append)
    return ok, stamp, calls, log


def test_cut_reissues_8089_from_the_new_ca_and_keeps_a_backup(pki, tmp_path):
    d = _files(pki, tmp_path, server='old')
    ok, stamp, calls, log = _cut(pki, d)
    assert ok, log
    assert calls == [('intermediate', True)]
    assert (d / f'takserver.pem.{stamp}').read_text() == (pki / 'srv-old.pem').read_text()
    assert (d / 'takserver.pem').read_text() == (pki / 'srv-new.pem').read_text()


@pytest.mark.parametrize('issued,live', [('old', True), ('new', False)])
def test_a_failed_cut_puts_the_old_server_cert_back(pki, tmp_path, issued, live):
    d = _files(pki, tmp_path, server='old')
    ok, _, _, log = _cut(pki, d, issued=issued, live=live)
    assert not ok and 'Previous server certificate restored' in '\n'.join(log)
    assert (d / 'takserver.pem').read_text() == (pki / 'srv-old.pem').read_text()


# ── W5: the root key off the box ─────────────────────────────────────────────────────────────

def _rk_ns(d, snapshots=None, argv_log=None, mode='intermediate', busy=False):
    real_run = subprocess.run

    def run(cmd, *a, **k):
        if argv_log is not None:
            argv_log.append(list(cmd))
        return real_run(cmd, *a, **k)

    def write_priv(path, content, mode='w', perm=None, atomic=None):
        with open(path, mode) as f:
            f.write(content)
        if perm:
            os.chmod(path, perm)

    ns = _cert_ns(subprocess=types.SimpleNamespace(run=run), _CERT_FILES_DIR=str(d),
                  SNAPSHOT_DIR=str(snapshots or (d.parent / 'snapshots')),
                  _sudo_wrap=lambda a: a, audit=lambda *a, **k: None, _write_priv=write_priv,
                  _tak_server_cert_mode=lambda d=None: mode, _tak_cert_job_busy=lambda: busy,
                  _tak_ca_private_lockdown=lambda plog=None, cert_dir=None, live=True: ([], []))
    return _load(ns, '_ROOT_KEY_FILE', '_ROOT_KEY_MAX', '_ROOT_KEY_MIN_PASSPHRASE', '_RK_IN',
                 '_root_key_openssl', '_root_key_present', '_root_ca_pubkey', '_root_key_pubkey',
                 '_root_key_recrypt', '_root_key_offline_why', '_root_key_from_upload', '_root_key_put',
                 '_root_key_drop', '_root_key_snapshot_dirs', '_tak_ca_private_lockdown_all')


def _export(ns, d):
    key = (d / 'root-ca-do-not-share.key').read_bytes()
    return ns['_root_key_recrypt'](key, CAPASS, PASSPHRASE).decode()


def test_root_key_round_trip_opens_and_matches_root_ca_pem(pki, tmp_path):
    d = _files(pki, tmp_path)
    argv = []
    ns = _rk_ns(d, argv_log=argv)
    saved = _export(ns, d)
    assert saved.startswith('-----BEGIN ENCRYPTED PRIVATE KEY-----')
    box, why = ns['_root_key_from_upload']({'root_key': saved, 'root_key_passphrase': PASSPHRASE},
                                           str(d), CAPASS)
    assert box and why == '' and b'-----BEGIN ENCRYPTED PRIVATE KEY-----' in box
    assert ns['_root_key_pubkey'](box, CAPASS) == ns['_root_ca_pubkey'](str(d))   # TAK opens it with CAPASS
    flat = ' '.join(' '.join(a) for a in argv)
    assert argv and CAPASS not in flat and PASSPHRASE not in flat, 'a password went into argv'


def test_root_key_upload_refusals(pki, tmp_path):
    d = _files(pki, tmp_path)
    ns = _rk_ns(d)
    up = ns['_root_key_from_upload']
    saved = _export(ns, d)
    other = ns['_root_key_recrypt']((pki / f'{OLD}.key').read_bytes(), '', PASSPHRASE).decode()
    cases = [({}, 'Choose the root key file'),
             ({'root_key': saved}, 'Type the passphrase'),
             ({'root_key': (pki / f'{OLD}.key').read_text(), 'root_key_passphrase': 'x'}, 'not an encrypted'),
             ({'root_key': saved, 'root_key_passphrase': 'wrong passphrase'}, 'does not open'),
             ({'root_key': other, 'root_key_passphrase': PASSPHRASE}, 'not the private key')]
    for data, words in cases:
        box, why = up(data, str(d), CAPASS)
        assert box is None and words in why, (data.keys(), why)


def test_offline_is_refused_on_a_root_signed_or_unknown_or_busy_box(pki, tmp_path):
    d = _files(pki, tmp_path)
    assert _rk_ns(d, mode='root')['_root_key_offline_why'](str(d)).startswith('The server certificate (8089) is signed by the root')
    assert 'cannot tell' in _rk_ns(d, mode='unknown')['_root_key_offline_why'](str(d))
    assert 'already running' in _rk_ns(d, busy=True)['_root_key_offline_why'](str(d))
    for mode in ('intermediate', 'bridge'):
        assert _rk_ns(d, mode=mode)['_root_key_offline_why'](str(d)) == ''


def test_drop_removes_the_key_and_its_working_slot_copies_only(pki, tmp_path):
    d = _files(pki, tmp_path)
    key = (d / 'root-ca-do-not-share.key').read_bytes()
    (d / 'ca-do-not-share.key').write_bytes(key)                    # a failed Rotate left it here
    (d / 'ca-do-not-share.key.20261220-1').write_bytes(key)
    (d / 'ca-do-not-share.key.mine').write_bytes(b'the intermediate key')
    (d / 'ca-do-not-share.key x').write_bytes(key)                  # odd name: never touched
    dropped, left = _rk_ns(d)['_root_key_drop'](str(d), [].append)
    assert sorted(dropped) == ['ca-do-not-share.key', 'ca-do-not-share.key.20261220-1',
                               'root-ca-do-not-share.key'] and left == []
    assert (d / 'ca-do-not-share.key.mine').exists() and (d / 'ca-do-not-share.key x').exists()
    assert (d / 'root-ca.pem').exists() and (d / f'{OLD}.pem').exists()


def test_drop_finds_a_snapshot_copy_by_its_bytes_when_the_key_file_is_gone(pki, tmp_path):
    d = _files(pki, tmp_path)
    key = (d / 'root-ca-do-not-share.key').read_bytes()
    (d / 'root-ca-do-not-share.key').unlink()
    (d / 'ca-do-not-share.key').write_bytes(key)
    dropped, left = _rk_ns(d)['_root_key_drop'](str(d), [].append, root_key=key)
    assert dropped == ['ca-do-not-share.key'] and left == []


def test_put_writes_the_key_back_private(pki, tmp_path):
    d = _files(pki, tmp_path)
    (d / 'root-ca-do-not-share.key').unlink()
    log = []
    assert _rk_ns(d)['_root_key_put'](str(d), b'-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n', log.append)
    assert (d / 'root-ca-do-not-share.key').stat().st_mode & 0o777 == 0o600
    assert log[-1].endswith('for this action only')
    log = []
    assert _rk_ns(d)['_root_key_put'](str(d), b'-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n', log.append, keep=True)
    assert log[-1].endswith('Root key put back')     # test12, Dec 21: the switch said "this action only"


def test_switch_to_root_keeps_the_key_and_rotate_does_not():
    assert APP.count('_root_key_put(cert_dir, root_key_box, log, keep=True)') == 1   # Switch to root-signed
    assert APP.count('_root_key_put(cert_dir, root_key_box, log)') == 1              # Rotate: this job only


# ── W5 routes: export, then offline ──────────────────────────────────────────────────────────

@pytest.fixture
def keybox(pki, tmp_path):
    d = _files(pki, tmp_path)
    snaps = tmp_path / 'snapshots'
    snap = snaps / 'pre-update-1' / 'certs'
    snap.mkdir(parents=True)
    shutil.copy(d / 'root-ca-do-not-share.key', snap / 'root-ca-do-not-share.key')
    (snap / 'root-ca.pem').write_text((d / 'root-ca.pem').read_text())
    ns = _rk_ns(d, snapshots=snaps)
    ns.update(jsonify=flask.jsonify, request=flask.request, load_settings=lambda: {},
              _get_tak_cert_password=lambda s: CAPASS, load_auth=lambda: {}, verify_password=lambda *a: False,
              mod_registry=types.SimpleNamespace(
                  _check_admin_password=lambda ctx, data: None if data.get('password') == 'console' else 'bad'),
              time=_time)
    _load(ns, 'takserver_root_key_export', 'takserver_root_key_offline')
    app = flask.Flask('ops2460')
    app.add_url_rule('/export', view_func=ns['takserver_root_key_export'], methods=['POST'])
    app.add_url_rule('/offline', view_func=ns['takserver_root_key_offline'], methods=['POST'])
    return app.test_client(), d, snap, ns


def test_export_needs_the_console_password_and_a_long_passphrase(keybox):
    c, d, snap, ns = keybox
    assert c.post('/export', json={'passphrase': PASSPHRASE}).status_code == 403
    r = c.post('/export', json={'password': 'console', 'passphrase': 'short'})
    assert r.status_code == 400 and '12 characters' in r.get_json()['error']


def test_export_gives_the_encrypted_key_and_changes_nothing(keybox):
    c, d, snap, ns = keybox
    before = (d / 'root-ca-do-not-share.key').read_bytes()
    r = c.post('/export', json={'password': 'console', 'passphrase': PASSPHRASE})
    assert r.status_code == 200, r.get_json()
    j = r.get_json()
    assert j['key'].startswith('-----BEGIN ENCRYPTED PRIVATE KEY-----')
    assert j['filename'].startswith('ROOT-CA-01-root-key-') and j['filename'].endswith('.pem')
    assert ns['_root_key_pubkey'](j['key'].encode(), PASSPHRASE) == ns['_root_ca_pubkey'](str(d))
    assert (d / 'root-ca-do-not-share.key').read_bytes() == before


def test_offline_with_the_wrong_file_changes_nothing(keybox):
    c, d, snap, ns = keybox
    j = c.post('/export', json={'password': 'console', 'passphrase': PASSPHRASE}).get_json()
    r = c.post('/offline', json={'password': 'console', 'root_key': j['key'], 'root_key_passphrase': 'not it at all'})
    assert r.status_code == 400 and r.get_json()['need_root_key'] is True
    assert (d / 'root-ca-do-not-share.key').exists() and (snap / 'root-ca-do-not-share.key').exists()


def test_offline_deletes_the_key_from_the_box_and_the_snapshots(keybox):
    c, d, snap, ns = keybox
    j = c.post('/export', json={'password': 'console', 'passphrase': PASSPHRASE}).get_json()
    r = c.post('/offline', json={'password': 'console', 'root_key': j['key'], 'root_key_passphrase': PASSPHRASE})
    assert r.status_code == 200, r.get_json()
    assert 'Backups you downloaded' in r.get_json()['warning']
    assert not (d / 'root-ca-do-not-share.key').exists() and not (snap / 'root-ca-do-not-share.key').exists()
    assert (d / 'root-ca.pem').exists() and (snap / 'root-ca.pem').exists()
    r = c.post('/offline', json={'password': 'console', 'root_key': j['key'], 'root_key_passphrase': PASSPHRASE})
    assert r.status_code == 400 and 'not on this box' in r.get_json()['error']


def test_offline_is_refused_on_a_root_signed_box(keybox):
    c, d, snap, ns = keybox
    ns['_tak_server_cert_mode'] = lambda d=None: 'root'
    r = c.post('/export', json={'password': 'console', 'passphrase': PASSPHRASE})
    assert r.status_code == 400 and 'signed by the root CA' in r.get_json()['error']


# ── W1/W2/W5 in the Rotate route (the ops #942 stand-in box) ─────────────────────────────────

def _ops942():
    spec = importlib.util.spec_from_file_location(
        'ops942_harness', REPO / 'tests' / 'test_rotate_intca_existing_name_ops942.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.fixture(scope='module')
def ops942():
    return _ops942()


@pytest.fixture
def rbox(ops942, tmp_path):
    b = ops942.Box(tmp_path)
    b.events = []
    b.saved = []
    b.ns['_ca_rotation_state_save'] = lambda s: b.saved.append(dict(s))
    return b


def _rlog(b):
    return '\n'.join(b.ns['rotate_intca_log'])


def test_rotate_asks_for_the_root_key_when_it_is_off_the_box(rbox):
    b = rbox
    b.ns['_root_key_present'] = lambda d: False
    b.ns['_root_key_from_upload'] = lambda data, d, pw: (None, 'Choose the root key file you saved.')
    before = {p.name: p.read_bytes() for p in b.files.iterdir()}
    r, done = b.rotate('INT-CA-B3')
    assert r.status_code == 400 and r.get_json()['need_root_key'] is True
    assert {p.name: p.read_bytes() for p in b.files.iterdir()} == before and b.steps_after_ca == []


@pytest.mark.parametrize('fail', [False, True])
def test_rotate_puts_the_uploaded_key_back_for_the_job_and_drops_it_after(rbox, fail):
    b = rbox
    b.ns['_root_key_present'] = lambda d: False
    b.ns['_root_key_from_upload'] = lambda data, d, pw: (b'BOXKEY', '')
    b.ns['_root_key_put'] = lambda d, k, log: b.events.append(('put', k)) or True
    b.ns['_root_key_drop'] = lambda d, plog=None, root_key=None: b.events.append(('drop',)) or (['k'], [])
    if fail:                                     # makeCert.sh leaves the root as the working CA
        b.ns['_ca_name_in_cert_folder'] = lambda d, n: []
    r, done = b.rotate('INT-CA-B1' if fail else 'INT-CA-B3')
    assert r.status_code == 200 and done, _rlog(b)
    assert done['error'] is fail, _rlog(b)
    assert b.events == [('put', b'BOXKEY'), ('drop',)], b.events
    assert 'Root key deleted from this box again' in _rlog(b)


def test_rotate_keeps_the_uploaded_key_on_a_root_signed_box(rbox):
    b = rbox
    b.ns['_root_key_present'] = lambda d: False
    b.ns['_root_key_from_upload'] = lambda data, d, pw: (b'BOXKEY', '')
    b.ns['_root_key_drop'] = lambda *a, **k: b.events.append(('drop',)) or ([], [])
    b.ns['_tak_server_cert_signer_or_default'] = lambda d: 'root'
    r, done = b.rotate('INT-CA-B3')
    assert done and not done['error'], _rlog(b)
    assert b.events == [] and 'The root key stays on this box' in _rlog(b)


def test_rotate_refused_by_the_bridge_plan_changes_nothing(rbox):
    b = rbox
    b.ns['_rotate_bridge_plan'] = lambda d, old: ('refuse', 'A rotation is already open.')
    before = {p.name: p.read_bytes() for p in b.files.iterdir()}
    r, done = b.rotate('INT-CA-B3')
    assert r.status_code == 400 and r.get_json()['error'] == 'A rotation is already open.'
    assert {p.name: p.read_bytes() for p in b.files.iterdir()} == before and b.saved == []


def test_bridge_rotate_keeps_8089_and_opens_a_bridge_window(rbox):
    b = rbox
    built = []
    b.ns['_rotate_bridge_plan'] = lambda d, old: ('bridge', '')
    b.ns['_rotate_bridge_build'] = lambda *a: built.append(a[:5]) or True
    r, done = b.rotate('INT-CA-B3')
    assert done and not done['error'], _rlog(b)
    assert built == [(str(b.files), 'INT-CA-B2', 'INT-CA-B3', 'atakatak', built[0][4])]
    assert 'server-cert' not in b.steps_after_ca, 'the bridge must not reissue 8089'
    assert b.saved and b.saved[-1].get('phase') == 'bridge' and b.saved[-1].get('old_ca_cn') == 'INT-CA-B2'
    assert 'port 8089 still presents the INT-CA-B2 certificate' in _rlog(b)


def test_a_failed_bridge_fails_the_rotate_and_opens_no_window(rbox):
    b = rbox
    b.ns['_rotate_bridge_plan'] = lambda d, old: ('bridge', '')
    b.ns['_rotate_bridge_build'] = lambda *a: False
    r, done = b.rotate('INT-CA-B3')
    assert done and done['error'] and 'bridge certificate could not be made' in _rlog(b)
    assert b.saved == []


def test_today_path_still_reissues_8089_and_writes_no_phase(rbox):
    b = rbox
    r, done = b.rotate('INT-CA-B3')
    assert done and not done['error'], _rlog(b)
    assert 'server-cert' in b.steps_after_ca and b.saved and 'phase' not in b.saved[-1]


# ── W5 in Switch to root-signed ──────────────────────────────────────────────────────────────

@pytest.fixture
def signer(tmp_path):
    (tmp_path / 'makeCert.sh').write_text('')
    events, job = [], {'running': False}

    class _Now:
        def __init__(self, target=None, **k):
            self.target = target

        def start(self):
            self.target()

    ns = {'os': os, 're': re, 'shlex': shlex, 'subprocess': subprocess, 'time': _time,
          'jsonify': flask.jsonify, 'request': flask.request, 'threading': types.SimpleNamespace(Thread=_Now),
          '_CERT_FILES_DIR': str(tmp_path), 'load_auth': lambda: {}, 'verify_password': lambda *a: False,
          'mod_registry': types.SimpleNamespace(_check_admin_password=lambda ctx, data: None),
          'load_settings': lambda: {}, '_get_tak_cert_password': lambda s: CAPASS,
          '_tak_server_cert_signer_info': lambda d: {'mode': 'intermediate', 'blockers': [],
                                                     'blockers_to_root': [], 'blockers_to_intermediate': [],
                                                     'root_key_present': False, 'intermediate_cn': NEW},
          '_root_key_from_upload': lambda data, d, pw: (b'BOXKEY', '') if data.get('root_key') else (None, 'Choose'),
          '_root_key_put': lambda d, k, log, keep=False: events.append('put' if keep else 'put-once') or True,
          '_root_key_drop': lambda *a, **k: events.append('drop') or ([], []),
          '_pem_dn': lambda pem, which: 'CN=ROOT-CA-01', '_read_priv': lambda p: 'pem',
          '_exists_priv': lambda p: False, 'tak_server_cert_job': job, '_rotate_tak_cert_cmd': lambda c: 'true',
          '_tak_server_cert_issue': lambda *a, **k: events.append('issue') or True,
          '_tak_server_cert_live_issuer': lambda: 'CN=ROOT-CA-01', '_takportal_web_container': lambda: None}
    _load(ns, '_ROOT_KEY_MISSING_MSG', 'TAK_SERVER_CERT_SIGNERS', 'takserver_server_cert_signer',
          replace=(("'/opt/tak/certs/makeCert.sh'", repr(str(tmp_path / 'makeCert.sh'))),
                   ("'/opt/tak/certs/files'", '_CERT_FILES_DIR')))
    app = flask.Flask('ops2460s')
    app.add_url_rule('/signer', view_func=ns['takserver_server_cert_signer'], methods=['GET', 'POST'])
    return app.test_client(), ns, events, job


def test_switch_to_root_asks_for_the_key_then_keeps_it(signer):
    c, ns, events, job = signer
    r = c.post('/signer', json={'signer': 'root'})
    assert r.status_code == 400 and r.get_json()['need_root_key'] is True and events == []
    r = c.post('/signer', json={'signer': 'root', 'root_key': 'k', 'root_key_passphrase': 'p'})
    assert r.status_code == 200 and job['complete'] and not job['error'], job.get('log')
    assert events == ['put', 'issue'] and any('stays on this box' in m for m in job['log'])


def test_a_failed_switch_to_root_drops_the_key_again(signer):
    c, ns, events, job = signer
    ns['_tak_server_cert_issue'] = lambda *a, **k: events.append('issue') and False
    r = c.post('/signer', json={'signer': 'root', 'root_key': 'k', 'root_key_passphrase': 'p'})
    assert r.status_code == 200 and job['error'] is True
    assert events == ['put', 'issue', 'drop']


# ── W3-W5 UI ─────────────────────────────────────────────────────────────────────────────────

JS_FILES = ('takserver.js', 'takserver-ca-rotation.js')
JS = '\n'.join((REPO / 'static' / f).read_text(encoding='utf-8') for f in JS_FILES)


def test_takserver_js_parses():
    node = shutil.which('node')
    if not node:
        pytest.skip('node not installed')
    for f in JS_FILES:
        r = subprocess.run([node, '--check', str(REPO / 'static' / f)], capture_output=True, text=True)
        assert r.returncode == 0, (f, r.stderr)


def test_ca_rotation_js_is_served_and_loaded_first():
    # The rotation card, Finish and the root-key dialog live in their own file (size limit).
    assert "@app.route('/takserver-ca-rotation.js')\n@login_required\n" in APP
    html = (REPO / 'templates' / 'takserver.html').read_text(encoding='utf-8')
    a, b = html.find('src="/takserver-ca-rotation.js"'), html.find('src="/takserver.js"')
    assert 0 <= a < b
    rot = (REPO / 'static' / 'takserver-ca-rotation.js').read_text(encoding='utf-8')
    for fn in ('function loadCaRotation', 'function finishCaRotation', 'function takeRootKeyOffline',
               'function _rootKeyAsk', 'function _takAsk'):
        assert fn in rot and fn not in (REPO / 'static' / 'takserver.js').read_text(encoding='utf-8'), fn


def test_ui_wires_finish_and_the_root_key():
    for s in ('/api/takserver/ca-rotation/finish', 'confirm_count', 'need_count', 'Finish rotation',
              'need_root_key', 'root_key_passphrase', '/api/takserver/root-key/export',
              '/api/takserver/root-key/offline', 'Take the root key off this box'):
        assert s in JS, s
    for text in (JS, APP, (REPO / 'docs' / 'CONSOLE-ACTIONS.md').read_text(encoding='utf-8')):
        assert 'zero-touch' not in text.lower()
