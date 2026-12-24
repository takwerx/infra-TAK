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
"""The console's own keytool calls never put the TAK certificate password on a command line
(ops #1530, part 2b).

A command line is readable by every local account (`ps`, /proc/<pid>/cmdline): tak, postgres,
mediamtx, caddy. keytool now reads the password at its own prompt from stdin, or from a variable
(`-storepass:env`) of a shell that read it from stdin. The Docker TAK deploy's database password
`sed` gets its program on stdin too.

Part 1 is a scan of app.py. Part 2 runs the changed helpers against the REAL keytool (skipped
when no JDK is found), because keytool's prompt order is the contract: a new store asks twice,
-importkeystore asks for the destination first, and a short input does not fail a new store, it
just isn't made (JDK 17 probe, work/ops/1530-notes/kt-stdin).
"""

import ast
import datetime
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import tempfile

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

# The public Java default for the JDK's own cacerts; not a secret.
PUBLIC_DEFAULT = 'changeit'
# Functions allowed to NAME the flags: the renewal-script checker greps for them.
NAMES_ONLY = {'_le_renew_text_pass_from_env', '_startup_le_renewal_pass_off_argv'}


def _func(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


def _enclosing_functions():
    """{id(node): top-level function name} for every node inside a top-level function."""
    owner = {}
    for top in TREE.body:
        if isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for n in ast.walk(top):
                owner[id(n)] = top.name
    return owner


_FLAG = re.compile(r'^-(?:src|dest)?storepass$')
_INLINE = re.compile(r'-(?:src|dest)?storepass\s+(?![:<])(\S*)')


def _password_on_keytool_argv():
    """Every place app.py passes a keytool store password as a plain command-line word."""
    owner = _enclosing_functions()
    bad = []
    for node in ast.walk(TREE):
        where = f'app.py:{getattr(node, "lineno", "?")} ({owner.get(id(node), "module")})'
        if owner.get(id(node)) in NAMES_ONLY:
            continue
        # argv lists: [..., '-storepass', <value>, ...]
        if isinstance(node, ast.List):
            elts = node.elts
            for i, e in enumerate(elts):
                if isinstance(e, ast.Constant) and isinstance(e.value, str) and _FLAG.match(e.value):
                    nxt = elts[i + 1] if i + 1 < len(elts) else None
                    if not (isinstance(nxt, ast.Constant) and nxt.value == PUBLIC_DEFAULT):
                        bad.append(where)
        # shell strings: f'... -storepass {pw} ...' or a literal password after the flag
        if isinstance(node, ast.JoinedStr):
            parts = node.values
            for i, p in enumerate(parts):
                if (isinstance(p, ast.Constant) and isinstance(p.value, str)
                        and re.search(r'-(?:src|dest)?storepass\s+$', p.value)
                        and i + 1 < len(parts) and isinstance(parts[i + 1], ast.FormattedValue)):
                    bad.append(where)
                if isinstance(p, ast.Constant) and isinstance(p.value, str):
                    for m in _INLINE.finditer(p.value):
                        if m.group(1) and m.group(1) != PUBLIC_DEFAULT:
                            bad.append(where)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and 'keytool' in node.value:
            for m in _INLINE.finditer(node.value):
                if m.group(1) and m.group(1) != PUBLIC_DEFAULT and not m.group(1).startswith('\\'):
                    bad.append(where)
    return sorted(set(bad))


def test_no_keytool_password_on_a_command_line_in_app_py():
    bad = _password_on_keytool_argv()
    assert bad == [], ('keytool gets the TAK certificate password on its command line (every local '
                       'account reads it in ps). Send it on stdin or use -storepass:env: ' + ', '.join(bad))


def test_docker_deploy_db_password_sed_takes_its_program_on_stdin():
    body = _func('_deploy_takserver_container')
    assert not re.search(r"sed [^\n]*\{db_pass\}", body), 'the database password is on the sed command line'
    i = body.index('Setting martiuser DB password in CoreConfig')
    call = body[body.rindex('run_cmd(', 0, i):i + 200]
    assert 'sed -i -f /dev/stdin' in call and 'input=' in call and '{db_pass}' in call


def test_run_cmd_passes_input_to_the_command():
    body = _func('run_cmd')
    assert re.search(r'def run_cmd\([^)]*input=None', body)
    call = body[body.index('r = subprocess.run(cmd, shell=True'):]
    assert 'input=input)' in call[:call.index('\n        if ')]


def test_docker_le_import_reads_the_password_inside_the_container_shell():
    # ops #2522: the import text is LE_JKS_IN_CONTAINER_SH now. The password is still the first
    # line of stdin, read by the shell in the container; the PKCS12 follows it on stdin.
    body = APP[APP.index('Step B: PKCS12 → JKS in the container'):
               APP.index('JKS installed to /opt/tak/certs/files/takserver-le.jks')]
    assert 'IFS= read -r {LE_RENEW_PASS_ENV}' in body and 'LE_JKS_IN_CONTAINER_SH' in body
    assert 'stdin=True' in body and "input=(cert_pass or '').encode() + b'\\n' + _p12_bytes" in body
    block = APP[APP.index('LE_JKS_IN_CONTAINER_SH = '):APP.index('LE_RENEW_CONTAINER_MARK = ')]
    assert '-srcstorepass:env {LE_RENEW_PASS_ENV}' in block and '-deststorepass:env {LE_RENEW_PASS_ENV}' in block
    assert "LE_RENEW_PASS_ENV = 'INFRATAK_STOREPASS'" in APP


@pytest.mark.parametrize('container,want', [(False, "sudo -u tak bash -c 'echo a'"),
                                            (True, "docker exec -i takserver bash -c 'echo a'")])
def test_tak_exec_forwards_stdin_into_the_container(container, want):
    ns = {'shlex': shlex, 'TAK_CONTAINER': 'takserver', '_tak_is_container': lambda: container}
    exec(compile(_func('_tak_exec'), 'app.py', 'exec'), ns)
    assert ns['_tak_exec']('echo a', stdin=True) == want
    assert '-i ' not in ns['_tak_exec']('echo a')          # unchanged for every other caller


# ── Part 2: the real keytool ─────────────────────────────────────────────────

def _find_keytool():
    cands = [shutil.which('keytool'),
             os.path.join(os.environ.get('JAVA_HOME', ''), 'bin', 'keytool'),
             '/opt/homebrew/opt/openjdk@17/bin/keytool', '/opt/homebrew/opt/openjdk/bin/keytool',
             '/usr/lib/jvm/default-java/bin/keytool']
    for c in cands:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            try:
                if subprocess.run([c, '-help'], capture_output=True, timeout=60).returncode == 0:
                    return c
            except Exception:
                continue
    return None


KT = _find_keytool()
needs_keytool = pytest.mark.skipif(KT is None, reason='no JDK keytool on this machine')
HOSTILE = 'p w"$x\'1|z;`id`'     # space, both quotes, $, |, ;, backtick


def _kt_setup(*args, password):
    """keytool for building fixtures only (password by env, never argv)."""
    r = subprocess.run([KT] + list(args), capture_output=True, text=True, timeout=120,
                       env=dict(os.environ, FIXPW=password))
    assert r.returncode == 0, r.stderr + r.stdout
    return r.stdout


class _Pki:
    """A root CA and an intermediate signed by it, as PEM, made by keytool itself."""

    def __init__(self, d):
        self.d = d
        ks = str(d / 'ca.p12')
        _kt_setup('-genkeypair', '-alias', 'root', '-keyalg', 'RSA', '-keysize', '2048', '-dname', 'CN=root-ca',
                  '-validity', '30', '-ext', 'bc:c=ca:true', '-keystore', ks, '-storetype', 'PKCS12',
                  '-storepass:env', 'FIXPW', password='fixture')
        _kt_setup('-genkeypair', '-alias', 'int', '-keyalg', 'RSA', '-keysize', '2048', '-dname', 'CN=INT-CA-08',
                  '-validity', '30', '-ext', 'bc:c=ca:true', '-keystore', ks, '-storetype', 'PKCS12',
                  '-storepass:env', 'FIXPW', password='fixture')
        self.root = _kt_setup('-exportcert', '-rfc', '-alias', 'root', '-keystore', ks,
                              '-storepass:env', 'FIXPW', password='fixture')
        req = _kt_setup('-certreq', '-alias', 'int', '-keystore', ks, '-storepass:env', 'FIXPW', password='fixture')
        r = subprocess.run([KT, '-gencert', '-rfc', '-alias', 'root', '-ext', 'bc:c=ca:true', '-validity', '30',
                            '-keystore', ks, '-storepass:env', 'FIXPW'], input=req, capture_output=True, text=True,
                           timeout=120, env=dict(os.environ, FIXPW='fixture'))
        assert r.returncode == 0, r.stderr
        self.inter = r.stdout
        for name, pem in (('root-ca', self.root), ('INT-CA-08', self.inter)):
            (d / f'{name}.pem').write_text(pem)

    def truststore(self, path, password, entries):
        for alias, name in entries:
            _kt_setup('-importcert', '-noprompt', '-alias', alias, '-file', str(self.d / f'{name}.pem'),
                      '-keystore', str(path), '-storetype', 'JKS', '-storepass:env', 'FIXPW', password=password)
        return str(path)


@pytest.fixture(scope='module')
def pki(tmp_path_factory):
    if KT is None:
        pytest.skip('no JDK keytool on this machine')
    return _Pki(tmp_path_factory.mktemp('pki'))


def _sh(argv, stdin=None):
    """The real keytool, as _rotate_sh runs it: an argv, stdin as given, output = stdout+stderr."""
    assert argv[0] == 'keytool'
    assert not [a for a in argv if 'pass' in a.lower()], argv
    r = subprocess.run([KT] + argv[1:], input=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=120)
    return r.returncode == 0, r.stdout


def _run(cmd, *a, **k):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60).returncode == 0


def _load(*names):
    ns = {'os': os, 're': re, 'shlex': shlex, 'subprocess': subprocess, 'tempfile': tempfile,
          'datetime': datetime.datetime, '_read_priv': lambda p: open(p).read()}
    for n in names:
        exec(compile(_func(n), 'app.py', 'exec'), ns)
    return ns


ENTRIES = ('_rotate_truststore_entries',)
PEM = ('_pem_dn', '_pem_self_signed', '_pem_key', '_pem_cn_and_expiry', '_live_count_text')


@needs_keytool
def test_real_keytool_lists_a_store_with_a_hostile_password_from_stdin(pki, tmp_path):
    ts = pki.truststore(tmp_path / 'ts.jks', HOSTILE, [('int-ca-08', 'INT-CA-08')])
    f = _load(*ENTRIES)['_rotate_truststore_entries']
    got = f(ts, HOSTILE, _sh)
    assert got and got[0][0] == 'int-ca-08' and 'BEGIN CERTIFICATE' in got[0][1]
    assert f(ts, 'wrong-password', _sh) is None          # a wrong password is still refused


@needs_keytool
def test_real_keytool_drops_the_root_from_the_trust_list(pki, tmp_path):
    ts = pki.truststore(tmp_path / 'ts.jks', HOSTILE, [('int-ca-08', 'INT-CA-08'), ('root-ca', 'root-ca')])
    logs = []
    ns = _load(*(PEM + ENTRIES + ('_tak_truststore_drop_roots',)))
    ok, removed = ns['_tak_truststore_drop_roots'](ts, HOSTILE, _sh, logs.append, str(pki.d))
    assert ok and removed == ['root-ca'], logs
    assert [a for a, _ in ns['_rotate_truststore_entries'](ts, HOSTILE, _sh)] == ['int-ca-08']
    assert not any('storepass' in m for m in logs)


@needs_keytool
def test_real_keytool_rebuilds_the_client_p12_from_stdin(pki, tmp_path):
    ts = pki.truststore(tmp_path / 'truststore-INT-CA-08.jks', HOSTILE, [('int-ca-08', 'INT-CA-08')])
    ns = _load('_tak_client_truststore_rebuild')
    assert ns['_tak_client_truststore_rebuild'](ts, HOSTILE, _run, str(pki.d), sh=_sh) is True
    p12 = tmp_path / 'truststore-INT-CA-08.p12'
    assert p12.exists() and not (tmp_path / 'truststore-INT-CA-08.p12.new').exists()
    ok, out = _sh(['keytool', '-list', '-keystore', str(p12), '-storetype', 'PKCS12'], HOSTILE + '\n')
    assert ok and 'int-ca-08' in out and 'root-ca' in out


@needs_keytool
@pytest.mark.parametrize('prev_pass', [HOSTILE, 'other-Pass 2'])
def test_real_keytool_carries_the_old_ca_into_the_new_store(pki, tmp_path, prev_pass):
    """Same password and a different one for the old store: keytool asks dest first, then source."""
    prev = pki.truststore(tmp_path / 'truststore-INT-CA-08.jks', prev_pass, [('int-ca-08', 'INT-CA-08')])
    new = pki.truststore(tmp_path / 'truststore-INT-CA-09.jks', HOSTILE, [('root-ca', 'root-ca')])
    logs = []
    ns = _load(*(PEM + ENTRIES + ('_rotate_carry_forward_truststore',)))
    trusted = ns['_rotate_carry_forward_truststore'](new, prev, prev_pass, HOSTILE, 'INT-CA-08',
                                                     str(pki.d / 'INT-CA-08.pem'), {}, _run, _sh, logs.append)
    assert 'int-ca-08' in trusted, logs
    assert 'int-ca-08' in [a for a, _ in ns['_rotate_truststore_entries'](new, HOSTILE, _sh)]
    assert not any('⚠' in m or '✗' in m for m in logs), logs


@needs_keytool
def test_real_keytool_a_new_store_with_one_line_is_not_made_and_exits_0(pki, tmp_path):
    """The trap the line counts guard against: keytool says nothing useful and exits 0."""
    store = tmp_path / 'new.p12'
    ok, out = _sh(['keytool', '-importcert', '-noprompt', '-alias', 'x', '-file', str(pki.d / 'root-ca.pem'),
                   '-keystore', str(store), '-storetype', 'PKCS12'], HOSTILE + '\n')
    assert not store.exists()
    ok2, _ = _sh(['keytool', '-importcert', '-noprompt', '-alias', 'x', '-file', str(pki.d / 'root-ca.pem'),
                  '-keystore', str(store), '-storetype', 'PKCS12'], (HOSTILE + '\n') * 2)
    assert ok2 and store.exists()
