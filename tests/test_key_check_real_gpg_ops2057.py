# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
"""ops #2057: the console's vendor-key checks must not go through the broker's gpg shim.

A non-root console has the broker shims first on PATH. The broker allows `gpg --dearmor` only, so a bare
`gpg --batch --homedir <tmp> --with-colons --show-keys` is a WOULD-DENY today and DENIED (rc=126) once enforcing is
on, and the PostgreSQL (PGDG) apt step then refuses with "vendor key". The fix runs the real /usr/bin/gpg (a
read-only probe that needs no privilege), and the broker allow-list stays as it is.

Each test marked "red on dev c351169a" fails without the fix.
"""
import importlib.util
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile
import types

import pytest

from _vendor_ns import load_vendor_helpers

ROOT = pathlib.Path(__file__).resolve().parent.parent
GPG = '/usr/bin/gpg' if os.path.exists('/usr/bin/gpg') else shutil.which('gpg')

_SHIM = ('#!/bin/sh\n'
         'echo "takwerx_broker: DENIED: gpg: option not allowed: --homedir" >&2\n'
         'exit 126\n')


def _app_funcs(*names):
    ns = load_vendor_helpers({'os': os, 're': re, 'subprocess': subprocess, 'tempfile': tempfile})
    import ast
    tree = ast.parse((ROOT / 'app.py').read_text(encoding='utf-8'))
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and n.name in names:
            exec(compile(ast.Module([n], []), 'app.py:2057', 'exec'), ns)
    return ns


def _key_text():
    """A real, throwaway ed25519 key made with gpg: no network."""
    home = pathlib.Path(tempfile.mkdtemp(prefix='gh', dir='/tmp'))   # short path: gpg-agent socket limit
    subprocess.run([GPG, '--batch', '--homedir', str(home), '--pinentry-mode', 'loopback', '--passphrase', '',
                    '--quick-gen-key', 'Test Key <t@example.com>', 'ed25519', 'sign', 'never'],
                   check=True, capture_output=True)
    asc = subprocess.run([GPG, '--batch', '--homedir', str(home), '--armor', '--export'],
                         check=True, capture_output=True).stdout
    out = subprocess.run([GPG, '--batch', '--homedir', str(home), '--with-colons', '--list-keys'],
                         check=True, capture_output=True, text=True).stdout
    fpr = next(l.split(':')[9] for l in out.splitlines() if l.startswith('fpr'))
    shutil.rmtree(home, ignore_errors=True)
    return asc, fpr.upper()


def _recording_subprocess(calls):
    def run(argv, **kw):
        calls.append(list(argv))
        return types.SimpleNamespace(returncode=0, stdout=b'', stderr=b'')
    return types.SimpleNamespace(run=run, PIPE=subprocess.PIPE)


def _fake_os(has_usr_bin_gpg):
    """os with a chosen answer for /usr/bin/gpg."""
    real = os.path.exists
    return types.SimpleNamespace(
        chmod=os.chmod,
        path=types.SimpleNamespace(
            exists=lambda p: has_usr_bin_gpg if p == '/usr/bin/gpg' else real(p),
            join=os.path.join, isdir=os.path.isdir, isfile=os.path.isfile),
        environ=os.environ)


# ---- 1. which gpg the two Python checks call (runs on any OS, no gpg needed) ----------------------------------

@pytest.mark.parametrize('fn,arg', [('_key_primary_fprs', b'x'), ('_docker_key_fingerprint', 'x')])
def test_key_checks_call_the_real_gpg_when_it_exists(fn, arg):
    """red on dev c351169a: argv[0] was the bare name `gpg`, which resolves to the broker shim."""
    calls = []
    ns = _app_funcs('_key_primary_fprs', '_docker_key_fingerprint')
    ns['subprocess'] = _recording_subprocess(calls)
    ns['os'] = _fake_os(True)
    ns[fn](arg)
    assert len(calls) == 1
    assert calls[0][0] == '/usr/bin/gpg'
    assert calls[0][1:] == ['--batch', '--homedir', calls[0][3], '--with-colons', '--show-keys']


@pytest.mark.parametrize('fn,arg', [('_key_primary_fprs', b'x'), ('_docker_key_fingerprint', 'x')])
def test_key_checks_fall_back_to_gpg_on_path_when_no_usr_bin_gpg(fn, arg):
    """No /usr/bin/gpg (gnupg not installed yet): the old name is used, so the 'install gnupg and retry' path of
    the PGDG and Docker steps still sees a failure and runs."""
    calls = []
    ns = _app_funcs('_key_primary_fprs', '_docker_key_fingerprint')
    ns['subprocess'] = _recording_subprocess(calls)
    ns['os'] = _fake_os(False)
    ns[fn](arg)
    assert calls and calls[0][0] == 'gpg'


# ---- 2. with a shim in front of PATH, the checks still read the key (needs a real /usr/bin/gpg) ----------------

@pytest.mark.skipif(not os.path.exists('/usr/bin/gpg'), reason='needs /usr/bin/gpg (Linux CI)')
def test_key_checks_work_when_a_denying_gpg_shim_is_first_on_path(tmp_path, monkeypatch):
    """red on dev c351169a: the shim answered rc=126 DENIED, so the fingerprint was None / ''."""
    shim_dir = tmp_path / 'shims'
    shim_dir.mkdir()
    shim = shim_dir / 'gpg'
    shim.write_text(_SHIM)
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv('PATH', f'{shim_dir}:{os.environ["PATH"]}')
    asc, fpr = _key_text()
    ns = _app_funcs('_key_primary_fprs', '_docker_key_fingerprint')
    assert ns['_key_primary_fprs'](asc) == [fpr]
    assert ns['_docker_key_fingerprint'](asc.decode()) == fpr
    # and the PGDG decision is therefore "allowed", not the fail-closed refusal
    assert ns['_fpr_allowed'](ns['_key_primary_fprs'](asc), fpr)


# ---- 3. the broker allow-list is NOT widened (the design choice of this fix) --------------------------------------

def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_t2057', ROOT / 'broker' / 'takwerx_broker.py')
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    return b


@pytest.mark.parametrize('argv', [
    ['gpg', '--batch', '--homedir', '/tmp/x', '--with-colons', '--show-keys'],
    ['gpg', '--batch', '--with-colons', '--show-keys', '/etc/apt/keyrings/docker.asc'],
    ['gpg', '--list-keys'],
    ['gpg', '--batch', '--homedir', '/tmp/x', '--dearmor', '-o', '/usr/share/keyrings/x.gpg'],
    ['gpg', '--export-secret-keys'],
])
def test_broker_still_refuses_every_gpg_but_dearmor(argv):
    b = _broker()
    with pytest.raises(b.Denied):
        b._check_gpg(argv)


def test_broker_still_allows_the_dearmor_the_installs_use():
    b = _broker()
    b._check_gpg(['gpg', '--batch', '--yes', '--dearmor', '-o', '/usr/share/keyrings/postgresql.gpg'])


# ---- 4. no console-side gpg call that is not --dearmor goes through the shim -------------------------------------

def test_no_bare_gpg_show_keys_left_in_console_python():
    """Any subprocess argv list in app.py or modules/ that starts with bare 'gpg' must be `--dearmor` (the shim allows
    only that); read-only probes use the real binary."""
    offenders = []
    for path in [ROOT / 'app.py'] + sorted((ROOT / 'modules').glob('*.py')):
        text = path.read_text(encoding='utf-8')
        for m in re.finditer(r"\[\s*['\"]gpg['\"]\s*,([^\]]*)\]", text):
            if '--dearmor' not in m.group(1):
                line = text.count('\n', 0, m.start()) + 1
                offenders.append(f'{path.name}:{line}')
    assert not offenders, f'bare gpg (broker shim) in: {offenders}'
