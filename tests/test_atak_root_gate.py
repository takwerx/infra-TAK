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
"""ATAK root-trust gate for the 8446 enrollment certificate (ops #2170, v10.4.15).

CORAZ, 2026-12-10: a DigiCert wildcard renewed onto "DigiCert TLS RSA4096 Root G5". ATAK
5.6 to 5.9 checks 8446 only against its own bundled root list, which has no G5, so every new
QR enrollment failed before the phone sent a request. infra-TAK accepted the upload.

  W1  data/atak-roots/ and data/cross-certs/, pinned by sha256 of the DER bytes
  W2  atak_trust.check_chain + the upload route: repair with a cross certificate, else warn
  W3  Guard Dog tak-cert-watch.sh: one alert per chain, roots embedded in the script
  W4  _selfheal_takserver_le_cert: one-time repair of the stored chain, chain-wide compare

The synthetic PKI uses EC keys and the openssl CLI. The public fixtures hold certificates
only (no key). Fixed times are used with the real fixtures, because they expire in 2027.
"""

import ast
import calendar
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
import atak_trust  # noqa: E402

APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
SCRIPT = REPO / 'scripts' / 'guarddog' / 'tak-cert-watch.sh'
FIX = REPO / 'tests' / 'fixtures' / 'atak_root_gate'
G5_PIN = 'a4bcda32d49cdf05f0cdd085e73c3a2e67880bd48579fed4df5940df76a076d7'

HAVE_OPENSSL = shutil.which('openssl') is not None
needs_openssl = pytest.mark.skipif(not HAVE_OPENSSL, reason='openssl not installed')
# The two public fixtures expire 2027-01-26 and 2027-05-06: test them at a fixed time.
AT = calendar.timegm((2026, 12, 20, 12, 0, 0))


def _fixture(name):
    return (FIX / name).read_text()


def _func(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


def _load(names, ns=None):
    ns = {} if ns is None else ns
    base = {'re': re, 'os': os, 'json': json, 'time': time, 'hashlib': hashlib,
            'subprocess': subprocess, 'tempfile': tempfile}
    for k, v in base.items():
        ns.setdefault(k, v)
    exec(compile('\n\n'.join(_func(n) for n in names), 'app.py', 'exec'), ns)
    return ns


# ---------------------------------------------------------------- synthetic PKI

def _ossl(*args, inp=None):
    return subprocess.run(['openssl', *args], capture_output=True, text=True, check=True, input=inp)


def _ca_ext(d):
    p = pathlib.Path(d) / 'ca.ext'
    if not p.exists():
        p.write_text('basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n')
    return str(p)


def _leaf_ext(d):
    p = pathlib.Path(d) / 'leaf.ext'
    if not p.exists():
        p.write_text('basicConstraints=CA:FALSE\nsubjectAltName=DNS:tak.example.test\n')
    return str(p)


def _key(d, name):
    path = f'{d}/{name}.key'
    if not os.path.exists(path):
        _ossl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', path)
    return path


def _csr(d, name, subj):
    _ossl('req', '-new', '-key', _key(d, name), '-subj', subj, '-out', f'{d}/{name}.csr')
    return f'{d}/{name}.csr'


def _selfsigned(d, name, cn, days=3650):
    _ossl('x509', '-req', '-in', _csr(d, name, f'/CN={cn}'), '-signkey', _key(d, name),
          '-extfile', _ca_ext(d), '-days', str(days), '-set_serial', '1', '-out', f'{d}/{name}.pem')
    return pathlib.Path(f'{d}/{name}.pem').read_text()


def _issue(d, name, cn, issuer, ca=True, days=3650, serial=2, out=None):
    """Sign a certificate for key `name` (subject CN=cn) with the CA `issuer` (file stem)."""
    out = out or f'{d}/{name}.pem'
    _ossl('x509', '-req', '-in', _csr(d, name, f'/CN={cn}'), '-CA', f'{d}/{issuer}.pem',
          '-CAkey', f'{d}/{issuer}.key', '-extfile', _ca_ext(d) if ca else _leaf_ext(d),
          '-days', str(days), '-set_serial', str(serial), '-out', out)
    return pathlib.Path(out).read_text()


def _index(directory, pems):
    """Write directory/index.json for {file: pem_text} and return the directory."""
    os.makedirs(directory, exist_ok=True)
    certs = []
    for fname, pem in pems.items():
        pathlib.Path(directory, fname).write_text(pem)
        der = atak_trust.split_certs(pem)[0]
        cn = re.search(r'CN\s*=\s*([^,/\n]+)', _ossl('x509', '-noout', '-subject', inp=pem).stdout).group(1).strip()
        certs.append({'file': fname, 'subject': f'CN={cn}', 'sha256': hashlib.sha256(der).hexdigest()})
    pathlib.Path(directory, 'index.json').write_text(json.dumps({'certs': certs}))
    return str(directory)


@pytest.fixture(scope='module')
def pki(tmp_path_factory):
    """OldRoot (ATAK knows it). NewRoot (self-signed, ATAK does not) cross-signed by OldRoot.
    NewInt under NewRoot, a leaf under NewInt. A second world (OtherRoot) that nothing fixes."""
    d = str(tmp_path_factory.mktemp('pki'))
    old = _selfsigned(d, 'OldRoot', 'Old Test Root')
    new = _selfsigned(d, 'NewRoot', 'New Test Root')
    cross = _issue(d, 'NewRoot', 'New Test Root', 'OldRoot', serial=7, out=f'{d}/NewRoot-cross.pem')
    inter = _issue(d, 'NewInt', 'New Test Intermediate', 'NewRoot', serial=3)
    leaf = _issue(d, 'Leaf', 'tak.example.test', 'NewInt', ca=False, serial=4)
    _selfsigned(d, 'OtherRoot', 'Other Root')
    o_int = _issue(d, 'OtherInt', 'Other Intermediate', 'OtherRoot', serial=5)
    o_leaf = _issue(d, 'OtherLeaf', 'tak.example.test', 'OtherInt', ca=False, serial=6)
    other_root = pathlib.Path(f'{d}/OtherRoot.pem').read_text()
    roots = _index(f'{d}/roots', {'old-root.pem': old})
    crosses = _index(f'{d}/cross', {'new-root-by-old.pem': cross})
    return types_ns(d=d, old=old, new=new, cross=cross, inter=inter, leaf=leaf, roots=roots,
                    crosses=crosses, other=o_leaf + o_int + other_root, other_leaf=o_leaf, other_int=o_int)


def types_ns(**kw):
    import types
    return types.SimpleNamespace(**kw)


# ---------------------------------------------------------------- W1: data and pins

def test_shipped_roots_and_cross_cert_match_their_pins():
    roots = atak_trust.load_roots()
    assert len(roots) == 5
    assert {os.path.basename(e['file']) for e in roots} == {
        'digicert-global-root-ca.pem', 'digicert-global-root-g2.pem',
        'digicert-high-assurance-ev-root-ca.pem', 'digicert-ev-rsa-ca-g2.pem', 'isrg-root-x1.pem'}
    crosses = atak_trust.load_cross_certs()
    assert [e['sha256'] for e in crosses] == [G5_PIN]


@needs_openssl
def test_cross_cert_does_not_expire_within_a_year():
    """A year of warning before 2031-11-09: this fails first, and a person renews the data."""
    for e in atak_trust.load_cross_certs():
        r = subprocess.run(['openssl', 'x509', '-noout', '-checkend', str(365 * 86400)],
                           input=e['pem'], capture_output=True, text=True)
        assert r.returncode == 0, f"{e['file']} expires within 365 days: replace it in data/cross-certs/"


@needs_openssl
def test_index_entries_agree_with_the_certificates():
    for directory in (atak_trust.ROOTS_DIR, atak_trust.CROSS_DIR):
        for e in atak_trust.load_roots(directory):
            out = _ossl('x509', '-noout', '-subject', '-enddate', inp=e['pem']).stdout
            cn = lambda s: re.search(r'CN\s*=\s*((?:\\,|[^,/\n])+)', s).group(1).replace('\\', '').strip()
            assert cn(e['subject']) == cn(out.splitlines()[0]), e['file']
            assert re.sub(r'\s+', ' ', e['not_after']).strip() == \
                re.sub(r'\s+', ' ', out.splitlines()[1].split('=', 1)[1]).strip(), e['file']


def test_loader_refuses_a_file_that_does_not_match_its_pin(tmp_path):
    src = pathlib.Path(atak_trust.ROOTS_DIR)
    dst = tmp_path / 'roots'
    shutil.copytree(src, dst)
    victim = dst / 'isrg-root-x1.pem'
    pem = victim.read_text()
    victim.write_text(pem.replace('A', 'B', 1) if 'A' in pem.split('\n', 1)[1] else pem + 'x')
    with pytest.raises(atak_trust.PinError):
        atak_trust.load_roots(str(dst))
    # and the gate reports "unavailable" instead of a verdict on the operator's certificate
    ns = _load(['_atak_chain_check'], {})
    ns['atak_trust'] = atak_trust
    real = atak_trust.ROOTS_DIR
    atak_trust.ROOTS_DIR = str(dst)
    try:
        res = ns['_atak_chain_check'](_fixture('g2-public-leaf-intermediate.pem'))
    finally:
        atak_trust.ROOTS_DIR = real
    assert res['ok'] is None and res['unavailable'] and not res['repaired_pem']


def test_split_certs_is_linear_on_hostile_input():
    """CodeQL (ops #2170): the old regex was polynomial on many tabs. 200 KB must be instant."""
    import time
    hostile = '-----BEGIN CERTIFICATE-----' + '\t' * 200000
    t = time.time()
    assert atak_trust.split_certs(hostile) == []
    assert time.time() - t < 1.0


def test_unavailable_reason_has_no_exception_text(tmp_path):
    """The reason is shown to the operator: no path or exception text in it."""
    dst = tmp_path / 'secret-folder-name'
    shutil.copytree(atak_trust.ROOTS_DIR, dst)
    victim = next(pathlib.Path(dst).glob('*.pem'))
    pem = victim.read_text()
    head, body = pem.split('\n', 1)
    victim.write_text(head + '\n' + ('B' if body[0] != 'B' else 'C') + body[1:])  # change one DER byte
    ns = _load(['_atak_chain_check'], {})
    ns['atak_trust'] = atak_trust
    real = atak_trust.ROOTS_DIR
    atak_trust.ROOTS_DIR = str(dst)
    try:
        res = ns['_atak_chain_check'](_fixture('g2-public-leaf-intermediate.pem'))
    finally:
        atak_trust.ROOTS_DIR = real
    assert res['ok'] is None
    assert 'secret-folder-name' not in res['reason'] and 'sha256' not in res['reason']


def test_loader_refuses_a_file_with_two_certificates(tmp_path):
    dst = tmp_path / 'roots'
    shutil.copytree(atak_trust.ROOTS_DIR, dst)
    a = (dst / 'isrg-root-x1.pem').read_text()
    b = (dst / 'digicert-global-root-g2.pem').read_text()
    (dst / 'isrg-root-x1.pem').write_text(a + b)
    with pytest.raises(atak_trust.PinError):
        atak_trust.load_roots(str(dst))


def test_chain_fingerprints_ignore_pem_wrapping():
    pem = _fixture('g5-public-leaf-intermediate.pem')
    fps = atak_trust.chain_fingerprints(pem)
    assert len(fps) == 2 and all(re.fullmatch(r'[0-9a-f]{64}', f) for f in fps)
    rewrapped = '\n'.join(pem.splitlines()[::1]).replace('\n', '\r\n')
    assert atak_trust.chain_fingerprints(rewrapped) == fps
    assert atak_trust.chain_fingerprints('') == [] and atak_trust.chain_fingerprints('junk') == []


# ---------------------------------------------------------------- W2: the check

@needs_openssl
def test_synthetic_chain_fails_then_repairs_with_the_cross_cert(pki):
    plain = pki.leaf + pki.inter
    res = atak_trust.check_chain(plain, roots_dir=pki.roots, cross_dir=pki.crosses)
    assert res['ok'] and res['added'] == ['new-root-by-old.pem'], res
    assert len(atak_trust.split_certs(res['repaired_pem'])) == 3
    again = atak_trust.check_chain(res['repaired_pem'], roots_dir=pki.roots, cross_dir=pki.crosses)
    assert again['ok'] and again['added'] == [] and again['repaired_pem'] is None


@needs_openssl
def test_the_proof_chain_fails_without_the_cross_cert(pki, tmp_path):
    """The red half: with no cross certificate the chain ends at a root ATAK lacks."""
    empty = _index(str(tmp_path / 'cross'), {'unrelated.pem': pki.other_int})
    res = atak_trust.check_chain(pki.leaf + pki.inter, roots_dir=pki.roots, cross_dir=empty)
    assert res['ok'] is False and res['repaired_pem'] is None
    assert 'does not include' in res['reason'] and 'New Test Root' in res['reason']


@needs_openssl
def test_chain_with_a_self_signed_top_is_repaired_by_swapping_it(pki):
    res = atak_trust.check_chain(pki.leaf + pki.inter + pki.new, roots_dir=pki.roots,
                                 cross_dir=pki.crosses)
    assert res['ok'] and res['added'] == ['new-root-by-old.pem'], res
    certs = atak_trust.split_certs(res['repaired_pem'])
    assert len(certs) == 3, 'the dead-end self-signed root must be replaced, not kept'
    assert atak_trust.split_certs(pki.new)[0] not in certs


@needs_openssl
def test_already_trusted_chain_is_left_alone(pki):
    ok = atak_trust.check_chain(pki.leaf + pki.inter + pki.cross, roots_dir=pki.roots,
                                cross_dir=pki.crosses)
    assert ok['ok'] and ok['added'] == [] and ok['repaired_pem'] is None


@needs_openssl
def test_unfixable_chain_names_the_root_and_the_trusted_list(pki):
    res = atak_trust.check_chain(pki.other, roots_dir=pki.roots, cross_dir=pki.crosses)
    assert res['ok'] is False and res['repaired_pem'] is None
    assert 'Other Root' in res['reason'] and 'Old Test Root' in res['reason']
    assert 'New QR enrollments will fail' in res['reason']


@needs_openssl
def test_expired_chain_is_not_blamed_on_the_root(pki):
    """Expiry is not a missing-root problem: no cross certificate is tried, the reason says so."""
    far = calendar.timegm((2099, 1, 1, 0, 0, 0))
    res = atak_trust.check_chain(pki.leaf + pki.inter + pki.cross, at_time=far,
                                 roots_dir=pki.roots, cross_dir=pki.crosses)
    assert res['ok'] is False and res['repaired_pem'] is None
    assert 'does not include' not in res['reason'] and 'expired' in res['reason'].lower()


@needs_openssl
def test_garbage_and_oversize_input_never_raise(pki):
    for junk in ('', 'hello', '-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n',
                 'x' * (atak_trust.MAX_PEM_BYTES + 1)):
        res = atak_trust.check_chain(junk, roots_dir=pki.roots, cross_dir=pki.crosses)
        assert res['ok'] is False and res['repaired_pem'] is None and res['reason']


@needs_openssl
def test_real_g5_chain_fails_then_repairs_to_three_certificates():
    """CORAZ shape, public certificates: leaf under 'DigiCert G5 TLS RSA4096 SHA384 2021 CA1'."""
    pem = _fixture('g5-public-leaf-intermediate.pem')
    assert len(atak_trust.split_certs(pem)) == 2
    res = atak_trust.check_chain(pem, at_time=AT)
    assert res['ok'] and res['added'] == ['digicert-tls-rsa4096-root-g5__by__digicert-global-root-ca.pem']
    assert len(atak_trust.split_certs(res['repaired_pem'])) == 3
    again = atak_trust.check_chain(res['repaired_pem'], at_time=AT)
    assert again['ok'] and again['added'] == []


@needs_openssl
def test_real_g5_chain_without_a_usable_cross_cert_names_g5(tmp_path):
    """The proof test, red state: no cross certificate = the incident (root = G5)."""
    other = _index(str(tmp_path / 'cross'), {'x.pem': _fixture('g2-public-leaf-intermediate.pem').split(
        '-----END CERTIFICATE-----')[1] + '-----END CERTIFICATE-----\n'})
    res = atak_trust.check_chain(_fixture('g5-public-leaf-intermediate.pem'), at_time=AT, cross_dir=other)
    assert res['ok'] is False and res['repaired_pem'] is None
    assert 'DigiCert TLS RSA4096 Root G5' in res['reason']


@needs_openssl
def test_real_g2_chain_is_already_trusted():
    res = atak_trust.check_chain(_fixture('g2-public-leaf-intermediate.pem'), at_time=AT)
    assert res['ok'] and res['added'] == [] and res['repaired_pem'] is None


class _Run:
    def __init__(self, rc=0, out=''):
        self.returncode, self.stdout, self.stderr = rc, out, ''


def test_verify_turns_the_system_store_off(monkeypatch):
    """Debian/Ubuntu openssl reads /etc/ssl/certs even with -CAfile, and that store holds
    DigiCert Root G5: without these options the CORAZ chain passed on Ubuntu (found on the
    ARM test host, ops #2170)."""
    seen = []

    def fake(cmd, **kw):
        seen.append(cmd)
        return _Run(0, 'x.pem: OK')
    monkeypatch.setattr(atak_trust.subprocess, 'run', fake)
    ok, _ = atak_trust._verify('LEAF', '', '/tmp/roots.pem')
    assert ok and len(seen) == 1
    assert '-no-CApath' in seen[0] and '-no-CAstore' in seen[0] and '-partial_chain' in seen[0]


def test_verify_falls_back_for_an_openssl_that_lacks_an_option(monkeypatch):
    """OpenSSL 1.1.1 has no -no-CAstore, LibreSSL has no -partial_chain: retry, shorter."""
    seen = []

    def fake(cmd, **kw):
        seen.append(cmd)
        if '-no-CAstore' in cmd or '-partial_chain' in cmd:
            return _Run(1, 'Usage: verify [options]\nunknown option')
        return _Run(0, 'x.pem: OK')
    monkeypatch.setattr(atak_trust.subprocess, 'run', fake)
    ok, _ = atak_trust._verify('LEAF', '', '/tmp/roots.pem')
    assert ok
    assert '-no-CApath' in seen[-1] and '-no-CAstore' not in seen[-1] and '-partial_chain' not in seen[-1]


def test_guarddog_script_turns_the_system_store_off():
    text = SCRIPT.read_text()
    block = text[text.index('_atak_verify() {'):text.index('ATAK_ROOTS_EOF')]
    assert '-no-CApath -no-CAstore' in block


# ---------------------------------------------------------------- W2: upload route wiring

def _validate_ns(check_result):
    ns = {'_atak_chain_check': lambda pem, at_time=None: check_result,
          '_get_all_service_domains': lambda s: {},
          '_cert_name_matches': lambda n, t: n == t}
    return _load(['_extract_cert_names', '_validate_custom_cert'], ns)


def _key_header():
    # built at run time: a literal PEM header in a test file trips the secret scanner
    return '-----BEGIN ' + 'PRIVATE KEY-----'


@needs_openssl
def test_validate_stores_the_repaired_chain_and_adds_a_warning(pki):
    key = pathlib.Path(f'{pki.d}/Leaf.key').read_text()
    key = _ossl('pkey', '-in', f'{pki.d}/Leaf.key').stdout   # PKCS#8 "PRIVATE KEY"
    assert _key_header() in key
    fixed = pki.leaf + pki.inter + pki.cross
    ns = _validate_ns({'ok': True, 'root_subject': '', 'repaired_pem': fixed,
                       'added': ['new-root-by-old.pem'], 'reason': ''})
    v = ns['_validate_custom_cert'](pki.leaf + pki.inter, key, {})
    assert v['ok'] is True, v
    assert v['repaired_pem'] == fixed and v['atak_trust']['repaired'] is True
    assert any('cross-signed' in w for w in v['warnings'])
    assert 'atak_warning' not in v


@needs_openssl
def test_validate_warns_but_never_rejects_an_untrusted_chain(pki):
    key = _ossl('pkey', '-in', f'{pki.d}/Leaf.key').stdout
    reason = 'ATAK will not trust this certificate chain. It ends at X.'
    ns = _validate_ns({'ok': False, 'root_subject': 'X', 'repaired_pem': None, 'added': [],
                       'reason': reason})
    v = ns['_validate_custom_cert'](pki.leaf + pki.inter, key, {})
    assert v['ok'] is True, 'a warning, not a reject (decision in the PLAN)'
    assert v['atak_warning'] == reason and reason in v['warnings']
    assert v['atak_trust'] == {'ok': False, 'root': 'X', 'repaired': False, 'reason': reason}
    assert 'repaired_pem' not in v


@needs_openssl
def test_validate_gate_unavailable_shows_no_verdict(pki):
    key = _ossl('pkey', '-in', f'{pki.d}/Leaf.key').stdout
    ns = _validate_ns({'ok': None, 'root_subject': '', 'repaired_pem': None, 'added': [],
                       'reason': 'unavailable', 'unavailable': True})
    v = ns['_validate_custom_cert'](pki.leaf + pki.inter, key, {})
    assert v['ok'] is True and v['atak_trust']['ok'] is None and 'atak_warning' not in v


def test_upload_route_writes_the_repaired_chain():
    src = _func('caddy_custom_cert')
    assert "(v.get('repaired_pem') or cert_pem)" in src
    assert "'atak_trust'" in src or '"atak_trust"' in src, 'the response must carry the verdict'


def test_info_route_reports_atak_trust():
    assert "info['atak_trust']" in _func('caddy_custom_cert_info')


def test_caddy_page_shows_a_red_banner_not_small_text():
    html = (REPO / 'templates' / 'caddy.html').read_text()
    assert 'id="custom-cert-atak"' in html
    assert 'showAtakBanner' in html
    seg = html[html.index('function showAtakBanner'):]
    seg = seg[:seg.index('function ', 10)]
    assert 'textContent' in seg and 'innerHTML' not in seg, 'the reason is operator-visible text: no HTML'


# ---------------------------------------------------------------- W4: heal

def _heal_ns(at_time=None, calls=None):
    calls = calls if calls is not None else []
    ns = {
        '_read_own_or_priv': lambda p: pathlib.Path(p).read_text() if os.path.exists(p) else None,
        '_atak_chain_check': lambda pem: atak_trust.check_chain(pem, at_time=at_time),
        '_sync_custom_cert_for_caddy': lambda: calls.append('sync'),
        '_caddy_reload_checked': lambda timeout=60: (calls.append('reload') or (True, '')),
    }
    return _load(['_atak_heal_custom_chain'], ns), calls


@needs_openssl
def test_heal_repairs_once_keeps_a_backup_and_is_idempotent(tmp_path):
    ns, calls = _heal_ns(at_time=AT)
    crt = tmp_path / 'custom-fullchain.pem'
    original = _fixture('g5-public-leaf-intermediate.pem')
    crt.write_text(original)
    logs = []
    assert ns['_atak_heal_custom_chain'](str(crt), logs.append) is True
    assert len(atak_trust.split_certs(crt.read_text())) == 3
    baks = list(tmp_path.glob('custom-fullchain.pem.bak-*'))
    assert len(baks) == 1 and baks[0].read_text() == original
    assert oct(baks[0].stat().st_mode & 0o777) == '0o600' and oct(crt.stat().st_mode & 0o777) == '0o600'
    assert calls == ['sync', 'reload'] and len(logs) == 2
    # second run: nothing to do, no second backup, no Caddy reload
    assert ns['_atak_heal_custom_chain'](str(crt), logs.append) is False
    assert len(list(tmp_path.glob('custom-fullchain.pem.bak-*'))) == 1 and calls == ['sync', 'reload']
    assert not list(tmp_path.glob('*.tmp-atak'))


@needs_openssl
def test_heal_leaves_a_chain_nothing_can_repair(pki, tmp_path):
    ns, calls = _heal_ns()
    crt = tmp_path / 'custom-fullchain.pem'
    crt.write_text(pki.other)
    assert ns['_atak_heal_custom_chain'](str(crt), lambda m: None) is False
    assert crt.read_text() == pki.other and not list(tmp_path.glob('*.bak-*')) and calls == []


@needs_openssl
def test_heal_leaves_a_chain_that_is_already_good(tmp_path):
    ns, calls = _heal_ns(at_time=AT)
    crt = tmp_path / 'custom-fullchain.pem'
    crt.write_text(_fixture('g2-public-leaf-intermediate.pem'))
    assert ns['_atak_heal_custom_chain'](str(crt), lambda m: None) is False
    assert calls == [] and not list(tmp_path.glob('*.bak-*'))


def test_heal_never_raises_on_a_missing_or_unreadable_file(tmp_path):
    ns, _ = _heal_ns()
    msgs = []
    assert ns['_atak_heal_custom_chain'](str(tmp_path / 'nope.pem'), msgs.append) in (False, None)


def test_chain_compare_is_a_subset_test():
    ns = _load(['_chain_missing_from_keystore'], {'atak_trust': atak_trust})
    ns['atak_trust'] = atak_trust
    g5 = _fixture('g5-public-leaf-intermediate.pem')
    g2 = _fixture('g2-public-leaf-intermediate.pem')
    cross = atak_trust.load_cross_certs()[0]['pem']
    f = ns['_chain_missing_from_keystore']
    leaf_inter = atak_trust.chain_fingerprints(g5)
    # the keystore lacks the cross certificate (the CORAZ case: leaf matches, chain differs)
    assert f(g5 + cross, g5) == [atak_trust.chain_fingerprints(cross)[0]]
    # the keystore carries everything, in another order, plus extras: nothing missing
    assert f(g5 + cross, cross + g2 + g5) == []
    assert f(g5, g5) == [] and leaf_inter
    # cannot tell (empty side): keep the old leaf-only behaviour, never force a restart
    assert f('', g5) == [] and f(g5, '') == [] and f('junk', 'junk') == []


def test_heal_is_wired_into_the_selfheal_in_custom_mode_only():
    src = _func('_selfheal_takserver_le_cert')
    custom = src.index("(settings.get('ssl_mode') or '') == 'custom'")
    heal = src.index('_atak_heal_custom_chain(cert_crt, _log)')
    assert custom < heal < src.index('else:', heal), 'the heal call must sit inside the custom branch'
    assert 'tak_listing' in src and '_chain_missing_from_keystore(' in src
    # the early return must also wait for the chain, or a chain-only change never restarts TAK
    assert re.search(r'caddy_fp == tak_fp and not tak_expired and not chain_missing', src)
    cm = src[src.index('chain_missing = []'):src.index('if caddy_fp and tak_fp')]
    assert "'custom'" in cm, 'LE renewals change the leaf too: the chain compare is custom-only'


def test_heal_does_not_touch_tak_itself():
    """The one restart belongs to install_le_cert_on_8446 behind the keystore compare."""
    src = _func('_atak_heal_custom_chain')
    for bad in ('install_le_cert_on_8446', 'systemctl', 'restart(', 'docker'):
        assert bad not in src


# ---------------------------------------------------------------- W3: Guard Dog

def _embedded_roots():
    text = SCRIPT.read_text()
    m = re.search(r"<<'ATAK_ROOTS_EOF'\n(.*?)\nATAK_ROOTS_EOF\n", text, re.S)
    assert m, 'the embedded roots block is missing from tak-cert-watch.sh'
    return m.group(1)


def test_embedded_roots_are_exactly_the_shipped_roots():
    """Guard Dog installs whole scripts only, so the roots live inside the script. This pin
    stops the two copies from drifting apart."""
    embedded = [hashlib.sha256(d).hexdigest() for d in atak_trust.split_certs(_embedded_roots())]
    shipped = [e['sha256'] for e in atak_trust.load_roots()]
    assert sorted(embedded) == sorted(shipped) and len(embedded) == 5


def test_script_parses_in_bash():
    bash = shutil.which('bash')
    if not bash:
        pytest.skip('bash not installed')
    r = subprocess.run([bash, '-n', str(SCRIPT)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_script_does_no_repair_and_never_restarts_tak():
    block = SCRIPT.read_text().split('# --- ops #2170', 1)[1]
    for bad in ('systemctl', 'docker restart', 'keytool -import', 'keytool -delete', 'pkill'):
        assert bad not in block


def _sandbox(tmp_path, chain_file, attime=None):
    """A copy of the script that reads and writes only inside tmp_path."""
    sb = tmp_path / 'sb'
    for sub in ('gd', 'var', 'tmp', 'bin'):
        (sb / sub).mkdir(parents=True, exist_ok=True)
    jks = sb / 'takserver-le.jks'
    jks.write_text('x')
    text = SCRIPT.read_text()
    text = text.replace('/opt/tak/certs/files/takserver-le.jks', str(jks))
    text = text.replace('/opt/tak-guarddog/', f'{sb}/gd/').replace('/var/lib/takguard', f'{sb}/var')
    text = text.replace('/tmp/', f'{sb}/tmp/')
    text = text.replace('CERT_PASS_PLACEHOLDER', 'pw').replace('ALERT_EMAIL_PLACEHOLDER', 'ops@example.test')
    script = sb / 'tak-cert-watch.sh'
    script.write_text(text)
    real = shutil.which('openssl')
    (sb / 'bin' / 'keytool').write_text(textwrap.dedent('''\
        #!/bin/bash
        case "$*" in
          *-rfc*-alias*|*-alias*-rfc*) cat "$SB_CHAIN" ;;
          *-exportcert*) awk '/BEGIN CERT/{n++} n==1' "$SB_CHAIN" ;;
          *-list*) echo "takserver.example.test, Dec 1, 2026, PrivateKeyEntry," ;;
        esac
        exit 0
        '''))
    (sb / 'bin' / 'systemctl').write_text('#!/bin/bash\nexit 0\n')
    (sb / 'bin' / 'openssl').write_text(textwrap.dedent(f'''\
        #!/bin/bash
        if [ "$1" = verify ] && [ -n "$SB_ATTIME" ]; then shift; exec {real} verify -attime "$SB_ATTIME" "$@"; fi
        exec {real} "$@"
        '''))
    (sb / 'gd' / 'send-alert-email.sh').write_text(f'#!/bin/bash\necho "$1" >> {sb}/mail.log\n')
    for p in list((sb / 'bin').iterdir()) + [sb / 'gd' / 'send-alert-email.sh']:
        p.chmod(0o755)
    env = dict(os.environ, PATH=f'{sb}/bin:' + os.environ['PATH'], SB_CHAIN=str(chain_file))
    if attime:
        env['SB_ATTIME'] = str(attime)
    return sb, script, env


def _run_watch(script, env):
    return subprocess.run([shutil.which('bash'), str(script)], env=env, capture_output=True,
                          text=True, timeout=120)


def _atak_mails(sb):
    log = sb / 'mail.log'
    lines = log.read_text().splitlines() if log.exists() else []
    return [l for l in lines if 'ATAK' in l]    # expiry mails of the fixtures are not under test


@needs_openssl
@pytest.mark.skipif(not shutil.which('bash'), reason='bash not installed')
def test_guarddog_alerts_once_for_a_chain_atak_rejects(tmp_path):
    chain = tmp_path / 'g5.pem'
    chain.write_text(_fixture('g5-public-leaf-intermediate.pem'))
    sb, script, env = _sandbox(tmp_path, chain, attime=AT)
    r = _run_watch(script, env)
    assert r.returncode == 0, r.stderr
    assert len(_atak_mails(sb)) == 1, 'the first run must send exactly one ATAK alert'
    flag = (sb / 'var' / 'atak_chain_alert').read_text().strip()
    assert re.fullmatch(r'[0-9a-f]{64}', flag)
    _run_watch(script, env)
    assert len(_atak_mails(sb)) == 1, 'the same chain must not alert again'
    assert (sb / 'var' / 'atak_chain_alert').read_text().strip() == flag
    assert not list((sb / 'tmp').glob('gd-atakchain.*')), 'the temp dir must be removed'


@needs_openssl
@pytest.mark.skipif(not shutil.which('bash'), reason='bash not installed')
def test_guarddog_alerts_again_when_the_chain_changes_and_clears_when_fixed(pki, tmp_path):
    chain = tmp_path / 'chain.pem'
    chain.write_text(_fixture('g5-public-leaf-intermediate.pem'))
    sb, script, env = _sandbox(tmp_path, chain, attime=AT)
    _run_watch(script, env)
    assert len(_atak_mails(sb)) == 1
    # a different failing chain (synthetic PKI, valid now: no fixed time)
    chain.write_text(pki.other)
    env.pop('SB_ATTIME')
    _run_watch(script, env)
    assert len(_atak_mails(sb)) == 2, 'a changed failing chain is a new alert'
    # the chain gets repaired: the flag goes away, so a later regression alerts again
    chain.write_text(_fixture('g2-public-leaf-intermediate.pem'))
    env['SB_ATTIME'] = str(AT)
    _run_watch(script, env)
    assert not (sb / 'var' / 'atak_chain_alert').exists()
    assert len(_atak_mails(sb)) == 2
    chain.write_text(_fixture('g5-public-leaf-intermediate.pem'))
    _run_watch(script, env)
    assert len(_atak_mails(sb)) == 3


@needs_openssl
@pytest.mark.skipif(not shutil.which('bash'), reason='bash not installed')
def test_guarddog_is_quiet_for_a_chain_atak_trusts(tmp_path):
    chain = tmp_path / 'g2.pem'
    chain.write_text(_fixture('g2-public-leaf-intermediate.pem'))
    sb, script, env = _sandbox(tmp_path, chain, attime=AT)
    r = _run_watch(script, env)
    assert r.returncode == 0, r.stderr
    assert _atak_mails(sb) == [] and not (sb / 'var' / 'atak_chain_alert').exists()


@needs_openssl
@pytest.mark.skipif(not shutil.which('bash'), reason='bash not installed')
def test_guarddog_is_quiet_for_the_repaired_g5_chain(tmp_path):
    repaired = atak_trust.check_chain(_fixture('g5-public-leaf-intermediate.pem'), at_time=AT)['repaired_pem']
    chain = tmp_path / 'g5fixed.pem'
    chain.write_text(repaired)
    sb, script, env = _sandbox(tmp_path, chain, attime=AT)
    _run_watch(script, env)
    assert _atak_mails(sb) == []
