"""ATAK root-trust gate for the 8446 enrollment certificate (ops #2170).

ATAK 5.6 to 5.9 checks the certificate that TAK Server shows on 8446 only against its own
bundled root list (assets/certs/cert_catalog.json). It never uses the Android system store.
A chain that ends at a root outside that list makes every new QR enrollment fail before the
phone sends a request (CORAZ, 2026-12-10: a DigiCert chain moved to "DigiCert TLS RSA4096
Root G5").

This module checks a chain against that list with `openssl verify` and, when a known
cross-signed certificate closes the gap, returns the repaired chain. It uses openssl and
files only: no package, port or network call.

Data: data/atak-roots/ (the public ATAK roots) and data/cross-certs/ (cross certificates).
Each file is pinned by the sha256 of its certificate in that folder's index.json. A file
that does not match its pin, or does not hold exactly one certificate, is refused.

Standalone on purpose: it imports nothing from app.py, so tests load it directly.
"""
import base64
import binascii
import hashlib
import json
import os
import re
import subprocess
import tempfile

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOTS_DIR = os.path.join(BASE_DIR, 'data', 'atak-roots')
CROSS_DIR = os.path.join(BASE_DIR, 'data', 'cross-certs')

MAX_PEM_BYTES = 256 * 1024          # a chain file is a few KB; refuse anything silly
MAX_CHAIN_CERTS = 12
OPENSSL_TIMEOUT = 20

_BEGIN = '-----BEGIN CERTIFICATE-----'
_END = '-----END CERTIFICATE-----'

# openssl verify error numbers that mean "the chain ends at a root we do not trust"
# (2 unable to get issuer, 18 self-signed leaf, 19 self-signed in chain,
#  20 unable to get local issuer, 21 unable to verify the first certificate).
_UNTRUSTED_ROOT_ERRORS = ('error 2 ', 'error 18 ', 'error 19 ', 'error 20 ', 'error 21 ')


class PinError(Exception):
    """A data file does not match its pin (or is not exactly one certificate)."""


def _to_pem(der):
    b = base64.b64encode(der).decode()
    body = '\n'.join(b[i:i + 64] for i in range(0, len(b), 64))
    return '-----BEGIN CERTIFICATE-----\n' + body + '\n-----END CERTIFICATE-----\n'


def split_certs(pem_text):
    """Return the DER bytes of every certificate in a PEM text, in order.
    A linear scan (no regular expression: an uploaded file is untrusted input)."""
    out = []
    text = pem_text or ''
    pos = 0
    while True:
        a = text.find(_BEGIN, pos)
        if a < 0:
            break
        b = text.find(_END, a + len(_BEGIN))
        if b < 0:
            break
        body = ''.join(text[a + len(_BEGIN):b].split())
        pos = b + len(_END)
        try:
            out.append(base64.b64decode(body, validate=True))
        except (binascii.Error, ValueError):
            raise ValueError('a certificate in the file is not valid base64')
    return out


def chain_fingerprints(pem_text):
    """sha256 (hex) of each certificate in a PEM chain, in order. Compares whole chains,
    not only the leaf (the leaf-only compare hid a chain-only change, ops #2170)."""
    try:
        return [hashlib.sha256(d).hexdigest() for d in split_certs(pem_text)]
    except ValueError:
        return []


def _load_pinned(directory):
    """Read directory/index.json and return [{file, subject, sha256, pem, der, ...}].
    Raises PinError on any mismatch."""
    try:
        with open(os.path.join(directory, 'index.json')) as fh:
            index = json.load(fh)
    except (OSError, ValueError) as e:
        raise PinError(f'{directory}: index.json unreadable: {e}')
    entries = []
    for ent in index.get('certs') or []:
        name = ent.get('file') or ''
        if not name or os.path.basename(name) != name:
            raise PinError(f'{directory}: bad file name in index: {name!r}')
        path = os.path.join(directory, name)
        try:
            with open(path) as fh:
                pem = fh.read(MAX_PEM_BYTES)
        except OSError as e:
            raise PinError(f'{name}: unreadable: {e}')
        try:
            ders = split_certs(pem)
        except ValueError as e:
            raise PinError(f'{name}: {e}')
        if len(ders) != 1:
            raise PinError(f'{name}: holds {len(ders)} certificates, expected 1')
        got = hashlib.sha256(ders[0]).hexdigest()
        want = (ent.get('sha256') or '').lower()
        if got != want:
            raise PinError(f'{name}: sha256 {got} does not match the pin {want}')
        e = dict(ent)
        e['der'] = ders[0]
        e['pem'] = _to_pem(ders[0])
        entries.append(e)
    if not entries:
        raise PinError(f'{directory}: no certificates listed')
    return entries


def load_roots(directory=None):
    return _load_pinned(directory or ROOTS_DIR)


def load_cross_certs(directory=None):
    return _load_pinned(directory or CROSS_DIR)


def roots_bundle_pem(directory=None):
    """The ATAK public roots as one PEM text (for `-CAfile` and Guard Dog)."""
    return ''.join(e['pem'] for e in load_roots(directory))


def _write_tmp(text):
    fd, path = tempfile.mkstemp(prefix='atak-trust-', suffix='.pem')
    with os.fdopen(fd, 'w') as fh:
        fh.write(text)
    return path


# Option sets tried in order. Debian/Ubuntu openssl reads /etc/ssl/certs (the system store)
# even when -CAfile is given, so a DigiCert G5 chain would pass there: the gate must turn the
# system store off. OpenSSL 3 and 4 know -no-CApath and -no-CAstore; OpenSSL 1.1.1 and
# LibreSSL know only some of them; the last set is the bare command.
_STORE_OFF_SETS = (['-no-CApath', '-no-CAstore'], ['-no-CApath'], [])
_PARTIAL_SETS = (['-partial_chain'], [])


def _is_usage(text):
    t = (text or '').lower()
    return 'usage:' in t or 'unknown option' in t or 'unrecognized option' in t or 'invalid option' in t


def _verify(leaf_pem, untrusted_pem, cafile, at_time=None):
    """Run `openssl verify` against the ATAK roots only. Returns (ok, error_text).
    The system store is switched off (see _STORE_OFF_SETS).
    -partial_chain: ATAK also trusts one intermediate (DigiCert EV RSA CA G2) as an
    anchor, the way Java's PKIX trust anchors work."""
    paths = []
    try:
        leaf_p = _write_tmp(leaf_pem)
        paths.append(leaf_p)
        un_p = None
        if untrusted_pem:
            un_p = _write_tmp(untrusted_pem)
            paths.append(un_p)
        r = None
        text = ''
        done = False
        for off in _STORE_OFF_SETS:
            for part in _PARTIAL_SETS:
                cmd = ['openssl', 'verify', '-CAfile', cafile] + off + part
                if un_p:
                    cmd += ['-untrusted', un_p]
                if at_time is not None:
                    cmd += ['-attime', str(int(at_time))]
                cmd.append(leaf_p)
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=OPENSSL_TIMEOUT)
                text = ((r.stdout or '') + (r.stderr or '')).strip()
                if not _is_usage(text):
                    done = True
                    break
            if done:
                break
        # Old openssl (1.0.x, LibreSSL) can exit 0 on a failed verify: read the text too.
        ok = r.returncode == 0 and text.endswith(': OK') and 'error' not in text
        return ok, text
    except (OSError, subprocess.TimeoutExpired):
        return False, 'openssl verify did not run'
    finally:
        for p in paths:
            try:
                os.remove(p)
            except OSError:
                pass


def _issuer_cn(cert_pem):
    """Common name of a certificate's issuer, for the message to the operator."""
    try:
        r = subprocess.run(['openssl', 'x509', '-noout', '-issuer', '-nameopt', 'RFC2253'],
                           input=cert_pem, capture_output=True, text=True, timeout=OPENSSL_TIMEOUT)
        line = (r.stdout or '').strip()
        m = re.search(r'(?:^|,)CN=((?:\\.|[^,])+)', line.split('=', 1)[1] if '=' in line else line)
        if m:
            return m.group(1).replace('\\', '')
        return line.split('=', 1)[1] if '=' in line else 'an unknown root'
    except (OSError, subprocess.TimeoutExpired):
        return 'an unknown root'


def _is_self_signed(cert_pem):
    try:
        r = subprocess.run(['openssl', 'x509', '-noout', '-subject', '-issuer', '-nameopt', 'RFC2253'],
                           input=cert_pem, capture_output=True, text=True, timeout=OPENSSL_TIMEOUT)
        lines = [l.split('=', 1)[1] for l in (r.stdout or '').strip().splitlines() if '=' in l]
        return len(lines) == 2 and lines[0] == lines[1]
    except (OSError, subprocess.TimeoutExpired):
        return False


def check_chain(chain_pem, at_time=None, roots_dir=None, cross_dir=None):
    """Check a leaf-first PEM chain against ATAK's public roots.

    Returns {ok, root_subject, repaired_pem, added, reason, trusted_roots}:
      ok            True when ATAK would accept the chain (after repair, if any)
      repaired_pem  the chain with a cross certificate added, or None
      added         file names of the cross certificates added
      reason        plain text for the operator when ok is False
      root_subject  the issuer the chain stops at (when it fails)
    A pin failure raises PinError: the caller treats it as "gate unavailable", not as a
    verdict on the operator's certificate."""
    roots = load_roots(roots_dir)
    crosses = load_cross_certs(cross_dir)
    names = ', '.join(sorted(
        re.search(r'CN=((?:\\.|[^,])+)', e['subject']).group(1).replace('\\', '') for e in roots))
    result = {'ok': False, 'root_subject': '', 'repaired_pem': None, 'added': [],
              'reason': '', 'trusted_roots': names}
    chain_pem = chain_pem or ''
    if len(chain_pem.encode()) > MAX_PEM_BYTES:
        result['reason'] = 'The certificate file is too large to check.'
        return result
    try:
        ders = split_certs(chain_pem)
    except ValueError:
        result['reason'] = 'A certificate in the file is not valid base64.'
        return result
    if not ders or len(ders) > MAX_CHAIN_CERTS:
        result['reason'] = 'No usable certificate chain found in the file.'
        return result
    pems = [_to_pem(d) for d in ders]
    cafile = _write_tmp(''.join(e['pem'] for e in roots))
    try:
        ok, err = _verify(pems[0], ''.join(pems[1:]), cafile, at_time)
        if ok:
            result.update(ok=True)
            return result
        top = pems[-1]
        if 'error' not in err:
            # openssl did not give a verdict (not installed, usage error, timeout).
            # Say so: do not blame the operator's certificate.
            result['reason'] = 'The ATAK trust check could not run on this host (openssl gave no result).'
            result['unavailable'] = True
            return result
        result['root_subject'] = _issuer_cn(top)
        if not any(code in err for code in _UNTRUSTED_ROOT_ERRORS):
            # Expired, wrong purpose, bad signature...: not a missing-root problem.
            # A cross certificate cannot help, so say what openssl said.
            detail = next((l for l in err.splitlines() if re.search(r'error \d+ at', l)), err)
            result['reason'] = 'ATAK will not accept this certificate chain: ' + detail.strip()[:300]
            return result
        # Try each known cross certificate. Variant (a): add it. Variant (b): the chain
        # ends in a self-signed root ATAK does not know; swap that root for the cross
        # certificate (same name and key), so TAK does not serve a dead-end root.
        for cx in crosses:
            variants = [pems + [cx['pem']]]
            if len(pems) > 1 and _is_self_signed(top):
                variants.append(pems[:-1] + [cx['pem']])
            for cand in variants:
                ok2, _ = _verify(cand[0], ''.join(cand[1:]), cafile, at_time)
                if ok2:
                    result.update(ok=True, repaired_pem=''.join(cand), added=[cx['file']],
                                  root_subject='')
                    return result
        result['reason'] = (
            f'ATAK will not trust this certificate chain. It ends at {result["root_subject"]}, '
            f'which ATAK (5.6 to 5.9) does not include. New QR enrollments will fail. '
            f'Ask your CA for a chain that ends at one of: {names}.')
        return result
    finally:
        try:
            os.remove(cafile)
        except OSError:
            pass
