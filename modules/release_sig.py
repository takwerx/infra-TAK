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
"""Signature check for infra-TAK release tags.

Each release tag (vX.Y.Z-alpha) is an annotated tag signed with the takwerx release key, an
Ed25519 SSH key (`git tag -s` with gpg.format=ssh). Its public half ships here, in
release_signing.pub (one PEM block per trusted key, so a new key can be added before the old one
is retired). The fingerprint, in ssh-keygen form, is
    SHA256:fgTJBk0O1knbfxfxN+YZA3oX1fw7+vjX0IPxVmwZ7fM

Update Now (main channel) calls verify_tag_object() on the raw tag object (`git cat-file tag`)
before it reads or runs anything from the new tree. Only the pinned keys count: the public key
written inside the signature is ignored. The check uses etlrunner.verify_signature (the OpenSSL
CLI, the same call as the signed catalogs), so no ssh-keygen or gpg is needed on the box.

SSH signature format (OpenSSH PROTOCOL.sshsig): the armored blob is
    "SSHSIG" uint32(1) string(pubkey) string(namespace) string(reserved) string(hash) string(sig)
and the bytes signed are
    "SSHSIG" string(namespace) string(reserved) string(hash) string(H(message))
where the message is the tag object up to the signature block. git uses namespace "git".

Pure helpers only: no network, no app.py import. Every failure refuses (fails closed).
"""
import base64
import binascii
import hashlib
import os
import re as _re
import struct

from . import etlrunner as _etl

RELEASE_PUBKEY = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'release_signing.pub')
SIG_BEGIN = b'-----BEGIN SSH SIGNATURE-----'
SIG_END = b'-----END SSH SIGNATURE-----'
NAMESPACE = b'git'
HASHES = (b'sha512', b'sha256')
MAX_OBJECT_BYTES = 64 * 1024
COMMIT_RE = _etl.SHA_RE
NAME_RE = _re.compile(r'^v\d+\.\d+\.\d+(-[A-Za-z0-9.]+)?$', _re.ASCII)
_VERSION_RE = _re.compile(r'^v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?$', _re.ASCII)


def version_key(v):
    """(10, 5, 1) for 'v10.5.1-alpha' or '10.5.1-alpha'; None when it is not a release version.
    Update Now compares the release it is offered with the running VERSION by this key."""
    m = _VERSION_RE.fullmatch(str(v or '').strip())
    return tuple(int(g) for g in m.groups()) if m else None


def _field(buf, off):
    if off + 4 > len(buf):
        raise ValueError('short field')
    (n,) = struct.unpack('>I', buf[off:off + 4])
    if n > len(buf) - off - 4:
        raise ValueError('short field')
    return buf[off + 4:off + 4 + n], off + 4 + n


def _pack(b):
    return struct.pack('>I', len(b)) + b


def sshsig_parts(armored):
    """(namespace, hash name, raw 64-byte Ed25519 signature) of an armored SSH signature, or
    ValueError. The public key in the blob is read only to check its type; it is never trusted."""
    lines = [ln.strip() for ln in armored.splitlines() if ln.strip()]
    if not lines or lines[0] != SIG_BEGIN or lines[-1] != SIG_END:
        raise ValueError('signature block is not armored')
    try:
        blob = base64.b64decode(b''.join(lines[1:-1]), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError('signature block is not base64')
    if blob[:6] != b'SSHSIG' or len(blob) < 10 or struct.unpack('>I', blob[6:10])[0] != 1:
        raise ValueError('not an SSHSIG v1 signature')
    pk, off = _field(blob, 10)
    ns, off = _field(blob, off)
    _reserved, off = _field(blob, off)
    alg, off = _field(blob, off)
    sig, off = _field(blob, off)
    if off != len(blob):
        raise ValueError('signature has trailing bytes')
    kt, o = _field(pk, 0)
    raw, o = _field(pk, o)
    if kt != b'ssh-ed25519' or len(raw) != 32 or o != len(pk):
        raise ValueError('signature key is not ssh-ed25519')
    st, o = _field(sig, 0)
    rawsig, o = _field(sig, o)
    if st != b'ssh-ed25519' or len(rawsig) != 64 or o != len(sig):
        raise ValueError('signature is not an ssh-ed25519 signature')
    return ns, alg, rawsig


def signed_data(namespace, hash_name, message):
    """The exact bytes an SSH signature covers for `message`."""
    h = hashlib.new(hash_name.decode('ascii'), message).digest()
    return b'SSHSIG' + _pack(namespace) + _pack(b'') + _pack(hash_name) + _pack(h)


def _headers(payload):
    """{'object','type','tag','tagger'} from the header lines of a tag object (up to the blank
    line), or ValueError when a header the check needs is missing or appears twice."""
    head = payload.split(b'\n\n', 1)[0]
    out = {}
    for ln in head.split(b'\n'):
        k, _, v = ln.partition(b' ')
        k = k.decode('ascii', 'replace')
        if k in out:
            raise ValueError(f'tag object has two "{k}" lines')
        out[k] = v.decode('utf-8', 'replace')
    for k in ('object', 'type', 'tag'):
        if k not in out:
            raise ValueError(f'tag object has no "{k}" line')
    return out


def verify_tag_object(obj, want_name, pubkey_path=RELEASE_PUBKEY):
    """(commit sha, '') when `obj` (raw bytes of `git cat-file tag <name>`) is a tag named
    `want_name`, pointing at a commit, signed by a pinned release key. Else (None, reason)."""
    if not isinstance(obj, (bytes, bytearray)) or not obj or len(obj) > MAX_OBJECT_BYTES:
        return None, 'the release tag object is missing or too large'
    obj = bytes(obj)
    if not NAME_RE.fullmatch(str(want_name or '')):
        return None, f'{want_name!r} is not a release tag name'
    at = obj.find(SIG_BEGIN)
    if at < 0:
        return None, 'the release tag has no signature'
    payload, armored = obj[:at], obj[at:]
    if obj.find(SIG_BEGIN, at + 1) >= 0:
        return None, 'the release tag has more than one signature block'
    try:
        hdr = _headers(payload)
        ns, alg, rawsig = sshsig_parts(armored)
    except ValueError as e:
        return None, str(e)
    if hdr['type'] != 'commit':
        return None, f'the release tag points at a {hdr["type"]}, not a commit'
    if hdr['tag'] != want_name:
        # a signed tag object of another release, put under this name
        return None, f'the signed tag says {hdr["tag"]!r}, not {want_name!r}'
    if not COMMIT_RE.fullmatch(hdr['object']):
        return None, 'the release tag names no valid commit'
    if ns != NAMESPACE:
        return None, 'the signature is not a git signature'
    if alg not in HASHES:
        return None, 'the signature uses a hash we do not accept'
    data = signed_data(ns, alg, payload)
    if not _etl.verify_signature(data, base64.b64encode(rawsig), pubkey_path):
        return None, 'the signature does not verify with the takwerx release key'
    return hdr['object'], ''
