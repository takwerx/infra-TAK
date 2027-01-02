# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #2856: Update Now (main channel) installs a release tag only when it is signed by the
pinned takwerx release key, names this release, and is not older than the running version.

Part 1: modules/release_sig.py on the real v10.5.1-alpha tag object and on tag objects made here.
Part 2: the click itself (the ops #1329 harness): a tag that is unsigned, signed by another key,
or older is refused before anything reads the new tree, and nothing on the box changes.
"""
import base64
import pathlib
import shutil
import struct
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from modules import release_sig as rs  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which('openssl') is None, reason='needs the openssl CLI')

FIXTURE = ROOT / 'tests' / 'fixtures' / 'release_tags' / 'v10.5.1-alpha.obj'
REAL_NAME, REAL_COMMIT = 'v10.5.1-alpha', 'cfdd99d2edf21c2ca1fc14d7b8504e48a65ce075'
FINGERPRINT = 'SHA256:fgTJBk0O1knbfxfxN+YZA3oX1fw7+vjX0IPxVmwZ7fM'
_ED25519_SPKI = bytes.fromhex('302a300506032b6570032100')


# ── helpers: an Ed25519 key, and a tag object signed the way `git tag -s` (ssh) signs ─────

def _keypair(d, name):
    k, p = d / f'{name}.pem', d / f'{name}.pub'
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'ed25519', '-out', str(k)], check=True,
                   capture_output=True)
    p.write_text(subprocess.run(['openssl', 'pkey', '-in', str(k), '-pubout'], check=True,
                                capture_output=True, text=True).stdout)
    return k, p


def _raw_pub(pub_pem):
    der = base64.b64decode(''.join(ln for ln in pub_pem.read_text().splitlines() if '-----' not in ln))
    assert der[:12] == _ED25519_SPKI
    return der[12:]


def _sign_raw(data, key, d):
    m, s = d / 'msg', d / 'sig'
    m.write_bytes(data)
    subprocess.run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(key), '-in', str(m),
                    '-out', str(s)], check=True, capture_output=True)
    return s.read_bytes()


def _p(b):
    return struct.pack('>I', len(b)) + b


def tag_object(commit, name, key, pub, d, ns=b'git', alg=b'sha512', typ='commit', msg='release'):
    payload = (f'object {commit}\ntype {typ}\ntag {name}\n'
               f'tagger t <t@t> 1700000000 +0000\n\n{msg}\n').encode()
    rawsig = _sign_raw(rs.signed_data(ns, alg, payload), key, d)
    pk = _p(b'ssh-ed25519') + _p(_raw_pub(pub))
    blob = (b'SSHSIG' + struct.pack('>I', 1) + _p(pk) + _p(ns) + _p(b'') + _p(alg)
            + _p(_p(b'ssh-ed25519') + _p(rawsig)))
    b64 = base64.b64encode(blob)
    body = b'\n'.join(b64[i:i + 70] for i in range(0, len(b64), 70))
    return payload + rs.SIG_BEGIN + b'\n' + body + b'\n' + rs.SIG_END + b'\n'


@pytest.fixture
def keys(tmp_path):
    k, p = _keypair(tmp_path, 'release')
    k2, p2 = _keypair(tmp_path, 'evil')
    return {'key': k, 'pub': p, 'evil': k2, 'evil_pub': p2, 'dir': tmp_path}


C = 'a' * 40


# ── part 1: the pinned key and the real release tag ─────────────────────────────────────

def test_the_pinned_key_is_the_release_key_by_fingerprint():
    import hashlib
    raw = _raw_pub(pathlib.Path(rs.RELEASE_PUBKEY))
    blob = _p(b'ssh-ed25519') + _p(raw)
    fp = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    assert fp == FINGERPRINT


def test_the_real_v10_5_1_tag_verifies_with_the_pinned_key():
    # the bytes of `git cat-file tag v10.5.1-alpha` from takwerx/infra-TAK, signed by AJ's key
    assert rs.verify_tag_object(FIXTURE.read_bytes(), REAL_NAME) == (REAL_COMMIT, '')


def test_the_real_tag_under_another_name_is_refused():
    c, why = rs.verify_tag_object(FIXTURE.read_bytes(), 'v10.5.9-alpha')
    assert c is None and 'v10.5.1-alpha' in why


def test_the_real_tag_with_one_byte_changed_is_refused():
    obj = FIXTURE.read_bytes().replace(REAL_COMMIT.encode(), b'b' * 40)
    c, why = rs.verify_tag_object(obj, REAL_NAME)
    assert c is None and 'does not verify' in why


def test_the_real_tag_does_not_verify_with_the_catalog_key():
    from modules import etlrunner
    c, why = rs.verify_tag_object(FIXTURE.read_bytes(), REAL_NAME, etlrunner.CATALOG_PUBKEY)
    assert c is None and 'does not verify' in why


# ── part 1: tag objects made here ───────────────────────────────────────────────────────

def test_a_tag_signed_by_the_pinned_key_is_accepted(keys):
    obj = tag_object(C, 'v1.2.3-alpha', keys['key'], keys['pub'], keys['dir'])
    assert rs.verify_tag_object(obj, 'v1.2.3-alpha', str(keys['pub'])) == (C, '')


def test_sha256_signatures_are_accepted_too(keys):
    obj = tag_object(C, 'v1.2.3-alpha', keys['key'], keys['pub'], keys['dir'], alg=b'sha256')
    assert rs.verify_tag_object(obj, 'v1.2.3-alpha', str(keys['pub'])) == (C, '')


def test_a_key_file_with_two_keys_accepts_either(keys, tmp_path):
    both = tmp_path / 'both.pub'
    both.write_text(keys['evil_pub'].read_text() + keys['pub'].read_text())
    obj = tag_object(C, 'v1.2.3-alpha', keys['key'], keys['pub'], keys['dir'])
    assert rs.verify_tag_object(obj, 'v1.2.3-alpha', str(both)) == (C, '')


def test_another_key_is_refused_even_when_it_names_itself_in_the_signature(keys):
    # the blob carries the evil public key; only the pinned file counts
    obj = tag_object(C, 'v1.2.3-alpha', keys['evil'], keys['evil_pub'], keys['dir'])
    c, why = rs.verify_tag_object(obj, 'v1.2.3-alpha', str(keys['pub']))
    assert c is None and 'does not verify' in why


@pytest.mark.parametrize('kw,needle', [
    ({'ns': b'file'}, 'not a git signature'),
    ({'alg': b'md5'}, 'hash'),
    ({'typ': 'tree'}, 'not a commit'),
])
def test_wrong_namespace_hash_or_type_is_refused(keys, kw, needle):
    obj = tag_object(C, 'v1.2.3-alpha', keys['key'], keys['pub'], keys['dir'], **kw)
    c, why = rs.verify_tag_object(obj, 'v1.2.3-alpha', str(keys['pub']))
    assert c is None and needle in why


def test_an_unsigned_annotated_tag_is_refused(keys):
    obj = b'object ' + C.encode() + b'\ntype commit\ntag v1.2.3-alpha\ntagger t <t@t> 1 +0000\n\nx\n'
    c, why = rs.verify_tag_object(obj, 'v1.2.3-alpha', str(keys['pub']))
    assert c is None and 'no signature' in why


def test_two_signature_blocks_or_two_tag_lines_are_refused(keys):
    obj = tag_object(C, 'v1.2.3-alpha', keys['key'], keys['pub'], keys['dir'])
    at = obj.find(rs.SIG_BEGIN)
    c, why = rs.verify_tag_object(obj + obj[at:], 'v1.2.3-alpha', str(keys['pub']))
    assert c is None and 'more than one' in why
    twice = obj.replace(b'tag v1.2.3-alpha\n', b'tag v1.2.3-alpha\ntag v9.9.9-alpha\n', 1)
    c, why = rs.verify_tag_object(twice, 'v1.2.3-alpha', str(keys['pub']))
    assert c is None and 'two' in why


@pytest.mark.parametrize('obj', [b'', None, 'text', b'x' * (rs.MAX_OBJECT_BYTES + 1)])
def test_empty_odd_or_huge_objects_are_refused(obj):
    assert rs.verify_tag_object(obj, 'v1.2.3-alpha')[0] is None


@pytest.mark.parametrize('name', ['main', 'v1.2', 'v1.2.3;rm', '', None, '../v1.2.3'])
def test_names_that_are_not_release_tags_are_refused(name):
    assert rs.verify_tag_object(FIXTURE.read_bytes(), name)[0] is None


def test_a_garbled_signature_block_is_refused(keys):
    obj = tag_object(C, 'v1.2.3-alpha', keys['key'], keys['pub'], keys['dir'])
    at = obj.find(rs.SIG_BEGIN) + len(rs.SIG_BEGIN) + 1
    bad = obj[:at] + b'!!!!' + obj[at + 4:]
    assert rs.verify_tag_object(bad, 'v1.2.3-alpha', str(keys['pub']))[0] is None


@pytest.mark.parametrize('v,want', [
    ('v10.5.1-alpha', (10, 5, 1)), ('10.5.1-alpha', (10, 5, 1)), ('v10.5.10', (10, 5, 10)),
    (' v1.0.0-alpha ', (1, 0, 0)), ('main', None), ('', None), (None, None), ('v1.2', None),
])
def test_version_key(v, want):
    assert rs.version_key(v) == want


def test_versions_compare_as_numbers_not_text():
    assert rs.version_key('v10.5.10-alpha') > rs.version_key('v10.5.9-alpha')


def test_git_itself_writes_tags_this_check_accepts(keys, tmp_path):
    """`git tag -s` with an ssh key, as in the ship skill: the bytes git writes verify here."""
    if shutil.which('ssh-keygen') is None:
        pytest.skip('needs ssh-keygen')
    sk = tmp_path / 'id_ed25519'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(sk)], check=True,
                   capture_output=True)
    typ, b64 = (sk.with_suffix('.pub')).read_text().split()[:2]
    blob = base64.b64decode(b64)
    raw = blob[-32:]
    pem = tmp_path / 'ssh.pub.pem'
    pem.write_text('-----BEGIN PUBLIC KEY-----\n' + base64.b64encode(_ED25519_SPKI + raw).decode()
                   + '\n-----END PUBLIC KEY-----\n')
    repo = tmp_path / 'r'
    g = ['git', '-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgSign=false',
         '-c', 'gpg.format=ssh', '-c', f'user.signingKey={sk}']
    subprocess.run(['git', 'init', '-q', str(repo)], check=True)
    subprocess.run(g + ['commit', '-q', '--allow-empty', '-m', 'x'], cwd=repo, check=True)
    subprocess.run(g + ['tag', '-s', '-m', 'v1.2.3-alpha', 'v1.2.3-alpha'], cwd=repo, check=True,
                   capture_output=True)
    obj = subprocess.run(['git', 'cat-file', 'tag', 'v1.2.3-alpha'], cwd=repo, check=True,
                         capture_output=True).stdout
    head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=repo, check=True, capture_output=True,
                          text=True).stdout.strip()
    assert rs.verify_tag_object(obj, 'v1.2.3-alpha', str(pem)) == (head, '')


# ── tools/verify_release_tag.py: the ship step and the tag-push check ──────────────────

def _tool():
    import importlib.util
    spec = importlib.util.spec_from_file_location('verify_release_tag', ROOT / 'tools' / 'verify_release_tag.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_the_tool_says_good_for_the_real_release(capsys):
    assert _tool().main([REAL_NAME, '--object', str(FIXTURE)]) == 0
    assert capsys.readouterr().out.startswith(f'GOOD {REAL_NAME} -> {REAL_COMMIT}')


def test_the_tool_fails_a_wrong_name_and_a_missing_file(capsys, tmp_path):
    t = _tool()
    assert t.main(['v10.5.0-alpha', '--object', str(FIXTURE)]) == 1
    assert t.main([REAL_NAME, '--object', str(tmp_path / 'none')]) == 2


def test_the_tool_checks_a_tag_in_a_clone(keys, tmp_path, monkeypatch):
    t = _tool()
    repo = tmp_path / 'r'
    g = ['git', '-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgSign=false']
    subprocess.run(['git', 'init', '-q', str(repo)], check=True)
    subprocess.run(g + ['commit', '-q', '--allow-empty', '-m', 'x'], cwd=repo, check=True)
    head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=repo, check=True, capture_output=True,
                          text=True).stdout.strip()
    monkeypatch.setattr(rs, 'RELEASE_PUBKEY', str(keys['pub']))
    for name, key, pub, want in (('v1.0.0-alpha', keys['key'], keys['pub'], 0),
                                 ('v1.0.1-alpha', keys['evil'], keys['evil_pub'], 1)):
        sha = subprocess.run(['git', 'mktag'], cwd=repo, check=True, capture_output=True,
                             input=tag_object(head, name, key, pub, keys['dir'])).stdout.decode().strip()
        subprocess.run(['git', 'update-ref', f'refs/tags/{name}', sha], cwd=repo, check=True)
        assert t.main([name, '--repo', str(repo)]) == want, name
    subprocess.run(['git', 'update-ref', 'refs/tags/v1.0.2-alpha', head], cwd=repo, check=True)
    assert t.main(['v1.0.2-alpha', '--repo', str(repo)]) == 2      # lightweight: no tag object
    assert t.main(['main', '--repo', str(repo)]) == 1
