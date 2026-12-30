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
"""Encrypted backup downloads (ops #2979).

With a PUBLIC PGP key saved, a downloaded full-stack backup or TAK snapshot is encrypted to it:
only the operator, who holds the secret key, can read it. The console never holds a secret key.
Copies kept on the box are not changed. There is no plain-text fallback once a key is saved.

The cryptography is real: these tests make keys with gpg and decrypt the download with the secret key.
"""
import ast
import importlib.util
import io
import os
import pathlib
import re
import shutil
import subprocess
import tarfile
import threading

import pytest

flask = pytest.importorskip('flask')
GPG = shutil.which('gpg')
pytestmark = pytest.mark.skipif(not GPG, reason='gpg is not installed')

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
ADMIN_PASSWORD = 'console-password-2979'
MARKER = b'SECRET-MARKER-2979-do-not-leak'


def _func(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    return None


def _route_decorator(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ' '.join(ast.get_source_segment(APP, d) for d in n.decorator_list)
    return None


def _load_crypto():
    path = REPO / 'backup_crypto.py'
    if not path.exists():
        pytest.fail('backup_crypto.py does not exist: downloads are not encrypted')
    spec = importlib.util.spec_from_file_location('backup_crypto_ops2979', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ── real keys ───────────────────────────────────────────────────────────────────────────────

def _gpg(home, *args, data=None):
    return subprocess.run([GPG, '--batch', '--no-tty', '--homedir', str(home), '--pinentry-mode', 'loopback',
                           '--passphrase', ''] + list(args), input=data, capture_output=True, timeout=120)


def _make_key(home, uid):
    os.makedirs(home, mode=0o700, exist_ok=True)
    # rsa2048 with the default usage makes a sign-and-certify key only: add the encryption subkey as a real
    # operator key has.
    r = _gpg(home, '--quick-generate-key', uid, 'rsa2048', 'cert,sign', '1y')
    assert r.returncode == 0, r.stderr
    out = _gpg(home, '--with-colons', '--list-keys', uid).stdout.decode()
    fpr = [l.split(':')[9] for l in out.splitlines() if l.startswith('fpr:')][0]
    r = _gpg(home, '--quick-add-key', fpr, 'rsa2048', 'encr', '1y')
    assert r.returncode == 0, r.stderr
    pub = _gpg(home, '--armor', '--export', fpr).stdout.decode()
    sec = _gpg(home, '--armor', '--export-secret-keys', fpr).stdout.decode()
    assert 'PUBLIC KEY BLOCK' in pub and 'PRIVATE KEY BLOCK' in sec
    return {'home': home, 'fpr': fpr.upper(), 'pub': pub, 'sec': sec}


@pytest.fixture(scope='module')
def keys():
    # A short folder name: gpg-agent's socket path must fit in about 100 characters, and a pytest temp
    # folder on macOS is longer than that.
    import tempfile
    base = pathlib.Path(tempfile.mkdtemp(prefix='k29-', dir='/tmp'))
    try:
        yield {'op': _make_key(base / 'op', 'Operator <op@example.test>'),
               'other': _make_key(base / 'other', 'Someone Else <else@example.test>')}
    finally:
        for sub in ('op', 'other'):
            subprocess.run(['gpgconf', '--homedir', str(base / sub), '--kill', 'gpg-agent'],
                           capture_output=True, timeout=30)
        shutil.rmtree(base, ignore_errors=True)


@pytest.fixture(scope='module')
def crypto():
    return _load_crypto()


def _decrypt(key, blob):
    return _gpg(key['home'], '--decrypt', data=blob)


# ── the helper: what it accepts and what it refuses ─────────────────────────────────────────

def test_a_public_key_is_accepted_and_the_fingerprint_is_returned(crypto, keys):
    v = crypto.inspect_public_key(keys['op']['pub'])
    assert v['ok'], v
    assert v['fingerprint'] == keys['op']['fpr']


def test_a_secret_key_is_refused(crypto, keys):
    v = crypto.inspect_public_key(keys['op']['sec'])
    assert not v['ok']
    assert 'SECRET' in v['error']


def test_a_public_block_that_hides_a_secret_block_is_refused(crypto, keys):
    v = crypto.inspect_public_key(keys['op']['pub'] + '\n' + keys['op']['sec'])
    assert not v['ok']


def test_a_key_with_no_encryption_subkey_is_refused(crypto, tmp_path):
    import tempfile
    home = pathlib.Path(tempfile.mkdtemp(prefix='k29s-', dir='/tmp'))
    try:
        r = _gpg(home, '--quick-generate-key', 'Sign Only <so@example.test>', 'rsa2048', 'cert,sign', '1y')
        assert r.returncode == 0, r.stderr
        pub = _gpg(home, '--armor', '--export').stdout.decode()
        v = crypto.inspect_public_key(pub)
        assert not v['ok'] and 'cannot encrypt' in v['error']
    finally:
        subprocess.run(['gpgconf', '--homedir', str(home), '--kill', 'gpg-agent'], capture_output=True, timeout=30)
        shutil.rmtree(home, ignore_errors=True)


def test_text_that_is_not_a_key_is_refused(crypto):
    for junk in ('', '   ', 'hello', '-----BEGIN PGP PUBLIC KEY BLOCK-----\nnot a key\n-----END PGP PUBLIC KEY BLOCK-----'):
        assert not crypto.inspect_public_key(junk)['ok'], junk


def test_two_keys_in_one_paste_are_refused(crypto, keys):
    v = crypto.inspect_public_key(keys['op']['pub'] + '\n' + keys['other']['pub'])
    assert not v['ok']
    assert 'one key' in v['error']


@pytest.mark.parametrize('pub_line, why', [
    ('pub:r:2048:1:AAAA:1:0::u:::scESC::::::23::0:', 'revoked'),
    ('pub:e:2048:1:AAAA:1:0::u:::scESC::::::23::0:', 'expired'),
    ('pub:u:2048:1:AAAA:1:0::u:::sc::::::23::0:', 'cannot encrypt'),
])
def test_revoked_expired_and_encrypt_less_keys_are_refused(crypto, pub_line, why):
    listing = pub_line + '\nfpr:::::::::' + 'A' * 40 + ':\nuid:u::::1::HASH::Test <t@example.test>::::::::::0:\n'
    v = crypto._judge_listing(listing)
    assert not v['ok']
    assert why.split()[0] in v['error'].lower()


def test_gpg_missing_refuses_and_never_returns_plain_text(crypto, keys, monkeypatch):
    monkeypatch.setattr(crypto, 'gpg_path', lambda: '')
    assert not crypto.inspect_public_key(keys['op']['pub'])['ok']
    ok, why = crypto.check_encrypt(keys['op']['pub'], keys['op']['fpr'])
    assert not ok and 'plain-text' in why


# ── the stream: only the secret key opens it ────────────────────────────────────────────────

def _tree(tmp_path, size=0):
    d = tmp_path / 'src' / 'bk1'
    d.mkdir(parents=True)
    (d / 'manifest.json').write_bytes(b'{"label":"bk1"}')
    (d / 'console-config.tar.gz').write_bytes(MARKER + os.urandom(size))
    return tmp_path / 'src'


def test_the_stream_decrypts_with_the_secret_key_and_with_nothing_else(crypto, keys, tmp_path):
    src = _tree(tmp_path)
    blob = b''.join(crypto.encrypted_stream(['tar', '-czf', '-', '-C', str(src), 'bk1'],
                                            keys['op']['pub'], keys['op']['fpr']))
    assert blob and not blob.startswith(b'\x1f\x8b'), 'the download is a plain gzip file'
    assert MARKER not in blob
    r = _decrypt(keys['op'], blob)
    assert r.returncode == 0, r.stderr
    with tarfile.open(fileobj=io.BytesIO(r.stdout), mode='r:gz') as tf:
        assert tf.extractfile('bk1/console-config.tar.gz').read().startswith(MARKER)
    other = _decrypt(keys['other'], blob)
    assert other.returncode != 0 and MARKER not in other.stdout


def test_a_large_bundle_round_trips(crypto, keys, tmp_path):
    """Over the broker's 32 MiB single-reply cap: the stream never goes through the broker."""
    src = _tree(tmp_path, size=40 * 1024 * 1024)
    chunks = list(crypto.encrypted_stream(['tar', '-cf', '-', '-C', str(src), 'bk1'],
                                          keys['op']['pub'], keys['op']['fpr']))
    blob = b''.join(chunks)
    assert len(blob) > 33 * 1024 * 1024 and len(chunks) > 100
    r = _decrypt(keys['op'], blob)
    assert r.returncode == 0
    with tarfile.open(fileobj=io.BytesIO(r.stdout), mode='r:') as tf:
        assert len(tf.extractfile('bk1/console-config.tar.gz').read()) == len(MARKER) + 40 * 1024 * 1024


def test_a_gpg_failure_raises_and_yields_no_plain_bytes(crypto, keys, tmp_path):
    src = _tree(tmp_path)
    got = []
    done = []
    with pytest.raises(RuntimeError):
        for c in crypto.encrypted_stream(['tar', '-czf', '-', '-C', str(src), 'bk1'],
                                         keys['op']['pub'], 'F' * 40, on_done=lambda: done.append(1)):
            got.append(c)
    assert MARKER not in b''.join(got)
    assert done == [1], 'cleanup did not run'


def test_a_cut_stream_does_not_decrypt(crypto, keys, tmp_path):
    """gpg's integrity check: a download that stopped part way is refused, not read as a short backup."""
    src = _tree(tmp_path, size=2 * 1024 * 1024)
    blob = b''.join(crypto.encrypted_stream(['tar', '-cf', '-', '-C', str(src), 'bk1'],
                                            keys['op']['pub'], keys['op']['fpr']))
    r = _decrypt(keys['op'], blob[:len(blob) // 2])
    assert r.returncode != 0


# ── the routes ──────────────────────────────────────────────────────────────────────────────

class _Harness:
    def __init__(self, tmp_path, keys, crypto, enabled=True, key='op'):
        werk = pytest.importorskip('werkzeug.security')
        auth = {'password_hash': werk.generate_password_hash(ADMIN_PASSWORD)}
        self.audits, self.installs = [], []
        root = tmp_path / ('on' if enabled else 'off')
        self.stack = root / 'stack'
        self.snaps = root / 'snaps'
        (self.stack / 'bk1').mkdir(parents=True)
        (self.stack / 'bk1' / 'console-config.tar.gz').write_bytes(MARKER)
        (self.snaps / 'snap1').mkdir(parents=True)
        (self.snaps / 'snap1' / 'CoreConfig.xml').write_bytes(MARKER)
        self.settings = {'stack_backups': [{'label': 'bk1'}], 'tak_snapshots': [{'label': 'snap1'}]}
        if enabled:
            self.settings['backup_encryption'] = {'enabled': True, 'public_key': keys[key]['pub'],
                                                  'fingerprint': keys[key]['fpr']}
        import datetime as _dt
        import sys, types
        # app.py does `import backup_crypto`: hand it the module under test.
        sys.modules['backup_crypto'] = crypto
        self.ns = {
            'os': os, 're': re, 'subprocess': subprocess, 'threading': threading, 'datetime': _dt.datetime,
            'jsonify': flask.jsonify, 'request': flask.request, 'Response': flask.Response,
            'STACK_BACKUP_DIR': str(self.stack), 'SNAPSHOT_DIR': str(self.snaps),
            '_SNAPSHOT_LABEL_RE': re.compile(r'^[A-Za-z0-9._-]+$'),
            '_STACK_BACKUP_LABEL_RE': re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$'),
            '_sudo_wrap': lambda cmd: ['true'] if list(cmd)[0] == 'chown' else list(cmd),
            '_broker_should_route': lambda: False, '_broker_available': lambda: False,
            'load_settings': lambda: self.settings, 'save_settings': lambda s: self.settings.update(s),
            'load_auth': lambda: auth, 'check_password_hash': werk.check_password_hash,
            'stored_hash_unusable': lambda h: '',
            '_pkg_mgr': lambda: 'apt',
            '_pkg_install': lambda pkgs, **kw: self.installs.append(list(pkgs)) or (True, ''),
            'audit': lambda ev, detail='', **kw: self.audits.append((ev, detail)),
        }
        for name in ('_stack_backup_label_ok', '_validate_snapshot_label', '_registered_snapshot_label',
                     '_tak58_long_env', '_require_admin_password', '_backup_encryption_prepare',
                     'console_stack_backup_download_api', 'takserver_snapshot_download_api',
                     'console_backup_encryption_status_api', 'console_backup_encryption_set_api',
                     'console_backup_encryption_remove_api'):
            src = _func(name)
            if src:
                exec(compile(src, 'app.py', 'exec'), self.ns)
        app = flask.Flask('ops2979')
        for fn, rule, methods in (
                ('console_stack_backup_download_api', '/api/console/stack-backup/<label>/download', ['POST']),
                ('takserver_snapshot_download_api', '/api/takserver/snapshot/<label>/download', ['POST']),
                ('console_backup_encryption_status_api', '/api/console/backup-encryption', ['GET']),
                ('console_backup_encryption_set_api', '/api/console/backup-encryption', ['POST']),
                ('console_backup_encryption_remove_api', '/api/console/backup-encryption', ['DELETE'])):
            if fn in self.ns:
                app.add_url_rule(rule, endpoint=fn, view_func=self.ns[fn], methods=methods)
        self.client = app.test_client()

    def stack_dl(self, **form):
        form.setdefault('admin_password', ADMIN_PASSWORD)
        return self.client.post('/api/console/stack-backup/bk1/download', data=form)

    def snap_dl(self, **form):
        form.setdefault('admin_password', ADMIN_PASSWORD)
        return self.client.post('/api/takserver/snapshot/snap1/download', data=form)


@pytest.fixture
def h(tmp_path, keys, crypto):
    return _Harness(tmp_path, keys, crypto)


@pytest.fixture
def plain(tmp_path, keys, crypto):
    return _Harness(tmp_path, keys, crypto, enabled=False)


def _untar(data, mode='r:gz'):
    with tarfile.open(fileobj=io.BytesIO(data), mode=mode) as tf:
        return {m.name: tf.extractfile(m).read() for m in tf.getmembers() if m.isfile()}


def test_the_stack_backup_download_is_encrypted_and_only_the_secret_key_opens_it(h, keys):
    r = h.stack_dl()
    assert r.status_code == 200, r.data[:200]
    assert 'bk1.tar.gz.gpg' in r.headers['Content-Disposition']
    assert not r.data.startswith(b'\x1f\x8b') and MARKER not in r.data
    got = _untar(_decrypt(keys['op'], r.data).stdout)
    assert got['bk1/console-config.tar.gz'] == MARKER
    assert _decrypt(keys['other'], r.data).returncode != 0
    assert any(a[0] == 'stack-backup:download' and keys['op']['fpr'] in a[1] for a in h.audits)


def test_the_tak_snapshot_download_is_encrypted_and_only_the_secret_key_opens_it(h, keys):
    r = h.snap_dl()
    assert r.status_code == 200, r.data[:200]
    assert 'snap1.tar.gz.gpg' in r.headers['Content-Disposition']
    assert not r.data.startswith(b'\x1f\x8b') and MARKER not in r.data
    assert _untar(_decrypt(keys['op'], r.data).stdout)['snap1/CoreConfig.xml'] == MARKER
    assert _decrypt(keys['other'], r.data).returncode != 0


def test_with_no_key_saved_both_downloads_are_the_plain_files_they_were(plain):
    r = plain.stack_dl()
    assert r.status_code == 200 and 'bk1.tar.gz"' in r.headers['Content-Disposition']
    assert _untar(r.data)['bk1/console-config.tar.gz'] == MARKER
    r = plain.snap_dl()
    assert r.status_code == 200 and 'snap1.tar.gz"' in r.headers['Content-Disposition']
    assert _untar(r.data)['snap1/CoreConfig.xml'] == MARKER


def test_the_check_step_reports_whether_the_download_will_be_encrypted(h, plain):
    assert h.stack_dl(check='1').get_json() == {'ok': True, 'encrypted': True}
    assert h.snap_dl(check='1').get_json() == {'ok': True, 'encrypted': True}
    assert plain.stack_dl(check='1').get_json() == {'ok': True}
    assert plain.snap_dl(check='1').get_json() == {'ok': True}


def test_with_gpg_missing_and_not_installable_the_download_is_refused_not_sent_plain(h, crypto, monkeypatch):
    monkeypatch.setattr(crypto, 'gpg_path', lambda: '')
    for r in (h.stack_dl(), h.snap_dl(), h.stack_dl(check='1'), h.snap_dl(check='1')):
        assert r.status_code == 503, r.status_code
        assert MARKER not in r.data and b'\x1f\x8b' != r.data[:2]
        assert 'plain-text' in r.get_json()['error']
    assert h.installs, 'gpg was not installed when it was missing'


def test_the_missing_gpg_package_is_gnupg2_on_dnf_and_gnupg_on_apt(h, crypto, monkeypatch):
    monkeypatch.setattr(crypto, 'gpg_path', lambda: '')
    h.stack_dl(check='1')
    assert h.installs[-1] == ['gnupg']
    h.ns['_pkg_mgr'] = lambda: 'dnf'
    h.stack_dl(check='1')
    assert h.installs[-1] == ['gnupg2']


def test_a_broken_saved_key_refuses_the_download(h):
    h.settings['backup_encryption']['public_key'] = 'garbage'
    for r in (h.stack_dl(), h.snap_dl()):
        assert r.status_code == 503 and MARKER not in r.data


def test_a_wrong_console_password_gets_nothing(h):
    for r in (h.stack_dl(admin_password='nope'), h.snap_dl(admin_password='nope')):
        assert r.status_code == 403 and MARKER not in r.data


def test_saving_a_key_needs_the_password_and_a_public_key(h, plain, keys):
    url = '/api/console/backup-encryption'
    r = plain.client.post(url, json={'public_key': keys['op']['pub'], 'admin_password': 'nope'})
    assert r.status_code == 403 and 'backup_encryption' not in plain.settings
    r = plain.client.post(url, json={'public_key': keys['op']['sec'], 'admin_password': ADMIN_PASSWORD})
    assert r.status_code == 400 and 'SECRET' in r.get_json()['error']
    assert 'backup_encryption' not in plain.settings, 'a secret key was saved'
    r = plain.client.post(url, json={'public_key': keys['op']['pub'], 'admin_password': ADMIN_PASSWORD})
    assert r.status_code == 200 and r.get_json()['fingerprint'] == keys['op']['fpr']
    saved = plain.settings['backup_encryption']
    assert saved['enabled'] and saved['fingerprint'] == keys['op']['fpr'] and 'PRIVATE' not in saved['public_key']
    assert ('backup-encryption:set', 'fingerprint=' + keys['op']['fpr']) in plain.audits
    assert keys['op']['pub'].strip() not in ' '.join(a[1] for a in plain.audits)


def test_the_status_route_shows_the_fingerprint_and_never_the_key(h):
    d = h.client.get('/api/console/backup-encryption').get_json()
    assert d['enabled'] and d['fingerprint'] and 'public_key' not in d


def test_removing_the_key_needs_the_password_and_is_audited(h):
    url = '/api/console/backup-encryption'
    assert h.client.delete(url, json={'admin_password': 'nope'}).status_code == 403
    assert h.settings.get('backup_encryption')
    assert h.client.delete(url, json={'admin_password': ADMIN_PASSWORD}).status_code == 200
    assert 'backup_encryption' not in h.settings
    assert any(a[0] == 'backup-encryption:remove' for a in h.audits)


def test_every_new_route_needs_a_sign_in():
    for fn in ('console_backup_encryption_status_api', 'console_backup_encryption_set_api',
               'console_backup_encryption_remove_api'):
        dec = _route_decorator(fn)
        assert dec is not None, f'{fn} does not exist'
        assert 'login_required' in dec, f'{fn} has no @login_required'


def test_the_on_box_backup_paths_do_not_encrypt():
    """The pre-update backup, the OS-upgrade backup and same-box restore stay as they are: no part of the
    backup or restore code reads the backup key."""
    for fn in ('_stack_backup', '_stack_restore', '_stack_backup_run_job'):
        src = _func(fn)
        assert src, fn
        assert 'backup_encryption' not in src and 'backup_crypto' not in src, fn
