"""Encrypted backup downloads (ops #2979).

The console keeps only a PUBLIC GPG key. A backup that leaves the box is encrypted to that key, so only
the operator, who holds the secret key, can read it. The console never sees the secret key.

What this module does:
  * inspect_public_key(armored)  checks a pasted key and returns its fingerprint, or says why it is refused.
  * check_encrypt(armored, fpr)  encrypts a few bytes with the key before a download starts.
  * encrypted_stream(...)        runs `tar | gpg` on one folder and yields the encrypted bytes.

Rules that hold here:
  * gpg is the real binary (/usr/bin/gpg), run as the console user in a private temp home. It needs no
    privilege, so the broker allow-list does not change (same reason as ops #2057).
  * A secret key in the paste is refused. A revoked, expired or encrypt-less key is refused.
  * There is no plain-text fallback. If gpg or the key fails, the caller gets an error and no bytes.
  * Python 3.9 to 3.12, standard library only (the venv has no `cryptography` package).
"""
import os
import re
import shutil
import subprocess
import tempfile

MAX_KEY_BYTES = 64 * 1024
_FPR_RE = re.compile(r'^[0-9A-F]{40}$')
_CHUNK = 65536

# One place for the messages, so the UI and the tests read the same words.
ERR_NO_GPG = ('gpg is not installed on this box and could not be installed. '
              'The download is refused so that no plain-text copy leaves the box.')
ERR_NOT_ARMORED = 'Paste an ASCII-armored PGP PUBLIC key (it starts with -----BEGIN PGP PUBLIC KEY BLOCK-----).'
ERR_SECRET = ('That paste holds a SECRET key. Never give the console a secret key. '
              'Export the public part (gpg --armor --export KEYID) and paste that.')


def gpg_path():
    """The real gpg, not the broker shim (a non-root console has the shim first on PATH)."""
    if os.path.exists('/usr/bin/gpg'):
        return '/usr/bin/gpg'
    return shutil.which('gpg') or ''


def gpg_available():
    return bool(gpg_path())


def ensure_gpg(install_fn=None):
    """Return the gpg path, installing the package once through install_fn when it is missing.
    install_fn takes no argument and returns True or False (the app passes _pkg_install). '' when none."""
    if gpg_available():
        return gpg_path()
    if install_fn is not None:
        try:
            install_fn()
        except Exception:
            pass
    return gpg_path()


def encrypted_filename(label):
    return '%s.tar.gz.gpg' % label


def _run_gpg(home, args, data=None, timeout=60):
    cmd = [gpg_path(), '--batch', '--no-tty', '--homedir', home] + list(args)
    return subprocess.run(cmd, input=data, capture_output=True, timeout=timeout)


def _private_home():
    home = tempfile.mkdtemp(prefix='bkc-')
    os.chmod(home, 0o700)
    return home


def inspect_public_key(armored):
    """Check a pasted key. Returns {'ok': True, 'fingerprint': 'ABC..', 'uid': '...'} or
    {'ok': False, 'error': '...'}. The key is imported into a throwaway home, never the console user's keyring."""
    if isinstance(armored, bytes):
        try:
            armored = armored.decode('utf-8')
        except UnicodeDecodeError:
            return {'ok': False, 'error': ERR_NOT_ARMORED}
    armored = (armored or '').strip()
    if not armored or len(armored.encode('utf-8')) > MAX_KEY_BYTES:
        return {'ok': False, 'error': ERR_NOT_ARMORED}
    if 'PRIVATE KEY BLOCK' in armored or 'SECRET KEY BLOCK' in armored:
        return {'ok': False, 'error': ERR_SECRET}
    if '-----BEGIN PGP PUBLIC KEY BLOCK-----' not in armored:
        return {'ok': False, 'error': ERR_NOT_ARMORED}
    if not gpg_available():
        return {'ok': False, 'error': ERR_NO_GPG}
    home = _private_home()
    try:
        data = (armored + '\n').encode('utf-8')
        r = _run_gpg(home, ['--import'], data)
        if r.returncode != 0:
            return {'ok': False, 'error': 'gpg could not read that key. Paste the full armored public key.'}
        # A key block that carried secret material would have made a secret key in this home.
        sec = _run_gpg(home, ['--with-colons', '--list-secret-keys'])
        if any(l.startswith(('sec:', 'ssb:')) for l in sec.stdout.decode('utf-8', 'replace').splitlines()):
            return {'ok': False, 'error': ERR_SECRET}
        lst = _run_gpg(home, ['--with-colons', '--fixed-list-mode', '--list-keys'])
        if lst.returncode != 0:
            return {'ok': False, 'error': 'gpg could not list that key.'}
        return _judge_listing(lst.stdout.decode('utf-8', 'replace'))
    except Exception:
        return {'ok': False, 'error': 'gpg could not check that key.'}
    finally:
        shutil.rmtree(home, ignore_errors=True)


def _judge_listing(text):
    """Read `gpg --with-colons --list-keys` output. One primary key only, usable for encryption."""
    primaries = []          # one dict per pub line
    cur = None
    for line in text.splitlines():
        f = line.split(':')
        tag = f[0]
        if tag == 'pub':
            cur = {'valid': f[1], 'caps': (f[11] if len(f) > 11 else ''), 'fpr': '', 'uid': '', 'subs': []}
            primaries.append(cur)
        elif tag == 'sub' and cur is not None:
            cur['subs'].append({'valid': f[1], 'caps': (f[11] if len(f) > 11 else '')})
        elif tag == 'fpr' and cur is not None and len(f) > 9 and not cur['fpr']:
            cur['fpr'] = f[9].strip().upper()
        elif tag == 'uid' and cur is not None and len(f) > 9 and not cur['uid']:
            cur['uid'] = f[9].strip()
    if not primaries:
        return {'ok': False, 'error': 'gpg found no key in that paste.'}
    if len(primaries) != 1:
        return {'ok': False, 'error': 'Paste one key only. The paste holds %d.' % len(primaries)}
    k = primaries[0]
    if not _FPR_RE.match(k['fpr']):
        return {'ok': False, 'error': 'Only a v4 key with a 40-character fingerprint is accepted.'}
    if k['valid'] == 'r':
        return {'ok': False, 'error': 'That key is revoked.'}
    if k['valid'] == 'e':
        return {'ok': False, 'error': 'That key has expired.'}
    if k['valid'] in ('i', 'd'):
        return {'ok': False, 'error': 'That key is not valid.'}
    usable = False
    for part in [k] + k['subs']:
        if part['valid'] in ('r', 'e', 'i', 'd'):
            continue
        if 'e' in part['caps'].lower():
            usable = True
    if not usable:
        return {'ok': False, 'error': 'That key cannot encrypt. It needs an encryption subkey that is not expired or revoked.'}
    return {'ok': True, 'fingerprint': k['fpr'], 'uid': k['uid'][:200]}


def _encrypt_args(fpr):
    # AES256, no compression (the tar is already gzip), binary output. --trust-model always: the operator
    # chose this key by pasting it, so gpg must not stop to ask about key trust.
    return ['--trust-model', 'always', '--yes', '--cipher-algo', 'AES256', '--compress-algo', 'none',
            '--encrypt', '--recipient', fpr]


def _home_with_key(armored):
    home = _private_home()
    try:
        r = _run_gpg(home, ['--import'], (armored.strip() + '\n').encode('utf-8'))
        if r.returncode != 0:
            raise RuntimeError('import failed')
    except Exception:
        shutil.rmtree(home, ignore_errors=True)
        raise
    return home


def check_encrypt(armored, fpr):
    """Encrypt a few bytes to the key. Returns (True, '') or (False, reason). Run before a bundle is staged,
    so a bad key or a broken gpg fails in a second, not after a multi-GB copy."""
    if not gpg_available():
        return False, ERR_NO_GPG
    if not _FPR_RE.match(fpr or ''):
        return False, 'The saved key fingerprint is not valid.'
    try:
        home = _home_with_key(armored)
    except Exception:
        return False, 'gpg could not load the saved backup key.'
    try:
        plain = b'infra-TAK backup key check'
        r = _run_gpg(home, _encrypt_args(fpr), plain)
        if r.returncode != 0 or not r.stdout or plain in r.stdout:
            return False, 'gpg could not encrypt to the saved backup key.'
        return True, ''
    except Exception:
        return False, 'gpg could not encrypt to the saved backup key.'
    finally:
        shutil.rmtree(home, ignore_errors=True)


def encrypted_stream(src_dir, name, armored, fpr, on_done=None):
    """Generator of encrypted bytes for `tar -czf - -C src_dir -- name | gpg --encrypt`. The tar command is
    built here, so the program is always `tar` and `name` is a folder name after `--`, never an option.
    The caller has run check_encrypt first.
    If gpg fails part way, this RAISES, so the HTTP stream ends without a clean finish and the browser
    shows a failed download. It never yields plain text. on_done() runs last, on success or failure."""
    home = _home_with_key(armored)
    tar = gpg = None
    try:
        tar = subprocess.Popen(['tar', '-czf', '-', '-C', str(src_dir), '--', str(name)],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        gpg = subprocess.Popen([gpg_path(), '--batch', '--no-tty', '--homedir', home] + _encrypt_args(fpr),
                               stdin=tar.stdout, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        tar.stdout.close()      # gpg owns the read end now; tar gets SIGPIPE if gpg dies
        while True:
            chunk = gpg.stdout.read(_CHUNK)
            if not chunk:
                break
            yield chunk
        if gpg.wait() != 0:
            raise RuntimeError('gpg failed while it encrypted the backup')
    finally:
        for p in (gpg, tar):
            if p is None:
                continue
            try:
                if p.poll() is None:
                    p.kill()
                p.wait()
            except Exception:
                pass
        if gpg is not None and gpg.stdout:
            try:
                gpg.stdout.close()
            except Exception:
                pass
        shutil.rmtree(home, ignore_errors=True)
        if on_done is not None:
            try:
                on_done()
            except Exception:
                pass
