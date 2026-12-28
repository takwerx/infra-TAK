#!/usr/bin/python3
"""ops #2612 (part 3, P3): run a TAK database script as a checked root-owned copy.

    python3 -I tak_checked_run.py <job> [--timeout SECONDS]

TAK's database scripts (upgrade-db.sh, takserver-setup-db.sh, the Federation Hub's
scripts/db/configure.sh) run as root, but the package installs them, and the folder
around them, owned by the `tak` account. Root does not run them in place:

1. The folder is opened from / one name at a time, without following a link that a
   non-root account can change. "top" is the first folder that is not root-owned or
   that a group or other account can write.
2. The package database gives the digest of each file the package put in the
   script's folder (dpkg md5sums, or the rpm database). Each file is read once,
   without following a link, hashed, and copied into a new root-only stage folder.
   A file that differs from the package is refused and named. A file that no
   package lists is not copied.
3. A forked child takes a private mount namespace (unshare -m). It mounts the stage
   over the script's folder. When "top" is above that folder, it first mounts a
   root-owned tmpfs at "top" and puts back each other name there (bind mounts of
   the real entries), so that no name on the way can be renamed out from under the
   mount by a non-root account. Then it runs the script by its usual path.
4. When the namespace step is not possible, the fallback stops the job's TAK
   services, ends the processes that belong to them (what is left in their service
   groups, and what runs from the script's folder as an account that owns it), checks
   the digests in place, runs the script in place, and logs that it used this weaker
   method. It never ends this program, its parents, or a login session of the same
   account (the console user, an SSH login). Units that were active before are
   started again. (ops #2775)
5. (ops #2776) The scripts also READ a file that the `tak` account can write:
   /opt/tak/CoreConfig.xml (the database password, and for SchemaManager the whole
   file) or, for the Federation Hub, federation-hub-broker.yml. The runner reads each
   such file once, without following a link, and checks it: well-formed XML with no
   DOCTYPE, ENTITY or XInclude; a JDBC url with only the plain options; a database user
   and a password with only plain characters, and a password that the script's own
   `grep | sed` reads the same as the XML parser does. It writes the exact bytes it
   checked to a root-only stage file and bind-mounts that file over the real path in the
   private view. A file that fails a check is refused and named; the password is never
   printed. The fallback reads the file again after the tak processes stop.

Standard library only: the console also sends this file over SSH to a remote
database or hub host, and runs it there with `python3 -I -`.
Exit status: the script's own, 2 when the step is refused, 124 on timeout,
126 when this program cannot run the script.
"""
import ctypes
import errno
import hashlib
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

TRUSTED_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
STAGE_ROOT = '/var/lib/infratak-db-stage'
DPKG_INFO_DIR = '/var/lib/dpkg/info'
MAX_FILE_BYTES = 1 << 30
DEFAULT_TIMEOUT = 6 * 3600
TAG = 'tak-checked-run: '

# job: (folder, script, shell or None for the script's own #! line, TAK units)
JOBS = {
    'tak-upgrade-db': ('/opt/tak/db-utils', 'upgrade-db.sh', 'sh', ('takserver',)),
    'tak-setup-db': ('/opt/tak/db-utils', 'takserver-setup-db.sh', 'bash', ('takserver',)),
    'fedhub-configure-db': ('/opt/tak/federation-hub/scripts/db', 'configure.sh', None,
                            ('federation-hub',)),
}

# Check-only jobs (ops #2776): read and check the input files, run nothing. The console runs
# `tak-check-coreconfig` BEFORE it installs a TAK Server package, because the package's postinst
# runs the database scripts as root (outside this runner) and reads CoreConfig.xml.
CHECK_JOBS = {
    'tak-check-coreconfig': 'tak-setup-db',
}

CORECONFIG = '/opt/tak/CoreConfig.xml'
HUB_YML = '/opt/tak/federation-hub/configs/federation-hub-broker.yml'
# job: the files its scripts read that a non-root account can write: (path, kind)
INPUTS = {
    'tak-upgrade-db': ((CORECONFIG, 'coreconfig'),),
    'tak-setup-db': ((CORECONFIG, 'coreconfig'),),
    'fedhub-configure-db': ((HUB_YML, 'hub-yml'),),
}
INPUT_MAX_BYTES = 1 << 20
HUB_DEFAULT_USER = 'martiuser'

# What the scripts can take safely. takserver-setup-db.sh puts the password into
# `su - postgres -c "psql ... PASSWORD '$password'"`, and the Federation Hub script puts it
# into a mongosh script, so a quote, `$`, a backtick, a backslash, a space or `&` is out.
DB_PASSWORD_OK = re.compile(r'[A-Za-z0-9!@#%^*._~+=,:/-]{0,128}')
DB_USER_OK = re.compile(r'[A-Za-z0-9_.-]{1,63}')
HUB_USER_OK = re.compile(r'[A-Za-z0-9_]{1,63}')
HUB_PASSWORD_OK = re.compile(r'[A-Za-z0-9_@%+=:,./-]{1,128}')
# The pgjdbc options that are only about the TLS link or a time limit. Others, for example
# socketFactory or sslfactory, make SchemaManager (which runs as root) load a class.
JDBC_OPTIONS = ('ssl', 'sslmode', 'sslcert', 'sslkey', 'sslrootcert', 'connectTimeout',
                'loginTimeout', 'socketTimeout')
JDBC_URL_OK = re.compile(
    r'jdbc:postgresql://(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?/[A-Za-z0-9_.-]{1,63}'
    r'(?:\?(?P<q>[A-Za-z]+=[A-Za-z0-9._/~+:-]*(?:&[A-Za-z]+=[A-Za-z0-9._/~+:-]*)*))?')
PASSWORD_ADVICE = ('Use only letters and digits for the database password, change it in the '
                   'file, and run the step again.')

DIGEST_BY_LEN = {32: 'md5', 40: 'sha1', 64: 'sha256', 96: 'sha384', 128: 'sha512'}

CLONE_NEWNS = 0x00020000
MS_RDONLY = 1
MS_NOSUID = 2
MS_NODEV = 4
MS_BIND = 4096
MS_REC = 16384
MS_PRIVATE = 1 << 18

O_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
O_PATH = getattr(os, 'O_PATH', 0)


class Refused(Exception):
    """The step is not run; the text says why."""


class NamespaceError(Exception):
    """The private mount namespace step is not possible; the fallback runs."""


def say(text):
    sys.stdout.write(TAG + text + '\n')
    sys.stdout.flush()


# ── folder walk ───────────────────────────────────────────────────────────────

def _trusted(st):
    return st.st_uid == 0 and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def resolve_dir(path):
    """Walk `path` from / without following a link that a non-root account can change.
    A link in a trusted folder (root-owned, no group or other write) is followed; a link
    at or below "top" is refused. Returns (names, top): `names` are the real folder names
    from /, `top` is the index in `names` of the first untrusted folder, or None."""
    if not path.startswith('/'):
        raise Refused(f'{path}: not an absolute path')
    pending = [p for p in path.split('/') if p]
    names, top, hops = [], None, 0
    fd = os.open('/', O_DIR)
    try:
        if not _trusted(os.fstat(fd)):
            raise Refused('/ is not a root-owned folder that only root can write')
        while pending:
            name = pending.pop(0)
            if name == '.':
                continue
            if name == '..':
                if top is not None:
                    raise Refused(f'{path}: ".." below a folder that a non-root account can write')
                if names:
                    names.pop()
                os.close(fd)
                fd = _open_names(names)
                continue
            shown = '/' + '/'.join(names + [name])
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                raise Refused(f'{shown} is missing') from None
            if stat.S_ISLNK(st.st_mode):
                if top is not None:
                    raise Refused(f'{shown} is a link in a folder that a non-root account '
                                  'can write; not run')
                hops += 1
                if hops > 40:
                    raise Refused(f'{path}: too many links')
                target = os.readlink(name, dir_fd=fd)
                if target.startswith('/'):
                    names = []
                    os.close(fd)
                    fd = os.open('/', O_DIR)
                pending = [p for p in target.split('/') if p] + pending
                continue
            if not stat.S_ISDIR(st.st_mode):
                raise Refused(f'{shown} is not a folder')
            try:
                nfd = os.open(name, O_DIR | os.O_NOFOLLOW, dir_fd=fd)
            except OSError as e:
                raise Refused(f'{shown}: {e.strerror}') from None
            nst = os.fstat(nfd)
            if (nst.st_dev, nst.st_ino) != (st.st_dev, st.st_ino):
                os.close(nfd)
                raise Refused(f'{shown} changed while it was checked; not run')
            os.close(fd)
            fd = nfd
            names.append(name)
            if top is None and not _trusted(nst):
                top = len(names) - 1
        return names, top
    finally:
        os.close(fd)


def _open_names(names):
    fd = os.open('/', O_DIR)
    for n in names:
        nfd = os.open(n, O_DIR | os.O_NOFOLLOW, dir_fd=fd)
        os.close(fd)
        fd = nfd
    return fd


# ── package database ─────────────────────────────────────────────────────────

def _run_tool(argv):
    tool = shutil.which(argv[0], path=TRUSTED_PATH)
    if not tool:
        return None
    try:
        return subprocess.run([tool] + argv[1:], capture_output=True, text=True, timeout=120,
                              env={'PATH': TRUSTED_PATH, 'LC_ALL': 'C'}).stdout
    except (OSError, subprocess.SubprocessError):
        return None


def parse_dpkg_owners(out, path):
    """Package names from `dpkg-query -S <path>` output ("pkg[, pkg2]: path")."""
    names = []
    for line in (out or '').splitlines():
        left, sep, right = line.rpartition(': ')
        if not sep or right.strip() != path:
            continue
        for n in left.split(','):
            n = n.strip()
            if n and all(c.isalnum() or c in '+.-:' for c in n) and n[0].isalnum():
                names.append(n)
    return names


def parse_md5sums(text, folder):
    """{name: ('md5', digest)} for the files directly in `folder` in one md5sums list."""
    want = folder.strip('/') + '/'
    found = {}
    for line in (text or '').splitlines():
        digest, _, name = line.partition('  ')
        if name.startswith(want) and '/' not in name[len(want):] and name[len(want):]:
            digest = digest.strip().lower()
            if len(digest) == 32 and all(c in '0123456789abcdef' for c in digest):
                found[name[len(want):]] = ('md5', digest)
    return found


def parse_rpm_digests(text, folder):
    """{name: (algorithm, digest)} for the files directly in `folder` from
    `rpm -qf --qf '[%{FILENAMES}\\t%{FILEDIGESTS}\\n]'`. An empty digest (a folder, a link)
    is skipped; the length of the digest names the algorithm."""
    want = folder.rstrip('/') + '/'
    found = {}
    for line in (text or '').splitlines():
        name, _, digest = line.partition('\t')
        digest = digest.strip().lower()
        rest = name[len(want):] if name.startswith(want) else ''
        algo = DIGEST_BY_LEN.get(len(digest))
        if rest and '/' not in rest and algo and all(c in '0123456789abcdef' for c in digest):
            found[rest] = (algo, digest)
    return found


def package_digests(folder, script):
    """{name: (algorithm, digest)} for the files the package installed in `folder`,
    keyed by plain name. Refused when no package lists `script`."""
    target = folder.rstrip('/') + '/' + script
    if os.path.isdir(DPKG_INFO_DIR) and shutil.which('dpkg-query', path=TRUSTED_PATH):
        found = {}
        for pkg in parse_dpkg_owners(_run_tool(['dpkg-query', '-S', target]), target):
            try:
                with open(os.path.join(DPKG_INFO_DIR, pkg + '.md5sums')) as f:
                    found.update(parse_md5sums(f.read(), folder))
            except OSError:
                continue
    elif shutil.which('rpm', path=TRUSTED_PATH):
        found = parse_rpm_digests(
            _run_tool(['rpm', '-qf', '--qf', '[%{FILENAMES}\t%{FILEDIGESTS}\n]', target]), folder)
    else:
        raise Refused(f'{target}: there is no package database (dpkg or rpm) to check it against')
    if script not in found:
        raise Refused(f'{target}: no installed package lists it; not run. '
                      'Reinstall the TAK package.')
    return found


# ── read, hash, copy ─────────────────────────────────────────────────────────

def _open_listed(dirfd, folder, name):
    shown = folder.rstrip('/') + '/' + name
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=dirfd)
    except FileNotFoundError:
        raise Refused(f'{shown} is missing; not run. Reinstall the TAK package.') from None
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise Refused(f'{shown} is a link, not the file the package installed; not run. '
                          'Reinstall the TAK package.') from None
        raise Refused(f'{shown}: {e.strerror}; not run') from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise Refused(f'{shown} is not a regular file; not run. Reinstall the TAK package.')
    return fd, st


def check_and_copy(names, folder, digests, dest=None):
    """Read each listed file in `folder` once (no link), hash it and, when `dest` is a
    folder, copy it there (root-owned, mode 0755 when the original has an exec bit,
    else 0644). A file that differs from the package is refused. Returns the count."""
    dirfd = _open_names(names)
    try:
        for name in sorted(digests):
            algo, want = digests[name]
            shown = folder.rstrip('/') + '/' + name
            fd, st = _open_listed(dirfd, folder, name)
            out = None
            try:
                h = hashlib.new(algo)
                if dest is not None:
                    out = os.open(os.path.join(dest, name),
                                  os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                  0o600)
                total = 0
                while True:
                    b = os.read(fd, 1 << 20)
                    if not b:
                        break
                    total += len(b)
                    if total > MAX_FILE_BYTES:
                        raise Refused(f'{shown} is larger than a package file; not run')
                    h.update(b)
                    if out is not None:
                        view = memoryview(b)
                        while view:
                            view = view[os.write(out, view):]
                if h.hexdigest() != want:
                    raise Refused(f'{shown} is not the file the TAK package installed '
                                  f'({algo} differs); not run. Reinstall the TAK package.')
                if out is not None:
                    os.fchmod(out, 0o755 if st.st_mode & 0o111 else 0o644)
            finally:
                os.close(fd)
                if out is not None:
                    os.close(out)
        return len(digests)
    finally:
        os.close(dirfd)


def make_stage():
    os.makedirs(STAGE_ROOT, mode=0o700, exist_ok=True)
    st = os.lstat(STAGE_ROOT)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        raise Refused(f'{STAGE_ROOT} is not a plain folder owned by root')
    os.chmod(STAGE_ROOT, 0o700)
    return tempfile.mkdtemp(prefix='run-', dir=STAGE_ROOT)    # 0700 until it is filled


# ── files the scripts read (ops #2776) ───────────────────────────────────────

def _refuse_input(path, why, advice=''):
    raise Refused(f'{path} {why}; not run.' + (' ' + advice if advice else ''))


def read_input(path):
    """The bytes of `path`, read once without following a link; None when it does not exist.
    A link, a file that is not a regular file and a file over INPUT_MAX_BYTES are refused."""
    parent, name = os.path.split(path)
    names, _top = resolve_dir(parent)
    dirfd = _open_names(names)
    try:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=dirfd)
        except FileNotFoundError:
            return None
        except OSError as e:
            if e.errno == errno.ELOOP:
                _refuse_input(path, 'is a link, not a file; replace it with the real file')
            _refuse_input(path, f'cannot be read ({e.strerror})')
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                _refuse_input(path, 'is not a regular file')
            data = b''
            while True:
                b = os.read(fd, 1 << 16)
                if not b:
                    return data
                data += b
                if len(data) > INPUT_MAX_BYTES:
                    _refuse_input(path, 'is larger than a TAK configuration file can be')
        finally:
            os.close(fd)
    finally:
        os.close(dirfd)


def _local(tag):
    return tag.rsplit('}', 1)[-1]


def check_coreconfig(data, path=CORECONFIG):
    """Refuse a CoreConfig.xml that the database scripts must not read. Nothing is returned.
    takserver-setup-db.sh reads the password from the first line that has `<connection`
    (grep and sed); SchemaManager.jar, which runs as root, reads the whole file as XML."""
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        _refuse_input(path, 'is not UTF-8 text')
    if '\x00' in text:
        _refuse_input(path, 'has a NUL byte')
    low = text.lower()
    for bad, what in (('<!doctype', 'a DOCTYPE'), ('<!entity', 'an ENTITY'), ('xinclude', 'XInclude')):
        if bad in low:
            _refuse_input(path, f'has {what}, which a TAK configuration file does not need')
    try:
        root = ET.fromstring(data)
    except ET.ParseError as e:
        _refuse_input(path, f'is not well-formed XML ({e})')
    conns = [el for el in root.iter() if _local(el.tag) == 'connection']
    if not conns:
        _refuse_input(path, 'has no <connection> element')
    for el in conns:
        url = el.attrib.get('url', '')
        m = JDBC_URL_OK.fullmatch(url)
        if not m:
            _refuse_input(path, 'has a <connection> url that is not plain '
                                'jdbc:postgresql://HOST:PORT/DATABASE (with at most the TLS options)')
        for part in (m.group('q') or '').split('&'):
            if part and part.split('=', 1)[0] not in JDBC_OPTIONS:
                _refuse_input(path, f'has the url option "{part.split("=", 1)[0]}", which is not '
                                    'allowed for a database script that runs as root')
        if not DB_USER_OK.fullmatch(el.attrib.get('username', '')):
            _refuse_input(path, 'has a <connection> username with a character other than letters, '
                                'digits and _ . -')
        if not DB_PASSWORD_OK.fullmatch(el.attrib.get('password', '')):
            _refuse_input(path, 'has a database password that the TAK database script cannot take '
                                'safely (a quote, $, backtick, backslash, space, & or similar)', PASSWORD_ADVICE)
    line = next((ln for ln in text.split('\n') if '<connection' in ln), None)
    if line is None or 'password="' not in line:
        _refuse_input(path, 'has a first <connection line without password="..." on the same line '
                            '(the database script reads the password from that line)')
    seen = line.rsplit('password="', 1)[1].split('"', 1)[0]      # what grep and sed give the script
    if seen != conns[0].attrib.get('password', ''):
        _refuse_input(path, 'has a first <connection line whose password differs from the first '
                            '<connection> element (a comment, or an escaped character)', PASSWORD_ADVICE)


def _script_value(text, key):
    """What setup-db.sh reads: the first line with `key:`, the text after the last `key: *`,
    quotes removed, outer blanks trimmed. None when there is no such line."""
    line = next((ln for ln in text.split('\n') if key + ':' in ln), None)
    if line is None:
        return None
    return re.sub(r'.*' + key + r': *', '', line).replace('"', '').strip(' \t')


def _without_lines(text, key):
    return ''.join(ln for ln in text.splitlines(True) if key + ':' not in ln)


def _with_line(text, line):
    if text and not text.endswith('\n'):
        text += '\n'
    return text + '\n' + line + '\n' if text else line + '\n'


def prepare_hub_yml(data, path=HUB_YML):
    """The Hub script keeps a db user and password that are set and writes a missing one into
    the yml. Do that here, before the check, so the script has nothing to write into a copy.
    Returns (bytes to use, changed). A value with an unsafe character is refused."""
    try:
        text = (data or b'').decode('utf-8')
    except UnicodeDecodeError:
        _refuse_input(path, 'is not UTF-8 text')
    if '\x00' in text:
        _refuse_input(path, 'has a NUL byte')
    changed = False
    user = _script_value(text, 'dbUsername')
    if not user:
        user = HUB_DEFAULT_USER
        text = _with_line(_without_lines(text, 'dbUsername'), f'dbUsername: {user}')
        changed = True
    pw = _script_value(text, 'dbPassword')
    if not pw:
        pw = ''.join(secrets.choice('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')
                     for _ in range(16))
        text = _with_line(_without_lines(text, 'dbPassword'), f'dbPassword: {pw}')
        changed = True
    if not HUB_USER_OK.fullmatch(user):
        _refuse_input(path, 'has a dbUsername with a character other than letters, digits and _')
    if not HUB_PASSWORD_OK.fullmatch(pw):
        _refuse_input(path, 'has a dbPassword that the Federation Hub database script cannot take '
                            'safely (a quote, $, backtick, backslash, space, # or similar)', PASSWORD_ADVICE)
    return text.encode('utf-8'), changed


def write_input(path, data):
    """Replace `path` with `data` (new file, then rename; same owner, group and mode as the old
    file, or the folder's owner and 0640 for a new one). No link is followed."""
    parent, name = os.path.split(path)
    names, _top = resolve_dir(parent)
    dirfd = _open_names(names)
    tmp = f'.{name}.{secrets.token_hex(6)}'
    try:
        try:
            old = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
            if not stat.S_ISREG(old.st_mode):
                _refuse_input(path, 'is not a regular file')
            uid, gid, mode = old.st_uid, old.st_gid, stat.S_IMODE(old.st_mode)
        except FileNotFoundError:
            dst = os.fstat(dirfd)
            uid, gid, mode = dst.st_uid, dst.st_gid, 0o640
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=dirfd)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, name, src_dir_fd=dirfd, dst_dir_fd=dirfd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dirfd)
        except OSError:
            pass
        raise
    finally:
        os.close(dirfd)


def load_inputs(job):
    """Read and check each file the job's scripts read. Returns [(path, bytes or None)].
    The Hub yml gets its missing db user and password first (see prepare_hub_yml)."""
    out = []
    for path, kind in INPUTS.get(job, ()):
        data = read_input(path)
        if kind == 'coreconfig':
            if data is not None:
                check_coreconfig(data, path)
        elif kind == 'hub-yml':
            data2, changed = prepare_hub_yml(data, path)
            if changed:
                write_input(path, data2)
                say(f'{path}: wrote the missing database user or password')
            data = data2
        out.append((path, data))
    return out


def stage_inputs(inputs, istage):
    """Write each checked input to a root-only file in `istage`. Returns the list of
    (path, staged file or None, bytes or None) that the private view mounts."""
    out = []
    for i, (path, data) in enumerate(inputs):
        if data is None:
            out.append((path, None, None))
            continue
        staged = os.path.join(istage, f'input{i}')
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)
        out.append((path, staged, data))
    return out


def recheck_inputs(inputs):
    """The fallback runs in place: read each input again; a change since the check is refused."""
    for path, data in inputs:
        if read_input(path) != data:
            _refuse_input(path, 'changed after it was checked')


# ── private mount namespace ──────────────────────────────────────────────────

_libc = None


def _libc_fn(name):
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.mount.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                                ctypes.c_ulong, ctypes.c_char_p)
        _libc.unshare.argtypes = (ctypes.c_int,)
    return getattr(_libc, name)


def _enc(s):
    return None if s is None else os.fsencode(s)


def sys_unshare(flags):
    if _libc_fn('unshare')(flags) != 0:
        e = ctypes.get_errno()
        raise NamespaceError(f'unshare: {os.strerror(e)}')


def sys_mount(source, target, fstype, flags, data=None):
    if _libc_fn('mount')(_enc(source), _enc(target), _enc(fstype), flags, _enc(data)) != 0:
        e = ctypes.get_errno()
        raise NamespaceError(f'mount {target}: {os.strerror(e)}')


def _fill(srcfd, dst, chain, stage):
    """Put back in the tmpfs folder `dst` each name of the real folder `srcfd`: a bind
    mount of a folder or file, a copy of a link. The next name of `chain` becomes a
    root-owned folder that is filled the same way; the last one gets the stage."""
    for name in os.listdir(srcfd):
        if chain and name == chain[0]:
            continue
        path = dst + '/' + name
        try:
            st = os.stat(name, dir_fd=srcfd, follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            os.symlink(os.readlink(name, dir_fd=srcfd), path)
            continue
        if stat.S_ISDIR(st.st_mode):
            os.mkdir(path, 0o755)
        else:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o644))
        try:
            pfd = os.open(name, O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=srcfd)
        except OSError:
            continue                    # gone since the list: the empty stand-in stays
        try:
            sys_mount(f'/proc/self/fd/{pfd}', path, None, MS_BIND | MS_REC)
        finally:
            os.close(pfd)
    if chain:
        nxt = dst + '/' + chain[0]
        os.mkdir(nxt, 0o755)
        if len(chain) == 1:
            sys_mount(stage, nxt, None, MS_BIND)
        else:
            cfd = os.open(chain[0], O_DIR | os.O_NOFOLLOW, dir_fd=srcfd)
            try:
                _fill(cfd, nxt, chain[1:], stage)
            finally:
                os.close(cfd)


def mount_inputs(inputs):
    """Show each checked input at its real path (a bind mount of the root-only stage file; a
    file with a mount on it cannot be renamed or removed). An input that was absent at the
    check must still be absent."""
    for path, staged, data in inputs:
        if staged is None:
            if os.path.lexists(path):
                raise NamespaceError(f'{path} appeared after the check')
            continue
        sys_mount(staged, path, None, MS_BIND)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                same = os.read(fd, len(data) + 1) == data
            finally:
                os.close(fd)
        except OSError as e:
            raise NamespaceError(f'{path}: {e.strerror}') from None
        if not same:
            raise NamespaceError(f'{path} is not the checked file in the private view')


def build_view(names, top, stage, inputs=None):
    """In a private mount namespace: make the script's folder show the stage, and each
    checked input show its staged copy."""
    sys_unshare(CLONE_NEWNS)
    sys_mount(None, '/', None, MS_REC | MS_PRIVATE)
    _mount_folder(names, top, stage)
    mount_inputs(inputs or ())


def _mount_folder(names, top, stage):
    target = '/' + '/'.join(names)
    if top is None or top == len(names) - 1:
        sys_mount(stage, target, None, MS_BIND)     # its parent is root's only
        return
    top_path = '/' + '/'.join(names[:top + 1])
    try:
        topfd = _open_names(names[:top + 1])
    except OSError as e:
        raise NamespaceError(f'open {top_path}: {e.strerror}') from None
    try:
        sys_mount('tmpfs', top_path, 'tmpfs', MS_NOSUID | MS_NODEV,
                  'mode=0755,uid=0,gid=0,size=4m')
        try:
            _fill(topfd, top_path, names[top + 1:], stage)
        except OSError as e:
            raise NamespaceError(f'{top_path}: {e.strerror}') from None
    finally:
        os.close(topfd)


# ── run ──────────────────────────────────────────────────────────────────────

def script_env():
    return {'PATH': TRUSTED_PATH, 'HOME': '/root', 'LANG': 'C.UTF-8', 'USER': 'root',
            'LOGNAME': 'root', 'SHELL': '/bin/bash'}


def script_argv(folder, script, shell):
    path = folder.rstrip('/') + '/' + script
    if shell is None:
        return [path]
    return [shutil.which(shell, path=TRUSTED_PATH) or '/bin/' + shell, path]


def _wait(pid, timeout):
    """Exit status of child `pid`; on timeout its process group is ended (124)."""
    deadline = time.monotonic() + timeout
    while True:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            return os.waitstatus_to_exitcode(status) if hasattr(os, 'waitstatus_to_exitcode') \
                else (os.WEXITSTATUS(status) if os.WIFEXITED(status) else 128 + os.WTERMSIG(status))
        if time.monotonic() > deadline:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(pid, sig)
                except OSError:
                    pass
                time.sleep(5)
            os.waitpid(pid, 0)
            say(f'timed out after {timeout}s; stopped')
            return 124
        time.sleep(0.2)


def spawn(argv, cwd, timeout, names=None, top=None, stage=None, inputs=None):
    """Fork, (when `stage` is set) build the private view, exec `argv`. Returns the exit
    status. Raises NamespaceError when the child could not build the view."""
    rfd, wfd = os.pipe2(os.O_CLOEXEC) if hasattr(os, 'pipe2') else os.pipe()
    pid = os.fork()
    if pid == 0:                                    # child
        try:
            os.close(rfd)
            os.setsid()
            if stage is not None:
                try:
                    build_view(names, top, stage, inputs)
                except NamespaceError as e:
                    os.write(wfd, b'NS:' + str(e).encode('utf-8', 'replace'))
                    os._exit(97)
            null = os.open('/dev/null', os.O_RDONLY)
            os.dup2(null, 0)
            os.chdir(cwd)
            os.execve(argv[0], argv, script_env())
        except BaseException as e:                  # noqa: BLE001 - the child must not return
            try:
                os.write(wfd, b'EX:' + str(e).encode('utf-8', 'replace'))
            except OSError:
                pass
        os._exit(126)
    os.close(wfd)
    _child[0] = pid
    try:
        rc = _wait(pid, timeout)
    finally:
        _child[0] = None
    msg = b''
    while True:
        b = os.read(rfd, 4096)
        if not b:
            break
        msg += b
    os.close(rfd)
    text = msg.decode('utf-8', 'replace')
    if text.startswith('NS:'):
        raise NamespaceError(text[3:])
    if text.startswith('EX:'):
        say(f'{argv[-1]}: cannot run it: {text[3:]}')
        return 126
    return rc


_child = [None]


def _on_term(signum, _frame):
    pid = _child[0]
    if pid:
        try:
            os.killpg(pid, signal.SIGKILL)
        except OSError:
            pass
    raise SystemExit(128 + signum)


# ── fallback: stop the tak processes, run in place ───────────────────────────

def writer_uids(names, top, folder, digests):
    """The non-root accounts that can change the folder or a listed file. Refused when
    a root-owned folder on the way is writable by a group or by others (no single
    account to stop)."""
    uids = set()
    if top is not None:
        fd = os.open('/', O_DIR)
        try:
            for i, n in enumerate(names):
                nfd = os.open(n, O_DIR | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = nfd
                if i < top:
                    continue
                st = os.fstat(fd)
                if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                    raise Refused('/' + '/'.join(names[:i + 1]) + ' is writable by a group or '
                                  'by others; not run')
                if st.st_uid:
                    uids.add(st.st_uid)
        finally:
            os.close(fd)
    dirfd = _open_names(names)
    try:
        for name in digests:
            try:
                st = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
            except OSError:
                continue
            if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise Refused(f'{folder}/{name} is writable by a group or by others; not run')
            if st.st_uid:
                uids.add(st.st_uid)
    finally:
        os.close(dirfd)
    return uids


def _systemctl(*args):
    tool = shutil.which('systemctl', path=TRUSTED_PATH)
    if not tool:
        return None
    try:
        return subprocess.run([tool] + list(args), capture_output=True, text=True, timeout=300,
                              env={'PATH': TRUSTED_PATH, 'LC_ALL': 'C'})
    except (OSError, subprocess.SubprocessError):
        return None


def active_units(units):
    out = []
    for u in units:
        r = _systemctl('is-active', '--quiet', u)
        if r is not None and r.returncode == 0:
            out.append(u)
    return out


PROC = '/proc'
NO_LOGIN = 4294967295          # /proc/<pid>/loginuid of a process that no login started


def _readlink(path):
    try:
        return os.readlink(path)
    except OSError:
        return ''


def _under(path, folder):
    path = path.split(' (deleted)')[0]
    return path == folder or path.startswith(folder.rstrip('/') + '/')


def _unit_in_cgroup(cgroup_text, units):
    """True when a service group in `cgroup_text` (the text of /proc/<pid>/cgroup) is one of `units`."""
    want = {u if u.endswith('.service') else u + '.service' for u in units}
    for line in cgroup_text.splitlines():
        if want & set(line.split(':', 2)[-1].split('/')):
            return True
    return False


def snapshot():
    """One dict per process: pid, ppid, uids (real, effective, saved), cgroup, cwd, exe,
    args and loginuid. A process that ends while it is read is left out."""
    out = []
    try:
        names = os.listdir(PROC)
    except OSError:
        return out
    for d in names:
        if not d.isdigit():
            continue
        base = f'{PROC}/{d}'
        try:
            ppid, uids = 0, ()
            with open(f'{base}/status') as f:
                for line in f:
                    if line.startswith('PPid:'):
                        ppid = int(line.split()[1])
                    elif line.startswith('Uid:'):
                        uids = tuple(int(x) for x in line.split()[1:4])
            if not uids:
                continue
        except (OSError, ValueError, IndexError):
            continue
        info = {'pid': int(d), 'ppid': ppid, 'uids': uids, 'cgroup': '', 'cwd': _readlink(base + '/cwd'),
                'exe': _readlink(base + '/exe'), 'args': [], 'loginuid': NO_LOGIN}
        for key, name in (('cgroup', 'cgroup'), ('loginuid', 'loginuid')):
            try:
                with open(f'{base}/{name}') as f:
                    text = f.read()
                info[key] = int(text.strip()) if key == 'loginuid' else text
            except (OSError, ValueError):
                pass
        try:
            with open(f'{base}/cmdline', 'rb') as f:
                info['args'] = [a.decode('utf-8', 'replace') for a in f.read().split(b'\0') if a]
        except OSError:
            pass
        out.append(info)
    return out


def protected_pids(procs):
    """This program and every parent of it (the SSH login or the broker that started it),
    and every process a login started (loginuid is set)."""
    by_pid = {p['pid']: p for p in procs}
    keep, pid = set(), os.getpid()
    while pid and pid not in keep:
        keep.add(pid)
        pid = by_pid[pid]['ppid'] if pid in by_pid else 0
    keep.update(p['pid'] for p in procs if p['loginuid'] not in (NO_LOGIN, None))
    return keep


def pids_of(uids, units=(), folder=None):
    """Process ids the fallback ends: a process whose real, effective or saved uid is in
    `uids`, and that is either in a service group of one of `units` or runs from `folder`
    (one folder or a list; its working folder, program or an argument is in it). Never this program, a parent of it, or a
    process a login started: ending those ends the console or SSH session of the account."""
    folders = (folder,) if isinstance(folder, str) else tuple(folder or ())
    procs = snapshot()
    keep = protected_pids(procs)
    found = []
    for p in procs:
        if p['pid'] in keep or not any(u in uids for u in p['uids']):
            continue
        if _unit_in_cgroup(p['cgroup'], units) or any(
                _under(p['cwd'], f) or _under(p['exe'], f) or any(_under(a, f) for a in p['args'])
                for f in folders):
            found.append(p['pid'])
    return found


def left_running(uids):
    """How many other processes of `uids` are still running (logins, parents, other work)."""
    me = os.getpid()
    return sum(1 for p in snapshot() if p['pid'] != me and any(u in uids for u in p['uids']))


def stop_processes(uids, units=(), folder=None):
    """TERM, then KILL, the processes `pids_of` names. True when none is left."""
    for sig, wait in ((signal.SIGTERM, 10), (signal.SIGKILL, 5)):
        for pid in pids_of(uids, units, folder):
            try:
                os.kill(pid, sig)
            except OSError:
                pass
        end = time.monotonic() + wait
        while time.monotonic() < end and pids_of(uids, units, folder):
            time.sleep(0.5)
        if not pids_of(uids, units, folder):
            return True
    return False


def run_in_place(job, names, top, digests, why, timeout, inputs=()):
    folder, script, shell, units = JOBS[job]
    uids = writer_uids(names, top, folder, digests)
    was_active = active_units(units) if uids else []
    try:
        if was_active:
            _systemctl('stop', *was_active)
        if uids and not stop_processes(uids, units, ('/' + '/'.join(names), folder)):
            raise Refused('tak processes that use ' + folder + ' did not stop; '
                          'not run')
        left = left_running(uids) if uids else 0
        if left:
            say(f'{left} other process(es) of the account that owns {folder} stay running '
                '(a login session or work that is not part of TAK)')
        check_and_copy(names, folder, digests)          # digests again, now in place
        recheck_inputs(inputs)                          # and the files the script reads
        say(f'ran {script} in place after stopping the tak processes '
            f'(private mount namespace not available: {why}) - weaker method')
        return spawn(script_argv(folder, script, shell), '/' + '/'.join(names), timeout)
    finally:
        if was_active:
            _systemctl('start', *was_active)


# ── main ─────────────────────────────────────────────────────────────────────

def run_job(job, timeout):
    folder, script, shell, _units = JOBS[job]
    names, top = resolve_dir(folder)
    real = '/' + '/'.join(names)
    digests = package_digests(folder, script)
    stage = make_stage()
    istage = None
    try:
        n = check_and_copy(names, real, digests, dest=stage)
        os.chmod(stage, 0o755)                      # postgres reads setup.sql through the view
        say(f'{script}: {n} files match the package; running the checked copy')
        inputs = load_inputs(job)
        kw = {}
        if inputs:
            for path, data in inputs:
                say(f'{path}: ' + ('checked; the script reads the checked copy' if data is not None
                                   else 'not there; the script uses its example file'))
            istage = tempfile.mkdtemp(prefix='in-', dir=STAGE_ROOT)
            kw['inputs'] = stage_inputs(inputs, istage)
        try:
            return spawn(script_argv(folder, script, shell), real, timeout,
                         names=names, top=top, stage=stage, **kw)
        except NamespaceError as e:
            return run_in_place(job, names, top, digests, str(e), timeout, inputs)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
        if istage:
            shutil.rmtree(istage, ignore_errors=True)


def run_check_job(job):
    """Check the input files of a job and run nothing. 0 = fine (or no file yet), 2 = refused.
    The password is never printed."""
    for path, data in load_inputs(CHECK_JOBS[job]):
        if data is None:
            say(f'{path}: not there yet; nothing to check')
        else:
            say(f'{path}: checked before the package install; the database password is safe '
                f'for the package scripts')
    return 0


def main(argv):
    args = list(argv)
    timeout = DEFAULT_TIMEOUT
    if '--timeout' in args:
        i = args.index('--timeout')
        try:
            timeout = max(1, min(int(args[i + 1]), DEFAULT_TIMEOUT))
        except (IndexError, ValueError):
            say('usage: tak_checked_run.py <job> [--timeout SECONDS]')
            return 2
        del args[i:i + 2]
    if len(args) != 1 or (args[0] not in JOBS and args[0] not in CHECK_JOBS):
        say('usage: tak_checked_run.py <job> [--timeout SECONDS]; jobs: '
            + ', '.join(sorted(list(JOBS) + list(CHECK_JOBS))))
        return 2
    if os.geteuid() != 0:
        say('must run as root')
        return 126
    signal.signal(signal.SIGTERM, _on_term)
    try:
        if args[0] in CHECK_JOBS:
            return run_check_job(args[0])
        return run_job(args[0], timeout)
    except Refused as e:
        say(str(e))
        return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
