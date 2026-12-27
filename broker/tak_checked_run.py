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

Standard library only: the console also sends this file over SSH to a remote
database or hub host, and runs it there with `python3 -I -`.
Exit status: the script's own, 2 when the step is refused, 124 on timeout,
126 when this program cannot run the script.
"""
import ctypes
import errno
import hashlib
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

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


def build_view(names, top, stage):
    """In a private mount namespace: make the script's folder show the stage."""
    sys_unshare(CLONE_NEWNS)
    sys_mount(None, '/', None, MS_REC | MS_PRIVATE)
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


def spawn(argv, cwd, timeout, names=None, top=None, stage=None):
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
                    build_view(names, top, stage)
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


def run_in_place(job, names, top, digests, why, timeout):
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
    try:
        n = check_and_copy(names, real, digests, dest=stage)
        os.chmod(stage, 0o755)                      # postgres reads setup.sql through the view
        say(f'{script}: {n} files match the package; running the checked copy')
        try:
            return spawn(script_argv(folder, script, shell), real, timeout,
                         names=names, top=top, stage=stage)
        except NamespaceError as e:
            return run_in_place(job, names, top, digests, str(e), timeout)
    finally:
        shutil.rmtree(stage, ignore_errors=True)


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
    if len(args) != 1 or args[0] not in JOBS:
        say('usage: tak_checked_run.py <job> [--timeout SECONDS]; jobs: ' + ', '.join(sorted(JOBS)))
        return 2
    if os.geteuid() != 0:
        say('must run as root')
        return 126
    signal.signal(signal.SIGTERM, _on_term)
    try:
        return run_job(args[0], timeout)
    except Refused as e:
        say(str(e))
        return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
