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
"""ops #2545: file steps below the TAK Server folder do not follow links.

A file write, a `tee`, a `chown` and a `chmod` on a path below /opt/tak open each name
one at a time and refuse a symbolic link, at the last name and at a folder name on the
way. A normal file is still written in place (same inode, owner and mode). The broker
does this for a console that does not run as root; app.py does the same for a console
that runs as root. /opt/tak itself may be a link (a Docker install).
"""

import base64
import errno
import importlib.util
import os
import pathlib
import re
import secrets
import stat as _stat
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
LINUX_PROC = sys.platform.startswith('linux') and os.path.isdir('/proc/self/fd')


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops2545',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()
ME = '%d:%d' % (os.getuid(), os.getgid())


@pytest.fixture
def tree(tmp_path, monkeypatch):
    """A stand-in for /opt/tak, plus a folder outside it that a link can point at."""
    root = tmp_path / 'tak'
    (root / 'certs' / 'files').mkdir(parents=True)
    (root / 'CoreConfig.xml').write_text('<old/>\n')
    (root / 'certs' / 'cert-metadata.sh').write_text('old\n')
    out = tmp_path / 'outside'
    out.mkdir()
    (out / 'target').write_text('untouched\n')
    os.chmod(out / 'target', 0o600)
    monkeypatch.setattr(B, 'TAK_TREE_ROOT', str(root), raising=False)
    return root, out


def _write(path, data, **kw):
    req = {'op': 'write', 'path': str(path), 'content_b64': base64.b64encode(data).decode()}
    req.update(kw)
    return B._do_write(req)


def _exec(argv, data=None, cwd=None):
    req = {'op': 'exec', 'argv': [str(a) for a in argv]}
    if data is not None:
        req['input_b64'] = base64.b64encode(data).decode()
    if cwd:
        req['cwd'] = str(cwd)
    resp = B._do_exec(req)
    return (resp['returncode'], base64.b64decode(resp['stdout_b64']).decode(),
            base64.b64decode(resp['stderr_b64']).decode())


def _untouched(out):
    t = out / 'target'
    return t.read_text() == 'untouched\n' and _stat.S_IMODE(t.stat().st_mode) == 0o600


# ---------------------------------------------------------------------------
# broker: the `write` op
# ---------------------------------------------------------------------------
def test_write_normal_file_stays_in_place(tree):
    root, _ = tree
    f = root / 'CoreConfig.xml'
    os.chmod(f, 0o640)
    before = f.stat()
    assert _write(f, b'<n/>\n') == {'ok': True}
    after = f.stat()
    assert f.read_text() == '<n/>\n'                      # the longer old text is gone
    assert (after.st_ino, _stat.S_IMODE(after.st_mode)) == (before.st_ino, 0o640)


def test_write_new_file_append_and_perm(tree):
    root, _ = tree
    f = root / 'certs' / 'files' / 'new.txt'
    _write(f, b'a\n', perm=0o600)
    assert f.read_text() == 'a\n' and _stat.S_IMODE(f.stat().st_mode) == 0o600
    _write(f, b'b\n', mode='a')
    assert f.read_text() == 'a\nb\n'
    _write(f, b'')                                        # an empty write empties the file
    assert f.read_text() == ''


def test_write_refuses_link_at_last_name(tree):
    root, out = tree
    f = root / 'CoreConfig.xml'
    f.unlink()
    f.symlink_to(out / 'target')
    for kw in ({}, {'mode': 'a'}, {'atomic': True}, {'perm': 0o644}):
        with pytest.raises(B.Denied, match='symbolic link'):
            _write(f, b'new\n', **kw)
        assert _untouched(out) and f.is_symlink(), kw


def test_write_refuses_dangling_link(tree):
    root, out = tree
    f = root / 'certs' / 'config.cfg'
    f.symlink_to(out / 'not-there')
    with pytest.raises(B.Denied, match='symbolic link'):
        _write(f, b'new\n')
    assert not (out / 'not-there').exists()


def test_write_refuses_link_at_folder_name(tree):
    root, out = tree
    (root / 'certs' / 'files').rmdir()
    (root / 'certs' / 'files').symlink_to(out)
    for kw in ({}, {'atomic': True}):
        with pytest.raises(B.Denied, match='symbolic link'):
            _write(root / 'certs' / 'files' / 'target', b'new\n', **kw)
        with pytest.raises(B.Denied, match='symbolic link'):
            _write(root / 'certs' / 'files' / 'fresh', b'new\n', **kw)
    assert _untouched(out) and sorted(p.name for p in out.iterdir()) == ['target']


def test_write_path_spelling_does_not_skip_the_check(tree):
    root, out = tree
    f = root / 'CoreConfig.xml'
    f.unlink()
    f.symlink_to(out / 'target')
    for spelled in ('/' + str(f), str(root) + '//CoreConfig.xml', str(root) + '/./CoreConfig.xml'):
        with pytest.raises(B.Denied):
            _write(spelled, b'new\n')
    assert _untouched(out)


def test_write_the_folder_itself_may_be_a_link(tree, tmp_path, monkeypatch):
    root, _ = tree
    alias = tmp_path / 'opt-tak'
    alias.symlink_to(root)                                # Docker: /opt/tak -> the bundle
    monkeypatch.setattr(B, 'TAK_TREE_ROOT', str(alias))
    _write(alias / 'certs' / 'cert-metadata.sh', b'new\n')
    assert (root / 'certs' / 'cert-metadata.sh').read_text() == 'new\n'


def test_write_atomic_replaces_a_normal_file(tree):
    root, _ = tree
    f = root / 'CoreConfig.xml'
    os.chmod(f, 0o640)
    ino = f.stat().st_ino
    _write(f, b'<n/>\n', atomic=True)
    assert f.read_text() == '<n/>\n' and _stat.S_IMODE(f.stat().st_mode) == 0o640
    assert f.stat().st_ino != ino                         # temp file + rename
    assert sorted(p.name for p in root.iterdir()) == ['CoreConfig.xml', 'certs']


def test_write_hard_link_follows_the_kernel_setting(tree, monkeypatch):
    root, out = tree
    f = root / 'CoreConfig.xml'
    f.unlink()
    os.link(out / 'target', f)
    monkeypatch.setattr(B, '_hardlinks_protected', lambda: False, raising=False)
    for kw in ({}, {'atomic': True}):
        with pytest.raises(B.Denied, match='hard link'):
            _write(f, b'new\n', **kw)
        assert _untouched(out)
    # the kernel lets an account link only files it could write: nothing to protect
    monkeypatch.setattr(B, '_hardlinks_protected', lambda: True)
    _write(f, b'new\n')
    assert (out / 'target').read_text() == 'new\n'


def test_write_refuses_a_fifo_without_waiting(tree):
    root, _ = tree
    os.mkfifo(root / 'certs' / 'pipe')
    with pytest.raises((B.Denied, OSError)):
        _write(root / 'certs' / 'pipe', b'x')


def test_write_outside_the_folder_is_not_changed(tree, tmp_path):
    root, out = tree
    link = tmp_path / 'elsewhere'
    link.symlink_to(out / 'target')                       # e.g. /etc/os-release
    _write(link, b'via link\n')
    assert (out / 'target').read_text() == 'via link\n'
    assert B._tak_tree_parts(B._tak_tree_norm(str(root))) is None
    assert B._tak_tree_parts(B._tak_tree_norm(str(root) + '-guarddog/x')) is None


# ---------------------------------------------------------------------------
# broker: chown, chmod, tee
# ---------------------------------------------------------------------------
def test_chmod_and_chown_refuse_a_link_at_the_last_name(tree):
    root, out = tree
    f = root / 'certs' / 'cert-metadata.sh'
    f.unlink()
    f.symlink_to(out / 'target')
    for argv in (['chmod', '644', f], ['chmod', '-R', 'g+rwX', f],
                 ['chown', ME, f], ['chown', '-h', ME, f], ['chown', '-R', ME, f],
                 ['chown', ME, root / 'CoreConfig.xml', f]):
        with pytest.raises(B.Denied, match='symbolic link'):
            _exec(argv)
        assert _untouched(out), argv


def test_chmod_and_chown_refuse_a_link_at_a_folder_name(tree):
    root, out = tree
    (root / 'certs' / 'files').rmdir()
    (root / 'certs' / 'files').symlink_to(out)
    for argv in (['chmod', '644', root / 'certs' / 'files' / 'target'],
                 ['chown', '-h', ME, root / 'certs' / 'files' / 'target'],
                 ['chown', '-R', '-h', ME, str(root / 'certs' / 'files') + '/'],
                 ['chmod', '-R', 'g+rwX', str(root / 'certs' / 'files') + '/']):
        with pytest.raises(B.Denied, match='symbolic link'):
            _exec(argv)
        assert _untouched(out), argv


def test_chmod_and_chown_refuse_what_they_cannot_check(tree):
    root, out = tree
    f = root / 'CoreConfig.xml'
    for argv in (['chmod', '-w,o+w', f],                    # a mode that looks like an option
                 ['chown', '--reference=/etc/hostname', f],
                 ['chown', '-L', '-R', ME, root / 'certs'],
                 ['chmod', '644', '--', '-odd-name'],            # relative to the folder
                 ['chmod', '644', str(root) + '/certs/../CoreConfig.xml'],
                 ['chmod', '644', str(root) + '/../outside/target'],
                 ['chmod', '644', '../outside/target']):
        try:
            _exec(argv, cwd=root)
        except B.Denied:
            continue
        pytest.fail('not refused: %r' % (argv,))
    assert _untouched(out) and _stat.S_IMODE(f.stat().st_mode) & 0o002 == 0


def test_chmod_and_chown_work_on_normal_names(tree):
    root, _ = tree
    f = root / 'certs' / 'cert-metadata.sh'
    assert _exec(['chmod', '500', f])[0] == 0
    assert _stat.S_IMODE(f.stat().st_mode) == 0o500
    assert _exec(['chmod', '640', 'cert-metadata.sh'], cwd=root / 'certs')[0] == 0
    assert _stat.S_IMODE(f.stat().st_mode) == 0o640
    assert _exec(['chown', ME, f, root / 'CoreConfig.xml'])[0] == 0
    assert _exec(['chown', '-R', '-h', ME, root / 'certs'])[0] == 0
    (root / 'certs' / 'files' / 'a.pem').write_text('x')
    os.chmod(root / 'certs' / 'files' / 'a.pem', 0o600)
    assert _exec(['chmod', '-R', 'g+rwX', root / 'certs' / 'files'])[0] == 0
    assert _stat.S_IMODE((root / 'certs' / 'files' / 'a.pem').stat().st_mode) == 0o660


def test_chown_gets_no_dereference_and_no_trailing_slash(tree, monkeypatch):
    root, _ = tree
    seen = []
    real = subprocess.run

    def spy(argv, **kw):
        seen.append(list(argv))
        return real(argv, **kw)
    monkeypatch.setattr(B.subprocess, 'run', spy)
    assert _exec(['chown', '-R', ME, str(root / 'certs') + '/'])[0] == 0
    ran = [a for a in seen if os.path.basename(a[0]) == 'chown'][-1]
    assert '-h' in ran and not ran[-1].endswith('/')
    if LINUX_PROC:
        assert ran[-1].startswith('/proc/self/fd/') and ran[-1].endswith('/certs')


def test_missing_name_gives_the_tool_error_and_status_1(tree):
    root, _ = tree
    f = root / 'CoreConfig.xml'
    for argv in (['chmod', '600', root / 'nope'], ['chown', ME, root / 'no-dir' / 'x'],
                 ['chmod', '600', root / 'CoreConfig.xml' / 'x']):
        rc, _out, err = _exec(argv)
        assert rc == 1 and 'cannot access' in err and str(argv[-1]) in err, (argv, err)
    # the names that are there are still done
    rc, _out, err = _exec(['chmod', '600', root / 'nope', f])
    assert rc == 1 and _stat.S_IMODE(f.stat().st_mode) == 0o600
    rc, _out, err = _exec(['chmod', '-f', '644', root / 'nope'])
    assert rc == 1 and err == ''


def test_the_folder_itself_and_other_paths_run_as_before(tree, tmp_path, monkeypatch):
    root, out = tree
    calls = []
    monkeypatch.setattr(B, '_tak_tree_open_parent',
                        lambda p: calls.append(p) or (_ for _ in ()).throw(AssertionError(p)))
    assert _exec(['chmod', '755', root])[0] == 0
    assert _exec(['chmod', '755', str(root) + '/'])[0] == 0
    assert _exec(['chown', '-R', ME, root])[0] == 0
    link = tmp_path / 'elsewhere'
    link.symlink_to(out / 'target')
    assert _exec(['chmod', '644', link])[0] == 0            # a root-owned folder: as before
    assert _stat.S_IMODE((out / 'target').stat().st_mode) == 0o644
    assert calls == []


def test_tee_writes_in_place_and_refuses_a_link(tree):
    root, out = tree
    f = root / 'CoreConfig.xml'
    ino = f.stat().st_ino
    rc, stdout, _err = _exec(['tee', f], data=b'<t/>\n')
    assert (rc, stdout, f.read_text(), f.stat().st_ino) == (0, '<t/>\n', '<t/>\n', ino)
    assert _exec(['tee', '-a', f], data=b'more\n')[0] == 0
    assert f.read_text() == '<t/>\nmore\n'
    assert _exec(['tee', f, root / 'no-dir' / 'x'], data=b'both\n')[0] == 1
    assert f.read_text() == 'both\n'
    f.unlink()
    f.symlink_to(out / 'target')
    with pytest.raises(B.Denied, match='symbolic link'):
        _exec(['tee', f], data=b'new\n')
    assert _untouched(out)


@pytest.mark.skipif(not LINUX_PROC, reason='needs GNU coreutils and /proc/self/fd')
def test_linux_tools_report_the_names_the_caller_sent(tree):
    root, _ = tree
    (root / 'certs' / 'files' / 'a.pem').write_text('x')
    os.chmod(root / 'certs' / 'files' / 'a.pem', 0o600)
    rc, out, err = _exec(['chmod', '-R', '-v', 'g+r', root / 'certs' / 'files'])
    assert rc == 0 and '/proc/' not in out + err
    assert "'%s'" % (root / 'certs' / 'files' / 'a.pem') in out
    rc, out, err = _exec(['chown', '-R', '-v', ME, root / 'certs'])
    assert rc == 0 and '/proc/' not in out + err
    assert "'%s'" % (root / 'certs' / 'cert-metadata.sh') in out
    # a link below a folder that -R walks is not followed (the tools' own rule)
    outside = root.parent / 'outside' / 'target'
    (root / 'certs' / 'files' / 'ln').symlink_to(outside)
    assert _exec(['chmod', '-R', 'a+rwx', root / 'certs' / 'files'])[0] == 0
    assert _stat.S_IMODE(outside.stat().st_mode) == 0o600


def test_hooks_are_in_the_execution_steps():
    """Both modes: the steps sit in _do_write/_do_exec, not in the allow/deny decision."""
    src = (REPO / 'broker' / 'takwerx_broker.py').read_text(encoding='utf-8')
    do_exec = src[src.index('def _do_exec(req):'):src.index('def _is_console_owned(')]
    do_write = src[src.index('def _do_write(req):'):src.index('def _do_read(')]
    assert '_tak_tree_exec(argv, cwd, input_bytes, timeout, env)' in do_exec
    assert do_exec.index('_tak_tree_exec(') < do_exec.index('_run_maybe_ufw_locked(')
    assert '_tak_tree_write(' in do_write
    assert do_write.index('_tak_tree_write(') < do_write.index('os.open(')


# ---------------------------------------------------------------------------
# app.py: a console that runs as root
# ---------------------------------------------------------------------------
class _Os:
    """The real os module, except that the console looks like root."""
    def getuid(self):
        return 0

    def __getattr__(self, name):
        return getattr(os, name)


def _app_ns(root):
    src = APP[APP.index('_ATOMIC_WRITE_PREFIXES = '):APP.index('def _read_priv_bytes(')]
    ns = {
        'os': _Os(), 'secrets': secrets, 'errno': errno, '_stat': _stat, 're': re,
        'subprocess': subprocess, '_b64': base64, 'BrokerError': RuntimeError,
        '_MEDIAMTX_NOFOLLOW_PREFIXES': ('/nonexistent/',),
        '_backup_coreconfig_before_write': lambda *a, **k: None,
        '_broker_should_route': lambda: False,
        '_broker_available': lambda: False,
        '_broker_request': lambda req: (_ for _ in ()).throw(AssertionError('no broker')),
    }
    exec(compile(src, 'app_priv_write_slice', 'exec'), ns)
    ns['_TAK_TREE_ROOT'] = str(root)
    return ns


def test_root_console_write_stays_in_place(tree):
    root, _ = tree
    ns = _app_ns(root)
    f = root / 'CoreConfig.xml'
    os.chmod(f, 0o640)
    ino = f.stat().st_ino
    ns['_write_priv'](str(f), '<n/>\n')
    assert (f.read_text(), f.stat().st_ino, _stat.S_IMODE(f.stat().st_mode)) == ('<n/>\n', ino, 0o640)
    ns['_write_priv'](str(f), b'more\n', mode='a')
    assert f.read_text() == '<n/>\nmore\n'
    ns['_write_priv'](str(root / 'certs' / 'new.cfg'), 'x\n', perm=0o600)
    assert _stat.S_IMODE((root / 'certs' / 'new.cfg').stat().st_mode) == 0o600
    ns['_write_priv'](str(f), '<a/>\n', atomic=True)
    assert f.read_text() == '<a/>\n' and f.stat().st_ino != ino
    assert _stat.S_IMODE(f.stat().st_mode) == 0o640


def test_root_console_write_refuses_a_link(tree):
    root, out = tree
    ns = _app_ns(root)
    f = root / 'CoreConfig.xml'
    f.unlink()
    f.symlink_to(out / 'target')
    for kw in ({}, {'mode': 'a'}, {'atomic': True}, {'perm': 0o644}):
        with pytest.raises(OSError):
            ns['_write_priv'](str(f), 'new\n', **kw)
        assert _untouched(out) and f.is_symlink(), kw
    (root / 'certs' / 'files').rmdir()
    (root / 'certs' / 'files').symlink_to(out)
    for kw in ({}, {'atomic': True}):
        with pytest.raises(OSError, match='symbolic link'):
            ns['_write_priv'](str(root / 'certs' / 'files' / 'target'), 'new\n', **kw)
        with pytest.raises(OSError, match='symbolic link'):
            ns['_write_priv'](str(root / 'certs' / 'files' / 'fresh'), 'new\n', **kw)
    assert _untouched(out) and sorted(p.name for p in out.iterdir()) == ['target']


def test_root_console_chmod_refuses_a_link(tree):
    root, out = tree
    ns = _app_ns(root)
    f = root / 'certs' / 'cert-metadata.sh'
    ns['_tak_tree_chmod_local'](str(f), ns['_tak_tree_parts'](str(f)), 0o500)
    assert _stat.S_IMODE(f.stat().st_mode) == 0o500
    ns['_tak_tree_chmod_local'](str(root / 'certs'), ['certs'], 0o750)
    assert _stat.S_IMODE((root / 'certs').stat().st_mode) == 0o750
    f.unlink()
    f.symlink_to(out / 'target')
    with pytest.raises(OSError, match='symbolic link'):
        ns['_tak_tree_chmod_local'](str(f), ns['_tak_tree_parts'](str(f)), 0o644)
    assert _untouched(out)
    assert ns['_tak_tree_parts'](str(root)) is None
    assert ns['_tak_tree_parts'](str(root) + '-guarddog/x.sh') is None
    chmod_priv = APP[APP.index('def _chmod_priv('):APP.index('def _pg_exec(')]
    assert '_tak_tree_chmod_local(path, tak_parts, mode)' in chmod_priv
    assert chmod_priv.index('_tak_tree_chmod_local(') < chmod_priv.index('os.chmod(path')


def test_app_chown_call_sites_do_not_dereference():
    """Local chown of a name below /opt/tak: -h, and no trailing slash on a folder."""
    bad = []
    for n, line in enumerate(APP.split('\n'), 1):
        s = line.strip()
        if s.startswith('#') or 'chown' not in s:
            continue
        # shell strings that the console runs on this host
        m = re.search(r"\b(?:run|run_cmd)\(f?'([^']*)'", s)
        if m and '/opt/tak' in m.group(1):
            for cmd in re.split(r'&&|;|\|\|', m.group(1)):
                words = cmd.split()
                if words[:1] == ['chown'] and '/opt/tak' in cmd:
                    if '-h' not in words or any(w.rstrip('/') != w for w in words[1:]):
                        bad.append((n, s[:120]))
    assert not bad, bad
    for snippet in ("['chown', '-h', 'tak:tak', TAK_DB_TLS_ROOTCERT_PATH]",
                    "['chown', '-h', 'tak:tak', new_cm]",
                    "['chown', '-h', 'tak:tak', cm]",
                    "['chown', '-h', ':0', path]",
                    # (ops #2522: the Docker 8446 step has no host chown of the
                    # .jks/.p12 now; the TAK account in the container writes them)
                    "['chown', '-h', 'tak:tak', CORECONFIG_PATH]",
                    "['chown', '-h', 'tak:tak', _cm]"):
        assert snippet in APP, snippet
    assert "['tee', '/opt/tak/" not in APP


def test_docker_tak_still_drops_the_host_owner_step():
    """On Docker TAK there is no host `tak` account. The CA rotation's owner and mode step for
    cert-metadata.sh must stay a no-op there; its old shell form is gone (a root console's
    shell chmod followed a link), and the argv helper that took its place does nothing there."""
    import shlex
    start = APP.index('def _rotate_tak_cert_cmd(')
    src = APP[start:APP.index('\ndef ', start + 1)]
    for container in (True, False):
        ns = {'os': os, 'shlex': shlex, 'TAK_CONTAINER': 'takserver',
              '_tak_is_container': lambda c=container: c}
        exec(compile(src, 'app_rotate_cmd_slice', 'exec'), ns)
        for old in ('chown tak:tak /opt/tak/certs/cert-metadata.sh && chmod 500 /opt/tak/certs/cert-metadata.sh',
                    'chown -h tak:tak /opt/tak/certs/cert-metadata.sh && chmod 500 /opt/tak/certs/cert-metadata.sh'):
            assert ns['_rotate_tak_cert_cmd'](old) == ('true' if container else old)
    assert not re.search(r"\brun\(f?'[^']*chmod[^']*cert-metadata\.sh", APP)
    assert APP.count('_cert_metadata_native_owner_mode(log)') >= 4     # 3 rotation steps + makeCert


def _helper_ns(container, chain):
    start = APP.index('def _cert_metadata_native_owner_mode(')
    src = APP[start:APP.index('\ndef ', start + 1)]
    ns = {'_tak_is_container': lambda: container, '_run_priv_chain': chain}
    exec(compile(src, 'app_cm_helper_slice', 'exec'), ns)
    return ns['_cert_metadata_native_owner_mode']


def test_cert_metadata_owner_mode_helper():
    calls, logs = [], []

    def chain(cmds, mode='and', **kw):
        calls.append((cmds, mode))
        return subprocess.CompletedProcess(cmds[-1], 0, '', '')
    assert _helper_ns(True, chain)(logs.append) is True and calls == []
    assert _helper_ns(False, chain)(logs.append) is True
    cm = '/opt/tak/certs/cert-metadata.sh'
    assert calls == [([['chown', '-h', 'tak:tak', cm], ['chmod', '500', cm]], 'and')]

    def bad(cmds, mode='and', **kw):
        return subprocess.CompletedProcess(cmds[-1], 126, '', 'takwerx_broker: DENIED: link')
    assert _helper_ns(False, bad)(logs.append) is False
    assert logs and logs[-1].startswith('  \u2717 Failed (exit 126)') and 'DENIED' in logs[-1]


# ---------------------------------------------------------------------------
# app.py _sudo_wrap on a root console: chown/chmod/tee below /opt/tak go through
# the broker's `tak-tree` step (box C: chmod 500 and chmod 640 followed a link)
# ---------------------------------------------------------------------------
def _sudo_wrap_ns(script):
    import shutil
    src = APP[APP.index('def _sudo_wrap('):APP.index('# The one lock every ufw call')]
    ns = {'os': _Os(), 'shutil': shutil, '_sys': sys, '_BROKER_SCRIPT': script,
          '_BROKER_CLIENT': '/x/brokerctl.py', '_BROKER_CLIENT_PYFLAGS': ['-I', '-S'],
          '_UFW_LOCK_PATH': '/run/infratak-ufw.lock', '_TAK_TREE_ROOT': '/opt/tak',
          '_broker_should_route': lambda: False, '_broker_available': lambda: False}
    exec(compile(src, 'app_sudo_wrap_slice', 'exec'), ns)
    return ns['_sudo_wrap']


def test_root_console_sudo_wrap_routes_tak_tree_steps():
    script = str(REPO / 'broker' / 'takwerx_broker.py')
    wrap = _sudo_wrap_ns(script)
    head = [sys.executable, '-I', script, 'tak-tree', '--']
    cm = '/opt/tak/certs/cert-metadata.sh'
    for cmd in (['chmod', '500', cm],                                 # client cert (box C)
                ['chmod', '640', '/opt/tak/CoreConfig.xml'],          # hardening (box C)
                ['chown', '-h', 'tak:tak', cm],
                ['chown', '-R', '-h', 'tak:tak', '/opt/tak/certs/files'],
                ['/usr/bin/chmod', '600', cm],
                ['chmod', '-w', cm],                                  # a mode that looks like an option
                ['chmod', '600', 'cert-metadata.sh'],                 # relative: the broker decides
                ['chmod', '600', '/etc/../opt/tak/x'],
                ['tee', cm], ['tee', '-a', '/opt/tak/CoreConfig.xml']):
        assert wrap(cmd) == head + cmd, cmd
    for cmd in (['chmod', '640', '/etc/ssh/sshd_config'],
                ['chown', '-R', 'takwerx:takwerx', '/opt/infratak/.config'],
                ['tee', '-a', '/etc/fail2ban/jail.local'],
                ['cp', '/tmp/x', '/etc/y'], ['systemctl', 'restart', 'takserver'],
                ['sudo', 'chmod', '600', cm]):
        assert wrap(cmd) == cmd, cmd
    assert wrap(['ufw', 'status'])[:1] in (['flock'], ['ufw'])
    # no broker script on the box: as before, rather than a command that cannot start
    assert _sudo_wrap_ns('/nonexistent/takwerx_broker.py')(['chmod', '500', cm]) == ['chmod', '500', cm]


def test_root_console_sudo_wrap_leaves_non_root_and_broker_paths():
    src = APP[APP.index('def _sudo_wrap('):APP.index('def _tak_tree_root_wrap(')]
    assert src.index("['sudo', '-n']") < src.index('_tak_tree_root_wrap(cmd)')
    assert src.index("'exec', '--']") < src.index('_tak_tree_root_wrap(cmd)')
    # the broker path stays on the light client (test_brokerctl): only the helper names the script
    assert '_BROKER_SCRIPT' not in src


def test_sudo_wrap_with_only_its_old_names_still_runs():
    """Other tests run _sudo_wrap alone, with only the names it used before (ufw parity test):
    a command that is not chown, chmod or tee must not need the new helper."""
    src = APP[APP.index('def _sudo_wrap('):APP.index('def _tak_tree_root_wrap(')]
    ns = {'_broker_should_route': lambda: False, '_broker_available': lambda: False,
          'os': type('O', (), {'getuid': staticmethod(lambda: 0)}),
          'shutil': type('S', (), {'which': staticmethod(lambda b: None)}),
          '_UFW_LOCK_PATH': '/run/x.lock', '_sys': None, '_BROKER_CLIENT_PYFLAGS': [], '_BROKER_CLIENT': ''}
    exec(compile(src, 'app_sudo_wrap_only', 'exec'), ns)
    assert ns['_sudo_wrap'](['systemctl', 'status']) == ['systemctl', 'status']
    assert ns['_sudo_wrap'](['ufw', 'status']) == ['ufw', 'status']


class _Stdin:
    def __init__(self, data):
        import io
        self.buffer = io.BytesIO(data)

    def isatty(self):
        return False


def _cli(monkeypatch, argv, data=b'', euid=0):
    monkeypatch.setattr(B.os, 'geteuid', lambda: euid)
    monkeypatch.setattr(sys, 'stdin', _Stdin(data))
    return B.main(['tak-tree', '--'] + [str(a) for a in argv])


def test_broker_tak_tree_cli_refuses_a_link(tree, monkeypatch, capsysbinary):
    root, out = tree
    f = root / 'certs' / 'cert-metadata.sh'
    f.unlink()
    f.symlink_to(out / 'target')
    for argv in (['chmod', '500', f], ['chown', ME, f], ['tee', f]):
        assert _cli(monkeypatch, argv, b'new\n') == 126, argv
        err = capsysbinary.readouterr().err
        assert b'takwerx_broker: DENIED:' in err and b'symbolic link' in err, argv
        assert _untouched(out), argv


def test_broker_tak_tree_cli_runs_normal_names(tree, tmp_path, monkeypatch, capsysbinary):
    root, _ = tree
    f = root / 'certs' / 'cert-metadata.sh'
    assert _cli(monkeypatch, ['chmod', '500', f]) == 0
    assert _stat.S_IMODE(f.stat().st_mode) == 0o500
    assert _cli(monkeypatch, ['chown', '-h', ME, f]) == 0
    c = root / 'CoreConfig.xml'
    ino = c.stat().st_ino
    assert _cli(monkeypatch, ['tee', c], b'<t/>\n') == 0
    assert (c.read_text(), c.stat().st_ino) == ('<t/>\n', ino)
    assert capsysbinary.readouterr().out.endswith(b'<t/>\n')
    other = tmp_path / 'other.txt'                         # outside the folder: as it is
    other.write_text('x')
    assert _cli(monkeypatch, ['chmod', '640', other]) == 0
    assert _stat.S_IMODE(other.stat().st_mode) == 0o640
    assert _cli(monkeypatch, ['chmod', '600', root / 'nope']) == 1
    assert b'cannot access' in capsysbinary.readouterr().err


def test_broker_tak_tree_cli_is_root_only(tree, monkeypatch, capsysbinary):
    root, _ = tree
    f = root / 'certs' / 'cert-metadata.sh'
    before = _stat.S_IMODE(f.stat().st_mode)
    assert _cli(monkeypatch, ['chmod', '500', f], euid=1000) == 2
    assert b'must run as root' in capsysbinary.readouterr().err
    assert _stat.S_IMODE(f.stat().st_mode) == before
    assert B.main(['tak-tree']) == 2
