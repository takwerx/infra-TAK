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
"""ops #2610: a console that runs as root, file steps below the TAK Server folder.

The console sends a `sed`, `cat`, `touch` and `ln`, and a plain `chown` or `chmod` shell
line, to the same step as its other file tools. A read of a file there does not resolve a
name through a symbolic link. On a container install the folder that /opt/tak points at
is the same tree. The scan at the end fails when app.py gets a new shell line below
/opt/tak that the console cannot send to that step.
"""

import ast
import base64
import errno
import os
import pathlib
import re
import secrets
import shlex
import shutil
import stat as _stat
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
SCRIPT = str(REPO / 'broker' / 'takwerx_broker.py')
HEAD = [sys.executable, '-I', SCRIPT, 'tak-tree', '--']
_F = '/opt/tak/certs/files'


class _RootOs:
    path = os.path

    @staticmethod
    def getuid():
        return 0


class _UserOs(_RootOs):
    @staticmethod
    def getuid():
        return 1000


def _wrap_ns(script=SCRIPT, os_mod=_RootOs, root='/opt/tak'):
    """_sudo_wrap and the shell-line functions from app.py, on a console with no broker."""
    ns = {'os': os_mod, 'shutil': shutil, '_sys': sys, 'shlex': shlex, '_BROKER_SCRIPT': script,
          '_BROKER_CLIENT': '/x/brokerctl.py', '_BROKER_CLIENT_PYFLAGS': ['-I', '-S'],
          '_UFW_LOCK_PATH': '/run/infratak-ufw.lock', '_TAK_TREE_ROOT': root,
          '_broker_should_route': lambda: False, '_broker_available': lambda: False}
    src = APP[APP.index('def _sudo_wrap('):APP.index('# The one lock every ufw call')]
    exec(compile(src, 'app_sudo_wrap_slice', 'exec'), ns)
    src = APP[APP.index('def _tak_file_line_argv('):APP.index('_BROKER_SHIM_DIR = ')]
    exec(compile(src, 'app_shell_line_slice', 'exec'), ns)
    return ns


# ── argv calls ──

_ROUTED = (
    ['sed', '-i', 's/a/b/', '/opt/tak/CoreConfig.xml'],
    ['sed', '-i', '-f', '/dev/stdin', '/opt/tak/CoreConfig.xml', '/opt/tak/CoreConfig.example.xml'],
    ['sed', '-n', '1p', '/opt/tak/certs/cert-metadata.sh'],
    ['/usr/bin/sed', '-i', '-e', 's/a/b/', '/opt/tak/CoreConfig.xml'],
    ['cat', '/opt/tak/CoreConfig.xml'],
    ['cat', '--', _F + '/ca.pem', _F + '/root-ca.pem'],
    ['touch', '/opt/tak/logs/takserver-messaging.log'],
    ['touch', '-d', '2026-01-01', _F + '/ca.pem'],
    ['ln', '-s', 'takserver.jks', _F + '/alias.jks'],
    ['ln', '-sfn', '/opt/tak/certs/files-new', '/opt/tak/certs/current'],
    ['sed', '-i', 's/a/b/', 'CoreConfig.xml'],              # relative: the step decides
    ['cat', '/opt/x/../tak/CoreConfig.xml'],
)
_DIRECT = (
    ['sed', '-i', 's/a/b/', '/etc/hosts'],
    ['sed', '-n', '1p', '/etc/os-release'],
    ['sed', '-e', 's/a/b/', '-e', 's/c/d/', '/etc/hosts'],
    ['cat', '/etc/os-release'],
    ['cat', '-'],
    ['touch', '/var/lib/takwerx/flag'],
    ['touch', '-d', 'yesterday', '/var/lib/takwerx/flag'],
    ['ln', '-sf', '/usr/share/zoneinfo/UTC', '/etc/localtime'],
    ['grep', '-q', 'x', '/opt/tak/CoreConfig.xml'],          # not a tool of the step
    ['openssl', 'x509', '-in', _F + '/ca.pem', '-noout'],
)


def test_root_console_sends_the_edit_read_link_and_time_tools_to_the_step():
    wrap = _wrap_ns()['_sudo_wrap']
    for cmd in _ROUTED:
        assert wrap(list(cmd)) == HEAD + list(cmd), cmd
    for cmd in _DIRECT:
        assert wrap(list(cmd)) == list(cmd), cmd


def test_argv_calls_are_as_before_where_the_console_is_not_root_or_has_no_step():
    user = _wrap_ns(os_mod=_UserOs)['_sudo_wrap']
    old = _wrap_ns(script='/nonexistent/takwerx_broker.py')['_sudo_wrap']
    for cmd in _ROUTED:
        assert user(list(cmd)) == ['sudo', '-n'] + list(cmd), cmd
        assert old(list(cmd)) == list(cmd), cmd


def test_a_step_that_names_the_real_bundle_folder_takes_the_same_step(tmp_path):
    """Container install: /opt/tak is a link to the unpacked bundle. The update names
    the bundle folder itself."""
    real = tmp_path.resolve() / 'tak-docker' / 'takserver-5.8' / 'tak'
    real.mkdir(parents=True)
    link = tmp_path.resolve() / 'opt-tak'
    link.symlink_to(real)
    ns = _wrap_ns(root=str(link))
    assert ns['_tak_tree_root_names']() == [str(link), str(real)]
    for cmd in (['cp', '-p', f'{real}/CoreConfig.xml', '/var/backup/CoreConfig.xml'],
                ['cp', '-rp', f'{real}/certs/files', '/var/backup/files'],
                ['rm', '-rf', f'{real}/certs/files'],
                ['mkdir', '-p', f'{real}/certs'],
                ['cat', f'{real}/CoreConfig.xml'],
                ['chown', '-R', '-h', '1000:1000', f'{real}/certs']):
        assert ns['_sudo_wrap'](list(cmd)) == HEAD + list(cmd), cmd
    line = f'rm -f {real}/CoreConfig.xml.backup'
    assert ns['_tak_file_line_argv'](line) == HEAD + shlex.split(line)
    assert ns['_sudo_wrap'](['cp', '/etc/hosts', '/var/backup/hosts']) == ['cp', '/etc/hosts', '/var/backup/hosts']
    # a folder that is not a link has one name
    plain = _wrap_ns(root=str(real))
    assert plain['_tak_tree_root_names']() == [str(real)]


# ── shell lines ──

_NEW_LINES = (
    ('chown -h tak:tak /opt/tak/CoreConfig.xml', None),
    ('chown -R -h tak:tak /opt/tak/certs', None),
    ('chown -R -h 1000:1000 /opt/tak/certs', None),
    (f'chown -h tak:tak /opt/tak/certs/cert-metadata.sh /opt/tak/certs/cert-metadata.sh.original', None),
    ('chmod 640 /opt/tak/CoreConfig.xml', None),
    (f'sed -i s/a/b/ {_F}/x', None),
    ('sed -i -f /dev/stdin /opt/tak/CoreConfig.xml /opt/tak/CoreConfig.example.xml', None),
    ('sed -i \'s|<auth>|<auth x509useGroupCache="true">|g\' /opt/tak/CoreConfig.xml',
     ['sed', '-i', 's|<auth>|<auth x509useGroupCache="true">|g', '/opt/tak/CoreConfig.xml']),
    ('sed -i \'s|"cert_https"/|"cert_https" enableAdminUI="true" enableWebtak="false" '
     'enableNonAdminUI="false"/|g\' /opt/tak/CoreConfig.xml',
     ['sed', '-i', 's|"cert_https"/|"cert_https" enableAdminUI="true" enableWebtak="false" '
      'enableNonAdminUI="false"/|g', '/opt/tak/CoreConfig.xml']),
    ("sed -i 's/^CA_VALIDITY=.*/CA_VALIDITY=730/' /opt/tak/certs/cert-metadata.sh",
     ['sed', '-i', 's/^CA_VALIDITY=.*/CA_VALIDITY=730/', '/opt/tak/certs/cert-metadata.sh']),
    ('touch /opt/tak/logs/takserver-messaging.log', None),
    (f'ln -s takserver.jks {_F}/alias.jks', None),
    ('cat /opt/tak/version.txt', None),
    # the link /opt/tak itself: the step gives this one to the real tool (root owns /opt)
    ('ln -sfn /home/u/tak-docker/takserver-5.8/tak /opt/tak', None),
)
_STILL_SHELL = (
    'sed -i "s/^A=.*/A=$(id -u)/" /opt/tak/certs/cert-metadata.sh',   # an expansion in double quotes
    'sed -i "s/a/`id`/" /opt/tak/CoreConfig.xml',
    'sed -i "s/^CA_VALIDITY=.*/CA_VALIDITY=730/" /opt/tak/certs/cert-metadata.sh',
    "sed -i 's/a/b/' /opt/tak/CoreConfig.xml; id",
    "sed -i 's/a/b/' /opt/tak/CoreConfig.xml && true",
    'sed -i "s/\'/x/" /opt/tak/CoreConfig.xml; id',          # a single quote inside double quotes
    'sed -i \'s/"/x/\' /opt/tak/CoreConfig.xml; id',
    "sed -i 's/a/b/' \"/opt/tak/$F\"",
    "sed -i 's/a/b/ /opt/tak/CoreConfig.xml",                # a quote that does not close
    f'chown tak:tak {_F}/*.pem',
    'chown -h tak:tak /opt/tak/CoreConfig.xml 2>/dev/null; true',
    'cat /opt/tak/CoreConfig.xml | grep -c input',
    'cat /opt/tak/version.txt > /tmp/v',
    'grep -q x /opt/tak/CoreConfig.xml',
    'cat /etc/os-release',
    "ssh hub 'chown -R tak:tak /opt/tak/federation-hub'",
    "docker exec takserver sed -i 's/a/b/' /opt/tak/CoreConfig.xml",
)


def test_root_console_sends_a_plain_chown_sed_cat_touch_or_ln_line_to_the_step():
    line = _wrap_ns()['_tak_file_line_argv']
    for cmd, argv in _NEW_LINES:
        assert line(cmd) == HEAD + (argv or cmd.split()), cmd
    for cmd in _STILL_SHELL:
        assert line(cmd) is None, cmd


def test_a_line_with_single_quotes_keeps_each_word_on_the_new_line():
    ns = _wrap_ns()
    for cmd, argv in _NEW_LINES:
        got = ns['_tak_file_line'](cmd)
        assert shlex.split(got) == HEAD + (argv or cmd.split()), cmd
    for cmd in _STILL_SHELL:
        assert ns['_tak_file_line'](cmd) == cmd, cmd


def test_a_new_line_is_as_before_where_the_console_is_not_root_or_has_no_step():
    user = _wrap_ns(os_mod=_UserOs)
    old = _wrap_ns(script='/nonexistent/takwerx_broker.py')
    for cmd, _argv in _NEW_LINES:
        assert user['_tak_file_line_argv'](cmd) is None and user['_tak_file_line'](cmd) == cmd, cmd
        assert old['_tak_file_line_argv'](cmd) is None and old['_tak_file_line'](cmd) == cmd, cmd


def test_the_shell_line_function_asks_for_no_folder_name_where_the_console_is_not_root():
    """Not root: the function gives None before it needs any other name."""
    src = APP[APP.index('def _tak_file_line_argv('):APP.index('\ndef _tak_file_line(')]
    ns = {'os': _UserOs, 'shlex': shlex}
    exec(compile(src, 'app_shell_line_only', 'exec'), ns)
    assert ns['_tak_file_line_argv']('rm -rf /opt/tak/certs/files') is None


def test_the_step_takes_each_new_line_form(tmp_path):
    """The broker file takes the argv the console makes (same code, direct call)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops2610_console', SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    root = tmp_path.resolve() / 'tak'
    (root / 'certs').mkdir(parents=True)
    out = tmp_path.resolve() / 'outside'
    out.mkdir()
    (out / 'target').write_text('CA_VALIDITY=1\n')
    meta = root / 'certs' / 'cert-metadata.sh'
    meta.write_text('STATE=x\nCA_VALIDITY=3652\n')
    os.chmod(meta, 0o640)
    mod.TAK_TREE_ROOT = str(root)
    ns = _wrap_ns(root=str(root))
    line = f"sed -i 's/^CA_VALIDITY=.*/CA_VALIDITY=730/' {meta}"
    argv = ns['_tak_file_line_argv'](line)
    assert argv[:len(HEAD)] == HEAD
    resp = mod._tak_tree_exec(argv[len(HEAD):], '/', None, 30, None)
    assert resp is not None and resp['returncode'] == 0, resp
    assert meta.read_text() == 'STATE=x\nCA_VALIDITY=730\n'
    assert _stat.S_IMODE(meta.stat().st_mode) == 0o640
    # the same line on a link changes nothing
    meta.unlink()
    meta.symlink_to(out / 'target')
    with pytest.raises(mod.Denied):
        mod._tak_tree_exec(argv[len(HEAD):], '/', None, 30, None)
    assert (out / 'target').read_text() == 'CA_VALIDITY=1\n' and meta.is_symlink()


def test_the_validity_lines_of_the_ca_step_are_plain_lines():
    """The intermediate CA step sets the two validity values with one sed line each."""
    line = _wrap_ns()['_tak_file_line_argv']
    for key in ('CA_VALIDITY=', 'INTERMEDIATE_VALIDITY'):
        hits = re.findall(r'run\(f"(sed -i \'s/\^%s[^"]*)", check=False\)' % re.escape(key), APP)
        assert len(hits) == 1, key
        cmd = hits[0].replace('{int(int_validity_days)}', '730')
        assert '{' not in cmd
        argv = line(cmd)
        assert argv is not None and argv[len(HEAD):len(HEAD) + 2] == ['sed', '-i'], cmd
        assert argv[-1] == '/opt/tak/certs/cert-metadata.sh'
    assert 'grep -qE "^CA_VALIDITY="' not in APP


# ── reads ──

class _Os:
    """The real os module, except that the console looks like root."""
    def getuid(self):
        return 0

    def __getattr__(self, name):
        return getattr(os, name)


def _read_ns(root, uid_os=None):
    src = APP[APP.index('_ATOMIC_WRITE_PREFIXES = '):APP.index('def _open_secret_w(')]
    ns = {
        'os': uid_os or _Os(), 'secrets': secrets, 'errno': errno, '_stat': _stat, 're': re,
        'subprocess': subprocess, '_b64': base64, 'BrokerError': RuntimeError,
        '_MEDIAMTX_NOFOLLOW_PREFIXES': ('/nonexistent/',),
        '_backup_coreconfig_before_write': lambda *a, **k: None,
        '_broker_should_route': lambda: False,
        '_broker_available': lambda: False,
        '_broker_request': lambda req: (_ for _ in ()).throw(AssertionError('no broker')),
    }
    exec(compile(src, 'app_priv_read_slice', 'exec'), ns)
    ns['_TAK_TREE_ROOT'] = str(root)
    return ns


@pytest.fixture
def tree(tmp_path):
    base = tmp_path.resolve()
    root = base / 'tak'
    (root / 'certs' / 'files').mkdir(parents=True)
    (root / 'CoreConfig.xml').write_text('<config/>\n')
    (root / 'certs' / 'files' / 'admin.p12').write_bytes(b'\x00\x01\xff p12')
    out = base / 'outside'
    out.mkdir()
    (out / 'shadow').write_text('root:secret\n')
    (out / 'inner').mkdir()
    (out / 'inner' / 'admin.p12').write_bytes(b'other')
    return root, out


def test_root_console_reads_a_file_below_the_folder(tree):
    root, _ = tree
    ns = _read_ns(root)
    assert ns['_read_priv'](str(root / 'CoreConfig.xml')) == '<config/>\n'
    assert ns['_read_priv_bytes'](str(root / 'certs' / 'files' / 'admin.p12')) == b'\x00\x01\xff p12'
    with pytest.raises(FileNotFoundError):
        ns['_read_priv'](str(root / 'missing.xml'))
    with pytest.raises(FileNotFoundError):
        ns['_read_priv_bytes'](str(root / 'no-folder' / 'x'))


def test_root_console_read_refuses_a_link(tree):
    root, out = tree
    ns = _read_ns(root)
    f = root / 'CoreConfig.xml'
    f.unlink()
    f.symlink_to(out / 'shadow')
    for fn in ('_read_priv', '_read_priv_bytes'):
        with pytest.raises(OSError) as e:
            ns[fn](str(f))
        assert 'is a symbolic link; not read' in str(e.value), fn
        assert str(f) in str(e.value), fn


def test_root_console_read_refuses_a_linked_folder(tree):
    root, out = tree
    ns = _read_ns(root)
    shutil.rmtree(root / 'certs' / 'files')
    (root / 'certs' / 'files').symlink_to(out / 'inner')
    for fn in ('_read_priv', '_read_priv_bytes'):
        with pytest.raises(OSError) as e:
            ns[fn](str(root / 'certs' / 'files' / 'admin.p12'))
        assert "'files' is a symbolic link; not used" in str(e.value), fn


def test_root_console_read_refuses_a_hard_link_where_the_kernel_does_not_guard_them(tree):
    root, out = tree
    ns = _read_ns(root)
    f = root / 'CoreConfig.xml'
    f.unlink()
    os.link(out / 'shadow', f)
    ns['_tak_tree_hardlinks_protected'] = lambda: False
    with pytest.raises(OSError) as e:
        ns['_read_priv'](str(f))
    assert 'has more than one hard link; not read' in str(e.value)
    ns['_tak_tree_hardlinks_protected'] = lambda: True
    assert ns['_read_priv'](str(f)) == 'root:secret\n'


def test_root_console_read_outside_the_folder_is_as_before(tree):
    root, out = tree
    ns = _read_ns(root)
    (out / 'link').symlink_to(out / 'shadow')
    assert ns['_read_priv'](str(out / 'link')) == 'root:secret\n'
    assert ns['_read_priv_bytes'](str(out / 'link')) == b'root:secret\n'


def test_root_console_read_and_write_know_the_real_bundle_folder(tree):
    """Container install: the code names the bundle folder that /opt/tak points at."""
    real, out = tree
    link = real.parent / 'opt-tak'
    link.symlink_to(real)
    ns = _read_ns(link)
    assert ns['_tak_tree_parts'](str(real / 'certs' / 'files' / 'admin.p12')) == ['certs', 'files', 'admin.p12']
    assert ns['_tak_tree_parts'](str(link / 'CoreConfig.xml')) == ['CoreConfig.xml']
    assert ns['_tak_tree_parts'](str(out / 'shadow')) is None
    assert ns['_tak_tree_parts'](str(real)) is None
    assert ns['_read_priv'](str(real / 'CoreConfig.xml')) == '<config/>\n'
    f = real / 'setenv.sh'
    f.symlink_to(out / 'shadow')
    with pytest.raises(OSError):
        ns['_read_priv'](str(f))
    with pytest.raises(OSError):
        ns['_write_priv'](str(f), 'export X=1\n')
    assert (out / 'shadow').read_text() == 'root:secret\n' and f.is_symlink()
    f.unlink()
    ns['_write_priv'](str(f), 'export X=1\n')
    assert f.read_text() == 'export X=1\n'


def test_a_console_that_is_not_root_reads_as_before(tree, monkeypatch):
    root, _ = tree

    class _User(_Os):
        def getuid(self):
            return 1000

    ns = _read_ns(root, _User())
    seen = []

    def fake_run(cmd, **kw):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout='text' if kw.get('text') else b'bytes')

    monkeypatch.setattr(subprocess, 'run', fake_run)
    f = str(root / 'CoreConfig.xml')
    assert ns['_read_priv'](f) == 'text' and ns['_read_priv_bytes'](f) == b'bytes'
    assert seen == [['sudo', '-n', 'cat', f], ['sudo', '-n', 'cat', f]]


# ── the script repair of an unpacked bundle ──

def _repair():
    start = APP.index('@_with_authentik_deploy_guard\ndef _tak_bundle_repair_exec_bits(')
    src = APP[start:APP.index('\ndef _tak_bundle_roots(', start)]
    ns = {'os': os, '_with_authentik_deploy_guard': lambda fn: fn}
    exec(compile(src, 'app_bundle_repair_slice', 'exec'), ns)
    return ns['_tak_bundle_repair_exec_bits']


def _mode(p):
    return _stat.S_IMODE(os.stat(p).st_mode)


def test_script_repair_does_not_follow_a_link(tmp_path):
    bundle = tmp_path / 'tak-docker' / 'takserver-5.8'
    (bundle / 'tak' / 'db-utils').mkdir(parents=True)
    out = tmp_path / 'outside'
    (out / 'dir').mkdir(parents=True)
    for p in (bundle / 'tak' / 'db-utils' / 'configureInDocker.sh', bundle / 'tak' / 'setenv.sh',
              out / 'target.sh', out / 'dir' / 'inner.sh', bundle / 'tak' / 'notes.txt'):
        p.write_text('x')
        os.chmod(p, 0o644)
    ok = bundle / 'tak' / 'db-utils' / 'start.sh'
    ok.write_text('x')
    os.chmod(ok, 0o750)
    (bundle / 'tak' / 'evil.sh').symlink_to(out / 'target.sh')
    (bundle / 'tak' / 'linked').symlink_to(out / 'dir')
    said = []
    assert _repair()(str(bundle), said.append) == 2
    assert _mode(bundle / 'tak' / 'db-utils' / 'configureInDocker.sh') == 0o755
    assert _mode(bundle / 'tak' / 'setenv.sh') == 0o755
    assert _mode(ok) == 0o750                                  # has an execute bit: no change
    assert _mode(bundle / 'tak' / 'notes.txt') == 0o644
    assert _mode(out / 'target.sh') == 0o644                   # the link was not followed
    assert _mode(out / 'dir' / 'inner.sh') == 0o644
    assert len(said) == 1 and 'repaired 2 bundle script(s)' in said[0]
    assert _repair()(str(bundle)) == 0                          # a second run changes nothing
    assert _repair()(str(tmp_path / 'missing')) == 0
    # the bundle folder itself can be a link the operator made: the walk starts there
    os.chmod(bundle / 'tak' / 'setenv.sh', 0o644)
    (tmp_path / 'tak-docker-link').symlink_to(tmp_path / 'tak-docker')
    assert _repair()(str(tmp_path / 'tak-docker-link')) == 1
    assert _mode(bundle / 'tak' / 'setenv.sh') == 0o755
    assert _mode(out / 'target.sh') == 0o644


def test_script_repair_leaves_a_hard_linked_file_where_the_kernel_does_not_guard_them(tmp_path, monkeypatch):
    import builtins
    bundle = tmp_path / 'bundle'
    bundle.mkdir()
    out = tmp_path / 'outside'
    out.mkdir()
    (out / 'target.sh').write_text('x')
    os.chmod(out / 'target.sh', 0o644)
    os.link(out / 'target.sh', bundle / 'hard.sh')
    real_open = builtins.open

    def no_guard(path, *a, **k):
        if str(path) == '/proc/sys/fs/protected_hardlinks':
            raise FileNotFoundError(path)
        return real_open(path, *a, **k)

    monkeypatch.setattr(builtins, 'open', no_guard)
    assert _repair()(str(bundle)) == 0
    assert _mode(out / 'target.sh') == 0o644


# ── the scan: no new root shell line below /opt/tak that cannot take the step ──

_TOOLS = {'cp', 'mv', 'rm', 'mkdir', 'rmdir', 'install', 'chown', 'chmod', 'tee',
          'sed', 'ln', 'touch', 'cat'}

# A string that holds a file tool on a name below /opt/tak and is not one plain line.
# Each entry: a piece of the text that names it, and why it is not sent to the step.
_KNOWN = (
    # text shown to the operator (a guide or a log line), not run by the console
    ('sudo chown tak:tak /opt/tak/certs/files/takdb-root.crt', 'guide text for a second server'),
    ('rm -rf /opt/tak` on the host and retry', 'log text'),
    ('sudo rm -rf /opt/tak` and retry.', 'log text'),
    # the name is /opt/tak itself, which sits in /opt (root owns /opt)
    ('[ -L /opt/tak ] && rm -f /opt/tak; [ -d /opt/tak ] && rm -rf /opt/tak; true',
     'the name /opt/tak itself, in /opt'),
    # another folder with the same start of the name
    ('/opt/tak-guarddog', 'the Guard Dog folder, root owns it (ops #2612)'),
    # runs on the Federation Hub host over ssh (its own change, same ops issue)
    ('/opt/tak/certs/keycloak.der', 'Federation Hub host step'),
    ('/opt/tak/federation-hub/', 'Federation Hub host step'),
    # the certificate renewal script template (ops #2605 gave it the checked steps)
    ('"$WORK/takserver-le.jks" /opt/tak/certs/files/', 'renewal script template'),
    # runs inside the TAK Server image, not as root on the host
    ("rm -rf /opt/tak/certs/.le-keep' 2>&1", 'runs inside the container image'),
)


def _text_of(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        out = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                out.append(str(v.value))
            else:
                out.append('X1')
        return ''.join(out)
    return None


def _segments(text):
    for seg in re.split(r'&&|\|\||;|\||\n', text):
        words = seg.strip().split()
        while words and (words[0] in ('sudo', '-n', 'then', 'do', 'else', '!', '[')
                         or words[0].endswith(']')):
            words = words[1:]
        if words and words[0].rsplit('/', 1)[-1] in _TOOLS and '/opt/tak' in seg:
            yield seg.strip()


def _shell_strings():
    tree = ast.parse(APP)
    skip = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            for v in ast.walk(node):
                if v is not node:
                    skip.add(id(v))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)):
            b = node.body
            if b and isinstance(b[0], ast.Expr) and isinstance(b[0].value, ast.Constant):
                skip.add(id(b[0].value))
    for node in ast.walk(tree):
        if id(node) in skip:
            continue
        text = _text_of(node)
        # a string over 600 characters is a script template (its own tests cover it)
        if text and '/opt/tak' in text and len(text) <= 600 and any(_segments(text)):
            yield node.lineno, text


def test_each_shell_line_below_the_folder_is_one_plain_step_or_is_listed():
    line = _wrap_ns()['_tak_file_line_argv']
    rows = list(_shell_strings())
    assert len(rows) >= 20                                    # the scan still finds the lines
    bad, used = [], set()
    for lineno, text in rows:
        if line(text) is not None:
            continue
        known = [k for k, _why in _KNOWN if k in text]
        if known:
            used.update(known)
            continue
        bad.append('%d: %s' % (lineno, text[:160]))
    assert not bad, (
        'app.py: a shell line with a file tool on a name below /opt/tak that a root console '
        'cannot send to the link-safe step. Make it one plain line (no `2>`, `;`, `&&`, glob '
        'or expansion; use check=False for a failure that is not an error), or add it to '
        '_KNOWN with the reason:\n  ' + '\n  '.join(bad))
    stale = [k for k, _why in _KNOWN if k not in used]
    assert not stale, 'entries of _KNOWN that match no line of app.py now: %r' % (stale,)


def test_the_scan_finds_a_line_that_is_not_plain():
    """The scan itself: a compound line is found and does not convert."""
    line = _wrap_ns()['_tak_file_line_argv']
    text = 'chown -h tak:tak /opt/tak/CoreConfig.xml 2>/dev/null; true'
    assert list(_segments(text)) and line(text) is None
    assert list(_segments('systemctl restart takserver')) == []
