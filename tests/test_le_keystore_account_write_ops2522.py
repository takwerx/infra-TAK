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
"""ops #2522 — certificate renewal job: file handling and ownership.

The 8446 keystore is /opt/tak/certs/files/takserver-le.jks. That folder belongs to the TAK
Server account (`tak` on a native install, the container's account for TAK Server in
Docker). The rule these tests pin: the owner of the folder does every file step in it.
Root (the daily job, the console, the broker) builds in a folder of its own and gives the
bytes on stdin. Root does no rm, mv, cp, install, chown or chmod in that folder, and makes
no file there.

  1. the daily script a new install writes (native and Docker), run against stub commands
     that record who ran what;
  2. the start-up step that gives an installed script the new text: every script text a
     release wrote (tests/fixtures/le_renew_scripts) goes in, the new text comes out, and
     a text we do not know stays as it is;
  3. a renewal that fails leaves the keystore in use as it is, and TAK Server is not
     restarted;
  4. the console's own 8446 certificate step, and the one command shape the broker runs
     for it.

Helpers are cut out of app.py and run here (app.py cannot be imported in a test).
"""

import ast
import functools
import importlib.util
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
LINES = APP.split('\n')
FIX = REPO / 'tests' / 'fixtures' / 'le_renew_scripts'

FILES = '/opt/tak/certs/files'
JKS = FILES + '/takserver-le.jks'
P12 = FILES + '/takserver-le.p12'
CADDY = ('/var/lib/caddy/.local/share/caddy/certificates/'
         'acme-v02.api.letsencrypt.org-directory/tak.example.com')
LOG = '/var/log/takserver-cert-renewal.log'
NEW = '/usr/local/sbin/takserver-renew-letsencrypt.sh'
OLD = '/opt/tak/renew-letsencrypt.sh'

# Every script text a release wrote, as that release wrote it (domain tak.example.com, the
# default keystore password). `native-*`: TAK Server from the package. `container-*`: TAK
# Server in Docker.
NATIVE_OLD = ['native-v0.1.5', 'native-v0.9.44', 'native-v10.0.5', 'native-v10.3.5', 'native-v10.4.12']
CONTAINER_OLD = ['container-v10.0.1', 'container-v10.1.67', 'container-v10.2.0', 'container-v10.4.12']

# Module-level names of app.py the pieces under test use. A name that is not there yet is
# skipped, so the first test can also run against a tree from before this change.
APP_NAMES = ('LE_RENEW_PASS_ENV', '_LE_RENEW_TOK', 'TAK_CONTAINER', 'LE_JKS', 'LE_JKS_WRITE_SH',
             'LE_RENEW_AS_TAK_2522', 'LE_RENEW_AS_TAK', 'LE_RENEW_DOCKER_LIMIT',
             'LE_RENEW_DOCKER_WRITE_LIMIT', '_LE_NATIVE_WRITE_FMT',
             'LE_RENEW_NATIVE_WRITE', 'LE_RENEW_NATIVE_WRITE_2522', '_LE_NATIVE_READ_TAIL',
             'LE_RENEW_NATIVE_READ_2522', 'LE_RENEW_NATIVE_READ', '_LE_NATIVE_LOG_LINE',
             '_LE_CONTAINER_LOG_LINE', '_LE_JKS_DIR', '_LE_CLEAN_NOTE', 'LE_RENEW_NATIVE_CLEAN',
             'LE_JKS_IN_CONTAINER_SH', 'LE_RENEW_CONTAINER_MARK', 'LE_RENEW_CONTAINER_CLEAN',
             '_LE_CONTAINER_READ_2522', 'LE_RENEW_CONTAINER_READ', '_LE_CONTAINER_WRITE_2522',
             'LE_RENEW_CONTAINER_WRITE',
             '_le_renew_container_tail', '_LE_NATIVE_LAST_RE', '_LE_WORK_LINES',
             '_le_renew_text_pass_from_env', '_le_renew_text_account_write_native',
             '_le_renew_text_account_write_container', '_le_renew_text_account_write',
             '_le_renew_text_tighter_native', '_le_renew_text_tighter_container',
             '_le_renew_text_tighter')


def _seg(node):
    """The source text of a node (as ast.get_source_segment gives it; that one splits the whole of
    app.py at each call, which is slow)."""
    lines = LINES[node.lineno - 1:node.end_lineno]
    if len(lines) == 1:
        return lines[0].encode('utf-8')[node.col_offset:node.end_col_offset].decode('utf-8')
    first = lines[0].encode('utf-8')[node.col_offset:].decode('utf-8')
    last = lines[-1].encode('utf-8')[:node.end_col_offset].decode('utf-8')
    return '\n'.join([first] + lines[1:-1] + [last])


@functools.lru_cache(maxsize=None)
def _fn(name):
    return _seg(next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == name))


@functools.lru_cache(maxsize=None)
def _top(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return _seg(n)
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return _seg(n)
    return None


def _app_ns(**extra):
    ns = {'os': os, 'subprocess': subprocess, 'tempfile': tempfile, 'shutil': shutil,
          'shlex': shlex, 're': re}
    ns.update(extra)
    for name in APP_NAMES:
        src = _top(name)
        if src is not None:
            exec(compile(src, f'app.py:{name}', 'exec'), ns)
    return ns


@functools.lru_cache(maxsize=None)
def _generated(fn_name, var):
    """The daily script `fn_name` writes for tak.example.com: its f-string, rendered."""
    fn = next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == fn_name)
    node = next(n for n in ast.walk(fn) if isinstance(n, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == var for t in n.targets)
                and isinstance(n.value, ast.JoinedStr))
    ns = _app_ns(takserver_host='tak.example.com', cert_crt=CADDY + '/tak.example.com.crt',
                 cert_key=CADDY + '/tak.example.com.key', cert_pass='atakatak', jks=JKS, p12=P12)
    return eval(_seg(node.value), ns)


def _generated_native():
    return _generated('install_le_cert_on_8446', 'renewal_script')


def _generated_container():
    return _generated('_install_le_cert_on_8446_container', 'renewal')


def _mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


# ══ the stub box ═════════════════════════════════════════════════════════════════════
# Each stub writes "<name> AS:<root|tak> ARGV:<argv>" to a record. `runuser -u tak --` and
# `docker exec` (the container runs as its own account) set AS to tak for what they start.
# The file commands then run for real, so the files a script leaves can be checked.
# A read of the keystore (`keytool -list`) adds a "keytool-read" line: who ran it, whether the
# keystore password was in its environment, and whether it came on standard input.
# `runuser` adds a "tak-child" line: the names of the environment variables it gives on.
# A file "<record>.hang-read" or "<record>.hang-write" makes that step stay (a hung process).

_REC = 'printf \'%s AS:%s ARGV:%s\\n\' "${0##*/}" "${LE_TEST_AS:-root}" "$*" >> "@REC@"\n'
_REAL = 'PATH="@PATH@" exec "${0##*/}" "$@"\n'
STUBS = {
    'rm': _REC + _REAL,
    'cp': _REC + _REAL,
    'install': _REC + _REAL,
    'chmod': _REC + _REAL,
    'chown': _REC + 'exit 0\n',                 # a test account cannot give a file away
    # `mv -T` is GNU. On a system without it (a developer Mac) the same rename(2) is done here.
    'mv': _REC + r'''
        [ ! -e "@REC@.hang-write" ] || PATH="@PATH@" exec sleep 600
        if [ "$1" = "-fT" ] && ! PATH="@PATH@" mv --version >/dev/null 2>&1; then
          exec "@PY@" -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$2" "$3"
        fi
    ''' + _REAL,
    'openssl': _REC + r'''
        case "$*" in
          *pkcs12*)
            out=""; prev=""
            for a in "$@"; do [ "$prev" = "-out" ] && out="$a"; prev="$a"; done
            printf 'p12 of the new cert' > "$out" ;;
          *-enddate*) echo "notAfter=Jan  1 00:00:00 2027 GMT" ;;
          *-in*) echo "SHA256 Fingerprint=AA:BB" ;;
          *) cat >/dev/null; echo "SHA256 Fingerprint=CC:DD" ;;
        esac
        exit 0
    ''',
    'keytool': _REC + r'''
        case "$*" in
          *-list*)
            pw=""
            case "$*" in *-storepass*) ;; *) read -r pw || true ;; esac
            printf 'keytool-read AS:%s ENVPASS:%s STDINPASS:%s\n' "${LE_TEST_AS:-root}" \
              "${INFRATAK_STOREPASS:+yes}" "${pw:+yes}" >> "@REC@"
            [ ! -e "@REC@.hang-read" ] || PATH="@PATH@" exec sleep 600
            exit 0 ;;
          *-importkeystore*) ;;
          *) exit 0 ;;
        esac
        if [ -n "${LE_TEST_KEYTOOL_FAIL-}" ]; then echo "keytool error: test" >&2; exit 1; fi
        [ -n "${INFRATAK_STOREPASS-}" ] || { echo "keytool: no password" >&2; exit 1; }
        dst=""; src=""; prev=""
        for a in "$@"; do
          [ "$prev" = "-destkeystore" ] && dst="$a"
          [ "$prev" = "-srckeystore" ] && src="$a"
          prev="$a"
        done
        printf 'jks from %s' "$(cat "$src")" > "$dst"
    ''',
    'docker': _REC + r'''
        [ "$1" = exec ] || exit 0
        shift
        pass=no
        while :; do
          case "$1" in
            -i) shift ;;
            -e) [ "$2" = INFRATAK_STOREPASS ] && pass=yes; shift 2 ;;
            *) break ;;
          esac
        done
        shift                                   # the container name
        case "$1" in id) echo 1001; exit 0 ;; esac
        export LE_TEST_AS=tak
        if [ "$pass" = yes ]; then exec "$@"; else exec env -u INFRATAK_STOREPASS "$@"; fi
    ''',
    'runuser': _REC + r'''
        [ "$1 $2 $3" = "-u tak --" ] || exit 64
        shift 3
        printf 'tak-child ENVPASS:%s VARS:%s\n' "${INFRATAK_STOREPASS:+yes}" \
          "$(env | cut -d= -f1 | sort | tr '\n' ' ')" >> "@REC@"
        LE_TEST_AS=tak exec "$@"
    ''',
    'setsid': _REC + r'''
        [ "$1" = "-w" ] || exit 64
        shift
        exec "$@"
    ''',
    # `timeout -k 10 N CMD`: the stub runs CMD with no limit (a Mac has no `timeout`).
    'timeout': _REC + r'''
        [ "$1" = "-k" ] || exit 64
        shift 3
        exec "$@"
    ''',
    'find': _REC + _REAL,
    'systemctl': _REC + 'exit 0\n',
    'sleep': 'exit 0\n',
    'date': 'case "$*" in *%s*) echo 1800000000 ;; *) echo 2026-12-21T08:00:00-08:00 ;; esac\n',
}
FILE_COMMANDS = ('rm', 'mv', 'cp', 'install', 'chown', 'chmod')


class StubBox:
    """A folder that stands for a box: files/ is /opt/tak/certs/files with a keystore in use."""

    def __init__(self, root):
        self.root = pathlib.Path(root)
        self.files = self.root / 'files'
        self.tmp = self.root / 'tmp'
        self.rec = self.root / 'rec'
        self.bin = self.root / 'bin'
        for d in (self.files, self.tmp, self.bin, self.root / 'caddy'):
            d.mkdir(parents=True)
        (self.root / 'caddy' / 'tak.example.com.crt').write_text('crt')
        (self.root / 'caddy' / 'tak.example.com.key').write_text('key')
        self.jks = self.files / 'takserver-le.jks'
        self.jks.write_text('the keystore in use')
        for name, body in STUBS.items():
            p = self.bin / name
            p.write_text('#!/bin/bash\n' + textwrap.dedent(body)
                         .replace('@REC@', str(self.rec)).replace('@PATH@', os.environ['PATH'])
                         .replace('@PY@', sys.executable))
            p.chmod(0o755)
        self.paths = {FILES: str(self.files), CADDY: str(self.root / 'caddy'),
                      LOG: str(self.root / 'renewal.log'), '/tmp/': str(self.tmp) + '/'}

    def local(self, text):
        """The script with the box's paths in place of the real ones (one pass)."""
        return re.sub('|'.join(re.escape(k) for k in self.paths), lambda m: self.paths[m.group(0)], text)

    def run(self, text, **env_extra):
        script = self.root / 'renew.sh'
        script.write_text(self.local(text))
        env = {k: v for k, v in os.environ.items() if k not in ('INFRATAK_STOREPASS', 'LE_TEST_AS')}
        env['PATH'] = f'{self.bin}{os.pathsep}{env["PATH"]}'
        env.update(env_extra)
        return subprocess.run(['bash', str(script)], capture_output=True, text=True, env=env, timeout=60,
                              stdin=subprocess.DEVNULL)

    def record(self):
        return self.rec.read_text() if self.rec.exists() else ''

    def root_steps_in_files(self):
        """Record lines of a command root ran that names the TAK account's folder. Not counted:
        the launchers (`setsid`, `timeout`, `runuser`, `docker exec`), which give the work to
        the account: what they start has its own line."""
        hits = [ln for ln in self.record().splitlines()
                if re.match(r'\w+ AS:root ARGV:', ln) and str(self.files) in ln]
        return [ln for ln in hits
                if not re.match(r'(setsid|timeout|runuser|docker) AS:root ARGV:', ln)]

    def restarted(self):
        return [ln for ln in self.record().splitlines()
                if re.match(r'(systemctl|docker) AS:root ARGV:restart takserver$', ln)]


def _assert_new_keystore(box, r):
    assert r.returncode == 0, (r.stdout + r.stderr)[-600:]
    assert box.root_steps_in_files() == []
    # The new keystore: a plain file of the account that wrote it, for that account only.
    assert not box.jks.is_symlink() and box.jks.is_file()
    assert box.jks.read_text() == 'jks from p12 of the new cert'
    assert _mode(box.jks) == 0o600
    assert sorted(p.name for p in box.files.iterdir()) == ['takserver-le.jks']     # nothing left over
    assert list(box.tmp.iterdir()) == []                                           # root's folder is gone
    assert len(box.restarted()) == 1
    assert 'TAK keystore refreshed' in r.stdout
    # Every file command in the folder was run by the folder's owner.
    by_tak = [ln for ln in box.record().splitlines() if re.match(r'(mv|rm) AS:tak ARGV:', ln)]
    assert any(ln.startswith('mv AS:tak ARGV:-fT ') for ln in by_tak)


# ══ 1. the daily script of a new install ═════════════════════════════════════════════

@pytest.mark.parametrize('kind', ['native', 'docker'])
def test_daily_script_leaves_every_file_step_in_the_tak_folder_to_its_owner(tmp_path, kind):
    """Proof test. With a link at each name the script uses in /opt/tak/certs/files, a file
    outside that folder stays as it is, and root runs no file command there."""
    text = _generated_native() if kind == 'native' else _generated_container()
    box = StubBox(tmp_path)
    other = tmp_path / 'other-file'
    other.write_text('not the keystore')
    box.jks.unlink()
    box.jks.symlink_to(other)
    if kind == 'docker':
        (box.files / 'takserver-le.p12').symlink_to(other)
    r = box.run(text)
    assert other.read_text() == 'not the keystore'
    assert not other.is_symlink() and _mode(other) == 0o644
    _assert_new_keystore(box, r)


@pytest.mark.parametrize('kind', ['native', 'docker'])
def test_daily_script_text_names_the_tak_folder_only_where_its_owner_works(kind):
    text = _generated_native() if kind == 'native' else _generated_container()
    ns = _app_ns()
    if kind == 'native':
        rest = text.replace(ns['LE_RENEW_NATIVE_WRITE'], '').replace(f'JKS="{JKS}"', '')
        rest = rest.replace(ns['LE_RENEW_NATIVE_CLEAN'], '')       # ops #2541: run by the TAK account
        assert text.count(ns['LE_RENEW_NATIVE_WRITE']) == 1
        assert text.index(ns['LE_RENEW_NATIVE_WRITE']) < text.index('systemctl restart takserver')
    else:
        rest = text.replace(ns['LE_JKS_IN_CONTAINER_SH'], '').replace(f'JKS={JKS}', '')
        rest = rest.replace(ns['LE_RENEW_CONTAINER_CLEAN'], '')    # ops #2541: run in the container
        assert text.count(ns['LE_JKS_IN_CONTAINER_SH']) == 1
        assert ns['LE_RENEW_CONTAINER_MARK'] in text
        assert 'P12=' not in text and '$P12' not in text
        assert text.index(ns['LE_JKS_IN_CONTAINER_SH']) < text.index('docker restart takserver')
    assert '/opt/tak/certs' not in rest
    for word in ('chown', 'chmod', 'TAK_UID', 'install '):
        assert word not in text, word
    assert subprocess.run(['bash', '-n'], input=text, capture_output=True, text=True).returncode == 0


def test_the_text_given_to_sh_c_has_no_single_quote():
    ns = _app_ns()
    for name in ('LE_JKS_WRITE_SH', 'LE_JKS_IN_CONTAINER_SH'):
        assert "'" not in ns[name], name
    assert ns['LE_JKS'] == JKS


def _write_block(tmp_path, target, data=b'new keystore'):
    return subprocess.run(['sh', '-c', _app_ns()['LE_JKS_WRITE_SH'], 'sh', str(target)],
                          input=data, capture_output=True, timeout=30,
                          env=dict(os.environ, PATH=f'{_mv_bin(tmp_path)}{os.pathsep}{os.environ["PATH"]}'))


def _mv_bin(tmp_path):
    """A folder with the `mv` stub only (see STUBS['mv']): empty where `mv -T` is there."""
    d = tmp_path / 'mvbin'
    if not d.exists():
        d.mkdir()
        if subprocess.run(['mv', '--version'], capture_output=True).returncode != 0:
            p = d / 'mv'
            p.write_text('#!/bin/bash\n' + textwrap.dedent(STUBS['mv'].replace(_REC, ''))
                         .replace('@PATH@', os.environ['PATH']).replace('@PY@', sys.executable))
            p.chmod(0o755)
    return d


def test_write_block_makes_a_new_private_file_and_renames_it_in(tmp_path):
    files = tmp_path / 'files'
    files.mkdir()
    target = files / 'takserver-le.jks'
    target.write_text('old')
    target.chmod(0o644)
    old_umask = os.umask(0o022)
    try:
        r = _write_block(tmp_path, target)
    finally:
        os.umask(old_umask)
    assert r.returncode == 0, r.stderr
    assert target.read_bytes() == b'new keystore' and _mode(target) == 0o600
    assert [p.name for p in files.iterdir()] == ['takserver-le.jks']


def test_write_block_replaces_a_link_and_does_not_write_through_it(tmp_path):
    files = tmp_path / 'files'
    files.mkdir()
    other = tmp_path / 'other-file'
    other.write_text('not the keystore')
    target = files / 'takserver-le.jks'
    target.symlink_to(other)
    r = _write_block(tmp_path, target)
    assert r.returncode == 0, r.stderr
    assert other.read_text() == 'not the keystore'
    assert not target.is_symlink() and target.read_bytes() == b'new keystore'


def test_write_block_fails_clean_when_the_name_is_a_folder_or_the_folder_is_gone(tmp_path):
    files = tmp_path / 'files'
    (files / 'takserver-le.jks' / 'inside').mkdir(parents=True)
    r = _write_block(tmp_path, files / 'takserver-le.jks')
    assert r.returncode == 1
    assert [p.name for p in files.iterdir()] == ['takserver-le.jks']               # no temp file left
    assert [p.name for p in (files / 'takserver-le.jks').iterdir()] == ['inside']  # not moved into it
    assert _write_block(tmp_path, tmp_path / 'no-such-folder' / 'takserver-le.jks').returncode == 1


# ══ 2. the start-up step for installed scripts ═══════════════════════════════════════

class Console:
    """The start-up steps of app.py, run on files in a folder that stands for the box."""

    STEPS = ('_startup_heal_le_renewal_script', '_startup_le_renewal_pass_off_argv',
             '_startup_le_renewal_account_write', '_startup_le_renewal_tighter')

    def __init__(self, root, path=NEW, verify_ok=True):
        self.root = pathlib.Path(root)
        self.path = path
        self.verify_ok = verify_ok
        self.log = []
        self.modes = []
        console = self

        def here(p):
            return str(console.root / p.lstrip('/'))

        def read(p):
            if not console.verify_ok and console.modes:
                return 'garbled'
            try:
                return open(here(p), encoding='utf-8').read()
            except OSError:
                return None

        def write(p, content, mode='w', perm=None):
            os.makedirs(os.path.dirname(here(p)), exist_ok=True)
            with open(here(p), 'w', encoding='utf-8') as f:
                f.write(content)
            console.modes.append((p, perm))

        fake_os = type('fake_os', (), {})()
        fake_os.path = type('fake_path', (), {})()
        fake_os.path.exists = lambda p: os.path.exists(here(p))
        self.ns = _app_ns(os=fake_os, _read_priv=read, _write_priv=write,
                          _sudo_wrap=lambda c: ['true'],
                          LE_RENEW_SCRIPT=NEW, LE_RENEW_SCRIPT_OLD=OLD,
                          print=lambda *a, **k: console.log.append(' '.join(map(str, a))))
        for name in ('_le_renew_write',) + self.STEPS:
            exec(compile(_fn(name), f'app.py:{name}', 'exec'), self.ns)
        self.file = pathlib.Path(here(path))

    def put(self, text):
        self.file.parent.mkdir(parents=True, exist_ok=True)
        self.file.write_text(text, encoding='utf-8')

    def start(self):
        for step in self.STEPS:
            self.ns[step]()
        return self.file.read_text(encoding='utf-8')


def _old(name):
    return (FIX / f'{name}.txt').read_text(encoding='utf-8')


@pytest.mark.parametrize('name', NATIVE_OLD + CONTAINER_OLD)
def test_start_up_gives_an_installed_script_the_new_last_write(tmp_path, name):
    old = _old(name)
    console = Console(tmp_path / 'box')
    console.put(old)
    new = console.start()
    ns = console.ns
    assert new != old
    assert any('the TAK Server account now does the last write of the keystore' in ln for ln in console.log)
    assert console.modes[-1] == (NEW, 0o700)                       # still root 0700: it holds the password
    assert subprocess.run(['bash', '-n'], input=new, capture_output=True, text=True).returncode == 0

    # Root no longer names the TAK account's folder, apart from the JKS= line it reads.
    if name.startswith('native'):
        block = ns['LE_RENEW_NATIVE_WRITE']
        rest = new.replace(block, '').replace(f'JKS="{JKS}"', '').replace(ns['LE_RENEW_NATIVE_CLEAN'], '')
        assert new.index(block) < new.index('systemctl restart takserver')
        assert '/tmp/takserver-le.' not in new.replace('rm -f /tmp/takserver-le.p12 /tmp/takserver-le.jks\n', '')
    else:
        block = ns['LE_JKS_IN_CONTAINER_SH']
        rest = re.sub(r'(?m)^JKS="?%s"?$' % re.escape(JKS), '', new.replace(block, ''))
        rest = rest.replace(ns['LE_RENEW_CONTAINER_CLEAN'], '')
        assert 'P12' not in new and 'TAK_UID' not in new
        assert new.index(block) < new.index('docker restart takserver')
    assert new.count(block) == 1
    assert '/opt/tak/certs' not in rest
    assert 'chown' not in new and 'chmod' not in new

    # Everything before the keystore steps is the text the box had (after the ops #1530 step).
    cut = 'openssl pkcs12 -export'
    kept = old[:old.index(cut)].replace('/tmp/takserver-le.p12', '').replace('/tmp/takserver-le.jks', '')
    for line in kept.splitlines():
        if 'storepass' in line or 'rm -f' in line or line.startswith('P12='):
            continue
        assert line in new, line

    # A second start changes nothing and writes nothing.
    writes = len(console.modes)
    console.log.clear()
    assert console.start() == new
    assert len(console.modes) == writes and console.log == []

    # The changed script, run: the same result as the script of a new install.
    box = StubBox(tmp_path / 'run')
    _assert_new_keystore(box, box.run(new))


def test_start_up_turns_the_last_release_text_into_the_text_of_a_new_install(tmp_path):
    for name, generated in (('native-v10.4.12', _generated_native()),
                            ('container-v10.4.12', _generated_container())):
        console = Console(tmp_path / name)
        console.put(_old(name))
        new = console.start()
        if name.startswith('native'):
            assert new == generated
        else:
            # The Docker generator also drops two comment lines about the old steps.
            assert [ln for ln in new.splitlines() if not ln.startswith('#')] == \
                   [ln for ln in generated.splitlines() if not ln.startswith('#')]


@pytest.mark.parametrize('name', ['native-v10.3.5', 'native-v10.4.12', 'container-v10.4.12'])
def test_start_up_steps_leave_a_file_at_the_old_path_alone(tmp_path, name):
    """The old path is in /opt/tak. The steps that edit the script text work on the root-only
    path and nowhere else: a file at the old path is not read, not written, not made executable."""
    console = Console(tmp_path, path=OLD)
    old = _old(name)
    console.put(old)
    read, seen = console.ns['_read_priv'], []
    console.ns['_read_priv'] = lambda p: (seen.append(p), read(p))[1]
    console.ns['_sudo_wrap'] = lambda c: (seen.append(c), ['true'])[1]
    assert console.start() == old
    assert seen == [] and console.modes == [] and console.log == []
    assert not os.path.exists(tmp_path / NEW.lstrip('/'))
    for step in Console.STEPS:
        assert 'LE_RENEW_SCRIPT_OLD' not in _fn(step), step


def test_start_up_does_nothing_on_a_box_with_no_script_or_the_new_script(tmp_path):
    console = Console(tmp_path / 'none')
    for step in console.STEPS:
        console.ns[step]()
    assert console.log == [] and console.modes == []
    for generated in (_generated_native(), _generated_container()):
        console = Console(tmp_path / str(len(generated)))
        console.put(generated)
        assert console.start() == generated
        assert console.log == [] and console.modes == []


def _unknown_texts():
    native, docker = _old('native-v10.4.12'), _old('container-v10.4.12')
    last = 'chown tak:tak /opt/tak/certs/files/takserver-le.jks\n'
    return {
        'not-a-script': 'echo nothing to do\n',
        'other-owner': native.replace(last, 'chown tak:takgroup /opt/tak/certs/files/takserver-le.jks\n'),
        'a-line-between': native.replace(last, 'ls -l /opt/tak/certs/files\n' + last),
        'one-more-step-in-the-folder': native.replace(last, last + 'cp /opt/tak/certs/files/takserver-le.jks /root/\n'),
        'the-three-lines-twice': native.replace(
            'systemctl restart takserver',
            'rm -f /opt/tak/certs/files/takserver-le.jks\nmv "$WORK/takserver-le.jks" /opt/tak/certs/files/\n'
            + last + 'systemctl restart takserver'),
        'no-work-folder': native.replace('WORK=$(mktemp -d /tmp/le8446-renew-XXXXXX)\n', 'WORK=/tmp/le8446\n'),
        'old-names-with-a-trap': _old('native-v10.0.5').replace('\nopenssl pkcs12', "\ntrap 'true' EXIT\nopenssl pkcs12", 1),
        'docker-one-more-line': docker.replace('docker restart takserver', 'cp "$JKS" /root/\ndocker restart takserver'),
        'docker-other-import': docker.replace('-srcstoretype pkcs12 -noprompt', '-srcstoretype pkcs12 -noprompt -v'),
        'docker-two-restarts': docker + 'docker restart takserver\n',
    }


@pytest.mark.parametrize('case', sorted(_unknown_texts()))
def test_start_up_leaves_a_script_it_does_not_know_as_it_is(tmp_path, case):
    text = _unknown_texts()[case]
    console = Console(tmp_path)
    console.put(text)
    console.ns['_startup_le_renewal_account_write']()
    assert console.file.read_text(encoding='utf-8') == text
    assert console.modes == []
    assert len(console.log) == 1 and 'text not known, left as it is' in console.log[0]
    assert _app_ns()['_le_renew_text_account_write'](text) == text


def test_start_up_reports_a_write_that_did_not_verify(tmp_path):
    console = Console(tmp_path, verify_ok=False)
    console.put(_old('native-v10.4.12'))
    console.ns['_startup_le_renewal_account_write']()
    assert len(console.log) == 1 and 'did not verify' in console.log[0]


def test_start_up_step_runs_after_the_password_step_and_before_the_revive():
    calls = ['            _startup_heal_le_renewal_script()\n',
             '            _startup_le_renewal_pass_off_argv()      # ops #1530\n',
             '            _startup_le_renewal_account_write()      # ops #2522\n',
             '            _startup_le_renewal_tighter()            # ops #2541\n',
             '            _startup_heal_missing_le_keystore()\n']
    at = [APP.index(c) for c in calls]
    assert all(APP.count(c) == 1 for c in calls) and at == sorted(at)
    # The revive starts the daily job on a Docker box only when its script is a healed one:
    # the new text counts as healed.
    revive = _fn('_startup_heal_missing_le_keystore')
    assert "'TAK_UID=' not in body and LE_RENEW_CONTAINER_MARK not in body" in revive
    assert _app_ns()['LE_RENEW_CONTAINER_MARK'] in _generated_container()


# ══ 3. a renewal that fails ══════════════════════════════════════════════════════════

def _migrated(tmp_path, name):
    console = Console(tmp_path / 'console')
    console.put(_old(name))
    return console.start()


FAIL_CASES = ['new-native', 'new-docker', 'native-v0.1.5', 'native-v10.3.5', 'container-v10.0.1',
              'container-v10.4.12']


def _script(tmp_path, case):
    if case == 'new-native':
        return _generated_native()
    if case == 'new-docker':
        return _generated_container()
    return _migrated(tmp_path, case)


@pytest.mark.parametrize('case', FAIL_CASES)
def test_failed_import_keeps_the_keystore_in_use(tmp_path, case):
    box = StubBox(tmp_path / 'run')
    r = box.run(_script(tmp_path, case), LE_TEST_KEYTOOL_FAIL='1')
    assert r.returncode != 0
    assert box.jks.read_text() == 'the keystore in use'
    assert box.restarted() == []
    assert box.root_steps_in_files() == []
    assert sorted(p.name for p in box.files.iterdir()) == ['takserver-le.jks']
    assert list(box.tmp.iterdir()) == []


@pytest.mark.skipif(os.geteuid() == 0, reason='root can write a read-only folder')
@pytest.mark.parametrize('case', FAIL_CASES)
def test_failed_write_keeps_the_keystore_in_use(tmp_path, case):
    box = StubBox(tmp_path / 'run')
    box.files.chmod(0o555)
    try:
        r = box.run(_script(tmp_path, case))
    finally:
        box.files.chmod(0o755)
    assert r.returncode != 0
    assert box.jks.read_text() == 'the keystore in use'
    assert box.restarted() == []
    assert box.root_steps_in_files() == []
    if 'docker' not in case and 'container' not in case:
        assert 'ERROR: the new keystore was not written. The old keystore stays in use.' in r.stdout


# ══ 4. the console's own 8446 certificate step, and the broker ═══════════════════════

def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops2522',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    return b


def test_console_and_broker_hold_the_same_write_text():
    ns, b = _app_ns(), _broker()
    assert b.LE_JKS_WRITE_SH == ns['LE_JKS_WRITE_SH']
    assert b.LE_JKS == ns['LE_JKS'] == JKS


def test_broker_runs_exactly_one_sh_shape_as_tak():
    b = _broker()
    good = ['runuser', '-u', 'tak', '--', 'sh', '-c', b.LE_JKS_WRITE_SH, 'sh', b.LE_JKS]
    assert b.check_exec(list(good)) == good
    near = [
        good[:6] + [b.LE_JKS_WRITE_SH + '\nid'] + good[7:],                    # other text
        good[:6] + ['id'] + good[7:],
        good[:8] + ['/opt/tak/certs/files/other.jks'],                         # other target
        good[:8] + ['/opt/tak/CoreConfig.xml'],
        good[:8] + ['/etc/shadow'],
        good + ['extra'],                                                      # one more word
        good[:8],                                                              # no target
        good[:4] + ['bash'] + good[5:],                                        # other shell
        good[:4] + ['sh', '-c', b.LE_JKS_WRITE_SH],
        good[:4] + ['sh'],
        ['runuser', '-u', 'root', '--'] + good[4:],                            # other account
        ['runuser', '-u', 'postgres', '--'] + good[4:],
        ['runuser', '-l', 'tak', '-c', b.LE_JKS_WRITE_SH],                     # other runuser form
    ]
    for argv in near:
        with pytest.raises(b.Denied):
            b.check_exec(list(argv))


def _body(fn_name, start, end):
    src = _fn(fn_name)
    return src[src.index(start):src.index(end)]


def test_console_native_step_gives_the_keystore_to_the_tak_account():
    step = _body('install_le_cert_on_8446', 'keytool', 'Step C')
    assert "_sudo_wrap(['runuser', '-u', 'tak', '--', 'sh', '-c', LE_JKS_WRITE_SH, 'sh', LE_JKS])" in step
    assert 'input=_jks_bytes' in step and 'start_new_session=True' in step
    for word in ("'install'", "'cp'", "'mv'", "'chown'", "'chmod'", 'install -o'):
        assert word not in step, word
    # No keystore, no CoreConfig change: the step stops before Step C.
    at = step.index('The keystore was not written')
    assert at < step.index('return False', at) < step.index('JKS installed')


def test_console_docker_step_gives_the_pkcs12_to_the_container_account():
    src = _fn('_install_le_cert_on_8446_container')
    step = src[src.index('Step B:'):src.index('Step C:')]
    assert 'LE_JKS_IN_CONTAINER_SH, stdin=True)' in step
    assert "input=(cert_pass or '').encode() + b'\\n' + _p12_bytes" in step
    step = '\n'.join(ln for ln in step.splitlines() if not ln.lstrip().startswith('#'))
    for word in ('takserver-le.p12', 'chown', 'chmod', "'cp'", 'cp ', '_tak_container_ids'):
        assert word not in step, word


def test_console_docker_step_text_runs_as_one_stdin_stream(tmp_path):
    """The password line, then the PKCS12 bytes, on one stdin: `read` takes the line only."""
    ns = _app_ns()
    box = StubBox(tmp_path)
    inner = (f'IFS= read -r {ns["LE_RENEW_PASS_ENV"]} || exit 1\nexport {ns["LE_RENEW_PASS_ENV"]}\n'
             + ns['LE_JKS_IN_CONTAINER_SH'])
    env = {k: v for k, v in os.environ.items() if k != 'INFRATAK_STOREPASS'}
    env['PATH'] = f'{box.bin}{os.pathsep}{env["PATH"]}'
    r = subprocess.run(['bash', '-c', box.local(inner)], input=b"p w'x\n" + b'p12 \x00 bytes\nline 2\n',
                       capture_output=True, env=env, timeout=30)
    assert r.returncode == 0, r.stderr
    assert box.jks.read_bytes() == b'jks from p12 \x00 bytes\nline 2'.replace(b'\x00', b'')
    assert _mode(box.jks) == 0o600
    assert sorted(p.name for p in box.files.iterdir()) == ['takserver-le.jks']
