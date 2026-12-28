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
"""TAK Server folder: tighter file handling (ops #2612).

The TAK Server account owns the TAK Server folder. A step that runs as root on a name in
that folder must not go through a link that sits at the name. What these tests hold the
code to:

  - Guard Dog clears the work folder and rotates the logs as the account that owns the
    folder, never as root. When the owner is not known the step is not done.
  - The two-server password repair refuses a link, a file that is not a regular file and
    a file with a second hard link at CoreConfig.xml. The message names the file, the
    file is not rewritten and TAK Server is not restarted.
  - The root console makes the snapshot's database dump through one open file: a link at
    the dump's name is removed, never written through, and the dump is checked through
    the same open file.
  - A rollback puts back only the heap numbers from the snapshot's copy of
    /etc/default/takserver. No other line of that copy reaches the root-owned file.

app.py cannot be imported in a test, so its helpers are cut out of it and run as they ship.
"""

import ast
import errno
import os
import pathlib
import re
import shutil
import stat as _stat
import subprocess
import sys

import pytest

import app_ns

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_remotedb_auth_resync_write_ops2208 import (  # noqa: E402,F401
    CC, OLD, TAG, _helper, _password_in, box)
from test_remotedb_blip_ops488 import _log  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
GD = REPO / 'scripts' / 'guarddog'
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
BASH = shutil.which('bash') or '/bin/bash'


def _segment(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found at module level in app.py')


def _load(names, stubs):
    """The named app.py functions and constants, loaded by the shared loader. `stubs` win over app.py."""
    return app_ns.load(*names, **stubs)


# ── Guard Dog: steps in the TAK Server folder run as its owner ──────────────────────────

OWNER_RUN_RE = r'^GD_TAK_DIR=[^\n]*\ngd_tak_owner_run\(\) \{\n.*?\n\}\n'
OWNER_RUN_FILES = ('_gd-tak-lib.sh', 'tak-8089-watch.sh')


def _owner_run(script):
    m = re.search(OWNER_RUN_RE, (GD / script).read_text(), re.S | re.M)
    assert m, f'gd_tak_owner_run is not in {script}'
    return m.group(0)


@pytest.fixture
def gd(tmp_path):
    """A PATH that holds only stubs: `id` and `stat` answer what the test says, `setpriv`
    and `python3` write down how they were called and then run the command."""
    stubs = tmp_path / 'stubs'
    stubs.mkdir()
    log = tmp_path / 'calls'

    def stub(name, body):
        (stubs / name).write_text('#!/bin/sh\n' + body)
        (stubs / name).chmod(0o755)

    stub('id', 'cat "%s/uid"\n' % tmp_path)
    stub('stat', 'printf "stat %%s\\n" "$*" >> "%s"\n'
                 '[ -f "%s/owner" ] || exit 1\ncat "%s/owner"\n' % (log, tmp_path, tmp_path))
    stub('setpriv', 'printf "setpriv %%s\\n" "$*" >> "%s"\n'
                    'while [ "$1" != "--" ]; do shift; done\nshift\nexec "$@"\n' % log)
    stub('python3', 'printf "python3 %%s|%%s|%%s|%%s\\n" "$1" "$2" "$4" "$5" >> "%s"\n'
                    'printf "%%s" "$3" > "%s/python-code"\nshift 5\nexec "$@"\n' % (log, tmp_path))
    for tool in ('rm', 'cat', 'false', 'mv'):
        os.symlink(shutil.which(tool), str(stubs / tool))
    takdir = tmp_path / 'tak'
    (takdir / 'work' / 'ignite').mkdir(parents=True)

    class Gd:
        dir = takdir
        work = takdir / 'work'

        @staticmethod
        def run(script, body, uid='0', owner='1234:1234', setpriv=True):
            (tmp_path / 'uid').write_text(uid + '\n')
            if owner is None:
                if (tmp_path / 'owner').exists():
                    (tmp_path / 'owner').unlink()
            else:
                (tmp_path / 'owner').write_text(owner + '\n')
            if not setpriv and (stubs / 'setpriv').exists():
                (stubs / 'setpriv').unlink()
            return subprocess.run(
                [BASH, '-c', _owner_run(script) + body],
                env={'PATH': str(stubs), 'GD_TAK_DIR': str(takdir)},
                capture_output=True, text=True, cwd=str(tmp_path), timeout=30)

        @staticmethod
        def calls():
            return log.read_text().splitlines() if log.exists() else []

        @staticmethod
        def python_code():
            return (tmp_path / 'python-code').read_text()

    return Gd


def test_owner_run_is_the_same_text_in_both_scripts():
    """tak-8089-watch.sh does not source the library, so it holds its own copy."""
    assert _owner_run('_gd-tak-lib.sh') == _owner_run('tak-8089-watch.sh')


@pytest.mark.parametrize('script', OWNER_RUN_FILES)
def test_root_runs_the_step_as_the_owner_of_the_folder(gd, script):
    r = gd.run(script, 'gd_tak_owner_run rm -rf "$GD_TAK_DIR/work"\n')
    assert r.returncode == 0, r.stderr
    assert not gd.work.exists()
    assert 'setpriv --reuid 1234 --regid 1234 --clear-groups -- rm -rf %s' % gd.work in gd.calls()
    # the owner comes from the folder as numbers (a container install has no account name)
    assert any(c.startswith('stat -L -c %u:%g ' + str(gd.dir)) for c in gd.calls())


@pytest.mark.parametrize('script', OWNER_RUN_FILES)
@pytest.mark.parametrize('owner', [None, 'tak:tak', '1234', ':', '12 34:5', '-1:-1', '1:2:3'],
                         ids=['no-answer', 'names', 'one-number', 'empty', 'space', 'negative', 'three'])
def test_root_does_not_do_the_step_when_the_owner_is_not_known(gd, script, owner):
    r = gd.run(script, 'gd_tak_owner_run rm -rf "$GD_TAK_DIR/work"; echo "rc=$?"\n', owner=owner)
    assert 'rc=1' in r.stdout
    assert gd.work.exists(), 'the step ran as root'
    assert not [c for c in gd.calls() if c.startswith(('setpriv', 'python3'))]


@pytest.mark.parametrize('script', OWNER_RUN_FILES)
def test_root_owned_folder_and_a_caller_that_is_not_root_run_the_plain_command(gd, script):
    r = gd.run(script, 'gd_tak_owner_run rm -rf "$GD_TAK_DIR/work"\n', owner='0:0')
    assert r.returncode == 0 and not gd.work.exists()
    assert not [c for c in gd.calls() if c.startswith(('setpriv', 'python3'))]
    gd.work.mkdir()
    before = len(gd.calls())
    r = gd.run(script, 'gd_tak_owner_run rm -rf "$GD_TAK_DIR/work"\n', uid='1000')
    assert r.returncode == 0 and not gd.work.exists()
    assert len(gd.calls()) == before, 'a caller that is not root needs no owner lookup'


@pytest.mark.parametrize('script', OWNER_RUN_FILES)
def test_without_setpriv_python_drops_to_the_owner_before_the_step(gd, script):
    r = gd.run(script, 'gd_tak_owner_run rm -rf "$GD_TAK_DIR/work"\n', setpriv=False)
    assert r.returncode == 0, r.stderr
    assert not gd.work.exists()
    assert 'python3 -I|-c|1234|1234' in gd.calls()
    code = gd.python_code()
    order = [code.index(w) for w in ('os.setgroups([])', 'os.setgid(int(sys.argv[2]))',
                                     'os.setuid(int(sys.argv[1]))', 'os.execvp(')]
    assert order == sorted(order), 'groups and group go before the user, the command goes last'


@pytest.mark.parametrize('script', OWNER_RUN_FILES)
def test_the_exit_code_of_the_step_comes_back(gd, script):
    r = gd.run(script, 'gd_tak_owner_run false || echo not-done\n')
    assert 'not-done' in r.stdout


def _code_lines(script):
    return [ln for ln in (GD / script).read_text().splitlines() if not ln.lstrip().startswith('#')]


@pytest.mark.parametrize('script', ['_gd-tak-lib.sh', 'tak-8089-watch.sh', 'tak-oom-watch.sh'])
def test_no_plain_root_rm_of_the_work_folder_is_left(script):
    hits = [ln for ln in _code_lines(script) if re.search(r'\brm\b[^|;]*/work\b', ln)]
    assert hits, 'the step that clears the work folder is gone'
    for ln in hits:
        assert ln.lstrip().startswith('gd_tak_owner_run rm -rf '), ln
    # and a failure is written to the system log, with no second try as root
    text = (GD / script).read_text()
    assert re.search(r'gd_tak_owner_run rm -rf \S+ \\\n\s+\|\| logger -t takguard "could not clear ', text)


def _rotate_py():
    text = (GD / 'tak-oom-watch.sh').read_text()
    m = re.search(r"^\s*_GD_ROTATE_PY='(.*?)'\n", text, re.S | re.M)
    assert m, 'the rotation step is gone'
    return m.group(1)


def _rotate(path, ts='20261225-010203'):
    return subprocess.run([sys.executable, '-I', '-c', _rotate_py(), str(path), ts],
                          capture_output=True, text=True, timeout=30)


def test_oom_log_rotation_is_one_step_that_follows_no_link():
    """The owner of the TAK folder can be root (Docker TAK with a root console), so the
    rotation does not depend on a change of account: it works on the open log folder."""
    lines = _code_lines('tak-oom-watch.sh')
    start = next(i for i, ln in enumerate(lines) if 'for _f in $HIT_FILES' in ln)
    end = next(i for i in range(start, len(lines)) if lines[i].strip() == 'done')
    loop = '\n'.join(lines[start + 1:end])
    assert 'python3 -I -c "$_GD_ROTATE_PY" "$_f" "$_rot_ts"' in loop
    assert '|| logger -t takguard "tak-oom-watch: log not rotated: ' in loop
    # the step that follows a link at the folder name runs only as the owner of the TAK folder
    second = 'gd_tak_owner_run python3 -I -c "$_GD_ROTATE_PY" "$_f" "$_rot_ts" follow'
    assert second in loop and loop.count(' follow') == 1
    assert 'if follow and os.geteuid() == 0:' in _rotate_py()
    for word in ('mv ', 'ls ', 'rm ', 'xargs', 'cp '):
        assert word not in loop, word
    prog = _rotate_py()
    assert 'os.O_DIRECTORY | os.O_NOFOLLOW' in prog
    assert 'src_dir_fd=dfd, dst_dir_fd=dfd' in prog and 'os.unlink(n, dir_fd=dfd)' in prog
    assert 'follow_symlinks=False' in prog and 'os.listdir(dfd)' in prog


def test_rotation_renames_a_plain_log_and_keeps_three_copies(tmp_path):
    logs = tmp_path / 'logs'
    logs.mkdir()
    log = logs / 'takserver-messaging.log'
    for i in range(5):
        old = logs / ('takserver-messaging.log.pre-oom-2026010%d-000000' % i)
        old.write_text('old %d' % i)
        os.utime(str(old), (1000 + i, 1000 + i))
    other = logs / 'takserver-api.log.pre-oom-20260101-000000'
    other.write_text('another log')
    log.write_text('java.lang.OutOfMemoryError')
    r = _rotate(log)
    assert r.returncode == 0 and r.stderr == ''
    assert not log.exists()
    left = sorted(p.name for p in logs.iterdir())
    assert left == ['takserver-api.log.pre-oom-20260101-000000',
                    'takserver-messaging.log.pre-oom-20260103-000000',
                    'takserver-messaging.log.pre-oom-20260104-000000',
                    'takserver-messaging.log.pre-oom-20261225-010203']
    assert (logs / left[-1]).read_text() == 'java.lang.OutOfMemoryError'


def test_rotation_stops_at_a_link_at_the_folder_name_and_names_it(tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'takserver-messaging.log').write_text('not ours')
    (outside / 'takserver-messaging.log.pre-oom-20200101-000000').write_text('keep')
    os.symlink(str(outside), str(tmp_path / 'logs'))
    r = _rotate(tmp_path / 'logs' / 'takserver-messaging.log')
    assert r.returncode == 4, 'a link at the folder name has its own exit code'
    assert r.stderr.startswith('%s is not a plain folder' % (tmp_path / 'logs'))
    assert sorted(os.listdir(str(outside))) == ['takserver-messaging.log',
                                                'takserver-messaging.log.pre-oom-20200101-000000']
    # a file at the folder name, or no folder: exit 3 (no second try)
    os.unlink(str(tmp_path / 'logs'))
    (tmp_path / 'logs').write_text('a file')
    assert _rotate(tmp_path / 'logs' / 'takserver-messaging.log').returncode == 3
    assert _rotate(tmp_path / 'none' / 'takserver-messaging.log').returncode == 3


def _rotate_follow(path, as_root=False, ts='20261225-010203'):
    """The second try, as the owner of the TAK folder. `as_root` makes the step see uid 0."""
    pre = 'import os, sys\n' + ('os.geteuid = lambda: 0\n' if as_root else '')
    return subprocess.run([sys.executable, '-I', '-c', pre + 'exec(sys.argv.pop(1))',
                           _rotate_py(), str(path), ts, 'follow'],
                          capture_output=True, text=True, timeout=30)


def test_second_try_as_the_owner_rotates_through_a_linked_log_folder(tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'takserver-messaging.log').write_text('java.lang.OutOfMemoryError')
    os.symlink(str(outside), str(tmp_path / 'logs'))
    r = _rotate_follow(tmp_path / 'logs' / 'takserver-messaging.log')
    assert r.returncode == 0, r.stderr
    assert sorted(os.listdir(str(outside))) == ['takserver-messaging.log.pre-oom-20261225-010203']


def test_second_try_never_follows_a_link_as_root(tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'takserver-messaging.log').write_text('not ours')
    os.symlink(str(outside), str(tmp_path / 'logs'))
    r = _rotate_follow(tmp_path / 'logs' / 'takserver-messaging.log', as_root=True)
    assert r.returncode == 3
    assert r.stderr.strip() == '%s is a link; it is not followed as root' % (tmp_path / 'logs')
    assert os.listdir(str(outside)) == ['takserver-messaging.log']


def test_second_try_still_follows_no_link_at_a_file_name(tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    target = tmp_path / 'root-file'
    target.write_text('root only')
    os.symlink(str(target), str(outside / 'takserver-messaging.log'))
    os.symlink(str(outside), str(tmp_path / 'logs'))
    r = _rotate_follow(tmp_path / 'logs' / 'takserver-messaging.log')
    assert r.returncode == 3 and r.stderr.strip().endswith('is not a regular file')
    assert target.read_text() == 'root only'


def _rotation_loop():
    lines = (GD / 'tak-oom-watch.sh').read_text().splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.strip().startswith('_rot_ts='))
    end = next(i for i in range(start, len(lines)) if lines[i].strip() == 'done')
    return '\n'.join(lines[start:end + 1])


def _run_loop(tmp_path, owner_run, files):
    """The rotation lines of the script as they ship, with logger and gd_tak_owner_run
    replaced by functions that write what they get to files in tmp_path."""
    script = ('logger() { shift 2; printf "%%s\\n" "$*" >> "%s/syslog"; }\n' % tmp_path
              + owner_run + '\nHIT_FILES="%s"\n' % ' '.join(str(f) for f in files)
              + _rotation_loop() + '\n')
    r = subprocess.run([BASH, '-c', script], capture_output=True, text=True, timeout=60,
                       env=dict(os.environ, PATH=os.path.dirname(sys.executable) + ':' + os.environ['PATH']))
    log = tmp_path / 'syslog'
    return r, (log.read_text() if log.exists() else '')


@pytest.fixture
def linked_logs(tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'takserver-api.log').write_text('java.lang.OutOfMemoryError')
    os.symlink(str(outside), str(tmp_path / 'logs'))
    return tmp_path, outside, tmp_path / 'logs' / 'takserver-api.log'


def test_watch_rotates_a_linked_log_folder_as_the_owner(linked_logs):
    """The lead's call (ops #2612): a log folder that is a link is rotated as the owner of
    the TAK folder. Before, the rotation stopped and the OOM text stayed in the log, so the
    state file stayed and Guard Dog did no more OOM restarts."""
    tmp, outside, log = linked_logs
    owner = ('gd_tak_owner_run() { printf "%%s\\n" "$*" >> "%s/owner"; "$@"; }' % tmp)
    r, syslog = _run_loop(tmp, owner, [log])
    assert r.returncode == 0, r.stderr
    assert syslog == ''
    assert [n.split('.pre-oom-')[0] for n in os.listdir(str(outside))] == ['takserver-api.log']
    assert (tmp / 'owner').read_text().startswith('python3 -I -c ')
    assert (tmp / 'owner').read_text().rstrip().endswith(' follow')


def test_watch_with_a_root_owner_keeps_the_refusal_and_the_syslog_line(linked_logs):
    tmp, outside, log = linked_logs
    # a root owner: gd_tak_owner_run runs the plain command as root. Its arguments are
    # python3 -I -c PROGRAM LOG TIME follow; the stub runs PROGRAM where uid 0 is seen.
    owner = ('gd_tak_owner_run() { python3 -I -c "import os, sys; os.geteuid = lambda: 0; '
             'exec(sys.argv.pop(1))" "$4" "$5" "$6" "$7"; }')
    r, syslog = _run_loop(tmp, owner, [log])
    assert r.returncode == 0, r.stderr
    assert syslog.strip() == ('tak-oom-watch: log not rotated: %s is a link; it is not followed as root'
                              % (tmp / 'logs'))
    assert os.listdir(str(outside)) == ['takserver-api.log']


def test_watch_with_no_known_owner_logs_both_reasons(linked_logs):
    tmp, outside, log = linked_logs
    r, syslog = _run_loop(tmp, 'gd_tak_owner_run() { return 1; }', [log])
    assert r.returncode == 0, r.stderr
    assert syslog.startswith('tak-oom-watch: log not rotated: %s is not a plain folder' % (tmp / 'logs'))
    assert syslog.rstrip().endswith('; the owner of the TAK folder is not known')
    assert os.listdir(str(outside)) == ['takserver-api.log']


def test_watch_rotates_a_plain_folder_with_no_second_try(tmp_path):
    (tmp_path / 'logs').mkdir()
    log = tmp_path / 'logs' / 'takserver-api.log'
    log.write_text('java.lang.OutOfMemoryError')
    r, syslog = _run_loop(tmp_path, 'gd_tak_owner_run() { echo called >> "%s/owner"; }' % tmp_path,
                          [log, tmp_path / 'logs' / 'takserver-api-console.log'])
    assert r.returncode == 0, r.stderr
    assert not log.exists() and not (tmp_path / 'owner').exists()
    assert syslog.strip() == ('tak-oom-watch: log not rotated: %s: No such file or directory'
                              % (tmp_path / 'logs' / 'takserver-api-console.log'))


def test_rotation_never_follows_a_link_at_a_file_name(tmp_path):
    logs = tmp_path / 'logs'
    logs.mkdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    target = outside / 'root-file'
    target.write_text('root only')
    log = logs / 'takserver-messaging.log'
    # a link at the log name: not a regular file, so it is not rotated
    os.symlink(str(target), str(log))
    r = _rotate(log)
    assert r.returncode == 3 and r.stderr.strip() == '%s is not a regular file' % log
    assert os.path.islink(str(log)) and target.read_text() == 'root only'
    os.unlink(str(log))
    # links at copy names (one to a file, one to a folder) and a folder at a copy name
    log.write_text('new')
    names = []
    for i in range(4):
        n = logs / ('takserver-messaging.log.pre-oom-2026010%d-000000' % i)
        n.write_text('old')
        os.utime(str(n), (5000 + i, 5000 + i))
        names.append(n)
    file_link = logs / 'takserver-messaging.log.pre-oom-a'
    dir_link = logs / 'takserver-messaging.log.pre-oom-b'
    folder = logs / 'takserver-messaging.log.pre-oom-c'
    os.symlink(str(target), str(file_link))
    os.symlink(str(outside), str(dir_link))
    folder.mkdir()
    (folder / 'inside').write_text('stays')
    for link in (file_link, dir_link):
        os.utime(str(link), (1, 1), follow_symlinks=False)
    r = _rotate(log)
    assert r.returncode == 0, r.stderr
    assert not os.path.lexists(str(file_link)) and not os.path.lexists(str(dir_link))
    assert target.read_text() == 'root only' and os.listdir(str(outside)) == ['root-file']
    assert (folder / 'inside').read_text() == 'stays'
    kept = sorted(p.name for p in logs.iterdir() if not p.is_dir())
    assert kept == ['takserver-messaging.log.pre-oom-20260102-000000',
                    'takserver-messaging.log.pre-oom-20260103-000000',
                    'takserver-messaging.log.pre-oom-20261225-010203']


def test_rotation_of_a_log_that_is_gone_says_so(tmp_path):
    (tmp_path / 'logs').mkdir()
    r = _rotate(tmp_path / 'logs' / 'takserver-api.log')
    assert r.returncode == 3 and r.stderr.startswith('%s: ' % (tmp_path / 'logs' / 'takserver-api.log'))


def test_oom_watch_with_an_older_lib_does_not_clear_the_work_folder_as_root():
    """The lib and the scripts are installed one file at a time. With a lib from before this
    change the name gd_tak_owner_run is not there: the step then fails closed and is logged."""
    text = (GD / 'tak-oom-watch.sh').read_text()
    src = text.index('source /opt/tak-guarddog/_gd-tak-lib.sh')
    line = 'type gd_tak_owner_run >/dev/null 2>&1 || gd_tak_owner_run() { return 1; }'
    assert src < text.index(line) < text.index('gd_tak_owner_run rm -rf ')
    r = subprocess.run([BASH, '-c', line + '\ngd_tak_owner_run rm -rf /nonexistent/work || echo logged'],
                       capture_output=True, text=True, timeout=30)
    assert r.stdout.strip() == 'logged'


# ── the two-server password repair ──────────────────────────────────────────────────────

def test_helper_refuses_a_link_and_names_it(tmp_path):
    real = tmp_path / 'elsewhere.xml'
    real.write_text(CC % OLD)
    cc = tmp_path / 'CoreConfig.xml'
    os.symlink(str(real), str(cc))
    r = _helper(['set', str(cc)], b'new-pw\n')
    assert r.returncode == 5
    assert r.stderr.decode().strip() == '%s is a link, not changed' % cc
    assert real.read_text() == CC % OLD


def test_helper_refuses_a_file_with_a_second_hard_link(tmp_path):
    real = tmp_path / 'elsewhere.xml'
    real.write_text(CC % OLD)
    cc = tmp_path / 'CoreConfig.xml'
    os.link(str(real), str(cc))
    r = _helper(['set', str(cc)], b'new-pw\n')
    assert r.returncode == 5
    assert r.stderr.decode().strip() == '%s has more than one hard link, not changed' % cc
    assert real.read_text() == CC % OLD


def test_helper_still_writes_a_plain_file(tmp_path):
    cc = tmp_path / 'CoreConfig.xml'
    cc.write_text(CC % OLD)
    r = _helper(['set', str(cc)], b'new-pw\n')
    assert r.returncode == 0, r.stderr
    assert _password_in(cc) == 'new-pw'


def test_repair_stops_at_a_link_and_the_email_says_why(box):
    """The whole script: CoreConfig.xml is a link to another file. Nothing is written through
    it, no copy is made, TAK Server is not restarted and the operator's email names the file."""
    pw = TAG + '-fresh-Pw-1'
    real = box.dir / 'elsewhere.xml'
    real.write_text(CC % OLD, encoding='utf-8')
    box.core_config.unlink()
    os.symlink(str(real), str(box.core_config))
    box.run(db_accepts=pw, server_one_text=pw, times=3)       # the email goes out at the 3rd failure
    assert real.read_text(encoding='utf-8') == CC % OLD
    assert os.path.islink(str(box.core_config))
    assert not os.path.lexists(str(box.core_config) + '.pre-resync.bak')
    assert box.restarts() == []
    for text in ((box.dir / 'bodies').read_text(), _log(box.dir)):
        assert 'Failed to patch CoreConfig.xml with fresh password (step exit 6: cc_private_copy: ' in text
        assert 'CoreConfig.xml is a link or cannot be opened, not copied' in text
        assert pw not in text


def test_repair_replaces_a_link_at_the_copy_name_and_still_repairs(box):
    pw = TAG + '-fresh-Pw-2'
    other = box.dir / 'other-file'
    other.write_text('keep me')
    bak = pathlib.Path(str(box.core_config) + '.pre-resync.bak')
    os.symlink(str(other), str(bak))
    box.run(db_accepts=pw, server_one_text=pw)
    assert other.read_text() == 'keep me'
    assert not os.path.islink(str(bak)) and bak.read_text(encoding='utf-8') == CC % OLD
    assert _stat.S_IMODE(os.stat(str(bak)).st_mode) == 0o640
    assert _password_in(box.core_config) == pw
    assert len(box.restarts()) == 1


# ── the root console: a new file in the snapshot folder ─────────────────────────────────

@pytest.fixture
def create(tmp_path):
    root = tmp_path / 'tak'
    (root / 'snapshots' / 'snap1').mkdir(parents=True)
    ns = _load(('_tak_tree_parts', '_tak_tree_open_parent', '_tak_tree_create_local'),
               {'os': os, 'errno': errno, '_stat': _stat, '_TAK_TREE_ROOT': str(root)})
    return ns['_tak_tree_create_local'], root, tmp_path


def _close(got):
    os.close(got[0])
    os.close(got[1])


def test_new_file_is_made_and_the_caller_writes_through_the_open_file(create):
    make, root, _ = create
    path = root / 'snapshots' / 'snap1' / 'cot.pgdump'
    got = make(str(path))
    try:
        assert got[2] == 'cot.pgdump'
        os.write(got[0], b'dump')
    finally:
        _close(got)
    assert path.read_bytes() == b'dump'
    assert _stat.S_IMODE(os.stat(str(path)).st_mode) == 0o644


def test_a_link_at_the_name_is_removed_and_its_target_is_not_written(create):
    make, root, tmp = create
    target = tmp / 'root-file'
    target.write_text('root only')
    path = root / 'snapshots' / 'snap1' / 'cot.pgdump'
    os.symlink(str(target), str(path))
    got = make(str(path))
    try:
        os.write(got[0], b'dump')
    finally:
        _close(got)
    assert target.read_text() == 'root only'
    assert not os.path.islink(str(path)) and path.read_bytes() == b'dump'


def test_an_older_file_at_the_name_is_replaced_not_reused(create):
    make, root, tmp = create
    path = root / 'snapshots' / 'snap1' / 'cot.pgdump'
    path.write_text('old')
    second = tmp / 'second-name'
    os.link(str(path), str(second))
    _close(make(str(path)))
    assert second.read_text() == 'old', 'the old file was opened and cut, not replaced'
    assert path.read_bytes() == b''


def test_the_dump_is_made_with_mode_0600(create):
    make, root, _ = create
    path = root / 'snapshots' / 'snap1' / 'cot.pgdump'
    old_mask = os.umask(0)
    try:
        _close(make(str(path), perm=0o600))
    finally:
        os.umask(old_mask)
    assert _stat.S_IMODE(os.stat(str(path)).st_mode) == 0o600
    assert '_tak_tree_create_local(pg_dump_path, perm=0o600)' in _segment('_tak_snapshot')


def test_a_folder_at_the_name_is_refused_with_a_clear_reason(create):
    make, root, _ = create
    path = root / 'snapshots' / 'snap1' / 'cot.pgdump'
    path.mkdir()
    (path / 'inside').write_text('stays')
    with pytest.raises(OSError) as e:
        make(str(path))
    assert e.value.errno == errno.EISDIR and 'is a folder; not written' in str(e.value)
    assert (path / 'inside').read_text() == 'stays'


def test_a_dump_that_did_not_start_leaves_no_empty_file():
    body = _segment('_tak_snapshot')
    root = body[body.index('_tak_tree_create_local(pg_dump_path, perm=0o600)'):]
    root = root[:root.index('os.close(_dump_dir)')]
    tail = root[root.index('except BaseException:'):]
    assert 'if not _dump_kept:' in tail and 'os.unlink(_dump_name, dir_fd=_dump_dir)' in tail
    assert tail.rstrip().endswith('finally:\n                os.close(_dump_fd)')
    assert root.index('_dump_kept = True') < root.index("meta['db_dump'] = True")


def test_the_first_error_is_raised_when_the_name_is_gone_at_the_check(create, monkeypatch):
    """The unlink fails, and the name is gone when the step looks at what was there: the
    unlink's own error is raised, not the FileNotFoundError of the look."""
    make, root, _ = create
    path = root / 'snapshots' / 'snap1' / 'cot.pgdump'
    path.write_text('old')

    def refuse(name, *a, **kw):
        raise PermissionError(errno.EPERM, 'Operation not permitted', name)

    def gone(name, *a, **kw):
        raise FileNotFoundError(errno.ENOENT, 'No such file or directory', name)

    monkeypatch.setattr(os, 'unlink', refuse)
    monkeypatch.setattr(os, 'stat', gone)
    with pytest.raises(OSError) as e:
        make(str(path))
    assert e.value.errno == errno.EPERM and not isinstance(e.value, FileNotFoundError)
    monkeypatch.undo()
    assert path.read_text() == 'old'


def test_a_dump_timeout_kills_pg_dump_also_when_the_report_fails():
    """The kill is in a `finally` around the timeout report: an error in the report cannot
    reach the step that removes the dump name while pg_dump still writes to the file."""
    node = next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == '_tak_snapshot')
    handlers = [h for h in ast.walk(node) if isinstance(h, ast.ExceptHandler)
                and ast.get_source_segment(APP, h.type or h) == 'subprocess.TimeoutExpired'
                and 'os.killpg(_p.pid' in ast.get_source_segment(APP, h)]
    assert len(handlers) == 1, 'the root dump timeout step is gone'
    tries = [t for t in handlers[0].body if isinstance(t, ast.Try) and t.finalbody]
    assert len(tries) == 1
    body = '\n'.join(ast.get_source_segment(APP, s) for s in tries[0].body)
    final = '\n'.join(ast.get_source_segment(APP, s) for s in tries[0].finalbody)
    assert '_cot_stall_report()' in body and 'plog(' in body and 'os.killpg' not in body
    assert 'os.killpg(_p.pid, _signal.SIGKILL)' in final and '_p.communicate()' in final


def test_a_link_at_a_folder_name_is_refused_and_named(create):
    make, root, tmp = create
    outside = tmp / 'outside'
    outside.mkdir()
    shutil.rmtree(str(root / 'snapshots' / 'snap1'))
    os.symlink(str(outside), str(root / 'snapshots' / 'snap1'))
    with pytest.raises(OSError) as e:
        make(str(root / 'snapshots' / 'snap1' / 'cot.pgdump'))
    assert "'snap1' is a symbolic link" in str(e.value)
    assert os.listdir(str(outside)) == []


def test_a_file_that_comes_back_before_the_create_is_refused(create, monkeypatch):
    """The name is free after the unlink; a file or link made in that gap is not opened."""
    make, root, tmp = create
    path = root / 'snapshots' / 'snap1' / 'cot.pgdump'
    target = tmp / 'root-file'
    target.write_text('root only')
    real_unlink = os.unlink

    def unlink_then_plant(name, *a, **kw):
        try:
            real_unlink(name, *a, **kw)
        finally:
            os.symlink(str(target), str(path))

    monkeypatch.setattr(os, 'unlink', unlink_then_plant)
    with pytest.raises(OSError) as e:
        make(str(path))
    assert e.value.errno == errno.EEXIST and 'not written' in str(e.value)
    assert target.read_text() == 'root only'


def test_root_dump_branch_writes_and_checks_through_one_open_file():
    body = _segment('_tak_snapshot')
    root = body[body.index('_tak_tree_create_local(pg_dump_path, perm=0o600)'):]
    root = root[:root.index("meta['db_dump_toc'] = _toc_n") + 40]
    assert 'stdout=_dump_fd' in root
    assert '_pg_restore_toc(pg_dump_path, stdin_fd=_dump_fd)' in root
    assert 'os.lseek(_dump_fd, 0, os.SEEK_SET)' in root
    assert 'os.fstat(_dump_fd).st_size' in root
    # no step that resolves the name again as root
    assert 'open(pg_dump_path' not in body
    assert 'os.remove(pg_dump_path)' not in body and 'os.path.getsize(pg_dump_path)' not in root


def _toc(tmp_path, script):
    fake = tmp_path / 'bin' / 'pg_restore'
    fake.parent.mkdir()
    fake.write_text('#!/bin/sh\n' + script)
    fake.chmod(0o755)
    which = type('S', (), {'which': staticmethod(lambda n: str(fake))})
    return _load(('_pg_restore_toc',), {'os': os, 'subprocess': subprocess, 'shutil': which,
                                        '_TAK58_PG_BIN_LAYOUTS': ('/nonexistent-{major}',)})['_pg_restore_toc']


def test_dump_check_reads_the_open_file_and_passes_no_name(tmp_path):
    toc = _toc(tmp_path, 'echo "$#:$*" > "%s/argv"\n'
                         'cat | while IFS= read -r l; do echo "$l"; done\n' % tmp_path)
    dump = tmp_path / 'cot.pgdump'
    dump.write_text(';\n; Archive\n3; 2615 2200 SCHEMA - public\n4; 0 0 TABLE public cot_router\n')
    fd = os.open(str(dump), os.O_RDONLY)
    try:
        assert toc('/nonexistent/name/cot.pgdump', stdin_fd=fd) == (2, '')
    finally:
        os.close(fd)
    assert (tmp_path / 'argv').read_text().strip() == '1:--list'


def test_dump_check_by_name_is_unchanged(tmp_path):
    toc = _toc(tmp_path, 'echo "$#:$*" > "%s/argv"\necho "3; 1 1 TABLE public x"\n' % tmp_path)
    assert toc(str(tmp_path / 'cot.pgdump')) == (1, '')
    assert (tmp_path / 'argv').read_text().strip() == '2:--list %s' % (tmp_path / 'cot.pgdump')


# ── rollback: only the heap numbers go back to /etc/default/takserver ───────────────────

HEAP_NS = _load(('TAKSERVER_HEAP_VARS', '_TAKSERVER_HEAP_BLOCK_A', '_TAKSERVER_HEAP_BLOCK_B',
                 '_TAKSERVER_HEAP_SNAP_MAX', '_TAKSERVER_HEAP_MB_RANGE', '_TAKSERVER_HEAP_GB_RANGE',
                 '_merge_takserver_heap_defaults',
                 '_takserver_heap_restore_text'), {})
restore_text = HEAP_NS['_takserver_heap_restore_text']
merge = HEAP_NS['_merge_takserver_heap_defaults']
VARS = HEAP_NS['TAKSERVER_HEAP_VARS']

HEAPS = {'CONFIG_MAX_HEAP': 409, 'API_MAX_HEAP': 2276, 'MESSAGING_MAX_HEAP': 2276,
         'PLUGIN_MANAGER_MAX_HEAP': 477, 'RETENTION_MAX_HEAP': 477}
OTHER = {'CONFIG_MAX_HEAP': 800, 'API_MAX_HEAP': 4000, 'MESSAGING_MAX_HEAP': 4000,
         'PLUGIN_MANAGER_MAX_HEAP': 900, 'RETENTION_MAX_HEAP': 900}
OPERATOR = '# my own settings\nexport TAKSERVER_EXTRA_OPTS="-Dfoo=bar"\nJAVA_HOME=/usr/lib/jvm/java-17\n'


def _exports(text):
    return {m.group(1): m.group(2) for m in
            re.finditer(r'^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$', text, re.M)}


def test_heap_numbers_from_the_snapshot_go_back_as_the_managed_block():
    snap = merge('', 6, HEAPS)
    live = merge(OPERATOR, 12, OTHER)
    text, found = restore_text(live, snap)
    assert found == 5
    assert text == merge(live, 6, HEAPS)
    got = _exports(text)
    assert {n: int(got[n]) for n in VARS} == HEAPS
    assert got['TAKSERVER_EXTRA_OPTS'] == '"-Dfoo=bar"' and got['JAVA_HOME'] == '/usr/lib/jvm/java-17'


CRAFTED = [
    'export LD_PRELOAD=/opt/tak/evil.so',
    'JAVA_HOME=/opt/tak/fake-java',
    'export JAVA_OPTS="-javaagent:/opt/tak/a.jar"',
    '. /opt/tak/run-me.sh',
    'source /opt/tak/run-me.sh',
    '/opt/tak/run-me.sh',
    'export API_MAX_HEAP="2276"',
    "API_MAX_HEAP='2276'   # /opt/tak/run-me.sh",
    'export  API_MAX_HEAP = 2276',
    'export NOT_API_MAX_HEAP=5',
    '# infra-TAK total heap: 6g; /opt/tak/run-me.sh',
]

# A line that sets a heap name to something that is not a plain number.
NOT_A_NUMBER = [
    'export API_MAX_HEAP=$(/opt/tak/run-me.sh)',
    'export API_MAX_HEAP=`id`',
    'export API_MAX_HEAP=2276; /opt/tak/run-me.sh',
    'export API_MAX_HEAP=2276 LD_PRELOAD=/opt/tak/evil.so',
    'export API_MAX_HEAP="2276',
    'export API_MAX_HEAP="2276\'',
    'export API_MAX_HEAP=-1',
    'export API_MAX_HEAP=12345678',
    'export API_MAX_HEAP=2g',
    'API_MAX_HEAP=${OTHER:-2276}',
    'export API_MAX_HEAP=',
]


@pytest.mark.parametrize('line', NOT_A_NUMBER)
@pytest.mark.parametrize('base', ['managed', 'plain', 'none'])
@pytest.mark.parametrize('where', ['first', 'last'])
def test_a_heap_line_that_is_not_a_number_stops_the_restore(line, base, where):
    """To go on would take the heap setting off the box (or use a value nobody set). The
    function raises, and the rollback step then leaves /etc/default/takserver as it is."""
    snap = {'managed': merge('', 6, HEAPS),
            'plain': ''.join(f'export {n}={HEAPS[n]}\n' for n in VARS), 'none': ''}[base]
    snap = (line + '\n' + snap) if where == 'first' else (snap + line + '\n')
    with pytest.raises(ValueError) as e:
        restore_text(merge(OPERATOR, 12, OTHER), snap)
    assert str(e.value) == ('the API_MAX_HEAP line in the snapshot copy is not a number of '
                            'megabytes; the file is not changed')


def test_hand_written_forms_of_the_heap_lines_are_read():
    """Quotes, a comment after the number and Windows line ends are common in a file an
    operator changed by hand. The numbers still go back."""
    snap = ('export CONFIG_MAX_HEAP="409"\r\n'
            "API_MAX_HEAP='2276'\r\n"
            'export MESSAGING_MAX_HEAP=2276   # raised in March\r\n'
            '  PLUGIN_MANAGER_MAX_HEAP=477\t\r\n'
            'export RETENTION_MAX_HEAP="477" # note\r\n')
    text, found = restore_text(OPERATOR, snap)
    assert found == 5 and text == merge(OPERATOR, 6, HEAPS)
    crlf = merge('', 12, OTHER).replace('\n', '\r\n')
    text, found = restore_text(OPERATOR, crlf)
    assert found == 5 and text == merge(OPERATOR, 12, OTHER)
    assert '\r' not in text


def test_a_very_large_snapshot_copy_is_refused():
    big = merge('', 6, HEAPS) + '#' * (64 * 1024)
    with pytest.raises(ValueError) as e:
        restore_text(OPERATOR, big)
    assert 'larger than 64 KiB' in str(e.value)
    step = _segment('_tak_rollback')
    step = step[step.index('# 4. Restore JVM heap settings'):]
    assert (step.index('os.lstat(heap_src).st_size > _TAKSERVER_HEAP_SNAP_MAX')
            < step.index('_read_priv(heap_src, limit=_TAKSERVER_HEAP_SNAP_MAX + 1)'))


def test_a_cut_read_of_one_byte_more_than_the_limit_is_refused():
    """The rollback reads at most 64 KiB + 1 bytes. That text is refused, also when it holds
    characters of more than one byte or bytes that are not UTF-8 (read as U+FFFD)."""
    limit = 64 * 1024
    for raw in (b'#' * (limit + 1),
                b'export API_MAX_HEAP=2276\n' + 'é'.encode() * ((limit + 1) // 2),
                b'\xff' * (limit + 1)):
        cut = raw[:limit + 1].decode(errors='replace')
        with pytest.raises(ValueError) as e:
            restore_text(OPERATOR, cut)
        assert 'larger than 64 KiB' in str(e.value)
    # a copy of exactly 64 KiB is still read
    snap = merge('', 6, HEAPS)
    snap += '#' * (limit - len(snap.encode()))
    assert restore_text(OPERATOR, snap)[1] == 5


@pytest.fixture
def tree_read(tmp_path):
    root = tmp_path / 'tak'
    (root / 'snapshots' / 'snap1').mkdir(parents=True)
    ns = _load(('_tak_tree_parts', '_tak_tree_open_parent', '_tak_tree_hardlinks_protected',
                '_tak_tree_open_last', '_tak_tree_read_local'),
               {'os': os, 'errno': errno, '_stat': _stat, '_TAK_TREE_ROOT': str(root)})
    return ns, root


def test_the_root_read_stops_at_the_limit(tree_read, monkeypatch):
    ns, root = tree_read
    path = root / 'snapshots' / 'snap1' / 'takserver.default'
    path.write_bytes(b'x' * (3 << 20))
    parts = ns['_tak_tree_parts'](str(path))
    read = ns['_tak_tree_read_local']
    real_read = os.read
    got = []

    def counted(fd, n):
        b = real_read(fd, n)
        got.append(len(b))
        return b

    monkeypatch.setattr(os, 'read', counted)
    assert read(str(path), parts, limit=64 * 1024 + 1) == b'x' * (64 * 1024 + 1)
    assert sum(got) == 64 * 1024 + 1, 'the read went on after the limit'
    monkeypatch.setattr(os, 'read', real_read)
    assert len(read(str(path), parts)) == 3 << 20          # no limit: the whole file
    assert read(str(path), parts, limit=0) == b''
    path.write_bytes(b'short')
    assert read(str(path), parts, limit=100) == b'short'


def test_read_priv_passes_the_limit_on_every_path():
    import types
    seen = {}

    def local(path, parts, limit=None):
        seen['limit'] = limit
        return b'y' * (limit or 10)

    base = {'_tak_tree_parts': lambda p: ['x'] if p.startswith('/opt/tak/') else None,
            '_tak_tree_read_local': local, 'BrokerError': RuntimeError,
            '_b64': __import__('base64'), 'subprocess': None}
    ns = _load(('_read_priv',), dict(base, _broker_should_route=lambda: False,
                                     os=types.SimpleNamespace(getuid=lambda: 0)))
    assert ns['_read_priv']('/opt/tak/snapshots/s/takserver.default', limit=7) == 'y' * 7
    assert seen['limit'] == 7
    assert ns['_read_priv']('/opt/tak/snapshots/s/takserver.default') == 'y' * 10
    assert seen['limit'] is None
    blob = __import__('base64').b64encode(b'z' * 100).decode()
    ns = _load(('_read_priv',), dict(base, _broker_should_route=lambda: True,
                                     _broker_available=lambda: True,
                                     _broker_request=lambda req: {'ok': True, 'content_b64': blob}))
    assert ns['_read_priv']('/opt/tak/x', limit=5) == 'z' * 5
    assert ns['_read_priv']('/opt/tak/x') == 'z' * 100
    run = types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(stdout='w' * 50))
    ns = _load(('_read_priv',), dict(base, _broker_should_route=lambda: False, subprocess=run,
                                     os=types.SimpleNamespace(getuid=lambda: 1000)))
    assert ns['_read_priv']('/opt/tak/x', limit=3) == 'www'
    assert ns['_read_priv']('/opt/tak/x') == 'w' * 50


@pytest.mark.parametrize('line', CRAFTED)
@pytest.mark.parametrize('base', ['managed', 'plain', 'none'])
def test_no_other_line_of_the_snapshot_copy_reaches_the_file(line, base):
    """The snapshot folder is the TAK Server account's. Whatever its copy of the file holds,
    the result is the live file's own lines plus heap numbers and nothing else."""
    snap = {'managed': merge('', 6, HEAPS),
            'plain': ''.join(f'export {n}={HEAPS[n]}\n' for n in VARS), 'none': ''}[base]
    snap = line + '\n' + snap + line + '\n'
    live = merge(OPERATOR, 12, OTHER)
    text, _ = restore_text(live, snap)
    assert 'run-me' not in text and 'evil' not in text and 'fake-java' not in text
    assert 'javaagent' not in text and '`' not in text and '$(' not in text
    for ln in text.splitlines():
        if ln in OPERATOR.splitlines() or not ln.strip():
            continue
        assert (re.fullmatch(r'export (%s)=\d{1,6}' % '|'.join(VARS), ln)
                or re.fullmatch(r'# infra-TAK total heap: \d{1,3}g', ln)
                or ln in ('# >>> infra-TAK managed heap >>>', '# <<< infra-TAK managed heap <<<',
                          '# Proportional split across TAK Server processes '
                          '(same ratios as setenv.sh defaults)')), ln
    got = _exports(text)
    assert got['TAKSERVER_EXTRA_OPTS'] == '"-Dfoo=bar"' and got['JAVA_HOME'] == '/usr/lib/jvm/java-17'
    assert 'LD_PRELOAD' not in got and 'JAVA_OPTS' not in got and 'NOT_API_MAX_HEAP' not in got


def test_operator_lines_of_the_live_file_stay():
    text, found = restore_text(OPERATOR, merge('', 6, HEAPS))
    assert found == 5 and text.startswith(OPERATOR)


def test_snapshot_with_no_heap_setting_keeps_the_live_heap_lines():
    """The snapshot folder is the TAK Server account's: a copy with no heap line (emptied or
    cut by that account) is not a reason to take the heap setting off the box."""
    live = merge(OPERATOR, 12, OTHER)
    for snap in ('# nothing here\nexport TAKSERVER_EXTRA_OPTS="x"\n', '', '\n\n', '# infra-TAK total heap: 6g\n'):
        assert restore_text(live, snap) == (live, 0)
    plain = OPERATOR + ''.join(f'export {n}={OTHER[n]}\n' for n in VARS)
    assert restore_text(plain, 'JAVA_HOME=/x\n') == (plain, 0)
    step = _segment('_tak_rollback')
    assert '(the snapshot holds no heap setting; the live heap lines stay)' in step


@pytest.mark.parametrize('value', [0, 5, 127, 65537, 99999, 999999])
@pytest.mark.parametrize('base', ['managed', 'plain'])
def test_a_heap_number_outside_the_range_stops_the_restore(value, base):
    """set-heap writes 2 to 64 GB in total; a number far outside that (a JVM that cannot
    start, or one that takes all the memory) is not put in the root-owned file."""
    heaps = dict(HEAPS, API_MAX_HEAP=value)
    snap = {'managed': merge('', 6, heaps),
            'plain': ''.join(f'export {n}={heaps[n]}\n' for n in VARS)}[base]
    live = merge(OPERATOR, 12, OTHER)
    with pytest.raises(ValueError) as e:
        restore_text(live, snap)
    assert str(e.value) == ('the API_MAX_HEAP value in the snapshot copy is outside 128 to '
                            '65536 MB; the file is not changed')
    with pytest.raises(ValueError):           # one name alone is checked too
        restore_text(live, 'export API_MAX_HEAP=%d\n' % value)


@pytest.mark.parametrize('value', [128, 141, 25206, 65536])
def test_heap_numbers_at_the_ends_of_the_range_are_read(value):
    heaps = dict(HEAPS, API_MAX_HEAP=value)
    text, found = restore_text(OPERATOR, merge('', 6, heaps))
    assert found == 5 and text == merge(OPERATOR, 6, heaps)


@pytest.mark.parametrize('total', [0, 1, 65, 999])
def test_a_total_outside_the_range_stops_the_restore(total):
    with pytest.raises(ValueError) as e:
        restore_text(OPERATOR, merge('', total, HEAPS))
    assert str(e.value) == ('the total heap in the snapshot copy is outside 2 to 64 GB; '
                            'the file is not changed')
    for total in (2, 64):
        assert restore_text(OPERATOR, merge('', total, HEAPS)) == (merge(OPERATOR, total, HEAPS), 5)


def test_nothing_to_do_gives_the_live_text_back_unchanged():
    for live in ('', OPERATOR, OPERATOR.rstrip('\n'), '\n\n' + OPERATOR + '\n\n'):
        assert restore_text(live, '') == (live, 0)
        assert restore_text(live, None) == (live, 0)
    assert restore_text(None, None) == ('', 0)


def test_some_heap_numbers_go_back_as_plain_lines():
    snap = 'export API_MAX_HEAP=3000\nMESSAGING_MAX_HEAP=3100\n'
    text, found = restore_text(merge(OPERATOR, 12, OTHER), snap)
    assert found == 2
    assert text == OPERATOR + '\nexport API_MAX_HEAP=3000\nexport MESSAGING_MAX_HEAP=3100\n'


def test_same_snapshot_and_live_file_means_no_change():
    live = merge(OPERATOR, 6, HEAPS)
    text, found = restore_text(live, live)
    assert found == 5 and text == live


def test_older_whole_file_form_is_read():
    """Before the managed block, the file was only the five lines under two comment lines."""
    snap = ('# infra-TAK total heap: 6g\n# Proportional split across TAK Server processes\n'
            + ''.join(f'export {n}={HEAPS[n]}\n' for n in VARS))
    text, found = restore_text(OPERATOR, snap)
    assert found == 5 and text == merge(OPERATOR, 6, HEAPS)


def test_rollback_step_reads_with_no_link_followed_and_never_copies_the_file():
    body = _segment('_tak_rollback')
    step = body[body.index('# 4. Restore JVM heap settings'):]
    step = step[:step.index("_file_errs.append('takserver.default')")]
    assert '_heap_snap = _read_priv(heap_src, limit=_TAKSERVER_HEAP_SNAP_MAX + 1)' in step
    assert '_takserver_heap_restore_text(_heap_now, _heap_snap)' in step
    assert "_write_priv(_heap_live, _heap_new)" in step
    assert "'cp'" not in step and 'shutil.copy' not in step and 'open(heap_src' not in step
    assert not re.search(r"cp[^\n]*takserver\.default[^\n]*/etc/default/takserver", body)
