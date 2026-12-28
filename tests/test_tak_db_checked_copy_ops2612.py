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
"""ops #2612 part 3: TAK Server folder, the database scripts.

upgrade-db.sh, takserver-setup-db.sh and the Federation Hub's scripts/db/configure.sh run as
root, but the package installs them (and their folder) owned by `tak`. Root no longer runs them
in place. broker/tak_checked_run.py walks to the folder without following a link a non-root
account can change, compares every file the package put there with the package database, copies
the files it read into a root-only stage and runs the script through a private mount namespace.
Without a namespace it stops the TAK service and the processes that belong to it (not every
process of the account: ops #2775), checks again in place and says that it used the weaker method.

The namespace and the mounts need Linux and root, so here they are stand-ins; the rest is real.
"""

import ast
import hashlib
import importlib.util
import os
import pathlib
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
RUNNER = REPO / 'broker' / 'tak_checked_run.py'
BROKER = REPO / 'broker' / 'takwerx_broker.py'

pytestmark = pytest.mark.skipif(os.name != 'posix', reason='POSIX file calls and shell')


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


R = _load(RUNNER, 'tak_checked_run_ops2612')


def _func(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


def _assign(name):
    for n in TREE.body:
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


def _md5(b):
    return ('md5', hashlib.md5(b).hexdigest())


SCRIPT = b'#!/bin/sh\necho "migrating with $(cat setup.sql)"\n'
SQL = b'CREATE TABLE x;\n'


def _no_shared_folder_on_the_way(path):
    """True when no folder from / to `path` can be written by a group or by others."""
    p = pathlib.Path(path).resolve()
    return all(not os.stat(d).st_mode & 0o022 for d in [p, *p.parents])


@pytest.fixture
def base(tmp_path):
    """A folder with no shared folder on the way. On Linux the temp folder is under /tmp
    (mode 1777), which the fallback refuses on purpose, so the home folder is used there."""
    if _no_shared_folder_on_the_way(tmp_path):
        yield tmp_path
        return
    try:
        d = tempfile.mkdtemp(prefix='.ops2612-test-', dir=str(pathlib.Path.home()))
    except OSError:
        yield tmp_path
        return
    try:
        yield pathlib.Path(d).resolve()
    finally:
        for root, dirs, files in os.walk(d):
            for n in dirs + files:
                p = os.path.join(root, n)
                if not os.path.islink(p):
                    os.chmod(p, 0o700)
        shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def box(base, monkeypatch):
    """A stand-in db-utils folder, its package digests and a stage root."""
    tmp_path = base
    folder = tmp_path / 'opt' / 'tak' / 'db-utils'
    folder.mkdir(parents=True)
    (folder / 'run.sh').write_bytes(SCRIPT)
    (folder / 'run.sh').chmod(0o544)
    (folder / 'setup.sql').write_bytes(SQL)
    (folder / 'notes.txt').write_bytes(b'not from the package\n')
    digests = {'run.sh': _md5(SCRIPT), 'setup.sql': _md5(SQL)}
    monkeypatch.setattr(R, 'STAGE_ROOT', str(tmp_path / 'stage'))
    monkeypatch.setattr(R, 'JOBS', {'job': (str(folder), 'run.sh', 'sh', ('takserver',))})
    monkeypatch.setattr(R, 'package_digests', lambda f, s: dict(digests))
    return folder, digests


# --- package database parsing ------------------------------------------------------------------

def test_dpkg_owner_lines_are_parsed_and_odd_names_are_dropped():
    p = '/opt/tak/db-utils/upgrade-db.sh'
    out = (f'takserver: {p}\n'
           f'takserver-core, takserver-database: {p}\n'
           'takserver: /opt/tak/db-utils/other.sh\n'
           f'$(touch x): {p}\n'
           'dpkg-query: no path found matching pattern\n')
    assert R.parse_dpkg_owners(out, p) == ['takserver', 'takserver-core', 'takserver-database']


def test_md5sums_keeps_only_the_files_directly_in_the_folder():
    good = 'a' * 32
    text = (f'{good}  opt/tak/db-utils/upgrade-db.sh\n'
            f'{"b" * 32}  opt/tak/db-utils/sub/deeper.sql\n'
            f'{"c" * 32}  opt/tak/CoreConfig.example.xml\n'
            f'nothex{"0" * 26}  opt/tak/db-utils/bad.sh\n')
    assert R.parse_md5sums(text, '/opt/tak/db-utils') == {'upgrade-db.sh': ('md5', good)}


def test_rpm_digests_name_the_algorithm_by_length_and_skip_folders():
    s256 = 'd' * 64
    text = (f'/opt/tak/db-utils\t\n'
            f'/opt/tak/db-utils/upgrade-db.sh\t{s256}\n'
            f'/opt/tak/db-utils/old.sh\t{"e" * 32}\n'
            f'/opt/tak/db-utils/sub/x.sql\t{s256}\n'
            f'/opt/tak/db-utils/link\t\n')
    assert R.parse_rpm_digests(text, '/opt/tak/db-utils') == {
        'upgrade-db.sh': ('sha256', s256), 'old.sh': ('md5', 'e' * 32)}


def test_a_script_no_package_lists_is_refused(tmp_path, monkeypatch):
    info = tmp_path / 'info'
    info.mkdir()
    (info / 'takserver.md5sums').write_text(f'{"a" * 32}  opt/tak/db-utils/other.sh\n')
    monkeypatch.setattr(R, 'DPKG_INFO_DIR', str(info))
    monkeypatch.setattr(R.shutil, 'which', lambda n, path=None: '/usr/bin/' + n)
    monkeypatch.setattr(R, '_run_tool', lambda argv: f'takserver: {argv[-1]}\n')
    with pytest.raises(R.Refused, match='no installed package lists it'):
        R.package_digests('/opt/tak/db-utils', 'upgrade-db.sh')
    (info / 'takserver.md5sums').write_text(f'{"a" * 32}  opt/tak/db-utils/upgrade-db.sh\n')
    assert R.package_digests('/opt/tak/db-utils', 'upgrade-db.sh') == {
        'upgrade-db.sh': ('md5', 'a' * 32)}


def test_no_package_database_at_all_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(R, 'DPKG_INFO_DIR', str(tmp_path / 'none'))
    monkeypatch.setattr(R.shutil, 'which', lambda n, path=None: None)
    with pytest.raises(R.Refused, match='no package database'):
        R.package_digests('/opt/tak/db-utils', 'upgrade-db.sh')


# --- the folder walk ---------------------------------------------------------------------------

def test_walk_finds_the_first_folder_a_non_root_account_owns(box):
    folder, _ = box
    names, top = R.resolve_dir(str(folder))
    real = '/' + '/'.join(names)
    assert os.path.samefile(real, folder)
    if os.geteuid() != 0:
        # a folder the test's account owns is on the way: "top" is at or above it
        assert top is not None and top < len(names)
        first = '/' + '/'.join(names[:top + 1])
        assert not R._trusted(os.stat(first))
        assert all(R._trusted(os.stat('/' + '/'.join(names[:i + 1]))) for i in range(top))


def test_a_link_below_a_non_root_folder_is_refused(box, base):
    if os.geteuid() == 0:
        pytest.skip('every folder here is root-owned when the test runs as root')
    other = base / 'elsewhere'
    other.mkdir()
    (base / 'opt' / 'tak' / 'swap').symlink_to(other)
    with pytest.raises(R.Refused, match='is a link'):
        R.resolve_dir(str(base / 'opt' / 'tak' / 'swap'))


def test_a_missing_folder_and_a_relative_path_are_refused(tmp_path):
    with pytest.raises(R.Refused, match='is missing'):
        R.resolve_dir(str(tmp_path / 'nope'))
    with pytest.raises(R.Refused, match='not an absolute path'):
        R.resolve_dir('opt/tak')


# --- read, compare, copy -----------------------------------------------------------------------

def test_matching_files_are_copied_and_an_unlisted_file_is_not(box, tmp_path):
    folder, digests = box
    names, _ = R.resolve_dir(str(folder))
    dest = tmp_path / 'dest'
    dest.mkdir()
    assert R.check_and_copy(names, str(folder), digests, dest=str(dest)) == 2
    assert (dest / 'run.sh').read_bytes() == SCRIPT and (dest / 'setup.sql').read_bytes() == SQL
    assert not (dest / 'notes.txt').exists()
    assert (dest / 'run.sh').stat().st_mode & 0o777 == 0o755
    assert (dest / 'setup.sql').stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize('change,reason', [
    ('edit', 'md5 differs'),
    ('link', 'is a link'),
    ('gone', 'is missing'),
    ('fifo', 'not a regular file'),
])
def test_a_file_that_is_not_the_package_file_is_refused(box, tmp_path, change, reason):
    folder, digests = box
    target = folder / 'setup.sql'
    if change == 'edit':
        target.write_bytes(SQL + b'DROP TABLE users;\n')
    elif change == 'link':
        other = tmp_path / 'mine.sql'
        other.write_bytes(SQL)                     # the same bytes: a link is refused anyway
        target.unlink()
        target.symlink_to(other)
    elif change == 'gone':
        target.unlink()
    else:
        target.unlink()
        os.mkfifo(target)
    names, _ = R.resolve_dir(str(folder))
    with pytest.raises(R.Refused, match=reason) as e:
        R.check_and_copy(names, str(folder), digests, dest=None)
    assert 'setup.sql' in str(e.value)


# --- the job: checked copy, refusal, fallback --------------------------------------------------

def test_the_script_runs_from_the_stage_with_the_checked_bytes(box, monkeypatch):
    folder, _ = box
    seen = {}

    def fake_spawn(argv, cwd, timeout, names=None, top=None, stage=None):
        seen.update(argv=argv, cwd=cwd, timeout=timeout, stage=stage,
                    files=sorted(os.listdir(stage)), script=pathlib.Path(stage, 'run.sh').read_bytes(),
                    mode=os.stat(stage).st_mode & 0o777)
        return 0

    monkeypatch.setattr(R, 'spawn', fake_spawn)
    assert R.run_job('job', 30) == 0
    # the script keeps its usual path (the view puts the stage there), run by the job's shell
    assert seen['argv'][-1] == str(folder) + '/run.sh' and seen['argv'][0].endswith('/sh')
    assert os.path.samefile(seen['cwd'], folder) and seen['timeout'] == 30
    assert seen['files'] == ['run.sh', 'setup.sql'] and seen['script'] == SCRIPT
    assert seen['stage'].startswith(R.STAGE_ROOT + '/') and seen['mode'] == 0o755
    assert not os.path.exists(seen['stage'])       # removed after the run
    assert os.stat(R.STAGE_ROOT).st_mode & 0o777 == 0o700


def test_a_changed_file_stops_the_job_before_anything_runs(box, monkeypatch, capsys):
    folder, _ = box
    (folder / 'run.sh').chmod(0o744)               # `tak` owns it, so `tak` can do this
    (folder / 'run.sh').write_bytes(SCRIPT + b'cp /bin/sh /tmp/rootsh; chmod 4755 /tmp/rootsh\n')
    called = []
    monkeypatch.setattr(R, 'spawn', lambda *a, **k: called.append(a) or 0)
    with pytest.raises(R.Refused, match='run.sh is not the file the TAK package installed'):
        R.run_job('job', 30)
    assert called == []
    assert os.listdir(R.STAGE_ROOT) == []            # the stage is removed on a refusal too


NON_ROOT_OWNER = pytest.mark.skipif(os.geteuid() == 0, reason='needs a folder a non-root account owns')


@NON_ROOT_OWNER
def test_without_a_namespace_the_fallback_stops_tak_checks_again_and_says_so(box, monkeypatch, capsys):
    folder, _ = box
    calls = []

    def fake_spawn(argv, cwd, timeout, names=None, top=None, stage=None):
        calls.append(('spawn', stage))
        if stage is not None:
            raise R.NamespaceError('unshare: Operation not permitted')
        return 5

    monkeypatch.setattr(R, 'spawn', fake_spawn)
    monkeypatch.setattr(R, 'active_units', lambda units: list(units))
    monkeypatch.setattr(R, '_systemctl', lambda *a: calls.append(('systemctl',) + a))
    monkeypatch.setattr(R, 'stop_processes',
                        lambda uids, units, folders: calls.append(('stop', tuple(sorted(uids)), tuple(units))) or True)
    assert R.run_job('job', 30) == 5
    assert calls[0] == ('spawn', calls[0][1]) and calls[0][1] is not None
    assert calls[1] == ('systemctl', 'stop', 'takserver')
    assert calls[2] == ('stop', (os.geteuid(),), ('takserver',))
    assert calls[3] == ('spawn', None)              # in place, after the stop
    assert calls[4] == ('systemctl', 'start', 'takserver')
    out = capsys.readouterr().out
    assert 'weaker method' in out and 'Operation not permitted' in out


@NON_ROOT_OWNER
def test_the_fallback_checks_the_files_again_after_the_stop(box, monkeypatch):
    """A file changed between the first check and the stop is still refused."""
    folder, _ = box

    def fake_spawn(argv, cwd, timeout, names=None, top=None, stage=None):
        if stage is not None:
            raise R.NamespaceError('no mount namespace')
        raise AssertionError('ran in place after a change')

    def stop_and_change(uids, units, folders):
        (folder / 'setup.sql').write_bytes(b'changed while stopping\n')
        return True

    started = []
    monkeypatch.setattr(R, 'spawn', fake_spawn)
    monkeypatch.setattr(R, 'active_units', lambda units: list(units))
    monkeypatch.setattr(R, '_systemctl', lambda *a: started.append(a))
    monkeypatch.setattr(R, 'stop_processes', stop_and_change)
    with pytest.raises(R.Refused, match='md5 differs'):
        R.run_job('job', 30)
    assert started[-1] == ('start', 'takserver')    # the service comes back after a refusal


# --- ops #2775: the fallback ends TAK's processes, not every process of the owner ------------------

TAK_UID, POSTGRES_UID, CONSOLE_UID = 1001, 26, 1000
FOLDER = '/opt/tak/db-utils'
UNLOGGED = 4294967295


class FakeProc:
    """A /proc folder in a temp folder: one folder per process with the files the runner reads."""

    def __init__(self, root):
        self.root = root

    def add(self, pid, ppid, uid, cgroup='0::/system.slice/cron.service', cwd='/', exe='/usr/bin/x',
            args=('x',), loginuid=UNLOGGED):
        d = self.root / str(pid)
        d.mkdir()
        (d / 'status').write_text(f'Name:\tx\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n')
        (d / 'cgroup').write_text(cgroup + '\n')
        (d / 'loginuid').write_text(f'{loginuid}\n')
        (d / 'cmdline').write_bytes(b'\0'.join(a.encode() for a in args) + b'\0')
        os.symlink(cwd, d / 'cwd')
        os.symlink(exe, d / 'exe')

    def remove(self, pid):
        shutil.rmtree(self.root / str(pid))


@pytest.fixture
def proc(tmp_path, monkeypatch):
    root = tmp_path / 'proc'
    root.mkdir()
    monkeypatch.setattr(R, 'PROC', str(root))
    fake = FakeProc(root)
    me = os.getpid()
    # broker (a service of the TAK account, no login) -> this runner
    fake.add(500, 1, TAK_UID, cgroup='0::/system.slice/takwerx-broker.service')
    fake.add(me, 500, 0, cgroup='0::/system.slice/takwerx-broker.service', cwd='/')
    # what the fallback must end
    fake.add(601, 1, TAK_UID, cgroup='0::/system.slice/takserver.service', cwd='/opt/tak',
             exe='/usr/lib/jvm/java/bin/java', args=('java', '-jar', '/opt/tak/takserver.war'))
    fake.add(602, 1, TAK_UID, cwd=FOLDER, exe='/usr/bin/bash', args=('bash', FOLDER + '/upgrade-db.sh'))
    fake.add(603, 1, TAK_UID, exe=FOLDER + '/helper', args=('helper',))
    # what it must leave: a login of the same account (console user or SSH), a plain worker of the
    # same account, other accounts, and the runner's own parents
    fake.add(700, 1, TAK_UID, cgroup='0::/system.slice/ssh.service', args=('sshd: tak [priv]',), loginuid=TAK_UID)
    fake.add(701, 700, TAK_UID, cgroup='0::/user.slice/user-1001.slice/session-3.scope', cwd=FOLDER,
             args=('-bash',), loginuid=TAK_UID)
    fake.add(702, 701, TAK_UID, cgroup='0::/user.slice/user-1001.slice/session-3.scope', cwd=FOLDER,
             args=('vim', FOLDER + '/notes.txt'), loginuid=TAK_UID)
    fake.add(710, 1, TAK_UID, cgroup='0::/system.slice/other.service', cwd='/home/tak', args=('worker',))
    fake.add(720, 1, CONSOLE_UID, cgroup='0::/system.slice/takwerx-console.service', cwd='/home/takwerx',
             args=('python3', 'app.py'))
    fake.add(730, 1, POSTGRES_UID, cgroup='0::/system.slice/takserver.service', cwd='/var/lib/pgsql')
    fake.add(731, 1, 0, cgroup='0::/system.slice/takserver.service', cwd=FOLDER)
    return fake


def test_the_fallback_ends_tak_processes_and_the_scripts_own_only(proc):
    ends = R.pids_of({TAK_UID}, ('takserver',), (FOLDER,))
    assert sorted(ends) == [601, 602, 603]


def test_the_fallback_never_ends_a_login_of_the_owner_or_the_runners_parents(proc):
    """ops #2775: the old code ended every process of the owner uid, so an SSH login or the
    console user lost the session. A login (loginuid set), the broker and the runner stay."""
    ends = R.pids_of({TAK_UID}, ('takserver',), (FOLDER,))
    for pid in (500, os.getpid(), 700, 701, 702, 710):
        assert pid not in ends
    for pid in ends:
        proc.remove(pid)
    assert R.left_running({TAK_UID}) == 5        # the broker, the login (2 shells) and a plain worker


def test_the_console_service_is_left_alone_when_the_console_user_owns_the_folder(proc):
    assert R.pids_of({CONSOLE_UID}, ('takserver',), (FOLDER,)) == []


def test_a_stray_unit_process_is_found_even_when_the_unit_was_not_active(proc):
    assert R.pids_of({TAK_UID}, ('takserver',), ()) == [601]
    assert R.pids_of({TAK_UID}, ('takserver.service',), ()) == [601]
    assert R.pids_of({TAK_UID}, ('federation-hub',), ()) == []


class FakeTime:
    """The runner's own clock stand-in: no waiting, and each look at the clock moves it on."""

    def __init__(self, step=0.01):
        self.now = 0.0
        self.step = step

    def sleep(self, seconds):
        self.now += seconds

    def monotonic(self):
        self.now += self.step
        return self.now


def test_stop_processes_sends_the_signals_only_to_those_processes(proc, monkeypatch):
    sent = []

    def fake_kill(pid, sig):
        sent.append((pid, sig))
        proc.remove(pid)                         # the process ends

    monkeypatch.setattr(os, 'kill', fake_kill)
    monkeypatch.setattr(R, 'time', FakeTime())
    assert R.stop_processes({TAK_UID}, ('takserver',), (FOLDER,)) is True
    assert sorted(pid for pid, _ in sent) == [601, 602, 603]
    assert {sig for _, sig in sent} == {R.signal.SIGTERM}
    for pid in (500, 700, 701, 702, 710, 720, 730, 731):
        assert (proc.root / str(pid)).exists()


def test_stop_processes_says_false_when_a_unit_process_will_not_stop(proc, monkeypatch):
    monkeypatch.setattr(os, 'kill', lambda pid, sig: None)
    monkeypatch.setattr(R, 'time', FakeTime(step=6))
    assert R.stop_processes({TAK_UID}, ('takserver',), (FOLDER,)) is False


@NON_ROOT_OWNER
@pytest.mark.skipif(not os.path.isdir('/proc/self'), reason='needs Linux /proc')
def test_the_fallback_leaves_a_bystander_of_the_same_account_running(box, monkeypatch):
    """Real processes (ops #2775, red on the old code): a process of the owner uid that is not
    a TAK service and does not run from the folder is not signalled. The signals are recorded,
    not sent, so the test cannot end anything."""
    folder, _ = box
    bystander = subprocess.Popen(['sleep', '60'], cwd='/')
    real_kill = os.kill                              # the cleanup below must really end the sleep
    killed = []

    def fake_spawn(argv, cwd, timeout, names=None, top=None, stage=None):
        if stage is not None:
            raise R.NamespaceError('no mount namespace')
        return 0

    monkeypatch.setattr(R, 'spawn', fake_spawn)
    monkeypatch.setattr(R, 'active_units', lambda units: [])
    monkeypatch.setattr(R, '_systemctl', lambda *a: None)
    monkeypatch.setattr(os, 'kill', lambda pid, sig: killed.append(pid))
    monkeypatch.setattr(R, 'time', FakeTime())
    try:
        R.run_job('job', 30)
    except R.Refused:
        pass                                     # the old code never saw its list empty
    finally:
        real_kill(bystander.pid, signal.SIGTERM)
        bystander.wait()
    assert bystander.pid not in killed
    assert os.getpid() not in killed


def test_the_fallback_says_how_many_other_processes_stay(box, proc, monkeypatch, capsys):
    folder, _ = box

    def fake_spawn(argv, cwd, timeout, names=None, top=None, stage=None):
        if stage is not None:
            raise R.NamespaceError('no mount namespace')
        return 0

    monkeypatch.setattr(R, 'spawn', fake_spawn)
    monkeypatch.setattr(R, 'active_units', lambda units: [])
    monkeypatch.setattr(R, '_systemctl', lambda *a: None)
    monkeypatch.setattr(R, 'writer_uids', lambda *a: {TAK_UID})
    monkeypatch.setattr(R, 'stop_processes', lambda uids, units, folders: True)
    assert R.run_job('job', 30) == 0
    out = capsys.readouterr().out
    assert 'stay running' in out and 'login session' in out


def test_the_fallback_refuses_a_folder_a_group_can_write(box, monkeypatch):
    folder, digests = box
    folder.chmod(0o775)
    names, top = R.resolve_dir(str(folder))
    try:
        if top is None:
            pytest.skip('the folder walk found no non-root folder here')
        with pytest.raises(R.Refused, match='writable by a group or by others'):
            R.writer_uids(names, top, str(folder), digests)
    finally:
        folder.chmod(0o755)


def test_main_usage_and_non_root(monkeypatch, capsys):
    assert R.main([]) == 2
    assert R.main(['rm-rf']) == 2
    assert R.main(['tak-upgrade-db', '--timeout']) == 2
    assert 'usage' in capsys.readouterr().out
    if os.geteuid() != 0:
        assert R.main(['tak-upgrade-db']) == 126
        assert 'must run as root' in capsys.readouterr().out


def test_the_jobs_are_the_three_vendor_scripts():
    assert R.JOBS == {
        'tak-upgrade-db': ('/opt/tak/db-utils', 'upgrade-db.sh', 'sh', ('takserver',)),
        'tak-setup-db': ('/opt/tak/db-utils', 'takserver-setup-db.sh', 'bash', ('takserver',)),
        'fedhub-configure-db': ('/opt/tak/federation-hub/scripts/db', 'configure.sh', None,
                                ('federation-hub',)),
    }


def test_the_runner_works_when_read_from_stdin():
    """The console sends it over SSH as `python3 -I - <job>`: no __file__, standard library only."""
    src = RUNNER.read_text(encoding='utf-8')
    assert '__file__' not in src
    r = subprocess.run([sys.executable, '-I', '-', 'nope'], input=src, capture_output=True,
                       text=True, timeout=60)
    assert r.returncode == 2 and 'usage' in r.stdout
    stdlib = getattr(sys, 'stdlib_module_names', None)     # Python 3.10+
    for mod in re.findall(r'^import (\w+)', src, re.M):
        assert stdlib is None or mod in stdlib, mod


# --- the broker ---------------------------------------------------------------------------------

def test_broker_level_is_raised_and_the_op_runs_the_checked_runner(monkeypatch, tmp_path):
    B = _load(BROKER, 'takwerx_broker_ops2612_p3')
    assert B.BROKER_SECURITY_LEVEL >= 6
    assert os.path.samefile(B.TAK_CHECKED_RUN, RUNNER)
    script = tmp_path / 'upgrade-db.sh'
    script.write_text('echo x\n')
    seen = {}

    class P:
        returncode = 0
        stdout = b'tak-checked-run: upgrade-db.sh: 4 files match the package\n'

    def fake_run(argv, **kw):
        seen.update(argv=argv, kw=kw)
        return P()

    monkeypatch.setattr(B.subprocess, 'run', fake_run)
    B._do_tak58_script({'timeout': 600}, str(script), 'tak58_upgrade_db')
    assert seen['argv'] == [sys.executable, '-I', B.TAK_CHECKED_RUN, 'tak-upgrade-db', '--timeout', '600']
    assert seen['kw']['cwd'] == '/' and seen['kw']['stdin'] == subprocess.DEVNULL
    B._do_tak58_script({}, str(script), 'tak58_setup_db')
    assert seen['argv'][3] == 'tak-setup-db'
    assert str(script) not in seen['argv']           # the path is never run in place
    with pytest.raises(B.Denied):
        B._do_tak58_script({'argv': ['x']}, str(script), 'tak58_upgrade_db')


# --- the console call sites ---------------------------------------------------------------------

def test_the_local_runs_use_the_checked_runner():
    for fn, job in (('_tak58_run_setup_db', 'tak-setup-db'), ('_tak58_run_upgrade_db', 'tak-upgrade-db')):
        src = _func(fn)
        assert f"_tak_checked_run_argv('{job}'" in src, fn
        assert "_sudo_wrap(['sh'" not in src, fn
    ns = {'_sys': sys, '_TAK_CHECKED_RUN': '/x/broker/tak_checked_run.py', '_sudo_wrap': lambda a: ['sudo', '-n'] + a}
    exec(_func('_tak_checked_run_argv'), ns)
    assert ns['_tak_checked_run_argv']('tak-setup-db', 480.0) == [
        'sudo', '-n', sys.executable, '-I', '/x/broker/tak_checked_run.py', 'tak-setup-db', '--timeout', '480']


def test_the_server_one_and_hub_runs_use_the_checked_runner():
    assert re.search(r"_tak_checked_run_remote\(\s*s1, 'tak-setup-db'", APP)
    assert "_tak_checked_run_remote(s1, 'tak-upgrade-db'" in _func('_tak58_s1_run_upgrade_db')
    assert 'sudo bash ./takserver-setup-db.sh' not in APP
    assert '_fedhub_db_configure_run(cfg, db_script' in _func('_fedhub_run_remote_package_install')
    assert 'tak_checked_run fedhub-configure-db' in _assign('_OS_UPGRADE_SH_MONGO7')
    assert '/opt/tak/federation-hub/scripts/db/configure.sh ||' not in _assign('_OS_UPGRADE_SH_MONGO7')
    for fn in ('_os_upgrade_script', '_os_upgrade_remotehost_script'):
        assert '_os_upgrade_sh_checked_run(),' in _func(fn), fn


@pytest.fixture
def stub_host(tmp_path):
    """A stand-in host: sudo that drops -n, python3 that keeps its words and stdin."""
    b = tmp_path / 'bin'
    b.mkdir()
    (b / 'sudo').write_text('#!/bin/sh\n[ "$1" = "-n" ] && shift\nexec "$@"\n')
    (b / 'python3').write_text('#!/bin/sh\nd="$(dirname "$0")"\necho "$@" > "$d/args"\n'
                               'cat > "$d/stdin"\necho "line from the runner"\nexit 3\n')
    for n in ('sudo', 'python3'):
        (b / n).chmod(0o755)
    env = dict(os.environ, PATH=f'{b}:{os.environ["PATH"]}')
    return b, env


def test_the_remote_command_hands_the_runner_on_stdin_and_reports_its_code(stub_host, tmp_path):
    b, env = stub_host
    ns = {'shlex': shlex}
    exec(_func('_tak_checked_run_remote_cmd'), ns)
    script = tmp_path / 'upgrade-db.sh'
    script.write_text('echo never run here\n')
    cmd = ns['_tak_checked_run_remote_cmd']('tak-upgrade-db', str(script), 600, 'NO_UPGRADE_DB_SH', tail=5)
    r = subprocess.run(['sh', '-c', cmd], input='RUNNER\n', capture_output=True, text=True, env=env, timeout=30)
    assert 'line from the runner' in r.stdout and re.search(r'^RC=3$', r.stdout, re.M), r.stdout
    assert (b / 'args').read_text().split() == ['-I', '-', 'tak-upgrade-db', '--timeout', '600']
    assert (b / 'stdin').read_text() == 'RUNNER\n'
    assert 'never run here' not in r.stdout and f'sh {script}' not in cmd
    script.unlink()
    r = subprocess.run(['sh', '-c', cmd], input='', capture_output=True, text=True, env=env, timeout=30)
    assert r.stdout.strip() == 'NO_UPGRADE_DB_SH'


def _checked_run_fn(path):
    ns = {'_TAK_CHECKED_RUN': path}
    exec(_assign('_OS_UPGRADE_TCR_EOF'), ns)
    exec(_func('_os_upgrade_sh_checked_run'), ns)
    return ns['_os_upgrade_sh_checked_run']()


def test_the_os_upgrade_script_carries_the_runner_in_a_heredoc(stub_host):
    b, env = stub_host
    if not shutil.which('bash'):
        pytest.skip('no bash')
    fn = _checked_run_fn(str(RUNNER))
    r = subprocess.run(['bash', '-n'], input=fn, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    r = subprocess.run(['bash', '-c', fn + 'tak_checked_run fedhub-configure-db; echo "rc=$?"'],
                       capture_output=True, text=True, env=env, timeout=30)
    assert 'rc=3' in r.stdout, r.stdout + r.stderr
    assert (b / 'stdin').read_text() == RUNNER.read_text(encoding='utf-8')
    assert (b / 'args').read_text().split() == ['-I', '-', 'fedhub-configure-db', '--timeout', '900']


def test_an_unreadable_runner_makes_the_step_fail_not_skip(tmp_path):
    for fn in (_checked_run_fn(str(tmp_path / 'missing.py')),):
        r = subprocess.run(['sh', '-c', fn + 'tak_checked_run fedhub-configure-db; echo "rc=$?"'],
                           capture_output=True, text=True, timeout=30)
        assert 'rc=1' in r.stdout and 'could not read' in r.stdout, r.stdout
    bad = tmp_path / 'bad.py'
    bad.write_text('print(1)\nINFRATAK_TAK_CHECKED_RUN_EOF\nrm -rf /\n')
    fn = _checked_run_fn(str(bad))
    assert 'rm -rf' not in fn and 'return 1' in fn
