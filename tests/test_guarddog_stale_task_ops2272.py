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
"""Guard Dog and a leftover containerd task folder (GH #1103, ops #2272).

Field: every start of the TAK Portal worker failed with
  ... mkdir /run/containerd/io.containerd.runtime.v2.task/moby/<id>: file exists
containerd had no task for it and the folder was empty. Guard Dog logged "ok" and mailed "restarted":
`docker compose up -d` failed, the fallback `docker start tak-portal` returned 0 (the web container was
already running), and nothing looked at the worker again.

The REAL _gd-tak-lib.sh and tak-takportal-watch.sh run here with their absolute paths pointed into a sandbox.
docker, ctr, sleep, logger and curl are stubs. The containerd task folder is a real folder in the sandbox, so
what Guard Dog removes (and what it leaves) is checked on disk, not guessed from a log line.
"""

import os
import pathlib
import signal
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
GD = REPO / 'scripts' / 'guarddog'
LIB = (GD / '_gd-tak-lib.sh').read_text()
WATCH = (GD / 'tak-takportal-watch.sh').read_text()

ID = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90'
OTHER = 'f' * 64
REAL_TASK_DIR = '/run/containerd/io.containerd.runtime.v2.task/moby'


@pytest.fixture
def box(tmp_path, request):
    calls = tmp_path / 'calls.log'
    state = tmp_path / 'state'
    logs = tmp_path / 'log'
    gd = tmp_path / 'gd'
    stubs = tmp_path / 'bin'
    taskdir = tmp_path / 'task'
    st = tmp_path / 'st'
    for d in (state, logs, gd, stubs, taskdir, st):
        d.mkdir()
    stack = tmp_path / 'stack'
    stack.mkdir()
    (stack / 'docker-compose.yml').write_text('services: {}\n')
    procdir = tmp_path / 'proc'
    procdir.mkdir()
    mountinfo = tmp_path / 'mountinfo'
    mountinfo.write_text('26 1 8:1 / / rw - ext4 /dev/sda1 rw\n')

    def sandbox(text):
        return (text.replace('/var/lib/takguard', str(state))
                    .replace('/var/log/takguard', str(logs))
                    .replace('/opt/tak-guarddog/', str(gd) + '/')
                    .replace('/proc/uptime', str(tmp_path / 'uptime'))
                    .replace('/proc/self/mountinfo', str(mountinfo))
                    .replace('_GD_PROC=/proc', '_GD_PROC=' + str(procdir))
                    .replace(REAL_TASK_DIR, str(taskdir)))

    (gd / '_gd-tak-lib.sh').write_text(sandbox(LIB))
    script = tmp_path / 'takportal.sh'
    script.write_text(sandbox(WATCH))
    alert = gd / 'send-alert-email.sh'
    alert.write_text('#!/bin/sh\necho "alert $1" >> %s\ncat >> %s\n' % (calls, tmp_path / 'alert-body.txt'))
    alert.chmod(0o755)

    # docker: web is running, the worker is exited. `compose up -d` fails with the containerd error while the
    # stale folder for the id in st/stale-id exists; otherwise it starts the worker (unless st/upmode says noop).
    (stubs / 'docker').write_text('''#!/bin/sh
echo "docker $*" >> @CALLS@
T=@ST@
case "$1" in
  inspect)
    case "$*" in
      *working_dir*) printf "%s" "@STACK@" ;;
      *State.Running*)
        for a in "$@"; do last="$a"; done
        if [ -f "$T/running-$last" ]; then echo true; else echo false; fi ;;
    esac ;;
  compose)
    case "$2" in
      config) printf 'tak-portal\\ntak-portal-worker\\n' ;;
      up)
        id="$(cat "$T/stale-id" 2>/dev/null)"
        if [ -n "$id" ] && [ -d "@TASKDIR@/$id" ]; then
          echo "Error response from daemon: failed to create task for container: failed to create shim task: OCI runtime create failed: mkdir /run/containerd/io.containerd.runtime.v2.task/moby/$id: file exists: unknown" >&2
          exit 1
        fi
        sp="$(cat "$T/shim-pid" 2>/dev/null)"
        if [ -n "$sp" ] && kill -0 "$sp" 2>/dev/null; then
          echo "Error response from daemon: could not delete stale containerd task object: unknown error after kill: runc did not terminate successfully: exit status 1: unknown: open /run/containerd/io.containerd.runtime.v2.task/moby/$(cat "$T/dead-id")/log.json: no such file or directory" >&2
          exit 1
        fi
        # old runc state after the empty shim was stopped: the first start fails and clears it (leftover-once),
        # or it never clears (leftover-always), or the start fails with another error (leftover-other)
        if [ -f "$T/leftover-once" ] || [ -f "$T/leftover-always" ]; then
          rm -f "$T/leftover-once"
          echo "Error response from daemon: failed to create task for container: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: container with given ID already exists: unknown" >&2
          exit 1
        fi
        if [ -f "$T/leftover-other" ]; then
          echo "Error response from daemon: driver failed programming external connectivity" >&2
          exit 1
        fi
        [ "$(cat "$T/upmode" 2>/dev/null)" = noop ] || echo running > "$T/tak-portal-worker"
        exit 0 ;;
    esac ;;
  ps)
    case "$*" in
      *compose.service=*)
        case "$*" in *service=tak-portal-worker\\ *) f=tak-portal-worker ;; *) f=tak-portal ;; esac
        cat "$T/$f" ;;
    esac ;;
esac
exit 0
'''.replace('@CALLS@', str(calls)).replace('@ST@', str(st)).replace('@STACK@', str(stack)).replace('@TASKDIR@', str(taskdir)))
    (st / 'tak-portal').write_text('running\n')
    (st / 'tak-portal-worker').write_text('exited\n')
    # ctr: a listing of tasks (empty by default); st/ctr-rc makes it fail.
    (stubs / 'ctr').write_text('#!/bin/sh\necho "ctr $*" >> %s\n[ -f %s ] && exit 1\ncat %s 2>/dev/null\nexit 0\n' % (
        calls, st / 'ctr-rc', st / 'ctr-tasks'))
    # pgrep: -P <pid> lists a child only when st/children exists. -f lists the pids in st/pgrep-pids when that file
    # exists; otherwise a live shim for an id exists only when st/shim-running holds that id (rc only, no output).
    (stubs / 'pgrep').write_text(
        '#!/bin/sh\necho "pgrep $*" >> %s\n'
        'if [ "$1" = "-P" ]; then [ -f %s ] && echo 4242 && exit 0; exit 1; fi\n'
        'if [ -f %s ]; then cat %s; exit 0; fi\n'
        'for a in "$@"; do last="$a"; done\n'
        'grep -q "$(printf %%s "$last" | grep -o "[0-9a-f]\\{64\\}")" %s 2>/dev/null\n' % (
            calls, st / 'children', st / 'pgrep-pids', st / 'pgrep-pids', st / 'shim-running'))
    (stubs / 'curl').write_text('#!/bin/sh\necho "curl $*" >> %s\nprintf "000 0.1"\nexit 7\n' % calls)
    for name in ('sleep', 'logger', 'timeout'):
        (stubs / name).write_text('#!/bin/sh\necho "%s $*" >> %s\n%sexit 0\n' % (
            name, calls, 'shift\nexec "$@"\n' if name == 'timeout' else ''))
    for f in stubs.iterdir():
        f.chmod(0o755)

    def env():
        return {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs, 'GD_ROOT_UID': str(os.getuid()),
                'GD_STACK_OWNER': str(os.getuid()), 'HOME': str(tmp_path / 'nohome')}

    def run(hands_off=False, fails=2):
        (tmp_path / 'uptime').write_text('1500.42 9999.00\n')
        for f in (calls, tmp_path / 'alert-body.txt'):
            if f.exists():
                f.unlink()
        flag = state / 'hands-off'
        if flag.exists():
            flag.unlink()
        if hands_off:
            flag.write_text('takportal\n')
            flag.chmod(0o644)
        (state / 'takportal.failcount').write_text('%d\n' % fails)
        for f in state.glob('*_last_restart'):
            f.unlink()
        r = subprocess.run(['bash', str(script)], capture_output=True, text=True, env=env(), timeout=120)
        assert r.returncode == 0, r.stderr
        return calls.read_text() if calls.exists() else ''

    def lib(snippet):
        r = subprocess.run(['bash', '-c', 'source "$1"; ' + snippet, 'x', str(gd / '_gd-tak-lib.sh')],
                           capture_output=True, text=True, env=env(), timeout=60)
        return r.returncode, r.stdout + r.stderr

    def stale(cid=ID):
        """The reporter's leftover task folder: pid files, json, a fifo-like log, an empty rootfs/, and the links s and work."""
        d = taskdir / cid
        (d / 'rootfs').mkdir(parents=True)
        for name in ('3399debf.pid', 'a0220dda.pid', 'init.pid', 'bootstrap.json', 'config.json', 'exit.json',
                     'log', 'log.json', 'options.json', 'runtime', 'shim-binary-path'):
            (d / name).write_text('x')
        (d / 's').symlink_to(tmp_path / 'run-containerd-s')
        (d / 'work').symlink_to(tmp_path / 'var-lib-work')
        (st / 'stale-id').write_text(cid + '\n')
        return d

    sleepers = []

    def shim(cid=ID, cwd_deleted=True, argv=None, pid_list=None):
        """The 46-hour shim: a real idle process (so a kill is real), shown to Guard Dog as a containerd shim through a
        fake /proc: its command line, and a working folder that is (deleted)."""
        out = subprocess.run(['sh', '-c', 'sleep 300 >/dev/null 2>&1 & echo $!'], capture_output=True, text=True).stdout
        pid = int(out.strip())
        sleepers.append(pid)
        d = procdir / str(pid)
        d.mkdir()
        argv = argv or ['/usr/bin/containerd-shim-runc-v2', '-namespace', 'moby', '-id', cid, '-address', '/run/containerd/containerd.sock']
        (d / 'cmdline').write_bytes(b'\0'.join(a.encode() for a in argv) + b'\0')
        os.symlink('/run/containerd/io.containerd.runtime.v2.task/moby/%s (deleted)' % cid if cwd_deleted else str(tmp_path), d / 'cwd')
        (st / 'dead-id').write_text(cid + '\n')
        (st / 'shim-pid').write_text('%d\n' % pid)
        (st / 'pgrep-pids').write_text('\n'.join(str(p) for p in (pid_list or [pid])) + '\n')
        return pid

    def alive(pid):
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    def _cleanup():
        for p in sleepers:
            try:
                os.kill(p, signal.SIGKILL)
            except OSError:
                pass
    request.addfinalizer(_cleanup)

    run.shim = shim
    run.alive = alive
    run.procdir = procdir
    run.lib = lib
    run.stale = stale
    run.mkdirs = lambda: [(tmp_path / n).mkdir() or (tmp_path / n / 'keep').write_text('k') for n in ('run-containerd-s', 'var-lib-work')]
    run.taskdir = taskdir
    run.st = st
    run.mountinfo = mountinfo
    run.restarts = logs / 'restarts.log'
    run.body = tmp_path / 'alert-body.txt'
    run.tmp = tmp_path
    return run


def _calls(text):
    return text.splitlines()


def _subject(calls):
    # the restart mail, not the extra loop mail of ops #2385 (a third restart in one test sends both)
    return [l for l in _calls(calls) if l.startswith('alert ') and 'restart loop' not in l][-1]


def _worker_runs(box):
    return (box.st / 'tak-portal-worker').read_text().strip() == 'running'


# ── the field case ───────────────────────────────────────────────────────────

def test_the_reporters_leftover_folder_is_removed_and_the_worker_starts(box):
    box.mkdirs()
    d = box.stale()
    calls = box()
    assert not d.exists(), 'the empty leftover task folder should be gone'
    assert _worker_runs(box)
    assert _calls(calls).count('docker compose up -d') == 2          # failed once, then started
    assert 'alert Guard Dog: TAK Portal restarted on' in calls
    assert 'removed the leftover containerd task folder' in box.restarts.read_text()
    # the links s and work were removed, never followed: what they point at is untouched
    for n in ('run-containerd-s', 'var-lib-work'):
        assert (box.tmp / n / 'keep').read_text() == 'k'
    assert 'ok' in box.body.read_text() and 'FAILED' not in box.body.read_text()


def test_a_start_that_fails_is_not_reported_as_ok(box):
    # containerd still lists a task: Guard Dog must leave the folder and say so, not log "ok".
    d = box.stale()
    (box.st / 'ctr-tasks').write_text(ID + '\n')
    calls = box()
    assert d.exists()
    assert not _worker_runs(box)
    assert 'could not restart TAK Portal' in _subject(calls)
    assert 'restarted on' not in _subject(calls)
    body = box.body.read_text()
    assert 'FAILED' in body and 'tak-portal-worker' in body
    assert 'file exists' in body and 'containerd still has a task' in body
    log = box.restarts.read_text()
    assert ': FAILED' in log and ': ok' not in log.split('recovered via')[-1]


# ── every safety check keeps the folder ──────────────────────────────────────

def _left_alone(box, why):
    calls = box()
    d = box.taskdir / ID
    assert d.exists(), 'the folder must stay'
    assert not _worker_runs(box)
    assert 'could not restart TAK Portal' in _subject(calls)
    assert why in box.restarts.read_text()
    return d


def test_a_container_docker_says_is_running_keeps_its_folder(box):
    box.stale()
    (box.st / ('running-' + ID)).write_text('')
    _left_alone(box, 'Docker does not report')


def test_a_mount_under_the_folder_keeps_it(box):
    box.stale()
    with open(box.mountinfo, 'a') as f:
        f.write('90 26 0:50 / %s/%s/rootfs rw - overlay overlay rw\n' % (box.taskdir, ID))
    _left_alone(box, 'something is mounted')


def test_a_live_shim_keeps_the_folder(box):
    box.stale()
    (box.st / 'shim-running').write_text(ID + '\n')
    d = _left_alone(box, 'shim for')
    assert (d / 'init.pid').exists()


def test_no_answer_from_containerd_keeps_it(box):
    box.stale()
    (box.st / 'ctr-rc').write_text('')
    _left_alone(box, 'could not ask containerd')


def test_a_symlink_is_never_followed_or_removed(box):
    target = box.tmp / 'precious'
    (target / 'rootfs').mkdir(parents=True)
    (box.taskdir / ID).symlink_to(target)
    (box.st / 'stale-id').write_text(ID + '\n')
    calls = box()
    assert (target / 'rootfs').is_dir() and (box.taskdir / ID).is_symlink()
    assert 'could not restart TAK Portal' in _subject(calls)


# ── the helpers on their own ─────────────────────────────────────────────────

def test_only_a_64_hex_id_in_the_containerd_error_is_taken(box):
    good = 'x mkdir %s/%s: file exists: unknown' % (REAL_TASK_DIR, ID)
    assert box.lib('gd_stale_task_ids "%s"' % good)[1].strip() == ID
    for bad in ('mkdir %s/abc123: file exists' % REAL_TASK_DIR,                    # short id
                'mkdir %s/../../etc: file exists' % REAL_TASK_DIR,
                'mkdir %s/%s: permission denied' % (REAL_TASK_DIR, ID),            # other error
                'mkdir /srv/%s: file exists' % ID,                                 # not under /moby/
                'mkdir %s/%s: file exists' % (REAL_TASK_DIR, 'G' * 64)):
        assert box.lib('gd_stale_task_ids "%s"' % bad)[1].strip() == '', bad


def test_the_path_comes_from_the_constant_not_from_the_text(box):
    # A folder outside the task dir that the error text "names" is never touched.
    outside = box.tmp / 'outside' / ID
    (outside / 'rootfs').mkdir(parents=True)
    text = 'mkdir %s: file exists' % outside
    rc, _ = box.lib('gd_heal_stale_tasks "%s"' % text)
    assert rc != 0 and (outside / 'rootfs').is_dir()
    rc, out = box.lib('gd_heal_stale_task "../../outside"')
    assert rc != 0 and 'not a container id' in out and (outside / 'rootfs').is_dir()


def test_only_the_named_folder_goes(box):
    d = box.stale()
    (box.taskdir / OTHER / 'rootfs').mkdir(parents=True)
    rc, out = box.lib('gd_heal_stale_task %s' % ID)
    assert rc == 0 and 'removed the leftover' in out
    assert not d.exists() and (box.taskdir / OTHER / 'rootfs').is_dir()


# ── the rest of the recovery ─────────────────────────────────────────────────

def test_a_start_that_returns_0_but_leaves_a_service_down_is_a_failure(box):
    (box.st / 'upmode').write_text('noop')
    calls = box()
    assert 'could not restart TAK Portal' in _subject(calls)
    assert 'still not running: tak-portal-worker' in box.body.read_text()
    assert 'still not running' in box.restarts.read_text()


def test_a_plain_restart_still_reports_ok(box):
    calls = box()
    assert _worker_runs(box)
    assert 'alert Guard Dog: TAK Portal restarted on' in calls
    assert 'stale-task' not in box.restarts.read_text()
    assert _calls(calls).count('docker compose up -d') == 1


def test_hands_off_removes_nothing(box):
    d = box.stale()
    calls = box(hands_off=True)
    assert d.exists()
    assert 'docker compose up -d' not in _calls(calls)
    assert 'ctr -n moby task ls -q' not in calls
    assert 'not restarted' in _subject(calls)


# ── the second form: an empty containerd shim holds the task (ops #2344, test12, 46 hours) ──────────────────

def test_an_empty_shim_with_a_deleted_folder_is_stopped_and_the_worker_starts(box):
    pid = box.shim()
    calls = box()
    assert not box.alive(pid), 'the empty shim should have got TERM'
    assert _worker_runs(box)
    assert _calls(calls).count('docker compose up -d') == 2          # failed once, then started
    assert 'alert Guard Dog: TAK Portal restarted on' in calls
    log = box.restarts.read_text()
    assert 'stopped the empty containerd shim' in log and ID[:12] in log
    assert 'FAILED' not in box.body.read_text()


def _shim_left_alone(box, pid, why):
    calls = box()
    assert box.alive(pid), 'the process must not get a signal'
    assert not _worker_runs(box)
    assert 'could not restart TAK Portal' in _subject(calls)
    assert why in box.restarts.read_text()
    body = box.body.read_text()
    assert 'FAILED' in body and 'empty containerd shim' in body and 'stale containerd task object' in body
    return calls


def test_a_shim_with_a_child_process_is_left_alone(box):
    pid = box.shim()
    (box.st / 'children').write_text('')
    _shim_left_alone(box, pid, 'still has a child process')


def test_a_shim_that_still_has_its_working_folder_is_left_alone(box):
    pid = box.shim(cwd_deleted=False)
    _shim_left_alone(box, pid, 'still has its working folder')


def test_a_process_for_another_container_is_left_alone(box):
    pid = box.shim()
    (box.procdir / str(pid) / 'cmdline').write_bytes(
        b'\0'.join(a.encode() for a in ['/usr/bin/containerd-shim-runc-v2', '-namespace', 'moby', '-id', OTHER]) + b'\0')
    _shim_left_alone(box, pid, 'found 0 containerd shim')


def test_a_process_that_is_not_a_moby_shim_is_left_alone(box):
    for argv in (['/usr/bin/containerd-shim-runc-v2', '-namespace', 'k8s.io', '-id', ID],      # other namespace
                 ['/usr/bin/sleep', '-namespace', 'moby', '-id', ID],                         # not a shim
                 ['/usr/bin/containerd-shim-runc-v2', '-namespace', 'moby', '-id', ID + 'ab']):  # longer id
        pid = box.shim(argv=argv)
        _shim_left_alone(box, pid, 'found 0 containerd shim')
        (box.procdir / str(pid) / 'cmdline').unlink()


def test_two_shims_for_the_id_get_no_signal(box):
    a = box.shim()
    b = box.shim(pid_list=None)
    (box.st / 'pgrep-pids').write_text('%d\n%d\n' % (a, b))
    (box.st / 'shim-pid').write_text('%d\n' % a)
    _shim_left_alone(box, a, 'found 2 containerd shim')
    assert box.alive(b)


def test_a_container_docker_says_is_running_keeps_its_shim(box):
    pid = box.shim()
    (box.st / ('running-' + ID)).write_text('')
    _shim_left_alone(box, pid, 'Docker does not report')


def test_a_task_folder_that_still_exists_is_not_the_shim_case(box):
    pid = box.shim()
    (box.taskdir / ID / 'rootfs').mkdir(parents=True)
    _shim_left_alone(box, pid, 'task folder of')


def test_hands_off_signals_no_shim(box):
    pid = box.shim()
    calls = box(hands_off=True)
    assert box.alive(pid)
    assert 'pgrep' not in calls
    assert 'not restarted' in _subject(calls)


def test_only_a_64_hex_id_in_the_stale_object_error_is_taken(box):
    good = ('Error: could not delete stale containerd task object: unknown error after kill: runc did not terminate '
            'successfully: exit status 1: unknown: open %s/%s/log.json: no such file or directory' % (REAL_TASK_DIR, ID))
    assert box.lib('gd_dead_shim_ids "%s"' % good)[1].strip() == ID
    for bad in (good.replace(ID, 'abc123'),                                                       # short id
                good.replace('stale containerd task object', 'something else'),
                good.replace('/log.json: no such file or directory', ': file exists'),
                good.replace(REAL_TASK_DIR, '/srv/other'),
                good.replace(ID, '../../etc')):
        assert box.lib('gd_dead_shim_ids "%s"' % bad)[1].strip() == '', bad


def test_the_pid_comes_from_the_process_list_not_from_the_text(box):
    # An error text that carries a pid or a different id never makes Guard Dog signal anything it did not find itself.
    pid = box.shim()
    (box.st / 'pgrep-pids').write_text('')            # the process list finds no shim
    rc, out = box.lib('gd_heal_dead_shim %s' % ID)
    assert rc != 0 and 'found 0 containerd shim' in out and box.alive(pid)
    rc, out = box.lib('gd_heal_dead_shim "%d"' % pid)
    assert rc != 0 and 'not a container id' in out and box.alive(pid)


def test_the_healthy_case_never_looks_for_a_shim(box):
    calls = box()
    assert _worker_runs(box)
    assert 'pgrep' not in calls and 'dead-shim' not in box.restarts.read_text()


# ── after the shim is stopped, the first start says "container with given ID already exists" (ops #2272, test12) ──

def test_the_start_after_the_shim_heal_is_retried_once_for_the_id_already_exists_error(box):
    pid = box.shim()
    (box.st / 'leftover-once').write_text('')
    calls = box()
    assert not box.alive(pid)
    assert _worker_runs(box)
    assert _calls(calls).count('docker compose up -d') == 3          # dead shim, id already exists, then started
    assert 'alert Guard Dog: TAK Portal restarted on' in calls
    log = box.restarts.read_text()
    assert 'stopped the empty containerd shim' in log and 'starting once more' in log
    assert 'FAILED' not in box.body.read_text()


def test_the_retry_is_never_more_than_one(box):
    pid = box.shim()
    (box.st / 'leftover-always').write_text('')
    calls = box()
    assert not box.alive(pid)
    assert not _worker_runs(box)
    assert _calls(calls).count('docker compose up -d') == 3          # no fourth try
    assert 'could not restart TAK Portal' in _subject(calls)
    assert 'FAILED' in box.body.read_text() and 'tak-portal-worker' in box.body.read_text()


def test_another_error_after_the_heal_is_not_retried(box):
    pid = box.shim()
    (box.st / 'leftover-other').write_text('')
    calls = box()
    assert not box.alive(pid)
    assert _calls(calls).count('docker compose up -d') == 2
    assert 'starting once more' not in box.restarts.read_text()
    assert 'could not restart TAK Portal' in _subject(calls)


def test_no_retry_when_the_heal_did_nothing(box):
    # a shim that still has a child is left alone: no heal, so no retry for any error text
    pid = box.shim()
    (box.st / 'children').write_text('')
    (box.st / 'leftover-always').write_text('')
    calls = box()
    assert box.alive(pid)
    assert _calls(calls).count('docker compose up -d') == 1
    assert 'starting once more' not in box.restarts.read_text()


def test_a_plain_start_that_works_is_never_retried(box):
    calls = box()
    assert _worker_runs(box)
    assert _calls(calls).count('docker compose up -d') == 1
    assert 'starting once more' not in box.restarts.read_text()
