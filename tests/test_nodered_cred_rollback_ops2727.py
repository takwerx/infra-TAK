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
"""Node-RED saved passwords after a console rollback to 10.5.1 or older (ops #2727).

A rollback restarts the OLD console. Its post-update deploy runs the OLD nodered/deploy.sh, which
restores flows_cred.json with a plain `docker cp` (root:root 600, unreadable to Node-RED), and the
old seed logic then writes a new file with only the TLS entry. The new console cannot repair that
after the restart, so the rollback route keeps a root-only copy and starts ONE fixed transient unit
(scripts/nodered-cred-restore.sh) that outlives the restart and puts the copy back.

What is proved here (no box, nothing is run as root):
  * the broker allows exactly this one systemd-run shape and refuses every one-token variant;
  * the command the console builds IS that shape;
  * the job script runs for real against a fake `docker` and a fake lock file;
  * the route starts the job last, only for a release that lacks the deploy.sh fix, and a failure
    to start it never stops the rollback.
"""

import ast
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / 'tests'))
import app_ns  # noqa: E402

APP =(REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
BROKER_PY = REPO / 'broker' / 'takwerx_broker.py'
SCRIPT = REPO / 'scripts' / 'nodered-cred-restore.sh'


def _src(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and getattr(node.targets[0], 'id', None) == name):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found in app.py (ops #2727 not applied)')


def _ns(*names, **extra):
    g = {'os': os, 're': re, 'json': json, 'subprocess': subprocess, 'time': time,
         'BASE_DIR': str(REPO)}
    g.update(extra)
    return app_ns.load(*names, ns=g)


_CONSTS = ['_NR_CRED_RB_UNIT', '_NR_CRED_RB_SCRIPT', '_NR_CRED_RB_DIR', '_NR_CRED_RB_COPY',
           '_NR_CRED_RB_LOG', '_NR_CRED_RB_SCRIPT_SRC', '_NR_CRED_RB_FIX_MARK']

# --------------------------------------------------------------------------- #
# The broker: the fourth fixed systemd-run shape
# --------------------------------------------------------------------------- #


@pytest.fixture(scope='module')
def broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_nrcr_test', BROKER_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


NRCR = ['systemd-run', '--unit=infratak-nodered-cred-restore',
        '--description=infra-TAK restore Node-RED saved passwords after rollback (detached)',
        '--property=StandardOutput=append:/var/log/infratak-nodered-cred-restore.log',
        '--property=StandardError=append:/var/log/infratak-nodered-cred-restore.log',
        '--setenv=PATH=/usr/sbin:/usr/bin:/sbin:/bin', '--no-block', '--collect',
        '/bin/bash', '/var/lib/infratak-nodered-cred-restore.sh']
OSUP = ['systemd-run', '--unit=infratak-os-upgrade',
        '--description=infra-TAK OS upgrade Ubuntu 22.04 -> 24.04 (detached)',
        '--property=StandardOutput=append:/var/log/infratak-os-upgrade.log',
        '--property=StandardError=append:/var/log/infratak-os-upgrade.log',
        '--setenv=DEBIAN_FRONTEND=noninteractive', '--setenv=PATH=/usr/sbin:/usr/bin:/sbin:/bin',
        '--setenv=RELEASE_UPGRADER_NO_SCREEN=1', '--no-block',
        '/bin/bash', '/var/lib/infratak-os-upgrade.sh']


def test_broker_accepts_exactly_the_shape_the_console_sends(broker):
    broker._check_systemd_run(NRCR)
    broker._check_systemd_run(OSUP)                      # the other shapes are unchanged
    g = _ns(*_CONSTS, '_nodered_cred_rollback_unit_cmd')
    assert g['_nodered_cred_rollback_unit_cmd']() == NRCR


def _variants():
    yield 'other unit', [a + '2' if a.startswith('--unit=') else a for a in NRCR]
    yield 'unit with .service', [a + '.service' if a.startswith('--unit=') else a for a in NRCR]
    yield 'other script', [a + '.bak' if a.startswith('/var/lib') else a for a in NRCR]
    yield 'home script', NRCR[:-1] + ['/home/takwerx/x.sh']
    yield 'extra positional', NRCR + ['--really']
    yield 'extra arg after script', NRCR + ['/etc/shadow']
    yield 'no script', NRCR[:-2]
    yield 'sh not bash', [('/bin/sh' if a == '/bin/bash' else a) for a in NRCR]
    yield 'BASH_ENV', NRCR[:6] + ['--setenv=BASH_ENV=/tmp/x'] + NRCR[6:]
    yield 'LD_PRELOAD', NRCR[:6] + ['--setenv=LD_PRELOAD=/tmp/x.so'] + NRCR[6:]
    yield 'DEBIAN_FRONTEND (osup/kpatch only)', NRCR[:6] + ['--setenv=DEBIAN_FRONTEND=noninteractive'] + NRCR[6:]
    yield 'NO_SCREEN (osup only)', NRCR[:6] + ['--setenv=RELEASE_UPGRADER_NO_SCREEN=1'] + NRCR[6:]
    yield 'PATH hijack', [a.replace('PATH=/usr/sbin:/usr/bin:/sbin:/bin', 'PATH=/tmp:/usr/bin') for a in NRCR]
    yield 'key-only setenv', [a.replace('--setenv=PATH=/usr/sbin:/usr/bin:/sbin:/bin', '--setenv=PATH') for a in NRCR]
    yield 'unknown flag', NRCR[:1] + ['--pty'] + NRCR[1:]
    yield 'User property', NRCR[:5] + ['--property=User=root'] + NRCR[5:]
    yield 'ExecStartPre', NRCR[:5] + ['--property=ExecStartPre=/bin/sh -c id'] + NRCR[5:]
    yield 'other log', [a.replace('/var/log/infratak-nodered-cred-restore.log', '/var/log/other.log') for a in NRCR]
    yield 'log of another job', [a.replace('infratak-nodered-cred-restore.log', 'infratak-os-upgrade.log') for a in NRCR]
    yield 'no unit', [a for a in NRCR if not a.startswith('--unit=')]
    yield 'osup unit, nrcr script', [('--unit=infratak-os-upgrade' if a.startswith('--unit=') else a) for a in NRCR]
    yield 'nrcr unit, osup script', [('/var/lib/infratak-os-upgrade.sh' if a.endswith('.sh') else a) for a in NRCR]
    yield 'nrcr unit, kernel-patch script', [('/var/lib/infratak-kernel-patch.sh' if a.endswith('.sh') else a) for a in NRCR]
    yield 'nrcr unit, migrate script', NRCR[:-1] + ['/opt/infratak/scripts/migrate-console-nonroot.sh']


@pytest.mark.parametrize('label,argv', list(_variants()), ids=[v[0] for v in _variants()])
def test_broker_refuses_every_one_token_variant(broker, label, argv):
    with pytest.raises(broker.Denied):
        broker._check_systemd_run(argv)


def test_this_unit_name_does_not_open_the_other_shapes(broker):
    # The os-upgrade shape with this unit name, and this shape with the os-upgrade script.
    argv = [('--unit=infratak-nodered-cred-restore' if a.startswith('--unit=') else a) for a in OSUP]
    with pytest.raises(broker.Denied):
        broker._check_systemd_run(argv)


def test_broker_allowlist_literals_are_pinned(broker):
    assert broker._NRCR_UNIT_NAME == 'infratak-nodered-cred-restore'
    assert broker._NRCR_SCRIPT == '/var/lib/infratak-nodered-cred-restore.sh'
    assert broker._NRCR_LOG == '/var/log/infratak-nodered-cred-restore.log'
    assert broker._NRCR_ALLOWED_SETENV == {'PATH=/usr/sbin:/usr/bin:/sbin:/bin'}
    assert broker._NRCR_ALLOWED_PROPERTIES == {
        'StandardOutput=append:/var/log/infratak-nodered-cred-restore.log',
        'StandardError=append:/var/log/infratak-nodered-cred-restore.log'}


def test_broker_paths_for_the_job_state(broker):
    for ok in ('/var/lib/infratak-nodered-cred-restore.sh',
               '/var/lib/infratak-nodered-cred-restore',
               '/var/lib/infratak-nodered-cred-restore/flows_cred.json',
               '/var/log/infratak-nodered-cred-restore.log'):
        assert broker._path_allowed(ok), ok
    for bad in ('/var/lib/infratak-nodered-cred-restore.sh.bak',
                '/var/lib/infratak-nodered-cred-restoreX/flows_cred.json',
                '/var/lib/infratak-nodered-cred-restore/../x',
                '/var/lib/nodered-cred-restore.sh'):
        with pytest.raises(broker.Denied):
            broker._path_allowed(bad)


def test_every_new_path_has_a_class(broker):
    # The table test (every PATH_ALLOW entry has a PATH_CLASS entry) covers the whole file; this
    # names the three new entries so a rename in one place fails here with a clear message.
    classes = broker.PATH_CLASS
    assert classes['/var/lib/infratak-nodered-cred-restore/'] == 'validated'
    assert classes['/var/lib/infratak-nodered-cred-restore.sh'] == 'asset'


# --------------------------------------------------------------------------- #
# The job script, run for real against a fake docker
# --------------------------------------------------------------------------- #

FAKE_DOCKER = r'''#!/bin/bash
# fake docker for ops #2727 tests. State lives in $FAKE_DIR.
D="$FAKE_DIR"
case "$1" in
  inspect)
    echo "inspect" >> "$D/calls"
    [ -f "$D/state" ] || exit 1
    cat "$D/state"
    ;;
  restart)
    echo "restart" >> "$D/calls"
    exit "${FAKE_RESTART_RC:-0}"
    ;;
  exec)
    shift
    if [ "$1" = "-i" ]; then
      echo "write" >> "$D/calls"
      [ -n "${FAKE_WRITE_FAIL:-}" ] && exit 1
      if [ -n "${FAKE_WRITE_SHORT:-}" ]; then head -c 3 > "$D/live"; else cat > "$D/live"; fi
      exit 0
    fi
    # ops #3162: the mode step, run for real on a local flows file
    case "$*" in
      *chmod*)
        echo "mode" >> "$D/calls"
        [ -f "$D/flows.json" ] && sh -c "$4" sh "$D/flows.json"
        exit 0 ;;
    esac
    # size query
    lk=free
    if [ -f "$FAKE_LOCK" ]; then
      pid=$(cut -d' ' -f1 "$FAKE_LOCK")
      kill -0 "$pid" 2>/dev/null && lk=held
    fi
    echo "size lock=$lk" >> "$D/calls"
    [ -f "$D/live" ] || exit 1
    [ -n "${FAKE_UNREADABLE:-}" ] && exit 1
    wc -c < "$D/live"
    ;;
  *) echo "unexpected: $*" >> "$D/calls"; exit 99 ;;
esac
'''

SAVED = json.dumps({'tls_tak': {'x': 1}, 'node-1': {'user': 'u', 'password': 'p'}, '$': 'enc'})
TLS_ONLY = json.dumps({'tls_tak': {'x': 1}})
STATE_UP = 'true 2026-12-30T17:00:00.000000000Z\n'


class Box:
    def __init__(self, tmp):
        self.root = tmp / 'root'
        self.fake = tmp / 'fake'
        self.root.mkdir()
        self.fake.mkdir()
        self.bin = self.fake / 'docker'
        self.bin.write_text(FAKE_DOCKER)
        self.bin.chmod(0o755)
        self.copy = self.root / 'var/lib/infratak-nodered-cred-restore/flows_cred.json'
        self.lock = self.root / 'var/lib/takwerx-console/post-update.lock'
        self.live = self.fake / 'live'
        (self.fake / 'state').write_text(STATE_UP)

    def save(self, text=SAVED):
        self.copy.parent.mkdir(parents=True, exist_ok=True)
        self.copy.write_text(text)

    def set_live(self, text):
        self.live.write_text(text)

    def calls(self):
        f = self.fake / 'calls'
        return f.read_text().split() if f.exists() else []

    def env(self, **extra):
        e = {'PATH': os.environ['PATH'], 'NRCR_ROOT': str(self.root), 'NRCR_DOCKER': str(self.bin),
             'FAKE_DIR': str(self.fake), 'FAKE_LOCK': str(self.lock),
             'NRCR_INITIAL_DELAY': '0', 'NRCR_PHASE_A_MAX': '1', 'NRCR_DEADLINE': '6',
             'NRCR_STABLE': '0.2', 'NRCR_POLL': '0.2', 'NRCR_MIN_WAIT': '1'}
        e.update(extra)
        return e

    def run(self, **extra):
        return subprocess.run(['bash', str(SCRIPT)], env=self.env(**extra), capture_output=True,
                              text=True, timeout=60)


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def _code_lines(text):
    return [l for l in text.splitlines() if not l.lstrip().startswith('#')]


def test_script_parses_in_bash():
    r = subprocess.run(['bash', '-n', str(SCRIPT)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_script_writes_the_file_in_the_private_form_never_docker_cp():
    code = '\n'.join(_code_lines(SCRIPT.read_text()))
    assert not re.search(r'\bcp\b', code)               # no `docker cp`, no plain cp
    assert "umask 077; rm -f \"$1.new\"; cat > \"$1.new\" && mv -f \"$1.new\" \"$1\"" in code
    # the same form the fixed nodered/deploy.sh uses
    deploy = (REPO / 'nodered' / 'deploy.sh').read_text()
    assert "umask 077; rm -f \"$1.new\"; cat > \"$1.new\" && mv -f \"$1.new\" \"$1\"" in deploy


def test_restores_when_the_live_file_lost_its_passwords(box):
    # The bug: after the old deploy the live file holds only the TLS entry (smaller than saved).
    box.save()
    box.set_live(TLS_ONLY)
    r = box.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.live.read_text() == SAVED
    assert 'write' in box.calls() and box.calls().count('restart') == 1
    assert not box.copy.exists()                       # deleted on success
    assert 'restored' in r.stdout


def test_an_unreadable_live_file_counts_as_empty(box):
    # root:root 600 file: Node-RED (uid 1000) cannot read it, so the size reads as 0 and the job
    # tries the restore. Here the file stays unreadable after the write, so the size check fails
    # and the job KEEPS the copy and does not restart.
    box.save()
    box.set_live(TLS_ONLY)
    r = box.run(FAKE_UNREADABLE='1')
    assert 'write' in box.calls()
    assert r.returncode == 1
    assert box.copy.exists()
    assert 'restart' not in box.calls()


def test_never_makes_the_live_file_smaller(box):
    # A user saved MORE passwords after the rollback: same size or bigger is left alone.
    box.save()
    bigger = SAVED[:-1] + ', "node-2": {"user": "u2", "password": "p2"}}'
    box.set_live(bigger)
    r = box.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.live.read_text() == bigger
    assert 'write' not in box.calls() and 'restart' not in box.calls()
    box.save()
    box.set_live(SAVED)                                # exactly the same size: also left alone
    assert box.run().returncode == 0
    assert 'write' not in box.calls()


def test_live_file_missing_is_restored(box):
    box.save()                                         # no live file at all: fake exec returns 1 -> size 0
    r = box.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.live.read_text() == SAVED
    assert not box.copy.exists()


def test_a_failed_write_keeps_the_copy_and_does_not_restart(box):
    box.save()
    box.set_live(TLS_ONLY)
    r = box.run(FAKE_WRITE_FAIL='1')
    assert r.returncode == 1
    assert box.copy.read_text() == SAVED
    assert 'restart' not in box.calls()
    assert str(box.copy) in r.stdout                   # the path is logged for the operator
    assert box.live.read_text() == TLS_ONLY


def test_a_short_write_is_caught_by_the_size_check(box):
    box.save()
    box.set_live(TLS_ONLY)
    r = box.run(FAKE_WRITE_SHORT='1')
    assert r.returncode == 1
    assert box.copy.exists() and 'restart' not in box.calls()


def test_a_failed_restart_still_leaves_the_file_back_and_removes_the_copy(box):
    box.save()
    box.set_live(TLS_ONLY)
    r = box.run(FAKE_RESTART_RC='1')
    assert r.returncode == 1
    assert box.live.read_text() == SAVED and not box.copy.exists()
    assert 'restart Node-RED by hand' in r.stdout


def test_no_saved_copy_does_nothing(box):
    r = box.run()
    assert r.returncode == 0
    assert box.calls() == []                           # docker was never called


@pytest.mark.parametrize('bad', ['', '{}', '[]', 'not json', '"x"'])
def test_a_saved_copy_that_is_not_a_non_empty_object_is_left_and_nothing_runs(box, bad):
    box.save(bad)
    box.set_live(TLS_ONLY)
    r = box.run()
    if bad == '':
        assert r.returncode == 0                       # an empty file counts as no copy
    else:
        assert r.returncode == 1 and box.copy.exists()
    assert box.calls() == [] and box.live.read_text() == TLS_ONLY


def test_waits_for_the_post_update_deploy_to_end_before_it_looks_at_the_file(box):
    box.save()
    box.set_live(TLS_ONLY)
    holder = subprocess.Popen(['sleep', '60'])
    try:
        box.lock.parent.mkdir(parents=True)
        box.lock.write_text(f'{holder.pid} 10.5.1')
        t0 = time.time()
        p = subprocess.Popen(['bash', str(SCRIPT)], env=box.env(NRCR_PHASE_A_MAX='5'),
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(2.0)
        assert p.poll() is None, 'the job did not wait for the live lock'
        assert box.calls().count('inspect') == 0       # it did not even look at the container
        holder.kill()
        holder.wait()
        box.lock.unlink()                              # what the post-update thread does at its end
        out, _ = p.communicate(timeout=30)
        assert p.returncode == 0, out
        assert time.time() - t0 >= 2.0
        assert box.live.read_text() == SAVED
        assert 'lock=held' not in box.calls()          # no query ran while the lock was live
    finally:
        holder.kill()


def test_a_dead_holder_is_not_waited_for(box):
    box.save()
    box.set_live(TLS_ONLY)
    box.lock.parent.mkdir(parents=True)
    box.lock.write_text('999999 10.5.1')               # no such pid
    r = box.run()
    assert r.returncode == 0 and box.live.read_text() == SAVED


def test_gives_up_when_nodered_never_runs_and_keeps_the_copy(box):
    box.save()
    box.set_live(TLS_ONLY)
    (box.fake / 'state').unlink()                      # docker inspect fails
    r = box.run(NRCR_DEADLINE='2')
    assert r.returncode == 1
    assert box.copy.exists() and 'write' not in box.calls() and 'restart' not in box.calls()
    assert box.live.read_text() == TLS_ONLY


def test_still_checks_the_file_at_the_deadline_when_the_lock_never_ends(box):
    box.save()
    box.set_live(TLS_ONLY)
    holder = subprocess.Popen(['sleep', '60'])
    try:
        box.lock.parent.mkdir(parents=True)
        box.lock.write_text(f'{holder.pid} 10.5.1')
        r = box.run(NRCR_DEADLINE='2', NRCR_PHASE_A_MAX='5')
        assert 'still held at the deadline' in r.stdout
        assert r.returncode == 0 and box.live.read_text() == SAVED
    finally:
        holder.kill()


# --------------------------------------------------------------------------- #
# ops #3162: on RHEL the old console takes its deploy lock many minutes after it starts
# --------------------------------------------------------------------------- #


def _default(name):
    m = re.search(r'\$\{NRCR_%s:-(\d+)\}' % name, SCRIPT.read_text())
    return int(m.group(1))


def test_the_wait_outlasts_the_old_consoles_selinux_hold():
    # Before it takes the lock, the console may hold startup for the policy canary, then run its
    # startup migrations (15 minutes allowed here). The deploy itself then needs its own time.
    hold = sum(int(n) for n in re.findall(r'_wait\((\d+)\)', _src('_startup_selinux_policy_canary')))
    assert hold >= 360
    assert _default('PHASE_A_MAX') >= hold + 900
    assert _default('DEADLINE') >= _default('PHASE_A_MAX') + 1500


def test_rocky9_timing_the_lock_comes_after_the_selinux_hold(box):
    # fi-20270102-025416 rocky-9 at 1/100 of real time, with the script's own default waits: job
    # start 04:38:42, deploy lock 04:47:09 (507 s later), deploy done 04:49:30.
    scale = 100
    waits = {f'NRCR_{n}': str(_default(n) // scale) for n in ('INITIAL_DELAY', 'PHASE_A_MAX', 'DEADLINE')}
    box.save()
    box.set_live(SAVED)                                # intact until the old deploy runs
    p = subprocess.Popen(['bash', str(SCRIPT)], env=box.env(**waits), stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True)
    holder = None
    try:
        time.sleep((507 - _default('INITIAL_DELAY')) / scale)
        holder = subprocess.Popen(['sleep', '60'])
        box.lock.parent.mkdir(parents=True)
        box.lock.write_text(f'{holder.pid} 10.5.1')
        box.set_live(TLS_ONLY)                         # what the old deploy.sh leaves
        time.sleep(141 / scale)
        holder.kill()
        holder.wait()
        box.lock.unlink()
        out, _ = p.communicate(timeout=60)
        assert box.live.read_text() == SAVED, out
        assert p.returncode == 0 and box.calls().count('restart') == 1, out
        assert not box.copy.exists()
    finally:
        p.kill()
        if holder:
            holder.kill()


def test_with_no_deploy_seen_the_saved_copy_stays(box):
    box.save()
    box.set_live(SAVED)
    r = box.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.copy.read_text() == SAVED
    assert str(box.copy) in r.stdout
    assert 'write' not in box.calls() and 'restart' not in box.calls()


def test_after_a_seen_deploy_that_left_the_file_intact_the_copy_is_removed(box):
    box.save()
    box.set_live(SAVED)
    holder = subprocess.Popen(['sleep', '60'])
    try:
        box.lock.parent.mkdir(parents=True)
        box.lock.write_text(f'{holder.pid} 10.5.1')
        p = subprocess.Popen(['bash', str(SCRIPT)], env=box.env(NRCR_PHASE_A_MAX='5'),
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(1.0)
        holder.kill()
        holder.wait()
        box.lock.unlink()
        out, _ = p.communicate(timeout=30)
        assert p.returncode == 0, out
        assert not box.copy.exists() and 'write' not in box.calls()
    finally:
        holder.kill()


# --------------------------------------------------------------------------- #
# The console side: prepare (read only), start (stage + systemd-run)
# --------------------------------------------------------------------------- #


class _CP:
    def __init__(self, rc=0, out='', err=''):
        self.returncode, self.stdout, self.stderr = rc, out, err


def _git(cwd, *args):
    subprocess.run(['git', '-c', 'user.email=t@example.invalid', '-c', 'user.name=t',
                    '-c', 'commit.gpgsign=false'] + list(args), cwd=cwd, check=True,
                   capture_output=True, text=True)


def _rev(cwd):
    return subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=cwd, capture_output=True, text=True,
                          check=True).stdout.strip()


@pytest.fixture
def two_releases(tmp_path):
    """A real git repo: an old release (deploy.sh restores with docker cp) and a fixed one."""
    repo = tmp_path / 'repo'
    (repo / 'nodered').mkdir(parents=True)
    _git(repo, 'init', '-q')
    (repo / 'nodered' / 'deploy.sh').write_text('docker cp /x nodered:/data/flows_cred.json\n')
    _git(repo, 'add', '-A')
    _git(repo, 'commit', '-q', '-m', 'old')
    old = _rev(repo)
    (repo / 'nodered' / 'deploy.sh').write_text('_cp_private_into() { :; }\n_cp_private_into a b\n')
    _git(repo, 'commit', '-q', '-a', '-m', 'fixed')
    return str(repo), old, _rev(repo)


def _prepare_ns(run):
    sp = type('subprocess', (), {'run': staticmethod(run), 'TimeoutExpired': subprocess.TimeoutExpired})
    g = _ns(*_CONSTS, '_rollback_git', '_nodered_cred_rollback_prepare', subprocess=sp,
            _sudo_wrap=lambda c: list(c))
    return g


def _runner(live):
    calls = []

    def run(argv, **kw):
        calls.append(list(argv))
        if argv[0] == 'git':
            return subprocess.run(argv, **kw)
        return live(argv)
    return run, calls


def test_prepare_returns_the_copy_for_a_release_without_the_fix(two_releases):
    repo, old, new = two_releases
    run, calls = _runner(lambda argv: _CP(0, SAVED))
    g = _prepare_ns(run)
    prep = g['_nodered_cred_rollback_prepare'](repo, old)
    assert prep and prep['cred'] == SAVED
    assert prep['script'].startswith('#!/bin/bash') and 'nodered-cred-restore' in prep['script']
    docker = [c for c in calls if c[0] != 'git']
    assert docker == [['docker', 'exec', 'nodered', 'cat', '/data/flows_cred.json']]   # read only


def test_prepare_skips_a_release_that_already_has_the_fix(two_releases):
    repo, old, new = two_releases
    run, calls = _runner(lambda argv: _CP(0, SAVED))
    g = _prepare_ns(run)
    assert g['_nodered_cred_rollback_prepare'](repo, new) is None
    assert [c for c in calls if c[0] != 'git'] == []             # not even the container is read


@pytest.mark.parametrize('live', [
    _CP(1, '', 'No such container'),        # no Node-RED on this box
    _CP(0, ''),                             # empty file
    _CP(0, '{}'),                           # no saved configs
    _CP(0, 'not json'),
    _CP(0, '[1]'),
], ids=['no-container', 'empty', 'empty-object', 'not-json', 'list'])
def test_prepare_returns_none_when_there_is_nothing_worth_keeping(two_releases, live):
    repo, old, new = two_releases
    g = _prepare_ns(_runner(lambda argv: live)[0])
    assert g['_nodered_cred_rollback_prepare'](repo, old) is None


def test_prepare_returns_none_for_an_unknown_target_and_never_raises(two_releases):
    repo, old, new = two_releases
    g = _prepare_ns(_runner(lambda argv: _CP(0, SAVED))[0])
    assert g['_nodered_cred_rollback_prepare'](repo, 'no-such-release') is None

    def boom(argv, **kw):
        raise OSError('boom')
    g2 = _prepare_ns(boom)
    assert g2['_nodered_cred_rollback_prepare'](repo, old) is None


def _start_ns(run, write_priv=None, makedirs=None):
    events = []
    sp = type('subprocess', (), {'run': staticmethod(run)})
    g = _ns(*_CONSTS, '_nodered_cred_rollback_unit_cmd', '_nodered_cred_rollback_start',
            subprocess=sp, _sudo_wrap=lambda c: list(c),
            _makedirs_priv=makedirs or (lambda p, mode=None: events.append(('dir', p, mode))),
            _write_priv=write_priv or (lambda p, c, mode='w', perm=None, atomic=None:
                                       events.append(('write', p, perm, atomic))))
    return g, events


def test_start_stages_a_root_only_copy_then_the_script_then_the_unit():
    cmds = []
    g, events = _start_ns(lambda argv, **kw: (cmds.append(list(argv)), _CP(0))[1])
    assert g['_nodered_cred_rollback_start']({'cred': SAVED, 'script': '#!/bin/bash\n'}) == ''
    assert events == [
        ('dir', '/var/lib/infratak-nodered-cred-restore', 0o700),
        ('write', '/var/lib/infratak-nodered-cred-restore/flows_cred.json', 0o600, True),
        ('write', '/var/lib/infratak-nodered-cred-restore.sh', 0o755, None)]
    assert cmds == [NRCR]                                        # exactly one command: the unit


def test_start_reports_a_refused_unit_and_removes_the_copy():
    cmds = []

    def run(argv, **kw):
        cmds.append(list(argv))
        return _CP(1, '', 'Unit infratak-nodered-cred-restore.service already exists.') \
            if argv[0] == 'systemd-run' else _CP(0)
    g, _ = _start_ns(run)
    why = g['_nodered_cred_rollback_start']({'cred': SAVED, 'script': '#!/bin/bash\n'})
    assert 'already exists' in why
    assert ['rm', '-f', '/var/lib/infratak-nodered-cred-restore/flows_cred.json'] in cmds


def test_start_reports_a_write_error_and_does_not_start_the_unit():
    cmds = []

    def bad_write(p, c, mode='w', perm=None, atomic=None):
        raise OSError('disk full')
    g, _ = _start_ns(lambda argv, **kw: (cmds.append(list(argv)), _CP(0))[1], write_priv=bad_write)
    why = g['_nodered_cred_rollback_start']({'cred': SAVED, 'script': 'x'})
    assert 'disk full' in why
    assert not any(c[0] == 'systemd-run' for c in cmds)


# --------------------------------------------------------------------------- #
# The rollback route: the job starts last, only when needed, and never stops the rollback
# --------------------------------------------------------------------------- #

flask = pytest.importorskip('flask')
werkzeug_security = pytest.importorskip('werkzeug.security')
PASSWORD = 'right-pw'
PWHASH = werkzeug_security.generate_password_hash(PASSWORD, method='pbkdf2:sha256')

_ROUTE_FUNCS = ['verify_password', 'hash_password', '_hash_method_error', 'stored_hash_unusable',
                '_require_admin_password', 'console_rollback_api',
                '_rollback_git', '_rollback_resolve_target', '_rollback_current_ref',
                '_console_release_const', '_rollback_pin_short', '_rollback_pin_changes',
                '_rollback_pin_message', '_rollback_redis_hazard', '_rollback_redis_hazard_here',
                '_rollback_print_hazard', '_rollback_print_hazard_here',
                '_rollback_relay_slot_hazard', '_rollback_relay_slot_hazard_here',
                '_console_release_app_has']
_ROUTE_ASSIGNS = ['PASSWORD_HASH_METHOD', '_HASH_METHOD_ERRORS', 'check_password_hash',
                  'generate_password_hash', '_ROLLBACK_REPO_URL', '_ROLLBACK_REF_RE',
                  '_ROLLBACK_SHA_RE', '_ROLLBACK_PIN_WATCH']


def _route(prep=None, start_result='', editor_ref='', unhash=None, prep_raises=False):
    log = []
    state = {'settings': {'console_rollback': {'available': True, 'tag': 'v10.5.1'}}, 'log': log,
             'started_with': []}

    def _run(argv, **kw):
        r = _CP()
        if 'checkout' in argv:
            log.append('checkout')
        elif 'rev-parse' in argv and '--verify' in argv:
            r.stdout = 'a' * 40
        elif 'rev-parse' in argv:
            r.stdout = 'b' * 40
        elif 'symbolic-ref' in argv:
            r.stdout = 'dev'
        elif 'grep' in argv:
            r.returncode = 1
        return r

    def _prepare(console_dir, target):
        log.append('prepare')
        if prep_raises:
            raise RuntimeError('boom')
        return prep

    def _start(p):
        log.append('start')
        state['started_with'].append(p)
        return start_result

    g = {
        'jsonify': flask.jsonify, 'request': flask.request, 'os': os, 're': re,
        'subprocess': type('subprocess', (), {'run': staticmethod(_run)}),
        '__file__': str(REPO / 'app.py'), 'hashlib': __import__('hashlib'),
        '_werkzeug_check_password_hash': werkzeug_security.check_password_hash,
        '_werkzeug_generate_password_hash': werkzeug_security.generate_password_hash,
        'load_auth': lambda: {'password_hash': PWHASH},
        'load_settings': lambda: state['settings'],
        'save_settings': lambda s: state.__setitem__('settings', s),
        '_detached_console_restart': lambda: log.append('restart'),
        '_console_release_editor_ref': lambda d, t: editor_ref,
        '_mediamtx_editor_ref_lacks_hashing': lambda r: r == 'v2.1.14',
        '_mediamtx_editor_unhash_for_rollback':
            lambda s: (log.append('reset'), unhash or {'state': 'none', 'count': 0})[1],
        '_nodered_cred_rollback_prepare': _prepare,
        '_nodered_cred_rollback_start': _start,
    }
    app_ns.load(*_ROUTE_FUNCS, *_ROUTE_ASSIGNS, ns=g)
    app = flask.Flask(__name__)
    app.add_url_rule('/api/console/rollback', view_func=g['console_rollback_api'], methods=['POST'])
    state['client'] = app.test_client()
    return state


def _post(st):
    return st['client'].post('/api/console/rollback', json={'password': PASSWORD})


PREP = {'cred': SAVED, 'script': '#!/bin/bash\n'}


def test_route_starts_the_job_last_right_before_the_restart():
    st = _route(prep=PREP)
    r = _post(st)
    assert r.status_code == 200, r.get_json()
    d = r.get_json()
    assert d['ok'] is True and 'background job' in d['message']
    assert '<' not in d['message']                        # the console page shows it as HTML
    log = [x for x in st['log'] if x in ('prepare', 'checkout', 'reset', 'start', 'restart')]
    assert log == ['prepare', 'checkout', 'start', 'restart']
    assert st['started_with'] == [PREP]


def test_route_reads_the_live_file_before_the_checkout_moves_anything():
    log = _route(prep=PREP)
    _post(log)
    assert log['log'].index('prepare') < log['log'].index('checkout')


def test_route_without_a_need_starts_nothing_and_says_nothing():
    st = _route(prep=None)
    r = _post(st)
    assert r.status_code == 200
    assert 'start' not in st['log'] and st['log'][-1] == 'restart'
    assert 'Node-RED' not in r.get_json()['message']


def test_route_goes_on_with_a_note_when_the_job_cannot_start():
    st = _route(prep=PREP, start_result='Unit infratak-nodered-cred-restore.service already exists.')
    r = _post(st)
    d = r.get_json()
    assert r.status_code == 200 and d['ok'] is True
    assert 'Enter them again on the Node-RED page' in d['message']
    assert st['log'][-1] == 'restart'                     # the rollback is not stopped


def test_route_goes_on_when_the_read_step_raises():
    st = _route(prep=PREP, prep_raises=True)
    r = _post(st)
    assert r.status_code == 200 and r.get_json()['ok'] is True
    assert 'start' not in st['log'] and st['log'][-1] == 'restart'


def test_route_that_stops_after_the_checkout_leaves_no_job_behind():
    # ops #917 path: the editor password reset fails, the checkout is put back, no restart.
    st = _route(prep=PREP, editor_ref='v2.1.14', unhash={'state': 'fail', 'count': 0})
    r = _post(st)
    assert r.status_code == 500
    assert 'start' not in st['log'] and 'restart' not in st['log']


def test_the_real_route_calls_start_after_the_last_step_and_before_the_restart():
    route = _src('console_rollback_api')
    i_prep = route.index('_nodered_cred_rollback_prepare(')
    i_co = route.index("['checkout', '--force', target]")
    i_start = route.index('_nodered_cred_rollback_start(')
    i_rst = route.index('_detached_console_restart()')
    assert i_prep < i_co < i_start < i_rst
    assert route.index('pin_note =') < i_start               # after everything that can still stop it


# --------------------------------------------------------------------------- #
# ops #3162: an editor Deploy leaves flows.json 600; the old deploy.sh then keeps no user flow
# --------------------------------------------------------------------------- #

MODE_CMD = ['docker', 'exec', 'nodered', 'sh', '-c', '[ ! -O "$1" ] || chmod 644 "$1"',
            'sh', '/data/flows.json']


def _mode_ns(run):
    sp = type('subprocess', (), {'run': staticmethod(run), 'TimeoutExpired': subprocess.TimeoutExpired})
    return _ns(*_CONSTS, '_rollback_git', '_nodered_flows_rollback_readable', subprocess=sp,
               _sudo_wrap=lambda c: list(c))


def test_console_makes_the_flows_file_readable_only_for_a_release_without_the_fix(two_releases):
    repo, old, new = two_releases
    for target, want in ((old, [MODE_CMD]), (new, []), ('no-such-release', [])):
        run, calls = _runner(lambda argv: _CP(0))
        _mode_ns(run)['_nodered_flows_rollback_readable'](repo, target)
        assert [c for c in calls if c[0] != 'git'] == want


def test_console_mode_step_never_raises(two_releases):
    repo, old, new = two_releases

    def boom(argv, **kw):
        raise OSError('boom')
    _mode_ns(boom)['_nodered_flows_rollback_readable'](repo, old)


def test_the_mode_command_passes_the_broker():
    sys.path.insert(0, str(REPO / 'broker'))
    import takwerx_broker
    takwerx_broker.check_exec(list(MODE_CMD))


def test_the_route_sets_the_mode_before_the_restart_and_after_the_last_stop():
    route = _src('console_rollback_api')
    i_mode = route.index('_nodered_flows_rollback_readable(')
    assert route.index('pin_note =') < i_mode < route.index('_detached_console_restart()')


def test_the_job_keeps_the_flows_file_readable_while_it_waits(box):
    # A Deploy in the editor after the rollback click sets 600 again, before the old deploy runs.
    flows = box.fake / 'flows.json'
    flows.write_text('[]')
    flows.chmod(0o600)
    box.save()
    box.set_live(SAVED)
    holder = subprocess.Popen(['sleep', '60'])
    p = subprocess.Popen(['bash', str(SCRIPT)], env=box.env(NRCR_PHASE_A_MAX='5'),
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        time.sleep(1.0)
        assert flows.stat().st_mode & 0o777 == 0o644       # before the deploy lock
        box.lock.parent.mkdir(parents=True)
        box.lock.write_text(f'{holder.pid} 10.5.1')
        time.sleep(0.6)
        flows.chmod(0o600)
        time.sleep(1.0)
        assert flows.stat().st_mode & 0o777 == 0o644       # while the deploy runs
        holder.kill()
        holder.wait()
        box.lock.unlink()
        out, _ = p.communicate(timeout=30)
        assert p.returncode == 0, out
    finally:
        holder.kill()
        p.kill()
