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
"""Monitoring must not add load while the CPU is starved (GH #1104, ops #2273).

Reporter's box: the CPU was starved and Guard Dog's module checks, the metrics collector's jcmd and the
console's Authentik database polls all kept running, and each one made the starvation worse.

What this covers:
  * the shell guards (TAK Portal, CloudTAK) skip a run while CPU pressure is high, keep their failure
    count, and still run on every 5th minute (the control case: a calm CPU runs the check as before);
  * the metrics collector kills a timed-out child's WHOLE process group (the `sudo -u owner jcmd`
    grandchild kept the pipe open and the old code waited for it), and skips docker / jcmd / the Marti
    scrape while starved without turning a skipped tick into a wrong docker rate;
  * the console's background loops skip ticks while starved (capped), and its Authentik database polls
    tell the root broker when to give up, so a console timeout no longer leaves a `psql` running there;
  * the module guard units can no longer hang for ever (TimeoutStartSec).
"""

import ast
import importlib.util
import itertools
import os
import pathlib
import re
import sqlite3
import subprocess
import sys
import time
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
GD = REPO / 'scripts' / 'guarddog'
LIB = (GD / '_gd-tak-lib.sh').read_text()
WATCH = {n: (GD / f'tak-{n}-watch.sh').read_text() for n in ('takportal', 'cloudtak')}
APP = (REPO / 'app.py').read_text(encoding='utf-8')

PSI_CALM = 'some avg10=0.00 avg60=3.12 avg300=1.00 total=100\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
PSI_49 = 'some avg10=90.00 avg60=49.99 avg300=10.00 total=100\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
PSI_50 = 'some avg10=0.00 avg60=50.00 avg300=10.00 total=100\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
PSI_STARVED = 'some avg10=95.00 avg60=81.50 avg300=40.00 total=100\nfull avg10=60.00 avg60=50.00 avg300=9.00 total=0\n'


# ── shell guards ─────────────────────────────────────────────────────────────

@pytest.fixture
def box(tmp_path):
    calls = tmp_path / 'calls.log'
    state = tmp_path / 'state'
    logs = tmp_path / 'log'
    gd = tmp_path / 'gd'
    stubs = tmp_path / 'bin'
    for d in (state, logs, gd, stubs):
        d.mkdir()
    stack = tmp_path / 'stack'
    stack.mkdir()
    (stack / 'docker-compose.yml').write_text('services: {}\n')

    def sandbox(text):
        return (text.replace('/var/lib/takguard', str(state))
                    .replace('/var/log/takguard', str(logs))
                    .replace('/opt/tak-guarddog/', str(gd) + '/')
                    .replace('/proc/uptime', str(tmp_path / 'uptime')))

    (gd / '_gd-tak-lib.sh').write_text(sandbox(LIB))
    scripts = {}
    for n, text in WATCH.items():
        scripts[n] = tmp_path / f'{n}.sh'
        scripts[n].write_text(sandbox(text))
    alert = gd / 'send-alert-email.sh'
    alert.write_text('#!/bin/sh\necho "alert $1" >> %s\ncat >> %s\n' % (calls, tmp_path / 'alert-body.txt'))
    alert.chmod(0o755)
    # docker: the project dir label answers the stack folder; every service reads "exited"; every call is recorded.
    (stubs / 'docker').write_text(
        '#!/bin/sh\necho "docker $*" >> %s\n'
        'case "$1" in\n'
        '  inspect) case "$*" in *working_dir*) printf "%%s" "%s" ;; esac ;;\n'
        '  compose) case "$2" in config) echo tak-portal ;; esac ;;\n'
        '  ps) case "$*" in *State*) echo exited ;; *Status*) echo "Exited (1) 3 minutes ago" ;; esac ;;\n'
        'esac\nexit 0\n' % (calls, stack))
    (stubs / 'curl').write_text('#!/bin/sh\necho "curl $*" >> %s\nprintf "000 0.1"\nexit 7\n' % calls)
    for name in ('sleep', 'logger', 'timeout'):
        (stubs / name).write_text('#!/bin/sh\necho "%s $*" >> %s\n%sexit 0\n' % (
            name, calls, 'shift\nexec "$@"\n' if name == 'timeout' else ''))
    for f in stubs.iterdir():
        f.chmod(0o755)
    psi = tmp_path / 'psi-cpu'
    loadavg = tmp_path / 'loadavg'

    def run(which, psi_text=PSI_CALM, fails=2, extra_env=None):
        (tmp_path / 'uptime').write_text('1500.42 9999.00\n')
        for f in (calls, tmp_path / 'alert-body.txt'):
            if f.exists():
                f.unlink()
        if psi_text is None:
            if psi.exists():
                psi.unlink()
        else:
            psi.write_text(psi_text)
        if fails is not None:
            (state / f'{which}.failcount').write_text('%d\n' % fails)
        for f in state.glob('*_last_restart'):
            f.unlink()
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs, 'GD_ROOT_UID': str(os.getuid()),
               'GD_STACK_OWNER': str(os.getuid()), 'HOME': str(tmp_path / 'nohome'),
               'GD_PSI_CPU_FILE': str(psi), 'GD_LOADAVG_FILE': str(loadavg)}
        env.update(extra_env or {})
        r = subprocess.run(['bash', str(scripts[which])], capture_output=True, text=True, env=env, timeout=120)
        assert r.returncode == 0, r.stderr
        return calls.read_text() if calls.exists() else ''

    run.state = state
    run.restarts = logs / 'restarts.log'
    run.lib = gd / '_gd-tak-lib.sh'
    run.loadavg = loadavg
    run.psi = psi
    run.tmp = tmp_path
    return run


def _restarted(calls):
    return 'compose up -d' in calls or 'docker start' in calls or 'docker restart' in calls


def _failcount(box, which):
    return int((box.state / f'{which}.failcount').read_text().strip())


def test_takportal_calm_cpu_restarts_a_down_portal(box):
    """Control: with a calm CPU the third failed check recovers TAK Portal, as before."""
    assert _restarted(box('takportal', PSI_CALM))
    assert not (box.state / 'backoff-takportal.count').exists()


def test_takportal_skips_the_run_while_the_cpu_is_starved(box):
    calls = box('takportal', PSI_STARVED)
    assert calls == ''                       # not one docker, curl or mail call
    assert _failcount(box, 'takportal') == 2  # a skipped run is not a failed check
    assert (box.state / 'backoff-takportal.count').read_text().strip() == '1'
    log = box.restarts.read_text()
    assert 'backoff' in log and 'takportal' in log and 'CPU pressure 81%' in log


def test_cloudtak_skips_the_run_while_the_cpu_is_starved(box):
    assert box('cloudtak', PSI_CALM) != ''   # control: a calm run does look at docker
    assert box('cloudtak', PSI_STARVED) == ''
    assert (box.state / 'backoff-cloudtak.count').read_text().strip() == '1'


def test_the_check_still_runs_every_fifth_minute(box):
    """4 skipped runs, then the 5th does the check (and a down portal is restarted on it)."""
    for i in range(4):
        assert box('takportal', PSI_STARVED, fails=2) == '', f'run {i + 1} should be skipped'
    assert (box.state / 'backoff-takportal.count').read_text().strip() == '4'
    assert _restarted(box('takportal', PSI_STARVED, fails=2))
    assert not (box.state / 'backoff-takportal.count').exists()      # the streak starts again
    assert box('takportal', PSI_STARVED, fails=2) == ''


def test_a_calm_cpu_ends_the_streak(box):
    box('takportal', PSI_STARVED)
    assert (box.state / 'backoff-takportal.count').exists()
    box('takportal', PSI_CALM, fails=0)
    assert not (box.state / 'backoff-takportal.count').exists()


def test_one_log_line_per_streak(box):
    for _ in range(3):
        box('takportal', PSI_STARVED)
    assert box.restarts.read_text().count('skipping this check') == 1


def test_pressure_threshold_is_fifty_percent_of_avg60(box):
    assert box('takportal', PSI_49) != ''
    assert box('takportal', PSI_50) == ''


def test_without_psi_the_load_average_decides(box):
    """RHEL 9 kernels and containers have no /proc/pressure/cpu: load >= 3 x CPUs means starved."""
    box.loadavg.write_text('13.20 12.00 9.00 4/900 1234\n')
    assert box('takportal', None, extra_env={'GD_NCPU': '4'}) == ''
    box.loadavg.write_text('11.90 12.00 9.00 4/900 1234\n')
    assert box('takportal', None, extra_env={'GD_NCPU': '4'}) != ''
    assert 'load average 13 on 4 CPUs' in box.restarts.read_text()


def test_unreadable_pressure_and_load_never_blocks_the_check(box):
    assert box('takportal', None, extra_env={'GD_LOADAVG_FILE': '/nonexistent/loadavg'}) != ''


def test_a_state_dir_that_cannot_be_written_does_not_skip_for_ever(box):
    """No count kept = no cap: the run must go ahead rather than skip every minute."""
    blocker = box.tmp / 'not-a-dir'
    blocker.write_text('x')
    r = subprocess.run(
        ['bash', '-c', 'source "$1"; gd_backoff_skip takportal; echo rc=$?', 'x', str(box.run if False else box.lib)],
        capture_output=True, text=True, timeout=30,
        env={'PATH': '/usr/bin:/bin', 'GD_PSI_CPU_FILE': str(box.psi), 'GD_BACKOFF_DIR': str(blocker / 'sub')})
    box.psi.write_text(PSI_STARVED)
    r = subprocess.run(
        ['bash', '-c', 'source "$1"; gd_backoff_skip takportal; echo rc=$?', 'x', str(box.lib)],
        capture_output=True, text=True, timeout=30,
        env={'PATH': '/usr/bin:/bin', 'GD_PSI_CPU_FILE': str(box.psi), 'GD_BACKOFF_DIR': str(blocker / 'sub')})
    assert 'rc=1' in r.stdout


# ── metrics collector ────────────────────────────────────────────────────────

def _collector():
    spec = importlib.util.spec_from_file_location('tak_metrics_collector_2273', GD / 'tak-metrics-collector.py')
    mod = importlib.util.module_from_spec(spec)
    old, sys.dont_write_bytecode = sys.dont_write_bytecode, True   # a __pycache__ in scripts/guarddog breaks the template scans
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = old
    return mod


def _dead(pid):
    r = subprocess.run(['ps', '-o', 'stat=', '-p', str(pid)], capture_output=True, text=True)
    return not r.stdout.strip() or r.stdout.strip().startswith('Z')


def test_run_timeout_kills_the_grandchild_and_returns_at_once(tmp_path):
    """`sudo -u owner jcmd` is a child of a child. The old subprocess.run killed only the first one and then
    waited for the pipe the grandchild held (80 s and more in public #1104)."""
    c = _collector()
    pidfile = tmp_path / 'grandchild.pid'
    t0 = time.time()
    r = c._run(['sh', '-c', 'sleep 25 & echo $! > "%s"; wait' % pidfile], timeout=1)
    took = time.time() - t0
    assert r is None
    assert took < 8, f'_run waited {took:.1f}s for the grandchild'
    pid = int(pidfile.read_text())
    for _ in range(40):
        if _dead(pid):
            break
        time.sleep(0.1)
    try:
        assert _dead(pid), 'the grandchild is still running'
    finally:
        if not _dead(pid):
            os.kill(pid, 9)


def test_run_still_returns_output_and_exit_code():
    c = _collector()
    r = c._run(['sh', '-c', 'echo out; echo err >&2; exit 3'])
    assert (r.returncode, r.stdout, r.stderr) == (3, 'out\n', 'err\n')
    assert c._run(['/nonexistent/binary']) is None


def test_collector_pressure_rule(tmp_path):
    c = _collector()
    f = tmp_path / 'psi'
    c.PSI_CPU_FILE = str(f)
    for text, want in ((PSI_CALM, False), (PSI_49, False), (PSI_50, True), (PSI_STARVED, True)):
        f.write_text(text)
        assert c._cpu_starved() is want
    c.PSI_CPU_FILE = str(tmp_path / 'missing')           # no PSI: load average vs 3 x CPUs
    load = tmp_path / 'loadavg'
    c.LOADAVG_FILE = str(load)
    ncpu = os.cpu_count() or 1
    load.write_text('%d.00 1.00 1.00 1/2 3\n' % (3 * ncpu))
    assert c._cpu_starved() is True
    load.write_text('%d.90 1.00 1.00 1/2 3\n' % (3 * ncpu - 1))
    assert c._cpu_starved() is False
    c.LOADAVG_FILE = str(tmp_path / 'missing-too')
    assert c._cpu_starved() is False                     # cannot tell: never block the samples


class _Stop(Exception):
    pass


def _run_collector(tmp_path, monkeypatch, starved, ticks):
    """main() for `ticks` loops, one slow tick (60 s of fake time) per loop; every forking sample is a stub."""
    c = _collector()
    psi = tmp_path / 'psi'
    psi.write_text(PSI_STARVED if starved else PSI_CALM)
    c.PSI_CPU_FILE = str(psi)
    c.DB_PATH = str(tmp_path / 'metrics.db')
    c.CONF_PATH = str(tmp_path / 'no-conf.json')
    t0 = 1_700_000_000
    clock = itertools.count(t0, 60)
    now = {'t': t0}

    def fake_now():
        now['t'] = next(clock)
        return now['t']

    n = {'docker': 0, 'scrape': 0, 'bridge': 0, 'sleep': 0}

    def docker_stats():
        n['docker'] += 1
        return {'tak': dict(cpu_pct=1.0, mem_mb=1.0, net_rx=now['t'] * 100, net_tx=0, blk_r=0, blk_w=0)}

    def scrape(_pass):
        n['scrape'] += 1
        return dict(heap_used_mb=1, heap_committed_mb=2, clients_connected=3, scrape_ok=1)

    def bridges():
        n['bridge'] += 1
        return {}

    def sleep(_s):
        n['sleep'] += 1
        if n['sleep'] >= ticks:
            raise _Stop()

    monkeypatch.setattr(c, '_now', fake_now)
    monkeypatch.setattr(c, 'read_docker_stats', docker_stats)
    monkeypatch.setattr(c, 'scrape_marti', scrape)
    monkeypatch.setattr(c, 'docker_bridge_map', bridges)
    monkeypatch.setattr(c, 'default_iface', lambda: None)
    monkeypatch.setattr(c, 'read_net_dev', lambda: {})
    monkeypatch.setattr(c, 'read_tcp_conns', lambda: {})
    monkeypatch.setattr(c, 'read_host_sys', lambda prev: (
        dict(cpu_pct=1.0, mem_used_mb=1, mem_avail_mb=1, swap_used_mb=0, disk_used_pct=1.0,
             load_1=1.0, load_5=1.0, load_15=1.0), prev))
    # The collector gets its own time stand-in (ops #1446): patching time.sleep on the shared module
    # would record other threads' sleeps too.
    monkeypatch.setattr(c, 'time', types.SimpleNamespace(time=time.time, sleep=sleep))
    with pytest.raises(_Stop):
        c.main()
    db = sqlite3.connect(c.DB_PATH)
    rows = dict(
        docker=db.execute('SELECT ts, net_rx_bytes_s FROM docker_stats ORDER BY ts').fetchall(),
        marti=db.execute('SELECT ts FROM marti').fetchall(),
        host_sys=db.execute('SELECT ts FROM host_sys').fetchall())
    db.close()
    return n, rows


def test_collector_calm_cpu_samples_everything_every_tick(tmp_path, monkeypatch):
    """Control: calm CPU, five slow ticks, five docker / jcmd / Marti samples."""
    n, rows = _run_collector(tmp_path, monkeypatch, starved=False, ticks=5)
    assert n['scrape'] == 5
    assert len(rows['docker']) == 5 and len(rows['marti']) == 5 and len(rows['host_sys']) == 5
    assert all(abs(rate - 100) < 1 for _ts, rate in rows['docker'])


def test_collector_skips_docker_and_jcmd_while_starved_but_not_for_ever(tmp_path, monkeypatch):
    n, rows = _run_collector(tmp_path, monkeypatch, starved=True, ticks=5)
    assert n['scrape'] == 1                  # 4 ticks skipped, the 5th runs
    assert len(rows['marti']) == 1           # a skipped tick leaves a gap, not a row of zeros
    assert len(rows['docker']) == 1
    assert n['bridge'] == 2                  # one at start, one on the 5th tick: none on the 4 skipped ticks (a docker call)
    assert len(rows['host_sys']) == 5        # /proc-only samples keep going


def test_collector_docker_rate_after_a_skipped_tick_uses_the_real_gap(tmp_path, monkeypatch):
    """The counters are cumulative; 5 minutes of traffic divided by 60 s would show 5 times the real rate."""
    _n, rows = _run_collector(tmp_path, monkeypatch, starved=True, ticks=5)
    (_ts, rate), = rows['docker']
    assert abs(rate - 100) < 1, rate


# ── console (app.py) ─────────────────────────────────────────────────────────

_APP_TREE = ast.parse(APP)
_APP_ASSIGNS = {t.id: s for s in _APP_TREE.body if isinstance(s, ast.Assign)
                for t in s.targets if isinstance(t, ast.Name)}
_APP_FUNCS = {s.name: s for s in _APP_TREE.body if isinstance(s, ast.FunctionDef)}


def _app_ns(funcs, consts=(), **extra):
    """The named app.py functions and constants, compiled in a namespace of their own."""
    ns = {'os': os, 'time': time, 'subprocess': subprocess, 're': re}
    ns.update(extra)
    for name in consts:
        exec(compile(ast.Module([_APP_ASSIGNS[name]], []), 'app.py', 'exec'), ns)
    for name in funcs:
        exec(compile(ast.Module([_APP_FUNCS[name]], []), 'app.py', 'exec'), ns)
    return ns


_CPU_CONSTS = ('_CPU_PSI_FILE', '_CPU_LOADAVG_FILE', '_CPU_PSI_LIMIT', '_CPU_LOAD_FACTOR',
               '_CPU_BACKOFF_MAX_SKIPS', '_cpu_backoff_skips')


def _console_cpu(tmp_path, psi_text):
    ns = _app_ns(('_cpu_starved', '_cpu_backoff_skip'), _CPU_CONSTS)
    psi = tmp_path / 'psi'
    psi.write_text(psi_text)
    ns['_CPU_PSI_FILE'] = str(psi)
    return ns


def test_console_pressure_rule(tmp_path):
    ns = _console_cpu(tmp_path, PSI_CALM)
    for text, want in ((PSI_CALM, False), (PSI_49, False), (PSI_50, True), (PSI_STARVED, True)):
        pathlib.Path(ns['_CPU_PSI_FILE']).write_text(text)
        assert ns['_cpu_starved']() is want
    ns['_CPU_PSI_FILE'] = str(tmp_path / 'missing')
    load = tmp_path / 'loadavg'
    ns['_CPU_LOADAVG_FILE'] = str(load)
    ncpu = os.cpu_count() or 1
    load.write_text('%d.00 1.00 1.00 1/2 3\n' % (3 * ncpu))
    assert ns['_cpu_starved']() is True
    load.write_text('0.10 1.00 1.00 1/2 3\n')
    assert ns['_cpu_starved']() is False


def test_console_skip_is_capped_and_a_calm_cpu_resets_it(tmp_path):
    ns = _console_cpu(tmp_path, PSI_STARVED)
    skip = ns['_cpu_backoff_skip']
    assert [skip('x') for _ in range(10)] == [True] * 4 + [False] + [True] * 4 + [False]
    assert [skip('y', 2) for _ in range(4)] == [True, True, False, True]
    pathlib.Path(ns['_CPU_PSI_FILE']).write_text(PSI_CALM)
    assert skip('y', 2) is False
    pathlib.Path(ns['_CPU_PSI_FILE']).write_text(PSI_STARVED)
    assert skip('y', 2) is True                      # the streak began again from zero


def _loop_ns(tmp_path, psi_text, funcs, consts, sleeps, **counters):
    """A background loop from app.py with its work functions counted and time.sleep stopping it."""
    n = {'sleep': 0}
    for name in counters:
        n[name] = 0

    def sleep(_s):
        n['sleep'] += 1
        if n['sleep'] >= sleeps:
            raise _Stop()

    def counter(name):
        def f(*_a, **_k):
            n[name] += 1
        return f

    extra = {name: counter(name) for name in counters}
    extra['time'] = types.SimpleNamespace(sleep=sleep)
    ns = _app_ns(('_cpu_starved', '_cpu_backoff_skip') + tuple(funcs), _CPU_CONSTS + tuple(consts), **extra)
    psi = tmp_path / 'psi'
    psi.write_text(psi_text)
    ns['_CPU_PSI_FILE'] = str(psi)
    return ns, n


@pytest.mark.parametrize('psi_text, want', [(PSI_CALM, 6), (PSI_STARVED, 2)])
def test_authentik_directory_watch_loop_backs_off(tmp_path, psi_text, want):
    ns, n = _loop_ns(tmp_path, psi_text, ('_ak_directory_watch_loop',), ('_AK_DIR_WATCH_TICK_S',), 6,
                     _ak_directory_watch_tick=1, _tak_offboard_tick=1, _ak_ldap_cache_watch_tick=1)
    with pytest.raises(_Stop):
        ns['_ak_directory_watch_loop']()
    # starved: skip, skip, run (at most 45 s between two looks at the directory), skip, skip, run
    assert n['_ak_directory_watch_tick'] == want
    assert n['_tak_offboard_tick'] == want and n['_ak_ldap_cache_watch_tick'] == want


@pytest.mark.parametrize('psi_text, want', [(PSI_CALM, 5), (PSI_STARVED, 1)])
def test_guarddog_page_cache_loop_backs_off(tmp_path, psi_text, want):
    ns, n = _loop_ns(tmp_path, psi_text, ('_guarddog_background_loop',), ('_GD_PAGE_CACHE_TTL',), 6,
                     _guarddog_refresh_page_cache=1)
    with pytest.raises(_Stop):
        ns['_guarddog_background_loop']()
    assert n['_guarddog_refresh_page_cache'] == want


@pytest.mark.parametrize('psi_text, want', [(PSI_CALM, 3), (PSI_STARVED, 1)])
def test_fail2ban_manual_ban_loop_backs_off(tmp_path, psi_text, want):
    """The loop body is the `while True:` of _f2b_manual_loop; the 45 s start-up sleep is the first sleep."""
    ns, n = _loop_ns(tmp_path, psi_text, ('_f2b_manual_loop',), ('_F2B_MANUAL_JAIL_PATH',), 4,
                     _f2b_is_available=1, _f2b_manual_load=1)
    ns['_f2b_is_available'] = lambda: (n.__setitem__('reconcile', n.get('reconcile', 0) + 1) or True)
    ns['_f2b_manual_load'] = lambda: True
    ns['_f2b_manual_reconcile'] = lambda: {'errors': []}
    with pytest.raises(_Stop):
        ns['_f2b_manual_loop']()
    assert n.get('reconcile', 0) == want


def test_broker_env_tells_the_broker_when_to_give_up():
    ns = _app_ns(('_broker_env_for',))
    env = ns['_broker_env_for'](15)
    assert env['TAKWERX_BROKER_TIMEOUT'] == '13'
    assert env['PATH'] == os.environ['PATH']
    assert ns['_broker_env_for'](3)['TAKWERX_BROKER_TIMEOUT'] == '3'


@pytest.mark.parametrize('fn', ['_ak_directory_snapshot', '_ak_user_credential_snapshot'])
def test_authentik_snapshot_polls_pass_the_broker_timeout(fn):
    seen = {}

    def run(cmd, **kw):
        seen.update(kw)
        return subprocess.CompletedProcess(cmd, 0, '{}', '')

    fake_subprocess = types.SimpleNamespace(run=run, DEVNULL=subprocess.DEVNULL,
                                            TimeoutExpired=subprocess.TimeoutExpired)
    import json
    ns = _app_ns(('_broker_env_for', fn), subprocess=fake_subprocess, json=json, _sudo_wrap=lambda c: c,
                 _remote_authentik_cfg=lambda: None)
    ns[fn]()
    assert seen['timeout'] == 15
    assert seen['env']['TAKWERX_BROKER_TIMEOUT'] == '13'      # the broker stops psql before the console gives up


def test_channels_table_monitor_passes_the_broker_timeout():
    calls = [n for n in ast.walk(_APP_TREE)
             if isinstance(n, ast.Call) and ast.unparse(n.func) == 'subprocess.run'
             and 'to_regclass' in ast.unparse(n) and 'django_channels_postgres_message' in ast.unparse(n)]
    assert len(calls) == 1
    kw = {k.arg: ast.unparse(k.value) for k in calls[0].keywords}
    assert kw.get('env', '').startswith('_broker_env_for(')


# ── guard units ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize('description', [
    'Guard Dog TAK Portal Monitor', 'Guard Dog CloudTAK Monitor', 'Guard Dog MediaMTX Monitor',
    'Guard Dog Node-RED Monitor', 'Guard Dog Federation Hub Monitor'])
def test_module_guard_units_cannot_hang_for_ever(description):
    """A oneshot unit has no start timeout by default: one hung `docker` call and the unit never ends, so the
    timer never starts it again."""
    lines = [ln for ln in APP.splitlines() if f'Description={description}\\n' in ln]
    assert lines, description
    for ln in lines:
        assert 'Type=oneshot\\nTimeoutStartSec=900\\nExecStart=' in ln, ln.strip()[:160]
