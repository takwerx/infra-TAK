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
"""Guard Dog maintenance mode, the shell side (GH #1108, ops #2276).

Reported by CWegs: the operator stopped CloudTAK and the tak*guard timers on purpose, but a
tak-cloudtak-watch run that was already in progress restarted the containers and the ETL shim.

The operator now sets an END TIME in the console. It is one number (epoch seconds) in
/var/lib/takguard/maintenance. Every acting watcher stands down while now < end time, and the long
watchers check again right before each change, so a run already underway stops too.

The REAL watcher scripts and _gd-tak-lib.sh run here with their absolute paths pointed into a
sandbox and docker/curl/sleep/logger/timeout stubbed (the pattern of the ops #1273 tests). Without
the file each watcher restarts (the control case), so a pass means the file is what stopped it.

GD_SCRIPTS_SRC points the tests at another copy of scripts/guarddog (used once to show the
in-flight test fails on the scripts from before this change).

These tests need GNU userland on the box that runs them (they skip on the Studio, like the other
Guard Dog shell tests). CI and the Linux container run them.
"""

import os
import pathlib
import subprocess
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
GD = pathlib.Path(os.environ.get('GD_SCRIPTS_SRC') or (REPO / 'scripts' / 'guarddog'))
LIB = (GD / '_gd-tak-lib.sh').read_text()
MARK = 'ops #2276: maintenance mode'

# Every watcher that acts on the box and must stand down. A new watcher goes here or in EXCLUDED.
ACTING = sorted([
    'tak-8089-watch', 'tak-authentik-tasklog-purge', 'tak-authentik-watch', 'tak-auto-vacuum',
    'tak-buildcache-reclaim', 'tak-cert-watch', 'tak-cloudtak-watch', 'tak-cotdb-watch',
    'tak-db-repack', 'tak-db-watch', 'tak-disk-watch', 'tak-diskio-watch', 'tak-fedhub-watch',
    'tak-feedsource-watch', 'tak-intca-watch', 'tak-jvm-watch', 'tak-mediamtx-watch',
    'tak-network-watch', 'tak-nodered-watch', 'tak-oom-watch', 'tak-process-watch',
    'tak-relay-watch', 'tak-remotedb-auth-watch', 'tak-remotedb-watch', 'tak-restart-watch',
    'tak-retention-guard', 'tak-session-watch', 'tak-setup-ap-watch', 'tak-swap-reclaim',
    'tak-takportal-watch',
])
# On purpose not covered: the 8089 gate release (the rule says it stays on), boot scripts (a reboot
# during maintenance must still bring TAK up), the update-notice mail, read-only collectors, helpers.
EXCLUDED = ['tak-client-gate', 'tak-boot-sequencer', 'tak-post-start', 'tak-setup-ap',
            'tak-updates-watch', 'mediamtx-cert-sync', 'gd-quiet', 'gd-maintenance', 'send-alert-email', 'sms_send']

WATCH = {n: (GD / f'tak-{n}-watch.sh').read_text() for n in ('takportal', 'cloudtak', 'authentik')}

pytestmark = pytest.mark.skipif(
    subprocess.run(['bash', '-c', 'echo x | grep -P x >/dev/null 2>&1 && date -d @0 >/dev/null 2>&1'],
                   capture_output=True).returncode != 0,
    reason='needs GNU grep -P and GNU date (Linux); the Studio skips these, CI runs them')


def _future(hours=1):
    return int(time.time()) + int(hours * 3600)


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
    maint = state / 'maintenance'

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

    # In-flight: the first docker/curl call of the run writes the maintenance file, as if the
    # operator pressed Start while the watcher was already working.
    inflight = (
        'if [ -f "%s" ] && [ ! -e "%s" ]; then cat "%s" > "%s"; : > "%s"; fi\n'
        % (tmp_path / 'inflight-value', tmp_path / 'inflight-done', tmp_path / 'inflight-value',
           maint, tmp_path / 'inflight-done'))
    (stubs / 'docker').write_text(
        '#!/bin/sh\n' + inflight + 'echo "docker $*" >> %s\n'
        'case "$1" in\n'
        '  inspect) case "$*" in *working_dir*) printf "%%s" "%s" ;; esac ;;\n'
        '  compose) case "$2" in config) echo tak-portal ;; esac ;;\n'
        '  ps) case "$*" in *State*) echo exited ;; *Status*) echo "Exited (1) 3 minutes ago" ;; esac ;;\n'
        'esac\nexit 0\n' % (calls, stack))
    (stubs / 'curl').write_text('#!/bin/sh\n' + inflight + 'echo "curl $*" >> %s\nprintf "000 0.1"\nexit 7\n' % calls)
    for name in ('sleep', 'logger', 'timeout'):
        (stubs / name).write_text('#!/bin/sh\necho "%s $*" >> %s\n%sexit 0\n' % (
            name, calls, 'shift\nexec "$@"\n' if name == 'timeout' else ''))
    for f in stubs.iterdir():
        f.chmod(0o755)

    def env():
        return {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs, 'GD_ROOT_UID': str(os.getuid()),
                'GD_STACK_OWNER': str(os.getuid()), 'HOME': str(tmp_path / 'nohome')}

    def run(which, maintenance=None, fails=2, inflight_value=None, extra_state=None):
        """maintenance: text of the file before the run (None = no file). inflight_value: written
        by the first docker/curl call. Returns the recorded calls."""
        (tmp_path / 'uptime').write_text('1500.42 9999.00\n')
        for f in (calls, logs / 'restarts.log', tmp_path / 'alert-body.txt', tmp_path / 'inflight-value',
                  tmp_path / 'inflight-done'):
            if f.exists():
                f.unlink()
        if maint.exists():
            maint.unlink()
        for f in state.glob('maintenance.*'):
            f.unlink()
        if maintenance is not None:
            maint.write_text(maintenance)
        if inflight_value is not None:
            (tmp_path / 'inflight-value').write_text(inflight_value)
        failfile = {'takportal': 'takportal.failcount', 'cloudtak': 'cloudtak.failcount',
                    'authentik': 'authentik.failcount'}[which]
        (state / failfile).write_text('%d\n' % fails)
        for f in state.glob('*_last_restart'):
            f.unlink()
        for name, content in (extra_state or {}).items():
            (state / name).write_text(content)
        r = subprocess.run(['bash', str(scripts[which])], capture_output=True, text=True, env=env(), timeout=120)
        assert r.returncode == 0, r.stderr
        return calls.read_text() if calls.exists() else ''

    run.state = state
    run.restarts = logs / 'restarts.log'
    run.body = tmp_path / 'alert-body.txt'
    run.lib = gd / '_gd-tak-lib.sh'
    run.gd = gd
    run.logs = logs
    run.stubs = stubs
    run.calls = calls
    run.tmp = tmp_path
    run.env = env
    run.sandbox = sandbox
    run.maint = maint
    return run


def _lines(calls):
    return calls.splitlines()


def _log(box):
    return box.restarts.read_text() if box.restarts.exists() else ''


# ── the reporter's case: CloudTAK ────────────────────────────────────────────

def test_cloudtak_control_restarts_without_the_file(box):
    calls = box('cloudtak')
    assert 'docker compose restart' in _lines(calls)


def test_cloudtak_stands_down_while_maintenance_is_on(box):
    calls = box('cloudtak', maintenance='%d\n' % _future())
    assert 'docker compose restart' not in _lines(calls)
    assert not [l for l in _lines(calls) if l.startswith('docker compose up')]
    assert not [l for l in _lines(calls) if l.startswith('docker start')]
    assert 'curl' not in calls                       # no ask to the console to repair
    assert 'alert' not in calls                      # no mail either
    assert (box.state / 'cloudtak.failcount').read_text().strip() == '2'     # nothing counted or reset
    assert not list(box.state.glob('*_last_restart'))


def test_cloudtak_run_already_in_progress_stops_before_the_restart(box):
    """THE reported bug. The watcher passed its first check, then the operator pressed Start.
    The restart must not run. Red on the scripts from before ops #2276."""
    calls = box('cloudtak', inflight_value='%d\n' % _future())
    assert (box.state / 'maintenance').exists(), 'the stub did not start maintenance'
    assert 'docker compose restart' not in _lines(calls)
    assert not [l for l in _lines(calls) if l.startswith('docker compose up')]
    assert 'alert' not in calls
    assert 'maintenance mode is on' in _log(box)


@pytest.mark.parametrize('value', [
    pytest.param(lambda: '%d\n' % (int(time.time()) - 5), id='past'),
    pytest.param(lambda: '0\n', id='ended-by-the-button'),
    pytest.param(lambda: '', id='empty'),
    pytest.param(lambda: 'soon\n', id='text'),
    pytest.param(lambda: '-5\n', id='negative'),
    pytest.param(lambda: '9' * 20 + '\n', id='20-digits'),
    pytest.param(lambda: '%d\n' % (int(time.time()) + 100 * 3600), id='beyond-the-72h-cap'),
    pytest.param(lambda: '%d\n1\n' % (int(time.time()) + 3600), id='two-numbers-run-together'),
])
def test_cloudtak_runs_as_today_for_a_value_that_is_not_a_live_end_time(box, value):
    calls = box('cloudtak', maintenance=value())
    assert 'docker compose restart' in _lines(calls)


def test_cloudtak_runs_again_once_the_end_time_has_passed(box):
    calls = box('cloudtak', maintenance='%d\n' % _future())
    assert 'docker compose restart' not in _lines(calls)
    calls = box('cloudtak', maintenance='%d\n' % (int(time.time()) - 1))
    assert 'docker compose restart' in _lines(calls)


# ── TAK Portal and Authentik ─────────────────────────────────────────────────

def test_takportal_control_and_stand_down(box):
    assert 'docker compose up -d' in _lines(box('takportal'))
    calls = box('takportal', maintenance='%d\n' % _future())
    assert 'docker compose up -d' not in _lines(calls)
    assert 'docker start tak-portal' not in _lines(calls)
    assert 'alert' not in calls


def test_takportal_run_already_in_progress_stops_before_the_recovery(box):
    calls = box('takportal', inflight_value='%d\n' % _future())
    assert (box.state / 'maintenance').exists()
    assert 'docker compose up -d' not in _lines(calls)
    assert 'alert' not in calls


def test_takportal_stale_task_heal_and_retries_recheck_maintenance_first():
    """ops #2272 added a heal (rm of a containerd task folder) and two more starts after tp_recover.
    A run underway when maintenance starts must stop before each of them."""
    src = WATCH['takportal']
    recheck = "gd_maintenance tak-takportal-watch && exit 0"
    for needle in ('HEAL_OUT="$(gd_heal_stale_tasks', '    tp_recover   # the folder is gone',
                   "      tp_recover\n    fi\n  fi"):
        at = src.index(needle)
        assert recheck in src[max(0, at - 260):at], 'no maintenance re-check just before: ' + needle


def test_authentik_control_and_stand_down(box):
    assert any(l.startswith('docker compose') for l in _lines(box('authentik')))
    calls = box('authentik', maintenance='%d\n' % _future())
    assert not [l for l in _lines(calls) if l.startswith('docker compose')]
    assert not [l for l in _lines(calls) if l.startswith('docker restart')]
    assert 'alert' not in calls
    assert 'restart | Authentik HTTP unhealthy' not in _log(box)


def test_authentik_run_already_in_progress_makes_no_compose_change(box):
    calls = box('authentik', inflight_value='%d\n' % _future())
    assert (box.state / 'maintenance').exists()
    # `docker compose ps` only reads (the health check runs before the re-check); anything else changes the stack
    assert not [l for l in _lines(calls) if l.startswith('docker compose') and not l.startswith('docker compose ps')]
    assert not [l for l in _lines(calls) if l.startswith('docker restart')]
    assert 'restart | Authentik HTTP unhealthy' not in _log(box)


# ── every acting watcher ─────────────────────────────────────────────────────

def _all_scripts():
    return sorted(p.name[:-3] for p in GD.glob('*.sh'))


def test_the_acting_list_matches_the_folder():
    """A new script cannot be forgotten: it is in ACTING or in EXCLUDED, and the marker says which."""
    found = {n for n in _all_scripts() if not n.startswith('_')}
    found |= {p.name[:-3] for p in GD.glob('*.py')}
    unknown = found - set(ACTING) - set(EXCLUDED) - {'tak-db-health-agent', 'tak-health-endpoint',
                                                     'tak-metrics-collector'}
    assert not unknown, 'new Guard Dog script %s: add it to ACTING (stands down) or EXCLUDED (and say why)' % sorted(unknown)
    for n in ACTING:
        text = (GD / f'{n}.sh').read_text()
        assert MARK in text, f'{n} has no maintenance check'
        assert text.startswith('#!'), n
        head = text.splitlines()[:6]
        assert any('/var/lib/takguard/maintenance' in l for l in head), f'{n}: check is not at the top'
    for n in EXCLUDED:
        p = GD / f'{n}.sh'
        if p.exists():
            assert MARK not in p.read_text(), f'{n} must stay on during maintenance'


@pytest.mark.parametrize('name', ACTING)
def test_every_acting_watcher_stands_down_without_a_single_call(box, name):
    """With a live end time each watcher exits at its first line: no command, no state, no log."""
    text = box.sandbox((GD / f'{name}.sh').read_text())
    script = box.tmp / f'{name}.sh'
    script.write_text(text)
    box.maint.write_text('%d\n' % _future())
    before = sorted(p.name for p in box.state.iterdir())
    r = subprocess.run(['bash', str(script)], capture_output=True, text=True, env=box.env(), timeout=60,
                       cwd=str(box.tmp))
    assert r.returncode == 0, r.stderr
    assert not box.calls.exists() or box.calls.read_text() == '', box.calls.read_text()
    assert sorted(p.name for p in box.state.iterdir()) == before
    assert not box.restarts.exists()
    assert not list(box.logs.iterdir())


def test_db_repack_pressed_by_the_operator_still_runs_in_maintenance(box):
    """Online Compact is an order from the operator, not a Guard Dog repair. Found late while
    building this: the first version would have skipped it silently. A line after the check
    records that the script went on."""
    lines = box.sandbox((GD / 'tak-db-repack.sh').read_text()).splitlines()
    i = next(n for n, l in enumerate(lines) if l.startswith('_gd_mt='))
    lines.insert(i + 2, 'echo REACHED > "%s"; exit 0' % (box.tmp / 'reached'))
    script = box.tmp / 'repack.sh'
    script.write_text('\n'.join(lines) + '\n')
    box.maint.write_text('%d\n' % _future())
    reached = box.tmp / 'reached'

    def go():
        if reached.exists():
            reached.unlink()
        r = subprocess.run(['bash', str(script)], capture_output=True, text=True, env=box.env(), timeout=60,
                           cwd=str(box.tmp))
        assert r.returncode == 0, r.stderr
        return reached.exists()

    assert not go(), 'the timer run must stand down in maintenance'
    (box.state / 'repack_force').write_text('1\n')
    assert go(), 'an operator-pressed Online Compact was skipped in maintenance'
    (box.state / 'repack_force').unlink()
    box.maint.write_text('0\n')
    assert go(), 'control: with maintenance off the script goes on'


# ── the three copies of the rule agree ───────────────────────────────────────

def _inline_block():
    lines = (GD / 'tak-cloudtak-watch.sh').read_text().splitlines()
    i = next(n for n, l in enumerate(lines) if l.startswith('_gd_mt='))
    return lines[i] + '\n' + lines[i + 1]


def _values():
    now = int(time.time())
    return [
        ('future-1h', '%d\n' % (now + 3600)), ('future-no-newline', '%d' % (now + 3600)),
        ('past', '%d\n' % (now - 1)), ('zero', '0\n'), ('empty', ''), ('text', 'abc\n'),
        ('negative', '-5\n'), ('11-digits', '%d\n' % (now + 10 ** 10)), ('20-digits', '9' * 20 + '\n'),
        ('over-cap', '%d\n' % (now + 74 * 3600 + 300)), ('inside-cap', '%d\n' % (now + 72 * 3600)),
        ('trailing-text', '%d soon\n' % (now + 3600)), ('two-numbers', '%d\n1\n' % (now + 3600)),
        ('leading-space', ' %d\n' % (now + 3600)), ('tab-and-cr', '%d\r\n' % (now + 3600)),
    ]


@pytest.mark.parametrize('label,text', _values(), ids=[v[0] for v in _values()])
def test_inline_check_lib_function_and_python_agree(box, label, text):
    import sys
    sys.path.insert(0, str(REPO))
    from modules import guarddog_maintenance as gdm
    box.maint.write_text(text)
    block = box.sandbox(_inline_block())
    r = subprocess.run(['bash', '-c', block + '\necho RAN'], capture_output=True, text=True, env=box.env(), timeout=30)
    inline_stands_down = 'RAN' not in r.stdout
    r = subprocess.run(['bash', '-c', 'source "$1"; gd_maintenance probe', 'x', str(box.lib)],
                       capture_output=True, text=True, env=box.env(), timeout=30)
    lib_stands_down = r.returncode == 0
    py_stands_down = gdm.active_until(text, time.time()) is not None
    assert inline_stands_down == lib_stands_down == py_stands_down, (label, inline_stands_down, lib_stands_down,
                                                                      py_stands_down)


def test_the_lib_function_logs_once_per_window_and_the_inline_check_logs_nothing(box):
    box.maint.write_text('%d\n' % _future())
    for _ in range(3):
        subprocess.run(['bash', '-c', 'source "$1"; gd_maintenance probe-watch', 'x', str(box.lib)],
                       capture_output=True, text=True, env=box.env(), timeout=30)
    assert _log(box).count('probe-watch: stand-down') == 1


def test_the_lib_function_logs_again_for_a_new_end_time(box):
    for hours in (1, 2):
        box.maint.write_text('%d\n' % _future(hours))
        subprocess.run(['bash', '-c', 'source "$1"; gd_maintenance probe-watch', 'x', str(box.lib)],
                       capture_output=True, text=True, env=box.env(), timeout=30)
    assert _log(box).count('probe-watch: stand-down') == 2
