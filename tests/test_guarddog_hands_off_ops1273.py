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
"""Guard Dog leaves a "hands off" module alone (GH #739, ops #1273).

The operator can switch Authentik, TAK Portal or CloudTAK to hands off in the console. The console
writes the module names to /var/lib/takguard/hands-off. The three watchers then still look and
still mail, but never restart, recreate or repair that module.

The REAL _gd-tak-lib.sh and watcher scripts run here with their absolute paths pointed into a sandbox
and docker/curl/sleep stubbed; every call is recorded. Without the switch each watcher restarts
(the control case), so a pass means the switch is what stopped the restart.
"""

import os
import pathlib
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
GD = REPO / 'scripts' / 'guarddog'
LIB = (GD / '_gd-tak-lib.sh').read_text()
WATCH = {n: (GD / f'tak-{n}-watch.sh').read_text() for n in ('takportal', 'cloudtak', 'authentik')}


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

    # docker: the project dir label answers the stack folder; `ps -a` says every service is exited
    # (TAK Portal) and no container is Up (CloudTAK); every call is recorded.
    (stubs / 'docker').write_text(
        '#!/bin/sh\necho "docker $*" >> %s\n'
        'case "$1" in\n'
        '  inspect) case "$*" in *working_dir*) printf "%%s" "%s" ;; esac ;;\n'
        '  compose) case "$2" in config) echo tak-portal ;; esac ;;\n'
        '  ps) case "$*" in *State*) echo exited ;; *Status*) echo "Exited (1) 3 minutes ago" ;; esac ;;\n'
        'esac\nexit 0\n' % (calls, stack))
    # curl: connection refused, so Authentik's HTTP probe fails the same way every time.
    (stubs / 'curl').write_text('#!/bin/sh\necho "curl $*" >> %s\nprintf "000 0.1"\nexit 7\n' % calls)
    for name in ('sleep', 'logger', 'timeout'):
        (stubs / name).write_text('#!/bin/sh\necho "%s $*" >> %s\n%sexit 0\n' % (
            name, calls, 'shift\nexec "$@"\n' if name == 'timeout' else ''))
    for f in stubs.iterdir():
        f.chmod(0o755)

    def run(which, modules=None, fails=2, mode=0o644, link=False):
        (tmp_path / 'uptime').write_text('1500.42 9999.00\n')
        for f in (calls, tmp_path / 'alert-body.txt'):
            if f.exists():
                f.unlink()
        flag = state / 'hands-off'
        if flag.exists() or flag.is_symlink():
            flag.unlink()
        if modules is not None:
            if link:
                (tmp_path / 'real-hands-off').write_text(''.join(m + '\n' for m in modules))
                flag.symlink_to(tmp_path / 'real-hands-off')
            else:
                flag.write_text(''.join(m + '\n' for m in modules))
                flag.chmod(mode)
        failfile = {'takportal': 'takportal.failcount', 'cloudtak': 'cloudtak.failcount',
                    'authentik': 'authentik.failcount'}[which]
        (state / failfile).write_text('%d\n' % fails)
        for f in state.glob('*_last_restart'):
            f.unlink()
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs, 'GD_ROOT_UID': str(os.getuid()),
               'GD_STACK_OWNER': str(os.getuid()), 'HOME': str(tmp_path / 'nohome')}
        r = subprocess.run(['bash', str(scripts[which])], capture_output=True, text=True, env=env, timeout=120)
        assert r.returncode == 0, r.stderr
        return calls.read_text() if calls.exists() else ''

    run.state = state
    run.restarts = logs / 'restarts.log'
    run.body = tmp_path / 'alert-body.txt'
    run.lib = gd / '_gd-tak-lib.sh'
    run.tmp = tmp_path
    return run


def _lines(calls):
    return calls.splitlines()


# ── the helper ───────────────────────────────────────────────────────────────

def _helper(box, module, **kw):
    """gd_hands_off through the real lib, in a shell of its own."""
    flag = box.state / 'hands-off'
    env = {'PATH': '/usr/bin:/bin', 'GD_ROOT_UID': str(os.getuid()), 'GD_STACK_OWNER': str(os.getuid())}
    r = subprocess.run(['bash', '-c', 'source "$1"; gd_hands_off "$2"', 'x', str(box.lib), module],
                       capture_output=True, text=True, env=env, timeout=30)
    return r.returncode == 0, flag


def test_helper_true_only_for_the_listed_module(box):
    box.state.joinpath('hands-off').write_text('cloudtak\ntakportal\n')
    assert _helper(box, 'cloudtak')[0]
    assert _helper(box, 'takportal')[0]
    assert not _helper(box, 'authentik')[0]
    assert not _helper(box, 'cloud')[0]          # a name is a whole line, never a part of one
    assert not _helper(box, '')[0]


def test_helper_false_without_a_file_and_for_an_empty_file(box):
    assert not _helper(box, 'cloudtak')[0]
    box.state.joinpath('hands-off').write_text('')
    assert not _helper(box, 'cloudtak')[0]


def test_helper_ignores_a_file_others_can_write_or_a_link(box):
    f = box.state / 'hands-off'
    f.write_text('cloudtak\n')
    f.chmod(0o666)
    assert not _helper(box, 'cloudtak')[0]
    f.chmod(0o664)
    assert not _helper(box, 'cloudtak')[0]
    f.chmod(0o644)
    assert _helper(box, 'cloudtak')[0]
    f.unlink()
    (box.tmp / 'elsewhere').write_text('cloudtak\n')
    f.symlink_to(box.tmp / 'elsewhere')
    assert not _helper(box, 'cloudtak')[0]


def test_helper_ignores_a_file_a_plain_user_owns_when_root_is_expected(box):
    # On a real box GD_ROOT_UID is 0: a file the console user (not root) could write is not trusted.
    f = box.state / 'hands-off'
    f.write_text('cloudtak\n')
    env = {'PATH': '/usr/bin:/bin', 'GD_ROOT_UID': '0'}
    if os.getuid() == 0:
        pytest.skip('running as root: the file is root-owned')
    r = subprocess.run(['bash', '-c', 'source "$1"; gd_hands_off cloudtak', 'x', str(box.lib)],
                       capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode != 0


# ── TAK Portal ───────────────────────────────────────────────────────────────

def test_takportal_control_restarts_without_the_switch(box):
    calls = box('takportal')
    assert 'docker compose up -d' in _lines(calls)
    assert 'recovered via' in box.restarts.read_text()


def test_takportal_hands_off_mails_and_changes_nothing(box):
    calls = box('takportal', modules=['takportal'])
    assert 'docker compose up -d' not in _lines(calls)
    assert 'docker start tak-portal' not in _lines(calls)
    assert 'hands off' in calls and 'not restarted' in calls          # the mail subject
    assert 'Action: none' in box.body.read_text()
    assert 'hands off is ON' in box.restarts.read_text()


def test_takportal_other_module_hands_off_does_not_stop_its_restart(box):
    calls = box('takportal', modules=['authentik', 'cloudtak'])
    assert 'docker compose up -d' in _lines(calls)


# ── CloudTAK ─────────────────────────────────────────────────────────────────

def test_cloudtak_control_restarts_without_the_switch(box):
    calls = box('cloudtak')
    assert 'docker compose restart' in _lines(calls)


def test_cloudtak_hands_off_mails_and_changes_nothing(box):
    calls = box('cloudtak', modules=['cloudtak'])
    assert 'docker compose restart' not in _lines(calls)
    assert not [l for l in _lines(calls) if l.startswith('docker compose up')]
    assert 'curl' not in calls                                      # no ask to the console to repair
    assert 'hands off' in calls
    assert 'Action: none' in box.body.read_text()


def test_cloudtak_hands_off_keeps_counting_and_waits_for_three_failures(box):
    calls = box('cloudtak', modules=['cloudtak'], fails=0)
    assert 'alert' not in calls                                     # first failure: nothing yet
    assert (box.state / 'cloudtak.failcount').read_text().strip() == '1'


def test_cloudtak_hands_off_for_another_module_still_restarts(box):
    calls = box('cloudtak', modules=['takportal'])
    assert 'docker compose restart' in _lines(calls)


@pytest.mark.parametrize('which,pre', [('takportal', 'takportal'), ('cloudtak', 'cloudtak')])
def test_a_hands_off_mail_does_not_use_up_the_restart_cooldown(box, which, pre):
    """Found on a real box (ops #1273, Dec 1): the mail wrote the restart cooldown, so after the operator turned
    hands off OFF a down module waited up to 15 minutes. The mail keeps its own spacing file."""
    calls = box(which, modules=[which])
    assert 'alert' in calls
    assert not list(box.state.glob('*_last_restart')), 'the mail used up the restart cooldown'
    assert (box.state / f'{pre}_handsoff_mailed').exists()
    again = box(which, modules=[which], fails=2)
    assert 'alert' not in again, 'a second mail inside the spacing window'


# ── Authentik ────────────────────────────────────────────────────────────────

def test_authentik_control_restarts_without_the_switch(box):
    calls = box('authentik')
    log = box.restarts.read_text()
    assert 'restart | Authentik HTTP unhealthy' in log
    assert any(l.startswith('docker compose') for l in _lines(calls))


def test_authentik_hands_off_mails_and_changes_nothing(box):
    calls = box('authentik', modules=['authentik'])
    assert not [l for l in _lines(calls) if l.startswith('docker compose')]
    assert not [l for l in _lines(calls) if l.startswith('docker restart')]
    log = box.restarts.read_text()
    assert 'hands-off | Authentik server failed its HTTP health check' in log
    assert 'restart | Authentik HTTP unhealthy' not in log
    assert 'hands off' in calls and 'not restarted' in calls
    assert 'Action: none' in box.body.read_text()


def test_authentik_hands_off_mails_once_an_hour(box):
    box('authentik', modules=['authentik'])
    first = box.body.read_text()
    assert first
    box.body.unlink()
    # a second tick inside the hour: the flag file and the state stay, so no second mail
    (box.tmp / 'uptime').write_text('1500.42 9999.00\n')
    env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % (box.tmp / 'bin'), 'GD_ROOT_UID': str(os.getuid()),
           'GD_STACK_OWNER': str(os.getuid()), 'HOME': str(box.tmp / 'nohome')}
    (box.state / 'authentik.failcount').write_text('5\n')
    r = subprocess.run(['bash', str(box.tmp / 'authentik.sh')], capture_output=True, text=True, env=env, timeout=120)
    assert r.returncode == 0, r.stderr
    assert not box.body.exists()


def test_authentik_hands_off_for_another_module_still_restarts(box):
    box('authentik', modules=['cloudtak'])
    assert 'restart | Authentik HTTP unhealthy' in box.restarts.read_text()


def test_a_file_others_can_write_does_not_switch_anything_off(box):
    calls = box('takportal', modules=['takportal'], mode=0o666)
    assert 'docker compose up -d' in _lines(calls)
    calls = box('takportal', modules=['takportal'], link=True)
    assert 'docker compose up -d' in _lines(calls)
