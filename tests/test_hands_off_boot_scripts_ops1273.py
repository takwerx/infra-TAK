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
"""Guard Dog's two boot scripts leave a "hands off" module alone (ops #1273, public #739).

Found on a real reboot of a test box with hands off ON for Authentik, TAK Portal and CloudTAK and one
container of each stopped first: they were all running again about a minute after boot.
tak-boot-sequencer.sh stops these modules before TAK Server starts, and tak-post-start.sh starts them
again after it. Neither asked the switch. Now a module that is hands off is neither stopped nor started
by them; Docker's own restart policy decides, as on a box without infra-TAK.

The REAL scripts and _gd-tak-lib.sh run here in a sandbox with docker, systemctl and sleep stubbed;
every call is recorded (with the folder it ran in). Without the switch both scripts act on all three
modules (the control case), so a pass means the switch is what stopped them.
"""

import os
import pathlib
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
GD = REPO / 'scripts' / 'guarddog'
POST = (GD / 'tak-post-start.sh').read_text()
SEQ = (GD / 'tak-boot-sequencer.sh').read_text()
LIB = (GD / '_gd-tak-lib.sh').read_text()

DOCKER_STUB = '''#!/bin/sh
echo "docker $* [in $PWD]" >> %(calls)s
case "$*" in
  "ps -a"*) echo tak-portal ;;
  "ps --filter"*) echo "Up 2 minutes (healthy)" ;;
  inspect*) exit 1 ;;
esac
exit 0
'''
SLEEP_STUB = '''#!/bin/sh
n=$(cat %(clock)s); echo $((n + ${1:-0})) > %(clock)s
'''
TIMEOUT_STUB = '''#!/bin/sh
if [ "$2" = ldapsearch ]; then shift; exec "$@"; fi
exit 1
'''
LDAPSEARCH_STUB = '''#!/bin/sh
echo "dn: cn=group,dc=example,dc=com"; exit 0
'''


@pytest.fixture
def box(tmp_path):
    calls = tmp_path / 'calls.log'
    clock = tmp_path / 'clock'
    stubs = tmp_path / 'bin'
    stubs.mkdir()
    home = tmp_path / 'home'
    for d in ('authentik', 'CloudTAK'):
        (home / d).mkdir(parents=True)
        (home / d / 'docker-compose.yml').write_text('services: {}\n')
    (home / 'authentik' / '.env').write_text(
        'AUTHENTIK_BOOTSTRAP_LDAPSERVICE_USERNAME=ldapservice\n'
        'AUTHENTIK_BOOTSTRAP_LDAPSERVICE_PASSWORD=not-a-real-password\n'
        'AUTHENTIK_BOOTSTRAP_LDAP_BASEDN=dc=example,dc=com\n')
    gd = tmp_path / 'gd'
    gd.mkdir()
    flag = tmp_path / 'hands-off'
    gate = tmp_path / 'gate.sh'
    gate.write_text('#!/bin/sh\necho "gate $*" >> %s\n' % calls)
    gate.chmod(0o755)

    def sandbox(src):
        return (src.replace('/opt/tak-guarddog/tak-client-gate.sh', str(gate))
                   .replace('/opt/tak-guarddog/', str(gd) + '/')
                   .replace('/opt/tak/', str(tmp_path / 'absent-tak') + '/')
                   .replace('/proc/uptime', str(tmp_path / 'uptime'))
                   .replace('/run/takguard-boot-sequenced', str(tmp_path / 'boot-sequenced'))
                   .replace('/tmp/', str(tmp_path) + '/')
                   .replace('/home/*/', str(tmp_path / 'nohome') + '/*/')
                   .replace('/root/', str(tmp_path / 'noroot') + '/')
                   .replace('_now() { echo "$SECONDS"; }', '_now() { cat %s; }' % clock))

    fmt = {'calls': calls, 'clock': clock}
    (gd / '_gd-tak-lib.sh').write_text(sandbox(LIB))
    (gd / 'send-alert-email.sh').write_text('#!/bin/sh\ncat > /dev/null\n')
    (stubs / 'docker').write_text(DOCKER_STUB % fmt)
    (stubs / 'sleep').write_text(SLEEP_STUB % fmt)
    (stubs / 'timeout').write_text(TIMEOUT_STUB)
    (stubs / 'ldapsearch').write_text(LDAPSEARCH_STUB)
    (stubs / 'ss').write_text('#!/bin/sh\necho "LISTEN 0 4096 *:8089 *:*"\n')
    (stubs / 'id').write_text('#!/bin/sh\nexit 1\n')
    (stubs / 'systemctl').write_text('#!/bin/sh\nexit 1\n')
    (stubs / 'flock').write_text('#!/bin/sh\nexit 0\n')
    (stubs / 'logger').write_text('#!/bin/sh\nexit 0\n')
    for f in list(stubs.iterdir()) + [gd / 'send-alert-email.sh']:
        f.chmod(0o755)

    def run(which, modules):
        """Run the boot script `which` ('seq' or 'post') with `modules` switched to hands off."""
        (tmp_path / 'uptime').write_text('26.42 99.00\n')
        clock.write_text('0\n')
        for f in (calls, flag, tmp_path / 'boot-sequenced'):
            if f.exists():
                f.unlink()
        if modules:
            flag.write_text(''.join(m + '\n' for m in modules))
            flag.chmod(0o644)
        sp = tmp_path / f'{which}.sh'
        sp.write_text(sandbox(POST if which == 'post' else SEQ))
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs, 'HOME': str(home),
               'JAVA_HOME': str(tmp_path / 'nojava'), 'GD_STACK_OWNER': str(os.getuid()),
               'GD_ROOT_UID': str(os.getuid()), 'GD_HANDS_OFF_FILE': str(flag)}
        r = subprocess.run(['bash', str(sp)], capture_output=True, text=True, env=env, timeout=60)
        assert r.returncode == 0, r.stderr
        return r.stdout, (calls.read_text() if calls.exists() else '')

    run.home = str(home)
    return run


def _acts(calls, home):
    """Which of the three modules the script touched: (authentik, takportal, cloudtak)."""
    ls = calls.splitlines()
    ak = any(f'[in {home}/authentik]' in l and ('compose up' in l or 'compose stop' in l) for l in ls) \
        or any('authentik-server-1' in l and l.startswith('docker stop') for l in ls)
    tp = any(l.startswith('docker stop tak-portal') or l.startswith('docker start tak-portal') for l in ls)
    ct = any(f'[in {home}/CloudTAK]' in l and ('compose up' in l or 'compose stop' in l) for l in ls)
    return ak, tp, ct


# ── tak-boot-sequencer.sh: stops the modules before TAK Server starts ──────────────────────

def test_the_sequencer_stops_all_three_modules_when_none_is_hands_off(box):
    out, calls = box('seq', [])
    assert _acts(calls, box.home) == (True, True, True), calls
    assert 'hands off' not in out


def test_the_sequencer_does_not_stop_a_hands_off_module(box):
    out, calls = box('seq', ['authentik', 'takportal', 'cloudtak'])
    assert _acts(calls, box.home) == (False, False, False), calls
    for name in ('Authentik', 'TAK Portal', 'CloudTAK'):
        assert f'{name} is set to hands off — not stopping it' in out, out


@pytest.mark.parametrize('off,expect', [('authentik', (False, True, True)), ('takportal', (True, False, True)),
                                        ('cloudtak', (True, True, False))])
def test_the_sequencer_leaves_only_the_hands_off_module_alone(box, off, expect):
    _, calls = box('seq', [off])
    assert _acts(calls, box.home) == expect, calls


# ── tak-post-start.sh: starts the modules after TAK Server is up ───────────────────────────

def test_post_start_starts_all_three_modules_when_none_is_hands_off(box):
    out, calls = box('post', [])
    assert _acts(calls, box.home) == (True, True, True), calls
    assert 'hands off' not in out and 'Boot sequence complete' in out


def test_post_start_does_not_start_a_hands_off_module(box):
    out, calls = box('post', ['authentik', 'takportal', 'cloudtak'])
    assert _acts(calls, box.home) == (False, False, False), calls
    assert 'Authentik is set to hands off — not starting or checking it' in out, out
    assert 'TAK Portal is set to hands off — not starting it' in out, out
    assert 'CloudTAK is set to hands off — not starting it' in out, out
    assert 'Boot sequence complete' in out          # the rest of the boot still runs


@pytest.mark.parametrize('off,expect', [('authentik', (False, True, True)), ('takportal', (True, False, True)),
                                        ('cloudtak', (True, True, False))])
def test_post_start_starts_only_the_modules_that_are_not_hands_off(box, off, expect):
    _, calls = box('post', [off])
    assert _acts(calls, box.home) == expect, calls
