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
"""The OS patch job must not leave takserver on hold for good (GH #880 root cause).

Field, Aug 31 -> Dec 1: needrestart restarted infratak-kernel-patch.service (the job's own
unit) in the middle of full-upgrade. The killed run's `apt-mark unhold` failed while dpkg
was busy, the trap logged "released" anyway, and the restarted run took the hold for an
operator's. Every TAK Server Update after that stopped on the hold.

These tests run the real bash text (_TAK_HOLDS_SH) with a fake apt-mark / dpkg on PATH.
"""

import ast
import os
import pathlib
import re
import shutil
import subprocess
import textwrap

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

pytestmark = pytest.mark.skipif(shutil.which('bash') is None, reason='needs bash')


def _const(name):
    for node in TREE.body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', '') == name for t in node.targets):
            ns = {}
            exec(ast.get_source_segment(APP, node), ns)
            return ns[name]
    raise AssertionError(f'{name} not found in app.py')


HOLDS = _const('_TAK_HOLDS_SH')

# Fake apt-mark: holds live in $STATE/holds. $STATE/busy holds a count: while it is > 0,
# unhold fails (dpkg lock held) and the count goes down by one.
FAKE_APT_MARK = textwrap.dedent('''\
    #!/bin/bash
    H="$STATE/holds"; touch "$H"
    case "$1" in
      showhold) cat "$H" ;;
      hold) grep -qx "$2" "$H" || echo "$2" >> "$H" ;;
      unhold)
        b=$(cat "$STATE/busy" 2>/dev/null || echo 0)
        if [ "$b" -gt 0 ]; then echo $((b-1)) > "$STATE/busy"; echo "E: dpkg lock" >&2; exit 100; fi
        grep -vx "$2" "$H" > "$H.n"; mv "$H.n" "$H" ;;
    esac
''')
FAKE_DPKG = '#!/bin/bash\nexit 0\n'           # dpkg -s: every TAK package is installed
FAKE_SLEEP = '#!/bin/bash\nexit 0\n'          # no real waiting in tests


def _run(tmp_path, body, holds=(), busy=0, mark=None):
    bin_ = tmp_path / 'bin'
    bin_.mkdir(exist_ok=True)
    for name, text in (('apt-mark', FAKE_APT_MARK), ('dpkg', FAKE_DPKG), ('sleep', FAKE_SLEEP)):
        f = bin_ / name
        f.write_text(text)
        f.chmod(0o755)
    state = tmp_path / 'state'
    state.mkdir(exist_ok=True)
    (state / 'holds').write_text(''.join(h + '\n' for h in holds))
    (state / 'busy').write_text(str(busy))
    markf = tmp_path / 'infratak-tak-holds'
    if mark is not None:
        markf.write_text(mark)
    script = ('TS() { echo T; }\nTAK_PKGS="takserver takserver-fed-hub"\n'
              + HOLDS.replace('/var/lib/infratak-tak-holds', str(markf)) + body)
    env = dict(os.environ, PATH=f'{bin_}:/usr/bin:/bin', STATE=str(state))
    r = subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True, timeout=30)
    held = (state / 'holds').read_text().split()
    return r, held, (markf.read_text().split() if markf.exists() else None)


def test_normal_run_holds_then_releases(tmp_path):
    r, held, mark = _run(tmp_path, 'echo "during:$HELD"; cat "$HOLDMARK"; release_holds\n')
    assert 'during: takserver takserver-fed-hub' in r.stdout
    assert held == [] and mark is None
    assert 'released TAK holds: takserver takserver-fed-hub' in r.stdout


def test_operator_hold_is_kept(tmp_path):
    r, held, mark = _run(tmp_path, 'release_holds\n', holds=['takserver'])
    assert held == ['takserver']            # the operator's hold stays
    assert mark is None


def test_busy_dpkg_is_retried(tmp_path):
    # the Aug 31 case: the first unholds fail while dpkg finishes
    r, held, mark = _run(tmp_path, 'busy() { echo 5 > "$STATE/busy"; }; busy; release_holds\n')
    assert held == [] and mark is None
    assert 'released TAK holds' in r.stdout


def test_unhold_that_never_works_is_said_and_remembered(tmp_path):
    r, held, mark = _run(tmp_path, 'echo 1000 > "$STATE/busy"; release_holds\n')
    assert set(held) == {'takserver', 'takserver-fed-hub'}
    assert 'WARNING: could not release TAK holds' in r.stdout
    assert 'released TAK holds:' not in r.stdout          # never a false "released"
    assert set(mark) == {'takserver', 'takserver-fed-hub'}


def test_next_run_releases_a_hold_an_earlier_run_left(tmp_path):
    # takserver held and our marker says WE held it: this is not an operator's hold
    r, held, mark = _run(tmp_path, 'echo "pre:$PREHELD"; echo "held:$HELD"; release_holds\n',
                         holds=['takserver'], mark=' takserver\n')
    assert 'left behind: takserver' in r.stdout
    assert 'held: takserver takserver-fed-hub' in r.stdout   # taken as ours again
    assert held == [] and mark is None


def test_marker_never_unholds_a_package_outside_the_tak_list(tmp_path):
    r, held, _ = _run(tmp_path, 'release_holds\n', holds=['openssl'], mark='openssl\n')
    assert held == ['openssl']


def test_second_release_after_reboot_step_keeps_marker(tmp_path):
    # OS upgrade: `release_holds; HELD=""` before reboot, then the EXIT trap calls it again
    r, held, mark = _run(tmp_path, 'echo 1000 > "$STATE/busy"; release_holds; HELD=""; release_holds\n')
    assert set(mark) == {'takserver', 'takserver-fed-hub'}


def test_needrestart_never_restarts_our_job_units():
    m = re.search(r"\$nrconf\{override_rc\}\{qr\((.*?)\)\} = 0;", HOLDS)
    assert m, 'needrestart override missing'
    rx = re.compile(m.group(1).replace('\\\\', '\\'))
    for unit in ('infratak-kernel-patch.service', 'infratak-os-upgrade.service',
                 'infratak-updates.service', 'infratak-pg-update.service'):
        assert rx.search(unit), unit
    for unit in ('takwerx-console.service', 'takserver.service', 'infratak-f2b-watch.service'):
        assert not rx.search(unit), unit
    assert '/etc/needrestart/conf.d/infratak.conf' in HOLDS


def test_both_jobs_use_the_shared_block():
    kp = APP[APP.index('def _kernel_patch_apt_script('):]
    kp = kp[:kp.index('\ndef ', 1)]
    assert '+ _TAK_HOLDS_SH +' in kp
    assert re.search(r"_OS_UPGRADE_SH_HOLDS = \(\n    _TAK_HOLDS_SH \+\n", APP)
    assert APP.count("apt-mark unhold \"$p\" >/dev/null 2>&1; done; [ -n \"$HELD\" ] && echo") == 0
