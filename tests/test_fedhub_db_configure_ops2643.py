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
"""Federation Hub on a remote host runs the vendor DB configure.sh and says what happened (ops #2643).

The deploy step was `test -x <hub>/scripts/db/configure.sh && sudo <script> || echo SKIP`. The vendor
scripts are `-rwxr--r-- tak tak`, so `test -x` run as the SSH user (not root, not `tak`) was false:
the step fell to SKIP, MongoDB kept the package default (no login) and the log still said
"MongoDB configured".

Now the test runs under sudo, and the log says "NOT configured" for a skip or a failure.

ops #2612 part 3: root no longer runs the file in place. The step hands broker/tak_checked_run.py
to the host's python3 on stdin (`python3 -I - fedhub-configure-db`), which checks the folder against
the package database and runs a copy. Here a stand-in python3 keeps what it got on stdin and runs
the script, so the shell text around it (markers, sudo, skip) is tested as it is.
"""

import ast
import os
import pathlib
import re
import shlex
import stat
import subprocess
import tempfile

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

pytestmark = pytest.mark.skipif(os.name != 'posix', reason='runs shell scripts')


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


def _ns():
    ns = {'re': re, 'shlex': shlex}
    exec(_assign('_FEDHUB_SUDO_REFUSED_RE'), ns)
    exec(_assign('_FEDHUB_VENDOR_MASK_RE'), ns)
    exec(_assign('_TAK_CHECKED_REFUSAL_RE'), ns)                  # ops #2776
    exec(_func('_tak_checked_run_refusal'), ns)
    for f in ('_fedhub_sudo_refused', '_fedhub_db_configure_cmd', '_fedhub_mask_vendor_lines',
              '_fedhub_db_configure_report'):
        exec(_func(f), ns)
    return ns


NS = _ns()
SCRIPT = '/opt/tak/federation-hub/scripts/db/configure.sh'

# Stand-in for the SSH user's sudo: it sees what root sees. `test -x FILE` is true when the file
# exists (root runs a file that has any execute bit; the vendor script has one, for `tak`), and a
# command is run as is. Without sudo, `test -x` as the SSH user is false: the file is mode 0644 here.
# The call is logged with printf, not echo: dash (/bin/sh on Ubuntu CI) reads a leading `-n` as
# echo's no-newline flag, which dropped `-n` and joined the two calls into one line.
STAND_IN_SUDO = '''#!/bin/sh
printf '%s\\n' "$*" >> "$(dirname "$0")/sudo-calls.log"
if [ -e "$(dirname "$0")/REFUSE" ]; then echo "sudo: a password is required" >&2; exit 1; fi
[ "$1" = "-n" ] && shift
if [ "$1" = "test" ] && [ "$2" = "-x" ]; then [ -e "$3" ]; exit $?; fi
exec "$@"
'''

# Stand-in for the host's python3 running the checked runner: it keeps its stdin and its words,
# then runs the configure script (the real runner runs a checked copy of it).
STAND_IN_PYTHON3 = '''#!/bin/sh
d="$(dirname "$0")"
echo "$@" > "$d/python3-args.log"
cat > "$d/python3-stdin.log"
exec sh "$d/../configure.sh"
'''


class Host:
    def __init__(self, root, script_body):
        self.root = pathlib.Path(root)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.script = self.root / 'configure.sh'
        self.script.write_text(script_body)
        self.script.chmod(0o644)          # the SSH user cannot execute it
        sudo = self.bin / 'sudo'
        sudo.write_text(STAND_IN_SUDO)
        sudo.chmod(0o755)
        py = self.bin / 'python3'
        py.write_text(STAND_IN_PYTHON3)
        py.chmod(0o755)

    def run(self, cmd, stdin='RUNNER SOURCE\n'):
        env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}')
        r = subprocess.run(['sh', '-c', cmd], input=stdin, capture_output=True, text=True, env=env,
                           timeout=30)
        return r.returncode == 0, (r.stdout or '') + (r.stderr or '')


@pytest.fixture()
def host():
    with tempfile.TemporaryDirectory() as d:
        yield lambda body='echo configuring mongo\nexit 0\n': Host(d, body)


def _report(ok, out):
    return '\n'.join(NS['_fedhub_db_configure_report'](ok, out, SCRIPT))


# --- the real command text -------------------------------------------------------------------

def test_old_command_skips_when_the_ssh_user_cannot_execute_the_script(host):
    """Red on base: this is the old step, and it never ran the script."""
    h = host()
    ok, out = h.run(f'test -x {h.script} && sudo {h.script} 2>&1 || echo SKIP')
    assert 'SKIP' in out and 'configuring mongo' not in out


def test_new_command_runs_the_script_the_ssh_user_cannot_execute(host):
    h = host()
    ok, out = h.run(NS['_fedhub_db_configure_cmd'](str(h.script)))
    assert 'configuring mongo' in out, out
    assert re.search(r'^CFG_RC=0$', out, re.M), out
    assert '✓ MongoDB configured' in _report(ok, out)


def test_new_command_reports_the_exit_code_of_a_failing_script(host):
    h = host('echo "mongosh: not authorized"\nexit 3\n')
    ok, out = h.run(NS['_fedhub_db_configure_cmd'](str(h.script)))
    assert re.search(r'^CFG_RC=3$', out, re.M), out
    text = _report(ok, out)
    assert 'NOT configured' in text and 'code 3' in text and 'not authorized' in text
    assert '✓ MongoDB configured' not in text


def test_new_command_reports_a_missing_script(host):
    h = host()
    ok, out = h.run(NS['_fedhub_db_configure_cmd'](str(h.root / 'nope.sh')))
    assert 'CFG_SKIP' in out and 'CFG_RC' not in out
    text = _report(ok, out)
    assert 'NOT configured' in text and 'not found or is not executable' in text
    assert '✓ MongoDB configured' not in text


def test_refused_sudo_is_named_not_called_configured(host):
    h = host()
    (h.bin / 'REFUSE').write_text('x')
    ok, out = h.run(NS['_fedhub_db_configure_cmd'](str(h.script)))
    text = _report(ok, out)
    assert 'NOT configured' in text and 'asked for a password' in text, (out, text)
    assert '✓ MongoDB configured' not in text


def test_the_test_and_the_runner_both_run_under_sudo(host):
    h = host()
    h.run(NS['_fedhub_db_configure_cmd'](str(h.script), 90))
    calls = (h.bin / 'sudo-calls.log').read_text().splitlines()
    assert calls == [f'-n test -x {h.script}', '-n python3 -I - fedhub-configure-db --timeout 90'], calls


def test_the_runner_gets_its_source_on_stdin_and_the_script_is_not_run_in_place(host):
    """ops #2612 part 3: the script path is never a word of the root command; the checked runner
    (read from stdin) finds it in the package's folder and runs a copy."""
    h = host()
    h.run(NS['_fedhub_db_configure_cmd'](str(h.script)), stdin='THE RUNNER\n')
    assert (h.bin / 'python3-stdin.log').read_text() == 'THE RUNNER\n'
    cmd = NS['_fedhub_db_configure_cmd'](SCRIPT)
    assert f'sh {SCRIPT}' not in cmd and f'sudo {SCRIPT}' not in cmd
    assert cmd.count(SCRIPT) == 1          # only in the `test -x`


# --- the log text ----------------------------------------------------------------------------

@pytest.mark.parametrize('ok,out', [
    (False, ''),                                   # ssh failed or timed out
    (False, 'ssh: connect to host x port 22: Connection timed out'),
    (True, 'CFG_SKIP\n'),
    (True, 'boom\nCFG_RC=1\n'),
])
def test_anything_but_a_clean_run_is_never_logged_as_configured(ok, out):
    assert '✓ MongoDB configured' not in _report(ok, out)
    assert 'NOT configured' in _report(ok, out)


def test_clean_run_prints_the_script_output_without_the_marker():
    text = _report(True, 'created user martiuser\nCFG_RC=0\n')
    assert 'created user martiuser' in text and 'CFG_RC' not in text and '✓ MongoDB configured' in text


# --- the deploy uses it ------------------------------------------------------------------------

def test_deploy_step_uses_the_helpers_and_no_longer_logs_configured_unconditionally():
    src = _func('_fedhub_run_remote_package_install')
    assert '_fedhub_db_configure_run(cfg, db_script' in src
    assert '_fedhub_db_configure_report(' in src
    # PR 1223 (ops #2636) added a Python path that logs its own verdict, so look only at the shell path's step
    step = src[src.index('# --- Run vendor DB configure script ---'):src.index('# --- Certificate generation')]
    assert "plog('✓ MongoDB configured')" not in step
    assert '|| echo SKIP' not in src
    # a configure.sh that is not run is a warning, never a stop: MongoDB is optional (MFDT only)
    i = src.index('_fedhub_db_configure_report(')
    assert 'status_dict.update' not in src[i:i + 200]


# --- the vendor script prints the DB password: it must never reach the deploy log (lead, ops #2643) ---

PW = 'Zq8xK2mVn4TpR7wB'
# The real output of the vendor setup-db.sh (Federation Hub 5.8 RELEASE105): it cats create_user.js.
VENDOR_OUT = (
    'Configuring DB\nTrying to setup Mongo.\nRestarting Mongo...\n'
    'Creating the following admin user within mongo:\n'
    f"db.createUser({{user: 'martiuser', pwd: '{PW}', roles: [ {{ role: 'root', db: 'admin' }} ]}})\n"
    'Mongo Setup!\nCFG_RC=0\n'
)


def test_password_line_of_the_vendor_script_never_reaches_the_log():
    text = _report(True, VENDOR_OUT)
    assert PW not in text and 'createUser' not in text and 'pwd' not in text, text
    assert 'Mongo Setup!' in text and '✓ MongoDB configured' in text


@pytest.mark.parametrize('rc', [0, 1, 3])
def test_password_is_hidden_on_success_and_on_failure(rc):
    out = VENDOR_OUT.replace('CFG_RC=0', f'CFG_RC={rc}')
    text = _report(True, out)
    assert PW not in text, text
    assert ('✓ MongoDB configured' in text) == (rc == 0)


def test_password_is_hidden_when_the_command_did_not_finish():
    """No CFG_RC marker (ssh dropped): the tail of the output goes into the warning text."""
    out = VENDOR_OUT.split('Mongo Setup!')[0]
    text = _report(False, out)
    assert PW not in text, text
    assert 'NOT configured' in text


@pytest.mark.parametrize('line', [
    f"MongoServerError: bad {{pwd: '{PW}'}}",
    f'"pwd": "{PW}"',
    f'dbPassword: {PW}',
    f'password={PW}',
    f"db.createUser({{user: 'martiuser', roles: [], x: '{PW}'}})",   # a changed vendor format
])
def test_every_shape_that_can_hold_the_password_is_hidden(line):
    text = _report(True, f'before\n{line}\nafter\nCFG_RC=2\n')
    assert PW not in text and 'before' in text and 'after' in text, text


def test_secret_filter_is_used_by_the_report_not_only_defined():
    src = _func('_fedhub_db_configure_report')
    assert '_fedhub_mask_vendor_lines(' in src
