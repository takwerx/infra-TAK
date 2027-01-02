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
"""TAK Server's own jars never run as root (ops #2612, part 3 P1).

UserManager.jar and SchemaManager.jar are owned by the TAK Server account. That account can
put any code in them. If root runs `java -jar` on such a file, root runs that code. What these
tests hold the code to:

  - On a root console, every local call runs the jar as tak (`runuser -u tak --`).
  - A non-root console runs the jar as its own account, as before (no root step). One exception
    (ops #3038): the local SchemaManager upgrade runs as tak through the broker, because only
    tak can read CoreConfig.xml.
  - Docker TAK runs the jar in the TAK container, as before.
  - Over SSH (split deploy) the jar runs with `sudo -u tak`, never a bare `sudo java`.
  - The Node-RED bootstrap script (run as root) runs the jar with `sudo -u tak`.

app.py cannot be imported in a test, so its helpers are loaded from it by name (tests/app_ns.py, ops #2816) and run as they ship.
"""

import os
import pathlib
import re
import shlex
import shutil
import subprocess
import types

import pytest

import app_ns

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
BASH = shutil.which('bash') or '/bin/bash'
CONTAINER = 'takserver'


def _ns(uid, container, run=None):
    fake_os = types.SimpleNamespace(getuid=lambda: uid, path=os.path)
    return app_ns.load('_tak_jar_argv', '_tak_jar_prefix', '_tak_schema_upgrade_run', '_schema_manager_upgrade_sh',
                       os=fake_os, shlex=shlex, re=re, TAK_CONTAINER=CONTAINER,
                       _tak_is_container=lambda: container,
                       _sudo_wrap=lambda argv: ['broker', '--'] + argv, _broker_env_for=lambda timeout: {},
                       subprocess=types.SimpleNamespace(run=run, PIPE=subprocess.PIPE, STDOUT=subprocess.STDOUT))


UM = ['java', '-jar', '/opt/tak/utils/UserManager.jar', 'certmod', '-A', '/opt/tak/certs/files/admin.pem']


# ── the helper ──────────────────────────────────────────────────────────────────────────

def test_root_console_runs_the_jar_as_tak():
    assert _ns(0, False)['_tak_jar_argv'](UM) == ['runuser', '-u', 'tak', '--'] + UM


def test_non_root_console_keeps_its_own_account():
    assert _ns(1001, False)['_tak_jar_argv'](UM) == UM


def test_docker_tak_runs_the_jar_in_the_container():
    got = _ns(0, True)['_tak_jar_argv'](UM)
    assert got == ['docker', 'exec', CONTAINER, 'bash', '-c', shlex.join(UM)]
    got = _ns(1001, True)['_tak_jar_argv'](['java', '-jar', 'x.jar', 'upgrade'], cwd='/opt/tak')
    assert got[-1] == 'cd /opt/tak && java -jar x.jar upgrade'


def test_a_word_stays_one_word():
    # A group name or password with shell text is one argv word, never parsed by a shell.
    argv = ['java', '-jar', '/opt/tak/utils/UserManager.jar', 'usermod', '-A', '-p', "a'; id #", 'webadmin']
    got = _ns(0, False)['_tak_jar_argv'](argv)
    assert got[4:] == argv
    inner = _ns(0, True)['_tak_jar_argv'](argv)[-1]
    assert shlex.split(inner) == argv


@pytest.mark.parametrize('uid', [0, 1001])
def test_the_prefix_form_runs_the_same_native_argv(uid):
    ns = _ns(uid, False)
    assert ns['_tak_jar_prefix']() + UM == ns['_tak_jar_argv'](UM)


def test_the_prefix_form_keeps_every_word_one_word_in_the_container():
    # Real bash: the words reach the program as they are, and no word is part of the shell text.
    head = _ns(0, True)['_tak_jar_prefix']()
    assert head == ['docker', 'exec', CONTAINER, 'bash', '-c', 'exec "$0" "$@"']
    words = ["a'; id #", '$(id)', 'two words', '*', '']
    r = subprocess.run([BASH, *head[4:], 'printf', '%s\\n', *words], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and r.stdout.split('\n')[:-1] == words


@pytest.mark.parametrize('uid,container,head', [
    (0, False, ['runuser', '-u', 'tak', '--', 'java']),
    (1001, False, ['broker', '--', 'runuser', '-u', 'tak', '--', 'java']),
])
def test_schema_upgrade_runs_from_opt_tak_and_never_as_root(uid, container, head):
    seen = {}

    def run(argv, **kw):
        seen['argv'], seen['kw'] = argv, kw
        return subprocess.CompletedProcess(argv, 0, 'ok', None)

    r = _ns(uid, container, run)['_tak_schema_upgrade_run'](300)
    assert r.stdout == 'ok'
    assert seen['argv'][:len(head)] == head
    assert seen['argv'][-3:] == ['-jar', '/opt/tak/db-utils/SchemaManager.jar', 'upgrade']
    assert seen['kw']['cwd'] == '/opt/tak' and seen['kw']['timeout'] == 300
    assert 'shell' not in seen['kw'] and seen['kw']['stderr'] == subprocess.STDOUT


# ── every call site in app.py ───────────────────────────────────────────────────────────

def _code_lines_with(pattern):
    """Lines of app.py code (not comments) that match pattern."""
    out = []
    for n, line in enumerate(APP.split('\n'), 1):
        if re.search(pattern, line) and not line.lstrip().startswith('#'):
            out.append((n, line.strip()))
    return out


def test_no_bare_sudo_java():
    assert _code_lines_with(r'sudo java\b') == []


def test_every_local_tak_jar_argv_goes_through_the_helper():
    # An argv list that starts `'java', '-jar', '/opt/tak/(utils|db-utils)/...` must sit in a
    # _tak_jar_argv(...) call or follow *_tak_jar_prefix() (the same line), or be built as
    # `argv = [...]` and handed to the helper.
    bad = []
    for n, line in _code_lines_with(r"'java', '-jar', '/opt/tak/(utils|db-utils)/"):
        if '_tak_jar_argv(' in line or '[*_tak_jar_prefix(), ' in line:
            continue
        if re.match(r"argv = \['java', '-jar', '/opt/tak/utils/UserManager\.jar', 'certmod'\]", line):
            continue
        bad.append((n, line))
    assert bad == []
    # The one `argv = [...]` site hands that argv to the helper.
    assert 'full = _tak_jar_argv(argv)' in APP


def test_every_shell_string_jar_call_is_not_root():
    # Shell-string calls left: inside the TAK container (_tak_exec), or `sudo -u tak` over SSH.
    bad = []
    for n, line in _code_lines_with(r"java -jar (/opt/tak/(utils|db-utils)/|SchemaManager\.jar)"):
        if '_tak_exec(' in line or 'sudo -u tak java' in line:
            continue
        if line.startswith("java = (f'java -jar SchemaManager.jar "):
            continue                                    # _schema_manager_upgrade_sh, checked below
        if line.startswith('"""ops #2612 P1:'):
            continue                                    # the _tak_schema_upgrade_run docstring
        bad.append((n, line))
    assert bad == []


def test_the_old_root_shell_forms_are_gone():
    assert "'cd /opt/tak && java -jar /opt/tak/db-utils/SchemaManager.jar upgrade 2>&1'" not in APP
    assert APP.count('_tak_schema_upgrade_run(') == 4          # the def and three callers


# ── over SSH: Server One's SchemaManager ────────────────────────────────────────────────

def _far_side(tmp_path, has_tak):
    b = tmp_path / 'bin'
    rec = tmp_path / 'rec'
    b.mkdir()
    rec.mkdir()
    stubs = {
        'sudo': 'printf "%s\\n" "$@" > "$REC/sudo.argv"; [ "$1" = -u ] && shift 2; exec "$@"',
        'id': ('[ "$1 $2" = "-u tak" ] && { %s; }; exit 1' % ('echo 990; exit 0' if has_tak else 'exit 1')),
        'java': ('printf "%s\\n" "$@" > "$REC/java.argv";'
                 ' for a in "$@"; do case "$a" in @*) cat "${a#@}" > "$REC/java.atfile";; esac; done;'
                 ' echo "Successfully applied 3 updates"'),
    }
    for name, body in stubs.items():
        p = b / name
        p.write_text('#!/bin/bash\n' + body + '\n')
        p.chmod(0o755)
    utils = tmp_path / 'db-utils'
    utils.mkdir()
    (utils / 'SchemaManager.jar').write_text('')
    env = dict(os.environ, PATH=f'{b}{os.pathsep}{os.environ["PATH"]}', REC=str(rec))
    return utils, rec, env


@pytest.mark.parametrize('has_tak,who', [(True, 'tak'), (False, 'root')])
def test_server_one_schema_manager_runs_as_tak(tmp_path, has_tak, who):
    cmd, stdin = _ns(0, False)['_schema_manager_upgrade_sh'](5432, 'Pw-2612-x', tail=8)
    assert 'sudo java' not in cmd and 'Pw-2612-x' not in cmd
    utils, rec, env = _far_side(tmp_path, has_tak)
    r = subprocess.run([BASH, '-c', cmd.replace('/opt/tak/db-utils', str(utils))], input=stdin,
                       capture_output=True, text=True, env=env, timeout=30)
    assert 'Successfully applied' in r.stdout, r.stdout + r.stderr
    assert (rec / 'sudo.argv').read_text().split('\n')[:2] == ['-u', who]
    # The password still reaches java through the @file (cat runs as the same account).
    assert (rec / 'java.atfile').read_text() == '-password\nPw-2612-x\n'
    assert (rec / 'java.argv').read_text().split('\n')[6:8] == ['@/dev/stdin', 'upgrade']


def test_server_one_argument_form_runs_as_tak_too(tmp_path):
    cmd, stdin = _ns(0, False)['_schema_manager_upgrade_sh'](5432, 'has space', tail=8)
    assert stdin is None and 'sudo -u "$SM_AS" java -jar SchemaManager.jar' in cmd
    utils, rec, env = _far_side(tmp_path, True)
    r = subprocess.run([BASH, '-c', cmd.replace('/opt/tak/db-utils', str(utils))],
                       capture_output=True, text=True, env=env, timeout=30)
    assert 'Successfully applied' in r.stdout, r.stdout + r.stderr
    assert (rec / 'sudo.argv').read_text().split('\n')[:2] == ['-u', 'tak']


# ── the Node-RED bootstrap script (runs as root) ────────────────────────────────────────

def test_nodered_bootstrap_runs_the_jar_as_tak():
    src = (REPO / 'scripts' / 'bootstrap-nodered-flatfile.sh').read_text()
    calls = [ln for ln in src.split('\n') if 'java -jar' in ln and not ln.lstrip().startswith('#')]
    assert len(calls) == 2
    assert all('sudo -u tak java -jar "$USERMGR"' in ln for ln in calls)
