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
"""ops #2541 — certificate renewal job: tighter file handling.

The daily job that keeps the 8446 keystore in step with Caddy's certificate, and the
console and broker steps around it. What these tests pin:

  1. the job reads the keystore as the TAK Server account, with the password on standard
     input (native);
  2. a process the job starts as the TAK Server account gets PATH and nothing else (native);
  3. each such process, and each `docker exec`, has a time limit;
  4. a work name a stopped run left next to the keystore is removed when it is old;
  5. the start-up step gives an installed script that text, and leaves a text it does not
     know as it is;
  6. the broker runs `keytool` as `tak` only from a system folder and only in the shapes the
     console sends;
  7. the console's 8446 self-heal log line says what the certificate compare gave.

The stub box, the console stand-in and the script fixtures come from the ops #2522 tests.
"""

import ast
import os
import re
import shlex
import shutil
import subprocess
import time
import types

import pytest

import test_le_keystore_account_write_ops2522 as base
from test_le_keystore_account_write_ops2522 import (
    APP, CONTAINER_OLD, JKS, NATIVE_OLD, NEW, TREE, Console, StubBox, _app_ns, _assert_new_keystore,
    _broker, _fn, _generated_container, _generated_native, _migrated, _old, _unknown_texts)

NATIVE = ['new-native', 'native-ops2522'] + NATIVE_OLD
DOCKER = ['new-docker', 'container-ops2522'] + CONTAINER_OLD
AS_TAK = 'env -i PATH="$PATH" setsid -w timeout -k 10 120 runuser -u tak --'


def _text(tmp_path, case):
    """The daily script of a new install, or an older script after the start-up steps."""
    if case == 'new-native':
        return _generated_native()
    if case == 'new-docker':
        return _generated_container()
    return _migrated(tmp_path, case)


def _lines(box, start):
    return [ln for ln in box.record().splitlines() if ln.startswith(start)]


def _code_lines(text):
    return [ln for ln in text.splitlines() if not ln.lstrip().startswith('#')]


def _age(path, minutes):
    then = time.time() - 60 * minutes
    os.utime(path, (then, then), follow_symlinks=False)


# ══ 1. who reads the keystore, and what a `tak` process gets ═════════════════════════

@pytest.mark.parametrize('case', NATIVE)
def test_native_job_reads_the_keystore_as_the_tak_account(tmp_path, case):
    """Proof test (read). Root runs no keytool on a file in the TAK account's folder."""
    box = StubBox(tmp_path / 'run')
    r = box.run(_text(tmp_path, case))
    _assert_new_keystore(box, r)
    reads = _lines(box, 'keytool-read ')
    # The password is not in the environment of the process; it comes on standard input.
    assert set(reads) <= {'keytool-read AS:tak ENVPASS: STDINPASS:yes'}, reads
    assert len(reads) == (0 if case == 'native-v0.1.5' else 1)      # v0.1.5 never read the keystore
    # ... and not in its arguments.
    listing = [ln for ln in box.record().splitlines() if re.match(r'keytool AS:\w+ ARGV:-list', ln)]
    assert listing == [f'keytool AS:tak ARGV:-list -rfc -keystore {box.jks}'] * len(reads)


@pytest.mark.parametrize('case', DOCKER)
def test_docker_job_reads_the_keystore_as_the_container_account(tmp_path, case):
    box = StubBox(tmp_path / 'run')
    r = box.run(_text(tmp_path, case))
    _assert_new_keystore(box, r)
    assert _lines(box, 'keytool-read ') == ['keytool-read AS:tak ENVPASS:yes STDINPASS:']
    assert not [ln for ln in box.record().splitlines() if ln.startswith('keytool AS:root ARGV:-list')]


@pytest.mark.parametrize('case', NATIVE)
def test_native_job_gives_a_tak_process_the_path_and_nothing_else(tmp_path, case):
    """Proof test (environment). The job's own environment holds the keystore password."""
    box = StubBox(tmp_path / 'run')
    r = box.run(_text(tmp_path, case), SOME_ROOT_SETTING='x')
    assert r.returncode == 0, (r.stdout + r.stderr)[-600:]
    children = _lines(box, 'tak-child ')
    assert len(children) >= 2                                       # the cleanup and the write
    for ln in children:
        m = re.fullmatch(r'tak-child ENVPASS:(\w*) VARS:(.*)', ln)
        assert m and m.group(1) == '', ln
        # PATH, plus what the shell of the stub sets for itself.
        assert set(m.group(2).split()) <= {'PATH', 'PWD', 'OLDPWD', 'SHLVL', '_'}, ln
    assert len(_lines(box, 'runuser AS:root ARGV:')) == len(children)


# ══ 2. time limits ═══════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('case', NATIVE + DOCKER)
def test_every_tak_process_and_every_docker_exec_has_a_time_limit(tmp_path, case):
    """Proof test (time limit), on the text and on what a run starts."""
    text = _text(tmp_path, case)
    code = _code_lines(text)
    as_tak = [ln for ln in code if 'runuser' in ln]
    execs = [ln for ln in code if 'docker exec' in ln]
    if case in NATIVE:
        assert execs == [] and len(as_tak) >= 2
        for ln in as_tak:
            assert ln.count('runuser') == 1 and AS_TAK + ' ' in ln, ln
    else:
        assert as_tak == [] and len(execs) == 3
        for ln in execs:
            assert ln.count('docker exec') == 1, ln
            assert 'timeout -k 10 120 docker exec ' in ln or 'timeout -k 10 300 docker exec ' in ln, ln
    assert 'setsid -w runuser' not in text

    box = StubBox(tmp_path / 'run')
    _assert_new_keystore(box, box.run(text))
    started = [ln for ln in box.record().splitlines() if re.match(r'(runuser|docker) AS:root ARGV:(-u|exec) ', ln)]
    limited = [ln for ln in _lines(box, 'timeout AS:root ARGV:-k 10 ')
               if re.match(r'timeout AS:root ARGV:-k 10 (120|300) (runuser -u tak --|docker exec) ', ln)]
    assert started and len(limited) == len(started)
    assert len(_lines(box, 'timeout ')) == len(limited)


def test_job_text_constants_are_the_ones_the_tests_name():
    ns = _app_ns()
    assert ns['LE_RENEW_AS_TAK'] == AS_TAK
    assert ns['LE_RENEW_DOCKER_LIMIT'] == 'timeout -k 10 120 '
    assert ns['LE_RENEW_DOCKER_WRITE_LIMIT'] == 'timeout -k 10 300 '
    for text in (_generated_native(), _generated_container()):
        assert subprocess.run(['bash', '-n'], input=text, capture_output=True, text=True).returncode == 0


# The real `timeout` and `setsid` (coreutils, util-linux). A developer Mac has neither.
needs_limit = pytest.mark.skipif(not (shutil.which('timeout') and shutil.which('setsid')),
                                 reason='needs timeout (coreutils) and setsid (util-linux)')


def _short_limits(box, text):
    """The script with a 3 second limit, run with the real `timeout` and `setsid`."""
    for name in ('timeout', 'setsid'):
        (box.bin / name).unlink()
    assert 'timeout -k 10 120 ' in text
    return text.replace('timeout -k 10 120 ', 'timeout -k 2 3 ').replace('timeout -k 10 300 ', 'timeout -k 2 3 ')


def _timed(box, text):
    t0 = time.monotonic()
    r = box.run(text)                      # box.run gives up after 60 seconds
    assert time.monotonic() - t0 < 30
    return r


@needs_limit
def test_native_keystore_read_that_hangs_ends_at_the_limit(tmp_path):
    box = StubBox(tmp_path)
    text = _short_limits(box, _generated_native())
    (tmp_path / 'rec.hang-read').write_text('')
    r = _timed(box, text)
    # No answer on what the keystore holds: nothing is changed, TAK Server is not restarted.
    assert r.returncode != 0
    assert box.jks.read_text() == 'the keystore in use'
    assert box.restarted() == [] and box.root_steps_in_files() == []
    assert sorted(p.name for p in box.files.iterdir()) == ['takserver-le.jks']


@needs_limit
def test_docker_keystore_read_that_hangs_ends_at_the_limit(tmp_path):
    box = StubBox(tmp_path)
    text = _short_limits(box, _generated_container())
    (tmp_path / 'rec.hang-read').write_text('')
    # As for a read that fails: the keystore is made again from Caddy's certificate.
    _assert_new_keystore(box, _timed(box, text))


@needs_limit
@pytest.mark.parametrize('kind', ['native', 'docker'])
def test_keystore_write_that_hangs_ends_at_the_limit_and_the_next_run_cleans_up(tmp_path, kind):
    box = StubBox(tmp_path)
    text = _short_limits(box, _generated_native() if kind == 'native' else _generated_container())
    flag = tmp_path / 'rec.hang-write'
    flag.write_text('')
    r = _timed(box, text)
    assert r.returncode != 0
    assert box.jks.read_text() == 'the keystore in use'
    assert box.restarted() == [] and box.root_steps_in_files() == []
    assert list(box.tmp.iterdir()) == []
    if kind == 'native':
        assert 'ERROR: the new keystore was not written. The old keystore stays in use.' in r.stdout
    left = [p for p in box.files.iterdir() if p.name != 'takserver-le.jks']
    pattern = r'\.takserver-le\.jks\.\w{8}' if kind == 'native' else r'\.takserver-le\.\w{8}'
    assert len(left) == 1 and re.fullmatch(pattern, left[0].name), left
    assert left[0].is_dir() == (kind == 'docker')

    # The next day: the name is old, the owner of the folder removes it, the renewal works.
    flag.unlink()
    _age(left[0], 120)
    _assert_new_keystore(box, _timed(box, text))


# ══ 3. names a stopped run left behind ═══════════════════════════════════════════════

@pytest.mark.parametrize('case', NATIVE + DOCKER)
def test_job_removes_an_old_work_name_and_nothing_else(tmp_path, case):
    """Proof test (cleanup)."""
    native = case in NATIVE
    text = _text(tmp_path, case)
    box = StubBox(tmp_path / 'run')
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'kept').write_text('not ours')
    stem = '.takserver-le.jks.' if native else '.takserver-le.'

    def make(name, as_dir, minutes):
        p = box.files / name
        if as_dir:
            p.mkdir()
            (p / 'le.p12').write_text('half a keystore')
        else:
            p.write_text('half a keystore')
        _age(p, minutes)
        return p

    stale = make(stem + 'AbCdEfGh', not native, 120)
    keep = [make(stem + 'ZyXwVuTs', not native, 5),            # a run that may still be at work
            make(stem + 'toolongname', not native, 120),       # not a name the job makes
            make(stem + 'OtherTyp', native, 120),              # the name, but not the kind of file
            make('fed-truststore.jks', False, 120)]
    link = box.files / (stem + 'LinkLink')
    link.symlink_to(outside)
    _age(link, 120)

    r = box.run(text)
    assert r.returncode == 0, (r.stdout + r.stderr)[-600:]
    assert box.jks.read_text() == 'jks from p12 of the new cert'
    assert not os.path.lexists(stale)
    assert all(p.exists() for p in keep), sorted(p.name for p in box.files.iterdir())
    assert link.is_symlink() and (outside / 'kept').read_text() == 'not ours'
    # The owner of the folder did it; root ran no file command there.
    kind = '-type f' if native else '-type d'
    finds = _lines(box, 'find ')
    assert len(finds) == 1 and finds[0].startswith(f'find AS:tak ARGV:{box.files} -maxdepth 1 {kind} -name {stem}')
    assert '-mmin +60' in finds[0]
    assert box.root_steps_in_files() == []
    # The cleanup comes first: before the job reads or writes anything.
    record = box.record().splitlines()
    first_tak = next(i for i, ln in enumerate(record) if ' AS:tak ' in ln)
    assert record[first_tak] == finds[0]


@pytest.mark.parametrize('case', NATIVE + DOCKER)
def test_job_text_uses_no_shell_variable_it_does_not_set(tmp_path, case):
    """The oldest daily scripts have no JKS variable. With `set -u`, a line that uses a name
    the script does not set stops the script (bash 4 and later)."""
    text = _text(tmp_path, case)
    code = '\n'.join(_code_lines(text))
    used = set(re.findall(r'\$\{?([A-Z_][A-Z0-9_]*)', code))
    not_set = sorted(v for v in used - {'PATH'} if not re.search(rf'(^|[\s;(]){v}=', code, re.M))
    assert not_set == [], not_set
    ns = _app_ns()
    assert '$' not in ns['LE_RENEW_NATIVE_CLEAN'].replace('"$PATH"', '')
    assert '$' not in ns['LE_RENEW_CONTAINER_CLEAN']


@pytest.mark.parametrize('kind', ['native', 'docker'])
def test_cleanup_that_fails_does_not_stop_the_renewal(tmp_path, kind):
    box = StubBox(tmp_path)
    (box.bin / 'find').write_text('#!/bin/bash\nexit 1\n')
    _assert_new_keystore(box, box.run(_generated_native() if kind == 'native' else _generated_container()))


# ══ 4. the start-up step ═════════════════════════════════════════════════════════════

@pytest.mark.parametrize('name', ['native-ops2522', 'container-ops2522'])
def test_start_up_turns_the_ops2522_text_into_the_text_of_a_new_install(tmp_path, name):
    """A box that ran the build between the two changes holds the ops #2522 text."""
    old = _old(name)
    console = Console(tmp_path)
    console.put(old)
    new = console.start()
    assert new != old
    assert new == (_generated_native() if name.startswith('native') else _generated_container())
    assert len(console.log) == 1 and 'LE renewal script updated — tighter file handling' in console.log[0]
    assert console.modes[-1] == (NEW, 0o700)
    writes = len(console.modes)
    console.log.clear()
    assert console.start() == new
    assert len(console.modes) == writes and console.log == []


@pytest.mark.parametrize('name', NATIVE_OLD + CONTAINER_OLD)
def test_start_up_takes_every_release_text_to_the_new_text_in_one_start(tmp_path, name):
    console = Console(tmp_path)
    console.put(_old(name))
    new = console.start()
    ns = console.ns
    assert sum('tighter file handling' in ln for ln in console.log) == 1
    assert not any('text not known' in ln or 'did not verify' in ln for ln in console.log), console.log
    assert console.modes[-1] == (NEW, 0o700)
    if name.startswith('native'):
        assert new.count(ns['LE_RENEW_NATIVE_WRITE']) == 1 and new.count(ns['LE_RENEW_NATIVE_CLEAN']) == 1
        assert ns['LE_RENEW_NATIVE_WRITE_2522'] not in new and ns['LE_RENEW_NATIVE_READ_2522'] not in new
    else:
        assert new.count(ns['LE_RENEW_CONTAINER_WRITE']) == 1 and new.count(ns['LE_RENEW_CONTAINER_CLEAN']) == 1
        assert new.count(ns['LE_RENEW_CONTAINER_READ']) == 1
    assert subprocess.run(['bash', '-n'], input=new, capture_output=True, text=True).returncode == 0


def _unknown_2541():
    ns = _app_ns()
    native, docker = _old('native-ops2522'), _old('container-ops2522')
    n_log, d_log = ns['_LE_NATIVE_LOG_LINE'], ns['_LE_CONTAINER_LOG_LINE']
    n_read, d_read = ns['LE_RENEW_NATIVE_READ_2522'], ns['_LE_CONTAINER_READ_2522']
    return {
        'native-one-more-tak-process': native.replace(
            '\nsystemctl restart takserver', '\nrunuser -u tak -- touch /opt/tak/seen\nsystemctl restart takserver'),
        'native-one-more-keystore-read': native + 'keytool -list -keystore "$JKS" -storepass:env INFRATAK_STOREPASS\n',
        'native-other-log-line': native.replace(n_log, n_log.replace('tee -a', 'tee')),
        'native-two-reads': native.replace(n_read, n_read + n_read),
        'native-other-write': native.replace('setsid -w runuser -u tak -- sh -c', 'runuser -u tak -- sh -c'),
        'docker-one-more-exec': docker.replace(
            '\ndocker restart takserver', '\ndocker exec takserver ls /opt/tak\ndocker restart takserver'),
        'docker-other-read': docker.replace(d_read, d_read.replace(' || true', '')),
        'docker-other-log-line': docker.replace(d_log, d_log.replace('tee -a', 'tee')),
        'docker-other-write': docker.replace('docker exec -i -e INFRATAK_STOREPASS', 'docker exec -e INFRATAK_STOREPASS -i'),
    }


UNKNOWN_2541 = ['docker-one-more-exec', 'docker-other-log-line', 'docker-other-read', 'docker-other-write',
                'native-one-more-keystore-read', 'native-one-more-tak-process', 'native-other-log-line',
                'native-other-write', 'native-two-reads']


def test_the_list_of_changed_ops2522_texts_is_complete():
    assert sorted(_unknown_2541()) == UNKNOWN_2541


@pytest.mark.parametrize('case', UNKNOWN_2541)
def test_start_up_leaves_an_ops2522_text_someone_changed_as_it_is(tmp_path, case):
    text = _unknown_2541()[case]
    assert text not in (_old('native-ops2522'), _old('container-ops2522'))
    assert _app_ns()['_le_renew_text_tighter'](text) == text
    console = Console(tmp_path)
    console.put(text)
    assert console.start() == text
    assert console.modes == []
    assert len(console.log) == 1 and 'text not known, left as it is' in console.log[0], console.log


@pytest.mark.parametrize('case', sorted(_unknown_texts()))
def test_start_up_says_once_that_it_does_not_know_a_text(tmp_path, case):
    """The ops #2522 step already said so: this step does not say it a second time."""
    console = Console(tmp_path)
    console.put(_unknown_texts()[case])
    console.start()
    assert sum('text not known' in ln for ln in console.log) == 1, console.log
    assert not any('tighter file handling' in ln for ln in console.log)


def test_start_up_reports_a_write_that_did_not_verify(tmp_path):
    console = Console(tmp_path, verify_ok=False)
    console.put(_old('native-ops2522'))
    console.ns['_startup_le_renewal_tighter']()
    assert len(console.log) == 1 and 'did not verify' in console.log[0]


def test_start_up_step_never_stops_the_console(tmp_path):
    console = Console(tmp_path)
    console.put(_old('native-ops2522'))

    def broken(p):
        raise OSError('disk')
    console.ns['_read_priv'] = broken
    console.ns['_startup_le_renewal_tighter']()
    assert len(console.log) == 1 and 'non-fatal' in console.log[0]
    # In app.py the call has its own try: a missing name cannot stop the steps after it.
    call = '            _startup_le_renewal_tighter()            # ops #2541\n'
    before = APP[:APP.index(call)].rstrip().splitlines()[-1]
    assert before.strip() == 'try:'


# ══ 5. the broker: keytool as `tak` ══════════════════════════════════════════════════

AS = ['runuser', '-u', 'tak', '--']
K = '/opt/tak/certs/files/'
CONSOLE_KEYTOOL = [
    ['keytool', '-list', '-rfc', '-keystore', JKS],
    ['keytool', '-list', '-keystore', K + 'truststore-root.jks'],
    ['keytool', '-importkeystore', '-srckeystore', K + 'a.jks', '-srcalias', 'old-ca',
     '-destkeystore', K + 'b.jks', '-destalias', 'old-ca', '-noprompt'],
    ['keytool', '-import', '-trustcacerts', '-file', K + 'ca.pem', '-keystore', K + 'b.jks',
     '-alias', 'new-ca', '-noprompt'],
    ['keytool', '-delete', '-alias', 'old-ca', '-keystore', K + 'b.jks'],
    ['keytool', '-importkeystore', '-srckeystore', K + 'a.jks', '-srcstoretype', 'JKS',
     '-destkeystore', K + 'a.p12', '-deststoretype', 'PKCS12', '-noprompt'],
    ['keytool', '-importcert', '-noprompt', '-alias', 'root-ca', '-file', K + 'root.pem',
     '-keystore', K + 'a.p12', '-storetype', 'PKCS12'],
]
# A console from before ops #1530 gave the password as an argument. A new broker with such a
# console (a box in the middle of an update) keeps working.
OLDER_KEYTOOL = [
    ['keytool', '-list', '-rfc', '-keystore', JKS, '-storepass', 'atakatak'],
    ['keytool', '-importkeystore', '-srckeystore', K + 'a.jks', '-srcstorepass', 'atakatak',
     '-destkeystore', K + 'b.jks', '-deststorepass', 'atakatak', '-srcstoretype', 'pkcs12', '-noprompt'],
    ['/usr/bin/keytool', '-list', '-keystore', JKS],
]


@pytest.mark.parametrize('argv', CONSOLE_KEYTOOL + OLDER_KEYTOOL, ids=lambda a: ' '.join(a[:3])[:40])
def test_broker_runs_the_keytool_shapes_the_console_sends(argv):
    b = _broker()
    assert b.check_exec(AS + argv) == AS + argv


REFUSED_KEYTOOL = {
    'path-in-the-tak-folder': ['/opt/tak/keytool', '-list', '-keystore', JKS],
    'path-in-tmp': ['/tmp/keytool', '-list', '-keystore', JKS],
    'relative-path': ['./keytool', '-list', '-keystore', JKS],
    'path-in-a-home': ['/home/tak/bin/keytool', '-list', '-keystore', JKS],
    'no-arguments': ['keytool'],
    'option-first': ['keytool', '-keystore', JKS, '-list'],
    'genkeypair': ['keytool', '-genkeypair', '-alias', 'x', '-keystore', JKS],
    'printcert': ['keytool', '-printcert', '-file', K + 'ca.pem'],
    'exportcert': ['keytool', '-exportcert', '-alias', 'x', '-keystore', JKS, '-file', '/tmp/x'],
    'java-option': ['keytool', '-list', '-J-Djava.security.manager=x', '-keystore', JKS],
    'java-option-joined': ['keytool', '-list', '-keystore', JKS, '-J-javaagent:/tmp/a.jar'],
    # The Java launcher takes `-J...` wherever it stands, also where a value is expected.
    'java-option-as-alias': ['keytool', '-list', '-alias', '-J-javaagent:/tmp/a.jar', '-keystore', JKS],
    'java-option-as-keystore': ['keytool', '-list', '-keystore', '-J-Dx=y'],
    'java-option-as-file': ['keytool', '-import', '-file', '-J-Dx=y', '-keystore', JKS, '-alias', 'a'],
    'java-option-as-password': ['keytool', '-list', '-keystore', JKS, '-storepass', '-J-Dx=y'],
    'java-option-as-store-type': ['keytool', '-list', '-keystore', JKS, '-storetype', '-J-Dx=y'],
    'provider-path': ['keytool', '-list', '-keystore', JKS, '-providerpath', '/tmp/p.jar'],
    'provider-class': ['keytool', '-list', '-keystore', JKS, '-providerclass', 'Evil'],
    'provider-name': ['keytool', '-list', '-keystore', JKS, '-providername', 'Evil'],
    'conf-file': ['keytool', '-list', '-conf', '/tmp/k.conf', '-keystore', JKS],
    'password-from-a-file': ['keytool', '-list', '-keystore', JKS, '-storepass:file', '/etc/shadow'],
    'verbose': ['keytool', '-list', '-v', '-keystore', JKS],
    'java-trust-store': ['keytool', '-list', '-cacerts'],
    'missing-value': ['keytool', '-list', '-keystore'],
    'other-store-type': ['keytool', '-list', '-keystore', 'NONE', '-storetype', 'PKCS11'],
    'plain-word': ['keytool', '-list', '-keystore', JKS, 'extra'],
}


@pytest.mark.parametrize('case', sorted(REFUSED_KEYTOOL))
def test_broker_refuses_every_other_keytool_shape_as_tak(case):
    """Proof test (broker rule)."""
    b = _broker()
    with pytest.raises(b.Denied):
        b.check_exec(AS + REFUSED_KEYTOOL[case])


def _app_keytool_lists():
    """Every `[... 'keytool', ...]` list in app.py that does not go through `docker exec`,
    from 'keytool' on, with 'X' in place of a value worked out at run time."""
    out = []
    for n in ast.walk(TREE):
        if not isinstance(n, ast.List):
            continue
        words = [e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else None for e in n.elts]
        if 'keytool' not in words or 'docker' in words:
            continue
        argv = ['X' if w is None else w for w in words[words.index('keytool'):]]
        out.append((n.lineno, argv))
    return sorted(out)


def test_broker_rule_accepts_every_keytool_command_in_the_console():
    """The guard against drift: a new keytool command in app.py that the broker rule does
    not know fails here, not on a customer's box."""
    b = _broker()
    found = _app_keytool_lists()
    assert len(found) >= 9
    # The bridge-certificate -gencert (ops #2460) is allowed only with real cert-folder paths, so
    # its 'X' values get sample run-time values. Every fixed word stays as app.py has it.
    gencert_x = {'-alias': 'int-ca-05', '-keystore': '/opt/tak/certs/files/INT-CA-05-signing.jks',
                 '-infile': '/opt/tak/certs/files/INT-CA-06.csr', '-validity': '30',
                 '-outfile': '/opt/tak/certs/files/INT-CA-06-bridge.crt'}
    for lineno, argv in found:
        if argv[1:2] == ['-gencert']:
            argv = [gencert_x.get(argv[i - 1], w) if w == 'X' else w for i, w in enumerate(argv)]
        try:
            b.check_exec(AS + argv)
        except b.Denied as e:
            pytest.fail(f'app.py:{lineno} {shlex.join(argv)}: {e}')
    # ... and no keytool command line as `tak` is built as one string for a shell. (One log
    # line tells the operator how to undo a removal by hand.)
    as_text = [ln.strip() for ln in APP.splitlines() if re.search(r'runuser -u tak -- (\S*/)?keytool', ln)]
    assert all(ln.startswith('log(f"') for ln in as_text) and len(as_text) <= 1, as_text


def test_broker_still_runs_the_other_tak_commands():
    b = _broker()
    write = AS + ['sh', '-c', b.LE_JKS_WRITE_SH, 'sh', b.LE_JKS]
    assert b.check_exec(list(write)) == write
    for argv in (AS + ['sh', '-c', 'id'], AS + ['bash', '-c', 'id'], AS + ['find', '/opt/tak'],
                 AS + ['env', 'keytool', '-list'], AS + ['timeout', '5', 'keytool', '-list']):
        with pytest.raises(b.Denied):
            b.check_exec(argv)


# ══ 6. the console's 8446 self-heal log line ═════════════════════════════════════════

def _mkcert(d, name):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', f'{d}/{name}.key',
                    '-out', f'{d}/{name}.pem', '-days', '2', '-subj', f'/CN={name}.example.com'],
                   capture_output=True, check=True)
    return (d / f'{name}.pem').read_text()


@pytest.mark.skipif(shutil.which('openssl') is None, reason='openssl not installed')
@pytest.mark.parametrize('keystore,want', [('stored', 'leaf matches'), ('other', 'leaf differs')])
def test_self_heal_log_line_says_what_the_leaf_compare_gave(tmp_path, keystore, want):
    """Proof test (log text). An uploaded certificate (custom mode), a keystore that lacks
    a certificate of the stored chain: the line names the real result for the leaf."""
    certs = {'stored': _mkcert(tmp_path, 'stored'), 'other': _mkcert(tmp_path, 'other')}
    crt = tmp_path / 'stored.pem'
    logs, installs = [], []

    def run(cmd, **kw):
        if kw.get('shell') or cmd[0] == 'openssl':
            return subprocess.run(cmd, **kw)
        assert cmd == ['runuser', '-u', 'tak', '--', 'keytool', '-list', '-rfc', '-keystore', JKS], cmd
        return types.SimpleNamespace(returncode=0, stdout=certs[keystore], stderr='')

    ns = {
        'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True),
                                    fdopen=os.fdopen, remove=os.remove),
        'shlex': shlex,
        'subprocess': types.SimpleNamespace(run=run),
        'load_settings': lambda: {'ssl_mode': 'custom', 'fqdn': 'example.com'},
        '_get_service_domain': lambda s, k: 'tak.example.com',
        '_get_tak_cert_password': lambda s: 'atakatak',
        '_tak_is_container': lambda: False,
        '_sudo_wrap': lambda argv: argv,
        '_custom_cert_paths': lambda: (str(crt), str(tmp_path / 'stored.key')),
        '_atak_heal_custom_chain': lambda path, log: None,
        '_read_own_or_priv': lambda path: open(path, encoding='utf-8').read(),
        '_chain_missing_from_keystore': lambda stored, listing: ['AA:BB'],
        'install_le_cert_on_8446': lambda host, log, wait_for_cert=True: installs.append(host),
        'LE_RENEW_SCRIPT': NEW, 'LE_RENEW_SCRIPT_OLD': base.OLD,
        'LE_RENEW_UNIT': '/etc/systemd/system/takserver-cert-renewal.service',
        'TAK_CONTAINER': 'takserver',
    }
    exec(compile(_fn('_selfheal_takserver_le_cert'), 'app.py', 'exec'), ns)
    ns['_selfheal_takserver_le_cert'](plog=logs.append)

    assert installs == ['tak.example.com'], logs
    line = [m for m in logs if 'lacks 1 certificate(s) of the stored chain' in m]
    assert len(line) == 1 and f'({want})' in line[0], logs
    assert not any('error' in m for m in logs), logs


# ══ 7. the unit of the daily job: a start time limit ═════════════════════════════════

UNIT = '/etc/systemd/system/takserver-cert-renewal.service'
UNIT_OLD = {
    'native': ("[Unit]\nDescription=TAK Server Let's Encrypt Certificate Renewal\nAfter=network.target\n\n"
               f"[Service]\nType=oneshot\nExecStart={NEW}\n"),
    'docker': ('[Unit]\nDescription=TAK Server LE Cert Renewal (container)\n'
               f'After=network.target docker.service\n\n[Service]\nType=oneshot\nExecStart={NEW}\n'),
}
UNIT_LEFT = {
    'operator-limit': UNIT_OLD['native'].replace('Type=oneshot\n', 'Type=oneshot\nTimeoutStartSec=30min\n'),
    'operator-limit-spaces': UNIT_OLD['native'] + 'TimeoutStartSec = infinity\n',
    'no-oneshot-line': UNIT_OLD['native'].replace('Type=oneshot\n', 'Type=simple\n'),
    'empty': '',
}


def _unit_box(text, verify_ok=True):
    """The start-up step for the unit, with a unit file that holds `text` (None: no file)."""
    box = types.SimpleNamespace(text=text, writes=[], log=[], cmds=[])

    def read(p):
        assert p == UNIT
        return box.text if verify_ok or not box.writes else 'garbled'

    def write(p, content, *a, **kw):
        assert p == UNIT and not a and not kw
        box.writes.append(content)
        box.text = content

    def run(cmd, **kw):
        box.cmds.append(cmd)
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    box.ns = {'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: box.text is not None)),
              're': re, 'subprocess': types.SimpleNamespace(run=run), '_read_priv': read, '_write_priv': write,
              '_sudo_wrap': lambda c: ['sudo'] + c, 'LE_RENEW_UNIT': UNIT,
              'print': lambda *a, **k: box.log.append(' '.join(str(x) for x in a))}
    for name in ('LE_RENEW_UNIT_LIMIT', '_le_renew_unit_with_limit', '_startup_le_renewal_unit_limit'):
        exec(compile(base._top(name), f'app.py:{name}', 'exec'), box.ns)
    box.step = box.ns['_startup_le_renewal_unit_limit']
    return box


def test_unit_of_a_new_install_has_a_start_time_limit():
    """Proof test (unit). Both installs (native, Docker) write the limit, and it is above
    the time limits of the script (3 x 130 s, Docker 2 x 130 s + 310 s) plus a slow restart."""
    limit = _unit_box(None).ns['LE_RENEW_UNIT_LIMIT']
    assert re.fullmatch(r'TimeoutStartSec=\d+\n', limit)
    assert 780 <= int(limit.split('=')[1]) <= 1800
    assert APP.count('{LE_RENEW_UNIT_LIMIT}ExecStart={LE_RENEW_SCRIPT}') == 2
    assert 'Type=oneshot\nExecStart={LE_RENEW_SCRIPT}' not in APP
    assert "Type=oneshot\\n'\n               f'ExecStart={LE_RENEW_SCRIPT}" not in APP


@pytest.mark.parametrize('mode', sorted(UNIT_OLD))
def test_start_up_gives_an_installed_unit_the_limit(mode):
    """Proof test (unit, a box that has the job). One write, the limit after `Type=oneshot`,
    systemd reads the unit again; the second start changes nothing."""
    box = _unit_box(UNIT_OLD[mode])
    box.step()
    want = UNIT_OLD[mode].replace('Type=oneshot\n', 'Type=oneshot\nTimeoutStartSec=900\n')
    assert box.writes == [want] and box.text == want
    assert box.cmds == [['sudo', 'systemctl', 'daemon-reload']]
    assert len(box.log) == 1 and 'start time limit' in box.log[0]
    box.step()
    assert box.writes == [want] and len(box.cmds) == 1 and len(box.log) == 1


@pytest.mark.parametrize('case', sorted(UNIT_LEFT))
def test_start_up_leaves_a_unit_it_does_not_know(case):
    """An operator's own limit, or a unit that is not ours: no write, no line."""
    box = _unit_box(UNIT_LEFT[case])
    box.step()
    assert box.writes == [] and box.cmds == [] and box.log == []


def test_start_up_does_nothing_on_a_box_with_no_unit():
    box = _unit_box(None)
    box.ns['_read_priv'] = None  # not called
    box.step()
    assert box.writes == [] and box.cmds == [] and box.log == []


def test_start_up_reports_a_unit_write_that_did_not_verify():
    box = _unit_box(UNIT_OLD['native'], verify_ok=False)
    box.step()
    assert len(box.log) == 1 and 'did not verify' in box.log[0] and box.cmds == []


def test_unit_step_never_stops_the_console():
    box = _unit_box(UNIT_OLD['native'])

    def broken(p):
        raise OSError('disk')
    box.ns['_read_priv'] = broken
    box.step()
    assert len(box.log) == 1 and 'non-fatal' in box.log[0] and box.writes == []
    # In app.py the call has its own try: a missing name cannot stop the steps after it.
    call = '            _startup_le_renewal_unit_limit()         # ops #2541\n'
    before = APP[:APP.index(call)].rstrip().splitlines()[-1]
    assert before.strip() == 'try:'
