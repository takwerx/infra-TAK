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
"""ops #1530, part 2: the database password is not readable by every local account through
TAK's CoreConfig files.

Seen on a box (TAK Server 5.8, native): /opt/tak/CoreConfig.example.xml is mode 674 in a 755
folder and holds the same database password as the live CoreConfig.xml. TAK's installer writes
it there (db-utils/setupDefaultPassword.sh, run by the package at every install and upgrade).
The console start tightened only the live file, and only at console start: a fresh deploy (and
every TAK Server update) left what the package made until the next console restart. On a
two-server install the database server holds the same two files.

These pin:
  1. the console start takes the example file to 640, with the same guard as the live file;
  2. the end of every TAK Server deploy and update makes the live file, the example and the
     copies 640;
  3. on a two-server install the database server's files lose access for "other";
  4. the one plain read of the example goes through the privileged read.

Helpers are cut out of app.py and run here (app.py cannot be imported in a test).
"""

import ast
import os
import pathlib
import re
import stat
import subprocess
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

LIVE = '/opt/tak/CoreConfig.xml'
EXAMPLE = '/opt/tak/CoreConfig.example.xml'


def _fn(name):
    node = next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == name)
    return ast.get_source_segment(APP, node)


def _assign(name):
    node = next(n for n in TREE.body if isinstance(n, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == name for t in n.targets))
    return ast.get_source_segment(APP, node)


def _mode(p):
    return stat.S_IMODE(os.stat(str(p)).st_mode)


@pytest.fixture(autouse=True)
def _open_umask():
    old = os.umask(0)
    yield
    os.umask(old)


def _file(path, mode, text='<connection password="s3cret"/>\n'):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)
    return path


# --- 1. console start -----------------------------------------------------------------------

def test_console_start_lists_the_example_file_beside_the_live_file():
    src = _fn('_harden_sensitive_permissions')
    assert "targets.append(('/opt/tak/CoreConfig.xml', '640'))" in src
    assert "targets.append(('/opt/tak/CoreConfig.example.xml', '640'))" in src
    assert _assign('CORECONFIG_EXAMPLE_PATH').endswith("'/opt/tak/CoreConfig.example.xml'")


def _run_harden(tmp_path, broker_reads=True):
    """The console-start hardening against a made-up /opt/tak. The console is not in the
    file's group: its own open() works only while the file is world-readable, and a read
    through the broker works when `broker_reads`."""
    import builtins
    tak = tmp_path / 'opt-tak'
    src = _fn('_harden_sensitive_permissions')
    for real in (LIVE, EXAMPLE):
        assert src.count(repr(real)) == 1
        src = src.replace(repr(real), repr(str(tak / os.path.basename(real))))

    def fake_open(path, *a, **k):
        if str(path).startswith(str(tak)) and not _mode(path) & 0o004:
            raise PermissionError(13, 'Permission denied', str(path))
        return builtins.open(path, *a, **k)

    def fake_read_priv(path):
        if not broker_reads:
            raise PermissionError(13, 'broker refused', str(path))
        return 'bytes through the broker'

    def fake_run(cmd, **k):
        done = types.SimpleNamespace(returncode=0, stdout='', stderr='')
        if cmd[0] == 'stat':
            if os.path.exists(cmd[-1]):
                done.stdout = '%o\n' % _mode(cmd[-1])
            else:
                done.returncode = 1
        elif cmd[0] == 'chmod':
            for p in cmd[2:]:
                os.chmod(p, int(cmd[1], 8))
        return done

    said = []
    ns = {'os': os, 'subprocess': types.SimpleNamespace(run=fake_run), 'open': fake_open,
          '_sudo_wrap': lambda c: c, '_read_priv': fake_read_priv,
          'MODULE_SECRET_FILES': (),
          '_authentik_tighten_compose_copies': lambda d, priv_chmod=None: 0}
    exec(compile(src, 'app.py:_harden_sensitive_permissions', 'exec'), ns)
    fixed = ns['_harden_sensitive_permissions'](plog=said.append)
    return tak, fixed, said


def test_console_start_takes_the_example_file_from_674_to_640(tmp_path):
    example = _file(tmp_path / 'opt-tak' / 'CoreConfig.example.xml', 0o674)
    live = _file(tmp_path / 'opt-tak' / 'CoreConfig.xml', 0o640)
    tak, fixed, said = _run_harden(tmp_path)
    assert _mode(example) == 0o640                      # "other" can no longer read the password
    assert _mode(live) == 0o640
    assert fixed == [f'{example} 674->640']
    assert not any('NOT hardened' in s for s in said)


def test_console_start_puts_the_example_back_when_the_console_loses_its_read(tmp_path):
    # The guard of the live file: never leave a mode the console cannot read through.
    example = _file(tmp_path / 'opt-tak' / 'CoreConfig.example.xml', 0o674)
    tak, fixed, said = _run_harden(tmp_path, broker_reads=False)
    assert _mode(example) == 0o674
    assert fixed == []
    assert any('NOT hardened' in s and str(example) in s and 'REVERTED' in s for s in said)


def test_console_start_never_widens_a_tighter_example_file(tmp_path):
    example = _file(tmp_path / 'opt-tak' / 'CoreConfig.example.xml', 0o600)
    tak, fixed, said = _run_harden(tmp_path)
    assert _mode(example) == 0o600 and fixed == []


def test_console_start_with_no_tak_server_does_nothing(tmp_path):
    tak, fixed, said = _run_harden(tmp_path)
    assert fixed == [] and said == []


# --- 2. deploy end and update end ---------------------------------------------------------------

def _keep_ns(tmp_path, run=None):
    """_coreconfig_keep_private against a temp folder. The copies step is recorded, not run:
    its default folder is the real /opt/tak."""
    calls, copies = [], []

    def fake_run(argv, **kw):
        calls.append(list(argv))
        if run is not None:
            return run(argv, **kw)
        return subprocess.run(argv, **kw)

    ns = {'os': os, '_stat': stat, 'subprocess': types.SimpleNamespace(run=fake_run),
          '_sudo_wrap': lambda cmd: list(cmd),
          'CORECONFIG_COPY_MODE': 0o640,
          'CORECONFIG_PATH': str(tmp_path / 'CoreConfig.xml'),
          'CORECONFIG_EXAMPLE_PATH': str(tmp_path / 'CoreConfig.example.xml'),
          '_tighten_coreconfig_copies': lambda log: copies.append(log) or 0}
    exec(compile(_fn('_coreconfig_keep_private'), 'app.py:_coreconfig_keep_private', 'exec'), ns)
    ns['calls'], ns['copies'] = calls, copies
    return ns


def test_deploy_end_makes_the_live_file_and_the_example_640(tmp_path):
    # What a TAK Server package leaves on a fresh install (674 on the two-server pair of
    # Dec 2, 2026; the example is 674 on every version seen).
    live = _file(tmp_path / 'CoreConfig.xml', 0o674)
    example = _file(tmp_path / 'CoreConfig.example.xml', 0o674)
    before = example.read_text()
    ns, logs = _keep_ns(tmp_path), []
    changed = ns['_coreconfig_keep_private'](logs.append)
    assert changed == [str(live), str(example)]
    assert _mode(live) == 0o640 and _mode(example) == 0o640
    assert example.read_text() == before                       # only the mode changes
    assert len(logs) == 2 and all('640' in m and 'database password' in m for m in logs)
    assert len(ns['copies']) == 1                              # the copies are done too


def test_deploy_end_is_quiet_and_runs_no_chmod_when_the_files_are_private(tmp_path):
    _file(tmp_path / 'CoreConfig.xml', 0o640)
    _file(tmp_path / 'CoreConfig.example.xml', 0o600)          # tighter stays tighter
    ns, logs = _keep_ns(tmp_path), []
    assert ns['_coreconfig_keep_private'](logs.append) == []
    assert logs == [] and ns['calls'] == []
    assert _mode(tmp_path / 'CoreConfig.example.xml') == 0o600


def test_deploy_end_with_no_files_does_nothing(tmp_path):
    ns, logs = _keep_ns(tmp_path), []
    assert ns['_coreconfig_keep_private'](logs.append) == []
    assert logs == [] and ns['calls'] == []


def test_deploy_end_never_follows_a_link(tmp_path):
    """tak owns /opt/tak and could put a link at the example's name: the root chmod must not
    land on what it points at."""
    victim = _file(tmp_path / 'elsewhere' / 'victim', 0o666)
    os.symlink(str(victim), str(tmp_path / 'CoreConfig.example.xml'))
    ns = _keep_ns(tmp_path)
    assert ns['_coreconfig_keep_private'](lambda m: None) == []
    assert _mode(victim) == 0o666 and ns['calls'] == []


def test_deploy_end_says_so_when_it_cannot_chmod_and_still_does_the_rest(tmp_path):
    live = _file(tmp_path / 'CoreConfig.xml', 0o674)
    example = _file(tmp_path / 'CoreConfig.example.xml', 0o674)

    def run(argv, **kw):
        if argv[-1] == str(live):
            return types.SimpleNamespace(returncode=1, stdout='', stderr='denied')
        return subprocess.run(argv, **kw)
    ns, logs = _keep_ns(tmp_path, run=run), []
    assert ns['_coreconfig_keep_private'](logs.append) == [str(example)]
    assert any('could not set' in m and str(live) in m for m in logs)
    assert _mode(example) == 0o640


def test_deploy_end_never_raises(tmp_path):
    _file(tmp_path / 'CoreConfig.xml', 0o674)

    def boom(argv, **kw):
        raise RuntimeError('broker went away')
    ns, logs = _keep_ns(tmp_path, run=boom), []
    ns['_tighten_coreconfig_copies'] = lambda log: (_ for _ in ()).throw(RuntimeError('x'))
    assert ns['_coreconfig_keep_private'](logs.append) == []
    assert any('could not set' in m for m in logs) and any('copies' in m for m in logs)


def test_the_step_after_a_tak_change_runs_both_parts_and_never_raises():
    ran = []
    ns = {'_coreconfig_keep_private': lambda log: (ran.append('local'), log('set x to 640'))[1],
          '_coreconfig_remote_keep_private': lambda log: ran.append('remote')}
    exec(compile(_fn('_coreconfig_private_after_tak_change'), 'app.py', 'exec'), ns)
    logs = []
    ns['_coreconfig_private_after_tak_change'](logs.append)
    assert ran == ['local', 'remote'] and logs == ['  set x to 640']
    ns['_coreconfig_keep_private'] = lambda log: (_ for _ in ()).throw(RuntimeError('boom'))
    ns['_coreconfig_private_after_tak_change'](logs.append)                       # must not raise
    ns['_coreconfig_private_after_tak_change'](lambda m: (_ for _ in ()).throw(OSError('log gone')))
    assert any('boom' in m for m in logs)


def test_both_tak_server_deploys_end_with_the_step():
    native = _fn('run_takserver_deploy')
    i = native.index('_coreconfig_private_after_tak_change(log_step)')
    assert i < native.index('log_step("✓ DEPLOYMENT COMPLETE!")')
    container = _fn('_deploy_takserver_container')
    j = container.index('_coreconfig_private_after_tak_change(log_step)')
    assert j < container.index('TAK Server (container) deployment complete')


def test_every_tak_server_update_ends_with_the_step_also_a_failed_one():
    # _tak_update_job wraps every update worker (package, RHEL, container, two-server).
    job = _fn('_tak_update_job')
    fin = job[job.index('finally:'):]
    i = fin.index('_coreconfig_private_after_tak_change(log.append)')
    assert i < fin.index('_tak_update_record(')              # its lines are in the saved record


# --- 3. the database server of a two-server install ------------------------------------------------

def _remote_cmd():
    ns = {}
    exec(compile(_fn('_coreconfig_remote_private_cmd'), 'app.py', 'exec'), ns)
    return ns['_coreconfig_remote_private_cmd']()


def _run_remote(tmp_path, sudo='sudo() { shift; "$@"; }'):
    """Run the remote shell text here, on temp files, with a stand-in for `sudo -n`."""
    cmd = _remote_cmd()
    for name in ('CoreConfig.example.xml', 'CoreConfig.xml'):
        assert cmd.count('/opt/tak/' + name) == 1
        cmd = cmd.replace('/opt/tak/' + name, str(tmp_path / name))
    # As a non-root user, so the sudo branch runs (CI and the boxes run tests as root or not).
    script = sudo + '\nid() { echo 1000; }\n' + cmd + '\n'
    return subprocess.run(['bash', '-c', script], capture_output=True, text=True)


def test_database_server_command_only_takes_access_away(tmp_path):
    example = _file(tmp_path / 'CoreConfig.example.xml', 0o674)
    live = _file(tmp_path / 'CoreConfig.xml', 0o640)
    r = _run_remote(tmp_path)
    assert r.returncode == 0 and r.stdout.split() == ['DONE'], r.stdout + r.stderr
    assert _mode(example) == 0o670                  # "other" lost it; owner and group as before
    assert _mode(live) == 0o640


def test_database_server_command_skips_a_link_and_a_missing_file(tmp_path):
    victim = _file(tmp_path / 'elsewhere' / 'victim', 0o666)
    os.symlink(str(victim), str(tmp_path / 'CoreConfig.example.xml'))
    r = _run_remote(tmp_path)                       # CoreConfig.xml is missing
    assert r.returncode == 0 and r.stdout.split() == ['DONE']
    assert _mode(victim) == 0o666


def test_database_server_command_says_when_sudo_asks_for_a_password(tmp_path):
    example = _file(tmp_path / 'CoreConfig.example.xml', 0o674)
    r = _run_remote(tmp_path, sudo='sudo() { return 1; }')
    assert r.returncode == 0 and r.stdout.split() == ['NOSUDO']
    assert _mode(example) == 0o674


def test_database_server_command_says_which_chmod_failed(tmp_path):
    example = _file(tmp_path / 'CoreConfig.example.xml', 0o674)
    r = _run_remote(tmp_path, sudo='sudo() { shift; [ "$1" = chmod ] && return 1; "$@"; }')
    assert r.stdout.split() == ['FAILED', str(example), 'DONE']


def test_database_server_command_uses_no_sudo_as_root_and_holds_no_secret():
    cmd = _remote_cmd()
    assert '[ "$(id -u)" = 0 ] || S="sudo -n"' in cmd
    assert 'chmod o-rwx' in cmd and not re.search(r'chmod [0-7]{3}', cmd)
    assert 'password' not in cmd.lower()


def _remote_ns(tak_cfg, probe):
    logs = []
    ns = {'_get_tak_deployment_config': lambda settings: tak_cfg,
          'load_settings': lambda: {}, '_ssh_probe': probe,
          '_coreconfig_remote_private_cmd': lambda: 'THE-CMD'}
    exec(compile(_fn('_coreconfig_remote_keep_private'), 'app.py', 'exec'), ns)
    return ns['_coreconfig_remote_keep_private'], logs


S1 = {'host': '10.0.0.5', 'ssh_user': 'ubuntu'}


def test_two_server_install_runs_the_command_on_the_database_server():
    seen = []
    fn, logs = _remote_ns({'mode': 'two_server', 'server_one': S1},
                          lambda cfg, cmd, timeout=15: (seen.append((cfg, cmd)), (True, 'DONE'))[1])
    assert fn(logs.append) is True
    assert seen == [(S1, 'THE-CMD')] and logs == []


@pytest.mark.parametrize('tak_cfg', [
    {'mode': 'single_server'},
    {'mode': 'external_db', 'server_one': {}},                       # RDS, Azure
    {'mode': 'two_server', 'server_one': {'host': ''}},
    {'mode': 'two_server', 'server_one': {'host': '127.0.0.1'}},
    {'mode': 'two_server', 'server_one': {'host': '10.0.0.5', 'use_localhost': True}},
])
def test_no_database_server_of_ours_means_no_ssh(tak_cfg):
    def probe(*a, **k):
        raise AssertionError('ssh was run')
    fn, logs = _remote_ns(tak_cfg, probe)
    assert fn(logs.append) is None and logs == []


@pytest.mark.parametrize('answer, word', [
    ((True, 'NOSUDO'), 'sudo asks for a password'),
    ((True, 'FAILED /opt/tak/CoreConfig.example.xml\nDONE'), 'chmod failed'),
    ((False, 'ssh: connect to host 10.0.0.5 port 22: Connection timed out'), 'Connection timed out'),
    ((True, ''), 'no answer'),
])
def test_database_server_failure_is_a_warning_with_the_command_to_run(answer, word):
    fn, logs = _remote_ns({'mode': 'two_server', 'server_one': S1}, lambda *a, **k: answer)
    assert fn(logs.append) is False
    assert len(logs) == 1 and word in logs[0]
    assert 'sudo chmod o-rwx /opt/tak/CoreConfig.example.xml /opt/tak/CoreConfig.xml' in logs[0]


def test_database_server_step_never_raises():
    def probe(*a, **k):
        raise RuntimeError('ssh client missing')
    fn, logs = _remote_ns({'mode': 'two_server', 'server_one': S1}, probe)
    assert fn(logs.append) is False and 'ssh client missing' in logs[0]


def test_console_start_does_the_database_server_in_a_thread():
    assert 'threading.Thread(target=_startup_coreconfig_remote_private, daemon=True).start()' in APP
    assert '_coreconfig_remote_keep_private(' in _fn('_startup_coreconfig_remote_private')


# --- 4. readers --------------------------------------------------------------------------------

def _code_lines():
    for n, line in enumerate(APP.splitlines(), 1):
        if not line.strip().startswith('#'):
            yield n, line


def test_the_console_reads_the_example_only_through_the_privileged_read():
    """A non-root console is not in the tak group: a plain cat or open() of a 640 file fails
    (the seed for an external database used `cat`). This fails when someone adds one."""
    plain = re.compile(r"""(\[\s*'cat'\s*,\s*|\bopen\(\s*)(CORECONFIG_EXAMPLE_PATH|'/opt/tak/CoreConfig\.example\.xml')""")
    bad = [(n, l.strip()[:140]) for n, l in _code_lines() if plain.search(l)]
    assert not bad, bad
    seed = _fn('run_takserver_deploy')
    assert '_seed = _read_priv(CORECONFIG_EXAMPLE_PATH)' in seed
