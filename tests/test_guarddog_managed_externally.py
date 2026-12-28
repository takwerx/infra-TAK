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
"""While TAK Server on this host is managed by an outside tool, Guard Dog leaves it alone.

The outside tool writes /etc/infratak/tak-managed-externally (see
test_console_managed_externally.py for the console's side). While the file exists, the
watches that restart TAK Server or alert on it stand down, and the health endpoint checks only
that 8089 is listening. Without the file nothing changes.

Proofs:
  1. the trust rule (a regular file owned by root that nobody else can write, in a folder owned
     by root that nobody else can write and everyone can search, neither a symlink): its four
     copies (console, Guard Dog's helper, the 8089 watch, /health) give the same, right answer;
     the helper logs one line when a stand-down starts, one when it ends, one for a file it
     ignores; all use the same path;
  2. each TAK watch and database job, the REAL script in a sandbox with every outside command
     stubbed and recorded: with the file it exits 0 having run nothing; without it, it gets to
     work (the control case, so a pass means the file is what stopped it);
  3. tak-post-start.sh with the file still waits for 8089 and opens the client gate, but neither
     restarts messaging nor recycles sessions; without it, in the same state, it does both;
  4. /health: with a trusted file it checks only port 8089, healthy or not by that, and says
     "managed externally" without the tool's name.
"""

import ast
import importlib.util
import os
import pathlib
import stat
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
GD = REPO / 'scripts' / 'guarddog'
APP = REPO / 'app.py'
TREE = ast.parse(APP.read_text())
WATCHES = ('tak-process-watch.sh', 'tak-8089-watch.sh', 'tak-oom-watch.sh', 'tak-jvm-watch.sh',
           'tak-session-watch.sh', 'tak-remotedb-watch.sh', 'tak-remotedb-auth-watch.sh',
           'tak-db-watch.sh', 'tak-auto-vacuum.sh', 'tak-db-repack.sh', 'tak-retention-guard.sh')
STUBBED = ('systemctl', 'pgrep', 'pkill', 'ss', 'docker', 'curl', 'psql', 'sudo', 'journalctl',
           'service', 'sleep', 'logger', 'timeout', 'ssh', 'openssl', 'keytool', 'ps', 'ip', 'ping')


@pytest.fixture
def box(tmp_path):
    state, logs, gd, stubs = (tmp_path / d for d in ('state', 'log', 'gd', 'bin'))
    for d in (state, logs, gd, stubs):
        d.mkdir()
    calls = tmp_path / 'calls.log'
    marker = tmp_path / 'etc-infratak' / 'tak-managed-externally'
    marker.parent.mkdir()
    marker.parent.chmod(0o755)

    def sandbox(text):
        return (text.replace('/var/lib/takguard', str(state))
                    .replace('/var/log/takguard', str(logs))
                    .replace('/opt/tak-guarddog/', str(gd) + '/')
                    .replace('/proc/uptime', str(tmp_path / 'uptime'))
                    .replace('/opt/tak/logs/', str(logs) + '/')
                    .replace('SSH_KEY_PLACEHOLDER', str(tmp_path / 'id_key')))   # remote DB watch

    (gd / '_gd-tak-lib.sh').write_text(sandbox((GD / '_gd-tak-lib.sh').read_text()))
    alert = gd / 'send-alert-email.sh'
    alert.write_text('#!/bin/sh\necho "alert $1" >> %s\ncat > /dev/null\n' % calls)
    alert.chmod(0o755)
    for name in STUBBED:
        (stubs / name).write_text('#!/bin/sh\necho "%s $*" >> %s\nexit 1\n' % (name, calls))
        (stubs / name).chmod(0o755)
    (tmp_path / 'uptime').write_text('99999.00 99999.00\n')
    (tmp_path / 'id_key').write_text('not a key\n')

    gate = gd / 'tak-client-gate.sh'
    gate.write_text('#!/bin/sh\necho "gate $*"\n')
    gate.chmod(0o755)

    def put(content):
        marker.unlink(missing_ok=True)
        if content is not None:
            marker.write_text(content)
            marker.chmod(0o644)

    def run(script, uid=os.getuid(), timeout=120):
        calls.unlink(missing_ok=True)
        target = tmp_path / script
        target.write_text(sandbox((GD / script).read_text()))
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs, 'HOME': str(tmp_path / 'nohome'),
               'GD_ROOT_UID': str(uid), 'TAK_MANAGED_EXTERNALLY_FILE': str(run.marker)}
        r = subprocess.run(['bash', str(target)], capture_output=True, text=True, env=env, timeout=timeout)
        return r, (calls.read_text() if calls.exists() else '')

    def helper(name='w', uid=os.getuid()):
        env = {'PATH': '/usr/bin:/bin', 'TAK_MANAGED_EXTERNALLY_FILE': str(run.marker),
               'GD_ROOT_UID': str(uid)}
        return subprocess.run(['bash', '-c', 'source "$1"; gd_tak_managed_externally "$2"', 'x',
                               str(gd / '_gd-tak-lib.sh'), name],
                              capture_output=True, text=True, env=env, timeout=30)

    run.helper, run.put, run.marker, run.logs, run.stubs = helper, put, marker, logs, stubs
    run.calls, run.restarts = calls, logs / 'restarts.log'
    return run


# --- 1. the trust rule and the helper ---------------------------------------------------

def _console_verdict(path, uid):
    names = ('_tak_managed_ignored', '_tak_managed_trusted', '_tak_managed_externally')
    nodes = [n for n in TREE.body if getattr(n, 'name', None) in names
             or isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', None) in names]
    ns = {'os': os, '_stat': stat, 'TAK_MANAGED_EXTERNALLY_FILE': str(path), '_TAK_MANAGED_OWNER_UID': uid}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(APP), 'exec'), ns)
    return ns['_tak_managed_externally']() is not None


@pytest.mark.parametrize('case,trusted', [
    ('file 644', True), ('file 600', True), ('file 664', False), ('file 646', False),
    ('folder 711', True), ('folder 775', False), ('folder 757', False), ('folder 1777', False),
    ('folder 750', False), ('folder 700', False),          # not everyone can search it
    ('someone else', False), ('absent', False), ('directory', False), ('fifo', False),
    ('symlink', False), ('folder symlink', False),
])
def test_the_four_copies_of_the_trust_rule_agree(box, tmp_path, case, trusted):
    kind, _, mode = case.partition(' ')
    folder, uid = box.marker.parent, os.getuid()
    if case not in ('absent', 'directory', 'fifo', 'symlink'):
        box.put('cluster-TAK\n')
    if mode.isdigit():
        (box.marker if kind == 'file' else folder).chmod(int(mode, 8))
    elif case == 'someone else':
        uid += 1
    elif case == 'directory':
        box.marker.mkdir()
    elif case == 'fifo':
        os.mkfifo(box.marker)
    elif case == 'symlink':
        (folder / 'good').write_text('x\n')
        (folder / 'good').chmod(0o644)
        box.marker.symlink_to(folder / 'good')
    elif case == 'folder symlink':
        (tmp_path / 'link').symlink_to(folder)
        box.marker = tmp_path / 'link' / box.marker.name
    try:
        health = _endpoint(box.marker, uid)[0]
        assert {
            'console': _console_verdict(box.marker, uid),
            'helper': box.helper(uid=uid).returncode == 0,
            '8089 watch': box('tak-8089-watch.sh', uid=uid)[1] == '',
            '/health': health.tak_managed_externally(),
        } == dict.fromkeys(('console', 'helper', '8089 watch', '/health'), trusted)
    finally:
        folder.chmod(0o755)


def test_helper_logs_one_line_per_change(box):
    def lines(content, mode=0o644):
        box.put(content)
        if content is not None:
            box.marker.chmod(mode)
        for _ in range(3):
            box.helper('tak-process-watch')
        return box.restarts.read_text().splitlines()
    assert ['tak-process-watch: stand-down' in l for l in lines('cluster-TAK\n')] == [True]
    assert ['watching it again' in l for l in lines(None)] == [False, True]
    assert ['ignored' in l for l in lines('cluster-TAK\n', 0o666)] == [False, False, True]
    assert 'stand-down' in lines('cluster-TAK\n')[3]
    again = lines('cluster-TAK\n', 0o666)[4:]                    # ignored a second time: said again
    assert len(again) == 2 and 'watching it again' in again[0] and 'ignored' in again[1]


def test_helper_without_its_state_folder_logs_nothing(box, tmp_path):
    (tmp_path / 'state').rmdir()
    box.put('cluster-TAK\n')
    r = box.helper('tak-process-watch')
    assert (r.returncode, r.stderr, box.restarts.exists()) == (0, '', False)


def test_same_default_path_and_owner_as_the_console():
    console, uid = (ast.literal_eval(next(n for n in TREE.body if isinstance(n, ast.Assign) and any(
        getattr(t, 'id', None) == name for t in n.targets)).value)
        for name in ('TAK_MANAGED_EXTERNALLY_FILE', '_TAK_MANAGED_OWNER_UID'))
    assert (console, uid) == ('/etc/infratak/tak-managed-externally', 0)
    r = subprocess.run(['bash', '-c', 'source "$1"; printf "%s %s" "$GD_TAK_MANAGED_FILE" "$GD_ROOT_UID"', 'x', str(GD / '_gd-tak-lib.sh')],
                       capture_output=True, text=True, env={'PATH': '/usr/bin:/bin'}, timeout=30)
    assert r.stdout == f'{console} 0'
    mod = _health_module()
    assert (mod.TAK_MANAGED_EXTERNALLY_FILE, mod.TAK_MANAGED_OWNER_UID) == (console, 0)


# --- 2. the watches ---------------------------------------------------------------------

@pytest.mark.parametrize('watch', WATCHES)
def test_watch_stands_down_with_the_file(box, watch):
    box.put('cluster-TAK\n')
    r, calls = box(watch)
    assert r.returncode == 0, r.stderr
    assert calls == '', f'{watch} ran {calls!r} with the file there'


@pytest.mark.parametrize('watch', WATCHES)
def test_watch_works_without_the_file(box, watch):
    r, calls = box(watch)
    assert calls != '', f'{watch} did nothing even without the file: {r.stderr[-400:]}'


# --- 3. post-start ------------------------------------------------------------------------

@pytest.mark.parametrize('managed', [True, False])
def test_post_start_restarts_messaging_and_recycles_sessions_only_without_the_file(box, managed):
    # The state in which it does both: config up, messaging gone, 8089 closed; then the API
    # answers with one client already connected.
    (box.logs / 'takserver-config.log').write_text('Started TAK Server config Microservice\n')
    with open(box.logs.parent / 'gd' / '_gd-tak-lib.sh', 'a') as lib:
        lib.write('\ngd_tcp_up() { return 0; }\ngd_is_container() { return 1; }\n')
    (box.stubs / 'ss').write_text("""#!/bin/sh
echo "ss $*" >> %s
case "$*" in
  *-ltn*) exit 1 ;;
  *-K*) exit 0 ;;
  *) printf 'Recv-Q Send-Q Local Peer\\n0 0 192.0.2.1:8089 192.0.2.9:40000\\n' ;;
esac
""" % box.calls)
    if managed:
        box.put('cluster-TAK\n')
    r, calls = box('tak-post-start.sh', timeout=300)
    assert 'sport = :8089' in calls                                   # it waits for TAK either way
    out = r.stdout.splitlines()
    step4 = next(i for i, l in enumerate(out) if 'TAK Portal' in l)
    assert out.index('gate release') < step4   # opened by step 3 itself, not only by the exit trap
    assert ('service takserver-messaging start' in calls) is not managed
    assert ('ss -K' in calls) is not managed
    assert 'systemctl restart takserver' not in calls


# --- 4. /health -----------------------------------------------------------------------------

def _health_module():
    spec = importlib.util.spec_from_file_location('gd_health_endpoint', GD / 'tak-health-endpoint.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _endpoint(marker, uid=os.getuid(), listening=False):
    mod = _health_module()
    mod._conf = {}
    mod.TAK_MANAGED_EXTERNALLY_FILE, mod.TAK_MANAGED_OWNER_UID = str(marker), uid
    ran = []

    def run(cmd, **kw):
        ran.append(cmd)
        if cmd[0] == 'ss' and listening is not None:
            out = 'State Recv-Q Send-Q Local Peer\n' + ('LISTEN 0 4096 *:8089 *:*\n' if listening else '')
            return subprocess.CompletedProcess(cmd, 0, out, '')
        return None                                # as if the check could not run
    mod._run = run
    return mod, ran


@pytest.mark.parametrize('content', ['cluster-TAK (https://ops.example.com/)\n', ''])
@pytest.mark.parametrize('listening, up', [(True, True), (False, False), (None, False)])
def test_health_with_the_file_follows_port_8089(box, content, listening, up):
    box.put(content)
    mod, ran = _endpoint(box.marker, listening=listening)
    assert mod.run_checks() == {'tak': 'managed externally', 'port_8089': up, 'healthy': up}
    assert ran == [['ss', '-ltn', 'sport = :8089']]


def test_health_with_the_file_still_checks_the_remote_db(box, monkeypatch):
    box.put('x\n')
    mod, _ = _endpoint(box.marker, listening=True)
    mod._conf = {'db_host': '192.0.2.1', 'db_port': 9}

    def refuse(*a, **kw):
        raise OSError('refused')
    monkeypatch.setattr(mod.socket, 'create_connection', refuse)
    assert mod.run_checks() == {'tak': 'managed externally', 'port_8089': True, 'remote_db': False, 'healthy': False}


def test_health_without_the_file_is_unchanged(box):
    mod, ran = _endpoint(box.marker)
    assert mod.run_checks() == {'takserver': False, 'port_8089': False, 'messaging': False, 'api': False,
                                'healthy': False}
    assert len(ran) == 4
