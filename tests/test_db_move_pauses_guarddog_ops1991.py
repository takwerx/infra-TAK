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
"""A database move cannot end with TAK Server holding the OLD host's password (ops #1991).

Found on a Rocky split pair while testing ops #1983: the move said "Migration complete", but
TAK Server could not log in to the NEW database (`password authentication failed for user
"martiuser"`). Guard Dog's password check (tak-remotedb-auth-watch.sh, every 2 minutes) had
started about a second before the move rewrote its scripts. It tested the new CoreConfig.xml
password on the OLD host (the host written in the script it was running), called that drift,
fetched the old host's password, patched it into CoreConfig.xml and restarted TAK Server.

Two guards, both tested here:
  1. The move pauses every Guard Dog database check (the same marker the database-server jobs
     use) from its first step to its last, and lifts it in its `finally`.
  2. The password check refuses to act on a run that is older than the setup it tested: the
     installed script names another database host, or CoreConfig.xml changed while it ran.
The real scripts run here with their absolute paths pointed into a sandbox and ssh, sudo (and,
where the system grep has no -P, grep) stubbed; the move runs its real code with the system
calls faked.
"""

import ast
import importlib.util
import os
import pathlib
import re
import shlex
import subprocess
import time
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
GD = REPO / 'scripts' / 'guarddog'
AUTH = (GD / 'tak-remotedb-auth-watch.sh').read_text()
LIB = (GD / '_gd-tak-lib.sh').read_text()
TREE = ast.parse(APP)

# The sandbox the ops #488 tests built for these very scripts.
_spec = importlib.util.spec_from_file_location('blip488', REPO / 'tests' / 'test_remotedb_blip_ops488.py')
blip = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(blip)

OLD = {'host': 'old-db', 'ssh_user': 'ubuntu'}
NEW = {'host': 'new-db', 'ssh_user': 'ubuntu'}
CORE_IP = '10.0.0.5'
PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'


def _cut(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    return None


def _load(names, extra=None):
    n = {'os': os, 're': re, 'shlex': shlex, 'time': time, '_sudo_wrap': lambda a: a,
         'print': lambda *a, **k: None,
         # ops #1981: the move calls this after every TAK stop. Its own tests are in
         # test_tak_leftover_jvms_reaped_ops1981.py; here it is a no-op (this test is about Guard Dog).
         '_tak_reap_aux_jvms': lambda *a, **k: None}
    n.update(extra or {})
    n.setdefault('_tak_reap_aux_jvms', lambda *a, **k: {'killed': [], 'left': []})   # ops #1981 call in the move
    for fn in names:
        exec(compile(_cut(fn), 'app.py:' + fn, 'exec'), n)
    return n


def _standdown_seconds():
    m = re.search(r"^_DBSERVER_STANDDOWN_S = (\{.*?\})\n", APP, re.S | re.M)
    return eval(m.group(1), {'__builtins__': {}})


# --- 1. the move pauses Guard Dog for its whole length ---------------------------------------

def _run_move(tmp, fail_dump=False, begin_raises=False, boom_in_setup=False):
    """Run the whole move with every Server One answer faked. `ev` lists what happened in order;
    each entry records whether Guard Dog's database checks were paused at that moment."""
    log, ev = [], []
    state = {'paused': False, 'token': None}
    status = {'running': True, 'complete': False, 'error': False}
    fp = {'tables': 70, 'extensions': ['postgis'], 'cot_router_rows': 5}

    def begin(job):
        assert job == 'db-move'
        if begin_raises:
            raise OSError('read-only file system')
        state['paused'] = True
        state['token'] = 4242
        ev.append(('pause', True))
        return state['token']

    def end(grace=120, only_if_until=None):
        ev.append(('lift', only_if_until))
        state['paused'] = False

    def ssh(s1, cmd, timeout=15, stdin_data=None):
        if 'pg_dump' in cmd:
            return (False, 'dump failed') if fail_dump else (True, 'DUMP_OK')
        return True, 'RESTORE_OK'

    def run(cmd, *a, **kw):
        c = ' '.join(cmd) if not isinstance(cmd, str) else cmd
        if 'stop takserver' in c:
            ev.append(('stop-tak', state['paused']))
        if 'start takserver' in c:
            ev.append(('start-tak', state['paused']))
        if 'is-active takserver' in c:      # ops #1992: the move waits for the stop to show
            return types.SimpleNamespace(returncode=3, stdout='inactive\n', stderr='')
        return types.SimpleNamespace(returncode=0, stdout='<connection url="jdbc:postgresql://x/cot" password="p"/>',
                                     stderr='')

    def write_priv(p, c):
        if p == '/opt/tak/CoreConfig.xml':
            ev.append(('write-coreconfig', state['paused']))

    def sync_gd(s):
        ev.append(('rewrite-guarddog-scripts', state['paused']))
        return True, 'ok'

    def setup_s1(s1, core_ip, port, a, b):
        if boom_in_setup:
            raise RuntimeError('ssh dropped')
        return True, ['setup ok'], None, PEM

    n = _load(
        ['run_takserver_two_server_db_migrate', '_split_db_close_plaintext_after_move'],
        extra={
            'subprocess': types.SimpleNamespace(run=run),
            'datetime': __import__('datetime').datetime,
            'tak_migrate_log': log, 'tak_migrate_status': status, 'UPLOAD_DIR': tmp,
            '_ssh_probe': ssh,
            '_tak_db_ident_error': lambda c: None,
            '_assert_uploaded_db_deb_matches_server_one': lambda *a, **k: (True, ''),
            '_cot_fingerprint_sh': lambda: 'true',
            '_cot_fingerprint_parse': lambda out: dict(fp),
            '_cot_fingerprint_problems': lambda old, new: [],
            '_scp_from_host': lambda s1, src, dst, timeout=0: (open(dst, 'wb').write(b'x' * 200) and True, ''),
            '_scp_to_host': lambda *a, **k: (True, ''),
            '_two_server_restore_sh': lambda *a, **k: 'true',
            '_setup_server_one': setup_s1,
            '_verify_server_one_db_password': lambda *a, **k: (True, ''),
            '_read_priv': lambda p: '<connection url="jdbc:postgresql://old-db:5432/cot" password="p"/>',
            '_write_priv': write_priv,
            'load_settings': lambda: {}, 'save_settings': lambda s: None,
            '_get_tak_deployment_config': lambda s: {'database': {}, 'server_one': {}},
            '_coreconfig_db_tls_converge': lambda cc, s: cc,
            '_coreconfig_set_db_password': lambda cc, pw, count=0: __import__('re').sub(r'(<connection[^>]*password=")([^"]*)(")', lambda m: m.group(1) + pw + m.group(3), cc, count=count),  # ops #2255 stand-in
            '_sync_guarddog_remote_db_from_settings': sync_gd,
            '_deploy_health_agent_to_server_one': lambda s1: (True, 'health agent ok'),
            '_split_db_confirm_tak_connected': lambda *a, **k: ev.append(('close-plaintext', state['paused'])) or True,
            '_dbserver_standdown_begin': begin,
            '_dbserver_standdown_end': end,
        })
    n['run_takserver_two_server_db_migrate'](
        dict(OLD), dict(NEW), {'database': {'password': 'pw'}}, CORE_IP, 5432, 'martiuser', 'cot')
    return status, '\n'.join(log), ev, state


def test_the_move_pauses_guard_dog_before_it_touches_anything_and_lifts_it_last(tmp_path):
    status, text, ev, state = _run_move(str(tmp_path))
    assert status['complete'] is True and status['error'] is False, text
    assert ev[0] == ('pause', True), ev
    assert ev[-1] == ('lift', 4242), ev          # lifts only the pause it opened
    assert state['paused'] is False
    steps = [e[0] for e in ev]
    for step in ('stop-tak', 'write-coreconfig', 'rewrite-guarddog-scripts', 'start-tak', 'close-plaintext'):
        assert step in steps, (step, ev)


def test_guard_dog_is_paused_at_the_cutover_when_coreconfig_and_its_scripts_are_rewritten(tmp_path):
    """The two writes the race lives between, and the TAK stop and start around them."""
    status, text, ev, state = _run_move(str(tmp_path))
    at_cutover = {e[0]: e[1] for e in ev if e[0] != 'pause' and e[0] != 'lift'}
    assert at_cutover == {'stop-tak': True, 'write-coreconfig': True, 'rewrite-guarddog-scripts': True,
                          'start-tak': True, 'close-plaintext': True}, ev
    steps = [e[0] for e in ev]
    assert steps.index('write-coreconfig') < steps.index('rewrite-guarddog-scripts')


def test_a_failed_move_lifts_the_pause_and_restarts_tak(tmp_path):
    status, text, ev, state = _run_move(str(tmp_path), fail_dump=True)
    assert status['error'] is True and status['complete'] is False
    assert ev[-1] == ('lift', 4242), ev
    # TAK Server was stopped for the dump, so the `finally` starts it again, and still paused
    assert ('start-tak', True) in ev, ev
    assert state['paused'] is False


def test_an_unexpected_error_still_lifts_the_pause(tmp_path):
    status, text, ev, state = _run_move(str(tmp_path), boom_in_setup=True)
    assert status['error'] is True
    assert ev[-1] == ('lift', 4242), ev
    assert state['paused'] is False


def test_when_the_pause_cannot_be_set_nothing_is_started(tmp_path):
    status, text, ev, state = _run_move(str(tmp_path), begin_raises=True)
    assert status['error'] is True and status['complete'] is False
    assert ev == [], ev                          # TAK not stopped, nothing rewritten, nothing lifted
    assert "Could not pause Guard Dog's database checks" in text and 'Nothing was changed' in text


# --- the marker itself: written by the console, honored by the real Guard Dog scripts -----------

def _helpers(tmp_path):
    marker = str(tmp_path / 'dbserver-maintenance')
    maint = []

    def write_priv(path, content, perm=None):
        pathlib.Path(path).write_text(content)

    n = _load(['_dbserver_standdown_begin', '_dbserver_standdown_end'], extra={
        '_DBSERVER_STANDDOWN': marker,
        '_DBSERVER_STANDDOWN_S': _standdown_seconds(),
        '_makedirs_priv': lambda *a, **k: None,
        '_write_priv': write_priv,
        '_gd_maintenance_begin': lambda sid, secs=180: maint.append((sid, secs)),
    })
    return n, pathlib.Path(marker), maint


def test_the_db_move_pause_runs_three_hours_and_returns_its_expiry(tmp_path):
    n, marker, maint = _helpers(tmp_path)
    assert _standdown_seconds()['db-move'] == 3 * 3600
    until = n['_dbserver_standdown_begin']('db-move')
    assert marker.read_text().strip() == str(until)
    assert abs(until - (time.time() + 3 * 3600)) < 5
    assert maint == [('remotedb', 3 * 3600)]


def test_lifting_with_the_moves_own_expiry_clears_it(tmp_path):
    n, marker, maint = _helpers(tmp_path)
    until = n['_dbserver_standdown_begin']('db-move')
    n['_dbserver_standdown_end'](only_if_until=until)
    assert marker.read_text().strip() == '0'


def test_lifting_never_closes_a_pause_another_job_opened_since(tmp_path):
    n, marker, maint = _helpers(tmp_path)
    until = n['_dbserver_standdown_begin']('db-move')
    other = n['_dbserver_standdown_begin']('updates')        # a database-server job opens its own
    n['_dbserver_standdown_end'](only_if_until=until)
    assert marker.read_text().strip() == str(other)          # still paused for that job


def test_the_plain_lift_still_clears_it_for_the_database_server_jobs(tmp_path):
    n, marker, maint = _helpers(tmp_path)
    n['_dbserver_standdown_begin']('updates')
    n['_dbserver_standdown_end']()
    assert marker.read_text().strip() == '0'


def _auth_sandbox(tmp_path, ssh_stub, installed_host='old-db', baked_host='old-db', core_pw='pw-new',
                  core_host='new-db'):
    """The real password check as it stood when it started: baked for `baked_host`, with CoreConfig.xml
    holding `core_pw`. An installed copy (what a move rewrites) is written for `installed_host`."""
    stubs, sp = blip._sandbox(tmp_path, AUTH, ssh_stub)
    gd = tmp_path / 'gd'
    (tmp_path / 'CoreConfig.xml').write_text(
        '<connection url="jdbc:postgresql://%s:5432/cot" username="martiuser" password="%s"/>\n' % (core_host, core_pw))
    # the script text with the OLD host baked in, as the sandbox rendered it
    text = sp.read_text().replace('DB_HOST="db1"', 'DB_HOST="%s"' % baked_host)
    sp.write_text(text)
    if installed_host:
        (gd / 'tak-remotedb-auth-watch.sh').write_text(text.replace('DB_HOST="%s"' % baked_host,
                                                                     'DB_HOST="%s"' % installed_host))
    (tmp_path / 'tcp').write_text('up')
    return stubs, sp


# Server One (old): refuses the NEW password, accepts its own (`old_pw`); `sudo cat` returns its CoreConfig.
OLD_HOST_SSH = r'''#!/bin/bash
CFG='<connection url="jdbc:postgresql://old-db:5432/cot" username="martiuser" password="%s"/>'
case "$*" in
  *__mgmt_ok__*) echo __mgmt_ok__ ;;
  *PGPASSWORD*)
    IFS= read -r pw
    [ "$pw" = "$(cat "@DIR@/db_accepts")" ] && echo 1 ;;
  *"sudo cat"*)
    # @HOOK@
    printf "$CFG\n" "$(cat "@DIR@/server_one_pw")" ;;
esac
exit 0
'''


def _ssh(hook=''):
    return OLD_HOST_SSH.replace('# @HOOK@', hook)


def _go(tmp_path, stubs, sp, db_accepts='pw-old', server_one_pw='pw-old'):
    (tmp_path / 'db_accepts').write_text(db_accepts)
    (tmp_path / 'server_one_pw').write_text(server_one_pw)
    blip._run(stubs, sp, tmp_path)


def _restarted(tmp_path):
    f = tmp_path / 'sudo.log'
    return f.exists() and 'systemctl restart takserver' in f.read_text()


def test_a_check_started_before_the_move_rewrote_its_script_changes_nothing(tmp_path):
    """The reported timeline: the run holds the old host, CoreConfig.xml already holds the new
    password, the installed script already names the new host. Before the fix it patched the old
    host's password into CoreConfig.xml and restarted TAK Server."""
    stubs, sp = _auth_sandbox(tmp_path, _ssh().replace('@DIR@', str(tmp_path)),
                              installed_host='new-db', baked_host='old-db')
    _go(tmp_path, stubs, sp)
    assert not _restarted(tmp_path), (tmp_path / 'sudo.log').read_text()
    assert 'sed -i' not in ((tmp_path / 'sudo.log').read_text() if (tmp_path / 'sudo.log').exists() else '')
    assert not (tmp_path / 'state' / 'remotedb_auth_fail_count').exists()
    assert blip._alerts(tmp_path) == []
    assert 'SKIPPED' in blip._log(tmp_path) and 'new-db' in blip._log(tmp_path)


def test_a_check_whose_coreconfig_changed_while_it_ran_does_not_patch_it(tmp_path):
    """The move's CoreConfig.xml write lands between this run's first read and its patch."""
    hook = 'printf \'<connection url="jdbc:postgresql://new-db:5432/cot" username="martiuser" password="pw-moved"/>\\n\' > "@DIR@/CoreConfig.xml"'
    stubs, sp = _auth_sandbox(tmp_path, _ssh(hook).replace('@DIR@', str(tmp_path)),
                              installed_host=None, core_pw='pw-before', core_host='old-db')
    _go(tmp_path, stubs, sp)
    assert not _restarted(tmp_path)
    assert 'SKIPPED before the resync' in blip._log(tmp_path)
    assert 'pw-moved' in (tmp_path / 'CoreConfig.xml').read_text()      # the move's file stands


def test_real_password_drift_is_still_repaired(tmp_path):
    """Nothing moved: the host is the same and Server One has a new password that works."""
    stubs, sp = _auth_sandbox(tmp_path, _ssh().replace('@DIR@', str(tmp_path)),
                              installed_host='old-db', baked_host='old-db', core_pw='pw-stale', core_host='old-db')
    _go(tmp_path, stubs, sp, db_accepts='pw-old', server_one_pw='pw-old')
    assert _restarted(tmp_path)
    assert 'Auto-Resynced' in blip._alerts(tmp_path)[0]


def test_real_drift_is_still_repaired_when_the_installed_copy_cannot_be_read(tmp_path):
    stubs, sp = _auth_sandbox(tmp_path, _ssh().replace('@DIR@', str(tmp_path)),
                              installed_host=None, baked_host='old-db', core_pw='pw-stale', core_host='old-db')
    _go(tmp_path, stubs, sp)
    assert _restarted(tmp_path)


def test_a_failed_login_on_an_unmoved_setup_still_counts_toward_the_alert(tmp_path):
    stubs, sp = _auth_sandbox(tmp_path, _ssh().replace('@DIR@', str(tmp_path)),
                              installed_host='old-db', baked_host='old-db', core_pw='pw-stale', core_host='old-db')
    _go(tmp_path, stubs, sp, db_accepts='nobody', server_one_pw='pw-stale')   # Server One agrees with CoreConfig
    assert (tmp_path / 'state' / 'remotedb_auth_fail_count').read_text().strip() == '1'
    assert not _restarted(tmp_path)


def test_the_marker_the_move_writes_stops_the_real_password_check_before_it_looks_at_anything(tmp_path):
    """The two halves together: the console's helper writes the marker, the real Guard Dog library
    reads it, and the real script exits first thing, leaving a line in restarts.log."""
    stubs, sp = _auth_sandbox(tmp_path, _ssh().replace('@DIR@', str(tmp_path)),
                              installed_host='new-db', baked_host='old-db')
    gd = tmp_path / 'gd'
    (gd / '_gd-tak-lib.sh').write_text(LIB.replace('/var/lib/takguard', str(tmp_path / 'state'))
                                          .replace('/var/log/takguard', str(tmp_path / 'log'))
                                          .replace('/opt/tak-guarddog', str(gd)))
    n, marker, maint = _helpers(tmp_path)
    marker_in_state = tmp_path / 'state' / 'dbserver-maintenance'
    n['_DBSERVER_STANDDOWN'] = str(marker_in_state)
    n['_dbserver_standdown_begin']('db-move')
    (tmp_path / 'db_accepts').write_text('pw-old')
    (tmp_path / 'server_one_pw').write_text('pw-old')
    blip._run(stubs, sp, tmp_path)
    assert not (tmp_path / 'sudo.log').exists()
    assert 'tak-remotedb-auth-watch: stand-down' in blip._log(tmp_path)
    # lifted: the same script now runs (and, with nothing stale about it, sees the drift it should)
    n['_dbserver_standdown_end']()
    blip._run(stubs, sp, tmp_path)
    assert 'SKIPPED' in blip._log(tmp_path)
