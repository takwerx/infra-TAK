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
"""ops #2113: Ubuntu 22.04 -> 24.04 on a database server moves glibc 2.35 to 2.39.

Two things went wrong on a real split pair (test8, Fri Dec 11, 2026):

1. PostgreSQL printed `WARNING: database "cot" has a collation version mismatch` before every
   result, and the console's DB Auth check (which squeezed ALL output together and demanded
   exactly `1`) turned red although the login worked. The 2-minute Guard Dog timer, which looks
   for a line that is only `1`, stayed green, so no email and no repair either.
2. The OS upgrade job only noted "collation version of database cot changed" and left the text
   indexes built with the old glibc in place.

Here: the real DB Auth shell text runs against a stub psql that prints the warning; the real
repair script runs in bash against a stub psql that models datcollversion; the job scripts are
built by the real functions; compare / verify / the core's wait run on scripted answers.
"""

import json
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import textwrap
import time
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

WARNING = ('WARNING:  database "cot" has a collation version mismatch\n'
           'DETAIL:  The database was created using collation version 2.35, '
           'but the operating system provides version 2.39.\n'
           'HINT:  Rebuild all objects in this database that use the default collation and run '
           'ALTER DATABASE cot REFRESH COLLATION VERSION, or build PostgreSQL with the right library version.')
REMOTE = {'host': '10.9.9.9', 'ssh_user': 'root', 'ssh_port': 22}
PW = 'Zq7MARKERpw2113xK'


def _fn(name):
    m = re.search(r'^def %s\(.*?(?=^\S)' % re.escape(name), APP, re.S | re.M)
    assert m, f'{name} not found in app.py'
    return m.group(0)


OS_CONSTS = APP[APP.index('_OS_UPGRADE_UNIT = '):APP.index('\n\n\ndef _os_upgrade_unit_state')]
DBS_CONSTS = APP[APP.index('_DBSERVER_ACK = '):APP.index('\ndef _dbserver_probe_text')]


def _ns(*funcs, **extra):
    ns = {'re': re, 'json': json, 'shlex': shlex, 'shutil': shutil, 'time': time, 'os': os,
          'subprocess': subprocess, 'types': types, 'CONFIG_DIR': '/nonexistent',
          'threading': __import__('threading'),
          '_validate_ssh_target': lambda host, user, port: (True, ''),
          '_stack_backup_job': {'running': False}}
    import hashlib
    ns['hashlib'] = hashlib
    ns.update(extra)
    from _vendor_ns import load_vendor_helpers
    load_vendor_helpers(ns)
    from _rollback_ns import load_rollback_helpers  # ops #2461: the preflights / probe text use the rollback helpers
    load_rollback_helpers(ns)
    exec(compile(OS_CONSTS, 'app.py:os-consts', 'exec'), ns)
    exec(compile(DBS_CONSTS, 'app.py:dbs-consts', 'exec'), ns)
    for name in funcs:
        exec(compile(_fn(name), f'app.py:{name}', 'exec'), ns)
    return ns


def _stub(folder, name, body):
    p = folder / name
    p.write_text('#!/bin/bash\n' + textwrap.dedent(body))
    p.chmod(0o755)
    return p


# ══ 1. DB Auth: a PostgreSQL notice before the result is not a failed login ═══════════════

@pytest.fixture
def authbox(tmp_path, monkeypatch):
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    monkeypatch.setenv('PATH', f'{bin_dir}{os.pathsep}{os.environ["PATH"]}')
    # sshd runs the command text as `<login shell> -c <text>`.
    _stub(bin_dir, 'ssh', 'exec bash -c "${@: -1}"\n')
    # psql as the real one behaves: notices on stderr, the result on stdout. A failed login
    # prints its FATAL on stderr and nothing on stdout.
    _stub(bin_dir, 'psql', '''
        cat /dev/null
        [ -n "${PSQL_STDERR-}" ] && printf '%s\\n' "$PSQL_STDERR" >&2
        [ -n "${PSQL_FAIL-}" ] && exit 2
        echo 1
    ''')
    return tmp_path


def _verify(**kw):
    ns = _ns('_ssh_probe_error_text', '_ssh_probe', '_verify_server_one_db_password')
    return ns['_verify_server_one_db_password'](REMOTE, PW, **kw)


def test_db_auth_stays_green_when_psql_prints_the_collation_warning(authbox, monkeypatch):
    monkeypatch.setenv('PSQL_STDERR', WARNING)
    assert _verify() == (True, 'DB auth verified on Server One')


@pytest.mark.parametrize('notice', [
    'NOTICE:  something harmless',
    'WARNING:  one line only',
    WARNING + '\n' + WARNING.replace('"cot"', '"postgres"'),
])
def test_db_auth_ignores_any_notices_before_the_result(authbox, monkeypatch, notice):
    monkeypatch.setenv('PSQL_STDERR', notice)
    assert _verify()[0] is True


def test_db_auth_without_a_warning_is_still_green(authbox):
    assert _verify() == (True, 'DB auth verified on Server One')


def test_db_auth_still_fails_on_a_wrong_password_and_names_the_fatal_not_the_warning(authbox, monkeypatch):
    monkeypatch.setenv('PSQL_STDERR', WARNING + '\npsql: error: connection to server at "127.0.0.1", port 5432 failed: '
                                                'FATAL:  password authentication failed for user "martiuser"')
    monkeypatch.setenv('PSQL_FAIL', '1')
    ok, msg = _verify()
    assert ok is False
    assert msg == 'DB password rejected by PostgreSQL on Server One (password authentication failed)'


def test_db_auth_failure_reason_skips_the_warning_lines(authbox, monkeypatch):
    monkeypatch.setenv('PSQL_STDERR', WARNING + '\npsql: error: something else is wrong')
    monkeypatch.setenv('PSQL_FAIL', '1')
    ok, msg = _verify()
    assert ok is False
    assert 'something else is wrong' in msg and 'collation version mismatch' not in msg


def test_a_line_with_other_text_around_the_one_is_not_a_login(authbox, monkeypatch):
    # the rule is a line that is ONLY 1 (as the timer's pg_login_ok): "x1" and "10" are not
    _stub(authbox / 'bin', 'psql', 'echo "x1"; echo 10; echo "WARNING:  1"\n')
    assert _verify()[0] is False


# ══ 2. the repair script, run in bash against a stub PostgreSQL ═══════════════════════════

STUB_PSQL = r'''#!/usr/bin/env python3
import json, os, re, sys
state_path = os.environ['PGSTATE']
st = json.load(open(state_path))
args = sys.argv[1:]
db = args[args.index('-d') + 1] if '-d' in args else 'postgres'
sql = args[args.index('-c') + 1] if '-c' in args else ''
def save():
    json.dump(st, open(state_path, 'w'))
def log(x):
    st['log'].append(x); save()
dbs = st['dbs']
def mism():
    return sorted([n for n, v in dbs.items() if v['rec'] and v['act'] and v['rec'] != v['act']],
                  key=lambda n: (dbs[n]['size'], n))
if sql == 'show server_version_num':
    print(os.environ.get('PGVER', '180000')); sys.exit(0)
if sql.startswith('select datname from pg_database where datallowconn'):
    log('LIST')
    for n in mism(): print(n)
    sys.exit(0)
m = re.match(r"select datcollversion from pg_database where datname = '([^']+)'", sql)
if m: print(dbs[m.group(1)]['rec']); sys.exit(0)
m = re.match(r"select pg_database_collation_actual_version\(oid\) from pg_database where datname = '([^']+)'", sql)
if m: print(dbs[m.group(1)]['act']); sys.exit(0)
m = re.match(r"select pg_size_pretty\(pg_database_size\('([^']+)'\)\)", sql)
if m: print('%d MB' % dbs[m.group(1)]['size']); sys.exit(0)
m = re.match(r'REINDEX DATABASE CONCURRENTLY "([^"]+)"$', sql)
if m:
    if m.group(1) != db:
        print('ERROR:  can only reindex the currently open database', file=sys.stderr); sys.exit(1)
    log('REINDEX ' + db)
    if os.environ.get('FAIL_REINDEX') == db:
        print('ERROR:  could not create unique index "x_ccnew"', file=sys.stderr); sys.exit(1)
    sys.exit(0)
m = re.match(r'ALTER DATABASE "([^"]+)" REFRESH COLLATION VERSION$', sql)
if m:
    log('REFRESH ' + m.group(1))
    if os.environ.get('FAIL_REFRESH') == m.group(1):
        print('ERROR:  nope', file=sys.stderr); sys.exit(1)
    dbs[m.group(1)]['rec'] = dbs[m.group(1)]['act']; save(); sys.exit(0)
print('stub psql: unknown statement: ' + sql, file=sys.stderr); sys.exit(3)
'''


@pytest.fixture
def fixbox(tmp_path, monkeypatch):
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    (bin_dir / 'psql').write_text(STUB_PSQL)
    (bin_dir / 'psql').chmod(0o755)
    _stub(bin_dir, 'runuser', '''
        # runuser -u postgres -- CMD...
        shift 3; exec "$@"
    ''')
    _stub(bin_dir, 'pg_isready', 'exit "${PG_READY_RC:-0}"\n')
    _stub(bin_dir, 'sleep', 'exit 0\n')
    _stub(bin_dir, 'systemctl', 'echo "systemctl $*" >> "$SYSTEMCTL_LOG"\n')
    state = tmp_path / 'pg.json'
    unit = tmp_path / 'infratak-collation-fix.service'
    unit.write_text('[Unit]\n')
    monkeypatch.setenv('PATH', f'{bin_dir}{os.pathsep}{os.environ["PATH"]}')
    monkeypatch.setenv('PGSTATE', str(state))
    monkeypatch.setenv('SYSTEMCTL_LOG', str(tmp_path / 'systemctl.log'))
    script = APP[APP.index("_COLLATION_FIX_SCRIPT = r'''") + len("_COLLATION_FIX_SCRIPT = r'''"):]
    script = script[:script.index("'''")]
    script = (script.replace('DIR=/var/lib/infratak-collation', f'DIR={tmp_path}/state')
                    .replace('/etc/systemd/system/infratak-collation-fix.service', str(unit)))
    path = tmp_path / 'fix.sh'
    path.write_text(script)

    class Box:
        pass
    b = Box()
    b.tmp, b.state, b.unit, b.path = tmp_path, state, unit, path
    b.status = tmp_path / 'state' / 'status'

    def setdbs(**dbs):
        state.write_text(json.dumps({'dbs': dbs, 'log': []}))
    b.setdbs = setdbs

    def run():
        return subprocess.run(['bash', str(path)], capture_output=True, text=True, timeout=60)
    b.run = run
    b.log = lambda: json.loads(state.read_text())['log']
    b.dbs = lambda: json.loads(state.read_text())['dbs']
    return b


GLIBC_MOVED = dict(cot={'rec': '2.35', 'act': '2.39', 'size': 6500},
                   postgres={'rec': '2.35', 'act': '2.39', 'size': 8},
                   template1={'rec': '2.35', 'act': '2.39', 'size': 8})


def test_the_script_is_valid_bash_and_the_installed_copy_is_the_same_text():
    ns = _ns('_os_upgrade_dbserver_script')
    script = ns['_collation_fix_script']()
    r = subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    job = ns['_os_upgrade_dbserver_script']('18')
    body = job.split("<<'INFRATAK_COLLATION_EOF'\n", 1)[1].split('INFRATAK_COLLATION_EOF\n', 1)[0]
    assert body == script


def test_every_mismatched_database_is_reindexed_concurrently_then_refreshed(fixbox):
    fixbox.setdbs(**GLIBC_MOVED)
    r = fixbox.run()
    assert r.returncode == 0, r.stdout + r.stderr
    log = [l for l in fixbox.log() if l != 'LIST']
    # small databases first, the big one last; each is reindexed BEFORE its version is refreshed
    assert log == ['REINDEX postgres', 'REFRESH postgres', 'REINDEX template1', 'REFRESH template1',
                   'REINDEX cot', 'REFRESH cot']
    assert all(v['rec'] == v['act'] for v in fixbox.dbs().values())
    assert fixbox.status.read_text().strip() == 'done:repaired'
    assert 'in ' in r.stdout and ' s' in r.stdout          # the job log says how long each database took
    assert 'cot (6500 MB)' in r.stdout
    # a finished repair turns itself off and removes its unit
    assert 'systemctl disable infratak-collation-fix.service' in (fixbox.tmp / 'systemctl.log').read_text()
    assert not fixbox.unit.exists()


def test_the_script_finds_the_postgresql_tools_where_rocky_keeps_them(fixbox, monkeypatch):
    # PGDG on Rocky/RHEL: /usr/pgsql-N/bin is not on root's PATH. The PATH here has no psql and no
    # pg_isready at all; they live in a /usr/pgsql-18/bin look-alike (the glob is pointed into the sandbox).
    only = fixbox.tmp / 'minimal'
    only.mkdir()
    for tool in ('bash', 'env', 'python3', 'ls', 'sort', 'seq', 'date', 'tr', 'mkdir', 'rm', 'cat', 'head'):
        found = shutil.which(tool)
        assert found, tool
        (only / tool).symlink_to(found)
    for stub in ('runuser', 'sleep', 'systemctl'):
        shutil.copy(fixbox.tmp / 'bin' / stub, only / stub)
    pgbin = fixbox.tmp / 'usr' / 'pgsql-18' / 'bin'
    pgbin.mkdir(parents=True)
    for n in ('psql', 'pg_isready'):
        shutil.copy(fixbox.tmp / 'bin' / n, pgbin / n)
    monkeypatch.setenv('PATH', str(only))
    assert shutil.which('psql') is None and shutil.which('pg_isready') is None
    # Point BOTH globs into the sandbox. The CI runner has a real PostgreSQL in /usr/lib/postgresql/N/bin;
    # left alone, its real pg_isready (no server running) wins and the script ends `postgres-down`.
    text = fixbox.path.read_text()
    assert '/usr/pgsql-*/bin' in text and '/usr/lib/postgresql/*/bin' in text
    fixbox.path.write_text(text.replace('/usr/pgsql-*/bin', f'{fixbox.tmp}/usr/pgsql-*/bin')
                               .replace('/usr/lib/postgresql/*/bin', f'{fixbox.tmp}/usr/lib/postgresql/*/bin'))
    fixbox.setdbs(**GLIBC_MOVED)
    r = fixbox.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert fixbox.status.read_text().strip() == 'done:repaired'


def test_nothing_to_repair_changes_nothing(fixbox):
    fixbox.setdbs(cot={'rec': '2.39', 'act': '2.39', 'size': 6500}, postgres={'rec': '2.39', 'act': '2.39', 'size': 8})
    r = fixbox.run()
    assert r.returncode == 0
    assert [l for l in fixbox.log() if l != 'LIST'] == []
    assert fixbox.status.read_text().strip() == 'done:none'


def test_a_database_with_no_recorded_version_is_left_alone(fixbox):
    # a database made before PostgreSQL 15 (pg_upgrade) records none: no warning, nothing to compare
    fixbox.setdbs(cot={'rec': None, 'act': '2.39', 'size': 6500}, c={'rec': None, 'act': None, 'size': 1})
    assert fixbox.run().returncode == 0
    assert [l for l in fixbox.log() if l != 'LIST'] == []
    assert fixbox.status.read_text().strip() == 'done:none'


def test_postgresql_older_than_15_has_nothing_to_repair(fixbox, monkeypatch):
    monkeypatch.setenv('PGVER', '140012')
    fixbox.setdbs(**GLIBC_MOVED)
    assert fixbox.run().returncode == 0
    assert fixbox.log() == []
    assert fixbox.status.read_text().strip() == 'done:none'


def test_a_failed_reindex_is_a_failure_and_the_version_is_not_refreshed(fixbox, monkeypatch):
    monkeypatch.setenv('FAIL_REINDEX', 'cot')
    fixbox.setdbs(**GLIBC_MOVED)
    r = fixbox.run()
    assert r.returncode == 1
    assert fixbox.status.read_text().strip() == 'failed:reindex:cot'
    log = fixbox.log()
    assert 'REINDEX cot' in log and 'REFRESH cot' not in log
    assert fixbox.dbs()['cot']['rec'] == '2.35'               # still different: the warning stays until fixed
    assert fixbox.unit.exists()                               # unit stays: the next boot tries again
    assert 'invalid indexes' in r.stdout                      # tells what a failed concurrent reindex can leave


def test_a_failed_refresh_is_a_failure(fixbox, monkeypatch):
    monkeypatch.setenv('FAIL_REFRESH', 'postgres')
    fixbox.setdbs(**GLIBC_MOVED)
    assert fixbox.run().returncode == 1
    assert fixbox.status.read_text().strip() == 'failed:refresh:postgres'


def test_the_script_waits_for_postgresql_and_fails_if_it_never_answers(fixbox, monkeypatch):
    monkeypatch.setenv('PG_READY_RC', '2')
    fixbox.setdbs(**GLIBC_MOVED)
    r = fixbox.run()
    assert r.returncode == 1
    assert fixbox.status.read_text().strip() == 'failed:postgres-down'
    assert fixbox.log() == []


def test_the_script_is_safe_to_run_twice(fixbox):
    fixbox.setdbs(**GLIBC_MOVED)
    assert fixbox.run().returncode == 0
    first = fixbox.log()
    assert fixbox.run().returncode == 0
    assert [l for l in fixbox.log() if l != 'LIST'] == [l for l in first if l != 'LIST']   # no second rebuild
    assert fixbox.status.read_text().strip() == 'done:none'


def test_an_odd_database_name_is_never_passed_to_a_statement(fixbox):
    fixbox.setdbs(**{'we"ird': {'rec': '2.35', 'act': '2.39', 'size': 1}})
    r = fixbox.run()
    assert r.returncode == 1
    assert fixbox.status.read_text().strip().startswith('failed:name:')
    assert [l for l in fixbox.log() if l != 'LIST'] == []


# ══ 3. the upgrade jobs install the repair before the reboot ══════════════════════════════

def _job(pg_expect='18'):
    ns = _ns('_os_upgrade_dbserver_script', '_os_upgrade_script')
    return ns['_os_upgrade_dbserver_script']('18'), ns['_os_upgrade_script']('/opt/infratak', 'takwerx', 5001, pg_expect=pg_expect)


@pytest.mark.parametrize('which', [0, 1])
def test_both_upgrade_jobs_install_the_repair_unit_before_they_reboot(which):
    script = _job()[which]
    assert subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True).returncode == 0
    i_pg = script.index('PostgreSQL ${PG_EXPECT}' if which == 0 else 'pg_lsclusters')
    i_unit = script.index('infratak-collation-fix.service')
    i_reboot = script.index('step reboot')
    assert i_pg < i_unit < i_reboot
    assert 'TimeoutStartSec=0' in script                    # a oneshot unit would be killed after 90 s
    assert 'WantedBy=multi-user.target' in script
    assert 'systemctl enable infratak-collation-fix.service' in script
    assert 'echo pending > /var/lib/infratak-collation/status' in script


def test_the_core_job_installs_it_only_where_there_is_a_local_postgresql():
    # no PG_EXPECT (no local TAK database): the fragment's own guard skips everything
    core = _job(pg_expect='')[1]
    frag = core[core.index('# ---- collation repair after the reboot'):]
    assert frag.splitlines()[1] == 'if [ -n "$PG_EXPECT" ]; then'
    # and the whole fragment sits inside that guard
    assert frag.index('install -d') > frag.index('if [ -n "$PG_EXPECT" ]')


def test_the_remote_module_host_job_gets_no_database_repair():
    assert 'COLLATION' not in APP[APP.index('def _os_upgrade_remotehost_script'):APP.index('def _rhost_record_path')]


# ══ 4. the console's verify: waits for the repair, fails on a broken one ══════════════════

def _probe_d(rows, fix=None, **over):
    d = {'os_id': 'ubuntu', 'os_version': '24.04', 'os_pretty': 'Ubuntu 24.04', 'boot_id': 'b2',
         'clusters': [['18', 'main', '5432', 'online']], 'ssl': 'on', 'dbtls': 3, 'hostssl': [], 'ufw': None,
         'services': {}, 'agent': 200, 'tak_sessions': 5, 'tak_sessions_ssl': 5, 'collation': rows}
    if fix is not None:
        d['collation_fix'] = fix
    d.update(over)
    return d


BASE = {'ssl': 'on', 'dbtls': 3, 'hostssl': [], 'ufw': None, 'services': [], 'agent': 200,
        'tak_sessions': 5, 'tak_sessions_ssl': 5}
OLD = [['cot', '2.35', '2.39'], ['postgres', '2.35', '2.39']]
NEW = [['cot', '2.39', '2.39'], ['postgres', '2.39', '2.39']]


@pytest.fixture(scope='module')
def ns():
    return _ns('_dbserver_compare', '_dbserver_verify', '_os_upgrade_collation_wait', '_os_upgrade_collation_status',
               _dbserver_standdown_begin=lambda job: None, _dbserver_record_write=lambda rec: None)


@pytest.mark.parametrize('fix,want', [
    ({'status': 'pending', 'unit': 'inactive'}, ['collation-repair-running']),
    ({'status': 'running', 'unit': 'activating'}, ['collation-repair-running']),
    ({'status': '', 'unit': 'active'}, ['collation-repair-running']),
    ({'status': 'failed:reindex:cot', 'unit': 'failed'}, ['collation-repair-failed:reindex:cot']),
    ({'status': 'running', 'unit': 'failed'}, ['collation-repair-failed:unit-failed']),
    ({'status': 'done:repaired', 'unit': 'inactive'}, ['collation-not-repaired=cot,postgres']),
    ({'status': '', 'unit': 'inactive'}, ['collation-not-repaired=cot,postgres']),
    (None, ['collation-not-repaired=cot,postgres']),
])
def test_compare_after_an_os_upgrade_flags_a_database_that_is_still_different(ns, fix, want):
    problems, notices = ns['_dbserver_compare'](BASE, _probe_d(OLD, fix), True)
    assert [p.split(' ')[0] for p in problems] == want
    assert len(notices) == 2                                   # the old notice is still given


def test_compare_is_clean_when_every_database_reports_the_new_version(ns):
    assert ns['_dbserver_compare'](BASE, _probe_d(NEW, {'status': 'done:repaired', 'unit': 'inactive'}), True) == ([], [])


def test_compare_without_the_new_probe_key_and_no_mismatch_is_clean(ns):
    assert ns['_dbserver_compare'](BASE, _probe_d(NEW), True) == ([], [])


@pytest.mark.parametrize('job', [False])
def test_install_updates_and_reboot_jobs_keep_collation_a_notice_only(ns, job):
    # `updates` / `reboot` jobs are not the OS flip: a mismatch is told, never a failure
    problems, notices = ns['_dbserver_compare'](BASE, _probe_d(OLD), job)
    assert problems == [] and len(notices) == 2


class Clock:
    def __init__(self):
        self.t = 1000.0
    def now(self):
        return self.t
    def sleep(self, s):
        self.t += s


def _verify_with(ns, answers, clock):
    seq = iter(answers)
    last = [None]

    def probe(s1, mode):
        try:
            last[0] = next(seq)
        except StopIteration:
            pass
        return last[0], '', ''
    rec = {'job': 'os-upgrade', 'baseline': BASE}
    return ns['_dbserver_verify'](REMOTE, rec, probe_fn=probe, sleep=clock.sleep, now=clock.now)


RUN = {'status': 'running', 'unit': 'activating'}


def test_verify_keeps_waiting_while_the_index_rebuild_runs_longer_than_a_tak_reconnect(ns):
    clock = Clock()
    # 100 polls x 20 s = 33 minutes of "rebuilding" (more than the 5 + 10 minute normal deadlines)
    answers = [_probe_d(OLD, RUN)] * 100 + [_probe_d(NEW, {'status': 'done:repaired', 'unit': 'inactive'})]
    problems, notices = _verify_with(ns, answers, clock)
    assert problems == []
    assert clock.t - 1000 > 1500


def test_verify_gives_up_after_the_collation_wait(ns):
    clock = Clock()
    problems, _ = _verify_with(ns, [_probe_d(OLD, RUN)], clock)
    assert problems == ['collation-repair-running']
    assert 2 * 3600 <= clock.t - 1000 < 2 * 3600 + 60


def test_verify_reports_a_failed_rebuild_as_a_failure(ns):
    clock = Clock()
    problems, _ = _verify_with(ns, [_probe_d(OLD, {'status': 'failed:reindex:cot', 'unit': 'failed'})], clock)
    assert len(problems) == 1 and problems[0].startswith('collation-repair-failed:reindex:cot')


def test_verify_still_ends_at_the_normal_deadline_for_another_problem_while_a_rebuild_runs(ns):
    clock = Clock()
    answers = [_probe_d(OLD, RUN, tak_sessions=0)]
    problems, _ = _verify_with(ns, answers, clock)
    assert 'tak-not-reconnected' in problems
    assert clock.t - 1000 < 1200                              # not held for 2 hours by the rebuild


# the core's own wait after its OS upgrade

def test_core_wait_returns_when_the_repair_finished_or_was_never_installed(ns):
    w = ns['_os_upgrade_collation_wait']
    for st in ('', 'done:none', 'done:repaired'):
        assert w(status_fn=lambda st=st: st, sleep=lambda s: None) == ''


def test_core_wait_waits_for_a_running_repair(ns):
    seq = ['pending', 'running', 'running', 'done:repaired']
    states = iter(seq)
    cur = ['pending']

    def status():
        return cur[0]

    def sleep(s):
        cur[0] = next(states)
    clock = Clock()
    assert ns['_os_upgrade_collation_wait'](status_fn=status, sleep=sleep, now=clock.now,
                                            unit_fn=lambda: 'activating') == ''


def test_core_wait_reports_failed_unfinished_and_a_dead_unit(ns):
    w = ns['_os_upgrade_collation_wait']
    assert w(status_fn=lambda: 'failed:reindex:cot', sleep=lambda s: None) == 'collation-repair-failed:reindex:cot'
    clock = Clock()
    assert w(status_fn=lambda: 'running', sleep=clock.sleep, now=clock.now, wait_s=60,
             unit_fn=lambda: 'activating') == 'collation-repair-unfinished'
    assert w(status_fn=lambda: 'running', sleep=lambda s: None, unit_fn=lambda: 'failed') == 'collation-repair-failed:unit-failed'


def test_the_core_verify_uses_the_wait_and_only_for_a_box_with_a_local_postgresql():
    body = APP[APP.index('def _startup_os_upgrade_verify'):APP.index('# ops #1017 (AJ, Fri Nov 20')]
    i = body.index('_os_upgrade_collation_wait()')
    assert 'if not problems and pg_expect:' in body[i - 400:i]
    assert i < body.index("_os_upgrade_write_status('failed:verify:'")


# ══ 5. the probe the console sends reads the repair state ═════════════════════════════════

def test_the_probe_reads_the_repair_status_and_unit_and_compiles():
    ns = _ns('_dbserver_probe_text', _OS_UPGRADE_PENDING_PY='print(1)')
    text = ns['_dbserver_probe_text']('full')
    compile(text, 'probe', 'exec')
    assert '/var/lib/infratak-collation/status' in text and 'infratak-collation-fix.service' in text
    status_only = ns['_dbserver_probe_text']('status')
    compile(status_only, 'probe', 'exec')


# ══ 6. a database server that is ALREADY on 24.04 and prints the warning ═══════════════════
# (the lead's case: test8 before the hand repair; any box upgraded by an older console)

CONSOLE = (REPO / 'templates' / 'console.html').read_text(encoding='utf-8')


def test_the_standalone_job_has_its_own_unit_script_and_log_and_a_stand_down():
    ns = _ns()
    j = ns['_DBSERVER_JOBS']['collation']
    assert j['unit'] == 'infratak-collation-run' and j['unit'] != 'infratak-collation-fix'    # not the boot unit
    assert j['dir'] == '/var/lib/infratak-collation' and not j['script'].startswith(j['dir'] + '/')
    assert j['log'] == '/var/log/infratak-collation-fix.log'
    assert ns['_DBSERVER_STANDDOWN_S']['collation'] >= 3 * 3600          # Guard Dog stays out of the rebuild


def test_the_route_needs_a_login_and_a_split_install():
    m = re.search(r"@app\.route\('/api/console/dbserver/collation', methods=\['POST'\]\)\n@login_required\n"
                  r"def console_dbserver_collation_api\(\):(.*?)\n\n\n", APP, re.S)
    assert m, 'route missing or without @login_required'
    assert "_dbserver_routes_available()" in m.group(1) and "_dbserver_start('collation')" in m.group(1)
    assert "'not a split install'" in m.group(1)


def _start_ns(*, mismatch=True, topology=('remote', '10.20.30.40', 5432), fix=None, busy=()):
    calls = {}
    d = {'collation': [['cot', '2.35', '2.39']] if mismatch else [['cot', '2.39', '2.39']],
         'collation_fix': fix or {'status': '', 'unit': 'inactive'}, 'boot_id': 'b1'}
    ns = _ns('_dbserver_collation_mismatch', '_dbserver_start_locked',
             _dbserver_target=lambda settings=None: ({'host': '10.20.30.40', 'ssh_user': 'root'}, ''),
             _tak_db_topology=lambda: topology,
             _dbserver_same_host=lambda a, b: a == b,
             _dbserver_probe=lambda s1, mode: (d, '', ''),
             _dbserver_remote_busy=lambda dd: list(busy),
             _dbserver_baseline=lambda dd: {'boot_id': 'b1'},
             _dbserver_launch=lambda s1, job, script: calls.setdefault('launch', (job, script)) and (True, ''),
             _dbserver_begin=lambda job, s1, baseline, launch: (calls.__setitem__('begin', job) or launch() and (200, {'ok': True})))
    return ns, calls


def test_start_runs_the_same_repair_script_on_a_box_that_is_already_on_2404():
    ns, calls = _start_ns()
    code, payload = ns['_dbserver_start_locked']('collation', {})
    assert code == 200 and calls['begin'] == 'collation'
    assert calls['launch'] == ('collation', ns['_collation_fix_script']())


def test_start_refuses_when_no_database_reports_a_different_version():
    ns, calls = _start_ns(mismatch=False)
    code, payload = ns['_dbserver_start_locked']('collation', {})
    assert code == 409 and 'nothing to rebuild' in payload['error'] and calls == {}


def test_start_refuses_when_tak_does_not_use_this_database_server():
    ns, calls = _start_ns(topology=('local', '', 5432))
    code, payload = ns['_dbserver_start_locked']('collation', {})
    assert code == 409 and calls == {}


def test_start_refuses_while_another_job_or_the_boot_repair_runs():
    ns, calls = _start_ns(busy=['infratak-updates'])
    assert ns['_dbserver_start_locked']('collation', {})[0] == 409
    ns, calls = _start_ns(fix={'status': 'running', 'unit': 'activating'})
    code, payload = ns['_dbserver_start_locked']('collation', {})
    assert code == 409 and 'already running' in payload['error'] and calls == {}


def _tick_ns(verify=([], []), finish_log=None):
    finish_log = finish_log if finish_log is not None else []

    def finish(rec, phase, step='', detail='', s1=None, notices=None):
        finish_log.append((phase, step, detail))
        rec.update({'phase': phase, 'step': step, 'detail': detail})
        return rec
    ns = _ns('_dbserver_tick', '_systemctl_show_tuple',
             _dbserver_record_write=lambda rec: None, _dbserver_finish=finish,
             _dbserver_verify=lambda *a, **k: verify)
    return ns, finish_log


def _status_probe(raw, active='active'):
    return lambda s1, mode: ({'boot_id': 'b1', 'jobs': {'collation': {
        'status': raw, 'show': f'LoadState=loaded\nActiveState={active}\nSubState=running\nResult=success\nMainPID=1'}}}, '', '')


def test_tick_follows_the_collation_job_and_checks_the_result():
    rec = {'job': 'collation', 'boot_id': 'b1', 'phase': 'running', 'baseline': {}}
    ns, fl = _tick_ns()
    ns['_dbserver_tick'](dict(rec), {}, probe_fn=_status_probe('running'))
    assert fl == []
    out = ns['_dbserver_tick'](dict(rec), {}, probe_fn=_status_probe('running'))
    assert out['phase'] == 'running' and out['step'] == 'collation'
    ns['_dbserver_tick'](dict(rec), {}, probe_fn=_status_probe('done:repaired', 'inactive'))
    assert fl == [('done', '', '')]


def test_tick_fails_when_a_database_still_reports_a_different_version_after_done():
    ns, fl = _tick_ns(verify=([], ['collation version of database cot changed 2.35 -> 2.39']))
    ns['_dbserver_tick']({'job': 'collation', 'boot_id': 'b1', 'baseline': {}}, {}, probe_fn=_status_probe('done:repaired', 'inactive'))
    assert fl[0][0] == 'failed' and 'still reports a different collation version' in fl[0][2]


@pytest.mark.parametrize('raw,words', [
    ('failed:reindex:cot', ['rebuilding the indexes failed', '(cot)']),
    ('failed:refresh:postgres', ['would not record the new collation version', '(postgres)']),
    ('failed:postgres-down', ['did not answer']),
    ('failed:still-different:cot,', ['still reports a different']),
    ('failed:something-new', ['index rebuild failed']),
])
def test_tick_turns_a_failed_rebuild_into_a_failed_job_with_plain_words(raw, words):
    ns, fl = _tick_ns()
    ns['_dbserver_tick']({'job': 'collation', 'boot_id': 'b1', 'baseline': {}}, {}, probe_fn=_status_probe(raw, 'failed'))
    phase, step, detail = fl[0]
    assert phase == 'failed' and step == 'collation'
    for w in words:
        assert w in detail


def test_tick_fails_a_rebuild_whose_unit_died_without_a_word():
    ns, fl = _tick_ns()
    ns['_dbserver_tick']({'job': 'collation', 'boot_id': 'b1', 'baseline': {}}, {}, probe_fn=_status_probe('running:start', 'failed'))
    assert fl[0][:2] == ('failed', 'collation') and 'stopped without reporting' in fl[0][2]


def test_preflight_names_the_databases_with_a_different_version_even_on_2404():
    from test_dbserver_upgrade import _ns as upg_ns, _probe
    ns = upg_ns()
    d, _k, _e = _probe(os_version='24.04', os_pretty='Ubuntu 24.04.1 LTS',
                       collation=[['cot', '2.35', '2.39'], ['postgres', '2.35', '2.39'], ['template1', '2.39', '2.39']])
    res = ns['_dbserver_preflight'](probe=(d, '', ''))
    assert res['collation_mismatch'] == ['cot', 'postgres']
    d['collation'] = []
    assert ns['_dbserver_preflight'](probe=(d, '', ''))['collation_mismatch'] == []


def test_the_card_has_the_rebuild_button_and_it_posts_to_the_route():
    assert 'id="dbs-card-collation-btn"' in CONSOLE
    assert "fetch('/api/console/dbserver/collation',{method:'POST'" in CONSOLE
    assert 'function dbsRebuildIndexes' in CONSOLE and 'function _dbsCardCollationBtn' in CONSOLE
    assert "'collation':'database server index rebuild'" in CONSOLE
    assert "d.job==='collation'" in CONSOLE
    # the button is only shown from the preflight's list of databases
    assert 'coll=(d&&d.collation_mismatch)||[]' in CONSOLE
