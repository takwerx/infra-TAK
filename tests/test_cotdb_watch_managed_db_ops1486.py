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
"""Guard Dog's CoT database watcher checks the database TAK really uses (ops #1486).

Field (CORAZ, 10.4.10-alpha): TAK's database is an Azure managed PostgreSQL. The box still
had an old local PostgreSQL 15 cluster, online, that TAK does not use, holding one old
`dummy` row. tak-cotdb-watch.sh asked the LOCAL cluster, saw a row older than twice the
retention window, and emailed "TAK Server CoT retention is not deleting" every day. The
real database was healthy: its oldest row was exactly 30 days old.

The REAL _gd-tak-lib.sh and the REAL scripts run here, with their absolute paths pointed
into a sandbox. Only the programs they call are stubbed: one fake `psql` that answers by
WHERE it is pointed (`-h HOST` = the remote database, no -h = the local cluster, reached
through a fake `sudo -u postgres`), plus fake ssh, docker, ip and the alert mailer.
"""

import json
import os
import pathlib
import subprocess
import sys
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
GD = REPO / 'scripts' / 'guarddog'
LIB = (GD / '_gd-tak-lib.sh').read_text()
WATCH = (GD / 'tak-cotdb-watch.sh').read_text()
VACUUM = (GD / 'tak-auto-vacuum.sh').read_text()
REPACK = (GD / 'tak-db-repack.sh').read_text()

HOUR = 3600
DAY = 86400
GB = 1024 ** 3

MANAGED_HOST = 'coc-atak-wus3-prod-psql1.postgres.database.azure.com'
# XML-escaped in CoreConfig, plain in the environment psql gets. Every character here has
# bitten a shell script at some point.
PASSWORD_XML = 'p&amp;ss&apos;w&quot;rd $x `id`'
PASSWORD = 'p&ss\'w"rd $x `id`'


def _grep_has_pcre():
    return subprocess.run(['grep', '-oP', r'a\Kb'], input='ab', capture_output=True,
                          text=True).stdout.strip() == 'b'


pytestmark = pytest.mark.skipif(not _grep_has_pcre(),
                                reason='gd_db_host needs GNU grep -P (Linux)')

# Answers the statements the watcher sends, from a JSON model: one section for the local
# cluster, one for the remote database. Every call is logged with its argv and the
# PGPASSWORD it was given.
FAKE_PSQL = '#!%s\n' % sys.executable + r'''import json, os, re, sys
argv = sys.argv[1:]
host = argv[argv.index('-h') + 1] if '-h' in argv else ''
which = 'remote' if host else 'local'
with open(os.environ['FAKE_CALLS'], 'a') as fh:
    fh.write(json.dumps({'which': which, 'argv': argv,
                         'pgpassword': os.environ.get('PGPASSWORD'),
                         'sslmode': os.environ.get('PGSSLMODE'),
                         'sslrootcert': os.environ.get('PGSSLROOTCERT')}) + '\n')
model = json.load(open(os.environ['FAKE_MODEL']))[which]
if model.get('fail'):
    sys.stderr.write(model['fail'] + '\n')
    sys.exit(model.get('fail_rc', 2))      # real psql: 2 = the connection or login went bad
sql = argv[argv.index('-c') + 1]
rows = model['rows']
if 'pg_database_size' in sql:
    print(model['size'])
elif 'SHOW data_directory' in sql:
    print('/var/lib/postgresql/15/main')
elif 'min(cr.servertime)' in sql:
    line = int(re.search(r"interval '(\d+) seconds'", sql).group(1))
    ages = [r['age'] for r in rows if r['age'] > line and r['type'] != 'b-t-f'
            and r['uid'] not in model.get('missions', [])]
    print('SET\n%d' % (max(ages) if ages else 0))
elif 'min(servertime)' in sql:
    print('SET\n%d' % (max(r['age'] for r in rows) if rows else 0))
elif 'n_dead_tup' in sql:
    print(model.get('dead', 0))
elif 'server_version_num' in sql:
    print('15')
'''

HEALTHY = {'rows': [{'age': 2 * HOUR, 'uid': 'ANDROID-1', 'type': 'a-f-G-U-C'},
                    # the CORAZ number: the oldest row retention keeps is 30 days and 38 minutes
                    {'age': 30 * DAY + 38 * 60, 'uid': 'ANDROID-2', 'type': 'a-f-G-U-C'}],
           'size': 2260 * 1024 * 1024, 'dead': 10}
# The leftover local PostgreSQL 15: one row from 2026-06-13, far past 2 x 30 days.
STALE_LOCAL = {'rows': [{'age': 168 * DAY, 'uid': 'dummy', 'type': 'a-f-G-U-C'}],
               'size': 8 * 1024 * 1024, 'dead': 5000000}


def _remote(**kw):
    m = json.loads(json.dumps(HEALTHY))
    m.update(kw)
    return m


@pytest.fixture
def box(tmp_path):
    stubs = tmp_path / 'bin'
    stubs.mkdir()
    pgbin = tmp_path / 'pg' / '16' / 'bin'          # a versioned client, like /usr/lib/postgresql/16/bin
    pgbin.mkdir(parents=True)
    state = tmp_path / 'state'
    state.mkdir()
    (tmp_path / 'log').mkdir()
    calls = tmp_path / 'calls.log'
    other = tmp_path / 'other.log'                  # ssh / docker / alert, one line per call
    calls.write_text('')
    other.write_text('')
    mail = tmp_path / 'mail'

    (stubs / 'psql').write_text(FAKE_PSQL)
    (pgbin / 'psql').write_text(FAKE_PSQL)
    # `sudo -u postgres psql ...` is the local cluster (peer auth, no -h)
    (stubs / 'sudo').write_text('#!/bin/sh\nshift; shift\nexec "$@"\n')
    (stubs / 'id').write_text('#!/bin/sh\n[ "$*" = "-u postgres" ] && { echo 26; exit 0; }\n'
                              'exec /usr/bin/id "$@"\n')
    # `ip -o addr show` lists FAKE_LOCAL_IP when the test says this box owns an address
    (stubs / 'ip').write_text('#!/bin/sh\n[ -n "$FAKE_LOCAL_IP" ] && echo "2: eth0    inet $FAKE_LOCAL_IP/24 scope global eth0"\nexit 0\n')
    # `getent ahosts NAME` answers FAKE_RESOLVES_TO when the test says the name points somewhere
    (stubs / 'getent').write_text('#!/bin/sh\n[ -n "$FAKE_RESOLVES_TO" ] && echo "$FAKE_RESOLVES_TO      STREAM $2"\nexit 0\n')
    (stubs / 'ssh').write_text('#!/bin/sh\necho "ssh $*" >> %s\nexit 1\n' % other)
    (stubs / 'docker').write_text(
        '#!/bin/sh\n'
        'echo "docker $*" >> %s\n'
        'case "$1" in\n'
        '  inspect) [ -n "$FAKE_DB_CONTAINER" ] && { echo "$FAKE_DB_CONTAINER"; exit 0; }; exit 1 ;;\n'
        '  exec) shift; shift; shift; shift; exec "$@" ;;   # docker exec -u postgres NAME psql ...\n'
        '  *) exit 1 ;;\n'
        'esac\n' % other)
    (stubs / 'alert').write_text('#!/bin/sh\n{ echo "SUBJECT $1"; cat; } >> %s\n' % mail)
    for d in (stubs, pgbin):
        for f in d.iterdir():
            f.chmod(0o755)

    conf = tmp_path / 'guarddog.conf'
    core = tmp_path / 'CoreConfig.xml'
    policy = tmp_path / 'retention-policy.yml'
    policy.write_text('dataRetentionMap:\n  cot: 2592000\n  geochat: null\n')   # 30 days, as CORAZ
    (tmp_path / 'sid').write_text('coraz\n')

    def set_core(host, password=PASSWORD_XML, port='5432', user='martiuser', extra='', query='',
                 before=''):
        core.write_text('<Configuration>%s<connection url="jdbc:postgresql://%s:%s/cot%s" '
                        'username="%s" password="%s"%s/></Configuration>\n'
                        % (before, host, port, query, user, password, extra))
    set_core(MANAGED_HOST)

    def render(text):
        return (text
                .replace('/opt/tak-guarddog/_gd-tak-lib.sh', str(tmp_path / '_gd-tak-lib.sh'))
                .replace('/opt/tak-guarddog/guarddog.conf', str(conf))
                .replace('/opt/tak-guarddog/server_identifier', str(tmp_path / 'sid'))
                .replace('/opt/tak-guarddog/send-alert-email.sh', str(stubs / 'alert'))
                .replace('/opt/tak-guarddog/known_hosts', str(tmp_path / 'known_hosts'))
                .replace('/opt/tak/conf/retention/retention-policy.yml', str(policy))
                .replace('/opt/tak/CoreConfig.xml', str(core))
                .replace('/var/lib/takguard', str(state))
                .replace('/var/log/takguard', str(tmp_path / 'log')))
    (tmp_path / '_gd-tak-lib.sh').write_text(render(LIB))

    def run(script=WATCH, local=None, remote=None, conf_obj=None, env=None, fix=None):
        (tmp_path / 'model.json').write_text(json.dumps(
            {'local': local or STALE_LOCAL, 'remote': remote or HEALTHY}))
        conf.write_text(json.dumps(conf_obj if conf_obj is not None else {}))
        text = script
        for k, v in (fix or {}).items():
            text = text.replace(k, v)
        path = tmp_path / 'script.sh'
        path.write_text(render(text))
        e = {'PATH': '%s:%s:/usr/bin:/bin:/usr/sbin:/sbin' % (stubs, os.path.dirname(sys.executable)),
             'GD_CONF_FILE': str(conf), 'FAKE_MODEL': str(tmp_path / 'model.json'),
             'FAKE_CALLS': str(calls),
             'GD_PSQL_CANDIDATES': '%s/pg/*/bin/psql' % tmp_path}
        e.update(env or {})
        r = subprocess.run(['bash', str(path)], env=e, capture_output=True, text=True, timeout=120)
        logf = tmp_path / 'log' / 'restarts.log'
        return {'rc': r.returncode, 'out': r.stdout + r.stderr,
                'log': logf.read_text() if logf.exists() else '',
                'mail': mail.read_text() if mail.exists() else '',
                'calls': [json.loads(x) for x in calls.read_text().splitlines()],
                'other': other.read_text()}

    def age_pending(minutes):
        p = state / 'cotdb_retention_pending'
        t = time.time() - minutes * 60
        os.utime(p, (t, t))

    def look_twice(**kw):
        """The watcher alerts on the SECOND look, at least an hour after the first (ops #846)."""
        first = run(**kw)
        if (state / 'cotdb_retention_pending').exists():
            age_pending(6 * 60)
        return first, run(**kw)

    run.state, run.core, run.set_core = state, core, set_core
    run.age_pending, run.look_twice = age_pending, look_twice
    run.pgbin, run.stubs, run.tmp = pgbin, stubs, tmp_path
    return run


def _which(res, which):
    return [c for c in res['calls'] if c['which'] == which]


# ── The field case ──────────────────────────────────────────────────────────────

def test_managed_db_with_a_stale_local_cluster_gives_no_stalled_retention_mail(box):
    """PROOF TEST. CoreConfig names the managed host, a local psql exists, the local cluster
    holds a 168-day-old row, the real database is healthy. Red on base: the watcher read the
    local cluster and mailed. Green: it reads the real database and says nothing."""
    first, second = box.look_twice()
    assert first['rc'] == 0 and second['rc'] == 0, second
    assert 'retention is not deleting' not in second['mail']
    assert second['mail'] == ''
    assert not (box.state / 'cotdb_alert_sent.retention').exists()
    assert not (box.state / 'cotdb_retention_pending').exists()


def test_managed_db_never_queries_the_local_cluster(box):
    res = box()
    assert res['rc'] == 0, res
    assert _which(res, 'local') == []              # not for size, not for age, not for free space
    assert _which(res, 'remote')                   # it did look at the real database


def test_managed_db_is_read_with_the_credentials_tak_uses(box):
    res = box()
    remote = _which(res, 'remote')
    assert remote, res
    for c in remote:
        a = c['argv']
        assert a[a.index('-h') + 1] == MANAGED_HOST
        assert a[a.index('-p') + 1] == '5432'
        assert a[a.index('-U') + 1] == 'martiuser'
        assert a[a.index('-d') + 1] == 'cot'
        assert '-X' in a                           # never read root's ~/.psqlrc
        assert c['pgpassword'] == PASSWORD         # XML-unescaped, byte for byte


def test_tls_follows_what_tak_is_told_on_the_connection(box):
    """infra-TAK pins verify-full on a split box (TAK Server Config Guide, Appendix D). The
    read must be at least as strict as TAK's own link."""
    box.set_core(MANAGED_HOST, extra=' sslEnabled="true" sslMode="verify-full" '
                                     'sslRootCert="/opt/tak/certs/files/takdb-root.crt"')
    res = box()
    remote = _which(res, 'remote')
    assert remote, res
    for c in remote:
        assert c['sslmode'] == 'verify-full'
        assert c['sslrootcert'] == '/opt/tak/certs/files/takdb-root.crt'


def test_without_tls_settings_the_read_still_requires_tls(box):
    # Azure / RDS CoreConfig often has none. A root-run job must not send a database password
    # in the clear across a network, and every managed provider insists on TLS anyway.
    res = box()
    remote = _which(res, 'remote')
    assert remote, res
    for c in remote:
        assert c['sslmode'] == 'require' and c['sslrootcert'] is None


def test_odd_tls_values_in_coreconfig_are_not_passed_on(box):
    box.set_core(MANAGED_HOST, extra=' sslMode="bogus; reboot" sslRootCert="/x y;z"')
    res = box()
    remote = _which(res, 'remote')
    assert remote, res
    for c in remote:
        assert c['sslmode'] == 'require' and c['sslrootcert'] is None


def test_tls_settings_in_the_jdbc_url_are_honoured_too(box):
    # Azure / RDS operators often write TLS into the URL: ...?sslmode=verify-ca&sslrootcert=...
    box.set_core(MANAGED_HOST, query='?sslmode=verify-ca&amp;sslrootcert=/opt/tak/certs/files/azure-root.crt')
    res = box()
    remote = _which(res, 'remote')
    assert remote, res
    for c in remote:
        assert c['sslmode'] == 'verify-ca'
        assert c['sslrootcert'] == '/opt/tak/certs/files/azure-root.crt'
        assert c['argv'][c['argv'].index('-d') + 1] == 'cot'      # the query string is not part of the database name


def test_a_quote_or_angle_bracket_inside_the_password_is_read_whole(box):
    box.set_core(MANAGED_HOST, password="a'b>c&amp;d")
    res = box()
    remote = _which(res, 'remote')
    assert remote, res
    assert all(c['pgpassword'] == "a'b>c&d" for c in remote)


def test_a_commented_out_old_connection_is_ignored(box):
    box.set_core(MANAGED_HOST, before='<!-- <connection url="jdbc:postgresql://old.example:5432/cot" '
                                      'username="old" password="oldpw"/> -->')
    res = box()
    remote = _which(res, 'remote')
    assert remote, res
    for c in remote:
        assert c['argv'][c['argv'].index('-h') + 1] == MANAGED_HOST
        assert c['pgpassword'] == PASSWORD


def test_odd_characters_in_the_host_do_not_reach_the_log(box):
    box.set_core('a\\cb' + MANAGED_HOST)
    res = box(remote=_remote(fail='could not translate host name'))
    assert res['mail'] == ''
    assert 'a\\cb' not in res['log'] and 'could not read' in res['log']


def test_password_never_reaches_argv_logs_or_output(box):
    res = box()
    for c in res['calls']:
        assert not any(PASSWORD in a or 'p&amp;ss' in a for a in c['argv'])
    for text in (res['log'], res['out'], res['mail']):
        assert PASSWORD not in text and 'p&amp;ss' not in text


def test_a_real_stall_on_the_managed_database_still_mails_once_confirmed(box):
    """The fix must not just mute the watcher: a 70-day-old position row on the REAL
    database (past 2 x 30 days) is a real stall and is still reported."""
    stalled = _remote(rows=HEALTHY['rows'] + [{'age': 70 * DAY, 'uid': 'ANDROID-9', 'type': 'a-f-G-U-C'}])
    first, second = box.look_twice(remote=stalled)
    assert 'retention is not deleting' not in first['mail']
    assert 'CoT retention is not deleting' in second['mail']
    assert 'should have deleted: 70 days old' in second['mail']
    # advice fits a managed database: the console refuses Run Retention Now there
    assert MANAGED_HOST in second['mail']
    assert 'Run Retention Now' not in second['mail']
    assert _which(second, 'local') == []


def test_size_alert_measures_the_real_database_not_the_local_one(box):
    big = _remote(size=30 * GB)
    res = box(remote=big, local=dict(STALE_LOCAL, size=8 * 1024 * 1024))
    assert 'CoT Database Size Alert (WARNING)' in res['mail']
    assert 'using 30GB' in res['mail']
    assert MANAGED_HOST in res['mail']


def test_free_space_is_not_judged_from_this_boxes_disk(box):
    # The database disk is the provider's. Condition A used to df whatever local path
    # `SHOW data_directory` named on the leftover cluster.
    (box.state / 'cotdb_alert_sent.freespace').write_text('')
    res = box()
    assert not (box.state / 'cotdb_alert_sent.freespace').exists()
    assert 'disk space' not in res['mail']
    assert not [c for c in res['calls'] if 'SHOW data_directory' in ' '.join(c['argv'])]


def test_old_false_alert_latch_is_cleared_once_the_real_database_reads_healthy(box):
    # CORAZ already has this file from the false alerts.
    (box.state / 'cotdb_alert_sent.retention').write_text('')
    box()
    assert not (box.state / 'cotdb_alert_sent.retention').exists()


# ── Reading the real database fails: stay silent, say so once a day ────────────

def test_unreadable_managed_db_sends_no_mail_and_logs_it_once(box):
    down = _remote(fail='psql: error: connection to server failed: FATAL: password authentication failed')
    r1 = box(remote=down)
    assert r1['rc'] == 0, r1
    assert r1['mail'] == ''                        # not even the stale local row speaks
    assert _which(r1, 'local') == []
    assert MANAGED_HOST in r1['log'] and 'could not read' in r1['log']
    # psql itself exits 2 when the login fails. The first version of the fix read that as
    # "CoreConfig has no credentials" (found on a real server, ops #1486 box test).
    assert 'could not connect or log in' in r1['log']
    assert 'no usable database host or password' not in r1['log']
    n = r1['log'].count('could not read')
    r2 = box(remote=down)
    assert r2['log'].count('could not read') == n  # once a day, not every run
    assert r2['mail'] == ''


@pytest.mark.parametrize('rc, reason', [(124, 'timed out'), (1, 'psql failed (exit 1)')])
def test_other_read_failures_are_named_as_what_they_are(box, rc, reason):
    res = box(remote=_remote(fail='boom', fail_rc=rc))
    assert res['mail'] == ''
    assert reason in res['log']
    assert 'no usable database host or password' not in res['log']


def test_unreadable_managed_db_never_leaks_the_password_into_the_log(box):
    res = box(remote=_remote(fail='FATAL: password authentication failed for user "martiuser"'))
    assert PASSWORD not in res['log'] and PASSWORD not in res['out']


def test_no_usable_psql_client_is_silent_and_says_why(box):
    # Debian's pg_wrapper with no versioned client behind it is not a client.
    (box.pgbin / 'psql').unlink()
    (box.stubs / 'psql').unlink()
    res = box()
    assert res['rc'] == 0, res
    assert res['mail'] == ''
    assert res['calls'] == []
    assert 'no PostgreSQL client' in res['log']


def test_missing_password_is_silent_and_says_why(box):
    box.set_core(MANAGED_HOST, password='')
    res = box()
    assert res['rc'] == 0, res
    assert res['mail'] == '' and res['calls'] == []
    assert 'could not read' in res['log']
    assert 'no usable database host or password' in res['log']


# ── What must not change ───────────────────────────────────────────────────────

def test_local_database_is_still_read_locally(box):
    box.set_core('127.0.0.1')
    first, second = box.look_twice()
    assert 'CoT retention is not deleting' in second['mail']       # the 168-day row IS the database here
    assert _which(second, 'remote') == []
    assert _which(second, 'local')


def test_two_server_over_ssh_still_goes_over_ssh(box, tmp_path):
    key = tmp_path / 'infratak_serverone'
    key.write_text('key')
    res = box(conf_obj={'two_server': True, 'db_host': '10.9.8.7'},
              fix={'SSH_KEY_PLACEHOLDER': str(key), 'SSH_USER_PLACEHOLDER': 'takwerx'})
    assert 'ssh -i %s' % key in res['other']
    assert '10.9.8.7' in res['other']
    assert res['calls'] == []                      # neither the local cluster nor a TCP read


def test_container_tak_with_a_running_db_container_is_not_managed(box):
    # Container TAK: CoreConfig names a docker alias the host cannot resolve, so it LOOKS
    # remote. A running database container is the database (same order as gd_db_running).
    box.set_core('tak-database')
    res = box(conf_obj={'tak_mode': 'container'}, env={'FAKE_DB_CONTAINER': 'true'})
    assert res['rc'] == 0, res
    assert _which(res, 'remote') == []
    assert _which(res, 'local')


def test_container_tak_with_a_stopped_db_container_is_not_managed_either(box):
    box.set_core('tak-database')
    res = box(conf_obj={'tak_mode': 'container'}, env={'FAKE_DB_CONTAINER': 'false'})
    assert _which(res, 'remote') == []


def test_container_tak_on_an_external_managed_db_is_managed(box):
    box.set_core(MANAGED_HOST)
    res = box(conf_obj={'tak_mode': 'container'})   # no db container on this box
    assert _which(res, 'remote') and _which(res, 'local') == []


def test_a_name_that_resolves_to_this_box_is_this_box_not_a_managed_database(box):
    # A local database named by the box's own FQDN or a CNAME: auto-vacuum must still run on it.
    box.set_core('tak.example.org')
    env = {'FAKE_RESOLVES_TO': '10.1.2.3', 'FAKE_LOCAL_IP': '10.1.2.3'}
    res = box(script=VACUUM, env=env, fix={'DB_HOST_PLACEHOLDER': '', 'SSH_KEY_PLACEHOLDER': '/nonexistent',
                                          'SSH_USER_PLACEHOLDER': 'root'})
    local_calls = len(_which(res, 'local'))
    assert local_calls and 'dead tuples found' in res['log']
    # control: the same name pointing at a machine this box does not own IS managed
    res = box(script=VACUUM, env={'FAKE_RESOLVES_TO': '10.9.9.9', 'FAKE_LOCAL_IP': '10.1.2.3'},
              fix={'DB_HOST_PLACEHOLDER': '', 'SSH_KEY_PLACEHOLDER': '/nonexistent', 'SSH_USER_PLACEHOLDER': 'root'})
    assert len(_which(res, 'local')) == local_calls          # no new call on the local cluster
    assert 'nothing was checked or vacuumed' in res['log']


def test_older_lib_without_the_new_functions_keeps_todays_behaviour(box):
    # An update writes the scripts one by one: a new watcher can run next to the old lib.
    lib = box.tmp / '_gd-tak-lib.sh'
    text = lib.read_text()
    cut = text.find('# ops #1486')         # the new section is the LAST thing in the lib
    lib.write_text(text[:cut] if cut > 0 else text)
    res = box(local=dict(STALE_LOCAL), remote=HEALTHY)
    assert res['rc'] == 0, res
    assert 'command not found' not in res['out']


# ── The same fallback in the maintenance scripts ───────────────────────────────

def test_auto_vacuum_stands_down_on_a_managed_database(box):
    res = box(script=VACUUM, fix={'DB_HOST_PLACEHOLDER': '', 'SSH_KEY_PLACEHOLDER': '/nonexistent',
                                 'SSH_USER_PLACEHOLDER': 'root'})
    assert res['rc'] == 0, res
    assert _which(res, 'local') == []              # no VACUUM ANALYZE on the leftover cluster
    assert 'Auto-VACUUM' in res['log'] and MANAGED_HOST in res['log']
    assert 'skipped' in res['log']


def test_db_repack_stands_down_on_a_managed_database(box):
    res = box(script=REPACK, fix={'DB_HOST_PLACEHOLDER': '', 'SSH_KEY_PLACEHOLDER': '/nonexistent',
                                 'SSH_USER_PLACEHOLDER': 'root'})
    assert res['rc'] == 0, res
    assert _which(res, 'local') == []              # no pg_repack on the leftover cluster
    assert 'DB-REPACK' in res['log'] and MANAGED_HOST in res['log']


def test_auto_vacuum_still_vacuums_a_local_database(box):
    box.set_core('127.0.0.1')
    res = box(script=VACUUM, fix={'DB_HOST_PLACEHOLDER': '', 'SSH_KEY_PLACEHOLDER': '/nonexistent',
                                 'SSH_USER_PLACEHOLDER': 'root'})
    assert _which(res, 'local')
    assert 'dead tuples found' in res['log']


@pytest.mark.parametrize('name', ['_gd-tak-lib.sh', 'tak-cotdb-watch.sh', 'tak-auto-vacuum.sh',
                                  'tak-db-repack.sh'])
def test_scripts_parse(name):
    r = subprocess.run(['bash', '-n', str(GD / name)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
