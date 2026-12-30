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
"""ops #1660 — a database password never rides on a remote command line.

The console runs commands on Server One (the host that holds the TAK database) and on a
remote CloudTAK host through `_ssh_probe`. The command text is the argument list of the
login shell on that host, so every local account there reads it with `ps`. These pin:

  1. the martiuser password check hands the password over on stdin (this check also runs
     each time the Guard Dog page asks for the "DB Auth" status);
  2. the database move's restore script does the same, for as long as pg_restore runs;
  3. the TLS step's SCRAM re-hash sends its ALTER USER statement on stdin;
  4. TAK's SchemaManager gets `-password` from `@/dev/stdin`;
  5. the postgis password sync on a remote CloudTAK host keeps `$PW` out of docker's argv;
  6. `_ssh_probe` never returns Python's exception text (for a timeout that is the whole
     command), and its "no output" line is built from the target, not cut from the command.

Helpers are cut out of app.py and run here (app.py cannot be imported in a test). `ssh`,
`sudo`, `psql`, `pg_restore`, `java` and `docker` are stub commands that record their argv,
their environment and their stdin; the stub `ssh` runs the command text with `bash -c`,
which is what sshd does on the far side.
"""

import ast
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import textwrap

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

MARKER = 'Zq7MARKERpw1660xK'
REMOTE = {'host': '10.9.9.9', 'ssh_user': 'root', 'ssh_port': 22}
# Every character that broke a quoted command line somewhere, plus the shapes `read` and
# a shell could mangle: a leading dash, a leading #, a backslash, a command substitution.
ODD_PASSWORDS = [
    """p w'x"y$z\\q""",
    '#starts-with-hash',
    '-n',
    'back\\slash\\n',
    '$(touch pwned)`touch pwned2`',
    'x&lt;y&amp;z<>',
    'a  b   c',
    '*?[a-z]~',
]


def _fn(name):
    # A top-level function, or (ops #1664) a top-level `NAME = ...` constant it reads.
    node = next(n for n in TREE.body
                if (isinstance(n, ast.FunctionDef) and n.name == name)
                or (isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets)))
    return ast.get_source_segment(APP, node)


def _load(*names, **extra):
    """Cut the named top-level functions out of app.py. A name the file does not have is
    left out, so a test fails on what it checks, not on the loader."""
    ns = {'os': os, 'subprocess': subprocess, 'shutil': shutil, 'shlex': shlex, 're': re,
          '_validate_ssh_target': lambda host, user, port: (True, '')}
    ns.update(extra)
    for n in names:
        try:
            exec(compile(_fn(n), f'app.py:{n}', 'exec'), ns)
        except StopIteration:
            pass
    return ns


def _stub(folder, name, body):
    p = folder / name
    p.write_text('#!/bin/bash\n' + textwrap.dedent(body))
    p.chmod(0o755)
    return p


@pytest.fixture
def box(tmp_path, monkeypatch):
    """A fake far side: stub commands first on PATH, one record folder."""
    bin_dir = tmp_path / 'bin'
    rec = tmp_path / 'rec'
    bin_dir.mkdir()
    rec.mkdir()
    monkeypatch.setenv('PATH', f'{bin_dir}{os.pathsep}{os.environ["PATH"]}')
    monkeypatch.setenv('REC', str(rec))
    # sshd runs the command text as `<login shell> -c <text>`.
    _stub(bin_dir, 'ssh', '''
        printf '%s\\n' "$@" >> "$REC/ssh.argv"
        exec bash -c "${@: -1}"
    ''')
    # `sudo -u postgres <cmd>`: record, then run the command.
    _stub(bin_dir, 'sudo', '''
        printf '%s\\n' "$@" >> "$REC/sudo.argv"
        [ "$1" = "-u" ] && shift 2
        exec "$@"
    ''')
    # psql: record argv and PGPASSWORD; over TCP also record what `ps` shows right now for
    # the commands of this run (the far shell's own line holds `select 1` too); with no -c,
    # record stdin (a statement piped in). Prints 1, or $PSQL_SAYS.
    _stub(bin_dir, 'psql', '''
        n=$(ls "$REC" | grep -c '^psql\\.argv') || true
        printf '%s\\n' "$@" > "$REC/psql.argv.$n"
        printf '%s' "${PGPASSWORD-<unset>}" > "$REC/psql.pgpassword.$n"
        case " $* " in *" -h "*) { ps -eo args 2>/dev/null || ps ax -o args; } | grep -i -e 'select 1' -e pg_stat_activity > "$REC/ps.$n" ;; esac
        case " $* " in *" -c "*|*" -tAc "*|*" -qc "*) : ;; *) cat > "$REC/psql.stdin.$n" ;; esac
        [ -n "${PSQL_SLEEP-}" ] && sleep "$PSQL_SLEEP"
        if [ -n "${PSQL_SAYS-}" ]; then echo "$PSQL_SAYS" >&2; exit 2; fi
        echo 1
    ''')
    _stub(bin_dir, 'pg_restore', '''
        printf '%s\\n' "$@" > "$REC/pg_restore.argv"
        cat > "$REC/pg_restore.stdin"
        echo "pg_restore: done"
    ''')
    return tmp_path


def _records(box, pattern):
    return [p.read_text() for p in sorted((box / 'rec').glob(pattern))]


def _everything_on_a_command_line(box):
    """All argv the stubs saw, and every `ps` listing taken while psql ran."""
    return '\n'.join(_records(box, '*.argv*') + _records(box, 'ps.*'))


def _verify_ns(**extra):
    return _load('_ssh_probe_error_text', '_ssh_probe', '_verify_server_one_db_password', **extra)


# ══ 1. the password check ═══════════════════════════════════════════════════════════

def test_password_check_keeps_the_password_off_the_remote_command_line(box):
    ns = _verify_ns()
    ok, msg = ns['_verify_server_one_db_password'](REMOTE, MARKER, db_port=5432)
    assert (ok, msg) == (True, 'DB auth verified on Server One')
    seen = _everything_on_a_command_line(box)
    assert 'select 1' in seen                    # the listing really holds this run
    assert MARKER not in seen
    assert _records(box, 'psql.pgpassword.*') == [MARKER]     # and psql still got it


@pytest.mark.parametrize('pw', ODD_PASSWORDS)
def test_password_check_hands_an_odd_password_over_unchanged(box, pw):
    ns = _verify_ns()
    ok, _ = ns['_verify_server_one_db_password'](REMOTE, pw)
    assert ok
    assert _records(box, 'psql.pgpassword.*') == [pw]
    assert not (box / 'pwned').exists() and not (pathlib.Path.cwd() / 'pwned').exists()


def test_password_check_still_says_a_wrong_password_was_refused(box, monkeypatch):
    monkeypatch.setenv('PSQL_SAYS', 'psql: error: connection to server at "127.0.0.1", port 5432 '
                                    'failed: FATAL:  password authentication failed for user "martiuser"')
    ns = _verify_ns()
    ok, msg = ns['_verify_server_one_db_password'](REMOTE, MARKER)
    assert ok is False
    assert msg == 'DB password rejected by PostgreSQL on Server One (password authentication failed)'
    assert MARKER not in msg


def test_password_check_names_the_other_failures_as_before(box, monkeypatch):
    ns = _verify_ns()
    monkeypatch.setenv('PSQL_SAYS', 'psql: error: FATAL:  no pg_hba.conf entry for host "127.0.0.1"')
    assert 'pg_hba.conf on Server One has no entry' in ns['_verify_server_one_db_password'](REMOTE, MARKER)[1]
    monkeypatch.setenv('PSQL_SAYS', 'psql: error: FATAL:  database "cot" does not exist')
    assert 'DB or role missing on Server One' in ns['_verify_server_one_db_password'](REMOTE, MARKER)[1]
    assert ns['_verify_server_one_db_password'](REMOTE, '   ') == (False, 'empty DB password')


def test_password_check_says_so_when_stdin_never_arrives(box):
    # A transport that does not pass stdin through must read as that, not as a bad password.
    _stub(box / 'bin', 'ssh', 'exec bash -c "${@: -1}" </dev/null\n')
    ns = _verify_ns()
    ok, msg = ns['_verify_server_one_db_password'](REMOTE, MARKER)
    assert ok is False and 'did not reach the check on Server One' in msg
    assert _records(box, 'psql.argv.*') == []                # psql was never asked


def test_password_check_refuses_a_password_with_a_line_break(box):
    ns = _verify_ns()
    ok, msg = ns['_verify_server_one_db_password'](REMOTE, 'one\ntwo')
    assert ok is False and 'line break' in msg
    assert _records(box, 'ssh.argv') == []


@pytest.mark.parametrize('target', [REMOTE, {'host': '127.0.0.1'}])
def test_a_password_check_that_times_out_returns_no_password(box, monkeypatch, target):
    # Server One at 127.0.0.1 is the console host itself: there Python's timeout text began
    # "Command 'if ! command -v psql ...PGPASSWORD=<password>", inside the 200 characters
    # the check returns to the deploy log.
    monkeypatch.setenv('PSQL_SLEEP', '6')
    ns = _verify_ns()
    real = ns['_ssh_probe']
    ns['_ssh_probe'] = lambda cfg, cmd, timeout=15, **kw: real(cfg, cmd, timeout=1, **kw)
    ok, msg = ns['_verify_server_one_db_password'](target, MARKER)
    assert ok is False
    assert MARKER not in msg
    assert msg == 'SSH command timed out after 1 seconds'


# ══ 2. _ssh_probe itself ════════════════════════════════════════════════════════════

@pytest.mark.parametrize('target', [REMOTE, {'host': 'localhost'}])
def test_ssh_probe_timeout_text_never_holds_the_command(box, target):
    ns = _load('_ssh_probe_error_text', '_ssh_probe')
    ok, out = ns['_ssh_probe'](target, f'sleep 6; echo {MARKER}', timeout=1)
    assert (ok, out) == (False, 'SSH command timed out after 1 seconds')


def test_ssh_probe_error_text_is_fixed_for_every_exception():
    f = _load('_ssh_probe_error_text')['_ssh_probe_error_text']
    cmd = ['ssh', 'root@h', f'PGPASSWORD={MARKER} psql']
    assert f(subprocess.TimeoutExpired(cmd, 15), 15) == 'SSH command timed out after 15 seconds'
    assert f(FileNotFoundError(2, 'No such file or directory', 'ssh'), 15) == \
        'FileNotFoundError: No such file or directory'
    assert f(ValueError(f'embedded null byte in {MARKER}'), 15) == 'ValueError'
    src = _fn('_ssh_probe')
    assert 'str(e)' not in src
    assert src.count('_ssh_probe_error_text(e, timeout)') == 2      # this box, and over SSH


def test_ssh_probe_no_output_line_is_built_from_the_target(box):
    _stub(box / 'bin', 'ssh', 'exit 3\n')
    ns = _load('_ssh_probe_error_text', '_ssh_probe')
    cfg = dict(REMOTE, ssh_user='takadmin', ssh_port=2222)
    ok, out = ns['_ssh_probe'](cfg, f'PGPASSWORD={MARKER} psql')
    assert (ok, out) == (False, 'exit 3, no output. cmd: ssh -p 2222 takadmin@10.9.9.9 <cmd>')
    assert 'ssh_cmd[:' not in _fn('_ssh_probe')            # no slice of the command list


def test_ssh_probe_passes_stdin_on_this_box_and_over_ssh(box):
    ns = _load('_ssh_probe_error_text', '_ssh_probe')
    for target in (REMOTE, {'host': '127.0.0.1'}):
        assert ns['_ssh_probe'](target, 'IFS= read -r X; echo "got:$X"', stdin_data=MARKER + '\n') == \
            (True, 'got:' + MARKER)
    assert MARKER not in '\n'.join(_records(box, 'ssh.argv'))
    # No stdin_data: nothing is passed to subprocess, the call is what it always was.
    assert ns['_ssh_probe'](REMOTE, 'echo plain') == (True, 'plain')


# ══ 3. the database move's restore ══════════════════════════════════════════════════

RESTORE_HELPERS = ('_COT_FINGERPRINT_SQL', '_cot_fingerprint_sh', '_two_server_restore_sh')


@pytest.mark.parametrize('pw', [MARKER] + ODD_PASSWORDS)
def test_restore_script_reads_the_password_from_stdin(box, pw):
    script = _load(*RESTORE_HELPERS)['_two_server_restore_sh'](
        '/tmp/cot_migrate_infra_tak.dump', 5432, 'martiuser', 'cot')
    ns = _load('_ssh_probe_error_text', '_ssh_probe')
    ok, out = ns['_ssh_probe'](REMOTE, script, timeout=30, stdin_data=pw + '\n')
    assert ok and out.splitlines()[-1] == 'RESTORE_OK', out
    seen = _everything_on_a_command_line(box)
    assert 'pg_stat_activity' in seen and 'select 1' in seen
    if pw == MARKER:                 # an odd one like `-n` is in the script text by chance
        assert pw not in seen
    # Only the martiuser check over TCP gets the password. The `postgres` commands do not,
    # and pg_restore finds nothing left on stdin.
    argvs, pws = _records(box, 'psql.argv.*'), _records(box, 'psql.pgpassword.*')
    assert len(argvs) == 5           # ops #1664 added the count of the new database
    for argv, got in zip(argvs, pws):
        assert got == (pw if '-h\n127.0.0.1' in argv else '<unset>'), argv
    assert (box / 'rec' / 'pg_restore.stdin').read_text() == ''
    # ops #1664: pg_restore runs as postgres and keeps the dump's owners (PostGIS needs it).
    assert '--role' not in (box / 'rec' / 'pg_restore.argv').read_text()


def test_restore_script_says_fail_when_the_password_is_wrong(box, monkeypatch):
    monkeypatch.setenv('PSQL_SAYS', 'psql: error: FATAL:  password authentication failed')
    script = _load(*RESTORE_HELPERS)['_two_server_restore_sh']('/tmp/x.dump', 5432, 'martiuser', 'cot')
    ns = _load('_ssh_probe_error_text', '_ssh_probe')
    _, out = ns['_ssh_probe'](REMOTE, script, timeout=30, stdin_data=MARKER + '\n')
    assert out.splitlines()[-1] == 'RESTORE_FAIL'
    assert MARKER not in out


def test_database_move_sends_the_password_on_stdin():
    src = _fn('run_takserver_two_server_db_migrate')
    assert 'PGPASSWORD=' not in src and 'shlex.quote(db_pass)' not in src
    assert "_ssh_probe(new_s1_cfg, restore_script, timeout=7200, stdin_data=db_pass + '\\n')" in src
    # A password that cannot be one line of stdin stops the move before TAK is stopped.
    assert src.index('line break') < src.index("['systemctl', 'stop', 'takserver']") < src.index('_two_server_restore_sh(')


# ══ 4. the TLS step's SCRAM re-hash ═════════════════════════════════════════════════

def test_scram_rehash_sends_its_statement_on_stdin():
    calls = []

    def ssh(cfg, cmd, timeout=15, stdin_data=None):
        calls.append((cmd, stdin_data))
        if 'sudo cat "$DATA/infratak-db.crt"' in cmd:
            return True, '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'
        return True, 'SRC=10.0.0.9\nCERT_EXISTS\nSSL=on\nREHASHED'

    ns = _load('_redact_db_secret', '_server_one_core_ips', '_enable_server_one_db_tls', _ssh_probe=ssh,
               _valid_core_ip=lambda ip: True, _split_db_link_encrypted=lambda *a: None)
    pw = MARKER + "'q"
    ok, log, pem = ns['_enable_server_one_db_tls']({'host': '10.9.9.9'}, '10.0.0.8', db_password=pw)
    assert ok, log
    assert 'DB TLS: martiuser re-hashed to SCRAM.' in log
    assert all(MARKER not in cmd for cmd, _ in calls)
    sent = [(cmd, data) for cmd, data in calls if data is not None]
    assert sent == [('sudo -u postgres psql -q -v ON_ERROR_STOP=1 && echo REHASHED',
                     "ALTER USER martiuser WITH PASSWORD '" + MARKER + "''q';\n")]


def test_scram_rehash_command_stops_on_a_failed_statement(box, monkeypatch):
    # psql reading stdin exits 0 after a failed statement unless ON_ERROR_STOP is set, and
    # REHASHED must not be printed then. The stub stands in for a psql that failed.
    monkeypatch.setenv('PSQL_SAYS', "ERROR:  syntax error\nLINE 1: ALTER USER martiuser WITH PASSWORD 'x'")
    ns = _load('_ssh_probe_error_text', '_ssh_probe')
    ok, out = ns['_ssh_probe'](REMOTE, 'sudo -u postgres psql -q -v ON_ERROR_STOP=1 && echo REHASHED',
                               stdin_data="ALTER USER martiuser WITH PASSWORD 'x';\n")
    assert ok is False and 'REHASHED' not in out
    assert _records(box, 'psql.stdin.*') == ["ALTER USER martiuser WITH PASSWORD 'x';\n"]


# ══ 5. TAK's SchemaManager (Rocky/RHEL split) ═══════════════════════════════════════

def test_schema_manager_reads_the_password_from_stdin(box):
    cmd, stdin = _load('_schema_manager_upgrade_sh')['_schema_manager_upgrade_sh'](5432, MARKER, tail=8)
    assert MARKER not in cmd
    assert stdin == '-password\n' + MARKER + '\n'
    # Run it against a stand-in jar folder; `java` records its argv and reads its @file.
    utils = box / 'db-utils'
    utils.mkdir()
    (utils / 'SchemaManager.jar').write_text('')
    _stub(box / 'bin', 'java', '''
        printf '%s\\n' "$@" > "$REC/java.argv"
        for a in "$@"; do case "$a" in @*) cat "${a#@}" > "$REC/java.atfile" ;; esac; done
        echo "Successfully applied 93 updates"
    ''')
    ns = _load('_ssh_probe_error_text', '_ssh_probe')
    ok, out = ns['_ssh_probe'](REMOTE, cmd.replace('/opt/tak/db-utils', str(utils)), stdin_data=stdin)
    assert ok and 'Successfully applied' in out
    argv = (box / 'rec' / 'java.argv').read_text().split('\n')
    assert argv[:6] == ['-jar', 'SchemaManager.jar', '-url', 'jdbc:postgresql://127.0.0.1:5432/cot',
                        '-user', 'martiuser']
    assert argv[6:8] == ['@/dev/stdin', 'upgrade']
    assert MARKER not in _everything_on_a_command_line(box)
    assert (box / 'rec' / 'java.atfile').read_text() == '-password\n' + MARKER + '\n'


@pytest.mark.parametrize('pw', ['#starts-with-hash', 'has space', 'tab\there'])
def test_schema_manager_keeps_the_argument_for_a_password_an_at_file_cannot_carry(pw):
    # JCommander drops a `#` line and trims each line of an @file. Such a password would
    # arrive changed, and a schema that is not built is worse than a moment in `ps`.
    cmd, stdin = _load('_schema_manager_upgrade_sh')['_schema_manager_upgrade_sh'](5432, pw)
    assert stdin is None
    assert f'-password {shlex.quote(pw)} upgrade' in cmd and '@/dev/stdin' not in cmd


def test_both_schema_manager_calls_use_the_helper():
    assert APP.count('-password {shlex.quote(') == 1                 # the helper's fallback
    for fn, tail in (('_setup_server_one_rhel', 8), ('_tak_s1_schema_step', 12)):
        try:
            src = _fn(fn)
        except StopIteration:
            continue
        if 'SchemaManager' in src:
            assert f'_schema_manager_upgrade_sh(db_port, db_password, tail={tail})' in src
    assert APP.count('= _schema_manager_upgrade_sh(db_port, db_password, tail=') == 2
    assert APP.count('stdin_data=schema_stdin') == 2


# ══ 6. postgis password sync on a remote CloudTAK host ══════════════════════════════

def test_remote_postgis_password_sync_keeps_the_password_out_of_docker_argv(box, monkeypatch):
    sent = []
    ns = _load('_cloudtak_sync_postgis_password',
               _ssh_probe=lambda cfg, cmd, timeout=15, **kw: sent.append(cmd) or (True, 'SYNCED'))
    assert ns['_cloudtak_sync_postgis_password'](remote_cfg=REMOTE) is True
    script = sent[0]

    home = box / 'home'
    (home / 'CloudTAK').mkdir(parents=True)
    (home / 'CloudTAK' / '.env').write_text(f'API_URL=x\nPOSTGRES_PASSWORD={MARKER}\n')
    monkeypatch.setenv('HOME', str(home))
    # docker: `ps` names the container; `exec -i ... psql` records the piped statement;
    # `exec -i ... sh -c <text>` runs the text, as the container's shell does.
    _stub(box / 'bin', 'docker', '''
        n=$(ls "$REC" | grep -c '^docker\\.argv') || true
        printf '%s\\n' "$@" > "$REC/docker.argv.$n"
        [ "$1" = "ps" ] && { echo c0ffee; exit 0; }
        if [ "$2" = "-i" ] && [ "$4" = "psql" ]; then cat > "$REC/docker.alter.stdin"; exit 0; fi
        if [ "$2" = "-i" ] && [ "$4" = "sh" ]; then exec bash -c "$6"; fi
        exit 0
    ''')
    _stub(box / 'bin', 'hostname', 'echo 172.18.0.2\n')
    r = subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=60)
    assert r.stdout.strip().splitlines()[-1] == 'SYNCED', r.stdout + r.stderr
    seen = _everything_on_a_command_line(box)
    assert 'c0ffee' in seen and 'SELECT 1' in seen
    assert MARKER not in seen
    assert (box / 'rec' / 'docker.alter.stdin').read_text() == \
        f"ALTER USER docker WITH PASSWORD '{MARKER}';\n"
    assert _records(box, 'psql.pgpassword.*') == [MARKER]


def test_remote_postgis_password_sync_refuses_a_value_with_a_quote(box, monkeypatch):
    """The statement goes to psql on stdin, so a quote in the value must stop the script before
    anything is sent (the local branch refuses the same value)."""
    sent, logs = [], []
    ns = _load('_cloudtak_sync_postgis_password',
               _ssh_probe=lambda cfg, cmd, timeout=15, **kw: sent.append(cmd) or (True, 'UNSAFE'))
    assert ns['_cloudtak_sync_postgis_password'](remote_cfg=REMOTE, plog=logs.append) is False
    assert any('quote character' in l for l in logs) and MARKER not in ''.join(logs)
    script = sent[0]

    home = box / 'home'
    (home / 'CloudTAK').mkdir(parents=True)
    (home / 'CloudTAK' / '.env').write_text(f"POSTGRES_PASSWORD={MARKER}'x\n")
    monkeypatch.setenv('HOME', str(home))
    _stub(box / 'bin', 'docker', '''
        n=$(ls "$REC" | grep -c '^docker\\.argv') || true
        printf '%s\\n' "$@" > "$REC/docker.argv.$n"
        [ "$1" = "ps" ] && { echo c0ffee; exit 0; }
        if [ "$2" = "-i" ] && [ "$4" = "psql" ]; then cat > "$REC/docker.alter.stdin"; exit 0; fi
        exit 0
    ''')
    _stub(box / 'bin', 'hostname', 'echo 172.18.0.2\n')
    for shell in ('bash', 'sh'):
        r = subprocess.run([shell, '-c', script], capture_output=True, text=True, timeout=60)
        assert r.stdout.strip().splitlines()[-1] == 'UNSAFE', r.stdout + r.stderr
    assert not (box / 'rec' / 'docker.alter.stdin').exists()
    assert all(a.splitlines()[0] == 'ps' for a in _records(box, 'docker.argv.*'))
    assert MARKER not in _everything_on_a_command_line(box)


# ══ 7. the shape does not come back ═════════════════════════════════════════════════

def _code_lines():
    files = [REPO / 'app.py'] + sorted((REPO / 'modules').glob('*.py')) + sorted((REPO / 'broker').glob('*.py'))
    for f in files:
        for i, line in enumerate(f.read_text(encoding='utf-8').split('\n'), 1):
            if not line.lstrip().startswith('#'):
                yield f'{f.name}:{i}', line


# A password VALUE joined into command text: `PGPASSWORD={pw}`, `PGPASSWORD=' + pw`,
# `PGPASSWORD=%s`, or `docker exec -e PGPASSWORD=<value>`. Naming a variable the far shell
# already holds (`PGPASSWORD="$DB_PASSWORD" psql` inside a container) is not this shape,
# and neither is `dict(os.environ, PGPASSWORD=pw)`, which is an environment, not a text.
_VALUE_IN_TEXT = re.compile(r'''PGPASSWORD=(\{|%s|['"]\s*\+)|-e\s+PGPASSWORD=''')


def test_no_command_text_is_built_with_a_pgpassword_value():
    bad = [(where, line.strip()[:120]) for where, line in _code_lines() if _VALUE_IN_TEXT.search(line)]
    assert bad == [], bad


def test_the_shape_check_sees_the_lines_it_is_for():
    for line in ('''f"ERR=$(PGPASSWORD={pw_q} psql -h 127.0.0.1"''',
                 '''f'if PGPASSWORD={pw_q} psql -h 127.0.0.1 -p {int(db_port)}' ''',
                 '''"if docker exec -e PGPASSWORD=\\"$PW\\" \\"$CID\\" sh -c"''',
                 '''cmd = 'PGPASSWORD=' + shlex.quote(pw) + ' psql' ''',
                 '''cmd = "PGPASSWORD=%s psql" % pw'''):
        assert _VALUE_IN_TEXT.search(line), line
    for line in ('''env = dict(os.environ, PGPASSWORD=db_pass)''',
                 ''''IFS= read -r PGPASSWORD; export PGPASSWORD; ' ''',
                 ''''PGPASSWORD="$DB_PASSWORD" psql -h 127.0.0.1 -U authentik ' ''',
                 '''f'if PGPASSWORD="$_ITK_DBPW" psql -h 127.0.0.1' '''):
        assert not _VALUE_IN_TEXT.search(line), line
