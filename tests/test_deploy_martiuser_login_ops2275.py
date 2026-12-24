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
"""Single-server deploy: do not report "Database ready" when martiuser cannot log in (ops #2275).

Run fi-20261215-154151 (Ubuntu 22.04): the package install hit the console's 600 s limit,
the dpkg retry ran again, and SchemaManager logged `password authentication failed for
user "martiuser"`. The deploy still printed "Database ready" and "DEPLOYMENT COMPLETE".
The readiness check asks PostgreSQL as the postgres user (peer auth) and never uses
martiuser's password. Now the deploy logs in the way TAK Server does (TCP, martiuser, the
password from its config). One refused login gets one repair; a login that is still
refused stops the deploy.
"""

import ast
import html
import os
import pathlib
import re
import subprocess
import time
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

PW = 'S3cr3t-pw/with&amp;xml'          # as it is written in the XML
PW_RAW = 'S3cr3t-pw/with&xml'

CONF = ('<Configuration><repository enable="true"><connection '
        'url="jdbc:postgresql://127.0.0.1:5432/cot" username="martiuser" '
        'password="%s" /></repository></Configuration>')

NAMES = ('_redact_db_secret', '_tak_deploy_core_db_conn', '_tak_deploy_martiuser_login',
         '_tak_deploy_check_martiuser_login')


def _load(names, ns):
    parts = [ast.get_source_segment(APP, n) for n in ast.parse(APP).body
             if isinstance(n, (ast.FunctionDef, ast.Assign)) and (
                 getattr(n, 'name', None) in names or
                 (isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
                  and n.targets[0].id in names))]
    assert len(parts) == len(names), 'a function under test was renamed or removed'
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    return ns


class _World:
    """Fake box: config files, a psql client, and a PostgreSQL that checks martiuser's password."""

    def __init__(self, conf=None, example=None, db_password=PW_RAW, psql='/usr/bin/psql',
                 login_error=None, alter_ok=True, setup_rc=0, setup_fixes_nothing=True):
        self.files = {}
        if conf is not None:
            self.files['/opt/tak/CoreConfig.xml'] = conf
        if example is not None:
            self.files['/opt/tak/CoreConfig.example.xml'] = example
        self.db_password = db_password
        self.psql = psql
        self.login_error = login_error      # None, or a stderr text for a non-auth failure
        self.alter_ok = alter_ok
        self.setup_rc = setup_rc
        self.logins = []                    # (argv, PGPASSWORD)
        self.pg_exec_calls = []
        self.setup_calls = 0
        self.said = []
        self.sleeps = []

    def read_coreconfig(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)
        return self.files[path]

    def run(self, argv, **kw):
        pw = (kw.get('env') or {}).get('PGPASSWORD')
        self.logins.append((list(argv), pw))
        if self.login_error:
            return types.SimpleNamespace(returncode=2, stdout='', stderr=self.login_error)
        if pw == self.db_password:
            return types.SimpleNamespace(returncode=0, stdout='1\n', stderr='')
        return types.SimpleNamespace(
            returncode=2, stdout='',
            stderr='psql: error: connection to server at "127.0.0.1", port 5432 failed: '
                   'FATAL:  password authentication failed for user "martiuser"')

    def pg_exec(self, args, timeout=30, **kw):
        self.pg_exec_calls.append(args)
        sql = args[-1]
        if not self.alter_ok:
            return types.SimpleNamespace(returncode=1, stdout='', stderr='ERROR: permission denied')
        m = re.search(r'\$takdeploypw\$(.*)\$takdeploypw\$', sql)
        if m:
            self.db_password = m.group(1)
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    def setup_db(self, *a, **kw):
        self.setup_calls += 1
        return self.setup_rc

    def ns(self):
        w = self
        fake_time = types.SimpleNamespace(sleep=lambda s: w.sleeps.append(s))
        fake_sp = types.SimpleNamespace(run=w.run, TimeoutExpired=subprocess.TimeoutExpired,
                                        SubprocessError=subprocess.SubprocessError)
        ns = {
            'html': html, 're': re, 'os': os, 'time': fake_time, 'subprocess': fake_sp,
            'CORECONFIG_PATH': '/opt/tak/CoreConfig.xml',
            'CORECONFIG_EXAMPLE_PATH': '/opt/tak/CoreConfig.example.xml',
            '_read_coreconfig': w.read_coreconfig,
            '_psql_client_bin': lambda: w.psql,
            '_pg_exec': w.pg_exec,
            '_tak58_run_setup_db': w.setup_db,
        }
        return _load(NAMES, ns)

    def say(self, msg):
        self.said.append(msg)


def _gate(w):
    ns = w.ns()
    return ns['_tak_deploy_check_martiuser_login'](w.say)


# ---- _tak_deploy_core_db_conn ------------------------------------------------------------

def test_conn_reads_coreconfig_and_unescapes_password():
    w = _World(conf=CONF % PW)
    assert w.ns()['_tak_deploy_core_db_conn']() == ('127.0.0.1', 5432, 'cot', 'martiuser', PW_RAW)


def test_conn_falls_back_to_example_before_first_start():
    # Before TAK's first start only CoreConfig.example.xml exists.
    w = _World(conf=None, example=CONF % PW)
    assert w.ns()['_tak_deploy_core_db_conn']()[4] == PW_RAW


def test_conn_skips_a_config_without_a_password():
    w = _World(conf=CONF % '', example=CONF % PW)
    assert w.ns()['_tak_deploy_core_db_conn']()[4] == PW_RAW


def test_conn_no_config_gives_empty_password():
    w = _World()
    assert w.ns()['_tak_deploy_core_db_conn']()[4] == ''


# ---- the login check ---------------------------------------------------------------------

def test_login_ok_passes_without_repair():
    w = _World(conf=CONF % PW)
    assert _gate(w) is True
    assert w.pg_exec_calls == [] and w.setup_calls == 0
    assert any('can log in' in m for m in w.said)


def test_login_uses_tcp_and_password_only_in_environment():
    w = _World(conf=CONF % PW)
    _gate(w)
    argv, pw = w.logins[0]
    assert pw == PW_RAW
    assert '-h' in argv and '-U' in argv and 'martiuser' in argv
    assert all(PW_RAW not in a for a in argv), 'password must never be in argv'
    assert not any(PW_RAW in m for m in w.said), 'password must never be logged'


def test_refused_login_is_repaired_then_passes():
    # The #2275 state: the role holds a different password than the config.
    w = _World(conf=CONF % PW, db_password='old-password-from-interrupted-install')
    assert _gate(w) is True
    assert len(w.pg_exec_calls) == 1
    sql = w.pg_exec_calls[0][-1]
    assert "password_encryption = 'scram-sha-256'" in sql and 'ALTER ROLE martiuser' in sql
    assert w.setup_calls == 1
    assert w.db_password == PW_RAW
    assert any('re-set' in m for m in w.said)
    assert not any(PW_RAW in m for m in w.said)


def test_refused_login_after_repair_stops_the_deploy():
    w = _World(conf=CONF % PW, db_password='x')
    orig = w.pg_exec

    def _alter_does_nothing(args, **kw):        # ALTER "succeeds" but the login still fails
        orig(args, **kw)
        w.db_password = 'something-else'
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')
    w.pg_exec = _alter_does_nothing
    assert _gate(w) is False
    assert any('✗' in m and 'still refuses' in m for m in w.said)


def test_failed_alter_stops_the_deploy():
    w = _World(conf=CONF % PW, db_password='x', alter_ok=False)
    assert _gate(w) is False
    assert w.setup_calls == 0
    assert any('✗' in m for m in w.said)


def test_a_failed_repair_never_logs_the_password():
    """psql quotes a statement it cannot run, and the text of a timeout holds the whole command."""
    w = _World(conf=CONF % PW, db_password='x')
    w.pg_exec = lambda args, **kw: types.SimpleNamespace(
        returncode=1, stdout='', stderr='ERROR:  syntax error\nLINE 1: ' + args[-1])
    assert _gate(w) is False
    assert any('syntax error' in m for m in w.said) and PW_RAW not in ' '.join(w.said)

    w = _World(conf=CONF % PW, db_password='x')

    def _hangs(args, timeout=None, **kw):
        raise subprocess.TimeoutExpired(args, timeout)
    w.pg_exec = _hangs
    assert _gate(w) is False and w.setup_calls == 0
    assert any('TimeoutExpired' in m for m in w.said) and PW_RAW not in ' '.join(w.said)


def test_the_58_repair_redacts_too():
    fn = next(ast.get_source_segment(APP, n) for n in ast.parse(APP).body
              if getattr(n, 'name', '') == '_tak58_heal_md5_scram')
    assert fn.count("_redact_db_secret(") == 2 and "% str(e)" not in fn


def test_refused_login_for_another_user_is_not_repaired():
    conf = CONF.replace('username="martiuser"', 'username="someoneelse"') % PW
    w = _World(conf=conf, db_password='x')
    assert _gate(w) is False
    assert w.pg_exec_calls == [] and w.setup_calls == 0


def test_password_containing_the_quote_tag_is_not_repaired():
    w = _World(conf=CONF % 'ab$takdeploypw$cd', db_password='x')
    assert _gate(w) is False
    assert w.pg_exec_calls == []


def test_setup_failure_after_repair_only_warns_when_login_then_works():
    w = _World(conf=CONF % PW, db_password='x', setup_rc=3)
    assert _gate(w) is True
    assert any('exited 3' in m for m in w.said)


# ---- cannot test: warn, never stop, never claim a pass -----------------------------------

def test_no_password_is_unchecked_not_a_stop():
    w = _World()
    assert _gate(w) is True
    assert w.logins == [] and w.pg_exec_calls == []
    assert any('⚠' in m for m in w.said)
    assert not any(m.startswith('✓') for m in w.said)


def test_no_psql_client_is_unchecked_not_a_stop():
    w = _World(conf=CONF % PW, psql=None)
    assert _gate(w) is True
    assert w.logins == []
    assert not any(m.startswith('✓') for m in w.said)


def test_other_connection_error_retries_then_warns_without_stopping():
    w = _World(conf=CONF % PW,
               login_error='psql: error: connection to server failed: Connection refused')
    assert _gate(w) is True
    assert len(w.logins) == 3 and w.sleeps == [5, 5]
    assert w.pg_exec_calls == [] and w.setup_calls == 0
    assert any('Could not test' in m for m in w.said)
    assert not any(m.startswith('✓') for m in w.said)


def test_timeout_is_unchecked_not_a_stop():
    w = _World(conf=CONF % PW)

    def _boom(argv, **kw):
        raise subprocess.TimeoutExpired(argv, 30)
    ns = w.ns()
    ns['subprocess'] = types.SimpleNamespace(run=_boom, TimeoutExpired=subprocess.TimeoutExpired)
    assert ns['_tak_deploy_check_martiuser_login'](w.say) is True
    assert any('Could not test' in m for m in w.said)


# ---- wiring ------------------------------------------------------------------------------

def _ensure_local_db_src():
    for n in ast.parse(APP).body:
        if isinstance(n, ast.FunctionDef) and n.name == '_tak_deploy_ensure_local_db':
            return n
    raise AssertionError('_tak_deploy_ensure_local_db removed')


def test_every_success_return_of_ensure_local_db_goes_through_the_gate():
    fn = _ensure_local_db_src()
    rets = [r for r in ast.walk(fn) if isinstance(r, ast.Return)]
    true_rets = [r for r in rets if isinstance(r.value, ast.Constant) and r.value.value is True]
    assert not true_rets, 'a bare "return True" skips the martiuser login check'
    gated = [r for r in rets if isinstance(r.value, ast.Call)
             and getattr(r.value.func, 'id', '') == '_tak_deploy_check_martiuser_login']
    assert len(gated) >= 2, 'both "Database ready" paths must run the login check'


def test_deploy_stops_when_ensure_local_db_is_false():
    calls = [m.start() for m in re.finditer(r'_tak_deploy_ensure_local_db\(pkg', APP)
             if not APP[max(0, m.start() - 4):m.start()].endswith('def ')]
    assert calls, 'the deploy no longer calls _tak_deploy_ensure_local_db'
    seg = APP[calls[0]:calls[0] + 1500]
    assert 'FATAL' in seg and 'return' in seg
