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
"""The plaintext database rule is removed only on real proof, and a URL option is kept (ops #2980).

Retrofit check: the real function is cut out of app.py and its real SQL runs on SQLite tables
that stand in for pg_stat_activity and pg_stat_ssl.

JDBC URL: the three real CoreConfig blocks of the external-database deploy run in order against
a fake CoreConfig.xml, with TAK Server's own write-back on shutdown between them.
"""

import os
import pathlib
import re
import sqlite3
import textwrap
import types
import xml.etree.ElementTree as ET

import pytest

import app_ns

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

CORE = '10.0.0.4'
JDBC = 'PostgreSQL JDBC Driver'


class _Any:
    """bool_or / bool_and as PostgreSQL prints them after ::text."""
    pick = any

    def __init__(self):
        self.seen = []

    def step(self, v):
        self.seen.append(bool(v))

    def finalize(self):
        return ('true' if type(self).pick(self.seen) else 'false') if self.seen else None


class _All(_Any):
    pick = all


def _sql(sessions, cmd):
    sql = re.search(r'-tAc "(.*)"$', cmd, re.S).group(1).replace('::text', '')
    db = sqlite3.connect(':memory:')
    db.create_aggregate('bool_or', 1, _Any)
    db.create_aggregate('bool_and', 1, _All)
    db.execute('create table pg_stat_activity(pid, usename, client_addr, application_name)')
    db.execute('create table pg_stat_ssl(pid, ssl)')
    for pid, (addr, app, ssl) in enumerate(sessions, 1):
        db.execute('insert into pg_stat_activity values (?, ?, ?, ?)', (pid, 'martiuser', addr, app))
        db.execute('insert into pg_stat_ssl values (?, ?)', (pid, ssl))
    out = db.execute(sql).fetchone()[0]
    return '' if out is None else str(out)


# ---- the retrofit check -----------------------------------------------------------------------

PLAIN_CC = '<connection url="jdbc:postgresql://10.0.0.5:5432/cot" username="martiuser"/>'


def _retrofit(sessions, seen_as=CORE):
    box = types.SimpleNamespace(removed=0, restarts=0, state='', cc=PLAIN_CC, sql=[], link_failed=[])

    def ssh_probe(s1, cmd, timeout=30):
        if 'echo SSH_OK' in cmd:
            return True, 'SSH_OK'
        if 'SSH_CLIENT' in cmd:
            return True, f'SRC={seen_as}'
        if 'pg_stat_ssl' in cmd:
            box.sql.append(cmd)
            return True, _sql(sessions, cmd)
        return True, ''

    def enable_tls(s1, core_ip, db_password=None, remove_plaintext=False):
        box.removed += 1 if remove_plaintext else 0
        return True, ['DB TLS: ok'], 'PEM'

    def run(cmd, *a, **kw):
        if 'restart' in cmd:
            box.restarts += 1
        return types.SimpleNamespace(returncode=0, stdout='active\n', stderr='')

    def state(value=None):
        if value is not None:
            box.state = str(value)
        return box.state

    cfg = {'mode': 'two_server', 'server_one': {'host': '10.0.0.5'}, 'database': {'password': 'pw'}}
    stubs = {
        'print': lambda *a, **k: None,
        'time': types.SimpleNamespace(sleep=lambda s: None),
        'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True)),
        'subprocess': types.SimpleNamespace(run=run), '_sudo_wrap': lambda a: a,
        'load_settings': lambda: {}, 'save_settings': lambda s: None,
        '_get_tak_deployment_config': lambda s: cfg, '_split_db_tls_state': state,
        '_resolve_core_ip': lambda s, c: CORE, '_ssh_probe': ssh_probe,
        '_enable_server_one_db_tls': enable_tls,
        '_read_priv': lambda p: box.cc, '_write_priv': lambda p, c: setattr(box, 'cc', c),
        '_coreconfig_db_tls_converge': lambda cc, s=None: cc.replace('"/>', '" sslEnabled="true"/>'),
        '_ensure_db_tls_rootcert': lambda s=None: 'ok',
        '_split_db_link_failed': box.link_failed.append,
    }
    ns = app_ns.load('_migrate_split_db_tls_run', **stubs)
    box.result = ns['_migrate_split_db_tls_run'](settle_s=0)
    return box


def test_a_console_psql_session_does_not_stand_in_for_tak():
    box = _retrofit([(CORE, JDBC, 0), (CORE, 'psql', 1)])
    assert box.removed == 0, 'the plaintext rule was removed while TAK Server was plain'
    assert box.result == 'rolled-back' and box.state == 'attempts:1'


def test_a_psql_session_alone_is_not_proof():
    box = _retrofit([(CORE, 'psql', 1)])
    assert box.removed == 0, 'the plaintext rule was removed with TAK Server not connected'
    assert box.result == 'rolled-back'


def test_another_tls_program_with_tak_not_connected_is_not_proof():
    box = _retrofit([(CORE, 'reporting-tool', 1)])
    assert box.removed == 0
    assert box.result == 'rolled-back'


def test_a_tls_session_from_another_machine_is_not_proof():
    box = _retrofit([(CORE, JDBC, 0), ('10.9.9.9', JDBC, 1)])
    assert box.removed == 0, 'a session from another address removed the rule TAK Server uses'
    assert box.result == 'rolled-back'


def test_tak_on_tls_beside_a_plain_program_keeps_the_rule_and_is_not_restarted_again():
    box = _retrofit([(CORE, JDBC, 1), (CORE, '', 0)])
    assert box.removed == 0, 'the other program would have lost its database'
    assert box.restarts == 1, 'only the restart that turns TLS on: no roll back'
    assert 'sslEnabled="true"' in box.cc, 'TAK Server works on TLS, so TLS stays on'
    assert box.result == 'retry' and box.state == ''


def test_the_rule_is_removed_when_every_tak_session_from_the_core_uses_tls():
    box = _retrofit([(CORE, JDBC, 1), (CORE, JDBC, 1), (CORE, 'psql', 0), ('10.9.9.9', '', 0)])
    assert box.removed == 1 and box.result == 'done'
    assert box.state.startswith('enabled'), box.state


def test_the_address_server_one_sees_counts_as_the_core():
    # Behind NAT or on a shared LAN, Server One sees another address than the configured one.
    box = _retrofit([('192.168.1.4', JDBC, 1)], seen_as='192.168.1.4')
    assert box.removed == 1 and box.result == 'done'


def test_a_plain_tak_server_is_still_rolled_back():
    box = _retrofit([(CORE, JDBC, 0)])
    assert box.removed == 0 and box.result == 'rolled-back'
    assert box.cc == PLAIN_CC
    assert box.link_failed == ['10.0.0.5']


# ---- the external database URL ----------------------------------------------------------------

HOST = 'db.example.rds.amazonaws.com'


def _between(start, end):
    a = APP.index(start)
    return textwrap.dedent(APP[a:APP.index(end, a)])


def _cc(url):
    return (f'<Configuration><repository><connection url="{url}" username="martiuser" '
            'password="old"/></repository></Configuration>')


def _namespace(cfg, box):
    def write(path, text):
        box['cc'] = text

    return app_ns.load(**{
        'config': cfg, 'log_step': lambda *a: None,
        'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True)),
        # The file is 640 tak:tak: a plain `cat` by the non-root console gets nothing.
        'subprocess': types.SimpleNamespace(
            run=lambda *a, **k: types.SimpleNamespace(returncode=1, stdout='')),
        '_read_coreconfig': lambda *a: box['cc'], '_read_priv': lambda p: box['cc'],
        '_write_priv': write, '_coreconfig_db_tls_converge': lambda cc, s=None: cc,
        'CORECONFIG_EXAMPLE_PATH': '/x', '_tak_coreconfig_give_to_tak': lambda: None,
    })


def _deploy(start_url):
    """Run the deploy's three CoreConfig blocks. Returns (url after each block, final text)."""
    box = {'cc': _cc(start_url)}
    cfg = {'external_db': True, 'tak_deploy_cfg': {'external_db': {
        'host': HOST, 'port': 5432, 'username': 'takadmin', 'password': 'pw1'}}}

    ns = _namespace(cfg, box)

    urls = []

    def url():
        return ET.fromstring(box['cc']).find('repository/connection').get('url')

    exec(_between('        # For external_db: patch CoreConfig JDBC URL NOW',
                  '        # ops #1824:'), ns)
    urls.append(url())
    exec(_between('        import re\n        _needs_jdbc_patch',
                  '        # ops #2254: Step 7 wiped'), ns)
    urls.append(url())
    # TAK Server writes its own config back when it stops (measured on Azure, 2026-09-19).
    box['cc'] = _cc('jdbc:postgresql://127.0.0.1:5432/cot')
    exec(_between('        # For external_db: re-assert the JDBC target now that TAK is STOPPED.',
                  '        # For external_db: run SchemaManager explicitly'), ns)
    urls.append(url())
    return urls, box['cc']


@pytest.mark.parametrize('start_host', [HOST, '127.0.0.1'])
def test_a_deploy_keeps_the_url_option_the_operator_added(start_host):
    urls, _ = _deploy(f'jdbc:postgresql://{start_host}:5432/cot?sslmode=require')
    assert urls == [f'jdbc:postgresql://{HOST}:5432/cot?sslmode=require'] * 3


def test_two_url_options_stay_in_xml_form():
    urls, text = _deploy('jdbc:postgresql://127.0.0.1:5432/cot?sslmode=verify-full&amp;connectTimeout=10')
    assert urls[-1] == f'jdbc:postgresql://{HOST}:5432/cot?sslmode=verify-full&connectTimeout=10'
    assert '&amp;connectTimeout=10' in text


def test_a_url_with_no_option_gets_none():
    urls, _ = _deploy('jdbc:postgresql://127.0.0.1:5432/cot')
    assert urls == [f'jdbc:postgresql://{HOST}:5432/cot'] * 3


def test_a_second_deploy_does_not_empty_a_config_the_console_cannot_read_directly():
    _, text = _deploy(f'jdbc:postgresql://{HOST}:5432/cot')
    assert ET.fromstring(text).find('repository/connection').get('password') == 'pw1'


def _two_server_deploy(start_url):
    """A two-server deploy runs one of the three blocks: the one that checks the JDBC target."""
    box = {'cc': _cc(start_url)}
    cfg = {'two_server': True, 'tak_deploy_cfg': {
        'server_one': {'host': '10.0.0.5'}, 'database': {'port': 5432, 'password': 'pw1'}}}
    ns = _namespace(cfg, box)
    ns['_edb_jdbc_opts'] = ''
    exec(_between('        import re\n        _needs_jdbc_patch',
                  '        # ops #2254: Step 7 wiped'), ns)
    return box['cc']


def test_a_second_two_server_deploy_does_not_empty_the_config():
    before = _cc('jdbc:postgresql://10.0.0.5:5432/cot?sslmode=require')
    assert _two_server_deploy('jdbc:postgresql://10.0.0.5:5432/cot?sslmode=require') == before


def test_a_two_server_deploy_points_a_local_url_at_server_one_and_keeps_its_option():
    text = _two_server_deploy('jdbc:postgresql://127.0.0.1:5432/cot?sslmode=require')
    conn = ET.fromstring(text).find('repository/connection')
    assert conn.get('url') == 'jdbc:postgresql://10.0.0.5:5432/cot?sslmode=require'
    assert conn.get('password') == 'pw1'


def test_no_console_path_replaces_the_whole_jdbc_url():
    # The two-server upgrade restore and the database move rewrite the URL too.
    assert not re.findall(r"sub\(r'jdbc:postgresql://\[\^", APP)
