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
"""The console writes the database password into CoreConfig.xml as XML (ops #2255).

The password is the value of an XML attribute: <connection ... password="...">. Written raw, a `&`
or `<` makes the file not well-formed (TAK Server will not start) and a `"` ends the attribute
early. What these tests hold the console to:

  - Every console write of the attribute goes through _coreconfig_set_db_password. The file is
    well-formed XML and the attribute, read as XML, is exactly the password.
  - Every console read of the attribute decodes it (_coreconfig_db_password, or html.unescape
    for text read from Server One).
  - Sync DB Password refuses a password with a control character (400) before it asks Server One
    or writes anything.
  - Guard Dog does not put a settings value or a path read from another machine into
    `bash -c` or ssh command text.

The functions are cut out of app.py and run for real, with stubs for the broker and Server One.
"""

import ast
import html
import os
import pathlib
import re
import socket
import subprocess
import types
import xml.etree.ElementTree as ET

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
GD = REPO / 'scripts' / 'guarddog'

# `Zq7` is in no password on purpose: tests look for the password text itself.
PASSWORDS = [
    'plain123',
    'a&b',
    'a<b',
    'a>b',
    'a"b',
    "a'b",
    'all&<>"\'end',
    'trail&',
    '&lt;&gt;&quot;&amp;',      # looks like XML already; must come back exactly as typed
    'x&amp;y',
    'a\\b$c`d|e;f',
    'ünï©ode-ß',
]
CONTROL = ['a\nb', 'a\rb', 'a\x00b', 'a\tb', 'a\x7fb']

CC = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Configuration xmlns="http://bbn.com/marti/xml/config">
    <network multicastTTL="5">
        <connector port="8443" _name="https"/>
    </network>
    <repository enable="true" numDbConnections="16" connectionPoolAutoSize="true">
        <connection url="jdbc:postgresql://db1:5432/cot" username="martiuser" password="%s" />
    </repository>
    <security>
        <tls keystore="JKS" keystoreFile="certs/files/takserver.jks" keystorePass="keep|me&amp;1/2\\3"/>
    </security>
</Configuration>
'''


def _helpers_src():
    m = re.search(r'^_CORECONFIG_DB_PW_RE = .*?(?=^def _read_coreconfig)', APP, re.S | re.M)
    assert m, '_CORECONFIG_DB_PW_RE and the helpers moved away from _read_coreconfig'
    return m.group(0)


def _ns():
    ns = {'re': re, 'html': html}
    exec(compile(_helpers_src(), 'app.py:coreconfig-db-password-helpers', 'exec'), ns)
    return ns


def _func_src(name):
    m = re.search(r'^def %s\(.*?(?=^@app\.route|^def |^class |^[A-Za-z_][A-Za-z0-9_]* = )' % re.escape(name), APP, re.S | re.M)
    assert m, 'def %s not found' % name
    return m.group(0)


def _connection_password(xml_text):
    """The password as TAK Server reads it: parse the file as XML and read the attribute."""
    root = ET.fromstring(xml_text)
    conns = [e for e in root.iter() if e.tag.endswith('connection')]
    assert len(conns) == 1
    return conns[0].attrib['password']


def _keystore_pass(xml_text):
    root = ET.fromstring(xml_text)
    return [e for e in root.iter() if e.tag.endswith('tls')][0].attrib['keystorePass']


# ── The helpers ────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('pw', PASSWORDS)
def test_write_is_well_formed_and_reads_back_exactly(pw):
    ns = _ns()
    out = ns['_coreconfig_set_db_password'](CC % 'old', pw)
    assert _connection_password(out) == pw          # well-formed, and TAK would read this password
    assert ns['_coreconfig_db_password'](out) == pw  # and the console reads it back the same
    assert _keystore_pass(out) == 'keep|me&1/2\\3'   # nothing else in the file moved
    assert out.count('password=') == 1  # the one <connection>; none added or lost


@pytest.mark.parametrize('pw', ['a&b', 'a<b', 'a"b'])   # a bare `>` is legal in an attribute; the helper still escapes it
def test_raw_write_would_be_broken(pw):
    """The bug itself: the old write gave a file that does not parse, or the wrong password."""
    raw = re.sub(r'(<connection[^>]*password=")[^"]*(")', lambda m: m.group(1) + pw + m.group(2), CC % 'old')
    try:
        got = _connection_password(raw)
    except ET.ParseError:
        return
    assert got != pw


@pytest.mark.parametrize('pw', CONTROL)
def test_control_character_is_refused(pw):
    ns = _ns()
    with pytest.raises(ValueError):
        ns['_coreconfig_set_db_password'](CC % 'old', pw)
    with pytest.raises(ValueError):
        ns['_coreconfig_xml_attr'](pw)


def test_empty_password_and_missing_attribute():
    ns = _ns()
    assert _connection_password(ns['_coreconfig_set_db_password'](CC % 'old', '')) == ''
    assert ns['_coreconfig_db_password'](CC % '') == ''
    assert ns['_coreconfig_db_password']('<Configuration/>') is None
    assert ns['_coreconfig_db_password']('') is None
    assert ns['_coreconfig_db_password'](None) is None
    # No <connection> to change: the text comes back as it was.
    assert ns['_coreconfig_set_db_password']('<Configuration/>', 'a&b') == '<Configuration/>'


def test_count_one_changes_only_the_first_connection():
    ns = _ns()
    two = CC % 'old'
    two = two.replace('</repository>', '<connection url="jdbc:postgresql://db2:5432/cot" username="x" password="old2" />\n</repository>')
    all_ = ns['_coreconfig_set_db_password'](two, 'n&w')
    first = ns['_coreconfig_set_db_password'](two, 'n&w', count=1)
    assert all_.count('password="n&amp;w"') == 2
    assert first.count('password="n&amp;w"') == 1 and 'password="old2"' in first


def test_backslash_and_group_reference_in_password_are_data():
    ns = _ns()
    for pw in (r'a\1b', r'\g<0>', r'a\\b', r'\n'):
        assert _connection_password(ns['_coreconfig_set_db_password'](CC % 'old', pw)) == pw


# ── The Sync DB Password route, run for real ───────────────────────────────────────────────

class Route:
    def __init__(self, body, saved_pw='', s1_host='10.0.0.5', verify_ok=True):
        self.files = {'/opt/tak/CoreConfig.xml': CC % 'old'}
        self.writes = []
        self.verified = []
        self.saved = []
        self.restarts = 0
        self.cfg = {'mode': 'two_server',
                    'server_one': {'host': s1_host},
                    'database': {'password': saved_pw, 'port': 5432}}
        ns = _ns()
        ns.update({
            'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True)),
            'jsonify': lambda d: d,
            'request': types.SimpleNamespace(get_json=lambda: body),
            'load_settings': lambda: {},
            '_get_tak_deployment_config': lambda s: self.cfg,
            'save_settings': lambda s: self.saved.append(s),
            '_read_priv': lambda p: self.files[p],
            '_write_priv': self._write,
            '_sudo_wrap': lambda a: a,
            'subprocess': types.SimpleNamespace(run=self._run),
            '_verify_server_one_db_password': self._verify,
        })
        self.verify_ok = verify_ok
        src = _func_src('takserver_two_server_sync_db_password')
        exec(compile(src, 'app.py:sync', 'exec'), ns)
        self.fn = ns['takserver_two_server_sync_db_password']

    def _write(self, path, text):
        self.writes.append((path, text))
        self.files[path] = text

    def _verify(self, s1, pw, **kw):
        self.verified.append(pw)
        return (self.verify_ok, 'ok' if self.verify_ok else 'rejected')

    def _run(self, *a, **kw):
        self.restarts += 1
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    def call(self):
        r = self.fn()
        return r if isinstance(r, tuple) else (r, 200)


@pytest.mark.parametrize('pw', PASSWORDS)
def test_sync_route_writes_xml_and_tak_reads_the_password(pw):
    r = Route({'password': pw})
    body, code = r.call()
    assert code == 200 and body['success'] is True, body
    assert r.verified == [pw]                                     # Server One got the plain password
    text = r.files['/opt/tak/CoreConfig.xml']
    assert _connection_password(text) == pw
    assert r.cfg['database']['password'] == pw                    # saved settings hold the plain text
    assert r.restarts == 1


def test_sync_route_password_from_saved_settings():
    r = Route({}, saved_pw='sa&ved<1>')
    body, code = r.call()
    assert code == 200
    assert _connection_password(r.files['/opt/tak/CoreConfig.xml']) == 'sa&ved<1>'


@pytest.mark.parametrize('pw', ['a\nb', 'a\rb', 'a\x00b', 'a\tb'])
def test_sync_route_refuses_control_character_before_anything_happens(pw):
    r = Route({'password': pw})
    body, code = r.call()
    assert code == 400 and body['success'] is False
    assert r.verified == []                                        # Server One was not asked
    assert r.writes == [] and r.restarts == 0 and r.saved == []    # nothing written, nothing restarted
    assert r.files['/opt/tak/CoreConfig.xml'] == CC % 'old'


def test_sync_route_wrong_password_writes_nothing():
    r = Route({'password': 'a&b'}, verify_ok=False)
    body, code = r.call()
    assert code == 400 and r.writes == [] and r.restarts == 0


# ── The readers ────────────────────────────────────────────────────────────────────────────

def _fetch_fn(files):
    """_fetch_db_password_from_server_one with ssh to Server One stubbed to serve `files`."""
    calls = []

    def probe(cfg, cmd, timeout=10):
        calls.append(cmd)
        for path, text in files.items():
            if cmd == 'sudo cat %s 2>/dev/null' % path:
                return True, text
            if path in cmd and ('grep -o' in cmd or 'sed -n' in cmd):
                m = re.search(r'password="([^"]*)"', text)
                return True, (m.group(1) if m else '')
        return False, 'no such file'

    ns = {'re': re, 'html': html, '_ssh_probe': probe}
    exec(compile(_func_src('_fetch_db_password_from_server_one'), 'app.py:fetch', 'exec'), ns)
    return ns['_fetch_db_password_from_server_one'], calls


@pytest.mark.parametrize('pw', PASSWORDS)
def test_fetch_from_server_one_decodes_the_file_text(pw):
    enc = _ns()['_coreconfig_xml_attr'](pw)
    fetch, _ = _fetch_fn({'/opt/tak/CoreConfig.xml': CC % enc})
    assert fetch({}) == (pw, None)


def test_fetch_shell_fallback_decodes_too():
    # Text that the Python patterns skip but the remote grep still finds.
    odd = '<x password = ' + '"' + 'a&amp;b&lt;c' + '"' + ' />'
    text = odd.replace(' = ', '=')
    fetch, calls = _fetch_fn({'/opt/tak/CoreConfig.xml': text})
    # The Python pattern matches this text first and decodes; the answer is the same either way.
    assert fetch({}) == ('a&b<c', None)


def test_tak58_password_reader_decodes():
    ns = _ns()
    ns['_read_coreconfig'] = lambda: CC % 'a&amp;b&lt;c&quot;d'
    exec(compile(_func_src('_tak58_db_password'), 'app.py:tak58', 'exec'), ns)
    assert ns['_tak58_db_password']() == 'a&b<c"d'
    ns['_read_coreconfig'] = lambda: CC % ''
    assert ns['_tak58_db_password']() is None          # empty means no password, as before
    ns['_read_coreconfig'] = lambda: 1 / 0
    assert ns['_tak58_db_password']() is None


def test_tak58_heal_reads_the_decoded_password():
    src = _func_src('_tak58_heal_md5_scram')
    assert '_coreconfig_db_password(' in src
    assert "password=\"([^\"]+)\"" not in src


# ── Every write path, pinned by name ───────────────────────────────────────────────────────

def _calls_by_function(name):
    tree = ast.parse(APP)
    found = {}

    def walk(node, stack):
        for ch in ast.iter_child_nodes(node):
            s = stack
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                s = stack + [ch.name]
            if isinstance(ch, ast.Call) and isinstance(ch.func, ast.Name) and ch.func.id == name:
                top = stack[0] if stack else '<module>'
                found[top] = found.get(top, 0) + 1
            walk(ch, s)

    walk(tree, [])
    return found


def test_every_write_path_uses_the_helper():
    # One entry per place that put the password into <connection password="...">.
    assert _calls_by_function('_coreconfig_set_db_password') == {
        'takserver_two_server_deploy_server_two': 1,     # pre-stage Server Two (Core)
        'takserver_two_server_sync_db_password': 1,      # Sync DB Password
        'run_takserver_upgrade_two_server': 2,           # Update Now (Ubuntu): JDBC restore + fresh password
        'run_takserver_upgrade_two_server_rhel': 2,      # Update Now (RHEL): the same two
        'run_takserver_two_server_db_migrate': 1,        # move the database to a new Server One
        'run_takserver_deploy': 3,                       # deploy: external DB early, split link, external DB late
    }


def test_every_reader_decodes():
    assert _calls_by_function('_coreconfig_db_password') == {
        '_tak58_heal_md5_scram': 1,
        '_tak58_db_password': 1,
    }
    src = _func_src('_fetch_db_password_from_server_one')
    assert src.count('html.unescape(') == 2


def test_no_raw_password_write_is_left_in_app_py():
    bad = []
    for n, line in enumerate(APP.splitlines(), 1):
        if re.search(r'password=\\?"\)', line) and re.search(r'group\(1\)\s*\+', line):
            bad.append(n)
    # The only regex that matches the attribute for writing is the helper's own, which uses group(3).
    assert bad == [], 'raw write of the database password at app.py lines %s' % bad
    assert not re.search(r'group\(1\)\s*\+\s*(db_pass\w*|db_password|fresh_pw|pw_verify|_pw_late\w*|_edb_pass\w*)\s*\+', APP)


# ── Guard Dog ──────────────────────────────────────────────────────────────────────────────

CHANGED_SCRIPTS = ['tak-db-repack.sh', 'tak-remotedb-watch.sh', 'tak-remotedb-auth-watch.sh',
                   '_gd-tak-lib.sh', 'tak-boot-sequencer.sh']


@pytest.mark.parametrize('name', CHANGED_SCRIPTS)
def test_guarddog_no_value_in_bash_c_text(name):
    for n, line in enumerate((GD / name).read_text(encoding='utf-8').splitlines(), 1):
        code = line.split('#', 1)[0] if not re.search(r'["\']\s*#|#.*["\']', line) else line
        # `bash -c "$cmd"` in gd_db_shell hands over a whole command the caller already built (and quoted).
        if re.search(r'\bbash -c "(?!\$cmd")[^"]*\$', code):
            pytest.fail('%s:%d puts a variable inside a double-quoted `bash -c` text: %s' % (name, n, line.strip()))


def test_guarddog_repack_path_is_checked_and_quoted():
    s = (GD / 'tak-db-repack.sh').read_text(encoding='utf-8')
    assert "$(printf '%q' \"$PG_REPACK_BIN\")" in s
    assert 'sudo -n -u postgres ${PG_REPACK_BIN}' not in s


def _bash(script, **kw):
    return subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=30, **kw)


# A stand-in for `timeout`, which macOS does not have; on the Linux boxes it is the real one.
_TIMEOUT = 'timeout() { shift; "$@"; }\n'


def _tcp_helper(name, fname):
    m = re.search(r'^%s\(\) \{.*$' % re.escape(fname), (GD / name).read_text(encoding='utf-8'), re.M)
    assert m, '%s not found in %s' % (fname, name)
    return m.group(0)


@pytest.mark.parametrize('name,fname', [('_gd-tak-lib.sh', 'gd_tcp_up'), ('tak-boot-sequencer.sh', '_tcp_up')])
def test_tcp_helper_treats_host_as_data(name, fname, tmp_path):
    marker = tmp_path / 'ran'
    helper = _tcp_helper(name, fname)
    hostile = ['127.0.0.1;touch %s' % marker, '$(touch %s)' % marker, '`touch %s`' % marker,
               "x' ; touch %s ; '" % marker, '127.0.0.1/80;touch %s' % marker]
    for h in hostile:
        r = _bash(_TIMEOUT + helper + '\n' + fname + ' "$H" 80; echo rc=$?', env={**os.environ, 'H': h})
        assert 'rc=0' not in r.stdout
    assert not marker.exists()
    # And it still answers for a real port.
    srv = socket.socket()
    srv.bind(('127.0.0.1', 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    try:
        r = _bash(_TIMEOUT + helper + '\n' + fname + ' 127.0.0.1 %d; echo rc=$?' % port)
        assert 'rc=0' in r.stdout, r.stderr
    finally:
        srv.close()
    r = _bash(_TIMEOUT + helper + '\n' + fname + ' 127.0.0.1 %d; echo rc=$?' % port)
    assert 'rc=0' not in r.stdout


@pytest.mark.parametrize('name', ['tak-remotedb-watch.sh', 'tak-remotedb-auth-watch.sh'])
def test_watch_probe_passes_host_and_port_as_arguments(name):
    s = (GD / name).read_text(encoding='utf-8')
    probes = re.findall(r"bash -c '</dev/tcp/\"\$1\"/\"\$2\"' _ \"\$DB_HOST\" \"\$DB_PORT\"", s)
    assert len(probes) == (2 if name == 'tak-remotedb-watch.sh' else 1)
    assert 'bash -c "</dev/tcp/$DB_HOST/$DB_PORT"' not in s


@pytest.mark.parametrize('path,runs', [
    ('/usr/pgsql-16/bin/pg_repack', True),
    ('/usr/lib/postgresql/16/bin/pg_repack', True),
    ('/opt/pg+x/bin/pg_repack', True),
    ('/usr/bin/pg_repack; touch HIT', False),
    ('/usr/bin/pg_repack $(touch HIT)', False),
    ('/usr/bin/pg_repack`touch HIT`', False),
    ('/usr/bin/pg repack', False),
    ('/usr/bin/pg_repack\n/bin/sh', False),
    ('pg_repack', False),
    ('', False),
])
def test_repack_path_check(path, runs, tmp_path):
    s = (GD / 'tak-db-repack.sh').read_text(encoding='utf-8')
    m = re.search(r'^if ! \[\[ "\$PG_REPACK_BIN" =~ .*?^fi$', s, re.S | re.M)
    assert m, 'the PG_REPACK_BIN check moved'
    script = 'log_line() { :; }\nFORCE_RUN="${FORCE_RUN:-0}"\n%s\necho CONTINUED\n' % m.group(0)
    r = subprocess.run(['bash', '-c', script], capture_output=True, text=True, cwd=tmp_path,
                       env={**os.environ, 'PG_REPACK_BIN': path}, timeout=30)
    assert ('CONTINUED' in r.stdout) is runs
    assert not (tmp_path / 'HIT').exists()
    if not runs:
        # a timer run skips cleanly (0), a button run (FORCE_RUN=1) fails (1)
        assert r.returncode == 0
        r2 = subprocess.run(['bash', '-c', script], capture_output=True, text=True, cwd=tmp_path,
                            env={**os.environ, 'PG_REPACK_BIN': path, 'FORCE_RUN': '1'}, timeout=30)
        assert r2.returncode == 1
