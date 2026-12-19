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
"""Guard Dog's two-server database password repair writes the password as data (ops #2208).

tak-remotedb-auth-watch.sh runs on the main server of a two-server install. When the martiuser
login fails and Server One (the database server) has another password that logs in, it puts that
password into /opt/tak/CoreConfig.xml and restarts TAK Server.

What these tests hold it to:
  - Whatever characters the password has, CoreConfig.xml ends with exactly that password (as
    TAK Server reads it: the attribute is XML), nothing else in the file changes, and the step
    makes no other file.
  - The password never shows on a command line.
  - CoreConfig.xml stays the same file (owner, mode and labels stay with it).
  - A password with a control character is not tested and not written; the operator gets one
    email, not one every two minutes.
  - No change of password, or no answer from Server One: no write and no restart.

The REAL script runs here in a sandbox: ssh (Server One), timeout, sleep, systemctl and the mail
script are stubs; everything else is the real tool.
"""

import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_remotedb_blip_ops488 import AUTH, _alerts, _log, _run, _sandbox  # noqa: E402

OLD = 'old-Wrong-1'
TAG = 'Zq7'            # in every test password, so a search for the password finds only it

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

# Server One: the ssh stub answers the three things the script asks it.
SSH = r'''#!/bin/bash
case "$*" in
  *__mgmt_ok__*) echo __mgmt_ok__ ;;
  *PGPASSWORD*)
    IFS= read -r pw     # the password comes on stdin, never in the command text
    printf '%s\n' "$pw" >> "@DIR@/tried"
    if [ "$pw" = "$(cat "@DIR@/db_accepts")" ]; then
      echo 1
    else
      echo 'psql: error: connection to server at "127.0.0.1", port 5432 failed: FATAL:  password authentication failed for user "martiuser"'
    fi ;;
  *"sudo cat /opt/tak/CoreConfig.example.xml"*) cat "@DIR@/server_one.xml" 2>/dev/null ;;
esac
exit 0
'''

# sudo: systemctl is only recorded. Every other command is recorded (its whole command line)
# and then really run.
SUDO = r'''#!/bin/bash
if [ "$1" = systemctl ]; then echo "$*" >> "@DIR@/sudo.log"; exit 0; fi
printf '%s\n' "$*" >> "@DIR@/sudo.argv"
exec "$@"
'''


def _xml_text(value):
    return value.replace('&', '&amp;').replace('<', '&lt;').replace('"', '&quot;')


def _password_in(path):
    """The database password as an XML reader (TAK Server) gets it from the file."""
    found = [e.get('password') for e in ET.parse(str(path)).iter() if e.tag.endswith('}connection')]
    assert len(found) == 1, found
    return found[0]


def _without_password(text):
    return re.sub(r'(<connection[^>]*password=")[^"]*(")', r'\1@\2', text)


@pytest.fixture
def box(tmp_path):
    stubs, sp = _sandbox(tmp_path, AUTH, SSH)
    (stubs / 'sudo').write_text(SUDO.replace('@DIR@', str(tmp_path)))
    if not os.path.exists('/usr/bin/python3'):       # the sandbox PATH is the stubs and the system folders
        (stubs / 'python3').write_text('#!/bin/sh\nexec "%s" "$@"\n' % sys.executable)
        (stubs / 'python3').chmod(0o755)
    cc = tmp_path / 'CoreConfig.xml'
    cc.write_text(CC % OLD, encoding='utf-8')
    (tmp_path / 'tcp').write_text('up')

    class Box:
        dir = tmp_path
        core_config = cc
        bin = stubs

        @staticmethod
        def run(db_accepts, server_one_text=None, times=1):
            """db_accepts: the password PostgreSQL takes. server_one_text: the password="..."
            attribute text in Server One's CoreConfig file (None: the file cannot be read)."""
            (tmp_path / 'db_accepts').write_bytes(db_accepts.encode('utf-8'))
            one = tmp_path / 'server_one.xml'
            if server_one_text is None:
                if one.exists():
                    one.unlink()
            else:
                one.write_bytes((CC % server_one_text).encode('utf-8'))
            for _ in range(times):
                _run(stubs, sp, tmp_path)

        @staticmethod
        def restarts():
            f = tmp_path / 'sudo.log'
            return [ln for ln in (f.read_text().splitlines() if f.exists() else []) if 'restart takserver' in ln]

        @staticmethod
        def tried():
            f = tmp_path / 'tried'
            return f.read_text().splitlines() if f.exists() else []

        @staticmethod
        def command_lines():
            f = tmp_path / 'sudo.argv'
            return f.read_text() if f.exists() else ''

    return Box


# (id, the password, how Server One's file spells it). Text with no entity is the usual case:
# an operator sets a password and types it into the file.
PASSWORDS = [
    ('plain', TAG + '-plain-Pw-1', None),
    ('bar', TAG + 'a|b', None),
    ('bar-at-the-end', TAG + 'ab|', None),
    ('bar-then-more-text', TAG + 'a|w @DIR@/EXTRA', None),
    ('ampersand-as-typed', TAG + 'a&b', TAG + 'a&b'),
    ('ampersand-as-xml', TAG + 'a&b', TAG + 'a&amp;b'),
    ('slash', TAG + 'a/b', None),
    ('backslash', TAG + 'a\\b', None),
    ('backslash-digit', TAG + 'a\\1b\\n', None),
    ('single-quote', TAG + "a'b", None),
    ('dollar', TAG + 'a$b$(id)`id`${HOME}', None),
    ('hash', TAG + 'a#b', None),
    ('space', TAG + 'a b  c', None),
    ('less-than-as-typed', TAG + 'a<b', TAG + 'a<b'),
    ('less-than-as-xml', TAG + 'a<b', TAG + 'a&lt;b'),
    ('greater-than', TAG + 'a>b', None),
    ('double-quote', TAG + 'a"b', TAG + 'a&quot;b'),
    ('numbered-entity', TAG + 'a|b', TAG + 'a&#124;b'),
    ('percent-and-braces', TAG + 'a%s{b}[c]*.^', None),
    ('not-ascii', TAG + 'aé✓b', None),
    ('all-together', TAG + ''' |&/\\'$#<>;!~''', TAG + ''' |&amp;/\\'$#&lt;>;!~'''),
]


@pytest.mark.parametrize('pw,server_one_text', [p[1:] for p in PASSWORDS], ids=[p[0] for p in PASSWORDS])
def test_the_repair_writes_exactly_the_password_and_nothing_else(box, pw, server_one_text):
    pw = pw.replace('@DIR@', str(box.dir))
    server_one_text = pw if server_one_text is None else server_one_text
    before = box.core_config.read_text(encoding='utf-8')

    box.run(db_accepts=pw, server_one_text=server_one_text)

    assert len(_alerts(box.dir)) == 1 and 'Auto-Resynced' in _alerts(box.dir)[0], _log(box.dir)
    assert _password_in(box.core_config) == pw                      # exactly that password, whole
    # Only what XML needs is changed in the file: a reader that takes the attribute text as it
    # is (a grep) still gets the password when it has none of & < ".
    assert ('password="%s"' % _xml_text(pw)) in box.core_config.read_text(encoding='utf-8')
    after = box.core_config.read_text(encoding='utf-8')
    assert _without_password(after) == _without_password(before)    # and nothing else changed
    assert len(box.restarts()) == 1                                 # TAK Server takes the new password
    assert [p.name for p in box.dir.rglob('EXTRA*')] == []          # the step made no other file
    assert pw not in box.command_lines()                            # never on a command line
    if shutil.which('cp') and 'GNU' in subprocess.run(['cp', '--version'], capture_output=True, text=True).stdout:
        bak = pathlib.Path(str(box.core_config) + '.pre-resync.bak')
        assert bak.read_text(encoding='utf-8') == before            # the copy from before is kept


def test_core_config_stays_the_same_file(box):
    """Owner, mode, SELinux label and ACL belong to the file: the repair writes into it, it does
    not put a new file in its place (TAK Server runs as tak and must still read it)."""
    box.core_config.chmod(0o640)
    st0 = box.core_config.stat()
    pw = TAG + '-new-Pw-2'
    box.run(db_accepts=pw, server_one_text=pw)
    st1 = box.core_config.stat()
    assert _password_in(box.core_config) == pw
    assert (st1.st_ino, stat.S_IMODE(st1.st_mode), st1.st_uid, st1.st_gid) == \
           (st0.st_ino, 0o640, st0.st_uid, st0.st_gid)


def test_a_shorter_password_leaves_no_old_bytes_behind(box):
    box.core_config.write_text(CC % ('old-' + 'x' * 200), encoding='utf-8')
    pw = TAG + 's'
    box.run(db_accepts=pw, server_one_text=pw)
    assert _password_in(box.core_config) == pw
    assert box.core_config.read_text(encoding='utf-8') == CC % pw


def test_every_connection_element_gets_the_password(box):
    two = (CC % OLD).replace('    </repository>',
                             '        <connection url="jdbc:postgresql://db1:5432/cot" username="martiuser" '
                             'password="another-old" />\n    </repository>')
    box.core_config.write_text(two, encoding='utf-8')
    pw = TAG + 'a|b&c'
    box.run(db_accepts=pw, server_one_text=_xml_text(pw))
    got = [e.get('password') for e in ET.parse(str(box.core_config)).iter() if e.tag.endswith('}connection')]
    assert got == [pw, pw]


def test_the_text_as_written_wins_when_it_is_the_one_that_logs_in(box):
    """The database setup on Server One reads that file as plain text, so `&amp;` in it can be
    five real characters of the password. The password that logs in is the one written."""
    text = TAG + 'a&amp;b'
    box.run(db_accepts=text, server_one_text=text)
    assert 'Auto-Resynced' in _alerts(box.dir)[0]
    assert _password_in(box.core_config) == text


def test_a_password_stored_in_xml_form_logs_in_with_its_real_value(box):
    """CoreConfig.xml on this server holds `a&amp;b`; TAK Server logs in with `a&b`. So does the check."""
    pw = TAG + 'a&b'
    box.core_config.write_text(CC % _xml_text(pw), encoding='utf-8')
    before = box.core_config.read_bytes()
    box.run(db_accepts=pw, server_one_text=_xml_text(pw), times=3)
    assert _alerts(box.dir) == [] and _log(box.dir) == ''
    assert box.core_config.read_bytes() == before and box.restarts() == []


def test_same_password_on_server_one_means_no_write_and_no_restart(box):
    before = box.core_config.read_bytes()
    box.run(db_accepts='something-else', server_one_text=OLD, times=3)
    assert box.core_config.read_bytes() == before and box.restarts() == []
    assert not pathlib.Path(str(box.core_config) + '.pre-resync.bak').exists()
    assert len(_alerts(box.dir)) == 1 and 'DB Credential Alert' in _alerts(box.dir)[0]
    assert 'matches CoreConfig.xml but auth still fails' in (box.dir / 'bodies').read_text()


def test_a_working_password_means_no_write_and_no_restart(box):
    before = box.core_config.read_bytes()
    box.run(db_accepts=OLD, server_one_text=TAG + '-other', times=3)
    assert box.core_config.read_bytes() == before and box.restarts() == []
    assert _alerts(box.dir) == [] and box.command_lines().count('CoreConfig.xml.pre-resync.bak') == 0


def test_server_one_file_not_readable_means_no_write_and_no_restart(box):
    before = box.core_config.read_bytes()
    box.run(db_accepts=TAG + '-new', server_one_text=None, times=3)
    assert box.core_config.read_bytes() == before and box.restarts() == []
    assert len(_alerts(box.dir)) == 1
    assert 'Could not fetch fresh password from Server One' in (box.dir / 'bodies').read_text()


def test_a_fresh_password_that_does_not_log_in_is_not_written(box):
    before = box.core_config.read_bytes()
    box.run(db_accepts=TAG + '-real', server_one_text=TAG + 'a|b', times=3)
    assert box.core_config.read_bytes() == before and box.restarts() == []
    assert 'also failed authentication' in (box.dir / 'bodies').read_text()


@pytest.mark.parametrize('ctl', ['\t', '\x1b', '\x01', '\x7f'], ids=['tab', 'escape', 'ctrl-a', 'delete'])
def test_a_password_with_a_control_character_is_refused_and_reported_once(box, ctl):
    pw = TAG + 'a' + ctl + 'b'
    before = box.core_config.read_bytes()

    box.run(db_accepts=pw, server_one_text=pw, times=2)
    assert _alerts(box.dir) == []                                   # under three in a row: log only
    box.run(db_accepts=pw, server_one_text=pw, times=1)

    assert box.core_config.read_bytes() == before and box.restarts() == []
    assert pw not in box.tried()                                    # never sent to the database
    assert len(_alerts(box.dir)) == 1 and 'DB Credential Alert' in _alerts(box.dir)[0]
    body = (box.dir / 'bodies').read_text()
    assert 'control character' in body and 'were not touched' in body
    assert 'Sync DB Password' in body                               # what the operator does next
    assert pw not in body and pw not in _log(box.dir)

    box.run(db_accepts=pw, server_one_text=pw, times=10)            # the same state: no more mail
    assert len(_alerts(box.dir)) == 1
    assert box.core_config.read_bytes() == before and box.restarts() == []


def test_a_core_config_with_no_connection_password_is_left_alone(box):
    odd = '<Configuration>\n  <federation password="%s"/>\n</Configuration>\n' % OLD
    box.core_config.write_text(odd)
    pw = TAG + '-new'
    box.run(db_accepts=pw, server_one_text=pw, times=3)
    assert box.core_config.read_text() == odd and box.restarts() == []
    assert len(_alerts(box.dir)) == 1 and 'DB Credential Alert' in _alerts(box.dir)[0]
    assert 'Failed to patch CoreConfig.xml' in (box.dir / 'bodies').read_text()


def test_no_python_means_no_write_and_no_restart(box):
    (box.bin / 'python3').write_text('#!/bin/sh\nexit 127\n')
    (box.bin / 'python3').chmod(0o755)
    if (box.bin / 'grep').exists():
        pytest.skip('this system needs python3 for its grep stand-in')
    before = box.core_config.read_bytes()
    pw = TAG + 'a&b'
    box.run(db_accepts=pw, server_one_text=pw, times=3)
    assert box.core_config.read_bytes() == before and box.restarts() == []
    assert 'Failed to patch CoreConfig.xml' in (box.dir / 'bodies').read_text()


# ── the helper on its own ───────────────────────────────────────────────────────────────

def _helper_source():
    m = re.search(r"^read -r -d '' _CC_PW_PY <<'PY' \|\| true\n(.*?)\n^PY$", AUTH, re.S | re.M)
    assert m, 'the password helper is no longer where this test looks for it'
    return m.group(1)


def _helper(args, stdin):
    return subprocess.run([sys.executable, '-I', '-c', _helper_source()] + args,
                          input=stdin, capture_output=True, timeout=30)


@pytest.mark.parametrize('stdin', [b'\n', b'', b'a\tb\n', b'a\nb\n', b'a\rb\n', b'a\x00b\n'],
                         ids=['empty', 'nothing', 'tab', 'two-lines', 'carriage-return', 'nul'])
def test_helper_refuses_a_password_it_cannot_write(tmp_path, stdin):
    cc = tmp_path / 'CoreConfig.xml'
    cc.write_text(CC % OLD)
    r = _helper(['set', str(cc)], stdin)
    assert r.returncode == 3, r.stderr
    assert cc.read_text() == CC % OLD


def test_helper_writes_nothing_without_a_file_argument_or_into_a_non_file(tmp_path):
    assert _helper(['set'], b'x\n').returncode == 2
    assert _helper([], b'x\n').returncode == 2
    assert _helper(['set', str(tmp_path)], b'x\n').returncode != 0            # a folder
    assert _helper(['set', str(tmp_path / 'missing.xml')], b'x\n').returncode != 0
    assert not (tmp_path / 'missing.xml').exists()                             # and it makes no file
    fifo = tmp_path / 'fifo'
    os.mkfifo(str(fifo))
    assert _helper(['set', str(fifo)], b'x\n').returncode == 5


@pytest.mark.parametrize('text,value', [
    ('plain', 'plain'),
    ('a&amp;b', 'a&b'),
    ('a&lt;b&gt;c&quot;d&apos;e', 'a<b>c"d\'e'),
    ('a&#124;b&#x7C;c&#x7c;d', 'a|b|c|d'),
    ('a&amp;amp;b', 'a&amp;b'),                 # one level only
    ('a&b', 'a&b'),                             # not an entity: left as it is
    ('a&nbsp;b&#0;c&#xD800;d&#99999999;e', 'a&nbsp;b&#0;c&#xD800;d&#99999999;e'),
    ('trail  ', 'trail  '),
], ids=['plain', 'amp', 'named', 'numbered', 'one-level', 'bare-ampersand', 'not-valid', 'spaces'])
def test_helper_reads_xml_attribute_text_as_its_value(text, value):
    r = _helper(['decode'], text.encode() + b'\n')
    assert r.returncode == 0 and r.stdout.decode() == value
