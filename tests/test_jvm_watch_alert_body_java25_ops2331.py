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
"""The Guard Dog JVM alert tells the truth on a TAK Server 5.9 box (ops #2331).

Live proof, two home VMs (Ubuntu 22.04 and Rocky 9) on TAK 5.9 / Java 25: the watcher stayed quiet on
Java 25 and alerted when the TAK API process ran on Java 17, as it should. But the mail text was still the
5.7 story: "What breaks: POST /Marti/api/tls/signClient/v2 returns HTTP 500 ... NoSuchMethodError ... Java 21",
and step 1 said the console "re-applies the JDK 17 pin". On 5.9 the console pins JDK 25, and the real failure is
a database tool built for Java 25 (UnsupportedClassVersionError). An admin who follows the old text looks for
an enrollment problem that does not exist.

The REAL watcher and the REAL lib run with pgrep / readlink / stat / dpkg-query stubbed and every state path
pointed into a sandbox. The 5.8 text must stay exactly as it was.
"""

import pathlib
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
GD = REPO / 'scripts' / 'guarddog'
WATCH = (GD / 'tak-jvm-watch.sh').read_text()
LIB = (GD / '_gd-tak-lib.sh').read_text()

PID = '4242'
J17 = 'openjdk version "17.0.21.1" 2026-11-17\nOpenJDK Runtime Environment (build 17.0.21.1+9)\n'
J21 = 'openjdk version "21.0.2" 2024-01-16\nOpenJDK Runtime Environment (build 21.0.2+13)\n'
J25 = 'openjdk version "25.0.5.1" 2026-11-17\nOpenJDK Runtime Environment (build 25.0.5.1+9)\n'


@pytest.fixture
def box(tmp_path):
    stubs, gd, state = (tmp_path / n for n in ('bin', 'gd', 'state'))
    for d in (stubs, gd):
        d.mkdir()
    java = tmp_path / 'usr/lib/jvm/java-x-openjdk-amd64/bin/java'
    java.parent.mkdir(parents=True)
    mails = tmp_path / 'mails'
    alert = gd / 'send-alert-email.sh'
    alert.write_text('#!/bin/sh\n{ echo "SUBJECT $1"; cat; echo; } >> %s\n' % mails)
    (gd / '_gd-tak-lib.sh').write_text(LIB)
    (stubs / 'pgrep').write_text('#!/bin/sh\necho %s\n' % PID)
    (stubs / 'readlink').write_text('#!/bin/sh\necho %s\n' % java)
    (stubs / 'stat').write_text('#!/bin/sh\ncase "$2" in %u) echo 0 ;; %a) echo 755 ;; esac\n')
    for f in (alert, *stubs.iterdir()):
        f.chmod(0o755)
    script = (WATCH.replace('/opt/tak-guarddog/', str(gd) + '/')
                   .replace('/var/lib/takguard', str(state))
                   .replace('/tmp/', str(tmp_path) + '/')
                   .replace('  /usr/lib/jvm/*|', '  %s/usr/lib/jvm/*|' % tmp_path))
    assert str(tmp_path) + '/usr/' in script, 'trusted-prefix case line changed'
    sp = tmp_path / 'watch.sh'
    sp.write_text(script)

    def run(tak_version, java_out):
        """TAK package `tak_version` installed, the API process runs the JVM that prints `java_out`."""
        (stubs / 'dpkg-query').write_text('#!/bin/sh\necho "%s"\n' % tak_version)
        (stubs / 'dpkg-query').chmod(0o755)
        (stubs / 'rpm').write_text('#!/bin/sh\nexit 1\n')
        (stubs / 'rpm').chmod(0o755)
        (tmp_path / 'java.out').write_text(java_out)
        # `java -version` prints its version text on stderr
        java.write_text('#!/bin/sh\nprintf "%%s" "$(cat %s)" >&2\n' % (tmp_path / 'java.out'))
        java.chmod(0o755)
        if mails.exists():
            mails.unlink()
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs, 'GD_CONF_FILE': str(tmp_path / 'none.conf'),
               'GD_TAK_SETENV': str(tmp_path / 'no-setenv')}
        r = subprocess.run(['bash', str(sp)], capture_output=True, text=True, env=env, timeout=60)
        assert r.returncode == 0, r.stderr
        kv = dict(l.split('=', 1) for l in (state / 'jvm_status').read_text().splitlines() if '=' in l)
        return (mails.read_text() if mails.exists() else ''), kv

    return run


def test_59_on_java_25_is_quiet(box):
    mail, kv = box('5.9-RELEASE24', J25)
    assert mail == '' and kv['expected'] == '25'


def test_59_on_java_17_alerts_with_a_java_25_text_not_the_57_enrollment_story(box):
    # Proof test: red before the fix (the body held the 5.7 text and the "JDK 17 pin" step).
    mail, kv = box('5.9-RELEASE24', J17)
    assert kv['expected'] == '25'
    assert mail.startswith('SUBJECT TAK Server is running on the WRONG JVM on ')
    assert 'a JVM other than Java 25' in mail and 'version "17.0.21.1"' in mail
    assert 'UnsupportedClassVersionError' in mail
    assert 're-applies the JDK 25 pin' in mail
    assert 'NoSuchMethodError' not in mail and 'signClient' not in mail
    assert 'TAK 5.7' not in mail and 'JDK 17' not in mail
    assert 'enrolling one client' not in mail


def test_58_on_java_21_keeps_the_exact_57_text(box):
    mail, kv = box('5.8-RELEASE105', J21)
    assert kv['expected'] == '17'
    assert 'a JVM other than Java 17. New client enrollments are failing RIGHT NOW' in mail
    assert 'POST /Marti/api/tls/signClient/v2 returns HTTP 500' in mail
    assert 'java.lang.NoSuchMethodError: sun.security.x509.X509CertInfo.set(String, Object)' in mail
    assert 'TAK 5.7 reaches into a JDK-internal class that Java 21 changed.' in mail
    assert 'it re-applies the JDK 17 pin automatically:' in mail
    assert '2. Confirm the pin took (Java 17):' in mail
    assert '4. Verify enrollment works again by enrolling one client.' in mail
    assert 'UnsupportedClassVersionError' not in mail
