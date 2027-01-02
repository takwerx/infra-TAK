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
"""ops #2385: Guard Dog said nothing for a 46-hour outage because its alerts never left the box.

send-alert-email.sh and sms_send.py now keep a short delivery record
(GD_DELIVERY_FILE, default /var/lib/takguard/alert_delivery): one line per REAL attempt,
`epoch ok|fail email|sms reason`. The console reads it to show "alerts not delivered".

These tests run the real scripts against a fake console. They fail on base (no record is
written at all).
"""
import json
import pathlib
import shutil
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
EMAIL = ROOT / 'scripts' / 'guarddog' / 'send-alert-email.sh'
SMS = ROOT / 'scripts' / 'guarddog' / 'sms_send.py'


def _free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _Console:
    """Fake console. `status` and `body` are what every POST gets back."""

    def __init__(self, status=200, body=b'{"success": true}'):
        self.received = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get('Content-Length') or 0)
                outer.received.append((self.path, self.rfile.read(n)))
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.port = _free_port()
        # Threading: curl first tries HTTPS against this plain listener and the handler
        # would otherwise wait on the half-open TLS connection until curl gives up.
        self.httpd = ThreadingHTTPServer(('127.0.0.1', self.port), H)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def env(tmp_path):
    if not shutil.which('curl') or not shutil.which('bash'):
        pytest.skip('curl or bash not available')
    stubs = tmp_path / 'bin'
    stubs.mkdir()
    (stubs / 'logger').write_text('#!/bin/sh\nexit 0\n')
    (stubs / 'logger').chmod(0o755)
    return tmp_path, stubs


def _email(env, port, deliv=None):
    tmp, stubs = env
    deliv = deliv or (tmp / 'alert_delivery')
    e = {'PATH': '%s:/usr/bin:/bin:/usr/local/bin' % stubs, 'CONSOLE_PORT': str(port),
         'GD_DELIVERY_FILE': str(deliv)}
    r = subprocess.run(['bash', str(EMAIL), 'Disk alert', 'a@b.example'], input='body',
                       capture_output=True, text=True, timeout=60, env=e)
    return r, deliv


def _lines(p):
    return p.read_text().splitlines() if p.exists() else []


def test_sent_alert_writes_an_ok_line(env):
    with _Console() as c:
        r, deliv = _email(env, c.port)
    assert r.returncode == 0
    (line,) = _lines(deliv)
    epoch, result, chan, reason = line.split(' ', 3)
    assert epoch.isdigit() and result == 'ok' and chan == 'email' and reason == 'sent'


def test_console_error_writes_a_fail_line_with_the_reason(env):
    with _Console(status=500, body=b'{"error": "relay refused: 550 5.1.1 nobody@example.invalid"}') as c:
        r, deliv = _email(env, c.port)
    assert r.returncode == 3
    (line,) = _lines(deliv)
    assert ' fail email ' in line and 'HTTP 500' in line and 'relay refused' in line


def test_unreachable_console_writes_a_fail_line(env):
    r, deliv = _email(env, _free_port())      # nothing listens here
    assert r.returncode == 3
    (line,) = _lines(deliv)
    assert ' fail email ' in line and 'console unreachable' in line


def test_empty_body_from_a_live_console_writes_a_fail_line(env):
    with _Console(status=200, body=b'') as c:
        r, deliv = _email(env, c.port)
    assert r.returncode == 3
    (line,) = _lines(deliv)
    assert ' fail email ' in line and 'empty body' in line


def test_held_and_suppressed_write_nothing(env):
    """Neither is an attempt: a quiet window or "no recipient configured" is not a failure."""
    with _Console(body=b'{"success": true, "held": true}') as c:
        r, deliv = _email(env, c.port)
    assert r.returncode == 3 and _lines(deliv) == []
    with _Console(body=b'{"success": true, "suppressed": true}') as c:
        r, deliv = _email(env, c.port)
    assert r.returncode == 0 and _lines(deliv) == []


def test_reason_is_cut_to_80_characters_and_one_line(env):
    with _Console(status=500, body=('{"error": "' + 'x' * 400 + '"}').encode()) as c:
        r, deliv = _email(env, c.port)
    (line,) = _lines(deliv)
    assert len(line.split(' ', 3)[3]) <= 80


def test_file_is_trimmed_to_50_lines_when_it_passes_60(env):
    tmp, _ = env
    deliv = tmp / 'alert_delivery'
    deliv.write_text(''.join('%d fail email old\n' % (1000 + i) for i in range(60)))
    with _Console() as c:
        r, deliv = _email(env, c.port, deliv)
    lines = _lines(deliv)
    assert len(lines) == 50
    assert lines[-1].split(' ')[1] == 'ok'          # the new line survives the trim
    assert lines[0].startswith('1011 ')              # the oldest 11 are gone


def test_a_write_error_never_changes_the_exit_code(env):
    tmp, _ = env
    blocker = tmp / 'afile'
    blocker.write_text('x')
    bad = blocker / 'sub' / 'alert_delivery'          # parent is a file: cannot be written
    with _Console() as c:
        r, _d = _email(env, c.port, bad)
    assert r.returncode == 0
    with _Console(status=500, body=b'{"error": "x"}') as c:
        r, _d = _email(env, c.port, bad)
    assert r.returncode == 3


# ---- sms_send.py ---------------------------------------------------------------------

def _sms(env, port):
    tmp, stubs = env
    deliv = tmp / 'alert_delivery'
    body = tmp / 'body.txt'
    body.write_text('disk is 95% full')
    e = {'PATH': '%s:/usr/bin:/bin' % stubs, 'CONSOLE_PORT': str(port),
         'GD_DELIVERY_FILE': str(deliv)}
    r = subprocess.run([sys.executable, str(SMS), 'Disk alert', str(body)],
                       capture_output=True, text=True, timeout=60, env=e)
    return r, deliv


def test_sms_ok_writes_an_ok_line(env):
    with _Console() as c:
        r, deliv = _sms(env, c.port)
    assert r.returncode == 0
    (line,) = _lines(deliv)
    assert ' ok sms ' in line


def test_sms_provider_error_writes_a_fail_line(env):
    with _Console(status=500, body=b'{"error": "provider down"}') as c:
        r, deliv = _sms(env, c.port)
    assert r.returncode == 3
    (line,) = _lines(deliv)
    assert ' fail sms ' in line


def test_sms_unreachable_console_writes_a_fail_line(env):
    r, deliv = _sms(env, _free_port())
    assert r.returncode == 3
    (line,) = _lines(deliv)
    assert ' fail sms ' in line


def test_sms_not_configured_is_not_a_failure(env):
    """The console answers 400 when SMS is not set up. That is a choice, not a fault."""
    with _Console(status=400, body=b'{"error": "SMS not configured"}') as c:
        r, deliv = _sms(env, c.port)
    assert _lines(deliv) == []
