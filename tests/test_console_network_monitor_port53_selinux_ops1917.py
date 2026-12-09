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
"""The console's Network dot never probes DNS port 53 (ops #1917).

Field, nuc (Rocky 9, SELinux Enforcing), Mon Dec 7 2026, 2:18 to 4:12 AM PT: 616 audit
lines "SELinux is preventing /usr/bin/python3.9 from name_connect access on the
tcp_socket port 53" (setroubleshoot, `ausearch -c 'gunicorn'`). The issue first blamed the
Guard Dog shell script tak-network-watch.sh. It is not the source: that script runs as
taknetguard.service and has no denial. The caller is the console itself,
`_monitor_health_check('network')` in app.py, which after both pings fail tries
1.1.1.1:443 and then 8.8.8.8:53. The confined console policy
(selinux/takwerx_console_confined.te) gives takwerx_console_t `name_connect` to
http_port_t (443) and has no rule for DNS port 53, so the second probe could never say
"up" and logged a denial on every check during the outage.

The REAL `_monitor_health_check` runs here with `ping` and `socket` replaced. The fake
socket behaves like the confined console: it refuses any port that policy does not allow
(OSError, as EACCES is) and records every attempt.
"""

import ast
import pathlib
import re
import sys
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
POLICY = (REPO / 'selinux' / 'takwerx_console_confined.te').read_text()

# Ports the confined console may name_connect to among the ones this check can use.
ALLOWED_PORTS = {443}


def _load_monitor(monkeypatch, up, ping_ok=False):
    """Return (monitor, attempts). `up` is the set of (host, port) that really answer."""
    attempts = []

    class _Conn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def create_connection(addr, timeout=None):
        host, port = addr
        attempts.append((host, port))
        if port not in ALLOWED_PORTS:
            raise PermissionError(13, 'SELinux is preventing name_connect on port %d' % port)
        if (host, port) not in up:
            raise TimeoutError('timed out')
        return _Conn()

    fake_socket = types.ModuleType('socket')
    fake_socket.create_connection = create_connection
    monkeypatch.setitem(sys.modules, 'socket', fake_socket)

    pings = []

    def run(cmd, *a, **kw):
        pings.append(cmd)
        return types.SimpleNamespace(returncode=0 if ping_ok else 1, stdout=b'', stderr=b'')

    ns = {'subprocess': types.SimpleNamespace(run=run)}
    node = next(n for n in ast.parse(APP).body
                if isinstance(n, ast.FunctionDef) and n.name == '_monitor_health_check')
    exec(compile(ast.get_source_segment(APP, node), 'app.py', 'exec'), ns)
    return ns['_monitor_health_check'], attempts, pings


def test_ping_blocked_and_cloudflare_down_never_tries_port_53(monkeypatch):
    """The proof test: red on dev (it tries 8.8.8.8:53), green with the fix."""
    monitor, attempts, _ = _load_monitor(monkeypatch, up={('8.8.8.8', 443)})
    assert monitor('network') is True
    assert not [a for a in attempts if a[1] == 53], attempts


def test_google_on_443_alone_counts_as_online(monkeypatch):
    monitor, attempts, _ = _load_monitor(monkeypatch, up={('8.8.8.8', 443)})
    assert monitor('network') is True
    assert attempts == [('1.1.1.1', 443), ('8.8.8.8', 443)]


def test_real_outage_is_down_and_still_never_tries_port_53(monkeypatch):
    monitor, attempts, _ = _load_monitor(monkeypatch, up=set())
    assert monitor('network') is False
    assert attempts == [('1.1.1.1', 443), ('8.8.8.8', 443)]


def test_cloudflare_443_up_stops_at_the_first_probe(monkeypatch):
    monitor, attempts, _ = _load_monitor(monkeypatch, up={('1.1.1.1', 443)})
    assert monitor('network') is True
    assert attempts == [('1.1.1.1', 443)]


def test_ping_fast_path_tries_no_tcp(monkeypatch):
    monitor, attempts, pings = _load_monitor(monkeypatch, up=set(), ping_ok=True)
    assert monitor('network') is True
    assert attempts == []
    assert pings and pings[0][:2] == ['ping', '-c']


def test_policy_allows_https_for_the_console_and_nothing_names_dns():
    """Why 443: the confined console may connect to http_port_t, and no rule names port 53."""
    assert re.search(r'allow\s+takwerx_console_t\s+http_port_t:tcp_socket\s+name_connect', POLICY)
    assert 'dns_port_t' not in POLICY


def test_no_console_python_probe_names_port_53():
    """Any other `('host', 53)` socket probe in the console would hit the same denial."""
    hits = [i + 1 for i, line in enumerate(APP.splitlines())
            if re.search(r"\(\s*'[\d.]+'\s*,\s*53\s*\)", line)]
    assert hits == [], 'port 53 probe(s) at app.py line(s) %s' % hits
