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
"""TAK Server, sign-in and system logs shipped off the box (ops #2979, part 2).

The W7 shipper sends the audit trail to a syslog or S3 Object-Lock sink. The log feed adds new lines
from the TAK Server logs, sshd/sudo, Authentik and fail2ban to the same sink. Off until the operator
ticks the box. These tests use real files, a real TCP syslog listener and a fake S3 endpoint.
"""
import json
import os
import pathlib
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import app_ns

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
import offbox_logs                                    # red on base: the module does not exist there

TAK_FAIL = ('2026-12-30 10:00:01,123 [nioEventLoopGroup-3-1] ERROR c.b.m.n.NioNettyServerHandler - '
            'NioNettyServerHandler error. Cause: javax.net.ssl.SSLHandshakeException: General OpenSslEngine '
            'problem. Additional info: Remote address: 203.0.113.9; Remote port: 48372; Local port: 8089; '
            'Certificate error: peer not verified;')
TAK_SUB = ('2026-12-30 10:00:02,456 [nioEventLoopGroup-3-2] INFO c.b.m.SubscriptionManager - '
           'Set client for subscription: tls:9 to TAKWERX-S22 (ANDROID-54a5195bbd8830c2) source=203.0.113.175:48746')
TAK_NOISE = '2026-12-30 10:00:03,000 [main] INFO c.b.m.Something - heartbeat tick 42 queue=0'
SSH_OK = 'Dec 30 22:01:01 box sshd[1234]: Accepted publickey for takwerx from 198.51.100.7 port 5555 ssh2'
SSH_BAD = 'Dec 30 22:01:02 box sshd[1235]: Failed password for root from 198.51.100.8 port 5556 ssh2'
SUDO = 'Dec 30 22:01:03 box sudo[1300]: takwerx : TTY=pts/0 ; PWD=/home/takwerx ; USER=root ; COMMAND=/usr/bin/id'
F2B = '2026-12-30 22:02:00,111 fail2ban.actions [900]: NOTICE  [sshd] Ban 198.51.100.8'
AK = json.dumps({'event': 'login_failed', 'username': 'alice', 'client_ip': '198.51.100.20', 'level': 'warning'})


def _append(path, *lines):
    with open(path, 'a') as f:
        for ln in lines:
            f.write(ln + '\n')


# ---------------------------------------------------------------- scrub and filters
def test_scrub_removes_secret_values_and_keeps_ssh_text():
    s = offbox_logs.scrub
    assert 'hunter2' not in s('login ok password=hunter2 user=x')
    assert 'abc123secret' not in s('token: abc123secret')
    assert 'Zm9vOmJhcg' not in s('Authorization: Basic Zm9vOmJhcg==')
    assert 'eyJhbGciOiJIUzI1NiJ9' not in s('sent header Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig')
    assert 'AKIAEXAMPLE1234' not in s('api_key="AKIAEXAMPLE1234"')
    # The ordinary SSH words must survive: "Failed password for root" is the useful part.
    assert s(SSH_BAD) == SSH_BAD


def test_filters_keep_sign_in_lines_and_drop_noise():
    f = offbox_logs.filter_tak
    r = f(TAK_FAIL)
    assert r['event'] == 'tak:handshake-failed' and r['ip'] == '203.0.113.9'
    r = f(TAK_SUB)
    assert r['event'] == 'tak:client-connect' and r['user'] == 'TAKWERX-S22' and r['ip'] == '203.0.113.175'
    assert f(TAK_NOISE) is None
    assert f('2026-12-30 10:00:04,000 [x] WARN c.b.Foo - disk nearly full')['event'] == 'tak:warn'
    a = offbox_logs.filter_auth
    assert a(SSH_OK)['event'] == 'ssh:accepted' and a(SSH_OK)['user'] == 'takwerx'
    assert a(SSH_BAD)['event'] == 'ssh:failed' and a(SSH_BAD)['ip'] == '198.51.100.8'
    assert a(SUDO)['event'] == 'sudo:command'
    assert a('Dec 30 22:00:00 box cron[1]: (root) CMD (run-parts)') is None
    assert offbox_logs.filter_fail2ban(F2B)['event'] == 'fail2ban:ban'
    r = offbox_logs.filter_authentik(AK)
    assert r['event'] == 'authentik:login_failed' and r['user'] == 'alice' and r['ip'] == '198.51.100.20'
    assert offbox_logs.filter_authentik(json.dumps({'event': 'cache hit'})) is None


def test_record_detail_is_scrubbed_and_capped():
    r = offbox_logs.filter_tak('x ERROR password=hunter2 ' + 'A' * 5000)
    assert 'hunter2' not in r['detail'] and len(r['detail']) <= offbox_logs.MAX_DETAIL


# ---------------------------------------------------------------- file tail
def test_first_look_starts_at_the_end_then_reads_new_lines_only(tmp_path):
    p = tmp_path / 'a.log'
    _append(p, 'old1', 'old2')
    lines, st, status = offbox_logs.read_new(str(p), None)
    assert (lines, status) == ([], 'ok')                         # no history
    _append(p, 'new1', 'new2')
    lines, st, status = offbox_logs.read_new(str(p), st)
    assert lines == ['new1', 'new2']
    assert offbox_logs.read_new(str(p), st)[0] == []            # nothing twice


def test_half_written_line_waits_for_its_newline(tmp_path):
    p = tmp_path / 'a.log'
    p.write_text('')
    _, st, _ = offbox_logs.read_new(str(p), None)
    with open(p, 'a') as f:
        f.write('whole\npart')
    lines, st, _ = offbox_logs.read_new(str(p), st)
    assert lines == ['whole']
    with open(p, 'a') as f:
        f.write('ial\n')
    lines, st, _ = offbox_logs.read_new(str(p), st)
    assert lines == ['partial']


def test_rotation_and_truncation_read_the_new_file_from_its_start(tmp_path):
    p = tmp_path / 'a.log'
    _append(p, 'x' * 50)
    _, st, _ = offbox_logs.read_new(str(p), None)
    os.rename(p, str(p) + '.1')
    _append(p, 'fresh1', 'fresh2')                              # a new file: new inode
    lines, st, _ = offbox_logs.read_new(str(p), st)
    assert lines == ['fresh1', 'fresh2']
    p.write_text('t1\n')                                        # same inode, shorter: truncated
    lines, st, _ = offbox_logs.read_new(str(p), st)
    assert lines == ['t1']


def test_per_cycle_limits_move_the_position_only_over_lines_taken(tmp_path):
    p = tmp_path / 'a.log'
    p.write_text('')
    _, st, _ = offbox_logs.read_new(str(p), None)
    _append(p, *['line%d' % i for i in range(10)])
    got = []
    for _ in range(10):
        lines, st, _ = offbox_logs.read_new(str(p), st, max_lines=3)
        if not lines:
            break
        got += lines
    assert got == ['line%d' % i for i in range(10)]              # none skipped, none twice


def test_missing_and_unreadable_are_reported(tmp_path):
    assert offbox_logs.read_new(str(tmp_path / 'nope.log'), None)[2] == 'missing'
    if os.geteuid() != 0:
        p = tmp_path / 'locked.log'
        p.write_text('x\n')
        os.chmod(p, 0)
        try:
            assert offbox_logs.read_new(str(p), None)[2] == 'unreadable'
        finally:
            os.chmod(p, 0o600)


def test_a_symbolic_link_at_a_log_path_is_never_read(tmp_path):
    """Security (ops #3127): the TAK log folder belongs to the tak account. A link planted there
    must not be followed by a console that runs as root. Red before the fix: open() followed it."""
    target = tmp_path / 'secret.txt'
    target.write_text('ERROR login password=hunter2\n' * 3)
    link = tmp_path / 'takserver-messaging.log'
    link.symlink_to(target)
    lines, st, status = offbox_logs.read_new(str(link), None)
    assert (lines, status) == ([], 'unreadable')
    # also with a saved position: still nothing, and the position is not moved
    saved = {'inode': target.stat().st_ino, 'offset': 0}
    lines, st2, status = offbox_logs.read_new(str(link), saved)
    assert (lines, st2, status) == ([], saved, 'unreadable')


def test_a_folder_or_pipe_at_a_log_path_is_unreadable(tmp_path):
    d = tmp_path / 'dir.log'
    d.mkdir()
    assert offbox_logs.read_new(str(d), None)[2] == 'unreadable'
    fifo = tmp_path / 'pipe.log'
    os.mkfifo(fifo)
    assert offbox_logs.read_new(str(fifo), None)[2] == 'unreadable'


# ---------------------------------------------------------------- collector
def _collector(tmp_path, files, run_cmd=None, cap=offbox_logs.SPOOL_CAP_BYTES):
    srcs = [offbox_logs.Source(k, k, [v[0]], v[1], journal_fallback=v[2] if len(v) > 2 else False)
            for k, v in files.items()]
    return offbox_logs.Collector(str(tmp_path / 'spool.jsonl'), str(tmp_path / 'state.json'),
                                 sources=srcs, run_cmd=run_cmd, spool_cap=cap)


def _spooled(tmp_path):
    p = tmp_path / 'spool.jsonl'
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def test_collector_spools_only_wanted_new_lines_with_source(tmp_path):
    tak = tmp_path / 'tak.log'
    _append(tak, TAK_FAIL)                                       # history: must not be sent
    c = _collector(tmp_path, {'tak_messaging': (str(tak), offbox_logs.filter_tak)})
    assert c.collect_once() == 0
    _append(tak, TAK_NOISE, TAK_SUB, TAK_FAIL)
    assert c.collect_once() == 2
    recs = _spooled(tmp_path)
    assert [r['event'] for r in recs] == ['tak:client-connect', 'tak:handshake-failed']
    assert all(r['source'] == 'tak_messaging' for r in recs)
    assert oct(os.stat(tmp_path / 'spool.jsonl').st_mode & 0o777) == '0o600'


def test_position_survives_a_restart_and_nothing_is_sent_twice(tmp_path):
    tak = tmp_path / 'tak.log'
    tak.write_text('')
    files = {'tak_messaging': (str(tak), offbox_logs.filter_tak)}
    c = _collector(tmp_path, files)
    c.collect_once()
    _append(tak, TAK_SUB)
    assert c.collect_once() == 1
    _append(tak, TAK_FAIL)                                       # written while the console is down
    c2 = _collector(tmp_path, files)                             # restart
    assert c2.collect_once() == 1                                # only the new one
    assert [r['event'] for r in _spooled(tmp_path)] == ['tak:client-connect', 'tak:handshake-failed']


def test_full_spool_pauses_reading_and_loses_nothing(tmp_path):
    tak = tmp_path / 'tak.log'
    tak.write_text('')
    c = _collector(tmp_path, {'tak_messaging': (str(tak), offbox_logs.filter_tak)}, cap=2000)
    c.collect_once()
    _append(tak, *([TAK_FAIL] * 10))
    assert c.collect_once() == 10
    _append(tak, TAK_SUB)
    assert c.collect_once() == 0 and c.paused                    # paused, position not moved
    assert c.snapshot()['paused_full'] is True
    lines = c.take_batch()
    c.mark_shipped(lines, len(lines))                            # the sink takes them: spool empties
    assert c.collect_once() == 1 and not c.paused                # the paused line is still there
    assert _spooled(tmp_path)[-1]['event'] == 'tak:client-connect'


def test_missing_source_is_reported_not_silent(tmp_path):
    c = _collector(tmp_path, {'tak_api': (str(tmp_path / 'gone.log'), offbox_logs.filter_tak)})
    c.collect_once()
    s = c.snapshot()['sources']['tak_api']
    assert s['state'] == 'missing' and s['note']


def test_partial_ship_keeps_the_unsent_lines(tmp_path):
    tak = tmp_path / 'tak.log'
    tak.write_text('')
    c = _collector(tmp_path, {'t': (str(tak), offbox_logs.filter_tak)})
    c.collect_once()
    _append(tak, TAK_FAIL, TAK_SUB, TAK_FAIL)
    c.collect_once()
    lines = c.take_batch()
    assert len(lines) == 3
    c.mark_shipped(lines, 2)                                     # sink took 2, then failed
    rest = c.take_batch()
    assert rest == lines[2:]
    c.mark_shipped(rest, 1)
    assert c.take_batch() == [] and (tmp_path / 'spool.jsonl').stat().st_size == 0


def test_journal_is_the_fallback_only_and_first_look_sends_nothing(tmp_path):
    calls = []
    entries = [{'__CURSOR': 's=1', 'SYSLOG_IDENTIFIER': 'sshd',
                'MESSAGE': 'Failed password for root from 198.51.100.8 port 1 ssh2'}]

    def run(argv):
        calls.append(argv)
        if '--after-cursor' in argv:
            return '\n'.join(json.dumps(e) for e in entries)
        return json.dumps({'__CURSOR': 's=0', 'MESSAGE': 'old'})

    files = {'ssh_sudo': (str(tmp_path / 'no-auth.log'), offbox_logs.filter_auth, True)}
    c = _collector(tmp_path, files, run_cmd=run)
    assert c.collect_once() == 0                                 # first look: only the cursor
    assert c.collect_once() == 1
    assert _spooled(tmp_path)[0]['event'] == 'ssh:failed'
    assert '--after-cursor' in calls[-1] and calls[-1][calls[-1].index('--after-cursor') + 1] == 's=0'
    # With a readable auth file, the journal is not called at all.
    (tmp_path / 'auth.log').write_text('')
    calls.clear()
    c2 = _collector(tmp_path / 'b' if (tmp_path / 'b').mkdir() is None else tmp_path,
                    {'ssh_sudo': (str(tmp_path / 'auth.log'), offbox_logs.filter_auth, True)}, run_cmd=run)
    c2.collect_once()
    assert calls == []


def test_journal_error_text_is_reported_as_unreadable(tmp_path):
    files = {'ssh_sudo': (str(tmp_path / 'none.log'), offbox_logs.filter_auth, True)}
    c = _collector(tmp_path, files, run_cmd=lambda argv: '(journalctl failed: command not allowed)')
    c.collect_once()
    assert c.snapshot()['sources']['ssh_sudo']['state'] == 'unreadable'


def test_more_than_32_mib_flows_through_in_bounded_steps(tmp_path):
    """The broker caps a reply at 32 MiB; the log feed reads files directly, a slice at a time."""
    tak = tmp_path / 'tak.log'
    tak.write_text('')
    c = _collector(tmp_path, {'t': (str(tak), offbox_logs.filter_tak)}, cap=10 ** 9)
    c.collect_once()
    warn = '2026-12-30 10:00:04,000 [x] WARN c.b.Foo - ' + 'w' * 200
    info = '2026-12-30 10:00:04,000 [x] INFO c.b.Foo - ' + 'i' * 200
    block = ((info + '\n') * 9 + warn + '\n') * 500              # about 1.1 MB
    with open(tak, 'a') as f:
        for _ in range(32):
            f.write(block)
    assert tak.stat().st_size > 34 * 1024 * 1024
    cycles, total = 0, 0
    while True:
        n = c.collect_once()
        cycles += 1
        if n == 0:
            break
        total += n
    assert total == 32 * 500 and cycles > 3                      # every WARN line, in several passes
    sent = 0
    while True:
        lines = c.take_batch()
        if not lines:
            break
        assert len(lines) <= offbox_logs.SHIP_BATCH_LINES
        c.mark_shipped(lines, len(lines))
        sent += len(lines)
    assert sent == total


# ---------------------------------------------------------------- app.py wiring
class _SyslogSink(object):
    """A TCP listener that reads RFC5424 octet-counted frames."""

    def __init__(self):
        self.srv = socket.socket()
        self.srv.bind(('127.0.0.1', 0))
        self.srv.listen(5)
        self.port = self.srv.getsockname()[1]
        self.frames = []
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _run(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            buf = b''
            c.settimeout(2)
            try:
                while True:
                    d = c.recv(65536)
                    if not d:
                        break
                    buf += d
            except socket.timeout:
                pass
            while buf:
                n, _, rest = buf.partition(b' ')
                ln = int(n)
                self.frames.append(rest[:ln].decode())
                buf = rest[ln:]
            c.close()

    def close(self):
        self.srv.close()


class _S3Handler(BaseHTTPRequestHandler):
    puts = []

    def do_PUT(self):
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        _S3Handler.puts.append((self.path, dict(self.headers), body))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


class _Box(object):
    def __init__(self, tmp_path, cfg, posture='hardened', w7=True):
        (tmp_path / 'audit').mkdir(exist_ok=True)
        self.h = {'posture': posture, 'offbox_config': cfg,
                  'applied': ({'W7_offbox': {'active': True}} if w7 else {})}
        self.tak = tmp_path / 'tak.log'
        self.tak.write_text('')
        self.ns = app_ns.load(
            '_offbox_logs_flush_once', '_offbox_logs_enabled', '_offbox_logs_get', '_offbox_logs_snapshot',
            '_offbox_enabled', '_offbox_config', '_offbox_ship_syslog', '_offbox_ship_s3', '_offbox_to_cef',
            '_offbox_status_snapshot', '_offbox_backlog', '_offbox_spool_path',
            os=os, json=json, time=time,
            load_hardening=lambda: self.h, load_settings=lambda: {'fqdn': 'tak.example.test'},
            CONFIG_DIR=str(tmp_path), AUDIT_DIR_NAME='audit', VERSION='10.5.3-test',
            _offbox_logs_collector=None, _diag_cmd=lambda argv, **kw: '',
            OFFBOX_LOGS_S3_EVERY=0)
        col = offbox_logs.Collector(
            str(tmp_path / 'audit' / 'offbox-logs-spool.jsonl'), str(tmp_path / 'audit' / 'state.json'),
            sources=[offbox_logs.Source('tak_messaging', 'tak', [str(self.tak)], offbox_logs.filter_tak)])
        self.ns['_offbox_logs_collector'] = col
        self.col = col
        # First look: the file is empty, positions are saved at its end.
        col.collect_once()

    def cycle(self):
        self.ns['_offbox_logs_flush_once']()


def test_proof_handshake_failure_reaches_the_syslog_sink(tmp_path):
    """The proof test: on base there is no log feed, so a failed TAK handshake never leaves the box."""
    sink = _SyslogSink()
    try:
        box = _Box(tmp_path, {'mode': 'syslog', 'logs': True,
                              'syslog': {'host': '127.0.0.1', 'port': sink.port, 'tls': False}})
        _append(box.tak, TAK_NOISE, TAK_FAIL + ' password=hunter2')
        box.cycle()
        time.sleep(0.3)
        assert len(sink.frames) == 1
        f = sink.frames[0]
        assert 'tak:handshake-failed' in f and 'src=203.0.113.9' in f and 'cs1=tak_messaging' in f
        assert 'hunter2' not in f
        assert box.ns['_offbox_logs_snapshot']()['shipped_total'] == 1
        assert box.col.take_batch() == []                        # spool drained after the send
    finally:
        sink.close()


@pytest.mark.parametrize('name,cfg,posture,w7', [
    ('logs box not ticked', {'mode': 'syslog', 'syslog': {'host': '127.0.0.1', 'port': 1}}, 'hardened', True),
    ('standard posture', {'mode': 'syslog', 'logs': True, 'syslog': {'host': '127.0.0.1', 'port': 1}}, 'standard', True),
    ('W7 not applied', {'mode': 'syslog', 'logs': True, 'syslog': {'host': '127.0.0.1', 'port': 1}}, 'hardened', False),
    ('no sink', {'mode': 'off', 'logs': True}, 'hardened', True),
])
def test_feed_is_off_unless_every_gate_is_open(tmp_path, name, cfg, posture, w7):
    box = _Box(tmp_path, cfg, posture=posture, w7=w7)
    _append(box.tak, TAK_FAIL)
    box.cycle()
    assert box.ns['_offbox_logs_enabled']() is False
    assert box.col.snapshot()['backlog_bytes'] == 0              # nothing was even collected
    assert not (tmp_path / 'audit' / 'offbox-logs-spool.jsonl').exists() or \
        (tmp_path / 'audit' / 'offbox-logs-spool.jsonl').stat().st_size == 0


def test_sink_down_keeps_lines_and_reports_the_error(tmp_path):
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    dead = s.getsockname()[1]
    s.close()                                                    # nothing listens here
    box = _Box(tmp_path, {'mode': 'syslog', 'logs': True,
                          'syslog': {'host': '127.0.0.1', 'port': dead, 'tls': False}})
    _append(box.tak, TAK_FAIL)
    box.cycle()
    snap = box.ns['_offbox_logs_snapshot']()
    assert snap['last_error'] and snap['shipped_total'] == 0
    assert len(box.col.take_batch()) == 1                        # still waiting in the spool


def test_s3_logs_object_is_locked_and_named_logs(tmp_path):
    _S3Handler.puts = []
    srv = HTTPServer(('127.0.0.1', 0), _S3Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        box = _Box(tmp_path, {'mode': 's3objlock', 'logs': True, 'retention_days': 400,
                              's3': {'endpoint': 'http://127.0.0.1:%d' % srv.server_port, 'bucket': 'b',
                                     'access_key': 'AK', 'secret_key': 'SK', 'prefix': 'pfx'}})
        _append(box.tak, TAK_SUB, TAK_FAIL)
        box.cycle()
        assert len(_S3Handler.puts) == 1
        path, hdrs, body = _S3Handler.puts[0]
        assert re.search(r'/b/pfx/tak\.example\.test/\d{4}/\d\d/\d\d/logs-\d{8}T\d{6}Z-[0-9a-f]{12}\.jsonl$', path)
        low = {k.lower(): v for k, v in hdrs.items()}
        assert low['x-amz-object-lock-mode'] == 'COMPLIANCE'
        assert len(body.decode().strip().splitlines()) == 2
    finally:
        srv.shutdown()


def test_audit_feed_keeps_its_own_s3_name(tmp_path):
    _S3Handler.puts = []
    srv = HTTPServer(('127.0.0.1', 0), _S3Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        box = _Box(tmp_path, {'mode': 's3objlock', 's3': {'endpoint': 'http://127.0.0.1:%d' % srv.server_port,
                                                           'bucket': 'b', 'access_key': 'AK', 'secret_key': 'SK'}})
        n, err = box.ns['_offbox_ship_s3'](['{"ts":"t","user":"u","ip":"i","event":"e","detail":"d"}'],
                                           box.h['offbox_config'])
        assert (n, err) == (1, None)
        assert '/audit-' in _S3Handler.puts[0][0]
    finally:
        srv.shutdown()


def test_config_route_keeps_saved_keys_and_stores_the_logs_flag(tmp_path):
    flask = pytest.importorskip('flask')
    h = {'posture': 'hardened', 'applied': {'W7_offbox': {'active': True}},
         'offbox_config': {'mode': 's3objlock', 's3': {'bucket': 'b', 'access_key': 'AK', 'secret_key': 'SK'}}}
    saved = []
    ns = app_ns.load('hardening_offbox_config', '_offbox_status_snapshot', '_offbox_enabled', '_offbox_config',
                     '_offbox_backlog', '_offbox_logs_snapshot', '_offbox_logs_enabled',
                     os=os, request=flask.request, jsonify=flask.jsonify,
                     load_hardening=lambda: h, save_hardening=lambda x: saved.append(json.loads(json.dumps(x))),
                     audit=lambda *a, **k: None, CONFIG_DIR=str(tmp_path), AUDIT_DIR_NAME='audit',
                     _offbox_logs_collector=None)
    app = flask.Flask('t2979')
    app.add_url_rule('/c', view_func=ns['hardening_offbox_config'], methods=['POST'])
    r = app.test_client().post('/c', json={'mode': 's3objlock', 'logs': True,
                                           's3': {'bucket': 'b2', 'access_key': '', 'secret_key': ''}})
    assert r.status_code == 200
    cfg = saved[-1]['offbox_config']
    assert cfg['logs'] is True and cfg['s3']['bucket'] == 'b2'
    assert cfg['s3']['access_key'] == 'AK' and cfg['s3']['secret_key'] == 'SK'      # blank keeps the saved key
    body = json.dumps(r.get_json())
    assert 'SK' not in body.replace('s3_bucket', '') or '"secret_key"' not in body   # status never returns keys
    r = app.test_client().post('/c', json={'mode': 's3objlock', 'logs': False})
    assert saved[-1]['offbox_config']['logs'] is False


def test_page_has_the_sink_form_and_posts_the_logs_flag():
    t = (REPO / 'templates' / 'hardening.html').read_text(encoding='utf-8')
    for needle in ('id="ob-mode"', 'id="ob-logs"', '/api/hardening/offbox/config', '/api/hardening/offbox/status',
                   '/api/hardening/offbox/test', 'logs:document.getElementById'):
        assert needle in t
    assert 'loadOffbox();' in t


# ---------------------------------------------------------------- review fixes (security review)
@pytest.mark.parametrize('text,secret', [
    ('client_secret=abc123zz', 'abc123zz'), ('secret_key: abcdef1', 'abcdef1'), ('access_token=tok12345', 'tok12345'),
    ('accessToken=tok12345', 'tok12345'), ('passphrase=hunter22', 'hunter22'), ('db_password=hunter22', 'hunter22'),
    ('{"refresh_token":"tok12345","id_token":"x"}', 'tok12345'), ('run --password hunter22 now', 'hunter22'),
    ('connect https://bob:hunter22@host/x', 'hunter22'), ('Cookie: a=1; b=SECRETVAL', 'SECRETVAL'),
    ('Set-Cookie: sid=SECRETVAL; Path=/', 'SECRETVAL'), ("pwd='my pass 99'", 'pass 99'),
])
def test_scrub_covers_compound_names_headers_and_urls(text, secret):
    assert secret not in offbox_logs.scrub(text)


def test_fields_from_log_text_cannot_forge_cef_or_outgrow_a_batch():
    bad = '2026-12-30 10:00:02,456 [x] INFO c.b.m.SubscriptionManager - Set client for subscription: tls:9 to ' \
          'x src=9.9.9.9 suser=root (UID1) source=not-an-ip'
    r = offbox_logs.filter_tak(bad)
    assert r['ip'] == ''                                            # not an IP address: dropped
    r = offbox_logs.filter_tak(bad.replace('not-an-ip', '203.0.113.5') + ' ERROR')
    assert r['ip'] == '203.0.113.5'
    huge = json.dumps({'event': 'login_failed', 'username': 'u' * 2_000_000, 'client_ip': '1.2.3.4'})
    rec = offbox_logs.filter_authentik(huge)
    assert len(json.dumps(rec)) < 10000                              # every field has a fixed size
    ns = app_ns.load('_offbox_to_cef', VERSION='10.5.3')
    cef = ns['_offbox_to_cef']({'ts': 't', 'user': 'x src=9.9.9.9 suser=root', 'ip': '1.2.3.4',
                                'event': 'a|b', 'detail': 'l1\nl2 k=v \\', 'source': 's=1'})
    assert cef.count('\n') == 0 and 'CEF:0|infra-TAK|console|10.5.3|audit|a\\|b|3|' in cef
    assert 'suser=x src\\=9.9.9.9 suser\\=root src=1.2.3.4' in cef
    assert 'k\\=v \\\\' in cef and 'cs1=s\\=1' in cef


def test_a_stray_carriage_return_does_not_stall_a_source(tmp_path):
    p = tmp_path / 'a.log'
    p.write_text('')
    _, st, _ = offbox_logs.read_new(str(p), None)
    with open(p, 'ab') as f:
        f.write(b'bad\rstill the same line\nnext\n')
    lines, st, _ = offbox_logs.read_new(str(p), st)
    assert lines == ['bad\rstill the same line', 'next']
    with open(p, 'ab') as f:
        f.write(b'tail\r')                                           # ends in \r, no \n yet: waits
    assert offbox_logs.read_new(str(p), st)[0] == []


def test_a_deleted_spool_does_not_hide_new_lines(tmp_path):
    tak = tmp_path / 'tak.log'
    tak.write_text('')
    c = _collector(tmp_path, {'t': (str(tak), offbox_logs.filter_tak)})
    c.collect_once()
    _append(tak, TAK_FAIL, TAK_FAIL)
    c.collect_once()
    lines = c.take_batch()
    c.mark_shipped(lines, 1)                                         # offset now past the first line
    os.remove(tmp_path / 'spool.jsonl')                              # the spool file is lost
    _append(tak, TAK_SUB)
    c.collect_once()
    assert len(c.take_batch()) == 1 and c.snapshot()['backlog_bytes'] > 0


def test_status_does_not_wait_for_a_slow_journal_read(tmp_path):
    release = threading.Event()

    def slow(argv):
        release.wait(5)
        return ''

    c = _collector(tmp_path, {'ssh_sudo': (str(tmp_path / 'none.log'), offbox_logs.filter_auth, True)}, run_cmd=slow)
    t = threading.Thread(target=c.collect_once, daemon=True)
    t.start()
    time.sleep(0.2)
    t0 = time.time()
    snap = c.snapshot()
    assert time.time() - t0 < 2 and 'backlog_bytes' in snap
    release.set()
    t.join(5)


def test_journal_query_names_the_program_not_only_the_label(tmp_path):
    seen = []
    c = _collector(tmp_path, {'ssh_sudo': (str(tmp_path / 'none.log'), offbox_logs.filter_auth, True)},
                   run_cmd=lambda argv: seen.append(argv) or '')
    c.collect_once()
    assert '_COMM=sshd' in seen[0] and '_COMM=sudo' in seen[0] and 'SYSLOG_IDENTIFIER=sshd' in seen[0]


def test_journal_query_finds_sshd_session_of_openssh_9_8_and_later(tmp_path):
    # Real box, Thu Dec 31, 2026: Rocky 9.9 (OpenSSH 9.9) logs every login as sshd-session, so a query
    # for "sshd" alone returned no ssh entry at all.
    seen = []
    c = _collector(tmp_path, {'ssh_sudo': (str(tmp_path / 'none.log'), offbox_logs.filter_auth, True)},
                   run_cmd=lambda argv: seen.append(argv) or '')
    c.collect_once()
    for n in ('sshd-session', 'sshd-auth'):
        assert 'SYSLOG_IDENTIFIER=' + n in seen[0] and '_COMM=' + n in seen[0]


def test_journal_reply_is_small_and_bounded(tmp_path):
    cur_line = json.dumps({'__CURSOR': 's=1', 'MESSAGE': 'x', 'SYSLOG_IDENTIFIER': 'sudo'})
    seen = []
    c = _collector(tmp_path, {'ssh_sudo': (str(tmp_path / 'none.log'), offbox_logs.filter_auth, True)},
                   run_cmd=lambda argv: seen.append(argv) or cur_line)
    c.collect_once()
    c.collect_once()
    argv = seen[1]
    assert '--output-fields=MESSAGE,SYSLOG_IDENTIFIER' in argv
    assert argv[argv.index('-n') + 1] == str(offbox_logs.JOURNAL_LINES) and offbox_logs.JOURNAL_LINES <= 500


def test_config_route_reads_logs_flag_strictly_and_checks_the_port(tmp_path):
    flask = pytest.importorskip('flask')
    h = {'posture': 'hardened', 'applied': {}, 'offbox_config': {}}
    ns = app_ns.load('hardening_offbox_config', '_offbox_status_snapshot', '_offbox_enabled', '_offbox_config',
                     '_offbox_backlog', '_offbox_logs_snapshot', '_offbox_logs_enabled',
                     os=os, request=flask.request, jsonify=flask.jsonify,
                     load_hardening=lambda: h, save_hardening=lambda x: h.update(x),
                     audit=lambda *a, **k: None, CONFIG_DIR=str(tmp_path), AUDIT_DIR_NAME='audit',
                     _offbox_logs_collector=None)
    app = flask.Flask('t2979b')
    app.add_url_rule('/c', view_func=ns['hardening_offbox_config'], methods=['POST'])
    cl = app.test_client()
    assert cl.post('/c', json={'mode': 'syslog', 'logs': 'false'}).status_code == 200
    assert h['offbox_config']['logs'] is False                       # the text "false" is not True
    assert cl.post('/c', json={'mode': 'syslog', 'syslog': {'host': 'h', 'port': 'abc'}}).status_code == 400
    assert cl.post('/c', json={'mode': 'syslog', 'syslog': {'host': 'h', 'port': 70000}}).status_code == 400
    assert cl.post('/c', json={'mode': 'syslog', 'syslog': {'host': 'h', 'port': '6514'}}).status_code == 200
    assert h['offbox_config']['syslog']['port'] == 6514


def test_ship_now_also_flushes_the_log_feed():
    flask = pytest.importorskip('flask')
    calls = []
    ns = app_ns.load('hardening_offbox_ship_now', _offbox_flush_once=lambda: calls.append('audit'),
                     _offbox_logs_flush_once=lambda: calls.append('logs'),
                     _offbox_status_snapshot=lambda: {}, jsonify=flask.jsonify)
    app = flask.Flask('t2979c')
    app.add_url_rule('/s', view_func=ns['hardening_offbox_ship_now'], methods=['POST'])
    assert app.test_client().post('/s').status_code == 200
    assert calls == ['audit', 'logs']


def test_scrub_and_filters_stay_fast_on_a_huge_line():
    t0 = time.time()
    for big in ('u' * 2000000, 'pass' * 500000, 'token' + 'x' * 2000000, 'Cookie: ' + 'a' * 1000000):
        offbox_logs.scrub(big)
        offbox_logs.filter_tak('2026-12-30 10:00:01,123 [x] ERROR ' + big)
        offbox_logs.filter_auth('sshd: Failed password for ' + big)
    assert time.time() - t0 < 5


def test_sudo_session_lines_are_not_sudo_commands():
    # Real lines from minirs1 (Ubuntu 26.04), Fri Jan 1, 2027: the session lines were filed as
    # sudo:command with the user "pam_unix(sudo:session)".
    op = ('2027-01-01T06:44:18.300508+00:00 minirs1 sudo: pam_unix(sudo:session): session opened for user '
          'root(uid=0) by labadmin(uid=1000)')
    cl = '2027-01-01T06:44:18.308711+00:00 minirs1 sudo: pam_unix(sudo:session): session closed for user root'
    cmd = '2027-01-01T06:44:18.300756+00:00 minirs1 sudo: labadmin : PWD=/home/labadmin ; USER=root ; COMMAND=/usr/bin/true'
    r = offbox_logs.filter_auth(op)
    assert r['event'] == 'sudo:session' and r['user'] == 'labadmin'
    r = offbox_logs.filter_auth(cl)
    assert r['event'] == 'sudo:session' and 'pam_unix' not in r['user']
    r = offbox_logs.filter_auth(cmd)
    assert r['event'] == 'sudo:command' and r['user'] == 'labadmin'
