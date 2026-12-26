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
"""The Simulator publish password is not in the ffmpeg arguments (ops #2332).

The test-video publisher (ops #2287) put the MediaMTX publish login into the RTSP URL it gave to
ffmpeg, so `docker top` and the host `ps` showed it. ffmpeg has no login option for RTSP output,
so the engine now runs a small relay on 127.0.0.1: ffmpeg publishes to it with no login and the
relay adds the login to each request it forwards.

Proof test: test_the_ffmpeg_arguments_carry_no_password_and_no_userinfo fails on the base (the
URL held `user:password@`) and passes with the fix. test_the_relay_adds_the_login_to_a_real_publish
shows the stream still gets its login.
"""

import base64
import pathlib
import socket
import sys
import threading
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / 'simulator'))
sys.path.insert(0, str(REPO))

from engine import rtsp_auth, video  # noqa: E402

SECRET = 'Zq9!pW:x/y@7#Sim'
USER = 'simulator'


class FakeProc:
    def __init__(self, argv, **kw):
        self.argv = argv
        self.kw = kw
        self.dead = False

    def poll(self):
        return 0 if self.dead else None

    def terminate(self):
        self.dead = True

    def kill(self):
        self.dead = True

    def wait(self, timeout=None):
        return 0


def _pubs(base='rtsp://127.0.0.1:8554', user=USER, password=SECRET):
    procs, logs = [], []

    def popen(argv, **k):
        p = FakeProc(argv, **k)
        procs.append(p)
        return p
    return video.Publishers(base, user, password, logs.append, popen=popen), procs, logs


class FakeUpstream:
    """A MediaMTX stand-in: accepts one connection and records every byte it receives."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(2)
        self.port = self.sock.getsockname()[1]
        self.got = bytearray()
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        try:
            c, _ = self.sock.accept()
            c.settimeout(3)
            while True:
                d = c.recv(65536)
                if not d:
                    break
                self.got += d
                if b'END-OF-TEST' in self.got:
                    c.sendall(b'RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n')
                    self.done.set()
        except OSError:
            pass
        self.done.set()

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


# ── PROOF: the arguments of the ffmpeg process ────────────────────────────────

def test_the_ffmpeg_arguments_carry_no_password_and_no_userinfo():
    """PROOF. `docker top` and `ps` show exactly this list."""
    p, procs, _ = _pubs()
    try:
        assert p.ensure('uas1') and p.ensure('cam-north')
        for proc in procs:
            line = ' '.join(proc.argv)
            assert SECRET not in line
            assert 'Zq9' not in line and 'p%40' not in line.lower() and '%3a' not in line.lower()
            assert USER not in line
            assert '@' not in line
            assert proc.argv[-1].startswith('rtsp://127.0.0.1:')
    finally:
        p.stop()


def test_build_argv_has_no_login_parameter_and_never_adds_one():
    import inspect
    assert list(inspect.signature(video.build_argv).parameters) == ['stream', 'base']
    argv = video.build_argv('uas1', 'rtsp://127.0.0.1:8554')
    assert argv[-1] == 'rtsp://127.0.0.1:8554/uas1' and '@' not in ' '.join(argv)
    # a URL that already carries a login is not a valid publish URL
    assert not video.valid_base('rtsp://u:p@127.0.0.1:8554')


def test_no_login_set_means_a_direct_publish_and_no_relay():
    p, procs, _ = _pubs(base='rtsp://host.docker.internal:8554', user='', password='')
    assert p.ensure('uas1')
    assert procs[0].argv[-1] == 'rtsp://host.docker.internal:8554/uas1'
    assert p._relay is None


def test_the_relay_stops_with_the_publishers():
    p, procs, _ = _pubs()
    assert p.ensure('uas1')
    port = p._relay.local_port
    p.stop()
    assert p._relay is None
    s = socket.socket()
    s.settimeout(1)
    try:
        s.connect(('127.0.0.1', port))
        refused = False
    except OSError:
        refused = True
    finally:
        s.close()
    assert refused


def test_a_relay_that_cannot_start_publishes_nothing_and_never_falls_back_to_the_arguments(monkeypatch):
    def boom(self):
        raise OSError('no socket for the password ' + SECRET)
    monkeypatch.setattr(rtsp_auth.AuthRelay, 'start', boom)
    p, procs, logs = _pubs()
    assert p.ensure('uas1') is False
    assert procs == []                                  # ffmpeg never started
    assert logs and all(SECRET not in m for m in logs)  # the start error is scrubbed


def test_the_relay_listens_on_loopback_only():
    r = rtsp_auth.AuthRelay('127.0.0.1', 8554, USER, SECRET, lambda m: None)
    try:
        port = r.start()
        assert r._sock.getsockname()[0] == '127.0.0.1' and r._sock.getsockname()[1] == port
    finally:
        r.stop()


# ── the relay: what the server receives ───────────────────────────────────────

def _login_line():
    return rtsp_auth.basic_header(USER, SECRET)


def test_the_header_is_basic_with_the_exact_login():
    line = _login_line()
    assert line.startswith(b'Authorization: Basic ')
    assert base64.b64decode(line.split(b' ')[2]).decode() == f'{USER}:{SECRET}'


def test_every_request_gets_the_login_and_a_client_login_is_replaced():
    rw = rtsp_auth.RequestRewriter(_login_line())
    out = rw.feed(b'OPTIONS rtsp://127.0.0.1:1/uas1 RTSP/1.0\r\nCSeq: 1\r\nAuthorization: Basic ZXZpbDpldmls\r\n'
                  b'authorization: Digest x\r\n\r\n')
    assert out.count(b'Authorization:') == 1 and b'ZXZpbDpldmls' not in out and b'Digest' not in out
    assert out.startswith(b'OPTIONS rtsp://127.0.0.1:1/uas1 RTSP/1.0\r\nAuthorization: Basic ')
    assert out.endswith(b'CSeq: 1\r\n\r\n')


def test_a_body_and_interleaved_frames_pass_through_unchanged_in_any_split():
    sdp = b'v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=x\r\n'
    req = (b'ANNOUNCE rtsp://127.0.0.1:1/uas1 RTSP/1.0\r\nCSeq: 2\r\nContent-Type: application/sdp\r\n'
           b'Content-Length: %d\r\n\r\n' % len(sdp)) + sdp
    frame = b'$\x00\x00\x08' + bytes(range(8))
    frame2 = b'$\x01\x00\x03\r\n\r'                      # binary data that looks like a header end
    keepalive = b'GET_PARAMETER rtsp://127.0.0.1:1/uas1 RTSP/1.0\r\nCSeq: 9\r\n\r\n'
    stream = req + frame + frame2 + keepalive
    for step in (1, 3, 7, len(stream)):
        rw = rtsp_auth.RequestRewriter(_login_line())
        out = b''.join(rw.feed(stream[i:i + step]) for i in range(0, len(stream), step))
        assert out.count(b'Authorization: Basic ') == 2              # ANNOUNCE and GET_PARAMETER
        assert sdp in out and frame in out and frame2 in out
        assert out.index(b'ANNOUNCE') < out.index(sdp) < out.index(frame) < out.index(b'GET_PARAMETER')
        stripped = out.replace(_login_line() + b'\r\n', b'')
        assert stripped == stream                                    # nothing else changed


def test_a_bad_stream_is_refused_not_forwarded():
    for bad in (b'GET / HTTP/1.1\r\nHost: x\r\n\r\n',                                   # not RTSP
                b'OPTIONS * RTSP/1.0\r\nContent-Length: 99999999\r\n\r\n',               # body too big
                b'OPTIONS * RTSP/1.0\r\nContent-Length: abc\r\n\r\n',
                b'OPTIONS * RTSP/1.0\r\n' + b'X: ' + b'a' * 20000 + b'\r\n'):             # head too long
        rw = rtsp_auth.RequestRewriter(_login_line())
        try:
            rw.feed(bad)
        except ValueError:
            continue
        raise AssertionError(f'forwarded {bad[:30]!r}')


def test_the_relay_adds_the_login_to_a_real_publish():
    """The whole path with real sockets: Publishers starts the relay, a client (standing in for
    ffmpeg) talks to it with no login, the upstream receives the request WITH the login."""
    up = FakeUpstream()
    p, procs, _ = _pubs(base=f'rtsp://127.0.0.1:{up.port}')
    try:
        assert p.ensure('uas1')
        local = int(procs[0].argv[-1].split(':')[2].split('/')[0])
        assert local != up.port
        c = socket.create_connection(('127.0.0.1', local), timeout=3)
        c.sendall(b'ANNOUNCE rtsp://127.0.0.1:%d/uas1 RTSP/1.0\r\nCSeq: 1\r\nContent-Length: 11\r\n\r\nEND-OF-TEST' % local)
        reply = c.recv(1024)
        c.close()
        assert reply.startswith(b'RTSP/1.0 200 OK')                  # the answer comes back unchanged
        assert up.done.wait(3)
        got = bytes(up.got)
        assert got.startswith(b'ANNOUNCE ')
        assert b'Authorization: Basic ' + base64.b64encode(f'{USER}:{SECRET}'.encode()) in got
        assert got.endswith(b'END-OF-TEST')
    finally:
        p.stop()
        up.close()


def test_a_wrong_target_in_the_client_request_does_not_change_where_the_relay_connects():
    """The relay connects to ONE fixed upstream; the URL a client writes is only forwarded text."""
    up = FakeUpstream()
    p, procs, _ = _pubs(base=f'rtsp://127.0.0.1:{up.port}')
    try:
        assert p.ensure('uas1')
        local = int(procs[0].argv[-1].split(':')[2].split('/')[0])
        c = socket.create_connection(('127.0.0.1', local), timeout=3)
        c.sendall(b'ANNOUNCE rtsp://10.9.9.9:554/evil RTSP/1.0\r\nCSeq: 1\r\nContent-Length: 11\r\n\r\nEND-OF-TEST')
        c.recv(1024)
        c.close()
        assert up.done.wait(3) and b'END-OF-TEST' in bytes(up.got)   # it reached the fixed upstream
    finally:
        p.stop()
        up.close()


def test_the_password_is_never_in_a_relay_log_line():
    logs = []
    r = rtsp_auth.AuthRelay('127.0.0.1', 1, USER, SECRET, logs.append)     # port 1: nothing listens
    try:
        port = r.start()
        c = socket.create_connection(('127.0.0.1', port), timeout=3)
        c.settimeout(3)
        try:
            c.recv(10)
        except OSError:
            pass
        c.close()
        for _ in range(30):
            if logs:
                break
            threading.Event().wait(0.1)
    finally:
        r.stop()
    assert logs and all(SECRET not in m and USER not in m for m in logs)


def test_the_source_has_no_shell_no_file_and_no_login_in_a_command():
    src = (REPO / 'simulator' / 'engine' / 'rtsp_auth.py').read_text()
    for bad in ('shell=True', 'os.system', 'subprocess', 'open(', 'eval(', 'exec('):
        assert bad not in src, bad
    vsrc = (REPO / 'simulator' / 'engine' / 'video.py').read_text()
    assert 'build_argv(stream, self._publish_base())' in vsrc


def test_the_engine_health_says_it_publishes_through_the_relay():
    body = (REPO / 'simulator' / 'engine' / 'control.py').read_text()
    assert "'video_login': 'relay'" in body


# ── PROOF 2 (box test, Mon Dec 21): idle is counted for both directions together ─────
# On the home box every stream dropped at exactly 120 s: ffmpeg (the publisher) sends all the
# media and MediaMTX sends almost nothing back, so a read timeout on the server side alone
# closed a healthy stream. Scaled down here: idle limit 1.2 s, the check lasts 3.6 s.

class QuietUpstream:
    """Accepts one connection, counts what it receives, never sends, records the end of stream."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(2)
        self.port = self.sock.getsockname()[1]
        self.received = 0
        self.eof = threading.Event()
        self.conn = None
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        try:
            c, _ = self.sock.accept()
            self.conn = c
            c.settimeout(10)
            while True:
                d = c.recv(65536)
                if not d:
                    break
                self.received += len(d)
        except OSError:
            pass
        self.eof.set()

    def close(self):
        for x in (self.conn, self.sock):
            try:
                if x:
                    x.close()
            except OSError:
                pass


@pytest.fixture
def fast_idle(monkeypatch):
    monkeypatch.setattr(rtsp_auth, 'IDLE_TIMEOUT_S', 1.2)
    monkeypatch.setattr(rtsp_auth, 'TICK_S', 0.1, raising=False)


def _relay_to(up):
    r = rtsp_auth.AuthRelay('127.0.0.1', up.port, USER, SECRET, lambda m: None)
    return r, r.start()


def test_a_publisher_that_keeps_sending_is_never_closed_for_idle_PROOF(fast_idle):
    """PROOF (red on 83924fe7: the relay closed the pair at the idle limit although the client
    kept sending). The server sends nothing, the client sends media every 0.1 s for 3x the limit."""
    up = QuietUpstream()
    r, port = _relay_to(up)
    try:
        c = socket.create_connection(('127.0.0.1', port), timeout=3)
        c.sendall(b'ANNOUNCE rtsp://127.0.0.1/uas1 RTSP/1.0\r\nCSeq: 1\r\n\r\n')
        sent = 0
        t0 = time.monotonic()
        while time.monotonic() - t0 < 3.6:
            c.sendall(b'$\x00\x00\x04abcd')
            sent += 8
            time.sleep(0.1)
            assert not up.eof.is_set(), f'relay closed a live publish after {time.monotonic() - t0:.1f} s'
        time.sleep(0.3)
        assert not up.eof.is_set()
        assert up.received >= sent                       # every media byte arrived, plus the login line
        c.close()
    finally:
        r.stop()
        up.close()


def test_a_viewer_that_only_receives_is_never_closed_for_idle(fast_idle):
    """The other direction: the server sends all the media, the client sends nothing."""
    srv = socket.socket()
    srv.bind(('127.0.0.1', 0))
    srv.listen(1)
    stop = threading.Event()

    def feed():
        c, _ = srv.accept()
        try:
            while not stop.is_set():
                c.sendall(b'$\x00\x00\x04abcd')
                time.sleep(0.1)
        except OSError:
            pass
        c.close()
    threading.Thread(target=feed, daemon=True).start()
    r = rtsp_auth.AuthRelay('127.0.0.1', srv.getsockname()[1], USER, SECRET, lambda m: None)
    port = r.start()
    try:
        c = socket.create_connection(('127.0.0.1', port), timeout=3)
        c.settimeout(0.5)
        got = 0
        t0 = time.monotonic()
        while time.monotonic() - t0 < 3.6:
            d = c.recv(4096)
            assert d, f'relay closed a live stream after {time.monotonic() - t0:.1f} s'
            got += len(d)
        assert got > 8 * 20
        c.close()
    finally:
        stop.set()
        r.stop()
        srv.close()


def test_a_connection_silent_in_both_directions_is_still_closed_after_the_idle_limit(fast_idle):
    """The limit still works: a dead pair does not hold a slot for ever."""
    up = QuietUpstream()
    r, port = _relay_to(up)
    try:
        c = socket.create_connection(('127.0.0.1', port), timeout=3)
        c.sendall(b'OPTIONS rtsp://127.0.0.1/ RTSP/1.0\r\nCSeq: 1\r\n\r\n')
        t0 = time.monotonic()
        assert up.eof.wait(4), 'a pair silent in both directions was never closed'
        assert 1.0 <= time.monotonic() - t0 <= 3.0
        c.settimeout(2)
        assert c.recv(10) == b''                         # the client side was closed too
        c.close()
    finally:
        r.stop()
        up.close()


def test_a_closed_client_frees_the_upstream_at_once_not_after_the_idle_limit(fast_idle):
    up = QuietUpstream()
    r, port = _relay_to(up)
    try:
        c = socket.create_connection(('127.0.0.1', port), timeout=3)
        c.sendall(b'OPTIONS rtsp://127.0.0.1/ RTSP/1.0\r\nCSeq: 1\r\n\r\n')
        time.sleep(0.3)
        c.close()
        t0 = time.monotonic()
        assert up.eof.wait(1.0)
        assert time.monotonic() - t0 < 1.0
    finally:
        r.stop()
        up.close()
