# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
#
# A small local RTSP relay that adds the publish login (ops #2332).
#
# Why it exists: ffmpeg's RTSP output has no option for a login. The only way to give it one is
# inside the URL, and a URL is an argument of the ffmpeg process, so `docker top` and the host
# `ps` showed the publish password (ops #2332). Now ffmpeg publishes to this relay on
# 127.0.0.1 with no login, and the relay adds an `Authorization: Basic` header to every RTSP
# request it forwards. The password stays in this Python process and in the container
# environment, never in a process argument list.
#
# Safety rules (security gate):
#   * it listens on 127.0.0.1 only (a free port the system picks) and connects to ONE fixed
#     upstream (the publish host and port, checked before it starts). A client cannot name
#     another target.
#   * only the client-to-server direction is read as RTSP; the server answer and the
#     interleaved media frames ($-framed) go through unchanged.
#   * a login the client sent itself is dropped and replaced, so ffmpeg cannot choose another one.
#   * the password is never logged; log lines carry the host, a count or a plain reason only.
#   * idle is counted for both directions together (ops #2332, box test). A publisher sends all
#     the media and gets almost nothing back, so a read timeout on the server side alone closed a
#     healthy stream at exactly 120 s. Now any byte in either direction resets one shared clock.
#   * a request head over MAX_HEAD bytes or a body over MAX_BODY bytes closes that connection.
#     At most MAX_CONNS connections at one time. Plain standard library, no shell, no file.
import base64
import selectors
import socket
import threading
import time

MAX_HEAD = 16384
MAX_BODY = 65536
MAX_CONNS = 16
CONNECT_TIMEOUT_S = 10.0
IDLE_TIMEOUT_S = 120.0     # a connection closes only when BOTH directions were silent this long
TICK_S = 5.0               # how often a quiet reader looks at the shared idle clock
_CRLF2 = b'\r\n\r\n'


def basic_header(user, password):
    token = base64.b64encode(f'{user}:{password}'.encode('utf-8')).decode('ascii')
    return f'Authorization: Basic {token}'.encode('ascii')


def inject_login(head, login_line):
    """`head` is one RTSP request head WITHOUT the final blank line. Returns the head with
    any client login dropped and `login_line` added after the request line, or None when
    the head is not an RTSP request."""
    lines = head.split(b'\r\n')
    if not lines or b' RTSP/1.0' not in lines[0] or len(lines[0]) > 4096:
        return None
    kept = [lines[0]]
    for ln in lines[1:]:
        name = ln.split(b':', 1)[0].strip().lower()
        if name in (b'authorization', b'proxy-authorization'):
            continue
        kept.append(ln)
    kept.insert(1, login_line)
    return b'\r\n'.join(kept)


def content_length(head):
    for ln in head.split(b'\r\n')[1:]:
        k, _, v = ln.partition(b':')
        if k.strip().lower() == b'content-length':
            try:
                n = int(v.strip())
            except ValueError:
                return None
            return n if 0 <= n <= MAX_BODY else None
    return 0


class _Activity:
    """One clock for a connection pair. Any byte in either direction resets it."""

    def __init__(self):
        self._t = time.monotonic()

    def touch(self):
        self._t = time.monotonic()

    def idle_s(self):
        return time.monotonic() - self._t


class _Reader:
    """recv() on a socket that gives up only when the pair was silent for IDLE_TIMEOUT_S.
    The socket keeps its own timeout for sends; reads wait with a selector in TICK_S steps."""

    def __init__(self, sock, act):
        self._sock = sock
        self._act = act
        self._sel = selectors.DefaultSelector()
        try:
            self._sel.register(sock, selectors.EVENT_READ)
        except (ValueError, KeyError) as e:          # the socket was closed before we started
            self._sel.close()
            raise OSError('closed') from e

    def recv(self, n=65536):
        """Returns the bytes, or b'' at end of stream. Raises OSError when the pair is idle too
        long or the socket was closed by the other side of the pair."""
        while True:
            if self._sock.fileno() < 0:
                raise OSError('closed')
            if self._sel.select(TICK_S):
                data = self._sock.recv(n)
                if data:
                    self._act.touch()
                return data
            if self._act.idle_s() >= IDLE_TIMEOUT_S:
                raise socket.timeout('idle')

    def close(self):
        try:
            self._sel.close()
        except (OSError, ValueError):
            pass


class RequestRewriter:
    """Turns the client byte stream into the byte stream for the server. Feed it chunks with
    `feed()`; it returns the bytes to send on. Raises ValueError on a stream it will not forward."""

    def __init__(self, login_line):
        self._login = login_line
        self._buf = bytearray()
        self._skip = 0            # bytes of an interleaved frame still to pass through

    def feed(self, data):
        self._buf += data
        out = bytearray()
        while self._buf:
            if self._skip:
                n = min(self._skip, len(self._buf))
                out += self._buf[:n]
                del self._buf[:n]
                self._skip -= n
                continue
            if self._buf[0] == 0x24:                       # '$' channel length(2) data
                if len(self._buf) < 4:
                    break
                self._skip = 4 + int.from_bytes(self._buf[2:4], 'big')
                continue
            end = bytes(self._buf).find(_CRLF2)
            if end < 0:
                if len(self._buf) > MAX_HEAD:
                    raise ValueError('request head too long')
                break
            if end > MAX_HEAD:
                raise ValueError('request head too long')
            head = bytes(self._buf[:end])
            clen = content_length(head)
            if clen is None:
                raise ValueError('bad content length')
            total = end + 4 + clen
            if len(self._buf) < total:
                break
            new = inject_login(head, self._login)
            if new is None:
                raise ValueError('not an RTSP request')
            out += new + _CRLF2 + bytes(self._buf[end + 4:total])
            del self._buf[:total]
        return bytes(out)


class AuthRelay:
    """Listens on 127.0.0.1 and forwards each connection to (host, port) with the login added."""

    def __init__(self, host, port, user, password, log):
        self.host = host
        self.port = int(port)
        self._login = basic_header(user, password)
        self.log = log
        self._sock = None
        self._lock = threading.Lock()
        self._conns = set()
        self._closed = False
        self.local_port = 0

    def start(self):
        """Bind and start accepting. Returns the local port. Raises OSError when it cannot bind."""
        with self._lock:
            if self._sock is not None:
                return self.local_port
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(('127.0.0.1', 0))
                s.listen(8)
            except OSError:
                s.close()
                raise
            self._sock = s
            self.local_port = s.getsockname()[1]
        threading.Thread(target=self._accept_loop, args=(s,), name='rtsp-auth-accept', daemon=True).start()
        return self.local_port

    def stop(self):
        with self._lock:
            self._closed = True
            s, self._sock = self._sock, None
            conns = list(self._conns)
            self._conns.clear()
        for c in [s] + conns:
            if c is None:
                continue
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                c.close()
            except OSError:
                pass

    def _accept_loop(self, s):
        while True:
            try:
                c, _addr = s.accept()
            except OSError:
                return
            with self._lock:
                if self._closed or len(self._conns) >= MAX_CONNS:
                    refuse = True
                else:
                    refuse = False
                    self._conns.add(c)
            if refuse:
                try:
                    c.close()
                except OSError:
                    pass
                continue
            threading.Thread(target=self._serve, args=(c,), name='rtsp-auth-conn', daemon=True).start()

    def _drop(self, *socks):
        for x in socks:
            with self._lock:
                self._conns.discard(x)
            try:
                x.shutdown(socket.SHUT_RDWR)       # wakes a reader of the other thread now
            except OSError:
                pass
            try:
                x.close()
            except OSError:
                pass

    def _serve(self, client):
        try:
            up = socket.create_connection((self.host, self.port), timeout=CONNECT_TIMEOUT_S)
        except OSError:
            self.log(f'video: the relay could not reach {self.host}:{self.port}')
            self._drop(client)
            return
        with self._lock:
            self._conns.add(up)
        client.settimeout(IDLE_TIMEOUT_S)      # for sends; reads use the shared idle clock
        up.settimeout(IDLE_TIMEOUT_S)
        act = _Activity()
        threading.Thread(target=self._pump_plain, args=(up, client, act), name='rtsp-auth-down', daemon=True).start()
        rw = RequestRewriter(self._login)
        reader = None
        try:
            reader = _Reader(client, act)
            while True:
                data = reader.recv()
                if not data:
                    break
                out = rw.feed(data)
                if out:
                    up.sendall(out)
        except ValueError as e:
            self.log(f'video: the relay closed a connection: {e}')
        except OSError:
            pass
        finally:
            if reader:
                reader.close()
            self._drop(client, up)

    def _pump_plain(self, src, dst, act):
        reader = None
        try:
            reader = _Reader(src, act)
            while True:
                data = reader.recv()
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            if reader:
                reader.close()
            self._drop(src, dst)
