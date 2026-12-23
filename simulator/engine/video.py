# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
#
# Test-video publishers (ops #2287). A scenario entity with `video: {stream: NAME}` gets a
# link rtsp://<stream host>:8554/NAME in its CoT. Nothing used to PUBLISH that stream, so
# CloudTAK, ATAK and iTAK sat on "Buffering". This module runs one `ffmpeg` per stream the
# running scenario names, publishing a generated test picture to the local MediaMTX, and
# stops them with the scenario.
#
# Safety rules (security gate):
#   * ffmpeg runs from a FIXED argument list, never through a shell. The only variable
#     parts are the stream name and the publish URL; both are checked first.
#   * the stream name must match PUBLISH_STREAM_RE in full (lowercase letters, digits, hyphen,
#     32 characters at most) before it goes into the publish URL. A scenario is untrusted input.
#   * a scenario may name a recorded synthetic video (`asset`, ops #2463) instead. The name must match
#     ASSET_RE in full, the file must be a plain file <asset dir>/<name>.ts, and it is copied to the
#     stream as it is: no decode, no encode, nothing from the scenario is drawn. It goes out over SRT.
#   * the test picture is a built-in ffmpeg test source. No text is drawn, so no callsign, title or
#     other scenario text ever reaches ffmpeg (no drawtext, no font file, no input file).
#   * the publish URL must be rtsp:// with a plain host and port; `-protocol_whitelist` limits
#     ffmpeg to the rtsp, tcp and rtp protocols.
#   * ffmpeg's output goes to /dev/null, so the publish password never reaches a log line,
#     the status API or an error text (a start error is also scrubbed). It is in the argument
#     list of the ffmpeg process inside this container, which is the only way ffmpeg takes a login.
#   * at most MAX_STREAMS publishers at one time (the scenario check refuses more), one thread
#     each; they die with the scenario.
import collections
import os
import re
import subprocess
import threading
import time
from urllib.parse import quote

from .scenario import ASSET_RE, MAX_VIDEO_STREAMS

MAX_STREAMS = MAX_VIDEO_STREAMS
FFMPEG = 'ffmpeg'
ASSET_SUBDIR = 'fmv'                    # inside the scenarios folder, so there is no new mount
PUBLISH_STREAM_RE = re.compile(r'[a-z0-9][a-z0-9-]{0,31}')
_URL_RE = re.compile(r'rtsp://[A-Za-z0-9][A-Za-z0-9._-]{0,252}(?::[0-9]{1,5})?')
_SRT_RE = re.compile(r'srt://[A-Za-z0-9][A-Za-z0-9._-]{0,252}:[0-9]{1,5}')
EARLY_EXIT_S = 5.0                      # a publisher that dies this soon was probably refused
RESTART_DELAY_S = (2, 5, 10, 30)        # watchdog back-off; the last value repeats
STOP_WAIT_S = 3.0

# One look per stream so the drone and the camera are told apart on screen. testsrc2 and
# smptebars are built into ffmpeg: no font file, no network, no input file.
_SOURCES = {'testsrc2': 'testsrc2=size=640x360:rate=15',
            'smptebars': 'smptebars=size=640x360:rate=15'}


def _source_for(stream):
    return _SOURCES['smptebars' if sum(stream.encode()) % 2 else 'testsrc2']


def valid_stream(name):
    return isinstance(name, str) and PUBLISH_STREAM_RE.fullmatch(name) is not None


def valid_base(url):
    return isinstance(url, str) and _URL_RE.fullmatch(url) is not None


def valid_srt(url):
    return isinstance(url, str) and _SRT_RE.fullmatch(url) is not None


def asset_file(folder, name):
    """The path of a synthetic video, or None when the name is bad or there is no such plain file."""
    if not folder or not isinstance(name, str) or not ASSET_RE.fullmatch(name):
        return None
    p = os.path.join(folder, name + '.ts')
    return p if os.path.isfile(p) and not os.path.islink(p) else None


def _asset_input(path):
    # -c copy -copy_unknown keeps the KLV metadata stream; `file` is needed to read the video itself
    return ['-re', '-protocol_whitelist', 'file', '-f', 'mpegts', '-stream_loop', '-1', '-i', path,
            '-map', '0:v:0', '-map', '0:d?', '-c', 'copy', '-copy_unknown']


def build_asset_argv(stream, srt, path, user='', password=''):
    """The ffmpeg argument list that plays a synthetic video in a loop. SRT, not RTSP: ffmpeg refuses
    to send KLV over RTSP ("Unsupported codec klv", seen on 6.1.1 and 9.0.2, ops #2463)."""
    if not valid_stream(stream):
        raise ValueError('invalid stream name')
    if not valid_srt(srt):
        raise ValueError('invalid SRT publish URL')
    who = f':{user}:{password}' if user else ''
    return [FFMPEG, '-hide_banner', '-loglevel', 'error', '-nostdin', *_asset_input(path),
            '-protocol_whitelist', 'srt', '-f', 'mpegts',
            f'{srt}?mode=caller&pkt_size=1316&streamid={quote(f"publish:{stream}{who}", safe="")}']


def build_argv(stream, base, user='', password=''):
    """The ffmpeg argument list for one stream. Raises ValueError on a bad name or URL.
    The result is a list: it is never joined or passed to a shell."""
    if not valid_stream(stream):
        raise ValueError('invalid stream name')
    if not valid_base(base):
        raise ValueError('invalid publish URL')
    scheme, rest = base.split('://', 1)
    auth = f'{quote(user, safe="")}:{quote(password, safe="")}@' if user else ''
    target = f'{scheme}://{auth}{rest}/{stream}'
    return [FFMPEG, '-hide_banner', '-loglevel', 'error', '-nostdin',
            '-re', '-f', 'lavfi', '-i', _source_for(stream),
            '-an', '-c:v', 'libx264', '-preset', 'ultrafast', '-tune', 'zerolatency',
            '-threads', '1', '-pix_fmt', 'yuv420p', '-g', '30', '-b:v', '400k',
            '-protocol_whitelist', 'rtsp,tcp,rtp',
            '-f', 'rtsp', '-rtsp_transport', 'tcp', target]


class Publishers:
    """Starts, watches and stops the ffmpeg publishers of one run.

    `base` is the publish URL (rtsp://host:8554); '' turns the whole thing off, which is
    what a box with no MediaMTX, or a MediaMTX on another box, gets."""

    def __init__(self, base, user, password, log, popen=subprocess.Popen, max_streams=MAX_STREAMS,
                 asset_dir=None, srt=None):
        self.base = (base or '').rstrip('/')
        self.user = user or ''
        self.password = password or ''
        self.log = log
        self._popen = popen
        self.max_streams = max_streams
        self.asset_dir = asset_dir
        self.srt = srt if valid_srt(srt) else ''   # '' = no KLV-capable way in: the test picture is used
        self._assets = {}                  # stream -> asset name (a restart by watch() needs it too)
        self._lock = threading.Lock()
        self._procs = {}                   # stream -> Popen
        self._fails = collections.Counter()
        self._next_try = {}                # stream -> monotonic time
        self._started = {}                 # stream -> monotonic start time
        self._stopped = False
        self._warned = set()
        if self.base and not valid_base(self.base):
            self.log('video: publish URL is not valid; no test video will be published')
            self.base = ''

    @property
    def enabled(self):
        return bool(self.base)

    def _redact(self, text):
        text = str(text)
        for secret in (self.password, quote(self.password, safe='')):
            if secret:
                text = text.replace(secret, '***')
        return text

    def _warn_once(self, key, msg):
        if key not in self._warned:
            self._warned.add(key)
            self.log(msg)

    def ensure(self, stream, asset=None):
        """Make sure a publisher runs for `stream` (idempotent, cheap). Returns True when
        one is running after the call."""
        if not self.base or self._stopped:
            return False
        with self._lock:
            p = self._procs.get(stream)
            if p is not None and p.poll() is None:
                return True
            if self._stopped:
                return False
            if not valid_stream(stream):
                self._warn_once(('name', stream), 'video: a stream name is not publishable (use lowercase letters, '
                                'digits and hyphens, 32 characters at most); it keeps its link and gets no test picture')
                return False
            if p is None and len(self._procs) >= self.max_streams:
                self._warn_once('max', f'video: more than {self.max_streams} streams; the extra ones get no test picture')
                return False
            now = time.monotonic()
            if now < self._next_try.get(stream, 0):
                return False
            if asset:
                self._assets[stream] = asset
            asset = self._assets.get(stream)
            path = asset_file(self.asset_dir, asset) if asset and self.srt else None
            if asset and path is None:
                self._warn_once(('asset', stream), f'video: the synthetic video for {stream} is missing, or this box cannot play it; it gets the test picture')
            try:
                argv = (build_asset_argv(stream, self.srt, path, self.user, self.password) if path
                        else build_argv(stream, self.base, self.user, self.password))
                self._procs[stream] = self._popen(argv, stdin=subprocess.DEVNULL,
                                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                                  close_fds=True, shell=False)
            except (OSError, ValueError) as e:
                self._fails[stream] += 1
                self._next_try[stream] = now + self._delay(stream)
                self._warn_once(('start', stream), f'video: could not start the publisher for {stream}: {self._redact(e)}')
                return False
            if p is not None:
                self._fails[stream] += 1
                self._next_try[stream] = now + self._delay(stream)
                if now - self._started.get(stream, 0) < EARLY_EXIT_S:
                    self._warn_once(('early', stream), f'video: the publisher for {stream} stopped right after it '
                                    'started; MediaMTX may refuse this stream name or login. It tries again.')
                self.log(f'video: publisher for {stream} had stopped; started again')
            else:
                self.log(f'video: publishing test video {stream}')
            self._started[stream] = now
            return True

    def _delay(self, stream):
        n = max(1, self._fails[stream])
        return RESTART_DELAY_S[min(n, len(RESTART_DELAY_S)) - 1]

    def watch(self):
        """Called from the run loop: restart a publisher that died (MediaMTX restarted)."""
        for s in list(self._procs):
            self.ensure(s)

    def stop(self):
        """Stop every publisher. Safe to call twice."""
        with self._lock:
            self._stopped = True
            procs = list(self._procs.items())
            self._procs.clear()
        for _s, p in procs:
            try:
                p.terminate()
            except OSError:
                pass
        deadline = time.monotonic() + STOP_WAIT_S
        for _s, p in procs:
            try:
                p.wait(timeout=max(0.1, deadline - time.monotonic()))
            except Exception:
                try:
                    p.kill()
                except OSError:
                    pass
        if procs:
            self.log(f'video: stopped {len(procs)} test video publisher(s)')

    def status(self):
        """For the status API: names and counts only, never the URL or the login."""
        with self._lock:
            live = sorted(s for s, p in self._procs.items() if p.poll() is None)
        return {'enabled': self.enabled, 'streams': live}
