# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
#
# Playback of recorded synthetic videos (ops #2463). A scenario may name one (`video.asset`); it is then
# sent instead of the test picture. Everything else (one ffmpeg per stream, restarts, limits, the
# test picture itself) is video.Publishers, unchanged.
#
# Safety rules (security gate):
#   * the asset name must match ASSET_RE in full and be a plain file <asset dir>/<name>.ts. It is
#     copied to the stream as it is: no decode, no encode, nothing from the scenario is drawn.
#   * it goes out over SRT, because ffmpeg refuses to send KLV over RTSP ("Unsupported codec klv", seen
#     on 6.1.1 and 9.0.2). The URL must be srt:// with a plain host and port.
#   * the publish login is NOT in the ffmpeg argument list, where `docker top` and `ps` show it (the
#     same rule as ops #2332 for RTSP). ffmpeg reads it as an option preset from a pipe only it holds:
#     nothing on disk, no login in the environment.
#   * <name>.json says where the camera flies (`track`), so that the marker on the map stays with the
#     picture. Every value is checked; a file that fails moves nothing.
import bisect
import json
import math
import os
import re
import subprocess
import time

from . import geo, video
from .scenario import ASSET_RE

ASSET_SUBDIR = 'fmv'                    # inside the scenarios folder, so there is no new mount
TRACK_MAX_BYTES, TRACK_MAX_ROWS, TRACK_MAX_S = 1_000_000, 10_000, 3600
_SRT_RE = re.compile(r'srt://[A-Za-z0-9][A-Za-z0-9._-]{0,252}:[0-9]{1,5}')


def valid_srt(url):
    return isinstance(url, str) and _SRT_RE.fullmatch(url) is not None


def asset_file(folder, name):
    """The path of a synthetic video, or None when the name is bad or there is no such plain file."""
    if not folder or not isinstance(name, str) or not ASSET_RE.fullmatch(name):
        return None
    p = os.path.join(folder, name + '.ts')
    return p if os.path.isfile(p) and not os.path.islink(p) else None


def _num(v, low, high):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not low <= v <= high:      # NaN fails too
        raise ValueError('a value is missing or out of range')
    return float(v)


def load_track(folder, name):
    """The flight of a synthetic video: {'unit', 'center', 'seconds', 'rows': [(t, lat, lon, hae, heading, look)]}.
    `look` is where the camera points before any sweep; a row without it (an older video) looks along the heading.
    None when the video has none (made before ops #2463 wrote it) or when a value in it is not possible."""
    path = asset_file(folder, name)
    path = path and path[:-3] + '.json'
    try:
        if not path or os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > TRACK_MAX_BYTES:
            return None
        with open(path, encoding='utf-8') as f:
            d = json.load(f)
        seconds, rows = _num(d['seconds'], 0.1, TRACK_MAX_S), d['track']
        if not isinstance(d['unit'], str) or not isinstance(rows, list) or not 1 <= len(rows) <= TRACK_MAX_ROWS:
            return None
        lat, lon = d['center']
        out = [(_num(t, 0, seconds), _num(la, -90, 90), _num(lo, -180, 180), _num(h, -1000, 100000), _num(hd, 0, 360),
                _num(*(look or [hd]), 0, 360)) for t, la, lo, h, hd, *look in rows]
        if out[0][0] != 0 or any(b[0] <= a[0] for a, b in zip(out, out[1:])):
            return None
        return {'unit': d['unit'], 'center': (_num(lat, -90, 90), _num(lon, -180, 180)), 'seconds': seconds, 'rows': out}
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return None


def track_at(track, t):
    """(lat, lon, hae, heading, speed, look) of the camera `t` seconds into the video."""
    rows = track['rows']
    i = bisect.bisect_right(rows, (t, math.inf)) - 1
    if i >= len(rows) - 1:                                  # the last frame, or a camera that is one row
        i, t = max(0, len(rows) - 2), rows[-1][0]
    a, b = rows[i], rows[min(i + 1, len(rows) - 1)]
    span = b[0] - a[0]
    f = (t - a[0]) / span if span else 0.0
    lat, lon = geo.gc_interpolate(a[1], a[2], b[1], b[2], f)
    heading, look = ((a[k] + ((b[k] - a[k] + 180.0) % 360.0 - 180.0) * f) % 360.0 for k in (4, 5))
    return lat, lon, a[3] + (b[3] - a[3]) * f, heading, geo.gc_distance_m(a[1], a[2], b[1], b[2]) / span if span else 0.0, look


def login_preset(stream, user='', password=''):
    """The ffmpeg preset (one `option=value` line) that names the stream and carries the login."""
    if not video.valid_stream(stream):
        raise ValueError('invalid stream name')
    who = f':{user}:{password}' if user else ''
    if re.search(r'[\x00-\x1f\x7f]', who) or len(who) > 400:      # a line break would start a second option
        raise ValueError('the publish login cannot be used for SRT')
    return f'streamid=publish:{stream}{who}\n'.encode('utf-8')


def build_asset_argv(srt, path, login_fd):
    """The ffmpeg argument list that plays a synthetic video in a loop. `login_fd` is the open file
    ffmpeg reads the stream name and login from."""
    if not valid_srt(srt):
        raise ValueError('invalid SRT publish URL')
    # -c copy -copy_unknown keeps the KLV metadata stream; `file` is needed to read the video itself
    return [video.FFMPEG, '-hide_banner', '-loglevel', 'error', '-nostdin',
            '-re', '-protocol_whitelist', 'file', '-f', 'mpegts', '-stream_loop', '-1', '-i', path,
            '-map', '0:v:0', '-map', '0:d?', '-c', 'copy', '-copy_unknown',
            '-fpre', f'/dev/fd/{int(login_fd)}', '-protocol_whitelist', 'srt', '-f', 'mpegts',
            f'{srt}?mode=caller&pkt_size=1316']


class AssetPublishers(video.Publishers):
    """video.Publishers that sends a recorded video for the streams that name one."""

    def __init__(self, base, user, password, log, popen=subprocess.Popen, max_streams=video.MAX_STREAMS,
                 asset_dir=None, srt=None):
        super().__init__(base, user, password, log, popen=self._start, max_streams=max_streams)
        self._real_popen = popen
        self.asset_dir = asset_dir
        self.srt = srt if valid_srt(srt) else ''   # '' = no KLV-capable way in: the test picture is used
        self._assets = {}                  # stream -> asset name (a restart by watch() needs it too)
        self._tracks = {}                  # stream -> flight of the video that plays now
        self._clock = {}                   # stream -> monotonic time of the video's first frame

    def ensure(self, stream, asset=None):
        if asset and self.enabled:
            self._assets[stream] = asset
        return super().ensure(stream)

    def camera(self, stream, unit):
        """Where the picture on `stream` is seen from now: (seconds into the video, center, track_at()).
        None when no synthetic video of this unit plays. A publisher sets the clock only after it lived
        EARLY_EXIT_S, so one that MediaMTX refuses does not pull the marker back at each try."""
        with self._lock:
            track, p, now = self._tracks.get(stream), self._procs.get(stream), time.monotonic()
            if track is None or track['unit'] != unit:
                return None
            if p is not None and now - self._started[stream] >= video.EARLY_EXIT_S and p.poll() is None:
                self._clock[stream] = self._started[stream]
            if stream not in self._clock:
                return None
            t = (now - self._clock[stream]) % track['seconds']
        return t, track['center'], track_at(track, t)

    def _start(self, argv, **kw):
        """Called by Publishers with the test-picture arguments; their last item ends in /<stream>."""
        stream = argv[-1].rsplit('/', 1)[-1]
        asset = self._assets.get(stream)
        if not asset:
            return self._real_popen(argv, **kw)
        path = asset_file(self.asset_dir, asset) if self.srt else None
        self._tracks[stream] = load_track(self.asset_dir, asset) if path else None
        if path is None:
            self._warn_once(('asset', stream), f'video: the synthetic video for {stream} is missing, or this box '
                                               'cannot play it; it gets the test picture')
            return self._real_popen(argv, **kw)
        if self._tracks[stream] is None:
            self._warn_once(('track', stream), f'video: {asset} has no usable flight data, so the marker on the map does not '
                                               'follow the picture; make the video again')
        preset = login_preset(stream, self.user, self.password)
        r, w = os.pipe()
        try:
            try:
                os.write(w, preset)        # far below the size of a pipe: this never waits
            finally:
                os.close(w)
            return self._real_popen(build_asset_argv(self.srt, path, r), pass_fds=(r,), **kw)
        finally:
            os.close(r)
