# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
#
# Test-video publishers (ops #2287). A scenario entity with `video: {stream: NAME}` gets a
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
import os
import re
import subprocess

from . import video
from .scenario import ASSET_RE

ASSET_SUBDIR = 'fmv'                    # inside the scenarios folder, so there is no new mount
_SRT_RE = re.compile(r'srt://[A-Za-z0-9][A-Za-z0-9._-]{0,252}:[0-9]{1,5}')


def valid_srt(url):
    return isinstance(url, str) and _SRT_RE.fullmatch(url) is not None


def asset_file(folder, name):
    """The path of a synthetic video, or None when the name is bad or there is no such plain file."""
    if not folder or not isinstance(name, str) or not ASSET_RE.fullmatch(name):
        return None
    p = os.path.join(folder, name + '.ts')
    return p if os.path.isfile(p) and not os.path.islink(p) else None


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

    def ensure(self, stream, asset=None):
        if asset and self.enabled:
            self._assets[stream] = asset
        return super().ensure(stream)

    def _start(self, argv, **kw):
        """Called by Publishers with the test-picture arguments; their last item ends in /<stream>."""
        stream = argv[-1].rsplit('/', 1)[-1]
        asset = self._assets.get(stream)
        if not asset:
            return self._real_popen(argv, **kw)
        path = asset_file(self.asset_dir, asset) if self.srt else None
        if path is None:
            self._warn_once(('asset', stream), f'video: the synthetic video for {stream} is missing, or this box '
                                               'cannot play it; it gets the test picture')
            return self._real_popen(argv, **kw)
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
