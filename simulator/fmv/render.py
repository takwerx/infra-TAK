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
"""Renders the picture (ops #2463): a small server on 127.0.0.1, a headless Chromium that draws
one frame for each pose, and ffmpeg that takes the frames in order. No screen recording, so a
slow CPU makes the job longer and never drops a frame.
"""
import http.server
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time

PAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'page')
CESIUM = os.environ.get('FMV_CESIUM', '/opt/cesium')          # the Build/Cesium folder of the pinned npm package
CHROMIUM = os.environ.get('FMV_CHROMIUM', 'chromium')
TYPES = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.json': 'application/json', '.css': 'text/css',
         '.wasm': 'application/wasm', '.png': 'image/png', '.jpg': 'image/jpeg'}
MAX_FRAME = 20 * 1024 * 1024


class RenderError(RuntimeError):
    pass


class _Job:
    def __init__(self, spec, pack_dir, sink, on_frame):
        self.spec, self.pack_dir, self.sink, self.on_frame = spec, pack_dir, sink, on_frame
        self.next, self.error, self.over, self.lock = 0, None, threading.Event(), threading.Lock()
        self.last = time.monotonic()

    def fail(self, why):
        self.error = self.error or why
        self.over.set()


def _handler(job):
    roots = {'cesium': CESIUM, 'pack': job.pack_dir}

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *a):
            pass

        def _send(self, code, body=b'', kind='text/plain'):
            self.send_response(code)
            self.send_header('Content-Type', kind)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.split('?')[0].lstrip('/') or 'index.html'
            if path == 'job.json':
                return self._send(200, json.dumps(job.spec).encode(), TYPES['.json'])
            top, _, rest = path.partition('/')
            root, rel = (roots[top], rest) if top in roots else (PAGE, path)
            full = os.path.realpath(os.path.join(root, rel))
            if not full.startswith(os.path.realpath(root) + os.sep) or not os.path.isfile(full):
                return self._send(404)
            with open(full, 'rb') as f:
                return self._send(200, f.read(), TYPES.get(os.path.splitext(full)[1], 'application/octet-stream'))

        def do_POST(self):
            n = int(self.headers.get('Content-Length') or 0)
            if n > MAX_FRAME:
                self.close_connection = True
                return self._send(413)
            body = self.rfile.read(n)
            m = re.fullmatch(r'/frame/(\d{1,6})', self.path)
            if self.path == '/error':
                job.fail('the browser page said: ' + body.decode('utf-8', 'replace'))
            elif self.path == '/done':
                if job.next != len(job.spec['poses']):
                    job.fail(f"{job.next} of {len(job.spec['poses'])} frames came")
                job.over.set()
            elif m:
                with job.lock:
                    if int(m[1]) != job.next or body[:2] not in (b'\xff\xd8', b'\x89P'):
                        job.fail(f'frame {m[1]} came when frame {job.next} was due, or it is not a picture')
                        return self._send(409)
                    try:
                        job.sink(job.next, body)
                    except OSError as e:
                        job.fail(f'the video encoder stopped: {e}')
                        return self._send(500)
                    job.next, job.last = job.next + 1, time.monotonic()
                    job.on_frame(job.next)
            else:
                return self._send(404)
            return self._send(200)
    return H


def chromium_argv(url, profile):
    # SwiftShader draws WebGL on the CPU: no GPU is needed. --no-sandbox: the container drops every capability and runs
    # as its own user, and the page loads nothing from outside this machine.
    return [CHROMIUM, '--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--use-angle=swiftshader',
            '--enable-unsafe-swiftshader', '--ignore-gpu-blocklist', '--no-first-run', '--no-default-browser-check',
            '--disable-extensions', '--disable-background-networking', '--disable-component-update', '--disable-sync',
            '--disable-background-timer-throttling', '--disable-renderer-backgrounding', '--force-device-scale-factor=1',
            '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1', '--proxy-server=direct://',
            '--window-size=1400,900', f'--user-data-dir={profile}', url]


def frames(spec, pack_dir, sink, on_frame=lambda n: None, stall_s=300):
    """Draws every pose in `spec` and calls sink(n, jpeg) in order."""
    if not os.path.isfile(os.path.join(CESIUM, 'Cesium.js')):
        raise RenderError(f'CesiumJS is not in {CESIUM}')
    job = _Job(spec, pack_dir, sink, on_frame)
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _handler(job))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    profile, proc = tempfile.mkdtemp(prefix='fmv-chromium-'), None
    try:
        proc = subprocess.Popen(chromium_argv(f'http://127.0.0.1:{srv.server_address[1]}/', profile),
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while not job.over.wait(1.0):
            if proc.poll() is not None:
                job.fail(f'the browser stopped (exit {proc.returncode}) at frame {job.next}')
            elif time.monotonic() - job.last > stall_s:
                job.fail(f'no new frame in {stall_s} s (at frame {job.next})')
    except OSError as e:
        job.fail(f'could not start the browser: {e}')
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(profile, ignore_errors=True)
    if job.error:
        raise RenderError(job.error)


def encoder_argv(out, fps, kbps):
    return ['ffmpeg', '-hide_banner', '-loglevel', 'error', '-nostdin', '-y', '-f', 'image2pipe', '-c:v', 'mjpeg',
            '-framerate', str(fps), '-i', 'pipe:0', '-an', '-vf', 'scale=out_range=tv', '-c:v', 'libx264', '-preset', 'medium',
            '-profile:v', 'main', '-pix_fmt', 'yuv420p', '-bf', '0', '-g', str(fps), '-b:v', f'{kbps}k',
            '-maxrate', f'{kbps * 3 // 2}k', '-bufsize', f'{kbps * 2}k', '-f', 'mpegts', out]


def video(spec, pack_dir, out, fps, kbps, thumb=None, on_frame=lambda n: None):
    """Renders `spec` to a video-only transport stream; the first frame also goes to `thumb`."""
    enc = subprocess.Popen(encoder_argv(out, fps, kbps), stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def sink(n, jpg):
        if n == 0 and thumb:
            with open(thumb, 'wb') as f:
                f.write(jpg)
        enc.stdin.write(jpg)
    try:
        frames(spec, pack_dir, sink, on_frame)
        err = enc.communicate()[1]
    except BaseException:
        enc.kill()
        enc.wait()
        raise
    if enc.returncode:
        raise RenderError('ffmpeg: ' + err.decode('utf-8', 'replace').strip()[-400:])
