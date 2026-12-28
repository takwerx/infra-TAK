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
"""Render a synthetic FMV clip: MPEG-TS with H.264 video and ST 0601 KLV (ops #2463).

  python3 -m simulator.fmv.render --ao PACK --scenario simulator/scenarios/drone-patrol.json \\
      --seconds 60 --out uas1.ts [--cesium DIR] [--browser PATH]

How: the pose of every frame comes from pose.timeline (the engine's path). A stdlib HTTP server
on 127.0.0.1 (a random port) serves the render page, CesiumJS, the AO pack and the poses to a
headless Chromium. The page renders frame n, waits for every tile, and POSTs it as PNG; the
server pipes each PNG to ffmpeg (libx264, no B-frames, an access unit delimiter per frame). Then
tsmux writes the video and one KLV packet per frame with the same PTS.

Safety: the server binds 127.0.0.1 only and serves only three fixed roots (the page, the CesiumJS
folder and the files the AO manifest names; no path from a request reaches the disk unchecked).
No scenario text reaches ffmpeg or a shell (argument lists only, no shell=True). The browser
gets a throwaway profile folder and is killed at the end.
"""
import argparse
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

from simulator.fmv import aofetch, klv, pose, tsmux

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE_DIR = os.path.join(HERE, 'page')
DEFAULT_CESIUM = os.environ.get('SIM_FMV_CESIUM', '/opt/cesium/Build/Cesium')
MAX_FRAME_BYTES = 16 * 1024 * 1024
TYPES = {'.js': 'text/javascript', '.css': 'text/css', '.html': 'text/html', '.json': 'application/json',
         '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.svg': 'image/svg+xml',
         '.wasm': 'application/wasm', '.glb': 'model/gltf-binary', '.f32': 'application/octet-stream'}


def browser_path(given=None):
    for c in ([given] if given else []) + [os.environ.get('SIM_FMV_BROWSER'), 'chromium', 'chromium-browser',
                                           '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome']:
        if c and (os.path.isfile(c) or shutil.which(c)):
            return shutil.which(c) or c
    raise SystemExit('no Chromium found (set --browser)')


def safe_join(root, rel):
    """root/rel when rel stays inside root, else None."""
    root = os.path.realpath(root)
    p = os.path.realpath(os.path.join(root, rel))
    return p if os.path.commonpath([root, p]) == root and os.path.isfile(p) else None


class Job:
    def __init__(self, job_doc, ao_dir, ao_files, cesium_dir, ffmpeg_stdin, frames):
        self.doc = json.dumps(job_doc).encode()
        self.ao_dir, self.ao_files, self.cesium_dir = ao_dir, set(ao_files), cesium_dir
        self.ff = ffmpeg_stdin
        self.frames = frames
        self.next = 0
        self.done = threading.Event()
        self.error = None
        self.result = None
        self.lock = threading.Lock()


def make_handler(job, log):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send(self, code, body=b'', ctype='text/plain'):
            self.send_response(code)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            if path in ('/', '/index.html'):
                path = '/page/render.html'
            if path == '/job.json':
                return self._send(200, job.doc, 'application/json')
            fp = None
            if path.startswith('/page/'):
                fp = safe_join(PAGE_DIR, path[len('/page/'):])
            elif path.startswith('/cesium/'):
                fp = safe_join(job.cesium_dir, urllib.parse.unquote(path[len('/cesium/'):]))
            elif path.startswith('/ao/'):
                name = path[len('/ao/'):]
                fp = safe_join(job.ao_dir, name) if name in job.ao_files else None
            if not fp:
                return self._send(404, b'not found')
            with open(fp, 'rb') as fh:
                body = fh.read()
            self._send(200, body, TYPES.get(os.path.splitext(fp)[1].lower(), 'application/octet-stream'))

        def _body(self, limit):
            n = int(self.headers.get('Content-Length') or 0)
            if n < 0 or n > limit:
                raise ValueError('body too big')
            return self.rfile.read(n)

        def do_POST(self):
            u = urllib.parse.urlsplit(self.path)
            try:
                if u.path == '/frame':
                    n = int(urllib.parse.parse_qs(u.query).get('n', ['-1'])[0])
                    data = self._body(MAX_FRAME_BYTES)
                    with job.lock:
                        if n != job.next or not data.startswith(b'\x89PNG'):
                            return self._send(409, b'out of order')
                        job.ff.write(data)
                        job.next += 1
                    return self._send(204)
                if u.path == '/log':
                    log('page: ' + self._body(4096).decode('utf-8', 'replace')[:300])
                    return self._send(204)
                if u.path == '/done':
                    job.result = json.loads(self._body(4096) or b'{}')
                    job.done.set()
                    return self._send(204)
                if u.path == '/fail':
                    job.error = self._body(65536).decode('utf-8', 'replace')[:2000]
                    job.done.set()
                    return self._send(204)
            except (ValueError, BrokenPipeError) as exc:
                job.error = f'{u.path}: {exc}'
                job.done.set()
                return self._send(400, b'bad request')
            return self._send(404, b'not found')
    return H


def render(ao_dir, scenario_path, out_path, seconds=60.0, fps=30, width=1280, height=720, entity_id=None,
           cesium_dir=DEFAULT_CESIUM, browser=None, ffmpeg='ffmpeg', start_us=None, timeout_s=3600,
           keep_h264=None, log=print):
    manifest, terrain = aofetch.load(ao_dir)
    doc = pose.load_scenario(scenario_path)
    c = manifest['center']
    spec, frames = pose.timeline(doc, (c['lat'], c['lon']), terrain, fps=fps, seconds=seconds, entity_id=entity_id,
                                 width=width, height=height,
                                 start_us=int(time.time() * 1e6) if start_us is None else start_us)
    if not os.path.isfile(os.path.join(cesium_dir, 'Cesium.js')):
        raise SystemExit(f'no Cesium.js in {cesium_dir}')
    e = manifest['elevation']
    job_doc = {
        'width': width, 'height': height, 'fps': fps, 'hfov': frames[0]['hfov'],
        'poses': [[f['lat'], f['lon'], f['alt'], f['look_az'], f['look_el']] for f in frames],
        'dem': {k: e[k] for k in ('width', 'height', 'west', 'south', 'east', 'north')} | {'url': '/ao/' + e['file']},
        'tiles': [{k: t[k] for k in ('west', 'south', 'east', 'north', 'width', 'height')} | {'url': '/ao/' + t['file']}
                  for t in manifest['imagery']],
        'attribution': 'SIMULATED VIDEO. ' + manifest['attribution'],
    }
    work = tempfile.mkdtemp(prefix='sim-fmv-')
    h264 = os.path.join(work, 'video.h264')
    ff = subprocess.Popen([ffmpeg, '-hide_banner', '-loglevel', 'error', '-y',
                           '-f', 'image2pipe', '-c:v', 'png', '-framerate', str(fps), '-i', '-',
                           '-c:v', 'libx264', '-preset', 'medium', '-crf', '21', '-pix_fmt', 'yuv420p',
                           '-bf', '0', '-g', str(fps), '-keyint_min', str(fps), '-sc_threshold', '0',
                           '-x264-params', 'aud=1:repeat-headers=1', '-f', 'h264', h264],
                          stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    job = Job(job_doc, ao_dir, [t['file'] for t in manifest['imagery']] + [e['file']], cesium_dir, ff.stdin, len(frames))
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), make_handler(job, log))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    prof = os.path.join(work, 'profile')
    argv = [browser_path(browser), '--headless=new', '--use-angle=swiftshader', '--enable-unsafe-swiftshader',
            '--ignore-gpu-blocklist', '--no-first-run', '--no-default-browser-check', '--disable-extensions',
            '--disable-background-networking', '--disable-sync', '--disable-component-update',
            '--disable-features=Translate,MediaRouter,OptimizationHints', '--mute-audio', '--hide-scrollbars',
            '--force-device-scale-factor=1', f'--window-size={width},{height}', f'--user-data-dir={prof}',
            '--disable-dev-shm-usage', '--disable-renderer-backgrounding', '--disable-background-timer-throttling',
            '--remote-debugging-port=0']
    if os.environ.get('SIM_FMV_NO_SANDBOX') == '1':       # only inside the container (no user namespaces there)
        argv.append('--no-sandbox')
    argv.append(f'http://127.0.0.1:{port}/')
    t0 = time.time()
    br = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        last = -1
        while not job.done.wait(15):
            if time.time() - t0 > timeout_s:
                job.error = f'timed out after {timeout_s} s at frame {job.next}'
                break
            if br.poll() is not None:
                job.error = f'the browser ended (exit {br.returncode}) at frame {job.next}'
                break
            if job.next != last:
                last = job.next
                log(f'frames {job.next}/{len(frames)}  {time.time() - t0:.0f} s')
    finally:
        br.kill()
        br.wait()
        srv.shutdown()
        ff.stdin.close()
        err = ff.stderr.read().decode('utf-8', 'replace')
        ff.wait()
    if job.error:
        raise RuntimeError(job.error)
    if ff.returncode != 0:
        raise RuntimeError('ffmpeg failed: ' + err[-500:])
    with open(h264, 'rb') as fh:
        aus = tsmux.split_access_units(fh.read())
    if len(aus) != len(frames):
        raise RuntimeError(f'{len(aus)} video frames for {len(frames)} poses')
    mission = f'SIM-{doc["name"]}-{spec["id"]}'

    def klv_for(n):
        return klv.encode(pose.klv_fields(frames[n], mission, spec['callsign']))

    with open(out_path, 'wb') as fh:
        tsmux.mux(fh, aus, klv_for, fps)
    if keep_h264:
        shutil.copyfile(h264, keep_h264)
    shutil.rmtree(work, ignore_errors=True)
    poses_path = os.path.splitext(out_path)[0] + '.poses.json'
    with open(poses_path, 'w') as fh:
        json.dump({'fps': fps, 'scenario': doc['name'], 'entity': spec['id'], 'ao': manifest['name'], 'frames': frames}, fh)
    return {'frames': len(frames), 'seconds': round(time.time() - t0, 1), 'slow_frames': (job.result or {}).get('slowFrames'),
            'out': out_path, 'poses': poses_path}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--ao', required=True)
    ap.add_argument('--scenario', required=True)
    ap.add_argument('--entity')
    ap.add_argument('--seconds', type=float, default=60.0)
    ap.add_argument('--fps', type=int, default=30)
    ap.add_argument('--size', default='1280x720')
    ap.add_argument('--out', required=True)
    ap.add_argument('--cesium', default=DEFAULT_CESIUM)
    ap.add_argument('--browser')
    ap.add_argument('--timeout', type=int, default=3600)
    a = ap.parse_args(argv)
    w, h = (int(x) for x in a.size.lower().split('x'))
    if not (1 <= a.seconds <= 600 and a.fps in (15, 24, 25, 30) and 320 <= w <= 1920 and 240 <= h <= 1080):
        ap.error('seconds 1-600, fps 15/24/25/30, size up to 1920x1080')
    r = render(a.ao, a.scenario, a.out, a.seconds, a.fps, w, h, a.entity, a.cesium, a.browser, timeout_s=a.timeout,
               log=lambda s: print(s, file=sys.stderr, flush=True))
    print(json.dumps(r))


if __name__ == '__main__':
    main()
