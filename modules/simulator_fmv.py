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
"""Synthetic drone video on the TAK Simulator page (ops #2463): maps, videos, and the job that makes them.

Everything lives in ~/tak-simulator/scenarios/fmv/ (the engine already has that folder):
    NAME.ts  NAME.jpg  NAME.json    a finished video
    packs/NAME/                     a map
    job.json                        how far the current job is; written by the renderer (fmv/make.py --status)
The renderer is its own image, built only when the operator asks for it, and its container runs only while a job runs:
no network, no port, 3 GB and 2 CPUs at most. One job at a time. This file imports nothing from app.py; modules/simulator.py
hands it what it needs.
"""
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time

CONTAINER = 'tak-simulator-fmv'
IMAGE = 'infratak/tak-simulator-fmv'
NAME_RE = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')
UNIT_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,31}')
SIZES = ('640x360', '960x540', '1280x720', '1920x1080')
LOOKS = ('color', 'gray', 'ir')
MAX_SECONDS, MAX_VIDEOS, MAX_PACKS = 900, 40, 20
MIN_FREE_GB = 6                     # the image is about 1.5 GB; a full disk stops TAK Server
QUIET_S = 420                       # no word from the job for this long, and no container: it is dead

COMPOSE = '''# written by infra-TAK (ops #2463); the container runs only while it makes a video
name: tak-simulator-fmv
services:
  fmv:
    build:
      context: ./build
      dockerfile: fmv/Dockerfile
    image: {image}:{version}
    user: "{uid}:{gid}"
    network_mode: none
    volumes:
      - ../scenarios:/scenarios
    read_only: true
    tmpfs:
      - /tmp:size=1g,mode=1777
    shm_size: 512m
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 512
    mem_limit: 3g
    cpus: 2
    # TAK Server goes first: the smallest CPU share there is, and the first thing the kernel ends when memory runs out
    cpu_shares: 2
    oom_score_adj: 1000
    restart: "no"
'''


class Refused(ValueError):
    """The request cannot be done; the text is for the operator."""


class Fmv:
    """`compose(dir, action, timeout)` and `docker(args)` run docker and return a CompletedProcess."""

    def __init__(self, install_dir, source_dir, version, compose, docker, validate, audit=lambda s: None, usgs=None):
        self.install, self.source, self.version = install_dir, source_dir, version
        self.compose, self.docker, self.validate, self.audit, self._usgs = compose, docker, validate, audit, usgs
        self.scenarios = os.path.join(install_dir, 'scenarios')
        self.root = os.path.join(self.scenarios, 'fmv')
        self.packs = os.path.join(self.root, 'packs')
        self.home = os.path.join(install_dir, 'fmv')           # compose file and build folder
        self.lock = threading.Lock()
        self.work = None                                       # {'kind', 'name', 'message'} while a thread of ours works
        self.error = ''

    # ── what is there ─────────────────────────────────────────────────────────

    def _json(self, path):
        try:
            with open(path, encoding='utf-8') as f:
                d = json.load(f)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def image_ready(self):
        return self._json(os.path.join(self.home, 'built.json')).get('version') == self.version

    def videos(self):
        out = []
        for n in sorted(os.listdir(self.root)) if os.path.isdir(self.root) else []:
            if n.endswith('.json') and NAME_RE.fullmatch(n[:-5]) and os.path.isfile(os.path.join(self.root, n[:-5] + '.ts')):
                m = self._json(os.path.join(self.root, n))
                out.append({'name': n[:-5], **{k: m.get(k) for k in ('seconds', 'width', 'height', 'fps', 'look', 'bytes', 'created', 'unit',
                                                                     'scenario', 'scenario_file', 'center', 'pack', 'attribution', 'license')}})
        return out

    def pack_list(self):
        out = []
        for n in sorted(os.listdir(self.packs)) if os.path.isdir(self.packs) else []:
            m = self._json(os.path.join(self.packs, n, 'manifest.json'))
            if NAME_RE.fullmatch(n) and m:
                b = m.get('bounds') or {}
                try:
                    center = [round((b['south'] + b['north']) / 2, 6), round((b['west'] + b['east']) / 2, 6)]
                except (KeyError, TypeError):
                    continue
                out.append({'name': n, 'center': center, 'source': m.get('source'), 'license': m.get('license')})
        return out

    def _running(self):
        r = self.docker(['ps', '-q', '--filter', f'name=^{CONTAINER}$'])
        return r.returncode == 0 and bool((r.stdout or '').strip())

    def job(self):
        """{'state': 'idle' | 'running' | 'failed', 'kind', 'name', 'message'}"""
        if self.work:
            return {'state': 'running', **self.work}
        j = self._json(os.path.join(self.root, 'job.json'))
        if j.get('state') in ('running', 'queued'):
            if time.time() - (j.get('at') or 0) > QUIET_S and not self._running():
                return {'state': 'failed', 'kind': j.get('kind', 'video'), 'name': j.get('name', ''), 'message': 'The job stopped without a word (a restart, or too little memory).'}
            return {'state': 'running', 'kind': j.get('kind', 'video'), 'name': j.get('name', ''), 'message': j.get('message', '')}
        if self.error:
            return {'state': 'failed', 'kind': '', 'name': '', 'message': self.error}
        if j.get('state') == 'failed':
            return {'state': 'failed', 'kind': j.get('kind', 'video'), 'name': j.get('name', ''), 'message': j.get('message', '')}
        return {'state': 'idle', 'kind': '', 'name': '', 'message': ''}

    def state(self):
        return {'image': 'ready' if self.image_ready() else 'missing', 'job': self.job(), 'videos': self.videos(), 'packs': self.pack_list(),
                'sizes': SIZES, 'looks': LOOKS}

    # ── work ──────────────────────────────────────────────────────────────────

    def _start(self, kind, name, fn):
        with self.lock:
            if self.job()['state'] == 'running':
                raise Refused('Another job is running. Wait for it, or cancel it.')
            self.work, self.error = {'kind': kind, 'name': name, 'message': ''}, ''
            self._forget_job()

        def run():
            try:
                fn(lambda s: self.work.update(message=str(s)[:300]))
            except Exception as e:  # noqa: BLE001: shown on the page
                self.error = str(e)[:300] or type(e).__name__
            finally:
                self.work = None
        threading.Thread(target=run, daemon=True, name='simulator-fmv').start()

    def _forget_job(self):
        try:
            os.unlink(os.path.join(self.root, 'job.json'))
        except OSError:
            pass

    def _write_job(self, kind, name):
        os.makedirs(self.root, exist_ok=True)
        with open(os.path.join(self.root, 'job.json'), 'w', encoding='utf-8') as f:
            json.dump({'state': 'queued', 'kind': kind, 'name': name, 'at': int(time.time()), 'message': 'Starting ...'}, f)

    def build(self):
        if shutil.disk_usage(self.install).free < MIN_FREE_GB * 1024 ** 3:
            raise Refused(f'Not enough free disk space: this needs {MIN_FREE_GB} GB.')

        def go(say):
            say('Building the video maker. The first time takes 3 to 10 minutes ...')
            build = os.path.join(self.home, 'build')
            shutil.rmtree(build, ignore_errors=True)
            for sub in ('engine', 'fmv'):
                shutil.copytree(os.path.join(self.source, sub), os.path.join(build, sub), ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
            with open(os.path.join(self.home, 'docker-compose.yml'), 'w', encoding='utf-8') as f:
                f.write(COMPOSE.format(image=IMAGE, version=self.version, uid=os.getuid(), gid=os.getgid()))
            r = self.compose(self.home, 'build', 1800)
            if r.returncode:
                raise RuntimeError('The build failed: ' + ((r.stderr or r.stdout or '').strip()[-240:]))
            with open(os.path.join(self.home, 'built.json'), 'w', encoding='utf-8') as f:
                json.dump({'version': self.version}, f)
            self.audit('synthetic video: renderer image built')
        self._start('setup', '', go)

    def _run(self, kind, name, args):
        """Starts the container and returns at once; the page follows job.json."""
        if not self.image_ready():
            raise Refused('Set up the video maker first.')
        with self.lock:
            if self.job()['state'] == 'running':
                raise Refused('Another job is running. Wait for it, or cancel it.')
            self.error = ''
            self._write_job(kind, name)
        self.docker(['rm', '-f', CONTAINER])
        r = self.compose(self.home, f'run -d --rm --name {CONTAINER} fmv --status /scenarios/fmv/job.json ' + ' '.join(args), 120)
        if r.returncode:
            self._forget_job()
            raise Refused('The video maker did not start: ' + ((r.stderr or r.stdout or '').strip()[-200:]))

    def cancel(self):
        self.docker(['rm', '-f', CONTAINER])
        self._forget_job()
        self.error = ''
        for n in os.listdir(self.root) if os.path.isdir(self.root) else []:
            if n.endswith('.part') and os.path.isfile(os.path.join(self.root, n)):
                os.unlink(os.path.join(self.root, n))

    def new_pack(self, d):
        name = str(d.get('name') or '')
        if not NAME_RE.fullmatch(name):
            raise Refused('The name can have lowercase letters, digits and hyphens.')
        folder = os.path.join(self.packs, name)
        if os.path.exists(folder):
            raise Refused('There is already a map with this name.')
        if len(self.pack_list()) >= MAX_PACKS:
            raise Refused(f'There are {MAX_PACKS} maps already. Delete one first.')
        os.makedirs(self.packs, exist_ok=True)
        if d.get('kind') == 'fictional':
            return self._run('map', name, ['--fictional', f'/scenarios/fmv/packs/{name}'])
        try:
            lat, lon, km = float(d.get('lat')), float(d.get('lon')), float(d.get('km') or 3)
        except (TypeError, ValueError):
            raise Refused('Give the center of the area and its width.') from None
        if not (-85 < lat < 85 and -180 < lon < 180 and 1 <= km <= 10):
            raise Refused('The area can be 1 to 10 km wide.')
        self._start('map', name, lambda say: self._usgs().make_pack(folder, name, lat, lon, km, say))

    def render(self, d):
        name, scen, unit, pack = (str(d.get(k) or '') for k in ('name', 'scenario', 'unit', 'pack'))
        if not NAME_RE.fullmatch(name):
            raise Refused('The name can have lowercase letters, digits and hyphens.')
        if os.path.exists(os.path.join(self.root, name + '.ts')):
            raise Refused('There is already a video with this name.')
        if len(self.videos()) >= MAX_VIDEOS:
            raise Refused(f'There are {MAX_VIDEOS} videos already. Delete one first.')
        doc = self.scenario(scen)
        if unit not in [e['id'] for e in doc['entities'] if e.get('sensor')] or not UNIT_RE.fullmatch(unit):
            raise Refused('Pick a unit that has a camera (a sensor in the scenario).')
        if pack not in [p['name'] for p in self.pack_list()]:
            raise Refused('Pick a map.')
        size, look = d.get('size') or '1280x720', d.get('look') or 'color'
        if size not in SIZES or look not in LOOKS:
            raise Refused('This picture size or look is not possible.')
        args = ['--scenario', f'/scenarios/{scen}.json', '--unit', unit, '--pack', f'/scenarios/fmv/packs/{pack}', '--out', '/scenarios/fmv',
                '--name', name, '--size', size, '--look', look, '--fps', '15' if d.get('fps') == 15 else '30']
        if d.get('seconds') not in (None, ''):
            try:
                s = int(d['seconds'])
            except (TypeError, ValueError):
                raise Refused('The length must be a number of seconds.') from None
            if not 5 <= s <= MAX_SECONDS:
                raise Refused(f'The length can be 5 to {MAX_SECONDS} seconds.')
            args += ['--seconds', str(s)]
        self._run('video', name, args)
        self.audit(f'synthetic video {name}: started ({scen}, {unit}, map {pack})')

    def scenario(self, name):
        if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', name or ''):
            raise Refused('Pick a scenario.')
        try:
            with open(os.path.join(self.scenarios, name + '.json'), 'rb') as f:
                raw = f.read()
        except OSError:
            raise Refused('This scenario is not there any more.') from None
        try:
            return self.validate(raw, name)
        except Exception:  # noqa: BLE001: the engine's ScenarioError; the page shows its details in the scenario list
            raise Refused('This scenario has an error. See the scenario list.') from None

    def cameras(self):
        """[{scenario, title, units: [{id, callsign}]}] for every scenario that has a unit with a camera."""
        out = []
        for n in sorted(os.listdir(self.scenarios)) if os.path.isdir(self.scenarios) else []:
            if n.endswith('.json'):
                try:
                    doc = self.scenario(n[:-5])
                except Exception:  # noqa: BLE001: a broken scenario has its own message on the page
                    continue
                units = [{'id': e['id'], 'callsign': e['callsign']} for e in doc['entities'] if e.get('sensor') and not e.get('silent')]
                if units:
                    out.append({'scenario': n[:-5], 'title': doc['title'], 'units': units})
        return out

    def use(self, name, scen, prefix):
        """A copy of the scenario in which the unit plays this video. The original stays as it is."""
        v = next((x for x in self.videos() if x['name'] == name), None)
        if not v:
            raise Refused('This video is not there any more.')
        doc = self.scenario(scen)
        ent = next((e for e in doc['entities'] if e['id'] == v['unit']), None)
        if not ent:
            raise Refused(f"This scenario has no unit {v['unit']}.")
        stream = (ent.get('video') or {}).get('stream') or ('sim-' + name.removeprefix('sim-'))[:32].rstrip('-')
        for e in doc['entities']:              # one stream has one video
            if e is ent or (e.get('video') or {}).get('stream') == stream:
                e['video'] = {'stream': stream, 'asset': name}
        new = f'{prefix}{secrets.token_hex(4)}'
        doc['name'], doc['title'] = new, f"{doc['title']} + video {name}"[:80]
        raw = json.dumps(doc, separators=(',', ':')).encode()
        self.validate(raw, new)
        with open(os.path.join(self.scenarios, new + '.json'), 'wb') as f:
            f.write(raw)
        self.audit(f'synthetic video {name}: used in {new} (from {scen})')
        return {'saved': new, 'center': v.get('center')}

    def delete_video(self, name):
        if not NAME_RE.fullmatch(name or '') or not os.path.isfile(os.path.join(self.root, name + '.ts')):
            raise Refused('This video is not there any more.')
        for ext in ('.json', '.jpg', '.ts'):
            try:
                os.unlink(os.path.join(self.root, name + ext))
            except FileNotFoundError:
                pass
        self.audit(f'synthetic video {name} deleted')

    def delete_pack(self, name):
        if not NAME_RE.fullmatch(name or '') or name not in [p['name'] for p in self.pack_list()]:
            raise Refused('This map is not there any more.')
        if self.job()['state'] == 'running':
            raise Refused('A job is running. Wait for it, or cancel it.')
        shutil.rmtree(os.path.join(self.packs, name))

    def file(self, name, ext):
        p = os.path.join(self.root, f'{name}.{ext}')
        return p if NAME_RE.fullmatch(name or '') and ext in ('ts', 'jpg') and os.path.isfile(p) and not os.path.islink(p) else None

    def remove(self):
        """Simulator uninstall: the container and the image go; the folders go with ~/tak-simulator."""
        self.docker(['rm', '-f', CONTAINER])
        if os.path.isfile(os.path.join(self.home, 'docker-compose.yml')):
            self.compose(self.home, 'down --rmi local', 120)
            self.docker(['rmi', f"{IMAGE}:{self._json(os.path.join(self.home, 'built.json')).get('version') or self.version}"])


def routes(get, prefix):
    """The page's API. `get()` returns the Fmv of this box. Every route needs a console login (register_module adds it)."""
    from flask import jsonify, request, send_file

    def view(fn):
        def run(**kw):
            try:
                return fn(get(), **kw)
            except Refused as e:
                return jsonify({'error': str(e)}), 400
        return run

    def body():
        d = request.get_json(silent=True)
        return d if isinstance(d, dict) else {}

    def do(fn):
        return view(lambda f, **kw: jsonify(fn(f, **kw) or {'ok': True}))

    def download(f, name, ext):
        p = f.file(name, ext)
        if not p:
            return jsonify({'error': 'not found'}), 404
        r = send_file(p, mimetype='image/jpeg' if ext == 'jpg' else 'video/mp2t', as_attachment=ext == 'ts', download_name=f'{name}.{ext}')
        r.headers['X-Content-Type-Options'] = 'nosniff'
        return r

    base = '/api/simulator/fmv'
    table = [
        ('', 'GET', 'state', do(lambda f: f.state())),
        ('/cameras', 'GET', 'cameras', do(lambda f: {'scenarios': f.cameras()})),
        ('/setup', 'POST', 'setup', do(lambda f: f.build())),
        ('/maps', 'POST', 'map_new', do(lambda f: f.new_pack(body()))),
        ('/maps/<name>', 'DELETE', 'map_delete', do(lambda f, name: f.delete_pack(name))),
        ('/videos', 'POST', 'render', do(lambda f: f.render(body()))),
        ('/videos/<name>', 'DELETE', 'video_delete', do(lambda f, name: f.delete_video(name))),
        ('/videos/<name>.<ext>', 'GET', 'video_file', view(download)),
        ('/videos/<name>/use', 'POST', 'use', do(lambda f, name: f.use(name, str(body().get('scenario') or ''), prefix))),
        ('/cancel', 'POST', 'cancel', do(lambda f: f.cancel())),
    ]
    out = []
    for path, method, name, fn in table:
        fn.__name__ = f'simulator_fmv_{name}'
        out.append({'url': base + path, 'methods': [method], 'endpoint': f'simulator_fmv_{name}', 'view': fn})
    return out
