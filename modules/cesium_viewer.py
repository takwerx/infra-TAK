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
"""The 3D viewer of the Cesium page (ops #2463): CesiumJS, map packs and the box's own 3D Tiles sets in one scene.

Everything goes through the console, after a login; the public 3dtiles.<domain> name never serves any of it.
    ~/cesium-viewer/VERSION/    CesiumJS (about 23 MB). Not in git: the operator presses a button to download it, or uploads the
                                same file on a box with no internet. The checksum is pinned in simulator/fmv/get_cesium.py.
    ~/map-packs/                the maps (modules/map_packs.py), shared with the Simulator's video maker
Nothing goes to another host until the operator picks the USGS pictures or makes a map from USGS. Imports nothing from app.py.
"""
import os
import shutil
import threading
import urllib.request

from . import map_packs
from .map_packs import MB, Refused

KEY = 'cesium'
PAGE, API = '/cesium-tiles/viewer', '/api/cesium-tiles/viewer'
MAX_LIB = 120 * MB                  # the npm file is about 60 MB
MAX_SETS = 200
GROUND = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'simulator', 'fmv', 'page', 'ground.js')
PICTURES = {'.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp'}
LIB_TYPES = {**PICTURES, '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.wasm': 'application/wasm',
             '.gif': 'image/gif', '.svg': 'image/svg+xml'}
# A tiles set comes from anywhere, so a browser that opens one of its files must never run it: no html, js or svg here.
TILE_TYPES = {**PICTURES, '.json': 'application/json'}


def _lib():
    from simulator.fmv import get_cesium
    return get_cesium


def _open(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'infra-TAK'}), timeout=60)


def inside(root, rel):
    """The real path of a file below `root`, or None. A link may not lead out of the folder."""
    parts = rel.split('/')
    if '\x00' in rel or '\\' in rel or any(p == '' or p.startswith('.') for p in parts):
        return None
    try:
        root = os.path.realpath(root)
        full = os.path.realpath(os.path.join(root, *parts))
        return full if full.startswith(root + os.sep) and os.path.isfile(full) else None
    except (OSError, ValueError):
        return None


class Viewer:
    """`tiles_dir()` returns the folder of the 3D Tiles sets. One long job at a time (setup or a new map)."""

    def __init__(self, home, packs, tiles_dir, audit=lambda event, detail='': None, lib=_lib, get=_open):
        self.home, self.packs, self.tiles_dir, self.audit, self._lib, self._get = home, packs, tiles_dir, audit, lib, get
        self.lock, self.job = threading.Lock(), {'state': 'idle', 'kind': '', 'message': ''}

    # ── what the page shows ──────────────────────────────────────────────
    def version(self):
        return self._lib().VERSION

    def folder(self):
        return os.path.join(self.home, self.version())

    def ready(self):
        return os.path.isfile(os.path.join(self.folder(), 'Cesium.js'))

    def installed(self):
        return os.path.isdir(self.home)

    def busy(self):
        return self.job['state'] == 'running'

    def state(self):
        return {'version': self.version(), 'ready': self.ready(), 'url': self._lib().URL, 'job': dict(self.job), 'packs': self.packs.list(),
                'tiles': self.tiles(), 'maps_go': self.packs.only(KEY)}

    def tiles(self):
        """Names of the 3D Tiles sets: folders with a tileset.json. Does not walk into them (a set can have a million files)."""
        root, out = self.tiles_dir(), []
        try:
            with os.scandir(root) as it:
                for e in it:
                    if e.is_dir() and inside(root, e.name + '/tileset.json'):
                        out.append(e.name)
        except OSError:
            pass
        return sorted(out)[:MAX_SETS]

    # ── the one job ──────────────────────────────────────────────────────
    def _take(self, kind, message):
        with self.lock:
            if self.busy():
                raise Refused('Another job is running. Wait until it is done.')
            self.job = {'state': 'running', 'kind': kind, 'message': message}

    def _say(self, message):
        self.job = {**self.job, 'message': str(message)[:300]}

    def _run(self, fn, done):
        """Runs `fn` in the slot that `_take` got; the slot is free afterwards, whatever happens. Returns the error, or ''."""
        try:
            fn()
            why = ''
        except ValueError as e:                 # Refused, PackError, a wrong checksum: the text is for the operator
            why = str(e)[:300] or 'It did not work.'
        except OSError as e:                    # no internet, a full disk
            why = f'It did not work: {str(getattr(e, "reason", None) or e.strerror or type(e).__name__)[:200]}'
        except Exception as e:  # noqa: BLE001: a slot that stays taken blocks the page until the console restarts
            print(f'[cesium-viewer] {self.job["kind"]} failed: {type(e).__name__}: {str(e)[:300]}', flush=True)
            why = f'It did not work ({type(e).__name__}).'
        self.job = {**self.job, 'state': 'failed' if why else 'done', 'message': why or done}
        return why

    def _thread(self, fn, done):
        threading.Thread(target=self._run, args=(fn, done), daemon=True).start()

    # ── CesiumJS ─────────────────────────────────────────────────────────
    def _space(self):
        os.makedirs(self.home, mode=0o700, exist_ok=True)
        if shutil.disk_usage(self.home).free < map_packs.MIN_FREE:
            raise Refused('Not enough free disk space: this needs 1 GB.')

    def _read(self, stream, say=lambda n: None):
        data = bytearray()
        while block := stream.read(MB):
            data += block
            if len(data) > MAX_LIB:
                raise Refused('This file is too big to be CesiumJS.')
            say(len(data))
        return bytes(data)

    def _install(self, data):
        dest = self.folder()
        part = dest + '.part'
        shutil.rmtree(part, ignore_errors=True)
        try:
            self._lib().unpack(data, part)
            shutil.rmtree(dest, ignore_errors=True)
            os.rename(part, dest)
        finally:
            shutil.rmtree(part, ignore_errors=True)
        for old in os.listdir(self.home):
            if old != self.version():
                shutil.rmtree(os.path.join(self.home, old), ignore_errors=True)

    def _download(self):
        self._space()
        with self._get(self._lib().URL) as r:
            data = self._read(r, lambda n: self._say(f'Downloading CesiumJS ... {n // MB} MB'))
        self._say('Unpacking ...')
        self._install(data)

    def setup(self):
        self._take('setup', 'Downloading CesiumJS ...')
        self.audit('cesium:viewer-setup', 'download')
        self._thread(self._download, 'The viewer is ready.')

    def upload(self, stream):
        self._take('setup', 'Checking the file ...')
        self.audit('cesium:viewer-setup', 'upload')

        def work():
            self._space()
            self._install(self._read(stream))
        if why := self._run(work, 'The viewer is ready.'):
            raise Refused(why[0].upper() + why[1:])

    # ── maps ─────────────────────────────────────────────────────────────
    def _need_viewer(self):
        """The viewer folder is what tells the Simulator's uninstall that the maps are still in use."""
        if not self.ready():
            raise Refused('Set up the viewer first.')

    def new_map(self, d):
        self._need_viewer()
        name = d.get('name') if isinstance(d.get('name'), str) else ''
        lat, lon, km = self.packs.area(d)
        self.packs.path(name)
        self._take('map', 'Starting ...')
        self.audit('cesium:map-new', name)
        self._thread(lambda: self.packs.make(name, lat, lon, km, self._say), f'The map {name} is ready.')

    def import_map(self, stream, name):
        self._need_viewer()
        name = self.packs.import_zip(stream, name)
        self.audit('cesium:map-import', name)
        return {'name': name}

    def delete_map(self, name):
        self.packs.delete(name)
        self.audit('cesium:map-delete', name)

    # ── removal ──────────────────────────────────────────────────────────
    def remove(self):
        """The viewer goes, and the maps too when no other module uses them. Never touches a 3D Tiles set."""
        with self.lock:
            if self.busy():
                raise Refused('The 3D viewer is busy with a download. Wait until it is done.')
            if self.installed():
                shutil.rmtree(self.home)
            maps = self.packs.release(KEY)
            self.job = {'state': 'idle', 'kind': '', 'message': ''}
        self.audit('cesium:viewer-remove', 'with maps' if maps else '')
        return {'ok': True, 'maps': maps}


def routes(viewer, need_password):
    """The page's API and its files. Every one needs a console login (app.py adds it)."""
    from flask import jsonify, request, send_file

    def view(fn):
        def run(**kw):
            try:
                return fn(**kw)
            except Refused as e:
                return jsonify({'error': str(e)}), 400
        return run

    def do(fn):
        return view(lambda **kw: jsonify(fn(**kw) or {'ok': True}))

    def upload(fn):
        def run():
            f = request.files.get('file')
            if not f:
                raise Refused('Choose a file first.')
            return fn(f.stream)
        return do(run)

    def body():
        d = request.get_json(silent=True)
        return d if isinstance(d, dict) else {}

    def give(path, kind, cache):
        try:
            if not path:
                raise FileNotFoundError
            r = send_file(path, mimetype=kind or 'application/octet-stream', conditional=True)
        except OSError:                         # gone, or a folder this user may not read
            return jsonify({'error': 'not found'}), 404
        r.headers['Cache-Control'] = cache
        r.headers['X-Content-Type-Options'] = 'nosniff'
        return r

    def ext(path):
        return os.path.splitext(path or '')[1].lower()

    def lib(version, rel):
        p = inside(viewer.folder(), rel) if version == viewer.version() else None
        return give(p, LIB_TYPES.get(ext(p)), 'private, max-age=31536000, immutable')

    def pack(name, which):
        p = viewer.packs.file(name, which)
        return give(p, TILE_TYPES.get(ext(p)), 'private, no-cache')

    def tile(rel):
        p = inside(viewer.tiles_dir(), rel)
        r = give(p, TILE_TYPES.get(ext(p)), 'private, max-age=300')
        try:                                    # many tools write tiles that are gzip files under their plain name
            with open(p or os.devnull, 'rb') as f:
                if f.read(2) == b'\x1f\x8b':
                    r.headers['Content-Encoding'] = 'gzip'
        except OSError:
            pass
        return r

    def export(name):
        return send_file(viewer.packs.export(name), mimetype='application/zip', as_attachment=True, download_name=f'map-{name}.zip')

    def remove():
        return need_password() or jsonify(viewer.remove())

    table = [
        (PAGE + '/ground.js', 'GET', 'ground', view(lambda: give(GROUND, 'text/javascript', 'private, no-cache'))),
        (PAGE + '/lib/<version>/<path:rel>', 'GET', 'lib', view(lib)),
        (PAGE + '/packs/<name>/<which>', 'GET', 'pack_file', view(pack)),
        (PAGE + '/tiles/<path:rel>', 'GET', 'tile', view(tile)),
        (API + '/state', 'GET', 'state', do(viewer.state)),
        (API + '/setup', 'POST', 'setup', do(viewer.setup)),
        (API + '/upload', 'POST', 'upload', upload(viewer.upload)),
        (API + '/remove', 'POST', 'remove', view(remove)),
        (API + '/packs/usgs', 'POST', 'map_new', do(lambda: viewer.new_map(body()))),
        (API + '/packs/import', 'POST', 'map_import', upload(lambda s: viewer.import_map(s, (request.form.get('name') or '').strip()))),
        (API + '/packs/<name>', 'GET', 'map', do(lambda name: viewer.packs.check(name))),
        (API + '/packs/<name>', 'DELETE', 'map_delete', do(lambda name: viewer.delete_map(name))),
        (API + '/packs/<name>/export', 'GET', 'map_export', view(export)),
    ]
    out = []
    for path, method, name, fn in table:
        fn.__name__ = f'cesium_viewer_{name}'
        out.append({'url': path, 'methods': [method], 'endpoint': f'cesium_viewer_{name}', 'view': fn})
    return out
