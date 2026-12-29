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
"""Map packs of this box (ops #2463): ~/map-packs/NAME, shared by the 3D viewer (Cesium page) and the Simulator's video maker.

A pack is a picture and heights of one place that work with no internet; simulator/fmv/ao.py says what is in it and checks it.
The folder is private (mode 700) and no web server serves it: only the console does, after a login. Imports nothing from app.py.
"""
import json
import math
import os
import re
import shutil
import tempfile
import threading
import zipfile

NAME_RE = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')
MAX_PACKS = 20
MB = 1024 * 1024
FILES = {'manifest.json': MB // 4, 'imagery.jpg': 150 * MB, 'imagery.png': 150 * MB, 'terrain.f32': 64 * MB}      # the most each may have
PICTURE = {'imagery.jpg': b'\xff\xd8\xff', 'imagery.png': b'\x89PNG\r\n\x1a\n'}
MIN_FREE = 1024 * MB                # a full disk stops TAK Server


class Refused(ValueError):
    """The request cannot be done; the text is for the operator."""


def _ao():
    from simulator.fmv import ao
    return ao


def _usgs():
    from simulator.fmv import usgs
    return usgs


def _text(v):
    return v.strip()[:200] if isinstance(v, str) else ''


class Packs:
    """Each module that uses the packs adds itself to two dicts, by its name. `guards`: a function that returns why no pack may go
    now, or ''. `users`: a function that says whether the module is in use on this box."""

    def __init__(self, folder, ao=_ao, usgs=_usgs):
        self.folder, self._ao, self._usgs = folder, ao, usgs
        self.guards, self.users = {}, {}
        self.lock, self.reserved = threading.Lock(), set()

    def ready(self):
        """The folder, private. Made here, never by Docker (which would make it as root)."""
        os.makedirs(self.folder, mode=0o700, exist_ok=True)
        return self.folder

    def path(self, name):
        if not NAME_RE.fullmatch(name or ''):
            raise Refused('The name can have lowercase letters, digits and hyphens.')
        return os.path.join(self.folder, name)

    def _manifest(self, folder):
        try:
            with open(os.path.join(folder, 'manifest.json'), encoding='utf-8') as f:
                d = json.loads(f.read(FILES['manifest.json']))
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError, RecursionError):
            return {}

    def list(self):
        out = []
        for n in sorted(os.listdir(self.folder)) if os.path.isdir(self.folder) else []:
            m = self._manifest(os.path.join(self.folder, n)) if NAME_RE.fullmatch(n) else {}
            b = m.get('bounds')
            try:
                w, s, e, t = (float(b[k]) for k in ('west', 'south', 'east', 'north'))
            except (KeyError, TypeError, ValueError):
                continue
            if all(map(math.isfinite, (w, s, e, t))):
                out.append({'name': n, 'center': [round((s + t) / 2, 6), round((w + e) / 2, 6)], 'bounds': {'west': w, 'south': s, 'east': e, 'north': t},
                            **{k: _text(m.get(k)) for k in ('source', 'license', 'attribution', 'date')}})
        return out

    def names(self):
        return [p['name'] for p in self.list()]

    def busy(self):
        return next((why for why in (g() for g in list(self.guards.values())) if why), '')

    def check_new(self, name):
        """The folder for a new pack. What a stopped job left there (no manifest) is removed."""
        folder = self.path(name)
        if name in self.reserved or (os.path.lexists(folder) and (self._manifest(folder) or self.busy())):
            raise Refused('There is already a map with this name.')
        if len(self.list()) >= MAX_PACKS:
            raise Refused(f'There are {MAX_PACKS} maps already. Delete one first.')
        if shutil.disk_usage(self.ready()).free < MIN_FREE:
            raise Refused('Not enough free disk space for a map: this needs 1 GB.')
        for left in (folder, folder + '.part'):
            if os.path.islink(left) or os.path.isfile(left):
                os.unlink(left)
            elif os.path.isdir(left):
                shutil.rmtree(left)
        return folder

    def _reserve(self, name):
        with self.lock:
            folder = self.check_new(name)
            self.reserved.add(name)
        return folder

    @staticmethod
    def area(d):
        """(lat, lon, km) out of a request."""
        try:
            lat, lon, km = float(d.get('lat')), float(d.get('lon')), float(d.get('km') or 3)
        except (TypeError, ValueError):
            raise Refused('Give the center of the area and its width.') from None
        if not (-85 < lat < 85 and -180 < lon < 180 and 1 <= km <= 10):
            raise Refused('The area can be 1 to 10 km wide.')
        return lat, lon, km

    def make(self, name, lat, lon, km, say=lambda s: None):
        """Downloads a pack from USGS. Takes a minute or more: call it from a thread."""
        folder = self._reserve(name)
        try:
            self._usgs().make_pack(folder, name, lat, lon, km, say)
        finally:
            self.reserved.discard(name)

    def check(self, name):
        """The manifest of a pack whose every file was read and matches."""
        folder = self.path(name)
        if name not in self.names():
            raise Refused('This map is not there any more.')
        try:
            return self._ao().Pack(folder).manifest
        except ValueError as e:
            raise Refused(f'This map is damaged: {str(e)[:200]}') from None

    def file(self, name, which):
        """The path of one file of a pack, or None."""
        if not NAME_RE.fullmatch(name or '') or which not in FILES:
            return None
        p = os.path.join(self.folder, name, which)
        return p if os.path.isfile(p) and os.path.realpath(p) == os.path.join(os.path.realpath(self.folder), name, which) else None

    def import_zip(self, stream, name=''):
        """A pack from a zip that `export` made (or one with the same three files). All or nothing; returns its name."""
        if not hasattr(stream, 'seekable'):         # Flask's upload file on Python 3.9 and 3.10 (Rocky 9, Ubuntu 22.04): it can seek but does not say so
            stream.seekable = lambda: True
        try:
            with zipfile.ZipFile(stream) as z:
                found = self._entries(z)
                if not name:
                    try:
                        name = _text(json.loads(self._read(z, found['manifest.json'], FILES['manifest.json'])).get('name'))
                    except (ValueError, AttributeError, RecursionError):
                        raise Refused('manifest.json in the zip cannot be read.') from None
                folder = self._reserve(name)
                try:
                    self._unpack(z, found, folder)
                finally:
                    shutil.rmtree(folder + '.part', ignore_errors=True)
                    self.reserved.discard(name)
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, zipfile.zlib.error):      # damaged, or packed with a password
            raise Refused('This is not a zip file that can be read.') from None
        return name

    @staticmethod
    def _entries(z):
        """{file name: ZipInfo}: the known files only, all in one place, at the top or one folder down."""
        found, tops = {}, set()
        for i in z.infolist()[:200]:
            parts = i.filename.split('/')
            if i.is_dir() or parts[0] == '__MACOSX' or parts[-1] == '.DS_Store':
                continue
            if len(parts) > 2 or parts[-1] not in FILES or parts[-1] in found:
                raise Refused(f'The zip has a file that does not belong to a map: {i.filename[:80]!r}')
            found[parts[-1]] = i
            tops.add(parts[0] if len(parts) == 2 else '')
        pictures = [n for n in PICTURE if n in found]
        if len(tops) != 1 or len(pictures) != 1 or not {'manifest.json', 'terrain.f32'} <= set(found):
            raise Refused('The zip must have manifest.json, terrain.f32 and one picture (imagery.jpg or imagery.png).')
        return found

    @staticmethod
    def _read(z, info, limit):
        with z.open(info) as f:
            data = f.read(limit + 1)
        if len(data) > limit:
            raise Refused(f'{info.filename[:80]} is too big.')
        return data

    def _unpack(self, z, found, folder):
        tmp = folder + '.part'
        os.makedirs(tmp)
        for n, info in found.items():
            left = FILES[n]
            with z.open(info) as src, open(os.path.join(tmp, n), 'wb') as out:      # counts the real bytes; the size in the zip can lie
                while block := src.read(MB):
                    left -= len(block)
                    if left < 0:
                        raise Refused(f'{n} is too big (at most {FILES[n] // MB or 1} MB).')
                    if n in PICTURE and out.tell() == 0 and not block.startswith(PICTURE[n]):
                        raise Refused(f'{n} is not a picture.')
                    out.write(block)
        try:
            m = self._ao().Pack(tmp).manifest
        except ValueError as e:
            raise Refused(f'This map is damaged: {str(e)[:200]}') from None
        if not all(_text(m.get(k)) for k in ('source', 'license', 'attribution')):
            raise Refused('manifest.json must say the source, the license and the attribution of the map.')
        if m['imagery'] not in found:
            raise Refused('manifest.json names another picture than the one in the zip.')
        os.rename(tmp, folder)

    def export(self, name):
        """An open temporary file with the zip. It is gone when it is closed."""
        m, out = self.check(name), tempfile.TemporaryFile(dir=self.ready())
        try:
            with zipfile.ZipFile(out, 'w', zipfile.ZIP_STORED) as z:
                for n in ('manifest.json', m['imagery'], 'terrain.f32'):
                    z.write(os.path.join(self.folder, name, n), f'{name}/{n}')
            out.seek(0)
            return out
        except BaseException:
            out.close()
            raise

    def delete(self, name):
        folder = self.path(name)
        with self.lock:
            if name not in self.names():
                raise Refused('This map is not there any more.')
            if self.busy():
                raise Refused(self.busy())
            shutil.rmtree(folder)

    def only(self, user):
        """True when no other module on this box uses the packs."""
        return not any(used() for n, used in self.users.items() if n != user)

    def release(self, user):
        """`user` is being uninstalled. The packs go when no other module on this box uses them; True when they went."""
        if not self.only(user) or not os.path.isdir(self.folder):
            return False
        shutil.rmtree(self.folder, ignore_errors=True)
        return not os.path.isdir(self.folder)


PACKS = Packs(os.path.expanduser('~/map-packs'))        # one object for the whole console: it knows which names are being made
