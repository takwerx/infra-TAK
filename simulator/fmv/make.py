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
"""Makes one synthetic video from a scenario and a map pack (ops #2463).

    python3 -m fmv.make --scenario drone-patrol.json --unit uas1 --pack PACK_DIR --out ASSET_DIR
    python3 -m fmv.make --fictional PACK_DIR            a map pack of a made-up place

ASSET_DIR gets <name>.ts (H.264 + KLV), <name>.jpg (first frame) and <name>.json (what it is).
Exit 0: done. Exit 2: the request is not possible; the reason is on stderr.
"""
import argparse
import json
import os
import resource
import sys
import time

from engine import scenario as sc

from . import ao, klv, pose, render, tsmux

LOOKS = ('color', 'gray', 'ir')
KLV_HZ = 10


def plan(doc, unit, pack, center, seconds, fps, height):
    """The poses, checked: a camera under the ground or off the map is refused before the long render starts."""
    spec = next((e for e in doc['entities'] if e['id'] == unit), None)
    if spec is None:
        raise ValueError(f'no unit with id {unit!r}')
    seconds = seconds or pose.one_lap(spec['path']) or 60.0
    if not 1 <= seconds <= pose.MAX_SECONDS:
        raise ValueError(f'the video would be {seconds:.0f} s; use --seconds with 1 to {pose.MAX_SECONDS}')
    poses = pose.flight(doc, unit, center, seconds, fps)
    lift = pack.hae(*center) if height == 'ground' else 0.0
    for p in poses:
        p['hae'] += lift
        if not pack.contains(p['lat'], p['lon']):
            raise ValueError(f"{unit} leaves the map pack after {p['t']:.0f} s")
        if p['hae'] < pack.hae(p['lat'], p['lon']) + 2:
            raise ValueError(f"{unit} is under the ground after {p['t']:.0f} s; use a higher hae_m or --height ground")
    return poses


def metadata(pack, poses, fps, width, height, mission, start):
    """[(seconds, KLV packet)] at KLV_HZ, each on a video frame."""
    every = max(1, round(fps / KLV_HZ))
    out = []
    for p in poses[::every]:
        f = pose.view(pack, p, width, height)
        out.append((p['t'], klv.encode({**f, 'time_us': round((start + p['t']) * 1e6), 'mission': mission})))
    return out


def track(poses, fps):
    """The flight for the engine, two rows a second: [seconds, lat, lon, hae, heading, look]. The marker and its cone follow it."""
    step = max(1, round(fps / 2))
    rows = poses[::step] + ([poses[-1]] if (len(poses) - 1) % step else [])
    return [[round(p['t'], 3), round(p['lat'], 7), round(p['lon'], 7), round(p['hae'], 1), round(p['heading'] % 360.0, 1),
             round(p['look'] % 360.0, 1)] for p in rows]


def make(doc, unit, pack, out_dir, name, center=None, seconds=None, width=1280, height=720, fps=30, kbps=2500, look='color',
         start=None, altitude='ground', reticle=True, label=True, log=lambda s: None):
    if not ao.NAME_RE.fullmatch(name):
        raise ValueError('the name can have lowercase letters, digits and hyphens (64 at most)')
    if look not in LOOKS or not 320 <= width <= 1920 or not 180 <= height <= 1080 or width % 2 or height % 2 or width <= height:
        raise ValueError('picture size or look is not possible')
    if not 5 <= fps <= 30 or not 200 <= kbps <= 20000:
        raise ValueError('fps is 5 to 30 and the bit rate 200 to 20000 kbit/s')
    center, start, began = center or pack.center, time.time() if start is None else start, time.monotonic()
    poses = plan(doc, unit, pack, center, seconds, fps, altitude)
    log(f'0 of {len(poses)} frames')
    packets = metadata(pack, poses, fps, width, height, name, start)
    os.makedirs(out_dir, exist_ok=True)
    base = os.path.join(out_dir, name)
    spec = {'width': width, 'height': height, 'bounds': pack.manifest['bounds'], 'terrain': pack.manifest['terrain'],
            'geoid': pack.geoid, 'imagery': pack.imagery, 'attribution': pack.attribution, 'look': look, 'reticle': reticle,
            'label': label, 'poses': poses}
    tmp = [base + '.video.part', base + '.ts.part', base + '.jpg.part']
    try:
        step = max(1, len(poses) // 20)
        render.video(spec, pack.folder, tmp[0], fps, kbps, tmp[2],
                     lambda n: log(f'{n} of {len(poses)} frames') if n % step == 0 else None)
        wrote = tsmux.add_klv(tmp[0], tmp[1], packets)
        if wrote != len(packets):
            raise render.RenderError(f'{wrote} of {len(packets)} metadata packets fit the video')
        m = {'name': name, 'simulated': True, 'scenario': doc['title'], 'unit': unit, 'center': list(center), 'created': int(time.time()),
             'seconds': len(poses) / fps, 'width': width, 'height': height, 'fps': fps, 'frames': len(poses), 'kbps': kbps, 'look': look,
             'altitude': altitude, 'metadata': f'MISB ST 0601.{klv.VERSION}, asynchronous, {len(packets)} packets',
             'bytes': os.path.getsize(tmp[1]), 'pack': pack.name, 'imagery_source': pack.manifest['source'],
             'license': pack.manifest['license'], 'attribution': pack.attribution,
             'render_seconds': round(time.monotonic() - began, 1),
             'browser_peak_mb': resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // 1024}
        with open(base + '.json.part', 'w', encoding='utf-8') as f:
            json.dump({**m, 'track': track(poses, fps)}, f)
        os.replace(tmp[1], base + '.ts')
        os.replace(tmp[2], base + '.jpg')
        os.replace(base + '.json.part', base + '.json')       # last: a manifest means the asset is complete
        return m
    finally:
        for p in tmp + [base + '.json.part']:
            if os.path.exists(p):
                os.unlink(p)


def step_back():
    """Runs this job, and the browser and encoder it starts, only when the CPU (and the disk) has nothing else to do."""
    try:
        os.sched_setscheduler(0, os.SCHED_IDLE, os.sched_param(0))
    except (AttributeError, OSError):       # not Linux, or not allowed here
        os.nice(19)


def status_writer(path):
    """The console page reads this file while the job runs. state: running, done or failed."""
    def write(state, message=''):
        if path:
            with open(path + '.part', 'w', encoding='utf-8') as f:
                json.dump({'state': state, 'message': message[:300], 'at': int(time.time())}, f)
            os.replace(path + '.part', path)
    return write


def main(argv=None):
    ap = argparse.ArgumentParser(description='Synthetic training video from a Simulator scenario')
    ap.add_argument('--fictional', metavar='DIR')
    ap.add_argument('--scenario')
    ap.add_argument('--unit')
    ap.add_argument('--pack')
    ap.add_argument('--out')
    ap.add_argument('--name')
    ap.add_argument('--center', help='lat,lon (default: the middle of the map pack)')
    ap.add_argument('--seconds', type=float, help='default: one lap of an orbit or a loop, or 60')
    ap.add_argument('--size', default='1280x720')
    ap.add_argument('--fps', type=int, default=30)
    ap.add_argument('--kbps', type=int, default=2500)
    ap.add_argument('--look', choices=LOOKS, default='color')
    ap.add_argument('--height', choices=('ground', 'hae'), default='ground',
                    help='ground: hae_m counts from the ground at the center (the presets fit any place); hae: as written')
    ap.add_argument('--status', help='a file that says how far the job is')
    a = ap.parse_args(argv)
    step_back()
    tell = status_writer(a.status)
    try:
        if a.fictional:
            tell('running', 'Drawing a made-up map ...')
            print(ao.fictional(a.fictional).folder)
            tell('done')
            return 0
        if not (a.scenario and a.unit and a.pack and a.out):
            ap.error('--scenario, --unit, --pack and --out are required')
        with open(a.scenario, 'rb') as f:
            doc = sc.validate_bytes(f.read(), max_bytes=sc.MAX_STORED_BYTES)
        w, h = (int(x) for x in a.size.split('x'))
        center = tuple(float(x) for x in a.center.split(',')) if a.center else None
        m = make(doc, a.unit, ao.Pack(a.pack), a.out, a.name or f'sim-{a.unit}'.lower().replace('_', '-'), center, a.seconds, w, h,
                 a.fps, a.kbps, a.look, altitude=a.height,
                 log=lambda s: (print(s, file=sys.stderr, flush=True), tell('running', s)))
        print(json.dumps(m))
        tell('done')
        return 0
    except (ValueError, sc.ScenarioError, render.RenderError, OSError) as e:
        print(f'fmv: {e}', file=sys.stderr)
        tell('failed', str(e))
        return 2


if __name__ == '__main__':
    sys.exit(main())
