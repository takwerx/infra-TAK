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
"""Engine orchestration: configuration from the environment, scenario catalog, lanes, one
run at a time (PLAN v10.1.61 §4.2). The control API (control.py) is a thin JSON front on
this class; its clients are the console's module routes and, since the companion PLAN
(W9–W11), the CloudTAK plugin's server route over the private `infratak` network."""
import collections
import glob
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone

from . import scenario as sc
from . import video
from .lane import Lane
from .sim import Run, _plain

LANE_FILE_RE = re.compile(r'lane-([A-Za-z0-9][A-Za-z0-9_-]{0,15})\.pem')
FUN_FILE = 'fun_channels.json'     # [channel, …] an admin marked "fun" on the console (Santa Tracker)
LANES_FILE = 'lanes.json'          # {lane_id: channel}, written by the console next to the certs

# The director's empty session (W9 /live): no entities, no timeline — units arrive by /cmd.
# With `from` (W3, PLAN v10.1.62) the session opens ON a saved scenario instead — see
# Engine._live_doc_from.
LIVE_DOC = {
    'name': 'live', 'title': 'Live session',
    'story': 'Directed from the map: units, shapes and events arrive through the command API.',
    'duration_s': sc.MAX_DURATION_S, 'loop': False, 'entities': [], 'events': [],
}


def config_from_env(env=None):
    env = os.environ if env is None else env
    return {
        'token': env.get('SIM_CONTROL_TOKEN', ''),
        'bind': env.get('SIM_CONTROL_BIND', '0.0.0.0:5090'),
        'tak_host': env.get('SIM_TAK_HOST', ''),
        'tak_port': int(env.get('SIM_TAK_PORT', '8089') or 8089),
        'tak_api_port': int(env.get('SIM_TAK_API_PORT', '8443') or 8443),
        'cert_dir': env.get('SIM_CERT_DIR', '/certs'),
        'ca_file': env.get('SIM_CA_FILE', '/certs/ca.pem'),
        'scenario_dir': env.get('SIM_SCENARIO_DIR', '/scenarios'),
        'video_base': env.get('SIM_VIDEO_RTSP_BASE', ''),
        # ops #2287: where the engine publishes its own test video ('' = links only)
        'video_publish_url': env.get('SIM_VIDEO_PUBLISH_URL', ''),
        'video_publish_user': env.get('SIM_VIDEO_PUBLISH_USER', ''),
        'video_publish_pass': env.get('SIM_VIDEO_PUBLISH_PASS', ''),
        'default_channel': env.get('SIM_DEFAULT_CHANNEL', 'tak_simulation'),
        'activate_groups': env.get('SIM_ACTIVATE_GROUPS', '1') not in ('0', 'false', 'no'),
        'dry_run': env.get('SIM_DRY_RUN', '') in ('1', 'true', 'yes'),
        'version': env.get('SIM_VERSION', 'dev'),
        'connect_wait_s': float(env.get('SIM_CONNECT_WAIT_S', '20') or 20),
        'activate_wait_s': float(env.get('SIM_ACTIVATE_WAIT_S', '45') or 45),
    }


class Engine:
    def __init__(self, cfg):
        self.cfg = cfg
        self.run = None
        self._lock = threading.Lock()
        self._log = collections.deque(maxlen=1000)
        self.started_at = time.time()

    # ── logging (ring buffer + stdout → docker logs) ──────────────────────
    def log(self, msg):
        line = f'{datetime.now(timezone.utc).strftime("%H:%M:%S")} {msg}'
        self._log.append(line)
        print(line, flush=True)

    def log_lines(self, n=200):
        return list(self._log)[-n:]

    # ── lanes ─────────────────────────────────────────────────────────────
    def lane_ids_available(self):
        ids = []
        try:
            for name in sorted(os.listdir(self.cfg['cert_dir'])):
                m = LANE_FILE_RE.fullmatch(name)
                if m:
                    ids.append(m.group(1))
        except OSError:
            pass
        return ids

    def _lane_cert(self, lane_id):
        return os.path.join(self.cfg['cert_dir'], f'lane-{lane_id}.pem')

    def default_lanes(self):
        """`/certs/lanes.json` -> a `run.lanes` payload for every enrolled lane on its recorded
        channel (W9). The console writes the file at deploy and on every lane change; a
        lane without a cert, or a channel that is not a string, is skipped."""
        path = os.path.join(self.cfg['cert_dir'], LANES_FILE)
        try:
            with open(path, 'rb') as f:
                m = json.loads(f.read().decode('utf-8'))
        except (OSError, ValueError):
            return {}
        if not isinstance(m, dict):
            return {}
        avail = set(self.lane_ids_available())
        return {str(k): {'channel': v} for k, v in m.items()
                if str(k) in avail and isinstance(v, str) and sc.CHANNEL_RE.fullmatch(v)}

    def fun_channels(self):
        """`/certs/fun_channels.json`: channels an admin marked "fun" on the console (for
        example XMAS for the Santa Tracker). On them a run acts as on the simulation channel:
        no typed confirmation, no EX- prefix, and no EXERCISE label. Only the console writes
        the file (next to lanes.json), so a request cannot add to it."""
        try:
            with open(os.path.join(self.cfg['cert_dir'], FUN_FILE), 'rb') as f:
                v = json.loads(f.read().decode('utf-8'))
        except (OSError, ValueError):
            return set()
        if not isinstance(v, list):
            return set()
        return {c for c in v if isinstance(c, str) and sc.CHANNEL_RE.fullmatch(c)
                and c != self.cfg['default_channel']}

    # ── scenarios ─────────────────────────────────────────────────────────
    def list_scenarios(self):
        out = []
        for path in sorted(glob.glob(os.path.join(self.cfg['scenario_dir'], '*.json'))):
            name = os.path.basename(path)[:-5]
            entry = {'name': name, 'file': os.path.basename(path)}
            try:
                with open(path, 'rb') as f:
                    doc = sc.validate_bytes(f.read(), name, sc.MAX_STORED_BYTES)
                entry.update(sc.summarize(doc))
                entry['valid'] = True
            except sc.ScenarioError as e:
                entry.update({'valid': False, 'errors': e.errors[:10]})
            except OSError as e:
                entry.update({'valid': False, 'errors': [str(e)[:120]]})
            out.append(entry)
        return out

    def load_scenario(self, ref):
        if isinstance(ref, dict):
            return sc.validate(ref, ref.get('name'))
        if not sc.NAME_RE.fullmatch(ref or ''):
            raise sc.ScenarioError(['scenario name has an invalid format'])
        path = os.path.join(self.cfg['scenario_dir'], f'{ref}.json')
        if not os.path.isfile(path):
            raise sc.ScenarioError([f'no scenario named {ref!r}'])
        with open(path, 'rb') as f:
            return sc.validate_bytes(f.read(), ref, sc.MAX_STORED_BYTES)

    # ── runs ──────────────────────────────────────────────────────────────
    def start_run(self, payload):
        """Validate, build lanes, connect, activate channels, start. Raises ScenarioError
        for anything the operator can fix; RuntimeError for a busy engine or a dead server.
        A payload without `lanes` runs on every enrolled lane at its recorded channel."""
        if isinstance(payload, dict) and 'lanes' not in payload:
            payload = dict(payload, lanes=self.default_lanes())
        return self._start(payload, live=False)

    def start_live(self, payload):
        """W9 `/live`: an empty run the director fills through /cmd. Same gate as /run —
        same lane rules, same typed confirmation for a real channel — 409 while any run
        exists.

        `from: '<scenario name>'` (W3, PLAN v10.1.62) opens a saved scenario — preset or
        upload — for editing: its units, areas and t+0 objects are placed at once, later
        timeline events are left out (a live session has no clock-driven story; the
        answer says how many). `recenter` (default true) places the layout at the
        request's `center`; false reopens it at the center it was saved with (a layout
        without one — every preset — falls back to the request's center, logged)."""
        if not isinstance(payload, dict):
            raise sc.ScenarioError(['live: body must be a JSON object'])
        unknown = sorted(set(payload) - {'center', 'lanes', 'tempo', 'exercise', 'confirm_exercise',
                                         'from', 'recenter'})
        if unknown:
            raise sc.ScenarioError([f'live.{k}: unknown key' for k in unknown])
        doc, center, opened = dict(LIVE_DOC), payload.get('center'), None
        if payload.get('from') is not None:
            src_name = payload['from']
            if not isinstance(src_name, str):
                raise sc.ScenarioError(['live.from: must be the name of a preset or an upload'])
            recenter = payload.get('recenter', True)
            if not isinstance(recenter, bool):
                raise sc.ScenarioError(['live.recenter: must be true or false'])
            src = self.load_scenario(src_name)          # ScenarioError for a bad/unknown name
            doc, opened = self._live_doc_from(src)
            if not recenter:
                if src['center'] is not None:
                    center = dict(src['center'])
                else:
                    self.log(f'live: {src_name} has no saved center — placed at the request center')
        run_payload = {
            'scenario': doc, 'center': center,
            'lanes': payload['lanes'] if 'lanes' in payload else self.default_lanes(),
            'tempo': payload.get('tempo', 1), 'exercise': payload.get('exercise', False),
            'confirm_exercise': payload.get('confirm_exercise', ''),
            'default_channel': self.cfg['default_channel'], 'loop': False,
        }
        res = self._start(run_payload, live=True)
        if opened is not None:
            res.update(opened)
            self.log(f'live: opened {opened["from"]} for editing — {res["entities"]} unit(s), '
                     f'{res["events"]} object(s) placed; {opened["dropped_events"]} timeline event(s) left out'
                     + (f', {opened["delayed_units_placed"]} delayed unit(s) placed now' if opened['delayed_units_placed'] else '')
                     + (', generate block left out' if opened['generate_dropped'] else ''))
        return res

    @staticmethod
    def _live_doc_from(src):
        """A validated scenario -> the document a live session opens on (W3): every unit
        placed now (delayed spawns / despawns cleared — a layout editor shows everything),
        `at_s: 0` persistent objects kept, every other timeline event and any generate
        block left out. Returns (doc, what-was-left-out) for the answer and the log."""
        keep = ('marker', 'route', 'polygon', 'circle', 'casevac')
        events = [ev for ev in src['events'] if ev['at_s'] == 0 and ev['kind'] in keep]
        entities, delayed = [], 0
        for e in src['entities']:
            e = dict(e)
            if e['spawn_at_s'] > 0 or e['despawn_at_s'] is not None:
                delayed += 1
            e['spawn_at_s'], e['despawn_at_s'] = 0.0, None
            entities.append(e)
        doc = {
            'name': 'live', 'title': src['title'], 'story': src['story'], 'warn': src['warn'],
            'duration_s': sc.MAX_DURATION_S, 'loop': False, 'default_tempo': src['default_tempo'],
            'defaults': dict(src['defaults']), 'areas': src['areas'], 'center': src['center'],
            'entities': entities, 'events': events,
        }
        return _plain(doc), {'from': src['name'], 'dropped_events': len(src['events']) - len(events),
                             'delayed_units_placed': delayed, 'generate_dropped': bool(src['generate'])}

    def _start(self, payload, live):
        with self._lock:
            if self.run is not None and self.run.state in ('running', 'paused', 'stopping'):
                raise RuntimeError('a scenario is already running — stop it first')
            params = sc.validate_run_params(payload, self.lane_ids_available())
            if not params['lanes']:
                raise sc.ScenarioError(['run.lanes: no enrolled lane to send on — deploy or add a lane in the console'])
            if live:
                doc = sc.validate(params['scenario'], 'live', live=True)
                needed = set(params['lanes'])
                if doc['defaults']['lane'] not in needed:
                    doc['defaults']['lane'] = sorted(needed)[0]
                # a session opened on a saved layout (W3) must be connected on every lane it uses
                needed |= {e['lane'] for e in doc['entities']} | {ev.get('lane') or doc['defaults']['lane'] for ev in doc['events']}
            else:
                doc = self.load_scenario(params['scenario'])
                needed = {e['lane'] for e in doc['entities']} | {ev.get('lane') or doc['defaults']['lane'] for ev in doc['events']}
                if doc['generate']:
                    needed.add(doc['generate']['lane'])
            params['start_s'] = 0.0 if live else self._resolve_start(params['start'], doc)
            missing = sorted(needed - set(params['lanes']))
            if missing:
                raise sc.ScenarioError([f'scenario uses lane {m!r} but no channel was assigned to it' for m in missing])
            if not self.cfg['tak_host'] and not self.cfg['dry_run']:
                raise RuntimeError('SIM_TAK_HOST is not set')
            # A lane's channel is a fact the console established (Authentik membership +
            # enrollment) and recorded in lanes.json — never something a request may
            # relabel. The console's own /run path calls _ensure_lane first, but a request
            # through the CloudTAK plugin route arrives from any authenticated CloudTAK
            # user, so the label in the body is checked against the record here (W9
            # security review, finding 1). A missing lanes.json (an install that has not
            # been rebuilt since W9) leaves only the console as a client — allowed, logged.
            truth = self.default_lanes()
            have_truth = os.path.isfile(os.path.join(self.cfg['cert_dir'], LANES_FILE))
            for lid, spec in params['lanes'].items():
                if lid not in needed:
                    continue
                if lid in truth:
                    if spec['channel'] != truth[lid]['channel']:
                        raise sc.ScenarioError([f'run.lanes.{lid}.channel: lane {lid} is enrolled on '
                                                f'{truth[lid]["channel"]!r}, not {spec["channel"]!r} — re-target '
                                                f'the lane in the console; a run cannot relabel it'])
                elif have_truth:
                    raise sc.ScenarioError([f'run.lanes.{lid}: lane {lid} is not registered by the console'])
                else:
                    self.log(f'lane {lid}: no lanes.json — trusting the caller\'s channel {spec["channel"]!r} (rebuild the engine from the console to pin it)')
            # The simulation channel is engine configuration, not a request field: the body's
            # default_channel (kept for the console's compatibility) is ignored.
            default_channel = self.cfg['default_channel']
            fun = self.fun_channels()
            # Isolation policy, enforced here so every front end (console page, CloudTAK
            # plugin, curl) meets the same gate: a lane on anything but the simulation
            # channel needs the channel names typed back, exactly (W9).
            real = sorted({spec['channel'] for lid, spec in params['lanes'].items()
                           if lid in needed and spec['channel'] != default_channel
                           and spec['channel'] not in fun})
            if real and params['confirm_exercise'] != ', '.join(real):
                raise sc.ScenarioError([f'run.confirm_exercise: sending on a real channel needs the typed '
                                        f'confirmation {", ".join(real)!r}'])

            lanes = {}
            for lid, spec in params['lanes'].items():
                if lid not in needed:
                    continue
                if spec['channel'] in fun:
                    exercise = bool(spec['exercise'])
                else:
                    exercise = bool(spec['exercise'] or params['exercise']
                                    or spec['channel'] != default_channel)
                lanes[lid] = Lane(lid, spec['channel'], self._lane_cert(lid), self.cfg['ca_file'],
                                  self.cfg['tak_host'], self.cfg['tak_port'], self.cfg['tak_api_port'],
                                  exercise=exercise, log=self.log, dry_run=self.cfg['dry_run'],
                                  fun=spec['channel'] in fun)
            lane_text = ', '.join(
                '%s->%s%s' % (k, v.channel, ' (EXERCISE)' if v.exercise else (' (fun)' if v.fun else ''))
                for k, v in lanes.items())
            self.log(f'{"live session" if live else "run"} request: scenario={doc["name"]} '
                     f'center={params["center"][0]:.5f},{params["center"][1]:.5f} '
                     f'tempo={params["tempo"]}x lanes={{{lane_text}}}')
            for ln in lanes.values():
                ln.start()
            deadline = time.monotonic() + self.cfg['connect_wait_s']
            while time.monotonic() < deadline and not all(ln.connected for ln in lanes.values()):
                time.sleep(0.2)
            dead = [ln for ln in lanes.values() if not ln.connected]
            if dead:
                for ln in lanes.values():
                    ln.stop()
                errs = '; '.join(f'lane {ln.id}: {ln.last_error or "no connection"}' for ln in dead)
                raise RuntimeError(f'could not connect to TAK Server {self.cfg["tak_host"]}:{self.cfg["tak_port"]} — {errs}')
            pub = None
            if self.cfg.get('video_base') and self.cfg.get('video_publish_url') and not self.cfg.get('dry_run'):
                pub = video.Publishers(self.cfg['video_publish_url'], self.cfg.get('video_publish_user', ''),
                                       self.cfg.get('video_publish_pass', ''), self.log)
            run = Run(doc, params, lanes, self.log, self.cfg['video_base'], default_channel, live=live,
                      publishers=pub)
            run.start()
            self.run = run
            if self.cfg['activate_groups']:
                # After the socket exists AND the first reports are out (TAK binds the
                # subscription to a user from the first message), so the server applies the
                # activation to the live subscription. Retried while the LDAP outpost catches
                # up with a membership change (~30 s cache). Runs off the request thread.
                threading.Thread(target=self._activate_all, args=(run, list(lanes.values())),
                                 name='activate', daemon=True).start()
            return {'started': True, 'live': live, 'scenario': doc['name'], 'entities': len(run.entities),
                    'events': len(run.events), 'lanes': {k: v.channel for k, v in lanes.items()},
                    'exercise': {k: v.exercise for k, v in lanes.items()}}

    @staticmethod
    def _resolve_start(start, doc, now=None):
        """S-W2: seconds into the scenario to begin at. A number is used as it is (a
        rehearsal); "live" = now on the scenario's clock (t=0 = clock month/day/time UTC of
        this year, or of last year when this year's has not come and last year's run is
        still going — a Dec 24 run carries over into Jan 1 only if it is that long)."""
        dur = float(doc['duration_s'])
        if start != 'live':
            s = float(start or 0)
            if s >= dur:
                raise sc.ScenarioError([f'run.start: {s:.0f}s is past the end of the scenario ({dur:.0f}s)'])
            return s
        ck = doc.get('clock')
        if not ck:
            raise sc.ScenarioError(['run.start: "live" needs a scenario with a clock'])
        now = datetime.now(timezone.utc) if now is None else now
        hh, mm, ss = (int(x) for x in ck['time_utc'].split(':'))

        def t0(year):
            return datetime(year, ck['month'], ck['day'], hh, mm, ss, tzinfo=timezone.utc)
        for year in (now.year, now.year - 1):
            try:
                off = (now - t0(year)).total_seconds()
            except ValueError:          # e.g. Feb 29 in a non-leap year
                continue
            if 0 <= off < dur:
                return off
        nxt = t0(now.year) if t0(now.year) > now else t0(now.year + 1)
        raise sc.ScenarioError([f'run.start: not running now — the live window opens '
                                f'{nxt.strftime("%Y-%m-%d %H:%M UTC")}. Pick a start time to rehearse.'])

    def _activate_all(self, run, lanes):
        time.sleep(1.5)
        for ln in lanes:
            if run.state in ('stopping', 'stopped'):
                return
            self._activate_lane(ln)

    def _activate_lane(self, ln):
        want = ln.channel[4:] if ln.channel.startswith('tak_') else ln.channel
        t_end = time.monotonic() + self.cfg['activate_wait_s']
        names, changed = [], 0
        while True:
            names, changed = ln.ensure_groups_active()
            if want in names or time.monotonic() > t_end or self.cfg['dry_run']:
                break
            self.log(f'lane {ln.id}: server does not list channel {want!r} yet (has {names or "none"}); waiting for LDAP')
            time.sleep(5)
        if want in names or self.cfg['dry_run']:
            self.log(f'lane {ln.id}: server groups {names} ({changed} activated)')
        else:
            self.log(f'lane {ln.id}: WARNING server groups {names} do not include {want!r} — traffic may reach no one')

    def pause(self):
        r = self.run
        if r is None or r.state not in ('running',):
            return False
        r.pause()
        return True

    def resume(self):
        r = self.run
        if r is None or r.state != 'paused':
            return False
        r.resume()
        return True

    def stop(self, reason='stopped by operator'):
        r = self.run
        if r is None or r.state in ('stopped', 'idle'):
            return False
        r.stop(reason)
        return True

    # ── director (W9) ─────────────────────────────────────────────────────
    def command(self, body):
        r = self.run
        if r is None or r.state not in ('running', 'paused'):
            raise RuntimeError('no run in progress — start a live session or a scenario first')
        return r.command(body)

    def state(self):
        r = self.run
        if r is None:
            return {'state': 'idle', 'run': None, 'entities': [], 'objects': []}
        return r.snapshot()

    def save(self, body):
        """POST /save: the live layout -> /scenarios/upload-<hex>.json (validated first).
        Only upload-* names are ever written; a preset cannot be overwritten from here."""
        r = self.run
        if r is None or r.state not in ('running', 'paused'):
            raise RuntimeError('no run in progress — nothing to save')
        p = sc.validate_save_params(body)
        name = p['name'] or f'{sc.UPLOAD_PREFIX}{secrets.token_hex(4)}'
        doc = r.layout_doc(p['title'], name)
        path = os.path.join(self.cfg['scenario_dir'], f'{name}.json')
        if os.path.exists(path):
            # a caller-chosen name never replaces an existing upload (security review, finding 2c)
            raise RuntimeError(f'a scenario named {name!r} already exists — pick another name or omit it')
        tmp = f'{path}.tmp'
        try:
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(doc, f, separators=(',', ':'))
            os.replace(tmp, path)
        except OSError as e:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise OSError(f'could not write {name}.json in the scenarios folder ({e.strerror or e}) — '
                          f'is the scenarios mount read-write?')
        self.log(f'layout saved as {name} ({doc["title"]!r}: {len(doc["entities"])} unit(s), {len(doc["events"])} object(s))')
        return {'saved': name, 'file': f'{name}.json', 'summary': sc.summarize(doc)}

    def status(self):
        r = self.run
        return {
            'version': self.cfg['version'], 'engine_uptime_s': round(time.time() - self.started_at),
            'tak_host': self.cfg['tak_host'], 'tak_port': self.cfg['tak_port'],
            'dry_run': self.cfg['dry_run'], 'lanes_enrolled': self.lane_ids_available(),
            'default_channel': self.cfg['default_channel'],
            'state': r.state if r is not None else 'idle',
            'run': r.stats() if r is not None else None,
        }

    def shutdown(self):
        """SIGTERM / container stop: deletes go out before we exit (§4.3)."""
        r = self.run
        if r is not None and r.state in ('running', 'paused'):
            self.log('shutdown requested — stopping run and deleting emitted objects')
            r.stop('engine shutdown')
