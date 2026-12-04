# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Live status rows above the module log panels (ops #1679, part 2).

A log pane shows what happened. A quiet, healthy container keeps its last errors at the
bottom for ever, so on Dec 2, 2026 a customer read the `ECONNREFUSED` lines of a TAK Server
update, 13 hours old, as a fault. The row above the pane says what is true NOW:

    TAK Server reachable from TAK Portal: 8089 ✓  8443 ✓  (checked just now)

It turns red only when the check fails now.

Every row is `{'state': 'ok' | 'fail' | 'unknown' | 'none', 'text': str, 'checked_at': ISO UTC}`:
  ok       green. The thing works.
  fail     red. The check ran and the thing does not work right now.
  unknown  gray. The check could not run (container stopped, no node, no answer). Never red:
           a check that did not run proves nothing.
  none     no row (a module that lives on another host, or is not installed).

Pure Python, no Flask and no app.py import (modules never import app.py).
"""
import json
import re
import time

TAK_PORTS = (8089, 8443)
CONNECT_TIMEOUT_MS = 3000        # per port; both ports are tried at the same time
TOTAL_TIMEOUT_MS = 6000          # the script stops itself after this

# Runs INSIDE the TAK Portal container as `node -e SCRIPT <settings path> <port> <port>`.
# Fixed text: no value from a request or from a file is placed in it. The host is the one in
# the Portal's own TAK_URL, so the name is looked up inside the container exactly as the Portal
# looks it up (the takserver.<fqdn> -> host-gateway alias on a box where TAK Server is local).
# It reads one file, writes nothing, and prints one JSON line.
PORTAL_REACH_SCRIPT = r"""
const fs = require('fs'), net = require('net');
const settingsPath = process.argv[1], ports = process.argv.slice(2).map(Number);
const out = { host: '', ports: {}, errors: {} };
try { out.host = new URL(JSON.parse(fs.readFileSync(settingsPath, 'utf8')).TAK_URL).hostname; } catch (e) {}
const finish = () => { console.log(JSON.stringify(out)); process.exit(0); };
if (!out.host || out.host === 'your-tak-server') finish();
let left = ports.length;
ports.forEach((p) => {
  let over = false;
  const end = (ok, why) => {
    if (over) return;
    over = true;
    out.ports[p] = ok;
    if (why) out.errors[p] = why;
    if (--left === 0) finish();
  };
  const s = net.connect({ host: out.host, port: p });
  s.setTimeout(%d);
  s.on('connect', () => { s.destroy(); end(true); });
  s.on('timeout', () => { s.destroy(); end(false, 'timeout'); });
  s.on('error', (e) => { s.destroy(); end(false, e.code || 'error'); });
});
setTimeout(finish, %d);
""" % (CONNECT_TIMEOUT_MS, TOTAL_TIMEOUT_MS)


def _now():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def row(state, text):
    return {'state': state, 'text': text, 'checked_at': _now()}


def no_row():
    return {'state': 'none', 'text': '', 'checked_at': _now()}


_CODE = re.compile(r'^[A-Za-z0-9_]{1,24}$')


def portal_reach_row(stdout):
    """What the node script printed -> the row for the TAK Portal panel."""
    try:
        d = json.loads((stdout or '').strip().splitlines()[-1])
        if not isinstance(d, dict):
            raise ValueError('not an object')
    except (ValueError, IndexError):
        return row('unknown', 'Could not check whether TAK Portal reaches TAK Server.')
    if not d.get('host'):
        return row('unknown', 'TAK Portal has no TAK Server address set, so there is nothing to check.')
    ports, errors = d.get('ports') or {}, d.get('errors') or {}
    marks, bad = [], False
    for p in TAK_PORTS:
        ok = ports.get(str(p))
        if ok is True:
            marks.append('%d ✓' % p)
        elif ok is False:
            bad = True
            why = str(errors.get(str(p)) or '')
            marks.append('%d ✗%s' % (p, ' (%s)' % why if _CODE.match(why) else ''))
        else:
            return row('unknown', 'Could not check whether TAK Portal reaches TAK Server.')
    if bad:
        return row('fail', 'TAK Server NOT reachable from TAK Portal: ' + '  '.join(marks))
    return row('ok', 'TAK Server reachable from TAK Portal: ' + '  '.join(marks))


# `docker ps -a --filter name=cloudtak- --format {{.Names}}|{{.Status}}`
CLOUDTAK_CONTAINERS = ('cloudtak-api-1', 'cloudtak-tiles-1', 'cloudtak-events-1',
                       'cloudtak-store-1', 'cloudtak-media-1')


def cloudtak_row(ps_output):
    """`docker ps -a` text -> the row for the CloudTAK panel. Containers CloudTAK does not run on
    this box are not counted; one that is there and not Up turns the row red."""
    seen = {}
    for line in (ps_output or '').splitlines():
        name, _, status = line.partition('|')
        if name.strip() in CLOUDTAK_CONTAINERS:
            seen[name.strip()] = status.strip()
    if 'cloudtak-api-1' not in seen:
        return row('unknown', 'CloudTAK is not running on this server.')
    down = sorted(n for n, s in seen.items() if not s.startswith('Up'))
    up = len(seen) - len(down)
    if down:
        return row('fail', 'CloudTAK containers: %d of %d running (%s not running)'
                   % (up, len(seen), ', '.join(down)))
    return row('ok', 'CloudTAK containers: %d of %d running' % (up, len(seen)))


def authentik_row(http_status, error=None):
    """Authentik's own `/-/health/ready/` (it answers 2xx only when its database answers)."""
    if http_status is not None and 200 <= int(http_status) < 300:
        return row('ok', 'Authentik is ready (its database answers)')
    if http_status is not None:
        return row('fail', 'Authentik is NOT ready: its health check answered HTTP %d' % int(http_status))
    return row('fail', 'Authentik is NOT ready: its health check did not answer%s'
               % (' (%s)' % error if error and _CODE.match(str(error)) else ''))
