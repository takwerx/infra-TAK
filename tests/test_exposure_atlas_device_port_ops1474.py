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
"""ops #1474 — Firewall > Service Exposure listed ATLAS's device port as unknown.

On a box with ATLAS MDM the page said "Public listeners not in the standard catalog — review:
8449/tcp caddy" and the dashboard network badge went yellow. 8449 is ATLAS's device channel
(Caddy, mutual TLS), opened on purpose. `_KNOWN_PUBLIC_PORTS` had 8448 but not 8449 and
`PORT_EXPOSURE_POLICY` had no ATLAS row.

Now ATLAS has a tier-1 row, and the tier-1 port of an INSTALLED module counts as expected.
With ATLAS not installed, an open 8449 is still flagged.

The audit is cut out of app.py and run (app.py cannot be imported in a test), so the code under
test is the shipped text.
"""

import ast
import pathlib
import re
import time

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
ATLAS_MODULE = (REPO / 'modules' / 'atlas.py').read_text(encoding='utf-8')
_WANT = {'ATLAS_DEVICE_PORT', 'PORT_EXPOSURE_POLICY', '_KNOWN_PUBLIC_PORTS', '_EXPOSURE_TTL',
         '_KNOWN_PUBLIC_PROCS', '_policy_port', '_caddy_port_value', 'CADDY_HTTPS_PORT_DEFAULT',
         'CADDY_HTTP_PORT_DEFAULT', '_exposure_bind_of', '_exposure_fw_states',
         '_exposure_verdict', '_exposure_report'}

OPEN_8449 = '8449/tcp                   ALLOW       Anywhere'
BASE_RULES = ['22/tcp                     ALLOW       Anywhere']


def _load(installed, listeners, rules, enabled=True, settings=None):
    """installed: module keys detect_modules() reports installed. listeners: {port: proc}."""
    parts = []
    for n in ast.parse(APP).body:
        name = n.name if isinstance(n, ast.FunctionDef) else None
        if isinstance(n, ast.Assign):
            name = next((t.id for t in n.targets if isinstance(t, ast.Name)), None)
        if name in _WANT:
            parts.append(ast.get_source_segment(APP, n))
    assert len(parts) == len(_WANT), 'a function under test was renamed or removed'
    listen_map = {p: {'scopes': {'public'}, 'procs': {proc}, 'pids': set()}
                  for p, proc in listeners.items()}
    s = dict(settings or {})
    ns = {'time': time, 're': re, '_exposure_cache': {'ts': 0.0, 'data': None},
          'load_settings': lambda: s,
          'detect_modules': lambda: {k: {'installed': True} for k in installed},
          '_exposure_listen_map': lambda: listen_map,
          '_firewall_status_local': lambda: {'supported': True, 'enabled': enabled, 'rules': rules},
          '_caddy_https_port': lambda st=None: 443, '_caddy_http_port': lambda st=None: 80,
          '_pid_is_takserver': lambda pid: False}
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    return ns


def _report(installed, listeners, rules, **kw):
    return _load(installed, listeners, rules, **kw)['_exposure_report'](force=True)


def test_atlas_installed_8449_is_expected_not_undeclared():
    r = _report({'atlas'}, {8449: 'caddy'}, BASE_RULES + [OPEN_8449])
    assert r['undeclared'] == []
    assert r['summary'] == {'status': 'ok', 'issue_count': 0, 'warn_count': 0}


def test_atlas_installed_shows_its_own_row():
    r = _report({'atlas'}, {8449: 'caddy'}, BASE_RULES + [OPEN_8449])
    rows = [x for x in r['rows'] if x['port'] == 8449]
    assert len(rows) == 1
    assert rows[0]['label'] == 'ATLAS MDM device channel'
    assert rows[0]['tier'] == 1 and rows[0]['severity'] == 'ok'


def test_atlas_installed_with_8449_not_listening_is_not_a_warning():
    r = _report({'atlas'}, {}, BASE_RULES)
    assert r['undeclared'] == []
    assert r['summary']['status'] == 'ok'


def test_atlas_not_installed_open_8449_is_still_flagged():
    r = _report(set(), {8449: 'caddy'}, BASE_RULES + [OPEN_8449])
    assert [u['port'] for u in r['undeclared']] == [8449]
    assert r['summary'] == {'status': 'warn', 'issue_count': 0, 'warn_count': 1}
    assert not [x for x in r['rows'] if x['port'] == 8449]


def test_other_modules_installed_do_not_excuse_8449():
    r = _report({'caddy', 'takserver', 'cloudtak'}, {8449: 'caddy'}, BASE_RULES + [OPEN_8449])
    assert [u['port'] for u in r['undeclared']] == [8449]


def test_atlas_installed_does_not_excuse_other_unknown_ports():
    r = _report({'atlas'}, {8449: 'caddy', 6666: 'mystery'},
                BASE_RULES + [OPEN_8449, '6666/tcp                   ALLOW       Anywhere'])
    assert [u['port'] for u in r['undeclared']] == [6666]


def test_atlas_installed_but_firewall_off_still_ok():
    r = _report({'atlas'}, {8449: 'caddy'}, [], enabled=False)
    assert r['undeclared'] == []


def test_row_follows_the_device_port_constant():
    ns = _load({'atlas'}, {}, [])
    atlas_rows = [e for e in ns['PORT_EXPOSURE_POLICY'] if e['module'] == 'atlas']
    assert [e['port'] for e in atlas_rows] == [ns['ATLAS_DEVICE_PORT']]
    # Not a typed number in the table: the module constant is the one source.
    row_src = next(l for l in APP.splitlines() if "'label': 'ATLAS MDM device channel'" in l)
    assert 'ATLAS_DEVICE_PORT' in row_src and '8449' not in row_src
    assert ns['ATLAS_DEVICE_PORT'] == int(re.search(r'^DEVICE_PORT = (\d+)', ATLAS_MODULE, re.M).group(1))


def test_no_other_tier1_port_changed_the_known_set():
    # Every tier-1 row of an installed module was already in the old known set (apart from ATLAS),
    # so this change adds only 8449 and only with ATLAS installed.
    ns = _load(set(), {}, [])
    old_known = set(ns['_KNOWN_PUBLIC_PORTS']) | {5001, 22, 3478, 443, 80}
    for e in ns['PORT_EXPOSURE_POLICY']:
        if e.get('tier') == 1 and e['module'] != 'atlas':
            assert (e['port'] or 5001) in old_known, e['label']


def test_preflight_does_not_call_caddy_a_stranger_on_8449():
    own = None
    for n in ast.parse(APP).body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == '_PREFLIGHT_OWN' for t in n.targets):
            own = ast.literal_eval(n.value)
    assert own is not None and 'atlas' in own
    procs, containers, units = own['atlas']
    assert 'caddy' in procs and 'caddy' in units
