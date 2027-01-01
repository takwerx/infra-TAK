# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""The upgrade status bar under the sidebar's version card.

While an upgrade runs, every page's sidebar says what is being upgraded (from -> to), the step it
is on and how long it should still take. Update Now is timed in five phases (download, pre-check,
install, console restart, post-update re-deploy); each phase's real duration on the box is kept and
the estimate is the median of the last runs, or a typical figure before the box has any history.
Module updates are read from the module-results record and estimated from that module's own past
updates.

The real functions are cut out of app.py and run against files in a temporary folder.
"""
import ast
import json
import pathlib
import re
import threading
import time
from datetime import datetime, timezone

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
CONSOLE_HTML = (REPO / 'templates' / 'console.html').read_text(encoding='utf-8')

_FUNCS = ['_update_durations_load', '_update_durations_add', '_median', '_update_phase_estimates',
          '_update_phase_enter', '_update_progress_finishing_begin', '_update_progress_finishing_end',
          '_vlabel', '_update_bar_console_job', '_iso_ts', '_update_bar_module_jobs',
          '_update_progress_snapshot', '_update_bar_html']
_ASSIGNS = ['_UPDATE_PHASES', '_UPDATE_PHASE_KEYS', '_UPDATE_PHASE_TYPICAL_S', '_UPDATE_DURATIONS_KEEP',
            '_UPDATE_BAR_DONE_SHOW_S', '_UPDATE_BAR_FAILED_SHOW_S', '_UPDATE_BAR_MODULE_TYPICAL_S',
            '_UPDATE_BAR_MODULE_NAMES', '_UPDATE_DURATIONS_LOCK', '_UPDATE_BAR_SNIPPET']


def _lift():
    parts, found = [], set()
    for node in ast.parse(APP).body:
        if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
            parts.append(ast.get_source_segment(APP, node))
            found.add(node.name)
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1
              and getattr(node.targets[0], 'id', None) in _ASSIGNS):
            parts.append(ast.get_source_segment(APP, node))
            found.add(node.targets[0].id)
    missing = set(_FUNCS + _ASSIGNS) - found
    assert not missing, f'renamed or removed: {missing}'
    return '\n\n'.join(parts)


SRC = _lift()
BOOT_NEW = 'new-boot'
BOOT_OLD = 'old-boot'
NOW = float(int(time.time()))      # the finishing hooks read the real clock


class Box:
    def __init__(self, root):
        self.root = pathlib.Path(root)
        self.status = self.root / 'update-now-status.json'
        self.modres = {}
        self.post_age = None
        self.n = {
            'os': __import__('os'), 'json': json, 'time': time, 'threading': threading,
            'datetime': datetime, 'print': lambda *a, **k: None,
            'CONFIG_DIR': str(self.root / 'config'), 'VERSION': '10.4.15-alpha',
            '_UPDATE_BOOT_ID': BOOT_NEW, '_CONSOLE_BOOT_TS': NOW - 300,
            '_POST_UPDATE_ACTIVE': {'on': False},
            '_post_update_in_progress': lambda: self.post_age,
            '_mod_results_load': lambda: json.loads(json.dumps(self.modres)),
            '_update_status_read': self.read, '_update_status_write': self.write,
        }
        exec(compile(SRC, 'app.py', 'exec'), self.n)
        self.n['_UPDATE_DURATIONS_PATH'] = str(self.root / 'config' / 'update-phase-durations.json')

    def read(self):
        try:
            return json.loads(self.status.read_text())
        except OSError:
            return None

    def write(self, rec):
        self.status.write_text(json.dumps(rec))

    def durations(self):
        p = pathlib.Path(self.n['_UPDATE_DURATIONS_PATH'])
        return json.loads(p.read_text()) if p.exists() else {}

    def snap(self, now=NOW):
        return self.n['_update_progress_snapshot'](now=now)


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def _running(box, phase, phase_started, boot=BOOT_NEW, state='running', **extra):
    rec = {'job': 'j1', 'state': state, 'boot': boot, 'from_version': '10.2.3-alpha',
           'to_version': 'v10.4.15-alpha', 'started_ts': NOW - 200, 'phase': phase,
           'phase_started': phase_started, 'phase_done': {}, 'step': 'Installing the new release...'}
    rec.update(extra)
    box.write(rec)
    return rec


def test_nothing_running_hides_the_bar(box):
    s = box.snap()
    assert s == {'active': False, 'jobs': [], 'boot': BOOT_NEW}
    # the sidebar then carries no inline data, only the (hidden) bar and its poller
    html = box.n['_update_bar_html']()
    assert 'id="upd-bar-data"' not in html and 'id="upd-bar"' in html and 'display:none' in html


def test_a_running_update_says_what_it_is_the_step_and_time_left(box):
    _running(box, 'preflight', NOW - 30, phase_done={'fetch': 12.0})
    s = box.snap()
    assert s['active'] is True
    j = s['jobs'][0]
    assert (j['name'], j['from'], j['to']) == ('infra-TAK', 'v10.2.3-alpha', 'v10.4.15-alpha')
    assert (j['step_index'], j['step_count'], j['step']) == (2, 5, 'Checking the new release')
    typ = box.n['_UPDATE_PHASE_TYPICAL_S']
    # 60 s left of the typical pre-check, then install + restart + re-deploy
    assert j['eta_s'] == (typ['preflight'] - 30) + typ['install'] + typ['restart'] + typ['finishing']
    assert j['estimate'] == 'typical' and j['overdue'] is False
    assert 2 <= j['percent'] <= 97


def test_the_estimate_learns_from_this_boxs_past_updates(box):
    for secs in (100, 400, 200):          # median 200
        box.n['_update_durations_add']('finishing', secs)
    _running(box, 'restart', NOW - 5, state='restarting', boot=BOOT_NEW)
    j = box.snap()['jobs'][0]
    typ = box.n['_UPDATE_PHASE_TYPICAL_S']
    assert j['estimate'] == 'history'
    assert j['eta_s'] == (typ['restart'] - 5) + 200
    assert j['step_index'] == 4


def test_a_phase_running_long_never_claims_zero_time_left(box):
    _running(box, 'finishing', NOW - 5000, boot=BOOT_OLD, state='restarting')
    box.post_age = 5000
    j = box.snap()['jobs'][0]
    assert j['overdue'] is True and j['eta_s'] > 0 and j['percent'] <= 97


def test_phase_changes_record_real_durations(box):
    rec = {'phase': 'fetch', 'phase_started': NOW - 40}
    box.n['_update_phase_enter'](rec, 'preflight', now=NOW)
    assert rec['phase'] == 'preflight' and rec['phase_started'] == NOW
    assert rec['phase_done'] == {'fetch': 40.0}
    assert box.durations() == {'fetch': [40.0]}
    for i in range(10):
        box.n['_update_durations_add']('fetch', 10 + i)
    assert len(box.durations()['fetch']) == box.n['_UPDATE_DURATIONS_KEEP']
    box.n['_update_durations_add']('fetch', -3)          # nonsense is not kept
    box.n['_update_durations_add']('bogus', 3)
    assert 'bogus' not in box.durations() and -3 not in box.durations()['fetch']


def test_the_new_console_shows_the_redeploy_then_done_then_nothing(box):
    # The old console wrote "restarting"; this (new) console's re-deploy is running.
    _running(box, 'restart', NOW - 400, boot=BOOT_OLD, state='restarting')
    box.post_age = 60
    j = box.snap()['jobs'][0]
    assert j['phase'] == 'finishing' and j['step'] == 'Re-deploying services' and j['active']
    box.n['_update_progress_finishing_begin']()
    rec = box.read()
    assert rec['phase'] == 'finishing' and rec['phase_started'] == NOW - 300   # the console's start
    assert box.durations()['restart'] == [100.0]
    box.post_age = None
    box.n['_update_progress_finishing_end'](True)
    rec = box.read()
    assert rec['phase'] == 'complete' and 'finishing' in box.durations()
    fin = rec['finished_ts']
    done = box.snap(now=fin + 10)
    assert done['active'] is False and done['jobs'][0]['state'] == 'done'
    assert done['jobs'][0]['percent'] == 100 and done['jobs'][0]['to'] == 'v10.4.15-alpha'
    assert box.snap(now=fin + box.n['_UPDATE_BAR_DONE_SHOW_S'] + 1)['jobs'] == []


def test_a_failed_redeploy_is_not_kept_as_a_timing(box):
    _running(box, 'finishing', NOW - 100, boot=BOOT_OLD, state='restarting')
    box.n['_update_progress_finishing_end'](False)
    assert box.read()['phase'] == 'complete' and 'finishing' not in box.durations()


def test_a_restart_with_nothing_to_redeploy_ends_the_bar(box):
    _running(box, 'restart', NOW - 400, boot=BOOT_OLD, state='restarting')
    box.post_age = None                                   # this console has been up 30 s, no re-deploy
    box.n['_CONSOLE_BOOT_TS'] = NOW - 30
    s = box.snap()
    assert s['active'] is False and s['jobs'][0]['state'] == 'done'
    assert box.read()['phase'] == 'complete'
    assert box.snap(now=NOW + 100)['jobs'] == []        # a little later: no bar any more


def test_a_failed_click_is_shown_for_a_while(box):
    _running(box, 'preflight', NOW - 50, state='failed', ended_ts=NOW - 20,
             result={'success': False, 'error': 'GitHub did not answer.'})
    j = box.snap()['jobs'][0]
    assert j['state'] == 'failed' and 'GitHub did not answer.' in j['step'] and not j['active']
    assert box.snap(now=NOW + box.n['_UPDATE_BAR_FAILED_SHOW_S'])['jobs'] == []


def test_an_old_record_is_ignored(box):
    _running(box, 'install', NOW - 10, started_ts=NOW - 4 * 3600)
    assert box.snap()['jobs'] == []


def test_a_redeploy_without_update_now_still_shows(box):
    box.post_age = 30                                     # updated over SSH, console restarted
    j = box.snap()['jobs'][0]
    assert j['phase'] == 'finishing' and j['to'] == 'v10.4.15-alpha' and j['from'] == ''


def test_module_updates_show_with_their_own_estimate(box):
    def iso(t):
        return datetime.fromtimestamp(t, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    box.modres = {'takportal': {
        'last': {'outcome': 'running', 'kind': 'update', 'from': '1.2.0', 'to': '1.3.0',
                 'step': 'Pulling images', 'started_at': iso(NOW - 60)},
        'history': [{'outcome': 'ok', 'kind': 'update', 'started_at': iso(NOW - 9000), 'finished_at': iso(NOW - 8820)},
                    {'outcome': 'failed', 'kind': 'update', 'started_at': iso(NOW - 7000), 'finished_at': iso(NOW - 6990)}]},
        'caddy': {'last': {'outcome': 'running', 'kind': 'deploy', 'started_at': iso(NOW - 10)}}}
    s = box.snap()
    assert s['active'] and len(s['jobs']) == 1            # a deploy is not an upgrade
    j = s['jobs'][0]
    assert (j['name'], j['from'], j['to'], j['step']) == ('TAK Portal', 'v1.2.0', 'v1.3.0', 'Pulling images')
    assert j['eta_s'] == 120 and j['estimate'] == 'history'   # past ok update took 180 s


def test_the_sidebar_inlines_the_snapshot_safely(box):
    _running(box, 'install', NOW - 1, to_version='</script><b>x')
    box.n['_update_progress_snapshot'] = lambda: {'active': True, 'jobs': [{'to': '</script><b>x'}]}
    html = box.n['_update_bar_html']()
    data = re.search(r'<script type="application/json" id="upd-bar-data">(.*?)</script>', html, re.S).group(1)
    assert '<' not in data and json.loads(data)['jobs'][0]['to'] == '</script><b>x'


def test_the_bar_sits_right_under_the_version_card():
    src = APP[APP.index('def render_sidebar('):]
    assert 'parts = [logo, _update_bar_html()]' in src[:4000]


def test_the_bar_uses_no_icon_font_glyph_and_escapes_server_text():
    snip = re.search(r"_UPDATE_BAR_SNIPPET = r'''(.*?)'''", APP, re.S).group(1)
    assert 'material-symbols' not in snip          # the bundled icon font is a subset
    assert "fetch('/api/update/progress'" in snip
    for field in ('j.name', 'j.from', 'j.to', 'j.step'):
        assert f'esc({field})' in snip


def test_update_now_pokes_the_bar_at_once():
    body = CONSOLE_HTML[CONSOLE_HTML.index('async function applyUpdate'):]
    assert 'infraTakUpdateBarPoll' in body[:2000]


def test_the_progress_route_needs_a_login():
    assert re.search(r"@app\.route\('/api/update/progress'\)\n@login_required\ndef update_progress", APP)
