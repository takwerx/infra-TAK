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
"""The CloudTAK Update button was refused right after a TAK Portal job (ops #3179, found in ops #3156).

After every Marketplace job the job-end tick runs the plugin guard. A healthy api costs one read-only watch
of 45 s, but the guard flag was `running` for all of it, so Update, Deploy, Redeploy and the plugin buttons
answered 409 "The CloudTAK plugin guard is rebuilding the API (started 0 min ago). It can take up to 90
minutes." Nothing was rebuilt. Ubuntu 22.04 failed `cloudtak_update_button` twice on the 10.5.3 line
(fi-20270102-025357, fi-20270102-111158): the check pressed Update 41 s after plugin_reinstall ended.

Now the guard has a `phase`. In `watch` a button waits (up to 55 s) for the watch to end and then starts its
job. In `repair` (the watch failed) the button is refused with the "rebuilding" sentence, as before.
app.py cannot be imported in a test, so the shipped functions are cut out of it. Each test fails on dev
at a7cbf12a and passes with the fix.
"""

import pathlib
import re
import sys
import threading
import time
import types
from datetime import datetime

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

import app_ns  # noqa: E402

HAVE = app_ns.default_index().names
ROUTES = ['cloudtak_update_api', 'cloudtak_redeploy_api', 'cloudtak_deploy_api', 'cloudtak_plugin_action']


def _ns(phase, running=True, clock=None):
    """The four buttons and the guard helpers from app.py, with the web objects faked.
    `clock` makes `time.sleep` move a fake clock, so a wait costs no real time."""
    started = []
    guard = {'running': running, 'started': time.time() - 5 if running else None, 'phase': phase}
    fake_threading = types.SimpleNamespace(Thread=lambda **k: types.SimpleNamespace(start=lambda: started.append(k)),
                                           Lock=threading.Lock)
    req = types.SimpleNamespace(get_json=lambda: {'plugin': 'dispatcher', 'action': 'install', 'config': {}})
    fake_time = clock or time
    stubs = {'jsonify': lambda d: d, 'request': req, 'threading': fake_threading, 'datetime': datetime,
             'cloudtak_deploy_status': {'running': False, 'complete': False, 'error': False}, 'cloudtak_deploy_log': [],
             '_cloudtak_deploy_lock': threading.Lock(), '_cloudtak_plugin_lock': threading.Lock(),
             'cloudtak_plugin_status': {'running': False}, 'cloudtak_plugin_guard_status': guard,
             'CLOUDTAK_PLUGIN_GUARD_WATCH_S': 45, 'time': fake_time,
             'load_settings': lambda: {}, 'save_settings': lambda s: None,
             '_cloudtak_deploy_domain_problem': lambda s: '', '_get_cloudtak_deployment_config': lambda s: {},
             '_normalize_cloudtak_deployment_config': lambda c: c, '_deep_merge_dict': lambda a, b: a,
             '_cloudtak_cfg_for_installed_action': lambda saved, new: saved,
             'run_cloudtak_deploy': None, 'run_cloudtak_redeploy': None, 'run_cloudtak_update': None,
             '_run_tracked': None, '_run_cloudtak_plugin_action': None,
             'CLOUDTAK_PLUGINS': [{'key': 'dispatcher'}], 'mod_registry': types.SimpleNamespace(MODULES={})}
    names = [n for n in ROUTES + ['_cloudtak_plugin_guard_busy', '_cloudtak_plugin_guard_wait_watch'] if n in HAVE]
    ns = app_ns.load(*names, **stubs)
    ns.setdefault('_cloudtak_plugin_guard_busy', lambda: '')
    ns.setdefault('_cloudtak_plugin_guard_wait_watch', lambda *a, **k: None)
    return ns, started, guard


class _Clock:
    """A fake `time` module: sleep(n) moves the clock; `on_tick` runs after each sleep."""
    def __init__(self, on_tick=None):
        self.now, self.on_tick, self.slept = 1_000_000.0, on_tick, 0

    def time(self):
        return self.now

    def sleep(self, n):
        self.now += n
        self.slept += n
        if self.on_tick:
            self.on_tick(self)


def _ns_fake_clock(phase, on_tick):
    clk = _Clock(on_tick)
    ns, started, guard = _ns(phase, clock=clk)
    guard['started'] = clk.now - 5
    ns['_cloudtak_plugin_guard_wait_watch'] = _wrap_wait(ns, clk)
    return ns, started, guard, clk


def _wrap_wait(ns, clk):
    """Calls the shipped wait with the fake clock's sleep."""
    shipped = ns['_cloudtak_plugin_guard_wait_watch']
    return lambda: shipped(sleep=clk.sleep)


@pytest.mark.parametrize('route', ROUTES)
def test_a_button_pressed_during_the_watch_waits_and_then_starts_its_job(route):
    def end_watch(clk):
        if clk.slept >= 30:                      # the watch ends 30 s after the press, the api is healthy
            guard.update({'running': False, 'started': None, 'phase': ''})
    ns, started, guard, clk = _ns_fake_clock('watch', end_watch)
    out = ns[route]()
    assert not (isinstance(out, tuple) and out[1] == 409), out
    assert len(started) == 1                      # the job started
    assert 29 <= clk.slept <= 35                  # and it waited for the watch, not longer


@pytest.mark.parametrize('route', ROUTES)
def test_a_button_is_refused_with_the_rebuild_sentence_when_the_watch_fails(route):
    def fail_watch(clk):
        if clk.slept >= 20:
            guard['phase'] = 'repair'             # the watch failed: the guard now changes things
    ns, started, guard, clk = _ns_fake_clock('watch', fail_watch)
    body, code = ns[route]()
    assert code == 409 and 'rebuilding the API' in body['error'] and '90 minutes' in body['error']
    assert started == []
    assert clk.slept < 30                         # it stopped waiting when the repair began


@pytest.mark.parametrize('route', ROUTES)
def test_a_button_does_not_wait_for_a_repair(route):
    ns, started, guard, clk = _ns_fake_clock('repair', lambda c: None)
    body, code = ns[route]()
    assert code == 409 and 'rebuilding the API' in body['error'] and started == []
    assert clk.slept == 0


@pytest.mark.parametrize('route', ROUTES)
def test_a_watch_that_overruns_gives_a_true_answer_not_the_rebuild_sentence(route):
    ns, started, guard, clk = _ns_fake_clock('watch', lambda c: None)    # the watch never ends
    body, code = ns[route]()
    assert code == 409 and started == []
    assert 'rebuilding' not in body['error'] and 'checking' in body['error'] and 'Try again' in body['error']
    assert 50 <= clk.slept <= 60                  # under the 60 s of a curl call


def test_the_busy_sentence_in_the_watch_phase_says_checking_not_rebuilding():
    ns, _, guard = _ns('watch')
    said = ns['_cloudtak_plugin_guard_busy']()
    assert 'checking' in said and 'rebuilding' not in said and '90 minutes' not in said
    guard['phase'] = 'repair'
    assert 'rebuilding the API' in ns['_cloudtak_plugin_guard_busy']()
    guard.pop('phase')                            # a record with no phase counts as a repair
    assert 'rebuilding the API' in ns['_cloudtak_plugin_guard_busy']()
    guard['running'] = False
    assert ns['_cloudtak_plugin_guard_busy']() == ''


def test_no_guard_means_no_wait():
    ns, started, guard, clk = _ns_fake_clock('', lambda c: None)
    guard['running'] = False
    ns['cloudtak_update_api']()
    assert clk.slept == 0 and len(started) == 1


# the guard itself: it says `watch` first and `repair` only after a failed watch

_FUNCS = ['_cloudtak_plugin_guard_run', '_cloudtak_plugin_guard_work']
_CONSTS = ['CLOUDTAK_PLUGIN_GUARD_WATCH_S', 'cloudtak_plugin_guard_status', '_cloudtak_plugin_guard_lock']


def _guard_ns(watch):
    ns = app_ns.load(*(n for n in _FUNCS + _CONSTS if n in HAVE), re=re, time=time, threading=threading,
                     _module_hands_off=lambda k: False, _guarddog_maintenance_active=lambda: False,
                     _cloudtak_api_stability_watch=watch,
                     _cloudtak_plugin_guard_wait_quiet=lambda *a, **k: None,
                     _cloudtak_compose_at=lambda *a, **k: (1, ''),
                     _cloudtak_running_version=lambda *a, **k: '14.21.10',
                     _cloudtak_plugin_guard_culprits=lambda *a, **k: ([], ''),
                     _cloudtak_docker=lambda *a, **k: (1, '', ''))
    return ns


def test_the_guard_is_in_the_watch_phase_while_it_watches_and_clear_after_a_healthy_watch():
    seen = []
    ns = _guard_ns(None)
    ns['_cloudtak_api_stability_watch'] = lambda *a, **k: seen.append(dict(ns['cloudtak_plugin_guard_status'])) or (True, '')
    r = ns['_cloudtak_plugin_guard_run']('/x', lambda m: None, watch_s=3, sleep=lambda s: None)
    assert r['state'] == 'healthy'
    assert seen[0]['running'] is True and seen[0]['phase'] == 'watch'
    assert ns['cloudtak_plugin_guard_status'] == {'running': False, 'started': None, 'phase': ''}


def test_the_guard_moves_to_the_repair_phase_when_the_watch_fails():
    seen = []
    ns = _guard_ns(None)
    ns['_cloudtak_api_stability_watch'] = lambda *a, **k: (False, 'the CloudTAK API is restarting.')
    ns['_cloudtak_plugin_guard_wait_quiet'] = lambda *a, **k: seen.append(ns['cloudtak_plugin_guard_status']['phase'])
    r = ns['_cloudtak_plugin_guard_run']('/x', lambda m: None, watch_s=3, sleep=lambda s: None)
    assert r['state'] == 'no_cause'
    assert seen == ['repair']
    assert not ns['cloudtak_plugin_guard_status']['running']


def test_the_guard_flag_still_counts_as_a_running_status_in_the_watch_phase():
    # the daily restart gate (_console_busy_reason) reads every `*_status` that is running: the watch keeps it true
    ns = _guard_ns(None)
    seen = []
    ns['_cloudtak_api_stability_watch'] = lambda *a, **k: seen.append(ns['cloudtak_plugin_guard_status'].get('running')) or (True, '')
    ns['_cloudtak_plugin_guard_run']('/x', lambda m: None, watch_s=3, sleep=lambda s: None)
    assert seen == [True]
