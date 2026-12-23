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
"""A CloudTAK user's Go Live stream also shows in the stand-alone MediaMTX Active Streams (ops #2289).

A loop reads the Go Live leases from the CloudTAK database and keeps one MediaMTX runtime path per
lease (golive-<name>, pulling from the media container on loopback). The shipped functions are cut out
of app.py (it cannot be imported in a test) and run against a fake MediaMTX API and a fake database.
Rules checked here: names, the add/delete plan, never touching a path that is not ours, no database or
docker call when the feature is not wanted, nothing changes when a read fails, and the pull URL (it holds
the lease password) never reaches the log.
"""

import ast
import json
import pathlib
import re
import urllib.error
import urllib.parse
import urllib.request

import pytest

APP = (pathlib.Path(__file__).resolve().parent.parent / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
NAMES = ('GOLIVE_MIRROR_POLL_S', 'GOLIVE_MIRROR_PREFIX', 'GOLIVE_MIRROR_API', '_GOLIVE_MIRROR_RTSP',
         '_GOLIVE_MIRROR_LEASES_SQL', '_GOLIVE_LEASE_PATH_RE',
         '_golive_mirror_name', '_golive_mirror_source', '_golive_mirror_is_ours', '_golive_mirror_key',
         '_golive_mirror_sig', '_golive_mirror_plan',
         '_golive_mirror_api', '_golive_mirror_existing', '_golive_mirror_wanted',
         '_golive_mirror_remove_ours', '_golive_mirror_tick', '_golive_mirror_loop')


def _seg(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} is not in app.py')


PW = 'S3cr3t-Pass/word+1'


def redact(src):
    """What MediaMTX 1.22.1 reports for a source with a user and password (seen on test6, ops #2289)."""
    return re.sub(r'^(rtsp://)[^@/]*@', r'\1<redacted>:<redacted>@', src) if isinstance(src, str) else src


class Box:
    """A fake box: MediaMTX config paths, the CloudTAK lease table, and every call made."""

    def __init__(self):
        self.paths = {'all_others': '', 'cam1': 'rtsp://10.0.0.5/live'}   # a hand-written pull source
        self.leases = []
        self.api_up = True
        self.db_up = True
        self.add_status = 200
        self.calls = []
        self.psql_calls = 0
        self.logs = []
        self.hands_off = False
        self.local_video = True
        self.golive = True
        self.installed = True
        self.pw = PW

    def api(self, method, path, body=None, timeout=5):
        self.calls.append((method, path))
        if not self.api_up:
            return 0, None
        if method == 'GET':
            return 200, {'pageCount': 1, 'itemCount': len(self.paths),
                         'items': [{'name': n, 'source': redact(s)} for n, s in self.paths.items()]}
        name = urllib.parse.unquote(path.rsplit('/', 1)[1])
        if method == 'POST':
            if self.add_status != 200:
                return self.add_status, None
            self.paths[name] = body['source']
            return 200, None
        if method == 'DELETE':
            return (200, None) if self.paths.pop(name, None) is not None else (404, None)
        raise AssertionError(method)

    def psql(self, sql, remote_cfg=None):
        self.psql_calls += 1
        if not self.db_up:
            return 1, '', 'down'
        return 0, json.dumps([{'path': p, 'name': n, 'user': u, 'pass': self.pw} for p, n, u in self.leases]), ''

    def go_live(self, path, name, user='u1'):
        self.leases.append((path, name, user))

    def stop(self, path):
        self.leases = [l for l in self.leases if l[0] != path]

    def restart_mediamtx(self):
        self.paths = {n: s for n, s in self.paths.items() if n in ('all_others', 'cam1')}


@pytest.fixture
def box():
    return Box()


@pytest.fixture
def ns(box, monkeypatch):
    g = {'re': re, 'json': json, 'urllib': urllib, 'os': __import__('os'), 'time': __import__('time'),
         'threading': __import__('threading'), 'hashlib': __import__('hashlib')}
    exists = lambda p: box.installed and p in ('/usr/local/bin/mediamtx', '/usr/local/etc/mediamtx.yml')
    g['os'] = type('OS', (), {'path': type('P', (), {'exists': staticmethod(exists)})})
    g['print'] = lambda *a, **k: box.logs.append(' '.join(str(x) for x in a))
    g['load_settings'] = lambda: {}
    g['_module_hands_off'] = lambda key, settings=None: box.hands_off and key == 'mediamtx'
    g['_cloudtak_webrtc_local_video'] = lambda s: box.local_video
    g['_cloudtak_webrtc_wanted'] = lambda s, d=None: box.golive
    g['_cloudtak_psql'] = box.psql
    for n in NAMES:
        if n in ('_golive_mirror_api',):
            continue
        exec(_seg(n), g)
    g['_golive_mirror_api'] = box.api
    return g


def lease(path='aaa-111', name='Alice Camera', user='u1', pw=PW):
    return {'path': path, 'name': name, 'user': user, 'pass': pw}


# ---- names -----------------------------------------------------------------------------------------

@pytest.mark.parametrize('raw,want', [
    ('Alice Camera', 'golive-alice'),
    ('  Bob\'s  Phone CAMERA ', 'golive-bob-s-phone'),
    ('Unit_7', 'golive-unit_7'),
    ('', 'golive-stream'),
    (None, 'golive-stream'),
    ('日本語', 'golive-stream'),
    ('Camera', 'golive-camera'),                  # only a trailing " Camera" after a name is dropped
    ('../../etc', 'golive-etc'),
])
def test_names(ns, raw, want):
    assert ns['_golive_mirror_name'](raw) == want


def test_long_name_is_cut_and_clean(ns):
    n = ns['_golive_mirror_name']('x' * 20 + ' ' + 'y' * 80)
    assert n.startswith('golive-') and len(n) <= len('golive-') + 40 and not n.endswith('-')
    assert re.fullmatch(r'golive-[a-z0-9_-]+', n)


# ---- pull URL ---------------------------------------------------------------------------------------

def test_source_encodes_the_credentials(ns):
    src = ns['_golive_mirror_source'](lease())
    assert src == 'rtsp://u1:S3cr3t-Pass%2Fword%2B1@127.0.0.1:18554/aaa-111'


@pytest.mark.parametrize('bad', [
    lease(path=''), lease(path='../x'), lease(path='a//b'), lease(path='a b'), lease(path='a;b'),
    lease(user=''), lease(pw=''), {'path': 'a'}])
def test_bad_lease_has_no_source(ns, bad):
    assert ns['_golive_mirror_source'](bad) == ''


def test_ours_needs_prefix_and_loopback_media_source(ns):
    ours = ns['_golive_mirror_is_ours']
    assert ours('golive-a', 'rtsp://u:p@127.0.0.1:18554/x')
    assert not ours('golive-a', 'rtsp://10.0.0.5/live')          # hand-written pull source
    assert not ours('golive-a', '')                              # hand-written publish path
    assert not ours('cam1', 'rtsp://u:p@127.0.0.1:18554/x')      # no prefix
    assert not ours('golive-a', None)


# ---- plan -------------------------------------------------------------------------------------------

def test_plan_empty(ns):
    assert ns['_golive_mirror_plan']([], {'all_others': ''}) == ([], [])


def test_plan_adds_one_path_per_lease(ns):
    d, a = ns['_golive_mirror_plan']([lease()], {'all_others': ''})
    assert d == [] and a == [('golive-alice', ns['_golive_mirror_source'](lease()))]


def test_plan_no_change_when_in_line(ns):
    ex = {'golive-alice': redact(ns['_golive_mirror_source'](lease()))}
    assert ns['_golive_mirror_plan']([lease()], ex) == ([], [])


def test_plan_removes_when_lease_ends(ns):
    ex = {'golive-alice': redact(ns['_golive_mirror_source'](lease()))}
    assert ns['_golive_mirror_plan']([], ex) == (['golive-alice'], [])


def test_plan_same_names_get_numbers(ns):
    ls = [lease('p1', 'Alice Camera'), lease('p2', 'Alice Camera'), lease('p3', 'alice camera')]
    d, a = ns['_golive_mirror_plan'](ls, {})
    assert d == [] and sorted(n for n, _s in a) == ['golive-alice', 'golive-alice-2', 'golive-alice-3']


def test_plan_a_name_does_not_move_when_another_stream_ends(ns):
    s = lambda ls: redact(ns['_golive_mirror_source'](ls))
    ex = {'golive-alice': s(lease('p1')), 'golive-alice-2': s(lease('p2'))}
    assert ns['_golive_mirror_plan']([lease('p2')], ex) == (['golive-alice'], [])


def test_plan_never_touches_a_path_that_is_not_ours(ns):
    ex = {'all_others': '', 'cam1': 'rtsp://10.0.0.5/live', 'golive-hand': 'rtsp://10.0.0.9/x',
          'golive-pub': '', 'other': 'rtsp://u:p@127.0.0.1:18554/x'}
    d, a = ns['_golive_mirror_plan']([], ex)
    assert d == [] and a == []


def test_plan_does_not_reuse_a_name_held_by_a_foreign_path(ns):
    ex = {'golive-alice': 'rtsp://10.0.0.9/hand-written'}
    d, a = ns['_golive_mirror_plan']([lease()], ex)
    assert d == [] and [n for n, _s in a] == ['golive-alice-2']


def test_plan_changed_password_replaces_the_path(ns):
    """MediaMTX hides the password, so the loop compares the hash of the URL it added."""
    ex = {'golive-alice': redact(ns['_golive_mirror_source'](lease(pw='old')))}
    sigs = {'golive-alice': ns['_golive_mirror_sig'](ns['_golive_mirror_source'](lease(pw='old')))}
    d, a = ns['_golive_mirror_plan']([lease()], ex, sigs)
    assert d == ['golive-alice'] and [n for n, _s in a] == ['golive-alice']


def test_plan_keeps_a_path_whose_password_is_hidden_and_unknown(ns):
    """After a console restart the loop has no hash; a hidden source with the right lease path stays."""
    ex = {'golive-alice': redact(ns['_golive_mirror_source'](lease(pw='old')))}
    assert ns['_golive_mirror_plan']([lease()], ex, {}) == ([], [])


def test_plan_replaces_a_path_that_pulls_another_lease(ns):
    ex = {'golive-alice': redact(ns['_golive_mirror_source'](lease('old-path')))}
    d, a = ns['_golive_mirror_plan']([lease('new-path')], ex)
    assert d == ['golive-alice'] and [n for n, _s in a] == ['golive-alice']


def test_plan_same_lease_twice_is_one_path(ns):
    d, a = ns['_golive_mirror_plan']([lease(), lease()], {})
    assert len(a) == 1


def test_plan_skips_unusable_leases(ns):
    d, a = ns['_golive_mirror_plan']([lease(path='../x'), 'junk', None, lease(user='')], {})
    assert (d, a) == ([], [])


# ---- wanted -----------------------------------------------------------------------------------------

def test_wanted_when_local_go_live_and_mediamtx(ns, box):
    assert ns['_golive_mirror_wanted']({}) is True


@pytest.mark.parametrize('attr,val', [
    ('hands_off', True), ('installed', False), ('local_video', False), ('golive', False)])
def test_not_wanted(ns, box, attr, val):
    setattr(box, attr, val)
    assert ns['_golive_mirror_wanted']({}) is False


def test_wanted_never_raises(ns):
    def boom(*a, **k):
        raise RuntimeError('x')
    ns['_cloudtak_webrtc_local_video'] = boom
    assert ns['_golive_mirror_wanted']({}) is False


# ---- tick -------------------------------------------------------------------------------------------

def tick(ns, st):
    return ns['_golive_mirror_tick'](st, {})


@pytest.mark.parametrize('attr,val', [
    ('hands_off', True), ('installed', False), ('local_video', False), ('golive', False)])
def test_idle_box_makes_no_call(ns, box, attr, val):
    setattr(box, attr, val)
    assert tick(ns, {}) == ([], [])
    assert box.psql_calls == 0 and box.calls == []


def test_go_live_shows_and_stop_removes(ns, box):
    st = {}
    assert tick(ns, st) == ([], [])
    box.go_live('p1', 'Alice Camera')
    assert tick(ns, st) == (['golive-alice'], [])
    assert box.paths['golive-alice'].endswith('@127.0.0.1:18554/p1')
    assert tick(ns, st) == ([], [])                       # settled: nothing to do
    box.stop('p1')
    assert tick(ns, st) == ([], ['golive-alice'])
    assert 'golive-alice' not in box.paths
    assert box.paths['cam1'] == 'rtsp://10.0.0.5/live'    # hand-written path untouched


def test_a_running_stream_is_left_alone_tick_after_tick(ns, box):
    """Regression (ops #2289, seen on test6): MediaMTX hides the password in its path list, so a
    matching test on the full URL deleted and re-added the stream on every tick."""
    st = {}
    box.go_live('p1', 'Alice Camera')
    assert tick(ns, st) == (['golive-alice'], [])
    box.calls.clear()
    for _ in range(5):
        assert tick(ns, st) == ([], [])
    assert [c for c in box.calls if c[0] in ('POST', 'DELETE')] == []
    assert not [l for l in box.logs if 'removed' in l] and len([l for l in box.logs if 'added' in l]) == 1


def test_a_changed_lease_password_replaces_the_path_once(ns, box):
    st = {}
    box.go_live('p1', 'Alice Camera')
    tick(ns, st)
    box.pw = 'another-password'
    assert tick(ns, st) == (['golive-alice'], ['golive-alice'])
    assert tick(ns, st) == ([], [])
    assert 'another-password' in box.paths['golive-alice']


def test_mediamtx_restart_brings_it_back(ns, box):
    st = {}
    box.go_live('p1', 'Alice Camera')
    tick(ns, st)
    box.restart_mediamtx()
    assert 'golive-alice' not in box.paths
    assert tick(ns, st) == (['golive-alice'], [])


def test_two_streams_at_once(ns, box):
    box.go_live('p1', 'Alice Camera')
    box.go_live('p2', 'Bob Camera')
    added, _ = tick(ns, {})
    assert sorted(added) == ['golive-alice', 'golive-bob']


def test_mediamtx_api_down_changes_nothing(ns, box):
    box.go_live('p1', 'Alice Camera')
    box.api_up = False
    assert tick(ns, {}) == ([], [])
    assert box.psql_calls == 0


def test_database_down_keeps_the_paths(ns, box):
    st = {}
    box.go_live('p1', 'Alice Camera')
    tick(ns, st)
    box.db_up = False
    assert tick(ns, st) == ([], [])
    assert 'golive-alice' in box.paths


@pytest.mark.parametrize('out', ['', 'not json', '{"a":1}', 'null'])
def test_unreadable_answer_keeps_the_paths(ns, box, out):
    st = {}
    box.go_live('p1', 'Alice Camera')
    tick(ns, st)
    ns['_cloudtak_psql'] = lambda sql, remote_cfg=None: (0, out, '')
    assert tick(ns, st) == ([], [])
    assert 'golive-alice' in box.paths


def test_go_live_off_removes_what_the_loop_added_once(ns, box):
    st = {}
    box.go_live('p1', 'Alice Camera')
    tick(ns, st)
    box.golive = False
    assert tick(ns, st) == ([], [])
    assert 'golive-alice' not in box.paths and box.paths['cam1']
    n = len(box.calls)
    tick(ns, st)
    assert len(box.calls) == n                            # idle again: no call


def test_hands_off_leaves_the_paths_alone(ns, box):
    st = {}
    box.go_live('p1', 'Alice Camera')
    tick(ns, st)
    box.hands_off = True
    tick(ns, st)
    assert 'golive-alice' in box.paths


def test_failed_add_is_logged_once_with_the_name_only(ns, box):
    st = {}
    box.go_live('p1', 'Alice Camera')
    box.add_status = 500
    tick(ns, st)
    tick(ns, st)
    assert [l for l in box.logs if 'could not add golive-alice' in l] == \
        ['[golive-mirror] could not add golive-alice: MediaMTX API answered 500']


# ---- the password never reaches a log ---------------------------------------------------------------

def test_no_log_line_holds_the_url_or_password(ns, box):
    st = {}
    box.go_live('p1', 'Alice Camera')
    tick(ns, st)
    box.add_status = 500
    box.go_live('p2', 'Bob Camera')
    tick(ns, st)
    box.stop('p1')
    tick(ns, st)
    box.golive = False
    tick(ns, st)
    assert box.logs
    for l in box.logs:
        assert 'rtsp://' not in l and PW not in l and 'S3cr3t' not in l and '@' not in l


def test_shipped_print_calls_never_name_the_source():
    """Static: no print in the mirror code mentions the pull URL, the password or an exception text."""
    for fn in ('_golive_mirror_tick', '_golive_mirror_loop', '_golive_mirror_remove_ours',
               '_golive_mirror_existing', '_golive_mirror_api'):
        for node in ast.walk(ast.parse(_seg(fn))):
            if isinstance(node, ast.Call) and getattr(node.func, 'id', '') == 'print':
                text = ast.unparse(node)
                for bad in ('src', 'source', 'pass', 'lease', 'existing', 'str(e)', '{e}'):
                    assert bad not in text.replace('type(e).__name__', ''), (fn, text)


def test_a_starved_cpu_skips_looks_but_never_for_good():
    """Each look is a `docker exec psql`, so it follows the CPU back-off of ops #2273."""
    looks, naps = [], []

    class Stop(Exception):
        pass

    def sleep(s):
        naps.append(s)
        if len(naps) > 11:
            raise Stop
    g = {'time': type('T', (), {'sleep': staticmethod(sleep)}), 'print': print, 'GOLIVE_MIRROR_POLL_S': 10,
         '_golive_mirror_tick': lambda st: looks.append(len(naps)), '_cpu_starved': lambda: True,
         '_CPU_BACKOFF_MAX_SKIPS': 4, '_cpu_backoff_skips': {}}
    exec(_seg('_cpu_backoff_skip'), g)
    exec(_seg('_golive_mirror_loop'), g)
    with pytest.raises(Stop):
        g['_golive_mirror_loop']()
    assert looks == [5, 10]          # every fifth look still happens


def test_thread_is_started_once_at_module_level():
    starts = [n for n in TREE.body if isinstance(n, ast.Try) and 'golive_mirror_loop' in ast.unparse(n)]
    assert len(starts) == 1 and "name='golive-mirror'" in ast.unparse(starts[0])
    assert 'daemon=True' in ast.unparse(starts[0])


def test_api_wrapper_ignores_proxy_settings_and_talks_loopback_only():
    src = _seg('_golive_mirror_api')
    assert 'ProxyHandler({})' in src
    assert _seg('GOLIVE_MIRROR_API').endswith("'http://127.0.0.1:9898'  # the stand-alone MediaMTX API (loopback only)") \
        or "http://127.0.0.1:9898" in _seg('GOLIVE_MIRROR_API')
