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
"""The three notes Security left on PR 1275 (ops #2797, from ops #2766).

1. The plugin guard moves a file out of ~/CloudTAK/api/stateless/routes. `os.path.islink` looks at the
   file only. A link at `api`, `stateless` or `routes` made the guard move a file from somewhere else.
2. ~/CloudTAK-quarantined-plugins must be a private (0700) folder that is not a link, and a move to
   another disk must not copy the file with the umask's mode (`shutil.move` does).
3. The guard can run up to 90 minutes inside the job-end thread. The daily restart must wait for it, a
   second guard must not start, and no button may start a second build while it runs.

app.py cannot be imported in a test, so the shipped functions are cut out of it. Each test fails on
the code of PR 1275 (dev at 983f177) and passes with the fix.
"""

import ast
import errno
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
import types
from datetime import datetime

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
sys.path.insert(0, str(REPO))

_FUNCS = ['_cloudtak_plugin_quarantine', '_cloudtak_plugin_quarantine_restore', '_cloudtak_plugin_routes_dir',
          '_cloudtak_plugin_quarantine_open', '_cloudtak_plugin_move_file', '_cloudtak_plugin_guard_run',
          '_cloudtak_plugin_guard_work', '_cloudtak_plugin_guard_busy', '_cloudtak_plugin_guard_note',
          '_cloudtak_plugin_guard_wait_quiet', '_cloudtak_plugin_guard_culprits',
          '_cloudtak_plugin_guard_created', '_cloudtak_plugin_guard_start_dependencies']
_CONSTS = ['CLOUDTAK_PLUGIN_QUARANTINE_DIR', 'CLOUDTAK_PLUGIN_GUARD_WATCH_S', 'CLOUDTAK_PLUGIN_GUARD_QUIET_S',
           'CLOUDTAK_PLUGIN_GUARD_QUIET_MAX_S', '_CT_PLUGIN_GUARD_NAME_RE', '_CT_PLUGIN_GUARD_CONTAINER_RE',
           '_CT_PLUGIN_QUARANTINE_FLAGS', 'cloudtak_plugin_guard_status', '_cloudtak_plugin_guard_lock']

PLUGIN = "export default async function router() {}\n"
BAD = 'terrain-data-downloader'


def _ns(tmp_path, **over):
    """The functions of this fix, cut out of app.py. A name that is missing (the code before the fix)
    is simply absent, so a test fails on what it checks, not on the cut."""
    parts = []
    for n in ast.parse(APP).body:
        if isinstance(n, ast.FunctionDef) and n.name in _FUNCS:
            parts.append(ast.get_source_segment(APP, n))
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in _CONSTS for t in n.targets):
            parts.append(ast.get_source_segment(APP, n))
    calls = []
    ns = {'re': re, 'os': os, 'subprocess': subprocess, 'datetime': datetime, 'calls': calls, 'errno': errno,
          'shutil': shutil, '_stat': stat, 'threading': threading, 'time': time, 'logged': [],
          '_cloudtak_stack_busy_procs': lambda: [],
          '_module_hands_off': lambda k: False, '_guarddog_maintenance_active': lambda: False,
          '_sudo_wrap': lambda a: calls.append(('sudo', a)) or ['false'],
          '_update_error_line': lambda t: str(t).strip().splitlines()[-1] if t else '',
          '_cloudtak_shield_foreign_plugins': lambda d, p: None,
          '_cloudtak_ensure_custom_compose': lambda d, p=None: None,
          '_cloudtak_running_version': lambda d, container_only=False, remote_cfg=None: '14.21.10',
          '_cloudtak_compose_at': lambda d, a, remote_cfg=None, timeout=600: (0, 'abcdef123456\n'),
          '_cloudtak_docker': lambda argv, remote_cfg=None, timeout=60: (
              0, '' if argv[:2] == ['docker', 'ps'] else
              f"Error: GET /{BAD}/states must declare security\n    at register (/home/node/api/stateless/routes/plugin-{BAD}.ts:1:1)\n", ''),
          '_cloudtak_version_tuple': lambda v: (14, 21, 10),
          '_CT_STRICT_SECURITY_VERSION': (14, 21, 0),
          '_CT_PLUGIN_ROUTE_LOG_RE': re.compile(r'routes/plugin-([A-Za-z0-9_.-]+)\.ts'),
          '_cloudtak_plugin_routes_without_security': lambda d: [],
          }
    ns['_write_priv'] = lambda path, content, mode='w', perm=None, atomic=None: ns['logged'].append(content)
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    ns['CLOUDTAK_PLUGIN_QUARANTINE_DIR'] = str(tmp_path / 'quarantine')
    ns.update(over)
    return ns


def _ct(tmp_path, name=BAD):
    routes = tmp_path / 'ct' / 'api' / 'stateless' / 'routes'
    routes.mkdir(parents=True)
    (routes / f'plugin-{name}.ts').write_text(PLUGIN)
    return tmp_path / 'ct'


def _outside(tmp_path):
    """A folder that is NOT inside ~/CloudTAK, with a file of the same name as the plugin."""
    out = tmp_path / 'elsewhere' / 'routes'
    out.mkdir(parents=True)
    victim = out / f'plugin-{BAD}.ts'
    victim.write_text('not a CloudTAK file\n')
    return out, victim


# ───────────── item 1: the real path of `routes` stays inside ~/CloudTAK ─────────────

@pytest.mark.parametrize('link_at', ['api', 'api/stateless', 'api/stateless/routes'])
def test_a_link_in_the_route_path_that_leaves_cloudtak_moves_nothing(tmp_path, link_at):
    ct = tmp_path / 'ct'
    ct.mkdir()
    out, victim = _outside(tmp_path)
    # build the tree so that `link_at` is a link to a folder that holds the file one level lower
    target = tmp_path / 'elsewhere'
    if link_at == 'api':
        (target / 'stateless').mkdir(exist_ok=True)
        (target / 'stateless' / 'routes').mkdir(exist_ok=True)
        (target / 'stateless' / 'routes' / f'plugin-{BAD}.ts').write_text('not a CloudTAK file\n')
        os.symlink(target, ct / 'api')
    elif link_at == 'api/stateless':
        (ct / 'api').mkdir()
        (target / 'routes').mkdir(exist_ok=True)
        os.symlink(target, ct / 'api' / 'stateless')
    else:
        (ct / 'api' / 'stateless').mkdir(parents=True)
        os.symlink(out, ct / 'api' / 'stateless' / 'routes')
    ns = _ns(tmp_path)
    assert ns['_cloudtak_plugin_quarantine'](str(ct), BAD, '20261227-000000') == ''
    assert victim.read_text() == 'not a CloudTAK file\n'      # the file outside is still there, unchanged
    assert not (tmp_path / 'quarantine').exists() or not list((tmp_path / 'quarantine').iterdir())


def test_the_guard_run_says_it_could_not_move_a_file_through_a_link(tmp_path):
    ct = tmp_path / 'ct'
    (ct / 'api' / 'stateless').mkdir(parents=True)
    out, victim = _outside(tmp_path)
    os.symlink(out, ct / 'api' / 'stateless' / 'routes')
    ns = _ns(tmp_path)
    ns['_cloudtak_compose_run'] = lambda d, a, timeout=600: pytest.fail('no build when nothing was moved')
    ns['_cloudtak_api_stability_watch'] = lambda *a, **k: (False, 'the CloudTAK API is restarting.')
    ns['_cloudtak_plugin_guard_culprits'] = lambda d, log, v: ([BAD], 'log')
    r = ns['_cloudtak_plugin_guard_run'](str(ct), lambda m: None, watch_s=3, sleep=lambda s: None)
    assert r['state'] == 'failed' and 'could not be moved' in r['detail']
    assert victim.exists()


def test_a_cloudtak_folder_that_is_itself_a_link_to_another_disk_still_works(tmp_path):
    real = tmp_path / 'bigdisk' / 'CloudTAK'
    routes = real / 'api' / 'stateless' / 'routes'
    routes.mkdir(parents=True)
    (routes / f'plugin-{BAD}.ts').write_text(PLUGIN)
    os.symlink(real, tmp_path / 'CloudTAK')
    ns = _ns(tmp_path)
    dst = ns['_cloudtak_plugin_quarantine'](str(tmp_path / 'CloudTAK'), BAD, '20261227-000001')
    assert dst and pathlib.Path(dst).read_text() == PLUGIN
    assert not (routes / f'plugin-{BAD}.ts').exists()


def test_a_file_that_is_a_link_is_still_refused(tmp_path):
    ct = _ct(tmp_path)
    f = ct / 'api' / 'stateless' / 'routes' / f'plugin-{BAD}.ts'
    other = tmp_path / 'other.ts'
    other.write_text('x')
    f.unlink()
    os.symlink(other, f)
    ns = _ns(tmp_path)
    assert ns['_cloudtak_plugin_quarantine'](str(ct), BAD, '20261227-000002') == ''
    assert other.exists()


def test_restore_does_not_put_a_file_back_through_a_link(tmp_path):
    ct = _ct(tmp_path)
    ns = _ns(tmp_path)
    dst = ns['_cloudtak_plugin_quarantine'](str(ct), BAD, '20261227-000003')
    assert dst
    routes = ct / 'api' / 'stateless' / 'routes'
    out, victim = _outside(tmp_path)
    victim.unlink()
    shutil.rmtree(routes)
    os.symlink(out, routes)                       # the plugin swapped `routes` for a link while we rebuilt
    assert ns['_cloudtak_plugin_quarantine_restore'](str(ct), {BAD: dst}) == []
    assert not victim.exists() and pathlib.Path(dst).exists()


def test_restore_only_takes_files_from_the_quarantine_folder(tmp_path):
    ct = _ct(tmp_path)
    routes = ct / 'api' / 'stateless' / 'routes'
    (routes / f'plugin-{BAD}.ts').unlink()
    stray = tmp_path / 'stray.ts'
    stray.write_text('secret\n')
    ns = _ns(tmp_path)
    assert ns['_cloudtak_plugin_quarantine_restore'](str(ct), {BAD: str(stray)}) == []
    assert stray.exists() and not (routes / f'plugin-{BAD}.ts').exists()


# ───────────── item 2: the quarantine folder is private; a move to another disk is safe ─────────────

def test_the_quarantine_folder_is_made_with_mode_0700(tmp_path):
    ct = _ct(tmp_path)
    ns = _ns(tmp_path)
    old = os.umask(0o022)
    try:
        assert ns['_cloudtak_plugin_quarantine'](str(ct), BAD, '20261227-000004')
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat(tmp_path / 'quarantine').st_mode) == 0o700


def test_an_existing_quarantine_folder_with_a_wider_mode_is_set_to_0700(tmp_path):
    ct = _ct(tmp_path)
    q = tmp_path / 'quarantine'
    q.mkdir()
    os.chmod(q, 0o755)                            # what PR 1275's makedirs made under the usual umask
    ns = _ns(tmp_path)
    assert ns['_cloudtak_plugin_quarantine'](str(ct), BAD, '20261227-000005')
    assert stat.S_IMODE(os.stat(q).st_mode) == 0o700


def test_a_link_in_place_of_the_quarantine_folder_is_refused(tmp_path):
    ct = _ct(tmp_path)
    target = tmp_path / 'somewhere-else'
    target.mkdir()
    os.symlink(target, tmp_path / 'quarantine')
    ns = _ns(tmp_path)
    assert ns['_cloudtak_plugin_quarantine'](str(ct), BAD, '20261227-000006') == ''
    assert list(target.iterdir()) == []
    assert (ct / 'api' / 'stateless' / 'routes' / f'plugin-{BAD}.ts').exists()   # nothing was taken from the tree


def test_a_file_in_place_of_the_quarantine_folder_is_refused(tmp_path):
    ct = _ct(tmp_path)
    (tmp_path / 'quarantine').write_text('a file')
    ns = _ns(tmp_path)
    assert ns['_cloudtak_plugin_quarantine'](str(ct), BAD, '20261227-000007') == ''
    assert (ct / 'api' / 'stateless' / 'routes' / f'plugin-{BAD}.ts').exists()


def test_a_quarantine_folder_of_another_user_is_refused(tmp_path, monkeypatch):
    ct = _ct(tmp_path)
    (tmp_path / 'quarantine').mkdir()
    ns = _ns(tmp_path)
    real = os.geteuid()
    monkeypatch.setattr(os, 'geteuid', lambda: real + 1)
    assert ns['_cloudtak_plugin_quarantine'](str(ct), BAD, '20261227-000008') == ''
    assert (ct / 'api' / 'stateless' / 'routes' / f'plugin-{BAD}.ts').exists()


def _exdev(monkeypatch):
    """Make every rename fail the way a rename between two disks does."""
    def boom(*a, **k):
        raise OSError(errno.EXDEV, 'Invalid cross-device link')
    monkeypatch.setattr(os, 'rename', boom)


def test_a_move_to_another_disk_copies_into_a_private_file_and_removes_the_original(tmp_path, monkeypatch):
    ct = _ct(tmp_path)
    f = ct / 'api' / 'stateless' / 'routes' / f'plugin-{BAD}.ts'
    os.chmod(f, 0o644)
    ns = _ns(tmp_path)
    _exdev(monkeypatch)
    dst = ns['_cloudtak_plugin_quarantine'](str(ct), BAD, '20261227-000009')
    assert dst and pathlib.Path(dst).read_text() == PLUGIN
    assert stat.S_IMODE(os.stat(dst).st_mode) == 0o600      # shutil.move would keep 0644 here
    assert not f.exists()


def test_a_copy_that_stops_half_way_leaves_the_original_and_no_partial_file(tmp_path, monkeypatch):
    ct = _ct(tmp_path)
    f = ct / 'api' / 'stateless' / 'routes' / f'plugin-{BAD}.ts'
    ns = _ns(tmp_path)
    _exdev(monkeypatch)

    def full_disk(fd, data):
        raise OSError(errno.ENOSPC, 'No space left on device')
    monkeypatch.setattr(os, 'write', full_disk)
    assert ns['_cloudtak_plugin_quarantine'](str(ct), BAD, '20261227-000010') == ''
    assert f.read_text() == PLUGIN
    assert list((tmp_path / 'quarantine').iterdir()) == []


def test_a_move_to_another_disk_never_writes_through_a_link_at_the_target(tmp_path, monkeypatch):
    ct = _ct(tmp_path)
    f = ct / 'api' / 'stateless' / 'routes' / f'plugin-{BAD}.ts'
    q = tmp_path / 'quarantine'
    q.mkdir(mode=0o700)
    victim = tmp_path / 'victim.txt'
    victim.write_text('keep me\n')
    os.symlink(victim, q / f'plugin-{BAD}.ts.20261227-000011')
    ns = _ns(tmp_path)
    _exdev(monkeypatch)
    assert ns['_cloudtak_plugin_quarantine'](str(ct), BAD, '20261227-000011') == ''
    assert victim.read_text() == 'keep me\n' and f.exists()


def test_restore_after_a_move_to_another_disk_gives_the_file_back(tmp_path, monkeypatch):
    ct = _ct(tmp_path)
    f = ct / 'api' / 'stateless' / 'routes' / f'plugin-{BAD}.ts'
    ns = _ns(tmp_path)
    _exdev(monkeypatch)
    dst = ns['_cloudtak_plugin_quarantine'](str(ct), BAD, '20261227-000012')
    assert dst and not f.exists()
    assert ns['_cloudtak_plugin_quarantine_restore'](str(ct), {BAD: dst}) == [BAD]
    assert f.read_text() == PLUGIN and not pathlib.Path(dst).exists()


def test_a_file_that_the_console_may_not_move_goes_through_sudo_mv(tmp_path, monkeypatch):
    ct = _ct(tmp_path)
    ns = _ns(tmp_path)

    def denied(*a, **k):
        raise PermissionError(errno.EACCES, 'denied')
    monkeypatch.setattr(os, 'rename', denied)
    assert ns['_cloudtak_plugin_quarantine'](str(ct), BAD, '20261227-000013') == ''   # the fake sudo fails
    cmds = [c for c in ns['calls'] if c and c[0] == 'sudo']
    assert len(cmds) == 1 and cmds[0][1][:2] == ['mv', '--']
    # the paths given to sudo are the real ones, inside CloudTAK and inside the quarantine folder
    assert cmds[0][1][2] == os.path.realpath(ct / 'api' / 'stateless' / 'routes' / f'plugin-{BAD}.ts')
    assert cmds[0][1][3].startswith(str(tmp_path / 'quarantine') + os.sep)


# ───────────── item 3: the console stays responsive while the guard runs ─────────────

def _restart_gate(ns):
    """The daily restart's idle gate, cut out of app.py by its markers, run in the same namespace."""
    start = "# Issue #113: the daily restart's idle gate"
    end = "@app.route('/api/console/restart-safe')"
    block = APP[APP.index(start):APP.index(end)]
    import modules as mod_registry
    ns.update({'_sys': sys, 'mod_registry': mod_registry, '_mod_results_load': lambda: {}})
    exec(compile(block, 'app.py:restart-gate', 'exec'), ns)


def _unhealthy(ns, tmp_path):
    ns['_cloudtak_compose_run'] = lambda d, a, timeout=600: (0, 'ok')
    ns['_cloudtak_plugin_guard_culprits'] = lambda d, log, v: ([], '')   # no_cause: the shortest unhealthy path
    ns['_cloudtak_api_stability_watch'] = lambda *a, **k: (False, 'the CloudTAK API is restarting.')


def test_the_daily_restart_waits_while_the_guard_runs_and_not_after(tmp_path):
    ct = _ct(tmp_path)
    ns = _ns(tmp_path)
    _restart_gate(ns)
    _unhealthy(ns, tmp_path)
    seen = []

    def watch(*a, **k):
        seen.append(ns['_console_busy_reason']())
        return (True, '')
    ns['_cloudtak_api_stability_watch'] = watch
    assert ns['_console_busy_reason']() is None
    r = ns['_cloudtak_plugin_guard_run'](str(ct), lambda m: None, watch_s=3, sleep=lambda s: None)
    assert r['state'] == 'healthy'
    assert seen and seen[0] and 'running' in seen[0]            # the restart gate saw the guard
    assert ns['_console_busy_reason']() is None                 # and it is free again (the repair is not held)


def test_the_flag_is_cleared_when_the_guard_raises(tmp_path):
    ct = _ct(tmp_path)
    ns = _ns(tmp_path)
    _restart_gate(ns)

    def boom(*a, **k):
        raise RuntimeError('boom')
    ns['_cloudtak_plugin_guard_work'] = boom
    with pytest.raises(RuntimeError):
        ns['_cloudtak_plugin_guard_run'](str(ct), lambda m: None)
    assert ns['_console_busy_reason']() is None and not ns['cloudtak_plugin_guard_status']['running']
    ns['_cloudtak_plugin_guard_work'] = lambda *a, **k: {'state': 'healthy', 'plugins': [], 'detail': ''}
    assert ns['_cloudtak_plugin_guard_run'](str(ct), lambda m: None)['state'] == 'healthy'   # the lock is free


def test_a_second_guard_run_is_refused_while_one_runs(tmp_path):
    ct = _ct(tmp_path)
    ns = _ns(tmp_path)
    inner = []

    def watch(*a, **k):
        # a second caller (the job-end tick and an Update at once): it must neither wait nor build
        inner.append(ns['_cloudtak_plugin_guard_run'](str(ct), lambda m: None, watch_s=3, sleep=lambda s: None))
        return (True, '')
    ns['_cloudtak_api_stability_watch'] = watch
    ns['_cloudtak_compose_run'] = lambda d, a, timeout=600: pytest.fail('the second run must not build')
    outer = ns['_cloudtak_plugin_guard_run'](str(ct), lambda m: None, watch_s=3, sleep=lambda s: None)
    assert outer['state'] == 'healthy'
    assert len(inner) == 1 and inner[0]['state'] == 'skipped' and 'in progress' in inner[0]['detail']


def test_the_busy_sentence_names_the_wait(tmp_path):
    ns = _ns(tmp_path)
    assert ns['_cloudtak_plugin_guard_busy']() == ''
    ns['cloudtak_plugin_guard_status'].update({'running': True, 'started': time.time() - 125})
    said = ns['_cloudtak_plugin_guard_busy']()
    assert 'rebuilding the API' in said and '2 min ago' in said and '90 minutes' in said


# the four buttons that start a CloudTAK build or change the stack

class _Resp(tuple):
    pass


def _routes(guard_running):
    """cloudtak_update_api, cloudtak_redeploy_api, cloudtak_deploy_api and cloudtak_plugin_action cut out of
    app.py (their decorators removed) with the web objects faked. Returns (functions, started threads)."""
    wanted = {'cloudtak_update_api', 'cloudtak_redeploy_api', 'cloudtak_deploy_api', 'cloudtak_plugin_action'}
    parts = []
    for n in ast.parse(APP).body:
        if isinstance(n, ast.FunctionDef) and n.name in wanted:
            n.decorator_list = []
            parts.append(ast.unparse(n))
    started = []
    guard = {'running': guard_running, 'started': time.time() - 60}
    fake_threading = types.SimpleNamespace(Thread=lambda **k: types.SimpleNamespace(start=lambda: started.append(k)),
                                           Lock=threading.Lock)
    req = types.SimpleNamespace(get_json=lambda: {'plugin': 'dispatcher', 'action': 'install', 'config': {}})
    ns = {'jsonify': lambda d: d, 'request': req, 'threading': fake_threading, 'datetime': datetime,
          'cloudtak_deploy_status': {'running': False, 'complete': False, 'error': False}, 'cloudtak_deploy_log': [],
          '_cloudtak_deploy_lock': threading.Lock(), '_cloudtak_plugin_lock': threading.Lock(),
          'cloudtak_plugin_status': {'running': False},
          'cloudtak_plugin_guard_status': guard,
          'load_settings': lambda: {}, 'save_settings': lambda s: None,
          '_cloudtak_deploy_domain_problem': lambda s: '', '_get_cloudtak_deployment_config': lambda s: {},
          '_normalize_cloudtak_deployment_config': lambda c: c, '_deep_merge_dict': lambda a, b: a,
          '_cloudtak_cfg_for_installed_action': lambda saved, new: saved,
          'run_cloudtak_deploy': None, 'run_cloudtak_redeploy': None, 'run_cloudtak_update': None,
          '_run_tracked': None, '_run_cloudtak_plugin_action': None,
          'CLOUDTAK_PLUGINS': [{'key': 'dispatcher'}], 'mod_registry': types.SimpleNamespace(MODULES={})}
    for n in ast.parse(APP).body:
        if isinstance(n, ast.FunctionDef) and n.name == '_cloudtak_plugin_guard_busy':
            exec(compile(ast.get_source_segment(APP, n), 'app.py', 'exec'), ns | {'time': time}, ns)
    ns.setdefault('_cloudtak_plugin_guard_busy', lambda: '')       # before the fix there is no such check
    ns['time'] = time
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    return ns, started


@pytest.mark.parametrize('route', ['cloudtak_update_api', 'cloudtak_redeploy_api', 'cloudtak_deploy_api',
                                   'cloudtak_plugin_action'])
def test_a_button_answers_409_and_starts_nothing_while_the_guard_runs(route):
    ns, started = _routes(guard_running=True)
    out = ns[route]()
    body, code = out
    assert code == 409 and 'plugin guard' in body['error'] and started == []
    assert ns['cloudtak_deploy_status']['running'] is False and ns['cloudtak_plugin_status']['running'] is False


@pytest.mark.parametrize('route', ['cloudtak_update_api', 'cloudtak_redeploy_api', 'cloudtak_deploy_api',
                                   'cloudtak_plugin_action'])
def test_a_button_still_starts_its_job_when_no_guard_runs(route):
    ns, started = _routes(guard_running=False)
    out = ns[route]()
    assert not (isinstance(out, tuple) and out[1] == 409)
    assert len(started) == 1


def _called_from(name):
    """Names of the functions in app.py that call `name`."""
    found = set()
    for n in ast.parse(APP).body:
        if isinstance(n, ast.FunctionDef):
            for c in ast.walk(n):
                if isinstance(c, ast.Call) and getattr(c.func, 'id', '') == name:
                    found.add(n.name)
    return found


def test_the_guard_is_never_called_on_a_request_thread():
    # run_cloudtak_update runs in the update job thread; _cloudtak_jobend_tick in the job-end thread.
    # A route that called it would hold a web worker for up to 90 minutes.
    assert _called_from('_cloudtak_plugin_guard_run') == {'run_cloudtak_update', '_cloudtak_jobend_tick'}
    tick = next(n for n in ast.parse(APP).body if isinstance(n, ast.FunctionDef) and n.name == '_cloudtak_jobend_tick')
    assert not any(isinstance(d, ast.Call) and getattr(d.func, 'attr', '') == 'route' for d in tick.decorator_list)


def test_the_job_end_tick_asks_for_the_repair_after_the_guard_has_cleared_its_flag():
    # The repair asks `_console_busy_reason`, which now sees the guard. The guard must have returned first.
    tick = ' '.join(next(ast.get_source_segment(APP, n) for n in ast.parse(APP).body
                         if isinstance(n, ast.FunctionDef) and n.name == '_cloudtak_jobend_tick').split())
    assert tick.index('_cloudtak_plugin_guard_run(') < tick.index('_cloudtak_autorepair_request(')
    guard = next(ast.get_source_segment(APP, n) for n in ast.parse(APP).body
                 if isinstance(n, ast.FunctionDef) and n.name == '_cloudtak_plugin_guard_run')
    assert 'finally:' in guard and "'running': False" in guard
