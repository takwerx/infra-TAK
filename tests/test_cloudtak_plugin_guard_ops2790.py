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
"""A Marketplace plugin with an unsecured route must not leave the CloudTAK api down (ops #2790).

Field (10.5.2 T&E, ops #2727, Ubuntu 24.04): CloudTAK 14.21.10 refuses to start when a plugin route
declares no `security`. The Marketplace plugin terrain-data-downloader has 8 such routes. "Install
all 17" through the TAK Portal Marketplace left the api restarting and all 17 installs failed.
PR 1236 (ops #2665) undoes an Update that loops, but only inside Update, and not when the database or
the files already moved. Nothing watched a Marketplace install.

The guard: after a TAK Portal Marketplace job (or an Update that cannot be undone) the api must hold.
If it does not, the plugin's route file leaves the tree (kept in ~/CloudTAK-quarantined-plugins), the
api image is rebuilt, the api starts, and the Guard Dog Activity log says which plugin and why.

app.py cannot be imported in a test, so the shipped functions are cut out of it.
"""

import ast
import os
import pathlib
import re
import errno
import shutil
import stat
import subprocess
import threading
from datetime import datetime

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_FUNCS = ['_cloudtak_version_tuple', '_cloudtak_plugin_file_lacks_security',
          '_cloudtak_plugin_routes_without_security', '_cloudtak_plugin_guard_culprits',
          '_cloudtak_plugin_quarantine', '_cloudtak_plugin_quarantine_restore',
          '_cloudtak_plugin_guard_note', '_cloudtak_plugin_guard_wait_quiet',
          '_cloudtak_plugin_guard_created', '_cloudtak_plugin_guard_start_dependencies',
          '_cloudtak_plugin_guard_run',
          # ops #2797: the guard runs one at a time and reports itself; the move checks the real path
          '_cloudtak_plugin_guard_work', '_cloudtak_plugin_guard_busy', '_cloudtak_plugin_routes_dir',
          '_cloudtak_plugin_quarantine_open', '_cloudtak_plugin_move_file']
_CONSTS = ['_CT_STRICT_SECURITY_VERSION', '_CT_PLUGIN_ROUTE_RE', '_CT_PLUGIN_HELPER_DEF_RE',
           '_CT_PLUGIN_SPREAD_RE', '_CT_PLUGIN_ROUTE_LOG_RE', '_CT_PLUGIN_GUARD_NAME_RE',
           'CLOUDTAK_PLUGIN_QUARANTINE_DIR', 'CLOUDTAK_PLUGIN_GUARD_WATCH_S',
           'CLOUDTAK_PLUGIN_GUARD_QUIET_S', 'CLOUDTAK_PLUGIN_GUARD_QUIET_MAX_S', '_CT_PLUGIN_GUARD_CONTAINER_RE',
           'cloudtak_plugin_guard_status', '_cloudtak_plugin_guard_lock', '_CT_PLUGIN_QUARANTINE_FLAGS']

# The route section of terrain-data-downloader (TAK Portal Marketplace), as installed on test6, Dec 7
# 2026: 8 routes, each `schema.<verb>(path, { name, group, description, res }, handler)`, the login
# check inside the handler (`Auth.as_user`), no `security` key anywhere in the file.
ROUTE = '''
    await schema.%(verb)s(`${PREFIX}%(path)s`, {
        name: '%(name)s',
        group: 'PluginTerrainDataDownloader',
        description: '%(name)s',
        res: Type.Object({ total: Type.Integer() }),
    }, async (req, res) => {
        try {
            await Auth.as_user(config, req, { admin: true });
            res.json({ total: 1 });
        } catch (err) {
            Err.respond(err, res);
        }
    });
'''
ROUTES = [('get', '/states'), ('get', '/categories'), ('get', '/status'), ('post', '/plan'),
          ('post', '/job'), ('get', '/job'), ('get', '/job/:jobid'), ('delete', '/job/:jobid')]
HEAD = ("import Auth from '../../common/auth.js';\nimport Schema from '@openaddresses/batch-schema';\n"
        "const PREFIX = '/terrain-data-downloader';\n\n"
        "export default async function router(schema: Schema, config: ConfigStateless) {\n")


def plugin_text(secured=False):
    body = HEAD
    for verb, path in ROUTES:
        r = ROUTE % {'verb': verb, 'path': path, 'name': f'{verb} {path}'}
        if secured:
            r = r.replace("group: 'PluginTerrainDataDownloader',",
                          "group: 'PluginTerrainDataDownloader',\n        security: Auth.security({ admin: true }),")
        body += r
    return body + '}\n'


LOG_BAD = (
    "Error: GET /terrain-data-downloader/states must declare security when securityHandlers are set\n"
    "    at register (/home/node/api/stateless/routes/plugin-terrain-data-downloader.ts:1755:15)\n")


def _ns(tmp_path, **over):
    tree = ast.parse(APP)
    parts, found = [], set()
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and n.name in _FUNCS:
            parts.append(ast.get_source_segment(APP, n))
            found.add(n.name)
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in _CONSTS for t in n.targets):
            parts.append(ast.get_source_segment(APP, n))
            found.update(t.id for t in n.targets if hasattr(t, 'id'))
    missing = (set(_FUNCS) | set(_CONSTS)) - found
    assert not missing, f'ops #2790: the guard is missing from app.py: {sorted(missing)}'
    calls = []
    ns = {'re': re, 'os': os, 'subprocess': subprocess, 'datetime': datetime, 'calls': calls,
          'errno': errno, 'shutil': shutil, '_stat': stat, 'threading': threading,
          'time': __import__('time'), 'logged': [],
          '_cloudtak_stack_busy_procs': lambda: [],
          '_module_hands_off': lambda k: False, '_guarddog_maintenance_active': lambda: False,
          '_sudo_wrap': lambda a: a, '_update_error_line': lambda t: str(t).strip().splitlines()[-1] if t else '',
          '_cloudtak_shield_foreign_plugins': lambda d, p: calls.append('shield'),
          '_cloudtak_ensure_custom_compose': lambda d, p=None: calls.append('custom'),
          '_cloudtak_running_version': lambda d, container_only=False, remote_cfg=None: '14.21.10',
          '_cloudtak_compose_at': lambda d, a, remote_cfg=None, timeout=600: (0, 'abcdef123456\n'),
          '_cloudtak_docker': lambda argv, remote_cfg=None, timeout=60: (0, '' if argv[:2] == ['docker', 'ps'] else LOG_BAD, ''),
          }
    ns['_write_priv'] = lambda path, content, mode='w', perm=None, atomic=None: ns['logged'].append(content)
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    ns['CLOUDTAK_PLUGIN_QUARANTINE_DIR'] = str(tmp_path / 'quarantine')
    ns.update(over)
    return ns


def _tree(tmp_path, bad=True):
    routes = tmp_path / 'ct' / 'api' / 'stateless' / 'routes'
    routes.mkdir(parents=True)
    (routes / 'plugin-addressing.ts').write_text(plugin_text(secured=True))
    if bad:
        (routes / 'plugin-terrain-data-downloader.ts').write_text(plugin_text(secured=False))
    return tmp_path / 'ct'


def _watch(*answers):
    seq = list(answers)
    return lambda d, plog, remote_cfg=None, seconds=120, interval=10, sleep=None: seq.pop(0) if len(seq) > 1 else seq[0]


def test_all_eight_real_routes_are_seen_without_security():
    assert plugin_text().count('schema.') == 8
    ns = _ns(pathlib.Path('/nonexistent-2790'))
    assert ns['_cloudtak_plugin_file_lacks_security'](plugin_text(secured=False)) is True
    assert ns['_cloudtak_plugin_file_lacks_security'](plugin_text(secured=True)) is False


def test_unhealthy_api_gets_the_plugin_removed_and_comes_back(tmp_path):
    ct = _tree(tmp_path)
    ns = _ns(tmp_path)
    at_build = {}

    def compose_run(d, args, timeout=600):
        ns['calls'].append(' '.join(args))
        if args[:1] == ['build']:
            at_build['plugin_in_tree'] = (ct / 'api/stateless/routes/plugin-terrain-data-downloader.ts').exists()
        return 0, 'ok'
    ns['_cloudtak_compose_run'] = compose_run
    ns['_cloudtak_api_stability_watch'] = _watch((False, 'the CloudTAK API is restarting.'), (True, ''))
    said = []
    r = ns['_cloudtak_plugin_guard_run'](str(ct), said.append, watch_s=3, sleep=lambda s: None)
    assert r['state'] == 'recovered' and r['plugins'] == ['terrain-data-downloader']
    # the bad plugin is gone from the tree before the image is built, and kept as evidence
    assert at_build == {'plugin_in_tree': False}
    kept = list((tmp_path / 'quarantine').iterdir())
    assert len(kept) == 1 and kept[0].name.startswith('plugin-terrain-data-downloader.ts.')
    assert 'security' not in kept[0].read_text()          # the file is the plugin, unchanged
    # the plugin that is fine is untouched
    assert (ct / 'api/stateless/routes/plugin-addressing.ts').exists()
    # build first, then start the api
    order = [c for c in ns['calls'] if c.startswith(('build', 'up'))]
    assert order == ['build --no-cache api', 'up -d api']
    # plain words, naming the plugin and why, in the console log and on the Guard Dog Activity log
    text = '\n'.join(said)
    assert 'terrain-data-downloader' in text and 'no login rule' in text and 'Marketplace' in text
    assert len(ns['logged']) == 1 and 'terrain-data-downloader' in ns['logged'][0]
    assert 'cloudtak-watch' in ns['logged'][0] and 'security' in ns['logged'][0]


def test_log_names_one_plugin_scan_adds_the_others_on_14_21(tmp_path):
    ct = _tree(tmp_path)
    (ct / 'api/stateless/routes/plugin-other.ts').write_text(plugin_text(secured=False))
    ns = _ns(tmp_path)
    names, how = ns['_cloudtak_plugin_guard_culprits'](str(ct), LOG_BAD, '14.21.10')
    assert names[0] == 'terrain-data-downloader' and 'other' in names and how == 'log'
    # an older CloudTAK does not need `security`: the scan does not blame anything
    assert ns['_cloudtak_plugin_guard_culprits'](str(ct), '', '14.10.0') == ([], '')


def test_healthy_api_is_left_alone(tmp_path):
    ct = _tree(tmp_path)
    ns = _ns(tmp_path)
    ns['_cloudtak_compose_run'] = lambda d, a, timeout=600: pytest.fail('no build for a healthy api')
    ns['_cloudtak_api_stability_watch'] = _watch((True, ''))
    r = ns['_cloudtak_plugin_guard_run'](str(ct), lambda m: None, watch_s=3, sleep=lambda s: None)
    assert r['state'] == 'healthy'
    assert (ct / 'api/stateless/routes/plugin-terrain-data-downloader.ts').exists()
    assert not (tmp_path / 'quarantine').exists() and ns['logged'] == []


def test_unhealthy_api_with_no_plugin_to_blame_changes_nothing(tmp_path):
    ct = _tree(tmp_path, bad=False)
    ns = _ns(tmp_path, _cloudtak_running_version=lambda d, container_only=False, remote_cfg=None: '14.10.0')
    ns['_cloudtak_docker'] = lambda argv, remote_cfg=None, timeout=60: (0, 'database is down', '')
    ns['_cloudtak_compose_run'] = lambda d, a, timeout=600: pytest.fail('no build without a cause')
    ns['_cloudtak_api_stability_watch'] = _watch((False, 'the CloudTAK API is restarting.'))
    r = ns['_cloudtak_plugin_guard_run'](str(ct), lambda m: None, watch_s=3, sleep=lambda s: None)
    assert r['state'] == 'no_cause'
    assert (ct / 'api/stateless/routes/plugin-addressing.ts').exists() and ns['logged'] == []


def test_failed_rebuild_puts_the_plugin_back(tmp_path):
    ct = _tree(tmp_path)
    ns = _ns(tmp_path)
    ns['_cloudtak_compose_run'] = lambda d, a, timeout=600: (1, 'build broke') if a[0] == 'build' else (0, '')
    ns['_cloudtak_api_stability_watch'] = _watch((False, 'the CloudTAK API is restarting.'))
    r = ns['_cloudtak_plugin_guard_run'](str(ct), lambda m: None, watch_s=3, sleep=lambda s: None)
    assert r['state'] == 'failed'
    assert (ct / 'api/stateless/routes/plugin-terrain-data-downloader.ts').exists()
    assert 'put back' in ns['logged'][0]


def test_api_still_down_after_the_rebuild_puts_the_plugin_back(tmp_path):
    ct = _tree(tmp_path)
    ns = _ns(tmp_path)
    ns['_cloudtak_compose_run'] = lambda d, a, timeout=600: (0, '')
    ns['_cloudtak_api_stability_watch'] = _watch((False, 'the CloudTAK API is restarting.'))
    r = ns['_cloudtak_plugin_guard_run'](str(ct), lambda m: None, watch_s=3, sleep=lambda s: None)
    assert r['state'] == 'failed'
    assert (ct / 'api/stateless/routes/plugin-terrain-data-downloader.ts').exists()


@pytest.mark.parametrize('flag', ['_module_hands_off', '_guarddog_maintenance_active'])
def test_hands_off_and_maintenance_change_nothing(tmp_path, flag):
    ct = _tree(tmp_path)
    ns = _ns(tmp_path, **{flag: (lambda k=None: True)})
    ns['_cloudtak_api_stability_watch'] = lambda *a, **k: pytest.fail('hands off: not even a look')
    r = ns['_cloudtak_plugin_guard_run'](str(ct), lambda m: None, watch_s=3, sleep=lambda s: None)
    assert r['state'] == 'skipped'
    assert (ct / 'api/stateless/routes/plugin-terrain-data-downloader.ts').exists()


def _src(name):
    for n in ast.parse(APP).body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} not found')


def test_marketplace_job_end_runs_the_guard_before_the_repair():
    src = _src('_cloudtak_jobend_tick')
    assert '_cloudtak_plugin_guard_run' in src and "st.get('portal_job') and not st.get('guard_done')" not in src
    assert src.index('_cloudtak_plugin_guard_run') < src.index('_cloudtak_autorepair_request(')
    assert "st['guard_done'] = False" in src          # one look per busy spell, not one per retry


def test_update_that_cannot_be_undone_tries_the_guard_before_giving_up():
    src = _src('run_cloudtak_update')
    i = src.index('_cloudtak_plugin_guard_run')
    assert src.index('_cloudtak_api_stability_watch') < i < src.index('✗ The update did not hold')
    before = ' '.join(src[max(0, i - 700):i].split())
    assert 'not _stable and not is_remote and ( _migrated_now or _cloudtak_update_db_moved' in before


def _tick_ns(tmp_path, busy_seq, console_busy=None):
    """The job-end tick and its step, cut out of app.py, with the stack, the guard and the repair faked."""
    want = {'_cloudtak_jobend_tick', '_cloudtak_jobend_step'}
    consts = {'CLOUDTAK_JOBEND_QUIET_S', 'CLOUDTAK_JOBEND_RETRY_S', 'CLOUDTAK_JOBEND_GIVEUP_S',
              '_CLOUDTAK_PORTAL_JOB_RE'}
    parts = []
    for n in ast.parse(APP).body:
        if isinstance(n, ast.FunctionDef) and n.name in want:
            parts.append(ast.get_source_segment(APP, n))
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in consts for t in n.targets):
            parts.append(ast.get_source_segment(APP, n))
    seq = list(busy_seq)
    events = []
    ns = {'re': re, 'os': os, 'time': __import__('time'), 'events': events,
          '_cloudtak_stack_busy_procs': lambda: seq.pop(0) if len(seq) > 1 else seq[0],
          '_console_busy_reason': lambda: console_busy,
          '_cloudtak_plugin_guard_run': lambda d, plog: events.append('guard') or {'state': 'recovered', 'detail': ''},
          '_cloudtak_autorepair_request': lambda settle_s=None, job=False: events.append('repair') or {
              'state': 'waiting' if ns['_console_busy_reason']() else 'ok', 'detail': ''},
          '_cloudtak_autorepair_limit_note': lambda r: None}
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    (tmp_path / 'CloudTAK').mkdir(exist_ok=True)
    (tmp_path / 'CloudTAK' / '.env').write_text('X=1\n')
    ns['os'] = type('O', (), {'path': type('P', (), {
        'isfile': staticmethod(lambda p: True),
        'join': staticmethod(os.path.join),
        'expanduser': staticmethod(lambda p: str(tmp_path / 'CloudTAK'))})})
    return ns


def test_guard_runs_when_the_host_sees_only_a_compose_build_and_no_helper(tmp_path):
    # Box test Dec 27 (ops #2790): TAK Portal's helper runs inside its container, so the host process list
    # showed only `docker compose ... build`. portal_job stayed False, the guard never ran, the api looped.
    build = ['docker compose -f /home/x/CloudTAK/docker-compose.yml build --no-cache api']
    ns = _tick_ns(tmp_path, [build, build, []])
    st = {}
    ns['_cloudtak_jobend_tick'](st, now=1000)       # busy: nothing yet
    ns['_cloudtak_jobend_tick'](st, now=1004)
    assert ns['events'] == []
    ns['_cloudtak_jobend_tick'](st, now=1030)       # quiet starts
    ns['_cloudtak_jobend_tick'](st, now=1050)       # quiet for over 15 s: the guard, then the repair
    assert not st.get('portal_job')
    assert ns['events'] == ['guard', 'repair']


def test_guard_waits_while_a_console_job_runs_and_runs_once_after(tmp_path):
    build = ['docker compose build api']
    ns = _tick_ns(tmp_path, [build, []], console_busy='cloudtak_deploy_status running')
    st = {}
    ns['_cloudtak_jobend_tick'](st, now=1000)
    ns['_cloudtak_jobend_tick'](st, now=1030)       # quiet starts
    ns['_cloudtak_jobend_tick'](st, now=1050)       # asked, but a console job is in flight (its own guard)
    assert 'guard' not in ns['events'] and not st.get('guard_done')
    ns['_console_busy_reason'] = lambda: None
    ns['_cloudtak_jobend_tick'](st, now=1070)       # the retry, job over: the guard runs
    ns['_cloudtak_jobend_tick'](st, now=1090)
    assert ns['events'].count('guard') == 1


BUSY = ['docker compose -f /home/x/CloudTAK/docker-compose.yml up -d --force-recreate']


def _busy_seq(*answers):
    seq = list(answers)
    return lambda: seq.pop(0) if len(seq) > 1 else seq[0]


def test_guard_waits_while_another_compose_job_runs_before_it_changes_anything(tmp_path):
    # Field (ops #2790, run fi-20261228-001115): a Marketplace install ran `compose up` while the guard
    # rebuilt the api. Postgis and media stayed Created. The guard must not touch the stack while another job does.
    ct = _tree(tmp_path)
    ns = _ns(tmp_path)
    seen = []

    def compose_run(d, args, timeout=600):
        ns['calls'].append(' '.join(args))
        seen.append((args[0], ns['_cloudtak_stack_busy_procs']()))
        return 0, 'ok'
    ns['_cloudtak_compose_run'] = compose_run
    # busy for the first 4 looks (watch_s=3: the step is 5 s, so this is 20 s of waiting), then quiet
    ns['_cloudtak_stack_busy_procs'] = _busy_seq(BUSY, BUSY, BUSY, BUSY, [])
    ns['_cloudtak_api_stability_watch'] = _watch((False, 'the CloudTAK API is restarting.'), (True, ''))
    slept = []
    said = []
    r = ns['_cloudtak_plugin_guard_run'](str(ct), said.append, watch_s=3, sleep=slept.append)
    assert r['state'] == 'recovered'
    assert len(slept) >= 4 + 4                      # 4 busy looks, then 20 s of quiet (4 steps of 5 s)
    assert all(not busy for _verb, busy in seen)    # no compose command of ours ran while another one did
    assert any('Another job is changing CloudTAK' in m for m in said)


def test_guard_gives_up_and_puts_the_plugin_back_when_the_stack_never_goes_quiet(tmp_path):
    ct = _tree(tmp_path)
    ns = _ns(tmp_path)
    ns['CLOUDTAK_PLUGIN_GUARD_QUIET_MAX_S'] = 30
    ns['_cloudtak_stack_busy_procs'] = lambda: BUSY
    ns['_cloudtak_compose_run'] = lambda d, a, timeout=600: pytest.fail('no compose command while another job runs')
    ns['_cloudtak_api_stability_watch'] = _watch((False, 'the CloudTAK API is restarting.'))
    r = ns['_cloudtak_plugin_guard_run'](str(ct), lambda m: None, watch_s=3, sleep=lambda s: None)
    assert r['state'] == 'failed' and 'kept changing CloudTAK' in r['detail']
    assert (ct / 'api/stateless/routes/plugin-terrain-data-downloader.ts').exists()


def test_containers_left_in_state_created_are_started_before_the_guard_says_the_api_is_back(tmp_path):
    ct = _tree(tmp_path)
    ns = _ns(tmp_path)
    created = ['cloudtak-postgis-1', 'cloudtak-media-1', '4f865215ea31_cloudtak-api-1']
    state = {'created': list(created)}

    def docker(argv, remote_cfg=None, timeout=60):
        if argv[:2] == ['docker', 'ps']:
            return 0, '\n'.join(state['created']) + '\n', ''
        return 0, LOG_BAD, ''
    ns['_cloudtak_docker'] = docker

    def compose_run(d, args, timeout=600):
        ns['calls'].append(' '.join(args))
        if args == ['up', '-d']:
            state['created'] = [created[2]]          # Docker's own leftover name stays, ours start
        return 0, 'ok'
    ns['_cloudtak_compose_run'] = compose_run
    ns['_cloudtak_api_stability_watch'] = _watch((False, 'the CloudTAK API is restarting.'), (True, ''))
    said = []
    r = ns['_cloudtak_plugin_guard_run'](str(ct), said.append, watch_s=3, sleep=lambda s: None)
    assert r['state'] == 'recovered'
    order = [c for c in ns['calls'] if c.startswith(('build', 'up'))]
    assert order == ['build --no-cache api', 'up -d api', 'up -d']
    assert any('cloudtak-postgis-1' in m and 'did not start' in m for m in said)


def test_containers_that_still_do_not_start_fail_the_guard_and_put_the_plugin_back(tmp_path):
    ct = _tree(tmp_path)
    ns = _ns(tmp_path)
    ns['_cloudtak_docker'] = lambda argv, remote_cfg=None, timeout=60: (
        (0, 'cloudtak-postgis-1\n', '') if argv[:2] == ['docker', 'ps'] else (0, LOG_BAD, ''))
    ns['_cloudtak_compose_run'] = lambda d, a, timeout=600: (0, 'ok')
    ns['_cloudtak_api_stability_watch'] = _watch((False, 'the CloudTAK API is restarting.'), (True, ''))
    r = ns['_cloudtak_plugin_guard_run'](str(ct), lambda m: None, watch_s=3, sleep=lambda s: None)
    assert r['state'] == 'failed' and 'cloudtak-postgis-1' in r['detail']
    assert (ct / 'api/stateless/routes/plugin-terrain-data-downloader.ts').exists()


def test_a_stack_that_runs_is_not_touched_a_second_time(tmp_path):
    ct = _tree(tmp_path)
    ns = _ns(tmp_path)

    def compose_run(d, args, timeout=600):
        ns['calls'].append(' '.join(args))
        return 0, 'ok'
    ns['_cloudtak_compose_run'] = compose_run
    ns['_cloudtak_api_stability_watch'] = _watch((False, 'the CloudTAK API is restarting.'), (True, ''))
    r = ns['_cloudtak_plugin_guard_run'](str(ct), lambda m: None, watch_s=3, sleep=lambda s: None)
    assert r['state'] == 'recovered'
    assert 'up -d' not in ns['calls']
