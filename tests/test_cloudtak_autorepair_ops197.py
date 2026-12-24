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
"""Guard Dog repairs CloudTAK by itself after a TAK Portal marketplace install (ops #197).

TAK Portal rebuilds CloudTAK with `docker compose -f docker-compose.yml -f
docker-compose.marketplace.yml up -d --force-recreate api`. Explicit -f flags ignore
COMPOSE_FILE, so infra-TAK's override is skipped and the containers come back stock (media
v9.10.0, upstream postgis, no console CA, no HLS profile). Guard Dog used to email and leave
it; now its second check asks the console, which repairs through the console-restart path.

Console half: the shipped functions are cut out of app.py (it cannot be imported in a test)
and run against a temp ~/CloudTAK with docker faked. Guard Dog half: the real
tak-cloudtak-watch.sh runs with docker and curl stubbed.
"""

import ast
import json
import os
import pathlib
import re
import shlex
import socket
import subprocess
import threading
import time
import types
from datetime import datetime

import pytest
import sys as _sys_etl
_sys_etl.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parent.parent))
from modules import etlrunner as _etl  # noqa: E402  (v10.4.0 W11: the ETL overlay seam)


REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
WATCH = (REPO / 'scripts' / 'guarddog' / 'tak-cloudtak-watch.sh').read_text()

STOCK_MEDIA = 'ghcr.io/dfpc-coe/media-infra:v9.10.0'
PINNED_MEDIA = 'ghcr.io/dfpc-coe/media-infra:v9.12.1'
TAKPORTAL_BUILD = ('docker compose --progress=plain -f docker-compose.yml '
                   '-f docker-compose.marketplace.yml build --no-cache api')
OPERATOR = 'services:\n  print:\n    image: example/print\n'
TAKPORTAL_CSP = 'services:\n  api:\n    environment:\n      CSP: "x"\n'


def _fn(name):
    return ast.get_source_segment(APP, next(
        n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == name))


def _assign(name):
    return ast.get_source_segment(APP, next(
        n for n in TREE.body if isinstance(n, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == name for t in n.targets)))


def _present(*names):
    """ops #1018: names the shipped app.py has (so the proof test can also run on the base commit,
    which lacks the new ones, and fail there for the right reason)."""
    src = {n.name for n in TREE.body if isinstance(n, ast.FunctionDef)}
    src |= {t.id for n in TREE.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    return [n for n in names if n in src]


def _iso(ts):
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(ts)) + '.123456789Z'


class Box:
    """A CloudTAK stack on disk plus a fake docker that tracks what compose did to it."""

    def __init__(self, home):
        self.home = home
        self.ct = home / 'CloudTAK'
        self.ct.mkdir()
        (home / '.config').mkdir()
        (self.ct / '.env').write_text('CLOUDTAK_Mode=docker-compose\nPOSTGRES_PASSWORD=pw\n')
        (self.ct / 'docker-compose.yml').write_text('services:\n  api:\n    image: cloudtak-api\n')
        (self.ct / 'docker-compose.override.yml').write_text('# TAKWERX override\n')
        (self.ct / 'docker-compose.marketplace.yml').write_text(TAKPORTAL_CSP)
        (self.ct / 'docker-compose.custom.yml').write_text(OPERATOR)
        self.calls, self.logs, self.mails, self.threads = [], [], [], []
        self.guard_log = []                  # lines appended to restarts.log (ops #230)
        self.procs = ['/usr/bin/python3 broker', 'sleep 30']
        self.api_started = time.time() - 600
        self.up_rc = 0
        self.heal_ok = True
        self.upload_heal_ok = True
        self.etl_heal_ok = True
        self.etl = 'UPSTREAM'   # ops #969: True (fix there), False (gone) or 'UPSTREAM' (CloudTAK has it, not drift)
        self.etl_mtime = 1       # when the route file was edited (epoch)
        self.etl_started = None  # when the api container started (epoch); None = the fake does not say
        self.busy = None
        self.settings = {'guarddog_alert_email': 'ops@example.com'}
        self.takportal_recreate()

    def takportal_recreate(self):
        """What TAK Portal's `-f ... up --force-recreate api` leaves behind."""
        base = f'{self.ct}/docker-compose.yml,{self.ct}/docker-compose.marketplace.yml'
        self.labels = {'cloudtak-api-1': base, 'cloudtak-media-1': base,
                       'cloudtak-postgis-1': base,
                       'cloudtak-events-1': base.replace('marketplace', 'override')}
        self.media_image, self.api_ca, self.hls = STOCK_MEDIA, False, False
        self.upload = False      # ops #502: every recreate of the api rewrites its nginx.conf

    def run(self, argv, **kw):
        argv = list(argv)
        self.calls.append((argv, kw.get('cwd')))
        out, rc = '', 0
        if argv[:2] == ['ps', '-eo']:
            out = '\n'.join(self.procs) + '\n'
        elif argv[:3] == ['docker', 'inspect', 'cloudtak-api-1']:
            fmt = argv[-1]
            if 'com.docker.compose.project' in fmt:
                out = 'cloudtak\n'
            elif '.Config.Env' in fmt:
                env = ['PATH=/usr/bin'] + (['NODE_EXTRA_CA_CERTS=/etc/ssl/certs/takwerx-console.crt'] if self.api_ca else [])
                out = json.dumps(env)
            elif '.State.Status' in fmt:
                out = f'running {_iso(self.api_started)}\n'
            elif '.State.StartedAt' in fmt and self.etl_started:
                out = f'{_iso(self.etl_started)}\n'
        elif argv[:3] == ['docker', 'inspect', 'cloudtak-media-1']:
            out = self.media_image + '\n'
        elif argv[:2] == ['docker', 'ps'] and 'label=com.docker.compose.project=cloudtak' in argv:
            out = ''.join(f'{n}|{f}\n' for n, f in self.labels.items())
        elif argv[:2] == ['docker', 'ps'] and 'name=cloudtak-media' in argv:
            out = 'cloudtak-media-1\n'
        elif argv[:4] == ['docker', 'exec', '-i', 'cloudtak-api-1'] and 'connection-layer' in (kw.get('input') or ''):
            # ops #969: the ETL layer check script
            out = {True: f'OK {int(self.etl_mtime)}', False: 'MISSING'}.get(self.etl, 'UPSTREAM') + '\n'
        elif argv[:4] == ['docker', 'exec', '-i', 'cloudtak-api-1']:
            # ops #502: self.upload is True (rule there), False (rule gone) or 'NOCONF' (stock file)
            out = {True: 'OK', False: 'MISSING'}.get(self.upload, 'NOCONF') + '\n'
        elif argv[:2] == ['docker', 'exec']:
            out = ('ok' if self.hls else 'drift') + ' ok na\n'
        elif argv[:5] == ['docker', 'compose', 'up', '-d', '--force-recreate']:
            rc = self.up_rc
            if rc == 0:
                # The real recreate: compose loads COMPOSE_FILE from .env.
                env = dict(l.split('=', 1) for l in (self.ct / '.env').read_text().splitlines() if '=' in l)
                files = ','.join(os.path.normpath(os.path.join(str(self.ct), f))
                                 for f in env['COMPOSE_FILE'].split(':'))
                self.labels = {n: files for n in self.labels}
                self.media_image, self.api_ca, self.hls = PINNED_MEDIA, True, False
                self.upload = False
                if self.etl is True:
                    self.etl = False     # ops #969: a recreate brings back CloudTAK's own routes
                self.api_started = time.time()
        return types.SimpleNamespace(stdout=out, stderr='', returncode=rc)

    def heal(self, plog=None, remote_cfg=None, wait=False):
        self.calls.append((['HEAL'], None))
        if self.heal_ok:
            self.hls = True
        return self.heal_ok

    def upload_heal(self, plog=None, remote_cfg=None, wait=False):
        self.calls.append((['UPLOAD'], None))
        if self.upload_heal_ok:
            self.upload = True
        return self.upload_heal_ok

    def etl_heal(self, plog=None, remote_cfg=None, wait=False):
        self.calls.append((['ETL'], None))
        if self.etl_heal_ok:
            self.etl = True
            self.etl_started = time.time() + 5     # the api was restarted after the edit
            self.upload = True     # the real heal restarts the api, then re-applies the upload limit
        return self.etl_heal_ok

    def uploads(self):
        return [c for c, _ in self.calls if c == ['UPLOAD']]

    def etls(self):
        return [c for c, _ in self.calls if c == ['ETL']]

    def ns(self):
        fake_threading = types.SimpleNamespace(
            Lock=threading.Lock,
            Thread=lambda target, args=(), **k: types.SimpleNamespace(
                start=lambda: self.threads.append((target, args))))
        ns = {
            '_etl': _etl, '_etlrunner_sync_overlay': lambda d, log: False, 
            'os': os, 'json': json, 're': re, 'time': time, 'shlex': shlex, 'socket': socket,
            'datetime': datetime, 'threading': fake_threading,
            'subprocess': types.SimpleNamespace(run=self.run, PIPE=-1, STDOUT=-2,
                                                TimeoutExpired=subprocess.TimeoutExpired),
            'print': lambda *a, **k: self.logs.append(' '.join(str(x) for x in a)),
            'CONFIG_DIR': str(self.home / '.config'),
            'load_settings': lambda: dict(self.settings),
            '_sudo_wrap': lambda a: list(a),
            '_get_cloudtak_deployment_config': lambda s: {'target_mode': 'local'},
            '_console_busy_reason': lambda: self.busy,
            '_cloudtak_build_override_yml': lambda s: '# TAKWERX override\n',
            '_patch_cloudtak_minio_registry': lambda d: False,
            '_patch_cloudtak_compose_ports': lambda d: self.calls.append((['PORTS'], d)) or False,
            '_docker_compose_pull': lambda *a, **k: self.calls.append((['PULL'], k.get('services'))) or True,
            '_cloudtak_media_hls_heal': self.heal,
            '_cloudtak_upload_limit_heal': self.upload_heal,   # ops #470, #502
            '_cloudtak_etl_layer_heal': self.etl_heal,         # ops #969
            '_write_priv': lambda path, content, mode='w', perm=None: self.guard_log.append((path, content, mode)),
            '_guarddog_server_identifier': lambda s: 'test-box (10.0.0.1)',
            '_guarddog_send_alert_email_via_relay': lambda to, subj, body: self.mails.append((to, subj, body)) or True,
            # ops #222: TAK Portal's Print is not installed on this box (its tests load the real ones)
            '_compose_error': lambda r, limit=400: (r.stdout or r.stderr or '')[-limit:],   # its own test: test_compose_error_text.py
            '_cloudtak_print_drift': lambda d: [],
            '_cloudtak_print_converge': lambda d, plog=None: 'absent',
        }
        src = '\n\n'.join(
            [_assign(n) for n in (
                '_CT_ENV_LINE_RE', 'CLOUDTAK_CUSTOM_COMPOSE', '_CLOUDTAK_CUSTOM_COMPOSE_SEED',
                '_CLOUDTAK_TAKPORTAL_CSP_COMPOSE', '_CT_MEDIA_CHECK_SH', '_CT_NGINX_UPLOAD_CHECK_SH',
                '_CT_ETL_LAYER_SH',   # ops #969
                '_CLOUDTAK_RECREATE_PENDING', 'CLOUDTAK_AUTOREPAIR_MAX_PER_HOUR',
                'CLOUDTAK_AUTOREPAIR_SETTLE_S', 'CLOUDTAK_AUTOREPAIR_FAIL_HOLD_S',
                'CLOUDTAK_AUTOREPAIR_COMPOSE_WAIT_S', '_CLOUDTAK_COMPOSE_UP_RE',   # ops #889
                'CLOUDTAK_JOBEND_POLL_S', *_present('CLOUDTAK_AUTOREPAIR_PASSES', 'CLOUDTAK_AUTOREPAIR_RECHECK_S',
                                                    'CLOUDTAK_AUTOREPAIR_JOB_MAX_PER_HOUR'),   # ops #1358   # ops #1018
                *_present('_CT_DB_LOGIN_SH', '_CT_DB_LOGIN_WAIT_S', '_CT_DB_CLIENTS'),   # ops #1615
                '_CLOUDTAK_AUTOREPAIR_RECORD', '_CLOUDTAK_COMPOSE_BUSY_RE',
                '_CLOUDTAK_PORTAL_JOB_RE',   # ops #850: TAK Portal's helper counts as a stack change
                'cloudtak_autorepair_status', '_cloudtak_autorepair_lock')]
            + [_fn(n) for n in (
                '_open_secret_w',   # ops #632: _cloudtak_env_set writes the .env through it
                '_cloudtak_env_read', '_cloudtak_env_set', '_cloudtak_compose_file_value',
                '_cloudtak_ensure_custom_compose', '_ct_media_converged',
                '_ct_recreate_pending', '_ct_recreate_arm', '_ct_recreate_clear', '_ct_etl_stale',   # ops #969
                '_ct_docker_out', '_ct_wait_compose_idle', '_cloudtak_override_services', '_cloudtak_containers_without_override',
                '_cloudtak_write_override_file', '_cloudtak_recreate_and_heal',
                *_present('_cloudtak_db_login', '_cloudtak_db_login_heal',      # ops #1615
                          '_cloudtak_sync_postgis_password'),
                '_cloudtak_drift', '_cloudtak_drift_summary', '_cloudtak_stack_busy_procs',
                '_cloudtak_autorepair_wait_reason',
                '_cloudtak_autorepair_record', '_cloudtak_autorepair_record_save',
                '_cloudtak_autorepair_request', *_present('_cloudtak_autorepair_await_quiet'), '_cloudtak_autorepair_run',
                '_cloudtak_autorepair_notify', *_present('_cloudtak_autorepair_limit_note'))])   # ops #1358
        exec(compile(src, 'app.py', 'exec'), ns)
        ns['CLOUDTAK_AUTOREPAIR_RECHECK_S'] = 0     # ops #1018: no real waiting in a test (ignored on a commit without it)
        ns['CLOUDTAK_JOBEND_POLL_S'] = 0
        return ns

    def request(self):
        old = os.environ.get('HOME')
        os.environ['HOME'] = str(self.home)
        try:
            if not hasattr(self, '_ns'):
                self._ns = self.ns()
            return self._ns['_cloudtak_autorepair_request']()
        finally:
            os.environ['HOME'] = old

    def finish(self):
        """Run the repair thread the request started."""
        while self.threads:
            target, args = self.threads.pop(0)
            target(*args)

    def ups(self):
        return [c for c, cwd in self.calls if c[:3] == ['docker', 'compose', 'up']]

    def record(self):
        p = self.home / '.config' / 'cloudtak-autorepair.json'
        return json.loads(p.read_text()) if p.exists() else {}

    def pending(self):
        return (self.home / '.config' / 'cloudtak-recreate-pending.json').exists()


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


# ── console: drift found and repaired ────────────────────────────────────────

def test_drift_after_a_takportal_install_is_found(box):
    d = box.ns()
    old = os.environ['HOME']
    os.environ['HOME'] = str(box.home)
    try:
        drift = d['_cloudtak_drift'](str(box.ct))
    finally:
        os.environ['HOME'] = old
    assert drift['kind'] == 'recreate'
    assert drift['no_override'] == ['cloudtak-api-1', 'cloudtak-media-1', 'cloudtak-postgis-1']
    assert drift['hls'] is False and drift['api_ca'] is False and drift['media_image'] == STOCK_MEDIA
    assert drift['upload'] is False


def test_drift_is_repaired_through_the_console_restart_path(box):
    r = box.request()
    assert r['state'] == 'repairing'
    assert box.request()['state'] == 'repairing'         # the next check: still on it
    assert box.ups() == []                               # nothing ran in the request itself
    box.finish()
    ups = box.ups()
    assert ups == [['docker', 'compose', 'up', '-d', '--force-recreate']]   # bare: COMPOSE_FILE decides
    up_cwd = next(cwd for c, cwd in box.calls if c[:3] == ['docker', 'compose', 'up'])
    assert up_cwd == str(box.ct)
    order = [c[0] for c, _ in box.calls if c[0] in ('PORTS', 'PULL', 'docker', 'HEAL')
             and (c[0] != 'docker' or c[:3] == ['docker', 'compose', 'up'])]
    assert order == ['PORTS', 'PULL', 'docker', 'HEAL']  # ports re-asserted before the recreate
    assert box.media_image == PINNED_MEDIA and box.api_ca is True and box.hls is True
    assert box.upload is True and len(box.uploads()) == 1   # ops #502: the recreate path puts it back too
    assert box.record()['last']['result'] == 'repaired'
    assert not box.pending()                             # journaled recreate finished
    assert box.request()['state'] == 'ok'


def test_repair_is_logged_on_the_guard_dog_page_and_never_emailed(box):
    # ops #230 (AJ): the "repaired automatically" email went out after every marketplace
    # install and asked nothing of the operator. It lives in the Activity log now.
    box.request()
    box.finish()
    assert box.mails == []
    assert len(box.guard_log) == 1
    path, line, mode = box.guard_log[0]
    assert path == '/var/log/takguard/restarts.log' and mode == 'a'
    assert line.endswith('\n') and line.count('\n') == 1          # one line in the log
    assert '| cloudtak-watch | repaired automatically' in line
    assert STOCK_MEDIA in line and PINNED_MEDIA in line
    assert 'console CA missing in the api' in line and 'console CA trusted by the api' in line
    assert any('repaired automatically' in l for l in box.logs)  # and in the console log


def test_no_recipient_configured_still_logs_the_repair(box):
    box.settings = {}
    box.request()
    box.finish()
    assert box.mails == [] and len(box.guard_log) == 1


def test_takportal_file_and_operator_file_are_both_kept(box):
    box.request()
    box.finish()
    env = dict(l.split('=', 1) for l in (box.ct / '.env').read_text().splitlines() if '=' in l)
    files = env['COMPOSE_FILE'].split(':')
    assert files[0] == f'{box.ct}/docker-compose.yml'
    assert files[1] == f'{box.ct}/docker-compose.override.yml'
    assert 'docker-compose.marketplace.yml' in files
    assert files[-1] == f'{box.ct}/docker-compose.custom.yml'          # operator's file wins
    assert (box.ct / 'docker-compose.marketplace.yml').read_text() == TAKPORTAL_CSP
    assert (box.ct / 'docker-compose.custom.yml').read_text() == OPERATOR
    assert all('docker-compose.marketplace.yml' in f and 'docker-compose.custom.yml' in f
               for f in box.labels.values())


def test_hls_only_drift_gets_the_media_heal_not_a_recreate(box):
    box.labels = {n: f'{box.ct}/docker-compose.yml,{box.ct}/docker-compose.override.yml'
                  for n in box.labels}
    box.media_image, box.api_ca = PINNED_MEDIA, True
    box.upload = True
    assert box.request()['state'] == 'repairing'
    box.finish()
    assert box.ups() == [] and box.hls is True and box.uploads() == []
    assert box.record()['last']['result'] == 'repaired'
    assert box.mails == []
    assert 're-applied the HLS profile to cloudtak-media' in box.guard_log[0][1]


def test_clean_box_is_ok_and_does_nothing(box):
    box.labels = {n: f'{box.ct}/docker-compose.yml,{box.ct}/docker-compose.override.yml'
                  for n in box.labels}
    box.hls = True
    box.upload = True
    assert box.request()['state'] == 'ok'
    assert box.threads == [] and box.ups() == [] and box.record() == {}


# ── console: only the tileset upload rule is gone (ops #502) ─────────────────

def _converged(box):
    """Everything infra-TAK owns is in place: the state after a console restart."""
    box.labels = {n: f'{box.ct}/docker-compose.yml,{box.ct}/docker-compose.override.yml'
                  for n in box.labels}
    box.media_image, box.api_ca, box.hls, box.upload = PINNED_MEDIA, True, True, True


def test_upload_rule_gone_alone_is_drift_and_gets_only_the_upload_heal(box):
    # A TAK Portal plugin install/update recreates the api; its nginx.conf comes back without the
    # 25G rule (test12, v10.3.6 T&E: 413 on a 6 GiB upload until a console restart). Nothing else
    # drifts here, so before ops #502 this answered "ok" and the rule stayed gone.
    _converged(box)
    box.upload = False
    assert box.request()['state'] == 'repairing'
    box.finish()
    assert box.ups() == [] and box.threads == []            # no recreate, no media restart
    assert [c[0] for c, _ in box.calls if c[0] in ('HEAL', 'UPLOAD')] == ['UPLOAD']
    assert box.upload is True
    assert box.record()['last']['result'] == 'repaired'
    assert box.mails == []
    assert 'tileset upload limit missing' in box.guard_log[0][1]
    assert "re-applied the 25G tileset upload limit" in box.guard_log[0][1]
    assert box.request()['state'] == 'ok'                   # and the next check is clean


def test_upload_rule_gone_with_the_hls_profile_gets_both_heals(box):
    _converged(box)
    box.hls = box.upload = False
    assert box.request()['state'] == 'repairing'
    box.finish()
    assert box.ups() == [] and box.hls is True and box.upload is True
    assert box.record()['last']['result'] == 'repaired'


def test_a_stock_or_unreadable_nginx_conf_is_not_drift(box):
    # nginx.conf.js has not written the real config yet (or the exec failed): never counted.
    _converged(box)
    box.upload = 'NOCONF'
    assert box.request()['state'] == 'ok'
    assert box.threads == [] and box.uploads() == [] and box.record() == {}


def test_upload_heal_that_does_not_confirm_is_a_failure(box):
    _converged(box)
    box.upload = False
    box.upload_heal_ok = False
    box.request()
    box.finish()
    last = box.record()['last']
    assert last['result'] == 'failed' and 'upload limit did not re-apply' in last['detail']
    assert box.guard_log == []                               # no "repaired" line for a failure


# ── console: a TAK Portal install still running → wait ───────────────────────

def test_waits_while_takportal_is_still_building(box):
    box.procs.append(TAKPORTAL_BUILD)
    r = box.request()
    assert r['state'] == 'waiting' and 'compose/build run is still going' in r['detail']
    assert box.threads == [] and box.record() == {}          # not counted against the limit


def test_waits_for_the_api_to_settle_after_takportal_recreates_it(box):
    box.api_started = time.time() - 20
    r = box.request()
    assert r['state'] == 'waiting' and 'started' in r['detail']
    box.api_started = time.time() - 600
    assert box.request()['state'] == 'repairing'


def test_waits_while_the_console_itself_is_busy(box):
    box.busy = 'cloudtak_update_status running'
    assert box.request()['state'] == 'waiting'


def test_busy_matcher():
    ns = {'re': re}
    exec(_assign('_CLOUDTAK_COMPOSE_BUSY_RE'), ns)
    rx = ns['_CLOUDTAK_COMPOSE_BUSY_RE']
    for hit in (TAKPORTAL_BUILD,
                'docker compose --progress=plain -f docker-compose.yml -f docker-compose.marketplace.yml up -d --force-recreate api',
                'sudo -n docker compose up -d', 'docker-compose pull', 'docker build -t x .',
                'docker buildx build .', '/usr/libexec/docker/cli-plugins/docker-compose compose up -d'):
        assert rx.search(hit), hit
    for miss in ("docker compose -f docker-compose.yml ps api --format '{{.State}}'",
                 'docker image prune -f', 'docker compose logs --tail 50', 'sleep 30',
                 '/usr/bin/python3 broker'):
        assert not rx.search(miss), miss


# ── console: rate limit → fall back ──────────────────────────────────────────

def test_rate_limit_falls_back_to_the_alarm(box):
    for _ in range(3):
        assert box.request()['state'] == 'repairing'
        box.finish()
        box.takportal_recreate()                          # TAK Portal does it again
        box.api_started = time.time() - 600
    r = box.request()
    assert r['state'] == 'rate_limited' and '3 automatic repairs in the last hour' in r['detail']
    assert len(box.ups()) == 3 and box.threads == []


def test_old_attempts_age_out_of_the_limit(box):
    (box.home / '.config' / 'cloudtak-autorepair.json').write_text(json.dumps(
        {'attempts': [time.time() - 3700] * 3}))
    assert box.request()['state'] == 'repairing'
    assert len(box.record()['attempts']) == 1


# ── console: repair failed → fall back ───────────────────────────────────────

def test_failed_recreate_falls_back_and_stays_pending_for_a_console_restart(box):
    box.up_rc = 1
    assert box.request()['state'] == 'repairing'
    box.finish()
    rec = box.record()['last']
    assert rec['result'] == 'failed' and 'force-recreate failed' in rec['detail']
    assert box.mails == [] and box.guard_log == []         # no "repaired" note
    assert box.pending()                                   # the next console start redoes it
    r = box.request()
    assert r['state'] == 'failed' and 'automatic repair failed' in r['detail']
    assert len(box.ups()) == 1                             # not retried straight away


def test_heal_that_does_not_confirm_is_a_failure(box):
    box.heal_ok = False
    box.request()
    box.finish()
    assert box.record()['last']['result'] == 'failed'
    assert box.request()['state'] == 'failed' and box.mails == []


def test_compromised_stack_is_never_brought_back(box):
    (box.ct / 'COMPROMISE-DETECTED.txt').write_text('x')
    r = box.request()
    assert r['state'] == 'failed' and 'compromise' in r['detail']
    assert box.threads == [] and box.ups() == []


# ── the endpoint ─────────────────────────────────────────────────────────────

def _route(remote_addr, headers=None):
    ns = {'request': types.SimpleNamespace(remote_addr=remote_addr, headers=headers or {}),
          'jsonify': lambda d: d, '_cloudtak_autorepair_request': lambda: {'state': 'ok'}}
    src = _fn('guarddog_cloudtak_repair')
    src = src[src.index('def '):]
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns['guarddog_cloudtak_repair']()


def test_endpoint_is_loopback_only_and_refuses_caddy_proxied_requests():
    assert _route('127.0.0.1') == {'state': 'ok'}
    assert _route('::1') == {'state': 'ok'}
    assert _route('10.0.0.5')[1] == 403
    assert _route('127.0.0.1', {'X-Forwarded-For': '203.0.113.9'})[1] == 403
    assert "@app.route('/api/guarddog/cloudtak-repair', methods=['POST'])" in APP


def test_endpoint_is_exempt_from_the_browser_csrf_check():
    # Guard Dog's curl sends no Origin/Referer; without the exemption every request got
    # "CSRF validation failed" (found in the box test) and the repair never ran.
    i = APP.index("# CSRF baseline for state-changing API calls")
    block = APP[i:APP.index('_same_origin_ok()', i)]
    assert "'/api/guarddog/cloudtak-repair'" in block


# ── Guard Dog: tak-cloudtak-watch.sh ─────────────────────────────────────────

PROFILE = 'hlsVariant: mpegts\nhlsSegmentCount: 3\nhlsSegmentDuration: 500ms\nhlsPartDuration: 200ms\n'
STOCK = 'hlsVariant: fmp4\nhlsSegmentCount: 7\nhlsSegmentDuration: 1s\n'
# ops #502: the api container's /etc/nginx/nginx.conf as nginx.conf.js writes it, with and without
# infra-TAK's rule, and the stock file that is there for a moment at container start
NGINX_NO_RULE = 'http {\n  server {\n    location ~ ^/api(?:/(.*))?$ {\n      proxy_pass http://127.0.0.1:5001;\n    }\n  }\n}\n'
NGINX_WITH_RULE = NGINX_NO_RULE.replace('    location ~', '    location = /api/server/tileset {\n      client_max_body_size 25G;\n    }\n    location ~')
NGINX_STOCK = 'user nginx;\nhttp {\n  server {\n    location / {\n    }\n  }\n}\n'


@pytest.fixture
def gd(tmp_path):
    calls = tmp_path / 'calls.log'
    stubs = tmp_path / 'bin'
    stubs.mkdir()
    ct = tmp_path / 'CloudTAK'
    ct.mkdir()
    (ct / 'docker-compose.override.yml').write_text('# override\n')
    g = tmp_path / 'gd'
    g.mkdir()
    state, logs, proc = tmp_path / 'state', tmp_path / 'logs', tmp_path / 'proc'
    proc.mkdir()
    (proc / 'uptime').write_text('99999.00 1.00\n')
    (g / '_gd-tak-lib.sh').write_text('gd_find_stack_dir() { echo "%s"; }\n' % ct)
    alert = g / 'send-alert-email.sh'
    alert.write_text('#!/bin/sh\necho "alert $1" >> %s\ncat >> %s\n' % (calls, tmp_path / 'body.txt'))
    alert.chmod(0o755)
    (stubs / 'docker').write_text(
        '#!/bin/sh\necho "docker $*" >> %(calls)s\n'
        'case "$1" in\n'
        '  inspect) case "$*" in *com.docker.compose.project*) echo cloudtak ;; esac; exit 0 ;;\n'
        '  exec) case "$*" in *cloudtak-api-1*) cat %(nginx)s ;; *) cat %(yml)s ;; esac; exit 0 ;;\n'
        '  ps) case "$*" in *label=*) cat %(labels)s ;; *) echo "Up 3 hours" ;; esac ;;\n'
        'esac\nexit 0\n' % {'calls': calls, 'yml': tmp_path / 'media.yml', 'labels': tmp_path / 'labels',
                                'nginx': tmp_path / 'nginx.conf'})
    (stubs / 'docker').chmod(0o755)
    # curl: answer from $tmp/console (empty file = no answer, like a console that is down)
    (stubs / 'curl').write_text(
        '#!/bin/sh\necho "curl $*" >> %(calls)s\n'
        '[ -s %(resp)s ] || exit 7\ncat %(resp)s\n' % {'calls': calls, 'resp': tmp_path / 'console'})
    (stubs / 'curl').chmod(0o755)
    script = (WATCH.replace('/opt/tak-guarddog/', str(g) + '/')
                   .replace('/var/lib/takguard', str(state))
                   .replace('/var/log/takguard', str(logs))
                   .replace('/proc/', str(proc) + '/')
                   .replace('/tmp/', str(tmp_path) + '/'))
    sp = tmp_path / 'watch.sh'
    sp.write_text(script)
    clean = f'{ct}/docker-compose.yml,{ct}/docker-compose.override.yml'
    takportal = f'{ct}/docker-compose.yml,{ct}/docker-compose.marketplace.yml'

    def tick(yml=STOCK, labels=None, console=None, nginx=NGINX_WITH_RULE):
        (tmp_path / 'media.yml').write_text(yml)
        (tmp_path / 'nginx.conf').write_text(nginx)
        rows = labels if labels is not None else {'cloudtak-api-1': takportal, 'cloudtak-media-1': takportal}
        (tmp_path / 'labels').write_text(''.join(f'{n}|{f}\n' for n, f in rows.items()))
        (tmp_path / 'console').write_text(json.dumps(console) if console else '')
        if calls.exists():
            calls.unlink()
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs}
        r = subprocess.run(['bash', str(sp)], capture_output=True, text=True, env=env, timeout=60)
        assert r.returncode == 0, r.stderr
        return calls.read_text() if calls.exists() else ''

    tick.log = lambda: (logs / 'restarts.log').read_text() if (logs / 'restarts.log').exists() else ''
    tick.body = lambda: (tmp_path / 'body.txt').read_text() if (tmp_path / 'body.txt').exists() else ''
    tick.state, tick.clean, tick.takportal = state, clean, takportal
    return tick


def _alerts(calls):
    return [l for l in calls.splitlines() if l.startswith('alert ')]


def _repair_calls(calls):
    return [l for l in calls.splitlines() if l.startswith('curl ') and 'cloudtak-repair' in l]


def test_gd_first_check_waits_and_never_calls_the_console(gd):
    calls = gd(console={'state': 'repairing'})
    assert _alerts(calls) == [] and _repair_calls(calls) == []
    assert 'created without' in gd.log()


def test_gd_second_check_asks_the_console_and_holds_the_alarm_while_it_repairs(gd):
    gd()
    calls = gd(console={'state': 'repairing', 'detail': 'created without ...'})
    assert len(_repair_calls(calls)) == 1 and _alerts(calls) == []
    assert 'auto-repair: repairing' in gd.log()
    calls = gd(console={'state': 'waiting', 'detail': 'a compose/build run is still going'})
    assert _alerts(calls) == []


def test_gd_repaired_stack_clears_without_any_alarm(gd):
    gd()
    gd(console={'state': 'repairing'})
    calls = gd(yml=PROFILE, labels={'cloudtak-api-1': gd.clean, 'cloudtak-media-1': gd.clean})
    assert _alerts(calls) == [] and _repair_calls(calls) == []
    assert not (gd.state / 'cloudtak_media_drift_pending').exists()


def test_gd_override_drift_alone_is_drift(gd):
    # HLS fine, but the api was recreated by TAK Portal without our override (no console CA).
    gd(yml=PROFILE, labels={'cloudtak-api-1': gd.takportal, 'cloudtak-media-1': gd.clean})
    calls = gd(yml=PROFILE, labels={'cloudtak-api-1': gd.takportal, 'cloudtak-media-1': gd.clean},
               console={'state': 'repairing'})
    assert len(_repair_calls(calls)) == 1
    assert 'created without' in gd.log() and 'cloudtak-api-1' in gd.log() and 'MISSING' not in gd.log()


@pytest.mark.parametrize('state', ['failed', 'rate_limited'])
def test_gd_falls_back_to_the_alarm_when_the_repair_cannot_fix_it(gd, state):
    gd()
    calls = gd(console={'state': state, 'detail': f'{state} detail'})
    alerts = _alerts(calls)
    assert len(alerts) == 1 and alerts[0].startswith('alert Guard Dog: CloudTAK video config drift on ')
    assert f'Automatic repair: {state} — {state} detail' in gd.body()
    assert 'created without' in gd.body()
    assert _alerts(gd(console={'state': state})) == []      # once per episode


def test_gd_console_down_still_alarms_like_before(gd):
    gd()
    alerts = _alerts(gd())                                  # no console answer
    assert len(alerts) == 1 and 'Automatic repair: unreachable' in gd.body()


def test_gd_waiting_too_long_alarms(gd):
    gd()
    (gd.state / 'cloudtak_media_drift_pending').write_text(str(int(time.time()) - 1900))
    alerts = _alerts(gd(console={'state': 'waiting', 'detail': 'cloudtak-api-1 started 5s ago'}))
    assert len(alerts) == 1 and 'not fixed after 31 min' in gd.body()


def test_gd_settings_drift_subject_when_hls_is_fine(gd):
    labels = {'cloudtak-api-1': gd.takportal, 'cloudtak-media-1': gd.clean}
    gd(yml=PROFILE, labels=labels)
    alerts = _alerts(gd(yml=PROFILE, labels=labels, console={'state': 'failed'}))
    assert len(alerts) == 1 and alerts[0].startswith('alert Guard Dog: CloudTAK settings drift on ')


def test_gd_without_an_override_file_nothing_is_flagged(gd, tmp_path):
    (tmp_path / 'CloudTAK' / 'docker-compose.override.yml').unlink()
    gd(yml=PROFILE)
    calls = gd(yml=PROFILE)
    assert _alerts(calls) == [] and _repair_calls(calls) == [] and 'drift' not in gd.log()


# ── Guard Dog: the tileset upload rule (ops #502) ────────────────────────────

def test_gd_upload_rule_gone_alone_is_drift(gd):
    # HLS fine, the override is loaded, only the api's nginx.conf lost the 25G rule.
    labels = {'cloudtak-api-1': gd.clean, 'cloudtak-media-1': gd.clean}
    calls = gd(yml=PROFILE, labels=labels, nginx=NGINX_NO_RULE)
    assert _alerts(calls) == [] and _repair_calls(calls) == []        # first sight: wait a check
    assert 'tileset upload limit' in gd.log() and 'MISSING' not in gd.log()
    calls = gd(yml=PROFILE, labels=labels, nginx=NGINX_NO_RULE, console={'state': 'repairing'})
    assert len(_repair_calls(calls)) == 1 and _alerts(calls) == []


def test_gd_upload_rule_that_cannot_be_put_back_alarms_with_the_settings_subject(gd):
    labels = {'cloudtak-api-1': gd.clean, 'cloudtak-media-1': gd.clean}
    gd(yml=PROFILE, labels=labels, nginx=NGINX_NO_RULE)
    alerts = _alerts(gd(yml=PROFILE, labels=labels, nginx=NGINX_NO_RULE, console={'state': 'failed'}))
    assert len(alerts) == 1 and alerts[0].startswith('alert Guard Dog: CloudTAK settings drift on ')
    assert 'large-upload (tileset) limit' in gd.body() and 'location = /api/server/tileset' in gd.body()


def test_gd_repaired_upload_rule_clears_without_any_alarm(gd):
    labels = {'cloudtak-api-1': gd.clean, 'cloudtak-media-1': gd.clean}
    gd(yml=PROFILE, labels=labels, nginx=NGINX_NO_RULE)
    gd(yml=PROFILE, labels=labels, nginx=NGINX_NO_RULE, console={'state': 'repairing'})
    calls = gd(yml=PROFILE, labels=labels)                            # the rule is back
    assert _alerts(calls) == [] and _repair_calls(calls) == []
    assert not (gd.state / 'cloudtak_media_drift_pending').exists()


def test_gd_stock_nginx_conf_is_not_drift_and_does_not_clear_an_open_episode(gd):
    labels = {'cloudtak-api-1': gd.clean, 'cloudtak-media-1': gd.clean}
    calls = gd(yml=PROFILE, labels=labels, nginx=NGINX_STOCK)         # container just started
    assert _alerts(calls) == [] and (not (gd.state / 'cloudtak_media_drift_pending').exists())
    gd(yml=PROFILE, labels=labels, nginx=NGINX_NO_RULE)               # a real episode opens
    assert (gd.state / 'cloudtak_media_drift_pending').exists()
    gd(yml=PROFILE, labels=labels, nginx=NGINX_STOCK)                 # api restarting: unknown
    assert (gd.state / 'cloudtak_media_drift_pending').exists()       # neither starts nor clears
    assert 'upload limit UNKNOWN' in gd.log()
