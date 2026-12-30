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
"""Restore from a plain pg_dump file, the console side (ops #2961).

The pure helper is tested in tests/test_dbfile_restore_ops2961.py. Here the routes and the job
of app.py are cut out with `ast` and run with stand-ins (pattern of
tests/test_guarddog_maintenance_console_ops2276.py), because app.py cannot be imported in a test.
"""

import ast
import copy
import hashlib
import io
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import types
from datetime import datetime

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app_ns  # noqa: E402  (tests/app_ns.py, the shared loader)
from modules import dbfile_restore as dbf  # noqa: E402
from modules import guarddog_maintenance as gdm  # noqa: E402

APP = (ROOT / 'app.py').read_text()
TREE = ast.parse(APP)


def _func(name):
    for n in ast.walk(TREE):
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return n
    raise AssertionError(f'{name} not found')


def _src(name, strip_decorators=False):
    node = _func(name)
    if strip_decorators:
        node = copy.deepcopy(node)
        node.decorator_list = []
    return ast.unparse(node)


def _load(ns, *names):
    """Cut the named functions out of app.py with the shared loader (tests/app_ns.py, ops #2816):
    every other app.py name is found by name, and a stub already in `ns` wins."""
    app_ns.load(*names, ns=ns)


# ── what the code looks like ─────────────────────────────────────────────────

ROUTES = {
    'takserver_dbfile_ticket_api': ('/api/takserver/dbfile/ticket', 'POST'),
    'takserver_dbfile_upload_api': ('/api/takserver/dbfile/upload', 'POST'),
    'takserver_dbfile_restore_api': ('/api/takserver/dbfile/restore', 'POST'),
    'takserver_dbfile_status_api': ('/api/takserver/dbfile/status', 'GET'),
    'takserver_dbfile_discard_api': ('/api/takserver/dbfile/discard', 'POST'),
}


@pytest.mark.parametrize('fn', sorted(ROUTES))
def test_every_route_needs_a_login_and_lives_under_api(fn):
    node = _func(fn)
    decos = [ast.unparse(d) for d in node.decorator_list]
    assert 'login_required' in decos, fn
    path, method = ROUTES[fn]
    route = [d for d in decos if d.startswith('app.route(')]
    assert len(route) == 1 and repr(path) in route[0], decos
    if method == 'POST':
        assert "'POST'" in route[0]
    else:
        assert 'POST' not in route[0]          # a read route that changes nothing
    assert path.startswith('/api/')            # the same-origin (CSRF) check covers /api/ POSTs


def test_the_console_runs_with_one_worker_because_tickets_live_in_memory():
    texts = [APP, (ROOT / 'start.sh').read_text()]
    seen = []
    for t in texts:
        seen += re.findall(r'--workers[ =]+(\S+)', t)
    assert seen, 'no gunicorn --workers found'
    assert set(seen) == {'1'}, seen


def test_the_ticket_route_rate_limits_before_it_asks_for_the_password():
    src = _src('takserver_dbfile_ticket_api')
    assert src.index('_is_rate_limited') < src.index('_require_admin_password')
    assert src.index('_require_admin_password') < src.index('_DBF_TICKETS.issue')


def test_the_upload_route_uses_up_the_ticket_before_it_reads_the_body():
    src = _src('takserver_dbfile_upload_api')
    assert src.index('_DBF_TICKETS.take') < src.index('request.content_length') < src.index('_dbf_receive(')


def test_the_job_always_starts_tak_again_in_a_finally_block():
    fn = _func('_dbfile_restore_steps')
    finals = [n for n in ast.walk(fn) if isinstance(n, ast.Try) and n.finalbody]
    assert any('_dbf_start_tak' in ast.unparse(n.finalbody) for n in finals)


def test_nothing_in_the_new_code_runs_a_shell_with_file_content():
    for name in ('_dbf_receive', 'takserver_dbfile_upload_api', '_dbfile_restore_steps',
                 'takserver_dbfile_restore_api', '_dbf_target'):
        src = _src(name)
        assert 'shell=True' not in src, name
        assert 'os.system' not in src and 'eval(' not in src, name


# ── the upload route ─────────────────────────────────────────────────────────

class _Resp:
    def __init__(self, data):
        self.data = data
        self.status_code = 200
        self.headers = {}


class _Stream:
    def __init__(self, data):
        self.buf = io.BytesIO(data)
        self.reads = 0

    def read(self, n):
        self.reads += 1
        return self.buf.read(n)


class _Req:
    def __init__(self, body=b'', headers=None, length='auto', mimetype='application/octet-stream'):
        self.stream = _Stream(body)
        self.headers = dict(headers or {})
        self.content_length = len(body) if length == 'auto' else length
        self.mimetype = mimetype
        self.environ = {}


GOOD_DUMP = (b"SET statement_timeout = 0;\n"
             b"COPY public.widget (id, name) FROM stdin;\n1\talpha\n2\tbeta\n\\.\n"
             b"SELECT pg_catalog.setval('public.widget_id_seq', 2, true);\n")


class _Upload:
    def __init__(self, tmp_path, busy='', target=(True, '', {}, 'psql')):
        self.audits = []
        self.session = {'dbfile_nonce': 'n' * 32}
        self.tickets = dbf.Registry(dbf.TICKET_TTL)
        self.ns = {
            'os': __import__('os'), 'shutil': shutil, 'hashlib': hashlib, 'secrets': secrets, 'time': time,
            're': re, 'threading': threading, '_dbf': dbf, 'jsonify': _Resp, 'session': self.session,
            '_DBF_BASE': str(tmp_path / 'work'), '_DBF_TICKETS': self.tickets, '_dbf_lock': threading.Lock(),
            '_dbf_staged': {}, '_DBF_MIN_RATE': 64 * 1024,
            '_dbf_who': lambda: {'user': 'admin', 'ip': '203.0.113.9'},
            '_dbf_audit': lambda ev, who, **kw: self.audits.append((ev, kw)),
            '_dbf_busy': lambda: busy, '_dbf_target': lambda install=False: target,
            'print': lambda *a, **k: None,
        }
        # the error class is the one app.py defines, so the function raises what the route catches
        _load(self.ns, '_DbfError', '_dbf_fail', '_dbf_free', '_dbf_sha_file', '_dbf_drop_staged', '_dbf_receive',
              'takserver_dbfile_upload_api')

    def call(self, req, ticket='auto'):
        if ticket == 'auto':
            ticket = self.tickets.issue(nonce=self.session['dbfile_nonce'], user='admin')
        if ticket is not None:
            req.headers['X-Dbfile-Ticket'] = ticket
        self.ns['request'] = type('R', (), {
            'headers': types.SimpleNamespace(get=lambda k, d=None: req.headers.get(k, d)),
            'content_length': req.content_length, 'mimetype': req.mimetype,
            'stream': req.stream, 'environ': req.environ})()
        out = self.ns['takserver_dbfile_upload_api']()
        return out, ticket


def _status(resp):
    return resp.status_code


def test_upload_without_a_ticket_is_refused_and_the_body_is_not_read(tmp_path):
    u = _Upload(tmp_path)
    req = _Req(GOOD_DUMP)
    resp, _ = u.call(req, ticket=None)
    assert _status(resp) == 403 and resp.headers.get('Connection') == 'close'
    assert req.stream.reads == 0


def test_a_ticket_works_once(tmp_path):
    u = _Upload(tmp_path)
    resp, tok = u.call(_Req(GOOD_DUMP))
    assert resp.status_code == 200 and resp.data['ok'] is True
    resp2, _ = u.call(_Req(GOOD_DUMP), ticket=tok)
    assert resp2.status_code == 403


def test_a_ticket_of_another_session_is_refused(tmp_path):
    u = _Upload(tmp_path)
    tok = u.tickets.issue(nonce='f' * 32, user='admin')
    resp, _ = u.call(_Req(GOOD_DUMP), ticket=tok)
    assert resp.status_code == 403


@pytest.mark.parametrize('kw,code', [
    ({'headers': {'Transfer-Encoding': 'chunked'}}, 411),
    ({'length': None}, 411),
    ({'length': 0}, 411),
    ({'length': dbf.MAX_FILE + 1}, 413),
    ({'mimetype': 'multipart/form-data'}, 415),
])
def test_bad_upload_headers_get_the_right_status_and_the_body_is_not_read(tmp_path, kw, code):
    u = _Upload(tmp_path)
    req = _Req(GOOD_DUMP, **kw)
    resp, _ = u.call(req)
    assert resp.status_code == code and resp.headers.get('Connection') == 'close'
    assert req.stream.reads == 0
    assert u.ns['_dbf_staged'] == {}


def test_a_good_file_is_scanned_and_staged_and_the_raw_file_is_gone(tmp_path):
    u = _Upload(tmp_path)
    resp, _ = u.call(_Req(GOOD_DUMP))
    assert resp.status_code == 200
    d = resp.data
    assert d['summary']['rows'] == 2 and d['summary']['tables'] == [{'name': 'public.widget', 'rows': 2}]
    assert d['sha'] == hashlib.sha256(GOOD_DUMP).hexdigest()[:12]
    st = u.ns['_dbf_staged']
    assert st['stage_id'] == d['stage_id'] and st['user'] == 'admin' and st['size'] == len(GOOD_DUMP)
    names = sorted(p.name for p in pathlib.Path(st['dir']).iterdir())
    assert 'upload.sql' not in names and any(n.startswith('d') and n.endswith('.tsv') for n in names)
    assert set(st['hashes']) == {t['file'] for t in st['plan'].tables}
    assert u.audits[-1][0] == 'tak_dbfile_upload'
    assert 'alpha' not in repr(u.audits)                 # content never goes to the audit log


def test_a_file_with_insert_lines_is_refused_and_nothing_stays_on_disk(tmp_path):
    u = _Upload(tmp_path)
    resp, _ = u.call(_Req(b"INSERT INTO public.widget VALUES (1, 'x');\n"))
    assert resp.status_code == 400
    assert u.ns['_dbf_staged'] == {}
    assert list(pathlib.Path(u.ns['_DBF_BASE']).iterdir()) == []
    assert u.audits[-1][0] == 'tak_dbfile_restore_refused'


def test_a_short_body_is_refused_and_cleaned_up(tmp_path):
    u = _Upload(tmp_path)
    req = _Req(GOOD_DUMP, length=len(GOOD_DUMP) + 50)
    resp, _ = u.call(req)
    assert resp.status_code == 400
    assert list(pathlib.Path(u.ns['_DBF_BASE']).iterdir()) == []


def test_upload_is_refused_while_another_job_runs(tmp_path):
    u = _Upload(tmp_path, busy='A rollback is running. Wait until it ends.')
    req = _Req(GOOD_DUMP)
    resp, _ = u.call(req)
    assert resp.status_code == 409 and req.stream.reads == 0


def test_upload_is_refused_when_this_box_cannot_restore(tmp_path):
    u = _Upload(tmp_path, target=(False, 'TAK Server runs in Docker on this box.', None, ''))
    resp, _ = u.call(_Req(GOOD_DUMP))
    assert resp.status_code == 409


def test_a_second_upload_at_the_same_time_is_refused(tmp_path):
    u = _Upload(tmp_path)
    u.ns['_dbf_lock'].acquire()
    resp, _ = u.call(_Req(GOOD_DUMP))
    assert resp.status_code == 409


def test_a_new_upload_replaces_the_old_staged_folder(tmp_path):
    u = _Upload(tmp_path)
    u.call(_Req(GOOD_DUMP))
    first = u.ns['_dbf_staged']['dir']
    u.call(_Req(GOOD_DUMP))
    second = u.ns['_dbf_staged']['dir']
    assert first != second and not pathlib.Path(first).exists() and pathlib.Path(second).is_dir()


def test_not_enough_disk_space_is_refused_before_the_body_is_read(tmp_path):
    u = _Upload(tmp_path)
    u.ns['_dbf_free'] = lambda p: 1000
    req = _Req(GOOD_DUMP)
    resp, _ = u.call(req)
    assert resp.status_code == 507 and req.stream.reads == 0


# ── the restore route ────────────────────────────────────────────────────────

class _SyncThread:
    def __init__(self, target=None, daemon=None):
        self.target = target

    def start(self):
        self.target()


def _restore_ns(steps_result, staged):
    ns = {
        'hmac': __import__('hmac'), 'time': time, 'datetime': datetime, 'jsonify': _Resp,
        '_dbf': dbf, 'session': {'dbfile_nonce': 'n' * 32}, 'print': lambda *a, **k: None,
        '_dbf_lock': threading.Lock(), '_dbf_staged': dict(staged), '_dbfile_log': [],
        '_dbfile_status': {'running': False, 'complete': False, 'error': False, 'outcome': '', 'message': ''},
        '_dbf_who': lambda: {'user': 'admin', 'ip': '203.0.113.9'}, '_dbf_busy': lambda: '',
        'threading': types.SimpleNamespace(Thread=_SyncThread, Lock=threading.Lock),
        'audits': [], 'body': {},
    }
    ns['_dbf_audit'] = lambda ev, who, **kw: ns['audits'].append((ev, kw))
    ns['_dbfile_restore_steps'] = lambda st, who, plog: steps_result
    ns['request'] = types.SimpleNamespace(get_json=lambda silent=False: ns['body'])

    def drop():
        ns['_dbf_staged'].clear()
    ns['_dbf_drop_staged'] = drop
    _load(ns, 'takserver_dbfile_restore_api')
    return ns


STAGE = {'stage_id': 'a' * 32, 'nonce': 'n' * 32, 'user': 'admin', 'at': time.time(), 'sha': 'abc', 'size': 5}


def _call_restore(ns):
    out = ns['takserver_dbfile_restore_api']()
    return out if isinstance(out, tuple) else (out, 200)


def test_restore_needs_the_typed_word():
    ns = _restore_ns(('restored', 'ok'), STAGE)
    for w in (None, '', 'restore', 'RESTORE '):
        ns['body'] = {'stage_id': 'a' * 32, 'confirm': w}
        resp, code = _call_restore(ns)
        assert code == 400
    assert ns['_dbfile_status']['running'] is False


def test_restore_refuses_a_wrong_stage_id_or_session_or_an_old_stage():
    for patch in ({'stage_id': 'b' * 32}, {'nonce': 'x' * 32}, {'user': 'someone'}, {'at': time.time() - 99999}):
        ns = _restore_ns(('restored', 'ok'), dict(STAGE, **patch) if 'stage_id' not in patch else STAGE)
        ns['body'] = {'stage_id': patch.get('stage_id', 'a' * 32), 'confirm': 'RESTORE'}
        resp, code = _call_restore(ns)
        assert code == 409, patch
        assert ns['_dbfile_status']['running'] is False and ns['audits'] == []


def test_restore_runs_the_job_records_the_outcome_and_drops_the_staged_file():
    ns = _restore_ns(('restored', 'The data from the file is restored.'), STAGE)
    ns['body'] = {'stage_id': 'a' * 32, 'confirm': 'RESTORE'}
    resp, code = _call_restore(ns)
    assert code == 200
    assert ns['_dbfile_status'] == {'running': False, 'complete': True, 'error': False, 'outcome': 'restored',
                                    'message': 'The data from the file is restored.'}
    assert ns['_dbf_staged'] == {}
    assert ns['audits'][-1][0] == 'tak_dbfile_restore_done'


@pytest.mark.parametrize('outcome', ['unchanged', 'unknown', 'refused', 'restored_tak_down'])
def test_every_other_outcome_is_an_error_and_audited_as_failed(outcome):
    ns = _restore_ns((outcome, 'text'), STAGE)
    ns['body'] = {'stage_id': 'a' * 32, 'confirm': 'RESTORE'}
    _call_restore(ns)
    st = ns['_dbfile_status']
    assert st['running'] is False and st['error'] is True and st['complete'] is False and st['outcome'] == outcome
    assert ns['audits'][-1][0] == 'tak_dbfile_restore_failed'


def test_a_job_that_crashes_is_reported_as_unknown_not_as_success():
    ns = _restore_ns(None, STAGE)

    def boom(st, who, plog):
        raise RuntimeError('x')
    ns['_dbfile_restore_steps'] = boom
    ns['body'] = {'stage_id': 'a' * 32, 'confirm': 'RESTORE'}
    _call_restore(ns)
    assert ns['_dbfile_status']['outcome'] == 'unknown' and ns['_dbfile_status']['running'] is False
    assert ns['_dbf_staged'] == {}


def test_restore_is_refused_while_another_job_runs():
    ns = _restore_ns(('restored', 'ok'), STAGE)
    ns['_dbf_busy'] = lambda: 'A snapshot is running. Wait until it ends.'
    ns['body'] = {'stage_id': 'a' * 32, 'confirm': 'RESTORE'}
    resp, code = _call_restore(ns)
    assert code == 409 and ns['_dbfile_status']['running'] is False


# ── the busy check ───────────────────────────────────────────────────────────

def _busy_ns(**kw):
    ns = {'_dbfile_status': {'running': False}, '_rollback_status': {'running': False},
          '_snapshot_status': {'running': False}, '_modules_running_jobs': lambda: frozenset()}
    ns.update(kw)
    _load(ns, '_dbf_busy')
    return ns


def test_busy_is_empty_when_nothing_runs():
    assert _busy_ns()['_dbf_busy']() == ''


@pytest.mark.parametrize('name', ['_dbfile_status', '_rollback_status', '_snapshot_status'])
def test_busy_names_each_running_job(name):
    ns = _busy_ns()
    ns[name] = {'running': True}
    assert ns['_dbf_busy']() != ''


def test_busy_counts_other_module_jobs_and_unknown_state_but_not_itself():
    assert _busy_ns(_modules_running_jobs=lambda: frozenset({'_dbfile_status'}))['_dbf_busy']() == ''
    assert 'tak_update_status' in _busy_ns(_modules_running_jobs=lambda: frozenset({'tak_update_status'}))['_dbf_busy']()
    assert _busy_ns(_modules_running_jobs=lambda: None)['_dbf_busy']() != ''


# ── the job ──────────────────────────────────────────────────────────────────

class _Job:
    """_dbfile_restore_steps with every outside call faked and logged."""

    def __init__(self, tmp_path, *, snapshot=(True, {'db_dump': True}), run=(0, 'XID=77\n', ''),
                 settle='committed', preflight_problems=(), stop_raises=None, start_ok=True,
                 guarddog=True, gd_active=None, psql_rc_pre=0, tak_stopped_ok=True, snap_free=10 ** 12):
        self.log, self.events, self.writes, self.saved = [], [], [], []
        job_dir = tmp_path / 'job'
        job_dir.mkdir()
        (job_dir / 'd0001.tsv').write_text('1\talpha\n')
        h = hashlib.sha256((job_dir / 'd0001.tsv').read_bytes()).hexdigest()
        plan = types.SimpleNamespace(tables=[{'rows': 1, 'file': 'd0001.tsv'}])
        self.stage = {'dir': str(job_dir), 'plan': plan, 'sha': 'abc', 'size': 100, 'hashes': {'d0001.tsv': h}}
        outer = self
        real_os = __import__('os')

        class _P:
            @staticmethod
            def exists(p):
                return guarddog if p == '/opt/tak-guarddog' else real_os.path.exists(p)

            def __getattr__(self, k):
                return getattr(real_os.path, k)

        class _OS:
            path = _P()

            def __getattr__(self, k):
                return getattr(real_os, k)

        def run_psql(psql, conn, tail, work_dir, timeout, app_name=None):
            outer.events.append(('psql', tail[0] + ' ' + tail[1] if tail[0] == '-tA' and len(tail) > 1 else tail))
            if tail[:2] == ['-tA', '-F']:
                return psql_rc_pre, 'x', ''
            return run

        fake_dbf = types.SimpleNamespace(**{k: v for k, v in vars(dbf).items()})
        fake_dbf.preflight_sql = lambda plan: 'SELECT 1'
        fake_dbf.parse_preflight = lambda plan, out: (list(preflight_problems), set(), 3, 1000)
        fake_dbf.space_needed = lambda a, b, c: 1
        fake_dbf.build_script = lambda plan, jd, seqs: 'BEGIN;\nCOMMIT;\n'
        fake_dbf.run_psql = run_psql
        fake_dbf.settle_state = lambda psql, conn, wd, xid, rc=None: (outer.events.append(('settle', xid)) or settle)

        def snap(label, plog=None):
            outer.events.append(('snapshot', label))
            return snapshot

        def stop(plog=None, timeout=90):
            outer.events.append(('stop',))
            if stop_raises:
                raise stop_raises

        def run_cmd(cmd, *a, **k):
            outer.events.append(('cmd', cmd if isinstance(cmd, str) else ' '.join(cmd)))
            return types.SimpleNamespace(returncode=0, stdout='', stderr='')

        def start_tak(plog):
            outer.events.append(('start-tak',))
            return start_ok

        def write(p, c, mode='w', perm=None, atomic=None):
            outer.writes.append(c)

        settings = {'tak_snapshots': [{'label': 'x'}]}

        def load_settings():
            settings['tak_snapshots'] = [{'label': l[1]} for l in [e for e in outer.events if e[0] == 'snapshot']]
            return settings

        self.ns = {
            'os': _OS(), 'time': time, 'datetime': datetime, 'hashlib': hashlib, '_dbf': fake_dbf, '_gdm': gdm,
            'subprocess': types.SimpleNamespace(run=run_cmd, TimeoutExpired=subprocess.TimeoutExpired),
            '_dbf_target': lambda install=False: (True, '', {'host': 'h'}, '/usr/bin/psql'),
            '_dbf_free': lambda p: snap_free, 'SNAPSHOT_DIR': '/opt/tak/snapshots',
            '_tak_db_topology': lambda: ('local', 'h', 5432), '_tak_snapshot': snap,
            '_guarddog_maintenance_active': lambda: gd_active, '_write_priv': write,
            '_tak_stop_and_reap': stop, '_dbf_tak_stopped': lambda: tak_stopped_ok,
            '_sudo_wrap': lambda c: ['sudo'] + c, '_dbf_start_tak': start_tak,
            '_dbf_audit': lambda ev, who, **kw: outer.events.append(('audit', ev)),
            'load_settings': load_settings, 'save_settings': lambda s: outer.saved.append(list(s['tak_snapshots'])),
            '_tak_prune_snapshots': lambda src, keep: outer.events.append(('prune', src, keep)),
        }
        _load(self.ns, '_dbf_sha_file', '_dbf_guarddog_write', '_dbfile_restore_steps')

    def go(self):
        return self.ns['_dbfile_restore_steps'](self.stage, {'user': 'admin', 'ip': '1.2.3.4'},
                                                lambda m: self.log.append(m))

    def kinds(self):
        return [e[0] if e[0] != 'audit' else e[1] for e in self.events]


def test_job_success_stops_loads_and_starts_tak_again(tmp_path):
    j = _Job(tmp_path)
    outcome, text = j.go()
    assert outcome == 'restored'
    k = j.kinds()
    assert k.index('snapshot') < k.index('stop') < k.index('tak_dbfile_restore_started') < k.index('start-tak')
    assert ('prune', 'pre-dbfile', 3) in j.events
    assert j.saved and j.saved[-1][0].get('source') == 'pre-dbfile'
    assert j.writes[0].strip().isdigit() and j.writes[-1] == '0\n'     # Guard Dog on, then off again


def test_job_does_not_touch_tak_without_a_verified_snapshot_dump(tmp_path):
    for snap in ((False, 'disk full'), (True, {'db_dump': False}), (True, {'db_dump': True, 'db_dump_verify_error': 'x'}),
                 (True, None)):
        j = _Job(tmp_path, snapshot=snap)
        outcome, text = j.go()
        assert outcome == 'refused' and 'snapshot' in text
        assert 'stop' not in j.kinds() and 'start-tak' not in j.kinds() and j.writes == []
        shutil.rmtree(tmp_path / 'job')


def test_job_refuses_on_a_preflight_problem_before_any_change(tmp_path):
    j = _Job(tmp_path, preflight_problems=('The TAK database user is a superuser.',))
    outcome, text = j.go()
    assert outcome == 'refused' and 'superuser' in text
    assert 'snapshot' not in j.kinds() and 'stop' not in j.kinds()


def test_job_refuses_when_there_is_no_room_for_the_safety_snapshot(tmp_path):
    j = _Job(tmp_path, snap_free=10)
    assert j.go()[0] == 'refused' and 'snapshot' not in j.kinds()


def test_job_refuses_when_a_data_file_changed_after_the_upload(tmp_path):
    j = _Job(tmp_path)
    (pathlib.Path(j.stage['dir']) / 'd0001.tsv').write_text('9\tevil\n')
    assert j.go()[0] == 'refused' and j.kinds() == [] and j.writes == []


def test_job_when_the_load_fails_and_the_database_is_unchanged_tak_comes_back(tmp_path):
    j = _Job(tmp_path, run=(3, 'XID=77\n', 'ERROR: boom'), settle='aborted')
    outcome, text = j.go()
    assert outcome == 'unchanged' and 'boom' in text
    assert 'start-tak' in j.kinds() and j.writes[-1] == '0\n'


def test_job_when_the_state_is_unknown_tak_stays_stopped_and_guard_dog_stays_off_duty(tmp_path):
    j = _Job(tmp_path, run=(124, 'XID=77\n', ''), settle='unknown')
    outcome, text = j.go()
    assert outcome == 'unknown'
    assert 'start-tak' not in j.kinds() and ('prune', 'pre-dbfile', 3) not in j.events
    assert 'txid_status(77)' in text and 'pre-dbfile-' in text
    assert j.writes[-1] != '0\n' and j.writes[-1].strip() == str(int(j.writes[-1])) and int(j.writes[-1]) > time.time()
    assert j.saved == []


def test_job_when_the_state_is_unknown_without_a_transaction_number_it_says_so(tmp_path):
    j = _Job(tmp_path, run=(137, '', ''), settle='unknown')
    outcome, text = j.go()
    assert outcome == 'unknown' and 'no transaction number' in text and 'start-tak' not in j.kinds()


def test_job_data_restored_but_tak_will_not_start_is_said_in_plain_words(tmp_path):
    j = _Job(tmp_path, start_ok=False)
    outcome, text = j.go()
    assert outcome == 'restored_tak_down' and 'did not start' in text


def test_job_a_stop_that_times_out_still_ends_with_a_start_and_changes_nothing(tmp_path):
    j = _Job(tmp_path, stop_raises=subprocess.TimeoutExpired('x', 180))
    outcome, text = j.go()
    assert outcome == 'unchanged' and 'start-tak' in j.kinds() and 'tak_dbfile_restore_started' not in j.kinds()


def test_job_a_server_that_does_not_stop_is_not_loaded(tmp_path, monkeypatch):
    j = _Job(tmp_path, tak_stopped_ok=False)
    clock = iter([0, 0, 61, 61, 61, 61])
    j.ns['time'] = types.SimpleNamespace(time=lambda: next(clock, 999), sleep=lambda s: None)
    outcome, text = j.go()
    assert outcome == 'unchanged' and 'did not stop' in text
    assert 'tak_dbfile_restore_started' not in j.kinds() and 'start-tak' in j.kinds()


def test_job_does_not_switch_guard_dog_off_when_the_admin_had_maintenance_on(tmp_path):
    j = _Job(tmp_path, gd_active=time.time() + 3600)
    assert j.go()[0] == 'restored'
    assert j.writes == []


def test_job_without_guard_dog_writes_no_maintenance_file(tmp_path):
    j = _Job(tmp_path, guarddog=False)
    assert j.go()[0] == 'restored' and j.writes == []


def test_the_script_is_built_by_the_console_and_run_with_f(tmp_path):
    j = _Job(tmp_path)
    j.go()
    loads = [e for e in j.events if e[0] == 'psql']
    assert loads[-1][1].startswith('-tA -f')
    assert (pathlib.Path(j.stage['dir']) / 'restore.sql').read_text() == 'BEGIN;\nCOMMIT;\n'
    assert oct((pathlib.Path(j.stage['dir']) / 'restore.sql').stat().st_mode & 0o777) == '0o600'


def test_discard_checks_for_a_running_restore_inside_the_lock():
    """A restore could start between the check and the delete (review of ops #2961)."""
    src = _src('takserver_dbfile_discard_api')
    assert src.index('with _dbf_lock') < src.index("_dbfile_status.get('running')") < src.index('_dbf_drop_staged()')


@pytest.mark.parametrize('container, expect', [(False, ['systemctl', 'start', 'takserver']), (True, ['docker', 'start', 'tak'])])
def test_start_tak_runs_a_command_list_without_a_shell(container, expect):
    calls = []

    def run(cmd, **kw):
        calls.append((cmd, kw))
        return types.SimpleNamespace(returncode=0)
    ns = {'subprocess': types.SimpleNamespace(run=run), 'shlex': __import__('shlex'), 'time': time,
          '_tak_systemctl': lambda a: ('docker start tak' if container else 'systemctl %s takserver' % a),
          '_tcp_accepts': lambda port: True}
    _load(ns, '_dbf_start_tak')
    assert ns['_dbf_start_tak'](lambda m: None) is True
    assert calls[0][0] == expect and not calls[0][1].get('shell')
