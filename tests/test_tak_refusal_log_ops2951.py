"""ops #2951: a refused TAK Server update or upload is in the Diagnostics report.

An operator of a two-server 5.7 box said the core package "would not go onto the server".
His report said "TAK Server updates recorded by this console: none" (section 7) and
"no failed or cut-off install, deploy or update is recorded on this box" (section 10).
Both were true. The update page and the upload route refuse with HTTP 400/409 BEFORE a
worker starts, and only a worker wrote a record. So the refusal text was on his screen
and nowhere else.

This file proves the fix: the two routes record every refusal (and every exception), and
sections 7 and 10 print the records. A success is not recorded. A broken log file or a
failed write never changes the answer of the route.

Red on the base (claude/dev-next before this change): the helpers do not exist, so the
fixtures fail to load them.
"""
import io
import json
import os
import pathlib
import re
import stat
import threading
import time

import pytest
import app_ns
from flask import Flask, jsonify, request
from functools import wraps

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

_HELPERS = ('_tak_refusals', '_tak_refusal_record', '_tak_refusal_of',
            '_tak_record_refusals', '_tak_refusal_lines')


@pytest.fixture
def ns(tmp_path):
    """The helpers come out of app.py through the shared loader (ops #2816), so a new helper call
    in app.py never breaks this file with NameError."""
    return app_ns.load(*_HELPERS, os=os, json=json, time=time, threading=threading, wraps=wraps,
                       request=request,
                       TAK_REFUSAL_LOG=str(tmp_path / 'takserver_refusals.json'),
                       _TAK_REFUSAL_KEEP=10, _TAK_REFUSAL_LOCK=threading.Lock())


@pytest.fixture
def client(ns):
    """A tiny Flask app with views written like the two real ones, under the real decorator."""
    app = Flask(__name__)
    app.config['MAX_CONTENT_LENGTH'] = 2000

    @app.route('/up', methods=['POST'])
    @ns['_tak_record_refusals']('upload')
    def up():
        files = request.files.getlist('files')
        if not files:
            return jsonify({'error': 'No files provided'}), 400
        if any(f.filename.endswith('.9.deb') for f in files):
            return jsonify({'error': 'TAK Server 5.9 is not supported yet'}), 400
        return jsonify({'success': True})

    @app.route('/upd', methods=['POST'])
    @ns['_tak_record_refusals']('update')
    def upd():
        what = request.get_json(silent=True) or {}
        if what.get('mode') == 'tuple409':
            return jsonify({'error': 'An update is already running'}), 409
        if what.get('mode') == 'boom':
            raise RuntimeError('worker setup blew up')
        if what.get('mode') == 'dict':
            return {'error': 'plain dict refusal'}, 400
        return jsonify({'success': True, 'message': 'Update started'})

    return app.test_client()


def _rows(ns):
    return json.loads(open(ns['TAK_REFUSAL_LOG']).read())


def test_a_refused_update_is_recorded_with_the_page_text_and_mode_600(ns, client):
    r = client.post('/upd', json={'mode': 'tuple409'})
    assert r.status_code == 409 and r.get_json()['error'] == 'An update is already running'  # answer unchanged
    rows = _rows(ns)
    assert len(rows) == 1
    assert rows[0]['stage'] == 'update' and rows[0]['code'] == 409
    assert rows[0]['message'] == 'An update is already running'
    assert stat.S_IMODE(os.stat(ns['TAK_REFUSAL_LOG']).st_mode) == 0o600


def test_a_refused_upload_is_recorded_with_the_file_names(ns, client):
    r = client.post('/up', data={'files': [(io.BytesIO(b'x'), 'takserver-core_5.9-RELEASE1.9.deb'),
                                             (io.BytesIO(b'y'), 'takserver-database_5.9.deb')]},
                    content_type='multipart/form-data')
    assert r.status_code == 400
    row = _rows(ns)[0]
    assert row['stage'] == 'upload' and row['code'] == 400
    assert row['files'] == ['takserver-core_5.9-RELEASE1.9.deb', 'takserver-database_5.9.deb']
    assert '5.9' in row['message']


def test_an_upload_too_large_for_the_console_is_recorded(ns, client):
    """HTTP 413 is raised inside the view when request.files is read. It is a likely way for a big
    core package to fail, and it leaves no worker record."""
    r = client.post('/up', data={'files': (io.BytesIO(b'z' * 5000), 'takserver-core_5.7-RELEASE43_all.deb')},
                    content_type='multipart/form-data')
    assert r.status_code == 413
    row = _rows(ns)[0]
    assert row['stage'] == 'upload' and row['code'] == 413


def test_an_exception_is_recorded_as_500_and_still_raised(ns, client):
    r = client.post('/upd', json={'mode': 'boom'})
    assert r.status_code == 500
    row = _rows(ns)[0]
    assert row['code'] == 500 and 'worker setup blew up' in row['message']


def test_a_dict_with_a_status_code_is_read_too(ns, client):
    assert client.post('/upd', json={'mode': 'dict'}).status_code == 400
    assert _rows(ns)[0]['message'] == 'plain dict refusal'


def test_a_success_is_not_recorded(ns, client):
    assert client.post('/upd', json={}).get_json()['success'] is True
    assert client.post('/up', data={'files': (io.BytesIO(b'x'), 'takserver-core_5.7-RELEASE43_all.deb')},
                       content_type='multipart/form-data').get_json()['success'] is True
    assert not os.path.exists(ns['TAK_REFUSAL_LOG'])


def test_only_the_last_ten_are_kept_newest_first(ns, client):
    for i in range(13):
        client.post('/up', data={'x': str(i)}, content_type='multipart/form-data')
    assert len(_rows(ns)) == 10
    assert ns['_tak_refusals']() == _rows(ns)


@pytest.mark.parametrize('content', ['', 'not json', '{"a": 1}', '[1, "x", null]'])
def test_an_empty_or_broken_log_file_reads_as_none(ns, content):
    open(ns['TAK_REFUSAL_LOG'], 'w').write(content)
    assert ns['_tak_refusals']() == []
    assert ns['_tak_refusal_lines']() == []


def test_a_write_failure_keeps_the_normal_answer(ns, client, tmp_path):
    ns['TAK_REFUSAL_LOG'] = str(tmp_path / 'no-such-dir' / 'x.json')
    r = client.post('/upd', json={'mode': 'tuple409'})
    assert r.status_code == 409 and r.get_json()['error'] == 'An update is already running'


# ── the report ──────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def diag(ns):
    ns.update({'upgrade_status': {'running': False}, 'tak58_status': {'running': False},
               '_tak_update_history': lambda: [],
               '_tak_is_container': lambda: False, '_mod_results_load': lambda: {},
               'deploy_status': {}, 'deploy_log': [], '_mod_log_tail': lambda log: [],
               'tak_updates': []})
    ns['_tak_update_history'] = lambda: ns['tak_updates']
    for f in ('_diag_tak_update_history', '_diag_section_failed_install'):
        ns[f] = app_ns.load(f, ns=ns)[f]
    return ns


def _refuse(ns):
    ns['_tak_refusal_record']('update', 400,
                              'Two-server update needs the core .deb and the database package',
                              None)
    ns['_tak_refusal_record']('upload', 400, 'TAK Server 5.9 is not supported yet',
                              ['/tmp/takserver-core_5.9-RELEASE1_all.deb'])


def test_section_7_shows_the_refusals_when_no_update_ran(diag):
    _refuse(diag)
    text = '\n'.join(diag['_diag_tak_update_history']())
    assert 'updates recorded by this console: none' in text      # true: no run started
    assert 'REFUSED' in text
    assert 'Two-server update needs the core .deb and the database package' in text
    assert 'takserver-core_5.9-RELEASE1_all.deb' in text and 'HTTP 400' in text


def test_section_7_shows_the_refusals_after_a_recorded_run_too(diag):
    diag['tak_updates'].append({'finished': '2026-12-01 10:00:00', 'result': 'ok', 'kind': 'update',
                                'package': 'takserver_5.7_all.deb', 'started': 'x', 'seconds': 5})
    _refuse(diag)
    text = '\n'.join(diag['_diag_tak_update_history']())
    assert 'takserver_5.7_all.deb' in text and 'REFUSED' in text and 'HTTP 400' in text


def test_section_10_no_longer_says_all_is_well_when_a_request_was_refused(diag):
    _refuse(diag)
    text = '\n'.join(diag['_diag_section_failed_install']({}))
    assert 'TAK Server on this box:' in text
    assert 'REFUSED' in text and 'Two-server update needs the core .deb' in text
    assert 'no failed or cut-off install, deploy or update is recorded on this box' in text
    assert 'but the console REFUSED' in text


def test_the_reports_are_unchanged_when_nothing_was_refused(diag):
    assert '\n'.join(diag['_diag_tak_update_history']()) == \
        'TAK Server updates recorded by this console: none (recording began in v10.2.2)'
    text = '\n'.join(diag['_diag_section_failed_install']({}))
    assert 'no failed or cut-off install, deploy or update is recorded on this box' in text
    assert 'REFUSED' not in text


# ── the real routes carry the recorder ─────────────────────────────────────────────────────

def test_the_two_real_routes_are_wrapped_under_login_required():
    for stage, fn in (('upload', 'upload_takserver_package'), ('update', 'takserver_update')):
        assert re.search(rf"@login_required\n@_tak_record_refusals\('{stage}'\)\ndef {fn}\(", APP), \
            f'{fn} must be wrapped by @_tak_record_refusals({stage!r}) right under @login_required'


def test_the_refusal_log_sits_in_the_console_config_dir():
    assert "TAK_REFUSAL_LOG = os.path.join(CONFIG_DIR, 'takserver_refusals.json')" in APP


# ── two-server pair: versions, OS of each box, can the console reach the database box ────────

def _pair_cfg(**over):
    cfg = {'mode': 'two_server', 'database': {'port': 5432},
           'server_one': {'host': '10.10.10.212', 'ssh_user': 'ubuntu', 'ssh_port': 22}}
    cfg.update(over)
    return cfg


@pytest.fixture
def pair():
    return app_ns.load('_diag_split_pair_lines', re=re)


def test_pair_report_names_both_versions_both_os_and_reachability(pair):
    seen = {}

    def probe(cfg, cmd, timeout=15, stdin_data=None):
        seen['cmd'] = cmd
        return True, 'OS=Ubuntu 22.04.5 LTS\nDBVER=5.7-RELEASE62'

    text = '\n'.join(pair['_diag_split_pair_lines'](_pair_cfg(), probe=probe,
                                                    core_version='5.7-RELEASE62', core_os='Ubuntu 22.04.5 LTS',
                                                    port_open=lambda h, p: True))
    assert 'core (this box): 5.7-RELEASE62 on Ubuntu 22.04.5 LTS' in text
    assert 'database box 10.10.10.212: takserver-database 5.7-RELEASE62 on Ubuntu 22.04.5 LTS' in text
    assert 'console to database box: SSH ok; PostgreSQL port 5432 open' in text
    assert 'WARNING' not in text
    assert 'takserver-database' in seen['cmd'] and 'os-release' in seen['cmd']


def test_pair_report_says_when_the_console_cannot_reach_the_database_box(pair):
    text = '\n'.join(pair['_diag_split_pair_lines'](
        _pair_cfg(), probe=lambda *a, **k: (False, 'ssh: connect to host 10.10.10.212 port 22: Connection timed out'),
        core_version='5.7-RELEASE62', core_os='Ubuntu 22.04.5 LTS', port_open=lambda h, p: False))
    assert 'SSH from this console FAILED' in text and 'Connection timed out' in text
    assert 'console to database box: SSH FAILED; PostgreSQL port 5432 NOT reachable' in text


def test_pair_report_warns_on_different_releases(pair):
    text = '\n'.join(pair['_diag_split_pair_lines'](
        _pair_cfg(), probe=lambda *a, **k: (True, 'OS=Rocky Linux 9.4\nDBVER=5.7-RELEASE43'),
        core_version='1:5.7-RELEASE62', core_os='Ubuntu 22.04.5 LTS', port_open=lambda h, p: True))
    assert 'WARNING: core 5.7-RELEASE62 and database 5.7-RELEASE43 are different releases' in text
    assert 'Rocky Linux 9.4' in text


def test_pair_report_is_empty_off_a_pair_and_never_raises(pair):
    f = pair['_diag_split_pair_lines']
    assert f({'mode': 'single_server'}) == []
    assert f({'mode': 'external_db'}) == []
    assert f(_pair_cfg(server_one={'host': ''})) == []

    def boom(*a, **k):
        raise RuntimeError('x' * 500)
    out = f(_pair_cfg(), probe=boom)
    assert len(out) == 1 and 'could not be read' in out[0] and len(out[0]) < 250


def test_pair_report_is_called_from_the_takserver_section_for_two_server():
    sec = APP[APP.index('def _diag_section_takserver(settings):'):APP.index('def _diag_tak_api_ports(')]
    assert "if _mode == 'two_server':" in sec and '_diag_split_pair_lines(' in sec
