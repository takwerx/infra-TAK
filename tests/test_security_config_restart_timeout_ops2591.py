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
"""ops #2591: Security config save answered HTTP 500 when `systemctl restart takserver` ran long.

POST /api/takserver/security-config writes validityDays into CoreConfig.xml, then restarts TAK
Server. The restart ran with a 90 s limit and no try. On a slow box (TAK 5.x on Rocky with
SELinux) the restart takes longer, subprocess.TimeoutExpired went up to Flask, and the operator
saw a failure although CoreConfig.xml was already saved and TAK finished starting a moment later.

Now the restart gets a longer limit (240 s, as every other native TAK restart in the console) and
a timeout is an answer, not a crash: success, with a note that the restart is still in progress.

The route is run for real; only the shell-outs and the privileged read/write are faked.
"""

import ast
import os
import pathlib
import re
import subprocess
import types

import pytest

flask = pytest.importorskip('flask')

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

CORECONFIG = ('<Configuration><certificateSigning><TAKServerCAConfig keystore="JKS" '
              'keystoreFile="certs/files/INT-CA-1-signing.jks" keystorePass="atakatak" '
              'validityDays="730" signatureAlg="SHA256WithRSA" /></certificateSigning></Configuration>')


def _func(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


def _validity(path):
    return int(re.search(r'validityDays="(\d+)"', path.read_text()).group(1))


@pytest.fixture
def box(tmp_path):
    """(test client, CoreConfig path, state). `restart` says what the restart does: 'ok', 'slow'
    (TimeoutExpired, as on a box where the restart outlasts the limit) or 'fail' (exit 1)."""
    cc = tmp_path / 'CoreConfig.xml'
    cc.write_text(CORECONFIG)
    state = {'restart': 'ok', 'restart_calls': [], 'write_error': None}

    def run(cmd, *a, **kw):
        if isinstance(cmd, list) and cmd[:1] == ['cat']:
            return subprocess.CompletedProcess(cmd, 0, pathlib.Path(cmd[1]).read_text(), '')
        state['restart_calls'].append({'cmd': cmd, 'timeout': kw.get('timeout')})
        if state['restart'] == 'slow':
            raise subprocess.TimeoutExpired(cmd, kw.get('timeout'))
        if state['restart'] == 'fail':
            return subprocess.CompletedProcess(cmd, 1, b'', b'Job for takserver.service failed')
        return subprocess.CompletedProcess(cmd, 0, b'', b'')

    def write_priv(path, text):
        if state['write_error']:
            raise PermissionError(state['write_error'])
        pathlib.Path(path).write_text(text)

    sp = types.SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired,
                               CompletedProcess=subprocess.CompletedProcess)
    ns = {'os': os, 'subprocess': sp, 'jsonify': flask.jsonify, 'request': flask.request,
          'login_required': lambda f: f, '_sudo_wrap': lambda a: a,
          '_write_priv': write_priv, '_tak_systemctl': lambda action: f'systemctl {action} takserver',
          '_tak_issued_validity': lambda v: min(int(v), 400),   # the cap the intermediate CA leaves
          '_tak_issued_validity_cap': lambda: 400}
    src = _func('takserver_security_config_post').replace('/opt/tak/CoreConfig.xml', str(cc))
    exec(compile(src, 'app.py', 'exec'), ns)
    app = flask.Flask('ops2591')
    app.add_url_rule('/api/takserver/security-config', view_func=ns['takserver_security_config_post'],
                     methods=['POST'])
    return app.test_client(), cc, state


def _save(c, days):
    return c.post('/api/takserver/security-config', json={'validity_days': days})


# --- the reported case ----------------------------------------------------------------------

def test_slow_restart_is_success_not_http_500(box):
    """The restart outlasts its limit. CoreConfig is saved, so the answer is success + a note."""
    c, cc, state = box
    state['restart'] = 'slow'
    r = _save(c, 90)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    j = r.get_json()
    assert j['success'] is True
    assert j['validity_days'] == 90
    assert j['restart_pending'] is True
    assert 'still in progress' in j['message']
    assert _validity(cc) == 90, 'the saved value must be in CoreConfig.xml'


def test_restart_that_ends_in_time_keeps_the_old_message(box):
    c, cc, state = box
    j = _save(c, 90).get_json()
    assert j['success'] is True
    assert j['restart_pending'] is False
    assert j['message'] == 'Issued cert validity set to 90 days. TAK Server restarted.'
    assert _validity(cc) == 90


def test_capped_value_and_slow_restart_both_reported(box):
    c, cc, state = box
    state['restart'] = 'slow'
    j = _save(c, 3650).get_json()
    assert j['validity_days'] == 400
    assert 'capped to the 400 days' in j['message'] and 'still in progress' in j['message']
    assert _validity(cc) == 400


# --- the limit ------------------------------------------------------------------------------

def test_restart_limit_is_above_90s_and_inside_gunicorn_timeout(box):
    """90 s was too short for a slow box. The cap is the gunicorn worker timeout in start.sh:
    a restart limit past it would let gunicorn kill the request first."""
    c, cc, state = box
    _save(c, 90)
    limit = state['restart_calls'][0]['timeout']
    gunicorn = int(re.search(r'--timeout (\d+)', (REPO / 'start.sh').read_text()).group(1))
    assert 90 < limit < gunicorn, (limit, gunicorn)


# --- regression: what the route already refused still gets refused, with no restart ----------

@pytest.mark.parametrize('body', [{'validity_days': 0}, {'validity_days': 3653}, {'validity_days': 'x'}, {}])
def test_bad_value_is_refused_and_nothing_restarts(box, body):
    c, cc, state = box
    r = c.post('/api/takserver/security-config', json=body)
    assert r.status_code == 400
    assert state['restart_calls'] == []
    assert _validity(cc) == 730


def test_no_change_is_answered_and_nothing_restarts(box):
    """A save that changes nothing writes nothing and restarts nothing. Since ops #2561 the answer is
    200 with `unchanged` and a plain note, not the old red 400 "No change applied"."""
    c, cc, state = box
    r = _save(c, 400)
    assert r.status_code == 200
    state['restart_calls'].clear()
    r = _save(c, 400)
    j = r.get_json()
    assert r.status_code == 200 and j['success'] is True and j['unchanged'] is True, j
    assert 'No change applied' not in r.get_data(as_text=True)
    assert state['restart_calls'] == []
    assert _validity(cc) == 400


def test_write_failure_is_an_error_and_nothing_restarts(box):
    c, cc, state = box
    state['write_error'] = 'denied'
    r = _save(c, 90)
    assert r.status_code == 500
    assert state['restart_calls'] == []
    assert _validity(cc) == 730


def test_missing_validity_in_coreconfig_is_refused(box):
    c, cc, state = box
    cc.write_text('<Configuration/>')
    r = _save(c, 90)
    assert r.status_code == 400 and 'validityDays not found' in r.get_json()['error']
    assert state['restart_calls'] == []
