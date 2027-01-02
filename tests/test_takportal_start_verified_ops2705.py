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
"""TAK Portal deploy proves its stack started, and says so plainly when it did not (ops #2705).

Found in full install fi-20261225-074722 (Ubuntu 22.04, home box): the deploy created the
stack with `up --no-start`, seeded settings.json, then ran `docker compose start` and threw
away the exit code and the output. The start returned in under 5 s and tak-portal-postgres
stayed "Created". Web and worker crashed on `getaddrinfo EAI_AGAIN postgres`, the cert copy
said "TAK Portal container is not running", and the deploy still ended "deployed
successfully". The check only looked at the web container.

app.py cannot be imported in a test, so the helpers are cut out of it and Docker is faked.
"""

import ast
import pathlib
import re
import subprocess

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_NAMES = {'TAKPORTAL_START_WAIT_S', '_takportal_not_running', '_takportal_log_compose',
          '_takportal_wait_stack', '_takportal_start_stack'}

SERVICES = ['tak-portal', 'tak-portal-worker', 'postgres']


class _Clock:
    def __init__(self):
        self.now = 1000.0

    def time(self):
        return self.now

    def sleep(self, s):
        self.now += s


class _R:
    def __init__(self, rc, out):
        self.returncode, self.stdout = rc, out


def _ctr(name, svc, running, status):
    return {'id': name[:6], 'name': name, 'service': svc, 'running': running,
            'status': status, 'oneoff': False}


def _fi_state():
    """What fi-20261225-074722 had after `docker compose start`."""
    return [_ctr('tak-portal', 'tak-portal', False, 'Created'),
            _ctr('tak-portal-worker', 'tak-portal-worker', False, 'Restarting (1) 3 seconds ago'),
            _ctr('tak-portal-postgres', 'postgres', False, 'Created')]


def _all_up():
    return [_ctr('tak-portal', 'tak-portal', True, 'Up 10 seconds'),
            _ctr('tak-portal-worker', 'tak-portal-worker', True, 'Up 10 seconds'),
            _ctr('tak-portal-postgres', 'postgres', True, 'Up 12 seconds (healthy)')]


def _ns(start_result='noop', up_fixes=False, start_exc=None, services=SERVICES):
    """start_result: 'noop' = start returns 0 and starts nothing (the field bug);
    'ok' = start brings every container up."""
    tree = ast.parse(APP)
    body = []
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and n.name in _NAMES:
            body.append(n)
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', None) in _NAMES for t in n.targets):
            body.append(n)
    assert {getattr(n, 'name', None) or n.targets[0].id for n in body} == _NAMES
    clock = _Clock()
    state = {'ctrs': _fi_state()}
    calls = []
    log = []

    def compose(args, timeout=120, portal_dir=None, **kw):
        calls.append(list(args))
        if args[:2] == ['config', '--services']:
            return _R(0, '\n'.join(services) + '\n')
        if args == ['start']:
            assert kw.get('stderr') is subprocess.STDOUT, 'start output must be captured'
            if start_exc:
                raise start_exc
            if start_result == 'ok':
                state['ctrs'] = _all_up()
            return _R(0, ' Container tak-portal-postgres  Starting\n Container tak-portal  Starting\n')
        raise AssertionError(f'unexpected compose call {args}')

    def up(extra=None, timeout=180, **kw):
        calls.append(['up', '-d'] + list(extra or []))
        assert kw.get('stderr') is subprocess.STDOUT, 'up output must be captured'
        if up_fixes:
            state['ctrs'] = _all_up()
            return _R(0, ' Container tak-portal-postgres  Started\n')
        return _R(1, 'Error response from daemon: example failure\n')

    ns = {'subprocess': subprocess, 'time': clock, 're': re,
          '_takportal_compose': compose, '_takportal_up': up,
          '_takportal_project_containers': lambda all_states=True: [dict(c) for c in state['ctrs']],
          '_ensure_infratak_network_for_portal': lambda: calls.append(['network-connect'])}
    exec(compile(ast.Module(body=body, type_ignores=[]), 'app.py', 'exec'), ns)
    return ns, calls, log, state


def test_field_case_start_leaves_postgres_created_and_deploy_gets_a_plain_reason():
    ns, calls, log, _ = _ns(start_result='noop', up_fixes=False)
    ok, why = ns['_takportal_start_stack']('/home/x/TAK-Portal', log.append, wait_s=6)
    assert ok is False
    assert 'tak-portal-postgres is Created' in why
    assert 'tak-portal-worker is Restarting' in why
    text = '\n'.join(log)
    # the start's exit code and its output are in the deploy log now
    assert 'docker compose start: exit 0' in text
    assert 'Container tak-portal-postgres  Starting' in text
    # one up -d retry, with its own exit code and output logged
    assert calls.count(['up', '-d']) == 1
    assert 'docker compose up -d: exit 1' in text
    assert 'Error response from daemon: example failure' in text
    assert 'Not running after docker compose start: ' in text and 'tak-portal-postgres (Created)' in text


def test_up_retry_recovers_a_start_that_left_postgres_down():
    ns, calls, log, _ = _ns(start_result='noop', up_fixes=True)
    ok, why = ns['_takportal_start_stack']('/home/x/TAK-Portal', log.append, wait_s=6)
    assert (ok, why) == (True, '')
    assert calls.count(['up', '-d']) == 1
    assert ['network-connect'] in calls  # a recreated app container gets infratak back


def test_good_start_does_not_retry():
    ns, calls, log, _ = _ns(start_result='ok')
    ok, why = ns['_takportal_start_stack']('/home/x/TAK-Portal', log.append, wait_s=6)
    assert (ok, why) == (True, '')
    assert ['up', '-d'] not in calls
    assert 'docker compose start: exit 0' in '\n'.join(log)


def test_start_timeout_is_logged_and_does_not_crash_the_deploy():
    exc = subprocess.TimeoutExpired(['docker', 'compose', 'start'], 120,
                                    output=b' Container tak-portal-postgres  Starting\n')
    ns, calls, log, _ = _ns(start_exc=exc, up_fixes=True)
    ok, _ = ns['_takportal_start_stack']('/home/x/TAK-Portal', log.append, wait_s=6)
    text = '\n'.join(log)
    assert ok is True
    assert 'docker compose start: exit none (did not finish)' in text
    assert 'timed out after 120 s' in text
    assert 'Container tak-portal-postgres  Starting' in text


def test_service_with_no_container_counts_as_down():
    ns, _, _, state = _ns()
    state['ctrs'] = [c for c in _all_up() if c['service'] != 'postgres']
    assert ns['_takportal_not_running']() == [('postgres', 'no container')]
    state['ctrs'] = _all_up()
    assert ns['_takportal_not_running']() == []


def test_deploy_uses_the_verified_start_and_stops_before_the_cert_copy():
    start = APP.index('def run_takportal_deploy():')
    body = APP[start:APP.index('Step 5/6: Copying TAK Server Certificates', start)]
    seed = body.index('Seeded settings.json before first start')
    after_seed = body[seed:]
    # the old fire-and-forget start is gone
    assert "subprocess.run(_sudo_wrap(['docker', 'compose', 'start'])" not in after_seed
    call = after_seed.index('_takportal_start_stack(portal_dir, plog)')
    fail = after_seed[call:]
    assert 'if not _start_ok:' in fail
    branch = fail[fail.index('if not _start_ok:'):fail.index("plog(\"\\u2713 TAK Portal is running")]
    assert 'TAK Portal did not start:' in branch
    assert "takportal_deploy_status.update({'running': False, 'error': True})" in branch
    assert branch.rstrip().endswith('return')
