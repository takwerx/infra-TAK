# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #3086 — a failed nodered/deploy.sh makes the console Node-RED deploy fail.

Both deploy paths logged the script's failure (or hid it) and then reported
"Node-RED deployed" with error False, so the operator believed flows and settings
were current. The functions are cut out of app.py and run against stubs (app.py
cannot be imported in a test); deploy.sh itself is a real script run by bash.
"""

import ast
import datetime
import os
import pathlib
import re
import subprocess
import tempfile
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

PASSES = 'echo "flows merged"\n'
FAILS = 'echo "merging flows"\necho "cannot write context backup" >&2\nexit 1\n'


def _fn(name):
    node = next(n for n in ast.parse(APP).body if isinstance(n, ast.FunctionDef) and n.name == name)
    return ast.get_source_segment(APP, node)


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    return tmp_path


def _write_script(root, body):
    if body is None:
        return
    (root / 'nodered').mkdir(parents=True)
    (root / 'nodered' / 'deploy.sh').write_text(body)


def _sub_ns(script_error=None):
    def run(argv, **kw):
        if argv[0] == 'bash':
            if script_error:
                raise script_error
            return subprocess.run(argv, **kw)
        out = 'Up 2 seconds' if argv[:2] == ['docker', 'ps'] else ''
        return subprocess.CompletedProcess(argv, 0, out, '')

    return type('subprocess', (), {
        'run': staticmethod(run), 'PIPE': subprocess.PIPE, 'STDOUT': subprocess.STDOUT,
        'TimeoutExpired': subprocess.TimeoutExpired})


def _local(home, script, script_error=None):
    base = home / 'infra-TAK'
    _write_script(base, script)
    status, log, after = {'running': True}, [], []
    ns = {
        '_open_secret_w': lambda p: open(p, 'w'),
        'os': os, 're': re, 'time': time, 'datetime': datetime.datetime,
        'subprocess': _sub_ns(script_error), '_sudo_wrap': lambda c: list(c),
        'nodered_deploy_status': status, 'nodered_deploy_log': log,
        'load_settings': lambda: {'fqdn': 'example.org'},
        '_get_module_deployment_config': lambda s, k: {},
        '_preflight_port_conflicts': lambda m: [], '_ensure_docker_log_limits': lambda plog: None,
        '_docker_compose_pull': lambda *a, **k: True,
        '_nodered_container_exists': lambda: False, '_nodered_container_running': lambda: True,
        '_get_tak_cert_password': lambda s: 'x',
        '_heal_nodered_tak_stream_ports': lambda plog: after.append('ports'),
        'generate_caddyfile': lambda s: after.append('caddy'),
        '_caddy_apply_and_verify': lambda *a: 'ok',
        '_get_service_domain': lambda s, k: 'nodered.example.org',
        '_pub_hostport': lambda d, s: d,
        'NODERED_IMAGE': 'nodered/node-red:test', 'BASE_DIR': str(base),
    }
    exec(compile(_fn('run_nodered_deploy'), 'app.py', 'exec'), ns)
    ns['run_nodered_deploy']()
    return status, '\n'.join(log), after


def _remote(home, script):
    _write_script(home / 'infra-TAK', script)
    status, log, after = {'running': True}, [], []

    def module_run(cfg, cmd, timeout=120, log_fn=None):
        if 'nodered/deploy.sh' in cmd:
            r = subprocess.run(['sh', '-c', cmd], capture_output=True, text=True, timeout=30)
            return r.returncode == 0, (r.stdout + r.stderr).strip()
        return True, 'Docker version 27' if cmd.startswith('docker --version') else ''

    ns = {
        'os': os, 'tempfile': tempfile,
        'nodered_deploy_status': status,
        '_module_run': module_run, '_module_copy': lambda *a, **k: (True, ''),
        '_local_private_tmp': lambda *a: str(home / 'absent'),
        '_remote_docker_group': lambda cfg, plog: None,
        '_ensure_docker_log_limits_remote': lambda *a, **k: None,
        '_remote_docker_port_guard': lambda *a, **k: (True, ''),
        '_fedhub_caddy_source_ip': lambda s: '192.0.2.1',
        '_normalize_module_deployment_config': lambda c: c, 'save_settings': lambda s: None,
        'generate_caddyfile': lambda s: after.append('caddy'),
        '_caddy_apply_and_verify': lambda *a: 'ok',
        '_get_service_domain': lambda s, k: 'nodered.example.org',
        '_get_authentik_env_value': lambda s, k: '',
        'NODERED_IMAGE': 'nodered/node-red:test',
    }
    exec(compile(_fn('_run_nodered_deploy_remote'), 'app.py', 'exec'), ns)
    ns['_run_nodered_deploy_remote'](
        {'fqdn': 'example.org'}, {'remote': {'host': '192.0.2.2'}}, log.append)
    return status, '\n'.join(log), after


def _assert_failed(status, log):
    assert status.get('error') is True, log
    assert status.get('complete') is False and status.get('running') is False, log
    assert 'Node-RED deploy failed' in log
    assert '✅ Node-RED deployed' not in log and '✓ Node-RED deployed' not in log


def _assert_deployed(status, log):
    assert status.get('error') is False, log
    assert status.get('complete') is True and status.get('running') is False, log
    assert 'Node-RED deployed' in log


def test_local_script_failure_fails_the_deploy_and_later_steps_still_run(home):
    status, log, after = _local(home, FAILS)
    _assert_failed(status, log)
    assert 'deploy.sh exited 1' in log and 'cannot write context backup' in log
    assert after == ['ports', 'caddy']


def test_local_script_timeout_fails_the_deploy(home):
    status, log, after = _local(home, PASSES, subprocess.TimeoutExpired('bash', 240))
    _assert_failed(status, log)
    assert after == ['ports', 'caddy']


@pytest.mark.parametrize('script', [PASSES, None], ids=['passes', 'no-script'])
def test_local_healthy_deploy_still_says_deployed(home, script):
    status, log, _ = _local(home, script)
    _assert_deployed(status, log)


def test_remote_script_failure_fails_the_deploy_and_shows_its_output(home):
    status, log, after = _remote(home, FAILS)
    _assert_failed(status, log)
    assert 'cannot write context backup' in log
    assert after == ['caddy']


@pytest.mark.parametrize('script', [PASSES, None], ids=['passes', 'no-script'])
def test_remote_healthy_deploy_still_says_deployed(home, script):
    status, log, _ = _remote(home, script)
    _assert_deployed(status, log)
    assert ('flows merged' if script else 'no ~/infra-TAK deploy.sh') in log
