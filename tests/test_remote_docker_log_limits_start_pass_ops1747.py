# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""A remote module host deployed before ops #736 gets Docker log limits at console start (ops #1747).

Before: only a module Deploy to that host set /etc/docker/daemon.json log-opts. A host deployed
by an old console as a non-root SSH user kept unlimited container logs after every Update Now,
until an operator ran a Deploy on it again.

These tests run the REAL start-pass functions and the REAL remote script against a fake host:
fake `id`, `sudo` (only `sudo -n`), `python3` (refuses to write /etc/docker unless root),
`systemctl` and `docker` (running containers, restart policy, per-container log settings).
`systemctl restart docker` stops the containers whose restart policy is `no`, as Docker does.
"""
import ast
import json
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

NAMES = (
    '_DOCKER_LOG_LIMITS_REMOTE_PY', '_docker_log_limits_remote_cmd', '_ensure_docker_log_limits_remote',
    '_REMOTE_LOG_LIMITS_DOCKER_CMD', '_REMOTE_CONTAINER_NAME_RE', '_remote_docker_run_cmd',
    '_remote_running_containers', '_remote_containers_without_log_cap',
    '_remote_docker_log_limits_for_host', '_startup_remote_docker_log_limits',
)


def _node(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return node
    return None


def _load(host, hosts=None, post_update=None):
    import base64 as _b64
    import os
    ns = {'os': os, 'shlex': shlex, 're': re, 'time': time, '_b64': _b64, 'json': json,
          '_ssh_probe': host.ssh_probe,
          '_remote_hosts': lambda settings=None: hosts or [],
          'load_settings': lambda: {},
          '_POST_UPDATE_ACTIVE': post_update if post_update is not None else {'on': False},
          '_post_update_in_progress': lambda *a, **k: None,
          '_stack_job_running': lambda: False}
    for name in NAMES:
        node = _node(name)
        assert node is not None, f'{name} not found at module level in app.py'
        exec(compile(ast.Module(body=[node], type_ignores=[]), 'app.py', 'exec'), ns)
    return ns


class FakeHost:
    def __init__(self, tmp_path, uid=1000, sudo_ok=True, docker=True, daemon_json=None, containers=None):
        self.tmp = tmp_path
        self.etc_docker = tmp_path / 'etc' / 'docker'
        self.etc_docker.mkdir(parents=True)
        if daemon_json is not None:
            (self.etc_docker / 'daemon.json').write_text(json.dumps(daemon_json))
        (tmp_path / 'readonly.py').write_text(
            'import builtins\n_real_open = builtins.open\n'
            'def _ro(path, mode="r", *a, **k):\n'
            '    if any(c in mode for c in "wax+"):\n'
            '        raise PermissionError(13, "Permission denied", str(path))\n'
            '    return _real_open(path, mode, *a, **k)\n'
            'builtins.open = _ro\n')
        self.calls = tmp_path / 'calls.log'
        self.state = tmp_path / 'containers.json'
        self.state.write_text(json.dumps(containers or {}))
        self.bindir = tmp_path / 'bin'
        self.bindir.mkdir()
        # Only these tools are on the fake host's PATH, so a real docker on the machine running
        # the tests can never leak in.
        for tool in ('base64', 'cat', 'cp', 'sed', 'rm', 'sleep'):
            real = shutil.which(tool)
            assert real, tool
            (self.bindir / tool).symlink_to(real)
        fakes = {
            'id': f'echo {uid}',
            'sudo': ('[ "$1" = "-n" ] || { echo "sudo: a password is required" >&2; exit 1; }\n'
                     + ('shift\nSUDO_USED=1 exec "$@"' if sudo_ok else
                        'echo "sudo: a password is required" >&2; exit 1')),
            'python3': ('src="$FAKE_TMP/script.$$.py"\n'
                        'if [ "$1" = "-" ]; then cat > "$src.in"; else cp "$1" "$src.in"; fi\n'
                        ': > "$src"\n'
                        'if [ "$SUDO_USED" != 1 ] && [ "$(id -u)" != 0 ]; then cat "$FAKE_TMP/readonly.py" > "$src"; fi\n'
                        'sed "s#/etc/docker#$FAKE_TMP/etc/docker#g" "$src.in" >> "$src"\n'
                        'exec "$REAL_PYTHON" "$src"'),
            'systemctl': (f'echo "systemctl $*" >> {self.calls}\n'
                          '[ "$1 $2" = "restart docker" ] && "$REAL_PYTHON" "$FAKE_TMP/dockerd_restart.py"\n'
                          'exit 0'),
        }
        if docker:
            fakes['docker'] = f'exec "$REAL_PYTHON" "{tmp_path}/docker.py" "$@"'
        for name, body in fakes.items():
            f = self.bindir / name
            f.write_text('#!/bin/sh\n' + body + '\n')
            f.chmod(f.stat().st_mode | stat.S_IEXEC)
        (tmp_path / 'docker.py').write_text(
            'import json, sys, os\n'
            'p = os.environ["FAKE_TMP"] + "/containers.json"\n'
            'c = json.load(open(p))\n'
            'a = sys.argv[1:]\n'
            'if a[:1] == ["ps"] and "-q" in a:\n'
            '    print("\\n".join(n for n, v in c.items() if v["running"]))\n'
            'elif a[:1] == ["ps"]:\n'
            '    print("\\n".join(n for n, v in c.items() if v["running"]))\n'
            'elif a[:1] == ["inspect"]:\n'
            '    for n in a[3:]:\n'
            '        print("/%s|%s|%s" % (n, c[n].get("log_type", "json-file"), c[n].get("max_size", "")))\n'
            'elif a[:1] == ["start"]:\n'
            '    c[a[1]]["running"] = True\n'
            '    json.dump(c, open(p, "w"))\n'
            '    with open(os.environ["FAKE_TMP"] + "/calls.log", "a") as f:\n'
            '        f.write("docker start " + a[1] + "\\n")\n')
        (tmp_path / 'dockerd_restart.py').write_text(
            'import json, os\n'
            'p = os.environ["FAKE_TMP"] + "/containers.json"\n'
            'c = json.load(open(p))\n'
            'for v in c.values():\n'
            '    if v["policy"] == "no":\n'
            '        v["running"] = False\n'
            'json.dump(c, open(p, "w"))\n')

    def ssh_probe(self, cfg, cmd, timeout=15, stdin_data=None):
        if cfg.get('host') == 'unreachable':
            return False, 'ssh: connect to host unreachable port 22: No route to host'
        env = {'PATH': str(self.bindir), 'FAKE_TMP': str(self.tmp), 'REAL_PYTHON': sys.executable}
        r = subprocess.run(['/bin/sh', '-c', cmd], capture_output=True, text=True, env=env)
        if r.returncode == 0:
            return True, (r.stdout or '').strip()
        return False, ((r.stderr or '') + '\n' + (r.stdout or '')).strip()

    def daemon_json(self):
        p = self.etc_docker / 'daemon.json'
        return json.loads(p.read_text()) if p.exists() else None

    def restarts(self):
        return self.calls.read_text().count('systemctl restart docker') if self.calls.exists() else 0

    def running(self):
        return sorted(n for n, v in json.loads(self.state.read_text()).items() if v['running'])


LIMITS = {'log-driver': 'json-file', 'log-opts': {'max-size': '50m', 'max-file': '3'}}
CONTAINERS = {
    'nodered': {'running': True, 'policy': 'unless-stopped'},
    'oneshot': {'running': True, 'policy': 'no'},
}


def _one_host(host, remote=None):
    ns = _load(host)
    logs = []
    res = ns['_remote_docker_log_limits_for_host'](remote or {'host': '10.0.0.5', 'ssh_user': 'rocky'},
                                                   log_fn=logs.append, sleep=lambda s: None)
    return res, '\n'.join(logs)


# --------------------------------------------------------------------------- the bug

def test_host_without_limits_gets_them_and_its_containers_come_back(tmp_path):
    host = FakeHost(tmp_path, containers=CONTAINERS)
    res, log = _one_host(host)
    assert res == 'set'
    assert host.daemon_json() == LIMITS
    assert host.restarts() == 1
    # `oneshot` has restart policy `no`: Docker leaves it stopped, the pass starts it again.
    assert host.running() == ['nodered', 'oneshot']
    assert 'Started again after the Docker restart: oneshot' in log


def test_the_log_says_which_containers_still_have_no_cap(tmp_path):
    """Docker applies log-opts to containers created after the change, so the old ones keep
    unlimited logs. The pass must say so instead of implying the host is now capped."""
    host = FakeHost(tmp_path, containers=CONTAINERS)
    _, log = _one_host(host)
    assert 'keep unlimited logs until their module is updated or deployed again' in log
    assert 'nodered' in log


def test_non_root_user_without_sudo_is_told_and_nothing_restarts(tmp_path):
    host = FakeHost(tmp_path, uid=1000, sudo_ok=False, containers=CONTAINERS)
    res, log = _one_host(host)
    assert res == 'failed'
    assert host.daemon_json() is None
    assert host.restarts() == 0
    assert 'passwordless sudo' in log


def test_other_daemon_json_keys_are_kept(tmp_path):
    host = FakeHost(tmp_path, daemon_json={'live-restore': True, 'dns': ['10.0.0.1']}, containers=CONTAINERS)
    _one_host(host)
    d = host.daemon_json()
    assert d['live-restore'] is True and d['dns'] == ['10.0.0.1']
    assert d['log-opts'] == {'max-size': '50m', 'max-file': '3'}


# --------------------------------------------------------------------------- regression: hosts that are fine

def test_host_that_has_the_limits_is_only_read(tmp_path):
    host = FakeHost(tmp_path, daemon_json=LIMITS, containers=CONTAINERS)
    res, log = _one_host(host)
    assert res == 'already'
    assert host.restarts() == 0
    assert host.daemon_json() == LIMITS
    assert host.running() == ['nodered', 'oneshot']
    assert 'keep unlimited logs' not in log      # no repeat of the warning on every boot


def test_host_without_docker_is_left_alone(tmp_path):
    host = FakeHost(tmp_path, docker=False)
    res, _ = _one_host(host)
    assert res == 'no-docker'
    assert host.daemon_json() is None            # no /etc/docker/daemon.json made on a host with no Docker
    assert host.restarts() == 0


def test_unreachable_host_is_reported_not_raised(tmp_path):
    host = FakeHost(tmp_path)
    res, log = _one_host(host, remote={'host': 'unreachable', 'ssh_user': 'rocky'})
    assert res == 'unreachable'
    assert 'could not check Docker log limits' in log


def test_container_names_from_the_host_are_checked_before_they_reach_a_command(tmp_path):
    host = FakeHost(tmp_path)
    ns = _load(host)
    rx = ns['_REMOTE_CONTAINER_NAME_RE']
    assert rx.match('tak-portal_web.1')
    assert not rx.match('x; rm -rf /')
    assert not rx.match('$(id)')


# --------------------------------------------------------------------------- the console start pass

def _entry(host, labels=('Node-RED',), excluded=''):
    return {'key': host, 'host': host, 'ssh': {'host': host, 'ssh_user': 'rocky'},
            'labels': list(labels), 'modules': ['nodered'], 'excluded': excluded}


def test_start_pass_covers_each_distinct_host_once_and_skips_excluded(tmp_path):
    host = FakeHost(tmp_path, containers=CONTAINERS)
    ns = _load(host, hosts=[_entry('10.0.0.5'), _entry('10.0.0.9', excluded='this is the core box itself')])
    logs = []
    res = ns['_startup_remote_docker_log_limits'](wait_first_s=0, log_fn=logs.append, sleep=lambda s: None)
    assert res == {'10.0.0.5': 'set'}
    assert host.restarts() == 1
    assert any('are now set on the remote host 10.0.0.5' in l for l in logs)


def test_start_pass_with_no_remote_host_does_nothing(tmp_path):
    host = FakeHost(tmp_path)
    ns = _load(host, hosts=[])
    slept = []
    assert ns['_startup_remote_docker_log_limits'](sleep=slept.append) == {}
    assert slept == []


def test_start_pass_waits_for_the_post_update_deploy_before_touching_docker(tmp_path):
    """The post-update deploy may be recreating containers on this host: Docker is not restarted
    until it has ended."""
    host = FakeHost(tmp_path, containers=CONTAINERS)
    flag = {'on': True}
    ns = _load(host, hosts=[_entry('10.0.0.5')], post_update=flag)
    seen = []

    def sleep(s):
        seen.append(host.restarts())
        if len(seen) >= 4:
            flag['on'] = False

    ns['_startup_remote_docker_log_limits'](wait_first_s=0, poll_s=1, sleep=sleep)
    assert host.restarts() == 1
    assert seen[:4] == [0, 0, 0, 0]              # the four waits for the deploy all came before the restart


def test_start_pass_gives_up_waiting_after_the_limit_and_still_reports(tmp_path):
    host = FakeHost(tmp_path, daemon_json=LIMITS)
    ns = _load(host, hosts=[_entry('10.0.0.5')], post_update={'on': True})
    res = ns['_startup_remote_docker_log_limits'](wait_first_s=0, poll_s=10, max_wait_s=30,
                                                  sleep=lambda s: None)
    assert res == {'10.0.0.5': 'already'}


def test_the_console_starts_the_pass_at_boot():
    assert re.search(r"threading\.Thread\(target=_startup_remote_docker_log_limits, daemon=True", APP)
