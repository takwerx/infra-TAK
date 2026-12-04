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
"""Remote Authentik: the embedded-outpost reload must ask the REMOTE host (ops #1537).

Seen on a two-VM cell (run fi-20261130-103652): every Authentik / Node-RED / WebODM deploy
against a remote Authentik ended with
    ⚠ embedded-outpost reload: authentik-server container not found
because _reload_embedded_outpost ran `docker ps` on the console's own box, where there is no
authentik-server. The remote container was never restarted, so a provider added to the
outpost can answer Authentik "Not Found" until the server restarts.

app.py cannot be imported in a test: the function is cut out of it and run against fakes.
"""

import ast
import pathlib
import re
import shlex
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(APP)


def _src(name):
    return next(ast.get_source_segment(APP, n) for n in _TREE.body
                if isinstance(n, ast.FunctionDef) and n.name == name)


REMOTE_CFG = {'target_mode': 'remote', 'deployed': True,
              'remote': {'host': '10.9.9.9', 'ssh_user': 'ubuntu'}}
LOCAL_CFG = {'target_mode': 'local', 'remote': {}}


class Host:
    """One machine's docker, as `docker ps / restart / inspect` see it."""

    def __init__(self, containers=('authentik-server-1',), health='healthy', ssh_ok=True):
        self.containers = list(containers)
        self.health = health
        self.ssh_ok = ssh_ok
        self.calls = []           # every docker command this machine got

    def docker(self, args):
        self.calls.append(list(args))
        if args[0] == 'ps':
            return '\n'.join(self.containers) + ('\n' if self.containers else '')
        if args[0] == 'inspect':
            return self.health + '\n'
        return ''


def _run(cfg, remote_host, local_host, log):
    """Run the real _reload_embedded_outpost with docker on two fake machines."""

    def _module_run(deploy_cfg, cmd, timeout=120, log_fn=None):
        assert deploy_cfg.get('target_mode') == 'remote'
        if not remote_host.ssh_ok:
            return False, 'ssh: connect to host 10.9.9.9 port 22: Connection timed out'
        argv = shlex.split(cmd)
        assert argv[0] == 'docker', cmd
        return True, remote_host.docker(argv[1:])

    def _run_local(argv, capture_output=True, text=True, timeout=None):
        assert argv[0] == 'docker', argv
        return types.SimpleNamespace(stdout=local_host.docker(argv[1:]), stderr='', returncode=0)

    ns = {
        're': re, 'shlex': shlex,
        'time': types.SimpleNamespace(sleep=lambda s: None),
        'subprocess': types.SimpleNamespace(run=_run_local),
        '_sudo_wrap': lambda argv: argv,
        'load_settings': lambda: {'authentik_deployment': cfg},
        '_get_module_deployment_config': lambda settings, key: settings[key],
        '_module_run': _module_run,
    }
    exec(compile(_src('_reload_embedded_outpost'), 'app.py', 'exec'), ns)
    return ns['_reload_embedded_outpost'](plog=log.append)


def test_remote_authentik_restart_goes_to_the_remote_host():
    """Proof test: red on dev (it looks on the console's own box), green with the fix."""
    remote, local, log = Host(), Host(containers=[]), []
    assert _run(REMOTE_CFG, remote, local, log) is True
    assert ['restart', 'authentik-server-1'] in remote.calls
    assert local.calls == [], 'the console must not run docker for a remote Authentik'
    assert not any('not found' in m for m in log)
    assert any('reloaded' in m and '10.9.9.9' in m for m in log), log


def test_remote_without_the_server_container_says_so_and_names_the_host():
    remote, local, log = Host(containers=[]), Host(), []
    assert _run(REMOTE_CFG, remote, local, log) is False
    assert not any(c[0] == 'restart' for c in remote.calls + local.calls)
    assert any('not found on 10.9.9.9' in m for m in log), log


def test_remote_host_unreachable_is_a_warning_not_a_crash():
    remote, local, log = Host(ssh_ok=False), Host(), []
    assert _run(REMOTE_CFG, remote, local, log) is False
    assert local.calls == []
    assert any('could not list containers on 10.9.9.9' in m for m in log), log


def test_remote_ssh_warning_lines_are_not_taken_for_a_container_name():
    remote, local, log = Host(containers=['Warning: Permanently added 10.9.9.9 to known hosts.',
                                          'authentik-server-1']), Host(containers=[]), []
    assert _run(REMOTE_CFG, remote, local, log) is True
    assert ['restart', 'authentik-server-1'] in remote.calls


def test_remote_waits_for_the_remote_container_to_turn_healthy():
    remote, local, log = Host(health='starting'), Host(), []
    assert _run(REMOTE_CFG, remote, local, log) is True
    assert sum(1 for c in remote.calls if c[0] == 'inspect') == 60   # the full wait, then proceeds
    assert any('not confirmed healthy' in m for m in log), log


def test_local_authentik_is_unchanged():
    remote, local, log = Host(), Host(containers=['authentik-server-1']), []
    assert _run(LOCAL_CFG, remote, local, log) is True
    assert ['restart', 'authentik-server-1'] in local.calls
    assert remote.calls == []
    assert any('reloaded' in m and ' on ' not in m for m in log), log


def test_local_authentik_without_the_container_still_warns():
    remote, local, log = Host(), Host(containers=[]), []
    assert _run(LOCAL_CFG, remote, local, log) is False
    assert any(m.endswith('authentik-server container not found') for m in log), log
