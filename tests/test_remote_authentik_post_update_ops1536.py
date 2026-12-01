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
"""Post-update hardening for an Authentik on a second server never ran (ops #1536).

``_auto_authentik_ports_remote`` handed the WHOLE deployment config to ``_ssh_probe``.
``_ssh_probe`` reads ``host`` at the top level of what it gets, and the host of a second
server sits under ``remote``. So every call answered ``host not set`` and ran nothing, while
the journal still printed ``remote Authentik port hardening complete``. The pass has been
that way since v10.0.5-alpha.

The fix removes the pass. Repairing it would have run ``ufw deny 9090/tcp`` on the second
server, and the console reaches Authentik there on port 9090. The port lock already limits
the Authentik ports on every console start.

These tests read app.py as text and as a syntax tree (no import of app).
"""

import ast
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

# Helpers that hand back a deployment config: {'target_mode': ..., 'remote': {...}, ...}.
# Their result is NOT a host config. A host config is the `remote` part of it.
_DEPLOYMENT_CONFIG_GETTERS = {'_get_module_deployment_config', '_module_deployment_defaults'}


def _call_name(node):
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        return node.func.id
    return None


def _ssh_probe_calls_with_a_deployment_config():
    """(line, function, variable) for every _ssh_probe(VAR, ...) where VAR came straight
    from a deployment-config getter in the same function."""
    found = []
    for fn in ast.walk(TREE):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        deployment_vars = set()
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign) and _call_name(node.value) in _DEPLOYMENT_CONFIG_GETTERS:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        deployment_vars.add(target.id)
        if not deployment_vars:
            continue
        for node in ast.walk(fn):
            if (_call_name(node) == '_ssh_probe' and node.args
                    and isinstance(node.args[0], ast.Name)
                    and node.args[0].id in deployment_vars):
                found.append((node.lineno, fn.name, node.args[0].id))
    return sorted(set(found))


def _function_source(name):
    for node in ast.walk(TREE):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    return None


def test_ssh_probe_reads_host_at_the_top_level_so_it_needs_the_remote_part():
    """The cause: _ssh_probe answers 'host not set' for a deployment config."""
    src = _function_source('_ssh_probe')
    assert src is not None
    assert "host = (host_cfg.get('host') or '').strip()" in src
    assert "return False, 'host not set'" in src


def test_no_ssh_probe_call_gets_a_whole_deployment_config():
    """Proof test (ops #1536): red on dev (two calls in the post-update step), green with the fix.

    A deployment config is {'target_mode', 'remote': {host, ssh_user, ...}}. Passing it to
    _ssh_probe gives 'host not set' and nothing runs. Use _module_run(cfg, cmd) (it picks the
    remote part) or pass cfg['remote'].
    """
    offenders = _ssh_probe_calls_with_a_deployment_config()
    assert offenders == [], (
        '_ssh_probe(<whole deployment config>, ...) always answers "host not set": '
        + ', '.join('line %d in %s() passes %s' % o for o in offenders))


def test_post_update_pass_for_remote_authentik_is_gone():
    """The pass never ran and, if it had, its ufw block denies 9090 (the console's own way in)."""
    assert '_auto_authentik_ports_remote' not in APP
    assert 'remote Authentik port hardening complete' not in APP
    assert 'remote-ak UFW' not in APP


def test_the_other_remote_post_update_pass_still_runs():
    """Node-RED's remote pass goes through _module_run and is untouched."""
    assert 'def _auto_nodered_image_remote():' in APP
    assert '_ok, _out = _module_run(_nr_cfg, _cmd, timeout=1800)' in APP


def test_local_authentik_port_hardening_still_runs_after_update():
    """The local pass (compose rebind to 127.0.0.1) is not part of this change."""
    assert 'Post-update: hardening Authentik port bindings to 127.0.0.1' in APP
    assert 'Post-update: Authentik containers recreated with 127.0.0.1 bindings' in APP
