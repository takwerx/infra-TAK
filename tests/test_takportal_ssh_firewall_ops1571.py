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
"""ops #1571 (infra-TAK #861): TAK Portal cannot reach the host's sshd through a firewall that narrows 22.

The TAK Server deploy opens 22 to everyone, but an operator may limit it to admin addresses (ufw default
deny). TAK Portal then times out on SSH from its Docker network and reports "SSH connected but
privileged commands are not available" for a connection that never opened. The console now allows
port 22 from the networks TAK Portal is on (the same CIDRs the portal key's from= allows), and only those.
app.py cannot be imported in a test, so the helpers are cut out of it and run against stubs.
"""

import ast
import os
import pathlib
import re
import subprocess

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _segment(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found at module level in app.py')


class Box:
    """A box with a TAK Portal on two Docker networks. `ufw` records what the console asks the firewall."""

    def __init__(self, portal=True, key=True, tak=True, backend='ufw', sources=('172.19.0.0/16', '172.23.0.0/16'),
                 fail=()):
        self.portal, self.key, self.tak, self.backend = portal, key, tak, backend
        self.sources, self.fail = list(sources), set(fail)
        self.calls, self.log = [], []

    def ns(self):
        box = self
        ns = {'os': os, 're': re, 'subprocess': subprocess}
        ns['_sudo_wrap'] = lambda cmd: list(cmd)
        ns['_fw_backend'] = lambda: box.backend

        def run(cmd, **kw):
            box.calls.append(list(cmd))
            src = cmd[3] if cmd[:3] == ['ufw', 'allow', 'from'] else None
            rc = 1 if src in box.fail else 0
            return subprocess.CompletedProcess(cmd, rc, stdout='Rule added\n' if not rc else '',
                                               stderr='ERROR: boom\n' if rc else '')
        ns['subprocess'] = type('S', (), {'run': staticmethod(run), 'CompletedProcess': subprocess.CompletedProcess})
        ns['_takportal_web_running'] = lambda: box.portal
        ns['_takportal_ssh_from_sources'] = lambda: list(box.sources)
        real_isdir, real_exists = os.path.isdir, os.path.exists
        ns['os'] = type('O', (), {
            'path': type('P', (), {
                'expanduser': staticmethod(lambda p: p.replace('~', '/home/takwerx')),
                'isdir': staticmethod(lambda p: box.tak if p == '/opt/tak' else real_isdir(p)),
                'exists': staticmethod(lambda p: box.key if p.endswith('tak_ssh_ed25519.pub') else real_exists(p)),
            })})
        for name in ('_TAKPORTAL_SSH_PORT', '_fw_allow_from', '_heal_takportal_ssh_firewall'):
            exec(compile(_segment(name), f'app.py:{name}', 'exec'), ns)
        return ns

    def heal(self):
        return self.ns()['_heal_takportal_ssh_firewall'](self.log.append)

    def asked(self):
        return [c for c in self.calls if c[:3] == ['ufw', 'allow', 'from']]


def test_the_portals_networks_are_allowed_to_reach_ssh_and_only_those():
    box = Box()
    assert box.heal() == ['172.19.0.0/16', '172.23.0.0/16']
    assert box.asked() == [['ufw', 'allow', 'from', '172.19.0.0/16', 'to', 'any', 'port', '22', 'proto', 'tcp'],
                           ['ufw', 'allow', 'from', '172.23.0.0/16', 'to', 'any', 'port', '22', 'proto', 'tcp']]
    assert not any('Anywhere' in ' '.join(c) or '0.0.0.0' in ' '.join(c) or '172.16.0.0/12' in ' '.join(c)
                   for c in box.calls)
    assert len(box.log) == 2 and all('may reach SSH' in l for l in box.log)


def test_firewalld_gets_a_source_scoped_rich_rule():
    box = Box(backend='firewalld', sources=('172.23.0.0/16',))
    assert box.heal() == ['172.23.0.0/16']
    rich = [c for c in box.calls if any('--add-rich-rule' in a for a in c)]
    assert len(rich) == 1 and 'source address="172.23.0.0/16"' in ' '.join(rich[0]) and 'port="22"' in ' '.join(rich[0])


def test_nothing_is_opened_without_a_running_portal_its_key_a_local_tak_a_firewall_or_a_network():
    for kw in ({'portal': False}, {'key': False}, {'tak': False}, {'backend': None}, {'sources': ()}):
        box = Box(**kw)
        assert box.heal() == [] and box.calls == [], kw


def test_a_refused_rule_is_said_and_the_next_network_is_still_tried():
    box = Box(fail=('172.19.0.0/16',))
    assert box.heal() == ['172.23.0.0/16']
    assert len(box.asked()) == 2
    assert any(l.startswith('⚠ could not open SSH (22/tcp) for TAK Portal network 172.19.0.0/16') for l in box.log)


def test_it_never_raises_when_the_network_list_fails():
    box = Box()
    ns = box.ns()

    def boom():
        raise RuntimeError('docker down')
    ns['_takportal_ssh_from_sources'] = boom
    assert ns['_heal_takportal_ssh_firewall'](box.log.append) == []
    assert any('skipped' in l for l in box.log)


def test_it_runs_at_every_console_start_and_after_the_portal_ssh_setup():
    start = APP[APP.index('def _startup_migrations('):]
    assert '_heal_takportal_ssh_firewall(' in start
    setup = APP[APP.index('def _takportal_setup_ssh('):]
    setup = setup[:setup.index('\ndef ', 10)]
    trust = setup.index('_takportal_trust_portal_key(pub_content, log_fn=log_fn)')
    assert trust < setup.index('_heal_takportal_ssh_firewall(log_fn)') < setup.index('Copy keypair into running container')


def test_it_opens_a_door_in_the_firewall_not_in_sshd_the_key_line_still_limits_who_gets_in():
    """The firewall rule and the key's from= use the same networks, so nothing wider than the portal gets a path."""
    assert '_takportal_ssh_from_sources()' in _segment('_heal_takportal_ssh_firewall')
    assert '_takportal_ssh_from_sources()' in _segment('_takportal_trust_portal_key')
