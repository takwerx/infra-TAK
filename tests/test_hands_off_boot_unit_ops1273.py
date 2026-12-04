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
"""Hands off must hold across a reboot (ops #1273, public #739).

Found on a real reboot of a test box with hands off ON for Authentik, TAK Portal and CloudTAK and one
container of each stopped: 65 seconds after boot all three were running again. Cause:
docker-stagger.service (written by the console) stops and starts every one of these containers at every
boot, hands off or not. Now a module that is hands off is left out of that unit, and the hands-off switch
rewrites the unit so it follows the switch.
"""
import ast
import base64
import importlib.util
import os
import pathlib
import re
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

CONTAINERS = ['authentik-postgresql-1', 'authentik-server-1', 'authentik-worker-1', 'authentik-ldap-1',
              'tak-portal', 'tak-portal-worker', 'tak-portal-postgres',
              'cloudtak-postgis-1', 'cloudtak-api-1', 'cloudtak-tiles-1', 'cloudtak-events-1',
              'cloudtak-store-1', 'cloudtak-media-1']
GROUPS = {'authentik': [c for c in CONTAINERS if c.startswith('authentik')],
          'takportal': [c for c in CONTAINERS if c.startswith('tak-portal')],
          'cloudtak': [c for c in CONTAINERS if c.startswith('cloudtak')]}


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops1273', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()


def _cut(*names):
    body = [n for n in TREE.body
            if (isinstance(n, ast.FunctionDef) and n.name in names)
            or (isinstance(n, ast.Assign) and any(getattr(t, 'id', None) in names for t in n.targets))]
    found = {n.name if isinstance(n, ast.FunctionDef) else n.targets[0].id for n in body}
    assert found == set(names), f'missing in app.py: {set(names) - found}'
    return compile(ast.Module(body=body, type_ignores=[]), 'app.py', 'exec')


def _run_writer(hands_off):
    """Runs the real _update_boot_stagger_service with the three modules in `hands_off` switched on.
    Returns (unit texts written, privileged command chains run)."""
    writes, chains = [], []
    ns = {'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True, join=os.path.join)),
          'subprocess': types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(
              returncode=0, stdout='\n'.join(CONTAINERS))),
          '_sudo_wrap': lambda a: a, '_takportal_dir': lambda: '/home/takwerx/TAK-Portal',
          '_takportal_project_containers': lambda all_states=True: [{'name': n} for n in GROUPS['takportal']],
          '_module_hands_off': lambda key, settings=None: key in hands_off,
          '_write_priv': lambda path, text: writes.append(text), 'BrokerError': Exception,
          '_run_priv_chain': lambda *a, **k: chains.append(a)}
    names = ['_BOOT_STAGGER_STOP_TIMEOUT', '_BOOT_STAGGER_START_TIMEOUT', '_boot_stagger_unit_text',
             '_update_boot_stagger_service']
    exec(_cut(*names), ns)
    ns['_update_boot_stagger_service']()
    return writes, chains


def _broker_allows(text):
    return B._evaluate({'op': 'write', 'path': f'{B.UNIT_DIR}/docker-stagger.service', 'mode': 'w',
                        'content_b64': base64.b64encode(text.encode()).decode()})[0] == 'ALLOW'


def test_with_no_switch_the_boot_unit_still_handles_every_module():
    writes, _ = _run_writer(set())
    assert len(writes) == 1
    for c in CONTAINERS:
        assert c in writes[0], c


def test_a_hands_off_module_is_left_out_of_the_boot_unit_and_the_others_stay():
    for off in ('authentik', 'takportal', 'cloudtak'):
        writes, _ = _run_writer({off})
        assert len(writes) == 1, off
        text = writes[0]
        for c in GROUPS[off]:
            assert not re.search(rf'(?<![\w-]){re.escape(c)}(?![\w-])', text), (off, c)
        for other, names in GROUPS.items():
            if other != off:
                for c in names:
                    assert c in text, (off, other, c)
        assert _broker_allows(text), off     # the root broker still accepts the shorter unit


def test_with_every_module_hands_off_the_boot_unit_is_removed_so_dockers_own_policy_decides():
    writes, chains = _run_writer({'authentik', 'takportal', 'cloudtak'})
    assert writes == []
    flat = str(chains)
    assert 'docker-stagger' in flat and "'rm'" in flat and "'disable'" in flat


def test_the_hands_off_switch_rewrites_the_boot_unit_when_it_is_flipped():
    i = APP.index("def hands_off_set_api")
    block = APP[i:i + 1800]
    assert '_update_boot_stagger_service()' in block
    assert block.index('save_settings(settings)') < block.index('_update_boot_stagger_service()')
