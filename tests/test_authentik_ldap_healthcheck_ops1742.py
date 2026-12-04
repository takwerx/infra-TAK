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
"""The LDAP outpost's compose healthcheck must not need wget (ops #1742, Authentik 2026.11.0).

Found on a box test of Authentik 2026.8.7 -> 2026.11.0 (Ubuntu 22.04, the real Update button):
the LDAP outpost container went `(unhealthy)` and stayed there. Our compose called
`wget --spider http://localhost:9300/outpost.goauthentik.io/ping`; the 2026.11.0 LDAP image has no
wget (`docker exec ... wget` returns 127). LDAP binds still worked. What it broke: the console's
"Authentik healthy" flag, the OS-upgrade preflight (refuses on any unhealthy container), a 300 s
wait in every Authentik deploy, and two probes that ran `docker exec authentik-ldap-1 wget` and
read the failure as "NAT hairpin" (which sends the outpost through the host-gateway move).

The image's own check, `/ldap healthcheck`, exists in the 2026.5.9, 2026.8.7 and 2026.11.0 images
(read from `docker image inspect` on the test box). app.py cannot be imported in a test, so the
patcher is cut out of it and run: the code under test is the shipped text.
"""

import ast
import pathlib
import re

import pytest

yaml = pytest.importorskip('yaml')

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_WANT = {'_yaml_duplicate_keys', '_ensure_authentik_compose_patches', '_authentik_loopback_port',
         '_authentik_volume_is_docker_socket', '_authentik_strip_docker_socket',
         '_authentik_redis_image_target'}
TARGET = {'test': ['CMD', '/ldap', 'healthcheck'], 'start_period': '30s', 'interval': '30s',
          'timeout': '5s', 'retries': 3}

# A customer's compose as infra-TAK wrote it before this change: the wget healthcheck on ldap.
OLD = """services:
  postgresql:
    image: docker.io/library/postgres:16-alpine
    command: postgres
    healthcheck:
      test: [CMD-SHELL, pg_isready]
      interval: 30s
  server:
    image: ghcr.io/goauthentik/server:${AUTHENTIK_TAG:-2026.8.7}
    command: server
  worker:
    image: ghcr.io/goauthentik/server:${AUTHENTIK_TAG:-2026.8.7}
    command: worker
  ldap:
    image: ghcr.io/goauthentik/ldap:${AUTHENTIK_TAG:-2026.8.7}
    ports: ['127.0.0.1:389:3389']
    healthcheck:
      test: ["CMD", "wget", "--spider", "-q", "http://localhost:9300/outpost.goauthentik.io/ping"]
      start_period: 30s
      interval: 30s
      timeout: 5s
      retries: 3
volumes:
  database: {}
"""


def _load():
    parts = []
    for node in ast.parse(APP).body:
        if isinstance(node, ast.FunctionDef) and node.name in _WANT:
            parts.append(ast.get_source_segment(APP, node))
    assert len(parts) == len(_WANT), 'a function under test was renamed or removed'
    consts = [ast.get_source_segment(APP, n) for n in ast.parse(APP).body
              if isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', '') == '_DOCKER_SOCKET_PATHS']
    ns = {
        'os': __import__('os'), 're': re,
        '_authentik_pg_command_for_ram': lambda ram: ('postgres -c max_connections=500 -c shared_buffers=2GB', 'test-tier'),
        '_local_ram_mb': lambda: 16000,
        'AUTHENTIK_REDIS_IMAGE': 'docker.io/library/redis:8.12.0-alpine',
        '_ensure_authentik_compose_patches_legacy': lambda *a, **k: pytest.fail('legacy patcher reached'),
    }
    exec(compile('\n\n'.join(consts + parts), 'app.py', 'exec'), ns)
    return ns


NS = _load()


def _patch(path):
    log = []
    return NS['_ensure_authentik_compose_patches'](str(path), log.append), log


def test_old_wget_healthcheck_on_a_customer_compose_is_converged(tmp_path):
    f = tmp_path / 'docker-compose.yml'
    f.write_text(OLD)
    changed, log = _patch(f)
    assert changed, log
    hc = yaml.safe_load(f.read_text())['services']['ldap']['healthcheck']
    assert hc == TARGET, hc
    assert 'wget' not in f.read_text()
    assert any('LDAP outpost healthcheck' in l for l in log), log


def test_second_run_changes_nothing(tmp_path):
    f = tmp_path / 'docker-compose.yml'
    f.write_text(OLD)
    _patch(f)
    first = f.read_text()
    changed, log = _patch(f)
    assert not changed and f.read_text() == first, log


def test_compose_with_no_ldap_service_gets_none_added(tmp_path):
    f = tmp_path / 'docker-compose.yml'
    f.write_text(OLD.split('  ldap:')[0] + 'volumes:\n  database: {}\n')
    _patch(f)
    assert 'ldap' not in yaml.safe_load(f.read_text())['services']


def test_the_two_compose_templates_use_the_images_own_check():
    # the full template and the text injected into an existing compose
    assert '"wget", "--spider"' not in APP and '\\"wget\\", \\"--spider\\"' not in APP
    assert APP.count('test: ["CMD", "/ldap", "healthcheck"]') == 1
    assert APP.count('[\\"CMD\\", \\"/ldap\\", \\"healthcheck\\"]') == 1


def test_no_probe_runs_wget_inside_the_ldap_container():
    # the 2026.11.0 LDAP image has no wget: exec returns 127 and the probe read it as "hairpin"
    bad = [m.group(0) for m in re.finditer(r"\[[^\]]*'authentik-ldap-1'[^\]]*'wget'[^\]]*\]", APP, re.S)]
    assert not bad, bad
    assert APP.count("'authentik-server-1', 'python3', '-c',") >= 2
