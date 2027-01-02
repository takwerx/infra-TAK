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
"""A fresh Authentik deploy gives the server its base URL on the first start (ops #3136).

Authentik 2026.11 refuses to start a bootstrapped install that has no base URL ("No base URL is
configured"). A remote deploy waits for the server to be healthy in one `docker compose up`, so the
deploy failed. Both deploys now write AUTHENTIK_WEB__BASE_URL into the .env they generate.
https://docs.goauthentik.io/docs/releases/2026.11
"""

import ast
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
TREE = ast.parse((REPO / 'app.py').read_text(encoding='utf-8'))
URLS = ['https://tak.example.org', 'https://tak.example.org:8443', 'http://203.0.113.7:9090']


def _env(deploy, url):
    """The .env text that `deploy` generates, from its own `env_content` expression."""
    func = next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == deploy)
    assigns = {}
    for n in ast.walk(func):
        if isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', '') in ('ak_base', 'env_content'):
            assigns.setdefault(n.targets[0].id, []).append(n.value)
    ns = {'settings': {'fqdn': 'example.org'}, '_get_authentik_base_url': lambda s: url,
          'pg_pass': 'p', 'secret_key': 's', 'ldap_svc_pass': 'l', 'bootstrap_pass': 'b',
          'bootstrap_token': 't', 'AK_TASK_EXPIRATION': 'days=3', '_trusted_cidrs': '127.0.0.1/32',
          'cookie_line': '', '_AK_DIRECT_ENV_COMMENT': [], '_AK_DIRECT_ENV_LINES': []}

    def value(node):
        return eval(compile(ast.Expression(node), 'app.py', 'eval'), ns)

    if deploy == '_run_authentik_deploy_remote':
        ns['ak_base'] = value(assigns['ak_base'][0])
    assert len(assigns['env_content']) == 1
    text = value(assigns['env_content'][0])
    return dict(line.split('=', 1) for line in text.splitlines() if '=' in line and not line.startswith('#'))


@pytest.mark.parametrize('url', URLS)
@pytest.mark.parametrize('deploy', ['run_authentik_deploy', '_run_authentik_deploy_remote'])
def test_a_generated_env_gives_authentik_its_base_url(deploy, url):
    env = _env(deploy, url)
    assert env.get('AUTHENTIK_WEB__BASE_URL') == url
    assert env['AUTHENTIK_HOST'] == url
    assert env['AUTHENTIK_BOOTSTRAP_TOKEN'] == 't'      # the setting that makes the base URL mandatory
