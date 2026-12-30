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
"""Rotate Root CA swaps the client certs that CloudTAK and Node-RED cache (ops #2825).

The root rotation drops every old CA from TAK's truststore. CloudTAK keeps its own TAK client
cert (cloudtak-svc-bootstrap) in its database, so its link to TAK Server stayed down after a
root rotation until the next console start after a version change. Only the intermediate
rotation called `_rotate_refresh_integrations`.
"""

import ast
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _func(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} not found in app.py')


def test_rotate_rootca_refreshes_integrations_after_the_tak_restart():
    body = _func('takserver_rotate_rootca')
    assert '_rotate_refresh_integrations(log)' in body, 'the root rotation no longer swaps CloudTAK\'s cert'
    assert body.index("run('systemctl restart takserver 2>&1')") < body.index('_rotate_refresh_integrations(log)')
    assert body.index('_rotate_refresh_integrations(log)') < body.index('ROOT CA ROTATION COMPLETE')


def test_rotate_rootca_resets_cloudtak_user_certs_from_the_dropped_ca():
    body = _func('takserver_rotate_rootca')
    assert body.index('_rotate_refresh_integrations(log)') < body.index('_cloudtak_reset_foreign_profile_certs(')
    assert body.index('_cloudtak_reset_foreign_profile_certs(') < body.index('_cloudtak_signout_users(')
    assert body.index('_cloudtak_signout_users(') < body.index('ROOT CA ROTATION COMPLETE')


def test_the_cloudtak_user_cert_reset_never_fails_the_rotation():
    # The refresh sits inside the job's try; a CloudTAK error must log, not mark the rotation failed.
    body = _func('takserver_rotate_rootca')
    seg = body[body.index('_cloudtak_local_with_local_tak()') - 80:body.index('ROOT CA ROTATION COMPLETE')]
    assert 'except Exception' in seg
    assert 'CloudTAK user cert check skipped' in seg


def test_the_refresh_swaps_cloudtak_cert_and_restarts_nodered():
    body = _func('_rotate_refresh_integrations')
    assert '_cloudtak_tak_cert_heal(log=log)' in body
    assert "'restart', 'nodered'" in body
