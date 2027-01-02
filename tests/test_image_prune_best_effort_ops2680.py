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
"""A slow `docker image prune` must not fail a TAK Portal update that built fine (ops #2680).

Found on test12 (2.1.11 -> 2.1.13): the console Update ended `failed` with
`TimeoutExpired ... docker image prune -f timed out after 30 seconds` at "Step 2/2". The portal
was running 2.1.13 afterwards. The prune is housekeeping after a good rebuild, and the bare
`subprocess.run(..., timeout=30)` let its timeout escape.

app.py cannot be imported in a test, so the helper is cut out of it.
"""

import ast
import pathlib
import subprocess

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_NAMES = {'_IMAGE_PRUNE_TIMEOUT', '_prune_images_best_effort'}


def _ns(fake_run):
    tree = ast.parse(APP)
    body = []
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and n.name in _NAMES:
            body.append(n)
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', None) in _NAMES for t in n.targets):
            body.append(n)
    assert {getattr(n, 'name', None) or n.targets[0].id for n in body} == _NAMES
    fake_subprocess = type('S', (), {'run': staticmethod(fake_run),
                                     'TimeoutExpired': subprocess.TimeoutExpired,
                                     'CompletedProcess': subprocess.CompletedProcess})
    ns = {'subprocess': fake_subprocess}
    exec(compile(ast.Module(body=body, type_ignores=[]), 'app.py', 'exec'), ns)
    return ns


def _cp(rc=0, out='', err=''):
    return subprocess.CompletedProcess(['docker'], rc, out, err)


def test_a_timed_out_prune_does_not_raise():
    def run(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw['timeout'])
    ns = _ns(run)
    why = ns['_prune_images_best_effort'](cwd='/tmp')
    assert 'timed out' in why


def test_a_failed_prune_does_not_raise_and_says_why():
    ns = _ns(lambda argv, **kw: _cp(1, '', 'Error response from daemon: conflict\nprune already running'))
    why = ns['_prune_images_best_effort']()
    assert why == 'prune already running'


def test_docker_missing_does_not_raise():
    def run(argv, **kw):
        raise FileNotFoundError(2, 'No such file or directory', 'docker')
    ns = _ns(run)
    assert ns['_prune_images_best_effort']() != ''


def test_a_clean_prune_returns_empty_and_uses_wrap_cwd_and_budget():
    seen = {}

    def run(argv, **kw):
        seen['argv'], seen['kw'] = argv, kw
        return _cp(0, 'Total reclaimed space: 0B')
    ns = _ns(run)
    out = ns['_prune_images_best_effort'](cwd='/srv/portal', wrap=lambda a: ['sudo', '-n'] + a)
    assert out == ''
    assert seen['argv'] == ['sudo', '-n', 'docker', 'image', 'prune', '-f']
    assert seen['kw']['cwd'] == '/srv/portal'
    assert seen['kw']['timeout'] == ns['_IMAGE_PRUNE_TIMEOUT'] > 30


def test_portal_update_uses_the_helper_and_has_no_bare_prune():
    start = APP.index('def _takportal_run_update(')
    body = APP[start:APP.index("@app.route('/api/takportal/update/status')", start)]
    assert '_prune_images_best_effort(cwd=portal_dir, wrap=_sudo_wrap)' in body
    assert "'image', 'prune'" not in body
