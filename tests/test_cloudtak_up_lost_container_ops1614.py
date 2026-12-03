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
"""CloudTAK Update: one retry when `docker compose up -d` loses a container (ops #1614).

Field (test12, Ubuntu 24.04, Compose v5.8.0, CloudTAK 14.5.1 -> 14.6.0, Dec 1, 2026): the restart
printed "Container cloudtak-api-1 Recreated", then "Error response from daemon: No such container:
<id>", exit 1. The Update rolled back. Pressed again a minute later, it worked.

app.py cannot be imported in a test, so the functions are cut out of it.
"""

import ast
import pathlib
import re
import time

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

LOST = ('Container cloudtak-api-1 Starting\n'
        'Container cloudtak-api-1 Error response from daemon: No such container: '
        'adee0588b2d6f53fc8b62e4bd7707c262fbfd221b78965aa9c966bc53af677e7\n')


def _ns():
    tree = ast.parse(APP)
    want = {'_compose_up_lost_container', '_compose_up_with_retry', '_COMPOSE_LOST_CONTAINER_RE',
            '_update_error_line', '_ANSI_RE', '_UPDATE_NOISE_RE', '_UPDATE_ERROR_RE'}
    parts = []
    for node in tree.body:
        name = getattr(node, 'name', None)
        if name is None and isinstance(node, ast.Assign):
            name = getattr(node.targets[0], 'id', None)
        if name in want:
            parts.append(ast.get_source_segment(APP, node))
    from collections import deque
    ns = {'re': re, 'time': time, 'deque': deque}
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    return ns


class Up:
    def __init__(self, *results):
        self.results, self.calls = list(results), 0

    def __call__(self):
        self.calls += 1
        return self.results.pop(0)


def test_lost_container_message_is_recognised():
    ns = _ns()
    assert ns['_compose_up_lost_container'](LOST)
    assert not ns['_compose_up_lost_container']('Error response from daemon: boom')
    assert not ns['_compose_up_lost_container']('')


def test_lost_container_is_retried_once_and_the_update_goes_on():
    ns, log = _ns(), []
    up = Up((1, LOST), (0, 'done'))
    rc, out = ns['_compose_up_with_retry'](up, log.append, wait=0, sleep=lambda s: None)
    assert (rc, out) == (0, 'done')
    assert up.calls == 2
    assert any('once more' in l for l in log)


def test_lost_container_twice_still_fails_so_the_rollback_runs():
    ns = _ns()
    up = Up((1, LOST), (1, LOST))
    rc, _ = ns['_compose_up_with_retry'](up, lambda m: None, wait=0, sleep=lambda s: None)
    assert rc == 1 and up.calls == 2


def test_other_failures_are_not_retried():
    ns = _ns()
    up = Up((1, 'Error response from daemon: port is already allocated'))
    rc, _ = ns['_compose_up_with_retry'](up, lambda m: None, wait=0, sleep=lambda s: None)
    assert rc == 1 and up.calls == 1


def test_success_is_not_retried():
    ns = _ns()
    up = Up((0, 'ok'))
    assert ns['_compose_up_with_retry'](up, lambda m: None)[0] == 0 and up.calls == 1


def test_both_update_branches_use_the_retry():
    i = APP.index('━━━ Restarting on the new build ━━━')
    local = APP.index('━━━ Restarting on the new build ━━━', i + 10)
    assert '_compose_up_with_retry(' in APP[i:i + 800]
    assert '_compose_up_with_retry(' in APP[local:local + 600]
