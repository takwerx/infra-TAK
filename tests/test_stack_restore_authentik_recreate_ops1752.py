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
"""A full-stack Restore must put Authentik back on the tag the restored files name (ops #1752).

The Restore put the old database and the old compose file back, then ran `docker start` on the
existing Authentik containers. A box that had moved to 2026.11.0 after the backup kept running the
2026.11.0 image on a 2026.8.7 compose file; the 2026.11.0 server migrated the restored data forward
again. The Restore now runs `docker compose up -d` in ~/authentik (under the compose lock), which
recreates the containers whose image differs, and then checks what the server really runs.

The helper runs here against a model of Docker that keeps the one fact that matters: `docker start`
never changes an image, `docker compose up -d` recreates a container on the compose file's tag.
"""
import ast
import pathlib
import re
import subprocess as _real_subprocess
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
NAMES = ['authentik-server-1', 'authentik-worker-1']


class FakeDocker:
    """Containers as {name: tag}. The compose file's tag is `compose_tag`."""

    def __init__(self, running_tag, compose_tag, up_rc=0):
        self.c = {'authentik-server-1': running_tag, 'authentik-worker-1': running_tag,
                  'authentik-ldap-1': running_tag}
        self.compose_tag, self.up_rc, self.calls = compose_tag, up_rc, []

    def run(self, argv, **kw):
        a = [str(x) for x in argv]
        self.calls.append(a)
        done = lambda rc=0, o='': _real_subprocess.CompletedProcess(a, rc, o, '')
        assert a[0] == 'docker', a
        if a[1] == 'start':
            return done()                      # a start never changes an image
        if a[1] == 'inspect':
            return done(0, 'ghcr.io/goauthentik/server:%s\n' % self.c[a[-1]])
        raise AssertionError(a)

    def compose(self, args, holder, plog, cwd, timeout=120, wait=0):
        self.calls.append(['docker', 'compose'] + list(args) + ['(cwd=%s)' % cwd, '(holder=%s)' % holder])
        if self.up_rc:
            return _real_subprocess.CompletedProcess(args, self.up_rc, 'pull access denied', '')
        assert args == ['up', '-d']
        self.c = {n: self.compose_tag for n in self.c}
        return _real_subprocess.CompletedProcess(args, 0, '', '')


def _helper(tmp_path, fake, *, lock_busy=False, remote=False, compose_file=True, tags_ok=True):
    ak = tmp_path / 'authentik'
    ak.mkdir(exist_ok=True)
    if compose_file:
        (ak / 'docker-compose.yml').write_text('services: {}\n')
    tree = ast.parse(APP)
    want = {'_stack_restore_authentik_up', '_STACK_RESTORE_AK_COMPOSE_FILES'}
    parts = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in want:
            parts.append(ast.get_source_segment(APP, node))
        elif isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', None) in want:
            parts.append(ast.get_source_segment(APP, node))
    assert len(parts) == 2, 'the console has no _stack_restore_authentik_up'
    logs = []
    ns = {
        'os': types.SimpleNamespace(path=types.SimpleNamespace(
            join=lambda *a: '/'.join(a), exists=lambda p: __import__('os').path.exists(p),
            expanduser=lambda p: str(ak))),
        'subprocess': types.SimpleNamespace(run=fake.run),
        '_sudo_wrap': lambda c: list(c),
        'load_settings': lambda: {},
        '_get_module_deployment_config': lambda s, k: {'target_mode': 'remote' if remote else 'local'},
        '_AK_COMPOSE_LOCK_WAIT_LONG_S': 420,
        '_ak_compose_run_locked': (lambda *a, **k: None) if lock_busy else fake.compose,
        '_ak_resolved_authentik_tags': lambda d: (tags_ok, {fake.compose_tag, fake.compose_tag}, ''),
    }
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    return ns['_stack_restore_authentik_up'], logs


def _starts(fake):
    return [c for c in fake.calls if c[:2] == ['docker', 'start']]


def test_restore_after_a_family_move_leaves_the_server_on_the_restored_tag(tmp_path):
    """The exact path in the issue: backup on 2026.8.7, box moved to 2026.11.0, Restore."""
    d = FakeDocker(running_tag='2026.11.0', compose_tag='2026.8.7')
    up, logs = _helper(tmp_path, d)
    failed = up(NAMES, logs.append)
    assert failed == [], logs
    assert d.c['authentik-server-1'] == '2026.8.7' and d.c['authentik-worker-1'] == '2026.8.7'
    assert d.c['authentik-ldap-1'] == '2026.8.7'      # the outpost moves with the server
    assert not _starts(d)                              # no plain `docker start` of the newer containers
    assert any('(holder=stack-restore)' in ' '.join(c) for c in d.calls)   # taken under the compose lock


def test_restore_on_the_same_tag_changes_nothing_and_succeeds(tmp_path):
    d = FakeDocker(running_tag='2026.8.7', compose_tag='2026.8.7')
    up, logs = _helper(tmp_path, d)
    assert up(NAMES, logs.append) == []
    assert set(d.c.values()) == {'2026.8.7'}


def test_a_server_still_on_the_newer_tag_is_reported_never_hidden(tmp_path):
    """If compose did not move the server (a fake that ignores `up`), the result says so."""
    d = FakeDocker(running_tag='2026.11.0', compose_tag='2026.8.7')
    d.compose = lambda args, *a, **k: _real_subprocess.CompletedProcess(args, 0, '', '')   # up does nothing
    up, logs = _helper(tmp_path, d)
    failed = up(NAMES, logs.append)
    assert failed == ['authentik-version']
    text = ' '.join(logs)
    assert '2026.11.0' in text and '2026.8.7' in text and 'docker compose up -d' in text


def test_compose_up_failure_is_reported_and_the_old_start_is_the_fallback(tmp_path):
    d = FakeDocker(running_tag='2026.11.0', compose_tag='2026.8.7', up_rc=1)
    up, logs = _helper(tmp_path, d)
    failed = up(NAMES, logs.append)
    assert failed == ['authentik-recreate']
    assert len(_starts(d)) == 2                         # Authentik is not left down
    assert 'pull access denied' in ' '.join(logs)


def test_a_busy_compose_lock_is_reported_and_the_old_start_is_the_fallback(tmp_path):
    d = FakeDocker(running_tag='2026.11.0', compose_tag='2026.8.7')
    up, logs = _helper(tmp_path, d, lock_busy=True)
    assert up(NAMES, logs.append) == ['authentik-recreate']
    assert len(_starts(d)) == 2 and 'compose lock' in ' '.join(logs)


@pytest.mark.parametrize('remote,compose_file', [(True, True), (False, False)])
def test_remote_authentik_or_no_compose_file_keeps_docker_start(tmp_path, remote, compose_file):
    d = FakeDocker(running_tag='2026.11.0', compose_tag='2026.8.7')
    up, logs = _helper(tmp_path, d, remote=remote, compose_file=compose_file)
    assert up(NAMES, logs.append) == []
    assert len(_starts(d)) == 2 and not any(c[:2] == ['docker', 'compose'] for c in d.calls)


def test_tags_that_compose_cannot_resolve_do_not_fail_the_restore(tmp_path):
    """An empty tag set means 'could not tell' (a non-ghcr image), never 'wrong'."""
    d = FakeDocker(running_tag='2026.11.0', compose_tag='2026.8.7')
    up, logs = _helper(tmp_path, d, tags_ok=False)
    assert up(NAMES, logs.append) == []


# ── the Restore itself uses it, after the databases, for Authentik only ─────────────────────────

def _restore_src():
    return re.search(r'^def _stack_restore\(.*?(?=^@app\.route)', APP, re.S | re.M).group(0)


def test_restore_starts_authentik_through_the_helper_and_the_rest_with_docker_start():
    src = _restore_src()
    assert "if mod == 'authentik':" in src
    assert 'failed.extend(_stack_restore_authentik_up(names, plog))' in src
    start = src[src.index("if mod == 'authentik':"):]
    assert "['docker', 'start', n]" in start.split('else:', 1)[1]       # other modules: unchanged
    assert start.index('_stack_restore_authentik_up') < start.index("['docker', 'start', n]")


def test_the_start_step_comes_after_the_database_restore():
    src = _restore_src()
    assert src.index('# 4. Module databases.') < src.index('_stack_restore_authentik_up(names, plog)')
    assert src.index('# 5. Start back up') < src.index('_stack_restore_authentik_up(names, plog)')
