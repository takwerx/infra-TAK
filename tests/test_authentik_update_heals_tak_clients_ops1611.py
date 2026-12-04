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
"""The Authentik Update button asks for the TAK client heal at its end (ops #1611).

The button's `docker compose down` and `up -d` recreate the LDAP outpost under a running TAK Server,
and TAK's HTTPS side then sometimes keeps a dead LDAP connection: every LDAP user has no groups, so
CloudTAK shows empty mission lists and ATAK shows its data feeds as removed. Authentik Reconfigure
and Update Now ask for the heal at their end. The button did not: only the console's 10-minute
monitor noticed, 0 to 10 minutes late, then waited its own HTTPS check.

Proofs, all against the shipped text of app.py (cut out by name, run against fakes):
  1. a local update that worked starts the heal thread, with the outpost start times read BEFORE the
     recreate (so an update that restarted nothing is told apart from one that did);
  2. a local update that failed or was refused starts no heal;
  3. a remote update that worked starts the heal thread, with no start times (the remote host's
     containers cannot be read from here, so the request is always made);
  4. the thread's helper waits for Authentik to settle, then asks for the heal, labelled as the
     Update button, and never raises (an error there must not fail an update that worked);
  5. Reconfigure's own wording and request are unchanged.
"""

import ast
import contextlib
import importlib.util
import pathlib
import re
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
TESTS = pathlib.Path(__file__).resolve().parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

HEAL = '_authentik_update_heal_tak_clients'
HEAL_BASE = '_authentik_reconfigure_heal_tak_clients'


def _load(name):
    spec = importlib.util.spec_from_file_location(name, TESTS / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _cut(names):
    out = {}
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            out[node.name] = ast.get_source_segment(APP, node)
    return out


class _Threads:
    """A `threading` stand-in that records the threads the button starts and never runs them."""

    def __init__(self):
        self.started = []

    def Thread(self, **kw):
        rec = {'target': kw.get('target'), 'args': kw.get('args', ()), 'name': kw.get('name')}
        return types.SimpleNamespace(start=lambda: self.started.append(rec))

    def heal(self):
        return [t for t in self.started if t['name'] == 'authentik-update-tak-heal']


# ── the local button ─────────────────────────────────────────────────────────

_L = _load('test_authentik_update_real_version_ops1331')


def _run_local(box, monkeypatch, home, order, starts=('S-LDAP', 'S-SERVER')):
    monkeypatch.setenv('HOME', str(home))
    threads = _Threads()

    def run_chain(cmds, mode='and', timeout=0, **kw):
        last = None
        for c in cmds:
            last = box.run(c, **kw)
            if last.returncode != 0 and mode == 'and':
                break
        return last

    def write_priv(path, text, perm=None):
        box.events.append('write %s' % pathlib.Path(path).name)
        pathlib.Path(path).write_text(text)

    def read_priv(path):
        p = pathlib.Path(path)
        return p.read_text() if p.exists() else None

    def path_starts():
        order.append('read start times (events so far: %s)' % ','.join(box.events))
        return starts

    @contextlib.contextmanager
    def lock(holder, plog=None, timeout=0):
        yield True

    def heal_fn(before=None):
        raise AssertionError('the thread is recorded, never run, by this test')

    ns = {
        're': re, 'os': __import__('os'), 'time': types.SimpleNamespace(sleep=lambda s: None, time=lambda: 0),
        'threading': threads,
        'subprocess': types.SimpleNamespace(run=box.run, CompletedProcess=_L._real_subprocess.CompletedProcess),
        'datetime': __import__('datetime').datetime,
        'request': types.SimpleNamespace(json={'action': 'update'}),
        'jsonify': lambda d: d,
        'load_settings': lambda: {'update_channel': 'main'},
        '_get_module_deployment_config': lambda s, k: {},
        '_ssh_probe': lambda *a, **k: (False, ''),
        '_sudo_wrap': lambda c: list(c),
        '_run_priv_chain': run_chain, '_write_priv': write_priv, '_read_priv': read_priv,
        '_get_authentik_latest_release_tag': lambda use_cache=True: None,
        '_patch_authentik_compose_network': lambda *a, **k: None,
        '_authentik_compose_lock': lock,
        '_guarddog_authentik_update_begin': lambda why: False,
        '_guarddog_authentik_update_end': lambda: None,
        '_ensure_authentik_compose_patches': lambda *a, **k: None,
        '_ak_compose_without_broker_patch': lambda *a, **k: None,
        '_startup_authentik_idle_load_converge': lambda: None,
        '_authentik_release_cache': {},
        '_mod_result_step': lambda m, s: None,
        '_update_error_line': lambda t, limit=600: (t or '').strip()[-300:],
        '_stack_backup_free_bytes': lambda: box.free,
        '_makedirs_priv': lambda *a, **k: None,
        '_stack_pg_dump_priv': lambda *a, **k: (1, 'x'),
        'STACK_BACKUP_DIR': '/var/lib/infratak-backups',
        '_ak_ldap_path_starts': path_starts,
        HEAL: heal_fn,
    }
    exec(compile('\n\n'.join(_L.PARTS[n] for n in sorted(_L.PARTS)), 'app.py', 'exec'), ns)
    rv = ns['authentik_control']()
    body, status = (rv[0], rv[1]) if isinstance(rv, tuple) else (rv, 200)
    return body, status, threads, heal_fn


def test_local_update_that_worked_starts_the_tak_client_heal(tmp_path, monkeypatch):
    box = _L.Box(tmp_path, running='2026.8.4', real='2026.8.4', env='2026.8.4', compose='2026.8.4')
    order = []
    body, status, threads, heal_fn = _run_local(box, monkeypatch, tmp_path, order)
    assert status == 200 and body.get('success'), body
    started = threads.heal()
    assert len(started) == 1, 'the button must ask for the TAK client heal once, at its end: %r' % threads.started
    assert started[0]['target'] is heal_fn
    assert started[0]['args'] == (('S-LDAP', 'S-SERVER'),)


def test_the_outpost_start_times_are_read_before_the_recreate(tmp_path, monkeypatch):
    box = _L.Box(tmp_path, running='2026.8.4', real='2026.8.4', env='2026.8.4', compose='2026.8.4')
    order = []
    body, status, threads, _ = _run_local(box, monkeypatch, tmp_path, order)
    assert status == 200, body
    assert len(order) == 1, order
    assert 'down' not in order[0] and 'up' not in order[0], order      # nothing recreated yet
    assert 'down' in box.events and 'up' in box.events


def test_local_update_that_failed_asks_for_no_heal(tmp_path, monkeypatch):
    box = _L.Box(tmp_path, running='2026.8.4', real='2026.8.4', env='2026.8.4', compose='2026.8.4',
                 pull_fails=True)
    body, status, threads, _ = _run_local(box, monkeypatch, tmp_path, [])
    assert status == 500, body
    assert threads.heal() == []


def test_local_update_that_was_refused_asks_for_no_heal(tmp_path, monkeypatch):
    box = _L.Box(tmp_path, running='2026.8', real='2026.11.0-rc2', env='2026.8', compose='2026.8',
                 images={'2026.8': '2026.11.0-rc2'})
    body, status, threads, _ = _run_local(box, monkeypatch, tmp_path, [])
    assert status == 409, body
    assert threads.heal() == [] and box.mutations() == []


def test_a_heal_that_cannot_start_does_not_fail_the_update(tmp_path, monkeypatch):
    """The thread is an extra. If it cannot be made, the update that worked still answers success."""
    box = _L.Box(tmp_path, running='2026.8.4', real='2026.8.4', env='2026.8.4', compose='2026.8.4')

    class Broken(_Threads):
        def Thread(self, **kw):
            if kw.get('name') == 'authentik-update-tak-heal':
                raise RuntimeError('can not start new thread')
            return super().Thread(**kw)
    monkeypatch.setattr(__import__('sys').modules[__name__], '_Threads', Broken)
    body, status, threads, _ = _run_local(box, monkeypatch, tmp_path, [])
    assert status == 200 and body.get('success'), body


# ── the remote button ────────────────────────────────────────────────────────

_R = _load('test_authentik_remote_update_no_downgrade_ops1322')


def _run_remote(fake):
    threads = _Threads()

    def heal_fn(before=None):
        raise AssertionError('the thread is recorded, never run, by this test')
    ns = {
        're': re,
        'time': types.SimpleNamespace(sleep=lambda s: None),
        'threading': threads,
        'request': types.SimpleNamespace(json={'action': 'update'}),
        'jsonify': lambda d: d,
        'load_settings': lambda: {'update_channel': 'main'},
        '_get_module_deployment_config': lambda s, k: {
            'target_mode': 'remote', 'deployed': True,
            'remote': {'host': '10.0.0.9', 'ssh_user': 'rocky'}},
        '_ssh_probe': fake.probe,
        'INFRATAK_DOCKER_NETWORK': 'infratak',
        '_get_authentik_latest_release_tag': lambda use_cache=True: None,
        '_get_authentik_version_info': lambda: {'version': fake.running or ''},
        '_authentik_remote_trusted_proxy_cidrs': lambda s: None,
        '_mod_result_step': lambda m, s: None,
        '_update_error_line': lambda t, limit=600: (t or '').strip()[-300:],
        HEAL: heal_fn,
    }
    exec(compile('\n\n'.join(_R.PARTS[n] for n in sorted(_R.PARTS)), 'app.py', 'exec'), ns)
    rv = ns['authentik_control']()
    body, status = (rv[0], rv[1]) if isinstance(rv, tuple) else (rv, 200)
    return body, status, threads, heal_fn


def test_remote_update_that_worked_starts_the_tak_client_heal():
    fake = _R.FakeRemote(running='2026.8.4', env='2026.8.4', compose='2026.8.4')
    body, status, threads, heal_fn = _run_remote(fake)
    assert status == 200 and body.get('success'), body
    started = threads.heal()
    assert len(started) == 1, threads.started
    assert started[0]['target'] is heal_fn
    assert started[0]['args'] == (None,)          # remote: the start times cannot be read from here


def test_remote_update_that_failed_asks_for_no_heal():
    fake = _R.FakeRemote(running='2026.8.4', env='2026.8.4', compose='2026.8.4', pull_fails=True)
    body, status, threads, _ = _run_remote(fake)
    assert status == 500, body
    assert threads.heal() == []


def test_remote_update_that_was_refused_asks_for_no_heal():
    fake = _R.FakeRemote(running='2026.11.0-rc2', compose='2026.11.0-rc2')
    body, status, threads, _ = _run_remote(fake)
    assert status == 409, body
    assert threads.heal() == []


# ── the helper the thread runs ───────────────────────────────────────────────

def _helper_ns(log, wait=None, heal=None):
    parts = _cut({HEAL, HEAL_BASE})
    assert HEAL in parts, 'app.py has no %s: the button asks for no heal' % HEAL
    ns = {
        'print': lambda *a, **k: log.append(' '.join(str(x) for x in a)),
        '_ak_ldap_path_wait_settled': wait or (lambda plog: log.append('settled') or True),
        '_ak_ldap_path_starts': lambda: ('NOW-LDAP', 'NOW-SERVER'),
        '_tak_ldap_recycle_request': lambda reason, *a, **k: log.append('request: ' + reason),
        '_tak_recycle_after_ldap_outage': heal or (lambda plog, trigger, check_outpost=True, final=False:
                                                   log.append('recycle: %s check_outpost=%s' % (trigger, check_outpost))),
    }
    exec(compile('\n\n'.join(parts[n] for n in sorted(parts)), 'app.py', 'exec'), ns)
    return ns


def test_the_helper_waits_for_authentik_then_asks_for_the_heal_as_the_update_button():
    log = []
    ns = _helper_ns(log)
    ns[HEAL](('OLD-LDAP', 'OLD-SERVER'))
    assert log == ['settled',
                   'request: Authentik Update recreated the LDAP outpost',
                   'recycle: end of Authentik Update check_outpost=True'], log


def test_the_helper_asks_for_nothing_when_nothing_was_restarted():
    log = []
    ns = _helper_ns(log)
    ns[HEAL](('NOW-LDAP', 'NOW-SERVER'))           # the update changed no container
    assert not any(x.startswith('request:') for x in log), log
    assert any('not restarted by this Update' in x and 'TAK clients unaffected' in x for x in log), log


def test_the_helper_with_no_start_times_always_asks():
    log = []
    ns = _helper_ns(log)
    ns[HEAL](None)                                  # remote Authentik
    assert 'request: Authentik Update recreated the LDAP outpost' in log, log


def test_the_helper_never_raises():
    log = []

    def boom(plog):
        raise RuntimeError('docker is gone')
    ns = _helper_ns(log, wait=boom)
    ns[HEAL](None)
    assert any('TAK client heal error (non-fatal)' in x and 'docker is gone' in x for x in log), log

    log2 = []

    def boom2(plog, trigger, check_outpost=True, final=False):
        raise RuntimeError('settings.json unreadable')
    ns = _helper_ns(log2, heal=boom2)
    ns[HEAL](None)           # the base helper catches this one itself
    assert any('non-fatal' in x for x in log2), log2


def test_reconfigure_keeps_its_wording_and_request():
    log = []
    ns = _helper_ns(log)
    ns[HEAL_BASE](lambda m: log.append(m), before=None)
    assert 'request: Authentik Reconfigure recreated the LDAP outpost' in log, log
    assert 'recycle: end of Authentik Reconfigure check_outpost=True' in log, log
    log.clear()
    ns[HEAL_BASE](lambda m: log.append(m), before=('NOW-LDAP', 'NOW-SERVER'))
    assert any('not restarted by this Reconfigure' in x for x in log), log


def test_the_two_branches_start_the_heal_after_the_images_are_confirmed():
    """Order in the shipped text: the thread starts after `confirm the running image`, never before."""
    src = _cut({'authentik_control'})['authentik_control']
    assert src.count("name='authentik-update-tak-heal'") == 2
    first_confirm = src.index("'confirm the running image (remote)'")
    local_confirm = src.index("'confirm the running image'")
    thread_positions = [m.start() for m in re.finditer(r"name='authentik-update-tak-heal'", src)]
    assert min(thread_positions) > min(first_confirm, local_confirm)
    # remote thread after the remote confirm, local thread after the local confirm
    remote_pos = [p for p in thread_positions if p < local_confirm]
    local_pos = [p for p in thread_positions if p > local_confirm]
    assert len(remote_pos) == 1 and remote_pos[0] > first_confirm
    assert len(local_pos) == 1
