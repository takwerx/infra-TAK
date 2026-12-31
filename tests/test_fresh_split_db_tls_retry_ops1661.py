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
"""A fresh two-server install closes TAK's plaintext database rule, even after a failed first try (ops #1661).

TAK's own database setup writes `host all martiuser 0.0.0.0/0 md5` into Server One's pg_hba.conf.
The deploy starts the split-DB TLS pass 90 seconds after it ends; that pass removes the rule once
the database shows an encrypted TAK connection. On the ops #1647 test pair the first (and only)
try found Server One unreachable and gave up "until the next boot", so the plaintext rule stayed
beside the TLS rule for as long as the console ran. Each test cuts the real function out of
app.py and runs it with the system calls faked:

1. The first pass stops for a reason that can pass (SSH refused): the deploy-tail kick tries again
   and the second pass removes the plaintext rule.
2. A pass that rolled back (TLS did not verify) is never repeated in a loop.
3. The number of tries is capped, a held pass is not repeated, and two passes never overlap.
4. The console-boot launch still makes one try, and the deploy tail asks for the retries.
"""

import ipaddress
import json
import os
import pathlib
import re
import shlex
import threading
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _cut(name):
    m = re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M)
    return m.group(0) if m else None


def _const(name):
    m = re.search(rf'^{name} = .*?$', APP, re.M)
    return m.group(0) if m else None


class _Time:
    def __init__(self):
        self.now = 1000.0
        self.sleeps = []

    def time(self):
        return self.now

    def sleep(self, s):
        self.sleeps.append(s)
        self.now += s

    monotonic = time


PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'


def _load(names, extra=None, consts=()):
    n = {'os': os, 're': re, 'json': json, 'shlex': shlex, 'threading': threading,
         'time': _Time(), '_sudo_wrap': lambda a: a, 'print': lambda *a, **k: None}
    n.update(extra or {})
    for c in consts:
        src = _const(c)
        assert src, c
        exec(src, n)
    for fn in names:
        src = _cut(fn)
        assert src, fn
        exec(compile(src, 'app.py:' + fn, 'exec'), n)
    return n


WRAP_CONSTS = ('SPLIT_DB_TLS_FIX_VERSION', 'SPLIT_DB_TLS_POST_DEPLOY_TRIES', 'SPLIT_DB_TLS_POST_DEPLOY_GAP_S')


def _wrapper(results, inner_seen=None, lock=None):
    """The real _migrate_split_db_tls, its inner pass replaced by a scripted list of results."""
    seq = list(results)
    seen = inner_seen if inner_seen is not None else []

    def _inner(settle_s=90):
        seen.append(settle_s)
        return seq.pop(0)

    ns = _load(['_migrate_split_db_tls'], {'_migrate_split_db_tls_run': _inner,
                                           '_SPLIT_DB_TLS_LOCK': lock or threading.Lock()},
               consts=WRAP_CONSTS)
    return ns, seen


# ---- the wrapper ------------------------------------------------------------------------------

def test_a_stopped_first_pass_is_tried_again_until_it_finishes():
    ns, seen = _wrapper(['retry', 'retry', 'done'])
    assert ns['_migrate_split_db_tls'](tries=4) == 'done'
    assert len(seen) == 3
    assert ns['time'].sleeps == [ns['SPLIT_DB_TLS_POST_DEPLOY_GAP_S']] * 2


def test_only_the_first_pass_waits_for_the_box_to_settle():
    ns, seen = _wrapper(['retry', 'done'])
    ns['_migrate_split_db_tls'](settle_s=90, tries=4)
    assert seen == [90, 0]


def test_the_number_of_tries_is_capped():
    ns, seen = _wrapper(['retry'] * 10)
    assert ns['_migrate_split_db_tls'](tries=4) == 'retry'
    assert len(seen) == 4
    assert len(ns['time'].sleeps) == 3          # no sleep after the last try


def test_a_rolled_back_pass_is_never_repeated():
    # A rollback restarts takserver. The pass keeps its own 3-attempt cap; no loop here.
    ns, seen = _wrapper(['rolled-back', 'done'])
    assert ns['_migrate_split_db_tls'](tries=4) == 'rolled-back'
    assert len(seen) == 1 and ns['time'].sleeps == []


def test_a_held_pass_is_never_repeated():
    ns, seen = _wrapper(['held', 'done'])
    assert ns['_migrate_split_db_tls'](tries=4) == 'held'
    assert len(seen) == 1


def test_the_console_boot_launch_makes_one_try():
    ns, seen = _wrapper(['retry', 'done'])
    assert ns['_migrate_split_db_tls']() == 'retry'      # no arguments: what _startup_migrations starts
    assert len(seen) == 1 and ns['time'].sleeps == []


def test_two_passes_never_overlap():
    lock = threading.Lock()
    ns, seen = _wrapper(['done'], lock=lock)
    assert lock.acquire(blocking=False)                   # a pass is already running
    try:
        assert ns['_migrate_split_db_tls'](tries=4) == 'busy'
    finally:
        lock.release()
    assert seen == []                                    # the second one did not run
    assert ns['_migrate_split_db_tls'](tries=4) == 'done'  # and the lock is free again


def test_the_lock_is_released_when_the_pass_raises():
    lock = threading.Lock()

    def _boom(settle_s=90):
        raise RuntimeError('x')

    ns = _load(['_migrate_split_db_tls'], {'_migrate_split_db_tls_run': _boom, '_SPLIT_DB_TLS_LOCK': lock},
               consts=WRAP_CONSTS)
    try:
        ns['_migrate_split_db_tls'](tries=2)
    except RuntimeError:
        pass
    assert lock.acquire(blocking=False)


# ---- the real pass, with Server One refusing SSH once -----------------------------------------

class _Box:
    """Fakes for one two-server box: Server One answers SSH only from the `up_from` call on."""

    def __init__(self, ssh_down_calls=1, tak_active=True, connected_tls=True):
        self.ssh_down_calls = ssh_down_calls
        self.ssh_calls = 0
        self.plaintext_removed = 0
        self.tls_enabled = 0
        self.state = ''
        self.tak_active = tak_active
        self.connected_tls = connected_tls
        self.restarts = 0
        self.cc = ('<connection url="jdbc:postgresql://10.0.0.5:5432/cot" username="martiuser" '
                   'sslEnabled="true" sslMode="verify-full"/>')

    def ssh_probe(self, s1, cmd, timeout=30):
        if "echo SSH_OK" in cmd:
            self.ssh_calls += 1
            if self.ssh_calls <= self.ssh_down_calls:
                return False, 'ssh: connect to host 10.0.0.5 port 22: Connection refused'
            return True, 'SSH_OK'
        if 'pg_stat_ssl' in cmd:
            return True, ('2/2/2' if self.connected_tls else '2/0/0')  # sessions/TLS/TAK on TLS
        return True, ''

    def enable_tls(self, s1, core_ip, db_password=None, remove_plaintext=False):
        self.tls_enabled += 1
        if remove_plaintext:
            self.plaintext_removed += 1
        return True, ['DB TLS: ok'], PEM

    def run(self, cmd, *a, **kw):
        if 'is-active' in cmd:
            return types.SimpleNamespace(returncode=0, stdout='active\n' if self.tak_active else 'inactive\n', stderr='')
        if 'restart' in cmd:
            self.restarts += 1
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    def state_fn(self, value=None):
        if value is None:
            return self.state
        self.state = str(value)
        return self.state


def _real_pass(box):
    cfg = {'mode': 'two_server', 'server_one': {'host': '10.0.0.5'}, 'database': {'password': 'pw'}}
    fake_subprocess = types.SimpleNamespace(run=box.run)
    ns = _load(
        ['_migrate_split_db_tls_run', '_migrate_split_db_tls', '_split_db_tls_complete',
         '_split_db_tls_marker_host', '_server_one_core_ips', '_valid_core_ip'],
        {
            'ipaddress': ipaddress,
            'load_settings': lambda: {}, 'save_settings': lambda s: None,
            '_get_tak_deployment_config': lambda s: cfg,
            '_split_db_tls_state': box.state_fn,
            '_resolve_core_ip': lambda s, c: '10.0.0.4',
            '_ssh_probe': box.ssh_probe,
            '_enable_server_one_db_tls': box.enable_tls,
            '_read_priv': lambda p: box.cc, '_write_priv': lambda p, c: None,
            '_coreconfig_db_tls_converge': lambda cc, s=None: cc,
            '_ensure_db_tls_rootcert': lambda s=None: 'ok',  # ops #2254: the cert file is already on disk
            'subprocess': fake_subprocess,
            '_SPLIT_DB_TLS_LOCK': threading.Lock(),
        },
        consts=WRAP_CONSTS)
    ns['os'] = types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True), makedirs=os.makedirs)
    return ns


def test_ssh_refused_on_the_first_try_still_ends_with_the_plaintext_rule_removed():
    # The ops #1647 pair: the deploy-tail pass found Server One unreachable once.
    box = _Box(ssh_down_calls=1)
    ns = _real_pass(box)
    assert ns['_migrate_split_db_tls'](settle_s=0, tries=4) == 'done'
    assert box.plaintext_removed == 1, 'the plaintext rule was never removed'
    assert box.state.startswith('enabled'), box.state
    assert box.restarts == 0, 'TAK must not be restarted for a stopped first try'
    assert ns['time'].sleeps[0] == ns['SPLIT_DB_TLS_POST_DEPLOY_GAP_S']


def test_a_box_that_never_answers_ssh_is_left_alone_after_the_last_try():
    box = _Box(ssh_down_calls=99)
    ns = _real_pass(box)
    assert ns['_migrate_split_db_tls'](settle_s=0, tries=4) == 'retry'
    assert box.ssh_calls == 4
    assert box.plaintext_removed == 0 and box.tls_enabled == 0 and box.state == ''


def test_a_pass_with_tak_stopped_changes_nothing_and_asks_to_be_retried():
    box = _Box(ssh_down_calls=0, tak_active=False)
    ns = _real_pass(box)
    assert ns['_migrate_split_db_tls_run'](settle_s=0) == 'retry'
    assert box.plaintext_removed == 0 and box.restarts == 0


def test_a_single_server_box_is_not_touched():
    box = _Box(ssh_down_calls=0)
    ns = _real_pass(box)
    ns['_get_tak_deployment_config'] = lambda s: {'mode': 'single'}
    assert ns['_migrate_split_db_tls'](settle_s=0, tries=4) == 'done'
    assert box.ssh_calls == 0 and box.tls_enabled == 0


def test_a_finished_box_is_skipped():
    box = _Box(ssh_down_calls=0)
    box.state = 'enabled@h:10.0.0.5@v2'   # ops #2058: the marker names the host
    ns = _real_pass(box)
    assert ns['_migrate_split_db_tls'](settle_s=0, tries=4) == 'done'
    assert box.ssh_calls == 0 and box.tls_enabled == 0


# ---- the wiring -------------------------------------------------------------------------------

def test_the_deploy_tail_asks_for_the_retries_and_the_boot_launch_does_not():
    assert re.search(r"threading\.Thread\(target=_migrate_split_db_tls,\s*kwargs=\{'tries': SPLIT_DB_TLS_POST_DEPLOY_TRIES\}",
                     APP), 'the fresh-deploy kick must ask for the retries'
    assert re.search(r'threading\.Thread\(target=_migrate_split_db_tls, daemon=True\)\.start\(\)\s*'
                     r'print\("Startup migration: split DB TLS retrofit launched', APP), \
        'the console-boot launch must stay a single try'
    assert int(re.search(r'^SPLIT_DB_TLS_POST_DEPLOY_TRIES = (\d+)', APP, re.M).group(1)) >= 2
