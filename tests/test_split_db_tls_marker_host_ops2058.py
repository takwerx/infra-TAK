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
"""The split-DB TLS marker names the Server One host it covered (ops #2058).

A split box whose database was moved to a new Server One by 10.4.13 or older kept the retrofit
marker from the OLD host (`enabled@v2`). The pass never ran for the new host, so TAK's own
`host all martiuser 0.0.0.0/0 md5` rule stayed in its pg_hba.conf and a plaintext `martiuser` login
worked. Update Now did not repair it. Now the marker is `enabled[-residual]@h:<host>@v<N>`: the pass
runs again when the host the box uses differs from the host in the marker, or the marker names none
(a marker from before this fix cannot say which host it covered). The pass is idempotent.

Each test cuts the real functions out of app.py and runs them with the system calls faked.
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
PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'
OLD_HOST, NEW_HOST = '10.0.0.5', '10.0.0.9'


def _cut(name):
    m = re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M)
    return m.group(0) if m else None


def _const(name):
    m = re.search(rf'^{name} = .*?$', APP, re.M)
    return m.group(0) if m else None


class _Time:
    def time(self):
        return 1000.0

    def sleep(self, s):
        pass


def _load(names, extra=None):
    n = {'os': os, 're': re, 'json': json, 'shlex': shlex, 'threading': threading, 'time': _Time(),
         '_sudo_wrap': lambda a: a, 'print': lambda *a, **k: None}
    n.update(extra or {})
    exec(_const('SPLIT_DB_TLS_FIX_VERSION'), n)
    for fn in names:
        src = _cut(fn)
        assert src, fn
        exec(compile(src, 'app.py:' + fn, 'exec'), n)
    return n


def _complete():
    return _load(['_split_db_tls_marker_host', '_split_db_tls_complete'])['_split_db_tls_complete']


# ---- the marker check -------------------------------------------------------------------------

def test_a_marker_for_the_same_host_is_complete():
    assert _complete()(f'enabled@h:{OLD_HOST}@v2', OLD_HOST) is True
    assert _complete()(f'enabled-residual@h:{OLD_HOST}@v2', OLD_HOST) is True


def test_a_marker_for_another_host_is_not_complete():
    # the box was moved to NEW_HOST; the marker still covers the old one
    assert _complete()(f'enabled@h:{OLD_HOST}@v2', NEW_HOST) is False


def test_a_marker_with_no_host_is_not_complete_when_the_host_is_known():
    # what 10.4.13 and every older build wrote
    assert _complete()('enabled@v2', OLD_HOST) is False
    assert _complete()('enabled', OLD_HOST) is False


def test_an_older_fix_version_is_still_not_complete():
    assert _complete()(f'enabled@h:{OLD_HOST}@v1', OLD_HOST) is False


def test_attempt_markers_and_empty_markers_are_not_complete():
    assert _complete()('attempts:2', OLD_HOST) is False
    assert _complete()('', OLD_HOST) is False


def test_without_a_host_only_the_version_counts():
    assert _complete()('enabled@v2') is True


def test_an_older_build_still_reads_the_version_out_of_the_new_marker():
    """Rollback: the pre-fix reader takes everything after '@v' as the number. The host sits
    before it, so the number still parses and a rolled-back box does not loop."""
    state = f'enabled@h:{OLD_HOST}@v2'
    assert int(state.split('@v', 1)[1]) == 2
    marker_before_fix = re.search(r"s\.split\('@v', 1\)\[1\]", APP)
    assert marker_before_fix  # the reader above is the one we keep compatible with


# ---- the real pass on a moved box -------------------------------------------------------------

class _Box:
    def __init__(self, state, host=NEW_HOST):
        self.state = state
        self.host = host
        self.plaintext_removed = 0
        self.tls_enabled = 0
        self.restarts = 0
        self.ssh_calls = 0
        self.cc = ('<connection url="jdbc:postgresql://%s:5432/cot" username="martiuser" '
                   'sslEnabled="true" sslMode="verify-full"/>' % host)

    def ssh_probe(self, s1, cmd, timeout=30):
        self.ssh_calls += 1
        if 'echo SSH_OK' in cmd:
            return True, 'SSH_OK'
        if 'pg_stat_ssl' in cmd:
            return True, '2/2/2'  # sessions/TLS/TAK on TLS
        return True, ''

    def enable_tls(self, s1, core_ip, db_password=None, remove_plaintext=False):
        self.tls_enabled += 1
        if remove_plaintext:
            self.plaintext_removed += 1
        return True, ['DB TLS: ok'], PEM

    def run(self, cmd, *a, **kw):
        if 'is-active' in cmd:
            return types.SimpleNamespace(returncode=0, stdout='active\n', stderr='')
        if 'restart' in cmd:
            self.restarts += 1
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    def state_fn(self, value=None):
        if value is None:
            return self.state
        self.state = str(value)
        return self.state


def _pass(box):
    cfg = {'mode': 'two_server', 'server_one': {'host': box.host}, 'database': {'password': 'pw'}}
    ns = _load(['_split_db_tls_marker_host', '_split_db_tls_complete', '_migrate_split_db_tls_run',
                '_server_one_core_ips', '_valid_core_ip'], {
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
        'subprocess': types.SimpleNamespace(run=box.run),
    })
    ns['os'] = types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True), makedirs=os.makedirs)
    return ns


def test_a_box_moved_by_the_old_release_gets_the_plaintext_rule_closed_and_the_host_recorded():
    # marker from the old host, as 10.4.13 left it; the box now uses NEW_HOST
    box = _Box(f'enabled@v2', host=NEW_HOST)
    assert _pass(box)['_migrate_split_db_tls_run'](settle_s=0) == 'done'
    assert box.plaintext_removed == 1, 'the plaintext rule on the new host was never removed'
    assert box.state == f'enabled@h:{NEW_HOST}@v2', box.state
    assert box.restarts == 0, 'CoreConfig was already right: TAK Server must not restart'


def test_a_box_with_a_marker_for_another_host_runs_again():
    box = _Box(f'enabled@h:{OLD_HOST}@v2', host=NEW_HOST)
    assert _pass(box)['_migrate_split_db_tls_run'](settle_s=0) == 'done'
    assert box.plaintext_removed == 1
    assert box.state == f'enabled@h:{NEW_HOST}@v2'


def test_a_finished_box_with_the_same_host_is_left_alone():
    box = _Box(f'enabled@h:{NEW_HOST}@v2', host=NEW_HOST)
    assert _pass(box)['_migrate_split_db_tls_run'](settle_s=0) == 'done'
    assert box.ssh_calls == 0 and box.tls_enabled == 0 and box.plaintext_removed == 0


def test_a_failed_pass_keeps_the_old_marker_so_it_tries_again():
    box = _Box(f'enabled@v2', host=NEW_HOST)
    box.enable_tls = lambda *a, **k: (False, ['DB TLS: failed'], '')
    ns = _pass(box)
    ns['_enable_server_one_db_tls'] = box.enable_tls
    assert ns['_migrate_split_db_tls_run'](settle_s=0) == 'retry'
    assert box.state == 'enabled@v2'


# ---- the wiring: every caller passes the host --------------------------------------------------

def test_the_console_boot_launch_checks_the_host():
    m = re.search(r"_sdt_host = .*?\n.*?_split_db_tls_complete\(_sdt_state, _sdt_host\)", APP, re.S)
    assert m, 'the boot launch must pass the Server One host to _split_db_tls_complete'


def test_the_fresh_deploy_kick_checks_the_host():
    assert re.search(r"_split_db_tls_complete\(host=", APP), \
        'the deploy-tail kick must pass the Server One host to _split_db_tls_complete'


def test_the_marker_written_after_a_pass_names_the_host():
    assert "f'@h:{_s1_host}@v{SPLIT_DB_TLS_FIX_VERSION}'" in APP
