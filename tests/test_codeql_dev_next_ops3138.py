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
"""ops #3138: exception text and secret-derived text stay on the console.

A caller, and so the browser or the deploy log, gets a fixed sentence or the kind of error.
"""

import pathlib
import re
import shutil
import subprocess
import types

import pytest

import app_ns

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
PAGE = (REPO / 'templates' / 'help.html').read_text(encoding='utf-8')
MARK = 'zz-internal-detail-3138'


def _raising(exc):
    def run(*a, **k):
        raise exc

    return types.SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired)


@pytest.mark.parametrize('name,args', [
    ('_fw_allow', (8443,)),
    ('_fw_remove', (8443,)),
    ('_fw_allow_from', ('192.0.2.7', 8443)),
    ('_fw_remove_from', ('192.0.2.7', 8443)),
])
@pytest.mark.parametrize('backend', ['ufw', 'firewalld'])
def test_a_firewall_error_names_its_kind_only(name, args, backend, capsys):
    ns = app_ns.load(name, subprocess=_raising(OSError(MARK)), _fw_backend=lambda: backend,
                     _sudo_wrap=lambda argv: argv)
    assert ns[name](*args) == (False, 'command did not run: OSError')
    assert MARK in capsys.readouterr().out          # the console log keeps the detail


@pytest.mark.parametrize('exc,said', [
    (OSError(MARK), 'command did not run: OSError'),
    (subprocess.TimeoutExpired('login ' + MARK, 7), 'command timed out after 7 seconds'),
])
def test_a_local_module_command_error_holds_no_exception_text(exc, said):
    ns = app_ns.load('_module_run', subprocess=_raising(exc), _broker_shim_env=lambda: None)
    assert ns['_module_run']({}, 'true', timeout=7) == (False, said)


class _BrokerError(Exception):
    pass


def _ac(uid, routed, exc):
    def boom(*a, **k):
        raise exc

    return app_ns.load('_ac_call', _sys=types.SimpleNamespace(platform='linux'),
                       os=types.SimpleNamespace(getuid=lambda: uid), BrokerError=_BrokerError,
                       _broker_should_route=lambda: routed, _broker_available=lambda: routed,
                       _broker_request=boom, _broker_module=boom)['_ac_call']


@pytest.mark.parametrize('uid,routed,exc,said', [
    (1001, True, _BrokerError(MARK), 'broker unreachable (see the console log)'),
    (1001, True, ValueError(MARK), 'broker request failed: ValueError (see the console log)'),
    (0, False, OSError(MARK), 'access hardening failed: OSError (see the console log)'),
])
def test_an_access_hardening_error_holds_no_exception_text(uid, routed, exc, said, capsys):
    assert _ac(uid, routed, exc)('status') == (False, said)
    assert MARK in capsys.readouterr().out


def test_a_bad_ca_paste_gets_a_fixed_sentence():
    pem = '-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n'
    got = app_ns.load('_external_db_ca_error')['_external_db_ca_error'](pem)
    assert got == 'The CA text could not be read as certificates (bad PEM).'


@pytest.mark.parametrize('msg,said', [
    ('DB password rejected by PostgreSQL on Server One (password authentication failed)',
     'PostgreSQL rejected the password'),
    ('pg_hba.conf on Server One has no entry for the 127.0.0.1/martiuser loopback path — FATAL: x',
     'pg_hba.conf has no entry for the 127.0.0.1/martiuser path'),
    ('DB or role missing on Server One — FATAL: x', 'the database or the role is missing'),
    ('psql not available on Server One for credential validation', 'psql is not available on Server One'),
    ('the DB password did not reach the check on Server One', 'the password did not reach the check on Server One'),
    ('DB password has a line break in it', 'the password has a line break in it'),
    ('anything else', 'the check could not confirm it'),
    ('DB password rejected by PostgreSQL on Server One', 'PostgreSQL rejected the password'),
    ('ssh: connection rejected by peer', 'the check could not confirm it'),
])
def test_a_failed_password_check_gets_a_fixed_reason(msg, said):
    reason = app_ns.load('_s1_db_check_reason')['_s1_db_check_reason']
    assert reason(msg) == said
    assert MARK not in reason(msg + ' ' + MARK)


def test_the_split_deploy_warning_uses_the_fixed_reason():
    assert 'captured password failed validation ({_s1_db_check_reason(pw_msg)})' in APP


# ── the screenshot link on the Help page ────────────────────────────────────────────────

def _href_expression():
    return re.search(r'^\s*link\.href=(.+);$', PAGE, re.M).group(1)


def test_the_screenshot_link_is_encoded():
    assert _href_expression().startswith('encodeURI(shotUrl)')


@pytest.mark.skipif(not shutil.which('node'), reason='node is not installed')
@pytest.mark.parametrize('url', [
    'blob:https://infratak.example.com/0b7e9c1a-2f4d-4a51-9a53-6f1c2d3e4f50',
    'blob:https://192.0.2.10:5001/0b7e9c1a-2f4d-4a51-9a53-6f1c2d3e4f50',
    'blob:https://[2001:db8::1]:5001/0b7e9c1a-2f4d-4a51-9a53-6f1c2d3e4f50',
])
def test_the_screenshot_link_keeps_the_blob_url(url):
    js = 'const shotUrl=process.argv[1];process.stdout.write(%s)' % _href_expression()
    r = subprocess.run([shutil.which('node'), '-e', js, url], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and r.stdout == url, r.stderr
