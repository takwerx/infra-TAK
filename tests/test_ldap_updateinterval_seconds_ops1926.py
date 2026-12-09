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
"""ops #1926: CoreConfig <ldap updateinterval> is in SECONDS, so 30000 was 8 h 20 min.

TAK Server 5.7, 5.8 and 5.9 give the number to AbstractAuthenticator.setUpdateIntervalSeconds and
re-check each connected user with scheduleWithFixedDelay(..., N, TimeUnit.SECONDS) (default 300).
v10.1.42 wrote 30000 believing the unit was milliseconds, so a user removed from a group (or switched
off in Authentik) kept a connected client's access for up to 8 h 20 min.

These tests pin: the fleet value is 300 SECONDS, both LDAP writers write it, and the startup heal brings
every other number on an <ldap> tag to it (30000 from 10.1.42, 30 from before, 60000 from TAK's guide,
an operator's), changes nothing else in the file, never restarts TAK, and is idempotent.
"""

import pathlib
import re
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

LDAP = ('<ldap url="ldap://127.0.0.1:389" userstring="cn={username},ou=users,dc=takldap" '
        'updateinterval="%s" groupprefix="cn=tak_" serviceAccountDN="cn=adm_ldapservice,'
        'ou=users,dc=takldap" serviceAccountCredential="pw" adminGroup="ROLE_ADMIN" '
        'enableConnectionPool="true"/>')
CORE = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Configuration xmlns="http://bbn.com/marti/xml/config">\n'
        '    <auth default="ldap" x509groups="true">\n        %s\n    </auth>\n'
        '    <submission ignoreStaleMessages="false" validateXml="false"/>\n'
        '</Configuration>\n')


def _fn(name):
    m = re.search(r'^def %s\(.*?(?=^\S)' % re.escape(name), APP, re.S | re.M)
    assert m, name
    return m.group(0)


def _const():
    m = re.search(r"^TAK_LDAP_UPDATE_INTERVAL_SECONDS = '(\d+)'$", APP, re.M)
    assert m, 'TAK_LDAP_UPDATE_INTERVAL_SECONDS must be a plain string constant'
    return m.group(1)


def _heal(content, exists=True, read_error=None):
    writes, logs = [], []

    def read(path):
        assert path == '/opt/tak/CoreConfig.xml'
        if read_error:
            raise read_error
        return content

    fake_os = types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: exists))
    ns = {'os': fake_os, 're': re, 'CORECONFIG_PATH': '/opt/tak/CoreConfig.xml',
          'TAK_LDAP_UPDATE_INTERVAL_SECONDS': _const(),
          '_read_coreconfig': read, '_write_priv': lambda p, c: writes.append((p, c))}
    exec(compile(_fn('_heal_coreconfig_updateinterval'), 'app.py', 'exec'), ns)
    out = ns['_heal_coreconfig_updateinterval'](logs.append)
    return out, writes, logs


def test_fleet_value_is_300_seconds_and_the_ms_constant_is_gone():
    assert _const() == '300'
    assert 'TAK_LDAP_UPDATE_INTERVAL_MS' not in APP
    assert '_heal_coreconfig_updateinterval_ms' not in APP


def test_both_ldap_writers_write_the_fleet_constant_and_no_literal():
    assert "'updateinterval': TAK_LDAP_UPDATE_INTERVAL_SECONDS" in _fn('_apply_coreconfig_ldap_auth_et')
    assert 'updateinterval="{TAK_LDAP_UPDATE_INTERVAL_SECONDS}"' in _fn('_apply_coreconfig_ldap_auth_text')
    # no second place writes a number for it
    code = '\n'.join(l for l in APP.splitlines() if not l.lstrip().startswith('#'))
    assert re.findall(r'updateinterval\s*=\s*"\d', code) == []
    assert re.findall(r"'updateinterval':\s*'\d", code) == []


@pytest.mark.parametrize('old', ['30000', '30', '60000', '1', '86400', '0600'])
def test_heal_brings_any_number_to_300_and_changes_nothing_else(old):
    before = CORE % (LDAP % old)
    out, writes, logs = _heal(before)
    assert out is True and len(writes) == 1
    path, after = writes[0]
    assert path == '/opt/tak/CoreConfig.xml'
    assert after == before.replace('updateinterval="%s"' % old, 'updateinterval="300"')
    assert 'SECONDS' in logs[0] and 'NEXT restart; nothing was restarted' in logs[0]


def test_heal_is_idempotent_and_leaves_300_alone():
    out, writes, logs = _heal(CORE % (LDAP % '300'))
    assert out is False and writes == [] and logs == []
    _, first, _ = _heal(CORE % (LDAP % '30000'))
    out, again, logs = _heal(first[0][1])
    assert out is False and again == [] and logs == []


def test_heal_handles_single_quotes_an_open_tag_and_a_namespace_prefix():
    cc = CORE % (LDAP % '30000').replace('updateinterval="30000"', "updateinterval = '30000'")
    out, writes, _ = _heal(cc)
    assert out is True and "updateinterval = '300'" in writes[0][1]
    cc = CORE % (LDAP % '30000').replace('/>', '></ldap>').replace('<ldap ', '<ns0:ldap ').replace('</ldap>', '</ns0:ldap>')
    out, writes, _ = _heal(cc)
    assert out is True and 'updateinterval="300"' in writes[0][1] and '</ns0:ldap>' in writes[0][1]


def test_heal_leaves_a_missing_or_non_numeric_value_and_other_tags_alone():
    # missing attribute: TAK uses its own default (300), the same number
    no_attr = (LDAP % '1').replace(' updateinterval="1"', '')
    out, writes, _ = _heal(CORE % no_attr)
    assert out is False and writes == []
    out, writes, _ = _heal(CORE % (LDAP % '${INTERVAL}'))
    assert out is False and writes == []
    # not an <ldap> tag
    cc = (CORE % '<ldapish updateinterval="30000"/>').replace('<auth default="ldap" x509groups="true">', '<auth default="file">')
    out, writes, _ = _heal(cc)
    assert out is False and writes == []
    # a box with no CoreConfig at all
    out, writes, _ = _heal(CORE % (LDAP % '30000'), exists=False)
    assert out is False and writes == []


def test_unreadable_coreconfig_never_blocks_boot():
    out, writes, logs = _heal('', read_error=PermissionError('640 tak:tak'))
    assert out is False and writes == []
    assert 'skipped, will retry next boot' in logs[0]


def test_heal_never_restarts_tak_and_runs_once_at_startup():
    body = _fn('_heal_coreconfig_updateinterval')
    assert 'systemctl' not in body and 'restart_takserver' not in body and '_tak_restart' not in body
    assert APP.count('_heal_coreconfig_updateinterval(') == 2   # def + startup call


# ── the two LDAP writers, run for real against a CoreConfig that holds an old number ──────────────

def _writer_ns(store, **extra):
    import json
    import sys
    sys.path.insert(0, str(REPO))
    from modules import takserver_sso as sso
    ns = {'__name__': 'ui1926', 'json': json, 'time': __import__('time'), 'os': __import__('os'),
          'urllib': __import__('urllib'), 'ssl': __import__('ssl'), 'socket': __import__('socket'),
          'subprocess': __import__('subprocess'), 'threading': __import__('threading'), '_sso': sso,
          'CORECONFIG_PATH': '/opt/tak/CoreConfig.xml', 'TAK_LDAP_UPDATE_INTERVAL_SECONDS': _const(),
          '_tak_is_container': lambda: False, '_read_coreconfig': lambda p: store['text'],
          '_read_priv': lambda p: store['text'],
          '_write_priv': lambda p, t: store.update(text=t, wrote=True),
          '_apply_coreconfig_ldap_auth_text': lambda *a, **k: (False, 'fallback used')}
    ns.update(extra)
    return ns


@pytest.mark.parametrize('old', ['30000', '7'])
def test_resync_ldap_text_writer_writes_300(old):
    store = {'text': CORE % (LDAP % old)}
    src = _fn('_apply_coreconfig_ldap_auth_text')
    ns = _writer_ns(store)
    exec(compile(src, 'app.py', 'exec'), ns)
    ok, msg = ns['_apply_coreconfig_ldap_auth_text']('/opt/tak/CoreConfig.xml', '127.0.0.1', 'pw', plog=lambda m: None)
    assert ok, msg
    assert 'updateinterval="300"' in store['text'] and 'updateinterval="%s"' % old not in store['text']


@pytest.mark.parametrize('old', ['30000', '60', '300'])
def test_resync_ldap_et_writer_brings_the_number_to_300(old):
    store = {'text': CORE % (LDAP % old)}
    src = _fn('_apply_coreconfig_ldap_auth_et')
    ns = _writer_ns(store)
    exec(compile(src, 'app.py', 'exec'), ns)
    ok, msg = ns['_apply_coreconfig_ldap_auth_et']('/opt/tak/CoreConfig.xml', '127.0.0.1', 'ldappw')
    assert ok, msg
    if old == '300':
        # the number is already right: nothing else differs the first time only because the sample lacks other attributes
        assert re.search(r'updateinterval="300"', store['text'])
    else:
        assert store.get('wrote'), 'a different number must make the writer write'
        assert re.search(r'updateinterval="300"', store['text']) and not re.search(r'updateinterval="%s"' % old, store['text'])
