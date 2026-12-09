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
"""WebTAK off stays off, and the retention link does not send people to a 403.

1. The Let's Encrypt install rewrites the whole 8446 connector. It hardcoded
   enableAdminUI="true" enableWebtak="true", so a TAK Server deployed with WebTAK off had
   8446 opened to the browser again when its LE cert landed. It now keeps the values the
   connector already has.
2. The "Set a retention period" banner link went to the Caddy-proxied 8446 whenever an
   FQDN was set. With WebTAK off that is a 403; the link now goes to the cert-auth 8443.

app.py cannot be imported in a test, so the code is cut out of it and run against stubs:
the code under test is the shipped text.
"""

import ast
import html
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _segment(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found at module level in app.py')


def _load(names, ns):
    for n in names:
        exec(_segment(n), ns)
    return ns


_FLAG_NAMES = ['_TAK_8446_CONNECTOR_RE', '_TAK_8446_UI_DEFAULTS', '_tak_8446_ui_flags',
               '_tak_8446_le_connector', '_tak_8446_connector_has_le']


def _flags_ns():
    return _load(_FLAG_NAMES, {'re': re})


def _conn(attrs):
    return f'<Configuration><network><connector port="8446" {attrs}/></network></Configuration>'


def test_le_connector_keeps_webtak_off():
    ns = _flags_ns()
    content = _conn('clientAuth="false" _name="cert_https" enableAdminUI="true" '
                    'enableWebtak="false" enableNonAdminUI="false"')
    new = ns['_tak_8446_le_connector'](content, 'pw')
    assert 'enableWebtak="false"' in new
    assert 'enableAdminUI="true"' in new
    assert 'enableNonAdminUI="false"' in new
    patched = ns['_TAK_8446_CONNECTOR_RE'].sub(lambda _m: new, content, count=1)
    assert ns['_tak_8446_connector_has_le'](patched)


def test_le_connector_keeps_admin_ui_off():
    ns = _flags_ns()
    content = _conn('clientAuth="false" _name="cert_https" enableAdminUI="false" '
                    'enableWebtak="true" enableNonAdminUI="false"')
    new = ns['_tak_8446_le_connector'](content, 'pw')
    assert 'enableAdminUI="false"' in new and 'enableWebtak="true"' in new


def test_le_connector_rerun_is_a_noop():
    """An LE connector already in place is rewritten to the same text (the idempotent path)."""
    ns = _flags_ns()
    first = ns['_tak_8446_le_connector'](
        _conn('clientAuth="false" _name="cert_https" enableAdminUI="true" enableWebtak="false" '
              'enableNonAdminUI="false"'), 'pw')
    content = f'<Configuration><network>{first}</network></Configuration>'
    again = ns['_TAK_8446_CONNECTOR_RE'].sub(
        lambda _m: ns['_tak_8446_le_connector'](content, 'pw'), content, count=1)
    assert again == content


def test_absent_attributes_keep_the_old_values():
    ns = _flags_ns()
    new = ns['_tak_8446_le_connector'](_conn('clientAuth="false" _name="cert_https"'), 'pw')
    assert 'enableAdminUI="true" enableWebtak="true" enableNonAdminUI="false"' in new


def test_garbage_value_falls_back():
    ns = _flags_ns()
    f = ns['_tak_8446_ui_flags'](_conn('enableWebtak="x&quot; onload=1"'))
    assert f['enableWebtak'] == 'true'


def test_no_hardcoded_webtak_true_left_in_le_install():
    for fn in ('_install_le_cert_on_8446_container', 'install_le_cert_on_8446'):
        seg = _segment(fn)
        assert 'enableWebtak="true"' not in seg, fn
        assert '_tak_8446_le_connector(' in seg, fn


# ── retention banner link ─────────────────────────────────────────────────────

def _bar(host, webtak_on):
    class _Path:
        @staticmethod
        def exists(p):
            return True

    class _OS:
        path = _Path

    ns = {
        'os': _OS, 'html': html,
        'TAK_RETENTION_POLICY_YML': '/opt/tak/conf/retention/retention-policy.yml',
        '_cotdb_retention_hours': lambda: None,
        '_get_takserver_host': lambda s: host,
        '_get_takserver_base_url': lambda s: f'https://{host or "203.0.113.5"}',
        '_tak_8446_webtak_on': lambda: webtak_on,
    }
    exec(_segment('_no_retention_bar'), ns)
    out = ns['_no_retention_bar']({})
    return re.search(r'href="([^"]+)"', out['html']).group(1)


def test_banner_proxied_link_when_webtak_on():
    assert _bar('tak.example.org', True) == 'https://tak.example.org'


def test_banner_goes_to_8443_when_webtak_off():
    assert _bar('tak.example.org', False) == 'https://tak.example.org:8443'


def test_banner_no_fqdn_still_8443():
    assert _bar('', True) == 'https://203.0.113.5:8443'


# ── cached CoreConfig read ────────────────────────────────────────────────────

def _webtak_ns(content_box, mtime_box, reads):
    class _OS:
        @staticmethod
        def stat(p):
            if mtime_box[0] is None:
                raise OSError('missing')
            return type('S', (), {'st_mtime': mtime_box[0]})()

    def _read_priv(p):
        reads.append(p)
        if isinstance(content_box[0], Exception):
            raise content_box[0]
        return content_box[0]

    ns = _load(_FLAG_NAMES + ['_TAK_8446_WEBTAK_CACHE', '_tak_8446_webtak_on'],
               {'re': re, 'os': _OS, '_read_priv': _read_priv})
    return ns


def test_webtak_on_reads_once_per_mtime():
    content = [_conn('enableAdminUI="true" enableWebtak="false"')]
    mtime, reads = [1.0], []
    ns = _webtak_ns(content, mtime, reads)
    assert ns['_tak_8446_webtak_on']() is False
    assert ns['_tak_8446_webtak_on']() is False
    assert len(reads) == 1
    content[0] = _conn('enableAdminUI="true" enableWebtak="true"')
    mtime[0] = 2.0
    assert ns['_tak_8446_webtak_on']() is True
    assert len(reads) == 2


def test_webtak_on_unknown_counts_as_on():
    reads = []
    ns = _webtak_ns([''], [None], reads)
    assert ns['_tak_8446_webtak_on']() is True
    ns = _webtak_ns([PermissionError('denied')], [1.0], reads)
    assert ns['_tak_8446_webtak_on']() is True
