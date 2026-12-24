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
"""TAK Server certificate names when `[ server ]` is not the last section of config.cfg
(ops #2547, infra-TAK #1190: Fix it failed with every name missing and put the old cert back).

makeCert.sh appends `subjectAltName = @alt_names` to the END of its copy of config.cfg. When a
section follows `[ server ]` that line lands in the wrong section, openssl exits 0 and signs a
certificate with no subjectAltName at all. The managed block must therefore carry the
`subjectAltName` line inside `[ server ]` itself. These tests sign with the real openssl, the
way makeCert.sh does.
"""

import ast
import ipaddress
import pathlib
import re
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
SRC = (REPO / 'app.py').read_text(encoding='utf-8')

_NAMES = {'_TAK_SAN_BEGIN', '_TAK_SAN_END', '_TAK_SAN_EXT_BEGIN', '_TAK_SAN_EXT_END', '_TAK_SAN_HOST_RE'}
_FUNCS = {'_tak_server_cert_names', '_tak_strip_managed', '_tak_config_cfg_with_names',
          '_cert_san_entries', '_tak_server_cert_why'}


def _load():
    ns = {'re': re, 'ipaddress': ipaddress, 'subprocess': subprocess}
    for node in ast.parse(SRC).body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', '') in _NAMES for t in node.targets):
            exec(compile(ast.Module([node], []), 'app.py', 'exec'), ns)
        elif isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
            exec(compile(ast.Module([node], []), 'app.py', 'exec'), ns)
    ns['_get_service_domain'] = lambda _s, _k: 'takserver.example.test'
    return ns


NS = _load()
SETTINGS = {'fqdn': 'example.test', 'server_ip': '192.0.2.10'}
WANT = ['DNS:takserver', 'DNS:takserver.example.test', 'DNS:example.test', 'IP:192.0.2.10',
        'DNS:localhost', 'IP:127.0.0.1']

# The shape of TAK Server's own certs/config.cfg: `[ server ]` is the last section.
STOCK = """[ ca ]
default_ca = CA_default

[ req ]
distinguished_name = req_distinguished_name

[ v3_ca ]
basicConstraints=critical,CA:TRUE

[ client ]
basicConstraints=critical,CA:FALSE
extendedKeyUsage = critical, clientAuth

[ server ]
basicConstraints=critical,CA:FALSE
keyUsage=critical, digitalSignature, keyEncipherment
extendedKeyUsage = critical, clientAuth, serverAuth
"""
# The same file with a section after `[ server ]` (the layout that reproduced the report).
SECTION_AFTER = STOCK + "\n[ extra_after ]\nfoo = bar\n"

needs_openssl = pytest.mark.skipif(shutil.which('openssl') is None, reason='openssl not installed')


def _with_names(cfg):
    out = NS['_tak_config_cfg_with_names'](cfg, NS['_tak_server_cert_names'](SETTINGS))
    assert out is not None
    return out


def _make_cert(tmp_path, cfg_text):
    """What makeCert.sh does for `server takserver`: copy config.cfg, append the SAN lines, sign."""
    def ossl(*args):
        r = subprocess.run(['openssl', *args], cwd=tmp_path, capture_output=True, text=True)
        return r
    ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem',
         '-subj', '/CN=test-ca', '-days', '30')
    ossl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', 's.key', '-out', 's.csr',
         '-subj', '/CN=takserver')
    (tmp_path / 'config-takserver.cfg').write_text(
        cfg_text + "\nsubjectAltName = @alt_names\n[alt_names]\nDNS.1 = takserver\n")
    r = ossl('x509', '-sha256', '-req', '-days', '30', '-in', 's.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
             '-CAcreateserial', '-out', 's.pem', '-extensions', 'server', '-extfile', 'config-takserver.cfg')
    assert r.returncode == 0, r.stderr
    return NS['_cert_san_entries']((tmp_path / 's.pem').read_text())


@needs_openssl
def test_stock_layout_cert_carries_every_name(tmp_path):
    assert sorted(_make_cert(tmp_path, _with_names(STOCK))) == sorted(WANT)


@needs_openssl
def test_section_after_server_still_gets_every_name(tmp_path):
    """Red without the fix: the cert came out with no subjectAltName and every name missing."""
    assert sorted(_make_cert(tmp_path, _with_names(SECTION_AFTER))) == sorted(WANT)


def test_subject_alt_name_line_sits_inside_the_server_section():
    out = _with_names(SECTION_AFTER)
    lines = out.splitlines()
    server = next(i for i, ln in enumerate(lines) if re.match(r'^\s*\[\s*server\s*\]\s*$', ln))
    nxt = next(i for i, ln in enumerate(lines) if i > server and ln.startswith('['))
    assert 'subjectAltName = @alt_names' in lines[server + 1:nxt]
    # and the names block still sits above `[ server ]`
    assert lines.index('[ alt_names ]') < server


def test_rewrite_is_stable():
    once = _with_names(SECTION_AFTER)
    assert _with_names(once) == once


def test_old_single_block_layout_is_upgraded_not_doubled():
    """A box that already ran an older infra-TAK has only the [alt_names] block above [ server ]."""
    old = STOCK.replace('[ server ]', NS['_TAK_SAN_BEGIN'] + '\n[ alt_names ]\nDNS.2 = stale.example.test\n'
                        + NS['_TAK_SAN_END'] + '\n\n[ server ]')
    out = _with_names(old)
    assert 'stale.example.test' not in out
    assert out.count('[ alt_names ]') == 1
    assert out.count('subjectAltName = @alt_names') == 1


def test_unterminated_block_and_missing_server_section_are_left_alone():
    names = NS['_tak_server_cert_names'](SETTINGS)
    broken = STOCK.replace('[ server ]', NS['_TAK_SAN_EXT_BEGIN'] + '\n[ server ]')
    assert NS['_tak_config_cfg_with_names'](broken, names) is None
    assert NS['_tak_config_cfg_with_names']('[ ca ]\nx = 1\n', names) is None


def test_why_names_the_reason_in_plain_words():
    why = NS['_tak_server_cert_why']([], "cp: cannot open 'config.cfg': Permission denied\nok line\n", None)
    text = ' | '.join(why)
    assert 'no subjectAltName at all' in text
    assert 'config-takserver.cfg' in text and 'missing or unreadable' in text
    assert 'Permission denied' in text and 'ok line' not in text
    assert NS['_tak_server_cert_why'](None, '', STOCK)[0] == 'openssl could not read the new takserver.pem'
    assert NS['_tak_server_cert_why'](['DNS:x'], '', _with_names(STOCK)) == ['makeCert.sh reported no error']


def test_fix_job_tells_unreadable_from_nameless_and_logs_the_reason():
    """The Fix job must not fold 'unreadable' into 'no names' and must log why before it restores."""
    job = SRC[SRC.index("def takserver_server_cert_fix"):]
    job = job[:job.index("def _tak_coreconfig_keystore")]
    assert "_cert_san_entries(_read_priv(f'{cert_dir}/takserver.pem')) or []" not in job
    assert job.index('_tak_server_cert_why(') < job.index("The new certificate is missing")
