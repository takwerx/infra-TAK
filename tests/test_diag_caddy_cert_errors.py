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
"""Diagnostics show why Caddy has no certificate (ops #1812, infra-TAK #944).

A fresh box whose Caddy could not get a certificate for tak.<domain> cannot move the LDAP
outpost to its public name, so every user sign-in fails with Invalid credentials (49). The
report said "no working certificate" but not why (router, DNS, rate limit). It now carries the
Caddy certificate error lines and a tls line for tak.<domain>.
"""

import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')

ACME_JOURNAL = '\n'.join([
    '{"level":"info","msg":"serving initial configuration"}',
    '{"level":"error","logger":"tls.obtain","msg":"will retry","error":"[tak.example.org] Obtain: '
    'acme: error: 400 :: urn:ietf:params:acme:error:connection :: 203.0.113.9: Timeout during connect '
    '(likely firewall problem)"}',
    '{"level":"info","msg":"handled request"}',
    '{"level":"error","logger":"tls.obtain","msg":"will retry","error":"[tak.example.org] Obtain: '
    'acme: error: 400 :: connection refused"}',
])


def _ns(cmd_output):
    ns = {'re': re, '_diag_cmd': lambda *a, **k: cmd_output}
    ns['_diag_cmd_args'] = []
    src_re = re.search(r'^_DIAG_CADDY_CERT_RE = re\.compile\(.*?\)\n', APP, re.S | re.M).group(0)
    src_fn = re.search(r'^def _diag_caddy_cert_errors\(.*?(?=^\S)', APP, re.S | re.M).group(0)
    exec(compile(src_re, 'app.py:re', 'exec'), ns)
    exec(compile(src_fn, 'app.py:_diag_caddy_cert_errors', 'exec'), ns)
    return ns


def test_acme_failure_lines_are_shown():
    out = _ns(ACME_JOURNAL)['_diag_caddy_cert_errors']()
    text = '\n'.join(out)
    assert 'caddy certificate errors (last 2 of 2' in out[0]
    assert 'Timeout during connect' in text
    assert 'serving initial configuration' not in text      # ordinary lines stay out


def test_only_the_last_few_lines_are_kept():
    lines = [f'{{"level":"error","msg":"Obtain failed attempt {i}"}}' for i in range(20)]
    out = _ns('\n'.join(lines))['_diag_caddy_cert_errors'](max_lines=6)
    assert len(out) == 7 and 'attempt 19' in out[-1] and 'attempt 13' not in '\n'.join(out)


def test_clean_journal_says_none():
    out = _ns('{"level":"info","msg":"certificate obtained successfully"}')['_diag_caddy_cert_errors']()
    assert out == ['caddy certificate errors: none in the last 400 log lines']


def test_unreadable_journal_says_so_and_never_raises():
    for raw in ('', '(journalctl failed: not found)', 'Hint: You are currently not seeing messages from '
                'other users. permission denied'):
        out = _ns(raw)['_diag_caddy_cert_errors']()
        assert out == ['caddy certificate errors: (journal not readable on this box)']


def test_connectivity_section_calls_it_and_checks_the_tak_name():
    section = re.search(r'^def _diag_section_connectivity\(.*?(?=^\S)', APP, re.S | re.M).group(0)
    assert '_diag_caddy_cert_errors()' in section
    assert "f'tak.{fqdn}:{_hp}'" in section
    assert "('infratak.:', 'tak.:')" in section        # no fqdn: neither name is probed
