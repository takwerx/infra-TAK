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
"""ops #3106: a *.domain certificate does not cover tiles.map.<domain>.

In custom certificate mode Caddy then asks Let's Encrypt for that one name and serves the
uploaded certificate anyway. The page advised a wildcard and did not say this. Diagnostics
also marked every name behind a proxy as wrong in this mode.
"""

import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
PAGE = (REPO / 'templates' / 'caddy.html').read_text(encoding='utf-8')

BOX = '198.51.100.10'
PROXY = '203.0.113.77'


def _src(name):
    return re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M).group(0)


def _load(*names, **ns):
    ns.setdefault('re', re)
    for n in names:
        exec(compile(_src(n), f'app.py:{n}', 'exec'), ns)
    return ns


def _domains(settings):
    fqdn = settings['fqdn']
    d = {'infratak': 'infratak', 'takportal': 'takportal', 'cloudtak_map': 'map',
         'cloudtak_tiles': 'tiles.map', 'mediamtx': 'stream', 'tak_video_restreamer': 'stream'}
    return {k: f'{v}.{fqdn}' for k, v in d.items()}


def _uncovered(names, *installed):
    ns = _load('_cert_name_matches', '_cert_uncovered_message', '_custom_cert_uncovered',
               _get_all_service_domains=_domains)
    return ns['_custom_cert_uncovered'](names, {'fqdn': 'example.com'},
                                        {m: {'installed': True} for m in installed})


def test_wildcard_certificate_names_the_tiles_host():
    out = _uncovered(['*.example.com'], 'cloudtak', 'takportal')
    assert len(out) == 1
    assert 'tiles.map.example.com (cloudtak_tiles)' in out[0]
    assert '*.example.com does not cover it' in out[0]


def test_certificate_that_names_tiles_has_no_warning():
    assert _uncovered(['*.example.com', 'tiles.map.example.com'], 'cloudtak', 'takportal') == []


def test_module_not_installed_is_not_listed():
    assert _uncovered(['*.example.com'], 'takportal') == []


def test_console_name_is_always_checked():
    out = _uncovered(['other.example.org'])
    assert len(out) == 1 and 'infratak.example.com' in out[0]
    assert 'wildcard' not in out[0]


def test_shared_stream_host_is_listed_once():
    out = _uncovered(['infratak.example.com'], 'mediamtx', 'tak_video_restreamer')
    assert len(out) == 1 and 'stream.example.com' in out[0]


def test_unreadable_certificate_lists_nothing():
    assert _uncovered([], 'cloudtak') == []


def test_upload_warning_and_status_answer_use_the_new_text():
    assert '_cert_uncovered_message(names, host, k)' in _src('_validate_custom_cert')
    assert "info['uncovered'] = _custom_cert_uncovered(" in _src('caddy_custom_cert_info')
    assert '(d.uncovered||[]).forEach' in PAGE
    assert 'w.textContent=' in PAGE


def test_page_text_says_the_wildcard_is_not_enough():
    assert "tiles.map.{{ settings.get('fqdn','') }}" in PAGE
    assert 'also add tiles.map.yourdomain.com' in PAGE
    assert 'Caddy never attempts Let' not in PAGE


def _connectivity(settings, ip):
    class _Socket:
        AF_INET = 2
        SOCK_STREAM = 1

        @staticmethod
        def getaddrinfo(*a, **k):
            return [(2, 1, 6, '', (ip, 0))]

        @staticmethod
        def create_connection(*a, **k):
            raise OSError('no network in this test')

    class _NoTools:
        @staticmethod
        def which(name):
            return None

    ns = _load('_diag_section_connectivity', socket=_Socket, shutil=_NoTools, time=__import__('time'),
               _get_service_domain=lambda s, k: _domains(s).get(k, ''), _relay_public_ip=lambda s: '',
               _box_local_ipv4s=lambda: set(), _diag_cmd=lambda *a, **k: '',
               _firewall_status_local=lambda: {}, _fw_backend=lambda: 'ufw',
               _caddy_https_port=lambda s: 443, _diag_caddy_cert_errors=lambda: [])
    return '\n'.join(ns['_diag_section_connectivity'](settings))


def test_diagnostics_in_custom_mode_does_not_mark_a_proxied_name():
    out = _connectivity({'fqdn': 'example.com', 'server_ip': BOX, 'ssl_mode': 'custom'}, PROXY)
    assert f'(not server_ip {BOX}: a proxy or gateway in front can cause this)' in out
    assert '<-- not server_ip' not in out


def test_diagnostics_keeps_the_mark_in_lets_encrypt_mode():
    for mode in ({}, {'ssl_mode': ''}, {'ssl_mode': 'letsencrypt'}):
        out = _connectivity(dict({'fqdn': 'example.com', 'server_ip': BOX}, **mode), PROXY)
        assert f'<-- not server_ip {BOX}' in out
