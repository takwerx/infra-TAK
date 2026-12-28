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
"""Upstream pins moved off published advisories (v10.2.8 W7-W9).

Found by the first run of the upstream watcher (2026-10-08):

    CRITICAL MediaMTX 1.20.0  GHSA-w334-5mp5-h897  CSRF on the Control API -> runOnInit; fixed 1.21.1
    HIGH     coturn 4.14.0    GHSA-m23x / GHSA-fvj6 + five MEDIUM; all fixed by 4.17.0
    MEDIUM   NetBird 0.74.4   GHSA-v5w2-pqxj-6r94 relay gob decode before HMAC; fixed 0.75.0

1.21.1 only refuses a browser POST whose origin is NOT allowed, so a config that allows '*'
keeps the hole open even on the fixed binary — the deploy templates must not write it.
"""

import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _v(s):
    return tuple(int(x) for x in re.findall(r'\d+', s)[:3])


def test_mediamtx_fresh_install_pin_has_the_csrf_fix():
    pin = re.search(r'^MEDIAMTX_VETTED_RELEASE = "([^"]+)"', APP, re.M).group(1)
    assert _v(pin) >= (1, 21, 1)


def test_mediamtx_fresh_install_pin_is_1_21_3_ops428():
    # ops #428: 1.21.3 carries the recording/JWT/camera fixes and the Go net/quic-go advisory bumps.
    pin = re.search(r'^MEDIAMTX_VETTED_RELEASE = "([^"]+)"', APP, re.M).group(1)
    assert _v(pin) >= (1, 21, 3)


def test_mediamtx_fresh_install_pin_is_1_21_4_ops817():
    # ops #817: 1.21.4 caps RTSP-over-WebSocket messages and adds an idle timeout during tunnel
    # detection (both before login), keeps passwords/tokens out of the debug log. Component check: ops #818.
    pin = re.search(r'^MEDIAMTX_VETTED_RELEASE = "([^"]+)"', APP, re.M).group(1)
    assert _v(pin) >= (1, 21, 4)


def test_mediamtx_fresh_install_pin_is_1_22_0_ops1643():
    # ops #1643: 1.22.0 drops control characters from the Location header (open redirect), allows requests
    # with no Origin when all origins are allowed, and deprecates (still reads) apiAllowOrigins.
    # Component check: fresh install, editor Upgrade/Rollback from 1.21.4 and older, video in CloudTAK (ops #1643).
    pin = re.search(r'^MEDIAMTX_VETTED_RELEASE = "([^"]+)"', APP, re.M).group(1)
    assert _v(pin) >= (1, 22, 0)


def test_mediamtx_fresh_install_pin_is_1_22_1_ops1743():
    # ops #1743: 1.22.1 fixes a panic in the WebRTC audio path when RTP packets arrive out of order or
    # are lost (reorder buffer size 5 is not a power of two; upstream #6607, #6329). Nothing else changes.
    # Component check: fresh install, editor Upgrade/Rollback from 1.22.0, TVR image, video in CloudTAK (ops #1743).
    pin = re.search(r'^MEDIAMTX_VETTED_RELEASE = "([^"]+)"', APP, re.M).group(1)
    assert _v(pin) >= (1, 22, 1)


def test_mediamtx_fresh_install_pin_is_1_23_0_ops2586():
    # ops #2586: MediaMTX 1.23.0 passed on Ubuntu 22.04, 24.04, Rocky 9 and ARM64 (fresh install, update from
    # v2.1.27, rollback and forward, stream plays) and in CloudTAK video on an infra-TAK box. It adds `ui*` keys
    # (off by default) and deprecates authHTTPExclude (a warning only). The pin must be exactly the tested release.
    pin = re.search(r'^MEDIAMTX_VETTED_RELEASE = "([^"]+)"', APP, re.M).group(1)
    assert pin == "1.23.0"


def test_mediamtx_1_23_pin_needs_editor_2_1_28_or_newer_ops2586():
    # ops #2586: a fresh 1.23.0 config on Rocky 9 holds nine `ui*` keys that 1.22.1 refuses. The editor's Rollback
    # gave up after 5 tries until mediamtx-installer#150 (v2.1.28: 30 tries). A 1.23.0 pin with an older editor pin
    # would ship a Rollback that fails on Rocky, so the editor pin must be v2.1.28 or newer (tag commit, not a branch).
    pin = re.search(r'^MEDIAMTX_VETTED_RELEASE = "([^"]+)"', APP, re.M).group(1)
    ref = re.search(r'^MEDIAMTX_EDITOR_REF = "v([0-9.]+)"', APP, re.M).group(1)
    sha = re.search(r'^MEDIAMTX_EDITOR_SHA = "([0-9a-f]{40})"', APP, re.M)
    if _v(pin) >= (1, 23, 0):
        assert _v(ref) >= (2, 1, 28)
        assert sha is not None


def test_pinned_editor_rollback_waits_30_tries_for_a_1_23_config_ops2586():
    # ops #2586: the editor's Rollback to 1.22.1 removes the nine `ui*` keys one restart at a time. v2.1.26 gave up
    # after 5 tries (red: the fresh 1.23.0 config on Rocky 9 left MediaMTX down); v2.1.28 allows 30 (mediamtx-installer#150).
    # Read the file the pin points at, so a pin that names v2.1.28 but fetches something else still fails.
    import urllib.error
    import urllib.request
    import pytest
    sha = re.search(r'^MEDIAMTX_EDITOR_SHA = "([0-9a-f]{40})"', APP, re.M).group(1)
    url = f'https://raw.githubusercontent.com/takwerx/mediamtx-installer/{sha}/config-editor/mediamtx_config_editor.py'
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            src = r.read().decode('utf-8')
    except (urllib.error.URLError, OSError) as e:
        pytest.skip(f'cannot reach raw.githubusercontent.com: {e}')
    assert 'max_fix_attempts = 30' in src
    assert 'max_fix_attempts = 5\n' not in src


def test_mediamtx_checksum_grep_matches_upstream_line_format_ops428():
    # The remote deploy greps checksums.sha256 for `<64 hex> [ *]<tarball>` and fails closed;
    # upstream writes the binary-mode `<hash> *<file>` form (seen in the real 1.21.3 file).
    pin = re.search(r'^MEDIAMTX_VETTED_RELEASE = "([^"]+)"', APP, re.M).group(1)
    tarball = f'mediamtx_v{pin}_linux_amd64.tar.gz'
    line = '0' * 64 + f' *{tarball}'
    assert re.search(rf'^[0-9a-f]{{64}} [ *]{re.escape(tarball)}$', line)
    assert '"^[0-9a-f]{{64}} [ *]{re.escape(tarball)}$"' in APP


def test_no_deploy_template_allows_every_api_origin():
    templates = re.findall(r'mediamtx_yml = f"""(.*?)"""', APP, re.S)
    assert len(templates) == 2
    for t in templates:
        assert "apiAllowOrigins: ['*']" not in t
        assert re.search(r'^apiAllowOrigins: \[\]$', t, re.M)
        # the API itself stays loopback-only
        assert re.search(r'^apiAddress: 127\.0\.0\.1:', t, re.M)


def test_coturn_pin_is_past_the_advisories():
    pin = re.search(r"^COTURN_IMAGE = 'coturn/coturn:([^']+)'", APP, re.M).group(1)
    assert _v(pin) >= (4, 17, 0)


def test_coturn_pin_has_the_4_19_security_fixes():
    # ops #816: 4.19.0 (memory-safety and auth fixes) and 4.19.1 (DTLS half-open limits, admin server,
    # oversize frame). The pin must be an exact tag, never a moving one.
    pin = re.search(r"^COTURN_IMAGE = 'coturn/coturn:([^']+)'", APP, re.M).group(1)
    assert _v(pin) >= (4, 19, 1)
    assert re.fullmatch(r'\d+\.\d+\.\d+', pin)


def test_coturn_pin_has_the_4_19_2_security_fixes():
    # ops #962: upstream 4.19.2 (Nov 18, 2026) security fixes in the UDP and DTLS listeners.
    # The pin must never slide back below 4.19.2.
    pin = re.search(r"^COTURN_IMAGE = 'coturn/coturn:([^']+)'", APP, re.M).group(1)
    assert _v(pin) >= (4, 19, 2)
    assert re.fullmatch(r'\d+\.\d+\.\d+', pin)


def test_coturn_flags_avoid_the_ones_418_removed():
    # ops #201: the override is built in one place for install and the startup converge
    body = APP[APP.index('def _coturn_override_content('):]
    body = body[body.index('return f"""services:\n  coturn:'):]
    body = body[:body.index('"""', 20)]
    for gone in ('--drop-invalid-packets', '--no-dtls', '--no-cli'):
        assert gone not in body


def test_netbird_vetted_and_dev_pins_are_past_the_relay_fix():
    # ops #150: 0.80.0 / v2.94.0 promoted dev -> vetted, so main boxes leave 0.74.4 too.
    for name in ('NETBIRD_SERVER_IMAGE', 'NETBIRD_SERVER_DEV_IMAGE'):
        pin = re.search(rf'^{name} = "netbirdio/netbird-server:([^"]+)"', APP, re.M).group(1)
        assert _v(pin) >= (0, 75, 0), name
    for name in ('NETBIRD_DASHBOARD_IMAGE', 'NETBIRD_DASHBOARD_DEV_IMAGE'):
        assert re.search(rf'^{name} = "netbirdio/dashboard:v[0-9.]+"', APP, re.M), name
    # every pin is an exact tag, never a moving one
    for name in ('NETBIRD_SERVER_IMAGE', 'NETBIRD_DASHBOARD_IMAGE',
                 'NETBIRD_SERVER_DEV_IMAGE', 'NETBIRD_DASHBOARD_DEV_IMAGE'):
        val = re.search(rf'^{name} = "([^"]+)"', APP, re.M).group(1)
        assert ':latest' not in val and re.search(r':v?\d+\.\d+\.\d+$', val), name


def test_netbird_vetted_pair_is_0_82_1_and_dev_pair_is_not_behind():
    # ops #427, #819: 0.82.1 / v2.96.0 passed the gated T&E and is promoted to the vetted (main) pair,
    # so a fresh install or a main-channel box no longer deploys 0.80.0 / v2.94.0. The dev pair must
    # never be older than the vetted pair.
    def pin(name):
        return re.search(rf'^{name} = "[^:"]+:v?([^"]+)"', APP, re.M).group(1)
    assert pin('NETBIRD_SERVER_IMAGE') == '0.82.1'
    assert pin('NETBIRD_DASHBOARD_IMAGE') == '2.96.0'
    # ops #2197: the dev pair moved on to 0.85.1 / v2.101.0 (see test_netbird_peer_stats_083_ops1088.py)
    assert pin('NETBIRD_SERVER_DEV_IMAGE') == '0.85.1'
    assert pin('NETBIRD_DASHBOARD_DEV_IMAGE') == '2.101.0'
    assert _v(pin('NETBIRD_SERVER_DEV_IMAGE')) >= _v(pin('NETBIRD_SERVER_IMAGE'))
    assert _v(pin('NETBIRD_DASHBOARD_DEV_IMAGE')) >= _v(pin('NETBIRD_DASHBOARD_IMAGE'))


def test_netbird_never_configures_a_mysql_store():
    # ops #427: NetBird 0.82.0 removed the MySQL store. infra-TAK must keep relying on the
    # default (sqlite) store, so no NetBird config it writes may name another engine.
    assert not re.search(r'engine:\s*["\']?mysql', APP, re.I)
    assert not re.search(r'NB_STORE_ENGINE|NETBIRD_STORE_ENGINE', APP)
