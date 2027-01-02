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
"""One media-infra pin for every architecture (v10.2.8 W2).

ghcr, 2026-10-08: media-infra v9.7.0 is a single-arch amd64 manifest; v9.10.0 and v9.11.0 are
image indexes with amd64 + arm64. So the ARM-only v9.1.1 pin (and its RTSP-lease caveat) and
the on-box arm64 source build — which built CloudTAK's own tag, an image the override never
ran — both go. v9.9.0 also fixes HLS proxy playback dying at 10 minutes.

v10.2.21: the pin moves to v9.12.1 (MediaMTX 1.21.2), still an amd64 + arm64 index (2026-10-19).

ops #821: the pin moves to v9.15.1. v9.13.0 rebased the image on node:26-alpine (Node 26.13+), which
closes the Brotli decoder CVE-2026-111497 that v9.12.1 (node:24) carried; v9.14.0 adds an AWS Elastic IP
task that starts only when EIP_ALLOCATION_ID is set. v9.13.0 to v9.15.0 do not start (no libatomic, exit 127,
dfpc-coe/media-infra#63); v9.15.1 installs it. Still an amd64 + arm64 index (2026-11-17).

ops #1865: the pin moves to v9.16.0 (MediaMTX 1.22.1). Still an amd64 + arm64 index (2026-12-07).

ops #1523: the pin moves to v9.19.0 (camera-redirect SSRF fix in the MediaMTX build; HLS segment SSRF and secure-lease
read checks in v9.17.0 and v9.18.0). Still an amd64 + arm64 index (2026-12-25).

ops #2811: the pin moves to v9.21.0 (playlist limits, signed URL recheck, stream name path check, `POST /auth` on loopback
only, 2-minute internal lease token). Still an amd64 + arm64 index (2026-12-28).
"""

import ast
import pathlib
import re
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _func(name):
    return re.search(rf'^def {name}\(.*?(?=^def |^[A-Z_]+ = )', APP, re.S | re.M).group(0)


def test_single_multiarch_pin():
    assert "MEDIA_INFRA_IMAGE = 'ghcr.io/dfpc-coe/media-infra:v9.21.0'" in APP
    assert 'MEDIA_INFRA_MULTIARCH = True' in APP
    body = _func('_cloudtak_build_override_yml')
    assert 'media_image = _cloudtak_media_image(settings)' in body
    assert "'arm64', 'aarch64'" not in re.sub(r'#.*', '', body.split('media_image =')[1][:200])
    assert 'image: {media_image}' in body


def test_constant_is_defined_before_its_first_user():
    assert APP.index('MEDIA_INFRA_IMAGE = ') < APP.index('def _cloudtak_build_override_yml(')


def test_arm64_source_build_is_skipped_for_a_multiarch_pin():
    src = ast.get_source_segment(APP, next(
        n for n in ast.parse(APP).body
        if isinstance(n, ast.FunctionDef) and n.name == '_cloudtak_build_arm64_media'))
    ran, logs = [], []
    ns = {'_host_arch': lambda: 'arm64', 'MEDIA_INFRA_MULTIARCH': True,
          'MEDIA_INFRA_IMAGE': 'ghcr.io/dfpc-coe/media-infra:v9.21.0',
          'subprocess': types.SimpleNamespace(run=lambda *a, **k: ran.append(a))}
    exec(compile(src, 'app.py', 'exec'), ns)
    assert ns['_cloudtak_build_arm64_media']('/nonexistent', plog=logs.append) is False
    assert ran == []
    assert any('publishes an arm64 image' in l for l in logs)


def test_arm_prepull_includes_media_when_the_pin_is_multiarch():
    assert "if _host_arch() == 'arm64' and not MEDIA_INFRA_MULTIARCH:" in APP


def test_media_patch_still_replaces_upstream_hls_variant():
    # v9.10.0 started shipping `hlsVariant: fmp4`; ours must replace it, not duplicate it.
    apply = re.search(r"^_CT_MEDIA_APPLY_SH = r'''(.*?)'''", APP, re.S | re.M).group(1)
    # ops #950: the old keys are filtered out (grep -v, every one of the five) before ours is added
    assert "grep -vE '^(hlsVariant|" in apply
    assert apply.index("grep -vE '^(hlsVariant|") < apply.rindex('hlsVariant: mpegts')


def test_pin_has_node_26_and_libatomic_ops821():
    """v9.12.1 runs Node 24 and carries the Brotli decoder bug (CVE-2026-111497); v9.13.0 is the first
    media-infra on node:26-alpine, but v9.13.0 to v9.15.0 have no libatomic so the container never starts
    (exit 127). v9.15.1 is the first good one. Fails on the old v9.12.1 pin and on v9.13.0 to v9.15.0."""
    pin = re.search(r"^MEDIA_INFRA_IMAGE = 'ghcr\.io/dfpc-coe/media-infra:v(\d+)\.(\d+)\.(\d+)'", APP, re.M)
    assert pin, 'MEDIA_INFRA_IMAGE is not a plain vMAJOR.MINOR.PATCH tag'
    assert tuple(int(x) for x in pin.groups()) >= (9, 15, 1)


def test_override_never_sets_the_elastic_ip_variable_ops821():
    """media-infra v9.14.0 and later start an AWS Elastic IP task when EIP_ALLOCATION_ID is set. It must stay
    unset in the CloudTAK override, so the task never runs on our boxes."""
    code = '\n'.join(l for l in APP.splitlines() if not l.lstrip().startswith('#'))
    assert 'EIP_ALLOCATION_ID' not in code


def test_pin_is_mediamtx_1_22_1_or_newer_ops1865():
    """media-infra v9.16.0 is the first image on MediaMTX 1.22.1: it carries the WebRTC audio reorder fix
    (1.22.0 panicked on out-of-order or lost audio) and drops the ffmpeg and mbedtls3 versions v9.15.1 has
    CVEs in. Fails on the v9.15.1 pin."""
    pin = re.search(r"^MEDIA_INFRA_IMAGE = 'ghcr\.io/dfpc-coe/media-infra:v(\d+)\.(\d+)\.(\d+)'", APP, re.M)
    assert pin, 'MEDIA_INFRA_IMAGE is not a plain vMAJOR.MINOR.PATCH tag'
    assert tuple(int(x) for x in pin.groups()) >= (9, 16, 0)


def test_pin_has_the_camera_redirect_ssrf_fix_ops1523():
    """v9.19.0 is the first media-infra whose MediaMTX refuses a Video Lease source that points (or redirects)
    to an internal address (BTY-2026-12-23-Media-Server-Camera-Redirect-SSRF). Fails on the v9.16.0 pin."""
    pin = re.search(r"^MEDIA_INFRA_IMAGE = 'ghcr\.io/dfpc-coe/media-infra:v(\d+)\.(\d+)\.(\d+)'", APP, re.M)
    assert pin and tuple(int(x) for x in pin.groups()) >= (9, 19, 0)


def test_pin_has_the_hls_proxy_and_lease_hardening_ops2811():
    """v9.21.0 is the first media-infra with all five security releases after v9.16.0: v9.20.0 (playlist limits, signed
    URL recheck against the lease, stream name path check) and v9.21.0 (`POST /auth` on loopback only, segment header
    filter, path name checks). v9.19.0 has only the SSRF half. Fails on the v9.19.0 pin."""
    pin = re.search(r"^MEDIA_INFRA_IMAGE = 'ghcr\.io/dfpc-coe/media-infra:v(\d+)\.(\d+)\.(\d+)'", APP, re.M)
    assert pin and tuple(int(x) for x in pin.groups()) >= (9, 21, 0)


def test_pin_still_needs_cloudtak_with_the_allow_list_route_ops2811():
    """From v9.19.0 the media server reads `GET /api/video/proxy` (CloudTAK 14.21.12 and later). The vetted CloudTAK
    release must not fall below it, or every internal video source is refused."""
    vetted = re.search(r'^CLOUDTAK_VETTED_RELEASE = "(\d+)\.(\d+)\.(\d+)"', APP, re.M)
    assert vetted and tuple(int(x) for x in vetted.groups()) >= (14, 21, 12)


def test_media_patches_still_match_the_pinned_image_ops1523():
    """v9.19.0 and v9.21.0 keep the two lines our media patches rewrite: the reaper's `'ephemeral', 'all'` query and
    `source: path.proxy,` in createPayload. The converger needs both (checked against the upstream tag)."""
    apply = re.search(r"^_CT_MEDIA_APPLY_SH = r'''(.*?)'''", APP, re.S | re.M).group(1)
    assert "'ephemeral', 'all'" in apply and 'source: path.proxy,' in apply
