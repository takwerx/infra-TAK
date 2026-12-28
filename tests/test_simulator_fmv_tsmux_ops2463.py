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
"""The synthetic FMV MPEG-TS muxer (ops #2463).

A small TS reader in this file (not tsmux code) checks the output: every packet is 188 bytes
with the sync byte, continuity counters step per PID, the PMT has H.264 (0x1B) and KLV (0x06 with
the KLVA descriptor), and the KLV of frame n has the same PTS as video frame n.
"""

import io

import pytest

from simulator.fmv import tsmux

AUD = b'\x00\x00\x00\x01\x09\xf0'


def _au(n, key, size):
    nal = 0x65 if key else 0x41                     # IDR slice / non-IDR slice
    return AUD + b'\x00\x00\x00\x01' + bytes([nal]) + bytes([n & 0xFF]) * size


def _packets(data):
    assert len(data) % 188 == 0
    for i in range(0, len(data), 188):
        p = data[i:i + 188]
        assert p[0] == 0x47
        pid = ((p[1] & 0x1F) << 8) | p[2]
        pusi = bool(p[1] & 0x40)
        afc = (p[3] >> 4) & 3
        cc = p[3] & 0x0F
        j = 4
        af = b''
        if afc & 2:
            af = p[5:5 + p[4]]
            j = 5 + p[4]
        yield pid, pusi, cc, af, (p[j:] if afc & 1 else b'')


def _pes_units(data, pid):
    units, cur = [], None
    for p, pusi, _, _, payload in _packets(data):
        if p != pid:
            continue
        if pusi:
            if cur is not None:
                units.append(bytes(cur))
            cur = bytearray()
        cur += payload
    units.append(bytes(cur))
    return units


def _pts(pes):
    assert pes[:3] == b'\x00\x00\x01' and pes[7] & 0x80
    b = pes[9:14]
    return ((b[0] >> 1) & 7) << 30 | b[1] << 22 | (b[2] >> 1) << 15 | b[3] << 7 | b[4] >> 1


def test_crc32_mpeg_check_value():
    assert tsmux.crc32_mpeg(b'123456789') == 0x0376E6E7       # CRC-32/MPEG-2 check value


@pytest.fixture(scope='module')
def muxed():
    fps = 30
    sizes = [5000, 30, 183, 184, 185, 200000, 1, 70000]        # edge sizes around one packet
    aus = [(_au(n, n % 4 == 0, s), n % 4 == 0) for n, s in enumerate(sizes)]
    buf = io.BytesIO()
    tsmux.mux(buf, aus, lambda n: b'KLV%03d' % n * (n + 1), fps)
    return buf.getvalue(), aus, fps


def test_packets_and_continuity(muxed):
    data, _, _ = muxed
    last = {}
    for pid, _, cc, _, payload in _packets(data):
        assert pid in (tsmux.PAT_PID, tsmux.PMT_PID, tsmux.VIDEO_PID, tsmux.KLV_PID)
        if pid in last:
            assert cc == (last[pid] + 1) & 0x0F
        last[pid] = cc


def test_pmt_streams(muxed):
    data, _, _ = muxed
    pmt = next(payload for pid, pusi, _, _, payload in _packets(data) if pid == tsmux.PMT_PID)
    sec = pmt[1 + pmt[0]:]
    length = ((sec[1] & 0x0F) << 8) | sec[2]
    sec = sec[:3 + length]
    assert sec[0] == 0x02
    assert tsmux.crc32_mpeg(sec) == 0                          # the CRC covers the section
    assert b'\x1b\xe1\x00' in sec and b'\x06\xe1\x01' in sec
    assert b'\x05\x04KLVA' in sec


def test_video_and_klv_share_pts(muxed):
    data, aus, fps = muxed
    video = _pes_units(data, tsmux.VIDEO_PID)
    klvs = _pes_units(data, tsmux.KLV_PID)
    assert len(video) == len(klvs) == len(aus)
    for n, (v, k) in enumerate(zip(video, klvs)):
        want = tsmux.PTS_BASE + round(n * 90000 / fps)
        assert _pts(v) == _pts(k) == want
        assert v[3] == 0xE0 and k[3] == 0xBD
        assert k[6] & 0x04                                     # data_alignment_indicator
        assert v[9 + 5:] == aus[n][0]                          # the access unit, unchanged
        assert k[9 + 5:] == b'KLV%03d' % n * (n + 1)


def test_pcr_and_random_access_on_key_frames(muxed):
    data, aus, _ = muxed
    starts = [af for pid, pusi, _, af, _ in _packets(data) if pid == tsmux.VIDEO_PID and pusi]
    assert len(starts) == len(aus)
    for (au, key), af in zip(aus, starts):
        assert af and af[0] & 0x10                             # PCR flag
        assert bool(af[0] & 0x40) == key                       # random_access_indicator


def test_split_access_units():
    stream = b''.join(_au(n, n == 0, 10) for n in range(5))
    aus = tsmux.split_access_units(stream)
    assert [k for _, k in aus] == [True, False, False, False, False]
    assert b''.join(a for a, _ in aus) == stream
