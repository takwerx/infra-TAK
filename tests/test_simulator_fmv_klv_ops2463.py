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
"""The synthetic FMV ST 0601 encoder (ops #2463).

The golden packet below was encoded once and then read by two outside decoders, not by our
own code: stanag4609 0.4.0 (strict mode: checksum, tag 2 first, tag 1 last, tag 65 present)
and klv-to-cot.py from mediamtx-installer. Both gave back every value to its ST 0601
resolution (Dec 28, 2026). If the encoder output changes, this test fails; check the new bytes
with both decoders again before you change the hex.
"""

import struct

import pytest

from simulator.fmv import klv

GOLDEN_FIELDS = {
    2: 1798500000000000, 3: 'SIM-golden', 5: 90.0, 6: 2.5, 7: -10.0, 10: 'SIMULATED', 11: 'EO',
    12: 'WGS-84', 13: 39.33, 14: -120.19, 15: 1951.0, 16: 45.0, 17: 26.23, 18: 0.0, 19: -30.0,
    20: 0.0, 21: 240.0, 23: 39.33, 24: -120.18735, 25: 1830.0, 26: 0.001, 27: -0.002, 28: 0.001,
    29: 0.002, 30: -0.001, 31: 0.002, 32: -0.001, 33: -0.002, 59: 'UAS 1', 82: 39.331,
    83: -120.18935, 84: 39.331, 85: -120.18535, 86: 39.329, 87: -120.18535, 88: 39.329,
    89: -120.18935,
}
GOLDEN_HEX = (
    '060e2b34020b01010e0103010100000081d70208000663b9e9a0e800030a53494d2d676f6c64656e05024000'
    '060210000702e6670a0953494d554c415445440b02454f0c065747532d38340d0437ef9db20e04aa8814070f'
    '0224ad100240001102254e1204000000001304eaaaaaab14040000000015040003254e170437ef9db21804aa'
    '888f871902231e1a0201b51b02fc961c0201b51d02036a1e02fe4b1f02036a2002fe4b2102fc963b05554153'
    '2031520437effae75304aa883252540437effae75504aa88ecbc560437ef407d5704aa88ecbc580437ef407d'
    '5904aa88325241011301023eea'
)


def _sum16(data):
    # Written here again on purpose (not klv.checksum): ST 0601 6.5.
    total = 0
    for i in range(0, len(data), 2):
        total += data[i] << 8
        if i + 1 < len(data):
            total += data[i + 1]
    return total & 0xFFFF


def test_golden_packet_bytes():
    assert klv.encode(GOLDEN_FIELDS).hex() == GOLDEN_HEX


def test_layout_key_time_first_checksum_last():
    pkt = klv.encode(GOLDEN_FIELDS)
    assert pkt[:16] == bytes.fromhex('060e2b34020b01010e01030101000000')
    assert pkt[16] == 0x81 and pkt[17] == len(pkt) - 18           # BER long form, 1 byte
    assert pkt[18:20] == b'\x02\x08'                                  # tag 2 is first
    assert struct.unpack('>Q', pkt[20:28])[0] == GOLDEN_FIELDS[2]
    assert pkt[-4:-2] == b'\x01\x02'                                  # tag 1 is last
    assert int.from_bytes(pkt[-2:], 'big') == _sum16(pkt[:-2])
    items, ok = klv.decode(pkt)
    assert ok
    assert items[65] == bytes([19])
    assert items[10] == b'SIMULATED'


def test_ber_length_and_oid():
    assert klv.ber_length(0) == b'\x00'
    assert klv.ber_length(127) == b'\x7f'
    assert klv.ber_length(128) == b'\x81\x80'
    assert klv.ber_length(300) == b'\x82\x01\x2c'
    assert klv.ber_oid(1) == b'\x01'
    assert klv.ber_oid(127) == b'\x7f'
    assert klv.ber_oid(144) == b'\x81\x10'


@pytest.mark.parametrize('tag,value,raw', [
    (5, 0.0, '0000'), (5, 360.0, '0000'), (5, 180.0, '8000'), (5, -90.0, 'bfff'),   # angles wrap
    (13, 90.0, '7fffffff'), (13, -90.0, '80000001'), (13, 0.0, '00000000'),
    (14, 180.0, '7fffffff'), (15, -900.0, '0000'), (15, 19000.0, 'ffff'),
    (13, None, '80000000'), (13, 91.0, '80000000'),                                   # out of range
    (26, 0.075, '7fff'), (26, 0.08, '8000'),
])
def test_mapping_edges(tag, value, raw):
    assert klv.map_value(tag, value).hex() == raw


def test_round_trip_within_resolution():
    pkt = klv.encode(GOLDEN_FIELDS)
    items, ok = klv.decode(pkt)
    assert ok
    for tag, (kind, nbytes, lo, hi) in klv.MAPPED.items():
        if tag not in GOLDEN_FIELDS:
            continue
        step = (hi - lo) / ((1 << (8 * nbytes)) - 1)
        assert abs(klv.unmap_value(tag, items[tag]) - GOLDEN_FIELDS[tag]) <= step


def test_unsigned_none_is_left_out_and_signed_none_is_marked():
    pkt = klv.encode({2: 1, 15: None, 23: None})
    items, ok = klv.decode(pkt)
    assert ok and 15 not in items and items[23] == b'\x80\x00\x00\x00'


def test_time_is_required_and_unknown_tags_are_refused():
    with pytest.raises(ValueError):
        klv.encode({13: 1.0})
    with pytest.raises(ValueError):
        klv.encode({2: 1, 74: b'x'})


def test_text_is_capped_at_127_bytes():
    items, ok = klv.decode(klv.encode({2: 1, 3: 'x' * 300}))
    assert ok and len(items[3]) == 127
