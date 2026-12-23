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
"""MISB ST 0601 encoder for SYNTHETIC training video (ops #2463). Encode only.

One packet = 16-byte key, BER length, tags 2..n, checksum (tag 1) last. The scale factors are
from ST 0601: a value range mapped onto a full-width integer. The tests read the packets
back with two decoders that are not ours.

Every packet says that it is synthetic: Mission ID (tag 3) starts with SIM- and Platform
Designation (tag 10) is SIMULATED. Callers cannot turn that off.
"""
import struct

UL_KEY = bytes.fromhex('060E2B34020B01010E01030101000000')
VERSION = 13                    # ST 0601.13 is the newest version whose tags used here did not change
MISSION_PREFIX = 'SIM-'
PLATFORM = 'SIMULATED'


def ber_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def checksum(data):
    """ST 0601 checksum: a 16-bit running sum over the key up to the checksum's own length byte."""
    return (sum(data[0::2]) * 256 + sum(data[1::2])) & 0xFFFF


def _unsigned(v, lo, hi, size):
    top = (1 << (8 * size)) - 1
    v = min(hi, max(lo, v))
    return round((v - lo) / (hi - lo) * top).to_bytes(size, 'big')


def _signed(v, limit, size):
    """±limit onto ±(2^(n-1)-1). The most negative integer means "error" and is never sent."""
    top = (1 << (8 * size - 1)) - 1
    v = min(limit, max(-limit, v))
    return round(v / limit * top).to_bytes(size, 'big', signed=True)


def _text(s, n=127):
    return s.encode('ascii', 'replace')[:n]


def _alt(v):
    return _unsigned(v, -900.0, 19000.0, 2)


# tag -> (field name, encoder). Sent in tag order; a field that is missing or None is left out.
TAGS = {
    5: ('heading', lambda v: _unsigned(v % 360.0, 0.0, 360.0, 2)),
    6: ('pitch', lambda v: _signed(v, 20.0, 2)),
    7: ('roll', lambda v: _signed(v, 50.0, 2)),
    11: ('sensor_name', _text),
    12: ('coord_system', _text),
    13: ('lat', lambda v: _signed(v, 90.0, 4)),
    14: ('lon', lambda v: _signed(v, 180.0, 4)),
    15: ('alt_msl', _alt),
    16: ('hfov', lambda v: _unsigned(v, 0.0, 180.0, 2)),
    17: ('vfov', lambda v: _unsigned(v, 0.0, 180.0, 2)),
    18: ('rel_azimuth', lambda v: _unsigned(v % 360.0, 0.0, 360.0, 4)),
    19: ('rel_elevation', lambda v: _signed(v, 180.0, 4)),
    20: ('rel_roll', lambda v: _unsigned(v % 360.0, 0.0, 360.0, 4)),
    21: ('slant_range', lambda v: _unsigned(v, 0.0, 5000000.0, 4)),
    22: ('target_width', lambda v: _unsigned(v, 0.0, 10000.0, 2)),
    23: ('center_lat', lambda v: _signed(v, 90.0, 4)),
    24: ('center_lon', lambda v: _signed(v, 180.0, 4)),
    25: ('center_alt_msl', _alt),
    75: ('alt_hae', _alt),
    78: ('center_hae', _alt),
}
OFFSET_LIMIT = 0.075            # tags 26-33: a corner as an offset from the frame center, degrees


def encode(fields):
    """`fields`: `time_us` (Unix microseconds), `mission`, the names in TAGS, and `corners` =
    [(lat, lon)] x 4 (upper left, upper right, lower right, lower left) or None."""
    out = {2: int(fields['time_us']).to_bytes(8, 'big'),
           3: _text(MISSION_PREFIX + str(fields.get('mission') or 'TRAINING').removeprefix(MISSION_PREFIX)),
           10: _text(PLATFORM),
           65: bytes([VERSION])}
    for tag, (name, enc) in TAGS.items():
        if fields.get(name) is not None:
            out[tag] = enc(fields[name])
    corners = fields.get('corners')
    if corners and fields.get('center_lat') is not None:
        offs = [(la - fields['center_lat'], lo - fields['center_lon']) for la, lo in corners]
        fits = all(abs(x) <= OFFSET_LIMIT for p in offs for x in p)
        for i, (la, lo) in enumerate(corners):
            if fits:
                out[26 + 2 * i] = _signed(offs[i][0], OFFSET_LIMIT, 2)
                out[27 + 2 * i] = _signed(offs[i][1], OFFSET_LIMIT, 2)
            out[82 + 2 * i] = _signed(la, 90.0, 4)
            out[83 + 2 * i] = _signed(lo, 180.0, 4)
    # tag 2 comes first and tag 1 last (ST 0601); every tag number here is under 128: one BER-OID byte
    body = b''.join(bytes([t]) + ber_len(len(v)) + v for t, v in sorted(out.items()))
    head = UL_KEY + ber_len(len(body) + 4) + body + b'\x01\x02'
    return head + struct.pack('>H', checksum(head))
