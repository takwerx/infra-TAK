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
"""MISB ST 0601 UAS Datalink Local Set encoder (ops #2463). Standard library only.

One packet = the 16-byte UAS LS key, a BER length, then tag/length/value items (BER-OID tags).
Tag 2 (Precision Time Stamp) is first and tag 1 (checksum) is last, as ST 0601 requires. The
checksum is the running 16-bit sum of every byte before it (key and the `01 02` of tag 1
included), even offsets in the high byte.

Each mapped tag uses the ST 0601 formula: unsigned  LS = round((v - min) * (2^bits - 1) / (max - min));
signed  LS = round(v * (2^(bits-1) - 1) / R) for the range +-R, and the lowest value (0x80..00) is the
"out of range" mark a decoder shows as no value. A value of None encodes that mark (signed tags) or
leaves the tag out (other tags).
"""
import math
import struct

UAS_LS_KEY = bytes.fromhex('060e2b34020b01010e01030101000000')
LS_VERSION = 19                     # ST 0601.19
MAX_TEXT = 127                      # ST 0601 strings are 1..127 bytes

# tag -> (kind, bytes, min, max). kind 'u' unsigned map, 's' signed map (min = -max), 'raw' int.
MAPPED = {
    5: ('u', 2, 0.0, 360.0),            # Platform Heading Angle
    6: ('s', 2, -20.0, 20.0),           # Platform Pitch Angle
    7: ('s', 2, -50.0, 50.0),           # Platform Roll Angle
    13: ('s', 4, -90.0, 90.0),          # Sensor Latitude
    14: ('s', 4, -180.0, 180.0),        # Sensor Longitude
    15: ('u', 2, -900.0, 19000.0),      # Sensor True Altitude (MSL)
    16: ('u', 2, 0.0, 180.0),           # Sensor Horizontal Field of View
    17: ('u', 2, 0.0, 180.0),           # Sensor Vertical Field of View
    18: ('u', 4, 0.0, 360.0),           # Sensor Relative Azimuth Angle
    19: ('s', 4, -180.0, 180.0),        # Sensor Relative Elevation Angle
    20: ('u', 4, 0.0, 360.0),           # Sensor Relative Roll Angle
    21: ('u', 4, 0.0, 5000000.0),       # Slant Range
    22: ('u', 2, 0.0, 10000.0),         # Target Width
    23: ('s', 4, -90.0, 90.0),          # Frame Center Latitude
    24: ('s', 4, -180.0, 180.0),        # Frame Center Longitude
    25: ('u', 2, -900.0, 19000.0),      # Frame Center Elevation
    # 26..33 Offset Corner Latitude/Longitude Point 1..4 (degrees from the frame center)
    **{t: ('s', 2, -0.075, 0.075) for t in range(26, 34)},
    # 82..89 Corner Latitude/Longitude Point 1..4 (Full)
    **{t: ('s', 4, -90.0, 90.0) for t in (82, 84, 86, 88)},
    **{t: ('s', 4, -180.0, 180.0) for t in (83, 85, 87, 89)},
}
WRAP = {5, 18, 20}                  # angles that wrap to 0..360
TEXT = {3, 4, 10, 11, 12, 59}       # Mission ID, Platform Tail Number, Platform Designation,
                                    # Image Source Sensor, Image Coordinate System, Platform Call Sign


def ber_length(n):
    """BER length: short form below 128, else 0x80|count then the big-endian count bytes."""
    if n < 0:
        raise ValueError('negative length')
    if n < 128:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(body)]) + body


def ber_oid(tag):
    """BER-OID tag: 7 bits per byte, high bit set on every byte but the last."""
    if tag < 1:
        raise ValueError('tag must be 1 or more')
    out = [tag & 0x7F]
    tag >>= 7
    while tag:
        out.append(0x80 | (tag & 0x7F))
        tag >>= 7
    return bytes(reversed(out))


def checksum(data):
    """ST 0601 tag 1: the 16-bit sum of the bytes, even offsets as the high byte."""
    s = 0
    for i, b in enumerate(data):
        s += b << (8 * ((i + 1) % 2))
    return s & 0xFFFF


def map_value(tag, value):
    """The integer bytes for a mapped tag (out-of-range mark for None or a value off a signed range)."""
    kind, nbytes, lo, hi = MAPPED[tag]
    bits = 8 * nbytes
    if kind == 'u':
        if value is None or not math.isfinite(value):
            raise ValueError(f'tag {tag}: no value')
        if tag in WRAP:
            value = value % 360.0
        value = min(max(value, lo), hi)
        n = int(round((value - lo) * ((1 << bits) - 1) / (hi - lo)))
        return n.to_bytes(nbytes, 'big')
    if value is None or not math.isfinite(value) or value < lo or value > hi:
        return (1 << (bits - 1)).to_bytes(nbytes, 'big')      # 0x80..00: out of range
    n = int(round(value * ((1 << (bits - 1)) - 1) / hi))
    return n.to_bytes(nbytes, 'big', signed=True)


def unmap_value(tag, raw):
    """The inverse of map_value (None for the out-of-range mark). Used by the tests."""
    kind, nbytes, lo, hi = MAPPED[tag]
    bits = 8 * nbytes
    if kind == 'u':
        return lo + int.from_bytes(raw, 'big') * (hi - lo) / ((1 << bits) - 1)
    n = int.from_bytes(raw, 'big', signed=True)
    if n == -(1 << (bits - 1)):
        return None
    return n * hi / ((1 << (bits - 1)) - 1)


def _item(tag, value):
    return ber_oid(tag) + ber_length(len(value)) + value


def encode(fields):
    """One ST 0601 packet from a dict {tag: value}. Tag 2 is the time in microseconds (required).
    Mapped tags take floats (degrees, meters); text tags take str; tag 65 is set here. Tags with
    a None value are left out, except signed mapped tags, which carry the out-of-range mark."""
    if 2 not in fields:
        raise ValueError('tag 2 (time stamp) is required')
    body = _item(2, struct.pack('>Q', int(fields[2])))
    for tag in sorted(fields):
        if tag in (1, 2, 65):
            continue
        value = fields[tag]
        if tag in TEXT:
            if value is None:
                continue
            raw = str(value).encode('utf-8')[:MAX_TEXT]
            if not raw:
                continue
            body += _item(tag, raw)
        elif tag in MAPPED:
            if value is None and MAPPED[tag][0] == 'u':
                continue
            body += _item(tag, map_value(tag, value))
        else:
            raise ValueError(f'tag {tag} is not supported')
    body += _item(65, bytes([LS_VERSION]))
    head = UAS_LS_KEY + ber_length(len(body) + 4)       # + the 4 bytes of tag 1
    pre = head + body + b'\x01\x02'
    return pre + struct.pack('>H', checksum(pre))


def decode(packet):
    """A small reader for the tests: {tag: raw bytes} and whether the checksum is good."""
    if not packet.startswith(UAS_LS_KEY):
        raise ValueError('not a UAS LS packet')
    i = len(UAS_LS_KEY)
    first = packet[i]
    if first < 128:
        length, i = first, i + 1
    else:
        n = first & 0x7F
        length, i = int.from_bytes(packet[i + 1:i + 1 + n], 'big'), i + 1 + n
    end = i + length
    if end != len(packet):
        raise ValueError('length does not match')
    items = {}
    while i < end:
        tag = 0
        while True:
            b = packet[i]
            i += 1
            tag = (tag << 7) | (b & 0x7F)
            if not b & 0x80:
                break
        first = packet[i]
        if first < 128:
            ln, i = first, i + 1
        else:
            n = first & 0x7F
            ln, i = int.from_bytes(packet[i + 1:i + 1 + n], 'big'), i + 1 + n
        items[tag] = packet[i:i + ln]
        i += ln
    ok = 1 in items and int.from_bytes(items[1], 'big') == checksum(packet[:-2])
    return items, ok
