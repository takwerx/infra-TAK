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
"""Adds a KLV data stream to a video-only MPEG-TS file (ops #2463), in pure Python.

ffmpeg is not used for this step on purpose: ffmpeg 6.1.1 (Ubuntu 24.04) cuts bytes off the KLV
key when it copies a data stream. Layout as in STANAG 4609 asynchronous KLV: stream type 0x06, a
`KLVA` registration descriptor, private PES (0xBD) with a PTS on the video's own clock.
"""
import struct

SIZE = 188
KLV_PID = 0x1F0


def crc32(data):
    c = 0xFFFFFFFF
    for b in data:
        c ^= b << 24
        for _ in range(8):
            c = ((c << 1) ^ 0x04C11DB7 if c & 0x80000000 else c << 1) & 0xFFFFFFFF
    return c


def pid_of(p):
    return struct.unpack('>H', p[1:3])[0] & 0x1FFF


def payload(p):
    afc = (p[3] >> 4) & 3
    if not afc & 1:
        return b''
    return p[4 + (1 + p[4] if afc & 2 else 0):]


def pes_pts(p):
    """PTS of the PES packet that starts in TS packet `p`, or None."""
    b = payload(p)
    if not p[1] & 0x40 or b[:3] != b'\x00\x00\x01' or len(b) < 14 or not b[7] & 0x80:
        return None
    return ((b[9] >> 1) & 7) << 30 | b[10] << 22 | (b[11] >> 1) << 15 | b[12] << 7 | b[13] >> 1


def packetize(pid, data, counter):
    """One PES packet as TS packets; the last one is filled with adaptation-field stuffing."""
    out, pos, first = [], 0, True
    while pos < len(data):
        chunk = data[pos:pos + 184]
        pos += len(chunk)
        pad = 184 - len(chunk)
        head = struct.pack('>BH', 0x47, (0x4000 if first else 0) | pid)
        if pad:
            adapt = bytes([pad - 1]) + (b'\x00' + b'\xff' * (pad - 2) if pad > 1 else b'')
            out.append(head + bytes([0x30 | counter]) + adapt + chunk)
        else:
            out.append(head + bytes([0x10 | counter]) + chunk)
        counter, first = (counter + 1) & 15, False
    return out, counter


def klv_pes(klv, pts):
    pts &= (1 << 33) - 1
    stamp = bytes([0x21 | (pts >> 29) & 0x0E, (pts >> 22) & 0xFF, 1 | (pts >> 14) & 0xFE, (pts >> 7) & 0xFF, 1 | (pts << 1) & 0xFE])
    body = b'\x84\x80\x05' + stamp + klv          # data_alignment set, PTS only
    return b'\x00\x00\x01\xbd' + struct.pack('>H', len(body)) + body


def _pmt_with_klv(p):
    """The same PMT packet with the KLV stream added."""
    sec = payload(p)
    sec = sec[1 + sec[0]:]
    if sec[0] != 2:
        raise ValueError('not a PMT')
    n = struct.unpack('>H', sec[1:3])[0] & 0x0FFF
    body = sec[3:3 + n - 4] + struct.pack('>BHH', 0x06, 0xE000 | KLV_PID, 0xF000 | 6) + b'\x05\x04KLVA'
    new = b'\x02' + struct.pack('>H', 0xB000 | (len(body) + 4)) + body
    new = b'\x00' + new + struct.pack('>I', crc32(new))
    if len(new) > 184:
        raise ValueError('PMT does not fit in one packet')
    return p[:3] + bytes([0x10 | p[3] & 15]) + new + b'\xff' * (184 - len(new))


def add_klv(src, dst, packets):
    """`packets` = [(seconds from the first frame, klv bytes)]. Returns the number written."""
    with open(src, 'rb') as f:
        ts = f.read()
    if not ts or len(ts) % SIZE or any(ts[i] != 0x47 for i in range(0, len(ts), SIZE)):
        raise ValueError('not a clean 188-byte transport stream')
    rows = [ts[i:i + SIZE] for i in range(0, len(ts), SIZE)]
    pat = next((payload(p) for p in rows if pid_of(p) == 0), None)
    if pat is None:
        raise ValueError('no PAT')
    pmt_pid = struct.unpack('>H', pat[1 + pat[0]:][10:12])[0] & 0x1FFF
    first = [x for x in (pes_pts(p) for p in rows if pid_of(p) not in (0, pmt_pid)) if x is not None]
    if not first:
        raise ValueError('no video timestamps')
    base = min(first)
    todo, done, counter = sorted(packets), 0, 0
    with open(dst, 'wb') as f:
        for p in rows:
            pid = pid_of(p)
            if pid == KLV_PID:
                raise ValueError('the KLV packet id is in use')
            if pid == pmt_pid:
                p = _pmt_with_klv(p)
            pts = pes_pts(p) if pid not in (0, pmt_pid) else None
            while pts is not None and done < len(todo) and base + round(todo[done][0] * 90000) <= pts:
                t, klv = todo[done]
                out, counter = packetize(KLV_PID, klv_pes(klv, base + round(t * 90000)), counter)
                f.write(b''.join(out))
                done += 1
            f.write(p)
    return done
