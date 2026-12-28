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
"""MPEG-TS muxer for one H.264 video and one KLV stream (ops #2463). Standard library only.

Why our own muxer, not an ffmpeg remux: the video PTS and the KLV PTS come from the same frame
number here, so they are equal by construction; and ffmpeg builds differ on KLV (6.1 drops the
first key bytes on a copy). The layout is what MISB ST 1402 calls asynchronous KLV and what ffmpeg
writes: PID 0x101, stream_type 0x06, a `KLVA` registration descriptor, private stream 1 (0xBD)
PES packets with a PTS. Video: PID 0x100, stream_type 0x1B, PES with a PTS (no B-frames, so DTS =
PTS), the PCR in the first packet of each frame, PAT and PMT before each key frame.
"""
import struct

TS = 188
PAT_PID, PMT_PID, VIDEO_PID, KLV_PID = 0x0000, 0x1000, 0x0100, 0x0101
PTS_BASE = 90000                    # the first frame plays at 1 s
PCR_LEAD = 36000                    # PCR runs 0.4 s ahead of the PTS


def crc32_mpeg(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) if crc & 0x80000000 else (crc << 1)
            crc &= 0xFFFFFFFF
    return crc


def _section(table_id, ext_id, body):
    """A PSI section with its CRC (section_syntax_indicator 1, version 0, current)."""
    length = 5 + len(body) + 4
    head = bytes([table_id, 0xB0 | (length >> 8), length & 0xFF]) + struct.pack('>H', ext_id) + b'\xC1\x00\x00'
    sec = head + body
    return sec + struct.pack('>I', crc32_mpeg(sec))


def pat():
    return _section(0x00, 1, struct.pack('>HH', 1, 0xE000 | PMT_PID))


def pmt():
    klva = b'\x05\x04KLVA'
    es = bytes([0x1B]) + struct.pack('>HH', 0xE000 | VIDEO_PID, 0xF000)
    es += bytes([0x06]) + struct.pack('>HH', 0xE000 | KLV_PID, 0xF000 | len(klva)) + klva
    return _section(0x02, 1, struct.pack('>HH', 0xE000 | VIDEO_PID, 0xF000) + es)


def pts_bytes(pts, prefix=0x2):
    pts &= (1 << 33) - 1
    return bytes([
        (prefix << 4) | (((pts >> 30) & 0x07) << 1) | 1,
        (pts >> 22) & 0xFF, (((pts >> 15) & 0x7F) << 1) | 1,
        (pts >> 7) & 0xFF, ((pts & 0x7F) << 1) | 1,
    ])


def pes(stream_id, payload, pts, aligned=False):
    """A PES packet with a PTS. Video (0xE0..0xEF) over 65535 bytes gets the 0 length."""
    hdr = bytes([0x80 | (0x04 if aligned else 0), 0x80, 5]) + pts_bytes(pts)
    n = len(hdr) + len(payload)
    if n > 0xFFFF:
        if not 0xE0 <= stream_id <= 0xEF:
            raise ValueError('PES too long')
        n = 0
    return b'\x00\x00\x01' + bytes([stream_id]) + struct.pack('>H', n) + hdr + payload


def pcr_bytes(pcr_base):
    pcr_base &= (1 << 33) - 1
    return struct.pack('>IH', pcr_base >> 1, ((pcr_base & 1) << 15) | 0x7E00)


class Muxer:
    """Writes 188-byte packets to `out` (a binary file). Continuity counters per PID."""

    def __init__(self, out):
        self.out = out
        self.cc = {}

    def _write(self, pid, payload, pusi, pcr=None, rai=False):
        first = True
        pos = 0
        while first or pos < len(payload):
            has_af, af = False, b''          # af = the adaptation field after its length byte
            if first and (pcr is not None or rai):
                has_af = True
                af = bytes([(0x40 if rai else 0) | (0x10 if pcr is not None else 0)])
                af += pcr_bytes(pcr) if pcr is not None else b''
            room = 184 - (1 + len(af) if has_af else 0)
            left = len(payload) - pos
            if left < room:                  # the last packet: fill with adaptation-field stuffing
                stuff = room - left
                if has_af:
                    af += b'\xFF' * stuff
                else:
                    has_af = True
                    af = b'' if stuff == 1 else b'\x00' + b'\xFF' * (stuff - 2)
                room = left
            chunk = payload[pos:pos + room]
            afield = bytes([len(af)]) + af if has_af else b''
            cc = self.cc.get(pid, 0)
            self.cc[pid] = (cc + 1) & 0x0F
            ctl = 0x30 if afield else 0x10
            head = bytes([0x47, (0x40 if (first and pusi) else 0) | (pid >> 8), pid & 0xFF, ctl | cc])
            pkt = head + afield + chunk
            if len(pkt) != TS:
                raise AssertionError(f'TS packet is {len(pkt)} bytes')
            self.out.write(pkt)
            pos += len(chunk)
            first = False

    def tables(self):
        self._write(PAT_PID, b'\x00' + pat(), True)
        self._write(PMT_PID, b'\x00' + pmt(), True)

    def video(self, au, pts, key):
        self._write(VIDEO_PID, pes(0xE0, au, pts), True, pcr=pts - PCR_LEAD, rai=key)

    def klv(self, packet, pts):
        self._write(KLV_PID, pes(0xBD, packet, pts, aligned=True), True)


def split_access_units(stream):
    """Split an H.264 Annex B stream (made with x264 `aud=1`) at each access unit delimiter.
    Returns [(bytes, is_key)]; a key frame holds an IDR slice (NAL type 5)."""
    starts = []
    i = 0
    n = len(stream)
    while True:
        j = stream.find(b'\x00\x00\x01', i)
        if j < 0 or j + 3 >= n:
            break
        starts.append(j)
        i = j + 3
    aus = []
    cur_start = None
    cur_key = False
    for j in starts:
        t = stream[j + 3] & 0x1F
        if t == 9:
            begin = j - 1 if j > 0 and stream[j - 1] == 0 else j
            if cur_start is not None:
                aus.append((stream[cur_start:begin], cur_key))
            cur_start, cur_key = begin, False
        elif t == 5:
            cur_key = True
    if cur_start is not None:
        aus.append((stream[cur_start:], cur_key))
    return aus


def mux(out, aus, klv_for_frame, fps):
    """Write the whole file: frame n plays at PTS_BASE + n * 90000 / fps, and klv_for_frame(n)
    (bytes or None) goes out with the same PTS right after its frame."""
    m = Muxer(out)
    for n, (au, key) in enumerate(aus):
        pts = PTS_BASE + int(round(n * 90000 / fps))
        if key or n == 0:
            m.tables()
        m.video(au, pts, key)
        pkt = klv_for_frame(n)
        if pkt:
            m.klv(pkt, pts)
    return m
