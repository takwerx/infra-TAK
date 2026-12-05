# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Michael Leckliter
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
"""The ATLAS Update backup reads the dump back in parts, never in one broker reply.

⚠️ **The bug (CORAZ, Dec 5 2026).** On a non-root console `docker` is a shim: the broker runs it
and returns all of its stdout, base64-encoded, in ONE reply capped at 32 MiB. The backup step ran
`docker exec <db> pg_dump` to stdout, so any database over ~24 MB stopped every ATLAS Update with
"pg_dump failed (exit 126): takwerx_broker: ERROR: response exceeds MAX_MSG".

⚠️ **Driven through a fake broker with the same cap.** The fake container holds a 40 MB dump; the
fake shim refuses any reply whose base64 is over 32 MiB, exactly as the broker does. On the base
branch the single `pg_dump` to stdout is refused; with the fix every part fits.
"""

import base64
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from modules import atlas_backup as ab  # noqa: E402

MAX_MSG = 32 * 1024 * 1024
BIG = (b'--\n-- PostgreSQL database dump\n--\n' + b'INSERT INTO devices VALUES (1);\n' * 1_300_000
       + b'--\n-- PostgreSQL database dump complete\n--\n')


class FakeBox:
    """A database container with a pg_dump, behind a broker that caps every reply."""

    def __init__(self, dump=BIG, fail=None):
        self.dump = dump
        self.staged = None
        self.fail = fail or {}
        self.calls = []

    def run(self, argv, timeout):
        self.calls.append(argv)
        assert argv[:3] == ['docker', 'exec', 'dbc1'], argv
        if argv[3:5] == ['sh', '-c'] and 'pg_dump' in argv[5]:
            if 'dump' in self.fail:
                return self.fail['dump']
            self.staged = self.dump
            out = b''
        elif argv[3:5] == ['sh', '-c'] and argv[5].startswith('wc -c'):
            out = ('%7d\n' % len(self.staged)).encode()
        elif argv[3:5] == ['sh', '-c'] and argv[5].startswith('dd '):
            bs, skip = int(argv[-2]), int(argv[-1])
            out = self.staged[bs * skip: bs * (skip + 1)]
            if 'short' in self.fail and skip == self.fail['short']:
                out = out[:100]
        elif argv[3:5] == ['rm', '-f']:
            self.staged = None
            out = b''
        else:
            raise AssertionError('unexpected command %r' % (argv,))
        if len(base64.b64encode(out)) > MAX_MSG:
            return 126, b'', 'takwerx_broker: ERROR: response exceeds MAX_MSG'
        return 0, out, ''


def test_a_dump_larger_than_one_broker_reply_comes_back_whole():
    box = FakeBox()
    assert len(base64.b64encode(BIG)) > MAX_MSG   # the case that failed on CORAZ

    rc, data, err = ab.read_staged_dump('dbc1', box.run)

    assert (rc, err) == (0, '')
    assert data == BIG
    assert box.staged is None, 'the staged dump must be removed from the container'


def test_the_old_single_reply_form_is_what_the_broker_refuses():
    """The shape the fix replaced: the whole dump as one stdout is over the cap."""
    assert len(base64.b64encode(BIG)) > MAX_MSG
    assert len(base64.b64encode(b'x' * ab.CHUNK)) < MAX_MSG


def test_a_short_part_is_an_error_not_a_short_dump():
    box = FakeBox(fail={'short': 2})

    rc, data, err = ab.read_staged_dump('dbc1', box.run)

    assert rc != 0 and data == b''
    assert 'part 2' in err
    assert box.staged is None


def test_a_failed_pg_dump_is_reported_and_cleaned_up():
    box = FakeBox(fail={'dump': (1, b'', 'pg_dump: error: connection to server failed')})

    rc, data, err = ab.read_staged_dump('dbc1', box.run)

    assert rc == 1 and data == b''
    assert 'connection to server failed' in err
    assert ['docker', 'exec', 'dbc1', 'rm', '-f', ab.STAGE_PATH] in box.calls


def test_a_small_dump_is_one_part():
    small = BIG[:5000] + b'\n-- PostgreSQL database dump complete\n--\n'
    box = FakeBox(dump=small)

    rc, data, _ = ab.read_staged_dump('dbc1', box.run)

    assert rc == 0 and data == small
    assert sum(1 for c in box.calls if c[3:5] == ['sh', '-c'] and c[5].startswith('dd ')) == 1


def test_no_value_is_put_into_the_shell_text():
    """Names reach `sh -c` as positional arguments, never spliced into the script."""
    for argv in (ab.dump_argv('dbc1'), ab.size_argv('dbc1'), ab.chunk_argv('dbc1', 3)):
        script = argv[5]
        assert ab.DB_USER not in script and ab.STAGE_PATH not in script, script
