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
"""The full-stack backup's size must count the TAK Server snapshot.

The snapshot (cot.pgdump, CoreConfig, certs) is written to /opt/tak/snapshots/<label>, not into
the backup dir, and its manifest part was recorded with size 0. A test8 backup with a 415 MB cot
dump showed "12.4 MB" on the Guard Dog page while the download was 342 MB, and the 2x free-disk
check for the next backup was sized from the 12.4 MB.
"""
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _cut(name):
    return re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M).group(0)


def test_tak_snapshot_part_records_its_size():
    body = _cut('_stack_backup')
    call = re.search(r"_part\('takserver', 'tak-snapshot', _db,(.*?)\)\n", body, re.S)
    assert call, 'the successful TAK snapshot part is no longer recorded'
    assert re.search(r"size=.*res\.get\('size_mb'\)", call.group(1)), \
        'the TAK snapshot part must carry the snapshot size, or the backup total leaves out the cot dump'


def test_tak_snapshot_reports_size_mb():
    assert re.search(r"meta\['size_mb'\]\s*=", _cut('_tak_snapshot'))
