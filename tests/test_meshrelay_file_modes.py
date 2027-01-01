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
"""MeshRelay Deploy sets file modes, and writes the first config.json, on plain files only."""

import os
import stat

import pytest

import modules.meshrelay as M
from test_meshrelay_ops973 import _run_deploy, box  # noqa: F401  (`box` is a fixture)

DATA_FILES = ('config.json', 'users.json', 'web_admins.json', 'agencies.json', 'mutual_aid.json',
              'guest_events.json', 'tak_connections.json', 'adhoc_groups.json')


def _on_a_temp_folder(argv):
    """`chmod` runs for real. `stat -c %f` is answered from lstat (macOS `stat` has no -c).
    `chown` needs root, so it does not run."""
    argv = list(argv)
    if argv[:3] == ['stat', '-c', '%f']:
        try:
            return ['echo', format(os.lstat(argv[3]).st_mode, 'x')]
        except FileNotFoundError:
            return ['false']
    return argv if argv[0] == 'chmod' else ['true']


@pytest.fixture
def data(tmp_path, monkeypatch):
    folder = tmp_path / 'data'
    folder.mkdir()
    monkeypatch.setattr(M, 'DATA_DIR', str(folder))
    monkeypatch.setattr(M, 'CONFIG_PATH', str(folder / 'config.json'))
    return folder


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.mark.parametrize('name', DATA_FILES)
def test_only_a_plain_file_gets_its_mode_set(data, tmp_path, name):
    outside = tmp_path / 'outside'
    outside.write_text('x')
    os.chmod(outside, 0o755)
    (data / name).symlink_to(outside)
    M._fix_perms({'_sudo_wrap': _on_a_temp_folder})
    assert _mode(outside) == 0o755


def test_plain_data_files_are_still_made_owner_only(data):
    for name in DATA_FILES:
        (data / name).write_text('x')
        os.chmod(data / name, 0o644)
    M._fix_perms({'_sudo_wrap': _on_a_temp_folder})
    assert [_mode(data / name) for name in DATA_FILES] == [0o600] * len(DATA_FILES)
    assert _mode(data) == 0o700


def test_deploy_stops_when_config_json_is_not_a_plain_file(box, monkeypatch):  # noqa: F811
    log = []
    monkeypatch.setattr(M, '_plog', log.append)
    answer = box.sudo

    def sudo(argv):
        out = answer(argv)
        if list(argv) == ['stat', '-c', '%f', M.CONFIG_PATH]:
            return ['echo', format(stat.S_IFLNK | 0o777, 'x')]
        return out

    box.sudo = sudo
    job = _run_deploy(box)
    assert job['error'], log
    assert M.CONFIG_PATH not in box.files
    assert any('config.json is not a plain file' in line for line in log)
