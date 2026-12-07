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
"""settings.json must not lose keys without a trace (ops #1876).

test6, Dec 7 2026: the console's settings.json went from 105 keys (Nov 19) to 43 and the
journal named nobody. The guard only watched the nine core keys. Three things are tested here:

1. a save that removes 5 or more keys is logged with its callers (names only, never values)
   and the old file is kept beside it, so the next loss can be traced and put back;
2. a settings.json the console cannot read (a root run left it root-owned: the loader returns
   {}) or cannot parse is kept aside before a save replaces it, and the console says once
   that it cannot read it;
3. a save made as root gives the new file the owner of the config folder.

The real load_settings / save_settings from app.py run against a temp folder.
"""

import ast
import json
import os
import pathlib
import tempfile
import threading
import time
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

REQUIRED = ['_load_json_cached', 'load_settings', 'save_settings']
OPTIONAL = ['_load_json_cached_with_text', '_LoadedSettings', '_settings_baseline',
            '_merge_settings_with_disk', '_note_config_unreadable', '_settings_caller_chain',
            '_read_settings_disk', '_settings_keep_aside']
CORE = ('ssl_mode', 'fqdn', 'server_ip', 'os_type', 'os_name',
        'pkg_mgr', 'arch', 'console_port', 'install_dir')
SECRET = 'S3cret-value-that-must-never-be-logged'


def _segment(name, required):
    for n in TREE.body:
        if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name == name:
            return ast.get_source_segment(APP, n)
    if required:
        raise AssertionError(f'{name} was renamed or removed')
    return None


def _boot(config_dir, printed, os_module=None, time_module=None):
    ns = {'os': os_module or os, 'json': json, 'tempfile': tempfile, 'threading': threading,
          'time': time_module or time, 'CONFIG_DIR': str(config_dir),
          'CORE_SETTINGS_KEYS': CORE, '_json_file_cache': {},
          '_settings_write_lock': threading.Lock(), '_MISSING': object(),
          '_config_unreadable_seen': set(),
          'SETTINGS_DROP_NOTICE_MIN': 5, 'SETTINGS_ASIDE_KEEP': 3,
          'print': lambda *a, **k: printed.append(' '.join(str(x) for x in a))}
    for name in OPTIONAL + REQUIRED:
        src = _segment(name, name in REQUIRED)
        if src:
            exec(compile(src, 'app.py', 'exec'), ns)
    return ns


def _full_settings(n_extra=20, **extra):
    d = {k: 'x' for k in CORE}
    d['console_port'] = 5001
    d['webadmin_password'] = SECRET
    d['update_channel'] = 'dev'
    for i in range(n_extra):
        d[f'module_{i}'] = {'on': True}
    d.update(extra)
    return d


def _write(config_dir, data):
    (pathlib.Path(config_dir) / 'settings.json').write_text(json.dumps(data))


def _disk(config_dir):
    return json.loads((pathlib.Path(config_dir) / 'settings.json').read_text())


def _aside(config_dir, tag):
    return sorted(pathlib.Path(config_dir).glob(f'settings.json.{tag}-*'))


# ---------------------------------------------------------------- 1. the loss watch

def test_dropping_many_keys_names_the_caller_and_keeps_the_old_file(tmp_path):
    printed = []
    ns = _boot(tmp_path, printed)
    before = _full_settings()
    _write(tmp_path, before)

    def an_uninstall_that_wipes_six_modules():
        s = ns['load_settings']()
        for i in range(6):
            s.pop(f'module_{i}')
        ns['save_settings'](s)

    an_uninstall_that_wipes_six_modules()
    line = [p for p in printed if 'DROPPED' in p]
    assert line, printed
    assert f'DROPPED 6 of {len(before)} keys' in line[0]
    assert 'an_uninstall_that_wipes_six_modules' in line[0]       # names the writer
    assert 'module_0' in line[0]                                    # names the keys
    assert SECRET not in ' '.join(printed)                          # never the values
    kept = _aside(tmp_path, 'before-drop')
    assert len(kept) == 1
    assert json.loads(kept[0].read_text()) == before                # the old file, whole
    assert oct(kept[0].stat().st_mode & 0o777) == '0o600'
    assert 'module_0' not in _disk(tmp_path)                        # the removal itself still happens


def test_a_plain_dict_that_drops_keys_is_logged_too(tmp_path):
    printed = []
    ns = _boot(tmp_path, printed)
    _write(tmp_path, _full_settings())
    trimmed = {k: 'x' for k in CORE}
    trimmed['console_port'] = 5001
    ns['save_settings'](trimmed)                                    # no baseline: saved whole, as before
    assert any('DROPPED' in p for p in printed), printed
    assert _aside(tmp_path, 'before-drop')
    assert 'webadmin_password' not in _disk(tmp_path)               # behaviour unchanged, only visible now


def test_removing_a_few_keys_stays_quiet(tmp_path):
    printed = []
    ns = _boot(tmp_path, printed)
    _write(tmp_path, _full_settings())
    s = ns['load_settings']()
    for i in range(4):
        s.pop(f'module_{i}')
    ns['save_settings'](s)
    assert not [p for p in printed if 'DROPPED' in p]
    assert not _aside(tmp_path, 'before-drop')


def test_saving_with_no_file_yet_and_ordinary_saves_stay_quiet(tmp_path):
    printed = []
    ns = _boot(tmp_path, printed)
    ns['save_settings'](_full_settings())                           # first ever save: no file
    s = ns['load_settings']()
    s['update_channel'] = 'main'
    ns['save_settings'](s)
    assert printed == []
    assert _disk(tmp_path)['update_channel'] == 'main'
    assert not _aside(tmp_path, 'before-drop')


def test_only_the_newest_three_old_files_stay(tmp_path):
    printed = []
    ticks = iter(range(1000))
    fake_time = types.SimpleNamespace(strftime=lambda fmt, t=None: f'T{next(ticks):04d}',
                                      gmtime=lambda: None)
    ns = _boot(tmp_path, printed, time_module=fake_time)
    for _ in range(5):
        _write(tmp_path, _full_settings())
        s = ns['load_settings']()
        for i in range(6):
            s.pop(f'module_{i}')
        ns['save_settings'](s)
    names = [p.name for p in _aside(tmp_path, 'before-drop')]
    assert len(names) == 3
    assert [n.rsplit('-', 1)[1] for n in names] == ['T0002', 'T0003', 'T0004']   # the newest three


# ---------------------------------------------------------------- 2. a file the console cannot read

@pytest.mark.skipif(hasattr(os, 'geteuid') and os.geteuid() == 0,
                    reason='root can read a mode 000 file; the test needs a reader that cannot')
def test_unreadable_settings_file_is_kept_aside_not_written_over(tmp_path):
    """The mechanism the console meets when a root run leaves settings.json root-owned: the
    loader returns {}, and the next save wrote a small file over the real one."""
    printed = []
    ns = _boot(tmp_path, printed)
    before = _full_settings()
    _write(tmp_path, before)
    f = tmp_path / 'settings.json'
    os.chmod(f, 0o000)
    try:
        s = ns['load_settings']()
        assert dict(s) == {}                                        # the console sees nothing
        assert any('cannot be read' in p for p in printed), printed  # and says so, once
        ns['load_settings']()
        assert len([p for p in printed if '[config]' in p and 'cannot be read' in p]) == 1
        s['last_console_version'] = '10.4.14-alpha'                 # telemetry saved by a poller
        ns['save_settings'](s)
    finally:
        for g in tmp_path.glob('settings.json*'):
            os.chmod(g, 0o600)
    kept = _aside(tmp_path, 'unreadable')
    assert len(kept) == 1, sorted(p.name for p in tmp_path.iterdir())
    assert json.loads(kept[0].read_text()) == before                # all 105-style keys still on disk
    assert any('could not be read' in p and kept[0].name in p for p in printed)
    assert SECRET not in ' '.join(printed)
    assert _disk(tmp_path)['last_console_version'] == '10.4.14-alpha'


def test_damaged_settings_text_is_kept_aside(tmp_path):
    printed = []
    ns = _boot(tmp_path, printed)
    (tmp_path / 'settings.json').write_text('{"ssl_mode": "fqdn", "fqdn": "a.example", "webadmin_pass')
    ns['save_settings'](_full_settings(n_extra=0))
    kept = _aside(tmp_path, 'damaged')
    assert len(kept) == 1
    assert kept[0].read_text().startswith('{"ssl_mode"')
    assert _disk(tmp_path)['update_channel'] == 'dev'


# ---------------------------------------------------------------- 3. root keeps the folder owner

def test_a_root_save_gives_the_file_the_folder_owner(tmp_path):
    calls = []
    fake_os = types.ModuleType('os')
    fake_os.__dict__.update(os.__dict__)
    fake_os.geteuid = lambda: 0
    fake_os.chown = lambda path, uid, gid: calls.append((str(path), uid, gid))
    printed = []
    ns = _boot(tmp_path, printed, os_module=fake_os)
    ns['save_settings'](_full_settings(n_extra=0))
    st = os.stat(tmp_path)
    assert len(calls) == 1
    path, uid, gid = calls[0]
    assert pathlib.Path(path).parent == tmp_path and pathlib.Path(path).name.startswith('.settings-')
    assert (uid, gid) == (st.st_uid, st.st_gid)


def test_a_non_root_save_does_not_chown(tmp_path):
    calls = []
    fake_os = types.ModuleType('os')
    fake_os.__dict__.update(os.__dict__)
    fake_os.geteuid = lambda: 997
    fake_os.chown = lambda *a: calls.append(a)
    ns = _boot(tmp_path, [], os_module=fake_os)
    ns['save_settings'](_full_settings(n_extra=0))
    assert calls == []
