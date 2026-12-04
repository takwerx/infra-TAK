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
"""ops #1545 — fresh-install run fi-20261130-120630 (Ubuntu 22.04): the MediaMTX apt step stalled,
the second try ran on another host, the console put the sources back and ran `apt-get update`
with nobody reading the result. That update went to the host that had stalled. apt drops the list
files of a host that is no longer in the sources, so when the update failed the box had no package
list for its own Ubuntu host, and the next installs said "Unable to locate package" (postfix, then
fail2ban). Now the update after the restore is checked and tried twice, and an install first
refreshes the lists when the box's own Ubuntu host has none.

The helpers are cut out of app.py and run against a fake apt that behaves like the real one: a
good `apt-get update` deletes the lists of hosts that are no longer in the sources and writes the
lists of the hosts that are; a failed one leaves the lists as they were. No network, no root.
"""

import ast
import gzip
import pathlib
import re
import shutil
import subprocess
import tempfile
import time
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

STALLED = 'us-east-2.ec2.archive.ubuntu.com'
FAST = 'us.archive.ubuntu.com'
JAMMY_LIST = (
    f'deb http://{STALLED}/ubuntu jammy main restricted\n'
    f'deb http://{STALLED}/ubuntu jammy-updates main restricted\n'
    'deb http://security.ubuntu.com/ubuntu jammy-security main restricted\n'
)
OTHER_LIST = 'deb [signed-by=/usr/share/keyrings/pgdg.gpg] https://apt.postgresql.org/pub/repos/apt jammy-pgdg main\n'
PGDG_INDEX = 'apt.postgresql.org_pub_repos_apt_dists_jammy-pgdg_main_binary-amd64_Packages'

PACKAGE = 'pool/main/o/openjdk-17/openjdk-17-jre-headless_17.0.9_amd64.deb'
PACKAGES_GZ = gzip.compress((
    'Package: tiny\nFilename: pool/main/t/tiny/tiny_1_amd64.deb\nSize: 1000\n\n'
    f'Package: openjdk-17-jre-headless\nFilename: {PACKAGE}\nSize: 5000000\n').encode())


def _segment(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found at module level in app.py')


NAMES = (
    '_APT_STALL_HOSTS', '_APT_MIRROR_MIN_KBS', '_APT_MIRROR_PROBE_S', '_APT_UBUNTU_HOST_RE',
    '_APT_PROBE_FILE_RE', '_apt_current_host', '_apt_rewrite_hosts', '_apt_probe_file',
    '_apt_probe_kbs', '_apt_mirror_ok', '_apt_pick_mirror', '_apt_switch_ubuntu_hosts',
    '_apt_restore_sources', '_apt_stalled', '_APT_TRANSIENT_RE', '_apt_failure_is_transient',
    '_apt_broker_env', '_apt_chain_run', '_apt_retry_stalled', '_pkg_install',
    '_APT_LISTS_DIR', '_APT_INDEX_RE', '_APT_SOURCE_URI_RE',
    '_apt_primary_host', '_apt_lists_missing', '_apt_update_once',
    '_apt_refresh_after_restore', '_apt_ensure_lists', '_apt_run_waiting',
)


class Box:
    """A fake Ubuntu box. `down` is the number of apt-get update calls that fail while the box's
    sources name STALLED (the host that stalled); every other host answers."""

    def __init__(self, installs, down=0, ubuntu=True, pkg_mgr='apt', lists=True, sources=None, down_rc=100):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix='ops1545-'))
        self.src = self.dir / 'sources.list'
        self.src.write_text(JAMMY_LIST if sources is None else sources)
        self.other = self.dir / 'pgdg.list'
        self.other.write_text(OTHER_LIST)
        self.lists = self.dir / 'lists'
        self.lists.mkdir()
        (self.lists / 'lock').write_text('')
        (self.lists / 'partial').mkdir()
        (self.lists / PGDG_INDEX).write_text('x')
        if lists:
            self._write_lists(STALLED)
        self.installs = list(installs)       # 'timeout' or 'auto' (apt decides from the lists), in turn
        self.down = down
        self.down_rc = down_rc               # 100, or 0: apt 2.4 on Ubuntu 22.04 exits 0 when every host refused
        self.events = []
        self.logs = []
        ns = {
            're': re, 'os': __import__('os'), 'shutil': shutil, 'tempfile': tempfile, 'time': time,
            '_pkg_mgr': lambda: pkg_mgr, '_sudo_wrap': lambda c: list(c),
            '_apt_codename': lambda: 'jammy', '_host_arch': lambda: 'amd64',
            '_apt_is_ubuntu': lambda: ubuntu,
            '_apt_ubuntu_source_files': lambda: [str(self.src), str(self.other)],
            '_apt_wait_for_lock': lambda max_wait=300, log_fn=None: True,
            '_write_priv': lambda path, content, **kw: pathlib.Path(path).write_text(content),
            '_run_priv_chain': self._chain,
            'subprocess': SimpleNamespace(run=self._run, CompletedProcess=subprocess.CompletedProcess,
                                          TimeoutExpired=subprocess.TimeoutExpired),
        }
        for n in NAMES:
            exec(_segment(n), ns)
        ns['_APT_LISTS_DIR'] = str(self.lists)
        self.ns = ns

    # -- fake apt ------------------------------------------------------------------------------
    def hosts(self):
        return {m.group(2) for m in self.ns['_APT_UBUNTU_HOST_RE'].finditer(self.src.read_text())}

    def _write_lists(self, host):
        for pocket in ('jammy_main', 'jammy-updates_universe'):
            (self.lists / f'{host}_ubuntu_dists_{pocket}_binary-amd64_Packages').write_text('x')

    def _update(self):
        self.events.append('update')
        hosts = self.hosts()
        if STALLED in hosts and self.down > 0:
            self.down -= 1
            return subprocess.CompletedProcess([], self.down_rc, '', 'W: Failed to fetch ... Connection timed out')
        for p in self.lists.iterdir():                       # a good update cleans lists of hosts no longer used
            if p.name.endswith('_Packages') and not p.name.startswith(tuple(h + '_' for h in hosts)) \
                    and p.name != PGDG_INDEX:
                p.unlink()
        for h in hosts:
            self._write_lists(h)
        return subprocess.CompletedProcess([], 0, '', '')

    def _chain(self, cmds, mode='and', timeout=120, **kw):
        res = None
        for c in cmds:
            assert c[:2] == ['apt-get', 'update'], c
            res = self._update()
        return res

    def _have_lists_for_own_host(self):
        host = self.ns['_apt_primary_host']()      # the first host the sources name (apt's main host)
        return any(p.name.startswith(host + '_') and p.name.endswith('_Packages') for p in self.lists.iterdir())

    def _run(self, argv, **kw):
        if argv[0] == 'curl':
            return self._curl(argv)
        assert argv[:3] == ['apt-get', 'install', '-y'], argv
        self.events.append('install')
        out = self.installs.pop(0) if len(self.installs) > 1 else self.installs[0]
        if out == 'timeout':
            raise subprocess.TimeoutExpired(argv, kw.get('timeout', 0))
        if not self._have_lists_for_own_host():
            return subprocess.CompletedProcess(argv, 100, '', f'E: Unable to locate package {argv[3]}')
        return subprocess.CompletedProcess(argv, 0, '', '')

    def _curl(self, argv):
        url = argv[-1]
        host = url.split('/')[2]
        if re.search(r'/dists/([a-z-]+)/Release$', url):
            return subprocess.CompletedProcess(argv, 0, '', '')
        out = argv[argv.index('-o') + 1]
        if url.endswith('Packages.gz'):
            pathlib.Path(out).write_bytes(PACKAGES_GZ)
            return subprocess.CompletedProcess(argv, 0, '1000000', '')
        return subprocess.CompletedProcess(argv, 0, '20000000' if host == FAST else '0', '')

    def install(self, pkgs=('fail2ban',)):
        return self.ns['_pkg_install'](list(pkgs), log_fn=self.logs.append, timeout=300)

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


# ---- the proof test: stall, good second try, failing restore update, then the next install ------

def test_install_after_a_failed_restore_update_does_not_end_in_unable_to_locate_package():
    # events: the first install stalls; the swap update and the second try work (lists move to the fast
    # host); the restore update fails twice (the stalled host is still down); the NEXT install, minutes
    # later, must refresh the lists first and then find its package.
    box = Box(installs=['timeout', 'auto'], down=2)
    try:
        ok, out = box.install(['wget', 'ffmpeg'])                      # the MediaMTX step: stall, retry, restore
        assert ok is True, out
        assert box.src.read_text() == JAMMY_LIST                       # sources are the operator's again
        assert not box._have_lists_for_own_host()                      # ...and apt holds no list for that host
        box.down = 0                                                   # the host answers again
        ok, out = box.install(['postfix'])                             # the later install (Email Relay)
        assert ok is True, out
        assert 'Unable to locate package' not in out
    finally:
        box.close()


def test_install_gets_the_lists_back_even_when_the_host_is_still_down_for_the_refresh_only():
    # same state, but the host recovers just before the later install: one update before the install is enough
    box = Box(installs=['timeout', 'auto'], down=2)
    try:
        box.install(['wget'])
        before = box.events.count('update')
        box.down = 0
        ok, _ = box.install(['fail2ban'])
        assert ok
        assert box.events.count('update') == before + 1
        assert box.events[-2:] == ['update', 'install']                # update first, then the install
    finally:
        box.close()


# ---- the update after the restore is read ------------------------------------------------------

def test_restore_update_that_fails_once_is_tried_again_with_no_warning():
    box = Box(installs=['timeout', 'auto'], down=1)
    try:
        ok, _ = box.install(['wget'])
        assert ok
        assert box.events.count('update') == 3                         # swap update, restore (failed), restore again
        assert box._have_lists_for_own_host()
        assert not any('empty' in m or 'out of date' in m for m in box.logs), box.logs
    finally:
        box.close()


def test_restore_update_that_fails_twice_logs_one_plain_line_that_the_lists_are_empty():
    box = Box(installs=['timeout', 'auto'], down=2)
    try:
        box.install(['wget'])
        lines = [m for m in box.logs if 'package lists are empty' in m]
        assert len(lines) == 1, box.logs
    finally:
        box.close()


def test_a_failed_restore_update_with_old_lists_still_there_says_out_of_date_not_empty():
    box = Box(installs=['timeout', 'auto'], down=2)
    try:
        box.ns['_apt_lists_missing'] = lambda lists_dir=None: False    # lists of the own host survived
        box.install(['wget'])
        assert any('may be out of date' in m for m in box.logs), box.logs
        assert not any('package lists are empty' in m for m in box.logs), box.logs
    finally:
        box.close()


def test_a_second_try_that_fails_for_its_own_reason_still_restores_and_refreshes():
    box = Box(installs=['timeout', 'auto'], down=0)
    box.installs = ['timeout', 'timeout']                              # second try stalls again
    try:
        box.install(['wget'])
        assert box.src.read_text() == JAMMY_LIST
        assert box.events.count('update') == 2                         # swap update + restore update
    finally:
        box.close()


# ---- the check before an install ---------------------------------------------------------------

def test_no_extra_update_when_the_box_has_lists_for_its_own_host():
    box = Box(installs=['auto'])
    try:
        ok, _ = box.install()
        assert ok and box.events == ['install']
    finally:
        box.close()


def test_empty_lists_before_an_install_are_refreshed_first_and_a_failed_refresh_does_not_block_it():
    box = Box(installs=['auto'], lists=False, down=1)
    try:
        ok, out = box.install()
        assert ok is False and 'Unable to locate package' in out       # same error as before, from apt itself
        assert box.events == ['update', 'install']                     # the install still ran
        assert any('did not bring the package lists back' in m for m in box.logs), box.logs
    finally:
        box.close()


def test_empty_lists_before_an_install_with_a_working_host_end_in_a_good_install():
    box = Box(installs=['auto'], lists=False)
    try:
        ok, out = box.install()
        assert ok is True, out
        assert box.events == ['update', 'install']
    finally:
        box.close()


def test_a_third_party_list_alone_does_not_count_as_the_boxs_own_lists():
    # the real failure: the PGDG list stayed, the Ubuntu lists did not
    box = Box(installs=['auto'], lists=False)
    try:
        assert (box.lists / PGDG_INDEX).exists()
        assert box.ns['_apt_lists_missing']() is True
        box._write_lists(STALLED)
        assert box.ns['_apt_lists_missing']() is False
    finally:
        box.close()


def test_lists_of_another_host_do_not_count_for_the_host_the_box_uses():
    box = Box(installs=['auto'], lists=False)
    try:
        box._write_lists(FAST)
        assert box.ns['_apt_lists_missing']() is True
    finally:
        box.close()


def test_compressed_index_names_count():
    box = Box(installs=['auto'], lists=False)
    try:
        (box.lists / f'{STALLED}_ubuntu_dists_jammy_main_binary-amd64_Packages.lz4').write_text('x')
        assert box.ns['_apt_lists_missing']() is False
    finally:
        box.close()


def test_the_boxs_own_host_is_whatever_mirror_its_sources_name_not_only_ubuntus_own_names():
    # seen on a fresh-install box: sources.list names mirrors.edge.kernel.org, PGDG and Docker lists sit beside it
    src = ('deb http://mirrors.edge.kernel.org/ubuntu/ jammy main restricted\n'
           'deb http://mirrors.edge.kernel.org/ubuntu/ jammy-updates main restricted\n')
    box = Box(installs=['auto'], lists=False, sources=src)
    try:
        assert box.ns['_apt_primary_host']() == 'mirrors.edge.kernel.org'
        assert box.ns['_apt_lists_missing']() is True                  # only the PGDG list is there
        (box.lists / 'mirrors.edge.kernel.org_ubuntu_dists_jammy_main_binary-amd64_Packages').write_text('x')
        assert box.ns['_apt_lists_missing']() is False
    finally:
        box.close()


def test_commented_lines_and_third_party_files_do_not_name_the_boxs_host():
    # Ubuntu's own sources.list has "# deb-src http://archive.ubuntu.com/..." lines; PGDG/Docker files are never read
    src = ('# deb-src http://archive.ubuntu.com/ubuntu jammy main\n'
           '  # deb http://security.ubuntu.com/ubuntu jammy-security main\n'
           'deb [arch=amd64 signed-by=/x.gpg] http://mirror.example.net/ubuntu jammy main\n')
    box = Box(installs=['auto'], lists=False, sources=src)
    try:
        assert box.ns['_apt_primary_host']() == 'mirror.example.net'
        assert not (box.dir / 'pgdg.list').read_text().startswith('#')   # the PGDG file has an active https line...
        assert box.ns['_apt_primary_host']() != 'apt.postgresql.org'     # ...and is still not the box's host
    finally:
        box.close()


def test_a_deb822_ubuntu_sources_file_names_the_host_when_sources_list_is_empty():
    box = Box(installs=['auto'], lists=False, sources='# see ubuntu.sources\n')
    try:
        deb822 = box.dir / 'ubuntu.sources'
        deb822.write_text('Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: jammy\nComponents: main\n')
        box.ns['_apt_ubuntu_source_files'] = lambda: [str(box.src), str(box.other), str(deb822)]
        assert box.ns['_apt_primary_host']() == 'archive.ubuntu.com'
    finally:
        box.close()


def test_a_cache_with_a_port_is_matched_the_way_apt_names_its_list_files():
    box = Box(installs=['auto'], lists=False, sources='deb http://cache.lan:3142/ubuntu jammy main\n')
    try:
        assert box.ns['_apt_primary_host']() == 'cache.lan%3a3142'
        (box.lists / 'cache.lan%3a3142_ubuntu_dists_jammy_main_binary-amd64_Packages').write_text('x')
        assert box.ns['_apt_lists_missing']() is False
    finally:
        box.close()


def test_when_no_source_names_a_host_any_index_counts():
    # a cdrom or mirror:// box: the host cannot be read, so the check must not invent a missing list
    box = Box(installs=['auto'], lists=False, sources='deb cdrom:[Ubuntu 22.04]/ jammy main\ndeb mirror://mirrors.ubuntu.com/mirrors.txt jammy main\n')
    try:
        assert box.ns['_apt_primary_host']() == ''
        assert box.ns['_apt_lists_missing']() is False                 # the PGDG index is there
        (box.lists / PGDG_INDEX).unlink()
        assert box.ns['_apt_lists_missing']() is True                  # no index at all
    finally:
        box.close()


def test_an_unreadable_lists_folder_adds_no_step():
    box = Box(installs=['auto'])
    try:
        assert box.ns['_apt_lists_missing'](str(box.dir / 'nope')) is False
    finally:
        box.close()


def test_a_debian_style_box_is_checked_the_same_way():
    box = Box(installs=['auto'], ubuntu=False, lists=False, sources='deb http://deb.debian.org/debian bookworm main\n')
    try:
        assert box.ns['_apt_primary_host']() == 'deb.debian.org'
        assert box.ns['_apt_lists_missing']() is True
    finally:
        box.close()


def test_an_update_that_exits_zero_but_brings_no_lists_back_counts_as_failed():
    # apt 2.4 on Ubuntu 22.04, seen in a container: every host refused the connection, apt printed
    # warnings and exited 0, and the box had no lists. The exit code alone must not count as a refresh.
    box = Box(installs=['timeout', 'auto'], down=2, down_rc=0)
    try:
        box.install(['wget'])
        assert box.events.count('update') == 3                         # swap, restore, restore again
        assert any('package lists are empty' in m for m in box.logs), box.logs
        box.down = 2
        box.logs.clear()
        assert box.ns['_apt_ensure_lists'](box.logs.append) is False   # still down: update exits 0, still no lists
        assert any('did not bring the package lists back' in m for m in box.logs), box.logs
        box.down = 0
        assert box.ns['_apt_ensure_lists'](box.logs.append) is True
        assert box._have_lists_for_own_host()
    finally:
        box.close()


def test_a_failed_refresh_is_tried_again_at_the_next_install():
    box = Box(installs=['auto'], lists=False, down=2)
    try:
        box.install()
        box.install()
        assert box.events.count('update') == 2
    finally:
        box.close()


def test_a_dnf_box_never_runs_the_apt_check():
    box = Box(installs=['auto'], pkg_mgr='dnf', lists=False)
    ran = []
    try:
        box.ns['_sudo_wrap'] = lambda c: list(c)
        box.ns['subprocess'] = SimpleNamespace(
            run=lambda argv, **kw: ran.append(argv) or subprocess.CompletedProcess(argv, 0, '', ''),
            CompletedProcess=subprocess.CompletedProcess, TimeoutExpired=subprocess.TimeoutExpired)
        ok, _ = box.install(['postfix'])
        assert ok and box.events == []                                  # no apt update, no apt install
        assert ran and ran[0][:3] == ['dnf', 'install', '-y']
    finally:
        box.close()


def test_the_check_never_raises():
    box = Box(installs=['auto'])
    try:
        def boom(*a, **k):
            raise RuntimeError('boom')
        box.ns['_apt_lists_missing'] = boom
        assert box.ns['_apt_ensure_lists'](box.logs.append) is False
        box.ns['_apt_update_once'] = boom
        assert box.ns['_apt_refresh_after_restore'](box.logs.append) is False
    finally:
        box.close()


# ---- the callers use it ------------------------------------------------------------------------

def test_callers_use_the_check_and_the_read_restore_update():
    assert '_apt_ensure_lists(log_fn)' in _segment('_pkg_install')
    assert '_apt_ensure_lists(log_fn)' in _segment('_apt_run_waiting')
    retry = _segment('_apt_retry_stalled')
    assert '_apt_refresh_after_restore(log_fn)' in retry
    # the old update whose result nobody read must not come back
    assert "_apt_chain_run([['apt-get', 'update', '-qq']], 180)" not in retry
