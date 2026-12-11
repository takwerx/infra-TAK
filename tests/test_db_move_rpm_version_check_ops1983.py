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
"""Moving the TAK database to a new Server One works when the database host is Rocky/RHEL (ops #1983).

Deploy Server One on a NEW host runs `_assert_uploaded_db_deb_matches_server_one` before it
touches anything. That check read the package version with `dpkg-deb -f` and the live host's
version with `dpkg-query`, so a takserver-database .rpm always stopped it with
"Could not read Version from uploaded ... (dpkg-deb -f failed)".

These tests run the real functions from app.py. The package tools are small stub scripts on
PATH, and the SSH call runs the exact command text the console would send, in a local shell
with those stubs, so a wrong query string shows up here and not only on a box.
"""
import ast
import os
import pathlib
import re
import shutil
import stat
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(APP)

RPM_NAME = 'takserver-database-5.8-RELEASE105.noarch.rpm'
DEB_NAME = 'takserver-database_5.8-RELEASE105_all.deb'
S1 = {'host': '10.0.0.5', 'ssh_user': 'rocky'}


def _src(name):
    for node in _TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    return None   # a helper this fix adds is absent on the base code; the test then fails on behaviour


def _const(name):
    m = re.search(rf'^{name} = .*?(?=^\S)', APP, re.S | re.M)
    assert m, name
    return m.group(0)


def _stub(bindir, name, body):
    p = bindir / name
    p.write_text('#!/bin/sh\n' + body + '\n')
    p.chmod(p.stat().st_mode | stat.S_IEXEC)


@pytest.fixture
def box(tmp_path, monkeypatch):
    """A PATH with stub package tools. Returns helpers to set what each tool answers."""
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    # Keep the real sh/cat/printf, drop any real rpm/dpkg tools from the Studio or CI host.
    keep = tmp_path / 'sysbin'
    keep.mkdir()
    for tool in ('sh', 'cat', 'printf', 'echo', 'true', 'basename', 'dirname'):
        real = shutil.which(tool)
        if real:
            os.symlink(real, keep / tool)
    monkeypatch.setenv('PATH', f'{bindir}{os.pathsep}{keep}')

    state = {'sent': []}

    def ssh(host_cfg, cmd, timeout=10, **kw):
        state['sent'].append(cmd)
        r = subprocess.run(['/bin/sh', '-c', cmd], capture_output=True, text=True,
                           env={'PATH': os.environ['PATH']})
        return (r.returncode == 0), (r.stdout or '').strip()

    n = {'os': os, 're': re, 'shutil': shutil, 'subprocess': subprocess, '_ssh_probe': ssh,
         'UPLOAD_DIR': str(tmp_path)}   # package files are read from the uploads folder only (ops #1483)
    exec(_const('_TAK_RELEASE_RE'), n)
    for fn in ('_tak_release_key', '_remote_takserver_database_version', '_local_deb_control_fields',
               '_local_deb_name_fields', '_local_rpm_fields', '_assert_uploaded_db_deb_matches_server_one',
               '_validate_fedhub_deb_path'):
        if _src(fn):
            exec(compile(_src(fn), 'app.py:' + fn, 'exec'), n)

    class Box:
        ns = n
        sent = state['sent']

        @staticmethod
        def package_file(name):
            f = tmp_path / name
            f.write_bytes(b'x')
            return str(f)

        @staticmethod
        def rpm_tools(file_name='takserver-database', file_ver='5.8-RELEASE105', installed='5.8-RELEASE105'):
            """One stub `rpm`: -qp answers for the package FILE, -q for the package on the host
            (installed=None prints what rpm prints for a missing package)."""
            if installed is None:
                host = 'echo "package takserver-database is not installed"; exit 1'
            else:
                host = f'printf "{installed}\\n"'
            _stub(bindir, 'rpm', (
                'case "$1" in\n'
                f'  -qp) printf "{file_name}\\n{file_ver}\\n"; exit 0;;\n'
                f'  -q) {host};;\n'
                'esac'))

        @staticmethod
        def deb_tools(pkg='takserver-database', ver='5.8-RELEASE105', host_ver='5.8-RELEASE105'):
            _stub(bindir, 'dpkg-deb', (
                'if [ "$3" = Package ]; then echo ' + pkg + '; else echo ' + ver + '; fi'))
            if host_ver:
                _stub(bindir, 'dpkg-query', 'printf "' + host_ver + '"')

    return Box


# ── the reported case ───────────────────────────────────────────────────────────────────────

def test_rpm_with_matching_rocky_host_passes(box):
    box.rpm_tools()
    ok, err = box.ns['_assert_uploaded_db_deb_matches_server_one'](S1, box.package_file(RPM_NAME), RPM_NAME)
    assert (ok, err) == (True, None), err
    # The query that went over SSH is the rpm one, never dpkg.
    assert any('rpm -q' in c for c in box.sent)
    assert not any('dpkg' in c for c in box.sent)


def test_rpm_version_mismatch_names_both_versions(box):
    box.rpm_tools(installed='5.8-RELEASE104')
    ok, err = box.ns['_assert_uploaded_db_deb_matches_server_one'](S1, box.package_file(RPM_NAME), RPM_NAME)
    assert ok is False
    assert '5.8-RELEASE104' in err and '5.8-RELEASE105' in err and '.rpm' in err


def test_rpm_host_without_the_package_says_so(box):
    box.rpm_tools(installed=None)
    ok, err = box.ns['_assert_uploaded_db_deb_matches_server_one'](S1, box.package_file(RPM_NAME), RPM_NAME)
    assert ok is False
    assert 'does not appear to be installed' in err
    assert 'dpkg-deb' not in err
    # rpm prints "package ... is not installed" on stdout: that text is never taken as a version.
    assert 'is not installed' not in err.split('(no')[0]


def test_console_without_rpm_tool_reads_version_from_file_name(box):
    """An Ubuntu console that holds the Rocky pair has no `rpm`; the file name still says the release."""
    box.rpm_tools()
    os.remove(os.path.join(os.environ['PATH'].split(os.pathsep)[0], 'rpm'))
    # The host side answers on its own (its rpm is not this console's).
    box.ns['_ssh_probe'] = lambda cfg, cmd, timeout=10, **kw: (True, '5.8-RELEASE105')
    pkg, ver = box.ns['_local_deb_control_fields'](box.package_file(RPM_NAME))
    assert (pkg, ver) == ('takserver-database', '5.8-RELEASE105')
    ok, err = box.ns['_assert_uploaded_db_deb_matches_server_one'](S1, box.package_file(RPM_NAME), RPM_NAME)
    assert (ok, err) == (True, None), err


def test_rpm_with_the_core_package_is_refused(box):
    # `rpm -qp` says takserver-core although the file name says database: the header wins.
    box.rpm_tools(file_name='takserver-core')
    ok, err = box.ns['_assert_uploaded_db_deb_matches_server_one'](S1, box.package_file(RPM_NAME), RPM_NAME)
    assert ok is False and 'takserver-core' in err


def test_local_fields_of_an_rpm(box):
    box.rpm_tools()
    assert box.ns['_local_deb_control_fields'](box.package_file(RPM_NAME)) == ('takserver-database', '5.8-RELEASE105')


# ── regression: the Debian path is unchanged ────────────────────────────────────────────────

def test_deb_path_still_uses_dpkg_and_passes(box):
    box.deb_tools()
    ok, err = box.ns['_assert_uploaded_db_deb_matches_server_one'](S1, box.package_file(DEB_NAME), DEB_NAME)
    assert (ok, err) == (True, None), err
    assert any('dpkg-query' in c for c in box.sent)
    assert not any(c.startswith('rpm') for c in box.sent)


def test_deb_mismatch_still_refused(box):
    box.deb_tools(host_ver='5.8-RELEASE104')
    ok, err = box.ns['_assert_uploaded_db_deb_matches_server_one'](S1, box.package_file(DEB_NAME), DEB_NAME)
    assert ok is False
    assert 'version mismatch' in err and '5.8-RELEASE104' in err and '.deb' in err


def test_deb_with_a_failing_dpkg_deb_keeps_the_old_message(box):
    # dpkg-deb IS on the console but cannot read the file (a damaged upload): still refused,
    # never guessed from the file name.
    _stub(pathlib.Path(os.environ['PATH'].split(os.pathsep)[0]), 'dpkg-deb', 'exit 2')
    ok, err = box.ns['_assert_uploaded_db_deb_matches_server_one'](S1, box.package_file(DEB_NAME), DEB_NAME)
    assert ok is False
    assert err == f'Could not read Version from uploaded {DEB_NAME} (dpkg-deb -f failed).'


# ── ops #2055: a Rocky console has no dpkg-deb but holds the .deb for an Ubuntu database host ──

def test_deb_without_dpkg_deb_reads_name_and_version_from_the_file_name(box):
    # No dpkg-deb on PATH at all (a Rocky/RHEL console).
    assert box.ns['_local_deb_control_fields'](box.package_file(DEB_NAME)) == ('takserver-database', '5.8-RELEASE105')


def test_rocky_console_moves_db_to_ubuntu_host_with_matching_version(box):
    """The reported case: no dpkg-deb on the console, the Ubuntu host says dpkg 5.8-RELEASE104."""
    box.ns['_ssh_probe'] = lambda cfg, cmd, timeout=10, **kw: (True, '5.8-RELEASE104') if 'dpkg-query' in cmd else (False, 'wrong query')
    name = 'takserver-database_5.8-RELEASE104_all.deb'
    ok, err = box.ns['_assert_uploaded_db_deb_matches_server_one'](S1, box.package_file(name), name)
    assert (ok, err) == (True, None), err


def test_rocky_console_deb_version_mismatch_is_still_refused(box):
    box.ns['_ssh_probe'] = lambda cfg, cmd, timeout=10, **kw: (True, '5.8-RELEASE103')
    name = 'takserver-database_5.8-RELEASE104_all.deb'
    ok, err = box.ns['_assert_uploaded_db_deb_matches_server_one'](S1, box.package_file(name), name)
    assert ok is False
    assert 'version mismatch' in err and '5.8-RELEASE103' in err and '5.8-RELEASE104' in err


def test_rocky_console_deb_of_the_core_package_is_refused(box):
    box.ns['_ssh_probe'] = lambda cfg, cmd, timeout=10, **kw: (True, '5.8-RELEASE104')
    name = 'takserver-core_5.8-RELEASE104_all.deb'
    ok, err = box.ns['_assert_uploaded_db_deb_matches_server_one'](S1, box.package_file(name), name)
    assert ok is False and 'takserver-core' in err


def test_deb_name_that_holds_no_version_is_refused_with_the_old_message(box):
    ok, err = box.ns['_assert_uploaded_db_deb_matches_server_one'](S1, box.package_file('database.deb'), 'database.deb')
    assert ok is False
    assert err == 'Could not read Version from uploaded database.deb (dpkg-deb -f failed).'


@pytest.mark.parametrize('name, want', [
    ('takserver-database_5.8-RELEASE104_all.deb', ('takserver-database', '5.8-RELEASE104')),
    ('takserver-core_5.8-RELEASE104_all.deb', ('takserver-core', '5.8-RELEASE104')),
    ('takserver-fed-hub_5.8-RELEASE104_all.deb', ('takserver-fed-hub', '5.8-RELEASE104')),
    ('takserver-database_1%3a5.8-RELEASE104_all.deb', ('takserver-database', '1:5.8-RELEASE104')),
    ('takserver-database-5.8-RELEASE104.deb', (None, None)),
    ('takserver-database_5.8-RELEASE104.deb', (None, None)),
    ('_5.8-RELEASE104_all.deb', (None, None)),
    ('takserver-database_x.8-RELEASE104_all.deb', (None, None)),
    ('takserver-database_5_all.deb', (None, None)),
    ('takserver-database_5.8_all.rpm', (None, None)),
    ('a_' * 20000 + '.deb', (None, None)),
])
def test_deb_file_name_reading(box, name, want):
    # the function reads the name only: no file is needed
    assert box.ns['_local_deb_name_fields']('/uploads/' + name) == want


def test_fedhub_deb_on_a_console_without_dpkg_deb_is_named_from_the_file(box):
    # Federation Hub name check (same helper): a Rocky console with a hub on an Ubuntu host.
    ok, err = box.ns['_validate_fedhub_deb_path'](box.package_file('takserver-fed-hub_5.8-RELEASE104_all.deb'))
    assert (ok, err) == (True, None), err
    ok, err = box.ns['_validate_fedhub_deb_path'](box.package_file('takserver-database_5.8-RELEASE104_all.deb'))
    assert ok is False and 'Wrong package' in err
    ok, err = box.ns['_validate_fedhub_deb_path'](box.package_file('hub.deb'))
    assert ok is False and 'Could not read package name' in err


def test_deb_file_name_reading_uses_no_regex():
    src = _src('_local_deb_name_fields')
    assert src and 're.' not in src and '_TAK_RELEASE_RE' not in src


def test_dpkg_deb_wins_over_the_file_name_when_it_is_on_the_console(box):
    # A file named 104 whose control file says 105: the header is the truth.
    box.deb_tools(ver='5.8-RELEASE105')
    name = 'takserver-database_5.8-RELEASE104_all.deb'
    assert box.ns['_local_deb_control_fields'](box.package_file(name)) == ('takserver-database', '5.8-RELEASE105')


# ── the file-name fallback (no rpm tool on the console) reads plain strings ─────────────────

@pytest.mark.parametrize('name, want', [
    ('takserver-database-5.8-RELEASE105.noarch.rpm', ('takserver-database', '5.8-RELEASE105')),
    ('takserver-core-5.9-RELEASE-24.noarch.rpm', ('takserver-core', '5.9-RELEASE-24')),
    ('takserver-database-5.8-RELEASE.noarch.rpm', (None, None)),
    ('takserver-database.noarch.rpm', (None, None)),
    ('-RELEASE105.rpm', (None, None)),
    ('takserver-database-x.8-RELEASE105.rpm', (None, None)),
    ('takserver-database-' + '0' * 20000 + '-RELEASE.rpm', (None, None)),
])
def test_file_name_fallback(box, name, want):
    # the function reads the name only: no file is needed (and a 20,000-character name cannot be a file)
    assert box.ns['_local_rpm_fields']('/uploads/' + name) == want


def test_file_name_fallback_does_not_use_a_regex_on_the_file_name():
    """CodeQL py/polynomial-redos flagged a regex on the uploaded file name (PR 1005)."""
    src = _src('_local_rpm_fields')
    assert '_TAK_RELEASE_RE' not in src and 're.' not in src


# ── the uploads folder is the only place a package file is read from (CodeQL py/path-injection, ops #1483) ──

def test_a_file_outside_the_uploads_folder_is_not_read(box, tmp_path):
    box.rpm_tools()
    other = tmp_path / 'elsewhere'
    other.mkdir()
    (other / RPM_NAME).write_bytes(b'x')
    # Same bare file name, but the uploads folder (tmp_path) has no such file: nothing is read.
    assert box.ns['_local_deb_control_fields'](str(other / RPM_NAME)) == (None, None)


def test_dot_dot_in_the_path_is_cut_to_the_bare_file_name(box, tmp_path):
    box.rpm_tools()
    box.package_file(RPM_NAME)
    assert box.ns['_local_deb_control_fields'](str(tmp_path / 'x' / '..' / '..' / RPM_NAME)) == ('takserver-database', '5.8-RELEASE105')
    assert box.ns['_local_deb_control_fields']('../../etc/passwd') == (None, None)
    assert box.ns['_local_deb_control_fields']('') == (None, None)
