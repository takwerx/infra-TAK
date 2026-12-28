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
"""While TAK Server on this host is managed by an outside tool, the console says so.

An outside tool (an Ansible deployment, Kubernetes, another tool) that runs TAK Server on
several hosts together writes /etc/infratak/tak-managed-externally; its first line names the
tool. While a trusted file is there, a notice bar names the tool (Guard Dog's side is in
test_guarddog_managed_externally.py). Without the file nothing changes. The file is a signal,
not a lock: the console's buttons and background work are not changed by it.

Proofs, against the shipped code of app.py (cut out by name and run against fakes):
  1. managed or not, and by what: the first line, cleaned and capped; the trust rule (a regular
     file owned by root that nobody else can write, in such a folder that everyone can search,
     neither a symlink), never blocking on the file;
  2. the notice bar, rendered with the others, back at the next sign-in after it is closed.
The trust rule itself is compared with Guard Dog's three copies in the other file.
"""

import ast
import html
import os
import pathlib
import stat
import threading

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = REPO / 'app.py'
SRC = APP.read_text()
TREE = ast.parse(SRC)


def _segment(name):
    for node in TREE.body:
        if isinstance(node, (ast.FunctionDef, ast.Assign)):
            names = [node.name] if isinstance(node, ast.FunctionDef) else [
                t.id for t in node.targets if isinstance(t, ast.Name)]
            if name in names:
                return node
    raise AssertionError(f'{name} not found in app.py')


def _exec(names, ns):
    for name in names:
        exec(compile(ast.Module(body=[_segment(name)], type_ignores=[]), str(APP), 'exec'), ns)
    return ns


NAMES = ('TAK_MANAGED_EXTERNALLY_FILE', '_TAK_MANAGED_OWNER_UID', '_tak_managed_ignored',
         '_tak_managed_trusted', '_tak_managed_externally', '_tak_managed_bar')


def _load(tmp_path, content=None, mode=0o644, folder=None):
    """The marker code from app.py; its file in tmp_path (written when content is not None)."""
    marker = (folder or tmp_path) / 'tak-managed-externally'
    if (folder or tmp_path).is_dir():
        (folder or tmp_path).chmod(0o755)
    if content is not None:
        marker.write_bytes(content.encode() if isinstance(content, str) else content)
        marker.chmod(mode)
    ns = {'os': os, '_stat': stat, 'html': html, 'session': {'notice_login': 'login-1'}}
    _exec(NAMES, ns)
    ns['TAK_MANAGED_EXTERNALLY_FILE'] = str(marker)
    ns['_TAK_MANAGED_OWNER_UID'] = os.getuid()
    ns['marker'] = marker
    return ns


# --- 1. managed or not, and by what --------------------------------------------------

@pytest.mark.parametrize('content,manager', [
    (None, None),                                              # no file: not managed
    ('', ''),                                                  # empty file: managed, unnamed
    ('cluster-TAK\n', 'cluster-TAK'),
    ('  Kubernetes operator  \nsecond line ignored\n', 'Kubernetes operator'),
    ('ops\x1b[31m team\x07\n', 'ops[31m team'),               # control characters dropped
    ('one\rtwo\n', 'onetwo'),
    ('x' * 500 + '\n', 'x' * 200),                             # capped at 200
    (b'bad \xff byte\n', 'bad \ufffd byte'),
])
def test_managed_by(tmp_path, content, manager):
    ns = _load(tmp_path, content)
    assert ns['_tak_managed_externally']() == manager


@pytest.mark.parametrize('mode', [0o664, 0o646, 0o666])
def test_a_file_others_can_write_is_ignored(tmp_path, capsys, mode):
    ns = _load(tmp_path, 'x\n', mode=mode)
    assert ns['_tak_managed_externally']() is None
    assert 'ignored' in capsys.readouterr().out


def test_a_file_owned_by_someone_else_is_ignored(tmp_path):
    ns = _load(tmp_path, 'x\n')
    ns['_TAK_MANAGED_OWNER_UID'] = os.getuid() + 1
    assert ns['_tak_managed_externally']() is None


def test_a_symlink_is_ignored_even_to_a_good_file(tmp_path):
    ns = _load(tmp_path)
    good = tmp_path / 'good'
    good.write_text('x\n')
    good.chmod(0o644)
    ns['marker'].symlink_to(good)
    assert ns['_tak_managed_externally']() is None


def test_a_directory_is_ignored(tmp_path):
    ns = _load(tmp_path)
    ns['marker'].mkdir()
    assert ns['_tak_managed_externally']() is None


def test_a_fifo_is_ignored_without_blocking(tmp_path):
    ns = _load(tmp_path)
    os.mkfifo(ns['marker'])
    out = []
    t = threading.Thread(target=lambda: out.append(ns['_tak_managed_externally']()), daemon=True)
    t.start()
    t.join(3)
    assert out == [None], 'the reader blocked on a FIFO'


def test_the_untrusted_line_is_said_once_per_change(tmp_path, capsys):
    ns = _load(tmp_path, 'x\n', mode=0o666)
    for _ in range(3):
        ns['_tak_managed_externally']()
    assert capsys.readouterr().out.count('ignored') == 1
    ns['marker'].chmod(0o644)
    assert ns['_tak_managed_externally']() == 'x'
    ns['marker'].chmod(0o666)
    ns['_tak_managed_externally']()
    assert capsys.readouterr().out.count('ignored') == 1


@pytest.mark.skipif(os.geteuid() == 0, reason='root reads a mode 000 file')
def test_unreadable_to_the_console_is_still_managed(tmp_path):
    ns = _load(tmp_path, 'x\n', mode=0o600)
    ns['marker'].chmod(0o000)
    try:
        assert ns['_tak_managed_externally']() == ''
    finally:
        ns['marker'].chmod(0o600)


def _folder(tmp_path, mode=0o755):
    folder = tmp_path / 'etc-infratak'
    folder.mkdir()
    folder.chmod(mode)
    return folder


@pytest.mark.parametrize('mode', [0o775, 0o757, 0o777, 0o750, 0o700])   # 750, 700: not everyone can search it
def test_a_folder_others_can_write_is_ignored(tmp_path, capsys, mode):
    folder = _folder(tmp_path)
    ns = _load(tmp_path, 'x\n', folder=folder)
    folder.chmod(mode)
    try:
        assert ns['_tak_managed_externally']() is None
    finally:
        folder.chmod(0o755)
    assert 'ignored' in capsys.readouterr().out


def test_a_folder_that_is_a_symlink_is_ignored(tmp_path):
    real = _folder(tmp_path)
    (real / 'tak-managed-externally').write_text('x\n')
    (real / 'tak-managed-externally').chmod(0o644)
    link = tmp_path / 'link'
    link.symlink_to(real)
    ns = _load(tmp_path, folder=link)
    assert ns['_tak_managed_externally']() is None


def test_no_folder_is_no_file(tmp_path, capsys):
    ns = _load(tmp_path, folder=tmp_path / 'absent')
    assert ns['_tak_managed_externally']() is None
    assert capsys.readouterr().out == ''


# --- 2. the notice bar -----------------------------------------------------------------------

def test_bar_names_the_tool(tmp_path):
    bar = _load(tmp_path, 'cluster-TAK\n')['_tak_managed_bar']({})
    assert bar['html'] == ('TAK Server on this host is managed by cluster-TAK. Make changes to it '
                           'with cluster-TAK: a change made here applies to this host alone.')


def test_bar_escapes_the_name(tmp_path):
    bar = _load(tmp_path, '<script>alert(1)</script> & co\n')['_tak_managed_bar']({})
    assert '<script>' not in bar['html'] and '&lt;script&gt;' in bar['html'] and '&amp; co' in bar['html']


def test_bar_for_an_empty_file(tmp_path):
    bar = _load(tmp_path, '')['_tak_managed_bar']({})
    assert bar['html'].startswith('TAK Server on this host is managed outside this console.')


@pytest.mark.parametrize('content,shown', [('cluster-TAK\n', True), (None, False)])
def test_bar_is_rendered_with_the_other_notice_bars(tmp_path, content, shown):
    ns = _load(tmp_path, content)
    for other in ('_gd_delivery_bar', '_gd_alert_bar', '_no_retention_bar', '_tak_cert_names_bar',
                  '_root_console_bar', '_legacy_remote_assist_bar'):
        ns[other] = lambda settings: None
    ns.update(_custom_banner_height=lambda settings: 0, _NOTICE_BAR_H=34)
    out = _exec(['_render_notice_bars_inner'], ns)['_render_notice_bars_inner']({})
    assert ('managed by cluster-TAK' in out) is shown


def test_the_key_of_a_closed_bar_follows_the_sign_in(tmp_path):
    ns = _load(tmp_path, 'cluster-TAK\n')
    first = ns['_tak_managed_bar']({})['key']
    assert ns['_tak_managed_bar']({})['key'] == first
    ns['session']['notice_login'] = 'login-2'
    assert ns['_tak_managed_bar']({})['key'] != first
