# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""10.5.0: a RHEL two-server core host has the package takserver-core, not takserver.

`_get_takserver_version_info` asked rpm for `takserver` only, so on a Rocky or RHEL pair the console read no version.
The TAK Server 5.9 card, its repair and every other reader of the version saw no TAK Server there: the card never
showed and the Upgrade button said "Nothing to upgrade" (found on a Rocky 9 pair, run fi-20261209-104959, ops #1924).
app.py cannot be imported, so the functions are cut out of it and run against stubs.
"""

import ast
import os
import pathlib
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _seg(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(name + ' not found in app.py')


class _Done:
    def __init__(self, rc, out=''):
        self.returncode, self.stdout, self.stderr = rc, out, ''


def _version(rpm):
    """Run the shipped `_get_takserver_version_info` on a RHEL host (no dpkg-query) where rpm answers by package name."""
    def run(cmd, *a, **k):
        text = cmd if isinstance(cmd, str) else ' '.join(cmd)
        if text.startswith('dpkg-query'):
            raise FileNotFoundError('dpkg-query')
        if text.startswith('rpm -q takserver'):                      # the one-server package
            return _Done(*rpm.get('takserver', (1, '')))
        if text.startswith('rpm -q --qf') and text.endswith('takserver-core'):
            return _Done(*rpm.get('takserver-core', (1, '')))
        return _Done(1, '')
    ns = {'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True, realpath=os.path.realpath,
                                                                 basename=os.path.basename, dirname=os.path.dirname)),
          'subprocess': types.SimpleNamespace(run=run), '_tak_is_container': lambda: False}
    exec(compile(_seg('_tak_installed_core_release') + '\n\n' + _seg('_get_takserver_version_info'), 'app.py', 'exec'), ns)
    return ns['_get_takserver_version_info']()['version']


def test_a_rhel_two_server_core_reads_its_version_from_takserver_core():
    # Proof test (red before the fix: the version read blank, so no 5.9 card on a Rocky pair)
    assert _version({'takserver-core': (0, '5.8-RELEASE105')}) == '5.8-RELEASE105'


def test_a_rhel_one_server_box_still_reads_the_takserver_package_first():
    assert _version({'takserver': (0, 'takserver-5.8-RELEASE104.noarch\n'),
                     'takserver-core': (0, '5.8-RELEASE105')}) == '5.8-RELEASE104'


def test_a_box_with_neither_package_reads_no_version():
    assert _version({}) == ''


def test_the_takserver_card_row_still_shows_no_latest_version():
    assert "'latest': None" in _seg('_get_takserver_version_info')
