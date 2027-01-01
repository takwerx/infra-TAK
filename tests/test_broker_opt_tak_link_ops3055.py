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
"""Broker: a link below /opt/tak cannot take `cat` or `mkdir` outside it (ops #3055).

Security's follow-up to PR 1378: `_opt_tak_verb_exception` let `cat` and `mkdir` touch any
path that starts with /opt/tak/, by its text. A link inside /opt/tak (certs/files/x -> /etc)
then sent the call out of the folder. The rule now checks the real path.

The real /opt/tak does not exist on a test machine, so `os.path.realpath` is replaced by a
small table of links. Nothing is executed: the rulebook is called directly, as in
test_broker_opt_tak_exact_ops3045.py.
"""

import importlib.util
import os
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
BUNDLE = '/home/takwerx/tak-bundle/tak'


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops3055',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()


def _links(monkeypatch, table):
    """Make os.path.realpath follow `table` ({link path: target}); other paths stay as they are."""
    real = os.path.realpath

    def fake(p, *a, **k):
        p = os.path.normpath(p)
        for _ in range(10):                      # follow a chain of links, like the real one
            for link, target in sorted(table.items(), key=lambda kv: -len(kv[0])):
                if p == link or p.startswith(link + '/'):
                    p = os.path.normpath(target + p[len(link):])
                    break
            else:
                break
        return real(p, *a, **k)

    monkeypatch.setattr(os.path, 'realpath', fake)


ESCAPES = [
    ['cat', '/opt/tak/db-utils/leak/shadow'],
    ['cat', '/opt/tak/db-utils/leak'],
    ['mkdir', '-p', '/opt/tak/config/leak/newdir'],
    ['mkdir', '/opt/tak/config/leak/newdir'],
    ['mkdir', '-p', '/opt/tak/messaging/leak/x'],
]
LINKS = {
    '/opt/tak/db-utils/leak': '/etc',
    '/opt/tak/config/leak': '/etc',
    '/opt/tak/messaging/leak': '/etc/cron.d',
}


@pytest.mark.parametrize('argv', ESCAPES)
def test_a_link_out_of_opt_tak_is_refused(monkeypatch, argv):
    _links(monkeypatch, LINKS)
    with pytest.raises(B.Denied):
        B.check_exec(argv)


@pytest.mark.parametrize('argv', ESCAPES)
def test_the_same_calls_pass_when_the_name_is_not_a_link(monkeypatch, argv):
    # proves the test above fails for the link and nothing else
    _links(monkeypatch, {})
    B.check_exec(argv)


def test_a_link_to_a_denied_path_inside_opt_tak_is_refused(monkeypatch):
    deny = sorted(p for p in B.PATH_DENY_EXACT if p.startswith('/opt/tak/'))
    prefixes = sorted(p for p in B.PATH_DENY_PREFIX if p.startswith('/opt/tak/'))
    target = (deny or prefixes or [None])[0]
    if target is None:
        pytest.skip('no deny entry below /opt/tak')
    _links(monkeypatch, {'/opt/tak/db-utils/sneak': target})
    assert B._opt_tak_verb_exception('cat', '/opt/tak/db-utils/sneak') is False
    assert B._opt_tak_verb_exception('mkdir', '/opt/tak/db-utils/sneak') is False


def test_a_link_to_a_folder_still_below_opt_tak_is_allowed(monkeypatch):
    _links(monkeypatch, {'/opt/tak/db-utils/alias': '/opt/tak/utils/other'})
    B.check_exec(['cat', '/opt/tak/db-utils/alias/x'])
    B.check_exec(['mkdir', '-p', '/opt/tak/config/alias/new'])


@pytest.mark.parametrize('argv', [
    ['cat', '/opt/tak/db-utils/leak/shadow'],
    ['mkdir', '-p', '/opt/tak/config/leak/newdir'],
])
def test_container_install_has_opt_tak_as_a_link_and_still_works(monkeypatch, argv):
    # container deploy: /opt/tak -> the console's own bundle. Names inside it are fine;
    # a link inside it that leaves the bundle is not.
    _links(monkeypatch, {'/opt/tak': BUNDLE})
    plain = [a.replace('/leak', '/ok') for a in argv]
    B.check_exec(plain)
    _links(monkeypatch, {'/opt/tak': BUNDLE, BUNDLE + '/db-utils/leak': '/etc', BUNDLE + '/config/leak': '/etc'})
    with pytest.raises(B.Denied):
        B.check_exec(argv)


def test_real_path_helper():
    assert B._opt_tak_real('/opt/tak/certs/files') == '/opt/tak/certs/files'
    assert B._opt_tak_real('/opt/tak') == '/opt/tak'
