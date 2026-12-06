# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Ryan Fridlich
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
"""MeshRelay: a second Deploy on a console that is not root.

Deploy links /var/lib/meshrelay/web to the root-owned /opt/meshrelay/web. The broker checks every
`ln` operand under the `ptt`-owned data folder by its real path (_path_allowed ->
_within_realpath), so once the link exists, `ln -sfn` over it resolves outside the folder and is
refused: "symlink escape from console-owned dir". The first Deploy passed (no link yet), every
later one stopped at step 3. The module now leaves a link that already leads to the web folder
alone; the broker rule is unchanged.
"""

import importlib.util
import os
import pathlib
import subprocess

REPO = pathlib.Path(__file__).resolve().parent.parent


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _load('takwerx_broker_mrweblink', 'broker/takwerx_broker.py')

import modules.meshrelay as M   # noqa: E402

LN = ['ln', '-sfn', M.WEB_DIR, M.WEB_LINK]


def _exec(argv):
    return B._evaluate({'op': 'exec', 'argv': argv})[:2]


def test_the_broker_refuses_ln_over_the_existing_link_and_keeps_doing_so(monkeypatch):
    """The cause, on the broker's own rule: with the link there, its real path is the web folder."""
    assert _exec(LN) == ('ALLOW', '')                    # first Deploy: no link yet
    real = os.path.realpath
    monkeypatch.setattr(os.path, 'realpath',
                        lambda p, *a, **k: M.WEB_DIR if p == M.WEB_LINK else real(p, *a, **k))
    verdict, why = _exec(LN)
    assert verdict == 'DENY' and 'symlink escape from console-owned dir' in why
    # removing it is refused the same way, so the module cannot clear it through the broker either
    assert _exec(['rm', '-f', M.WEB_LINK])[0] == 'DENY'
    # what the module asks instead is metadata only, and allowed
    for argv in (['stat', '-c', '%F', M.WEB_LINK], ['stat', '-L', '-c', '%d:%i', M.WEB_LINK],
                 ['stat', '-c', '%d:%i', M.WEB_DIR]):
        assert _exec(argv) == ('ALLOW', ''), argv


class Box:
    def __init__(self, kind, link_id, dir_id='2049:77'):
        self.kind, self.link_id, self.dir_id, self.cmds = kind, link_id, dir_id, []

    def sudo(self, argv):
        argv = list(argv)
        self.cmds.append(argv)
        if argv == ['stat', '-c', '%F', M.WEB_LINK]:
            return ['echo', self.kind] if self.kind else ['sh', '-c', 'echo "No such file or directory" >&2; exit 1']
        if argv == ['stat', '-L', '-c', '%d:%i', M.WEB_LINK]:
            return ['echo', self.link_id] if self.link_id else ['false']
        if argv == ['stat', '-c', '%d:%i', M.WEB_DIR]:
            return ['echo', self.dir_id]
        return ['true']

    def ctx(self):
        return {'_sudo_wrap': self.sudo}


def _ran_ln(b):
    M._link_web(b.ctx())
    return LN in b.cmds


def test_a_link_that_already_leads_to_the_web_folder_is_left_alone():
    assert not _ran_ln(Box('symbolic link', '2049:77'))


def test_no_link_yet_or_a_link_elsewhere_or_a_dangling_one_is_linked_as_before():
    assert _ran_ln(Box('', None))                            # first Deploy
    assert _ran_ln(Box('symbolic link', '2049:12'))          # leads somewhere else
    assert _ran_ln(Box('symbolic link', None))               # dangling
    assert _ran_ln(Box('directory', '2049:77'))              # not a link at all


def test_second_deploy_on_a_broker_console_no_longer_asks_for_the_refused_ln(monkeypatch):
    """Run the module's commands through the broker's decision, with the link in place."""
    real = os.path.realpath
    monkeypatch.setattr(os.path, 'realpath',
                        lambda p, *a, **k: M.WEB_DIR if p == M.WEB_LINK else real(p, *a, **k))
    asked = []

    def run(argv, **kw):
        asked.append(list(argv))
        verdict = _exec(list(argv))
        assert verdict[0] == 'ALLOW', (argv, verdict)
        out = {('stat', '-c', '%F'): 'symbolic link\n'}.get(tuple(argv[:3]), '2049:77\n')
        return subprocess.CompletedProcess(argv, 0, out, '')

    monkeypatch.setattr(M.subprocess, 'run', run)
    M._link_web({'_sudo_wrap': lambda argv: list(argv)})
    assert LN not in asked and asked
