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
"""The 5.7 hardened bundle is refused with plain words (ops #2435).

takserver-docker-hardened-5.7-RELEASE-43.zip builds its database image FROM registry1.dso.mil
(Iron Bank). Iron Bank now refuses anonymous pulls (401), so a deploy or update stopped at the
first build with a Docker error. The standard 5.7 zip and the 5.8 or later hardened zips use public
base images and must keep working.
"""

import ast
import os
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

OLD = 'takserver-docker-hardened-5.7-RELEASE-43.zip'
OK = ['takserver-docker-5.7-RELEASE-43.zip',
      'takserver-docker-hardened-5.8-RELEASE-75.zip',
      'takserver-docker-hardened-5.8-RELEASE-105.zip',
      'takserver-docker-hardened-5.9-RELEASE-39.zip']


def _load():
    names = {'_TAK_OLD_HARDENED_ZIP_RE', '_tak_old_hardened_zip', '_tak_old_hardened_msg',
             '_tak_usable_docker_zips'}
    parts = []
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name in names:
            parts.append(ast.get_source_segment(APP, n))
        elif (isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
              and n.targets[0].id in names):
            parts.append(ast.get_source_segment(APP, n))
    assert len(parts) == len(names), 'the 5.7 hardened zip refusal is missing from app.py'
    ns = {'re': re, 'os': os}
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    return ns


def _func_src(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(name + ' not found in app.py')


def test_5_7_hardened_name_is_refused():
    ns = _load()
    assert ns['_tak_old_hardened_zip'](OLD)
    assert ns['_tak_old_hardened_zip']('/opt/infratak/uploads/' + OLD)
    assert ns['_tak_old_hardened_zip']('TAKSERVER-DOCKER-HARDENED-5.7-RELEASE-43.ZIP')


def test_5_8_hardened_and_standard_5_7_are_accepted():
    ns = _load()
    for name in OK:
        assert not ns['_tak_old_hardened_zip'](name), name


def test_message_says_what_to_use_in_plain_words():
    msg = _load()['_tak_old_hardened_msg'](OLD)
    assert OLD in msg
    assert 'Iron Bank' in msg
    assert 'standard 5.7 zip' in msg
    assert '5.8 or later hardened zip' in msg


def test_filter_refuses_only_when_nothing_usable_is_left():
    f = _load()['_tak_usable_docker_zips']
    kept, msg = f([OLD])
    assert kept == [] and msg and OLD in msg
    kept, msg = f([OLD, OK[1]])
    assert kept == [OK[1]] and msg is None
    kept, msg = f(OK)
    assert kept == OK and msg is None
    assert f([]) == ([], None)


def test_upload_route_removes_and_refuses_the_zip():
    src = _func_src('upload_takserver_package')
    assert '_tak_old_hardened_zip(fn)' in src
    i = src.index('_tak_old_hardened_zip(fn)')
    block = src[i:i + 400]
    assert 'os.remove(fp)' in block and '_tak_old_hardened_msg(fn)' in block and '400' in block
    # the refusal comes before the zip is added to the list of packages
    assert i < src.index("'pkg_type': 'docker'")


def test_update_and_deploy_routes_drop_the_zip_before_choosing():
    upd = _func_src('takserver_update')
    assert upd.count('_tak_usable_docker_zips(') == 2     # 5.8 migration + plain container upgrade
    assert upd.index('_tak_usable_docker_zips(') < upd.index('os.path.getmtime')
    dep = _func_src('deploy_takserver')
    assert dep.count('_tak_usable_docker_zips(') == 1
    assert dep.index('_tak_usable_docker_zips(') < dep.index('selected_zip = sorted(zips)[-1]')
