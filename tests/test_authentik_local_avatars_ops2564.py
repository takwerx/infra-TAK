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
"""Authentik draws user pictures on the box and asks gravatar.com for nothing (ops #2564).

Authentik's stock setting is `gravatar,initials`: every user shown in a list makes one request to
gravatar.com, with a hash of the user's email address in it. The console now sets `initials`, at
deploy and at console start (so Update Now reaches boxes that already run). A value the operator
picked is left alone.
"""

import ast
import json
import pathlib
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
NAME = '_ensure_authentik_local_avatars'


def _func(name):
    return next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == name)


def _const(name):
    return next(ast.literal_eval(n.value) for n in TREE.body
                if isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', '') == name)


class Box:
    def __init__(self, avatars, url='https://ak.example', broken=None):
        self.settings, self.url, self.broken = {'avatars': avatars, 'event_retention': 'days=30'}, url, broken
        self.patches, self.log = [], []

    def call(self, url, data=None, method='GET', headers=None):
        assert url == 'https://ak.example/api/v3/admin/settings/'
        if self.broken == method:
            raise OSError('connection refused')
        if method == 'PATCH':
            self.patches.append(json.loads(data))
            self.settings.update(self.patches[-1])
        return types.SimpleNamespace(read=lambda: json.dumps(self.settings).encode())

    def run(self):
        ns = {'json': json, '_ak_api_call': self.call, '_w1_ak_ctx': lambda: (self.url, {}, {}),
              'AK_STOCK_AVATARS': _const('AK_STOCK_AVATARS'), 'AK_AVATARS': _const('AK_AVATARS')}
        for f in ('_w1_ak_get', NAME):
            exec(ast.get_source_segment(APP, _func(f)), ns)
        return ns[NAME](self.log.append)


@pytest.mark.parametrize('stock', ['gravatar,initials', 'gravatar, initials'])
def test_the_stock_value_becomes_initials_once(stock):
    b = Box(stock)
    assert b.run() is True
    assert b.patches == [{'avatars': 'initials'}]            # only this field: event retention is not sent
    assert b.run() is False and len(b.patches) == 1          # the next start changes nothing


@pytest.mark.parametrize('own', ['initials', 'gravatar', 'attributes.avatar,initials', 'https://pics.example/%(mail_hash)s', '', None])
def test_a_value_the_operator_picked_stays(own):
    b = Box(own)
    assert b.run() is False and b.patches == []


@pytest.mark.parametrize('box', [Box('gravatar,initials', url=None), Box('gravatar,initials', broken='GET'),
                                 Box('gravatar,initials', broken='PATCH')])
def test_an_authentik_that_cannot_be_reached_never_stops_a_deploy_or_a_start(box):
    assert box.run() is False


@pytest.mark.parametrize('where', ['_startup_migrations', 'run_authentik_deploy', '_run_authentik_deploy_remote'])
def test_it_runs_at_start_and_in_both_deploys(where):
    calls = [c for c in ast.walk(_func(where)) if isinstance(c, ast.Call) and getattr(c.func, 'id', '') == NAME]
    assert len(calls) == 1
