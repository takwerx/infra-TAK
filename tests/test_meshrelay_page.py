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
"""The MeshRelay page: its header logo and the dashboard address."""

import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _render(**ctx):
    jinja2 = pytest.importorskip('jinja2')
    env = jinja2.Environment(loader=jinja2.DictLoader({
        'base.html': '{% block content %}{% endblock %}',
        'meshrelay.html': (REPO / 'templates/meshrelay.html').read_text(encoding='utf-8')}), autoescape=True)
    base = dict(meshrelay={'installed': True, 'running': True}, mr_channel={}, mr_url='')
    base.update(ctx)
    return env.get_template('meshrelay.html').render(**base)


@pytest.mark.parametrize('installed', [False, True])
def test_the_header_shows_the_meshrelay_logo(installed):
    html = _render(meshrelay={'installed': installed})
    header = html[:html.index('MESHRELAY</div>')]
    assert '<img src="/static/logos/meshrelay-logo.png"' in header and '&#128251;' not in html
    assert (REPO / 'static/logos/meshrelay-logo.png').is_file()
