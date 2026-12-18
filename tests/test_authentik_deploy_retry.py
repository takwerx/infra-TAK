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
"""A failed Authentik deploy leaves the way to deploy again.

The page showed the failure in place of the deploy form, so with nothing installed there was no
Deploy button until the console restarted (the failure is kept in memory). Now, with nothing
installed, the failure stands above the form, as on the Email Relay and CloudTAK pages; the form
carries the deployment target, which deploying again must not reset to this host. With Authentik
installed the page is as before.
"""

import pathlib

import jinja2
import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


class _Lenient(jinja2.ChainableUndefined):
    """Whatever the page reads that a test does not give: empty, and callable."""
    def __call__(self, *a, **k):
        return _Lenient()


def _page(installed, failed):
    env = jinja2.Environment(undefined=_Lenient, autoescape=True, loader=jinja2.ChoiceLoader([
        jinja2.DictLoader({'base.html': '{% block page_css %}{% endblock %}{% block content %}{% endblock %}'
                                        '{% block scripts %}{% endblock %}'}),
        jinja2.FileSystemLoader(str(REPO / 'templates'))]))
    return env.get_template('authentik.html').render(
        ak={'installed': installed, 'running': False}, deploy_error=failed, deploying=False,
        settings={}, authentik_deploy_cfg={})


FAILED = 'Authentik deployment failed'
FORM = 'id="deploy-btn"'
TARGET = 'id="authentik-target-mode"'


def test_after_a_failure_with_nothing_installed_the_form_is_there():
    html = _page(installed=False, failed=True)
    assert FAILED in html and FORM in html and TARGET in html
    assert html.index(FAILED) < html.index(FORM)


def test_with_authentik_installed_a_failure_shows_as_before():
    html = _page(installed=True, failed=True)
    assert FAILED in html and FORM not in html


@pytest.mark.parametrize('installed', [False, True])
def test_no_failure_no_failure_box(installed):
    html = _page(installed=installed, failed=False)
    assert FAILED not in html
    assert (FORM in html) is not installed
