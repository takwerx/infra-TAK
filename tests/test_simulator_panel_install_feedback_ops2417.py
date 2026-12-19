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
"""The Simulator page tells the operator what the CloudTAK plugin install is doing (ops #2417).

Found on test8, Dec 18: the install POST had no .catch, so a failed request left the page
silent; and a refresh during the 5-10 minute CloudTAK rebuild showed the Install button again,
because the "installing" state lived only in the page.
"""
import os
import re

PAGE = os.path.join(os.path.dirname(__file__), '..', 'templates', 'simulator.html')


def _js():
    with open(PAGE, encoding='utf-8') as f:
        return f.read()


def _func(src, name):
    i = src.index('function ' + name + '(')
    j = src.find('\nfunction ', i + 1)
    return src[i:j if j != -1 else len(src)]


def test_install_request_failure_is_shown():
    body = _func(_js(), 'installPanel')
    assert '.catch(' in body
    assert 'ctakInstalling=false' in body.split('.catch(')[-1]


def test_poll_failures_are_counted_and_shown():
    body = _func(_js(), 'pollPanel')
    assert 'ctakPollFails++' in body
    assert 'ctakPollFails=0' in body


def test_running_install_resumes_after_refresh():
    src = _js()
    body = _func(src, 'resumePanel')
    assert '/api/cloudtak/plugins/log' in body
    assert "d.plugin!=='taksim'" in body
    assert 'pollPanel()' in body
    assert re.search(r'refreshStatus\(\); fetchLogs\(\); resumePanel\(\);', src)
