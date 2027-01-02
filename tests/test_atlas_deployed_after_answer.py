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
"""The ATLAS deploy says "deployed" when ATLAS answers, not when its container starts (ops #1279)."""

import http.server
import pathlib
import socket
import sys
import threading

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from modules import atlas  # noqa: E402


@pytest.fixture
def app():
    """A stand-in ATLAS that gives the listed answers in order, then repeats the last one."""
    answers = [200]

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(answers.pop(0) if len(answers) > 1 else answers[0])
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_port, answers
    srv.shutdown()
    srv.server_close()


@pytest.mark.parametrize('code', [200, 401, 403, 404])
def test_any_answer_from_the_app_counts(app, code):
    app[1][:] = [code]
    assert atlas._app_answers(app[0], wait=0) is True


def test_it_waits_through_the_errors_of_a_start(app, monkeypatch):
    pauses = []
    monkeypatch.setattr(atlas, '_probe_pause', pauses.append)
    app[1][:] = [502, 503, 200]
    assert atlas._app_answers(app[0], wait=30) is True and len(pauses) == 2


def test_it_gives_up_when_nothing_listens(monkeypatch):
    monkeypatch.setattr(atlas, '_probe_pause', lambda s: None)
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    assert atlas._app_answers(port, wait=0) is False


def test_the_deploy_asks_before_it_says_so():
    src = (REPO / 'modules' / 'atlas.py').read_text(encoding='utf-8')
    assert src.index('if _app_answers(_app_port):') < src.index("plog('✓ ATLAS deployed.')")
    assert 'it is still starting' in src
