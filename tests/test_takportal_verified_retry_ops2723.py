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
"""The TAK Portal Update button survives a short GitHub edge outage (ops #2723).

Two fresh-install runs failed the button with "HTTP Error 503: Backend.max_conn reached" from
raw.githubusercontent.com. A new box has no saved copy of the signed verified-version file, so
the one fetch decided the Update. The fetch now retries a few times on 429 and 5xx answers. It
does not retry a 404, a timeout, or a file that is too big. The function is cut out of app.py and
run with a fake urlopen and no real sleep.
"""

import io
import pathlib
import re
import time
import types
import urllib.error
import urllib.request

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _cut(name):
    return re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M).group(0)


def _const(name):
    return re.search(rf'^{name} = .*?(?=^\S)', APP, re.S | re.M).group(0)


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _load(answers, monkeypatch):
    """The fetch function with urlopen answering from `answers` (an exception is raised, bytes returned)."""
    calls, naps = [], []

    def fake_urlopen(req, timeout=None):
        calls.append(req.full_url)
        a = answers[min(len(calls) - 1, len(answers) - 1)]
        if isinstance(a, Exception):
            raise a
        return _Resp(a)

    monkeypatch.setattr(urllib.request, 'urlopen', fake_urlopen)
    fake_time = types.SimpleNamespace(sleep=naps.append, time=time.time)
    ns = {'time': fake_time}
    src = '\n'.join(_const(n) for n in ('_TAKPORTAL_VERIFIED_RETRY_CODES', '_TAKPORTAL_VERIFIED_RETRY_PAUSE')
                    if re.search(rf'^{n} = ', APP, re.M)) + '\n' + _cut('_takportal_verified_http')
    exec(src, ns)
    return ns['_takportal_verified_http'], calls, naps


def _http(code, msg='Backend.max_conn reached'):
    return urllib.error.HTTPError('https://raw.githubusercontent.com/x', code, msg, {}, None)


def test_503_then_ok_returns_the_file(monkeypatch):
    fetch, calls, naps = _load([_http(503), _http(503), b'{"tag": "v1"}'], monkeypatch)
    assert fetch('https://raw.githubusercontent.com/x/y/z', 4096) == b'{"tag": "v1"}'
    assert len(calls) == 3
    assert len(naps) == 2 and sum(naps) <= 5


def test_429_is_retried(monkeypatch):
    fetch, calls, _ = _load([_http(429, 'Too Many Requests'), b'ok'], monkeypatch)
    assert fetch('https://x/y', 10) == b'ok'
    assert len(calls) == 2


def test_gives_up_after_the_last_try_with_the_real_error(monkeypatch):
    fetch, calls, naps = _load([_http(503)], monkeypatch)
    with pytest.raises(urllib.error.HTTPError) as e:
        fetch('https://x/y', 10)
    assert e.value.code == 503
    assert len(calls) == 3 and len(naps) == 2


def test_404_is_not_retried(monkeypatch):
    fetch, calls, naps = _load([_http(404, 'Not Found'), b'ok'], monkeypatch)
    with pytest.raises(urllib.error.HTTPError):
        fetch('https://x/y', 10)
    assert len(calls) == 1 and not naps


def test_timeout_is_not_retried(monkeypatch):
    fetch, calls, naps = _load([TimeoutError('timed out'), b'ok'], monkeypatch)
    with pytest.raises(TimeoutError):
        fetch('https://x/y', 10)
    assert len(calls) == 1 and not naps


def test_too_big_file_still_refused(monkeypatch):
    fetch, _, _ = _load([b'x' * 50], monkeypatch)
    with pytest.raises(ValueError):
        fetch('https://x/y', 10)
