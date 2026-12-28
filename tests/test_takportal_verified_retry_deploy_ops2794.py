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
"""A GitHub 503 at install must not put the old pinned TAK Portal on the box (ops #2794).

An ARM64 fresh install got HTTP 503 "Backend.max_conn reached" while it read the signed
verified-version file. The ops #2723 retry waits 1 s and 3 s, so the deploy gave up after about
4 s, fell to the pinned floor (2.0.39) and every Marketplace plugin build then failed on CloudTAK
14.21.x. Deploy and the Update button now wait about 65 s for GitHub. Page renders keep the short
retry. The functions are cut out of app.py and run with fakes: no network, no real sleep.
"""

import io
import pathlib
import re
import threading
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


def _http(code, msg='Backend.max_conn reached'):
    return urllib.error.HTTPError('https://raw.githubusercontent.com/x', code, msg, {}, None)


def _load_http(answers, monkeypatch):
    calls, naps = [], []

    def fake_urlopen(req, timeout=None):
        calls.append(req.full_url)
        a = answers[min(len(calls) - 1, len(answers) - 1)]
        if isinstance(a, Exception):
            raise a
        return _Resp(a)

    monkeypatch.setattr(urllib.request, 'urlopen', fake_urlopen)
    ns = {'time': types.SimpleNamespace(sleep=naps.append, time=time.time)}
    src = '\n'.join(_const(n) for n in ('_TAKPORTAL_VERIFIED_RETRY_CODES', '_TAKPORTAL_VERIFIED_RETRY_PAUSE',
                                        '_TAKPORTAL_VERIFIED_RETRY_PAUSE_PATIENT')
                    if re.search(rf'^{n} = ', APP, re.M)) + '\n' + _cut('_takportal_verified_http')
    exec(src, ns)
    return ns, calls, naps


def test_deploy_wait_rides_out_a_long_503(monkeypatch):
    """Four 503 answers in a row (more than the old 4 s of patience) and then the file."""
    ns, calls, naps = _load_http([_http(503)] * 4 + [b'{"tag": "2.1.13"}'], monkeypatch)
    got = ns['_takportal_verified_http']('https://raw.githubusercontent.com/x/y/z', 4096,
                                         pauses=ns['_TAKPORTAL_VERIFIED_RETRY_PAUSE_PATIENT'])
    assert got == b'{"tag": "2.1.13"}'
    assert len(calls) == 5 and len(naps) == 4


def test_deploy_wait_is_about_a_minute_not_longer(monkeypatch):
    ns, calls, naps = _load_http([_http(503)], monkeypatch)
    with pytest.raises(urllib.error.HTTPError) as e:
        ns['_takportal_verified_http']('https://x/y', 10, pauses=ns['_TAKPORTAL_VERIFIED_RETRY_PAUSE_PATIENT'])
    assert e.value.code == 503
    assert 30 <= sum(naps) <= 70, naps
    assert len(calls) == len(naps) + 1


def test_page_render_keeps_the_short_retry(monkeypatch):
    """No pauses given: the same 3 tries and 4 s as ops #2723, so a page never hangs on an outage."""
    ns, calls, naps = _load_http([_http(503)], monkeypatch)
    with pytest.raises(urllib.error.HTTPError):
        ns['_takportal_verified_http']('https://x/y', 10)
    assert len(calls) == 3 and sum(naps) <= 5


def test_patient_wait_still_does_not_retry_404_or_timeout(monkeypatch):
    ns, calls, naps = _load_http([_http(404, 'Not Found'), b'ok'], monkeypatch)
    with pytest.raises(urllib.error.HTTPError):
        ns['_takportal_verified_http']('https://x/y', 10, pauses=ns['_TAKPORTAL_VERIFIED_RETRY_PAUSE_PATIENT'])
    assert len(calls) == 1 and not naps
    ns, calls, naps = _load_http([TimeoutError('timed out'), b'ok'], monkeypatch)
    with pytest.raises(TimeoutError):
        ns['_takportal_verified_http']('https://x/y', 10, pauses=ns['_TAKPORTAL_VERIFIED_RETRY_PAUSE_PATIENT'])
    assert len(calls) == 1 and not naps


# --- the refresh and release functions pass the choice down ------------------------------------

def _load_flow(rec=None):
    """_takportal_verified_refresh + _takportal_verified_release with every dependency faked.
    Returns (namespace, list of the `pauses` each file fetch got, log lines)."""
    seen = []

    def fake_http(url, limit, timeout=8, pauses=None):
        seen.append(pauses)
        raise RuntimeError('stop here: only the pauses matter')

    patient = (2.0, 5.0, 10.0, 20.0, 30.0)
    tpv = types.SimpleNamespace(
        VERIFIED_BRANCH='main', VERIFIED_REPO='o/r', VERIFIED_FILE='f.json', VERIFIED_MAX_BYTES=4096,
        VERIFIED_CHECK_SEC=3600, COMMIT_RE=re.compile(r'[0-9a-f]{40}'),
        cached=lambda d: rec,
        resolve=lambda r, floor: ((r['tag'], r.get('commit', ''), 'signed') if r else (floor, '', 'floor')),
    )
    ns = {
        'time': time, 'threading': threading, '_tpv': tpv,
        '_TAKPORTAL_VERIFIED_LOCK': threading.Lock(),
        '_takportal_verified_attempt': {'ts': 0.0},
        '_TAKPORTAL_VERIFIED_CACHE': '/nonexistent',
        '_TAKPORTAL_VERIFIED_RETRY_PAUSE_PATIENT': patient,
        'TAKPORTAL_REF_FALLBACK': '2.0.39',
        '_git_ls_remote': lambda *a, **k: {'refs/heads/main': 'a' * 40},
        '_takportal_verified_http': fake_http,
    }
    exec(_cut('_takportal_verified_refresh') + '\n' + _cut('_takportal_verified_release'), ns)
    return ns, seen, patient


def test_patient_reaches_both_file_fetches():
    ns, seen, patient = _load_flow()
    ns['_takportal_verified_release'](fresh=True, patient=True)
    assert seen and all(p == patient for p in seen)


def test_default_release_uses_the_short_retry():
    ns, seen, _ = _load_flow()
    ns['_takportal_verified_release'](fresh=True)
    assert seen and all(p is None for p in seen)


def test_floor_log_says_what_it_means_and_what_to_do():
    ns, _, _ = _load_flow(rec=None)
    lines = []
    tag, commit, src = ns['_takportal_verified_release'](fresh=True, plog=lines.append, patient=True)
    assert (tag, commit, src) == ('2.0.39', '', 'floor')
    text = '\n'.join(lines)
    assert 'pinned 2.0.39' in text
    assert 'Marketplace' in text and 'press Update' in text


def test_signed_release_logs_no_floor_warning():
    ns, _, _ = _load_flow(rec={'tag': '2.1.13', 'commit': 'b' * 40})
    lines = []
    assert ns['_takportal_verified_release'](fresh=True, plog=lines.append, patient=True)[2] == 'signed'
    assert 'press Update' not in '\n'.join(lines)


def test_a_busy_lock_skips_a_page_refresh_at_once():
    ns, seen, _ = _load_flow()
    ns['_TAKPORTAL_VERIFIED_LOCK'].acquire()
    t0 = time.time()
    assert ns['_takportal_verified_refresh'](fresh=True) is False
    assert time.time() - t0 < 2 and not seen


# --- who asks patiently ---------------------------------------------------------------------

def test_deploy_and_update_ask_patiently_and_pages_do_not():
    assert re.search(r'return _takportal_verified_release\(fresh=True, plog=plog, patient=True\)\[0\]', APP), \
        'the deploy tag lookup must be patient'
    upd = re.search(r'tag, _commit, src = _takportal_verified_release\(fresh=True(.*?)\)\n', APP)
    assert upd and 'patient=True' in upd.group(1), 'the Update button lookup must be patient'
    # every other caller (page, version badge) keeps the short retry
    others = [m for m in re.findall(r'_takportal_verified_release\(([^)]*)\)', APP) if 'patient=True' not in m]
    assert others, 'page callers must exist and stay short'
    assert not any('patient=True' in m for m in others)
