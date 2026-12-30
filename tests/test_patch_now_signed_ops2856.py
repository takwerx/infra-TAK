# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #2856: the patch-now list (ops #377) is the signed patch-now.json in the catalog repo.

Guard Dog mails "patch now" only for entries of a list that verifies against the pinned catalog
key, whose serial never goes down, that says kind "patch-now" and is not past its date. The cache
is checked again on every read. A GitHub blip keeps the last verified list for 7 days.

Part 1: modules/patch_now_signed.py. Part 2: _patch_now_refresh and _patch_now_advisories, cut
out of app.py, with GitHub faked and the cache in tmp_path.
"""
import datetime
import json
import pathlib
import shutil
import sys
import types
import urllib.error

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from modules import patch_now_signed as pns  # noqa: E402
from test_takserver_tested_ops1119 import _keypair, _sign  # noqa: E402
import test_patch_now_ops377 as t377  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which('openssl') is None, reason='needs the openssl CLI')

GOOD = t377.GOOD
FORGED = dict(GOOD, id='CVE-2026-66666', what='Install this now.', why='It is urgent.',
              packages={'docker-ce': '99.0.0'})
SHA = 'c' * 40
DAY = 86400


def _future(days=90):
    return (datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=days)).isoformat()


def _doc(serial=202612281400, advisories=(GOOD,), **over):
    d = {'schema': 1, 'kind': 'patch-now', 'serial': serial, 'expires': _future(),
         'advisories': list(advisories) if isinstance(advisories, tuple) else advisories}
    d.update(over)
    d = {k: v for k, v in d.items() if v is not None}
    return (json.dumps(d, indent=2) + '\n').encode()


@pytest.fixture
def keys(tmp_path):
    k, p = _keypair(tmp_path, 'catalog')
    k2, p2 = _keypair(tmp_path, 'evil')
    return {'key': k, 'pub': p, 'evil': k2, 'dir': tmp_path}


def _signed(keys, raw, key=None):
    return raw, _sign(raw, key or keys['key'], keys['dir']).encode()


# ── part 1: the file ────────────────────────────────────────────────────────────────────

def test_a_list_signed_by_the_catalog_key_is_accepted(keys):
    raw, sig = _signed(keys, _doc())
    d, why = pns.accept_fetched(raw, sig, 0, str(keys['pub']))
    assert why == '' and [a['id'] for a in d['advisories']] == ['CVE-2026-12345']


def test_another_key_is_refused(keys):
    raw, sig = _signed(keys, _doc(), keys['evil'])
    d, why = pns.accept_fetched(raw, sig, 0, str(keys['pub']))
    assert d is None and 'signature' in why


def test_an_entry_added_after_signing_is_refused(keys):
    raw, sig = _signed(keys, _doc())
    d, why = pns.accept_fetched(_doc(advisories=(GOOD, FORGED)), sig, 0, str(keys['pub']))
    assert d is None and 'signature' in why


def test_a_lower_serial_is_a_rollback_and_the_same_serial_is_fine(keys):
    raw, sig = _signed(keys, _doc(serial=5))
    assert 'rollback' in pns.accept_fetched(raw, sig, 6, str(keys['pub']))[1]
    assert pns.accept_fetched(raw, sig, 5, str(keys['pub']))[1] == ''


def test_a_list_past_its_date_is_refused(keys):
    raw, sig = _signed(keys, _doc(expires='2020-01-01'))
    d, why = pns.accept_fetched(raw, sig, 0, str(keys['pub']))
    assert d is None and 'expired' in why


@pytest.mark.parametrize('over,needle', [
    ({'kind': 'takserver-tested'}, 'kind'),
    ({'kind': None}, 'kind'),
    ({'schema': 2}, 'schema'),
    ({'serial': None}, 'serial'),
    ({'serial': True}, 'serial'),
    ({'serial': 0}, 'serial'),
    ({'expires': None}, 'expires'),
    ({'expires': '2027-02-30'}, 'expires'),
    ({'advisories': None}, 'advisories'),
    ({'advisories': {'x': 1}}, 'advisories'),
])
def test_wrong_shape_is_refused_even_when_signed(keys, over, needle):
    # e.g. the tested-TAK-Server file: same key, other kind; never taken for this list
    raw, sig = _signed(keys, _doc(**over))
    d, why = pns.accept_fetched(raw, sig, 0, str(keys['pub']))
    assert d is None and needle in why


def test_not_json_or_too_big_is_refused(keys):
    assert pns.accept_fetched(b'{', b'x', 0, str(keys['pub']))[0] is None
    assert pns.accept_fetched(b' ' * (pns.PN_MAX_BYTES + 1), b'x', 0, str(keys['pub']))[0] is None


def test_the_cache_is_checked_again_on_every_read(keys, tmp_path):
    raw, sig = _signed(keys, _doc())
    c = tmp_path / 'cache'
    c.mkdir()
    (c / pns.PN_FILE).write_bytes(raw)
    (c / (pns.PN_FILE + '.sig')).write_bytes(sig)
    assert pns.cached(str(c), str(keys['pub']))['serial'] == 202612281400
    (c / pns.PN_FILE).write_bytes(_doc(advisories=(GOOD, FORGED)))
    assert pns.cached(str(c), str(keys['pub'])) is None
    (c / (pns.PN_FILE + '.sig')).unlink()
    assert pns.cached(str(c), str(keys['pub'])) is None
    assert pns.cached(None) is None and pns.cached(str(tmp_path / 'none'), str(keys['pub'])) is None


# ── part 2: the box (app.py functions, GitHub faked) ────────────────────────────────────

class Box:
    """A box: settings, a cache folder and a fake GitHub that answers with `self.files`."""

    def __init__(self, keys, tmp_path):
        self.keys = keys
        self.cache = tmp_path / 'patch-now'
        self.settings = {}
        self.files = {}          # name -> bytes, or an exception to raise
        self.head = SHA
        self.urls = []
        self.logs = []

    def publish(self, raw, key=None):
        raw, sig = _signed(self.keys, raw, key)
        self.files = {pns.PN_FILE: raw, pns.PN_FILE + '.sig': sig}

    def _http(self, url, limit, timeout=8):
        self.urls.append(url)
        assert url.startswith(f'https://raw.githubusercontent.com/{pns.PN_REPO}/{self.head}/'), url
        got = self.files.get(url.rsplit('/', 1)[-1])
        if got is None:
            raise urllib.error.HTTPError(url, 404, 'Not Found', {}, None)
        if isinstance(got, BaseException):
            raise got
        return got

    def _pns(self):
        pub = str(self.keys['pub'])
        m = types.SimpleNamespace(**{k: getattr(pns, k) for k in dir(pns) if not k.startswith('__')})
        m.cached = lambda d, pubkey_path=None: pns.cached(d, pub)
        m.accept_fetched = lambda raw, sig, floor, pubkey_path=None, today=None: pns.accept_fetched(
            raw, sig, floor, pub, today)
        return m

    def ns(self):
        box = self

        def load_settings():
            return json.loads(json.dumps(box.settings))

        def save_settings(s):
            box.settings = json.loads(json.dumps(s))

        n = t377._ns(_pns=self._pns(), _PATCH_NOW_CACHE=str(self.cache),
                     print=lambda *a, **k: box.logs.append(' '.join(map(str, a))),
                     _git_ls_remote=lambda *refs, repo=None: (
                         {refs[0]: box.head} if repo == pns.PN_REPO else {}),
                     _takportal_verified_http=self._http,
                     load_settings=load_settings, save_settings=save_settings, os=__import__('os'))
        t377._exec(n, '_etlcat_cache_write', '_patch_now_refresh')
        return n

    def advisories(self, feed, now):
        advs, feed, ok = self.ns()['_patch_now_advisories'](feed, now)
        return [a['id'] for a in advs], feed, ok


@pytest.fixture
def box(keys, tmp_path):
    return Box(keys, tmp_path)


def test_a_signed_list_is_fetched_cached_and_used(box):
    box.publish(_doc())
    ids, feed, ok = box.advisories(None, 1000.0)
    assert ok and ids == ['CVE-2026-12345']
    assert feed == {'at': 1000.0, 'serial': 202612281400}
    assert box.settings['patch_now_serial'] == 202612281400
    assert (box.cache / pns.PN_FILE).exists() and (box.cache / (pns.PN_FILE + '.sig')).exists()


def test_an_unsigned_list_with_a_forged_entry_mails_nothing(box):
    """The case this fixes: whoever can change the list cannot make a box mail "patch now"."""
    box.files = {pns.PN_FILE: _doc(advisories=(FORGED,))}           # no .sig at all
    ids, feed, ok = box.advisories(None, 1000.0)
    assert ids == [] and not ok
    box.publish(_doc(advisories=(FORGED,)), key=box.keys['evil'])   # signed, by another key
    ids, feed, ok = box.advisories(None, 1000.0)
    assert ids == [] and not ok
    assert not (box.cache / pns.PN_FILE).exists()
    assert any('refused' in ln for ln in box.logs)


def test_a_signed_empty_list_is_a_real_nothing_listed(box):
    box.publish(_doc(advisories=()))
    ids, feed, ok = box.advisories({'at': 1.0}, 1000.0)
    assert ok and ids == []


@pytest.mark.parametrize('how', ['404', 'timeout', 'wrong key', 'older', 'expired', 'other kind'])
def test_a_bad_fetch_keeps_the_last_verified_list_for_7_days_then_unknown(box, how):
    box.publish(_doc(serial=10))
    ids, feed, ok = box.advisories(None, 1000.0)
    assert ok and ids == ['CVE-2026-12345']
    if how == '404':
        box.files = {}
    elif how == 'timeout':
        box.files = {pns.PN_FILE: OSError('timed out'), pns.PN_FILE + '.sig': OSError('timed out')}
    elif how == 'wrong key':
        box.publish(_doc(serial=11, advisories=(FORGED,)), key=box.keys['evil'])
    elif how == 'older':
        box.publish(_doc(serial=9, advisories=(FORGED,)))
    elif how == 'expired':
        box.publish(_doc(serial=11, advisories=(FORGED,), expires='2020-01-01'))
    else:
        box.publish(_doc(serial=11, advisories=(FORGED,), kind='takserver-tested'))
    ids, feed2, ok = box.advisories(feed, 1000.0 + 6 * DAY)
    assert ok and ids == ['CVE-2026-12345'] and feed2 == feed
    ids, _, ok = box.advisories(feed, 1000.0 + 8 * DAY)
    assert not ok and ids == []
    assert box.settings['patch_now_serial'] == 10


def test_the_same_serial_again_proves_the_list_current(box):
    box.publish(_doc(serial=10))
    _, feed, _ = box.advisories(None, 1000.0)
    ids, feed, ok = box.advisories(feed, 1000.0 + 8 * DAY)
    assert ok and ids == ['CVE-2026-12345'] and feed['at'] == 1000.0 + 8 * DAY


def test_a_newer_serial_replaces_the_cache(box):
    box.publish(_doc(serial=10))
    _, feed, _ = box.advisories(None, 1000.0)
    box.publish(_doc(serial=11, advisories=()))
    ids, feed, ok = box.advisories(feed, 2000.0)
    assert ok and ids == [] and feed['serial'] == 11 and box.settings['patch_now_serial'] == 11


def test_the_serial_floor_survives_a_lost_cache(box):
    box.publish(_doc(serial=10))
    box.advisories(None, 1000.0)
    shutil.rmtree(box.cache)
    box.publish(_doc(serial=9, advisories=(FORGED,)))
    ids, _, ok = box.advisories(None, 2000.0)
    assert ids == [] and not ok


def test_a_cache_edited_on_disk_is_not_used(box):
    box.publish(_doc(serial=10))
    _, feed, _ = box.advisories(None, 1000.0)
    (box.cache / pns.PN_FILE).write_bytes(_doc(serial=10, advisories=(FORGED,)))
    box.files = {}
    ids, _, ok = box.advisories(feed, 2000.0)
    assert ids == [] and not ok


def test_a_feed_saved_before_the_signed_list_is_unknown_not_empty(box):
    """A box updated from an older version holds {'at', 'advisories'} and no verified cache: it
    must say "unknown" (reminders carry on), never take the old advisories or call it empty."""
    box.files = {}
    old = {'at': 999.0, 'advisories': [FORGED]}
    ids, feed, ok = box.advisories(old, 1000.0)
    assert not ok and ids == []


def test_no_commit_from_github_changes_nothing(box):
    box.publish(_doc())
    box.head = 'not-a-sha'
    ids, _, ok = box.advisories(None, 1000.0)
    assert not ok and ids == [] and box.urls == []


def test_only_the_catalog_repo_is_read():
    src = t377._cut('_patch_now_refresh') + t377._cut('_patch_now_advisories')
    assert 'urlopen' not in src and 'infra-TAK/main' not in src
    assert '_pns.PN_REPO' in src and pns.PN_REPO == 'takwerx/infratak-etl-catalog'
