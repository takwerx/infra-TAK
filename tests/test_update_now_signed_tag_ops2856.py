# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #2856: the Update Now click (ops #1329 harness) with signed release tags. A tag that is
unsigned, lightweight, signed by another key, signed for another release name, or older than the
running version is refused before anything reads the new tree, and nothing on the box changes:
same HEAD, same files, clean git status, no pip run, no restart, the lock freed.
"""
import pathlib
import subprocess
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import test_update_now_preflight_ops1329 as h  # noqa: E402  (skips without flask)
from test_release_sig_ops2856 import _keypair, tag_object, rs  # noqa: E402

pytestmark = pytest.mark.skipif(__import__('shutil').which('openssl') is None, reason='needs the openssl CLI')


@pytest.fixture
def keys(tmp_path):
    k, p = _keypair(tmp_path, 'release')
    k2, p2 = _keypair(tmp_path, 'evil')
    return {'key': k, 'pub': p, 'evil': k2, 'evil_pub': p2, 'dir': tmp_path}


# ── part 2: the click (ops #1329 harness) ───────────────────────────────────────────────

def _put_tag(repo, name, obj):
    """Replace refs/tags/<name> in `repo` with the tag object `obj` (mktag checks its shape)."""
    sha = subprocess.run(['git', 'mktag'], cwd=repo, input=obj, check=True,
                         capture_output=True).stdout.decode().strip()
    subprocess.run(['git', 'update-ref', f'refs/tags/{name}', sha], cwd=repo, check=True)


def _commit_of(repo, name):
    return subprocess.run(['git', 'rev-parse', f'{name}^{{commit}}'], cwd=repo, check=True,
                          capture_output=True, text=True).stdout.strip()


def _state(box):
    git = ['git', '-C', str(box.console)]
    return {
        'head': subprocess.run(git + ['rev-parse', 'HEAD'], capture_output=True, text=True).stdout,
        'status': subprocess.run(git + ['status', '--porcelain'], capture_output=True, text=True).stdout,
        'app': (box.console / 'app.py').read_text(),
        'pip': box.pip_calls(),
        'restarts': list(box.restarts),
    }


@pytest.fixture
def signed_box(tmp_path, keys, monkeypatch):
    b = h.Box(tmp_path / 'box')
    b.write_release(h.NEW, app=h.APP_PY.format(v='1.0.1-alpha'), req=f'pytest=={h._installed("pytest")}\n')
    b.real_tag_check = True
    monkeypatch.setattr(rs, 'RELEASE_PUBKEY', str(keys['pub']))
    b.keys = keys
    return b


def _sign_new(box, key, pub, name=h.NEW, as_name=None):
    obj = tag_object(_commit_of(box.up, name), as_name or name, key, pub, box.keys['dir'])
    _put_tag(box.up, name, obj)


def test_a_release_signed_by_the_pinned_key_installs(signed_box):
    _sign_new(signed_box, signed_box.keys['key'], signed_box.keys['pub'])
    out, _, _ = signed_box.click()
    assert out.get('success'), out
    assert signed_box.head_tag() == h.NEW


@pytest.mark.parametrize('how', ['unsigned', 'wrong key', 'other release name'])
def test_a_tag_that_fails_the_check_is_refused_and_nothing_changes(signed_box, how):
    k = signed_box.keys
    if how == 'wrong key':
        _sign_new(signed_box, k['evil'], k['evil_pub'])
    elif how == 'other release name':
        # a real signed object of another release, put under the newest name
        _sign_new(signed_box, k['key'], k['pub'], as_name='v1.0.9-alpha')
    # 'unsigned': write_release made a plain annotated tag
    before = _state(signed_box)
    out, _, n = signed_box.click()
    assert out.get('success') is False
    assert out['error'] == n['_RELEASE_SIG_FAIL_MSG']
    assert 'Nothing was changed' in out['error']
    assert _state(signed_box) == before
    assert signed_box.pip_installs() == []
    assert not signed_box.update_lock.exists(), 'a refusal must free the Update Now lock'


def test_a_lightweight_tag_is_refused(signed_box):
    commit = _commit_of(signed_box.up, h.NEW)
    subprocess.run(['git', 'update-ref', f'refs/tags/{h.NEW}', commit], cwd=signed_box.up, check=True)
    before = _state(signed_box)
    out, _, n = signed_box.click()
    assert out['success'] is False and out['error'] == n['_RELEASE_SIG_FAIL_MSG']
    assert _state(signed_box) == before


def test_a_release_older_than_the_running_version_is_refused_in_plain_words(signed_box):
    _sign_new(signed_box, signed_box.keys['key'], signed_box.keys['pub'])
    before = _state(signed_box)
    out, _, _ = signed_box.click(VERSION='1.0.2-alpha')
    assert out['success'] is False
    assert 'older than the version this console runs (1.0.2-alpha)' in out['error'] and h.NEW in out['error']
    assert _state(signed_box) == before


def test_the_same_version_again_is_allowed(signed_box):
    # a reinstall of the version that runs (a box whose files were damaged) is not a downgrade
    _sign_new(signed_box, signed_box.keys['key'], signed_box.keys['pub'])
    out, _, _ = signed_box.click(VERSION='1.0.1-alpha')
    assert out.get('success'), out


@pytest.mark.parametrize('running', ['dev', '10.5', 'unknown'])
def test_an_unreadable_running_version_still_needs_a_signed_tag(signed_box, running):
    """Security read low note 2: when the running VERSION is not a release version, the
    older-release guard cannot compare, but the signature check still decides. An unsigned
    tag is refused and changes nothing; a signed one installs (the box is not stranded)."""
    before = _state(signed_box)
    out, _, n = signed_box.click(VERSION=running)
    assert out['success'] is False and out['error'] == n['_RELEASE_SIG_FAIL_MSG']
    assert _state(signed_box) == before
    _sign_new(signed_box, signed_box.keys['key'], signed_box.keys['pub'])
    out, _, _ = signed_box.click(VERSION=running)
    assert out.get('success'), out
    assert signed_box.head_tag() == h.NEW


def test_the_check_runs_before_the_new_tree_is_read():
    """Order in _update_apply_run: the signature check comes before the pre-check of the tree."""
    src = h._lift(['_update_apply_run'], [])[0]
    assert src.index('_update_release_tag_check(') < src.index('_update_preflight_tree(')
    assert src.index('_update_release_tag_check(') < src.index("'checkout'")


def test_the_dev_channel_does_not_run_the_tag_check(tmp_path, monkeypatch):
    # dev follows origin/dev (no tag); the main-channel check must not block it
    b = h.Box(tmp_path / 'box')
    b.write_release('v1.0.1-alpha', app=h.APP_PY.format(v='1.0.1-alpha'),
                    req=f'pytest=={h._installed("pytest")}\n', branch='dev')
    b.settings['update_channel'] = 'dev'
    calls = []
    out, _, _ = b.click(_update_release_tag_check=lambda *a, **k: (calls.append(a), (False, 'x'))[1])
    assert calls == []
