# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Michael Leckliter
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
"""An ATLAS install or update must not refuse because its version lookup was old (ops #2407).

The case: a fresh ATLAS Deploy refused with "v2.44.0 is 965bc2d9121f but the
main branch is at 773d93b55a95 - refusing to install a tag that is not the main
release". `VERSION` is read through the GitHub API; that answer was a saved copy
from before ATLAS 2.45.0 and 2.45.1 reached `main`. The branch tip, read with
git, was right.

Two defects, one test group each:
  1. `_latest_version(use_cache=False)` returned its own cached number when
     GitHub failed, so a forced lookup could still answer with an old release.
  2. Install and update trusted that number over the branch tip. When the tag
     does not sit on the tip, the tag that does sit there is used instead (it
     is still signature-checked and commit-checked), and a moved tag still
     refuses.
"""

import fnmatch
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import modules.atlas as atlas  # noqa: E402
from modules import atlas_instances as ai  # noqa: E402

OLD = '965bc2d9121f' + '0' * 28       # ATLAS 2.44.0
NEW = '773d93b55a95' + '0' * 28       # ATLAS 2.45.1, the tip of main
MID = 'a31b36a0000f' + '0' * 28       # ATLAS 2.45.0


@pytest.fixture(autouse=True)
def clean_cache():
    atlas._latest_cache.clear()
    yield
    atlas._latest_cache.clear()


def mirror_table(monkeypatch, table):
    """`git ls-remote` against a stated table; a pattern with `*` matches like git's."""
    asked = []

    def fake(refs):
        asked.append(list(refs))
        return {ref: sha for ref, sha in table.items()
                if any(fnmatch.fnmatchcase(ref, pattern) for pattern in refs)}

    monkeypatch.setattr(atlas, '_ls_remote', fake)
    return asked


MAIN_AT_2_45_1 = {
    'refs/heads/main': NEW,
    'refs/tags/v2.44.0': OLD,
    'refs/tags/v2.45.0': MID,
    'refs/tags/v2.45.1': NEW,
}


# --------------------------------------------------------------------------- #
# 1. A forced lookup never answers from the cache
# --------------------------------------------------------------------------- #


class _Down:
    def __call__(self, *a, **k):
        raise OSError('HTTP Error 403: rate limit exceeded')


def _warm(version='2.44.0', age=60):
    atlas._latest_cache['main'] = {'value': version, 'at': atlas.time.time() - age}


def test_a_forced_lookup_that_fails_is_unknown_not_the_cached_number(monkeypatch):
    """PROOF: red on base (returned '2.44.0'), green with the fix."""
    import urllib.request
    _warm()
    monkeypatch.setattr(urllib.request, 'urlopen', _Down())

    assert atlas._latest_version(use_cache=False, channel='main') is None


def test_a_forced_lookup_with_an_unreadable_answer_is_unknown(monkeypatch):
    import io
    import urllib.request
    _warm()
    monkeypatch.setattr(urllib.request, 'urlopen',
                        lambda *a, **k: io.BytesIO(b'<html>not a version</html>'))

    assert atlas._latest_version(use_cache=False, channel='main') is None


def test_the_badge_may_still_show_the_last_number_it_saw(monkeypatch):
    """Only the page's lookup (use_cache=True) keeps the old behaviour."""
    import urllib.request
    _warm(age=atlas._LATEST_TTL + 10)       # too old to be served, so it asks, fails, falls back
    monkeypatch.setattr(urllib.request, 'urlopen', _Down())

    assert atlas._latest_version(use_cache=True, channel='main') == '2.44.0'


def test_a_forced_lookup_that_works_replaces_the_cache(monkeypatch):
    import io
    import urllib.request
    _warm()
    monkeypatch.setattr(urllib.request, 'urlopen', lambda *a, **k: io.BytesIO(b'2.45.1\n'))

    assert atlas._latest_version(use_cache=False, channel='main') == '2.45.1'
    assert atlas._latest_cache['main']['value'] == '2.45.1'


# --------------------------------------------------------------------------- #
# 2. Install and update: the branch tip decides when the lookup is old
# --------------------------------------------------------------------------- #


def _install(monkeypatch, offered):
    monkeypatch.setattr(atlas, '_latest_version', lambda use_cache=False, channel=None: offered)
    monkeypatch.setattr(atlas, '_channel_of', lambda _c: 'main')
    lines = []
    return atlas._resolve_install_target({}, lines.append), lines


def test_an_install_whose_lookup_is_old_takes_the_release_on_the_branch_tip(monkeypatch):
    """PROOF: red on base (RuntimeError "refusing to install a tag that is not the main release")."""
    mirror_table(monkeypatch, MAIN_AT_2_45_1)

    (tag, commit), lines = _install(monkeypatch, '2.44.0')

    assert (tag, commit) == ('v2.45.1', NEW)
    assert any('v2.44.0' in l and 'out of date' in l for l in lines), lines


def test_an_install_with_a_good_lookup_asks_git_once_and_says_nothing_odd(monkeypatch):
    asked = mirror_table(monkeypatch, MAIN_AT_2_45_1)

    (tag, commit), lines = _install(monkeypatch, '2.45.1')

    assert (tag, commit) == ('v2.45.1', NEW)
    assert len(asked) == 1
    assert not any('out of date' in l for l in lines)


def test_a_tag_moved_off_the_tip_with_no_other_tag_there_is_still_refused(monkeypatch):
    """The tip carries no version tag: nothing to take, so the refusal stands."""
    mirror_table(monkeypatch, {'refs/heads/main': NEW, 'refs/tags/v2.44.0': OLD})

    with pytest.raises(RuntimeError, match='not the main release'):
        _install(monkeypatch, '2.44.0')


def test_a_tag_that_names_the_tip_but_was_asked_for_is_not_swapped(monkeypatch):
    """Asked for v2.45.1 and it is not the tip: no other tag may stand in for it silently."""
    mirror_table(monkeypatch, {'refs/heads/main': NEW, 'refs/tags/v2.45.1': OLD,
                               'refs/tags/v2.45.0': MID})

    with pytest.raises(RuntimeError, match='not the main release'):
        _install(monkeypatch, '2.45.1')


def test_when_two_tags_sit_on_the_tip_the_higher_version_is_taken(monkeypatch):
    mirror_table(monkeypatch, {'refs/heads/main': NEW, 'refs/tags/v2.45.1': NEW,
                               'refs/tags/v2.45.2': NEW, 'refs/tags/v2.44.0': OLD})

    (tag, _commit), _ = _install(monkeypatch, '2.44.0')

    assert tag == 'v2.45.2'


def test_an_annotated_tag_is_matched_by_the_commit_it_points_at(monkeypatch):
    tag_object = 'f' * 40
    mirror_table(monkeypatch, {'refs/heads/main': NEW, 'refs/tags/v2.45.1': tag_object,
                               'refs/tags/v2.45.1^{}': NEW, 'refs/tags/v2.44.0': OLD})

    (tag, commit), _ = _install(monkeypatch, '2.44.0')

    assert (tag, commit) == ('v2.45.1', NEW)


def test_an_unlistable_mirror_keeps_the_original_refusal(monkeypatch):
    calls = {'n': 0}

    def fake(refs):
        calls['n'] += 1
        if calls['n'] == 1:
            return {'refs/heads/main': NEW, 'refs/tags/v2.44.0': OLD}
        raise RuntimeError('git ls-remote failed: Could not resolve host')

    monkeypatch.setattr(atlas, '_ls_remote', fake)

    with pytest.raises(RuntimeError, match='not the main release'):
        _install(monkeypatch, '2.44.0')


# --- the update path ------------------------------------------------------- #


class Stop(Exception):
    pass


@pytest.fixture
def update_box(monkeypatch, tmp_path):
    """An ATLAS on 2.43.0 whose lookup says 2.44.0 while `main` is at 2.45.1."""
    base = str(tmp_path).replace(chr(92), '/')
    dep = tmp_path / 'atlas' / 'default'
    (dep / '.git').mkdir(parents=True)
    seen = {'fetched': None}

    monkeypatch.setattr(atlas, 'install_base', lambda c=None: base)
    monkeypatch.setattr(atlas, '_channel_of', lambda _c: 'main')
    monkeypatch.setattr(atlas, 'deployment_identity', lambda c, i, s: {
        'name': 'atlas', 'dir': str(dep).replace(chr(92), '/'), 'settings_prefix': 'atlas_',
        'compose_project': 'takmdm'})
    monkeypatch.setattr(atlas, '_latest_version', lambda use_cache=False, channel=None: '2.44.0')
    monkeypatch.setattr(atlas, '_installed_version', lambda _c, _i=None: '2.43.0')
    monkeypatch.setattr(atlas, '_db_container', lambda project: 'dbc1')
    monkeypatch.setattr(atlas, '_module_head', lambda c, d: None)
    monkeypatch.setattr(atlas, '_running_version', lambda c=None, i=None: None)
    monkeypatch.setattr(atlas, '_run_pg_dump', lambda cid: (
        0, b'--\n-- PostgreSQL database dump\n--\n' + b'CREATE TABLE d (id int);\n' * 20
        + b'--\n-- PostgreSQL database dump complete\n--\n', ''))
    monkeypatch.setattr(atlas, '_compose', lambda *a, **k: None)

    def fetch_argv(dirpath, tag):
        seen['fetched'] = tag
        return ['true']

    def stop(*_a, **_k):
        raise Stop()

    monkeypatch.setattr(atlas, '_fetch_tag_argv', fetch_argv)
    monkeypatch.setattr(atlas.subprocess, 'run', lambda *a, **k: type(
        'R', (), {'returncode': 0, 'stdout': '', 'stderr': ''})())
    monkeypatch.setattr(atlas, '_verify_release', stop)
    store = {'s': {}}
    ctx = {'load_settings': lambda: dict(store['s']),
           'save_settings': lambda s: store.__setitem__('s', dict(s))}
    return {'ctx': ctx, 'seen': seen}


def _run_update(box):
    slot = atlas._update_slot(None)
    slot.clear()
    try:
        atlas._run_update(box['ctx'], None)
    except Stop:
        pass
    return slot


def test_an_update_whose_lookup_is_old_fetches_the_release_on_the_branch_tip(
        monkeypatch, update_box):
    """PROOF: red on base (the update stopped with "not the main release" and fetched nothing)."""
    mirror_table(monkeypatch, MAIN_AT_2_45_1)

    slot = _run_update(update_box)

    assert update_box['seen']['fetched'] == 'v2.45.1', slot.get('log')
    assert any('out of date' in l for l in slot['log'])


def test_an_update_never_takes_a_tip_release_that_is_not_newer_than_the_install(
        monkeypatch, update_box):
    monkeypatch.setattr(atlas, '_installed_version', lambda _c, _i=None: '2.45.1')
    mirror_table(monkeypatch, {'refs/heads/main': NEW, 'refs/tags/v2.45.1': NEW,
                               'refs/tags/v2.44.0': OLD})
    monkeypatch.setattr(atlas, '_latest_version', lambda use_cache=False, channel=None: '2.45.2')

    slot = _run_update(update_box)

    assert update_box['seen']['fetched'] is None
    assert slot['error'] is True


def test_an_update_with_a_moved_tag_is_still_refused(monkeypatch, update_box):
    mirror_table(monkeypatch, {'refs/heads/main': NEW, 'refs/tags/v2.44.0': OLD})

    slot = _run_update(update_box)

    assert update_box['seen']['fetched'] is None
    assert slot['error'] is True
    assert any('not the main release' in l for l in slot['log']), slot['log']
