"""infra-TAK #1408: Roll back puts the account files back too. Say so before the click, say how old
the saved copy is, and keep the current account files when a person asks for the Rollback."""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_meshrelay_ops973 import APP, M, _idx, _render_page, _text, _views, cbox  # noqa: E402,F401


@pytest.fixture
def saved(cbox, monkeypatch):
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    monkeypatch.setattr(M, 'job_state', lambda k: {'running': False})
    cbox.settings['meshrelay'] = {'tag': 'v4.15.0', 'arch': 'amd64', 'previous': 'v4.9.1'}
    return cbox


def _click_roll_back(monkeypatch, box):
    app, routes = _views(monkeypatch, box)
    with app.test_request_context():
        r = routes['meshrelay_rollback']()
    resp, code = r if isinstance(r, tuple) else (r, 200)
    return code, resp.get_json()


def _kept(cmds):
    return [e for e in cmds if e[:2] == ['cp', '-P'] and e[-1].startswith(M.INSTALL_DIR + '/before-rollback/')]


def test_roll_back_keeps_the_current_account_files_before_it_replaces_them(saved, monkeypatch):
    code, body = _click_roll_back(monkeypatch, saved)
    assert code == 200 and body['success'] is True, body
    cmds = saved.cmds()
    kept = _kept(cmds)
    assert [os.path.basename(e[-1]) for e in kept] == list(M.DATA_BACKUP_FILES)
    folder = os.path.dirname(kept[0][-1])
    assert ['chmod', '700', M.BEFORE_ROLLBACK] in cmds and ['chmod', '700', folder] in cmds
    stop = _idx(cmds, lambda e: e[:3] == ['systemctl', 'stop', M.UNIT])
    first_change = _idx(cmds, lambda e: e[:1] == ['cp'] and e[-1] == M.BIN_PATH)
    for e in kept:
        assert e[2] == f'{M.DATA_DIR}/{os.path.basename(e[-1])}'
        assert stop < cmds.index(e) < first_change
        assert ['chmod', '600', e[-1]] in cmds


def test_the_kept_files_are_not_where_the_next_update_deletes():
    assert not M.BEFORE_ROLLBACK.startswith(M.BACKUP_DIR + '/') and M.BEFORE_ROLLBACK != M.BACKUP_DIR


def test_the_rollback_after_a_failed_update_makes_no_second_copy(saved, monkeypatch):
    monkeypatch.setitem(saved.settings, 'meshrelay', {'tag': 'v4.9.1', 'arch': 'amd64'})
    monkeypatch.setattr(M, 'health', lambda ctx: (False, 'dashboard down'))
    res = M.update(saved.ctx(), plog=saved.logs.append)
    assert res['success'] is False and 'rolled back' in res['error']
    assert not _kept(saved.cmds())


def test_roll_back_changes_nothing_when_the_current_files_cannot_be_kept(saved, monkeypatch):
    saved.kinds = {f'{M.DATA_DIR}/users.json': 'symbolic link'}
    code, body = _click_roll_back(monkeypatch, saved)
    assert code == 500 and body == {'success': False, 'error': M.NOT_KEPT_REPLY}
    cmds = saved.cmds()
    assert not [e for e in cmds if e[-1] == M.BIN_PATH or e[0] == 'mv' or M.WEB_DIR in e]
    assert cmds[-1] == ['systemctl', 'start', M.UNIT]
    assert saved.settings['meshrelay']['tag'] == 'v4.15.0'


def test_saved_copy_says_the_version_the_time_and_the_age(monkeypatch, tmp_path):
    backup = tmp_path / 'backup'
    (backup / 'data').mkdir(parents=True)
    (backup / 'ptt-server').write_bytes(b'x')
    monkeypatch.setattr(M, 'BACKUP_DIR', str(backup))
    monkeypatch.setattr(M, 'DATA_BACKUP', str(backup / 'data'))
    monkeypatch.setattr(M, '_clock', __import__('time'))
    at = int(M._clock.time()) - 3 * 86400 - 60
    os.utime(backup / 'data', (at, at))
    got = M.saved_copy({'meshrelay': {'previous': 'v4.9.1'}})
    assert (got['epoch'], got['accounts'], got['tag'], got['age']) == (at, True, 'v4.9.1', '3 days old')
    assert got['utc'].endswith(' UTC')
    assert M.saved_copy({'meshrelay': {'previous': M.UNKNOWN_TAG}})['tag'] == ''
    os.rmdir(backup / 'data')
    assert M.saved_copy({})['accounts'] is False
    os.remove(backup / 'ptt-server')
    assert M.saved_copy({}) is None


SAVED = {'epoch': 1798000000, 'accounts': True, 'tag': 'v4.9.1', 'utc': '2026-12-22 12:26 UTC', 'age': '9 days old'}


def test_the_card_shows_the_age_of_the_saved_copy_and_the_button_asks_first():
    html = _render_page(meshrelay={'installed': True, 'running': True}, mr_saved=SAVED)
    assert ('Saved copy for Roll back: MeshRelay v4.9.1, 2026-12-22 12:26 UTC (9 days old). '
            'Roll back also puts the accounts back to that time.') in _text(html)
    assert 'onclick="rollBack()"' in html and "onclick=\"act('rollback')\"" not in html
    assert 'const MR_SAVED = {' in html and '"epoch": 1798000000' in html
    ask = html[html.index('async function rollBack()'):]
    ask = ask[:ask.index("act('rollback')")]
    assert 'confirm(' in ask
    for words in ('cannot sign in until you enroll them again', 'password changes',
                  '/opt/meshrelay/before-rollback'):
        assert words in ask, words


def test_with_no_saved_copy_the_card_has_no_age_line():
    html = _render_page(meshrelay={'installed': True, 'running': True}, mr_saved=None)
    assert 'Saved copy for Roll back' not in _text(html)
    assert 'const MR_SAVED = null;' in html


def test_the_page_route_passes_the_saved_copy_to_the_template():
    page = APP[APP.index("def meshrelay_page():"):]
    page = page[:page.index("\ntry:\n    import threading as _threading_sh")]
    assert 'mr_saved=mr.saved_copy(settings)' in page
