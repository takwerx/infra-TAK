# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""One tested TAK Server build per line (5.7, 5.8, 5.9), not one for everybody (ops #2852).

Until now the signed tested file named one version. A 5.8 box compared as lower than 5.9 R43, so the page
said "behind" and the Guard Dog email told it to take a major upgrade as if it were a security fix, and
5.7 and 5.8 users never heard about their own security builds. Pins:

  * a file with an optional `lines` list gives a box the record of its own 5.x line;
  * a box on a line with no record is told nothing (never "behind" on another line's build);
  * a file with no `lines` (every file before this change) behaves exactly as before;
  * the top-level record stays the 5.9 record, so a box on an older infra-TAK reads the same file;
  * a bad `lines` list refuses the whole file; a `security` record says so on the page and in the mail.
"""
import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from modules import takserver_tested as tst  # noqa: E402

R59 = {'version': '5.9-RELEASE43', 'tested': '2026-12-29', 'installs': True, 'updates': True, 'security': True}
R58 = {'version': '5.8-RELEASE114', 'tested': '2026-12-29', 'installs': True, 'updates': True, 'security': True}
R57 = {'version': '5.7-RELEASE60', 'tested': '2026-12-29', 'installs': True, 'updates': True}


def _doc(lines=None, **over):
    d = {'schema': 1, 'kind': 'takserver-tested', 'serial': 5, 'expires': '2099-01-01', **R59}
    if lines is not None:
        d['lines'] = lines
    d.update(over)
    d = {k: v for k, v in d.items() if v is not None}
    return d


def _raw(d):
    return json.dumps(d).encode()


LINES = [R59, R58, R57]


# ── which record a box reads ─────────────────────────────────────────────────

@pytest.mark.parametrize('installed, want', [
    ('5.9-RELEASE39', '5.9-RELEASE43'),
    ('5.8-RELEASE105', '5.8-RELEASE114'),
    ('5.7-RELEASE43', '5.7-RELEASE60'),
])
def test_each_box_reads_the_record_of_its_own_line(installed, want):
    st = tst.page_state(installed, _doc(LINES))
    assert st['tested'] == want and st['state'] == 'behind'


def test_a_58_box_is_not_told_to_take_59_when_the_file_has_no_58_record():
    st = tst.page_state('5.8-RELEASE105', _doc([R59]))
    assert st['state'] == 'unknown' and st['tested'] == ''
    assert tst.pending_item('5.8-RELEASE105', _doc([R59]), 'how') is None


def test_a_file_with_no_lines_speaks_for_its_own_line_only():
    # one record, 5.9: a 5.9 box hears it, a 5.8 or 5.7 box is never pushed to another line
    assert tst.page_state('5.9-RELEASE39', _doc())['state'] == 'behind'
    for other in ('5.8-RELEASE105', '5.7-RELEASE43'):
        st = tst.page_state(other, _doc())
        assert st['state'] == 'unknown' and st['tested'] == ''
        assert tst.pending_item(other, _doc(), 'how') is None


def test_a_box_on_the_tested_build_or_newer_is_not_behind():
    assert tst.page_state('5.8-RELEASE114', _doc(LINES))['state'] == 'current'
    assert tst.page_state('5.8-RELEASE120', _doc(LINES))['state'] == 'newer'
    assert tst.pending_item('5.8-RELEASE114', _doc(LINES), 'how') is None
    assert tst.pending_item('5.8-RELEASE120', _doc(LINES), 'how') is None


def test_a_box_whose_version_cannot_be_read_gets_nothing_from_a_lines_file():
    assert tst.page_state('weird', _doc(LINES))['state'] == 'unknown'
    assert tst.pending_item('', _doc(LINES), 'how') is None


def test_a_line_not_listed_gets_nothing():
    assert tst.page_state('5.6-RELEASE9', _doc(LINES))['state'] == 'unknown'


# ── the mail and the page ────────────────────────────────────────────────────

def test_the_mail_names_the_build_of_the_box_line_and_says_security():
    item = tst.pending_item('5.8-RELEASE105', _doc(LINES), 'TAK Server page')
    assert item['target'] == '5.8-RELEASE114' and item['identity'] == '5.8-RELEASE114'
    assert 'security' in item['summary'] and '5.8-RELEASE114' in item['summary']
    assert item['installed'] == '5.8-RELEASE105'


def test_a_record_without_security_says_nothing_about_security():
    item = tst.pending_item('5.7-RELEASE43', _doc(LINES), 'how')
    assert item['summary'] == 'A new TAK Server release for 5.7 is out: 5.7-RELEASE60.'
    assert 'security' not in item['summary']


def test_the_mail_identity_differs_per_line_so_each_line_is_mailed_once():
    ids = {tst.pending_item(i, _doc(LINES), 'how')['identity']
           for i in ('5.9-RELEASE39', '5.8-RELEASE105', '5.7-RELEASE43')}
    assert ids == {'5.9-RELEASE43', '5.8-RELEASE114', '5.7-RELEASE60'}


def test_the_page_state_carries_the_security_flag():
    assert tst.page_state('5.8-RELEASE105', _doc(LINES))['security'] is True
    assert tst.page_state('5.7-RELEASE43', _doc(LINES))['security'] is False
    assert tst.page_state('5.9-RELEASE39', _doc())['security'] is True      # top-level carries it too
    assert tst.page_state('5.9-RELEASE39', None)['security'] is False


def test_the_page_says_security_only_when_the_record_does():
    page = (ROOT / 'templates' / 'takserver.html').read_text(encoding='utf-8')
    assert "{% if tak_tested.security %}The newer build fixes security problems. {% endif %}" in page


# ── the file shape ───────────────────────────────────────────────────────────

def test_a_file_with_lines_parses_and_an_old_file_still_parses():
    assert tst.parse(_raw(_doc(LINES)))['lines'] == LINES
    assert 'lines' not in tst.parse(_raw(_doc()))


def test_an_old_infra_tak_reading_the_new_file_sees_the_59_record():
    # the old parse() ignores keys it does not know: the top level is the 5.9 record
    d = tst.parse(_raw(_doc(LINES)))
    assert d['version'] == '5.9-RELEASE43' and d['installs'] is True


@pytest.mark.parametrize('lines', [
    'nope', {'a': 1}, [1], [{}],
    [dict(R58, version='5.8')], [dict(R58, version='main')],
    [dict(R58, installs=False)], [dict(R58, updates=None)],
    [dict(R58, tested='yesterday')], [dict(R58, security='yes')],
    [R58, dict(R58, version='5.8-RELEASE100')],                  # one line twice
    [dict(R57, version='5.%d-RELEASE1' % i) for i in range(20)],  # too many
])
def test_a_bad_lines_list_refuses_the_whole_file(lines):
    with pytest.raises(ValueError):
        tst.parse(_raw(_doc(lines)))


def test_an_empty_lines_list_is_allowed_and_the_top_level_still_serves_its_own_line():
    d = _doc([])
    assert tst.parse(_raw(d)) == d
    assert tst.page_state('5.9-RELEASE39', d)['state'] == 'behind'
    assert tst.page_state('5.8-RELEASE105', d)['state'] == 'unknown'
