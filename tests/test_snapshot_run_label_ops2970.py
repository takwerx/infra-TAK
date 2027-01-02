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
"""Manual snapshot: the name follows the snapshot name rule (ops #2970).

1. "Take Snapshot Now" (POST /api/takserver/snapshot/run) uses the same name rule as
   restore, download and delete. A name or a source outside the rule gets 400 and starts
   nothing.
2. The button's own request still starts a snapshot, and a caller's own name inside the
   rule is still used.
3. _tak_snapshot applies the rule itself, as _tak_rollback does.
4. Every name the console makes itself (pre-upgrade, pre-rollback, pre-repair, pre-58,
   scheduled, manual, stack) is inside the rule.

The route and the helpers run for real (Flask test client); only the console's other
helpers are stubbed. The pieces of the console come from the shared loader (tests/app_ns.py,
ops #2816): a new helper call in them needs no change here.
"""

import ast
import datetime as _dt
import os
import pathlib
import re
import sys
import time

import pytest

flask = pytest.importorskip('flask')

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import app_ns  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
STAMP = '%Y%m%d-%H%M%S'


def _func(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    return None


def _from_console(*names, **stubs):
    """A namespace with these console names, from the shared loader. A stub always wins."""
    try:
        return app_ns.load(*names, **stubs)
    except (KeyError, NameError) as exc:
        raise AssertionError(f'{names}: one was renamed or removed ({exc})')


def _regex(name):
    """The compiled value of a module-level `NAME = re.compile(...)` line of the console."""
    return _from_console(name, re=re)[name]


class _NoCommand:
    """subprocess stand-in: no test here may reach a real command."""

    def __getattr__(self, name):
        raise AssertionError(f'subprocess.{name} was reached')


class _InlineThread:
    """threading.Thread stand-in: start() runs the target at once."""
    started = 0

    def __init__(self, target=None, daemon=None):
        self._target = target

    def start(self):
        type(self).started += 1
        self._target()


class _Harness:
    def __init__(self, tmp_path, snapshots=None):
        self.snapshots = snapshots or (tmp_path / 'snapshots')
        if not self.snapshots.exists():
            self.snapshots.mkdir()
        self.outside = tmp_path / 'outside'
        self.outside.mkdir()
        self.taken, self.mkdirs, self.priv, self.saved = [], [], [], []
        self.settings = {'tak_snapshots': []}
        thread = type('_Thread', (_InlineThread,), {'started': 0})
        self.thread = thread

        def _tak_snapshot(label, plog=None):
            self.taken.append(label)
            self.settings['tak_snapshots'].insert(0, {'label': label, 'source': 'manual'})
            return True, {'label': label}

        def _makedirs_priv(path):
            self.mkdirs.append(path)
            raise RuntimeError('stop here: the test needs only the folder name')

        def _sudo_wrap(cmd):
            self.priv.append(list(cmd))
            return ['true']

        self.stubs = {
            'os': os, 're': re, 'jsonify': flask.jsonify, 'request': flask.request,
            'datetime': _dt.datetime, 'subprocess': _NoCommand(),
            'threading': type('threading', (), {'Thread': thread}),
            'SNAPSHOT_DIR': str(self.snapshots),
            '_snapshot_status': {}, '_snapshot_log': ['earlier line'],
            'load_settings': lambda: self.settings,
            'save_settings': lambda s: self.saved.append([dict(x) for x in s['tak_snapshots']]),
            '_makedirs_priv': _makedirs_priv, '_sudo_wrap': _sudo_wrap,
        }
        # The route, the name rule and its pattern are the console's own; _tak_snapshot is a stand-in.
        self.ns = _from_console('_validate_snapshot_label', 'takserver_snapshot_run_api',
                                '_SNAPSHOT_LABEL_RE', _tak_snapshot=_tak_snapshot, **self.stubs)
        app = flask.Flask('ops2970')
        app.add_url_rule('/api/takserver/snapshot/run',
                         view_func=self.ns['takserver_snapshot_run_api'], methods=['POST'])
        self.client = app.test_client()

    def run(self, **body):
        return self.client.post('/api/takserver/snapshot/run', json=body)

    def helper(self, label):
        """The real _tak_snapshot, up to the point where it makes the snapshot folder."""
        ns = _from_console('_tak_snapshot', '_validate_snapshot_label', '_SNAPSHOT_LABEL_RE', **self.stubs)
        return ns['_tak_snapshot'](label, plog=lambda m: None)

    def nothing_started(self):
        return (self.taken == [] and self.thread.started == 0 and self.saved == []
                and self.ns['_snapshot_status'] == {}
                and self.ns['_snapshot_log'] == ['earlier line']
                and list(self.outside.iterdir()) == []
                and list(self.snapshots.iterdir()) == self._before)

    def remember(self):
        self._before = list(self.snapshots.iterdir())
        return self


OUTSIDE_THE_RULE = [
    '{outside}/snap', '../outside/snap', '..', '.', 'a/b', 'a\\b', 'two words',
    'semi;colon', 'new\nline', 'tab\tname', '$(name)', 'name*',
]
NOT_TEXT = [['list'], {'a': 'dict'}, 7, True]


# ── 1. the route: a name or source outside the rule gets 400 and starts nothing ──────────────

@pytest.mark.parametrize('label', OUTSIDE_THE_RULE)
def test_a_name_outside_the_rule_gets_400_and_starts_nothing(tmp_path, label):
    h = _Harness(tmp_path).remember()
    label = label.format(outside=h.outside)
    r = h.run(source='manual', label=label)
    assert r.status_code == 400, (r.status_code, r.get_json())
    body = r.get_json()
    assert body['ok'] is False and body['error']
    assert h.nothing_started()


@pytest.mark.parametrize('label', NOT_TEXT)
def test_a_name_that_is_not_text_gets_400_and_starts_nothing(tmp_path, label):
    h = _Harness(tmp_path).remember()
    r = h.run(label=label)
    assert r.status_code == 400, (r.status_code, r.get_json())
    assert r.get_json()['ok'] is False
    assert h.nothing_started()


@pytest.mark.parametrize('source', [s for s in OUTSIDE_THE_RULE if s not in ('.', '..')] + NOT_TEXT)
def test_a_source_outside_the_rule_gets_400_with_or_without_a_name(tmp_path, source):
    h = _Harness(tmp_path).remember()
    if isinstance(source, str):
        source = source.format(outside=h.outside)
    for body in ({'source': source}, {'source': source, 'label': 'good-name'}):
        r = h.run(**body)
        assert r.status_code == 400, (body, r.status_code, r.get_json())
        assert r.get_json()['ok'] is False
    assert h.nothing_started()


def test_a_name_that_is_a_link_to_another_folder_gets_400(tmp_path):
    h = _Harness(tmp_path)
    (h.snapshots / 'linked').symlink_to(h.outside, target_is_directory=True)
    h.remember()
    r = h.run(label='linked')
    assert r.status_code == 400, (r.status_code, r.get_json())
    assert h.nothing_started()


def test_a_running_snapshot_still_answers_409_first(tmp_path):
    h = _Harness(tmp_path).remember()
    h.ns['_snapshot_status'] = {'running': True}
    assert h.run(source='manual').status_code == 409
    assert h.run(label='../x').status_code == 409
    assert h.taken == [] and h.thread.started == 0


# ── 2. the button's request and a caller's own good name still work ──────────────────────────

def test_the_take_snapshot_now_button_request_still_starts_a_snapshot(tmp_path):
    h = _Harness(tmp_path)
    r = h.run(source='manual')                       # templates/takserver.html takeSnapshot()
    assert r.status_code == 200, (r.status_code, r.get_json())
    body = r.get_json()
    assert body['ok'] is True and re.fullmatch(r'manual-\d{8}-\d{6}', body['label']), body
    assert h.taken == [body['label']] and h.thread.started == 1
    assert h.ns['_snapshot_status'] == {'running': False, 'complete': True, 'error': False}
    assert h.saved and h.saved[-1][0] == {'label': body['label'], 'source': 'manual'}


def test_the_button_request_is_what_the_page_sends():
    page = (REPO / 'templates' / 'takserver.html').read_text(encoding='utf-8')
    assert "fetch('/api/takserver/snapshot/run'" in page
    assert "body:JSON.stringify({source:'manual'})" in page


def test_a_request_with_no_source_and_no_name_is_a_manual_snapshot(tmp_path):
    h = _Harness(tmp_path)
    for body in ({}, {'source': None}, {'source': ''}, {'label': ''}, {'label': None}):
        h.ns['_snapshot_status'] = {}
        r = h.run(**body)
        assert r.status_code == 200, (body, r.status_code, r.get_json())
        assert re.fullmatch(r'manual-\d{8}-\d{6}', r.get_json()['label']), (body, r.get_json())


@pytest.mark.parametrize('label', ['before-cert-change', 'Site_A.2026-12-29', 'v1', '-leading-dash',
                                   'x' * 120])
def test_a_callers_own_name_inside_the_rule_is_used_as_it_is(tmp_path, label):
    h = _Harness(tmp_path)
    r = h.run(source='api-script', label=label)
    assert r.status_code == 200, (r.status_code, r.get_json())
    assert r.get_json() == {'ok': True, 'label': label}
    assert h.taken == [label]
    assert h.saved[-1][0] == {'label': label, 'source': 'api-script'}


def test_the_snapshot_folder_may_be_a_link_to_another_disk(tmp_path):
    real = tmp_path / 'big-disk' / 'snapshots'
    real.mkdir(parents=True)
    link = tmp_path / 'snapshots'
    link.symlink_to(real, target_is_directory=True)
    h = _Harness(tmp_path, snapshots=link)
    r = h.run(source='manual')
    assert r.status_code == 200, (r.status_code, r.get_json())
    assert h.taken == [r.get_json()['label']]
    ok, msg = h.helper('pre-upgrade-20261229-120000')
    assert h.mkdirs == [str(link / 'pre-upgrade-20261229-120000')], (h.mkdirs, msg)


# ── 3. _tak_snapshot applies the rule itself ─────────────────────────────────────────────────

@pytest.mark.parametrize('label', OUTSIDE_THE_RULE + NOT_TEXT + ['', None])
def test_the_helper_refuses_a_name_outside_the_rule_before_it_makes_a_folder(tmp_path, label):
    h = _Harness(tmp_path).remember()
    if isinstance(label, str):
        label = label.format(outside=h.outside)
    ok, msg = h.helper(label)
    assert ok is False and msg.startswith('Invalid snapshot label'), (ok, msg)
    assert h.mkdirs == [] and h.priv == []
    assert h.nothing_started()


def test_the_helper_makes_the_folder_for_a_name_inside_the_rule(tmp_path):
    h = _Harness(tmp_path)
    ok, msg = h.helper('manual-20261229-120000')
    assert h.mkdirs == [str(h.snapshots / 'manual-20261229-120000')], (h.mkdirs, msg)
    assert ok is False and msg.startswith('Could not create snapshot dir')   # the stub stopped it


def test_the_helper_checks_the_name_before_any_other_step():
    src = _func('_tak_snapshot')
    check = src.index('_validate_snapshot_label(label)')
    for later in ('os.path.join(SNAPSHOT_DIR, label)', '_makedirs_priv(', '_sudo_wrap(', 'subprocess.'):
        assert check < src.index(later), later


def test_the_route_checks_the_name_before_the_status_changes():
    src = _func('takserver_snapshot_run_api')
    check = src.index('_validate_snapshot_label(label)')
    assert check < src.index("_snapshot_status = {'running': True")
    assert check < src.index('threading.Thread(')


# ── 4. every name the console makes itself is inside the rule ────────────────────────────────

def _own_names():
    now, utc = _dt.datetime.now(), _dt.datetime.utcnow()
    return {
        'pre-upgrade': f"pre-upgrade-{utc.strftime(STAMP)}",
        'pre-rollback': 'pre-rollback-' + utc.strftime(STAMP),
        'pre-repair': f"pre-repair-{utc.strftime(STAMP)}",
        'pre-58': 'pre-58-%s' % time.strftime(STAMP),
        'scheduled': f"scheduled-{now.strftime(STAMP)}",
        'manual': f"manual-{utc.strftime(STAMP)}",
        'stack': 'stack-' + utc.strftime(STAMP),
    }


@pytest.mark.parametrize('kind', sorted(_own_names()))
def test_each_name_the_console_makes_is_inside_the_rule(tmp_path, kind):
    h = _Harness(tmp_path)
    label = _own_names()[kind]
    assert h.ns['_validate_snapshot_label'](label) == (True, label)
    h.helper(label)
    assert h.mkdirs == [str(h.snapshots / label)]


def test_the_name_prefixes_in_this_test_are_the_ones_the_console_uses():
    """A new prefix in app.py must be added to _own_names() above."""
    calls = [node for node in ast.walk(TREE)
             if isinstance(node, ast.Call) and getattr(node.func, 'id', None) == '_tak_snapshot']
    assert len(calls) >= 9, len(calls)
    for kind in ('pre-upgrade-', 'pre-rollback-', 'pre-repair-', 'pre-58-', 'scheduled-', 'stack-'):
        assert re.search(r"""['"]%s""" % re.escape(kind), APP), kind
    for call in calls:                       # each call passes a name variable set just before it
        assert call.args and isinstance(call.args[0], ast.Name), ast.get_source_segment(APP, call)


def test_every_full_stack_backup_name_is_inside_the_rule(tmp_path):
    h = _Harness(tmp_path)
    stack_re = _regex('_STACK_BACKUP_LABEL_RE')
    for label in ('stack-20261229-120000', 'a', 'A.b_c-1', 'x' * 96, '9-lives'):
        assert stack_re.fullmatch(label), label
        assert h.ns['_validate_snapshot_label'](label) == (True, label)
    # The stack rule is the narrower one: what it refuses never reaches the snapshot helper.
    for label in ('', '-dash-first', '.dot-first', 'a/b', 'x' * 97):
        assert not stack_re.fullmatch(label), label
