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
"""A per-deployment switch for the database backup before Update (ops #1825, infra-TAK #950).

⚠️ **What it promises.** Backup stays ON unless an operator turned it off for that deployment.
A record with no key (every record written before the switch) is ON. Off skips the dump on
Update, on Deploy over a built deployment and in Update all, says so in the log, and changes
nothing else. A failed dump with the switch ON still stops the update (ops #864).

⚠️ **Driven, not grepped.** `_run_update`, `deploy` and `_run_update_all` run for real, as in
`test_atlas_dump_keep_ops1340.py`; the first step after the backup is replaced by a recorder that
stops the run. The route views are driven through the registered table.
"""

import os
import pathlib
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import modules.atlas as atlas  # noqa: E402
from modules import atlas_backup as ab  # noqa: E402
from modules import atlas_instances as ai  # noqa: E402

PLAIN = ai.make(None, ai.MODE_FIXED, 100, 8760)
CORONA = ai.make('corona', ai.MODE_DYNAMIC, 50, 8761)
DUMP = (b'--\n-- PostgreSQL database dump\n--\n' + b'CREATE TABLE devices (id int);\n' * 20 +
        b'--\n-- PostgreSQL database dump complete\n--\n')


class Stop(Exception):
    """Stands in for the first step after the backup."""


def off(inst):
    return dict(inst, **{ab.OFF_KEY: True})


@pytest.fixture
def box(monkeypatch, tmp_path):
    """A built deployment on 1.138.0 with a database that can be dumped."""
    base = str(tmp_path).replace(chr(92), '/')
    dep = tmp_path / 'atlas' / 'default'
    (dep / '.git').mkdir(parents=True)
    events = []
    st = {'dump_rc': 0, 'settings': {ai.INSTANCES_KEY: [dict(PLAIN), dict(CORONA)],
                                     'atlas_enabled': True}}

    monkeypatch.setattr(atlas, 'install_base', lambda c=None: base)
    monkeypatch.setattr(atlas, '_channel_of', lambda _c: 'main')
    monkeypatch.setattr(atlas, 'deployment_identity', lambda c, i, s: {
        'name': 'atlas', 'dir': str(dep).replace(chr(92), '/'), 'settings_prefix': 'atlas_',
        'compose_project': 'takmdm', 'app_port': 8760})
    monkeypatch.setattr(atlas, '_latest_version', lambda use_cache=False, channel=None: '2.1.2')
    monkeypatch.setattr(atlas, '_installed_version', lambda _c, _i=None: '1.138.0')
    monkeypatch.setattr(atlas, '_running_version', lambda c=None, i=None: None)
    monkeypatch.setattr(atlas, '_db_container', lambda project: 'dbc1')
    monkeypatch.setattr(atlas, '_module_head', lambda c, d: 'aaaa1111')
    monkeypatch.setattr(atlas, '_compose', lambda *a, **k: events.append(('compose', a[1:])))

    def fake_dump(cid):
        events.append(('dump', cid))
        if st['dump_rc']:
            return st['dump_rc'], b'', 'pg_dump: error: out of space'
        return 0, DUMP, ''

    def first_step(*_a, **_k):
        events.append(('first-step-after-backup',))
        raise Stop()

    monkeypatch.setattr(atlas, '_run_pg_dump', fake_dump)
    monkeypatch.setattr(atlas, '_ls_remote', first_step)
    ctx = {'load_settings': lambda: dict(st['settings']),
           'save_settings': lambda s: st['settings'].update(s)}
    return {'ctx': ctx, 'events': events, 'st': st, 'base': base}


def dumps(box):
    return [e for e in box['events'] if e[0] == 'dump']


def run_update(box, inst):
    slot = atlas._update_slot(inst)
    slot.clear()
    atlas._run_update(box['ctx'], inst)
    return slot, chr(10).join(slot['log'])


# --------------------------------------------------------------------------- #
# The setting itself
# --------------------------------------------------------------------------- #


def test_the_backup_is_on_unless_somebody_turned_it_off():
    assert ab.enabled(PLAIN) is True
    assert ab.enabled(None) is True               # the plain deployment before it has a record
    assert ab.enabled({}) is True
    assert ab.enabled({'slug': 'x', ab.OFF_KEY: False}) is True
    assert ab.enabled(off(PLAIN)) is False


def test_the_row_carries_the_answer_and_declares_the_field(box):
    on = atlas.instance_status(box['ctx'], PLAIN)
    gone = atlas.instance_status(box['ctx'], off(PLAIN))
    assert on['backup_enabled'] is True and gone['backup_enabled'] is False
    assert 'backup_enabled' in atlas.INSTANCE_FIELDS


# --------------------------------------------------------------------------- #
# Update
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize('inst', [PLAIN, {'slug': None}, None])
def test_update_with_no_key_still_takes_the_backup(box, inst):
    """⚠️ **The risk that matters most.** Every deployment recorded before this switch has no key.
    It must read as ON, or a console update would silently drop every box's restore point."""
    slot, log = run_update(box, inst)

    assert [e[0] for e in box['events']][:2] == ['dump', 'first-step-after-backup'], box['events']
    assert 'Database backed up' in log, log
    assert 'Backup skipped' not in log, log


def test_update_with_the_switch_off_takes_no_backup_and_goes_on(box):
    slot, log = run_update(box, off(PLAIN))

    kinds = [e[0] for e in box['events']]
    assert dumps(box) == [], box['events']
    assert kinds == ['first-step-after-backup'], kinds     # the update went on to its next step
    assert 'Backup skipped by choice' in log, log
    assert 'no restore point' in log, log
    assert ab.list_backups(os.path.join(box['base'], ab.BACKUP_DIRNAME, 'atlas')) == []


def test_update_with_the_switch_off_does_not_start_the_database_for_a_dump(box, monkeypatch):
    monkeypatch.setattr(atlas, '_db_container', lambda project: '')   # database not running

    run_update(box, off(PLAIN))

    assert [e for e in box['events'] if e[0] == 'compose'] == [], box['events']


def test_update_with_the_switch_on_and_a_failing_dump_still_stops_the_update(box):
    box['st']['dump_rc'] = 1

    slot, log = run_update(box, PLAIN)

    assert 'first-step-after-backup' not in [e[0] for e in box['events']], box['events']
    assert slot['error'] is True and 'nothing was changed' in log, log


def test_update_with_the_switch_off_and_a_failing_dump_is_not_stopped(box):
    """Off means off: a database that cannot be dumped does not hold the update back."""
    box['st']['dump_rc'] = 1

    run_update(box, off(PLAIN))

    assert dumps(box) == []
    assert 'first-step-after-backup' in [e[0] for e in box['events']]


def test_turning_it_off_leaves_the_dumps_already_on_disk(box):
    run_update(box, PLAIN)
    folder = os.path.join(box['base'], ab.BACKUP_DIRNAME, 'atlas')
    before = [b['path'] for b in ab.list_backups(folder)]
    assert len(before) == 1

    box['events'].clear()
    run_update(box, off(PLAIN))

    assert [b['path'] for b in ab.list_backups(folder)] == before


# --------------------------------------------------------------------------- #
# Deploy over a built deployment
# --------------------------------------------------------------------------- #


@pytest.fixture
def redeploy(box, monkeypatch):
    events = box['events']
    monkeypatch.setattr(atlas, '_plog', lambda m: events.append(('log', m)))
    monkeypatch.setattr(atlas, 'instance_is_stranded', lambda c, i: False)
    monkeypatch.setattr(atlas, 'instance_is_built', lambda c, i, p=None: True)
    monkeypatch.setattr(atlas, '_resolve_install_target',
                        lambda c, plog: ('v2.1.2', 'e580fa6618fc9dbfe2b782f7ca9ff980fd813f2b'))
    monkeypatch.setattr(atlas, '_is_pin_fallback', lambda t, e: False)
    box['st']['settings']['atlas_commit_sha'] = 'aaaa1111'

    def git(*args, **kwargs):
        events.append(('git', args))
        raise Stop()

    ctx = dict(box['ctx'])
    ctx['_docker_probe'] = lambda: (0, 'Docker version 27')
    ctx['_module_git'] = git

    def go(record):
        # `deploy` reads the deployment's record by the slug it is asked for, as the route does.
        monkeypatch.setattr(atlas, 'load_instances', lambda c: [record])
        job = {}
        atlas.deploy(ctx, job, {'slug': None})
        return job, chr(10).join(str(e[1]) for e in events if e[0] == 'log')

    return go


def test_deploy_over_a_built_deployment_with_no_key_still_dumps(box, redeploy):
    job, log = redeploy({'slug': None})

    assert [e[0] for e in box['events'] if e[0] in ('dump', 'git')] == ['dump', 'git']
    assert 'Database backed up' in log, log


def test_deploy_over_a_built_deployment_with_the_switch_off_does_not_dump(box, redeploy):
    job, log = redeploy(off({'slug': None}))

    assert [e[0] for e in box['events'] if e[0] in ('dump', 'git')] == ['git'], box['events']
    assert 'Backup skipped by choice' in log, log


# --------------------------------------------------------------------------- #
# Update all: each deployment follows its own switch
# --------------------------------------------------------------------------- #


def test_update_all_follows_each_deployments_own_switch(box, monkeypatch):
    found = [off(PLAIN), dict(CORONA)]
    monkeypatch.setattr(atlas, 'load_instances', lambda c: found)
    monkeypatch.setattr(atlas, 'compose_projects_present', lambda c=None: {'takmdm'})
    monkeypatch.setattr(atlas, 'instance_is_built', lambda c, i, p=None: True)
    monkeypatch.setattr(atlas, '_reconcile_access', lambda *a, **k: None)
    seen = []

    def update(ctx, i=None):
        seen.append((i.get('slug'), ab.enabled(i)))
        try:
            atlas._run_update(ctx, i)
        except Stop:
            pass

    monkeypatch.setattr(atlas, '_run_update_recorded', update)
    box['events'].clear()

    atlas._run_update_all(box['ctx'])

    assert seen == [(None, False), ('corona', True)], seen
    # the first deployment (off) made no dump; the second (on) made one
    assert len(dumps(box)) == 1, box['events']


# --------------------------------------------------------------------------- #
# The route
# --------------------------------------------------------------------------- #


class _Flask:
    def __init__(self, body=None):
        self.body = body

    def __enter__(self):
        module = types.ModuleType('flask')
        module.jsonify = lambda payload: payload
        module.request = types.SimpleNamespace(
            get_json=lambda silent=False: self.body, args={}, form={})
        self._saved = sys.modules.get('flask')
        sys.modules['flask'] = module
        return self

    def __exit__(self, *a):
        if self._saved is None:
            sys.modules.pop('flask', None)
        else:
            sys.modules['flask'] = self._saved
        return False


def call(ctx, slug, body):
    captured = {}
    original = atlas.register_module
    with _Flask(body):
        try:
            atlas.register_module = lambda spec: captured.update(spec)
            atlas.register(ctx)
        finally:
            atlas.register_module = original
        view = next(r['view'] for r in captured['extra_routes']
                    if r['url'].endswith('/instances/<slug>/backup') and r['methods'] == ['POST'])
        out = view(slug)
    return out if isinstance(out, tuple) else (out, 200)


def stored(box):
    return {(i.get('slug') or None): ab.enabled(i)
            for i in box['st']['settings'][ai.INSTANCES_KEY]}


def test_the_route_turns_the_backup_off_and_on_for_the_plain_deployment(box):
    payload, status = call(box['ctx'], 'atlas', {'enabled': False})
    assert status == 200 and payload['success'] is True, payload
    assert stored(box) == {None: False, 'corona': True}      # only that deployment changed

    payload, status = call(box['ctx'], 'atlas', {'enabled': True})
    assert status == 200 and stored(box) == {None: True, 'corona': True}
    # on removes the key rather than writing false: the record is as it was before the switch
    plain = [i for i in box['st']['settings'][ai.INSTANCES_KEY] if not i.get('slug')][0]
    assert ab.OFF_KEY not in plain, plain


def test_the_route_turns_the_backup_off_for_an_agency_and_the_answer_survives_a_reload(box):
    payload, status = call(box['ctx'], 'corona', {'enabled': False})
    assert status == 200, payload
    assert stored(box) == {None: True, 'corona': False}

    reloaded = atlas.load_instances(box['ctx'])
    assert [ab.enabled(i) for i in reloaded if i.get('slug') == 'corona'] == [False]


@pytest.mark.parametrize('body', [None, {}, {'enabled': 'false'}, {'enabled': 0}, {'enabled': None}])
def test_the_route_refuses_anything_that_is_not_true_or_false(box, body):
    payload, status = call(box['ctx'], 'atlas', body)
    assert status == 400 and payload['success'] is False, (payload, status)
    assert stored(box) == {None: True, 'corona': True}


def test_the_route_refuses_an_unknown_deployment(box):
    payload, status = call(box['ctx'], 'nope', {'enabled': False})
    assert status == 404, (payload, status)
    assert stored(box) == {None: True, 'corona': True}


def test_the_route_changes_nothing_on_the_box_but_the_record(box):
    call(box['ctx'], 'corona', {'enabled': False})
    assert box['events'] == [], box['events']       # no compose, no dump


# --------------------------------------------------------------------------- #
# The page
# --------------------------------------------------------------------------- #


def test_the_row_has_the_button_and_it_asks_first():
    html = (ROOT / 'templates' / 'atlas.html').read_text(encoding='utf-8')
    assert "i.backup_enabled ? 'Backup: on' : 'Backup: off'" in html
    body = html.split('function toggleBackup(i){', 1)[1].split('\nfunction ', 1)[0]
    assert 'confirm(ask)' in body and '/backup' in body
    assert 'NOT save a copy' in body       # the off question says what is lost
