# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""10.5.0 T7 / T9 / T10: the TAK Server 5.9 card (upgrade, repair, roll back).

5.9 is opt-in: the card shows only for an uploaded 5.9 package on a 5.6 to 5.8 server (upgrade), a 5.9 server
that is not set up right (repair: a box moved to 5.9 by hand, Java 17 still the default or a half-run schema
step), or the way back after an upgrade (roll back). app.py cannot be imported, so the functions are cut out
of it and run against stubs: the code under test is the shipped text.
"""

import ast
import os
import pathlib
import re
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _seg(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets):
            return ast.get_source_segment(APP, n)
    raise AssertionError(name + ' not found in app.py')


VER = ['_TAK_VER_RE', '_tak_artifact_version', '_os_upgrade_tak_version_tuple', '_TAK_JAVA25_FROM',
       '_tak_version_tuple_of', '_tak_required_java', '_TAK59_MIN_SCHEMA_VERSION', '_TAK_SCHEMA_JAVA_FAIL_RE',
       '_tak_min_schema_version', '_tak_schema_output_failure']
CARD = ['_TAK59', '_TAK59_OLDEST_UPGRADE', '_tak59_stop_lifted', '_tak59_problems', '_tak59_staged', '_tak59_install_pick',
        '_TAK_RELEASE_RE', '_tak_release_key', '_tak59_two_server_pick', '_tak59_rollback_target', '_tak59_page_state']


def _ns(names, **extra):
    ns = {'re': re, 'os': os}
    ns.update(extra)
    exec(compile('\n\n'.join(_seg(n) for n in names), 'app.py', 'exec'), ns)
    return ns


# ── what is wrong with a 5.9 box (T10), pure ─────────────────────────────────────────────────────

def _problems(installed, **kw):
    f = dict(java_default=25, java_running=25, pinned=25, schema=109)
    f.update(kw)
    ns = _ns(VER + ['_TAK59', '_tak59_problems'])
    return [c for c, _t in ns['_tak59_problems'](installed, f['java_default'], f['java_running'], f['pinned'], f['schema'])]


def test_a_box_set_up_right_has_no_problem():
    assert _problems((5, 9)) == []


def test_each_wrong_thing_is_named_once():
    assert _problems((5, 9), java_default=17) == ['java_default']
    assert _problems((5, 9), pinned=17) == ['pin']
    assert _problems((5, 9), java_running=17) == ['java_running']
    assert _problems((5, 9), schema=106) == ['schema']
    assert _problems((5, 9), java_default=17, schema=100, pinned=17, java_running=17) == [
        'java_default', 'pin', 'java_running', 'schema']


def test_what_cannot_be_read_is_never_called_a_problem():
    assert _problems((5, 9), java_default=None, java_running=None, pinned=None, schema=None) == []


@pytest.mark.parametrize('inst', [(5, 8), (5, 7), None, ()])
def test_a_box_that_is_not_on_59_is_never_called_broken(inst):
    assert _problems(inst, java_default=17, pinned=17, schema=1) == []


# ── the card's facts (T7) ────────────────────────────────────────────────────────────────────────

def _state(tmp_path, installed, files=(), lifted=True, snaps=(), jars=(), container=False, mode=None,
           java=(25, 25, 25), schema=109, family='debian'):
    tmp_path.mkdir(parents=True, exist_ok=True)
    for f in files:
        (tmp_path / f).write_bytes(b'x')
    ns = _ns(VER + CARD, TAK_MAX_SUPPORTED=(5, 8), TAK_GATE_BLOCK_FROM=(5, 8), UPLOAD_DIR=str(tmp_path),
             load_settings=lambda: {'allow_tak_59': lifted, 'tak_snapshots': list(snaps)},
             _tak_is_container=lambda: container, _tak_is_fedhub_artifact=lambda f: 'fed-hub' in f,
             _get_takserver_version_info=lambda: {'version': installed},
             _get_tak_deployment_config=lambda s: {'mode': mode} if mode else {},
             _distro_family=lambda: family,
             _tak59_java_facts=lambda: {'default': java[0], 'running': java[1], 'pinned': java[2]},
             _tak58_schema_version=lambda: schema, _tak59_plugin_jars=lambda: list(jars))
    ns['os'] = types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True, join=os.path.join,
                                                                  basename=os.path.basename, getmtime=os.path.getmtime),
                                 listdir=os.listdir)
    return ns['_tak59_page_state']()


PKG59 = 'takserver_5.9-RELEASE24_all.deb'
PKG58 = 'takserver_5.8-RELEASE105_all.deb'


def test_the_upgrade_card_shows_for_an_uploaded_59_package_on_58(tmp_path):
    st = _state(tmp_path, '5.8-RELEASE105', [PKG59])
    assert st['kind'] == 'upgrade' and st['staged'] == PKG59
    text = ' '.join(st['will'])
    assert 'snapshot' in text and 'Java 25' in text and 'schema 109' in text and 'Roll back' in text


def test_the_upgrade_card_names_the_postgres_15_move_for_57(tmp_path):
    st = _state(tmp_path, '5.7-RELEASE43', [PKG59])
    assert st['kind'] == 'upgrade' and 'PostgreSQL 15 to 18' in ' '.join(st['will'])


def test_no_upgrade_card_without_a_59_package_or_while_the_stop_holds_or_below_56(tmp_path):
    assert _state(tmp_path / 'a', '5.8-RELEASE105', [PKG58]) is None
    assert _state(tmp_path / 'b', '5.8-RELEASE105', [PKG59], lifted=False) is None
    assert _state(tmp_path / 'c', '5.4-RELEASE1', [PKG59]) is None


CORE59 = 'takserver-core_5.9-RELEASE24_all.deb'
DB59 = 'takserver-database_5.9-RELEASE24_all.deb'


def test_a_one_server_box_with_only_core_and_database_59_files_gets_no_upgrade_card(tmp_path):
    # The button installs the newest single package. With the old 5.8 single package still in the list it would
    # install 5.8 again and say "complete" (fi-20261208-220630): so there is no card to press.
    assert _state(tmp_path, '5.8-RELEASE104', [PKG58, CORE59, DB59]) is None


def test_a_one_server_box_is_not_offered_59_when_an_older_single_package_is_the_newest_upload(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / PKG59).write_bytes(b'x')
    (tmp_path / PKG58).write_bytes(b'x')
    os.utime(tmp_path / PKG59, (1000, 1000))
    os.utime(tmp_path / PKG58, (2000, 2000))
    assert _state(tmp_path, '5.8-RELEASE104', []) is None


def test_a_one_server_box_with_the_single_59_package_newest_gets_the_card_naming_that_file(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / PKG58).write_bytes(b'x')
    (tmp_path / CORE59).write_bytes(b'x')
    (tmp_path / PKG59).write_bytes(b'x')
    os.utime(tmp_path / PKG58, (1000, 1000))
    os.utime(tmp_path / CORE59, (2000, 2000))
    os.utime(tmp_path / PKG59, (3000, 3000))
    st = _state(tmp_path, '5.8-RELEASE104', [])
    assert st and st['kind'] == 'upgrade' and st['staged'] == PKG59


def _stamp(tmp_path, names_and_times):
    """Create the files with these upload times (the Update installs the newest of each kind)."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    for name, t in names_and_times:
        (tmp_path / name).write_bytes(b'x')
        os.utime(tmp_path / name, (t, t))


CORE58 = 'takserver-core_5.8-RELEASE104_all.deb'
DB58 = 'takserver-database_5.8-RELEASE104_all.deb'


def test_a_two_server_pair_still_gets_its_card_from_core_and_database_files(tmp_path):
    st = _state(tmp_path, '5.8-RELEASE104', [PKG58, CORE59, DB59], mode='two_server')
    assert st and st['kind'] == 'upgrade' and st['staged'] == CORE59


def test_a_two_server_pair_with_only_a_core_or_only_a_database_59_file_gets_no_card(tmp_path):
    # The button would refuse ("different releases"); a card that offers it is a card that cannot work (fi-20261209-093157).
    _stamp(tmp_path / 'a', [(CORE58, 1000), (DB58, 1000), (CORE59, 2000)])
    assert _state(tmp_path / 'a', '5.8-RELEASE104', [], mode='two_server') is None
    _stamp(tmp_path / 'b', [(CORE58, 1000), (DB58, 1000), (DB59, 2000)])
    assert _state(tmp_path / 'b', '5.8-RELEASE104', [], mode='two_server') is None


def test_a_two_server_pair_is_not_offered_59_when_the_58_pair_is_the_newest_upload(tmp_path):
    # Proof test (red before the fix): the button installs the newest core and database, so it put 5.8 back and said
    # "Two-server update complete" under an "Upgrade to 5.9" card (fi-20261209-093157).
    _stamp(tmp_path, [(CORE59, 1000), (DB59, 1100), (CORE58, 2000), (DB58, 2000)])
    assert _state(tmp_path, '5.8-RELEASE104', [], mode='two_server') is None


def test_a_two_server_pair_with_one_58_file_newer_than_its_59_file_gets_no_card(tmp_path):
    _stamp(tmp_path, [(CORE58, 1000), (DB58, 1000), (DB59, 2000), (CORE59, 3000), (DB58, 4000)])
    assert _state(tmp_path, '5.8-RELEASE104', [], mode='two_server') is None


def test_a_two_server_pair_with_core_and_database_of_two_59_releases_gets_no_card(tmp_path):
    _stamp(tmp_path, [(CORE58, 1000), (DB58, 1000), (CORE59, 2000), ('takserver-database_5.9-RELEASE25_all.deb', 2100)])
    assert _state(tmp_path, '5.8-RELEASE104', [], mode='two_server') is None


def test_a_two_server_pair_with_the_59_pair_newest_gets_the_card_naming_the_core(tmp_path):
    _stamp(tmp_path, [(CORE58, 1000), (DB58, 1000), (DB59, 2000), (CORE59, 2100)])
    st = _state(tmp_path, '5.8-RELEASE104', [], mode='two_server')
    assert st and st['kind'] == 'upgrade' and st['staged'] == CORE59


def test_a_rhel_two_server_pair_reads_its_rpm_files(tmp_path):
    c58, d58 = 'takserver-core-5.8-RELEASE104.noarch.rpm', 'takserver-database-5.8-RELEASE104.noarch.rpm'
    c59, d59 = 'takserver-core-5.9-RELEASE24.noarch.rpm', 'takserver-database-5.9-RELEASE24.noarch.rpm'
    _stamp(tmp_path / 'ok', [(c58, 1000), (d58, 1000), (c59, 2000), (d59, 2000)])
    st = _state(tmp_path / 'ok', '5.8-RELEASE104', [], mode='two_server', family='rhel')
    assert st and st['kind'] == 'upgrade' and st['staged'] == c59
    _stamp(tmp_path / 'old', [(c59, 1000), (d59, 1000), (c58, 2000), (d58, 2000)])
    assert _state(tmp_path / 'old', '5.8-RELEASE104', [], mode='two_server', family='rhel') is None


@pytest.mark.parametrize('family,core_ext,db_name', [
    ('debian', 'deb', 'takserver-database-5.9-RELEASE24.noarch.rpm'),
    ('rhel', 'rpm', DB59),
])
def test_a_mixed_os_pair_gets_its_card(tmp_path, family, core_ext, db_name):
    # ops #2940: Server One runs the other OS, so the database file is the other package type.
    core = {'deb': CORE59, 'rpm': 'takserver-core-5.9-RELEASE24.noarch.rpm'}[core_ext]
    _stamp(tmp_path, [(core, 2000), (db_name, 2100)])
    st = _state(tmp_path, '5.8-RELEASE104', [], mode='two_server', family=family)
    assert st and st['kind'] == 'upgrade' and st['staged'] == core


def test_a_mixed_os_pair_is_not_offered_59_on_a_58_database_file(tmp_path):
    _stamp(tmp_path, [('takserver-database-5.8-RELEASE104.noarch.rpm', 1000), (CORE59, 2000)])
    assert _state(tmp_path, '5.8-RELEASE104', [], mode='two_server') is None


def test_update_now_never_offers_59_by_itself():
    # the card is only data; nothing in it starts a run, and the upgrade route asks the admin password
    body = _seg('takserver_59_upgrade')
    assert "app.view_functions['takserver_update']()" in body
    assert '_require_admin_password()' in body and body.index('_require_admin_password()') < body.index("view_functions['takserver_update']")


def test_a_two_server_pair_is_told_core_first_then_database_and_no_button_for_the_way_back(tmp_path):
    st = _state(tmp_path, '5.8-RELEASE105', [CORE59, DB59], mode='two_server')
    text = ' '.join(st['will'])
    assert st['kind'] == 'upgrade' and 'core is updated first' in text and 'Server One' in text and 'single server' in text


def test_the_plugin_warning_lists_installed_jars(tmp_path):
    st = _state(tmp_path, '5.8-RELEASE105', [PKG59], jars=['takcad.jar', 'other.jar'])
    w = ' '.join(st['warnings'])
    assert 'takcad.jar' in w and 'plugin interface' in w and 'check each plugin after the upgrade' in w
    assert _state(tmp_path / 'n', '5.8-RELEASE105', [PKG59])['warnings'] == []


def test_a_docker_box_gets_the_image_wording_and_no_plugin_scan(tmp_path):
    st = _state(tmp_path, '5.8-RELEASE105', ['takserver-docker-hardened-5.9-RELEASE-24.zip'], container=True, jars=['x.jar'])
    assert st['kind'] == 'upgrade' and st['warnings'] == [] and 'image carries its own Java 25' in ' '.join(st['will'])


def test_the_repair_card_shows_only_for_a_59_box_that_is_wrong(tmp_path):
    assert _state(tmp_path / 'a', '5.9-RELEASE24') is None
    st = _state(tmp_path / 'b', '5.9-RELEASE24', java=(17, 25, 25))
    assert st['kind'] == 'repair' and 'default Java is 17' in ' '.join(st['problems'])
    st = _state(tmp_path / 'c', '5.9-RELEASE24', schema=106)
    assert st['kind'] == 'repair'


def test_a_two_server_or_remote_database_box_is_not_asked_for_its_schema(tmp_path):
    assert _state(tmp_path, '5.9-RELEASE24', mode='two_server', schema=1) is None


SNAP = {'label': 'pre-upgrade-20261207-210000', 'source': 'pre-upgrade', 'tak_version': '5.8-RELEASE105',
        'taken_at': '2026-12-07T21:00:00Z', 'db_dump': True}


def test_the_rollback_card_needs_the_snapshot_and_the_older_package(tmp_path):
    st = _state(tmp_path / 'a', '5.9-RELEASE24', [PKG58], snaps=[SNAP])
    assert st['kind'] == 'rollback' and st['rollback']['label'] == SNAP['label'] and st['rollback']['package'] == PKG58
    assert _state(tmp_path / 'b', '5.9-RELEASE24', snaps=[SNAP]) is None                     # package gone
    assert _state(tmp_path / 'c', '5.9-RELEASE24', [PKG58], snaps=[dict(SNAP, db_dump=False)]) is None   # no dump to restore
    assert _state(tmp_path / 'd', '5.9-RELEASE24', [PKG58], snaps=[dict(SNAP, source='manual')]) is None
    assert _state(tmp_path / 'e', '5.9-RELEASE24', [PKG58], snaps=[SNAP], container=True) is None
    assert _state(tmp_path / 'f', '5.9-RELEASE24', [PKG58], snaps=[SNAP], mode='two_server') is None


def test_the_rollback_installs_the_release_the_snapshot_was_taken_on_when_two_of_that_series_are_uploaded(tmp_path):
    # RELEASE104 sorts before RELEASE84 by name; the card said "Roll back to 5.8-RELEASE84" and installed 104
    # (fi-20261208-220638). The exact release must win, whatever the order of the names.
    r84, r104 = 'takserver_5.8-RELEASE84_all.deb', 'takserver_5.8-RELEASE104_all.deb'
    st = _state(tmp_path / 'a', '5.9-RELEASE24', [r104, r84], snaps=[dict(SNAP, tak_version='5.8-RELEASE84')])
    assert st['rollback']['package'] == r84
    st = _state(tmp_path / 'b', '5.9-RELEASE24', [r104, r84], snaps=[dict(SNAP, tak_version='5.8-RELEASE104')])
    assert st['rollback']['package'] == r104
    # RELEASE84 must not match a RELEASE840 file; with no exact file the same series still gives a way back
    st = _state(tmp_path / 'c', '5.9-RELEASE24', ['takserver_5.8-RELEASE840_all.deb'], snaps=[dict(SNAP, tak_version='5.8-RELEASE84')])
    assert st['rollback']['package'] == 'takserver_5.8-RELEASE840_all.deb'


def test_the_rollback_package_must_be_the_release_the_snapshot_was_taken_on(tmp_path):
    other = 'takserver_5.7-RELEASE43_all.deb'
    assert _state(tmp_path, '5.9-RELEASE24', [other], snaps=[SNAP]) is None


# ── the routes: login, then the admin password, before anything is started ───────────────────────

@pytest.mark.parametrize('fn', ['takserver_59_upgrade', 'takserver_59_repair', 'takserver_59_rollback'])
def test_every_59_route_is_login_gated_and_asks_the_admin_password_first(fn):
    m = re.search(r"@app\.route\('([^']+)', methods=\['POST'\]\)\n@login_required\ndef %s\(" % fn, APP)
    assert m, fn
    body = _seg(fn)
    assert body.index('_require_admin_password()') < body.index('Thread(') if 'Thread(' in body else True
    assert '_require_admin_password()' in body


# ── the repair job (T10) ─────────────────────────────────────────────────────────────────────────

def _repair(java=(17, 25, 17), schema=106, snap_ok=True, ensure_ok=True, schema_after=109, running=(25,)):
    log, calls = [], []
    state = {'sv': schema}

    def _snapshot(label, ulog):
        calls.append('snapshot')
        return (True, {'db_dump': True}) if snap_ok else (False, 'disk full')

    def _setup(timeout_sec=3600, say=None):
        calls.append('setup_db')
        state['sv'] = schema_after
        return 0

    runs = list(running)

    def _facts():
        return {'default': java[0], 'running': (runs.pop(0) if len(runs) > 1 else runs[0]), 'pinned': java[2]} \
            if calls.count('restart') else {'default': java[0], 'running': java[1], 'pinned': java[2]}

    def _systemctl(action):
        calls.append(action)
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    ns = _ns(VER + ['_TAK59', '_tak59_problems', 'run_takserver_59_repair'],
             upgrade_log=log, upgrade_status={}, datetime=__import__('datetime').datetime,
             _get_takserver_version_info=lambda: {'version': '5.9-RELEASE24'},
             _get_tak_deployment_config=lambda s: {}, load_settings=lambda: {'tak_snapshots': []},
             save_settings=lambda s: None, _tak59_java_facts=_facts, _tak58_schema_version=lambda: state['sv'],
             _tak_snapshot=_snapshot, _tak_ensure_java=lambda v, say: (calls.append('java') or ensure_ok),
             _tak59_systemctl=_systemctl, _tak58_run_setup_db=_setup,
             _pin_takserver_jvm=lambda say, version=None: calls.append('pin'),
             time=types.SimpleNamespace(sleep=lambda s: None), print=lambda *a, **k: None)
    ns['run_takserver_59_repair']()
    return ns['upgrade_status'], calls, log


def test_repair_does_nothing_to_a_box_that_is_already_right():
    st, calls, log = _repair(java=(25, 25, 25), schema=109)
    assert st['complete'] is True and calls == [] and any('Nothing changed' in l for l in log)


def test_repair_snapshots_first_then_java_then_schema_then_pin_then_restart():
    st, calls, log = _repair()
    assert st['complete'] is True
    assert calls == ['snapshot', 'java', 'stop', 'setup_db', 'pin', 'restart']


def test_repair_stops_before_any_change_when_the_snapshot_fails():
    st, calls, log = _repair(snap_ok=False)
    assert st['error'] is True and calls == ['snapshot']


def test_repair_stops_when_java_25_is_not_ready_and_never_touches_the_database():
    st, calls, log = _repair(ensure_ok=False)
    assert st['error'] is True and calls == ['snapshot', 'java']


def test_repair_fails_honestly_when_the_schema_does_not_move():
    st, calls, log = _repair(schema_after=106)
    assert st['error'] is True and 'restart' not in calls and any('still on schema 106' in l for l in log)


def test_repair_fails_when_tak_comes_back_on_the_wrong_java():
    st, calls, log = _repair(java=(25, 25, 25), schema=106, running=(17,))
    assert st['error'] is True and any('not running on Java 25' in l for l in log)


# ── the way back (T7) ────────────────────────────────────────────────────────────────────────────

def test_rollback_order_is_java_17_then_stop_then_older_package_then_pin_then_the_snapshot(tmp_path):
    calls = []
    (tmp_path / PKG58).write_bytes(b'x')
    rl = []
    ns = _ns(VER + ['run_takserver_59_rollback'], _TAK59=(5, 9), UPLOAD_DIR=str(tmp_path), _rollback_log=rl,
             _rollback_status={}, datetime=__import__('datetime').datetime, print=lambda *a, **k: None,
             _tak_precheck_coreconfig=lambda *a, **k: True,   # ops #2776: has its own tests
             _tak_ensure_java_major=lambda m, say: (calls.append('java%d' % m) or True),
             _tak59_systemctl=lambda a: calls.append(a) or types.SimpleNamespace(returncode=0),
             _tak59_install_older_package=lambda p, plog: (calls.append('install') or True),
             _pin_takserver_jvm=lambda plog, version=None: calls.append('pin:' + str(version)),
             _tak_rollback=lambda label, plog: (calls.append('restore:' + label) or (True, None)),
             _validate_snapshot_label=lambda l: (True, l), SNAPSHOT_DIR=str(tmp_path),
             _tak_rollback_external_precheck=lambda path, plog: (None, None))
    ns['os'] = types.SimpleNamespace(path=types.SimpleNamespace(join=os.path.join, isfile=os.path.isfile,
                                                                  basename=os.path.basename))
    ns['run_takserver_59_rollback']('snap-1', PKG58)
    assert calls == ['java17', 'stop', 'install', 'pin:5.8', 'restore:snap-1']
    assert 'shell=True' not in _seg('run_takserver_59_rollback') + _seg('run_takserver_59_repair')
    assert ns['_rollback_status']['complete'] is True


def test_rollback_touches_nothing_when_the_older_package_is_missing(tmp_path):
    calls = []
    ns = _ns(VER + ['run_takserver_59_rollback'], _TAK59=(5, 9), UPLOAD_DIR=str(tmp_path), _rollback_log=[],
             _rollback_status={}, datetime=__import__('datetime').datetime, print=lambda *a, **k: None,
             _tak_ensure_java_major=lambda m, say: (calls.append('java') or True))
    ns['os'] = types.SimpleNamespace(path=types.SimpleNamespace(join=os.path.join, isfile=os.path.isfile,
                                                                  basename=os.path.basename))
    ns['run_takserver_59_rollback']('snap-1', PKG58)
    assert calls == [] and ns['_rollback_status']['error'] is True


def test_rollback_keeps_the_newer_package_when_the_managed_database_cannot_take_the_snapshot(tmp_path):
    calls, rl = [], []
    (tmp_path / PKG58).write_bytes(b'x')
    ns = _ns(VER + ['run_takserver_59_rollback'], _TAK59=(5, 9), UPLOAD_DIR=str(tmp_path), _rollback_log=rl,
             _rollback_status={}, datetime=__import__('datetime').datetime, print=lambda *a, **k: None,
             _tak_ensure_java_major=lambda m, say: (calls.append('java') or True),
             _tak59_systemctl=lambda a: calls.append(a),
             _validate_snapshot_label=lambda l: (True, l), SNAPSHOT_DIR=str(tmp_path),
             _tak_precheck_coreconfig=lambda *a, **k: True,   # ops #2776: has its own tests
             _tak_rollback_external_precheck=lambda path, plog: (None, 'The managed database did not answer.'))
    ns['os'] = types.SimpleNamespace(path=types.SimpleNamespace(join=os.path.join, isfile=os.path.isfile,
                                                                  basename=os.path.basename))
    ns['run_takserver_59_rollback']('snap-1', PKG58)
    assert calls == [] and ns['_rollback_status']['error'] is True
    assert any('Nothing was changed' in line for line in rl)


def test_the_older_package_is_installed_with_the_downgrade_flag_on_each_family():
    for fam, needle in (('rhel', 'downgrade'), ('debian', '--allow-downgrades')):
        seen = []
        ns = _ns(VER + ['_tak59_install_older_package'], _distro_family=lambda f=fam: f,
                 _sudo_wrap=lambda c: list(c), os=os,
                 subprocess=types.SimpleNamespace(run=lambda c, **k: (seen.append(c) or types.SimpleNamespace(returncode=0, stdout='', stderr=''))),
                 _get_takserver_version_info=lambda: {'version': '5.8-RELEASE105'})
        assert ns['_tak59_install_older_package']('/up/' + PKG58, lambda m: None) is True
        assert needle in ' '.join(seen[0])
    # a package manager that exits 0 but leaves 5.9 installed is not a rollback
    ns['_get_takserver_version_info'] = lambda: {'version': '5.9-RELEASE24'}
    assert ns['_tak59_install_older_package']('/up/' + PKG58, lambda m: None) is False


def test_the_card_reads_no_domain_so_an_ip_only_or_relay_box_gets_it_too():
    # 10.4.13 broke the TAK Portal page on a box with no domain (ops #1821). This card is drawn on every TAK Server
    # page load, so it must never read a name: it works from the package, Java, the database and the uploads folder.
    for fn in ('_tak59_page_state', '_tak59_java_facts', '_tak59_staged', '_tak59_rollback_target', '_tak59_plugin_jars'):
        body = _seg(fn)
        for word in ('fqdn', 'domain', '_get_service_domain', 'caddy', 'Caddy', 'dns'):
            assert word not in body, (fn, word)


def test_a_failure_inside_the_card_never_breaks_the_page():
    ns = _ns(VER + CARD, _get_takserver_version_info=lambda: (_ for _ in ()).throw(RuntimeError('boom')),
             os=types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True)))
    assert ns['_tak59_page_state']() is None


def test_listing_the_server_plugin_jars_never_asks_the_root_broker(tmp_path):
    # `ls` is not on the broker's allow-list. The card is drawn on every TAK Server page load, so a call to
    # `ls /opt/tak/lib` through the broker left a WOULD-DENY in the audit log each time: it holds broker
    # enforcement off for 72 h, and once enforcing the broker refuses it (seen on Rocky 9 and an arm64 Docker box).
    (tmp_path / 'b.jar').write_text('x')
    (tmp_path / 'a.jar').write_text('x')
    (tmp_path / 'notes.txt').write_text('x')
    calls = []

    def _wrap(cmd):
        calls.append(cmd)
        raise AssertionError('the plugin jar list must not go through the broker: %r' % (cmd,))

    ns = _ns(['_tak59_plugin_jars'], TAK_LIB_DIR=str(tmp_path), _sudo_wrap=_wrap,
             subprocess=types.SimpleNamespace(run=lambda *a, **k: calls.append(a)))
    assert ns['_tak59_plugin_jars']() == ['a.jar', 'b.jar']
    assert calls == []
    assert ns['_tak59_plugin_jars'].__globals__['TAK_LIB_DIR'] == str(tmp_path)
    # an unreadable or missing folder is still an empty list, never an error on the page
    ns2 = _ns(['_tak59_plugin_jars'], TAK_LIB_DIR=str(tmp_path / 'nope'), _sudo_wrap=_wrap, subprocess=None)
    assert ns2['_tak59_plugin_jars']() == []
