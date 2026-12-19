# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""10.5.0 T5: every "5.8 or newer" check, read for a 5.9 package.

TAK_GATE_BLOCK_FROM = (5, 8) means "5.8 or newer" in about ten places. A 5.9 package takes the same
routes as 5.8: a box already on 5.8 + PostgreSQL 18 (or on 5.9) takes the ordinary package update, a
5.7 box on PostgreSQL 15 takes the guided upgrade (upgrade-db.sh + Java 25 in one run). What changed:
the messages name the release being installed, a RHEL local database is read back after the rpm
(open question 1), and the PostgreSQL 15 cluster step of the deb deploy is dropped for 5.9 (open
question 2). 5.8 text and behaviour stay byte-identical.
"""

import ast
import pathlib
import re
import types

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


def _ns(names, **extra):
    ns = {'re': re, 'os': __import__('os')}
    ns.update(extra)
    exec(compile('\n\n'.join(_seg(n) for n in names), 'app.py', 'exec'), ns)
    return ns


VER = ['_TAK_VER_RE', '_tak_artifact_version', '_os_upgrade_tak_version_tuple', '_TAK_JAVA25_FROM',
       '_tak_version_tuple_of', '_tak_required_java', '_TAK59_MIN_SCHEMA_VERSION',
       '_TAK_SCHEMA_JAVA_FAIL_RE', '_tak_min_schema_version', '_tak_schema_output_failure']


# ── messages ─────────────────────────────────────────────────────────────────────────────────────

def test_a_5_8_message_is_returned_untouched_and_a_5_9_one_names_5_9():
    ns = _ns(['_tak_msg_for_release'])
    f = ns['_tak_msg_for_release']
    msg = 'TAK Server 5.8 detected — running the guided upgrade'
    assert f(msg, '5.8') is msg and f(msg, '') is msg and f(msg, None) is msg
    assert f(msg, '5.9') == 'TAK Server 5.9 detected — running the guided upgrade'


def test_the_update_route_names_the_staged_release_in_every_5_8_message():
    body = _seg('takserver_update')
    assert '_lbl58 = next(' in body
    # every user-facing "5.8" string that route returns goes through the label helper
    for frag in ("'Container 5.8 upgrade: upload", "'TAK Server 5.8 detected on a container deployment",
                 "'Two-server 5.8 upgrade needs BOTH", "'TAK Server 5.8 detected on a two-server deployment",
                 "'TAK Server 5.8 detected — running the guided upgrade"):
        i = body.index(frag)
        assert '_tak_msg_for_release(' in body[max(0, i - 160):i + 40], frag


# ── routing: a 5.9 package on a box that is already on 5.8+ is the ordinary update ───────────────

def _already(installed, already_migrated):
    ns = _ns(VER + ['TAK_GATE_BLOCK_FROM', '_tak_already_on_58'],
             _get_takserver_version_info=lambda: {'version': installed},
             _tak_58_preflight=lambda: {'facts': {'already_migrated': already_migrated}})
    return ns['_tak_already_on_58']()


def test_a_box_on_58_or_59_with_postgres_18_has_no_migration_to_run():
    assert _already('5.8-RELEASE105', True) is True
    assert _already('5.9-RELEASE24', True) is True


def test_a_box_on_57_or_on_postgres_15_still_takes_the_guided_upgrade():
    assert _already('5.7-RELEASE43', True) is False
    assert _already('5.8-RELEASE105', False) is False
    assert _already('', True) is False


def test_the_5_8_gate_still_stops_a_59_package_where_it_always_stopped_58():
    ns = _ns(VER + ['TAK_GATE_BLOCK_FROM', 'TAK_GATE_MESSAGE', '_tak_target_version_gate'],
             load_settings=lambda: {}, print=lambda *a, **k: None)
    gate = ns['_tak_target_version_gate']
    assert gate('takserver_5.9-RELEASE24_all.deb') == ns['TAK_GATE_MESSAGE']
    assert gate('takserver_5.8-RELEASE105_all.deb') == ns['TAK_GATE_MESSAGE']
    assert gate('takserver_5.7-RELEASE43_all.deb') is None


# ── open question 1: a local database is read back after the rpm ─────────────────────────────────

def _catchup(pkg, versions, setup_rc=0):
    """versions: what the schema reads in turn. Returns (ok, said, setup_calls, reads)."""
    said, calls, reads = [], [], []
    seq = list(versions)

    def _sv():
        reads.append(1)
        return seq.pop(0) if len(seq) > 1 else seq[0]

    def _setup(timeout_sec=3600, say=None):
        calls.append(1)
        return setup_rc

    ns = _ns(VER + ['_tak_local_schema_catchup'], _tak58_schema_version=_sv, _tak58_run_setup_db=_setup,
             _tak_setup_db_guard=lambda say: True)      # ops #2423: the guard has its own tests
    ok = ns['_tak_local_schema_catchup'](pkg, said.append)
    return ok, said, calls, reads


def test_58_and_older_ask_the_database_nothing():
    for pkg in ('takserver-5.8-RELEASE105.noarch.rpm', 'takserver-5.7-RELEASE43.noarch.rpm',
                'takserver-5.6-RELEASE1.noarch.rpm', 'mytak.rpm'):
        ok, said, calls, reads = _catchup(pkg, [None])
        assert ok is True and not calls and not reads and not said, pkg


def test_59_with_the_schema_already_current_runs_nothing():
    ok, said, calls, _ = _catchup('takserver-5.9-RELEASE24.noarch.rpm', [109])
    assert ok is True and not calls and any('current' in m for m in said)


def test_59_with_an_old_schema_runs_the_setup_once_and_reads_it_back():
    ok, said, calls, reads = _catchup('takserver-5.9-RELEASE24.noarch.rpm', [106, 109])
    assert ok is True and len(calls) == 1 and len(reads) == 2
    assert any('updated (schema_version 109)' in m for m in said)


def test_59_where_the_schema_still_does_not_move_is_a_failed_update():
    ok, said, calls, _ = _catchup('takserver-5.9-RELEASE24.noarch.rpm', [106, 106], setup_rc=1)
    assert ok is False and len(calls) == 1
    assert any('did not apply' in m and 'needs >= 109' in m for m in said)


def test_59_with_an_unreadable_database_is_never_called_good():
    ok, said, calls, _ = _catchup('takserver-5.9-RELEASE24.noarch.rpm', [None, None])
    assert ok is False and any('unreadable' in m for m in said)


def test_the_rhel_update_calls_the_catchup_only_for_a_local_database():
    body = _seg('run_takserver_upgrade_rhel')
    assert 'if not external_db and not _tak_local_schema_catchup(pkg_name, ulog):' in body
    assert body.index('_tak_local_schema_catchup') < body.index('Restarting TAK Server')


# ── open question 2: the deb deploy's PostgreSQL 15 cluster step ─────────────────────────────────

def test_the_deb_deploy_keeps_its_pg15_step_for_58_and_older_and_drops_it_for_59():
    body = _seg('run_takserver_deploy')
    i = body.index('pg_lsclusters 2>/dev/null | grep -q "15"')
    ctx = body[i - 420:i + 260]
    assert '_pg15_era_pkg' in ctx and '_TAK_JAVA25_FROM' in body[i - 700:i]
    assert 'pg_createcluster' in body[i:i + 900]
