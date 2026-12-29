# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreasjohansson (TAKWERX)
"""ops #2423: the 5.9 update on a box that moved from PostgreSQL 15 to 18.

The 5.9 package sees the leftover PostgreSQL 15 binaries, skips its own database setup ("A pg15
install has been detected") and leaves the schema on 106. The update then stopped with TAK Server
down. Now the update runs TAK's takserver-setup-db.sh itself, on the 18 cluster only, and reads the
schema again. These tests exec the real functions from app.py with the box faked."""

import ast
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

PHRASE = ("A pg15 install has been detected. Please manually run sudo /opt/tak/db-utils/upgrade-db.sh")
PKG = 'takserver_5.9-RELEASE39_all.deb'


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


# ── the guard ────────────────────────────────────────────────────────────────────────────────────

def _guard(state, host='', remote=False):
    said = []
    ns = _ns(['TAK_PG_MAJOR', '_tak_setup_db_guard'],
             _tak_db_host_from_coreconfig=lambda: host,
             _tak_db_is_remote=lambda h=None: remote,
             _tak_deploy_local_db_state=lambda: state)
    return ns['_tak_setup_db_guard'](said.append), said


def test_guard_allows_only_the_local_pg18_cluster_with_the_tak_role_and_database():
    ok, said = _guard((18, True, True))
    assert ok is True and not said


def test_guard_refuses_a_live_pg15_cluster():
    ok, said = _guard((15, True, True))
    assert ok is False and any('PostgreSQL 15' in m and 'not 18' in m for m in said)


def test_guard_refuses_a_remote_or_split_database():
    ok, said = _guard((18, True, True), host='db.example', remote=True)
    assert ok is False and any('another machine' in m for m in said)


def test_guard_refuses_when_no_local_cluster_answers():
    ok, said = _guard(None)
    assert ok is False and any('No PostgreSQL cluster answers' in m for m in said)


def test_guard_refuses_a_cluster_without_the_tak_role_or_database():
    for st in ((18, False, True), (18, True, False)):
        ok, said = _guard(st)
        assert ok is False and any('martiuser' in m for m in said), st


def test_guard_refuses_when_the_question_to_postgres_fails():
    def boom():
        raise RuntimeError('broker down')
    ns = _ns(['TAK_PG_MAJOR', '_tak_setup_db_guard'], _tak_db_host_from_coreconfig=lambda: '',
             _tak_db_is_remote=lambda h=None: False, _tak_deploy_local_db_state=boom)
    said = []
    assert ns['_tak_setup_db_guard'](said.append) is False and said


# ── the catch-up runs the setup only behind the guard ────────────────────────────────────────────

def _catchup(versions, guard_ok, setup_rc=0):
    said, calls = [], []
    seq = list(versions)

    def _sv():
        return seq.pop(0) if len(seq) > 1 else seq[0]

    def _setup(timeout_sec=3600, say=None):
        calls.append(1)
        return setup_rc

    ns = _ns(VER + ['_tak_local_schema_catchup'], _tak58_schema_version=_sv, _tak58_run_setup_db=_setup,
             _tak_setup_db_guard=lambda say: guard_ok)
    return ns['_tak_local_schema_catchup'](PKG, said.append), said, calls


def test_catchup_does_not_run_the_setup_when_the_guard_refuses():
    ok, said, calls = _catchup([106, 106], guard_ok=False)
    assert ok is False and not calls


def test_catchup_runs_the_setup_once_when_the_guard_allows():
    ok, said, calls = _catchup([106, 109], guard_ok=True)
    assert ok is True and len(calls) == 1


# ── the Debian update ────────────────────────────────────────────────────────────────────────────

def _debian_ns(skip_phrase_text, sv_reads, catch_ok, catch_calls):
    seq = list(sv_reads)

    def _sv():
        return seq.pop(0) if len(seq) > 1 else seq[0]

    def _catch(pkg, say):
        catch_calls.append(pkg)
        if catch_ok:
            seq[:] = [109]
        return catch_ok

    return _ns(VER + ['_TAK_PG15_SKIP_RE'], _tak58_schema_version=_sv, _tak_local_schema_catchup=_catch)


def _run_check(pkg_text, sv_reads, catch_ok=True):
    """Run the exact schema-check block of run_takserver_upgrade against fakes.
    Returns (stopped, log, catch_calls)."""
    body = _seg('run_takserver_upgrade')
    start = body.index("        _pkg_text = '\\n'.join(")
    end = body.index("        ne_changed, ne_msg = _sanitize_coreconfig_name_entries()")
    block = body[start:end]
    log, catch_calls = [], []
    ns = _debian_ns(pkg_text, sv_reads, catch_ok, catch_calls)
    # ops #2895: the block is local-database only when external_db is None; a stop ends in
    # stop_failed() (the TAK-state note), faked here.
    ns.update(upgrade_log=[pkg_text], _schema_log_from=0, pkg_name=PKG, ulog=log.append,
              upgrade_status={}, external_db=None, stop_failed=lambda: None)
    import textwrap
    inner = textwrap.indent(textwrap.dedent(block), '    ')
    # the block's bare `return` is the "stop" exit; the fall-through is "go on"
    inner = re.sub(r'^(\s+)return\s*$', r'\1return True', inner, flags=re.M)
    code = 'def _blk():\n' + inner + '\n    return False\n'
    exec(compile(code, 'app.py:check', 'exec'), ns)
    return ns['_blk'](), log, catch_calls


def test_the_pg15_phrase_runs_the_setup_and_the_update_goes_on():
    stopped, log, calls = _run_check(PHRASE, [106])
    assert calls == [PKG] and stopped is False
    assert any('PostgreSQL 15 files are still on this box' in m for m in log)


def test_a_low_schema_without_the_phrase_runs_the_setup_too():
    stopped, log, calls = _run_check('Installing...', [106])
    assert calls == [PKG] and stopped is False


def test_a_current_schema_without_the_phrase_runs_nothing():
    stopped, log, calls = _run_check('Installing...', [109])
    assert calls == [] and stopped is False and not log


def test_the_setup_that_fails_keeps_the_stop():
    stopped, log, calls = _run_check(PHRASE, [106], catch_ok=False)
    assert calls == [PKG] and stopped is True
    assert any('NOT complete' in m for m in log)


def test_an_unreadable_schema_after_a_failed_catchup_is_never_called_good():
    stopped, log, calls = _run_check(PHRASE, [None], catch_ok=False)
    assert stopped is True and any('could not be read or updated' in m for m in log)


def test_a_java_failure_in_the_output_stops_without_running_the_setup():
    stopped, log, calls = _run_check('java.lang.UnsupportedClassVersionError: x', [106])
    assert stopped is True and calls == []


def test_a_5_8_package_asks_nothing(monkeypatch=None):
    # 5.8 floor is 100: the 5.8 update never reaches the catch-up.
    body = _seg('run_takserver_upgrade')
    assert '_need_sv > 100' in body
