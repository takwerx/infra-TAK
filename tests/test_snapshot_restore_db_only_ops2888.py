"""ops #2888: restore only the database from a snapshot.

CoreConfig.xml, the certificates, the users file and the heap settings stay as they are. The
restore does not go ahead unless the current database is saved first, refuses a managed or
external database, and on a split server does not say "restored" unless the database changed.
"""
import re
import threading

import pytest

from test_takserver_rollback_safety_ops1337 import APP, _Sub, _func, _rollback_ns

_FILE_TARGETS = ('CoreConfig.xml', 'UserAuthenticationFile.xml', '/etc/default/takserver',
                 'certs/files', 'snap1/certs')


def _ns(tmp_path, mode='single_server', managed=False, **kw):
    kw.setdefault('meta', {'db_schema_version': 105})
    ns, sub, events = _rollback_ns(tmp_path, **kw)
    snap = tmp_path / 'snapshots' / 'snap1'
    (snap / 'UserAuthenticationFile.xml').write_text('<u/>')
    (snap / 'takserver.default').write_text('X=1')
    ns['TAK_DB_ONLY_EXTERNAL_MSG'] = _message()
    ns['_cotdb_managed'] = lambda cfg=None: managed
    ns['_get_tak_deployment_config'] = lambda s: {
        'mode': mode, 'server_one': {'host': '10.0.0.2', 'ssh_user': 'root'}}
    return ns, sub, events


def _message():
    ns = {}
    start = APP.find('TAK_DB_ONLY_EXTERNAL_MSG = (')
    if start < 0:                       # without the fix: let each test show what goes wrong
        return 'no database-only restore'
    exec(APP[start:APP.index("Nothing was changed.')", start) + len("Nothing was changed.')")], ns)
    return ns['TAK_DB_ONLY_EXTERNAL_MSG']


def _go(ns):
    lines = []
    return ns['_tak_rollback']('snap1', lines.append, db_only=True), lines


def _file_writes(sub):
    return [c for c in sub.calls
            if c.split()[0] in ('cp', 'mv', 'chown', 'chmod', 'rm') and any(t in c for t in _FILE_TARGETS)]


def test_only_the_database_is_restored(tmp_path):
    ns, sub, events = _ns(tmp_path)
    (ok, err), lines = _go(ns)
    assert ok is True, (err, lines)
    assert _file_writes(sub) == []
    assert any('pg_restore --clean' in c for c in sub.calls)
    assert events[0].startswith('snapshot pre-rollback-') and events.index('stop') > 0
    assert 'database restored' in lines[-1] and 'not changed' in lines[-1], lines[-1]
    assert not any('certificates and database restored' in l for l in lines)


@pytest.mark.parametrize('safety', [(False, 'disk full'), (True, {'db_dump': False})])
def test_without_a_saved_copy_of_the_current_database_nothing_changes(tmp_path, safety):
    ns, sub, events = _ns(tmp_path, safety=safety)
    (ok, err), lines = _go(ns)
    assert ok is False and 'nothing was changed' in err, (ok, err)
    assert 'stop' not in events and not any('pg_restore' in c for c in sub.calls)


@pytest.mark.parametrize('kw', [{'mode': 'external_db'}, {'managed': True}])
def test_a_managed_or_external_database_is_refused_before_anything(tmp_path, kw):
    ns, sub, events = _ns(tmp_path, **kw)
    (ok, err), lines = _go(ns)
    assert ok is False and 'managed or external database' in err
    assert events == [] and sub.calls == []


def test_a_failed_pg_restore_says_the_configuration_was_not_changed(tmp_path):
    sub = _Sub()
    sub.when('pg_restore --clean', rc=3, err='boom')
    ns, sub, events = _ns(tmp_path, sub=sub)
    (ok, err), lines = _go(ns)
    assert ok is False, lines
    assert 'were not changed; database NOT restored' in lines[-1], lines[-1]


def _split_sub(oids, restore_rc=0, restore_err=''):
    """A split server: the table id read on Server One comes from `oids`, in order."""
    sub = _Sub()
    seq = list(oids)
    plain = sub.run

    def run(args, **kw):
        s = ' '.join(map(str, args)) if not isinstance(args, str) else args
        if args[0] == 'ssh' and 'psql' in s:
            sub.calls.append(s)
            r = plain(['true'])
            sub.calls.pop()
            r.stdout = seq.pop(0)
            return r
        return plain(args, **kw)

    sub.run = run
    sub.when('pg_restore --clean', rc=restore_rc, err=restore_err)
    return sub


def test_a_split_server_restore_that_changed_the_database_passes(tmp_path):
    ns, sub, events = _ns(tmp_path, mode='two_server', sub=_split_sub(['10\n', '20\n']))
    (ok, err), lines = _go(ns)
    assert ok is True, (err, lines)
    assert _file_writes(sub) == []
    restore = [c for c in sub.calls if 'pg_restore' in c]
    assert restore == [c for c in restore if c.startswith('ssh ') and 'root@10.0.0.2' in c] != []


@pytest.mark.parametrize('oids', [['10\n', '10\n'], ['10\n', '']])
def test_a_split_server_restore_that_did_nothing_is_a_failure(tmp_path, oids):
    sub = _split_sub(oids, restore_rc=1, restore_err='sudo: a password is required')
    ns, sub, events = _ns(tmp_path, mode='two_server', sub=sub)
    (ok, err), lines = _go(ns)
    assert ok is False and 'did not change' in err, (ok, err)


def test_a_refused_restore_removes_only_its_own_useless_copy(tmp_path):
    ns, sub, events = _ns(tmp_path, safety=(True, {'db_dump': False}))
    pruned = []
    ns['_tak_prune_snapshots'] = lambda source, keep: pruned.append((source, keep))
    (ok, err), lines = _go(ns)
    assert ok is False, lines
    assert pruned == [('pre-rollback-unusable', 0)]


def test_restoring_the_older_saved_state_does_not_prune_it(tmp_path):
    ns, sub, events = _ns(tmp_path, meta={'db_schema_version': 105, 'source': 'pre-rollback'})
    kept = []
    ns['_tak_prune_snapshots'] = lambda source, keep: kept.append((source, keep))
    (ok, err), lines = _go(ns)
    assert ok is True, (err, lines)
    assert kept == [('pre-rollback', 3)]


# ── the route ─────────────────────────────────────────────────────────────────────────

def _route(body, mode='single_server', managed=False, lock=None, status=None):
    seen = []

    class _Now:
        def __init__(self, target=None, daemon=None):
            self.target = target

        def start(self):
            self.target()

    ns = {
        'request': type('R', (), {'get_json': staticmethod(lambda force=False: dict(body))}),
        'jsonify': lambda d: d, 'threading': type('T', (), {'Thread': _Now}),
        'datetime': __import__('datetime').datetime,
        '_rollback_status': {'running': False}, '_rollback_log': [],
        '_cot_cleanup_status': status if status is not None else {'running': False, 'preview': None},
        '_cot_cleanup_lock': lock or threading.Lock(),
        '_validate_snapshot_label': lambda l: (True, l), 'load_settings': lambda: {},
        '_get_tak_deployment_config': lambda s: {'mode': mode},
        '_cotdb_managed': lambda cfg=None: managed,
        'TAK_DB_ONLY_EXTERNAL_MSG': _message(),
        '_tak_rollback': lambda label, plog=None, db_only=False: (seen.append(db_only), (True, None))[1],
    }
    src = re.sub(r'^@.*\n', '', _func('takserver_rollback_api'), flags=re.M)
    exec(src, ns)
    return ns['takserver_rollback_api'](), seen


@pytest.mark.parametrize('body,expect', [({'label': 'snap1'}, False),
                                         ({'label': 'snap1', 'db_only': False}, False),
                                         ({'label': 'snap1', 'db_only': True}, True)])
def test_the_route_passes_the_choice_on(body, expect):
    out, seen = _route(body)
    assert out['ok'] is True and seen == [expect]


def test_a_cleanup_that_starts_first_stops_the_restore():
    status = {'running': False, 'preview': None}

    class _CleanupWins:
        """The cleanup takes the lock first and is running when the restore gets it."""
        def __enter__(self):
            status['running'] = True

        def __exit__(self, *a):
            return False

    out, seen = _route({'label': 'snap1'}, lock=_CleanupWins(), status=status)
    assert out[1] == 409 and 'cleanup is running' in out[0]['error'] and seen == []


@pytest.mark.parametrize('kw', [{'mode': 'external_db'}, {'managed': True}])
def test_the_route_refuses_database_only_on_an_external_database(kw):
    out, seen = _route({'label': 'snap1', 'db_only': True}, **kw)
    assert out[1] == 400 and 'managed or external' in out[0]['error'] and seen == []
