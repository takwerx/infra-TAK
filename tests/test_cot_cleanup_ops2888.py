"""ops #2888: cleanup by data type on the TAK Server page.

Preview counts first. Delete asks for the console password, takes a safety snapshot, never
removes a mission item, and refuses a database the console cannot snapshot.
"""
import ast
import os
import re
import sqlite3
import threading
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = open(os.path.join(ROOT, 'app.py'), encoding='utf-8').read()
HTML = open(os.path.join(ROOT, 'templates', 'takserver.html'), encoding='utf-8').read()


def _source():
    """The cleanup constants, functions and routes from app.py, without the decorators."""
    out = []
    for node in ast.parse(APP).body:
        names = [getattr(t, 'id', '') for t in getattr(node, 'targets', [])]
        name = getattr(node, 'name', '')
        if any(n.startswith(('_COT_CLEANUP', '_cot_cleanup')) for n in names) \
                or name.startswith(('_cot_cleanup', 'takserver_cot_cleanup')):
            if hasattr(node, 'decorator_list'):
                node.decorator_list = []
            out.append(node)
    assert out, 'app.py has no data cleanup'
    return compile(ast.Module(body=out, type_ignores=[]), 'app.py', 'exec')


class _Db:
    """Stands in for _cotdb_psql. `batches` answers the delete statements in order."""

    def __init__(self, batches=(), tables='cot_router,mission_uid,cot_router_chat,cot_image,'
                                          'cot_link,cot_thumbnail,data_feed_cot'):
        self.sql, self.batches, self.tables = [], list(batches), tables

    def __call__(self, tak_cfg, sql, db='cot', timeout=25):
        self.sql.append(sql)
        if 'to_regclass' in sql:
            return True, self.tables
        if sql.startswith('WITH'):
            answer = self.batches.pop(0) if self.batches else '0|0|0'
            return (False, answer[1:]) if answer.startswith('!') else (True, answer)
        if 'FROM cot_router_chat' in sql:
            return True, '150|2|900'
        return True, 'WARNING: collation\n40|3|5|7|11|5000'


def _ns(db=None, mode='single_server', managed=False, password_ok=True, installed=True,
        snapshot=(True, {'db_dump': True}), body=None):
    events = []

    class _Now:
        def __init__(self, target=None, daemon=None):
            self.target = target

        def start(self):
            self.target()

    def snap(label, plog=None):
        events.append('snapshot ' + label.rsplit('-', 2)[0])
        return snapshot

    db = db or _Db()

    def psql(*a, **kw):
        if a[1].startswith('WITH'):
            events.append('delete')
        return db(*a, **kw)

    state = {'body': body or {}}
    ns = {
        'jsonify': lambda d: d, 'secrets': __import__('secrets'), 'time': time,
        'datetime': __import__('datetime').datetime,
        'threading': type('T', (), {'Thread': _Now, 'Lock': threading.Lock}),
        'request': type('R', (), {'get_json': staticmethod(lambda **kw: dict(state['body']))}),
        'os': type('O', (), {'path': type('P', (), {'exists': staticmethod(lambda p: installed)})}),
        'load_settings': lambda: {'tak_snapshots': []}, 'save_settings': lambda s: None,
        '_get_tak_deployment_config': lambda s: {'mode': mode},
        '_cotdb_managed': lambda cfg=None: managed,
        '_cotdb_managed_refusal': lambda action: ({'success': False, 'refused': action}, 400),
        '_require_admin_password': lambda d=None: None if password_ok else ({'success': False}, 403),
        '_cotdb_psql': psql, '_tak_snapshot': snap,
        '_tak_prune_snapshots': lambda source, keep: events.append(f'prune {source} {keep}'),
        '_rollback_status': {'running': False}, '_snapshot_status': {'running': False},
    }
    exec(_source(), ns)
    ns['_state'], ns['_events'], ns['_db'] = state, events, db
    return ns


def _preview(ns):
    return ns['takserver_cot_cleanup_preview_api']()


def _delete(ns, **over):
    p = _preview(ns)
    ns['_state']['body'] = {'types': ['positions'], 'preview_id': p['preview_id'], 'password': 'x', **over}
    return ns['takserver_cot_cleanup_delete_api']()


def test_preview_counts_each_type_and_the_mission_items_it_keeps():
    out = _preview(_ns())
    assert out['counts'] == {'positions': 40, 'chat': 153, 'markers': 5, 'other': 7}
    assert out['kept_in_missions'] == 13 and out['can_delete'] is True


def test_preview_deletes_nothing():
    ns = _ns()
    _preview(ns)
    assert not any('DELETE' in s for s in ns['_db'].sql) and ns['_events'] == []


@pytest.mark.parametrize('kw', [{'mode': 'external_db'}, {'managed': True}])
def test_a_database_the_console_cannot_snapshot_is_counted_but_not_deleted(kw):
    ns = _ns(**kw)
    out = _preview(ns)
    assert out['can_delete'] is False and 'safety snapshot' in out['blocked_reason']
    out = _delete(ns)
    assert out[1] == 400 and out[0]['refused'] == 'cleanup' and ns['_events'] == []


def test_without_the_mission_table_nothing_is_counted():
    ns = _ns(db=_Db(tables='cot_router'))
    out = _preview(ns)
    assert out[1] == 500 and 'mission' in out[0]['error']


def test_a_database_error_is_not_sent_to_the_browser():
    def refuse(*a, **kw):
        return False, 'ERROR: relation secret_layout does not exist'

    out = _preview(_ns(db=refuse))
    assert out[1] == 500 and 'secret_layout' not in out[0]['error']


@pytest.mark.parametrize('kw,over,code', [
    ({'password_ok': False}, {}, 403),
    ({}, {'types': []}, 400),
    ({}, {'types': ['positions', 'cot_router; DROP TABLE x']}, 400),
    ({}, {'types': 'positions'}, 400),
    ({}, {'preview_id': 'made-up'}, 409),
])
def test_delete_is_refused(kw, over, code):
    ns = _ns(**kw)
    out = _delete(ns, **over)
    assert out[1] == code and ns['_events'] == []


@pytest.mark.parametrize('busy', ['_rollback_status', '_snapshot_status', '_cot_cleanup_status'])
def test_delete_waits_for_other_work(busy):
    ns = _ns()
    p = _preview(ns)
    ns[busy]['running'] = True
    ns['_state']['body'] = {'types': ['chat'], 'preview_id': p['preview_id']}
    assert ns['takserver_cot_cleanup_delete_api']()[1] == 409 and ns['_events'] == []


def test_an_old_preview_is_not_used():
    ns = _ns()
    p = _preview(ns)
    ns['_cot_cleanup_status']['preview']['at'] -= 3600
    ns['_state']['body'] = {'types': ['chat'], 'preview_id': p['preview_id']}
    assert ns['takserver_cot_cleanup_delete_api']()[1] == 409 and ns['_events'] == []


@pytest.mark.parametrize('installed_after', [False])
def test_without_tak_server_both_routes_refuse(installed_after):
    ns = _ns(installed=installed_after)
    assert _preview(ns)[1] == 400
    assert ns['takserver_cot_cleanup_delete_api']()[1] == 400 and ns['_events'] == []


@pytest.mark.parametrize('snapshot', [(False, 'disk full'), (True, {'db_dump': False})])
def test_no_safety_snapshot_means_nothing_is_deleted(snapshot):
    ns = _ns(snapshot=snapshot)
    assert _delete(ns)['success'] is True
    assert ns['_events'] == ['snapshot pre-cleanup']
    assert ns['_cot_cleanup_status']['error'] is True
    assert 'Nothing was deleted' in ns['_cot_cleanup_log'][-1]


def test_delete_runs_in_batches_after_the_snapshot_and_inside_the_previewed_rows():
    ns = _ns(db=_Db(batches=['30|30|4000', '10|10|4900']))
    _delete(ns)
    assert ns['_events'] == ['snapshot pre-cleanup', 'prune pre-cleanup 2',
                             'delete', 'delete', 'delete']
    batches = [s for s in ns['_db'].sql if s.startswith('WITH')]
    assert all('cr.id <= 5000' in s and 'LIMIT 10000' in s for s in batches)
    assert ['cr.id > 0 ' in batches[0], 'cr.id > 4000 ' in batches[1], 'cr.id > 4900 ' in batches[2]] == [True] * 3
    assert ns['_cot_cleanup_status']['complete'] is True
    assert 'Done: 40 items deleted' in ns['_cot_cleanup_log'][-1]


def test_every_delete_statement_protects_mission_items_and_removes_what_hangs_on_a_row():
    ns = _ns(db=_Db(batches=['1|1|1', '0|0|0', '1|1|1']))
    _delete(ns, types=['chat'])
    router, chat = [s for s in ns['_db'].sql if s.startswith('WITH')][::2]
    for sql in (router, chat):
        assert 'NOT EXISTS (SELECT 1 FROM mission_uid mu WHERE mu.uid = cr.uid)' in sql
    for table in ('cot_thumbnail', 'cot_image', 'cot_link', 'data_feed_cot', 'cot_router'):
        assert f'DELETE FROM {table} WHERE' in router, table
    assert 'FROM cot_router_chat cr' in chat and 'cr.id <= 900' in chat
    assert 'DELETE FROM cot_image' not in chat


def test_a_failed_batch_says_how_far_it_got_and_how_to_undo():
    ns = _ns(db=_Db(batches=['30|30|4000', '!ERROR: disk full']))
    _delete(ns)
    log = ns['_cot_cleanup_log']
    assert ns['_cot_cleanup_status']['error'] is True
    assert 'disk full' in log[-2] and '30 items were already deleted' in log[-1]
    assert 'Database only' in log[-1] and 'pre-cleanup-' in log[-1]


_ROWS = [
    ('a-f-G-U-C', 'h-e', '<takv platform="ATAK"/>', 'positions'),
    ('a-f-G-U-C', 'm-g', '<detail/>', 'positions'),
    ('a-n-G', 'h-g-i-g-o', '<detail/>', 'markers'),
    ('b-m-p-s-m', 'h-e', '', 'markers'),
    ('u-d-f', 'h-e', None, 'markers'),
    ('b-t-f', 'h-g-i-g-o', '<detail/>', 'chat'),
    ('b-t-f-r', 'm-g', None, 'chat'),
    ('t-x-d-d', 'h-g-i-g-o', None, 'other'),
    ('b-r-f-h-c', None, None, 'other'),
    ('a-f-G', None, None, 'markers'),
    (None, None, None, 'other'),
]


@pytest.mark.parametrize('cot_type,how,detail,kind', _ROWS)
def test_each_item_is_exactly_one_type(cot_type, how, detail, kind):
    ns = _ns()
    con = sqlite3.connect(':memory:')
    con.execute('PRAGMA case_sensitive_like=ON')
    con.execute('CREATE TABLE cr (cot_type TEXT, how TEXT, detail TEXT)')
    con.execute('INSERT INTO cr VALUES (?,?,?)', (cot_type, how, detail))
    hit = [k for k in ns['_COT_CLEANUP_TYPES']
           if con.execute(f"SELECT count(*) FROM cr WHERE {ns['_cot_cleanup_where'](k)}").fetchone()[0]]
    assert hit == [kind]


def test_the_routes_need_a_login_and_delete_needs_the_password():
    for name in ('preview', 'delete', 'status'):
        at = APP.index(f'def takserver_cot_cleanup_{name}_api')
        assert '@login_required' in APP[at - 120:at], name
    refusal = APP[APP.index('def _cotdb_managed_refusal'):APP.index('def _cotdb_pg(')]
    assert "if action == 'cleanup':" in refusal and '_COT_CLEANUP_MANAGED_WHY' in refusal


def test_a_restore_is_refused_while_a_cleanup_runs():
    body = APP[APP.index('def takserver_rollback_api'):]
    body = body[:body.index('def takserver_rollback_log_api')]
    assert re.search(r"if _cot_cleanup_status\.get\('running'\):\s+return .*409", body)


def test_the_page_has_the_card_and_asks_for_the_password():
    card = HTML[HTML.index('<!-- Data Cleanup'):HTML.index('id="tak-uninstall-modal"')]
    assert '{% if tak_installed %}' in card and "takToggleSection('data-cleanup')" in card
    assert 'id="cleanup-password" type="password"' in HTML
    assert 'password:p.value' in HTML and '/api/takserver/cot-cleanup/delete' in HTML
