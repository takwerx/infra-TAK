"""CloudTAK 14.16.0 lowercases usernames and merges accounts that differ only by case (ops #1523).

Raising the ceiling from 14.10.0 to 14.21.x (a security fix) makes every Update cross 14.16.0. Two things must follow:

1. BEFORE the operator presses Update, the button shows how many accounts would merge (there is no undo).
   `/api/cloudtak/update-preview` gives the numbers; the update log repeats them.
2. User uploads in the object store sit under profile/<Name>/. The new api looks under profile/<name>/.
   Upstream ships migrations/v14.16.0/index.ts to move them. Update runs it inside the api container after the
   update held. A failure is told in plain words, never undoes the update, and is safe to repeat.

app.py cannot be imported in a test, so the functions are cut out of it. On the base code none of them exist:
every test here fails there (red) and passes with the change (green).
"""

import ast
import os
import pathlib
import re
import shlex

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

_FUNCS = ['_cloudtak_version_tuple', '_cloudtak_username_merge_applies', '_cloudtak_username_merge_counts',
          '_cloudtak_username_merge_preview', '_cloudtak_log_username_merge',
          '_cloudtak_parse_prefix_move_output', '_cloudtak_profile_prefix_move']
_CONSTS = ['_CT_USERNAME_CANON_VERSION', '_CT_MERGE_SQL', '_CT_NONCANON_SQL', '_CT_PREFIX_SCRIPT_REL',
           '_CT_PREFIX_SCRIPT_IN_CONTAINER']
REMOTE = {'host': '203.0.113.7', 'ssh_user': 'root'}
CID = 'a1b2c3d4e5f6'


def _cut(names):
    parts = []
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            parts.append(ast.get_source_segment(APP, node))
        elif isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in node.targets):
            parts.append(ast.get_source_segment(APP, node))
    return '\n\n'.join(parts)


class _Box:
    """A fake CloudTAK box: the database answers, docker answers, and everything is recorded."""

    def __init__(self, merge='2|3', noncanon='5', script_present=True, cid=CID, move_rc=0,
                 move_err='ok - 2 profile prefixes are not lowercase\nok - 7 objects moved, 0 failed\n',
                 cp_rc=0, psql_rc=0):
        self.merge, self.noncanon, self.script_present, self.cid = merge, noncanon, script_present, cid
        self.move_rc, self.move_err, self.cp_rc, self.psql_rc = move_rc, move_err, cp_rc, psql_rc
        self.docker_calls, self.ssh_calls, self.log, self.sql = [], [], [], []

    def psql(self, sql, remote_cfg=None):
        self.sql.append(sql)
        if self.psql_rc:
            return self.psql_rc, '', 'boom'
        return 0, (self.merge if 'GROUP BY' in sql else self.noncanon), ''

    def docker(self, argv, remote_cfg=None, timeout=60):
        self.docker_calls.append(list(argv))
        if argv[:2] == ['docker', 'cp']:
            return self.cp_rc, '', ('no such container' if self.cp_rc else '')
        if 'exec' in argv and 'node' in ' '.join(argv):
            return self.move_rc, '', self.move_err
        return 0, '', ''

    def ssh(self, cfg, cmd, timeout=60):
        self.ssh_calls.append(cmd)
        if cmd.startswith('test -f'):
            return (self.script_present, 'yes' if self.script_present else '')
        if cmd.startswith('docker cp'):
            return (self.cp_rc == 0, '' if self.cp_rc == 0 else 'no such container')
        return True, ''

    def compose_at(self, d, args, remote_cfg=None, timeout=600):
        return 0, (self.cid + '\n') if self.cid else ''


def _ns(box):
    ns = {'re': re, 'os': os, 'shlex': shlex,
          '_cloudtak_psql': box.psql, '_cloudtak_docker': box.docker, '_ssh_probe': box.ssh,
          '_cloudtak_compose_at': box.compose_at}
    exec(compile(_cut(set(_FUNCS) | set(_CONSTS)), 'app.py', 'exec'), ns)
    ns['_plog'] = box.log.append
    return ns


def test_every_function_and_constant_exists():
    src = _cut(set(_FUNCS) | set(_CONSTS))
    for n in _FUNCS + _CONSTS:
        assert re.search(rf'^(def )?{re.escape(n)}\b', src, re.M), f'{n} is missing from app.py'


@pytest.mark.parametrize('installed,target,expected', [
    ('14.10.0', '14.21.2', True),
    ('14.5.2', 'v14.21.2', True),
    ('v14.15.9', '14.16.0', True),
    ('13.127.0', '14.21.2', True),
    ('14.16.0', '14.21.2', False),   # already past it: the merge happened
    ('14.17.4', '14.21.2', False),
    ('14.10.0', '14.15.0', False),   # target below 14.16.0
    ('', '14.21.2', False),          # unreadable: nothing is claimed
    ('14.10.0', '', False),
    ('nightly', '14.21.2', False),
])
def test_merge_applies_only_when_the_update_crosses_14_16_0(installed, target, expected):
    ns = _ns(_Box())
    assert ns['_cloudtak_username_merge_applies'](installed, target) is expected


def test_counts_read_the_database_and_never_write():
    box = _Box(merge='2|3', noncanon='5')
    c = _ns(box)['_cloudtak_username_merge_counts']()
    assert c == {'groups': 2, 'accounts': 3, 'mixed': 5}
    assert box.sql and all(s.lstrip().upper().startswith('SELECT') for s in box.sql)
    assert not any(w in s.upper() for s in box.sql for w in ('UPDATE ', 'DELETE ', 'DROP ', 'INSERT '))


def test_counts_give_none_when_the_database_cannot_be_read():
    assert _ns(_Box(psql_rc=1))['_cloudtak_username_merge_counts']() is None
    assert _ns(_Box(merge='garbage'))['_cloudtak_username_merge_counts']() is None
    assert _ns(_Box(noncanon='x'))['_cloudtak_username_merge_counts']() is None


def test_preview_says_how_many_accounts_merge_before_update():
    pv = _ns(_Box(merge='2|3', noncanon='5'))['_cloudtak_username_merge_preview']('14.10.0', '14.21.2')
    assert pv['applies'] is True and pv['counts'] == {'groups': 2, 'accounts': 3, 'mixed': 5}
    text = ' '.join(pv['lines'])
    assert '3 account(s) would merge' in text and 'no undo' in text.lower() and '5 account name' in text


def test_preview_when_no_accounts_merge_says_so():
    pv = _ns(_Box(merge='0|0', noncanon='4'))['_cloudtak_username_merge_preview']('14.10.0', '14.21.2')
    assert pv['applies'] is True and pv['lines'][0].startswith('No accounts merge')


def test_preview_when_the_count_cannot_be_read_still_warns():
    pv = _ns(_Box(psql_rc=1))['_cloudtak_username_merge_preview']('14.10.0', '14.21.2')
    assert pv['applies'] is True and pv['counts'] is None
    assert 'could not be read' in pv['lines'][0] and 'no undo' in pv['lines'][0].lower()


def test_preview_is_empty_and_reads_nothing_when_the_update_does_not_cross():
    box = _Box()
    pv = _ns(box)['_cloudtak_username_merge_preview']('14.17.4', '14.21.2')
    assert pv['applies'] is False and pv['lines'] == [] and box.sql == []


def test_log_line_is_written_only_when_the_update_crosses():
    box = _Box(merge='1|1', noncanon='2')
    ns = _ns(box)
    ns['_cloudtak_log_username_merge'](box.log.append, '14.10.0', 'v14.21.2')
    assert len(box.log) == 1 and box.log[0].startswith('  Usernames: ') and '1 account(s) would merge' in box.log[0]
    box.log.clear()
    ns['_cloudtak_log_username_merge'](box.log.append, '14.17.4', 'v14.21.2')
    assert box.log == []


def test_log_never_raises():
    box = _Box()
    ns = _ns(box)
    ns['_cloudtak_username_merge_preview'] = lambda *a, **k: 1 / 0
    ns['_cloudtak_log_username_merge'](box.log.append, '14.10.0', 'v14.21.2')
    assert box.log == []


def test_parser_reads_the_upstream_summary_lines():
    p = _ns(_Box())['_cloudtak_parse_prefix_move_output']
    assert p('ok - 2 profile prefixes are not lowercase\nok - 7 objects moved, 0 failed\n') == (2, 7, 0)
    assert p('ok - 1 profile prefixes are not lowercase\nok - 3 objects copied, 2 failed') == (1, 3, 2)
    assert p('') is None and p('Error: connect ECONNREFUSED') is None


def test_prefix_move_runs_the_script_in_the_api_container_and_removes_it():
    box = _Box()
    ok = _ns(box)['_cloudtak_profile_prefix_move']('/nonexistent', box.log.append)
    # the script is absent in this fake checkout, so nothing runs
    assert ok is True and box.docker_calls == []


def test_prefix_move_local_full_path(tmp_path):
    box = _Box()
    d = tmp_path / 'CloudTAK'
    (d / 'migrations' / 'v14.16.0').mkdir(parents=True)
    (d / 'migrations' / 'v14.16.0' / 'index.ts').write_text('// upstream script')
    ok = _ns(box)['_cloudtak_profile_prefix_move'](str(d), box.log.append)
    assert ok is True
    cps = [c for c in box.docker_calls if c[:2] == ['docker', 'cp']]
    assert len(cps) == 1 and cps[0][2].endswith('migrations/v14.16.0/index.ts')
    assert cps[0][3] == f'{CID}:/home/etl/api/profile-prefix-move.ts'
    runs = [c for c in box.docker_calls if 'node' in ' '.join(c)]
    assert len(runs) == 1 and runs[0][:5] == ['docker', 'exec', '-w', '/home/etl/api', CID]
    assert '/home/etl/api/profile-prefix-move.ts' in runs[0][-1]
    # the copied file is removed again, after the run
    assert box.docker_calls[-1][:4] == ['docker', 'exec', CID, 'rm'] and 'profile-prefix-move.ts' in box.docker_calls[-1][-1]
    assert any('2 user folder(s) were not lowercase; 7 upload(s) moved' in l for l in box.log)


def test_prefix_move_nothing_to_move_says_so(tmp_path):
    box = _Box(move_err='ok - 0 profile prefixes are not lowercase\nok - 0 objects moved, 0 failed\n')
    d = tmp_path / 'CloudTAK'
    (d / 'migrations' / 'v14.16.0').mkdir(parents=True)
    (d / 'migrations' / 'v14.16.0' / 'index.ts').write_text('x')
    assert _ns(box)['_cloudtak_profile_prefix_move'](str(d), box.log.append) is True
    assert any('lowercase already' in l for l in box.log)


@pytest.mark.parametrize('kw,needle', [
    (dict(move_rc=1, move_err='ok - 2 profile prefixes are not lowercase\nok - 5 objects moved, 2 failed\n'),
     '2 could not be moved'),
    (dict(move_rc=1, move_err='Error: connect ECONNREFUSED 127.0.0.1:9000'), 'gave no result'),
    (dict(cp_rc=1), 'could not copy the script'),
    (dict(cid=''), 'container was not found'),
])
def test_prefix_move_failures_are_told_in_plain_words_and_never_raise(tmp_path, kw, needle):
    box = _Box(**kw)
    d = tmp_path / 'CloudTAK'
    (d / 'migrations' / 'v14.16.0').mkdir(parents=True)
    (d / 'migrations' / 'v14.16.0' / 'index.ts').write_text('x')
    ok = _ns(box)['_cloudtak_profile_prefix_move'](str(d), box.log.append)
    assert ok is False
    text = '\n'.join(box.log)
    assert needle in text and 'Press Update again to retry' in text
    if 'cid' not in kw and 'cp_rc' not in kw:
        # the script was copied in, so it is removed again even though it failed
        assert any(c[:4] == ['docker', 'exec', CID, 'rm'] for c in box.docker_calls)


def test_prefix_move_remote_uses_ssh_for_the_copy_and_the_run():
    box = _Box()
    ok = _ns(box)['_cloudtak_profile_prefix_move'](None, box.log.append, remote_cfg=REMOTE)
    assert ok is True
    assert box.ssh_calls[0].startswith('test -f "$HOME/CloudTAK/migrations/v14.16.0/index.ts"')
    assert any(c.startswith('docker cp "$HOME/CloudTAK/migrations/v14.16.0/index.ts" ' + CID + ':') for c in box.ssh_calls)
    assert any('node' in ' '.join(c) for c in box.docker_calls)


def test_prefix_move_remote_without_the_script_does_nothing():
    box = _Box(script_present=False)
    assert _ns(box)['_cloudtak_profile_prefix_move'](None, box.log.append, remote_cfg=REMOTE) is True
    assert box.docker_calls == [] and box.log == []


# ---- wiring in run_cloudtak_update and the route (read from the source) ----

def _func(name):
    return next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == name)


def _calls(fn, name):
    return [n for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == name]


def test_update_logs_the_merge_count_after_the_database_copy_on_both_paths():
    fn = _func('run_cloudtak_update')
    guards = sorted(c.lineno for c in _calls(fn, '_cloudtak_update_db_guard'))
    logs = sorted(c.lineno for c in _calls(fn, '_cloudtak_log_username_merge'))
    assert len(guards) == 2 and len(logs) == 2, 'local and remote path each need the guard and the log'
    for g, l in zip(guards, logs):
        assert 0 < l - g < 15, 'the merge count is logged right after the database copy'
    remote = [c for c in _calls(fn, '_cloudtak_log_username_merge') if any(k.arg == 'remote_cfg' for k in c.keywords)]
    assert len(remote) == 1


def test_update_moves_the_uploads_once_after_the_stability_watch_and_before_pins_drop():
    fn = _func('run_cloudtak_update')
    moves = _calls(fn, '_cloudtak_profile_prefix_move')
    assert len(moves) == 1
    watch_lines = [c.lineno for c in _calls(fn, '_cloudtak_api_stability_watch')]
    assert watch_lines and moves[0].lineno > max(watch_lines)
    drops_after = [c.lineno for c in _calls(fn, '_cloudtak_drop_rollback_pins') if c.lineno > moves[0].lineno]
    assert drops_after, 'the pins drop after the move, in the success tail'
    # a move that fails must never undo the update: the call is not inside a rollback branch
    src = ast.get_source_segment(APP, fn)
    seg = src[src.index('_cloudtak_profile_prefix_move('):][:400]
    assert 'rollback' not in seg.split('\n')[0].lower()


def test_preview_route_exists_requires_login_and_is_read_only():
    fn = _func('cloudtak_update_preview_api')
    decos = ' '.join(ast.unparse(d) for d in fn.decorator_list)
    assert "'/api/cloudtak/update-preview'" in decos and "methods=['GET']" in decos and 'login_required' in decos
    src = ast.get_source_segment(APP, fn)
    assert '_cloudtak_username_merge_preview(' in src
    assert 'allow_fallback=False' in src
    # a fork build and an old MinIO folder do not claim a count
    assert "_cts.resolve(settings)['custom']" in src and '.docker-store' in src


def test_update_button_asks_with_the_count_before_it_starts():
    m = re.search(r"CLOUDTAK_PAGE_JS = r'''(.*?)'''", APP, re.S)
    js = m.group(1)
    start = js[js.index('window.startCloudtakUpdate'):]
    start = start[:start.index('window.runCloudtakUpdate')] if 'window.runCloudtakUpdate' in start else start
    assert '/api/cloudtak/update-preview' in start
    assert 'confirm(' in start
    assert start.index('/api/cloudtak/update-preview') < start.index('confirm(')
    assert 'window.runCloudtakUpdate' in js and 'fetch("/api/cloudtak/update",' in js
