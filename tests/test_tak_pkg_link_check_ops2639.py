# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #2639: a package install does not start while a link below /opt/tak leads out of it.

The TAK Server and Federation Hub packages install as root (dpkg or rpm, and the vendor's
install scripts) and write below /opt/tak by name. Before a job installs one, root looks
for a link below the folder whose target can lead out of it. If there is one, or if the
check does not finish, the job stops with `✗ Stopped before any change` and installs nothing.

The rule: a link passes only when its target stays below the folder by its text alone
(relative with no `..` part, or `/opt/tak/...` with no `..` part). The vendor packages
ship no links, so a normal box passes.

Red on the base commit (the helper does not exist and each job goes on to its install),
green with the change.
"""
import ast
import fnmatch
import functools
import importlib.util
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(APP)
_FNS = {n.name: n for n in _TREE.body if isinstance(n, ast.FunctionDef)}
_CONSTS = ('_TAK_TREE_ROOT', '_TAK_LINK_MARK', '_TAK_LINK_END', '_TAK_LINK_NONE', '_TAK_LINK_FIND')
STOP = '✗ Stopped before any change'


@functools.lru_cache(maxsize=None)
def _fn(name):
    return ast.get_source_segment(APP, _FNS[name])


@functools.lru_cache(maxsize=None)
def _const(name):
    for n in _TREE.body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets):
            return ast.get_source_segment(APP, n)
    raise KeyError(name)


class _Boom(Exception):
    pass


class _Run:
    """Stand-in for subprocess: records each call and gives the scripted answer."""
    TimeoutExpired = subprocess.TimeoutExpired

    def __init__(self, stdout=b'', stderr=b'', rc=0, exc=None):
        self.calls, self._a, self._exc = [], (stdout, stderr, rc), exc

    def run(self, argv, **kw):
        self.calls.append((argv, kw))
        if self._exc:
            raise self._exc
        out, err, rc = self._a
        return subprocess.CompletedProcess(argv, rc, out, err)


def _ns(run=None, root=None, tree_exists=True):
    """The helper with the constants, a stand-in subprocess, and no privilege wrapper."""
    class _Os:
        @staticmethod
        def lstat(p):
            if not tree_exists:
                raise FileNotFoundError(p)
            return object()
    ns = {'os': os if root else _Os, 're': re, 'shlex': shlex,
          'subprocess': run if run is not None else subprocess,
          '_sudo_wrap': lambda cmd: ['WRAPPED'] + list(cmd) if run is not None else list(cmd)}
    for c in _CONSTS:
        src = _const(c)
        if root and c == '_TAK_TREE_ROOT':
            src = '_TAK_TREE_ROOT = %r' % str(root)
        exec(compile(src, 'app.py', 'exec'), ns)
    for f in ('_tak_pkg_link_text', '_tak_pkg_link_refusal'):
        exec(compile(_fn(f), 'app.py', 'exec'), ns)
    return ns


def _local(stdout=b'', stderr=b'', rc=0, exc=None, tree_exists=True):
    run = _Run(stdout, stderr, rc, exc)
    return _ns(run, tree_exists=tree_exists)['_tak_pkg_link_refusal'](), run


# ── this host ─────────────────────────────────────────────────────────────────

def test_a_link_that_leads_out_stops_the_job_and_is_named():
    msg, run = _local(b'LINK /opt/tak/federation-hub/certs\n')
    assert msg.startswith(STOP + ': /opt/tak/federation-hub/certs is a link')
    assert 'Remove the link' in msg and len(run.calls) == 1


def test_no_link_lets_the_job_go_on():
    msg, run = _local(b'')
    assert msg == '' and len(run.calls) == 1


def test_a_first_install_with_no_folder_passes_and_runs_nothing():
    msg, run = _local(b'LINK x\n', tree_exists=False)
    assert msg == '' and run.calls == []


def test_the_search_runs_as_root_through_the_privilege_wrapper_with_no_shell():
    _msg, run = _local(b'')
    argv, kw = run.calls[0]
    ns = _ns(_Run())
    assert argv == ['WRAPPED'] + list(ns['_TAK_LINK_FIND'])
    assert not kw.get('shell') and kw.get('timeout') and kw.get('capture_output')
    assert not kw.get('text')        # bytes: a name that is not UTF-8 cannot raise in the reader


@pytest.mark.parametrize('kw', [
    {'rc': 1, 'stderr': b"find: '/opt/tak/': Permission denied\n"},
    {'rc': 127, 'stderr': b'sudo: find: command not found\n'},
    {'rc': 1, 'stderr': b'DENIED: find flag not allowed\n'},
    {'exc': subprocess.TimeoutExpired('find', 120)},
    {'exc': OSError('no such program')},
])
def test_a_search_that_does_not_finish_stops_the_job(kw):
    msg, _run = _local(**kw)
    assert msg.startswith(STOP) and 'did not finish' in msg and 'Nothing was installed' in msg


def test_a_link_is_a_refusal_even_when_the_search_also_failed():
    msg, _run = _local(b'LINK /opt/tak/logs\n', b'find: x: Permission denied\n', rc=1)
    assert 'is a link' in msg and '/opt/tak/logs' in msg


@pytest.mark.parametrize('name', [
    b'/opt/tak/a/<b>x</b>', b'/opt/tak/a/$(id)`id`', b'/opt/tak/a/new\nline', b'/opt/tak/a/tab\there',
    b'/opt/tak/a/\xff\xfe', b'/opt/tak/a/\x1b[2Jx', b'/opt/tak/a/' + b'n' * 5000,
])
def test_a_name_made_to_confuse_cannot_hide_the_link_or_put_markup_in_the_log(name):
    msg, _run = _local(b'LINK ' + name + b'\n')
    assert msg.startswith(STOP) and 'link' in msg
    assert not re.search(r'[<>`$\n\t\x1b]', msg) and len(msg) < 700


def test_many_links_show_five_names_and_the_count_of_the_rest():
    msg, _run = _local(b''.join(b'LINK /opt/tak/l%d\n' % i for i in range(12)))
    assert '/opt/tak/l4' in msg and '/opt/tak/l5' not in msg and 'and 7 more' in msg and 'are links' in msg


def test_the_reader_never_raises():
    class _Bad:
        @staticmethod
        def run(*a, **k):
            return object()          # no stdout, no returncode
    assert _ns(_Bad)['_tak_pkg_link_refusal']().startswith(STOP)


# ── another host (remote hub, database host) ──────────────────────────────────

def _remote(ok, out, where='the hub host'):
    seen = []
    msg = _ns(_Run())['_tak_pkg_link_refusal'](lambda c: (seen.append(c) or (ok, out)), where=where)
    return msg, seen


@pytest.mark.parametrize('out', ['TAKLINK-END', 'TAKLINK-NONE', 'Warning: banner text\nTAKLINK-END\n'])
def test_remote_host_passes_only_with_the_end_mark(out):
    msg, seen = _remote(True, out)
    assert msg == '' and len(seen) == 1


@pytest.mark.parametrize('ok,out', [
    (True, ''), (True, None), (True, 'ok'), (True, 'TAKLINK-END\nmore text'),
    (False, 'TAKLINK-END'), (False, 'sudo: a password is required\n'), (False, 'ssh: connect timed out'),
])
def test_remote_host_without_a_clean_end_mark_stops_the_job(ok, out):
    msg, _seen = _remote(ok, out)
    assert msg.startswith(STOP) and 'did not finish' in msg and 'on the hub host' in msg


@pytest.mark.parametrize('ok,out', [
    (True, 'LINK /opt/tak/federation-hub/certs\nTAKLINK-END'),
    (False, 'find: x: Permission denied\nLINK /opt/tak/federation-hub/certs'),
    (True, 'LINK /opt/tak/a/x\nTAKLINK-END\nTAKLINK-END'),
])
def test_remote_host_with_a_link_stops_the_job_and_names_the_host(ok, out):
    msg, _seen = _remote(ok, out)
    assert msg.startswith(STOP) and 'is a link' in msg and 'on the hub host' in msg


def test_remote_runner_that_raises_stops_the_job():
    def boom(cmd):
        raise _Boom('ssh')
    assert _ns(_Run())['_tak_pkg_link_refusal'](boom, where='x').startswith(STOP)


def test_remote_command_is_one_root_shell_with_every_word_quoted():
    _msg, seen = _remote(True, 'TAKLINK-END')
    words = shlex.split(seen[0])
    assert words[:3] == ['sudo', 'sh', '-c'] and len(words) == 4
    script = words[3]
    ns = _ns(_Run())
    assert ' '.join(shlex.quote(a) for a in ns['_TAK_LINK_FIND']) in script
    assert subprocess.run(['sh', '-n', '-c', script]).returncode == 0      # it parses
    # No folder: the script says so and does not run find.
    none = script.replace('/opt/tak', '/nonexistent-ops2639')
    r = subprocess.run(['sh', '-c', none], capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout.strip() == 'TAKLINK-NONE'


# ── the rule ──────────────────────────────────────────────────────────────────

OUT = ['/srv/out', '/etc/profile.d', '..', '../x', '../../etc', 'b/..', 'b/../../../etc', '/opt/tak/../etc',
       '/opt/takx', '/opt/tak', '//etc', '/opt/tak/a/..', './../x']
IN = ['b', 'b/c', './b', '/opt/tak/a/b', '/opt/tak/certs/files', '..x', 'b/..x/c', 'x..', '...', 'a..b/c']


def _find_says_out(argv, target):
    """What the find expression does with a link text (GNU -lname: fnmatch, `*` matches `/`)."""
    expr = list(argv[argv.index('(') + 1:argv.index(')')])
    assert expr[:5] == ['-lname', '/*', '!', '-lname', '/opt/tak/*']
    hit = fnmatch.fnmatchcase(target, expr[1]) and not fnmatch.fnmatchcase(target, expr[4])
    rest = expr[5:]
    assert rest[0::3] == ['-o'] * (len(rest) // 3) and rest[1::3] == ['-lname'] * (len(rest) // 3)
    return hit or any(fnmatch.fnmatchcase(target, p) for p in rest[2::3])


@pytest.mark.parametrize('target', OUT)
def test_rule_refuses_a_target_that_can_lead_out(target):
    assert _find_says_out(_ns(_Run())['_TAK_LINK_FIND'], target)


@pytest.mark.parametrize('target', IN)
def test_rule_allows_a_target_that_stays_below_the_folder(target):
    assert not _find_says_out(_ns(_Run())['_TAK_LINK_FIND'], target)


def test_the_search_reads_and_prints_only():
    argv = _ns(_Run())['_TAK_LINK_FIND']
    assert argv[:2] == ('find', '/opt/tak/')          # the slash: /opt/tak may itself be a link
    assert not [a for a in argv if a.startswith(('-exec', '-ok', '-delete', '-fprint', '-fls'))]
    assert argv[-2:] == ('-printf', 'LINK %p\\n') and '-L' not in argv and '-follow' not in argv


def test_the_broker_lets_a_console_that_is_not_root_run_the_search():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops2639',
                                                  ROOT / 'broker' / 'takwerx_broker.py')
    B = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(B)
    B.check_exec(list(_ns(_Run())['_TAK_LINK_FIND']))      # raises Denied when refused


GNU_FIND = bool(shutil.which('find')) and sys.platform.startswith('linux')


def _plant(root, outside, seen_as=None):
    (root / 'a' / 'b').mkdir(parents=True)
    (root / 'federation-hub').mkdir()
    outside.mkdir()
    for name, target in (('ok_rel', 'b'), ('ok_abs', str((seen_as or root) / 'a' / 'b')), ('ok_dots', '..x'),
                         ('ok_mid', 'b/..x/c')):
        os.symlink(target, root / 'a' / name)
    (root / 'a' / 'LINK not-a-link').write_text('x')


@pytest.mark.skipif(not GNU_FIND, reason='needs GNU find (-lname, -printf)')
@pytest.mark.parametrize('remote', [False, True])
def test_real_find_passes_a_clean_tree_and_refuses_each_link_that_leads_out(tmp_path, remote):
    root, outside = tmp_path / 'tak', tmp_path / 'outside'
    _plant(root, outside)
    ns = _ns(root=root)

    def on_host(cmd):                       # same answer shape as _ssh_probe
        assert cmd.startswith('sudo sh -c ')
        r = subprocess.run(cmd[len('sudo '):], shell=True, capture_output=True, text=True)
        return (True, r.stdout.strip()) if r.returncode == 0 else (False, r.stderr + '\n' + r.stdout)

    def check():
        return ns['_tak_pkg_link_refusal'](on_host, where='the hub host') if remote \
            else ns['_tak_pkg_link_refusal']()
    assert check() == ''
    bad = (('federation-hub/certs', str(outside)), ('a/up', '../../outside'), ('a/dd', '..'),
           ('a/tail', 'b/..'), ('a/mid', 'b/../../../outside'), ('a/absdd', str(root) + '/../outside'),
           ('a/twin', str(root) + 'x'), ('a/new\nline', str(outside)), ('a/deep/er/x', '/etc'))
    for rel, target in bad:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, p)
        msg = check()
        assert msg.startswith(STOP) and 'link' in msg, (rel, target, msg)
        if '\n' not in rel:
            assert str(p) in msg
        os.unlink(p)
        assert check() == ''
    assert list(outside.iterdir()) == []            # the check wrote nothing through a link


@pytest.mark.skipif(not GNU_FIND, reason='needs GNU find (-lname, -printf)')
def test_real_find_follows_a_folder_that_is_itself_a_link_and_fails_closed_when_it_is_gone(tmp_path):
    real, outside = tmp_path / 'bundle', tmp_path / 'outside'
    root = tmp_path / 'tak'
    _plant(real, outside, seen_as=root)
    os.symlink(real, root)                          # the Docker install shape
    ns = _ns(root=root)
    assert ns['_tak_pkg_link_refusal']() == ''
    os.symlink(str(outside), real / 'federation-hub' / 'certs')
    assert 'federation-hub/certs' in ns['_tak_pkg_link_refusal']()
    os.unlink(root)
    os.symlink(tmp_path / 'missing', root)          # a link to nothing: the search cannot finish
    assert 'did not finish' in ns['_tak_pkg_link_refusal']()
    os.unlink(root)
    assert ns['_tak_pkg_link_refusal']() == ''      # no folder at all: first install


# ── the jobs ──────────────────────────────────────────────────────────────────

def _update_ns(local='', remote=''):
    calls = []

    def helper(run_remote=None, where=''):
        calls.append(where or 'local')
        if run_remote is not None:
            calls.append(run_remote('CMD'))
            return remote
        return local
    ns = {'_tak_pkg_link_refusal': helper, 'calls': calls,
          '_ssh_probe': lambda s1, cmd, timeout=15: ('probe', s1, cmd, timeout)}
    exec(compile(_fn('_tak_update_link_refusal'), 'app.py', 'exec'), ns)
    return ns


@pytest.mark.parametrize('kind', ['upgrade', 'upgrade (rpm)', '5.8 migration', '5.9 repair'])
def test_update_on_one_server_checks_this_host(kind):
    ns = _update_ns(local='NO')
    assert ns['_tak_update_link_refusal'](kind, ('/x/pkg.deb',), {}) == 'NO' and ns['calls'] == ['local']


@pytest.mark.parametrize('kind', ['upgrade (container)', '5.8 migration (container)'])
def test_container_update_is_not_checked(kind):
    ns = _update_ns(local='NO', remote='NO')
    assert ns['_tak_update_link_refusal'](kind, ('/x/pkg.zip',), {}) == '' and ns['calls'] == []


@pytest.mark.parametrize('kind', ['upgrade (two-server)', 'upgrade (two-server, rpm)',
                                  '5.8 migration (two-server)'])
def test_two_server_update_checks_this_host_and_then_the_database_host(kind):
    s1 = {'host': 'db'}
    ns = _update_ns(remote='NO-DB')
    assert ns['_tak_update_link_refusal'](kind, ('/c.deb', '/d.deb', s1, {}), {}) == 'NO-DB'
    assert ns['calls'] == ['local', 'the database host', ('probe', s1, 'CMD', 120)]
    ns = _update_ns(local='NO-LOCAL', remote='NO-DB')
    assert ns['_tak_update_link_refusal'](kind, ('/c.deb', '/d.deb', s1, {}), {}) == 'NO-LOCAL'
    assert ns['calls'] == ['local']


def test_two_server_update_with_no_database_host_is_not_a_pass():
    ns = _update_ns()
    ns['_tak_update_link_refusal']('upgrade (two-server)', ('/c.deb', '/d.deb'), {})
    assert ns['calls'][-1][0] is False          # the runner answers "failed", so the reader refuses


def test_every_update_kind_the_console_starts_is_covered_by_the_test_lists():
    kinds = set(re.findall(r"_tak_update_job\('([^']+)'", APP))
    assert kinds == {'upgrade', 'upgrade (rpm)', '5.8 migration', '5.9 repair', 'upgrade (container)',
                     '5.8 migration (container)', 'upgrade (two-server)', 'upgrade (two-server, rpm)',
                     '5.8 migration (two-server)'}


def _job(refusal):
    seen = {'target': 0, 'chmod': 0, 'record': [], 'finish': 0}
    import datetime as _dt
    import secrets
    import threading
    import time
    ns = {'time': time, 'secrets': secrets, 'threading': threading, 'datetime': _dt.datetime,
          '_mod_result_start': lambda *a, **k: None, '_mod_result_versions': lambda *a, **k: None,
          '_get_takserver_version_info': lambda: {},
          '_tak_update_link_refusal': lambda kind, a, kw: refusal,
          '_coreconfig_private_after_tak_change': lambda log: seen.__setitem__('chmod', seen['chmod'] + 1),
          '_tak_update_record': lambda kind, pkg, log, status, started, exc=None, running=False, run_id=None:
              running or seen['record'].append((dict(status), list(log), exc)),
          '_tracked_finish': lambda *a, **k: seen.__setitem__('finish', seen['finish'] + 1)}
    exec(compile(_fn('_tak_update_job'), 'app.py', 'exec'), ns)
    log, status = [], {'running': True, 'complete': False, 'error': False}

    def target(pkg):
        seen['target'] += 1
        status.update({'running': False, 'complete': True})
    ns['_tak_update_job']('upgrade', target, log, status)('/x/pkg.deb')
    return seen, log, status


def test_refused_update_does_not_start_the_worker_and_is_recorded_as_failed():
    seen, log, status = _job(STOP + ': /opt/tak/logs is a link')
    assert seen['target'] == 0 and seen['chmod'] == 0
    assert status == {'running': False, 'complete': False, 'error': True}
    assert len(log) == 1 and STOP in log[0] and re.match(r'\[\d\d:\d\d:\d\d\] ', log[0])
    assert len(seen['record']) == 1 and seen['record'][0][0]['error'] is True and seen['finish'] == 1


def test_update_with_no_refusal_runs_as_before():
    seen, log, status = _job('')
    assert seen['target'] == 1 and seen['chmod'] == 1 and seen['finish'] == 1
    assert status['complete'] is True and status['error'] is False and log == []


def test_hub_job_stops_on_a_link_before_it_changes_the_host():
    def boom(*a, **k):
        raise _Boom('touched the host')
    asked = []

    def module_run(cfg, cmd, timeout=None):
        asked.append((cmd, timeout))
        if len(asked) > 1:
            raise _Boom('a second command reached the host')
        return True, 'LINK /opt/tak/federation-hub/certs\nTAKLINK-END'
    import datetime as _dt
    log, status = [], {'running': True}
    ns = _ns(_Run())
    ns.update({'datetime': _dt.datetime, 'load_settings': lambda: {},
               '_get_fedhub_deployment_config': lambda s: {'target_mode': 'remote', 'deployed': True,
                                                           'remote': {'host': 'hub'}},
               '_takserver_installed_local': lambda: False, '_fedhub_host_refusal': lambda cfg: None,
               '_get_unattended_upgrades_status_remote': boom, '_run_unattended_upgrades_remote': boom,
               '_find_fedhub_deb_in_uploads': boom, '_module_run': module_run, '_fedhub_copy_file': boom,
               '_fedhub_read_state': boom})
    exec(compile(_fn('_fedhub_run_remote_package_install'), 'app.py', 'exec'), ns)
    ns['_fedhub_run_remote_package_install'](log, status, phase_label='Update')
    assert any(STOP in l and '/opt/tak/federation-hub/certs' in l and 'on the hub host' in l for l in log), log
    assert status['error'] is True and status['running'] is False and status['complete'] is True
    assert len(asked) == 1 and asked[0][0].startswith('sudo sh -c ') and asked[0][1] == 120


def test_local_hub_job_checks_this_host():
    def boom(*a, **k):
        raise _Boom('touched the host')
    import datetime as _dt
    log, status = [], {'running': True}
    run = _Run(b'LINK /opt/tak/federation-hub/certs\n')
    ns = _ns(run)
    ns.update({'datetime': _dt.datetime, 'load_settings': lambda: {},
               '_get_fedhub_deployment_config': lambda s: {'target_mode': 'local', 'deployed': True},
               '_takserver_installed_local': lambda: False, '_fedhub_host_refusal': lambda cfg: None,
               '_find_fedhub_deb_in_uploads': boom, '_module_run': boom, '_fedhub_copy_file': boom,
               '_fedhub_read_state': boom})
    exec(compile(_fn('_fedhub_run_remote_package_install'), 'app.py', 'exec'), ns)
    ns['_fedhub_run_remote_package_install'](log, status, phase_label='Update')
    assert any(STOP in l and 'federation-hub/certs' in l for l in log), log
    assert status['error'] is True and len(run.calls) == 1


@pytest.mark.parametrize('fn,before', [
    ('_fedhub_run_remote_package_install', '_get_unattended_upgrades_status_remote('),
    ('run_takserver_deploy', 'wait_for_package_lock()'),
    ('takserver_two_server_deploy_server_two', '_fetch_db_password_from_server_one('),
    ('_setup_server_one', "_ssh_probe(s1, '. /etc/os-release"),
    ('_tak_update_job', 'target(*a, **kw)'),
])
def test_each_job_that_installs_a_package_checks_before_its_first_step(fn, before):
    src = _fn(fn)
    name = '_tak_update_link_refusal(' if fn == '_tak_update_job' else '_tak_pkg_link_refusal('
    assert name in src and src.index(name) < src.index(before)


def test_server_one_setup_stops_on_a_link_and_skips_the_check_with_no_package():
    asked = []

    def probe(s1, cmd, timeout=15):
        asked.append(cmd)
        if len(asked) > 1:
            raise _Boom('a second command reached Server One')
        return True, 'LINK /opt/tak/db-utils\nTAKLINK-END'
    ns = _ns(_Run())
    ns.update({'_valid_core_ip': lambda ip: True, '_ssh_probe': probe})
    exec(compile(_fn('_setup_server_one'), 'app.py', 'exec'), ns)
    ok, log, pw = ns['_setup_server_one']({'host': 'db'}, '10.0.0.2', 5432,
                                          db_pkg_path='/x/takserver-database.deb', db_pkg_name='d.deb')
    assert ok is False and pw == '' and STOP in log[0] and 'on Server One' in log[0] and len(asked) == 1
    asked.clear()
    with pytest.raises(_Boom):                  # no package: no check; the old first step runs
        ns['_ssh_probe'] = lambda s1, cmd, timeout=15: (asked.append(cmd), (_ for _ in ()).throw(_Boom()))[1]
        ns['_setup_server_one']({'host': 'db'}, '10.0.0.2', 5432)
    assert len(asked) == 1 and 'os-release' in asked[0]
