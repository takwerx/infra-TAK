# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""10.5.0 T8: TAK Server 5.9 keeps listing the subscription row of a CLOSED connection.

Measured on a 5.9-RELEASE24 box (Rocky 9, Mon Dec 7, 2026): after 300 short TLS connections
GET /Marti/api/subscriptions/all (HTTP 200) still listed some of the closed ones, with groups [] and a
clientUid, and `ss` had no socket for them; live connections matched `ss` on (ipAddress, port). 5.8
answered 500 there. Our readers (the console's client sessions, Guard Dog's session watcher and metrics
collector) must neither count nor act on those rows, on a native 5.9 box only: 5.8 and older and Docker TAK
keep exactly what they had.
"""

import ast
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
WATCH = (REPO / 'scripts' / 'guarddog' / 'tak-session-watch.sh').read_text(encoding='utf-8')


def _seg(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets):
            return ast.get_source_segment(APP, n)
    raise AssertionError(name + ' not found in app.py')


def _ns(names, **extra):
    ns = {'re': re}
    ns.update(extra)
    exec(compile('\n\n'.join(_seg(n) for n in names), 'app.py', 'exec'), ns)
    return ns


LIVE = {'subscriptionUid': 'tls:302', 'ipAddress': ' 203.0.113.7', 'port': '35294', 'groups': [{'name': 'Red'}],
        'clientUid': 'ANDROID-1', 'username': 'amy'}
CLOSED = {'subscriptionUid': 'tls:55', 'ipAddress': ' 203.0.113.9', 'port': '50294', 'groups': [],
          'clientUid': 'ANDROID-2', 'username': 'bob'}
PEERS = {'203.0.113.7:35294'}


def _drop():
    return _ns(['_TAK_LOCAL_PEER_RE', '_tak_norm_peer_host', '_tak_drop_closed_subscriptions'])['_tak_drop_closed_subscriptions']


def test_with_nothing_to_check_every_row_stays():
    assert _drop()([LIVE, CLOSED], None) == [LIVE, CLOSED]


def test_a_closed_row_is_dropped_and_a_live_one_kept():
    assert _drop()([LIVE, CLOSED], PEERS) == [LIVE]


def test_rows_that_cannot_be_judged_are_kept_never_dropped():
    local = dict(CLOSED, ipAddress='127.0.0.1')
    docker = dict(CLOSED, ipAddress='172.18.0.5')
    udp = dict(CLOSED, subscriptionUid='udp:9')
    badport = dict(CLOSED, port='')
    noip = dict(CLOSED, ipAddress='')
    odd = 'not a row'
    rows = [local, docker, udp, badport, noip, odd]
    assert _drop()(rows, PEERS) == rows


def test_an_ipv4_mapped_peer_matches_its_plain_address():
    row = dict(LIVE, ipAddress='::ffff:203.0.113.7')
    assert _drop()([row], PEERS) == [row]


def _peers(version, container=False, ss_rc=0, ss_out=''):
    calls = []

    def _run(argv, **kw):
        calls.append(argv)
        return types.SimpleNamespace(returncode=ss_rc, stdout=ss_out, stderr='')

    ns = _ns(['_TAK_VER_RE', '_tak_artifact_version', '_os_upgrade_tak_version_tuple', '_TAK_JAVA25_FROM',
              '_tak_version_tuple_of', '_TAK_STALE_SUBS_FROM', '_TAK_LOCAL_PEER_RE', '_tak_norm_peer_host',
              '_tak_live_peer_addrs'],
             os=__import__('os'), subprocess=types.SimpleNamespace(run=_run),
             _tak_is_container=lambda: container,
             _get_takserver_version_info=lambda: {'version': version})
    return ns['_tak_live_peer_addrs'](), calls


SS = ('0 0 [::ffff:203.0.113.5]:8089 [::ffff:203.0.113.7]:35294\n'
      '0 0 10.0.0.4:8089 198.51.100.2:41000\n')


def test_a_native_59_box_reads_the_open_sockets():
    got, calls = _peers('5.9-RELEASE24', ss_out=SS)
    assert got == {'203.0.113.7:35294', '198.51.100.2:41000'} and len(calls) == 1


@pytest.mark.parametrize('version', ['5.8-RELEASE105', '5.7-RELEASE43', ''])
def test_58_and_older_never_ask_ss_and_keep_every_row(version):
    got, calls = _peers(version, ss_out=SS)
    assert got is None and calls == []


def test_a_docker_box_never_filters():
    got, calls = _peers('5.9-RELEASE24', container=True, ss_out=SS)
    assert got is None and calls == []


def test_an_unreadable_ss_keeps_every_row():
    assert _peers('5.9-RELEASE24', ss_rc=1)[0] is None


def test_the_console_session_list_leaves_out_a_closed_row_on_59():
    ns = _ns(['_TAK_LOCAL_PEER_RE', '_tak_norm_peer_host', '_tak_drop_closed_subscriptions', '_tak_client_sessions'],
             _TAK_MARTI_API='x', _tak_live_peer_addrs=lambda: PEERS,
             _tak_admin_marti_get=lambda url, timeout=20: ({'data': [LIVE, CLOSED]}, None))
    got = ns['_tak_client_sessions']()
    assert [g['uid'] for g in got] == ['tls:302']
    ns['_tak_live_peer_addrs'] = lambda: None                 # a 5.8 box: both rows, as before
    assert [g['uid'] for g in ns['_tak_client_sessions']()] == ['tls:302', 'tls:55']


# ── Guard Dog's session watcher: its python block, run for real ──────────────────────────────────

def _watch_py():
    m = re.search(r"python3 -c '\n(.*?)\n' 2>/dev/null\)\nEOF", WATCH, re.S)
    assert m, 'the subscription parser block moved'
    return m.group(1)


def _watch(rows, dead_noise, peer_addrs='203.0.113.7:35294'):
    import os
    env = dict(os.environ, PEER_IPS='203.0.113.7', PEER_ADDRS=peer_addrs, SEEN_LEFT='',
               DEAD_NOISE='1' if dead_noise else '0')
    r = subprocess.run([sys.executable, '-c', _watch_py()], input=json.dumps({'data': rows}),
                       capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode == 0, r.stderr
    f = r.stdout.split()
    assert len(f) == 17, r.stdout
    return dict(subs=int(f[0]), groupless=int(f[1]), topn=int(f[5]), dead=int(f[16]))


def _row(uid, port, groups, client='ANDROID-2', ip='203.0.113.9'):
    return {'subscriptionUid': uid, 'ipAddress': ip, 'port': port, 'clientUid': client, 'username': 'bob',
            'takClient': 'ATAK', 'takVersion': '5.9.0', 'lastReportDiffMilliseconds': 900000, 'groups': groups}


CH = [{'name': 'Red', 'direction': 'IN'}, {'name': 'Red', 'direction': 'OUT'}]


def test_the_watcher_counts_closed_rows_on_58_as_it_always_did():
    rows = [_row('tls:1', '35294', CH, 'ANDROID-1', '203.0.113.7')] + [_row('tls:%d' % n, str(50000 + n), []) for n in range(2, 6)]
    r = _watch(rows, dead_noise=False)
    assert r['subs'] == 5 and r['groupless'] == 4 and r['topn'] == 4 and r['dead'] == 0


def test_the_watcher_leaves_closed_rows_out_of_every_count_on_59():
    rows = [_row('tls:1', '35294', CH, 'ANDROID-1', '203.0.113.7')] + [_row('tls:%d' % n, str(50000 + n), []) for n in range(2, 6)]
    r = _watch(rows, dead_noise=True)
    assert r == {'subs': 1, 'groupless': 0, 'topn': 1, 'dead': 4}


def test_the_watcher_still_alerts_on_a_live_row_with_no_channel_on_59():
    rows = [_row('tls:1', '35294', [], 'ANDROID-1', '203.0.113.7')]
    assert _watch(rows, dead_noise=True)['groupless'] == 1


def test_the_watcher_loads_the_guard_dog_library_so_the_59_filter_can_switch_on(tmp_path):
    # The filter asks gd_is_container and gd_tak_expected_java, which live in _gd-tak-lib.sh. The watcher never
    # sourced that file, so on a real 5.9 box DEAD_NOISE stayed 0 and closed rows were counted (seen on a 5.9 Rocky
    # box: the CHECK line had no stale_rows field). Run the watcher's own prelude and decision for real.
    import os
    lib = REPO / 'scripts' / 'guarddog' / '_gd-tak-lib.sh'
    src = [l for l in WATCH.splitlines() if re.match(r'\s*source\s+/opt/tak-guarddog/_gd-tak-lib\.sh', l)]
    assert src, 'tak-session-watch.sh does not source _gd-tak-lib.sh'
    assert WATCH.index(src[0]) < WATCH.index('DEAD_NOISE=0')
    block = WATCH[WATCH.index('DEAD_NOISE=0'):]
    block = block[:block.index('\nfi\n') + 4]
    fake = tmp_path / 'bin'
    fake.mkdir()
    (fake / 'dpkg-query').write_text('#!/bin/sh\necho "$FAKE_TAK_VERSION"\n')
    (fake / 'dpkg-query').chmod(0o755)
    script = src[0].replace('/opt/tak-guarddog/_gd-tak-lib.sh', str(lib)) + '\n' + block + '\necho "DEAD_NOISE=$DEAD_NOISE"\n'
    def run(version):
        env = dict(os.environ, PATH=str(fake) + os.pathsep + os.environ['PATH'], FAKE_TAK_VERSION=version,
                   GD_CONF_FILE=str(tmp_path / 'none.conf'))
        r = subprocess.run(['bash', '-c', script], capture_output=True, text=True, env=env, timeout=30)
        return r.stdout.strip().splitlines()[-1]
    assert run('5.9-RELEASE24') == 'DEAD_NOISE=1'
    assert run('5.8-RELEASE105') == 'DEAD_NOISE=0'


def test_the_watcher_decides_59_from_the_installed_release_and_never_in_a_container():
    i = WATCH.index('DEAD_NOISE=0')
    block = WATCH[i:i + 400]
    assert 'gd_is_container' in block and 'gd_tak_expected_java' in block and '= "25"' in block


# ── Guard Dog's metrics collector ────────────────────────────────────────────────────────────────

def _collector():
    # No bytecode file: a __pycache__ folder inside scripts/guarddog breaks tests that read every file there.
    spec = importlib.util.spec_from_file_location('tak_metrics_collector_t8',
                                                  REPO / 'scripts' / 'guarddog' / 'tak-metrics-collector.py')
    mod = importlib.util.module_from_spec(spec)
    keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = keep
    return mod


@pytest.mark.parametrize('out,want', [
    ('1234:\ngarbage-first heap   total 724992K, used 363455K [0x0, 0x1)\n region size 2048K', (354, 708)),
    ('1234:\ngarbage-first heap   total reserved 2615296K, committed 399360K, used 327307K [0x0, 0x1)\n', (319, 390)),
])
def test_the_collector_reads_the_heap_line_of_java_17_and_of_java_25(out, want):
    # Java 25 (TAK Server 5.9) words the line differently: the old pattern found nothing and the heap chart
    # read 0 (seen on a 5.9 Rocky box, jcmd GC.heap_info on the messaging JVM).
    m = _collector()

    def _run(cmd, timeout=None):
        if cmd[0] == 'pgrep':
            return types.SimpleNamespace(stdout='1234\n', returncode=0)
        return types.SimpleNamespace(stdout=out, returncode=0)
    m._run = _run
    assert m.read_jvm_heap() == want


def test_the_collector_counts_only_live_rows_on_59_and_all_rows_otherwise():
    m = _collector()
    rows = [LIVE, CLOSED, dict(CLOSED, ipAddress='172.18.0.2')]
    m.tak_is_59_plus = lambda: True
    m.live_peer_addrs = lambda: PEERS
    assert m.count_live_clients(rows) == 2          # the live one and the docker-bridge one
    m.live_peer_addrs = lambda: None                # ss unreadable: count everything
    assert m.count_live_clients(rows) == 3
    m.tak_is_59_plus = lambda: False                # 5.8: the same list is counted whole
    m.live_peer_addrs = lambda: PEERS
    assert m.count_live_clients(rows) == 3
