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
"""ops #2749: the relay return-route script on a box whose broker enforces.

wg-quick runs /usr/local/sbin/takwerx-relay-return-routes as root (wg0.conf PostUp/PostDown).
The console wrote it with `install -D ... /usr/local/sbin/...`, which an enforcing broker
denies (rc 126 on nuc, ops #2727): no return routes, so Go Live and real client addresses
through the relay failed, and in watch mode the same call logged WOULD-DENY. Now root writes
it through the fixed op relay_return_routes, and only a script text infra-TAK shipped
(sha256 checked). /usr/local/sbin stays closed to every generic write.

Nothing outside tmp_path is touched: the script folder is pointed at tmp_path and chown is
a no-op (the tests do not run as root).
"""

import ast
import base64
import hashlib
import importlib.util
import os
import pathlib
import re
import stat
import subprocess
import tempfile
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
P = '/usr/local/sbin/takwerx-relay-return-routes'


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_rr', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()


def _grab(names):
    out = []
    for n in TREE.body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) in names for t in n.targets):
            out.append(ast.get_source_segment(APP, n))
        elif isinstance(n, ast.FunctionDef) and n.name in names:
            out.append(ast.get_source_segment(APP, n))
    assert len(out) == len(names), sorted(names)
    return '\n\n'.join(out)


def _script():
    ns = {}
    exec(_grab({'_CONN_RETURN_ROUTES_SCRIPT'}), ns)
    return ns['_CONN_RETURN_ROUTES_SCRIPT']


SCRIPT = _script()


def _b64(text):
    return base64.b64encode(text.encode()).decode('ascii')


def install_req(text=SCRIPT, **extra):
    return dict({'op': 'relay_return_routes', 'action': 'install', 'content_b64': _b64(text)}, **extra)


def ev(req):
    return B._evaluate(req)[0]


def ex(argv):
    return ev({'op': 'exec', 'argv': argv})


# ── the proof: the broker takes the script this release ships, and nothing wider ─────

def test_the_broker_accepts_the_return_route_script_this_release_ships():
    """Red on dev 31971ac8: the op did not exist, so the script could not be put on the box."""
    assert hashlib.sha256(SCRIPT.encode()).hexdigest() in B.RELAY_RR_SHA256
    assert B._evaluate(install_req()) == ('ALLOW', '')
    assert app_path() == B.RELAY_RR_PATH == P


def app_path():
    ns = {}
    exec(_grab({'_CONN_RETURN_ROUTES_PATH'}), ns)
    return ns['_CONN_RETURN_ROUTES_PATH']


def test_the_known_hashes_are_full_sha256_values():
    assert len(B.RELAY_RR_SHA256) >= 5
    assert all(re.fullmatch(r'[0-9a-f]{64}', h) for h in B.RELAY_RR_SHA256)


@pytest.mark.parametrize('req', [
    install_req(SCRIPT + '\nid > /tmp/x\n'),                       # a text root never shipped
    install_req(SCRIPT.replace('exit 0', 'exit 1')),
    install_req('#!/bin/sh\nexit 0\n'),
    install_req(path='/usr/local/sbin/other'),                     # no other key
    install_req(mode='4755'),
    {'op': 'relay_return_routes', 'action': 'install'},            # no text
    {'op': 'relay_return_routes', 'action': 'install', 'content_b64': '***'},
    {'op': 'relay_return_routes', 'action': 'install', 'content_b64': 7},
    {'op': 'relay_return_routes', 'action': 'install', 'content_b64': 'A' * 40000},
    {'op': 'relay_return_routes', 'action': 'read', 'path': '/etc/shadow'},
    {'op': 'relay_return_routes', 'action': 'remove', 'name': 'x'},
    {'op': 'relay_return_routes', 'action': 'chmod'},
    {'op': 'relay_return_routes'},
])
def test_the_op_refuses_everything_else(req):
    assert ev(req) == 'DENY', req


def test_read_and_remove_take_no_other_keys():
    assert ev({'op': 'relay_return_routes', 'action': 'read'}) == 'ALLOW'
    assert ev({'op': 'relay_return_routes', 'action': 'remove'}) == 'ALLOW'


@pytest.mark.parametrize('argv', [
    ['install', '-D', '-m', '755', '-o', 'root', '-g', 'root', '/tmp/rr-x.sh', P],
    ['install', '-m', '755', '/tmp/rr-x.sh', '/usr/local/sbin/other'],
    ['cp', '/tmp/rr-x.sh', P],
    ['tee', P],
    ['rm', '-f', P],
    ['chmod', '4755', P],
    ['ln', '-sf', '/tmp/x', P],
])
def test_usr_local_sbin_stays_closed_to_generic_commands(argv):
    assert ex(argv) == 'DENY', argv


def test_usr_local_sbin_is_no_allow_list_path():
    assert P not in B.PATH_ALLOW_EXACT
    assert not any(P.startswith(p) for p in B.PATH_ALLOW)
    assert ev({'op': 'write', 'path': P, 'content_b64': _b64(SCRIPT)}) == 'DENY'


# Every root step of the relay paths on a box (configure, keep-source move, refresh, disconnect).
RELAY_STEPS = [
    {'op': 'exec', 'argv': ['install', '-D', '-m', '600', '-o', 'root', '-g', 'root',
                            '/tmp/wg-x.conf', '/etc/wireguard/wg0.conf']},
    {'op': 'exec', 'argv': ['systemctl', 'restart', 'wg-quick@wg0']},
    {'op': 'exec', 'argv': ['systemctl', 'stop', 'wg-quick@wg0']},
    {'op': 'exec', 'argv': ['systemctl', 'disable', 'wg-quick@wg0']},
    {'op': 'exec', 'argv': ['rm', '-f', '/etc/wireguard/wg0.conf']},
    {'op': 'exec', 'argv': ['ip', '-4', 'rule', 'show']},
    {'op': 'exec', 'argv': ['ip', '-4', 'route', 'show', 'table', '5959']},
    {'op': 'read', 'path': '/etc/wireguard/wg0.conf'},
    install_req(),
    {'op': 'relay_return_routes', 'action': 'read'},
    {'op': 'relay_return_routes', 'action': 'remove'},
]


@pytest.mark.parametrize('req', RELAY_STEPS)
def test_every_relay_step_passes_the_broker(req):
    assert B._evaluate(req) == ('ALLOW', ''), req


def test_the_tunnel_move_keeps_no_copy_the_broker_denies():
    """The old move copied wg0.conf to wg0.conf.pre-2095: denied on an enforcing box."""
    assert ex(['cp', '-p', '/etc/wireguard/wg0.conf', '/etc/wireguard/wg0.conf.pre-2095']) == 'DENY'
    fns = [n for n in TREE.body if isinstance(n, ast.FunctionDef)
           and n.name in ('_conn_move_box_to_return_routes', '_conn_write_tunnel_file')]
    assert len(fns) == 2
    for fn in fns:
        doc = fn.body[0].value if isinstance(fn.body[0], ast.Expr) else None
        strings = [c.value for c in ast.walk(fn)
                   if isinstance(c, ast.Constant) and isinstance(c.value, str) and c is not doc]
        assert not any('pre-2095' in s or s == 'cp' for s in strings), fn.name


# ── what root does ──────────────────────────────────────────────────────────────

@pytest.fixture
def sbin(tmp_path, monkeypatch):
    d = tmp_path / 'usr' / 'local' / 'sbin'
    d.mkdir(parents=True)
    d.chmod(0o755)
    monkeypatch.setattr(B, 'RELAY_RR_DIR', str(d))
    monkeypatch.setattr(B, 'RELAY_RR_PATH', str(d / B.RELAY_RR_NAME))
    monkeypatch.setattr(B, '_relay_rr_dir_ok', lambda st: not st.st_mode & 0o022)   # not root here
    monkeypatch.setattr(B.os, 'fchown', lambda *a, **k: None)
    labels = []
    monkeypatch.setattr(B, '_access_restorecon', lambda *p: labels.append(p))
    return types.SimpleNamespace(dir=d, file=d / B.RELAY_RR_NAME, labels=labels)


def do(req):
    return B._do_relay_return_routes(req)


def test_install_writes_the_script_root_runs_and_labels_it(sbin):
    assert do(install_req()) == {'ok': True, 'changed': True}
    assert sbin.file.read_bytes() == SCRIPT.encode()
    assert stat.S_IMODE(sbin.file.stat().st_mode) == 0o755
    assert sbin.labels == [(str(sbin.file),)]
    assert [p.name for p in sbin.dir.iterdir()] == [B.RELAY_RR_NAME]      # no temp file left
    assert do(install_req()) == {'ok': True, 'changed': False}


def test_install_replaces_an_older_script(sbin):
    sbin.file.write_text('#!/bin/sh\n# an older build\n')
    assert do(install_req())['changed'] is True
    assert sbin.file.read_text() == SCRIPT


def test_read_and_remove(sbin):
    assert do({'action': 'read'}) == {'ok': True, 'exists': False}
    assert do({'action': 'remove'}) == {'ok': True, 'changed': False}
    do(install_req())
    r = do({'action': 'read'})
    assert r['exists'] is True and base64.b64decode(r['content_b64']).decode() == SCRIPT
    assert do({'action': 'remove'}) == {'ok': True, 'changed': True}
    assert not sbin.file.exists()


def test_a_link_at_the_script_path_is_never_followed(sbin, tmp_path):
    target = tmp_path / 'victim'
    target.write_text('keep')
    sbin.file.symlink_to(target)
    assert do(install_req())['code'] == 'DENIED'
    assert do({'action': 'read'})['code'] == 'DENIED'
    assert target.read_text() == 'keep'
    assert do({'action': 'remove'}) == {'ok': True, 'changed': True}       # the link itself goes
    assert target.read_text() == 'keep' and not os.path.lexists(sbin.file)


def test_a_directory_at_the_script_path_is_refused(sbin):
    sbin.file.mkdir()
    assert do(install_req())['code'] == 'DENIED'
    assert do({'action': 'remove'})['code'] == 'DENIED'


def test_a_folder_others_may_write_is_refused(sbin):
    sbin.dir.chmod(0o777)
    try:
        assert do(install_req())['code'] == 'DENIED'
        assert not sbin.file.exists()
    finally:
        sbin.dir.chmod(0o755)


def test_a_folder_not_owned_by_root_is_refused(sbin, monkeypatch):
    monkeypatch.setattr(B, '_relay_rr_dir_ok', _broker()._relay_rr_dir_ok)   # the real check
    if os.getuid() == 0:
        pytest.skip('runs as root')
    assert do(install_req())['code'] == 'DENIED'


def test_a_refused_install_is_refused_in_watch_mode_too_and_the_audit_has_no_text(sbin, monkeypatch):
    monkeypatch.setattr(B, 'ENFORCE', False)
    seen = []
    monkeypatch.setattr(B, 'audit', lambda peer, op, summary, verdict, reason='': seen.append((summary, verdict)))
    r = B._dispatch(install_req(SCRIPT + '# x\n'), {'uid': 0, 'pid': 1})
    assert r['ok'] is False and r['code'] == 'DENIED' and not sbin.file.exists()
    r = B._dispatch(install_req(), {'uid': 0, 'pid': 1})
    assert r == {'ok': True, 'changed': True}
    assert [v for _, v in seen] == ['DENY', 'ALLOW']
    assert all(_b64(SCRIPT)[:40] not in s and 'action=install' in s for s, _ in seen)


# ── the console side ────────────────────────────────────────────────────────────

APP_NAMES = {'_CONN_RETURN_ROUTES_PATH', '_CONN_RETURN_ROUTES_SCRIPT', '_conn_rr_broker',
             '_conn_read_return_routes_script', '_conn_remove_return_routes',
             '_conn_install_return_routes', '_conn_refresh_return_routes_script'}


class BrokerError(RuntimeError):
    pass


def _console(broker=None, routing=True, read_priv=None):
    """The console functions out of app.py. `broker(req)` answers _broker_request."""
    calls = types.SimpleNamespace(broker=[], chain=[], sudo=[], restarts=[])

    def chain(cmds, mode='and'):
        calls.chain.append(cmds)
        if cmds and cmds[0][0] == 'systemctl':
            calls.restarts.append(cmds)
        return types.SimpleNamespace(returncode=0, stderr='')

    def request(req, timeout=600):
        calls.broker.append(req)
        return broker(req)

    def run(argv, **kw):
        calls.sudo.append(argv)
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')
    ns = {'os': os, 're': re, 'tempfile': tempfile, '_b64': base64, 'BrokerError': BrokerError,
          'subprocess': types.SimpleNamespace(run=run),
          '_broker_should_route': lambda: routing, '_broker_available': lambda: broker is not None,
          '_broker_request': request, '_run_priv_chain': chain, '_sudo_wrap': lambda a: ['sudo'] + a,
          '_conn_ensure_iptables': lambda: True, '_CONN_WG_IF': 'wg0',
          '_conn_tunnel_fresh': lambda *a, **k: True,
          '_read_priv': read_priv or (lambda p: (_ for _ in ()).throw(BrokerError('denied')))}
    exec(compile(_grab(APP_NAMES), 'app.py', 'exec'), ns)
    return ns, calls


def test_install_goes_through_the_op_and_never_the_denied_install(sbin):
    ns, calls = _console(lambda req: B._dispatch(req, {'uid': 0, 'pid': 1}))
    assert ns['_conn_install_return_routes']() is True
    assert calls.chain == [] and calls.broker[0]['op'] == 'relay_return_routes'
    assert sbin.file.read_text() == SCRIPT


def test_refresh_on_an_enforcing_box_reads_through_the_op_and_changes_nothing_when_current(sbin):
    """Before: the read of the script was denied, so every start reinstalled and restarted the tunnel."""
    ns, calls = _console(lambda req: B._dispatch(req, {'uid': 0, 'pid': 1}))
    ns['_conn_install_return_routes']()
    calls.broker.clear()
    assert ns['_conn_refresh_return_routes_script'](lambda m: None) == (True, '')
    assert calls.restarts == [] and [r['action'] for r in calls.broker] == ['read']


def test_refresh_replaces_an_older_script_through_the_op(sbin):
    sbin.file.write_text('#!/bin/sh\n# older\n')
    ns, calls = _console(lambda req: B._dispatch(req, {'uid': 0, 'pid': 1}))
    assert ns['_conn_refresh_return_routes_script'](lambda m: None) == (True, '')
    assert sbin.file.read_text() == SCRIPT and len(calls.restarts) == 1


def test_a_refused_install_returns_false_and_runs_no_fallback():
    ns, calls = _console(lambda req: {'ok': False, 'code': 'DENIED', 'error': 'relay_return_routes: not shipped'})
    assert ns['_conn_install_return_routes']() is False
    assert calls.chain == []


def test_an_older_broker_without_the_op_gets_the_old_install():
    ns, calls = _console(lambda req: {'ok': False, 'code': 'DENIED', 'error': 'unknown op: relay_return_routes'})
    assert ns['_conn_install_return_routes']() is True
    assert calls.chain and calls.chain[0][0][:2] == ['install', '-D'] and calls.chain[0][0][-1] == P


def test_a_root_console_without_a_broker_gets_the_old_install():
    ns, calls = _console(None, routing=False)
    assert ns['_conn_install_return_routes']() is True
    assert calls.broker == [] and calls.chain[0][0][-1] == P


def test_read_answers():
    ns, _ = _console(lambda req: {'ok': True, 'exists': True, 'content_b64': _b64('abc')})
    assert ns['_conn_read_return_routes_script']() == 'abc'
    ns, _ = _console(lambda req: {'ok': True, 'exists': False})
    assert ns['_conn_read_return_routes_script']() == ''
    ns, _ = _console(lambda req: {'ok': False, 'error': 'boom'})
    assert ns['_conn_read_return_routes_script']() is None
    ns, _ = _console(lambda req: {'ok': False, 'error': 'unknown op: relay_return_routes'},
                     read_priv=lambda p: 'old')
    assert ns['_conn_read_return_routes_script']() == 'old'


def test_remove_goes_through_the_op_and_never_raises():
    ns, calls = _console(lambda req: {'ok': True, 'changed': True})
    assert ns['_conn_remove_return_routes']() is True
    assert calls.broker == [{'op': 'relay_return_routes', 'action': 'remove'}] and calls.sudo == []
    ns, calls = _console(lambda req: (_ for _ in ()).throw(OSError('socket gone')))
    assert ns['_conn_remove_return_routes']() is False


def test_disconnect_removes_the_script_after_the_tunnel_is_down():
    src = _grab({'connectivity_anchor_disconnect_api'})
    assert '_conn_remove_return_routes()' in src
    assert src.index("['systemctl', 'stop'") < src.index('_conn_remove_return_routes()')


# ── the tunnel move rolls back from memory ──────────────────────────────────────

OLD_PRIV = 'P' * 43 + '='
OLD_PUB = 'Q' * 43 + '='
OLD_CONF = (
    '[Interface]\nAddress = 172.31.99.2/24\nMTU = 1280\nPrivateKey = %s\n\n'
    '[Peer]\nPublicKey = %s\nEndpoint = 203.0.113.5:51820\nAllowedIPs = 172.31.99.1/32\n'
    'PersistentKeepalive = 25\n' % (OLD_PRIV, OLD_PUB))


def _move(fresh):
    written, chains = [], []

    def chain(cmds, mode='and'):
        chains.append(cmds)
        if cmds[0][0] == 'install':
            written.append(pathlib.Path(cmds[0][-2]).read_text())
        return types.SimpleNamespace(returncode=0, stderr='')
    ns = {'os': os, 're': re, 'tempfile': tempfile, '_run_priv_chain': chain, '_CONN_WG_IF': 'wg0',
          '_conn_wg_conf_path': lambda: '/etc/wireguard/wg0.conf', '_read_priv': lambda p: OLD_CONF,
          '_conn_install_return_routes': lambda *a: True, '_conn_tunnel_fresh': lambda *a, **k: fresh}
    exec(compile(_grab({'_CONN_RETURN_ROUTES_PATH', '_CONN_ANCHOR_WG_IP', '_CONN_OLD_CONF_RE',
                        '_conn_box_tunnel_conf', '_conn_parse_old_tunnel_conf', '_conn_write_tunnel_file',
                        '_conn_move_box_to_return_routes', '_conn_refresh_return_routes_script'}),
                 'app.py', 'exec'), ns)
    return ns['_conn_move_box_to_return_routes'](lambda m: None), written, chains


def test_the_move_writes_the_new_file_and_steps_pass_the_broker():
    (ok, why), written, chains = _move(True)
    assert ok is True and len(written) == 1 and 'PostUp = %s up' % P in written[0]
    for cmds in chains:
        for argv in cmds:
            argv = list(argv)
            if argv[0] == 'install':
                argv[-2] = '/tmp/wg-x.conf'
            assert ex(argv) == 'ALLOW', argv


def test_the_move_puts_the_old_text_back_when_the_tunnel_does_not_come_back():
    (ok, why), written, chains = _move(False)
    assert ok is False and 'put back' in why
    assert written[-1] == OLD_CONF
    assert not any(argv[0] == 'cp' for cmds in chains for argv in cmds)
