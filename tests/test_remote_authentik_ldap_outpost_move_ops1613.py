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
"""Authentik on a SECOND server: its LDAP outpost moves to the public name too (ops #1613, #2756).

ops #2756: the first move went to `https://<name>` through the console's Caddy. That needs DNS and
a trusted certificate, so on a self-signed or new name it was skipped and every bind kept failing
(rc=49, 'exceeded stage recursion depth'). The move now stays inside the Authentik host:
`links: - server:<name>` plus `AUTHENTIK_HOST: http://<name>:9000`. It needs no DNS, no Caddy and
no certificate, so a box with none of them moves too (checked by hand on Authentik 2026.8.7: a
good password rc=0, a wrong one rc=49).

The remote compose is written with the outpost on the inside route
(`AUTHENTIK_HOST: http://authentik-server-1:9000`). On Authentik 2026.x that route fails every
password bind ('exceeded stage recursion depth'): no password sign-in to TAK Server on 8446,
no QR enrollment, no CloudTAK sign-in, while certificate clients keep working. The console
moves the outpost to the public name on a one-server box, but that move stopped at
`~/authentik not installed` when Authentik is on a second server.

app.py cannot be imported in a test, so the functions are cut out of it and run against a
fake second server: the code under test is the shipped text. Names that do not exist yet in
app.py are left out of the sandbox, so on the base branch these tests fail on the behaviour
(the compose line never moves), not on a missing helper.
"""

import ast
import pathlib
import shlex
import ssl
import subprocess
import threading
import time
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
FQDN = 'tak.example.org'
HOST = '10.0.0.7'
INTERNAL = 'AUTHENTIK_HOST: http://authentik-server-1:9000'
LINKED = f'AUTHENTIK_HOST: http://{FQDN}:9000'
COMPOSE_PATH = '~/authentik/docker-compose.yml'
COMPOSE = ('services:\n'
           '  server:\n'
           '    image: ghcr.io/goauthentik/server:2026.8.7\n'
           '  ldap:\n'
           '    image: ghcr.io/goauthentik/ldap:2026.8.7\n'
           '    ports:\n'
           '      - 389:3389\n'
           '    environment:\n'
           f'      {INTERNAL}\n'
           '      AUTHENTIK_INSECURE: "true"\n'
           '      AUTHENTIK_TOKEN: secret-token\n'
           '  redis:\n'
           '    image: redis\n')
GOOD_LOG = 'time=x level=info msg="successfully connected websocket"'
SPIRAL_LOG = 'level=warning event="failed to execute flow" error="exceeded stage recursion depth"'

NAMES = ('_ldap_block_route', '_LDAP_FQDN_MOVE_BACKOFF_S', '_LDAP_FQDN_MOVE_BACKOFF_MAX_S', '_LDAP_UNTRUSTED_CHAIN_CODES',
         '_LDAP_INTERNAL_ROUTE_LINE', '_ldap_outpost_skips_tls_verify', '_ldap_outpost_fqdn_precheck',
         '_ldap_fqdn_move_backoff', '_ldap_fqdn_move_failed', '_rewrite_ldap_compose_to_fqdn',
         '_remote_authentik_cfg', '_remote_ldap_route_hint', '_REMOTE_LDAP_MOVE_LOCK', '_FQDN_SAFE_RE',
         '_ensure_remote_authentik_ldap_outpost_on_fqdn',
         '_ensure_authentik_ldap_outpost_on_fqdn')


def _defined():
    out = {}
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef):
            out[node.name] = node
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if getattr(t, 'id', None):
                    out[t.id] = node
    return out


DEFINED = _defined()


def _segment(name):
    return ast.get_source_segment(APP, DEFINED[name])


class _Tls:
    def __init__(self, der):
        self.der = der

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def getpeercert(self, binary_form=False):
        return self.der


class _Ctx:
    def __init__(self, box):
        self.box = box

    def wrap_socket(self, raw, server_hostname):
        if self.box.tls == 'no-cert':
            raise ssl.SSLError(1, '[SSL: TLSV1_ALERT_INTERNAL_ERROR] tlsv1 alert internal error')
        return _Tls(b'leaf-cert-der')


class _Raw:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class SecondServer:
    """The second server (SSH target) plus the console's own state."""

    def __init__(self, tmp_path, dns='ok', tls='ok', reach='200', logs=GOOD_LOG, tak=True,
                 compose=COMPOSE, recreate_ok=True, remote=True, fqdn=FQDN):
        self.tmp = tmp_path
        self.files = {COMPOSE_PATH: compose}
        self.dns, self.tls, self.reach, self.logs = dns, tls, reach, logs
        self.tak, self.recreate_ok = tak, recreate_ok
        self.settings = {'fqdn': FQDN}
        self.fqdn = fqdn
        if remote:
            self.settings['authentik_deployment'] = {'target_mode': 'remote', 'remote': {'host': HOST}}
        self.now = 1_800_000_000.0
        self.cmds, self.recreates, self.log, self.heals, self.tmpfiles = [], [], [], [], {}
        self.backup_modes, self.removed_tmp, self.pruned, self.write_breaks = [], [], False, False

    # the second server, reached over the console's SSH helpers
    def run(self, cfg, cmd, timeout=120, log_fn=None):
        self.cmds.append(cmd)
        if cmd == f'cat {COMPOSE_PATH}':
            return True, self.files[COMPOSE_PATH].strip()
        if cmd.startswith(f'(umask 077; cp {COMPOSE_PATH} '):
            self.files[cmd.split()[-1].rstrip(')')] = self.files[COMPOSE_PATH]
            self.backup_modes.append('600')
            return True, ''
        if cmd.startswith('cp -p ') and cmd.endswith(COMPOSE_PATH):
            self.files[COMPOSE_PATH] = self.files[cmd.split()[2]]
            return True, ''
        if cmd.startswith('cat /tmp/') and f'> {COMPOSE_PATH}' in cmd:
            tmp = cmd.split()[1]
            text = self.tmpfiles.pop(tmp)
            self.removed_tmp.append(tmp)
            if self.write_breaks:
                text = text[:20]                                    # a full disk: half the file
            self.files[COMPOSE_PATH] = text
            return True, ''
        if cmd.startswith('ls -1t '):
            self.pruned = True
            return True, ''
        if cmd.startswith('docker logs authentik-ldap-1'):
            return True, self.logs
        raise AssertionError(f'unexpected command on the second server {cmd!r}')

    def copy(self, cfg, local, remote, timeout=30, log_fn=None):
        self.tmpfiles[remote] = pathlib.Path(local).read_text()
        return True, 'ok'

    def compose_run(self, cfg, cmd, holder, plog=None, wait=None, **kw):
        assert cmd == 'cd ~/authentik && docker compose up -d --no-deps --force-recreate ldap 2>&1', cmd
        self.recreates.append(self.files[COMPOSE_PATH])
        return (self.recreate_ok or len(self.recreates) > 1), ('' if self.recreate_ok else 'boom')

    # console side
    def resolve(self, host):
        return ([], 'missing') if self.dns == 'missing' else (['203.0.113.7'], None)

    def connect(self, addr, timeout=None):
        return _Raw()


@pytest.fixture
def load(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))      # no ~/authentik on the console box

    def _load(**kw):
        box = SecondServer(tmp_path, **kw)
        real_os = __import__('os')
        fake_os = types.SimpleNamespace(
            path=types.SimpleNamespace(
                exists=lambda p: box.tak if p == '/opt/tak' else real_os.path.exists(p),
                join=real_os.path.join, basename=real_os.path.basename,
                expanduser=real_os.path.expanduser),
            fdopen=real_os.fdopen, remove=real_os.remove)
        fake_time = types.SimpleNamespace(time=lambda: box.now, sleep=lambda s: None,
                                          strftime=time.strftime, localtime=time.localtime)
        ns = {
            'os': fake_os, 're': __import__('re'), 'hashlib': __import__('hashlib'), 'shlex': shlex,
            'time': fake_time, 'subprocess': subprocess,
            'ssl': types.SimpleNamespace(create_default_context=lambda: _Ctx(box),
                                         SSLCertVerificationError=ssl.SSLCertVerificationError,
                                         SSLError=ssl.SSLError),
            'socket': types.SimpleNamespace(create_connection=box.connect),
            '_sudo_wrap': lambda c: c,
            '_dns_resolve_ipv4': box.resolve,
            '_caddy_https_port': lambda s=None: 443,
            '_pub_url': lambda h, s=None: f'https://{h}' if h else '',
            '_pub_hostport': lambda h, s=None: h,
            'load_settings': lambda: box.settings,
            'save_settings': lambda s: box.settings.update(s),
            '_get_authentik_host': lambda s: box.fqdn, 'threading': threading,
            '_get_module_deployment_config': lambda s, key: s.get(key) or {},
            '_module_run': box.run, '_module_copy': box.copy, '_ak_module_compose': box.compose_run,
            '_tak_ldap_recycle_request': lambda reason, **k: box.heals.append(('request', reason)),
            '_tak_recycle_after_ldap_outage': lambda plog, trigger, check_outpost=True, final=False:
                box.heals.append(('recycle', trigger, check_outpost)),
        }
        for name in NAMES:
            if name in DEFINED:
                exec(compile(_segment(name), 'app.py', 'exec'), ns)
        box.ns = ns
        box.move = lambda **k: ns['_ensure_authentik_ldap_outpost_on_fqdn'](box.log.append, require_tak=False, **k)
        return box
    return _load


def _state(box):
    return box.settings.get('authentik_proactive_routing_migration') or {}


# ── the proof: the failing compose from ops #1613 moves ──

def test_second_server_outpost_moves_to_the_public_name(load):
    box = load()
    box.move()
    moved = box.files[COMPOSE_PATH]
    assert LINKED in moved and INTERNAL not in moved, box.log
    assert f'      - server:{FQDN}' in moved
    assert len(box.recreates) == 1 and LINKED in box.recreates[0]
    assert _state(box)['outcome'] == 'success'


def test_a_box_with_no_dns_and_a_self_signed_certificate_still_moves(load):
    # ops #2756: the fresh-install cell has no DNS record and a self-signed certificate. The
    # first fix skipped it ("has no DNS A record"), so the compose kept the inside route and
    # every bind failed with rc=49. The link route needs neither, so it must run.
    box = load(dns='missing', tls='no-cert', reach='000')
    box.move()
    assert LINKED in box.files[COMPOSE_PATH] and INTERNAL not in box.files[COMPOSE_PATH], box.log
    assert len(box.recreates) == 1 and _state(box)['outcome'] == 'success'
    assert not any(c.startswith('curl') for c in box.cmds)         # nothing is probed over the network


def test_only_the_host_line_and_a_links_block_change_and_nothing_else(load):
    # Caddy is not on that host and the hop never leaves it: no `<name>:host-gateway` mapping, no
    # https, and the token and AUTHENTIK_INSECURE lines stay exactly as they were.
    box = load()
    box.move()
    before, after = COMPOSE.splitlines(), box.files[COMPOSE_PATH].splitlines()
    assert 'extra_hosts' not in box.files[COMPOSE_PATH] and 'https://' not in box.files[COMPOSE_PATH]
    assert '      AUTHENTIK_INSECURE: "true"' in after and '      AUTHENTIK_TOKEN: secret-token' in after
    assert [l for l in after if l not in before] == ['    links:', f'      - server:{FQDN}', f'      {LINKED}']
    assert [l for l in before if l not in after] == [f'      {INTERNAL}']
    assert len(after) == len(before) + 2
    assert after.index('    links:') == after.index('    image: ghcr.io/goauthentik/ldap:2026.8.7') + 1


def test_the_domain_changed_the_old_link_route_moves_to_the_new_name(load):
    old = COMPOSE.replace(f'      {INTERNAL}', '      AUTHENTIK_HOST: http://old.example.org:9000'
                          ).replace('    ports:', '    links:\n      - server:old.example.org\n    ports:')
    box = load(compose=old)
    box.move()
    moved = box.files[COMPOSE_PATH]
    assert LINKED in moved and f'- server:{FQDN}' in moved and 'old.example.org' not in moved, box.log
    assert moved.count('links:') == 1 and len(box.recreates) == 1


def test_a_box_already_on_the_link_route_is_left_alone(load):
    box = load()
    box.move()
    n = len(box.recreates)
    box.move()                                          # the next monitor tick
    assert len(box.recreates) == n and any('already correct' in l for l in box.log)


def test_a_compose_with_no_server_service_is_not_touched(load):
    box = load(compose=COMPOSE.replace('  server:\n    image: ghcr.io/goauthentik/server:2026.8.7\n', ''))
    box.move()
    assert box.recreates == [] and any('no `server` service' in l for l in box.log)


def test_a_private_backup_of_the_old_compose_stays_on_the_second_server(load):
    # The compose holds the outpost token: the backup is made with umask 077 (mode 600).
    box = load()
    box.move()
    backups = [k for k in box.files if '.bak.proactive-routing.' in k]
    assert len(backups) == 1 and box.files[backups[0]] == COMPOSE
    assert box.backup_modes == ['600'] and box.pruned           # older backups are pruned after a success


def test_the_temp_copy_of_the_new_compose_is_gone_afterwards(load):
    box = load()
    box.move()
    assert len(box.removed_tmp) == 1 and box.tmpfiles == {}


def test_the_move_heals_tak_clients_afterwards(load):
    # A recreated outpost leaves TAK's 8443 side without groups (ops #1000).
    box = load()
    box.move()
    assert ('request', 'remote LDAP routing move') in box.heals
    assert ('recycle', 'remote LDAP routing move', False) in box.heals


def test_no_tak_heal_when_tak_server_is_not_installed(load):
    box = load(tak=False)
    box.move()
    assert box.heals == [] and len(box.recreates) == 1


# ── leave it alone ──

def test_an_operators_own_https_line_is_left_alone(load):
    mine = COMPOSE.replace(INTERNAL, f'AUTHENTIK_HOST: https://{FQDN}')
    box = load(compose=mine)
    box.move()
    assert box.recreates == [] and box.files[COMPOSE_PATH] == mine
    assert any('already on its own FQDN route' in l for l in box.log)


def test_without_tak_installed_the_automatic_pass_waits(load):
    box = load(tak=False)
    box.ns['_ensure_authentik_ldap_outpost_on_fqdn'](box.log.append)       # require_tak=True
    assert box.recreates == [] and any('TAK Server not installed' in l for l in box.log)


# ── the way back ──

def test_an_outpost_that_never_connects_gets_the_old_compose_back(load):
    box = load(logs=SPIRAL_LOG)
    box.move()
    assert len(box.recreates) == 2                      # the move and its rollback
    assert box.files[COMPOSE_PATH].strip() == COMPOSE.strip()
    st = _state(box)
    assert st['outcome'] == 'validation_failed' and st['fails'] == 1
    assert ('request', 'remote LDAP routing move rolled back') in box.heals


def test_a_failed_recreate_puts_the_old_compose_back(load):
    box = load(recreate_ok=False)
    box.move()
    assert box.files[COMPOSE_PATH].strip() == COMPOSE.strip()
    assert _state(box)['outcome'] == 'recreate_failed'


def test_back_off_after_a_failed_move_and_force_skips_it(load):
    box = load(logs=SPIRAL_LOG)
    box.move()
    n = len(box.recreates)
    box.now += 600                                      # the next monitor tick
    box.move()
    assert len(box.recreates) == n and any('backing off' in l for l in box.log)
    box.move(force=True)                                # the Resync LDAP button
    assert len(box.recreates) == n + 2


def test_a_truncated_write_is_not_accepted_and_the_old_compose_comes_back(load):
    box = load()
    box.write_breaks = True
    box.move()
    assert box.recreates == []                          # the half file never reached a container
    assert box.files[COMPOSE_PATH].strip() == COMPOSE.strip()
    assert any('does not match what was written' in l for l in box.log)


def test_a_failed_rollback_is_said_out_loud_with_the_way_back_by_hand(load):
    box = load()
    box.ns['_ak_module_compose'] = lambda *a, **k: (False, 'still down')
    box.move()
    assert any('did not start' in l and 'docker compose up -d --no-deps --force-recreate ldap' in l for l in box.log)


def test_a_host_name_with_a_newline_or_space_is_refused(load):
    box = load(fqdn=f'{FQDN}\n      AUTHENTIK_TOKEN: x')
    box.move()
    assert box.recreates == [] and box.files[COMPOSE_PATH] == COMPOSE
    assert any('not a plain host name' in l for l in box.log)


def test_two_moves_at_once_do_not_overlap(load):
    box = load()
    lock = box.ns['_REMOTE_LDAP_MOVE_LOCK']
    assert lock.acquire(blocking=False)
    try:
        box.move()
    finally:
        lock.release()
    assert box.recreates == [] and any('another LDAP move is running' in l for l in box.log)


# ── one server and the callers ──

def test_a_one_server_box_never_touches_ssh(load):
    box = load(remote=False)
    box.move()
    assert box.cmds == [] and box.recreates == []
    assert any('~/authentik not installed' in l for l in box.log)


def test_rewrite_adds_the_host_gateway_line_only_when_asked():
    ns = {'_pub_url': lambda h, s=None: f'https://{h}'}
    exec(compile(_segment('_rewrite_ldap_compose_to_fqdn'), 'app.py', 'exec'), ns)
    one_server, _ = ns['_rewrite_ldap_compose_to_fqdn'](COMPOSE, FQDN)
    assert f'"{FQDN}:host-gateway"' in one_server and 'links:' not in one_server
    second_server, seen = ns['_rewrite_ldap_compose_to_fqdn'](COMPOSE, FQDN, host_gateway=False)
    assert seen and 'host-gateway' not in second_server and 'AUTHENTIK_INSECURE: "true"' in second_server
    verified, _ = ns['_rewrite_ldap_compose_to_fqdn'](COMPOSE, FQDN, host_gateway=False, verify_tls=True)
    assert 'AUTHENTIK_INSECURE: "false"' in verified and 'AUTHENTIK_INSECURE: "true"' not in verified
    assert verified.split('  ldap:')[0] == COMPOSE.split('  ldap:')[0]       # only the ldap service is touched


def test_rewrite_link_name_is_idempotent_and_keeps_other_links():
    ns = {'_pub_url': lambda h, s=None: f'https://{h}'}
    exec(compile(_segment('_rewrite_ldap_compose_to_fqdn'), 'app.py', 'exec'), ns)
    rw = ns['_rewrite_ldap_compose_to_fqdn']
    once, seen = rw(COMPOSE, FQDN, host_gateway=False, link_name=True)
    twice, _ = rw(once, FQDN, host_gateway=False, link_name=True)
    assert seen and once == twice and once.count('links:') == 1
    other = COMPOSE.replace('    ports:', '    links:\n      - redis:cache\n      - server\n    ports:')
    kept, _ = rw(other, FQDN, host_gateway=False, link_name=True)
    assert kept.count('links:') == 1 and '- redis:cache' in kept and f'- server:{FQDN}' in kept
    assert kept.count('- server') == 1                                    # the bare `server` link is replaced
    assert kept.split('  ldap:')[0] == COMPOSE.split('  ldap:')[0]
    assert kept.split('  redis:')[1] == COMPOSE.split('  redis:')[1]


def test_rewrite_leaves_an_inline_links_list_alone():
    # `links: [redis]` plus a second `links:` key would be invalid YAML: do not rewrite it.
    ns = {'_pub_url': lambda h, s=None: f'https://{h}'}
    exec(compile(_segment('_rewrite_ldap_compose_to_fqdn'), 'app.py', 'exec'), ns)
    inline = COMPOSE.replace('    ports:', '    links: [redis]\n    ports:')
    out, seen = ns['_rewrite_ldap_compose_to_fqdn'](inline, FQDN, host_gateway=False, link_name=True)
    assert out == inline and not seen


def test_rewrite_moves_other_links_that_sit_after_ports_into_the_one_block():
    ns = {'_pub_url': lambda h, s=None: f'https://{h}'}
    exec(compile(_segment('_rewrite_ldap_compose_to_fqdn'), 'app.py', 'exec'), ns)
    late = COMPOSE.replace('      AUTHENTIK_TOKEN: secret-token\n',
                           '      AUTHENTIK_TOKEN: secret-token\n    links:\n      - redis:cache\n      - server:old.example.org\n')
    out, seen = ns['_rewrite_ldap_compose_to_fqdn'](late, FQDN, host_gateway=False, link_name=True)
    assert seen and out.count('links:') == 1 and 'old.example.org' not in out
    ldap = out.split('  ldap:')[1].split('  redis:')[0].splitlines()
    assert ldap[2:5] == ['    links:', f'      - server:{FQDN}', '      - redis:cache']


@pytest.mark.parametrize('host_line, links, want', [
    (INTERNAL, [], 'internal'),
    (LINKED, [FQDN], 'link'),
    ('AUTHENTIK_HOST: http://old.example.org:9000', ['old.example.org'], 'link-old'),
    (f'AUTHENTIK_HOST: https://{FQDN}', [], 'other'),
    (LINKED, [], 'other'),                      # an http name with no link of ours: the operator's own line
])
def test_the_route_of_the_ldap_block_is_told_apart(host_line, links, want):
    ns = {}
    exec(compile(_segment('_ldap_block_route'), 'app.py', 'exec'), ns)
    text = COMPOSE.replace(INTERNAL, host_line)
    if links:
        text = text.replace('    ports:', '    links:\n' + ''.join(f'      - server:{n}\n' for n in links) + '    ports:')
    assert ns['_ldap_block_route'](text, FQDN) == want
    assert ns['_ldap_block_route']('services:\n  server:\n    image: x\n', FQDN) == ''


def test_the_monitor_runs_the_move_for_a_second_server_after_the_busy_check():
    src = _segment('_authentik_spiral_monitor')
    gate = src.index("_remote_only = not os.path.exists(os.path.join(ak_dir, 'docker-compose.yml'))")
    assert "if _remote_only and not _remote_authentik_cfg():" in src[gate:gate + 300]
    busy = src.index('_busy = _authentik_busy_reason()')          # not while an update holds the stack
    branch = src.index('if _remote_only:', busy)
    move = src.index('_ensure_authentik_ldap_outpost_on_fqdn(', branch)
    assert gate < busy < branch < move < src.index('continue', move) < src.index('_auto_authentik_channel_purge(')


def test_the_remote_deploy_moves_the_outpost_once_caddy_serves_the_name():
    src = _segment('_run_authentik_deploy_remote')
    caddy = src.index('_caddy_apply_and_verify(plog')
    move = src.index('_ensure_authentik_ldap_outpost_on_fqdn(plog, require_tak=False)')
    done = src.index("Authentik deployed on remote host")
    assert caddy < move < done


@pytest.mark.parametrize('internal, hint', [(True, True), (False, False)])
def test_the_failure_text_names_the_real_cause(load, internal, hint):
    box = load(compose=COMPOSE if internal else COMPOSE.replace(INTERNAL, f'AUTHENTIK_HOST: https://{FQDN}'))
    text = box.ns['_remote_ldap_route_hint']()
    assert bool(text) is hint
    if hint:
        assert HOST in text and FQDN in text and 'inside route' in text and 'Resync LDAP to TAK Server' in text
        assert 'no DNS record or certificate needed' in text


def test_the_failure_text_is_empty_for_a_one_server_box(load):
    assert load(remote=False).ns['_remote_ldap_route_hint']() == ''


def test_the_tak_heal_probes_the_second_server_not_loopback(load):
    # `_authentik_ldap_sa_group_probe` and `_ldap_users_tak_groups` read ldap://127.0.0.1:389, so on a
    # second-server layout the TAK client heal after an outpost recreate could never pass.
    for remote, url in ((True, f'ldap://{HOST}:389'), (False, 'ldap://127.0.0.1:389')):
        box = load(remote=remote)
        exec(compile(_segment('_ldap_outpost_url'), 'app.py', 'exec'), box.ns)
        assert box.ns['_ldap_outpost_url']() == url
    for fn in ('_authentik_ldap_sa_group_probe', '_ldap_users_tak_groups'):
        src = _segment(fn)
        assert '_ldap_outpost_url()' in src and 'ldap://127.0.0.1:389' not in src


@pytest.mark.parametrize('fn, needle', [
    ('_ensure_authentik_webadmin', "_remote_ldap_route_hint(ak_cfg)"),
    ('_authentik_deploy_final_verify_ldap_sa', '_remote_ldap_route_hint()'),
])
def test_failed_checks_say_the_real_cause_on_a_second_server(fn, needle):
    assert needle in _segment(fn)
