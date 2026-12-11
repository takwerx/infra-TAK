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
"""ATLAS device listener (:8449): prove X-SSL-Client-Cert came from Caddy (ops #2007, infra-TAK #1019).

ATLAS 2.33.0 and newer can require `X-Infratak-Device-Proxy-Auth` to match
`TAKMDM_DEVICE_PROXY_SECRET`. What must hold here:

  - Caddy's :8449 site sends the header from its own value file (never the sign-in value, never
    written into the Caddyfile), and the ATLAS 443 site strips both device headers from clients;
  - ATLAS is armed only on proof: this deployment's own :8449 block sends the header, the value
    file holds the console's value, Caddy runs with it, the box is on the private layout;
  - ⚠️ ATLAS holding a secret Caddy does not send is a silent lockout of every device, so it is
    taken back out when the proof stops holding (boot), when the restart does not come back or
    holds another value, and before a Rollback to a release that does not send it;
  - rotation moves the file, the console's state and every armed deployment together.

app.py cannot be imported in a test, so its functions are cut out of it and run against stubs.
"""
import ast
import http.server
import json
import os
import pathlib
import re
import subprocess
import sys
import threading
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

import modules.atlas as atlas  # noqa: E402

SECRET = 'd' * 64
OTHER = 'e' * 64
HEADER = 'X-Infratak-Device-Proxy-Auth'
FILE_PATH = '/var/lib/caddy/infratak-proxy-auth-atlas-device'
HEX64 = re.compile(r'^[0-9a-f]{64}$')


def _segment(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found at module level in app.py')


def _load(names, ns):
    exec(compile('\n\n'.join(_segment(n) for n in names), 'app.py', 'exec'), ns)
    return ns


# ══════════════════════════════════════════════════════════════════════════════
# The console side (app.py)
# ══════════════════════════════════════════════════════════════════════════════

class Console:
    """`_atlas_device_proxy_token` against stubs for the state file and the value files."""

    def __init__(self, *, private=True, state=None, write_fails=False, readback=None):
        self.state = dict(state if state is not None else {'secret': 'a' * 64, 'private': private})
        self.files = {}
        self.writes = []
        me = self

        def save(st):
            me.state = dict(st)

        def write(kind, value):
            me.writes.append((kind, value))
            if write_fails:
                raise RuntimeError('denied')
            me.files[kind] = value

        ns = {'re': re, 'os': os, 'secrets': __import__('secrets'), 'print': lambda *a, **k: None,
              '_caddy_private': lambda: private,
              '_proxy_auth_state': lambda create=False: dict(me.state),
              '_save_proxy_auth_state': save,
              '_caddy_write_proxy_auth_file': write,
              '_caddy_read_proxy_auth_file': lambda kind: (readback if readback is not None
                                                           else me.files.get(kind, '')),
              '_caddy_account': lambda: ('/var/lib/caddy', 998, 999)}
        _load(['_CADDY_PROXY_AUTH_FILES', '_PROXY_AUTH_VALUE_RE', '_caddy_proxy_auth_path',
               '_caddy_proxy_auth_token', '_atlas_device_proxy_token'], ns)
        self.ns = ns

    def token(self):
        return self.ns['_atlas_device_proxy_token']()


def test_a_moved_box_sends_a_file_placeholder_for_its_own_value():
    box = Console()
    token = box.token()
    assert token == '{file.%s}' % FILE_PATH
    value = box.state['atlas_device_secret']
    assert HEX64.match(value) and value not in token
    assert box.files == {'atlas_device': value}


def test_the_device_value_is_not_the_signin_value_or_atlas_signin_value():
    box = Console(state={'secret': 'a' * 64, 'atlas_secret': 'b' * 64, 'private': True})
    box.token()
    assert box.state['atlas_device_secret'] not in (box.state['secret'], box.state['atlas_secret'])
    assert box.ns['_CADDY_PROXY_AUTH_FILES']['atlas_device'] not in (
        box.ns['_CADDY_PROXY_AUTH_FILES']['console'], box.ns['_CADDY_PROXY_AUTH_FILES']['atlas'])


def test_a_box_not_moved_yet_sends_nothing_and_writes_nothing():
    box = Console(private=False)
    assert box.token() == ''
    assert box.writes == [] and 'atlas_device_secret' not in box.state


def test_the_value_is_kept_between_caddyfile_writes():
    box = Console()
    first = box.token()
    value = box.state['atlas_device_secret']
    box.writes.clear()
    assert box.token() == first
    assert box.state['atlas_device_secret'] == value and box.writes == []     # no second write


def test_a_value_file_that_is_missing_is_written_back():
    box = Console(state={'secret': 'a' * 64, 'private': True, 'atlas_device_secret': SECRET})
    assert box.token() == '{file.%s}' % FILE_PATH
    assert box.files == {'atlas_device': SECRET}


def test_a_value_file_that_cannot_be_written_means_no_header():
    """An unreadable file gives an EMPTY header at request time, so never promise one."""
    assert Console(write_fails=True).token() == ''


def test_a_value_file_that_does_not_read_back_means_no_header():
    assert Console(readback='f' * 64).token() == ''


def test_a_stored_value_that_is_not_64_hex_is_replaced():
    box = Console(state={'secret': 'a' * 64, 'private': True, 'atlas_device_secret': 'x}\nadmin :2019'})
    assert box.token() != ''
    assert HEX64.match(box.state['atlas_device_secret'])


# ── the Caddyfile writer ─────────────────────────────────────────────────────

def _generate_src():
    return _segment('generate_caddyfile')


def test_the_device_site_sends_the_header_from_the_token_only():
    src = _generate_src()
    lines = [l for l in src.splitlines() if HEADER in l and 'lines.append' in l and 'header_up' in l]
    assert len(lines) == 1 and '{_at_dev_token}' in lines[0], lines
    assert '_at_dev_token = _atlas_device_proxy_token()' in src
    # inside the :8449 reverse_proxy block, after the certificate header, and only when set
    i_cert = src.index('header_up X-SSL-Client-Cert')
    i_dev = src.index('header_up X-Infratak-Device-Proxy-Auth')
    i_close = src.index('lines.append(f"        }}")', i_dev)
    assert i_cert < i_dev < i_close
    assert 'if _at_dev_token:' in src[i_cert:i_dev]


def test_the_atlas_console_site_strips_both_device_headers_from_the_client():
    src = _generate_src()
    for h in ('X-SSL-Client-Cert', 'X-Infratak-Device-Proxy-Auth'):
        assert src.count('request_header -%s' % h) == 1, h
    i_strip = src.index('_emit_ak_header_strip("        ")\n            # ops #2007')
    i_a = src.index('request_header -X-SSL-Client-Cert')
    i_b = src.index('request_header -X-Infratak-Device-Proxy-Auth')
    i_fa = src.index('_caddy_forward_auth_lines(ak_up, "        ", _ATLAS_AK_COPY_HEADERS')
    # in the route, after the Authentik strip and before sign-in and the proxy
    assert i_strip < i_a < i_b < i_fa


def test_the_two_forward_auth_headers_still_come_from_their_own_tokens():
    """The sign-in header lines are untouched (ops #814's own test counts them)."""
    src = _generate_src()
    assert "_caddy_proxy_auth_token('atlas', _at_pa)" in src
    assert "_caddy_proxy_auth_token('console', _pa_secret)" in src


# ── the private move, the heal and rotation keep the device value ────────────

def test_the_private_move_keeps_a_device_value_minted_during_it():
    src = _segment('_caddy_make_private_locked')
    i_gen = src.index('generate_caddyfile(settings)')
    i_keep = src.index("new_state['atlas_device_secret'] = _dev_minted")
    i_final = src.index('final_state = dict(new_state)')
    assert i_gen < i_keep < i_final


def test_the_value_file_is_healed_with_the_others_and_not_in_the_running_config():
    heal = _segment('_caddy_make_private_locked')
    assert "('atlas_device', 'atlas_device_secret')" in heal
    problem = _segment('_caddy_private_problem')
    assert "state.get('atlas_device_secret')" in problem


class Rot:
    """`_rotate_proxy_auth_private` with a device value (and without one)."""

    def __init__(self, *, device=True, device_errs=None, write_fails_on=None):
        self.state = {'secret': 'a' * 64, 'atlas_secret': 'b' * 64, 'enforce': True, 'private': True}
        if device:
            self.state['atlas_device_secret'] = SECRET
        self.files = {'console': 'a' * 64, 'atlas': 'b' * 64}
        if device:
            self.files['atlas_device'] = SECRET
        self.device_calls, self.audits = [], []
        errs = list(device_errs or [])
        me = self

        def write_file(kind, value):
            if write_fails_on == kind and value not in me.files.values():
                raise RuntimeError('denied')
            me.files[kind] = value

        def device_apply(secret, plog=None):
            me.device_calls.append(secret)
            return errs.pop(0) if errs else []

        def save(st):
            me.state = dict(st)

        ns = {'re': re, 'os': os, 'json': json, 'secrets': __import__('secrets'),
              'threading': threading, 'time': __import__('time'),
              'print': lambda *a, **k: None, 'CADDYFILE_PATH': '/etc/caddy/Caddyfile',
              'load_settings': lambda: {'fqdn': 'example.com', 'atlas_enabled': True},
              '_proxy_auth_state': lambda create=False: dict(me.state),
              '_save_proxy_auth_state': save, '_caddy_private': lambda: True,
              '_caddy_account': lambda: ('/var/lib/caddy', 998, 999),
              '_caddy_write_proxy_auth_file': write_file,
              '_caddy_read_proxy_auth_file': lambda kind: me.files.get(kind, ''),
              '_proxy_auth_atlas_apply': lambda secret, plog=None: [],
              '_proxy_auth_device_apply': device_apply,
              '_write_private_file': lambda path, content: None,
              '_PROXY_AUTH_BACKUP_FILE': '/cfg/x.json',
              'audit': lambda ev, detail='', force=False: me.audits.append(ev)}
        _load(['_CADDY_PROXY_AUTH_FILES', '_PROXY_AUTH_VALUE_RE', '_caddy_proxy_auth_path',
               '_caddy_proxy_auth_token', '_rotate_proxy_auth_private'], ns)
        self.ns = ns

    def rotate(self):
        caddyfile = 'x {\n request_header @needs_sso X-Infratak-Proxy-Auth {file./var/lib/caddy/infratak-proxy-auth-console}\n}\n'
        return self.ns['_rotate_proxy_auth_private'](lambda m: None, [], dict(self.state), caddyfile)


def test_rotation_moves_the_device_value_with_the_others():
    rot = Rot()
    res = rot.rotate()
    assert res['success'] is True, res
    new = rot.state['atlas_device_secret']
    assert HEX64.match(new) and new != SECRET
    assert rot.files['atlas_device'] == new
    assert rot.device_calls == [new]                       # ATLAS got the same value Caddy reads


def test_rotation_leaves_a_box_with_no_device_value_alone():
    rot = Rot(device=False)
    assert rot.rotate()['success'] is True
    assert 'atlas_device_secret' not in rot.state and 'atlas_device' not in rot.files
    assert rot.device_calls == []


def test_a_device_value_atlas_will_not_take_rolls_everything_back():
    rot = Rot(device_errs=[['ATLAS: compose failed']])
    res = rot.rotate()
    assert res['success'] is False and res['rolled_back'] is True
    assert rot.state['atlas_device_secret'] == SECRET
    assert rot.files['atlas_device'] == SECRET
    assert rot.device_calls[-1] == SECRET                  # ATLAS put back on the old value


def test_a_device_value_file_that_cannot_be_written_rolls_back():
    rot = Rot(write_fails_on='atlas_device')
    res = rot.rotate()
    assert res['success'] is False
    assert rot.state['atlas_device_secret'] == SECRET and rot.files['atlas_device'] == SECRET


# ── startup and rollback ─────────────────────────────────────────────────────

def test_rollback_takes_the_requirement_off_before_the_checkout_is_left_behind():
    src = _segment('console_rollback_api')
    i_dg = src.index("get('disarm_device_gate')")
    i_restart = src.index('_detached_console_restart()')
    i_checkout = src.index("_rollback_git(console_dir, ['checkout', '--force', target])")
    assert i_checkout < i_dg < i_restart
    assert 'atlas_device_reset' in src and 'TAKMDM_DEVICE_PROXY_SECRET' in src


def test_the_console_converges_the_device_gate_at_every_start():
    assert "get('converge_device_gate')" in APP
    assert "name='startup-atlas-device-gate-converge'" in APP
    # after the private move, which it depends on
    assert APP.index('if _caddy_make_private() ==') < APP.index("name='startup-atlas-device-gate-converge'")


def test_the_module_can_ask_caddys_running_config():
    ctx_src = APP[APP.index('_MODULE_CTX = {'):APP.index('_registry_loaded = mod_registry.load_all')]
    assert "'_caddy_admin_config_text': _caddy_admin_config_text" in ctx_src


# ══════════════════════════════════════════════════════════════════════════════
# The ATLAS module
# ══════════════════════════════════════════════════════════════════════════════

def _caddyfile(*, device_header=True, ports=(8760,), extra_443=True, file_path=FILE_PATH):
    """A generated Caddyfile: the 443 site carries the sign-in header (S-1), which must NOT
    be mistaken for the device header; each :8449 site is optionally given the device one."""
    out = ['{', '    admin unix//run/caddy/admin.sock|0200', '}']
    for n, port in enumerate(ports):
        host = 'atlas%d.example.com' % n
        if extra_443:
            out += ['# ATLAS MDM — administration console (443)', '%s {' % host,
                    '    request_header X-Infratak-Proxy-Auth {file./var/lib/caddy/infratak-proxy-auth-atlas}',
                    '    reverse_proxy 127.0.0.1:%d' % port, '}', '']
        out += ['# ATLAS MDM — device management channel (TLS :8449, mutual TLS)',
                '%s:8449 {' % host, '    tls {', '    }', '    @atlas_device path /api/v1/device/*',
                '    handle @atlas_device {', '        reverse_proxy 127.0.0.1:%d {' % port,
                '            header_up X-SSL-Client-Cert {http.request.tls.client.certificate_der_base64}']
        if device_header:
            out.append('            header_up %s {file.%s}' % (HEADER, file_path))
        out += ['        }', '    }', '    respond 404', '}', '']
    return '\n'.join(out) + '\n'


class Box:
    """A box with N ATLAS deployments, everything outside the module stubbed."""

    def __init__(self, tmp_path, monkeypatch, *, ports=(8760,), caddyfile=None, state=None,
                 value_file=SECRET, running='ok', reload_ok=True, restart_ok=True,
                 api_up=True, probe='match', armed=None):
        self.tmp = tmp_path
        self.log, self.restarts, self.reloads, self.generated = [], [], [], []
        self.caddyfile = caddyfile if caddyfile is not None else _caddyfile(ports=ports)
        self.state = state if state is not None else {'private': True, 'atlas_device_secret': SECRET,
                                                      'secret': 'a' * 64}
        self.running = running            # 'ok' | 'missing' | 'raises'
        self.reload_ok, self.restart_ok, self.api_up, self.probe = reload_ok, restart_ok, api_up, probe
        self.value_file = value_file
        self.insts, self.dirs = [], {}
        for n, port in enumerate(ports):
            d = tmp_path / ('dep%d' % n)
            d.mkdir()
            body = 'TAKMDM_X=1\n'
            if armed and armed[n]:
                body += '%s=%s\n' % (atlas.DEVICE_SECRET_ENV, armed[n])
            (d / '.env').write_text(body)
            inst = {'slug': None if n == 0 else 'agency%d' % n, 'port': port}
            self.insts.append(inst)
            self.dirs[port] = d
        me = self

        def fake_paths(ctx=None, inst=None):
            return {'dir': str(me.dirs[inst['port']]), 'port': inst['port'], 'slug': inst['slug'],
                    'compose_project': 'p%d' % inst['port']}

        def compose(ctx, action, timeout=180, inst=None):
            me.restarts.append(inst['port'])
            return types.SimpleNamespace(returncode=0 if me.restart_ok else 1, stdout='', stderr='')

        def admin_text(timeout=10):
            if me.running == 'raises':
                raise OSError('socket is mode 0200')
            return json.dumps({'headers': [HEADER] * len(atlas._device_blocks(me.caddyfile))}) \
                if me.running == 'ok' else '{}'

        def reload_(plog=None, **k):
            me.reloads.append(1)
            return me.reload_ok

        def generate(settings):
            me.generated.append(1)
            me.caddyfile = _caddyfile(ports=ports)

        monkeypatch.setattr(atlas, 'instance_paths', fake_paths)
        monkeypatch.setattr(atlas, '_compose', compose)
        monkeypatch.setattr(atlas, 'load_instances', lambda ctx: list(me.insts))
        monkeypatch.setattr(atlas, 'instance_is_built', lambda ctx, inst, projects=None: True)
        monkeypatch.setattr(atlas, 'compose_projects_present', lambda ctx=None: set())
        monkeypatch.setattr(atlas, '_read_proxy_auth_state', lambda ctx=None: dict(me.state))
        monkeypatch.setattr(atlas, '_read_caddyfile', lambda ctx=None: me.caddyfile)
        monkeypatch.setattr(atlas, '_api_running', lambda ctx, inst, wait=90, sleep=None: me.api_up)
        monkeypatch.setattr(atlas, '_probe_device_gate', lambda ctx, inst, secret: me.probe)
        monkeypatch.setattr(atlas, '_PROBE_WAIT', 0)
        self.ctx = {'_read_priv': lambda p: me.value_file, '_caddy_admin_config_text': admin_text,
                    '_caddy_reload': reload_, 'generate_caddyfile': generate,
                    'load_settings': lambda: {}}
        self.say = self.log.append

    def env(self, n=0):
        body = (self.dirs[self.insts[n]['port']] / '.env').read_text()
        lines = [l for l in body.splitlines() if l.startswith(atlas.DEVICE_SECRET_ENV + '=')]
        return lines[-1].split('=', 1)[1] if lines else ''

    def one(self, n=0):
        return atlas._device_gate_one(self.ctx, self.insts[n], self.say, {})


# ── arming only on proof ─────────────────────────────────────────────────────

def test_it_arms_when_caddy_provably_sends_the_value(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch)
    assert box.one() == 'armed'
    assert box.env() == SECRET and box.restarts == [8760]


def test_it_says_so_when_this_atlas_does_not_check_the_value_yet(tmp_path, monkeypatch):
    """ATLAS older than 2.33.0 ignores the line. The line is still written (it counts after
    an ATLAS update), but the log must not claim ATLAS now requires the secret (ops #2007,
    seen on a box on ATLAS 1.54.1)."""
    box = Box(tmp_path, monkeypatch, probe='inert')
    assert box.one() == 'armed' and box.env() == SECRET
    assert not any('now requires' in l for l in box.log)
    assert any('does not check it yet' in l and '2.33.0' in l for l in box.log)


def test_it_says_ATLAS_now_requires_it_only_when_the_probe_matched(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, probe='match')
    assert box.one() == 'armed'
    assert any('now requires' in l for l in box.log)


def test_the_env_line_is_written_before_the_api_is_recreated_and_checked_after(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch)
    seen = []
    monkeypatch.setattr(atlas, '_probe_device_gate',
                        lambda ctx, inst, secret: seen.append((box.env(), list(box.restarts))) or 'match')
    box.one()
    assert seen == [(SECRET, [8760])]


def test_it_never_arms_on_the_signin_header_of_the_443_site(tmp_path, monkeypatch):
    """The trap in the plan: the 443 block already carries X-Infratak-Proxy-Auth, so a check
    that looked at the whole Caddyfile (or at the sign-in header) would pass wrongly."""
    box = Box(tmp_path, monkeypatch, caddyfile=_caddyfile(device_header=False))
    assert 'X-Infratak-Proxy-Auth' in box.caddyfile
    assert box.one() == 'skipped'
    assert box.env() == '' and box.restarts == []
    assert any('does not send' in l for l in box.log)


@pytest.mark.parametrize('state', [
    {},                                                                  # no state readable
    {'private': False, 'atlas_device_secret': SECRET},                   # not moved yet
    {'private': True},                                                   # no value yet
    {'private': True, 'atlas_device_secret': 'nothex'},
])
def test_it_never_arms_without_a_value_on_the_private_layout(tmp_path, monkeypatch, state):
    box = Box(tmp_path, monkeypatch, state=state)
    assert box.one() == 'skipped' and box.env() == '' and box.restarts == []


def test_it_never_arms_when_the_value_file_holds_another_value(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, value_file=OTHER)
    assert box.one() == 'skipped' and box.env() == '' and box.restarts == []


def test_it_never_arms_when_the_value_file_cannot_be_read(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch)
    box.ctx['_read_priv'] = lambda p: (_ for _ in ()).throw(PermissionError(p))
    assert box.one() == 'skipped' and box.env() == ''


def test_it_never_arms_when_caddy_is_not_running_with_the_header(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, running='missing')
    assert box.one() == 'skipped' and box.env() == '' and box.restarts == []


def test_a_non_root_console_that_cannot_ask_caddy_arms_only_after_a_checked_reload(tmp_path, monkeypatch):
    refused_dir = tmp_path / 'a'
    refused_dir.mkdir()
    refused = Box(refused_dir, monkeypatch, running='raises', reload_ok=False)
    assert refused.one() == 'skipped' and refused.env() == '' and refused.reloads == [1]
    ok_dir = tmp_path / 'b'
    ok_dir.mkdir()
    allowed = Box(ok_dir, monkeypatch, running='raises', reload_ok=True)
    assert allowed.one() == 'armed' and allowed.env() == SECRET


def test_each_deployment_is_judged_by_its_own_device_site(tmp_path, monkeypatch):
    """An agency whose :8449 block has no header is not armed because the plain one has it."""
    both = _caddyfile(ports=(8760, 8761))
    agency_block = both.index('atlas1.example.com:8449')
    cut = both.index('header_up %s' % HEADER, agency_block)
    only_first = both[:cut] + both[both.index('\n', cut) + 1:]
    box = Box(tmp_path, monkeypatch, ports=(8760, 8761), caddyfile=only_first)
    assert box.one(0) == 'armed' and box.one(1) == 'skipped'
    assert box.env(0) == SECRET and box.env(1) == ''


def test_two_deployments_both_get_the_value_when_both_sites_send_it(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, ports=(8760, 8761))
    out = atlas._converge_device_gate_locked(box.ctx, box.say)
    assert box.env(0) == SECRET and box.env(1) == SECRET
    assert out == {'atlas': 'armed', 'atlas-agency1': 'armed'} or set(out.values()) == {'armed'}


# ── taking it back out ───────────────────────────────────────────────────────

def test_a_box_whose_caddy_stopped_sending_is_disarmed_at_the_next_start(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, armed=[SECRET], caddyfile=_caddyfile(device_header=False),
              state={'private': True, 'atlas_device_secret': SECRET})
    box.caddyfile = _caddyfile(device_header=False)
    box.ctx['generate_caddyfile'] = lambda s: None          # the regenerate does not help
    out = atlas._converge_device_gate_locked(box.ctx, box.say)
    assert box.env() == '' and box.restarts == [8760] and out == {'atlas': 'disarmed'}
    assert any('Devices keep checking in' in l for l in box.log)


def test_a_restored_caddyfile_without_the_header_disarms(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, armed=[SECRET], caddyfile=_caddyfile(device_header=False))
    assert box.one() == 'disarmed' and box.env() == ''


def test_an_armed_box_that_is_in_order_is_left_alone(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, armed=[SECRET])
    assert box.one() == 'ok' and box.restarts == []


def test_a_stale_value_is_brought_in_line_with_what_caddy_sends(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, armed=[OTHER])
    assert box.one() == 'synced' and box.env() == SECRET and box.restarts == [8760]


def test_an_api_that_does_not_come_back_gets_the_line_taken_out_again(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, api_up=False)
    assert box.one() == 'failed' and box.env() == ''
    assert box.restarts == [8760, 8760]                    # armed, then recreated without it


def test_an_atlas_that_holds_another_value_gets_the_line_taken_out_again(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, probe='mismatch')
    assert box.one() == 'failed' and box.env() == '' and box.restarts == [8760, 8760]


@pytest.mark.parametrize('probe', ['match', 'inert'])
def test_an_older_atlas_keeps_the_harmless_line(tmp_path, monkeypatch, probe):
    """ATLAS older than 2.33.0 ignores the line, so it is inert, not a lockout."""
    box = Box(tmp_path, monkeypatch, probe=probe)
    assert box.one() == 'armed' and box.env() == SECRET


def test_an_atlas_that_never_answers_the_check_gets_the_line_taken_out(tmp_path, monkeypatch):
    """Rocky 9 box, ops #2007: the first probe came before ATLAS listened. No answer is no
    proof, so the line is never kept on it, and "now requires" is never logged."""
    box = Box(tmp_path, monkeypatch, probe='unknown')
    assert box.one() == 'failed' and box.env() == '' and box.restarts == [8760, 8760]
    assert not any('now requires' in l for l in box.log)
    assert any('did not answer' in l for l in box.log)


def test_the_check_waits_for_atlas_to_start_listening(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch)
    answers = iter(['unknown', 'unknown', 'match'])
    asked = []
    monkeypatch.setattr(atlas, '_probe_device_gate',
                        lambda ctx, inst, secret: asked.append(1) or next(answers))
    monkeypatch.setattr(atlas, '_probe_pause', lambda s: None)
    monkeypatch.setattr(atlas, '_PROBE_WAIT', 90)
    assert box.one() == 'armed' and box.env() == SECRET and len(asked) == 3
    assert any('now requires' in l for l in box.log)


def test_a_restart_that_fails_takes_the_line_back_out(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, restart_ok=False)
    assert box.one() == 'failed' and box.env() == ''


def test_the_value_is_never_written_to_the_log(tmp_path, monkeypatch):
    for kwargs in ({}, {'api_up': False}, {'probe': 'mismatch'}, {'value_file': OTHER}):
        sub = tmp_path / ('r%d' % len(list(tmp_path.iterdir())))
        sub.mkdir()
        box = Box(sub, monkeypatch, **kwargs)
        box.one()
        assert SECRET not in '\n'.join(box.log) and OTHER not in '\n'.join(box.log)


# ── boot ─────────────────────────────────────────────────────────────────────

def test_boot_regenerates_the_caddyfile_when_the_device_site_has_no_header_yet(tmp_path, monkeypatch):
    """A console that updated carries the code but its Caddyfile is the old text."""
    box = Box(tmp_path, monkeypatch, caddyfile=_caddyfile(device_header=False))
    out = atlas._converge_device_gate_locked(box.ctx, box.say)
    assert box.generated == [1] and box.reloads
    assert box.env() == SECRET and out == {'atlas': 'armed'}


def test_boot_does_not_regenerate_a_box_that_is_not_on_the_private_layout(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, caddyfile=_caddyfile(device_header=False),
              state={'private': False, 'atlas_device_secret': SECRET})
    atlas._converge_device_gate_locked(box.ctx, box.say)
    assert box.generated == [] and box.env() == ''


def test_boot_with_no_atlas_does_nothing(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch)
    monkeypatch.setattr(atlas, 'load_instances', lambda ctx: [])
    assert atlas._converge_device_gate_locked(box.ctx, box.say) == {}
    assert box.generated == [] and box.restarts == []


def test_a_problem_with_one_deployment_does_not_stop_the_others(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, ports=(8760, 8761))
    real = atlas._device_gate_one

    def flaky(ctx, inst, say, running=None):
        if inst['port'] == 8760:
            raise PermissionError('.env')
        return real(ctx, inst, say, running)

    monkeypatch.setattr(atlas, '_device_gate_one', flaky)
    out = atlas._converge_device_gate_locked(box.ctx, box.say)
    assert out['atlas'] == 'failed' and box.env(1) == SECRET


def test_after_a_deploy_or_update_a_failure_never_fails_the_job(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch)
    monkeypatch.setattr(atlas, '_device_gate_one',
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError('boom')))
    atlas.converge_device_gate_one(box.ctx, box.insts[0], box.say)       # must not raise
    assert any('not checked' in l for l in box.log)


def test_deploy_and_both_update_paths_check_the_device_gate():
    src = (REPO / 'modules' / 'atlas.py').read_text(encoding='utf-8')
    assert len(re.findall(r'(?<!def )converge_device_gate_one\(ctx, ', src)) == 3
    assert "'converge_device_gate': converge_device_gate" in src
    assert "'disarm_device_gate': disarm_device_gate" in src


# ── rollback and rotation ────────────────────────────────────────────────────

def test_rollback_takes_the_line_off_only_where_it_is(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, ports=(8760, 8761), armed=[SECRET, None])
    out = atlas.disarm_device_gate(box.ctx, box.say)
    assert out == {'atlas': 'disarmed'} and box.env(0) == '' and box.restarts == [8760]


def test_rollback_reports_an_atlas_that_would_not_restart(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, armed=[SECRET], restart_ok=False)
    assert atlas.disarm_device_gate(box.ctx, box.say) == {'atlas': 'failed'}


def test_rotation_switches_only_armed_deployments(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, ports=(8760, 8761), armed=[SECRET, None])
    touched, errors = atlas.rotate_device_proxy_secret(box.ctx, OTHER)
    assert (touched, errors) == (1, []) and box.env(0) == OTHER and box.env(1) == ''


def test_rotation_puts_the_old_value_back_when_the_restart_fails(tmp_path, monkeypatch):
    box = Box(tmp_path, monkeypatch, armed=[SECRET], restart_ok=False)
    touched, errors = atlas.rotate_device_proxy_secret(box.ctx, OTHER)
    assert touched == 0 and len(errors) == 1 and box.env() == SECRET


# ── the probe, against something that answers like ATLAS ─────────────────────

def _atlas_stand_in(holds):
    """A loopback server that answers a device check-in the way ATLAS 2.33.0 does: with a
    secret set, a certificate header counts only when the proxy header matches."""
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            sent = self.headers.get(HEADER, '')
            if holds is not None and sent != holds:
                body = b'{"detail":"client certificate not forwarded by the trusted proxy"}'
            else:
                body = b'{"detail":"invalid client certificate"}'
            self.send_response(401)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.mark.parametrize('holds,want', [(SECRET, 'match'), (OTHER, 'mismatch'), (None, 'inert')])
def test_the_probe_tells_a_matching_atlas_from_a_mismatched_or_older_one(monkeypatch, holds, want):
    srv = _atlas_stand_in(holds)
    try:
        monkeypatch.setattr(atlas, 'instance_paths', lambda ctx=None, inst=None: {'port': srv.server_port})
        assert atlas._probe_device_gate({}, {}, SECRET) == want
    finally:
        srv.shutdown()
        srv.server_close()


def test_the_probe_says_unknown_when_nothing_answers(monkeypatch):
    monkeypatch.setattr(atlas, 'instance_paths', lambda ctx=None, inst=None: {'port': 1})
    assert atlas._probe_device_gate({}, {}, SECRET) == 'unknown'


# ── the Caddyfile reader ─────────────────────────────────────────────────────

def test_the_device_block_is_found_by_its_port_not_by_a_prefix_of_it():
    body = _caddyfile(ports=(8760, 87601))
    assert HEADER in atlas._device_block_for(body, 8760)
    assert atlas._device_block_for(body, 876) == ''
    assert atlas._device_block_for(body, 87601) != atlas._device_block_for(body, 8760)


def test_remove_env_value_takes_every_copy_and_nothing_else(tmp_path):
    env = tmp_path / '.env'
    env.write_text('A=1\n%s=x\nB=2\n%s=y\n# %s=comment\n' % ((atlas.DEVICE_SECRET_ENV,) * 3))
    assert atlas._remove_env_value(str(env), atlas.DEVICE_SECRET_ENV) is True
    assert env.read_text() == 'A=1\nB=2\n# %s=comment\n' % atlas.DEVICE_SECRET_ENV
    assert atlas._remove_env_value(str(env), atlas.DEVICE_SECRET_ENV) is False


# ── a box with no domain (IP only): no Caddyfile, no device site, never armed ──────

def test_generate_caddyfile_returns_before_any_site_when_the_box_has_no_domain():
    """ops #2007 round 3. `generate_caddyfile` stops at an empty `fqdn` before it writes the
    ATLAS device site, so an IP-only box never gets a :8449 site or the header."""
    src = _generate_src()
    stop = src.index("if not domain:\n        return")
    assert stop < src.index('mod_registry.atlas.caddy_sites')
    assert stop < src.index('_atlas_device_proxy_token()')


def test_a_box_with_no_domain_is_never_armed_and_its_atlas_is_left_alone(tmp_path, monkeypatch):
    """No Caddyfile on the box (no domain) is `no device site`: the boot check does not arm,
    does not restart ATLAS, and does not touch its `.env`."""
    box = Box(tmp_path, monkeypatch, caddyfile='')
    box.ctx['generate_caddyfile'] = lambda s: None       # what it does with no domain
    assert box.one() == 'skipped'
    assert atlas._converge_device_gate_locked(box.ctx, box.say) == {}
    assert box.env() == '' and box.restarts == []
    assert any('no device site' in line for line in box.log)
