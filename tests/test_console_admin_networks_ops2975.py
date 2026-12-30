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
"""ops #2975: `console_admin_networks` — only the listed networks reach the console.

Three layers are tested:
  * the pure module (input checks, the address both doors share, the Caddy text),
  * the app.py helpers (firewall door, revert timer), cut out of app.py and run against fakes,
  * the shipped text (route guards, the 404 edge route, the start.sh skip, the rollback warning),
    plus what a real Caddy makes of the generated block (skipped where caddy is not installed).
"""

import ast
import ipaddress
import json
import pathlib
import re
import shutil
import subprocess
import threading

import pytest

from modules import console_access as ca

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
NETS = ['203.0.113.0/24', '2001:db8::/32']


def _func_src(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} is missing from app.py (ops #2975)')


# --- input checks -------------------------------------------------------------------------------

def test_parse_normalizes_and_dedupes():
    nets, errs = ca.parse_networks('203.0.113.0/24, 198.51.100.7 203.0.113.0/24\n2001:db8::/32')
    assert errs == []
    assert nets == ['203.0.113.0/24', '198.51.100.7/32', '2001:db8::/32']


@pytest.mark.parametrize('bad', [
    '0.0.0.0/0', '::/0', '0.0.0.0', '10.0.0.1/8', '203.0.113.0/33', 'junk', '1.2.3', '1.2.3.4/24/1',
    '127.0.0.1', '::1', '127.0.0.0/8', '::ffff:10.0.0.1', '224.0.0.0/4', '10.0.0.0/8;rm', '10.0.0.0/8}',
    '10.0.0.0/8 }', 'a' * 60,
])
def test_parse_refuses_each_bad_entry(bad):
    nets, errs = ca.parse_networks([bad])
    assert errs, f'{bad!r} must be refused'


def test_one_bad_entry_refuses_the_whole_list():
    nets, errs = ca.parse_networks(['10.0.0.0/8', 'junk'])
    assert errs and ca.parse_networks(['10.0.0.0/8'])[1] == []


def test_empty_and_missing_are_off_not_errors():
    assert ca.parse_networks(None) == ([], [])
    assert ca.parse_networks('') == ([], [])
    assert ca.parse_networks([]) == ([], [])


def test_more_than_32_is_refused():
    many = ['10.%d.0.0/16' % i for i in range(33)]
    assert ca.parse_networks(many)[1]
    assert ca.parse_networks(many[:32])[1] == []


def test_non_text_entries_are_refused():
    assert ca.parse_networks([None])[1]
    assert ca.parse_networks([5])[1]
    assert ca.parse_networks(5)[1]


def test_saved_list_reader_drops_bad_entries_and_never_raises():
    assert ca.valid_networks(['10.0.0.0/8', 'junk', '1.2.3.4', '10.0.0.0/8']) == ['10.0.0.0/8', '1.2.3.4/32']
    assert ca.valid_networks(['junk', '0.0.0.0/0']) == []          # all bad: the setting is off
    assert ca.valid_networks(None) == [] and ca.valid_networks({'a': 1}) == []
    assert len(ca.valid_networks(['10.%d.0.0/16' % i for i in range(40)])) == 32


# --- the address both doors share ---------------------------------------------------------------

def test_inside_and_outside_address():
    assert ca.ip_in_networks('203.0.113.9', NETS)
    assert ca.ip_in_networks('2001:db8::5', NETS)
    assert not ca.ip_in_networks('198.51.100.1', NETS)
    assert not ca.ip_in_networks('', NETS) and not ca.ip_in_networks('not-an-ip', NETS)
    assert ca.ip_in_networks('127.0.0.1', NETS) and ca.ip_in_networks('::1', NETS)
    assert ca.ip_in_networks('::ffff:203.0.113.9', NETS)            # mapped form counts as the IPv4


def test_browser_address_spoofed_forwarded_for_does_not_help():
    # direct connection on 5001: the real peer is used, X-Forwarded-For is never read
    assert ca.browser_address('198.51.100.1', '203.0.113.9') == ('198.51.100.1', False)
    # behind Caddy: the peer is loopback, Caddy's own entry is the LAST one
    assert ca.browser_address('127.0.0.1', '203.0.113.9') == ('203.0.113.9', False)
    assert ca.browser_address('127.0.0.1', '203.0.113.9, 198.51.100.1') == ('198.51.100.1', False)
    # a client that sends its own header cannot put an allowed address in the last slot
    assert ca.browser_address('127.0.0.1', '203.0.113.9, 198.51.100.77') == ('198.51.100.77', False)
    # loopback with no header is a local caller (SSH tunnel)
    assert ca.browser_address('127.0.0.1', None) == ('127.0.0.1', True)
    assert ca.browser_address('::1', '') == ('::1', True)
    # junk in the header is not an address
    assert ca.browser_address('127.0.0.1', 'junk') == ('127.0.0.1', False)


def test_peer_warning():
    assert 'relay' in ca.peer_warning('172.31.99.5')
    assert 'private' in ca.peer_warning('10.1.2.3')
    assert ca.peer_warning('8.8.8.8') == ''
    assert ca.peer_warning('junk') == ''


# --- pending save (the "Keep this?" timer state) ------------------------------------------------

def test_pending_state():
    assert ca.pending_state(None, 100) == ('none', 0)
    assert ca.pending_state({}, 100) == ('none', 0)
    assert ca.pending_state({'deadline': 130}, 100) == ('wait', 30.0)
    assert ca.pending_state({'deadline': 100}, 100) == ('expired', 0)
    assert ca.pending_state({'deadline': 'x'}, 100) == ('expired', 0)      # damaged: go back
    assert ca.pending_state({'deadline': None}, 100) == ('expired', 0)
    assert ca.pending_state('junk', 100) == ('expired', 0)


# --- the Caddy text -----------------------------------------------------------------------------

BODY = ['    route /health* {', '        reverse_proxy 127.0.0.1:8080', '    }',
        '    route {', '        reverse_proxy 127.0.0.1:5001', '    }']


def test_off_is_byte_identical():
    assert ca.wrap_console_block(BODY, [], feed_enabled=True, log=True) == BODY
    assert ca.wrap_console_block(BODY, None) == BODY


def test_on_puts_the_gate_first_inside_one_route():
    out = ca.wrap_console_block(BODY, NETS)
    assert out[0] == '    route {'
    assert out[1] == '        @outside_admin {'
    assert 'not remote_ip 203.0.113.0/24 2001:db8::/32 127.0.0.0/8 ::1/128' in out[2]
    assert out[3].strip() == 'not path /health'
    assert out.index('        respond @outside_admin "Forbidden" 403') < out.index(BODY[0])
    assert out[-1] == '    }'
    assert out[-len(BODY) - 1:-1] == BODY       # the old body is untouched, inside the route


def test_the_feed_exception_is_exact_paths_only():
    out = '\n'.join(ca.wrap_console_block(BODY, NETS, feed_enabled=True))
    assert 'not path_regexp "' in out
    rx = re.compile(ca.FEED_PATH_REGEXP)
    for ok in ('/feed/abc_DEF-123/FeatureServer', '/feed/abc/FeatureServer/0', '/feed/abc/FeatureServer/0/query',
               '/feed/abc/rest/info', '/feed/abc/rest/services/x/FeatureServer/0/query'):
        assert rx.match(ok), ok
    for no in ('/feed/', '/feed/abc', '/feed/abc/FeatureServer/0/query/x', '/feed/abc/../login',
               '/feed/abc/FeatureServer/0/other', '/login', '/feed/a b/FeatureServer'):
        assert not rx.match(no), no
    assert '{' not in ca.FEED_PATH_REGEXP and '}' not in ca.FEED_PATH_REGEXP    # no Caddy placeholder
    assert 'path_regexp' not in '\n'.join(ca.wrap_console_block(BODY, NETS, feed_enabled=False))


def test_log_lines_only_when_asked():
    on = '\n'.join(ca.wrap_console_block(BODY, NETS, log=True))
    assert 'log_skip @admin_ok' in on and '@admin_ok remote_ip' in on
    assert 'log' not in ca.wrap_console_block(BODY, NETS, log=False)


def test_nothing_unchecked_reaches_the_caddyfile():
    for bad in (['10.0.0.1/8'], ['10.0.0.0/8 }\n  respond 200'], ['junk'], ['0.0.0.0/0'], ['10.0.0.0/08']):
        with pytest.raises(ValueError):
            ca.wrap_console_block(BODY, bad)


def test_firewall_sources_never_hold_the_relay_tunnel():
    out = ca.firewall_sources(['203.0.113.0/24'], ['172.17.0.0/16', '172.31.99.0/24', '172.16.0.0/12',
                                                 '203.0.114.0/24', '0.0.0.0/0', 'junk', '10.5.0.0/16'])
    assert out == ['203.0.113.0/24', '172.17.0.0/16', '10.5.0.0/16']
    assert not any(ipaddress.ip_network(n).overlaps(ca.RELAY_TUNNEL_NET) for n in out[1:])


def test_rollback_warning():
    assert 'everyone on 443' in ca.rollback_warning(['10.0.0.0/8'])
    assert ca.rollback_warning([]) == ''


# --- the firewall door and the revert timer (cut out of app.py, run against fakes) --------------

class _Box:
    """A fake box: settings in memory, a firewall that records each call."""

    def __init__(self, nets=(), hardened=False, public=True, fail_on=None):
        self.settings = {'console_port': 5001}
        if nets:
            self.settings['console_admin_networks'] = list(nets)
        self.hardened, self.public, self.fail_on = hardened, public, fail_on
        self.rules = ['PUBLIC'] if public else []
        self.calls = []
        self.audits = []
        self.caddy_regens = 0
        self.caddy_ok = True


def _ns(box, now=1000.0):
    ns = {'threading': threading, 'json': json, 'print': lambda *a, **k: None,
          '_console_access': ca, '_console_admin_lock': threading.RLock(),
          '_console_admin_timer': {'t': None}}

    def load_settings():
        return json.loads(json.dumps(box.settings))

    def save_settings(s):
        box.settings = json.loads(json.dumps(s))

    def _fw_allow_from(src, port, proto):
        box.calls.append(('allow_from', src))
        if box.fail_on and src == box.fail_on:
            return False, 'refused'
        box.rules.append(src)
        return True, 'ok'

    def _fw_remove_from(src, port, proto):
        box.calls.append(('remove_from', src))
        if src in box.rules:
            box.rules.remove(src)
        return True, 'ok'

    def _fw_allow(port, proto):
        box.calls.append(('allow_public',))
        if 'PUBLIC' not in box.rules:
            box.rules.append('PUBLIC')
        return True, 'ok'

    def _fw_remove(port, proto):
        box.calls.append(('remove_public',))
        if 'PUBLIC' in box.rules:
            box.rules.remove('PUBLIC')
        return True, 'ok'

    class _T:
        @staticmethod
        def time():
            return now

    def audit(event, detail='', force=False):
        box.audits.append((event, force))

    def _w1_caddy_regen(log):
        box.caddy_regens += 1
        return box.caddy_ok

    ns.update(load_settings=load_settings, save_settings=save_settings, _fw_allow_from=_fw_allow_from,
              _fw_remove_from=_fw_remove_from, _fw_allow=_fw_allow, _fw_remove=_fw_remove, time=_T,
              audit=audit, _w1_caddy_regen=_w1_caddy_regen,
              _w1_console_locked=lambda: box.hardened,
              _w1_console_port_public=lambda port: box.public,
              _f2b_container_subnets=lambda: ['172.17.0.0/16', '172.31.99.0/24'])
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name in (
                '_console_admin_networks', '_console_admin_port', '_console_admin_fw_apply',
                '_console_admin_apply_all', '_console_admin_cancel_timer', '_console_admin_arm_timer',
                '_console_admin_revert_if_expired'):
            exec(ast.get_source_segment(APP, node), ns)
    return ns


def test_firewall_list_set_replaces_the_public_allow_with_scoped_ones():
    box = _Box(nets=['203.0.113.0/24'])
    ok, _ = _ns(box)['_console_admin_fw_apply']()
    assert ok
    assert 'PUBLIC' not in box.rules
    # the admin network and the real container bridge; never the relay tunnel
    assert sorted(r for r in box.rules) == ['172.17.0.0/16', '203.0.113.0/24']
    # the scoped rules exist before the public allow goes away
    assert box.calls.index(('allow_from', '203.0.113.0/24')) < box.calls.index(('remove_public',))
    assert box.settings['console_admin_fw']['prev_public'] is True


def test_firewall_failure_keeps_the_public_allow():
    box = _Box(nets=['203.0.113.0/24'], fail_on='203.0.113.0/24')
    ok, msg = _ns(box)['_console_admin_fw_apply']()
    assert not ok and 'firewall rule failed' in msg
    assert 'PUBLIC' in box.rules and ('remove_public',) not in box.calls


def test_firewall_list_cleared_restores_the_public_allow_only_if_it_was_there():
    box = _Box(nets=['203.0.113.0/24'])
    ns = _ns(box)
    ns['_console_admin_fw_apply']()
    box.settings.pop('console_admin_networks')
    ok, _ = ns['_console_admin_fw_apply']()
    assert ok and box.rules == ['PUBLIC'] and 'console_admin_fw' not in box.settings
    # a box where 5001 was never public does not get a public allow from us
    box2 = _Box(nets=['203.0.113.0/24'], public=False)
    ns2 = _ns(box2)
    ns2['_console_admin_fw_apply']()
    box2.settings.pop('console_admin_networks')
    ns2['_console_admin_fw_apply']()
    assert 'PUBLIC' not in box2.rules and ('allow_public',) not in box2.calls


def test_firewall_hardened_keeps_5001_closed():
    box = _Box(nets=['203.0.113.0/24'], hardened=True, public=False)
    ok, _ = _ns(box)['_console_admin_fw_apply']()
    assert ok and box.rules == [] and ('allow_from', '203.0.113.0/24') not in box.calls
    assert ('allow_public',) not in box.calls
    # clearing the list while Hardened must not open 5001
    box.settings.pop('console_admin_networks')
    _ns(box)['_console_admin_fw_apply']()
    assert 'PUBLIC' not in box.rules


def test_firewall_unlock_path_uses_standard_even_though_the_lock_flag_is_still_set():
    box = _Box(nets=['203.0.113.0/24'], hardened=True, public=False)
    ns = _ns(box)
    ns['_console_admin_fw_apply']()
    assert box.rules == []
    ok, _ = ns['_console_admin_fw_apply'](hardened=False)
    assert ok and '203.0.113.0/24' in box.rules and 'PUBLIC' not in box.rules


def test_firewall_list_change_removes_stale_sources():
    box = _Box(nets=['203.0.113.0/24'])
    ns = _ns(box)
    ns['_console_admin_fw_apply']()
    box.settings['console_admin_networks'] = ['198.51.100.0/24']
    ns['_console_admin_fw_apply']()
    assert '203.0.113.0/24' not in box.rules and '198.51.100.0/24' in box.rules


def test_unconfirmed_save_goes_back_to_the_list_before():
    box = _Box(nets=['198.51.100.0/24'])
    box.settings['console_admin_networks'] = ['203.0.113.0/24']
    box.settings['console_admin_pending'] = {'previous': ['198.51.100.0/24'], 'deadline': 900.0}
    ns = _ns(box, now=1000.0)
    assert ns['_console_admin_revert_if_expired']() is True
    assert box.settings['console_admin_networks'] == ['198.51.100.0/24']
    assert 'console_admin_pending' not in box.settings
    assert box.caddy_regens == 1
    assert ('console_admin_networks_reverted', True) in box.audits       # audited with force=True
    assert ns['_console_admin_revert_if_expired']() is False             # idempotent


def test_unconfirmed_save_with_no_previous_list_turns_the_setting_off():
    box = _Box(nets=['203.0.113.0/24'])
    box.settings['console_admin_pending'] = {'previous': [], 'deadline': 5.0}
    ns = _ns(box, now=1000.0)
    ns['_console_admin_revert_if_expired']()
    assert 'console_admin_networks' not in box.settings


def test_a_running_timer_is_not_cut_short():
    box = _Box(nets=['203.0.113.0/24'])
    box.settings['console_admin_pending'] = {'previous': [], 'deadline': 1060.0}
    ns = _ns(box, now=1000.0)
    try:
        assert ns['_console_admin_revert_if_expired']() is False
        assert box.settings['console_admin_networks'] == ['203.0.113.0/24']
        assert ns['_console_admin_timer']['t'] is not None               # re-armed for the rest
    finally:
        ns['_console_admin_cancel_timer']()


def test_a_damaged_pending_record_goes_back():
    box = _Box(nets=['203.0.113.0/24'])
    box.settings['console_admin_pending'] = {'previous': ['198.51.100.0/24'], 'deadline': 'x'}
    ns = _ns(box)
    assert ns['_console_admin_revert_if_expired']() is True
    assert box.settings['console_admin_networks'] == ['198.51.100.0/24']


def test_apply_all_reports_a_caddy_failure():
    box = _Box(nets=['203.0.113.0/24'])
    box.caddy_ok = False
    ok, msg = _ns(box)['_console_admin_apply_all']()
    assert not ok and 'Caddy' in msg


# --- the shipped text: route guards, the 404 edge route, start.sh, rollback ---------------------

def _route_block(path, method):
    m = re.search(r"@app\.route\('%s', methods=\['%s'\]\)\n((?:@[^\n]+\n)*)def (\w+)" % (re.escape(path), method), APP)
    assert m, f'route {method} {path} is missing'
    return m.group(1), m.group(2)


@pytest.mark.parametrize('path,method', [
    ('/api/console/admin-networks', 'GET'), ('/api/console/admin-networks', 'POST'),
    ('/api/console/admin-networks/confirm', 'POST'), ('/api/console/admin-networks/revert', 'POST'),
])
def test_routes_need_a_login(path, method):
    decos, _ = _route_block(path, method)
    assert '@login_required' in decos


def test_local_reload_is_loopback_and_token_only():
    decos, name = _route_block('/api/console/admin-networks/local-reload', 'POST')
    assert '@login_required' not in decos
    src = _func_src(name)
    assert "('127.0.0.1', '::1', 'localhost')" in src or '"127.0.0.1"' in src or "'127.0.0.1'" in src
    assert 'X-Forwarded-For' in src and 'compare_digest' in src and 'X-Local-Token' in src
    assert src.index('compare_digest') < src.index('_console_admin_apply_all')
    assert src.index("403") < src.index('_console_admin_apply_all')


def test_the_edge_never_serves_local_reload():
    gen = _func_src('generate_caddyfile')
    assert 'route /api/console/admin-networks/local-reload* {' in gen
    i = gen.index('route /api/console/admin-networks/local-reload* {')
    assert 'respond 404' in gen[i:i + 120]
    assert i < gen.index('_console_access.wrap_console_block(')           # inside what the gate wraps


def test_the_gate_wraps_the_whole_console_site_body():
    gen = _func_src('generate_caddyfile')
    start = gen.index('_gate_start = len(lines)')
    assert gen.index('lines.append(f"{infratak_host} {{")') < start < gen.index('route /health* {')
    wrap = gen.index('lines[_gate_start:] = _console_access.wrap_console_block(')
    # nothing of the console site is written after the wrap except its closing brace
    after = gen[wrap:gen.index('_emit_alias_redirect(', wrap)]
    assert after.count('lines.append(') == 2
    assert "_console_admin_networks(settings)" in gen[:wrap]


def test_save_refuses_a_lockout_before_it_writes_anything():
    src = _func_src('console_admin_networks_set_api')
    save = src.index("settings['console_admin_networks'] = nets")
    assert src.index('is not in this list') < save
    assert src.index('keep_source') < save
    assert src.index('ip_in_networks') < save
    assert save < src.index('_console_admin_apply_all', save) < src.index('_console_admin_arm_timer')
    assert 'force=True' in src


def test_w1_unlock_does_not_reopen_the_public_port_while_the_list_is_set():
    src = _func_src('_w1_ufw_unlock_console')
    assert src.index('_console_admin_networks()') < src.index("_fw_allow(port, 'tcp')")
    assert 'hardened=False' in src
    lock = _func_src('_w1_ufw_lock_console')
    assert '_console_admin_fw_apply' in lock


def test_startup_runs_after_the_other_console_port_steps():
    calls = [m.start() for m in re.finditer(r'^_startup_ensure_console_ports\(\)', APP, re.M)]
    mine = [m.start() for m in re.finditer(r'^_startup_ensure_console_admin_networks\(\)', APP, re.M)]
    assert len(calls) == 1 and len(mine) == 1 and calls[0] < mine[0]


def test_rollback_preview_carries_the_warning():
    src = _func_src('console_rollback_preview_api')
    assert '_rollback_admin_networks_hazard_here' in src
    hz = _func_src('_rollback_admin_networks_hazard_here')
    assert 'rollback_warning' in hz


def test_start_sh_does_not_reopen_5001_while_the_list_is_set():
    sh = (REPO / 'start.sh').read_text(encoding='utf-8')
    i = sh.index('console_admin_networks')
    assert 'ufw allow' in sh[i:i + 900]
    # the check sits before the allow it guards
    assert sh.index('console_admin_networks') < sh.index('ufw allow 5001/tcp')


def test_shell_way_back_exists_and_uses_the_loopback_call():
    p = REPO / 'scripts' / 'console-admin-networks.sh'
    assert p.stat().st_mode & 0o111
    txt = p.read_text(encoding='utf-8')
    assert 'local-reload' in txt and 'X-Local-Token' in txt and 'python3 -I' in txt
    # the token goes to curl on stdin, never as a -H argument (ps would show it)
    assert '-K -' in txt and not re.search(r'-H\s+"X-Local-Token', txt)


def test_local_reload_is_not_stopped_by_the_same_origin_check():
    # Found on test12 (ops #2975): the shell way back is a curl call with no Origin header, so the
    # CSRF baseline in ensure_session_valid answered 403 and Caddy kept the gate. The route is
    # exempt like the other loopback script routes (it needs loopback, no XFF and the token).
    src = _func_src('ensure_session_valid')
    i = src.index('CSRF baseline')
    assert "'/api/console/admin-networks/local-reload'" in src[i:src.index('_same_origin_ok()', i)]
    # the other admin-networks routes are browser calls and stay under the check
    for p in ('/api/console/admin-networks', '/api/console/admin-networks/confirm',
              '/api/console/admin-networks/revert'):
        assert "'%s'" % p not in src[i:]


def _run_way_back(tmp_path, answer):
    """Run `off` of the real script with a fake curl that answers `answer` (body + status line)."""
    import os
    import subprocess
    cfg = tmp_path / '.config'
    cfg.mkdir()
    (cfg / 'settings.json').write_text('{"console_admin_networks": ["10.1.2.0/24"], "console_port": 5001}')
    (cfg / 'console_admin_local.token').write_text('tok-abc\n')
    fake = tmp_path / 'bin'
    fake.mkdir()
    curl = fake / 'curl'
    curl.write_text("#!/bin/bash\ncat >/dev/null\nprintf '%s'\n" % answer)
    curl.chmod(0o755)
    env = dict(os.environ, PATH='%s:%s' % (fake, os.environ['PATH']),
               INSTALL_DIR=str(tmp_path), CONFIG_DIR=str(cfg))
    r = subprocess.run(['bash', str(REPO / 'scripts' / 'console-admin-networks.sh'), 'off'],
                       capture_output=True, text=True, env=env, timeout=60)
    return r, cfg


def test_shell_way_back_fails_when_the_console_refuses(tmp_path):
    # The console answered 403 (token, loopback or same-origin check): not success.
    r, cfg = _run_way_back(tmp_path, '{"error":"CSRF validation failed"}\\n403')
    assert r.returncode == 1
    assert 'did not rebuild' in r.stdout and 'systemctl restart' in r.stdout
    assert 'console_admin_networks' not in (cfg / 'settings.json').read_text()   # the list is cleared


def test_shell_way_back_passes_on_a_200_answer(tmp_path):
    r, _ = _run_way_back(tmp_path, '{"ok":true}\\n200')
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'Console answered' in r.stdout


def test_module_imports_nothing_from_app():
    src = (REPO / 'modules' / 'console_access.py').read_text(encoding='utf-8')
    assert not re.search(r'^\s*(from|import)\s+(app|flask)\b', src, re.M)


# --- what a real Caddy makes of it --------------------------------------------------------------

def _site(lines):
    return '\n'.join(['{', '    admin off', '    auto_https off', '}', 'http://127.0.0.1:18095 {', *lines, '}', ''])


_PROXY = ['        reverse_proxy 127.0.0.1:5001 {', '            transport http {', '                tls',
          '                tls_insecure_skip_verify', '            }', '        }']
_AUTHENTIK_BODY = ['    route /health* {', '        reverse_proxy 127.0.0.1:8080', '    }',
                   '    route /api/console/admin-networks/local-reload* {', '        respond 404', '    }',
                   '    @console_login_public path /login /static/logo.png',
                   '    route @console_login_public {', '        reverse_proxy 127.0.0.1:5001', '    }',
                   '    route {', '        @needs_sso {', '            not path /api/*', '        }',
                   '        forward_auth @needs_sso 127.0.0.1:9090 {',
                   '            uri /outpost.goauthentik.io/auth/caddy',
                   '            copy_headers X-Authentik-Username', '        }', *_PROXY, '    }']


def _adapt(tmp_path, lines):
    f = tmp_path / 'Caddyfile'
    f.write_text(_site(lines))
    r = subprocess.run(['caddy', 'adapt', '--config', str(f), '--adapter', 'caddyfile'],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@pytest.mark.skipif(not shutil.which('caddy'), reason='caddy not installed here (checked on the box)')
@pytest.mark.parametrize('feed', [False, True])
@pytest.mark.parametrize('log', [False, True])
def test_caddy_takes_the_gated_block_and_runs_the_gate_first(tmp_path, feed, log):
    cfg = _adapt(tmp_path, ca.wrap_console_block(_AUTHENTIK_BODY, NETS, feed_enabled=feed, log=log))
    server = next(iter(cfg['apps']['http']['servers'].values()))
    site = server['routes'][0]['handle'][0]['routes']
    # the one outer route{}: the only site route that has no matcher and holds a subroute
    outer = [r for r in site if 'match' not in r and r['handle'][0]['handler'] == 'subroute']
    assert len(outer) == 1
    sub = outer[0]['handle'][0]['routes']
    gate = sub[0]
    assert gate['handle'][0]['handler'] == 'static_response' and str(gate['handle'][0]['status_code']) == '403'
    nots = gate['match'][0]['not']
    assert nots[0]['remote_ip']['ranges'] == NETS + ['127.0.0.0/8', '::1/128']
    assert nots[1]['path'] == ['/health']
    assert len(nots) == (3 if feed else 2)
    assert ('path_regexp' in json.dumps(nots)) == feed
    # /health and every old route come after the gate, in the written order
    after = json.dumps([r.get('match') for r in sub[1:]])
    assert after.index('/health*') < after.index('local-reload*') < after.index('/login')
    assert ('logs' in server) == log
    assert any(r['handle'][0]['handler'] == 'vars' for r in site) == log     # the log_skip marker


@pytest.mark.skipif(not shutil.which('caddy'), reason='caddy not installed here (checked on the box)')
def test_caddy_off_gives_the_same_json_as_no_wrap(tmp_path):
    a = _adapt(tmp_path, _AUTHENTIK_BODY)
    b = _adapt(tmp_path, ca.wrap_console_block(_AUTHENTIK_BODY, [], feed_enabled=True, log=True))
    assert a == b
