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
"""ops #2350: a relay added AFTER Caddy must put the tunnel address on Caddy's :9997 bind.

generate_caddyfile() writes `bind <LAN> <tunnel>` for the CloudTAK video listener only when
connectivity_anchor is saved. Connect a Relay, Add This Box To The Relay, the manual configure
route and Update Relay saved it and never rewrote the Caddyfile, so a box that already had Caddy
kept `bind <LAN>` and the Connectivity check showed 9997 red (found in the 10.5.0 T&E, ops #2277).
Only the Caddy Reload button healed it.

app.py cannot be imported in a test, so the functions under test are cut out of it and run:
the code under test is the shipped text. Red without the fix: the helper does not exist and
none of the five relay paths calls it.
"""
import ast
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

_WANT = {'_CONN_BOX_WG_IP', '_CONN_TUNNEL_IP_RE', '_conn_box_wg_ip', '_ct_video_bind_addrs', '_conn_apply_caddy_bind'}


def _segment(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError('%s is not in app.py' % name)


def _func(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return n
    raise AssertionError('%s is not in app.py' % name)


def _load(settings, caddy=True, caddyfile_exists=True, reload_result=(True, '')):
    """Run the real helpers against a fake Caddy: the fake generate_caddyfile writes the
    :9997 bind line with the real _ct_video_bind_addrs, from the settings it is given."""
    parts = []
    for n in TREE.body:
        name = n.name if isinstance(n, ast.FunctionDef) else None
        if isinstance(n, ast.Assign):
            name = next((t.id for t in n.targets if isinstance(t, ast.Name)), None)
        if name in _WANT:
            parts.append(ast.get_source_segment(APP, n))
    assert len(parts) == len(_WANT), 'a function under test was renamed or removed'
    state = {'caddyfile': 'bind 192.168.1.10\n', 'generated': 0, 'reloads': 0, 'live': 'bind 192.168.1.10\n'}

    def generate_caddyfile(s=None):
        s = s if s is not None else settings
        state['generated'] += 1
        state['caddyfile'] = 'bind %s\n' % ns['_ct_video_bind_addrs'](s, '192.168.1.10')
        return state['caddyfile']

    def reload_if_changed(plog=None, timeout=60, restart_on_error=True):
        if state['live'] != state['caddyfile']:
            state['reloads'] += 1
            if reload_result[0]:
                state['live'] = state['caddyfile']
        return reload_result

    class _Shutil:
        which = staticmethod(lambda c: '/usr/bin/caddy' if caddy else None)

    class _Path:
        exists = staticmethod(lambda p: caddyfile_exists)

    class _Os:
        path = _Path

    ns = {'re': re, 'load_settings': lambda: settings, 'shutil': _Shutil, 'os': _Os,
          'CADDYFILE_PATH': '/etc/caddy/Caddyfile',
          'generate_caddyfile': generate_caddyfile,
          '_caddy_reload_if_changed': reload_if_changed}
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    return ns, state


RELAY1 = {'anchor_ip': '129.146.64.164', 'wg_port': 51820}
RELAY3 = {'anchor_ip': '129.146.64.164', 'wg_port': 51820, 'slot': 3, 'box_wg_ip': '172.31.99.4'}


def test_relay_added_after_caddy_binds_the_tunnel_address():
    settings = {'fqdn': 'example.com'}                  # Caddy deployed, no relay yet
    ns, st = _load(settings)
    st['caddyfile'] = st['live'] = 'bind 192.168.1.10\n'
    settings['connectivity_anchor'] = dict(RELAY1)       # what Connect a Relay saves
    assert ns['_conn_apply_caddy_bind']() == ('applied', '')
    assert st['live'] == 'bind 192.168.1.10 172.31.99.2\n'
    assert st['reloads'] == 1


def test_a_joined_box_binds_its_own_tunnel_address():
    settings = {'fqdn': 'example.com', 'connectivity_anchor': dict(RELAY3)}
    ns, st = _load(settings)
    assert ns['_conn_apply_caddy_bind']()[0] == 'applied'
    assert st['live'] == 'bind 192.168.1.10 172.31.99.4\n'


def test_update_relay_heals_a_box_that_was_connected_before_the_fix():
    settings = {'fqdn': 'example.com', 'connectivity_anchor': dict(RELAY1)}
    ns, st = _load(settings)                              # live Caddy still has the LAN address only
    assert st['live'] == 'bind 192.168.1.10\n'
    ns['_conn_apply_caddy_bind']()
    assert '172.31.99.2' in st['live']


def test_nothing_is_reloaded_when_caddy_already_has_the_address():
    settings = {'fqdn': 'example.com', 'connectivity_anchor': dict(RELAY1)}
    ns, st = _load(settings)
    ns['_conn_apply_caddy_bind']()
    ns['_conn_apply_caddy_bind']()
    assert st['reloads'] == 1                             # second call: same file, no reload


def test_disconnect_takes_the_tunnel_address_off():
    settings = {'fqdn': 'example.com', 'connectivity_anchor': dict(RELAY1)}
    ns, st = _load(settings)
    ns['_conn_apply_caddy_bind']()
    settings.pop('connectivity_anchor')
    ns['_conn_apply_caddy_bind']()
    assert st['live'] == 'bind 192.168.1.10\n'


@pytest.mark.parametrize('kw', [
    {'caddy': False},                 # Caddy not installed
    {'caddyfile_exists': False},      # installed but never deployed
])
def test_a_box_without_caddy_is_left_alone(kw):
    settings = {'fqdn': 'example.com', 'connectivity_anchor': dict(RELAY1)}
    ns, st = _load(settings, **kw)
    assert ns['_conn_apply_caddy_bind']()[0] == 'skipped'
    assert st['generated'] == 0 and st['reloads'] == 0


def test_a_box_without_a_domain_is_left_alone():
    settings = {'connectivity_anchor': dict(RELAY1)}      # IP-only box: no Caddyfile is generated
    ns, st = _load(settings)
    assert ns['_conn_apply_caddy_bind']()[0] == 'skipped'
    assert st['generated'] == 0


def test_a_failed_reload_is_reported_and_never_raised():
    settings = {'fqdn': 'example.com', 'connectivity_anchor': dict(RELAY1)}
    logs = []
    ns, st = _load(settings, reload_result=(False, 'boom'))
    assert ns['_conn_apply_caddy_bind'](logs.append) == ('failed', 'boom')
    assert any('boom' in m for m in logs)
    ns['generate_caddyfile'] = lambda s=None: (_ for _ in ()).throw(RuntimeError('bad template'))
    assert ns['_conn_apply_caddy_bind'](logs.append)[0] == 'failed'


# Every path that changes connectivity_anchor must call the helper, after it saved the setting.
@pytest.mark.parametrize('fn', ['connectivity_anchor_configure_api', 'connectivity_anchor_disconnect_api',
                                '_run_connectivity_provision', '_conn_reassert_relay_and_caddy'])
def test_relay_paths_call_the_helper_after_saving(fn):
    seg = _segment(fn)
    assert '_conn_apply_caddy_bind' in seg, '%s never rewrites Caddy (ops #2350)' % fn
    if fn != '_conn_reassert_relay_and_caddy':
        assert seg.index('save_settings(') < seg.index('_conn_apply_caddy_bind')


def test_join_worker_calls_the_helper_after_saving():
    # the join worker is a nested function: find the save of slot / box_wg_ip, then the call
    i = APP.index("'slot': int(ms.group(1)), 'box_wg_ip': tun,")
    j = APP.index('save_settings(settings)', i)
    assert '_conn_apply_caddy_bind' in APP[j:j + 400]


def test_update_relay_button_goes_through_the_caddy_step():
    seg = _segment('connectivity_anchor_reassert_api')
    assert '_conn_reassert_relay_and_caddy' in seg
    # the boot-time re-assert stays as it was: the boot regenerates the Caddyfile itself
    assert '_conn_reassert_relay()' in _segment('_startup_reassert_relay')
