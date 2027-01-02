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
"""ops #1421, phase 2a: the Wazuh SERVER console module (modules/wazuh_server.py).

The broker side is in test_wazuh_server_ops1421.py. Here: what the console decides (the order of
the broker calls, refusing a server that is short, never moving an agent that sends elsewhere,
always closing the sign-up window, the typed words before history is deleted) and how the module
and its page are wired into app.py. Each test fails on the base branch, where there is no module.
"""

import importlib.util
import json
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TEMPLATE = (REPO / 'templates' / 'wazuh_server.html').read_text(encoding='utf-8')


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _load('takwerx_broker_ops1421_srvmod', 'broker/takwerx_broker.py')
import modules                  # noqa: E402
import modules.wazuh as A       # noqa: E402
import modules.wazuh_server as S  # noqa: E402


# ── the module's numbers are the broker's ────────────────────────────────────────

def test_the_module_constants_equal_the_broker_constants():
    assert S.MIN_RAM_MB == B.WSRV_MIN_RAM_MB
    assert S.MIN_DISK_GB == B.WSRV_MIN_DISK_GB
    assert S.CONFIRM_PURGE == B.WSRV_CONFIRM_PURGE
    assert S.MAX_ALLOW == B.WSRV_MAX_ALLOW
    assert S.PIN_VERSION == B.WSRV_VERSION
    assert set(S.IMAGES) == set(B.WSRV_IMAGES)
    assert S.HOME == B.WSRV_HOME


def test_the_address_rule_equals_the_broker_rule_on_hostile_input():
    corpus = ['10.1.2.3', '203.0.113.7', '0.0.0.0', '224.0.0.1', '169.254.1.1', '240.0.0.1', '01.2.3.4',
              '1.2.3', '1.2.3.4.5', '256.1.1.1', '::1', 'host.example', '', ' 1.2.3.4', '1.2.3.4\n', None, 7]
    for v in corpus:
        assert S.valid_address(v) == B._wsrv_valid_ipv4(v), repr(v)


# ── what the page may send ───────────────────────────────────────────────────────

def test_parse_addresses_accepts_lists_and_text_and_refuses_the_rest():
    assert S.parse_addresses('10.0.0.1, 10.0.0.2\n10.0.0.3') == (['10.0.0.1', '10.0.0.2', '10.0.0.3'], '')
    assert S.parse_addresses(['10.0.0.1']) == (['10.0.0.1'], '')
    assert S.parse_addresses('') == ([], '')
    assert S.parse_addresses('', allow_empty=False)[1]
    for bad in ('10.0.0.1 10.0.0.1', '10.0.0.1 nope', '0.0.0.0', '10.0.0.1;rm -rf /',
                ' '.join(f'10.0.{i // 250}.{i % 250 + 1}' for i in range(S.MAX_ALLOW + 1))):
        assert S.parse_addresses(bad)[0] is None, bad
    assert S.parse_addresses({'a': 1})[0] is None


def test_deploy_validate_refuses_another_server_a_bad_name_and_bad_addresses():
    ok, err = S.deploy_validate({'server': 'wazuh.example.org', 'allow': '10.0.0.5'})
    assert not err and ok == {'where': 'same', 'server': 'wazuh.example.org', 'allow': ['10.0.0.5'],
                              'connect_agent': True}
    assert 'another server is not available' in S.deploy_validate({'where': 'other', 'server': 'x.example'})[1]
    assert S.deploy_validate({'server': 'bad name;id'})[0] is None
    assert S.deploy_validate({'server': '10.1.1.1', 'allow': 'nope'})[0] is None
    assert S.deploy_validate({'server': '10.1.1.1', 'connect_agent': 'yes'})[0] is None


def test_alert_rows_carry_only_the_fields_we_choose_never_the_log_line():
    lines = [json.dumps({'timestamp': 't1', 'rule': {'id': '5710', 'level': 5, 'description': 'old'},
                         'agent': {'name': 'a'}, 'full_log': 'CALLSIGN secret', 'data': {'srcip': '1.2.3.4'}}),
             'not json', '[1,2]', json.dumps({'timestamp': 't2', 'rule': {'id': '1', 'level': 'x', 'description': 'new'},
                                              'agent': {'name': 'b'}}),
             json.dumps({'rule': 'broken', 'agent': {}})]
    rows = S.parse_alerts(lines)
    assert [r['text'] for r in rows] == ['new', 'old']          # newest first
    assert rows[0]['level'] == 0
    assert 'CALLSIGN' not in json.dumps(rows) and '1.2.3.4' not in json.dumps(rows)
    assert set(rows[0]) == {'id', 'time', 'level', 'rule', 'text', 'agent', 'groups', 'kind', 'title', 'what', 'why',
                            'todo', 'priority', 'priority_name', 'source'}
    assert len(S.parse_alerts([lines[0]] * 500, limit=100)) == 100


# ── a fake console: the broker calls are recorded ────────────────────────────────

class Console:
    def __init__(self, tmp_path, replies=None, settings=None):
        self.calls, self.audits = [], []
        self.settings = settings if settings is not None else {'fqdn': 'tak.example.org', 'server_ip': '203.0.113.9'}
        self.replies = replies or {}
        self.ctx = {'load_settings': lambda: self.settings, 'save_settings': self._save,
                    '_wazuh_server_op': self._op, 'audit': lambda e, d='': self.audits.append((e, d)),
                    'os_type': lambda: 'debian', '_host_arch': lambda: 'x86_64', 'CONFIG_DIR': str(tmp_path)}

    def _save(self, s):
        self.settings = s

    def _op(self, req, timeout):
        self.calls.append({k: v for k, v in req.items() if k != 'op'})
        r = self.replies.get(req['action'], {'ok': True})
        return r(req) if callable(r) else r

    def actions(self):
        return [c['action'] for c in self.calls]


@pytest.fixture(autouse=True)
def _no_cache():
    S._CACHE.update({'at': 0.0, 'val': None})
    yield
    S._CACHE.update({'at': 0.0, 'val': None})


GOOD_PRE = {'ok': True, 'problems': [], 'ram_free_mb': 12000, 'disk_free_gb': 44}


def test_deploy_runs_the_broker_steps_in_order_and_saves_the_install(tmp_path):
    c = Console(tmp_path, {'preflight': GOOD_PRE, 'install': {'ok': True, 'steps': ['made certificates']}})
    job = {}
    S.deploy(c.ctx, job, {'where': 'same', 'server': 'wazuh.example.org', 'allow': ['10.0.0.5'], 'connect_agent': False})
    assert c.actions() == ['preflight', 'install', 'pull', 'pull', 'pull', 'up', 'dashboard_ca']
    assert [x['image'] for x in c.calls if x['action'] == 'pull'] == list(S.IMAGES)
    assert c.calls[1] == {'action': 'install', 'server': 'wazuh.example.org', 'allow': ['10.0.0.5']}
    assert c.settings['wazuh_server']['version'] == S.PIN_VERSION and c.settings['wazuh_server']['revision'] == S.REVISION
    assert job.get('complete') is True
    assert ('wazuh_server_install', 'server=wazuh.example.org allow=1') in c.audits


def test_deploy_stops_before_any_change_when_the_server_is_short(tmp_path):
    c = Console(tmp_path, {'preflight': {'ok': False, 'problems': ['this server has 3 GiB of memory free']}})
    with pytest.raises(RuntimeError, match='3 GiB'):
        S.deploy(c.ctx, {}, {'where': 'same', 'server': 'w.example.org', 'allow': [], 'connect_agent': True})
    assert c.actions() == ['preflight']
    assert 'wazuh_server' not in c.settings


def test_a_failed_install_step_is_not_saved_as_installed(tmp_path):
    c = Console(tmp_path, {'preflight': GOOD_PRE, 'up': {'ok': False, 'error': 'the containers did not all reach "running"'}})
    with pytest.raises(RuntimeError, match='did not all reach'):
        S.deploy(c.ctx, {}, {'where': 'same', 'server': 'w.example.org', 'allow': [], 'connect_agent': False})
    assert 'wazuh_server' not in c.settings


def test_an_unreachable_broker_gives_a_plain_message_and_never_raises(tmp_path):
    c = Console(tmp_path)

    def boom(req, timeout):
        raise ConnectionRefusedError('x')
    c.ctx['_wazuh_server_op'] = boom
    r = S.op(c.ctx, {'action': 'status'})
    assert r['ok'] is False and 'could not be reached' in r['error']


# ── the agent on this server ─────────────────────────────────────────────────────

@pytest.fixture
def agent(monkeypatch):
    state = {'installed': False, 'enrolled': [], 'installs': [], 'fail': None}
    monkeypatch.setattr(A, 'installed_info', lambda ctx: (state['installed'], '4.14.12-1' if state['installed'] else ''))
    monkeypatch.setattr(A, 'clean_pem', lambda pem: ('PEM-TEXT', '') if pem else (None, 'no certificate'))
    monkeypatch.setattr(A, 'fingerprint', lambda pem: 'AA:BB')
    monkeypatch.setattr(A, 'pin_problem', lambda ctx: '')
    monkeypatch.setattr(A, 'pkg_name', lambda fam, arch: 'wazuh-agent_4.14.12-1_amd64.deb')
    monkeypatch.setattr(A, 'download', lambda ctx, name, plog, opener=None: '/x/' + name)
    monkeypatch.setattr(A, 'op', lambda ctx, req, timeout=900: state['installs'].append(req) or {'ok': True})

    def enroll(ctx, params, plog):
        state['enrolled'].append(dict(params))
        if state['fail']:
            raise RuntimeError(state['fail'])
    monkeypatch.setattr(A, '_enroll', enroll)
    return state


def _saved_server(c):
    c.settings['wazuh_server'] = {'server': 'wazuh.example.org', 'version': S.PIN_VERSION, 'revision': S.REVISION}


def test_connect_installs_the_agent_signs_it_up_and_closes_the_window(tmp_path, agent):
    c = Console(tmp_path, {'enroll_open': {'ok': True, 'password': 'pw-1', 'certificate': 'CERT', 'seconds': 900}})
    _saved_server(c)
    assert S.connect_agent(c.ctx, lambda m: None) is True
    assert c.calls[0] == {'action': 'enroll_open', 'addresses': ['203.0.113.9'],
                          'replace_agent': A.default_agent_name()}
    assert c.actions()[-1] == 'enroll_close'
    assert [r['action'] for r in agent['installs']] == ['install']
    p = agent['enrolled'][0]
    assert p['server'] == 'wazuh.example.org' and p['ca_pem'] == 'PEM-TEXT' and p['password'] == 'pw-1'
    assert p['sources'] == list(S.AGENT_DEFAULT_SOURCES)
    assert 'pw-1' not in json.dumps(c.audits) and 'pw-1' not in json.dumps(c.settings)


def test_connect_asks_the_manager_to_drop_the_old_sign_up_of_this_server_by_name_ops2822(tmp_path, agent):
    # Remove the server without purge, install it again: the manager still lists the old agent of
    # this same server and refuses the same name ("already has an agent with this name").
    c = Console(tmp_path, {'enroll_open': {'ok': True, 'password': 'pw-1', 'certificate': 'CERT',
                                           'seconds': 900, 'old_agent': 'removed 1'}})
    _saved_server(c)
    c.settings['wazuh'] = {'server': 'wazuh.example.org', 'agent_name': 'my-agent-7', 'sources': ['x']}
    logs = []
    assert S.connect_agent(c.ctx, logs.append) is True
    assert c.calls[0]['replace_agent'] == 'my-agent-7'          # the name the agent will enroll with
    assert agent['enrolled'][0]['agent_name'] == 'my-agent-7'
    assert any('old sign-up' in m for m in logs)


def test_the_window_is_closed_even_when_the_sign_up_fails(tmp_path, agent):
    agent['installed'], agent['fail'] = True, 'The Wazuh server refused the enrollment password.'
    c = Console(tmp_path, {'enroll_open': {'ok': True, 'password': 'pw-1', 'certificate': 'CERT', 'seconds': 900}})
    _saved_server(c)
    with pytest.raises(RuntimeError, match='refused the enrollment password'):
        S.connect_agent(c.ctx, lambda m: None)
    assert c.actions() == ['enroll_open', 'enroll_close']


def test_the_window_is_closed_when_the_certificate_is_missing(tmp_path, agent):
    c = Console(tmp_path, {'enroll_open': {'ok': True, 'password': 'pw-1', 'certificate': '', 'seconds': 900}})
    _saved_server(c)
    with pytest.raises(RuntimeError, match='no usable certificate'):
        S.connect_agent(c.ctx, lambda m: None)
    assert c.actions() == ['enroll_open', 'enroll_close'] and not agent['enrolled']


def test_an_agent_that_sends_to_another_server_is_not_moved_by_an_install(tmp_path, agent):
    agent['installed'] = True
    c = Console(tmp_path)
    _saved_server(c)
    c.settings['wazuh'] = {'server': 'siem.corp.example', 'agent_name': 'x', 'sources': ['ssh_auth']}
    logs = []
    assert S.connect_agent(c.ctx, logs.append) is False
    assert c.calls == [] and not agent['enrolled']             # no window opened, nothing sent
    assert any('left as it is' in m for m in logs)
    # the explicit button does move it, keeping its name and sources
    c2 = Console(tmp_path, {'enroll_open': {'ok': True, 'password': 'pw-2', 'certificate': 'CERT', 'seconds': 900}})
    c2.settings.update(c.settings)
    assert S.connect_agent(c2.ctx, lambda m: None, repoint=True) is True
    assert agent['enrolled'][0]['agent_name'] == 'x' and agent['enrolled'][0]['sources'] == ['ssh_auth']


def test_a_busy_agent_page_blocks_connect_before_a_window_opens(tmp_path, agent):
    c = Console(tmp_path)
    _saved_server(c)
    modules.job_state(A.KEY)['running'] = True
    try:
        with pytest.raises(RuntimeError, match='agent page is running'):
            S.connect_agent(c.ctx, lambda m: None)
    finally:
        modules.job_state(A.KEY)['running'] = False
    assert c.calls == []


# ── update and remove ────────────────────────────────────────────────────────────

def test_update_is_offered_only_for_an_older_pin_and_keeps_the_saved_choices(tmp_path):
    c = Console(tmp_path)
    c.settings['wazuh_server'] = {'server': 'w.example.org', 'allow': ['10.0.0.5'], 'version': '4.14.10', 'revision': 1}
    assert S.get_version_info(c.ctx)['update_available'] is True
    assert S.update(c.ctx)['success'] is True
    assert c.calls[0] == {'action': 'install', 'server': 'w.example.org', 'allow': ['10.0.0.5']}
    assert c.actions() == ['install', 'pull', 'pull', 'pull', 'up', 'dashboard_ca']
    assert S.get_version_info(c.ctx)['update_available'] is False
    c.calls.clear()
    assert S.update(c.ctx)['success'] is False and c.calls == []            # already current: nothing is sent


def test_a_box_on_the_previous_wazuh_pin_is_offered_the_update(tmp_path):
    """ops #2812: a server installed at 4.14.11 (current revision) must be offered 4.14.12."""
    c = Console(tmp_path)
    c.settings['wazuh_server'] = {'server': 'w.example.org', 'allow': ['10.0.0.5'], 'version': '4.14.11', 'revision': S.REVISION}
    assert S.get_version_info(c.ctx)['update_available'] is True
    assert S.update(c.ctx)['success'] is True
    assert c.settings['wazuh_server']['version'] == '4.14.12'
    assert S.get_version_info(c.ctx)['update_available'] is False


def test_a_box_installed_before_the_update_check_was_turned_off_is_offered_the_update(tmp_path):
    """Security W5 (ops #1421): a box installed at revision 1 has a manager config WITHOUT
    `update_check no`; the page must offer Update (which rewrites the config and recreates only the
    manager) even though the Wazuh version is the same."""
    c = Console(tmp_path)
    c.settings['wazuh_server'] = {'server': 'w.example.org', 'allow': ['10.0.0.5'], 'version': S.PIN_VERSION, 'revision': 1}
    assert S.get_version_info(c.ctx)['update_available'] is True
    assert S.update(c.ctx)['success'] is True
    assert c.settings['wazuh_server']['revision'] == S.REVISION >= 2
    assert S.get_version_info(c.ctx)['update_available'] is False


def test_a_box_with_no_server_has_nothing_to_update(tmp_path):
    c = Console(tmp_path, settings={})
    assert S.get_version_info(c.ctx) == {'installed': False, 'version': '', 'latest': f'{S.PIN_VERSION}.{S.REVISION}',
                                         'update_available': False}
    assert S.update(c.ctx)['success'] is False


def test_history_is_deleted_only_with_the_typed_words(tmp_path, agent):
    c = Console(tmp_path)
    _saved_server(c)
    r = S.uninstall(c.ctx, {}, {'purge': True, 'confirm': 'yes'})
    assert r['success'] is False and c.calls == []
    r = S.uninstall(c.ctx, {}, {'purge': True, 'confirm': S.CONFIRM_PURGE})
    assert r['success'] is True and c.calls == [{'action': 'uninstall', 'purge': True, 'confirm': S.CONFIRM_PURGE}]
    assert 'wazuh_server' not in c.settings


def test_a_plain_remove_keeps_the_history_and_says_the_agent_is_still_there(tmp_path, agent):
    agent['installed'] = True
    c = Console(tmp_path)
    _saved_server(c)
    r = S.uninstall(c.ctx, {}, {})
    assert c.calls == [{'action': 'uninstall', 'purge': False}]
    assert any('agent on this server is still installed' in s for s in r['steps'])


def test_a_refused_remove_keeps_the_saved_install(tmp_path, agent):
    c = Console(tmp_path, {'uninstall': {'ok': False, 'error': 'could not remove the containers'}})
    _saved_server(c)
    assert S.uninstall(c.ctx, {}, {})['success'] is False
    assert 'wazuh_server' in c.settings


# ── detect: cheap when there is nothing, cached when there is ────────────────────

def test_detect_never_asks_the_broker_when_the_folder_is_missing(tmp_path, monkeypatch):
    c = Console(tmp_path)
    monkeypatch.setattr(S, 'HOME', str(tmp_path / 'nope'))
    assert S.detect(c.ctx) == {'installed': False, 'running': False} and c.calls == []


def test_detect_reads_the_containers_and_caches_for_a_short_time(tmp_path, monkeypatch):
    run = {'infratak-wazuh-' + n: {'state': 'running'} for n in S.IMAGES}
    c = Console(tmp_path, {'status': {'ok': True, 'containers': run}})
    monkeypatch.setattr(S, 'HOME', str(tmp_path))
    assert S.detect(c.ctx) == {'installed': True, 'running': True}
    S.detect(c.ctx)
    assert c.actions() == ['status']
    run['infratak-wazuh-manager']['state'] = 'exited'
    S._CACHE['at'] = 0.0
    assert S.detect(c.ctx) == {'installed': True, 'running': False}


# ── wiring: the module, the page, the routes ─────────────────────────────────────

def _registered():
    if 'wazuh_server' not in modules.MODULES:
        S.register({})
    return modules.MODULES['wazuh_server']


def test_the_descriptor_registers_with_its_own_routes_and_no_open_port():
    d = _registered()
    assert d['route'] == '/wazuh-server' and d['template'] == 'wazuh_server.html'
    assert d['ports'] == [] and d['control_map'] == {}
    urls = {r['url'] for r in d['extra_routes']}
    assert all(u.startswith('/api/wazuh-server/') for u in urls)
    assert len({r['endpoint'] for r in d['extra_routes']}) == len(d['extra_routes'])


def test_every_url_the_page_calls_is_a_real_route():
    d = _registered()
    have = {r['url'] for r in d['extra_routes']} | {d['api_base'] + p for p in ('/deploy', '/log', '/uninstall')}
    used = set(re.findall(r"'(/api/wazuh-server/[a-z-]+)'", TEMPLATE))
    assert used and used <= have, sorted(used - have)


def test_the_page_builds_no_html_from_server_text():
    assert 'innerHTML' not in TEMPLATE and 'insertAdjacentHTML' not in TEMPLATE and 'document.write' not in TEMPLATE


def test_app_py_is_wired_the_same_way_as_the_agent():
    assert "'_wazuh_server_op': _wazuh_server_op" in APP
    assert "mod_registry.MODULES.get('wazuh_server')" in APP
    assert "@app.route('/wazuh-server')" in APP
    assert "('wazuh_server', 'Wazuh server', None, True," in APP
    assert "mod_registry.wazuh_server.get_version_info" in APP
    assert "uninstall_module('wazuh_server'" in APP
    i, j = APP.index("uninstall_module('wazuh_server'"), APP.index("uninstall_module('wazuh'")
    assert i < j        # the server goes before the agent
    assert "'/wazuh-server'" in APP and 'Wazuh server</span>' in APP


def test_the_server_bridge_runs_the_same_gate_as_the_broker_when_there_is_no_socket():
    body = APP[APP.index('def _wazuh_server_op'):APP.index('_BROKER_SOURCE = ')]
    assert '_check_wazuh_server(req)' in body and '_do_wazuh_server(req)' in body
    assert body.index('_check_wazuh_server') < body.index('_do_wazuh_server')


def test_the_page_shows_the_pinned_image_digests_and_the_module_passes_them_on():
    """Security W4 condition 2 (ops #1422, Dec 3): an operator can tell a pinned image from a re-pushed tag."""
    assert 'id="v_images"' in TEMPLATE and "d.images" in TEMPLATE
    assert "'images': r.get('images') or {}" in (REPO / 'modules' / 'wazuh_server.py').read_text(encoding='utf-8')


# The console's icon font (static/fonts/material-symbols-outlined.woff2) is a small subset. An icon name that is not in
# it is painted as plain text (ops #1421 run 26: the server page showed the word "SATELLITE_" in big letters).
ICONS_IN_FONT = {
    n.strip() for n in (REPO / 'static' / 'fonts' / 'material-symbols-outlined.icons.txt').read_text(
        encoding='utf-8').splitlines() if n.strip()
}


def _icons_used(name):
    text = (REPO / 'templates' / name).read_text(encoding='utf-8')
    return set(re.findall(r'material-symbols-outlined[^"]*"[^>]*>([a-z_]+)<', text))


@pytest.mark.parametrize('page', ['wazuh.html', 'wazuh_server.html'])
def test_every_icon_on_the_wazuh_pages_is_in_the_console_icon_font(page):
    used = _icons_used(page)
    assert used <= ICONS_IN_FONT, 'not in the icon font: %s' % sorted(used - ICONS_IN_FONT)


def test_the_server_page_tables_fit_a_phone():
    """ops #1421 run 26: on a 390 px phone the 64-character image digest stretched the table past its card, so the card
    cut off the right side (Containers, Disk free) and the alerts table lost its 'What happened' column. The real proof
    is the phone screenshot; this keeps the two rules that fix it from being removed."""
    assert '.config-table td:not(:first-child){overflow-wrap:anywhere}' in TEMPLATE
    # Step 2d-a (ops #1421): alerts are blocks, not a table. A block wraps at any width, so the 'What happened' text can
    # not be cut off. Keep it that way: no table for alerts, and long words break.
    assert 'alerts-table' not in TEMPLATE
    assert re.search(r'\.alert-item\{[^}]*overflow-wrap:anywhere', TEMPLATE)
    assert '.alert-item .alert-head{display:flex;flex-wrap:wrap' in TEMPLATE


# AJ's picks (ops #1421, Wed Dec 9, 2026): Material Symbols "threat_intelligence" for the Wazuh agent and "memory_alt"
# for the Wazuh server. Neither is in the console's subset icon font, so each ships as one SVG file that every place
# for that module points at.
WAZUH_ICON = '/static/logos/wazuh-threat-intelligence.svg'
WAZUH_SERVER_ICON = '/static/logos/wazuh-server-memory-alt.svg'


def _svg(name):
    return (REPO / 'static' / 'logos' / name).read_text(encoding='utf-8')


def test_the_wazuh_icon_files_are_the_two_material_symbols_AJ_picked():
    agent, server = _svg('wazuh-threat-intelligence.svg'), _svg('wazuh-server-memory-alt.svg')
    for svg in (agent, server):
        assert svg.startswith('<svg') and 'viewBox="0 -960 960 960"' in svg and 'fill="#3b82f6"' in svg
    assert 'M530-80q-11 0-20.5-5.5' in agent   # the first stroke of Google's threat_intelligence path
    assert 'M240-360h80v-240h-80v240Z' in server  # the first stroke of Google's memory_alt path
    assert agent != server


@pytest.mark.parametrize('page,icon', [('wazuh.html', WAZUH_ICON), ('wazuh_server.html', WAZUH_SERVER_ICON)])
def test_each_wazuh_page_shows_its_own_icon_in_the_header(page, icon):
    text = (REPO / 'templates' / page).read_text(encoding='utf-8')
    assert text.count('src="%s"' % icon) == 2  # the not-installed header and the installed header
    other = WAZUH_SERVER_ICON if icon == WAZUH_ICON else WAZUH_ICON
    assert other not in text
    assert '>shield<' not in text and '>hub<' not in text


def test_sidebar_and_cards_give_the_agent_and_the_server_their_own_icon():
    app = (REPO / 'app.py').read_text(encoding='utf-8')
    assert "WAZUH_ICON_URL = '%s'" % WAZUH_ICON in app and "WAZUH_SERVER_ICON_URL = '%s'" % WAZUH_SERVER_ICON in app
    agent_card = app[app.index("modules['wazuh'] = {"):app.index("modules['wazuh_server'] = {")]
    server_card = app[app.index("modules['wazuh_server'] = {"):]
    assert "'icon_data': WAZUH_ICON_URL," in agent_card[:900]
    assert "'icon_data': WAZUH_SERVER_ICON_URL," in server_card[:900]
    assert "link('/wazuh', '<img src=\"%s\"" % WAZUH_ICON in app
    assert "link('/wazuh-server', '<img src=\"%s\"" % WAZUH_SERVER_ICON in app
    assert 'U0001F6E1</span><span>Wazuh' not in app and 'U0001F6F0</span><span>Wazuh' not in app


def test_both_wazuh_icon_files_are_listed_for_attribution():
    attribution = (REPO / 'static' / 'logos' / 'ATTRIBUTION.md').read_text(encoding='utf-8')
    assert 'wazuh-threat-intelligence.svg' in attribution and 'wazuh-server-memory-alt.svg' in attribution
    assert 'Apache-2.0' in attribution
