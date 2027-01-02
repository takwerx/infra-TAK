# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Ryan Fridlich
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
"""MeshRelay page: "Show MeshRelay inside CloudTAK" (ops #3103, infra-TAK #1391).

Off by default. On, it makes two changes that RyanR3's MeshRelayCloudTAK plugin needs:
  1. CloudTAK's api gets `NGINX_CSP_CONNECT_SRC: wss://<MeshRelay host>` (added to CloudTAK's own list).
  2. The MeshRelay unit gets `MESHRELAY_CONSOLE_ORIGINS=<config.json origins>,https://<CloudTAK host>`.
This file tests the decisions and the text the module writes, with a fake box. What a real CloudTAK
serves is in docs/PLATFORM_REFERENCE.md once it is verified on a box."""

import functools
import importlib
import importlib.util
import json
import pathlib

import pytest

import app_ns

REPO =pathlib.Path(__file__).resolve().parent.parent


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


G = _load('test_meshrelay_guest_shared_cloudtak', 'tests/test_meshrelay_guest.py')
P = _load('test_meshrelay_page_shared_cloudtak', 'tests/test_meshrelay_page.py')
S, M, D = G.S, G.M, G.D
TAG = 'v4.26.0'
MR, CT = 'meshrelay.example.test', 'cloudtak.example.test'
SRC, ORIGIN = 'wss://' + MR, 'https://' + CT
ON, OFF = {M.CLOUDTAK_KEY: True}, {M.CLOUDTAK_KEY: False}
PATH = '/api/meshrelay/cloudtak'


# ── the pure parts ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('host,expected', [
    ('meshrelay.example.com', 'example.com'), ('cloudtak.example.com', 'example.com'),
    ('a.b.example.com', 'example.com'), ('example.com', 'example.com'), ('localhost', 'localhost'),
    ('meshrelay.example.co.uk', 'example.co.uk'), ('x.y.example.com.au', 'example.com.au'),
    ('meshrelay.me.duckdns.org', 'me.duckdns.org'), ('cloudtak.you.duckdns.org', 'you.duckdns.org'),
    ('MeshRelay.Example.COM', 'example.com'), ('', ''), (None, ''),
])
def test_the_registered_domain(host, expected):
    assert M.registered_domain(host) == expected


@pytest.mark.parametrize('value,expected', [
    ('a.example.com', ('a.example.com', '')), ('a.example.com:443', ('a.example.com', '')),
    ('a.example.com:8443', ('a.example.com', '8443')), ('A.Example.COM', ('a.example.com', '')),
    ('10.0.0.5', None), ('10.0.0.5:8443', None), ('localhost', None), ('', None), (None, None),
    ('a.example.com:0', None), ('a.example.com:65536', None), ('a.example.com:99999', None),
    ('a.example.com/x', None), ('a.example.com x', None), ('*.example.com', None),
    ('a.example.com;b', None), ('a.example.com,b.example.com', None), ('a.example.com\nb', None),
    ('https://a.example.com', None), ('a.exa$mple.com', None), ('a.exa%mple.com', None),
    ('-a.example.com', None), ('a.example.com-', None), ('a_b.example.com', None),
])
def test_only_a_plain_name_with_a_dot_and_a_port_is_taken(value, expected):
    assert M._split_hostport(value) == expected


def test_the_two_addresses():
    assert M.cloudtak_addresses(MR, CT) == (SRC, ORIGIN, '')
    assert M.cloudtak_addresses(MR + ':8443', CT + ':9443') == (SRC + ':8443', ORIGIN + ':9443', '')
    assert M.cloudtak_addresses(MR + ':443', CT + ':443') == (SRC, ORIGIN, '')


@pytest.mark.parametrize('mr,ct,words', [
    ('', CT, 'MeshRelay has no domain name'), (MR, '', 'CloudTAK has no domain name'),
    ('  ', CT, 'MeshRelay has no domain name'), (MR, None, 'CloudTAK has no domain name'),
    ('10.0.0.5', CT, 'not an IP address'), (MR, '10.0.0.5:8443', 'not an IP address'),
    ('meshrelay.example.com', 'cloudtak.example.org', 'must be under one domain name'),
    ('meshrelay.a.duckdns.org', 'cloudtak.b.duckdns.org', 'must be under one domain name'),
    ('meshrelay.example.co.uk', 'cloudtak.example.com', 'must be under one domain name'),
])
def test_an_unusable_address_gives_a_plain_reason_and_no_address(mr, ct, words):
    src, origin, problem = M.cloudtak_addresses(mr, ct)
    assert (src, origin) == ('', '') and words in problem


def test_two_names_under_one_registered_domain_work():
    assert M.cloudtak_addresses('meshrelay.me.duckdns.org', 'cloudtak.me.duckdns.org')[2] == ''
    assert M.cloudtak_addresses('meshrelay.example.co.uk', 'cloudtak.example.co.uk')[2] == ''
    assert M.cloudtak_addresses('meshrelay.ops.example.com', 'cloudtak.example.com')[2] == ''


@pytest.mark.parametrize('settings', [
    {}, OFF, None, [], 'x', {'meshrelay': {M.CLOUDTAK_KEY: True}},
    *({M.CLOUDTAK_KEY: v} for v in (None, 0, 1, '', 'true', 'on', 'false', [True], {'on': True}))])
def test_missing_or_anything_but_true_reads_as_off(settings):
    assert M.cloudtak_on(settings) is False and M.cloudtak_csp_source(settings, MR) == ''


def test_the_csp_source_is_one_wss_address_only_when_on():
    assert M.cloudtak_csp_source(ON, MR) == SRC
    assert M.cloudtak_csp_source(ON, MR + ':8443') == SRC + ':8443'
    assert M.cloudtak_csp_source(OFF, MR) == '' and M.cloudtak_csp_source({}, MR) == ''
    for bad in ('', None, '10.0.0.5', 'localhost', 'a b.example.com', 'a.example.com,*', "a.example.com'",
                'a.example.com;script-src', '*.example.com', 'https://a.example.com'):
        assert M.cloudtak_csp_source(ON, bad) == '', bad


@pytest.mark.parametrize('text,expected', [
    ('{}', []), ('{"console_origins": null}', []), ('{"console_origins": []}', []),
    ('{"console_origins": ["https://a.example.com"]}', ['https://a.example.com']),
    ('{"console_origins": ["http://a.example.com:8080", "https://b.example.com"]}',
     ['http://a.example.com:8080', 'https://b.example.com']),
    ('', None), ('not json', None), ('[]', None), ('{"console_origins": "https://a.example.com"}', None),
    ('{"console_origins": [1]}', None), ('{"console_origins": ["*"]}', None),
    ('{"console_origins": ["https://*.example.com"]}', None),
    ('{"console_origins": ["https://a.example.com/path"]}', None),
    ('{"console_origins": ["https://a.example.com,https://b.example.com"]}', None),
    ('{"console_origins": ["https://a.example.com b"]}', None),
    ('{"console_origins": ["https://a.example.com%0a"]}', None),
    ('{"console_origins": ["https://a$b.example.com"]}', None),
    ('{"console_origins": ["ftp://a.example.com"]}', None), ('{"console_origins": ["a.example.com"]}', None),
    ('{"console_origins": {"a": 1}}', None),
])
def test_the_origins_in_config_json(text, expected):
    assert M.config_console_origins(text) == expected


def test_the_unit_line_lists_the_operators_origins_first_then_ours_each_once():
    assert M.merged_origins(ORIGIN, []) == [ORIGIN]
    assert M.merged_origins(ORIGIN, ['https://a.example.test']) == ['https://a.example.test', ORIGIN]
    assert M.merged_origins(ORIGIN, [ORIGIN, 'https://a.example.test']) == [ORIGIN, 'https://a.example.test']
    assert M.console_origins_env_lines(ORIGIN, ['https://a.example.test']) == [
        M.ORIGINS_MARK, 'Environment=MESHRELAY_CONSOLE_ORIGINS=https://a.example.test,' + ORIGIN]


@pytest.mark.parametrize('origin,file_origins', [
    ('', []), ('*', []), ('https://*.example.com', []), ('https://a.example.com/x', []), ('https://a b', []),
    ('https://a.example.com\nExecStart=/bin/sh', []), ('https://a.example.com%n', []),
    ('https://a.example.com$X', []), (ORIGIN, ['*']), (ORIGIN, ['https://a.example.com\nExecStart=x']),
    (ORIGIN, ['https://a.example.com,https://b.example.com']), (None, []),
])
def test_an_unsafe_origin_never_reaches_the_unit(origin, file_origins):
    with pytest.raises(ValueError):
        M.console_origins_env_lines(origin, file_origins)


def test_the_unit_line_takes_eight_origins_at_most():
    seven = ['https://o%d.example.test' % i for i in range(7)]
    assert len(M.console_origins_env_lines(ORIGIN, seven)[1].split('=', 2)[2].split(',')) == 8
    with pytest.raises(ValueError):
        M.console_origins_env_lines(ORIGIN, seven + ['https://o7.example.test'])
    assert len(M.console_origins_env_lines(ORIGIN, seven + [ORIGIN])[1].split('=', 2)[2].split(',')) == 8


def test_the_unit_gets_our_two_lines_after_read_write_paths_and_loses_only_them():
    base = M.unit_text()
    lines = M.console_origins_env_lines(ORIGIN, [])
    on = M.unit_with_console_origins(base, lines)
    assert on != base and M.unit_origins_state(on) == 'ours' and M.unit_origins_state(base) == 'none'
    got = on.split('\n')
    at = got.index(lines[0])
    assert got[at + 1] == lines[1] and got[at - 1].strip().startswith('ReadWritePaths=')
    assert [ln for ln in got if ln not in lines] == base.split('\n')
    assert M.unit_with_console_origins(on, lines) == on
    assert M.unit_with_console_origins(on, []) == base and M.unit_with_console_origins(base, []) == base


def test_the_unit_changes_our_line_when_the_origins_change():
    base = M.unit_text()
    one = M.unit_with_console_origins(base, M.console_origins_env_lines(ORIGIN, []))
    two = M.unit_with_console_origins(one, M.console_origins_env_lines(ORIGIN, ['https://a.example.test']))
    assert two.count(M.ORIGINS_ENV) == 1 and 'https://a.example.test,' + ORIGIN in two
    assert M.unit_with_console_origins(two, []) == base


def test_a_line_that_is_not_ours_is_the_operators_and_is_never_removed():
    base = M.unit_text()
    mine = base.replace('[Service]\n', '[Service]\nEnvironment=MESHRELAY_CONSOLE_ORIGINS=https://x.example.test\n', 1)
    assert mine != base and M.unit_origins_state(mine) == 'operator'
    assert M.unit_with_console_origins(mine, []) == mine
    both = M.unit_with_console_origins(mine, M.console_origins_env_lines(ORIGIN, []))
    assert M.unit_origins_state(both) == 'operator'
    assert 'Environment=MESHRELAY_CONSOLE_ORIGINS=https://x.example.test' in both
    commented = base.replace('[Service]\n', '[Service]\n# Environment=MESHRELAY_CONSOLE_ORIGINS=https://x\n', 1)
    assert M.unit_origins_state(commented) == 'none'


def test_a_unit_without_a_service_section_is_not_edited():
    assert M.unit_with_console_origins('[Unit]\nDescription=x\n', M.console_origins_env_lines(ORIGIN, [])) is None
    assert M.unit_with_console_origins('[Unit]\nDescription=x\n', []) == '[Unit]\nDescription=x\n'


@pytest.mark.parametrize('have,want,expected', [
    ('v4.26.0', 'v4.26.0', True), ('v4.26.1', 'v4.26.0', True), ('v4.27.0', 'v4.26.0', True),
    ('v4.25.1', 'v4.26.0', False), ('v4.9.0', 'v4.26.0', False), ('', 'v4.26.0', False),
    (None, 'v4.26.0', False), (M.UNKNOWN_TAG, 'v4.26.0', False), ('main', 'v4.26.0', False),
    ('14.21.12', (14, 10, 0), True), ('14.10.0', (14, 10, 0), True), ('14.9.9', (14, 10, 0), False),
    ('13.117.0', (14, 10, 0), False), ('15.0.0', (14, 10, 0), True), ('', (14, 10, 0), False),
    ('14.21.12-rc1', (14, 10, 0), True),
])
def test_the_version_compare(have, want, expected):
    assert M._version_at_least(have, want) is expected


# ── a fake box with a fake CloudTAK ───────────────────────────────────────────────────

class Rig(G.Site):
    """The fake box, plus a CloudTAK that answers the three seams app.py gives the module. `csp` is a
    value the operator set by hand; the fake CloudTAK serves the setting unless `ignores` is set."""

    def __init__(self, web, tag=TAG, ct=None, **settings):
        super().__init__(web, tag=tag, **settings)
        self.ct = {'installed': True, 'remote': False, 'version': '14.21.12', 'host': CT, 'hostport': CT, 'busy': ''}
        self.ct.update(ct or {})
        self.csp = ''
        self.csp_unreadable, self.apply_ok, self.ignores = False, True, False
        self.csp_gone = False            # the resolved value lost our line (the console restart, Ryan #1391)
        self.other_file = False          # a file infra-TAK does not own lists our address, so it stays served
        self.override_csp = False        # our own override file carries an NGINX_CSP_CONNECT_SRC line
        self.applies, self.asked_slow, self.logs, self.csp_asked = [], [], [], []
        ctx = self.ctx()
        ctx.update(cloudtak_info=self.info, cloudtak_csp_value=self.csp_value, cloudtak_csp_apply=self.apply,
                   cloudtak_override_has_csp=lambda: self.override_csp)

    def info(self, slow=False):
        self.asked_slow.append(slow)
        return dict(self.ct)

    def mr_hostport(self):
        ctx = self.ctx()
        return ctx['_pub_hostport'](ctx['_get_service_domain'](self.settings, 'meshrelay'), self.settings)

    def csp_value(self, max_age=0):
        self.csp_asked.append(max_age)
        if self.csp_unreadable:
            return None
        if self.csp_gone:
            return ''
        return self.csp or M.cloudtak_csp_source(self.settings, self.mr_hostport())

    def apply(self, plog=None):
        self.applies.append(M.cloudtak_on(self.settings))
        if not self.apply_ok:
            return False, None
        src = M.cloudtak_csp_source(self.settings, self.mr_hostport())
        if self.other_file:
            return True, "connect-src 'self' " + SRC
        if self.ignores:
            return True, "connect-src 'self'"
        return True, "connect-src 'self' " + src if src else "connect-src 'self'"

    @property
    def unit_now(self):
        return self.files[M.UNIT_PATH][0]

    def unit_writes(self):
        return [e for e in self.events if e and e[0] == 'WRITE' and e[1] == M.UNIT_PATH]

    def restarts(self):
        return [e for e in self.events if e[:2] == ['systemctl', 'restart']]


@pytest.fixture
def rig(monkeypatch):
    web = D._pin(monkeypatch, G.NOW)
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    monkeypatch.setattr(M, 'time', D.types.SimpleNamespace(sleep=lambda s: None))
    monkeypatch.setattr(M, '_selinux_enforcing', lambda: False)
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    monkeypatch.setattr(M, 'job_state', lambda k: {'running': False})
    monkeypatch.setattr(M, 'detect', lambda ctx: {'installed': True, 'running': True})
    return functools.partial(Rig, web)


def _config(origins):
    """The seed config.json with `console_origins` added: still passes the health check."""
    cfg = json.loads(M.seed_config_text())
    cfg['console_origins'] = origins
    return [json.dumps(cfg), 'ptt', 0o600]


def _set(b, on):
    return M.set_cloudtak(b.ctx(), on, plog=b.logs.append)


def _post(b, body, path=PATH, **kw):
    """POST through the registry's own route set-up, signed in unless `signed_in` is False."""
    flask = pytest.importorskip('flask')
    got = {}
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(M, 'register_module', lambda d: got.update(d))
        M.register(b.ctx())
    reg = importlib.import_module('modules')

    def login_required(view):
        @functools.wraps(view)
        def inner(*a, **k):
            if not kw.get('signed_in', True):
                return flask.jsonify({'error': 'Unauthorized', 'login_required': True}), 401
            return view(*a, **k)
        return inner
    app = flask.Flask('t')
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(reg, 'MODULES', {'meshrelay': got})
        mp.setattr(reg, '_CTX', None)
        reg.init_registry(app, b.ctx(), login_required)
    r = getattr(app.test_client(), kw.get('method', 'post'))(path, json=body)
    return r.status_code, r.get_json(silent=True)


# ── off by default ────────────────────────────────────────────────────────────────────

def test_it_is_off_and_changes_nothing_until_it_is_switched_on(rig):
    b = rig()
    assert M.CLOUDTAK_KEY not in b.settings and M.cloudtak_on(b.settings) is False
    assert M.unit_origins_state(b.unit_now) == 'none' and b.unit_now == M.unit_text()
    st = M.cloudtak_state(b.ctx(), b.settings, TAG)
    assert st == {'on': False, 'can_change': True, 'line': M.CLOUDTAK_OFF}
    assert b.applies == [] and b.restarts() == []


def test_the_module_lists_the_key_as_one_of_its_settings(rig):
    b = rig()
    got = {}
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(M, 'register_module', lambda d: got.update(d))
        M.register(b.ctx())
    assert M.CLOUDTAK_KEY in got['settings_keys'] and M.GUEST_KEY in got['settings_keys']
    assert [r['endpoint'] for r in got['extra_routes'] if r['url'] == PATH] == ['meshrelay_cloudtak']
    assert [r['methods'] for r in got['extra_routes'] if r['url'] == PATH] == [['POST']]


# ── switching on ──────────────────────────────────────────────────────────────────────

def test_switching_on_sets_the_csp_then_the_unit_and_restarts_each_once(rig):
    b = rig()
    assert _set(b, True) == (True, '', '')
    assert b.settings[M.CLOUDTAK_KEY] is True and b.applies == [True]
    assert M.unit_origins_state(b.unit_now) == 'ours'
    assert 'Environment=MESHRELAY_CONSOLE_ORIGINS=' + ORIGIN in b.unit_now.split('\n')
    assert len(b.unit_writes()) == 1 and len(b.restarts()) == 1
    assert b.unit_now.replace('\n'.join(M.console_origins_env_lines(ORIGIN, [])) + '\n', '') == M.unit_text()
    assert b.audits == [('meshrelay_cloudtak', 'on')]
    assert True in b.asked_slow                   # the action reads the running version, not the checkout


def test_the_unit_keeps_the_operators_origins_from_config_json(rig):
    """MeshRelay reads the variable INSTEAD of config.json, so the line must carry both."""
    b = rig()
    b.files[M.CONFIG_PATH] = _config(['https://console.example.test'])
    assert _set(b, True)[0] is True
    assert 'Environment=MESHRELAY_CONSOLE_ORIGINS=https://console.example.test,' + ORIGIN in b.unit_now
    assert json.loads(b.files[M.CONFIG_PATH][0])['console_origins'] == ['https://console.example.test']
    assert _set(b, False)[0] is True
    assert b.unit_now == M.unit_text()


def test_it_does_not_touch_config_json(rig):
    b = rig()
    before = b.files[M.CONFIG_PATH][0]
    _set(b, True)
    _set(b, False)
    assert b.files[M.CONFIG_PATH][0] == before
    assert not [e for e in b.events if e and e[0] == 'WRITE' and e[1] == M.CONFIG_PATH]


def test_a_second_switch_on_changes_nothing(rig):
    b = rig()
    assert _set(b, True)[0] is True
    unit, writes, restarts = b.unit_now, len(b.unit_writes()), len(b.restarts())
    assert _set(b, True) == (True, '', '')
    assert b.unit_now == unit and len(b.unit_writes()) == writes and len(b.restarts()) == restarts
    assert b.settings[M.CLOUDTAK_KEY] is True


@pytest.mark.parametrize('tag', ['v4.25.1', 'v4.17.0', M.UNKNOWN_TAG, '', 'main'])
def test_a_meshrelay_older_than_the_setting_cannot_switch_it_on(rig, tag):
    b = rig(tag=tag)
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'refused') and 'needs MeshRelay v4.26.0 or later' in why
    assert M.CLOUDTAK_KEY not in b.settings and b.applies == [] and b.unit_writes() == []
    st = M.cloudtak_state(b.ctx(), b.settings, tag)
    assert st['can_change'] is False and st['on'] is False and 'v4.26.0' in st['line']


def test_the_oldest_meshrelay_that_can_is_4_26_0(rig):
    assert _set(rig(tag='v4.26.0'), True)[0] is True
    assert _set(rig(tag='v4.27.3'), True)[0] is True


@pytest.mark.parametrize('version', ['14.9.9', '13.117.0', '', '14.0.0'])
def test_a_cloudtak_older_than_the_plugin_was_tested_on_cannot_switch_it_on(rig, version):
    b = rig(ct={'version': version})
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'refused') and 'needs CloudTAK 14.10.0 or later' in why
    assert M.CLOUDTAK_KEY not in b.settings and b.applies == [] and b.unit_writes() == []


@pytest.mark.parametrize('version', ['14.10.0', '14.21.12', '15.0.0'])
def test_a_cloudtak_the_plugin_was_tested_on_can(rig, version):
    assert _set(rig(ct={'version': version}), True)[0] is True


def test_without_cloudtak_here_it_cannot_switch_on_and_says_so(rig):
    b = rig(ct={'installed': False, 'version': '', 'host': '', 'hostport': ''})
    ok, why, kind = _set(b, True)
    assert (ok, why, kind) == (False, M.CLOUDTAK_NO_CT, 'refused') and b.applies == []
    assert M.cloudtak_state(b.ctx(), b.settings, TAG)['can_change'] is False


def test_a_cloudtak_on_another_server_is_not_changed(rig):
    b = rig(ct={'remote': True})
    assert _set(b, True) == (False, M.CLOUDTAK_REMOTE, 'refused')
    assert b.applies == [] and b.unit_writes() == [] and M.CLOUDTAK_KEY not in b.settings


@pytest.mark.parametrize('ct,words', [
    ({'hostport': '', 'host': ''}, 'CloudTAK has no domain name'),
    ({'hostport': '10.0.0.7:8443', 'host': '10.0.0.7'}, 'not an IP address'),
    ({'hostport': 'cloudtak.example.org', 'host': 'cloudtak.example.org'}, 'must be under one domain name'),
])
def test_a_bad_cloudtak_address_keeps_it_locked_with_a_reason(rig, ct, words):
    b = rig(ct=ct)
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'refused') and words in why
    assert b.applies == [] and b.unit_writes() == [] and M.CLOUDTAK_KEY not in b.settings
    st = M.cloudtak_state(b.ctx(), b.settings, TAG)
    assert st['can_change'] is False and words in st['line']


def test_a_meshrelay_with_no_domain_name_keeps_it_locked(rig):
    b = rig()
    b.ctx()['_get_service_domain'] = lambda s, k: ''
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'refused') and 'MeshRelay has no domain name' in why and b.applies == []


def test_a_meshrelay_address_on_a_port_is_carried_with_the_port(rig):
    b = rig(ct={'hostport': CT + ':8443'})
    b.ctx()['_pub_hostport'] = lambda h, settings=None: h + ':9443'
    assert _set(b, True)[0] is True
    assert 'MESHRELAY_CONSOLE_ORIGINS=https://' + CT + ':8443' in b.unit_now
    assert b.applies == [True] and M.cloudtak_csp_source(b.settings, b.mr_hostport()) == SRC + ':9443'


def test_a_busy_console_is_refused_before_anything_is_read_or_changed(rig):
    b = rig(ct={'busy': 'CloudTAK is updating'})
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'refused') and 'CloudTAK is updating' in why
    assert b.applies == [] and b.unit_writes() == [] and M.CLOUDTAK_KEY not in b.settings
    assert _set(b, False)[2] == 'refused' and b.applies == []


def test_the_busy_reason_is_one_clean_line(rig):
    b = rig(ct={'busy': 'x\n\x1b[31m' + 'y' * 500})
    why = _set(b, True)[1]
    assert '\n' not in why and '\x1b' not in why and len(why) < 200


# ── what the operator set by hand is never overwritten ────────────────────────────────

def test_a_csp_the_operator_set_by_hand_is_not_changed_and_the_line_to_add_is_shown(rig):
    b = rig()
    b.csp = "https://tiles.example.test"
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'refused')
    assert 'NGINX_CSP_CONNECT_SRC: "https://tiles.example.test,%s"' % SRC in why
    assert 'docker-compose.custom.yml' in why
    assert 'docker-compose.marketplace.yml' in why      # the value may be TAK Portal's, not the operator's
    assert b.applies == [] and M.CLOUDTAK_KEY not in b.settings and b.unit_writes() == []


def test_a_hand_set_csp_that_already_has_our_address_is_also_left_alone(rig):
    b = rig()
    b.csp = "https://tiles.example.test,%s" % SRC
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'refused') and 'already lists %s' % SRC in why
    assert b.applies == [] and b.unit_writes() == []


def test_a_csp_that_cannot_be_read_changes_nothing(rig):
    b = rig()
    b.csp_unreadable = True
    assert _set(b, True) == (False, M.CLOUDTAK_CSP_UNREADABLE, 'refused')
    assert b.applies == [] and b.unit_writes() == [] and M.CLOUDTAK_KEY not in b.settings


def test_a_csp_that_is_only_ours_from_an_earlier_switch_on_is_accepted(rig):
    b = rig()
    b.csp = SRC
    b.override_csp = True               # our own override wrote it: the next apply rewrites it
    assert _set(b, True)[0] is True


def test_a_unit_line_the_operator_set_is_not_changed_and_the_line_to_add_is_shown(rig):
    b = rig()
    mine = b.unit_now.replace('[Service]\n', '[Service]\nEnvironment=MESHRELAY_CONSOLE_ORIGINS=https://x.example.test\n', 1)
    b.files[M.UNIT_PATH][0] = mine
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'refused')
    assert 'set by hand' in why and ORIGIN in why and 'ptt-server' in why
    assert b.unit_now == mine and b.applies == [] and b.restarts() == []
    st = M.cloudtak_state(b.ctx(), b.settings, TAG)
    assert st['can_change'] is False and 'set by hand' in st['line']


def test_a_config_json_list_that_cannot_be_merged_keeps_it_locked(rig):
    b = rig()
    b.files[M.CONFIG_PATH] = _config(['https://*.example.test'])
    ok, why, kind = _set(b, True)
    assert (ok, why, kind) == (False, M.CLOUDTAK_ORIGINS_UNSAFE, 'refused') and b.applies == []


def test_a_full_config_json_list_keeps_it_locked(rig):
    b = rig()
    full = ['https://o%d.example.test' % i for i in range(8)]
    b.files[M.CONFIG_PATH] = _config(full)
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'refused') and 'at most' in why and b.applies == []
    seven = full[:7]
    b.files[M.CONFIG_PATH] = _config(seven)
    assert _set(b, True)[0] is True
    assert len(b.unit_now.split('MESHRELAY_CONSOLE_ORIGINS=')[1].split('\n')[0].split(',')) == 8


# ── a step fails: the setting, CloudTAK and the unit go back ──────────────────────────

def test_when_cloudtak_does_not_restart_the_setting_goes_back_off(rig):
    b = rig()
    b.apply_ok = False
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'failed') and 'CloudTAK did not take the change' in why
    assert b.settings[M.CLOUDTAK_KEY] is False and b.applies == [True, False]
    assert b.unit_writes() == [] and b.unit_now == M.unit_text()
    assert b.audits == [('meshrelay_cloudtak', 'switching on failed at CloudTAK')]


def test_when_cloudtak_does_not_serve_the_new_setting_it_goes_back_off(rig):
    """The api came back but the header has no MeshRelay address: the plugin would not connect."""
    b = rig()
    b.ignores = True
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'failed') and b.settings[M.CLOUDTAK_KEY] is False
    assert b.applies == [True, False] and b.unit_writes() == []


def test_when_the_csp_is_off_for_this_cloudtak_the_switch_still_works(rig):
    """A CloudTAK with no CSP header (its API_URL is localhost) blocks nothing, so nothing is missing."""
    b = rig()
    b.ctx()['cloudtak_csp_apply'] = lambda plog=None: (b.applies.append(True) or (True, ''))
    assert _set(b, True)[0] is True and b.settings[M.CLOUDTAK_KEY] is True


def test_when_meshrelay_does_not_come_back_the_old_unit_and_cloudtak_go_back(rig, monkeypatch):
    b = rig()
    before = b.unit_now
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: False)
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'failed') and 'MeshRelay did not take the change' in why
    assert b.unit_now == before and b.settings[M.CLOUDTAK_KEY] is False
    assert b.applies == [True, False] and len(b.unit_writes()) == 2
    assert b.audits == [('meshrelay_cloudtak', 'switching on failed at MeshRelay')]


def test_a_unit_that_cannot_be_written_puts_everything_back(rig):
    b = rig()
    real = b.ctx()['_write_priv']

    def write(path, content, mode='w', perm=None, atomic=None):
        if path == M.UNIT_PATH:
            raise OSError('/srv/secret-path: disk full')
        return real(path, content, mode, perm, atomic)
    b.ctx()['_write_priv'] = write
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'failed') and 'secret-path' not in why
    assert b.settings[M.CLOUDTAK_KEY] is False and b.applies == [True, False] and b.unit_now == M.unit_text()


def test_a_unit_with_no_service_section_is_refused_and_put_back(rig):
    b = rig()
    b.files[M.UNIT_PATH][0] = '[Unit]\nDescription=x\n'
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'failed') and b.settings[M.CLOUDTAK_KEY] is False and b.applies == [True, False]
    assert b.unit_now == '[Unit]\nDescription=x\n'


def test_an_unreadable_unit_changes_nothing(rig):
    b = rig()
    del b.files[M.UNIT_PATH]
    assert _set(b, True) == (False, M.CLOUDTAK_FAILED_REPLY, 'failed')
    assert b.applies == [] and M.CLOUDTAK_KEY not in b.settings


# ── switching off ─────────────────────────────────────────────────────────────────────

def test_switching_off_removes_both_and_leaves_the_unit_as_it_was(rig):
    b = rig()
    assert _set(b, True)[0] is True
    assert _set(b, False) == (True, '', '')
    assert b.settings[M.CLOUDTAK_KEY] is False and b.applies == [True, False]
    assert b.unit_now == M.unit_text() and M.unit_origins_state(b.unit_now) == 'none'
    assert b.audits == [('meshrelay_cloudtak', 'on'), ('meshrelay_cloudtak', 'off')]


def test_switching_off_when_it_was_never_on_changes_no_unit(rig):
    b = rig()
    assert _set(b, False)[0] is True
    assert b.unit_writes() == [] and b.restarts() == []


def test_switching_off_never_removes_a_line_the_operator_set(rig):
    b = rig()
    mine = b.unit_now.replace('[Service]\n', '[Service]\nEnvironment=MESHRELAY_CONSOLE_ORIGINS=https://x.example.test\n', 1)
    b.files[M.UNIT_PATH][0] = mine
    b.settings[M.CLOUDTAK_KEY] = True
    assert _set(b, False)[0] is True
    assert b.unit_now == mine


def test_an_on_setting_can_always_be_switched_off_even_when_on_is_locked(rig):
    b = rig(tag='v4.25.1', **ON)
    st = M.cloudtak_state(b.ctx(), b.settings, 'v4.25.1')
    assert st['on'] is True and st['can_change'] is True and st['line'].startswith('The setting is on. ')
    assert _set(b, False)[0] is True and b.settings[M.CLOUDTAK_KEY] is False


def test_switching_off_with_no_cloudtak_here_does_not_touch_a_missing_folder(rig):
    b = rig(ct={'installed': False, 'version': '', 'host': '', 'hostport': ''}, **ON)
    assert _set(b, False) == (True, '', '')
    assert b.applies == [] and b.settings[M.CLOUDTAK_KEY] is False


def test_switching_off_with_a_cloudtak_on_another_server_touches_nothing_there(rig):
    b = rig(ct={'remote': True}, **ON)
    assert _set(b, False)[0] is True and b.applies == []


def test_when_cloudtak_does_not_confirm_switching_off_the_setting_stays_off_and_it_says_so(rig):
    b = rig()
    _set(b, True)
    b.apply_ok = False
    ok, why, kind = _set(b, False)
    assert (ok, kind) == (False, 'failed') and 'setting is off' in why
    assert b.settings[M.CLOUDTAK_KEY] is False and b.unit_now == M.unit_text()


def test_switching_off_when_meshrelay_does_not_come_back_restores_the_old_unit(rig, monkeypatch):
    b = rig()
    _set(b, True)
    on_unit = b.unit_now
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: False)
    ok, why, kind = _set(b, False)
    assert (ok, kind) == (False, 'failed') and b.unit_now == on_unit and b.settings[M.CLOUDTAK_KEY] is False


# ── it survives what rewrites the MeshRelay unit ──────────────────────────────────────

def test_the_directory_and_sign_on_edits_keep_our_two_lines():
    """Update, Rollback and the directory and sign-on switches rewrite only their own Environment lines."""
    on = M.unit_with_console_origins(M.unit_text(), M.console_origins_env_lines(ORIGIN, []))
    with_dir = M.unit_with_directory_env(on, {'url': 'http://127.0.0.1:9090'})
    assert with_dir != on and M.unit_origins_state(with_dir) == 'ours'
    lines = with_dir.split('\n')
    assert lines[lines.index(M.ORIGINS_MARK) + 1].startswith('Environment=' + M.ORIGINS_ENV + '=')
    for text in (M.unit_with_directory_env(with_dir, None), M.unit_with_oidc_env(with_dir, None)):
        assert M.unit_origins_state(text) == 'ours' and M.ORIGINS_MARK in text.split('\n')
    assert M.unit_with_directory_env(with_dir, None) == on
    assert M.unit_with_console_origins(with_dir, []) == with_dir.replace(
        '\n'.join(M.console_origins_env_lines(ORIGIN, [])) + '\n', '')


def _redeploy(b):
    M.deploy(b.ctx(), {'running': True, 'complete': False, 'error': False, 'log': []}, {})


@pytest.fixture
def deploy_rig(rig, monkeypatch):
    """The fake box pins an older release than v4.26.0 (the one the setting needs). Deploy
    here runs on that pin, so the setting's minimum follows it. Everything else is the real code."""
    monkeypatch.setattr(M, 'CLOUDTAK_MIN_MESHRELAY', G.NOW)
    return lambda **kw: rig(tag=G.NOW, **kw)


def test_a_deploy_run_again_keeps_our_origin_line_while_the_setting_is_on(deploy_rig):
    """Found by reading Deploy and confirmed on a real box: it builds the unit from scratch, so the
    line went while the setting stayed on."""
    b = deploy_rig(**ON)
    assert M.unit_origins_state(b.unit_now) == 'none'
    _redeploy(b)
    assert b.settings['meshrelay']['tag'] == G.NOW
    assert M.unit_origins_state(b.unit_now) == 'ours'
    assert 'Environment=MESHRELAY_CONSOLE_ORIGINS=' + ORIGIN in b.unit_now.split('\n')


def test_a_deploy_run_again_keeps_the_operators_origins_from_config_json(deploy_rig):
    b = deploy_rig(**ON)
    b.files[M.CONFIG_PATH] = _config(['https://ops.example.org'])
    _redeploy(b)
    line = [l for l in b.unit_now.split('\n') if l.startswith('Environment=' + M.ORIGINS_ENV + '=')]
    assert len(line) == 1 and line[0].split('=', 2)[2].split(',') == ['https://ops.example.org', ORIGIN]


def test_a_deploy_with_the_setting_off_adds_no_origin_line(deploy_rig):
    b = deploy_rig()
    _redeploy(b)
    assert M.unit_origins_state(b.unit_now) == 'none' and b.settings['meshrelay']['tag'] == G.NOW


def test_a_deploy_goes_on_when_the_origin_line_cannot_be_planned(deploy_rig):
    b = deploy_rig(**ON)
    b.ctx()['cloudtak_info'] = lambda slow=False: (_ for _ in ()).throw(RuntimeError('boom'))
    _redeploy(b)
    assert b.settings['meshrelay']['tag'] == G.NOW and M.unit_origins_state(b.unit_now) == 'none'


# ── uninstall ─────────────────────────────────────────────────────────────────────────

def test_uninstall_forgets_the_setting_and_tells_cloudtak(rig):
    b = rig(**ON)
    job = {'running': True, 'complete': False, 'error': False, 'log': []}
    out = M.uninstall(b.ctx(), job, {})
    assert out['success'] is True and M.CLOUDTAK_KEY not in b.settings
    assert b.applies == [False] and any('CloudTAK no longer lists' in s for s in out['steps'])


def test_uninstall_with_the_setting_off_does_not_restart_cloudtak(rig):
    b = rig()
    M.uninstall(b.ctx(), {'running': True, 'complete': False, 'error': False, 'log': []}, {})
    assert b.applies == [] and M.CLOUDTAK_KEY not in b.settings


def test_uninstall_goes_on_when_cloudtak_cannot_be_told(rig):
    b = rig(**ON)
    b.ctx()['cloudtak_csp_apply'] = lambda plog=None: (_ for _ in ()).throw(RuntimeError('boom'))
    out = M.uninstall(b.ctx(), {'running': True, 'complete': False, 'error': False, 'log': []}, {})
    assert out['success'] is True and M.CLOUDTAK_KEY not in b.settings
    assert any('until the next console start' in s for s in out['steps'])


# ── the route ─────────────────────────────────────────────────────────────────────────

def test_switching_on_and_off_through_the_route(rig):
    b = rig()
    assert _post(b, {'on': True}) == (200, {'success': True, 'on': True})
    assert b.settings[M.CLOUDTAK_KEY] is True and M.unit_origins_state(b.unit_now) == 'ours'
    assert _post(b, {'on': False}) == (200, {'success': True, 'on': False})
    assert b.settings[M.CLOUDTAK_KEY] is False and b.unit_now == M.unit_text()
    assert not M._BUSY.locked()


def test_the_route_needs_a_sign_in_and_takes_post_only(rig):
    b = rig()
    assert _post(b, {'on': True}, signed_in=False)[0] == 401
    assert _post(b, {'on': True}, method='get')[0] == 405
    assert M.CLOUDTAK_KEY not in b.settings and b.applies == [] and b.unit_writes() == []


def test_the_route_is_under_the_same_origin_check():
    i = S.APP.index("if not _same_origin_ok():\n                return jsonify({'error': 'CSRF")
    check = S.APP[S.APP.rindex('if request.method in', 0, i):i]
    assert "startswith('/api/')" in check and 'meshrelay' not in check


@pytest.mark.parametrize('body', [None, [], {}, {'on': 'true'}, {'on': 1}, {'on': None}, 'on'])
def test_anything_but_true_or_false_is_refused(rig, body):
    b = rig()
    assert _post(b, body)[0] == 400
    assert M.CLOUDTAK_KEY not in b.settings and b.applies == []


def test_it_waits_for_a_running_deploy_or_update(rig, monkeypatch):
    b = rig()
    monkeypatch.setattr(M, 'job_state', lambda k: {'running': True})
    assert _post(b, {'on': True})[0] == 409
    monkeypatch.setattr(M, 'job_state', lambda k: {'running': False})
    with M._BUSY:
        assert _post(b, {'on': True})[0] == 409
    assert M.CLOUDTAK_KEY not in b.settings
    assert _post(b, {'on': True})[0] == 200 and not M._BUSY.locked()


def test_a_refusal_is_a_409_with_the_reason_and_a_failure_is_a_500(rig):
    b = rig(tag='v4.25.1')
    code, r = _post(b, {'on': True})
    assert code == 409 and r['success'] is False and r['on'] is False and 'v4.26.0' in r['error']
    b = rig()
    b.apply_ok = False
    code, r = _post(b, {'on': True})
    assert code == 500 and r['success'] is False and r['on'] is False and 'CloudTAK did not take' in r['error']
    assert not M._BUSY.locked()


def test_not_installed_is_refused(rig, monkeypatch):
    b = rig()
    monkeypatch.setattr(M, 'detect', lambda ctx: {'installed': False, 'running': False})
    assert _post(b, {'on': True})[0] == 409 and M.CLOUDTAK_KEY not in b.settings and not M._BUSY.locked()


def test_an_exception_never_reaches_the_reply(rig):
    b = rig()
    b.ctx()['cloudtak_info'] = lambda slow=False: (_ for _ in ()).throw(RuntimeError('/srv/secret-path'))
    assert _post(b, {'on': True}) == (500, {'success': False, 'error': M.CLOUDTAK_FAILED_REPLY})
    assert not M._BUSY.locked()


def test_the_page_state_never_raises(rig):
    b = rig()
    b.ctx()['cloudtak_info'] = lambda slow=False: (_ for _ in ()).throw(RuntimeError('/srv/secret-path'))
    st = M.cloudtak_state(b.ctx(), b.settings, TAG)
    assert st['can_change'] is False and 'secret-path' not in st['line']
    assert M.cloudtak_state({}, {}, TAG)['can_change'] is False


# ── the page ──────────────────────────────────────────────────────────────────────────

def _box(html):
    i = html.index('id="mrCloudtak"')
    return html[html.rindex('<input', 0, i):html.index('>', i)]


@pytest.mark.parametrize('state,checked,disabled', [
    ({'on': False, 'can_change': True, 'line': 'The setting is off.'}, False, False),
    ({'on': True, 'can_change': True, 'line': 'The setting is on.'}, True, False),
    ({'on': False, 'can_change': False, 'line': 'This needs MeshRelay v4.26.0 or later.'}, False, True),
    ({'on': True, 'can_change': False, 'line': 'x'}, True, True),
])
def test_the_box_on_the_page(state, checked, disabled):
    html = P._render(mr_cloudtak=state)
    box = _box(html)
    assert ('checked' in box) is checked and ('disabled' in box) is disabled
    assert 'Show MeshRelay inside CloudTAK' in html and state['line'] in html
    assert 'onchange="setCloudtak(this)"' in box and PATH in html


def test_no_card_without_the_state_and_the_line_is_escaped():
    assert 'mrCloudtakCard' not in P._render()
    html = P._render(mr_cloudtak={'on': False, 'can_change': False, 'line': '<script>1</script>'})
    assert '<script>1</script>' not in html and '&lt;script&gt;' in html


def test_the_page_says_what_restarts_and_that_off_shares_nothing():
    html = P._render(mr_cloudtak={'on': False, 'can_change': True, 'line': ''})
    assert 'CloudTAK restarts for about a minute' in html and 'radio stops' in html and 'Off: nothing is shared.' in html


# ── app.py: the seams and the override text ───────────────────────────────────────────

def test_the_page_hands_the_state_to_the_template():
    i = S.APP.index('def meshrelay_page(')
    page = S.APP[i:S.APP.index('\ndef ', i + 10)]
    assert 'mr_cloudtak=mr.cloudtak_state(mod_registry.get_ctx(), settings, _mr_installed)' in page


def test_the_console_gives_the_module_its_three_seams():
    for name in ('cloudtak_info', 'cloudtak_csp_value', 'cloudtak_csp_apply'):
        assert "'%s': _mr_%s," % (name, name) in S.APP, name


def test_the_override_gets_the_csp_only_from_the_module_and_never_for_a_remote_cloudtak():
    i = S.APP.index('def _cloudtak_build_override_yml(')
    body = S.APP[i:S.APP.index('\ndef ', i + 10)]
    at = body.index("_mr_csp_block = ''")
    block = body[at:body.index('return f"""', at)]
    assert 'if not _ct_is_remote:' in block and '_mrct.cloudtak_csp_source(' in block
    assert 'mod_registry.' not in body      # the startup refresh runs before the registry loads (Ryan, #1391)
    assert 'except Exception as _mr_e:' in block and "_mr_src = ''" in block
    assert block.count('NGINX_CSP_CONNECT_SRC') == 1 and '{_mr_src}' in block
    assert '{tls_env_block}{_sim_env_block}{_mr_csp_block}{cert_vol_block}{_sim_net_block}' in body
    assert '_mr_csp_block' not in body[:at]


def test_the_console_reads_the_csp_from_compose_over_every_file():
    i = S.APP.index('def _mr_cloudtak_csp_value(')
    body = S.APP[i:S.APP.index('\n\n\n', i)]
    assert "['config', '--format', 'json']" in body
    assert '_mrct.csp_from_compose_output(out)' in body and 'mod_registry.' not in body
    assert 'except Exception:\n        return None' in body


# Seen on test12 (Dec 31, 2026): Compose prints a warning on stderr and the helper joins it to stdout,
# so json.loads on the whole text failed and the switch said "settings could not be read".
_COMPOSE_JSON = json.dumps({'services': {'api': {'environment': {'NGINX_CSP_CONNECT_SRC': ' https://a.test ', 'X': '1'}}}})
_COMPOSE_WARN = 'time="2027-01-01T05:07:22Z" level=warning msg="The \\"CLOUDTAK_Hub_URL\\" variable is not set."\n'


def test_compose_output_with_a_warning_after_the_json_is_read():
    assert M.csp_from_compose_output(_COMPOSE_JSON + '\n' + _COMPOSE_WARN) == 'https://a.test'


def test_compose_output_with_a_warning_before_the_json_is_read():
    assert M.csp_from_compose_output(_COMPOSE_WARN + _COMPOSE_JSON) == 'https://a.test'


def test_compose_output_where_the_api_sets_no_csp_is_empty_not_unreadable():
    out = json.dumps({'services': {'api': {'environment': {'X': '1'}}}})
    assert M.csp_from_compose_output(out) == ''
    assert M.csp_from_compose_output(json.dumps({'services': {'api': {'environment': ['A=1', 'NGINX_CSP_CONNECT_SRC=b']}}})) == 'b'


@pytest.mark.parametrize('bad', ['', None, 'not json', '{"services": ', '[]', '{}', '{"services": {"api": 5}}',
                                 '{"services": {"api": {"environment": 5}}}'])
def test_compose_output_that_is_not_an_answer_is_unreadable(bad):
    assert M.csp_from_compose_output(bad) is None


def test_the_seams_ask_for_service_domains_the_console_knows():
    """Found on test12: 'cloudtak' is no service key ('cloudtak_map' is), so the console made up
    cloudtak.<domain> for CloudTAK's origin instead of map.<domain>."""
    import re
    i = S.APP.index('SERVICE_DOMAIN_DEFAULTS = {')
    keys = set(re.findall(r"'(\w+)':", S.APP[i:S.APP.index('}', i)]))
    assert {'cloudtak_map', 'meshrelay'} <= keys and 'cloudtak' not in keys
    j = S.APP.index('def _mr_cloudtak_info(')
    body = S.APP[j:S.APP.index('\n\n\n', j)]
    asked = set(re.findall(r"_get_service_domain\(settings, '(\w+)'\)", body))
    assert asked == {'cloudtak_map'} and asked <= keys


def test_the_apply_goes_through_the_same_recreate_the_console_uses_elsewhere():
    i = S.APP.index('def _mr_cloudtak_csp_apply(')
    body = S.APP[i:S.APP.index('\n\n\n', i)]
    for step in ('_cloudtak_write_override_file(ct_dir)', '_cloudtak_ensure_custom_compose(ct_dir',
                 '_cloudtak_recreate_and_heal(ct_dir, log, wait_s=600)'):
        assert step in body, step
    assert (body.index('_cloudtak_write_override_file(ct_dir)')
            < body.index('_cloudtak_ensure_custom_compose(ct_dir')
            < body.index('_cloudtak_recreate_and_heal(ct_dir, log, wait_s=600)'))


# ── Ryan's four faults on the draft PR (ops #3103, infra-TAK #1391, Jan 1, 2027) ──────────────────

def _cut(name):
    """The source of one top-level function in app.py."""
    i = S.APP.index('\ndef %s(' % name) + 1
    return S.APP[i:S.APP.index('\n\n\n', i)]


def _override_text(mod_registry, settings, remote=False):
    """The REAL `_cloudtak_build_override_yml`, run the way the console start runs it: `mod_registry` is
    whatever the registry holds at that moment. `_mrct` is the module app.py imports at the top."""
    import os
    import re
    stubs = {
        'os': os, 're': re, 'mod_registry': mod_registry,
        '_mrct': importlib.import_module('modules.meshrelay_cloudtak'),
        '_pub_hostport': lambda host, s: host, '_get_service_domain': lambda s, k: MR,
        '_get_takserver_host': lambda s: '', '_cloudtak_video_host_pin': lambda s: '',
        '_cloudtak_stream_host_pin': lambda s: '', '_cloudtak_takserver_host_pin': lambda s: None,
        '_get_cloudtak_deployment_config': lambda s: {'target_mode': 'remote' if remote else 'local'},
        '_container_ca_trust': lambda node=False: ('', ''), '_host_arch': lambda: 'amd64',
        '_cloudtak_postgis_guard': lambda img, s, r: img,
        '_cloudtak_webrtc_wanted': lambda s, d=None: False, '_cloudtak_webrtc_ice_port': lambda: 8189,
        'CLOUDTAK_WEBRTC_LOOPBACK_PORT': 18889, 'CLOUDTAK_WEBRTC_ICE_PORT': 8189,
        'MEDIA_INFRA_IMAGE': 'ghcr.io/dfpc-coe/media-infra:v9.15.1', '_cloudtak_media_image': lambda *a, **k: 'ghcr.io/dfpc-coe/media-infra:v9.15.1',
        'POSTGIS_IMAGE': 'postgis/postgis:17-3.4', 'POSTGIS_IMAGE_ARM64': 'imresamu/postgis:17-3.4',
        'INFRATAK_DOCKER_NETWORK': 'infratak', '_ensure_infratak_docker_network': lambda: None,
        'CONFIG_DIR': '/nonexistent',
    }
    ns = app_ns.load('_cloudtak_build_override_yml', **stubs)
    return ns['_cloudtak_build_override_yml'](dict(settings, fqdn='example.net'))


# Fault 1. The console start refreshes CloudTAK's override BEFORE the module registry loads. The line
# went missing on every restart (3 of 3 on Ryan's box) because the call went through the registry.

def test_the_override_keeps_the_csp_line_when_the_registry_has_not_loaded_yet():
    before_the_registry = D.types.SimpleNamespace()         # no `.meshrelay` yet: what the startup sees
    text = _override_text(before_the_registry, ON)
    assert 'NGINX_CSP_CONNECT_SRC: "%s"' % SRC in text


def test_the_override_is_the_same_before_and_after_the_registry_loads():
    loaded = D.types.SimpleNamespace(meshrelay=M)
    assert _override_text(D.types.SimpleNamespace(), ON) == _override_text(loaded, ON)


def test_the_override_has_no_line_when_the_switch_is_off_or_cloudtak_is_remote():
    assert 'NGINX_CSP_CONNECT_SRC' not in _override_text(D.types.SimpleNamespace(), OFF)
    assert 'NGINX_CSP_CONNECT_SRC' not in _override_text(D.types.SimpleNamespace(), {})
    assert 'NGINX_CSP_CONNECT_SRC' not in _override_text(D.types.SimpleNamespace(), ON, remote=True)


def test_an_error_while_building_the_csp_line_is_logged_not_hidden(capsys):
    mrct = importlib.import_module('modules.meshrelay_cloudtak')
    ns_reg = D.types.SimpleNamespace()
    real = mrct.cloudtak_csp_source
    mrct.cloudtak_csp_source = lambda s, h: (_ for _ in ()).throw(ValueError('boom'))
    try:
        text = _override_text(ns_reg, ON)
    finally:
        mrct.cloudtak_csp_source = real
    assert 'NGINX_CSP_CONNECT_SRC' not in text and 'boom' in capsys.readouterr().out


# Fault 1, the page side: the switch said "on" while CloudTAK no longer listed the address.

def test_the_page_says_so_when_the_setting_is_on_but_cloudtak_lost_the_address(rig):
    b = rig(**ON)
    b.csp_gone = True
    st = M.cloudtak_state(b.ctx(), b.settings, TAG)
    assert st['on'] is True and st['can_change'] is True          # it can still be switched off
    assert st['line'].startswith(M.CLOUDTAK_ON) and M.CLOUDTAK_ON_NOT_LISTED in st['line']


def test_the_page_is_plain_when_the_setting_is_on_and_cloudtak_lists_the_address(rig):
    b = rig(**ON)
    assert M.cloudtak_state(b.ctx(), b.settings, TAG) == {'on': True, 'can_change': True, 'line': M.CLOUDTAK_ON}


def test_an_unreadable_csp_neither_locks_nor_warns_the_page(rig):
    b = rig()
    b.csp_unreadable = True
    assert M.cloudtak_state(b.ctx(), b.settings, TAG) == {'on': False, 'can_change': True, 'line': M.CLOUDTAK_OFF}
    b = rig(**ON)
    b.csp_unreadable = True
    assert M.cloudtak_state(b.ctx(), b.settings, TAG)['line'] == M.CLOUDTAK_ON


def test_the_page_may_reuse_an_answer_but_a_click_always_asks_fresh(rig):
    b = rig()
    M.cloudtak_state(b.ctx(), b.settings, TAG)
    assert b.csp_asked == [M.CSP_STATE_MAX_AGE] and M.CSP_STATE_MAX_AGE > 0
    b.csp_asked.clear()
    _set(b, True)
    assert b.csp_asked == [0]


def test_the_csp_lookup_is_cached_for_the_page_and_never_for_a_click(monkeypatch):
    calls = []
    out = json.dumps({'services': {'api': {'environment': {'NGINX_CSP_CONNECT_SRC': 'https://a.example.test'}}}})
    clock = {'now': 100.0}
    ns = app_ns.load('_mr_cloudtak_csp_value', os=__import__('os'),
                     time=D.types.SimpleNamespace(monotonic=lambda: clock['now']),
                     _cloudtak_compose_at=lambda d, a, timeout=0: (calls.append(timeout) or (0, out)),
                     _mrct=importlib.import_module('modules.meshrelay_cloudtak'),
                     _MR_CSP_CACHE={'at': 0.0, 'val': None})
    get = ns['_mr_cloudtak_csp_value']
    assert get(30) == 'https://a.example.test' and get(30) == 'https://a.example.test' and calls == [20]
    clock['now'] = 131.0
    assert get(30) == 'https://a.example.test' and calls == [20, 20]       # older than 30 s: asked again
    assert get() == 'https://a.example.test' and calls == [20, 20, 60]     # a click: never the cached one
    assert get() == 'https://a.example.test' and calls == [20, 20, 60, 60]


def test_a_cached_answer_is_dropped_when_the_stack_is_recreated():
    body = _cut('_mr_cloudtak_csp_apply')
    assert "_MR_CSP_CACHE['val'] = None" in body and body.index("_MR_CSP_CACHE['val'] = None") < body.index('try:')


def test_the_console_tells_the_module_whether_its_own_override_carries_the_line(tmp_path, monkeypatch):
    (tmp_path / 'CloudTAK').mkdir()
    monkeypatch.setenv('HOME', str(tmp_path))
    ns = app_ns.load('_mr_cloudtak_override_has_csp', os=__import__('os'))
    has = ns['_mr_cloudtak_override_has_csp']
    assert has() is False                                                   # no file: nothing of ours
    (tmp_path / 'CloudTAK' / 'docker-compose.override.yml').write_text('services:\n  api:\n    environment:\n')
    assert has() is False
    (tmp_path / 'CloudTAK' / 'docker-compose.override.yml').write_text(
        'services:\n  api:\n    environment:\n      NGINX_CSP_CONNECT_SRC: "%s"\n' % SRC)
    assert has() is True
    assert "'cloudtak_override_has_csp': _mr_cloudtak_override_has_csp," in S.APP


# Fault 4. A value from a file we do not own locked the box only after the click.

def test_a_conflicting_csp_locks_the_box_on_the_page_with_the_same_text_as_the_click(rig):
    b = rig()
    b.csp = 'https://tiles.example.test'
    st = M.cloudtak_state(b.ctx(), b.settings, TAG)
    assert st['on'] is False and st['can_change'] is False
    why = _set(b, True)[1]
    assert st['line'] == why and 'NGINX_CSP_CONNECT_SRC: "https://tiles.example.test,%s"' % SRC in st['line']


def test_a_value_that_already_has_our_address_also_locks_the_page(rig):
    b = rig()
    b.csp = 'https://tiles.example.test,%s' % SRC
    st = M.cloudtak_state(b.ctx(), b.settings, TAG)
    assert st['can_change'] is False and 'already lists %s' % SRC in st['line']


def test_the_box_on_the_page_is_open_when_no_file_sets_the_csp(rig):
    b = rig()
    assert M.cloudtak_state(b.ctx(), b.settings, TAG) == {'on': False, 'can_change': True, 'line': M.CLOUDTAK_OFF}


def test_a_setting_that_is_on_is_never_locked_by_a_conflicting_csp(rig):
    """On can always be switched off, whatever a file sets."""
    b = rig(**ON)
    b.csp = 'https://tiles.example.test'
    st = M.cloudtak_state(b.ctx(), b.settings, TAG)
    assert st['on'] is True and st['can_change'] is True


# Fault 3. The SAME value in the operator's docker-compose.custom.yml: On worked, Off came back as an error.

def test_the_same_address_in_the_operators_own_file_keeps_it_locked_not_on(rig):
    b = rig()
    b.csp = SRC                      # their file; our override does not carry a line
    ok, why, kind = _set(b, True)
    assert (ok, kind) == (False, 'refused') and 'already lists %s' % SRC in why and 'does not own' in why
    assert b.applies == [] and b.unit_writes() == [] and M.CLOUDTAK_KEY not in b.settings
    st = M.cloudtak_state(b.ctx(), b.settings, TAG)
    assert st['can_change'] is False and st['line'] == why


def test_our_own_line_from_an_earlier_switch_on_is_not_a_conflict_on_the_page(rig):
    b = rig()
    b.csp, b.override_csp = SRC, True
    assert M.cloudtak_state(b.ctx(), b.settings, TAG)['can_change'] is True


def test_off_is_not_an_error_when_a_file_we_do_not_own_still_lists_the_address(rig):
    b = rig(**ON)
    b.other_file = True
    ok, why, kind = _set(b, False)
    assert (ok, why, kind) == (True, '', '')
    assert b.settings[M.CLOUDTAK_KEY] is False and 'MESHRELAY_CONSOLE_ORIGINS' not in b.unit_now
    assert any('does not own' in m and SRC in m for m in b.logs)
    assert b.audits[-1] == ('meshrelay_cloudtak', 'off')


def test_off_is_still_an_error_when_cloudtak_does_not_come_back(rig):
    b = rig(**ON)
    b.apply_ok = False
    ok, why, kind = _set(b, False)
    assert (ok, kind) == (False, 'failed') and 'did not confirm' in why and b.settings[M.CLOUDTAK_KEY] is False


# Fault 2. Off, but MeshRelay's own config.json already lists CloudTAK: access stays, and the page must say so.

def test_off_says_when_config_json_still_lists_cloudtak(rig):
    b = rig()
    b.files[M.CONFIG_PATH] = _config([ORIGIN])
    st = M.cloudtak_state(b.ctx(), b.settings, TAG)
    assert st['on'] is False and st['can_change'] is True
    assert st['line'] == M.CLOUDTAK_OFF + ' ' + M.CLOUDTAK_FILE_ORIGIN.format(origin=ORIGIN)
    assert 'config.json' in st['line'] and ORIGIN in st['line']


def test_off_is_plain_when_config_json_lists_only_other_origins(rig):
    b = rig()
    b.files[M.CONFIG_PATH] = _config(['https://other.example.test'])
    assert M.cloudtak_state(b.ctx(), b.settings, TAG)['line'] == M.CLOUDTAK_OFF


def test_switching_off_logs_that_config_json_still_lists_cloudtak_and_never_writes_it(rig):
    b = rig(**ON)
    b.files[M.CONFIG_PATH] = _config([ORIGIN])
    before = b.files[M.CONFIG_PATH][0]
    assert _set(b, False)[0] is True
    assert any('config.json still lists %s' % ORIGIN in m for m in b.logs)
    assert b.files[M.CONFIG_PATH][0] == before
    assert not [e for e in b.events if e and e[0] == 'WRITE' and e[1] == M.CONFIG_PATH]
