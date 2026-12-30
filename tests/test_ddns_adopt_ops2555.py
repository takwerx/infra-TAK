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
"""DDNS plan item W5: the saved name becomes this server's name (ops #2555).

The decision is a pure function in modules/ddns.py. The routes are run from the real app.py text with the
box facts faked. The domain change itself is the code /api/caddy/domain always ran, now one shared helper.
"""
import json
import pathlib
import re
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from modules import ddns  # noqa: E402
from test_ddns_ops2555 import APP, TOKEN, _call, _cfg, _routes  # noqa: E402

HOST = 'mybox.duckdns.org'
PUB = '8.8.4.4'
RELAY = '9.9.9.9'


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr(ddns, 'UI_ENABLED', True)
    ddns.log_clear()
    yield
    ddns.log_clear()


def _state(**kw):
    a = dict(hostname=HOST, resolves_to=PUB, public_ip=PUB, relay_ip='', fqdn='', ssl_mode='self-signed',
             caddy_installed=True, port80='green')
    a.update(kw)
    return ddns.adoption_state(**a)


# ── the decision ────────────────────────────────────────────────────────────

@pytest.mark.parametrize('mode,fqdn,want', [
    ('self-signed', '', 'self-signed'), ('fqdn', 'old.example.com', 'fqdn'), ('custom', 'old.example.com', 'custom'),
    ('', '', 'self-signed'), (None, '', 'self-signed'), ('', 'old.example.com', 'fqdn'), (None, 'old.example.com', 'fqdn'),
    (' FQDN ', 'x', 'fqdn'), ('weird', 'x', 'weird')])
def test_ssl_mode_is_read_the_way_the_console_reads_it(mode, fqdn, want):
    assert ddns.normalize_ssl_mode(mode, fqdn) == want


@pytest.mark.parametrize('mode,fqdn', [('self-signed', ''), ('fqdn', 'old.example.com'), ('', 'old.example.com'),
                                       (None, ''), ('self-signed', 'old.example.com')])
def test_a_box_that_may_adopt(mode, fqdn):
    s = _state(ssl_mode=mode, fqdn=fqdn)
    assert s['allowed'] is True and s['needs_accept'] is False and s['reason'] == ''
    assert s['fqdn'] == fqdn and s['ssl_mode'] == ddns.normalize_ssl_mode(mode, fqdn)   # what a rollback restores


def test_a_custom_certificate_is_never_replaced():
    s = _state(ssl_mode='custom', fqdn='own.example.com')
    assert s['allowed'] is False and 'own certificate' in s['reason']


@pytest.mark.parametrize('mode', ['weird', 'letsencrypt', 'none'])
def test_an_unknown_mode_is_refused_not_guessed(mode):
    assert _state(ssl_mode=mode)['allowed'] is False


def test_no_name_saved():
    s = _state(hostname='')
    assert s['allowed'] is False and 'Save a name' in s['reason']


def test_the_name_is_already_the_server_name():
    s = _state(fqdn=HOST.upper(), ssl_mode='fqdn')
    assert s['already'] is True and s['allowed'] is False


def test_no_caddy_means_hand_off_and_nothing_changes():
    s = _state(caddy_installed=False)
    assert s['allowed'] is False and 'Set up Caddy' in s['reason'] and 'Nothing was changed' in s['reason']


@pytest.mark.parametrize('resolves', [None, '', [], ['']])
def test_a_name_that_does_not_answer_yet(resolves):
    s = _state(resolves_to=resolves)
    assert s['allowed'] is False and 'does not answer' in s['reason']


def test_a_name_that_points_elsewhere():
    s = _state(resolves_to='1.2.3.4')
    assert s['allowed'] is False and '1.2.3.4' in s['reason'] and PUB in s['reason']


def test_one_matching_answer_is_enough():
    assert _state(resolves_to=['1.2.3.4', PUB])['allowed'] is True


def test_the_box_cannot_tell_its_own_address():
    s = _state(public_ip='')
    assert s['allowed'] is False and 'cannot tell' in s['reason']


def test_behind_a_relay_only_the_relay_address_counts():
    assert _state(relay_ip=RELAY, resolves_to=RELAY)['allowed'] is True
    s = _state(relay_ip=RELAY, resolves_to=PUB)        # the home address: Let's Encrypt would never arrive
    assert s['allowed'] is False and RELAY in s['reason'] and 'relay' in s['reason']


def test_port_80_closed_is_refused():
    s = _state(port80='red')
    assert s['allowed'] is False and 'port 80' in s['reason'].lower() and 'Nothing was changed' in s['reason']


@pytest.mark.parametrize('p80', ['unverified', None])
def test_port_80_nobody_proved_needs_the_operator(p80):
    s = _state(port80=p80)
    assert s['allowed'] is True and s['needs_accept'] is True


# ── the routes, from the real app.py text ───────────────────────────────────

def _box(tmp_path, monkeypatch, settings=None, body=None, resolves=PUB, relay='', caddy=True, probe='green', ip=PUB):
    """Routes with a fake box. Returns (routes, calls). `calls` records every domain change and settings save."""
    routes, ns = _routes(tmp_path, ip=ip, json_body=body)
    calls = {'apply': [], 'saved': [], 'probe': [], 'caddyfile': 0}
    st = {'fqdn': '', 'ssl_mode': 'self-signed'} if settings is None else settings
    monkeypatch.setattr(ddns, 'resolve', lambda h, resolver=None: resolves)

    def apply(domain, data, extra=None):
        calls['apply'].append((domain, data, extra))
        return ns['jsonify']({'success': True, 'domain': domain})

    def probe_fn(host, port, timeout=5):
        calls['probe'].append((host, port))
        return {'state': probe}

    ns.update(json=json, load_settings=lambda: dict(st), _relay_public_ip=lambda s: relay,
              detect_modules=lambda fresh=False: {'caddy': {'installed': caddy}},
              _conn_verify_tcp=probe_fn, _caddy_http_port=lambda s=None: 80, _caddy_apply_domain=apply,
              save_settings=lambda s: calls['saved'].append(dict(s)),
              generate_caddyfile=lambda s: calls.__setitem__('caddyfile', calls['caddyfile'] + 1),
              subprocess=types.SimpleNamespace(run=lambda *a, **k: None, PIPE=-1, STDOUT=-2),
              _sudo_wrap=lambda c: c, time=types.SimpleNamespace(sleep=lambda s: None, time=__import__('time').time),
              threading=types.SimpleNamespace(Thread=lambda target=None, daemon=None: types.SimpleNamespace(start=lambda: None)))
    ddns.save(str(tmp_path), _cfg())
    return routes, calls, st


P = '/api/connectivity/ddns/'


def test_preview_changes_nothing(tmp_path, monkeypatch):
    routes, calls, _ = _box(tmp_path, monkeypatch)
    r, code = _call(routes, P + 'adopt-preview')
    assert code == 200 and r.body['allowed'] is True and r.body['hostname'] == HOST
    assert calls['apply'] == [] and calls['saved'] == []


def test_preview_with_no_name_saved(tmp_path, monkeypatch):
    routes, calls, _ = _box(tmp_path, monkeypatch)
    ddns.delete(str(tmp_path))
    r, code = _call(routes, P + 'adopt-preview')
    assert code == 200 and r.body['allowed'] is False and calls['apply'] == []


def test_declined_by_default(tmp_path, monkeypatch):
    for body in (None, {}, {'confirm': False}, {'confirm': 'true'}, {'confirm': 1}):
        routes, calls, _ = _box(tmp_path, monkeypatch, body=body)
        r, code = _call(routes, P + 'adopt')
        assert code == 400 and r.body['success'] is False, body
        assert calls['apply'] == [] and calls['saved'] == [], body


def test_adopt_makes_the_name_the_server_name_and_keeps_the_way_back(tmp_path, monkeypatch):
    routes, calls, _ = _box(tmp_path, monkeypatch, settings={'fqdn': 'old.example.com', 'ssl_mode': 'fqdn'},
                            body={'confirm': True})
    r, code = _call(routes, P + 'adopt')
    assert code == 200 and r.body['success'] is True
    (domain, _data, extra), = calls['apply']
    assert domain == HOST
    assert extra == {'ssl_mode': 'fqdn',
                     ddns.ADOPT_KEY: {'fqdn': 'old.example.com', 'ssl_mode': 'fqdn', 'hostname': HOST}}
    assert calls['probe'] == [(PUB, 80)]
    assert any('adopt: old.example.com -> ' + HOST in e['msg'] for e in ddns.log_entries())


def test_adopt_from_ip_only_remembers_no_name(tmp_path, monkeypatch):
    routes, calls, _ = _box(tmp_path, monkeypatch, body={'confirm': True})
    _call(routes, P + 'adopt')
    assert calls['apply'][0][2][ddns.ADOPT_KEY] == {'fqdn': '', 'ssl_mode': 'self-signed', 'hostname': HOST}


@pytest.mark.parametrize('kw', [
    dict(settings={'fqdn': 'own.example.com', 'ssl_mode': 'custom'}),
    dict(caddy=False), dict(resolves='1.2.3.4'), dict(resolves=None), dict(probe='green', relay=RELAY),
    dict(settings={'fqdn': HOST, 'ssl_mode': 'fqdn'})])
def test_a_refused_step_changes_nothing(tmp_path, monkeypatch, kw):
    routes, calls, _ = _box(tmp_path, monkeypatch, body={'confirm': True, 'accept_unverified': True}, **kw)
    r, code = _call(routes, P + 'adopt')
    assert code == 409 and r.body['success'] is False and r.body['error']
    assert calls['apply'] == [] and calls['saved'] == [] and calls['caddyfile'] == 0


def test_custom_certificate_refusal_gives_the_reason(tmp_path, monkeypatch):
    routes, calls, _ = _box(tmp_path, monkeypatch, settings={'fqdn': 'own.example.com', 'ssl_mode': 'custom'},
                            body={'confirm': True})
    r, code = _call(routes, P + 'adopt')
    assert code == 409 and 'own certificate' in r.body['error'] and calls['apply'] == []


def test_direct_box_red_probe_is_unverified_not_refused_and_needs_the_tick(tmp_path, monkeypatch):
    routes, calls, _ = _box(tmp_path, monkeypatch, probe='red', body={'confirm': True})
    r, code = _call(routes, P + 'adopt')
    assert code == 409 and r.body['needs_accept'] is True and calls['apply'] == []
    routes, calls, _ = _box(tmp_path, monkeypatch, probe='red', body={'confirm': True, 'accept_unverified': True})
    r, code = _call(routes, P + 'adopt')
    assert code == 200 and len(calls['apply']) == 1


def test_accept_must_be_the_real_true(tmp_path, monkeypatch):
    routes, calls, _ = _box(tmp_path, monkeypatch, probe='red', body={'confirm': True, 'accept_unverified': 'yes'})
    r, code = _call(routes, P + 'adopt')
    assert code == 409 and calls['apply'] == []


def test_behind_a_relay_a_red_port_80_is_final_and_the_probe_goes_to_the_relay(tmp_path, monkeypatch):
    routes, calls, _ = _box(tmp_path, monkeypatch, probe='red', relay=RELAY, resolves=RELAY,
                            body={'confirm': True, 'accept_unverified': True})
    r, code = _call(routes, P + 'adopt')
    assert code == 409 and calls['apply'] == [] and calls['probe'] == [(RELAY, 80)]
    assert 'port 80' in r.body['error'].lower()


def test_behind_a_relay_with_the_name_on_the_relay_it_goes_ahead(tmp_path, monkeypatch):
    routes, calls, _ = _box(tmp_path, monkeypatch, relay=RELAY, resolves=RELAY, body={'confirm': True})
    r, code = _call(routes, P + 'adopt')
    assert code == 200 and len(calls['apply']) == 1


def test_the_page_cannot_name_another_host(tmp_path, monkeypatch):
    routes, calls, _ = _box(tmp_path, monkeypatch, body={'confirm': True, 'hostname': 'evil.example.com',
                                                         'domain': 'evil.example.com'})
    _call(routes, P + 'adopt')
    assert [c[0] for c in calls['apply']] == [HOST]


def test_rollback_puts_back_both_values_and_clears_the_note(tmp_path, monkeypatch):
    prev = {'fqdn': 'old.example.com', 'ssl_mode': 'fqdn', 'hostname': HOST}
    routes, calls, _ = _box(tmp_path, monkeypatch, body={'confirm': True},
                            settings={'fqdn': HOST, 'ssl_mode': 'fqdn', ddns.ADOPT_KEY: prev})
    r, code = _call(routes, P + 'adopt-rollback')
    assert code == 200
    (domain, _d, extra), = calls['apply']
    assert domain == 'old.example.com' and extra == {'ssl_mode': 'fqdn', ddns.ADOPT_KEY: None}


def test_rollback_to_a_box_with_no_name_goes_back_to_self_signed(tmp_path, monkeypatch):
    prev = {'fqdn': '', 'ssl_mode': 'self-signed', 'hostname': HOST}
    routes, calls, _ = _box(tmp_path, monkeypatch, body={'confirm': True},
                            settings={'fqdn': HOST, 'ssl_mode': 'fqdn', ddns.ADOPT_KEY: prev})
    r, code = _call(routes, P + 'adopt-rollback')
    assert code == 200 and calls['apply'] == []
    saved, = calls['saved']
    assert saved['fqdn'] == '' and saved['ssl_mode'] == 'self-signed' and ddns.ADOPT_KEY not in saved
    assert calls['caddyfile'] == 1


def test_rollback_needs_confirm_and_a_note(tmp_path, monkeypatch):
    routes, calls, _ = _box(tmp_path, monkeypatch, body={},
                            settings={'fqdn': HOST, 'ssl_mode': 'fqdn', ddns.ADOPT_KEY: {'fqdn': 'a.b', 'ssl_mode': 'fqdn'}})
    assert _call(routes, P + 'adopt-rollback')[1] == 400
    routes, calls, _ = _box(tmp_path, monkeypatch, body={'confirm': True}, settings={'fqdn': HOST, 'ssl_mode': 'fqdn'})
    r, code = _call(routes, P + 'adopt-rollback')
    assert code == 409 and calls['apply'] == [] and calls['saved'] == []


def test_status_tells_the_page_where_the_name_came_from_and_never_the_token(tmp_path, monkeypatch):
    prev = {'fqdn': 'old.example.com', 'ssl_mode': 'fqdn', 'hostname': HOST}
    routes, calls, _ = _box(tmp_path, monkeypatch, settings={'fqdn': HOST, 'ssl_mode': 'fqdn', ddns.ADOPT_KEY: prev})
    r, code = _call(routes, P + 'status')
    assert code == 200 and r.body['is_server_name'] is True
    assert r.body['adopted_from'] == {'fqdn': 'old.example.com', 'ssl_mode': 'fqdn'}
    assert TOKEN not in json.dumps(r.body)


def test_the_token_never_reaches_a_reply_or_the_log(tmp_path, monkeypatch):
    out = []
    for p, body in ((P + 'adopt-preview', None), (P + 'adopt', {'confirm': True})):
        routes, calls, _ = _box(tmp_path, monkeypatch, body=body)
        r, _c = _call(routes, p)
        out.append(r.body)
    assert TOKEN not in json.dumps(out) and TOKEN not in json.dumps(ddns.log_entries())


# ── Save never changes the server name ──────────────────────────────────────

def _fn_source(name):
    m = re.search(r'^def %s\(.*?(?=^@app\.route|^def |^# ──)' % re.escape(name), APP, re.S | re.M)
    assert m, name
    return m.group(0)


@pytest.mark.parametrize('fn', ['connectivity_ddns_test', 'connectivity_ddns_configure', 'connectivity_ddns_disable',
                                '_ddns_cfg_from_request', '_ddns_scheduler',
                                '_ddns_drift_alert', 'connectivity_ddns_router_steps'])
def test_no_domain_change_hides_in_the_other_ddns_code(fn):
    src = _fn_source(fn)
    for word in ('_caddy_apply_domain', 'generate_caddyfile', 'save_settings', "['fqdn']", "'ssl_mode'", 'systemctl'):
        assert word not in src, (fn, word)


def test_configure_with_a_name_never_calls_the_domain_change(tmp_path, monkeypatch):
    from test_ddns_ops2555 import IP1
    monkeypatch.setattr(ddns, 'push', lambda cfg, ip, **k: (True, 'ok'))
    routes, ns = _routes(tmp_path, json_body={'provider': 'duckdns', 'hostname': 'newname', 'token': TOKEN})

    def boom(*a, **k):
        raise AssertionError('Save changed the server name')
    ns.update(_caddy_apply_domain=boom, save_settings=boom, generate_caddyfile=boom, load_settings=boom)
    r, code = _call(routes, P + 'configure')
    assert code == 200 and r.body['success'] is True and ddns.load(str(tmp_path))['hostname'] == 'newname.duckdns.org'
    assert IP1


# ── the shared domain change ────────────────────────────────────────────────

def _helper(settings, gate=None):
    """The real _caddy_apply_domain text, run with a fake box. Returns (fn, record)."""
    m = re.search(r'^def _caddy_apply_domain\(.*?(?=^def _caddy_resync_public_urls)', APP, re.S | re.M)
    rec = {'saved': [], 'caddyfile': [], 'order': []}

    class _Rsp(dict):
        pass

    def save(s):
        rec['order'].append('save')
        rec['saved'].append(dict(s))

    def gate_fn(s, data, ssl_mode=None):
        rec['order'].append('gate')
        return gate, None
    ns = {'re': re, 'jsonify': lambda d: d, 'load_settings': lambda: dict(settings), 'save_settings': save,
          '_dns_precheck_gate': gate_fn, 'generate_caddyfile': lambda s: rec['caddyfile'].append(s.get('fqdn')),
          'detect_modules': lambda fresh=False: {}, 'time': types.SimpleNamespace(sleep=lambda s: None),
          'threading': types.SimpleNamespace(Thread=lambda target=None, daemon=None: types.SimpleNamespace(start=lambda: None)),
          'subprocess': types.SimpleNamespace(run=lambda *a, **k: None, PIPE=-1, STDOUT=-2), '_sudo_wrap': lambda c: c}
    exec(compile(m.group(0), 'app.py(domain helper)', 'exec'), ns)
    return ns['_caddy_apply_domain'], rec


def test_the_old_route_only_calls_the_helper():
    src = _fn_source('caddy_update_domain')
    assert '_caddy_apply_domain(data.get(' in src and 'save_settings' not in src


def test_helper_without_extras_is_the_old_domain_change():
    fn, rec = _helper({'fqdn': 'a.b', 'ssl_mode': 'fqdn'})
    out = fn(' NEW.Example.com ', {})
    assert out['success'] is True and out['domain'] == 'new.example.com'
    assert rec['order'] == ['gate', 'save'] and rec['saved'][0] == {'fqdn': 'new.example.com', 'ssl_mode': 'fqdn'}
    assert rec['caddyfile'] == ['new.example.com']


@pytest.mark.parametrize('bad', ['', '   ', None, 'bad name', '-x.com', 'a..b!'])
def test_helper_refuses_a_bad_domain_before_anything(bad):
    fn, rec = _helper({'fqdn': 'a.b'})
    out = fn(bad, {}, {'ssl_mode': 'fqdn'})
    assert out['success'] is False and rec['order'] == [] and rec['caddyfile'] == []


def test_a_refused_precheck_writes_nothing_even_with_extras():
    fn, rec = _helper({'fqdn': 'a.b', 'ssl_mode': 'self-signed'}, gate=('BLOCKED', 409))
    out = fn('new.example.com', {}, {'ssl_mode': 'fqdn', ddns.ADOPT_KEY: {'x': 1}})
    assert out == ('BLOCKED', 409) and rec['order'] == ['gate'] and rec['saved'] == [] and rec['caddyfile'] == []


def test_extras_go_in_the_same_save_and_none_removes():
    fn, rec = _helper({'fqdn': 'a.b', 'ssl_mode': 'self-signed', ddns.ADOPT_KEY: {'old': 1}, 'other': 5})
    fn('new.example.com', {}, {'ssl_mode': 'fqdn', ddns.ADOPT_KEY: None, 'x': 'y'})
    saved, = rec['saved']
    assert saved == {'fqdn': 'new.example.com', 'ssl_mode': 'fqdn', 'other': 5, 'x': 'y'}


def test_the_gate_runs_before_the_extras_are_applied():
    src = _fn_source('_caddy_apply_domain')
    assert src.index('_dns_precheck_gate') < src.index('extra_settings or {}') < src.index('save_settings(settings)')


# ── the page ────────────────────────────────────────────────────────────────

PAGE = (ROOT / 'templates' / 'connectivity.html').read_text(encoding='utf-8')


def test_the_page_step_is_declined_by_default_and_text_only():
    m = re.search(r'async function refreshDdnsAdopt.*?async function ddnsAdoptCall.*?\n}\n', PAGE, re.S)
    assert m
    js = m.group(0)
    assert 'window.confirm' in js and 'confirm: true' in js and "'adopt-rollback'" in js
    assert 'innerHTML' not in js and 'insertAdjacentHTML' not in js
    assert "ddnsAct('adopt" not in PAGE            # Save and Test never reach the adopt route
    save = re.search(r"async function ddnsAct\(what\).*?\n}\n", PAGE, re.S).group(0)
    assert 'adopt' not in save
