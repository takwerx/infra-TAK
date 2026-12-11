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
"""ops #1421: Wazuh stays hidden in every release until the whole module is done.

AJ, Thu Dec 10, 2026: "we are not releasing wazuh until it complete dude not releasing this
half built." Phases 1 and 2a are merged to dev, so the switch is off by default: the console does
not register the two Wazuh modules (no page, no menu entry, no deploy or other route, no home
page card, no update-pending entry, no uninstall step) and the broker refuses their two ops.
Each test below fails on the base branch, where Wazuh is always on.
"""

import importlib.util
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
HIDDEN = {'wazuh', 'wazuh_server'}


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _load('takwerx_broker_ops1421_hidden', 'broker/takwerx_broker.py')
import modules as reg  # noqa: E402  (the package under test)


@pytest.fixture
def switch(tmp_path, monkeypatch):
    """A clean registry and a switch file in a temp folder. The real .config is never read."""
    path = tmp_path / 'unreleased_modules'
    monkeypatch.delenv('INFRATAK_UNRELEASED_MODULES', raising=False)
    monkeypatch.setattr(reg, 'UNRELEASED_FILE', str(path))
    monkeypatch.setattr(B, 'UNRELEASED_FILE', str(path))
    monkeypatch.setattr(reg, 'MODULES', {})
    monkeypatch.setattr(reg, '_JOBS', {})
    monkeypatch.setattr(reg, '_LOCKS', {})
    return path


AGENT_OK = {'op': 'wazuh_agent', 'action': 'verify'}
SERVER_OK = {'op': 'wazuh_server', 'action': 'status'}


# ── the console: nothing is registered by default ────────────────────────────────

def test_the_two_wazuh_modules_are_on_the_hidden_list():
    assert set(reg.UNRELEASED) == HIDDEN


def test_by_default_load_all_leaves_both_wazuh_modules_out(switch):
    loaded = reg.load_all({})
    assert HIDDEN.isdisjoint(reg.MODULES) and HIDDEN.isdisjoint(loaded)


def test_every_other_module_is_still_registered(switch):
    reg.load_all({})
    assert {'atlas', 'clientfeed', 'emailrelay', 'meshrelay', 'simulator', 'tvr'} <= set(reg.MODULES)


def test_the_env_switch_brings_both_back(switch, monkeypatch):
    monkeypatch.setenv('INFRATAK_UNRELEASED_MODULES', ' wazuh , wazuh_server ')
    reg.load_all({})
    assert HIDDEN <= set(reg.MODULES)


def test_the_file_switch_brings_back_only_the_one_named(switch):
    switch.write_text('# dev box, phase 2b work\nwazuh_server   # the server only\n', encoding='utf-8')
    reg.load_all({})
    assert 'wazuh_server' in reg.MODULES and 'wazuh' not in reg.MODULES


def test_a_switch_that_cannot_be_read_means_hidden(switch, tmp_path, monkeypatch):
    switch.mkdir()                                   # a folder where the file should be
    assert not reg.unreleased_enabled('wazuh') and not B._unreleased_enabled('wazuh')
    monkeypatch.setattr(reg, 'UNRELEASED_FILE', str(tmp_path / 'missing'))
    assert not reg.unreleased_enabled('wazuh_server')
    switch.rmdir()
    switch.write_bytes(b'\xff\xfe\x00 not text')     # garbage is not a yes
    assert not reg.unreleased_enabled('wazuh')


def test_a_name_that_only_looks_like_wazuh_does_not_switch_it_on(switch):
    switch.write_text('wazuh-agent\nwazuh_server_extra\nWAZUH\n', encoding='utf-8')
    assert not reg.unreleased_enabled('wazuh') and not reg.unreleased_enabled('wazuh_server')


def test_a_released_module_is_never_hidden(switch):
    for name in ('atlas', 'tvr', 'meshrelay', 'anything_else'):
        assert reg.unreleased_enabled(name)


def test_a_hidden_module_adds_no_route_and_a_shown_one_does(switch, monkeypatch):
    flask = pytest.importorskip('flask')

    def urls():
        app = flask.Flask('t')
        reg.init_registry(app, {}, lambda f: f)
        return {r.rule for r in app.url_map.iter_rules()}

    reg.load_all({})
    hidden_urls = urls()
    assert not [u for u in hidden_urls if 'wazuh' in u]
    assert '/api/atlas/deploy' in hidden_urls          # a released module keeps its routes

    monkeypatch.setattr(reg, 'MODULES', {})
    monkeypatch.setenv('INFRATAK_UNRELEASED_MODULES', 'wazuh,wazuh_server')
    reg.load_all({})
    shown_urls = urls()
    assert '/api/wazuh/deploy' in shown_urls and '/api/wazuh-server/deploy' in shown_urls
    assert '/api/wazuh/uninstall' in shown_urls and '/api/wazuh-server/uninstall' in shown_urls


# ── the broker: the two ops are refused by default ───────────────────────────────

def test_the_broker_refuses_both_wazuh_ops_by_default(switch):
    for req in (AGENT_OK, SERVER_OK):
        verdict, why = B._evaluate(req)
        assert verdict == 'DENY' and 'not released' in why, (req, why)


def test_the_broker_dispatch_never_runs_a_hidden_op(switch, monkeypatch):
    ran = []
    monkeypatch.setattr(B, 'audit', lambda *a, **k: None)
    monkeypatch.setattr(B, '_do_wazuh_agent', lambda req: ran.append('agent') or {'ok': True})
    monkeypatch.setattr(B, '_do_wazuh_server', lambda req: ran.append('server') or {'ok': True})
    for req in (AGENT_OK, SERVER_OK):
        r = B._dispatch(dict(req), (0, 0, 0))
        assert r['ok'] is False and r['code'] == 'DENIED'
    assert ran == []


def test_the_broker_allows_each_op_when_its_own_name_is_switched_on(switch):
    switch.write_text('wazuh\n', encoding='utf-8')
    assert B._evaluate(AGENT_OK)[0] == 'ALLOW'
    assert B._evaluate(SERVER_OK)[0] == 'DENY'      # the server is a separate switch
    switch.write_text('wazuh\nwazuh_server\n', encoding='utf-8')
    assert B._evaluate(SERVER_OK)[0] == 'ALLOW'


def test_the_broker_still_checks_the_request_when_the_switch_is_on(switch, monkeypatch):
    monkeypatch.setenv('INFRATAK_UNRELEASED_MODULES', 'wazuh,wazuh_server')
    assert B._evaluate({'op': 'wazuh_agent', 'action': 'configure', 'server': 'x y'})[0] == 'DENY'
    assert B._evaluate({'op': 'wazuh_server', 'action': 'exec'})[0] == 'DENY'


def test_other_broker_ops_are_untouched(switch):
    verdict, why = B._evaluate({'op': 'no_such_op'})
    assert verdict == 'DENY' and why.startswith('unknown op')
    assert 'not released' not in B._evaluate({'op': 'access_harden', 'action': 'status'})[1]
    assert 'not released' not in B._evaluate({'op': 'caddy_reload'})[1]


# ── the two switches read the same thing ─────────────────────────────────────────

def test_the_console_and_the_broker_agree(switch, monkeypatch):
    for text in ('', 'wazuh\n', 'wazuh_server\n', '# wazuh\n', 'wazuh # x\nwazuh_server\n'):
        switch.write_text(text, encoding='utf-8')
        for name in HIDDEN:
            assert reg.unreleased_enabled(name) == B._unreleased_enabled(name), (text, name)
    monkeypatch.setenv('INFRATAK_UNRELEASED_MODULES', 'wazuh')
    assert reg.unreleased_enabled('wazuh') and B._unreleased_enabled('wazuh')
    assert reg.unreleased_enabled('wazuh_server') == B._unreleased_enabled('wazuh_server')
