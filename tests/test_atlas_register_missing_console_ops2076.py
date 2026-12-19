# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Michael Leckliter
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
"""ATLAS Update registers a console that Authentik has never heard of (ops #2076).

⚠️ **Found on a box test (Ubuntu 24.04, ops #2007).** Order on the box: Caddy,
ATLAS (no Authentik yet), Authentik, then an ATLAS Update. The console answered
HTTP 404 after Authentik sign-in until Deploy was pressed again. Deploy's last
step is the only thing that made the Authentik application and provider, and
Authentik's own install does not go back to ATLAS.

The real chain runs here (`_reconcile_access` → `_reconcile_provider_host` →
`_register_missing_console` → `ensure_authentik_app`) against a fake Authentik
that remembers what was made. The steps that have tests of their own (the admin
group, the roster, the MFA sweep, the access policy) are stubbed.
"""

import json
import pathlib
import sys
import time as _real_time
import types
import urllib.error

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import modules.atlas as atlas  # noqa: E402
from modules import atlas_instances as ai  # noqa: E402

PLAIN = ai.make(None, ai.MODE_FIXED, 100, 8760)
YFD = ai.make('yfd', ai.MODE_DYNAMIC, 50, 8761)


class _Response:
    def __init__(self, payload):
        self._payload = json.dumps(payload).encode()

    def read(self):
        return self._payload


class FakeAuthentik:
    """Flows, proxy providers and applications, with every write remembered."""

    def __init__(self, providers=None, down=False, refuse_create=False):
        self.providers = list(providers or [])
        self.applications = []
        self.down = down
        self.refuse_create = refuse_create
        self.created = []

    def open(self, req, timeout=None):
        if self.down:
            raise OSError('connection refused')
        url = req.full_url
        method = getattr(req, 'method', None) or 'GET'
        body = json.loads(req.data.decode()) if getattr(req, 'data', None) else None
        if 'flows/instances/?designation=authorization' in url:
            return _Response({'results': [{'pk': 'flow-auth',
                                           'slug': 'default-implicit-consent'}]})
        if 'flows/instances/?designation=invalidation' in url:
            return _Response({'results': [{'pk': 'flow-inv',
                                           'slug': 'default-invalidation-flow'}]})
        if 'providers/proxy/?search=' in url:
            return _Response({'results': list(self.providers)})
        if method == 'POST' and url.endswith('/providers/proxy/'):
            if self.refuse_create:
                raise urllib.error.HTTPError(url, 500, 'boom', {}, None)
            pk = len(self.providers) + 100
            self.providers.append(dict(body, pk=pk))
            self.created.append(('provider', body))
            return _Response({'pk': pk})
        if method == 'POST' and url.endswith('/core/applications/'):
            self.applications.append(body)
            self.created.append(('application', body))
            return _Response({})
        raise AssertionError('unexpected Authentik call: %s %s' % (method, url))


class Console:
    """The console's side of ctx, remembering the vhost writes."""

    def __init__(self, token='tok'):
        self.token = token
        self.vhost_written = 0
        self.reloaded = 0
        self.outpost = []

    def ctx(self):
        return {
            'load_settings': lambda: {'fqdn': 'example.com'},
            '_get_authentik_env_value':
                lambda _s, key: self.token if key == 'AUTHENTIK_TOKEN' else None,
            '_get_authentik_api_url': lambda _s: 'http://ak',
            '_get_service_domain': lambda _s, _key: 'atlas.example.com',
            '_outpost_add_providers_safe':
                lambda _u, _h, pks, plog=None: self.outpost.append(list(pks)),
            'generate_caddyfile': lambda _s: self._written(),
            '_caddy_reload': lambda *_a: self._reloaded(),
        }

    def _written(self):
        self.vhost_written += 1

    def _reloaded(self):
        self.reloaded += 1
        return True


@pytest.fixture
def box(monkeypatch):
    """Everything an update's Authentik pass reads, with the unrelated steps stubbed."""
    import urllib.request

    state = {}

    def install(fake, console=None):
        state['fake'] = fake
        state['console'] = console or Console()
        monkeypatch.setattr(urllib.request, 'urlopen', fake.open)
        return fake, state['console']

    def identity(_ctx, inst, _settings):
        host = ai.agency_host('atlas.example.com', (inst or {}).get('slug'))
        return {'host': host, 'console_url': 'https://' + host}

    monkeypatch.setattr(atlas, 'deployment_identity', identity)
    # Each of these has its own tests; this file is about the registration.
    for name in ('refresh_global_admins', '_verify_access_control',
                 '_reconcile_agency_group', '_reconcile_roster', '_reassert_mfa',
                 '_record_agency_group_state', '_record_access_state'):
        monkeypatch.setattr(atlas, name, lambda *a, **k: None)
    monkeypatch.setattr(atlas, 'agency_admin_group_outcome', lambda *a, **k: {})
    monkeypatch.setattr(atlas, '_restrict_to_admins', lambda *a, **k: {})
    # The code under test gets its own time stand-in: a patch of time.sleep on
    # the shared module is seen by every thread in the pytest process (ops #1446).
    monkeypatch.setattr(atlas, 'time', types.SimpleNamespace(
        sleep=lambda _s: None, time=_real_time.time))
    return install


def provider(name, host, pk=7):
    return {'pk': pk, 'name': name, 'external_host': host, 'mode': 'forward_single'}


def run_update_pass(console, inst, log):
    atlas._reconcile_access(console.ctx(), inst, log.append)


def test_an_update_makes_the_provider_and_application_authentik_never_had(box):
    """The box that reported it: Authentik came after ATLAS, nothing registered."""
    fake, console = box(FakeAuthentik())
    log = []

    run_update_pass(console, PLAIN, log)

    kinds = [k for k, _ in fake.created]
    assert kinds == ['provider', 'application'], log
    made = dict(fake.created)
    assert made['provider']['name'] == 'ATLAS MDM Proxy'
    assert made['provider']['external_host'] == 'https://atlas.example.com'
    assert made['provider']['mode'] == 'forward_single'
    assert made['application']['provider'] == fake.providers[0]['pk']
    # The outpost is told, or the provider exists and still answers 404.
    assert console.outpost == [[fake.providers[0]['pk']]]
    assert any('registered' in line for line in log), log
    assert not any('Deploy' in line for line in log), log


def test_the_vhost_is_written_and_reloaded_after_the_registration(box):
    fake, console = box(FakeAuthentik())

    run_update_pass(console, PLAIN, [])

    assert console.vhost_written == 1
    assert console.reloaded == 1


def test_an_agency_console_is_registered_at_the_agency_host(box):
    fake, console = box(FakeAuthentik([provider('ATLAS MDM Proxy',
                                                'https://atlas.example.com')]))
    log = []

    run_update_pass(console, YFD, log)

    created = [b for k, b in fake.created if k == 'provider']
    assert len(created) == 1, log
    assert created[0]['name'] == 'ATLAS MDM Proxy (yfd)'
    assert created[0]['external_host'] == 'https://atlas.yfd.example.com'


def test_a_provider_that_is_there_is_left_alone(box):
    """Nothing is made and the vhost is not touched on the ordinary update."""
    fake, console = box(FakeAuthentik([provider('ATLAS MDM Proxy',
                                                'https://atlas.example.com')]))
    log = []

    run_update_pass(console, PLAIN, log)

    assert fake.created == []
    assert console.vhost_written == 0 and console.reloaded == 0
    assert console.outpost == []


def test_no_authentik_token_makes_nothing_and_does_not_raise(box):
    """A box with no Authentik at all (the usual one) is not touched."""
    fake, console = box(FakeAuthentik(), Console(token=None))
    log = []

    run_update_pass(console, PLAIN, log)

    assert fake.created == []
    assert console.vhost_written == 0 and console.reloaded == 0


def test_an_unreachable_authentik_makes_nothing_and_does_not_raise(box):
    """Authentik still starting is `failed`, not `missing`: nothing is registered
    on a guess."""
    fake, console = box(FakeAuthentik(down=True))
    log = []

    run_update_pass(console, PLAIN, log)

    assert fake.created == []
    assert console.vhost_written == 0 and console.reloaded == 0


def test_no_host_makes_nothing(box, monkeypatch):
    """A box with no domain resolved has nothing to register (ops #2074's shape)."""
    fake, console = box(FakeAuthentik())
    monkeypatch.setattr(atlas, 'deployment_identity',
                        lambda *_a: {'host': '', 'console_url': ''})

    assert atlas._register_missing_console(console.ctx(), PLAIN, lambda _m: None) is False
    assert fake.created == []


def test_a_registration_that_fails_says_so_and_does_not_fail_the_update(box):
    fake, console = box(FakeAuthentik(refuse_create=True))
    log = []

    run_update_pass(console, PLAIN, log)

    assert fake.applications == []
    assert any('could not be registered' in line for line in log), log


def test_registering_twice_makes_it_once(box):
    """A second Update press finds the provider and changes nothing."""
    fake, console = box(FakeAuthentik())

    run_update_pass(console, PLAIN, [])
    run_update_pass(console, PLAIN, [])

    assert [k for k, _ in fake.created] == ['provider', 'application']
    assert console.vhost_written == 1


def test_an_update_with_nothing_to_install_reaches_it(box, monkeypatch):
    """⚠️ The press that matters is often "already on the newest release", which
    returns before the rebuild. It still goes through `_reconcile_access`."""
    import inspect
    src = inspect.getsource(atlas._run_update)
    already_newest = src.split("nothing to install')", 1)[1].split('return', 1)[0]
    assert '_reconcile_access(ctx, inst, plog)' in already_newest
