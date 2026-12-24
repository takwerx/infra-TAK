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
"""ATLAS <-> EUD Remote Assist link (GH #1025, ops #2036).

With both installed, infra-TAK makes one secret per ATLAS deployment and writes it to both
sides (Remote Assist `ATLAS_TENANTS`, ATLAS `TAKMDM_REMOTE_ASSIST_URL` / `_SECRET`).
Removing either takes out what we wrote. These tests run the real `modules/atlas.py` writers
and the real converge function from app.py against files in a temp folder; only docker, the
settings store and the module registry are faked.

One test per risk in the Impact forecast: a Remote Assist Update that used to erase the
secret, a hand-added secret, an operator's own tenant, an older ATLAS or Remote Assist, no
domain, one module only, agency deployments, a failed start, docker down.
"""
import json
import os
import pathlib
import re
import sys
import threading
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / 'tests'))
APP = (REPO / 'app.py').read_text(encoding='utf-8')

import modules.atlas as atlas  # noqa: E402
from modules import atlas_instances as ai  # noqa: E402
from modules import atlas_remote_assist as ara  # noqa: E402

KEYS_IN_COMPOSE = ('      TAKMDM_REMOTE_ASSIST_URL: ${TAKMDM_REMOTE_ASSIST_URL:-}\n'
                   '      TAKMDM_REMOTE_ASSIST_SECRET: ${TAKMDM_REMOTE_ASSIST_SECRET:-}\n')
S40 = 'h' * 40


def _fn(name):
    m = re.search(r'^def %s\(.*?(?=^\S)' % re.escape(name), APP, re.S | re.M)
    assert m, f'{name} not found in app.py'
    return m.group(0)


# --------------------------------------------------------------------------- pure helpers
def test_tenant_id_plain_and_agency():
    assert ara.tenant_id({'slug': ''}) == 'atlas'
    assert ara.tenant_id({}) == 'atlas'
    assert ara.tenant_id({'slug': 'corona'}) == 'atlas-corona'


def test_valid_secret_rules():
    assert ara.valid_secret('a' * 32)
    assert not ara.valid_secret('a' * 31)
    for bad in ('a' * 31 + '"', 'a' * 31 + '$', 'a' * 31 + ' ', 'a' * 31 + '#', 'a' * 31 + '\\', None, 5):
        assert not ara.valid_secret(bad)
    assert len(ara.make_secret()) == 64 and ara.valid_secret(ara.make_secret())
    assert ara.make_secret() != ara.make_secret()


@pytest.mark.parametrize('host,ok', [
    ('remote.example.com', True), ('remote.example.com:8443', True),
    ('10.0.0.5', False), ('10.0.0.5:8443', False), ('', False), (None, False),
    ('localhost', False), ('[::1]', False), ('fe80::1', False),
    # security review: nothing that could break out of an unquoted .env value
    ('a.example.com\nEVIL=1', False), ('a.example.com EVIL=1', False), ('a.example.com#x', False),
    ('a.example.com"', False), ('$(id).example.com', False), ('a.example.com:99999999', False)])
def test_usable_host(host, ok):
    assert ara.usable_host(host) is ok


def test_parse_and_render_tenants():
    assert ara.parse_tenants('') == ([], True)
    assert ara.parse_tenants('[{"id":"a","secret":"x"}]') == ([{'id': 'a', 'secret': 'x'}], True)
    assert ara.parse_tenants('not json')[1] is False
    assert ara.parse_tenants('{"id":"a"}')[1] is False
    assert ara.parse_tenants('["a"]')[1] is False
    assert ara.render_tenants([]) == ''
    assert ara.render_tenants([{'id': 'a', 'secret': 'x'}]) == '[{"id":"a","secret":"x"}]'


def test_merge_keeps_the_operators_tenants_and_drops_ours_that_are_gone():
    existing = [{'id': 'mine', 'secret': 'm' * 40}, {'id': 'atlas', 'secret': 'old'},
                {'id': 'atlas-gone', 'secret': 'g' * 40}]
    out = ara.merge_tenants(existing, {'atlas': 'new', 'atlas-b': 'bb'}, {'atlas', 'atlas-gone'})
    assert out == [{'id': 'mine', 'secret': 'm' * 40}, {'id': 'atlas', 'secret': 'new'},
                   {'id': 'atlas-b', 'secret': 'bb'}]


def test_merge_with_nothing_wanted_removes_only_ours():
    existing = [{'id': 'mine', 'secret': 'm' * 40}, {'id': 'atlas', 'secret': 'x' * 40}]
    assert ara.merge_tenants(existing, {}, {'atlas'}) == [{'id': 'mine', 'secret': 'm' * 40}]


def test_pick_secret_order_never_makes_a_new_one_when_one_is_in_use():
    a, b, c = 'a' * 40, 'b' * 40, 'c' * 40
    assert ara.pick_secret('atlas', {'atlas': a}, [{'id': 'atlas', 'secret': b}], c) == a
    assert ara.pick_secret('atlas', {}, [{'id': 'atlas', 'secret': b}], c) == b
    assert ara.pick_secret('atlas', {}, [{'id': 'other', 'secret': b}], c) == c
    assert ara.pick_secret('atlas', {}, [], 'short') not in ('short',)
    # a hand-added secret that is unsafe to write is not adopted
    assert ara.pick_secret('atlas', {}, [{'id': 'atlas', 'secret': 'x' * 40 + '"'}], '') != 'x' * 40 + '"'


def test_env_set_replaces_every_duplicate_and_appends_when_missing():
    body = 'A=1\nK=old\nB=2\nK=old2\n'
    assert ara.env_set(body, 'K', 'v') == 'A=1\nK=v\nB=2\n'
    assert ara.env_set('A=1\n', 'K', 'v') == 'A=1\nK=v\n'
    assert ara.env_get('A=1\nK="q"\nK=z\n', 'K') == 'z'


# --------------------------------------------------------------------------- a box
class Box:
    """Remote Assist + ATLAS in a temp folder. Real code, fake docker."""

    def __init__(self, tmp, monkeypatch, *, ra=True, ra_supports=True, atlas_slugs=('',),
                 atlas_supports=True, domain='remote.example.com', ra_env='', docker_ok=True,
                 ra_up_ok=True, atlas_up_ok=True):
        self.tmp = pathlib.Path(tmp)
        self.settings = {'fqdn': 'example.com', 'remote_assist_enabled': ra, 'ra_domain': domain}
        self.runs = []                      # every compose command, in order
        self.log = []
        self.atlas_up_ok = atlas_up_ok
        self.ra_up_ok = ra_up_ok
        self.docker_ok = docker_ok
        self.ra_dir = self.tmp / 'eud-remote-assist'
        self.instances = []
        if ra:
            self.ra_dir.mkdir()
            (self.ra_dir / '.env').write_text('POSTGRES_USER=cfd\n' + ra_env)
            (self.ra_dir / 'docker-compose.yml').write_text(
                'services:\n  server:\n    environment:\n'
                + ('      ATLAS_TENANTS: ${ATLAS_TENANTS:-}\n' if ra_supports else ''))
        for slug in atlas_slugs:
            self.add_atlas(slug, atlas_supports)

        host = self
        monkeypatch.setattr(atlas, 'load_instances', lambda ctx: list(host.instances))
        monkeypatch.setattr(atlas, 'instance_paths', lambda ctx=None, inst=None: dict(
            ai.derive(inst), dir=str(host.tmp / ((inst or {}).get('slug') or 'default'))))
        monkeypatch.setattr(atlas, '_run_root', lambda argv, **k: (
            (0, '\n'.join(ai.derive(i)['compose_project'] for i in host.instances))
            if host.docker_ok else (1, '')))
        monkeypatch.setattr(atlas, '_repair_env_ownership', lambda *a, **k: None)
        monkeypatch.setattr(atlas, '_compose', self._atlas_compose)

        sp = types.SimpleNamespace(run=self._ra_run)
        def open_secret_w(path):
            return _SecretFile(path)
        self.ns = {
            'os': os, 'threading': threading, 'subprocess': sp, '_ara': ara,
            'load_settings': lambda: json.loads(json.dumps(host.settings)),
            'save_settings': lambda s: (host.settings.clear(), host.settings.update(s)),
            'REMOTE_ASSIST_INSTALL_DIR': str(self.ra_dir),
            '_open_secret_w': open_secret_w,
            '_get_service_domain': lambda s, name: s.get('ra_domain'),
            '_pub_hostport': lambda d: d,
            'mod_registry': types.SimpleNamespace(
                MODULES={'atlas': {
                    'built_instances': atlas.built_instances,
                    'remote_assist_link_state': atlas.remote_assist_link_state,
                    'set_remote_assist_link': atlas.set_remote_assist_link,
                    'clear_remote_assist_link': atlas.clear_remote_assist_link}},
                get_ctx=lambda: {}),
        }
        for name in ('_remote_assist_compose_files', '_remote_assist_compose_cmd',
                     '_remote_assist_env_value', '_remote_assist_write_env'):
            exec(compile(_fn(name), 'app.py', 'exec'), self.ns)
        start = APP.index('_atlas_ra_link_lock = threading.Lock()')
        end = APP.index('# ops #138: Postgres reads POSTGRES_PASSWORD once')
        exec(compile(APP[start:end], 'app.py', 'exec'), self.ns)

    def add_atlas(self, slug, supports=True):
        inst = ai.make(slug, 'fixed', 10, 8000 + len(self.instances))
        self.instances.append(inst)
        d = self.tmp / (slug or 'default')
        d.mkdir()
        (d / '.env').write_text('TAKMDM_DB_PASSWORD=pw\nTAKMDM_ADMIN_GROUP=\n')
        (d / 'docker-compose.yml').write_text(
            'services:\n  api:\n    environment:\n      TAKMDM_ADMIN_GROUP: x\n'
            + (KEYS_IN_COMPOSE if supports else ''))
        return inst

    def atlas_env(self, slug=''):
        return (self.tmp / (slug or 'default') / '.env').read_text()

    def ra_env_text(self):
        return (self.ra_dir / '.env').read_text()

    def tenants(self):
        return ara.parse_tenants(ara.env_get(self.ra_env_text(), 'ATLAS_TENANTS'))[0]

    def converge(self):
        return self.ns['_atlas_remote_assist_converge'](self.log.append)

    # fakes
    def _ra_run(self, argv, **kw):
        self.runs.append(('ra', ' '.join(argv[4:])))
        ok = self.ra_up_ok or 'up' not in argv
        return types.SimpleNamespace(returncode=0 if ok else 1, stdout='', stderr='boom' if not ok else '')

    def _atlas_compose(self, ctx, action, timeout=180, inst=None):
        self.runs.append(('atlas:' + ((inst or {}).get('slug') or 'plain'), action))
        return types.SimpleNamespace(returncode=0 if self.atlas_up_ok else 1, stdout='', stderr='nope')


class _SecretFile:
    def __init__(self, path):
        self.path, self.parts = path, []

    def __enter__(self):
        return self

    def write(self, text):
        self.parts.append(text)

    def __exit__(self, et, *a):
        if et is None:
            pathlib.Path(self.path).write_text(''.join(self.parts))
        return False


@pytest.fixture
def box(tmp_path, monkeypatch):
    return lambda **kw: Box(tmp_path, monkeypatch, **kw)


# --------------------------------------------------------------------------- fresh install
def test_both_installed_writes_both_sides_with_one_secret(box):
    b = box()
    assert b.converge() == 'linked'
    [t] = b.tenants()
    assert t['id'] == 'atlas' and len(t['secret']) >= 32
    env = b.atlas_env()
    assert ara.env_get(env, 'TAKMDM_REMOTE_ASSIST_URL') == 'https://remote.example.com'
    assert ara.env_get(env, 'TAKMDM_REMOTE_ASSIST_SECRET') == t['secret']
    assert b.settings['atlas_remote_assist_secrets'] == {'atlas': t['secret']}
    # Remote Assist: server recreated, then nginx restarted. ATLAS: recreated.
    assert b.runs == [('ra', 'up -d server'), ('ra', 'restart nginx'), ('atlas:plain', 'up -d api')]
    assert oct((b.ra_dir / '.env').stat().st_mode & 0o777) in ('0o600', '0o644')  # fake writer keeps the mode


def test_second_run_changes_nothing_and_restarts_nothing(box):
    b = box()
    b.converge()
    secret = b.tenants()[0]['secret']
    b.runs.clear()
    assert b.converge() == 'unchanged'
    assert b.runs == []
    assert b.tenants()[0]['secret'] == secret


# --------------------------------------------------------------------------- Update (the reported loss)
def test_remote_assist_update_rewrite_keeps_the_tenants(box):
    """Proof test: _remote_assist_write_env rewrote .env from a fixed list and erased
    ATLAS_TENANTS at every Update. Red on dev before this change, green with it."""
    b = box()
    b.converge()
    before = b.tenants()
    assert before
    # the writer needs a few names from app.py
    b.ns.update({'_get_service_domain': lambda s, n: 'remote.example.com' if n == 'remote_assist' else 'auth.example.com',
                 '_pub_hostport': lambda d: d, 'REMOTE_ASSIST_OIDC_SLUG': 'eud', 'REMOTE_ASSIST_PORT': 8767,
                 'REMOTE_ASSIST_DEVICE_PORT': 8448})
    b.ns['_remote_assist_write_env'](str(b.ra_dir), {}, 'client', 'pgpw')
    text = b.ra_env_text()
    assert 'OIDC_CLIENT_ID=client' in text and 'POSTGRES_PASSWORD=pgpw' in text   # it did rewrite
    assert b.tenants() == before


def test_update_without_any_tenants_adds_no_line(box):
    b = box(atlas_slugs=())
    b.ns.update({'_get_service_domain': lambda s, n: 'x.example.com', '_pub_hostport': lambda d: d,
                 'REMOTE_ASSIST_OIDC_SLUG': 'eud', 'REMOTE_ASSIST_PORT': 8767, 'REMOTE_ASSIST_DEVICE_PORT': 8448})
    b.ns['_remote_assist_write_env'](str(b.ra_dir), {}, 'c', 'p')
    assert 'ATLAS_TENANTS' not in b.ra_env_text()


# --------------------------------------------------------------------------- operator's own settings
def test_hand_added_secret_is_adopted_not_replaced(box):
    mine = 'm' * 40
    b = box(ra_env='ATLAS_TENANTS=[{"id":"atlas","secret":"%s"}]\n' % mine)
    b.converge()
    assert b.tenants() == [{'id': 'atlas', 'secret': mine}]
    assert ara.env_get(b.atlas_env(), 'TAKMDM_REMOTE_ASSIST_SECRET') == mine
    assert b.settings['atlas_remote_assist_secrets'] == {'atlas': mine}


def test_hand_added_atlas_side_secret_is_adopted(box):
    mine = 'z' * 40
    b = box()
    (b.tmp / 'default' / '.env').write_text('TAKMDM_REMOTE_ASSIST_SECRET=%s\n' % mine)
    b.converge()
    assert b.tenants() == [{'id': 'atlas', 'secret': mine}]


def test_operators_other_tenant_survives_link_and_unlink(box):
    other = {'id': 'other', 'secret': 'o' * 40}
    b = box(ra_env='ATLAS_TENANTS=%s\n' % ara.render_tenants([other]))
    b.converge()
    assert other in b.tenants() and any(t['id'] == 'atlas' for t in b.tenants())
    b.instances.clear()                       # ATLAS removed
    b.converge()
    assert b.tenants() == [other]


def test_unparsable_tenants_line_is_left_alone(box):
    b = box(ra_env='ATLAS_TENANTS=this is not json\n')
    before = b.ra_env_text()
    b.converge()
    assert b.ra_env_text() == before
    assert 'TAKMDM_REMOTE_ASSIST' not in b.atlas_env()
    assert any('not a JSON list' in l for l in b.log)


# --------------------------------------------------------------------------- old versions
def test_older_atlas_is_not_given_the_keys_and_remote_assist_gets_no_tenant(box):
    b = box(atlas_supports=False)
    b.converge()
    assert 'TAKMDM_REMOTE_ASSIST' not in b.atlas_env()
    assert b.tenants() == []
    assert 'atlas_remote_assist_secrets' not in b.settings
    assert b.runs == []
    assert any('older than 2.34.0' in l for l in b.log)


def test_older_remote_assist_is_left_alone(box):
    b = box(ra_supports=False)
    assert b.converge().startswith('skipped')
    assert 'TAKMDM_REMOTE_ASSIST' not in b.atlas_env()
    assert 'ATLAS_TENANTS' not in b.ra_env_text()
    assert b.runs == []


def test_atlas_rolled_back_keeps_the_tenant_and_the_secret(box):
    b = box()
    b.converge()
    secret = b.tenants()[0]['secret']
    (b.tmp / 'default' / 'docker-compose.yml').write_text('services:\n  api:\n    environment:\n      TAKMDM_ADMIN_GROUP: x\n')
    b.runs.clear()
    b.converge()
    assert b.tenants() == [{'id': 'atlas', 'secret': secret}]
    assert b.settings['atlas_remote_assist_secrets'] == {'atlas': secret}
    assert b.runs == []


# --------------------------------------------------------------------------- box setups
def test_no_domain_leaves_the_link_off(box):
    b = box(domain='10.1.2.3')
    assert b.converge() == 'skipped: no domain'
    assert 'TAKMDM_REMOTE_ASSIST' not in b.atlas_env()
    assert 'ATLAS_TENANTS' not in b.ra_env_text()
    assert any('domain' in l for l in b.log)


def test_only_atlas_installed_makes_no_secret_and_writes_nothing(box):
    b = box(ra=False)
    assert b.converge() == 'unchanged'
    assert 'TAKMDM_REMOTE_ASSIST' not in b.atlas_env()
    assert 'atlas_remote_assist_secrets' not in b.settings
    assert b.runs == []


def test_only_remote_assist_installed_makes_no_secret_and_writes_nothing(box):
    b = box(atlas_slugs=())
    before = b.ra_env_text()
    assert b.converge() == 'unchanged'
    assert b.ra_env_text() == before
    assert 'atlas_remote_assist_secrets' not in b.settings
    assert b.runs == []


def test_two_deployments_each_get_their_own_tenant_and_secret(box):
    b = box(atlas_slugs=('', 'corona'))
    b.converge()
    ids = {t['id']: t['secret'] for t in b.tenants()}
    assert set(ids) == {'atlas', 'atlas-corona'} and ids['atlas'] != ids['atlas-corona']
    assert ara.env_get(b.atlas_env(), 'TAKMDM_REMOTE_ASSIST_SECRET') == ids['atlas']
    assert ara.env_get(b.atlas_env('corona'), 'TAKMDM_REMOTE_ASSIST_SECRET') == ids['atlas-corona']


def test_agency_removed_takes_only_its_tenant(box):
    b = box(atlas_slugs=('', 'corona'))
    b.converge()
    keep = {t['id']: t for t in b.tenants()}['atlas']
    b.instances = [i for i in b.instances if i.get('slug') != 'corona']
    b.converge()
    assert b.tenants() == [keep]
    assert set(b.settings['atlas_remote_assist_secrets']) == {'atlas'}


# --------------------------------------------------------------------------- uninstall
def test_atlas_removed_clears_remote_assist_and_the_record(box):
    b = box()
    b.converge()
    b.instances.clear()
    assert b.converge() == 'unlinked'
    assert 'ATLAS_TENANTS=' in b.ra_env_text() and b.tenants() == []
    assert 'atlas_remote_assist_secrets' not in b.settings
    assert b.runs[-2:] == [('ra', 'up -d server'), ('ra', 'restart nginx')]


def test_atlas_uninstall_button_takes_the_tenant_out_of_remote_assist(box, monkeypatch):
    """The real `atlas.uninstall` (the Atlas Uninstall button), not a hand-emptied list.
    It clears every `atlas_*` setting, and the link record is named `atlas_remote_assist_secrets`.
    Cleared before the link run, it left Remote Assist with tenant `atlas` and its secret for
    good (found on a Rocky 9 box, ops #2036)."""
    b = box()
    b.converge()
    assert b.tenants() and b.settings['atlas_remote_assist_secrets']
    b.settings['atlas_enabled'] = True
    b.settings['atlas_db_password'] = 'x' * 20
    b.settings['fqdn'] = 'example.com'

    def fake_remove(ctx, inst):
        # Same settings step as the real `remove_instance`: clear the keys this deployment owns.
        # (A fake that skipped it hid the plain deployment taking the link record, Rocky 9 box.)
        s = ctx['load_settings']()
        for key in ai.owned_settings_keys(inst, list(s), b.instances):
            s.pop(key, None)
        ctx['save_settings'](s)
        b.instances.remove(inst)
        return ['removed ' + (inst.get('slug') or 'plain')], []
    monkeypatch.setattr(atlas, 'remove_instance', fake_remove)
    monkeypatch.setattr(atlas, 'atlas_root', lambda ctx=None: str(b.tmp / 'no-such-atlas-root'))
    ctx = {'load_settings': b.ns['load_settings'], 'save_settings': b.ns['save_settings'],
           '_fw_remove': lambda *a, **k: None, 'generate_caddyfile': lambda s: None,
           '_caddy_reload': lambda *a, **k: None,
           'remote_assist_converge': b.ns['_atlas_remote_assist_converge']}
    res = atlas.uninstall(ctx, None, {})
    assert res['success'] is True
    assert b.tenants() == []                                   # the tenant and its secret are gone
    assert 'atlas_remote_assist_secrets' not in b.settings     # and the record with them
    assert 'atlas_db_password' not in b.settings               # the rest was still cleared
    assert b.settings['atlas_enabled'] is False


def test_link_record_is_a_box_setting_no_deployment_teardown_takes():
    """Removing the plain deployment (inside Uninstall, or alone while agencies stay) must keep the
    link record: it is how the link run finds the tenants to take out. The plain deployment's
    `atlas_` prefix matched it (found on a Rocky 9 box, ops #2036)."""
    assert ara.SECRETS_KEY in ai.BOX_SETTINGS_KEYS
    keys = [ara.SECRETS_KEY, 'atlas_db_password', 'atlas_commit_sha', 'atlas_corona_db_password']
    plain = ai.owned_settings_keys(None, keys, [{'slug': 'corona'}])
    assert ara.SECRETS_KEY not in plain and 'atlas_db_password' in plain
    assert ara.SECRETS_KEY not in ai.owned_settings_keys({'slug': 'corona'}, keys, [{'slug': 'corona'}])


def test_remote_assist_removed_clears_atlas(box):
    b = box()
    b.converge()
    b.settings['remote_assist_enabled'] = False
    (b.ra_dir / '.env').unlink()
    b.runs.clear()
    assert b.converge() == 'unlinked'
    env = b.atlas_env()
    assert ara.env_get(env, 'TAKMDM_REMOTE_ASSIST_URL') == '' and ara.env_get(env, 'TAKMDM_REMOTE_ASSIST_SECRET') == ''
    assert b.runs == [('atlas:plain', 'up -d api')]
    assert 'atlas_remote_assist_secrets' not in b.settings


def test_remote_assist_removed_leaves_a_secret_that_is_not_ours(box):
    b = box(ra=False)
    (b.tmp / 'default' / '.env').write_text('TAKMDM_REMOTE_ASSIST_URL=https://elsewhere.example\n'
                                            'TAKMDM_REMOTE_ASSIST_SECRET=%s\n' % S40)
    before = b.atlas_env()
    b.converge()
    assert b.atlas_env() == before and b.runs == []


# --------------------------------------------------------------------------- failures
def test_remote_assist_fails_to_start_the_old_file_comes_back(box):
    b = box(ra_up_ok=False)
    before = b.ra_env_text()
    assert b.converge().startswith('skipped')
    assert b.ra_env_text() == before
    assert 'TAKMDM_REMOTE_ASSIST' not in b.atlas_env()      # ATLAS is not linked to a tenant that is not there
    assert any('did not start' in l for l in b.log)


def test_atlas_fails_to_start_its_env_goes_back(box):
    b = box(atlas_up_ok=False)
    before = b.atlas_env()
    b.converge()
    assert b.atlas_env() == before
    assert any('could not write the link' in l for l in b.log)


def test_docker_down_is_not_a_removed_atlas(box):
    """built_instances raises when docker does not answer, so a console that starts before
    docker does not read an empty list as 'ATLAS is gone' and strip the link."""
    b = box()
    b.converge()
    link = b.ra_env_text()
    record = dict(b.settings['atlas_remote_assist_secrets'])
    b.docker_ok = False
    assert b.converge().startswith('skipped')
    assert b.ra_env_text() == link
    assert b.settings['atlas_remote_assist_secrets'] == record


def test_atlas_module_missing_changes_nothing(box):
    b = box()
    b.converge()
    link = b.ra_env_text()
    b.ns['mod_registry'].MODULES.clear()
    assert b.converge().startswith('skipped')
    assert b.ra_env_text() == link


# --------------------------------------------------------------------------- wiring (source checks)
def test_wiring_is_in_place():
    atlas_src = (REPO / 'modules' / 'atlas.py').read_text(encoding='utf-8')
    for needle in ("'remote_assist_converge': _atlas_remote_assist_converge",):
        assert needle in APP
    # Remote Assist deploy, update, uninstall and console start all run it
    assert APP.count('_atlas_remote_assist_converge(') >= 5
    # ATLAS deploy, update, remove and uninstall tell the console
    assert atlas_src.count('_notify_remote_assist(') >= 5      # 4 calls + the definition
    for key in ('built_instances', 'remote_assist_link_state', 'set_remote_assist_link',
                'clear_remote_assist_link'):
        assert "'%s': %s" % (key, key) in atlas_src


def test_atlas_env_keys_are_not_in_the_template_so_deploy_never_writes_them_blank():
    """`.env` for a new deployment comes from _ENV_TEMPLATE: the link keys are added only by
    the link, and `env_keys_written()` (the check that a key reaches the container) must not
    start demanding them of an older release."""
    assert 'TAKMDM_REMOTE_ASSIST_URL' not in atlas.env_keys_written()
    assert 'TAKMDM_REMOTE_ASSIST_SECRET' not in atlas.env_keys_written()


def test_atlas_is_started_by_service_name_never_bare_up(box):
    """ops #2036, found on test12 (ATLAS 2.46.1): ATLAS's compose has its own nginx (`proxy`)
    that publishes 80 and 443, where Caddy already listens. A bare `up -d` starts it and
    fails with "address already in use". Link and unlink must start `api` only."""
    b = box()
    b.converge()
    b.settings['remote_assist_enabled'] = False
    (b.ra_dir / '.env').unlink()
    b.converge()
    atlas_runs = [cmd for who, cmd in b.runs if who.startswith('atlas')]
    assert atlas_runs == ['up -d api', 'up -d api']
    assert all(cmd != 'up -d' for _, cmd in b.runs)
