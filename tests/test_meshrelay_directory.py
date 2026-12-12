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
"""MeshRelay directory connection: a view-only Authentik token for MeshRelay's directory sync.

What the code decides is tested here against a fake console and a fake Authentik: the unit gets
the address and the token file's path and never MESHRELAY_DIRECTORY_SYNC; the token file is 600,
owned by `ptt`, in a root-owned folder, and written by temp file + rename; the token is never in
the unit, the logs, the settings or a command; a re-run changes nothing and narrows anything
someone widened; uninstall removes everything; no Authentik or an older MeshRelay means nothing
is set up. That the token really is view-only is a box test against a real Authentik
(tools: dirtoken_check.py, 2026.8.5).
"""

import ast
import hashlib
import importlib.util
import io
import json
import pathlib
import re
import tarfile
import types
import urllib.parse

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _load('takwerx_broker_mrdir', 'broker/takwerx_broker.py')

import modules.meshrelay as M   # noqa: E402

GOOD_BIN = b'\x7fELF fake binary'
TOKEN = 'k3yAAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJ'  # made-up test value  gitleaks:allow


def _web_tar():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tf:
        for name, data in (('web/index.html', b'<html></html>'),):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _pin(monkeypatch, tag='v4.16.0', web=None):
    web = web or _web_tar()          # gzip stamps the time: re-pin with the box's own archive
    monkeypatch.setattr(M, 'RELEASE', {
        'tag': tag,
        'assets': {'amd64': ('ptt-server-linux', hashlib.sha256(GOOD_BIN).hexdigest())},
        'web': ('web.tar.gz', hashlib.sha256(web).hexdigest()),
    })
    return web


class FakeAuthentik:
    """Just enough of Authentik's API for the directory account. Records every call."""

    def __init__(self):
        self.calls = []
        self.roles, self.groups, self.users, self.tokens = {}, {}, {}, {}
        self.perms = {}            # role pk -> set('app.codename')
        self.n = 0
        self.key_n = 0

    def _pk(self):
        self.n += 1
        return self.n

    def __call__(self, path, method='GET', data=None):
        self.calls.append((method, path))
        u = urllib.parse.urlsplit(path)
        p, q = u.path.strip('/'), dict(urllib.parse.parse_qsl(u.query))
        parts = p.split('/')
        if p == 'rbac/roles' and method == 'GET':
            return 200, {'results': [r for r in self.roles.values() if r['name'] == q.get('name')]}
        if p == 'rbac/roles' and method == 'POST':
            r = {'pk': f'role-{self._pk()}', 'name': data['name']}
            self.roles[r['pk']] = r
            self.perms[r['pk']] = set()
            return 201, r
        if parts[:2] == ['rbac', 'roles'] and method == 'DELETE':
            return (204, None) if self.roles.pop(parts[2], None) else (404, None)
        if p == 'rbac/permissions':
            return 200, {'results': [{'app_label': x.split('.')[0], 'codename': x.split('.')[1]}
                                     for x in sorted(self.perms.get(q.get('role'), ()))]}
        if parts[:3] == ['rbac', 'permissions', 'assigned_by_roles']:
            s = self.perms[parts[3]]
            if parts[4] == 'assign':
                s.update(data['permissions'])
            else:
                s.difference_update(data['permissions'])
            return 200, {}
        if parts[0] == 'core' and parts[1] in ('groups', 'users'):
            store = self.groups if parts[1] == 'groups' else self.users
            field = 'name' if parts[1] == 'groups' else 'username'
            if len(parts) == 2 and method == 'GET':
                return 200, {'results': [dict(x) for x in store.values() if x[field] == q.get(field)]}
            if len(parts) == 2 and method == 'POST':
                x = dict(data, pk=self._pk())
                x.setdefault('groups', [])
                x.setdefault('roles', [])
                store[x['pk']] = x
                return 201, dict(x)
            pk = int(parts[2])
            if pk not in store:
                return 404, None
            if method == 'PATCH':
                store[pk].update(data)
                return 200, dict(store[pk])
            if method == 'DELETE':
                del store[pk]
                if parts[1] == 'users':
                    for t in [k for k, v in self.tokens.items() if v['user'] == pk]:
                        del self.tokens[t]
                return 204, None
        if p == 'core/tokens' and method == 'POST':
            self.key_n += 1
            t = dict(data, key=f'{TOKEN}{self.key_n}')
            self.tokens[data['identifier']] = t
            return 201, {k: v for k, v in t.items() if k != 'key'}
        if parts[:2] == ['core', 'tokens']:
            t = self.tokens.get(parts[2])
            if not t:
                return 404, None
            if len(parts) == 4 and parts[3] == 'view_key':
                return 200, {'key': t['key']}
            if method == 'DELETE':
                del self.tokens[parts[2]]
                return 204, None
            if method == 'PATCH':
                raise AssertionError('the directory token must never be PATCHed')
            return 200, {k: v for k, v in t.items() if k != 'key'}
        raise AssertionError(f'unexpected Authentik call {method} {path}')


class Box:
    """A fake console ctx that keeps privileged files (content, owner, mode) and records commands."""

    def __init__(self, web, ak=None, ak_token='tok', fqdn='example.test', ak_url='http://127.0.0.1:9090'):
        self.events, self.logs = [], []
        self.files = {}            # path -> [content, owner, mode]
        self.settings = {'fqdn': fqdn} if fqdn else {}
        self.web = web
        self.ak = ak if ak is not None else FakeAuthentik()
        self.ak_token = ak_token
        self.ak_url = ak_url

    def sudo(self, argv):
        argv = list(argv)
        self.events.append(argv)
        if argv[:3] == ['stat', '-c', '%F %U %a']:
            f = self.files.get(argv[3])
            return ['echo', f'regular file {f[1]} {f[2]:o}'] if f else ['false']
        if argv[:3] == ['stat', '-c', '%F']:
            return ['echo', 'regular file']
        if argv[0] == 'chown' and argv[-1] in self.files:
            self.files[argv[-1]][1] = argv[-2].split(':')[0]
        if argv[:2] == ['mv', '-f'] and argv[2] in self.files:
            self.files[argv[3]] = self.files.pop(argv[2])
        if argv[:2] == ['rm', '-f']:
            for p in argv[2:]:
                self.files.pop(p, None)
        if argv[:2] == ['rm', '-rf']:
            for p in [k for k in self.files if k == argv[2] or k.startswith(argv[2] + '/')]:
                del self.files[p]
        return ['true']

    def read(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)
        return self.files[path][0]

    def write(self, path, content, mode='w', perm=None, atomic=None):
        self.events.append(['WRITE', path, perm] + (['atomic'] if atomic else []))
        self.files[path] = [content, 'root', perm if perm is not None else 0o644]

    def fetch(self, tag, name, dest, token='', limit=0):
        data = self.web if name == 'web.tar.gz' else GOOD_BIN
        with open(dest, 'wb') as f:
            f.write(data)
        return hashlib.sha256(data).hexdigest()

    def ctx(self):
        return {
            '_sudo_wrap': self.sudo, '_read_priv': self.read, '_write_priv': self.write,
            'load_settings': lambda: self.settings,
            'save_settings': lambda s: self.settings.update(s) if s is not self.settings else None,
            '_host_arch': lambda: 'amd64',
            '_ensure_meshrelay_account': lambda plog=None: True,
            '_fw_allow': lambda p, proto='tcp': (True, ''),
            '_fw_deny': lambda p, proto='tcp': (True, ''),
            '_fw_remove': lambda p, proto='tcp': (True, ''),
            'generate_caddyfile': lambda s: None,
            '_caddy_reload': lambda plog=None: True,
            '_get_authentik_env_value': lambda s, k: self.ak_token if k == 'AUTHENTIK_TOKEN' else '',
            '_get_authentik_api_url': lambda s: self.ak_url,
            '_pub_hostport': lambda h, settings=None: h,
            '_ensure_authentik_meshrelay_app': lambda *a, **k: True,
            '_deregister_authentik_proxy_app': lambda *a, **k: True,
            '_get_service_domain': lambda s, k: f'{k}.example.test',
            'meshrelay_fetch': self.fetch,
            'meshrelay_ak_request': self.ak,
            '_f2b_arm_meshrelay_jail': lambda plog=None: (True, 'armed'),
            '_f2b_disarm_meshrelay_jail': lambda: (True, 'removed'),
            'audit': lambda event, detail='', force=False: None,
        }

    def cmds(self):
        return [e for e in self.events if e and e[0] != 'WRITE']

    def unit(self):
        return self.read(M.UNIT_PATH)


@pytest.fixture
def box(monkeypatch):
    web = _pin(monkeypatch)
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    monkeypatch.setattr(M, 'time', types.SimpleNamespace(sleep=lambda s: None))
    monkeypatch.setattr(M, '_selinux_enforcing', lambda: False)
    return Box(web)


def _deploy(b):
    job = {'running': True, 'complete': False, 'error': False, 'log': []}
    M.deploy(b.ctx(), job, {})
    assert job.get('complete') and not job.get('error'), job
    return job


def _log():
    return list(M.job_state(M.KEY).get('log') or [])


def _env(unit):
    return [ln for ln in unit.splitlines() if ln.startswith('Environment=' + M.DIR_ENV_PREFIX)]


# ── the unit: address and file only, never the switch ─────────────────────────────────

def test_deploy_puts_the_address_and_the_token_files_path_in_the_unit_and_never_sync(box):
    _deploy(box)
    assert _env(box.unit()) == ['Environment=MESHRELAY_DIRECTORY_URL=http://127.0.0.1:9090',
                                f'Environment=MESHRELAY_DIRECTORY_TOKEN_FILE={M.DIR_TOKEN_PATH}']
    assert 'MESHRELAY_DIRECTORY_SYNC' not in box.unit()
    assert 'MESHRELAY_DIRECTORY_TOKEN=' not in box.unit()
    assert box.settings[M.DIR_KEY] == {'url': 'http://127.0.0.1:9090'}


def test_the_module_never_writes_the_sync_switch_anywhere():
    src = (REPO / 'modules/meshrelay.py').read_text(encoding='utf-8')
    code = '\n'.join(ln for ln in src.splitlines() if not ln.lstrip().startswith('#'))
    assert 'DIRECTORY_SYNC' not in re.sub(r'"""[\s\S]*?"""', '', code)


@pytest.mark.parametrize('directory', [None, {'url': 'http://127.0.0.1:9090'},
                                       {'url': 'https://authentik.example.test'}])
def test_broker_accepts_the_unit_with_the_directory_lines(directory):
    B._check_unit_write(M.UNIT_PATH, M.unit_text(directory=directory).encode(), 'w')


def test_the_unit_keeps_every_hardening_line_with_the_directory_lines():
    u = M.unit_text(directory={'url': 'http://127.0.0.1:9090'}).splitlines()
    for line in ('User=ptt', 'NoNewPrivileges=yes', 'ProtectSystem=strict', 'ProtectHome=yes',
                 'PrivateTmp=yes', f'ReadWritePaths={M.DATA_DIR}'):
        assert line in u
    # the token folder is outside the only writable path: the app can read it, never rewrite it
    assert not M.DIR_TOKEN_PATH.startswith(M.DATA_DIR + '/')


@pytest.mark.parametrize('url', ['http://192.0.2.10:9090', 'http://authentik:9090', 'https://a b',
                                 'https://x.test/%2e', 'ftp://x', 'https://x.test\nEnvironment=X=1'])
def test_an_unsafe_or_non_loopback_http_address_is_refused(url):
    with pytest.raises(ValueError):
        M.directory_env_lines({'url': url})


def test_update_puts_the_lines_into_the_installed_unit_and_keeps_the_operators_lines(box, monkeypatch):
    _pin(monkeypatch, 'v4.15.0', box.web)
    _deploy(box)
    assert _env(box.unit()) == []                      # v4.15.0 has no directory sync
    box.files[M.UNIT_PATH][0] = box.unit().replace('UMask=0077', 'UMask=0077\nEnvironment=OPERATOR=1')
    _pin(monkeypatch, 'v4.16.0', box.web)
    r = M.update(box.ctx(), plog=lambda m: None)
    assert r.get('success'), r
    assert len(_env(box.unit())) == 2 and 'Environment=OPERATOR=1' in box.unit()
    i = box.events.index(['systemctl', 'daemon-reload'], len(box.events) - 20)
    assert i < box.events.index(['systemctl', 'start', M.UNIT], i)   # reloaded before the start


def test_the_directory_lines_are_replaced_never_doubled_and_removed_when_gone():
    one = M.unit_text(directory={'url': 'http://127.0.0.1:9090'})
    twice = M.unit_with_directory_env(one + '\n', {'url': 'https://authentik.example.test'})
    assert _env(twice) == ['Environment=MESHRELAY_DIRECTORY_URL=https://authentik.example.test',
                           f'Environment=MESHRELAY_DIRECTORY_TOKEN_FILE={M.DIR_TOKEN_PATH}']
    gone = M.unit_with_directory_env(one.replace('UMask', 'Environment=MESHRELAY_DIRECTORY_SYNC=1\nUMask'), None)
    assert _env(gone) == [] and 'ReadWritePaths=' in gone


def test_an_operators_own_directory_line_survives_a_rewrite_of_ours():
    # An operator may switch the sync on in the unit by hand; Update rewrites only the two
    # lines this module owns, in either spelling, and leaves that one where it was.
    sync = 'Environment=MESHRELAY_DIRECTORY_SYNC=true'
    for own in (sync, 'Environment="MESHRELAY_DIRECTORY_SYNC=true"'):
        one = M.unit_text(directory={'url': 'http://127.0.0.1:9090'}).replace('UMask', own + '\nUMask')
        again = M.unit_with_directory_env(one, {'url': 'https://authentik.example.test'})
        assert again.count('MESHRELAY_DIRECTORY_SYNC') == 1 and own in again
        assert again.count('MESHRELAY_DIRECTORY_URL=') == 1 and again.count('MESHRELAY_DIRECTORY_TOKEN_FILE=') == 1
        assert 'Environment=MESHRELAY_DIRECTORY_URL=https://authentik.example.test' in again.splitlines()
        assert '127.0.0.1:9090' not in again
        assert M.unit_with_directory_env(again, {'url': 'https://authentik.example.test'}) == again


def test_update_keeps_an_operators_directory_sync_line(box, monkeypatch):
    _pin(monkeypatch, 'v4.15.0', box.web)                # Update must have a newer pin to act on
    _deploy(box)
    sync = 'Environment=MESHRELAY_DIRECTORY_SYNC=true'
    box.files[M.UNIT_PATH][0] = box.unit().replace('UMask=0077', 'UMask=0077\n' + sync)
    _pin(monkeypatch, 'v4.16.0', box.web)
    r = M.update(box.ctx(), plog=lambda m: None)
    assert r.get('success'), r
    assert box.unit().count(sync) == 1
    assert box.unit().count('MESHRELAY_DIRECTORY_URL=') == 1


# ── the token file: 600, owner ptt, root-owned folder, temp file + rename ─────────────

def test_token_file_is_600_owned_by_ptt_in_a_root_owned_711_folder(box):
    _deploy(box)
    content, owner, mode = box.files[M.DIR_TOKEN_PATH]
    assert (content.strip(), owner, mode) == (TOKEN + '1', 'ptt', 0o600)
    cmds = box.cmds()
    tmp = M.DIR_SECRETS + '/.directory-token.new'
    assert ['chown', '-h', 'root:root', M.DIR_SECRETS] in cmds
    assert ['chmod', '711', M.DIR_SECRETS] in cmds
    assert ['WRITE', tmp, 0o600, 'atomic'] in box.events      # created 600 before the token goes in
    w = box.events.index(['WRITE', tmp, 0o600, 'atomic'])
    c = box.events.index(['chown', '-h', 'ptt:ptt', tmp])
    m = box.events.index(['mv', '-f', tmp, M.DIR_TOKEN_PATH])
    assert w < c < m                                    # given to ptt before it takes the real name
    assert tmp not in box.files


def test_broker_allows_every_command_the_token_file_needs():
    tmp = M.DIR_SECRETS + '/.directory-token.new'
    for argv in (['mkdir', '-p', M.DIR_SECRETS], ['chown', '-h', 'root:root', M.DIR_SECRETS],
                 ['chmod', '711', M.DIR_SECRETS], ['rm', '-f', tmp],
                 ['chown', '-h', 'ptt:ptt', tmp], ['mv', '-f', tmp, M.DIR_TOKEN_PATH],
                 ['stat', '-c', '%F %U %a', M.DIR_TOKEN_PATH],
                 ['rm', '-f', M.DIR_TOKEN_PATH, tmp]):
        assert B._evaluate({'op': 'exec', 'argv': argv})[0] == 'ALLOW', argv
    assert B._evaluate({'op': 'write', 'path': tmp, 'mode': 'w', 'content_b64': ''})[0] == 'ALLOW'
    assert B._evaluate({'op': 'read', 'path': M.DIR_TOKEN_PATH})[0] == 'ALLOW'


def test_broker_logs_only_the_path_of_a_write():
    assert B._summary({'op': 'write', 'path': '/opt/meshrelay/secrets/x', 'content_b64': 'U0VDUkVU'}) \
        == '/opt/meshrelay/secrets/x'


# ── the token never leaves the file ───────────────────────────────────────────────────

def test_the_token_is_never_in_the_unit_the_logs_the_settings_or_a_command(box):
    _deploy(box)
    tok = box.files[M.DIR_TOKEN_PATH][0].strip()
    others = {k: v for k, v in box.files.items() if k != M.DIR_TOKEN_PATH}
    blob = '\n'.join(_log()) + json.dumps(box.settings) + repr(box.cmds()) + repr(others)
    assert tok not in blob


# ── idempotence and narrowing ─────────────────────────────────────────────────────────

def test_a_second_deploy_keeps_the_token_and_does_not_rewrite_the_file(box):
    _deploy(box)
    first = box.files[M.DIR_TOKEN_PATH][0]
    n_posts = sum(1 for c in box.ak.calls if c[0] == 'POST')
    writes = sum(1 for e in box.events if e[:2] == ['WRITE', M.DIR_SECRETS + '/.directory-token.new'])
    _deploy(box)
    assert box.files[M.DIR_TOKEN_PATH][0] == first
    assert sum(1 for c in box.ak.calls if c[0] == 'POST') == n_posts
    assert sum(1 for e in box.events if e[:2] == ['WRITE', M.DIR_SECRETS + '/.directory-token.new']) == writes
    assert any('token file unchanged' in m for m in _log())


def test_a_re_run_narrows_what_someone_widened_and_replaces_a_changed_token(box):
    _deploy(box)
    ak = box.ak
    role = next(iter(ak.roles))
    ak.perms[role].add('authentik_core.change_user')
    grp = next(g for g in ak.groups.values() if g['name'] == M.DIR_GROUP)
    grp['is_superuser'] = True
    usr = next(u for u in ak.users.values() if u['username'] == M.DIR_USER)
    usr['groups'] = [grp['pk'], 999]
    ak.tokens[M.DIR_TOKEN_ID]['expiring'] = True
    _deploy(box)
    assert ak.perms[role] == {M.DIR_PERMISSION}
    assert grp['is_superuser'] is False and usr['groups'] == [grp['pk']]
    assert ak.tokens[M.DIR_TOKEN_ID]['expiring'] is False
    assert ('DELETE', f'core/tokens/{M.DIR_TOKEN_ID}/') in ak.calls
    assert not any(m == 'PATCH' and 'tokens' in p for m, p in ak.calls)
    assert box.files[M.DIR_TOKEN_PATH][0].strip() == TOKEN + '2'      # the new key reached the file


def test_a_token_that_belongs_to_someone_else_is_replaced_not_used():
    ak = FakeAuthentik()
    M.ensure_directory_token(ak)
    ak.tokens[M.DIR_TOKEN_ID]['user'] = 12345              # an admin "fixed" it
    key = M.ensure_directory_token(ak)
    assert ak.tokens[M.DIR_TOKEN_ID]['user'] != 12345 and key == TOKEN + '2'


def test_the_account_has_no_password_and_only_its_group():
    ak = FakeAuthentik()
    M.ensure_directory_token(ak)
    u = next(iter(ak.users.values()))
    assert 'password' not in u and u['type'] == 'service_account' and len(u['groups']) == 1
    assert not any('set_password' in p for _, p in ak.calls)
    assert not M.DIR_GROUP.startswith('meshrelay-')        # stays apart from sign-in groups


# ── hidden from TAK Portal ────────────────────────────────────────────────────────────────────

def test_the_group_is_created_hidden_from_tak_portal():
    ak = FakeAuthentik()
    M.ensure_directory_token(ak)
    g = next(iter(ak.groups.values()))
    assert g['attributes'] == {'tak_portal_hidden': 'true'}


def test_a_re_run_puts_the_hidden_mark_back_and_keeps_other_attributes():
    ak = FakeAuthentik()
    M.ensure_directory_token(ak)
    g = next(iter(ak.groups.values()))
    g['attributes'] = {'notes': 'kept', 'tak_portal_hidden': 'false'}
    M.ensure_directory_token(ak)
    assert g['attributes'] == {'notes': 'kept', 'tak_portal_hidden': 'true'}
    g['attributes'] = None                                   # someone cleared them
    M.ensure_directory_token(ak)
    assert g['attributes'] == {'tak_portal_hidden': 'true'}


def test_a_healthy_group_is_not_patched_again():
    ak = FakeAuthentik()
    M.ensure_directory_token(ak)
    ak.calls.clear()
    M.ensure_directory_token(ak)
    assert not any(m == 'PATCH' and p.startswith('core/groups/') for m, p in ak.calls)


def _app_constant(name):
    tree = ast.parse(APP)
    node = next(n for n in tree.body if isinstance(n, ast.Assign)
                and any(getattr(t, 'id', None) == name for t in n.targets))
    return ast.literal_eval(node.value)


def test_tak_portal_hides_the_account_and_the_group_by_name():
    """The console's own way of hiding its accounts and groups in TAK Portal: name prefixes it adds
    to the portal's lists on every console start (_takportal_admin_guardrail)."""
    req = _app_constant('TAKPORTAL_REQUIRED_PREFIXES')
    assert any(M.DIR_USER.lower().startswith(p.lower()) for p in req['USERS_HIDDEN_PREFIXES'])
    assert any(M.DIR_GROUP.lower().startswith(p.lower()) for p in req['GROUPS_HIDDEN_PREFIXES'])
    # never a prefix that also hides MeshRelay's sign-in groups (meshrelay-*) or a person's account
    for p in req['GROUPS_HIDDEN_PREFIXES']:
        assert not 'meshrelay-super-admins'.lower().startswith(p.lower())


# ── uninstall ─────────────────────────────────────────────────────────────────────────

def test_uninstall_removes_token_account_group_role_and_file(box):
    _deploy(box)
    r = M.uninstall(box.ctx(), {}, {})
    assert r['success']
    ak = box.ak
    assert not ak.tokens and not ak.users and not ak.groups and not ak.roles
    assert M.DIR_TOKEN_PATH not in box.files
    assert M.DIR_KEY not in box.settings
    assert any('Directory connection removed from Authentik' in s for s in r['steps'])


# ── skipped: no Authentik, an older MeshRelay, remote Authentik with no domain ────────

def test_without_authentik_nothing_is_set_up_and_authentik_is_never_called(box):
    box.ak_token = ''
    _deploy(box)
    assert _env(box.unit()) == [] and M.DIR_TOKEN_PATH not in box.files
    assert box.ak.calls == [] and M.DIR_KEY not in box.settings
    assert M.directory_status(box.settings, 'v4.16.0') == M.DIR_STATUS_OFF


def test_an_older_meshrelay_gets_nothing_and_the_page_says_why(box, monkeypatch):
    _pin(monkeypatch, 'v4.15.0', box.web)
    _deploy(box)
    assert _env(box.unit()) == [] and box.ak.calls == []
    assert M.directory_status(box.settings, 'v4.15.0') == M.DIR_STATUS_OLD


def test_the_test_box_override_sets_it_up_on_a_version_it_cannot_tell(box, monkeypatch):
    _pin(monkeypatch, 'v4.15.0', box.web)
    box.settings[M.DIR_ANY_VERSION_KEY] = True
    _deploy(box)
    assert len(_env(box.unit())) == 2
    assert M.directory_status(box.settings, 'v4.15.0') == M.DIR_STATUS_ON


def test_remote_authentik_uses_its_public_https_name_and_needs_a_domain(monkeypatch):
    _pin(monkeypatch)
    b = Box(_web_tar(), ak_url='http://198.51.100.7:9090')
    assert M.directory_url(b.ctx(), b.settings) == 'https://authentik.example.test'
    b2 = Box(_web_tar(), ak_url='http://198.51.100.7:9090', fqdn='')
    assert M.directory_url(b2.ctx(), b2.settings) == ''
    b3 = Box(_web_tar(), fqdn='')                          # IP-only box, Authentik here: loopback
    assert M.directory_url(b3.ctx(), b3.settings) == 'http://127.0.0.1:9090'


def test_a_failing_authentik_never_fails_the_deploy(box):
    def broken(path, method='GET', data=None):
        return 500, None
    box.ak = broken
    _deploy(box)
    assert _env(box.unit()) == [] and M.DIR_KEY not in box.settings
    assert any('Directory connection not set up' in m for m in _log())


# ── page ──────────────────────────────────────────────────────────────────────────────

def test_the_page_shows_the_directory_line_and_the_route_passes_it():
    jinja2 = pytest.importorskip('jinja2')
    page = (REPO / 'templates/meshrelay.html').read_text(encoding='utf-8')
    env = jinja2.Environment(autoescape=True, loader=jinja2.DictLoader({   # Flask escapes .html pages
        'base.html': '{% block page_css %}{% endblock %}{% block content %}{% endblock %}',
        'meshrelay.html': page}))
    html = env.get_template('meshrelay.html').render(
        mr_notice=M.NOTICE, mr_source=M.NOTICE_SOURCE, mr_ptt_port=5000, mr_pin_problem='',
        mr_pinned='v4.16.0', mr_version='v4.16.0', mr_url='', mr_first_password='', deploying=False,
        meshrelay={'installed': True, 'running': True},
        mr_channel={'vetted_tag': 'v4.16.0', 'available_tag': '', 'state': 'none', 'newer': False,
                    'on_unvetted': False},
        mr_can_install_unvetted=False, mr_update_ok=False, mr_directory=M.DIR_STATUS_ON)
    assert 'Directory connection: set up (switch it on in MeshRelay &gt; Directory sync)' in html
    route = APP[APP.index('def meshrelay_page():'):]
    route = route[:route.index('\n\n')]
    assert 'mr_directory=mr.directory_status(settings, _mr_installed)' in route


def test_the_directory_settings_keys_are_declared():
    src = (REPO / 'modules/meshrelay.py').read_text(encoding='utf-8')
    decl = src[src.index("'settings_keys':"):]
    assert 'DIR_KEY, DIR_ANY_VERSION_KEY' in decl[:300]
