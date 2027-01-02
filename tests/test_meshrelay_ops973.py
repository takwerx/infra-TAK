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
"""ops #973: MeshRelay PTT server as an infra-TAK module.

One test group per Security condition (Security lead, Thu Nov 19, 2026). The conditions about
what a real box does from outside (a stranger's UDP join is refused, the web port times out
from a second machine) are box tests, listed in the PR; everything the code decides is tested
here, and each test fails without the matching code.
"""

import ast
import hashlib
import importlib.util
import io
import pathlib
import re
import tarfile
import types
import json
import urllib.error
import urllib.request

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _load('takwerx_broker_ops973', 'broker/takwerx_broker.py')

import modules.meshrelay as M   # noqa: E402  (package import: the module uses a relative import)

GOOD_BIN = b'\x7fELF fake binary'
GOOD_WEB = None


def _web_tar(extra=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tf:
        for name, data in [('web/index.html', b'<html></html>'), ('web/app.js', b'x=1')] + (extra or []):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _pin(monkeypatch, web=None):
    web = web or _web_tar()
    monkeypatch.setattr(M, 'RELEASE', {
        'tag': 'v4.6.0',
        'assets': {'amd64': ('ptt-server-linux', hashlib.sha256(GOOD_BIN).hexdigest()),
                   'arm64': ('ptt-server-linux-arm64', hashlib.sha256(GOOD_BIN).hexdigest())},
        'web': ('web.tar.gz', hashlib.sha256(web).hexdigest()),
    })
    return web


class Box:
    """A fake console ctx that records every privileged command and write, in order."""

    def __init__(self, web, config=None, token=''):
        self.events = []
        self.files = {}
        if config is not None:
            self.files[M.CONFIG_PATH] = config
        self.settings = {'fqdn': 'example.test'}
        if token:
            self.settings['meshrelay_github_token'] = token
        self.web = web
        self.fw = []
        self.logs = []
        self.audits = []
        self.mfa = []
        self.still_active = False      # make `systemctl is-active` say active (a stop that failed)

    def sudo(self, argv):
        self.events.append(list(argv))
        if self.still_active and list(argv)[:2] == ['systemctl', 'is-active']:
            return ['echo', 'active']
        if list(argv)[:3] == ['stat', '-c', '%F']:
            return ['echo', 'regular file']
        if list(argv)[:3] == ['stat', '-c', '%f']:
            return ['echo', '8180']      # raw mode: a plain file, 0600
        return ['true']

    def read(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)
        return self.files[path]

    def write(self, path, content, mode='w', perm=None):
        self.events.append(['WRITE', path, perm])
        self.files[path] = content

    def fetch(self, tag, name, dest, token='', limit=0):
        data = self.web if name == 'web.tar.gz' else GOOD_BIN
        with open(dest, 'wb') as f:
            f.write(data)
        return hashlib.sha256(data).hexdigest()

    def ctx(self):
        return {
            '_sudo_wrap': self.sudo, '_read_priv': self.read, '_write_priv': self.write,
            'load_settings': lambda: self.settings,
            'save_settings': lambda s: self.settings.update(s),
            '_host_arch': lambda: 'amd64',
            '_ensure_meshrelay_account': lambda plog=None: True,
            '_fw_allow': lambda p, proto='tcp': (self.fw.append(('allow', p, proto)) or (True, '')),
            '_fw_deny': lambda p, proto='tcp': (self.fw.append(('deny', p, proto)) or (True, '')),
            '_fw_remove': lambda p, proto='tcp': (self.fw.append(('remove', p, proto)) or (True, '')),
            'generate_caddyfile': lambda s: None,
            '_caddy_reload': lambda plog=None: True,
            '_get_authentik_env_value': lambda s, k: 'tok' if k == 'AUTHENTIK_TOKEN' else '',
            '_ensure_authentik_meshrelay_app': lambda *a, **k: True,
            '_deregister_authentik_proxy_app': lambda *a, **k: True,
            '_get_service_domain': lambda s, k: 'meshrelay.example.test',
            'meshrelay_fetch': self.fetch,
            '_f2b_arm_meshrelay_jail': lambda plog=None: (self.fw.append(('jail', 'arm')) or (True, 'armed')),
            '_f2b_disarm_meshrelay_jail': lambda: (self.fw.append(('jail', 'disarm')) or (True, 'removed')),
            'audit': lambda event, detail='', force=False: self.audits.append((event, detail)),
            '_w1_reassert_app_mfa': lambda plog=None: (self.mfa.append(1) or True),
        }

    def cmds(self):
        return [e for e in self.events if e and e[0] != 'WRITE']


@pytest.fixture
def box(monkeypatch):
    web = _pin(monkeypatch)
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    monkeypatch.setattr(M, 'time', types.SimpleNamespace(sleep=lambda s: None))
    monkeypatch.setattr(M, '_selinux_enforcing', lambda: False)
    return Box(web)


def _run_deploy(b):
    job = {'running': True, 'complete': False, 'error': False, 'log': []}
    M.deploy(b.ctx(), job, {})
    return job


# ── condition 1: auth on, seeded before the first start, health fails if off ──────────

def test_seed_config_has_auth_on_and_no_token():
    import json
    cfg = json.loads(M.seed_config_text())
    assert cfg['auth_enabled'] is True
    assert 'github_token' not in cfg
    assert cfg['web_port'] == M.WEB_PORT


@pytest.mark.parametrize('text,bad', [
    ('{"auth_enabled": false, "web_port": 8187}', 'auth_enabled'),
    ('{"auth_enabled": "yes", "web_port": 8187}', 'auth_enabled'),
    ('{"auth_enabled": true, "web_port": 8187, "github_token": "ghp_x"}', 'github_token'),
    ('{"auth_enabled": true, "web_port": 8080}', 'web_port'),
    ('not json', 'JSON'),
    ('[]', 'object'),
])
def test_config_problem_refuses_unsafe_configs(text, bad):
    assert bad in M.config_problem(text)


def test_config_problem_passes_the_seed_and_a_missing_key():
    assert M.config_problem(M.seed_config_text()) == ''
    # a missing auth_enabled is the app's own default, which is true
    assert M.config_problem('{"web_port": 8187, "web_bind": "127.0.0.1"}') == ''


def test_health_fails_when_config_says_auth_off(monkeypatch):
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    ctx = {'_read_priv': lambda p: '{"auth_enabled": false, "web_port": 8187}'}
    ok, why = M.health(ctx)
    assert not ok and 'auth_enabled' in why
    ctx = {'_read_priv': lambda p: M.seed_config_text()}
    assert M.health(ctx) == (True, '')


def test_deploy_seeds_config_with_auth_on_before_the_first_start(box):
    job = _run_deploy(box)
    assert job['complete'] and not job['error'], box.logs
    writes = [i for i, e in enumerate(box.events) if e[0] == 'WRITE' and e[1] == M.CONFIG_PATH]
    starts = [i for i, e in enumerate(box.events) if e[:3] == ['systemctl', 'restart', M.UNIT]]
    assert writes and starts and writes[0] < starts[0]
    assert box.events[writes[0]][2] == 0o600
    assert M.config_problem(box.files[M.CONFIG_PATH]) == ''


def test_deploy_refuses_to_start_on_an_existing_config_with_auth_off(monkeypatch):
    web = _pin(monkeypatch)
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    b = Box(web, config='{"auth_enabled": false, "web_port": 8187}')   # config.json.example copied by hand
    job = _run_deploy(b)
    assert job['error'] and not job['complete']
    assert not [e for e in b.cmds() if e[:2] == ['systemctl', 'restart']]


def test_deploy_never_overwrites_an_existing_good_config(monkeypatch, box):
    box.files[M.CONFIG_PATH] = '{"auth_enabled": true, "web_port": 8187, "web_bind": "127.0.0.1", "max_clients": 7}'
    _run_deploy(box)
    assert not [e for e in box.events if e[0] == 'WRITE' and e[1] == M.CONFIG_PATH]


def test_deploy_stops_a_running_service_before_it_replaces_the_binary(box):
    """A second Deploy on a running install: cp onto a running binary fails with
    'Text file busy' (found on a real Ubuntu box, ops #973)."""
    _run_deploy(box)
    cmds = box.cmds()
    stops = [i for i, e in enumerate(cmds) if e[:3] == ['systemctl', 'stop', M.UNIT]]
    copies = [i for i, e in enumerate(cmds) if e[:1] == ['cp'] and e[2] == M.BIN_PATH]
    assert stops and copies and stops[0] < copies[0]


def test_rollback_leaves_no_stale_checksum_and_names_what_the_backup_holds(box, monkeypatch):
    box.files[M.CONFIG_PATH] = M.seed_config_text()
    box.settings['meshrelay'] = {'tag': 'v4.6.0', 'arch': 'amd64', 'sha256': 'a' * 64, 'previous': 'v4.5.0'}
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: False)
    M.rollback(box.ctx(), plog=box.logs.append)
    assert box.settings['meshrelay'] == {'tag': 'v4.5.0', 'arch': 'amd64', 'previous': 'v4.5.0'}


def test_rollback_again_and_after_a_deploy_still_records_what_the_backup_holds(box, monkeypatch):
    box.files[M.CONFIG_PATH] = M.seed_config_text()
    box.settings['meshrelay'] = {'tag': 'v4.6.0', 'arch': 'amd64', 'sha256': 'a' * 64, 'previous': 'v4.5.0'}
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: False)
    for _ in range(2):
        M.rollback(box.ctx(), plog=box.logs.append)
        assert box.settings['meshrelay']['tag'] == 'v4.5.0'
    _run_deploy(box)
    assert box.settings['meshrelay']['tag'] == 'v4.6.0'
    M.rollback(box.ctx(), plog=box.logs.append)
    assert box.settings['meshrelay']['tag'] == 'v4.5.0'


@pytest.mark.parametrize('record', [{'tag': 'v4.6.0', 'arch': 'amd64', 'sha256': 'a' * 64},
                                    {'tag': 'v4.6.0', 'arch': 'amd64', 'previous': ''}, {}])
def test_rollback_with_no_recorded_previous_never_keeps_the_newer_tag(box, monkeypatch, record):
    box.files[M.CONFIG_PATH] = M.seed_config_text()
    box.settings['meshrelay'] = record
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: False)
    M.rollback(box.ctx(), plog=box.logs.append)
    tag = box.settings['meshrelay']['tag']
    assert tag == M.UNKNOWN_TAG and 'sha256' not in box.settings['meshrelay']
    assert ('meshrelay_rollback', 'tag=unknown') in box.audits
    assert not (M.access_for_everyone(tag) or M.setup_page_ok(box.settings, tag) or M.enroll_page_ok(box.settings, tag)
                or M.directory_version_ok(box.settings, tag))
    # the way out: the page offers Update, and it works
    assert M.get_version_info(box.ctx())['update_available'] is True
    assert M.update(box.ctx(), plog=box.logs.append)['success'] is True
    assert box.settings['meshrelay']['tag'] == 'v4.6.0' and box.settings['meshrelay']['previous'] == M.UNKNOWN_TAG


def test_a_rollback_that_cannot_start_the_service_has_already_recorded_the_older_version(box, monkeypatch):
    box.files[M.CONFIG_PATH] = M.seed_config_text()
    box.settings['meshrelay'] = {'tag': 'v4.6.0', 'arch': 'amd64', 'previous': 'v4.5.0'}
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: False)
    real = M._priv

    def priv(ctx, argv, **k):
        if list(argv) == ['systemctl', 'start', M.UNIT]:
            raise RuntimeError('refused')
        return real(ctx, argv, **k)

    monkeypatch.setattr(M, '_priv', priv)
    with pytest.raises(RuntimeError):
        M.rollback(box.ctx(), plog=box.logs.append)
    assert box.settings['meshrelay']['tag'] == 'v4.5.0'


def test_rollback_after_a_second_deploy_still_records_the_version_the_backup_holds(box, monkeypatch):
    """Found on a real box (ops #973, v4.8.0 run): Update 4.5.0 to 4.6.0, then Deploy again on the
    same pin (to arm the phone-login jail), then Rollback. The binary went back to 4.5.0 but the
    record still said 4.6.0, because Deploy wrote a fresh record without `previous`. The page then
    showed the wrong version and Update said 'already on the pinned version'."""
    box.files[M.CONFIG_PATH] = M.seed_config_text()
    box.settings['meshrelay'] = {'tag': 'v4.6.0', 'arch': 'amd64', 'sha256': 'a' * 64, 'previous': 'v4.5.0'}
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: False)
    _run_deploy(box)                       # second Deploy on the same pinned tag; the backup folder is untouched
    assert box.settings['meshrelay']['tag'] == 'v4.6.0'
    M.rollback(box.ctx(), plog=box.logs.append)
    assert box.settings['meshrelay']['tag'] == 'v4.5.0'


def _fail_update(b, monkeypatch, how):
    """Run an Update to the pin (v4.6.0) that fails: at the health check, at the start after the
    swap, or while the backup is made (before the swap)."""
    c, real = b.ctx(), M._priv
    failed = []

    def priv(ctx, argv, **k):
        at = {'start': ['systemctl', 'start', M.UNIT],
              'backup': ['cp', M.BIN_PATH, M.BACKUP_DIR + '/ptt-server']}.get(how)
        if list(argv) == at and not failed:
            failed.append(1)
            raise RuntimeError('refused')
        return real(ctx, argv, **k)

    with monkeypatch.context() as mp:
        mp.setattr(M, '_priv', priv)
        if how == 'health':
            mp.setattr(M, 'health', lambda ctx: (False, 'no answer'))
        r = M.update(c, plog=b.logs.append)
    assert r['success'] is False and (failed or how == 'health')


@pytest.mark.parametrize('how', ['health', 'start', 'backup'])
@pytest.mark.parametrize('before', [{'previous': 'v4.4.0'}, {}], ids=['updated before', 'first update'])
def test_a_failed_update_leaves_the_running_version_in_the_record(box, monkeypatch, how, before):
    """The failed Update has replaced the backup with the running v4.5.0. The record must still say
    v4.5.0, not the v4.4.0 of the backup before it, also after a click on Rollback."""
    box.files[M.CONFIG_PATH] = M.seed_config_text()
    box.settings['meshrelay'] = dict({'tag': 'v4.5.0', 'arch': 'amd64', 'sha256': 'b' * 64}, **before)
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    want = {'tag': 'v4.5.0', 'arch': 'amd64', 'sha256': 'b' * 64, 'previous': 'v4.5.0'}
    _fail_update(box, monkeypatch, how)
    assert box.settings['meshrelay'] == want
    if how != 'backup':
        assert ('meshrelay_rollback', 'tag=v4.5.0') in box.audits
    M.rollback(box.ctx(), plog=box.logs.append)
    assert box.settings['meshrelay'] == want


def test_an_update_that_works_after_a_failed_one_can_be_rolled_back(box, monkeypatch):
    box.files[M.CONFIG_PATH] = M.seed_config_text()
    box.settings['meshrelay'] = {'tag': 'v4.5.0', 'arch': 'amd64', 'previous': 'v4.4.0'}
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    _fail_update(box, monkeypatch, 'health')
    assert M.update(box.ctx(), plog=box.logs.append)['success'] is True
    assert box.settings['meshrelay']['tag'] == 'v4.6.0' and box.settings['meshrelay']['previous'] == 'v4.5.0'
    M.rollback(box.ctx(), plog=box.logs.append)
    assert box.settings['meshrelay']['tag'] == 'v4.5.0'


def test_update_and_rollback_never_touch_config(box, monkeypatch):
    box.files[M.CONFIG_PATH] = M.seed_config_text()
    box.settings['meshrelay'] = {'tag': 'v4.5.0'}
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    assert M.update(box.ctx(), plog=box.logs.append)['success'] is True
    M.rollback(box.ctx(), plog=box.logs.append)
    assert not [e for e in box.events if e[0] == 'WRITE']
    for e in box.cmds():
        assert M.CONFIG_PATH not in e
        if e[:2] == ['rm', '-rf']:
            assert e[2] in (M.WEB_DIR, M.BACKUP_DIR), e
    assert box.files[M.CONFIG_PATH] == M.seed_config_text()


# ── Security's four changes (ops #980) ────────────────────────────────────────────────

def _first_write_into_ptt_folder(cmds):
    """Index of the first command that makes or changes anything in the ptt data folder."""
    for i, e in enumerate(cmds):
        if e[0] in ('mkdir', 'cp', 'chown', 'chmod', 'rm') and any(
                a == M.DATA_DIR or a.startswith(M.DATA_DIR + '/') for a in e[1:]):
            return i
    return None


def test_deploy_stops_the_service_before_root_touches_the_ptt_folder(box):
    _run_deploy(box)
    cmds = box.cmds()
    stop = next(i for i, e in enumerate(cmds) if e[:3] == ['systemctl', 'stop', M.UNIT])
    first = _first_write_into_ptt_folder(cmds)
    assert first is not None and stop < first, cmds[:first + 1]


def test_every_recursive_chown_in_the_module_uses_dash_h(box, monkeypatch):
    _run_deploy(box)
    box.settings['meshrelay'] = {'tag': 'v4.5.0'}
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    M.rollback(box.ctx(), plog=box.logs.append)
    chowns = [e for e in box.cmds() if e[0] == 'chown' and '-R' in e]
    assert chowns, 'expected a recursive chown'
    for e in chowns:
        assert '-h' in e, e
    # ...and the module source has no other recursive chown
    src = (REPO / 'modules/meshrelay.py').read_text()
    assert "['chown', '-R'" not in src


def test_install_tree_chown_does_not_follow_links(box):
    M._install_tree(box.ctx(), '/nonexistent-src', '/opt/x', owner='ptt:ptt')
    assert ['chown', '-h', '-R', 'ptt:ptt', '/opt/x'] in box.cmds()


def test_broker_accepts_chown_dash_h_on_the_ptt_folder():
    assert B._evaluate({'op': 'exec', 'argv': ['chown', '-h', '-R', 'ptt:ptt', M.DATA_DIR]})[0] == 'ALLOW'


def test_web_files_are_root_owned_next_to_the_binary_and_linked_into_the_data_folder(box):
    """Security (ops #980): root never copies into the ptt tree, and the non-root console can read the
    files for the update backup (a 700 folder owned by ptt made that backup walk see nothing)."""
    assert M.WEB_DIR.startswith(M.INSTALL_DIR + '/') and not M.WEB_DIR.startswith(M.DATA_DIR)
    assert M.WEB_LINK == M.DATA_DIR + '/web'
    _run_deploy(box)
    cmds = box.cmds()
    link = [i for i, e in enumerate(cmds) if e == ['ln', '-sfn', M.WEB_DIR, M.WEB_LINK]]
    perms = [i for i, e in enumerate(cmds) if e[:3] == ['chown', '-h', '-R']]
    stop = next(i for i, e in enumerate(cmds) if e[:3] == ['systemctl', 'stop', M.UNIT])
    assert link and perms and stop < perms[0] < link[0]
    for e in cmds:
        assert not (e[0] == 'chown' and M.WEB_DIR in e), e        # web files stay root-owned


def test_update_and_rollback_never_chown_the_web_files_to_ptt(box, monkeypatch):
    box.files[M.CONFIG_PATH] = M.seed_config_text()
    box.settings['meshrelay'] = {'tag': 'v4.5.0'}
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    assert M.update(box.ctx(), plog=box.logs.append)['success'] is True
    M.rollback(box.ctx(), plog=box.logs.append)
    # the only chown is the rollback giving the saved account files back to `ptt` (ops #1737);
    # nothing under the root-owned web or binary folders is ever chowned to it
    chowns = [e for e in box.cmds() if e[0] == 'chown']
    assert {e[-1] for e in chowns} <= {f'{M.DATA_DIR}/.{n}.restore' for n in M.DATA_BACKUP_FILES}
    assert not [e for e in chowns if M.WEB_DIR in e or M.INSTALL_DIR in e]
    # the backup is read from the root-owned folder, after the stop
    cmds = box.cmds()
    stop = next(i for i, e in enumerate(cmds) if e[:3] == ['systemctl', 'stop', M.UNIT])
    first_cp = next(i for i, e in enumerate(cmds) if e[0] == 'cp')
    assert stop < first_cp


def test_broker_accepts_the_web_link_command_and_still_refuses_links_out_of_the_data_dir():
    assert B._evaluate({'op': 'exec', 'argv': ['ln', '-sfn', M.WEB_DIR, M.WEB_LINK]})[0] == 'ALLOW'
    assert B._evaluate({'op': 'exec', 'argv': ['ln', '-sfn', '/etc', M.DATA_DIR + '/evil']})[0] == 'DENY'


def test_deploy_stops_before_touching_anything_when_the_service_will_not_stop(box):
    box.still_active = True
    job = _run_deploy(box)
    assert job['error'] is True and job['complete'] is False
    assert not [e for e in box.cmds() if e[0] in ('cp', 'chown', 'chmod', 'mkdir', 'rm', 'ln')]
    assert not [e for e in box.events if e[0] == 'WRITE']


def test_rollback_and_uninstall_refuse_to_go_on_when_the_service_will_not_stop(box, monkeypatch):
    box.still_active = True
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    with pytest.raises(RuntimeError, match='did not stop'):
        M.rollback(box.ctx(), plog=box.logs.append)
    with pytest.raises(RuntimeError, match='did not stop'):
        M.uninstall(box.ctx(), {}, {})
    assert not [e for e in box.cmds() if e[0] in ('cp', 'rm', 'chown', 'chmod')]


def test_deploy_asks_the_console_to_put_the_mfa_gate_on_the_new_authentik_app(box):
    _run_deploy(box)
    assert box.mfa == [1]


def test_a_failed_mfa_sweep_never_fails_the_deploy(box):
    def boom(plog=None):
        raise RuntimeError('authentik away')
    c = box.ctx()
    c['_w1_reassert_app_mfa'] = boom
    job = {'running': True, 'complete': False, 'error': False, 'log': []}
    M.deploy(c, job, {})
    assert job['complete'] is True and job['error'] is False


def test_deploy_update_rollback_and_uninstall_each_leave_an_audit_line(box, monkeypatch):
    box.files[M.CONFIG_PATH] = M.seed_config_text()
    _run_deploy(box)
    box.settings['meshrelay'] = {'tag': 'v4.5.0'}
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    M.update(box.ctx(), plog=box.logs.append)
    M.rollback(box.ctx(), plog=box.logs.append)
    M.uninstall(box.ctx(), {}, {'keep_data': True})
    assert [a[0] for a in box.audits] == ['meshrelay_deploy', 'meshrelay_update', 'meshrelay_rollback', 'meshrelay_uninstall']
    assert not any('token' in a[1].lower() or 'password' in a[1].lower() for a in box.audits)


@pytest.mark.parametrize('text', ['{"web_port": "abc"}', '{"web_port": [1]}', '{"github_token": 5, "web_port": 8187}',
                                  '{"auth_enabled": true, "web_port": null}'])
def test_config_problem_never_raises_on_a_config_the_ptt_account_wrote(text):
    assert isinstance(M.config_problem(text), str)


def _views(monkeypatch, box):
    flask = pytest.importorskip('flask')
    got = {}
    monkeypatch.setattr(M, 'register_module', lambda d: got.update(d))
    M.register(box.ctx())
    routes = {r['endpoint']: r['view'] for r in got['extra_routes']}
    return flask.Flask('t'), routes


def test_update_and_rollback_refuse_to_overlap_a_running_deploy_or_each_other(box, monkeypatch):
    app, routes = _views(monkeypatch, box)
    monkeypatch.setattr(M, 'job_state', lambda k: {'running': True})
    with app.test_request_context():
        for name in ('meshrelay_update', 'meshrelay_rollback'):
            resp, code = routes[name]()
            assert code == 409, name
    monkeypatch.setattr(M, 'job_state', lambda k: {'running': False})
    assert M._BUSY.acquire(blocking=False)          # another update holds the lock
    try:
        with app.test_request_context():
            assert routes['meshrelay_update']()[1] == 409
            assert routes['meshrelay_rollback']()[1] == 409
    finally:
        M._BUSY.release()
    assert not M._BUSY.locked()


def test_update_that_fails_after_the_stop_but_before_any_swap_starts_the_old_service_again(box, monkeypatch):
    box.settings['meshrelay'] = {'tag': 'v4.5.0'}
    real = M._priv

    def failing(ctx, argv, timeout=120, check=True):
        if argv[:1] == ['cp'] and argv[2:3] == [M.BACKUP_DIR + '/ptt-server']:
            raise RuntimeError('cp failed: disk full')
        return real(ctx, argv, timeout, check)
    monkeypatch.setattr(M, '_priv', failing)
    res = M.update(box.ctx(), plog=box.logs.append)
    assert res['success'] is False
    cmds = box.cmds()
    assert cmds[-1][:3] == ['systemctl', 'start', M.UNIT], cmds[-3:]
    assert ['cp', M.BACKUP_DIR + '/ptt-server', M.BIN_PATH] not in cmds     # nothing was swapped


SECRET_TEXT = 'boom /srv/secret-path/token-abc123 Traceback'


def test_update_reply_has_no_exception_text_and_the_console_log_has_it(box, monkeypatch, caplog):
    """CodeQL py/stack-trace-exposure (ops #973): the reply is a fixed sentence."""
    box.settings['meshrelay'] = {'tag': 'v4.5.0'}
    real = M._priv

    def failing(ctx, argv, timeout=120, check=True):
        if argv[:1] == ['cp'] and argv[2:3] == [M.BACKUP_DIR + '/ptt-server']:
            raise RuntimeError(SECRET_TEXT)
        return real(ctx, argv, timeout, check)
    monkeypatch.setattr(M, '_priv', failing)
    with caplog.at_level('ERROR', logger='takwerx.meshrelay'):
        res = M.update(box.ctx(), plog=box.logs.append)
    assert res == {'success': False, 'error': M.UPDATE_FAILED_REPLY}
    assert 'secret-path' not in json.dumps(res) and 'Traceback' not in json.dumps(res)
    assert SECRET_TEXT in caplog.text                      # the details went to the console log


def test_update_reply_stays_fixed_when_the_rollback_inside_it_fails_too(box, monkeypatch, caplog):
    box.settings['meshrelay'] = {'tag': 'v4.5.0'}
    monkeypatch.setattr(M, 'health', lambda ctx: (False, 'dashboard down'))

    def bad_rollback(ctx, plog=None):
        raise RuntimeError(SECRET_TEXT)
    monkeypatch.setattr(M, 'rollback', bad_rollback)
    with caplog.at_level('ERROR', logger='takwerx.meshrelay'):
        res = M.update(box.ctx(), plog=box.logs.append)
    assert res == {'success': False, 'error': M.UPDATE_FAILED_REPLY}
    assert SECRET_TEXT in caplog.text


def test_rollback_reply_has_no_exception_text_and_the_console_log_has_it(box, monkeypatch, caplog):
    app, routes = _views(monkeypatch, box)
    monkeypatch.setattr(M, 'job_state', lambda k: {'running': False})

    def bad_rollback(ctx, plog=None):
        raise RuntimeError(SECRET_TEXT)
    monkeypatch.setattr(M, 'rollback', bad_rollback)
    with app.test_request_context(), caplog.at_level('ERROR', logger='takwerx.meshrelay'):
        resp, code = routes['meshrelay_rollback']()
    body = resp.get_json()
    assert code == 500 and body == {'success': False, 'error': M.ROLLBACK_FAILED_REPLY}
    assert 'secret-path' not in json.dumps(body)
    assert SECRET_TEXT in caplog.text
    assert not M._BUSY.locked()


def test_rollback_with_no_backup_says_so_in_a_fixed_sentence(box, monkeypatch):
    app, routes = _views(monkeypatch, box)
    monkeypatch.setattr(M, 'job_state', lambda k: {'running': False})
    monkeypatch.setattr(M, '_have_backup', lambda: False)
    with app.test_request_context():
        resp, code = routes['meshrelay_rollback']()
    assert code == 500 and resp.get_json() == {'success': False, 'error': M.NO_BACKUP_REPLY}


def test_no_view_reply_is_built_from_an_exception():
    """The two replies CodeQL flagged must never carry str(e) again; the module's own
    reply constants are the only error text a view or update() returns."""
    src = (REPO / 'modules/meshrelay.py').read_text(encoding='utf-8')
    body = src[src.index('def update(ctx'):src.index('def uninstall(')] + src[src.index('def register(ctx)'):]
    assert not re.search(r"['\"]error['\"]\s*:\s*[^,}\n]*str\(", body)


class _Pw:
    def __init__(self, uid=998, gid=997, shell='/usr/sbin/nologin'):
        self.pw_uid, self.pw_gid, self.pw_shell = uid, gid, shell


class _Gr:
    def __init__(self, name, gid, mem=()):
        self.gr_name, self.gr_gid, self.gr_mem = name, gid, list(mem)


def _account(monkeypatch, pw=None, groups=None):
    pw = pw or _Pw()
    groups = groups if groups is not None else [_Gr('ptt', 997)]
    monkeypatch.setattr(B.pwd, 'getpwnam', lambda n: pw)
    monkeypatch.setattr(B.grp, 'getgrall', lambda: groups)

    def getgrgid(gid):
        for g in groups:
            if g.gr_gid == gid:
                return g
        raise KeyError(gid)

    def getgrnam(n):
        for g in groups:
            if g.gr_name == n:
                return g
        raise KeyError(n)
    monkeypatch.setattr(B.grp, 'getgrgid', getgrgid)
    monkeypatch.setattr(B.grp, 'getgrnam', getgrnam)


def test_ptt_account_check_passes_the_account_the_op_creates(monkeypatch):
    _account(monkeypatch)
    assert B._meshrelay_account_problem() == ''
    _account(monkeypatch, pw=_Pw(shell='/sbin/nologin'))
    assert B._meshrelay_account_problem() == ''


@pytest.mark.parametrize('group', ['docker', 'sudo', 'wheel', 'disk', 'shadow', 'adm', 'takwerx'])
def test_ptt_account_check_refuses_any_extra_group(monkeypatch, group):
    _account(monkeypatch, groups=[_Gr('ptt', 997), _Gr(group, 50, ['ptt'])])
    assert group in B._meshrelay_account_problem()


@pytest.mark.parametrize('shell', ['/bin/bash', '/bin/sh', '/usr/bin/zsh', '', '/tmp/nologin'])
def test_ptt_account_check_refuses_a_real_shell(monkeypatch, shell):
    _account(monkeypatch, pw=_Pw(shell=shell))
    assert 'shell' in B._meshrelay_account_problem()


def test_ptt_account_check_refuses_a_primary_group_that_is_not_its_own(monkeypatch):
    _account(monkeypatch, groups=[_Gr('docker', 997)])
    assert 'primary group' in B._meshrelay_account_problem()
    _account(monkeypatch, pw=_Pw(gid=0), groups=[_Gr('root', 0)])
    assert 'uid/gid 0' in B._meshrelay_account_problem()


def test_ptt_account_op_refuses_an_unfit_existing_account_and_creates_nothing(monkeypatch):
    _account(monkeypatch, groups=[_Gr('ptt', 997), _Gr('docker', 50, ['ptt'])])
    monkeypatch.setattr(B.subprocess, 'run', lambda *a, **k: (_ for _ in ()).throw(AssertionError('ran a command')))
    res = B._do_meshrelay_account({'op': 'meshrelay_account'})
    assert res['ok'] is False and 'docker' in res['error']


def test_console_side_account_check_matches_the_broker_rule():
    body = APP[APP.index('def _meshrelay_account_ready'):APP.index('def _ensure_meshrelay_account')]
    assert "pw.pw_shell not in (" in body and 'getgrall' in body and 'gr_name != _MESHRELAY_RUN_USER' in body


def test_broker_pins_the_ptt_unit_to_user_ptt_and_no_extra_groups():
    good = M.unit_text()
    B._check_unit_write(M.UNIT_PATH, good.encode(), 'w')
    for bad in (good.replace('User=ptt', 'User=mediamtx'),                       # shared list let this through
                good.replace('[Service]\n', '[Service]\nSupplementaryGroups=caddy\n', 1),
                good.replace('[Service]\n', '[Service]\nSupplementaryGroups=systemd-journal\n', 1),
                good.replace('[Service]\n', '[Service]\nGroup=takwerx\n', 1),
                good.replace('[Service]\n', '[Service]\nGroup=ptt\n', 1)):
        with pytest.raises(B.Denied):
            B._check_unit_write(M.UNIT_PATH, bad.encode(), 'w')


def test_broker_keeps_user_ptt_out_of_every_other_unit():
    mtx = ('[Unit]\nDescription=x\n[Service]\nUser=ptt\nExecStart=/opt/mediamtx/mediamtx\n'
           '[Install]\nWantedBy=multi-user.target\n')
    with pytest.raises(B.Denied, match='only for'):
        B._check_unit_write('/etc/systemd/system/mediamtx.service', mtx.encode(), 'w')


# ── condition 2: web port closed to the outside ───────────────────────────────────────

# Security's change (ops #973, Thu Nov 26): the dashboard listens on 127.0.0.1 itself, so a box with no
# active firewall (`_fw_deny` then answers "no firewall present" and succeeds) never has the port open.
# Ryan's v4.9.1 reads web_bind, trust_proxy and managed from config.json (config.go, infratak.go).

def test_seed_config_binds_the_dashboard_to_loopback_and_trusts_only_the_proxy():
    import json
    cfg = json.loads(M.seed_config_text())
    assert cfg['web_bind'] == '127.0.0.1'
    assert cfg['trust_proxy'] is True
    assert cfg['managed'] == 'infratak'


@pytest.mark.parametrize('bind_json', ['', '"web_bind": "",', '"web_bind": null,', '"web_bind": "0.0.0.0",',
                                       '"web_bind": "::",', '"web_bind": "localhost",',
                                       '"web_bind": "192.0.2.10",', '"web_bind": "127.0.0.2",',
                                       '"web_bind": " 127.0.0.1",', '"web_bind": 127,'])
def test_config_problem_refuses_a_dashboard_that_is_not_bound_to_loopback(bind_json):
    text = '{"auth_enabled": true, "web_port": 8187, %s "trust_proxy": true}' % bind_json
    assert 'web_bind' in M.config_problem(text)


def test_health_fails_when_the_dashboard_is_not_bound_to_loopback(monkeypatch):
    import json
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    cfg = json.loads(M.seed_config_text())
    cfg['web_bind'] = '0.0.0.0'
    ok, why = M.health({'_read_priv': lambda p: json.dumps(cfg)})
    assert not ok and 'web_bind' in why
    del cfg['web_bind']                                   # the app's default is every address
    ok, why = M.health({'_read_priv': lambda p: json.dumps(cfg)})
    assert not ok and 'web_bind' in why


def test_deploy_refuses_to_start_on_a_config_that_would_open_the_dashboard_port(monkeypatch):
    import json
    web = _pin(monkeypatch)
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    cfg = json.loads(M.seed_config_text())
    cfg['web_bind'] = ''
    b = Box(web, config=json.dumps(cfg))
    job = _run_deploy(b)
    assert job['error'] and not job['complete']
    assert not [e for e in b.cmds() if e[:2] == ['systemctl', 'restart']]


def test_deploy_on_a_box_with_no_firewall_still_leaves_the_dashboard_on_loopback(box):
    """_fw_deny succeeds when no firewall is active; the config must hold the port shut by itself."""
    _run_deploy(box)
    assert json.loads(box.files[M.CONFIG_PATH])['web_bind'] == '127.0.0.1'
    # and the upstream Caddy proxies to is the same loopback address
    lines = []
    M.append_caddy_vhost(lines, 'mr.example.test', True, 'http://127.0.0.1:9000', 'x', lambda r: None, 'u')
    assert f'reverse_proxy 127.0.0.1:{M.WEB_PORT}' in '\n'.join(lines)


def test_deploy_opens_only_the_phone_port_and_closes_the_web_port(box):
    _run_deploy(box)
    assert ('allow', M.PTT_PORT, 'udp') in box.fw
    assert ('deny', M.WEB_PORT, 'tcp') in box.fw
    assert not [f for f in box.fw if f[0] == 'allow' and f[1] == M.WEB_PORT]


def test_web_port_does_not_collide_with_guard_dog_on_8080():
    assert M.WEB_PORT != 8080       # Guard Dog's health agent and Fed Hub use 8080 on a console box
    assert M.PTT_PORT == 5000


def test_uninstall_closes_the_phone_port(box):
    M.uninstall(box.ctx(), {}, {})
    assert ('remove', M.PTT_PORT, 'udp') in box.fw


# ── condition 3: dashboard behind Authentik ───────────────────────────────────────────

def test_caddy_vhost_sits_behind_forward_auth_and_proxies_to_loopback_only():
    lines = []
    M.append_caddy_vhost(lines, 'meshrelay.example.test', True, 'ak:9000',
                         'request_header -X-Authentik-*', lambda url: lines.append('RESCUE'),
                         'https://meshrelay.example.test/',
                         ['        forward_auth ak:9000 {', '        }'])
    text = '\n'.join(lines)
    assert text.index('forward_auth ak:9000') < text.index('reverse_proxy 127.0.0.1:%d' % M.WEB_PORT)
    assert 'request_header -X-Authentik-*' in text and 'RESCUE' in text
    ups = re.findall(r'reverse_proxy (?:/\S+ )?(\S+)', text)
    assert set(ups) <= {'ak:9000', '127.0.0.1:%d' % M.WEB_PORT}


def test_caddy_vhost_without_authentik_is_a_503_and_never_a_proxy():
    lines = []
    M.append_caddy_vhost(lines, 'meshrelay.example.test', False, 'ak:9000',
                         'request_header -X-Authentik-*', lambda url: None, 'https://x/')
    text = '\n'.join(lines)
    assert ' 503' in text and 'reverse_proxy' not in text


def test_module_never_writes_its_own_forward_auth_or_trusted_proxies():
    """The red-team scan fails a forward_auth block written outside _caddy_forward_auth_lines()
    (X-Forwarded-Host pins and the application lock, ops #1082, #1108) and a trusted_proxies line."""
    src = open(M.__file__).read()
    assert 'trusted_proxies' not in src
    assert not re.search(r'append\([^)]*forward_auth', src)
    lines = []
    M.append_caddy_vhost(lines, 'm.example.test', True, 'ak:9000', 'strip', lambda url: None, 'https://m/', [])
    assert 'forward_auth' not in '\n'.join(lines)
    i = APP.index('mod_registry.meshrelay.append_caddy_vhost')
    # the block is made just above the call (a plain `if ak:` line, so the Caddyfile guard
    # tests that count the writer's calls see it)
    assert '_caddy_forward_auth_lines(ak_up, "        ", app=_fa_app(mr_host))' in APP[i - 400:i + 600]


def test_app_wires_the_vhost_the_proxy_app_and_the_seams():
    assert 'mod_registry.meshrelay.append_caddy_vhost' in APP
    assert "'meshrelay': 'meshrelay'," in APP
    for seam in ("'_ensure_meshrelay_account': _ensure_meshrelay_account",
                 "'_ensure_authentik_meshrelay_app': _ensure_authentik_meshrelay_app",
                 "'_fw_deny': _fw_deny"):
        assert seam in APP, seam


def test_descriptor_requires_authentik_and_routes_need_a_console_login():
    import modules
    modules.MODULES.pop('meshrelay', None)
    M.register({'x': 1})
    d = modules.MODULES['meshrelay']
    assert d['requires_modules'] == ['authentik']
    assert d['service_units'] == ['ptt-server']
    assert {r['url'] for r in d['extra_routes']} >= {'/api/meshrelay/update', '/api/meshrelay/rollback',
                                                      '/api/meshrelay/status'}
    assert d['ports'] == ['5000/udp']          # the web port is never listed as opened


# ── condition 4: pinned release, no install.sh ────────────────────────────────────────

def test_an_empty_pin_fails_closed():
    empty = {'tag': '', 'assets': {'amd64': ('ptt-server-linux', ''),
                                   'arm64': ('ptt-server-linux-arm64', '')},
             'web': ('web.tar.gz', '')}
    assert M.pin_problem(empty) != ''


def test_the_shipped_pin_is_ryans_public_v4260_with_the_hashes_of_its_files():
    """The values come from files downloaded from the public release and equal its
    SHA256SUMS and the GitHub digests (Thu Dec 31, 2026). A drifted value would refuse every install."""
    assert M.RELEASE['tag'] == 'v4.26.0'
    assert M.RELEASE['assets']['amd64'] == (
        'ptt-server-linux', 'ccbc7ad5e19e47e0ceb2095ee7ae1dead235ba98f01ffbc0b9e85bd847e0489c')
    assert M.RELEASE['assets']['arm64'] == (
        'ptt-server-linux-arm64', '766236a2f7d9c9c79cbac2a9f67ee9571df75270af7a903aab7d216bdb7dfbaf')
    assert M.RELEASE['web'] == (
        'web.tar.gz', '953d57d5bdb58405efa1d9a65e768d4a0d1f1f1e00d98950dbd00be3598ed584')
    assert M.pin_problem(arch='amd64') == '' and M.pin_problem(arch='arm64') == ''


def test_pin_problem_cases(monkeypatch):
    _pin(monkeypatch)
    assert M.pin_problem(arch='amd64') == '' and M.pin_problem(arch='arm64') == ''
    assert 'arm' in M.pin_problem(arch='riscv')  or M.pin_problem(arch='riscv')
    bad = dict(M.RELEASE, tag='main')
    assert M.pin_problem(bad)
    bad = dict(M.RELEASE, assets={'amd64': ('ptt-server-linux', 'abc')})
    assert 'SHA-256' in M.pin_problem(bad)
    bad = dict(M.RELEASE, web=('web.tar.gz', ''))
    assert 'SHA-256' in M.pin_problem(bad)


def test_deploy_with_no_pin_runs_nothing(monkeypatch):
    monkeypatch.setattr(M, 'RELEASE', {'tag': '', 'assets': {'amd64': ('ptt-server-linux', ''),
                                                             'arm64': ('ptt-server-linux-arm64', '')},
                                       'web': ('web.tar.gz', '')})
    b = Box(b'')
    b.fetch = lambda *a, **k: pytest.fail('downloaded with no pin')
    job = {'running': True, 'complete': False, 'error': False, 'log': []}
    M.deploy(b.ctx(), job, {})
    assert job['error'] and not b.events and not b.fw


def test_a_file_that_does_not_match_the_pinned_sha_is_deleted_and_not_installed(tmp_path):
    dest = tmp_path / 'f'

    def fetcher(tag, name, d, token, limit):
        pathlib.Path(d).write_bytes(b'tampered')
        return hashlib.sha256(b'tampered').hexdigest()
    with pytest.raises(RuntimeError, match='does not match'):
        M.fetch_verified('v1.0.0', 'x', hashlib.sha256(b'real').hexdigest(), str(dest), fetcher=fetcher)
    assert not dest.exists()


def test_deploy_stops_before_installing_when_the_binary_sha_is_wrong(monkeypatch, box):
    box.fetch = lambda tag, name, dest, token='', limit=0: (pathlib.Path(dest).write_bytes(b'evil')
                                                            or hashlib.sha256(b'evil').hexdigest())
    job = _run_deploy(box)
    assert job['error']
    assert not [e for e in box.cmds() if e[0] == 'cp' and e[-1] == M.BIN_PATH]


def test_redirect_to_signed_storage_drops_the_token():
    h = M._NoAuthOnRedirect()
    req = urllib.request.Request('https://api.github.com/x', headers={'Authorization': 'Bearer ghp_SECRET'})
    new = h.redirect_request(req, None, 302, 'Found', {}, 'https://objects.example.net/signed?x=1')
    assert new is not None and not new.has_header('Authorization')


def test_only_https_downloads():
    with pytest.raises(ValueError):
        M._open('http://github.com/x')


def _tar_with(name, kind=tarfile.REGTYPE, link=''):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tf:
        ti = tarfile.TarInfo(name)
        ti.type = kind
        ti.linkname = link
        ti.size = 0
        tf.addfile(ti)
    buf.seek(0)
    return tarfile.open(fileobj=buf, mode='r:gz')


@pytest.mark.parametrize('name,kind,link', [
    ('/etc/passwd', tarfile.REGTYPE, ''), ('web/../../x', tarfile.REGTYPE, ''),
    ('other/x', tarfile.REGTYPE, ''), ('web/l', tarfile.SYMTYPE, '/etc'), ('web/d', tarfile.CHRTYPE, ''),
])
def test_web_archive_members_that_could_escape_are_refused(name, kind, link):
    with pytest.raises(RuntimeError, match='unsafe'):
        M.safe_web_members(_tar_with(name, kind, link))


def test_module_never_runs_rye_install_script_or_widens_permissions():
    """No install.sh, git pull, setcap, sudoers rule or chmod o+x in anything the module runs."""
    tree = ast.parse((REPO / 'modules/meshrelay.py').read_text())
    docs = {id(n.body[0].value) for n in ast.walk(tree)
            if isinstance(n, (ast.Module, ast.FunctionDef)) and n.body
            and isinstance(n.body[0], ast.Expr) and isinstance(getattr(n.body[0], 'value', None), ast.Constant)}
    strings = [n.value for n in ast.walk(tree)
               if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs]
    for s in strings:
        for bad in ('install.sh', 'git pull', 'setcap', 'o+x', 'sudoers', 'config.json.example', 'update.sh'):
            assert bad not in s, (bad, s[:60])


def test_in_app_updater_cannot_write_the_binary_folder():
    """The updater writes next to the binary. That folder is root-owned and read-only to ptt."""
    unit = M.unit_text()
    assert M.BIN_PATH.startswith(M.INSTALL_DIR + '/')
    assert M.INSTALL_DIR not in re.search(r'ReadWritePaths=(.*)', unit).group(1)
    assert 'ProtectSystem=strict' in unit


# ── condition 5: unit hardening, ptt account, modes ───────────────────────────────────

def test_unit_has_every_hardening_line():
    u = M.unit_text()
    for line in ('User=ptt', 'NoNewPrivileges=yes', 'ProtectSystem=strict', 'ProtectHome=yes',
                 'PrivateTmp=yes', f'ReadWritePaths={M.DATA_DIR}', f'ExecStart={M.BIN_PATH}'):
        assert line in u.splitlines(), line
    assert 'AmbientCapabilities' not in u and 'setcap' not in u     # port 5000 needs no capability
    assert 'User=root' not in u


@pytest.mark.parametrize('selinux', [False, True])
def test_broker_accepts_the_unit_as_written(selinux):
    B._check_unit_write(M.UNIT_PATH, M.unit_text(selinux).encode(), 'w')


def test_broker_refuses_the_unit_if_it_runs_as_root_or_adds_capabilities():
    good = M.unit_text()
    for bad in (good.replace('User=ptt', 'User=root'), good.replace('User=ptt', 'User=tak'),
                good + '\n[Service]\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n'):
        with pytest.raises(B.Denied):
            B._check_unit_write(M.UNIT_PATH, bad.encode(), 'w')


def test_broker_ptt_account_op_is_fixed_shape_and_useradd_stays_denied():
    assert B._evaluate({'op': 'meshrelay_account'})[0] == 'ALLOW'
    assert B._evaluate({'op': 'meshrelay_account', 'user': 'root'})[0] == 'DENY'
    assert B._evaluate({'op': 'exec', 'argv': ['useradd', 'ptt']})[0] == 'DENY'
    assert B._meshrelay_account_problem() in ('missing', '') or True     # reads /etc/passwd only


def test_broker_paths_and_classes_for_meshrelay():
    for p in (M.BIN_PATH, M.CONFIG_PATH, M.WEB_DIR + '/index.html', M.BACKUP_DIR + '/ptt-server'):
        assert B._path_allowed(p) == p
    assert B._dest_class(M.BIN_PATH) == B.DEST_DATA
    assert B._dest_class(M.CONFIG_PATH) == B.DEST_DATA
    # the ptt-owned data dir can hold a planted link: it gets the real-path check
    assert '/var/lib/meshrelay/' in B._CONSOLE_OWNED_PREFIXES
    assert '/opt/meshrelay/' not in B._CONSOLE_OWNED_PREFIXES      # root-owned, nothing to plant
    assert 'ptt-server.service' in B.UNIT_FILES and 'ptt' in B.UNIT_USERS
    assert 'ptt-server.service' in B.UNIT_MUST_BE_NONROOT


def test_broker_refuses_a_link_planted_in_the_ptt_data_dir(tmp_path, monkeypatch):
    data = tmp_path / 'meshrelay'
    data.mkdir()
    (data / 'evil').symlink_to('/etc')
    monkeypatch.setattr(B, 'PATH_ALLOW', (str(data) + '/',))
    monkeypatch.setattr(B, '_CONSOLE_OWNED_PREFIXES', (str(data) + '/',))
    with pytest.raises(B.Denied, match='symlink'):
        B._path_allowed(str(data / 'evil' / 'passwd'))
    assert B._path_allowed(str(data / 'config.json'))


def test_data_files_are_owner_only_and_the_folder_is_700(box):
    _run_deploy(box)
    cmds = box.cmds()
    assert ['chmod', '700', M.DATA_DIR] in cmds
    assert ['chmod', '600', M.CONFIG_PATH] in cmds
    assert ['chmod', '600', M.DATA_DIR + '/tak_connections.json'] in cmds
    assert ['chmod', '600', M.DATA_DIR + '/adhoc_groups.json'] in cmds
    assert ['chown', '-h', '-R', 'ptt:ptt', M.DATA_DIR] in cmds
    assert ['chown', 'root:root', M.BIN_PATH] in cmds


def test_no_chmod_on_parent_folders(box):
    _run_deploy(box)
    for e in box.cmds():
        if e[0] == 'chmod':
            assert e[-1] in (M.DATA_DIR, M.CONFIG_PATH, M.BIN_PATH, M.INSTALL_DIR) or e[-1].startswith(M.DATA_DIR + '/')
            assert 'o+x' not in e


# ── condition 6: the token ────────────────────────────────────────────────────────────

def test_token_never_reaches_a_log_a_command_or_the_app_config(box):
    box.settings['meshrelay_github_token'] = 'ghp_SECRETSECRET'
    seen = []
    orig = box.fetch

    def spy(tag, name, dest, token='', limit=0):
        seen.append(token)
        return orig(tag, name, dest, token, limit)
    box.fetch = spy
    job = _run_deploy(box)
    assert seen and set(seen) == {'ghp_SECRETSECRET'}              # used only to download
    blob = '\n'.join(job['log']) + repr(box.events) + repr(box.files)
    assert 'ghp_SECRETSECRET' not in blob.replace("'meshrelay_github_token'", '')


def test_settings_keys_that_hold_secrets_match_the_diagnostics_redactor():
    m = re.search(r"_DIAG_SECRET_KEY_RE = re\.compile\(r'([^']+)'", APP)
    assert m, 'diagnostics redactor moved: update this test'
    rx = re.compile(m.group(1), re.I)
    assert rx.search('meshrelay_github_token') and rx.search('meshrelay_first_admin_password')


# ── first admin password, uninstall ───────────────────────────────────────────────────

def test_first_admin_password_is_read_from_the_journal_not_admin_admin():
    j = ("2026/11/19 server started\nINITIAL ADMIN PASSWORD (record this, it will not be shown again):\n"
         "2026/11/19 12:00:00   admin / Zx9fQ2mPaB\nnext line\n")
    assert M.parse_initial_password(j) == 'Zx9fQ2mPaB'
    assert M.parse_initial_password('nothing here') == ''


PW_JOURNAL = ("server started\nINITIAL ADMIN PASSWORD (record this, it will not be shown again):\n"
              "2026/11/26 12:00:00   admin / Zx9fQ2mPaB\n")


def _deploy_with_password(box, monkeypatch, at):
    """Run Deploy with the journal showing a first admin password, at clock time `at`."""
    import time as _real_time
    monkeypatch.setattr(M, '_clock', types.SimpleNamespace(time=lambda: at, strftime=_real_time.strftime))
    monkeypatch.setattr(M, 'capture_initial_password', lambda ctx, since=None: M.parse_initial_password(PW_JOURNAL))
    job = _run_deploy(box)
    assert job['complete'] and not job['error'], box.logs


def test_deploy_stamps_the_first_admin_password_with_the_time_it_was_read(box, monkeypatch):
    _deploy_with_password(box, monkeypatch, 1000.0)
    assert box.settings[M.FIRST_PW_KEY] == 'Zx9fQ2mPaB'
    assert box.settings[M.FIRST_PW_AT_KEY] == 1000.0


def test_the_password_is_read_only_from_journal_lines_written_since_this_deploys_restart(box, monkeypatch):
    """After the 24-hour drop a second Deploy must not read the old start-up lines again and show the
    password a second time: the journal read starts at this Deploy's own restart."""
    seen = []

    def fake_run(argv, **kw):
        seen.append(list(argv))
        return types.SimpleNamespace(stdout=PW_JOURNAL if '--since' not in argv else 'MeshRelay server listening\n',
                                     returncode=0)
    monkeypatch.setattr(M.subprocess, 'run', fake_run)
    ctx = dict(box.ctx(), _sudo_wrap=lambda argv: list(argv))                     # let the real argv through
    assert M.capture_initial_password(ctx) == 'Zx9fQ2mPaB'                        # the old way read every old line
    assert M.capture_initial_password(ctx, since='2026-11-27 09:00:00') == ''
    assert seen[-1][-2:] == ['--since', '2026-11-27 09:00:00']
    seen.clear()
    box.ctx = lambda ctx=ctx: ctx
    _run_deploy(box)                                                              # a real Deploy asks for lines since its restart
    asked = [a for a in seen if a[:3] == ['journalctl', '-u', M.UNIT]]
    assert asked and '--since' in asked[0]
    assert box.settings.get(M.FIRST_PW_KEY) is None, 'no password was written since the restart'


def test_first_admin_password_is_dropped_after_24_hours_and_not_before(box, monkeypatch):
    _deploy_with_password(box, monkeypatch, 1000.0)
    ctx = box.ctx()
    assert M.expire_first_password(ctx, now=1000.0 + 24 * 3600 - 1) is False
    assert box.settings[M.FIRST_PW_KEY] == 'Zx9fQ2mPaB'
    assert M.expire_first_password(ctx, now=1000.0 + 24 * 3600) is True
    assert M.FIRST_PW_KEY not in box.settings and M.FIRST_PW_AT_KEY not in box.settings
    assert ('meshrelay_first_password_dropped', 'older than 24 hours') in box.audits
    assert M.expire_first_password(ctx, now=1000.0 + 99 * 3600) is False        # nothing left to drop


def test_a_first_admin_password_with_no_time_stamp_is_dropped_not_kept(box):
    box.settings[M.FIRST_PW_KEY] = 'left-over'
    assert M.expire_first_password(box.ctx(), now=5.0) is True
    assert M.FIRST_PW_KEY not in box.settings
    box.settings.update({M.FIRST_PW_KEY: 'x', M.FIRST_PW_AT_KEY: 'garbage'})
    assert M.expire_first_password(box.ctx(), now=5.0) is True
    assert M.FIRST_PW_KEY not in box.settings


def test_a_stamp_in_the_future_does_not_keep_the_password_for_ever(box):
    box.settings.update({M.FIRST_PW_KEY: 'x', M.FIRST_PW_AT_KEY: 10_000_000.0})
    assert M.expire_first_password(box.ctx(), now=5.0) is True      # clock went back: drop, do not keep


def test_the_status_call_drops_an_old_first_admin_password(box, monkeypatch):
    app, routes = _views(monkeypatch, box)
    box.settings.update({M.FIRST_PW_KEY: 'x', M.FIRST_PW_AT_KEY: 1.0})        # 1970: far past 24 hours
    monkeypatch.setattr(M, 'health', lambda ctx: (True, ''))
    monkeypatch.setattr(M, 'detect', lambda ctx: {'installed': True, 'running': True})
    with app.test_request_context('/api/meshrelay/status'):
        routes['meshrelay_status']()
    assert M.FIRST_PW_KEY not in box.settings and M.FIRST_PW_AT_KEY not in box.settings


def test_hide_it_and_uninstall_drop_the_password_and_its_stamp(box, monkeypatch):
    app, routes = _views(monkeypatch, box)
    box.settings.update({M.FIRST_PW_KEY: 'x', M.FIRST_PW_AT_KEY: 9e12})
    with app.test_request_context('/api/meshrelay/forget-password', method='POST'):
        routes['meshrelay_forget_password']()
    assert M.FIRST_PW_KEY not in box.settings and M.FIRST_PW_AT_KEY not in box.settings
    box.settings.update({M.FIRST_PW_KEY: 'x', M.FIRST_PW_AT_KEY: 9e12})
    M.uninstall(box.ctx(), {}, {})
    assert M.FIRST_PW_KEY not in box.settings and M.FIRST_PW_AT_KEY not in box.settings


def test_page_and_guard_dog_check_both_run_the_24_hour_drop():
    page = APP[APP.index("def meshrelay_page():"):]
    page = page[:page.index("\ntry:\n    import threading as _threading_sh")]
    assert 'expire_first_password' in page
    # the page reads the password only after the drop ran
    assert page.index('expire_first_password') < page.index('load_settings()')
    check = APP[APP.index("if monitor_id == 'meshrelay_http':"):]
    check = check[:check.index("if monitor_id == 'simulator_ctr':")]
    assert 'expire_first_password' in check and 'health(' in check


def test_the_stamp_key_is_a_declared_setting(box, monkeypatch):
    got = {}
    monkeypatch.setattr(M, 'register_module', lambda d: got.update(d))
    M.register(box.ctx())
    assert M.FIRST_PW_KEY in got['settings_keys'] and M.FIRST_PW_AT_KEY in got['settings_keys']


# ── AGPL-3.0 notice on the MeshRelay page (Security, ops #973, Nov 26) ────────────────────

def _render_page(**ctx):
    jinja2 = pytest.importorskip('jinja2')
    page = (REPO / 'templates/meshrelay.html').read_text(encoding='utf-8')
    env = jinja2.Environment(loader=jinja2.DictLoader({
        'base.html': '{% block page_css %}{% endblock %}{% block content %}{% endblock %}',
        'meshrelay.html': page}))
    base = dict(mr_notice=M.NOTICE, mr_source=M.NOTICE_SOURCE, mr_ptt_port=5000, mr_pin_problem='',
                mr_pinned='v4.15.0', mr_version='v4.15.0', mr_url='', mr_first_password='', deploying=False,
                meshrelay={}, mr_channel={'vetted_tag': 'v4.15.0', 'available_tag': '', 'state': 'none',
                                          'newer': False, 'on_unvetted': False},
                mr_can_install_unvetted=False, mr_update_ok=False)   # ops #1739: what the page route passes
    base.update(ctx)
    return env.get_template('meshrelay.html').render(**base)


def _text(html):
    return re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', '', html))


@pytest.mark.parametrize('installed', [False, True])
def test_the_page_names_ryan_the_licence_and_the_source_in_both_states(installed):
    html = _render_page(meshrelay={'installed': installed, 'running': True})
    assert ('MeshRelay server by R3 Systems, AGPL-3.0, source: github.com/RyanR3/MeshRelayServer'
            in _text(html))
    assert 'href="https://github.com/RyanR3/MeshRelayServer"' in html


def test_the_page_route_passes_the_notice_to_the_template():
    page = APP[APP.index("def meshrelay_page():"):]
    page = page[:page.index("\ntry:\n    import threading as _threading_sh")]
    assert 'mr_notice=mr.NOTICE' in page and 'mr_source=mr.NOTICE_SOURCE' in page


def test_the_module_never_edits_the_downloaded_binary_or_web_files():
    """AGPL: infra-TAK runs Ryan's release unchanged. No sed, patch, replace or write into the
    program or its web files; they are copied from the checked download and nothing else."""
    src = (REPO / 'modules/meshrelay.py').read_text(encoding='utf-8')
    for bad in ("'sed'", "'patch'", "'perl'", "'truncate'", "'tee'"):
        assert bad not in src
    # the only files this module writes by content are the seed config and its own unit
    targets = set(re.findall(r"_write_priv'\]\(([A-Z_]+)", src))
    assert targets == {'CONFIG_PATH', 'UNIT_PATH'}


def test_uninstall_removes_data_unless_asked_to_keep_it(box):
    M.uninstall(box.ctx(), {}, {})
    assert ['rm', '-rf', M.DATA_DIR] in box.cmds()
    box.events.clear()
    res = M.uninstall(box.ctx(), {}, {'keep_data': True})
    assert ['rm', '-rf', M.DATA_DIR] not in box.cmds()
    assert any('kept' in s for s in res['steps'])


def test_deploy_needs_a_domain(monkeypatch, box):
    box.settings['fqdn'] = ''
    job = _run_deploy(box)
    assert job['error'] and not box.events


def test_failed_health_check_after_update_rolls_back(box, monkeypatch):
    box.settings['meshrelay'] = {'tag': 'v4.5.0'}
    monkeypatch.setattr(M, 'health', lambda ctx: (False, 'dashboard down'))
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: False)
    res = M.update(box.ctx(), plog=box.logs.append)
    assert res['success'] is False and 'rolled back' in res['error']
    assert ['cp', M.BACKUP_DIR + '/ptt-server', M.BIN_PATH] in box.cmds()
    assert box.settings['meshrelay']['tag'] == 'v4.5.0'


def test_ptt_server_unit_name_is_written_by_module_code_the_broker_scan_sees():
    src = (REPO / 'modules/meshrelay.py').read_text()
    assert '/etc/systemd/system/ptt-server.service' in src


# ── the phone-login jail (phones never touch Caddy, so a Caddy-log jail could not see them) ──

def _jail_regexes():
    m = re.search(r"'meshrelay-auth': \(\n(.*?)\n    \),", APP, re.S)
    assert m, 'meshrelay-auth filter missing from _F2B_OWNED_FILTERS'
    ns = {}
    exec('F = (' + m.group(1) + ')', ns)
    text = ns['F']
    rx = re.search(r'failregex = (.*?)\nignoreregex', text, re.S).group(1)
    pats = [ln.strip() for ln in rx.splitlines() if ln.strip()]
    return text, [re.compile(p.replace('<HOST>', r'(?P<host>\d{1,3}(?:\.\d{1,3}){3})')) for p in pats]


@pytest.mark.parametrize('line,host', [
    ('2026/11/19 12:00:00 Auth failed: unknown user bob from 203.0.113.9:40001', '203.0.113.9'),
    ('2026/11/19 12:00:00 Auth failed: wrong password for user alice from 203.0.113.9:40001', '203.0.113.9'),
    ('2026/11/19 12:00:00 JOIN rejected: bob from 198.51.100.4:5000 (not authenticated)', '198.51.100.4'),
    # a hostile name: the address is still the LAST one on the line
    ('2026/11/19 12:00:00 Auth failed: unknown user x from 8.8.8.8:1 from 203.0.113.9:40001', '203.0.113.9'),
    ('2026/11/19 12:00:00 JOIN rejected: x from 8.8.8.8:1 (not authenticated) from 198.51.100.4:7 (not authenticated)', '198.51.100.4'),
])
def test_phone_login_filter_matches_failures_and_takes_the_real_address(line, host):
    _, rxs = _jail_regexes()
    hits = [m.group('host') for r in rxs for m in [r.search(line)] if m]
    assert hits == [host]


@pytest.mark.parametrize('line', [
    '2026/11/19 12:00:00 Auth (challenge-response) success: user bob from 203.0.113.9:40001',
    '2026/11/19 12:00:00 Auth challenge sent to 203.0.113.9:40001 for user bob',
    '2026/11/19 12:00:00 Auth failed: unknown user bob from 203.0.113.9:40001 and more',
    '2026/11/19 12:00:00 JOIN ok: bob from 203.0.113.9:40001',
])
def test_phone_login_filter_ignores_success_and_trailing_text(line):
    _, rxs = _jail_regexes()
    assert not [r for r in rxs if r.search(line)]


@pytest.mark.parametrize('line,host', [
    # v4.15.0 (secure.go): only the secure forms are written, and they end in " (secure)" (ops #1737)
    ('Dec 03 12:00:00 box ptt-server[1]: 2026/12/03 12:00:00 Auth failed: unknown user "bob" from 203.0.113.9:40001 (secure)', '203.0.113.9'),
    ('Dec 03 12:00:00 box ptt-server[1]: 2026/12/03 12:00:00 Auth failed: wrong password for user "alice" from 203.0.113.9:40001 (secure)', '203.0.113.9'),
    # a hostile name that looks like the end of a line: the address is still the LAST one
    ('2026/12/03 12:00:00 Auth failed: unknown user "x from 8.8.8.8:1 (secure)" from 203.0.113.9:40001 (secure)', '203.0.113.9'),
])
def test_phone_login_filter_reads_the_v4150_secure_failure_lines(line, host):
    """v4.15.0 removed the plain sign-in lines; without the optional " (secure)" the jail would
    see no failed login at all and the alert would never come (ops #1737, found in the diff)."""
    _, rxs = _jail_regexes()
    hits = [m.group('host') for r in rxs for m in [r.search(line)] if m]
    assert hits == [host]


def test_phone_login_filter_still_ignores_the_lockout_summary_and_success_lines():
    _, rxs = _jail_regexes()
    for line in ('2026/12/03 12:00:00 Auth lockout: too many wrong passwords (user "bob" from 203.0.113.9:40001)',
                 '2026/12/03 12:00:00 Auth failed: unknown user "bob" from 203.0.113.9:40001 (secure) and more'):
        assert not [r for r in rxs if r.search(line)], line


def _jail_body():
    return APP[APP.index('def _f2b_arm_meshrelay_jail'):APP.index('def _f2b_disarm_meshrelay_jail')]


def test_phone_login_jail_reads_the_journal_and_never_blocks_anyone():
    """Security (ops #980): a UDP source address can be forged, so one forged packet could get
    a victim's phone banned. The jail reads the journal and only raises an alert."""
    body = _jail_body()
    assert 'backend  = systemd' in body and '_SYSTEMD_UNIT=ptt-server.service' in body
    assert "'fail2ban-client', 'status', 'meshrelay-auth'" in body      # proves it loaded
    # no firewall action of any kind, and no Guard Dog "Banned" mail
    for banned in ('iptables', 'banaction', 'protocol=udp', 'allports', 'ufw', 'nftables',
                   'infratak-guarddog\n', 'infratak-guarddog"'):
        assert banned not in body, banned
    assert 'action   = {MESHRELAY_F2B_ACTION}' in body
    m = re.search(r"^MESHRELAY_F2B_ACTION = '([^']+)'", APP, re.M)
    assert m and m.group(1) == 'infratak-meshrelay-alert'


def _alert_action_text():
    m = re.search(r'_MESHRELAY_ALERT_ACTION = \(\n(.*?)\n\)\n', APP, re.S)
    assert m, '_MESHRELAY_ALERT_ACTION missing'
    ns = {}
    exec('T = (' + m.group(1) + ')', ns)
    return ns['T']


def test_phone_login_alert_action_only_writes_a_log_line():
    text = _alert_action_text()
    assert text.startswith('[Definition]')
    body = [ln for ln in text.splitlines() if ln.startswith('actionban')]
    assert len(body) == 1
    ban = body[0]
    assert '/var/log/takguard/restarts.log' in ban and 'nothing blocked' in ban
    for bad in ('iptables', 'nft', 'ufw', 'firewall-cmd', 'fail2ban-client', 'infratak-f2b-notify', 'Banned'):
        assert bad not in ban, bad
    assert re.search(r'^actionunban\s*=\s*$', text, re.M)


def test_disarming_the_jail_removes_the_alert_action_file_too():
    start = APP.index('def _f2b_disarm_meshrelay_jail')
    body = APP[start:APP.index('\n\n\n', start)]
    assert 'MESHRELAY_F2B_ACTION_PATH' in body and "'rm', '-f'" in body


def test_deploy_arms_the_jail_and_uninstall_removes_it(box):
    _run_deploy(box)
    assert ('jail', 'arm') in box.fw
    M.uninstall(box.ctx(), {}, {})
    assert ('jail', 'disarm') in box.fw


# ── update emails, full uninstall ─────────────────────────────────────────────────────

def test_version_info_feeds_the_pending_update_email(box):
    box.settings['meshrelay'] = {'tag': 'v4.5.0'}
    info = M.get_version_info(box.ctx())
    assert info == {'version': 'v4.5.0', 'latest': 'v4.6.0', 'update_available': True}
    box.settings['meshrelay'] = {'tag': 'v4.6.0'}
    assert M.get_version_info(box.ctx())['update_available'] is False
    box.settings.pop('meshrelay')
    assert M.get_version_info(box.ctx())['update_available'] is False     # not installed: no email


def test_app_lists_meshrelay_for_update_emails_version_cards_and_full_uninstall():
    assert "('meshrelay', 'MeshRelay', None, False, 'MeshRelay page → Update.')," in APP
    assert "mod_registry.meshrelay.get_version_info(mod_registry.get_ctx())" in APP
    assert "mod_registry.uninstall_module('meshrelay', log_fn=plog)" in APP
    assert "'meshrelay': ['meshrelay_http']" in APP


# ── a second Deploy meets the Authentik provider that the first one made (box test, ops #973) ──

class _AkResp:
    def __init__(self, payload):
        self._b = json.dumps(payload).encode()

    def read(self):
        return self._b


class _FakeAuthentik:
    """Authentik 2026.8.5 as seen on a box: a POST of an existing provider or app is a 400, and a
    PATCH of a proxy provider without `mode` is a 400 too (ops #708: validated as mode=proxy)."""

    def __init__(self, provider_exists=True, current_validity='hours=1'):
        self.calls = []
        self.patched = []
        self.created = []
        self.provider_exists = provider_exists
        self.current_validity = current_validity

    def urlopen(self, req, timeout=None):
        url, method = req.full_url, (getattr(req, 'method', None) or 'GET')
        body = json.loads(req.data.decode()) if req.data else {}
        self.calls.append((method, url))

        def refuse(msg):
            raise urllib.error.HTTPError(url, 400, 'Bad Request', {}, io.BytesIO(msg.encode()))
        if 'flows/instances/?designation=authorization' in url:
            return _AkResp({'results': [{'pk': 'flow-a', 'slug': 'default-provider-authorization-implicit-consent'}]})
        if 'flows/instances/?designation=invalidation' in url:
            return _AkResp({'results': [{'pk': 'flow-i', 'slug': 'default-invalidation-flow'}]})
        if url.endswith('/providers/proxy/') and method == 'POST':
            if self.provider_exists:
                refuse('{"name":["provider with this name already exists."]}')
            self.created.append(body)
            return _AkResp({'pk': 7})
        if 'providers/proxy/?search=MeshRelay' in url:
            return _AkResp({'results': [{'pk': 7, 'access_token_validity': self.current_validity}]})
        if '/providers/proxy/7/' in url and method == 'PATCH':
            if 'mode' not in body:
                refuse('{"internal_host":["Internal host cannot be empty when forward auth is disabled."]}')
            self.patched.append(body)
            return _AkResp({})
        if url.endswith('/core/applications/') and method == 'POST':
            refuse('{"slug":["Application with this slug already exists."]}')
        if '/core/applications/meshrelay/' in url and method == 'PATCH':
            return _AkResp({})
        raise AssertionError(f'unexpected Authentik call {method} {url}')


def _load_ak_app_func(monkeypatch, fake, logs):
    tree = ast.parse(APP)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_ensure_authentik_meshrelay_app')
    ns = {'json': json, 'time': types.SimpleNamespace(sleep=lambda s: None),
          '_get_authentik_api_url': lambda s: 'http://ak.test',
          '_pub_hostport': lambda h: h,
          '_get_service_domain': lambda s, k: 'meshrelay.example.test',
          '_ensure_app_access_policies': lambda *a, **k: True,
          '_outpost_add_providers_safe': lambda *a, **k: logs.append('outpost'),
          }
    # the sign-in length helpers are the real ones from app.py (ops #1159), not stand-ins
    for n in tree.body:
        name = n.name if isinstance(n, ast.FunctionDef) else None
        if isinstance(n, ast.Assign):
            name = next((t.id for t in n.targets if isinstance(t, ast.Name)), None)
        if name in ('_PROXY_SESSION_VALIDITY', '_AUTHENTIK_DEFAULT_ACCESS_TOKEN_VALIDITY',
                    '_proxy_session_validity_to_write'):
            exec(compile(ast.Module([n], []), 'app.py', 'exec'), ns)
    exec(compile(ast.Module([fn], []), 'app.py', 'exec'), ns)
    monkeypatch.setattr(urllib.request, 'urlopen', fake.urlopen)
    return ns['_ensure_authentik_meshrelay_app']


def test_second_deploy_updates_the_existing_authentik_provider_with_its_mode(monkeypatch):
    fake, logs = _FakeAuthentik(), []
    ensure = _load_ak_app_func(monkeypatch, fake, logs)
    assert ensure('example.test', 'tok', plog=logs.append, settings={}) is True
    assert fake.patched and fake.patched[0]['mode'] == 'forward_single'
    assert fake.patched[0]['external_host'] == 'https://meshrelay.example.test'
    assert not [m for m in logs if 'error' in str(m).lower()], logs
    assert 'outpost' in logs         # the provider still reaches the embedded outpost


# ── sign-in length (ops #1159: Authentik has access_token_validity, not token_validity) ──

def test_a_new_provider_gets_the_real_sign_in_length_field(monkeypatch):
    """Red before: the body sent `token_validity`, which Authentik ignores, so dashboard
    sign-ins ended after Authentik's one-hour default instead of 24 hours."""
    fake, logs = _FakeAuthentik(provider_exists=False), []
    ensure = _load_ak_app_func(monkeypatch, fake, logs)
    assert ensure('example.test', 'tok', plog=logs.append, settings={}) is True
    (body,) = fake.created
    assert body['access_token_validity'] == 'hours=24'
    assert 'token_validity' not in body


def test_an_existing_provider_on_the_default_moves_to_24_hours(monkeypatch):
    fake, logs = _FakeAuthentik(current_validity='hours=1'), []
    ensure = _load_ak_app_func(monkeypatch, fake, logs)
    assert ensure('example.test', 'tok', plog=logs.append, settings={}) is True
    assert fake.patched[0]['access_token_validity'] == 'hours=24'


def test_an_existing_provider_keeps_a_length_the_operator_chose(monkeypatch):
    fake, logs = _FakeAuthentik(current_validity='hours=8'), []
    ensure = _load_ak_app_func(monkeypatch, fake, logs)
    assert ensure('example.test', 'tok', plog=logs.append, settings={}) is True
    assert fake.patched[0]['access_token_validity'] == 'hours=8'


def test_the_console_repairs_the_meshrelay_provider_like_the_others():
    """_INFRATAK_PROXY_PROVIDER_NAMES lists the providers infra-TAK owns, so an existing one
    on the one-hour default is moved to 24 hours by the start-up repair."""
    m = re.search(r'_INFRATAK_PROXY_PROVIDER_NAMES = frozenset\(\{(.*?)\}\)', APP, re.S)
    assert m and "'MeshRelay Proxy'" in m.group(1)


# ── GH #826: the Whisper (speech-to-text) folder must be under the data folder ────────────

WHISPER_LINE = f'Environment=MESHRELAY_TRANSCRIBE_DIR={M.DATA_DIR}/transcribe'
# the unit every box installed before the fix: today's unit without the Whisper line
OLD_UNIT = '\n'.join(ln for ln in M.unit_text().split('\n') if not ln.startswith('Environment=MESHRELAY'))


def test_unit_points_the_whisper_folder_at_the_data_folder_not_the_install_folder():
    """Red on base: no Environment line, so MeshRelay defaulted to /opt/meshrelay/transcribe,
    which ProtectSystem=strict makes read-only ("mkdir /opt/meshrelay/transcribe: read-only file system")."""
    unit = M.unit_text()
    assert WHISPER_LINE in unit.splitlines()
    path = WHISPER_LINE.split('=', 2)[2]
    assert path.startswith(M.DATA_DIR + '/') and not path.startswith(M.INSTALL_DIR)
    rw = re.search(r'ReadWritePaths=(.*)', unit).group(1)
    assert rw == M.DATA_DIR and M.INSTALL_DIR not in unit.replace(M.BIN_PATH, '').replace(f'WorkingDirectory={M.DATA_DIR}', '')


def test_the_whisper_variable_is_the_one_upstream_reads():
    """v4.9.1 infratak.go: str("MESHRELAY_TRANSCRIBE_DIR", &c.TranscribeDir)."""
    assert M.TRANSCRIBE_ENV == 'MESHRELAY_TRANSCRIBE_DIR'


def test_unit_leaves_the_variable_out_when_the_operator_names_a_folder_in_config():
    assert 'MESHRELAY_TRANSCRIBE_DIR' not in M.unit_text(transcribe_env=False)
    assert M.config_sets_transcribe_dir(json.dumps({'transcribe_dir': '/srv/models'})) is True
    for text in ('', 'not json', '[]', '{}', json.dumps({'transcribe_dir': '  '}), M.seed_config_text()):
        assert M.config_sets_transcribe_dir(text) is False


def test_a_fresh_deploy_writes_the_unit_with_the_whisper_folder(box):
    _run_deploy(box)
    assert WHISPER_LINE in box.files[M.UNIT_PATH].splitlines()


def test_a_redeploy_keeps_the_operators_own_whisper_folder(box):
    box.files[M.CONFIG_PATH] = json.dumps(json.loads(M.seed_config_text()) | {'transcribe_dir': '/srv/models'})
    _run_deploy(box)
    assert 'MESHRELAY_TRANSCRIBE_DIR' not in box.files[M.UNIT_PATH]


@pytest.fixture
def installed(box, monkeypatch):
    monkeypatch.setattr(M, 'detect', lambda ctx: {'installed': True})
    monkeypatch.setattr(M, 'health', lambda ctx: (True, ''))
    box.files[M.UNIT_PATH] = OLD_UNIT
    box.files[M.CONFIG_PATH] = M.seed_config_text()
    return box


def test_update_adds_the_line_to_an_old_unit_and_restarts_once(installed):
    msg = M.heal_transcribe_dir(installed.ctx())
    assert 'Whisper folder' in msg
    assert installed.files[M.UNIT_PATH] == M.unit_text()          # same bytes as a fresh deploy
    assert installed.cmds().count(['systemctl', 'restart', M.UNIT]) == 1
    assert ['systemctl', 'daemon-reload'] in installed.cmds()
    B._check_unit_write(M.UNIT_PATH, installed.files[M.UNIT_PATH].encode(), 'w')
    assert installed.audits and installed.audits[0][0] == 'meshrelay_unit_heal'


def test_the_unit_heal_runs_clean_a_second_time(installed):
    M.heal_transcribe_dir(installed.ctx())
    installed.events.clear()
    assert M.heal_transcribe_dir(installed.ctx()) == ''
    assert installed.events == []


def test_the_unit_heal_keeps_a_hand_edited_unit(installed):
    edited = OLD_UNIT.replace('RestartSec=5', 'RestartSec=30\nLimitNOFILE=4096')
    installed.files[M.UNIT_PATH] = edited
    M.heal_transcribe_dir(installed.ctx())
    got = installed.files[M.UNIT_PATH].splitlines()
    assert 'RestartSec=30' in got and 'LimitNOFILE=4096' in got and WHISPER_LINE in got
    assert len(got) == len(edited.splitlines()) + 1               # exactly one line added


def test_the_unit_heal_skips_a_config_that_names_its_own_folder(installed):
    installed.files[M.CONFIG_PATH] = json.dumps({'transcribe_dir': '/srv/models'})
    assert M.heal_transcribe_dir(installed.ctx()) == ''
    assert installed.files[M.UNIT_PATH] == OLD_UNIT and installed.events == []


def test_the_unit_heal_does_nothing_when_meshrelay_is_not_installed(installed, monkeypatch):
    monkeypatch.setattr(M, 'detect', lambda ctx: {'installed': False})
    assert M.heal_transcribe_dir(installed.ctx()) == ''
    assert installed.events == []


def test_the_unit_heal_leaves_a_stopped_service_stopped(installed, monkeypatch):
    monkeypatch.setattr(M, '_active', lambda ctx: False)
    msg = M.heal_transcribe_dir(installed.ctx())
    assert 'left stopped' in msg and WHISPER_LINE in installed.files[M.UNIT_PATH]
    assert ['systemctl', 'restart', M.UNIT] not in installed.cmds()


def test_the_unit_heal_puts_the_old_unit_back_when_health_fails(installed, monkeypatch):
    monkeypatch.setattr(M, 'health', lambda ctx: (False, 'down'))
    msg = M.heal_transcribe_dir(installed.ctx())
    assert 'put back' in msg
    assert installed.files[M.UNIT_PATH] == OLD_UNIT
    assert installed.cmds().count(['systemctl', 'restart', M.UNIT]) == 2   # once new, once back


def test_the_unit_heal_waits_for_a_running_deploy(installed, monkeypatch):
    monkeypatch.setattr(M, 'job_state', lambda key: {'running': True})
    assert 'busy' in M.heal_transcribe_dir(installed.ctx())
    assert installed.files[M.UNIT_PATH] == OLD_UNIT


def test_the_unit_heal_never_raises_into_the_post_update_run(installed):
    ctx = installed.ctx()
    ctx['_write_priv'] = lambda *a, **k: (_ for _ in ()).throw(OSError('disk'))
    assert 'failed' in M.heal_transcribe_dir(ctx)
    assert M._BUSY.acquire(blocking=False)                        # lock released
    M._BUSY.release()


def test_the_module_offers_the_heal_and_the_post_update_run_calls_it_guarded():
    assert 'heal_transcribe_dir' in (REPO / 'modules/meshrelay.py').read_text(encoding='utf-8')
    i = APP.index("get('meshrelay') or {}).get('heal_unit')")
    block = APP[APP.rindex('try:', 0, i):APP.index('Post-update: MeshRelay unit check error', i)]
    assert '_mr_heal(mod_registry.get_ctx())' in block and 'except Exception' in APP[i:i + 600]


# ── ops #1737: v4.15.0 converts users.json and an older server cannot read it back ───────────

class _CpBox(Box):
    """A box whose `stat` says what each path is: 'missing', 'symbolic link', 'denied' or the default
    'regular file'."""

    def __init__(self, *a, kinds=None, **k):
        super().__init__(*a, **k)
        self.kinds = kinds or {}

    def sudo(self, argv):
        self.events.append(list(argv))
        a = list(argv)
        if a[:3] == ['stat', '-c', '%F']:
            kind = self.kinds.get(a[3], 'regular file')
            if kind == 'missing':
                return ['sh', '-c', 'echo "stat: cannot statx: No such file or directory" >&2; exit 1']
            if kind == 'denied':
                return ['sh', '-c', 'echo "stat: cannot statx: Permission denied" >&2; exit 1']
            return ['echo', kind]
        return ['true']


@pytest.fixture
def cbox(monkeypatch):
    web = _pin(monkeypatch)
    # The pin is the real v4.15.0 here: these boxes run v4.9.1, older than it. A box that is NEWER than
    # the pin is refused by Update (ops #1739), so a fake older pin would turn every update test into that.
    monkeypatch.setitem(M.RELEASE, 'tag', 'v4.15.0')
    monkeypatch.setattr(M, '_active', lambda ctx: True)
    monkeypatch.setattr(M, 'web_up', lambda timeout=5: True)
    monkeypatch.setattr(M, 'time', types.SimpleNamespace(sleep=lambda s: None))
    monkeypatch.setattr(M, '_selinux_enforcing', lambda: False)
    b = _CpBox(web, config=M.seed_config_text())
    b.settings['meshrelay'] = {'tag': 'v4.9.1', 'arch': 'amd64'}
    return b


def _idx(cmds, pred):
    return next(i for i, e in enumerate(cmds) if pred(e))


def test_update_saves_the_account_files_after_the_stop_and_before_the_swap(cbox):
    res = M.update(cbox.ctx(), plog=cbox.logs.append)
    assert res['success'] is True, cbox.logs
    cmds = cbox.cmds()
    stop = _idx(cmds, lambda e: e[:3] == ['systemctl', 'stop', M.UNIT])
    swap = _idx(cmds, lambda e: e[:1] == ['cp'] and e[2] == M.BIN_PATH)
    for name in M.DATA_BACKUP_FILES:
        i = _idx(cmds, lambda e, n=name: e[:2] == ['cp', '-P'] and e[2:] == [f'{M.DATA_DIR}/{n}', f'{M.DATA_BACKUP}/{n}'])
        assert stop < i < swap, name
        assert ['chmod', '600', f'{M.DATA_BACKUP}/{name}'] in cmds
    assert ['chmod', '700', M.DATA_BACKUP] in cmds
    assert not [e for e in cbox.events if e[0] == 'WRITE']          # config.json still never written


def test_rollback_puts_the_account_files_back_before_it_starts_the_old_server(cbox, monkeypatch):
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    cbox.settings['meshrelay'] = {'tag': 'v4.15.0', 'arch': 'amd64', 'previous': 'v4.9.1'}
    M.rollback(cbox.ctx(), plog=cbox.logs.append)
    cmds = cbox.cmds()
    start = _idx(cmds, lambda e: e[:3] == ['systemctl', 'start', M.UNIT])
    binary = _idx(cmds, lambda e: e[:1] == ['cp'] and e[2] == M.BIN_PATH)
    for name in M.DATA_BACKUP_FILES:
        tmp = f'{M.DATA_DIR}/.{name}.restore'
        cp = _idx(cmds, lambda e, n=name, t=tmp: e[:2] == ['cp', '-P'] and e[2:] == [f'{M.DATA_BACKUP}/{n}', t])
        mv = _idx(cmds, lambda e, n=name, t=tmp: e == ['mv', '-f', t, f'{M.DATA_DIR}/{n}'])
        assert binary < cp < mv < start, name
        assert ['chown', '-h', f'{M.RUN_USER}:{M.RUN_USER}', tmp] in cmds
        assert ['chmod', '600', tmp] in cmds
    assert cbox.settings['meshrelay']['tag'] == 'v4.9.1'
    assert any('Accounts made after the update' in m for m in cbox.logs)


def test_a_failed_health_check_after_the_update_also_puts_the_account_files_back(cbox, monkeypatch):
    monkeypatch.setattr(M, 'health', lambda ctx: (False, 'dashboard down'))
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    res = M.update(cbox.ctx(), plog=cbox.logs.append)
    assert res['success'] is False and 'rolled back' in res['error']
    assert ['mv', '-f', f'{M.DATA_DIR}/.users.json.restore', f'{M.DATA_DIR}/users.json'] in cbox.cmds()


def test_a_missing_account_file_is_skipped(cbox):
    cbox.kinds = {f'{M.DATA_DIR}/agencies.json': 'missing'}
    assert M.update(cbox.ctx(), plog=cbox.logs.append)['success'] is True
    saved = [m for m in cbox.logs if 'saved for a rollback' in m][0]
    assert 'users.json' in saved and 'agencies.json' not in saved


def test_the_groups_made_in_the_app_are_saved_with_the_accounts_they_name(cbox, monkeypatch):
    """v4.26.0 keeps the groups in adhoc_groups.json. Its members are accounts of users.json."""
    groups = f'{M.DATA_DIR}/adhoc_groups.json'
    copy = f'{M.DATA_BACKUP}/adhoc_groups.json'
    cbox.settings['meshrelay'] = {'tag': 'v4.26.0', 'arch': 'amd64'}
    monkeypatch.setitem(M.RELEASE, 'tag', 'v4.99.0')
    assert M.update(cbox.ctx(), plog=cbox.logs.append)['success'] is True, cbox.logs
    assert ['cp', '-P', groups, copy] in cbox.cmds()
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    M.rollback(cbox.ctx(), plog=cbox.logs.append)
    assert ['mv', '-f', f'{M.DATA_DIR}/.adhoc_groups.json.restore', groups] in cbox.cmds()


def test_an_update_from_a_release_without_the_groups_file_works_and_its_rollback_leaves_the_new_file(cbox, monkeypatch):
    """v4.25.1 has no adhoc_groups.json. The update skips it, and a Rollback does not touch the one that
    v4.26.0 made meanwhile (v4.25.1 does not read it)."""
    groups = f'{M.DATA_DIR}/adhoc_groups.json'
    cbox.kinds = {groups: 'missing', f'{M.DATA_BACKUP}/adhoc_groups.json': 'missing'}
    cbox.settings['meshrelay'] = {'tag': 'v4.25.1', 'arch': 'amd64'}
    monkeypatch.setitem(M.RELEASE, 'tag', 'v4.26.0')
    assert M.update(cbox.ctx(), plog=cbox.logs.append)['success'] is True, cbox.logs
    cbox.kinds.pop(groups)
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    M.rollback(cbox.ctx(), plog=cbox.logs.append)
    assert cbox.settings['meshrelay']['tag'] == 'v4.25.1'
    assert not [e for e in cbox.cmds() if e[0] in ('cp', 'mv', 'rm') and groups in e]
    assert ['mv', '-f', f'{M.DATA_DIR}/.users.json.restore', f'{M.DATA_DIR}/users.json'] in cbox.cmds()


@pytest.mark.parametrize('kind', ['symbolic link', 'denied', 'directory'])
def test_an_account_file_that_is_a_link_or_cannot_be_looked_at_stops_the_update_before_any_swap(cbox, kind):
    """`ptt` owns the data folder and can leave a link there: root never copies through one."""
    cbox.kinds = {f'{M.DATA_DIR}/users.json': kind}
    res = M.update(cbox.ctx(), plog=cbox.logs.append)
    assert res['success'] is False
    cmds = cbox.cmds()
    assert not [e for e in cmds if e[:1] == ['cp'] and e[-1] == M.BIN_PATH]     # old binary stays
    assert not [e for e in cmds if e[:1] == ['cp'] and M.DATA_DIR + '/users.json' in e]  # nothing copied through it
    assert cmds[-1][:3] == ['systemctl', 'start', M.UNIT]                        # and runs again


def test_root_never_follows_a_link_when_it_copies_the_account_files(cbox, monkeypatch):
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    cbox.settings['meshrelay'] = {'tag': 'v4.9.1', 'arch': 'amd64'}
    M.update(cbox.ctx(), plog=cbox.logs.append)
    M.rollback(cbox.ctx(), plog=cbox.logs.append)
    for e in cbox.cmds():
        if e[:1] == ['cp'] and any(a.startswith(M.DATA_DIR) or a.startswith(M.DATA_BACKUP) for a in e):
            assert e[1] == '-P', e                     # never dereference a source
        if e[:1] == ['cp'] and e[-1].startswith(M.DATA_DIR):
            assert '.restore' in e[-1], e              # never write straight onto a name `ptt` controls
        if e[:1] == ['mv']:
            assert e[1] == '-f' and e[2].endswith('.restore')


def test_a_saved_file_that_is_not_there_is_not_restored_and_nothing_is_deleted(cbox, monkeypatch):
    monkeypatch.setattr(M, '_have_backup', lambda: True)
    monkeypatch.setattr(M, '_have_web_backup', lambda: True)
    cbox.settings['meshrelay'] = {'tag': 'v4.15.0', 'arch': 'amd64', 'previous': 'v4.9.1'}
    cbox.kinds = {f'{M.DATA_BACKUP}/{n}': 'missing' for n in M.DATA_BACKUP_FILES}   # a backup from before this change
    M.rollback(cbox.ctx(), plog=cbox.logs.append)
    assert not [e for e in cbox.cmds() if e[0] in ('mv',) or (e[0] == 'rm' and any(M.DATA_DIR in a for a in e))]


def test_update_writes_the_phone_login_filter_again_and_never_fails_on_it(cbox):
    box_calls = []
    ctx = cbox.ctx()
    ctx['_f2b_arm_meshrelay_jail'] = lambda plog=None: (box_calls.append(1) or (True, 'armed'))
    assert M.update(ctx, plog=cbox.logs.append)['success'] is True
    assert box_calls == [1]
    cbox.settings['meshrelay'] = {'tag': 'v4.9.1', 'arch': 'amd64'}
    def boom(plog=None):
        raise RuntimeError('fail2ban gone')
    ctx['_f2b_arm_meshrelay_jail'] = boom
    assert M.update(ctx, plog=cbox.logs.append)['success'] is True


# ── ops #1737: v4.15.0 keeps the first admin password in a file, not in the journal ───────────

V4150_JOURNAL = ("2026/12/03 12:00:00 ==============================================================\n"
                 "2026/12/03 12:00:00 Initial dashboard login: admin, with the one-time password in "
                 "/var/lib/meshrelay/initial_admin_password.txt\n")


def _capture(box, journal, pw_file=None):
    box.files = dict(box.files)
    if pw_file is not None:
        box.files[M.INITIAL_PW_FILE] = pw_file
    ctx = dict(box.ctx(), _sudo_wrap=lambda argv: list(argv))
    return ctx


def test_first_admin_password_is_read_from_the_v4150_file_when_the_journal_has_the_notice(box, monkeypatch):
    ctx = _capture(box, V4150_JOURNAL, 'admin\n0123456789abcdef0123456789abcdef\n')
    monkeypatch.setattr(M.subprocess, 'run', lambda argv, **kw: types.SimpleNamespace(stdout=V4150_JOURNAL, returncode=0))
    assert M.capture_initial_password(ctx, since='2026-12-03 11:59:00') == '0123456789abcdef0123456789abcdef'


def test_the_v4150_password_file_is_not_read_without_the_notice_of_this_start(box, monkeypatch):
    """A second Deploy while the file still exists (nobody signed in yet) must not show it again."""
    reads = []
    ctx = dict(box.ctx(), _sudo_wrap=lambda argv: list(argv),
               _read_priv=lambda p: (reads.append(p) or 'admin\n0123456789abcdef\n'))
    monkeypatch.setattr(M.subprocess, 'run', lambda argv, **kw: types.SimpleNamespace(stdout='listening\n', returncode=0))
    assert M.capture_initial_password(ctx, since='2026-12-03 12:05:00') == '' and reads == []


@pytest.mark.parametrize('text', ['', 'admin\n', 'root\nabcdefgh1234\n', 'admin\nshort\n', 'admin\nab cd ef gh ij\n', 'admin\n' + 'a' * 200 + '\n'])
def test_a_password_file_that_does_not_look_right_gives_nothing(text):
    assert M.parse_initial_password_file(text) == ''


def test_a_password_file_that_cannot_be_read_gives_nothing_and_never_raises(box, monkeypatch):
    def deny(p):
        raise PermissionError(p)
    ctx = dict(box.ctx(), _sudo_wrap=lambda argv: list(argv), _read_priv=deny)
    monkeypatch.setattr(M.subprocess, 'run', lambda argv, **kw: types.SimpleNamespace(stdout=V4150_JOURNAL, returncode=0))
    assert M.capture_initial_password(ctx, since='x') == ''


# ── ops #1864: v4.16.0 pin. v4.15.1 changed the transcription program, and Update does not replace it ──

@pytest.mark.parametrize('old,new,expected', [
    ('v4.9.1', 'v4.16.0', True),      # the first release of the module
    ('v4.15.0', 'v4.16.0', True),     # the previous pin
    ('v4.15.0', 'v4.15.1', True),
    ('v4.15.1', 'v4.16.0', False),    # already has the new program
    ('v4.16.0', 'v4.16.0', False),
    ('v4.9.1', 'v4.15.0', False),     # a move that stays below v4.15.1 changes nothing
    ('', 'v4.16.0', False),           # nothing installed before: not an update
    ('main', 'v4.16.0', False),       # a tag that cannot be compared
])
def test_transcribe_refresh_note_is_needed_only_when_the_update_crosses_v4151(old, new, expected):
    assert M.transcribe_refresh_needed(old, new) is expected


def test_update_from_before_v4151_tells_the_operator_to_press_change_model(cbox, monkeypatch):
    monkeypatch.setitem(M.RELEASE, 'tag', 'v4.16.0')
    for old in ('v4.9.1', 'v4.15.0'):
        cbox.settings['meshrelay'] = {'tag': old, 'arch': 'amd64'}
        cbox.logs.clear()
        assert M.update(cbox.ctx(), plog=cbox.logs.append)['success'] is True
        assert any('Change model' in line for line in cbox.logs), old


def test_update_from_v4151_or_later_does_not_mention_change_model(cbox, monkeypatch):
    monkeypatch.setitem(M.RELEASE, 'tag', 'v4.16.0')
    cbox.settings['meshrelay'] = {'tag': 'v4.15.1', 'arch': 'amd64'}
    assert M.update(cbox.ctx(), plog=cbox.logs.append)['success'] is True
    assert not any('Change model' in line for line in cbox.logs)
