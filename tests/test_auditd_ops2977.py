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
"""ops #2977 item 2: Hardened installs auditd and turns it on (control W10_auditd).

The broker action runs from the shipped broker with the package manager and systemctl faked.
The console side runs from the shipped app.py text against a fake broker.
"""

import ast
import importlib.util
import os
import pathlib
import types

import pytest

import app_ns

REPO = pathlib.Path(__file__).resolve().parent.parent
APP =(REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops2977_auditd',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()


@pytest.fixture(autouse=True)
def _no_real_system_paths(tmp_path, monkeypatch):
    """Every test here runs with the access paths in a temp folder. A non-root Linux run gets
    EACCES (macOS gives ENOENT) when the code removes a missing file in /etc."""
    t = str(tmp_path)
    for d in ('sudoers.d', 'logrotate.d', 'access-state', 'cron'):
        os.makedirs(t + '/' + d, exist_ok=True)
    monkeypatch.setattr(B, 'ACCESS_SUDOERS', t + '/sudoers.d/99-infra-tak-hardened')
    monkeypatch.setattr(B, 'ACCESS_LOGROTATE', t + '/logrotate.d/infra-tak-sudo')
    monkeypatch.setattr(B, 'ACCESS_STATE', t + '/access-state/access-harden.json')
    monkeypatch.setattr(B, 'ACCESS_SUDO_LOG', t + '/sudo.log')
    monkeypatch.setattr(B, 'ACCESS_CRON', tuple((t + '/cron/' + p, m) for p, m in (
        ('cron.d', 0o700), ('cron.daily', 0o700), ('cron.hourly', 0o700),
        ('cron.monthly', 0o700), ('cron.weekly', 0o700), ('crontab', 0o600))))
    monkeypatch.setattr(B, 'ACCESS_CRON_ALLOW', t + '/cron.allow')
    monkeypatch.setattr(B, 'ACCESS_AT_ALLOW', t + '/at.allow')
    monkeypatch.setattr(B, 'ACCESS_CRON_SPOOLS', (t + '/spool/crontabs',))
    monkeypatch.setattr(B, 'ACCESS_AT_SPOOLS', (t + '/spool/atjobs',))
    monkeypatch.setattr(B, 'ACCESS_PAM_FAILLOCK_CONF', t + '/pam/security/faillock.conf')
    monkeypatch.setattr(B, 'ACCESS_PAM_PWQUALITY', t + '/pam/security/pwquality.conf.d/99-infra-tak.conf')
    monkeypatch.setattr(B, 'ACCESS_PAM_PROFILE_DIR', t + '/pam/pam-configs')
    monkeypatch.setattr(B, 'ACCESS_PAM_STATE', t + '/pam/state/pam-policy.json')
    monkeypatch.setattr(B, 'ACCESS_PAM_AUTH', {'debian': t + '/pam/pam.d/common-auth', 'rhel': t + '/pam/pam.d/system-auth'})
    monkeypatch.setattr(B, 'ACCESS_PAM_ACCOUNT', {'debian': t + '/pam/pam.d/common-account', 'rhel': t + '/pam/pam.d/system-auth'})
    monkeypatch.setattr(B, 'ACCESS_PAM_PASSWORD', {'debian': t + '/pam/pam.d/common-password', 'rhel': t + '/pam/pam.d/system-auth'})
    monkeypatch.setattr(B, 'ACCESS_PAM_AUTHSELECT_DIR', t + '/pam/authselect/')


class FakeAuditd:
    """A box with auditd in one of its states, and an apt-get or dnf that can work or fail."""

    def __init__(self, monkeypatch, family='debian', installed=False, active=False, enabled=False,
                 install_ok=True, needs_update=False, start_ok=True, enable_ok=True):
        self.family, self.installed, self.active, self.enabled = family, installed, active, enabled
        self.install_ok, self.needs_update, self.start_ok, self.enable_ok = install_ok, needs_update, start_ok, enable_ok
        self.updated = False
        self.cmds, self.pkg_cmds = [], []
        real_which = B.shutil.which

        def which(name, path=None, **kw):
            if name == 'auditd':
                return '/usr/sbin/auditd' if self.installed else None
            if name in ('apt-get', 'dpkg'):
                return '/usr/bin/' + name if self.family == 'debian' else None
            if name in ('dnf', 'yum'):
                return '/usr/bin/' + name if self.family == 'rhel' else None
            if name == 'systemctl':
                return '/usr/bin/systemctl'
            return real_which(name, path=path, **kw)

        monkeypatch.setattr(B.shutil, 'which', which)
        monkeypatch.setattr(B, '_access_run', self._run)
        monkeypatch.setattr(B, '_access_pkg_run', self._pkg)

    def _run(self, argv, timeout=30):
        self.cmds.append(list(argv))
        a = argv[1:]
        if a == ['is-active', 'auditd']:
            return (0, 'active') if self.active else (3, 'inactive')
        if a == ['is-enabled', 'auditd']:
            return (0, 'enabled') if self.enabled else (1, 'disabled')
        if a == ['enable', 'auditd']:
            if self.enable_ok:
                self.enabled = True
                return 0, ''
            return 1, 'Failed to enable unit'
        if a == ['start', 'auditd']:
            if self.start_ok:
                self.active = True
                return 0, ''
            return 1, 'Job for auditd.service failed'
        return 0, ''

    def _pkg(self, argv, timeout=600):
        self.pkg_cmds.append(list(argv))
        name = os.path.basename(argv[0])
        if name == 'apt-get' and 'update' in argv:
            self.updated = True
            return 0, ''
        if name == 'apt-get' and self.needs_update and not self.updated:
            return 100, 'E: Unable to locate package auditd'
        if not self.install_ok:
            return 100, 'E: Failed to fetch http://archive.ubuntu.com  Temporary failure resolving'
        self.installed = True
        return 0, ''


def act(action='auditd'):
    return B._do_access_harden({'action': action})


# ── what the broker accepts ─────────────────────────────────────────────────

def test_broker_allows_the_auditd_action_and_still_only_an_action():
    assert B._evaluate({'op': 'access_harden', 'action': 'auditd'})[0] == 'ALLOW'
    for extra in ({'package': 'evil'}, {'path': '/etc/shadow'}, {'argv': ['x']}, {'content': 'x'}):
        assert B._evaluate(dict({'op': 'access_harden', 'action': 'auditd'}, **extra))[0] == 'DENY'


# ── the proof test: a box with no auditd gets it installed, enabled and running ───────

def test_a_box_without_auditd_gets_it_installed_enabled_and_started(monkeypatch):
    box = FakeAuditd(monkeypatch, installed=False)
    r = act()
    assert r['ok'] and not r.get('skipped')
    assert r['auditd'] == {'installed': True, 'active': True, 'enabled': True}
    assert box.installed and box.active and box.enabled
    assert box.pkg_cmds == [['apt-get', '-o', 'DPkg::Lock::Timeout=300', 'install', '-y', '-q', 'auditd']]


def test_rocky_installs_the_audit_package_with_dnf(monkeypatch):
    box = FakeAuditd(monkeypatch, family='rhel', installed=False)
    r = act()
    assert r['auditd']['active'] and box.pkg_cmds == [['dnf', '-y', '-q', 'install', 'audit']]


def test_installed_but_off_is_enabled_and_started_without_a_package_install(monkeypatch):
    box = FakeAuditd(monkeypatch, installed=True, active=False, enabled=False)
    r = act()
    assert r['auditd'] == {'installed': True, 'active': True, 'enabled': True}
    assert box.pkg_cmds == []


def test_running_but_not_enabled_at_boot_gets_enabled_and_is_not_restarted(monkeypatch):
    box = FakeAuditd(monkeypatch, installed=True, active=True, enabled=False)
    r = act()
    assert r['auditd']['enabled'] and r['auditd']['active']
    assert ['/usr/bin/systemctl', 'start', 'auditd'] not in box.cmds
    assert not any(c[1:] == ['start', 'auditd'] for c in box.cmds)


def test_already_on_is_left_alone_and_a_second_apply_changes_nothing(monkeypatch):
    box = FakeAuditd(monkeypatch, installed=True, active=True, enabled=True)
    r = act()
    assert r['ok'] and r['notes'] == [] and not r.get('skipped')
    assert box.pkg_cmds == []
    assert not any(c[1] in ('enable', 'start', 'restart', 'stop') for c in box.cmds)


def test_a_box_that_never_ran_apt_get_update_gets_one_update_and_a_second_try(monkeypatch):
    box = FakeAuditd(monkeypatch, installed=False, needs_update=True)
    r = act()
    assert r['auditd']['active']
    assert [c[1:] if c[0] != 'apt-get' else c[3] for c in box.pkg_cmds] == ['install', 'update', 'install']


# ── every way it can fail is a note, never a failed apply ──────────────────────

def test_an_offline_box_says_why_and_the_apply_still_succeeds(monkeypatch):
    box = FakeAuditd(monkeypatch, installed=False, install_ok=False)
    r = act()
    assert r['ok'] is True
    assert 'install failed' in r['skipped'] and 'resolving' in r['skipped']
    assert r['auditd']['installed'] is False
    assert not any(c[1] in ('enable', 'start') for c in box.cmds)


def test_a_service_that_will_not_start_is_a_note_not_a_failure(monkeypatch):
    FakeAuditd(monkeypatch, installed=True, start_ok=False)
    r = act()
    assert r['ok'] is True and 'not running' in r['skipped'] and r['auditd']['active'] is False


def test_a_service_that_will_not_enable_says_so(monkeypatch):
    FakeAuditd(monkeypatch, installed=True, enable_ok=False)
    r = act()
    assert r['ok'] is True and 'enable' in r['skipped']


def test_a_box_with_no_package_manager_is_skipped_with_a_reason(monkeypatch):
    FakeAuditd(monkeypatch, family='', installed=False)
    r = act()
    assert r['ok'] is True and 'no apt-get or dnf' in r['skipped']


# ── status, revert ───────────────────────────────────────────────────────────

@pytest.mark.parametrize('state', [dict(installed=False), dict(installed=True),
                                   dict(installed=True, active=True, enabled=True)])
def test_status_reports_the_auditd_state(monkeypatch, state):
    box = FakeAuditd(monkeypatch, **state)
    monkeypatch.setattr(B, '_access_sshd_effective', lambda: ({}, [], 'no sshd here'))
    r = act('status')
    assert r['auditd'] == {'installed': box.installed, 'active': box.active, 'enabled': box.enabled}


def test_revert_leaves_auditd_alone(monkeypatch):
    box = FakeAuditd(monkeypatch, installed=True, active=True, enabled=True)
    assert act('revert')['ok']
    assert box.installed and box.active and box.enabled
    assert not any(c[1] in ('stop', 'disable', 'restart') for c in box.cmds)


def test_the_package_manager_is_run_with_a_fixed_environment_and_no_caller_text():
    src = (REPO / 'broker' / 'takwerx_broker.py').read_text(encoding='utf-8')
    i = src.index('def _access_pkg_run')
    body = src[i:src.index('def _access_auditd_state')]
    assert "'DEBIAN_FRONTEND': 'noninteractive'" in body and 'shell=True' not in body
    j = src.index('def _access_auditd_install')
    assert 'req' not in src[j:src.index('def _access_auditd_apply')]


# ── the console side ─────────────────────────────────────────────────────────

_FUNCS = ('_ac_call', '_ad_apply', '_ad_revert', '_ad_verify', '_hardening_control_w10', '_ensure_auditd')


class Console:
    def __init__(self, reply, hardened=True):
        self.reply, self.hardened = reply, hardened
        self.sent, self.timeouts, self.saved = [], [], 0
        self.h = {'posture': 'hardened'} if hardened else {}

    def ns(self):
        me = self

        class BrokerError(Exception):
            pass

        def request(req, timeout=0):
            me.sent.append(req)
            me.timeouts.append(timeout)
            return me.reply(req) if callable(me.reply) else me.reply

        def save(h):
            me.saved += 1

        ns = {'_sys': types.SimpleNamespace(platform='linux'), 'os': os,
              '_broker_should_route': lambda: True, '_broker_available': lambda: True,
              '_broker_request': request, 'BrokerError': BrokerError,
              'is_hardened': lambda: me.hardened, 'load_hardening': lambda: me.h,
              'save_hardening': save}
        app_ns.load(*_FUNCS, ns=ns)
        missing = [n for n in _FUNCS if n not in ns]
        assert not missing, f'ops #2977 auditd helpers missing from app.py: {missing}'
        return ns


RUNNING = {'ok': True, 'notes': ['auditd installed'], 'auditd': {'installed': True, 'active': True, 'enabled': True}}
OLD_BROKER_ACTION = {'ok': False, 'code': 'DENIED', 'error': "access_harden: action must be one of ('status', 'apply', 'revert')"}
OLD_BROKER_OP = {'ok': False, 'code': 'DENIED', 'error': 'unknown op: access_harden'}


def test_console_sends_the_action_and_nothing_else_and_waits_long_enough_for_a_package_install():
    c = Console(RUNNING)
    h, logs = {}, []
    assert c.ns()['_ad_apply'](h, logs.append) is True
    assert c.sent == [{'op': 'access_harden', 'action': 'auditd'}]
    assert c.timeouts[0] >= 700
    assert h['applied']['W10_auditd']['notes'] == ['auditd installed']


@pytest.mark.parametrize('reply', [OLD_BROKER_ACTION, OLD_BROKER_OP])
def test_an_older_broker_does_not_stop_hardened_and_is_tried_again_at_next_start(reply):
    c = Console(reply)
    h, logs = {}, []
    assert c.ns()['_ad_apply'](h, logs.append) is True
    assert 'broker too old' in logs[0] and h['applied']['W10_auditd']['retry'] is True
    assert c.ns()['_ad_verify'](h)[0] is False


def test_a_box_that_could_not_install_still_applies_and_then_verifies_with_the_reason():
    reply = {'ok': True, 'skipped': 'the package install failed: no route', 'notes': [],
             'auditd': {'installed': False, 'active': False, 'enabled': False}}
    c = Console(lambda req: reply if req['action'] == 'auditd' else
                {'ok': True, 'auditd': reply['auditd']})
    h, logs = {}, []
    assert c.ns()['_ad_apply'](h, logs.append) is True
    ok, why = c.ns()['_ad_verify'](h)
    assert ok is True and 'no route' in why


def test_verify_fails_when_auditd_stopped_after_a_good_apply():
    c = Console({'ok': True, 'auditd': {'installed': True, 'active': False, 'enabled': True}})
    ok, why = c.ns()['_ad_verify']({'applied': {'W10_auditd': {'notes': [], 'skipped': ''}}})
    assert ok is False and 'not running' in why


def test_a_skipped_sshd_part_does_not_turn_the_auditd_check_into_not_applicable():
    # ops #2977: the broker status lists parts it left alone, e.g. skipped: ['ssh'] when sshd -t fails.
    # That list is about sshd. The auditd check must still look at auditd itself.
    down = Console({'ok': True, 'skipped': ['ssh'],
                    'auditd': {'installed': True, 'active': False, 'enabled': True}})
    ok, why = down.ns()['_ad_verify']({'applied': {'W10_auditd': {'notes': [], 'skipped': ''}}})
    assert ok is False and 'not running' in why
    up = Console({'ok': True, 'skipped': ['ssh'],
                  'auditd': {'installed': True, 'active': True, 'enabled': True}})
    ok, why = up.ns()['_ad_verify']({'applied': {'W10_auditd': {}}})
    assert ok is True and 'auditd running' in why


def test_a_whole_op_skip_text_is_still_not_applicable_for_auditd():
    c = Console({'ok': True, 'skipped': 'not Linux'})
    ok, why = c.ns()['_ad_verify']({'applied': {'W10_auditd': {}}})
    assert ok is True and 'not applicable' in why


def test_verify_passes_when_running_and_names_a_missing_boot_enable():
    c = Console({'ok': True, 'auditd': {'installed': True, 'active': True, 'enabled': False}})
    ok, why = c.ns()['_ad_verify']({'applied': {'W10_auditd': {}}})
    assert ok is True and 'not enabled at boot' in why


def test_verify_says_not_set_up_when_never_applied_and_too_old_when_status_has_no_auditd_key():
    assert Console(RUNNING).ns()['_ad_verify']({})[0] is False
    ok, why = Console({'ok': True, 'ssh': {}}).ns()['_ad_verify']({'applied': {'W10_auditd': {}}})
    assert ok is False and 'too old' in why


def test_revert_leaves_auditd_running_and_only_forgets_the_record():
    c = Console(RUNNING)
    h = {'applied': {'W10_auditd': {}}}
    assert c.ns()['_ad_revert'](h, lambda m: None) is True
    assert 'W10_auditd' not in h['applied'] and c.sent == []


def test_a_standard_box_gets_nothing_at_startup():
    c = Console(RUNNING, hardened=False)
    assert c.ns()['_ensure_auditd'](lambda m: None) is False and c.sent == []


def test_a_hardened_box_with_auditd_running_is_left_alone_at_startup():
    c = Console(RUNNING)
    c.h['applied'] = {'W10_auditd': {}}
    assert c.ns()['_ensure_auditd'](lambda m: None) is False
    assert [s['action'] for s in c.sent] == ['status']


def test_a_hardened_box_from_before_this_version_gets_auditd_and_is_saved():
    c = Console(RUNNING)
    c.h['applied'] = {'W9_access': {}}
    assert c.ns()['_ensure_auditd'](lambda m: None) is True
    assert c.saved == 1 and 'W10_auditd' in c.h['applied']


def test_the_startup_step_never_raises_on_an_old_broker():
    c = Console(OLD_BROKER_OP)
    c.h['applied'] = {'W9_access': {}}
    lines = []
    c.ns()['_ensure_auditd'](lines.append)
    assert 'too old' in lines[-1]


def test_the_control_sits_after_w9_before_w1_and_the_startup_step_is_wired():
    block = ast.get_source_segment(APP, next(n for n in TREE.body if isinstance(n, ast.FunctionDef)
                                             and n.name == '_hardening_registry'))
    order = [ln.strip().rstrip(',') for ln in block.splitlines() if ln.strip().startswith('_hardening_control_')]
    assert order.index('_hardening_control_w9()') < order.index('_hardening_control_w10()') \
        < order.index('_hardening_control_w1()') == len(order) - 1
    assert APP.index('_ensure_access_hardening()') < APP.index('_ensure_auditd()')


def test_the_control_has_all_six_parts():
    c = Console(RUNNING).ns()['_hardening_control_w10']()
    assert c['key'] == 'W10_auditd' and all(callable(c[k]) for k in ('apply', 'verify', 'revert'))
    assert c['title'] and c['desc']
