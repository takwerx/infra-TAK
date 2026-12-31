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
"""ops #2977 item 1: the opt-in "SSH keys only" switch of the Hardened posture.

The broker runs from the shipped broker against a real temp folder: the sshd files, the home
folders and their authorized_keys files are real; sshd, systemctl, the account tables and the
probe are faked. The console side runs from the shipped app.py text against a fake broker.
"""

import ast
import base64
import fnmatch
import importlib.util
import os
import pathlib
import stat
import struct
import subprocess
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops2977_keys',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()
ME = os.getuid()
MULTI = ('allowusers', 'allowgroups', 'denyusers', 'denygroups')


def key_line(ktype='ssh-ed25519', options='', comment='aj@laptop'):
    name = ktype.encode()
    blob = struct.pack('>I', len(name)) + name + struct.pack('>I', 32) + b'\x01' * 32
    return ((options + ' ') if options else '') + ktype + ' ' + base64.b64encode(blob).decode() + ' ' + comment


GOOD = key_line()


def isolate_access_paths(B, tmp, monkeypatch):
    """Point every real system path the access code touches at a temp folder.
    A non-root Linux run gets EACCES (macOS gives ENOENT) when it removes a missing file in /etc,
    so a test that leaves one real path in place passes on a Mac and fails in CI."""
    t = str(tmp)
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


class FakeBox:
    """A temp folder that stands in for /etc/ssh and the home folders, with sshd and the account
    tables faked. `sshd -T` follows sshd's rule: the first value of a key wins (the drop-ins come
    before the main file, in name order), a list key adds up, and a Match line ends the read."""

    def __init__(self, tmp, monkeypatch, sshd_t_ok=True, reload_ok=True, probe_ok=True,
                 sshd_running=True, with_hardened=True, old_openssh=False, extra_files=None,
                 main_text='Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n'):
        self.tmp = pathlib.Path(tmp)
        self.cmds, self.sshd_t_ok, self.reload_ok = [], sshd_t_ok, reload_ok
        self.probe_ok, self.sshd_running, self.old_openssh = probe_ok, sshd_running, old_openssh
        self.sshd_t_fail_after_write = False
        self.accounts = {}                    # name -> dict(uid, gid, home, shell)
        self.groups = {'sudo': {'gid': 27, 'members': []}}
        ssh = self.tmp / 'ssh'
        (ssh / 'sshd_config.d').mkdir(parents=True)
        (self.tmp / 'home').mkdir()
        os.chmod(self.tmp / 'home', 0o755)
        (ssh / 'sshd_config').write_text(main_text)
        (ssh / 'sshd_config.d' / '50-cloud-init.conf').write_text('PasswordAuthentication yes\n')
        for n, t in (extra_files or {}).items():
            (ssh / 'sshd_config.d' / n).write_text(t)
        if with_hardened:
            (ssh / 'sshd_config.d' / '99-infra-tak-hardened.conf').write_text('PubkeyAuthentication yes\n')
        t = str(self.tmp)
        monkeypatch.setattr(B, 'ACCESS_SSHD_DIR', t + '/ssh/sshd_config.d')
        monkeypatch.setattr(B, 'ACCESS_SSHD_MAIN', t + '/ssh/sshd_config')
        monkeypatch.setattr(B, 'ACCESS_SSHD_DROPIN', t + '/ssh/sshd_config.d/99-infra-tak-hardened.conf')
        monkeypatch.setattr(B, 'ACCESS_SSHD_X11', t + '/ssh/sshd_config.d/00-infra-tak-x11.conf')
        monkeypatch.setattr(B, 'ACCESS_SSHD_KEYS_ONLY', t + '/ssh/sshd_config.d/00-infra-tak-keys-only.conf')
        isolate_access_paths(B, self.tmp, monkeypatch)
        monkeypatch.setattr(B, '_write_root_file', self._write)
        monkeypatch.setattr(B, '_sudoers_safe_binaries', lambda n: ['/usr/bin/' + n])
        monkeypatch.setattr(B, '_access_run', self._run)
        monkeypatch.setattr(B, '_access_sshd_probe', self._probe)
        monkeypatch.setattr(B, 'pwd', types.SimpleNamespace(
            getpwuid=self._getpwuid, getpwnam=self._getpwnam, getpwall=lambda: [self._pw(n) for n in self.accounts]))
        monkeypatch.setattr(B, 'grp', types.SimpleNamespace(getgrnam=self._getgrnam, getgrgid=self._getgrgid))
        monkeypatch.setattr(B.os, 'getgrouplist', self._getgrouplist)

    # ── accounts ──
    def add_user(self, name, keys=GOOD, admin=True, shell='/bin/bash', uid=None, mode=0o600, ssh_mode=0o700,
                 home_mode=0o755, relpath='.ssh/authorized_keys', gid=None):
        home = self.tmp / 'home' / name
        home.mkdir(parents=True, exist_ok=True)
        os.chmod(home, home_mode)
        if keys is not None:
            f = home / relpath
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(keys if keys.endswith('\n') or not keys else keys + '\n')
            os.chmod(f, mode)
            os.chmod(f.parent, ssh_mode)
        self.accounts[name] = {'uid': ME if uid is None else uid, 'gid': 1000 + len(self.accounts) if gid is None else gid,
                               'home': str(home), 'shell': shell}
        if admin:
            self.groups['sudo']['members'].append(name)
        return home

    def _pw(self, name):
        a = self.accounts[name]
        return types.SimpleNamespace(pw_name=name, pw_uid=a['uid'], pw_gid=a['gid'], pw_dir=a['home'], pw_shell=a['shell'])

    def _getpwuid(self, uid):
        if uid == 0 and 'root' in self.accounts:
            return self._pw('root')
        raise KeyError(uid)

    def _getpwnam(self, name):
        if name in self.accounts:
            return self._pw(name)
        raise KeyError(name)

    def _getgrnam(self, name):
        if name in self.groups:
            return types.SimpleNamespace(gr_name=name, gr_gid=self.groups[name]['gid'], gr_mem=list(self.groups[name]['members']))
        raise KeyError(name)

    def _getgrgid(self, gid):
        for n, g in self.groups.items():
            if g['gid'] == gid:
                return types.SimpleNamespace(gr_name=n, gr_gid=gid, gr_mem=[])
        raise KeyError(gid)

    def _getgrouplist(self, name, gid):
        return [gid] + [g['gid'] for g in self.groups.values() if name in g['members']]

    # ── commands ──
    def _write(self, path, data, mode):
        tmp = path + '.tmp-test'
        with open(tmp, 'wb') as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)

    def _t(self):
        sd = pathlib.Path(B.ACCESS_SSHD_DIR)
        files = [str(sd / n) for n in sorted(os.listdir(sd)) if n.endswith('.conf')] + [B.ACCESS_SSHD_MAIN]
        got, order = {}, []
        for path in files:
            for ln in open(path).read().splitlines():
                ln = ln.strip()
                if not ln or ln.startswith('#'):
                    continue
                k, _, v = ln.partition(' ')
                k = k.lower()
                if k == 'match':
                    break
                if k in ('include', 'port'):
                    continue
                if k in MULTI:
                    got.setdefault(k, []).extend(v.split())
                else:
                    got.setdefault(k, v.strip())
        out = ['port 22', 'listenaddress 0.0.0.0:22']
        defaults = {'pubkeyauthentication': 'yes', 'passwordauthentication': 'yes', 'permitrootlogin': 'prohibit-password',
                    'strictmodes': 'yes', 'authenticationmethods': 'any', 'authorizedkeyscommand': 'none',
                    'authorizedkeysfile': '.ssh/authorized_keys .ssh/authorized_keys2'}
        kbd = 'challengeresponseauthentication' if self.old_openssh else 'kbdinteractiveauthentication'
        defaults[kbd] = 'yes'
        if self.old_openssh:
            got.pop('kbdinteractiveauthentication', None)
        for k, v in {**defaults, **{k: v for k, v in got.items() if k not in MULTI}}.items():
            out.append(k + ' ' + v)
        for k in MULTI:
            for item in got.get(k, []):
                out.append(k + ' ' + item)
        return '\n'.join(out)

    def _run(self, argv, timeout=30):
        self.cmds.append(list(argv))
        name, rest = os.path.basename(argv[0]), argv[1:]
        if name == 'sshd' and rest == ['-t']:
            bad = self.sshd_t_fail_after_write and os.path.exists(B.ACCESS_SSHD_KEYS_ONLY)
            if self.old_openssh and os.path.exists(B.ACCESS_SSHD_KEYS_ONLY) \
                    and 'KbdInteractiveAuthentication' in open(B.ACCESS_SSHD_KEYS_ONLY).read():
                return 255, 'Bad configuration option: KbdInteractiveAuthentication'
            return (255, 'bad config') if bad else (0, '')
        if name == 'sshd' and rest == ['-T']:
            return (0, self._t()) if self.sshd_t_ok else (255, 'sshd: no hostkeys')
        if name == 'systemctl' and rest[0] == 'is-active':
            return (0, 'active') if self.sshd_running and rest[1] == 'ssh.service' else (3, 'inactive')
        if name == 'systemctl' and rest[0] == 'reload':
            return (0, '') if self.reload_ok else (1, 'Failed to reload')
        return 0, ''

    def _probe(self, listen, wait=None):
        return (self.probe_ok, 'banner' if self.probe_ok else 'refused')

    # ── helpers ──
    def f(self):
        return B.ACCESS_SSHD_KEYS_ONLY

    def reloads(self):
        return [c for c in self.cmds if os.path.basename(c[0]) == 'systemctl' and c[1] == 'reload']

    def names(self):
        return [(os.path.basename(c[0]), c[1]) for c in self.cmds if len(c) > 1]


@pytest.fixture
def box(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch)
    b.add_user('alice')
    return b


def act(action):
    return B._do_access_harden({'action': action})


def check():
    r = act('ssh_keys_only_check')
    assert r['ok']
    return r


# ── the broker takes an action and nothing else ─────────────────────────────────────────────

@pytest.mark.parametrize('action', ['ssh_keys_only_check', 'ssh_keys_only_on', 'ssh_keys_only_off'])
def test_broker_allows_the_three_actions_with_no_extra_field(action):
    assert B._evaluate({'op': 'access_harden', 'action': action})[0] == 'ALLOW'


@pytest.mark.parametrize('extra', [{'content': 'x'}, {'path': '/etc/shadow'}, {'user': 'root'},
                                   {'content_b64': 'eA=='}, {'lines': ['PasswordAuthentication no']}])
def test_broker_refuses_any_field_but_the_action(extra):
    assert B._evaluate(dict({'op': 'access_harden', 'action': 'ssh_keys_only_on'}, **extra))[0] == 'DENY'


def test_the_generic_write_path_cannot_make_the_keys_only_file():
    assert '/etc/ssh/sshd_config.d/00-infra-tak-keys-only.conf' in B.PATH_DENY_EXACT
    with pytest.raises(B.Denied):
        B._path_allowed('/etc/ssh/sshd_config.d/00-infra-tak-keys-only.conf')


def test_the_file_text_is_two_lines_and_nothing_that_opens_a_way_in():
    keys = [ln.split()[0].lower() for ln in B._access_keys_only_text().splitlines() if ln and not ln.startswith('#')]
    assert keys == ['passwordauthentication', 'kbdinteractiveauthentication']
    assert all(ln.endswith(' no') for ln in B._access_keys_only_text().splitlines() if not ln.startswith('#'))


# ── when the switch may be turned on ─────────────────────────────────────────────────────────

def test_an_admin_with_a_good_key_lets_it_turn_on(box):
    r = check()
    assert r['allowed'] is True and r['accounts'] == ['alice'] and r['reason'] == ''


@pytest.mark.parametrize('keys', [None, '', '# only a comment\n', 'not a key at all\n',
                                  'ssh-ed25519 AAAA aj@x\n',                      # blob is not a real key
                                  'ssh-rsa ' + GOOD.split()[1] + ' x\n',          # blob type is not the named type
                                  key_line(options='command="/bin/true"'),
                                  key_line(options='restrict'),
                                  key_line(options='no-pty'),
                                  key_line(options='cert-authority')])
def test_an_admin_with_no_usable_key_cannot_turn_it_on(tmp_path, monkeypatch, keys):
    b = FakeBox(tmp_path, monkeypatch)
    b.add_user('alice', keys=keys)
    r = check()
    assert r['allowed'] is False and 'no admin account has a usable SSH key' in r['reason']
    on = act('ssh_keys_only_on')
    assert on['ok'] is False and on['refused'] is True
    assert not os.path.exists(b.f()) and not b.reloads()


@pytest.mark.parametrize('ktype', ['ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'sk-ssh-ed25519@openssh.com'])
def test_each_known_key_type_counts(tmp_path, monkeypatch, ktype):
    b = FakeBox(tmp_path, monkeypatch)
    b.add_user('alice', keys=key_line(ktype))
    assert check()['allowed'] is True


def test_a_key_with_harmless_options_counts(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch)
    b.add_user('alice', keys=key_line(options='from="10.0.0.0/8",no-agent-forwarding'))
    assert check()['allowed'] is True


def test_a_command_in_the_options_does_not_hide_a_key_type_inside_the_quotes(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch)
    b.add_user('alice', keys='command="echo ssh-ed25519 %s" ssh-ed25519 AAAA x\n' % GOOD.split()[1])
    assert check()['allowed'] is False


@pytest.mark.parametrize('what', ['file_group_writable', 'file_other_writable', 'ssh_dir_group_writable', 'home_other_writable',
                                  'file_owned_by_someone_else', 'file_is_a_symlink'])
def test_a_key_file_sshd_would_refuse_does_not_count(tmp_path, monkeypatch, what):
    b = FakeBox(tmp_path, monkeypatch)
    kw = {'file_group_writable': dict(mode=0o660), 'file_other_writable': dict(mode=0o602),
          'ssh_dir_group_writable': dict(ssh_mode=0o770), 'home_other_writable': dict(home_mode=0o757)}.get(what, {})
    home = b.add_user('alice', **kw)
    if what == 'file_owned_by_someone_else':
        if ME == 0:
            pytest.skip('root owns every file: nothing to tell apart')
        b.accounts['alice']['uid'] = ME + 4242
    if what == 'file_is_a_symlink':
        real = home / 'real_keys'
        real.write_text(GOOD + '\n')
        os.chmod(real, 0o600)
        os.unlink(home / '.ssh/authorized_keys')
        os.symlink(real, home / '.ssh/authorized_keys')
    r = check()
    assert r['allowed'] is False


def test_with_strictmodes_off_a_group_writable_file_counts(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch, extra_files={'10-x.conf': 'StrictModes no\n'})
    b.add_user('alice', mode=0o660)
    assert check()['allowed'] is True


@pytest.mark.parametrize('line,why', [('AuthorizedKeysCommand /usr/bin/ldap-keys\n', 'AuthorizedKeysCommand'),
                                      ('AuthenticationMethods publickey,password\n', 'AuthenticationMethods'),
                                      ('PubkeyAuthentication no\n', 'PubkeyAuthentication')])
def test_an_sshd_setting_that_makes_keys_unprovable_refuses(tmp_path, monkeypatch, line, why):
    b = FakeBox(tmp_path, monkeypatch, extra_files={'10-x.conf': line})
    b.add_user('alice')
    r = check()
    assert r['allowed'] is False and why in r['reason']
    assert act('ssh_keys_only_on')['refused'] is True and not os.path.exists(b.f())


def test_authorizedkeysfile_none_means_no_key_can_be_found(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch, extra_files={'10-x.conf': 'AuthorizedKeysFile none\n'})
    b.add_user('alice')
    assert check()['allowed'] is False


def test_authorizedkeysfile_with_tokens_and_an_absolute_path_is_followed(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch, extra_files={'10-x.conf': 'AuthorizedKeysFile %h/.keys/%u.pub\n'})
    b.add_user('alice', relpath='.keys/alice.pub')
    r = check()
    assert r['allowed'] is True


def test_the_second_default_file_counts(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch)
    b.add_user('alice', relpath='.ssh/authorized_keys2')
    assert check()['allowed'] is True


def test_a_key_of_a_user_who_is_not_an_admin_does_not_count(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch)
    b.add_user('alice', keys=None)
    b.add_user('bob', admin=False)
    assert check()['allowed'] is False


def test_an_admin_with_no_login_shell_does_not_count(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch)
    b.add_user('alice', shell='/usr/sbin/nologin')
    assert check()['allowed'] is False


def test_one_admin_with_a_key_is_enough_when_another_has_none(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch)
    b.add_user('alice', keys=None)
    b.add_user('carol')
    r = check()
    assert r['allowed'] is True and r['accounts'] == ['carol']


def test_a_member_by_primary_group_counts(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch)
    b.add_user('alice', admin=False, gid=27)
    assert check()['allowed'] is True


@pytest.mark.parametrize('rootlogin,allowed', [('yes', True), ('prohibit-password', True), ('without-password', True),
                                               ('no', False), ('forced-commands-only', False)])
def test_root_counts_only_when_sshd_lets_root_in_by_a_key(tmp_path, monkeypatch, rootlogin, allowed):
    b = FakeBox(tmp_path, monkeypatch, extra_files={'10-x.conf': 'PermitRootLogin %s\n' % rootlogin})
    b.add_user('root', admin=False, uid=0)
    b.accounts['root']['uid'] = ME             # the test cannot own files as uid 0
    assert check()['allowed'] is allowed


@pytest.mark.parametrize('line', ['AllowUsers dave\n', 'DenyUsers alice\n', 'AllowGroups wheel\n', 'DenyGroups sudo\n',
                                  'AllowUsers alice@10.0.0.5\n'])
def test_an_account_sshd_keeps_out_does_not_count(tmp_path, monkeypatch, line):
    b = FakeBox(tmp_path, monkeypatch, extra_files={'10-x.conf': line})
    b.add_user('alice')
    assert check()['allowed'] is False


@pytest.mark.parametrize('line', ['AllowUsers alice\n', 'AllowUsers a*\n', 'AllowGroups sudo\n', 'DenyUsers bob\n'])
def test_an_account_sshd_lets_in_counts(tmp_path, monkeypatch, line):
    b = FakeBox(tmp_path, monkeypatch, extra_files={'10-x.conf': line})
    b.add_user('alice')
    assert check()['allowed'] is True


def test_it_refuses_when_hardened_has_not_changed_sshd(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch, with_hardened=False)
    b.add_user('alice')
    r = check()
    assert r['allowed'] is False and 'Hardened' in r['reason']
    assert act('ssh_keys_only_on')['refused'] is True and not os.path.exists(b.f())


def test_it_refuses_when_sshd_cannot_be_read(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch, sshd_t_ok=False)
    b.add_user('alice')
    r = check()
    assert r['allowed'] is False and 'sshd -T failed' in r['reason']


# ── turning it on ────────────────────────────────────────────────────────────────────────────

def test_on_writes_the_file_checks_then_reloads_and_never_restarts(box):
    r = act('ssh_keys_only_on')
    assert r['ok'] is True and r['keys_only'] == {'present': True, 'matches': True, 'in_effect': True}
    assert open(box.f()).read() == B._access_keys_only_text()
    assert stat.S_IMODE(os.stat(box.f()).st_mode) == 0o600
    n = box.names()
    assert n.index(('sshd', '-t')) < n.index(('systemctl', 'reload'))
    assert not any(c == ('systemctl', 'restart') for c in n)
    assert 'keys found for: alice' in r['notes'][0]


def test_on_twice_changes_nothing_the_second_time(box):
    act('ssh_keys_only_on')
    reloads, cmds = len(box.reloads()), len(box.cmds)
    r = act('ssh_keys_only_on')
    assert r['ok'] and 'already on' in r['notes'][0]
    assert len(box.reloads()) == reloads and not any(c[1:] == ['-t'] for c in box.cmds[cmds:])


def test_on_leaves_the_operators_other_files_alone(box):
    before = {n: open(os.path.join(B.ACCESS_SSHD_DIR, n)).read() for n in os.listdir(B.ACCESS_SSHD_DIR)}
    main = open(B.ACCESS_SSHD_MAIN).read()
    act('ssh_keys_only_on')
    for n, t in before.items():
        assert open(os.path.join(B.ACCESS_SSHD_DIR, n)).read() == t
    assert open(B.ACCESS_SSHD_MAIN).read() == main


def test_an_earlier_setting_that_wins_refuses_and_takes_the_file_back(tmp_path, monkeypatch):
    # '00-aaa.conf' sorts before '00-infra-tak-keys-only.conf', so sshd keeps its "yes"
    b = FakeBox(tmp_path, monkeypatch, extra_files={'00-aaa.conf': 'PasswordAuthentication yes\n'})
    b.add_user('alice')
    r = act('ssh_keys_only_on')
    assert r['ok'] is False and r['refused'] is True and 'earlier setting wins' in r['error']
    assert not os.path.exists(b.f()) and b.reloads()            # sshd was told the file is gone


def test_a_match_block_that_allows_passwords_is_named_in_the_notes(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch, extra_files={'60-x.conf': 'Match User ops\n  PasswordAuthentication yes\n'})
    b.add_user('alice')
    r = act('ssh_keys_only_on')
    assert r['ok'] and any('Match block' in n and '60-x.conf' in n for n in r['notes'])


@pytest.mark.parametrize('what', ['sshd_t_after_write', 'reload', 'probe'])
def test_a_failure_part_way_takes_the_file_back_and_says_so(tmp_path, monkeypatch, what):
    b = FakeBox(tmp_path, monkeypatch, reload_ok=(what != 'reload'), probe_ok=(what != 'probe'))
    b.sshd_t_fail_after_write = (what == 'sshd_t_after_write')
    b.add_user('alice')
    r = act('ssh_keys_only_on')
    assert r['ok'] is False and not os.path.exists(b.f())
    assert r['error'] and 'AND THE FILE COULD NOT BE REMOVED' not in r['error']
    if what != 'sshd_t_after_write':
        assert len(b.reloads()) >= 2                              # the change, then the removal


def test_an_unexpected_error_part_way_takes_the_file_back(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch)
    b.add_user('alice')

    def boom(argv, timeout=30):
        if os.path.basename(argv[0]) == 'systemctl' and argv[1] == 'reload':
            raise subprocess.TimeoutExpired(argv, timeout)
        return b._run(argv, timeout)
    monkeypatch.setattr(B, '_access_run', boom)
    r = act('ssh_keys_only_on')
    assert r['ok'] is False and not os.path.exists(b.f())


def test_older_openssh_gets_the_old_option_name(tmp_path, monkeypatch):
    b = FakeBox(tmp_path, monkeypatch, old_openssh=True)
    b.add_user('alice')
    r = act('ssh_keys_only_on')
    assert r['ok'] is True, r
    assert 'ChallengeResponseAuthentication no' in open(b.f()).read()
    assert 'KbdInteractiveAuthentication' not in open(b.f()).read()
    assert r['keys_only']['in_effect'] is True


# ── turning it off, status, and Hardened off ─────────────────────────────────────────────────

def test_off_removes_the_file_and_reloads(box):
    act('ssh_keys_only_on')
    n = len(box.reloads())
    r = act('ssh_keys_only_off')
    assert r['ok'] and not os.path.exists(box.f()) and len(box.reloads()) == n + 1
    assert r['keys_only']['present'] is False


def test_off_when_it_was_never_on_does_nothing(box):
    r = act('ssh_keys_only_off')
    assert r['ok'] and r['notes'] == [] and not box.reloads()


def test_off_reports_a_failed_reload(box):
    act('ssh_keys_only_on')
    box.reload_ok = False
    r = act('ssh_keys_only_off')
    assert r['ok'] is False and 'reload' in r['error']


def test_off_works_even_when_no_admin_has_a_key(box):
    act('ssh_keys_only_on')
    os.unlink(os.path.join(box.accounts['alice']['home'], '.ssh/authorized_keys'))
    assert act('ssh_keys_only_off')['ok'] is True and not os.path.exists(box.f())


def test_status_reports_the_switch(box):
    assert act('status')['keys_only'] == {'present': False, 'matches': False, 'in_effect': None}
    act('ssh_keys_only_on')
    assert act('status')['keys_only'] == {'present': True, 'matches': True, 'in_effect': True}


def test_status_says_when_the_file_is_there_but_not_in_effect(box):
    act('ssh_keys_only_on')
    open(os.path.join(B.ACCESS_SSHD_DIR, '00-aaa.conf'), 'w').write('PasswordAuthentication yes\n')
    ko = act('status')['keys_only']
    assert ko['present'] is True and ko['in_effect'] is False


def test_the_check_changes_nothing(box):
    before = sorted(os.listdir(B.ACCESS_SSHD_DIR))
    check()
    assert sorted(os.listdir(B.ACCESS_SSHD_DIR)) == before and not box.reloads()


def test_revert_of_hardened_removes_the_switch_too(box):
    act('ssh_keys_only_on')
    st = {}
    assert B._access_revert_files(st) == []
    assert not os.path.exists(box.f()) and not os.path.exists(B.ACCESS_SSHD_DROPIN)
    assert box.reloads()


def test_a_failed_apply_rolls_back_without_removing_the_switch(box):
    act('ssh_keys_only_on')
    assert B._access_revert_files({}, options=False) == []
    assert os.path.exists(box.f()) and not os.path.exists(B.ACCESS_SSHD_DROPIN)


def test_the_apply_rollback_passes_options_false():
    src = (REPO / 'broker' / 'takwerx_broker.py').read_text(encoding='utf-8')
    i = src.index('def _access_apply():')
    body = src[i:src.index('\ndef ', i + 10)]
    assert '_access_revert_files(st, options=False)' in body


# ── the console side ─────────────────────────────────────────────────────────────────────────

_FUNCS = ('_ac_call', '_ho_option_state', '_ho_ssh_keys_only_state', 'hardening_options_get', 'hardening_option_post')


class Console:
    def __init__(self, reply, hardened=True, body=None):
        self.reply, self.hardened, self.body = reply, hardened, body
        self.sent, self.audits, self.history, self.saved = [], [], [], 0

    def ns(self):
        me = self

        class BrokerError(Exception):
            pass

        def request(req, timeout=0):
            me.sent.append(req)
            return me.reply(req) if callable(me.reply) else me.reply

        def save(h):
            me.saved += 1

        ns = {'_sys': types.SimpleNamespace(platform='linux'), 'os': os,
              '_broker_should_route': lambda: True, '_broker_available': lambda: True,
              '_broker_request': request, 'BrokerError': BrokerError,
              'is_hardened': lambda: me.hardened, 'load_hardening': lambda: {}, 'save_hardening': save,
              'jsonify': lambda d: d, 'request': types.SimpleNamespace(get_json=lambda silent=False: me.body),
              'audit': lambda *a, **k: me.audits.append(a),
              '_hardening_history': lambda h, a, r: me.history.append((a, r)),
              '_HARDENING_OPTIONS': None}
        for node in TREE.body:
            if isinstance(node, ast.Assign) and any(getattr(t, 'id', '') == '_HARDENING_OPTIONS' for t in node.targets):
                exec(compile(ast.Module([node], []), 'app.py', 'exec'), ns)
            if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
                exec(ast.get_source_segment(APP, node), ns)
        missing = [n for n in _FUNCS if n not in ns]
        assert not missing, f'ops #2977 item 1 helpers missing from app.py: {missing}'
        assert ns['_HARDENING_OPTIONS'], 'option table missing from app.py'
        return ns


def post(c):
    r = c.ns()['hardening_option_post']()
    return r if isinstance(r, tuple) else (r, 200)


OK_ON = {'ok': True, 'notes': ['SSH keys only is on; keys found for: alice'], 'keys_only': {'present': True, 'matches': True, 'in_effect': True}}
OLD_ACTION = {'ok': False, 'code': 'DENIED', 'error': "access_harden: action must be one of ('status', 'apply', 'revert', 'auditd')"}


def test_the_console_sends_the_action_name_and_nothing_else():
    c = Console(OK_ON, body={'option': 'ssh_keys_only', 'enabled': True})
    d, code = post(c)
    assert code == 200 and d['success'] is True and d['enabled'] is True
    assert c.sent == [{'op': 'access_harden', 'action': 'ssh_keys_only_on'}]
    c = Console({'ok': True, 'notes': []}, body={'option': 'ssh_keys_only', 'enabled': False})
    assert post(c)[0]['success'] is True and c.sent == [{'op': 'access_harden', 'action': 'ssh_keys_only_off'}]


@pytest.mark.parametrize('body', [None, [], 'x', {}, {'option': 'ssh_keys_only'}, {'option': 'other', 'enabled': True},
                                  {'option': 'ssh_keys_only', 'enabled': 'false'}, {'option': 'ssh_keys_only', 'enabled': 1},
                                  {'option': ['ssh_keys_only'], 'enabled': True}, {'option': '../../x', 'enabled': True}])
def test_the_console_refuses_a_bad_body_and_sends_nothing(body):
    c = Console(OK_ON, body=body)
    d, code = post(c)
    assert code == 400 and d['success'] is False and c.sent == []


def test_the_console_refuses_to_turn_it_on_when_not_hardened():
    c = Console(OK_ON, hardened=False, body={'option': 'ssh_keys_only', 'enabled': True})
    d, code = post(c)
    assert code == 409 and c.sent == []


def test_the_console_can_still_turn_it_off_when_not_hardened():
    c = Console({'ok': True, 'notes': []}, hardened=False, body={'option': 'ssh_keys_only', 'enabled': False})
    assert post(c)[1] == 200 and c.sent[0]['action'] == 'ssh_keys_only_off'


def test_a_refusal_by_the_broker_comes_back_with_its_reason():
    reply = {'ok': False, 'error': 'no admin account has a usable SSH key: add one first'}
    c = Console(reply, body={'option': 'ssh_keys_only', 'enabled': True})
    d, code = post(c)
    assert code == 409 and d['success'] is False and 'no admin account has a usable SSH key' in d['error']
    assert c.history and 'refused' in c.history[0][1] and c.audits


def test_an_older_broker_says_restart_pending():
    c = Console(OLD_ACTION, body={'option': 'ssh_keys_only', 'enabled': True})
    d, code = post(c)
    assert code == 503 and 'broker too old' in d['error']


def test_the_page_state_when_not_hardened_asks_nothing_of_the_broker():
    c = Console(OK_ON, hardened=False)
    s = c.ns()['hardening_options_get']()
    assert s['hardened'] is False and s['ssh_keys_only']['available'] is False and c.sent == []


def test_the_page_state_shows_on_in_effect_and_the_reason():
    reply = {'ok': True, 'allowed': False, 'reason': 'no admin account has a usable SSH key', 'accounts': [],
             'keys_only': {'present': True, 'matches': True, 'in_effect': False}}
    s = Console(reply).ns()['hardening_options_get']()['ssh_keys_only']
    assert s['on'] is True and s['in_effect'] is False and s['available'] is False and 'usable SSH key' in s['reason']
    reply = {'ok': True, 'allowed': True, 'reason': '', 'accounts': ['alice'], 'keys_only': {'present': False}}
    s = Console(reply).ns()['hardening_options_get']()['ssh_keys_only']
    assert s['on'] is False and s['available'] is True and s['accounts'] == ['alice']


def test_the_page_state_with_an_older_broker_says_retry():
    s = Console(OLD_ACTION).ns()['hardening_options_get']()['ssh_keys_only']
    assert s['available'] is False and s['retry'] is True


def test_the_page_has_the_card_and_the_confirm_text():
    html = (REPO / 'templates' / 'hardening.html').read_text(encoding='utf-8')
    assert 'id="options"' in html and '/api/hardening/option' in html
    assert 'second terminal' in html and html.count('loadOptions()') >= 3
