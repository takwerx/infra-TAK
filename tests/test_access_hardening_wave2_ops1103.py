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
"""ops #1103 wave 2: sshd, sudo and cron hardening (Hardened posture only, control W9_access).

The broker op runs from the shipped broker against a real temp folder (paths and the owner
uid are swapped for the test; the commands sshd, visudo and systemctl are faked). The console
side runs from the shipped app.py text against a fake broker.
"""

import ast
import importlib.util
import os
import pathlib
import stat
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops1103_w9',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()
REAL_PROBE = getattr(B, '_access_sshd_probe', None)

# Keys a Hardened sshd drop-in must never carry: a way in, a way out, or a way to run a
# command as root.
FORBIDDEN_SSHD = ('port', 'passwordauthentication', 'permitrootlogin', 'allowusers', 'allowgroups',
                  'denyusers', 'allowtcpforwarding', 'allowagentforwarding', 'ciphers',
                  'kexalgorithms', 'macs', 'match', 'include', 'listenaddress',
                  'authorizedkeyscommand', 'authorizedkeysfile', 'authorizedprincipalscommand',
                  'forcecommand', 'subsystem', 'usepam', 'kbdinteractiveauthentication',
                  'permittunnel', 'gatewayports', 'permitopen', 'banner', 'hostkey')


class FakeBox:
    """A temp folder that stands in for /etc, with the commands the broker runs faked."""

    def __init__(self, tmp, monkeypatch, sshd_ok=True, visudo_ok=True, reload_ok=True,
                 probe_ok=True, sshd_running=True, effective=None, with_dir=True,
                 socket_only=False, visudo_timeout=False, sudo_rs=False, visudo_rs=None,
                 first_wins=False, rocky=False, bad_x11=False):
        self.first_wins, self.bad_x11 = first_wins or rocky, bad_x11
        self.sudo_rs = sudo_rs
        self.visudo_rs = sudo_rs if visudo_rs is None else visudo_rs
        self.tmp = pathlib.Path(tmp)
        self.cmds = []
        self.sshd_ok, self.visudo_ok, self.reload_ok = sshd_ok, visudo_ok, reload_ok
        self.probe_ok, self.sshd_running = probe_ok, sshd_running
        self.socket_only, self.visudo_timeout = socket_only, visudo_timeout
        self.effective = effective
        ssh = self.tmp / 'ssh'
        (ssh / 'sshd_config.d').mkdir(parents=True) if with_dir else ssh.mkdir(parents=True)
        (self.tmp / 'sudoers.d').mkdir()
        (self.tmp / 'logrotate.d').mkdir()
        (self.tmp / 'state').mkdir()
        for d in ('cron.d', 'cron.daily', 'cron.hourly', 'cron.monthly', 'cron.weekly'):
            (self.tmp / d).mkdir()
            os.chmod(self.tmp / d, 0o755)
        (self.tmp / 'crontab').write_text('SHELL=/bin/sh\n')
        os.chmod(self.tmp / 'crontab', 0o644)
        (ssh / 'sshd_config').write_text('Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n')
        os.chmod(ssh / 'sshd_config', 0o644)
        if with_dir:
            (ssh / 'sshd_config.d' / '50-cloud-init.conf').write_text('PasswordAuthentication no\n')
            os.chmod(ssh / 'sshd_config.d' / '50-cloud-init.conf', 0o644)
        if rocky and with_dir:          # what Rocky 9 ships (measured, ops #2977): sshd keeps this X11 value
            (ssh / 'sshd_config.d' / '50-redhat.conf').write_text(
                'Include /etc/crypto-policies/back-ends/opensshserver.config\nSyslogFacility AUTHPRIV\n'
                'UsePAM yes\nX11Forwarding yes\nPrintMotd no\n')
            os.chmod(ssh / 'sshd_config.d' / '50-redhat.conf', 0o644)
        t = str(self.tmp)
        monkeypatch.setattr(B, 'ACCESS_SSHD_DIR', t + '/ssh/sshd_config.d')
        monkeypatch.setattr(B, 'ACCESS_SSHD_MAIN', t + '/ssh/sshd_config')
        monkeypatch.setattr(B, 'ACCESS_SSHD_DROPIN', t + '/ssh/sshd_config.d/99-infra-tak-hardened.conf')
        monkeypatch.setattr(B, 'ACCESS_SSHD_X11', t + '/ssh/sshd_config.d/00-infra-tak-x11.conf', raising=False)
        monkeypatch.setattr(B, 'ACCESS_SUDOERS', t + '/sudoers.d/99-infra-tak-hardened')
        monkeypatch.setattr(B, 'ACCESS_LOGROTATE', t + '/logrotate.d/infra-tak-sudo')
        monkeypatch.setattr(B, 'ACCESS_STATE', t + '/state/access-harden.json')
        monkeypatch.setattr(B, 'ACCESS_SUDO_LOG', t + '/sudo.log')
        monkeypatch.setattr(B, 'ACCESS_CRON', tuple((t + '/' + p, m) for p, m in (
            ('cron.d', 0o700), ('cron.daily', 0o700), ('cron.hourly', 0o700),
            ('cron.monthly', 0o700), ('cron.weekly', 0o700), ('crontab', 0o600))))
        # wave 3 (ops #1103): cron.allow and at.allow and the spools they are made from
        (self.tmp / 'spool' / 'crontabs').mkdir(parents=True)
        (self.tmp / 'spool' / 'atjobs').mkdir()
        monkeypatch.setattr(B, 'ACCESS_CRON_ALLOW', t + '/cron.allow')
        monkeypatch.setattr(B, 'ACCESS_AT_ALLOW', t + '/at.allow')
        monkeypatch.setattr(B, 'ACCESS_CRON_SPOOLS', (t + '/spool/crontabs',))
        monkeypatch.setattr(B, 'ACCESS_AT_SPOOLS', (t + '/spool/atjobs',))
        # ops #2977 item 3: revert also takes out the PAM lockout switch, so those paths stay in the temp folder
        monkeypatch.setattr(B, 'ACCESS_PAM_FAILLOCK_CONF', t + '/pam/security/faillock.conf')
        monkeypatch.setattr(B, 'ACCESS_PAM_PWQUALITY', t + '/pam/security/pwquality.conf.d/99-infra-tak.conf')
        monkeypatch.setattr(B, 'ACCESS_PAM_PROFILE_DIR', t + '/pam/pam-configs')
        monkeypatch.setattr(B, 'ACCESS_PAM_STATE', t + '/pam/state/pam-policy.json')
        monkeypatch.setattr(B, 'ACCESS_PAM_AUTH', {'debian': t + '/pam/pam.d/common-auth', 'rhel': t + '/pam/pam.d/system-auth'})
        monkeypatch.setattr(B, 'ACCESS_PAM_ACCOUNT', {'debian': t + '/pam/pam.d/common-account', 'rhel': t + '/pam/pam.d/system-auth'})
        monkeypatch.setattr(B, 'ACCESS_PAM_PASSWORD', {'debian': t + '/pam/pam.d/common-password', 'rhel': t + '/pam/pam.d/system-auth'})
        monkeypatch.setattr(B, 'ACCESS_PAM_AUTHSELECT_DIR', t + '/pam/authselect/')
        monkeypatch.setattr(B, '_access_allow_group', lambda path: (os.getgid(), 0o640))
        monkeypatch.setattr(B, 'ACCESS_OWNER_UID', os.getuid())
        monkeypatch.setattr(B, '_write_root_file', self._write)
        monkeypatch.setattr(B, '_sudoers_safe_binaries', lambda n: ['/usr/bin/' + n])
        monkeypatch.setattr(B, '_access_run', self._run)
        monkeypatch.setattr(B, '_access_sshd_probe', self._probe)

    def _write(self, path, data, mode):
        tmp = path + '.tmp-test'                  # like the real one: write beside it, then rename
        with open(tmp, 'wb') as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)

    def _run(self, argv, timeout=30):
        self.cmds.append(list(argv))
        name, rest = os.path.basename(argv[0]), argv[1:]
        if name == 'sshd' and rest == ['-t']:
            return (0, '') if self.sshd_ok and not self._bad_dropin() else (255, 'bad config')
        if name == 'sshd' and rest == ['-T']:
            if self.effective is not None:
                return 0, self.effective
            lines = ['port 22', 'listenaddress 0.0.0.0:22']
            if self.first_wins:         # sshd -T: the Include comes first, the first value of a key wins
                return 0, '\n'.join(lines + [k + ' ' + v for k, v in self._first_wins().items()])
            try:
                for ln in open(B.ACCESS_SSHD_DROPIN).read().splitlines():
                    if ln and not ln.startswith('#'):
                        k, v = ln.split(' ', 1)
                        lines.append(k.lower() + ' ' + v)
            except OSError:
                pass
            return 0, '\n'.join(lines)
        if name in ('sudo', 'visudo') and rest == ['--version']:
            rs = self.sudo_rs if name == 'sudo' else self.visudo_rs
            return 0, (name + '-rs 0.2.13' if rs else name.capitalize() + ' version 1.9.16p2')
        if name == 'visudo':
            if self.visudo_timeout:
                import subprocess
                raise subprocess.TimeoutExpired(argv, timeout)
            if self.visudo_rs and rest and rest[0] == '-cf' and 'logfile' in open(rest[1]).read():
                return 1, "visudo: unknown setting: 'logfile'"      # what sudo-rs says (ops #2052)
            return (0, '') if self.visudo_ok else (1, 'syntax error')
        if name == 'systemctl' and rest[0] == 'is-active':
            if self.socket_only:
                return (0, 'active') if rest[1].endswith('.socket') else (3, 'inactive')
            return (0, 'active') if self.sshd_running else (3, 'inactive')
        if name == 'systemctl' and rest[0] == 'reload':
            return (0, '') if self.reload_ok else (1, 'Failed to reload')
        return 0, ''

    def _first_wins(self):
        seen = {'x11forwarding': 'no'}      # sshd's own default for a key nobody sets
        files = [os.path.join(B.ACCESS_SSHD_DIR, n) for n in sorted(os.listdir(B.ACCESS_SSHD_DIR))
                 if n.endswith('.conf')] + [B.ACCESS_SSHD_MAIN]
        got = {}
        for path in files:
            for ln in open(path).read().splitlines():
                ln = ln.strip()
                if not ln or ln.startswith('#'):
                    continue
                k, _, v = ln.partition(' ')
                if k.lower() == 'match':
                    break
                if k.lower() in ('include', 'subsystem', 'port'):
                    continue
                got.setdefault(k.lower(), v.strip())
        seen.update(got)
        return seen

    def _bad_dropin(self):
        return self.bad_x11 and os.path.exists(getattr(B, 'ACCESS_SSHD_X11', '/nonexistent'))

    def _probe(self, listen, wait=None):
        return (self.probe_ok, 'banner' if self.probe_ok else 'refused')

    # helpers
    def p(self, name):
        return str(self.tmp / name)

    def mode(self, name):
        return stat.S_IMODE(os.lstat(self.tmp / name).st_mode)

    def reloads(self):
        return [c for c in self.cmds if os.path.basename(c[0]) == 'systemctl' and c[1] == 'reload']


@pytest.fixture
def box(tmp_path, monkeypatch):
    return FakeBox(tmp_path, monkeypatch)


def apply():
    return B._do_access_harden({'action': 'apply'})


# ── what the text says ───────────────────────────────────────────────────────

def test_sshd_text_carries_only_the_listed_keys_and_never_a_way_in_or_out():
    keys = [ln.split()[0].lower() for ln in B._access_sshd_text().splitlines()
            if ln and not ln.startswith('#')]
    assert keys == [k.lower() for k, _ in B.ACCESS_SSHD_LINES]
    assert not set(keys) & set(FORBIDDEN_SSHD)
    assert 'match' not in B._access_sshd_text().lower().replace('first value', '')


def test_sshd_values_that_could_cut_an_operator_off_stay_at_the_safe_side():
    v = dict(B.ACCESS_SSHD_LINES)
    assert v['PubkeyAuthentication'] == 'yes' and v['PermitEmptyPasswords'] == 'no'
    assert int(v['MaxSessions']) >= 10                    # the default: no new limit on TAK Portal
    assert 'MaxAuthTries' not in v        # 4 refuses an operator whose ssh-agent holds 5 keys (box test)
    assert int(v['LoginGraceTime']) >= 60
    assert int(v['ClientAliveCountMax']) >= 3             # a dead peer only; never a busy one
    assert v['LogLevel'] == 'INFO'                        # what fail2ban reads today


def test_sudo_text_is_two_defaults_lines_and_no_rule():
    lines = [ln for ln in B._access_sudo_text().splitlines() if ln and not ln.startswith('#')]
    assert lines == list(B.ACCESS_SUDO_LINES)
    assert all(ln.startswith('Defaults ') for ln in lines)
    assert 'NOPASSWD' not in B._access_sudo_text() and 'ALL' not in B._access_sudo_text()


# ── the broker takes an action and nothing else ──────────────────────────────

@pytest.mark.parametrize('extra', [{'content': 'x'}, {'path': '/etc/shadow'}, {'content_b64': 'eA=='},
                                   {'lines': ['Port 22']}, {'user': 'root'}])
def test_broker_refuses_any_field_but_the_action(extra):
    verdict = B._evaluate(dict({'op': 'access_harden', 'action': 'apply'}, **extra))
    assert verdict[0] == 'DENY'


@pytest.mark.parametrize('action', ['install', 'write', '', None, 'APPLY'])
def test_broker_refuses_an_unknown_action(action):
    assert B._evaluate({'op': 'access_harden', 'action': action})[0] == 'DENY'


@pytest.mark.parametrize('action', ['status', 'apply', 'revert'])
def test_broker_allows_the_three_actions(action):
    assert B._evaluate({'op': 'access_harden', 'action': action})[0] == 'ALLOW'


def test_the_generic_write_path_still_cannot_make_a_sudoers_or_cron_file():
    for path in (B.ACCESS_SUDOERS, '/etc/sudoers.d/99-x', '/etc/cron.d/x', '/etc/crontab',
                 '/etc/logrotate.d/x', '/var/lib/takwerx-broker/access-harden.json'):
        with pytest.raises(B.Denied):
            B._path_allowed(path)


# ── apply and revert on a real folder ────────────────────────────────────────

def test_apply_writes_the_three_files_and_narrows_the_modes(box):
    r = apply()
    assert r['ok'] and r['ssh']['dropin_matches'] and r['sudo']['matches'] and r['sudo']['logrotate']
    assert open(box.p('ssh/sshd_config.d/99-infra-tak-hardened.conf')).read() == B._access_sshd_text()
    assert open(box.p('sudoers.d/99-infra-tak-hardened')).read() == B._access_sudo_text()
    assert box.mode('sudoers.d/99-infra-tak-hardened') == 0o440
    assert box.mode('ssh/sshd_config.d/99-infra-tak-hardened.conf') == 0o600
    assert box.mode('ssh/sshd_config') == 0o600
    assert box.mode('ssh/sshd_config.d/50-cloud-init.conf') == 0o600
    for d in ('cron.d', 'cron.daily', 'cron.hourly', 'cron.monthly', 'cron.weekly'):
        assert box.mode(d) == 0o700
    assert box.mode('crontab') == 0o600
    # the operator's own files are untouched except their mode
    assert 'PasswordAuthentication no' in open(box.p('ssh/sshd_config.d/50-cloud-init.conf')).read()
    assert open(box.p('ssh/sshd_config')).read() == 'Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n'


def test_apply_checks_then_reloads_sshd_and_never_restarts_it(box):
    apply()
    names = [(os.path.basename(c[0]), c[1]) for c in box.cmds]
    assert ('sshd', '-t') in names and ('sshd', '-T') in names
    assert names.index(('sshd', '-t')) < names.index(('systemctl', 'reload'))
    assert not any(n == ('systemctl', 'restart') for n in names)


def test_apply_twice_changes_nothing_and_keeps_the_first_old_modes(box):
    apply()
    first = B._access_state_load()
    r = apply()
    assert r['ok'] and B._access_state_load()['cron_modes'] == first['cron_modes']
    assert first['cron_modes'][box.p('cron.d')] == 0o755 and first['cron_modes'][box.p('crontab')] == 0o644
    assert first['sshd_modes'][box.p('ssh/sshd_config')] == 0o644


def test_revert_puts_every_mode_back_and_removes_every_file(box):
    apply()
    r = B._do_access_harden({'action': 'revert'})
    assert r['ok']
    for name in ('ssh/sshd_config.d/99-infra-tak-hardened.conf', 'sudoers.d/99-infra-tak-hardened',
                 'logrotate.d/infra-tak-sudo', 'state/access-harden.json'):
        assert not os.path.exists(box.p(name)), name
    assert box.mode('cron.d') == 0o755 and box.mode('crontab') == 0o644
    assert box.mode('ssh/sshd_config') == 0o644
    assert box.mode('ssh/sshd_config.d/50-cloud-init.conf') == 0o644
    assert box.reloads()                                  # sshd is told the drop-in is gone


def test_revert_on_a_box_that_never_had_it_is_clean(box):
    r = B._do_access_harden({'action': 'revert'})
    assert r['ok'] and not box.reloads()


def test_modes_are_only_ever_narrowed(box):
    os.chmod(box.p('cron.daily'), 0o500)
    os.chmod(box.p('crontab'), 0o400)
    apply()
    assert box.mode('cron.daily') == 0o500 and box.mode('crontab') == 0o400


def test_cron_symlinks_and_files_root_does_not_own_are_left_alone(box, monkeypatch):
    os.rmdir(box.p('cron.weekly'))
    os.symlink(box.p('cron.d'), box.p('cron.weekly'))
    apply()
    assert box.mode('cron.d') == 0o700
    st = os.lstat(box.p('cron.weekly'))
    assert stat.S_ISLNK(st.st_mode)
    monkeypatch.setattr(B, 'ACCESS_OWNER_UID', os.getuid() + 1)       # nothing here is "root's"
    os.chmod(box.p('cron.hourly'), 0o755)
    B._access_apply_cron({})
    assert box.mode('cron.hourly') == 0o755


# ── a failed step puts everything back (the lock-out guard) ──────────────────

def _nothing_left(box):
    for name in ('ssh/sshd_config.d/99-infra-tak-hardened.conf', 'sudoers.d/99-infra-tak-hardened',
                 'logrotate.d/infra-tak-sudo', 'state/access-harden.json'):
        assert not os.path.exists(box.p(name)), name
    assert box.mode('ssh/sshd_config') == 0o644 and box.mode('cron.d') == 0o755


def test_sshd_t_failure_after_the_write_removes_the_drop_in(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch)
    monkeypatch.setattr(box, '_bad_dropin', lambda: os.path.exists(B.ACCESS_SSHD_DROPIN))
    r = apply()
    assert not r['ok'] and 'sshd -t rejected' in r['error']
    _nothing_left(box)


def test_a_dead_sshd_after_the_reload_removes_the_drop_in_and_reloads_again(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, probe_ok=False)
    r = apply()
    assert not r['ok'] and 'does not answer' in r['error']
    _nothing_left(box)
    assert len(box.reloads()) == 2                        # once for ours, once to take it back


def test_a_failed_reload_removes_the_drop_in(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, reload_ok=False)
    r = apply()
    assert not r['ok'] and 'reload' in r['error']
    _nothing_left(box)


def test_visudo_failure_removes_the_sudo_file_and_takes_the_sshd_part_back(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, visudo_ok=False)
    r = apply()
    assert not r['ok'] and 'visudo' in r['error']
    _nothing_left(box)


def test_a_config_that_is_already_broken_is_not_touched_and_says_so(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, sshd_ok=False)
    r = apply()
    assert r['ok'] and 'ssh' in r['skipped']
    assert not os.path.exists(box.p('ssh/sshd_config.d/99-infra-tak-hardened.conf'))
    assert 'sshd -t fails before the change' in ' '.join(r['notes'])
    assert os.path.exists(box.p('sudoers.d/99-infra-tak-hardened'))     # the other parts still go in


def test_a_box_without_the_drop_in_folder_is_not_touched(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, with_dir=False)
    r = apply()
    assert r['ok'] and 'ssh' in r['skipped']
    assert not os.path.exists(box.p('ssh/sshd_config.d'))


def test_a_box_where_sshd_is_not_running_gets_the_file_and_no_reload(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, sshd_running=False)
    r = apply()
    assert r['ok'] and not box.reloads()


def test_a_value_set_earlier_wins_and_the_status_says_which(tmp_path, monkeypatch):
    eff = 'logingracetime 600\nlistenaddress 0.0.0.0:22\nloglevel INFO\nclientaliveinterval 15\n'
    box = FakeBox(tmp_path, monkeypatch, effective=eff)
    r = apply()
    assert r['ok'] and any('LoginGraceTime is 600' in n for n in r['notes'])
    assert r['ssh']['not_in_effect'] and 'LoginGraceTime is 600' in ' '.join(r['ssh']['not_in_effect'])


def test_status_sees_a_file_an_operator_changed(box):
    apply()
    with open(B.ACCESS_SSHD_DROPIN, 'a') as f:
        f.write('PermitRootLogin yes\n')
    assert B._do_access_harden({'action': 'status'})['ssh']['dropin_matches'] is False


# ── ops #2977 item 4: X11Forwarding on Rocky 9 ───────────────────────────────

def _x11():
    """What sshd -T says about X11Forwarding on this box."""
    return B._access_sshd_effective()[0].get('x11forwarding')


def _ops_file(box, name, text):
    (pathlib.Path(box.p('ssh/sshd_config.d')) / name).write_text(text)


def test_rocky_x11_is_off_after_apply_not_only_in_our_file(tmp_path, monkeypatch):
    """The proof test (ops #2977, seen on a Rocky 9 box): 50-redhat.conf sorts before our drop-in and
    sets X11Forwarding yes, sshd keeps the first value, and the apply log said 'not in effect'."""
    FakeBox(tmp_path, monkeypatch, rocky=True)
    assert _x11() == 'yes'                                 # the box as Rocky ships it
    r = apply()
    assert r['ok'], r
    assert _x11() == 'no'
    assert not any('X11Forwarding' in n for n in r['notes'])
    assert not any('X11Forwarding' in n for n in r['ssh']['not_in_effect'])
    assert r['ssh']['x11_dropin_present'] and r['ssh']['x11_dropin_matches'] and not r['ssh']['x11_fixable']


def test_the_early_x11_file_carries_one_key_and_the_distro_file_is_not_edited(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, rocky=True)
    before = open(box.p('ssh/sshd_config.d/50-redhat.conf')).read()
    apply()
    keys = [ln.split()[0].lower() for ln in open(B.ACCESS_SSHD_X11).read().splitlines()
            if ln and not ln.startswith('#')]
    assert keys == ['x11forwarding']
    assert os.path.basename(B.ACCESS_SSHD_X11) < '50-redhat.conf'
    assert open(box.p('ssh/sshd_config.d/50-redhat.conf')).read() == before
    assert box.mode('ssh/sshd_config.d/00-infra-tak-x11.conf') == 0o600


def test_ubuntu_style_box_gets_no_early_file(tmp_path, monkeypatch):
    FakeBox(tmp_path, monkeypatch, first_wins=True)
    r = apply()
    assert r['ok'] and _x11() == 'no'
    assert not os.path.exists(B.ACCESS_SSHD_X11)
    assert r['ssh']['x11_dropin_present'] is False and r['ssh']['x11_fixable'] is False


def test_a_value_the_operator_set_is_left_alone_and_the_note_says_so(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, first_wins=True)
    _ops_file(box, '10-ops.conf', 'X11Forwarding yes\n')
    r = apply()
    assert r['ok'] and not os.path.exists(B.ACCESS_SSHD_X11)
    assert any('X11Forwarding is yes' in n for n in r['notes'])
    assert r['ssh']['x11_fixable'] is False               # so Update Now does not apply again and again


def test_an_operator_value_ahead_of_the_distro_file_is_not_overridden(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, rocky=True)
    _ops_file(box, '10-ops.conf', 'X11Forwarding yes\n')
    r = apply()
    assert r['ok'] and not os.path.exists(B.ACCESS_SSHD_X11) and _x11() == 'yes'
    assert r['ssh']['x11_fixable'] is False


def test_a_match_block_that_sets_x11_is_not_a_global_value(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, first_wins=True)
    _ops_file(box, '50-redhat.conf', 'UsePAM yes\nMatch User ops\n    X11Forwarding yes\n')
    r = apply()
    assert r['ok'] and not os.path.exists(B.ACCESS_SSHD_X11) and _x11() == 'no'


def test_apply_twice_changes_nothing_the_second_time(tmp_path, monkeypatch):
    FakeBox(tmp_path, monkeypatch, rocky=True)
    apply()
    first = open(B.ACCESS_SSHD_X11).read()
    r = apply()
    assert r['ok'] and open(B.ACCESS_SSHD_X11).read() == first and _x11() == 'no'


def test_a_box_hardened_before_this_fix_is_seen_as_fixable_then_fixed(tmp_path, monkeypatch):
    FakeBox(tmp_path, monkeypatch, rocky=True)
    apply()
    os.unlink(B.ACCESS_SSHD_X11)                          # the state of a box the old version hardened
    s = B._do_access_harden({'action': 'status'})
    assert s['ssh']['x11_fixable'] is True and s['ssh']['x11_dropin_present'] is False
    assert apply()['ok'] and _x11() == 'no'
    assert B._do_access_harden({'action': 'status'})['ssh']['x11_fixable'] is False


def test_revert_removes_the_early_file_and_leaves_the_distro_file(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, rocky=True)
    apply()
    r = B._do_access_harden({'action': 'revert'})
    assert r['ok']
    assert not os.path.exists(B.ACCESS_SSHD_X11) and not os.path.exists(B.ACCESS_SSHD_DROPIN)
    assert 'X11Forwarding yes' in open(box.p('ssh/sshd_config.d/50-redhat.conf')).read()
    assert _x11() == 'yes'


@pytest.mark.parametrize('kw', [{'bad_x11': True}, {'probe_ok': False}, {'reload_ok': False}])
def test_a_failed_apply_leaves_neither_sshd_file(tmp_path, monkeypatch, kw):
    FakeBox(tmp_path, monkeypatch, rocky=True, **kw)
    r = apply()
    assert r['ok'] is False
    assert not os.path.exists(B.ACCESS_SSHD_X11) and not os.path.exists(B.ACCESS_SSHD_DROPIN)


def test_the_console_cannot_rewrite_the_early_file():
    assert '/etc/ssh/sshd_config.d/00-infra-tak-x11.conf' in B.PATH_DENY_EXACT


# ── the console side ─────────────────────────────────────────────────────────

_FUNCS = ('_ac_call', '_ac_apply', '_ac_revert', '_ac_verify', '_hardening_control_w9',
          '_ensure_access_hardening')


class Console:
    def __init__(self, reply, hardened=True, platform='linux', routed=True):
        self.reply, self.hardened, self.platform, self.routed = reply, hardened, platform, routed
        self.sent = []
        self.h = {'posture': 'hardened'} if hardened else {}
        self.saved = 0

    def ns(self):
        me = self

        class BrokerError(Exception):
            pass

        def request(req, timeout=0):
            me.sent.append(req)
            if isinstance(me.reply, Exception):
                raise me.reply
            return me.reply(req) if callable(me.reply) else me.reply

        def save(h):
            me.saved += 1

        ns = {'_sys': types.SimpleNamespace(platform=me.platform), 'os': os,
              '_broker_should_route': lambda: me.routed, '_broker_available': lambda: True,
              '_broker_request': request, 'BrokerError': BrokerError,
              'is_hardened': lambda: me.hardened, 'load_hardening': lambda: me.h,
              'save_hardening': save}
        for node in TREE.body:
            if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
                exec(ast.get_source_segment(APP, node), ns)
        missing = [n for n in _FUNCS if n not in ns]
        assert not missing, f'ops #1103 W9 helpers missing from app.py: {missing}'
        return ns


GOOD_STATUS = {'ok': True, 'ssh': {'dropin_present': True, 'dropin_matches': True, 'files_ok': True,
                                   'not_in_effect': []},
               'sudo': {'present': True, 'matches': True, 'logrotate': True},
               'cron': {'/etc/cron.d': {'mode': '0o700', 'ok': True}}, 'skipped': []}


def test_console_sends_the_action_and_nothing_else():
    c = Console(dict(GOOD_STATUS, notes=[]))
    ns = c.ns()
    h, logs = {}, []
    assert ns['_ac_apply'](h, logs.append) is True
    assert c.sent == [{'op': 'access_harden', 'action': 'apply'}]
    assert 'W9_access' in h['applied']
    ns['_ac_revert'](h, logs.append)
    assert c.sent[-1] == {'op': 'access_harden', 'action': 'revert'} and 'W9_access' not in h['applied']


def test_an_older_broker_is_called_too_old_not_broken():
    c = Console({'ok': False, 'code': 'DENIED', 'error': 'unknown op: access_harden'})
    ns = c.ns()
    logs = []
    assert ns['_ac_apply']({}, logs.append) is False
    assert 'broker too old, restart pending' in logs[0]


def test_the_startup_step_never_raises_on_an_old_broker_and_saves_nothing():
    c = Console({'ok': False, 'code': 'DENIED', 'error': 'unknown op: access_harden'})
    ns = c.ns()
    lines = []
    assert ns['_ensure_access_hardening'](lines.append) is False
    assert c.saved == 0 and 'NOT applied' in lines[-1] and 'too old' in lines[-1]


def test_a_standard_box_gets_nothing():
    c = Console(dict(GOOD_STATUS), hardened=False)
    assert c.ns()['_ensure_access_hardening'](lambda m: None) is False
    assert c.sent == []


def test_a_hardened_box_that_already_verifies_is_left_alone():
    c = Console(dict(GOOD_STATUS))
    c.h['applied'] = {'W9_access': {'notes': []}}
    assert c.ns()['_ensure_access_hardening'](lambda m: None) is False
    assert [s['action'] for s in c.sent] == ['status']


def test_a_hardened_box_without_the_files_gets_them_and_is_saved():
    state = {'applied': False}

    def reply(req):
        if req['action'] == 'apply':
            state['applied'] = True
            return dict(GOOD_STATUS, notes=[])
        return dict(GOOD_STATUS, ssh={'dropin_present': False}, sudo={'present': False}) \
            if not state['applied'] else GOOD_STATUS

    c = Console(reply)
    c.h['applied'] = {'W8_host': {}}
    assert c.ns()['_ensure_access_hardening'](lambda m: None) is True
    assert c.saved == 1 and 'W9_access' in c.h['applied']


@pytest.mark.parametrize('patch,word', [
    ({'ssh': {'dropin_present': True, 'dropin_matches': False, 'files_ok': True}}, 'sshd drop-in differs'),
    ({'ssh': {'dropin_present': False, 'files_ok': True}}, 'sshd drop-in missing'),
    ({'sudo': {'present': True, 'matches': False}}, 'sudo drop-in differs'),
    ({'cron': {'/etc/cron.d': {'mode': '0o755', 'ok': False}}}, '/etc/cron.d is 0o755'),
    ({'ssh': {'dropin_present': True, 'dropin_matches': True, 'files_ok': False}}, 'readable by others'),
])
def test_verify_names_what_is_wrong(patch, word):
    c = Console(dict(GOOD_STATUS, **patch))
    h = {'applied': {'W9_access': {'notes': []}}}
    ok, why = c.ns()['_ac_verify'](h)
    assert ok is False and word in why


def test_verify_accepts_a_part_the_broker_skipped_and_says_a_key_is_not_in_effect():
    c = Console(dict(GOOD_STATUS, skipped=['ssh'], ssh={'dropin_present': False, 'files_ok': True}))
    assert c.ns()['_ac_verify']({'applied': {'W9_access': {'notes': ['x']}}})[0] is True
    c = Console(dict(GOOD_STATUS, ssh={'dropin_present': True, 'dropin_matches': True, 'files_ok': True,
                                       'not_in_effect': ['LoginGraceTime is 600']}))
    ok, why = c.ns()['_ac_verify']({'applied': {'W9_access': {'notes': []}}})
    assert ok and 'LoginGraceTime is 600' in why


def test_verify_asks_for_the_early_x11_file_where_it_is_missing_or_differs():
    applied = {'applied': {'W9_access': {'notes': []}}}
    ssh = {'dropin_present': True, 'dropin_matches': True, 'files_ok': True, 'not_in_effect': [],
           'x11_fixable': True, 'x11_dropin_present': False, 'x11_dropin_matches': False}
    ok, why = Console(dict(GOOD_STATUS, ssh=ssh)).ns()['_ac_verify'](applied)
    assert ok is False and 'sshd X11 drop-in missing' in why
    ssh = dict(ssh, x11_fixable=False, x11_dropin_present=True)
    ok, why = Console(dict(GOOD_STATUS, ssh=ssh)).ns()['_ac_verify'](applied)
    assert ok is False and 'sshd X11 drop-in differs' in why
    ssh = dict(ssh, x11_dropin_matches=True)
    assert Console(dict(GOOD_STATUS, ssh=ssh)).ns()['_ac_verify'](applied)[0]


def test_verify_is_false_when_it_was_never_applied():
    assert Console(dict(GOOD_STATUS)).ns()['_ac_verify']({})[0] is False


def test_not_linux_does_nothing_and_does_not_fail():
    c = Console(dict(GOOD_STATUS), platform='darwin')
    ns = c.ns()
    assert ns['_ac_apply']({}, lambda m: None) is True and c.sent == []


def test_w9_runs_after_w8_and_before_w1_which_stays_last():
    block = ast.get_source_segment(APP, next(n for n in TREE.body if isinstance(n, ast.FunctionDef)
                                             and n.name == '_hardening_registry'))
    order = [ln.strip().rstrip(',') for ln in block.splitlines() if ln.strip().startswith('_hardening_control_')]
    assert order.index('_hardening_control_w8()') < order.index('_hardening_control_w9()') \
        < order.index('_hardening_control_w1()') == len(order) - 1


def test_the_startup_converge_is_wired_in_next_to_wave_one():
    assert '_ensure_access_hardening()' in APP
    assert APP.index('_ensure_host_hardening()') < APP.index('_ensure_access_hardening()')


# ── the probe after the reload (measured on Ubuntu 22.04: the first try is refused) ─────────────

class _Sock:
    def __init__(self, banner):
        self.banner = banner

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def settimeout(self, t):
        pass

    def recv(self, n):
        return self.banner


def _probe_world(monkeypatch, refusals, banner=b'SSH-2.0-OpenSSH_8.9\r\n'):
    calls = {'n': 0, 'slept': 0.0}
    clock = {'t': 0.0}

    def create(addr, timeout=0):
        calls['n'] += 1
        if calls['n'] <= refusals:
            raise ConnectionRefusedError(111, 'Connection refused')
        return _Sock(banner)

    def sleep(x):
        calls['slept'] += x
        clock['t'] += x

    monkeypatch.setattr(B, '_access_sshd_unit', lambda: 'ssh.service')
    monkeypatch.setattr(B.socket, 'create_connection', create)
    # the broker module gets its own time stand-in: a patch of time.sleep itself is seen by every thread (ops #1446)
    monkeypatch.setattr(B, 'time', types.SimpleNamespace(sleep=sleep, monotonic=lambda: clock['t']))
    return calls


def test_probe_tries_again_while_sshd_re_executes_after_the_reload(monkeypatch):
    calls = _probe_world(monkeypatch, refusals=3)
    ok, text = REAL_PROBE(['0.0.0.0:22', '[::]:22'])
    assert ok and 'banner' in text
    assert calls['n'] >= 4 and calls['slept'] > 0


def test_probe_gives_up_after_its_wait_when_sshd_never_answers(monkeypatch):
    calls = _probe_world(monkeypatch, refusals=10 ** 6)
    ok, text = REAL_PROBE(['0.0.0.0:22'], wait=3.0)
    assert not ok and 'refused' in text.lower()
    assert 3.0 <= calls['slept'] <= 4.0


def test_probe_wants_an_ssh_banner_not_just_an_open_port(monkeypatch):
    _probe_world(monkeypatch, refusals=0, banner=b'HTTP/1.1 400\r\n')
    ok, text = REAL_PROBE(['0.0.0.0:22'], wait=1.0)
    assert not ok and 'no SSH banner' in text


def test_probe_maps_wildcard_listen_addresses_to_loopback(monkeypatch):
    seen = []
    _probe_world(monkeypatch, refusals=0)
    monkeypatch.setattr(B.socket, 'create_connection', lambda addr, timeout=0: (seen.append(addr), _Sock(b'SSH-2.0-x'))[1])
    REAL_PROBE(['0.0.0.0:2222', '[::]:2222'])
    assert seen[0] == ('127.0.0.1', 2222)


def test_logrotate_file_sets_su_root_because_var_log_is_group_writable():
    # Ubuntu's /var/log is root:syslog 775: without a `su` line logrotate skips the file
    # ("parent directory has insecure permissions"), measured on Ubuntu 22.04 ARM64.
    text = B._access_logrotate_text()
    assert '/var/log/sudo.log {' in text and 'su root root' in text and 'create 0600 root root' in text


# ── what the security read of the first version found (each is red on that version) ──────────

def test_a_timeout_or_error_part_way_takes_everything_back(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, visudo_timeout=True)
    r = apply()
    assert not r['ok'] and 'TimeoutExpired' in r['error']
    _nothing_left(box)


def test_sudo_defaults_never_lengthen_the_password_timeout():
    # sudo's own default is 5 minutes (upstream and RHEL); Ubuntu's build uses 15.
    assert 'Defaults timestamp_timeout=5' in B.ACCESS_SUDO_LINES


def test_the_sudo_file_is_checked_before_sudo_can_read_it(box):
    apply()
    checked = [c for c in box.cmds if os.path.basename(c[0]) == 'visudo' and c[1] == '-cf']
    assert checked and checked[0][2].endswith('99-infra-tak-hardened.new')     # a name with a dot: sudo skips it
    assert not os.path.exists(box.p('sudoers.d/99-infra-tak-hardened.new'))


def test_a_rejected_sudo_file_never_reaches_the_name_sudo_reads(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, visudo_ok=False)
    seen = []
    real_replace = os.replace
    monkeypatch.setattr(os, 'replace', lambda a, b: (seen.append(b), real_replace(a, b))[1])
    apply()
    assert not any(b.endswith('sudoers.d/99-infra-tak-hardened') for b in seen)


def test_a_file_with_a_second_hard_link_is_not_narrowed(box):
    os.link(box.p('ssh/sshd_config.d/50-cloud-init.conf'), box.p('ssh/sshd_config.d/other.conf'))
    apply()
    assert box.mode('ssh/sshd_config.d/50-cloud-init.conf') == 0o644 and box.mode('ssh/sshd_config.d/other.conf') == 0o644
    assert box.mode('ssh/sshd_config') == 0o600           # an ordinary file in the same run is


def test_a_symlink_in_the_drop_in_folder_is_not_followed(box):
    victim = box.tmp / 'victim.conf'
    victim.write_text('x\n')
    os.chmod(victim, 0o644)
    os.symlink(victim, box.p('ssh/sshd_config.d/link.conf'))
    apply()
    assert stat.S_IMODE(os.lstat(victim).st_mode) == 0o644


def test_narrow_refuses_a_link_swapped_in_after_the_listing(box):
    victim = box.tmp / 'victim2'
    victim.write_text('x\n')
    os.chmod(victim, 0o644)
    os.symlink(victim, box.p('late-link'))
    rec = {}
    assert B._access_narrow(box.p('late-link'), 0o600, rec) is False and rec == {}
    assert stat.S_IMODE(os.lstat(victim).st_mode) == 0o644


def test_the_old_mode_is_noted_before_the_change_is_made(box):
    rec = {}
    assert B._access_narrow(box.p('crontab'), 0o600, rec) is True
    assert rec == {box.p('crontab'): 0o644}


def test_garbage_in_the_state_file_is_dropped_and_never_used(box):
    outside = box.tmp / 'outside'
    outside.write_text('x\n')
    os.chmod(outside, 0o600)
    open(B.ACCESS_STATE, 'w').write(
        '{"cron_modes": {"%s": 511, "%s": 2541, "%s": "755", "%s": true}, "sshd_modes": ["x"], "skipped": ["ssh", "x"]}'
        % (str(outside), box.p('crontab'), box.p('cron.d'), box.p('cron.daily')))
    st = B._access_state_load()
    assert st['cron_modes'] == {} and st['sshd_modes'] == {} and st['skipped'] == ['ssh']
    B._do_access_harden({'action': 'revert'})
    assert stat.S_IMODE(os.lstat(outside).st_mode) == 0o600
    open(B.ACCESS_STATE, 'w').write('[1, 2]')
    assert B._access_state_load() == {}
    open(B.ACCESS_STATE, 'w').write('not json')
    assert B._access_state_load() == {}


def test_the_probe_only_asks_this_box_and_never_a_name_or_a_far_address(monkeypatch):
    monkeypatch.setattr(B, '_access_is_local', lambda h: h in ('127.0.0.1', '::1'))
    t = B._access_probe_targets(['0.0.0.0:22', '[::]:22', '10.9.9.9:22', 'example.com:22', '127.0.0.1:22', '0.0.0.0:abc'])
    assert t == [('127.0.0.1', 22), ('::1', 22)]
    monkeypatch.undo()
    assert B._access_is_local('example.com') is False and B._access_is_local('8.8.8.8') is False
    assert B._access_is_local('127.0.0.1') is True
    many = ['127.0.0.%d:22' % i for i in range(2, 30)]
    monkeypatch.setattr(B, '_access_is_local', lambda h: True)
    assert len(B._access_probe_targets(many)) == B.ACCESS_PROBE_MAX_TARGETS


def test_a_daemon_that_listens_on_no_address_of_this_box_is_left_alone(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, effective='listenaddress 203.0.113.9:22\nport 22\n')
    r = apply()
    assert r['ok'] and 'ssh' in r['skipped'] and 'can be probed' in ' '.join(r['notes'])
    assert not os.path.exists(box.p('ssh/sshd_config.d/99-infra-tak-hardened.conf'))


def test_a_socket_activated_daemon_needs_no_reload(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, socket_only=True)
    r = apply()
    assert r['ok'] and not box.reloads()
    assert os.path.exists(box.p('ssh/sshd_config.d/99-infra-tak-hardened.conf'))
    assert B._access_sshd_unit() == 'socket'


def test_a_sudo_log_that_is_a_link_or_not_roots_is_not_written_through(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch)
    os.symlink(box.p('somewhere-else'), box.p('sudo.log'))
    r = apply()
    assert r['ok'] and 'sudo' in r['skipped'] and 'plain file root owns' in ' '.join(r['notes'])
    assert not os.path.exists(box.p('sudoers.d/99-infra-tak-hardened'))
    os.unlink(box.p('sudo.log'))
    open(box.p('sudo.log'), 'w').close()
    os.link(box.p('sudo.log'), box.p('sudo.log2'))                    # a second hard link
    assert B._access_sudo_log_ok() is False
    os.unlink(box.p('sudo.log2'))
    assert B._access_sudo_log_ok() is True


def test_the_generic_write_path_cannot_touch_the_two_files_the_op_leaves_behind():
    for path in ('/etc/ssh/sshd_config.d/99-infra-tak-hardened.conf', '/var/log/sudo.log'):
        with pytest.raises(B.Denied):
            B._path_allowed(path)
    assert B._evaluate({'op': 'write', 'path': '/etc/ssh/sshd_config.d/99-infra-tak-hardened.conf', 'mode': 'w',
                        'content_b64': 'eA=='})[0] == 'DENY'


def test_a_failed_apply_checks_the_daemon_again_and_says_so(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, probe_ok=False)
    r = apply()
    assert not r['ok'] and 'AFTER THE ROLLBACK sshd does not answer' in r['error']
    assert not os.path.exists(B.ACCESS_STATE)                       # nothing was left to put back


def test_a_failed_apply_that_could_not_put_a_mode_back_keeps_the_state(box, monkeypatch):
    apply()                                                         # a good apply, state saved
    real = B._access_set_mode

    def flaky(p, mode):
        if p.endswith('crontab'):
            raise PermissionError('nope')
        return real(p, mode)

    monkeypatch.setattr(B, '_access_set_mode', flaky)
    monkeypatch.setattr(B, '_access_apply_sudo', lambda notes, skips: 'forced failure')
    r = apply()
    assert not r['ok'] and 'not put back' in r['error'] and 'crontab' in r['error']
    assert os.path.exists(B.ACCESS_STATE)                           # the old modes are still on record


def test_status_survives_a_file_that_vanishes_from_the_drop_in_folder(box, monkeypatch):
    apply()
    real = B._access_sshd_files
    monkeypatch.setattr(B, '_access_sshd_files', lambda: real() + [box.p('ssh/sshd_config.d/gone.conf')])
    assert B._do_access_harden({'action': 'status'})['ok'] is True


# ── sudo-rs (Ubuntu 26.04) has no `logfile` setting: ops #2052 ───────────────

def _sudo_lines(box):
    return [ln for ln in open(B.ACCESS_SUDOERS).read().splitlines() if ln and not ln.startswith('#')]


def test_ops2052_on_sudo_rs_the_apply_goes_through_with_the_timeout_and_no_logfile(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, sudo_rs=True)
    r = apply()
    assert r['ok'], r
    assert _sudo_lines(box) == ['Defaults timestamp_timeout=5']
    assert 'logfile' not in open(B.ACCESS_SUDOERS).read()
    assert not os.path.exists(B.ACCESS_LOGROTATE)          # no log file, so nothing to rotate
    assert any('sudo-rs' in n for n in r['notes'])
    st = B._do_access_harden({'action': 'status'})
    assert st['sudo']['present'] and st['sudo']['matches'] and not st['skipped']


def test_ops2052_on_sudo_rs_a_plain_file_or_link_at_the_log_path_does_not_block_the_apply(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, sudo_rs=True)
    os.symlink('/etc/passwd', B.ACCESS_SUDO_LOG)          # classic sudo would refuse; sudo-rs never opens it
    r = apply()
    assert r['ok'] and not r.get('skipped'), r
    assert _sudo_lines(box) == ['Defaults timestamp_timeout=5']


def test_ops2052_revert_on_sudo_rs_leaves_nothing_behind(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, sudo_rs=True)
    assert apply()['ok']
    assert B._do_access_harden({'action': 'revert'})['ok']
    _nothing_left(box)


def test_ops2052_a_classic_visudo_with_sudo_rs_still_gets_no_logfile(tmp_path, monkeypatch):
    # visudo would accept `logfile`; sudo-rs would then fail to read the file and break sudo for everyone
    box = FakeBox(tmp_path, monkeypatch, sudo_rs=True, visudo_rs=False)
    assert apply()['ok']
    assert 'logfile' not in open(B.ACCESS_SUDOERS).read()


def test_ops2052_a_sudo_rs_visudo_with_a_classic_sudo_gets_no_logfile(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch, sudo_rs=False, visudo_rs=True)
    assert apply()['ok']
    assert 'logfile' not in open(B.ACCESS_SUDOERS).read()


def test_ops2052_classic_sudo_is_unchanged_logfile_timeout_and_logrotate(box):
    r = apply()
    assert r['ok'], r
    assert _sudo_lines(box) == list(B.ACCESS_SUDO_LINES)
    assert any(ln.startswith('Defaults logfile=') for ln in _sudo_lines(box))
    assert os.path.exists(B.ACCESS_LOGROTATE)
    assert not any('sudo-rs' in n for n in r['notes'])


def test_ops2052_the_rs_lines_are_the_classic_lines_minus_logfile():
    assert B.ACCESS_SUDO_LINES_RS == ('Defaults timestamp_timeout=5',)
    assert set(B.ACCESS_SUDO_LINES_RS) < set(B.ACCESS_SUDO_LINES)


def test_ops2052_a_version_command_that_fails_means_classic(tmp_path, monkeypatch):
    box = FakeBox(tmp_path, monkeypatch)
    monkeypatch.setattr(B, '_access_run', lambda argv, timeout=30: (_ for _ in ()).throw(OSError('no sudo')))
    assert B._access_sudo_is_rs() is False
