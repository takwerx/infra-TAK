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
"""infra-TAK #943 (ops #1803): the "Automatic updates" card told the truth about the wrong unit.

On Ubuntu, `unattended-upgrades.service` is the shutdown waiter, not the scheduler. The card
read `systemctl is-enabled unattended-upgrades` for both "installed" and "enabled", so a host
with the package installed, APT::Periodic on and apt-daily-upgrade.timer firing twice a day
showed "not installed - Nothing updates this host automatically" and lost its toggle. Guard
Dog read the same wrong answer.

app.py cannot be imported in a test, so the helpers are cut out by their markers and the three
functions that use them are run against a faked apt host (dpkg-query, apt-config, systemctl).
"""

import pathlib
import re
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
BLOCK = APP[APP.index('# --- ops #1803: apt auto-update state'):APP.index('# --- end ops #1803')]


def _fn(name):
    m = re.search(r'^def %s\(.*?(?=^\S)' % re.escape(name), APP, re.S | re.M)
    assert m, f'{name} not found in app.py'
    return m.group(0)


# What the reporting host (Ubuntu 24.04.5, Ubuntu Pro) printed, from the issue.
REPORTER_DUMP = '''APT::Periodic "";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-security";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}ESMApps:${distro_codename}-apps-security";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}ESM:${distro_codename}-infra-security";
'''


class FakeHost:
    """A faked apt host: package state, `apt-config dump`, and each unit's `is-enabled` answer."""

    def __init__(self, pkg=True, dump=REPORTER_DUMP, units=None, pkg_mgr='apt'):
        self.pkg = pkg
        self.dump = dump
        # the reporter's host: the shutdown waiter is DISABLED, both timers are enabled
        self.units = {'unattended-upgrades': 'disabled', 'apt-daily-upgrade.timer': 'enabled',
                      'apt-daily.timer': 'enabled'}
        self.units.update(units or {})
        self.pkg_mgr = pkg_mgr
        self.calls = []

    def run(self, argv, **kw):
        self.calls.append(list(argv))
        name = argv[0].rsplit('/', 1)[-1]
        if name == 'dpkg-query':
            return types.SimpleNamespace(returncode=0 if self.pkg else 1,
                                         stdout='install ok installed' if self.pkg else '', stderr='')
        if name == 'apt-config':
            return types.SimpleNamespace(returncode=0, stdout=self.dump, stderr='')
        if name == 'systemctl' and argv[1] == 'is-enabled':
            st = self.units.get(argv[2], 'not-found')
            return types.SimpleNamespace(returncode=0 if st.startswith('enabled') else 1, stdout=st + '\n', stderr='')
        if name == 'systemctl' and argv[1] == 'is-active':
            return types.SimpleNamespace(returncode=3, stdout='inactive\n', stderr='')
        raise AssertionError('unexpected command: %r' % (argv,))


def _load(host, ssh_out=None):
    import time
    ns = {
        're': re, 'time': time,
        'subprocess': types.SimpleNamespace(run=host.run),
        '_real_bin': lambda n: '/usr/bin/' + n,
        '_sudo_wrap': lambda c: list(c),
        '_pkg_mgr': lambda: host.pkg_mgr,
        '_AUTO_POSTURE_CACHE': {'ts': 0.0, 'data': None},
        '_AUTO_POSTURE_TTL': 300,
        '_kernel_version_key': lambda v: tuple(int(x) for x in re.findall(r'\d+', v)),
        '_ssh_probe': lambda cfg, cmd, timeout=10: (True, ssh_out),
    }
    exec(compile(BLOCK, 'app.py:ops1803', 'exec'), ns)
    for f in ('_auto_update_posture', '_get_unattended_upgrades_status', '_get_unattended_upgrades_status_remote'):
        exec(compile(_fn(f), 'app.py:' + f, 'exec'), ns)
    return ns


# --- the reported bug ------------------------------------------------------------------------

def test_reporters_host_is_installed_and_applies():
    """Package installed, APT::Periodic on, apt-daily-upgrade.timer enabled, shutdown waiter DISABLED."""
    ns = _load(FakeHost())
    post = ns['_auto_update_posture']()
    assert post['mechanism'] == 'unattended-upgrades'
    assert post['installed'] is True          # was False: the waiter unit exits 1 when disabled
    assert post['enabled'] is True
    assert post['applies'] is True            # Guard Dog reads this one
    assert 'Ubuntu security patches' in post['note']


def test_card_toggle_state_follows_the_schedule_not_the_waiter_unit():
    st = _load(FakeHost())['_get_unattended_upgrades_status']()
    assert st['enabled'] is True              # was False: toggle showed Disabled on a host that patches daily


def test_the_waiter_unit_state_is_never_asked_about():
    host = FakeHost()
    ns = _load(host)
    ns['_auto_update_posture']()
    ns['_get_unattended_upgrades_status']()
    asked = [c[2] for c in host.calls if c[0] == 'systemctl' and c[1] == 'is-enabled']
    assert 'unattended-upgrades' not in asked
    assert set(asked) == {'apt-daily-upgrade.timer'}


def test_waiter_enabled_changes_nothing():
    on = _load(FakeHost(units={'unattended-upgrades': 'enabled'}))['_auto_update_posture']()
    off = _load(FakeHost(units={'unattended-upgrades': 'masked'}))['_auto_update_posture']()
    assert on['applies'] is off['applies'] is True


# --- presence, schedule and the waiter are separate answers ----------------------------------

def test_package_absent_is_not_installed_and_nothing_applies():
    post = _load(FakeHost(pkg=False, units={'unattended-upgrades': 'not-found'}))['_auto_update_posture']()
    assert post['installed'] is False and post['applies'] is False
    assert 'not installed' in post['note']


def test_package_absent_even_if_timer_and_periodic_are_on():
    # the apt timers ship with apt itself; without the package nothing installs upgrades
    post = _load(FakeHost(pkg=False))['_auto_update_posture']()
    assert post['installed'] is False and post['applies'] is False


def test_installed_but_timer_disabled_keeps_the_toggle_and_says_off():
    # the card's own switch-off state: package present, so the toggle must stay
    host = FakeHost(units={'apt-daily-upgrade.timer': 'disabled'})
    post = _load(host)['_auto_update_posture']()
    assert post['installed'] is True and post['applies'] is False
    assert 'timer is not enabled' in post['note']
    assert _load(host)['_get_unattended_upgrades_status']()['enabled'] is False


def test_installed_but_timer_masked_is_off():
    post = _load(FakeHost(units={'apt-daily-upgrade.timer': 'masked'}))['_auto_update_posture']()
    assert post['installed'] is True and post['applies'] is False


def test_periodic_unattended_upgrade_zero_is_off():
    dump = REPORTER_DUMP.replace('Unattended-Upgrade "1"', 'Unattended-Upgrade "0"')
    post = _load(FakeHost(dump=dump))['_auto_update_posture']()
    assert post['installed'] is True and post['applies'] is False
    assert 'APT::Periodic::Unattended-Upgrade' in post['note']


def test_periodic_key_missing_is_off():
    # no 20auto-upgrades: apt.systemd.daily's default for Unattended-Upgrade is 0
    dump = '\n'.join(l for l in REPORTER_DUMP.splitlines() if 'Periodic::Unattended-Upgrade' not in l)
    post = _load(FakeHost(dump=dump))['_auto_update_posture']()
    assert post['installed'] is True and post['applies'] is False


def test_periodic_enable_zero_turns_everything_off():
    dump = REPORTER_DUMP + 'APT::Periodic::Enable "0";\n'
    assert _load(FakeHost(dump=dump))['_auto_update_posture']()['applies'] is False


def test_periodic_enable_one_or_missing_is_on():
    assert _load(FakeHost(dump=REPORTER_DUMP + 'APT::Periodic::Enable "1";\n'))['_auto_update_posture']()['applies'] is True
    assert _load(FakeHost())['_auto_update_posture']()['applies'] is True


@pytest.mark.parametrize('value,on', [
    ('1', True), ('2', True), ('7', True), ('always', True), ('1d', True), ('12h', True), ('30m', True),
    ('0', False), ('0d', False), ('', False), ('never', False), ('yes', False),
])
def test_interval_values_match_apt_systemd_daily(value, on):
    ns = _load(FakeHost())
    assert ns['_apt_periodic_interval_on'](value) is on


def test_widened_origins_still_reported_when_scheduled():
    dump = REPORTER_DUMP + 'Unattended-Upgrade::Allowed-Origins:: "Docker:${distro_codename}";\n'
    post = _load(FakeHost(dump=dump))['_auto_update_posture']()
    assert post['applies'] is True and post['third_party_allowed'] is True
    assert 'TAK components' in post['note']


def test_dnf_branch_is_untouched():
    host = FakeHost(pkg_mgr='dnf')
    host.run_orig = host.run

    def run(argv, **kw):
        name = argv[0].rsplit('/', 1)[-1]
        if name == 'rpm':
            return types.SimpleNamespace(returncode=1, stdout='', stderr='')
        return host.run_orig(argv, **kw)
    host.run = run
    post = _load(host)['_auto_update_posture']()
    assert post['mechanism'] == 'dnf-automatic' and post['installed'] is False
    assert not any(c[0].endswith('dpkg-query') for c in host.calls)


def test_host_without_dpkg_does_not_crash_the_metrics_poll():
    """Rocky/RHEL: /api/metrics still calls the status function every 5 s and there is no dpkg-query."""
    host = FakeHost(pkg_mgr='dnf')
    orig = host.run

    def run(argv, **kw):
        if argv[0].endswith('dpkg-query'):
            raise FileNotFoundError('dpkg-query')
        return orig(argv, **kw)
    host.run = run
    assert _load(host)['_get_unattended_upgrades_status']() == {'enabled': False, 'running': False}


def test_the_probe_is_cached_between_polls():
    host = FakeHost()
    ns = _load(host)
    for _ in range(3):
        ns['_get_unattended_upgrades_status']()
    # /api/metrics polls every 5 s: package and apt-config facts are read once, the timer each time
    assert sum(1 for c in host.calls if c[0].endswith('dpkg-query')) == 1
    assert sum(1 for c in host.calls if c[0].endswith('apt-config')) == 1


def test_probe_that_cannot_run_is_not_reported_as_scheduled():
    host = FakeHost()
    host.units['apt-daily-upgrade.timer'] = ''          # systemctl printed nothing
    assert _load(host)['_get_unattended_upgrades_status']()['enabled'] is False


# --- remote hosts (two-server TAK DB, remote Federation Hub) ----------------------------------

REMOTE_OK = '''PKG=1
TIMER=enabled
CFG:APT::Periodic::Unattended-Upgrade "1";
RUNNING=1
KRUN=6.8.0-100-generic
KNEW=6.8.0-100-generic
RFLAG=0
'''


def test_remote_host_with_waiter_disabled_but_scheduled_is_enabled():
    st = _load(FakeHost(), ssh_out=REMOTE_OK)['_get_unattended_upgrades_status_remote']({'host': 'db'})
    assert st['enabled'] is True and st['running'] is False


def test_remote_host_without_package_or_timer_is_not_enabled():
    ns = _load(FakeHost(), ssh_out=REMOTE_OK.replace('PKG=1', 'PKG=0'))
    assert ns['_get_unattended_upgrades_status_remote']({'host': 'db'})['enabled'] is False
    ns = _load(FakeHost(), ssh_out=REMOTE_OK.replace('TIMER=enabled', 'TIMER=disabled'))
    assert ns['_get_unattended_upgrades_status_remote']({'host': 'db'})['enabled'] is False


def test_remote_probe_script_asks_for_the_same_three_facts():
    body = _fn('_get_unattended_upgrades_status_remote')
    assert 'dpkg-query' in body and 'apt-daily-upgrade.timer' in body and 'APT::Periodic::(Enable|Unattended-Upgrade)' in body
    assert 'is-enabled unattended-upgrades' not in body


def test_remote_enable_gives_apt_daily_timer_back():
    """Request 5 of #943: disable stops and disables apt-daily.timer, enable never restored it."""
    body = _fn('_run_unattended_upgrades_remote')
    disable, enable = body.split('else:', 1)
    assert 'systemctl disable apt-daily.timer' in disable
    assert 'systemctl enable apt-daily.timer' in enable
    assert 'systemctl start apt-daily.timer' in enable


# --- the toggle route ------------------------------------------------------------------------

def test_enable_with_apt_periodic_off_says_why_instead_of_flipping_back():
    body = _fn('api_toggle_unattended_upgrades')
    assert '_apt_cfg_probe()' in body and 'periodic_ok' in body
    assert 'infra-TAK does not change that setting' in body
    assert "_AUTO_POSTURE_CACHE['data'] = None" in body     # Guard Dog and the update panel see the change now


def test_template_still_hides_the_toggle_only_when_not_installed():
    tpl = (ROOT / 'templates' / 'console.html').read_text(encoding='utf-8')
    assert "{% if host.get('installed', True) == False %}" in tpl
