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
"""ops #2206 — hardening for the email relay.

The relay trusts this box plus the Docker networks that exist on it, not all of 172.16.0.0/12,
and the port 25 firewall rule is limited to the same networks.

Every typed field of the relay deploy is checked for line breaks and other control
characters before it reaches main.cf, the password file or the Postfix pre-seed.
Passwords and names with `#`, `$`, `:` or a space still deploy.
"""

import ast
import json
import pathlib
import re
import subprocess
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import modules.emailrelay as er  # noqa: E402

FROM = 'noreply@example.org'
SASL = '/etc/postfix/sasl_passwd'


def _req(**kw):
    d = {'provider': 'custom', 'custom_host': 'relay.example.org', 'custom_port': '587',
         'smtp_user': 'user', 'smtp_pass': 'secret', 'from_addr': FROM, 'from_name': 'TAK'}
    d.update(kw)
    return d


# ── item 2: control characters ──────────────────────────────────────────────

BAD = ['a\nb', 'a\rb', 'a\r\nmynetworks = 0.0.0.0/0', 'a\x00b', 'a\tb', 'a\x1bb', 'a\x7fb',
       'a\x85b', 'a b']


@pytest.mark.parametrize('field', ['smtp_user', 'smtp_pass', 'from_addr', 'from_name'])
@pytest.mark.parametrize('bad', BAD)
def test_a_control_character_in_any_field_is_refused_with_a_plain_message(field, bad):
    """The proof test: red on the base branch, where every one of these was accepted."""
    params, err = er.deploy_validate(_req(**{field: bad}))
    assert params is None
    assert err and 'control character' in err and 'try again' in err
    assert len(err) < 120


@pytest.mark.parametrize('field', ['smtp_user', 'smtp_pass', 'from_addr', 'from_name'])
def test_a_control_character_is_refused_with_the_login_off_too(field):
    """Fields the form hides are dropped, but a typed from address / name still counts."""
    if field in ('smtp_user', 'smtp_pass'):
        params, err = er.deploy_validate(_req(smtp_auth=False, **{field: 'a\nb'}))
        # Hidden login fields are never stored; the request is still refused so a hand-made
        # request cannot smuggle a line into any field.
        assert params is None and err
    else:
        params, err = er.deploy_validate(_req(smtp_auth=False, **{field: 'a\nb'}))
        assert params is None and err


@pytest.mark.parametrize('password', ['pa#ss', 'pa$ss', 'pa ss', 'pa:ss', 'a#b$c d:e',
                                      '#', '$', ':', 'p"q\'r', 'pa\\ss', 'ünï€'])
def test_awkward_but_legal_passwords_still_pass(password):
    params, err = er.deploy_validate(_req(smtp_pass=password))
    assert err is None, err
    assert params['smtp_pass'] == password


@pytest.mark.parametrize('name', ['TAK Ops', 'Ops: TAK #1', 'Smith, J. ($)'])
def test_a_from_name_with_a_space_or_symbols_still_passes(name):
    params, err = er.deploy_validate(_req(from_name=name))
    assert err is None and params['from_name'] == name


def test_empty_and_missing_values_keep_their_old_answers():
    _, err = er.deploy_validate(_req(smtp_pass=''))
    assert err and 'required' in err
    _, err = er.deploy_validate({'provider': 'custom', 'custom_host': 'h', 'from_addr': FROM})
    assert err and 'required' in err
    params, err = er.deploy_validate(_req(from_name=''))
    assert err is None and params['from_name'] == ''
    params, err = er.deploy_validate({'provider': 'custom', 'custom_host': 'h', 'smtp_user': 'u',
                                      'smtp_pass': 'p', 'from_addr': FROM})
    assert err is None and params['from_name'] == ''


def test_a_trailing_line_break_from_a_paste_is_still_trimmed():
    params, err = er.deploy_validate(_req(smtp_pass='secret\n', smtp_user='user\r\n'))
    assert err is None and params['smtp_pass'] == 'secret' and params['smtp_user'] == 'user'


class _Run:
    def __init__(self):
        self.calls, self.inputs = [], []

    def __call__(self, cmd, *a, **kw):
        self.calls.append(list(cmd))
        if kw.get('input'):
            self.inputs.append(kw['input'])
        out = 'tak-host\n' if list(cmd)[:1] == ['hostname'] else ''
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr='')


class _Docker:
    """A fake `docker network ls / inspect`. nets: {network name: [subnets]}; None = Docker
    is stopped (every call fails)."""

    def __init__(self, nets=None):
        self.nets = nets
        self.calls = []

    def __call__(self, cmd, *a, **kw):
        cmd = list(cmd)
        self.calls.append(cmd)
        if self.nets is None:
            return subprocess.CompletedProcess(cmd, 1, stdout='', stderr='Cannot connect')
        if cmd[:3] == ['docker', 'network', 'ls']:
            return subprocess.CompletedProcess(cmd, 0, stdout='\n'.join(self.nets) + '\n', stderr='')
        if cmd[:3] == ['docker', 'network', 'inspect']:
            names = [c for c in cmd[5:]]
            out = '\n'.join(json.dumps([{'Subnet': n} for n in self.nets[nm]]) if self.nets[nm]
                            else 'null' for nm in names)
            return subprocess.CompletedProcess(cmd, 0, stdout=out + '\n', stderr='')
        return subprocess.CompletedProcess(cmd, 1, stdout='', stderr='')


NETS = {'bridge': ['172.17.0.0/16'], 'authentik_default': ['172.19.0.0/16'],
        'infratak': ['172.20.0.0/16']}
OLD = '172.16.0.0/12'


def _deploy(monkeypatch, tmp_path, params, fqdn='tak.example.org', existing_cf='', os_type='debian',
            docker=None):
    runner = _Run()
    monkeypatch.setattr(er.subprocess, 'run', runner)
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setattr(er, '_read_name_file', lambda p: '', raising=False)
    writes, saved = [], []
    disk = {'/etc/postfix/main.cf': existing_cf}
    settings = {'fqdn': fqdn}
    ctx = {
        'load_settings': lambda: settings,
        'save_settings': lambda s: saved.append(dict(s)),
        'os_type': lambda: os_type,
        'wait_for_apt_lock': lambda plog, log: None,
        '_pkg_install': lambda pkgs, log_fn=None, timeout=0: (True, ''),
        '_sudo_wrap': lambda c: list(c),
        '_read_priv': lambda p: disk.get(p, ''),
        '_write_priv': lambda p, text, perm=None, **k: (writes.append((p, text)),
                                                       disk.__setitem__(p, text)),
        '_safe_alert_emails': lambda v: [t for t in (v or '').replace(',', ' ').split() if '@' in t],
        '_takportal_push_settings': lambda plog: False,
        'probe_run': docker if docker is not None else _Docker(NETS),
    }
    job = {'log': [], 'running': True}
    er.deploy(ctx, job, params)
    return job, disk, saved, runner, writes


def test_a_deploy_with_a_hard_password_writes_it_unchanged(monkeypatch, tmp_path):
    params, err = er.deploy_validate(_req(smtp_pass='a#b$c d:e'))
    assert err is None
    job, disk, saved, runner, writes = _deploy(monkeypatch, tmp_path, params)
    assert job.get('complete') is True, job
    assert dict(writes)[SASL] == '[relay.example.org]:587    user:a#b$c d:e\n'
    assert saved[-1]['email_relay']['smtp_pass'] == 'a#b$c d:e'


@pytest.mark.parametrize('fqdn', ['tak.example.org\nmynetworks = 0.0.0.0/0',
                                  'tak.example.org\r\npostfix/main_mailer_type string Local only',
                                  'tak example.org', 'tak.example.org\x00'])
def test_a_bad_fqdn_stops_the_deploy_before_it_reaches_postfix(monkeypatch, tmp_path, fqdn, capsys):
    params, err = er.deploy_validate(_req())
    job, disk, saved, runner, writes = _deploy(monkeypatch, tmp_path, params, fqdn=fqdn)
    assert job.get('complete') is not True and job.get('error') is True
    assert 'server name' in capsys.readouterr().out
    assert runner.inputs == []                      # nothing went to debconf-set-selections
    assert writes == []                             # main.cf and the password file untouched
    assert not any(c[:1] == ['postconf'] for c in runner.calls)


def test_a_normal_fqdn_and_a_single_label_name_still_deploy(monkeypatch, tmp_path):
    params, _ = er.deploy_validate(_req())
    for fqdn in ('tak.example.org', 'takserver', 'localhost', 'tak-1.example.org'):
        job, _, _, runner, _ = _deploy(monkeypatch, tmp_path, params, fqdn=fqdn)
        assert job.get('complete') is True, (fqdn, job)
        assert 'postfix postfix/mailname string %s\n' % fqdn in runner.inputs[0]


# ── item 1: the relay trusts this box and its Docker networks, not 172.16.0.0/12 ─────────

def _mynetworks(cf):
    return [ln for ln in cf.splitlines() if ln.strip().startswith('mynetworks')]


def test_a_new_deploy_trusts_the_docker_networks_that_exist_not_the_whole_range(monkeypatch, tmp_path):
    """The proof test for item 1: red on the base branch, where the block always held the /12."""
    params, _ = er.deploy_validate(_req())
    job, disk, _, _, _ = _deploy(monkeypatch, tmp_path, params)
    assert job.get('complete') is True, job
    cf = disk['/etc/postfix/main.cf']
    assert _mynetworks(cf) == ['mynetworks = 127.0.0.0/8 [::1]/128 172.17.0.0/16 172.19.0.0/16 172.20.0.0/16']
    assert OLD not in cf


def test_a_box_with_a_custom_docker_range_trusts_that_range(monkeypatch, tmp_path):
    params, _ = er.deploy_validate(_req())
    docker = _Docker({'bridge': ['192.168.99.0/24'], 'authentik_default': ['10.77.0.0/20']})
    _, disk, _, _, _ = _deploy(monkeypatch, tmp_path, params, docker=docker)
    assert _mynetworks(disk['/etc/postfix/main.cf']) == [
        'mynetworks = 127.0.0.0/8 [::1]/128 10.77.0.0/20 192.168.99.0/24']


def test_docker_silent_on_a_new_deploy_trusts_this_box_only(monkeypatch, tmp_path):
    params, _ = er.deploy_validate(_req())
    _, disk, _, _, _ = _deploy(monkeypatch, tmp_path, params, docker=_Docker(None))
    cf = disk['/etc/postfix/main.cf']
    assert _mynetworks(cf) == ['mynetworks = 127.0.0.0/8 [::1]/128']
    assert OLD not in cf


@pytest.mark.parametrize('subnet', [
    '8.8.8.0/24',            # public
    '100.64.0.0/10',         # carrier-grade NAT, not a private range
    '169.254.0.0/16',        # link-local
    '127.0.0.0/8',           # loopback (already listed)
    '0.0.0.0/0',             # everything
    '10.0.0.0/8',            # wider than /12
    '172.0.0.0/8',           # wider than /12 and not private
    '172.16.0.0/11',         # wider than /12
    '192.168.0.0/15',        # runs out of 192.168.0.0/16
    'fd00::/64',             # IPv6 is not trusted
    'not-a-network', '', '172.18.0.0/16; mynetworks = 0.0.0.0/0'])
def test_only_private_ipv4_subnets_not_wider_than_12_are_trusted(subnet):
    docker = _Docker({'bridge': [subnet], 'good': ['172.18.0.0/16']})
    assert er.docker_subnets({'probe_run': docker, '_sudo_wrap': list}) == ['172.18.0.0/16']


def test_the_widest_and_the_edges_that_are_trusted():
    docker = _Docker({'a': ['172.16.0.0/12'], 'b': ['10.0.0.0/12'], 'c': ['192.168.0.0/16'],
                      'd': ['172.31.255.0/24'], 'e': ['10.255.255.255/32']})
    got = er.docker_subnets({'probe_run': docker, '_sudo_wrap': list})
    assert got == ['10.0.0.0/12', '10.255.255.255/32', '172.16.0.0/12', '172.31.255.0/24',
                   '192.168.0.0/16']


def test_a_network_name_that_looks_like_an_option_is_never_passed_to_docker():
    docker = _Docker({'bridge': ['172.17.0.0/16'], '--format': ['10.0.0.0/24'], '-x': ['10.1.0.0/24'],
                      'a b': ['10.2.0.0/24']})
    assert er.docker_subnets({'probe_run': docker, '_sudo_wrap': list}) == ['172.17.0.0/16']
    inspect = [c for c in docker.calls if c[:3] == ['docker', 'network', 'inspect']][0]
    assert inspect[5:] == ['bridge']


def test_docker_not_installed_or_stopped_gives_no_networks():
    assert er.docker_subnets({'probe_run': _Docker(None), '_sudo_wrap': list}) == []

    def boom(*a, **k):
        raise FileNotFoundError('docker')
    assert er.docker_subnets({'probe_run': boom, '_sudo_wrap': list}) == []
    assert er.docker_subnets({}) == []


OLD_CF = ('# distro stuff\nmyhostname = tak.example.org\n\n# TAKWERX Email Relay \u2014 managed by TAK-infra\n'
          'inet_interfaces = all\nmynetworks = 127.0.0.0/8 [::1]/128 172.16.0.0/12\n'
          'relayhost = [relay.example.org]:587\nsmtp_use_tls = yes\n')


def _refresh(monkeypatch, cf, docker, postconf_rc=0):
    """ensure_docker_networks against a main.cf held in a dict; returns (result, disk, calls)."""
    disk = {'/etc/postfix/main.cf': cf}
    calls = []

    def run(cmd, *a, **kw):
        calls.append(list(cmd))
        rc = postconf_rc if list(cmd)[:2] == ['postconf', '-n'] else 0
        out = 'mynetworks = x\n' if list(cmd)[:2] == ['postconf', '-n'] else ''
        return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr='')
    monkeypatch.setattr(er.subprocess, 'run', run)
    ctx = {'probe_run': docker, '_sudo_wrap': list, '_read_priv': lambda p: disk[p],
           '_write_priv': lambda p, t, perm=None, **k: disk.__setitem__(p, t)}
    return er.ensure_docker_networks(ctx), disk, calls


def test_a_relay_deployed_before_the_fix_is_narrowed_and_the_rest_of_main_cf_is_kept(monkeypatch):
    res, disk, calls = _refresh(monkeypatch, OLD_CF, _Docker(NETS))
    cf = disk['/etc/postfix/main.cf']
    assert res == ['172.17.0.0/16', '172.19.0.0/16', '172.20.0.0/16']
    assert _mynetworks(cf) == ['mynetworks = 127.0.0.0/8 [::1]/128 172.17.0.0/16 172.19.0.0/16 172.20.0.0/16']
    assert OLD not in cf
    assert cf.replace(_mynetworks(cf)[0], '') == OLD_CF.replace(_mynetworks(OLD_CF)[0], '')
    assert ['systemctl', 'reload', 'postfix'] in calls


def test_the_refresh_is_idempotent(monkeypatch):
    _, disk, _ = _refresh(monkeypatch, OLD_CF, _Docker(NETS))
    res, disk2, calls = _refresh(monkeypatch, disk['/etc/postfix/main.cf'], _Docker(NETS))
    assert res is None and disk2 == disk
    assert ['systemctl', 'reload', 'postfix'] not in calls


def test_docker_silent_leaves_the_old_line_until_docker_answers(monkeypatch):
    res, disk, calls = _refresh(monkeypatch, OLD_CF, _Docker(None))
    assert res is None and disk['/etc/postfix/main.cf'] == OLD_CF
    assert not any(c[:1] == ['postconf'] for c in calls)


def test_a_main_cf_without_our_block_is_not_touched(monkeypatch):
    cf = 'myhostname = x\nmynetworks = 10.0.0.0/8\n'
    res, disk, _ = _refresh(monkeypatch, cf, _Docker(NETS))
    assert res is None and disk['/etc/postfix/main.cf'] == cf


def test_postconf_refusing_the_new_file_puts_the_old_one_back(monkeypatch):
    res, disk, calls = _refresh(monkeypatch, OLD_CF, _Docker(NETS), postconf_rc=1)
    assert res is None and disk['/etc/postfix/main.cf'] == OLD_CF
    assert ['systemctl', 'reload', 'postfix'] not in calls


def test_two_mynetworks_lines_become_one(monkeypatch):
    cf = OLD_CF + 'mynetworks = 127.0.0.0/8 [::1]/128 172.16.0.0/12\n'
    _, disk, _ = _refresh(monkeypatch, cf, _Docker(NETS))
    assert len(_mynetworks(disk['/etc/postfix/main.cf'])) == 1


def test_a_redeploy_over_an_old_main_cf_drops_the_old_range(monkeypatch, tmp_path):
    params, _ = er.deploy_validate(_req())
    _, disk, _, _, _ = _deploy(monkeypatch, tmp_path, params, existing_cf=OLD_CF)
    cf = disk['/etc/postfix/main.cf']
    assert OLD not in cf and len(_mynetworks(cf)) == 1


# The app.py side: the Authentik hook, the firewall rule and the start-up step.

APP_TEXT = (ROOT / 'app.py').read_text()
APP_TREE = ast.parse(APP_TEXT)


def _app_func(name):
    for node in APP_TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP_TEXT, node)
    raise AssertionError(name + ' is not in app.py')


def _ns(**extra):
    ns = {'subprocess': subprocess, 'os': __import__('os'), '_MODULE_CTX': {}, 'time': __import__('time'),
          'mod_registry': types.SimpleNamespace(emailrelay=er)}
    ns.update(extra)
    return ns


def test_the_authentik_hook_no_longer_names_the_whole_range():
    src = _app_func('_configure_authentik_smtp_and_recovery')
    assert OLD not in src
    assert 'set_mynetworks' in src and '_emailrelay_port25_open' in src


def _calls_in_try(func_name, callee):
    """How many calls to `callee` sit inside a try block with an except, in app.py function `func_name`."""
    func = next(n for n in APP_TREE.body if isinstance(n, ast.FunctionDef) and n.name == func_name)
    found = set()
    for node in ast.walk(func):
        if isinstance(node, ast.Try) and node.handlers:
            for stmt in node.body:
                for sub in ast.walk(stmt):
                    if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == callee):
                        found.add((sub.lineno, sub.col_offset))
    return len(found)


def test_the_network_refresh_is_not_a_start_up_migration():
    # Proof test (red on the first version of the fix, which called it from _startup_migrations):
    # that function runs at import, BEFORE _MODULE_CTX and mod_registry exist, so the call raised
    # NameError, the try/except hid it, and a relay from before the fix stayed open to all of
    # 172.16.0.0/12. Unit tests that stub _MODULE_CTX cannot see this; the order in the file can.
    assert '_emailrelay_ensure_docker_networks' not in _app_func('_startup_migrations')
    assert APP_TEXT.index('\n_startup_migrations()') < APP_TEXT.index('\n_MODULE_CTX = ')
    assert APP_TEXT.index('\n_startup_migrations()') < APP_TEXT.index('mod_registry.load_all(_MODULE_CTX)')


def test_the_network_refresh_runs_after_an_update_and_at_every_console_start():
    # Proof test (red on a direct call): _post_update_auto_deploy() is itself called at import, and its
    # same-version branch returns right there, before the registry loads. So that branch must start a
    # thread that WAITS for the registry; the full-update branch (already in a thread) uses the same
    # waiter. A direct call to the bare refresh anywhere in that function would raise NameError, which
    # the refresh swallows: it would look fine and do nothing.
    func = _app_func('_post_update_auto_deploy')
    assert '_emailrelay_ensure_docker_networks(' not in func.replace('_emailrelay_ensure_docker_networks_when_ready', '')
    assert _calls_in_try('_post_update_auto_deploy', '_emailrelay_ensure_docker_networks_when_ready') == 1
    assert re.search(r"threading\.Thread\(target=_emailrelay_ensure_docker_networks_when_ready,\s+daemon=True", func)
    assert APP_TEXT.index('\n_post_update_auto_deploy()') < APP_TEXT.index('mod_registry.load_all(_MODULE_CTX)')


def _waiter_ns(loaded_after, calls):
    """The waiter with a fake clock: `_registry_loaded` appears after `loaded_after` sleeps (None: never)."""
    ns = _ns()
    state = {'sleeps': 0}

    def sleep(_s):
        state['sleeps'] += 1
        if loaded_after is not None and state['sleeps'] >= loaded_after:
            ns['_registry_loaded'] = True
    ns['time'] = types.SimpleNamespace(sleep=sleep)
    ns['_emailrelay_ensure_docker_networks'] = lambda: calls.append('refresh') or ['net']
    exec(_app_func('_emailrelay_ensure_docker_networks_when_ready'), ns)
    return ns, state


def test_the_waiter_runs_the_refresh_once_the_registry_is_there():
    calls = []
    ns, state = _waiter_ns(3, calls)
    assert ns['_emailrelay_ensure_docker_networks_when_ready']() == ['net']
    assert calls == ['refresh'] and state['sleeps'] == 3


def test_the_waiter_runs_at_once_when_the_registry_is_already_there():
    calls = []
    ns, state = _waiter_ns(None, calls)
    ns['_registry_loaded'] = True
    assert ns['_emailrelay_ensure_docker_networks_when_ready']() == ['net']
    assert calls == ['refresh'] and state['sleeps'] == 0


def test_the_waiter_gives_up_quietly_when_the_registry_never_loads():
    calls = []
    ns, state = _waiter_ns(None, calls)
    assert ns['_emailrelay_ensure_docker_networks_when_ready'](wait_s=10) is None
    assert calls == [] and state['sleeps'] == 5


def test_the_port_25_close_is_still_handed_to_the_module():
    assert "'_emailrelay_port25_close': _emailrelay_port25_close" in APP_TEXT


def _fw_ns(backend, runs):
    def run(cmd, *a, **kw):
        runs.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')
    ns = _ns(_fw_backend=lambda: backend, _sudo_wrap=lambda c: list(c))
    ns['subprocess'] = types.SimpleNamespace(run=run)
    exec(_app_func('_fw_remove_from'), ns)
    return ns


def test_fw_remove_from_takes_both_old_ufw_forms_away():
    runs = []
    ns = _fw_ns('ufw', runs)
    ok, _ = ns['_fw_remove_from'](OLD, 25)
    assert ok
    assert ['ufw', '--force', 'delete', 'allow', 'from', OLD, 'to', 'any', 'port', '25', 'proto', 'tcp'] in runs
    assert ['ufw', '--force', 'delete', 'allow', 'from', OLD, 'to', 'any', 'port', '25'] in runs


def test_fw_remove_from_takes_the_firewalld_rich_rule_away_in_both_zones():
    runs = []
    ns = _fw_ns('firewalld', runs)
    ns['_fw_remove_from'](OLD, 25)
    rule = ('--remove-rich-rule=rule family="ipv4" source address="%s" port port="25" '
            'protocol="tcp" accept' % OLD)
    assert ['firewall-cmd', '--permanent', rule] in runs
    assert ['firewall-cmd', '--zone=public', '--permanent', rule] in runs
    assert ['firewall-cmd', '--reload'] in runs


def test_fw_remove_from_does_nothing_without_a_firewall():
    runs = []
    ns = _fw_ns(None, runs)
    assert ns['_fw_remove_from'](OLD, 25)[0] is True and runs == []


def _p25_ns(backend='ufw', fail=()):
    events = []

    def allow(src, port, proto='tcp'):
        events.append(('allow', src, port, proto))
        return (src not in fail), 'x'

    def remove(src, port, proto=None):
        events.append(('remove', src, port))
        return True, ''
    ns = _ns(_fw_backend=lambda: backend, _fw_allow_from=allow, _fw_remove_from=remove)
    exec(_app_func('_emailrelay_port25_open'), ns)
    return ns, events


def test_port_25_opens_each_docker_network_first_then_drops_the_old_range():
    ns, events = _p25_ns()
    assert ns['_emailrelay_port25_open'](['172.17.0.0/16', '172.19.0.0/16']) is True
    assert events == [('allow', '172.17.0.0/16', 25, 'tcp'), ('allow', '172.19.0.0/16', 25, 'tcp'),
                      ('remove', OLD, 25)]


def test_port_25_keeps_the_old_rule_when_a_new_one_cannot_be_added():
    ns, events = _p25_ns(fail=('172.19.0.0/16',))
    assert ns['_emailrelay_port25_open'](['172.17.0.0/16', '172.19.0.0/16']) is False
    assert not [e for e in events if e[0] == 'remove']


def test_port_25_changes_nothing_when_docker_gave_no_networks_or_there_is_no_firewall():
    ns, events = _p25_ns()
    assert ns['_emailrelay_port25_open']([]) is False and events == []
    ns, events = _p25_ns(backend=None)
    assert ns['_emailrelay_port25_open'](['172.17.0.0/16']) is False and events == []


def test_the_wrapper_does_nothing_without_a_relay_or_postfix():
    ns = _ns(load_settings=lambda: {})
    exec(_app_func('_emailrelay_ensure_docker_networks'), ns)
    assert ns['_emailrelay_ensure_docker_networks']() is None
    ns = _ns(load_settings=lambda: {'email_relay': {'relay_host': 'h'}})
    ns['subprocess'] = types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(returncode=1))
    exec(_app_func('_emailrelay_ensure_docker_networks'), ns)
    assert ns['_emailrelay_ensure_docker_networks']() is None


def test_the_wrapper_fixes_main_cf_and_the_firewall_when_authentik_is_installed(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    (tmp_path / 'authentik').mkdir()
    (tmp_path / 'authentik' / 'docker-compose.yml').write_text('services: {}\n')
    seen = []
    fake_er = types.SimpleNamespace(
        ensure_docker_networks=lambda ctx, say: (seen.append('conf'), ['172.19.0.0/16'])[1],
        docker_subnets=lambda ctx: ['172.19.0.0/16'], OLD_DOCKER_RANGE=OLD)
    ns = _ns(load_settings=lambda: {'email_relay': {'relay_host': 'h'}},
             _emailrelay_port25_open=lambda nets, say=None: seen.append(('fw', nets)))
    ns['mod_registry'] = types.SimpleNamespace(emailrelay=fake_er)
    ns['subprocess'] = types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(returncode=0))
    exec(_app_func('_emailrelay_ensure_docker_networks'), ns)
    assert ns['_emailrelay_ensure_docker_networks']() == ['172.19.0.0/16']
    assert seen == ['conf', ('fw', ['172.19.0.0/16'])]
    (tmp_path / 'authentik' / 'docker-compose.yml').unlink()
    seen.clear()
    ns['_emailrelay_ensure_docker_networks']()
    assert seen == ['conf']                       # no Authentik, no port 25 rule is touched


def test_uninstall_removes_the_port_25_rules(monkeypatch):
    calls = []
    monkeypatch.setattr(er.subprocess, 'run', lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, 0, '', ''))
    st = {'email_relay': {}}
    ctx = {'_sudo_wrap': list, '_pkg_remove': lambda *a, **k: None, 'load_settings': lambda: st,
           'save_settings': lambda s: None, '_emailrelay_port25_close': lambda: calls.append('closed')}
    assert er.uninstall(ctx, {}, {})['success'] is True
    assert calls == ['closed']
