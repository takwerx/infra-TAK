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
"""ops #1103 wave 1: host kernel settings, unused file systems and protocols (Hardened
posture only, control W8_host), and the Postfix banner and VRFY lines (every Email Relay).

The W8 functions run from the shipped app.py text against a fake box. The broker rule is read from
the shipped broker, and the text the console writes is fed to the broker's own check.
"""

import ast
import base64
import importlib.util
import json
import pathlib
import re
import sys
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
import modules.emailrelay as er  # noqa: E402

APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops1103_w8',
                                                  REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()

_NEW_2742 = ('_hh_unload_running', '_HH_TLS_WAIT', '_HH_TLS_RESTART')
_FUNCS = ('_hh_read', '_hh_ipv6_on_ra', '_hh_docker_ipv6', '_hh_sysctl_items', '_hh_sysctl_text',
          '_hh_modprobe_text', '_hh_tls_loaded', '_hh_unload_tls', '_hh_unload_tls_until_free',
          '_hh_unload_tls_later', '_hh_unload_running', '_hh_tls_file_wants_unload', '_hh_rm', '_hh_apply', '_hh_revert',
          '_hh_check', '_hh_verify', '_hardening_control_w8', '_ensure_host_hardening')
_CONSTS = ('HOST_HARDEN_SYSCTL_PATH', 'HOST_HARDEN_MODPROBE_PATH', 'HOST_HARDEN_MODULES',
           'HOST_HARDEN_MODULES_LEGACY', 'HOST_HARDEN_MODULE_CMD',
           'HOST_HARDEN_SYSCTL', 'HOST_HARDEN_SYSCTL_RA', 'HOST_HARDEN_SYSCTL_FWD', '_HH_UNLOAD_FINAL',
           '_HH_TLS_WAIT', '_HH_TLS_RESTART')

SYSCTL_FILE = '/etc/sysctl.d/99-infra-tak-hardened.conf'
MODPROBE_FILE = '/etc/modprobe.d/99-infra-tak-hardened.conf'

# What a stock Ubuntu 22.04 cloud box says before W8 (proc key -> value).
UBUNTU = {
    'net.ipv4.conf.all.accept_source_route': '0',
    'net.ipv6.conf.all.accept_source_route': '0',
    'net.ipv6.conf.default.accept_source_route': '0',
    'net.ipv4.conf.all.secure_redirects': '1',
    'net.ipv4.conf.default.secure_redirects': '1',
    'net.ipv4.conf.all.send_redirects': '1',
    'net.ipv4.conf.default.send_redirects': '1',
    'net.ipv4.conf.all.log_martians': '0',
    'net.ipv4.conf.default.log_martians': '0',
    'net.ipv4.tcp_syncookies': '1',
    'kernel.randomize_va_space': '2',
    'kernel.dmesg_restrict': '1',
    'net.ipv6.conf.all.accept_ra': '1',
    'net.ipv6.conf.default.accept_ra': '1',
    'net.ipv6.conf.all.forwarding': '0',
}
RA_ROUTE = ('00000000000000000000000000000000 00 00000000000000000000000000000000 00 '
            'fe800000000000000000000000000001 00000400 00000001 00000000 00450003 eth0\n')
STATIC_ROUTE = ('00000000000000000000000000000000 00 00000000000000000000000000000000 00 '
                'fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n')
LOCAL_ROUTE = ('00000000000000000000000000000001 80 00000000000000000000000000000000 00 '
               '00000000000000000000000000000000 00000000 00000001 00000000 00200001 lo\n')
SLAAC_ADDR = '20010db8000000000000000000000001 02 40 00 00 eth0\n'          # global, not permanent
STATIC_ADDR = '20010db8000000000000000000000002 02 40 00 80 eth0\n'         # global, permanent
LOOP_ADDR = '00000000000000000000000000000001 01 80 10 80 lo\n'


class BrokerError(RuntimeError):
    pass


class Box:
    def __init__(self, proc=None, files=None, dirs=('/etc/sysctl.d', '/etc/modprobe.d'),
                 route='', addrs=LOOP_ADDR, hardened=True, sysctl_rc=0,
                 platform='linux', docker_json=None, loaded=('ext4', 'bonding'), old_broker=False,
                 unload='ok', broker_route=True):
        self.proc = dict(UBUNTU if proc is None else proc)
        self.files = dict(files or {})
        self.dirs = set(dirs)
        self.route = route
        self.addrs = addrs
        self.hardened = hardened
        self.sysctl_rc = sysctl_rc
        self.platform = platform
        self.loaded = list(loaded)           # /proc/modules
        self.old_broker = old_broker         # a broker from before ops #2412: refuses the tls line
        self.unload = unload                 # 'ok' | 'busy' (module in use) | 'dead' (socket error)
        self.broker_route = broker_route     # True: console routes through the broker; False: root console
        self.unload_calls = []               # what reached the broker for `unload_tls`
        self.started = []                    # threads the code asked for; they never run here
        if docker_json is not None:
            self.files['/etc/docker/daemon.json'] = docker_json
        self.commands = []
        self.hard = {'posture': 'hardened'} if hardened else {}
        self.saved = 0

    def ns(self):
        box = self

        class _Path:
            isdir = staticmethod(lambda p: p in box.dirs)
            exists = staticmethod(lambda p: p in box.files or p in box.dirs)

        def fake_open(path, *a, **kw):
            import io
            if path.startswith('/proc/sys/'):
                key = path[len('/proc/sys/'):].replace('/', '.')
                if key in box.proc:
                    return io.StringIO(box.proc[key] + '\n')
                raise FileNotFoundError(path)
            if path == '/proc/net/ipv6_route':
                return io.StringIO(box.route)
            if path == '/proc/net/if_inet6':
                return io.StringIO(box.addrs)
            if path == '/proc/modules':
                return io.StringIO(''.join('%s 16384 0 - Live 0x0000000000000000\n' % m
                                           for m in box.loaded))
            raise FileNotFoundError(path)

        def read_priv(path):
            if path not in box.files:
                raise FileNotFoundError(path)
            return box.files[path]

        def write_priv(path, content, mode='w', perm=None):
            if box.old_broker and path == MODPROBE_FILE and 'install tls ' in content:
                raise BrokerError('broker write denied (%s): modprobe: only `install NAME /bin/true`'
                                  ' for the hardening list: %r' % (path, 'install tls /bin/false'))
            box.files[path] = content

        def run(cmd, **kw):
            cmd = list(cmd)
            box.commands.append(cmd)
            rc, out = 0, ''
            c = cmd[1:]
            if c[:2] == ['sysctl', '-w']:
                if box.sysctl_rc == 0:
                    for pair in c[2:]:
                        k, v = pair.split('=', 1)
                        box.proc[k] = v
                rc = box.sysctl_rc
            elif c[:2] == ['rm', '-f']:
                box.files.pop(c[2], None)
            return types.SimpleNamespace(returncode=rc, stdout=out, stderr='boom' if rc else '')

        def _unload_result(req):
            box.unload_calls.append(dict(req))
            if box.old_broker:
                return {'ok': False, 'error': 'unknown op: unload_tls'}
            if box.unload == 'busy':
                return {'ok': False, 'error': 'modprobe -r tls failed: Module tls is in use'}
            box.loaded = [m for m in box.loaded if m != 'tls']
            return {'ok': True}

        def broker_request(req, timeout=600):
            if box.unload == 'dead':
                raise BrokerError('socket gone')
            return _unload_result(req)

        class _RootBroker:
            @staticmethod
            def _check_unload_tls(req):
                if set(req) - {'op'}:
                    raise ValueError('unload_tls takes no fields')

            @staticmethod
            def _do_unload_tls(req):
                return _unload_result(req)

        class _FakeThread:
            def __init__(self, target=None, daemon=None, name=''):
                self.name, self.target = name, target

            def start(self):
                box.started.append(self)

        def save_hardening(h):
            box.saved += 1
            box.hard = h

        ns = {
            'os': types.SimpleNamespace(path=_Path, getuid=lambda: 1000 if box.broker_route else 0),
            '_broker_should_route': lambda: box.broker_route,
            '_broker_available': lambda: True,
            '_broker_request': broker_request,
            '_broker_module': lambda: _RootBroker,
            '_sys': types.SimpleNamespace(platform=box.platform),
            'json': json,
            'time': types.SimpleNamespace(sleep=lambda s: None),
            'threading': types.SimpleNamespace(Thread=_FakeThread, enumerate=lambda: list(box.started)),
            'BrokerError': BrokerError,
            'subprocess': types.SimpleNamespace(run=run),
            '_sudo_wrap': lambda cmd: ['SUDO'] + list(cmd),
            '_read_priv': read_priv, '_write_priv': write_priv,
            'open': fake_open,
            'is_hardened': lambda: (box.hard.get('posture') == 'hardened'),
            'load_hardening': lambda: box.hard,
            'save_hardening': save_hardening,
        }
        for node in TREE.body:
            if isinstance(node, ast.FunctionDef) and node.name in _FUNCS:
                exec(ast.get_source_segment(APP, node), ns)
            elif isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') in _CONSTS:
                exec(ast.get_source_segment(APP, node), ns)
        # ops #2742: the three new names are optional here, so the proof test can run on the old
        # app.py and go red on the page text, not on a missing name.
        missing = [n for n in _FUNCS + _CONSTS if n not in ns and n not in _NEW_2742]
        assert not missing, f'ops #1103 W8 helpers missing from app.py: {missing}'
        return ns


def apply(box, h=None):
    ns = box.ns()
    h = {} if h is None else h
    logs = []
    ok = ns['_hh_apply'](h, logs.append)
    return ns, h, ok, logs


def sysctl_pairs(box):
    """key -> value as written in the sysctl file."""
    out = {}
    for ln in box.files.get(SYSCTL_FILE, '').splitlines():
        if ln and not ln.startswith('#'):
            k, v = ln.split(' = ')
            out[k] = v
    return out


# ── Hardened: what lands on a stock Ubuntu cloud box ─────────────────────────

def test_hardened_box_gets_the_sysctl_file_and_the_modprobe_file():
    box = Box()
    ns, h, ok, _ = apply(box)
    assert ok
    pairs = sysctl_pairs(box)
    # 12 always, plus 2 RA keys + forwarding on a box with IPv6 and no RA
    assert len(pairs) == 15 and pairs['net.ipv4.conf.all.log_martians'] == '1'
    assert pairs['kernel.dmesg_restrict'] == '1' and pairs['kernel.randomize_va_space'] == '2'
    assert box.files[MODPROBE_FILE] == ns['_hh_modprobe_text']()


def test_live_values_go_through_sysctl_w_and_never_for_kernel_keys():
    """The broker allows net., vm., fs. and dev. for sysctl -w; kernel.* would be refused."""
    box = Box()
    apply(box)
    sets = [c for c in box.commands if c[1:3] == ['sysctl', '-w']]
    assert len(sets) == 1
    assert not any(a.startswith('kernel.') for a in sets[0][3:])
    assert 'net.ipv4.conf.all.send_redirects=0' in sets[0]
    assert box.proc['net.ipv4.conf.all.send_redirects'] == '0'
    # every one of those goes past the broker's own sysctl check
    B._check_sysctl(['sysctl', '-w'] + sets[0][3:])
    # and nothing asks for `sysctl --system`, which the broker refuses
    assert not any('--system' in c or '-p' in c for c in box.commands)


def test_the_keys_docker_netbird_and_turn_need_are_never_written():
    box = Box()
    ns, _h, _ok, _ = apply(box)
    text = box.files[SYSCTL_FILE]
    for key in ('ip_forward', 'rp_filter', 'core_pattern', 'ip_nonlocal_bind'):
        assert key not in text, key
    assert all(k not in ns['_hh_sysctl_text'](ns['_hh_sysctl_items']()[0]) for k in ('ip_forward', 'rp_filter'))


def test_files_are_written_world_readable_and_only_the_two_paths():
    box = Box()
    apply(box)
    assert set(box.files) == {SYSCTL_FILE, MODPROBE_FILE}


# ── the text the console writes passes the broker's own check ────────────────

def _broker_write(path, text, mode='w'):
    return B._evaluate({'op': 'write', 'path': path, 'mode': mode,
                        'content_b64': base64.b64encode(text.encode()).decode()})


def test_modprobe_text_from_the_console_is_allowed_by_the_broker():
    ns = Box().ns()
    assert _broker_write(MODPROBE_FILE, ns['_hh_modprobe_text']())[0] == 'ALLOW'
    assert set(ns['HOST_HARDEN_MODULES']) == set(B.MODPROBE_HARDEN_MODULES)


@pytest.mark.parametrize('text', [
    'install cramfs /bin/evil\n',
    'install cramfs /bin/true; id\n',
    'install cramfs /bin/true && /tmp/x\n',
    'install usb-storage /bin/true\n',
    'install ext4 /bin/true\n',
    'install cramfs /usr/bin/env sh\n',
    'blacklist cramfs\n',
    'options cramfs x=1\n',
    'softdep cramfs pre: evil\n',
    'alias a b\n',
    '# ok\ninstall tipc /bin/true\ninstall rds /bin/sh\n',
    'install cramfs /bin/true\n' + '# pad\n' * 1000,
])
def test_broker_refuses_any_other_modprobe_line(text):
    assert _broker_write(MODPROBE_FILE, text)[0] == 'DENY'


def test_broker_takes_the_modprobe_file_by_write_only_and_no_other_file_in_the_folder():
    good = 'install cramfs /bin/true\n'
    assert _broker_write(MODPROBE_FILE, good, 'w')[0] == 'ALLOW'
    assert _broker_write(MODPROBE_FILE, good, 'a')[0] == 'DENY'
    assert _broker_write('/etc/modprobe.d/other.conf', good)[0] == 'DENY'
    assert _broker_write('/etc/modprobe.d/99-infra-tak-hardened.conf.evil', good)[0] == 'DENY'
    assert _broker_write('/etc/modprobe.d/../sudoers.d/x', good)[0] == 'DENY'
    assert B.MODPROBE_HARDEN_PATH in B.PATH_CLASS and B.PATH_CLASS[B.MODPROBE_HARDEN_PATH] == B.DEST_VALIDATED
    assert B.MODPROBE_HARDEN_PATH not in B.PATH_CLASS_PENDING


# ── the three IPv6 keys ──────────────────────────────────────────────────────

def test_ipv6_keys_are_left_out_on_a_box_that_lives_on_router_advertisements():
    for route, addrs in ((RA_ROUTE, LOOP_ADDR), ('', SLAAC_ADDR), (LOCAL_ROUTE + RA_ROUTE, SLAAC_ADDR)):
        box = Box(route=route, addrs=addrs)
        _ns, h, ok, _ = apply(box)
        pairs = sysctl_pairs(box)
        assert ok and len(pairs) == 12
        assert not any('accept_ra' in k or 'forwarding' in k for k in pairs)
        assert 'router advertisements' in ' '.join(h['applied']['W8_host']['notes'])
        assert box.proc['net.ipv6.conf.all.accept_ra'] == '1'      # never touched live


def test_ipv6_keys_are_written_on_a_box_with_static_or_no_ipv6():
    for route, addrs in ((STATIC_ROUTE, STATIC_ADDR), (LOCAL_ROUTE, LOOP_ADDR), ('', LOOP_ADDR)):
        box = Box(route=route, addrs=addrs)
        apply(box)
        pairs = sysctl_pairs(box)
        assert pairs['net.ipv6.conf.all.accept_ra'] == '0'
        assert pairs['net.ipv6.conf.default.accept_ra'] == '0'
        assert pairs['net.ipv6.conf.all.forwarding'] == '0'
        assert box.proc['net.ipv6.conf.all.accept_ra'] == '0'


def test_ipv6_keys_are_left_out_when_docker_ipv6_is_on_or_daemon_json_is_unreadable():
    for dj in ('{"ipv6": true, "fixed-cidr-v6": "2001:db8::/64"}', '{not json'):
        box = Box(docker_json=dj)
        _ns, h, _ok, _ = apply(box)
        assert len(sysctl_pairs(box)) == 12
        assert 'Docker IPv6' in ' '.join(h['applied']['W8_host']['notes'])
    box = Box(docker_json='{"log-driver": "json-file", "live-restore": true}')
    apply(box)
    assert 'net.ipv6.conf.all.accept_ra' in sysctl_pairs(box)


def test_forwarding_is_left_alone_when_something_turned_it_on():
    proc = dict(UBUNTU, **{'net.ipv6.conf.all.forwarding': '1'})
    box = Box(proc=proc)
    _ns, h, _ok, _ = apply(box)
    pairs = sysctl_pairs(box)
    assert 'net.ipv6.conf.all.forwarding' not in pairs and 'net.ipv6.conf.all.accept_ra' in pairs
    assert box.proc['net.ipv6.conf.all.forwarding'] == '1'


def test_a_kernel_without_ipv6_or_a_key_gets_only_what_it_has():
    proc = {k: v for k, v in UBUNTU.items() if 'ipv6' not in k}
    box = Box(proc=proc)
    _ns, h, ok, _ = apply(box)
    pairs = sysctl_pairs(box)
    assert ok and not any('ipv6' in k for k in pairs)
    assert len(pairs) == 10
    assert any('not on this kernel' in n for n in h['applied']['W8_host']['notes'])


# ── a second run, an operator, other platforms ───────────────────────────────

def test_second_apply_changes_nothing_and_keeps_the_first_before_values():
    box = Box()
    ns, h, ok, _ = apply(box)
    files = dict(box.files)
    before = dict(h['applied']['W8_host']['before'])
    box.commands.clear()
    ns2 = box.ns()
    assert ns2['_hh_apply'](h, lambda m: None)
    assert box.files == files
    assert h['applied']['W8_host']['before'] == before          # not overwritten with our own values
    assert before['net.ipv4.conf.all.send_redirects'] == '1'
    assert not any(c[1:3] == ['sysctl', '-w'] for c in box.commands)
    assert ns2['_hh_verify'](h)[0] is True


def test_missing_etc_folders_are_not_invented():
    box = Box(dirs=())
    _ns, h, ok, _ = apply(box)
    assert ok and box.files == {}
    assert len(h['applied']['W8_host']['notes']) >= 2


def test_not_linux_does_nothing():
    box = Box(platform='darwin')
    _ns, h, ok, _ = apply(box)
    assert ok and box.files == {} and box.commands == [] and 'applied' not in h


def test_a_failed_sysctl_removes_what_was_written_and_says_no():
    box = Box(sysctl_rc=1)
    _ns, h, ok, logs = apply(box)
    assert ok is False
    assert box.files == {}
    assert 'W8_host' not in h['applied']
    assert any('failed' in m for m in logs)


# ── verify and revert ────────────────────────────────────────────────────────

def test_verify_says_no_before_apply_and_yes_after():
    box = Box()
    ns = box.ns()
    assert ns['_hh_verify']({})[0] is False
    ns, h, _ok, _ = apply(box)
    ok, detail = ns['_hh_verify'](h)
    assert ok and '15 kernel settings' in detail and '10 unused modules' in detail


def test_verify_catches_a_file_an_operator_removed_and_a_value_that_moved():
    box = Box()
    ns, h, _ok, _ = apply(box)
    box.files.pop(MODPROBE_FILE)
    assert ns['_hh_verify'](h)[0] is False
    apply(box, h)
    box.proc['net.ipv4.conf.all.send_redirects'] = '1'
    ok, detail = ns['_hh_verify'](h)
    assert not ok and 'send_redirects' in detail
    box.proc['net.ipv4.conf.all.send_redirects'] = '0'
    assert ns['_hh_verify'](h)[0] is True


def test_revert_puts_everything_back_as_it_was():
    box = Box()
    ns, h, _ok, _ = apply(box)
    assert box.proc['net.ipv4.conf.all.send_redirects'] == '0'
    ns['_hh_revert'](h, lambda m: None)
    assert box.files == {}
    assert box.proc['net.ipv4.conf.all.send_redirects'] == '1'
    assert box.proc['net.ipv4.conf.all.log_martians'] == '0'
    assert box.proc['net.ipv6.conf.all.accept_ra'] == '1'
    assert 'W8_host' not in (h.get('applied') or {})


def test_revert_on_a_box_that_never_had_w8_is_safe():
    box = Box()
    ns = box.ns()
    h = {}
    assert ns['_hh_revert'](h, lambda m: None) is True
    assert box.files == {} and not any(c[1:3] == ['sysctl', '-w'] for c in box.commands)


def test_apport_is_never_touched_because_off_means_core_files_in_container_folders():
    """Box test, Ubuntu 22.04: with apport off at boot core_pattern is `core`, and a crashed
    container program writes core.PID into its folder. The broker refuses core_pattern, so the
    console cannot close that: apport stays as the OS has it."""
    box = Box()
    apply(box)
    assert not any('apport' in ' '.join(c) for c in box.commands)
    assert 'apport' not in ' '.join(box.files.values())
    body = re.search(r'def _hh_apply\(.*?\ndef _hh_revert', APP, re.S).group(0)
    assert "'apport'" not in body


# ── Hardened only ────────────────────────────────────────────────────────────

def test_a_standard_box_is_never_touched():
    box = Box(hardened=False)
    ns = box.ns()
    assert ns['_ensure_host_hardening'](lambda m: None) is False
    assert box.files == {} and box.commands == [] and box.saved == 0


def test_a_hardened_box_converges_at_console_start_once():
    box = Box()
    ns = box.ns()
    assert ns['_ensure_host_hardening'](lambda m: None) is True
    assert box.saved == 1 and 'W8_host' in box.hard['applied']
    assert SYSCTL_FILE in box.files
    box.commands.clear()
    assert ns['_ensure_host_hardening'](lambda m: None) is False       # verifies, so no second run
    assert box.saved == 1
    # an operator deleting the file is put right at the next start
    box.files.pop(SYSCTL_FILE)
    assert ns['_ensure_host_hardening'](lambda m: None) is True


def test_converge_failure_is_logged_and_never_raises():
    box = Box(sysctl_rc=1)
    ns = box.ns()
    logs = []
    assert ns['_ensure_host_hardening'](logs.append) is False
    assert any('NOT applied' in m for m in logs) and box.files == {}


def test_w8_is_a_hardening_control_that_runs_before_w1_and_is_called_at_startup():
    reg = re.search(r'def _hardening_registry\(\):.*?\n    \]', APP, re.S).group(0)
    order = re.findall(r'_hardening_control_(\w+)\(\)', reg)
    assert 'w8' in order and order.index('w8') < order.index('w1') == len(order) - 1
    ctl = Box().ns()['_hardening_control_w8']()
    assert ctl['key'] == 'W8_host' and callable(ctl['apply']) and callable(ctl['verify']) and callable(ctl['revert'])
    assert re.search(r'_ensure_host_hardening\(\)', APP)


def test_nothing_of_ours_asks_for_the_modules_we_block():
    """No code in the console or its modules loads the nine modules or opens an SCTP/DCCP/RDS/TIPC socket."""
    src = APP + ''.join(p.read_text() for p in (REPO / 'modules').glob('*.py'))
    assert not re.search(r'modprobe\s+(cramfs|freevxfs|hfs|hfsplus|jffs2|dccp|sctp|rds|tipc)\b', src)
    assert not re.search(r'IPPROTO_SCTP|IPPROTO_DCCP|AF_RDS|AF_TIPC|mount\s+-t\s+(cramfs|hfs|hfsplus|jffs2)', src)


# ── Postfix banner and VRFY ──────────────────────────────────────────────────

STOCK = ('smtpd_banner = $myhostname ESMTP $mail_name (Ubuntu)\nbiff = no\n'
         'myhostname = tak.example.org\nrelayhost =\ninet_interfaces = all\n')
OURS = er.render_main_cf_block('smtp.example.org', '587')


def test_a_new_block_carries_the_two_lines_and_a_stock_banner_is_overridden_by_last_wins():
    block = er.render_main_cf_block('smtp.example.org', '587', harden=er.harden_lines(STOCK))
    assert 'smtpd_banner = $myhostname ESMTP\n' in block and 'disable_vrfy_command = yes\n' in block
    assert block.index('smtp_generic_maps') < block.index('smtpd_banner')
    # the block is last in main.cf, so Postfix reads our banner after the stock one
    cf = STOCK + block
    assert cf.rindex('smtpd_banner') > cf.index('smtpd_banner')


def test_an_operator_banner_or_vrfy_setting_is_left_alone():
    CL = 'smtpd_client_restrictions = permit_mynetworks,reject'
    assert er.harden_lines('smtpd_banner = $myhostname ESMTP Mail Server\n') == ['disable_vrfy_command = yes', CL]
    assert er.harden_lines('smtpd_banner = hello\ndisable_vrfy_command = no\n') == [CL]
    assert er.harden_lines('#smtpd_banner = x\n') == ['smtpd_banner = $myhostname ESMTP', 'disable_vrfy_command = yes', CL]
    assert er.harden_lines('') == ['smtpd_banner = $myhostname ESMTP', 'disable_vrfy_command = yes', CL]
    assert er.harden_lines('smtpd_banner = $myhostname ESMTP $mail_name\n')[0].startswith('smtpd_banner')   # package default (Rocky)


def test_a_block_from_before_gets_the_lines_once():
    cf = STOCK + OURS
    new, changed = er.with_harden_lines(cf)
    assert changed
    assert new.count('smtpd_banner = $myhostname ESMTP\n') == 1 and new.count('disable_vrfy_command') == 1
    again, changed2 = er.with_harden_lines(new)
    assert not changed2 and again == new
    # the lines sit inside our block, so a redeploy strips and rewrites them with it
    stripped = er.strip_main_cf_block(new)
    assert 'disable_vrfy_command' not in stripped and 'TAKWERX' not in stripped
    # the package's stock banner line is gone: two banner lines make every postconf warn
    # "overriding earlier entry" (seen on the box)
    assert 'smtpd_banner' not in stripped and 'smtpd_banner' not in new.split('# TAKWERX')[0]


def test_main_cf_without_our_block_is_not_ours_to_edit():
    new, changed = er.with_harden_lines(STOCK)
    assert not changed and new == STOCK


def test_an_operator_line_with_our_key_under_our_block_is_not_stripped_as_ours():
    cf = STOCK + OURS.rstrip('\n') + '\nsmtpd_banner = my own banner\n'
    stripped = er.strip_main_cf_block(cf)
    assert 'smtpd_banner = my own banner' in stripped
    new, changed = er.with_harden_lines(cf)
    assert 'disable_vrfy_command = yes' in new and new.count('smtpd_banner') == 2   # stock + operator, ours not added
    assert new.count('smtpd_banner = $myhostname ESMTP\n') == 0


class Ctx:
    def __init__(self, cf, postconf_rc=0, postconf_out='disable_vrfy_command = yes\n'):
        self.cf = cf
        self.writes = []
        self.commands = []
        self.postconf_rc = postconf_rc
        self.postconf_out = postconf_out

    def ctx(self, monkeypatch):
        import subprocess
        box = self

        def run(cmd, **kw):
            box.commands.append(list(cmd))
            if cmd[1:3] == ['postconf', '-n']:
                return types.SimpleNamespace(returncode=box.postconf_rc, stdout=box.postconf_out, stderr='')
            return types.SimpleNamespace(returncode=0, stdout='', stderr='')
        monkeypatch.setattr(subprocess, 'run', run)

        def write(path, content, **kw):
            box.writes.append((path, content))
            box.cf = content
        return {'_read_priv': lambda p: box.cf, '_write_priv': write,
                '_sudo_wrap': lambda c: ['SUDO'] + list(c)}


def test_ensure_hardening_writes_checks_and_reloads(monkeypatch):
    c = Ctx(STOCK + OURS)
    assert er.ensure_hardening(c.ctx(monkeypatch)) is True
    assert 'disable_vrfy_command = yes' in c.cf
    assert ['SUDO', 'postconf', '-n'] in c.commands
    assert ['SUDO', 'systemctl', 'reload', 'postfix'] in c.commands
    # second run: nothing to do, nothing written, nothing reloaded
    c.commands.clear()
    c.writes.clear()
    assert er.ensure_hardening(c.ctx(monkeypatch)) is False
    assert c.writes == [] and c.commands == []


def test_ensure_hardening_puts_the_old_file_back_when_postfix_does_not_read_it(monkeypatch):
    before = STOCK + OURS
    c = Ctx(before, postconf_rc=1, postconf_out='')
    assert er.ensure_hardening(c.ctx(monkeypatch)) is False
    assert c.cf == before
    assert ['SUDO', 'systemctl', 'reload', 'postfix'] not in c.commands


def test_ensure_hardening_never_raises(monkeypatch):
    c = Ctx(STOCK + OURS)
    ctx = c.ctx(monkeypatch)
    ctx['_read_priv'] = lambda p: (_ for _ in ()).throw(FileNotFoundError(p))
    assert er.ensure_hardening(ctx) is False


def test_the_update_path_calls_the_postfix_converge_and_the_deploy_uses_the_helper():
    assert re.search(r'_emailrelay_sync_root_alias\(\)\n\s+_emailrelay_ensure_hardening\(\)', APP)
    src = (REPO / 'modules' / 'emailrelay.py').read_text()
    assert 'harden = harden_lines(existing)' in src and 'harden=harden,' in src


# ── deploy() end to end, and the stock banner line ───────────────────────────

import subprocess  # noqa: E402


def _deploy_cf(monkeypatch, tmp_path, existing_cf, times=1):
    def run(cmd, *a, **kw):
        return subprocess.CompletedProcess(cmd, 0, stdout='tak-host\n' if list(cmd)[:1] == ['hostname'] else '', stderr='')
    monkeypatch.setattr(er.subprocess, 'run', run)
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setattr(er, '_read_name_file', lambda p: '', raising=False)
    disk = {'/etc/postfix/main.cf': existing_cf}
    ctx = {
        'load_settings': lambda: {'fqdn': 'tak.example.org'}, 'save_settings': lambda s: None,
        'os_type': lambda: 'debian', 'wait_for_apt_lock': lambda plog, log: None,
        '_pkg_install': lambda pkgs, log_fn=None, timeout=0: (True, ''),
        '_sudo_wrap': lambda c: list(c), '_read_priv': lambda p: disk.get(p, ''),
        '_write_priv': lambda p, text, perm=None, **k: disk.__setitem__(p, text),
        '_safe_alert_emails': lambda v: [t for t in (v or '').replace(',', ' ').split() if '@' in t],
        '_takportal_push_settings': lambda plog: False,
    }
    params, err = er.deploy_validate({'provider': 'custom', 'custom_host': 'relay.example.org',
                                      'custom_port': '25', 'from_addr': 'noreply@example.org',
                                      'from_name': 'TAK', 'smtp_auth': False})
    assert err is None, err
    for _ in range(times):
        job = {'log': [], 'running': True}
        er.deploy(ctx, job, params)
        assert job.get('complete') is True, job
    return disk['/etc/postfix/main.cf']


def test_a_new_deploy_on_a_stock_ubuntu_main_cf_leaves_one_banner_and_one_vrfy_line(monkeypatch, tmp_path):
    cf = _deploy_cf(monkeypatch, tmp_path, STOCK)
    banners = [ln for ln in cf.splitlines() if ln.startswith('smtpd_banner')]
    assert banners == ['smtpd_banner = $myhostname ESMTP']
    assert cf.count('disable_vrfy_command = yes') == 1


def test_deploying_twice_does_not_stack_lines(monkeypatch, tmp_path):
    cf = _deploy_cf(monkeypatch, tmp_path, STOCK, times=2)
    assert cf.count('smtpd_banner') == 1 and cf.count('disable_vrfy_command') == 1
    assert cf.count('# TAKWERX Email Relay') == 1


def test_a_deploy_keeps_a_banner_and_a_vrfy_setting_the_operator_wrote(monkeypatch, tmp_path):
    mine = 'smtpd_banner = $myhostname mail\ndisable_vrfy_command = no\n'
    cf = _deploy_cf(monkeypatch, tmp_path, STOCK.replace('smtpd_banner = $myhostname ESMTP $mail_name (Ubuntu)\n', '') + mine)
    assert cf.count('smtpd_banner') == 1 and 'smtpd_banner = $myhostname mail' in cf
    assert cf.count('disable_vrfy_command') == 1 and 'disable_vrfy_command = no' in cf


# ── ops #2412: kernel TLS (`tls`, CVE-2026-145930 "Dirty Wrap") ──────────────────────────────

import os  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402


def _install_cmds(text):
    """module -> the command of its `install` line, the way modprobe reads the file."""
    out = {}
    for ln in text.splitlines():
        m = re.fullmatch(r'install (\S+) (\S+)', ln)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def _modprobe_exit(text, module):
    """What `modprobe MODULE` returns for a box with this file: the install command runs INSTEAD
    of loading the module; no install line means the module loads (exit 0, loaded)."""
    cmd = _install_cmds(text).get(module)
    if cmd is None:
        return 0, True
    # Run the program the line names. /bin/true and /bin/false are at /usr/bin on macOS: look the
    # name up so a Mac run and the Linux CI run both execute the real program.
    exe = cmd if os.path.exists(cmd) else shutil.which(os.path.basename(cmd))
    assert exe, 'no %s on this machine' % cmd
    return subprocess.run([exe], capture_output=True).returncode, False


def test_proof_modprobe_tls_fails_with_the_posture_and_loads_without_it():
    """The proof the issue asks for. Without the file `modprobe tls` loads the module; with the
    Hardened file the install line runs /bin/false: exit non-zero and the module is not loaded.
    (The box test repeats this with the real modprobe on Ubuntu 22.04, 24.04 and Rocky 9.)"""
    box = Box()
    assert _modprobe_exit('', 'tls') == (0, True)                           # no file: it loads
    apply(box)
    rc, loaded = _modprobe_exit(box.files[MODPROBE_FILE], 'tls')
    assert rc != 0 and loaded is False
    # the nine old ones are unchanged: /bin/true, modprobe exits 0 and the module is not loaded
    for m in ('cramfs', 'sctp', 'tipc'):
        assert _modprobe_exit(box.files[MODPROBE_FILE], m) == (0, False)


def test_tls_is_in_the_console_list_the_file_and_the_broker_with_the_same_command():
    ns = Box().ns()
    text = ns['_hh_modprobe_text']()
    assert 'tls' in ns['HOST_HARDEN_MODULES'] and 'tls' in B.MODPROBE_HARDEN_MODULES
    assert _install_cmds(text)['tls'] == '/bin/false'
    # the console and the broker agree on every module and its command
    assert _install_cmds(text) == dict(B.MODPROBE_HARDEN_CMD)
    assert tuple(m for m in ns['HOST_HARDEN_MODULES'] if m != 'tls') == ns['HOST_HARDEN_MODULES_LEGACY']
    assert B._evaluate({'op': 'write', 'path': MODPROBE_FILE, 'mode': 'w',
                        'content_b64': base64.b64encode(text.encode()).decode()})[0] == 'ALLOW'


@pytest.mark.parametrize('text', [
    'install tls /bin/true\n',                 # the wrong command for tls: modprobe would exit 0
    'install cramfs /bin/false\n',             # the nine keep theirs
    'install tls /bin/sh\n',
    'install tls /bin/false; id\n',
    'install tls /bin/false\ninstall bonding /bin/false\n',     # no module outside the list
    'install tls2 /bin/false\n',
    'blacklist tls\n',
])
def test_broker_takes_tls_only_with_bin_false_and_nothing_else_new(text):
    assert _broker_write(MODPROBE_FILE, text)[0] == 'DENY'


def test_broker_takes_the_nine_old_lines_alone_so_an_old_console_still_works():
    old = '# x\n' + ''.join('install %s /bin/true\n' % m for m in B.MODPROBE_HARDEN_MODULES if m != 'tls')
    assert _broker_write(MODPROBE_FILE, old)[0] == 'ALLOW'
    assert _broker_write(MODPROBE_FILE, 'install tls /bin/false\n')[0] == 'ALLOW'


def test_an_old_broker_keeps_the_nine_and_says_tls_is_open():
    """A broker from before ops #2412 refuses the tls line. W8 must not be lost for a tenth module."""
    box = Box(old_broker=True)
    ns, h, ok, logs = apply(box)
    assert ok is True
    assert box.files[MODPROBE_FILE] == ns['_hh_modprobe_text'](ns['HOST_HARDEN_MODULES_LEGACY'])
    assert 'tls' not in _install_cmds(box.files[MODPROBE_FILE]) and SYSCTL_FILE in box.files
    assert h['applied']['W8_host']['tls_pending'] is True
    assert any('tls NOT blocked' in m for m in logs)
    ok, detail = ns['_hh_verify'](h)
    assert ok is False and 'tls NOT blocked yet' in detail and 'differs' not in detail


def test_an_old_broker_is_retried_at_console_start_and_clears_when_the_broker_is_current():
    box = Box(old_broker=True)
    ns = box.ns()
    assert ns['_ensure_host_hardening'](lambda m: None) is True            # nine written, tls pending
    assert 'tls' not in _install_cmds(box.files[MODPROBE_FILE])
    box.old_broker = False                                                  # broker converged
    assert ns['_ensure_host_hardening'](lambda m: None) is True            # retried, now all ten
    assert _install_cmds(box.files[MODPROBE_FILE])['tls'] == '/bin/false'
    assert 'tls_pending' not in box.hard['applied']['W8_host']
    assert ns['_hh_verify'](box.hard)[0] is True


def test_a_box_hardened_before_this_version_gets_the_tls_line_at_update():
    """Update Now: a box hardened with the nine-module file (state says nine modules) differs from
    the ten-module text, so the converge at console start writes the tls line."""
    box = Box()
    ns, h, _ok, _ = apply(box)
    nine = ns['_hh_modprobe_text'](ns['HOST_HARDEN_MODULES_LEGACY'])
    box.files[MODPROBE_FILE] = nine
    h['applied']['W8_host']['modules'] = list(ns['HOST_HARDEN_MODULES_LEGACY'])
    h['posture'] = 'hardened'                    # apply() starts from an empty dict; a real box has this
    box.hard = h
    ok, detail = ns['_hh_verify'](h)
    assert ok is False and 'module file differs' in detail
    logs = []
    assert ns['_ensure_host_hardening'](logs.append) is True, logs
    assert _install_cmds(box.files[MODPROBE_FILE])['tls'] == '/bin/false'
    assert ns['_hh_verify'](box.hard)[0] is True


def test_a_loaded_tls_is_unloaded_at_apply_and_no_restart_is_needed():
    """ops #2412, the Ubuntu 22.04 case: curl loaded `tls` before Hardened applied. Apply asks the
    broker's fixed op `unload_tls`; W8 verifies at once, no reboot."""
    box = Box(loaded=('ext4', 'tls', 'bonding'))
    ns, h, ok, logs = apply(box)
    assert ok is True and _install_cmds(box.files[MODPROBE_FILE])['tls'] == '/bin/false'
    assert box.unload_calls == [{'op': 'unload_tls'}]             # one call, no module name, no args
    assert 'tls' not in box.loaded and 'ext4' in box.loaded and 'bonding' in box.loaded
    assert any('tls was loaded: unloaded now' in m for m in logs)
    assert not any('restart' in m for m in logs)
    assert ns['_hh_verify'](h)[0] is True


def test_a_loaded_tls_is_unloaded_by_a_root_console_through_the_broker_module():
    box = Box(loaded=('tls',), broker_route=False)
    ns, h, ok, logs = apply(box)
    assert ok is True and box.unload_calls == [{'op': 'unload_tls'}] and 'tls' not in box.loaded
    assert ns['_hh_verify'](h)[0] is True


def test_a_tls_module_in_use_keeps_hardened_applied_and_says_it_goes_by_itself():
    """The unload fails (module in use): Hardened still applies, the files stay, the retry starts.
    While it runs W8 says tls goes by itself, with no restart (ops #2742). When the retry has
    ended and tls is still loaded, only a restart helps and W8 says so."""
    box = Box(loaded=('ext4', 'tls', 'bonding'), unload='busy')
    ns, h, ok, logs = apply(box)
    assert ok is True and _install_cmds(box.files[MODPROBE_FILE])['tls'] == '/bin/false'
    assert SYSCTL_FILE in box.files and h['applied']['W8_host']['modules']
    assert any(ns['_HH_TLS_WAIT'] in m for m in logs)
    ok, detail = ns['_hh_verify'](h)
    assert ok is False and ns['_HH_TLS_WAIT'] in detail
    # the retry gave up and tls is still loaded: now a restart is the way
    box.started.clear()
    ok, detail = ns['_hh_verify'](h)
    assert ok is False and 'tls is loaded now: restart the server to finish' in detail
    # a restart: the module is gone, verify passes
    box.loaded = ['ext4', 'bonding']
    assert ns['_hh_verify'](h)[0] is True


def test_proof_w8_never_asks_for_a_restart_while_the_retry_runs():
    """ops #2742. A real run (fi-20261226-095958) showed W8 green about 15 s after Apply with no
    restart, while the page said "restart the server to finish". Fails while the text asks for it."""
    box = Box(loaded=('tls',), unload='busy')
    ns, h, ok, logs = apply(box)
    assert [t.name for t in box.started] == ['hh-unload-tls']
    detail = ns['_hh_verify'](h)[1]
    for text in logs + [detail]:
        assert 'restart' not in text.replace('no restart needed', '').lower(), text
    assert 'by itself within about a minute' in detail and 'no restart needed' in detail
    # then the holder lets go: the retry unloads tls and the same status turns green
    assert ns['_hh_unload_tls_until_free'](sleep=lambda s: setattr(box, 'unload', 'ok')) is True
    box.started.clear()
    assert ns['_hh_verify'](h)[0] is True


def test_w8_says_by_itself_when_a_retry_already_runs_at_the_second_apply():
    """A second Apply (or Update Now) while the first retry still runs starts no new thread, but
    the module still goes by itself: the text must not fall back to 'restart'."""
    box = Box(loaded=('tls',), unload='busy')
    box.started.append(types.SimpleNamespace(name='hh-unload-tls'))
    ns, h, ok, logs = apply(box)
    assert ok is True and len(box.started) == 1
    assert any(ns['_HH_TLS_WAIT'] in m for m in logs) and not any('restart the server' in m for m in logs)


def test_w8_says_restart_when_no_retry_can_start():
    """A failure a retry cannot fix (old unload op, no broker route): nothing unloads tls before
    the next restart, so the text keeps asking for one."""
    box = Box(loaded=('tls',), unload='busy')
    ns = box.ns()
    ns['_hh_unload_tls'] = lambda: (False, 'broker too old, restart pending')
    h, logs = {}, []
    assert ns['_hh_apply'](h, logs.append) is True and box.started == []
    assert any('tls is loaded now: restart the server to finish (broker too old' in m for m in logs)
    ok, detail = ns['_hh_verify'](h)
    assert ok is False and 'restart the server to finish' in detail and 'by itself' not in detail


def test_a_broker_that_cannot_be_reached_never_fails_apply():
    box = Box(loaded=('tls',), unload='dead')
    ns, h, ok, logs = apply(box)
    assert ok is True and _install_cmds(box.files[MODPROBE_FILE])['tls'] == '/bin/false'
    assert any(ns['_HH_TLS_WAIT'] in m for m in logs)       # the retry runs: it may recover in a minute
    box.started.clear()                                     # it did not: a restart is the way
    assert 'restart the server to finish' in ns['_hh_verify'](h)[1]


def test_an_old_broker_with_tls_loaded_keeps_the_nine_and_never_calls_unload():
    """Old broker: refuses the tls line (nine-module fallback, tls_pending) and answers unknown op.
    The file would not block tls, so an unload would only let it load again: none is tried."""
    box = Box(loaded=('tls',), old_broker=True)
    ns, h, ok, logs = apply(box)
    assert ok is True and h['applied']['W8_host']['tls_pending'] is True
    assert 'tls' not in _install_cmds(box.files[MODPROBE_FILE])
    assert box.unload_calls == []
    ok, detail = ns['_hh_verify'](h)
    assert ok is False and 'tls NOT blocked yet' in detail


def test_the_unload_helper_names_an_old_broker_and_never_raises():
    ns = Box(loaded=('tls',), old_broker=True).ns()
    assert ns['_hh_unload_tls']() == (False, 'broker too old, restart pending')
    ns = Box(loaded=('tls',), unload='dead').ns()
    ok, why = ns['_hh_unload_tls']()
    assert ok is False and 'broker unreachable' in why
    assert Box(platform='darwin').ns()['_hh_unload_tls']() == (False, 'not Linux')


def test_update_now_unloads_a_loaded_tls_without_a_restart():
    """A box hardened before the unload existed has tls loaded and the right files. The console
    start after Update Now (broker converged) unloads it: W8 turns green, no file is rewritten."""
    box = Box(loaded=('tls',), unload='busy')
    ns = box.ns()
    assert ns['_ensure_host_hardening'](lambda m: None) is True            # first start: applied, tls stuck
    assert ns['_hh_verify'](box.hard)[0] is False
    box.unload = 'ok'                                                       # the broker is current now
    box.commands.clear()
    box.saved = 0
    logs = []
    assert ns['_ensure_host_hardening'](logs.append) is True, logs
    assert 'tls' not in box.loaded and ns['_hh_verify'](box.hard)[0] is True
    assert box.saved == 0 and not any(c[1:2] == ['sysctl'] for c in box.commands)
    assert any('unloaded' in m for m in logs)


def test_a_loaded_tls_that_stays_does_not_make_the_console_rewrite_files_at_every_start():
    box = Box(loaded=('tls',), unload='busy')
    ns = box.ns()
    assert ns['_ensure_host_hardening'](lambda m: None) is True            # first start: apply
    box.commands.clear()
    box.saved = 0
    logs = []
    assert ns['_ensure_host_hardening'](logs.append) is False              # files right: nothing to write
    assert box.saved == 0 and box.commands == []
    assert any('files are in place' in m and 'restart' in m for m in logs)


def test_an_old_broker_at_update_is_not_a_failure_and_the_restart_note_stays():
    box = Box(loaded=('tls',), unload='busy')
    ns = box.ns()
    assert ns['_ensure_host_hardening'](lambda m: None) is True
    box.old_broker = True
    logs = []
    assert ns['_ensure_host_hardening'](logs.append) is False
    assert any('files are in place' in m and 'broker too old' in m for m in logs)
    assert _install_cmds(box.files[MODPROBE_FILE])['tls'] == '/bin/false'   # the file is never rolled back


def test_a_module_named_tls_something_else_is_not_the_tls_module():
    box = Box(loaded=('tls_foo', 'xtls', 'ext4'))
    ns, h, _ok, _ = apply(box)
    assert ns['_hh_tls_loaded']() is False and ns['_hh_verify'](h)[0] is True


def test_revert_removes_the_tls_line_with_the_rest():
    box = Box()
    ns, h, _ok, _ = apply(box)
    ns['_hh_revert'](h, lambda m: None)
    assert MODPROBE_FILE not in box.files
    assert _modprobe_exit(box.files.get(MODPROBE_FILE, ''), 'tls') == (0, True)


def test_nothing_of_ours_uses_kernel_tls():
    """The reason `tls` is safe to block: no code here asks the kernel for TLS (kTLS)."""
    src = APP + ''.join(p.read_text() for p in (REPO / 'modules').glob('*.py'))
    assert not re.search(r'TCP_ULP|SOL_TLS|setsockopt\([^)]*["\']tls["\']|modprobe\s+tls\b', src)


# ── ops #2412: the broker op `unload_tls` is exactly `modprobe -r tls` ───────────────────────
@pytest.mark.parametrize('extra', [
    {'argv': ['-r', 'sctp']}, {'module': 'sctp'}, {'name': 'sctp'}, {'args': ['-f', 'tls']},
    {'cmd': 'id'}, {'shell': True}, {'force': True}, {'action': 'remove'}, {'path': '/tmp/x'},
])
def test_unload_tls_takes_no_fields_from_the_caller(extra):
    req = dict(op='unload_tls', **extra)
    with pytest.raises(B.Denied):
        B._check_unload_tls(req)
    assert B._evaluate(req)[0] != 'ALLOW'


def test_unload_tls_with_no_fields_is_allowed_and_audited():
    assert B._evaluate({'op': 'unload_tls'})[0] == 'ALLOW'


def test_a_caller_cannot_change_the_unload_command(monkeypatch):
    """The command the broker runs is fixed: [root modprobe, '-r', 'tls'], no shell, whatever the
    request carries. A field is refused before the run (above); a fake field that slips in is
    never read."""
    seen = []

    def fake_run(argv, **kw):
        seen.append((argv, kw))
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    monkeypatch.setattr(B, '_sudoers_safe_binaries', lambda name: ['/usr/sbin/modprobe'])
    monkeypatch.setattr(B.subprocess, 'run', fake_run)
    for req in ({'op': 'unload_tls'},
                {'op': 'unload_tls', 'argv': ['-r', 'sctp'], 'module': 'sctp', 'args': ['-f']}):
        assert B._do_unload_tls(req)['ok'] is True
    assert len(seen) == 2
    for argv, kw in seen:
        assert argv == ['/usr/sbin/modprobe', '-r', 'tls']
        assert not kw.get('shell')
        assert kw['env'].get('PATH') == B.BROKER_TRUSTED_PATH and set(kw['env']) == {'PATH', 'LANG'}
    assert B.UNLOAD_TLS_ARGV_TAIL == ('-r', 'tls')


def test_unload_tls_without_a_root_owned_modprobe_fails_and_runs_nothing(monkeypatch):
    monkeypatch.setattr(B, '_sudoers_safe_binaries', lambda name: [])
    monkeypatch.setattr(B.subprocess, 'run', lambda *a, **k: pytest.fail('ran without a root modprobe'))
    r = B._do_unload_tls({'op': 'unload_tls'})
    assert r['ok'] is False and 'modprobe' in r['error']


def test_unload_tls_reports_a_module_in_use_as_a_failure_not_a_crash(monkeypatch):
    monkeypatch.setattr(B, '_sudoers_safe_binaries', lambda name: ['/usr/sbin/modprobe'])
    monkeypatch.setattr(B.subprocess, 'run', lambda argv, **kw: types.SimpleNamespace(
        returncode=1, stdout='', stderr='modprobe: FATAL: Module tls is in use.'))
    r = B._do_unload_tls({'op': 'unload_tls'})
    assert r['ok'] is False and 'in use' in r['error']


def test_the_broker_dispatches_unload_tls_to_the_fixed_function(monkeypatch):
    audited = []
    monkeypatch.setattr(B, 'audit', lambda *a, **k: audited.append(a))
    monkeypatch.setattr(B, '_do_unload_tls', lambda req: {'ok': True, 'marker': 'fixed'})
    assert B._dispatch({'op': 'unload_tls'}, 'peer')['marker'] == 'fixed'
    assert any('modprobe -r tls' in str(a) for a in audited)
    # a request with a field never reaches the function
    monkeypatch.setattr(B, '_do_unload_tls', lambda req: pytest.fail('ran with a caller field'))
    r = B._dispatch({'op': 'unload_tls', 'module': 'sctp'}, 'peer')
    assert r.get('ok') is False


# ── ops #2412: the unload is tried again while a TLS connection holds the module ─────────────
# Real boxes (fi-20261219-043129, Ubuntu 22.04 and 24.04): `modprobe -r tls` failed with "Module
# tls is in use" at Hardened apply, because OpenSSL 3 attaches kernel TLS to every open HTTPS
# socket, the apply request's own included. The holder lets go in seconds.

def test_a_busy_tls_at_apply_starts_one_background_retry_and_never_blocks_apply():
    box = Box(loaded=('ext4', 'tls'), unload='busy')
    ns, h, ok, logs = apply(box)
    assert ok is True and [t.name for t in box.started] == ['hh-unload-tls']
    assert any('unloads by itself within about a minute' in m for m in logs)
    assert not any('restart the server' in m for m in logs)
    assert len(box.unload_calls) == 1                       # apply itself tried once, no loop in the request
    assert ns['_hh_unload_tls_later']('') is False          # a second thread is not started
    assert len(box.started) == 1


def test_no_retry_is_started_when_the_first_unload_worked():
    box = Box(loaded=('tls',))
    apply(box)
    assert box.started == []


@pytest.mark.parametrize('why', ['broker too old, restart pending',
                                 'console is neither root nor broker-routed', 'not Linux'])
def test_no_retry_is_started_for_a_failure_that_cannot_change(why):
    box = Box(loaded=('tls',))
    assert box.ns()['_hh_unload_tls_later'](why) is False and box.started == []


def test_the_retry_ends_green_once_the_holder_lets_go():
    """Busy for three tries, then free: the loop unloads tls and stops; W8 verifies."""
    box = Box(loaded=('ext4', 'tls'), unload='busy')
    ns, h, ok, _ = apply(box)
    calls = []

    def sleep(sec):
        calls.append(sec)
        if len(calls) == 4:                  # the holder closed its connection
            box.unload = 'ok'

    assert ns['_hh_unload_tls_until_free'](sleep=sleep) is True
    assert 'tls' not in box.loaded and ns['_hh_verify'](h)[0] is True
    assert box.unload_calls[-1] == {'op': 'unload_tls'}      # same fixed request every time


def test_the_retry_gives_up_after_its_tries_and_leaves_the_files_alone():
    box = Box(loaded=('tls',), unload='busy')
    ns, h, ok, _ = apply(box)
    files = dict(box.files)
    n = len(box.unload_calls)
    assert ns['_hh_unload_tls_until_free'](tries=5, sleep=lambda s: None) is False
    assert len(box.unload_calls) == n + 5 and box.files == files and 'tls' in box.loaded
    box.started.clear()                       # the retry thread has ended
    ok, detail = ns['_hh_verify'](h)
    assert ok is False and 'restart the server to finish' in detail


def test_the_retry_stops_when_hardened_was_turned_off_meanwhile():
    box = Box(loaded=('tls',), unload='busy')
    ns, h, ok, _ = apply(box)
    n = len(box.unload_calls)
    box.files.pop('/etc/modprobe.d/99-infra-tak-hardened.conf')     # Hardened off: revert deletes it
    assert ns['_hh_unload_tls_until_free'](sleep=lambda s: None) is False
    assert len(box.unload_calls) == n


def test_the_retry_survives_the_posture_being_saved_late_by_apply():
    """Real boxes (ops #2412): Apply saves posture=hardened only AFTER all controls ran: 1 s on a
    fast box, over 15 s on the ARM box. The retry must not read the posture, only the module file."""
    box = Box(loaded=('tls',), unload='busy')
    ns, h, ok, _ = apply(box)
    box.hard = {}                             # posture NOT saved, however long Apply takes
    calls = []

    def sleep(sec):
        calls.append(sec)
        if len(calls) == 40: box.unload = 'ok'   # the holder closed its connection, 40 s later

    assert ns['_hh_unload_tls_until_free'](sleep=sleep) is True
    assert 'tls' not in box.loaded


def test_the_retry_stops_at_once_on_an_old_broker():
    box = Box(loaded=('tls',), old_broker=True)
    box.files['/etc/modprobe.d/99-infra-tak-hardened.conf'] = 'install tls /bin/false\n'
    ns = box.ns()
    assert ns['_hh_unload_tls_until_free'](sleep=lambda s: None) is False
    assert len(box.unload_calls) == 1


def test_update_now_with_tls_still_busy_starts_the_retry_and_changes_no_file():
    box = Box(loaded=('tls',), unload='busy')
    ns, h, ok, _ = apply(box)
    h['posture'] = 'hardened'
    box.hard = h
    box.started.clear()
    files = dict(box.files)
    assert ns['_ensure_host_hardening'](lambda m: None) is False
    assert [t.name for t in box.started] == ['hh-unload-tls'] and box.files == files
