"""ops #2280: box 2 and later on a shared relay get the client's real address too.

Before this, only box 1 could run `keep-source` on the relay, because only box 1 keeps the relay
login (box 2..N must never keep it, ops #1495). Box 2+ kept seeing 172.31.99.1, so fail2ban
could not ban an outside client there.

Fix: during Join a box 2..N hands the relay a small ssh key of its own. The relay stores it
with a forced command, so the key can only run `box-switch <its own tunnel IP> <word>`, and
`box-switch` only accepts keep-source, mask-source or status. The tests run the real relay
script (fake iptables) and exec the real console functions from app.py (fake ssh).
"""
import ast
import os
import pathlib
import re
import stat
import subprocess
import sys
import threading

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_relay_multi_box_ops1495 import Relay, KEY_A, KEY_B, KEY_C, IP2, IP3  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
BOOT = REPO / 'scripts' / 'connectivity-anchor-bootstrap.sh'
APP = REPO / 'app.py'
_SRC = APP.read_text()
_TREE = ast.parse(_SRC)

B64_1 = 'AAAAC3NzaC1lZDI1NTE5AAAAI' + 'a' * 43      # 25 + 43 chars: shape of a real ed25519 key
B64_2 = 'AAAAC3NzaC1lZDI1NTE5AAAAI' + 'b' * 43
assert re.fullmatch(r'AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}', B64_1)
OTHER_KEY_LINE = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIother0000000000000000000000000000000000000 ops@laptop'

FAKE_GETENT = '#!/bin/sh\necho "$2:x:1000:1000::$FAKE_HOME:/bin/bash"\n'
# sshd runs the forced command through the login shell; `sudo -n` only has to run what follows.
FAKE_SUDO = '#!/bin/sh\n[ "$1" = "-n" ] && shift\nexec "$@"\n'


def _exe(path, body):
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


_TEMPLATE = {}     # files a relay holds after box 1 + boxes 2 and 3 joined (built once: each join costs seconds)


def _snapshot(root):
    files = {}
    for p in root.rglob('*'):
        rel = p.relative_to(root)
        if rel.parts[0] in ('bin', 'home') or not p.is_file():
            continue
        files[rel] = (p.read_bytes(), p.stat().st_mode)
    return files


@pytest.fixture
def relay(tmp_path):
    r = Relay(tmp_path)
    r.keepsrc = tmp_path / 'keepsrc'
    r.boxkeys = tmp_path / 'boxkeys'
    r.home = tmp_path / 'home'
    r.home.mkdir()
    (r.home / '.ssh').mkdir()
    r.ak = r.home / '.ssh' / 'authorized_keys'
    r.ak.write_text(OTHER_KEY_LINE + '\n')
    r.env.update(KEEPSRC_FILE=str(r.keepsrc), BOXKEYS_FILE=str(r.boxkeys),
                 SUDO_USER='ubuntu', FAKE_HOME=str(r.home))
    _exe(tmp_path / 'bin' / 'getent', FAKE_GETENT)
    _exe(tmp_path / 'bin' / 'sudo', FAKE_SUDO)
    if _TEMPLATE:
        old_root = _TEMPLATE['root'].encode()
        for rel, (data, mode) in _TEMPLATE['files'].items():
            dest = tmp_path / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data.replace(old_root, str(tmp_path).encode()))
            dest.chmod(mode)
        return r
    r.ready()
    r.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_B, IP2))      # box 2: 172.31.99.3
    r.run('cmd_add_box %s --public-ip-private-addr %s' % (KEY_C, IP3))      # box 3: 172.31.99.4
    _TEMPLATE.update(root=str(tmp_path), files=_snapshot(tmp_path))
    return r


def _post(relay):
    return relay.rules('nat', 'POSTROUTING')


def _returns(relay):
    return [r for r in _post(relay) if 'RETURN' in r]


def _lines(relay):
    return relay.ak.read_text().splitlines()


def _box_lines(relay):
    return [l for l in _lines(relay) if 'takwerx-box-key-' in l]


def _authorize(relay, ip, b64, check=True):
    return relay.run('cmd_authorize_box_key %s ssh-ed25519 %s' % (ip, b64), check=check)


# ── authorize-box-key ──────────────────────────────────────────────────────────

def test_authorize_stores_one_restricted_forced_command_line(relay):
    _authorize(relay, '172.31.99.3', B64_1)
    lines = _box_lines(relay)
    assert len(lines) == 1
    line = lines[0]
    assert line.startswith('restrict,command="sudo -n bash ')
    assert ' box-switch 172.31.99.3 \\"$SSH_ORIGINAL_COMMAND\\"" ssh-ed25519 %s takwerx-box-key-172.31.99.3' % B64_1 in line
    assert 'port-forwarding' not in line and 'pty' not in line
    assert OTHER_KEY_LINE in _lines(relay), 'the operator\'s own keys must stay'
    assert relay.boxkeys.read_text() == '172.31.99.3\t%s\n' % relay.ak
    assert oct(relay.boxkeys.stat().st_mode & 0o777) == '0o600'


def test_authorize_keeps_the_last_key_whole_when_the_file_has_no_final_newline(relay):
    relay.ak.write_text(OTHER_KEY_LINE)
    _authorize(relay, '172.31.99.3', B64_1)
    assert _lines(relay)[0] == OTHER_KEY_LINE and len(_lines(relay)) == 2
    assert _lines(relay)[1].startswith('restrict,command=')


def test_authorize_again_replaces_the_old_key(relay):
    _authorize(relay, '172.31.99.3', B64_1)
    _authorize(relay, '172.31.99.3', B64_2)
    lines = _box_lines(relay)
    assert len(lines) == 1 and B64_2 in lines[0] and B64_1 not in lines[0]
    assert relay.boxkeys.read_text().count('172.31.99.3') == 1


def test_two_boxes_have_two_keys_each_bound_to_its_own_address(relay):
    _authorize(relay, '172.31.99.3', B64_1)
    _authorize(relay, '172.31.99.4', B64_2)
    by_tag = {l.split()[-1]: l for l in _box_lines(relay)}
    assert ' box-switch 172.31.99.3 ' in by_tag['takwerx-box-key-172.31.99.3']
    assert ' box-switch 172.31.99.4 ' in by_tag['takwerx-box-key-172.31.99.4']
    assert B64_1 in by_tag['takwerx-box-key-172.31.99.3'] and B64_2 in by_tag['takwerx-box-key-172.31.99.4']


@pytest.mark.parametrize('ip', ['172.31.99.2', '172.31.99.1', '172.31.99.9', '172.31.99.18', '8.8.8.8',
                                '', '172.31.99.3;id', '172.31.99.03'])
def test_authorize_refuses_box_1_unknown_and_malformed_addresses(relay, ip):
    r = relay.run('cmd_authorize_box_key "%s" ssh-ed25519 %s' % (ip, B64_1), check=False)
    assert r.returncode != 0
    assert _box_lines(relay) == []


@pytest.mark.parametrize('ktype,b64', [
    ('ssh-rsa', B64_1),
    ('ssh-ed25519', 'AAAAB3NzaC1yc2EAAAADAQABAAABAQ'),                # an RSA key body
    ('ssh-ed25519', B64_1 + 'a'),                                      # too long
    ('ssh-ed25519', B64_1[:-1]),                                       # too short
    ('ssh-ed25519', B64_1[:-2] + '";'),                                # quote inside the key
    ('ssh-ed25519', B64_1[:-1] + ' '),
    ('ssh-ed25519', ''),
    ('', B64_1),
])
def test_authorize_refuses_anything_but_a_plain_ed25519_key(relay, ktype, b64):
    r = relay.run('cmd_authorize_box_key 172.31.99.3 "%s" "%s"' % (ktype, b64), check=False)
    assert r.returncode != 0
    assert _box_lines(relay) == []


@pytest.mark.parametrize('user', ['', 'root', 'Bad User', 'a;b', '-x'])
def test_authorize_needs_a_normal_sudo_user(relay, user):
    relay.env['SUDO_USER'] = user
    r = relay.run('cmd_authorize_box_key 172.31.99.3 ssh-ed25519 %s' % B64_1, check=False)
    assert r.returncode != 0
    assert _box_lines(relay) == []


# ── box-switch (the only thing a box key can run) ──────────────────────────────

def test_box_switch_keep_source_and_mask_source_for_its_own_box(relay):
    relay.run('cmd_box_switch 172.31.99.3 keep-source')
    rets = _returns(relay)
    assert len(rets) == 1 and '-d 172.31.99.3' in rets[0]
    assert relay.keepsrc.read_text().split() == ['172.31.99.3']
    relay.run('cmd_box_switch 172.31.99.3 mask-source')
    assert _returns(relay) == []
    assert relay.keepsrc.read_text().split() == []


def test_box_switch_status_says_on_or_off(relay):
    assert 'keep-source: off' in relay.run('cmd_box_switch 172.31.99.3 status').stdout
    relay.run('cmd_box_switch 172.31.99.3 keep-source')
    assert 'keep-source: on' in relay.run('cmd_box_switch 172.31.99.3 status').stdout
    assert 'keep-source: off' in relay.run('cmd_box_switch 172.31.99.4 status').stdout


@pytest.mark.parametrize('verb', [
    '', 'remove-box', 'remove-slot', 'add-box', 'setup', 'list-boxes', 'bash', 'sh -c id',
    'keep-source 172.31.99.4', 'keep-source;id', 'keep-source && id', 'keep-source\nid',
    'mask-source 172.31.99.4', '$(id)', '`id`', 'KEEP-SOURCE', 'status ', ' status',
])
def test_box_switch_refuses_every_other_word(relay, verb):
    before = relay.dump()
    r = subprocess.run(
        ['bash', '-c', 'set -euo pipefail; source "%s"; cmd_box_switch 172.31.99.3 "$V"' % BOOT],
        env=dict(relay.env, V=verb), capture_output=True, text=True, timeout=60)
    assert r.returncode != 0
    assert relay.dump() == before
    assert not relay.keepsrc.exists() or relay.keepsrc.read_text().strip() == ''


@pytest.mark.parametrize('ip', ['172.31.99.2', '172.31.99.1', '172.31.99.5', '172.31.99.18', '', '8.8.8.8'])
def test_box_switch_refuses_box_1_and_unknown_addresses(relay, ip):
    for verb in ('keep-source', 'mask-source', 'status'):
        r = relay.run('cmd_box_switch "%s" %s' % (ip, verb), check=False)
        assert r.returncode != 0, (ip, verb)
    assert _returns(relay) == []


# ── the real forced command, as sshd runs it ───────────────────────────────────

def _forced_command(relay, ip):
    line = next(l for l in _box_lines(relay) if l.endswith('takwerx-box-key-%s' % ip))
    m = re.match(r'restrict,command="((?:[^"\\]|\\.)*)" ssh-ed25519 ', line)
    assert m, line
    return m.group(1).replace('\\"', '"')


def _ssh(relay, ip, original):
    """What sshd does: run the forced command in a shell, with the client's words in the variable."""
    return subprocess.run(['sh', '-c', _forced_command(relay, ip)],
                          env=dict(relay.env, SSH_ORIGINAL_COMMAND=original, PATH=relay.env['PATH']),
                          capture_output=True, text=True, timeout=60, cwd=str(relay.tmp))


def test_the_forced_command_runs_the_word_the_box_sends(relay):
    _authorize(relay, '172.31.99.3', B64_1)
    r = _ssh(relay, '172.31.99.3', 'keep-source')
    assert r.returncode == 0, r.stdout + r.stderr
    assert '-d 172.31.99.3' in ''.join(_returns(relay))
    assert 'keep-source: on' in _ssh(relay, '172.31.99.3', 'status').stdout
    assert _ssh(relay, '172.31.99.3', 'mask-source').returncode == 0
    assert _returns(relay) == []


def test_a_box_key_cannot_switch_another_box(relay):
    _authorize(relay, '172.31.99.3', B64_1)
    _authorize(relay, '172.31.99.4', B64_2)
    # box 2's key, asking for box 3's address in every way it can think of
    for original in ('keep-source 172.31.99.4', 'box-switch 172.31.99.4 keep-source',
                     'sudo bash x keep-source 172.31.99.4'):
        assert _ssh(relay, '172.31.99.3', original).returncode != 0
    assert _returns(relay) == []
    _ssh(relay, '172.31.99.3', 'keep-source')
    assert [('-d 172.31.99.4' in r) for r in _returns(relay)] == [False]


@pytest.mark.parametrize('payload', [
    'keep-source"; touch PWNED; echo "', 'keep-source; touch PWNED', 'keep-source $(touch PWNED)',
    '`touch PWNED`', 'keep-source\ntouch PWNED', '" ; touch PWNED #', "'; touch PWNED; '",
    'status" "172.31.99.4', '', 'bash -c "touch PWNED"',
])
def test_nothing_the_box_sends_is_run_as_shell(relay, payload):
    _authorize(relay, '172.31.99.3', B64_1)
    before = relay.dump()
    r = _ssh(relay, '172.31.99.3', payload)
    assert r.returncode != 0
    assert not (relay.tmp / 'PWNED').exists()
    assert relay.dump() == before


# ── remove-box takes the key away ──────────────────────────────────────────────

def test_removing_a_box_revokes_its_key_and_only_its_key(relay):
    _authorize(relay, '172.31.99.3', B64_1)
    _authorize(relay, '172.31.99.4', B64_2)
    relay.run('cmd_remove_box %s' % KEY_B)
    tags = [l.split()[-1] for l in _box_lines(relay)]
    assert tags == ['takwerx-box-key-172.31.99.4']
    assert OTHER_KEY_LINE in _lines(relay)
    assert relay.boxkeys.read_text() == '172.31.99.4\t%s\n' % relay.ak


def test_removing_a_box_that_never_had_a_key_is_quiet(relay):
    relay.run('cmd_remove_box %s' % KEY_C)
    assert _lines(relay) == [OTHER_KEY_LINE]


def test_a_slot_that_is_freed_cannot_be_reached_with_the_old_key(relay):
    _authorize(relay, '172.31.99.3', B64_1)
    relay.run('cmd_remove_box %s' % KEY_B)
    # even if the line were still there, the address is unknown now
    r = relay.run('cmd_box_switch 172.31.99.3 keep-source', check=False)
    assert r.returncode != 0


# ── rolling one box back leaves the other on, and a setup rerun keeps both ─────

def test_one_box_rolled_back_while_the_other_stays_on(relay):
    relay.run('cmd_keep_source 172.31.99.2')
    relay.run('cmd_box_switch 172.31.99.3 keep-source')
    relay.run('cmd_box_switch 172.31.99.4 keep-source')
    assert len(_returns(relay)) == 3
    relay.run('cmd_box_switch 172.31.99.3 mask-source')
    rets = _returns(relay)
    assert len(rets) == 2
    assert any('-d 172.31.99.2' in r for r in rets) and any('-d 172.31.99.4' in r for r in rets)
    assert not any('-d 172.31.99.3' in r for r in rets)
    assert any('MASQUERADE' in r and '-d 172.31.99.3' in r for r in _post(relay))


def test_a_setup_rerun_keeps_every_switched_box_on(relay):
    relay.run('cmd_box_switch 172.31.99.3 keep-source')
    relay.run('cmd_box_switch 172.31.99.4 keep-source')
    first = relay.dump()
    relay.run('apply_forward_rules')
    second = relay.dump()
    # The setup puts its box-to-box DROP back on top of FORWARD on every run (ops #1495), so
    # the order of the two DROP rules can change once. The rules themselves must not.
    assert sorted(second.splitlines()) == sorted(first.splitlines())
    relay.run('apply_forward_rules')
    assert relay.dump() == second


def test_the_return_rule_stays_above_the_masquerade_for_each_box(relay):
    relay.run('cmd_box_switch 172.31.99.3 keep-source')
    post = _post(relay)
    i_ret = next(i for i, r in enumerate(post) if 'RETURN' in r and '-d 172.31.99.3' in r)
    i_msq = next(i for i, r in enumerate(post) if 'MASQUERADE' in r and '-d 172.31.99.3' in r)
    assert i_ret < i_msq


def test_dispatch_and_usage_name_the_new_commands(relay):
    text = BOOT.read_text()
    assert 'authorize-box-key) cmd_authorize_box_key' in text and 'box-switch) cmd_box_switch' in text
    r = relay.run('main bogus', check=False)
    assert 'authorize-box-key' in r.stdout and 'box-switch' in r.stdout


# ── the console (app.py) ───────────────────────────────────────────────────────

def _grab(names):
    out = []
    for n in _TREE.body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) in names for t in n.targets):
            out.append(ast.get_source_segment(_SRC, n))
        elif isinstance(n, ast.FunctionDef) and n.name in names:
            out.append(ast.get_source_segment(_SRC, n))
    return '\n'.join(out)


def _ns(names, **stubs):
    ns = {'re': re, 'os': os, 'threading': threading, 'subprocess': subprocess,
          'time': __import__('time')}
    ns.update(stubs)
    exec(_grab(names), ns)
    return ns


ENABLE_NAMES = {'_conn_keep_source_record', '_conn_keep_source_enable', '_conn_box_wg_ip',
                '_CONN_TUNNEL_IP_RE', '_CONN_BOX_WG_IP', '_CONN_KEEP_SRC_LOCK', '_CONN_KEEP_SRC_PORTS',
                '_CONN_KEEP_SRC_PRE_TRIES'}


class Console:
    def __init__(self, tmp, anchor, have_box_key=True, **over):
        self.calls = []
        self.ssh_args = []
        self.settings = {'connectivity_anchor': anchor}
        self.box_key = tmp / 'infratak_relay_box'
        if have_box_key:
            self.box_key.write_text('private\n')
        self.relay_key = tmp / 'infratak_anchor'          # box 2..N must not have it
        probes = list(over.get('probes', [True, True]))

        def probe(target):
            self.calls.append('probe')
            return probes.pop(0) if probes else True

        def ssh(ip, user, cmd, timeout=0, key_path=None):
            self.calls.append('ssh ' + cmd.split('bootstrap.sh ')[-1])
            self.ssh_args.append((ip, user, cmd, key_path))
            return over.get('ssh', (True, 'ok'))

        self.ns = _ns(ENABLE_NAMES,
                      load_settings=lambda: self.settings,
                      save_settings=lambda s: self.settings.update(s),
                      _conn_move_box_to_return_routes=lambda log: (self.calls.append('move') or (True, '')),
                      _conn_return_routes_live=lambda: (self.calls.append('live') or (True, '')),
                      _conn_keep_source_probe=probe,
                      _conn_anchor_ssh=ssh,
                      _conn_relay_error=lambda out: (out or '')[:100],
                      _CONN_SSH_USER_RE=re.compile(r'^[a-z_][a-z0-9_-]{0,31}$'),
                      _CONN_ANCHOR_KEY_PATH=str(self.relay_key),
                      _CONN_BOX_KEY_PATH=str(self.box_key))
        self.ns['time'] = type('T', (), {'sleep': staticmethod(lambda s: None),
                                         'time': staticmethod(__import__('time').time)})

    def run(self):
        return self.ns['_conn_keep_source_enable']()

    @property
    def anchor(self):
        return self.settings['connectivity_anchor']


BOX2 = {'anchor_ip': '203.0.113.5', 'slot': 2, 'box_wg_ip': '172.31.99.3', 'box_key': True,
        'box_ssh_user': 'ubuntu', 'public_ip': '198.51.100.7'}


def test_box_2_switches_with_its_box_key_and_never_needs_the_relay_login(tmp_path):
    c = Console(tmp_path, dict(BOX2))
    assert not c.relay_key.exists()
    state, note = c.run()
    assert state == 'on' and note == ''
    assert c.calls == ['move', 'live', 'probe', 'ssh keep-source', 'probe']
    ip, user, cmd, key_path = c.ssh_args[0]
    assert (ip, user, cmd) == ('203.0.113.5', 'ubuntu', 'keep-source')
    assert key_path == str(c.box_key), 'box 2 must use its own small key'
    assert c.anchor['keep_source'] == 'on'


def test_box_2_sends_no_address_and_no_script_path_so_it_cannot_ask_for_another_box(tmp_path):
    c = Console(tmp_path, dict(BOX2))
    c.run()
    assert all(a[2] in ('keep-source', 'mask-source') for a in c.ssh_args)


def test_box_2_is_put_back_when_the_check_after_the_switch_fails(tmp_path):
    c = Console(tmp_path, dict(BOX2), probes=[True, False, False, False])
    state, note = c.run()
    assert state == 'off' and 'put back' in note
    assert c.calls[-1] == 'ssh mask-source'
    assert all(a[3] == str(c.box_key) for a in c.ssh_args)


def test_box_2_without_a_box_key_changes_nothing_and_says_what_to_do(tmp_path):
    c = Console(tmp_path, dict(BOX2, box_key=False))
    state, note = c.run()
    assert state == 'off' and 'box 2 or later' in note and 'Upload' in note
    assert c.calls == []


def test_box_2_with_the_flag_but_no_key_file_changes_nothing(tmp_path):
    c = Console(tmp_path, dict(BOX2), have_box_key=False)
    state, _ = c.run()
    assert state == 'off' and c.calls == []


def test_box_2_on_an_old_relay_says_update_relay(tmp_path):
    c = Console(tmp_path, dict(BOX2), ssh=(False, 'Usage: connectivity-anchor-bootstrap.sh {setup|...}'))
    state, note = c.run()
    assert state == 'off' and 'Update Relay' in note


def test_box_1_still_uses_the_relay_login_and_its_own_address(tmp_path):
    c = Console(tmp_path, {'anchor_ip': '203.0.113.5', 'slot': 1, 'ssh_user': 'ubuntu'}, have_box_key=False)
    c.relay_key.write_text('full login\n')
    state, _ = c.run()
    assert state == 'on'
    ip, user, cmd, key_path = c.ssh_args[0]
    assert cmd.endswith('connectivity-anchor-bootstrap.sh keep-source 172.31.99.2')
    assert key_path is None


# ── start-up ───────────────────────────────────────────────────────────────────

def _startup(anchor, key_exists=True):
    calls = []
    ns = _ns({'_startup_reassert_relay', '_CONN_ANCHOR_BOOTSTRAP_SHA256'},
             load_settings=lambda: {'connectivity_anchor': anchor},
             _CONN_ANCHOR_KEY_PATH=str(APP),
             _CONN_BOX_KEY_PATH=str(APP) if key_exists else '/nonexistent/box.key',
             _conn_reassert_relay=lambda: (calls.append('reassert') or (True, 'x')),
             _conn_keep_source_enable=lambda: (calls.append('enable') or ('on', '')))
    ns['_CONN_ANCHOR_BOOTSTRAP_SHA256'] = 'new'
    ns['_startup_reassert_relay']()
    return calls


def test_start_up_switches_box_2_by_its_box_key_and_never_re_asserts_the_relay():
    assert _startup(dict(BOX2, bootstrap_sha='old')) == ['enable']


def test_start_up_leaves_box_2_alone_when_it_is_on_or_has_no_box_key():
    assert _startup(dict(BOX2, keep_source='on')) == []
    assert _startup(dict(BOX2, box_key=False)) == []
    assert _startup(dict(BOX2), key_exists=False) == []


# ── the box key and the Join flow ──────────────────────────────────────────────

KEY_NAMES = {'_conn_forget_box_key', '_conn_make_box_key', '_conn_authorize_box_key',
             '_CONN_BOX_KEY_PUB_RE'}


def test_box_key_is_a_fresh_ed25519_key_made_on_the_box(tmp_path):
    path = str(tmp_path / 'ssh' / 'infratak_relay_box')
    ns = _ns(KEY_NAMES, _CONN_BOX_KEY_PATH=path)
    b64, err = ns['_conn_make_box_key']()
    assert err == '' and re.fullmatch(r'AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}', b64)
    assert oct(os.stat(path).st_mode & 0o777) == '0o600'
    b64_2, _ = ns['_conn_make_box_key']()
    assert b64_2 != b64, 'every Join makes a new key'
    ns['_conn_forget_box_key']()
    assert not os.path.exists(path) and not os.path.exists(path + '.pub')


def test_authorize_sends_only_the_public_half_and_forgets_the_key_when_the_relay_says_no(tmp_path):
    path = str(tmp_path / 'infratak_relay_box')
    sent = []

    def ssh(ip, user, cmd, timeout=0, key_path=None):
        sent.append(cmd)
        return False, 'Usage: x'
    ns = _ns(KEY_NAMES, _CONN_BOX_KEY_PATH=path, _conn_anchor_ssh=ssh,
             _conn_relay_error=lambda o: o)
    ok, err, old = ns['_conn_authorize_box_key']('203.0.113.5', 'ubuntu', '172.31.99.3')
    assert not ok and old is True
    assert not os.path.exists(path), 'a key the relay does not know must not stay'
    priv = open(path + '.pub').read() if os.path.exists(path + '.pub') else ''
    assert len(sent) == 1
    assert sent[0].startswith('sudo bash ~/connectivity-anchor-bootstrap.sh authorize-box-key 172.31.99.3 ssh-ed25519 AAAAC3')
    assert 'PRIVATE' not in sent[0] and priv == ''


def test_authorize_keeps_the_key_when_the_relay_takes_it(tmp_path):
    path = str(tmp_path / 'infratak_relay_box')
    ns = _ns(KEY_NAMES, _CONN_BOX_KEY_PATH=path,
             _conn_anchor_ssh=lambda ip, user, cmd, timeout=0, key_path=None: (True, 'ok'),
             _conn_relay_error=lambda o: o)
    ok, err, old = ns['_conn_authorize_box_key']('203.0.113.5', 'ubuntu', '172.31.99.3')
    assert ok and err == '' and old is False
    assert os.path.exists(path)


def test_join_hands_over_a_box_key_and_still_drops_the_relay_login():
    """Source check on the Join flow: key handover, then switch, and the login is still deleted."""
    inner = next(n for n in _TREE.body if isinstance(n, ast.FunctionDef) and n.name == '_run_connectivity_join_inner')
    body = ast.get_source_segment(_SRC, inner)
    assert '_conn_authorize_box_key(' in body and '_conn_keep_source_enable(' in body
    assert body.index('_conn_authorize_box_key(') < body.index("settings['connectivity_anchor'] = {")
    outer = next(n for n in _TREE.body if isinstance(n, ast.FunctionDef) and n.name == '_run_connectivity_join')
    assert '_conn_forget_relay_key()' in ast.get_source_segment(_SRC, outer)


def test_the_disconnect_route_deletes_the_box_key():
    fn = next(n for n in _TREE.body if isinstance(n, ast.FunctionDef) and n.name == 'connectivity_anchor_disconnect_api'
              ) if any(isinstance(n, ast.FunctionDef) and n.name == 'connectivity_anchor_disconnect_api' for n in _TREE.body) else None
    if fn is None:
        pytest.skip('disconnect route has another name')
    assert '_conn_forget_box_key()' in ast.get_source_segment(_SRC, fn)


def test_the_relay_login_upload_for_an_older_box_is_deleted_again(tmp_path):
    names = {'_conn_install_box_key_with_login'}
    log = []
    marker = tmp_path / 'join-pending'
    settings = {'connectivity_anchor': dict(BOX2, box_key=False)}

    def forget():
        log.append('forget login')
    ns = _ns(names, _CONN_SSH_USER_RE=re.compile(r'^[a-z_][a-z0-9_-]{0,31}$'),
             _connectivity_provision_status={'running': False},
             _conn_box_wg_ip=lambda a: a['box_wg_ip'],
             _conn_write_anchor_key=lambda t: (True, ''),
             _CONN_JOIN_MARKER_PATH=str(marker),
             _conn_anchor_ssh=lambda *a, **k: (True, 'relay-reachable'),
             _conn_authorize_box_key=lambda ip, user, tun: (log.append('authorize ' + tun) or (True, '', False)),
             _conn_relay_error=lambda o: o,
             _conn_forget_relay_key=forget,
             load_settings=lambda: settings, save_settings=lambda s: settings.update(s))
    ok, why = ns['_conn_install_box_key_with_login'](settings['connectivity_anchor'], 'ubuntu', 'KEY')
    assert ok and why == ''
    assert log == ['authorize 172.31.99.3', 'forget login']
    assert settings['connectivity_anchor']['box_key'] is True
    assert not marker.exists()


def test_the_relay_login_is_deleted_even_when_the_relay_refuses(tmp_path):
    log = []
    ns = _ns({'_conn_install_box_key_with_login'}, _CONN_SSH_USER_RE=re.compile(r'^[a-z_][a-z0-9_-]{0,31}$'),
             _connectivity_provision_status={'running': False},
             _conn_box_wg_ip=lambda a: a['box_wg_ip'],
             _conn_write_anchor_key=lambda t: (True, ''),
             _CONN_JOIN_MARKER_PATH=str(tmp_path / 'm'),
             _conn_anchor_ssh=lambda *a, **k: (True, 'ok'),
             _conn_authorize_box_key=lambda ip, user, tun: (False, 'Usage: x', True),
             _conn_relay_error=lambda o: o,
             _conn_forget_relay_key=lambda: log.append('forget login'),
             load_settings=lambda: {}, save_settings=lambda s: None)
    ok, why = ns['_conn_install_box_key_with_login'](dict(BOX2, box_key=False), 'ubuntu', 'KEY')
    assert not ok and 'Update Relay' in why
    assert log == ['forget login']
