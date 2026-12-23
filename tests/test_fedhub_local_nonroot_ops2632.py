# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #2632: a local Federation Hub deploy on a non-root console (gunicorn as `takwerx`, no sudo).

Three causes held the deploy at "Prepare policies" and then at the backup step:
  1. `_module_run` dropped `sudo ` only at the start of a command (line start, or after ; & | ` or `(`).
     `if [ ... ]; then sudo touch X` kept its `sudo`, and takwerx has no sudo.
  2. `_fedhub_backup_cmd` used the relative `sudo mkdir -p backups`. The non-root `mkdir` shim sends a
     command to the broker only when an argument starts with /opt, /etc ... so it ran as takwerx.
  3. `sudo -u tak ./makeRootCa.sh` stayed as it was (the broker only knows `runuser -u tak -- ABS_PATH`)
     and the broker allowed only the TAK Server scripts under /opt/tak/certs.

These tests are red on the base commit and green with the fix. What they do NOT cover: a real non-root
console and a real broker (the box test does that) and the later `sed -i` and MongoDB steps of the deploy.
"""
import ast
import importlib.util
import pathlib
import re
import shlex
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP_SRC = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP_SRC)

HUB = '/opt/tak/federation-hub'


def _node_source(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP_SRC, n)
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return ast.get_source_segment(APP_SRC, n)
    return None


def _module_run_ns(env, calls):
    """app.py's real _module_run, with subprocess.run recorded and the shim env chosen by the test."""
    ns = {'re': re, 'subprocess': None, 'shlex': shlex}
    for name in ('_SHELL_CMD_START', '_NONROOT_SUDO_RE', '_NONROOT_SUDO_TAK_RE',
                 '_module_nonroot_shell_line', '_module_run'):
        src = _node_source(name)
        if src:                      # on the base commit the helper does not exist
            exec(src, ns)

    class _R:
        returncode = 0
        stdout = ''
        stderr = ''

    class _Sub:
        @staticmethod
        def run(cmd, **kw):
            calls.append(cmd)
            return _R()

    ns['subprocess'] = _Sub
    ns['_broker_shim_env'] = lambda base=None: env
    return ns


def _ran_as_nonroot(cmd):
    calls = []
    ns = _module_run_ns({'PATH': '/x'}, calls)
    ok, _ = ns['_module_run']({'target_mode': 'local'}, cmd)
    assert ok and len(calls) == 1
    return calls[0]


def _ran_as_root(cmd):
    calls = []
    ns = _module_run_ns(None, calls)
    ns['_module_run']({'target_mode': 'local'}, cmd)
    return calls[0]


# ---- cause 1: where `sudo ` is dropped --------------------------------------------------------

def test_sudo_after_then_is_dropped_on_a_nonroot_console():
    """The failing line of the issue: the broker made the folder, then `then sudo touch` kept its sudo."""
    cmd = f'if [ ! -f {HUB}/p.xml ]; then sudo touch {HUB}/p.xml; fi'
    assert _ran_as_nonroot(cmd) == f'if [ ! -f {HUB}/p.xml ]; then touch {HUB}/p.xml; fi'


@pytest.mark.parametrize('word', ['then', 'do', 'else', 'elif', 'if', 'while', 'until', '!', '{'])
def test_sudo_after_every_shell_keyword_is_dropped(word):
    got = _ran_as_nonroot(f'x; {word} sudo systemctl restart fedhub')
    assert 'sudo' not in got
    assert f'{word} systemctl restart fedhub' in got


def test_the_old_start_of_command_places_still_drop_sudo():
    got = _ran_as_nonroot('sudo ufw allow 9100 && sudo ufw reload; true | sudo tee /opt/x')
    assert 'sudo' not in got


def test_sudo_inside_a_word_or_a_path_is_not_touched():
    for cmd in ('echo pseudo sudoers', 'ls /etc/sudoers.d', 'echo thensudo sudo_x', 'grep -r sudo-rs /opt/tak'):
        assert _ran_as_nonroot(cmd) == cmd


def test_sudo_with_a_flag_other_than_u_tak_is_kept():
    """`sudo -n ...` and `sudo -E ...` are not ours to rewrite."""
    assert _ran_as_nonroot('then sudo -n true') == 'then sudo -n true'
    assert _ran_as_nonroot('sudo -u postgres psql') == 'sudo -u postgres psql'


def test_a_root_console_runs_the_line_exactly_as_written():
    cmd = f'if true; then sudo touch {HUB}/p.xml; fi; sudo -u tak {HUB}/certs/makeCert.sh server h'
    assert _ran_as_root(cmd) == cmd


def test_a_remote_hub_host_is_not_touched():
    sent = []
    ns = _module_run_ns({'PATH': '/x'}, [])
    ns['_ssh_probe'] = lambda remote, cmd, timeout=120: (sent.append(cmd) or (True, ''))
    cmd = 'if true; then sudo touch /opt/x; fi'
    ns['_module_run']({'target_mode': 'remote', 'remote': {}}, cmd)
    assert sent == [cmd]


# ---- cause 3: `sudo -u tak` becomes `runuser -u tak -- ` ---------------------------------------

def test_sudo_u_tak_becomes_runuser_on_a_nonroot_console():
    got = _ran_as_nonroot(f'cd {HUB}/certs && echo y | sudo -u tak {HUB}/certs/makeCert.sh ca X 2>&1')
    assert got == f'cd {HUB}/certs && echo y | runuser -u tak -- {HUB}/certs/makeCert.sh ca X 2>&1'


def test_sudo_u_root_is_never_rewritten():
    assert _ran_as_nonroot('sudo -u root id') == 'sudo -u root id'


# ---- cause 2: absolute paths ---------------------------------------------------------------

def _backup_cmd(sources):
    ns = {'shlex': shlex, '_FEDHUB_KEEP_UPDATE_BACKUPS': 3}
    exec(_node_source('_fedhub_backup_cmd'), ns)
    return ns['_fedhub_backup_cmd'](HUB, '20261223-130000', sources)


def test_backup_command_has_only_absolute_paths_for_mkdir_chmod_cp():
    cmd = _backup_cmd(['certs/files', 'federation-hub-broker.yml'])
    for part in cmd.split(' && '):
        words = shlex.split(part) if not part.startswith('(') else []
        if len(words) > 1 and words[0] == 'sudo' and words[1] in ('mkdir', 'chmod', 'cp'):
            paths = [w for w in words[2:] if not w.startswith('-') and w != '700']
            assert paths and all(p.startswith(HUB + '/') for p in paths), part


def test_backup_command_keeps_its_old_layout():
    cmd = _backup_cmd(['certs/files', 'federation-hub-broker.yml'])
    dest = f'{HUB}/backups/pre-update-20261223-130000'
    assert f'sudo mkdir {dest}/certs' in cmd
    assert f'sudo cp -a {HUB}/certs/files {dest}/certs/' in cmd
    assert f'sudo cp -a {HUB}/federation-hub-broker.yml {dest}/' in cmd


def test_backup_command_after_the_nonroot_strip_has_no_sudo_left_before_mkdir_chmod_cp():
    """With the strip applied, every mkdir/chmod/cp has an argument under /opt, so the shim routes it."""
    got = _ran_as_nonroot(_backup_cmd(['certs/files']))
    for part in got.split(' && '):
        words = part.split()
        if words and words[0] in ('mkdir', 'chmod', 'cp'):
            assert any(w.startswith('/opt/tak/') for w in words[1:]), part


def test_cert_scripts_in_deploy_and_rotate_use_the_absolute_path():
    assert not re.search(r'sudo -u tak \./make(RootCa|Cert)\.sh', _node_source('_fedhub_run_remote_package_install'))
    assert not re.search(r'sudo -u tak \./make(RootCa|Cert)\.sh', _node_source('run_fedhub_remote_rotate_ca'))
    for fn in ('_fedhub_run_remote_package_install', 'run_fedhub_remote_rotate_ca'):
        assert '{fh_dir}/certs/makeRootCa.sh' in _node_source(fn)
        assert '{fh_dir}/certs/makeCert.sh' in _node_source(fn)


# ---- the broker -----------------------------------------------------------------------------

def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops2632', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()


def _verdict(argv):
    try:
        B.check_exec(list(argv))
        return 'allowed'
    except B.Denied as e:
        return 'denied: %s' % e


@pytest.mark.parametrize('argv', [
    ['runuser', '-u', 'tak', '--', f'{HUB}/certs/makeRootCa.sh', '--ca-name', 'HUB-ROOT-CA-01'],
    ['runuser', '-u', 'tak', '--', f'{HUB}/certs/makeCert.sh', 'ca', 'HUB-INT-CA-01'],
    ['runuser', '-u', 'tak', '--', f'{HUB}/certs/makeCert.sh', 'server', 'hub.example.org'],
    ['runuser', '-u', 'tak', '--', f'{HUB}/certs/makeCert.sh', 'client', 'webadmin-fed'],
])
def test_broker_allows_the_hub_cert_scripts_as_tak(argv):
    assert _verdict(argv) == 'allowed'


@pytest.mark.parametrize('argv', [
    ['runuser', '-u', 'root', '--', f'{HUB}/certs/makeCert.sh', 'server', 'x'],
    ['runuser', '-u', 'tak', '--', './makeCert.sh', 'server', 'x'],
    ['runuser', '-u', 'tak', '--', 'makeCert.sh', 'server', 'x'],
    ['runuser', '-u', 'tak', '--', f'{HUB}/certs/evil.sh'],
    ['runuser', '-u', 'tak', '--', f'{HUB}/certs/../makeCert.sh'],
    ['runuser', '-u', 'tak', '--', f'{HUB}/makeCert.sh'],
    ['runuser', '-u', 'tak', '--', '/tmp/makeCert.sh'],
    ['runuser', '-u', 'tak', '--', f'{HUB}/certs/files/makeCert.sh'],
    ['runuser', '-u', 'tak', '--', 'bash', '-c', 'id'],
    ['runuser', '-u', 'tak', '--', '/opt/tak/federation-hub/certs/makeCert.sh2'],
])
def test_broker_still_denies_everything_else_as_tak(argv):
    assert _verdict(argv).startswith('denied'), argv


def test_broker_still_allows_the_takserver_cert_scripts():
    for s in ('/opt/tak/certs/makeRootCa.sh', '/opt/tak/certs/makeCert.sh'):
        assert _verdict(['runuser', '-u', 'tak', '--', s, 'client', 'x']) == 'allowed'
