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
"""ops #2206 — the daily stream certificate sync to a remote MediaMTX host runs as root and
sends the private key. It must only talk to the host whose key the console recorded, and a
failed sync must be logged and exit with an error, not vanish.

The tests run the shipped script with fake `scp` and `ssh` on PATH (they record their
arguments and can be told to fail), a real `ssh-keygen` for the host-key lookup, and every
path moved into tmp_path. The console side is checked with the real function from app.py and
the console's helpers faked."""

import ast
import os
import pathlib
import re
import shutil
import stat
import subprocess
import textwrap

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = REPO / 'scripts' / 'guarddog' / 'mediamtx-cert-sync.sh'
APP = (REPO / 'app.py').read_text(encoding='utf-8')

DOMAIN = 'stream.example.com'
HOST = '10.0.0.9'
HOSTKEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderKeyForTestsOnlyNotARealKeyAAAA'

needs_tools = pytest.mark.skipif(not (shutil.which('ssh-keygen') and shutil.which('bash')),
                                 reason='needs ssh-keygen and bash')


def _fake(path, body):
    path.write_text('#!/bin/bash\n' + body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


@pytest.fixture
def box(tmp_path):
    """A box with Caddy's certificate in place, the script filled in, and fake scp/ssh."""
    store = tmp_path / 'caddy' / 'acme' / DOMAIN
    store.mkdir(parents=True)
    (store / (DOMAIN + '.crt')).write_text('CERT')
    (store / (DOMAIN + '.key')).write_text('KEY')
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    calls = tmp_path / 'calls.txt'
    # Which step fails, written in this file: "login" (the first ssh, the private-folder step),
    # "scp" (a copy), "rootstep" (the ssh that puts the files in place and restarts MediaMTX),
    # or "" (nothing fails).
    state = tmp_path / 'fail'
    state.write_text('')
    # ops #2118: the script asks the host for a private folder (ssh mktemp), copies the two files
    # into it (scp), runs one root step that reads its commands from stdin (ssh sh -s), and
    # cleans up (ssh rm -rf). The fake ssh answers mktemp with a plain path and writes the root
    # step's stdin on its call line, so a test can see systemctl restart.
    _fake(bindir / 'scp', textwrap.dedent('''\
        echo "scp $*" >> "%s"
        if [ "$(cat "%s")" = "scp" ]; then
            echo "Host key verification failed." >&2
            exit 255
        fi
        exit 0
        ''' % (calls, state)))
    _fake(bindir / 'ssh', textwrap.dedent('''\
        step=other
        case "$*" in
            *mktemp*) step=login ;;
            *"sh -s"*) step=rootstep ;;
        esac
        if [ "$step" = rootstep ]; then
            echo "ssh $* <<< $(cat | tr '\\n' ';')" >> "%s"
        else
            echo "ssh $*" >> "%s"
        fi
        if [ "$(cat "%s")" = "$step" ]; then
            echo "Host key verification failed." >&2
            exit 255
        fi
        [ "$step" = login ] && echo /tmp/tmp.Ab3dEf9Z
        exit 0
        ''' % (calls, calls, state)))
    kh = tmp_path / 'mtx_known_hosts'
    log = tmp_path / 'log' / 'mediamtx-cert-sync.log'

    def render(port='22', key=''):
        text = SCRIPT.read_text()
        for ph, val in (('MTX_DOMAIN_PLACEHOLDER', DOMAIN), ('MTX_HOST_PLACEHOLDER', HOST),
                        ('MTX_USER_PLACEHOLDER', 'ubuntu'), ('MTX_PORT_PLACEHOLDER', port),
                        ('MTX_KEYFILE_PLACEHOLDER', key)):
            text = text.replace(ph, val)
        text = text.replace('/var/lib/caddy/.local/share/caddy/certificates', str(tmp_path / 'caddy'))
        text = text.replace('/opt/tak-guarddog/mtx_known_hosts', str(kh))
        text = text.replace('/var/log/takguard', str(log.parent))
        out = tmp_path / 'sync.sh'
        out.write_text(text)
        return out

    def run(port='22', key=''):
        env = dict(os.environ, PATH='%s:%s' % (bindir, os.environ['PATH']))
        return subprocess.run(['bash', str(render(port, key))], capture_output=True, text=True,
                              env=env, timeout=60)

    def calls_made():
        return calls.read_text().splitlines() if calls.exists() else []

    def record_key(host=HOST, port='22'):
        name = host if port == '22' else '[%s]:%s' % (host, port)
        with open(kh, 'a') as f:
            f.write('%s %s\n' % (name, HOSTKEY))

    return type('Box', (), dict(run=staticmethod(run), calls=staticmethod(calls_made), kh=kh,
                                log=log, record_key=staticmethod(record_key), state=state,
                                tmp=tmp_path))


def _log_text(box):
    return box.log.read_text() if box.log.exists() else ''


# ── what the sync still does ────────────────────────────────────────────────

@needs_tools
def test_with_a_recorded_host_key_the_cert_is_sent_and_mediamtx_restarted(box):
    box.record_key()
    r = box.run()
    assert r.returncode == 0, r.stderr
    made = box.calls()
    # a private folder on the host, the two files into it, one root step, clean-up (ops #2118)
    assert [c.split()[0] for c in made] == ['ssh', 'scp', 'scp', 'ssh', 'ssh']
    assert 'mktemp' in made[0]
    assert 'stream.crt' in made[1] and 'stream.key' in made[2]
    assert 'systemctl restart mediamtx' in made[3]
    assert 'rm -rf' in made[4]
    assert 'sent to %s' % HOST in _log_text(box)


@needs_tools
def test_a_host_on_another_ssh_port_uses_its_bracketed_key(box):
    box.record_key(port='2222')
    r = box.run(port='2222')
    assert r.returncode == 0, r.stderr
    assert all('-P 2222' in c or '-p 2222' in c for c in box.calls())


@needs_tools
def test_no_certificate_yet_is_not_an_error(box, tmp_path):
    shutil.rmtree(tmp_path / 'caddy' / 'acme')
    r = box.run()
    assert r.returncode == 0 and box.calls() == []


# ── the proof tests: red on the script that trusts any host key ─────────────

@needs_tools
def test_ssh_checks_the_host_key_against_the_recorded_file_only(box):
    box.record_key()
    box.run()
    for c in box.calls():
        assert 'StrictHostKeyChecking=yes' in c, c
        assert 'accept-new' not in c and 'StrictHostKeyChecking=no' not in c, c
        assert 'UserKnownHostsFile=%s' % box.kh in c, c
        assert 'GlobalKnownHostsFile=/dev/null' in c, c


@needs_tools
def test_a_host_with_no_recorded_key_gets_nothing_and_the_log_says_what_to_do(box):
    r = box.run()                                   # no key file at all
    assert r.returncode != 0
    assert box.calls() == [], 'the certificate and key were offered to an unknown host'
    text = _log_text(box)
    assert 'FAILED' in text and HOST in text and 'Restart infra-TAK' in text
    assert 'no recorded host key' in r.stderr


@needs_tools
def test_a_key_recorded_for_another_host_does_not_count(box):
    box.record_key(host='10.0.0.77')
    r = box.run()
    assert r.returncode != 0 and box.calls() == []
    assert 'no recorded host key' in _log_text(box)


@needs_tools
def test_a_key_recorded_for_port_22_does_not_open_another_port(box):
    box.record_key(port='22')
    r = box.run(port='2222')
    assert r.returncode != 0 and box.calls() == []


@needs_tools
def test_a_refused_host_key_is_logged_and_fails_the_unit(box):
    box.record_key()
    box.state.write_text('login')                   # ssh says the host key does not match
    r = box.run()
    assert r.returncode != 0
    text = _log_text(box)
    assert 'FAILED' in text and 'cannot log in to' in text
    assert 'Host key verification failed' in text
    assert len(box.calls()) == 1, 'it went on after the first connection was refused'


@needs_tools
def test_a_failed_copy_is_logged_and_fails_the_unit(box):
    box.record_key()
    box.state.write_text('scp')
    r = box.run()
    assert r.returncode != 0
    text = _log_text(box)
    assert 'FAILED' in text and 'could not copy the certificate' in text
    assert 'Host key verification failed' in text
    made = box.calls()
    assert [c.split()[0] for c in made] == ['ssh', 'scp', 'ssh'], 'it went on after the first copy failed'
    assert 'rm -rf' in made[2], 'the private folder on the host was left behind'


@needs_tools
def test_a_failed_restart_is_logged_and_fails_the_unit(box):
    box.record_key()
    box.state.write_text('rootstep')
    r = box.run()
    assert r.returncode != 0
    text = _log_text(box)
    assert 'FAILED' in text and 'refused the certificate step' in text
    assert 'Host key verification failed' in text


def test_nothing_in_the_script_sends_errors_to_dev_null_or_accepts_new_keys():
    src = SCRIPT.read_text()
    code = '\n'.join(l for l in src.splitlines() if not l.lstrip().startswith('#'))
    assert 'accept-new' not in code and 'StrictHostKeyChecking=no' not in code
    for line in code.splitlines():
        if re.search(r'\b(scp|ssh)\b .*-- ', line):
            assert '2>/dev/null' not in line, line


def test_the_script_keeps_every_placeholder_the_broker_and_the_refresh_know():
    src = SCRIPT.read_text()
    assert sorted(set(re.findall(r'MTX_[A-Z]+_PLACEHOLDER', src))) == sorted([
        'MTX_DOMAIN_PLACEHOLDER', 'MTX_HOST_PLACEHOLDER', 'MTX_USER_PLACEHOLDER',
        'MTX_PORT_PLACEHOLDER', 'MTX_KEYFILE_PLACEHOLDER'])
    assert '/opt/tak-guarddog/mtx_known_hosts' in src


# ── the console records the key ─────────────────────────────────────────────

def _console_functions(**extra):
    tree = ast.parse(APP)
    want = {'_mtx_known_hosts_name', '_mediamtx_record_host_key'}
    parts = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in want:
            parts.append(ast.get_source_segment(APP, node))
        if (isinstance(node, ast.Assign) and any(getattr(t, 'id', '') == '_MTX_KNOWN_HOSTS'
                                                  for t in node.targets)):
            parts.append(ast.get_source_segment(APP, node))
    assert len(parts) == 3, 'the console has no host key recorder'
    ns = {'subprocess': subprocess}
    ns.update(extra)
    exec(compile('\n\n'.join(parts), 'app.py:mtx_hostkey', 'exec'), ns)
    return ns


class _Console:
    """The console's known_hosts, ssh-keyscan, and the privileged file it writes."""

    def __init__(self, known=None, scan=None, existing=None, write_error=None):
        self.known, self.scan, self.existing, self.write_error = known or [], scan or [], existing, write_error
        self.writes, self.commands, self.logs = [], [], []

    def run(self, cmd, **kw):
        self.commands.append(list(cmd))
        if cmd[0] == 'ssh-keygen':
            out = ''.join('# Host %s found: line 1\n%s\n' % (cmd[2], l) for l in self.known[:1]) + \
                ''.join(l + '\n' for l in self.known[1:])
            return subprocess.CompletedProcess(cmd, 0 if self.known else 1, out if self.known else '', '')
        if cmd[0] == 'ssh-keyscan':
            return subprocess.CompletedProcess(cmd, 0, '# %s:22 SSH-2.0\n' % cmd[-1]
                                               + ''.join(l + '\n' for l in self.scan), '')
        raise AssertionError(cmd)

    def read(self, path):
        if self.existing is None:
            raise FileNotFoundError(path)
        return self.existing

    def write(self, path, content, **kw):
        if self.write_error:
            raise RuntimeError(self.write_error)
        self.writes.append((path, content, kw))

    def fns(self):
        fake_sub = type('S', (), {'run': staticmethod(self.run)})
        return _console_functions(subprocess=fake_sub, _read_priv=self.read, _write_priv=self.write)


def test_the_console_records_the_key_it_saw_when_it_deployed():
    c = _Console(known=['10.0.0.9 ' + HOSTKEY])
    assert c.fns()['_mediamtx_record_host_key']('10.0.0.9', 22, c.logs.append) is True
    assert c.writes == [('/opt/tak-guarddog/mtx_known_hosts', '10.0.0.9 %s\n' % HOSTKEY, {'perm': 0o600})]
    assert not [x for x in c.commands if x[0] == 'ssh-keyscan'], 'asked the host when the console had its key'
    assert c.commands[0] == ['ssh-keygen', '-F', '10.0.0.9']


def test_a_port_other_than_22_is_looked_up_as_host_and_port():
    c = _Console(known=['[10.0.0.9]:2222 ' + HOSTKEY])
    assert c.fns()['_mediamtx_record_host_key']('10.0.0.9', 2222, c.logs.append) is True
    assert c.commands[0] == ['ssh-keygen', '-F', '[10.0.0.9]:2222']


def test_with_no_key_in_the_console_the_host_is_asked_once():
    c = _Console(known=[], scan=['10.0.0.9 ' + HOSTKEY])
    assert c.fns()['_mediamtx_record_host_key']('10.0.0.9', 22, c.logs.append) is True
    scan = [x for x in c.commands if x[0] == 'ssh-keyscan'][0]
    assert scan[-1] == '10.0.0.9' and '-p' in scan and '22' in scan
    assert c.writes[0][1] == '10.0.0.9 %s\n' % HOSTKEY


def test_nothing_is_written_when_the_file_already_holds_the_key():
    c = _Console(known=['10.0.0.9 ' + HOSTKEY], existing='10.0.0.9 %s\n' % HOSTKEY)
    assert c.fns()['_mediamtx_record_host_key']('10.0.0.9', 22, c.logs.append) is True
    assert c.writes == []


def test_a_changed_key_replaces_the_recorded_one_with_what_the_console_holds():
    c = _Console(known=['10.0.0.9 ' + HOSTKEY], existing='10.0.0.9 ssh-ed25519 OLDKEY\n')
    assert c.fns()['_mediamtx_record_host_key']('10.0.0.9', 22, c.logs.append) is True
    assert c.writes[0][1] == '10.0.0.9 %s\n' % HOSTKEY


def test_no_key_anywhere_writes_nothing_and_says_so():
    c = _Console(known=[], scan=[])
    assert c.fns()['_mediamtx_record_host_key']('10.0.0.9', 22, c.logs.append) is False
    assert c.writes == [] and any('not recorded' in m for m in c.logs)


def test_a_refused_write_never_raises():
    """An older root broker refuses the new file name until it is updated."""
    c = _Console(known=['10.0.0.9 ' + HOSTKEY], write_error='broker write denied')
    assert c.fns()['_mediamtx_record_host_key']('10.0.0.9', 22, c.logs.append) is False
    assert any('not recorded' in m for m in c.logs)


# ── where the console records it ────────────────────────────────────────────

def _function_source(name):
    for node in ast.parse(APP).body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
    raise AssertionError(name)


def test_the_deploy_records_the_key_before_it_installs_the_script():
    src = _function_source('_mediamtx_remote_cert_sync_install')
    assert src.index('_mediamtx_record_host_key(') < src.index("_gd_install_script('mediamtx-cert-sync.sh'")


def test_the_startup_refresh_records_the_key_of_a_host_deployed_before_this_change():
    src = _function_source('_gd_refresh_mtx_cert_sync')
    assert src.index('_mediamtx_record_host_key(') < src.index('_gd_install_script(')
    # a failure to record must never stop the console start
    pre = src[:src.index('_gd_install_script(')]
    assert 'try:' in pre and 'except Exception' in pre


def _refresh_ns(record):
    template = SCRIPT.read_text()
    installed = template
    for ph, val in (('MTX_DOMAIN_PLACEHOLDER', DOMAIN), ('MTX_HOST_PLACEHOLDER', HOST),
                    ('MTX_USER_PLACEHOLDER', 'ubuntu'), ('MTX_PORT_PLACEHOLDER', '2222'),
                    ('MTX_KEYFILE_PLACEHOLDER', '')):
        installed = installed.replace(ph, val)
    m = re.search(r'^_GD_BAKED_MTX_KEYS = .*?(?=^def _auto_update_guarddog)', APP, re.S | re.M)
    installs = []
    ns = {'re': re, '_read_priv': lambda p: installed, '_gd_template': lambda n: template,
          '_gd_install_script': lambda n, t, v: installs.append(n) or True,
          '_mediamtx_record_host_key': record}
    exec(compile(m.group(0), 'app.py:mtx', 'exec'), ns)
    return ns, installs


def test_the_refresh_records_the_baked_host_and_port():
    seen = []
    ns, installs = _refresh_ns(lambda host, port, plog=None: seen.append((host, port)) or True)
    assert ns['_gd_refresh_mtx_cert_sync']() is True
    assert seen == [(HOST, 2222)]
    assert installs == ['mediamtx-cert-sync.sh']


def test_the_old_script_is_kept_when_no_key_could_be_recorded():
    # The new script refuses an unknown host. Without a recorded key it would break a sync that
    # works today, so the script that is there stays until the next start records the key.
    ns, installs = _refresh_ns(lambda host, port, plog=None: False)
    assert ns['_gd_refresh_mtx_cert_sync']() is False
    assert installs == []


def test_the_old_script_is_kept_when_recording_the_key_raises():
    def boom(host, port, plog=None):
        raise OSError('broker refused')
    ns, installs = _refresh_ns(boom)
    assert ns['_gd_refresh_mtx_cert_sync']() is False
    assert installs == []


def test_the_key_scan_cannot_take_the_host_for_an_option():
    assert "'ed25519,ecdsa,rsa', '--', str(host)" in APP


def test_the_broker_lets_the_console_write_the_host_key_file_and_nothing_else_new():
    broker = (REPO / 'broker' / 'takwerx_broker.py').read_text(encoding='utf-8')
    m = re.search(r'_GD_STATE_FILES = frozenset\(\{(.*?)\}\)', broker, re.S)
    assert 'mtx_known_hosts' in m.group(1)
    assert 'mtx_known_hosts' in APP
