"""Node-RED scripts: file steps in the TAK Server folder (ops #2610).

`nodered/deploy.sh` and `scripts/bootstrap-nodered-flatfile.sh` can run as root. A file
step of theirs on a name in the TAK Server folder (the context snapshot, the Node-RED
certificate files, the user file) then goes through the broker's checked step
(`takwerx_broker.py tak-tree -- <command>`): a name that is a link is refused with a
message that names it, and nothing is changed.

These tests run the real shell code of both scripts in bash. A temp folder stands in for
the TAK Server folder, and a small wrapper file loads the real broker with that folder as
its tree and with "is root" answered yes. `id -u` is answered by a shell function, so the
root path of the scripts runs with no root rights.
"""
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEPLOY = (ROOT / 'nodered' / 'deploy.sh').read_text()
BOOT = (ROOT / 'scripts' / 'bootstrap-nodered-flatfile.sh').read_text()
BROKER = ROOT / 'broker' / 'takwerx_broker.py'
BASH = shutil.which('bash')

pytestmark = pytest.mark.skipif(not BASH or os.name != 'posix', reason='needs bash')

WRAPPER = '''\
import importlib.util, os, sys
open(%(mark)r, 'a').write(' '.join(sys.argv[1:]) + '\\n')
spec = importlib.util.spec_from_file_location('takwerx_broker', %(broker)r)
mod = importlib.util.module_from_spec(spec)
sys.modules['takwerx_broker'] = mod
spec.loader.exec_module(mod)
mod.TAK_TREE_ROOT = %(tree)r
os.geteuid = lambda: 0
sys.exit(mod.main(sys.argv[1:]))
'''

VALID_CTX = json.dumps({
    'arcgis_configs': [{'configName': 'one', 'url': 'https://example.invalid/layer/0'}],
    'tak_settings': {'serverUrl': 'https://example.invalid:8443'}})
OTHER_CTX = json.dumps({
    'arcgis_configs': [{'configName': 'not-ours', 'url': 'https://example.invalid/other/9'}],
    'tak_settings': {'serverUrl': 'https://other.example.invalid:8443'}})

UAF_XML = ('<?xml version="1.0" encoding="UTF-8"?>\n'
           '<UserAuthenticationFile xmlns="http://bbn.com/marti/xml/bindings">\n'
           '    <user identifier="admin" passwordHashed="true" role="ROLE_ADMIN"/>\n'
           '</UserAuthenticationFile>\n')


def _cut(text, start, end, optional=False):
    """The text from `start` up to and with `end` (the first one after `start`)."""
    i = text.find(start)
    if i < 0:
        assert optional, 'not in the script: %r' % start
        return ''
    j = text.find(end, i)
    assert j > i, 'no %r after %r' % (end, start)
    return text[i:j + len(end)]


def _func(text, name, optional=False):
    return _cut(text, name + '() {', '\n}\n', optional)


class Box:
    """A temp folder set: `tree` is the TAK Server folder, `out` is a folder outside it."""

    def __init__(self, tmp_path):
        self.top = pathlib.Path(os.path.realpath(str(tmp_path)))
        self.tree = self.top / 'tak'
        self.out = self.top / 'outside'
        self.bin = self.top / 'bin'
        self.mark = self.top / 'broker-calls.log'
        self.chown_log = self.top / 'chown.log'
        self.wrapper = self.top / 'broker_wrapper.py'
        for d in (self.tree, self.out, self.bin):
            d.mkdir()
        self.wrapper.write_text(WRAPPER % {'mark': str(self.mark), 'broker': str(BROKER),
                                           'tree': str(self.tree)})
        # `chown :1000` needs root for real: a stand-in records the call and gives $CHOWN_RC
        stub = self.bin / 'chown'
        stub.write_text('#!/bin/sh\necho "$@" >> "%s"\nexit "${CHOWN_RC:-0}"\n' % self.chown_log)
        stub.chmod(0o755)

    def run(self, script, uid=0, broker=None, chown_rc=0):
        env = dict(os.environ)
        env['PATH'] = '%s%s%s' % (self.bin, os.pathsep, env.get('PATH', ''))
        env['TAKWERX_BROKER'] = str(self.wrapper if broker is None else broker)
        env['CHOWN_RC'] = str(chown_rc)
        env['FAKE_UID'] = str(uid)
        head = ('set -euo pipefail\n'
                'id() { if [ "${1:-}" = "-u" ]; then echo "$FAKE_UID"; else command id "$@"; fi; }\n'
                'mktemp() { command mktemp "%s/tmpcopy.XXXXXX"; }\n' % self.top)
        return subprocess.run([BASH, '-c', head + script], env=env, cwd=str(self.top),
                              capture_output=True, text=True, timeout=120)

    def broker_calls(self):
        return self.mark.read_text() if self.mark.exists() else ''

    def temp_copies(self):
        return sorted(p.name for p in self.top.glob('tmpcopy.*'))


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def _mode(p):
    return stat.S_IMODE(os.stat(str(p)).st_mode)


# ── nodered/deploy.sh: the context snapshot ───────────────────────────────────

def _gate_script(box, live):
    """The real code of deploy.sh that saves and restores the context snapshot: the head
    block that defines `_priv`, the helper functions, and the first two branches of the
    safety gate. The third branch is replaced by one echo."""
    head = _cut(DEPLOY, '_TKX_BROKER="${TAKWERX_BROKER:-', '  _priv() { "$@"; }\nfi\n')
    gate = _cut(DEPLOY, 'if _ctx_is_valid "$NR_CTX_GLOBAL"; then', '\nelse\n')
    live_f = box.top / 'nr_ctx_global.json'
    live_f.write_text(live)
    return '\n'.join([
        'REPO_DIR=%s' % ROOT,
        head,
        'NR_WORK=%s' % box.top,                  # ops #3018: the scratch folder of the run
        'NR_CTX_GLOBAL=%s' % live_f,
        'NR_CTX_FLOW_CFG=%s' % (box.top / 'nr_ctx_flow_cfg.json'),
        _func(DEPLOY, '_ctx_lock'),
        'PERSISTENT_CTX_BACKUP=%s/nodered-ctx-backup.json' % box.tree,
        'PERSISTENT_CTX_READ="$PERSISTENT_CTX_BACKUP"',
        '_ctx_persist_done() { :; }',
        '_priv mkdir -p %s' % box.tree,
        _func(DEPLOY, '_ctx_persist_fetch', optional=True),
        _func(DEPLOY, '_ctx_persist_done', optional=True),
        _func(DEPLOY, '_ctx_is_valid'),
        _func(DEPLOY, '_ctx_summary'),
        gate + '  _ctx_persist_done\n  echo GATE-NO-CONFIG\nfi',
        'echo "READ=$PERSISTENT_CTX_READ"',
    ]) + '\n', live_f


def test_deploy_as_root_saves_the_snapshot(box):
    script, live_f = _gate_script(box, VALID_CTX)
    r = box.run(script)
    assert r.returncode == 0, r.stdout + r.stderr
    snap = box.tree / 'nodered-ctx-backup.json'
    assert snap.read_text() == VALID_CTX
    assert _mode(snap) == 0o600                  # ops #2548: it holds the Skydio token
    assert 'Persistent snapshot updated' in r.stdout
    assert 'tak-tree -- install -m 600' in box.broker_calls()


def test_deploy_as_root_does_not_save_the_snapshot_to_a_link(box):
    target = box.out / 'not-the-snapshot'
    target.write_text('keep me')
    snap = box.tree / 'nodered-ctx-backup.json'
    snap.symlink_to(target)
    script, live_f = _gate_script(box, VALID_CTX)
    r = box.run(script)
    assert r.returncode == 126, r.stdout + r.stderr
    assert 'DENIED' in r.stderr and str(snap) in r.stderr and 'symbolic link' in r.stderr
    assert 'Persistent snapshot updated' not in r.stdout
    assert target.read_text() == 'keep me'
    assert snap.is_symlink()


def test_deploy_as_root_saves_the_snapshot_where_there_is_no_tak_server(box):
    box.tree.rmdir()
    script, live_f = _gate_script(box, VALID_CTX)
    r = box.run(script)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (box.tree / 'nodered-ctx-backup.json').read_text() == VALID_CTX


def test_deploy_as_root_restores_from_the_snapshot(box):
    snap = box.tree / 'nodered-ctx-backup.json'
    snap.write_text(VALID_CTX)
    snap.chmod(0o600)
    script, live_f = _gate_script(box, '{}')
    r = box.run(script)
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'falling back to persistent snapshot' in r.stdout
    assert 'arcgis_configs' in r.stdout          # the "Snapshot keys" line reads the copy
    assert live_f.read_text() == VALID_CTX
    assert 'tak-tree -- cat %s' % snap in box.broker_calls()
    assert 'READ=%s\n' % snap in r.stdout        # the temp copy is not used any more
    assert box.temp_copies() == []               # ... and it is removed
    assert snap.read_text() == VALID_CTX and _mode(snap) == 0o600


def test_deploy_as_root_does_not_restore_from_a_link(box):
    target = box.out / 'other-context.json'
    target.write_text(OTHER_CTX)
    snap = box.tree / 'nodered-ctx-backup.json'
    snap.symlink_to(target)
    script, live_f = _gate_script(box, '{}')
    r = box.run(script)
    assert r.returncode == 0, r.stdout + r.stderr
    assert live_f.read_text() == '{}'            # the linked file did not become the context
    assert 'WARNING: persistent snapshot not read' in r.stdout
    assert str(snap) in r.stdout and 'symbolic link' in r.stdout
    assert 'falling back to persistent snapshot' not in r.stdout
    assert 'GATE-NO-CONFIG' in r.stdout          # the safety gate decides, as with no snapshot
    assert box.temp_copies() == []


def test_deploy_as_root_with_no_snapshot_goes_to_the_safety_gate(box):
    script, live_f = _gate_script(box, '{}')
    r = box.run(script)
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'GATE-NO-CONFIG' in r.stdout
    assert 'WARNING: persistent snapshot not read' not in r.stdout
    assert live_f.read_text() == '{}'
    assert box.temp_copies() == []


def test_deploy_as_root_with_a_snapshot_that_holds_no_config_goes_to_the_safety_gate(box):
    (box.tree / 'nodered-ctx-backup.json').write_text(json.dumps({'arcgis_configs': [], 'x': 'y' * 80}))
    script, live_f = _gate_script(box, '{}')
    r = box.run(script)
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'GATE-NO-CONFIG' in r.stdout
    assert live_f.read_text() == '{}'
    assert box.temp_copies() == []


def test_deploy_as_the_console_user_reads_and_writes_as_before(box):
    """Not root and no broker socket: the tools run as they are, the broker file is not run."""
    snap = box.tree / 'nodered-ctx-backup.json'
    snap.write_text(VALID_CTX)
    script, live_f = _gate_script(box, '{}')
    r = box.run(script, uid=1000)
    assert r.returncode == 0, r.stdout + r.stderr
    assert live_f.read_text() == VALID_CTX
    assert 'READ=%s\n' % snap in r.stdout
    script, live_f = _gate_script(box, OTHER_CTX)
    r = box.run(script, uid=1000)
    assert r.returncode == 0, r.stdout + r.stderr
    assert snap.read_text() == OTHER_CTX
    assert box.broker_calls() == ''
    assert box.temp_copies() == []


def test_deploy_as_root_with_no_broker_file_runs_as_before(box):
    snap = box.tree / 'nodered-ctx-backup.json'
    script, live_f = _gate_script(box, VALID_CTX)
    r = box.run(script, broker=box.top / 'no-such-file.py')
    assert r.returncode == 0, r.stdout + r.stderr
    assert snap.read_text() == VALID_CTX
    script, live_f = _gate_script(box, '{}')
    r = box.run(script, broker=box.top / 'no-such-file.py')
    assert r.returncode == 0, r.stdout + r.stderr
    assert live_f.read_text() == VALID_CTX
    assert box.broker_calls() == ''


def test_the_snapshot_file_stays_where_it_is_and_out_of_the_union():
    """The path is what a rollback and the next deploy look for; the stale snapshot is the
    last fallback only (it is read in the `elif` of the gate and nowhere else)."""
    assert 'PERSISTENT_CTX_BACKUP="/opt/tak/nodered-ctx-backup.json"' in DEPLOY
    code = '\n'.join(l for l in DEPLOY.splitlines() if not l.lstrip().startswith('#'))
    assert code.count('_ctx_persist_fetch') == 2          # the definition and the gate
    assert 'elif _ctx_persist_fetch && _ctx_is_valid "$PERSISTENT_CTX_READ"; then' in code
    assert '_ctx_is_valid "$PERSISTENT_CTX_BACKUP"' not in code
    assert '"$_TKX_REALCP" "$PERSISTENT_CTX_BACKUP"' not in code
    union = _cut(DEPLOY, "<< 'PYEOF'\nimport json, sys\nlive_f", '\nPYEOF\n', optional=True)
    assert 'PERSISTENT' not in union and 'nodered-ctx-backup' not in union


# ── nodered/deploy.sh: the certificate files ──────────────────────────────────

def _cert_script(path):
    return '\n'.join([
        '_TKX_BROKER="${TAKWERX_BROKER:-/nonexistent}"',
        _func(DEPLOY, '_nr_cert_readable'),
        '_nr_cert_readable %s' % path,
        'echo AFTER',
    ]) + '\n'


def _certs(box, where=None):
    d = (where or box.tree) / 'certs' / 'files'
    d.mkdir(parents=True)
    for n in ('nodered.pem', 'nodered.key'):
        (d / n).write_text('x')
        (d / n).chmod(0o600)
    return d


def test_deploy_as_root_sets_the_key_to_group_1000_and_640(box):
    d = _certs(box)
    r = box.run(_cert_script(d / 'nodered.key'))
    assert r.returncode == 0, r.stdout + r.stderr
    assert _mode(d / 'nodered.key') == 0o640
    assert 'Certs: group 1000, mode 640' in r.stdout
    assert ':1000' in box.chown_log.read_text()
    assert 'tak-tree -- chown :1000' in box.broker_calls()
    assert 'tak-tree -- chmod 640' in box.broker_calls()


def test_deploy_as_root_keeps_the_key_readable_when_the_group_cannot_be_set(box):
    d = _certs(box)
    r = box.run(_cert_script(d / 'nodered.key'), chown_rc=1)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _mode(d / 'nodered.key') == 0o644
    assert 'could not set group 1000' in r.stdout


def test_deploy_as_root_sets_a_certificate_to_644(box):
    d = _certs(box)
    r = box.run(_cert_script(d / 'nodered.pem'))
    assert r.returncode == 0, r.stdout + r.stderr
    assert _mode(d / 'nodered.pem') == 0o644
    assert 'tak-tree -- chmod 644' in box.broker_calls()


@pytest.mark.parametrize('name', ['nodered.key', 'nodered.pem'])
def test_deploy_as_root_refuses_a_certificate_name_that_is_a_link(box, name):
    d = _certs(box)
    target = box.out / 'not-a-cert'
    target.write_text('x')
    target.chmod(0o600)
    (d / name).unlink()
    (d / name).symlink_to(target)
    r = box.run(_cert_script(d / name))
    assert r.returncode == 126, r.stdout + r.stderr
    assert 'DENIED' in r.stderr and str(d / name) in r.stderr and 'symbolic link' in r.stderr
    assert 'AFTER' not in r.stdout               # the deploy stops there
    assert _mode(target) == 0o600
    assert not box.chown_log.exists()            # the owner step did not run on it


def test_deploy_as_root_refuses_a_certificate_folder_that_is_a_link(box):
    real = _certs(box, where=box.out)
    (box.tree / 'certs').symlink_to(box.out / 'certs')
    path = box.tree / 'certs' / 'files' / 'nodered.key'
    r = box.run(_cert_script(path))
    assert r.returncode == 126, r.stdout + r.stderr
    assert 'DENIED' in r.stderr and 'symbolic link' in r.stderr
    assert _mode(real / 'nodered.key') == 0o600
    assert not box.chown_log.exists()


def test_deploy_as_the_console_user_uses_the_path_tools_as_before(box):
    d = _certs(box)
    r = box.run(_cert_script(d / 'nodered.key'), uid=1000)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _mode(d / 'nodered.key') == 0o640
    assert box.chown_log.read_text().strip() == ':1000 %s' % (d / 'nodered.key')
    r = box.run(_cert_script(d / 'nodered.pem'), uid=1000)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _mode(d / 'nodered.pem') == 0o644
    assert box.broker_calls() == ''


# ── scripts/bootstrap-nodered-flatfile.sh ─────────────────────────────────────

def _boot_script(box, call):
    """The real script up to its command switch, with the temp folder as the TAK Server
    folder, then one function call."""
    i = BOOT.index('case "$CMD" in')
    body = BOOT[:i]
    assert body.count('TAK_DIR="/opt/tak"') == 1
    body = body.replace('TAK_DIR="/opt/tak"', 'TAK_DIR="%s"' % box.tree)
    return body + '\n' + call + '\necho AFTER\n'


def _uaf(box, text=UAF_XML, mode=0o640):
    f = box.tree / 'UserAuthenticationFile.xml'
    f.write_text(text)
    f.chmod(mode)
    return f


def _baks(box):
    return sorted(box.tree.glob('UserAuthenticationFile.xml.*.bak'))


def test_bootstrap_adds_the_user_and_keeps_the_file(box):
    f = _uaf(box)
    ino = f.stat().st_ino
    r = box.run(_boot_script(box, 'add_user_to_uaf'))
    assert r.returncode == 0, r.stdout + r.stderr
    new = f.read_text()
    assert 'identifier="nodered"' in new and 'DATASYNC-FEEDS' in new and 'identifier="admin"' in new
    assert f.stat().st_ino == ino and _mode(f) == 0o640      # same file, same mode
    baks = _baks(box)
    assert len(baks) == 1 and '.pre-nodered-' in baks[0].name
    assert baks[0].read_text() == UAF_XML
    assert box.temp_copies() == []
    calls = box.broker_calls()
    assert 'tak-tree -- cp %s' % f in calls and 'tak-tree -- cat %s' % f in calls
    assert 'tak-tree -- tee %s' % f in calls


def test_bootstrap_does_not_edit_a_user_file_that_is_a_link(box):
    target = box.out / 'other.xml'
    target.write_text(UAF_XML)
    f = box.tree / 'UserAuthenticationFile.xml'
    f.symlink_to(target)
    r = box.run(_boot_script(box, 'add_user_to_uaf'))
    assert r.returncode != 0, r.stdout + r.stderr
    assert 'DENIED' in r.stderr and str(f) in r.stderr and 'symbolic link' in r.stderr
    assert 'AFTER' not in r.stdout
    assert target.read_text() == UAF_XML
    assert _baks(box) == [] and box.temp_copies() == []


def test_bootstrap_writes_nothing_when_the_user_is_there_already(box):
    """The quick `grep` looks for double quotes; the parser finds the user in each form."""
    text = UAF_XML.replace('</UserAuthenticationFile>',
                           "    <user identifier='nodered' role='ROLE_USER'/>\n</UserAuthenticationFile>")
    f = _uaf(box, text)
    r = box.run(_boot_script(box, 'add_user_to_uaf'))
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'no change' in r.stdout and 'AFTER' in r.stdout
    assert f.read_text() == text
    assert 'tak-tree -- tee' not in box.broker_calls()
    assert box.temp_copies() == []


def test_bootstrap_removes_the_user_and_keeps_the_file(box):
    text = UAF_XML.replace('</UserAuthenticationFile>',
                           '    <user identifier="nodered" role="ROLE_USER"/>\n</UserAuthenticationFile>')
    f = _uaf(box, text, mode=0o600)
    ino = f.stat().st_ino
    r = box.run(_boot_script(box, 'remove_user_from_uaf'))
    assert r.returncode == 0, r.stdout + r.stderr
    new = f.read_text()
    assert 'nodered' not in new and 'identifier="admin"' in new
    assert f.stat().st_ino == ino and _mode(f) == 0o600
    baks = _baks(box)
    assert len(baks) == 1 and '.pre-remove-' in baks[0].name and baks[0].read_text() == text
    assert box.temp_copies() == []


def test_bootstrap_does_not_remove_from_a_user_file_that_is_a_link(box):
    text = UAF_XML.replace('</UserAuthenticationFile>',
                           '    <user identifier="nodered" role="ROLE_USER"/>\n</UserAuthenticationFile>')
    target = box.out / 'other.xml'
    target.write_text(text)
    (box.tree / 'UserAuthenticationFile.xml').symlink_to(target)
    r = box.run(_boot_script(box, 'remove_user_from_uaf'))
    assert r.returncode != 0, r.stdout + r.stderr
    assert 'DENIED' in r.stderr and 'symbolic link' in r.stderr
    assert target.read_text() == text
    assert _baks(box) == [] and box.temp_copies() == []


def test_bootstrap_sets_the_key_to_group_1000_and_640(box):
    d = _certs(box)
    r = box.run(_boot_script(box, 'fix_perms'))
    assert r.returncode == 0, r.stdout + r.stderr
    assert _mode(d / 'nodered.key') == 0o640 and _mode(d / 'nodered.pem') == 0o644
    assert ':1000' in box.chown_log.read_text()
    r = box.run(_boot_script(box, 'fix_perms'), chown_rc=1)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _mode(d / 'nodered.key') == 0o644
    assert 'could not set group 1000' in r.stderr


@pytest.mark.parametrize('name', ['nodered.key', 'nodered.pem'])
def test_bootstrap_refuses_a_certificate_name_that_is_a_link(box, name):
    d = _certs(box)
    target = box.out / 'not-a-cert'
    target.write_text('x')
    target.chmod(0o600)
    (d / name).unlink()
    (d / name).symlink_to(target)
    r = box.run(_boot_script(box, 'fix_perms'))
    assert r.returncode == 126, r.stdout + r.stderr
    assert 'DENIED' in r.stderr and str(d / name) in r.stderr and 'symbolic link' in r.stderr
    assert 'AFTER' not in r.stdout
    assert _mode(target) == 0o600


def test_bootstrap_refuses_a_certificate_folder_that_is_a_link(box):
    real = _certs(box, where=box.out)
    (box.tree / 'certs').symlink_to(box.out / 'certs')
    r = box.run(_boot_script(box, 'fix_perms'))
    assert r.returncode == 126, r.stdout + r.stderr
    assert 'DENIED' in r.stderr and 'symbolic link' in r.stderr
    assert _mode(real / 'nodered.key') == 0o600 and _mode(real / 'nodered.pem') == 0o600
    assert not box.chown_log.exists()


def test_bootstrap_stops_when_the_broker_file_is_missing(box):
    d = _certs(box)
    r = box.run(_boot_script(box, 'fix_perms'), broker=box.top / 'no-such-file.py')
    assert r.returncode != 0, r.stdout + r.stderr
    assert 'not found' in r.stderr and 'AFTER' not in r.stdout
    assert _mode(d / 'nodered.key') == 0o600 and _mode(d / 'nodered.pem') == 0o600


def test_bootstrap_finds_the_broker_file_of_its_own_checkout():
    line = [l for l in BOOT.splitlines() if l.startswith('_TKX_BROKER=')]
    assert len(line) == 1
    r = subprocess.run([BASH, '-c', 'unset TAKWERX_BROKER\n' + line[0].replace(
        '${BASH_SOURCE[0]}', str(ROOT / 'scripts' / 'bootstrap-nodered-flatfile.sh'))
        + '\necho "$_TKX_BROKER"'], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert os.path.realpath(r.stdout.strip()) == os.path.realpath(str(BROKER))


def test_no_plain_file_tool_on_the_tak_server_folder_is_left_in_the_bootstrap_script():
    code = '\n'.join(l for l in BOOT.splitlines() if not l.lstrip().startswith('#'))
    for l in code.splitlines():
        s = l.strip()
        for tool in ('cp ', 'chmod ', 'chown ', 'mv ', 'install ', 'tee '):
            assert not s.startswith(tool) and ('if ' + tool) not in s, l
    assert 'tree.write(uaf_path' in code and 'python3 -I - "$_uaf_tmp"' in code
    assert 'python3 - "$UAF"' not in code
