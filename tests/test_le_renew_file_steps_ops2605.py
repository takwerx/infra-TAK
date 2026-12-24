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
"""ops #2605: the file steps of the daily certificate renewal script.

The script (native TAK Server and TAK Server in Docker) puts the keystore files at their
names below /opt/tak with one step, `tak_file_step`, that does not resolve a name through
a symbolic link. A link at a keystore name, or at a folder of its path, stops the script
with an error in its log and nothing changes. A script that an older version installed is
changed once at start-up; a script of a shape we did not write is left alone.

The two script texts are cut out of app.py and run here against stub tools in a temporary
folder that stands in for /opt/tak.
"""

import os
import pathlib
import shlex
import stat as _stat
import subprocess
import textwrap

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
UID, GID = os.getuid(), os.getgid()
PASS_ENV = 'INFRATAK_STOREPASS'


def _ns(**extra):
    """The renewal file-step names of app.py, run in their own namespace."""
    src = APP[APP.index('_LE_RENEW_FILE_STEP_PY = r"""'):APP.index('def _le_renew_write(')]
    ns = {'os': os, 'subprocess': subprocess}
    ns.update(extra)
    exec(compile(src, 'app.py:le_renew_file_steps', 'exec'), ns)
    return ns


def _step_sh(root):
    return _ns()['_le_renew_file_step_sh'](root=str(root))


def _template(marker, root, **names):
    """A script text of app.py (an f-string), made with test values."""
    start = APP.index(marker) + len(marker) - len("f'''")
    end = APP.index("\n'''\n", start) + len("\n'''")
    ns = {'shlex': shlex, 'LE_RENEW_PASS_ENV': PASS_ENV, 'TAK_CONTAINER': 'takserver',
          'takserver_host': 'tak.example.com', 'cert_crt': f'{root}/caddy/c.crt',
          'cert_key': f'{root}/caddy/c.key', 'cert_pass': 'atakatak',
          '_le_renew_file_step_sh': lambda: _step_sh(root)}
    ns.update(names)
    return eval(APP[start:end], ns)


def _native_script(root):
    return _template("    renewal_script = f'''", root)


def _docker_script(root):
    files = '/opt/tak/certs/files'
    return _template("    renewal = f'''", root,
                     p12=f'{files}/takserver-le.p12', jks=f'{files}/takserver-le.jks')


# The scripts an older version installed (after the earlier start-up changes).
OLD_NATIVE = '''#!/bin/bash
# TAK Server Let's Encrypt Certificate Renewal (v0.9.44)
set -euo pipefail

TAK_DOMAIN=tak.example.com
CERT_CRT=/opt/tak/caddy/c.crt
CERT_KEY=/opt/tak/caddy/c.key
JKS="/opt/tak/certs/files/takserver-le.jks"
LOG_FILE="/var/log/takserver-cert-renewal.log"
export INFRATAK_STOREPASS=atakatak

log() { echo "[$(date -Is)] $*" | tee -a "$LOG_FILE"; }

if [ ! -f "$CERT_CRT" ] || [ ! -f "$CERT_KEY" ]; then
  log "ERROR: Caddy cert files not found for $TAK_DOMAIN"
  exit 1
fi

CADDY_FP=$(openssl x509 -in "$CERT_CRT" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)
TAK_FP=""
if [ -f "$JKS" ]; then
  TAK_FP=$(keytool -list -rfc -keystore "$JKS" -storepass:env INFRATAK_STOREPASS 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)
fi

if [ -n "$TAK_FP" ] && [ "$TAK_FP" = "$CADDY_FP" ]; then
  log "TAK keystore already matches Caddy's current cert. No action."
  exit 0
fi

log "TAK keystore differs from Caddy's current cert (Caddy renewed) — refreshing keystore..."
WORK=$(mktemp -d /tmp/le8446-renew-XXXXXX)
trap 'rm -rf "$WORK"' EXIT

openssl pkcs12 -export -in "$CERT_CRT" -inkey "$CERT_KEY" \\
  -out "$WORK/takserver-le.p12" -name "$TAK_DOMAIN" -password env:INFRATAK_STOREPASS

keytool -importkeystore -srcstorepass:env INFRATAK_STOREPASS -deststorepass:env INFRATAK_STOREPASS \\
  -destkeystore "$WORK/takserver-le.jks" -srckeystore "$WORK/takserver-le.p12" \\
  -srcstoretype pkcs12

rm -f /opt/tak/certs/files/takserver-le.jks
mv "$WORK/takserver-le.jks" /opt/tak/certs/files/
chown tak:tak /opt/tak/certs/files/takserver-le.jks

systemctl restart takserver
log "TAK keystore refreshed and TAK Server restarted."
'''

OLD_DOCKER = '''#!/bin/bash
set -euo pipefail
export INFRATAK_STOREPASS=atakatak
TAK_DOMAIN=tak.example.com
CERT_CRT=/opt/tak/caddy/c.crt
CERT_KEY=/opt/tak/caddy/c.key
P12=/opt/tak/certs/files/takserver-le.p12
JKS=/opt/tak/certs/files/takserver-le.jks
LOG=/var/log/takserver-cert-renewal.log
log(){ echo "[$(date -Is)] $*" | tee -a "$LOG"; }
[ -f "$CERT_CRT" ] && [ -f "$CERT_KEY" ] || { log "ERROR: Caddy cert files not found for $TAK_DOMAIN"; exit 1; }
CADDY_FP=$(openssl x509 -in "$CERT_CRT" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)
TAK_FP=$(docker exec -e INFRATAK_STOREPASS takserver keytool -list -rfc -keystore "$JKS" -storepass:env INFRATAK_STOREPASS 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 || true)
[ -n "$TAK_FP" ] && [ "$TAK_FP" = "$CADDY_FP" ] && { log "TAK keystore already current."; exit 0; }
log "Refreshing TAK keystore from Caddy's current cert..."
openssl pkcs12 -export -in "$CERT_CRT" -inkey "$CERT_KEY" -out "$P12" -name "$TAK_DOMAIN" -password env:INFRATAK_STOREPASS
TAK_UID=$(docker exec takserver id -u 2>/dev/null || echo 1000)
TAK_GID=$(docker exec takserver id -g 2>/dev/null || echo 0)
chown "$TAK_UID:$TAK_GID" "$P12" 2>/dev/null || true
chmod 0640 "$P12" 2>/dev/null || true
docker exec -e INFRATAK_STOREPASS takserver bash -c "cd /opt/tak/certs/files && rm -f takserver-le.jks.new && keytool -importkeystore -srcstorepass:env INFRATAK_STOREPASS -deststorepass:env INFRATAK_STOREPASS -destkeystore takserver-le.jks.new -srckeystore takserver-le.p12 -srcstoretype pkcs12 -noprompt && mv -f takserver-le.jks.new takserver-le.jks"
chown "$TAK_UID:$TAK_GID" "$JKS" 2>/dev/null || true
chmod 0640 "$JKS" 2>/dev/null || true
docker restart takserver
log "TAK keystore refreshed and container restarted."
'''

# The Docker script of a still older version, after the two earlier start-up changes: the
# keystore line has no `chmod` after it.
OLDER_DOCKER = OLD_DOCKER.replace('chmod 0640 "$JKS" 2>/dev/null || true\n', '')


STUBS = {
    'keytool': r'''
        prev=
        for a in "$@"; do
          [ "$prev" = "-destkeystore" ] && printf 'NEW-JKS' > "$a"
          prev="$a"
        done
        exit 0
    ''',
    'openssl': r'''
        case "$*" in
          *pkcs12*)
            prev=
            for a in "$@"; do
              [ "$prev" = "-out" ] && printf 'NEW-P12' > "$a"
              prev="$a"
            done ;;
          *-in*) echo "SHA256 Fingerprint=AA:BB" ;;
          *) cat >/dev/null; echo "SHA256 Fingerprint=CC:DD" ;;
        esac
        exit 0
    ''',
    # `docker exec [-e NAME] <container> cmd…` runs cmd here; the folder is the same one,
    # as with the bind mount of a real box.
    'docker': r'''
        if [ "$1" != exec ]; then printf 'docker %s\n' "$*" >> "@REC@"; exit 0; fi
        shift
        [ "$1" = "-e" ] && shift 2
        shift
        case "$1" in id) exec id "$2" ;; esac
        "$@"
        rc=$?
        if [ "$1" = bash ] && [ -n "${AFTER_CONTAINER_STEP:-}" ]; then bash -c "$AFTER_CONTAINER_STEP"; fi
        exit $rc
    ''',
    'date': 'echo 2026-12-23T08:00:00-08:00\n',
    'systemctl': 'printf \'systemctl %s\\n\' "$*" >> "@REC@"\n',
}


class Box:
    """A temporary folder that stands in for /opt/tak, with stub tools on PATH."""

    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.root = tmp_path / 'tak'
        self.files = self.root / 'certs' / 'files'
        self.files.mkdir(parents=True)
        (self.root / 'caddy').mkdir()
        (self.root / 'caddy' / 'c.crt').write_text('crt')
        (self.root / 'caddy' / 'c.key').write_text('key')
        self.jks = self.files / 'takserver-le.jks'
        self.p12 = self.files / 'takserver-le.p12'
        self.jks.write_text('OLD-JKS')
        self.p12.write_text('OLD-P12')
        self.other = tmp_path / 'other'            # a place outside the TAK Server folder
        self.other.mkdir()
        self.target = self.other / 'target'
        self.target.write_text('KEEP')
        os.chmod(self.target, 0o600)
        self.log = tmp_path / 'renewal.log'
        self.rec = tmp_path / 'rec'
        self.bin = tmp_path / 'bin'
        self.bin.mkdir()
        for name, body in STUBS.items():
            f = self.bin / name
            f.write_text('#!/bin/bash\n' + textwrap.dedent(body).replace('@REC@', str(self.rec)))
            f.chmod(0o755)

    def text(self, script):
        """A script text for this box: /opt/tak is the temporary folder, `tak` is this user."""
        return (script.replace('/var/log/takserver-cert-renewal.log', str(self.log))
                .replace('/opt/tak', str(self.root)).replace('tak:tak', f'{UID}:{GID}'))

    def run(self, script, **env_extra):
        f = self.tmp / 'renew.sh'
        f.write_text(self.text(script))
        env = {k: v for k, v in os.environ.items() if k != PASS_ENV}
        env['PATH'] = f'{self.bin}{os.pathsep}{env["PATH"]}'
        env.update(env_extra)
        return subprocess.run(['bash', str(f)], capture_output=True, text=True, env=env, timeout=120)

    def step(self, *args):
        text = _step_sh(self.root) + '\nlog() { echo "LOG: $*"; }\ntak_file_step "$@"\n'
        return subprocess.run(['bash', '-c', text, 'step'] + [str(a) for a in args],
                              capture_output=True, text=True, timeout=60)

    def recorded(self):
        return self.rec.read_text() if self.rec.exists() else ''

    def logged(self):
        return self.log.read_text() if self.log.exists() else ''

    def target_is_as_before(self):
        return (self.target.read_text() == 'KEEP'
                and _stat.S_IMODE(os.lstat(str(self.target)).st_mode) == 0o600)

    def names(self):
        return sorted(os.listdir(str(self.files)))


def _mode(path):
    return _stat.S_IMODE(os.lstat(str(path)).st_mode)


OWNER = f'{UID}:{GID}'


# ── the step ────────────────────────────────────────────────────────────────────────

def test_install_puts_the_file_at_its_name_with_the_mode(tmp_path):
    box = Box(tmp_path)
    src = tmp_path / 'new.jks'
    src.write_text('NEW-JKS')
    r = box.step('install', src, box.jks, OWNER, '0640')
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.jks.read_text() == 'NEW-JKS' and _mode(box.jks) == 0o640
    assert not os.path.islink(str(box.jks))
    assert box.names() == ['takserver-le.jks', 'takserver-le.p12']      # no work file is left


def test_install_makes_the_file_where_there_is_none(tmp_path):
    box = Box(tmp_path)
    box.p12.unlink()
    src = tmp_path / 'new.p12'
    src.write_text('NEW-P12')
    r = box.step('install', src, box.p12, OWNER, '0640')
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.p12.read_text() == 'NEW-P12' and _mode(box.p12) == 0o640


@pytest.mark.parametrize('step', ['install', 'own'])
def test_a_link_at_the_name_is_refused_and_nothing_changes(tmp_path, step):
    box = Box(tmp_path)
    box.jks.unlink()
    os.symlink(str(box.target), str(box.jks))
    src = tmp_path / 'new.jks'
    src.write_text('NEW-JKS')
    args = (src, box.jks, OWNER, '0640') if step == 'install' else (box.jks, OWNER, '0640')
    r = box.step(step, *args)
    assert r.returncode == 3
    assert f'LOG: ERROR: {box.jks} is a symbolic link; not changed' in r.stdout
    assert box.target_is_as_before()
    assert os.readlink(str(box.jks)) == str(box.target)
    assert box.names() == ['takserver-le.jks', 'takserver-le.p12']


@pytest.mark.parametrize('folder', ['certs', 'certs/files'])
@pytest.mark.parametrize('step', ['install', 'own'])
def test_a_link_at_a_folder_of_the_path_is_refused_and_nothing_changes(tmp_path, step, folder):
    box = Box(tmp_path)
    # The folder goes away and a link to a folder outside takes its name.
    away = box.other / ('certs' if folder == 'certs' else 'files')
    os.rename(str(box.root / folder), str(away))
    os.symlink(str(away), str(box.root / folder))
    outside = (away / 'files' / 'takserver-le.jks') if folder == 'certs' else (away / 'takserver-le.jks')
    os.chmod(str(outside), 0o600)
    src = tmp_path / 'new.jks'
    src.write_text('NEW-JKS')
    args = (src, box.jks, OWNER, '0640') if step == 'install' else (box.jks, OWNER, '0640')
    r = box.step(step, *args)
    assert r.returncode == 3
    assert f'LOG: ERROR: {box.root / folder} is a symbolic link; not changed' in r.stdout
    assert outside.read_text() == 'OLD-JKS' and _mode(outside) == 0o600
    assert sorted(os.listdir(str(outside.parent))) == ['takserver-le.jks', 'takserver-le.p12']


def test_own_sets_the_mode_of_a_plain_file_and_refuses_a_file_with_a_second_name(tmp_path):
    box = Box(tmp_path)
    os.chmod(str(box.jks), 0o644)
    r = box.step('own', box.jks, OWNER, '0640')
    assert r.returncode == 0 and _mode(box.jks) == 0o640, r.stdout + r.stderr
    # A file outside that got a second name here keeps its mode.
    box.p12.unlink()
    os.link(str(box.target), str(box.p12))
    r = box.step('own', box.p12, OWNER, '0640')
    assert r.returncode == 3 and 'has a second name; not changed' in r.stdout
    assert box.target_is_as_before()


def test_own_of_a_name_that_is_not_there_is_no_error(tmp_path):
    box = Box(tmp_path)
    box.jks.unlink()
    r = box.step('own', box.jks, OWNER, '0640')
    assert r.returncode == 0 and r.stdout == ''


def test_a_name_outside_the_folder_is_refused(tmp_path):
    box = Box(tmp_path)
    src = tmp_path / 'new.jks'
    src.write_text('NEW-JKS')
    for path in (box.target, f'{box.root}/certs/../../other/target', f'{box.root}//certs'):
        r = box.step('install', src, path, OWNER, '0640')
        assert r.returncode == 3 and 'not changed' in r.stdout, path
        r = box.step('own', path, OWNER, '0640')
        assert r.returncode == 3 and 'not changed' in r.stdout, path
    assert box.target_is_as_before()


def test_the_tak_server_folder_itself_can_be_a_link(tmp_path):
    # A TAK Server in Docker: /opt/tak on the host can be a link to the real folder.
    box = Box(tmp_path)
    real = tmp_path / 'real-tak'
    os.rename(str(box.root), str(real))
    os.symlink(str(real), str(box.root))
    src = tmp_path / 'new.p12'
    src.write_text('NEW-P12')
    r = box.step('install', src, box.p12, OWNER, '0640')
    assert r.returncode == 0, r.stdout + r.stderr
    assert (real / 'certs' / 'files' / 'takserver-le.p12').read_text() == 'NEW-P12'
    assert box.step('own', box.jks, OWNER, '0640').returncode == 0


def test_a_failed_install_leaves_the_file_in_use(tmp_path):
    box = Box(tmp_path)
    r = box.step('install', tmp_path / 'no-such-file', box.jks, OWNER, '0640')
    assert r.returncode == 1 and 'LOG: ERROR: ' in r.stdout
    assert box.jks.read_text() == 'OLD-JKS'
    assert box.names() == ['takserver-le.jks', 'takserver-le.p12']


def test_the_step_text_can_go_inside_single_quotes():
    ns = _ns()
    assert "'" not in ns['_LE_RENEW_FILE_STEP_PY']
    sh = ns['_le_renew_file_step_sh']()
    assert sh.startswith('tak_file_step() {\n') and sh.endswith('\n}')
    assert 'ROOT = "/opt/tak"\n' in sh and '@ROOT@' not in sh


# ── the two scripts the console writes ──────────────────────────────────────────────

def test_native_renewal_puts_the_new_keystore_in_place(tmp_path):
    box = Box(tmp_path)
    r = box.run(_native_script(box.root))
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.jks.read_text() == 'NEW-JKS' and _mode(box.jks) == 0o640
    assert box.recorded() == 'systemctl restart takserver\n'
    assert 'TAK keystore refreshed and TAK Server restarted.' in box.logged()
    assert box.names() == ['takserver-le.jks', 'takserver-le.p12']


def test_native_renewal_refuses_a_link_at_the_keystore_name(tmp_path):
    box = Box(tmp_path)
    box.jks.unlink()
    os.symlink(str(box.target), str(box.jks))
    r = box.run(_native_script(box.root))
    assert r.returncode != 0
    assert f'ERROR: {box.jks} is a symbolic link; not changed' in box.logged()
    assert box.target_is_as_before()
    assert os.readlink(str(box.jks)) == str(box.target)
    assert box.recorded() == ''                                         # no restart


def test_native_renewal_refuses_a_link_at_the_files_folder(tmp_path):
    box = Box(tmp_path)
    away = box.other / 'files'
    os.rename(str(box.files), str(away))
    os.symlink(str(away), str(box.files))
    r = box.run(_native_script(box.root))
    assert r.returncode != 0
    assert f'ERROR: {box.files} is a symbolic link; not changed' in box.logged()
    assert (away / 'takserver-le.jks').read_text() == 'OLD-JKS'
    assert box.recorded() == ''


def test_docker_renewal_puts_the_p12_and_the_keystore_in_place(tmp_path):
    box = Box(tmp_path)
    r = box.run(_docker_script(box.root))
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.p12.read_text() == 'NEW-P12' and _mode(box.p12) == 0o640
    assert box.jks.read_text() == 'NEW-JKS' and _mode(box.jks) == 0o640
    assert box.recorded() == 'docker restart takserver\n'
    assert 'TAK keystore refreshed and container restarted.' in box.logged()
    assert box.names() == ['takserver-le.jks', 'takserver-le.p12']


def test_docker_renewal_refuses_a_link_at_the_p12_name(tmp_path):
    box = Box(tmp_path)
    box.p12.unlink()
    os.symlink(str(box.target), str(box.p12))
    r = box.run(_docker_script(box.root))
    assert r.returncode != 0
    assert f'ERROR: {box.p12} is a symbolic link; not changed' in box.logged()
    assert box.target_is_as_before()
    assert os.readlink(str(box.p12)) == str(box.target)
    assert box.jks.read_text() == 'OLD-JKS'
    assert box.recorded() == ''                                         # no restart


def test_docker_renewal_refuses_a_link_at_the_keystore_name(tmp_path):
    box = Box(tmp_path)
    os.chmod(str(box.target), 0o600)
    # The link is there when the step in the container ends.
    after = f'rm -f {shlex.quote(str(box.jks))}; ln -s {shlex.quote(str(box.target))} {shlex.quote(str(box.jks))}'
    r = box.run(_docker_script(box.root), AFTER_CONTAINER_STEP=after)
    assert r.returncode != 0
    assert f'ERROR: {box.jks} is a symbolic link; not changed' in box.logged()
    assert box.target_is_as_before()
    assert box.recorded() == ''                                         # no restart


def test_both_script_texts_hold_the_step_and_no_plain_file_tool_on_a_keystore():
    for marker in ("    renewal_script = f'''", "    renewal = f'''"):
        start = APP.index(marker)
        text = APP[start:APP.index("\n'''\n", start)]
        assert text.count('{_le_renew_file_step_sh()}') == 1, marker
        for line in text.split('\n'):
            assert not line.startswith(('chown ', 'chmod ', 'rm ', 'mv ', 'cp ')), line
        assert '-out "$P12"' not in text and '-out "$JKS"' not in text


# ── a script that an older version installed ────────────────────────────────────────

OLD_SCRIPTS = {'native': OLD_NATIVE, 'docker': OLD_DOCKER, 'docker-older': OLDER_DOCKER}


@pytest.mark.parametrize('shape', sorted(OLD_SCRIPTS))
def test_an_installed_script_is_changed_once(shape):
    old = OLD_SCRIPTS[shape]
    change = _ns()['_le_renew_text_file_steps']
    new = change(old)
    assert new != old
    assert change(new) == new                                           # safe to repeat
    assert new.count('tak_file_step() {\n') == 1
    step = _ns()['_le_renew_file_step_sh']()
    rest = new.replace(step, '')
    for line in rest.split('\n'):
        assert not line.startswith(('chown ', 'chmod ', 'rm ', 'mv ', 'cp ')), line
    assert '-out "$P12"' not in rest
    # Each line of the old script that is not a file step is still there, in order.
    kept = [ln for ln in old.split('\n')
            if not ln.startswith(('chown ', 'chmod ', 'rm ', 'mv ', 'openssl pkcs12 -export -in "$CERT_CRT" -inkey "$CERT_KEY" -out "$P12"'))]
    it = iter(rest.split('\n'))
    assert all(any(ln == have for have in it) for ln in kept)
    assert new.index('log()') < new.index('tak_file_step() {') < new.index('tak_file_step install ')


@pytest.mark.parametrize('shape', sorted(OLD_SCRIPTS))
def test_a_changed_script_runs_and_uses_no_name_that_is_not_set(tmp_path, shape):
    box = Box(tmp_path)
    ns = _ns()
    real = ns['_le_renew_file_step_sh']
    ns['_le_renew_file_step_sh'] = lambda root=None: real(root=str(box.root))
    new = ns['_le_renew_text_file_steps'](OLD_SCRIPTS[shape])
    assert 'set -euo pipefail' in new
    r = box.run(new)
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'unbound variable' not in r.stderr
    assert box.jks.read_text() == 'NEW-JKS' and _mode(box.jks) == 0o640
    if shape != 'native':
        assert box.p12.read_text() == 'NEW-P12' and _mode(box.p12) == 0o640
    assert box.recorded() in ('systemctl restart takserver\n', 'docker restart takserver\n')
    assert box.names() == ['takserver-le.jks', 'takserver-le.p12']


@pytest.mark.parametrize('shape', sorted(OLD_SCRIPTS))
def test_a_changed_script_refuses_a_link(tmp_path, shape):
    box = Box(tmp_path)
    ns = _ns()
    real = ns['_le_renew_file_step_sh']
    ns['_le_renew_file_step_sh'] = lambda root=None: real(root=str(box.root))
    new = ns['_le_renew_text_file_steps'](OLD_SCRIPTS[shape])
    name = box.jks if shape == 'native' else box.p12
    name.unlink()
    os.symlink(str(box.target), str(name))
    r = box.run(new)
    assert r.returncode != 0
    assert f'ERROR: {name} is a symbolic link; not changed' in box.logged()
    assert box.target_is_as_before()
    assert box.recorded() == ''


UNKNOWN = [
    '',
    'not a script\n',
    '#!/bin/bash\necho nothing to do\n',
    # no log() line
    OLD_NATIVE.replace('log() { echo "[$(date -Is)] $*" | tee -a "$LOG_FILE"; }\n', ''),
    # one more file step on the keystore
    OLD_NATIVE.replace('systemctl restart takserver', 'chmod 644 /opt/tak/certs/files/takserver-le.jks\nsystemctl restart takserver'),
    # the 3 native lines in a different form
    OLD_NATIVE.replace('mv "$WORK/takserver-le.jks" /opt/tak/certs/files/', 'mv -f "$WORK/takserver-le.jks" "$JKS"'),
    # a Docker script that has its own trap
    OLD_DOCKER.replace('log "Refreshing', "trap 'echo end' EXIT\nlog \"Refreshing"),
    # a Docker script with a fixed owner
    OLD_DOCKER.replace('chown "$TAK_UID:$TAK_GID" "$P12"', 'chown 1000:1000 "$P12"'),
    # a Docker script that writes the p12 two times
    OLD_DOCKER.replace('TAK_UID=$(', 'openssl pkcs12 -export -in "$CERT_CRT" -inkey "$CERT_KEY" -out "$P12" -name x -password env:INFRATAK_STOREPASS\nTAK_UID=$(', 1),
]


@pytest.mark.parametrize('text', UNKNOWN, ids=[str(i) for i in range(len(UNKNOWN))])
def test_a_script_of_an_unknown_shape_is_left_alone(text):
    assert _ns()['_le_renew_text_file_steps'](text) == text


class Disk:
    """The files and calls of the start-up step."""

    def __init__(self, files):
        self.files = dict(files)
        self.writes = []
        self.cmds = []
        self.out = []

    def ns(self):
        disk = self

        class _Path:
            @staticmethod
            def exists(p):
                return p in disk.files

        class _Os:
            path = _Path

        class _Sub:
            @staticmethod
            def run(cmd, **kw):
                disk.cmds.append(cmd)

        def _write_priv(path, content, perm=None):
            disk.writes.append((path, content, perm))
            disk.files[path] = content

        def _le_renew_write(content):
            _write_priv(new_path, '', perm=0o700)
            _write_priv(new_path, content, perm=0o700)

        new_path = '/usr/local/sbin/takserver-renew-letsencrypt.sh'
        return _ns(os=_Os, subprocess=_Sub, LE_RENEW_SCRIPT=new_path,
                   LE_RENEW_SCRIPT_OLD='/opt/tak/renew-letsencrypt.sh',
                   _read_priv=lambda p: disk.files.get(p), _write_priv=_write_priv,
                   _le_renew_write=_le_renew_write, _sudo_wrap=lambda argv: ['sudo', '-n'] + argv,
                   print=lambda *a, **k: disk.out.append(' '.join(str(x) for x in a)))


NEW_PATH = '/usr/local/sbin/takserver-renew-letsencrypt.sh'
OLD_PATH = '/opt/tak/renew-letsencrypt.sh'


@pytest.mark.parametrize('shape', sorted(OLD_SCRIPTS))
def test_start_up_changes_an_installed_script_one_time(shape):
    disk = Disk({NEW_PATH: OLD_SCRIPTS[shape]})
    ns = disk.ns()
    ns['_startup_le_renewal_file_steps']()
    want = ns['_le_renew_text_file_steps'](OLD_SCRIPTS[shape])
    assert disk.files[NEW_PATH] == want != OLD_SCRIPTS[shape]
    assert [(p, perm) for p, _c, perm in disk.writes] == [(NEW_PATH, 0o700)] * 2    # the 0700 helper
    assert len(disk.out) == 1 and disk.out[0].startswith('Startup migration: LE renewal script now uses')
    # The next start: nothing to do, nothing written, nothing printed.
    disk.writes.clear()
    disk.out.clear()
    ns['_startup_le_renewal_file_steps']()
    assert disk.writes == [] and disk.out == [] and disk.files[NEW_PATH] == want


def test_start_up_changes_a_script_that_is_still_at_the_old_path():
    disk = Disk({OLD_PATH: OLD_NATIVE})
    ns = disk.ns()
    ns['_startup_le_renewal_file_steps']()
    assert 'tak_file_step install ' in disk.files[OLD_PATH]
    assert disk.cmds == [['sudo', '-n', 'chmod', '+x', OLD_PATH]]


@pytest.mark.parametrize('text', [t for t in UNKNOWN if t], ids=[str(i) for i, t in enumerate(UNKNOWN) if t])
def test_start_up_leaves_an_unknown_script_alone_and_says_so(text):
    disk = Disk({NEW_PATH: text})
    disk.ns()['_startup_le_renewal_file_steps']()
    assert disk.files[NEW_PATH] == text and disk.writes == []
    assert len(disk.out) == 1 and 'left as it is' in disk.out[0]


def test_start_up_does_nothing_on_a_box_with_no_renewal_script():
    disk = Disk({})
    disk.ns()['_startup_le_renewal_file_steps']()
    assert disk.files == {} and disk.writes == [] and disk.out == []


def test_start_up_does_not_keep_a_change_that_did_not_reach_the_file():
    disk = Disk({NEW_PATH: OLD_NATIVE})
    ns = disk.ns()
    ns['_read_priv'] = lambda p: OLD_NATIVE                             # the write did not land
    ns['_startup_le_renewal_file_steps']()
    assert len(disk.out) == 1 and 'did not verify' in disk.out[0]


def test_the_start_up_step_runs_after_the_earlier_script_changes():
    i_pass = APP.index('            _startup_le_renewal_pass_off_argv()      # ops #1530\n')
    i_step = APP.index('            _startup_le_renewal_file_steps()         # ops #2605\n')
    i_heal = APP.index('            _startup_heal_le_renewal_script()')
    assert i_heal < i_pass < i_step
    assert APP.count('            _startup_le_renewal_file_steps()         # ops #2605\n') == 1
