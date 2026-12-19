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
"""ops #2118: mediamtx-cert-sync.sh when the SSH user of the remote MediaMTX host is not root.

The script copied the certificate into /etc/mediamtx/certs and ran `chown ... && systemctl
restart mediamtx` as the SSH user, with no sudo, and threw every error away. For a non-root user
(a cloud image's sudo user) the scp was refused, chown said "Operation not permitted", the host
kept the old certificate, and the service still ended ok.

Here the REAL script runs under bash against a fake remote host. The fake `ssh` and `scp` run the
host side on this machine, with shims for `id`, `sudo`, `mv`, `chown`, `chmod`, `systemctl` and
`restorecon` that enforce what root-only means: they refuse unless they run under `sudo` (or the
user is root). The certificate folder is a plain folder; only the shims make it root's.
"""
import os
import pathlib
import re
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
TEMPLATE = (REPO / 'scripts' / 'guarddog' / 'mediamtx-cert-sync.sh').read_text()
DOMAIN = 'stream.example.com'
VALS = {
    'MTX_DOMAIN_PLACEHOLDER': DOMAIN, 'MTX_HOST_PLACEHOLDER': '10.0.0.9',
    'MTX_USER_PLACEHOLDER': 'fiops', 'MTX_PORT_PLACEHOLDER': '22', 'MTX_KEYFILE_PLACEHOLDER': '',
}

pytestmark = pytest.mark.skipif(not (shutil.which('bash') and shutil.which('ssh-keygen')),
                                reason='needs bash and ssh-keygen')


def _shim(path, body):
    path.write_text('#!/bin/bash\n' + body)
    path.chmod(0o755)


class FakeHost:
    """A remote host reached through fake ssh and scp. `uid` is the SSH user's id, `sudo_ok`
    says whether passwordless sudo exists for that user."""

    def __init__(self, tmp, uid=1000, sudo_ok=True):
        self.tmp = tmp
        self.certs = tmp / 'host-etc-mediamtx-certs'
        self.certs.mkdir()
        (self.certs / 'stream.crt').write_text('OLD CUSTOM CERT\n')
        (self.certs / 'stream.key').write_text('OLD CUSTOM KEY\n')
        self.host_tmp = tmp / 'host-tmp'
        self.host_tmp.mkdir()
        self.log = tmp / 'host.log'
        self.store = tmp / 'store'
        d = self.store / 'acme-v02.api.letsencrypt.org-directory' / DOMAIN
        d.mkdir(parents=True)
        (d / f'{DOMAIN}.crt').write_text('NEW CADDY CERT\n')
        (d / f'{DOMAIN}.key').write_text('NEW CADDY KEY\n')
        self.bin = tmp / 'bin'
        self.bin.mkdir()
        log = self.log
        # What the host's shell sees as root: a command is allowed only when ROOT_NOW=1.
        _shim(self.bin / 'id', f'echo {uid}\n')
        _shim(self.bin / 'sudo',
              'echo "SUDO-USED $*" >> "%s"\n'
              'if [ "%s" != yes ]; then echo "sudo: a password is required" >&2; exit 1; fi\n'
              '[ "$1" = -n ] && shift\nROOT_NOW=1 exec "$@"\n' % (log, 'yes' if sudo_ok else 'no'))
        # mktemp -d on the host: always inside the host's own /tmp folder, so a leftover shows
        _shim(self.bin / 'mktemp', f'exec /usr/bin/mktemp -d "{self.host_tmp}/tmp.XXXXXXXX"\n')
        for tool in ('mv', 'chown', 'chmod', 'systemctl', 'restorecon'):
            real = shutil.which(tool) or '/bin/true'
            _shim(self.bin / tool,
                  f'echo "{tool} $*" >> "{log}"\n'
                  f'if [ "{uid}" != 0 ] && [ "$ROOT_NOW" != 1 ]; then '
                  f'echo "{tool}: Operation not permitted" >&2; exit 1; fi\n'
                  + ('exit 0\n' if tool in ('chown', 'systemctl', 'restorecon') else f'exec {real} "$@"\n'))
        # ssh: run the remote command here, as the host's shell. TMPDIR is the host's /tmp.
        _shim(self.bin / 'ssh',
              'while [ $# -gt 0 ]; do case "$1" in --) shift; break;; -p|-o|-i) shift 2;; *) shift;; esac; done\n'
              'shift\n'                                              # user@host
              f'echo "ssh $*" >> "{log}"\n'
              f'ROOT_NOW=0 TMPDIR="{self.host_tmp}" exec sh -c "$1"\n')
        # scp: a destination inside the certificate folder is root's; anywhere else is the user's.
        _shim(self.bin / 'scp',
              'while [ $# -gt 0 ]; do case "$1" in --) shift; break;; -P|-o|-i) shift 2;; *) shift;; esac; done\n'
              'SRC="$1"; DST="${2#*:}"\n'
              f'echo "scp $SRC $DST" >> "{log}"\n'
              f'case "$DST" in "{self.certs}"/*) '
              f'  if [ "{uid}" != 0 ]; then echo "scp: $DST: Permission denied" >&2; exit 1; fi;; esac\n'
              'cp "$SRC" "$DST"\n')
        text = TEMPLATE
        for k, v in VALS.items():
            text = text.replace(k, v)
        text = text.replace('STORE=/var/lib/caddy/.local/share/caddy/certificates', f'STORE={self.store}')
        text = text.replace('/etc/mediamtx/certs', str(self.certs))
        # ops #2206: the script only talks to a host whose key the console recorded, and writes
        # its failures to a log. Both live in the test folder here.
        self.known_hosts = tmp / 'mtx_known_hosts'
        self.known_hosts.write_text('10.0.0.9 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderKeyForTestsOnlyNotARealKeyAAAA\n')
        text = text.replace('/opt/tak-guarddog/mtx_known_hosts', str(self.known_hosts))
        text = text.replace('/var/log/takguard', str(tmp / 'log'))
        self.script = tmp / 'run.sh'
        self.script.write_text(text)

    def run(self):
        env = dict(os.environ, PATH=f'{self.bin}:/usr/bin:/bin')
        return subprocess.run(['bash', str(self.script)], env=env, capture_output=True, text=True, timeout=30)

    def cert(self):
        return (self.certs / 'stream.crt').read_text()

    def key(self):
        return (self.certs / 'stream.key').read_text()

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def leftovers(self):
        return list(self.host_tmp.iterdir())


def test_a_non_root_ssh_user_with_sudo_gets_the_new_certificate(tmp_path):
    """The proof test: red on the base script (host keeps the old certificate), green with the fix."""
    h = FakeHost(tmp_path, uid=1000, sudo_ok=True)
    r = h.run()
    assert r.returncode == 0, r.stderr
    assert h.cert() == 'NEW CADDY CERT\n' and h.key() == 'NEW CADDY KEY\n'
    calls = '\n'.join(h.calls())
    assert 'SUDO-USED' in calls
    assert 'chown root:takwerx' in calls and 'chmod 640' in calls
    assert calls.index('chmod 640') < calls.index('systemctl restart mediamtx'), 'restart after the files and modes'
    assert 'sent to 10.0.0.9' in r.stdout
    assert h.leftovers() == [], 'the private folder with the key in it is gone'


def test_a_non_root_ssh_user_without_sudo_fails_loudly_and_changes_nothing(tmp_path):
    """No sudo: the service must end failed (exit 1) with the reason printed, the host keeps what it
    had, and no copy of the key stays in the user's folder."""
    h = FakeHost(tmp_path, uid=1000, sudo_ok=False)
    r = h.run()
    assert r.returncode == 1
    assert 'passwordless sudo' in r.stderr and '10.0.0.9' in r.stderr
    assert h.cert() == 'OLD CUSTOM CERT\n' and h.key() == 'OLD CUSTOM KEY\n'
    assert 'systemctl restart mediamtx' not in '\n'.join(h.calls())
    assert h.leftovers() == []


def test_a_root_ssh_user_still_works(tmp_path):
    h = FakeHost(tmp_path, uid=0, sudo_ok=False)           # root needs no sudo
    r = h.run()
    assert r.returncode == 0, r.stderr
    assert h.cert() == 'NEW CADDY CERT\n' and h.key() == 'NEW CADDY KEY\n'
    assert 'SUDO-USED' not in '\n'.join(h.calls())
    assert h.leftovers() == []


def test_a_failed_copy_to_the_host_is_reported_and_leaves_the_host_alone(tmp_path):
    h = FakeHost(tmp_path, uid=1000, sudo_ok=True)
    (h.bin / 'scp').write_text('#!/bin/bash\necho "scp: connection lost" >&2\nexit 1\n')
    r = h.run()
    assert r.returncode == 1 and 'could not copy the certificate' in r.stderr
    assert h.cert() == 'OLD CUSTOM CERT\n'
    assert h.leftovers() == []


def test_an_unreachable_host_is_reported(tmp_path):
    h = FakeHost(tmp_path)
    (h.bin / 'ssh').write_text('#!/bin/bash\necho "ssh: connect to host 10.0.0.9 port 22: Connection timed out" >&2\nexit 255\n')
    r = h.run()
    assert r.returncode == 1 and 'cannot log in to fiops@10.0.0.9' in r.stderr


def test_a_folder_name_from_the_host_that_is_not_a_plain_path_is_refused(tmp_path):
    """The host answers mktemp: that text is used in later commands, so only a plain path passes."""
    h = FakeHost(tmp_path)
    (h.bin / 'ssh').write_text("#!/bin/bash\necho \"/tmp/x'; touch /tmp/pwned; '\"\n")
    r = h.run()
    assert r.returncode == 1 and 'unexpected folder name' in r.stderr
    assert not pathlib.Path('/tmp/pwned').exists()


def test_the_script_sends_nothing_without_a_caddy_pair(tmp_path):
    h = FakeHost(tmp_path)
    shutil.rmtree(h.store)
    h.store.mkdir()
    r = h.run()
    assert r.returncode == 0 and h.calls() == []


def test_no_error_is_thrown_away_any_more():
    """The base script ended every ssh and scp with 2>/dev/null; that hid the cause for a month."""
    code = '\n'.join(ln for ln in TEMPLATE.splitlines() if not ln.lstrip().startswith('#'))
    assert re.search(r'scp[^\n]*2>/dev/null', code) is None
    assert re.search(r'ssh[^\n]*2>/dev/null', re.sub(r'rm -rf[^\n]*', '', code)) is None
