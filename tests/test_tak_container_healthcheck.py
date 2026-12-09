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
"""Container TAK 5.8: the hardened images' own HEALTHCHECKs can pass.

ARM64 container install, every day since its 5.8 upgrade:

    takserver      Up 2 hours (unhealthy)   TAK Server listener HTTPS state: 000 (waiting for 200)
    takserver-db   Up 2 hours (unhealthy)   ERROR: /usr/share/crypto-policies/back-ends/LEGACY/openssl.config is not readable.

ADMIN_CERT_NAME / ADMIN_CERT_PASS are never set, the image's OpenSSL 3 cannot read
makeCert's legacy RC2 .p12 anyway, and both integrity lists name files the UBI 10 base
does not ship. _tak_repair_container_healthchecks() fixes the health files on the
shared /opt/tak mount; these tests run its real bash snippets against a fake container.
"""

import ast
import os
import hashlib
import pathlib
import re
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

STOCK_HEALTH = '''#!/usr/bin/env bash

LOG_FILE=/opt/tak/health/takserver/health_check.log

takserver_https_response=$(curl https://localhost:8443/Marti/api/missions --cert-type P12 --cert /opt/tak/certs/files/"$ADMIN_CERT_NAME".p12:"$ADMIN_CERT_PASS" -Is -o /dev/null -w "%{http_code}" --head -k)

if [[ $takserver_https_response != 200 ]]; then
    exit 1
fi

/opt/tak/health/takserver/check_file_integrity.sh >> $LOG_FILE
exit $?

'''

SHIPPED = ['/opt/tak/certs/config.cfg',
           '/opt/tak/configure.sh',
           '/usr/share/crypto-policies/back-ends/LEGACY/java.config']
NOT_SHIPPED = ['/usr/share/crypto-policies/back-ends/LEGACY/openssl.config',
               '/usr/share/crypto-policies/back-ends/FIPS/openssl.config']
STOCK_LIST = ''.join(p + '\n' for p in
                     [SHIPPED[0], SHIPPED[1], NOT_SHIPPED[0], SHIPPED[2], NOT_SHIPPED[1]])


def _segment(pred):
    for n in TREE.body:
        if pred(n):
            return ast.get_source_segment(APP, n)
    raise AssertionError('renamed or removed')


def _func(name):
    return _segment(lambda n: isinstance(n, ast.FunctionDef) and n.name == name)


def _const(name):
    return _segment(lambda n: isinstance(n, ast.Assign) and len(n.targets) == 1
                    and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name)


class FakeDocker:
    """Each container is a directory standing in for its root filesystem; both share
    one /opt/tak (the bind mount). `docker exec` runs the real argv with absolute
    paths mapped into the container's directory."""

    def __init__(self, tmp, running=('takserver', 'takserver-db')):
        self.tak = tmp / 'opt-tak'
        self.roots = {c: tmp / c for c in ('takserver', 'takserver-db')}
        self.running = set(running)
        self.writes = []
        for root in self.roots.values():
            for p in SHIPPED:
                if p.startswith('/usr/'):
                    f = root / p.lstrip('/')
                    f.parent.mkdir(parents=True, exist_ok=True)
                    f.write_text('x')
        for p in SHIPPED:
            if p.startswith('/opt/tak/'):
                f = self.tak / p[len('/opt/tak/'):]
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text('x')

    def put(self, path, body):
        f = self.tak / path[len('/opt/tak/'):]
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(body)

    def get(self, path):
        return (self.tak / path[len('/opt/tak/'):]).read_text()

    def _to_host(self, name, a):
        if a.startswith('/opt/tak/'):
            return str(self.tak / a[len('/opt/tak/'):])
        if a.startswith('/usr/'):
            return str(self.roots[name] / a.lstrip('/'))
        return a

    def _from_host(self, name, text):
        return (text.replace(str(self.tak) + '/', '/opt/tak/')
                    .replace(str(self.roots[name]) + '/', '/'))

    def run(self, argv, **kw):
        if argv[:2] == ['docker', 'inspect']:
            out = 'true' if argv[-1] in self.running else 'false'
            return subprocess.CompletedProcess(argv, 0, out + '\n', '')
        assert argv[:2] == ['docker', 'exec'], argv
        name, rest = argv[2], argv[3:]
        if 'printf' in ' '.join(rest):
            self.writes.append(rest[-1])
        # Map only path ARGUMENTS, never a file body passed through to printf.
        mapped = [self._to_host(name, a) if a.startswith('/') and '\n' not in a else a for a in rest]
        if rest[:2] == ['sha256sum', '-c']:
            # The baseline NAMES container paths; point a copy of it at the host files.
            copy = pathlib.Path(mapped[2] + '.host')
            copy.write_text(''.join(
                re.sub(r'(\*)(/.+)$', lambda m: m.group(1) + self._to_host(name, m.group(2)), l) + '\n'
                for l in pathlib.Path(mapped[2]).read_text().splitlines()))
            mapped[2] = str(copy)
        r = subprocess.run(mapped, capture_output=True, text=True)
        return subprocess.CompletedProcess(argv, r.returncode,
                                           self._from_host(name, r.stdout), r.stderr)


def _load(fake):
    ns = {'os': os, 're': re, '_sudo_wrap': lambda cmd: list(cmd),
          'subprocess': type('sp', (), {'run': staticmethod(fake.run)})}
    for name in ('TAK_CONTAINER', 'TAK_DB_CONTAINER', '_TAK_HEALTH_DIRS', '_TAK_HEALTH_P12_ARGS',
                 '_TAK_HEALTH_PEM_ARGS', '_TAK_HEALTH_PEM_ARGS_ARGV', '_TAK_HEALTH_PASS_ESCAPE',
                 '_TAK_HEALTH_CERT_DEFAULTS'):
        try:
            exec(_const(name), ns)
        except AssertionError:
            # Only the two ops #1530 names may be missing (so these tests also run, and fail
            # on the leak itself, against the code before that fix).
            assert name in ('_TAK_HEALTH_PEM_ARGS_ARGV', '_TAK_HEALTH_PASS_ESCAPE'), name
    exec(_func('_tak_container_running'), ns)
    exec(_func('_tak_rebaseline_image_files'), ns)
    exec(_func('_tak_repair_container_healthchecks'), ns)
    return ns['_tak_repair_container_healthchecks']


@pytest.fixture
def stock(tmp_path):
    fake = FakeDocker(tmp_path)
    fake.put('/opt/tak/health/takserver/health_check.sh', STOCK_HEALTH)
    fake.put('/opt/tak/health/takserver/critical_file_list.txt', STOCK_LIST)
    fake.put('/opt/tak/health/takserver-db/critical_file_list.txt', STOCK_LIST)
    return fake


def test_health_check_uses_admin_pem_with_defaults(stock):
    logs = []
    assert _load(stock)(logs.append) is True
    body = stock.get('/opt/tak/health/takserver/health_check.sh')
    assert '.p12' not in body
    assert ('--cert /opt/tak/certs/files/"$ADMIN_CERT_NAME".pem '
            '--key /opt/tak/certs/files/"$ADMIN_CERT_NAME".key -K <(') in body
    assert '--pass' not in body  # ops #1530: the password is not on curl's command line
    # The defaults land BEFORE the curl that reads them.
    assert body.index('ADMIN_CERT_NAME=${ADMIN_CERT_NAME:-admin}') < body.index('takserver_https_response=')
    assert '. /opt/tak/certs/cert-metadata.sh' in body
    assert body.endswith('exit $?\n\n')  # the rest of the stock script is untouched
    assert subprocess.run(['bash', '-n'], input=body, text=True).returncode == 0


def test_cert_password_comes_from_cert_metadata(stock, tmp_path):
    _load(stock)(None)
    body = stock.get('/opt/tak/health/takserver/health_check.sh')
    defaults = body[body.index('ADMIN_CERT_NAME='):body.index('takserver_https_response=')]
    meta = tmp_path / 'cert-metadata.sh'
    meta.write_text('CAPASS=${CAPASS:-atakatak}\nPASS="s3cret"\nDIR=files\n')
    probe = defaults.replace('/opt/tak/certs/cert-metadata.sh', str(meta)) + \
        'echo "$ADMIN_CERT_NAME:$ADMIN_CERT_PASS"\n'
    env = {k: v for k, v in os.environ.items() if not k.startswith('ADMIN_CERT_')}
    out = subprocess.run(['bash', '-c', probe], capture_output=True, text=True, env=env).stdout
    assert out.strip() == 'admin:s3cret'
    # An empty ADMIN_CERT_NAME (what the container really has) still means admin.
    env['ADMIN_CERT_NAME'] = ''
    out = subprocess.run(['bash', '-c', probe], capture_output=True, text=True, env=env).stdout
    assert out.strip() == 'admin:s3cret'


# ops #1530: what the repair wrote before the fix (password in curl's argv), as it sits on
# boxes updated by v10.4.x.
OLD_REPAIRED_HEALTH = STOCK_HEALTH.replace(
    'takserver_https_response=$(curl https://localhost:8443/Marti/api/missions --cert-type P12 '
    '--cert /opt/tak/certs/files/"$ADMIN_CERT_NAME".p12:"$ADMIN_CERT_PASS"',
    '# infra-TAK: nothing sets ADMIN_CERT_NAME / ADMIN_CERT_PASS, so default them to the\n'
    '# admin cert the deploy creates and the cert password from cert-metadata.sh.\n'
    'ADMIN_CERT_NAME=${ADMIN_CERT_NAME:-admin}\n'
    'if [ -z "$ADMIN_CERT_PASS" ]; then\n'
    '    ADMIN_CERT_PASS=$(. /opt/tak/certs/cert-metadata.sh >/dev/null 2>&1; echo "$PASS")\n'
    'fi\n\n'
    'takserver_https_response=$(curl https://localhost:8443/Marti/api/missions '
    '--cert /opt/tak/certs/files/"$ADMIN_CERT_NAME".pem '
    '--key /opt/tak/certs/files/"$ADMIN_CERT_NAME".key --pass "$ADMIN_CERT_PASS"')

# Passwords an operator can set: spaces, both quotes, backslashes, $, &, backticks, |.
HARD_PASSWORDS = ['atakatak', 'a b"c\\d$e&f', "it's|`x`", '\\\\"&\\&', 'ends with \\']


def _run_curl_line(body, tmp_path, password):
    """Run the script's defaults and its curl line with a fake curl on PATH. Returns
    (curl's argv, the password curl takes from its -K config, per curl's quoting rules)."""
    start = body.index('ADMIN_CERT_NAME=${ADMIN_CERT_NAME:-admin}')
    end = body.index('\n', body.index('takserver_https_response='))
    fake = tmp_path / 'bin'
    fake.mkdir(exist_ok=True)
    (fake / 'curl').write_text(
        '#!/usr/bin/env bash\n'
        'printf "%s\\0" "$@" > "$OUT_ARGV"\n'
        'while [ $# -gt 0 ]; do [ "$1" = -K ] && cat "$2" > "$OUT_CFG"; shift; done\n'
        'printf 200\n')
    (fake / 'curl').chmod(0o755)
    argv_f, cfg_f = tmp_path / 'argv', tmp_path / 'cfg'
    for f in (argv_f, cfg_f):
        f.unlink(missing_ok=True)
    env ={'PATH': f'{fake}:{os.environ["PATH"]}', 'ADMIN_CERT_PASS': password,
           'OUT_ARGV': str(argv_f), 'OUT_CFG': str(cfg_f)}
    r = subprocess.run(['bash', '-c', body[start:end] + '\necho "$takserver_https_response"\n'],
                       capture_output=True, text=True, env=env)
    assert r.stdout.strip() == '200', r.stderr
    argv = argv_f.read_bytes().split(b'\0')
    if not cfg_f.exists():
        return argv, None
    m = re.fullmatch(r'pass = "((?:[^"\\]|\\.)*)"\n', cfg_f.read_text())
    assert m, cfg_f.read_text()
    return argv, re.sub(r'\\(.)', r'\1', m.group(1))   # curl: \\ -> \, \" -> "


@pytest.mark.parametrize('password', HARD_PASSWORDS)
def test_password_never_in_curl_argv_and_reaches_its_config(stock, tmp_path, password):
    _load(stock)(None)
    body = stock.get('/opt/tak/health/takserver/health_check.sh')
    argv, got = _run_curl_line(body, tmp_path, password)
    assert not any(password.encode() in a for a in argv)
    assert got == password


def test_old_repaired_box_gets_the_password_off_curls_argv(tmp_path):
    fake = FakeDocker(tmp_path)
    fake.put('/opt/tak/health/takserver/health_check.sh', OLD_REPAIRED_HEALTH)
    # proof: the old body hands curl the password on its command line
    argv, got = _run_curl_line(OLD_REPAIRED_HEALTH, tmp_path, 's3cret pw')
    assert b's3cret pw' in argv and got is None
    logs = []
    repair = _load(fake)
    assert repair(logs.append) is True
    body = fake.get('/opt/tak/health/takserver/health_check.sh')
    assert '--pass' not in body and '.p12' not in body
    assert body.count('ADMIN_CERT_NAME=${ADMIN_CERT_NAME:-admin}') == 1
    assert body.index('_infratak_hc_pass=') < body.index('takserver_https_response=')
    assert any("off curl's command line" in l for l in logs)
    assert subprocess.run(['bash', '-n'], input=body, text=True).returncode == 0
    for pw in HARD_PASSWORDS:
        argv, got = _run_curl_line(body, tmp_path, pw)
        assert not any(pw.encode() in a for a in argv) and got == pw
    fake.writes.clear()
    assert repair(None) is False and fake.writes == []   # second run: no-op


def test_integrity_list_skips_only_files_the_image_lacks(stock):
    _load(stock)(None)
    for c in ('takserver', 'takserver-db'):
        lines = stock.get(f'/opt/tak/health/{c}/critical_file_list.txt').splitlines()
        assert len(lines) == len(SHIPPED) + len(NOT_SHIPPED)
        live = [l for l in lines if not l.replace(' ', '').startswith('#')]
        assert live == SHIPPED  # every shipped file is still checked, in order
        for p in NOT_SHIPPED:
            assert f'# not in this image, skipped by infra-TAK: {p}' in lines


def test_second_run_is_a_no_op(stock):
    repair = _load(stock)
    assert repair(None) is True
    before = {p: stock.get(p) for p in ('/opt/tak/health/takserver/health_check.sh',
                                        '/opt/tak/health/takserver/critical_file_list.txt',
                                        '/opt/tak/health/takserver-db/critical_file_list.txt')}
    stock.writes.clear()
    assert repair(None) is False
    assert stock.writes == []
    assert before == {p: stock.get(p) for p in before}


def test_stopped_container_is_skipped(tmp_path):
    fake = FakeDocker(tmp_path, running=('takserver',))
    fake.put('/opt/tak/health/takserver-db/critical_file_list.txt', STOCK_LIST)
    logs = []
    _load(fake)(logs.append)
    assert fake.get('/opt/tak/health/takserver-db/critical_file_list.txt') == STOCK_LIST
    assert any('takserver-db not running' in l for l in logs)


def test_pre_hardened_bundle_without_health_dir_is_untouched(tmp_path):
    fake = FakeDocker(tmp_path)
    assert _load(fake)(None) is False
    assert fake.writes == []


def test_runs_after_deploy_upgrade_and_console_update():
    assert '_tak_repair_container_healthchecks(log_step)' in _func('_deploy_takserver_container')
    assert '_tak_repair_container_healthchecks(ulog)' in _func('run_takserver_upgrade_container')
    assert APP.count('_tak_repair_container_healthchecks(') >= 4  # def + 3 call sites


# ── ops #1676: the bundle's checksum baseline does not match the image we built ──────
#
# aws-arm, RHEL 10.3 image: `sha256sum: WARNING: 8 computed checksums did NOT match`
# (9 for the DB) - all /usr/share/crypto-policies files, because the local image build
# runs `dnf update`. Files under /opt/tak all matched.

def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _baseline(fake, name, hdir, entries):
    """Write a baseline in the integrity script's `sha256sum -b` format. entries:
    [(path, content_the_baseline_was_taken_from)]."""
    lines = ''.join(f'{_sha(c)} *{p}\n' for p, c in entries)
    fake.put(f'/opt/tak/health/{hdir}/critical_file_checksums.txt', lines)


@pytest.fixture
def stale(tmp_path):
    """A baseline taken from the bundle's image: configure.sh and config.cfg match,
    the image's crypto-policies java.config is newer than what the baseline saw."""
    fake = FakeDocker(tmp_path)
    fake.put('/opt/tak/health/takserver/health_check.sh', STOCK_HEALTH)
    for hdir in ('takserver', 'takserver-db'):
        fake.put(f'/opt/tak/health/{hdir}/critical_file_list.txt', STOCK_LIST)
        _baseline(fake, hdir, hdir, [(SHIPPED[0], 'x'), (SHIPPED[1], 'x'),
                                     (SHIPPED[2], 'older crypto-policies')])
    return fake


def _verify(fake, name, hdir):
    """Run the real `sha256sum -c` the image's integrity script runs."""
    r = fake.run(['docker', 'exec', name, 'sha256sum', '-c',
                  f'/opt/tak/health/{hdir}/critical_file_checksums.txt'])
    return r.returncode, r.stdout


def test_stale_image_hashes_fail_before_the_repair(stale):
    # The proof test's red half: this is what the image's own health check sees today.
    for c in ('takserver', 'takserver-db'):
        rc, out = _verify(stale, c, c)
        assert rc != 0
        assert f'{SHIPPED[2]}: FAILED' in out


def test_stale_image_hashes_are_re_measured(stale):
    logs = []
    assert _load(stale)(logs.append) is True
    for c in ('takserver', 'takserver-db'):
        rc, out = _verify(stale, c, c)
        assert rc == 0, out
        assert out.count(': OK') == len(SHIPPED)
    assert any('integrity baseline: 1 image file(s) re-measured' in l for l in logs)


def test_only_the_failing_lines_change(stale):
    before = stale.get('/opt/tak/health/takserver/critical_file_checksums.txt').splitlines()
    _load(stale)(None)
    after = stale.get('/opt/tak/health/takserver/critical_file_checksums.txt').splitlines()
    assert len(after) == len(before)
    assert after[:2] == before[:2]          # /opt/tak entries untouched
    assert after[2] != before[2]            # the crypto-policies line is re-measured
    assert after[2].endswith(' *' + SHIPPED[2]) and after[2].startswith(_sha('x'))


def test_opt_tak_mismatch_still_fails(stale):
    # A changed /opt/tak file is a real change: never re-baselined.
    stale.put('/opt/tak/configure.sh', 'edited by hand')
    _load(stale)(None)
    rc, out = _verify(stale, 'takserver', 'takserver')
    assert rc != 0
    assert '/opt/tak/configure.sh: FAILED' in out
    assert f'{SHIPPED[2]}: OK' in out       # the OS-layer line was still fixed
    assert _sha('x') in stale.get('/opt/tak/health/takserver/critical_file_checksums.txt')


def test_baseline_second_run_is_a_no_op(stale):
    repair = _load(stale)
    assert repair(None) is True
    stale.writes.clear()
    assert repair(None) is False
    assert stale.writes == []


def test_no_baseline_file_is_left_alone(stock):
    # The integrity script builds its own baseline from the real files when there is none.
    _load(stock)(None)
    for c in ('takserver', 'takserver-db'):
        assert not (stock.tak / 'health' / c / 'critical_file_checksums.txt').exists()


def test_rebaseline_is_wired_into_the_repair():
    body = _func('_tak_repair_container_healthchecks')
    assert '_tak_rebaseline_image_files(' in body
