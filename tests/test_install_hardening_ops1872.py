# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
"""ops #1872: the last gaps in the install steps. Each test fails on dev 88620f28 and passes with the fix.

1. Every pip install the console runs on its own is hash-locked (requirements.txt, or the MediaMTX editor's own lock).
2. Every package-signing key we trust is checked against a fingerprint, and every RPM given by URL is installed
   with its vendor key imported and localpkg_gpgcheck on.
3. No fixed /tmp name for the apt log or the Authentik lock.
4. The Node-RED private key and the Fed Hub p12 are not world-readable.
"""
import ast
import os
import pathlib
import re
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
BROKER = (ROOT / 'broker' / 'takwerx_broker.py').read_text(encoding='utf-8')
GPG = shutil.which('gpg')


def _code(text):
    return '\n'.join(l for l in text.splitlines() if not l.lstrip().startswith('#'))


def _ns(names=(), funcs=()):
    ns = {'os': os, 're': re, 'subprocess': subprocess, 'tempfile': __import__('tempfile'),
          'BASE_DIR': str(ROOT)}
    for n in TREE.body:
        if isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', '') in names:
            exec(compile(ast.Module([n], []), 'app.py', 'exec'), ns)
        elif isinstance(n, ast.FunctionDef) and n.name in funcs:
            exec(compile(ast.Module([n], []), 'app.py', 'exec'), ns)
    return ns


# ───────────────────────── 1. pip ─────────────────────────

def test_no_bare_pip_install_of_gunicorn_pyyaml_or_pystun3():
    code = _code(APP)
    for pkg in ('gunicorn', 'pyyaml', 'pystun3'):
        assert not re.search(r"'install'[^\n]*'%s'\]" % pkg, code), pkg
        assert not re.search(r"pip install (--quiet )?%s\b" % pkg, code), pkg


def test_every_pip_install_in_app_py_is_hash_locked():
    """Every `'pip' ... 'install'` call carries --require-hashes, goes through _locked_pip_install, or is the
    one named exception (ops #202's newest-certifi safety net, and the console venv rebuild from requirements.txt)."""
    bad = []
    lines = APP.splitlines()
    for i, l in enumerate(lines):
        if l.lstrip().startswith('#'):
            continue
        if re.search(r"'install'", l) and re.search(r"pip", ' '.join(lines[max(0, i - 2):i + 2])):
            window = ' '.join(lines[max(0, i - 3):i + 5])
            if '--require-hashes' in window or '_locked_pip_install' in window:
                continue
            if 'certifi' in window or "'-U'" in window:
                continue                           # ops #202 net, named in the code
            if "'-r', req" in window or 'apt-get' in window:
                continue                           # Update Now installs the release's own hashed requirements.txt
            bad.append((i + 1, l.strip()[:90]))
    assert not bad, bad


def test_editor_installs_all_use_the_hash_locked_file():
    lock = (ROOT / 'requirements-mediamtx-editor.txt').read_text()
    assert lock.count('--hash=sha256:') > 20
    blocks = re.findall(r'^([A-Za-z0-9_.\-]+)==', lock, re.M)
    for top in ('flask', 'werkzeug', 'jinja2', 'urllib3', 'idna', 'certifi', 'requests', 'psutil', 'ruamel-yaml'):
        assert top in [b.lower() for b in blocks], top
    for fn in ('_mediamtx_editor_install_pylib', '_mediamtx_editor_install_py_deps', '_mediamtx_editor_remote_py_deps'):
        body = ast.get_source_segment(APP, next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == fn))
        assert '--require-hashes' in body and '_MEDIAMTX_EDITOR_LOCK' in body, fn
        assert '_MEDIAMTX_EDITOR_PY_PKGS' not in _code(body), fn


def test_editor_lock_matches_the_pins_in_app_py():
    ns = _ns(('_MEDIAMTX_EDITOR_PY_PKGS', '_MEDIAMTX_EDITOR_CERTIFI'))
    lock = (ROOT / 'requirements-mediamtx-editor.txt').read_text()
    for pin in list(ns['_MEDIAMTX_EDITOR_PY_PKGS']) + [ns['_MEDIAMTX_EDITOR_CERTIFI']]:
        name, ver = pin.split('==')
        assert re.search(r'^%s==%s\b' % (re.escape(name.lower().replace('.', '-')), re.escape(ver)), lock, re.I | re.M), \
            f'{pin} is not in requirements-mediamtx-editor.txt: run tools/relock-mediamtx-editor-requirements.sh'


def test_locked_stanza_cut_has_hashes_for_each_fallback_package():
    ns = _ns(('_LOCKED_FALLBACK_PKGS',), ('_locked_requirement_text',))
    for key, names in ns['_LOCKED_FALLBACK_PKGS'].items():
        text = ns['_locked_requirement_text'](names)
        assert text, key
        for n in names:
            assert re.search(r'^%s==' % re.escape(n), text, re.M | re.I), (key, n)
        assert text.count('--hash=sha256:') >= len(names)
    assert ns['_locked_requirement_text'](('not-a-pinned-package',)) is None


def test_a_package_without_a_hash_is_refused(tmp_path):
    ns = _ns((), ('_locked_requirement_text',))
    f = tmp_path / 'r.txt'
    f.write_text('pyyaml==6.0.3\n')
    assert ns['_locked_requirement_text'](('pyyaml',), str(f)) is None


# ───────────────────────── 2. keys ─────────────────────────

KEY_CONSTS = ('PGDG_APT_KEY_FPR', 'CADDY_APT_KEY_FPR', 'MONGODB_70_KEY_FPR', 'MONGODB_44_KEY_FPR',
              'EPEL9_RPM_KEY_FPR', 'PGDG_RPM_KEY_FPR', 'PGDG_RPM_AARCH64_KEY_FPR')


def test_one_fingerprint_constant_per_key_and_each_is_40_hex():
    ns = _ns(KEY_CONSTS)
    for c in KEY_CONSTS:
        assert all(re.fullmatch(r'[0-9A-F]{40}', f) for f in ns[c].split()), c    # a value may list several
    assert len({ns[c] for c in KEY_CONSTS}) == len(KEY_CONSTS)


def test_every_key_download_is_fingerprint_checked():
    """No `| gpg --dearmor`, no bare key fetch to a keyring: every one goes through a checked helper."""
    code = _code(APP)
    assert not re.search(r'curl[^\n]*\|\s*gpg[^\n]*--dearmor', code)
    assert 'mongodb-server-${MONGO_VER}.gpg; \'' not in code
    # the Caddy sink no longer dearmors straight from the download
    assert "'gpg --batch --yes --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg 2>&1'" not in code
    assert "sudo curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 15 --max-time 60 {_PGDG_KEY_URL}" not in code
    for needle in ("_vendor_apt_key_sh(_PGDG_KEY_URL", "_caddy_key_check_prelude()", "MONGODB_70_KEY_FPR", "MONGODB_44_KEY_FPR",
                   "_key_primary_fprs(key)"):
        assert needle in code, needle


def test_every_rpm_by_url_goes_through_the_checked_install():
    code = _code(APP)
    for m in re.finditer(r'[\'"]\s*(?:sudo )?(?:\$S )?dnf[^\n]*install[^\n]*(epel-release-latest|pgdg-redhat-repo-latest)', code):
        line = m.group(0)
        # allowed: the helpers themselves, operator advice printed on failure (log_step / log.append text)
        assert 'localpkg_gpgcheck=1' in line or 'log_step(' in code[max(0, m.start() - 80):m.start()] \
            or 'sudo dnf -y install https://dl.fedoraproject.org' in line, line[:120]
    assert 'dnf install -y https://dl.fedoraproject.org' not in re.sub(r'log_step\([^\n]*', '', code)
    assert 'dnf install -y https://download.postgresql.org' not in code


def _key_text(tmp_path):
    """A real, throwaway ed25519 key made with gpg: no network."""
    import tempfile
    home = pathlib.Path(tempfile.mkdtemp(prefix='gh', dir='/tmp'))   # short path: gpg-agent socket limit
    subprocess.run([GPG, '--batch', '--homedir', str(home), '--pinentry-mode', 'loopback', '--passphrase', '', '--quick-gen-key',
                    'Test Key <t@example.com>', 'ed25519', 'sign', 'never'], check=True, capture_output=True)
    asc = subprocess.run([GPG, '--batch', '--homedir', str(home), '--armor', '--export'],
                         check=True, capture_output=True).stdout
    fpr = subprocess.run([GPG, '--batch', '--homedir', str(home), '--with-colons', '--list-keys'],
                         check=True, capture_output=True, text=True).stdout
    fpr = next(l.split(':')[9] for l in fpr.splitlines() if l.startswith('fpr'))
    return asc, fpr


@pytest.mark.skipif(not GPG, reason='gpg needed')
def test_helper_installs_a_matching_key_and_keeps_the_old_one_when_the_fingerprint_differs(tmp_path):
    ns = _ns(('_SH_PRIMARY_FPRS', 'KEY_CHANGED_ADVICE'), ('_vendor_key_verify_sh', '_vendor_apt_key_sh'))
    asc, fpr = _key_text(tmp_path)
    src = tmp_path / 'k.asc'
    src.write_bytes(asc)
    dest = tmp_path / 'out.asc'
    for want, ok in ((fpr, True), ('0' * 40, False)):
        dest.write_text('OLD')
        sh = ns['_vendor_apt_key_sh'](f'file://{src}', str(dest), want, 'Test').replace('/usr/bin/gpg', GPG)
        r = subprocess.run(['bash', '-c', sh], capture_output=True, text=True, timeout=60)
        if ok:
            assert r.returncode == 0 and dest.read_bytes() == asc
        else:
            assert r.returncode != 0 and dest.read_text() == 'OLD'
            assert 'signing key changed' in r.stderr and 'Update Now' in r.stderr and 'github.com/takwerx/infra-TAK' in r.stderr


@pytest.mark.skipif(not GPG, reason='gpg needed')
def test_a_key_file_with_a_second_primary_key_is_refused(tmp_path):
    ns = _ns(('_SH_PRIMARY_FPRS', 'KEY_CHANGED_ADVICE'), ('_vendor_key_verify_sh', '_vendor_apt_key_sh'))
    a, fpr = _key_text(tmp_path / 'x') if (tmp_path / 'x').mkdir() is None else (None, None)
    b, _ = _key_text(tmp_path / 'y') if (tmp_path / 'y').mkdir() is None else (None, None)
    src = tmp_path / 'two.asc'
    src.write_bytes(a + b)                      # trusted keyring would trust BOTH
    dest = tmp_path / 'out.asc'
    sh = ns['_vendor_apt_key_sh'](f'file://{src}', str(dest), fpr, 'Test').replace('/usr/bin/gpg', GPG)
    r = subprocess.run(['bash', '-c', sh], capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and not dest.exists()


@pytest.mark.skipif(not GPG, reason='gpg needed')
def test_key_primary_fprs_python_matches(tmp_path):
    ns = _ns((), ('_key_primary_fprs',))
    ns['tempfile'] = __import__('tempfile')
    asc, fpr = _key_text(tmp_path)
    assert ns['_key_primary_fprs'](asc) == [fpr.upper()]
    assert ns['_key_primary_fprs'](b'garbage') is None or ns['_key_primary_fprs'](b'garbage') == []


@pytest.mark.skipif(not GPG, reason='gpg needed')
def test_caddy_sink_refuses_a_wrong_key_and_is_not_retried(tmp_path):
    ns = _ns(('CADDY_APT_KEY_FPR', '_SH_PRIMARY_FPRS', 'CADDY_FETCH_TRIES', 'CADDY_FETCH_DELAY', 'CADDY_APT_KEYRING', 'KEY_CHANGED_ADVICE'),
             ('_caddy_key_check_prelude', '_caddy_fetch_shell'))
    asc, fpr = _key_text(tmp_path)
    src = tmp_path / 'k.asc'
    src.write_bytes(asc)
    dest = tmp_path / 'caddy.gpg'
    pre = ns['_caddy_key_check_prelude'](str(dest))
    sh = ns['_caddy_fetch_shell'](f'file://{src}', '_ck 2>&1', tries=3, delay=0, prelude=pre)
    sh = sh.replace('/usr/bin/gpg', GPG).replace('[ "$code" = 200 ]', '[ "$code" = 200 ] || [ "$code" = 000 ]')
    r = subprocess.run(['sh', '-c', sh], capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and not dest.exists()                 # wrong (Caddy's) fingerprint: refused, final
    assert 'try 2' not in r.stderr and 'gave up' not in r.stderr   # not retried
    assert 'Caddy signing key changed' in r.stdout + r.stderr
    ok = pre.replace(ns['CADDY_APT_KEY_FPR'], fpr)
    sh = ns['_caddy_fetch_shell'](f'file://{src}', '_ck 2>&1', tries=3, delay=0, prelude=ok)
    sh = sh.replace('/usr/bin/gpg', GPG).replace('[ "$code" = 200 ]', '[ "$code" = 200 ] || [ "$code" = 000 ]')
    r = subprocess.run(['sh', '-c', sh], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and dest.exists()


def test_rpm_helpers_generate_valid_shell_with_the_gpgcheck_setopt():
    ns = _ns(('EPEL9_RPM_KEY_FPR', 'PGDG_RPM_KEY_FPR', 'PGDG_RPM_AARCH64_KEY_FPR', 'VENDOR_RPM_KEYS', '_SH_PRIMARY_FPRS', 'KEY_CHANGED_ADVICE'),
             ('_vendor_rpm_spec', '_vendor_key_verify_sh', '_vendor_rpm_install_sh'))
    for args in (('epel', '9', None, 'sudo '), ('epel', '$EL', None, '$S '), ('pgdg', '9', 'x86_64', 'sudo '),
                 ('pgdg', '9', 'aarch64', 'sudo ')):
        sh = ns['_vendor_rpm_install_sh'](args[0], args[1], args[2], S=args[3])
        assert subprocess.run(['bash', '-n', '-c', sh], capture_output=True).returncode == 0
        assert '--setopt=localpkg_gpgcheck=1' in sh and 'rpm --import' in sh
        assert sh.index('rpm --import') < sh.index('dnf -y install')
    assert ns['_vendor_rpm_spec']('pgdg', 9, 'aarch64')[0] == 'pgdg-rpm-aarch64'
    assert ns['_vendor_rpm_spec']('pgdg', 9, 'x86_64')[0] == 'pgdg-rpm'
    assert ns['_vendor_rpm_spec']('epel', 11) is None


def test_app_and_broker_hold_the_same_rpm_key_table():
    ns = _ns(('EPEL9_RPM_KEY_FPR', 'PGDG_RPM_KEY_FPR', 'PGDG_RPM_AARCH64_KEY_FPR', 'VENDOR_RPM_KEYS'))
    bns = {}
    m = re.search(r'^VENDOR_RPM_KEYS = \{.*?^\}\n', BROKER, re.S | re.M)
    exec(m.group(0), bns)
    assert bns['VENDOR_RPM_KEYS'] == ns['VENDOR_RPM_KEYS']


def test_broker_allows_only_the_exact_gpgcheck_setopt_and_the_rpm_op_takes_only_a_known_name():
    assert "SAFE_SETOPT_EXACT = {'skip_if_unavailable=True', 'localpkg_gpgcheck=1'}" in BROKER
    import importlib.util
    spec = importlib.util.spec_from_file_location('takwerx_broker_t', ROOT / 'broker' / 'takwerx_broker.py')
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    b._check_rpm_import_key({'vendor': 'epel-9'})
    with pytest.raises(b.Denied):
        b._check_rpm_import_key({'vendor': '../../etc/passwd'})
    with pytest.raises(b.Denied):
        b._check_rpm_import_key({})
    assert b._evaluate({'op': 'rpm_import_key', 'vendor': 'pgdg-rpm'})[0] == 'ALLOW'
    assert b._evaluate({'op': 'rpm_import_key', 'vendor': 'evil'})[0] == 'DENY'
    # dnf with the setopt passes the package-manager check; another setopt does not
    b.check_exec(['dnf', 'install', '-y', '--setopt=localpkg_gpgcheck=1',
                  'https://dl.fedoraproject.org/pub/epel/epel-release-latest-9.noarch.rpm'])
    with pytest.raises(b.Denied):
        b.check_exec(['dnf', 'install', '-y', '--setopt=localpkg_gpgcheck=0',
                      'https://dl.fedoraproject.org/pub/epel/epel-release-latest-9.noarch.rpm'])


def test_broker_refuses_a_key_with_the_wrong_fingerprint(tmp_path, monkeypatch):
    import importlib.util
    spec = importlib.util.spec_from_file_location('takwerx_broker_t2', ROOT / 'broker' / 'takwerx_broker.py')
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    imported = []
    monkeypatch.setattr(b.shutil, 'which', lambda n: '/usr/bin/rpmkeys' if n == 'rpmkeys' else GPG)
    monkeypatch.setattr(b, '_rpm_key_primary_fprs', lambda data: ['1' * 40])

    class R:
        def read(self, n): return b'-----BEGIN PGP PUBLIC KEY BLOCK-----\nxxxx\n'
        def __enter__(self): return self
        def __exit__(self, *a): return False
    import urllib.request
    monkeypatch.setattr(urllib.request, 'urlopen', lambda *a, **k: R())
    monkeypatch.setattr(b.subprocess, 'run', lambda *a, **k: imported.append(a) or None)
    r = b._do_rpm_import_key({'vendor': 'epel-9'})
    assert r['ok'] is False and r.get('refused') and imported == []


# ───────────────────────── 3. /tmp ─────────────────────────

def test_start_sh_apt_log_is_a_mktemp_file():
    code = _code((ROOT / 'start.sh').read_text())
    assert '/tmp/infratak-apt-$$' not in code
    assert re.search(r'apt_log="\$\(mktemp /tmp/infratak-apt\.XXXXXXXX\)"', code)


def test_a_file_made_first_at_the_old_apt_log_name_cannot_stop_start_sh(tmp_path):
    """The attack: a file (or symlink) at the old predictable name. mktemp never reuses a name."""
    victim = tmp_path / 'victim'
    victim.write_text('keep')
    pid = 4242
    squat = tmp_path / f'infratak-apt-{pid}.log'
    squat.symlink_to(victim)
    r = subprocess.run(['bash', '-c', f'apt_log="$(mktemp {tmp_path}/infratak-apt.XXXXXXXX)" && echo hi > "$apt_log" && echo "$apt_log"'],
                       capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout.strip() != str(squat)
    assert victim.read_text() == 'keep'


def test_compose_lock_is_in_the_state_dir_and_mode_0600_in_the_console():
    ns = _ns(('_AK_COMPOSE_LOCK_DIR', '_AK_COMPOSE_LOCK_PATH'))
    assert ns['_AK_COMPOSE_LOCK_PATH'] == '/var/lib/takwerx-console/authentik-compose.lock'
    body = ast.get_source_segment(APP, next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == '_ak_compose_lock_path'))
    assert '0o600' in body and '0o666' not in body and 'O_NOFOLLOW' in body


def test_console_creates_the_lock_0600_and_ignores_a_squatter_at_the_old_path(tmp_path):
    d = tmp_path / 'state'
    d.mkdir()
    old = tmp_path / 'takwerx-authentik-compose.lock'
    old.write_text('')
    old.chmod(0o666)                                   # an account's held/squatted old file: irrelevant now
    ns = _ns((), ('_ak_compose_lock_path',))
    ns['_AK_COMPOSE_LOCK_DIR'] = str(d)
    ns['_AK_COMPOSE_LOCK_PATH'] = str(d / 'authentik-compose.lock')
    p = ns['_ak_compose_lock_path']()
    assert p == str(d / 'authentik-compose.lock')
    assert oct(pathlib.Path(p).stat().st_mode & 0o777) == '0o600'
    pathlib.Path(p).chmod(0o666)                       # a wider copy is closed again
    ns['_ak_compose_lock_path']()
    assert oct(pathlib.Path(p).stat().st_mode & 0o777) == '0o600'


# ───────────────────────── 4. modes ─────────────────────────

def _run_sh_function(script, fname, args, tmp_path):
    src = script[script.index(f'{fname}() {{'):]
    src = src[:src.index('\n}\n') + 3]
    return subprocess.run(['bash', '-c', src + f'\n{fname} {args}'], capture_output=True, text=True, cwd=tmp_path)


def test_nodered_key_is_group_1000_640_and_the_pem_stays_644_in_deploy_sh(tmp_path):
    deploy = (ROOT / 'nodered' / 'deploy.sh').read_text()
    assert 'chmod 644 "$_NR_CERT"' not in deploy and 'chmod 644 "$HOST_FILE"' not in deploy
    key = tmp_path / 'nodered.key'
    pem = tmp_path / 'nodered.pem'
    key.write_text('k'); pem.write_text('p')
    key.chmod(0o600); pem.chmod(0o600)
    # `chown :1000` needs root; in a sandbox stub it so the 640 branch is exercised, then the fallback branch
    stub = tmp_path / 'bin'; stub.mkdir()
    (stub / 'chown').write_text('#!/bin/sh\nexit 0\n'); (stub / 'chown').chmod(0o755)
    src = deploy[deploy.index('_nr_cert_readable() {'):]
    src = src[:src.index('\n}\n') + 3]
    r = subprocess.run(['bash', '-c', f'PATH={stub}:$PATH\n{src}\n_nr_cert_readable "{key}"; _nr_cert_readable "{pem}"'],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert oct(key.stat().st_mode & 0o777) == '0o640' and oct(pem.stat().st_mode & 0o777) == '0o644'
    (stub / 'chown').write_text('#!/bin/sh\nexit 1\n')
    key.chmod(0o600)
    r = subprocess.run(['bash', '-c', f'PATH={stub}:$PATH\n{src}\n_nr_cert_readable "{key}"'], capture_output=True, text=True)
    assert oct(key.stat().st_mode & 0o777) == '0o644' and 'could not set group 1000' in r.stdout   # never breaks Node-RED


def test_nodered_key_group_is_set_with_chown_because_chgrp_has_no_broker_shim():
    # Box test (ops #1872, Ubuntu 22.04, non-root console): `chgrp 1000` failed under the console (the broker shims
    # chown and chmod, not chgrp) and the key went back to 644 on every Node-RED deploy. `chown :1000` and
    # `chmod 640` on the cert folder are what the broker lets a non-root console do.
    deploy = _code((ROOT / 'nodered' / 'deploy.sh').read_text())
    boot = _code((ROOT / 'scripts' / 'bootstrap-nodered-flatfile.sh').read_text())
    assert 'chgrp' not in deploy and 'chgrp' not in boot
    assert 'chown ":1000"' in deploy
    import importlib.util
    spec = importlib.util.spec_from_file_location('takwerx_broker_n', ROOT / 'broker' / 'takwerx_broker.py')
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    for argv in (['chown', ':1000', '/opt/tak/certs/files/nodered.key'], ['chmod', '640', '/opt/tak/certs/files/nodered.key'],
                 ['chmod', '644', '/opt/tak/certs/files/nodered.pem']):
        b.check_exec(argv)
    assert 'chgrp' not in b.PATH_CHECKED_BINS and 'chgrp' not in BROKER.split('PATH_CHECKED_BINS = {')[1].split('}')[0]


def test_bootstrap_nodered_script_does_not_make_the_key_world_readable_by_default():
    s = (ROOT / 'scripts' / 'bootstrap-nodered-flatfile.sh').read_text()
    body = s[s.index('fix_perms() {'):]
    body = body[:body.index('\n}\n')]
    assert 'chown ":1000"' in body and 'chmod 640' in body
    assert body.count('chmod 644 "$CERT_DIR/nodered.key"') == 1      # only the can't-change-group fallback


def test_fedhub_p12_copy_is_made_by_the_ssh_user_mode_600():
    code = _code(APP)
    assert 'sudo cp {fh_dir}/certs/files/webadmin-fed.p12' not in code
    assert code.count('_module_run(cfg, _fedhub_p12_copy_cmd(fh_dir') == 2          # both places that copy it
    # ops #2610: the read is `sudo -n -u tak cat` on the link-safe path, `sudo cat` on the old one
    cmd = _ns((), ('_fedhub_p12_copy_cmd',))['_fedhub_p12_copy_cmd']('{fh_dir}')
    assert 'sudo cat {fh_dir}/certs/files/webadmin-fed.p12 > "$t"' in cmd


def test_fedhub_p12_copy_command_leaves_an_owned_0600_file_and_never_an_empty_one(tmp_path):
    ns = _ns((), ('_fedhub_p12_copy_cmd',))
    cmd = ns['_fedhub_p12_copy_cmd']('{fh_dir}')
    src = tmp_path / 'src.p12'
    src.write_text('secret')
    good = cmd.replace('sudo cat {fh_dir}/certs/files/webadmin-fed.p12', f'cat {src}')
    home = tmp_path / 'home'
    home.mkdir()
    subprocess.run(['bash', '-c', good], env={**os.environ, 'HOME': str(home)}, check=True)
    out = home / 'webadmin-fed.p12'
    assert out.read_text() == 'secret' and oct(out.stat().st_mode & 0o777) == '0o600' and out.stat().st_uid == os.getuid()
    bad = cmd.replace('sudo cat {fh_dir}/certs/files/webadmin-fed.p12', 'cat /nonexistent-ops1872')
    subprocess.run(['bash', '-c', bad], env={**os.environ, 'HOME': str(home)}, check=True)
    assert out.read_text() == 'secret'                  # a failed read keeps the old copy, leaves no empty file
    assert not [p for p in home.iterdir() if p.name.startswith('.webadmin-fed.')]


# ───────── lead's forecast gap: a vendor key rotation must not stop installs (ops #1872) ─────────

@pytest.mark.skipif(not GPG, reason='gpg needed')
def test_a_list_of_fingerprints_accepts_either_key_and_the_old_one_stays_when_none_match(tmp_path):
    ns = _ns(('_SH_PRIMARY_FPRS', 'KEY_CHANGED_ADVICE'), ('_vendor_key_verify_sh', '_vendor_apt_key_sh'))
    asc, fpr = _key_text(tmp_path)
    src = tmp_path / 'k.asc'
    src.write_bytes(asc)
    dest = tmp_path / 'out.asc'
    for want, ok in ((f'{"1" * 40} {fpr}', True), (f'{fpr} {"1" * 40}', True), (f'{"1" * 40} {"2" * 40}', False),
                     (f'{fpr[:20]}', False)):                                   # half a fingerprint is not a match
        dest.write_text('OLD')
        sh = ns['_vendor_apt_key_sh'](f'file://{src}', str(dest), want, 'Test').replace('/usr/bin/gpg', GPG)
        r = subprocess.run(['bash', '-c', sh], capture_output=True, text=True, timeout=60)
        if ok:
            assert r.returncode == 0 and dest.read_bytes() == asc, want
        else:
            assert r.returncode != 0 and dest.read_text() == 'OLD', want


def test_refusal_text_names_the_vendor_and_tells_the_operator_what_to_do():
    ns = _ns(('KEY_CHANGED_ADVICE',), ('_fpr_allowed', '_vendor_key_refusal'))
    msg = ns['_vendor_key_refusal']('PostgreSQL', 'A' * 40 + ' ' + 'B' * 40, ['C' * 40])
    assert 'PostgreSQL signing key changed' in msg and 'C' * 40 in msg and 'or ' in msg
    assert 'Update Now' in msg and 'github.com/takwerx/infra-TAK' in msg and 'nothing already on this box was changed' in msg
    assert '"' not in ns['KEY_CHANGED_ADVICE'] and '$' not in ns['KEY_CHANGED_ADVICE'] and '\\' not in ns['KEY_CHANGED_ADVICE']
    assert ns['_fpr_allowed'](['B' * 40], 'A' * 40 + ' ' + 'B' * 40)
    assert not ns['_fpr_allowed'](['C' * 40], 'A' * 40 + ' ' + 'B' * 40)
    assert not ns['_fpr_allowed'](['A' * 40, 'B' * 40], 'A' * 40 + ' ' + 'B' * 40)    # two primary keys: refused
    assert not ns['_fpr_allowed'](None, 'A' * 40) and not ns['_fpr_allowed']([], 'A' * 40)


def test_broker_accepts_a_listed_fingerprint_and_refuses_others(monkeypatch):
    import importlib.util
    spec = importlib.util.spec_from_file_location('takwerx_broker_t2', ROOT / 'broker' / 'takwerx_broker.py')
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    url = b.VENDOR_RPM_KEYS['epel-9'][0]
    monkeypatch.setitem(b.VENDOR_RPM_KEYS, 'epel-9', (url, 'A' * 40 + ' ' + 'B' * 40))
    monkeypatch.setattr(b.shutil, 'which', lambda n: '/bin/true')
    import io, urllib.request
    monkeypatch.setattr(urllib.request, 'urlopen',
                        lambda *a, **k: io.BytesIO(b'-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n'))
    monkeypatch.setattr(b, '_rpm_key_primary_fprs', lambda data: ['C' * 40])
    r = b._do_rpm_import_key({'vendor': 'epel-9'})
    assert r.get('refused') and 'A' * 40 + ' or ' + 'B' * 40 in r['error']
    monkeypatch.setattr(b, '_rpm_key_primary_fprs', lambda data: ['B' * 40])
    monkeypatch.setattr(b.subprocess, 'run', lambda *a, **k: types_ns(returncode=0, stdout='', stderr=''))
    assert b._do_rpm_import_key({'vendor': 'epel-9'}).get('ok') is True


def types_ns(**kw):
    import types
    return types.SimpleNamespace(**kw)


def _checker():
    import importlib.util
    spec = importlib.util.spec_from_file_location('check_vendor_keys_t', ROOT / 'tools' / 'check_vendor_keys.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_nightly_checker_reads_every_key_the_install_trusts():
    m = _checker()
    ns = m.load_constants(str(ROOT / 'app.py'))
    rows = m.key_table(ns)
    assert len(rows) == 4 + len(ns['VENDOR_RPM_KEYS'])
    code = _code(APP)
    for label, url, allowed in rows:
        assert allowed and all(re.fullmatch(r'[0-9A-F]{40}', f) for f in allowed), label
        # the URL the checker downloads is the URL the install downloads (MongoDB's carries ${MONGO_VER} in app.py)
        assert url.replace('server-7.0', 'server-${MONGO_VER}').replace('server-4.4', 'server-${MONGO_VER}') in code \
            or url in code, (label, url)


def test_nightly_checker_goes_red_when_a_vendor_rotates_and_green_when_it_matches(monkeypatch, capsys):
    m = _checker()
    ns = m.load_constants(str(ROOT / 'app.py'))
    monkeypatch.setattr(m, 'fetch', lambda url: b'key')
    every = [f for _, _, a in m.key_table(ns) for f in a]
    monkeypatch.setattr(m, 'primary_fprs', lambda data: [every[0]])
    assert m.main(['--only', 'PostgreSQL']) == 0
    monkeypatch.setattr(m, 'primary_fprs', lambda data: ['9' * 40])
    assert m.main(['--only', 'PostgreSQL']) == 1
    out = capsys.readouterr().out
    assert 'CHANGED PostgreSQL apt (PGDG)' in out and '9' * 40 in out
    monkeypatch.setattr(m, 'primary_fprs', lambda data: None)
    assert m.main(['--only', 'Caddy']) == 2


def test_nightly_workflow_runs_the_checker_every_night():
    wf = (ROOT / '.github' / 'workflows' / 'vendor-key-check.yml').read_text()
    assert 'schedule:' in wf and 'cron:' in wf and 'tools/check_vendor_keys.py' in wf
    assert 'secrets.' not in wf and 'contents: read' in wf


def test_dependabot_leaves_the_editor_lock_pins_to_app_py_ops2211():
    """ops #2211: requests and certifi reach the root folder only through the editor lock, and their pins live in
    app.py. Dependabot moves the lock alone (PR 1081), which fails test_editor_lock_matches_the_pins_in_app_py."""
    import yaml
    cfg = yaml.safe_load((ROOT / '.github' / 'dependabot.yml').read_text(encoding='utf-8'))
    root = [u for u in cfg['updates'] if u['package-ecosystem'] == 'pip' and u['directory'] == '/']
    assert len(root) == 1
    norm = lambda n: re.sub(r'[-_.]+', '-', n).lower()
    ignored = {norm(i['dependency-name']) for i in root[0]['ignore'] if 'versions' not in i and 'update-types' not in i}
    ns = _ns(('_MEDIAMTX_EDITOR_PY_PKGS', '_MEDIAMTX_EDITOR_CERTIFI'))
    own = {norm(p.split('==')[0]) for p in list(ns['_MEDIAMTX_EDITOR_PY_PKGS']) + [ns['_MEDIAMTX_EDITOR_CERTIFI']]}
    req = (ROOT / 'requirements.txt').read_text()
    console = {norm(m) for m in re.findall(r'^([A-Za-z0-9_.\-]+)==', req, re.M)}
    # every editor pin the console does not also pin is ignored; one the console shares is not (it must still be bumped there)
    assert (own - console) <= ignored, sorted((own - console) - ignored)
    assert not (own & console & ignored), sorted(own & console & ignored)
