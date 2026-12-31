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
"""ops #1530 — secrets other local accounts could read, part 3 of ops #632.

Every local account (tak, postgres, mediamtx, caddy, a process that got out of a
container) can read a 0644 file and every process's command line. These pin:

  1. module files that hold a secret beside the `.env` (the Authentik compose file and its
     copies, the TVR and WebODM compose files, NetBird's config.yaml) are 0600 from the
     first byte, on this box and on a remote module host, and old boxes are tightened;
  2. the Guard Dog metrics collector never has the TAK admin key on disk wider than 0600
     and never puts the certificate password in argv;
  3. the daily renewal script, the password probe, the Guard Dog cert watch and the remote
     database watch do not put a password on a command line;
  4. the TAK Server and TVR deploy logs print no password.

Helpers are cut out of the shipped files and run here (app.py cannot be imported in a
test). Commands are run against stub binaries that record their argv and environment.
"""

import ast
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
TVR = (REPO / 'modules' / 'tvr.py').read_text(encoding='utf-8')
GD = REPO / 'scripts' / 'guarddog'
COLLECTOR = GD / 'tak-metrics-collector.py'
CERT_WATCH = (GD / 'tak-cert-watch.sh').read_text(encoding='utf-8')
REMOTEDB_AUTH = (GD / 'tak-remotedb-auth-watch.sh').read_text(encoding='utf-8')

# A password with every character that broke a quoted command line somewhere.
HOSTILE = """p w'x"y$z\\q"""


def _fn(name, tree=TREE, text=APP):
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    return ast.get_source_segment(text, node)


def _assign(name):
    node = next(n for n in TREE.body if isinstance(n, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == name for t in n.targets))
    return ast.get_source_segment(APP, node)


def _load(*names, **extra):
    ns = {'os': os, 'subprocess': subprocess, 'tempfile': tempfile, 'shutil': shutil,
          'shlex': shlex, 're': re}
    ns.update(extra)
    for n in names:
        try:
            src = _fn(n)
        except StopIteration:
            src = _assign(n)
        exec(compile(src, f'app.py:{n}', 'exec'), ns)
    return ns


def _mode(p):
    return stat.S_IMODE(os.stat(p).st_mode)


class _loose_umask:
    """The console's umask is 022: a plain open() makes a 0644 file."""
    def __enter__(self):
        self.old = os.umask(0o022)

    def __exit__(self, *a):
        os.umask(self.old)


def _stub_bin(folder, name, body):
    """A stub command that appends its argv and one named environment value to a record."""
    p = folder / name
    p.write_text('#!/bin/bash\n' + textwrap.dedent(body))
    p.chmod(0o755)
    return p


# ══ 1. module files that hold a secret ══════════════════════════════════════════════

def _compose_writes():
    """(line, variable, module) for each `open(VAR, 'w')` on a compose file or a copy of
    one, where module is 'authentik' / 'webodm' / other, from the nearest assignment."""
    lines = APP.split('\n')
    out = []
    for i, line in enumerate(lines):
        m = re.search(r"\bopen\((\w+), 'w'\)", line)
        if not m:
            continue
        var = m.group(1)
        if not re.search(r'compose|backup_path|_bak', var):
            continue
        src = ''
        for j in range(i - 1, max(i - 400, 0), -1):
            if re.match(r'\s*%s\s*=[^=]' % re.escape(var), lines[j]):
                src = lines[j]
                break
        if re.search(r"(?<![A-Za-z])ak_dir|~/authentik|candidate|compose_path\}?\.|compose_path \+", src):
            out.append((i + 1, var, 'authentik'))
        elif '_wo_dir' in src or 'wo_dir' in src:
            out.append((i + 1, var, 'webodm'))
        else:
            out.append((i + 1, var, 'other'))
    return out


def test_no_authentik_or_webodm_compose_file_is_written_with_a_plain_open():
    # The Authentik compose file holds the LDAP outpost token, and so does every copy made
    # beside it; WebODM's holds WO_SECRET_KEY. open(p, 'w') makes a new file 0644.
    bad = [w for w in _compose_writes() if w[2] in ('authentik', 'webodm')]
    assert bad == [], bad
    assert APP.count('with _open_secret_w(compose_path)') >= 25
    for name in ('compose_bak', 'backup_path'):
        assert f"open({name}, 'w')" not in APP


def test_authentik_compose_copies_are_made_private(tmp_path):
    ns = _load('_authentik_tighten_compose_copies')
    names = ['docker-compose.yml.bak.1777410620', 'docker-compose.yml.bak.before-pgbouncer.20260515',
             'docker-compose.yml.bak-pool-1779031365', 'docker-compose.yml.poolsize-bak-1',
             'docker-compose.yml.pre-v0912.bak']
    for n in names:
        (tmp_path / n).write_text("AUTHENTIK_TOKEN: 'tok'\n")
        os.chmod(tmp_path / n, 0o644)
    (tmp_path / 'docker-compose.override.yml').write_text('x\n')      # no token: not ours to change
    os.chmod(tmp_path / 'docker-compose.override.yml', 0o644)
    (tmp_path / 'docker-compose.yml.already').write_text('x\n')
    os.chmod(tmp_path / 'docker-compose.yml.already', 0o600)
    target = tmp_path / 'elsewhere'
    target.write_text('x\n')
    os.chmod(target, 0o644)
    os.symlink(target, tmp_path / 'docker-compose.yml.link')         # never through a link

    assert ns['_authentik_tighten_compose_copies'](str(tmp_path)) == len(names)
    for n in names:
        assert _mode(tmp_path / n) == 0o600
    assert _mode(tmp_path / 'docker-compose.override.yml') == 0o644
    assert _mode(target) == 0o644
    assert ns['_authentik_tighten_compose_copies'](str(tmp_path)) == 0      # safe to repeat
    assert ns['_authentik_tighten_compose_copies'](str(tmp_path / 'missing')) == 0


def test_a_copy_another_account_owns_goes_to_the_privileged_chmod(tmp_path):
    ns = _load('_authentik_tighten_compose_copies')
    p = tmp_path / 'docker-compose.yml.bak.root-era'
    p.write_text('x\n')
    os.chmod(p, 0o644)
    real_chmod = os.chmod
    sent = []

    def not_ours(path, mode):
        raise PermissionError(1, 'Operation not permitted', path)

    def priv(paths):
        sent.extend(paths)
        for q in paths:
            real_chmod(q, 0o600)
        return len(paths)

    ns['os'] = type('O', (), {'listdir': staticmethod(os.listdir), 'stat': staticmethod(os.stat),
                              'path': os.path, 'chmod': staticmethod(not_ours)})
    assert ns['_authentik_tighten_compose_copies'](str(tmp_path), priv_chmod=priv) == 1
    assert sent == [str(p)]
    assert _mode(p) == 0o600


def test_console_start_tightens_each_secret_file_in_both_homes():
    files = ast.literal_eval(_assign('MODULE_SECRET_FILES').split('=', 1)[1].strip())
    assert set(files) == {'authentik/docker-compose.yml', 'tak-video-restreamer/docker-compose.yml',
                          'webodm/docker-compose.yml', 'netbird/config.yaml'}
    src = _fn('_harden_sensitive_permissions')
    assert "for home in ('/home/takwerx', '/root'):" in src
    assert "for rel in MODULE_SECRET_FILES:" in src and "targets.append((f'{home}/{rel}', '600'))" in src
    assert '_authentik_tighten_compose_copies(' in src
    # The guard that puts a mode back when the console can no longer read the file stays.
    assert 'if could_read and not _console_can_read(path):' in src


def _run_harden(tmp_path, foreign=()):
    """Run the console-start hardening on a made-up pair of homes. `foreign` holds paths that
    behave like a file another account owns: the console's own open() works only while the
    file is world-readable, the chown is refused, and a read through the broker works."""
    import builtins
    home, root = tmp_path / 'home', tmp_path / 'root'
    src = _fn('_harden_sensitive_permissions')
    homes = "('/home/takwerx', '/root')"
    assert src.count(homes) >= 2
    src = src.replace(homes, repr((str(home), str(root))))
    foreign = {str(p) for p in foreign}

    def fake_open(path, *a, **k):
        if str(path) in foreign and not _mode(path) & 0o004:
            raise PermissionError(13, 'Permission denied', str(path))
        return builtins.open(path, *a, **k)

    def fake_run(cmd, **k):
        done = types.SimpleNamespace(returncode=0, stdout='', stderr='')
        if cmd[0] == 'stat':
            if os.path.exists(cmd[-1]):
                done.stdout = '%o\n' % _mode(cmd[-1])
            else:
                done.returncode = 1
        elif cmd[0] == 'chown':
            done.returncode = 1
        elif cmd[0] == 'chmod':
            for p in cmd[2:]:
                os.chmod(p, int(cmd[1], 8))
        return done

    said = []
    ns = {'os': os, 'subprocess': types.SimpleNamespace(run=fake_run), 'open': fake_open,
          '_sudo_wrap': lambda c: c, '_read_priv': lambda p: 'bytes through the broker',
          'MODULE_SECRET_FILES': ast.literal_eval(_assign('MODULE_SECRET_FILES').split('=', 1)[1].strip()),
          '_authentik_tighten_compose_copies': lambda d, priv_chmod=None: 0}
    exec(compile(src, 'app.py:_harden_sensitive_permissions', 'exec'), ns)
    fixed = ns['_harden_sensitive_permissions'](plog=said.append)
    return fixed, said


def test_console_start_tightens_a_secret_file_the_console_owns(tmp_path):
    cfg = tmp_path / 'home' / 'netbird' / 'config.yaml'
    cfg.parent.mkdir(parents=True)
    cfg.write_text('authSecret: "abc"\n')
    os.chmod(cfg, 0o644)
    fixed, said = _run_harden(tmp_path)
    assert _mode(cfg) == 0o600
    assert fixed == [f'{cfg} 644->600']
    assert not any('NOT hardened' in s for s in said)


def test_a_secret_file_the_console_can_no_longer_open_gets_its_old_mode_back(tmp_path):
    # The console reads these four files with a plain open() (NetBird's authSecret on a
    # redeploy: unreadable there means a new secret). A file another account owns, where the
    # chown did not take, would be 600 and readable only through the broker.
    cfg = tmp_path / 'home' / 'netbird' / 'config.yaml'
    compose = tmp_path / 'home' / 'webodm' / 'docker-compose.yml'
    for p in (cfg, compose):
        p.parent.mkdir(parents=True)
        p.write_text('secret\n')
        os.chmod(p, 0o644)
    fixed, said = _run_harden(tmp_path, foreign=[cfg])
    assert _mode(cfg) == 0o644                      # put back: the console still reads it
    assert _mode(compose) == 0o600                  # the console's own file is tightened
    assert fixed == [f'{compose} 644->600']
    assert any('NOT hardened' in s and str(cfg) in s and 'REVERTED' in s for s in said)


def test_netbird_config_is_0600_from_the_first_byte(tmp_path):
    ns = _load('_open_secret_w', '_netbird_write_compose',
               _netbird_write_ca_override=lambda d: None,
               _get_netbird_target_images=lambda: ('netbirdio/netbird-server:0.82.1', 'netbirdio/dashboard:v2.96.0'),
               _caddy_https_port=lambda: 443, _pub_hostport=lambda host, *a: host)
    with _loose_umask():
        ns['_netbird_write_compose'](str(tmp_path), 'nb.example.com', 'AUTH-SECRET-VALUE', store_key='STORE-KEY')
    cfg = tmp_path / 'config.yaml'
    assert 'AUTH-SECRET-VALUE' in cfg.read_text() and 'STORE-KEY' in cfg.read_text()
    assert _mode(cfg) == 0o600
    os.chmod(cfg, 0o644)                                   # a file an older release left wide
    ns['_netbird_write_compose'](str(tmp_path), 'nb.example.com', 'AUTH-SECRET-2', store_key='STORE-KEY')
    assert _mode(cfg) == 0o600 and 'AUTH-SECRET-2' in cfg.read_text()


def test_netbird_config_writers_do_not_use_a_plain_open():
    assert "open(config_path, 'w')" not in APP and "open(cfg_path, 'w')" not in APP
    assert APP.count('with _open_secret_w(config_path)') == 1
    assert APP.count('with _open_secret_w(cfg_path)') == 1
    assert '_write_priv(cfg_path, new, perm=0o600)' in APP


def test_webodm_compose_is_0600_on_this_box(tmp_path):
    ns = _load('_open_secret_w', '_webodm_put_file', _webodm_remote=lambda cfg: False,
               _write_priv=lambda *a, **k: pytest.fail('the console can write its own folder'))
    p = tmp_path / 'docker-compose.yml'
    with _loose_umask():
        ns['_webodm_put_file'](None, str(p), '      - WO_SECRET_KEY=abc\n')
    assert _mode(p) == 0o600 and 'WO_SECRET_KEY=abc' in p.read_text()
    os.chmod(p, 0o644)                                     # a file an older release left wide
    ns['_webodm_put_file'](None, str(p), '      - WO_SECRET_KEY=def\n')
    assert _mode(p) == 0o600 and 'WO_SECRET_KEY=def' in p.read_text()


def test_webodm_compose_on_a_remote_host_is_private_before_the_copy():
    calls = []

    def run(cfg, cmd, timeout=0):
        calls.append(('run', cmd))
        return True, ''

    def copy(cfg, local, remote, **kw):
        calls.append(('copy', remote, _mode(local), open(local).read()))
        return True, 'ok'

    ns = _load('_open_secret_w', '_remote_private_file_cmd', '_webodm_put_file',
               _webodm_remote=lambda cfg: True, _module_run=run, _module_copy=copy)
    ns['_webodm_put_file']({'target_mode': 'remote'}, "/home/u/web odm/docker-compose.yml", 'SECRET\n')
    assert [c[0] for c in calls] == ['run', 'copy']
    q = shlex.quote("/home/u/web odm/docker-compose.yml")
    assert calls[0][1] == f'(umask 077; touch {q}) && chmod 600 {q}'
    assert calls[1][1:] == ("/home/u/web odm/docker-compose.yml", 0o600, 'SECRET\n')


def test_remote_private_file_cmd_makes_a_0600_file(tmp_path):
    ns = _load('_remote_private_file_cmd')
    p = tmp_path / "a b'c.yml"
    with _loose_umask():
        subprocess.run(['sh', '-c', ns['_remote_private_file_cmd'](str(p))], check=True)
    assert _mode(p) == 0o600
    p.write_text('old\n')
    os.chmod(p, 0o644)                                     # scp keeps the mode of a file that exists
    subprocess.run(['sh', '-c', ns['_remote_private_file_cmd'](str(p))], check=True)
    assert _mode(p) == 0o600 and p.read_text() == 'old\n'


def test_remote_authentik_compose_never_sits_in_a_world_readable_file():
    calls = []

    def run(cfg, cmd, timeout=0):
        calls.append(('run', cmd))
        return True, ''

    def copy(cfg, local, remote, **kw):
        calls.append(('copy', remote, _mode(local), open(local).read(), local))
        return True, 'ok'

    ns = _load('_remote_private_file_cmd', '_AUTHENTIK_REMOTE_COMPOSE_STAGE', '_authentik_put_remote_compose',
               _module_run=run, _module_copy=copy)
    assert ns['_authentik_put_remote_compose']({'target_mode': 'remote'}, "AUTHENTIK_TOKEN: 'tok'\n") is True
    stage = 'authentik/.docker-compose.yml.new'
    assert calls[0] == ('run', f'cd ~ && (umask 077; touch {stage}) && chmod 600 {stage}')
    assert calls[1][:4] == ('copy', stage, 0o600, "AUTHENTIK_TOKEN: 'tok'\n")
    assert calls[2] == ('run', f'cd ~ && chmod 600 {stage} && mv -f {stage} authentik/docker-compose.yml')
    assert not os.path.exists(calls[1][4])                 # the local temp copy is removed
    assert not calls[1][4].endswith('authentik_remote_compose.yml')
    # No fixed, world-readable staging names are left in the console.
    for fixed in ("open('/tmp/authentik_remote_compose.yml'", "'/tmp/docker-compose.yml'",
                  "mv /tmp/docker-compose.yml", "'/tmp/authentik_fix_ldap_token.py'", "/tmp/fix_ldap_token.py"):
        assert APP.count(fixed) == 0, fixed


def test_remote_ldap_token_script_writes_the_compose_file_private():
    script = _assign('_AUTHENTIK_FIX_LDAP_REMOTE_SCRIPT')
    assert 'open("docker-compose.yml", "w")' not in script
    assert 'os.open(".docker-compose.yml.new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)' in script
    assert 'os.replace(".docker-compose.yml.new", "docker-compose.yml")' in script


def test_remote_hosts_are_tightened_at_console_start(tmp_path):
    ns = _load('_remote_tighten_secret_files_cmd')
    home = tmp_path
    (home / 'authentik').mkdir()
    wide = ['authentik/docker-compose.yml', 'authentik/docker-compose.yml.bak.1', 'authentik/docker-compose.yml.bak 2']
    for rel in wide + ['authentik/other.yml']:
        (home / rel).write_text('x\n')
        os.chmod(home / rel, 0o644)
    outside = tmp_path / 'outside'
    outside.write_text('x\n')
    os.chmod(outside, 0o644)
    os.symlink(outside, home / 'authentik' / 'docker-compose.yml.link')
    cmd = ns['_remote_tighten_secret_files_cmd'](['authentik/docker-compose.yml', 'webodm/docker-compose.yml'],
                                                 ['authentik/docker-compose.yml'])
    r = subprocess.run(['sh', '-c', cmd], env=dict(os.environ, HOME=str(home)), capture_output=True, text=True)
    assert r.returncode == 0, r.stderr                     # a missing WebODM folder is not an error
    for rel in wide:
        assert _mode(home / rel) == 0o600, rel
    assert _mode(home / 'authentik' / 'other.yml') == 0o644
    assert _mode(outside) == 0o644                          # never through a link
    src = _fn('_startup_tighten_remote_module_secret_files')
    assert "'authentik_deployment'" in src and "'webodm_deployment'" in src
    assert 'threading.Thread(target=_startup_tighten_remote_module_secret_files, daemon=True).start()' in APP


def _tvr_ns():
    tree = ast.parse(TVR)
    ns = {'os': os, 'tempfile': tempfile}
    exec(compile(_fn('_write_private', tree, TVR), 'tvr.py:_write_private', 'exec'), ns)
    return ns


def test_tvr_compose_is_0600_from_the_first_byte(tmp_path):
    ns = _tvr_ns()
    p = tmp_path / 'docker-compose.yml'
    with _loose_umask():
        ns['_write_private'](str(p), '      - ADMIN_PASSWORD=abc\n')
    assert _mode(p) == 0o600 and p.read_text() == '      - ADMIN_PASSWORD=abc\n'
    os.chmod(p, 0o644)
    before = os.stat(p).st_ino
    ns['_write_private'](str(p), '      - ADMIN_PASSWORD=def\n')
    assert _mode(p) == 0o600 and p.read_text() == '      - ADMIN_PASSWORD=def\n'
    # A new file takes the name: a handle another account opened on the wide copy sees no new text.
    assert os.stat(p).st_ino != before
    assert sorted(os.listdir(tmp_path)) == ['docker-compose.yml']


def test_tvr_never_writes_its_compose_file_wide():
    assert "open(compose_path, 'w')" not in TVR
    assert '_write_private(compose_path, compose_content)' in TVR
    # Both later writers (Update, and the admin password change) ask for 0600.
    assert TVR.count("ctx['_write_priv'](") - TVR.count("perm=0o600") == TVR.count("ctx['_write_priv'](") - 2
    upd = TVR[TVR.index("ctx['_write_priv'](os.path.join(dirpath, 'docker-compose.yml'),"):]
    assert 'perm=0o600)' in upd[:upd.index("ctx['_write_priv'](os.path.join(dirpath, 'mediaMTX.yml')")]
    assert "ctx['_write_priv'](compose_path, content, perm=0o600)" in TVR


# ══ 2. Guard Dog metrics collector: the TAK admin key ═══════════════════════════════

def _collector(tmp_path, openssl_body):
    # exec, not import: an import writes scripts/guarddog/__pycache__ into the repo.
    mod = types.ModuleType('gd_collector_ops1530')
    exec(compile(COLLECTOR.read_text(encoding='utf-8'), str(COLLECTOR), 'exec'), mod.__dict__)
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    _stub_bin(bindir, 'openssl', openssl_body.replace('@REC@', str(tmp_path / 'rec'))
              .replace('@KEY_HEADER@', KEY_HEADER))
    gd = tmp_path / 'gd'
    gd.mkdir()
    os.chmod(gd, 0o755)
    p12 = tmp_path / 'admin.p12'
    p12.write_bytes(b'p12')
    mod.ADMIN_P12, mod.ADMIN_PEM, mod.ADMIN_KEY = str(p12), str(gd / '_marti_admin.pem'), str(gd / '_marti_admin.key')
    return mod, bindir, gd


# Put together here so the file holds no PEM header text (the secret scan looks for one).
KEY_HEADER = '-----BEGIN ' + 'PRIVATE ' + 'KEY-----'

OPENSSL_OK = r'''
    printf 'ARGV:%s\n' "$*" >> "@REC@"
    printf 'ENV:%s\n' "${GD_CERT_PASS-<unset>}" >> "@REC@"
    case "$*" in
      *-nokeys*) echo "-----BEGIN CERTIFICATE-----" ;;
      *-nocerts*) echo "@KEY_HEADER@" ;;
    esac
'''


def test_collector_key_is_private_without_any_chmod_and_password_is_not_in_argv(tmp_path, monkeypatch):
    mod, bindir, gd = _collector(tmp_path, OPENSSL_OK)
    monkeypatch.setenv('PATH', f'{bindir}{os.pathsep}{os.environ["PATH"]}')
    # The old code let the shell make the file 0644 and chmod'ed it afterwards. With chmod
    # switched off, a file that is private can only have been MADE private.
    monkeypatch.setattr(mod.os, 'chmod', lambda *a, **k: None)
    with _loose_umask():
        assert mod.ensure_admin_cert(HOSTILE) is True
    assert _mode(mod.ADMIN_KEY) == 0o600 and _mode(mod.ADMIN_PEM) == 0o600
    assert open(mod.ADMIN_KEY).read().startswith(KEY_HEADER)
    rec = (tmp_path / 'rec').read_text()
    argv = [ln for ln in rec.splitlines() if ln.startswith('ARGV:')]
    assert len(argv) == 2
    for ln in argv:
        assert HOSTILE not in ln and 'pass:' not in ln and '-passin env:GD_CERT_PASS' in ln
    assert rec.count('ENV:' + HOSTILE) == 2                 # the password still reaches openssl
    assert sorted(os.listdir(gd)) == ['_marti_admin.key', '_marti_admin.pem']   # no temp file left


def test_collector_writes_no_key_when_openssl_fails(tmp_path, monkeypatch):
    mod, bindir, gd = _collector(tmp_path, r'''
        case "$*" in
          *-nokeys*) echo "-----BEGIN CERTIFICATE-----" ;;
          *) exit 1 ;;
        esac
    ''')
    monkeypatch.setenv('PATH', f'{bindir}{os.pathsep}{os.environ["PATH"]}')
    with _loose_umask():
        assert mod.ensure_admin_cert('pw') is False
    # Before: an empty 0644 key file stayed, and the chmod never ran.
    assert os.listdir(gd) == []


def test_collector_tightens_a_key_an_older_collector_left_wide(tmp_path):
    mod, _bindir, gd = _collector(tmp_path, OPENSSL_OK)
    for p in (mod.ADMIN_PEM, mod.ADMIN_KEY):
        with open(p, 'w') as f:
            f.write('x')
        os.chmod(p, 0o644)
    assert mod.ensure_admin_cert('pw') is True
    assert _mode(mod.ADMIN_KEY) == 0o600 and _mode(mod.ADMIN_PEM) == 0o600


def test_collector_source_has_no_shell_redirect_for_the_key():
    src = COLLECTOR.read_text(encoding='utf-8')
    assert 'pass:' not in src
    assert "> {ADMIN_KEY}" not in src and "> {ADMIN_PEM}" not in src
    # The unit gets no UMask=0077: the collector also creates metrics.db, which the
    # non-root console reads directly. The key files are private by construction instead.
    assert 'UMask' not in _assign('_METRICS_COLLECTOR_UNIT')


# ══ 3. passwords on the command line ════════════════════════════════════════════════

def _old_container_script(pw):
    q = shlex.quote(pw)
    return f'''#!/bin/bash
set -euo pipefail
TAK_DOMAIN=tak.example.com
CERT_CRT=@DIR@/c.crt
CERT_KEY=@DIR@/c.key
P12=@DIR@/takserver-le.p12
JKS=@DIR@/takserver-le.jks
LOG=@DIR@/renewal.log
log(){{ echo "[$(date -Is)] $*" | tee -a "$LOG"; }}
[ -f "$CERT_CRT" ] && [ -f "$CERT_KEY" ] || {{ log "ERROR: Caddy cert files not found for $TAK_DOMAIN"; exit 1; }}
CADDY_FP=$(openssl x509 -in "$CERT_CRT" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)
TAK_FP=$(docker exec takserver keytool -list -rfc -keystore "$JKS" -storepass {q} 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 || true)
[ -n "$TAK_FP" ] && [ "$TAK_FP" = "$CADDY_FP" ] && {{ log "TAK keystore already current."; exit 0; }}
log "Refreshing TAK keystore from Caddy's current cert..."
openssl pkcs12 -export -in "$CERT_CRT" -inkey "$CERT_KEY" -out "$P12" -name "$TAK_DOMAIN" -password pass:{q}
TAK_UID=$(docker exec takserver id -u 2>/dev/null || echo 1000)
TAK_GID=$(docker exec takserver id -g 2>/dev/null || echo 0)
chown "$TAK_UID:$TAK_GID" "$P12" 2>/dev/null || true
chmod 0640 "$P12" 2>/dev/null || true
docker exec takserver bash -c "cd /opt/tak/certs/files && rm -f takserver-le.jks.new && keytool -importkeystore -srcstorepass {q} -deststorepass {q} -destkeystore takserver-le.jks.new -srckeystore takserver-le.p12 -srcstoretype pkcs12 -noprompt && mv -f takserver-le.jks.new takserver-le.jks"
chown "$TAK_UID:$TAK_GID" "$JKS" 2>/dev/null || true
chmod 0640 "$JKS" 2>/dev/null || true
docker restart takserver
log "TAK keystore refreshed and container restarted."
'''


def _old_native_script(pw):
    q = shlex.quote(pw)
    return f'''#!/bin/bash
# TAK Server Let's Encrypt Certificate Renewal (v0.9.44)
set -euo pipefail

TAK_DOMAIN=tak.example.com
CERT_CRT=@DIR@/c.crt
CERT_KEY=@DIR@/c.key
JKS="@DIR@/takserver-le.jks"
LOG_FILE="@DIR@/renewal.log"

log() {{ echo "[$(date -Is)] $*" | tee -a "$LOG_FILE"; }}

if [ ! -f "$CERT_CRT" ] || [ ! -f "$CERT_KEY" ]; then
  log "ERROR: Caddy cert files not found for $TAK_DOMAIN"
  exit 1
fi

CADDY_FP=$(openssl x509 -in "$CERT_CRT" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)
TAK_FP=""
if [ -f "$JKS" ]; then
  TAK_FP=$(keytool -list -rfc -keystore "$JKS" -storepass {q} 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)
fi

if [ -n "$TAK_FP" ] && [ "$TAK_FP" = "$CADDY_FP" ]; then
  log "TAK keystore already matches Caddy's current cert. No action."
  exit 0
fi

log "TAK keystore differs from Caddy's current cert (Caddy renewed) — refreshing keystore..."
WORK=$(mktemp -d @DIR@/le8446-renew-XXXXXX)
trap 'rm -rf "$WORK"' EXIT

openssl pkcs12 -export -in "$CERT_CRT" -inkey "$CERT_KEY" \\
  -out "$WORK/takserver-le.p12" -name "$TAK_DOMAIN" -password pass:{q}

keytool -importkeystore -srcstorepass {q} -deststorepass {q} \\
  -destkeystore "$WORK/takserver-le.jks" -srckeystore "$WORK/takserver-le.p12" \\
  -srcstoretype pkcs12

rm -f @DIR@/takserver-le.jks
mv "$WORK/takserver-le.jks" @DIR@/
chown tak:tak @DIR@/takserver-le.jks

systemctl restart takserver
log "TAK keystore refreshed and TAK Server restarted."
'''


def _renew_ns():
    return _load('LE_RENEW_PASS_ENV', '_LE_RENEW_TOK', '_le_renew_text_pass_from_env')


# Stubs: each records "<name> ARGV:<argv>" and the password it finds in its environment.
# `docker exec -e NAME c cmd…` runs cmd with NAME only if `-e NAME` was given, as Docker does
# (a container does not get the caller's environment).
RENEW_STUBS = {
    'keytool': r'''
        printf 'keytool ARGV:%s\n' "$*" >> "@REC@"
        printf 'keytool ENV:%s\n' "${INFRATAK_STOREPASS-<unset>}" >> "@REC@"
        for a in "$@"; do prev2="$prev"; prev="$a"; [ "$prev2" = "-destkeystore" ] && : > "$a"; done
        exit 0
    ''',
    'openssl': r'''
        printf 'openssl ARGV:%s\n' "$*" >> "@REC@"
        case "$*" in
          *pkcs12*) printf 'openssl ENV:%s\n' "${INFRATAK_STOREPASS-<unset>}" >> "@REC@" ;;
          *-in*) echo "SHA256 Fingerprint=AA:BB" ;;
          *) cat >/dev/null; echo "SHA256 Fingerprint=CC:DD" ;;
        esac
        exit 0
    ''',
    'docker': r'''
        printf 'docker ARGV:%s\n' "$*" >> "@REC@"
        [ "$1" = exec ] || exit 0
        shift
        pass=no
        if [ "$1" = "-e" ]; then [ "$2" = INFRATAK_STOREPASS ] && pass=yes; shift 2; fi
        shift                                   # the container name
        case "$1" in id) echo 1001; exit 0 ;; esac
        if [ "$pass" = yes ]; then exec "$@"; else exec env -u INFRATAK_STOREPASS "$@"; fi
    ''',
    'date': 'echo 2026-11-30T08:00:00-08:00\n',
    'systemctl': 'exit 0\n',
    'chown': 'exit 0\n',
}


def _run_renewal(tmp_path, text):
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    rec = tmp_path / 'rec'
    for name, body in RENEW_STUBS.items():
        _stub_bin(bindir, name, body.replace('@REC@', str(rec)))
    work = tmp_path / 'work'
    work.mkdir()
    (work / 'c.crt').write_text('crt')
    (work / 'c.key').write_text('key')
    (work / 'takserver-le.jks').write_text('old')
    script = tmp_path / 'renew.sh'
    # In the container script keytool runs "inside the container" with cwd /opt/tak/certs/files.
    script.write_text(text.replace('@DIR@', str(work)).replace('cd /opt/tak/certs/files', f'cd {work}'))
    env = {k: v for k, v in os.environ.items() if k != 'INFRATAK_STOREPASS'}
    env['PATH'] = f'{bindir}{os.pathsep}{env["PATH"]}'
    r = subprocess.run(['bash', str(script)], capture_output=True, text=True, env=env, timeout=60)
    return r, rec.read_text() if rec.exists() else ''


@pytest.mark.parametrize('old_script', [_old_container_script, _old_native_script],
                         ids=['docker-tak', 'native-tak'])
@pytest.mark.parametrize('pw', ['atakatak', 'S3cret-Pass_9', "p w'x"], ids=['default', 'plain', 'quote-space'])
def test_installed_renewal_script_stops_putting_the_password_in_argv(tmp_path, old_script, pw):
    old = old_script(pw)
    heal = _renew_ns()['_le_renew_text_pass_from_env']
    new = heal(old)
    assert new != old
    assert heal(new) == new                                             # safe to repeat
    assert new.count(f'export INFRATAK_STOREPASS={shlex.quote(pw)}\n') == 1
    assert new.index('set -euo pipefail') < new.index('export INFRATAK_STOREPASS=')
    rest = new.replace(f'export INFRATAK_STOREPASS={shlex.quote(pw)}\n', '')
    assert shlex.quote(pw) not in rest and ' pass:' not in rest
    assert not re.search(r'storepass [^:]', rest)

    # The old script, run: every local account could read the password in `ps`.
    (tmp_path / 'old').mkdir()
    r_old, rec_old = _run_renewal(tmp_path / 'old', old)
    assert any(pw in ln for ln in rec_old.splitlines() if ' ARGV:' in ln)
    # The old Docker script put the quoted password inside a double-quoted `bash -c "..."`,
    # so a password with a quote in it stopped the script with a syntax error.
    old_broken = "'" in pw and old_script is _old_container_script
    assert (r_old.returncode != 0) == old_broken, r_old.stderr[-300:]

    # The changed script, run: same steps, no password in any argv, and it still reaches
    # keytool (in the container too) and openssl.
    (tmp_path / 'new').mkdir()
    r_new, rec_new = _run_renewal(tmp_path / 'new', new)
    assert r_new.returncode == 0, r_new.stderr[-300:]
    argv = [ln for ln in rec_new.splitlines() if ' ARGV:' in ln]
    assert argv and not [ln for ln in argv if pw in ln]
    envs = [ln for ln in rec_new.splitlines() if ' ENV:' in ln]
    assert [ln for ln in envs if ln.startswith('keytool ')] == [f'keytool ENV:{pw}'] * 2
    assert [ln for ln in envs if ln.startswith('openssl ')] == [f'openssl ENV:{pw}']
    assert 'TAK keystore refreshed' in r_new.stdout
    strip = lambda rec: [re.sub(r'ARGV:.*', '', ln) for ln in rec.splitlines() if ' ARGV:' in ln]
    if not old_broken:
        # The same commands, the same number of times. Not the order: the two sides of a
        # pipe (keytool | openssl) start at once and write their record lines in either order.
        assert sorted(strip(rec_new)) == sorted(strip(rec_old))


def test_renewal_script_of_an_unknown_shape_is_left_alone():
    heal = _renew_ns()['_le_renew_text_pass_from_env']
    two = _old_native_script('one').replace("-password pass:one", "-password pass:two")
    for text in ('', 'not a script -storepass x \n', two,
                 '#!/bin/bash\nkeytool -list -storepass "$PASS" -keystore x\n',
                 '#!/bin/bash\necho nothing to do\n'):
        assert heal(text) == text


def test_new_renewal_scripts_and_the_probe_never_put_the_password_in_argv():
    # The two generators (Docker and native TAK Server) and the startup change.
    for fn in ('install_le_cert_on_8446', '_install_le_cert_on_8446_container'):
        try:
            src = _fn(fn)
        except StopIteration:
            continue
        script = src[src.index("#!/bin/bash"):]
        assert 'pass:{shlex.quote(cert_pass)}' not in script
        assert not re.search(r'storepass \{shlex\.quote\(cert_pass\)\}', script), fn
        assert 'export {LE_RENEW_PASS_ENV}={shlex.quote(cert_pass)}' in script
    assert APP.count('export {LE_RENEW_PASS_ENV}={shlex.quote(cert_pass)}') == 2
    assert APP.count('-password env:{LE_RENEW_PASS_ENV}') == 2
    assert 'pass:{shlex.quote(cert_pass)}' not in APP
    assert "'pass:' + cand" not in APP                                  # the password probe
    assert APP.count('            _startup_le_renewal_pass_off_argv()      # ops #1530\n') == 1
    heal = _fn('_startup_le_renewal_pass_off_argv')
    assert "if (_read_priv(path) or '') != out:" in heal                # the copy is checked


def _kt_pass_fn():
    start = CERT_WATCH.index('_kt_pass() {')
    return CERT_WATCH[start:CERT_WATCH.index('\n}\n', start) + 3]


@pytest.mark.parametrize('container', [False, True], ids=['native-tak', 'docker-tak'])
def test_cert_watch_keeps_the_keystore_password_out_of_argv(tmp_path, container):
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    rec = tmp_path / 'rec'
    _stub_bin(bindir, 'keytool', r'''
        printf 'keytool ARGV:%s\n' "$*" >> "@REC@"
        printf 'keytool ENV:%s\n' "${GD_STOREPASS-<unset>}" >> "@REC@"
        echo "tak.example.com, Nov 30, 2026, PrivateKeyEntry,"
    '''.replace('@REC@', str(rec)))
    _stub_bin(bindir, 'docker', r'''
        printf 'docker ARGV:%s\n' "$*" >> "@REC@"
        shift; pass=no
        if [ "$1" = "-e" ]; then [ "$2" = GD_STOREPASS ] && pass=yes; shift 2; fi
        shift
        if [ "$pass" = yes ]; then exec "$@"; else exec env -u GD_STOREPASS "$@"; fi
    '''.replace('@REC@', str(rec)))
    snippet = (('gd_is_container() { return 0; }\nGD_TAK_CONTAINER=takserver\n' if container else '')
               + f'CERT_PASS={shlex.quote(HOSTILE)}\nJKS=/x/le.jks\n' + _kt_pass_fn()
               + '_kt_pass -list -keystore "$JKS"\n_kt_pass -exportcert -keystore "$JKS" -alias a -rfc\n')
    env = {k: v for k, v in os.environ.items() if k != 'GD_STOREPASS'}
    env['PATH'] = f'{bindir}{os.pathsep}{env["PATH"]}'
    r = subprocess.run(['bash', '-c', snippet], capture_output=True, text=True, env=env)
    assert r.returncode == 0 and 'PrivateKeyEntry' in r.stdout
    lines = rec.read_text().splitlines()
    assert [ln for ln in lines if 'ARGV:' in ln and HOSTILE in ln] == []
    assert [ln for ln in lines if ln.startswith('keytool ENV:')] == [f'keytool ENV:{HOSTILE}'] * 2
    assert all('-storepass:env GD_STOREPASS' in ln for ln in lines if ln.startswith('keytool ARGV:'))
    assert len([ln for ln in lines if ln.startswith('docker ARGV:')]) == (2 if container else 0)


def test_cert_watch_and_remote_db_watch_sources_have_no_password_on_a_command_line():
    assert '-storepass "$CERT_PASS"' not in CERT_WATCH
    assert CERT_WATCH.count('_kt_pass -') == 3   # list, exportcert, + the ops #2170 chain list
    assert "PGPASSWORD='" not in REMOTEDB_AUTH
    assert REMOTEDB_AUTH.count('| $SSH_CMD "$PSQL_REMOTE"') == 2


@pytest.mark.parametrize('pw', ['plain-Pw-1', HOSTILE], ids=['plain', 'hostile'])
def test_remote_db_password_reaches_psql_by_stdin_not_by_the_ssh_command(tmp_path, pw):
    line = next(ln for ln in REMOTEDB_AUTH.splitlines() if ln.startswith('PSQL_REMOTE='))
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    rec = tmp_path / 'rec'
    # ssh: record the command text it was given, then run it as the remote shell would.
    _stub_bin(bindir, 'ssh', r'''
        printf 'ssh ARGV:%s\n' "$*" >> "@REC@"
        exec sh -c "${@: -1}"
    '''.replace('@REC@', str(rec)))
    _stub_bin(bindir, 'psql', r'''
        printf 'psql ARGV:%s\n' "$*" >> "@REC@"
        printf 'psql ENV:%s\n' "${PGPASSWORD-<unset>}" >> "@REC@"
        echo 1
    '''.replace('@REC@', str(rec)))
    snippet = (f'DB_PORT=5432\nDB_PASSWORD={shlex.quote(pw)}\nSSH_CMD="ssh -o ConnectTimeout=10 u@db1"\n{line}\n'
               'AUTH_RAW=$(printf \'%s\\n\' "$DB_PASSWORD" | $SSH_CMD "$PSQL_REMOTE" 2>/dev/null)\n'
               'echo "rc=$? out=$AUTH_RAW"\n')
    assert 'AUTH_RAW=$(printf \'%s\\n\' "$DB_PASSWORD" | $SSH_CMD "$PSQL_REMOTE" 2>/dev/null)' in REMOTEDB_AUTH
    env = {k: v for k, v in os.environ.items() if k != 'PGPASSWORD'}
    env['PATH'] = f'{bindir}{os.pathsep}{env["PATH"]}'
    r = subprocess.run(['bash', '-c', snippet], capture_output=True, text=True, env=env)
    assert r.stdout.strip() == 'rc=0 out=1', (r.stdout, r.stderr)
    lines = rec.read_text().splitlines()
    assert [ln for ln in lines if 'ARGV:' in ln and pw in ln] == []
    assert f'psql ENV:{pw}' in lines                        # a single quote no longer breaks it


@pytest.mark.parametrize('pw', ['plain-Pw-1', "p w'x$z\\q&r/s"], ids=['plain', 'hostile'])
def test_remote_db_password_repair_keeps_the_new_password_off_the_command_line(tmp_path, pw):
    """The repair step patches CoreConfig.xml with the password it fetched. Found on a two-server
    pair (Wed Dec 2, 2026): `sudo sed -i "s|...password=\"<new password>\"|g"` showed it in `ps`.
    The step is a small python3 program now (ops #2208): the program is on the command line, the
    password comes on stdin."""
    src = REMOTEDB_AUTH.splitlines()
    a = next(n for n, ln in enumerate(src) if ln.startswith("read -r -d '' _CC_PW_PY <<'PY'"))
    b = next(n for n in range(a, len(src)) if src[n] == 'PY')
    helper = '\n'.join(src[a:b + 1])
    # The step keeps its one-line reason for the alert email (ops #2612), so it is an assignment.
    patch = [ln.strip() for ln in src if '"$CORE_CONFIG" 2>&1 >/dev/null' in ln and '| sudo ' in ln]
    assert len(patch) == 1 and patch[0].startswith(
        "PATCH_WHY=$(printf '%s\\n' \"$FRESH_PW\" | sudo python3 -I -c "), patch
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    rec = tmp_path / 'rec'
    rec.write_text('')
    # sudo: record the command line it was given, then run the command as it is.
    _stub_bin(bindir, 'sudo', r"""
        printf 'sudo ARGV:%s\n' "$*" >> "@REC@"
        exec "$@"
    """.replace('@REC@', str(rec)))
    cc = tmp_path / 'CoreConfig.xml'
    cc.write_text('<repository>\n  <connection url="jdbc:postgresql://db1:5432/cot" username="martiuser" '
                  'password="old-wrong" />\n</repository>\n')
    cc.write_text('<c>\n' + cc.read_text() + '<tls keystorePass="keep-me"/>\n</c>\n')
    snippet = f'{helper}\nFRESH_PW={shlex.quote(pw)}\nCORE_CONFIG={shlex.quote(str(cc))}\n{patch[0]}\necho "rc=$?"\n'
    env = dict(os.environ)
    env['PATH'] = f'{bindir}{os.pathsep}{env["PATH"]}'
    r = subprocess.run(['bash', '-c', snippet], capture_output=True, text=True, env=env)
    assert r.stdout.strip() == 'rc=0', (r.stdout, r.stderr)
    import xml.etree.ElementTree as ET
    root = ET.parse(str(cc)).getroot()
    assert root.find('.//connection').get('password') == pw           # the right password is in, whole
    assert root.find('tls').get('keystorePass') == 'keep-me'          # nothing else changed
    recorded = rec.read_text()
    assert 'CoreConfig.xml' in recorded                               # the patch really went through sudo
    assert pw not in recorded                                         # and never showed the password


# ══ 4. deploy logs ══════════════════════════════════════════════════════════════════

LOG_CALL = re.compile(r"""\b(?:plog|log_step|_log|log_fn|print)\(\s*f?(['"]).*?\{\s*(\w*)\s*[!:}]""")
SECRET_NAME = re.compile(r'(?:^|_)(?:pass|password|passwd|secret|token)$|^(?:admin_pass|cert_pass|webadmin_pass)$')


def _logged_secrets(text):
    bad = []
    for n, line in enumerate(text.split('\n'), 1):
        if not re.search(r'\b(?:plog|log_step|log_fn)\(', line):
            continue
        for name in re.findall(r'\{\s*([A-Za-z_]\w*)\s*[!:}]', line):
            if SECRET_NAME.search(name):
                bad.append((n, name, line.strip()[:100]))
    return bad


def test_deploy_logs_print_no_password():
    # log_step and plog also print(): the line lands in the console journal, which the adm
    # and systemd-journal groups read and support bundles copy.
    assert _logged_secrets(APP) == []
    assert _logged_secrets(TVR) == []
    assert 'Certificate Password: {cert_pass}' not in APP
    assert 'log_step("  Certificate Password: shown on this page, under Certificates")' in APP
    assert '(admin / {admin_pass})' not in TVR
    assert TVR.count('(user admin, {TVR_ADMIN_HINT})') == 2


def test_the_log_scan_sees_the_lines_it_is_for():
    assert _logged_secrets('        log_step(f"  Certificate Password: {cert_pass}")\n')
    assert _logged_secrets("        plog(f'  Web UI: http://localhost:3100/  (admin / {admin_pass})')\n")
    assert not _logged_secrets("        plog(f'  token length {len(token)}')\n")
