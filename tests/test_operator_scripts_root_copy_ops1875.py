# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Scripts an operator runs as root come from the folder root owns (ops #1875).

On a console that does not run as root, the console user owns the console folder.
Root should run only files that root owns, so:

- the broker unpacks the operator scripts (OPERATOR_SCRIPTS) into its root-owned
  commit folder, next to its own code;
- a broker that an OLDER broker installed (Update Now: the older one unpacks with
  its own, shorter path list) adds the missing files itself at start;
- the console's text names the root-owned copy when the box has one;
- reset-console-password.sh works from that folder, runs nothing from the console
  folder as root, and writes auth.json without following a link there.
"""
import ast
import importlib.util
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import types

import pytest

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent
_spec = importlib.util.spec_from_file_location('root_layout_ops645', str(HERE / 'test_broker_root_layout_ops645.py'))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

B = base.B
gh = base.gh                     # the fake GitHub fixture of the root-layout tests
GOOD = base.GOOD
RESTORE = 'scripts/authentik-restore-dump.sh'
RESET = 'reset-console-password.sh'
OLD_PATHS = ('broker', 'selinux', 'scripts/guarddog')     # what a level 3 broker unpacks
needs_git = pytest.mark.skipif(not base.GIT, reason='git not installed')


def _commit_with_scripts(c, marker='# with operator scripts\n'):
    """A dev commit that has the operator scripts, pushed to the fake GitHub."""
    (c.work / 'scripts' / 'guarddog').mkdir(parents=True, exist_ok=True)
    (c.work / 'scripts' / 'guarddog' / 'tak-disk-watch.sh').write_text('#!/bin/bash\n')
    (c.work / RESTORE).write_text('#!/bin/bash\necho restore from GitHub\n')
    (c.work / 'scripts' / 'other.sh').write_text('echo not archived\n')
    (c.work / RESET).write_text('#!/bin/bash\necho reset from GitHub\n')
    base._g(c.work, 'checkout', '-q', 'dev')
    commit = base._commit(c.work, GOOD + marker, 'operator scripts')
    base._g(c.work, 'push', '-q', str(c.remote), 'dev')
    return commit


def _modes_ok(dest):
    for root, dirs, files in os.walk(dest):
        for n in dirs:
            assert os.stat(os.path.join(root, n)).st_mode & 0o777 == 0o755
        for n in files:
            assert os.stat(os.path.join(root, n)).st_mode & 0o777 == 0o644


# --- the broker unpacks them ------------------------------------------------------------

def test_the_operator_scripts_are_on_the_archive_list_and_in_the_repo():
    assert B.OPERATOR_SCRIPTS == (RESTORE, RESET)
    for rel in B.OPERATOR_SCRIPTS:
        assert rel in B._ARCHIVE_PATHS
        assert (REPO / rel).is_file(), rel
    assert set(OLD_PATHS) <= set(B._ARCHIVE_PATHS)


def test_security_level_went_up_so_an_older_broker_is_refused():
    """A level 3 commit has no root-owned copy of the scripts. Root refuses it, so the
    console cannot ask for it to make the copies go away."""
    assert B.BROKER_SECURITY_LEVEL >= 4
    src = (REPO / 'broker' / 'takwerx_broker.py').read_text()
    assert B._src_level(src) == (1, B.BROKER_SECURITY_LEVEL)


@pytest.mark.parametrize('rel', [RESTORE, RESET])
def test_an_operator_script_runs_nothing_from_the_console_folder(rel):
    """The rule beside OPERATOR_SCRIPTS: no venv python, no file sourced from the repo."""
    text = (REPO / rel).read_text()
    code = [ln for ln in text.splitlines() if not ln.lstrip().startswith('#')]
    for ln in code:
        assert '.venv/bin/' not in ln, ln
        assert not ln.lstrip().startswith(('source ', '. "$', '. $')), ln


@needs_git
def test_install_unpacks_the_operator_scripts_root_owned(gh):
    commit = _commit_with_scripts(gh)
    dest = pathlib.Path(B._root_install(commit))
    assert (dest / RESTORE).read_text() == '#!/bin/bash\necho restore from GitHub\n'
    assert (dest / RESET).read_text() == '#!/bin/bash\necho reset from GitHub\n'
    assert not (dest / 'scripts' / 'other.sh').exists()
    assert not (dest / 'app.py').exists()
    _modes_ok(dest)
    cur = pathlib.Path(B.ROOT_CODE_CURRENT)
    assert (cur / RESTORE).is_file() and (cur / RESET).is_file()


@needs_git
def test_a_commit_without_the_scripts_still_installs(gh):
    """Rollback: this broker is asked for a commit from before the scripts were archived."""
    dest = pathlib.Path(B._root_install(gh.dev_head))
    assert (dest / 'broker' / 'takwerx_broker.py').exists()
    assert not (dest / RESTORE).exists() and not (dest / RESET).exists()


# --- a broker installed by an older broker completes its own folder ---------------------

@pytest.fixture
def old_install(gh, monkeypatch):
    """The commit folder as a level 3 broker leaves it: no operator scripts. Then the
    new broker runs from it as root."""
    commit = _commit_with_scripts(gh)
    real_paths = B._ARCHIVE_PATHS
    monkeypatch.setattr(B, '_ARCHIVE_PATHS', OLD_PATHS)
    dest = pathlib.Path(B._root_install(commit))
    monkeypatch.setattr(B, '_ARCHIVE_PATHS', real_paths)
    monkeypatch.setattr(B.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(B, '_installed_commit', lambda: commit)
    assert (dest / 'scripts' / 'guarddog').is_dir()
    assert not (dest / RESTORE).exists() and not (dest / RESET).exists()
    return types.SimpleNamespace(commit=commit, dest=dest, gh=gh)


@needs_git
def test_start_adds_the_files_an_older_broker_left_out(old_install):
    logs = []
    added = B._root_complete_tree(log=lambda v, s: logs.append((v, s)))
    assert sorted(added) == sorted([RESTORE, RESET])
    d = old_install.dest
    assert (d / RESTORE).read_text() == '#!/bin/bash\necho restore from GitHub\n'
    assert (d / RESET).read_text() == '#!/bin/bash\necho reset from GitHub\n'
    assert not (d / 'scripts' / 'other.sh').exists()
    _modes_ok(d)
    assert [v for v, _ in logs] == ['INFO'] and RESTORE in logs[0][1]
    assert not [n for n in os.listdir(d.parent) if n.startswith('.new-')]
    assert (d / 'broker' / 'takwerx_broker.py').read_text().startswith('BROKER_ROOT_LAYOUT = 1')
    # a second start has nothing to do
    assert B._root_complete_tree(log=lambda v, s: logs.append((v, s))) == []
    assert len(logs) == 1


@needs_git
def test_a_failure_is_logged_and_never_raised(old_install, monkeypatch):
    def boom(*a, **k):
        raise B.Denied('broker update: git archive failed: could not reach GitHub')
    monkeypatch.setattr(B, '_src_unpack', boom)
    logs = []
    assert B._root_complete_tree(log=lambda v, s: logs.append((v, s))) == []
    assert [v for v, _ in logs] == ['ERROR'] and 'could not reach GitHub' in logs[0][1]
    assert not (old_install.dest / RESTORE).exists()
    assert not [n for n in os.listdir(old_install.dest.parent) if n.startswith('.new-')]
    monkeypatch.setattr(B, '_src_unpack', lambda *a, **k: (_ for _ in ()).throw(OSError('disk full')))
    assert B._root_complete_tree(log=lambda v, s: logs.append((v, s))) == []
    assert 'disk full' in logs[-1][1]


@needs_git
def test_nothing_is_added_for_a_commit_that_has_no_such_files(gh, monkeypatch):
    dest = pathlib.Path(B._root_install(gh.dev_head))
    monkeypatch.setattr(B.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(B, '_installed_commit', lambda: gh.dev_head)
    logs = []
    assert B._root_complete_tree(log=lambda v, s: logs.append((v, s))) == []
    assert logs == [] and not (dest / RESET).exists()


def test_a_broker_in_the_console_folder_does_nothing(monkeypatch):
    monkeypatch.setattr(B, '_installed_commit', lambda: '')
    monkeypatch.setattr(B, '_src_git', lambda *a, **k: pytest.fail('must not touch git'))
    assert B._root_complete_tree(log=lambda v, s: pytest.fail('must not log')) == []


def test_serve_starts_the_completion_in_a_thread():
    """Never in the main thread: it fetches from GitHub, and the broker must answer first."""
    src = (REPO / 'broker' / 'takwerx_broker.py').read_text()
    serve = src[src.index('\ndef serve('):]
    assert 'threading.Thread(target=_root_complete_tree, daemon=True' in serve


# --- the console names the root-owned copy ----------------------------------------------

APP = (REPO / 'app.py').read_text(encoding='utf-8')


def _app_parts(*names):
    out = {}
    for node in ast.parse(APP).body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            out[node.name] = ast.get_source_segment(APP, node)
    assert set(out) == set(names), 'a name under test was renamed or removed'
    return out


def _console_ns(tmp_path, st=None):
    """_operator_script_path with a root folder in tmp_path. `st` fakes os.stat's answer
    (a test cannot make a file that root owns)."""
    fake_os = types.SimpleNamespace(path=os.path, stat=(lambda p: st(p)) if st else os.stat)
    ns = {'os': fake_os, 'BASE_DIR': '/opt/infratak', 'OPERATOR_SCRIPT_ROOT': str(tmp_path / 'current')}
    parts = _app_parts('_operator_script_path', '_ak_restore_hint')
    exec(parts['_operator_script_path'], ns)
    exec(parts['_ak_restore_hint'], ns)
    return ns


def _st(uid, mode):
    return lambda p: types.SimpleNamespace(st_uid=uid, st_mode=mode)


def test_app_and_broker_agree_on_the_folder():
    assert f"OPERATOR_SCRIPT_ROOT = '{B.ROOT_CODE_CURRENT}'" in APP
    assert B.ROOT_CODE_CURRENT == '/usr/local/lib/infratak-broker/current'


@pytest.mark.parametrize('rel', [RESTORE, RESET])
def test_root_owned_copy_is_named_when_it_is_there(tmp_path, rel):
    ns = _console_ns(tmp_path, _st(0, stat.S_IFREG | 0o644))
    assert ns['_operator_script_path'](rel) == str(tmp_path / 'current' / rel)


@pytest.mark.parametrize('why,st', [
    ('owned by the console user', _st(1001, stat.S_IFREG | 0o644)),
    ('group can write it', _st(0, stat.S_IFREG | 0o664)),
    ('everyone can write it', _st(0, stat.S_IFREG | 0o646)),
    ('a folder', _st(0, stat.S_IFDIR | 0o755)),
])
def test_a_copy_root_does_not_fully_own_is_not_named(tmp_path, why, st):
    ns = _console_ns(tmp_path, st)
    assert ns['_operator_script_path'](RESTORE) == '/opt/infratak/' + RESTORE, why


def test_without_a_root_copy_the_console_folder_is_named(tmp_path):
    ns = _console_ns(tmp_path)                       # real os.stat: the file is not there
    assert ns['_operator_script_path'](RESTORE) == '/opt/infratak/' + RESTORE
    assert ns['_operator_script_path'](RESET) == '/opt/infratak/' + RESET


def test_a_real_file_the_test_user_owns_is_not_named(tmp_path):
    if os.geteuid() == 0:
        pytest.skip('root owns every file it makes')
    (tmp_path / 'current' / 'scripts').mkdir(parents=True)
    (tmp_path / 'current' / RESTORE).write_text('#!/bin/bash\n')
    ns = _console_ns(tmp_path)
    assert ns['_operator_script_path'](RESTORE) == '/opt/infratak/' + RESTORE


def test_failed_move_text_gives_the_root_owned_command(tmp_path):
    dump = '/var/lib/infratak-backups/authentik-family-move-20261203-201500/authentik.pgdump'
    ns = _console_ns(tmp_path, _st(0, stat.S_IFREG | 0o644))
    text = ns['_ak_restore_hint'](dump, '2026.8.7', '2026.11.0')
    assert f"As root on this box run: bash {tmp_path}/current/{RESTORE} {dump}." in text
    assert '/opt/infratak' not in text
    ns = _console_ns(tmp_path)
    text = ns['_ak_restore_hint'](dump, '2026.8.7', '2026.11.0')
    assert f"As root on this box run: bash /opt/infratak/{RESTORE} {dump}." in text


def test_uncheckable_hash_text_gives_the_root_owned_command(tmp_path, monkeypatch):
    pytest.importorskip('werkzeug')
    fips = importlib.util.spec_from_file_location('fips_gh137', str(HERE / 'test_password_hash_fips_gh137.py'))
    mod = importlib.util.module_from_spec(fips)
    fips.loader.exec_module(mod)
    g = {'hashlib': mod.hashlib,
         '_werkzeug_check_password_hash': mod.werkzeug_security.check_password_hash,
         '_werkzeug_generate_password_hash': mod.werkzeug_security.generate_password_hash,
         'save_auth': lambda a: None}
    exec(mod.SRC, g)

    def no_scrypt(*a, **kw):
        raise ValueError(mod.FIPS_ERROR)
    monkeypatch.setattr(mod.hashlib, 'scrypt', no_scrypt)
    g.update({k: v for k, v in _console_ns(tmp_path, _st(0, stat.S_IFREG | 0o644)).items()
              if k in ('_operator_script_path', 'os', 'BASE_DIR', 'OPERATOR_SCRIPT_ROOT')})
    msg = g['stored_hash_unusable'](mod.SCRYPT_HASH)
    assert f"As root run: bash {tmp_path}/current/{RESET}" in msg
    assert 'sudo ./reset-console-password.sh' not in msg


@pytest.mark.parametrize('doc', ['README.md', 'docs/RECOVERY.md', 'docs/INSTALL.md'])
def test_docs_give_the_root_owned_command_first(doc):
    text = (REPO / doc).read_text()
    root_cmd = text.find('sudo bash /usr/local/lib/infratak-broker/current/reset-console-password.sh')
    assert root_cmd != -1, doc
    assert root_cmd < text.find('sudo ./reset-console-password.sh'), doc
    if doc == 'docs/RECOVERY.md':
        assert 'R=/usr/local/lib/infratak-broker/current/scripts/authentik-restore-dump.sh' in text
        assert '## Scripts you run as root' in text


# --- reset-console-password.sh ----------------------------------------------------------

bash = shutil.which('bash')
needs_bash = pytest.mark.skipif(not bash or os.geteuid() == 0,
                                reason='needs bash and a user that is not root')
PW = 'Long-enough-12'


class _Box:
    """A console folder, a root code folder with the script in it, and a fake systemctl."""

    def __init__(self, tmp, unit=True, config_dir=None):
        self.install = tmp / 'infratak'
        (self.install / '.venv' / 'bin').mkdir(parents=True)
        self.venv_ran = tmp / 'venv-python-ran'
        py = self.install / '.venv' / 'bin' / 'python3'
        py.write_text('#!/bin/sh\necho ran >> "%s"\nexec "%s" "$@"\n' % (self.venv_ran, sys.executable))
        py.chmod(0o755)
        self.lib = tmp / 'lib' / 'infratak-broker'
        commit = self.lib / ('ab' * 20)
        commit.mkdir(parents=True)
        (self.lib / 'current').symlink_to(commit.name)
        self.root_copy = self.lib / 'current' / RESET
        shutil.copy(REPO / RESET, commit / RESET)
        self.repo_copy = self.install / RESET
        shutil.copy(REPO / RESET, self.repo_copy)
        self.bin = tmp / 'bin'
        self.bin.mkdir()
        self.restarts = tmp / 'restarts'
        lines = ['# /etc/systemd/system/takwerx-console.service', '[Service]',
                 f'WorkingDirectory={self.install}']
        if config_dir:
            lines.append(f'Environment=CONFIG_DIR={config_dir}')
        unit_text = '\n'.join(lines)
        sc = self.bin / 'systemctl'
        sc.write_text('#!/bin/sh\n'
                      'if [ "$1" = cat ]; then %s; fi\n'
                      'if [ "$1" = restart ]; then echo "$2" >> "%s"; fi\n'
                      % (("cat <<'EOF'\n" + unit_text + "\nEOF\nexit 0") if unit else 'exit 1', self.restarts))
        sc.chmod(0o755)
        self.env = dict(os.environ, PATH=f'{self.bin}:/usr/bin:/bin',
                        RESET_PW_ROOT_COPY_DIR=str(self.lib), RESET_PW_PYTHON=sys.executable)

    def run(self, script, pw=PW, confirm=None, cwd=None):
        return subprocess.run([bash, str(script)], input='%s\n%s\n' % (pw, pw if confirm is None else confirm),
                              capture_output=True, text=True, timeout=120, env=self.env,
                              cwd=str(cwd or self.bin))


def _check(auth_file, pw):
    security = pytest.importorskip('werkzeug.security')
    data = json.loads(auth_file.read_text())
    assert data['password_min_len_ok'] is True and data['created'].endswith('Z')
    assert data['password_hash'].startswith('pbkdf2:sha256:1000000$')
    assert security.check_password_hash(data['password_hash'], pw)
    assert not security.check_password_hash(data['password_hash'], pw + 'x')
    assert stat.S_IMODE(auth_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(auth_file.parent.stat().st_mode) == 0o700


@needs_bash
@pytest.mark.parametrize('pw', [PW, 'pässwörd mit $dollar "quote" \\ und `tick`', "it's-a-long-one 'q'"])
def test_reset_from_the_root_copy_writes_the_console_s_auth_file(tmp_path, pw):
    box = _Box(tmp_path)
    r = box.run(box.root_copy, pw)
    assert r.returncode == 0, r.stdout + r.stderr
    _check(box.install / '.config' / 'auth.json', pw)
    assert f'(install: {box.install})' in r.stdout
    assert box.restarts.read_text().split() == ['takwerx-console']
    assert not box.venv_ran.exists()                 # the console's venv python never ran
    assert not (box.lib / 'current' / '.config').exists()
    assert pw not in r.stdout + r.stderr


@needs_bash
def test_reset_from_the_root_copy_uses_the_config_dir_the_unit_pins(tmp_path):
    pinned = tmp_path / 'elsewhere' / '.config'
    box = _Box(tmp_path, config_dir=pinned)
    r = box.run(box.root_copy)
    assert r.returncode == 0, r.stdout + r.stderr
    _check(pinned / 'auth.json', PW)
    assert not (box.install / '.config').exists()


@needs_bash
def test_root_copy_without_a_console_service_changes_nothing(tmp_path):
    box = _Box(tmp_path, unit=False)
    r = box.run(box.root_copy)
    assert r.returncode != 0
    assert 'takwerx-console service was not found' in r.stdout
    assert not (box.install / '.config').exists()


@needs_bash
def test_reset_from_the_console_folder_still_works_and_runs_no_venv_python(tmp_path):
    box = _Box(tmp_path)
    r = box.run(box.repo_copy, cwd=box.install)
    assert r.returncode == 0, r.stdout + r.stderr
    _check(box.install / '.config' / 'auth.json', PW)
    assert not box.venv_ran.exists()


@needs_bash
def test_a_copy_in_another_clone_is_still_refused(tmp_path):
    box = _Box(tmp_path)
    stale = tmp_path / 'stale-clone'
    (stale / '.venv').mkdir(parents=True)
    shutil.copy(REPO / RESET, stale / RESET)
    r = box.run(stale / RESET)
    assert r.returncode != 0 and f'the console runs from {box.install}' in r.stdout
    assert not (stale / '.config').exists() and not (box.install / '.config').exists()


@needs_bash
def test_a_link_planted_at_auth_json_is_replaced_not_followed(tmp_path):
    box = _Box(tmp_path)
    victim = tmp_path / 'victim.txt'
    victim.write_text('root-only file\n')
    cfg = box.install / '.config'
    cfg.mkdir()
    (cfg / 'auth.json').symlink_to(victim)
    (cfg / '.auth.json.new').symlink_to(victim)
    r = box.run(box.root_copy)
    assert r.returncode == 0, r.stdout + r.stderr
    assert victim.read_text() == 'root-only file\n'
    assert not (cfg / 'auth.json').is_symlink() and not (cfg / '.auth.json.new').exists()
    _check(cfg / 'auth.json', PW)


@needs_bash
@pytest.mark.parametrize('pw,confirm,say', [
    ('a' * 11, None, 'at least 12 characters'),
    ('', None, 'cannot be empty'),
    (PW, PW + 'x', 'do not match'),
])
def test_bad_input_changes_nothing(tmp_path, pw, confirm, say):
    box = _Box(tmp_path)
    cfg = box.install / '.config'
    cfg.mkdir()
    (cfg / 'auth.json').write_text('{"password_hash": "old"}')
    r = box.run(box.root_copy, pw, confirm)
    assert r.returncode != 0 and say in r.stdout
    assert (cfg / 'auth.json').read_text() == '{"password_hash": "old"}'
    assert not box.restarts.exists()


@needs_bash
def test_a_python_that_fails_changes_nothing(tmp_path):
    box = _Box(tmp_path)
    bad = tmp_path / 'badpython'
    bad.write_text('#!/bin/sh\nexit 3\n')
    bad.chmod(0o755)
    box.env['RESET_PW_PYTHON'] = str(bad)
    r = box.run(box.root_copy)
    assert r.returncode != 0 and 'could not make the password hash' in r.stdout
    assert not (box.install / '.config' / 'auth.json').exists()


def test_as_root_the_script_uses_fixed_places_and_writes_as_the_console_user():
    """What a test user cannot run: the root branch. Read it in the text."""
    text = (REPO / RESET).read_text()
    head = text[:text.index('unit_value() {')]
    assert 'ROOT_COPY_DIR=/usr/local/lib/infratak-broker\n' in head
    assert 'PYTHON=/usr/bin/python3\n' in head
    guard = head[head.index('if [ "$(id -u)" != 0 ]; then'):]
    assert 'RESET_PW_ROOT_COPY_DIR' in guard and 'RESET_PW_PYTHON' in guard
    assert 'RESET_PW_' not in text.replace(guard[:guard.index('\nfi\n')], '')   # nowhere else
    assert '"$PYTHON" -I -c' in text
    # as the console user, in its own session, with no terminal on any descriptor
    assert ('WRITE_OUT=$(printf \'%s\\n\' "$AUTH_JSON" | setsid -w runuser -u "$CONSOLE_USER" -- \\\n'
            '        /bin/sh -c "$WRITE_AUTH" sh "$CONFIG_DIR" 2>&1) || WRITE_RC=$?') in text
    assert 'if [ "$(id -u)" = 0 ] && [ "$CONSOLE_USER" != root ]; then' in text
    assert 'generate_password_hash' not in text and 'werkzeug.security' not in text
