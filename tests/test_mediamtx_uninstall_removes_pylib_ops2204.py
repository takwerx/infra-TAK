"""Uninstalling the MediaMTX module removes /opt/mediamtx-webeditor-pylib (ops #2204).

Before: POST /api/mediamtx/uninstall removed the editor dir, the services, the binary and the config,
but not the editor's Python packages (`/opt/mediamtx-webeditor-pylib`, 9.9 MB), which the deploy makes
outside the editor dir. They stayed on the box for good.

After: a local uninstall also runs `rm -rf` on that folder. A split (remote) MediaMTX host never has
the folder (the console's pip --target install is local only), so its branch is unchanged.

Behaviour tests run the real `mediamtx_uninstall` with its collaborators faked and record every
command it would run.
"""
import ast
import pathlib
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

PYLIB = '/opt/mediamtx-webeditor-pylib'


def _func(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f'{name} not found at module level in app.py')


def _const(name):
    for node in TREE.body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f'{name} not found')


class _Log(list):
    def clear(self):
        pass


def _run_uninstall(deploy_cfg):
    """Run the real route body. Returns (commands run locally, commands sent over SSH)."""
    node = _func('mediamtx_uninstall')
    node.decorator_list = []
    mod = ast.Module(body=[node], type_ignores=[])
    local, remote = [], []

    def fake_run(cmd, *a, **k):
        local.append(list(cmd))
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')

    def fake_ssh(rem, cmd, timeout=0):
        remote.append(cmd)
        return True, ''

    ns = {
        'request': types.SimpleNamespace(json={'password': 'pw'}),
        'jsonify': lambda d: d,
        'load_auth': lambda: {'password_hash': 'h'},
        'check_password_hash': lambda h, p: True,
        'load_settings': lambda: {},
        'save_settings': lambda s: None,
        '_get_module_deployment_config': lambda s, k: dict(deploy_cfg),
        'subprocess': types.SimpleNamespace(run=fake_run),
        '_sudo_wrap': lambda c: ['sudo', '-n'] + list(c),
        '_as_root_sh': lambda c: c,
        '_ssh_probe': fake_ssh,
        'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True)),
        '_f2b_remove_jail': lambda *a, **k: None,
        '_mtx_login_capture': lambda *a, **k: False,   # ops #1273: keep-login helper, off here
        'mediamtx_deploy_log': _Log(),
        'mediamtx_deploy_status': {},
        'generate_caddyfile': lambda s: None,
        '_caddy_reload': lambda: None,
        '_deregister_authentik_proxy_app': lambda *a, **k: None,
        '_MEDIAMTX_CUSTOM_CERT_DIR': '/var/lib/x',
        '_MEDIAMTX_EDITOR_PYLIB': _const('_MEDIAMTX_EDITOR_PYLIB'),
    }
    exec(compile(ast.fix_missing_locations(mod), 'app.py', 'exec'), ns)
    out = ns['mediamtx_uninstall']()
    assert out['success'] is True
    return local, remote


def test_the_folder_name_in_app_is_the_one_the_issue_names():
    assert _const('_MEDIAMTX_EDITOR_PYLIB') == PYLIB


def test_local_uninstall_removes_the_editor_python_packages():
    local, _ = _run_uninstall({'target_mode': 'local'})
    assert ['sudo', '-n', 'rm', '-rf', PYLIB] in local, local


def test_the_removal_runs_after_the_services_are_stopped():
    local, _ = _run_uninstall({'target_mode': 'local'})
    stop = next(i for i, c in enumerate(local) if c[2:4] == ['systemctl', 'stop'])
    rm = local.index(['sudo', '-n', 'rm', '-rf', PYLIB])
    assert stop < rm


def test_the_editor_dir_and_the_other_files_are_still_removed():
    local, _ = _run_uninstall({'target_mode': 'local'})
    flat = [' '.join(c) for c in local]
    assert any('rm -rf /opt/mediamtx-webeditor' == f.replace('sudo -n ', '') for f in flat)
    assert any(f.endswith('rm -f /usr/local/bin/mediamtx') for f in flat)


def test_removing_the_folder_twice_or_when_it_is_missing_is_the_same_command():
    # `rm -rf` never fails on a missing path, so a box that never had the folder, or a second
    # uninstall, runs the same command and ends the same way.
    local, _ = _run_uninstall({'target_mode': 'local'})
    cmd = next(c for c in local if PYLIB in c)
    assert cmd[2:4] == ['rm', '-rf'] and 'f' in cmd[3]


def test_a_remote_target_does_not_try_to_remove_the_local_folder():
    # A split MediaMTX host has no pylib (the console installs it only on its own box).
    local, remote = _run_uninstall({'target_mode': 'remote', 'remote': {'host': 'h'}})
    assert not any(PYLIB in c for c in local)
    assert not any(PYLIB in c for c in remote)


def test_startup_does_not_bring_the_folder_back_when_the_unit_is_gone():
    # The startup repair reinstalls the packages only for a box that still has the editor unit.
    assert '_MEDIAMTX_EDITOR_UNIT in units and not _mediamtx_editor_pylib_ok()' in APP


def test_redeploy_creates_the_folder_when_it_is_missing():
    src = ast.get_source_segment(APP, _func('_mediamtx_editor_install_pylib'))
    # ops #2214: the target folder is `dest` (the live pylib by default, a staging folder for the python3.12 move)
    assert 'if not os.path.isdir(dest)' in src and '_makedirs_priv(dest)' in src
    assert 'dest = dest or _MEDIAMTX_EDITOR_PYLIB' in src
