"""Second-server deploys stage files in a private folder, never a fixed name in /tmp (ops #1882).

Before: a deploy that copied a file to the second server and then installed or ran it as root
used a FIXED name in /tmp (`/tmp/mediamtx.yml`, `/tmp/authentik.env`, `/tmp/tak-db-health.service`,
`/tmp/.env`, ...). Another account on that host could create the name first (a planted file, or a
link to a file root owns). Only the kernel settings fs.protected_regular and fs.protected_symlinks
stopped it, and they are not set on every host (not checked on Rocky 9 or a customer's own box).

After: one private folder per deploy, `umask 077; mktemp -d` as the SSH user (mode 700, random
name), every copy goes inside it, and it is removed at the end. Console-side temp files are
`mkstemp`, not fixed names.

Three kinds of test:
  * Helpers: the folder is made 700 with a checked name, is cached, is removed as root, never raises.
  * Behaviour: the Server One health agent deploy and refresh, run for real against fakes, copy into
    the folder, install from it, and remove it on success AND on failure.
  * Structure: no string in a changed function names a fixed /tmp file, every copy destination is
    inside the folder, and every caller removes the folder in a `finally`.
"""
import ast
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import tempfile

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

STAGE = '/tmp/infratak-stg.AbCd1234'


def _func(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f'{name} not found at module level in app.py')


def _src(name):
    return ast.get_source_segment(APP, _func(name))


def _assign_src(name):
    for node in TREE.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found in app.py')


def _ns(**extra):
    ns = {'re': re, 'os': os, 'shlex': shlex, 'tempfile': tempfile, 'subprocess': subprocess,
          'BASE_DIR': str(ROOT)}
    exec(_assign_src('_MODULE_STAGE_KEY'), ns)
    exec(_assign_src('_MODULE_STAGE_RE'), ns)
    ns.update(extra)
    for fn in ('_module_stage_dir', '_module_stage_release', '_local_private_tmp'):
        exec(compile(_src(fn), 'app.py', 'exec'), ns)
    return ns


class Host:
    """A fake second server: records every command, answers `mktemp -d` with a checked name."""

    def __init__(self, mktemp_out=STAGE, mktemp_ok=True):
        self.runs = []
        self.root_runs = []
        self.mktemp_out = mktemp_out
        self.mktemp_ok = mktemp_ok

    def run(self, cfg, cmd, timeout=120, log_fn=None):
        self.runs.append(cmd)
        if 'mktemp -d' in cmd:
            return self.mktemp_ok, self.mktemp_out
        return True, ''

    def run_root(self, cfg, cmd, timeout=120, log_fn=None):
        self.root_runs.append(cmd)
        return True, ''


def _remote_cfg():
    return {'target_mode': 'remote', 'remote': {'host': '203.0.113.9', 'ssh_user': 'ubuntu'}}


# --------------------------------------------------------------------------- the helpers

def test_remote_stage_is_a_700_mktemp_folder_made_as_the_ssh_user_and_kept_for_the_deploy():
    h = Host()
    ns = _ns(_module_run=h.run, _module_run_root=h.run_root)
    cfg = _remote_cfg()
    assert ns['_module_stage_dir'](cfg) == STAGE
    assert len(h.runs) == 1
    cmd = h.runs[0]
    assert cmd.startswith('umask 077; mktemp -d /tmp/infratak-stg.XXXXXXXX'), cmd
    # one deploy, one folder: the second call answers from the config
    assert ns['_module_stage_dir'](cfg) == STAGE
    assert len(h.runs) == 1


@pytest.mark.parametrize('out', [
    '/tmp/evil',                       # not our name
    '/tmp/infratak-stg.short',         # wrong length
    '/etc/infratak-stg.AbCd1234',      # outside /tmp
    '/tmp/infratak-stg.AbCd1234/../x', # something after the name
    '/tmp/infratak-stg.AbCd 234',      # a space
    '',
])
def test_a_folder_name_we_did_not_ask_for_is_refused_and_nothing_is_kept(out):
    h = Host(mktemp_out=out)
    ns = _ns(_module_run=h.run, _module_run_root=h.run_root)
    cfg = _remote_cfg()
    said = []
    assert ns['_module_stage_dir'](cfg, said.append) is None
    assert ns['_MODULE_STAGE_KEY'] not in cfg
    assert said and 'private staging folder' in said[0]


def test_a_failed_mktemp_is_refused_even_when_it_printed_a_good_looking_name():
    h = Host(mktemp_ok=False)
    ns = _ns(_module_run=h.run, _module_run_root=h.run_root)
    cfg = _remote_cfg()
    assert ns['_module_stage_dir'](cfg) is None
    assert ns['_MODULE_STAGE_KEY'] not in cfg


def test_release_removes_the_folder_as_root_once_and_forgets_it():
    h = Host()
    ns = _ns(_module_run=h.run, _module_run_root=h.run_root)
    cfg = _remote_cfg()
    ns['_module_stage_dir'](cfg)
    ns['_module_stage_release'](cfg)
    assert h.root_runs == [f'rm -rf {shlex.quote(STAGE)}']
    assert ns['_MODULE_STAGE_KEY'] not in cfg
    ns['_module_stage_release'](cfg)            # nothing made, nothing to do
    assert len(h.root_runs) == 1


def test_release_never_raises():
    h = Host()

    def boom(*a, **k):
        raise RuntimeError('link dropped')
    ns = _ns(_module_run=h.run, _module_run_root=boom)
    cfg = _remote_cfg()
    ns['_module_stage_dir'](cfg)
    ns['_module_stage_release'](cfg)            # must not raise
    assert ns['_MODULE_STAGE_KEY'] not in cfg


def test_a_local_target_gets_a_700_mkdtemp_folder_that_release_removes():
    def root_run(cfg, cmd, timeout=120, log_fn=None):
        return subprocess.run(cmd, shell=True, capture_output=True, text=True).returncode == 0, ''
    ns = _ns(_module_run=lambda *a, **k: (False, 'must not run a remote command'), _module_run_root=root_run)
    cfg = {'target_mode': 'local'}
    stage = ns['_module_stage_dir'](cfg)
    try:
        assert os.path.basename(stage).startswith('infratak-stg.')
        assert stat.S_IMODE(os.stat(stage).st_mode) == 0o700
    finally:
        ns['_module_stage_release'](cfg)
    assert not os.path.exists(stage)


def test_a_private_temp_file_has_a_random_name_and_the_mode_the_old_open_gave():
    ns = _ns()
    made = []
    try:
        a = ns['_local_private_tmp']('one', 'x-', '.yml')
        b = ns['_local_private_tmp']('two', 'x-', '.yml')
        made += [a, b]
        assert a != b
        assert open(a).read() == 'one' and open(b).read() == 'two'
        # 0644, as `open(path, 'w')` gave: an Authentik blueprint is read by another account on the host
        assert stat.S_IMODE(os.stat(a).st_mode) == 0o644
        c = ns['_local_private_tmp']('secret', 'x-', mode=0o600)
        made.append(c)
        assert stat.S_IMODE(os.stat(c).st_mode) == 0o600
        assert not any(os.path.basename(p) == 'x-.yml' for p in made)
    finally:
        for p in made:
            try:
                os.remove(p)
            except OSError:
                pass


# --------------------------------------------------------------------------- Server One health agent, for real

def _agent_ns(h, scp_ok=True, probe=None):
    scp = []
    probes = []

    def scp_to_host(cfg, local, remote, timeout=120):
        scp.append(remote)
        return scp_ok, '' if scp_ok else 'Permission denied'

    def ssh_probe(cfg, cmd, timeout=15, stdin_data=None):
        probes.append(cmd)
        if probe:
            return probe(cmd)
        if cmd.startswith('sha256sum'):
            return True, 'deadbeef  /opt/tak-guarddog/tak-db-health-agent.py'
        return True, 'AGENT_OK'

    ns = _ns(
        _module_run=h.run, _module_run_root=h.run_root,
        _scp_to_host=scp_to_host, _ssh_probe=ssh_probe,
        load_settings=lambda: {}, _fedhub_caddy_source_ip=lambda s: '203.0.113.5',
        _remotedb_host_port_from_tak_settings=lambda: ('db', 5432),
        _remote_healthagent_fw_step=lambda port, ip: 'true && ',
        hashlib=__import__('hashlib'),
        # The agent's sign-in: the deploy and the Update also make and install its token file.
        json=__import__('json'), secrets=__import__('secrets'), threading=__import__('threading'),
        ipaddress=__import__('ipaddress'), CONFIG_DIR=tempfile.mkdtemp(prefix='ops1882-config-'))
    _made_config_dirs.append(ns['CONFIG_DIR'])
    for name in ('_GD_AGENT_TOKEN_RE', '_gd_agent_token_lock', '_gd_agent_install_lock'):
        exec(_assign_src(name), ns)
    for fn in ('_fw_warn_text', '_s1_stage_health_agent', '_gd_agent_token', '_gd_agent_conf_text',
               '_gd_agent_conf_install_sh', '_s1_health_agent_state', '_gd_agent_conf_for',
               '_deploy_health_agent_to_server_one', '_refresh_health_agent_on_server_one'):
        exec(compile(_src(fn), 'app.py', 'exec'), ns)
    return ns, scp, probes


_made_config_dirs = []


@pytest.fixture(autouse=True, scope='module')
def _remove_the_config_dirs():
    yield
    for d in _made_config_dirs:
        shutil.rmtree(d, ignore_errors=True)


S1 = {'host': '203.0.113.9', 'ssh_user': 'rocky'}


def test_health_agent_deploy_copies_into_the_folder_installs_from_it_and_removes_it():
    h = Host()
    ns, scp, probes = _agent_ns(h)
    ok, msg = ns['_deploy_health_agent_to_server_one'](S1)
    assert ok, msg
    assert scp == [f'{STAGE}/tak-db-health-agent.py']
    cmd = probes[-1]
    assert f'sudo install -o root -g root -m 644 {STAGE}/tak-db-health-agent.py ' \
           '/opt/tak-guarddog/tak-db-health-agent.py.new' in cmd
    assert f"cat > {STAGE}/tak-db-health.service << 'UNIT'" in cmd
    assert f'sudo install -o root -g root -m 644 {STAGE}/tak-db-health.service ' \
           '/etc/systemd/system/tak-db-health.service.new' in cmd
    assert '/tmp/tak-db-health' not in cmd
    assert h.root_runs == [f'rm -rf {shlex.quote(STAGE)}']


def test_health_agent_deploy_removes_the_folder_when_the_install_fails():
    h = Host()
    ns, scp, probes = _agent_ns(h, probe=lambda cmd: (False, 'sudo: a password is required'))
    ok, msg = ns['_deploy_health_agent_to_server_one'](S1)
    assert not ok and 'Setup failed' in msg
    assert h.root_runs == [f'rm -rf {shlex.quote(STAGE)}']


def test_health_agent_deploy_removes_the_folder_when_the_copy_fails():
    h = Host()
    ns, scp, probes = _agent_ns(h, scp_ok=False)
    ok, msg = ns['_deploy_health_agent_to_server_one'](S1)
    assert not ok and msg.startswith('SCP failed')
    assert probes == []                       # nothing was run on Server One after the failed copy
    assert h.root_runs == [f'rm -rf {shlex.quote(STAGE)}']


def test_health_agent_deploy_stops_before_any_copy_when_the_folder_cannot_be_made():
    h = Host(mktemp_ok=False)
    ns, scp, probes = _agent_ns(h)
    ok, msg = ns['_deploy_health_agent_to_server_one'](S1)
    assert not ok and 'staging folder' in msg
    assert scp == [] and probes == [] and h.root_runs == []


def test_health_agent_refresh_installs_from_the_folder_and_removes_it():
    h = Host()
    ns, scp, probes = _agent_ns(h)
    changed, msg = ns['_refresh_health_agent_on_server_one'](S1)
    assert changed, msg
    assert scp == [f'{STAGE}/tak-db-health-agent.py']
    assert f'sudo install -o root -g root -m 644 {STAGE}/tak-db-health-agent.py ' \
           '/opt/tak-guarddog/tak-db-health-agent.py.new' in probes[-1]
    assert '/tmp/tak-db-health' not in probes[-1]
    assert h.root_runs == [f'rm -rf {shlex.quote(STAGE)}']


def test_health_agent_refresh_removes_the_folder_when_the_restart_fails():
    def probe(cmd):
        if cmd.startswith('sha256sum'):
            return True, 'deadbeef  x'
        return False, 'Job for tak-db-health.service failed'
    h = Host()
    ns, scp, probes = _agent_ns(h, probe=probe)
    changed, msg = ns['_refresh_health_agent_on_server_one'](S1)
    assert not changed and msg.startswith('restart failed')
    assert h.root_runs == [f'rm -rf {shlex.quote(STAGE)}']


# --------------------------------------------------------------------------- structure

# Every function whose copy-then-install or copy-then-run step is changed here.
CHANGED_FUNCS = (
    '_run_mediamtx_deploy_remote',
    'mediamtx_recovery',
    '_run_authentik_deploy_remote',
    '_ensure_authentik_starter_branding',
    '_run_nodered_deploy_remote',
    '_s1_stage_health_agent',
    '_deploy_health_agent_to_server_one',
    '_refresh_health_agent_on_server_one',
    'run_guarddog_deploy',
    'run_cloudtak_deploy',
    'run_cloudtak_redeploy',
)

# A fixed /tmp file name in a string. The staging folder's own name (`/tmp/infratak-stg.`) is the
# one allowed. Folders such as `/tmp/` alone (the helper's docs) are not a file name.
_FIXED_TMP = re.compile(r'/tmp/(?!infratak-stg\.)[A-Za-z0-9_.\-{]')


@pytest.mark.parametrize('fname', CHANGED_FUNCS)
def test_no_fixed_tmp_file_name_is_left_in_a_changed_function(fname):
    fn = _func(fname)
    doc = fn.body[0]
    skip = {id(doc.value)} if isinstance(doc, ast.Expr) else set()      # the docstring
    bad = []
    for node in ast.walk(fn):
        if id(node) in skip:
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and _FIXED_TMP.search(node.value):
            bad.append(f'line {node.lineno}: {node.value[:100]!r}')
    assert not bad, f'{fname} still names a fixed /tmp file:\n  ' + '\n  '.join(bad)


@pytest.mark.parametrize('fname', CHANGED_FUNCS)
def test_no_copy_goes_to_a_constant_tmp_path(fname):
    bad = []
    for node in ast.walk(_func(fname)):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in ('_module_copy', '_scp_to_host') and len(node.args) >= 3):
            dest = node.args[2]
            if isinstance(dest, ast.Constant) and isinstance(dest.value, str) and dest.value.startswith('/tmp'):
                bad.append(f'line {node.lineno}: {dest.value}')
    assert not bad, f'{fname}: copies to a fixed /tmp path:\n  ' + '\n  '.join(bad)


def _has_release_in_finally(fn_node):
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Try):
            for stmt in node.finalbody:
                for sub in ast.walk(stmt):
                    if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name)
                            and sub.func.id == '_module_stage_release'):
                        return True
    return False


@pytest.mark.parametrize('fname', (
    'run_mediamtx_deploy',            # the caller of the remote MediaMTX deploy
    'mediamtx_recovery',              # Patch web editor
    '_deploy_health_agent_to_server_one',
    '_refresh_health_agent_on_server_one',
    'run_cloudtak_deploy',
))
def test_the_folder_is_removed_in_a_finally(fname):
    assert _has_release_in_finally(_func(fname)), f'{fname} must remove the staging folder in a finally'


def test_the_guard_dog_deploy_stages_the_health_agent_through_the_one_helper():
    """run_guarddog_deploy had its own copy of the health agent install, with its own staging
    folder. It calls _deploy_health_agent_to_server_one now (checked above), so it makes no
    staging folder of its own that it could leave behind."""
    src = _src('run_guarddog_deploy')
    assert '_deploy_health_agent_to_server_one(' in src
    assert '_s1_stage_health_agent(' not in src and '_module_stage_dir(' not in src


def test_the_authentik_deploy_caller_removes_the_folder_in_a_finally():
    # the caller of _run_authentik_deploy_remote: the deploy job runner
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and '_run_authentik_deploy_remote(' in (ast.get_source_segment(APP, node) or '') \
                and node.name != '_run_authentik_deploy_remote':
            assert _has_release_in_finally(node), f'{node.name} calls the remote Authentik deploy without a finally'
            return
    raise AssertionError('no caller of _run_authentik_deploy_remote found')


def test_the_cloudtak_redeploy_removes_the_folder_after_the_files_are_placed():
    src = _src('run_cloudtak_redeploy')
    assert src.count('_module_stage_release(_ct_stage_cfg)') >= 2     # copy failed, and after the move
    i_mv = src.index('mv {_ct_stage}/.env')
    assert src.index('_module_stage_release(_ct_stage_cfg)', i_mv) > i_mv


def test_the_remote_mediamtx_deploy_and_authentik_deploy_stop_when_no_folder_can_be_made():
    for fname in ('_run_mediamtx_deploy_remote', '_run_authentik_deploy_remote'):
        calls = []
        st_obj = {}
        ns = {'mediamtx_deploy_status': st_obj, 'authentik_deploy_status': st_obj,
              '_module_stage_dir': lambda cfg, log=None: None,
              '_module_run_root': lambda *a, **k: calls.append(a) or (True, ''),
              '_module_run': lambda *a, **k: calls.append(a) or (True, ''),
              '_module_copy': lambda *a, **k: calls.append(a) or (True, ''),
              'shlex': shlex, 're': re}
        exec(compile(_src(fname), 'app.py', 'exec'), ns)
        logged = []
        ns[fname]({}, {'remote': {'host': '203.0.113.9'}, 'target_mode': 'remote'}, logged.append)
        assert st_obj.get('error') is True and st_obj.get('running') is False, fname
        assert calls == [], f'{fname} ran a command on the host without a staging folder'


# ───────── found on the box (cell fi-20261209-161143, Dec 9): two things the first pass missed ─────────

def test_a_saved_deployment_config_never_carries_the_staging_folder_path():
    """Box test: a MediaMTX deploy saved its config while the private folder was set, so settings.json held
    `_infratak_stage_dir`. The next Patch web editor reused that path (the folder was long gone) and
    failed with "Failed to copy overlay script to target". The config loader drops the key, as it
    does the firewall caches."""
    import copy
    ns = {'os': os, 're': re, 'copy': copy}
    for n in ('_MODULE_FW_BACKEND_KEY', '_MODULE_FW_ACTIVE_KEY', '_MODULE_STAGE_KEY'):
        exec(_assign_src(n), ns)
    for fn in ('_deep_merge_dict', '_module_deployment_defaults', '_normalize_module_deployment_config'):
        exec(compile(_src(fn), 'app.py', 'exec'), ns)
    stale = {'target_mode': 'remote', 'deployed': True, 'remote': {'host': '203.0.113.9'},
             '_infratak_stage_dir': STAGE}
    cfg = ns['_normalize_module_deployment_config'](stale)
    assert '_infratak_stage_dir' not in cfg
    # and a Patch or deploy that loads it makes a new folder instead of using the dead one
    ns2 = _ns(_module_run=lambda c, cmd, timeout=30: (True, STAGE + '\n'))
    assert ns2['_module_stage_dir'](cfg) == STAGE and cfg['_infratak_stage_dir'] == STAGE


def test_the_custom_certificate_pass_for_a_remote_host_stages_in_the_private_folder():
    """Box test: the MediaMTX custom-certificate pass (runs after a deploy) still copied
    /tmp/mediamtx_stream.crt, .key and /tmp/mediamtx.yml to the host under fixed names."""
    body = _src('_mediamtx_converge_remote_custom_tls')
    assert "'/tmp/" not in body and '"/tmp/' not in body
    assert '_module_stage_dir(cfg' in body and '_module_stage_release(cfg)' in body
    assert '/tmp' not in _assign_src('_MEDIAMTX_REMOTE_CUSTOM_APPLY_SH')
