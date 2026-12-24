# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #2645: two Federation Hub steps on a local, non-root console must not need a broker route that
ENFORCE would refuse.

  1. Admin certificate: `runuser -u tak -- java -jar <hub>/jars/federation-hub-manager.jar <hub>/certs/files/webadmin-fed.pem`
     The broker allowed no `java` as `tak`. Now it allows this ONE argv and nothing else (not `java` in general).
  2. Package copy: `cp /opt/infratak/uploads/<hub>.deb /tmp` is off the broker allow-list. The broker already
     copies a local .deb as the console user into its own root-only folder and checks the TAK signature
     there, so the console now installs straight from the uploads folder (local hub on a non-root console).
     A remote hub and a root console keep the old copy to /tmp.

Red on the base commit, green with the fix. NOT covered here: a real broker in ENFORCE and a real hub
install (the box test does that).
"""
import ast
import importlib.util
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import tempfile

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP_SRC = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP_SRC)

HUB = '/opt/tak/federation-hub'
JAR = f'{HUB}/jars/federation-hub-manager.jar'
PEM = f'{HUB}/certs/files/webadmin-fed.pem'
DEB = 'takserver-fed-hub_5.8-RELEASE105_all.deb'
UPLOADS_DEB = f'/opt/infratak/uploads/{DEB}'


def _node_source(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP_SRC, n)
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return ast.get_source_segment(APP_SRC, n)
    return None


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops2645', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()


def _verdict(argv):
    try:
        B.check_exec(list(argv))
        return 'allowed'
    except B.Denied as e:
        return 'denied: %s' % e


# ---- step 1: the admin certificate ----------------------------------------------------------

ADMIN = ['runuser', '-u', 'tak', '--', 'java', '-jar', JAR, PEM]


def test_broker_allows_the_hub_admin_cert_argv_as_tak():
    assert _verdict(ADMIN) == 'allowed'


@pytest.mark.parametrize('argv', [
    # another jar, another pem, a path trick
    ['runuser', '-u', 'tak', '--', 'java', '-jar', '/tmp/federation-hub-manager.jar', PEM],
    ['runuser', '-u', 'tak', '--', 'java', '-jar', f'{HUB}/jars/other.jar', PEM],
    ['runuser', '-u', 'tak', '--', 'java', '-jar', f'{HUB}/jars/../jars/federation-hub-manager.jar', PEM],
    ['runuser', '-u', 'tak', '--', 'java', '-jar', JAR, '/etc/passwd'],
    ['runuser', '-u', 'tak', '--', 'java', '-jar', JAR, f'{HUB}/certs/files/other.pem'],
    ['runuser', '-u', 'tak', '--', 'java', '-jar', JAR, f'{HUB}/certs/files/../files/webadmin-fed.pem'],
    ['runuser', '-u', 'tak', '--', 'java', '-jar', 'federation-hub-manager.jar', 'webadmin-fed.pem'],
    # extra, missing or reordered arguments
    ['runuser', '-u', 'tak', '--', 'java', '-jar', JAR, PEM, 'extra'],
    ['runuser', '-u', 'tak', '--', 'java', '-jar', JAR],
    ['runuser', '-u', 'tak', '--', 'java', '-jar', PEM, JAR],
    ['runuser', '-u', 'tak', '--', 'java', '-Xmx1g', '-jar', JAR, PEM],
    ['runuser', '-u', 'tak', '--', 'java', '-cp', JAR, 'Evil', PEM],
    ['runuser', '-u', 'tak', '--', 'java', '-version'],
    ['runuser', '-u', 'tak', '--', 'java'],
    ['runuser', '-u', 'tak', '--', '/usr/bin/java', '-jar', JAR, PEM],
    # java is not widened for anyone else
    ['runuser', '-u', 'root', '--', 'java', '-jar', JAR, PEM],
    ['runuser', '-u', 'postgres', '--', 'java', '-jar', JAR, PEM],
    ['runuser', '-u', 'mediamtx', '--', 'java', '-jar', JAR, PEM],
])
def test_broker_denies_every_other_java_shape(argv):
    assert _verdict(argv).startswith('denied'), argv


def test_broker_does_not_allow_plain_java_without_runuser():
    """The Security ruling (#1221): `java` itself is not on the broker allow-list."""
    assert _verdict(['java', '-jar', JAR, PEM]).startswith('denied')


def test_broker_still_allows_the_cert_scripts_and_keytool_as_tak():
    for argv in (['runuser', '-u', 'tak', '--', f'{HUB}/certs/makeCert.sh', 'client', 'webadmin-fed'],
                 ['runuser', '-u', 'tak', '--', '/opt/tak/certs/makeCert.sh', 'client', 'x'],
                 ['runuser', '-u', 'tak', '--', 'keytool', '-list']):
        assert _verdict(argv) == 'allowed', argv


def _load_module_run(env):
    ns = {'re': re, 'subprocess': None, 'shlex': shlex}
    for name in ('_SHELL_CMD_START', '_NONROOT_SUDO_RE', '_NONROOT_SUDO_TAK_RE',
                 '_module_nonroot_shell_line', '_module_run'):
        src = _node_source(name)
        if src:
            exec(src, ns)
    calls = []

    class _R:
        returncode = 0
        stdout = ''
        stderr = ''

    class _Sub:
        @staticmethod
        def run(cmd, **kw):
            calls.append(cmd)
            return _R()

    ns['subprocess'] = _Sub
    ns['_broker_shim_env'] = lambda base=None: env
    return ns, calls


def _admin_cert_lines():
    """The real mgr_cmd text of both call sites (deploy, CA rotation), with fh_dir filled in."""
    out = {}
    for fn in ('_fedhub_run_remote_package_install', 'run_fedhub_remote_rotate_ca'):
        src = _node_source(fn)
        assert src, fn
        m = re.search(r"fh_dir = '([^']+)'", src)
        assert m and m.group(1) == HUB, fn
        a = "f'sudo -u tak java -jar {fh_dir}/jars/federation-hub-manager.jar '"
        b = "f'{fh_dir}/certs/files/webadmin-fed.pem 2>&1'"
        assert re.search(re.escape(a) + r'\s+' + re.escape(b), src), f'{fn}: the admin-cert command changed shape'
        out[fn] = ('sudo -u tak java -jar {fh_dir}/jars/federation-hub-manager.jar '
                   '{fh_dir}/certs/files/webadmin-fed.pem 2>&1').replace('{fh_dir}', HUB)
    return out


@pytest.mark.parametrize('fn', ['_fedhub_run_remote_package_install', 'run_fedhub_remote_rotate_ca'])
def test_console_admin_cert_line_reaches_the_broker_as_the_allowed_argv(fn):
    """What a non-root console really runs (after _module_run's rewrite) passes the broker check."""
    line = _admin_cert_lines()[fn]
    ns, calls = _load_module_run({'PATH': '/x'})
    ns['_module_run']({'target_mode': 'local'}, line)
    ran = calls[0]
    assert ran.startswith('runuser -u tak -- java -jar '), ran
    argv = shlex.split(ran.replace(' 2>&1', ''))
    assert argv == ADMIN
    assert _verdict(argv) == 'allowed'


# ---- step 2: the package copy ---------------------------------------------------------------

def _install_helpers(shim_env):
    ns = {'shlex': shlex, '_broker_shim_env': lambda base=None: shim_env}
    for name in ('_fedhub_install_direct', '_fedhub_install_cmd'):
        src = _node_source(name)
        assert src, f'{name} is missing'
        exec(src, ns)
    return ns


def test_local_hub_on_a_nonroot_console_installs_in_place():
    ns = _install_helpers({'PATH': '/shims'})
    assert ns['_fedhub_install_direct']({'target_mode': 'local'}) is True
    assert ns['_fedhub_install_direct']({}) is True


def test_remote_hub_keeps_the_copy():
    ns = _install_helpers({'PATH': '/shims'})
    assert ns['_fedhub_install_direct']({'target_mode': 'remote'}) is False


def test_root_console_keeps_the_copy():
    ns = _install_helpers(None)
    assert ns['_fedhub_install_direct']({'target_mode': 'local'}) is False


def test_direct_install_line_has_no_tmp_and_names_the_uploads_file():
    ns = _install_helpers({'PATH': '/shims'})
    cmd = ns['_fedhub_install_cmd'](DEB, UPLOADS_DEB, True)
    assert '/tmp' not in cmd and 'cd ' not in cmd
    assert cmd == ('sudo apt-get update -qq && '
                   f'sudo DEBIAN_FRONTEND=noninteractive apt-get install -y {UPLOADS_DEB}')


def test_old_install_line_is_unchanged_for_remote_and_root():
    ns = _install_helpers(None)
    cmd = ns['_fedhub_install_cmd'](DEB, UPLOADS_DEB, False)
    assert cmd == ('cd /tmp && sudo apt-get update -qq && '
                   f'sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ./{DEB}')


def test_the_install_a_nonroot_console_sends_passes_the_broker():
    """After the sudo strip, `apt-get install -y /opt/infratak/uploads/<hub>.deb` is allowed, and the copy
    this fix removes is the refused step."""
    assert _verdict(['apt-get', 'install', '-y', UPLOADS_DEB]) == 'allowed'
    assert _verdict(['apt-get', 'update', '-qq']) == 'allowed'
    assert _verdict(['cp', UPLOADS_DEB, '/tmp']).startswith('denied')


def test_the_deploy_skips_the_tmp_copy_only_when_install_is_direct():
    src = _node_source('_fedhub_run_remote_package_install')
    assert 'install_direct = _fedhub_install_direct(cfg)' in src
    assert 'install_cmd = _fedhub_install_cmd(deb_fn, deb_path, install_direct)' in src
    # the copy to /tmp is still there, but only in the else branch of `if install_direct:`
    m = re.search(r"if install_direct:\n(.*?)\n\s+else:\n(.*?)# takserver-fed-hub preinst", src, re.S)
    assert m, 'the copy is no longer guarded by install_direct'
    assert '_fedhub_copy_file' not in m.group(1)
    assert '_fedhub_copy_file(cfg, deb_path' in m.group(2)
    assert src.count('_fedhub_copy_file(') == 1


# ---- the signature the broker checks on that file -------------------------------------------

_PKG_DIR = pathlib.Path('/Users/andreasjohansson/tak-agent/work/fresh-install/packages')


@pytest.mark.skipif(not list(_PKG_DIR.glob('takserver-fed-hub_*_all.deb')) if _PKG_DIR.is_dir() else True,
                    reason='no Federation Hub .deb on this machine')
def test_real_hub_debs_pass_the_brokers_tak_signature_check():
    gpgv = shutil.which('gpgv') or shutil.which('gpgv', path='/opt/homebrew/bin')
    if not gpgv:
        pytest.skip('gpgv is not installed here')
    b = _broker()
    b.BROKER_TRUSTED_PATH = os.path.dirname(gpgv) + ':' + b.BROKER_TRUSTED_PATH
    for deb in sorted(_PKG_DIR.glob('takserver-fed-hub_*_all.deb')):
        with tempfile.TemporaryDirectory() as work:
            b._verify_tak_deb(str(deb), deb.name, work)     # raises Denied when refused
