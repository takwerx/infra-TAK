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
"""ops #2610 (step 2b, item 1): Federation Hub steps that do not follow a link in /opt/tak.

After the vendor install, `tak` owns every name below /opt/tak on a hub host. Before this
change the deploy, Update, Rotate CA, CA lockdown, keycloak.der and OAuth steps ran as root
there (`sudo sed -i`, `sudo cp -a`, `sudo tar`, `openssl -out` as root ...), so a link that
`tak` made could send a root write outside the hub folder.

Now, on a remote hub host and on a local hub of a root console:
  * a step in the hub folder runs as `tak` (`sudo -n -u tak sh -c ...`);
  * a step that must be root (chown -R, mkdir and chown of /opt/tak/certs, the backup copy,
    the placeholder in policies) runs through the broker's checked `tak-tree` step, which
    refuses a link; on a remote host the broker file goes on SSH stdin to its python3;
  * the Update backup goes to /var/lib/infratak-fedhub-backups (root only), not the hub folder;
  * no python3 on the hub host stops the deploy and Rotate CA with one plain line.
A local hub on a non-root console keeps its old commands exactly (lead call, ops #2632).

What is NOT covered here: a real hub host (the box test does that), and a real `tak`
account (the stand-in sudo runs `-u tak` steps as the test user).
"""

import ast
import base64
import importlib.util
import os
import pathlib
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import types
from datetime import datetime

import pytest

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))

import test_fedhub_rotate_ca_twice_ops865 as rot  # noqa: E402
import test_fedhub_update_keeps_certs_ops1339 as upd  # noqa: E402

APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
FH = '/opt/tak/federation-hub'
NO_PY = 'python3 is missing on the hub host, install it and retry'
REMOTE = {'deployed': True, 'target_mode': 'remote', 'remote': {'host': 'hub.example', 'user': 'ubuntu'}}
LOCAL = {'deployed': True, 'target_mode': 'local', 'remote': {}}

pytestmark = pytest.mark.skipif(os.name != 'posix', reason='runs shell scripts')


def _src(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} is not in app.py')


def _ns(*funcs, replace=None, **extra):
    """The ops #2610 step helpers from app.py (they must be there), plus `funcs`, plus stand-ins."""
    from _fedhub_ns import FEDHUB_TREE_FUNCS, load_fedhub_tree_helpers
    for name in FEDHUB_TREE_FUNCS:
        _src(name)
    ns = {'_BROKER_SCRIPT': str(REPO / 'broker' / 'takwerx_broker.py')}
    ns.update(extra)
    load_fedhub_tree_helpers(ns, replace=replace)
    for name in funcs:
        if name not in ns:
            src = _src(name)
            for a, b in (replace or {}).items():
                src = src.replace(a, b)
            exec(src, ns)
    return ns


def _euid(n):
    return types.SimpleNamespace(geteuid=lambda: n)


# ---- which form a hub step takes -------------------------------------------------------------------

def test_link_safe_on_a_remote_host_and_a_root_console_only():
    ns = _ns(_broker_shim_env=lambda: None)
    ns['os'] = _euid(1000)
    assert ns['_fedhub_link_safe'](REMOTE) is True
    assert ns['_fedhub_link_safe'](LOCAL) is False, 'a non-root console keeps the old commands (ops #2632)'
    ns['os'] = _euid(0)
    assert ns['_fedhub_link_safe'](LOCAL) is True
    ns['_broker_shim_env'] = lambda: {'PATH': '/x'}
    assert ns['_fedhub_link_safe'](LOCAL) is False, 'a root console that routes to the broker is not root for the hub'


def test_as_tak_and_read_forms():
    ns = _ns()
    assert ns['_fedhub_as_tak']("cd /x && sed -i 's/a/b/' f") == \
        "sudo -n -u tak sh -c 'cd /x && sed -i '\"'\"'s/a/b/'\"'\"' f'"
    rd = ns['_fedhub_read_cmd']('cat f')
    assert rd == "if id -u tak >/dev/null 2>&1; then sudo -n -u tak sh -c 'cat f'; else sudo -n sh -c 'cat f'; fi"


def test_tak_step_runs_the_text_as_tak_when_link_safe_and_the_old_text_else():
    ran = []
    ns = _ns(_module_run=lambda cfg, cmd, timeout=120, log_fn=None: (ran.append(cmd) or (True, '')))
    ns['os'] = _euid(1000)
    step = lambda s: f'cd {FH}/certs && {s}sed -i s/a/b/ cert-metadata.sh'
    ns['_fedhub_tak_step'](REMOTE, step)
    ns['_fedhub_tak_step'](LOCAL, step)
    assert ran == [f"sudo -n -u tak sh -c 'cd {FH}/certs && sed -i s/a/b/ cert-metadata.sh'",
                   f'cd {FH}/certs && sudo sed -i s/a/b/ cert-metadata.sh']


# ---- the old path keeps its exact text (non-root console, ops #2632) ------------------------------
# One change on purpose: its two chowns carry -h (ops #2553, the `root-chown-follows-link` rule).
# The broker's tak-tree step adds -h to a chown below /opt/tak anyway, so the box does the same.

OLD_DER = (
    'sudo mkdir -p /opt/tak/certs && '
    'sudo chown -h tak:tak /opt/tak/certs && '
    'echo | openssl s_client -connect ak.example:443 -servername ak.example 2>/dev/null '
    '| openssl x509 -outform DER -out /opt/tak/certs/keycloak.der 2>/dev/null && '
    'chown -h tak:tak /opt/tak/certs/keycloak.der && '
    'chmod 644 /opt/tak/certs/keycloak.der'
)


def _chowns_of_opt_tak(text):
    """Each chown word list in `text` (shell text or an argv list literal) that names a /opt/tak path."""
    found = []
    text = '\n'.join(l for l in text.split('\n') if not l.lstrip().startswith('#'))
    for m in re.finditer(r"chown(?:'\s*,\s*'|\s+)((?:[^&|;\]\n])*)", text):
        rest = m.group(1)
        if '/opt/tak' in rest:
            found.append(rest)
    return found


def test_every_chown_of_an_opt_tak_name_in_the_der_steps_does_not_follow_a_link():
    """PROOF (dev a098d7ff, scanners red): `f'{s}chown tak:tak /opt/tak/certs && '` and the root
    step `['chown', 'tak:tak', '/opt/tak/certs']` had no -h. A plain chown as root follows a link
    at the name and re-owns its target (ops #2553). Both forms must say -h or --no-dereference."""
    for name in ('_fedhub_der_cmd', '_fedhub_write_der'):
        hits = _chowns_of_opt_tak(_src(name))
        assert hits, f'{name}: no chown of a /opt/tak name found (the check looks at nothing)'
        for rest in hits:
            words = re.split(r"[\s',]+", rest)
            assert '-h' in words or '--no-dereference' in words, (name, rest)


def test_write_der_root_steps_on_a_root_console_and_a_remote_host():
    for cfg in (LOCAL, REMOTE):
        ran, root = [], []
        ns = _ns(_module_run=lambda cfg, cmd, timeout=120, log_fn=None: (ran.append(cmd) or (True, '')),
                 _broker_shim_env=lambda: None)
        ns['os'] = _euid(0)
        ns['_fedhub_root_run'] = lambda cfg, argv, timeout=120: (root.append(argv) or (True, ''))
        assert ns['_fedhub_write_der'](cfg, 'ak.example', 443)[0]
        assert root == [['mkdir', '-p', '/opt/tak/certs'], ['chown', '-h', 'tak:tak', '/opt/tak/certs']], cfg
        assert ran == [ns['_fedhub_der_cmd']('ak.example', 443, '')], cfg


def _old_patch(fh_dir, ak_public, client_id, client_secret, redirect_uri, oidc, auth, token):
    """The OAuth patch text as it was before ops #2610 (both copies were the same)."""
    return (
        f'cd {fh_dir}/configs && '
        f'sudo sed -i -E "/^keycloak(Auth|Token)Endpoint[[:space:]]*:/d; /^keycloak(Access|Refresh)TokenName[[:space:]]*:/d" federation-hub-ui.yml && '
        f'sudo sed -i "s/^allowOauth:.*/allowOauth: true/" federation-hub-ui.yml && '
        f'sudo sed -i "s|^keycloakServerName:.*|keycloakServerName: {ak_public}|" federation-hub-ui.yml && '
        f'sudo sed -i "s|^keycloakClientId:.*|keycloakClientId: {shlex.quote(client_id)}|" federation-hub-ui.yml && '
        f'sudo sed -i "s|^keycloakSecret:.*|keycloakSecret: {shlex.quote(client_secret)}|" federation-hub-ui.yml && '
        f'sudo sed -i "s|^keycloakRedirectUri:.*|keycloakRedirectUri: {redirect_uri}|" federation-hub-ui.yml && '
        f'sudo sed -i "s|^keycloakrRedirectUri:.*|keycloakrRedirectUri: {redirect_uri}|" federation-hub-ui.yml && '
        f'sudo sed -i "s|^keycloakClaimName:.*|keycloakClaimName: groups|" federation-hub-ui.yml && '
        f'sudo sed -i "s|^keycloakAdminClaimValue:.*|keycloakAdminClaimValue: authentik Admins|" federation-hub-ui.yml && '
        f'sudo sed -i "s|^keycloakDerLocation:.*|keycloakTlsCertFile: /opt/tak/certs/keycloak.der|" federation-hub-ui.yml && '
        f'sudo sed -i "s|^keycloakTlsCertFile:.*|keycloakTlsCertFile: /opt/tak/certs/keycloak.der|" federation-hub-ui.yml && '
        f'sudo sed -i "s|^keycloakConfigurationEndpoint:.*|keycloakConfigurationEndpoint: {oidc}|" federation-hub-ui.yml && '
        f'sudo sed -i -e \'$a\\\' federation-hub-ui.yml && '
        f'grep -q "^keycloakAuthEndpoint:" federation-hub-ui.yml || echo "keycloakAuthEndpoint: {auth}" | sudo tee -a federation-hub-ui.yml > /dev/null && '
        f'grep -q "^keycloakTokenEndpoint:" federation-hub-ui.yml || echo "keycloakTokenEndpoint: {token}" | sudo tee -a federation-hub-ui.yml > /dev/null && '
        f'grep -q "^keycloakAccessTokenName:" federation-hub-ui.yml || echo "keycloakAccessTokenName: access_token" | sudo tee -a federation-hub-ui.yml > /dev/null && '
        f'grep -q "^keycloakRefreshTokenName:" federation-hub-ui.yml || echo "keycloakRefreshTokenName: refresh_token" | sudo tee -a federation-hub-ui.yml > /dev/null && '
        f'grep -q "^keycloakRedirectUri:" federation-hub-ui.yml || echo "keycloakRedirectUri: {redirect_uri}" | sudo tee -a federation-hub-ui.yml > /dev/null && '
        f'grep -q "^keycloakrRedirectUri:" federation-hub-ui.yml || echo "keycloakrRedirectUri: {redirect_uri}" | sudo tee -a federation-hub-ui.yml > /dev/null && '
        f'grep -q "^keycloakConfigurationEndpoint:" federation-hub-ui.yml || echo "keycloakConfigurationEndpoint: {oidc}" | sudo tee -a federation-hub-ui.yml > /dev/null'
    )


def test_old_forms_are_the_text_from_before():
    ns = _ns('_fedhub_rotate_stash_cmd', '_fedhub_rotate_unstash_cmd', '_fedhub_p12_copy_cmd')
    assert ns['_fedhub_der_cmd']('ak.example', 443, 'sudo ') == OLD_DER
    assert ns['_fedhub_der_cmd']('ak.example', 443, 'sudo ', listing=True) == \
        OLD_DER + ' && ls -la /opt/tak/certs/keycloak.der'
    args = ('https://ak.example', "cid'1", 'sec ret', 'https://fh/api/oauth/login/redirect',
            'https://ak.example/oidc', 'https://ak.example/authorize/', 'https://ak.example/token/')
    assert ns['_fedhub_oauth_patch_cmd'](FH, 'sudo ', *args) == _old_patch(FH, *args)
    assert ns['_fedhub_rotate_stash_cmd'](FH, 'TS') == (
        'cd /opt/tak/federation-hub/certs && sudo mkdir -p backups && sudo chmod 700 backups && '
        'if [ -d files ] && [ -n "$(sudo ls -A files 2>/dev/null)" ]; then sudo rm -rf backups/pre-rotate-TS-files'
        ' && sudo mkdir backups/pre-rotate-TS-files && sudo find files -mindepth 1 -maxdepth 1 -exec mv {} '
        'backups/pre-rotate-TS-files/ \\; ; fi')
    assert ns['_fedhub_rotate_unstash_cmd'](FH, 'TS') == (
        'cd /opt/tak/federation-hub/certs && if [ -d backups/pre-rotate-TS-files ]; then sudo find files '
        '-mindepth 1 -maxdepth 1 -exec rm -rf {} \\; && sudo find backups/pre-rotate-TS-files -mindepth 1 '
        '-maxdepth 1 -exec mv {} files/ \\; && sudo rmdir backups/pre-rotate-TS-files; fi')
    assert ns['_fedhub_p12_copy_cmd'](FH) == (
        't=$(mktemp "$HOME/.webadmin-fed.XXXXXX") && { sudo cat /opt/tak/federation-hub/certs/files/'
        'webadmin-fed.p12 > "$t" 2>/dev/null && [ -s "$t" ] && mv -f "$t" "$HOME/webadmin-fed.p12" || rm -f "$t"; }; true')


def test_write_der_on_a_non_root_console_sends_the_old_text_and_no_root_step():
    ran, root = [], []
    ns = _ns(_module_run=lambda cfg, cmd, timeout=120, log_fn=None: (ran.append(cmd) or (True, '')),
             _broker_shim_env=lambda: None)
    ns['os'] = _euid(1000)
    ns['_fedhub_root_run'] = lambda cfg, argv, timeout=120: (root.append(argv) or (True, ''))
    ns['_fedhub_write_der'](LOCAL, 'ak.example', 443)
    assert ran == [OLD_DER] and root == []


# ---- the link-safe forms --------------------------------------------------------------------------

def _no_root_sudo(cmd):
    """Every `sudo` in `cmd` is `sudo -n -u tak` (nothing runs as root)."""
    return all(m.group(0) == 'sudo -n -u tak' for m in re.finditer(r'sudo(?: -n)?(?: -u \w+)?', cmd))


def test_link_safe_forms_run_as_tak_with_no_root_word_inside():
    ns = _ns('_fedhub_rotate_stash_cmd', '_fedhub_rotate_unstash_cmd', '_fedhub_p12_copy_cmd')
    args = ('https://ak.example', 'cid', 'sec', 'https://fh/r', 'https://ak/o', 'https://ak/a', 'https://ak/t')
    forms = {
        'der': ns['_fedhub_der_cmd']('ak.example', 443, ''),
        'stash': ns['_fedhub_rotate_stash_cmd'](FH, 'TS', safe=True),
        'unstash': ns['_fedhub_rotate_unstash_cmd'](FH, 'TS', safe=True),
        'p12': ns['_fedhub_p12_copy_cmd'](FH, safe=True),
        'oauth': ns['_fedhub_as_tak'](ns['_fedhub_oauth_patch_cmd'](FH, '', *args)),
    }
    for name, cmd in forms.items():
        assert 'sudo -n -u tak' in cmd, name
        assert _no_root_sudo(cmd), (name, cmd)
    for name in ('der', 'stash', 'unstash', 'oauth'):
        inner = shlex.split(forms[name])
        assert inner[:6] == ['sudo', '-n', '-u', 'tak', 'sh', '-c'] and len(inner) == 7, name
        assert 'sudo' not in inner[6], name
    # the p12 copy stays the SSH user's file: only the read is done as tak
    assert 'sudo -n -u tak cat /opt/tak/federation-hub/certs/files/webadmin-fed.p12 > "$t"' in forms['p12']


def _fake_bin(d, tak_sudo=True):
    """sudo that drops -n and -u USER (the test user stands in for tak); openssl that writes DER."""
    d.mkdir(parents=True, exist_ok=True)
    (d / 'sudo').write_text('#!/bin/bash\n[ "$1" == "-n" ] && shift\nif [ "$1" == "-u" ]; then shift; shift; fi\n'
                            'if [ "$1" == "chown" ]; then exit 0; fi\nexec "$@"\n')
    (d / 'openssl').write_text('#!/bin/bash\ncat >/dev/null\nout=""\nwhile [ $# -gt 0 ]; do [ "$1" == "-out" ] && '
                               'out="$2"; shift; done\n[ -n "$out" ] && printf DER > "$out"\nexit 0\n')
    (d / 'chown').write_text('#!/bin/bash\nexit 0\n')
    for n in ('sudo', 'openssl', 'chown'):
        (d / n).chmod(0o755)
    return dict(os.environ, PATH=f'{d}:{os.environ["PATH"]}')


def test_der_written_as_tak_replaces_a_link_and_does_not_write_through_it(tmp_path):
    """PROOF: a link at keycloak.der. The old text (root `openssl -out`) wrote through it; the new
    text writes a new file and moves it into place, so the link is replaced and its target kept."""
    opt = tmp_path / 'opt'
    (opt / 'certs').mkdir(parents=True)
    outside = tmp_path / 'outside-secret'
    outside.write_text('KEEP\n')
    (opt / 'certs' / 'keycloak.der').symlink_to(outside)
    env = _fake_bin(tmp_path / 'bin')
    ns = _ns(replace={'/opt/tak': str(opt)})
    r = subprocess.run(['bash', '-c', ns['_fedhub_der_cmd']('ak.example', 443, '')], env=env,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert outside.read_text() == 'KEEP\n'
    der = opt / 'certs' / 'keycloak.der'
    assert not der.is_symlink() and der.read_text() == 'DER'
    assert stat.S_IMODE(der.stat().st_mode) == 0o644
    # the old text, run the same way, writes through the link (why the form changed)
    der.unlink()
    der.symlink_to(outside)
    r = subprocess.run(['bash', '-c', ns['_fedhub_der_cmd']('ak.example', 443, 'sudo ')], env=env,
                       capture_output=True, text=True)
    assert outside.read_text() == 'DER'


# ---- the checked root step ------------------------------------------------------------------------

def test_root_run_sends_the_broker_on_stdin_to_the_hub_hosts_python3():
    seen = {}

    def probe(remote, cmd, timeout=15, stdin_data=None):
        seen.update(remote=remote, cmd=cmd, stdin=stdin_data)
        return True, ''

    ns = _ns(_ssh_probe=probe)
    ok, _ = ns['_fedhub_root_run'](REMOTE, ['chown', '-R', 'tak:tak', FH])
    assert ok
    assert seen['remote'] == REMOTE['remote']
    assert seen['stdin'] == (REPO / 'broker' / 'takwerx_broker.py').read_text(encoding='utf-8')
    assert seen['cmd'] == ('if [ "$(id -u)" = 0 ]; then python3 -I - tak-tree -- chown -R tak:tak '
                           '/opt/tak/federation-hub; else sudo -n python3 -I - tak-tree -- chown -R tak:tak '
                           '/opt/tak/federation-hub; fi')


@pytest.mark.parametrize('out', ['sudo: python3: command not found', 'bash: line 1: python3: command not found',
                                 'sudo: unable to execute /usr/bin/python3: No such file or directory'])
def test_root_run_names_a_missing_python3_plainly(out):
    ns = _ns(_ssh_probe=lambda remote, cmd, timeout=15, stdin_data=None: (False, out))
    assert ns['_fedhub_root_run'](REMOTE, ['mkdir', '-p', '/opt/tak/certs']) == (False, NO_PY)


def test_root_run_keeps_other_errors_as_they_are():
    ns = _ns(_ssh_probe=lambda remote, cmd, timeout=15, stdin_data=None: (False, 'tak-tree: DENIED link'))
    assert ns['_fedhub_root_run'](REMOTE, ['mkdir', '-p', '/opt/tak/certs']) == (False, 'tak-tree: DENIED link')


def test_sudo_refusal_includes_a_sudoers_list_that_does_not_allow_the_step():
    ns = _ns()
    assert ns['_fedhub_sudo_refused']("Sorry, user ubuntu is not allowed to execute '/bin/sh -c true' as tak on hub.")
    assert ns['_fedhub_sudo_refused']('sudo: a password is required')
    assert not ns['_fedhub_sudo_refused']('tar: files: Cannot open: Permission denied')


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_fh2610', str(REPO / 'broker' / 'takwerx_broker.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def hubtree(tmp_path, monkeypatch):
    """A stand-in /opt/tak for the real broker, and a folder outside it that no step may change."""
    B = _broker()
    opt = tmp_path / 'tak'
    fh = opt / 'federation-hub'
    for d in (fh / 'certs' / 'files', fh / 'configs', fh / 'policies'):
        d.mkdir(parents=True)
    (fh / 'certs' / 'files' / 'ca.pem').write_text('ca\n')
    (fh / 'configs' / 'federation-hub-ui.yml').write_text('allowOauth: false\n')
    out = tmp_path / 'outside'
    (out / 'files').mkdir(parents=True)
    (out / 'files' / 'secret.key').write_text('SECRET\n')
    monkeypatch.setattr(B, 'TAK_TREE_ROOT', str(opt), raising=False)
    monkeypatch.setattr(B, '_hardlinks_protected', lambda: False, raising=False)
    calls = []

    def root_run(cfg, argv, timeout=120):
        calls.append([str(a) for a in argv])
        try:
            resp = B._do_exec({'op': 'exec', 'argv': [str(a) for a in argv]})
        except B.Denied as e:          # the broker's top level answers this with exit 126
            return False, f'DENIED: {e}'
        txt = base64.b64decode(resp['stdout_b64']).decode() + base64.b64decode(resp['stderr_b64']).decode()
        return resp['returncode'] == 0, txt

    def module_run_root(cfg, cmd, timeout=120, log_fn=None):
        r = subprocess.run(['sh', '-c', cmd], capture_output=True, text=True)
        return r.returncode == 0, r.stdout + r.stderr

    bk = tmp_path / 'var-lib-backups'
    ns = _ns(replace={'/opt/tak': str(opt)}, _fedhub_root_run=root_run, _module_run_root=module_run_root,
             _FEDHUB_BACKUP_DIR=str(bk), _FEDHUB_KEEP_UPDATE_BACKUPS=3,
             _module_run=lambda cfg, cmd, timeout=120, log_fn=None: (calls.append(cmd) or (True, '')))
    return types.SimpleNamespace(ns=ns, opt=opt, fh=fh, out=out, bk=bk, calls=calls)


def _outside_untouched(t):
    return (sorted(p.name for p in t.out.iterdir()) == ['files']
            and sorted(p.name for p in (t.out / 'files').iterdir()) == ['secret.key']
            and (t.out / 'files' / 'secret.key').read_text() == 'SECRET\n')


def test_backup_copies_the_hub_files_outside_the_hub_folder(hubtree):
    t = hubtree
    ok, out, dest = t.ns['_fedhub_backup_link_safe'](REMOTE, str(t.fh), 'TS', ['certs/files', 'configs', 'policies'])
    assert ok, out
    assert dest == f'{t.bk}/pre-update-TS'
    assert (t.bk / 'pre-update-TS' / 'certs' / 'files' / 'ca.pem').read_text() == 'ca\n'
    assert (t.bk / 'pre-update-TS' / 'configs' / 'federation-hub-ui.yml').exists()
    assert (t.bk / 'pre-update-TS' / 'policies').is_dir()
    assert stat.S_IMODE(t.bk.stat().st_mode) == 0o700
    assert stat.S_IMODE((t.bk / 'pre-update-TS').stat().st_mode) == 0o700
    assert not (t.fh / 'backups').exists(), 'nothing is written in the hub folder'
    assert all(c[:2] == ['cp', '-a'] for c in t.calls if isinstance(c, list))


def test_backup_keeps_the_newest_three_in_its_own_folder_only(hubtree):
    t = hubtree
    old_in_tree = t.fh / 'backups' / 'pre-update-20200101-000000'
    old_in_tree.mkdir(parents=True)
    for ts in ('20250101-000000', '20250102-000000', '20250103-000000', '20250104-000000'):
        assert t.ns['_fedhub_backup_link_safe'](REMOTE, str(t.fh), ts, ['configs'])[0]
    assert sorted(p.name for p in t.bk.iterdir()) == [
        'pre-update-20250102-000000', 'pre-update-20250103-000000', 'pre-update-20250104-000000']
    assert old_in_tree.is_dir(), 'an old backup in the hub folder is left as it is'


def test_backup_refuses_a_link_in_the_hub_folder(hubtree):
    """PROOF: `certs` is a link to a folder outside. The old `sudo cp -a certs/files ...` as root
    copied the outside files into the backup (and a later restore would write them back)."""
    t = hubtree
    import shutil
    shutil.rmtree(t.fh / 'certs')
    (t.fh / 'certs').symlink_to(t.out)
    ok, out, dest = t.ns['_fedhub_backup_link_safe'](REMOTE, str(t.fh), 'TS', ['certs/files', 'configs'])
    assert not ok
    assert not (t.bk / 'pre-update-TS' / 'certs' / 'files').exists()
    assert _outside_untouched(t)


def test_der_folder_step_refuses_a_link_at_opt_tak_certs(hubtree):
    t = hubtree
    (t.opt / 'certs').symlink_to(t.out)
    ok, out = t.ns['_fedhub_write_der'](REMOTE, 'ak.example', 443)
    assert not ok
    assert [c for c in t.calls if isinstance(c, str)] == [], 'the tak step must not run after a refusal'
    assert t.calls[0] == ['mkdir', '-p', f'{t.opt}/certs']
    assert _outside_untouched(t)


def test_chown_of_the_hub_folder_refuses_a_link_at_its_name(hubtree):
    t = hubtree
    import shutil
    shutil.rmtree(t.fh)
    t.fh.symlink_to(t.out)
    ok, out = t.ns['_fedhub_root_run'](REMOTE, ['chown', '-R', 'tak:tak', str(t.fh)])
    assert not ok
    assert _outside_untouched(t)


# ---- no python3 on the hub host -------------------------------------------------------------------

class _Probe:
    """_module_run for a remote hub host with no python3: answers the probe, records the rest."""

    def __init__(self, missing=True):
        self.missing = missing
        self.cmds = []

    def __call__(self, cfg, cmd, timeout=120, log_fn=None):
        self.cmds.append(cmd)
        if 'command -v python3' in cmd:
            return True, 'PY_MISSING\n' if self.missing else 'PY_OK\n'
        if cmd.startswith('test -d '):
            return True, 'OK\n'
        return True, ''


def _stopper(name):
    def f(*a, **k):
        raise AssertionError(f'{name} ran after python3 was found missing')
    return f


_NO_CHANGE = {n: _stopper(n) for n in (
    '_fedhub_root_run', '_module_run_root', '_ssh_probe', '_get_unattended_upgrades_status_remote',
    '_run_unattended_upgrades_remote', '_find_fedhub_deb_in_uploads', '_fedhub_read_state',
    '_fedhub_copy_file', '_fedhub_next_numbered_ca_name', '_get_fedhub_cert_password')}


def test_deploy_stops_with_one_plain_line_when_python3_is_missing():
    probe = _Probe()
    log, status = [], {'running': True, 'complete': False, 'error': False}
    ns = _ns('_fedhub_run_remote_package_install', datetime=datetime, load_settings=lambda: {},
             _get_fedhub_deployment_config=lambda s: dict(REMOTE), _takserver_installed_local=lambda: False,
             _fedhub_host_refusal=lambda cfg: '', _module_run=probe,
             _tak_pkg_link_refusal=lambda run_remote=None, where='': '',  # ops #2639: no link
             **_NO_CHANGE)
    ns['_fedhub_run_remote_package_install'](log, status, phase_label='Deploy')
    errors = [ln.split('] ', 1)[1] for ln in log if '✗' in ln]
    assert errors == [f'✗ {NO_PY}'], log
    assert status == {'running': False, 'complete': True, 'error': True}
    assert probe.cmds == ['if command -v python3 >/dev/null 2>&1; then echo PY_OK; else echo PY_MISSING; fi']


def test_rotate_ca_stops_with_one_plain_line_when_python3_is_missing():
    probe = _Probe()
    log, status = [], {'running': True, 'complete': False, 'error': False}
    ns = _ns('run_fedhub_remote_rotate_ca', datetime=datetime, load_settings=lambda: {},
             _get_fedhub_deployment_config=lambda s: dict(REMOTE), _module_run=probe,
             fedhub_rotate_log=log, fedhub_rotate_status=status, **_NO_CHANGE)
    ns['run_fedhub_remote_rotate_ca']()
    assert log == [f'✗ {NO_PY}']
    assert status == {'running': False, 'complete': True, 'error': True}
    assert probe.cmds == [f'test -d {FH} && echo OK',
                          'if command -v python3 >/dev/null 2>&1; then echo PY_OK; else echo PY_MISSING; fi']


def test_python3_guard_reads_only_a_remote_host():
    probe = _Probe()
    ns = _ns(_module_run=probe)
    assert ns['_fedhub_python3_guard'](LOCAL) == '' and probe.cmds == []
    assert ns['_fedhub_python3_guard'](REMOTE) == NO_PY
    assert ns['_fedhub_python3_guard'](REMOTE) == NO_PY
    probe.missing = False
    assert ns['_fedhub_python3_guard'](REMOTE) == ''


def test_backup_with_no_python3_does_not_tell_to_free_disk_space():
    src = _src('_fedhub_run_remote_package_install')
    i = src.index('Could not copy the hub certificates and config aside')
    block = src[i:i + 600]
    assert 'if bk_out == _FEDHUB_NO_PYTHON3:' in block


# ---- the whole Update and Rotate CA, link-safe, against a stand-in hub folder -----------------------

class _SafeUpdate(upd.Update):
    """The ops #1339 stand-in hub, run with the link-safe steps (a remote hub host or a root console)."""

    def __init__(self, root):
        super().__init__(root)
        self.cmds, self.root_steps = [], []
        self.bk = self.root / 'var-lib-backups'
        self.extra_ns = {
            '_fedhub_link_safe': lambda cfg: True,
            '_fedhub_root_run': self._rec_root_run,
            '_module_run_root': self._module_run_root,
            '_module_run': self._rec_module_run,
            '_FEDHUB_BACKUP_DIR': str(self.bk),
        }

    def _rec_module_run(self, cfg, cmd, timeout=120, log_fn=None):
        self.cmds.append(cmd)
        return self._module_run(cfg, cmd, timeout=timeout)

    def _rec_root_run(self, cfg, argv, timeout=120):
        self.root_steps.append(list(argv))
        return self._root_run(cfg, argv, timeout=timeout)


@pytest.fixture()
def safehub():
    with tempfile.TemporaryDirectory() as d:
        yield _SafeUpdate(d)


def test_link_safe_update_keeps_the_hub_and_writes_no_root_step_in_the_hub_folder(safehub):
    hub = safehub
    hub.configs(sso='true')
    hub.manual_certs()
    before = hub.snapshot()
    hub.run()
    log = '\n'.join(hub.log)
    assert hub.status['error'] is False, log
    assert hub.snapshot() == before
    kept = sorted(hub.bk.glob('pre-update-*'))
    assert len(kept) == 1 and (kept[0] / 'certs' / 'files' / 'ca.pem').exists(), log
    assert f'saved in {kept[0]} (root only)' in log
    assert not (hub.fh / 'backups').exists(), 'the Update backup is not in the hub folder any more'
    fh = str(hub.fh)
    assert ['chown', '-R', 'tak:tak', fh] in hub.root_steps
    assert all(s[0] in ('mkdir', 'touch', 'chown', 'cp') for s in hub.root_steps), hub.root_steps
    # every command that names the hub folder and edits there runs as tak, not as root
    for c in hub.cmds:
        if fh in c and re.search(r'\bsed -i|\bcp |\btee\b|\bmv\b', c):
            assert c.startswith('sudo -n -u tak ') or 'mktemp' in c, c
            assert _no_root_sudo(c), c
    assert 'keycloakAuthEndpoint' in (hub.fh / 'configs' / 'federation-hub-ui.yml').read_text()


def test_non_root_console_update_keeps_the_old_steps(tmp_path):
    """Lead call 1 (ops #2632): when the link-safe form is off (a local hub, root console with the
    broker shims), ops #2610 does not change the Update steps. The ops #1339 stand-in sets
    _fedhub_nonroot_local to False, so this runs the shell steps."""
    hub = upd.Update(str(tmp_path))
    cmds = []
    hub.extra_ns = {
        '_fedhub_link_safe': lambda cfg: False,
        '_fedhub_root_run': _stopper('_fedhub_root_run'),
        '_module_run_root': _stopper('_module_run_root'),
        '_module_run': lambda cfg, cmd, timeout=120, log_fn=None: (cmds.append(cmd), hub._module_run(cfg, cmd))[1],
    }
    hub.configs(sso='true')
    hub.manual_certs()
    hub.run()
    assert hub.status['error'] is False, '\n'.join(hub.log)
    assert len(hub.backups()) == 1, 'the old path keeps its backup in the hub folder'
    assert not any('sudo -n -u tak sh -c' in c for c in cmds)
    assert any(c.startswith(f'cd {hub.fh} && sudo mkdir -p {hub.fh}/backups') for c in cmds)   # ops #2632: absolute
    assert any('sudo sed -i "s/^allowOauth:.*/allowOauth: true/"' in c for c in cmds)


class _SafeRotate(rot.Hub):
    def __init__(self, root):
        super().__init__(root)
        self.root_steps = []

    def _root_run(self, cfg, argv, timeout=120):
        self.root_steps.append(list(argv))
        return super()._root_run(cfg, argv, timeout=timeout)


def test_link_safe_rotate_ca_twice_backs_up_outside_and_changes_owner_first(tmp_path):
    hub = _SafeRotate(str(tmp_path))
    hub.deploy_certs()
    hub.rotate(remote=True)
    log = '\n'.join(hub.log)
    assert hub.status['error'] is False, log
    assert hub.text('ca.pem') == 'int FEDHUB-INT-CA-01'
    hub.rotate(remote=True)
    assert hub.status['error'] is False, '\n'.join(hub.log)
    assert hub.text('ca.pem') == 'int FEDHUB-INT-CA-02'
    assert hub.root_steps == [['chown', '-R', 'tak:tak', str(hub.fh)]] * 2
    tgz = sorted((tmp_path / 'fedhub-backups').glob('pre-rotate-*.tgz'))
    assert len(tgz) >= 1, log
    assert 'Backup created: ' + str(tmp_path / 'fedhub-backups') in log
    assert not list((hub.certs / 'backups').glob('*.tgz')), 'the archive is not in the hub folder'
    assert len(hub.stashed()) >= 1


def test_link_safe_rotate_stops_before_any_change_when_the_owner_step_is_refused(tmp_path):
    hub = _SafeRotate(str(tmp_path))
    hub.deploy_certs()
    before = {p.name: p.read_text() for p in hub.files.iterdir()}
    hub._root_run = lambda cfg, argv, timeout=120: (False, 'tak-tree: DENIED: a link in the path')
    hub.rotate(remote=True)
    log = '\n'.join(hub.log)
    assert hub.status['error'] is True
    assert '✗ Stopped before any change.' in log
    assert {p.name: p.read_text() for p in hub.files.iterdir()} == before
    assert not (hub.certs / 'backups').exists()
