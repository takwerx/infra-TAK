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
"""TAK Server folder: the guard for root steps on names in it (ops #2612).

The TAK Server account owns the TAK Server folder (/opt/tak). A root step that changes a
name in that folder goes through a helper made for it:

  - Guard Dog scripts: `gd_tak_owner_run` (the step runs as the owner of the folder), or a
    one-step helper that opens the folder with no link followed (`_GD_ROTATE_PY`,
    `_CC_PW_PY`, `cc_private_copy`).
  - app.py: the `_tak_tree_*` helpers and the broker.

These tests read the code. They fail when a new root step changes a name in the TAK
folder with a plain command (rm, mv, cp, chown, chmod, ln, sed -i, a `>` redirect, ...).
The app.py steps that were there on Fri Dec 25, 2026 are in KNOWN_APP_STEPS, each with a
tag. A KNOWN_APP_STEPS entry that the code no longer has also fails the test, so the list
gets shorter when a step moves to a helper.

The name /opt/tak itself is in /opt, which root owns: steps on that name are not in scope.
"""

import ast
import collections
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
GD = REPO / 'scripts' / 'guarddog'
APP = REPO / 'app.py'

CHANGING = ('rm', 'rmdir', 'unlink', 'mv', 'cp', 'install', 'rsync', 'ln', 'touch', 'truncate',
            'tee', 'mkdir', 'chown', 'chgrp', 'chmod', 'setfacl', 'sed')
# sed changes a file only with -i (or --in-place); a sed that reads is not a step.
_CH = r'(?:' + '|'.join(c for c in CHANGING if c != 'sed') + r'|sed\s+(?:-[^\s-]*\s+)*(?:-[a-zA-Z]*i|--in-place))'
# Where a command word starts in a shell line. A word after any other command word (for
# example `gd_tak_owner_run rm ...` or `logger "... rm ..."`) is not a start.
_START = r'(?:^|[;&|(`]\s*|\bthen\s+|\bdo\s+|\belse\s+|\bsudo\s+(?:-\S+\s+)*)'
_ASSIGN = re.compile(r'^(?:local\s+|export\s+|readonly\s+)?([A-Za-z_]\w*)=(.*)$')
_FOR = re.compile(r'^for\s+([A-Za-z_]\w*)\s+in\s+(.*?)(?:;\s*do\b.*)?$')

# ---------------------------------------------------------------- Guard Dog scripts


def _code(text):
    out = []
    for i, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if s and not s.startswith('#'):
            out.append((i, s))
    return out


def _name_re(names):
    return r'(?:/opt/tak/[^\s"\']|\$\{?(?:' + '|'.join(sorted(names)) + r')\b)'


def _tak_names(code):
    """Shell names that hold a name in the TAK folder: GD_TAK_DIR, a name set to /opt/tak or
    to a name below it, and (again and again) a name set from one of those."""
    names = {'GD_TAK_DIR'}
    first = re.compile(r'^["\']?/opt/tak(?:/|["\'\s]|$)')
    while True:
        before = len(names)
        pat = _name_re(names)
        for _, s in code:
            for rx in (_ASSIGN, _FOR):
                m = rx.match(s)
                if m and (first.match(m.group(2)) or re.search(pat, m.group(2))):
                    names.add(m.group(1))
        if len(names) == before:
            return names


def gd_root_steps(text):
    """(line number, line) for each plain changing command on a TAK folder name."""
    code = _code(text)
    pat = _name_re(_tak_names(code))
    cmd = re.compile(_START + _CH + r'\b[^;|&]*' + pat)
    red = re.compile(r'(?<![<>&0-9])>>?\s*"?' + pat)
    return [(i, s) for i, s in code if cmd.search(s) or red.search(s)]


GD_SCRIPTS = sorted(p.name for p in GD.glob('*.sh'))


def test_the_guard_dog_scan_reads_every_script():
    assert len(GD_SCRIPTS) > 30
    assert 'tak-oom-watch.sh' in GD_SCRIPTS and '_gd-tak-lib.sh' in GD_SCRIPTS


@pytest.mark.parametrize('script', GD_SCRIPTS)
def test_no_guard_dog_root_step_changes_a_tak_folder_name_without_the_helper(script):
    hits = gd_root_steps((GD / script).read_text())
    assert not hits, (
        '%s changes a name in the TAK folder as root with a plain command. Use '
        'gd_tak_owner_run, or one step on the open folder (see _GD_ROTATE_PY): %r' % (script, hits))


@pytest.mark.parametrize('line', [
    'rm -rf /opt/tak/work',
    '    rm -rf /opt/tak/work',
    'gd_is_container || rm -rf /opt/tak/work',
    'sudo rm -f /opt/tak/logs/x.log',
    'sudo -n chown tak:tak /opt/tak/certs/files/a.jks',
    'cp /tmp/x /opt/tak/CoreConfig.xml',
    "sed -i 's/a/b/' /opt/tak/CoreConfig.xml",
    'echo x > /opt/tak/logs/a.log',
    'echo x >> "$GD_TAK_DIR/logs/a.log"',
    'if true; then chmod 600 ${GD_TAK_DIR}/CoreConfig.xml; fi',
])
def test_the_guard_dog_scan_finds_a_plain_root_step(line):
    assert gd_root_steps(line + '\n')


def test_the_guard_dog_scan_follows_a_name_set_from_a_tak_name():
    text = '\n'.join([
        'LOGDIR="/opt/tak/logs"',
        '_f="$LOGDIR/takserver-api.log"',
        'HIT_FILES="$HIT_FILES $_f"',
        'for _f in $HIT_FILES; do',
        '  mv "$_f" "$_f.old" 2>/dev/null || true',
        'done',
    ])
    assert [i for i, _ in gd_root_steps(text)] == [5]


@pytest.mark.parametrize('line', [
    'gd_tak_owner_run rm -rf /opt/tak/work',
    'gd_tak_owner_run rm -rf /opt/tak/work || logger -t takguard "could not rm /opt/tak/work"',
    '# rm -rf /opt/tak/work',
    'rm -rf /opt/tak-guarddog/old',
    'rm -f /opt/tak',
    'grep -q x /opt/tak/logs/a.log 2>/dev/null',
    'cat /opt/tak/CoreConfig.xml > /tmp/copy',
    'python3 -I -c "$_GD_ROTATE_PY" /opt/tak/logs/a.log "$ts"',
    'mkdir -p /var/log/takguard',
    'p=$(sed -n \'s#^a#b#p\' "${GD_TAK_SETENV:-/opt/tak/setenv.sh}" 2>/dev/null | head -1)',
])
def test_the_guard_dog_scan_lets_a_helper_or_a_read_pass(line):
    assert not gd_root_steps(line + '\n')


# ---------------------------------------------------------------- app.py

_TAK_IN = re.compile(r'/opt/tak/[^\s"\'{]|/opt/tak/\{')
_SHELL = re.compile(r'(?:^|[;&|(`\'"]\s*|\bthen\s+|\bdo\s+|\bsudo\s+(?:-\S+\s+)*)' + _CH
                    + r'\b[^;|&\n]*/opt/tak/\S')
_REDIRECT = re.compile(r'(?<![<>&0-9])>>?\s*["\']?/opt/tak/\S')
# Calls whose text is shown to a person, never run.
_TEXT_ONLY = {'log', 'log_step', 'plog', 'print', 'flash', 'jsonify', '_log', 'logger'}
_PY_CHANGING = {
    ('os', 'remove'), ('os', 'unlink'), ('os', 'rename'), ('os', 'replace'), ('os', 'chmod'),
    ('os', 'chown'), ('os', 'lchown'), ('os', 'mkdir'), ('os', 'makedirs'), ('os', 'symlink'),
    ('os', 'link'), ('os', 'rmdir'), ('os', 'truncate'), ('shutil', 'copy'), ('shutil', 'copy2'),
    ('shutil', 'copyfile'), ('shutil', 'move'), ('shutil', 'rmtree'), ('shutil', 'chown'),
}


def _text(n):
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return n.value
    if isinstance(n, ast.JoinedStr):
        return ''.join(v.value if isinstance(v, ast.Constant) else '{}' for v in n.values)
    return None


def app_root_steps(src):
    """Counter of (top-level function, step text) for each plain changing step on a TAK
    folder name: an argv list, a shell string that is run, or a Python file call."""
    tree = ast.parse(src)
    parent, owner = {}, {}
    for top in tree.body:
        name = getattr(top, 'name', '<module>')
        for n in ast.walk(top):
            owner[id(n)] = name
            for c in ast.iter_child_nodes(n):
                parent[id(c)] = n

    def text_only(n):
        p = parent.get(id(n))
        while p is not None:
            if isinstance(p, ast.Expr) and isinstance(p.value, ast.Constant):
                return True        # a docstring
            if isinstance(p, ast.Call):
                f = p.func
                return (getattr(f, 'id', None) or getattr(f, 'attr', '')) in _TEXT_ONLY
            p = parent.get(id(p))
        return False

    hits = collections.Counter()
    for n in ast.walk(tree):
        if isinstance(n, (ast.List, ast.Tuple)) and n.elts:
            words = [_text(e) for e in n.elts]
            i = 0
            while i < len(words) and words[i] in ('sudo', '-n', 'env', 'nice'):
                i += 1
            if words[i:i + 1] == ['sed'] and not any(
                    w and re.match(r'-[a-zA-Z]*i|--in-place', w) for w in words[i + 1:]):
                continue
            if i < len(words) and words[i] in CHANGING and any(
                    w and _TAK_IN.search(w) for w in words[i + 1:]):
                hits[(owner[id(n)], ' '.join(w if w is not None else '<expr>' for w in words))] += 1
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(
                n.func.value, ast.Name) and (n.func.value.id, n.func.attr) in _PY_CHANGING:
            if any(_text(a) and _TAK_IN.search(_text(a)) for a in n.args):
                hits[(owner[id(n)], ast.unparse(n))] += 1
        elif isinstance(n, ast.Call) and getattr(n.func, 'id', None) == 'open' and n.args:
            mode = _text(n.args[1]) if len(n.args) > 1 else None
            for k in n.keywords:
                if k.arg == 'mode':
                    mode = _text(k.value)
            if _text(n.args[0]) and _TAK_IN.search(_text(n.args[0])) and mode and set(mode) & set('wax+'):
                hits[(owner[id(n)], ast.unparse(n))] += 1
        if isinstance(n, ast.JoinedStr) or (
                isinstance(n, ast.Constant) and not isinstance(parent.get(id(n)), ast.JoinedStr)):
            t = _text(n)
            if t and (_SHELL.search(t) or _REDIRECT.search(t)) and not text_only(n):
                hits[(owner[id(n)], t)] += 1
    return hits


NEXT = 'read in the next part of ops #2612'
INSTALL = 'install or update step: read in the next part of ops #2612'
REMOTE = 'runs on the Federation Hub host: read in the next part of ops #2612'
TEXT = 'text shown to the operator, not run'

# (top-level function, step text) -> tag. In the step text, {} is a value put in at run time
# and <expr> is an argv word that is not a fixed string.
KNOWN_APP_STEPS = {
    ('_deploy_takserver_container', 'chown -R -h {}:{} /opt/tak/certs'): INSTALL,
    ('_deploy_takserver_container', 'rm -f /opt/tak/CoreConfig.xml.backup'): INSTALL,
    ('_deploy_takserver_container', 'rm -rf /opt/tak/certs/files'): INSTALL,
    ('_deploy_takserver_container',
     'sed -i -f /dev/stdin /opt/tak/CoreConfig.xml /opt/tak/CoreConfig.example.xml'): INSTALL,
    ('_seed_coreconfig_from_example', 'cp /opt/tak/CoreConfig.example.xml /opt/tak/CoreConfig.xml'): INSTALL,
    ('run_takserver_deploy', 'chown -R -h tak:tak /opt/tak/certs'): INSTALL,
    ('run_takserver_deploy', 'chown -h tak:tak /opt/tak/CoreConfig.xml'): INSTALL,
    ('run_takserver_deploy',
     'chown -h tak:tak /opt/tak/certs/cert-metadata.sh /opt/tak/certs/cert-metadata.sh.original'): INSTALL,
    ('run_takserver_deploy', 'rm -rf /opt/tak/certs/files'): INSTALL,
    ('takserver_two_server_deploy_server_two', 'chown -h tak:tak /opt/tak/CoreConfig.xml'): INSTALL,
    ('takserver_two_server_deploy_server_two',
     'cp /opt/tak/CoreConfig.example.xml /opt/tak/CoreConfig.xml'): INSTALL,

    ('_fedhub_run_remote_package_install', 'chown tak:tak /opt/tak/certs'): REMOTE,
    ('_fedhub_run_remote_package_install', 'chown tak:tak /opt/tak/certs/keycloak.der'): REMOTE,
    ('_fedhub_run_remote_package_install', 'mkdir -p /opt/tak/certs'): REMOTE,
    ('_fedhub_run_remote_package_install',
     'sudo mkdir -p /opt/tak/certs && sudo chown tak:tak /opt/tak/certs && echo | openssl s_client '
     '-connect {}:{} -servername {} 2>/dev/null | openssl x509 -outform DER -out '
     '/opt/tak/certs/keycloak.der 2>/dev/null && chown tak:tak /opt/tak/certs/keycloak.der && '
     'chmod 644 /opt/tak/certs/keycloak.der'): REMOTE,
    ('_fedhub_run_remote_package_install',
     'sudo mkdir -p /opt/tak/federation-hub/policies && if [ -z "$(ls /opt/tak/federation-hub/policies '
     '2>/dev/null)" ]; then sudo touch /opt/tak/federation-hub/policies/fedhub-install-placeholder; fi'): REMOTE,
    ('fedhub_enable_authentik_api',
     'sudo mkdir -p /opt/tak/certs && sudo chown tak:tak /opt/tak/certs && echo | openssl s_client '
     '-connect {}:{} -servername {} 2>/dev/null | openssl x509 -outform DER -out '
     '/opt/tak/certs/keycloak.der 2>/dev/null && chown tak:tak /opt/tak/certs/keycloak.der && '
     'chmod 644 /opt/tak/certs/keycloak.der && ls -la /opt/tak/certs/keycloak.der'): REMOTE,

    ('_tak_rollback', 'chmod -R g+rwX /opt/tak/certs/files'): NEXT,
    ('_tak_rollback', 'chmod 640 /opt/tak/UserAuthenticationFile.xml'): NEXT,
    ('_tak_rollback', 'chown -R -h {}:{} /opt/tak/certs/files'): NEXT,
    ('_tak_rollback', 'chown -h {}:{} /opt/tak/UserAuthenticationFile.xml'): NEXT,
    ('_tak_rollback', 'cp -p <expr> /opt/tak/CoreConfig.xml'): NEXT,
    ('takserver_rotate_intca',
     "sed -i 's/^CA_VALIDITY=.*/CA_VALIDITY={}/' /opt/tak/certs/cert-metadata.sh"): NEXT,
    ('takserver_rotate_intca',
     "sed -i 's/^INTERMEDIATE_VALIDITY.*/INTERMEDIATE_VALIDITY={}/' /opt/tak/certs/cert-metadata.sh"): NEXT,
    ('takserver_rotate_rootca', 'chown -R -h tak:tak /opt/tak/certs'): NEXT,
    ('takserver_rotate_rootca',
     "docker run --rm -v {}:/opt/tak:z --entrypoint bash {} -c 'rm -rf /opt/tak/certs/.le-keep && "
     "mkdir -p /opt/tak/certs/.le-keep && (mv /opt/tak/certs/files/takserver-le.* "
     "/opt/tak/certs/.le-keep/ 2>/dev/null; true) && rm -rf /opt/tak/certs/files && mkdir -p "
     "/opt/tak/certs/files && (mv /opt/tak/certs/.le-keep/* /opt/tak/certs/files/ 2>/dev/null; true) "
     "&& rm -rf /opt/tak/certs/.le-keep' 2>&1"): NEXT,
    ('takserver_rotate_rootca', 'mkdir -p /opt/tak/certs/files'): NEXT,
    ('takserver_rotate_rootca', 'mv /opt/tak/certs/files/{} {}/{}'): NEXT,
    ('takserver_rotate_rootca', 'mv {}/{} /opt/tak/certs/files/{}'): NEXT,
    ('takserver_rotate_rootca', 'rm -rf /opt/tak/certs/files'): NEXT,

    ('takserver_two_server_runbook',
     'sudo scp <user>@{}:"$(ssh <user>@{} sudo -u postgres psql -tAc \'show data_directory\')'
     '/infratak-db.crt" /opt/tak/certs/files/takdb-root.crt && sudo chown tak:tak '
     '/opt/tak/certs/files/takdb-root.crt'): TEXT,
}


def test_every_app_root_step_on_a_tak_folder_name_is_known():
    hits = app_root_steps(APP.read_text())
    new = {k: v for k, v in hits.items() if k not in KNOWN_APP_STEPS}
    assert not new, (
        'app.py has a new root step that changes a name in the TAK folder with a plain '
        'command. Use the _tak_tree_* helpers or the broker: %r' % sorted(new))


def test_every_known_app_step_is_still_in_app_py():
    hits = app_root_steps(APP.read_text())
    gone = sorted(k for k in KNOWN_APP_STEPS if k not in hits)
    assert not gone, 'Remove these from KNOWN_APP_STEPS; app.py no longer has them: %r' % gone


def test_every_known_app_step_has_a_tag():
    assert all(v in (NEXT, INSTALL, REMOTE, TEXT) for v in KNOWN_APP_STEPS.values())


@pytest.mark.parametrize('code', [
    "def f():\n    subprocess.run(_sudo_wrap(['chown', 'tak:tak', '/opt/tak/certs']))\n",
    "def f():\n    subprocess.run(['sudo', 'rm', '-f', '/opt/tak/CoreConfig.xml'])\n",
    "def f():\n    subprocess.run(['cp', src, f'/opt/tak/{name}'])\n",
    "def f():\n    run_cmd('rm -rf /opt/tak/certs/files')\n",
    "def f():\n    run_cmd(f'chown -R tak:tak /opt/tak/certs/{x}')\n",
    "def f():\n    run_cmd('echo 1 > /opt/tak/logs/a')\n",
    "def f():\n    os.remove('/opt/tak/CoreConfig.xml')\n",
    "def f():\n    shutil.copy2(src, '/opt/tak/CoreConfig.xml')\n",
    "def f():\n    open('/opt/tak/CoreConfig.xml', 'w')\n",
    "def f():\n    cmd = 'sudo mkdir -p /opt/tak/certs && '\n",
    "def f():\n    subprocess.run(['sed', '-i', 's/a/b/', '/opt/tak/CoreConfig.xml'])\n",
])
def test_the_app_scan_finds_a_plain_root_step(code):
    assert app_root_steps(code)


@pytest.mark.parametrize('code', [
    'def f():\n    """chown tak:tak /opt/tak/CoreConfig.xml."""\n',
    "def f():\n    log('run rm -rf /opt/tak/work on the host')\n",
    "def f():\n    subprocess.run(['rm', '-f', '/opt/tak'])\n",
    "def f():\n    subprocess.run(['cat', '/opt/tak/CoreConfig.xml'])\n",
    "def f():\n    subprocess.run(['rm', '-rf', '/opt/tak-guarddog/x'])\n",
    "def f():\n    open('/opt/tak/CoreConfig.xml')\n",
    "def f():\n    subprocess.run(['sed', '-n', '1p', '/opt/tak/CoreConfig.xml'])\n",
    "def f():\n    run_cmd('sed -n 1p /opt/tak/CoreConfig.xml')\n",
    "def f():\n    _tak_tree_create_local('/opt/tak/CoreConfig.xml', parts, data)\n",
])
def test_the_app_scan_lets_a_helper_or_a_read_pass(code):
    assert not app_root_steps(code)
