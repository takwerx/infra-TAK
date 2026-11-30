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
"""Where CloudTAK's source comes from (ops #1273, public #739).

Default: the newest upstream release tag of dfpc-coe/CloudTAK. The operator can instead name a
public GitHub fork and a branch; Deploy and Update then take that branch's newest commit.

Pure helpers only: this file imports nothing from app.py (Dependency Rule, see modules/__init__.py).
The git commands are built here and run by app.py, so a test can read exactly what would run.

Never reached by a default box: with no `cloudtak_source` setting, `resolve()` says custom=False
and app.py takes the code path it always took.
"""

import os
import re
import shlex
import subprocess
import time

UPSTREAM_URL = 'https://github.com/dfpc-coe/CloudTAK.git'
SETTINGS_KEY = 'cloudtak_source'
# Set once a fork has been checked out. It lets the next default (upstream) run put `origin`
# back, without ever touching an `origin` the operator set by hand while no fork was in use.
APPLIED_KEY = 'cloudtak_source_applied'

# github.com only, https only, no credentials, no port, no query. Owner: GitHub's rule (letters,
# digits, single hyphens). Repo: letters, digits, '.', '_', '-'. A trailing .git is optional.
_URL_RE = re.compile(r'^https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100}?)(?:\.git)?$')
# Branch names: git's own rules, narrowed. No leading '-' or '/', no '..', no '//', no '@{',
# no trailing '/' '.' or '.lock', only characters that need no shell quoting.
_BRANCH_RE = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9._/-]{0,99}$')


def normalize_url(url):
    """(ok, value). On success value is the canonical https URL ending in .git; else a plain reason."""
    u = (url or '').strip()
    if not u:
        return False, 'Enter the GitHub address of the fork.'
    m = _URL_RE.match(u)
    if not m or m.group(2) in ('.', '..') or m.group(2).endswith('.'):
        return False, 'Use a public GitHub address like https://github.com/OWNER/CloudTAK (https, github.com only).'
    return True, f'https://github.com/{m.group(1)}/{m.group(2)}.git'


def valid_branch(branch):
    b = (branch or '').strip()
    if not _BRANCH_RE.match(b):
        return False, 'Branch names use letters, digits and . _ - / only, and cannot start with - or /.'
    if '..' in b or '//' in b or b.endswith(('/', '.', '.lock')) or '/.' in b or '@{' in b:
        return False, 'That is not a valid Git branch name.'
    return True, b


def validate(url, branch):
    """(ok, {'url','branch'} or reason)."""
    ok, u = normalize_url(url)
    if not ok:
        return False, u
    ok, b = valid_branch(branch)
    if not ok:
        return False, b
    return True, {'url': u, 'branch': b}


def resolve(settings):
    """What Deploy and Update use right now.

    {'custom': False, ...} for the default. {'custom': True, 'url', 'branch', 'label'} for a fork.
    A stored value that no longer validates is NOT used (custom stays False, 'invalid' says why):
    a hand-edited settings.json must not put an odd string into a shell command.
    """
    raw = (settings or {}).get(SETTINGS_KEY)
    out = {'custom': False, 'url': UPSTREAM_URL, 'branch': '', 'label': '', 'invalid': '',
           'applied': bool((settings or {}).get(APPLIED_KEY))}
    if not raw:
        return out
    if not isinstance(raw, dict):
        out['invalid'] = 'The saved CloudTAK source is not readable. Using upstream.'
        return out
    ok, v = validate(raw.get('url'), raw.get('branch'))
    if not ok:
        out['invalid'] = f'The saved CloudTAK source is not valid ({v}) Using upstream.'
        return out
    out.update(custom=True, url=v['url'], branch=v['branch'],
               label=f"{v['url'][len('https://github.com/'):-len('.git')]}@{v['branch']}")
    return out


def _git(safe_dir):
    return f'git -c safe.directory={shlex.quote(safe_dir)}' if safe_dir else 'git'


def switch_cmd(src, safe_dir=None):
    """Shell fragment (run inside the CloudTAK folder) that makes the tree the newest commit of the
    fork's branch. `origin` is re-pointed first, because an existing tree points at upstream.
    Shallow, detached, `-f` like the tag checkout (untracked data and .env stay)."""
    g = _git(safe_dir)
    return (f'GIT_TERMINAL_PROMPT=0 {g} remote set-url origin {shlex.quote(src["url"])} && '
            f'GIT_TERMINAL_PROMPT=0 {g} fetch --depth 1 origin {shlex.quote("refs/heads/" + src["branch"])} && '
            f'{g} checkout -f FETCH_HEAD')


def origin_restore_prefix(src, safe_dir=None):
    """For a DEFAULT run only: when a fork was applied before, put `origin` back to upstream before
    the tag fetch. Empty string otherwise (no change to a default box)."""
    if src.get('custom') or not src.get('applied'):
        return ''
    return f'{_git(safe_dir)} remote set-url origin {shlex.quote(UPSTREAM_URL)} && '


def clone_cmd(src, dest):
    """Fresh clone of the fork's branch (shallow)."""
    return (f'GIT_TERMINAL_PROMPT=0 git clone --depth 1 --branch {shlex.quote(src["branch"])} '
            f'{shlex.quote(src["url"])} {shlex.quote(dest)}')


def run_switch(src, cwd, timeout=300, run=subprocess.run):
    """Local twin of switch_cmd: the same three git steps as argument lists, no shell, so nothing the
    operator typed is ever parsed by one. Stops at the first step that fails and returns that result;
    returns the last result when all pass. `timeout` is the budget for all three together."""
    env = dict(os.environ, GIT_TERMINAL_PROMPT='0')
    g = ['git', '-c', f'safe.directory={cwd}']
    steps = [g + ['remote', 'set-url', 'origin', src['url']],
             g + ['fetch', '--depth', '1', 'origin', 'refs/heads/' + src['branch']],
             g + ['checkout', '-f', 'FETCH_HEAD']]
    deadline = time.time() + timeout
    r = None
    for argv in steps:
        r = run(argv, cwd=cwd, capture_output=True, text=True, env=env,
                timeout=max(1, deadline - time.time()))
        if r.returncode != 0:
            return r
    return r


def run_clone(src, dest, timeout=600, run=subprocess.run):
    """Local twin of clone_cmd (argument list, no shell)."""
    return run(['git', 'clone', '--depth', '1', '--branch', src['branch'], src['url'], dest],
               capture_output=True, text=True, timeout=timeout,
               env=dict(os.environ, GIT_TERMINAL_PROMPT='0'))


def tip_sha(url, branch, timeout=30, run=subprocess.run):
    """The branch's newest commit id (40 hex) or None when the address or branch cannot be read.
    Public repositories only: a private one cannot be asked without a password and answers None."""
    try:
        r = run(['git', 'ls-remote', '--heads', url, f'refs/heads/{branch}'],
                capture_output=True, text=True, timeout=timeout,
                env={'GIT_TERMINAL_PROMPT': '0', 'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/tmp'})
    except Exception:
        return None
    if r.returncode != 0:
        return None
    for line in (r.stdout or '').splitlines():
        parts = line.split('\t')
        if len(parts) == 2 and parts[1] == f'refs/heads/{branch}' and re.fullmatch(r'[0-9a-f]{40}', parts[0]):
            return parts[0]
    return None


def version_label(branch, sha):
    return f'{branch}@{(sha or "")[:7]}'
