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
"""ops #1532: a failed CloudTAK Update with a plugin installed must give a way out and keep the plugin whole.

Field (fresh-install box, Ubuntu 22.04, CloudTAK v14.0.1 with Replay v1.5.4, Update to v14.5.1):
the build failed at `npm run lint` on a file Replay added. Two things were wrong:
  1. the log ended "Running Update again will fail the same way" and the step above it said
     "update that plugin, or uninstall it" with no plugin name: Replay cannot be updated, only removed;
  2. the revert (`git checkout -f PREV_SHA`) threw away Replay's edits to 12 tracked CloudTAK files,
     while Replay's new (untracked) files stayed: the box held half of Replay.

app.py cannot be imported in a test, so the functions are cut out of it. The git trees are real.
"""

import ast
import os
import pathlib
import re
import shlex
import subprocess

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

def _node(name):
    return next(n for n in TREE.body
                if (isinstance(n, ast.FunctionDef) and n.name == name)
                or (isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets)))


def _src(name):
    return ast.get_source_segment(APP, _node(name))


CONSTS = ('_CT_EDITS_PATCH_MAX', '_CT_EDITS_PREFIX', '_CT_SHA_RE', '_CT_PLUGIN_STEP_PREFIX',
          '_CT_REPEATABLE_CAUSES', '_CLOUDTAK_REMOTE_MEDIA_PERL')
FUNCS = ('_cloudtak_git_at', '_cloudtak_save_tracked_edits', '_cloudtak_restore_tracked_edits',
         '_cloudtak_revert_hooks', '_cloudtak_revert_checkout', '_cloudtak_update_failed_note')


def _try_src(name):
    try:
        return _src(name)
    except StopIteration:      # not in app.py yet (the base the proof test must fail on)
        return None


def _load(**extra):
    parts = [x for x in (_try_src(n) for n in CONSTS + FUNCS) if x]
    ns = {'os': os, 're': re, 'shlex': shlex, 'subprocess': subprocess,
          '_run_cloudtak_prebuild_hooks': lambda *a, **k: (True, ''),
          '_cloudtak_shield_foreign_plugins': lambda *a, **k: None,
          '_cloudtak_repin_media_image': lambda *a, **k: None,   # ops #3156, tested on its own
          '_patch_cloudtak_minio_registry': lambda *a, **k: False,
          '_patch_cloudtak_compose_ports': lambda *a, **k: False}
    ns.update(extra)
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    ns.update(extra)           # a test's own limits win over the constants just loaded
    return ns


def _git(ct, *args):
    return subprocess.run(['git', '-C', str(ct), '-c', 'user.name=t', '-c', 'user.email=t@t', *args],
                          check=True, capture_output=True, text=True).stdout


def _tree(tmp_path):
    """A CloudTAK checkout at one commit. Returns (dir, sha)."""
    ct = tmp_path / 'CloudTAK'
    files = {'api/index.ts': 'export const routes = [];\n',
             'api/common/defaults.ts': 'export const days = 10;\n',
             'api/common/hub/index.ts': 'export const hub = 1;\n',
             'docker-compose.yml': 'ports:\n  - "5000:5000"\n',
             'api/routes/[id].ts': 'export const id = 1;\n',
             'app/src/main.ts': 'export {};\n'}
    for rel, txt in files.items():
        (ct / rel).parent.mkdir(parents=True, exist_ok=True)
        (ct / rel).write_text(txt)
    (ct / 'app' / 'logo.bin').write_bytes(bytes(range(256)))
    _git(ct, 'init', '-q')
    _git(ct, 'add', '-A')
    _git(ct, 'commit', '-qm', 'cloudtak v14.0.1')
    return ct, _git(ct, 'rev-parse', 'HEAD').strip()


def _replay_install(ct):
    """What Replay's install.sh does: edits to tracked files and brand-new files."""
    (ct / 'api/index.ts').write_text("export const routes = [];\nimport './replay-recorder.js';\n")
    (ct / 'api/common/defaults.ts').write_text('export const days = 10;\nexport const replay = true;\n')
    (ct / 'api/routes/[id].ts').write_text('export const id = 1;\nexport const replayId = 2;\n')
    (ct / 'app' / 'logo.bin').write_bytes(bytes(range(255, -1, -1)))
    (ct / 'api/replay-recorder.ts').write_text('export const rec = 1;\n')           # untracked


def _plog():
    lines = []
    return lines, lines.append


def _revert(ns, ct, sha, plog):
    """What a failed update does: the checkout -f of the old commit, then the revert steps."""
    return ns['_cloudtak_revert_checkout'](sha, plog, cloudtak_dir=str(ct))


# ── 1. the footer ends on the step that names the plugin (the hint itself: gh628 test) ────────

def test_footer_points_to_the_step_instead_of_saying_it_will_fail():
    ns = _load()
    lines, plog = _plog()
    hint = ['', 'Likely cause: the CloudTAK lint check (OXLint) failed.',
            '  To update: open TAK Portal → CloudTAK Marketplace, uninstall replay, then press Update again.']
    ns['_cloudtak_update_failed_note'](plog, hint)
    text = '\n'.join(lines)
    assert 'Do the step above, then press Update again.' in text, text
    assert 'Fix the cause above first' not in text


def test_footer_is_unchanged_for_other_causes():
    ns = _load()
    lines, plog = _plog()
    ns['_cloudtak_update_failed_note'](plog, ['Likely cause: the CloudTAK lint check (OXLint) failed.'])
    assert 'Running Update again will fail the same way' in '\n'.join(lines)
    lines.clear()
    ns['_cloudtak_update_failed_note'](plog)
    assert 'transient' in '\n'.join(lines) and 'Do the step above' not in '\n'.join(lines)


# ── 2. the plugin's edits to CloudTAK's own files survive a failed update ─────────────────────

def test_plugin_edits_survive_a_failed_update(tmp_path):
    """The proof test. Red on base (the revert resets the edited files), green with the fix."""
    ns = _load()
    ct, sha = _tree(tmp_path)
    _replay_install(ct)
    before = _git(ct, 'status', '--porcelain', '--untracked-files=all')
    lines, plog = _plog()
    save = ns.get('_cloudtak_save_tracked_edits')
    if save:                                           # base has no such step
        assert save(str(ct), sha, plog) == 4
    # the update's own checkout, then the failed build's revert
    _git(ct, 'checkout', '-f', sha)
    assert _git(ct, 'diff', '--name-only', 'HEAD') == ''   # the edits are gone: the bug
    _revert(ns, ct, sha, plog)
    after = _git(ct, 'status', '--porcelain', '--untracked-files=all')
    assert after == before, '\n'.join(lines) + '\n' + after
    assert 'replayId' in (ct / 'api/routes/[id].ts').read_text()
    assert (ct / 'app' / 'logo.bin').read_bytes() == bytes(range(255, -1, -1))
    assert (ct / 'api/replay-recorder.ts').exists()


def test_a_file_that_was_edited_again_is_not_applied_twice(tmp_path):
    """infra-TAK's own patch or an operator hook re-makes a file: restore must leave it alone."""
    patched = 'ports:\n  - "127.0.0.1:5000:5000"\n'

    def hooks(*a, **k):
        (ct / 'docker-compose.yml').write_text(patched)
        return True, ''
    ns = _load(_run_cloudtak_prebuild_hooks=hooks)
    ct, sha = _tree(tmp_path)
    (ct / 'docker-compose.yml').write_text(patched)           # the port patch was on before the update
    _replay_install(ct)
    lines, plog = _plog()
    assert ns['_cloudtak_save_tracked_edits'](str(ct), sha, plog) == 5
    _git(ct, 'checkout', '-f', sha)
    _revert(ns, ct, sha, plog)
    assert (ct / 'docker-compose.yml').read_text() == patched      # once, not twice
    assert 'replayId' in (ct / 'api/routes/[id].ts').read_text()
    assert 'Put back 4 edited CloudTAK file(s)' in '\n'.join(lines), lines


def test_nothing_is_put_back_onto_another_commit(tmp_path):
    ns = _load()
    ct, sha = _tree(tmp_path)
    _replay_install(ct)
    lines, plog = _plog()
    ns['_cloudtak_save_tracked_edits'](str(ct), sha, plog)
    _git(ct, 'checkout', '-f', sha)
    (ct / 'api/index.ts').write_text('export const routes = [1];\n')
    _git(ct, 'commit', '-qam', 'later')
    other = _git(ct, 'rev-parse', 'HEAD').strip()
    assert ns['_cloudtak_restore_tracked_edits'](str(ct), other, plog) == 0
    assert _git(ct, 'diff', '--name-only', 'HEAD') == ''


def test_a_clean_tree_keeps_nothing_and_an_old_copy_is_removed(tmp_path):
    ns = _load()
    ct, sha = _tree(tmp_path)
    lines, plog = _plog()
    stale = ct / '.git' / ('infratak-pre-update-' + 'a' * 40 + '.patch')
    stale.write_text('old')
    assert ns['_cloudtak_save_tracked_edits'](str(ct), sha, plog) == 0
    assert not stale.exists()
    assert not [f for f in os.listdir(ct / '.git') if f.startswith('infratak-pre-update-')]
    assert ns['_cloudtak_restore_tracked_edits'](str(ct), sha, plog) == 0


def test_a_patch_that_cannot_apply_leaves_the_clean_tree_and_says_so(tmp_path):
    ns = _load()
    ct, sha = _tree(tmp_path)
    _replay_install(ct)
    lines, plog = _plog()
    ns['_cloudtak_save_tracked_edits'](str(ct), sha, plog)
    _git(ct, 'checkout', '-f', sha)
    patch = ct / '.git' / f'infratak-pre-update-{sha}.patch'
    patch.write_text('not a patch\n')
    assert ns['_cloudtak_restore_tracked_edits'](str(ct), sha, plog) == 0
    assert 'Could not put back the edited CloudTAK files' in '\n'.join(lines), lines
    assert _git(ct, 'diff', '--name-only', 'HEAD') == ''


def test_too_big_a_patch_is_not_kept(tmp_path):
    ns = _load(_CT_EDITS_PATCH_MAX=100)
    ct, sha = _tree(tmp_path)
    _replay_install(ct)
    lines, plog = _plog()
    assert ns['_cloudtak_save_tracked_edits'](str(ct), sha, plog) == 0
    assert not [f for f in os.listdir(ct / '.git') if f.startswith('infratak-pre-update-')]


def test_save_and_restore_never_raise(tmp_path):
    ns = _load()
    lines, plog = _plog()
    assert ns['_cloudtak_save_tracked_edits'](str(tmp_path / 'nope'), 'a' * 40, plog) == 0
    assert ns['_cloudtak_restore_tracked_edits'](str(tmp_path / 'nope'), 'a' * 40, plog) == 0
    assert ns['_cloudtak_save_tracked_edits'](str(tmp_path), '', plog) == 0
    assert ns['_cloudtak_restore_tracked_edits'](str(tmp_path), 'not-a-sha', plog) == 0


# ── 3. a CloudTAK on another host: the same, over ssh ─────────────────────────────────────────

def _fake_ssh(ct):
    def probe(cfg, cmd, timeout=60):
        r = subprocess.run(['sh', '-c', cmd.replace('~/CloudTAK', str(ct))], capture_output=True, text=True)
        return r.returncode == 0, (r.stdout or '') + (r.stderr or '')
    return probe


def test_a_remote_host_keeps_and_puts_back_the_edits(tmp_path):
    ct, sha = _tree(tmp_path)
    ns = _load(_ssh_probe=_fake_ssh(ct))
    _replay_install(ct)
    before = _git(ct, 'status', '--porcelain', '--untracked-files=all')
    lines, plog = _plog()
    cfg = {'host': 'h'}
    assert ns['_cloudtak_save_tracked_edits'](None, sha, plog, remote_cfg=cfg) == 4
    _git(ct, 'checkout', '-f', sha)
    assert ns['_cloudtak_revert_checkout'](sha, plog, remote_cfg=cfg) is True
    assert _git(ct, 'status', '--porcelain', '--untracked-files=all') == before, lines


def test_a_remote_clean_tree_keeps_nothing(tmp_path):
    ct, sha = _tree(tmp_path)
    ns = _load(_ssh_probe=_fake_ssh(ct))
    lines, plog = _plog()
    assert ns['_cloudtak_save_tracked_edits'](None, sha, plog, remote_cfg={'host': 'h'}) == 0
    assert not [f for f in os.listdir(ct / '.git') if f.startswith('infratak-pre-update-')]


# ── 4. the wiring in the update itself ────────────────────────────────────────────────────────

def test_the_update_keeps_the_edits_before_its_checkout():
    start = APP.index('def run_cloudtak_update(')
    body = APP[start:APP.index('\ndef ', start + 10)]
    local = body.index('_cloudtak_save_tracked_edits(cloudtak_dir, prev_sha, plog)')
    assert local < body.index("checkout -f {release_tag}", local - 2000), 'local save must come first'
    remote = body.index('_cloudtak_save_tracked_edits(None, prev_sha, plog, remote_cfg=remote_cfg)')
    assert remote < body.index('git checkout -- . &&'), 'remote save must come before the remote checkout'
