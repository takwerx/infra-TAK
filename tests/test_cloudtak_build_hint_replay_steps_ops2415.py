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
"""ops #2415: the build-failure hint gives the same Replay v1 steps as the Update guard.

Box test (Mon Dec 21, 2026): on Replay v1 the Marketplace uninstall fails twice (the API lint
stops on Replay's own api/stateless/lib/retention/replay.ts and blames "cots") and it deletes the
Marketplace copy. The first PR fixed the guard text. The lint branch of
`_cloudtak_build_failure_hint` still said "uninstall replay in the Marketplace". It now gives the
same three steps (Replay's own `install.sh --remove --no-build`, CloudTAK Update, Marketplace
Update on Replay). Other plugins keep the old text. The text is text only: no code path runs it.

app.py cannot be imported in a test, so the functions are cut out of it (loader in the GH #628 test).
"""

import ast

from test_cloudtak_lint_plugin_owner_gh628 import APP, REPLAY_FAIL, STEP_API, _hint, _text, _tree

STEPS_HEAD = 'To update: do these 3 steps in order.'
OLD_REPLAY = 'uninstall replay, then press Update again.'
OLD_OTHER = 'To update: open TAK Portal → CloudTAK Marketplace, uninstall livewx-radar, then press Update again.'


def _market_copy(ct, name='Replay'):
    d = ct / 'cloudtak-marketplace-plugins' / name
    d.mkdir(parents=True)
    (d / 'install.sh').write_text('#!/bin/sh\n')
    return d


def _livewx_lines():
    return ['#58     ,-[stateless/routes/plugin-livewx.ts:9:1]', '#58 Found 0 warnings and 1 error.', STEP_API]


def _livewx_tree(tmp_path, plugin_dirs):
    ct = _tree(tmp_path, plugin_dirs=plugin_dirs)
    (ct / 'api' / 'stateless' / 'routes').mkdir(parents=True)
    (ct / 'api' / 'stateless' / 'routes' / 'plugin-livewx.ts').write_text('export {};\n')
    return ct


def test_replay_with_marketplace_copy_runs_its_own_remover_from_that_folder(tmp_path):
    ct = _tree(tmp_path)
    copy = _market_copy(ct)
    out = _text(ct)
    assert STEPS_HEAD in out, out
    assert f'cd {copy} && sudo ./install.sh --remove --no-build {ct}' in out, out
    assert 'git clone' not in out
    assert '2. Press CloudTAK Update again.' in out
    assert '3. Open TAK Portal → CloudTAK Marketplace and press Update on Replay' in out
    assert OLD_REPLAY not in out


def test_half_installed_replay_is_still_found_from_the_file_names_and_the_copy(tmp_path):
    ct = _tree(tmp_path, plugin_dirs=())          # app/plugins/replay is gone
    _market_copy(ct)
    out = _text(ct)
    assert STEPS_HEAD in out and 'sudo ./install.sh --remove --no-build' in out, out
    assert 'uninstall the plugin that added these files' not in out


def test_replay_with_the_marketplace_copy_gone_clones_v1_into_a_private_folder(tmp_path):
    ct = _tree(tmp_path)
    out = _text(ct)
    assert STEPS_HEAD in out, out
    assert 'd=$(mktemp -d) && git clone --depth 1 --branch v1.5.2 https://github.com/dfndr13/cloudtak-replay-plugin "$d"' in out
    assert f'sudo "$d/install.sh" --remove --no-build {ct}; rm -rf "$d"' in out, out
    assert '/tmp/' not in out                      # scanner rule, ops #1871


def test_replay_plus_another_plugin_names_the_other_one_too(tmp_path):
    ct = _livewx_tree(tmp_path, ('replay', 'livewx-radar'))
    lines = ['#58     ,-[stateless/lib/replay-player.ts:4:1]',
             '#58     ,-[stateless/routes/plugin-livewx.ts:9:1]',
             '#58 Found 0 warnings and 2 errors.', STEP_API]
    out = '\n'.join(_hint()['_cloudtak_build_failure_hint'](lines, str(ct)))
    assert STEPS_HEAD in out and '--remove --no-build' in out, out
    assert 'Also uninstall livewx-radar in the Marketplace before step 2.' in out, out
    assert 'uninstall replay' not in out


def test_another_plugin_keeps_the_marketplace_uninstall_text(tmp_path):
    ct = _livewx_tree(tmp_path, ('livewx-radar',))
    out = '\n'.join(_hint()['_cloudtak_build_failure_hint'](_livewx_lines(), str(ct)))
    assert OLD_OTHER in out, out
    assert 'Install it again when its author supports this CloudTAK version.' in out
    assert STEPS_HEAD not in out and '--remove --no-build' not in out


def test_replay_v2_files_do_not_get_the_v1_steps(tmp_path):
    ct = _livewx_tree(tmp_path, ('replay',))
    (ct / 'api' / 'stateless' / 'routes' / 'plugin-replay.ts').write_text('export {};\n')
    lines = ['#58     ,-[stateless/routes/plugin-replay.ts:9:1]', '#58 Found 0 warnings and 1 error.', STEP_API]
    out = '\n'.join(_hint()['_cloudtak_build_failure_hint'](lines, str(ct)))
    assert STEPS_HEAD not in out and '--remove --no-build' not in out, out


def test_upstream_files_get_no_plugin_text(tmp_path):
    ct = _tree(tmp_path)
    lines = ['#58     ,-[stateless/lib/fetch.ts:3:1]', '#58 Found 0 warnings and 1 error.', STEP_API]
    out = '\n'.join(_hint()['_cloudtak_build_failure_hint'](lines, str(ct)))
    assert STEPS_HEAD not in out and 'Marketplace' not in out and 'not part of CloudTAK' not in out, out


def test_exactly_one_step_line_starts_with_the_prefix_the_footer_reads(tmp_path):
    ct = _tree(tmp_path)
    _market_copy(ct)
    step = [ln for ln in _text(ct).splitlines() if ln.strip().startswith('To update:')]
    assert step == ['  ' + STEPS_HEAD], step


def test_no_tree_gives_no_replay_steps(tmp_path):
    out = '\n'.join(_hint()['_cloudtak_build_failure_hint'](REPLAY_FAIL, None))
    assert STEPS_HEAD not in out and 'Files with findings:' in out


def _calls(func_name):
    fn = next(n for n in ast.parse(APP).body if isinstance(n, ast.FunctionDef) and n.name == func_name)
    return {c.func.id for c in ast.walk(fn) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)}


def test_guard_and_hint_share_one_step_text():
    assert '_cloudtak_replay_v1_steps' in _calls('_cloudtak_api_plugin_preflight')
    assert '_cloudtak_replay_v1_steps' in _calls('_cloudtak_build_failure_hint')
