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
"""ops #2415: the CloudTAK Update guard names the plugin that blocks the update.

Field (test8, Fri Dec 18, 2026): Update 13.128.0 -> 14.10.0 stopped because Replay v1's
`api/stateless/lib/replay-export.ts` imports `csv-stringify/sync`, which 14.10.0 dropped. The
guard found the plugin name from `app/plugins/<name>`, but Replay was half-installed there (its
api files present, `app/plugins/replay` gone), so the message said "a plugin you installed".

Fix: also match the file against `cloudtak-marketplace-plugins/<name>/core-integration/api/`.
For Replay the message gives the three steps in order. Box test (Mon Dec 21, 2026, home box, CloudTAK
13.128.0, Replay v1.5.2): the first text said "uninstall Replay in the Marketplace". That uninstall
FAILED twice (the API lint stops on Replay's own retention/replay.ts and blames "cots") and it deletes
the Marketplace copy. What worked: (1) Replay's own `install.sh --remove --no-build` from the
Marketplace copy, (2) CloudTAK Update (passed, 13.128.0 -> 14.10.0), (3) "Update" on Replay in the
Marketplace (it still lists v1 as installed; the Update installs v2 and it loads in CloudTAK).
So the steps now say that. When the Marketplace copy is gone, the file names alone say Replay v1 and
step 1 clones Replay v1.5.2 first. Other plugins keep the old closing line.
app.py cannot be imported in a test, so the functions are cut out of it.
"""

import ast
import json
import os
import pathlib
import re
import shlex
import subprocess

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

OLD_LINE = 'Install it again when its author supports this CloudTAK version.'
GENERIC = 'a plugin you installed'


def _node(name):
    return next((n for n in TREE.body
                 if (isinstance(n, ast.FunctionDef) and n.name == name)
                 or (isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets))), None)


def _src(name):
    n = _node(name)
    if n is None:
        # Only the new helper may be absent (the code before the fix): the tests then fail on
        # the message, not in the loader. Any other missing name is a real error.
        assert name in ('_cloudtak_marketplace_owner_of_api_files', '_CT_REPLAY_V1_FILE_RE',
                        '_cloudtak_replay_v1_steps', '_cloudtak_replay_marketplace_dir'), f'{name} not found in app.py'
        return ''
    return ast.get_source_segment(APP, n)


def _ns():
    consts = ('_CT_IMPORT_RE', '_CT_NPM_NAME_RE', '_CT_NODE_BUILTINS', '_CT_API_SKIP_DIRS',
              '_CT_MODULE_MISSING_RE', '_CT_REPLAY_V1_FILE_RE')
    funcs = ('_cloudtak_api_plugin_missing_packages', '_cloudtak_api_plugin_preflight',
             '_cloudtak_plugins_dir', '_cloudtak_lint_files_from_plugins',
             '_cloudtak_marketplace_owner_of_api_files',
             '_cloudtak_replay_v1_steps', '_cloudtak_replay_marketplace_dir')
    src = '\n\n'.join(_src(n) for n in consts + funcs)
    ns = {'os': os, 're': re, 'json': json, 'subprocess': subprocess, 'shlex': shlex}
    exec(compile(src, 'app.py', 'exec'), ns)
    ns['_cloudtak_web_dir'] = lambda ct: os.path.join(ct, 'app')
    ns['_cloudtak_plugins_dir'] = lambda ct: os.path.join(ct, 'app', 'plugins')
    return ns


API_PKG = {'name': '@tak-ps/cloudtak-api', 'version': '14.10.0',
           'dependencies': {'@tak-ps/node-cot': '^14.0.0', 'pg': '^8.0.0', 'zod': '^3.0.0'}}
CSV_IMPORT = "import { stringify } from 'csv-stringify/sync';\n"


def _git(ct, *args):
    subprocess.run(['git', '-C', str(ct), '-c', 'user.name=t', '-c', 'user.email=t@t', *args],
                   check=True, capture_output=True)


def _tree(tmp_path):
    """CloudTAK 14.10.0-shaped checkout with no plugin anywhere yet."""
    ct = tmp_path / 'CloudTAK'
    (ct / 'api' / 'stateless' / 'lib').mkdir(parents=True)
    (ct / 'app' / 'plugins').mkdir(parents=True)
    (ct / 'api' / 'package.json').write_text(json.dumps(API_PKG))
    (ct / 'api' / 'stateless' / 'lib' / 'helpers.ts').write_text("import pg from 'pg';\n")
    (ct / 'app' / 'plugins' / '.keep').write_text('')
    (ct / '.gitignore').write_text('node_modules/\n')
    _git(ct, 'init', '-q')
    _git(ct, 'add', '-A')
    _git(ct, 'commit', '-qm', 'cloudtak 14.10.0')
    return ct


def _api_file(ct, rel, body=CSV_IMPORT):
    f = ct / 'api' / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(body)


def _marketplace_copy(ct, plugin, rel, body=CSV_IMPORT):
    """The copy TAK Portal keeps under cloudtak-marketplace-plugins/<plugin>/core-integration/api/."""
    f = ct / 'cloudtak-marketplace-plugins' / plugin / 'core-integration' / 'api' / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(body)


def _run(ct, tag='v14.10.0'):
    log = []
    ok = _ns()['_cloudtak_api_plugin_preflight'](str(ct), log.append, tag)
    return ok, '\n'.join(log)


def _replay_v1(tmp_path, half):
    """Replay v1: api file in the tree, a Marketplace copy; `half` = app/plugins/replay gone."""
    ct = _tree(tmp_path)
    _api_file(ct, 'stateless/lib/replay-export.ts')
    _marketplace_copy(ct, 'replay', 'stateless/lib/replay-export.ts')
    if not half:
        (ct / 'app' / 'plugins' / 'replay').mkdir()
        (ct / 'app' / 'plugins' / 'replay' / 'index.ts').write_text('export default {};\n')
    return ct


def _assert_three_replay_steps(text, ct=None, gone=False):
    i1 = text.index('1. ')
    i2 = text.index('2. ')
    i3 = text.index('3. ')
    assert i1 < i2 < i3, text
    step1, step2, step3 = text[i1:i2], text[i2:i3], text[i3:]
    # Step 1: Replay's own remover (the Marketplace uninstall failed on the box), never the Marketplace.
    assert 'Remove Replay v1' in step1 and 'install.sh' in step1 and '--remove --no-build' in step1, text
    assert 'Marketplace' not in step1.split('\n', 1)[1], text   # only the note in the first line
    if ct is not None:
        if gone:
            assert 'd=$(mktemp -d) && git clone --depth 1 --branch v1.5.2 https://github.com/dfndr13/cloudtak-replay-plugin "$d"' in step1, text
            assert f'sudo "$d/install.sh" --remove --no-build {shlex.quote(str(ct))}; rm -rf "$d"' in step1, text
            assert 'replay-v1' not in step1, text   # no fixed name in a shared temp folder (scanner, ops #1871)
        else:
            src = os.path.join(str(ct), 'cloudtak-marketplace-plugins', 'replay')
            assert (f'cd {shlex.quote(src)} && sudo ./install.sh --remove --no-build {shlex.quote(str(ct))}') in step1, text
    assert 'Update again' in step2, text
    # Step 3: the Marketplace still lists Replay v1 as installed, so the button is Update.
    assert 'TAK Portal' in step3 and 'CloudTAK Marketplace' in step3, text
    assert 'press Update on Replay' in step3 and 'install Replay if it is not listed' in step3, text
    assert 'v2' in step3 and 'supports this CloudTAK' in step3, text


# ── the half-installed tree from test8 ───────────────────────────────────────────────────────
def test_half_installed_replay_is_named_from_the_marketplace_copy(tmp_path):
    ct = _replay_v1(tmp_path, half=True)
    assert not (ct / 'app' / 'plugins' / 'replay').exists()
    ok, text = _run(ct)
    assert ok is False
    assert GENERIC not in text, text
    assert 'Replay needs the npm package csv-stringify' in text, text
    assert 'CloudTAK v14.10.0 no longer includes' in text, text


def test_half_installed_replay_gets_the_three_steps_in_order(tmp_path):
    ct = _replay_v1(tmp_path, half=True)
    ok, text = _run(ct)
    assert ok is False
    _assert_three_replay_steps(text, ct)
    assert OLD_LINE not in text, text


def test_fully_installed_replay_gets_the_same_three_steps(tmp_path):
    ct = _replay_v1(tmp_path, half=False)
    ok, text = _run(ct)
    assert ok is False
    assert GENERIC not in text, text
    _assert_three_replay_steps(text, ct)
    assert OLD_LINE not in text, text


# ── the Marketplace copy is gone (a failed Marketplace uninstall deletes it; box test, Dec 21) ──
def _replay_v1_copy_gone(tmp_path, full):
    ct = _tree(tmp_path)
    for rel in ('stateless/lib/replay-export.ts', 'stateless/lib/retention/replay.ts'):
        _api_file(ct, rel, CSV_IMPORT if rel.endswith('export.ts') else "export const a = 1;\n")
    if full:
        (ct / 'app' / 'plugins' / 'replay').mkdir()
        (ct / 'app' / 'plugins' / 'replay' / 'index.ts').write_text('export default {};\n')
    assert not (ct / 'cloudtak-marketplace-plugins').exists()
    return ct


def test_replay_v1_is_named_from_its_file_names_when_the_marketplace_copy_is_gone(tmp_path):
    ct = _replay_v1_copy_gone(tmp_path, full=False)
    ok, text = _run(ct)
    assert ok is False
    assert GENERIC not in text, text
    assert 'Replay needs the npm package csv-stringify' in text, text
    _assert_three_replay_steps(text, ct, gone=True)
    assert OLD_LINE not in text, text


def test_a_copy_gone_replay_with_its_web_folder_still_gets_the_steps(tmp_path):
    ct = _replay_v1_copy_gone(tmp_path, full=True)
    ok, text = _run(ct)
    assert ok is False
    _assert_three_replay_steps(text, ct, gone=True)
    assert OLD_LINE not in text, text


def test_a_file_that_only_looks_a_little_like_replay_is_not_replay_v1(tmp_path):
    ct = _tree(tmp_path)
    _api_file(ct, 'stateless/lib/replayer-tools.ts')
    _api_file(ct, 'stateless/lib/my-replay-export.ts')
    ok, text = _run(ct)
    assert ok is False
    assert GENERIC in text and 'Replay' not in text and '1. ' not in text, text


def test_the_command_quotes_a_folder_name_with_spaces(tmp_path):
    ct = _replay_v1(tmp_path / 'a b', half=True) if (tmp_path / 'a b').mkdir() is None else None
    ok, text = _run(ct)
    assert ok is False
    assert shlex.quote(str(ct)) in text and "'" in shlex.quote(str(ct)), text
    _assert_three_replay_steps(text, ct)


# ── other plugins keep today's wording ───────────────────────────────────────────────────────
def test_another_half_installed_plugin_is_named_and_keeps_the_old_closing_line(tmp_path):
    ct = _tree(tmp_path)
    _api_file(ct, 'stateless/lib/zeta-tools.ts')
    _marketplace_copy(ct, 'acme-maps', 'stateless/lib/zeta-tools.ts')
    ok, text = _run(ct)
    assert ok is False
    assert GENERIC not in text, text
    assert 'acme-maps needs the npm package csv-stringify' in text, text
    assert OLD_LINE in text, text
    assert 'uninstall acme-maps' in text, text
    assert 'v2' not in text and '1. ' not in text, text


def test_a_plugin_with_no_marketplace_copy_still_says_a_plugin_you_installed(tmp_path):
    ct = _tree(tmp_path)
    _api_file(ct, 'stateless/lib/zeta-tools.ts')
    ok, text = _run(ct)
    assert ok is False
    assert GENERIC in text, text
    assert OLD_LINE in text, text


def test_a_marketplace_copy_of_another_file_does_not_name_the_plugin(tmp_path):
    ct = _tree(tmp_path)
    _api_file(ct, 'stateless/lib/zeta-tools.ts')
    _marketplace_copy(ct, 'acme-maps', 'stateless/lib/other.ts')
    ok, text = _run(ct)
    assert ok is False
    assert GENERIC in text and 'acme-maps' not in text, text


def test_only_the_core_integration_api_folder_counts(tmp_path):
    ct = _tree(tmp_path)
    _api_file(ct, 'stateless/lib/zeta-tools.ts')
    f = ct / 'cloudtak-marketplace-plugins' / 'acme-maps' / 'other' / 'api' / 'stateless' / 'lib' / 'zeta-tools.ts'
    f.parent.mkdir(parents=True)
    f.write_text(CSV_IMPORT)
    ok, text = _run(ct)
    assert ok is False
    assert GENERIC in text and 'acme-maps' not in text, text


def test_two_plugins_are_both_named_and_replay_still_gets_its_steps(tmp_path):
    ct = _replay_v1(tmp_path, half=True)
    _api_file(ct, 'stateless/lib/zeta-tools.ts')
    _marketplace_copy(ct, 'acme-maps', 'stateless/lib/zeta-tools.ts')
    ok, text = _run(ct)
    assert ok is False
    assert 'Replay' in text and 'acme-maps' in text, text
    assert GENERIC not in text, text
    _assert_three_replay_steps(text, ct)
    assert OLD_LINE in text, text   # the other plugin still waits for its author


# ── the helper on its own, and the safety nets ───────────────────────────────────────────────
def test_the_helper_returns_the_plugin_folder_names(tmp_path):
    ct = _replay_v1(tmp_path, half=True)
    ns = _ns()
    assert ns['_cloudtak_marketplace_owner_of_api_files'](['stateless/lib/replay-export.ts'], str(ct)) == ['replay']
    assert ns['_cloudtak_marketplace_owner_of_api_files'](['stateless/lib/nope.ts'], str(ct)) == []
    assert ns['_cloudtak_marketplace_owner_of_api_files']([], str(ct)) == []


def test_the_helper_never_follows_a_path_out_of_the_folder(tmp_path):
    ct = _replay_v1(tmp_path, half=True)
    (tmp_path / 'outside.ts').write_text(CSV_IMPORT)
    got = _ns()['_cloudtak_marketplace_owner_of_api_files'](
        ['../../../../../outside.ts', '/etc/passwd', 'stateless/../lib/replay-export.ts'], str(ct))
    assert got == [], got


def test_the_helper_never_raises(tmp_path):
    ns = _ns()
    assert ns['_cloudtak_marketplace_owner_of_api_files'](['a.ts'], str(tmp_path / 'nothing')) == []
    assert ns['_cloudtak_marketplace_owner_of_api_files'](['a.ts'], None) == []
    ct = _tree(tmp_path)
    (ct / 'cloudtak-marketplace-plugins').write_text('a file, not a folder')
    assert ns['_cloudtak_marketplace_owner_of_api_files'](['a.ts'], str(ct)) == []


def test_a_folder_named_replay_without_core_integration_is_not_v1(tmp_path):
    """Replay v2 has no core-integration folder: it can never trigger the v1 steps."""
    ct = _tree(tmp_path)
    _api_file(ct, 'stateless/lib/zeta-tools.ts')
    (ct / 'cloudtak-marketplace-plugins' / 'replay' / 'plugin').mkdir(parents=True)
    (ct / 'cloudtak-marketplace-plugins' / 'replay' / 'plugin' / 'index.ts').write_text('x\n')
    ok, text = _run(ct)
    assert ok is False
    assert GENERIC in text and 'v2' not in text, text


def test_the_guard_still_passes_when_nothing_is_missing(tmp_path):
    ct = _replay_v1(tmp_path, half=True)
    (ct / 'api' / 'package.json').write_text(json.dumps(
        dict(API_PKG, dependencies=dict(API_PKG['dependencies'], **{'csv-stringify': '^6.0.0'}))))
    ok, text = _run(ct, 'v13.128.0')
    assert ok is True and text == ''


def test_the_preflight_never_raises_when_the_marketplace_lookup_breaks(tmp_path):
    ct = _replay_v1(tmp_path, half=True)
    ns = _ns()
    ns['_cloudtak_marketplace_owner_of_api_files'] = lambda files, d: 1 / 0
    log = []
    ok = ns['_cloudtak_api_plugin_preflight'](str(ct), log.append, 'v14.10.0')
    assert ok in (True, False)   # never an exception: a broken lookup must not break the Update page
