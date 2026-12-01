# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #1538: two Dependabot PRs (846 and 847) failed each other on the `packaging` pin.

requirements.txt and .github/ci/requirements-test.txt both pin `packaging`, and the pytest job installs
the two files in one pip run. Dependabot moves one file per PR, so each PR saw the other file still on
26.3 and pip stopped with ResolutionImpossible, which names no file. Separately, packaging 26.4 and
pyyaml 6.0.4 need Python 3.10, and the console installs on Python 3.9 (RHEL/Rocky 9).

These tests pin the fix: a check that runs before the pip install and names the package and the file to
bump (red when only one file moves, green when both agree), the workflow order, and the Dependabot skips.
"""
import importlib.util
import pathlib
import re
import shutil
import subprocess
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / '.github' / 'ci' / 'shared_pins_check.py'
CONSOLE = 'requirements.txt'
TOOLS = '.github/ci/requirements-test.txt'


def _load():
    assert SCRIPT.is_file(), '.github/ci/shared_pins_check.py is missing'
    spec = importlib.util.spec_from_file_location('shared_pins_check_ops1538', SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(root):
    """Run the script as CI does (a separate process), against a tree."""
    return subprocess.run([sys.executable, '-I', str(SCRIPT), '--root', str(root)],
                          capture_output=True, text=True, timeout=60)


def _tree(tmp_path, console_version=None, tools_version=None):
    """A copy of the two real pin files, with packaging moved in one or both (what a Dependabot PR does)."""
    for rel in (CONSOLE, TOOLS):
        dest = tmp_path / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, dest)
    for rel, version in ((CONSOLE, console_version), (TOOLS, tools_version)):
        if version:
            p = tmp_path / rel
            text = p.read_text(encoding='utf-8')
            new = re.sub(r'^packaging==[^\s\\]+', f'packaging=={version}', text, count=1, flags=re.M)
            assert new != text, f'{rel} has no packaging pin to move'
            p.write_text(new, encoding='utf-8')
    return tmp_path


def _packaging_version(rel):
    m = re.search(r'^packaging==([^\s\\]+)', (ROOT / rel).read_text(encoding='utf-8'), re.M)
    assert m, rel
    return m.group(1)


# ---------------------------------------------------------------- the check itself

def test_the_files_in_this_repo_agree():
    r = _run(ROOT)
    assert r.returncode == 0, r.stdout + r.stderr


def test_both_files_pin_packaging_today():
    """The shared pin that started it. If this stops being true the check still guards the next shared one."""
    mod = _load()
    console = mod.pins((ROOT / CONSOLE).read_text(encoding='utf-8'))
    tools = mod.pins((ROOT / TOOLS).read_text(encoding='utf-8'))
    assert 'packaging' in console and 'packaging' in tools
    assert console['packaging'] & tools['packaging']


def test_only_the_console_file_moved_is_red_and_names_the_package_and_the_file_to_bump(tmp_path):
    """PR 847 shape: requirements.txt moved, the CI file did not."""
    cur = _packaging_version(CONSOLE)
    r = _run(_tree(tmp_path, console_version='99.0.1'))
    assert r.returncode == 1, r.stdout + r.stderr
    out = r.stdout
    assert 'packaging' in out
    assert '99.0.1' in out and cur in out
    assert f'Bump packaging in {TOOLS} too' in out, out


def test_only_the_ci_file_moved_is_red_and_names_the_console_file(tmp_path):
    """PR 846 shape: the CI file moved, requirements.txt did not."""
    r = _run(_tree(tmp_path, tools_version='99.0.1'))
    assert r.returncode == 1, r.stdout + r.stderr
    assert 'packaging' in r.stdout
    assert f'Bump packaging in {CONSOLE} too' in r.stdout, r.stdout


def test_both_files_moved_together_is_green(tmp_path):
    r = _run(_tree(tmp_path, console_version='99.0.1', tools_version='99.0.1'))
    assert r.returncode == 0, r.stdout + r.stderr


def test_a_package_in_only_one_file_is_not_a_conflict(tmp_path):
    """flask is console-only and pytest is test-only; moving either alone is a normal Dependabot PR."""
    tree = _tree(tmp_path)
    p = tree / CONSOLE
    p.write_text(re.sub(r'^flask==[^\s\\]+', 'flask==99.0.0', p.read_text(encoding='utf-8'), count=1, flags=re.M),
                 encoding='utf-8')
    q = tree / TOOLS
    q.write_text(re.sub(r'^pytest==[^\s\\]+', 'pytest==99.0.0', q.read_text(encoding='utf-8'), count=1, flags=re.M),
                 encoding='utf-8')
    r = _run(tree)
    assert r.returncode == 0, r.stdout + r.stderr


def test_every_shared_package_is_checked_not_just_packaging(tmp_path):
    """colorama is the other shared name; a made-up second one must be caught the same way."""
    tree = _tree(tmp_path)
    for rel, ver in ((CONSOLE, '1.0.0'), (TOOLS, '2.0.0')):
        p = tree / rel
        p.write_text(p.read_text(encoding='utf-8') + f'madeup-shared=={ver} \\\n    --hash=sha256:{"0" * 64}\n',
                     encoding='utf-8')
    r = _run(tree)
    assert r.returncode == 1
    assert 'madeup-shared' in r.stdout and 'Bump madeup-shared in requirements.txt too' in r.stdout


def test_a_name_with_two_python_ranges_agrees_when_any_version_matches():
    mod = _load()
    console = 'tomli==2.0.1 ; python_full_version < "3.11" \\\n    --hash=sha256:aa\ntomli==2.5.0 ; python_full_version >= "3.11" \\\n    --hash=sha256:bb\n'
    tools = 'tomli==2.5.0 ; python_full_version < "3.11" \\\n    --hash=sha256:cc\n'
    assert mod.conflicts(console, tools) == []


def test_a_missing_file_is_a_clear_failure_not_a_pass(tmp_path):
    r = _run(tmp_path)
    assert r.returncode == 2
    assert 'is missing' in r.stderr


def test_versions_are_compared_as_numbers_to_name_the_file_that_is_behind():
    mod = _load()
    out = mod.conflicts('packaging==26.10 \\\n    --hash=sha256:aa\n', 'packaging==26.9 \\\n    --hash=sha256:bb\n')
    assert len(out) == 1 and f'Bump packaging in {TOOLS} too' in out[0], out


# ---------------------------------------------------------------- the workflow runs it before pip

def _job(text, name):
    m = re.search(rf'^  {re.escape(name)}:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)', text, re.S | re.M)
    assert m, f'job {name} not found in pr-checks.yml'
    return m.group(1)


def test_pytest_job_runs_the_check_before_the_pip_install():
    job = '\n'.join(l for l in _job((ROOT / '.github' / 'workflows' / 'pr-checks.yml').read_text(encoding='utf-8'),
                                    'pytest').splitlines() if not l.lstrip().startswith('#'))
    check = job.find('python .github/ci/shared_pins_check.py')
    install = job.find('pip install --require-hashes')
    assert check != -1, 'the pytest job does not run shared_pins_check.py'
    assert install != -1 and check < install, 'the check must run BEFORE pip install, or pip fails first and names no file'
    py = job.find('actions/setup-python')
    assert py != -1 and py < check, 'setup-python must come first so `python` is the 3.10 the job installs into'


# ---------------------------------------------------------------- Dependabot skips what Python 3.9 cannot install

def _pip_block(directory):
    cfg = yaml.safe_load((ROOT / '.github' / 'dependabot.yml').read_text(encoding='utf-8'))
    blocks = [u for u in cfg['updates'] if u['package-ecosystem'] == 'pip' and u['directory'] == directory]
    assert len(blocks) == 1, directory
    return blocks[0]


def _skipped_versions(block, name):
    out = []
    for rule in block.get('ignore', []):
        if rule['dependency-name'] == name:
            out.extend(rule.get('versions', []))
    return out


def test_dependabot_skips_packaging_26_4_in_both_pip_folders():
    """26.4 needs Python 3.10; the console floor is 3.9. Both folders, because the two files must agree."""
    for directory in ('/', '/.github/ci'):
        assert '>=26.4' in _skipped_versions(_pip_block(directory), 'packaging'), directory


def test_dependabot_skips_pyyaml_6_0_4_for_the_console_file():
    assert '>=6.0.4' in _skipped_versions(_pip_block('/'), 'pyyaml')


def test_the_console_pins_are_below_the_skipped_versions():
    """The skip must not hide a version we already run, or Dependabot would be told to ignore our own pin."""
    def ver(rel, name):
        m = re.search(rf'^{name}==([^\s\\;]+)', (ROOT / rel).read_text(encoding='utf-8'), re.M | re.I)
        assert m, f'{rel} has no {name} pin'
        return tuple(int(x) for x in m.group(1).split('.'))
    assert ver(CONSOLE, 'packaging') < (26, 4)
    assert ver(TOOLS, 'packaging') < (26, 4)
    assert ver(CONSOLE, 'pyyaml') < (6, 0, 4)


def test_the_major_bump_rule_is_still_first_in_every_pip_folder():
    """Adding skips must not drop the existing rule that sends major bumps to their own ops issue."""
    for directory in ('/', '/.github/ci'):
        rules = _pip_block(directory)['ignore']
        assert {'dependency-name': '*', 'update-types': ['version-update:semver-major']} in rules, directory
