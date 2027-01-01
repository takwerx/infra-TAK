# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #1014: CodeQL and OpenSSF Scorecard run in GitHub, safely.

Pins, read from the workflow files as text (no YAML library needed):
  * codeql.yml exists, covers python, javascript-typescript and actions, runs on PRs into dev,
    on pushes to dev and main, and weekly, and builds nothing (build-mode none);
  * scorecard.yml exists, runs weekly and on main, publishes results, and is never a pull_request
    check (Scorecard only publishes from the default branch);
  * every `uses:` in EVERY workflow is a full 40-character commit SHA with a version comment
    (a tag or branch can be moved under us; a SHA cannot);
  * neither new workflow uses a self-hosted runner, pull_request_target or a secret, and every
    write permission is on a job, never at the top level;
  * neither is wired into checks-ok yet: a new check must run clean once before it is required.
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / '.github' / 'workflows'
CODEQL = WORKFLOWS / 'codeql.yml'
SCORECARD = WORKFLOWS / 'scorecard.yml'
PR_CHECKS = WORKFLOWS / 'pr-checks.yml'

USES = re.compile(r'^\s*-?\s*uses:\s*(\S+)(.*)$', re.M)
FULL_SHA = re.compile(r'^[^@\s]+@[0-9a-f]{40}$')


def _text(p):
    assert p.is_file(), f'{p.relative_to(ROOT)} is missing'
    return p.read_text(encoding='utf-8')


def _code(text):
    """The file without comment lines, so a word in a comment never counts."""
    return '\n'.join(l for l in text.splitlines() if not l.lstrip().startswith('#'))


def _triggers(text):
    """The block under the top-level `on:` key, as text."""
    m = re.search(r'^on:\s*\n((?:[ \t]+.*\n|\s*\n)+)', _code(text) + '\n', re.M)
    assert m, 'no on: block'
    return m.group(1)


def test_every_action_in_every_workflow_is_pinned_to_a_full_sha():
    files = sorted(WORKFLOWS.glob('*.yml'))
    assert CODEQL in files and SCORECARD in files
    bad = []
    for f in files:
        for m in USES.finditer(_code(_text(f))):
            ref, rest = m.group(1), m.group(2)
            if ref.startswith('./'):
                continue
            if not FULL_SHA.match(ref):
                bad.append(f'{f.name}: {ref}')
            elif not re.search(r'#\s*v?\d', rest):
                bad.append(f'{f.name}: {ref} has no version comment')
    assert not bad, 'unpinned or uncommented actions: ' + ', '.join(bad)


def test_codeql_covers_python_js_and_actions_and_builds_nothing():
    t = _code(_text(CODEQL))
    langs = re.search(r'language:\s*\[([^\]]*)\]', t)
    assert langs, 'no language matrix'
    got = {x.strip() for x in langs.group(1).split(',')}
    assert got == {'python', 'javascript-typescript', 'actions'}
    assert re.search(r'build-mode:\s*none', t)
    assert 'github/codeql-action/init@' in t and 'github/codeql-action/analyze@' in t


def test_codeql_runs_on_prs_to_dev_pushes_and_weekly():
    on = _triggers(_text(CODEQL))
    assert 'pull_request:' in on and re.search(r'branches:\s*\[[^\]]*\bdev\b', on)
    assert 'push:' in on
    assert 'schedule:' in on and re.search(r"cron:\s*'[^']+'", on)
    assert 'pull_request_target' not in on


def test_scorecard_is_weekly_publishes_and_is_not_a_pr_check():
    t = _code(_text(SCORECARD))
    on = _triggers(_text(SCORECARD))
    assert 'schedule:' in on and re.search(r"cron:\s*'[^']+'", on)
    assert re.search(r'branches:\s*\[main\]', on)
    assert 'pull_request' not in on, 'Scorecard publishes only from the default branch'
    assert 'ossf/scorecard-action@' in t
    assert re.search(r'publish_results:\s*true', t)
    # Scorecard's publish step refuses a top-level env or defaults block.
    assert not re.search(r'^(env|defaults):', t, re.M)


def test_new_workflows_are_least_privilege_and_hosted():
    for f in (CODEQL, SCORECARD):
        t = _code(_text(f))
        assert 'self-hosted' not in t, f'{f.name} must not use the Studio runners'
        assert 'pull_request_target' not in t
        assert 'secrets.' not in t, f'{f.name} needs no secret'
        assert re.search(r'runs-on:\s*ubuntu-24\.04', t)
        assert 'persist-credentials: false' in t
        # A write permission belongs on the job. Top-level permissions are read-only.
        top = re.search(r'^permissions:\s*(.*)\n((?:[ \t]+.*\n)*)', t + '\n', re.M)
        assert top, f'{f.name} has no top-level permissions'
        assert 'write' not in top.group(0), f'{f.name}: top-level permissions must be read-only'
        assert 'write-all' not in t


def test_new_workflows_are_not_required_checks_yet():
    t = _text(PR_CHECKS)
    needs = re.search(r'checks-ok:.*?needs:\s*\[([^\]]*)\]', t, re.S)
    assert needs, 'checks-ok has no needs list'
    assert 'codeql' not in needs.group(1).lower() and 'scorecard' not in needs.group(1).lower()
    assert 'codeql' not in t.lower() and 'scorecard' not in t.lower()


# ---- ops #1014 step 4: Scorecard "Pinned-Dependencies" (pip by hash, no download-then-run) ----

CI = ROOT / '.github' / 'ci'
SCRIPT_LDAP = ROOT / 'scripts' / 'ldap-diagnose-and-fix.sh'


def _lock_pins(path):
    """name -> version for every `name==version` line of a uv/pip-compile lock file."""
    pins = {}
    for l in _text(path).splitlines():
        m = re.match(r'^([A-Za-z0-9_.\-]+)==([^\s;\\]+)', l)
        if m:
            pins[m.group(1).lower().replace('_', '-')] = m.group(2)
    return pins


def _req_pins(path):
    pins = {}
    for l in _text(path).splitlines():
        m = re.match(r'^([A-Za-z0-9_.\-]+)==([^\s;#]+)', l)
        if m:
            pins[m.group(1).lower().replace('_', '-')] = m.group(2)
    return pins


def test_every_pip_install_in_a_workflow_is_by_hash():
    bad = []
    for f in sorted(WORKFLOWS.glob('*.yml')):
        for l in _code(_text(f)).splitlines():
            if re.search(r'\bpip3?\s+install\b', l):
                # ops #1113: the console's own requirements.txt and the test tools file carry hashes
                # themselves, so they are installed directly; a .lock file is for the shellcheck tool.
                targets = re.findall(r'-r\s+(\S+)', l)
                ok = targets and all(re.fullmatch(r'requirements\.txt|\.github/ci/\S+\.(lock|txt)', x) for x in targets)
                if '--require-hashes' not in l or not ok:
                    bad.append(f'{f.name}: {l.strip()}')
    assert not bad, 'pip install without --require-hashes and a hashed requirements file: ' + '; '.join(bad)


def test_lock_files_carry_a_hash_for_every_pin():
    for path in (ROOT / 'requirements.txt', CI / 'requirements-test.txt', CI / 'requirements-shellcheck.lock'):
        name = path.name
        t = _text(path)
        pins = [l for l in t.splitlines() if re.match(r'^[A-Za-z0-9_.\-]+==', l)]
        assert pins, name
        # every pin is followed by at least one --hash line before the next pin
        blocks = re.split(r'\n(?=[A-Za-z0-9_.\-]+==)', t)
        for b in blocks:
            if re.match(r'^[A-Za-z0-9_.\-]+==', b):
                assert '--hash=sha256:' in b, f'{name}: no hash for {b.splitlines()[0]}'


def test_shellcheck_lock_matches_its_source():
    # The console pins have ONE copy now (ops #1113, tests/test_requirements_one_copy_ops1113.py).
    # ops #2211: the version is read from the .in file, not written in this test, so a hand bump needs no test edit.
    # Dependabot edits only the .in file (it cannot run uv), so a bump that forgets the lock fails right here.
    sc = _lock_pins(CI / 'requirements-shellcheck.lock')
    src = _req_pins(CI / 'requirements-shellcheck.in')
    assert src.get('shellcheck-py'), 'the .in file has no shellcheck-py pin'
    assert sc.get('shellcheck-py') == src['shellcheck-py'], (sc.get('shellcheck-py'), src['shellcheck-py'])


def test_dependabot_leaves_shellcheck_py_to_a_hand_relock_ops2211():
    """PR 1160: Dependabot moved shellcheck-py in the .in file alone, so the hash lock and the baseline did not match."""
    import yaml
    cfg = yaml.safe_load((ROOT / '.github' / 'dependabot.yml').read_text(encoding='utf-8'))
    ci = [u for u in cfg['updates'] if u['package-ecosystem'] == 'pip' and u['directory'] == '/.github/ci']
    assert len(ci) == 1
    whole = [i['dependency-name'] for i in ci[0]['ignore'] if 'versions' not in i and 'update-types' not in i]
    assert 'shellcheck-py' in whole, whole
    # test tools Dependabot edits with their own hashes stay open to it
    assert not {'pytest', 'pytest-xdist', 'pytest-timeout'} & set(whole), whole


def test_ldap_diagnose_script_never_pipes_curl_straight_into_an_interpreter():
    for l in _text(SCRIPT_LDAP).splitlines():
        s = l.strip()
        assert not (s.startswith('curl ') and s.endswith('| \\')), f'curl piped into a command: {s}'
        assert not re.search(r'curl[^|]*\|\s*(ba)?sh\b', s), s
