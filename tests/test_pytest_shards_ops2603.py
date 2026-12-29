# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #2603: the pytest PR check ran the whole suite in one job with a 30-minute cap.

The suite is about 18,000 tests and the job took 18 to 29 minutes. On Wed Dec 23 PR 1123 was cancelled at
29 min 52 s, at 98%, with no failing test. The job is now four shard jobs. A shard is a set of whole test
files from .github/ci/pytest_shard.py.

What these tests pin (each fails on the old workflow or on a broken split):
  * the shards together hold every test file exactly once (a file in no shard would never run, and a
    green check would hide that),
  * the split is the same on every call, so all shard jobs agree,
  * no shard is much heavier than the average,
  * the workflow runs as many shards as the script splits into, and each one passes its own number,
  * the per-file time report reads a junit file and never fails the run.
"""
import importlib.util
import pathlib
import re
import subprocess
import sys
import textwrap

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
SHARD_SCRIPT = ROOT / '.github' / 'ci' / 'pytest_shard.py'
TIMES_SCRIPT = ROOT / '.github' / 'ci' / 'pytest_file_times.py'
WORKFLOW = ROOT / '.github' / 'workflows' / 'pr-checks.yml'


def _load(path, name):
    assert path.is_file(), '%s is missing' % path.relative_to(ROOT)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _pytest_job():
    return yaml.safe_load(WORKFLOW.read_text())['jobs']['pytest']


def _run_step(job):
    steps = [s for s in job['steps'] if 'pytest' in (s.get('run') or '') and '-m pytest' in s['run']]
    assert len(steps) == 1, 'expected exactly one step that runs pytest, found %d' % len(steps)
    return steps[0]


# ---- the split -------------------------------------------------------------------------------------------

def test_every_test_file_is_in_exactly_one_shard():
    shard = _load(SHARD_SCRIPT, 'pytest_shard_ops2603')
    everything = shard.find_test_files(str(ROOT / 'tests'))
    assert len(everything) > 100, 'the real tests folder holds hundreds of files; found %d' % len(everything)
    for count in (1, 2, 4, 7):
        parts = shard.split(everything, count)
        flat = [f for part in parts for f in part]
        assert sorted(flat) == sorted(everything), 'with %d shards a file is missing or in two shards' % count
        assert len(flat) == len(set(flat))


def test_find_test_files_matches_what_pytest_collects(tmp_path):
    """pytest collects test_*.py and *_test.py. A helper module (conftest.py, ci_guard.py) is not a test."""
    shard = _load(SHARD_SCRIPT, 'pytest_shard_ops2603_names')
    (tmp_path / 'sub').mkdir()
    (tmp_path / '__pycache__').mkdir()
    for name in ('test_a.py', 'b_test.py', 'sub/test_c.py', 'conftest.py', 'ci_guard.py', 'test_notes.txt',
                 '__pycache__/test_cached.py'):
        (tmp_path / name).write_text('')
    found = sorted(pathlib.Path(p).relative_to(tmp_path).as_posix() for p in shard.find_test_files(str(tmp_path)))
    assert found == ['b_test.py', 'sub/test_c.py', 'test_a.py']


def test_the_split_is_the_same_every_time():
    shard = _load(SHARD_SCRIPT, 'pytest_shard_ops2603_det')
    files = shard.find_test_files(str(ROOT / 'tests'))
    assert shard.split(files, 4) == shard.split(list(reversed(files)), 4), 'order of the input changed the split'


def test_no_shard_is_much_heavier_than_the_average():
    """Largest first into the lightest shard: the heaviest shard is at most average plus one biggest file."""
    shard = _load(SHARD_SCRIPT, 'pytest_shard_ops2603_bal')
    files = shard.find_test_files(str(ROOT / 'tests'))
    sizes = {f: pathlib.Path(f).stat().st_size for f in files}
    parts = shard.split(files, 4)
    loads = [sum(sizes[f] for f in part) for part in parts]
    average = sum(loads) / 4.0
    assert max(loads) <= average + max(sizes.values()), 'loads %r, average %.0f' % (loads, average)
    assert min(loads) >= 0.8 * average, 'a shard holds far less than the average: %r' % loads


def test_the_script_prints_only_this_shards_files():
    out = [subprocess.run([sys.executable, '-I', str(SHARD_SCRIPT), '--shard', str(n), '--of', '4', 'tests'],
                          cwd=str(ROOT), capture_output=True, text=True) for n in (1, 2, 3, 4)]
    assert all(r.returncode == 0 for r in out), [r.stderr for r in out]
    lists = [r.stdout.split() for r in out]
    flat = [f for part in lists for f in part]
    assert len(flat) == len(set(flat)) and flat, 'a file is in two shards, or no file was printed'
    assert all(f.startswith('tests/') and f.endswith('.py') for f in flat)


def test_a_bad_shard_number_or_an_empty_shard_fails_instead_of_passing_empty(tmp_path):
    for args in (['--shard', '0', '--of', '4'], ['--shard', '5', '--of', '4'], ['--shard', '1', '--of', '0']):
        r = subprocess.run([sys.executable, '-I', str(SHARD_SCRIPT)] + args + ['tests'],
                           cwd=str(ROOT), capture_output=True, text=True)
        assert r.returncode == 2 and r.stdout == '', (args, r.returncode, r.stdout[:80])
    (tmp_path / 'test_only.py').write_text('')
    r = subprocess.run([sys.executable, '-I', str(SHARD_SCRIPT), '--shard', '2', '--of', '2', str(tmp_path)],
                       capture_output=True, text=True)
    assert r.returncode == 2 and 'no files' in r.stderr, (r.returncode, r.stderr)


# ---- the workflow ----------------------------------------------------------------------------------------

def test_the_workflow_runs_the_shards_the_script_splits_into():
    job = _pytest_job()
    shards = job['strategy']['matrix']['shard']
    step = _run_step(job)
    count = int(step['env']['SHARDS'])
    assert shards == list(range(1, count + 1)), 'matrix shards %r do not match SHARDS=%d' % (shards, count)
    assert count >= 2, 'one shard is the old single job again (ops #2603)'
    assert str(step['env']['SHARD']) == '${{ matrix.shard }}', 'each shard job must pass its own number'
    assert 'pytest_shard.py --shard "$SHARD" --of "$SHARDS"' in step['run']
    assert '"${files[@]}"' in step['run'], 'pytest must get the shard\'s file list, not the whole tests folder'
    assert not re.search(r'pytest\b[^\n]*\btests\s*$', step['run'], re.M), 'pytest still runs the whole folder'


def test_one_red_shard_does_not_hide_another():
    assert _pytest_job()['strategy']['fail-fast'] is False


def test_a_shard_keeps_a_cap_with_margin_and_the_old_memory_setting():
    job = _pytest_job()
    run = _run_step(job)['run']
    assert ' -n 2 ' in run, 'workers per runner changed: memory per runner was sized for -n 2 (ops #1152)'
    assert '--timeout 300' in run
    # A shard holds about a quarter of a 25-minute run. The cap stays at 30 minutes, about 4x.
    assert 20 <= job['timeout-minutes'] <= 60


def test_checks_ok_still_waits_for_the_pytest_job():
    wf = yaml.safe_load(WORKFLOW.read_text())
    assert 'pytest' in wf['jobs']['checks-ok']['needs'], 'checks-ok must wait for every shard'


def test_the_time_report_step_runs_even_when_pytest_fails():
    job = _pytest_job()
    steps = [s for s in job['steps'] if 'pytest_file_times.py' in (s.get('run') or '')]
    assert len(steps) == 1 and steps[0].get('if') == 'always()'
    assert steps[0]['run'].rstrip().endswith('>> "$GITHUB_STEP_SUMMARY"')


# ---- the time report -------------------------------------------------------------------------------------

JUNIT = textwrap.dedent('''\
    <?xml version="1.0" encoding="utf-8"?>
    <testsuites><testsuite name="pytest" tests="4">
      <testcase classname="tests.test_slow_one" name="test_a" time="30.5"/>
      <testcase classname="tests.test_slow_one" name="test_b" time="9.5"/>
      <testcase classname="tests.test_fast.TestGroup" name="test_c" time="0.5"/>
      <testcase classname="tests.helper_module" name="test_d" time="1.0"/>
    </testsuite></testsuites>
''')


def test_the_time_report_sums_per_file_and_ranks_the_slowest_first(tmp_path):
    times = _load(TIMES_SCRIPT, 'pytest_file_times_ops2603')
    xml = tmp_path / 'junit.xml'
    xml.write_text(JUNIT)
    per_file, count, total = times.totals(str(xml))
    assert per_file == {'tests/test_slow_one.py': 40.0, 'tests/test_fast.py': 0.5, '(other)': 1.0}
    assert count == 4 and total == 41.5
    text = times.report(str(xml), top=2)
    rows = [line for line in text.splitlines() if re.match(r'\| \d+ \| ', line)]
    assert len(rows) == 2, rows
    assert rows[0].endswith('| tests/test_slow_one.py |') and rows[1].endswith('| (other) |')
    assert '4 tests in 3 files' in text


def test_the_time_report_never_fails_the_run(tmp_path):
    for body in (None, 'this is not xml'):
        path = tmp_path / 'junit.xml'
        if body is not None:
            path.write_text(body)
        elif path.exists():
            path.unlink()
        r = subprocess.run([sys.executable, '-I', str(TIMES_SCRIPT), str(path)], capture_output=True, text=True)
        assert r.returncode == 0 and 'no timing' in r.stdout, (body, r.returncode, r.stdout, r.stderr)
