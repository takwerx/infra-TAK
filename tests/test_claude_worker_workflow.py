#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""claude-worker.yml: the ship job selects the pull request strictly; the worker job checks who wrote the comment.

Run it: python3 -I <this file>        (standard library only, Python 3.9+; needs bash and jq, as the job does)

It reads .github/workflows/claude-worker.yml as text (no YAML library needed), takes the script of the ship
job, and runs that script in bash with a stand-in `gh` first on PATH. The stand-in gives fixed answers and
records each call, so every test sees what the job would merge and what it would say. Nothing talks to GitHub.

What it holds:
  * from an issue, the job merges only when there is one open pull request that the agent account opened
    from the branch claude/issue-N in this repository, and it merges the commit it saw;
  * a comment on the pull request itself merges that pull request when its branch is in this repository;
  * the comment must be only the two words;
  * the worker job starts only for a comment by an owner, member or collaborator;
  * the run queues are set on the jobs: none on the workflow, one on the worker job, its own on the ship job.
"""
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


def _root():
    for parent in pathlib.Path(__file__).resolve().parents:
        if (parent / '.github' / 'workflows' / 'claude-worker.yml').is_file():
            return parent
    raise RuntimeError('.github/workflows/claude-worker.yml not found above ' + __file__)


WORKFLOW = _root() / '.github' / 'workflows' / 'claude-worker.yml'
SHA = '0123456789abcdef0123456789abcdef01234567'

# The stand-in gh: record the call, then answer from plan.json.
STUB = r'''
import json, os, subprocess, sys
here = os.environ['GH_STUB_DIR']
args = sys.argv[1:]
with open(os.path.join(here, 'calls.jsonl'), 'a') as log:
    log.write(json.dumps(args) + '\n')
with open(os.path.join(here, 'plan.json')) as f:
    plan = json.load(f)

def answer(data):
    text = json.dumps(data)
    if '--jq' in args:  # gh has jq built in; the real jq gives the same result for these filters
        text = subprocess.run(['jq', '-r', args[args.index('--jq') + 1]], input=text, capture_output=True, text=True).stdout
        text = '' if text.strip() == 'null' else text
    sys.stdout.write(text)

what = ' '.join(args[:2])
if what == 'pr list':
    answer(plan.get('list', []))
elif what == 'pr view':
    if 'view' not in plan:
        sys.exit(1)
    answer(plan['view'])
elif what == 'pr merge':
    sys.exit(plan.get('merge_rc', 0))
elif what in ('pr ready', 'issue comment'):
    pass
else:
    sys.exit(64)
'''


def _job(name):
    """The text of one job: the lines under `  name:` up to the next line at that depth."""
    text = WORKFLOW.read_text(encoding='utf-8')
    m = re.search(r'(?m)^  %s:[ \t]*\n((?:(?:    .*)?\n)*)' % re.escape(name), text + '\n')
    if not m:
        raise AssertionError('claude-worker.yml has no job named ' + name)
    return m.group(1)


def _condition(job):
    m = re.search(r'(?m)^    if:[ \t]*(.+)$', job)
    return m.group(1).strip() if m else ''


def _terms(condition):
    """The parts of an `a && b && c` condition that are not inside brackets."""
    terms, depth, start = [], 0, 0
    for i, ch in enumerate(condition):
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
        elif depth == 0 and condition.startswith('&&', i):
            terms.append(condition[start:i].strip())
            start = i + 2
    terms.append(condition[start:].strip())
    return terms


def _step_env(job):
    m = re.search(r'(?m)^        env:[ \t]*\n((?:          \S.*\n)+)', job)
    env = {}
    for line in (m.group(1).splitlines() if m else []):
        key, _, value = line.strip().partition(':')
        env[key] = value.strip()
    return env


def _script(job):
    m = re.search(r'(?m)^        run:[ \t]*\|[ \t]*\n((?:(?:          .*)?\n)+)', job + '\n')
    if not m:
        raise AssertionError('the ship job has no run: | script')
    return '\n'.join(line[10:] for line in m.group(1).splitlines()).rstrip('\n') + '\n'


def pr(number, owner='takwerx', author='takwerx-agent', other_repo=False, state='OPEN', base='dev', sha=SHA):
    """One pull request as `gh pr list --json` and `gh pr view --json` give it."""
    return {
        'number': number, 'state': state, 'isDraft': True, 'isCrossRepository': other_repo,
        'headRepositoryOwner': {'id': 'x', 'login': owner}, 'headRefName': 'claude/issue-7',
        'headRefOid': sha, 'baseRefName': base, 'author': {'id': 'y', 'is_bot': False, 'login': author},
    }


class Result:
    def __init__(self, code, calls, output):
        self.code, self.calls, self.output = code, calls, output
        self.merges = [c for c in calls if c[:2] == ['pr', 'merge']]
        self.readies = [c for c in calls if c[:2] == ['pr', 'ready']]
        self.lists = [c for c in calls if c[:2] == ['pr', 'list']]
        self.said = [c[c.index('--body') + 1] for c in calls if c[:2] == ['issue', 'comment']]


class ShipJob(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for tool in ('bash', 'jq'):
            if not shutil.which(tool):
                raise AssertionError('this test needs %s on PATH (the job uses it too)' % tool)
        cls.job = _job('ship')
        cls.script = _script(cls.job)
        cls.env = _step_env(cls.job)

    def ship(self, body='ship it', on_pr=False, number='7', **plan):
        """Run the job's script for one comment. `plan` is what the stand-in gh answers."""
        values = {
            'secrets.GITHUB_TOKEN': 'x', 'github.repository': 'takwerx/demo', 'github.repository_owner': 'takwerx',
            'github.event.issue.number': number, 'github.event.comment.body': body,
            'github.event.issue.pull_request != null': 'true' if on_pr else 'false',
        }
        with tempfile.TemporaryDirectory() as tmp:
            env = {k: v for k, v in os.environ.items() if not k.startswith('GH_')}
            for key, value in self.env.items():
                m = re.fullmatch(r'\$\{\{\s*(.+?)\s*\}\}', value)
                if m and m.group(1) not in values:
                    self.fail('the test has no value for %s: %s' % (key, value))
                env[key] = values[m.group(1)] if m else value
            env['GH_STUB_DIR'] = tmp
            env['PATH'] = tmp + os.pathsep + env.get('PATH', '')
            pathlib.Path(tmp, 'gh_stub.py').write_text(STUB)
            pathlib.Path(tmp, 'plan.json').write_text(json.dumps(plan))
            gh = pathlib.Path(tmp, 'gh')
            gh.write_text('#!/bin/bash\nexec "%s" -I "%s/gh_stub.py" "$@"\n' % (sys.executable, tmp))
            gh.chmod(0o755)
            pathlib.Path(tmp, 'ship.sh').write_text(self.script)
            done = subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', os.path.join(tmp, 'ship.sh')],
                                  env=env, cwd=tmp, capture_output=True, text=True, timeout=60)
            log = pathlib.Path(tmp, 'calls.jsonl')
            calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return Result(done.returncode, calls, done.stdout + done.stderr)

    def assertNothingMerged(self, got, says):
        self.assertEqual(got.merges, [], got.output)
        self.assertEqual(got.readies, [], 'a pull request that is not merged must stay a draft')
        self.assertEqual(len(got.said), 1, got.said)
        self.assertTrue(got.said[0].startswith(says), got.said)

    def test_one_agent_pull_request_is_merged(self):
        got = self.ship(list=[pr(12)])
        self.assertEqual(got.code, 0, got.output)
        self.assertEqual(len(got.merges), 1, got.calls)
        merge = got.merges[0]
        self.assertEqual(merge[2], '12')
        self.assertIn('--merge', merge)
        self.assertEqual(merge[merge.index('--match-head-commit') + 1], SHA)
        self.assertEqual([c[2] for c in got.readies], ['12'])
        self.assertLess(got.calls.index(got.readies[0]), got.calls.index(merge))
        self.assertEqual(got.said, ['Shipped: merged PR #12 into dev.'])
        asked = got.lists[0]
        self.assertEqual(asked[asked.index('--head') + 1], 'claude/issue-7')
        self.assertEqual(asked[asked.index('--state') + 1], 'open')

    def test_the_answer_names_the_base_branch(self):
        got = self.ship(list=[pr(12, base='next')])
        self.assertEqual(got.said, ['Shipped: merged PR #12 into next.'])

    def test_comment_on_the_pull_request_merges_it(self):
        got = self.ship(on_pr=True, number='12', view=pr(12, author='app/dependabot'))
        self.assertEqual(got.code, 0, got.output)
        self.assertEqual(got.lists, [])
        self.assertEqual(len(got.merges), 1, got.calls)
        self.assertEqual(got.merges[0][2], '12')
        self.assertEqual(got.merges[0][got.merges[0].index('--match-head-commit') + 1], SHA)
        self.assertTrue(got.said[0].startswith('Shipped: merged PR #12'), got.said)

    def test_branch_in_another_repository_is_not_merged(self):
        for one in (pr(13, owner='someone', author='someone', other_repo=True),
                    pr(13, owner='someone'),
                    pr(13, other_repo=True),
                    dict(pr(13), headRepositoryOwner=None),
                    dict(pr(13), author=None)):
            with self.subTest(pull_request=one):
                got = self.ship(list=[one])
                self.assertNothingMerged(got, 'Not merged')
                self.assertIn('#13', got.said[0])

    def test_same_branch_name_in_two_repositories(self):
        got = self.ship(list=[pr(13, owner='someone', author='someone', other_repo=True), pr(12)])
        self.assertEqual([m[2] for m in got.merges], ['12'], got.calls)

    def test_other_author_is_not_selected_from_an_issue(self):
        got = self.ship(list=[pr(14, author='someone')])
        self.assertNothingMerged(got, 'Not merged')

    def test_two_candidates_are_not_merged(self):
        got = self.ship(list=[pr(12), pr(15)])
        self.assertNothingMerged(got, 'Not merged')
        self.assertIn('#12', got.said[0])
        self.assertIn('#15', got.said[0])

    def test_no_pull_request(self):
        got = self.ship(list=[])
        self.assertNothingMerged(got, 'Nothing to ship')

    def test_comment_must_be_only_the_two_words(self):
        for body in ('ship it later', 'not yet, ship it on Monday', 'ship it\nthen tag it', '@claude ship it and tag it'):
            with self.subTest(body=body):
                got = self.ship(body=body, list=[pr(12)])
                self.assertNothingMerged(got, 'Not merged')
                self.assertEqual(got.lists, [])

    def test_the_two_words_in_their_usual_forms(self):
        for body in ('ship it', 'Ship it', ' Ship it \r\n', 'ship it.', 'SHIP IT!', '@claude ship it'):
            with self.subTest(body=body):
                got = self.ship(body=body, list=[pr(12)])
                self.assertEqual([m[2] for m in got.merges], ['12'], got.output)

    def test_pull_request_that_is_not_open(self):
        got = self.ship(on_pr=True, number='12', view=pr(12, state='MERGED'))
        self.assertNothingMerged(got, 'Nothing to ship')

    def test_comment_on_a_pull_request_from_another_repository(self):
        got = self.ship(on_pr=True, number='13', view=pr(13, owner='someone', author='someone', other_repo=True))
        self.assertNothingMerged(got, 'Not merged')

    def test_refused_merge_is_reported(self):
        got = self.ship(list=[pr(12)], merge_rc=1)
        self.assertEqual(got.code, 0, got.output)
        self.assertTrue(got.said[0].startswith("Couldn't merge PR #12"), got.said)

    def test_failed_lookup_merges_nothing(self):
        got = self.ship(on_pr=True, number='12')
        self.assertNotEqual(got.code, 0)
        self.assertEqual(got.merges, [])

    def test_script_reads_values_from_env_only(self):
        self.assertNotIn('${{', self.script)

    def test_job_starts_only_for_the_owner_account(self):
        condition = _condition(self.job)
        self.assertNotIn('||', condition)
        self.assertIn("github.event_name == 'issue_comment'", _terms(condition))
        self.assertIn("github.event.comment.user.login == 'takwerx'", _terms(condition))


class WorkerJob(unittest.TestCase):
    def test_worker_job_checks_who_wrote_the_comment(self):
        condition = _condition(_job('claude'))
        self.assertNotIn('||', condition)
        checks = [re.fullmatch(r"contains\(fromJSON\('\[([^\]]*)\]'\), github\.event\.comment\.author_association\)", t)
                  for t in _terms(condition)]
        checks = [c for c in checks if c]
        self.assertEqual(len(checks), 1, 'the worker job condition must check github.event.comment.author_association')
        roles = set(json.loads('[' + checks[0].group(1) + ']'))
        self.assertTrue(roles, 'the list of roles is empty')
        self.assertLessEqual(roles, {'OWNER', 'MEMBER', 'COLLABORATOR'})


def _concurrency(job):
    """The `concurrency:` block of one job as a dict (group, cancel-in-progress), or None."""
    m = re.search(r'(?m)^    concurrency:[ \t]*\n((?:      \S.*\n)+)', job)
    if not m:
        return None
    block = {}
    for line in m.group(1).splitlines():
        key, _, value = line.strip().partition(':')
        block[key] = value.strip()
    return block


class RunQueues(unittest.TestCase):
    def test_no_queue_on_the_workflow(self):
        self.assertIsNone(re.search(r'(?m)^concurrency:', WORKFLOW.read_text(encoding='utf-8')),
                          'set the run queue on the jobs, not on the workflow')

    def test_worker_job_has_one_queue_for_each_issue_or_pull_request(self):
        queue = _concurrency(_job('claude'))
        self.assertIsNotNone(queue, 'the worker job has no concurrency block')
        self.assertEqual(queue.get('group'),
                         'claude-${{ github.event.issue.number || github.event.pull_request.number || github.run_id }}')
        self.assertEqual(queue.get('cancel-in-progress'), 'false')

    def test_ship_job_has_its_own_queue(self):
        queue = _concurrency(_job('ship'))
        self.assertIsNotNone(queue, 'the ship job has no concurrency block')
        self.assertEqual(queue.get('group'), 'ship-${{ github.event.issue.number }}')
        self.assertEqual(queue.get('cancel-in-progress'), 'false')
        self.assertNotEqual(queue.get('group'), _concurrency(_job('claude')).get('group'))

    def test_no_other_job_has_a_queue(self):
        text = WORKFLOW.read_text(encoding='utf-8')
        jobs = re.findall(r'(?m)^  ([A-Za-z0-9_-]+):[ \t]*$', text.split('\njobs:\n', 1)[1])
        self.assertEqual(sorted(jobs), sorted(set(jobs)))
        for name in jobs:
            if name not in ('claude', 'ship'):
                self.assertIsNone(_concurrency(_job(name)), 'job %s has a concurrency block' % name)


if __name__ == '__main__':
    unittest.main()
