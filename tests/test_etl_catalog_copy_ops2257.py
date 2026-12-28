# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #2257: the bundled ETL catalog is copied from the live signed one by a daily job.

tools/etl_catalog_copy.py + .github/workflows/etl-catalog-copy.yml. Three catalog misses
(ops #975, #1588, #2256) came from a human copy step. Pins:
  * RED  - the live signed serial is above the bundled one on the base branch: the job opens ONE
           draft PR that holds the live catalog.json byte for byte, and nothing is written to the
           base branch;
  * GREEN - the serials are equal (or bundled is ahead): the job opens nothing and writes nothing;
  * a PR is already open and current: no second PR and no write; open but older: the SAME PR is
    updated;
  * an unsigned or unreadable live catalog is never copied (exit 2 and 3);
  * a refused PR creation fails loud (exit 4) with a compare link, never a silent pass;
  * the token is never printed;
  * an old bundled catalog replaced by the copy reads with the console's own parse and serial;
  * the workflow runs daily and by hand, is never a pull_request trigger, has no secret, uses only
    the built-in token with write access in the one job, and pins every action to a commit SHA.
"""
import base64
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOL = ROOT / 'tools' / 'etl_catalog_copy.py'
WORKFLOW = ROOT / '.github' / 'workflows' / 'etl-catalog-copy.yml'

_spec = importlib.util.spec_from_file_location('etl_catalog_copy', TOOL)
copy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(copy)
etl = copy._load_freshness()._load_etlrunner()

needs_openssl = pytest.mark.skipif(shutil.which('openssl') is None, reason='needs the openssl CLI')

OLD, LIVE = 202611160342, 202611190517


def _keypair(d, name):
    k, p = d / f'{name}.pem', d / f'{name}.pub'
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'ed25519', '-out', str(k)], check=True,
                   capture_output=True)
    pub = subprocess.run(['openssl', 'pkey', '-in', str(k), '-pubout'], check=True,
                         capture_output=True, text=True).stdout
    p.write_text('# comment line\n' + pub)
    return k, p


def _sign(raw, key, d):
    m, s = d / 'm', d / 's'
    m.write_bytes(raw)
    subprocess.run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(key), '-in', str(m),
                    '-out', str(s)], check=True, capture_output=True)
    return base64.b64encode(s.read_bytes()).decode() + '\n'


def _cat(serial, version='1.0.0'):
    e = {'prefix': 'etl-x', 'version': version, 'sha': 'a' * 40, 'source': 'dfpc-coe/etl-x',
         'name': 'etl-x', 'flags': {'schedule': True}, 'reviewed': 'scan'}
    return (json.dumps({'schema': 1, 'serial': serial, 'entries': [e]}, indent=2) + '\n').encode()


class FakeGH(object):
    """The GitHub calls the tool makes, in memory. Records every write."""

    def __init__(self, base_raw, base='dev'):
        self.base = base
        self.branches = {base: {'sha': 'tip-' + base, 'file': base_raw}}
        self.prs = []
        self.writes = []
        self.refuse_pr = False

    def file(self, path, ref):
        b = self.branches.get(ref)
        return (b['file'], 'blob-' + ref) if b else (None, None)

    def branch_head(self, name):
        b = self.branches.get(name)
        return b['sha'] if b else None

    def set_branch(self, name, sha, exists):
        src = next(b for b in self.branches.values() if b['sha'] == sha)
        self.branches[name] = {'sha': 'tip-' + name + str(len(self.writes)), 'file': src['file']}
        self.writes.append(('set_branch', name, exists))

    def put_file(self, path, branch, raw, blob_sha, message):
        assert path == copy.TARGET and branch != self.base, 'never write to the base branch'
        self.branches[branch]['file'] = raw
        self.writes.append(('put_file', branch, message))

    def open_pr(self, branch, base):
        return next((p for p in self.prs if p['head'] == branch and p['base'] == base
                     and p['state'] == 'open'), None)

    def create_pr(self, title, body, branch, base):
        if self.refuse_pr:
            raise copy.GitHubError(403, 'GitHub Actions is not permitted to create pull requests')
        pr = {'number': 100 + len(self.prs), 'title': title, 'body': body, 'head': branch,
              'base': base, 'draft': True, 'state': 'open', 'html_url': 'https://example.test/pr'}
        self.prs.append(pr)
        self.writes.append(('create_pr', branch))
        return pr

    def update_pr(self, number, title, body):
        pr = next(p for p in self.prs if p['number'] == number)
        pr['title'], pr['body'] = title, body
        self.writes.append(('update_pr', number))


@pytest.fixture
def keys(tmp_path):
    key, pub = _keypair(tmp_path, 'good')
    return tmp_path, key, pub


def _go(gh, keys, live=None, serial=LIVE, sign_with=None, **kw):
    d, key, pub = keys
    live = live if live is not None else _cat(serial)
    sig = _sign(live, sign_with or key, d)
    return copy.run(gh, etl, live, sig, 'c' * 40, pubkey_path=str(pub), **kw), live


# ── RED: bundled is behind ─────────────────────────────────────────────────────────────────────

@needs_openssl
def test_behind_opens_one_draft_pr_with_the_live_bytes(keys):
    gh = FakeGH(_cat(OLD))
    (code, msg), live = _go(gh, keys)
    assert code == 0 and 'Opened PR' in msg
    assert len(gh.prs) == 1
    pr = gh.prs[0]
    assert pr['draft'] is True and pr['base'] == 'dev' and pr['head'] == copy.BRANCH
    assert str(OLD) in pr['title'] and str(LIVE) in pr['title']
    assert pr['body'].rstrip().endswith('Ops: takwerx/ops#2257')
    assert gh.branches[copy.BRANCH]['file'] == live, 'byte for byte'
    assert gh.branches['dev']['file'] == _cat(OLD), 'the base branch is never written'


@needs_openssl
def test_behind_copy_message_names_the_serial(keys):
    gh = FakeGH(_cat(OLD))
    _go(gh, keys)
    msgs = [w[2] for w in gh.writes if w[0] == 'put_file']
    assert len(msgs) == 1 and str(LIVE) in msgs[0] and 'takwerx/ops#2257' in msgs[0]


@needs_openssl
def test_broken_bundled_file_is_replaced_by_the_signed_copy(keys):
    gh = FakeGH(b'<<<<<<< merge conflict marks')
    (code, _), live = _go(gh, keys)
    assert code == 0 and len(gh.prs) == 1 and gh.branches[copy.BRANCH]['file'] == live


@needs_openssl
def test_stale_branch_without_an_open_pr_is_reset_to_the_base(keys):
    """A merged or closed earlier PR leaves the branch behind. The next copy starts from the base tip."""
    gh = FakeGH(_cat(OLD))
    gh.branches[copy.BRANCH] = {'sha': 'old-tip', 'file': _cat(1)}
    (code, _), live = _go(gh, keys)
    assert code == 0 and len(gh.prs) == 1
    assert ('set_branch', copy.BRANCH, True) in gh.writes
    assert gh.branches[copy.BRANCH]['file'] == live


@needs_openssl
def test_base_option_sets_the_pr_base(keys):
    gh = FakeGH(_cat(OLD), base='claude/dev-next')
    (code, _), _ = _go(gh, keys, base='claude/dev-next')
    assert code == 0 and gh.prs[0]['base'] == 'claude/dev-next'


# ── GREEN: nothing to do ───────────────────────────────────────────────────────────────────────

@needs_openssl
def test_equal_serial_opens_nothing_and_writes_nothing(keys):
    gh = FakeGH(_cat(LIVE))
    (code, msg), _ = _go(gh, keys)
    assert code == 0 and 'Nothing to copy' in msg
    assert gh.prs == [] and gh.writes == []


@needs_openssl
def test_bundled_ahead_opens_nothing(keys):
    gh = FakeGH(_cat(LIVE + 5))
    (code, _), _ = _go(gh, keys)
    assert code == 0 and gh.prs == [] and gh.writes == []


@needs_openssl
def test_second_run_after_the_first_opens_no_second_pr(keys):
    gh = FakeGH(_cat(OLD))
    _go(gh, keys)
    n = len(gh.writes)
    (code, msg), _ = _go(gh, keys)
    assert code == 0 and 'already holds' in msg
    assert len(gh.prs) == 1 and len(gh.writes) == n, 'no second PR, no second write'


@needs_openssl
def test_open_pr_with_an_older_serial_is_updated_not_duplicated(keys):
    gh = FakeGH(_cat(OLD))
    _go(gh, keys, serial=LIVE)
    (code, msg), live2 = _go(gh, keys, serial=LIVE + 100)
    assert code == 0 and 'Updating' in msg
    assert len(gh.prs) == 1
    assert gh.branches[copy.BRANCH]['file'] == live2
    assert str(LIVE + 100) in gh.prs[0]['title']


@needs_openssl
def test_open_pr_is_flagged_when_the_base_already_caught_up(keys):
    """#1097-style: a human copied it first. The job opens nothing and says the PR is not needed."""
    gh = FakeGH(_cat(OLD))
    _go(gh, keys)
    gh.branches['dev']['file'] = _cat(LIVE)
    n = len(gh.writes)
    (code, msg), _ = _go(gh, keys)
    assert code == 0 and 'close it' in msg and len(gh.writes) == n


# ── never copy what is not signed ──────────────────────────────────────────────────────────────

@needs_openssl
def test_bad_signature_is_never_copied(keys):
    d, _, _ = keys
    other, _ = _keypair(d, 'other')
    gh = FakeGH(_cat(OLD))
    (code, msg), _ = _go(gh, keys, sign_with=other)
    assert code == copy.BAD_SIG == 2
    assert gh.prs == [] and gh.writes == []


@needs_openssl
def test_unreadable_live_catalog_is_never_copied(keys):
    gh = FakeGH(_cat(OLD))
    (code, msg), _ = _go(gh, keys, live=b'<html>rate limited</html>')
    assert code == copy.NO_FETCH == 3 and 'not readable' in msg
    assert gh.prs == [] and gh.writes == []


# ── fail loud ──────────────────────────────────────────────────────────────────────────────────

@needs_openssl
def test_refused_pr_creation_exits_4_with_a_compare_link(keys):
    gh = FakeGH(_cat(OLD))
    gh.refuse_pr = True
    (code, msg), _ = _go(gh, keys)
    assert code == copy.PR_REFUSED == 4
    assert f'compare/dev...{copy.BRANCH}' in msg and '403' in msg


@needs_openssl
def test_refused_pr_says_branch_ahead_no_pr_and_leaves_the_copy_on_the_branch(keys):
    """Lead's fallback (ops #2257, Sun Dec 27): when GitHub refuses the PR the job ends RED with
    the fixed words `branch ahead, no PR`, and the branch holds the live bytes so an agent run
    can open the PR from it. The red-checks scan reads those words."""
    gh = FakeGH(_cat(OLD))
    gh.refuse_pr = True
    (code, msg), live = _go(gh, keys)
    assert code != copy.OK
    assert 'branch ahead, no PR' in msg
    assert gh.branches[copy.BRANCH]['file'] == live


@needs_openssl
def test_after_a_refused_pr_the_next_run_still_ends_red_and_never_opens_two(keys):
    gh = FakeGH(_cat(OLD))
    gh.refuse_pr = True
    (c1, m1), _ = _go(gh, keys)
    (c2, m2), _ = _go(gh, keys)
    assert c1 == c2 == copy.PR_REFUSED
    assert 'branch ahead, no PR' in m2
    assert len(gh.prs) == 0


@needs_openssl
def test_dry_run_writes_nothing(keys):
    gh = FakeGH(_cat(OLD))
    (code, msg), _ = _go(gh, keys, dry_run=True)
    assert code == 0 and 'dry run' in msg and gh.writes == [] and gh.prs == []


# ── main(): the token stays out of the output; both live files come from one commit ────────────

@needs_openssl
def test_main_never_prints_the_token_and_returns_the_run_code(monkeypatch, keys, capsys):
    d, key, pub = keys
    live = _cat(LIVE)
    sig = _sign(live, key, d)
    gh = FakeGH(_cat(OLD))
    seen = []

    class Fresh(object):
        REPO = 'takwerx/infratak-etl-catalog'
        _load_etlrunner = staticmethod(lambda: etl)
        _live_commit = staticmethod(lambda: 'b' * 40)

        @staticmethod
        def _get(url, limit, **kw):
            seen.append(url)
            return live if url.endswith('catalog.json') else sig.encode()
    got = {}

    def make(repo, token):
        got['repo'], got['token'] = repo, token
        return gh
    monkeypatch.setattr(copy, '_load_freshness', lambda: Fresh)
    monkeypatch.setattr(copy, 'GitHub', make)
    monkeypatch.setattr(copy, 'PUBKEY', str(pub))
    monkeypatch.setenv('GH_TOKEN', 'ghs_SECRETSECRETSECRET')
    monkeypatch.delenv('GITHUB_STEP_SUMMARY', raising=False)
    assert copy.main([]) == 0
    out = capsys.readouterr()
    assert 'ghs_SECRET' not in out.out + out.err
    assert got == {'repo': 'takwerx/infra-TAK', 'token': 'ghs_SECRETSECRETSECRET'}
    assert len(seen) == 2 and all('/' + 'b' * 40 + '/catalog.json' in u for u in seen)
    assert len(gh.prs) == 1


def test_main_without_a_token_fails_not_passes(monkeypatch, capsys):
    class Fresh(object):
        REPO = 'takwerx/infratak-etl-catalog'
        _load_etlrunner = staticmethod(lambda: etl)
        _live_commit = staticmethod(lambda: 'b' * 40)
        _get = staticmethod(lambda url, limit, **kw: b'x')
    monkeypatch.setattr(copy, '_load_freshness', lambda: Fresh)
    monkeypatch.delenv('GH_TOKEN', raising=False)
    assert copy.main([]) == copy.NO_FETCH
    assert 'GH_TOKEN' in capsys.readouterr().out


def test_main_fetch_failure_fails_not_passes(monkeypatch, capsys):
    class Fresh(object):
        REPO = 'takwerx/infratak-etl-catalog'
        _load_etlrunner = staticmethod(lambda: etl)

        @staticmethod
        def _live_commit():
            raise RuntimeError('network down')
    monkeypatch.setattr(copy, '_load_freshness', lambda: Fresh)
    assert copy.main([]) == copy.NO_FETCH
    assert 'network down' in capsys.readouterr().out


# ── the customer state: a box with an old bundled catalog, updated to a release with the new one ─

@needs_openssl
def test_old_bundled_catalog_becomes_the_new_one_the_console_can_read(keys):
    """The bundled file in the repo today is the 'old box' file. The PR holds the new one. The
    console's own parse_catalog and catalog_serial must read it, entries and all."""
    d, key, pub = keys
    old_raw = (ROOT / 'modules' / 'etlrunner' / 'catalog.json').read_bytes()
    old = etl.parse_catalog(old_raw)
    new_doc = json.loads(old_raw)
    new_doc['serial'] = etl.catalog_serial(old) + 1000
    new_doc['entries'][0]['version'] = '99.0.0'
    new_raw = (json.dumps(new_doc, indent=2) + '\n').encode()
    gh = FakeGH(old_raw)
    (code, _), _ = _go(gh, keys, live=new_raw)
    assert code == 0
    box_file = gh.branches[copy.BRANCH]['file']
    parsed = etl.parse_catalog(box_file)
    assert etl.catalog_serial(parsed) == new_doc['serial'] > etl.catalog_serial(old)
    assert box_file == new_raw and len(parsed['entries']) == len(old['entries'])
    assert gh.branches['dev']['file'] == old_raw, 'dev keeps the old file until the lead merges'


# ── the tool follows the console's rules ───────────────────────────────────────────────────────

def test_tool_uses_the_consoles_own_signature_check_and_no_new_secret_path():
    src = TOOL.read_text(encoding='utf-8')
    assert 'etl.verify_signature(' in src and 'openssl' not in src.replace('etl.verify_signature', '')
    assert "os.environ.get('GH_TOKEN'" in src
    for line in src.splitlines():          # no print or f-string output may carry the token
        if line.strip().startswith('print('):
            assert 'token' not in line.lower().replace('gh_token is not set', '')


def test_tool_never_writes_to_the_base_branch_by_construction():
    src = TOOL.read_text(encoding='utf-8')
    assert 'put_file(TARGET, BRANCH' in src
    assert 'put_file(TARGET, base' not in src and "set_branch(base" not in src


# ── the workflow file ──────────────────────────────────────────────────────────────────────────

def _wf():
    return WORKFLOW.read_text(encoding='utf-8')


def _code(wf):
    return '\n'.join(l for l in wf.splitlines() if not l.lstrip().startswith('#'))


def test_workflow_runs_daily_and_by_hand():
    wf = _code(_wf())
    m = re.search(r"- cron: '(\S+) (\S+) (\S+) (\S+) (\S+)'", wf)
    assert m, 'a schedule'
    minute, hour, dom, mon, dow = m.groups()
    assert minute.isdigit() and hour.isdigit() and (dom, mon, dow) == ('*', '*', '*')
    assert re.search(r'^\s*workflow_dispatch:', wf, re.M)


def test_workflow_is_never_started_by_a_pull_request_or_a_push():
    """No fork PR can reach a token that can write."""
    wf = _code(_wf())
    on = wf.split('permissions:', 1)[0]
    for bad in ('pull_request', 'pull_request_target', 'push', 'workflow_run', 'issue_comment'):
        assert not re.search(r'^\s*' + bad + r':', on, re.M), bad


def test_workflow_has_no_secret_and_only_the_builtin_token():
    wf = _code(_wf())
    assert 'secrets.' not in wf
    tokens = re.findall(r'\$\{\{\s*([^}]+?)\s*\}\}', wf)
    assert all(t in ('github.token', "github.event.inputs.base || 'dev'") for t in tokens), tokens
    assert 'persist-credentials: false' in wf


def test_workflow_write_access_is_in_the_one_job_only():
    wf = _code(_wf())
    top = wf.split('\njobs:', 1)[0]
    assert re.search(r'^permissions:\s*\n\s+contents: read\s*$', top, re.M)
    assert 'write' not in top
    job = wf.split('\njobs:', 1)[1]
    assert re.search(r'^\s{4}permissions:\s*\n\s{6}contents: write\s*\n\s{6}pull-requests: write\s*$',
                     job, re.M)
    assert len(re.findall(r'^\s{2}\w[\w-]*:\s*$', job, re.M)) == 1, 'one job'


def test_workflow_actions_are_pinned_to_a_commit_sha():
    uses = re.findall(r'^\s*-?\s*uses:\s*(\S+)', _wf(), re.M)
    assert uses
    for u in uses:
        assert re.fullmatch(r'[\w./-]+@[0-9a-f]{40}', u), f'{u} is not pinned to a commit SHA'


def test_workflow_runs_the_tool_with_the_base_input_default_dev():
    wf = _wf()
    assert 'python3 -I tools/etl_catalog_copy.py --base "$BASE"' in wf
    assert "default: 'dev'" in wf and "github.event.inputs.base || 'dev'" in wf
    assert re.search(r'^\s*cancel-in-progress: false', wf, re.M), 'never cancel a half-done copy'


def test_base_input_choices_are_integration_branches_only():
    wf = _wf()
    m = re.search(r"options: \[([^\]]+)\]", wf)
    opts = [o.strip().strip("'") for o in m.group(1).split(',')]
    assert set(opts) <= {'dev', 'claude/dev-next', 'next'} and 'main' not in opts
