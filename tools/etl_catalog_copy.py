#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Copy the signed live ETL catalog into the bundled catalog by itself (ops #2257).

A box uses modules/etlrunner/catalog.json when it cannot fetch the live catalog. The copy was a
human step after every catalog merge, and it was missed three times (ops #975, #1588, #2256).
This tool does that step. It runs daily from .github/workflows/etl-catalog-copy.yml.

    python3 -I tools/etl_catalog_copy.py [--base dev] [--dry-run]

What it does, in order:
  1. Fetch catalog.json and catalog.json.sig from takwerx/infratak-etl-catalog at ONE commit.
  2. Check the signature with modules/etlrunner/catalog_signing.pub, using the console's own
     etlrunner.verify_signature. An unsigned or unreadable catalog is never copied.
  3. Read catalog.json on the base branch (dev). Live serial not above it: open nothing, exit 0.
  4. An open PR from the fixed branch already holds the live serial (or a newer one): open nothing.
  5. An open PR holds an older serial: update that PR. Never a second PR.
  6. No open PR: reset the fixed branch to the base tip, write the bytes of the live
     catalog.json (byte for byte), open ONE draft PR.

It never merges and never writes to the base branch. It never touches the catalog repo.
The PR is a draft because a PR opened with the built-in Actions token does not start the PR
checks. Marking it ready for review starts them.

Exit codes: 0 done or nothing to do, 2 the live signature does not verify, 3 the live catalog or
GitHub could not be read, 4 GitHub refused to open the PR. Exit 4 is RED on purpose and its line
starts `branch ahead, no PR:` (the branch holds the copy; the compare link is printed). The
red-checks scan sees the red job and an agent run opens the PR from the branch (ops #2257,
lead's answer Sun Dec 27, 2026). The next daily run tries the PR again, never a second one.
Token: GH_TOKEN in the environment. It is never printed.
"""
import argparse
import base64
import importlib.util
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

TARGET = 'modules/etlrunner/catalog.json'
PUBKEY = os.path.join(ROOT, 'modules', 'etlrunner', 'catalog_signing.pub')
REPO = 'takwerx/infra-TAK'
BRANCH = 'bot/etl-catalog-copy'
DEFAULT_BASE = 'dev'
API = 'https://api.github.com'

OK, BAD_SIG, NO_FETCH, PR_REFUSED = 0, 2, 3, 4

# decide() answers
NONE, WAIT, OPEN, UPDATE, REFUSE = 'none', 'wait', 'open', 'update', 'refuse'


def _load_freshness():
    spec = importlib.util.spec_from_file_location(
        'etl_catalog_freshness_for_copy', os.path.join(HERE, 'etl_catalog_freshness.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _serial(etl, raw):
    """The serial of a catalog, or 0 when it is missing or unreadable (so a broken copy on the
    base branch is replaced by a good signed one)."""
    if not raw:
        return 0
    try:
        return etl.catalog_serial(etl.parse_catalog(raw))
    except (ValueError, TypeError):
        return 0


def decide(etl, live_raw, live_sig, base_raw, pr, branch_raw, pubkey_path=PUBKEY):
    """(action, message, exit_code). Pure: no network.

    pr          the open PR from BRANCH to the base branch (a dict), or None
    branch_raw  catalog.json on BRANCH (bytes) when pr is set, else None
    """
    try:
        live = etl.parse_catalog(live_raw)
    except ValueError as e:
        return REFUSE, f'live catalog is not readable: {e}', NO_FETCH
    if not etl.verify_signature(live_raw, live_sig, pubkey_path):
        return REFUSE, ('live catalog.json does not match catalog.json.sig for the key in '
                        'modules/etlrunner/catalog_signing.pub. Nothing copied.'), BAD_SIG
    ls = etl.catalog_serial(live)
    bs = _serial(etl, base_raw)
    if ls <= bs:
        extra = ''
        if pr:
            extra = f' Open PR #{pr.get("number")} is not needed: close it.'
        return NONE, f'base catalog serial {bs} is at or above live serial {ls}. Nothing to copy.' + extra, OK
    if pr:
        ps = _serial(etl, branch_raw)
        if ps >= ls:
            return WAIT, (f'PR #{pr.get("number")} already holds serial {ps} '
                          f'(live {ls}, base {bs}). Nothing to open.'), OK
        return UPDATE, f'PR #{pr.get("number")} holds serial {ps}; live is {ls}. Updating it.', OK
    return OPEN, f'base serial {bs} is behind live serial {ls}. Opening one PR.', OK


def pr_title(base_serial, live_serial):
    return f'ETL catalog: copy serial {live_serial} into the bundled catalog (was {base_serial})'


def pr_body(base, base_serial, live_serial, live_sha):
    return '\n'.join([
        f'Copies `modules/etlrunner/catalog.json` byte for byte from '
        f'`takwerx/infratak-etl-catalog` main (commit `{live_sha}`).',
        '',
        f'- Bundled serial on `{base}`: {base_serial}. Live signed serial: {live_serial}.',
        '- The signature of the live `catalog.json` was checked with '
        '`modules/etlrunner/catalog_signing.pub` before this PR was opened.',
        '- This PR changes one file and no product code.',
        '',
        'This PR is a draft. A PR opened with the built-in Actions token does not start the PR '
        'checks. Mark it ready for review to start them. Merge timing is the lead\'s call: a merge '
        f'to `{base}` resets the T&E soak clock.',
        '',
        'Opened by `.github/workflows/etl-catalog-copy.yml` (takwerx/ops#2257). '
        'The job opens at most one PR and updates it when the live serial moves again.',
        '',
        'Ops: takwerx/ops#2257',
    ]) + '\n'


class GitHubError(Exception):
    def __init__(self, status, msg):
        super().__init__(f'GitHub API {status}: {msg}')
        self.status = status


class GitHub(object):
    """The few GitHub calls the job needs. Tests replace this class with a fake."""

    def __init__(self, repo, token, api=API):
        self.repo, self.token, self.api = repo, token, api

    def _call(self, method, path, body=None, tries=3):
        url = f'{self.api}/repos/{self.repo}/{path}'
        data = json.dumps(body).encode() if body is not None else None
        last = None
        for i in range(tries if method == 'GET' else 1):
            req = urllib.request.Request(url, data=data, method=method, headers={
                'Authorization': f'Bearer {self.token}',
                'Accept': 'application/vnd.github+json',
                'X-GitHub-Api-Version': '2022-11-28',
                'User-Agent': 'infra-tak-etl-catalog-copy',
                'Content-Type': 'application/json'})
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    raw = r.read(8 * 1024 * 1024)
                return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as e:
                msg = ''
                try:
                    msg = json.loads(e.read(65536)).get('message', '')
                except Exception:
                    pass
                if e.code < 500:
                    raise GitHubError(e.code, msg or e.reason)
                last = GitHubError(e.code, msg or e.reason)
            except (urllib.error.URLError, OSError, ValueError) as e:
                last = GitHubError(0, str(e))
            if i < tries - 1:
                time.sleep(3 * (i + 1))
        raise last

    def file(self, path, ref):
        """(bytes, blob sha), or (None, None) when the file or the ref is not there."""
        try:
            d = self._call('GET', f'contents/{path}?ref={urllib.parse.quote(ref, safe="")}')
        except GitHubError as e:
            if e.status == 404:
                return None, None
            raise
        return base64.b64decode(d['content']), d['sha']

    def branch_head(self, name):
        try:
            return self._call('GET', f'git/ref/heads/{name}')['object']['sha']
        except GitHubError as e:
            if e.status == 404:
                return None
            raise

    def set_branch(self, name, sha, exists):
        if exists:
            self._call('PATCH', f'git/refs/heads/{name}', {'sha': sha, 'force': True})
        else:
            self._call('POST', 'git/refs', {'ref': f'refs/heads/{name}', 'sha': sha})

    def put_file(self, path, branch, raw, blob_sha, message):
        body = {'message': message, 'branch': branch, 'content': base64.b64encode(raw).decode()}
        if blob_sha:
            body['sha'] = blob_sha
        self._call('PUT', f'contents/{path}', body)

    def open_pr(self, branch, base):
        owner = self.repo.split('/')[0]
        q = urllib.parse.urlencode({'state': 'open', 'head': f'{owner}:{branch}', 'base': base})
        prs = self._call('GET', f'pulls?{q}')
        return prs[0] if prs else None

    def create_pr(self, title, body, branch, base):
        return self._call('POST', 'pulls', {'title': title, 'body': body, 'head': branch,
                                            'base': base, 'draft': True})

    def update_pr(self, number, title, body):
        self._call('PATCH', f'pulls/{number}', {'title': title, 'body': body})


def commit_message(live_serial, live_sha):
    return (f'ETL catalog: copy serial {live_serial} into the bundled catalog\n\n'
            f'Byte for byte from takwerx/infratak-etl-catalog main ({live_sha}).\n'
            f'Ops: takwerx/ops#2257')


def run(gh, etl, live_raw, live_sig, live_sha, base=DEFAULT_BASE, pubkey_path=PUBKEY,
        dry_run=False, repo=REPO):
    """Returns (exit_code, message). `gh` is a GitHub (or a test fake)."""
    base_raw, _ = gh.file(TARGET, base)
    pr = gh.open_pr(BRANCH, base)
    branch_raw = branch_blob = None
    if pr:
        branch_raw, branch_blob = gh.file(TARGET, BRANCH)
    action, msg, code = decide(etl, live_raw, live_sig, base_raw, pr, branch_raw, pubkey_path)
    if action in (NONE, WAIT, REFUSE):
        return code, msg
    live_serial = etl.catalog_serial(etl.parse_catalog(live_raw))
    base_serial = _serial(etl, base_raw)
    title = pr_title(base_serial, live_serial)
    body = pr_body(base, base_serial, live_serial, live_sha)
    if dry_run:
        return OK, f'dry run: would {action} a PR. {msg}'
    if action == UPDATE:
        gh.put_file(TARGET, BRANCH, live_raw, branch_blob, commit_message(live_serial, live_sha))
        gh.update_pr(pr['number'], title, body)
        return OK, f'{msg} Done.'
    tip = gh.branch_head(base)
    if not tip:
        return NO_FETCH, f'base branch {base} was not found'
    gh.set_branch(BRANCH, tip, exists=gh.branch_head(BRANCH) is not None)
    _, blob = gh.file(TARGET, BRANCH)
    gh.put_file(TARGET, BRANCH, live_raw, blob, commit_message(live_serial, live_sha))
    try:
        made = gh.create_pr(title, body, BRANCH, base)
    except GitHubError as e:
        return PR_REFUSED, (f'branch ahead, no PR: {e}. The branch {BRANCH} holds the copy. '
                            f'An agent run opens the PR from it: '
                            f'https://github.com/{repo}/compare/{base}...{BRANCH}?expand=1')
    return OK, f'{msg} Opened PR #{made.get("number")} {made.get("html_url", "")}'.rstrip()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', default=DEFAULT_BASE)
    ap.add_argument('--dry-run', action='store_true')
    a = ap.parse_args(argv)
    fresh = _load_freshness()
    etl = fresh._load_etlrunner()
    try:
        sha = fresh._live_commit()
        url = f'https://raw.githubusercontent.com/{fresh.REPO}/{sha}/catalog.json'
        live_raw = fresh._get(url, etl.CATALOG_MAX_BYTES)
        live_sig = fresh._get(url + '.sig', 4096)
    except Exception as e:
        print(f'could not read the live catalog: {e}')
        return NO_FETCH
    token = os.environ.get('GH_TOKEN', '')
    if not token:
        print('GH_TOKEN is not set')
        return NO_FETCH
    try:
        code, msg = run(GitHub(REPO, token), etl, live_raw, live_sig, sha, a.base, PUBKEY, a.dry_run)
    except GitHubError as e:
        code, msg = NO_FETCH, str(e)
    line = f'{msg} (live commit {sha[:12]})'
    print(line)
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a') as f:
            f.write('### ETL catalog copy: ' + ('OK' if code == OK else 'FAILED') + '\n\n' + line + '\n')
    return code


if __name__ == '__main__':
    sys.exit(main())
