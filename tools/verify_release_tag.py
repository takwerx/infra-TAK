#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Is this release tag signed by the takwerx release key? (ops #2856)

Runs the same check as Update Now (modules/release_sig.py, key in modules/release_signing.pub),
so it can never pass a tag that a console would refuse. Use it in the ship steps after
`git tag -s` and before the push, and in .github/workflows/release-tag-verify.yml on each push
of a v* tag.

    python3 tools/verify_release_tag.py v10.5.3-alpha            # the tag in this clone
    python3 tools/verify_release_tag.py v10.5.3-alpha --repo DIR   # the tag in another clone
    python3 tools/verify_release_tag.py v10.5.3-alpha --object F   # a saved `git cat-file tag`

Exit codes: 0 GOOD, 1 the tag is not signed by the release key (do not push or ship it),
2 the tag could not be read.
"""
import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from modules import release_sig  # noqa: E402

FINGERPRINT = 'SHA256:fgTJBk0O1knbfxfxN+YZA3oX1fw7+vjX0IPxVmwZ7fM'
GOOD, BAD, NO_TAG = 0, 1, 2


def _git(repo, *args, text=False):
    return subprocess.run(['git', '-C', repo, *args], capture_output=True, text=text, timeout=30)


def check(name, obj, commit_of_ref=None, pubkey_path=None):
    """(exit_code, message) for the tag object `obj` named `name`. `commit_of_ref` is what the
    ref resolves to in the clone (None when only a saved object is checked)."""
    signed, why = release_sig.verify_tag_object(obj, name, pubkey_path or release_sig.RELEASE_PUBKEY)
    if not signed:
        return BAD, f'BAD {name}: {why}'
    if commit_of_ref is not None and commit_of_ref != signed:
        return BAD, f'BAD {name}: the tag resolves to {commit_of_ref[:12]}, the signature covers {signed[:12]}'
    return GOOD, f'GOOD {name} -> {signed} signed by the takwerx release key ({FINGERPRINT})'


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('name', help='release tag name, e.g. v10.5.3-alpha')
    ap.add_argument('--repo', default=ROOT, help='git clone that holds the tag (default: this one)')
    ap.add_argument('--object', help='file with the raw bytes of `git cat-file tag <name>`')
    a = ap.parse_args(argv)
    if a.object:
        try:
            with open(a.object, 'rb') as f:
                obj = f.read(release_sig.MAX_OBJECT_BYTES + 1)
        except OSError as e:
            print(f'NO TAG {a.name}: {e}')
            return NO_TAG
        code, msg = check(a.name, obj)
    else:
        if not release_sig.NAME_RE.fullmatch(a.name):
            print(f'BAD {a.name}: not a release tag name')
            return BAD
        r = _git(a.repo, 'cat-file', 'tag', f'refs/tags/{a.name}')
        if r.returncode != 0:
            # a lightweight tag (no tag object) lands here too: it can carry no signature
            print(f'NO TAG {a.name}: no annotated tag object in {a.repo} '
                  f'({(r.stderr or b"").decode(errors="replace").strip()[:200]})')
            return NO_TAG
        rp = _git(a.repo, 'rev-parse', '-q', '--verify', f'refs/tags/{a.name}^{{commit}}', text=True)
        code, msg = check(a.name, r.stdout, (rp.stdout or '').strip().lower())
    print(msg)
    return code


if __name__ == '__main__':
    sys.exit(main())
