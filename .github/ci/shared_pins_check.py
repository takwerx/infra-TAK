#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fail early, with a plain message, when requirements.txt and .github/ci/requirements-test.txt disagree.

The pytest job installs both files in ONE pip run:
    pip install --require-hashes -r requirements.txt -r .github/ci/requirements-test.txt
A package pinned in both files (today `packaging`, `colorama`) must carry the same version in each.
Dependabot opens one pull request per folder, so a weekly bump of a shared package moves one file and
leaves the other behind. pip then stops with `ResolutionImpossible`, which names no file (ops #1538:
PR 846 and PR 847 both went red on `packaging` 26.3 versus 26.4).

This script runs BEFORE that pip install. It reads the two files as text (standard library only, no
install needed) and prints which package, which file holds which version, and what to do.

    python .github/ci/shared_pins_check.py            # check this repo
    python .github/ci/shared_pins_check.py --root DIR # check another tree (the tests do this)

Exit 0: no shared package disagrees. Exit 1: at least one does. Exit 2: a file is missing.
"""
import argparse
import pathlib
import re
import sys

CONSOLE = 'requirements.txt'
TOOLS = '.github/ci/requirements-test.txt'

# `name==version`, optionally `; marker`, optionally ending in a line-continuation backslash.
PIN = re.compile(r'^([A-Za-z0-9_.\-]+)==([^\s;\\]+)(?:\s*;[^\\]*)?\s*\\?\s*$')


def _norm(name):
    return name.lower().replace('_', '-')


def pins(text):
    """name -> set of versions. A name can have one line per Python range, so it can have several."""
    found = {}
    for line in text.splitlines():
        m = PIN.match(line)
        if m:
            found.setdefault(_norm(m.group(1)), set()).add(m.group(2))
    return found


def _sort_key(version):
    return [int(p) if p.isdigit() else -1 for p in re.split(r'[.\-+]', version)]


def conflicts(console_text, tools_text):
    """One message per package that both files pin and that has no version in common."""
    console, tools = pins(console_text), pins(tools_text)
    out = []
    for name in sorted(set(console) & set(tools)):
        if console[name] & tools[name]:
            continue
        have_c = ', '.join(sorted(console[name], key=_sort_key))
        have_t = ', '.join(sorted(tools[name], key=_sort_key))
        newest_c = max(console[name], key=_sort_key)
        newest_t = max(tools[name], key=_sort_key)
        behind = TOOLS if _sort_key(newest_t) < _sort_key(newest_c) else CONSOLE
        out.append(
            f'{name}: {CONSOLE} pins {have_c} but {TOOLS} pins {have_t}. '
            f'Both files go into one pip run, so they must hold the same version. '
            f'Bump {name} in {behind} too (same version, matching --hash lines), in this same change, '
            f'or run tools/relock-console-requirements.sh. '
            f'Check the new version still installs on Python 3.9 (console-deps job): the console floor is 3.9.')
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    ap.add_argument('--root', default=str(pathlib.Path(__file__).resolve().parents[2]),
                    help='repository root (default: this repository)')
    args = ap.parse_args(argv)
    root = pathlib.Path(args.root)
    texts = []
    for rel in (CONSOLE, TOOLS):
        p = root / rel
        if not p.is_file():
            print(f'::error file={rel}::{rel} is missing', file=sys.stderr)
            return 2
        texts.append(p.read_text(encoding='utf-8'))
    bad = conflicts(*texts)
    for msg in bad:
        print(f'::error file={TOOLS}::shared pin disagrees: {msg}')
    if bad:
        return 1
    print(f'shared pins agree between {CONSOLE} and {TOOLS}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
