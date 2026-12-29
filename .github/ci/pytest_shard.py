#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Split the test files of tests/ into N shards, so the pytest job can run them as N jobs (ops #2603).

The pytest job ran the whole suite in one job with `-n 2` and a 30-minute cap. The suite grew to about
18,000 tests and took 18 to 29 minutes; on Wed Dec 23 PR 1123 was cancelled at 29 min 52 s with no failing
test. Each shard is now its own job on its own runner, so the memory use of one runner stays what it was
(see tests/conftest.py, ops #1152) and the wall time drops to about a quarter.

    python3 -I .github/ci/pytest_shard.py --shard 2 --of 4 tests   # prints this shard's files, one per line

The split is by FILE, never by test, so every test runs exactly once and the test count does not change.
Files are placed largest first (by size in bytes) into the shard that is lightest so far. The result
depends only on the file names and sizes in the checkout, so every shard job computes the same split.
tests/test_pytest_shards_ops2603.py pins that the shards cover every file once.

Exit 0: files printed. Exit 2: bad arguments, or this shard would be empty (a silent empty shard would pass
without running anything).
"""
import argparse
import os
import sys

# The same names pytest collects by default (no pytest.ini in this repo): test_*.py and *_test.py.


def is_test_file(name):
    return name.endswith('.py') and (name.startswith('test_') or name.endswith('_test.py'))


def find_test_files(root):
    """Every test file under root, as paths that start with root, sorted."""
    found = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != '__pycache__')
        for name in files:
            if is_test_file(name):
                found.append(os.path.join(folder, name))
    return sorted(found)


def split(files, count, size_of=os.path.getsize):
    """List of `count` lists. Largest file first into the lightest shard; ties go to the lowest shard."""
    weighted = sorted(((size_of(f), f) for f in files), key=lambda item: (-item[0], item[1]))
    shards = [[] for _ in range(count)]
    totals = [0] * count
    for size, path in weighted:
        lightest = min(range(count), key=lambda i: (totals[i], i))
        shards[lightest].append(path)
        totals[lightest] += size
    return [sorted(s) for s in shards]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('root', nargs='?', default='tests', help='folder with the test files (default: tests)')
    ap.add_argument('--shard', type=int, required=True, help='which shard to print, 1 to N')
    ap.add_argument('--of', type=int, required=True, dest='count', help='N, the number of shards')
    args = ap.parse_args(argv)
    if args.count < 1 or not 1 <= args.shard <= args.count:
        print('pytest_shard: --shard must be between 1 and --of (got %d of %d)' % (args.shard, args.count),
              file=sys.stderr)
        return 2
    files = find_test_files(args.root)
    mine = split(files, args.count)[args.shard - 1]
    if not mine:
        print('pytest_shard: shard %d of %d has no files (%d test files under %s)'
              % (args.shard, args.count, len(files), args.root), file=sys.stderr)
        return 2
    print('\n'.join(mine))
    return 0


if __name__ == '__main__':
    sys.exit(main())
