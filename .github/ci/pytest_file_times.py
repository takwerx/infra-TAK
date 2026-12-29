#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Print the slowest test files of one pytest run, from its --junitxml file (ops #2603).

`--durations=10` shows the 10 slowest tests. It does not show a file with 300 fast tests, and that is
where the pytest job's time goes (about 18,000 tests, 0.16 s each). This prints the time per FILE, so
the next person who finds the job slow sees which files to look at.

    python3 -I .github/ci/pytest_file_times.py JUNIT.xml [TOP]   # Markdown; the job appends it to the step summary

Always exits 0: a missing or broken file is reported in the text and never turns a green run red.
"""
import os
import sys
import xml.etree.ElementTree as ET

DEFAULT_TOP = 15


def _file_of(classname):
    """tests.test_foo.TestBar -> tests/test_foo.py ('' when the name holds no test module)."""
    parts = classname.split('.')
    for i, part in enumerate(parts):
        if part.startswith('test_') or part.endswith('_test'):
            return '/'.join(parts[:i + 1]) + '.py'
    return ''


def totals(path):
    """(seconds per file, test count, summed test seconds). Raises on a file that is not junit XML."""
    per_file = {}
    count = 0
    for case in ET.parse(path).getroot().iter('testcase'):
        name = _file_of(case.get('classname') or '') or '(other)'
        seconds = float(case.get('time') or 0)
        per_file[name] = per_file.get(name, 0.0) + seconds
        count += 1
    return per_file, count, sum(per_file.values())


def report(path, top=DEFAULT_TOP):
    try:
        per_file, count, total = totals(path)
    except (OSError, ET.ParseError, ValueError) as exc:
        return '### Slowest test files\nno timing: %s (%s)\n' % (os.path.basename(path), exc)
    ranked = sorted(per_file.items(), key=lambda item: (-item[1], item[0]))
    lines = ['### Slowest test files',
             '%d tests in %d files, %.0f s of test time (the job runs 2 at once, so about half that on the clock).'
             % (count, len(per_file), total),
             '', '| seconds | share | file |', '|---:|---:|---|']
    for name, seconds in ranked[:top]:
        lines.append('| %.0f | %.1f%% | %s |' % (seconds, 100.0 * seconds / total if total else 0.0, name))
    return '\n'.join(lines) + '\n'


def main(argv):
    if len(argv) < 2:
        print('usage: pytest_file_times.py JUNIT.xml [TOP]', file=sys.stderr)
        return 0
    top = int(argv[2]) if len(argv) > 2 and argv[2].isdigit() else DEFAULT_TOP
    sys.stdout.write(report(argv[1], top))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
