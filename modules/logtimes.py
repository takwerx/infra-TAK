# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Readable times for the module log panels (ops #1679).

A log panel that shows the last N lines of a quiet, healthy container keeps its old
errors at the bottom of the pane for ever. On Dec 2, 2026 a customer updated TAK Server,
TAK Portal logged `ECONNREFUSED` for the four minutes TAK Server restarted, and 13 hours
later the pane still ended with those lines: the box looked broken and was not.

The fix has two halves:
  * every panel asks Docker for `--timestamps` (LOG_TIMESTAMPS_FLAG), and
  * this module turns Docker's `2026-12-02T02:30:11.123456789Z` into `2026-12-02 02:30:11Z`
    and reports the time of the newest line, so the page can say "Last log line: ... (13 h ago)".

Pure Python, no Flask and no app.py import (modules never import app.py).
"""
import re
from datetime import datetime, timezone

LOG_TIMESTAMPS_FLAG = '--timestamps'

# `docker logs -t`:                 2026-12-02T02:30:11.123456789Z message
# `docker compose logs -t`:  tak-portal  | 2026-12-02T02:30:11.123456789Z message
# Docker always writes UTC (Z). The optional prefix is the compose service column; it is
# kept as it is. ANSI colour codes in front of the prefix are kept too.
_LINE = re.compile(
    r'^(?P<prefix>(?:.{0,120}?\|\s)?)'
    r'(?P<date>\d{4}-\d{2}-\d{2})T(?P<time>\d{2}:\d{2}:\d{2})(?:\.\d+)?Z'
    r'(?:\s(?P<rest>.*))?$',
    re.DOTALL)


def _parse(date, time_):
    try:
        return datetime.strptime(date + ' ' + time_, '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def format_line(line):
    """One raw log line -> (display text, datetime or None).

    A line that does not start with a Docker time (an error message from Docker itself,
    a blank line) comes back unchanged with None."""
    if not isinstance(line, str):
        return line, None
    m = _LINE.match(line)
    if not m:
        return line, None
    when = _parse(m.group('date'), m.group('time'))
    if when is None:
        return line, None
    # same shape as the raw line: "<prefix><time> <message>"
    text = '%s%s %sZ' % (m.group('prefix'), m.group('date'), m.group('time'))
    rest = m.group('rest')
    if rest:
        text += ' ' + rest
    return text, when


def format_lines(lines):
    """List of raw lines -> {'entries': [display lines], 'last_line_at': ISO time or None}.

    `last_line_at` is the newest time found, as `2026-12-02T02:34:50Z`; None when no line
    carried a time (an empty log, or Docker said something that is not a log line)."""
    out = []
    newest = None
    for line in lines or []:
        text, when = format_line(line)
        out.append(text)
        if when is not None and (newest is None or when > newest):
            newest = when
    return {
        'entries': out,
        'last_line_at': newest.strftime('%Y-%m-%dT%H:%M:%SZ') if newest else None,
    }


def format_text(text):
    """Raw multi-line output (a command's stdout) -> same result as format_lines()."""
    return format_lines((text or '').splitlines())
