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

Part 2 (same issue):
  * consecutive identical lines (the time ignored) collapse to one line with a count and a time
    range: `... ECONNREFUSED 172.17.0.1:8089 ×18, 02:30:11Z-02:34:03Z`, and
  * an error line whose time falls inside a TAK Server update or a Guard Dog restart of TAK
    Server gets a gray note: `During TAK Server update, 02:30-02:34 UTC. Expected.`

Pure Python, no Flask and no app.py import (modules never import app.py).
"""
import calendar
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


_ERRORISH = re.compile(
    r'ECONN|ETIMEDOUT|EHOSTUNREACH|ENOTFOUND|refused|time(?:d)?[ -]?out|unreachable|socket hang up|'
    r'disconnect|\berror\b|\bfail', re.I)

# A TAK Server restart is not over the second the process is back: Portal and CloudTAK retry on a
# timer. This is how long after the recorded end an error still counts as part of the restart.
UPDATE_GRACE_S = 180
GUARDDOG_RESTART_S = 300      # how long a Guard Dog restart of TAK Server is shown to take
GUARDDOG_GRACE_S = 180


def _split(line):
    """Raw line -> (prefix, date, time, rest, datetime) or None when it has no Docker time."""
    if not isinstance(line, str):
        return None
    m = _LINE.match(line)
    if not m:
        return None
    when = _parse(m.group('date'), m.group('time'))
    if when is None:
        return None
    return m.group('prefix'), m.group('date'), m.group('time'), m.group('rest') or '', when


def _range_text(first, last):
    """`02:30:11Z-02:34:03Z`; with the date on each end when the run crosses midnight."""
    a, b = first.strftime('%H:%M:%S') + 'Z', last.strftime('%H:%M:%S') + 'Z'
    if first.date() != last.date():
        a, b = first.strftime('%Y-%m-%d ') + a, last.strftime('%Y-%m-%d ') + b
    return a + '-' + b


def windows_from_update_history(history, now=None):
    """TAK Server update runs (the console's takserver_update_history.json, newest first) ->
    windows. A run still going ends now. Entries that cannot be read are skipped."""
    out = []
    for h in history or []:
        try:
            start = calendar.timegm(datetime.strptime((h.get('started') or '').replace(' UTC', ''),
                                                      '%Y-%m-%d %H:%M:%S').timetuple())
            if (h.get('result') or '') == 'running' and now is not None:
                end = now
            else:
                end = calendar.timegm(datetime.strptime((h.get('finished') or '').replace(' UTC', ''),
                                                        '%Y-%m-%d %H:%M:%S').timetuple())
        except (AttributeError, ValueError, TypeError):
            continue
        if end >= start:
            out.append({'start': start, 'end': end, 'grace': UPDATE_GRACE_S, 'what': 'TAK Server update'})
    return out


_GD_RESTART = re.compile(r'^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})Z \| restart \| (.*)$')


def windows_from_guarddog_log(lines):
    """Guard Dog's restarts.log -> a window per `<UTC time> | restart | 8089 unhealthy ...` line, the
    watcher that restarts TAK Server. CloudTAK and other restarts do not take TAK Server away."""
    out = []
    for line in lines or []:
        m = _GD_RESTART.match(line.strip()) if isinstance(line, str) else None
        if not m or '8089' not in m.group(3) or 'cloudtak' in m.group(3).lower():
            continue
        when = _parse(m.group(1), m.group(2))
        if when is None:
            continue
        start = calendar.timegm(when.timetuple())
        out.append({'start': start, 'end': start + GUARDDOG_RESTART_S, 'grace': GUARDDOG_GRACE_S,
                    'what': 'Guard Dog restart of TAK Server'})
    return out


def _window_for(when, windows):
    t = calendar.timegm(when.timetuple())
    for w in windows or []:
        if w['start'] <= t <= w['end'] + w.get('grace', 0):
            return w
    return None


def window_note(w):
    a = datetime.fromtimestamp(w['start'], timezone.utc).strftime('%H:%M')
    b = datetime.fromtimestamp(w['end'], timezone.utc).strftime('%H:%M')
    return 'During %s, %s-%s UTC. Expected.' % (w['what'], a, b)


def format_lines(lines, windows=None, collapse=True):
    """List of raw lines -> {'entries': [display lines], 'last_line_at': ISO time or None}.

    `last_line_at` is the newest time found, as `2026-12-02T02:34:50Z`; None when no line
    carried a time (an empty log, or Docker said something that is not a log line).

    `collapse`: consecutive lines with the same prefix and message (the time ignored) become one
    line with ` ×N, first-last` after it.
    `windows` (a non-empty list from windows_from_*): adds `tags`, a list the same length as `entries`; an
    entry is None, or the gray note for an error line that was written inside a window. The
    time of a collapsed line is the time of its first line. Lines are marked, never hidden."""
    parsed = []                       # [text, key, first, last, count]
    newest = None
    for line in lines or []:
        text, when = format_line(line)
        sp = _split(line) if when is not None else None
        key = (sp[0], sp[3]) if sp else ('', text)
        if when is not None and (newest is None or when > newest):
            newest = when
        if collapse and parsed and parsed[-1][1] == key and key[1].strip():
            row = parsed[-1]
            row[3] = when if when is not None else row[3]
            row[4] += 1
            continue
        parsed.append([text, key, when, when, 1])
    entries, tags = [], []
    for text, _key, first, last, count in parsed:
        if count > 1:
            text += ' ×%d' % count
            if first is not None and last is not None:
                text += ', ' + _range_text(first, last)
        entries.append(text)
        w = _window_for(first, windows) if (windows and first is not None and _ERRORISH.search(text)) else None
        tags.append(window_note(w) if w else None)
    out = {'entries': entries, 'last_line_at': newest.strftime('%Y-%m-%dT%H:%M:%SZ') if newest else None}
    if windows:
        out['tags'] = tags
    return out


def format_text(text, windows=None, collapse=True):
    """Raw multi-line output (a command's stdout) -> same result as format_lines()."""
    return format_lines((text or '').splitlines(), windows=windows, collapse=collapse)
