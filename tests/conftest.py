# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""Test-session setup.

Many tests read app.py (75,000 lines) and call ast.get_source_segment() once per function.
That call re-splits the whole file into lines every time, so a module that does it for every
function is quadratic: one took over an hour to collect on Python 3.10 (the CI runner) and
over a minute on 3.15. Use a version that splits each distinct source string once. It returns
the same text (padded=True still goes to the original).
"""
import ast
import functools
import pathlib
import re

_original_get_source_segment = ast.get_source_segment
_LINE = re.compile(r'[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+')


@functools.lru_cache(maxsize=4)
def _split_lines(source):
    return _LINE.findall(source)


def _get_source_segment(source, node, *, padded=False):
    if padded:
        return _original_get_source_segment(source, node, padded=True)
    try:
        if node.end_lineno is None or node.end_col_offset is None:
            return None
        lineno = node.lineno - 1
        end_lineno = node.end_lineno - 1
        col_offset = node.col_offset
        end_col_offset = node.end_col_offset
    except AttributeError:
        return None
    lines = _split_lines(source)
    if end_lineno == lineno:
        return lines[lineno].encode()[col_offset:end_col_offset].decode()
    first = lines[lineno].encode()[col_offset:].decode()
    last = lines[end_lineno].encode()[:end_col_offset].decode()
    return ''.join([first] + lines[lineno + 1:end_lineno] + [last])


ast.get_source_segment = _get_source_segment

# The same goes for parsing: 80 test modules each ast.parse() the same 75,000-line app.py and
# some keep the tree, which is ~100 MB apiece. Collecting the suite peaked at ~10 GB in one
# process (the 16 GB CI runner could not run it in parallel). Parse each big source once and
# hand every caller the same read-only tree. No test edits a tree in place (the grep for that
# is in the PR).
_original_parse = ast.parse
_parse_cache = {}


def _parse(source, filename='<unknown>', mode='exec', **kwargs):
    if (isinstance(source, str) and len(source) > 500_000 and mode == 'exec'
            and filename == '<unknown>' and not kwargs):
        tree = _parse_cache.get(source)
        if tree is None:
            _parse_cache.clear()
            tree = _parse_cache[source] = _original_parse(source)
        return tree
    return _original_parse(source, filename, mode, **kwargs)


ast.parse = _parse


# One copy of each big file (ops #1152). app.py holds characters above U+FFFF, so Python stores it at four
# bytes a character: 27 MB a copy. 320 test modules each read their own copy at import, so one pytest
# process held 320 x 27 MB = 8.6 GB just collecting, and with `-n 2` each worker collects the whole suite.
# A 16 GB runner then sits at the edge, and a run that also peaks in a test freezes it (five PR-check
# jobs on Nov 23, 2026). Strings never change, so every reader of an unchanged big file gets the same
# object. The key holds the file's mtime and size: a test that rewrites the file reads the new text.
_original_read_text = pathlib.Path.read_text
_read_text_cache = {}


def _read_text(self, *args, **kwargs):
    try:
        st = self.stat()
    except OSError:
        return _original_read_text(self, *args, **kwargs)
    if st.st_size < 1_000_000:
        return _original_read_text(self, *args, **kwargs)
    key = (str(self.resolve()), st.st_mtime_ns, st.st_size, args, tuple(sorted(kwargs.items())))
    text = _read_text_cache.get(key)
    if text is None:
        if len(_read_text_cache) >= 8:
            _read_text_cache.clear()
        text = _read_text_cache[key] = _original_read_text(self, *args, **kwargs)
    return text


pathlib.Path.read_text = _read_text


# Hands-off and CloudTAK-source names (ops #1273). About 25 older test files run single functions of app.py
# in a namespace they build by hand, naming each global the function uses. The hands-off check and the
# CloudTAK source helper are new globals of those functions, and none of those files sets them. Python looks a
# missing global up in builtins last, so these defaults serve a hand-built namespace and nothing else: the
# real app.py and any test that sets its own name are untouched. Default = "hands off is not set, the
# source is upstream", which is what each of those tests already assumed.
import builtins  # noqa: E402
import sys  # noqa: E402

_ROOT = str(pathlib.Path(__file__).resolve().parent.parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
from modules import cloudtak_source as _cloudtak_source_default  # noqa: E402
from modules import hands_off as _hands_off_default  # noqa: E402

builtins._cts = _cloudtak_source_default
builtins._ho = _hands_off_default
builtins._module_hands_off = lambda key, settings=None: False
builtins._hands_off_skip = lambda key, what: False
builtins._hands_off_gate = lambda key, what: None
# Guard Dog maintenance mode (ops #2276): the CloudTAK repair code asks these three before it acts. Default =
# "maintenance is off", which every older hand-built namespace assumed.
builtins._guarddog_maintenance_active = lambda: None
builtins._maintenance_skip = lambda what: False
builtins._cloudtak_standdown = lambda what: False


class _HandsOffSkippedStub(Exception):
    pass


builtins._HandsOffSkipped = _HandsOffSkippedStub
builtins._hands_off_sync_guarddog = lambda settings=None: True
builtins._cloudtak_note_source_applied = lambda src, held=None: None
builtins._cloudtak_fork_tip_cached = lambda url, branch, ttl=0: None


# Memory guard (ops #1152): a runner out of memory froze 5 PR-check jobs for 35 minutes with no log.
# These hooks make every pytest process (controller and xdist workers) end itself with a report that names
# the running test. See tests/ci_guard.py.
from ci_guard import (  # noqa: E402,F401
    pytest_configure, pytest_collectstart, pytest_runtest_logstart, pytest_runtest_logfinish)


# ops #1530 — many tests cut one function out of app.py and exec it in a small namespace of
# stubs. The compose-file writers in app.py now go through _open_secret_w (0600 from the
# first byte) where they used open(p, 'w'). A cut-out that does not carry the helper finds
# the real one here (Python looks a global name up in builtins last), so those tests keep
# writing their temp files exactly as the console does. A test that puts its own
# `_open_secret_w` in its namespace still wins.
def _install_open_secret_w():
    import builtins
    import os
    src = (pathlib.Path(__file__).resolve().parent.parent / 'app.py').read_text(encoding='utf-8')
    m = re.search(r'^def _open_secret_w\(path\):\n(?:(?:    .*)?\n)+', src, re.M)
    ns = {'os': os}
    exec(compile(m.group(0), 'app.py:_open_secret_w', 'exec'), ns)
    builtins._open_secret_w = ns['_open_secret_w']


_install_open_secret_w()


# ops #2816 — the shared loader. About 570 test files cut functions out of app.py and run them in a namespace
# built by hand, and every new helper call in a cut function broke some of them with NameError (the trap is in
# lessons.md 8+ times). exec() of code cut out of app.py, in a bare dict, now gives that dict a lazy fallback:
# a name the test did not set is defined from app.py itself, into the same dict, on first use. A name the test
# set always wins. See tests/app_ns.py. New tests call app_ns.load(...) instead of building a name list.
import app_ns as _app_ns  # noqa: E402

builtins.exec = _app_ns.exec_hook
