# SPDX-License-Identifier: AGPL-3.0-or-later
"""Test helper (ops #2461): the rollback-readiness helpers of app.py, for tests that run pieces of app.py by hand.

Since ops #2461 the three upgrade preflights call `_rollback_profile` / `_rollback_profile_remote`,
`_rollback_ack_options` and `_rollback_ack_check`, and the Server One / remote-host probe text goes
through `_rollback_probe_hook`. A test that execs one of those functions needs the helpers in its
namespace first. `load_rollback_helpers(ns)` puts them there, taken from app.py itself (never a copy).

This box's own profile is stubbed to the 'unknown' platform (every phrase accepted), so a test never
runs lsblk / systemd-detect-virt on the machine that runs pytest and stays the same on every machine.
"""
import ast
import json
import os
import pathlib
import re
import subprocess

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_APP = (_ROOT / 'app.py').read_text(encoding='utf-8')


def _slice(start_marker, end_marker):
    a = _APP.index(start_marker)
    return _APP[a:_APP.index(end_marker, a)]


_W1_SRC = _slice('_ROLLBACK_RESERVE_MIN_VG = ', "@app.route('/api/guarddog/rollback-profile')")
_HOOK_SRC = _slice('def _rollback_probe_hook(text):', '\ndef ')
ast.parse(_HOOK_SRC)   # fail loud here if the slice ever stops being one whole function


def load_rollback_helpers(ns, real_local_profile=False):
    """exec the W1/W2 rollback helpers and `_rollback_probe_hook` into `ns`; returns `ns`."""
    for k, v in (('re', re), ('os', os), ('json', json), ('subprocess', subprocess)):
        ns.setdefault(k, v)
    ns.setdefault('_sudo_wrap', lambda argv: argv)
    exec(compile(_W1_SRC, 'app.py:rollback-W1', 'exec'), ns)
    exec(compile(_HOOK_SRC, 'app.py:_rollback_probe_hook', 'exec'), ns)
    if not real_local_profile:
        remote = ns['_rollback_profile_remote']
        ns['_rollback_profile'] = lambda: remote({})
    return ns
