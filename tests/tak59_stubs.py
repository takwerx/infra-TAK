# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""The 10.5.0 T1/T2 helpers, for tests that exec one app.py function into a namespace.

Many tests build a namespace by hand and exec a deploy/update function into it. Since 10.5.0 those
functions call the Java step (T1) and the version-aware schema checks (T2). `tak59_ns()` returns
the REAL pure helpers (version parsing, the schema floor, the Java-failure reader), plus Java steps
that change nothing and answer "ready": the tests that use this cover 5.8-and-older behaviour,
where the Java step is a no-op anyway. Merge it in WITHOUT overriding what a test sets itself."""

import ast
import pathlib
import re

_APP = (pathlib.Path(__file__).resolve().parent.parent / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(_APP)

_ASSIGNS = ('_TAK_VER_RE', '_TAK_JAVA25_FROM', '_TAK59_MIN_SCHEMA_VERSION', '_TAK_SCHEMA_JAVA_FAIL_RE',
            '_TAK58_MIN_SCHEMA_VERSION', '_TAK_PG15_SKIP_RE', '_TAK_OLD_HARDENED_ZIP_RE')
_FUNCS = ('_tak_artifact_version', '_os_upgrade_tak_version_tuple', '_tak_version_tuple_of',
          '_tak_required_java', '_tak_min_schema_version', '_tak_schema_output_failure',
          '_tak_msg_for_release', '_tak_old_hardened_zip', '_tak_old_hardened_msg',
          '_tak_usable_docker_zips')     # ops #2435: the 5.7 hardened zip refusal


def _segments():
    out = {}
    for n in _TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name in _FUNCS:
            out[n.name] = ast.get_source_segment(_APP, n)
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name) and t.id in _ASSIGNS:
                    out[t.id] = ast.get_source_segment(_APP, n)
    missing = set(_ASSIGNS + _FUNCS) - set(out)
    assert not missing, f'renamed or removed in app.py: {sorted(missing)}'
    return out


def tak59_ns(calls=None):
    """A fresh dict of the helpers. `calls` (a list) records each Java step call."""
    ns = {'re': re, 'os': __import__('os')}
    seg = _segments()
    for name in _ASSIGNS + _FUNCS:
        exec(compile(seg[name], 'app.py:' + name, 'exec'), ns)

    def _ensure(version, say, product='TAK Server'):
        if calls is not None:
            calls.append(('local', version))
        return True

    def _ensure_remote(host_cfg, version, say, product='TAK Server', where='Server One'):
        if calls is not None:
            calls.append(('remote', version))
        return True

    # 10.5.0 T5: the RHEL local-database read-back; exec-style tests of the 5.8-and-older update
    # paths treat the database as already current.
    ns['_tak_local_schema_catchup'] = lambda pkg_name, say: True
    ns['_tak_ensure_java'] = _ensure
    ns['_tak_ensure_java_remote'] = _ensure_remote
    return {k: v for k, v in ns.items() if k not in ('re', 'os', '__builtins__')}


def merge_tak59(ns, calls=None):
    """Add the helpers to `ns` where the test did not set its own. Returns ns."""
    for k, v in tak59_ns(calls).items():
        ns.setdefault(k, v)
    return ns
