# SPDX-License-Identifier: AGPL-3.0-or-later
"""Test helper (ops #1872): the package-signing key helpers of app.py, for tests that run pieces of app.py by hand.

Many tests build a namespace from slices of app.py. Since ops #1872 several install snippets are made by shared helpers
(`_vendor_apt_key_sh`, `_vendor_rpm_install_sh`, the key fingerprint constants), so a slice that builds one of those
snippets needs the helpers in its namespace first. `load_vendor_helpers(ns)` puts them there, taken from app.py itself
(never a copy), so the test still runs the shipped text.
"""
import ast
import pathlib

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_APP = (_ROOT / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(_APP)

VENDOR_ASSIGNS = {
    'DOCKER_APT_KEY_FPR', 'PGDG_APT_KEY_FPR', 'CADDY_APT_KEY_FPR', 'MONGODB_70_KEY_FPR', 'MONGODB_44_KEY_FPR',
    'EPEL9_RPM_KEY_FPR', 'PGDG_RPM_KEY_FPR', 'PGDG_RPM_AARCH64_KEY_FPR', 'KEY_CHANGED_ADVICE', '_SH_PRIMARY_FPRS',
    'VENDOR_RPM_KEYS',
}
VENDOR_FUNCS = {
    '_key_primary_fprs', '_fpr_allowed', '_vendor_key_refusal', '_vendor_key_verify_sh', '_vendor_apt_key_sh',
    '_vendor_rpm_spec', '_vendor_rpm_key_import', '_vendor_rpm_install', '_vendor_rpm_install_sh',
    '_fedhub_p12_copy_cmd',
}


def load_vendor_helpers(ns, extra_funcs=()):
    """exec the helper constants and functions (in app.py order) into `ns`; returns `ns`."""
    ns.setdefault('os', __import__('os'))
    ns.setdefault('re', __import__('re'))
    ns.setdefault('subprocess', __import__('subprocess'))
    ns.setdefault('tempfile', __import__('tempfile'))
    funcs = VENDOR_FUNCS | set(extra_funcs)
    for n in _TREE.body:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and getattr(n.targets[0], 'id', '') in VENDOR_ASSIGNS:
            exec(compile(ast.Module([n], []), 'app.py:vendor', 'exec'), ns)
        elif isinstance(n, ast.FunctionDef) and n.name in funcs:
            exec(compile(ast.Module([n], []), 'app.py:vendor', 'exec'), ns)
    return ns
