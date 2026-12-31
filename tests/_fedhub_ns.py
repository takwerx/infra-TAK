# SPDX-License-Identifier: AGPL-3.0-or-later
"""Test helper (ops #2610): the Federation Hub step helpers of app.py, for tests that run the hub
functions (deploy, update, Rotate CA, CA lockdown) from slices of app.py.

Since ops #2610 those functions pick the link-safe form of each step through shared helpers
(`_fedhub_link_safe`, `_fedhub_tak_step`, `_fedhub_root_run`, ...). A slice that runs a hub function
needs them in its namespace. `load_fedhub_tree_helpers(ns)` puts them there, taken from app.py itself
(never a copy). A name the test already put in `ns` (a stand-in) is not replaced.
"""
import ast
import pathlib

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_APP = (_ROOT / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(_APP)

FEDHUB_TREE_ASSIGNS = ('_FEDHUB_BACKUP_DIR', '_FEDHUB_NO_PYTHON3', '_FEDHUB_KEEP_UPDATE_BACKUPS',
                       '_FEDHUB_SUDO_REFUSED_RE')
FEDHUB_TREE_FUNCS = (
    '_fedhub_link_safe', '_fedhub_as_tak', '_fedhub_read_cmd', '_fedhub_no_python3', '_fedhub_python3_guard',
    '_fedhub_root_run', '_fedhub_backup_link_safe', '_fedhub_der_cmd', '_fedhub_write_der',
    '_fedhub_oauth_patch_cmd', '_fedhub_tak_step', '_fedhub_sudo_refused', '_fedhub_sudo_refusal_lines',
)


def load_fedhub_tree_helpers(ns, replace=None):
    """exec the helpers (in app.py order) into `ns`, except names `ns` already has; returns `ns`.
    `replace` maps text to text in each helper's source (a test that stands a temp folder in for
    /opt/tak passes {'/opt/tak': <folder>}). Base code without the helpers: nothing is added."""
    for k, v in (('os', 'os'), ('re', 're'), ('shlex', 'shlex'), ('subprocess', 'subprocess')):
        ns.setdefault(k, __import__(v))
    # ops #3006: the hub functions end with the certificate read and a Caddyfile build; no Caddy here.
    ns.setdefault('_fedhub_ui_tls_refresh', lambda cfg, plog: None)
    ns.setdefault('_caddy_regenerate_if_fqdn', lambda: None)
    for n in _TREE.body:
        name = None
        if isinstance(n, ast.Assign) and len(n.targets) == 1:
            name = getattr(n.targets[0], 'id', '')
            if name not in FEDHUB_TREE_ASSIGNS:
                continue
        elif isinstance(n, ast.FunctionDef) and n.name in FEDHUB_TREE_FUNCS:
            name = n.name
        else:
            continue
        if name in ns:
            continue
        src = ast.get_source_segment(_APP, n)
        for a, b in (replace or {}).items():
            src = src.replace(a, b)
        exec(compile(src, f'app.py:{name}', 'exec'), ns)
    return ns
