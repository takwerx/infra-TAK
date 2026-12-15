#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Rewrite requirements-mediamtx-editor.txt with fresh transitive pins and hashes (ops #1872).
# Run it after you move a pin in app.py (_MEDIAMTX_EDITOR_PY_PKGS, _MEDIAMTX_EDITOR_PY39_PINS or _MEDIAMTX_EDITOR_CERTIFI).
#
#   tools/relock-mediamtx-editor-requirements.sh      # needs `uv` on PATH (pip install uv, in a scratch venv)
#
# The editor runs on the box's system Python (3.9 on RHEL/Rocky 9 up to 3.12+), so the file is resolved for 3.9 and up
# with markers. Keeps the leading comment block; rewrites everything below it.
set -euo pipefail

cd "$(dirname "$0")/.."
command -v uv >/dev/null || { echo "uv is not on PATH (python3 -m venv /tmp/uvvenv && /tmp/uvvenv/bin/pip install uv)" >&2; exit 1; }

REQ=requirements-mediamtx-editor.txt
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Top-level pins are read from app.py: one place to move them.
python3 - "$work/req.in" <<'PYEOF'
import ast, sys
tree = ast.parse(open('app.py', encoding='utf-8').read())
pins, certifi, py39 = None, None, []
for n in tree.body:
    if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
        if n.targets[0].id == '_MEDIAMTX_EDITOR_PY_PKGS':
            pins = list(ast.literal_eval(n.value))
        elif n.targets[0].id == '_MEDIAMTX_EDITOR_CERTIFI':
            certifi = ast.literal_eval(n.value)
        elif n.targets[0].id == '_MEDIAMTX_EDITOR_PY39_PINS':
            py39 = list(ast.literal_eval(n.value))
if not pins or not certifi:
    sys.exit('could not read _MEDIAMTX_EDITOR_PY_PKGS / _MEDIAMTX_EDITOR_CERTIFI from app.py')
# ops #2199: a package with a Python 3.9 pin gets two marked lines (3.10+ and 3.9), so the lock stays
# installable on Rocky/RHEL 9 while Ubuntu and ARM get the newest release.
old_name = {p.split('==')[0].lower() for p in py39}
lines = []
for p in pins:
    if p.split('==')[0].lower() in old_name:
        lines.append(p + " ; python_full_version >= '3.10'")
    else:
        lines.append(p)
lines += [p + " ; python_full_version < '3.10'" for p in py39]
open(sys.argv[1], 'w').write('\n'.join(lines + [certifi]) + '\n')
PYEOF

awk '/^#/ {print; next} {exit}' "$REQ" > "$work/req.head"
uv pip compile "$work/req.in" --universal --python-version 3.9 --generate-hashes --no-header --no-annotate -o "$work/req.body"
cat "$work/req.head" "$work/req.body" > "$REQ"
echo "rewrote $REQ"
