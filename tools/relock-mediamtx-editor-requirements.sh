#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Rewrite requirements-mediamtx-editor.txt with fresh transitive pins and hashes (ops #1872).
# Run it after you move a pin in app.py (_MEDIAMTX_EDITOR_PY_PKGS or _MEDIAMTX_EDITOR_CERTIFI).
#
#   tools/relock-mediamtx-editor-requirements.sh      # needs `uv` on PATH (pip install uv, in a scratch venv)
#
# ops #2214: the editor runs on Python 3.10 or newer on every OS (python3.12 on Rocky/RHEL 9, where the system
# python3 is 3.9), so the file is resolved for 3.10 and up, with no 3.9 split and no markers for it.
# Keeps the leading comment block; rewrites everything below it.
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
pins, certifi = None, None
for n in tree.body:
    if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
        if n.targets[0].id == '_MEDIAMTX_EDITOR_PY_PKGS':
            pins = list(ast.literal_eval(n.value))
        elif n.targets[0].id == '_MEDIAMTX_EDITOR_CERTIFI':
            certifi = ast.literal_eval(n.value)
if not pins or not certifi:
    sys.exit('could not read _MEDIAMTX_EDITOR_PY_PKGS / _MEDIAMTX_EDITOR_CERTIFI from app.py')
lines = list(pins)
open(sys.argv[1], 'w').write('\n'.join(lines + [certifi]) + '\n')
PYEOF

awk '/^#/ {print; next} {exit}' "$REQ" > "$work/req.head"
uv pip compile "$work/req.in" --universal --python-version 3.10 --generate-hashes --no-header --no-annotate -o "$work/req.body"
cat "$work/req.head" "$work/req.body" > "$REQ"
echo "rewrote $REQ"
