#!/bin/bash
# Regenerate static/fonts/material-symbols-outlined.woff2 — the SUBSET icon font.
#
# The console ships fonts locally so it renders correctly with no route to the
# internet (Setup AP, air-gapped). Material Symbols is a LIGATURE font: any icon
# name NOT in the subset paints as its raw text — "shopping_cart" in the sidebar
# instead of a cart (2026-08-09, caused by subsetting from templates/ alone while
# the sidebar nav is emitted from app.py).
#
# The list of icons in the font is ONE file: static/fonts/material-symbols-outlined.icons.txt
# (one name per line). A test (tests/test_icon_font_ops2286.py) fails when any page, module
# or script uses an icon name that is not in that file (ops #2286: the Simulator Start
# button showed the word PLAY_ARROW). So when you add an icon name ANYWHERE (app.py,
# templates/, modules/, static/), do both:
#   1. add the name to the .icons.txt file,
#   2. run ./scripts/regen-icon-font.sh and commit the new woff2.
# The scan below only CHECKS the file; it never adds names by itself.
set -euo pipefail
cd "$(dirname "$0")/.."
UA='Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36'
LIST=static/fonts/material-symbols-outlined.icons.txt

ICONS=$(grep -vE '^[[:space:]]*(#|$)' "$LIST" | tr -d ' \t' | grep -E '^[a-z0-9_]+$' | sort -u)

# Names the markup uses (a scan that misses JavaScript-set names, which is why the list is explicit).
USED=$(grep -rhoE 'material-symbols-outlined[^>]*>[^<]{1,40}' app.py templates/ modules/ static/ 2>/dev/null \
    | sed 's/.*>//' | tr -d ' \t' | grep -E '^[a-z0-9_]+$' | sort -u)
NOT_LISTED=$(comm -13 <(printf '%s\n' "$ICONS") <(printf '%s\n' "$USED"))
if [ -n "$NOT_LISTED" ]; then
  echo "ERROR: used in the console but not in $LIST:"; printf '%s\n' "$NOT_LISTED" | sed 's/^/  /'
  echo "Add them to that file, then run this script again."; exit 1
fi
COUNT=$(printf '%s\n' "$ICONS" | wc -l | tr -d ' ')
echo "Found $COUNT distinct icons:"; printf '%s\n' "$ICONS" | tr '\n' ' '; echo
CSV=$(printf '%s\n' "$ICONS" | tr '\n' ',' | sed 's/,$//')

CSS=$(curl -fsS -A "$UA" \
  "https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:opsz,wght,FILL,GRAD@24,400,0,0&icon_names=$CSV")
URL=$(printf '%s' "$CSS" | grep -o 'https://fonts.gstatic.com/[^)]*' || true)
[ -n "$URL" ] || { echo "ERROR: no font URL returned — an icon name is probably invalid"; exit 1; }

curl -fsS -A "$UA" "$URL" -o static/fonts/material-symbols-outlined.woff2
echo "Wrote static/fonts/material-symbols-outlined.woff2 ($(wc -c < static/fonts/material-symbols-outlined.woff2) bytes)"
