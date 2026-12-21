"""ops #2286: the Simulator Start button showed the word PLAY_ARROW instead of a play icon.

The console's icon font (static/fonts/material-symbols-outlined.woff2) is a small subset of Material Symbols.
It is a ligature font: an icon name that is not in the subset paints as plain text. The one list of names in
the font is static/fonts/material-symbols-outlined.icons.txt. These tests fail when a page, a module or a script
uses an icon name that is not in that list, and when the list and the font file disagree.
"""
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
LIST_FILE = REPO / 'static' / 'fonts' / 'material-symbols-outlined.icons.txt'
FONT_FILE = REPO / 'static' / 'fonts' / 'material-symbols-outlined.woff2'

# Everything that can paint an icon: the Python that builds HTML, the templates, the modules, the scripts.
SOURCES = (
    [REPO / 'app.py']
    + sorted((REPO / 'templates').glob('*.html'))
    + sorted((REPO / 'modules').glob('*.py'))
    + sorted((REPO / 'static').glob('*.js'))
)

# <span class="... material-symbols-outlined ...">name</span>
MARKUP_ICON = re.compile(r'material-symbols-outlined[^>]{0,200}>\s*([^<]{1,60}?)\s*<')
# JavaScript that swaps an icon: el.textContent = show ? 'visibility_off' : 'visibility'. Only lines that
# mention an icon element are read, so ordinary labels set the same way are not mistaken for icon names.
JS_ASSIGN = re.compile(r'(?:textContent|innerText)\s*=\s*([^;]{0,160})')
JS_LITERAL = re.compile(r"'([a-z][a-z0-9]*(?:_[a-z0-9]+)*)'")
ICON_LINE_HINT = re.compile(r'material-symbols-outlined|icon', re.I)
ICON_NAME = re.compile(r'[a-z][a-z0-9_]*')


def _listed():
    names = [n.strip() for n in LIST_FILE.read_text(encoding='utf-8').splitlines()]
    return {n for n in names if n and not n.startswith('#')}


def _markup_icons(text):
    return {m.group(1) for m in MARKUP_ICON.finditer(text)}


def _js_icons(text):
    found = set()
    for line in text.splitlines():
        if not ICON_LINE_HINT.search(line):
            continue
        for assign in JS_ASSIGN.finditer(line):
            found.update(JS_LITERAL.findall(assign.group(1)))
    return found


def _used_by_file():
    used = {}
    for path in SOURCES:
        text = path.read_text(encoding='utf-8', errors='replace')
        names = _markup_icons(text) | _js_icons(text)
        if names:
            used[path.relative_to(REPO).as_posix()] = names
    return used


def test_the_icon_list_is_sorted_and_plain():
    lines = [n.strip() for n in LIST_FILE.read_text(encoding='utf-8').splitlines() if n.strip()]
    assert lines == sorted(set(lines)), 'keep the list sorted, one name per line, no repeats'
    assert all(ICON_NAME.fullmatch(n) for n in lines)


def test_every_icon_name_the_console_uses_is_in_the_icon_font():
    listed = _listed()
    used = _used_by_file()
    assert used, 'the scan found no icons at all: the test is broken'
    missing = {f: sorted(n - listed) for f, n in used.items() if n - listed}
    assert not missing, (
        'icon names that are not in the icon font would paint as raw text. Add each name to '
        'static/fonts/material-symbols-outlined.icons.txt and run scripts/regen-icon-font.sh: %s' % missing
    )


def test_icon_names_are_never_built_at_run_time():
    """A name built from a variable cannot be checked here. Keep each name a plain word in the page."""
    dynamic = []
    for path in SOURCES:
        text = path.read_text(encoding='utf-8', errors='replace')
        for m in MARKUP_ICON.finditer(text):
            name = m.group(1)
            if not ICON_NAME.fullmatch(name):
                dynamic.append((path.name, text.count('\n', 0, m.start()) + 1, name))
    assert not dynamic, dynamic


def test_the_simulator_buttons_show_icons():
    """The reported case: Start (play_arrow) and Deploy (rocket_launch) on the TAK Simulator page."""
    page = (REPO / 'templates' / 'simulator.html').read_text(encoding='utf-8')
    names = _markup_icons(page)
    assert {'play_arrow', 'rocket_launch'} <= names
    assert names <= _listed()


def test_the_icon_list_matches_the_font_file():
    """Needs fontTools, which the console does not install: runs where it is present (the box and the worker)."""
    tt = pytest.importorskip('fontTools.ttLib')
    font = tt.TTFont(str(FONT_FILE))
    names = set()
    for lookup in font['GSUB'].table.LookupList.Lookup:
        for sub in lookup.SubTable:
            sub = getattr(sub, 'ExtSubTable', sub)
            for first, ligs in getattr(sub, 'ligatures', {}).items():
                for lig in ligs:
                    names.add(''.join([first] + list(lig.Component)).replace('underscore', '_'))
    assert names == _listed(), 'list only: %s, font only: %s' % (
        sorted(_listed() - names), sorted(names - _listed()))
