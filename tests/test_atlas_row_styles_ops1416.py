"""Every CSS class the ATLAS deployment row uses must have a stylesheet rule (ops #1416).

The row's warning line ("still in for now: ...") was given the class
`banner-bad`. No stylesheet defines it, so the warning showed as plain white
text instead of a coloured warning, and nothing failed. This test reads the row
builder in `templates/atlas.html`, collects the classes it puts on elements, and
checks each one is defined in the page's own CSS or in `base.html`.
"""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
ATLAS = (ROOT / 'templates' / 'atlas.html').read_text()
BASE = (ROOT / 'templates' / 'base.html').read_text()


def _row_source():
    """The body of `function instanceRow(i){ ... }` plus `rowButton`."""
    out = []
    for name in ('rowButton', 'instanceRow'):
        start = ATLAS.index('\nfunction %s(' % name)
        end = ATLAS.index('\n}\n', start)
        out.append(ATLAS[start:end])
    return '\n'.join(out)


def _css():
    m = re.search(r'\{% block page_css %\}<style>(.*?)</style>', ATLAS, re.S)
    assert m, 'atlas.html lost its page_css block'
    return m.group(1) + BASE


def _classes_used_by_the_row():
    src = _row_source()
    used = set()
    for m in re.finditer(r"className\s*=\s*'([^']+)'", src):
        used.update(m.group(1).split())
    # rowButton(label, 'btn-secondary', ...) builds className 'btn ' + kind
    for m in re.finditer(r"rowButton\([^;]*?,\s*'(btn-[a-z-]+)'", src, re.S):
        used.add(m.group(1))
    used.add('btn')
    return used


def test_the_row_builder_is_found_and_uses_the_warning_class():
    used = _classes_used_by_the_row()
    assert 'chan-warn' in used
    assert 'btn-secondary' in used and 'btn-primary' in used


def test_every_class_the_row_uses_has_a_stylesheet_rule():
    css = _css()
    missing = sorted(c for c in _classes_used_by_the_row()
                     if not re.search(r'\.' + re.escape(c) + r'(?![\w-])', css))
    assert not missing, 'row uses classes with no CSS rule: %s' % missing


def test_the_switch_warning_is_not_the_undefined_banner_class():
    block = ATLAS[ATLAS.index('if (i.authentik_admins_problem)'):]
    block = block[:block.index('row.appendChild(warn)')]
    assert "className = 'chan-warn'" in block
    assert 'banner-bad' not in block
