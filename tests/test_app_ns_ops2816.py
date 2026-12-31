# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #2816 — the shared app.py test loader (tests/app_ns.py) and the check that keeps new tests on it.

Proof test: `test_new_helper_call_in_cut_function_*`. A function cut out of app.py gets a new helper call.
Without the loader the old way (cut + hand-made namespace) fails with NameError, with it the same test passes.
"""
import pathlib
import re
import sys
import textwrap

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import app_ns  # noqa: E402

TESTS = pathlib.Path(__file__).resolve().parent
LEGACY = TESTS / 'app_ns_legacy.txt'

# A small stand-in for app.py. `_norm` is the cut function; `_helper_new` is the helper somebody adds later.
FAKE_APP = textwrap.dedent('''
    import os, re, subprocess, copy
    from flask import Flask
    app = Flask(__name__)
    LIMIT = 5
    _PAT = re.compile(r'^a+$')
    _TABLE = {'a': LIMIT, 'b': LIMIT * 2}
    _SETTINGS = _load_settings_from_disk()

    def _helper_new(x):
        return x * LIMIT

    def _helper_chain(x):
        return _helper_new(x) + 1

    def _norm(x):
        return _helper_chain(x) + 1

    def _copy_then_run(x):
        y = copy.copy(x)
        return subprocess.run(['echo', 'real'], capture_output=True)

    def _uses_pat(s):
        return bool(_PAT.match(s))

    def _uses_settings():
        return _SETTINGS['x']

    def _env_path(name):
        return os.path.join('/tmp', name)

    @app.route('/x')
    @login_required
    def route_x():
        return _norm(1)

    class _Box:
        def size(self):
            return LIMIT
''')

NORM_CUT = 'def _norm(x):\n    return _helper_chain(x) + 1\n'


@pytest.fixture
def fake_app(monkeypatch):
    monkeypatch.setattr(app_ns, '_default', app_ns.AppIndex(FAKE_APP))


def test_new_helper_call_in_cut_function_old_way_passes_with_loader(fake_app):
    """The old way: cut a function, run it in a bare namespace. `_helper_chain` and `_helper_new` are not in it."""
    ns = {}
    exec(compile(NORM_CUT, 'app.py:_norm', 'exec'), ns)
    assert ns['_norm'](2) == 12      # (2*5)+1+1: _helper_chain, _helper_new and LIMIT all came from app.py


def test_new_helper_call_in_cut_function_fails_without_loader(fake_app):
    """The same test without the loader: this is what CI printed before ops #2816."""
    ns = {'__builtins__': dict(__builtins__ if isinstance(__builtins__, dict) else vars(__builtins__))}
    exec(compile(NORM_CUT, 'app.py:_norm', 'exec'), ns)
    with pytest.raises(NameError, match='_helper_chain'):
        ns['_norm'](2)


def test_load_api_finds_helpers_and_constants(fake_app):
    ns = app_ns.load('_norm', '_uses_pat', '_Box')
    assert ns['_norm'](1) == 7
    assert ns['_uses_pat']('aaa') is True
    assert ns['_Box']().size() == 5


def test_test_stub_wins_over_app_helper(fake_app):
    ns = app_ns.load('_norm', _helper_chain=lambda x: 100)
    assert ns['_norm'](1) == 101      # the stub ran, not app.py's _helper_chain
    ns2 = app_ns.load('_env_path', os=type('O', (), {'path': type('P', (), {'join': staticmethod(lambda *a: 'STUB')})}))
    assert ns2['_env_path']('x') == 'STUB'


def test_a_multi_name_import_never_replaces_a_stub(fake_app):
    """`import os, re, subprocess, copy` in app.py defines four names. Loading `copy` must keep the test's
    `subprocess` stub (a bug in the first version ran a real `git checkout` in a rollback test)."""
    calls = []
    stub = type('S', (), {'run': staticmethod(lambda argv, **k: calls.append(argv) or 'stub')})
    ns = app_ns.load('_copy_then_run', subprocess=stub)
    assert ns['_copy_then_run']([1]) == 'stub' and calls == [['echo', 'real']]
    assert ns['subprocess'] is stub
    import copy as real_copy
    assert ns['copy'] is real_copy


def test_stub_wins_for_old_style_exec(fake_app):
    ns = {'_helper_new': lambda x: 1000}
    exec(compile('def _helper_chain(x):\n    return _helper_new(x) + 1\n', 'app.py:_helper_chain', 'exec'), ns)
    assert ns['_helper_chain'](3) == 1001


def test_name_app_does_not_define_is_a_plain_nameerror(fake_app):
    ns = app_ns.load()
    exec(compile('def _f():\n    return _no_such_helper_anywhere()\n', 'app.py:_norm', 'exec'), ns)
    with pytest.raises(NameError, match='_no_such_helper_anywhere'):
        ns['_f']()
    # and the failed lookup does not leave a name behind
    assert '_no_such_helper_anywhere' not in ns


def test_flask_decorators_never_run_and_import_time_calls_are_refused(fake_app):
    ns = app_ns.load('route_x')                  # @app.route and @login_required are dropped
    assert ns['route_x']() == 7
    assert 'app' not in ns                       # the Flask object was never built
    ns = app_ns.load('_uses_settings')
    with pytest.raises(NameError, match=r'_SETTINGS.*_load_settings_from_disk.*stub it in the test'):
        ns['_uses_settings']()
    ns = app_ns.load('_uses_settings', _SETTINGS={'x': 7})   # the stub fixes it
    assert ns['_uses_settings']() == 7


def test_late_builtins_and_existing_builtins_still_work(fake_app):
    import builtins
    ns = app_ns.load('_norm')
    assert ns['_norm'](0) == 2
    exec(compile('def _g():\n    return len([1, 2]) + _late_builtin_2816\n', 'app.py:_norm', 'exec'), ns)
    builtins._late_builtin_2816 = 40
    try:
        assert ns['_g']() == 42
    finally:
        del builtins._late_builtin_2816


def test_exec_of_a_normal_file_is_untouched(fake_app):
    """exec of code that is not from app.py (a file, a different snippet) gets no fallback."""
    ns = {}
    exec('def _h():\n    return _helper_new(1)\n', ns)
    assert '__builtins__' in ns and not isinstance(ns['__builtins__'], app_ns._LazyBuiltins)
    with pytest.raises(NameError):
        ns['_h']()


def test_real_app_py_loads_a_real_helper():
    """Smoke test on the real app.py: a real helper is found by name, a made-up one is not."""
    idx = app_ns.default_index()
    assert idx is not None and '_open_secret_w' in idx.names
    ns = app_ns.load('_open_secret_w')
    assert callable(ns['_open_secret_w'])
    with pytest.raises(NameError):
        eval('_never_defined_in_app_py_2816', ns)


# ---- the check: a new test must not cut app.py with its own name list ---------------------------------------

def uses_hand_made_cut(text):
    """True when a test file reads app.py, runs a piece of it with exec() and does not use app_ns."""
    return bool(re.search(r'\bexec\(', text)) and 'app.py' in text and 'app_ns' not in text


def legacy_names():
    return {ln.strip() for ln in LEGACY.read_text(encoding='utf-8').splitlines()
            if ln.strip() and not ln.startswith('#')}


def unlisted_hand_made_tests(files, legacy):
    return sorted(name for name, text in files.items() if uses_hand_made_cut(text) and name not in legacy)


def test_check_flags_a_new_test_with_a_hand_made_list():
    new = {'test_new_thing_ops9999.py': "src = open('app.py').read()\nexec(compile(src, 'app.py:f', 'exec'), ns)\n"}
    assert unlisted_hand_made_tests(new, set()) == ['test_new_thing_ops9999.py']
    assert unlisted_hand_made_tests(new, {'test_new_thing_ops9999.py'}) == []
    ok = {'test_new_thing_ops9999.py': "import app_ns\nns = app_ns.load('f')\nexec(code, ns)  # app.py\n"}
    assert unlisted_hand_made_tests(ok, set()) == []


def _tests_text():
    return {p.name: p.read_text(encoding='utf-8', errors='replace') for p in sorted(TESTS.glob('test_*.py'))}


def hand_made_cut_message(bad):
    """The text a failed check shows. The rebase note is for a PR that branched before this check existed:
    it passes its own checks, then fails once it is merged into dev-next (ops #2816)."""
    return (
        'These test files cut code out of app.py and run it with a hand-made name list. '
        'Each new helper call in app.py then breaks them with NameError (ops #2816). '
        "Use the shared loader instead: `import app_ns; ns = app_ns.load('_func', os=os)`. "
        'Do not add the file to tests/app_ns_legacy.txt. '
        'Is this file new in your PR, and did your branch start before tests/app_ns.py was on claude/dev-next? '
        'Then your own checks passed without this test. Rebase onto claude/dev-next, convert the file as above, '
        'and push again. Files: ' + ', '.join(bad))


def test_the_failure_message_tells_an_old_branch_to_rebase_and_convert():
    msg = hand_made_cut_message(['test_x_ops1.py'])
    assert 'Rebase onto claude/dev-next' in msg and 'convert the file' in msg
    assert 'app_ns.load(' in msg and 'Do not add the file to tests/app_ns_legacy.txt' in msg
    assert msg.endswith('test_x_ops1.py')


def test_no_new_test_cuts_app_py_with_its_own_name_list():
    bad = unlisted_hand_made_tests(_tests_text(), legacy_names())
    assert not bad, hand_made_cut_message(bad)


def test_legacy_list_only_holds_files_that_still_need_it():
    texts = _tests_text()
    stale = sorted(n for n in legacy_names() if n not in texts or not uses_hand_made_cut(texts[n]))
    assert not stale, (
        'These files are in tests/app_ns_legacy.txt but do not need to be (deleted, or now on app_ns). '
        'Remove their lines so the list only gets shorter: ' + ', '.join(stale))
