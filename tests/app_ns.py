# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""One loader for tests that run pieces of app.py (ops #2816).

The trap (in lessons.md at least 8 times: ops #296, #894, #1074, #1530, #2074, #2178, #2797, ...):
infra-TAK tests cannot import app.py, so about 570 test files cut one function out of it and run it in
a small namespace they build by hand, with a list of the names that function uses. A new helper call in
that function passes the tests of the changed files, then older tests fail in CI with NameError, and the
code under test often catches it and returns an empty value, so the failure shows up far from the cause.

This module ends the trap:

* Every module-level name of app.py (function, class, constant, import) is found by name, from app.py
  itself, the first time a cut-out function looks it up. A new helper needs no stub in any test.
* A name the test put in its own namespace always wins (a stub stays a stub).
* conftest.py installs the same fallback in every namespace that an older test fills with a slice of
  app.py (see `is_app_slice`), so the 570 existing files need no edit.
* A new test calls `ns = app_ns.load('_my_func', os=os, _run=fake_run)` and gets the same.
  `tests/test_app_ns_ops2816.py` fails a new test file that cuts app.py with its own name list.

What the fallback loads, and what it refuses (it never runs Flask or the console):
* `def` / `class`: loaded, with the decorators dropped except plain Python ones (lru_cache, staticmethod,
  property, contextmanager, wraps). `@app.route` and `@login_required` are never run.
* A constant (`NAME = ...`): loaded only when its value is built from literals, other names and a short
  list of side-effect-free calls (`re.compile`, `os.path.join`, `frozenset`, `'..'.join(..)`, ...). A
  constant built by any other call (`Flask(...)`, `load_settings()`, `subprocess.run(...)`) is refused with
  a NameError that says so: stub it in the test.
* `import` / `from ... import`: loaded (a failed import is refused the same way).
A name that app.py does not define is a plain NameError, as before.
"""
import ast
import builtins
import copy
import os
import pathlib
import re

_ROOT = pathlib.Path(__file__).resolve().parent.parent
APP_PATH = _ROOT / 'app.py'

_real_exec = builtins.exec

# Decorators that are plain Python and change nothing outside the function. Any other decorator
# (@app.route, @login_required, @_cached_by_name ...) is dropped when the function is loaded.
_KEEP_DECORATORS = {'lru_cache', 'cache', 'staticmethod', 'classmethod', 'property', 'contextmanager',
                    'wraps', 'dataclass', 'functools', 'dataclasses', 'contextlib', 'abstractmethod'}

# Calls a constant may use at load time. Everything here has no effect outside the value it returns.
_SAFE_CALLS = {
    're.compile', 're.escape', 'frozenset', 'set', 'dict', 'list', 'tuple', 'sorted', 'len', 'str', 'int',
    'float', 'bool', 'bytes', 'range', 'min', 'max', 'sum', 'any', 'all', 'zip', 'enumerate', 'map', 'filter',
    'reversed', 'repr', 'abs', 'round', 'isinstance', 'getattr', 'hasattr',
    'os.path.join', 'os.path.dirname', 'os.path.basename', 'os.path.abspath', 'os.path.normpath',
    'os.path.expanduser', 'os.path.splitext', 'os.environ.get', 'os.getenv',
    'threading.Lock', 'threading.RLock', 'threading.Event', 'threading.local',
    'collections.OrderedDict', 'collections.defaultdict', 'collections.deque', 'collections.namedtuple',
    'collections.Counter', 'OrderedDict', 'defaultdict', 'deque', 'namedtuple', 'Counter',
    'Lock', 'RLock', 'Event', 'pathlib.Path', 'Path', 'textwrap.dedent', 'dedent', 'shlex.quote',
    'json.dumps', 'json.loads', 'string.Template', 'Template', 'enum.Enum', 'types.MappingProxyType',
    'MappingProxyType', 'ipaddress.ip_network', 'ipaddress.ip_address', 'ipaddress.IPv4Network',
}
_SAFE_METHODS = {'join', 'format', 'strip', 'lstrip', 'rstrip', 'split', 'rsplit', 'splitlines', 'replace',
                 'lower', 'upper', 'title', 'encode', 'decode', 'items', 'keys', 'values', 'get',
                 'startswith', 'endswith', 'copy', 'format_map', 'partition', 'rpartition', 'zfill',
                 'ljust', 'rjust', 'center', 'union', 'intersection', 'difference', 'count', 'index',
                 'find', 'expandtabs', 'removeprefix', 'removesuffix'}

_TOP_LINE = re.compile(
    r'^(?:(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(|class[ \t]+(\w+)|([A-Za-z_]\w*)[ \t]*(?::[^=\n]+)?=(?!=))[^\n]*',
    re.M)
_SPLIT = re.compile(r'\r\n|\r|\n')


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return '.'.join(reversed(parts))
    return None


def _unsafe_in_value(node):
    """Why a constant's value cannot be built here, or '' when it can."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Lambda):
            continue    # the body runs later; building the lambda is safe
        if isinstance(sub, (ast.Await, ast.Yield, ast.YieldFrom, ast.NamedExpr)):
            return 'it uses ' + type(sub).__name__
        if isinstance(sub, ast.Call):
            dotted = _dotted(sub.func)
            if dotted in _SAFE_CALLS:
                continue
            if isinstance(sub.func, ast.Attribute) and sub.func.attr in _SAFE_METHODS:
                continue
            return 'it calls ' + (dotted or ast.dump(sub.func)[:40])
    return ''


def _target_names(target):
    if isinstance(target, ast.Name):
        yield target.id
    elif isinstance(target, (ast.Tuple, ast.List)):
        for el in target.elts:
            yield from _target_names(el)


class AppIndex:
    """Where each module-level name of an app.py source is defined. Built once, from the source text."""

    def __init__(self, text, filename='app.py'):
        self.filename = filename
        self.defs = {}          # name -> [statement, ...] (more than one for try/except alternatives)
        self.first_line = {}    # name -> text of the line that starts its last definition
        self.lineno = {}
        self._code = {}
        tree = ast.parse(text)
        lines = _SPLIT.split(text)
        self._scan(tree.body, lines, nested=False)
        self.names = frozenset(self.defs)

    def _add(self, name, stmt, lines, nested):
        if nested:
            self.defs.setdefault(name, []).append(stmt)
        else:
            self.defs[name] = [stmt]
            self.first_line[name] = lines[stmt.lineno - 1].strip()
            self.lineno[name] = stmt.lineno

    def _scan(self, body, lines, nested):
        for st in body:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self._add(st.name, st, lines, nested)
            elif isinstance(st, ast.Assign):
                for t in st.targets:
                    for nm in _target_names(t):
                        self._add(nm, st, lines, nested)
            elif isinstance(st, ast.AnnAssign) and st.value is not None and isinstance(st.target, ast.Name):
                self._add(st.target.id, st, lines, nested)
            elif isinstance(st, (ast.Import, ast.ImportFrom)):
                for al in st.names:
                    nm = al.asname or al.name.split('.')[0]
                    if nm != '*':
                        self._add(nm, st, lines, nested)
            elif isinstance(st, ast.Try):
                self._scan(st.body, lines, True)
                for h in st.handlers:
                    self._scan(h.body, lines, True)

    def code_for(self, name, stmt):
        key = (name, id(stmt))
        code = self._code.get(key)
        if code is None:
            node = stmt
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                keep = []
                for d in stmt.decorator_list:
                    root = d
                    while isinstance(root, (ast.Call, ast.Attribute)):
                        root = root.func if isinstance(root, ast.Call) else root.value
                    if isinstance(root, ast.Name) and root.id in _KEEP_DECORATORS:
                        keep.append(d)
                if len(keep) != len(stmt.decorator_list):
                    node = copy.copy(stmt)
                    node.decorator_list = keep
            code = compile(ast.Module(body=[node], type_ignores=[]), f'{self.filename}:{name}', 'exec')
            self._code[key] = code
        return code

    def resolve(self, name, ns, busy):
        """Define `name` in `ns` from the app source. Returns (found, why_not)."""
        why = 'it is not defined at module level'
        if name not in self.defs:
            return False, None
        if name in busy:
            return False, 'it needs itself while it loads'
        busy.add(name)
        try:
            for stmt in self.defs[name]:
                if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                    bad = _unsafe_in_value(stmt.value)
                    if bad:
                        why = f'its value is built at import time and {bad}; stub it in the test'
                        continue
                try:
                    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        _real_exec(self.code_for(name, stmt), ns)   # defines `name` only; its globals are `ns`
                    else:
                        # `import os, subprocess, copy` or `A, B = ...` defines more than `name`. Run it in a
                        # scratch dict and keep only `name`, so a stub the test set for another name stays.
                        scratch = {'__builtins__': _LazyBuiltins(ns, self)}
                        scratch['__builtins__']._busy = busy
                        _real_exec(self.code_for(name, stmt), scratch)
                        if name in scratch:
                            ns[name] = scratch[name]
                except Exception as exc:    # a failed import or a constant that needs another refused name
                    why = f'loading it raised {type(exc).__name__}: {exc}'
                    continue
                if name in ns:
                    return True, None
            return False, why
        finally:
            busy.discard(name)

    def is_slice(self, source):
        """True when `source` (text or a code object) holds code cut out of this app.py."""
        if isinstance(source, str):
            if len(source) > 1_500_000:
                return False
            for m in _TOP_LINE.finditer(source):
                name = m.group(1) or m.group(2) or m.group(3)
                if name in self.first_line and self.first_line[name] == m.group(0).strip():
                    return True
            return False
        co_filename = getattr(source, 'co_filename', None)
        if co_filename is None:
            return False
        if 'app.py' in co_filename:
            return True
        if os.path.isabs(co_filename):
            return False    # a real file (a test module, pytest's own import): never ours
        return any(getattr(c, 'co_name', None) in self.names for c in source.co_consts
                   if hasattr(c, 'co_name'))


class _LazyBuiltins(dict):
    """The `__builtins__` of a namespace that runs app.py code. Python looks a global name up in the
    namespace first, then here. A name found in neither is defined from app.py, into the namespace."""

    # CPython reads these keys straight from the dict (import and class statements), so they are kept here.
    # Every other builtin name goes through __missing__, to the live builtins: a test that patches `open` or
    # `print` in builtins after this namespace exists must still be seen.
    _KEEP = ('__import__', '__build_class__', '__name__', '__doc__', '__package__', '__loader__', '__spec__')

    def __init__(self, ns, index):
        super().__init__({k: builtins.__dict__[k] for k in self._KEEP if k in builtins.__dict__})
        self._ns = ns
        self._index = index
        self._busy = set()

    def __missing__(self, name):
        ns = self._ns
        if name in ns:      # a scratch dict (see AppIndex.resolve) asks for what the test namespace holds
            return ns[name]
        live = builtins.__dict__
        if name in live:
            return live[name]
        index = self._index() if callable(self._index) else self._index
        if index is not None:
            found, why = index.resolve(name, ns, self._busy)
            if found:
                _note(name)
                return ns[name]
            if why:
                raise NameError(f"name '{name}' is not defined: app.py line {index.lineno.get(name, '?')} "
                                f"defines it, but {why} (tests/app_ns.py, ops #2816)")
        raise KeyError(name)


_default = None


def default_index():
    """The index of the real app.py (None if it cannot be read, so a test outside the repo is not hurt)."""
    global _default
    if _default is None:
        try:
            _default = AppIndex(APP_PATH.read_text(encoding='utf-8'))
        except (OSError, SyntaxError):
            _default = False
    return _default or None


def _note(name):
    path = os.environ.get('APP_NS_LOG')
    if path:
        try:
            with open(path, 'a', encoding='utf-8') as fh:
                fh.write(f"{os.environ.get('PYTEST_CURRENT_TEST', '?').split(' ')[0]}\t{name}\n")
        except OSError:
            pass


def install(ns, index=None):
    """Give `ns` the app.py fallback (unless it already has its own `__builtins__`). Returns `ns`."""
    if type(ns) is dict and '__builtins__' not in ns:
        ns['__builtins__'] = _LazyBuiltins(ns, index if index is not None else default_index)
    return ns


def load(*names, ns=None, index=None, **stubs):
    """A namespace for running pieces of app.py. `names` are loaded from app.py now (functions, classes,
    constants); any other app.py name a loaded function uses is found when it is first used.
    Keyword arguments are stubs and always win: `load('_f', os=os, _run=fake_run)`."""
    ns = {} if ns is None else ns
    ns.update(stubs)
    install(ns, index)
    for name in names:
        if name not in ns:
            ns[name] = ns['__builtins__'][name]
    return ns


def exec_hook(source, globals=None, locals=None, /, **kwargs):
    """Replaces builtins.exec (conftest.py): code cut out of app.py and run in a bare dict gets the fallback."""
    if globals is None:
        import sys
        frame = sys._getframe(1)
        globals, locals = frame.f_globals, frame.f_locals
    if type(globals) is dict and '__builtins__' not in globals:
        index = default_index()
        if index is not None and index.is_slice(source):
            install(globals)
    if locals is None:
        return _real_exec(source, globals, **kwargs)
    return _real_exec(source, globals, locals, **kwargs)
