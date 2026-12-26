"""ops #2722: the firewall status never sends the text of an exception to the browser.

CodeQL (py/stack-trace-exposure) flagged `return jsonify(st)` in `firewall_status_api` (alert 751):
`_firewall_status_local` and `_firewalld_status_local` put `str(e)[:160]` into `st['error']`.
Fix: both answer a read failure with one fixed message (`_FW_STATUS_READ_ERROR`) and print the
real reason to the console log. The tests exec the real functions from app.py with `subprocess`
stubbed to fail.
"""
import ast
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
_SRC = (REPO / 'app.py').read_text()
_TREE = ast.parse(_SRC)

SECRET = "[Errno 13] Permission denied: '/home/takwerx/.config/secret-path'"


def _node(name):
    return next(n for n in _TREE.body
                if (isinstance(n, ast.FunctionDef) and n.name == name)
                or (isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets)))


class _Boom:
    @staticmethod
    def run(*a, **k):
        raise PermissionError(SECRET)


def _ns(backend):
    mod = ast.Module(body=[_node('_FW_STATUS_READ_ERROR'), _node('_firewalld_status_local'),
                           _node('_firewall_status_local')], type_ignores=[])
    ns = {'subprocess': _Boom, '_sudo_wrap': lambda c: c, '_fw_backend': lambda: backend}
    exec(compile(mod, 'app.py', 'exec'), ns)
    return ns


@pytest.mark.parametrize('backend', ['ufw', 'firewalld'])
def test_read_failure_gets_the_fixed_message(backend, capsys):
    ns = _ns(backend)
    st = ns['_firewall_status_local']()
    assert st['supported'] is False
    assert st['error'] == ns['_FW_STATUS_READ_ERROR']
    assert 'Errno' not in st['error'] and 'secret-path' not in st['error']
    # the real reason is in the console log, so the operator can still find it
    assert SECRET in capsys.readouterr().out


def test_no_error_text_comes_from_an_exception():
    for name in ('_firewall_status_local', '_firewalld_status_local'):
        src = ast.get_source_segment(_SRC, _node(name))
        assert "'error': str(e)" not in src, name
