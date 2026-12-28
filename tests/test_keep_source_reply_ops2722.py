"""ops #2722: the keep-source route never sends the text of an exception to the browser.

CodeQL (py/stack-trace-exposure) found `return jsonify({... 'error': why})` in
`connectivity_anchor_keep_source_api` (added with ops #2280, box 2..N relay-login upload). `why`
can carry `str(e)` from `_conn_write_anchor_key` / `_conn_make_box_key` and the first 200
characters of the relay's SSH output.

Fix: the route answers from a fixed list of messages. Any other reason gets one plain message,
and the real reason goes to the console log. The reply text is the only thing that changes.
The tests exec the real route and reply function from app.py with the helpers stubbed.
"""
import ast
import pathlib
import re

import pytest
from flask import Flask

REPO = pathlib.Path(__file__).resolve().parent.parent
_SRC = (REPO / 'app.py').read_text()
_TREE = ast.parse(_SRC)

# What the helpers return whole, with the text each one builds from an exception or relay output.
EXCEPTION_REASONS = (
    'Could not store key: [Errno 13] Permission denied: \'/home/takwerx/.config/infratak_anchor\'',
    'Key validation failed: [Errno 2] No such file or directory: \'ssh-keygen\'',
    'Could not make the box key: Traceback (most recent call last): File "app.py", line 1',
    'Could not reach the relay: ssh: connect to host 203.0.113.5 port 22: Connection timed out',
    'The relay would not take the box key: Traceback (most recent call last): ValueError: boom',
)


# The messages the helpers return whole. The test keeps its own copy, so a changed or dropped
# message in app.py shows up here as a failure.
KNOWN_REPLIES = (
    'SSH username has invalid characters.',
    'A provisioning run is already in progress.',
    'No SSH key provided.',
    'That does not look like an SSH private key (expected a "-----BEGIN \u2026 PRIVATE KEY-----" block, e.g. the Oracle .key file).',
    'The key is passphrase-protected \u2014 re-export it without a passphrase and upload that.',
    'Invalid or unsupported private key format.',
    'The relay needs updating first (Update Relay on the first box).',
)


def _node(name):
    return next(n for n in _TREE.body
                if (isinstance(n, ast.FunctionDef) and n.name == name)
                or (isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets)))


def _fixed_replies():
    return ast.literal_eval(_node('_CONN_BOX_KEY_LOGIN_REPLIES').value)


def _reply_fn():
    ns = {}
    exec('\n'.join(ast.get_source_segment(_SRC, _node(n)) for n in (
        '_CONN_BOX_KEY_LOGIN_REPLIES', '_CONN_BOX_KEY_LOGIN_PLAIN_REPLY', '_conn_box_key_login_reply')), ns)
    return ns


def _route(**stubs):
    """The real route function with its decorators dropped and the helpers stubbed."""
    fn = _node('connectivity_anchor_keep_source_api')
    fn.decorator_list = []
    ns = {'request': None}
    if any(isinstance(n, ast.FunctionDef) and n.name == '_conn_box_key_login_reply' for n in _TREE.body):
        ns.update(_reply_fn())
    ns.update(stubs)
    mod = ast.Module(body=[fn], type_ignores=[])
    exec(compile(ast.fix_missing_locations(mod), 'app.py', 'exec'), ns)
    return ns['connectivity_anchor_keep_source_api']


def _post(fn, body, install, enable=lambda: ('on', ''), anchor=None):
    from flask import jsonify, request
    flask_app = Flask(__name__)
    fn.__globals__.update(request=request, jsonify=jsonify,
                          load_settings=lambda: {'connectivity_anchor': anchor or {'slot': 2}},
                          _conn_install_box_key_with_login=install,
                          _conn_keep_source_enable=enable)
    with flask_app.test_request_context('/api/connectivity/anchor/keep-source', method='POST', json=body):
        resp, code = fn()
        return resp.get_json(), code


BODY = {'ssh_private_key': 'KEY', 'ssh_user': 'ubuntu'}


# ── the fixed list matches what the helpers return ─────────────────────────────

def test_the_fixed_list_is_the_list_of_known_messages():
    assert _fixed_replies() == KNOWN_REPLIES


def test_every_fixed_reply_is_a_message_the_helpers_return_whole():
    for text in KNOWN_REPLIES:
        # once in the list, at least once in the function that returns it
        assert _SRC.count(text) >= 2, text


def test_the_fixed_list_is_plain_strings_with_no_format_marks():
    for text in KNOWN_REPLIES:
        assert isinstance(text, str) and '%s' not in text and '{' not in text


# ── the reply function ─────────────────────────────────────────────────────────

@pytest.mark.parametrize('text', KNOWN_REPLIES)
def test_a_known_message_goes_through_word_for_word(text):
    assert _reply_fn()['_conn_box_key_login_reply'](text) == text


@pytest.mark.parametrize('why', EXCEPTION_REASONS + ('', None, 'anything else'))
def test_any_other_reason_gets_the_plain_message_and_none_of_its_text(why):
    ns = _reply_fn()
    out = ns['_conn_box_key_login_reply'](why)
    assert out == ns['_CONN_BOX_KEY_LOGIN_PLAIN_REPLY']
    for word in ('Errno', 'Traceback', 'ssh-keygen', 'Connection timed out', '203.0.113.5', '/home/'):
        assert word not in out


def test_a_known_message_with_more_text_added_is_not_a_known_message():
    ns = _reply_fn()
    why = KNOWN_REPLIES[0] + ' [Errno 13] extra'
    assert ns['_conn_box_key_login_reply'](why) == ns['_CONN_BOX_KEY_LOGIN_PLAIN_REPLY']


# ── the route ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('why', EXCEPTION_REASONS)
def test_the_route_does_not_send_exception_text_and_logs_it(why, capsys):
    body, code = _post(_route(), BODY, install=lambda a, u, k: (False, why))
    assert code == 400
    assert body['success'] is False and body['state'] == 'off'
    assert body['error'] == _reply_fn()['_CONN_BOX_KEY_LOGIN_PLAIN_REPLY'], body
    assert why not in repr(body)
    assert why in capsys.readouterr().out          # the real reason is in the console log


def test_the_route_still_sends_a_known_message_unchanged(capsys):
    known = 'The relay needs updating first (Update Relay on the first box).'
    body, code = _post(_route(), BODY, install=lambda a, u, k: (False, known))
    assert (code, body) == (400, {'success': False, 'state': 'off', 'error': known})


def test_the_route_after_a_good_upload_switches_as_before():
    calls = []
    body, code = _post(_route(), BODY, install=lambda a, u, k: (calls.append((u, k)) or (True, '')),
                       enable=lambda: ('on', ''))
    assert (code, body) == (200, {'success': True, 'state': 'on', 'message': 'Done.'})
    assert calls == [('ubuntu', 'KEY')]


def test_the_route_without_a_login_upload_does_not_call_the_installer():
    def install(*a):
        raise AssertionError('installer must not run')
    body, code = _post(_route(), {}, install=install, enable=lambda: ('off', 'Could not switch the relay: x'))
    assert code == 400 and body['state'] == 'off'


def test_the_route_source_never_returns_the_raw_reason():
    src = ast.get_source_segment(_SRC, _node('connectivity_anchor_keep_source_api'))
    assert not re.search(r"'error':\s*why\b", src)
    assert '_conn_box_key_login_reply(why)' in src
