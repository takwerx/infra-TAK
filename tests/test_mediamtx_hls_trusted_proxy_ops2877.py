# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""An old mediamtx.yml with no `hlsTrustedProxies` lets an outside viewer read without signing in (ops #2877).

Caddy sends `/hls-proxy/*` to MediaMTX's HLS server on 127.0.0.1:8888, so every outside viewer reaches MediaMTX
as 127.0.0.1, and the stock user `any` (ips 127.0.0.1, ::1) may read there with no password. With
`hlsTrustedProxies: ['127.0.0.1']` MediaMTX takes the viewer's address from Caddy's X-Forwarded-For instead.
The templates write the key since Feb 2026; no update step added it to an older file. The converge adds it
when it is absent, leaves any key that is there alone, and never writes it for a binary that lacks the key.

Proof tests: test_old_file_gets_the_key and test_old_file_is_healed_at_console_start fail on the base (no
such function) and pass with the fix. Box proof (Ubuntu 22.04, Caddy + MediaMTX 1.22.1, Dec 28, 2026):
no key = outside request 200; key = 401.
"""

import ast
import os
import pathlib
import re
import types

import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TVR = (REPO / 'modules' / 'tvr.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

OLD = """logLevel: info
authMethod: internal
authInternalUsers:
- user: any
  ips: ['127.0.0.1', '::1']
  permissions:
  - action: read
  - action: publish
  - action: api
- user: hlsviewer
  pass: abcd1234
  ips: []
  permissions:
  - action: read
api: yes
apiAddress: 127.0.0.1:9898
hls: yes
hlsAddress: 127.0.0.1:8888
paths:
  all_others:
"""
KEY = "hlsTrustedProxies: ['127.0.0.1']"
_NAMES = ('_MTX_HLS_TRUSTED_KEY', '_MTX_HLS_TRUSTED_LINE', '_mediamtx_hls_trusted_proxy_patch',
          '_mediamtx_binary_knows_key', '_startup_converge_mediamtx_hls_trusted_proxy')


def _load(**extra):
    src = ''
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name in _NAMES:
            src += ast.get_source_segment(APP, n) + '\n\n'
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', '') in _NAMES for t in n.targets):
            src += ast.get_source_segment(APP, n) + '\n\n'
    ns = {'os': os, 're': re, '_sudo_wrap': lambda c: c}
    ns.update(extra)
    exec(compile(src, 'app.py', 'exec'), ns)
    return ns


def _patch(text):
    return _load()['_mediamtx_hls_trusted_proxy_patch'](text)


# ── the text patch ────────────────────────────────────────────────────────────

def test_old_file_gets_the_key():
    """PROOF: a file with no key gets exactly one, as a top-level list with Caddy's address."""
    out = _patch(OLD)
    assert out.count(KEY) == 1
    doc = yaml.safe_load(out)
    assert doc['hlsTrustedProxies'] == ['127.0.0.1']
    old = yaml.safe_load(OLD)
    assert {k: v for k, v in doc.items() if k != 'hlsTrustedProxies'} == old   # nothing else changed
    assert out.startswith(OLD.rstrip('\n'))                                  # added at the end only


def test_a_key_that_is_there_is_left_alone():
    for line in (KEY, 'hlsTrustedProxies: []', "hlsTrustedProxies: ['10.0.0.5']", 'hlsTrustedProxies:\n- 127.0.0.1',
                 'hlsTrustedProxies:   ["1.2.3.4"]', 'hlsTrustedProxies : []'):
        text = OLD.replace('hls: yes\n', 'hls: yes\n' + line + '\n')
        assert _patch(text) == text, line


def test_a_commented_out_key_is_not_a_key():
    text = OLD + "# hlsTrustedProxies: ['127.0.0.1']\n"
    out = _patch(text)
    assert out != text and yaml.safe_load(out)['hlsTrustedProxies'] == ['127.0.0.1']
    # an indented text (a value inside another block) is not the top-level key either
    nested = OLD + "  hlsTrustedProxies: ['10.0.0.1']\n"
    assert _patch(nested) != nested


def test_patch_is_idempotent_and_handles_odd_endings():
    once = _patch(OLD)
    assert _patch(once) == once
    assert once.count(KEY) == 1
    for text in (OLD.rstrip('\n'), OLD + '\n\n\n', 'hls: yes', ''):
        out = _patch(text)
        assert yaml.safe_load(out)['hlsTrustedProxies'] == ['127.0.0.1']
        assert _patch(out) == out


def test_the_comment_text_does_not_count_as_the_key():
    """The words in our own comment must not fool the check: the key test is for a line that starts with it."""
    out = _patch(OLD)
    assert re.search(r'(?m)^hlsTrustedProxies[ \t]*:', out)
    assert re.search(r'(?m)^hlsTrustedProxies[ \t]*:', _patch('# hlsTrustedProxies is not set\n')) 


# ── the binary check ──────────────────────────────────────────────────────────

def test_binary_check_finds_the_key_name_across_block_edges(tmp_path):
    know = _load()['_mediamtx_binary_knows_key']
    key = 'hlsTrustedProxies'
    for pad in (0, 5, (1 << 20) - 3, (1 << 20) - 1, 1 << 20, (1 << 20) + 7, 3 * (1 << 20) - 9):
        p = tmp_path / 'bin'
        p.write_bytes(b'\x00' * pad + key.encode() + b'\x00' * 11)
        assert know(str(p), key), pad
    p.write_bytes(b'\x00' * (2 << 20) + b'hlsTrustedProxie' + b'\x00' * 100)
    assert not know(str(p), key)
    assert not know(str(tmp_path / 'missing'), key)


# ── the converge ──────────────────────────────────────────────────────────────

def _ns(tmp_path, text=OLD, active='active\n', knows=True, exists=True, read_fails=False):
    cfg = tmp_path / 'mediamtx.yml'
    cfg.write_text(text)
    state = {'writes': [], 'calls': []}

    def run(cmd, **kw):
        state['calls'].append(cmd)
        return types.SimpleNamespace(returncode=0, stdout=active if 'is-active' in cmd else '', stderr='')

    def write_priv(path, content, **kw):
        state['writes'].append(path)
        cfg.write_text(content)

    def read(path):
        if read_fails:
            raise PermissionError(path)
        return cfg.read_text()
    real_exists = os.path.exists
    fake_os = types.SimpleNamespace(path=types.SimpleNamespace(
        exists=lambda p: exists if p in ('/usr/local/bin/mediamtx', '/usr/local/etc/mediamtx.yml') else real_exists(p)))
    ns = _load(os=fake_os, subprocess=types.SimpleNamespace(run=run), _write_priv=write_priv,
               _read_own_or_priv=read)
    ns['_mediamtx_binary_knows_key'] = lambda path, key: knows
    return ns['_startup_converge_mediamtx_hls_trusted_proxy'], cfg, state


def _restarts(state):
    return [c for c in state['calls'] if 'restart' in c]


def test_converge_writes_the_key_and_restarts_once(tmp_path, capsys):
    run, cfg, state = _ns(tmp_path)
    run()
    assert yaml.safe_load(cfg.read_text())['hlsTrustedProxies'] == ['127.0.0.1']
    assert state['writes'] == ['/usr/local/etc/mediamtx.yml'] and len(_restarts(state)) == 1
    assert 'hlsTrustedProxies' in capsys.readouterr().out
    run()                                                    # the second console start: nothing to do
    assert len(state['writes']) == 1 and len(_restarts(state)) == 1


def test_converge_does_nothing_when_the_key_is_there(tmp_path):
    for line in (KEY, 'hlsTrustedProxies: []'):
        text = OLD + line + '\n'
        run, cfg, state = _ns(tmp_path, text=text)
        run()
        assert cfg.read_text() == text and not state['writes'] and not _restarts(state)


def test_converge_does_not_restart_a_mediamtx_the_operator_stopped(tmp_path):
    run, cfg, state = _ns(tmp_path, active='inactive\n')
    run()
    assert KEY in cfg.read_text() and state['writes'] and not _restarts(state)


def test_converge_skips_a_binary_that_does_not_know_the_key(tmp_path, capsys):
    run, cfg, state = _ns(tmp_path, knows=False)
    run()
    assert cfg.read_text() == OLD and not state['writes'] and not _restarts(state)
    assert 'too old' in capsys.readouterr().out


def test_converge_skips_when_mediamtx_or_its_file_is_not_here(tmp_path):
    run, cfg, state = _ns(tmp_path, exists=False)
    run()
    assert cfg.read_text() == OLD and not state['writes'] and not state['calls']


def test_converge_never_raises(tmp_path, capsys):
    run, cfg, state = _ns(tmp_path, read_fails=True)
    run()                                                    # PermissionError: quiet, nothing written
    assert not state['writes']
    run2, cfg2, state2 = _ns(tmp_path)
    run2.__globals__['_write_priv'] = lambda *a, **k: (_ for _ in ()).throw(RuntimeError('broker down'))
    run2()
    assert 'non-fatal' in capsys.readouterr().out


# ── it runs at console start, and the templates still write the key ───────────

def test_old_file_is_healed_at_console_start():
    """PROOF: the console start calls the converge, after the MoQ one and before the SSL one."""
    call = '_startup_converge_mediamtx_hls_trusted_proxy()'
    body = APP[APP.index('def _startup_migrations'):]
    i = body.index(call)
    assert body.index('_startup_converge_mediamtx_moq()') < i < body.index('_startup_converge_mediamtx_ssl()')
    assert 'except Exception' in body[i:i + 400]             # a failure never stops the other migrations


def test_the_templates_that_write_a_new_file_still_have_the_key():
    assert APP.count(KEY + '\n') >= 2
    assert KEY in TVR
