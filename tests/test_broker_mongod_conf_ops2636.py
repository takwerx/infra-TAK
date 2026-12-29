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
"""The broker takes /etc/mongod.conf for Federation Hub (ops #2636, Security answer option A, Dec 23, 2026).

Security's conditions, one test group each:
  2. exact path in PATH_ALLOW_EXACT and PATH_CLASS (data); a prefix or a missing class fails
  3. both conf texts the console sends bind 127.0.0.1 only
  4. the MongoDB password is never in the conf text, the write call, argv or a log line
  5. root:root 644, size cap, no link followed; /etc/mongod* and /etc/mongodb/ stay denied
(1, `systemctl cat mongod`, is read on the box and posted on the issue.)
"""

import ast
import base64
import importlib.util
import os
import pathlib
import re
import stat

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_ops2636', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _broker()
APP_SRC = (REPO / 'app.py').read_text()
TREE = ast.parse(APP_SRC)


def _const(name):
    for n in TREE.body:
        if isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets):
            return ast.literal_eval(n.value)
    raise AssertionError(name)


NOAUTH, AUTH = _const('_FEDHUB_MONGOD_NOAUTH_CONF'), _const('_FEDHUB_MONGOD_AUTH_CONF')


def verdict(path, text, mode='w'):
    content = text if isinstance(text, bytes) else text.encode()
    return B._evaluate({'op': 'write', 'path': path, 'mode': mode,
                        'content_b64': base64.b64encode(content).decode()})


# ---- 2. exact path and class ----------------------------------------------------------------------------------

def test_the_path_is_exact_and_has_a_data_class():
    assert '/etc/mongod.conf' in B.PATH_ALLOW_EXACT
    assert B.PATH_CLASS['/etc/mongod.conf'] == B.DEST_DATA
    assert '/etc/mongod.conf' not in B.PATH_CLASS_PENDING
    assert B.MONGOD_CONF_PATH == '/etc/mongod.conf'
    # no prefix entry that starts at or contains the file
    assert not [a for a in B.PATH_ALLOW if '/etc/mongod.conf'.startswith(a) or a.startswith('/etc/mongo')]
    assert not any(a.startswith('/etc/mongo') for a in B.PATH_ALLOW)


def test_every_allowed_path_still_has_a_class():
    entries = set(B.PATH_ALLOW) | set(B.PATH_ALLOW_EXACT)
    assert not sorted(e for e in entries if e not in B.PATH_CLASS)
    assert not set(B.PATH_CLASS) - entries


@pytest.mark.parametrize('text', [NOAUTH, AUTH], ids=['noauth', 'auth'])
def test_the_two_conf_texts_are_allowed(text):
    assert verdict('/etc/mongod.conf', text)[0] == 'ALLOW'


# ---- 5. everything near it stays denied -------------------------------------------------------------------------

@pytest.mark.parametrize('path', [
    '/etc/mongod.conf.bak', '/etc/mongod.conf.d/x.conf', '/etc/mongod.conf/x', '/etc/mongod', '/etc/mongodb',
    '/etc/mongodb/mongod.conf', '/etc/mongodb/', '/etc/mongodb.conf', '/etc/mongod.conf~', '/etc/mongos.conf',
    '/etc/default/mongod', '/etc/mongod.conf/../shadow', '/etc//mongod.conf.evil', '/etc/mongo.conf',
    '/lib/systemd/system/mongod.service', '/etc/systemd/system/mongod.service.d/override.conf.x/../../../../shadow',
])
def test_neighbours_stay_denied(path):
    assert verdict(path, AUTH)[0] == 'DENY', path


def test_append_is_denied_and_the_file_is_not_changed_by_it():
    assert verdict('/etc/mongod.conf', AUTH, mode='a')[0] == 'DENY'
    assert verdict('/etc/mongod.conf', AUTH, mode='ab')[0] == 'DENY'


@pytest.mark.parametrize('bad', [b'', b'x' * (B.MONGOD_CONF_MAX_BYTES + 1), AUTH.encode() + b'\x00'])
def test_size_cap_empty_and_nul_are_denied(bad):
    assert verdict('/etc/mongod.conf', bad)[0] == 'DENY'


def test_the_cap_is_large_enough_for_both_texts_with_room_to_spare():
    assert max(len(NOAUTH), len(AUTH)) * 4 < B.MONGOD_CONF_MAX_BYTES


# ---- 5. the write itself: root:root 644, temp file + rename, no link followed ------------------------------------

@pytest.fixture
def conf_dir(tmp_path, monkeypatch):
    path = tmp_path / 'mongod.conf'
    monkeypatch.setattr(B, 'MONGOD_CONF_PATH', str(path))
    chowned = []
    monkeypatch.setattr(os, 'fchown', lambda fd, u, g: chowned.append((u, g)))   # the test does not run as root
    return path, chowned


def test_write_makes_a_root_root_644_file_by_rename(conf_dir):
    path, chowned = conf_dir
    B._mongod_conf_write(AUTH.encode())
    assert path.read_text() == AUTH
    assert stat.S_IMODE(path.stat().st_mode) == 0o644
    assert chowned == [(0, 0)]
    assert [p.name for p in path.parent.iterdir()] == ['mongod.conf']      # no temp file left


def test_write_ignores_a_perm_from_the_console(conf_dir):
    path, _ = conf_dir
    path.write_text('old')
    os.chmod(path, 0o600)
    B._do_write({'path': str(path), 'content_b64': base64.b64encode(AUTH.encode()).decode(), 'perm': 0o666})
    assert stat.S_IMODE(path.stat().st_mode) == 0o644 and path.read_text() == AUTH


def test_a_link_at_the_name_is_replaced_never_followed(conf_dir):
    path, _ = conf_dir
    target = path.parent / 'victim'
    target.write_text('keep me')
    path.symlink_to(target)
    with pytest.raises(B.Denied):
        B._mongod_conf_write(AUTH.encode())
    assert target.read_text() == 'keep me' and path.is_symlink()


def test_a_file_with_another_hard_link_is_refused(conf_dir):
    path, _ = conf_dir
    path.write_text('old')
    os.link(path, path.parent / 'other-name')
    with pytest.raises(B.Denied):
        B._mongod_conf_write(AUTH.encode())
    assert path.read_text() == 'old'


def test_a_planted_temp_name_is_not_written_through(conf_dir, monkeypatch):
    path, _ = conf_dir
    target = path.parent / 'victim'
    target.write_text('keep me')
    monkeypatch.setattr(os, 'urandom', lambda n: b'\x00' * n)
    (path.parent / ('.mongod.conf.tmp-%d-00000000' % os.getpid())).symlink_to(target)
    with pytest.raises(OSError):
        B._mongod_conf_write(AUTH.encode())
    assert target.read_text() == 'keep me'


def test_do_write_denies_append_and_a_too_long_text(conf_dir):
    path, _ = conf_dir
    with pytest.raises(B.Denied):
        B._do_write({'path': str(path), 'mode': 'a', 'content_b64': base64.b64encode(b'x').decode()})
    with pytest.raises(B.Denied):
        B._mongod_conf_write(b'x' * (B.MONGOD_CONF_MAX_BYTES + 1))
    assert not path.exists()


# ---- 3. both texts bind 127.0.0.1 only ----------------------------------------------------------------------------

@pytest.mark.parametrize('text', [NOAUTH, AUTH], ids=['noauth', 'auth'])
def test_the_conf_binds_loopback_only(text):
    binds = re.findall(r'^\s*bindIp(All)?\s*:\s*(\S+)', text, re.M)
    assert binds == [('', '127.0.0.1')], binds
    assert '0.0.0.0' not in text and 'bindIpAll' not in text and '::' not in text
    assert re.search(r'^\s*port:\s*27017\s*$', text, re.M)


def test_only_the_auth_text_turns_authorization_on_and_nothing_else_differs():
    assert 'authorization: "enabled"' in AUTH and 'authorization' not in NOAUTH
    drop = AUTH.replace('security:\n  authorization: "enabled"\n\n', '')
    assert drop == NOAUTH


# ---- 4. the MongoDB password is never in the conf, the write call, argv or a log ------------------------------------

def _fn(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return n
    raise AssertionError(name)


def test_no_password_in_either_conf_text():
    for text in (NOAUTH, AUTH):
        assert not re.search(r'pass(word|wd)?|secret|credential', text, re.I)


def test_the_conf_write_function_has_no_password_in_scope():
    fn = _fn('_fedhub_write_mongod_conf')
    names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {a.arg for a in fn.args.args}
    assert names <= {'which', '_FEDHUB_MONGOD_NOAUTH_CONF', '_FEDHUB_MONGOD_AUTH_CONF', '_FEDHUB_MONGOD_CONF_PATH', '_write_priv', 'text'}, names
    assert not [n for n in ast.walk(fn) if isinstance(n, ast.Constant) and isinstance(n.value, str) and 'pass' in n.value.lower()
                and n is not fn.body[0].value]   # the docstring does not name one


def test_no_log_or_argv_line_of_the_mongo_steps_names_the_password_value():
    src = ast.get_source_segment(APP_SRC, _fn('_fedhub_mongo_configure_nonroot'))
    for line in src.splitlines():
        if 'plog(' in line or 'log(' in line:
            assert not re.search(r'\{[^}]*(pw|password|passwd)[^}]*\}', line, re.I), line.strip()
    for name in ('_fedhub_mongosh', '_fedhub_mongo_auth_ok', '_fedhub_mongo_configure_nonroot', '_fedhub_write_mongod_conf'):
        seg = ast.get_source_segment(APP_SRC, _fn(name))
        for call in ast.walk(ast.parse(seg)):
            if isinstance(call, ast.Call) and getattr(call.func, 'attr', '') in ('run', 'Popen', 'check_output', '_sudo_wrap'):
                argv_src = ast.get_source_segment(seg, call.args[0]) if call.args else ''
                assert not re.search(r'\b(pw|password|passwd|new_pw|db_pw)\b', argv_src), (name, argv_src)
