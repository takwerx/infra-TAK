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
"""A new certificate password is checked the same way in every route that saves one (ops #1528).

POST /api/takserver/cert-password already refused a password outside the safe list. TAK Server
deploy, Rotate Intermediate CA and Rotate Root CA now do the same, with the same message, before
anything is saved. A saved password is never re-checked: a blank new password keeps it.

These tests run the real routes (taken from app.py) in a Flask test client.
"""

import ast
import os
import pathlib
import re
import shlex
import subprocess
import types

import pytest

flask = pytest.importorskip('flask')

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
JS = (REPO / 'static' / 'takserver.js').read_text(encoding='utf-8')
HTML = (REPO / 'templates' / 'takserver.html').read_text(encoding='utf-8')

# characters outside the safe list; each must be refused by every route
BAD = ['Ab$x', 'Ab`id`', 'Ab$(id)', 'has space', 'a<b', 'a&b', 'a"b', "a'b", 'a;b', 'a|b', 'a\\b', 'a*b', 'a(b)']
# on the safe list, including every symbol it allows
GOOD = ['Takserver#atak!', 'Good_pw-1', 'a1!@#%^+=_.,:-z']
# safe characters but under 6: the key tool that makes the certificates refuses these
SHORT = ['abcde', 'Ab1$x'.replace('$', '!'), 'x']


def _node(name, kinds):
    for n in TREE.body:
        if isinstance(n, kinds) and getattr(n, 'name', None) == name:
            return ast.get_source_segment(APP, n)
    return None


def _func(name, required=True):
    src = _node(name, ast.FunctionDef)
    if src is None and required:
        raise AssertionError(f'{name} was renamed or removed')
    return src


def _assign(name):
    for n in TREE.body:
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return ast.get_source_segment(APP, n)
    return None


def _helpers(ns):
    """The password helpers as app.py has them (a fix adds _cert_password_error and its text)."""
    ns.setdefault('re', re)
    for name in ('_CERT_PASS_SAFE_RE', '_CERT_PASS_RULE_MSG', '_CERT_PASS_MIN_LEN', '_CERT_PASS_SHORT_MSG'):
        src = _assign(name)
        if src:
            exec(compile(src, 'app.py', 'exec'), ns)
    for name in ('_validate_cert_password', '_cert_password_error', '_sh_single_quote'):
        src = _func(name, required=name == '_validate_cert_password')
        if src:
            exec(compile(src, 'app.py', 'exec'), ns)


class Saved:
    """load_settings / save_settings with a record of every save."""

    def __init__(self, settings=None):
        self.settings = dict(settings or {})
        self.saves = []

    def load(self):
        return dict(self.settings)

    def save(self, s):
        self.saves.append(dict(s))
        self.settings = dict(s)


def _client(view, ns, rule, name):
    app = flask.Flask(name)
    app.add_url_rule(rule, view_func=ns[view], methods=['POST'])
    return app.test_client()


# ── TAK Server deploy ───────────────────────────────────────────────────────────────────────────

def _deploy_client(tmp_path, saved, with_package=True):
    uploads = tmp_path / 'uploads'
    uploads.mkdir()
    if with_package:
        (uploads / 'takserver_5.8-RELEASE1_all.deb').write_text('x')
    started = []
    ns = {
        'os': os, 'threading': types.SimpleNamespace(Thread=lambda **k: types.SimpleNamespace(
            start=lambda: started.append(k))),
        'jsonify': flask.jsonify, 'request': flask.request, 'login_required': lambda f: f,
        'UPLOAD_DIR': str(uploads),
        'deploy_status': {'running': False, 'complete': False, 'error': False},
        'deploy_log': [], 'deploy_warnings': [],
        'load_settings': saved.load, 'save_settings': saved.save,
        '_get_tak_deployment_config': lambda s: {'mode': 'single_server'},
        '_sanitize_cert_field': lambda v, label: v,
        '_validate_ca_name': lambda v, label: v,
        'TAK_SERVER_CERT_SIGNERS': ('root', 'intermediate'),
        '_tak_install_method': lambda: 'native',
        '_run_tracked': lambda *a, **k: None, 'run_takserver_deploy': lambda *a, **k: None,
    }
    _helpers(ns)
    exec(compile(_func('deploy_takserver'), 'app.py', 'exec'), ns)
    client = _client('deploy_takserver', ns, '/deploy', 'ops1528-deploy')
    return client, ns, started


def _deploy_body(**extra):
    body = {'cert_country': 'US', 'cert_state': 'CA', 'cert_city': 'SF', 'cert_org': 'TAK', 'cert_ou': 'TAK',
            'root_ca_name': 'ROOT-CA-01', 'intermediate_ca_name': 'INTERMEDIATE-CA-01',
            'server_cert_signer': 'intermediate'}
    body.update(extra)
    return body


@pytest.mark.parametrize('pw', BAD + SHORT)
@pytest.mark.parametrize('field', ['cert_password', 'tak_cert_password'])
def test_deploy_refuses_a_bad_password_and_saves_nothing(tmp_path, pw, field):
    saved = Saved({'tak_cert_password': 'Keep_me-1'})
    client, ns, started = _deploy_client(tmp_path, saved)
    r = client.post('/deploy', json=_deploy_body(**{field: pw}))
    assert r.status_code == 400, f'{pw!r}: HTTP {r.status_code} {r.get_data(as_text=True)[:200]}'
    assert 'password' in r.get_json()['error'].lower()
    assert saved.saves == [], 'a refused password must not be saved'
    assert saved.settings['tak_cert_password'] == 'Keep_me-1'
    assert started == [], 'the deploy must not start'
    assert ns['deploy_status']['running'] is False


@pytest.mark.parametrize('pw', GOOD)
def test_deploy_takes_a_good_password(tmp_path, pw):
    saved = Saved()
    client, ns, started = _deploy_client(tmp_path, saved)
    r = client.post('/deploy', json=_deploy_body(cert_password=pw))
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert saved.settings['tak_cert_password'] == pw
    assert len(started) == 1


def test_deploy_without_a_password_keeps_the_default_path(tmp_path):
    saved = Saved()
    client, ns, started = _deploy_client(tmp_path, saved)
    r = client.post('/deploy', json=_deploy_body())
    assert r.status_code == 200
    assert saved.saves == [] and len(started) == 1


def test_deploy_container_branch_is_checked_too(tmp_path):
    """The Docker TAK Server branch returns before the .deb code; the check sits before the branch."""
    saved = Saved()
    client, ns, started = _deploy_client(tmp_path, saved, with_package=False)
    (pathlib.Path(ns['UPLOAD_DIR']) / 'takserver-docker-5.8-RELEASE1.zip').write_text('x')
    ns['_tak_install_method'] = lambda: 'container'
    r = client.post('/deploy', json=_deploy_body(cert_password='Ab$x'))
    assert r.status_code == 400 and saved.saves == [] and started == []


# ── Rotate Intermediate CA / Rotate Root CA ─────────────────────────────────────────────────────

def _rotate_client(view, saved, tmp_path=None):
    ns = {
        'os': os, 're': re, 'subprocess': subprocess, 'shlex': shlex,
        'jsonify': flask.jsonify, 'request': flask.request, 'login_required': lambda f: f,
        '_tak_cert_job_busy': lambda: False,
        'mod_registry': types.SimpleNamespace(_check_admin_password=lambda *a, **k: None),
        'load_auth': lambda: {}, 'verify_password': lambda *a, **k: True,
        '_CA_NAME_RE': re.compile(r'^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$'),
        'load_settings': saved.load, 'save_settings': saved.save,
        '_get_tak_cert_password': lambda s: (s.get('tak_cert_password') or 'atakatak'),
    }
    _helpers(ns)
    exec(compile(_func('_validate_ca_name'), 'app.py', 'exec'), ns)
    exec(compile(_func(view), 'app.py', 'exec'), ns)
    return _client(view, ns, '/rotate', 'ops1528-' + view), ns


ROTATE = [('takserver_rotate_intca', {'new_ca_name': 'INT-CA-NEW'}),
          ('takserver_rotate_rootca', {'new_root_name': 'ROOT-NEW', 'new_int_name': 'INT-NEW'})]


@pytest.mark.parametrize('pw', BAD + SHORT)
@pytest.mark.parametrize('view,body', ROTATE)
def test_rotate_refuses_a_bad_password_and_saves_nothing(view, body, pw):
    saved = Saved({'tak_cert_password': 'Keep_me-1'})
    client, ns = _rotate_client(view, saved)
    r = client.post('/rotate', json=dict(body, new_cert_password=pw))
    assert r.status_code == 400, f'{view} {pw!r}: HTTP {r.status_code} {r.get_data(as_text=True)[:200]}'
    assert 'password' in r.get_json()['error'].lower()
    assert saved.saves == [], 'a refused password must not be saved'
    assert saved.settings['tak_cert_password'] == 'Keep_me-1'


@pytest.mark.parametrize('pw', GOOD)
@pytest.mark.parametrize('view,body', ROTATE)
def test_rotate_does_not_refuse_a_good_password(view, body, pw):
    """No Root CA on this scratch machine, so the route stops at that check: not at the password."""
    saved = Saved()
    client, ns = _rotate_client(view, saved)
    r = client.post('/rotate', json=dict(body, new_cert_password=pw))
    assert 'password' not in (r.get_json().get('error') or '').lower().replace('console password', ''), \
        f'{view} {pw!r}: {r.get_data(as_text=True)[:200]}'


@pytest.mark.parametrize('view,body', ROTATE)
def test_rotate_with_a_blank_new_password_never_checks_the_saved_one(view, body):
    """A box that saved 'Ab$x' before this fix must still be able to rotate (blank = keep current)."""
    saved = Saved({'tak_cert_password': 'Ab$x'})
    client, ns = _rotate_client(view, saved)
    for blank in ('', '   ', None):
        payload = dict(body)
        if blank is not None:
            payload['new_cert_password'] = blank
        r = client.post('/rotate', json=payload)
        assert 'password' not in (r.get_json().get('error') or '').lower().replace('console password', ''), \
            f'{view}: {r.get_data(as_text=True)[:200]}'
    assert saved.saves == []
    assert saved.settings['tak_cert_password'] == 'Ab$x'
    assert ns['_get_tak_cert_password'](saved.settings) == 'Ab$x'


# ── the message and the one rule ─────────────────────────────────────────────────────────────────

def test_the_message_names_the_allowed_characters():
    ns = {}
    _helpers(ns)
    assert '_cert_password_error' in ns, 'add _cert_password_error'
    msg = ns['_cert_password_error']('Ab$x')
    assert msg and '! @ # % ^ + = _ . , : -' in msg and 'letters' in msg and 'digits' in msg
    assert ns['_cert_password_error']('') is None and ns['_cert_password_error']('Good_pw-1') is None


def test_a_short_password_gets_its_own_plain_message():
    ns = {}
    _helpers(ns)
    for pw in SHORT:
        msg = ns['_cert_password_error'](pw)
        assert msg and 'at least 6 characters' in msg, pw
    assert ns['_cert_password_error']('abcdef') is None


def test_the_existing_cert_password_route_gives_the_same_message():
    body = _func('takserver_set_cert_password')
    assert '_cert_password_error(' in body, 'one message for every route that saves a password'


def test_a_trailing_newline_is_not_a_safe_password():
    ns = {}
    _helpers(ns)
    assert ns['_validate_cert_password']('Good_pw-1') is True
    assert ns['_validate_cert_password']('Good_pw-1\n') is False


# ── cert-metadata.sh: the shell reads back exactly what was saved ────────────────────────────────

def _patcher(tmp_path):
    cm = tmp_path / 'cert-metadata.sh'
    cm.write_text('#!/bin/bash\nCAPASS=${CAPASS:-atakatak}\nPASS="${CAPASS}"\n')
    ns = {'os': os}
    _helpers(ns)
    src = _func('_patch_cert_metadata_password').replace("'/opt/tak/certs/cert-metadata.sh'", repr(str(cm)))
    ns['_read_priv'] = lambda p: open(p).read()
    ns['_write_priv'] = lambda p, t: open(p, 'w').write(t)
    exec(compile(src, 'app.py', 'exec'), ns)
    return cm, ns


def _source(cm):
    r = subprocess.run(['bash', '-c', 'source "$1"; printf "%s\\n%s" "$CAPASS" "$PASS"', 'x', str(cm)],
                       capture_output=True, text=True, timeout=20, cwd=str(cm.parent))
    assert r.returncode == 0, r.stderr
    return r.stdout.split('\n')


@pytest.mark.parametrize('pw', GOOD + ['Ab$x', 'Ab`touch ops1528-canary`', "a'b", 'a"b', 'Ab$(touch ops1528-canary)'])
def test_makecert_sources_back_the_password_that_was_saved(tmp_path, pw):
    """The shell reads back exactly the password that was saved, whatever characters it holds."""
    cm, ns = _patcher(tmp_path)
    ns['_patch_cert_metadata_password'](pw)
    assert _source(cm) == [pw, pw]
    assert not (tmp_path / 'ops1528-canary').exists(), 'cert-metadata.sh must read back as plain text'


def test_the_default_password_leaves_the_file_alone(tmp_path):
    cm, ns = _patcher(tmp_path)
    before = cm.read_text()
    ns['_patch_cert_metadata_password']('atakatak')
    assert cm.read_text() == before


def test_the_deploy_writers_single_quote_the_password_too():
    """Both deploy branches (Docker and native) write CAPASS and PASS themselves before the patch."""
    for fn in ('_deploy_takserver_container', 'run_takserver_deploy'):
        body = _func(fn)
        assert "_sh_single_quote(val)" in body, f'{fn} still writes the password inside double quotes'


# ── the form tells the operator what is allowed ──────────────────────────────────────────────────

def test_the_three_password_fields_show_the_allowed_characters():
    hint = '! @ # % ^ + = _ . , : -'
    assert hint in JS, 'deploy form (static/takserver.js) needs the hint next to Keystore / truststore password'
    rotate = [l for l in HTML.splitlines() if 'rotate-ca-new-password' in l or 'rotate-root-new-password' in l]
    assert len(rotate) == 2
    assert all(hint in l for l in rotate), 'both rotate fields need the hint'


# ── Rotate saves what the certificates really open with (never a typed value they do not use) ───

def _post_rotate(box, name, new_pw):
    import time
    r = box.client.post('/rotate', json={'new_ca_name': name, 'password': 'console-pw', 'new_cert_password': new_pw})
    if r.status_code == 200:
        deadline = time.time() + 60
        while time.time() < deadline:
            st = box.ns['rotate_intca_status']
            if not st['running'] and st['complete']:
                break
            time.sleep(0.1)
    return r


@pytest.fixture
def rot_box(tmp_path):
    import test_rotate_intca_existing_name_ops942 as ops942
    return ops942.Box(tmp_path)


def test_a_typed_password_the_certificates_do_not_use_is_not_saved(rot_box):
    """A box on the default password: the typed one opens nothing. Settings must end holding the
    password the certificates open with, and the rotation log must say the typed one was not applied."""
    saved = Saved({'tak_cert_password': 'Typed_before-1'})        # an earlier unchecked save
    rot_box.ns['load_settings'], rot_box.ns['save_settings'] = saved.load, saved.save
    rot_box.ns['_get_tak_cert_password'] = lambda s: 'atakatak'   # what admin.p12 opens with
    r = _post_rotate(rot_box, 'INT-CA-B3', 'Good_pw-1')
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert saved.settings['tak_cert_password'] == 'atakatak'
    assert all(sv['tak_cert_password'] != 'Good_pw-1' for sv in saved.saves), 'the typed value was saved'
    log = '\n'.join(rot_box.ns['rotate_intca_log'])
    assert 'new certificate password was not applied' in log


def test_a_typed_password_a_custom_box_takes_is_saved_and_not_flagged(rot_box):
    """The certificates open with neither the typed nor the default password (a custom-password box):
    _get_tak_cert_password offers the typed one, and Rotate uses and saves it as before."""
    saved = Saved({'tak_cert_password': 'Old_custom-1'})
    rot_box.ns['load_settings'], rot_box.ns['save_settings'] = saved.load, saved.save
    rot_box.ns['_get_tak_cert_password'] = lambda s: s.get('tak_cert_password') or 'atakatak'
    r = _post_rotate(rot_box, 'INT-CA-B3', 'Good_pw-1')
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert saved.settings['tak_cert_password'] == 'Good_pw-1'
    assert 'not applied' not in '\n'.join(rot_box.ns['rotate_intca_log'])


def test_a_rotation_without_a_new_password_saves_nothing_on_a_default_box(rot_box):
    saved = Saved()
    rot_box.ns['load_settings'], rot_box.ns['save_settings'] = saved.load, saved.save
    rot_box.ns['_get_tak_cert_password'] = lambda s: 'atakatak'
    r = _post_rotate(rot_box, 'INT-CA-B3', '')
    assert r.status_code == 200 and saved.saves == []
