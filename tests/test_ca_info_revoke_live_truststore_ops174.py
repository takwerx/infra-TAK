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
"""The CA-info panel and Revoke Old CA use the LIVE truststore .jks (ops #174).

Both took sorted(glob('truststore-*.jks'))[-1]. That is the live one only while CA names sort in
rotation order: after INT-CA-99 the suggested next name is INT-CA-100, which sorts first, so the
panel listed INT-CA-99's truststore and Revoke Old CA deleted from it. Both now ask
_live_truststore(cert_dir, '.jks'): CoreConfig's <security><tls> truststoreFile, then ca.pem's CN,
and never a guess between several.
"""

import ast
import datetime
import html
import os
import pathlib
import re
import shlex
import subprocess
import threading
import time as _time
import types

import pytest

flask = pytest.importorskip('flask')

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
PASSWORD = 'atakatak'
LIVE = 'INT-CA-100'
STALE = ['INT-CA-98', 'INT-CA-99']

FUNCS = ('_cert_file_bytes', '_rotate_coreconfig_truststore', '_pem_cn_and_expiry',
         '_is_int_truststore', '_live_truststore', '_tak_live_trust_entries', 'takserver_ca_info',
         '_pem_dn', '_pem_self_signed', '_pem_key', '_rotate_truststore_entries', '_rotate_client_cert_names',
         '_tak_coreconfig_keystore', '_tak_server_cert_mode', '_tak_cert_job_busy',
         '_tak_root_signed_dependents', '_tak_truststore_drop_roots', '_tak_client_truststore_rebuild',
         '_revoke_old_ca_start', 'takserver_revoke_old_ca',   # v10.5.2: the route calls _revoke_old_ca_start
         'takserver_ca_rotation_finish', '_dn_cn')             # v10.5.2 (ops #2460) W3/W4: Finish rotation


def _func(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


def _ssl(*args, cwd):
    subprocess.run(['openssl', *args], cwd=cwd, check=True, capture_output=True)


def _coreconfig(truststore):
    return ('<Configuration><security><tls keystore="JKS" keystoreFile="certs/files/takserver.jks" '
            f'keystorePass="atakatak" truststore="JKS" truststoreFile="certs/files/{truststore}" '
            'truststorePass="atakatak" context="TLSv1.2"/></security>'
            '<federation><federation-server port="9000"><tls keystore="JKS" keystoreFile="certs/files/takserver.jks" '
            'truststoreFile="certs/files/fed-truststore.jks" truststorePass="atakatak"/></federation-server>'
            '</federation></Configuration>')


@pytest.fixture(scope='module')
def certs(tmp_path_factory):
    """root-ca.pem (self-signed), an INT-CA-100 ca.pem and the stale INT-CA-99 the truststore still
    holds, both signed by the root like TAK's own intermediates (v10.3.5 W6 tells a root from an
    intermediate by subject == issuer)."""
    d = tmp_path_factory.mktemp('certs')
    _ssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
         '-keyout', 'root-ca.key', '-subj', '/OU=TAK/CN=root-ca', '-days', '30', '-out', 'root-ca.pem', cwd=d)
    for name in (LIVE, 'INT-CA-99'):
        _ssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
             '-keyout', f'{name}.key', '-subj', f'/OU=TAK/CN={name}', '-out', f'{name}.csr', cwd=d)
        _ssl('x509', '-req', '-in', f'{name}.csr', '-CA', 'root-ca.pem', '-CAkey', 'root-ca.key',
             '-CAcreateserial', '-days', '30', '-out', f'{name}.pem', cwd=d)
    return d


@pytest.fixture
def box(certs, tmp_path):
    """(test client, cert dir, state). The cert dir holds truststore-INT-CA-98/99/100.jks and the
    stock truststore-root.jks; sorted()[-1] is INT-CA-99. keytool and every shell-out are
    recorded, not run."""
    d = tmp_path / 'files'
    d.mkdir()
    (d / 'root-ca.pem').write_bytes((certs / 'root-ca.pem').read_bytes())
    (d / 'ca.pem').write_bytes((certs / f'{LIVE}.pem').read_bytes())
    for name in STALE + [LIVE, 'root']:
        (d / f'truststore-{name}.jks').write_bytes(b'jks')
        (d / f'truststore-{name}.p12').write_bytes(b'p12')
    (d / 'takserver-le.jks').write_bytes(b'le')  # Let's Encrypt: Revoke skips the server-cert re-issue
    assert sorted(f for f in os.listdir(d) if f.endswith('.jks') and 'root' not in f
                  and f.startswith('truststore-'))[-1] == 'truststore-INT-CA-99.jks'
    state = {'coreconfig': _coreconfig(f'truststore-{LIVE}.jks'), 'keytool': [], 'shell': [], 'server_cert': [],
             'stdin': []}

    def read_priv(path):
        if path == '/opt/tak/CoreConfig.xml':
            if state['coreconfig'] is None:
                raise PermissionError(path)
            return state['coreconfig']
        return open(path).read()   # root-ca.pem / ca.pem in the (temporary) cert dir

    real_run = subprocess.run

    def run(cmd, *a, **kw):
        if isinstance(cmd, list) and cmd and cmd[0] == 'openssl':
            return real_run(cmd, *a, **kw)
        if isinstance(cmd, list) and cmd and cmd[0] == 'keytool':
            state['keytool'].append(cmd)
            if 'input' in kw:      # ops #1530: a direct keytool call gets the password on stdin
                state['stdin'].append(kw['input'])
            if '-rfc' in cmd:     # v10.3.4 W10: entries judged by the cert subject
                out = ''.join(f'Alias name: {a}\nEntry type: trustedCertEntry\n\n'
                              + (certs / f'{n}.pem').read_text() + '\n\n'
                              for a, n in ((LIVE.lower(), LIVE), ('int-ca-99', 'INT-CA-99'), ('root-ca', 'root-ca')))
                return subprocess.CompletedProcess(cmd, 0, out, '')
            out = (f'{LIVE.lower()}, Oct 1, 2026, trustedCertEntry,\n'
                   'int-ca-99, Sep 1, 2026, trustedCertEntry,\n'
                   'root-ca, Jan 1, 2026, trustedCertEntry,\n')
            return subprocess.CompletedProcess(cmd, 0, out, '')
        state['shell'].append(cmd if isinstance(cmd, str) else shlex.join(cmd))
        return subprocess.CompletedProcess(cmd, 0, '', '')

    sp = type('sp', (), {'run': staticmethod(run), 'PIPE': subprocess.PIPE, 'STDOUT': subprocess.STDOUT,
                         'TimeoutExpired': subprocess.TimeoutExpired, 'CompletedProcess': subprocess.CompletedProcess})
    class _Now:   # the revoke job runs on a thread in the app; here it runs to the end inside the request
        def __init__(self, target=None, **kw):
            self.target = target

        def start(self):
            self.target()

    ns = {'os': os, 're': re, 'html': html, 'shlex': shlex, 'subprocess': sp, 'datetime': datetime.datetime,
          'jsonify': flask.jsonify, 'request': flask.request, '_CERT_FILES_DIR': str(d),
          'threading': types.SimpleNamespace(Thread=_Now),
          'time': types.SimpleNamespace(sleep=lambda s: None, time=_time.time, strftime=_time.strftime),
          'mod_registry': types.SimpleNamespace(
              _check_admin_password=lambda ctx, data: None if data.get('password') == PASSWORD else 'Invalid admin password'),
          'load_auth': lambda: {}, 'verify_password': lambda h, p: False,
          'login_required': lambda f: f,
          'tak_server_cert_job': {'running': False}, 'rotate_rootca_status': {}, 'rotate_intca_status': {},
          'revoke_ca_status': {'running': False, 'complete': False, 'error': False, 'message': ''},
          'revoke_ca_log': [],
          '_rotate_sh': lambda argv, stdin=None, timeout=120: (state['stdin'].append(stdin), (True, run(argv).stdout))[1],
          '_rotate_tak_live_certs_by_issuer': lambda: {},
          '_ca_rotation_state_load': lambda: {}, '_ca_rotation_state_save': lambda st: None,
          '_ca_rotation_bridge': lambda: {},   # v10.5.2 (ops #2460): no bridge window open
          '_tak_server_cert_issue': lambda *a, **k: state['server_cert'].append(a[1]) or True,
          'TAK_CONTAINER': 'takserver', '_read_priv_bytes': lambda p: open(p, 'rb').read(),
          '_read_priv': read_priv, 'load_settings': lambda: {}, '_get_tak_cert_password': lambda s: PASSWORD,
          '_tak_is_container': lambda: False, '_rotate_tak_cert_cmd': lambda c: c, '_sudo_wrap': lambda a: a,
          '_tak_server_cert_prepare': lambda s: None, '_takportal_sync_certs': lambda plog=None, restart=False: (True, 'ok'),
          '_cloudtak_local_with_local_tak': lambda: False,
          # v10.5.2 (ops #2460): Finish rotation's own steps, replaced per test
          '_tak_ca_migration': lambda: {'ok': True, 'rows': []},
          '_ca_rotation_cut': lambda *a: (_ for _ in ()).throw(AssertionError('no cut expected')),
          '_ca_rotation_unbridge': lambda *a: (_ for _ in ()).throw(AssertionError('no unbridge expected')),
          '_rotate_refresh_integrations': lambda log: None, '_tak_server_cert_live_issuer': lambda: 'CN=x'}
    for name in FUNCS:
        src = _func(name).replace("'/opt/tak/certs/files'", '_CERT_FILES_DIR')
        exec(compile(src, 'app.py', 'exec'), ns)
    app = flask.Flask('ops174')
    app.add_url_rule('/api/takserver/ca-info', view_func=ns['takserver_ca_info'])
    app.add_url_rule('/api/takserver/revoke-old-ca', view_func=ns['takserver_revoke_old_ca'], methods=['POST'])
    app.add_url_rule('/api/takserver/ca-rotation/finish', view_func=ns['takserver_ca_rotation_finish'],
                     methods=['POST'])
    state['ns'] = ns
    return app.test_client(), d, state


def _no_coreconfig_no_ca_pem(d, state):
    state['coreconfig'] = None
    (d / 'ca.pem').unlink()


# --- CA-info panel ---------------------------------------------------------------------------

def test_ca_info_lists_the_truststore_coreconfig_points_at(box):
    c, d, state = box
    j = c.get('/api/takserver/ca-info').get_json()
    assert j['truststore_file'] == f'truststore-{LIVE}.jks'
    assert {k[k.index('-keystore') + 1] for k in state['keytool']} == {str(d / f'truststore-{LIVE}.jks')}
    assert j['old_cas_in_truststore'] == ['int-ca-99']
    # ops #1530: the password goes to keytool's prompt on stdin, not its command line
    assert not [k for k in state['keytool'] if PASSWORD in k or '-storepass' in k]
    assert state['stdin'] and set(state['stdin']) == {PASSWORD + '\n'}
    assert len(state['stdin']) == len(state['keytool'])


def test_ca_info_falls_back_to_ca_pem(box):
    c, d, state = box
    state['coreconfig'] = None
    assert c.get('/api/takserver/ca-info').get_json()['truststore_file'] == f'truststore-{LIVE}.jks'


def test_ca_info_follows_coreconfig_over_ca_pem(box):
    c, d, state = box
    state['coreconfig'] = _coreconfig('truststore-INT-CA-98.jks')
    assert c.get('/api/takserver/ca-info').get_json()['truststore_file'] == 'truststore-INT-CA-98.jks'


def test_ca_info_shows_no_truststore_and_no_revoke_rather_than_guess(box):
    c, d, state = box
    _no_coreconfig_no_ca_pem(d, state)
    j = c.get('/api/takserver/ca-info').get_json()
    assert 'truststore_file' not in j
    assert j['old_cas_in_truststore'] == []
    assert state['keytool'] == []


# --- Revoke Old CA ---------------------------------------------------------------------------

def test_revoke_deletes_from_the_live_truststore(box):
    c, d, state = box
    r = c.post('/api/takserver/revoke-old-ca', json={'old_ca_alias': 'int-ca-99', 'password': PASSWORD})
    assert r.status_code == 200, r.get_json()
    assert state['ns']['revoke_ca_status']['complete'] and not state['ns']['revoke_ca_status']['error'], \
        state['ns']['revoke_ca_log']
    live = str(d / f'truststore-{LIVE}.jks')
    # the old intermediate, then (v10.3.5 W6) every self-signed root: always from the live truststore
    delete = [k for k in state['keytool'] if '-delete' in k]
    assert [k[k.index('-alias') + 1] for k in delete] == ['int-ca-99', 'root-ca']
    assert {k[k.index('-keystore') + 1] for k in delete} == {live}
    assert 'truststore-INT-CA-99' not in ' '.join(state['shell']) + ' '.join(map(' '.join, state['keytool']))
    # the clients' .p12 is rebuilt fresh from the live .jks and moved over the old one
    export = [k for k in state['keytool'] if '-importkeystore' in k]
    p12 = str(d / f'truststore-{LIVE}.p12')
    assert len(export) == 1 and export[0][export[0].index('-srckeystore') + 1] == live
    assert export[0][export[0].index('-destkeystore') + 1] == f'{p12}.new'
    assert any(s.startswith('mv -f ') and s.endswith(p12) for s in state['shell'])
    # ops #1530: the certificate password reached keytool on stdin, never on a command line
    seen = ' '.join(state['shell']) + ' '.join(map(' '.join, state['keytool']))
    assert PASSWORD not in seen and '-storepass' not in seen and 'storepass ' not in seen
    assert state['stdin'] and all(s and s.startswith(PASSWORD + '\n') for s in state['stdin'])


def test_revoke_changes_nothing_when_the_live_truststore_cannot_be_told(box):
    c, d, state = box
    _no_coreconfig_no_ca_pem(d, state)
    r = c.post('/api/takserver/revoke-old-ca', json={'old_ca_alias': 'int-ca-99', 'password': PASSWORD})
    assert r.status_code == 500
    assert 'Nothing was changed' in r.get_json()['error']
    assert state['shell'] == [] and state['keytool'] == []


def test_neither_route_picks_a_truststore_by_name_order():
    for name in ('takserver_ca_info', '_revoke_old_ca_start'):   # v10.5.2: Revoke's body moved here
        body = _func(name)
        assert "_live_truststore(cert_dir, '.jks')" in body, name
        assert 'truststore-*' not in body and 'ts_files' not in body, f'{name} picks a truststore itself again'


# --- Revoke Old CA, v10.3.5 W5-W7, W10 (ops #452: these shipped with no test) -------------------

def _revoke(c, alias='int-ca-99', password=PASSWORD):
    return c.post('/api/takserver/revoke-old-ca', json={'old_ca_alias': alias, 'password': password})


def _nothing_ran(state):
    return state['shell'] == [] and not [k for k in state['keytool'] if '-delete' in k] and state['server_cert'] == []


def _server_pem(certs, d, issuer):
    """takserver.pem in the cert dir, signed by `issuer` (root-ca or INT-CA-100: keys are in `certs`)."""
    _ssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'srv.key',
         '-subj', '/CN=takserver', '-out', 'srv.csr', cwd=certs)
    _ssl('x509', '-req', '-in', 'srv.csr', '-CA', f'{issuer}.pem', '-CAkey', f'{issuer}.key',
         '-CAcreateserial', '-days', '30', '-out', 'srv.pem', cwd=certs)
    (d / 'takserver.pem').write_bytes((certs / 'srv.pem').read_bytes())


def test_revoke_needs_the_console_password_and_changes_nothing_without_it(box):
    c, d, state = box
    for body in ({'old_ca_alias': 'int-ca-99'}, {'old_ca_alias': 'int-ca-99', 'password': 'wrong'}):
        r = c.post('/api/takserver/revoke-old-ca', json=body)
        assert r.status_code == 403 and r.get_json()['need_password'] is True
    assert _nothing_ran(state) and not state['ns']['revoke_ca_status']['running']


def test_revoke_is_refused_while_another_certificate_job_runs(box):
    c, d, state = box
    state['ns']['rotate_intca_status']['running'] = True
    r = _revoke(c)
    assert r.status_code == 409 and 'already running' in r.get_json()['error']
    assert _nothing_ran(state)


def test_revoke_refuses_the_current_intermediate_a_root_and_an_unknown_alias(box):
    c, d, state = box
    r = _revoke(c, LIVE.lower())
    assert r.status_code == 400 and 'current intermediate' in r.get_json()['error']
    r = _revoke(c, 'root-ca')
    assert r.status_code == 400 and 'is a root CA' in r.get_json()['error']
    r = _revoke(c, 'nope')
    assert r.status_code == 400 and 'is not in' in r.get_json()['error']
    assert _nothing_ran(state)


def test_revoke_is_refused_when_a_client_cert_is_signed_by_the_root_itself(box, certs):
    c, d, state = box
    _ssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'bob.key',
         '-subj', '/CN=bob', '-out', 'bob.csr', cwd=certs)
    _ssl('x509', '-req', '-in', 'bob.csr', '-CA', 'root-ca.pem', '-CAkey', 'root-ca.key',
         '-CAcreateserial', '-days', '30', '-out', 'bob.pem', cwd=certs)
    (d / 'bob.pem').write_bytes((certs / 'bob.pem').read_bytes())
    (d / 'bob.p12').write_bytes(b'p12')
    r = _revoke(c)
    assert r.status_code == 409 and 'Signed directly by the root CA: bob' in r.get_json()['error']
    assert 'Nothing was changed' in r.get_json()['error'] and _nothing_ran(state)


def test_revoke_is_refused_when_tak_holds_live_certs_signed_by_the_root(box):
    c, d, state = box
    state['ns']['_rotate_tak_live_certs_by_issuer'] = lambda: {'root-ca': 2}
    r = _revoke(c)
    assert r.status_code == 409 and '2 live client certs' in r.get_json()['error'] and _nothing_ran(state)


def test_8089_cert_is_reissued_only_when_it_chains_through_the_ca_being_revoked(box, certs):
    c, d, state = box
    _server_pem(certs, d, LIVE)                         # signed by the working intermediate: needs a new one
    assert _revoke(c).status_code == 200
    assert state['server_cert'] == ['intermediate']


def test_8089_cert_signed_by_the_root_is_left_alone(box, certs):
    c, d, state = box
    _server_pem(certs, d, 'root-ca')                    # W1: doesn't depend on the CA being revoked
    assert _revoke(c).status_code == 200
    assert state['server_cert'] == []
    assert 'left as it is' in ' '.join(state['ns']['revoke_ca_log'])
    assert 'Server cert is signed by the root CA' in state['ns']['revoke_ca_status']['message']


def test_8089_cert_from_a_custom_keystore_is_left_alone_even_when_the_file_names_differ(box, certs):
    c, d, state = box
    _server_pem(certs, d, LIVE)                         # takserver.pem alone would say "reissue"
    state['coreconfig'] = state['coreconfig'].replace('certs/files/takserver.jks', 'certs/files/takserver-le.jks', 1)
    assert _revoke(c).status_code == 200
    assert state['server_cert'] == []
    assert 'takserver-le.jks (a custom or Let' in ' '.join(state['ns']['revoke_ca_log'])


def test_revoking_the_windows_old_ca_closes_the_window_and_another_does_not(box):
    c, d, state = box
    saved = []
    state['ns']['_ca_rotation_state_load'] = lambda: {'old_ca_cn': 'INT-CA-99', 'rotated_at': 1}
    state['ns']['_ca_rotation_state_save'] = saved.append
    assert _revoke(c).status_code == 200
    assert saved == [{}]                                # no more reminders for a window that is over
    saved.clear()
    state['ns']['revoke_ca_status']['running'] = False
    state['ns']['_ca_rotation_state_load'] = lambda: {'old_ca_cn': 'INT-CA-77', 'rotated_at': 1}
    assert _revoke(c, 'int-ca-99').status_code == 200
    assert saved == []


# --- Finish rotation, v10.5.2 W3/W4 (ops #2460) -----------------------------------------------

BRIDGE = {'old_ca_cn': 'INT-CA-99', 'new_ca_cn': LIVE, 'phase': 'bridge', 'rotated_at': 1}


def _window(state, st=BRIDGE, moving=()):
    """An open rotation window in the stand-in box. Returns (saved states, ordered events)."""
    ns, window, saved, events = state['ns'], dict(st or {}), [], []

    def save(s):
        saved.append(dict(s))
        window.clear()
        window.update(s)

    def deleted():
        return any('-delete' in k for k in state['keytool'])

    def cut(cert_dir, settings, run, log):
        events.append(('cut', deleted()))
        return True, 'stamp'

    ns['_ca_rotation_state_load'] = lambda: dict(window)      # a fresh read of the state file each time
    ns['_ca_rotation_state_save'] = save
    ns['_ca_rotation_bridge'] = lambda: dict(window) if window.get('phase') == 'bridge' else {}
    ns['_tak_ca_migration'] = lambda: {'ok': True, 'rows': [{'moving': m} for m in moving]}
    ns['_ca_rotation_cut'] = cut
    ns['_ca_rotation_unbridge'] = lambda d, name, pw, run, sh, log: events.append(('unbridge', name, deleted())) or True
    ns['_rotate_refresh_integrations'] = lambda log: events.append(('refresh', deleted()))
    return saved, events


def _finish(c, password=PASSWORD, **kw):
    return c.post('/api/takserver/ca-rotation/finish', json=dict(kw, password=password))


def _status(state):
    return state['ns']['revoke_ca_status'], '\n'.join(state['ns']['revoke_ca_log'])


def test_finish_needs_the_password_an_open_window_and_a_readable_cert_table(box):
    c, d, state = box
    _window(state)
    r = _finish(c, password='wrong')
    assert r.status_code == 403 and r.get_json()['need_password'] is True
    state['ns']['_tak_ca_migration'] = lambda: {'ok': False}
    r = _finish(c)
    assert r.status_code == 503 and 'could not be read' in r.get_json()['error']
    state['ns']['_tak_ca_migration'] = lambda: (_ for _ in ()).throw(RuntimeError('psql'))
    assert _finish(c).status_code == 503
    _window(state, st={})
    r = _finish(c)
    assert r.status_code == 400 and 'No rotation is open' in r.get_json()['error']
    _window(state)
    state['ns']['rotate_intca_status']['running'] = True
    assert _finish(c).status_code == 409
    assert _nothing_ran(state)


def test_finish_asks_for_the_count_of_accounts_that_still_have_to_move(box, certs):
    c, d, state = box
    _server_pem(certs, d, 'INT-CA-99')
    _, events = _window(state, moving=(True, False, True))
    for typed in (None, '', '3', 'two'):
        r = _finish(c, **({} if typed is None else {'confirm_count': typed}))
        assert r.status_code == 400 and r.get_json()['need_count'] == 2, typed
    assert _nothing_ran(state) and events == []
    r = _finish(c, confirm_count=' 2 ')
    assert r.status_code == 200 and _status(state)[0]['complete'] and not _status(state)[0]['error'], _status(state)[1]


def test_bridge_finish_cuts_8089_before_any_revoke_then_unbridges(box, certs):
    c, d, state = box
    _server_pem(certs, d, 'INT-CA-99')                  # 8089 is still on the window's old CA
    saved, events = _window(state)
    r = _finish(c)
    assert r.status_code == 200, r.get_json()
    st, log = _status(state)
    assert st['complete'] and not st['error'], log
    # the cut runs with nothing revoked yet; the bridge ends and integrations refresh after
    assert events == [('cut', False), ('unbridge', LIVE, True), ('refresh', True)]
    assert [k[k.index('-alias') + 1] for k in state['keytool'] if '-delete' in k] == ['int-ca-99', 'root-ca']
    assert state['server_cert'] == [], 'the cut issues 8089, not the plain Revoke reissue'
    assert st['message'].startswith('Rotation finished. Removed int-ca-99')
    assert saved == [{}] and 'FINISH COMPLETE' in log


def test_a_failed_cut_revokes_nothing_and_keeps_the_window(box, certs):
    c, d, state = box
    _server_pem(certs, d, 'INT-CA-99')
    saved, events = _window(state)
    state['ns']['_ca_rotation_cut'] = lambda *a: (False, 'stamp')
    assert _finish(c).status_code == 200
    st, log = _status(state)
    assert st['error'] and 'nothing was revoked; the rotation stays open' in st['message']
    assert not [k for k in state['keytool'] if '-delete' in k] and saved == [] and events == []
    assert 'FINISH FAILED' in log


def test_a_failed_unbridge_finishes_with_a_warning(box, certs):
    c, d, state = box
    _server_pem(certs, d, 'INT-CA-99')
    saved, _ = _window(state)
    state['ns']['_ca_rotation_unbridge'] = lambda *a: False
    assert _finish(c).status_code == 200
    st, log = _status(state)
    assert st['complete'] and st['error'] and 'still hands out the bridge chain' in st['message']
    assert saved == [{}] and 'FINISH DONE WITH WARNINGS' in log


def test_finish_of_a_window_opened_before_10_5_2_is_revoke_of_the_old_ca(box, certs):
    c, d, state = box
    _server_pem(certs, d, LIVE)                         # 10.5.1 moved 8089 at Rotate
    saved, events = _window(state, st={'old_ca_cn': 'INT-CA-99', 'rotated_at': 1})
    assert _finish(c).status_code == 200
    st, log = _status(state)
    assert st['complete'] and not st['error'], log
    assert events == [('refresh', True)] and state['server_cert'] == ['intermediate'] and saved == [{}]


def test_plain_revoke_of_the_bridge_old_ca_is_refused(box, certs):
    c, d, state = box
    _server_pem(certs, d, 'INT-CA-99')
    _window(state)
    r = _revoke(c, 'int-ca-99')
    assert r.status_code == 400 and 'Press Finish rotation instead' in r.get_json()['error']
    assert _nothing_ran(state)


def test_bridge_finish_is_refused_when_8089_is_not_on_the_old_ca(box, certs):
    c, d, state = box
    _server_pem(certs, d, 'root-ca')                    # someone switched 8089 to the root by hand
    _, events = _window(state)
    r = _finish(c)
    assert r.status_code == 409 and 'it reads as root' in r.get_json()['error']
    assert _nothing_ran(state) and events == []


def _keytool_delete_fails(state, times=1):
    """keytool -delete fails `times` times, then works."""
    real, left = state['ns']['_rotate_sh'], [times]

    def sh(argv, stdin=None, timeout=120):
        if '-delete' in argv and left[0]:
            left[0] -= 1
            return False, 'keytool error: java.io.IOException'
        return real(argv, stdin, timeout)
    state['ns']['_rotate_sh'] = sh


def test_finish_can_be_pressed_again_when_it_stopped_after_the_cut(box, certs):
    # 8089 is on the new CA and the window is still a bridge: Revoke, Rotate and Fix names are all
    # refused then, so a refused Finish would leave no way out.
    c, d, state = box
    _server_pem(certs, d, 'INT-CA-99')
    saved, events = _window(state)

    def cut(*a):
        _server_pem(certs, d, LIVE)
        events.append(('cut', False))
        return True, 'stamp'
    state['ns']['_ca_rotation_cut'] = cut
    _keytool_delete_fails(state)
    assert _finish(c).status_code == 200
    st, log = _status(state)
    assert st['error'] and 'FINISH FAILED' in log and saved == []
    r = _finish(c)
    assert r.status_code == 200, r.get_json()
    st, log = _status(state)
    assert st['complete'] and not st['error'] and 'an earlier Finish moved it' in log, log
    assert [e[0] for e in events] == ['cut', 'unbridge', 'refresh'], 'one cut only'
    assert state['server_cert'] == [] and saved == [{}]


def test_finish_can_be_pressed_again_when_the_old_ca_is_already_out(box, certs):
    c, d, state = box
    _server_pem(certs, d, LIVE)
    saved, events = _window(state, st=dict(BRIDGE, old_ca_cn='INT-CA-77'))
    r = _finish(c)
    assert r.status_code == 200, r.get_json()
    st, log = _status(state)
    assert st['complete'] and not st['error'] and 'already removed by an earlier Finish' in log, log
    assert [k[k.index('-alias') + 1] for k in state['keytool'] if '-delete' in k] == ['root-ca']
    assert [e[0] for e in events] == ['unbridge', 'refresh'] and saved == [{}]


def test_finish_does_not_call_the_old_ca_removed_when_it_is_there_under_another_alias(box, certs):
    c, d, state = box
    _server_pem(certs, d, LIVE)
    saved, _ = _window(state, st=dict(BRIDGE, old_ca_alias='other-name'))
    r = _finish(c)
    assert r.status_code == 400 and 'is not in' in r.get_json()['error']
    assert _nothing_ran(state) and saved == []
