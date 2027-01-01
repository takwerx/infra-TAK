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
"""This server's own CA: ssl_mode 'internal'.

For a lab or a closed network with no public name, Caddy's own CA issues and renews every
site's certificate, and devices trust them once its root is installed. Proofs, against the
shipped text of app.py (cut out by name, run against fakes):
  1. the global options carry local_certs, skip_install_trust and the CA's names, and no
     ACME issuer; the names carry the base domain only when it is a plain host name;
  2. the deploy takes the mode and skips the DNS pre-check; the mode switch takes it;
  3. a box whose 8446 serves Caddy's or an uploaded certificate is refused the mode,
     because nothing could keep that certificate renewed, and so is a box whose CoreConfig
     cannot be read; a box with MediaMTX is refused it too, and MediaMTX is refused on it;
  4. 8446 is never re-wired onto the CA's hours-long certificates: the install, the
     deploy hand-off and the daily heal all stand down, and the certificate lookup never
     returns the CA's folder, so a switch back to Let's Encrypt waits for a real one;
  5. the root's details and download read Caddy's root, and the file name stays a name;
  6. every other place that sorts the modes counts 'internal' where it should;
  7. the Caddy page offers the mode in setup and in settings;
  8. a switch that Caddy does not take leaves the old mode saved;
  9. `caddy validate` keeps the CA it makes off the box.
"""

import ast
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import types

import app_ns
import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
PAGE = (ROOT / 'templates' / 'caddy.html').read_text(encoding='utf-8')


def _node(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return node
    raise AssertionError(f'{name} not found at module level in app.py')


def _src(name):
    return ast.get_source_segment(APP, _node(name))


def _load(names, **ns):
    return app_ns.load(*names, **ns)


# --- 1. the global options -----------------------------------------------------------------

def _global(settings, acme=None):
    ns = _load(['_LOCAL_CA_NAME_RE', '_caddy_local_ca', '_caddy_local_ca_lines', '_caddy_global_options_lines'],
               CADDY_GRACE_PERIOD='10s',
               _caddy_private=lambda: False,
               _caddy_port_option_lines=lambda s: [],
               _caddy_read_body_idle_lines=lambda g: [],
               _caddy_acme_inner_lines=lambda cfg: ['    acme_ca https://acme.example/dir'] if acme else [])
    return ns['_caddy_global_options_lines'](None, settings=settings)


def test_the_local_ca_options():
    lines = _global({'ssl_mode': 'internal', 'fqdn': 'tak.example.com'}, acme=True)
    assert lines[0] == '{' and lines[-2] == '}'
    assert '    local_certs' in lines and '    skip_install_trust' in lines
    assert '            root_cn "infra-TAK local root CA (tak.example.com)"' in lines
    assert '            intermediate_cn "infra-TAK local intermediate CA (tak.example.com)"' in lines
    assert not any('acme_ca' in ln for ln in lines)          # an ACME issuer has no say here


@pytest.mark.parametrize('mode', ['fqdn', 'custom', '', None])
def test_other_modes_keep_their_options(mode):
    lines = _global({'ssl_mode': mode, 'fqdn': 'example.org'}, acme=True)
    assert '    acme_ca https://acme.example/dir' in lines
    assert not any('local_certs' in ln or 'pki' in ln for ln in lines)


@pytest.mark.parametrize('fqdn', ['', 'bad"name', 'a b', 'x}\n{', '-lead.example'])
def test_the_names_carry_only_a_plain_domain(fqdn):
    lines = _global({'ssl_mode': 'internal', 'fqdn': fqdn})
    assert '            root_cn "infra-TAK local root CA"' in lines


# --- 2. the deploy, the pre-check and the switch -------------------------------------------

@pytest.mark.parametrize('fqdn', ['a' * 20 + '.example.com', 'b' * 40 + '.example.org',
                                  'c' * 61 + '.d', 'x' * 30 + '-' + 'y' * 30])
def test_the_ca_names_fit_a_common_name(fqdn):
    lines = _global({'ssl_mode': 'internal', 'fqdn': fqdn}, acme=True)
    names = [re.search(r'_cn "(.*)"', l).group(1) for l in lines if '_cn "' in l]
    assert len(names) == 2
    for name in names:
        assert len(name) <= 64 and name.endswith(')') and fqdn[:10] in name
        assert not re.search(r'[.-]\)$', name)                # cut at a label edge, not on a dot


def test_the_deploy_takes_the_mode():
    src = _src('caddy_deploy')
    assert "elif ssl_mode == 'internal':\n        settings['ssl_mode'] = 'internal'" in src
    assert "_refusal = _local_ca_refusal(settings) if ssl_mode == 'internal' else ''" in src


@pytest.mark.parametrize('mode,checked', [('internal', False), ('custom', False), ('fqdn', True)])
def test_the_dns_precheck_is_for_lets_encrypt_only(mode, checked):
    asked = []
    ns = _load(['_dns_precheck_gate'],
               _dns_precheck=lambda s, m: asked.append(1) or {'ok': True},
               detect_modules=lambda: {}, jsonify=lambda b: b)
    ns['_dns_precheck_gate']({'fqdn': 'example.org'}, {}, mode)
    assert bool(asked) is checked


def test_run_caddy_deploy_keeps_the_mode():
    src = _src('run_caddy_deploy')
    assert "if not custom_mode and not local_ca:\n            settings['ssl_mode'] = 'fqdn'" in src


class _Switch:
    def __init__(self, on_caddy_cert=False, reload_ok=True, mediamtx=False, rejected=False):
        self.saved, self.generated, self.reloads = [], [], []
        self.rejected = {'err': '', 'ts': 0.0}
        self.cloudtak = []
        results = list(reload_ok) if isinstance(reload_ok, (list, tuple)) else [reload_ok]

        def _reload(timeout, restart_on_error=True):
            self.reloads.append((self.generated[-1] if self.generated else None, restart_on_error))
            ok = results.pop(0) if len(results) > 1 else results[0]
            return ok, '' if ok else 'reload failed'

        def _generate(s):
            self.generated.append(s.get('ssl_mode'))
            if rejected and len(self.generated) == 1:     # GH #59: the old file is put back
                self.rejected.update(err='Error: adapting config: bad', ts=1.0)
        self.ns = _load(['_caddy_switch_to_local_ca', '_LOCAL_CA_8446_REFUSAL',
                         '_LOCAL_CA_MEDIAMTX_REFUSAL', '_local_ca_refusal',
                         '_local_ca_oidc_modules', '_local_ca_oidc_refusal',
                         '_caddy_apply_ssl_mode', '_caddy_ssl_mode_put_back'],
                        jsonify=lambda b: b,
                        _tak_8446_on_caddy_cert=lambda: on_caddy_cert,
                        _mediamtx_deployed=lambda s: mediamtx,
                        _get_fedhub_deployment_config=lambda s: s.get('fedhub_deployment') or {},
                        _caddy_last_validate_error=self.rejected,
                        save_settings=lambda s: self.saved.append(dict(s)),
                        generate_caddyfile=_generate,
                        _cloudtak_follow_own_ca_bg=lambda: self.cloudtak.append(self.saved[-1]['ssl_mode']),
                        _caddy_reload_checked=_reload)

    def __call__(self, settings):
        return self.ns['_caddy_switch_to_local_ca'](settings)


def test_the_switch_sets_the_mode_and_reloads_once():
    sw = _Switch()
    body = sw({'ssl_mode': 'fqdn', 'fqdn': 'example.org'})
    assert body['success'] is True
    assert sw.saved[-1]['ssl_mode'] == 'internal' and sw.generated == ['internal']
    assert sw.cloudtak == ['internal']                # its CloudTAK CA bundle follows


def test_the_switch_route_takes_internal_and_fqdn_only():
    src = _src('caddy_set_ssl_mode')
    assert "if mode not in ('fqdn', 'internal'):" in src
    assert "if mode == 'internal':\n        return _caddy_switch_to_local_ca(settings)" in src


# --- 3. 8446 on a Caddy certificate refuses the mode ----------------------------------------

def test_a_box_with_8446_on_caddys_cert_is_refused():
    sw = _Switch(on_caddy_cert=True)
    body, status = sw({'ssl_mode': 'fqdn', 'fqdn': 'example.org'})
    assert status == 409 and '8446' in body['error']
    assert sw.saved == [] and sw.generated == []


LE_CONNECTOR = ('<connector port="8446" clientAuth="false" _name="LetsEncrypt" '
                'keystore="JKS" keystoreFile="certs/files/takserver-le.jks" keystorePass="x"/>')
OWN_CONNECTOR = '<connector port="8446" clientAuth="false" _name="cert_https"/>'


class _BrokerError(Exception):
    pass


def _guard(read, opt_tak=True, core_config=True):
    present = {'/opt/tak'} if opt_tak else set()
    if opt_tak and core_config:
        present.add('/opt/tak/CoreConfig.xml')
    fake_os = types.SimpleNamespace(path=types.SimpleNamespace(
        dirname=os.path.dirname, exists=lambda p: p in present))
    ns = _load(['CORECONFIG_PATH', '_TAK_8446_CONNECTOR_RE', '_tak_8446_connector_has_le',
                '_takserver_installed_local', '_tak_8446_on_caddy_cert'], _read_priv=read, os=fake_os)
    return ns['_tak_8446_on_caddy_cert']()


def _file(text):
    def read(path):
        assert path == '/opt/tak/CoreConfig.xml'
        return text
    return read


def _raises(exc):
    def read(path):
        raise exc
    return read


@pytest.mark.parametrize('read,expected', [
    (_file(f'<Configuration><network>{LE_CONNECTOR}</network></Configuration>'), True),
    (_file(f'<Configuration><network>{OWN_CONNECTOR}</network></Configuration>'), False),
    (_raises(FileNotFoundError('/opt/tak/CoreConfig.xml')), False),   # /opt/tak, no TAK Server
])
def test_which_8446_is_on_caddys_cert(read, expected):
    assert _guard(read) is expected


def test_no_tak_server_at_all():
    assert _guard(_raises(AssertionError('must not be read')), opt_tak=False) is False


def test_opt_tak_without_a_coreconfig_is_no_tak_server():
    # On a non-root box a read of a missing file is a broker error, not FileNotFoundError: the
    # guard used to answer True there and refuse the switch forever, blaming 8446.
    assert _guard(_raises(_BrokerError('broker read denied: no such file')), core_config=False) is False


@pytest.mark.parametrize('exc', [
    PermissionError(13, 'Permission denied'),
    subprocess.CalledProcessError(1, ['sudo', '-n', 'cat'], stderr='sudo: a password is required'),
    _BrokerError('broker read denied (/opt/tak/CoreConfig.xml): timeout'),
])
def test_an_unreadable_coreconfig_refuses_the_mode(exc):
    # The review's case: TAK Server is here and its CoreConfig cannot be read. Answering
    # "not on Caddy's certificate" would let the switch through and strand an 8446 on
    # Let's Encrypt with no renewal; the guard answers True and the switch is refused.
    assert _guard(_raises(exc)) is True


# --- 3b. MediaMTX and the local CA ------------------------------------------------------------

def test_a_box_with_mediamtx_is_refused():
    sw = _Switch(mediamtx=True)
    body, status = sw({'ssl_mode': 'fqdn', 'fqdn': 'example.org'})
    assert status == 409 and 'MediaMTX' in body['error']
    assert sw.saved == [] and sw.generated == []


@pytest.mark.parametrize('extra,name', [
    ({'remote_assist_enabled': True}, 'EUD Remote Assist'),
    ({'netbird_enabled': True}, 'NetBird'),
    ({'fedhub_deployment': {'deployed': True, 'remote': {'host': 'fh.example.com'}}}, 'Federation Hub'),
])
def test_a_box_with_a_server_side_sign_in_is_refused(extra, name):
    sw = _Switch()
    body, status = sw({'ssl_mode': 'fqdn', 'fqdn': 'example.org', **extra})
    assert status == 409 and name in body['error'] and 'signs users in' in body['error']
    assert sw.saved == [] and sw.generated == []


def test_two_server_side_sign_ins_are_named_together():
    sw = _Switch()
    body, _ = sw({'ssl_mode': 'fqdn', 'fqdn': 'example.org', 'remote_assist_enabled': True,
                  'netbird_enabled': True})
    assert 'EUD Remote Assist and NetBird sign users in' in body['error']


@pytest.mark.parametrize('extra', [
    {'remote_assist_enabled': False, 'netbird_enabled': False},
    {'fedhub_deployment': {'deployed': False, 'remote': {'host': 'fh.example.com'}}},
    {'fedhub_deployment': {'deployed': True, 'remote': {'host': ' '}}},
])
def test_services_not_deployed_do_not_block_the_switch(extra):
    body = _Switch()({'ssl_mode': 'fqdn', 'fqdn': 'example.org', **extra})
    assert body['success'] is True


@pytest.mark.parametrize('route,status_name,name', [
    ('netbird_deploy_api', '_netbird_deploy_status', 'NetBird'),
    ('remote_assist_deploy_api', '_remote_assist_deploy_status', 'EUD Remote Assist'),
    ('fedhub_deploy_api', 'fedhub_deploy_status', 'Federation Hub'),
])
def test_their_deploy_is_refused_on_a_local_ca_box(route, status_name, name):
    started = []
    ns = _load(['_LOCAL_CA_OIDC_DEPLOY_REFUSAL', route],
               jsonify=lambda b: b, load_settings=lambda: {},
               _caddy_local_ca=lambda s: True,
               threading=types.SimpleNamespace(Thread=lambda **kw: types.SimpleNamespace(
                   start=lambda: started.append(kw))),
               # Federation Hub asks its host first (ops #1953), then refuses the mode
               fedhub_upgrade_status={},
               request=types.SimpleNamespace(get_json=lambda silent=False: {}),
               _get_fedhub_deployment_config=lambda s: {},
               _fedhub_host_refusal=lambda cfg: '',
               **{status_name: {}})
    body, status = ns[route]()
    assert status == 409 and name in body['error'] and "own CA" in body['error']
    assert started == []


def _mtx(settings, files=()):
    fake_os = types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: p in files))
    ns = _load(['_mediamtx_deployed'], os=fake_os,
               _get_module_deployment_config=lambda s, k: s.get(k) or {'target_mode': 'local'})
    return ns['_mediamtx_deployed'](settings)


LOCAL_MTX = ('/usr/local/bin/mediamtx', '/usr/local/etc/mediamtx.yml')


@pytest.mark.parametrize('settings,files,expected', [
    ({}, LOCAL_MTX, True),
    ({}, (), False),
    ({}, LOCAL_MTX[:1], False),
    ({'mediamtx_deployment': {'target_mode': 'remote', 'deployed': True,
                              'remote': {'host': '192.0.2.7'}}}, (), True),
    ({'mediamtx_deployment': {'target_mode': 'remote', 'deployed': False,
                              'remote': {'host': '192.0.2.7'}}}, (), False),
    ({'mediamtx_deployment': {'target_mode': 'remote', 'deployed': True,
                              'remote': {'host': ' '}}}, (), False),
])
def test_where_mediamtx_counts(settings, files, expected):
    assert _mtx(settings, files) is expected


def test_mediamtx_is_not_deployed_on_a_local_ca_box():
    started = []
    status = {}
    ns = _load(['_caddy_local_ca', 'mediamtx_deploy_api'],
               mediamtx_deploy_status=status, mediamtx_deploy_log=[],
               detect_modules=lambda fresh=False: {},
               load_settings=lambda: {'ssl_mode': 'internal', 'fqdn': 'example.org'},
               jsonify=lambda b: b,
               threading=types.SimpleNamespace(Thread=lambda **k: started.append(k)),
               request=types.SimpleNamespace(get_json=lambda: {}))
    body, code = ns['mediamtx_deploy_api']()
    assert code == 409 and 'own CA' in body['error']
    assert started == [] and status == {}


# --- 3c. the certificate lookup never answers with the local CA's folder -----------------------

STORE = '/var/lib/caddy/.local/share/caddy/certificates'
LE = 'acme-v02.api.letsencrypt.org-directory'
ZEROSSL = 'acme.zerossl.com-v2-DV90'


def _lookup(find_out, domain='takserver.example.org', expired=()):
    def run(argv, **kw):
        return types.SimpleNamespace(stdout=find_out, returncode=0)
    ns = _load(['CADDY_LOCAL_ISSUER_DIR', '_caddy_is_local_ca_dir', '_caddy_acme_cert_base'],
               os=os, subprocess=types.SimpleNamespace(run=run), _sudo_wrap=lambda a: a,
               CADDY_CERT_STORE=STORE, CADDY_LE_ISSUER_DIR=LE,
               _caddy_configured_issuer_dir=lambda: LE,
               _caddy_cert_not_expired=lambda p: p not in expired)
    return ns['_caddy_acme_cert_base'](domain)


def _row(ts, issuer, dom='takserver.example.org'):
    return f'{ts} {STORE}/{issuer}/{dom}/{dom}.crt\n'


def test_a_local_only_cert_is_not_taken_for_8446():
    # The review's case: a box deployed with its own CA is switched to automatic. The only
    # certificate for the TAK Server name is the local CA's. The lookup used to return that
    # folder (one row = that row), and the 8446 re-wire put a 12-hour certificate on TAK.
    # Now it answers with Let's Encrypt's folder, where the re-wire waits for a real one.
    assert _lookup(_row(200.0, 'local')) == f'{STORE}/{LE}'


def test_an_expired_lets_encrypt_cert_does_not_hand_over_to_the_local_ca():
    out = _row(300.0, 'local') + _row(100.0, LE)
    assert _lookup(out, expired={f'{STORE}/{LE}/takserver.example.org/takserver.example.org.crt'}) \
        == f'{STORE}/{LE}'


def test_zerossl_still_wins_over_the_local_ca():
    assert _lookup(_row(300.0, 'local') + _row(200.0, ZEROSSL)) == f'{STORE}/{ZEROSSL}'


def test_without_a_domain_the_local_folder_is_skipped():
    assert _lookup(f'{STORE}/local\n', domain=None) == f'{STORE}/{LE}'
    assert _lookup(f'{STORE}/local\n{STORE}/{ZEROSSL}\n', domain=None) == f'{STORE}/{ZEROSSL}'


# --- 4. 8446 keeps TAK Server's own certificate ---------------------------------------------

def _first_statements(name):
    body = [n for n in _node(name).body
            if not (isinstance(n, ast.Expr) and isinstance(getattr(n, 'value', None), ast.Constant))]
    return [n for n in body if not isinstance(n, ast.Import)]


def test_the_8446_install_stands_down():
    guards = [n for n in _first_statements('install_le_cert_on_8446')[:2] if isinstance(n, ast.If)]
    local = [g for g in guards if ast.unparse(g.test) == '_caddy_local_ca(load_settings())']
    assert local and ast.unparse(local[0].body[-1].value) == 'False'


def test_the_deploy_does_not_wait_for_a_certificate():
    handed = []
    ns = _load(['_install_le_cert_on_8446_at_deploy'],
               install_le_cert_on_8446=lambda h, log, wait_for_cert=True: False,
               load_settings=lambda: {'ssl_mode': 'internal'},
               _le8446_install_when_issued=lambda log: handed.append(1))
    assert ns['_install_le_cert_on_8446_at_deploy']('takserver.example.org', lambda m: None) is False
    assert handed == []


def test_the_daily_heal_stands_down():
    try_node = next(n for n in _node('_selfheal_takserver_le_cert').body if isinstance(n, ast.Try))
    first = try_node.body[0]
    assert isinstance(first, ast.If) and ast.unparse(first.test) == '_caddy_local_ca(load_settings())'
    assert isinstance(first.body[-1], ast.Return)


OWN_CA_LE = ('<Configuration><connector port="8443" _name="https"/><connector port="8446" clientAuth="false" '
             '_name="LetsEncrypt" keystore="JKS" keystoreFile="certs/files/takserver-le.jks" keystorePass="pw" '
             'enableAdminUI="true" enableWebtak="false" enableNonAdminUI="false"/></Configuration>')
OWN_CA_BACK = ('<Configuration><connector port="8443" _name="https"/><connector port="8446" clientAuth="false" '
               '_name="cert_https" enableAdminUI="true" enableWebtak="false" enableNonAdminUI="false"/>'
               '</Configuration>')
RENEWAL = ('/r/takserver-cert-renewal.service', '/r/takserver-cert-renewal.timer', '/r/renew.sh')


def _sh(*argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True, check=True, **kw).stdout


def _ca(d, name, issuer=None, days='7'):
    """A certificate and key: a root (no issuer), an intermediate or a leaf."""
    key, crt = d / f'{name}.key', d / f'{name}.crt'
    _sh('openssl', 'ecparam', '-genkey', '-name', 'prime256v1', '-noout', '-out', str(key))
    _sh('openssl', 'req', '-new', '-key', str(key), '-subj', f'/CN={name}', '-out', str(d / 'csr'))
    ext = d / 'ext'
    ext.write_text('basicConstraints=critical,CA:' + ('FALSE' if name.startswith('leaf') else 'TRUE'))
    sign = (['-CA', str(d / f'{issuer}.crt'), '-CAkey', str(d / f'{issuer}.key'), '-CAcreateserial'] if issuer
            else ['-signkey', str(key)])
    _sh('openssl', 'x509', '-req', '-in', str(d / 'csr'), '-days', days, '-extfile', str(ext), '-out', str(crt), *sign)
    return crt.read_text()


class Tak:
    """The daily heal in own-CA mode, on a box of fakes: CoreConfig, the renewal's files, calls."""

    def __init__(self, tmp_path, config, chain='', root='', container=False, stops=True, starts=True, sees=True,
                 renewal=RENEWAL):
        (tmp_path / 'tak').mkdir()
        self.path = str(tmp_path / 'tak' / 'CoreConfig.xml')
        self.files = {self.path: config, '/tak/takserver-le.jks': 'jks', **dict.fromkeys(renewal, 'x')}
        self.calls, self.logs, self.up = [], [], True

        def run(argv, **kw):
            if argv[0] == 'openssl':
                return subprocess.run(argv, **kw)
            if 'keytool' in argv:       # the keystore is only for the tak account; its password goes on stdin
                assert argv[:4] == (['docker', 'exec', '-i', 'takserver'] if container
                                    else ['runuser', '-u', 'tak', '--']) and kw['input'] == 'pw\n'
            else:
                self.calls.append(' '.join(argv))
            if argv[:2] == ['rm', '-f']:
                self.files.pop(argv[2], None)
            if argv == ['systemctl', 'stop', 'takserver'] and self.up and stops:
                self.files[self.path], self.up = config, False      # it writes its running config as it stops
            rc = 0
            if argv[0] == 'test':       # sees=False: the folder may not be searched
                self.calls.pop()
                rc = 2 if not sees else 0 if argv[1] == '-d' or argv[2] in self.files else 1
            if argv in (['systemctl', 'start', 'takserver'], ['docker', 'restart', 'takserver']):
                self.up, rc = starts, 0 if starts else 1
            out = chain if 'keytool' in argv else ('active' if self.up else 'inactive') if 'is-active' in argv else ''
            return types.SimpleNamespace(returncode=rc, stdout=out, stderr='')

        def read(p):
            if isinstance(self.files[p], Exception):
                raise self.files[p]
            return self.files[p]

        self.write = lambda p, c, atomic=None: self.files.__setitem__(p, c)
        self.ns = _load(
            ['_selfheal_takserver_le_cert'],
            os=types.SimpleNamespace(remove=os.remove, path=types.SimpleNamespace(
                exists=lambda p: p in self.files or os.path.isdir(p), basename=os.path.basename, dirname=os.path.dirname, lexists=lambda p: p in self.files)),
            subprocess=types.SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired),
            time=types.SimpleNamespace(sleep=lambda s: None),
            load_settings=lambda: {}, _caddy_local_ca=lambda s: True, _caddy_local_ca_root=lambda: root,
            CORECONFIG_PATH=self.path, LE_JKS='/tak/takserver-le.jks', TAK_CONTAINER='takserver',
            LE_RENEW_UNIT=RENEWAL[0], LE_RENEW_SCRIPT=RENEWAL[2], LE_RENEW_SCRIPT_OLD='/r/old.sh',
            _get_tak_cert_password=lambda s: 'pw', _tak_is_container=lambda: container,
            _tak_reap_aux_jvms=lambda log: self.calls.append('reap'),
            _sudo_wrap=lambda a: a, _read_priv=read, _write_priv=lambda *a, **kw: self.write(*a, **kw),
            _write_coreconfig_copy=self.files.__setitem__,
            _run_priv_chain=lambda cmds, mode: [run(c) for c in cmds])

    def heal(self):
        self.calls.clear()
        self.logs.clear()
        assert self.ns['_selfheal_takserver_le_cert'](self.logs.append) is None
        return [c for c in self.calls if c.endswith(' takserver') and 'is-active' not in c]


@pytest.fixture(scope='module')
def own_ca(tmp_path_factory):
    """This server's own CA: its root, and a leaf with its intermediate as the keystore lists them."""
    d = tmp_path_factory.mktemp('ca')
    root = _ca(d, 'root')
    inter = _ca(d, 'inter', 'root')
    return types.SimpleNamespace(root=root, chain='Certificate[1]:\n' + _ca(d, 'leaf', 'inter') + inter)


@pytest.mark.parametrize('container,restart', [
    (False, ['systemctl stop takserver', 'systemctl start takserver']), (True, ['docker restart takserver'])])
def test_a_leaf_of_the_own_ca_leaves_8446(tmp_path, own_ca, container, restart):
    # An older console, after a rollback, puts it there: it lasts 12 hours and nothing renews it.
    tak = Tak(tmp_path, OWN_CA_LE, own_ca.chain, own_ca.root, container)
    assert tak.heal() == restart
    assert tak.files[tak.path] == OWN_CA_BACK
    # Nothing puts it back, and no old keystore is left for Guard Dog to report as expired.
    assert not [p for p in RENEWAL + ('/tak/takserver-le.jks',) if p in tak.files]
    # A renewal running now would restart TAK in the middle of this.
    assert tak.calls.index('systemctl stop takserver-cert-renewal.service') < tak.calls.index(restart[0])
    assert tak.files[tak.path + '.bak-le'] == OWN_CA_LE
    assert tak.heal() == [] and tak.calls == [] and tak.logs == []


def test_the_own_ca_check_is_as_of_the_leafs_issue(tmp_path, own_ca, monkeypatch):
    # It lives for 12 hours, so by the time the box moves forward it has often expired.
    import atak_trust
    asked = []
    monkeypatch.setattr(atak_trust, '_verify', lambda leaf, rest, ca, at: (asked.append(at), (True, ''))[1])
    tak = Tak(tmp_path, OWN_CA_LE, own_ca.chain, own_ca.root)
    assert tak.heal() and tak.files[tak.path] == OWN_CA_BACK
    leaf = own_ca.chain.split('\n', 1)[1]
    start = _sh('openssl', 'x509', '-noout', '-startdate', input=leaf).strip().split('=')[1]
    assert asked == [ssl.cert_time_to_seconds(start) + 60]


def test_a_keystore_the_console_cannot_see_is_not_taken_for_gone(tmp_path):
    # It may be a real Let's Encrypt or uploaded one.
    tak = Tak(tmp_path, OWN_CA_LE, sees=False)
    del tak.files['/tak/takserver-le.jks']
    assert tak.heal() == [] and tak.files[tak.path] == OWN_CA_LE
    assert 'nothing renews it' in tak.logs[0]


def test_tak_runs_before_the_old_keystore_goes(tmp_path, own_ca):
    # A console killed in between finds nothing left to repair, so TAK must be up by then.
    tak = Tak(tmp_path, OWN_CA_LE, own_ca.chain, own_ca.root)
    tak.heal()
    order = [tak.calls.index(c) for c in ('systemctl stop takserver', 'reap', 'systemctl start takserver',
                                          'rm -f /tak/takserver-le.jks')]
    assert order == sorted(order)


def test_a_stop_that_times_out_changes_nothing(tmp_path, own_ca):
    tak = Tak(tmp_path, OWN_CA_LE, own_ca.chain, own_ca.root)

    def slow(log, timeout):
        raise subprocess.TimeoutExpired('stop', timeout)
    tak.ns['_tak_stop_and_reap'] = slow
    assert tak.heal() == ['systemctl start takserver'] and tak.files[tak.path] == OWN_CA_LE
    assert 'did not stop' in tak.logs[-1]


def test_a_config_without_the_connector_after_the_stop_is_not_changed(tmp_path, own_ca):
    tak = Tak(tmp_path, OWN_CA_LE, own_ca.chain, own_ca.root)
    tak.ns['_tak_stop_and_reap'] = lambda log, timeout: (setattr(tak, 'up', False),
                                                         tak.files.__setitem__(tak.path, '<Configuration/>'))
    tak.heal()
    assert tak.up and tak.files[tak.path] == '<Configuration/>' and '/tak/takserver-le.jks' in tak.files
    assert 'no 8446 connector' in tak.logs[-1]


def test_a_console_killed_after_the_stop_leaves_no_stopped_tak(tmp_path, own_ca):
    tak = Tak(tmp_path, OWN_CA_LE, own_ca.chain, own_ca.root)

    def killed(s):
        raise KeyboardInterrupt
    tak.ns['time'].sleep = killed
    with pytest.raises(KeyboardInterrupt):
        tak.heal()
    assert not tak.up
    tak.ns['time'].sleep = lambda s: None
    tak.heal()
    assert tak.up and tak.files[tak.path] == OWN_CA_BACK


def test_a_tak_server_that_does_not_stop_is_not_changed(tmp_path, own_ca):
    # It would write its old config back later, naming a keystore that is gone.
    tak = Tak(tmp_path, OWN_CA_LE, own_ca.chain, own_ca.root, stops=False)
    assert tak.heal()[-1] == 'systemctl start takserver'
    assert tak.files[tak.path] == OWN_CA_LE and '/tak/takserver-le.jks' in tak.files
    assert 'did not stop' in tak.logs[-1]


def test_a_keystore_something_else_uses_is_kept(tmp_path, own_ca):
    config = OWN_CA_LE.replace('</Conf', '<security><tls keystoreFile="certs/files/takserver-le.jks"/></security></Conf')
    tak = Tak(tmp_path, config, own_ca.chain, own_ca.root)
    tak.heal()
    assert '_name="cert_https"' in tak.files[tak.path] and '/tak/takserver-le.jks' in tak.files
    assert tak.heal() == [] and len(tak.logs) == 1 and 'not as the 8446 certificate' in tak.logs[0]


def test_a_missing_keystore_puts_8446_back_too(tmp_path):
    # TAK's API does not start without it, and here nothing can make it again.
    tak = Tak(tmp_path, OWN_CA_LE)
    del tak.files['/tak/takserver-le.jks']
    tak.heal()
    assert tak.files[tak.path] == OWN_CA_BACK and tak.up


@pytest.mark.parametrize('container', [False, True])
def test_a_start_that_fails_is_said(tmp_path, own_ca, container):
    tak = Tak(tmp_path, OWN_CA_LE, own_ca.chain, own_ca.root, container, starts=False)
    tak.heal()
    assert 'was not started again' in tak.logs[-1] and not any('✓' in m for m in tak.logs)


def test_a_lets_encrypt_or_uploaded_leaf_is_only_warned_about(tmp_path, own_ca):
    other = _ca(tmp_path, 'root2') and _ca(tmp_path, 'leaf2', 'root2')
    tak = Tak(tmp_path, OWN_CA_LE, other, own_ca.root)
    before = dict(tak.files)
    assert tak.heal() == [] and tak.calls == [] and tak.files == before
    assert len(tak.logs) == 1 and 'nothing renews it' in tak.logs[0]


@pytest.mark.parametrize('chain,root', [('', 'own'), ('own', ''), ('-----BEGIN CERTIFICATE-----\nx', 'own')])
def test_a_leaf_that_cannot_be_told_is_only_warned_about(tmp_path, own_ca, chain, root):
    tak = Tak(tmp_path, OWN_CA_LE, own_ca.chain if chain == 'own' else chain, own_ca.root if root else '')
    assert tak.heal() == [] and tak.files[tak.path] == OWN_CA_LE
    assert len(tak.logs) == 1 and 'nothing renews it' in tak.logs[0]


def test_an_8446_on_taks_own_certificate_is_left_alone(tmp_path):
    tak = Tak(tmp_path, OWN_CA_BACK, renewal=())
    before = dict(tak.files)
    assert tak.heal() == [] and tak.calls == [] and tak.logs == [] and tak.files == before


def test_a_renewal_left_behind_goes_without_a_restart(tmp_path):
    # 8446 put back by hand: the timer would still restart TAK every day.
    tak = Tak(tmp_path, OWN_CA_BACK)
    assert tak.heal() == [] and not [p for p in RENEWAL if p in tak.files]
    assert len(tak.logs) == 1 and 'removed the daily certificate renewal' in tak.logs[0]


def test_a_config_that_cannot_be_read_is_left_alone(tmp_path):
    tak = Tak(tmp_path, OSError('denied'))
    assert tak.heal() == [] and tak.calls == []
    assert len(tak.logs) == 1 and 'denied' in tak.logs[0]


def test_no_config_yet_is_quiet(tmp_path):
    assert Tak(tmp_path, FileNotFoundError()).heal() == []


def test_a_keystore_on_another_connector_keeps_its_renewal(tmp_path):
    tak = Tak(tmp_path, OWN_CA_LE.replace('_name="LetsEncrypt"', '_name="cert_https"'))
    assert tak.heal() == [] and all(p in tak.files for p in RENEWAL)
    assert 'nothing renews it' in tak.logs[0]


@pytest.mark.parametrize('fails', [True, False])
def test_a_write_that_did_not_land_is_said_and_tak_starts_again(tmp_path, own_ca, fails):
    tak = Tak(tmp_path, OWN_CA_LE, own_ca.chain, own_ca.root)

    atomics = []

    def write(p, c, atomic=None):
        atomics.append(atomic)
        if fails:
            raise OSError('no space left')
    tak.write = write
    assert tak.heal() == ['systemctl stop takserver', 'systemctl start takserver'] and tak.up
    assert tak.files[tak.path] == OWN_CA_LE and '/tak/takserver-le.jks' in tak.files
    assert 'was not changed' in tak.logs[-1]
    assert atomics == [True]            # a write that fails halfway must not leave an empty config


def test_the_own_connector_keeps_a_namespace_prefix():
    ns = _load(['_TAK_8446_CONNECTOR_RE', '_TAK_8446_UI_DEFAULTS', '_tak_8446_ui_flags', '_tak_8446_own_connector'])
    assert ns['_tak_8446_own_connector'](OWN_CA_LE.replace('<connector', '<ns0:connector')).startswith(
        '<ns0:connector port="8446" ')


@pytest.mark.parametrize('local_ca', [True, False])
def test_an_8446_install_rechecks_the_mode_before_it_patches(local_ca):
    logs = []
    ns = _load(['_8446_local_ca_since_start'], load_settings=lambda: {},
               _caddy_local_ca=lambda s: local_ca)
    assert ns['_8446_local_ca_since_start'](logs.append) is local_ca
    assert bool(logs) is local_ca


@pytest.mark.parametrize('name,before', [
    ('install_le_cert_on_8446', "subprocess.run(_sudo_wrap(['systemctl', 'stop', 'takserver'])"),
    ('_install_le_cert_on_8446_container', '_TAK_8446_CONNECTOR_RE.sub('),
])
def test_both_8446_installs_recheck_before_they_touch_tak(name, before):
    src = _src(name)
    assert src.index('if _8446_local_ca_since_start(log_fn):') < src.index(before)


def test_no_expiry_countdown():
    ns = _load(['_caddy_local_ca', '_caddy_letsencrypt_days_left'])
    assert ns['_caddy_letsencrypt_days_left']({'ssl_mode': 'internal'}) is None


# --- 5. the root ---------------------------------------------------------------------------

def _root_pem(tmp_path):
    if not shutil.which('openssl'):
        pytest.skip('openssl is not installed')
    key, crt = tmp_path / 'k.pem', tmp_path / 'c.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                    '-nodes', '-keyout', str(key), '-out', str(crt), '-days', '3650',
                    '-subj', '/CN=infra-TAK local root CA (tak.example.com)'],
                   check=True, capture_output=True)
    return crt.read_text()


class _Resp:
    def __init__(self, body):
        self.body, self.headers = body, {}


def _root_routes(pem, settings):
    def _read_priv(path):
        if pem is None:
            raise FileNotFoundError(path)
        return 'caddy wrote this\n' + pem
    return _load(['CADDY_LOCAL_CA_ROOT', '_LOCAL_CA_NAME_RE', '_caddy_local_ca', '_caddy_local_ca_root',
                  'caddy_local_ca_info', 'caddy_local_ca_root_download'],
                 subprocess=subprocess, _read_priv=_read_priv, load_settings=lambda: settings,
                 jsonify=lambda b: b, make_response=_Resp)


def test_the_roots_details(tmp_path):
    pem = _root_pem(tmp_path)
    info = _root_routes(pem, {'ssl_mode': 'internal'})['caddy_local_ca_info']()
    assert info['present'] and info['active']
    assert 'infra-TAK local root CA (tak.example.com)' in info['subject']
    assert re.fullmatch(r'([0-9A-F]{2}:){31}[0-9A-F]{2}', info['sha256'])
    assert info['not_after']


def test_no_root_yet():
    ns = _root_routes(None, {'ssl_mode': 'internal'})
    assert ns['caddy_local_ca_info']() == {'present': False, 'active': True}
    body, status = ns['caddy_local_ca_root_download']()
    assert status == 404


@pytest.mark.parametrize('fqdn,name', [('tak.example.com', 'tak.example.com-root-ca.crt'),
                                       ('x"; evil', 'infratak-root-ca.crt'), ('', 'infratak-root-ca.crt')])
def test_the_download_is_the_root_only(tmp_path, fqdn, name):
    pem = _root_pem(tmp_path)
    resp = _root_routes(pem, {'ssl_mode': 'internal', 'fqdn': fqdn})['caddy_local_ca_root_download']()
    assert resp.body.startswith('-----BEGIN CERTIFICATE-----') and 'caddy wrote this' not in resp.body
    assert resp.headers['Content-Disposition'] == f'attachment; filename="{name}"'
    assert resp.headers['Content-Type'] == 'application/x-x509-ca-cert'


def test_the_routes_need_a_login():
    for name in ('caddy_local_ca_info', 'caddy_local_ca_root_download'):
        assert 'login_required' in [ast.unparse(d) for d in _node(name).decorator_list]


# --- 6. the other places that sort the modes ------------------------------------------------

def test_caddys_ports_are_opened_for_the_local_ca():
    assert "in ('fqdn', 'custom', 'internal'):\n            _fw_allow(_caddy_http_port(_s), 'tcp')" in _src('_startup_ensure_console_ports')


def _ca_and_leaf(tmp, host):
    if not shutil.which('openssl'):
        pytest.skip('openssl is not installed')

    def run(*a):
        subprocess.run(list(a), check=True, capture_output=True, cwd=tmp)
    run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
        '-keyout', 'ca.key', '-out', 'ca.crt', '-days', '2', '-subj', '/CN=test local root',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    run('openssl', 'req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
        '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', f'/CN={host}')
    # Python 3.13+ verifies with VERIFY_X509_STRICT, which wants the key identifiers and the
    # root's key usage that Caddy's own certificates carry.
    (tmp / 'ext').write_text(f'subjectAltName=DNS:{host}\n'
                             'authorityKeyIdentifier=keyid,issuer\n'
                             'subjectKeyIdentifier=hash\n')
    run('openssl', 'x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key',
        '-CAcreateserial', '-out', 'leaf.crt', '-days', '1', '-extfile', 'ext')
    return (tmp / 'ca.crt').read_text()


@pytest.fixture
def local_ca_site(tmp_path):
    root = _ca_and_leaf(tmp_path, 'a.example.org')
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(str(tmp_path / 'leaf.crt'), str(tmp_path / 'leaf.key'))
    lsock = socket.socket()
    lsock.bind(('127.0.0.1', 0))
    lsock.listen(5)
    stop = threading.Event()

    def serve():
        lsock.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = lsock.accept()
            except OSError:
                continue
            try:
                with sctx.wrap_socket(c, server_side=True):
                    pass
            except Exception:
                pass
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield lsock.getsockname()[1], root
    stop.set()
    t.join(2)
    lsock.close()


def _serves(port, root, host='a.example.org'):
    ns = _load(['_caddy_serves_cert'], ssl=ssl, socket=socket,
               _caddy_https_port=lambda s=None: port, _caddy_local_ca_root=lambda: root)
    return ns['_caddy_serves_cert'](host, {'ssl_mode': 'internal'}, timeout=3)


def test_the_local_cert_check_verifies_against_the_local_root(local_ca_site, tmp_path):
    port, root = local_ca_site
    assert _serves(port, root) == (True, '')
    ok, detail = _serves(port, root, host='b.example.org')            # wrong name
    assert not ok and detail
    other = tmp_path / 'other'
    other.mkdir()
    ok, detail = _serves(port, _ca_and_leaf(other, 'a.example.org'))  # another CA's root
    assert not ok and detail


def test_no_root_yet_is_not_a_served_certificate(local_ca_site):
    port, _root = local_ca_site
    ok, detail = _serves(port, '')
    assert not ok and 'own CA' in detail


def test_the_ldap_outpost_waives_an_untrusted_chain_as_for_a_custom_cert():
    assert "not in ('custom', 'internal')" in _src('_ldap_outpost_fqdn_precheck')


def test_the_authentik_deploy_asks_caddy_with_the_local_ca():
    # Its own TLS wait trusts only the system roots, which never hold this CA: in this mode it
    # asks Caddy against the local root instead (_caddy_serves_cert, tested above).
    src = _src('run_authentik_deploy')
    branch = src.index('if _ak_tls_host and _caddy_local_ca(settings):')
    assert src.index('_caddy_wait_for_cert(_ak_tls_hostname, settings', branch) < src.index(
        'elif _ak_tls_host:', branch) < src.index('ssl.create_default_context()', branch)


def test_the_hardening_report_names_it():
    ns = _load(['_hardening_tls_posture'])
    text, status = ns['_hardening_tls_posture']({'ssl_mode': 'internal'})
    assert status == 'warn' and "own CA" in text


# --- 7. the page --------------------------------------------------------------------------

def test_the_page_offers_the_mode():
    assert '<input type="radio" name="setup-ssl-mode" value="internal"' in PAGE
    assert '<input type="radio" name="ssl-mode" value="internal"' in PAGE
    assert "ssl_mode:'internal'" in PAGE                             # the setup deploy
    assert "body:JSON.stringify({mode:'internal'})" in PAGE         # the switch
    assert 'href="/api/caddy/local-ca/root.crt"' in PAGE
    assert PAGE.count("Cert: {% if settings.get('ssl_mode') == 'internal' %}this server's own CA") == 2
    assert "{% elif settings.get('ssl_mode') == 'internal' %}With this server's own CA nothing is asked" in PAGE


def test_the_switch_warns_about_hsts_and_does_not_reload_into_it():
    js = PAGE[PAGE.index('async function applyLocalCa()'):]
    js = js[:js.index('\n}\n')]
    assert 'HSTS' in js and 'ACME_IP_URL' in js
    # The reload only on a bare IP; on a name the root and the IP address are offered.
    assert js.index('location.hostname') < js.index('location.reload()') < js.index("'/api/caddy/local-ca/root.crt'")


# --- 8. a switch that Caddy does not take -------------------------------------------------

@pytest.mark.parametrize('kw', [{'reload_ok': [False, True]}, {'rejected': True}])
def test_a_failed_switch_keeps_the_old_mode(kw):
    sw = _Switch(**kw)
    body, status = sw({'ssl_mode': 'fqdn', 'fqdn': 'example.org'})
    assert status == 500 and 'previous certificate mode is kept' in body['error']
    assert sw.saved[-1]['ssl_mode'] == 'fqdn'               # saved back
    assert sw.generated[-1] == 'fqdn'                       # and the Caddyfile matches it


def test_the_switch_reload_does_not_restart_caddy_on_the_new_file():
    sw = _Switch()
    sw({'ssl_mode': 'fqdn', 'fqdn': 'example.org'})
    assert sw.reloads == [('internal', False)]


def test_a_failed_reload_puts_caddy_back_on_the_old_file():
    sw = _Switch(reload_ok=[False, True])
    body, status = sw({'ssl_mode': 'fqdn', 'fqdn': 'example.org'})
    assert status == 500 and 'previous certificate mode is kept' in body['error']
    # The second reload runs on the old file, and may restart Caddy to get it back.
    assert sw.reloads == [('internal', False), ('fqdn', True)]


def test_a_rejected_caddyfile_is_not_reloaded():
    sw = _Switch(rejected=True)
    sw({'ssl_mode': 'fqdn', 'fqdn': 'example.org'})
    assert sw.reloads == []


def test_caddy_that_takes_neither_file_is_reported():
    sw = _Switch(reload_ok=False)
    body, status = sw({'ssl_mode': 'fqdn', 'fqdn': 'example.org'})
    assert status == 500
    assert 'is kept' not in body['error'] and 'may be stopped' in body['error']
    assert sw.saved[-1]['ssl_mode'] == 'fqdn' and sw.generated[-1] == 'fqdn'


def test_a_failed_save_while_putting_back_is_reported():
    sw = _Switch(reload_ok=[False, True])
    calls = []

    def _save(s):
        calls.append(dict(s))
        if len(calls) == 2:
            raise OSError('No space left on device')
    sw.ns['save_settings'] = _save
    body, status = sw({'ssl_mode': 'fqdn', 'fqdn': 'example.org'})
    assert status == 500 and 'Putting the previous mode back failed too' in body['error']


def test_a_failed_switch_from_no_mode_leaves_none():
    sw = _Switch(reload_ok=[False, True])
    sw({'fqdn': 'example.org'})
    assert 'ssl_mode' not in sw.saved[-1] and sw.generated[-1] is None


def test_the_switch_back_to_automatic_also_rolls_back():
    src = _src('caddy_set_ssl_mode')
    assert "err = _caddy_apply_ssl_mode(settings, 'fqdn')" in src
    assert "settings['ssl_mode'] = 'fqdn'" not in src


# --- 9. caddy validate keeps the CA it makes off the box -----------------------------------

def _w1(verdict, out=''):
    calls = []
    ns = _load(['_w1_caddy_regen'],
               generate_caddyfile=lambda: calls.append('generate'),
               _caddy_validate_config=lambda: (calls.append('validate'), (verdict, out))[1],
               _caddy_reload_checked=lambda timeout: (calls.append('reload'), (True, ''))[1])
    log = []
    return ns['_w1_caddy_regen'](log.append), calls, log


def test_the_hardening_switch_validates_through_the_throwaway_folder():
    # _caddy_validate_config() is the validate with a scratch data folder.
    assert 'subprocess' not in _src('_w1_caddy_regen')
    ok, calls, _ = _w1('ok')
    assert ok is True and calls == ['generate', 'validate', 'reload']


def test_the_hardening_switch_stops_on_a_bad_file():
    ok, calls, log = _w1('bad', 'Error: adapting config: bogus')
    assert ok is False and 'reload' not in calls and 'FAILED' in log[-1]


def test_the_hardening_switch_defers_when_validate_cannot_read():
    ok, calls, log = _w1('unknown', 'open /var/lib/caddy/x.crt: permission denied')
    assert ok is True and calls[-1] == 'reload' and 'inconclusive' in log[0]


FAKE_CADDY = """#!/bin/sh
# Stands in for `caddy validate` with a pki block: it makes the local CA in its storage.
d="${XDG_DATA_HOME:-$HOME/.local/share}/caddy/pki/authorities/local"
mkdir -p "$d" && echo key > "$d/root.key" && echo "$XDG_DATA_HOME" > "$SEEN"
"""


def test_validate_writes_its_ca_to_a_throwaway_folder(tmp_path, monkeypatch):
    bin_dir, home = tmp_path / 'bin', tmp_path / 'home'
    bin_dir.mkdir()
    home.mkdir()
    (bin_dir / 'caddy').write_text(FAKE_CADDY)
    (bin_dir / 'caddy').chmod(0o755)
    seen = tmp_path / 'seen'
    monkeypatch.setenv('PATH', f'{bin_dir}:{os.environ["PATH"]}')
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.setenv('SEEN', str(seen))
    monkeypatch.delenv('XDG_DATA_HOME', raising=False)
    ns = _load(['_caddy_validate_config'], os=os, shutil=shutil, subprocess=subprocess,
               tempfile=tempfile, CADDYFILE_PATH=str(tmp_path / 'Caddyfile'),
               _caddy_acme_env=lambda cfg=None: {}, _caddy_validate_clean=lambda o: o)
    verdict, _out = ns['_caddy_validate_config']()
    assert verdict == 'ok'
    scratch = seen.read_text().strip()
    assert scratch and not scratch.startswith(str(home))
    assert not os.path.exists(scratch)                       # removed afterwards
    assert list(home.iterdir()) == []                        # nothing in the home folder


@pytest.mark.skipif(not shutil.which('caddy'), reason='caddy is not installed')
def test_real_caddy_validate_leaves_no_ca_behind(tmp_path, monkeypatch):
    home = tmp_path / 'home'
    home.mkdir()
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.delenv('XDG_DATA_HOME', raising=False)
    ns = _load(['_caddy_local_ca', '_caddy_local_ca_lines', '_LOCAL_CA_NAME_RE'])
    conf = tmp_path / 'Caddyfile'
    conf.write_text('{\n' + '\n'.join(ns['_caddy_local_ca_lines'](
        {'fqdn': 'lab.example.org'})) + '\n}\nconsole.lab.example.org {\n    respond "ok"\n}\n')
    ns = _load(['_caddy_validate_config'], os=os, shutil=shutil, subprocess=subprocess,
               tempfile=tempfile, CADDYFILE_PATH=str(conf),
               _caddy_acme_env=lambda cfg=None: {}, _caddy_validate_clean=lambda o: o)
    verdict, out = ns['_caddy_validate_config'](timeout=60)
    assert verdict == 'ok', out
    assert not list(home.rglob('*.key'))


# --- 10. the other places that read the mode -----------------------------------------------

def test_dns_rows_do_not_go_red_with_the_local_ca():
    hosts = {'console.example.org': True, 'tak.example.org': True}
    answers = {'console.example.org': (['198.51.100.9'], ''), 'tak.example.org': ([], 'missing')}
    ns = _load(['_caddy_local_ca', '_dns_precheck'], threading=threading, time=__import__('time'),
               DNS_PRECHECK_TIMEOUT=5, _relay_public_ip=lambda s: '',
               _dns_precheck_hosts=lambda s, m: hosts, _box_local_ipv4s=lambda: [],
               _dns_precheck_message=lambda b, sip, relay: 'blocked')
    res = ns['_dns_precheck']({'ssl_mode': 'internal', 'server_ip': '192.0.2.10'}, {},
                              resolve=lambda h: answers[h], local_ips=[])
    assert res['ok'] and res['local_ca'] and not res['custom_cert'] and res['problems'] == []
    assert {r['host']: r['status'] for r in res['hosts']} == {
        'console.example.org': 'front', 'tak.example.org': 'missing'}
    assert 'res.local_ca' in PAGE


def test_an_acme_ca_saved_on_a_local_ca_box_says_it_waits():
    assert 'Caddy uses this certificate authority once you switch back' in _src('caddy_acme_set')


def test_the_device_steps():
    assert 'Certificate Trust Settings' in PAGE                       # iOS: full trust
    assert 'most apps ignore it, ATAK among them' in PAGE             # Android user CAs
    assert 'update-ca-trust' in PAGE and 'update-ca-certificates' in PAGE
