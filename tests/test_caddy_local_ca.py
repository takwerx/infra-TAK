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
     because nothing could keep that certificate renewed;
  4. 8446 is never re-wired onto the CA's hours-long certificates: the install, the
     deploy hand-off and the daily heal all stand down;
  5. the root's details and download read Caddy's root, and the file name stays a name;
  6. every other place that sorts the modes counts 'internal' where it should;
  7. the Caddy page offers the mode in setup and in settings.
"""

import ast
import json
import pathlib
import re
import shutil
import subprocess
import types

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
    """Run the named definitions from app.py in a namespace of fakes. Decorators are
    dropped: routes are called as plain functions."""
    ns.setdefault('re', re)
    for name in names:
        node = _node(name)
        if isinstance(node, ast.FunctionDef):
            node = ast.FunctionDef(**{**node.__dict__, 'decorator_list': []})
        exec(compile(ast.fix_missing_locations(ast.Module(body=[node], type_ignores=[])),
                     'app.py', 'exec'), ns)
    return ns


# --- 1. the global options -----------------------------------------------------------------

def _global(settings, acme=None):
    ns = _load(['_caddy_local_ca', '_caddy_local_ca_lines', '_caddy_global_options_lines'],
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

def test_the_deploy_takes_the_mode():
    src = _src('caddy_deploy')
    assert "elif ssl_mode == 'internal':\n        settings['ssl_mode'] = 'internal'" in src
    assert "if ssl_mode == 'internal' and _tak_8446_on_caddy_cert():" in src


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
    def __init__(self, on_caddy_cert=False, reload_ok=True):
        self.saved, self.generated = [], []
        self.ns = _load(['_caddy_switch_to_local_ca', '_LOCAL_CA_8446_REFUSAL'],
                        jsonify=lambda b: b,
                        _tak_8446_on_caddy_cert=lambda: on_caddy_cert,
                        save_settings=lambda s: self.saved.append(dict(s)),
                        generate_caddyfile=lambda s: self.generated.append(s.get('ssl_mode')),
                        _caddy_reload_checked=lambda timeout: (reload_ok, 'reload failed'))

    def __call__(self, settings):
        return self.ns['_caddy_switch_to_local_ca'](settings)


def test_the_switch_sets_the_mode_and_reloads():
    sw = _Switch()
    body = sw({'ssl_mode': 'fqdn', 'fqdn': 'example.org'})
    assert body['success'] is True
    assert sw.saved[-1]['ssl_mode'] == 'internal' and sw.generated == ['internal']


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


@pytest.mark.parametrize('files,expected', [
    ({'/opt/tak/CoreConfig.xml': f'<Configuration><network>{LE_CONNECTOR}</network></Configuration>'}, True),
    ({'/opt/tak/CoreConfig.xml': f'<Configuration><network>{OWN_CONNECTOR}</network></Configuration>'}, False),
    ({}, False),                                             # no TAK Server here
])
def test_which_8446_is_on_caddys_cert(files, expected):
    def _read_priv(path):
        if path not in files:
            raise FileNotFoundError(path)
        return files[path]
    ns = _load(['_TAK_8446_CONNECTOR_RE', '_tak_8446_connector_has_le', '_tak_8446_on_caddy_cert'],
               _read_priv=_read_priv)
    assert ns['_tak_8446_on_caddy_cert']() is expected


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
    assert isinstance(first.body[0], ast.Return)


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
    return _load(['CADDY_LOCAL_CA_ROOT', '_caddy_local_ca', '_caddy_local_ca_root',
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


def test_the_local_cert_check_does_not_need_the_box_to_trust_it():
    assert "in ('custom', 'internal')" in _src('_caddy_serves_cert')


def test_the_ldap_outpost_waives_an_untrusted_chain_as_for_a_custom_cert():
    assert "not in ('custom', 'internal')" in _src('_ldap_outpost_fqdn_precheck')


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
