# SPDX-License-Identifier: AGPL-3.0-or-later
"""Federation Hub web ports 9100/8446: Caddy checks the hub's certificate (ops #3006).

The Federation Hub block of generate_caddyfile() and the helpers it calls are cut out of app.py and
run, so the code under test is the shipped text. The hub is a local TLS server with certificates
made by openssl the way the hub's makeCert.sh makes them (one name, leaf followed by the CA).

The tests that send a request through Caddy need a caddy binary (CADDY_BIN or PATH).
"""
import ast
import http.client
import http.server
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import textwrap
import threading
import time
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import app_ns  # noqa: E402

_APP = (pathlib.Path(__file__).resolve().parent.parent / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(_APP)
_HELPERS = ('_fedhub_ui_served_chain', '_fedhub_ui_cert_name', '_fedhub_ui_tls_pin',
            '_fedhub_ui_tls_refresh')
HUB_HOST = '203.0.113.7'
HUB_NAME = 'fedhub-box'
CADDY = os.environ.get('CADDY_BIN') or shutil.which('caddy')
needs_caddy = pytest.mark.skipif(not CADDY, reason='no caddy binary')


def _openssl(*args, cwd):
    subprocess.run(['openssl', *args], cwd=cwd, check=True, capture_output=True)


def _ca(d, name):
    _openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', f'{name}.key',
             '-out', f'{name}.pem', '-days', '30', '-subj', f'/CN={name}', cwd=d)


def _leaf(d, name, ca, san, expired=False):
    (d / f'{name}.ext').write_text(f'subjectAltName=DNS.1:{san}\n' if san else 'basicConstraints=CA:false\n')
    _openssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', f'{name}.key', '-out', f'{name}.csr',
             '-subj', f'/CN={HUB_NAME}', cwd=d)
    if expired:
        # `ca` takes past dates on every OpenSSL; `x509 -days -1` does not
        (d / 'ca.cnf').write_text('[ca]\ndefault_ca=c\n[c]\ndatabase=index.txt\nnew_certs_dir=.\n'
                                  'serial=serial\ndefault_md=sha256\npolicy=p\n[p]\ncommonName=supplied\n')
        (d / 'index.txt').write_text('')
        (d / 'serial').write_text('1000\n')
        _openssl('ca', '-batch', '-notext', '-config', 'ca.cnf', '-cert', f'{ca}.pem', '-keyfile', f'{ca}.key',
                 '-in', f'{name}.csr', '-out', f'{name}.crt', '-startdate', '20200101000000Z',
                 '-enddate', '20200102000000Z', '-extfile', f'{name}.ext', cwd=d)
    else:
        _openssl('x509', '-req', '-in', f'{name}.csr', '-CA', f'{ca}.pem', '-CAkey', f'{ca}.key',
                 '-CAcreateserial', '-out', f'{name}.crt', '-days', '730', '-extfile', f'{name}.ext', cwd=d)
    (d / f'{name}.chain').write_text((d / f'{name}.crt').read_text() + (d / f'{ca}.pem').read_text())


@pytest.fixture(scope='module')
def certs(tmp_path_factory):
    d = tmp_path_factory.mktemp('certs')
    _ca(d, 'hubca')
    _ca(d, 'otherca')
    _leaf(d, 'good', 'hubca', HUB_NAME)
    _leaf(d, 'wrong_name', 'hubca', 'some-other-box')
    _leaf(d, 'wrong_ca', 'otherca', HUB_NAME)
    _leaf(d, 'expired', 'hubca', HUB_NAME, expired=True)
    _leaf(d, 'no_name', 'hubca', '')
    return d


class _Server(http.server.ThreadingHTTPServer):
    def handle_error(self, *a):
        pass


class _Hub:
    """An HTTPS server that stands in for the hub; `serve(name)` changes its certificate."""

    def __init__(self, certs):
        self.certs = certs

        class Page(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header('Content-Length', '3')
                self.end_headers()
                self.wfile.write(b'hub')

            def log_message(self, *a):
                pass

        self.page = Page
        self.server = None
        self.port = 0

    def serve(self, name):
        self.stop()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(self.certs / f'{name}.chain', self.certs / f'{name}.key')
        self.server = _Server(('127.0.0.1', self.port), self.page)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


@pytest.fixture
def hub(certs):
    h = _Hub(certs)
    yield h
    h.stop()


def _cfg(port=9100, host=HUB_HOST):
    return {'target_mode': 'remote', 'web_ui_port': port, 'remote': {'host': host}}


def _clock(sleep=time.sleep):
    """The `time` the code under test sees, so a test can change `sleep` without touching the module."""
    return types.SimpleNamespace(time=time.time, sleep=sleep)


def _ns(tmp_path, hub=None, trust_pool=True):
    reads = []

    def module_run(cfg, cmd, timeout=120):
        reads.append(cmd)
        if hub is None or hub.server is None:
            return False, ''
        # the hub is this test's server; macOS has no `timeout` command
        cmd = cmd.replace('timeout 10 ', '').replace(f':{cfg["web_ui_port"]} ', f':{hub.port} ')
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, r.stdout

    def write_priv(path, content, perm=None):
        pathlib.Path(path).write_text(content)

    # only the names this app.py has, so that on the old code the tests fail on what Caddy does
    have = app_ns.default_index().names
    return app_ns.load(*[n for n in _HELPERS if n in have], reads=reads, time=_clock(),
                       CONFIG_DIR=str(tmp_path), _FEDHUB_UI_CA_PATH=str(tmp_path / 'fedhub-ca-{}.pem'),
                       _module_run=module_run, _write_priv=write_priv,
                       _caddy_supports_trust_pool=lambda: trust_pool)


def _site(ns, cfg):
    """The Federation Hub lines generate_caddyfile() writes, with no Authentik."""
    inside = _APP.index("        fhcfg = _get_fedhub_deployment_config(settings)\n        fh_remote")
    start = _APP.rindex("    fedhub = modules.get('fedhub', {})\n", 0, inside)
    end = _APP.index("    ct_mod = modules.get('cesium_tiles', {})", start)
    lines = []
    ns.update({'modules': {'fedhub': {'installed': True}}, 'settings': {}, 'lines': lines,
               'sd': {'fedhub': 'fedhub.example.org'}, 'ak': {},
               '_get_fedhub_deployment_config': lambda s: cfg,
               '_caddy_https_port': lambda s: 443, 'CADDY_HTTPS_PORT_DEFAULT': 443,
               '_get_service_alias': lambda s, k: '', '_emit_alias_redirect': lambda *a: None})
    exec(compile(textwrap.dedent(_APP[start:end]), 'app.py:fedhub-site', 'exec'), ns)
    return '\n'.join(lines)


# ── the Caddyfile ──

@pytest.mark.parametrize('port', [9100, 8446])
def test_the_hub_site_checks_the_certificate(tmp_path, hub, port):
    hub.serve('good')
    ns = _ns(tmp_path, hub)
    site = _site(ns, _cfg(port))
    assert 'tls_insecure_skip_verify' not in site
    assert f'tls_server_name {HUB_NAME}' in site
    ca_path = re.search(r'tls_trust_pool file (\S+)', site).group(1)
    assert pathlib.Path(ca_path).read_text().strip() == (hub.certs / 'hubca.pem').read_text().strip()


def test_an_older_caddy_gets_the_older_directive(tmp_path, hub):
    hub.serve('good')
    site = _site(_ns(tmp_path, hub, trust_pool=False), _cfg())
    assert 'tls_trusted_ca_certs ' in site and 'tls_trust_pool' not in site


def test_a_hub_that_does_not_answer_never_turns_the_check_off(tmp_path, hub):
    site = _site(_ns(tmp_path, hub), _cfg())
    assert '        tls\n' in site
    assert 'tls_insecure_skip_verify' not in site and 'tls_server_name' not in site


def test_the_http_port_is_unchanged_and_reads_nothing(tmp_path, hub):
    hub.serve('good')
    ns = _ns(tmp_path, hub)
    site = _site(ns, _cfg(8080))
    assert f'reverse_proxy http://{HUB_HOST}:8080' in site and 'tls' not in site.split('transport http')[1]
    assert ns['reads'] == []


@pytest.mark.parametrize('cfg', [_cfg(host=''), {**_cfg(), 'target_mode': 'local'}, {}, _cfg(8080)])
def test_no_pin_for_a_hub_that_is_not_a_remote_https_one(tmp_path, hub, cfg):
    ns = _ns(tmp_path, hub)
    assert ns['_fedhub_ui_tls_pin'](cfg, refresh=True) is None
    assert ns['reads'] == []


def test_a_certificate_with_no_name_gives_no_pin(tmp_path, hub):
    hub.serve('no_name')
    assert _ns(tmp_path, hub)['_fedhub_ui_tls_pin'](_cfg()) is None


@pytest.mark.parametrize('san', ['bad name', 'a{b}', '*.example.org', ''])
def test_only_a_plain_name_reaches_the_caddyfile(tmp_path, monkeypatch, san):
    ns = _ns(tmp_path)
    out = f'X509v3 Subject Alternative Name: \n    DNS:{san}\n'
    monkeypatch.setattr(subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(a, 0, out, ''))
    assert ns['_fedhub_ui_cert_name']('pem') == ''


# ── the stored value ──

def test_the_stored_value_is_used_without_a_new_read(tmp_path, hub):
    hub.serve('good')
    ns = _ns(tmp_path, hub)
    first = ns['_fedhub_ui_tls_pin'](_cfg())
    hub.stop()
    ns['reads'].clear()
    assert ns['_fedhub_ui_tls_pin'](_cfg()) == first and ns['reads'] == []
    # a failed read keeps it
    assert ns['_fedhub_ui_tls_pin'](_cfg(), refresh=True) == first
    # another hub address does not
    assert ns['_fedhub_ui_tls_pin'](_cfg(host='203.0.113.8')) is None


def test_a_new_ca_changes_the_file_name_so_caddy_reloads_it(tmp_path, hub):
    ns = _ns(tmp_path, hub)
    hub.serve('good')
    first = ns['_fedhub_ui_tls_pin'](_cfg())
    hub.serve('wrong_ca')
    assert ns['_fedhub_ui_tls_pin'](_cfg()) == first      # nothing is taken over without a refresh
    second = ns['_fedhub_ui_tls_pin'](_cfg(), refresh=True)
    assert second['ca_path'] != first['ca_path']


def test_a_hub_that_is_off_is_not_asked_on_every_build(tmp_path, hub):
    ns = _ns(tmp_path, hub)
    ns['_fedhub_ui_tls_pin'](_cfg())
    ns['_fedhub_ui_tls_pin'](_cfg())
    assert len(ns['reads']) == 1


def test_refresh_after_a_restart_waits_for_the_hub(tmp_path, hub):
    ns = _ns(tmp_path, hub)
    ns['time'] = _clock(sleep=lambda s: hub.serve('good'))
    log = []
    ns['_fedhub_ui_tls_refresh'](_cfg(), log.append)
    assert log == ['✓ Caddy checks the Federation Hub web certificate']


@pytest.mark.parametrize('fn', ['_fedhub_run_remote_package_install', 'run_fedhub_remote_rotate_ca'])
def test_deploy_update_and_rotate_ca_read_the_certificate_before_the_caddyfile(fn):
    src = next(ast.get_source_segment(_APP, n) for n in _TREE.body
               if isinstance(n, ast.FunctionDef) and n.name == fn)
    read = src.rindex('_fedhub_ui_tls_refresh(cfg, plog)')
    assert read < src.rindex('_caddy_regenerate_if_fqdn()')


def test_console_start_reads_the_certificate_again():
    assert re.search(r'_fedhub_ui_tls_pin\(fh_cfg, refresh=True\)[^\n]*\n\s+generate_caddyfile\(s\)', _APP)


# ── through Caddy ──

def _through_caddy(tmp_path, ns, hub):
    """One request through Caddy with the generated hub lines; returns the status."""
    site = _site(ns, _cfg())
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        listen = s.getsockname()[1]
    text = site.replace('fedhub.example.org {', f'http://127.0.0.1:{listen} {{')
    text = text.replace(f'https://{HUB_HOST}:9100', f'https://127.0.0.1:{hub.port}')
    (tmp_path / 'Caddyfile').write_text('{\n    admin off\n    auto_https off\n}\n' + text + '\n')
    env = {**os.environ, 'XDG_DATA_HOME': str(tmp_path), 'XDG_CONFIG_HOME': str(tmp_path)}
    proc = subprocess.Popen([CADDY, 'run', '--config', str(tmp_path / 'Caddyfile'), '--adapter', 'caddyfile'],
                            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                conn = http.client.HTTPConnection('127.0.0.1', listen, timeout=10)
                conn.request('GET', '/')
                return conn.getresponse().status
            except ConnectionError:
                time.sleep(0.1)
        raise AssertionError('caddy did not start')
    finally:
        proc.terminate()
        proc.wait(timeout=10)


@needs_caddy
def test_caddy_opens_the_hub_with_the_good_certificate(tmp_path, hub):
    hub.serve('good')
    assert _through_caddy(tmp_path, _ns(tmp_path, hub), hub) == 200


@needs_caddy
@pytest.mark.parametrize('bad', ['wrong_name', 'wrong_ca', 'expired'])
def test_caddy_refuses_the_hub_with_a_bad_certificate(tmp_path, hub, bad):
    ns = _ns(tmp_path, hub)
    hub.serve('good')
    assert _through_caddy(tmp_path, ns, hub) == 200       # so the 502 below is the certificate
    hub.serve(bad)
    assert _through_caddy(tmp_path, ns, hub) == 502
