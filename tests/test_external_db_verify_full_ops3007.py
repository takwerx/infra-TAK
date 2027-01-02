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
"""External database: sslmode=verify-full with the provider CA (ops #3007).

Two layers:
* Pure pieces (CA check, CoreConfig stamp, psql environment, TAK update restamp) run against a CA made
  here with openssl.
* The real check: a real PostgreSQL with TLS (Homebrew or apt, skipped when missing) and the real psql
  run the real probe with four server certificates: good, wrong name, wrong CA, expired.
"""

import os
import pathlib
import shutil
import socket
import stat
import subprocess
import tempfile
import time

import pytest

import app_ns

HOST = 'db.example.test'

_BASE_CFG = '''<Configuration>
 <repository enable="true">
  <connection url="jdbc:postgresql://%s:5432/cot" username="martiuser" password="pw" />
 </repository>
 <other><connection url="jdbc:postgresql://127.0.0.1:5432/other" username="u" /></other>
</Configuration>'''


# ---------------------------------------------------------------- openssl helpers

def _sh(*a, cwd=None):
    r = subprocess.run(a, cwd=cwd, capture_output=True, text=True)
    assert r.returncode == 0, (a, r.stderr)
    return r


def _sign_in_the_past(d, name, csr, crt, ext, signkey, cacrt=None, selfsign=False):
    # `openssl x509 -req` only takes -not_before/-not_after from OpenSSL 3.4 on (CI has 3.0), and
    # `openssl ca -startdate/-enddate` works on every version, so an expired certificate is made with it.
    d = pathlib.Path(d)
    (d / (name + '.idx')).write_text('')
    (d / (name + '.srl')).write_text('01\n')
    cnf = d / (name + '.ca.cnf')
    cnf.write_text('[ca]\ndefault_ca=x\n[x]\ndatabase=%s\nnew_certs_dir=%s\nserial=%s\ndefault_md=sha256\n'
                   'unique_subject=no\npolicy=p\n[p]\ncommonName=supplied\n'
                   % (d / (name + '.idx'), d, d / (name + '.srl')))
    who = ['-selfsign', '-keyfile', str(signkey)] if selfsign else ['-cert', str(cacrt), '-keyfile', str(signkey)]
    _sh('openssl', 'ca', '-batch', '-config', str(cnf), '-notext', '-in', str(csr), '-out', str(crt),
        '-startdate', '20200101000000Z', '-enddate', '20200102000000Z', '-extfile', str(ext), *who)


def _make_ca(d, name, expired=False):
    d = pathlib.Path(d)
    key, crt, csr, ext = d / (name + '.key'), d / (name + '.crt'), d / (name + '.csr'), d / (name + '.ext')
    _sh('openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
        '-subj', '/CN=' + name, '-keyout', str(key), '-out', str(csr))
    ext.write_text('basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n')
    if expired:
        _sign_in_the_past(d, name, csr, crt, ext, key, selfsign=True)
    else:
        _sh('openssl', 'x509', '-req', '-in', str(csr), '-signkey', str(key), '-out', str(crt),
            '-extfile', str(ext), '-days', '30')
    return key, crt


def _make_server(d, name, ca, san, expired=False):
    d = pathlib.Path(d)
    cakey, cacrt = ca
    key, crt, csr, ext = d / (name + '.key'), d / (name + '.crt'), d / (name + '.csr'), d / (name + '.ext')
    _sh('openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
        '-subj', '/CN=server', '-keyout', str(key), '-out', str(csr))
    ext.write_text('basicConstraints=CA:FALSE\nsubjectAltName=%s\n' % san)
    if expired:
        _sign_in_the_past(d, name, csr, crt, ext, cakey, cacrt=cacrt)
    else:
        _sh('openssl', 'x509', '-req', '-in', str(csr), '-CA', str(cacrt), '-CAkey', str(cakey),
            '-CAcreateserial', '-out', str(crt), '-extfile', str(ext), '-days', '30')
    return key, crt


@pytest.fixture
def pki(tmp_path):
    if not shutil.which('openssl'):
        pytest.skip('openssl not installed')
    return tmp_path


@pytest.fixture
def ca_pem(pki):
    return _make_ca(pki, 'goodca')[1].read_text()


# ---------------------------------------------------------------- namespace

@pytest.fixture
def ns(tmp_path, monkeypatch):
    """app.py's own functions with the file system pointed at tmp_path (no sudo, no /opt/tak)."""
    cfgdir = tmp_path / 'config'
    root = tmp_path / 'external-db-root.crt'
    files = {}

    def _read_priv(p):
        return pathlib.Path(p).read_text()

    def _write_priv(p, text, *a, **k):
        pathlib.Path(p).write_text(text)

    n = app_ns.load(
        '_tak_deployment_defaults', '_normalize_tak_deployment_config', '_external_db_ca_error',
        '_external_db_tls_error', '_external_db_pg_env', '_external_db_connect_problem',
        '_external_db_tls_probe', '_coreconfig_external_db_tls', '_coreconfig_external_db_stamped',
        '_tak_external_db_tls_restamp', '_coreconfig_set_jdbc_url', '_coreconfig_db_password',
        CONFIG_DIR=str(cfgdir),
        TAK_EXTERNAL_DB_ROOTCERT_PATH=str(root),
        _read_priv=_read_priv, _write_priv=_write_priv,
        _makedirs_priv=lambda p, *a, **k: os.makedirs(p, exist_ok=True),
        _sudo_wrap=lambda c: ['true'],
    )
    n['_files'] = files
    n['_root'] = root
    n['_cfgdir'] = cfgdir
    return n


def _edb(pem='', mode='verify-full', host=HOST, **kw):
    d = {'host': host, 'port': 5432, 'name': 'cot', 'user': 'martiuser', 'password': '', 'sslmode': mode,
         'ssl_root_cert_pem': pem}
    d.update(kw)
    return d


# ---------------------------------------------------------------- settings shape

def test_default_and_normalize(ns):
    d = ns['_tak_deployment_defaults']()
    assert d['external_db']['sslmode'] == ''
    assert d['external_db']['ssl_root_cert_pem'] == ''
    c = ns['_normalize_tak_deployment_config']({'mode': 'external_db', 'external_db': {
        'host': 'h', 'sslmode': ' Verify-Full ', 'ssl_root_cert_pem': '-----BEGIN CERTIFICATE-----\r\nx\r\n'}})
    assert c['external_db']['sslmode'] == 'verify-full'
    assert '\r' not in c['external_db']['ssl_root_cert_pem']


def test_unknown_mode_is_refused_never_dropped(ns):
    c = ns['_normalize_tak_deployment_config']({'mode': 'external_db', 'external_db': {'host': 'h', 'sslmode': 'require'}})
    assert c['external_db']['sslmode'] == 'require'
    assert 'Unknown database TLS mode' in ns['_external_db_tls_error'](c['external_db'])


def test_empty_mode_is_always_fine(ns):
    assert ns['_external_db_tls_error']({'sslmode': ''}) is None
    assert ns['_external_db_tls_error']({}) is None


# ---------------------------------------------------------------- the CA text

def test_good_ca_accepted(ns, ca_pem):
    assert ns['_external_db_ca_error'](ca_pem) is None
    assert ns['_external_db_tls_error'](_edb(ca_pem)) is None


def test_bundle_with_one_good_and_one_expired_root_accepted(ns, pki, ca_pem):
    old = _make_ca(pki, 'oldca', expired=True)[1].read_text()
    assert ns['_external_db_ca_error'](old + '\n' + ca_pem) is None


@pytest.mark.parametrize('bad,word', [
    ('', 'Paste'),
    ('hello', 'PEM certificates'),
    ('-----BEGIN CERTIFICATE-----\nnot base64 at all!!\n-----END CERTIFICATE-----', 'could not be read'),
    ('-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----', 'PEM certificates'),
])
def test_bad_ca_refused(ns, bad, word):
    assert word in ns['_external_db_ca_error'](bad)


def test_private_key_refused_even_next_to_a_certificate(ns, pki, ca_pem):
    key = (pki / 'goodca.key').read_text()
    assert 'private key' in ns['_external_db_ca_error'](ca_pem + '\n' + key)
    assert 'private key' in ns['_external_db_ca_error'](key)


def test_expired_only_ca_refused(ns, pki):
    old = _make_ca(pki, 'oldca', expired=True)[1].read_text()
    assert 'expired' in ns['_external_db_ca_error'](old)


def test_oversize_ca_refused(ns, ca_pem):
    assert 'too large' in ns['_external_db_ca_error'](ca_pem + '\n' + ('# x\n' * 200000))


def test_verify_full_without_ca_refused(ns):
    assert ns['_external_db_tls_error'](_edb(''))


# ---------------------------------------------------------------- CoreConfig

def _stamp(ns, cc, edb):
    return ns['_coreconfig_external_db_tls'](cc, {'external_db': edb})


def test_empty_mode_changes_nothing(ns, ca_pem):
    cc = _BASE_CFG % HOST
    assert _stamp(ns, cc, _edb(ca_pem, mode='')) == cc
    assert not ns['_root'].exists()


def test_verify_full_stamps_only_the_external_connection(ns, ca_pem):
    cc = _BASE_CFG % HOST
    out = _stamp(ns, cc, _edb(ca_pem))
    assert out != cc
    assert ns['_root'].read_text().strip() == ca_pem.strip()
    root = str(ns['_root'])
    # ops #3007: the JDBC URL options, XML-escaped, and the password attribute kept
    assert 'url="jdbc:postgresql://%s:5432/cot?sslmode=verify-full&amp;sslrootcert=%s"' % (HOST, root) in out
    assert 'password="pw"' in out
    assert out.count('sslmode=') == 1
    # the other <connection> (127.0.0.1) is not touched
    assert 'jdbc:postgresql://127.0.0.1:5432/other" username="u" />' in out
    assert ns['_coreconfig_external_db_stamped'](out, HOST) is True
    assert ns['_coreconfig_external_db_stamped'](cc, HOST) is False
    # run again: no change (convergent)
    assert _stamp(ns, out, _edb(ca_pem)) == out


def test_never_writes_the_ssl_attributes(ns, ca_pem):
    """TAK SchemaManager 5.9 drops the CoreConfig password when sslEnabled="true" is set
    ("The server requested SCRAM-based authentication, but no password was provided",
    dbtest db-20261230-153326). The stamp must keep the password and write no ssl attribute."""
    out = _stamp(ns, _BASE_CFG % HOST, _edb(ca_pem))
    for attr in ('sslEnabled=', 'sslMode=', 'sslRootCert='):
        assert attr not in out
    assert 'password="pw"' in out


def test_the_stamp_is_valid_xml(ns, ca_pem):
    import xml.etree.ElementTree as ET
    out = _stamp(ns, _BASE_CFG % HOST, _edb(ca_pem))
    conn = ET.fromstring(out).find('repository/connection')
    assert conn.get('password') == 'pw'
    assert '&' in conn.get('url') and 'sslmode=verify-full&sslrootcert=' in conn.get('url')


def test_first_form_attributes_are_migrated_to_url_options(ns, ca_pem):
    """A box that got the first ops #3007 form (three attributes with our CA file) is converged."""
    cc = _BASE_CFG % HOST
    root = str(ns['_root'])
    cc = cc.replace('password="pw" />', 'password="pw" sslEnabled="true" sslMode="verify-full" sslRootCert="%s" />' % root)
    assert ns['_coreconfig_external_db_stamped'](cc, HOST) is False
    out = _stamp(ns, cc, _edb(ca_pem))
    assert 'sslEnabled' not in out and 'sslMode=' not in out and 'sslRootCert' not in out
    assert ns['_coreconfig_external_db_stamped'](out, HOST) is True
    # and turned off: our old attributes go too
    assert _stamp(ns, cc, _edb(ca_pem, mode='')) == _BASE_CFG % HOST


def test_stamp_needs_the_url_options_not_just_the_attribute(ns, ca_pem):
    out = _stamp(ns, _BASE_CFG % HOST, _edb(ca_pem))
    assert ns['_coreconfig_external_db_stamped'](out.replace('password="pw"', 'password="pw" sslEnabled="true"'), HOST) is False
    assert ns['_coreconfig_external_db_stamped'](out.replace('sslmode=verify-full', 'sslmode=require'), HOST) is False
    assert ns['_coreconfig_external_db_stamped'](out.replace('sslrootcert=', 'sslrootcert=/other'), HOST) is False


def test_stale_options_are_replaced_and_others_kept(ns, ca_pem):
    cc = (_BASE_CFG % HOST).replace(':5432/cot"', ':5432/cot?connectTimeout=5&amp;sslmode=require&amp;sslrootcert=/old.crt&amp;ApplicationName=tak"')
    out = _stamp(ns, cc, _edb(ca_pem))
    assert out.count('sslmode=') == 1 and 'require' not in out and '/old.crt' not in out
    assert 'connectTimeout=5' in out and 'ApplicationName=tak' in out
    assert ns['_coreconfig_external_db_stamped'](out, HOST)
    assert _stamp(ns, out, _edb(ca_pem)) == out
    # a plain (unescaped) & in a hand-edited file is read as well
    raw = (_BASE_CFG % HOST).replace(':5432/cot"', ':5432/cot?a=1&sslmode=require"')
    assert ns['_coreconfig_external_db_stamped'](_stamp(ns, raw, _edb(ca_pem)), HOST)


def test_stale_attributes_are_replaced(ns, ca_pem):
    cc = _BASE_CFG % HOST
    root = str(ns['_root'])
    cc = cc.replace('password="pw" />', 'password="pw" sslEnabled="true" sslMode="require" sslRootCert="%s" />' % root)
    out = _stamp(ns, cc, _edb(ca_pem))
    assert 'sslMode=' not in out and 'require' not in out
    assert ns['_coreconfig_external_db_stamped'](out, HOST)


def test_ca_not_on_disk_leaves_config_unchanged_and_is_not_stamped(ns, ca_pem):
    cc = _BASE_CFG % HOST
    ns['_write_priv'] = lambda p, t, *a, **k: (_ for _ in ()).throw(OSError('disk full'))
    assert _stamp(ns, cc, _edb(ca_pem)) == cc
    assert ns['_coreconfig_external_db_stamped'](cc, HOST) is False


def test_turning_it_off_removes_only_our_options(ns, ca_pem):
    cc = _BASE_CFG % HOST
    on = _stamp(ns, cc, _edb(ca_pem))
    off = _stamp(ns, on, _edb(ca_pem, mode=''))
    assert off == cc
    # other options stay when ours go
    opt = cc.replace(':5432/cot"', ':5432/cot?connectTimeout=5"')
    assert _stamp(ns, _stamp(ns, opt, _edb(ca_pem)), _edb(ca_pem, mode='')) == opt


def test_operators_own_attributes_and_url_option_stay(ns, ca_pem):
    own = _BASE_CFG % HOST
    own = own.replace('password="pw" />', 'password="pw" sslEnabled="true" sslMode="require" sslRootCert="/etc/own.crt" />')
    assert _stamp(ns, own, _edb(ca_pem, mode='')) == own
    url = (_BASE_CFG % HOST).replace(':5432/cot"', ':5432/cot?sslmode=require"')
    assert _stamp(ns, url, _edb(ca_pem, mode='')) == url
    own_ca = (_BASE_CFG % HOST).replace(':5432/cot"', ':5432/cot?sslmode=verify-full&amp;sslrootcert=/etc/own.crt"')
    assert _stamp(ns, own_ca, _edb(ca_pem, mode='')) == own_ca


def test_ipv6_bracketed_host(ns, ca_pem):
    cc = '<c><connection url="jdbc:postgresql://[2001:db8::1]:5432/cot" username="u" password="pw" /></c>'
    out = _stamp(ns, cc, _edb(ca_pem, host='2001:db8::1'))
    assert 'sslmode=verify-full' in out
    assert ns['_coreconfig_external_db_stamped'](out, '2001:db8::1')


def test_jdbc_helpers_keep_the_stamp_through_a_host_change(ns, ca_pem):
    """The deploy re-asserts host and port with _coreconfig_set_jdbc_url; the options must survive."""
    out = _stamp(ns, _BASE_CFG % HOST, _edb(ca_pem))
    moved = ns['_coreconfig_set_jdbc_url'](out, HOST, 5433, count=1)
    assert ':5433/cot?sslmode=verify-full&amp;sslrootcert=' in moved
    assert ns['_coreconfig_db_password'](moved) == 'pw'


# ---------------------------------------------------------------- psql environment

def test_pg_env_empty_mode_adds_nothing(ns, ca_pem):
    env = ns['_external_db_pg_env'](_edb(ca_pem, mode=''), {'PGPASSWORD': 'x'})
    assert env == {'PGPASSWORD': 'x'}


def test_pg_env_verify_full_sets_mode_and_a_0600_ca(ns, ca_pem):
    env = ns['_external_db_pg_env'](_edb(ca_pem), {'PGPASSWORD': 'x'})
    assert env['PGSSLMODE'] == 'verify-full'
    p = pathlib.Path(env['PGSSLROOTCERT'])
    assert p.read_text().strip() == ca_pem.strip()
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert env['PGPASSWORD'] == 'x'


def test_pg_env_never_falls_back_to_unverified(ns, ca_pem):
    env = ns['_external_db_pg_env'](_edb(''), {})  # verify-full, no usable CA
    assert env['PGSSLMODE'] == 'verify-full'
    assert not os.path.exists(env['PGSSLROOTCERT'])


# ---------------------------------------------------------------- plain-words reasons

@pytest.mark.parametrize('err,word', [
    ('connection to server failed: SSL error: certificate verify failed: certificate has expired', 'expired'),
    ('connection to server at "h" (10.0.0.1), port 5432 failed: SSL error: certificate verify failed',
     'not signed by the CA you gave, or the certificate has expired'),
    ('server certificate for "a" (and 1 other name) does not match host name "b"', 'does not match'),
    ('could not read root certificate file "/x": No such file', ''),
    ('root certificate file "/x" does not exist', 'CA file'),
    ('server does not support SSL, but SSL was required', 'does not offer TLS'),
])
def test_connect_problem_words(ns, err, word):
    got = ns['_external_db_connect_problem'](err)
    assert (word in got) if word else True


# ---------------------------------------------------------------- TAK update keeps the setting

def test_tak_update_puts_the_stamp_back(ns, ca_pem):
    state = {'cc': _BASE_CFG % HOST}
    ns['_read_coreconfig'] = lambda: state['cc']
    ns['_write_priv'] = lambda p, t, *a, **k: state.update(cc=t) if p == '/opt/tak/CoreConfig.xml' else pathlib.Path(p).write_text(t)
    msgs = []
    assert ns['_tak_external_db_tls_restamp'](_edb(ca_pem), msgs.append) is None
    assert ns['_coreconfig_external_db_stamped'](state['cc'], HOST)
    assert any('put back' in m for m in msgs)
    # TAK rewrites CoreConfig without the attributes: the next update puts them back again
    state['cc'] = _BASE_CFG % HOST
    assert ns['_tak_external_db_tls_restamp'](_edb(ca_pem), msgs.append) is None
    assert ns['_coreconfig_external_db_stamped'](state['cc'], HOST)


def test_tak_update_stops_when_the_stamp_cannot_be_kept(ns, ca_pem):
    state = {'cc': _BASE_CFG % HOST}
    ns['_read_coreconfig'] = lambda: state['cc']
    ns['_write_priv'] = lambda p, t, *a, **k: None  # the write is lost
    why = ns['_tak_external_db_tls_restamp'](_edb(ca_pem), lambda m: None)
    assert why and 'verify-full' in why


def test_tak_update_with_option_off_is_a_no_op(ns, ca_pem):
    cc = _BASE_CFG % HOST
    ns['_read_coreconfig'] = lambda: cc
    wrote = []
    ns['_write_priv'] = lambda p, t, *a, **k: wrote.append(p)
    assert ns['_tak_external_db_tls_restamp'](_edb(ca_pem, mode=''), lambda m: None) is None
    assert wrote == []


# ---------------------------------------------------------------- real server, real psql

def _find(name):
    p = shutil.which(name)
    if p:
        return p
    for d in ('/opt/homebrew/opt/postgresql@16/bin', '/opt/homebrew/opt/postgresql@17/bin',
              '/opt/homebrew/opt/postgresql@18/bin', '/usr/lib/postgresql/16/bin', '/usr/lib/postgresql/15/bin',
              '/usr/lib/postgresql/14/bin'):
        if os.path.exists(os.path.join(d, name)):
            return os.path.join(d, name)
    return None


def _free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(scope='module')
def pg(tmp_path_factory):
    initdb, pgctl, psql = _find('initdb'), _find('pg_ctl'), _find('psql')
    if not (initdb and pgctl and psql and shutil.which('openssl')):
        pytest.skip('postgres, psql or openssl missing')
    base = tmp_path_factory.mktemp('pg3007')
    data = base / 'data'
    _sh(initdb, '-D', str(data), '-U', 'martiuser', '--auth=trust', '-E', 'UTF8')
    port = _free_port()
    # a Unix socket path holds 103 bytes at most on macOS: keep it out of the long pytest temp path
    sockdir = pathlib.Path(tempfile.mkdtemp(prefix='pg3007s', dir='/tmp'))
    (data / 'postgresql.auto.conf').write_text(
        "ssl = on\nssl_cert_file = '%s'\nssl_key_file = '%s'\nlisten_addresses = '127.0.0.1'\nport = %d\n"
        "unix_socket_directories = '%s'\n" % (base / 'srv.crt', base / 'srv.key', port, sockdir))
    (data / 'pg_hba.conf').write_text('hostssl all all 127.0.0.1/32 trust\nhost all all 127.0.0.1/32 reject\n'
                                      'local all all trust\n')
    cas = {'good': _make_ca(base, 'goodca'), 'other': _make_ca(base, 'otherca')}
    certs = {
        'good': _make_server(base, 'good', cas['good'], 'DNS:localhost,IP:127.0.0.1'),
        'wrongname': _make_server(base, 'wrongname', cas['good'], 'DNS:other.example'),
        'wrongca': _make_server(base, 'wrongca', cas['other'], 'DNS:localhost,IP:127.0.0.1'),
        'expired': _make_server(base, 'expired', cas['good'], 'DNS:localhost,IP:127.0.0.1', expired=True),
    }
    state = {'cur': None}

    def use(name):
        if state['cur'] == name:
            return
        k, c = certs[name]
        shutil.copy(k, base / 'srv.key')
        os.chmod(base / 'srv.key', 0o600)
        shutil.copy(c, base / 'srv.crt')
        if state['cur'] is None:
            _sh(pgctl, '-D', str(data), '-l', str(base / 'log'), '-w', 'start')
            _sh(_find('createdb'), '-h', str(sockdir), '-p', str(port), '-U', 'martiuser', 'cot')
        else:
            _sh(pgctl, '-D', str(data), '-l', str(base / 'log'), '-w', 'restart')
        state['cur'] = name

    class PG:
        pass
    o = PG()
    o.use, o.port, o.psql, o.cas = use, port, psql, cas
    yield o
    if state['cur']:
        subprocess.run([pgctl, '-D', str(data), '-m', 'immediate', 'stop'], capture_output=True)
    shutil.rmtree(str(sockdir), ignore_errors=True)


def _probe(ns, pg, pem, host='localhost'):
    return ns['_external_db_tls_probe'](_edb(pem, host=host, port=pg.port, user='martiuser'), psql=pg.psql)


def test_real_server_good_certificate_passes(ns, pg):
    pg.use('good')
    ok, detail = _probe(ns, pg, pg.cas['good'][1].read_text())
    assert ok is True, detail
    assert 'encrypted' in detail


def test_real_server_wrong_name_fails(ns, pg):
    pg.use('wrongname')
    ok, detail = _probe(ns, pg, pg.cas['good'][1].read_text())
    assert ok is False
    assert 'does not match the host name' in detail


def test_real_server_wrong_ca_fails(ns, pg):
    pg.use('wrongca')
    ok, detail = _probe(ns, pg, pg.cas['good'][1].read_text())
    assert ok is False
    assert 'not signed by the CA you gave' in detail


def test_real_server_expired_certificate_fails(ns, pg):
    pg.use('expired')
    ok, detail = _probe(ns, pg, pg.cas['good'][1].read_text())
    assert ok is False
    assert 'has expired' in detail   # libpq prints one text for a wrong CA and an expired certificate


def test_real_server_without_ca_never_connects_unverified(ns, pg):
    pg.use('good')
    # no usable CA: the root cert path does not exist, libpq refuses (never an unchecked connection)
    ok, detail = ns['_external_db_tls_probe'](_edb('', host='localhost', port=pg.port), psql=pg.psql)
    assert ok is False


def test_real_server_ip_matches_only_with_an_ip_entry(ns, pg):
    pg.use('good')   # has IP:127.0.0.1
    assert _probe(ns, pg, pg.cas['good'][1].read_text(), host='127.0.0.1')[0] is True
    pg.use('wrongname')
    assert _probe(ns, pg, pg.cas['good'][1].read_text(), host='127.0.0.1')[0] is False


def test_real_server_missing_database_is_not_a_tls_failure(ns, pg):
    pg.use('good')
    e = _edb(pg.cas['good'][1].read_text(), host='localhost', port=pg.port, name='nodb')
    ok, detail = ns['_external_db_tls_probe'](e, psql=pg.psql)
    assert ok is True and 'database not checked' in detail


def test_tak_update_with_option_off_never_stops_for_a_read_error(ns, ca_pem):
    def boom():
        raise OSError('cannot read')
    ns['_read_coreconfig'] = boom
    assert ns['_tak_external_db_tls_restamp'](_edb(ca_pem, mode=''), lambda m: None) is None
    # with verify-full chosen the same error stops the update
    assert ns['_tak_external_db_tls_restamp'](_edb(ca_pem), lambda m: None)


# --- SchemaManager failure must show its real error in the deploy log (db-20261230-150420) ---------

_SM_FAILED_OUTPUT = '''07:22:32,901 |-INFO in ch.qos.logback.classic.LoggerContext[default] - Found resource [logback.xml]
07:22:32,942 |-WARN in ch.qos.logback.classic.model.processor.ConfigurationModelHandlerFull - Missing watchable .xml
07:22:32,997 |-INFO in ch.qos.logback.classic.joran.JoranConfigurator@13acb0d1 - Registering current configuration

07:22:32.997 [main] WARN  com.bbn.tak.schema.SchemaManager -  Trying current directory /opt/tak
07:22:33.768 [main] ERROR com.bbn.tak.schema.SchemaManager - Failed to initialize pool: The hostname 10.0.0.5 could not be verified by hostnameverifier PgjdbcHostnameVerifier.
'''


def test_schema_manager_log_keeps_the_real_error_and_drops_logback_status():
    lines = app_ns.load('_schema_manager_log_lines')['_schema_manager_log_lines'](_SM_FAILED_OUTPUT, 30)
    assert any('could not be verified by hostnameverifier' in ln for ln in lines)
    assert not any('|-INFO' in ln or '|-WARN' in ln for ln in lines)


def test_schema_manager_log_with_a_long_preamble_still_ends_with_the_error():
    # forty status lines come first, as the real jar prints them: the old "first 30 lines" log
    # showed only these and lost the error.
    pre = ''.join('07:22:32,%03d |-INFO in ch.qos.logback.core - status line %d\n' % (i, i) for i in range(40))
    lines = app_ns.load('_schema_manager_log_lines')['_schema_manager_log_lines'](pre + _SM_FAILED_OUTPUT, 30)
    assert 'could not be verified' in lines[-1]
    assert len(lines) <= 30


def test_deploy_logs_schema_manager_output_through_the_filter():
    src = app_ns.APP_PATH.read_text()
    assert "_schema_manager_log_lines(sm_out" in src
