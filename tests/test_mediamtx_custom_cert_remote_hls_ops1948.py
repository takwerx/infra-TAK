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
"""ops #1948: two gaps left by ops #1933 (RTSPS in Custom Certificate mode).

1. MediaMTX on a REMOTE (split) host in custom mode never got the uploaded certificate: the deploy
   and the daily cert-sync copy only Caddy's own certificate, which custom mode does not make.
   The fix copies the uploaded certificate to the host and wires the RTSP / RTMP lines, with the
   same rules as the local converge, and turns the daily Let's Encrypt sync off (it would put an
   old Let's Encrypt certificate over the uploaded one).
2. A box that went Let's Encrypt, then Custom Certificate: `hlsServerCert` / `hlsServerKey` stayed
   on Caddy's old Let's Encrypt files, which Caddy stops renewing. They now move to the uploaded
   certificate, when this box trusts it for the stream name (Caddy checks that), and move back on
   the switch to automatic.

The functions come from app.py (extracted by name) and run against a fake box and a fake host.
The host script runs for real under sh with shims for systemctl, chown and sleep.
"""
import hashlib
import shlex
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile
import types

import pytest

from test_mediamtx_rtsps_custom_cert_ops1933 import (  # noqa: F401 (certs is a fixture)
    ACME_CERT, ACME_KEY, APP, COPY_CERT, COPY_KEY, DOMAIN, YML, YML_EMPTY, Box, _fn, _src, certs)

HOST = '203.0.113.20'
RCERT = '/etc/mediamtx/certs/stream.crt'
RKEY = '/etc/mediamtx/certs/stream.key'

YML_HLS_LE = YML_EMPTY.replace('hlsEncryption: no', 'hlsEncryption: yes') \
    .replace('hlsServerCert:', f'hlsServerCert: {ACME_CERT}') \
    .replace('hlsServerKey:', f'hlsServerKey: {ACME_KEY}')


def _hls(txt, key):
    m = re.search(r'(?m)^%s:[ \t]*(.*)$' % key, txt)
    return m.group(1).strip() if m else None


# ═════════════ 1. local box: HLS lines follow the certificate ═════════════

def test_lets_encrypt_then_custom_moves_the_hls_lines_to_the_uploaded_certificate(certs):
    """The box that went Let's Encrypt, then Custom Certificate (ops #1948 item 2)."""
    box = Box(yml=YML_HLS_LE, custom=certs['wild'])
    res = box.converge()
    assert res.startswith('wired'), res
    assert _hls(box.fs[YML], 'hlsServerCert') == COPY_CERT
    assert _hls(box.fs[YML], 'hlsServerKey') == COPY_KEY
    assert _hls(box.fs[YML], 'hlsEncryption') == 'yes', 'the encryption setting is never changed'
    assert box.restarts == 1, 'one restart for RTSP, RTMP and HLS together'


def test_hls_follow_is_a_noop_the_second_time(certs):
    box = Box(yml=YML_HLS_LE, custom=certs['wild'])
    box.converge()
    box.restarts = 0
    assert box.converge() == 'already'
    assert box.restarts == 0


def test_a_certificate_this_box_does_not_trust_is_not_put_under_hls(certs):
    """Caddy checks MediaMTX's HLS certificate against the stream name: an internal-CA or
    Cloudflare Origin certificate would turn every video into a 502."""
    box = Box(yml=YML_HLS_LE, custom=certs['wild'])
    box.trusted = False
    res = box.converge()
    assert res.startswith('wired'), res            # RTSPS and RTMPS still follow
    assert _hls(box.fs[YML], 'hlsServerCert') == ACME_CERT
    assert _hls(box.fs[YML], 'hlsServerKey') == ACME_KEY
    assert f'rtspServerCert: {COPY_CERT}' in box.fs[YML]
    assert any('HLS keeps its current certificate' in m for m in box.log)


def test_empty_hls_lines_stay_empty_and_hls_is_never_switched_on(certs):
    box = Box(custom=certs['wild'])
    box.converge()
    assert _hls(box.fs[YML], 'hlsServerCert') == ''
    assert _hls(box.fs[YML], 'hlsEncryption') == 'no'


def test_an_operators_own_hls_certificate_is_left_alone(certs):
    yml = YML_HLS_LE.replace(ACME_CERT, '/etc/ssl/mine.crt').replace(ACME_KEY, '/etc/ssl/mine.key')
    box = Box(yml=yml, custom=certs['wild'])
    box.converge()
    assert _hls(box.fs[YML], 'hlsServerCert') == '/etc/ssl/mine.crt'
    assert _hls(box.fs[YML], 'hlsServerKey') == '/etc/ssl/mine.key'


def test_hls_lines_on_another_issuer_folder_of_caddys_store_are_ours_too(certs):
    """Let's Encrypt, then ZeroSSL: the yml names the old issuer's folder."""
    other = f'/acme-zerossl/{DOMAIN}/{DOMAIN}'
    yml = YML_HLS_LE.replace(ACME_CERT, other + '.crt').replace(ACME_KEY, other + '.key')
    box = Box(yml=yml, custom=certs['wild'])
    box.converge()
    assert _hls(box.fs[YML], 'hlsServerCert') == COPY_CERT


def test_switch_back_to_automatic_moves_hls_off_the_uploaded_copy(certs):
    """The copy is never renewed: after the switch back HLS reads Caddy's certificate again."""
    yml = YML_HLS_LE.replace(ACME_CERT, COPY_CERT).replace(ACME_KEY, COPY_KEY)
    pem = open(certs['wild'][0]).read()
    box = Box(yml=yml, settings={'ssl_mode': 'fqdn'}, acme_ready=True, acme_pem=pem)
    res = box.converge()
    assert res.startswith('wired'), res
    assert _hls(box.fs[YML], 'hlsServerCert') == ACME_CERT
    assert _hls(box.fs[YML], 'hlsEncryption') == 'yes'
    assert ['grant-caddy-read'] in box.calls


def test_a_replaced_certificate_that_is_not_trusted_is_not_copied_over_what_hls_reads(certs):
    box = Box(yml=YML_HLS_LE, custom=certs['wild'])
    box.converge()                                   # trusted: HLS now on the copy
    before = box.fs[COPY_CERT]
    box.restarts = 0
    box.custom, box.trusted = certs['wild2'], False
    res = box.converge()
    assert res.startswith('skipped'), res
    assert box.fs[COPY_CERT] == before and box.restarts == 0


def test_failed_start_puts_the_old_hls_lines_back(certs):
    box = Box(yml=YML_HLS_LE, custom=certs['wild'], active=False)
    assert box.converge().startswith('failed')
    assert box.fs[YML] == YML_HLS_LE


def test_a_replaced_trusted_certificate_restarts_when_only_hls_reads_the_copy(certs):
    box = Box(yml=YML_HLS_LE, custom=certs['wild'])
    box.converge()
    box.fs[YML] = re.sub(r'(?m)^(rtsp|rtmp)Server(Key|Cert):.*$', r'\1Server\2: /etc/ssl/mine.pem', box.fs[YML])
    box.restarts = 0
    box.custom = certs['wild2']
    assert box.converge().startswith('wired')
    assert box.fs[COPY_CERT].strip() == open(certs['wild2'][0]).read().strip()
    assert box.restarts == 1


# ═════════════ the trust check, with real openssl ═════════════

@pytest.fixture(scope='module')
def pki():
    d = tempfile.mkdtemp(prefix='t1948-')

    def sh(*a):
        subprocess.run(list(a), check=True, capture_output=True, cwd=d)
    sh('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.crt',
       '-days', '30', '-subj', '/CN=Test Root', '-addext', 'basicConstraints=critical,CA:TRUE',
       '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    sh('openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr',
       '-subj', '/CN=ops.example.gov')
    pathlib.Path(d, 'ext.cnf').write_text('subjectAltName=DNS:*.ops.example.gov\n')
    sh('openssl', 'x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial',
       '-out', 'leaf.crt', '-days', '20', '-extfile', 'ext.cnf')
    sh('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'self.key', '-out', 'self.crt',
       '-days', '20', '-subj', '/CN=ops.example.gov', '-addext', 'subjectAltName=DNS:*.ops.example.gov')
    yield types.SimpleNamespace(d=d, ca=f'{d}/ca.crt', leaf=open(f'{d}/leaf.crt').read(),
                                ca_pem=open(f'{d}/ca.crt').read(), selfs=open(f'{d}/self.crt').read())
    shutil.rmtree(d, ignore_errors=True)


def _trust_fn(monkeypatch, ca_file):
    monkeypatch.setenv('SSL_CERT_FILE', ca_file)
    monkeypatch.delenv('SSL_CERT_DIR', raising=False)
    ns = {'re': re, 'os': os, 'subprocess': subprocess, 'tempfile': tempfile, 'shutil': shutil}
    exec(_src('_cert_trusted_for_name'), ns)
    return ns['_cert_trusted_for_name']


def test_trust_check_accepts_a_certificate_a_root_on_this_box_signed(monkeypatch, pki):
    f = _trust_fn(monkeypatch, pki.ca)
    assert f(pki.leaf, f'stream.{DOMAIN.split(".", 1)[1]}') is True


def test_trust_check_refuses_the_wrong_name_a_self_signed_certificate_and_garbage(monkeypatch, pki):
    f = _trust_fn(monkeypatch, pki.ca)
    assert f(pki.leaf, 'stream.other.example.org') is False
    assert f(pki.selfs, f'stream.{DOMAIN.split(".", 1)[1]}') is False
    assert f('', 'stream.ops.example.gov') is False
    assert f('not a certificate', 'stream.ops.example.gov') is False
    assert f(pki.leaf, '') is False


def test_trust_check_never_writes_a_key_and_cleans_up(monkeypatch, pki):
    seen = []
    f = _trust_fn(monkeypatch, pki.ca)
    real = tempfile.mkdtemp

    def spy(*a, **k):
        p = real(*a, **k)
        seen.append(p)
        return p
    monkeypatch.setattr(tempfile, 'mkdtemp', spy)
    f(pki.leaf, 'stream.ops.example.gov')
    assert seen and not any(os.path.exists(p) for p in seen)
    assert 'PRIVATE KEY' not in _src('_cert_trusted_for_name')


# ═════════════ 2. remote host in custom mode ═════════════

RFNS = ['_mediamtx_remote_state_parse', '_mediamtx_cert_sync_timer', '_mediamtx_yml_scalar',
        '_mediamtx_yml_wire_rtsp_tls', '_mediamtx_rtsp_tls_plan', '_cert_name_matches',
        '_extract_cert_names', '_mediamtx_converge_remote_custom_tls',
        '_mediamtx_remote_back_to_automatic']
RCONSTS = ['_MEDIAMTX_REMOTE_CERT', '_MEDIAMTX_REMOTE_KEY', '_MEDIAMTX_CERT_SYNC_UNIT',
           '_MEDIAMTX_REMOTE_STATE_SH', '_MEDIAMTX_REMOTE_CERT_PERMS', '_MEDIAMTX_REMOTE_CUSTOM_APPLY_SH']


class Host:
    """The console box plus the remote MediaMTX host, as the converge sees them."""

    def __init__(self, certs, yml=YML_EMPTY, custom='wild', settings=None, host_files=None):
        self.certs = certs
        self.custom = certs[custom] if custom else None
        self.yml = yml
        self.cert_pem = self.key_pem = None            # what is on the host now
        self.staged = {}
        self.restart_flags = []
        self.apply_ok = True
        self.state_ok = True
        self.copy_ok = True
        self.trusted = True
        self.editor_marked = False
        self.timer = []                                # systemctl verbs sent for the cert-sync timer
        self.unit_exists = True
        self.timer_enabled = False
        self.cleared = 0
        self.released = []
        self.stage_fail = False
        self.log = []
        self.cache_ready = False
        self.custom_expired = False
        self.install_calls = []
        self.install_ok = True
        self.started_service = 0
        self.start_rc = 0                              # exit code of the cert-sync service (ops #2118)
        self.settings = {'fqdn': 'ops.example.gov', 'ssl_mode': 'custom'}
        self.settings.update(settings or {})
        self.cfg = {'target_mode': 'remote', 'deployed': True, 'remote': {'host': HOST}}

    def ns(self):
        h = self

        def module_run_root(cfg, cmd, timeout=120, log_fn=None):
            if cmd == ns['_MEDIAMTX_REMOTE_STATE_SH']:
                if not h.state_ok:
                    return False, 'ssh: connect timed out'
                sums = ''
                if h.cert_pem is not None:
                    sums = (f'{hashlib.sha256(h.cert_pem.encode()).hexdigest()}  {RCERT}\n'
                            f'{hashlib.sha256(h.key_pem.encode()).hexdigest()}  {RKEY}\n')
                return True, f'Welcome banner\n##YML##\n{h.yml}##SHA##\n{sums}##END##\n'
            m = re.match(r'R=(\d); S=(/tmp/infratak-stg\.\w{8}); ', cmd)     # ops #1882: the private folder is $S
            assert m, cmd[:80]
            h.restart_flags.append(int(m.group(1)))
            S = m.group(2)
            if not h.apply_ok:
                return True, 'MTX_CUSTOM_OK=0\n'
            h.cert_pem = h.staged[S + '/mediamtx_stream.crt']
            h.key_pem = h.staged[S + '/mediamtx_stream.key']
            if S + '/mediamtx.yml' in h.staged:
                h.yml = h.staged[S + '/mediamtx.yml']
            h.staged.clear()
            return True, 'MTX_CUSTOM_OK=1\n'

        def module_copy(cfg, local, remote, timeout=30, log_fn=None):
            if not h.copy_ok:
                return False, 'scp failed'
            assert oct(os.stat(local).st_mode & 0o777) == '0o600', 'staged files are private'
            h.staged[remote] = open(local).read()
            return True, 'ok'

        def run_priv_chain(cmds, mode='and', timeout=120, **kw):
            h.timer.append(cmds[0][1])
            return types.SimpleNamespace(returncode=0)

        def sub_run(argv, *a, **kw):
            if argv[:1] == ['openssl']:
                if '-checkend' in argv and h.custom_expired:
                    return types.SimpleNamespace(returncode=1, stdout='', stderr='')
                return subprocess.run(argv, *a, **kw)
            if argv[:3] == ['systemctl', 'is-enabled', 'mediamtx-cert-sync.timer']:
                return types.SimpleNamespace(returncode=0 if h.timer_enabled else 1, stdout='', stderr='')
            if argv[:2] == ['systemctl', 'start']:
                h.started_service += 1
                return types.SimpleNamespace(returncode=h.start_rc, stdout='', stderr='')
            return types.SimpleNamespace(returncode=0, stdout='', stderr='')

        def exists(p):
            if p == ns['_MEDIAMTX_CERT_SYNC_UNIT']:
                return h.unit_exists
            return os.path.exists(p)
        ns = {'re': re, 'shlex': shlex, 'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=exists, join=os.path.join),
                                                    open=os.open, fdopen=os.fdopen, O_WRONLY=os.O_WRONLY,
                                                    O_CREAT=os.O_CREAT, O_TRUNC=os.O_TRUNC),
              'hashlib': hashlib, 'tempfile': tempfile, 'shutil': shutil,
              'time': types.SimpleNamespace(sleep=lambda s: None),
              'subprocess': types.SimpleNamespace(run=sub_run)}
        for n in RCONSTS:
            exec(_src(n), ns)
        for n in RFNS:
            exec(_src(n), ns)
        ns.update(
            load_settings=lambda: dict(h.settings),
            _get_module_deployment_config=lambda s, k: dict(h.cfg),
            _get_service_domain=lambda s, k: DOMAIN,
            _custom_cert_paths=lambda: h.custom or ('/none/c', '/none/k'),
            _read_own_or_priv=lambda p: open(p).read(),
            _cert_trusted_for_name=lambda pem, name: h.trusted,
            _mediamtx_remote_editor_tls=lambda s: h.editor_marked,
            _module_run_root=module_run_root, _module_copy=module_copy,
            _module_stage_dir=lambda c, log=None: h.stage_dir(),
            _module_stage_release=lambda c: h.released.append(1),
            _mediamtx_remote_clear_staging=lambda cfg: setattr(h, 'cleared', h.cleared + 1),
            _run_priv_chain=run_priv_chain, _sudo_wrap=lambda a: a,
            _caddy_acme_cert_base=lambda d=None: '/acme',
            _caddy_cert_pair_ready=lambda c, k: h.cache_ready,
            _mediamtx_remote_cert_sync_install=lambda cfg, host, name, log: h._install(name),
        )
        # the real subprocess is needed for the certificate checks inside the converge
        ns['subprocess'] = types.SimpleNamespace(run=sub_run)
        return ns

    def stage_dir(self):
        return None if self.stage_fail else '/tmp/infratak-stg.Ab3dEf9Z'

    def _install(self, name):
        self.install_calls.append(name)
        if self.install_ok:
            self.unit_exists = True            # the install made the units; the timer is enabled with them
        return self.install_ok

    def converge(self):
        return self.ns()['_mediamtx_converge_remote_custom_tls'](lambda m: self.log.append(m))

    def automatic(self, wait_s=120, install_missing=False):
        return self.ns()['_mediamtx_remote_back_to_automatic'](lambda m: self.log.append(m), wait_s,
                                                                install_missing)


def _pem(path):
    return open(path).read()


def test_a_remote_host_in_custom_mode_gets_the_uploaded_certificate_and_rtsps_rtmps_lines(certs):
    h = Host(certs)
    res = h.converge()
    assert res.startswith('wired'), res
    assert h.cert_pem == _pem(certs['wild'][0]) and h.key_pem == _pem(certs['wild'][1])
    assert f'rtspServerCert: {RCERT}' in h.yml and f'rtspServerKey: {RKEY}' in h.yml
    assert f'rtmpServerCert: {RCERT}' in h.yml and f'rtmpServerKey: {RKEY}' in h.yml
    assert re.search(r'(?m)^rtspEncryption: "optional"$', h.yml)
    assert h.restart_flags == [1]


def test_remote_hls_stays_off_and_empty_when_it_was(certs):
    h = Host(certs)
    h.converge()
    assert _hls(h.yml, 'hlsEncryption') == 'no' and _hls(h.yml, 'hlsServerCert') == ''


def test_the_daily_lets_encrypt_sync_is_turned_off_first(certs):
    """It would send an old Let's Encrypt certificate over the uploaded one each day."""
    h = Host(certs)
    h.converge()
    assert h.timer == ['disable']


def test_a_second_run_changes_nothing_and_does_not_restart(certs):
    h = Host(certs)
    h.converge()
    h.restart_flags.clear()
    assert h.converge() == 'already'
    assert h.restart_flags == [] and h.staged == {}


def test_a_replaced_certificate_is_copied_and_the_host_restarts_without_a_config_write(certs):
    h = Host(certs)
    h.converge()
    h.custom = certs['wild2']
    res = h.converge()
    assert res.startswith('wired'), res
    assert h.cert_pem == _pem(certs['wild2'][0])
    assert h.restart_flags == [1, 1]


def test_remote_lines_on_the_operators_own_path_are_not_changed_and_the_host_does_not_restart(certs):
    yml = YML_EMPTY
    for k in ('rtspServer', 'rtmpServer'):
        yml = yml.replace(f'{k}Cert:', f'{k}Cert: /etc/ssl/mine.crt').replace(f'{k}Key:', f'{k}Key: /etc/ssl/mine.key')
    h = Host(certs, yml=yml)
    res = h.converge()
    assert res.startswith('wired'), res               # the files are replaced (the web editor reads them)
    assert h.yml == yml
    assert h.restart_flags == [0], 'nothing in mediamtx.yml reads these files: no restart'


def test_hls_that_already_reads_the_host_certificate_follows_it_with_one_restart(certs):
    yml = YML_EMPTY.replace('hlsEncryption: no', 'hlsEncryption: yes') \
        .replace('hlsServerCert:', f'hlsServerCert: {RCERT}').replace('hlsServerKey:', f'hlsServerKey: {RKEY}')
    h = Host(certs, yml=yml)
    h.cert_pem, h.key_pem = 'OLD LE CERT\n', 'OLD LE KEY\n'
    h.converge()
    assert h.cert_pem == _pem(certs['wild'][0])
    assert _hls(h.yml, 'hlsServerCert') == RCERT and _hls(h.yml, 'hlsEncryption') == 'yes'
    assert h.restart_flags == [1]


def test_a_certificate_this_box_does_not_trust_is_never_put_under_hls_or_the_editor(certs):
    yml = YML_EMPTY.replace('hlsEncryption: no', 'hlsEncryption: yes') \
        .replace('hlsServerCert:', f'hlsServerCert: {RCERT}').replace('hlsServerKey:', f'hlsServerKey: {RKEY}')
    h = Host(certs, yml=yml)
    h.cert_pem, h.key_pem = 'OLD LE CERT\n', 'OLD LE KEY\n'
    h.trusted = False
    res = h.converge()
    assert res.startswith('skipped') and 'not trusted' in res
    assert h.cert_pem == 'OLD LE CERT\n' and h.yml == yml and h.restart_flags == []

    h2 = Host(certs)
    h2.editor_marked = True                      # Caddy already speaks https to the editor there
    h2.trusted = False
    assert h2.converge().startswith('skipped')
    assert h2.cert_pem is None and h2.restart_flags == []


def test_an_untrusted_certificate_is_still_used_for_rtsps_when_nothing_caddy_checks_reads_it(certs):
    h = Host(certs)
    h.trusted = False
    assert h.converge().startswith('wired')
    assert f'rtspServerCert: {RCERT}' in h.yml


def test_a_host_that_does_not_answer_is_reported_and_nothing_is_changed(certs):
    h = Host(certs)
    h.state_ok = False
    res = h.converge()
    assert res.startswith('failed') and 'next console start' in res
    assert h.staged == {} and h.restart_flags == []


def test_a_failed_copy_to_the_host_stops_before_anything_is_replaced(certs):
    h = Host(certs)
    h.copy_ok = False
    assert h.converge().startswith('failed')
    assert h.restart_flags == [] and h.cleared >= 1 and h.released      # ops #1882: the private folder goes too


def test_the_custom_certificate_is_staged_in_a_private_folder_never_a_fixed_tmp_name_ops1882(certs):
    h = Host(certs)
    seen = []
    ns = h.ns()
    real = ns['_module_copy']
    ns['_module_copy'] = lambda cfg, local, remote, timeout=30, log_fn=None: (seen.append(remote), real(cfg, local, remote, timeout, log_fn))[1]
    res = ns['_mediamtx_converge_remote_custom_tls'](lambda m: h.log.append(m))
    assert res.startswith('wired'), res
    assert seen and all(re.fullmatch(r'/tmp/infratak-stg\.\w{8}/mediamtx(_stream\.(crt|key)|\.yml)', r) for r in seen), seen
    assert h.released, 'the private folder is removed after the apply'


def test_no_private_folder_means_nothing_is_copied_ops1882(certs):
    h = Host(certs)
    h.stage_fail = True
    res = h.converge()
    assert res.startswith('failed') and h.staged == {} and h.restart_flags == []


def test_the_host_apply_script_names_no_fixed_tmp_file_ops1882():
    ns = {}
    for n in ('_MEDIAMTX_REMOTE_CERT_PERMS', '_MEDIAMTX_REMOTE_CUSTOM_APPLY_SH'):
        exec(_src(n), ns)
    assert '/tmp' not in ns['_MEDIAMTX_REMOTE_CUSTOM_APPLY_SH']
    assert '$S/mediamtx_stream.crt' in ns['_MEDIAMTX_REMOTE_CUSTOM_APPLY_SH']


def test_a_host_that_does_not_start_with_the_certificate_is_reported_as_rolled_back(certs):
    h = Host(certs)
    h.apply_ok = False
    res = h.converge()
    assert res.startswith('failed') and 'rolled back' in res


@pytest.mark.parametrize('what', ['local', 'automatic', 'no_domain', 'wrong_name', 'expired', 'no_cert', 'no_yml'])
def test_cases_that_are_left_alone(certs, what):
    h = Host(certs)
    if what == 'local':
        h.cfg = {'target_mode': 'local', 'deployed': True, 'remote': {}}
    elif what == 'automatic':
        h.settings['ssl_mode'] = 'fqdn'
    elif what == 'no_domain':
        h.settings['fqdn'] = ''
    elif what == 'wrong_name':
        h.custom = certs['other']
    elif what == 'expired':
        h.custom_expired = True
    elif what == 'no_cert':
        h.custom = None
    elif what == 'no_yml':
        h.yml = ''
    res = h.converge()
    assert res.startswith('skipped'), res
    assert h.staged == {} and h.restart_flags == []


# ───────── the script that runs on the host: executed for real, in a sandbox ─────────

def _run_apply(tmp, restart, mtx_active_after_restart=True, had_old=True, with_yml=True):
    """Run _MEDIAMTX_REMOTE_CUSTOM_APPLY_SH with its paths moved under `tmp`, and systemctl,
    chown, chmod, restorecon and sleep replaced by shims."""
    ns = {}
    for n in ('_MEDIAMTX_REMOTE_CERT_PERMS', '_MEDIAMTX_REMOTE_CUSTOM_APPLY_SH'):
        exec(_src(n), ns)
    sh = ns['_MEDIAMTX_REMOTE_CUSTOM_APPLY_SH']
    for a, b in (('/etc/mediamtx/certs', f'{tmp}/etc/mediamtx/certs'), ('/usr/local/etc', f'{tmp}/usr/local/etc')):
        sh = sh.replace(a, b)
    bindir = pathlib.Path(tmp, 'bin')
    bindir.mkdir(exist_ok=True)
    state = pathlib.Path(tmp, 'state')
    state.mkdir(exist_ok=True)
    shim = {
        'systemctl': ('#!/bin/sh\nif [ "$1" = restart ]; then echo restart >> %s/log; '
                      'echo $(( $(cat %s/n 2>/dev/null || echo 0) + 1 )) > %s/n; fi\n'
                      'if [ "$1" = is-active ]; then n=$(cat %s/n 2>/dev/null || echo 0); '
                      'if [ "$n" = 1 ] && [ "%s" = no ]; then echo failed; exit 3; fi; echo active; fi\n'
                      % (state, state, state, state, 'yes' if mtx_active_after_restart else 'no')),
        'chown': '#!/bin/sh\nexit 0\n', 'chmod': '#!/bin/sh\nexit 0\n', 'sleep': '#!/bin/sh\nexit 0\n',
        'restorecon': '#!/bin/sh\nexit 0\n',
    }
    for k, v in shim.items():
        p = bindir / k
        p.write_text(v)
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    certs_dir = pathlib.Path(tmp, 'etc/mediamtx/certs')
    etc = pathlib.Path(tmp, 'usr/local/etc')
    pathlib.Path(tmp, 'tmp').mkdir(exist_ok=True)
    certs_dir.mkdir(parents=True, exist_ok=True)
    etc.mkdir(parents=True, exist_ok=True)
    if had_old:
        (certs_dir / 'stream.crt').write_text('OLD CERT\n')
        (certs_dir / 'stream.key').write_text('OLD KEY\n')
    (etc / 'mediamtx.yml').write_text('OLD YML\n')
    pathlib.Path(tmp, 'tmp/mediamtx_stream.crt').write_text('NEW CERT\n')
    pathlib.Path(tmp, 'tmp/mediamtx_stream.key').write_text('NEW KEY\n')
    if with_yml:
        pathlib.Path(tmp, 'tmp/mediamtx.yml').write_text('NEW YML\n')
    env = dict(os.environ, PATH=f'{bindir}:/usr/bin:/bin')
    r = subprocess.run(['sh', '-c', f'R={restart}; S={tmp}/tmp; ' + sh], capture_output=True, text=True, env=env, timeout=60)
    log = (state / 'log').read_text().split() if (state / 'log').exists() else []
    return r, certs_dir, etc, log


def test_host_script_is_valid_sh():
    ns = {}
    for n in ('_MEDIAMTX_REMOTE_CERT_PERMS', '_MEDIAMTX_REMOTE_CUSTOM_APPLY_SH'):
        exec(_src(n), ns)
    r = subprocess.run(['sh', '-n', '-c', 'R=1; ' + ns['_MEDIAMTX_REMOTE_CUSTOM_APPLY_SH']], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_host_script_replaces_the_files_and_the_config_and_restarts_once(tmp_path):
    r, cd, etc, log = _run_apply(str(tmp_path), restart=1)
    assert 'MTX_CUSTOM_OK=1' in r.stdout, r.stdout + r.stderr
    assert (cd / 'stream.crt').read_text() == 'NEW CERT\n' and (cd / 'stream.key').read_text() == 'NEW KEY\n'
    assert (etc / 'mediamtx.yml').read_text() == 'NEW YML\n'
    assert log == ['restart']
    assert not (cd / '.pre-custom').exists(), 'no old private key is left behind'


def test_host_script_puts_everything_back_when_mediamtx_does_not_start(tmp_path):
    r, cd, etc, log = _run_apply(str(tmp_path), restart=1, mtx_active_after_restart=False)
    assert 'MTX_CUSTOM_OK=0' in r.stdout, r.stdout + r.stderr
    assert (cd / 'stream.crt').read_text() == 'OLD CERT\n' and (cd / 'stream.key').read_text() == 'OLD KEY\n'
    assert (etc / 'mediamtx.yml').read_text() == 'OLD YML\n'
    assert log == ['restart', 'restart'], 'one try, one to bring the old config back'
    assert not (cd / '.pre-custom').exists()


def test_host_script_removes_the_new_files_when_there_were_none_before_and_the_start_fails(tmp_path):
    r, cd, etc, log = _run_apply(str(tmp_path), restart=1, mtx_active_after_restart=False, had_old=False)
    assert 'MTX_CUSTOM_OK=0' in r.stdout
    assert not (cd / 'stream.crt').exists() and not (cd / 'stream.key').exists()


def test_host_script_with_r0_replaces_the_files_and_never_restarts(tmp_path):
    r, cd, etc, log = _run_apply(str(tmp_path), restart=0, with_yml=False)
    assert 'MTX_CUSTOM_OK=1' in r.stdout
    assert (cd / 'stream.crt').read_text() == 'NEW CERT\n'
    assert (etc / 'mediamtx.yml').read_text() == 'OLD YML\n'
    assert log == []


# ───────── back to automatic ─────────

def test_switch_back_turns_the_daily_sync_on_and_runs_it_once_caddy_has_the_certificate(certs):
    h = Host(certs, settings={'ssl_mode': 'fqdn'})
    h.cache_ready = True
    assert h.automatic() == 'synced'
    assert h.timer == ['enable'] and h.started_service == 1


def test_switch_back_does_not_say_synced_when_the_sync_service_failed(certs):
    """ops #2118: the sync unit exits 1 when the host refuses the copy (a non-root SSH user used
    to hit this). The exit code was ignored and the console printed `synced` while the host kept
    the custom certificate."""
    h = Host(certs, settings={'ssl_mode': 'fqdn'})
    h.cache_ready = True
    h.start_rc = 1
    res = h.automatic()
    assert res.startswith('failed'), res
    assert 'journalctl -u mediamtx-cert-sync' in res
    assert any('did NOT reach' in m for m in h.log)
    assert not any('sent to' in m for m in h.log), 'no success line for a sync that failed'


def test_switch_back_waits_when_caddy_has_not_issued_yet(certs):
    h = Host(certs, settings={'ssl_mode': 'fqdn'})
    assert h.automatic(wait_s=10) == 'waiting'
    assert h.timer == ['enable'] and h.started_service == 0


def test_a_daily_sync_that_is_already_on_is_left_alone_at_every_console_start(certs):
    h = Host(certs, settings={'ssl_mode': 'fqdn'})
    h.timer_enabled = True
    assert h.automatic().startswith('skipped')
    assert h.timer == [] and h.started_service == 0


def test_switch_back_installs_the_daily_sync_for_a_host_that_was_deployed_in_custom_mode(certs):
    """A host deployed in custom mode never got the timer. Without it the uploaded certificate on the
    host is never replaced by Caddy's and runs out."""
    h = Host(certs, settings={'ssl_mode': 'fqdn'})
    h.unit_exists = False
    h.cache_ready = True
    assert h.automatic(install_missing=True) == 'synced'
    assert h.install_calls == [DOMAIN] and h.started_service == 1


def test_switch_back_says_so_when_the_daily_sync_cannot_be_installed(certs):
    h = Host(certs, settings={'ssl_mode': 'fqdn'})
    h.unit_exists, h.install_ok = False, False
    assert h.automatic(install_missing=True).startswith('failed')
    assert h.started_service == 0


def test_a_console_start_never_installs_a_daily_sync_by_itself(certs):
    h = Host(certs, settings={'ssl_mode': 'fqdn'})
    h.unit_exists = False
    assert h.automatic().startswith('skipped') and h.install_calls == []


def test_the_switch_itself_asks_for_the_install_and_the_start_does_not():
    assert 'install_missing=True' in _fn('caddy_set_ssl_mode')
    assert 'install_missing' not in _fn('_startup_converge_mediamtx_remote_cert')


def test_the_remote_deploy_installs_the_sync_through_the_same_helper_as_before_the_change():
    deploy = APP[APP.index('Step 8/8: SSL Certificates (remote)'):APP.index('ops #1149: the stream certificate is on the host now')]
    assert '_mediamtx_remote_cert_sync_install(deploy_cfg, host, mtx_domain, plog)' in deploy
    helper = _fn('_mediamtx_remote_cert_sync_install')
    for ph in ('MTX_DOMAIN_PLACEHOLDER', 'MTX_HOST_PLACEHOLDER', 'MTX_USER_PLACEHOLDER', 'MTX_PORT_PLACEHOLDER',
               'MTX_KEYFILE_PLACEHOLDER'):
        assert ph in helper
    assert "'enable', '--now', 'mediamtx-cert-sync.timer'" in helper and 'OnCalendar=daily' in helper


def test_the_install_helper_fills_the_script_writes_both_units_and_enables_the_timer(tmp_path):
    calls = {'units': {}, 'chain': None, 'script': None, 'log': []}

    class BrokerError(Exception):
        pass

    def gd_install(name, tpl, vals):
        calls['script'] = (name, dict(vals))
    ns = {'os': os, 'BrokerError': BrokerError, '_makedirs_priv': lambda p, exist_ok=True: None,
          '_gd_install_script': gd_install, '_gd_template': lambda n: 'tpl',
          '_mediamtx_record_host_key': lambda h, p, plog=None: calls.setdefault('hostkey', (h, p)),
          '_write_priv': lambda p, c, *a, **k: calls['units'].__setitem__(p, c),
          '_run_priv_chain': lambda cmds, mode='and', **k: calls.__setitem__('chain', cmds)}
    exec(_src('_mediamtx_remote_cert_sync_install'), ns)
    cfg = {'remote': {'ssh_user': 'fiops', 'ssh_port': 2222, 'ssh_key_path': str(tmp_path / 'nokey')}}
    assert ns['_mediamtx_remote_cert_sync_install'](cfg, HOST, DOMAIN, calls['log'].append) is True
    assert calls['script'][1] == {'MTX_DOMAIN_PLACEHOLDER': DOMAIN, 'MTX_HOST_PLACEHOLDER': HOST,
                                  'MTX_USER_PLACEHOLDER': 'fiops', 'MTX_PORT_PLACEHOLDER': '2222',
                                  'MTX_KEYFILE_PLACEHOLDER': ''}
    assert calls['hostkey'] == (HOST, 2222), 'the console records the host key for the sync (ops #2206)'
    assert set(calls['units']) == {'/etc/systemd/system/mediamtx-cert-sync.service',
                                   '/etc/systemd/system/mediamtx-cert-sync.timer'}
    assert calls['chain'] == [['systemctl', 'daemon-reload'], ['systemctl', 'enable', '--now', 'mediamtx-cert-sync.timer']]

    def refuse(*a, **k):
        raise BrokerError('denied')
    ns['_gd_install_script'] = refuse
    calls['units'].clear()
    assert ns['_mediamtx_remote_cert_sync_install'](cfg, HOST, DOMAIN, calls['log'].append) is False
    assert calls['units'] == {}, 'no unit is written when the script could not be installed'


@pytest.mark.parametrize('what', ['custom', 'no_unit', 'local'])
def test_switch_back_does_nothing_when_it_does_not_apply(certs, what):
    h = Host(certs, settings={'ssl_mode': 'fqdn'})
    if what == 'custom':
        h.settings['ssl_mode'] = 'custom'
    elif what == 'no_unit':
        h.unit_exists = False
    else:
        h.cfg = {'target_mode': 'local', 'deployed': True, 'remote': {}}
    assert h.automatic().startswith('skipped')
    assert h.timer == []


# ───────── where it is called from ─────────

def test_remote_deploy_in_custom_mode_does_not_wait_for_a_caddy_certificate():
    deploy = APP[APP.index('Step 8/8: SSL Certificates (remote)'):APP.index('ops #1149: the stream certificate is on the host now')]
    assert "== 'custom'" in deploy and '_mediamtx_converge_remote_custom_tls(plog)' in deploy
    assert deploy.index('_mediamtx_converge_remote_custom_tls') < deploy.index('Waiting for Caddy to issue cert')


def test_console_start_puts_the_certificate_on_the_host_before_the_editor_tls_check_reads_it():
    body = _fn('_startup_converge_mediamtx_remote_hls_port')
    assert body.index('_startup_converge_mediamtx_remote_cert()') < body.index('_startup_converge_mediamtx_remote_editor_tls(')
    cert = _fn('_startup_converge_mediamtx_remote_cert')
    assert '_mediamtx_converge_remote_custom_tls' in cert and '_mediamtx_remote_back_to_automatic' in cert


def test_upload_and_switch_back_reach_a_remote_host_too():
    up = _fn('caddy_custom_cert')
    assert '_mediamtx_converge_remote_custom_tls' in up
    back = _fn('caddy_set_ssl_mode')
    assert '_mediamtx_remote_back_to_automatic' in back


def test_the_remote_pass_never_touches_caddy_or_hls_encryption():
    body = _fn('_mediamtx_converge_remote_custom_tls')
    assert 'generate_caddyfile' not in body and '_caddy_regenerate_if_fqdn' not in body
    assert "'hlsEncryption'" in body        # read only: it decides whether Caddy reads the host certificate
    assert "_mediamtx_rtsp_tls_plan(yml_txt" in body and "proto='hls'" not in body


def test_the_certificate_files_on_the_host_are_never_world_readable():
    ns = {}
    exec(_src('_MEDIAMTX_REMOTE_CERT_PERMS'), ns)
    assert 'chmod 640' in ns['_MEDIAMTX_REMOTE_CERT_PERMS'] and 'root:takwerx' in ns['_MEDIAMTX_REMOTE_CERT_PERMS']
    sh = _src('_MEDIAMTX_REMOTE_CUSTOM_APPLY_SH')
    assert 'chmod 700 $B' in sh and 'rm -rf $B' in sh
