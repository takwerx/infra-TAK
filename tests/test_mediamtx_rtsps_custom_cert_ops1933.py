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
"""ops #1933: RTSPS (8322) on a box in Custom Certificate mode.

In custom mode Caddy issues no ACME certificate. The MediaMTX deploy and the startup converge
waited for the file Caddy would have written, so `rtspServerCert` / `rtspServerKey` stayed empty
and RTSPS stayed off (Corona's box: wildcard custom certificate). The fix gives MediaMTX its own
copy of the uploaded certificate and wires only the RTSP lines.

Each test runs the real functions from app.py with the box's files, systemctl and openssl
replaced by a small fake box, so what is checked is the config text and the order of steps.
"""
import ast
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(APP)

YML = '/usr/local/etc/mediamtx.yml'
DOMAIN = 'stream.ops.example.gov'
ACME_DIR = '/acme/' + DOMAIN
ACME_CERT = f'{ACME_DIR}/{DOMAIN}.crt'
ACME_KEY = f'{ACME_DIR}/{DOMAIN}.key'
COPY_CERT = '/usr/local/etc/mediamtx-certs/custom.crt'
COPY_KEY = '/usr/local/etc/mediamtx-certs/custom.key'

YML_EMPTY = """logLevel: info
rtspEncryption: "no"
rtspAddress: :8554
rtspsAddress: :8322
rtspServerKey:
rtspServerCert:
hlsEncryption: no
hlsServerKey:
hlsServerCert:
rtmpServerKey:
rtmpServerCert:
paths:
  all_others:
"""


def _src(name):
    for node in _TREE.body:
        if isinstance(node, (ast.FunctionDef, ast.Assign)):
            n = node.name if isinstance(node, ast.FunctionDef) else getattr(node.targets[0], 'id', '')
            if n == name:
                return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found in app.py')


PURE = ['_mediamtx_yml_scalar', '_mediamtx_yml_wire_rtsp_tls', '_mediamtx_rtsp_tls_plan']
CONSTS = ['_MEDIAMTX_CUSTOM_CERT_DIR', '_MEDIAMTX_CUSTOM_CERT', '_MEDIAMTX_CUSTOM_KEY']
FUNCS = ['_mediamtx_active_for', '_mediamtx_custom_cert_copy_write',
         '_mediamtx_converge_rtsp_tls', '_cert_name_matches', '_extract_cert_names']


def _ns(**extra):
    ns = {'re': re, 'os': os, 'subprocess': subprocess, 'time': types.SimpleNamespace(sleep=lambda s: None)}
    for n in CONSTS + PURE:
        exec(_src(n), ns)
    ns.update(extra)
    return ns


@pytest.fixture(scope='module')
def certs():
    d = tempfile.mkdtemp(prefix='t1933-')

    def make(name, cn, san, days):
        crt, key = f'{d}/{name}.crt', f'{d}/{name}.key'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key,
                        '-out', crt, '-days', str(days), '-subj', f'/CN={cn}',
                        '-addext', f'subjectAltName=DNS:{san}'],
                       check=True, capture_output=True)
        return crt, key
    out = {'wild': make('wild', 'ops.example.gov', '*.ops.example.gov', 30),
           'wild2': make('wild2', 'ops.example.gov', '*.ops.example.gov', 60),
           'other': make('other', 'else.example.org', '*.else.example.org', 30)}
    # an already-expired certificate (-days -1 is refused by some OpenSSL builds: use -not_after)
    crt, key = f'{d}/old.crt', f'{d}/old.key'
    r = subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key,
                        '-out', crt, '-days', '1', '-subj', '/CN=ops.example.gov',
                        '-addext', 'subjectAltName=DNS:*.ops.example.gov'],
                       capture_output=True)
    out['old'] = (crt, key)
    out['expired_ok'] = False
    try:
        r = subprocess.run(['openssl', 'x509', '-in', crt, '-noout', '-checkend', '-86400'],
                           capture_output=True)
        out['expired_ok'] = r.returncode == 0
    except Exception:
        pass
    yield out
    shutil.rmtree(d, ignore_errors=True)


class Box:
    """A fake box: the files the converge reads and writes, and systemctl."""

    def __init__(self, yml=YML_EMPTY, settings=None, custom=None, active=True, acme_ready=False,
                 acme_pem=''):
        self.fs = {YML: yml}
        self.calls = []
        self.active = active
        self.chmods = []
        self.settings = {'fqdn': 'ops.example.gov', 'ssl_mode': 'custom'}
        self.settings.update(settings or {})
        self.custom = custom
        self.acme_ready = acme_ready
        self.acme_pem = acme_pem
        self.restarts = 0
        self.log = []
        self.local = {'/usr/local/bin/mediamtx': True, YML: True}
        self.fail_write_yml = False
        self.acme_expired = False
        self.custom_expired = False
        self.trusted = True          # does this box's trust store accept the uploaded certificate (ops #1948)

    # --- the functions the converge calls ---
    def ns(self):
        box = self
        real_run = subprocess.run

        def run(argv, *a, **kw):
            if argv and argv[0] == 'openssl':
                if '-checkend' in argv:
                    gone = box.acme_expired if kw.get('input') is not None else box.custom_expired
                    if gone:
                        return types.SimpleNamespace(returncode=1, stdout='', stderr='')
                return real_run(argv, *a, **kw)
            box.calls.append(list(argv))
            if argv[:2] == ['systemctl', 'restart']:
                box.restarts += 1
            r = types.SimpleNamespace(returncode=0, stdout='', stderr='')
            if argv[:2] == ['systemctl', 'is-active']:
                r.stdout = 'active\n' if box.active else 'failed\n'
            return r

        def exists(p):
            if p in box.local:
                return box.local[p]
            if box.custom and p in box.custom:
                return True
            return os.path.exists(p)

        def read_own_or_priv(p):
            if box.custom and p in box.custom:
                return open(p).read()
            return box.fs[p]

        def read_priv(p):
            if p == ACME_CERT:
                return box.acme_pem
            if p not in box.fs:
                raise FileNotFoundError(p)
            return box.fs[p]

        def write_priv(p, content, mode='w', perm=None, atomic=None):
            if p == YML and box.fail_write_yml:
                return
            box.fs[p] = content
            if perm is not None:
                box.chmods.append((p, perm))

        ns = _ns()
        ns.update(
            os=types.SimpleNamespace(path=types.SimpleNamespace(exists=exists)),
            subprocess=types.SimpleNamespace(run=run),
            load_settings=lambda: dict(box.settings),
            _get_module_deployment_config=lambda s, k: {},
            _get_service_domain=lambda s, k: DOMAIN,
            _caddy_acme_cert_base=lambda d=None: '/acme',
            _caddy_cert_pair_ready=lambda c, k: box.acme_ready,
            _grant_caddy_cert_read=lambda *a: box.calls.append(['grant-caddy-read']),
            _custom_cert_paths=lambda: box.custom if box.custom else ('/none/c', '/none/k'),
            _read_own_or_priv=read_own_or_priv, _read_priv=read_priv, _write_priv=write_priv,
            _makedirs_priv=lambda p, mode=None, exist_ok=True: box.calls.append(['mkdir', p]),
            _sudo_wrap=lambda argv: argv,
            _mediamtx_owner=lambda: 'mediamtx',
            _mediamtx_chown_yml=lambda y: box.calls.append(['chown-yml', y]),
            _cert_trusted_for_name=lambda pem, name: box.trusted,
        )
        # the real file readers/openssl helpers run on the real temp certificates
        ns['subprocess'] = types.SimpleNamespace(run=run)
        for n in ('_cert_name_matches',):
            exec(_src(n), ns)
        # _extract_cert_names shells out to real openssl through the same run()
        exec(_src('_extract_cert_names'), ns)
        for n in ('_mediamtx_active_for', '_mediamtx_custom_cert_copy_write', '_mediamtx_converge_rtsp_tls'):
            exec(_src(n), ns)
        return ns

    def converge(self):
        ns = self.ns()
        return ns['_mediamtx_converge_rtsp_tls'](lambda m: self.log.append(m))


# ───────────────────────── the config text (pure) ─────────────────────────

MANAGED = {ACME_CERT, ACME_KEY, COPY_CERT, COPY_KEY}


def _plan(txt, cert=COPY_CERT, key=COPY_KEY):
    return _ns()['_mediamtx_rtsp_tls_plan'](txt, cert, key, MANAGED)


def test_empty_lines_are_wired_and_encryption_turned_on():
    out = _plan(YML_EMPTY)
    assert out is not None
    assert f'rtspServerCert: {COPY_CERT}' in out and f'rtspServerKey: {COPY_KEY}' in out
    assert re.search(r'(?m)^rtspEncryption: "optional"$', out)


def test_only_the_rtsp_lines_change():
    out = _plan(YML_EMPTY)
    keep = [l for l in YML_EMPTY.splitlines() if not l.startswith(('rtspServer', 'rtspEncryption'))]
    got = [l for l in out.splitlines() if not l.startswith(('rtspServer', 'rtspEncryption'))]
    assert got == keep, 'HLS, RTMP and every other line must be untouched (HLS goes through Caddy)'
    assert re.search(r'(?m)^hlsEncryption: no$', out)
    assert re.search(r'(?m)^hlsServerCert:$', out)


def test_already_wired_is_no_change():
    once = _plan(YML_EMPTY)
    assert _plan(once) is None


def test_operator_path_is_left_alone():
    txt = YML_EMPTY.replace('rtspServerCert:', 'rtspServerCert: /etc/ssl/mine.crt') \
                   .replace('rtspServerKey:', 'rtspServerKey: /etc/ssl/mine.key')
    assert _plan(txt) is None


def test_lets_encrypt_path_moves_to_custom_and_keeps_the_encryption_setting():
    txt = YML_EMPTY.replace('rtspServerCert:', f'rtspServerCert: {ACME_CERT}') \
                   .replace('rtspServerKey:', f'rtspServerKey: {ACME_KEY}') \
                   .replace('rtspEncryption: "no"', 'rtspEncryption: "strict"')
    out = _plan(txt)
    assert f'rtspServerCert: {COPY_CERT}' in out
    assert 'rtspEncryption: "strict"' in out


def test_encryption_the_operator_turned_off_stays_off_when_only_the_path_moves():
    txt = YML_EMPTY.replace('rtspServerCert:', f'rtspServerCert: {ACME_CERT}') \
                   .replace('rtspServerKey:', f'rtspServerKey: {ACME_KEY}')
    out = _plan(txt)
    assert 'rtspEncryption: "no"' in out


def test_continuation_style_lines_are_replaced_not_stacked():
    txt = YML_EMPTY.replace('rtspServerCert:\n', f'rtspServerCert:\n  {ACME_CERT}\n') \
                   .replace('rtspServerKey:\n', f'rtspServerKey:\n  {ACME_KEY}\n')
    out = _plan(txt)
    assert f'  {ACME_CERT}' not in out
    assert f'rtspServerCert: {COPY_CERT}' in out


def test_empty_rtsp_lines_with_hls_already_wired_get_rtsp_only():
    """Case C from ops #1933: RTSP lines empty while HLS holds Caddy's certificate."""
    txt = YML_EMPTY.replace('hlsEncryption: no', 'hlsEncryption: yes') \
                   .replace('hlsServerCert:', f'hlsServerCert: {ACME_CERT}') \
                   .replace('hlsServerKey:', f'hlsServerKey: {ACME_KEY}')
    out = _plan(txt, ACME_CERT, ACME_KEY)
    assert f'rtspServerCert: {ACME_CERT}' in out
    assert 'hlsEncryption: yes' in out and f'hlsServerCert: {ACME_CERT}' in out


# ───────────────────────── the whole converge, on a fake box ─────────────────────────

def test_custom_mode_wires_rtsps_and_restarts_once(certs):
    box = Box(custom=certs['wild'])
    res = box.converge()
    assert res.startswith('wired'), res
    assert f'rtspServerCert: {COPY_CERT}' in box.fs[YML]
    assert re.search(r'(?m)^rtspEncryption: "optional"$', box.fs[YML])
    assert box.fs[COPY_CERT].strip() == open(certs['wild'][0]).read().strip()
    assert box.fs[COPY_KEY].strip() == open(certs['wild'][1]).read().strip()
    assert box.restarts == 1


def test_copy_is_private_and_owned_by_the_mediamtx_account(certs):
    box = Box(custom=certs['wild'])
    box.converge()
    assert (COPY_KEY, 0o600) in box.chmods
    assert ['chown', 'mediamtx:mediamtx', '/usr/local/etc/mediamtx-certs'] in box.calls
    assert ['chmod', '750', '/usr/local/etc/mediamtx-certs'] in box.calls
    assert ['chown', '-h', 'mediamtx:mediamtx', COPY_KEY, COPY_CERT] in box.calls
    # the copy exists and is owned BEFORE the config points at it, and before the restart
    order = [c[0] if c[0] != 'systemctl' else ' '.join(c[:2]) for c in box.calls]
    assert order.index('mkdir') < order.index('systemctl restart')


def test_second_run_changes_nothing_and_does_not_restart(certs):
    box = Box(custom=certs['wild'])
    box.converge()
    box.restarts = 0
    box.calls.clear()
    assert box.converge() == 'already'
    assert box.restarts == 0


def test_replaced_certificate_is_copied_and_mediamtx_restarted(certs):
    box = Box(custom=certs['wild'])
    box.converge()
    box.restarts = 0
    box.custom = certs['wild2']
    res = box.converge()
    assert res.startswith('wired'), res
    assert box.fs[COPY_CERT].strip() == open(certs['wild2'][0]).read().strip()
    assert box.restarts == 1, 'MediaMTX reads the certificate only at start'


def test_failed_start_puts_the_old_config_back(certs):
    box = Box(custom=certs['wild'], active=False)
    res = box.converge()
    assert res.startswith('failed'), res
    assert box.fs[YML] == YML_EMPTY
    assert box.restarts == 2, 'one restart to try, one to bring the old config back'


def test_yml_write_that_does_not_take_is_reported_and_undone(certs):
    box = Box(custom=certs['wild'])
    box.fail_write_yml = True
    res = box.converge()
    assert res.startswith('failed'), res
    assert box.fs[YML] == YML_EMPTY
    assert box.restarts == 0


@pytest.mark.parametrize('settings,why', [
    ({'fqdn': ''}, 'no domain'),
])
def test_no_domain_is_left_alone(certs, settings, why):
    box = Box(custom=certs['wild'], settings=settings)
    assert box.converge().startswith('skipped'), why
    assert box.fs[YML] == YML_EMPTY and box.restarts == 0


def test_mediamtx_not_installed_is_left_alone(certs):
    box = Box(custom=certs['wild'])
    box.local['/usr/local/bin/mediamtx'] = False
    assert box.converge().startswith('skipped')
    assert box.restarts == 0


def test_certificate_that_does_not_cover_the_stream_name_is_not_wired(certs):
    box = Box(custom=certs['other'])
    res = box.converge()
    assert res.startswith('skipped') and DOMAIN in res
    assert box.fs[YML] == YML_EMPTY and box.restarts == 0


def test_custom_mode_without_a_stored_certificate_is_left_alone():
    box = Box(custom=None)
    assert box.converge().startswith('skipped')
    assert box.restarts == 0


def test_operator_path_in_yml_is_never_replaced_even_when_the_certificate_changes(certs):
    yml = YML_EMPTY.replace('rtspServerCert:', 'rtspServerCert: /etc/ssl/mine.crt') \
                   .replace('rtspServerKey:', 'rtspServerKey: /etc/ssl/mine.key') \
                   .replace('rtmpServerCert:', 'rtmpServerCert: /etc/ssl/mine.crt') \
                   .replace('rtmpServerKey:', 'rtmpServerKey: /etc/ssl/mine.key')
    box = Box(yml=yml, custom=certs['wild'])
    assert box.converge() == 'already'
    assert box.fs[YML] == yml
    assert COPY_CERT not in box.fs, 'no private copy is made for a path nobody reads'
    assert box.restarts == 0


def test_automatic_mode_waits_until_caddy_has_the_certificate(certs):
    box = Box(settings={'ssl_mode': 'fqdn'}, acme_ready=False)
    assert box.converge().startswith('waiting')
    assert box.fs[YML] == YML_EMPTY and box.restarts == 0


def test_switch_back_to_automatic_moves_rtsps_onto_caddys_certificate(certs):
    yml = YML_EMPTY.replace('rtspServerCert:', f'rtspServerCert: {COPY_CERT}') \
                   .replace('rtspServerKey:', f'rtspServerKey: {COPY_KEY}') \
                   .replace('rtspEncryption: "no"', 'rtspEncryption: "optional"')
    pem = open(certs['wild'][0]).read()
    box = Box(yml=yml, settings={'ssl_mode': 'fqdn'}, acme_ready=True, acme_pem=pem)
    res = box.converge()
    assert res.startswith('wired'), res
    assert f'rtspServerCert: {ACME_CERT}' in box.fs[YML]
    assert ['grant-caddy-read'] in box.calls, 'MediaMTX must be able to read it before it restarts'


def test_switch_back_does_not_move_rtsps_onto_an_expired_certificate(certs):
    """A Let's Encrypt certificate can sit in Caddy's store from before the switch to custom."""
    yml = YML_EMPTY.replace('rtspServerCert:', f'rtspServerCert: {COPY_CERT}') \
                   .replace('rtspServerKey:', f'rtspServerKey: {COPY_KEY}')
    box = Box(yml=yml, settings={'ssl_mode': 'fqdn'}, acme_ready=True,
              acme_pem=open(certs['wild'][0]).read())
    box.acme_expired = True
    assert box.converge().startswith('waiting')
    assert box.fs[YML] == yml and box.restarts == 0


def test_an_expired_custom_certificate_is_not_wired(certs):
    box = Box(custom=certs['wild'])
    box.custom_expired = True
    res = box.converge()
    assert res.startswith('skipped') and 'expired' in res
    assert box.fs[YML] == YML_EMPTY and box.restarts == 0


# ───────────────────────── where it is called from ─────────────────────────

def _fn(name):
    m = re.search(r'^def %s\(.*?(?=^\S)' % re.escape(name), APP, re.S | re.M)
    assert m, f'{name} not found in app.py'
    return m.group(0)


def test_the_new_functions_never_switch_hls_on_or_touch_caddy():
    """ops #1948 lets the converge MOVE hls lines that are already on a managed path, but it
    still never writes hlsEncryption and never regenerates Caddy."""
    body = _fn('_mediamtx_converge_rtsp_tls') + _fn('_mediamtx_yml_wire_rtsp_tls')
    assert "'hlsEncryption'" not in body and 'hlsEncryption:' not in body
    assert '_caddy_regenerate_if_fqdn' not in body and 'generate_caddyfile' not in body


def test_startup_runs_it_before_the_unit_converge_and_the_old_converge_skips_custom_mode():
    a = APP.index('_mediamtx_converge_rtsp_tls()')
    b = APP.index('_startup_converge_mediamtx_unit_nonroot()', a)
    assert a < b
    assert "(settings.get('ssl_mode') or '') == 'custom'" in _fn('_startup_converge_mediamtx_ssl')


def test_deploy_does_not_wait_for_a_certificate_caddy_will_never_issue():
    deploy = APP[APP.index('Step 7: Caddy integration'):APP.index('Verify MediaMTX is up')]
    assert "== 'custom'" in deploy and '_mediamtx_converge_rtsp_tls(plog)' in deploy
    assert 'range(0 if _custom_mode else 30)' in deploy


def test_upload_and_switch_back_follow_the_certificate():
    up = _fn('caddy_custom_cert')
    assert '_mediamtx_converge_rtsp_tls' in up
    back = _fn('caddy_set_ssl_mode')
    assert '_mediamtx_converge_rtsp_tls' in back


def test_uninstall_removes_the_private_copy_and_a_move_of_account_hands_it_over():
    assert "'rm', '-rf', _MEDIAMTX_CUSTOM_CERT_DIR" in APP
    assert '_MEDIAMTX_CUSTOM_CERT_DIR' in _fn('_mediamtx_hand_over_files')


# ───────────────────────── RTMPS (1936): same certificate, encryption left alone ─────────────────────────

def _plan_rtmp(txt, cert=COPY_CERT, key=COPY_KEY):
    return _ns()['_mediamtx_rtsp_tls_plan'](txt, cert, key, MANAGED, proto='rtmp')


YML_RTMP_OPTIONAL = YML_EMPTY.replace('rtmpServerKey:', 'rtmpEncryption: "optional"\nrtmpServerKey:', 1)


def test_rtmp_empty_lines_get_the_certificate_and_the_encryption_setting_is_not_touched():
    for enc in ('"no"', '"optional"', '"strict"'):
        txt = YML_EMPTY.replace('rtmpServerKey:', f'rtmpEncryption: {enc}\nrtmpServerKey:', 1)
        out = _plan_rtmp(txt)
        assert f'rtmpServerCert: {COPY_CERT}' in out and f'rtmpServerKey: {COPY_KEY}' in out
        assert f'rtmpEncryption: {enc}' in out, 'the operator picks RTMP encryption, not the console'


def test_rtmp_with_no_encryption_line_gets_none_added():
    out = _plan_rtmp(YML_EMPTY)
    assert 'rtmpEncryption' not in out


def test_rtmp_plan_changes_only_the_rtmp_cert_lines():
    out = _plan_rtmp(YML_RTMP_OPTIONAL)
    keep = [l for l in YML_RTMP_OPTIONAL.splitlines() if not l.startswith('rtmpServer')]
    assert [l for l in out.splitlines() if not l.startswith('rtmpServer')] == keep


def test_rtmp_operator_path_is_left_alone_and_wired_is_no_change():
    txt = YML_EMPTY.replace('rtmpServerCert:', 'rtmpServerCert: /etc/ssl/mine.crt') \
                   .replace('rtmpServerKey:', 'rtmpServerKey: /etc/ssl/mine.key')
    assert _plan_rtmp(txt) is None
    assert _plan_rtmp(_plan_rtmp(YML_EMPTY)) is None


def test_rtmp_lets_encrypt_path_moves_to_custom():
    txt = YML_RTMP_OPTIONAL.replace('rtmpServerCert:', f'rtmpServerCert: {ACME_CERT}') \
                           .replace('rtmpServerKey:', f'rtmpServerKey: {ACME_KEY}')
    out = _plan_rtmp(txt)
    assert f'rtmpServerCert: {COPY_CERT}' in out and 'rtmpEncryption: "optional"' in out


def test_rtmp_continuation_style_lines_are_replaced_not_stacked():
    txt = YML_EMPTY.replace('rtmpServerCert:\n', f'rtmpServerCert:\n  {ACME_CERT}\n') \
                   .replace('rtmpServerKey:\n', f'rtmpServerKey:\n  {ACME_KEY}\n')
    out = _plan_rtmp(txt)
    assert f'  {ACME_CERT}' not in out and f'rtmpServerCert: {COPY_CERT}' in out


def test_custom_mode_wires_rtmps_in_the_same_single_restart(certs):
    box = Box(yml=YML_RTMP_OPTIONAL, custom=certs['wild'])
    res = box.converge()
    assert res.startswith('wired'), res
    assert f'rtmpServerCert: {COPY_CERT}' in box.fs[YML] and f'rtmpServerKey: {COPY_KEY}' in box.fs[YML]
    assert 'rtmpEncryption: "optional"' in box.fs[YML]
    assert f'rtspServerCert: {COPY_CERT}' in box.fs[YML]
    assert box.restarts == 1, 'one restart for both protocols'


def test_rtmp_only_gap_is_wired_when_rtsp_is_already_done(certs):
    box = Box(custom=certs['wild'])
    box.converge()
    box.fs[YML] = re.sub(r'(?m)^rtmpServer(Key|Cert):.*$', r'rtmpServer\1:', box.fs[YML])
    box.restarts = 0
    res = box.converge()
    assert res.startswith('wired'), res
    assert f'rtmpServerCert: {COPY_CERT}' in box.fs[YML]
    assert box.restarts == 1


def test_replaced_certificate_restarts_when_only_rtmp_points_at_the_copy(certs):
    box = Box(custom=certs['wild'])
    box.converge()
    box.fs[YML] = re.sub(r'(?m)^rtspServer(Key|Cert):.*$', r'rtspServer\1: /etc/ssl/mine.pem', box.fs[YML])
    box.restarts = 0
    box.custom = certs['wild2']
    assert box.converge().startswith('wired')
    assert box.fs[COPY_CERT].strip() == open(certs['wild2'][0]).read().strip()
    assert box.restarts == 1


def test_failed_start_puts_the_old_config_back_with_rtmp_too(certs):
    box = Box(yml=YML_RTMP_OPTIONAL, custom=certs['wild'], active=False)
    assert box.converge().startswith('failed')
    assert box.fs[YML] == YML_RTMP_OPTIONAL


def test_rtmp_wiring_is_chained_in_the_converge_and_never_sets_rtmp_encryption():
    body = _fn('_mediamtx_converge_rtsp_tls')
    assert "proto='rtmp'" in body
    wire = _fn('_mediamtx_yml_wire_rtsp_tls')
    assert "proto == 'rtsp'" in wire and "'rtmpEncryption'" not in wire
