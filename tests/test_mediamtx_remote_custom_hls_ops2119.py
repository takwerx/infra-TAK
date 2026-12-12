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
"""ops #2119: remote MediaMTX host in Custom Certificate mode, HLS through Caddy gave 502.

Caddy's `/hls-proxy/*` goes to `HOST:8888`, over https only when the host serves https. For a
remote host the console guessed that from "Caddy has a certificate pair for the stream name".
In Custom Certificate mode Caddy issues no certificate, so an old Let's Encrypt pair in its
store made the console say "https" for a host that serves plain HLS: Caddy talked https to a
plain port and every playlist was a 502. A host that went Let's Encrypt, then custom, really
serves https, so the guess cannot be fixed by ignoring the store: the host's own
`hlsEncryption` line is the truth.

The functions come from app.py (extracted by name) and run against a fake box and a fake host.
The shell the console sends to the host runs for real under sh (against a temp file standing in
for /usr/local/etc/mediamtx.yml). On a tree without the change, the stale-pair tests fail on
`enc` being True for a host that serves plain HLS.
"""
import ast
import os
import pathlib
import re
import subprocess
import tempfile

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(APP)

HOST = '203.0.113.20'
DOMAIN = 'stream.example.org'

YML_PLAIN = 'hlsEncryption: no\nhlsServerCert:\nhlsServerKey:\nrtspEncryption: "optional"\n'
YML_HTTPS = ('hlsEncryption: yes\nhlsServerCert: /etc/mediamtx/certs/stream.crt\n'
             'hlsServerKey: /etc/mediamtx/certs/stream.key\n')


def _src(name):
    for node in _TREE.body:
        if isinstance(node, (ast.FunctionDef, ast.Assign)):
            n = node.name if isinstance(node, ast.FunctionDef) else getattr(node.targets[0], 'id', '')
            if n == name:
                return ast.get_source_segment(APP, node)
    return None


class Box:
    """The console's box plus its remote MediaMTX host, with the pieces the function calls."""

    def __init__(self, ssl_mode='custom', yml=YML_PLAIN, pair_in_caddy_store=True, reachable=True,
                 target_mode='remote'):
        self.cfgdir = tempfile.mkdtemp(prefix='cfg2119-')
        self.yml = yml                      # the host's mediamtx.yml (None: file missing)
        self.reachable = reachable
        self.pair = pair_in_caddy_store     # an old Let's Encrypt pair in Caddy's store
        self.host_reads = 0
        self.settings = {'fqdn': 'example.org', 'ssl_mode': ssl_mode}
        self.cfg = {'target_mode': target_mode, 'remote': {'host': HOST}, 'deployed': True}
        ns = {'re': re, 'os': os, 'tempfile': tempfile, 'CONFIG_DIR': self.cfgdir}
        ns['_get_module_deployment_config'] = lambda s, k: self.cfg
        ns['_get_service_domain'] = lambda s, k: DOMAIN
        ns['_caddy_acme_cert_base'] = lambda d: '/caddy/acme'
        ns['_caddy_cert_pair_ready'] = lambda c, k: self.pair
        ns['_read_priv'] = lambda p: ''
        ns['_module_run_root'] = self._run_on_host
        for name in ('_mediamtx_yml_scalar', '_MEDIAMTX_REMOTE_HLS_ENC_FILE', '_MEDIAMTX_REMOTE_HLS_ENC_SH',
                     '_mediamtx_remote_hls_encryption', '_get_mediamtx_hls_upstream'):
            src = _src(name)
            if src:                          # a tree without the change has no helper: tests fail on the answer
                exec(src, ns)
        self.ns = ns

    def _run_on_host(self, cfg, cmd, timeout=120, log_fn=None):
        """Run the console's shell for real, against a temp file standing in for the host's yml."""
        self.host_reads += 1
        if not self.reachable:
            return False, 'ssh: connect to host port 22: Connection timed out'
        d = tempfile.mkdtemp(prefix='host2119-')
        path = os.path.join(d, 'mediamtx.yml')
        if self.yml is not None:
            with open(path, 'w') as f:
                f.write(self.yml)
        sh = cmd.replace('/usr/local/etc/mediamtx.yml', path)
        r = subprocess.run(['sh', '-c', sh], capture_output=True, text=True, timeout=20)
        return r.returncode == 0, r.stdout + r.stderr

    def upstream(self):
        return self.ns['_get_mediamtx_hls_upstream'](self.settings)

    def saved(self):
        p = os.path.join(self.cfgdir, 'mediamtx_remote_hls_encryption')
        return open(p).read() if os.path.exists(p) else None


# ═════════════ the bug ═════════════

def test_stale_lets_encrypt_pair_and_a_plain_host_gives_a_plain_upstream():
    """The bug (run fi-20261211-155143): custom mode, host serves plain HLS, an old pair sits in
    Caddy's store. Caddy must talk plain to port 8888."""
    box = Box(yml=YML_PLAIN, pair_in_caddy_store=True)
    assert box.upstream() == (f'{HOST}:8888', False)


def test_a_host_that_went_lets_encrypt_then_custom_stays_https():
    box = Box(yml=YML_HTTPS, pair_in_caddy_store=True)
    assert box.upstream() == (f'{HOST}:8888', True)


def test_https_host_with_a_clean_caddy_store_is_https():
    """Lets Encrypt, then custom, then Caddy's store was cleaned: the host still serves https.
    The old guess said plain (MediaMTX answers 400 to plain HTTP on its TLS port)."""
    box = Box(yml=YML_HTTPS, pair_in_caddy_store=False)
    assert box.upstream() == (f'{HOST}:8888', True)


def test_plain_host_with_a_clean_caddy_store_is_plain():
    box = Box(yml=YML_PLAIN, pair_in_caddy_store=False)
    assert box.upstream() == (f'{HOST}:8888', False)


@pytest.mark.parametrize('word,expect', [('yes', True), ('true', True), ('YES', True),
                                         ('"yes"', True), ('no', False), ('false', False),
                                         ("''", False), ('', False)])
def test_every_way_the_yml_can_spell_the_setting(word, expect):
    box = Box(yml=f'hlsEncryption: {word}\n', pair_in_caddy_store=not expect)
    assert box.upstream() == (f'{HOST}:8888', expect)


def test_no_hlsEncryption_line_is_plain_like_mediamtx_itself():
    box = Box(yml='rtspEncryption: "optional"\n', pair_in_caddy_store=True)
    assert box.upstream() == (f'{HOST}:8888', False)


# ═════════════ the host cannot be read ═════════════

def test_unreachable_host_with_no_earlier_answer_keeps_the_old_guess():
    box = Box(reachable=False, pair_in_caddy_store=True)
    assert box.upstream() == (f'{HOST}:8888', True)
    box = Box(reachable=False, pair_in_caddy_store=False)
    assert box.upstream() == (f'{HOST}:8888', False)


def test_unreachable_host_uses_the_last_answer_for_that_host():
    box = Box(yml=YML_PLAIN, pair_in_caddy_store=True)
    assert box.upstream() == (f'{HOST}:8888', False)
    assert box.saved() == f'{HOST} no\n'
    box.reachable = False
    assert box.upstream() == (f'{HOST}:8888', False), 'a blip must not flip Caddy to https'


def test_the_last_answer_of_another_host_is_not_used():
    box = Box(yml=YML_PLAIN, pair_in_caddy_store=True)
    box.upstream()
    box.cfg['remote']['host'] = '203.0.113.99'
    box.reachable = False
    assert box.upstream() == ('203.0.113.99:8888', True), 'old guess for a host never read'


def test_missing_mediamtx_yml_keeps_the_old_guess():
    box = Box(yml=None, pair_in_caddy_store=True)
    assert box.upstream() == (f'{HOST}:8888', True)
    assert box.saved() is None, 'nothing is saved for a host with no config'


def test_a_corrupt_saved_answer_is_ignored():
    box = Box(reachable=False, pair_in_caddy_store=True)
    with open(os.path.join(box.cfgdir, 'mediamtx_remote_hls_encryption'), 'w') as f:
        f.write('garbage\n')
    assert box.upstream() == (f'{HOST}:8888', True)


def test_the_saved_answer_follows_the_host_when_the_operator_changes_it():
    box = Box(yml=YML_PLAIN)
    box.upstream()
    box.yml = YML_HTTPS
    assert box.upstream() == (f'{HOST}:8888', True)
    assert box.saved() == f'{HOST} yes\n'


def test_the_saved_file_is_private(tmp_path):
    box = Box(yml=YML_HTTPS)
    box.upstream()
    mode = os.stat(os.path.join(box.cfgdir, 'mediamtx_remote_hls_encryption')).st_mode & 0o777
    assert mode == 0o600


# ═════════════ what is NOT changed ═════════════

def test_automatic_mode_keeps_the_certificate_store_signal_and_never_reads_the_host():
    for pair in (True, False):
        box = Box(ssl_mode='fqdn', yml=YML_PLAIN if pair else YML_HTTPS, pair_in_caddy_store=pair)
        assert box.upstream() == (f'{HOST}:8888', pair)
        assert box.host_reads == 0


def test_no_ssl_mode_set_never_reads_the_host():
    box = Box(ssl_mode='', pair_in_caddy_store=False)
    assert box.upstream() == (f'{HOST}:8888', False)
    assert box.host_reads == 0


def test_local_mediamtx_never_reads_a_remote_host():
    box = Box(target_mode='local')
    box.ns['_hls_encrypted_from_yml'] = lambda: False
    # the local branch reads its own yml (see _hls_encrypted_from_yml); only check no SSH read
    try:
        box.upstream()
    except Exception:
        pass
    assert box.host_reads == 0


# ═════════════ the shell the host runs ═════════════

def test_the_shell_is_read_only_and_runs_without_the_file():
    sh = _src('_MEDIAMTX_REMOTE_HLS_ENC_SH')
    assert sh is not None, 'the host read is missing'
    for bad in ('sed -i', ' > ', '>>', 'rm ', 'mv ', 'systemctl', 'tee'):
        assert bad not in sh.replace('2>/dev/null', ''), bad


def test_the_caddy_site_follows_the_answer():
    """The stream site's /hls-proxy road is https only when the answer is True."""
    ns = {}
    exec(_src('_MEDIAMTX_VHOST_MARKER'), ns)
    exec(_src('_emit_mediamtx_site'), {**ns, 'MEDIAMTX_OPEN_PATHS': (), '_CADDY_STRIP_AUTHENTIK_HEADERS': '',
                                       '_MEDIAMTX_IDENTITY_MARKER': '', '_MEDIAMTX_AK_COPY_HEADERS': 'x y',
                                       '_CONSOLE_AK_COPY_HEADERS': 'x'}, ns)
    for enc, want in ((False, 'reverse_proxy 203.0.113.20:8888 {'),
                      (True, 'reverse_proxy https://203.0.113.20:8888 {')):
        lines = []
        ns['_emit_mediamtx_site'](lines, DOMAIN, '203.0.113.20:5080', None, (f'{HOST}:8888', enc),
                                  lambda i: None, lambda u: None, login_ok=True)
        text = '\n'.join(lines)
        assert want in text, text
        assert ('tls_server_name' in text) == enc


def test_generate_caddyfile_uses_the_function_for_the_direct_road():
    assert '_get_mediamtx_hls_upstream(settings) if _mtx_direct else None' in APP
