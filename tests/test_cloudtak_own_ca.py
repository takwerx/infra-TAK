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
"""CloudTAK on a box that uses its own CA (Caddy page, ssl_mode 'internal').

In this mode TAK Server's 8446 keeps the certificate from TAK's own CA and Caddy serves the media
API with its own CA's. CloudTAK's api trusted neither, so its first-run setup answered
SELF_SIGNED_CERT_IN_CHAIN and nobody could sign in. It now gets one bundle: the console's
certificate, TAK Server's ca.pem and root-ca.pem, and Caddy's own root.

Proofs, against the shipped code of app.py (cut out by name, with fakes around it):
  1. the override points NODE_EXTRA_CA_CERTS at that bundle, certificates only; a real Node
     process reaches a server on TAK's CA with it and not with the console's certificate alone;
  2. the ETL Runner bundle, which wins while ETL Runner is on, holds the same CAs;
  3. Let's Encrypt, custom, the no-verify fallback and a remote CloudTAK get what they got before;
  4. a changed CA changes the override (so the container is recreated), a failed read does not
     take trust away, and TAK Server's CA joins when TAK Server is installed later;
  5. the switch in and out, a TAK Server deploy and a CA rotation refresh it.
"""

import ast
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import threading
import types

import pytest
import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
IN_CONTAINER = '/etc/ssl/certs/infratak-ca-bundle.pem'
KEY = '-----BEGIN PRIVATE KEY-----\nMII\n-----END PRIVATE KEY-----\n'


def _node(name):
    return next(n for n in TREE.body if getattr(n, 'name', None) == name
                or isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == name for t in n.targets))


def _pem(tag):
    return f'-----BEGIN CERTIFICATE-----\n{tag.replace("-", "/")}\n-----END CERTIFICATE-----\n'


def _etl():
    spec = importlib.util.spec_from_file_location('etl_own_ca_test', REPO / 'modules' / 'etlrunner' / '__init__.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Box:
    """A box with CloudTAK, TAK Server's CA files and Caddy's root as plain files."""

    def __init__(self, tmp_path, mode='internal', **settings):
        self.ct, self.certs = tmp_path / 'CloudTAK', tmp_path / 'tak'
        for d in (self.ct, self.certs, tmp_path / 'ssl'):
            d.mkdir()
        self.console = tmp_path / 'ssl' / 'console.crt'
        self.console.write_text(_pem('console'))
        (self.certs / 'ca.pem').write_text(_pem('tak-int') + KEY)        # a key in there never leaves
        (self.certs / 'root-ca.pem').write_text(_pem('tak-root'))
        self.settings = {'ssl_mode': mode, 'fqdn': 'tak.example.com', 'console_cert_docker_san': True, **settings}
        self.caddy_root, self.tak, self.remote, self.hands_off, self.compose = _pem('caddy-root'), True, False, False, []
        self.reads, self.log, self.polls, self.busy, self.deploy = [], [], [], [], {'running': False}
        self.fail_read, self.gone, self.inspects = set(), None, None
        self.containers, self.fail = {}, 0                    # what each container started with

        def read(path):
            self.reads.append(path)
            if pathlib.Path(path).name in self.fail_read:
                raise RuntimeError('broker read denied: timed out')
            if self.gone and not (self.certs / pathlib.Path(path).name).exists():
                raise self.gone
            return (self.certs / pathlib.Path(path).name).read_text()
        paths = types.SimpleNamespace(**{k: getattr(os.path, k) for k in dir(os.path) if not k.startswith('__')})
        paths.expanduser = lambda p: p.replace('~', str(tmp_path))
        fake_os = types.SimpleNamespace(**{k: getattr(os, k) for k in dir(os) if not k.startswith('__')})
        fake_os.path = paths
        etl = _etl()
        self.ns = {
            'os': fake_os, 're': re, 'hashlib': hashlib, 'threading': threading, '_etl': etl,
            'time': types.SimpleNamespace(sleep=lambda s: None), 'CONFIG_DIR': str(tmp_path),
            '_cloudtak_own_ca_lock': threading.Lock(), '_cloudtak_ca_bundle_lock': threading.Lock(),
            'load_settings': lambda: self.settings, '_read_priv': read,
            '_caddy_local_ca_root': lambda: self.caddy_root,
            '_takserver_installed_local': lambda: self.tak,
            '_hands_off_skip': lambda key, what: self.hands_off,
            '_get_cloudtak_deployment_config': lambda s: {'target_mode': 'remote' if self.remote else 'local'},
            'json': json, '_broker_compose': self._compose, '_ct_docker_out': self._inspect,
            'cloudtak_deploy_status': self.deploy, '_cloudtak_stack_busy_procs': lambda: self.busy,
            '_cloudtak_icon_watch_bg': lambda: None, '_cloudtak_media_hls_heal': lambda *a, **k: None,
            '_cloudtak_request_json': lambda *a, **k: self.polls.append(1) or (False, 502 if len(self.polls) < 3 else 401, {}),
            # the override's other collaborators have their own tests
            '_get_takserver_host': lambda s: '', '_ensure_infratak_docker_network': lambda: None,
            'INFRATAK_DOCKER_NETWORK': 'infratak', 'MEDIA_INFRA_IMAGE': 'm', 'POSTGIS_IMAGE': 'p',
            'POSTGIS_IMAGE_ARM64': 'x', '_host_arch': lambda: 'x86_64',
            '_container_ca_trust': lambda node=False: ('', ''), '_cloudtak_video_host_pin': lambda s: '',
            '_cloudtak_webrtc_wanted': lambda s, d=None: False, '_cloudtak_stream_host_pin': lambda s: '',
            # the ETL overlay's
            '_etlrunner_cfg': lambda s=None: self.settings.get('etl_runner') or {},
            '_etlrunner_ct_local': lambda s: True, '_cloudtak_env_read': lambda p: {}, 'save_settings': lambda s: None,
        }
        for name in ('_caddy_local_ca', 'CLOUDTAK_CA_BUNDLE', 'CLOUDTAK_CA_BUNDLE_IN_CONTAINER', '_pem_certs',
                     '_cloudtak_own_ca_certs', '_cloudtak_ca_digest', '_cloudtak_write_ca_bundle',
                     '_cloudtak_build_override_yml', '_cloudtak_override_service_block', '_cloudtak_refresh_override',
                     '_cloudtak_write_override_file', '_cloudtak_loaded_ca',
                     '_etlrunner_write', '_etlrunner_sync_overlay', '_cloudtak_follow_own_ca'):
            exec(compile(ast.Module(body=[_node(name)], type_ignores=[]), 'app.py', 'exec'), self.ns)
        (self.ct / 'docker-compose.yml').write_text('')

    def _wanted(self, svc):
        """The environment compose gives a service: the override, then the ETL overlay."""
        env = {}
        for name in ('docker-compose.override.yml', self.ns['_etl'].OVERLAY):
            if (self.ct / name).exists():
                doc = yaml.safe_load((self.ct / name).read_text()) or {}
                env.update(((doc.get('services') or {}).get(svc) or {}).get('environment') or {})
        return env

    def _compose(self, d, cmd, timeout=0):
        self.compose.append(cmd)
        if self.fail:
            self.fail -= 1
            return types.SimpleNamespace(returncode=1, stderr='timeout', stdout='')
        for svc in cmd.split('--no-deps ')[1].split():
            self.containers[svc] = self._wanted(svc)
        return types.SimpleNamespace(returncode=0, stderr='', stdout='')

    def _inspect(self, args, **kw):
        if self.inspects is not None:
            self.inspects -= 1
            if self.inspects < 0:
                return None                                   # docker timed out
        env = self.containers.get(args[1].split('-')[1])
        return None if env is None else json.dumps({'up': True, 'env': [f'{k}={v}' for k, v in env.items()]})

    def start(self):
        """CloudTAK as it runs after a deploy in the current mode."""
        self.ns['_etlrunner_sync_overlay'](str(self.ct), self.log.append)
        (self.ct / 'docker-compose.override.yml').write_text(self.override())
        self.containers = {s: self._wanted(s) for s in ('api', 'events')}
        return self

    def override(self):
        return self.ns['_cloudtak_build_override_yml'](self.settings)

    def api(self):
        return yaml.safe_load(self.override())['services']['api']

    def bundle(self):
        """The tags of the certificates in the file the api container trusts."""
        api = self.api()
        src = next(v.split(':')[0] for v in api['volumes'] if v.split(':')[1] == api['environment']['NODE_EXTRA_CA_CERTS'])
        return _tags(pathlib.Path(src).read_text())

    def follow(self):
        self.compose.clear()
        self.ns['_cloudtak_follow_own_ca'](self.log.append)
        return list(self.compose)

    def etl_on(self):
        (self.ct / self.ns['_etl'].CA_FILE).write_text(_pem('shim'))
        (self.ct / '.env').write_text('')
        self.settings['etl_runner'] = dict(enabled=True, uid=997, gid=996, socket_dir='/s', data_dir='/d',
                                           tls_dir='/t', aws_secret=self.ns['_etl'].new_hook_secret())


def _tags(text):
    assert 'PRIVATE KEY' not in text
    return [t.replace('/', '-') for t in re.findall(r'BEGIN CERTIFICATE-----\n(.+)\n', text)]


# --- 1. the override ------------------------------------------------------------------------

def test_the_override_points_node_at_a_bundle_with_the_console_and_tak_cas(tmp_path):
    box = Box(tmp_path)
    api = box.api()
    assert api['environment']['NODE_EXTRA_CA_CERTS'] == IN_CONTAINER
    assert 'NODE_TLS_REJECT_UNAUTHORIZED' not in api['environment']
    assert api['volumes'] == [f'{box.ct}/infratak-ca-bundle.pem:{IN_CONTAINER}:ro']
    assert sorted(box.bundle()) == ['caddy-root', 'console', 'tak-int', 'tak-root']


def _openssl(cwd, *args):
    subprocess.run(['openssl', *args], cwd=cwd, check=True, capture_output=True)


@pytest.mark.skipif(not (shutil.which('node') and shutil.which('openssl')), reason='needs node and openssl')
def test_node_reaches_a_server_on_taks_ca_with_the_bundle_only(tmp_path):
    box, pki = Box(tmp_path), tmp_path / 'pki'
    pki.mkdir()
    ca = ['-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign']
    new = ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2']
    _openssl(pki, *new, '-subj', '/CN=console', '-keyout', 'c.key', '-out', 'console.crt')
    _openssl(pki, *new, '-subj', '/CN=root', '-keyout', 'r.key', '-out', 'root.pem', *ca)
    _openssl(pki, *new, '-subj', '/CN=int', '-keyout', 'i.key', '-out', 'int.pem', '-CA', 'root.pem', '-CAkey', 'r.key', *ca)
    _openssl(pki, *new, '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', 's.key',
             '-out', 's.crt', '-CA', 'int.pem', '-CAkey', 'i.key', '-addext', 'basicConstraints=critical,CA:FALSE')
    box.console.write_text((pki / 'console.crt').read_text())
    (box.certs / 'ca.pem').write_text((pki / 'int.pem').read_text())
    (box.certs / 'root-ca.pem').write_text((pki / 'root.pem').read_text())
    box.caddy_root = ''
    (pki / 'chain.pem').write_text(''.join((pki / n).read_text() for n in ('s.crt', 'int.pem', 'root.pem')))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pki / 'chain.pem', pki / 's.key')
    srv = socket.create_server(('127.0.0.1', 0))

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                with ctx.wrap_socket(conn, server_side=True) as s:
                    s.recv(4096)
                    s.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            except OSError:
                pass
    threading.Thread(target=serve, daemon=True).start()
    js = ("require('https').get({host:'127.0.0.1',servername:'localhost',port:%d},r=>console.log(r.statusCode))"
          ".on('error',e=>console.log(e.code))" % srv.getsockname()[1])

    def get(trust):
        env = {**os.environ, 'NODE_EXTRA_CA_CERTS': str(trust)}
        return subprocess.run(['node', '-e', js], capture_output=True, text=True, env=env, timeout=30).stdout.strip()
    try:
        box.api()
        assert get(box.console) == 'SELF_SIGNED_CERT_IN_CHAIN'
        assert get(box.ct / 'infratak-ca-bundle.pem') == '200'
    finally:
        srv.close()


# --- 2. the ETL Runner bundle ---------------------------------------------------------------

def test_the_etl_runner_bundle_holds_them_too(tmp_path):
    box = Box(tmp_path)
    box.etl_on()
    assert box.ns['_etlrunner_sync_overlay'](str(box.ct), box.log.append) is True
    etl = box.ns['_etl']
    assert sorted(_tags((box.ct / etl.CA_BUNDLE).read_text())) == ['caddy-root', 'console', 'shim', 'tak-int', 'tak-root']
    overlay = yaml.safe_load((box.ct / etl.OVERLAY).read_text())
    for svc in ('api', 'events'):
        assert overlay['services'][svc]['environment']['NODE_EXTRA_CA_CERTS'] == etl.BUNDLE_IN_CONTAINER


def test_the_etl_runner_bundle_is_as_before_in_the_other_modes(tmp_path):
    box = Box(tmp_path, mode='fqdn')
    box.etl_on()
    box.ns['_etlrunner_sync_overlay'](str(box.ct), box.log.append)
    assert (box.ct / box.ns['_etl'].CA_BUNDLE).read_text() == _pem('console') + _pem('shim')
    assert 'INFRATAK_CA_BUNDLE' not in (box.ct / box.ns['_etl'].OVERLAY).read_text()
    assert box.reads == []
    box.start().inspects = 0
    assert box.follow() == [] and box.inspects == 0           # not even a docker call


# --- 3. the other modes ---------------------------------------------------------------------

@pytest.mark.parametrize('mode', ['fqdn', 'custom', '', None])
def test_the_other_modes_keep_their_override(tmp_path, mode):
    box = Box(tmp_path, mode=mode)
    assert f"""    environment:
      # v10.1.3: validate the console cert (SAN carries host.docker.internal)
      # instead of disabling TLS — verification stays ON for all other egress.
      NODE_EXTRA_CA_CERTS: "/etc/ssl/certs/takwerx-console.crt"
      CONSOLE_URL: "https://host.docker.internal:5001"
    volumes:
      - "{box.console}:/etc/ssl/certs/takwerx-console.crt:ro"

  tiles:
""" in box.override()
    assert box.reads == [] and not (box.ct / 'infratak-ca-bundle.pem').exists()


@pytest.mark.parametrize('case', ['remote', 'console certificate without the name'])
def test_the_no_verify_fallback_is_the_same_in_own_ca_mode(tmp_path, case):
    box = Box(tmp_path, console_cert_docker_san=case == 'remote')
    box.remote = case == 'remote'
    own = box.override()
    box.settings['ssl_mode'] = 'fqdn'
    assert own == box.override() and 'NODE_TLS_REJECT_UNAUTHORIZED: "0"' in own
    assert not (box.ct / 'infratak-ca-bundle.pem').exists()


# --- 4. changes and failed reads --------------------------------------------------------------

def test_only_a_changed_ca_changes_the_override(tmp_path):
    box = Box(tmp_path)
    first = box.override()
    assert box.override() == first
    (box.certs / 'ca.pem').write_text(_pem('new-int'))
    assert box.override() != first
    assert 'new-int' in box.bundle() and 'tak-int' not in box.bundle()


def test_a_failed_read_keeps_that_ca_and_only_that_one(tmp_path):
    box = Box(tmp_path)
    before = box.override()
    box.fail_read.add('ca.pem')
    box.caddy_root = ''
    assert box.override() == before                           # same bundle, nothing recreated
    (box.certs / 'root-ca.pem').write_text(_pem('new-root'))
    box.console.write_text(_pem('new-console'))
    assert box.bundle() == ['new-console', 'caddy-root', 'tak-int', 'new-root']


@pytest.mark.parametrize('error', [FileNotFoundError(2, 'No such file or directory'),
                                   RuntimeError('broker read denied (/opt/tak/certs/files/root-ca.pem): not found'),
                                   subprocess.CalledProcessError(1, 'cat', stderr='cat: x: No such file or directory')])
def test_a_ca_that_is_gone_is_not_kept(tmp_path, error):
    box = Box(tmp_path)
    box.bundle()
    box.gone = error
    (box.certs / 'root-ca.pem').unlink()
    (box.certs / 'ca.pem').write_text(_pem('new-int'))
    assert box.bundle() == ['console', 'caddy-root', 'new-int']


def test_a_failed_write_keeps_the_last_bundle(tmp_path):
    box = Box(tmp_path)
    before = box.override()
    (box.certs / 'ca.pem').write_text(_pem('new-int'))

    def full(*a, **k):
        raise OSError(28, 'No space left on device')
    box.ns['_etlrunner_write'] = full
    assert box.override() == before and 'tak-int' in box.bundle()


def test_a_key_inside_a_damaged_certificate_is_not_copied(tmp_path):
    box = Box(tmp_path)
    (box.certs / 'ca.pem').write_text('-----BEGIN CERTIFICATE-----\ncut\n' + KEY + _pem('tak-int'))
    assert 'tak-int' in box.bundle()                          # _tags also asserts that no key is there


def test_taks_ca_joins_when_tak_server_is_installed_later(tmp_path):
    box = Box(tmp_path)
    box.tak = False
    box.start()
    assert box.bundle() == ['console', 'caddy-root'] and box.reads == []
    box.tak = True
    assert box.follow() == ['up -d --no-deps api']
    assert len(box.polls) == 3                                # waited past the 502s
    assert box.bundle() == ['console', 'caddy-root', 'tak-int', 'tak-root']
    assert box.follow() == []                                 # nothing changed: nothing recreated


# --- 5. what refreshes it ----------------------------------------------------------------------

def test_leaving_the_mode_puts_the_old_override_back(tmp_path):
    box = Box(tmp_path).start()
    box.settings['ssl_mode'] = 'fqdn'
    assert box.follow() == ['up -d --no-deps api']
    assert 'infratak-ca-bundle' not in (box.ct / 'docker-compose.override.yml').read_text()
    assert not (box.ct / 'infratak-ca-bundle.pem').exists()   # its CAs cannot come back later
    assert box.follow() == []


def test_with_etl_runner_on_events_is_recreated_too(tmp_path):
    box = Box(tmp_path)
    box.etl_on()
    box.start()
    (box.certs / 'ca.pem').write_text(_pem('new-int'))
    box.ns['_etlrunner_sync_overlay'](str(box.ct), box.log.append)     # a Restart button got there first
    assert box.follow() == ['up -d --no-deps api', 'up -d --no-deps events']
    assert box.follow() == []


@pytest.mark.parametrize('etl', [False, True])
def test_a_failed_recreate_is_tried_again(tmp_path, etl):
    box = Box(tmp_path)
    if etl:
        box.etl_on()
    box.start()
    (box.certs / 'ca.pem').write_text(_pem('new-int'))
    box.fail = 2                                              # the refresh and its first retry
    box.follow()
    assert box.follow() == ['up -d --no-deps api' + (' events' if etl else '')]
    assert box.follow() == []


def test_etl_runner_on_the_no_verify_fallback(tmp_path):
    box = Box(tmp_path, console_cert_docker_san=False)
    box.etl_on()
    box.start()
    assert box.follow() == []                                 # settles
    box.fail_read.add('ca.pem')
    assert box.follow() == []                                 # the ETL bundle is the last copy here
    box.settings['ssl_mode'] = 'fqdn'
    assert box.follow() == ['up -d --no-deps api events']     # and gives the CAs up with the mode
    assert box.follow() == []


def test_a_stopped_events_container_is_not_started(tmp_path):
    box = Box(tmp_path)
    box.etl_on()
    box.start()
    (box.certs / 'ca.pem').write_text(_pem('new-int'))
    del box.containers['events']
    assert box.follow() == ['up -d --no-deps api']


def test_the_bundle_stays_while_the_api_may_still_mount_it(tmp_path):
    box = Box(tmp_path).start()
    box.settings['ssl_mode'] = 'fqdn'
    box.fail, box.inspects = 2, 1                             # nothing recreated, and docker stops answering
    box.follow()
    assert (box.ct / 'infratak-ca-bundle.pem').exists()


def test_the_follow_never_raises(tmp_path):
    box = Box(tmp_path).start()

    def broken(*a, **k):
        raise RuntimeError('boom')
    box.ns['_cloudtak_refresh_override'] = broken
    assert box.follow() == [] and 'boom' in box.log[-1]


@pytest.mark.parametrize('case', ['stopped', 'compromised', 'deploying', 'busy', 'unknown'])
def test_a_cloudtak_that_must_be_left_alone_is_not_recreated(tmp_path, case):
    box = Box(tmp_path).start()
    override = (box.ct / 'docker-compose.override.yml').read_text()
    (box.certs / 'ca.pem').write_text(_pem('new-int'))
    if case == 'stopped':
        box.containers = {}
    elif case == 'compromised':
        (box.ct / 'COMPROMISE-DETECTED.txt').write_text('')
    elif case == 'deploying':
        box.deploy['running'] = True
    else:
        box.busy = ['docker compose build'] if case == 'busy' else None
    assert box.follow() == []
    if case in ('stopped', 'compromised'):
        assert 'new-int' in _tags((box.ct / 'infratak-ca-bundle.pem').read_text())
    else:                                                     # and caught up with afterwards
        assert 'being changed' in box.log[-1]
        assert (box.ct / 'docker-compose.override.yml').read_text() == override
        box.deploy['running'], box.busy = False, []
        assert box.follow() == ['up -d --no-deps api']


def test_nothing_happens_without_cloudtak_in_other_modes_or_hands_off(tmp_path):
    box = Box(tmp_path)
    assert box.follow() == []                                 # no override: CloudTAK is not here
    box.start()
    (box.certs / 'ca.pem').write_text(_pem('new-int'))
    box.hands_off = True
    assert box.follow() == []
    (box.ct / 'infratak-ca-bundle.pem').unlink()
    box.hands_off, box.settings['ssl_mode'] = False, 'fqdn'
    box.reads.clear()
    assert box.follow() == [] and box.reads == []


@pytest.mark.parametrize('name', ['_caddy_apply_ssl_mode', 'caddy_custom_cert', 'run_caddy_deploy',
                                  'takserver_rotate_intca', 'takserver_rotate_rootca', 'run_takserver_deploy',
                                  '_deploy_takserver_container', 'takserver_uninstall'])
def test_what_changes_a_ca_refreshes_it(name):
    called = {n.func.id for n in ast.walk(_node(name)) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert called & {'_cloudtak_follow_own_ca', '_cloudtak_follow_own_ca_bg'}


def test_the_console_start_and_the_rotation_order():
    calls = [n.value.func.id for n in TREE.body if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
             and isinstance(n.value.func, ast.Name)]
    assert calls.index('_startup_harden_cloudtak_ports') < calls.index('_cloudtak_follow_own_ca_bg')
    src = ast.unparse(_node('takserver_rotate_intca'))        # the certificate check needs the new trust
    assert src.index('_cloudtak_follow_own_ca(log)') < src.index('_rotate_refresh_integrations(log)')
