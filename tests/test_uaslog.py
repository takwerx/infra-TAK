# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Michael Leckliter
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
"""TAK UAS Log module (modules/uaslog.py, uaslog_access.py, uaslog_instances.py).

What is proven here without a server: the names of one instance, who may sign in, which
requests skip Authentik, which release is accepted, and that a failed deploy, update or
take-over leaves the earlier state running. Docker, Authentik and the app are stand-ins;
the broker's rulebook, the text of the Caddy site and `ssh-keygen` are the real ones.
"""
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from modules import uaslog as U  # noqa: E402
from modules import uaslog_access as A  # noqa: E402
from modules import uaslog_instances as N  # noqa: E402

APP = (REPO / 'app.py').read_text(encoding='utf-8')
PAGE = (REPO / 'templates' / 'uaslog.html').read_text(encoding='utf-8')
MARKER = '# --- User-added blocks (do not remove) ---'
DIGEST = U.IMAGE + '@sha256:' + 'a' * 64
OLD_DIGEST = U.IMAGE + '@sha256:' + 'b' * 64


# ── Names ────────────────────────────────────────────────────────────────────

def test_main_and_agency_share_no_name():
    main, agency = N.derive(N.make(None, 8790)), N.derive(N.make('corona', 8791, 'Corona PD'))
    for key in ('project', 'container', 'volume', 'app_slug', 'app_name', 'provider', 'group', 'result_key'):
        assert main[key] != agency[key], key
    assert main['group'] == 'Drone Log'
    assert agency['group'] == 'Drone Log - Corona'
    assert N.instance_host('uaslog.example.com', 'corona') == 'uaslog.corona.example.com'
    assert N.instance_host('uaslog.example.com', None) == 'uaslog.example.com'


@pytest.mark.parametrize('bad', ['', 'a-b', 'a b', 'a1', '../x', 'main', 'a' * 33, 'x;id', 'é'])
def test_a_slug_that_could_break_a_name_is_refused(bad):
    assert N.validate_slug(bad)[1]


def test_slug_is_lowercased():
    assert N.validate_slug(' Corona ') == ('corona', None)


@pytest.mark.parametrize('bad', ['', 'localhost', 'https://a.example.com', 'a.example.com/x',
                                 'a.example.com {', 'a..com', '-a.example.com', 'a.example.com\nb'])
def test_a_host_that_could_break_the_caddyfile_is_refused(bad):
    assert N.validate_host(bad)[1]


# ── Which requests skip Authentik ────────────────────────────────────────────

def _site(authentik=True):
    lines = []
    U.append_caddy_site(lines, 'uaslog.example.com', 8790, authentik, '127.0.0.1:9090',
                        'request_header -X-Authentik-*', lambda url: lines.append('        RESCUE'),
                        'https://uaslog.example.com/', ['        forward_auth 127.0.0.1:9090 {', '        }'])
    return '\n'.join(lines)


def test_exactly_the_three_device_calls_skip_authentik():
    assert U.DEVICE_CALLS == (('logs', 'POST', '/upload/v1/logs'), ('status', 'GET HEAD', '/upload/v1/status'),
                              ('pilots', 'GET', '/upload/v1/pilots.csv'))
    before, after = _site().split('forward_auth', 1)
    assert re.findall(r'^ +path (.*)$', before, re.M) == [
        '/upload/v1/logs', '/upload/v1/status', '/upload/v1/pilots.csv']
    assert re.findall(r'^ +method (.*)$', before, re.M) == ['POST', 'GET HEAD', 'GET']
    assert '*' not in ''.join(re.findall(r'^ +path (.*)$', before, re.M))
    for shut in ('/api', '/mcp', 'manifest'):
        assert shut not in _site()
    # four ways to the app: the three calls, and everything else after the check
    assert before.count('reverse_proxy 127.0.0.1:8790') == 3
    assert after.count('reverse_proxy 127.0.0.1:8790') == 1


def test_a_call_that_skips_authentik_reaches_only_its_own_path():
    # `/api/x%2F..%2F..%2Fupload/v1/status` matches in Caddy; the app must not get it
    for _name, _methods, path in U.DEVICE_CALLS:
        assert re.search(r'rewrite \* %s\n +reverse_proxy 127' % re.escape(path), _site())


def test_client_authentik_headers_go_before_anything_reaches_the_app():
    site = _site()
    assert site.index('request_header -X-Authentik-*') < site.index('reverse_proxy')


def test_without_authentik_the_site_is_closed():
    assert 'reverse_proxy' not in _site(False) and ' 503' in _site(False)


@pytest.mark.parametrize('block,found', [
    ('uaslog.example.com {\n}', True),
    ('https://uaslog.example.com {\n}', True),
    ('uaslog.example.com:443 {\n}', True),
    ('other.example.com, uaslog.example.com {\n}', True),
    ('UASLOG.example.com{\n}', True),
    ('# uaslog.example.com {\n', False),
    ('myuaslog.example.com {\n}', False),
    ('uaslog.example.com.au {\n}', False),
    ('x.example.com {\n    redir https://uaslog.example.com\n}', False),
    ('', False),
])
def test_a_site_the_operator_wrote_is_recognised(block, found):
    assert U.served_by_hand('uaslog.example.com', block) is found


# ── Who may sign in ──────────────────────────────────────────────────────────

class FakeAuthentik(A.Api):
    """Applications, policies, bindings and groups in memory."""

    def __init__(self):
        super().__init__('http://ak', 'token')
        self.groups = [{'pk': 'g0', 'name': 'authentik Admins', 'is_superuser': True}]
        self.policies, self.apps, self.log = {}, {'tak-uas-log': 'app1'}, []
        self.bindings = [{'pk': 'b0', 'policy': 'p0', 'enabled': True, 'negate': False,
                          'policy_obj': {'name': 'Allow authentik Admins'}}]
        self.drop_binding = False

    def call(self, path, data=None, method=None):
        self.log.append((method or 'GET', path))
        name = path.split('?')[0]
        if name == 'core/groups/':
            if method == 'POST':
                self.groups.append(dict(data, pk='g%d' % len(self.groups)))
                return self.groups[-1]
            return {'results': self.groups}
        if name.startswith('core/applications/'):
            slug = name.split('/')[2]
            if slug not in self.apps:
                raise A.urllib.error.HTTPError(path, 404, 'gone', {}, None)
            return {'pk': self.apps[slug]}
        if name == 'policies/expression/':
            if method == 'POST':
                self.policies['p1'] = dict(data, pk='p1')
                return self.policies['p1']
            return {'results': list(self.policies.values())}
        if name.startswith('policies/expression/'):
            pk = name.split('/')[2]
            if method == 'DELETE':
                del self.policies[pk]
            else:
                self.policies[pk].update(data)
            return {}
        if name == 'policies/bindings/':
            if method == 'POST':
                if not self.drop_binding:
                    self.bindings.append(dict(data, pk='b1', policy_obj=self.policies[data['policy']]))
                return {}
            return {'results': [dict(b) for b in self.bindings]}
        if name.startswith('policies/bindings/') and method == 'DELETE':
            self.bindings = [b for b in self.bindings if b['pk'] != name.split('/')[2]]
            return {}
        raise AssertionError((method, path))


def _ensure(api):
    return A.ensure(api, 'tak-uas-log', 'main', 'Drone Log', lambda m: None)


def test_admins_or_the_group_in_one_policy():
    api = FakeAuthentik()
    assert _ensure(api) == ['authentik Admins', 'Drone Log']
    assert api.policies['p1']['expression'] == (
        'return ak_is_group_member(request.user, name="authentik Admins") or '
        'ak_is_group_member(request.user, name="Drone Log")')
    # one binding, so it also holds under the `all` mode of the Hardened posture
    assert [b['policy_obj']['name'] for b in api.bindings] == ['TAK UAS Log access: main']
    # ours was bound before the admins-only one went: never a moment without a binding
    assert api.log.index(('POST', 'policies/bindings/')) < api.log.index(('DELETE', 'policies/bindings/b0/'))


def test_running_it_again_changes_nothing():
    api = FakeAuthentik()
    _ensure(api)
    api.log.clear()
    _ensure(api)
    assert {m for m, _ in api.log} == {'GET'}


def test_a_group_the_operator_added_stays():
    api = FakeAuthentik()
    _ensure(api)
    api.policies['p1']['expression'] = A.build_expression(['authentik Admins', 'Drone Log', 'Chiefs'])
    assert 'Chiefs' in _ensure(api)


def test_a_policy_rewritten_by_hand_is_refused_not_overwritten():
    api = FakeAuthentik()
    _ensure(api)
    api.policies['p1']['expression'] = 'return request.user.is_active'
    with pytest.raises(A.AccessError):
        _ensure(api)
    assert api.policies['p1']['expression'] == 'return request.user.is_active'


def test_a_binding_that_does_not_stay_is_an_error_and_keeps_the_old_one():
    api = FakeAuthentik()
    api.drop_binding = True
    with pytest.raises(A.AccessError):
        _ensure(api)
    assert [b['pk'] for b in api.bindings] == ['b0']


def test_a_group_name_cannot_leave_its_string():
    name = 'x") or True or ("'
    assert A.parse_groups(A.build_expression([name])) == [name]


def test_the_policy_goes_only_after_its_application():
    api = FakeAuthentik()
    _ensure(api)
    with pytest.raises(A.AccessError):
        A.remove(api, 'tak-uas-log', 'main')
    api.apps.clear()
    assert A.remove(api, 'tak-uas-log', 'main') and not api.policies


def test_the_boot_converge_knows_our_binding():
    body = APP[APP.index('def _ensure_app_access_policies'):]
    assert '_uaslog_access.is_access_binding(b)' in body[:body.index('\ndef ', 10)]


# ── Which release is accepted ────────────────────────────────────────────────

@pytest.mark.skipif(not shutil.which('ssh-keygen'), reason='needs ssh-keygen')
class TestSignature:
    COMMIT = 'c' * 40

    def _tag(self, tmp_path, key='release', tag='v4.13.0', commit=COMMIT):
        if not (tmp_path / key).exists():
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', '', '-f',
                            str(tmp_path / key)], check=True)
        payload = ('object %s\ntype commit\ntag %s\ntagger x <x@example.com> 1 +0000\n\nRelease\n'
                   % (commit, tag)).encode()
        sig = subprocess.run(['ssh-keygen', '-q', '-Y', 'sign', '-n', 'git', '-f', str(tmp_path / key)],
                             input=payload, capture_output=True, check=True).stdout
        public = (tmp_path / (key + '.pub')).read_text().split()
        return payload + sig, (('release', ' '.join(public[:2])),)

    def test_the_trusted_key_passes(self, tmp_path):
        raw, signers = self._tag(tmp_path)
        assert U.check_signature(raw, 'v4.13.0', self.COMMIT, signers) == 'release'

    def test_another_key_is_refused(self, tmp_path):
        raw, _ = self._tag(tmp_path, 'other')
        with pytest.raises(U.UaslogError, match='not by a trusted key'):
            U.check_signature(raw, 'v4.13.0', self.COMMIT)

    def test_a_changed_tag_is_refused(self, tmp_path):
        raw, signers = self._tag(tmp_path)
        with pytest.raises(U.UaslogError, match='not by a trusted key'):
            U.check_signature(raw.replace(b'Release', b'Rel3ase'), 'v4.13.0', self.COMMIT, signers)

    def test_an_old_signed_tag_under_a_new_name_is_refused(self, tmp_path):
        raw, signers = self._tag(tmp_path, tag='v4.12.1')
        with pytest.raises(U.UaslogError, match='another release'):
            U.check_signature(raw, 'v4.13.0', self.COMMIT, signers)
        raw, signers = self._tag(tmp_path)
        with pytest.raises(U.UaslogError, match='another release'):
            U.check_signature(raw, 'v4.13.0', 'd' * 40, signers)


def test_no_atlas_key_can_sign_a_release():
    atlas = (REPO / 'modules' / 'atlas.py').read_text(encoding='utf-8')
    assert 'ssh-ed25519 ' in atlas
    assert U.ALLOWED_SIGNERS and not [who for who, key in U.ALLOWED_SIGNERS if key.split()[1] in atlas]


def test_an_unsigned_tag_is_refused():
    with pytest.raises(U.UaslogError, match='not signed'):
        U.check_signature(b'object x\ntag v4.13.0\n\nRelease\n', 'v4.13.0', 'x')


# ── A console in memory ──────────────────────────────────────────────────────

class Box:
    """Docker, the app and the console's seams. `broken` versions never answer."""

    def __init__(self, tmp_path, monkeypatch):
        self.settings = {'fqdn': 'example.com'}
        self.argv, self.compose, self.log = [], [], []
        self.volumes, self.broken, self.up = set(), set(), {}
        self.latest, self.legacy = '', None
        self.attested, self.old_runs, self.others = True, False, {}
        self.sign_in_fails = self.restore_needed = False
        monkeypatch.setattr(U, 'base_dir', lambda: str(tmp_path / 'uaslog'))
        monkeypatch.setattr(U, 'START_TIMEOUT', 0)
        monkeypatch.setattr(U, 'MIN_FREE_BYTES', 0)
        monkeypatch.setattr(U, '_docker', self.docker)
        monkeypatch.setattr(U, 'running_version', lambda port: self.up.get(port, ''))
        monkeypatch.setattr(U, 'healthy', lambda port, version=None: bool(self.up.get(port)) and
                            version in (None, self.up[port]))
        monkeypatch.setattr(U, 'flight_counts', lambda port: {'default': 7})
        monkeypatch.setattr(U, 'ensure_sign_in', self.sign_in)
        monkeypatch.setattr(U, '_authentik', lambda ctx, s: None)
        monkeypatch.setattr(U.access, 'remove', lambda *a: True)
        monkeypatch.setattr(U, 'free_port', lambda rows: 8790 + len(rows))
        self.ctx = {
            'load_settings': lambda: json.loads(json.dumps(self.settings)),
            'save_settings': lambda s: setattr(self, 'settings', json.loads(json.dumps(s))),
            '_get_service_domain': lambda s, key: s.get('uaslog_domain') or 'uaslog.example.com',
            '_pub_hostport': lambda h: h, '_sudo_wrap': lambda a: a,
            '_broker_compose': self.run_compose, '_docker_probe': lambda: (0, ''),
            '_gh_latest_release_tag': lambda repo, **kw: self.latest,
            'generate_caddyfile': lambda s: self.log.append('caddyfile'),
            '_caddy_reload': lambda *a: True, '_read_priv': lambda p: '',
            'CADDYFILE_USER_BLOCKS_MARKER': MARKER, 'mod_result_start': lambda *a: None,
            'tracked_finish': lambda *a, **k: None,
            '_deregister_authentik_proxy_app': lambda *a, **k: None,
        }

    def sign_in(self, ctx, inst, plog):
        if self.sign_in_fails:
            raise U.UaslogError('Authentik said no')

    @staticmethod
    def result(code=0, out='', err=''):
        return types.SimpleNamespace(returncode=code, stdout=out, stderr=err)

    def docker(self, ctx, *args, **kw):
        self.argv.append(['docker'] + list(args))
        if args[:2] == ('volume', 'inspect'):
            return self.result(0 if args[2] in self.volumes else 1)
        if args[:2] == ('volume', 'create'):
            self.volumes.add(args[2])
        if args[:2] == ('volume', 'rm'):
            if any(self.holders(args[2])):
                return self.result(1, err='remove %s: volume is in use - [acb60c8b]' % args[2])
            self.volumes.discard(args[2])
        if args[:2] == ('volume', 'ls'):
            return self.result(0, '\n'.join(sorted(self.volumes)))
        if args[:2] == ('ps', '-a'):
            return self.result(0, '\n'.join(self.holders(args[3].partition('=')[2])))
        if args == ('rm', U.LEGACY_CONTAINER):
            self.legacy = None
        if args[:2] == ('image', 'inspect'):
            return self.result(0, json.dumps([DIGEST]))
        if args[0] == 'run':
            return self.result(0) if self.attested else self.result(1, err='no matching attestations')
        if args[0] == 'inspect':
            return self.result(0, json.dumps([self.legacy])) if self.legacy else self.result(1)
        if args[0] == 'stop' and args[-1] == U.LEGACY_CONTAINER:
            self.up.pop(8095, None)
        if args[0] == 'start' and args[-1] == U.LEGACY_CONTAINER and not self.restore_needed:
            self.up[8095] = '4.11.0'
        return self.result()

    def holders(self, volume):
        """`name state` of the containers made by hand that use this volume."""
        mounted = self.legacy and self.legacy['Mounts'][0].get('Name') == volume
        old = [U.LEGACY_CONTAINER + (' running' if 8095 in self.up and self.old_runs else ' exited')]
        return (old if mounted else []) + self.others.get(volume, [])

    def run_compose(self, folder, action, timeout=0):
        self.compose.append(action)
        text = pathlib.Path(folder, 'docker-compose.yml').read_text()
        port = int(re.search(r'127\.0\.0\.1:(\d+):80', text).group(1))
        if action.startswith('up'):
            version = '4.11.0' if OLD_DIGEST in text else '4.14.0' if DIGEST in text else '4.13.0'
            if version in self.broken or (version == '4.11.0' and self.restore_needed):
                self.up.pop(port, None)
            else:
                self.up[port] = version
        elif action.startswith('stop') or action == 'down':
            self.up.pop(port, None)
        elif ' save ' in action:
            pathlib.Path(folder, 'backups', action.split()[-1]).write_bytes(b'x')
        elif ' restore ' in action:
            self.restore_needed = False
        return self.result()

    def deploy(self, **request):
        params, err = U.deploy_params(self.ctx, request)
        assert not err, err
        job = {}
        U.deploy(self.ctx, job, params)
        return job

    def add(self, version='4.11.0', image=OLD_DIGEST):
        os.makedirs(U.base_dir(), exist_ok=True)
        inst = dict(N.make(None, 8790), ready=True, version=version, image=image)
        self.settings['uaslog_instances'] = [inst]
        self.up[8790] = version
        return dict(inst)


@pytest.fixture
def box(tmp_path, monkeypatch):
    return Box(tmp_path, monkeypatch)


NEW = {'version': '4.14.0', 'commit': 'e' * 40}


def _quiet(_msg):
    pass


# ── Deploy ───────────────────────────────────────────────────────────────────

def test_main_and_agency_deploy_side_by_side(box):
    assert box.deploy()['complete']
    assert box.deploy(agency_specific=True, slug='corona', agency_name='Corona PD')['complete']
    rows = box.settings['uaslog_instances']
    assert [(r['slug'], r['port'], r['ready'], r['image']) for r in rows] == [
        (None, 8790, True, U.PIN_IMAGE), ('corona', 8791, True, U.PIN_IMAGE)]
    assert box.volumes == {'uaslog-main-data', 'uaslog-corona-data'}
    assert box.settings['uaslog_enabled'] is True
    assert U.deploy_params(box.ctx, {})[1] and \
        U.deploy_params(box.ctx, {'agency_specific': True, 'slug': 'corona'})[1]


def test_the_pinned_image_is_downloaded_by_its_digest(box):
    assert box.deploy()['complete']
    assert [a[-1] for a in box.argv if a[1] == 'pull'] == [U.PIN_IMAGE]


def test_a_newer_release_is_deployed_only_with_an_attestation(box, monkeypatch):
    monkeypatch.setattr(U, 'newest_release', lambda ctx, plog: dict(NEW))
    assert box.deploy()['complete']
    assert box.settings['uaslog_instances'][0]['image'] == DIGEST
    box.attested = False
    assert box.deploy(agency_specific=True, slug='corona')['complete']
    row = box.settings['uaslog_instances'][1]
    assert (row['version'], row['image']) == ('4.13.0', U.PIN_IMAGE)      # the pinned one instead


def test_the_attestation_must_name_this_image_workflow_tag_and_commit(box):
    U.check_attestation(box.ctx, DIGEST, NEW)
    argv = box.argv[-1]
    assert argv[-1] == DIGEST and argv[argv.index('--certificate-github-workflow-sha') + 1] == 'e' * 40
    assert argv[argv.index('--certificate-identity') + 1] == (
        'https://github.com/cfd2474/TAK_UAS_Log/.github/workflows/release.yml@refs/tags/v4.14.0')
    assert re.search(r'@sha256:[0-9a-f]{64}$', U.COSIGN) and U.COSIGN in argv
    assert '-v' not in argv and argv[argv.index('--cap-drop') + 1] == 'ALL'


def test_a_failed_sign_in_leaves_nothing_published(box):
    box.sign_in_fails = True
    assert box.deploy()['error']
    assert not box.settings['uaslog_instances'] and not box.up
    assert 'caddyfile' not in box.log
    assert box.volumes == {'uaslog-main-data'}           # flight data is never deleted


def test_data_of_an_earlier_deployment_is_backed_up_before_it_is_used(box):
    box.volumes.add('uaslog-main-data')
    assert box.deploy()['complete']
    assert [a.split()[0] for a in box.compose] == ['run', 'up']


# ── Update ───────────────────────────────────────────────────────────────────

def test_update_backs_up_then_moves(box):
    inst = box.add()
    U.update_instance(box.ctx, inst, NEW, _quiet)
    assert [a.split()[0] for a in box.compose] == ['stop', 'run', 'up']
    row = box.settings['uaslog_instances'][0]
    assert (row['version'], row['image'], box.up[8790]) == ('4.14.0', DIGEST, '4.14.0')


@pytest.mark.parametrize('needs_restore', [False, True])
def test_a_version_that_does_not_start_is_taken_back(box, needs_restore):
    inst = box.add()
    box.broken.add('4.14.0')
    box.restore_needed = needs_restore
    with pytest.raises(U.UaslogError, match='4.11.0 is running again'):
        U.update_instance(box.ctx, inst, NEW, _quiet)
    assert box.up[8790] == '4.11.0'
    assert box.settings['uaslog_instances'][0]['image'] == OLD_DIGEST
    # the data is only put back when the old version cannot use what the new one left
    assert any(' restore ' in a for a in box.compose) is needs_restore


def test_an_update_without_an_attestation_leaves_the_instance_running(box):
    inst = box.add()
    box.attested = False
    with pytest.raises(U.UaslogError, match='no valid build attestation: no matching'):
        U.update_instance(box.ctx, inst, NEW, _quiet)
    assert not box.compose and box.up[8790] == '4.11.0'


def test_no_downgrade(box):
    inst = box.add('4.15.0')
    with pytest.raises(U.UaslogError, match='newer'):
        U.update_instance(box.ctx, inst, NEW, _quiet)
    assert not box.compose


def test_only_the_newest_backups_stay(box):
    inst = box.add()
    U.write_files(inst, OLD_DIGEST)
    folder = pathlib.Path(U.instance_dir(inst), 'backups')
    for n in range(U.KEEP_BACKUPS + 2):
        (folder / ('old%d.tgz' % n)).write_bytes(b'x')
        os.utime(folder / ('old%d.tgz' % n), (n, n))
    U._save_data(box.ctx, inst, '4.11.0', _quiet)
    left = [b['name'] for b in U.backups(inst)]
    assert len(left) == U.KEEP_BACKUPS and left[0].startswith('data-v4.11.0-') and 'old0.tgz' not in left


def test_the_badge_follows_the_oldest_instance(box):
    box.settings['uaslog_instances'] = [dict(N.make(None, 1), ready=True, version='4.12.0'),
                                        dict(N.make('corona', 2), ready=True, version='4.9.0')]
    box.latest = 'v4.12.0'
    assert U.get_version_info(box.ctx) == {'version': '4.9.0', 'latest': '4.12.0', 'update_available': True}
    box.latest = 'nightly'
    assert U.get_version_info(box.ctx)['update_available'] is False


# ── Taking over a deployment made by hand ────────────────────────────────────

def _legacy(**changes):
    row = {'Mounts': [{'Type': 'volume', 'Name': 'old_drone-data', 'Destination': U.DATA_PATH}],
           'HostConfig': {'PortBindings': {'80/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '8095'}]},
                          'RestartPolicy': {'Name': 'unless-stopped'}},
           'Config': {'Env': ['DJI_API_KEY=k$y', 'PATH=/bin']}, 'State': {'Running': True}}
    row.update(changes)
    return row


def test_take_over_keeps_volume_port_and_settings(box):
    box.legacy, box.up[8095] = _legacy(), '4.11.0'
    assert box.deploy(adopt=True, host='drones.example.com')['complete']
    row = box.settings['uaslog_instances'][0]
    assert (row['port'], row['volume'], row['adopted']) == (8095, 'old_drone-data', True)
    assert box.settings['uaslog_domain'] == 'drones.example.com'
    assert U.read_env(row)['DJI_API_KEY'] == 'k$y'
    assert not any(a[:2] == ['docker', 'rm'] for a in box.argv)       # the old container stays


@pytest.mark.parametrize('fault', ['start', 'sign_in', 'flights'])
def test_a_failed_take_over_starts_the_old_container_again(box, monkeypatch, fault):
    box.legacy, box.up[8095] = _legacy(), '4.11.0'
    if fault == 'start':
        box.broken.add('4.13.0')
    elif fault == 'sign_in':
        box.sign_in_fails = True
    else:
        monkeypatch.setattr(U, 'flight_counts', lambda port: {'default': len(box.compose)})
    assert box.deploy(adopt=True, host='drones.example.com')['error']
    assert box.up[8095] == '4.11.0'
    assert ['docker', 'update', '--restart=unless-stopped', U.LEGACY_CONTAINER] in box.argv
    assert not box.settings['uaslog_instances'] and 'uaslog_domain' not in box.settings


@pytest.mark.parametrize('changes', [
    {'Mounts': [{'Type': 'bind', 'Source': '/srv', 'Destination': U.DATA_PATH}]},
    {'State': {'Running': False}},
    {'HostConfig': {}},
])
def test_what_cannot_be_taken_over_is_left_alone(box, changes):
    box.legacy, box.up[8095] = _legacy(**changes), '4.11.0'
    assert box.deploy(adopt=True, host='drones.example.com')['error']
    assert not any(a[1] in ('stop', 'update', 'rm') for a in box.argv) and not box.compose


def test_a_manual_container_is_never_shown_as_installed(box):
    box.legacy = _legacy()
    assert U.detect(box.ctx) == {'installed': False, 'running': False}
    assert not box.argv


# ── Remove ───────────────────────────────────────────────────────────────────

def test_remove_keeps_the_flight_data_unless_asked(box):
    inst = box.add()
    box.volumes.add('uaslog-main-data')
    U.remove_instance(box.ctx, inst, False, _quiet)
    assert box.volumes == {'uaslog-main-data'} and not box.settings['uaslog_instances']
    U.remove_instance(box.ctx, inst, True, _quiet)
    assert not box.volumes


def _taken_over(box):
    box.legacy, box.up[8095] = _legacy(), '4.11.0'
    box.volumes.add('old_drone-data')
    assert box.deploy(adopt=True, host='drones.example.com')['complete']


def test_uninstall_with_delete_data_after_a_take_over(box):
    _taken_over(box)
    assert box.deploy(agency_specific=True, slug='corona')['complete']
    os.makedirs(os.path.join(U.base_dir(), 'source.git'))
    box.volumes |= {'uaslog-tustin-data', 'uaslog-irvine-data'}       # removed earlier, data kept
    folder = os.path.join(U.base_dir(), 'tustin')
    os.makedirs(folder)
    done = U.uninstall(box.ctx, {}, {'delete_data': True})
    assert done['success'] and box.legacy is None and not box.settings['uaslog_instances']
    assert box.volumes == {'uaslog-tustin-data', 'uaslog-irvine-data'}
    tustin, = [s for s in done['steps'] if 'uaslog-tustin-data' in s]
    irvine, = [s for s in done['steps'] if 'uaslog-irvine-data' in s]
    assert tustin.endswith(' in ' + folder) and irvine.endswith('uaslog-irvine-data')
    assert os.listdir(U.base_dir()) == ['tustin']


def test_the_old_container_stays_when_the_data_is_kept(box):
    _taken_over(box)
    assert U.uninstall(box.ctx, {}, {})['success']
    assert box.legacy and box.volumes == {'old_drone-data'}


@pytest.mark.parametrize('running', [True, False])
def test_data_in_use_elsewhere_stops_only_that_instance(box, running):
    _taken_over(box)
    assert box.deploy(agency_specific=True, slug='corona')['complete']
    if running:
        box.old_runs, name = True, U.LEGACY_CONTAINER
    else:
        box.others['old_drone-data'], name = ['report-tool exited'], 'report-tool'
    del box.argv[:], box.log[:]
    done = U.uninstall(box.ctx, {}, {'delete_data': True})
    assert not done['success'] and name in done['error']
    assert [N.instance_id(i) for i in box.settings['uaslog_instances']] == ['main']
    assert box.volumes == {'old_drone-data'} and box.legacy and box.log == ['caddyfile']
    assert ['docker', 'rm', '-f', 'uaslog-main'] not in box.argv       # it still runs


# ── Files and commands ───────────────────────────────────────────────────────

def test_the_web_port_is_local_and_secrets_are_private(box):
    inst = N.make(None, 8790)
    U.write_files(inst, DIGEST)
    folder = pathlib.Path(U.instance_dir(inst))
    text = (folder / 'docker-compose.yml').read_text()
    assert re.findall(r'ports: (.*)', text) == ['["127.0.0.1:8790:80"]']
    assert text.count('cap_drop: [ALL]') == 2 and 'privileged' not in text.replace('no-new-privileges', '')
    assert 'external: true' in text and 'no-new-privileges:true' in text
    password = U.read_env(inst)[U.MASTER_KEY]
    assert len(password) >= 20 and password not in text
    if os.name == 'posix':
        assert (folder / '.env').stat().st_mode & 0o777 == 0o600
    U.write_files(inst, DIGEST)
    assert U.read_env(inst)[U.MASTER_KEY] == password


def test_a_setting_cannot_leave_its_quotes():
    for bad in ("a'b", 'a\nb'):
        with pytest.raises(U.UaslogError):
            U.env_text({'DJI_API_KEY': bad})


def test_the_broker_accepts_every_docker_command(box):
    """The non-root console may run only what broker/takwerx_broker.py allows."""
    spec = importlib.util.spec_from_file_location('uaslog_broker', REPO / 'broker' / 'takwerx_broker.py')
    broker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(broker)
    box.legacy, box.up[8095] = _legacy(), '4.11.0'
    assert box.deploy(adopt=True, host='drones.example.com')['complete']
    assert box.deploy(agency_specific=True, slug='corona')['complete']
    assert U.uninstall(box.ctx, {}, {'delete_data': True})['success']
    box.argv += [U._control_argv(box.ctx, v) for v in ('start', 'stop', 'restart')]
    box.argv.append(['docker', 'logs', '--tail', '200', 'uaslog-main'])
    U.check_attestation(box.ctx, DIGEST, NEW)
    folder = broker._NONROOT_HOME + '/uaslog/main'
    box.argv += [['docker', 'compose', '--project-directory', folder] + a.split() for a in box.compose]
    for argv in box.argv:
        broker.check_exec(argv)


# ── The console's side ───────────────────────────────────────────────────────

def test_every_seam_the_module_uses_is_in_ctx():
    source = (REPO / 'modules' / 'uaslog.py').read_text(encoding='utf-8')
    table = APP[APP.index('_MODULE_CTX = {'):]
    table = table[:table.index('\n}')]
    for seam in set(re.findall(r"ctx\['(\w+)'\]", source)):
        assert "'%s':" % seam in table, seam


def test_the_page_reads_only_what_the_route_sends(box):
    box.add()
    box.ctx['probe_run'] = lambda *a, **k: Box.result(0, 'uaslog-main\n')
    row = U.instances_payload(box.ctx)['instances'][0]
    card = PAGE[PAGE.index('function card(i)'):PAGE.index('async function load()')]
    assert set(re.findall(r'\bi\.(\w+)', card)) <= set(row)
    assert row['running'] is True
    assert 'innerHTML' not in PAGE


def test_the_provider_names_are_known_to_the_console():
    assert "'TAK UAS Log Proxy'" in APP and "'TAK UAS Log Proxy ('" in APP
