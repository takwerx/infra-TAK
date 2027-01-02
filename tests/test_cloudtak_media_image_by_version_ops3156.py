# SPDX-License-Identifier: AGPL-3.0-or-later
"""ops #3156: the CloudTAK override picks the media-infra image by the CloudTAK version.

Update Now moves the console and rewrites the override, but not CloudTAK. Media-infra v9.19.0 and later ask
CloudTAK for `GET /api/video/proxy`, which only 14.21.12 and later serve, so on an older CloudTAK the new image
plays no video from a private address."""

import ast
import json
import os
import pathlib
import re
import subprocess

APP = (pathlib.Path(__file__).resolve().parent.parent / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
NEW = 'ghcr.io/dfpc-coe/media-infra:v9.21.0'
OLD = 'ghcr.io/dfpc-coe/media-infra:v9.16.0'
NAMES = ('MEDIA_INFRA_IMAGE', 'MEDIA_INFRA_IMAGE_OLD_CLOUDTAK', 'MEDIA_INFRA_MIN_CLOUDTAK',
         'CLOUDTAK_REMOTE_VERSION_KEY', '_CT_MEDIA_IMAGE_LINE_RE', '_cloudtak_tree_version',
         '_cloudtak_media_image', '_cloudtak_remote_version_sync', '_cloudtak_repin_media_image')


def _load(saved, remote=False, **extra):
    parts = []
    for name in NAMES:
        node = next(n for n in TREE.body
                    if (isinstance(n, ast.FunctionDef) and n.name == name)
                    or (isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', None) == name))
        parts.append(ast.get_source_segment(APP, node))
    ns = {'os': os, 're': re, 'json': json,
          '_get_cloudtak_deployment_config': lambda s: {'target_mode': 'remote' if remote else 'local'},
          'load_settings': lambda: dict(saved),
          'save_settings': lambda s: saved.update(s)}
    ns.update(extra)
    exec(compile('\n\n'.join(parts), 'app.py', 'exec'), ns)
    return ns


def _tree(tmp_path, version):
    (tmp_path / 'api').mkdir(exist_ok=True)
    (tmp_path / 'api' / 'package.json').write_text(json.dumps({'version': version}))
    return str(tmp_path)


def _override(tmp_path, image):
    p = tmp_path / 'docker-compose.override.yml'
    p.write_text(f'services:\n  api:\n    image: x/api:1\n  media:\n    image: {image}\n    restart: always\n')
    return p


def test_local_image_follows_the_checkout(tmp_path):
    ns = _load({})
    for version, image in (('14.21.10', OLD), ('14.21.11', OLD), ('14.21.12', NEW), ('14.22.0', NEW),
                           ('15.0.0', NEW), ('13.9.99', OLD), ('not-a-version', OLD)):
        assert ns['_cloudtak_media_image']({}, _tree(tmp_path, version)) == image, version
    assert ns['_cloudtak_media_image']({}, str(tmp_path / 'nope')) == OLD


def test_remote_image_follows_the_saved_version_not_the_local_tree(tmp_path):
    ns = _load({}, remote=True)
    local = _tree(tmp_path, '14.21.12')
    assert ns['_cloudtak_media_image']({}, local) == OLD
    assert ns['_cloudtak_media_image']({'cloudtak_remote_version': '14.21.10'}, local) == OLD
    assert ns['_cloudtak_media_image']({'cloudtak_remote_version': '14.21.12'}) == NEW


def test_remote_version_is_saved_and_an_ssh_failure_keeps_it():
    saved, answer = {'other': 1}, {'r': (True, '  "version": "14.21.12",\n')}
    ns = _load(saved, remote=True, _ssh_probe=lambda *a, **k: answer['r'])
    settings = {}
    ns['_cloudtak_remote_version_sync'](settings, {'host': 'h'})
    assert settings['cloudtak_remote_version'] == saved['cloudtak_remote_version'] == '14.21.12'
    assert saved['other'] == 1
    answer['r'] = (False, 'ssh: connect timed out')
    ns['_cloudtak_remote_version_sync'](settings, {'host': 'h'}, lambda m: None)
    assert saved['cloudtak_remote_version'] == '14.21.12'


def test_remote_version_sync_never_raises():
    def boom(*a, **k):
        raise RuntimeError('no ssh')
    logs = []
    _load({}, _ssh_probe=boom)['_cloudtak_remote_version_sync']({}, {'host': 'h'}, logs.append)
    assert 'did not finish' in logs[0]


def test_a_reverted_update_puts_the_media_image_back(tmp_path):
    ns = _load({})
    p = _override(tmp_path, NEW)
    _tree(tmp_path, '14.21.10')
    before = p.read_text()
    ns['_cloudtak_repin_media_image'](lambda m: None, cloudtak_dir=str(tmp_path))
    assert p.read_text() == before.replace(NEW, OLD)


def test_repin_without_an_override_does_nothing(tmp_path):
    logs = []
    _load({})['_cloudtak_repin_media_image'](logs.append, cloudtak_dir=str(tmp_path))
    assert logs == [] and not (tmp_path / 'docker-compose.override.yml').exists()


def test_a_reverted_remote_update_puts_the_media_image_back(tmp_path):
    p = _override(tmp_path, NEW)
    _tree(tmp_path, '14.21.10')

    def probe(cfg, cmd, timeout=60):
        cmd = cmd.replace('~/CloudTAK', str(tmp_path))
        if os.uname().sysname == 'Darwin':          # BSD sed wants the backup suffix spelled out
            cmd = cmd.replace('sed -i -E', "sed -i '' -E")
        r = subprocess.run(['sh', '-c', cmd], capture_output=True, text=True)
        return r.returncode == 0, r.stdout + r.stderr

    saved = {'cloudtak_remote_version': '14.21.12'}
    logs = []
    ns = _load(saved, remote=True, _ssh_probe=probe)
    ns['_cloudtak_repin_media_image'](logs.append, remote_cfg={'host': 'h'})
    assert f'    image: {OLD}\n' in p.read_text() and 'image: x/api:1' in p.read_text(), logs
    assert saved['cloudtak_remote_version'] == '14.21.10'


def test_every_remote_writer_reads_the_version_before_it_builds_the_override():
    golive = [m.start() for m in re.finditer(r'\n +_cloudtak_webrtc_remote_sync\(settings, remote_cfg, ', APP)]
    assert len(golive) == 4
    for at in golive:
        assert '_cloudtak_remote_version_sync(settings, remote_cfg, ' in APP[at - 120:at]


def test_a_reverted_checkout_repins_the_image():
    body = re.search(r'^def _cloudtak_revert_checkout\(.*?(?=^def )', APP, re.S | re.M).group(0)
    assert '_cloudtak_repin_media_image(plog, cloudtak_dir=cloudtak_dir, remote_cfg=remote_cfg)' in body
