# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""The 3D viewer of the Cesium page (ops #2463): who gets in, which files it gives out, the CesiumJS setup, and its removal."""
import ast
import base64
import functools
import gzip
import hashlib
import io
import os
import pathlib
import re
import sys
import tarfile
import threading
import time
import types

import pytest
from flask import Flask, jsonify, redirect, render_template, session

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / 'tests'))
import app_ns  # noqa: E402
from modules import cesium_viewer as cv, map_packs as mp  # noqa: E402
from simulator.fmv import ao, get_cesium  # noqa: E402

API, PAGE = cv.API, cv.PAGE


def tgz(entries):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode='w:gz') as t:
        for n, data in entries.items():
            i = tarfile.TarInfo(n)
            i.size = len(data)
            t.addfile(i, io.BytesIO(data))
    return b.getvalue()


GOOD = tgz({'package/Build/Cesium/Cesium.js': b'window.Cesium = {};', 'package/Build/Cesium/Widgets/a.css': b'a{}', 'package/Build/Cesium/Workers/w.js': b'1',
            'package/LICENSE.md': b'Apache', 'package/Source/x.js': b'no', 'package/Build/Cesium/../../../evil.js': b'no'})
LIB = types.SimpleNamespace(VERSION='9.9', URL='https://registry.npmjs.org/x.tgz',
                            unpack=lambda data, dest: get_cesium.unpack(data, dest, base64.b64encode(hashlib.sha512(GOOD).digest()).decode()))


@pytest.fixture
def box(tmp_path):
    """The viewer in a small Flask app, with the login rule of app.py and one map, one good tiles set and odd ones next to it."""
    b = types.SimpleNamespace(log=[], net=lambda url: io.BytesIO(GOOD), tiles=tmp_path / 'tiles', home=tmp_path / 'viewer', simulator=False, denied=None)
    b.packs = mp.Packs(str(tmp_path / 'map-packs'), usgs=lambda: b.usgs)
    ao.fictional(os.path.join(b.packs.ready(), 'p1'), pixels=16, grid=5)
    for n, data in {'set one/tileset.json': b'{}', 'set one/a.b3dm': gzip.compress(b'b3dm'), 'set one/plain.glb': b'glTF', 'set one/x.html': b'<script>1</script>',
                    'set one/x.svg': b'<svg/>', 'set one/x.js': b'1', 'set one/.hidden': b'1', 'no set/readme.txt': b'1', '.git/tileset.json': b'{}'}.items():
        (b.tiles / n).parent.mkdir(parents=True, exist_ok=True)
        (b.tiles / n).write_bytes(data)
    (tmp_path / 'secret.json').write_text('secret')
    (tmp_path / 'out').mkdir()
    (tmp_path / 'out' / 'tileset.json').write_text('secret')
    (b.tiles / 'set one' / 'link.json').symlink_to(tmp_path / 'secret.json')
    (b.tiles / 'link set').symlink_to(tmp_path / 'out')
    b.viewer = cv.Viewer(str(b.home), b.packs, lambda: str(b.tiles), lambda e, d='': b.log.append((e, d)), lambda: LIB, lambda url: b.net(url))
    b.packs.users.update({cv.KEY: b.viewer.installed, 'simulator': lambda: b.simulator})
    b.app = Flask(__name__, template_folder=str(REPO / 'templates'))
    b.app.secret_key = 'x'
    ns = app_ns.load('login_required', wraps=functools.wraps, request=__import__('flask').request, session=session, jsonify=jsonify, redirect=redirect,
                     render_template=render_template, url_for=lambda n: '/' + n, _portal_landing_redirect=lambda: None, _apply_authentik_session=lambda: False,
                     _sso_denied_message=lambda: '')
    for r in cv.routes(b.viewer, lambda: b.denied):
        b.app.add_url_rule(r['url'], endpoint=r['endpoint'], view_func=ns['login_required'](r['view']), methods=r['methods'])
    b.anon, b.web = b.app.test_client(), b.app.test_client()
    with b.web.session_transaction() as s:
        s['authenticated'] = True
    return b


def wait(viewer):
    for _ in range(1000):
        if not viewer.busy():
            break
        time.sleep(0.01)
    assert not viewer.busy()
    return viewer.job


def up(box, data, path='/upload', **form):
    return box.web.post(API + path, data={'file': (io.BytesIO(data), 'f'), **form})


# ── who gets in ──────────────────────────────────────────────────────────
def test_every_route_needs_a_login(box):
    up(box, GOOD)
    rules = [r for r in box.app.url_map.iter_rules() if r.endpoint.startswith('cesium_viewer_')]
    assert len(rules) == 13
    for r in rules:
        url = r.rule.replace('<version>', '9.9').replace('<path:rel>', 'Cesium.js').replace('<name>', 'p1').replace('<which>', 'terrain.f32')
        for method in r.methods - {'HEAD', 'OPTIONS'}:
            a = box.anon.open(url, method=method)
            if url.startswith('/api/'):
                assert a.status_code == 401 and a.get_json()['login_required'], url
            else:
                assert a.status_code == 302 and a.headers['Location'] == '/login', url
    assert box.packs.names() == ['p1'] and box.viewer.ready()


def test_app_py_puts_the_login_on_the_page_and_on_every_route():
    src = (REPO / 'app.py').read_text(encoding='utf-8')
    page = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == 'cesium_viewer_page')
    assert [ast.unparse(d) for d in page.decorator_list] == ["app.route('/cesium-tiles/viewer')", 'login_required']
    assert "view_func=login_required(_r['view'])" in src and src.count('_cv.routes(') == 1


# ── files ────────────────────────────────────────────────────────────────
@pytest.mark.parametrize('rel', ['../secret.json', 'set one/../../secret.json', 'set one/link.json', 'link set/tileset.json', '/etc/passwd', 'set one//tileset.json',
                                 'set one/.hidden', '.git/tileset.json', 'set one', '', 'set one\\tileset.json', 'set one/\x00', 'x' * 5000])
def test_a_path_never_leaves_the_folder(box, rel):
    assert cv.inside(str(box.tiles), rel) is None
    r = box.web.get(f'{PAGE}/tiles/' + rel.replace('\x00', '%00').replace('..', '%2e%2e'))
    assert r.status_code in (404, 308, 301) and b'secret' not in r.data


def test_the_other_file_routes_give_only_their_own_files(box):
    up(box, GOOD)
    (box.home / '9.9' / 'l.js').symlink_to(box.tiles / 'set one' / 'x.js')
    for path, code in {'lib/9.9/Cesium.js': 200, 'lib/9.9/Workers/w.js': 200, 'lib/9.8/Cesium.js': 404, 'lib/../Cesium.js': 404, 'lib/9.9/l.js': 404, 'lib/9.9/%2e%2e/9.9/Cesium.js': 404,
                       'packs/p1/terrain.f32': 200, 'packs/p1/manifest.json': 200, 'packs/p1/other': 404, 'packs/%2e%2e/terrain.f32': 404, 'packs/p2/terrain.f32': 404, 'ground.js': 200}.items():
        assert box.web.get(f'{PAGE}/{path}').status_code == code, path
    r = box.web.get(f'{PAGE}/lib/9.9/Cesium.js')
    assert r.mimetype == 'text/javascript' and 'immutable' in r.headers['Cache-Control'] and r.headers['Cache-Control'].startswith('private')
    assert b'function packGround' in box.web.get(f'{PAGE}/ground.js').data


def test_a_tiles_file_can_never_run_in_the_console(box):
    for n in ('x.html', 'x.svg', 'x.js', 'plain.glb'):
        r = box.web.get(f'{PAGE}/tiles/set one/{n}')
        assert r.status_code == 200 and r.mimetype == 'application/octet-stream' and r.headers['X-Content-Type-Options'] == 'nosniff', n
        assert 'Content-Encoding' not in r.headers
    r = box.web.get(f'{PAGE}/tiles/set one/a.b3dm')
    assert r.headers['Content-Encoding'] == 'gzip' and gzip.decompress(r.data) == b'b3dm'
    assert box.web.get(f'{PAGE}/tiles/set one/tileset.json').mimetype == 'application/json'


def test_the_list_has_the_real_sets_only(box):
    d = box.web.get(API + '/state').get_json()
    assert d['tiles'] == ['set one'] and [p['name'] for p in d['packs']] == ['p1'] and d['ready'] is False and d['url'] == LIB.URL
    box.tiles.rename(box.tiles.parent / 'gone')
    assert box.web.get(API + '/state').get_json()['tiles'] == []


# ── setup ────────────────────────────────────────────────────────────────
def test_setup_by_download_and_by_upload_give_the_same_folder(box):
    box.home.mkdir()
    (box.home / '9.8').mkdir()
    (box.home / '9.9.part').mkdir()
    assert box.web.post(API + '/setup').status_code == 200
    assert wait(box.viewer)['state'] == 'done' and box.viewer.ready()
    tree = lambda: sorted(str(p.relative_to(box.home)) for p in box.home.rglob('*') if p.is_file())
    first = tree()
    assert first == ['9.9/Cesium.js', '9.9/LICENSE.md', '9.9/Widgets/a.css', '9.9/Workers/w.js'] and os.listdir(box.home) == ['9.9']
    box.viewer.remove()
    assert up(box, GOOD).status_code == 200 and tree() == first
    assert box.home.stat().st_mode & 0o777 == 0o700


def test_a_wrong_file_is_refused_and_the_working_viewer_stays(box, monkeypatch):
    up(box, GOOD)
    r = up(box, GOOD + b'x')
    assert r.status_code == 400 and 'checksum' in r.get_json()['error'] and box.viewer.ready() and os.listdir(box.home) == ['9.9']
    monkeypatch.setattr(cv, 'MAX_LIB', 10)
    assert 'too big' in up(box, GOOD).get_json()['error'] and not box.viewer.busy()
    assert box.web.post(API + '/upload').status_code == 400


def test_the_slot_is_free_after_every_kind_of_error(box, monkeypatch):
    def net(error):
        def get(url):
            raise error
        return get
    for error, text in ((OSError('no route'), 'did not work'), (RuntimeError('odd'), 'RuntimeError')):
        box.net = net(error)
        box.web.post(API + '/setup')
        assert wait(box.viewer)['state'] == 'failed' and text in box.viewer.job['message']
    monkeypatch.setattr(mp, 'MIN_FREE', 1 << 80)
    assert '1 GB' in up(box, GOOD).get_json()['error'] and not box.viewer.ready() and not box.viewer.busy()


def test_one_job_at_a_time_and_no_removal_during_it(box):
    go, box.net = threading.Event(), None

    def slow(url):
        go.wait(10)
        return io.BytesIO(GOOD)
    box.net = slow
    box.web.post(API + '/setup')
    assert box.web.post(API + '/setup').status_code == 400 and up(box, GOOD).status_code == 400
    assert 'busy' in box.web.post(API + '/remove', json={'password': 'x'}).get_json()['error']
    go.set()
    assert wait(box.viewer)['state'] == 'done'


# ── maps ─────────────────────────────────────────────────────────────────
def test_maps_need_the_viewer_first(box):
    assert 'viewer first' in box.web.post(API + '/packs/usgs', json={'name': 'n', 'lat': 39, 'lon': -120, 'km': 3}).get_json()['error']
    assert 'viewer first' in up(box, b'x', '/packs/import').get_json()['error']


def test_a_map_from_usgs_out_in_and_gone(box):
    up(box, GOOD)
    box.usgs = types.SimpleNamespace(make_pack=lambda folder, name, lat, lon, km, say: ao.fictional(folder, center=(lat, lon), pixels=16, grid=5))
    for bad in ({}, {'name': '../x', 'lat': 39, 'lon': -120, 'km': 3}, {'name': ['a'], 'lat': 39, 'lon': -120}, {'name': 'n', 'lat': 'nan', 'lon': 1}, {'name': 'n', 'lat': 39, 'lon': -120, 'km': 99}):
        assert box.web.post(API + '/packs/usgs', json=bad).status_code == 400, bad
    assert box.web.post(API + '/packs/usgs', json={'name': 'n', 'lat': 39, 'lon': -120, 'km': 3}).status_code == 200
    assert wait(box.viewer)['state'] == 'done' and box.packs.names() == ['n', 'p1']
    z = box.web.get(API + '/packs/n/export')
    assert z.mimetype == 'application/zip' and z.headers['Content-Disposition'] == 'attachment; filename=map-n.zip'
    assert up(box, z.data, '/packs/import', name='back').get_json() == {'name': 'back'}
    assert box.web.delete(API + '/packs/back').status_code == 200 and box.web.delete(API + '/packs/back').status_code == 400
    m = box.web.get(API + '/packs/n').get_json()
    assert {'bounds', 'terrain', 'source', 'license', 'attribution', 'date', 'sha256'} <= set(m)
    pathlib.Path(box.packs.folder, 'n', 'terrain.f32').write_bytes(b'1234')
    assert 'damaged' in box.web.get(API + '/packs/n').get_json()['error']
    assert [e for e, _ in box.log] == ['cesium:viewer-setup', 'cesium:map-new', 'cesium:map-import', 'cesium:map-delete']


# ── removal ──────────────────────────────────────────────────────────────
def test_removal_needs_the_password(box):
    up(box, GOOD)
    box.denied = ('no', 403)
    assert box.web.post(API + '/remove', json={}).status_code == 403 and box.viewer.ready()


def test_uninstall_in_both_orders(box):
    up(box, GOOD)
    box.simulator = True                                        # viewer first: the maps stay for the Simulator
    assert box.web.get(API + '/state').get_json()['maps_go'] is False
    assert box.web.post(API + '/remove', json={}).get_json() == {'ok': True, 'maps': False}
    assert not box.home.exists() and box.packs.names() == ['p1']
    box.simulator = False
    assert box.packs.release('simulator') is True
    ao.fictional(os.path.join(box.packs.ready(), 'p1'), pixels=16, grid=5)
    up(box, GOOD)
    assert box.packs.release('simulator') is False              # Simulator first: the maps stay for the viewer
    assert box.web.post(API + '/remove', json={}).get_json()['maps'] is True and not os.path.exists(box.packs.folder)
    assert (box.tiles / 'set one' / 'tileset.json').is_file()


def test_the_cesium_uninstall_stops_before_it_changes_anything_when_the_viewer_is_busy():
    saved = []

    def remove():
        raise cv.Refused('busy')
    ns = app_ns.load('cesium_tiles_uninstall', jsonify=lambda d: d, _require_admin_password=lambda: None, _cesium_viewer=types.SimpleNamespace(remove=remove), _cv=cv,
                     load_settings=dict, save_settings=saved.append)
    assert ns['cesium_tiles_uninstall']() == {'success': False, 'error': 'busy'} and not saved


# ── the page ─────────────────────────────────────────────────────────────
HTML, JS, CSS = ((REPO / p).read_text(encoding='utf-8') for p in ('templates/cesium_viewer.html', 'static/cesium_viewer.js', 'static/cesium_viewer.css'))


def test_the_page_runs_no_inline_script():
    assert re.findall(r'<script(?![^>]*\ssrc=)', HTML) == [] and not re.search(r'\son\w+\s*=|javascript:', HTML) and not re.search(r'{%\s*(extends|include|import)', HTML)
    assert 'innerHTML' not in JS and 'insertAdjacentHTML' not in JS and 'document.write' not in JS and 'eval(' not in JS


def test_cesiumjs_starts_without_eval():
    """Seen in Chromium: Knockout in Cesium.js runs (0, eval)("this"), the CSP refuses it, and `Cesium` stays undefined."""
    a, b, c = (JS.index(t) for t in ("window.eval = (s) => { if (s === 'this') return window; throw", "await script(lib + 'Cesium.js')", 'window.eval = own'))
    assert a < b < c < JS.index('window.CESIUM_WORKERS = undefined') < JS.index('Cesium.RequestScheduler')      # its blob: workers are refused too


def test_a_plain_layer_lies_below_the_picture():
    """Seen in Chromium: CesiumJS stretches the edge pixels of its lowest shown layer over the whole earth, far past the edge of a map."""
    adds = re.findall(r'addImageryProvider\((new Cesium\.\w+|\w+)', JS)
    assert sorted(adds) == ['new Cesium.GridImageryProvider', 'provider'] and 'imageryLayers.removeAll' not in JS and 'baseLayer: false' in JS


def test_the_light_on_3d_tiles_does_not_follow_the_clock():
    """Seen in Chromium at 3:50 AM: CesiumJS lights models with the real sun, so houses that were bright at noon were almost black."""
    made, use = JS.index('scene.light = new Cesium.DirectionalLight('), JS.index('scene.preRender.addEventListener(')
    assert JS.index('scene = globe.scene;') < made < use and 'Cartesian3.clone(cam.directionWC, d)' in JS and 'SunLight' not in JS


def test_the_loading_text_counts_the_3d_tiles_too():
    """Seen in Chromium: the text went empty while a 3D Tiles set was still on its way, because it followed only the ground."""
    assert "tileLoadProgressEvent.addEventListener((n) => loading('', n))" in JS and 't.loadProgress.addEventListener(' in JS
    assert JS.count("$('loading').textContent") == 1 and 'if (!on) loading(name, 0)' in JS


def test_the_page_names_one_outside_host_and_no_ion():
    assert set(re.findall(r'https?://[^/\'" ]+', HTML + JS + CSS)) == {'https://imagery.nationalmap.gov'}
    assert not re.search(r'Ion\.|IonResource|defaultAccessToken|createWorld|fromIonAssetId', JS)


def test_every_element_the_script_looks_for_is_on_the_page():
    ids = set(re.findall(r"\$\('([\w-]+)'\)", JS)) | {i for g in re.findall(r"of \[('[^\]]+)\]\) \$", JS) for i in re.findall(r"'([\w-]+)'", g)}
    assert ids and ids <= set(re.findall(r'\sid="([\w-]+)"', HTML))


def test_the_script_calls_only_routes_that_exist(box):
    urls = {r.rule for r in box.app.url_map.iter_rules()}
    for path in re.findall(r"(?:api|send)\('(/[\w/]+?)/?'", JS):
        assert API + path in urls or API + path + '/<name>' in urls, path


def test_the_viewer_csp_is_only_on_the_viewer():
    src = (REPO / 'app.py').read_text(encoding='utf-8')
    tree = ast.parse(src).body
    a = next(n for n in tree if isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', '') == '_CSP_STRICT_TEMPLATES')
    z = next(n for n in tree if isinstance(n, ast.FunctionDef) and n.name == 'apply_security_headers')
    flask = __import__('flask')
    app = Flask(__name__, template_folder=str(REPO / 'templates'))
    ns = {'app': app, 'g': flask.g, 'request': flask.request, 'template_rendered': flask.template_rendered}
    exec(compile('\n'.join(src.split('\n')[a.lineno - 1:z.end_lineno]), 'app.py', 'exec'), ns)
    app.add_url_rule('/cesium-tiles/viewer', view_func=lambda: render_template('cesium_viewer.html', version='1'))
    app.add_url_rule('/<path:p>', endpoint='any', view_func=lambda p: 'x')
    csp = lambda p: app.test_client().get(p).headers['Content-Security-Policy']
    usual = csp('/console')
    assert all(csp(p) == usual for p in ('/cesium-tiles', '/cesium-tiles/viewers', '/api/cesium-tiles/viewer/state', '/cesium-tiles/other'))
    mine = dict(d.strip().split(' ', 1) for d in csp('/cesium-tiles/viewer').split(';'))
    assert csp('/cesium-tiles/viewer/lib/9.9/Workers/w.js') == csp('/cesium-tiles/viewer') != usual
    ktx2 = csp('/cesium-tiles/viewer/lib/9.9/Workers/transcodeKTX2.js')         # this one worker makes functions from text
    assert ktx2.replace(" 'unsafe-eval'", '') == csp('/cesium-tiles/viewer') and ktx2.count("'unsafe-eval'") == 1
    assert all(csp(p) == csp('/cesium-tiles/viewer') for p in ('/cesium-tiles/viewer/tiles/Workers/transcodeKTX2.js', '/cesium-tiles/viewer/lib/9.9/Cesium.js'))
    assert mine['script-src'] == "'self' 'wasm-unsafe-eval'" and mine['worker-src'] == "'self'" and mine['object-src'] == "'none'" and mine['frame-ancestors'] == "'none'"
    assert set(re.findall(r'https?://\S+', ' '.join(mine.values()))) == {'https://imagery.nationalmap.gov'}
