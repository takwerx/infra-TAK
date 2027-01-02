// SPDX-License-Identifier: AGPL-3.0-or-later
// infra-TAK (ops #2463): the 3D viewer page. CesiumJS, map packs, USGS pictures and the box's own 3D Tiles sets. No Cesium ion.
/* global Cesium, packGround */
(() => {
  'use strict';
  const API = '/api/cesium-tiles/viewer', FILES = '/cesium-tiles/viewer', $ = (id) => document.getElementById(id);
  const NAIP = 'https://imagery.nationalmap.gov/arcgis/services/USGSNAIPImagery/ImageServer/WMSServer';
  const FADE = 0.2;                 // degrees (about 20 km) over which the ground goes from the edge of a map to sea level
  let state, globe, scene, home, layer = null, ground = null;       // ground: {pack, ...} of the heights in use
  const sets = new Map();           // name -> Cesium3DTileset
  const wanted = { imagery: 0, terrain: 0 };                        // the last choice wins when an older one is still loading

  // ── small helpers ─────────────────────────────────────────────────────
  const el = (tag, text, cls) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; };
  const button = (text, fn, cls = '') => { const b = el('button', text, 'btn ' + cls); b.type = 'button'; b.addEventListener('click', fn); return b; };
  let noteTimer;
  const note = (text, bad = false, stay = bad) => {
    clearTimeout(noteTimer);
    $('note').textContent = text; $('note').hidden = !text; $('note').classList.toggle('bad', bad);
    if (text && !stay) noteTimer = setTimeout(() => { $('note').hidden = true; }, 5000);
  };
  const api = async (path, method = 'GET', body) => {
    const form = body instanceof FormData;
    const r = await fetch(API + path, { method, headers: body && !form ? { 'Content-Type': 'application/json' } : {}, body: body && !form ? JSON.stringify(body) : body });
    const d = await r.json().catch(() => ({}));
    if (r.status === 401) throw new Error('Your login ended. Reload the page.');
    if (!r.ok) throw new Error(d.error || `The console answered ${r.status}.`);
    return d;
  };
  const guard = (fn) => async (e) => { e?.preventDefault?.(); try { await fn(e); } catch (err) { note(err.message || String(err), true); } };
  const file = (name, which) => `${FILES}/packs/${encodeURIComponent(name)}/${which}`;
  const draw = () => scene?.requestRender();
  const waits = new Map();          // what still loads: '' is the ground, a name is that 3D Tiles set
  const loading = (what, n) => { waits.set(what, n); const all = [...waits.values()].reduce((a, b) => a + b, 0); $('loading').textContent = all ? `Loading ${all} ...` : ''; };
  const credit = (text) => new Cesium.Credit(el('span', text).outerHTML, true);      // outerHTML: the text of an imported map stays text

  // ── picture and heights ───────────────────────────────────────────────
  async function picture(value) {
    const turn = ++wanted.imagery;
    let provider = null;
    if (value === 'naip') {
      provider = new Cesium.WebMapServiceImageryProvider({ url: NAIP, layers: 'USGSNAIPImagery:NaturalColor', parameters: { format: 'image/jpeg' }, tileWidth: 512, tileHeight: 512,
        rectangle: Cesium.Rectangle.fromDegrees(-161, 17, -66, 50), enablePickFeatures: false, credit: credit('Imagery: USGS / USDA NAIP') });
      let bad = 0;
      provider.errorEvent.addEventListener((e) => {
        if (e.timesRetried < 2) { e.retry = true; return; }
        if (++bad === 3) note('The USGS picture server does not answer well now. Some pictures are missing. An offline map does not need it.', true);
      });
    } else if (value) {
      const m = await api('/packs/' + encodeURIComponent(value)), b = m.bounds;
      provider = await Cesium.SingleTileImageryProvider.fromUrl(file(value, m.imagery), { rectangle: Cesium.Rectangle.fromDegrees(b.west, b.south, b.east, b.north), credit: credit(m.attribution || m.source || value) });
    }
    if (turn !== wanted.imagery) return;
    if (layer) scene.imageryLayers.remove(layer);
    layer = provider && scene.imageryLayers.addImageryProvider(provider);
    if (layer) layer.show = $('imagery-on').checked;
    $('imagery').value = value; $('naip-note').hidden = value !== 'naip';
    draw();
  }

  async function heights(value) {
    const turn = ++wanted.terrain;
    let next = null;
    if (value) {
      const m = await api('/packs/' + encodeURIComponent(value)), r = await fetch(file(value, 'terrain.f32'));
      if (!r.ok) throw new Error('The heights of this map cannot be read.');
      const geoid = m.geoid_m || 0;
      next = { pack: value, bounds: m.bounds, geoid, ...packGround({ bounds: m.bounds, terrain: m.terrain, geoid, heights: new Float32Array(await r.arrayBuffer()), fade: FADE }) };
    }
    if (turn !== wanted.terrain) return;
    ground = next;
    scene.terrainProvider = next ? next.provider : new Cesium.EllipsoidTerrainProvider();
    $('terrain').value = value;
    draw();
  }

  async function openMap(name) {
    const p = state.packs.find((q) => q.name === name);
    await Promise.all([picture(name), heights(name)]);
    flyToPack(p);
  }

  // ── camera ────────────────────────────────────────────────────────────
  const rad = (d) => Cesium.Math.toRadians(d);
  const flyTo = (center, heading, pitch, range, duration = 1) => globe.camera.flyToBoundingSphere(new Cesium.BoundingSphere(center, 0),
    { offset: new Cesium.HeadingPitchRange(heading, pitch, range), duration, complete: draw });
  function flyToPoint(lat, lon, range, pitch = -45) {
    flyTo(Cesium.Cartesian3.fromDegrees(lon, lat, ground ? ground.ground(lat, lon) : 0), 0, rad(pitch), range);
  }
  function flyToPack(p) {
    const b = p.bounds, km = (b.north - b.south) * 111.2;
    home = () => flyToPoint(p.center[0], p.center[1], km * 1300);
    home();
  }
  function flyToSet(t) {
    const s = t.boundingSphere;
    home = () => globe.camera.flyToBoundingSphere(s, { offset: new Cesium.HeadingPitchRange(0, rad(-35), Math.max(s.radius * 2.5, 50)), duration: 1, complete: draw });
    home();
  }
  /** The point on the ground in the middle of the view, or undefined when the view shows the sky there. */
  function middle() {
    const c = scene.canvas, at = new Cesium.Cartesian2(c.clientWidth / 2, c.clientHeight / 2), ray = globe.camera.getPickRay(at);
    return (ray && scene.globe.pick(ray, scene)) || globe.camera.pickEllipsoid(at);
  }
  const camera = {
    home: () => home(),
    in: () => around((c) => flyTo(c.at, c.heading, c.pitch, c.range / 2, 0.4)),
    out: () => around((c) => flyTo(c.at, c.heading, c.pitch, Math.min(c.range * 2, 3e7), 0.4)),
    north: () => around((c) => flyTo(c.at, 0, c.pitch, c.range)),
    top: () => around((c) => flyTo(c.at, 0, rad(-90), c.range)),
    oblique: () => around((c) => flyTo(c.at, c.heading, rad(-35), c.range)),
  };
  function around(fn) {
    const cam = globe.camera, at = middle();
    if (!at) return home();
    return fn({ at, heading: cam.heading, pitch: cam.pitch, range: Math.max(Cesium.Cartesian3.distance(cam.positionWC, at), 5) });
  }
  function goto() {
    const m = /^\s*(-?\d+(?:\.\d+)?)\s*[, ]\s*(-?\d+(?:\.\d+)?)\s*$/.exec($('goto-at').value), lat = m && Number(m[1]), lon = m && Number(m[2]);
    if (!m || Math.abs(lat) > 90 || Math.abs(lon) > 180) throw new Error('Write the place as latitude, longitude. Example: 39.3280, -120.1833');
    flyToPoint(lat, lon, 4000);
  }
  function readout(at) {
    const ray = globe.camera.getPickRay(at), hit = ray && scene.globe.pick(ray, scene);
    if (!hit) { $('where').textContent = ''; return; }
    const c = Cesium.Cartographic.fromCartesian(hit), lat = Cesium.Math.toDegrees(c.latitude), lon = Cesium.Math.toDegrees(c.longitude), b = ground?.bounds;
    const known = b && lat >= b.south && lat <= b.north && lon >= b.west && lon <= b.east;
    $('where').textContent = `${lat.toFixed(5)}, ${lon.toFixed(5)}` + (known ? ` · ${Math.round(ground.ground(lat, lon) - ground.geoid)} m above sea level` : '');
  }

  // ── 3D Tiles ──────────────────────────────────────────────────────────
  async function showSet(name, on, box) {
    if (sets.has(name)) { sets.get(name).show = on; if (!on) loading(name, 0); draw(); return; }
    if (!on) return;
    box.disabled = true;
    try {
      const t = await Cesium.Cesium3DTileset.fromUrl(`${FILES}/tiles/${encodeURIComponent(name)}/tileset.json`);
      let bad = 0;
      t.tileFailed.addEventListener((e) => { if (++bad === 1) note(`A part of ${name} cannot be shown: ${e.message}`, true); });
      t.loadProgress.addEventListener((asked, working) => loading(name, t.show ? asked + working : 0));
      sets.set(name, scene.primitives.add(t));
      flyToSet(t);
    } catch (e) {
      box.checked = false;
      throw new Error(`${name} cannot be shown: ${e.message || e}`);
    } finally { box.disabled = false; }
  }

  // ── the panel ─────────────────────────────────────────────────────────
  function fill(select, first, packs, more = []) {
    const old = select.value;
    select.replaceChildren(...[['', first], ...packs.map((p) => [p.name, 'Offline map: ' + p.name]), ...more].map(([v, t]) => { const o = el('option', t); o.value = v; return o; }));
    select.value = old;
    if (select.selectedIndex < 0) select.value = '';
  }
  function panel() {
    fill($('imagery'), 'None', state.packs, [['naip', 'USGS aerial pictures (internet)']]);
    fill($('terrain'), 'Flat', state.packs);
    $('tiles').replaceChildren(...state.tiles.map((name) => {
      const row = el('div', undefined, 'row'), lab = el('label', undefined, 'line name'), box = el('input');
      box.type = 'checkbox'; box.checked = !!sets.get(name)?.show; lab.style.margin = 0; lab.title = name;
      box.addEventListener('change', guard(() => showSet(name, box.checked, box)));
      lab.append(box, el('span', name, 'name')); row.append(lab, button('Go', guard(async () => { if (!box.checked) { box.checked = true; await showSet(name, true, box); } flyToSet(sets.get(name)); })));
      return row;
    }));
    if (!state.tiles.length) $('tiles').append(el('p', 'There are no 3D Tiles sets on this box. Add them on the Cesium page.', 'dim'));
    $('maps').replaceChildren(...state.packs.map((p) => {
      const d = el('div', undefined, 'map'), row = el('div', undefined, 'row'), out = el('a', 'Export', 'btn');
      out.href = `${API}/packs/${encodeURIComponent(p.name)}/export`;
      row.append(button('Open', guard(() => openMap(p.name))), out, button('Delete', guard(() => deleteMap(p.name)), 'danger'));
      d.append(el('div', p.name, 'name'), el('p', [p.source, p.license, p.date].filter(Boolean).join(' · '), 'dim'), row);
      return d;
    }));
    if (!state.packs.length) $('maps').append(el('p', 'There are no maps yet. Make one of the place in view, or import one.', 'dim'));
    $('remove-text').textContent = 'This deletes the viewer from this box' + (state.maps_go ? ' and all offline maps.' : '. The offline maps stay, because the TAK Simulator uses them.') + ' Your 3D Tiles sets stay.';
    const busy = state.job.state === 'running';
    for (const id of ['new-go', 'setup-go', 'setup-file']) $(id).disabled = busy;
  }
  async function deleteMap(name) {
    if (!window.confirm(`Delete the map ${name}? This cannot be undone.`)) return;
    await api('/packs/' + encodeURIComponent(name), 'DELETE');
    if ($('imagery').value === name) await picture('');
    if (ground?.pack === name) await heights('');
    await refresh();
    note(`The map ${name} is deleted.`);
  }
  async function refresh() { state = await api('/state'); if (scene) panel(); }

  /** Follows the job on the box until it ends. Returns true when it worked. */
  async function follow() {
    for (;;) {
      await refresh();
      const j = state.job;
      if (j.state !== 'running') { note(j.message, j.state === 'failed'); return j.state === 'done'; }
      for (const id of ['new-go', 'setup-go', 'setup-file']) $(id).disabled = true;
      note(j.message, false, true);
      await new Promise((r) => { setTimeout(r, 1500); });
    }
  }
  async function newMap() {
    const at = middle();
    if (!at) throw new Error('Point the camera at the ground first.');
    const c = Cesium.Cartographic.fromCartesian(at), name = $('new-name').value;
    await api('/packs/usgs', 'POST', { name, lat: Cesium.Math.toDegrees(c.latitude), lon: Cesium.Math.toDegrees(c.longitude), km: Number($('new-km').value) });
    if (await follow()) { $('new-map').reset(); await openMap(name); }
  }
  async function send(path, input, go) {
    const f = input.files[0], form = new FormData();
    if (!f) throw new Error('Choose a file first.');
    form.append('file', f);
    go.disabled = true;
    note('Sending the file ...', false, true);
    try { return await api(path, 'POST', form); } finally { go.disabled = false; input.value = ''; }
  }

  // ── start ─────────────────────────────────────────────────────────────
  function setupPage() {
    $('setup').hidden = false; $('panel-toggle').hidden = true; $('full').hidden = true;
    $('setup-url').textContent = state.url; $('setup-url').href = state.url;
    const go = guard(async () => { if (await follow()) window.location.reload(); $('setup-go').disabled = $('setup-file').disabled = false; });
    $('setup-go').addEventListener('click', guard(async () => { await api('/setup', 'POST'); await go(); }));
    $('setup-file').addEventListener('change', guard(async () => { await send('/upload', $('setup-file'), $('setup-go')); window.location.reload(); }));
    if (state.job.state === 'running') go();
  }
  const script = (src) => new Promise((ok, no) => { const s = el('script'); s.src = src; s.onload = ok; s.onerror = () => no(new Error('CesiumJS did not load.')); document.head.append(s); });

  async function start() {
    state = await api('/state');
    document.querySelectorAll('.v').forEach((e) => { e.textContent = state.version; });
    if (!state.ready) { setupPage(); return; }
    const lib = `${FILES}/lib/${state.version}/`;
    window.CESIUM_BASE_URL = lib;
    const css = el('link'); css.rel = 'stylesheet'; css.href = lib + 'Widgets/CesiumWidget/CesiumWidget.css'; document.head.append(css);
    // A library in CesiumJS evaluates the text "this" once, when it loads, to get `window`. The page's CSP allows no eval, so this answers it.
    const own = window.eval;
    window.eval = (s) => { if (s === 'this') return window; throw new EvalError('This page runs no code from text.'); };
    try { await script(lib + 'Cesium.js'); } finally { window.eval = own; }
    if (!window.Cesium) throw new Error('This browser cannot run CesiumJS. Use a current browser.');
    window.CESIUM_WORKERS = undefined;                              // its workers inside Cesium.js start from blob: scripts, which the CSP refuses; now it uses the files
    Cesium.RequestScheduler.maximumRequestsPerServer = 4;           // the console has 8 threads for everybody
    Cesium.CreditDisplay.cesiumCredit = new Cesium.Credit('CesiumJS', true);
    try {
      globe = new Cesium.CesiumWidget('globe', { baseLayer: false, creditContainer: 'credits', requestRenderMode: true, maximumRenderTimeChange: Infinity, showRenderLoopErrors: false });
    } catch (e) { throw new Error('This browser cannot show 3D (WebGL). Turn on hardware acceleration, or use another browser.', { cause: e }); }
    scene = globe.scene;
    // The ground where there is no picture. CesiumJS stretches the edge of the lowest picture over the whole earth, so one plain color lies below it.
    const plain = Cesium.Color.fromCssColorString('#334155');
    scene.imageryLayers.addImageryProvider(new Cesium.GridImageryProvider({ cells: 1, color: plain, glowColor: plain, backgroundColor: plain, canvasSize: 16 }));
    // CesiumJS lights 3D models with the sun of the real clock, so they are dark at night. This light comes from behind the camera, a little from the left, so walls and roofs differ.
    scene.light = new Cesium.DirectionalLight({ direction: globe.camera.directionWC });
    scene.preRender.addEventListener(() => {
      const cam = globe.camera, d = scene.light.direction, add = (v, k) => Cesium.Cartesian3.add(d, Cesium.Cartesian3.multiplyByScalar(v, k, new Cesium.Cartesian3()), d);
      Cesium.Cartesian3.clone(cam.directionWC, d); add(cam.rightWC, 0.4); add(cam.upWC, 0.2);
    });
    scene.renderError.addEventListener((_s, e) => note('The 3D view stopped: ' + (e?.message || e), true));
    scene.globe.tileLoadProgressEvent.addEventListener((n) => loading('', n));
    home = () => globe.camera.flyTo({ destination: Cesium.Rectangle.fromDegrees(-125, 24, -66, 50), duration: 1, complete: draw });
    new Cesium.ScreenSpaceEventHandler(scene.canvas).setInputAction((m) => readout(m.endPosition), Cesium.ScreenSpaceEventType.MOUSE_MOVE);

    $('panel').hidden = false;
    panel();
    $('imagery').addEventListener('change', guard(async (e) => { const v = e.target.value; try { await picture(v); } catch (err) { await picture(''); throw err; } }));
    $('terrain').addEventListener('change', guard(async (e) => { const v = e.target.value; try { await heights(v); } catch (err) { await heights(''); throw err; } }));
    $('imagery-on').addEventListener('change', () => { if (layer) layer.show = $('imagery-on').checked; draw(); });
    document.querySelectorAll('[data-cam]').forEach((b) => b.addEventListener('click', () => camera[b.dataset.cam]()));
    $('goto').addEventListener('submit', guard(goto));
    $('new-map').addEventListener('submit', guard(newMap));
    $('import-map').addEventListener('submit', guard(async () => {
      const { name } = await send('/packs/import', $('import-file'), $('import-go'));
      await refresh(); await openMap(name); note(`The map ${name} is imported.`);
    }));
    $('remove').addEventListener('submit', guard(async () => { await api('/remove', 'POST', { password: $('remove-password').value }); window.location.assign('/cesium-tiles'); }));
    $('panel-toggle').addEventListener('click', () => { $('panel').hidden = !$('panel').hidden; $('panel-toggle').setAttribute('aria-expanded', String(!$('panel').hidden)); });
    $('full').addEventListener('click', guard(async () => { if (document.fullscreenElement) await document.exitFullscreen(); else await document.documentElement.requestFullscreen(); }));
    document.addEventListener('fullscreenchange', () => { $('full').textContent = document.fullscreenElement ? 'Leave full screen' : 'Full screen'; });

    if (state.packs.length) await openMap(state.packs[0].name); else home();
    if (state.job.state === 'running') await follow();
  }
  guard(start)();
})();
