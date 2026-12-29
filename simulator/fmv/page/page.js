// SPDX-License-Identifier: AGPL-3.0-or-later
// infra-TAK synthetic FMV (ops #2463): draws one frame for each pose and posts it to render.py.
// A frame is taken only when every ground tile it needs is loaded.
(async () => {
  const post = (url, body) => fetch(url, { method: 'POST', body });
  try {
    const job = await (await fetch('job.json')).json();
    const { width, height, bounds: b, terrain: g } = job;
    const heights = new Float32Array(await (await fetch('pack/terrain.f32')).arrayBuffer());
    const deg = Cesium.Math.toDegrees, rad = Cesium.Math.toRadians, clamp = (v) => Math.min(1, Math.max(0, v));

    // the same bilinear rule as ao.Pack.msl(), so the ground in the picture is the ground in the KLV
    const ground = (lat, lon) => {
      const y = clamp((b.north - lat) / (b.north - b.south)) * (g.rows - 1), x = clamp((lon - b.west) / (b.east - b.west)) * (g.cols - 1);
      const r = Math.min(Math.floor(y), g.rows - 2), c = Math.min(Math.floor(x), g.cols - 2), fy = y - r, fx = x - c, i = r * g.cols + c;
      return (heights[i] * (1 - fx) + heights[i + 1] * fx) * (1 - fy) + (heights[i + g.cols] * (1 - fx) + heights[i + g.cols + 1] * fx) * fy + job.geoid;
    };
    const scheme = new Cesium.GeographicTilingScheme(), N = 33;
    const terrain = new Cesium.CustomHeightmapTerrainProvider({
      width: N, height: N, tilingScheme: scheme,
      callback: (x, y, level) => {
        const t = scheme.tileXYToRectangle(x, y, level), out = new Float32Array(N * N);
        for (let j = 0; j < N; j++) for (let i = 0; i < N; i++) {
          out[j * N + i] = ground(deg(t.north - (t.north - t.south) * j / (N - 1)), deg(t.west + (t.east - t.west) * i / (N - 1)));
        }
        return out;
      },
    });
    const box = document.getElementById('c');
    box.style.width = width + 'px'; box.style.height = height + 'px';
    const picture = await Cesium.SingleTileImageryProvider.fromUrl('pack/' + job.imagery, { rectangle: Cesium.Rectangle.fromDegrees(b.west, b.south, b.east, b.north) });
    const widget = new Cesium.CesiumWidget(box, {
      useDefaultRenderLoop: false, terrainProvider: terrain, baseLayer: new Cesium.ImageryLayer(picture), skyBox: false,
      creditContainer: document.createElement('div'), useBrowserRecommendedResolution: true, msaaSamples: 1,
      contextOptions: { webgl: { preserveDrawingBuffer: true, alpha: false } },
    });
    const scene = widget.scene;
    widget.resize();
    if (scene.canvas.width !== width || scene.canvas.height !== height) throw new Error(`the canvas is ${scene.canvas.width}x${scene.canvas.height}`);
    scene.globe.baseColor = Cesium.Color.fromCssColorString('#6b7350');
    scene.globe.maximumScreenSpaceError = 1.5;
    scene.globe.enableLighting = false;
    scene.globe.showGroundAtmosphere = false;
    scene.fog.enabled = false;
    scene.highDynamicRange = false;
    scene.screenSpaceCameraController.enableInputs = false;
    scene.camera.frustum.near = 1;

    const out = document.createElement('canvas'), pen = out.getContext('2d');
    out.width = width; out.height = height;
    const size = Math.max(12, Math.round(height / 26));
    const label = (text, y, px, color) => {
      pen.font = '600 ' + px + 'px sans-serif'; pen.textAlign = 'center';
      pen.lineJoin = 'round'; pen.lineWidth = px / 5; pen.strokeStyle = 'rgba(0,0,0,.75)'; pen.strokeText(text, width / 2, y);
      pen.fillStyle = color; pen.fillText(text, width / 2, y);
    };
    const wait = () => new Promise((r) => setTimeout(r, 0));

    for (let n = 0; n < job.poses.length; n++) {
      const p = job.poses[n];
      scene.camera.frustum.fov = rad(p.hfov);        // the wide side; width > height is checked in make.py
      scene.camera.setView({
        destination: Cesium.Cartesian3.fromDegrees(p.lon, p.lat, p.hae),
        orientation: { heading: rad(p.azimuth), pitch: rad(p.elevation), roll: 0 },
      });
      const end = Date.now() + 120000;
      do {                                           // draw again until this very drawing had every ground tile it asked for
        scene.render();
        if (Date.now() > end) throw new Error('frame ' + n + ': the ground did not load in 120 s');
        await wait();
      } while (!scene.globe.tilesLoaded);
      pen.filter = job.look === 'color' ? 'none' : job.look === 'gray' ? 'grayscale(1)' : 'grayscale(1) invert(1) contrast(1.35)';
      pen.drawImage(scene.canvas, 0, 0, width, height);
      pen.filter = 'none';
      if (job.reticle) {
        pen.strokeStyle = 'rgba(255,255,255,.85)'; pen.lineWidth = 1.5; pen.beginPath();
        const m = height / 18, cx = width / 2, cy = height / 2;
        for (const [dx, dy] of [[1, 0], [-1, 0], [0, 1], [0, -1]]) { pen.moveTo(cx + dx * m * .35, cy + dy * m * .35); pen.lineTo(cx + dx * m, cy + dy * m); }
        pen.stroke();
      }
      if (job.label) {
        label('SIMULATED · TRAINING VIDEO', size * 1.4, size, '#ffd60a');
        if (job.look === 'ir') label('IR LOOK ONLY, NOT THERMAL DATA', size * 2.6, size * .7, '#ffd60a');
        label(job.attribution, height - size * .5, size * .55, '#fff');
      }
      const blob = await new Promise((r) => out.toBlob(r, job.png ? 'image/png' : 'image/jpeg', 0.95));
      const res = await post('frame/' + n, blob);
      if (!res.ok) throw new Error('frame ' + n + ' was refused');
    }
    await post('done', '');
  } catch (e) {
    await post('error', String((e && e.message) || e).slice(0, 500));
  }
})();
