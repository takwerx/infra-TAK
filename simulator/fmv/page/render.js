// SPDX-License-Identifier: AGPL-3.0-or-later
// infra-TAK — TAK Infrastructure Platform. Copyright (C) 2026 Andreas Johansson (TAKWERX).
// The synthetic FMV render loop (ops #2463). For each frame: put the camera at the pose, render
// until every terrain and imagery tile is loaded, draw the SIMULATED mark and the source credit,
// and POST the frame as PNG to the local server, which pipes it to ffmpeg. The frame count, the
// poses and the AO come from /job.json; no text from a scenario is drawn (only fixed strings and
// the numbers below).
'use strict';
(async function () {
  const log = (msg) => fetch('/log', { method: 'POST', body: String(msg) });
  try {
    const job = await (await fetch('/job.json')).json();
    const W = job.width, H = job.height;
    const box = document.getElementById('globe');
    box.style.width = W + 'px';
    box.style.height = H + 'px';

    // The AO elevation: a north-up float32 grid, pixel centers as in the USGS export.
    const dem = job.dem;
    const demVals = new Float32Array(await (await fetch(dem.url)).arrayBuffer());
    function demHeight(latDeg, lonDeg) {
      let fx = (lonDeg - dem.west) / (dem.east - dem.west) * dem.width - 0.5;
      let fy = (dem.north - latDeg) / (dem.north - dem.south) * dem.height - 0.5;
      fx = Math.min(Math.max(fx, 0), dem.width - 1);
      fy = Math.min(Math.max(fy, 0), dem.height - 1);
      const x0 = Math.floor(fx), y0 = Math.floor(fy);
      const x1 = Math.min(x0 + 1, dem.width - 1), y1 = Math.min(y0 + 1, dem.height - 1);
      const ax = fx - x0, ay = fy - y0;
      const v = (x, y) => demVals[y * dem.width + x];
      const top = v(x0, y0) * (1 - ax) + v(x1, y0) * ax;
      const bot = v(x0, y1) * (1 - ax) + v(x1, y1) * ax;
      return top * (1 - ay) + bot * ay;
    }
    const tiling = new Cesium.GeographicTilingScheme();
    const N = 65;
    const terrain = new Cesium.CustomHeightmapTerrainProvider({
      width: N, height: N, tilingScheme: tiling,
      callback: function (x, y, level) {
        const r = tiling.tileXYToRectangle(x, y, level);
        const out = new Float32Array(N * N);
        const w = Cesium.Math.toDegrees(r.west), e = Cesium.Math.toDegrees(r.east);
        const s = Cesium.Math.toDegrees(r.south), n = Cesium.Math.toDegrees(r.north);
        for (let j = 0; j < N; j++) {
          const lat = n - (n - s) * j / (N - 1);
          for (let i = 0; i < N; i++) {
            out[j * N + i] = demHeight(lat, w + (e - w) * i / (N - 1));
          }
        }
        return out;
      },
    });

    const widget = new Cesium.CesiumWidget(box, {
      baseLayer: false,
      terrainProvider: terrain,
      useDefaultRenderLoop: false,
      creditContainer: document.getElementById('credits'),
      contextOptions: { webgl: { preserveDrawingBuffer: true, antialias: true } },
      skyAtmosphere: false,
      msaaSamples: 4,
    });
    widget.resolutionScale = 1.0;
    const scene = widget.scene;
    scene.globe.baseColor = Cesium.Color.fromCssColorString('#2b2b2b');
    scene.globe.maximumScreenSpaceError = 1.0;
    scene.globe.enableLighting = false;
    scene.globe.showGroundAtmosphere = false;
    scene.fog.enabled = false;
    scene.globe.tileCacheSize = 1000;

    for (const t of job.tiles) {
      const p = await Cesium.SingleTileImageryProvider.fromUrl(t.url, {
        rectangle: Cesium.Rectangle.fromDegrees(t.west, t.south, t.east, t.north),
        tileWidth: t.width, tileHeight: t.height,
      });
      widget.imageryLayers.addImageryProvider(p);
    }
    const cam = widget.camera;
    cam.frustum.fov = Cesium.Math.toRadians(job.hfov);
    cam.frustum.near = 1.0;

    const out = document.createElement('canvas');
    out.width = W; out.height = H;
    const g = out.getContext('2d');
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    let slowFrames = 0;

    for (let n = 0; n < job.poses.length; n++) {
      const p = job.poses[n];          // [lat, lon, alt, look_az, look_el]
      cam.setView({
        destination: Cesium.Cartesian3.fromDegrees(p[1], p[0], p[2]),
        orientation: { heading: Cesium.Math.toRadians(p[3]), pitch: Cesium.Math.toRadians(p[4]), roll: 0 },
      });
      let tries = 0;
      widget.resize();
      widget.render();
      while (!scene.globe.tilesLoaded && tries < 600) {
        await sleep(tries < 20 ? 0 : 10);
        widget.render();
        tries++;
      }
      widget.render();
      if (!scene.globe.tilesLoaded) slowFrames++;

      g.drawImage(scene.canvas, 0, 0, W, H);
      g.font = 'bold 34px sans-serif';
      g.textBaseline = 'top';
      g.lineWidth = 5;
      g.strokeStyle = 'rgba(0,0,0,0.8)';
      g.fillStyle = '#ffd60a';
      g.strokeText('SIMULATED', 18, 14);
      g.fillText('SIMULATED', 18, 14);
      g.font = '15px sans-serif';
      g.lineWidth = 3;
      g.fillStyle = '#ffffff';
      const info = 'SIM ' + p[0].toFixed(5) + ' ' + p[1].toFixed(5) + '  ' + Math.round(p[2]) + ' m MSL  HDG ' + Math.round(p[3]);
      g.strokeText(info, 18, 54);
      g.fillText(info, 18, 54);
      g.textBaseline = 'bottom';
      g.strokeText(job.attribution, 18, H - 10);
      g.fillText(job.attribution, 18, H - 10);

      const blob = await new Promise((r) => out.toBlob(r, 'image/png'));
      const resp = await fetch('/frame?n=' + n, { method: 'POST', body: blob });
      if (!resp.ok) throw new Error('frame ' + n + ' refused: ' + resp.status);
      if (n % 150 === 0) log('frame ' + n + ' tries ' + tries);
    }
    await fetch('/done', { method: 'POST', body: JSON.stringify({ slowFrames: slowFrames }) });
  } catch (e) {
    await fetch('/fail', { method: 'POST', body: String(e && e.stack || e) });
  }
})();
