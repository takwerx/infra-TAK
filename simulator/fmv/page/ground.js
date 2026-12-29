// SPDX-License-Identifier: AGPL-3.0-or-later
// infra-TAK (ops #2463): the ground of a map pack for CesiumJS. The video renderer (page.js) and the 3D viewer of the console use it.
// eslint-disable-next-line no-unused-vars
function packGround({ bounds: b, terrain: g, geoid, heights, fade = 0 }) {
  const deg = Cesium.Math.toDegrees, clamp = (v) => Math.min(1, Math.max(0, v)), beyond = (v, lo, hi) => Math.max(lo - v, v - hi, 0);

  // the same bilinear rule as ao.Pack.msl(), so the ground in the picture is the ground in the KLV
  const inside = (lat, lon) => {
    const y = clamp((b.north - lat) / (b.north - b.south)) * (g.rows - 1), x = clamp((lon - b.west) / (b.east - b.west)) * (g.cols - 1);
    const r = Math.min(Math.floor(y), g.rows - 2), c = Math.min(Math.floor(x), g.cols - 2), fy = y - r, fx = x - c, i = r * g.cols + c;
    return (heights[i] * (1 - fx) + heights[i + 1] * fx) * (1 - fy) + (heights[i + g.cols] * (1 - fx) + heights[i + g.cols + 1] * fx) * fy + geoid;
  };
  // Outside the pack: the height at its edge. With `fade` (degrees) it goes down to 0 over that distance, for a view of the whole earth.
  const ground = (lat, lon) => {
    const far = fade ? Math.hypot(beyond(lat, b.south, b.north), beyond(lon, b.west, b.east)) / fade : 0;
    return far >= 1 ? 0 : inside(lat, lon) * (1 - far);
  };
  const scheme = new Cesium.GeographicTilingScheme(), N = 33;
  const provider = new Cesium.CustomHeightmapTerrainProvider({
    width: N, height: N, tilingScheme: scheme,
    callback: (x, y, level) => {
      const t = scheme.tileXYToRectangle(x, y, level), out = new Float32Array(N * N);
      for (let j = 0; j < N; j++) for (let i = 0; i < N; i++) {
        out[j * N + i] = ground(deg(t.north - (t.north - t.south) * j / (N - 1)), deg(t.west + (t.east - t.west) * i / (N - 1)));
      }
      return out;
    },
  });
  return { ground, provider };
}
