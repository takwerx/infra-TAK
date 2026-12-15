// Harness for ops #1868 — the POWER-OUTAGES add-then-delete flap.
//
// Seen on test12 (Dec 6-7 2026): the source layer is rebuilt about every 15 minutes and its OBJECTID
// numbers start again from a new, higher number. The feed uses OBJECTID as the item id, so every
// item looked new: ~30 were added, the old ~30 were deleted 30 minutes later, and it repeated.
//
// This runs the real engine functions from template-functions.json (Parse & build CoT, then
// Reconcile (diff)) against a model of the source and of the TAK mission, over many 5-minute polls.
// Run: node test-id-restart.js   (from the nodered folder; exit code 1 on any failure)
const fs = require('fs');
const tf = JSON.parse(fs.readFileSync('template-functions.json', 'utf8'));
const mkFn = (key) => new Function('msg', 'node', 'flow', 'global', 'context', 'env', 'util', tf[key].func);
const parseFn = mkFn('arcgis.parse_cot');
const reconcileFn = mkFn('arcgis.reconcile');

const POLL_INTERVAL_MS = 300000;
function tick(state) {
  // Polls are 5 min apart in the field; age the time-based maps instead of sleeping.
  if (typeof state._tombSweepTs === 'number') state._tombSweepTs -= POLL_INTERVAL_MS;
  for (const k of Object.keys(state)) {
    if (k.indexOf('_missStreak') === 0 || k.indexOf('_tfrMissStreak') === 0) {
      for (const u of Object.keys(state[k])) state[k][u] -= POLL_INTERVAL_MS;
    }
  }
}

const CFG = {
  configName: 'POWER-OUTAGES', missionName: 'POWER-OUTAGES', uidPrefix: 'power-outage-areas-',
  strictMode: true, creatorUid: 'admin', cotStreamPort: 8089, pollInterval: 5,
  mapping: { idField: 'OBJECTID', idFields: ['OBJECTID'], timeField: null, dedupField: null, entityIdField: null },
  style: { strokeColor: '#FF0000', fillColor: '#fbff00', fillAlpha: 30, strokeWeight: 3, strokeStyle: 'solid',
    closed: true, labelsOn: false, labelField: 'UtilityCompany', labelFields: ['UtilityCompany'], centerLabel: true },
  remarksFields: ['UtilityCompany', 'County', 'StartDate', 'OutageStatus', 'ImpactedCustomers'],
  ttlValue: 0, ttlUnit: 'hours', staleUnit: 'hours',
};

// One outage as the source returns it. `inc` is the stable incident id, `oid` the row number.
function outage(inc, oid, extra) {
  const cx = -122 + (inc % 97) * 0.01, cy = 37 + (inc % 89) * 0.01;
  return {
    attributes: Object.assign({ OBJECTID: oid, IncidentId: String(inc), UtilityCompany: 'PGE', County: 'C' + (inc % 7),
      StartDate: 1796400010000 + inc, OutageStatus: 'Active', ImpactedCustomers: 100 + (inc % 50) }, extra || {}),
    geometry: { rings: [[[cx, cy], [cx + 0.004, cy], [cx + 0.004, cy + 0.004], [cx, cy + 0.004], [cx, cy]]] },
  };
}

// A feed run: a flow context (JSON round trip, like the file store) and a model of the mission.
function mkFeed(cfgOver) {
  const store = {};
  const mission = new Set();
  const cfg = Object.assign({}, JSON.parse(JSON.stringify(CFG)), cfgOver || {});
  const flow = {
    get: k => (store[k] === undefined ? undefined : JSON.parse(JSON.stringify(store[k]))),
    set: (k, v) => { store[k] = JSON.parse(JSON.stringify(v)); },
  };
  const glob = { get: () => ({}), set: () => {} };
  const warnsAll = [];

  // One poll: parse, then reconcile against the mission as it stands, then apply what TAK would do.
  function poll(features, opts) {
    opts = opts || {};
    tick(store);
    const out = { puts: [], deletes: [], forceDeletes: [], warns: [], streamed: 0, streamedUids: [] };
    const node = {
      warn: m => { out.warns.push(String(m)); warnsAll.push(String(m)); },
      send: arr => {
        const [a, b] = arr;
        if (b && b.method === 'DELETE') out.deletes.push(decodeURIComponent(b.url.split('uid=')[1].split('&')[0]));
        if (a && a._rawCotXml) out.forceDeletes.push(a._rawCotXml.match(/<link uid="([^"]+)"/)[1]);
        if (a && a._putUids) out.puts.push(...a._putUids);
        if (a && a.payload && !a._rawCotXml && !a._putUids) {
          out.streamed++;
          const m = String(a.payload.event ? a.payload.event._attributes.uid : a.payload).match(/uid="([^"]+)"/);
          out.streamedUids.push(a.payload && a.payload.event ? a.payload.event._attributes.uid : (m && m[1]));
        }
      },
    };
    const pmsg = { payload: { features: features }, _config: cfg, statusCode: opts.status || 200, _layerName: opts.layer || '' };
    if (opts.status) pmsg.statusCode = opts.status;
    const parsed = parseFn(pmsg, node, opts.flow || flow, glob, {}, {}, {});
    const msg = {
      _features: parsed._features, _layerPrefix: parsed._layerPrefix, _config: cfg,
      payload: { data: { uids: Array.from(mission).map(u => ({ data: u })) } },
      takSettings: { serverUrl: 'https://tak.example', missionApiPort: 8443 },
      _arcgisStatus: parsed._arcgisStatus, _missionCookie: 'c', _missionBearer: '',
    };
    reconcileFn(msg, node, flow, glob, {}, {}, {});
    // TAK applies the PUTs and DELETEs.
    out.puts.forEach(u => mission.add(u));
    out.deletes.forEach(u => mission.delete(u));
    out.featureUids = (parsed._features || []).map(f => f.uid);
    out.mission = mission.size;
    return out;
  }
  return { poll, mission, store, flow, warnsAll, cfg };
}

let pass = 0, fail = 0;
function check(label, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + label); }
  else { fail++; console.log('  FAIL  ' + label + (detail ? '  -> ' + detail : '')); }
}
const incs = (n, from) => Array.from({ length: n }, (_, i) => (from || 1000) + i);
const feats = (list, oidBase, extraFor) => list.map((inc, i) => outage(inc, oidBase + i, extraFor && extraFor(inc)));
const sum = (arr, k) => arr.reduce((s, r) => s + r[k].length, 0);

// ── Scenario 1: the test12 flap — row numbers restart every 3rd poll, content is the same ─────────
console.log('\nScenario 1 — source renumbers every 3rd poll (30 outages, same content)');
{
  const f = mkFeed();
  const list = incs(30);
  const rs = [];
  for (let i = 0; i < 12; i++) rs.push(f.poll(feats(list, 11664000 + Math.floor(i / 3) * 100)));
  // poll 0 fills the mission, poll 1 commits nothing new; every later poll must be quiet
  const later = rs.slice(1);
  check('poll 0 adds the 30 outages', rs[0].puts.length === 30, rs[0].puts.length + ' puts');
  check('no PUT after poll 0 (nothing added across 3 renumberings)', sum(later, 'puts') === 0, sum(later, 'puts') + ' puts');
  check('no DELETE across 3 renumberings', sum(later, 'deletes') === 0, sum(later, 'deletes') + ' deletes');
  check('no ForceDelete broadcast', sum(rs, 'forceDeletes') === 0, sum(rs, 'forceDeletes') + ' forcedeletes');
  check('nothing re-streamed after poll 0', later.every(r => r.streamed === 0), later.map(r => r.streamed).join(','));
  check('mission stays at 30 items, never doubles', rs.every(r => r.mission === 30), rs.map(r => r.mission).join(','));
  check('same 30 UIDs in every poll', rs.every(r => JSON.stringify(r.featureUids) === JSON.stringify(rs[0].featureUids)));
  check('the log says the old UIDs were kept', f.warnsAll.some(w => /came back with a new row id and the same content; kept their old UID/.test(w)));
}

// ── Scenario 2: a real change in the same poll as the renumbering ─────────────────────────────────
console.log('\nScenario 2 — renumbering plus one new outage and one resolved outage');
{
  const f = mkFeed();
  const list = incs(30);
  f.poll(feats(list, 5000)); f.poll(feats(list, 5000));
  const gone = list[4];
  const next = list.filter(x => x !== gone).concat([2000]);        // 4 resolved, 2000 is new
  const r = f.poll(feats(next, 9000));                              // renumbered at the same time
  check('only the new outage is added', r.puts.length === 1 && /-9029$/.test(r.puts[0]), JSON.stringify(r.puts));
  check('only the new outage is streamed', r.streamed === 1, r.streamed + ' streamed');
  check('the resolved outage is held, not deleted at once', r.deletes.length === 0, r.deletes.length + ' deletes');
  let deleted = [];
  for (let i = 0; i < 5; i++) deleted = deleted.concat(f.poll(feats(next, 9000)).deletes);
  check('the resolved outage is deleted once, after the 15 min hold', deleted.length === 1, deleted.length + ' deletes');
  check('the 29 kept outages were never deleted', f.mission.size === 30, 'mission ' + f.mission.size);
}

// ── Scenario 3: a feed with a stable id behaves as before ─────────────────────────────────────────
console.log('\nScenario 3 — stable id field (IncidentId): no match step, normal add and delete');
{
  const stable = { mapping: { idField: 'IncidentId', idFields: ['IncidentId'], timeField: null, dedupField: null, entityIdField: null } };
  const f = mkFeed(stable);
  const list = incs(20);
  f.poll(feats(list, 100)); f.poll(feats(list, 7000));               // OBJECTIDs change, ids do not
  const r2 = f.poll(feats(list, 9000));
  check('stable ids: nothing added, nothing deleted, nothing streamed', r2.puts.length + r2.deletes.length + r2.streamed === 0);
  const next = list.slice(1).concat([3000]);
  const r3 = f.poll(feats(next, 9000));
  check('a new outage is added with its own UID', r3.puts.length === 1 && /-3000$/.test(r3.puts[0]), JSON.stringify(r3.puts));
  check('no row-id match was needed', !f.warnsAll.some(w => /kept their old UID/.test(w)));
}

// ── Scenario 4: identical items are matched one to one, never twice ───────────────────────────────
console.log('\nScenario 4 — three outages with identical shape, label and remarks');
{
  const f = mkFeed();
  const same = () => [0, 1, 2].map(i => ({ attributes: { OBJECTID: 0, IncidentId: 'x', UtilityCompany: 'PGE', County: 'A',
    StartDate: 1, OutageStatus: 'Active', ImpactedCustomers: 5 }, geometry: outage(1, 0).geometry }));
  const mk = (base) => same().map((o, i) => { o.attributes.OBJECTID = base + i; return o; });
  f.poll(mk(100)); f.poll(mk(100));
  const r = f.poll(mk(500));
  check('all three keep their old UID, none added', r.puts.length === 0 && new Set(r.featureUids).size === 3, JSON.stringify(r.featureUids));
  const r2 = f.poll(mk(500));
  check('nothing deleted afterwards', r2.deletes.length === 0 && f.mission.size === 3);
}

// ── Scenario 5: content that changed in the renumbering is a new item (as before) ─────────────────
console.log('\nScenario 5 — renumbering where one outage also changed its customer count');
{
  const f = mkFeed();
  const list = incs(10);
  f.poll(feats(list, 100)); f.poll(feats(list, 100));
  const r = f.poll(feats(list, 800, inc => (inc === list[3] ? { ImpactedCustomers: 9999 } : {})));
  check('only the changed outage gets a new UID and is streamed', r.puts.length === 1 && r.streamed === 1, JSON.stringify(r.puts) + ' streamed ' + r.streamed);
  check('the other 9 are untouched', r.deletes.length === 0);
}

// ── Scenario 6: a failed or empty poll must not erase what the match step needs ───────────────────
console.log('\nScenario 6 — empty poll and failed poll between two renumberings');
{
  const f = mkFeed();
  const list = incs(12);
  f.poll(feats(list, 100)); const rs0 = f.poll(feats(list, 100));
  f.poll([], { status: 200 });                                       // source answered with 0 items
  f.poll([], { status: 500 });                                       // source failed
  const r = f.poll(feats(list, 4000));                               // back, renumbered
  check('after the gap the items still keep their UIDs, none added or deleted',
    r.puts.length === 0 && r.deletes.length === 0 && JSON.stringify(r.featureUids) === JSON.stringify(rs0.featureUids),
    r.puts.length + ' puts ' + r.deletes.length + ' deletes');
  // Not part of this fix: an empty poll clears the keepalive clocks (reconcile prunes lastStreamed), so the
  // next poll re-sends up to 25 items as keepalive. That was true before ops #1868.
}

// ── Scenario 7: multi-layer feeds keep one fingerprint map per layer ──────────────────────────────
console.log('\nScenario 7 — two layers, only layer A is renumbered');
{
  const f = mkFeed();
  const A = incs(8, 100), B = incs(8, 900);
  for (let i = 0; i < 2; i++) { f.poll(feats(A, 100), { layer: 'Layer A' }); f.poll(feats(B, 100), { layer: 'Layer B' }); }
  const ra = f.poll(feats(A, 7000), { layer: 'Layer A' });
  const rb = f.poll(feats(B, 100), { layer: 'Layer B' });
  check('layer A keeps its UIDs', ra.puts.length === 0 && ra.deletes.length === 0);
  check('layer B is untouched', rb.puts.length === 0 && rb.deletes.length === 0);
  check('two separate fingerprint keys exist', Object.keys(f.store).filter(k => k.indexOf('_featureFps') === 0).length === 2,
    Object.keys(f.store).filter(k => k.indexOf('_featureFps') === 0).join(','));
}

// ── Scenario 8: an error in the match step falls back to the old behaviour ────────────────────────
console.log('\nScenario 8 — saved fingerprints are unreadable: the feed still runs');
{
  const f = mkFeed();
  const list = incs(6);
  f.poll(feats(list, 100));
  const bad = { get: k => (k.indexOf('_featureFps') === 0 ? { x: { get 0() { throw new Error('boom'); } } } : f.flow.get(k)), set: f.flow.set };
  const r = f.poll(feats(list, 900), { flow: bad });
  check('the poll still produced all 6 items', r.featureUids.length === 6);
  check('the error was logged, not thrown', r.warns.some(w => /row-id match skipped: boom/.test(w)));
}

// ── Scenario 9: a big feed ────────────────────────────────────────────────────────────────────────
console.log('\nScenario 9 — 11,000 outages renumbered (the test12 POWER-OUTAGES surge size)');
{
  const f = mkFeed();
  const list = incs(11000, 100000);
  f.poll(feats(list, 1)); f.poll(feats(list, 1));
  const t0 = Date.now();
  const r = f.poll(feats(list, 50000));
  const ms = Date.now() - t0;
  check('all 11,000 keep their UID, nothing added or deleted', r.puts.length === 0 && r.deletes.length === 0 && r.streamed === 0,
    r.puts.length + ' puts ' + r.deletes.length + ' deletes ' + r.streamed + ' streamed');
  check('the poll takes under 20 s', ms < 20000, ms + ' ms');
  console.log('        (poll took ' + ms + ' ms)');
}

console.log('\n' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
