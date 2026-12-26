#!/usr/bin/env node
const fs   = require('fs');
const path = require('path');

const html    = fs.readFileSync(path.join(__dirname, 'configurator.html'), 'utf8');
const CFG_TAB = 'flow_arcgis_cfg';

// Shared snippet: write a timestamped backup of all config keys to /data/config-backups/
// on the Docker volume immediately after any save operation.
// Coerce any global.get() result into a clean array. Handles three rotten formats:
//   1) localfilesystem REST envelope: { msg: "[]", format: "..." }
//   2) double-serialized strings:     "[]"
//   3) anything non-array (null, {}, undefined) → []
// This MUST be used in every fn_save/fn_delete/fn_*_save before calling
// .findIndex / .push / .filter on configs, otherwise function nodes throw
// TypeError, never return msg, and the http-in request hangs forever.
const ARRAY_GUARD = [
  "function _coerceArr(_v) {",
  "  if (_v && typeof _v === 'object' && !Array.isArray(_v) && 'msg' in _v) {",
  "    var _m = _v.msg;",
  "    if (typeof _m === 'string') { try { _v = JSON.parse(_m); } catch(_e) { _v = []; } }",
  "    else _v = _m;",
  "  }",
  "  if (typeof _v === 'string') { try { _v = JSON.parse(_v); } catch(_e) { _v = []; } }",
  "  return Array.isArray(_v) ? _v : [];",
  "}"
].join('\n');

// Backup stored directly in global context (no fs/filesystem needed).
// With localfilesystem context storage it persists to /data/context/global/global.json automatically.
const CFG_BACKUP_SNIPPET = [
  "try {",
  "  function _parseForSnap(v){if(v&&typeof v==='object'&&!Array.isArray(v)&&'msg'in v){var m=v.msg;if(typeof m==='string'){try{return JSON.parse(m);}catch(e){return m;}}return m;}if(typeof v==='string'){try{return JSON.parse(v);}catch(e){return v;}}return v;}",
  "  var _snap = {",
  "    timestamp:         new Date().toISOString(),",
  "    arcgis_configs:    _parseForSnap(global.get('arcgis_configs'))    || [],",
  "    tc_configs:        _parseForSnap(global.get('tc_configs'))        || [],",
  "    tak_settings:      _parseForSnap(global.get('tak_settings'))      || {},",
  "    ipaws_config:      _parseForSnap(global.get('ipaws_config'))      || {},",
  "    pp_configs:        _parseForSnap(global.get('pp_configs'))        || [],",
  "    skydio_configs:    _parseForSnap(global.get('skydio_configs'))    || []",
  "  };",
  "  // Keep rolling list of up to 10 snapshots in context (no fs required)",
  "  var _hist = global.get('ctx_backups') || [];",
  "  if (!Array.isArray(_hist)) _hist = [];",
  "  _hist.unshift(_snap);",
  "  if (_hist.length > 10) _hist = _hist.slice(0, 10);",
  "  global.set('ctx_backups', _hist);",
  "  // ALSO write the freshest snapshot to the FILESYSTEM (/data/config-backups/latest.json).",
  "  // ctx_backups lives in global context, so it is wiped along with everything else on a",
  "  // memory-only context, a full-deploy reset, or a container restart — which is exactly how",
  "  // a just-saved config (e.g. a new feed) could end up present as an engine tab but missing",
  "  // from the Configurator. The on-disk copy survives all of those, and is what Auto-Restore",
  "  // and Emergency Restore read back. Written synchronously so it is durable before the",
  "  // client triggers the engine-tab redeploy. (Fixed v0.9.50.)",
  "  try { var _fsB = global.get('fs'); if (_fsB) { _fsB.mkdirSync('/data/config-backups', { recursive: true }); _fsB.writeFileSync('/data/config-backups/latest.json', JSON.stringify(_snap, null, 2), { mode: 0o600 }); try { _fsB.chmodSync('/data/config-backups/latest.json', 0o600); } catch(_ce) {} } } catch(_fe) { node.warn('latest.json write failed: '+_fe.message); }",
  "} catch(_be) { node.warn('Config backup failed: '+_be.message); }"
].join('\n');

// ╔══════════════════════════════════════════════════════════════╗
// ║  FEEDS — STATIC ArcGIS engine tabs in the shipped flows.   ║
// ║  Leave EMPTY. Do not ship named feeds (e.g. CA AIR INTEL) in ║
// ║  the repo — every box would get those tabs. Add feeds via   ║
// ║  the ArcGIS Configurator (dynamic tabs merged on deploy).   ║
// ╚══════════════════════════════════════════════════════════════╝
const FEEDS = [];

/** Configurator POST /arcgis-tak/kml/fetch — discover attribute keys from KML (same parse rules as engine). */
const FN_KML_FETCH_FIELDS = [
  "var urlMod = require('url');",
  "var https = require('https');",
  "var http = require('http');",
  "var startUrl = String((msg.payload && msg.payload.url) || '').trim();",
  "if (!startUrl) { msg.payload = { error: 'Missing url' }; return msg; }",
  "",
  "function decodeXmlText(s) {",
  "  if (!s) return '';",
  "  return String(s).replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&amp;/g,'&').replace(/&quot;/g,'\"').replace(/&#39;/g, String.fromCharCode(39)).replace(/&nbsp;/g,' ').trim();",
  "}",
  "function parseHtmlAttrTable(html) {",
  "  var out = {};",
  "  if (!html || html.indexOf('<td') < 0) return out;",
  "  var re = /<td[^>]*>([\\s\\S]*?)<\\/td>\\s*<td[^>]*>([\\s\\S]*?)<\\/td>/gi;",
  "  var m;",
  "  while ((m = re.exec(html)) !== null) {",
  "    var k = m[1].replace(/<[^>]+>/g,'').replace(/&nbsp;/g,' ').trim();",
  "    var v = m[2].replace(/<[^>]+>/g,'').trim();",
  "    k = decodeXmlText(k); v = decodeXmlText(v);",
  "    if (/^<Null>$/i.test(v) || v === '<Null>') v = '';",
  "    if (k) out[k] = v;",
  "  }",
  "  return out;",
  "}",
  "function parseExtendedData(block) {",
  "  var out = {};",
  "  var em = block.match(/<ExtendedData[^>]*>([\\s\\S]*?)<\\/ExtendedData>/i);",
  "  if (!em) return out;",
  "  var inner = em[1];",
  "  var re = /<SimpleData[^>]*name=[\"']([^\"']*)[\"'][^>]*>([\\s\\S]*?)<\\/SimpleData>/gi;",
  "  var m;",
  "  while ((m = re.exec(inner)) !== null) {",
  "    var k = decodeXmlText(m[1]);",
  "    var v = decodeXmlText(m[2].replace(/<[^>]+>/g,''));",
  "    if (k) out[k] = v;",
  "  }",
  "  re = /<Data[^>]*name=[\"']([^\"']*)[\"'][^>]*>[\\s\\S]*?<value>([\\s\\S]*?)<\\/value>/gi;",
  "  while ((m = re.exec(inner)) !== null) {",
  "    var k2 = decodeXmlText(m[1]);",
  "    var v2 = decodeXmlText(m[2].replace(/<[^>]+>/g,''));",
  "    if (k2) out[k2] = v2;",
  "  }",
  "  return out;",
  "}",
  "function buildAttributes(block, placemarkName, oid) {",
  "  var dm = block.match(/<description[^>]*>([\\s\\S]*?)<\\/description>/i);",
  "  var descRaw = dm ? dm[1] : '';",
  "  var ext = parseExtendedData(block);",
  "  var table = parseHtmlAttrTable(descRaw);",
  "  var attrs = {}; var k;",
  "  for (k in ext) attrs[k] = ext[k];",
  "  for (k in table) attrs[k] = table[k];",
  "  attrs.name = placemarkName;",
  "  attrs.OBJECTID = oid;",
  "  if (attrs.description == null || attrs.description === '') {",
  "    attrs.description = descRaw.replace(/<[^>]+>/g,' ').replace(/\\s+/g,' ').trim();",
  "  }",
  "  return attrs;",
  "}",
  "function networkHref(xml) {",
  "  var m = xml.match(/<NetworkLink[^>]*>[\\s\\S]*?<\\/NetworkLink>/i);",
  "  if (!m) return '';",
  "  var h = m[0].match(/<href[^>]*>([\\s\\S]*?)<\\/href>/i);",
  "  if (!h) return '';",
  "  return h[1].replace(/<[^>]+>/g,'').trim();",
  "}",
  "function fetchUrl(u, cb) {",
  "  var done = false;",
  "  function once(err, body, code) { if (done) return; done = true; cb(err, body, code); }",
  "  var lib = u.indexOf('https') === 0 ? https : http;",
  "  var req = lib.get(u, function(res) {",
  "    if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {",
  "      res.resume();",
  "      return fetchUrl(res.headers.location, cb);",
  "    }",
  "    var chunks = [];",
  "    res.on('data', function(c) { chunks.push(c); });",
  "    res.on('end', function() { once(null, Buffer.concat(chunks).toString('utf8'), res.statusCode); });",
  "    res.on('error', function(e) { once(e); });",
  "  });",
  "  req.setTimeout(15000, function() { req.destroy(new Error('Request timeout (15s)')); });",
  "  req.on('error', function(e) { once(e); });",
  "}",
  "function discoverKeys(xml) {",
  "  var keyObj = {}; var samples = []; var nGeo = 0; var totalPm = 0;",
  "  var re = /<Placemark([^>]*)>([\\s\\S]*?)<\\/Placemark>/gi;",
  "  var m;",
  "  while ((m = re.exec(xml)) !== null) { totalPm++; }",
  "  re = /<Placemark([^>]*)>([\\s\\S]*?)<\\/Placemark>/gi;",
  "  while ((m = re.exec(xml)) !== null && nGeo < 20) {",
  "    var block = m[2];",
  "    var hasGeo = /<Point[^>]*>/i.test(block) || /<Polygon[^>]*>/i.test(block) || /<LineString[^>]*>/i.test(block);",
  "    if (!hasGeo) continue;",
  "    var name = 'Placemark';",
  "    var nm = block.match(/<name[^>]*>([\\s\\S]*?)<\\/name>/i);",
  "    if (nm) name = nm[1].replace(/<[^>]+>/g,'').trim() || name;",
  "    var attrs = buildAttributes(block, name, nGeo);",
  "    if (samples.length < 15) samples.push(attrs);",
  "    Object.keys(attrs).forEach(function(k) { keyObj[k] = true; });",
  "    nGeo++;",
  "  }",
  "  return {",
  "    keys: Object.keys(keyObj).sort(),",
  "    sample: samples.length ? samples[0] : {},",
  "    samples: samples,",
  "    placemarksWithGeometry: nGeo,",
  "    placemarkTags: totalPm",
  "  };",
  "}",
  "function sendDiscovered(xmlBody, httpStatus) {",
  "  if (httpStatus >= 400) {",
  "    msg.payload = { error: 'HTTP ' + httpStatus };",
  "    return node.send(msg);",
  "  }",
  "  var d = discoverKeys(xmlBody);",
  "  msg.payload = { ok: true, keys: d.keys, sample: d.sample, samples: d.samples, placemarksWithGeometry: d.placemarksWithGeometry, placemarkTags: d.placemarkTags };",
  "  node.send(msg);",
  "}",
  "fetchUrl(startUrl, function(err, xml0, st0) {",
  "  if (err) { msg.payload = { error: err.message || 'fetch failed' }; return node.send(msg); }",
  "  if (st0 >= 400) { msg.payload = { error: 'HTTP ' + st0 }; return node.send(msg); }",
  "  var inner = networkHref(xml0);",
  "  var target = '';",
  "  if (inner) {",
  "    if (/^https?:\\/\\//i.test(inner)) target = inner;",
  "    else if (inner.indexOf('//') === 0) { var pr = urlMod.parse(startUrl); target = (pr.protocol || 'http:') + inner; }",
  "    else target = urlMod.resolve(startUrl, inner);",
  "  }",
  "  if (target) {",
  "    fetchUrl(target, function(e2, xml1, st1) {",
  "      if (e2) { msg.payload = { error: e2.message || 'inner fetch failed' }; return node.send(msg); }",
  "      sendDiscovered(xml1, st1);",
  "    });",
  "    return;",
  "  }",
  "  sendDiscovered(xml0, st0);",
  "});",
  "return null;"
].join('\n');

/** Pure XML parse — no require(), called after the http request node fetches the KML text. */
const FN_KML_PARSE_FIELDS = [
  "var sc = msg.statusCode || 200;",
  "if (sc >= 400) { msg.payload = { error: 'HTTP ' + sc }; return msg; }",
  "var xml = typeof msg.payload === 'string' ? msg.payload",
  "  : (Buffer.isBuffer(msg.payload) ? msg.payload.toString('utf8') : String(msg.payload || ''));",
  "function decodeXmlText(s) {",
  "  if (!s) return '';",
  "  return String(s).replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&amp;/g,'&')",
  "    .replace(/&quot;/g,'\"').replace(/&#39;/g,\"'\").replace(/&nbsp;/g,' ').trim();",
  "}",
  "function parseHtmlAttrTable(html) {",
  "  var out = {};",
  "  if (!html || html.indexOf('<td') < 0) return out;",
  "  var re = /<td[^>]*>([\\s\\S]*?)<\\/td>\\s*<td[^>]*>([\\s\\S]*?)<\\/td>/gi;",
  "  var m;",
  "  while ((m = re.exec(html)) !== null) {",
  "    var k = decodeXmlText(m[1].replace(/<[^>]+>/g,'').replace(/&nbsp;/g,' ').trim());",
  "    var v = decodeXmlText(m[2].replace(/<[^>]+>/g,'').trim());",
  "    if (/^<Null>$/i.test(v)) v = '';",
  "    if (k) out[k] = v;",
  "  }",
  "  return out;",
  "}",
  "function parseExtData(block) {",
  "  var out = {};",
  "  var em = block.match(/<ExtendedData[^>]*>([\\s\\S]*?)<\\/ExtendedData>/i);",
  "  if (!em) return out;",
  "  var inner = em[1];",
  "  var re = /<SimpleData[^>]*name=[\"']([^\"']*)[\"'][^>]*>([\\s\\S]*?)<\\/SimpleData>/gi;",
  "  var m;",
  "  while ((m = re.exec(inner)) !== null) { var k=decodeXmlText(m[1]),v=decodeXmlText(m[2].replace(/<[^>]+>/g,'')); if(k) out[k]=v; }",
  "  re = /<Data[^>]*name=[\"']([^\"']*)[\"'][^>]*>[\\s\\S]*?<value>([\\s\\S]*?)<\\/value>/gi;",
  "  while ((m = re.exec(inner)) !== null) { var k2=decodeXmlText(m[1]),v2=decodeXmlText(m[2].replace(/<[^>]+>/g,'')); if(k2) out[k2]=v2; }",
  "  return out;",
  "}",
  "var keyObj = {}; var samples = []; var nGeo = 0; var totalPm = 0;",
  "var re = /<Placemark([^>]*)>([\\s\\S]*?)<\\/Placemark>/gi; var m;",
  "while ((m = re.exec(xml)) !== null) { totalPm++; }",
  "re = /<Placemark([^>]*)>([\\s\\S]*?)<\\/Placemark>/gi;",
  "while ((m = re.exec(xml)) !== null && nGeo < 20) {",
  "  var block = m[2];",
  "  var hasGeo = /<Point[^>]*>/i.test(block)||/<Polygon[^>]*>/i.test(block)||/<LineString[^>]*>/i.test(block);",
  "  if (!hasGeo) continue;",
  "  var nm = block.match(/<name[^>]*>([\\s\\S]*?)<\\/name>/i);",
  "  var pmName = nm ? nm[1].replace(/<[^>]+>/g,'').trim() : 'Placemark';",
  "  var dm = block.match(/<description[^>]*>([\\s\\S]*?)<\\/description>/i);",
  "  var descRaw = dm ? dm[1] : '';",
  "  var ext = parseExtData(block);",
  "  var tbl = parseHtmlAttrTable(descRaw);",
  "  var attrs = {}; var k;",
  "  for (k in ext) attrs[k] = ext[k];",
  "  for (k in tbl) attrs[k] = tbl[k];",
  "  attrs.name = pmName; attrs.OBJECTID = nGeo;",
  "  if (!attrs.description) attrs.description = descRaw.replace(/<[^>]+>/g,' ').replace(/\\s+/g,' ').trim();",
  "  Object.keys(attrs).forEach(function(k){ keyObj[k]=true; });",
  "  if (samples.length < 15) samples.push(attrs);",
  "  nGeo++;",
  "}",
  "if (nGeo === 0) { msg.payload = { error: 'No placemarks with geometry found in KML' }; return msg; }",
  "var keys = Object.keys(keyObj).sort();",
  "msg.payload = { ok: true, keys: keys, sample: samples[0]||{}, samples: samples, placemarksWithGeometry: nGeo, placemarkTags: totalPm };",
  "return msg;"
].join('\n');

// ════════════════════════════════════════════════════════════════
//  GeoJSON link feeds (ops #1366, infra-TAK #771)
//  One converter, used by BOTH the configurator Fetch route and the engine tab, so the field list
//  the operator sees is exactly what the engine will feed to Parse & build CoT.
//  Output shape = the ArcGIS-style feature the shared parse function already understands:
//    { attributes: {...}, geometry: {x,y} | {rings:[[x,y]...]} | {paths:[[x,y]...]} }
//  A GeoJSON feature that holds a point AND an area (the NSW RFS shape: Point + nested
//  GeometryCollection with a Polygon) becomes one record per kind. The records after the first
//  carry _uidSuffix so their CoT UIDs stay distinct and stable.
//  Written as a real function and embedded with toString(): no require(), no async, no network.
// ════════════════════════════════════════════════════════════════
function gjConvert(input) {
  var MAX_DEPTH = 8;
  var BAD_KEYS = { '__proto__': 1, 'constructor': 1, 'prototype': 1 };
  var doc = input;
  if (typeof Buffer !== 'undefined' && Buffer.isBuffer(doc)) doc = doc.toString('utf8');
  if (typeof doc === 'string') {
    var txt = doc.replace(/^﻿/, '').trim();
    if (!txt) return { error: 'Empty response: no GeoJSON found at this link' };
    if (txt.charAt(0) !== '{' && txt.charAt(0) !== '[') {
      return { error: 'Not GeoJSON: the link did not return JSON (is it a web page or an XML/KML file?)' };
    }
    try { doc = JSON.parse(txt); } catch (e) { return { error: 'Not valid JSON: ' + e.message }; }
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return { error: 'Not GeoJSON: expected a FeatureCollection, a Feature or a geometry object' };
  }
  var GEOM = { Point: 1, MultiPoint: 1, LineString: 1, MultiLineString: 1, Polygon: 1, MultiPolygon: 1, GeometryCollection: 1 };
  var feats;
  if (doc.type === 'FeatureCollection' && Array.isArray(doc.features)) feats = doc.features;
  else if (doc.type === 'Feature') feats = [doc];
  else if (GEOM[doc.type]) feats = [{ type: 'Feature', properties: {}, geometry: doc }];
  else return { error: 'Not GeoJSON: expected a FeatureCollection, a Feature or a geometry object (found "' + String(doc.type || 'no type') + '")' };

  var stats = { badCoords: 0 };

  // Property text comes from somebody else's server: every pattern here is bounded or linear, so a
  // hostile string (a million "<a", or a long run of " | ") cannot stall the Node-RED event loop.
  function trimBars(t) {
    var a = 0, b = t.length;
    while (a < b && (t.charAt(a) === '|' || t.charAt(a) === ' ')) a++;
    while (b > a && (t.charAt(b - 1) === '|' || t.charAt(b - 1) === ' ')) b--;
    return t.substring(a, b);
  }
  function cleanText(s) {
    s = String(s);
    if (!/<\/?[a-zA-Z][^>]{0,500}>|&(?:amp|lt|gt|quot|nbsp|#39);/.test(s)) return s;
    s = s.replace(/<\s{0,20}br\s{0,20}\/?\s{0,20}>/gi, ' | ').replace(/<\/?[a-zA-Z][^>]{0,500}>/g, ' ');
    s = s.replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
    return trimBars(s.replace(/\s+/g, ' ').trim());
  }
  // "KEY: value <br />KEY2: value2" description blobs (NSW RFS) -> one attribute per line.
  function expandPairs(raw, out) {
    if (!/<\s{0,20}br\s{0,20}\/?\s{0,20}>/i.test(raw)) return;
    var lines = raw.split(/<\s{0,20}br\s{0,20}\/?\s{0,20}>/i), pairs = [], i;
    for (i = 0; i < lines.length; i++) {
      var ln = cleanText(lines[i]);
      if (!ln) continue;
      var m = ln.match(/^([^:|]{1,40}?)\s*:\s*(.*)$/);
      if (!m) return;
      pairs.push([m[1].trim(), m[2].trim()]);
    }
    if (pairs.length < 2) return;
    for (i = 0; i < pairs.length; i++) {
      if (pairs[i][0] && !BAD_KEYS[pairs[i][0]] && !Object.prototype.hasOwnProperty.call(out, pairs[i][0])) out[pairs[i][0]] = pairs[i][1];
    }
  }
  function flatten(obj, prefix, out, depth) {
    Object.keys(obj).forEach(function (k) {
      if (BAD_KEYS[k]) return;
      var v = obj[k], key = prefix ? prefix + '.' + k : k;
      if (v === null || v === undefined) { out[key] = ''; }
      else if (typeof v === 'string') { out[key] = cleanText(v); }
      else if (typeof v === 'number' || typeof v === 'boolean') { out[key] = v; }
      else if (Array.isArray(v)) {
        out[key] = v.map(function (x) { return (x && typeof x === 'object') ? JSON.stringify(x) : String(x); }).join(', ');
      } else if (depth < 3) { flatten(v, key, out, depth + 1); }
      else { out[key] = JSON.stringify(v); }
    });
  }

  function pos(p) {
    if (!Array.isArray(p) || p.length < 2) return null;
    var lon = Number(p[0]), lat = Number(p[1]);
    if (typeof p[0] === 'boolean' || typeof p[1] === 'boolean' || !isFinite(lon) || !isFinite(lat) || p[0] === null || p[1] === null) { stats.badCoords++; return null; }
    if (lon < -180 || lon > 180 || lat < -90 || lat > 90) { stats.badCoords++; return null; }
    return [lon, lat];
  }
  function area2x(r) {
    var a = 0;
    for (var k = 0; k < r.length - 1; k++) a += r[k][0] * r[k + 1][1] - r[k + 1][0] * r[k][1];
    return a;
  }
  // Shared parse function: outer rings are clockwise (area2x <= 0). GeoJSON (RFC 7946) outer rings
  // run the other way, so normalise. Holes are left out: the shared parse function already keeps
  // only outer rings (the same for ArcGIS), so a hole could only turn into a stray extra shape.
  function ringOf(coords) {
    if (!Array.isArray(coords)) return null;
    var r = [];
    coords.forEach(function (p) { var q = pos(p); if (q) r.push(q); });
    if (r.length < 3) return null;
    var f = r[0], l = r[r.length - 1];
    if (f[0] !== l[0] || f[1] !== l[1]) r.push([f[0], f[1]]);
    if (r.length < 4) return null;
    if (area2x(r) > 0) r.reverse();
    return r;
  }
  function addPoly(c, acc) {
    if (!Array.isArray(c) || !c.length) return;
    var outer = ringOf(c[0]);
    if (outer) acc.rings.push(outer);
  }
  function addLine(c, acc) {
    if (!Array.isArray(c)) return;
    var p = [];
    c.forEach(function (x) { var q = pos(x); if (q) p.push(q); });
    if (p.length >= 2) acc.lines.push(p);
  }
  function collect(g, acc, depth) {
    if (!g || typeof g !== 'object' || depth > MAX_DEPTH) return;
    var c = g.coordinates;
    if (g.type === 'Point') { var q = pos(c); if (q) acc.points.push(q); }
    else if (g.type === 'MultiPoint' && Array.isArray(c)) c.forEach(function (x) { var q2 = pos(x); if (q2) acc.points.push(q2); });
    else if (g.type === 'LineString') addLine(c, acc);
    else if (g.type === 'MultiLineString' && Array.isArray(c)) c.forEach(function (x) { addLine(x, acc); });
    else if (g.type === 'Polygon') addPoly(c, acc);
    else if (g.type === 'MultiPolygon' && Array.isArray(c)) c.forEach(function (x) { addPoly(x, acc); });
    else if (g.type === 'GeometryCollection' && Array.isArray(g.geometries)) g.geometries.forEach(function (x) { collect(x, acc, depth + 1); });
  }

  var records = [], keyObj = {}, samples = [], nWithGeom = 0, nNoGeom = 0, nPt = 0, nArea = 0, nLine = 0;
  feats.forEach(function (f, idx) {
    if (!f || typeof f !== 'object' || f.type !== 'Feature') return;
    var attrs = {};
    var props = (f.properties && typeof f.properties === 'object' && !Array.isArray(f.properties)) ? f.properties : {};
    flatten(props, '', attrs, 0);
    Object.keys(props).forEach(function (k) { if (typeof props[k] === 'string') expandPairs(props[k], attrs); });
    if (f.id !== undefined && f.id !== null && !Object.prototype.hasOwnProperty.call(attrs, 'id')) attrs.id = f.id;
    if (!Object.prototype.hasOwnProperty.call(attrs, 'OBJECTID')) attrs.OBJECTID = idx;
    var acc = { points: [], lines: [], rings: [] };
    collect(f.geometry, acc, 0);
    var hasPt = acc.points.length > 0, hasArea = acc.rings.length > 0, hasLine = acc.lines.length > 0;
    if (!hasPt && !hasArea && !hasLine) { nNoGeom++; return; }
    nWithGeom++;
    Object.keys(attrs).forEach(function (k) { keyObj[k] = true; });
    if (samples.length < 15) samples.push(attrs);
    function copy() { var o = {}; Object.keys(attrs).forEach(function (k) { o[k] = attrs[k]; }); return o; }
    acc.points.forEach(function (p, k) {
      var rec = { attributes: copy(), geometry: { x: p[0], y: p[1] } };
      if (acc.points.length > 1) rec._uidSuffix = '-pt' + k;
      records.push(rec); nPt++;
    });
    if (hasArea) {
      var ra = { attributes: copy(), geometry: { rings: acc.rings } };
      if (hasPt) ra._uidSuffix = '-area';
      records.push(ra); nArea++;
    }
    if (hasLine) {
      var rl = { attributes: copy(), geometry: { paths: acc.lines } };
      if (hasPt || hasArea) rl._uidSuffix = '-line';
      records.push(rl); nLine++;
    }
  });
  return {
    ok: true, features: records, keys: Object.keys(keyObj).sort(), samples: samples,
    totalFeatures: feats.length, withGeometry: nWithGeom, noGeometry: nNoGeom,
    points: nPt, areas: nArea, lines: nLine, badCoords: stats.badCoords
  };
}
const GJ_CONVERT_SRC = gjConvert.toString();

/** Distinct values per attribute, for the configurator's source filter (3B) and class mapping (3C).
 *  Returns { key: [[value, featureCount, kinds]] } where kinds is a subset of "PAL" (point, area, line).
 *  Capped so a big file cannot make a huge answer: at most 200 values per key, and a value longer than
 *  120 characters is skipped (a description is not a class). Keys that go past the cap are listed in
 *  `truncated` so the page can say the list is partial. */
function gjDistinct(features) {
  var out = Object.create(null), trunc = Object.create(null);
  var MAXV = 200, MAXLEN = 120;
  (features || []).forEach(function (f) {
    var g = f.geometry || {};
    var kind = (g.rings && g.rings.length) ? 'A' : ((g.paths && g.paths.length) ? 'L' : 'P');
    var a = f.attributes || {};
    Object.keys(a).forEach(function (k) {
      var v = a[k];
      if (v === null || v === undefined || typeof v === 'object') return;
      var s = String(v).trim();
      if (!s || s.length > MAXLEN) return;
      if (!out[k]) out[k] = Object.create(null);
      var e = out[k][s];
      if (!e) {
        if (Object.keys(out[k]).length >= MAXV) { trunc[k] = true; return; }
        e = out[k][s] = { n: 0, k: '' };
      }
      e.n++;
      if (e.k.indexOf(kind) < 0) e.k += kind;
    });
  });
  var res = Object.create(null);
  Object.keys(out).forEach(function (k) {
    res[k] = Object.keys(out[k]).map(function (s) { return [s, out[k][s].n, out[k][s].k]; });
  });
  return { values: res, truncated: Object.keys(trunc) };
}
const GJ_DISTINCT_SRC = gjDistinct.toString();

/** Source filter for a GeoJSON feed (ops #1738, infra-TAK #917). ArcGIS filters inside its query
 *  (WHERE field IN (...)); a GeoJSON link has no query, so the same filter is applied here, after the
 *  file is read. No field or no values = no filter, which is what every feed saved before this
 *  had (filter {field:null, values:null}). A feature without the field is dropped by a filter. */
function gjFilter(features, filter) {
  if (!filter || !filter.field || !Array.isArray(filter.values) || !filter.values.length) return features;
  var want = Object.create(null);
  filter.values.forEach(function (v) { want[String(v).trim()] = true; });
  return features.filter(function (f) {
    var v = f && f.attributes ? f.attributes[filter.field] : null;
    if (v === null || v === undefined || typeof v === 'object') return false;
    return want[String(v).trim()] === true;
  });
}
const GJ_FILTER_SRC = gjFilter.toString();

/** Configurator POST /arcgis-tak/geojson/fetch — runs after the http request node has fetched the text. */
const FN_GEOJSON_PARSE_FIELDS = [
  "var sc = msg.statusCode || 200;",
  "if (sc >= 400) { msg.payload = { error: 'HTTP ' + sc }; return msg; }",
  GJ_CONVERT_SRC,
  GJ_DISTINCT_SRC,
  "var r = gjConvert(msg.payload);",
  "if (r.error) { msg.payload = { error: r.error }; return msg; }",
  "if (!r.features.length) {",
  "  msg.payload = { error: 'No features with usable geometry found in this GeoJSON (' + r.totalFeatures + ' feature(s), ' + r.noGeometry + ' without geometry' + (r.badCoords ? ', ' + r.badCoords + ' coordinate(s) outside longitude/latitude range' : '') + ')' };",
  "  return msg;",
  "}",
  "var d = gjDistinct(r.features);",
  "msg.payload = { ok: true, keys: r.keys, sample: r.samples[0] || {}, samples: r.samples, featureCount: r.totalFeatures,",
  "  featuresWithGeometry: r.withGeometry, points: r.points, areas: r.areas, lines: r.lines, badCoords: r.badCoords,",
  "  distinct: d.values, distinctTruncated: d.truncated };",
  "return msg;"
].join('\n');

// ════════════════════════════════════════════════════════════════
//  Configurator tab — shared UI + persistence (global context)
// ════════════════════════════════════════════════════════════════

// Tablet Command: default ATAK OSM iconset icons + CoT helpers (used by CFG tab + TC engine template)
// OSM iconset uid: 6d781afb-89a6-4c07-b2b9-a89748b6a38f  (Service group)
const TC_ICON_FIRE = '6d781afb-89a6-4c07-b2b9-a89748b6a38f/Service/firebrigade.png';
const TC_ICON_AMB  = '6d781afb-89a6-4c07-b2b9-a89748b6a38f/Service/emergency.png';

const TC_COT_TYPE_FN = [
  "function tcCotType(r) {",
  "  r = (r||'').toUpperCase().replace(/\\s+/g,'');",
  "  if (/^E\\d|^ENG/.test(r))                       return 'a-f-G-E-V-C'; // Engine",
  "  if (/^(T|TRK|LAD|TK)\\d/.test(r))               return 'a-f-G-E-V-C'; // Truck/Ladder",
  "  if (/^(M|MED|AMB|ALS|BLS)\\d/.test(r))          return 'a-f-G-E-V-M'; // Medical",
  "  if (/^(BC|BAT|CHIEF|AC|DC|DIV|CMD)/.test(r))    return 'a-f-G-E-V-C'; // Chief/Command",
  "  if (/^(H|HELO|AIR|HT|CHP)\\d/.test(r))          return 'a-f-A-C-H';   // Helicopter",
  "  if (/^(WT|WAT|WATER)\\d/.test(r))               return 'a-f-G-E-V-C'; // Water Tender",
  "  if (/^(RES|RESCUE|SQ|SQUAD)\\d/.test(r))        return 'a-f-G-E-V-C'; // Rescue/Squad",
  "  if (/^(HAZ|HM)\\d/.test(r))                     return 'a-f-G-E-V-C'; // Hazmat",
  "  return 'a-f-G-E-V-C'; // default: friendly ground vehicle",
  "}",
  "function tcDefaultIconset(ct) {",
  "  if (ct === 'a-f-G-E-V-M') return '" + TC_ICON_AMB + "';",
  "  if (ct === 'a-f-A-C-H') return '';",
  "  return '" + TC_ICON_FIRE + "';",
  "}"
].join('\n');

const FN_TC_FEED_SNAPSHOT = [
  TC_COT_TYPE_FN,
  '',
  'var body = msg.payload || {};',
  "var agencyUrl = (body.agencyUrl || '').trim();",
  'if (!agencyUrl) { msg.payload = { ok:false, error:"agencyUrl required" }; return msg; }',
  'var parsed;',
  'try { parsed = new URL(agencyUrl); } catch (e) { msg.payload = { ok:false, error:"invalid URL" }; return msg; }',
  "if (parsed.protocol !== 'https:') { msg.payload = { ok:false, error:'https only' }; return msg; }",
  "if (!/tabletcommand\\.com$/i.test(parsed.hostname)) { msg.payload = { ok:false, error:'hostname must end with tabletcommand.com' }; return msg; }",
  "var base = agencyUrl.replace(/\\/+$/, '');",
  "var qurl = base + '/0/query?where=1%3D1&outFields=*&returnGeometry=false&f=json';",
  "var https = global.get('nodeHttps');",
  'if (!https) { msg.payload = { ok:false, error:"nodeHttps missing in Node-RED functionGlobalContext" }; return msg; }',
  "https.get(qurl, { headers: { 'User-Agent': 'infra-TAK/tc-feed-snapshot' } }, function (res) {",
  "  var chunks = [];",
  "  res.on('data', function (d) { chunks.push(d); });",
  "  res.on('end', function () {",
  '    try {',
  "      var txt = Buffer.concat(chunks).toString('utf8');",
  '      var data = JSON.parse(txt);',
  "      if (res.statusCode !== 200) { msg.payload = { ok:false, error:'HTTP '+res.statusCode, body: txt.slice(0,500) }; return node.send(msg); }",
  '      var feats = data.features || [];',
  '      function escCell(s) {',
  "        s = String(s == null ? '' : s);",
  "        if (/[\",\\n\\r]/.test(s)) return '\"' + s.replace(/\"/g,'\"\"') + '\"';",
  '        return s;',
  '      }',
  "      var lines = ['radioName,callsign,cotType,iconsetpath'];",
  '      var seen = {};',
  '      feats.forEach(function (f) {',
  "        var a = f.attributes || {};",
  "        var radio = (a.radioName || '').trim();",
  '        if (!radio || seen[radio]) return;',
  '        seen[radio] = true;',
  "        var ct = tcCotType(radio);",
  "        var ic = tcDefaultIconset(ct);",
  "        lines.push([escCell(radio), escCell(radio), escCell(ct), escCell(ic)].join(','));",
  '      });',
  "      msg.payload = { ok:true, count: Object.keys(seen).length, csv: lines.join('\\n') };",
  '    } catch (e) {',
  "      msg.payload = { ok:false, error: e.message };",
  '    }',
  '    node.send(msg);',
  '  });',
  "}).on('error', function (e) {",
  "  msg.payload = { ok:false, error: e.message };",
  '  node.send(msg);',
  '});',
  'return null;'
].join('\n');

const configFlows = [
  {
    id: CFG_TAB, type: 'tab',
    label: 'ArcGIS Configurator',
    disabled: false,
    info: 'Shared UI, proxy APIs, config & TAK settings persistence. Configs stored in global context so per-feed engine tabs can read them.'
  },

  // ── Migration: flow → global context (one-time at startup) ──
  {
    id: 'migrate_inject', type: 'inject', z: CFG_TAB,
    name: 'Startup migration',
    props: [{ p: 'payload' }],
    repeat: '', crontab: '',
    once: true, onceDelay: '2',
    topic: '', payload: '', payloadType: 'date',
    x: 180, y: 40, wires: [['migrate_fn']]
  },
  {
    id: 'migrate_fn', type: 'function', z: CFG_TAB,
    name: 'Migrate flow->global',
    func: [
      "var cfgs = flow.get('arcgis_configs');",
      "var tak  = flow.get('tak_settings');",
      "if (cfgs && cfgs.length > 0 && !(global.get('arcgis_configs') || []).length) {",
      "  global.set('arcgis_configs', cfgs);",
      "  node.warn('Migrated ' + cfgs.length + ' configs to global context');",
      "}",
      "if (tak && Object.keys(tak).length > 0 && !Object.keys(global.get('tak_settings') || {}).length) {",
      "  global.set('tak_settings', tak);",
      "  node.warn('Migrated TAK settings to global context');",
      "}",
      "return null;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 400, y: 40, wires: [[]]
  },

  // ── Startup context cleanup: AUTO-HEAL corrupted values ──
  // Independent inject (does NOT chain off migrate_fn — that returns null).
  // Runs at 5s so it fires AFTER migrate_fn (2s) but BEFORE engine tabs poll (30s).
  {
    id: 'ctx_cleanup_inject', type: 'inject', z: CFG_TAB,
    name: 'Startup context normalize',
    props: [{ p: 'payload' }],
    repeat: '', crontab: '',
    once: true, onceDelay: '5',
    topic: '', payload: '', payloadType: 'date',
    x: 200, y: 80, wires: [['ctx_cleanup_fn']]
  },
  // Engines (per-feed dynamic tabs) call `global.get('arcgis_configs') || []` and iterate.
  // If the on-disk value is a JSON-string `"[...]"` or a wrapped envelope `{msg, format}`,
  // engines silently fail (string.length iterates characters, envelope has no .length).
  // This function runs ONCE at startup, normalizes every known config key into its
  // expected type, and re-saves it via global.set() so disk converges to the right shape.
  //
  // CRITICAL: This function NEVER silently wipes data. If a value can't be parsed into
  // the expected type, the original is saved to `<key>_quarantine_<ts>` BEFORE replacing
  // with an empty default. User can always inspect the quarantine value and recover.
  {
    id: 'ctx_cleanup_fn', type: 'function', z: CFG_TAB,
    name: 'Normalize corrupted context values',
    func: [
      "function _norm(v) {",
      "  // Wrapped envelope from older buggy migrations: {msg: '<json>', format: '...'}",
      "  if (v && typeof v === 'object' && !Array.isArray(v) && 'msg' in v) {",
      "    var inner = v.msg;",
      "    if (typeof inner === 'string') {",
      "      try { return JSON.parse(inner); } catch(e) { return inner; }",
      "    }",
      "    return inner;",
      "  }",
      "  // Stringified JSON stored as a literal string (THIS is the arcgis_configs bug)",
      "  if (typeof v === 'string') {",
      "    try { return JSON.parse(v); } catch(e) { return v; }",
      "  }",
      "  return v;",
      "}",
      "function _isNonEmpty(v) {",
      "  if (v === null || v === undefined) return false;",
      "  if (typeof v === 'string') return v.length > 0;",
      "  if (Array.isArray(v)) return v.length > 0;",
      "  if (typeof v === 'object') return Object.keys(v).length > 0;",
      "  return true;",
      "}",
      "var EXPECTED = {",
      "  arcgis_configs: 'array',",
      "  tc_configs:     'array',",
      "  pp_configs:     'array',",
      "  skydio_configs: 'array',",
      "  tak_settings:   'object',",
      "  ipaws_config:   'object'",
      "};",
      "var fixed = [], initialized = [], quarantined = [];",
      "var ts = new Date().toISOString().replace(/[:.]/g, '_');",
      "Object.keys(EXPECTED).forEach(function(k) {",
      "  var orig = global.get(k);",
      "  if (orig === undefined || orig === null) {",
      "    global.set(k, EXPECTED[k] === 'array' ? [] : {});",
      "    initialized.push(k);",
      "    return;",
      "  }",
      "  var n = _norm(orig);",
      "  var typeOk = EXPECTED[k] === 'array' ? Array.isArray(n)",
      "             : (typeof n === 'object' && !Array.isArray(n) && n !== null);",
      "  if (typeOk) {",
      "    if (n !== orig) {",
      "      global.set(k, n);",
      "      fixed.push(k + (Array.isArray(n) ? '(' + n.length + ')' : '(obj)'));",
      "    }",
      "    return;",
      "  }",
      "  // Type can't be coerced. NEVER silently wipe — quarantine the original first.",
      "  if (_isNonEmpty(orig)) {",
      "    var qkey = k + '_quarantine_' + ts;",
      "    global.set(qkey, orig);",
      "    quarantined.push(qkey);",
      "  }",
      "  global.set(k, EXPECTED[k] === 'array' ? [] : {});",
      "});",
      "if (fixed.length)       node.warn('Context auto-heal: normalized ' + fixed.join(', '));",
      "if (initialized.length) node.warn('Context auto-heal: initialized empty ' + initialized.join(', '));",
      "if (quarantined.length) node.warn('Context auto-heal: QUARANTINED unparseable values to ' + quarantined.join(', ') + ' — inspect via /context/global');",
      "if (!fixed.length && !initialized.length && !quarantined.length) node.warn('Context auto-heal: all keys clean');",
      "return null;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 640, y: 40, wires: [[]]
  },

  // ── Configurator UI ──
  {
    id: 'c_ui', type: 'comment', z: CFG_TAB,
    name: '── Configurator UI (/configurator) ──',
    info: '', x: 240, y: 80, wires: []
  },
  {
    id: 'hi_ui', type: 'http in', z: CFG_TAB,
    name: 'GET /configurator',
    url: '/configurator', method: 'get',
    upload: false, swaggerDoc: '',
    x: 170, y: 120, wires: [['t_ui']]
  },
  {
    id: 't_ui', type: 'template', z: CFG_TAB,
    name: 'Configurator HTML',
    field: 'payload', fieldType: 'msg',
    format: 'html', syntax: 'plain',
    template: html,
    output: 'str',
    x: 390, y: 120, wires: [['ho_ui']]
  },
  {
    id: 'ho_ui', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '200',
    headers: { 'content-type': 'text/html', 'cache-control': 'no-cache, no-store, must-revalidate' },
    x: 590, y: 120, wires: []
  },

  // ── ArcGIS Proxy APIs ──
  {
    id: 'c_api', type: 'comment', z: CFG_TAB,
    name: '── ArcGIS Proxy APIs ──',
    info: '', x: 240, y: 200, wires: []
  },
  {
    id: 'hi_svc', type: 'http in', z: CFG_TAB,
    name: 'POST /arcgis-tak/arcgis/service',
    url: '/arcgis-tak/arcgis/service', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 240, wires: [['fn_svc']]
  },
  {
    id: 'fn_svc', type: 'function', z: CFG_TAB,
    name: 'Build service URL',
    func: "const base = msg.payload.url.replace(/\\/+$/, '');\nmsg.url = base + '?f=json';\nreturn msg;",
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 240, wires: [['hr_svc']]
  },
  {
    id: 'hr_svc', type: 'http request', z: CFG_TAB,
    name: 'GET service info',
    method: 'GET', ret: 'obj', paytoqs: 'ignore',
    url: '', tls: '', persist: false, proxy: '',
    insecureHTTPParser: false, authType: '',
    senderr: false, timeout: 30000, headers: [],
    x: 620, y: 240, wires: [['fn_svc_parse']]
  },
  {
    id: 'fn_svc_parse', type: 'function', z: CFG_TAB,
    name: 'Parse service',
    func: [
      "if (msg.payload.error) {",
      "  msg.payload = { error: msg.payload.error.message || 'ArcGIS error' };",
      "} else {",
      "  msg.payload = {",
      "    layers: (msg.payload.layers || []).map(function(l) {",
      "      return { id: l.id, name: l.name, geometryType: l.geometryType || null };",
      "    })",
      "  };",
      "}",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 810, y: 240, wires: [['ho_svc']]
  },
  {
    id: 'ho_svc', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 1000, y: 240, wires: []
  },

  {
    id: 'hi_lyr', type: 'http in', z: CFG_TAB,
    name: 'POST /arcgis-tak/arcgis/layer',
    url: '/arcgis-tak/arcgis/layer', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 340, wires: [['fn_lyr']]
  },
  {
    id: 'fn_lyr', type: 'function', z: CFG_TAB,
    name: 'Build layer URL',
    func: "const base = msg.payload.url.replace(/\\/+$/, '');\nmsg.url = base + '/' + msg.payload.layerId + '?f=json';\nreturn msg;",
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 340, wires: [['hr_lyr']]
  },
  {
    id: 'hr_lyr', type: 'http request', z: CFG_TAB,
    name: 'GET layer info',
    method: 'GET', ret: 'obj', paytoqs: 'ignore',
    url: '', tls: '', persist: false, proxy: '',
    insecureHTTPParser: false, authType: '',
    senderr: false, timeout: 30000, headers: [],
    x: 620, y: 340, wires: [['fn_lyr_parse']]
  },
  {
    id: 'fn_lyr_parse', type: 'function', z: CFG_TAB,
    name: 'Parse layer',
    func: [
      "if (msg.payload.error) {",
      "  msg.payload = { error: msg.payload.error.message || 'ArcGIS error' };",
      "} else {",
      "  var _doms = {};",
      "  (msg.payload.fields || []).forEach(function(f) {",
      "    if (f.domain && f.domain.type === 'codedValue' && f.domain.codedValues) {",
      "      var _m = {};",
      "      f.domain.codedValues.forEach(function(cv) { _m[cv.code] = cv.name; });",
      "      _doms[f.name] = _m;",
      "    }",
      "  });",
      "  msg.payload = {",
      "    name: msg.payload.name,",
      "    geometryType: msg.payload.geometryType,",
      "    fields: (msg.payload.fields || []).map(function(f) {",
      "      return { name: f.name, type: f.type, alias: f.alias || f.name };",
      "    }),",
      "    domains: _doms",
      "  };",
      "}",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 810, y: 340, wires: [['ho_lyr']]
  },
  {
    id: 'ho_lyr', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 1000, y: 340, wires: []
  },

  {
    id: 'hi_smp', type: 'http in', z: CFG_TAB,
    name: 'POST /arcgis-tak/arcgis/sample',
    url: '/arcgis-tak/arcgis/sample', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 440, wires: [['fn_smp']]
  },
  {
    id: 'fn_smp', type: 'function', z: CFG_TAB,
    name: 'Build sample query URL',
    func: [
      "const base = msg.payload.url.replace(/\\/+$/, '');",
      "const lid  = msg.payload.layerId;",
      "// returnGeometry=false: the sample exists to show FIELD VALUES; the geometry of 50",
      "// rows is pulled and discarded. Same family as the fn_dist bug above.",
      "msg.url = base + '/' + lid + '/query?where=1%3D1&outFields=*&resultRecordCount=50&returnGeometry=false&f=json';",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 440, wires: [['hr_smp']]
  },
  {
    id: 'hr_smp', type: 'http request', z: CFG_TAB,
    name: 'GET sample features',
    method: 'GET', ret: 'obj', paytoqs: 'ignore',
    url: '', tls: '', persist: false, proxy: '',
    insecureHTTPParser: false, authType: '',
    senderr: false, timeout: 30000, headers: [],
    x: 620, y: 440, wires: [['fn_smp_parse']]
  },
  {
    id: 'fn_smp_parse', type: 'function', z: CFG_TAB,
    name: 'Parse sample',
    func: [
      "if (msg.payload.error) {",
      "  msg.payload = { error: msg.payload.error.message || 'ArcGIS error' };",
      "} else {",
      "  msg.payload = { features: (msg.payload.features || []).slice(0, 50) };",
      "}",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 810, y: 440, wires: [['ho_smp']]
  },
  {
    id: 'ho_smp', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 1000, y: 440, wires: []
  },

  // ── v10.1.69 W3: feature count, so a feed's blast radius is known BEFORE it is saved ──
  // There is no cap anywhere on the poll: whatever the layer returns is turned into CoT and
  // pushed. Pointing this at a large layer with no filter floods every consumer of the feed.
  // returnCountOnly is one cheap server-side call — no geometry, no attributes.
  {
    id: 'hi_cnt', type: 'http in', z: CFG_TAB,
    name: 'POST /arcgis-tak/arcgis/count',
    url: '/arcgis-tak/arcgis/count', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 490, wires: [['fn_cnt']]
  },
  {
    id: 'fn_cnt', type: 'function', z: CFG_TAB,
    name: 'Build count query URL',
    func: [
      "const base = String(msg.payload.url || '').replace(/\\/+$/, '');",
      "const lid  = msg.payload.layerId;",
      "// Honor the operator's WHERE clause so the number shown is the number that will actually",
      "// be streamed, not the size of the whole layer.",
      "const where = String(msg.payload.filter || '').trim() || '1=1';",
      "msg._where = where;",
      "msg.url = base + '/' + lid + '/query?where=' + encodeURIComponent(where)",
      "  + '&returnCountOnly=true&returnGeometry=false&f=json';",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 490, wires: [['hr_cnt']]
  },
  {
    id: 'hr_cnt', type: 'http request', z: CFG_TAB,
    name: 'GET feature count',
    method: 'GET', ret: 'obj', paytoqs: 'ignore',
    url: '', tls: '', persist: false, proxy: '',
    insecureHTTPParser: false, authType: '',
    senderr: false, timeout: 30000, headers: [],
    x: 620, y: 490, wires: [['fn_cnt_parse']]
  },
  {
    id: 'fn_cnt_parse', type: 'function', z: CFG_TAB,
    name: 'Parse count',
    func: [
      "var p = msg.payload || {};",
      "if (p.error) { msg.payload = { error: p.error.message || 'ArcGIS error' }; }",
      "else if (typeof p.count === 'number') { msg.payload = { count: p.count, where: msg._where }; }",
      "// Some services refuse returnCountOnly; say so rather than reporting 0 features.",
      "else { msg.payload = { error: 'count unavailable for this layer' }; }",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 810, y: 490, wires: [['ho_cnt']]
  },
  {
    id: 'ho_cnt', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 1000, y: 490, wires: []
  },

  {
    id: 'hi_dist', type: 'http in', z: CFG_TAB,
    name: 'POST /arcgis-tak/arcgis/distinct',
    url: '/arcgis-tak/arcgis/distinct', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 540, wires: [['fn_dist']]
  },
  {
    id: 'fn_dist', type: 'function', z: CFG_TAB,
    name: 'Build distinct query URL',
    func: [
      "const base  = msg.payload.url.replace(/\\/+$/, '');",
      "const lid   = msg.payload.layerId;",
      "const field = encodeURIComponent(msg.payload.field);",
      "msg.url = base + '/' + lid + '/query'",
      "  + '?where=1%3D1'",
      "  + '&outFields=' + field",
      "  + '&returnDistinctValues=true'",
      "  + '&orderByFields=' + field",
      "  + '&resultRecordCount=500'",
      "  // v10.1.56: WITHOUT this, a distinct-values query returns the full GEOMETRY of every",
      "  // distinct row. Measured on UASWFC_IR_Viewer layer 2 (mop-up buffer, one line of",
      "  // 176,236 verts): 71,850,398 bytes in 39.7s, versus 557 bytes in 0.24s with it —",
      "  // 288,000x smaller. The endpoint did not merely run slowly, it HUNG: the http request",
      "  // node has no timeout and senderr:false, so nothing ever responded and the browser's",
      "  // fetch died first. Silent on small layers, fatal on real ones, and it affected every",
      "  // ArcGIS feed's 'Load Values' button, not just this one. Geometry is never read here.",
      "  + '&returnGeometry=false'",
      "  + '&f=json';",
      "msg._field = msg.payload.field;",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 540, wires: [['hr_dist']]
  },
  {
    id: 'hr_dist', type: 'http request', z: CFG_TAB,
    name: 'GET distinct values',
    method: 'GET', ret: 'obj', paytoqs: 'ignore',
    url: '', tls: '', persist: false, proxy: '',
    insecureHTTPParser: false, authType: '',
    senderr: false, timeout: 30000, headers: [],
    x: 620, y: 540, wires: [['fn_dist_parse']]
  },
  {
    id: 'fn_dist_parse', type: 'function', z: CFG_TAB,
    name: 'Parse distinct',
    func: [
      "if (msg.payload.error) {",
      "  msg.payload = { error: msg.payload.error.message || 'ArcGIS error' };",
      "} else {",
      "  var field = msg._field;",
      "  var vals = (msg.payload.features || []).map(function(f) {",
      "    return f.attributes[field];",
      "  });",
      "  msg.payload = { values: vals };",
      "}",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 810, y: 540, wires: [['ho_dist']]
  },
  {
    id: 'ho_dist', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 1000, y: 540, wires: []
  },

  // ── KML field discovery (Fetch button) ─────────────────────────
  // Uses the same HTTP request node pattern as the ArcGIS proxy so
  // async require() issues in function nodes cannot cause spinning.
  // Flow: POST → prep URL → GET KML → check NetworkLink →
  //       [no NL] parse → respond
  //       [has NL] GET inner → parse → respond
  {
    id: 'hi_kml_fetch', type: 'http in', z: CFG_TAB,
    name: 'POST /arcgis-tak/kml/fetch',
    url: '/arcgis-tak/kml/fetch', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 580, wires: [['fn_kml_prep']]
  },
  {
    id: 'fn_kml_prep', type: 'function', z: CFG_TAB,
    name: 'Set KML URL',
    func: [
      "var u = String((msg.payload && msg.payload.url) || '').trim();",
      "if (!u) { msg.payload = { error: 'Missing url' }; return [null, msg]; }",
      "msg._kmlStartUrl = u;",
      "msg.url = u;",
      "msg.method = 'GET';",
      "msg.headers = { Accept: 'application/vnd.google-earth.kml+xml, application/xml, text/xml, */*' };",
      "return [msg, null];"
    ].join('\n'),
    outputs: 2, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 400, y: 580, wires: [['hr_kml_main'], ['ho_kml_fetch']]
  },
  {
    id: 'hr_kml_main', type: 'http request', z: CFG_TAB,
    name: 'GET KML (outer)',
    method: 'use', ret: 'txt', paytoqs: 'ignore',
    url: '', tls: '', persist: false, proxy: '',
    insecureHTTPParser: false, authType: '',
    senderr: false, headers: [],
    x: 600, y: 560, wires: [['fn_kml_check_nl']]
  },
  {
    id: 'fn_kml_check_nl', type: 'function', z: CFG_TAB,
    name: 'Check NetworkLink',
    func: [
      "var sc = msg.statusCode || 200;",
      "if (sc >= 400) { msg.payload = { error: 'HTTP ' + sc }; return [null, msg]; }",
      "var xml = msg.payload || '';",
      "var nlm = xml.match(/<NetworkLink[^>]*>[\\s\\S]*?<\\/NetworkLink>/i);",
      "if (nlm) {",
      "  var hm = nlm[0].match(/<href[^>]*>([\\s\\S]*?)<\\/href>/i);",
      "  var href = hm ? hm[1].replace(/<[^>]+>/g,'').trim() : '';",
      "  if (href) {",
      "    var base = msg._kmlStartUrl || '';",
      "    if (/^https?:\\/\\//i.test(href)) { msg.url = href; }",
      "    else if (href.indexOf('//') === 0) { msg.url = (base.match(/^https?:/i) || ['http:'])[0] + href; }",
      "    else { try { msg.url = new URL(href, base).href; } catch(e) { msg.url = href; } }",
      "    msg.method = 'GET';",
      "    msg.headers = { Accept: 'application/vnd.google-earth.kml+xml, application/xml, text/xml, */*' };",
      "    msg.payload = null;",
      "    return [msg, null, null];",
      "  }",
      "}",
      "return [null, msg, null];"
    ].join('\n'),
    outputs: 3, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 800, y: 560, wires: [['hr_kml_inner'], ['fn_kml_parse'], ['ho_kml_fetch']]
  },
  {
    id: 'hr_kml_inner', type: 'http request', z: CFG_TAB,
    name: 'GET KML (inner NetworkLink)',
    method: 'use', ret: 'txt', paytoqs: 'ignore',
    url: '', tls: '', persist: false, proxy: '',
    insecureHTTPParser: false, authType: '',
    senderr: false, headers: [],
    x: 1020, y: 540, wires: [['fn_kml_parse']]
  },
  {
    id: 'fn_kml_parse', type: 'function', z: CFG_TAB,
    name: 'Parse KML → attribute keys',
    func: FN_KML_PARSE_FIELDS,
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 1020, y: 600, wires: [['ho_kml_fetch']]
  },
  {
    id: 'ho_kml_fetch', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 1220, y: 580, wires: []
  },

  // ── GeoJSON field discovery (Fetch button) — ops #1366 ─────────────
  // Flow: POST → check URL → GET (text) → parse GeoJSON → respond.
  // The http request node (not a function with require()) does the fetch, same as the KML route.
  {
    id: 'hi_geojson_fetch', type: 'http in', z: CFG_TAB,
    name: 'POST /arcgis-tak/geojson/fetch',
    url: '/arcgis-tak/geojson/fetch', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 1220, wires: [['fn_geojson_prep']]
  },
  {
    id: 'fn_geojson_prep', type: 'function', z: CFG_TAB,
    name: 'Set GeoJSON URL',
    func: [
      "var u = String((msg.payload && msg.payload.url) || '').trim();",
      "if (!u) { msg.payload = { error: 'Missing url' }; return [null, msg]; }",
      "if (!/^https?:\\/\\/[^\\s]+$/i.test(u)) { msg.payload = { error: 'The link must start with http:// or https://' }; return [null, msg]; }",
      "msg.url = u;",
      "msg.method = 'GET';",
      "msg.headers = { Accept: 'application/geo+json, application/json, */*' };",
      "return [msg, null];"
    ].join('\n'),
    outputs: 2, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 400, y: 1220, wires: [['hr_geojson_main'], ['ho_geojson_fetch']]
  },
  {
    id: 'hr_geojson_main', type: 'http request', z: CFG_TAB,
    name: 'GET GeoJSON',
    method: 'use', ret: 'txt', paytoqs: 'ignore',
    url: '', tls: '', persist: false, proxy: '',
    insecureHTTPParser: false, authType: '',
    senderr: false, headers: [],
    x: 600, y: 1220, wires: [['fn_geojson_parse']]
  },
  {
    id: 'fn_geojson_parse', type: 'function', z: CFG_TAB,
    name: 'Parse GeoJSON → attribute keys',
    func: FN_GEOJSON_PARSE_FIELDS,
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 820, y: 1220, wires: [['ho_geojson_fetch']]
  },
  {
    id: 'ho_geojson_fetch', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 1040, y: 1220, wires: []
  },

  // ── Config persistence (global context) ──
  {
    id: 'c_save', type: 'comment', z: CFG_TAB,
    name: '── Config Save ──',
    info: '', x: 240, y: 620, wires: []
  },
  {
    id: 'hi_save', type: 'http in', z: CFG_TAB,
    name: 'POST /arcgis-tak/config/save',
    url: '/arcgis-tak/config/save', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 660, wires: [['fn_save']]
  },
  {
    id: 'fn_save', type: 'function', z: CFG_TAB,
    name: 'Save to global context',
    func: [
      ARRAY_GUARD,
      "var config  = msg.payload;",
      "var configs = _coerceArr(global.get('arcgis_configs'));",
      "var idx = configs.findIndex(function(c) {",
      "  if (config.sourceType === 'faa_tfr') return c.configName === config.configName && c.sourceType === 'faa_tfr';",
      "  if (config.sourceType === 'kml') return c.configName === config.configName && c.sourceType === 'kml';",
      "  if (config.sourceType === 'geojson') return c.configName === config.configName && c.sourceType === 'geojson';",
      "  return c.source && config.source && c.source.serviceUrl === config.source.serviceUrl",
      "      && c.source.layerId === config.source.layerId;",
      "});",
      "if (idx >= 0) { configs[idx] = config; }",
      "else           { configs.push(config); }",
      "global.set('arcgis_configs', configs);",
      CFG_BACKUP_SNIPPET + "\n",
      "var certUser = (config.streamCertUser || '').trim();",
      "if (certUser) {",
      "  try {",
      "  var fs = global.get('fs') || require('fs');",
      "    var pem = '/certs/' + certUser + '.pem';",
      "    var key = '/certs/' + certUser + '.key';",
      "    if (fs.existsSync(pem)) fs.chmodSync(pem, 0o644);",
      "    if (fs.existsSync(key)) fs.chmodSync(key, 0o644);",
      "    node.warn('Cert permissions fixed for ' + certUser);",
      "  } catch(e) { node.warn('chmod failed: ' + e.message); }",
      "}",
      "msg.payload = { ok: true, configCount: configs.length };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 660, wires: [['ho_save']]
  },
  {
    id: 'ho_save', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 640, y: 660, wires: []
  },
  {
    id: 'hi_saveall', type: 'http in', z: CFG_TAB,
    name: 'POST /arcgis-tak/config/save-all',
    url: '/arcgis-tak/config/save-all', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 700, wires: [['fn_saveall']]
  },
  {
    id: 'fn_saveall', type: 'function', z: CFG_TAB,
    name: 'Replace all configs',
    func: [
      "global.set('arcgis_configs', msg.payload.configs || []);",
      CFG_BACKUP_SNIPPET + "\n",
      "msg.payload = { ok: true };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 700, wires: [['ho_saveall']]
  },
  {
    id: 'ho_saveall', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 640, y: 700, wires: []
  },
  {
    id: 'hi_load', type: 'http in', z: CFG_TAB,
    name: 'GET /arcgis-tak/config/load',
    url: '/arcgis-tak/config/load', method: 'get',
    upload: false, swaggerDoc: '',
    x: 200, y: 740, wires: [['fn_load']]
  },
  {
    id: 'fn_load', type: 'function', z: CFG_TAB,
    name: 'Load from global context',
    func: [
      "var _raw = global.get('arcgis_configs');",
      "if (_raw && typeof _raw === 'object' && !Array.isArray(_raw) && 'msg' in _raw) { try { _raw = JSON.parse(_raw.msg); } catch(e) { _raw = []; } }",
      "if (typeof _raw === 'string') { try { _raw = JSON.parse(_raw); } catch(e) { _raw = []; } }",
      "var configs = (Array.isArray(_raw) ? _raw : null) || [];",
      "msg.payload = { configs: configs };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 740, wires: [['ho_load']]
  },
  {
    id: 'ho_load', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 640, y: 740, wires: []
  },

  // ── TAK Settings persistence (global context) ──
  {
    id: 'c_tak', type: 'comment', z: CFG_TAB,
    name: '── TAK Settings ──',
    info: '', x: 240, y: 820, wires: []
  },
  {
    id: 'hi_tak_save', type: 'http in', z: CFG_TAB,
    name: 'POST /arcgis-tak/tak-settings/save',
    url: '/arcgis-tak/tak-settings/save', method: 'post',
    upload: false, swaggerDoc: '',
    x: 220, y: 860, wires: [['fn_tak_save']]
  },
  {
    id: 'fn_tak_save', type: 'function', z: CFG_TAB,
    name: 'Save TAK settings',
    func: [
      "global.set('tak_settings', msg.payload);",
      CFG_BACKUP_SNIPPET + "\n",
      "msg.payload = { ok: true };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 450, y: 860, wires: [['ho_tak_save']]
  },
  {
    id: 'ho_tak_save', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 640, y: 860, wires: []
  },
  {
    id: 'hi_tak_load', type: 'http in', z: CFG_TAB,
    name: 'GET /arcgis-tak/tak-settings/load',
    url: '/arcgis-tak/tak-settings/load', method: 'get',
    upload: false, swaggerDoc: '',
    x: 220, y: 900, wires: [['fn_tak_load']]
  },
  {
    id: 'fn_tak_load', type: 'function', z: CFG_TAB,
    name: 'Load TAK settings',
    func: [
      "msg.payload = { settings: global.get('tak_settings') || {} };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 450, y: 900, wires: [['ho_tak_load']]
  },
  {
    id: 'ho_tak_load', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 640, y: 900, wires: []
  },

  // ── Tablet Command config persistence ──
  {
    id: 'c_tc', type: 'comment', z: CFG_TAB,
    name: '── Tablet Command Config ──',
    info: '', x: 260, y: 960, wires: []
  },
  {
    id: 'hi_tc_save', type: 'http in', z: CFG_TAB,
    name: 'POST /tc/config/save',
    url: '/tc/config/save', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 1000, wires: [['fn_tc_save']]
  },
  {
    id: 'fn_tc_save', type: 'function', z: CFG_TAB,
    name: 'Save TC config',
    func: [
      ARRAY_GUARD,
      "var cfg = msg.payload || {};",
      "if (!cfg.id) { msg.payload = { ok:false, error:'missing id' }; return msg; }",
      "var configs = _coerceArr(global.get('tc_configs'));",
      "var idx = configs.findIndex(function(c){ return c.id === cfg.id; });",
      "if (idx >= 0) { configs[idx] = cfg; } else { configs.push(cfg); }",
      "global.set('tc_configs', configs);",
      CFG_BACKUP_SNIPPET + "\n",
      "msg.payload = { ok: true, configCount: configs.length };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 1000, wires: [['ho_tc_save']]
  },
  {
    id: 'ho_tc_save', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
    x: 640, y: 1000, wires: []
  },
  {
    id: 'hi_tc_delete', type: 'http in', z: CFG_TAB,
    name: 'POST /tc/config/delete',
    url: '/tc/config/delete', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 1040, wires: [['fn_tc_delete']]
  },
  {
    id: 'fn_tc_delete', type: 'function', z: CFG_TAB,
    name: 'Delete TC config',
    func: [
      ARRAY_GUARD,
      "var id = (msg.payload||{}).id;",
      "if (!id) { msg.payload = { ok:false, error:'missing id' }; return msg; }",
      "var configs = _coerceArr(global.get('tc_configs')).filter(function(c){ return c.id !== id; });",
      "global.set('tc_configs', configs);",
      "global.set('tc_units_'+id, null);",
      CFG_BACKUP_SNIPPET + "\n",
      "msg.payload = { ok: true };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 1040, wires: [['ho_tc_delete']]
  },
  {
    id: 'ho_tc_delete', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
    x: 640, y: 1040, wires: []
  },
  {
    id: 'hi_tc_load', type: 'http in', z: CFG_TAB,
    name: 'GET /tc/config/load',
    url: '/tc/config/load', method: 'get',
    upload: false, swaggerDoc: '',
    x: 200, y: 1080, wires: [['fn_tc_load']]
  },
  {
    id: 'fn_tc_load', type: 'function', z: CFG_TAB,
    name: 'Load TC configs',
    func: [
      "var _raw = global.get('tc_configs');",
      "if (_raw && typeof _raw === 'object' && !Array.isArray(_raw) && 'msg' in _raw) { try { _raw = JSON.parse(_raw.msg); } catch(e) { _raw = []; } }",
      "if (typeof _raw === 'string') { try { _raw = JSON.parse(_raw); } catch(e) { _raw = []; } }",
      "var configs = (Array.isArray(_raw) ? _raw : null) || [];",
      "msg.payload = { configs: configs, _ctx_type: typeof global.get('tc_configs') };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 1080, wires: [['ho_tc_load']]
  },
  {
    id: 'ho_tc_load', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
    x: 640, y: 1080, wires: []
  },
  {
    id: 'hi_tc_units_save', type: 'http in', z: CFG_TAB,
    name: 'POST /tc/units/save',
    url: '/tc/units/save', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 1120, wires: [['fn_tc_units_save']]
  },
  {
    id: 'fn_tc_units_save', type: 'function', z: CFG_TAB,
    name: 'Save TC known units',
    func: [
      "var id    = (msg.payload||{}).id;",
      "var units = (msg.payload||{}).units || {};",
      "if (!id) { msg.payload = { ok:false, error:'missing id' }; return msg; }",
      "global.set('tc_units_'+id, units);",
      "msg.payload = { ok: true, count: Object.keys(units).length };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 1120, wires: [['ho_tc_units_save']]
  },
  {
    id: 'ho_tc_units_save', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
    x: 640, y: 1120, wires: []
  },
  {
    id: 'hi_tc_units_load', type: 'http in', z: CFG_TAB,
    name: 'GET /tc/units/load',
    url: '/tc/units/load', method: 'get',
    upload: false, swaggerDoc: '',
    x: 200, y: 1160, wires: [['fn_tc_units_load']]
  },
  {
    id: 'fn_tc_units_load', type: 'function', z: CFG_TAB,
    name: 'Load TC known units',
    func: [
      "var id = msg.req && msg.req.query && msg.req.query.id;",
      "var units = id ? (global.get('tc_units_'+id) || {}) : {};",
      "msg.payload = { units: units };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 1160, wires: [['ho_tc_units_load']]
  },
  {
    id: 'ho_tc_units_load', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
    x: 640, y: 1160, wires: []
  },
  {
    id: 'hi_tc_feed_snapshot', type: 'http in', z: CFG_TAB,
    name: 'POST /tc/feed/snapshot',
    url: '/tc/feed/snapshot', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 1200, wires: [['fn_tc_feed_snapshot']]
  },
  {
    id: 'fn_tc_feed_snapshot', type: 'function', z: CFG_TAB,
    name: 'TC live feed → CSV template',
    func: FN_TC_FEED_SNAPSHOT,
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 1200, wires: [['ho_tc_feed_snapshot']]
  },
  {
    id: 'ho_tc_feed_snapshot', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
    x: 640, y: 1200, wires: []
  },

  // ── TC connection test (build URL → http request → parse → respond) ──
  {
    id: 'hi_tc_test', type: 'http in', z: CFG_TAB,
    name: 'POST /tc/config/test',
    url: '/tc/config/test', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 1215, wires: [['fn_tc_test_build']]
  },
  {
    id: 'fn_tc_test_build', type: 'function', z: CFG_TAB,
    name: 'Build TC test URL',
    func: [
      "var body = msg.payload || {};",
      "var agencyUrl = (body.agencyUrl || '').trim().replace(/\\/+$/, '');",
      "if (!agencyUrl) {",
      "  msg.payload = { ok: false, error: 'No URL provided' };",
      "  msg._tcTestSkip = true;",
      "  return msg;",
      "}",
      "msg._tcTestOriginReq = msg.req;",
      "msg._tcTestOriginRes = msg.res;",
      "msg.url = agencyUrl + '/0?f=json';",
      "msg.method = 'GET';",
      "msg.headers = { 'User-Agent': 'infra-TAK/tc-test', 'Accept': 'application/json' };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 410, y: 1215, wires: [['http_tc_test']]
  },
  {
    id: 'http_tc_test', type: 'http request', z: CFG_TAB,
    name: 'GET TC layer info',
    method: 'GET', ret: 'obj',
    paytoqs: 'ignore', url: '', tls: '',
    persist: false, proxy: '', insecureHTTPParser: false,
    authType: '', senderror: false, headers: [],
    x: 620, y: 1215, wires: [['fn_tc_test_parse']]
  },
  {
    id: 'fn_tc_test_parse', type: 'function', z: CFG_TAB,
    name: 'Parse TC test result',
    func: [
      "if (msg._tcTestSkip) { return msg; }",
      "var d = msg.payload || {};",
      "var sc = msg.statusCode || 200;",
      "if (d.error) {",
      "  msg.payload = { ok: false, error: 'Service error: ' + (d.error.message || JSON.stringify(d.error)) };",
      "} else if (sc >= 400) {",
      "  msg.payload = { ok: false, error: 'HTTP ' + sc };",
      "} else {",
      "  // Extract field names from layer metadata (for remarks picker)",
      "  var SKIP = ['Shape__Area','Shape__Length','Shape_Area','Shape_Length','objectid','OBJECTID','GlobalID','globalid'];",
      "  var fields = (d.fields || []).map(function(f){ return { key: f.name, label: f.alias || f.name }; })",
      "    .filter(function(f){ return SKIP.indexOf(f.key) === -1 && f.key.toLowerCase() !== 'shape'; });",
      "  msg.payload = {",
      "    ok: true,",
      "    name: d.name || d.serviceName || 'Feature Layer',",
      "    type: d.geometryType || d.type || '',",
      "    status: sc,",
      "    fields: fields",
      "  };",
      "}",
      "msg.req = msg._tcTestOriginReq;",
      "msg.res = msg._tcTestOriginRes;",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 820, y: 1215, wires: [['ho_tc_test']]
  },
  {
    id: 'ho_tc_test', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
    x: 1020, y: 1215, wires: []
  },

  // ── Config backup list / restore ──
  {
    id: 'c_backups', type: 'comment', z: CFG_TAB,
    name: '── Config Backups ──',
    info: '', x: 260, y: 1220, wires: []
  },
  {
    id: 'hi_cfg_bk_list', type: 'http in', z: CFG_TAB,
    name: 'GET /config/backups',
    url: '/config/backups', method: 'get',
    upload: false, swaggerDoc: '',
    x: 200, y: 1260, wires: [['fn_cfg_bk_list']]
  },
  {
    id: 'fn_cfg_bk_list', type: 'function', z: CFG_TAB,
    name: 'List config backups',
    func: [
      "function _pc(v){if(v&&typeof v==='object'&&!Array.isArray(v)&&'msg'in v){var m=v.msg;if(typeof m==='string'){try{return JSON.parse(m);}catch(e){return m;}}return m;}if(typeof v==='string'){try{return JSON.parse(v);}catch(e){return v;}}return v;}",
      "function _snapInfo(d, filename) {",
      "  var ac=_pc(d.arcgis_configs); if(!Array.isArray(ac)) ac=[];",
      "  var tc=_pc(d.tc_configs);     if(!Array.isArray(tc)) tc=[];",
      "  return { filename: filename, timestamp: d.timestamp||null,",
      "    arcgis_count: ac.filter(function(c){return c.sourceType==='arcgis'||!c.sourceType;}).length,",
      "    tfr_count:    ac.filter(function(c){return c.sourceType==='faa_tfr';}).length,",
      "    kml_count:    ac.filter(function(c){return c.sourceType==='kml';}).length,",
      "    geojson_count: ac.filter(function(c){return c.sourceType==='geojson';}).length,",
      "    tc_count: tc.length,",
      "    has_tak: !!(d.tak_settings && Object.keys(d.tak_settings||{}).length),",
      "    has_ipaws: !!(d.ipaws_config && d.ipaws_config.activated),",
      "    has_pulsepoint: !!(d.pp_configs && Array.isArray(d.pp_configs) && d.pp_configs.some(function(c){return c.activated;})),",
      "    // counts only: the list answer must never carry a Skydio token",
      "    skydio_count: (function(){var k=_pc(d.skydio_configs); return Array.isArray(k)?k.length:0;})() };",
      "}",
      "var backups = [];",
      "// Primary: context-stored snapshots (no fs needed)",
      "try {",
      "  var _hist = global.get('ctx_backups') || [];",
      "  if (!Array.isArray(_hist)) _hist = [];",
      "  _hist.forEach(function(snap, i) {",
      "    try { backups.push(_snapInfo(snap, 'ctx:' + i)); } catch(e) {}",
      "  });",
      "} catch(e) {}",
      "// Secondary: filesystem backups (if available)",
      "try {",
      "  var _fs = global.get('fs');",
      "  if (_fs) {",
      "    var _bd = '/data/config-backups';",
      "    if (_fs.existsSync(_bd)) {",
      "      var files = _fs.readdirSync(_bd).filter(function(f){ return f==='latest.json'||f.startsWith('backup_'); }).sort().reverse();",
      "      files.forEach(function(f) {",
      "        try { var d=JSON.parse(_fs.readFileSync(_bd+'/'+f,'utf8')); backups.push(_snapInfo(d,'fs:'+f)); } catch(e) {}",
      "      });",
      "    }",
      "  }",
      "} catch(e) {}",
      "msg.payload = { backups: backups };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 1260, wires: [['ho_cfg_bk_list']]
  },
  {
    id: 'ho_cfg_bk_list', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
    x: 640, y: 1260, wires: []
  },
  {
    id: 'hi_cfg_restore', type: 'http in', z: CFG_TAB,
    name: 'POST /config/restore',
    url: '/config/restore', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 1300, wires: [['fn_cfg_restore']]
  },
  {
    id: 'fn_cfg_restore', type: 'function', z: CFG_TAB,
    name: 'Restore from backup',
    func: [
      "function _pc(v){if(v&&typeof v==='object'&&!Array.isArray(v)&&'msg'in v){var m=v.msg;if(typeof m==='string'){try{return JSON.parse(m);}catch(e){return m;}}return m;}if(typeof v==='string'){try{return JSON.parse(v);}catch(e){return v;}}return v;}",
      "var filename = (msg.payload||{}).filename;",
      "if (!filename) { msg.payload = { ok:false, error:'missing filename' }; return msg; }",
      "try {",
      "  var d;",
      "  if (filename.indexOf('ctx:') === 0) {",
      "    // Restore from context-stored snapshot",
      "    var idx = parseInt(filename.slice(4), 10);",
      "    var _hist = global.get('ctx_backups') || [];",
      "    if (!Array.isArray(_hist) || !_hist[idx]) { msg.payload={ok:false,error:'backup index not found'}; return msg; }",
      "    d = _hist[idx];",
      "  } else {",
      "    // Restore from filesystem backup",
      "    var fn2 = filename.indexOf('fs:') === 0 ? filename.slice(3) : filename;",
      "    if (fn2.indexOf('/') >= 0 || fn2.indexOf('..') >= 0) { msg.payload={ok:false,error:'invalid filename'}; return msg; }",
      "    var _fs = global.get('fs');",
      "    if (!_fs) { msg.payload={ok:false,error:'fs not available — use a context backup instead'}; return msg; }",
      "    d = JSON.parse(_fs.readFileSync('/data/config-backups/'+fn2,'utf8'));",
      "  }",
      "  // Strip the localfilesystem/REST 'default' envelope so d holds clean top-level keys.",
      "  // The deploy-restore handler already does this; fn_cfg_restore historically did not,",
      "  // so a 'default'-wrapped backup read d.arcgis_configs === undefined and silently",
      "  // restored EMPTY — the 'backup browses but nothing loads' symptom. (Fixed v0.9.50.)",
      "  if (d && d['default'] && typeof d['default']==='object' && !Array.isArray(d['default'])) d = d['default'];",
      "  var ac=_pc(d.arcgis_configs); if(!Array.isArray(ac)) ac=[];",
      "  var tc=_pc(d.tc_configs);     if(!Array.isArray(tc)) tc=[];",
      "  var ts=_pc(d.tak_settings);   if(!ts||typeof ts!=='object'||Array.isArray(ts)) ts={};",
      "  var ip=_pc(d.ipaws_config);   if(!ip||typeof ip!=='object'||Array.isArray(ip)) ip={};",
      "  var pp=_pc(d.pp_configs);     if(!Array.isArray(pp)) pp=[];",
      "  global.set('arcgis_configs',    ac);",
      "  global.set('tc_configs',        tc);",
      "  global.set('tak_settings',      ts);",
      "  global.set('ipaws_config',      ip);",
      "  global.set('pp_configs',        pp);",
      "  // A backup made before the Skydio feed existed has no skydio_configs key. Keep the live",
      "  // ones then (a restore must never shrink a type the backup does not know about).",
      "  var sk=_pc(d.skydio_configs); if(!Array.isArray(sk)) sk=null;",
      "  if (sk) global.set('skydio_configs', sk);",
      "  // empty:true means the file parsed fine but held no configs (e.g. a backup taken",
      "  // AFTER a wipe) — the UI surfaces this so a no-op restore isn't read as success.",
      "  var _empty = (ac.length + tc.length + pp.length + (sk ? sk.length : 0) === 0) && Object.keys(ts).length === 0;",
      "  msg.payload = { ok:true, restored_from:filename, timestamp:d.timestamp, arcgis_count:ac.length, tc_count:tc.length, pp_count:pp.length, skydio_count:(sk?sk.length:undefined), empty:_empty };",
      "} catch(e) {",
      "  msg.payload = { ok:false, error:e.message };",
      "}",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 430, y: 1300, wires: [['ho_cfg_restore']]
  },
  {
    id: 'ho_cfg_restore', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
    x: 640, y: 1300, wires: []
  },

  // ── Deploy-time context restore (called by deploy.sh after container starts) ──
  // Accepts the full backed-up context JSON and pushes it into global context via
  // global.set() so it works regardless of contextStorage backend (memory or filesystem).
  {
    id: 'hi_deploy_restore', type: 'http in', z: CFG_TAB,
    name: 'POST /config/deploy-restore',
    url: '/config/deploy-restore', method: 'post',
    upload: false, swaggerDoc: '',
    x: 200, y: 1340, wires: [['fn_deploy_restore']]
  },
  {
    id: 'fn_deploy_restore', type: 'function', z: CFG_TAB,
    name: 'Deploy restore — set global context',
    func: [
      "var d = msg.payload;",
      "// Body parser may deliver a Buffer or string if Content-Type negotiation fails",
      "if (typeof d === 'string' || Buffer.isBuffer(d)) {",
      "  try { d = JSON.parse(d.toString()); } catch(e) { d = {}; }",
      "}",
      "if (!d || typeof d !== 'object' || Array.isArray(d)) d = {};",
      "// localfilesystem contextStorage wraps keys under a 'default' envelope",
      "if (d['default'] && typeof d['default'] === 'object' && !Array.isArray(d['default'])) d = d['default'];",
      "// localfilesystem context REST API wraps each value as {msg: <json>, format: <hint>} — unwrap it.",
      "// Also handles bare strings: deploy.sh sometimes serializes values to JSON-strings; if we wrote",
      "// those into context as-is, downstream fn_save would crash on configs.findIndex (TypeError).",
      "function unwrapCtxVal(v) {",
      "  if (v && typeof v === 'object' && !Array.isArray(v) && 'msg' in v) {",
      "    var inner = v.msg;",
      "    if (typeof inner === 'string') { try { return JSON.parse(inner); } catch(e) { return inner; } }",
      "    return inner;",
      "  }",
      "  if (typeof v === 'string') { try { return JSON.parse(v); } catch(e) { return v; } }",
      "  return v;",
      "}",
      "// Type-coerce restored values. CRITICAL: NEVER silently overwrite a non-empty",
      "// existing value with empty. If the payload value can't be coerced AND the",
      "// existing cache value is non-empty, KEEP THE EXISTING VALUE and quarantine the",
      "// bad payload for inspection. This is the strongest \"never lose data on update\"",
      "// guarantee: even if deploy.sh sends garbage, your live configs survive.",
      "var EXPECTED = {",
      "  arcgis_configs: 'array',",
      "  tc_configs:     'array',",
      "  pp_configs:     'array',",
      "  skydio_configs: 'array',",
      "  tak_settings:   'object',",
      "  ipaws_config:   'object'",
      "};",
      "function _isNonEmpty(v) {",
      "  if (v === null || v === undefined) return false;",
      "  if (Array.isArray(v)) return v.length > 0;",
      "  if (typeof v === 'object') return Object.keys(v).length > 0;",
      "  if (typeof v === 'string') return v.length > 0;",
      "  return true;",
      "}",
      "function _typeOk(k, v) {",
      "  if (EXPECTED[k] === 'array')  return Array.isArray(v);",
      "  if (EXPECTED[k] === 'object') return v && typeof v === 'object' && !Array.isArray(v);",
      "  return true;",
      "}",
      "function _mergeArr(primary, secondary) {",
      "  // union by configName/name/id — primary (incoming backup) wins on conflict,",
      "  // secondary (current live) adds only names primary lacks. So a restore can NEVER",
      "  // DROP a live config the incoming backup happens to miss (e.g. one saved after the",
      "  // backup was captured). Both sources honor deletes, so this never resurrects either.",
      "  var out = [], seen = {};",
      "  function _k(c){ return (c && (c.configName || c.name || c.id)) || null; }",
      "  [primary, secondary].forEach(function(lst){",
      "    if (!Array.isArray(lst)) return;",
      "    lst.forEach(function(c){",
      "      var kk = _k(c);",
      "      if (kk === null) { out.push(c); return; }",
      "      if (seen[kk]) return; seen[kk] = 1; out.push(c);",
      "    });",
      "  });",
      "  return out;",
      "}",
      "var restored = [], skipped = [], quarantined = [];",
      "var KEYS = Object.keys(EXPECTED);",
      "var ts = new Date().toISOString().replace(/[:.]/g, '_');",
      "KEYS.forEach(function(k) {",
      "  if (d[k] === undefined) {",
      "    if (global.get(k) === undefined || global.get(k) === null) {",
      "      global.set(k, EXPECTED[k] === 'array' ? [] : {});",
      "      restored.push(k + '(empty)');",
      "    }",
      "    return;",
      "  }",
      "  var unwrapped = unwrapCtxVal(d[k]);",
      "  if (_typeOk(k, unwrapped)) {",
      "    if (EXPECTED[k] === 'array') {",
      "      var _ex = global.get(k);",
      "      var _merged = _mergeArr(unwrapped, _typeOk(k, _ex) ? _ex : []);",
      "      global.set(k, _merged);",
      "      restored.push(k + '(' + _merged.length + (_merged.length > unwrapped.length ? '+keptlive' : '') + ')');",
      "    } else {",
      "      global.set(k, unwrapped);",
      "      restored.push(k);",
      "    }",
      "    return;",
      "  }",
      "  // Payload value is wrong type. Don't blindly wipe.",
      "  var existing = global.get(k);",
      "  if (_isNonEmpty(existing) && _typeOk(k, existing)) {",
      "    // Existing cache has good data — keep it, quarantine the bad payload",
      "    var qkey = k + '_quarantine_' + ts;",
      "    global.set(qkey, d[k]);",
      "    quarantined.push(qkey);",
      "    skipped.push(k + '(kept existing)');",
      "    return;",
      "  }",
      "  // No good existing data either — initialize empty (last resort)",
      "  global.set(k, EXPECTED[k] === 'array' ? [] : {});",
      "  restored.push(k + '(coerced empty)');",
      "});",
      "msg.payload = { ok: true, restored: restored, skipped: skipped, quarantined: quarantined, keys_in_payload: Object.keys(d).filter(function(k){ return KEYS.indexOf(k)>=0; }) };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 440, y: 1340, wires: [['ho_deploy_restore']]
  },
  {
    id: 'ho_deploy_restore', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
    x: 660, y: 1340, wires: []
  },

  // ── Force re-subscribe ──
  {
    id: 'hi_force_sub', type: 'http in', z: CFG_TAB,
    name: 'POST /arcgis-tak/tak/force-subscribe',
    url: '/arcgis-tak/tak/force-subscribe', method: 'post',
    upload: false, swaggerDoc: '',
    x: 220, y: 960, wires: [['fn_force_sub']]
  },
  {
    id: 'fn_force_sub', type: 'function', z: CFG_TAB,
    name: 'Clear mission subscribe cache',
    func: [
      "var sub = global.get('_subscribed') || {};",
      "var mn = (msg.payload && msg.payload.missionName) ? String(msg.payload.missionName).trim() : '';",
      "if (mn) {",
      "  delete sub[mn];",
      "  global.set('_subscribed', sub);",
      "  msg.payload = { ok: true, cleared: mn };",
      "} else {",
      "  global.set('_subscribed', {});",
      "  msg.payload = { ok: true, cleared: 'all' };",
      "}",
      "node.warn('force-subscribe: next poll will PUT /subscription for ' + (mn || 'all missions'));",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 480, y: 960, wires: [['ho_force_sub']]
  },
  {
    id: 'ho_force_sub', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 720, y: 960, wires: []
  },

  // ── Purge orphan UIDs (one-shot) ──
  {
    id: 'hi_purge', type: 'http in', z: CFG_TAB,
    name: 'POST /arcgis-tak/tak/purge-orphans',
    url: '/arcgis-tak/tak/purge-orphans', method: 'post',
    upload: false, swaggerDoc: '',
    x: 220, y: 990, wires: [['fn_purge']]
  },
  {
    id: 'fn_purge', type: 'function', z: CFG_TAB,
    name: 'Queue one-shot orphan purge',
    func: [
      "var name = (msg.payload && msg.payload.configName) ? String(msg.payload.configName).trim() : '';",
      "if (!name) {",
      "  msg.statusCode = 400;",
      "  msg.payload = { ok: false, error: 'configName required' };",
      "  return msg;",
      "}",
      "var fp = global.get('_forcePurge') || {};",
      "fp[name] = true;",
      "global.set('_forcePurge', fp);",
      "var pollKey = '_lastPoll_' + name.replace(/[^A-Za-z0-9]/g, '_');",
      "global.set(pollKey, 0);",
      "node.warn('purge-orphans queued for ' + name + ' — next poll will DELETE any UIDs in mission not in current ArcGIS set');",
      "msg.payload = { ok: true, queued: name, note: 'Next poll cycle will remove orphans. Click Update Now or wait for poll interval.' };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 500, y: 990, wires: [['ho_purge']]
  },
  {
    id: 'ho_purge', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 720, y: 990, wires: []
  },

  // ── One-time ghost cleanup (v10.1.5 W4): seed the tombstone ForceDelete sweeper ──
  {
    id: 'hi_ghostsweep', type: 'http in', z: CFG_TAB,
    name: 'POST /arcgis-tak/tak/seed-ghost-sweep',
    url: '/arcgis-tak/tak/seed-ghost-sweep', method: 'post',
    upload: false, swaggerDoc: '',
    x: 220, y: 1015, wires: [['fn_ghostsweep']]
  },
  {
    id: 'fn_ghostsweep', type: 'function', z: CFG_TAB,
    name: 'Queue ghost-sweep seed',
    func: [
      "var name = (msg.payload && msg.payload.configName) ? String(msg.payload.configName).trim() : '';",
      "if (!name) {",
      "  msg.statusCode = 400;",
      "  msg.payload = { ok: false, error: 'configName required' };",
      "  return msg;",
      "}",
      "var gs = global.get('_seedGhostSweep') || {};",
      "gs[name] = true;",
      "global.set('_seedGhostSweep', gs);",
      "var pollKey = '_lastPoll_' + name.replace(/[^A-Za-z0-9]/g, '_');",
      "global.set(pollKey, 0);",
      "node.warn('ghost-sweep seed queued for ' + name + ' — next poll reads the mission change log and ForceDelete-broadcasts every historical REMOVE uid for 14 days');",
      "msg.payload = { ok: true, queued: name, note: 'Next poll cycle seeds the tombstone sweeper from the mission change log. Devices clear ghosts as they connect over the next 14 days.' };",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '', libs: [],
    x: 500, y: 1015, wires: [['ho_ghostsweep']]
  },
  {
    id: 'ho_ghostsweep', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '', headers: {},
    x: 720, y: 1015, wires: []
  },

  // ── Icon catalog endpoint ──
  {
    id: 'c_icons', type: 'comment', z: CFG_TAB,
    name: '── Icon Catalog ──',
    info: '', x: 240, y: 1020, wires: []
  },
  {
    id: 'hi_icons', type: 'http in', z: CFG_TAB,
    name: 'GET /arcgis-tak/icons',
    url: '/arcgis-tak/icons', method: 'get',
    upload: false, swaggerDoc: '',
    x: 200, y: 1060, wires: [['fn_icons']]
  },
  {
    id: 'fn_icons', type: 'function', z: CFG_TAB,
    name: 'Serve icon catalog',
    func: [
      "try {",
      "  msg.payload = JSON.parse(fs.readFileSync('/data/icon-catalog.json', 'utf8'));",
      "} catch(e) { msg.payload = { error: e.message }; }",
      "return msg;"
    ].join('\n'),
    outputs: 1, timeout: '', noerr: 0,
    initialize: '', finalize: '',
    libs: [{ var: 'fs', module: 'fs' }],
    x: 430, y: 1060, wires: [['ho_icons']]
  },
  {
    id: 'ho_icons', type: 'http response', z: CFG_TAB,
    name: '', statusCode: '200',
    headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=86400' },
    x: 640, y: 1060, wires: []
  }
];

// ════════════════════════════════════════════════════════════════
//  TLS configs — global nodes, shared by all engine tabs
// ════════════════════════════════════════════════════════════════

// Do not ship paths to real cert files — fresh clones have no /certs mount until configured.
// deploy.sh auto-fills /certs/admin.pem when /opt/tak/certs/files/admin.pem exists on the host.
// Otherwise: mount host certs to /certs in the nodered container and set paths in the editor, or upload certs in the TLS node UI.
const tlsNodes = [
  {
    id: 'tls_tak', type: 'tls-config',
    name: 'TAK Mission API TLS',
    cert: '', key: '', ca: '',
    certname: '', keyname: '', caname: '',
    servername: '', verifyservercert: false
  }
];

// ════════════════════════════════════════════════════════════════
//  Shared function code strings (used by all engine tabs)
// ════════════════════════════════════════════════════════════════

const FN_TTL = [
  "function ttlMs(c) {",
  "  var u = c.ttlUnit || 'hours';",
  "  var v;",
  "  if (c.ttlValue != null && c.ttlValue !== '') v = Number(c.ttlValue);",
  "  else if (c.ttlHours != null && c.ttlHours !== '') { v = Number(c.ttlHours); u = 'hours'; }",
  "  else return 0;",
  "  if (!(v > 0) || v !== v) return 0;",
  "  if (u === 'minutes') return v * 60 * 1000;",
  "  if (u === 'days') return v * 24 * 3600000;",
  "  return v * 3600000;",
  "}"
].join('\n');

const FN_BUILD_QUERY = [
  FN_TTL,
  "var cfg = msg.payload;",
  "msg.topic = (cfg.configName && String(cfg.configName).trim()) ? String(cfg.configName).trim() : 'unnamed';",
  "var base = cfg.source.serviceUrl.replace(/\\/+$/, '');",
  "// v10.1.54 W1: the WHERE is built PER LAYER, not once for the whole config. Layers of one",
  "// service can carry different schemas: UASWFC_IR_Viewer uses PointDateTime / PolygonDateTime /",
  "// LineDateTime, and its IRLine layer has CreateDate AND DateCurrent 100% NULL across all 1,092",
  "// rows — so any single config-level timeField silently matches nothing on at least one layer,",
  "// which is indistinguishable from 'the source went empty'. Each layer entry may override",
  "// timeField / classField / where / timeFieldEpochMs; absent = fall back to the config-level",
  "// value, so every pre-10.1.54 config produces byte-identical queries.",
  "function buildWhere(c) {",
  "  var parts = [];",
  "  if (c.source.where) parts.push(c.source.where);",
  "  if (c.mapping.timeField && ttlMs(c) > 0) {",
  "    var cutoffMs = Date.now() - ttlMs(c);",
  "    if (c.mapping.timeFieldEpochMs) {",
  "      parts.push(c.mapping.timeField + ' >= ' + Math.floor(cutoffMs));",
  "    } else {",
  "      var cd = new Date(cutoffMs);",
  "      var y = cd.getUTCFullYear();",
  "      var mo = ('0' + (cd.getUTCMonth() + 1)).slice(-2);",
  "      var da = ('0' + cd.getUTCDate()).slice(-2);",
  "      parts.push(c.mapping.timeField + \" >= DATE '\" + y + '-' + mo + '-' + da + \"'\");",
  "    }",
  "  }",
  "  return parts.length > 0 ? parts.join(' AND ') : '1=1';",
  "}",
  "var isMultiLayer = cfg.source.layers && cfg.source.layers.length > 1;",
  "var layers = cfg.source.layers || [{ layerId: cfg.source.layerId, layerName: cfg.source.layerName || '', geometryType: cfg.source.geometryType || '' }];",
  "var msgs = [];",
  "var _whereLog = [];",
  "for (var li = 0; li < layers.length; li++) {",
  "  var lyr = layers[li];",
  "  var m = { topic: msg.topic, _config: JSON.parse(JSON.stringify(cfg)), headers: msg.headers || {}, takSettings: msg.takSettings };",
  "  m._config.source.layerId = lyr.layerId;",
  "  m._config.source.layerName = lyr.layerName || '';",
  "  m._config.source.geometryType = lyr.geometryType || cfg.source.geometryType || '';",
  "  // v10.1.54 W1: per-layer overrides land on the clone BEFORE the WHERE is built, so the TTL",
  "  // clause uses THIS layer's time field. Everything downstream — dedup (mapping.timeField),",
  "  // the entity-id year suffix, class resolution (cfg.classField) and the style salt — already",
  "  // reads from this same clone, so none of it needs to change.",
  "  if (lyr.timeField) m._config.mapping.timeField = lyr.timeField;",
  "  if (lyr.dedupField) m._config.mapping.dedupField = lyr.dedupField;",
  "  if (lyr.dedupKeepAll != null) m._config.mapping.dedupKeepAll = lyr.dedupKeepAll;",
  "  if (lyr.classField) m._config.classField = lyr.classField;",
  "  if (lyr.where != null) m._config.source.where = lyr.where;",
  "  if (lyr.timeFieldEpochMs != null) m._config.mapping.timeFieldEpochMs = lyr.timeFieldEpochMs;",
  "  var where = buildWhere(m._config);",
  "  // The SAME layerId may now appear more than once with a different where/classField (e.g. one",
  "  // point layer split into heat-graded-by-intensity and markers-classed-by-category). layerName",
  "  // is what separates them in the UID layer tag, so duplicates must not collide. Only disambiguate",
  "  // when the id actually repeats — otherwise existing multi-layer feeds would churn every UID.",
  "  var _dupLayer = layers.filter(function(x) { return x.layerId === lyr.layerId; }).length > 1;",
  "  m._layerName = isMultiLayer ? (lyr.layerName || (_dupLayer ? String(lyr.layerId) + '_' + li : String(lyr.layerId))) : '';",
  "  // v10.1.31 W1: cache-bust. Public hosted feature layers are served through the ArcGIS",
  "  // Online CDN; FIRIS publishes CA_Perimeters_NIFC_FIRIS_public_view with cacheMaxAge=3600",
  "  // (Esri's 1h max) on data that updates several times an hour, so consecutive polls get",
  "  // contradictory answers for up to an hour after each flight. A unique param per request",
  "  // gives no cached object to serve -> TCP_MISS every time (verified live from CORAZ 2026-08-13;",
  "  // note cacheHint=false does NOT work, it just creates a second cache key). Costs 12",
  "  // origin requests/hour/feed. Esri doc: developers.arcgis.com .../feature-services/cdn-caching/",
  "  m.url = base + '/' + lyr.layerId + '/query'",
  "    + '?where=' + encodeURIComponent(where)",
  "    + '&outFields=*&returnGeometry=true&outSR=4326&f=json'",
  "    + '&_ts=' + Date.now() + '.' + li;",
  "  _whereLog.push((m._layerName || String(lyr.layerId)) + ': ' + where);",
  "  msgs.push(m);",
  "}",
  "node.warn(msg.topic + ' ArcGIS query (' + layers.length + ' layers) where: ' + _whereLog.join('   |   '));",
  "return [msgs];"
].join('\n');

const FN_PARSE_COT = [
  "var features = (msg.payload && msg.payload.features) || [];",
  "var cfg = msg._config;",
  "msg._arcgisStatus = msg.statusCode || 200;",
  "if (features.length === 0) {",
  "  node.warn(cfg.configName + ': 0 features from ArcGIS (status ' + msg._arcgisStatus + ')');",
  "  msg._features = [];",
  "  var lc0 = msg._layerName || '';",
  "  msg._layerPrefix = lc0 ? (cfg.uidPrefix || 'arcgis') + lc0.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') + '-' : '';",
  "  msg._config = cfg;",
  "  return msg;",
  "}",
  "",
  "var dedupField = (cfg.mapping && cfg.mapping.dedupField) || null;",
  "var timeField  = (cfg.mapping && cfg.mapping.timeField)  || null;",
  "if (dedupField && timeField) {",
  "  // v10.1.5 W3: deterministic dedup winner (PLAN-v10.1.5 §3b — BISCAR flip-flopped",
  "  // between competing rows every poll for hours, ~30 add/remove cycles amplifying",
  "  // EUD ghost churn). toMs parses once: numeric epoch passes through; date strings",
  "  // (e.g. '5/19/2026 11:22 AM') via Date. NaN = unparseable.",
  "  function toMs(v) {",
  "    if (v == null || v === '') return NaN;",
  "    var n = Number(v);",
  "    if (!isNaN(n)) return n;",
  "    return new Date(String(v)).getTime();",
  "  }",
  "  // ArcGIS declares its real row-id field (objectIdFieldName in the query response).",
  "  // KML only carries a SYNTHETIC sequential OBJECTID (placemark index) — collapsing",
  "  // equal-timestamp records there would destroy multi-ring snapshots (FIRIS KML:",
  "  // every ring is its own placemark sharing source value + Created On), so the",
  "  // row-id tiebreak is ArcGIS-only; KML keeps ALL records at the winning timestamp.",
  "  var oidField = (msg.payload && msg.payload.objectIdFieldName) || null;",
  "  var groups = {};",
  "  var nBad = 0;",
  "  for (var di = 0; di < features.length; di++) {",
  "    var da = features[di].attributes || {};",
  "    // v10.1.54 W1: dedupField may be an ARRAY of fields, joined into one key. A single field",
  "    // is not always enough to identify 'the same thing republished': UASWFC_IR_Viewer reposts",
  "    // the NIFC daily perimeter per flight, but its polygon layer also carries IR Intense Heat",
  "    // and IR Scattered Heat for the same incident — deduping on IncidentName alone would keep",
  "    // only whichever category was published last and silently drop the others.",
  "    var key = Array.isArray(dedupField)",
  "      ? dedupField.map(function(fd) { return String(da[fd] == null ? '' : da[fd]); }).join('\\u0000')",
  "      : String(da[dedupField] || '');",
  "    var tms = toMs(da[timeField]);",
  "    if (isNaN(tms)) nBad++;",
  "    if (!groups[key]) groups[key] = [];",
  "    groups[key].push({ f: features[di], t: tms, o: oidField ? Number(da[oidField]) : NaN });",
  "  }",
  "  if (nBad > 0) node.warn(cfg.configName + ': dedup: ' + nBad + ' of ' + features.length + ' features have unparseable ' + timeField + ' — they lose to any parsed sibling');",
  "  var before = features.length;",
  "  features = [];",
  "  Object.keys(groups).sort().forEach(function(k) {",
  "    var recs = groups[k];",
  "    var parsed = recs.filter(function(r) { return !isNaN(r.t); });",
  "    var pool;",
  "    if (parsed.length === 0) {",
  "      // No usable timestamps: KML keeps all (never drop data); ArcGIS still collapses",
  "      // deterministically via the row-id tiebreak below (OIDs increment = latest proxy).",
  "      pool = recs;",
  "    } else {",
  "      var maxT = -Infinity;",
  "      parsed.forEach(function(r) { if (r.t > maxT) maxT = r.t; });",
  "      pool = parsed.filter(function(r) { return r.t === maxT; });",
  "    }",
  "    // Tiebreak 2 (ArcGIS-only): competing rows at the same timestamp -> highest row id wins.",
  "    // v10.1.54 W1: unless dedupKeepAll. The row-id collapse assumes one row IS one entity, which",
  "    // is true for a perimeter but false for any MULTI-FEATURE product: UASWFC_IR_Viewer publishes",
  "    // a mop-up buffer as ~30 separate line segments that all share one LineDateTime, so collapsing",
  "    // on row id would keep ONE segment and silently discard the other 29. dedupKeepAll keeps every",
  "    // row at the winning timestamp and drops only the older snapshots — the same rule KML already",
  "    // gets for free above, now selectable per layer.",
  "    var keepAll = !!(cfg.mapping && cfg.mapping.dedupKeepAll);",
  "    if (pool.length > 1 && oidField && !keepAll) {",
  "      var withOid = pool.filter(function(r) { return !isNaN(r.o); });",
  "      if (withOid.length > 0) {",
  "        var maxO = -Infinity;",
  "        withOid.forEach(function(r) { if (r.o > maxO) maxO = r.o; });",
  "        pool = withOid.filter(function(r) { return r.o === maxO; });",
  "      }",
  "      // Tiebreak 3: pure-determinism guard — lexicographic on stringified attributes.",
  "      if (pool.length > 1) {",
  "        pool.sort(function(a, b) {",
  "          var sa = JSON.stringify(a.f.attributes || {}), sb = JSON.stringify(b.f.attributes || {});",
  "          return sa < sb ? -1 : (sa > sb ? 1 : 0);",
  "        });",
  "        pool = [pool[0]];",
  "      }",
  "    }",
  "    pool.forEach(function(r) { features.push(r.f); });",
  "  });",
  "  if (features.length < before) {",
  "    node.warn(cfg.configName + ': dedup by ' + (Array.isArray(dedupField) ? dedupField.join('+') : dedupField) + ': ' + before + ' -> ' + features.length + ' features');",
  "  }",
  "}",
  "",
  FN_TTL,
  "",
  "function _assignDetail(t, src) { for (var _k in src) if (Object.prototype.hasOwnProperty.call(src, _k)) t[_k] = src[_k]; return t; }",
  "function hexArgb(hex, a) {",
  "  var r = parseInt(hex.substr(1,2),16);",
  "  var g = parseInt(hex.substr(3,2),16);",
  "  var b = parseInt(hex.substr(5,2),16);",
  "  var ai = Math.round((a !== undefined ? a : 1) * 255);",
  "  return ((ai << 24) | (r << 16) | (g << 8) | b);",
  "}",
  "",
  "var sColor = cfg.style.strokeColor || cfg.style.color || '#FF0000';",
  "var fColor = cfg.style.fillColor || cfg.style.color || '#FF0000';",
  "var strokeArgb = hexArgb(sColor, 1);",
  "var rawAlpha = cfg.style.fillAlpha;",
  "var fillAlphaFloat;",
  "if (typeof rawAlpha === 'number') fillAlphaFloat = rawAlpha / 100;",
  "else if (typeof rawAlpha === 'string' && /^[0-9a-fA-F]{1,2}$/.test(rawAlpha)) fillAlphaFloat = parseInt(rawAlpha, 16) / 255;",
  "else fillAlphaFloat = 0.33;",
  "var fillArgb = hexArgb(fColor, fillAlphaFloat);",
  "var now = new Date();",
  "var tm = ttlMs(cfg);",
  "// v10.1.54 W1: TTL has always done DOUBLE DUTY — the server-side query window AND the CoT",
  "// stale time — and those want different values whenever a feed's update cadence is slower than",
  "// its window. UASWFC: a 48h window is right for volume, but fires are not flown nightly, so with",
  "// no new data the engine reports '0 streamed, N unchanged' (healthy) while every CoT already on",
  "// the devices quietly expires. Measured live: perimeter stale 2026-08-31 still being served on",
  "// 2026-09-01. ATAK keeps showing stale items; TAKAware drops them — which is the whole reason",
  "// this feed rendered in one client and not the other while the CoT was byte-identical in shape",
  "// to CA AIR INTEL, which never expires because its TTL is 15 days for both jobs.",
  "// staleValue/staleUnit decouple them; absent = previous behaviour exactly.",
  "var _stCfg = { ttlValue: cfg.staleValue, ttlUnit: cfg.staleUnit, ttlHours: null };",
  "var _stMs = (cfg.staleValue != null && cfg.staleValue !== '') ? ttlMs(_stCfg) : 0;",
  "var staleMs = _stMs > 0 ? _stMs : (tm > 0 ? tm : 3600000);",
  "var stale = new Date(now.getTime() + staleMs);",
  "var classField = (cfg.classField && String(cfg.classField).trim()) || null;",
  "var layerClass = msg._layerName || '';",
  "var classes = cfg.classes || {};",
  "var defaultClass = classes._default || {};",
  "",
  "function geomKind(g) {",
  "  if (g.rings && g.rings[0]) return 'polygon';",
  "  if (g.paths && g.paths[0]) return 'polyline';",
  "  if (g.x != null && g.y != null) return 'point';",
  "  return 'unknown';",
  "}",
  "function cotTypeForKind(kind) {",
  "  if (kind === 'polygon' || kind === 'polyline') return 'u-d-f';",
  "  return 'a-u-G';",
  "}",
  "",
  "function djb2(s) {",
  "  var h = 5381;",
  "  for (var c = 0; c < s.length; c++) { h = ((h << 5) + h) + s.charCodeAt(c); h = h & h; }",
  "  return String(h >>> 0);",
  "}",
  "// ArcGIS REST: outer rings are CW (signed area < 0 in Y-up geographic coords); holes are CCW.",
  "function ringArea2x(ring) {",
  "  var a = 0;",
  "  for (var k = 0; k < ring.length - 1; k++) a += ring[k][0]*ring[k+1][1] - ring[k+1][0]*ring[k][1];",
  "  return a;",
  "}",
  "",
  "// --- Douglas-Peucker geometry simplification (dependency-free) ---",
  "// Dense source polygons (e.g. nationwide NWS warning zones, 1000s of verts each)",
  "// produce a multi-MB CoT mission snapshot that stalls CloudTAK's all-at-once",
  "// initial render. Simplify each ring/path before it becomes CoT. Hash + centroid",
  "// stay on the ORIGINAL geometry, so change-detection is unaffected. Only dense",
  "// rings (> _SIMP_MIN verts) are touched, so small/simple feeds pass through.",
  "// Per-polygon POINT CAP, auto-tuned from the feed's feature COUNT (deterministic fleet rule, same",
  "// on every box). Few features -> generous cap (a big detailed fire perimeter or NWS zone keeps its",
  "// shape); many features -> small cap (e.g. WWA's 671 polys stay light so the CloudTAK initial",
  "// snapshot can't blow up — see HANDOFF-2026-06-08-wwa-32mb). A shape already under the cap is left",
  "// untouched (small/curvy fire perimeters never get chopped). Buckets (not a smooth formula) so a",
  "// time-filtered feed's per-poll count wobble doesn't change the cap and churn hashes.",
  "var _PT_CAP = (features.length <= 150) ? 400 : (features.length <= 500 ? 150 : (features.length <= 1500 ? 80 : 40));",
  "// Salt the per-feature change-hash with the resolved style + class mappings so a color/style/class",
  "// edit (which doesn't touch geometry or label fields) still changes the hash and forces a re-push.",
  "var _COT_FMT = 8;",
  "var _GEOM_CEIL = 6000;",
  "var _STYLE_SALT = djb2(JSON.stringify(cfg.style || {}) + '|' + JSON.stringify(cfg.classes || {}) + '|' + (cfg.classField || '') + '|' + JSON.stringify(cfg.domains || {}));",
  "function _perpDist(p, a, b) {",
  "  var dx = b[0]-a[0], dy = b[1]-a[1];",
  "  var len2 = dx*dx + dy*dy;",
  "  if (len2 === 0) { var ex0=p[0]-a[0], ey0=p[1]-a[1]; return Math.sqrt(ex0*ex0+ey0*ey0); }",
  "  var t = ((p[0]-a[0])*dx + (p[1]-a[1])*dy) / len2;",
  "  if (t < 0) t = 0; else if (t > 1) t = 1;",
  "  var qx = a[0]+t*dx, qy = a[1]+t*dy;",
  "  var ex = p[0]-qx, ey = p[1]-qy;",
  "  return Math.sqrt(ex*ex+ey*ey);",
  "}",
  "function _dp(pts, tol) {",
  "  var n = pts.length;",
  "  if (n < 3) return pts;",
  "  var keep = new Array(n);",
  "  keep[0] = true; keep[n-1] = true;",
  "  var stack = [[0, n-1]];",
  "  while (stack.length) {",
  "    var seg = stack.pop(), s = seg[0], e = seg[1];",
  "    var maxD = -1, idx = -1;",
  "    for (var di = s+1; di < e; di++) {",
  "      var d = _perpDist(pts[di], pts[s], pts[e]);",
  "      if (d > maxD) { maxD = d; idx = di; }",
  "    }",
  "    if (maxD > tol && idx > -1) { keep[idx] = true; stack.push([s, idx]); stack.push([idx, e]); }",
  "  }",
  "  var out = [];",
  "  for (var ki = 0; ki < n; ki++) if (keep[ki]) out.push(pts[ki]);",
  "  return out;",
  "}",
  "// v10.1.54 W1: a flat cap is blind to how big the geometry is. Rowe Creek's mop-up buffer is a",
  "// 731 km line of 176,236 verts — the 400 cap kept 0.2% of it, while the small spot-fire buffers",
  "// (<400 verts) passed through whole. Hence 'the small ones are detailed and the big one is obtuse'.",
  "// Scale the cap with the geometry's own size, floored at _PT_CAP so nothing gets WORSE than today",
  "// and ceilinged so one huge shape can't blow up the CoT.",
  "function _capFor(n) { return Math.min(_GEOM_CEIL, Math.max(_PT_CAP, Math.ceil(n / 8))); }",
  "function _simp(pts, isRing, cap) {",
  "  cap = cap || _PT_CAP;",
  "  if (!pts || pts.length <= cap) return pts;",
  "  // Over cap: binary-search the DP tolerance so the result lands JUST under the cap (uses the full",
  "  // budget — a plain escalate overshoots and lands far under, leaving big shapes too coarse).",
  "  var lo = 0, hi = 1, out = _dp(pts, hi);",
  "  for (var _bs = 0; _bs < 16; _bs++) {",
  "    var mid = (lo + hi) / 2, r = _dp(pts, mid);",
  "    if (r.length > cap) { lo = mid; } else { hi = mid; out = r; }",
  "  }",
  "  if (isRing) {",
  "    if (out.length < 4) return pts;",
  "    var f = out[0], l = out[out.length-1];",
  "    if (f[0] !== l[0] || f[1] !== l[1]) out.push([f[0], f[1]]);",
  "  } else if (out.length < 2) { return pts; }",
  "  return out;",
  "}",
  "",
  "var results = [];",
  "for (var i = 0; i < features.length; i++) {",
  "  var f = features[i];",
  "  var a = f.attributes || {};",
  "  if (cfg.domains) { for (var _df in cfg.domains) { if (a[_df] != null) { var _dm = cfg.domains[_df]; if (_dm && _dm[a[_df]] != null) a[_df] = _dm[a[_df]]; } } }",
  "  var g = f.geometry;",
  "  if (!g) continue;",
  "  var gKey;",
  "  if (g.x!=null) { gKey=Math.round(g.x*1e6)/1e6+','+Math.round(g.y*1e6)/1e6; }",
  "  else if (g.rings&&g.rings[0]) { var r=g.rings[0],sx=0,sy=0; for(var gi=0;gi<r.length;gi++){sx+=r[gi][0];sy+=r[gi][1];} gKey=r.length+','+Math.round(sx/r.length*1e4)/1e4+','+Math.round(sy/r.length*1e4)/1e4; }",
  "  else if (g.paths&&g.paths[0]) { var pp=g.paths[0],sx=0,sy=0; for(var gi=0;gi<pp.length;gi++){sx+=pp[gi][0];sy+=pp[gi][1];} gKey=pp.length+','+Math.round(sx/pp.length*1e4)/1e4+','+Math.round(sy/pp.length*1e4)/1e4; }",
  "  else { gKey=JSON.stringify(g); }",
  "  var idFields = (cfg.mapping.idFields && cfg.mapping.idFields.length) ? cfg.mapping.idFields : (cfg.mapping.idField ? [cfg.mapping.idField] : []);",
"  var hp = [gKey];",
"  for (var hfi = 0; hfi < idFields.length; hfi++) hp.push(String(a[idFields[hfi]] != null ? a[idFields[hfi]] : ''));",
"  if (cfg.style.labelFields && cfg.style.labelFields.length) {",
"    for (var __hli = 0; __hli < cfg.style.labelFields.length; __hli++) {",
"      hp.push(String(a[cfg.style.labelFields[__hli]] || ''));",
"    }",
"  } else if (cfg.style.labelField) hp.push(String(a[cfg.style.labelField] || ''));",
"  if (cfg.remarksFields) { for (var ri=0;ri<cfg.remarksFields.length;ri++) hp.push(String(a[cfg.remarksFields[ri]] || '')); }",
"  hp.push('v' + _COT_FMT + 'g' + _PT_CAP + 'b' + Math.min(_GEOM_CEIL, _PT_CAP * 8) + 'm' + Number((cfg.mapping && cfg.mapping.minRingVerts) || 0));",
"  hp.push('s' + _STYLE_SALT);",
"  var _hash = djb2(hp.join('|'));",
"  // ops #1868: the same content without the id parts (hp[0] is the geometry, the next idFields.length",
"  // entries are the id values). Used to spot an item that came back with a new row id.",
"  var _fpf = djb2([hp[0]].concat(hp.slice(1 + idFields.length)).join('|'));",
  "",
  "  var idVal;",
  "  if (idFields.length === 0) {",
  "    idVal = 'f' + i;",
  "  } else if (idFields.length === 1) {",
  "    idVal = (a[idFields[0]] != null && a[idFields[0]] !== '') ? a[idFields[0]] : ('f' + i);",
  "  } else {",
  "    var idParts = [];",
  "    for (var ifi = 0; ifi < idFields.length; ifi++) idParts.push(String(a[idFields[ifi]] != null ? a[idFields[ifi]] : ''));",
  "    idVal = 'c' + djb2(idParts.join('|'));",
  "  }",
  "  // v10.1.5 W2: optional stable per-entity UID (PLAN §3a — snapshot sources mint a",
  "  // NEW row per update, so row-keyed UIDs turn every repost into DELETE(old)+ADD(new)",
  "  // and any EUD offline at the REMOVE keeps the old polygon forever). When",
  "  // mapping.entityIdField is set and the value is non-blank, the UID follows the",
  "  // entity value plus the feature's timeField YEAR (cross-season name reuse must not",
  "  // resurrect a prior year's UID). Blank/missing value or no entityIdField -> the",
  "  // row-ID path above is used unchanged (outage-style feeds untouched).",
  "  var entityIdField = (cfg.mapping && cfg.mapping.entityIdField && String(cfg.mapping.entityIdField).trim()) || null;",
  "  if (entityIdField && a[entityIdField] != null && String(a[entityIdField]).trim() !== '') {",
  "    idVal = String(a[entityIdField]).trim();",
  "    var _eT = NaN;",
  "    if (timeField && a[timeField] != null && a[timeField] !== '') {",
  "      var _eN = Number(a[timeField]);",
  "      _eT = !isNaN(_eN) ? _eN : new Date(String(a[timeField])).getTime();",
  "    }",
  "    if (!isNaN(_eT) && _eT > 0) idVal += '-' + new Date(_eT).getUTCFullYear();",
  "  }",
  "  var layerTag = layerClass ? layerClass.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') + '-' : '';",
  "  var uid = (cfg.uidPrefix || 'arcgis') + layerTag + String(idVal).replace(/[^a-zA-Z0-9_.-]/g, '_') + (f._uidSuffix ? String(f._uidSuffix) : '');",
  "",
  "  var kind = geomKind(g);",
  "  var classVal = classField === '_layer' ? layerClass : (classField ? String(a[classField] || '') : (layerClass || ''));",
  "  var cls = (classVal && classes[classVal]) || defaultClass;",
  "  if (cls.enabled === false) continue;",
  "  var fCotType = cls.cotType || cotTypeForKind(kind);",
  "  var fIconsetpath = cls.iconsetpath || null;",
  "  var noColor = (cls.color === '' && classes[classVal]);",
  "  var fColor_s = noColor ? null : (cls.strokeColor || cls.color || sColor);",
  "  var fColor_f = noColor ? null : (cls.fillColor || cls.color || fColor);",
  "  var fClsAlpha = (cls.fillAlpha != null && cls.fillAlpha !== '') ? Number(cls.fillAlpha) / 100 : fillAlphaFloat;",
  "  var fClsWeight = (cls.strokeWeight != null && cls.strokeWeight !== '') ? Number(cls.strokeWeight) : (cfg.style.strokeWeight || 3);",
  "  var fClsStyle = cls.strokeStyle || cfg.style.strokeStyle || 'solid';",
  "  var fStrokeArgb = fColor_s ? hexArgb(fColor_s, 1) : null;",
  "  var fFillArgb = fColor_f ? hexArgb(fColor_f, fClsAlpha) : null;",
  "",
  "  var _parts = [];",
  "  if (kind === 'polygon') {",
  "    var _outer = [];",
  "    for (var _ri = 0; _ri < g.rings.length; _ri++) {",
  "      var _rr = g.rings[_ri];",
  "      if (_rr.length >= 4 && ringArea2x(_rr) <= 0) _outer.push(_rr);",
  "    }",
  "    if (_outer.length === 0) _outer = g.rings.slice(0);",
  "    // v10.1.54 W1: a MULTIPOLYGON's vertex budget belongs to the FEATURE, not to each ring.",
  "    // _PT_CAP is a flat per-ring cap tuned on FIRIS/NWS, where a 'big detailed perimeter' meant",
  "    // ~1-2k verts. UASWFC's Rowe Creek perimeter is ONE feature of 194 rings / 68,956 verts, of",
  "    // which a single ring holds 59,924 — the cap crushed that one ring 150:1 to 400 points while",
  "    // leaving 186 sub-cap specks (median 8 verts) untouched. Exactly backwards. Allocate the",
  "    // budget in proportion to each ring's size so the dominant ring keeps its shape and the",
  "    // confetti still costs almost nothing. Single-ring features are UNCHANGED (one ring gets the",
  "    // whole _PT_CAP), so every existing single-ring feed produces byte-identical geometry.",
  "    var _ringCaps = null;",
  "    if (_outer.length > 1) {",
  "      var _totV = 0;",
  "      for (var _rc = 0; _rc < _outer.length; _rc++) _totV += _outer[_rc].length;",
  "      var _budget = Math.min(_GEOM_CEIL, _PT_CAP * 8);",
  "      _ringCaps = [];",
  "      for (var _rc2 = 0; _rc2 < _outer.length; _rc2++) {",
  "        var _share = _totV > 0 ? (_outer[_rc2].length / _totV) : 0;",
  "        _ringCaps.push(Math.max(6, Math.round(_budget * _share)));",
  "      }",
  "    }",
  "    // Opt-in speck filter. A ring of a handful of verts on a 355k-acre perimeter costs a whole CoT,",
  "    // a UID and a map label to draw something invisible — and each is named after its",
  "    // FeatureCategory, so 54 of them read as 54 separate 'IR Heat Perimeter' shapes sitting on top",
  "    // of the heat points. OFF unless minRingVerts is set: on a heat feed a small ring can be a real",
  "    // small heat area, and silently dropping fire data is not a default we get to choose.",
  "    var _minRV = Number((cfg.mapping && cfg.mapping.minRingVerts) || 0);",
  "    if (_minRV > 0 && _outer.length > 1) {",
  "      var _kept = [], _keptCaps = [];",
  "      for (var _rk = 0; _rk < _outer.length; _rk++) {",
  "        if (_outer[_rk].length >= _minRV) { _kept.push(_outer[_rk]); if (_ringCaps) _keptCaps.push(_ringCaps[_rk]); }",
  "      }",
  "      if (_kept.length) {",
  "        if (_kept.length < _outer.length) node.warn(cfg.configName + ': dropped ' + (_outer.length - _kept.length) + ' of ' + _outer.length + ' ring(s) under ' + _minRV + ' verts');",
  "        _outer = _kept; if (_ringCaps) _ringCaps = _keptCaps;",
  "      }",
  "    }",
  "    var _isMultiPoly = _outer.length > 1;",
  "    for (var _ri2 = 0; _ri2 < _outer.length; _ri2++) {",
  "      var _rr2 = _outer[_ri2]; var _rsx = 0, _rsy = 0;",
  "      for (var _rj = 0; _rj < _rr2.length; _rj++) { _rsx += _rr2[_rj][0]; _rsy += _rr2[_rj][1]; }",
  "      var _rgk = _rr2.length+','+Math.round(_rsx/_rr2.length*1e4)/1e4+','+Math.round(_rsy/_rr2.length*1e4)/1e4;",
  "      _parts.push({ uid: _isMultiPoly ? uid+'-r'+_ri2 : uid, _hash: _isMultiPoly ? djb2(_hash+'|r'+_ri2+'|'+_rgk) : _hash, lat: _rsy/_rr2.length, lon: _rsx/_rr2.length, verts: _simp(_rr2, true, _ringCaps ? _ringCaps[_ri2] : _capFor(_rr2.length)) });",
  "    }",
  "  } else if (kind === 'polyline') {",
  "    var _isMultiPath = g.paths.length > 1;",
  "    for (var _pi = 0; _pi < g.paths.length; _pi++) {",
  "      var _pp = g.paths[_pi]; var _psx = 0, _psy = 0;",
  "      for (var _pj = 0; _pj < _pp.length; _pj++) { _psx += _pp[_pj][0]; _psy += _pp[_pj][1]; }",
  "      var _pgk = _pp.length+','+Math.round(_psx/_pp.length*1e4)/1e4+','+Math.round(_psy/_pp.length*1e4)/1e4;",
  "      _parts.push({ uid: _isMultiPath ? uid+'-p'+_pi : uid, _hash: _isMultiPath ? djb2(_hash+'|p'+_pi+'|'+_pgk) : _hash, lat: _psy/_pp.length, lon: _psx/_pp.length, verts: _simp(_pp, false, _capFor(_pp.length)) });",
  "    }",
  "  } else {",
  "    _parts.push({ uid: uid, _hash: _hash, lat: g.y || 0, lon: g.x || 0, verts: null });",
  "  }",
  "  for (var _pIdx = 0; _pIdx < _parts.length; _pIdx++) {",
  "    var _pt = _parts[_pIdx]; var lat = _pt.lat, lon = _pt.lon, verts = _pt.verts;",
  "",
  "  function fmtVal(v) {",
  "    if (v == null) return '';",
  "    var n = Number(v);",
  "    if (!isNaN(n) && n > 1e12) {",
  "      var d = new Date(n);",
  "      var utc = d.getTime() + (d.getTimezoneOffset() * 60000);",
  "      var pst = new Date(utc - 28800000);",
  "      var mo = ('0'+(pst.getMonth()+1)).slice(-2);",
  "      var da = ('0'+pst.getDate()).slice(-2);",
  "      var yr = pst.getFullYear();",
  "      var hr = ('0'+pst.getHours()).slice(-2);",
  "      var mi = ('0'+pst.getMinutes()).slice(-2);",
  "      return mo+'/'+da+'/'+yr+' '+hr+':'+mi+' PST';",
  "    }",
  "    if (!isNaN(n) && String(v).indexOf('.') !== -1) return String(Math.round(n));",
  "    return String(v);",
  "  }",
  "  function tmpl(t, attrs) {",
  "    var out = t.replace(/\\{([^}]+)\\}/g, function(m, key) { return fmtVal(attrs[key]); });",
  "    return out.replace(/ *\\| *$/,'').replace(/^ *\\| */,'').replace(/ *\\| *\\| */g,' | ').replace(/  +/g,' ').trim();",
  "  }",
  "",
  "  var callsign = uid;",
  "  if (cls.labelTemplate) callsign = tmpl(cls.labelTemplate, a);",
  "  else if (cls.customLabel) callsign = String(cls.customLabel);",
  "  else if (cfg.style.labelTemplate && String(cfg.style.labelTemplate).trim()) callsign = tmpl(cfg.style.labelTemplate, a);",
  "  else if (cfg.style.customLabel) callsign = String(cfg.style.customLabel);",
  "  else if (cfg.style.labelField && a[cfg.style.labelField] != null) callsign = String(a[cfg.style.labelField]);",
  "  if (cls.labelUpperCase || cfg.style.labelUpperCase) callsign = callsign.toUpperCase();",
  "",
  "  var remarks = '';",
  "  if (cls.remarksTemplate) {",
  "    remarks = tmpl(cls.remarksTemplate, a);",
  "  } else if (cfg.remarksTemplate && String(cfg.remarksTemplate).trim()) {",
  "    // v10.1.54 W1: the CONFIG-level remarksTemplate was written by the configurator and never",
  "    // read here — the chain went class-template -> class-fields -> config-FIELDS, skipping",
  "    // config-TEMPLATE. Any feed that set a template without also setting remarksFields, or",
  "    // without a per-class template on every class, silently shipped empty remarks. Mirrors the",
  "    // callsign precedence above, which does honour cfg.style.labelTemplate.",
  "    remarks = tmpl(cfg.remarksTemplate, a);",
  "  } else {",
  "    var rmkFields = (cls.remarksFields && cls.remarksFields.length) ? cls.remarksFields : (cfg.remarksFields || []);",
  "    if (rmkFields.length) {",
  "      var rp = [];",
  "      for (var k=0;k<rmkFields.length;k++) {",
  "        var fn = rmkFields[k];",
  "        rp.push(fn + ': ' + fmtVal(a[fn]));",
  "      }",
  "      remarks = rp.join(' | ');",
  "    }",
  "  }",
  "",
  "  // v10.1.54 W1: style.centerLabel / class.centerLabel — 'Center label in shape'. The configurator",
  "  // has shipped this dropdown since forever and the engine has NEVER read it (7 refs in",
  "  // configurator.html, 0 here), so ticking it did nothing. ATAK draws a drawn-shape's CENTRE",
  "  // MARKER and labels it from <contact callsign> regardless of labels_on — which is why a",
  "  // perimeter with labels_on=false still puts a named dot in the middle of the map. The only",
  "  // lever is the callsign itself, so drop <contact> on non-point geometry when it is off.",
  "  // Trade-off, deliberately not hidden: the shape then has no name in ATAK's overlay manager.",
  "  // v10.1.54 W1: centerLabel maps to ATAK's <__shapeExtras cpvis> — 'centre point visible'.",
  "  // Captured by having the operator draw two identical shapes with ATAK's Center toggle on and",
  "  // off and send both to the mission: the CoTs differ in exactly one attribute,",
  "  //   ON  -> <__shapeExtras cpvis=\"true\"  editable=\"true\"/>",
  "  //   OFF -> <__shapeExtras cpvis=\"false\" editable=\"true\"/>",
  "  // It has nothing to do with the callsign — an earlier attempt dropped <contact>, which removed",
  "  // the centre marker's LABEL and left the marker, and cost the shape its name in the overlay",
  "  // manager for nothing. Shapes keep their contact.",
  "  var _ctrPt = (cls.centerLabel != null) ? cls.centerLabel : (cfg.style.centerLabel != null ? cfg.style.centerLabel : true);",
  "  var detail = {};",
  "  detail.contact = [{ _attributes: { callsign: callsign } }];",
  "  if (kind !== 'point') detail.__shapeExtras = [{ _attributes: { cpvis: (_ctrPt === false ? 'false' : 'true'), editable: 'true' } }];",
  "  _assignDetail(detail, {",
  "    remarks: remarks,",
  "    labels_on: [{ _attributes: { value: (cls.labelsOn != null ? cls.labelsOn : cfg.style.labelsOn) ? 'true' : 'false' } }]",
  "  });",
  "  // v10.1.54 W1: strokeColor / fillColor / strokeWeight are SHAPE details and must not ride on a",
  "  // marker. strokeStyle was already point-excluded below — the same reasoning applies to the rest,",
  "  // it was just never followed through, and no point feed existed to expose it. Sending shape",
  "  // styling on a b-m-p-s-m appears to make ATAK render it as a shape and ignore <color argb>,",
  "  // which is why every spot map came out white even with the correct colour on the wire.",
  "  if (fStrokeArgb != null && kind !== 'point') detail.strokeColor = [{ _attributes: { value: String(fStrokeArgb) } }];",
  "  // v10.1.54 W1: colour the MARKER. strokeColor/fillColor style a drawn shape; ATAK colours a",
  "  // point from <color argb>, and with no <color> a marker falls back to its default rendering —",
  "  // which for a spot-map point (b-m-p-s-m) is WHITE. Every ArcGIS feed before this one was",
  "  // polygons (CA AIR INTEL, FIRIS, POWER-OUTAGES, NWS zones), so no point feed had ever been",
  "  // asked to carry a class colour and the omission never showed. Full alpha: a marker is not a fill.",
  "  if (kind === 'point' && fStrokeArgb != null) detail.color = [{ _attributes: { argb: String(fStrokeArgb) } }];",
  "  if (!noColor && kind !== 'point') detail.strokeWeight = [{ _attributes: { value: String(fClsWeight) + '.0' } }];",
  "  if (!noColor && kind !== 'point') detail.strokeStyle = [{ _attributes: { value: String(fClsStyle) } }];",
  "  if (fFillArgb != null && kind !== 'point') detail.fillColor = [{ _attributes: { value: String(fFillArgb) } }];",
  "",
  "  // v10.1.54 W1: a Spot Map marker is coloured by its ICON PATH, not by <color argb>. Captured",
  "  // from a real ATAK device via /Marti/api/missions/<name>/changes — a spot map ATAK itself",
  "  // created carries iconsetPath 'COT_MAPPING_SPOTMAP/b-m-p-s-m/-256' alongside color '-256'.",
  "  // <color> only TINTS the icon; with no usericon there is nothing to tint and ATAK draws its",
  "  // default white marker. That is why every spot map came out white while the colour was",
  "  // provably correct on the wire and correctly indexed by TAK. Synthesize the path from the",
  "  // resolved colour unless the class supplies its own icon.",
  "  if (!fIconsetpath && kind === 'point' && fCotType === 'b-m-p-s-m' && fStrokeArgb != null) {",
  "    fIconsetpath = 'COT_MAPPING_SPOTMAP/b-m-p-s-m/' + String(fStrokeArgb);",
  "  }",
  "  if (fIconsetpath && kind === 'point') {",
  "    detail.usericon = [{ _attributes: { iconsetpath: fIconsetpath } }];",
  "  }",
  "",
  "  if (verts) {",
  "    var links = [];",
  "    // verts is already capped to _PT_BUDGET by _simp() — just emit the link points.",
  "    for (var j=0;j<verts.length;j++) links.push({ _attributes: { point: verts[j][1]+','+verts[j][0] } });",
  "    detail.link = links;",
  "  }",
  "",
  "    results.push({",
  "      uid: _pt.uid,",
  "      _hash: _pt._hash,",
  "      _fp: djb2(_fpf + '|' + _pt.uid.slice(uid.length)),",
  "      cot: {",
  "        event: {",
  "          _attributes: {",
  "            version: '2.0', uid: _pt.uid, type: fCotType,",
  "            how: 'h-e',",
  "            time: now.toISOString(),",
  "            start: now.toISOString(),",
  "            stale: stale.toISOString()",
  "          },",
  "          point: { _attributes: { lat: String(lat), lon: String(lon), hae: '9999999.0', ce: '9999999.0', le: '9999999.0' } },",
  "          detail: detail",
  "        }",
  "      }",
  "    });",
  "  } // end parts loop",
  "}",
  "",
  "var lp = layerClass ? (cfg.uidPrefix || 'arcgis') + layerClass.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') + '-' : '';",
  "",
  "// ops #1868: same content, new row id. Some sources rebuild their layer on a timer and number the",
  "// rows again (POWER-OUTAGES: OBJECTID jumps every ~15 min). Every item then looks new: all of them",
  "// are added, and the old ones are deleted 30 min later (the map shows two copies, then the old copies",
  "// vanish). An item whose id is new but whose content (geometry, label, remarks) equals an item that",
  "// vanished in the same poll keeps the old UID, with the old hash, so it is neither added nor deleted.",
  "// _featureFps (uid -> [content fingerprint, hash]) is written by Reconcile with _featureHashes. Any",
  "// error here falls back to the old behaviour. Feeds with stable ids never match: nothing vanishes.",
  "try {",
  "  var _prevFps = flow.get('_featureFps' + (lp ? '_' + lp : '')) || {};",
  "  var _nowUids = {};",
  "  for (var _ni = 0; _ni < results.length; _ni++) _nowUids[results[_ni].uid] = true;",
  "  var _pool = {};",
  "  for (var _pu in _prevFps) {",
  "    if (_nowUids[_pu] || !_prevFps[_pu] || !_prevFps[_pu][0]) continue;",
  "    (_pool[_prevFps[_pu][0]] = _pool[_prevFps[_pu][0]] || []).push(_pu);",
  "  }",
  "  var _nAdopt = 0;",
  "  for (var _ai = 0; _ai < results.length; _ai++) {",
  "    var _ar = results[_ai];",
  "    if (_prevFps[_ar.uid]) continue;",
  "    var _aq = _pool[_ar._fp];",
  "    if (!_aq || _aq.length === 0) continue;",
  "    var _ou = _aq.shift();",
  "    _ar.uid = _ou;",
  "    _ar.cot.event._attributes.uid = _ou;",
  "    _ar._hash = _prevFps[_ou][1];",
  "    _nAdopt++;",
  "  }",
  "  if (_nAdopt > 0) node.warn(cfg.configName + (layerClass ? ' [' + layerClass + ']' : '') + ': ' + _nAdopt + ' item(s) came back with a new row id and the same content; kept their old UID');",
  "} catch (_ae) { node.warn(cfg.configName + ': row-id match skipped: ' + _ae.message); }",
  "node.warn(cfg.configName + (layerClass ? ' [' + layerClass + ']' : '') + ': ' + results.length + ' CoT events built from ' + features.length + ' features');",
  "msg._features = results;",
  "msg._layerPrefix = lp;",
  "msg._config = cfg;",
  "return msg;"
].join('\n');

const FN_COT_TO_XML = [
  "// v10.1.5 W4: pre-built XML (tombstone t-x-d-d ForceDelete) passes straight through.",
  "if (msg._rawCotXml) { msg.payload = Buffer.from(msg._rawCotXml, 'utf8'); return msg; }",
  "var e = msg.payload && msg.payload.event;",
  "if (!e || !e._attributes) return null;",
  "var a = e._attributes;",
  "var p = e.point._attributes;",
  "var d = e.detail || {};",
  "",
  "var xml = '<event version=\"' + a.version + '\" uid=\"' + a.uid + '\" type=\"' + a.type + '\"'",
  "  + ' how=\"' + a.how + '\" time=\"' + a.time + '\" start=\"' + a.start + '\" stale=\"' + a.stale + '\">'",
  "  + '<point lat=\"' + p.lat + '\" lon=\"' + p.lon + '\" hae=\"' + p.hae + '\" ce=\"' + p.ce + '\" le=\"' + p.le + '\"/>'",
  "  + '<detail>';",
  "",
  "if (d.contact && d.contact[0]) xml += '<contact callsign=\"' + d.contact[0]._attributes.callsign + '\"/>';",
  "if (d.remarks != null) xml += '<remarks>' + String(d.remarks).replace(/&/g,'&amp;').replace(/</g,'&lt;') + '</remarks>';",
  "if (d.strokeColor && d.strokeColor[0]) xml += '<strokeColor value=\"' + d.strokeColor[0]._attributes.value + '\"/>';",
  "if (d.strokeWeight && d.strokeWeight[0]) xml += '<strokeWeight value=\"' + d.strokeWeight[0]._attributes.value + '\"/>';",
  "if (d.fillColor && d.fillColor[0]) xml += '<fillColor value=\"' + d.fillColor[0]._attributes.value + '\"/>';",
  "if (d.labels_on && d.labels_on[0]) xml += '<labels_on value=\"' + d.labels_on[0]._attributes.value + '\"/>';",
  "",
  "if (d.link && d.link.length) {",
  "  for (var i = 0; i < d.link.length; i++) {",
  "    var la = d.link[i]._attributes;",
  "    if (la.point) {",
  "      xml += '<link point=\"' + la.point + '\"/>';",
  "    } else if (la.url) {",
  "      xml += '<link url=\"' + la.url.replace(/&/g,'&amp;') + '\"';",
  "      if (la.remarks) xml += ' remarks=\"' + la.remarks.replace(/&/g,'&amp;').replace(/\"/g,'&quot;') + '\"';",
  "      if (la.relation) xml += ' relation=\"' + la.relation + '\"';",
  "      if (la.mime) xml += ' mime=\"' + la.mime + '\"';",
  "      xml += '/>';",
  "    }",
  "  }",
  "}",
  "",
  "// v10.1.54 W1: <color argb> — a MARKER's colour. cot_to_xml builds from an explicit whitelist of",
  "// detail keys, and 'color' was never one of them, so parse_cot's detail.color was generated and",
  "// silently dropped here. That is why spot maps stayed white through three attempts: the colour",
  "// was correct in the CoT JSON at every step and never reached the wire. ATAK pairs it with the",
  "// usericon path (captured from a device: <color argb=\"-16711681\"/> next to",
  "// iconsetpath .../-16711681), so emit it immediately before usericon to match.",
  "// v10.1.54 W1: __shapeExtras carries cpvis (centre point visible). This converter is a",
  "// WHITELIST — see the <color> bug — so a new detail key MUST have a case here or it is",
  "// generated and silently dropped before the wire.",
  "if (d.__shapeExtras && d.__shapeExtras[0]) xml += '<__shapeExtras cpvis=\"' + d.__shapeExtras[0]._attributes.cpvis + '\" editable=\"' + d.__shapeExtras[0]._attributes.editable + '\"/>';",
  "if (d.color && d.color[0]) xml += '<color argb=\"' + d.color[0]._attributes.argb + '\"/>';",
  "if (d.usericon && d.usericon[0]) xml += '<usericon iconsetpath=\"' + d.usericon[0]._attributes.iconsetpath + '\"/>';",
  "if (d.height && d.height[0]) xml += '<height value=\"' + d.height[0]._attributes.value + '\"/>';",
  "if (d.status && d.status[0]) xml += '<status readiness=\"' + d.status[0]._attributes.readiness + '\"/>';",
  "if (d.precisionlocation && d.precisionlocation[0]) xml += '<precisionlocation altsrc=\"' + d.precisionlocation[0]._attributes.altsrc + '\"/>';",
  "if (d._geofence && d._geofence[0]) {",
  "  var gf = d._geofence[0]._attributes;",
  "  xml += '<_geofence elevationMonitored=\"' + gf.elevationMonitored + '\"'",
  "    + ' minElevation=\"' + gf.minElevation + '\"'",
  "    + ' monitor=\"' + gf.monitor + '\"'",
  "    + ' trigger=\"' + gf.trigger + '\"'",
  "    + ' tracking=\"' + gf.tracking + '\"'",
  "    + ' maxElevation=\"' + gf.maxElevation + '\"'",
  "    + ' boundingSphere=\"' + gf.boundingSphere + '\"/>';",
  "}",
  "",
  "if (msg._missionName) {",
  "  xml += '<marti><dest mission=\"' + msg._missionName + '\"/></marti>';",
  "}",
  "// Phase 1B: flow attribution inside <detail>. TAK Server's CoT parser ignores unknown",
  "// elements, so this is a safe no-op for downstream consumers but lets centralized log",
  "// correlation tie each CoT back to a specific Configurator feed even when multiple",
  "// feeds share a cert identity (admin or nodered). The element is <__nodered> with a",
  "// double-underscore prefix to match TAK's convention for proprietary/extension tags.",
  "var _flowName = (msg._config && msg._config.configName) || msg.topic || '';",
  "if (_flowName) {",
  "  var _flowEsc = String(_flowName).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/\"/g,'&quot;');",
  "  xml += '<__nodered flow=\"' + _flowEsc + '\"/>';",
  "}",
  "xml += '</detail></event>\\n';",
  "",
  "msg.payload = Buffer.from(xml, 'utf8');",
  "if (msg.payload.length > 5000) node.warn('CoT ' + a.uid + ': ' + msg.payload.length + ' bytes');",
  "return msg;"
].join('\n');

// ════════════════════════════════════════════════════════════════
//  Per-feed engine tab generator
// ════════════════════════════════════════════════════════════════

function makeEngineTab(feed) {
  const FID = 'flow_eng_' + feed.id;
  const P   = feed.id + '_';

  // Reconcile — stream ALL CoTs via TCP, PUT new UIDs, DELETE stale
  const FN_RECONCILE = [
    "var features = msg._features || [];",
    "var mData = msg.payload;",
    "var cfg = msg._config;",
    "var tak = msg.takSettings;",
    "var topicCfg = cfg.configName || 'unnamed';",
    "msg.topic = topicCfg;",
    "var prefix = msg._layerPrefix || cfg.uidPrefix || 'arcgis';",
    "var arcgisOk = !msg._arcgisStatus || msg._arcgisStatus === 200;",
    "",
    "var existing = {};",
    "try {",
    "  var mission = null;",
    "  if (mData && mData.data) {",
    "    mission = Array.isArray(mData.data) ? mData.data[0] : mData.data;",
    "  }",
    "  if (mission && mission.uids) {",
    "    for (var i=0;i<mission.uids.length;i++) {",
    "      var u = mission.uids[i];",
    "      var uid = (typeof u === 'string') ? u : (u.data || u.uid || u);",
    "      if (typeof uid === 'string') existing[uid] = true;",
    "    }",
    "  }",
    "  if (mission && mission.contents) {",
    "    for (var i=0;i<mission.contents.length;i++) {",
    "      var c = mission.contents[i];",
    "      if (c.data && c.data.uid) existing[c.data.uid] = true;",
    "    }",
    "  }",
    "} catch(e) { node.warn('Could not parse mission contents: ' + e.message); }",
    "",
    "// v10.1.31: snapshot the mission size BEFORE the delete loop prunes 'existing', so the",
    "// reconcile log keeps reporting what the server actually held at poll time (comparable",
    "// with every historical log line).",
    "var nInMission = Object.keys(existing).length;",
    "",
    "var arcgis = {};",
    "for (var i=0;i<features.length;i++) arcgis[features[i].uid] = features[i];",
    "",
    "var host = String(tak.serverUrl || '').replace(/^https?:\\/\\//i, '').replace(/\\/$/, '');",
    "var baseUrl = 'https://' + host + ':' + (tak.missionApiPort || 8443)",
    "  + '/Marti/api/missions/' + encodeURIComponent(cfg.missionName);",
    "var creatorUidRaw = String((cfg && cfg.creatorUid) || (tak && tak.creatorUid) || 'nodered').trim();",
    "var creator = encodeURIComponent(creatorUidRaw);",
    "",
    "var cookie = msg._missionCookie || '';",
    "var bearer = msg._missionBearer || '';",
    "if (!cookie && msg.responseCookies && msg.responseCookies.JSESSIONID && msg.responseCookies.JSESSIONID.value) {",
    "  cookie = 'JSESSIONID=' + String(msg.responseCookies.JSESSIONID.value);",
    "}",
    "if (!cookie && msg.headers && msg.headers['set-cookie']) {",
    "  var sc = msg.headers['set-cookie'];",
    "  if (Array.isArray(sc) && sc.length) {",
    "    var a2 = String(sc[0]).match(/JSESSIONID=([^;]+)/);",
    "    if (a2 && a2[1]) cookie = 'JSESSIONID=' + a2[1];",
    "  } else if (typeof sc === 'string') {",
    "    var b = sc.match(/JSESSIONID=([^;]+)/);",
    "    if (b && b[1]) cookie = 'JSESSIONID=' + b[1];",
    "  }",
    "}",
    "",
    "var hashKey = '_featureHashes' + (msg._layerPrefix ? '_' + msg._layerPrefix : '');",
    "var prevHashes = flow.get(hashKey) || {};",
    "var coldStart = (Object.keys(prevHashes).length === 0);",
    "var newHashes = {};",
    "var nStream = 0, nSkip = 0, nPut = 0, nDel = 0, nSeed = 0, nRefresh = 0;",
    "var newUids = [];",
    "",
    "// v10.1.34: keepalive re-stream. We only stream a feature when it is NEW or CHANGED,",
    "// which is the right call for bandwidth but rots quiet feeds: TAK ages the CoT out of",
    "// its repository while the mission keeps the UID, leaving the mission pointing at shapes",
    "// that no longer exist. Measured on test12 2026-08-13 — POWER-OUTAGES had 273 uids and",
    "// 0 events from GET /Marti/api/missions/<n>/cot, against a healthy CA AIR INTEL at 80/80.",
    "// Symptom is ATAK sitting on the yellow pending-download icon forever; it only bites",
    "// clients that subscribe or re-subscribe, so it stays invisible until someone new joins.",
    "// Perverse property: the QUIETER and better-behaved a feed is, the more likely it breaks.",
    "// So re-stream every UID at least once per REFRESH_MS, spread across polls so a big feed",
    "// does not re-send everything in one burst.",
    "var REFRESH_MS = 6 * 3600000;   // 6h — comfortably inside TAK's CoT retention",
    "var REFRESH_MAX_PER_POLL = 25;  // spread the work; a 273-uid feed refreshes over ~11 polls",
    "var seenKey = '_lastStreamed' + (msg._layerPrefix ? '_' + msg._layerPrefix : '');",
    "var lastStreamed = flow.get(seenKey) || {};",
    "var _nowStream = Date.now();",
    "",
    "for (var uid in arcgis) {",
    "  var feat = arcgis[uid];",
    "  newHashes[uid] = feat._hash || '';",
    "  var changed = (prevHashes[uid] !== newHashes[uid]);",
    "  if (!existing[uid]) { nPut++; newUids.push(uid); }",
    "  // Due for a keepalive? Only for UIDs the mission already holds (a new one is being",
    "  // streamed anyway) and only up to the per-poll cap.",
    "  var _due = (!changed && existing[uid] && !coldStart",
    "              && nRefresh < REFRESH_MAX_PER_POLL",
    "              && (_nowStream - (lastStreamed[uid] || 0)) > REFRESH_MS);",
    "  if (coldStart && existing[uid]) {",
    "    nSeed++;",
    "    // ops #1775: seeded, not streamed in THIS poll (no burst on a cold start). A cold start",
    "    // means the flow context was empty (engine tab rebuilt, or first run), so we cannot know",
    "    // whether the CoT the mission holds still matches the feed's current style (icon, color,",
    "    // class mapping). Leave its keepalive clock at 0 so the normal keepalive path re-sends it",
    "    // from the next poll on, REFRESH_MAX_PER_POLL at a time, instead of after REFRESH_MS.",
    "    lastStreamed[uid] = 0;",
    "  } else if (changed || !existing[uid] || _due) {",
    "    if (_due) { nRefresh++; }",
    "    lastStreamed[uid] = _nowStream;",
    "    nStream++;",
    "    node.send([",
    "      { payload: feat.cot, topic: topicCfg,",
    "        _missionName: cfg.missionName,",
    "        host: host,",
    "        port: Number(cfg.cotStreamPort) || Number(cfg.streamPort) || Number(tak.streamingPort) || Number(tak.streamPort) || 8089 },",
    "      null",
    "    ]);",
    "  } else { nSkip++; }",
    "}",
    "if (Object.keys(newHashes).length > 0) {",
    "  flow.set(hashKey, newHashes);",
    "  // ops #1868: content fingerprints for Parse's row-id match (uid -> [fingerprint, hash]).",
    "  var newFps = {};",
    "  for (var _fi = 0; _fi < features.length; _fi++) { if (features[_fi]._fp) newFps[features[_fi].uid] = [features[_fi]._fp, features[_fi]._hash || '']; }",
    "  flow.set('_featureFps' + (msg._layerPrefix ? '_' + msg._layerPrefix : ''), newFps);",
    "} else if (Object.keys(prevHashes).length > 0) {",
    "  node.warn(topicCfg + ': 0 features from ArcGIS — keeping previous hashes to avoid false churn');",
    "}",
    "// v10.1.34: prune keepalive timestamps for UIDs the source no longer returns, so the",
    "// map cannot grow without bound on a feed with churning UIDs.",
    "for (var _lsu in lastStreamed) { if (!arcgis[_lsu]) delete lastStreamed[_lsu]; }",
    "flow.set(seenKey, lastStreamed);",
    "if (nRefresh > 0) node.warn(topicCfg + ': keepalive re-streamed ' + nRefresh + ' unchanged UID(s) so their CoT cannot age out of the TAK repository');",
    "if (coldStart && nSeed > 0) node.warn(topicCfg + ' cold start: seeded ' + nSeed + ' hashes without re-streaming');",
    "if (coldStart && nSeed === 0) node.warn(topicCfg + ' cold start: no ArcGIS features this poll, nothing to reconcile');",
    "",
    "if (newUids.length > 0) {",
    "  node.send([",
    "    { topic: topicCfg, payload: {},",
    "      _missionCookie: cookie,",
    "      _missionBearer: bearer,",
    "      _putUrl: baseUrl + '/contents?creatorUid=' + creator,",
    "      _putKey: msg._layerPrefix || '',",
    "      _putUids: newUids },",
    "    null",
    "  ]);",
    "}",
    "",
    "// v10.1.5 W4: tombstone map — every reconcile DELETE is recorded and re-broadcast",
    "// as t-x-d-d + <__forcedelete/> (ATAK CotDeleteImporter's unconditional removal)",
    "// on the same stream connection the feed's CoT rides, every poll for 14 days.",
    "// ATAK never reaps stale shapes (CotMarkerRefresher iterates markers only) and",
    "// resync never replays missed REMOVE_CONTENTs, so an EUD offline at DELETE keeps",
    "// the polygon forever without this. Volatile flow context BY DESIGN: loss on",
    "// restart only means less retroactive cleanup, never data loss.",
    "// v10.1.34: the sweep is capped three ways. Measured on test12 2026-08-13: ~11.9k",
    "// ForceDelete CoT every 5 minutes across three feeds (POWER-OUTAGES 11,397 +",
    "// CA AIR INTEL 433 + NWS 27) — roughly 38/sec, sustained, to EVERY connected EUD",
    "// including anything on cellular. Every one of those broadcasts was CORRECT (outages",
    "// genuinely resolve at ~800/day and the TTL pruned properly); it is a volume problem,",
    "// not a correctness one. Three independent reductions:",
    "//   TTL      14d -> 3d. Most EUDs reconnect within a day or two; 14d was generous and",
    "//            it is dwarfed by the feeds' own retention (CA AIR INTEL keeps 72h of data",
    "//            but was nagging about removals for two weeks).",
    "//   BURST    cap per poll, oldest-first, so a huge backlog drains steadily instead of",
    "//            spiking the stream every 5 minutes.",
    "//   RETRIES  a tombstone broadcast MAX_SENDS times has done its job; a device that has",
    "//            not reconnected in that many polls will resync from the mission anyway.",
    "var TOMB_TTL = 3 * 24 * 3600000;",
    "var TOMB_MAX_PER_SWEEP = 250;",
    "var TOMB_MAX_SENDS = 48;",
    "var tombKey = '_tombstones';",
    "var tombSendsKey = '_tombSends';",
    "var tombs = flow.get(tombKey) || {};",
    "var tombSends = flow.get(tombSendsKey) || {};",
    "",
    "// v10.1.31 W2: delete hysteresis. A UID must be absent from MISS_THRESHOLD consecutive",
    "// polls before it is DELETEd or tombstoned. W1 is the primary fix (we no longer get served",
    "// stale CDN copies); this is the backstop for a genuine upstream/network blip. Fleet",
    "// constant, deliberately NOT a per-config knob.",
    "// v10.1.34: TIME-based, not poll-count based. The count version shipped as 3 polls —",
    "// 15 min at the 5-min default, but only 3 min on a 1-min feed. The TFR engine lost 16 of",
    "// 17 live shapes to a 4-minute upstream blip on test12 2026-08-15 for exactly that reason.",
    "// The guarantee must be 'absent for N MINUTES', independent of poll cadence.",
    "var MIN_ABSENCE_MS = 15 * 60000;",
    "var MASS_ABSENCE_MS = 30 * 60000;",
    "var missKey = '_missStreak';",
    "var misses = flow.get(missKey) || {};",
    "var nHeld = 0, nDeferred = 0;",
    "var _nowMiss = Date.now();",
    "// Migrate v10.1.31 state: those values were small counters, these are epoch ms. A stale",
    "// counter read as a timestamp is ~1970 and would delete instantly on the next poll.",
    "for (var _mk in misses) { if (!(misses[_mk] > 1e12)) misses[_mk] = _nowMiss; }",
    "",
    "// v10.1.5 W4: one-time fleet ghost cleanup — operator queued a change-log seed via",
    "// the Configurator; pull every historical REMOVE_CONTENT uid into the tombstone map",
    "// so the sweeper clears ghosts off every device that connects within the window.",
    "var seedQ = global.get('_seedGhostSweep') || {};",
    "if (seedQ[topicCfg] === true) {",
    "  delete seedQ[topicCfg];",
    "  global.set('_seedGhostSweep', seedQ);",
    "  try {",
    "    var _sc, _sk;",
    "    if (_nodeFs.existsSync('/certs/nodered.pem') && _nodeFs.existsSync('/certs/nodered.key')) { _sc = '/certs/nodered.pem'; _sk = '/certs/nodered.key'; }",
    "    else { _sc = '/certs/admin.pem'; _sk = '/certs/admin.key'; }",
    "    var _sco = _nodeFs.existsSync(_sc) ? { cert: _nodeFs.readFileSync(_sc), key: _nodeFs.readFileSync(_sk), passphrase: 'atakatak' } : {};",
    "    var _sro = Object.assign({ hostname: host, port: parseInt(String(tak.missionApiPort || 8443)),",
    "      path: '/Marti/api/missions/' + encodeURIComponent(cfg.missionName) + '/changes?squashed=false',",
    "      method: 'GET', rejectUnauthorized: false, headers: { 'accept': 'application/json' } }, _sco);",
    "    if (bearer) _sro.headers.Authorization = 'Bearer ' + bearer;",
    "    else if (cookie) _sro.headers.Cookie = cookie;",
    "    var _sReq = _nodeHttps.request(_sro, function(_rs) {",
    "      var _bufs = [];",
    "      _rs.on('data', function(d) { _bufs.push(d); });",
    "      _rs.on('end', function() {",
    "        try {",
    "          var _cj = JSON.parse(Buffer.concat(_bufs).toString('utf8'));",
    "          var _chs = (_cj && _cj.data) || [];",
    "          var _t2 = flow.get(tombKey) || {};",
    "          var _nSeed = 0;",
    "          for (var _ci = 0; _ci < _chs.length; _ci++) {",
    "            var _ch = _chs[_ci];",
    "            if (!_ch || _ch.type !== 'REMOVE_CONTENT') continue;",
    "            var _cu = _ch.contentUid || (_ch.details && _ch.details.uid) || null;",
    "            if (!_cu || existing[_cu] || arcgis[_cu] || _t2[_cu]) continue;",
    "            _t2[_cu] = Date.now(); _nSeed++;",
    "          }",
    "          flow.set(tombKey, _t2);",
    "          node.warn(topicCfg + ' ghost-sweep seed: ' + _nSeed + ' historical REMOVE uids queued for ForceDelete (HTTP ' + _rs.statusCode + ')');",
    "        } catch(e) { node.warn(topicCfg + ' ghost-sweep seed parse error: ' + e.message); }",
    "      });",
    "    });",
    "    _sReq.on('error', function(e) { node.warn(topicCfg + ' ghost-sweep seed error: ' + e.message); });",
    "    _sReq.end();",
    "  } catch(e) { node.warn(topicCfg + ' ghost-sweep seed setup error: ' + e.message); }",
    "}",
    "",
    "if (!arcgisOk) {",
    "  node.warn(topicCfg + ': ArcGIS fetch failed (status ' + msg._arcgisStatus + ') - skipping deletes');",
    "} else if (Object.keys(arcgis).length === 0) {",
    "  node.warn(topicCfg + ': 0 features from ArcGIS (status 200) — skipping deletes to protect mission contents');",
    "} else {",
    "  var forcePurge = global.get('_forcePurge') || {};",
    "  var strictMode = (cfg.strictMode !== false);",
    "  var oneShotPurge = forcePurge[topicCfg] === true;",
    "  var isMultiLayerPass = !!msg._layerPrefix;",
    "  // Strict/purge disabled on multi-layer passes — each layer would DELETE sibling layers' UIDs, causing massive churn.",
    "  var cleanOrphans = (strictMode || oneShotPurge) && !isMultiLayerPass;",
    "  if ((strictMode || oneShotPurge) && isMultiLayerPass) {",
    "    node.warn(topicCfg + ' [' + msg._layerPrefix + ']: strict/purge disabled on this multi-layer pass — using prefix-guarded DELETE to protect sibling layers');",
    "  }",
    "  // v10.1.31 W4: magnitude guard. A single poll that claims most of the mission just",
    "  // vanished is a bad answer, not an event — a stale CDN copy, a truncated response, or a",
    "  // config change that narrowed the query (test12 2026-08-13: a TTL cut from 30d to 72h",
    "  // deleted 148 of 148 shapes three minutes later). Require the claim to repeat across",
    "  // MISS_THRESHOLD polls before acting. An explicit one-shot purge still overrides.",
    "  // A mass claim must persist LONGER than an ordinary one — that is the whole difference",
    "  // between W4 and W2. It still converges, so a feed that genuinely empties out is cleaned",
    "  // up; it just takes MASS_MISS_THRESHOLD polls instead of MISS_THRESHOLD.",
    "  var MAG_FRACTION = 0.25;",
    "  var MAG_FLOOR = 5;  // tiny missions must stay able to converge",
    "  var candidates = [];",
    "  for (var uid in existing) {",
    "    var matchesPrefix = (uid.indexOf(prefix) === 0);",
    "    if (!arcgis[uid] && (cleanOrphans || matchesPrefix)) candidates.push(uid);",
    "  }",
    "  var nExisting = Object.keys(existing).length;",
    "  var massDelete = !oneShotPurge && candidates.length > MAG_FLOOR",
    "    && candidates.length > nExisting * MAG_FRACTION;",
    "  var needAbsent = massDelete ? MASS_ABSENCE_MS : MIN_ABSENCE_MS;",
    "",
    "  // ops #64: cap DELETEs per poll. Every DELETE is its own TAK API call, and TAK Server",
    "  // does an LDAP bind + search for the cert user on EVERY call. test12 2026-10-15: a",
    "  // POWER-OUTAGES surge (~1,800 outages, OBJECTIDs reassigned each poll) sent up to 3,100",
    "  // DELETEs a poll, all at once, and whenever that landed on the outpost's hourly",
    "  // bind-cache expiry Authentik ran hundreds of login flows at once and Guard Dog had to",
    "  // restart it. The DELETE path is rate-limited to 1/s, so the cap is what fits in 80%",
    "  // of the poll interval: the queue drains before the next poll instead of growing.",
    "  // Oldest-missing first; the rest keep their streak and are due again next poll.",
    "  var _pollMin = Number(cfg.pollInterval) || 5;",
    "  var DEL_MAX_PER_POLL = Math.max(10, Math.min(250, Math.floor(_pollMin * 60 * 0.8)));",
    "  var due = [];",
    "  for (var ci = 0; ci < candidates.length; ci++) {",
    "    var cuid = candidates[ci];",
    "    if (!misses[cuid]) misses[cuid] = _nowMiss;   // first poll it went missing",
    "    // W2 hysteresis (+ W4's longer bar when the whole pass looks like a mass delete).",
    "    if (!oneShotPurge && (_nowMiss - misses[cuid]) < needAbsent) { nHeld++; continue; }",
    "    due.push(cuid);",
    "  }",
    "  due.sort(function(a, b) { return misses[a] - misses[b]; });",
    "  if (due.length > DEL_MAX_PER_POLL) { nDeferred = due.length - DEL_MAX_PER_POLL; due = due.slice(0, DEL_MAX_PER_POLL); }",
    "",
    "  for (var di = 0; di < due.length; di++) {",
    "    var duid = due[di];",
    "    delete misses[duid];",
    "    nDel++;",
    "    tombs[duid] = Date.now();  // v10.1.5 W4: swept as ForceDelete below + every poll for 14d",
    "    node.send([null, {",
    "      method: 'DELETE',",
    "      url: baseUrl + '/contents?uid=' + encodeURIComponent(duid) + '&creatorUid=' + creator,",
    "      headers: { 'accept': '*/*' },",
    "      _missionCookie: cookie,",
    "      _missionBearer: bearer,",
    "      payload: '',",
    "      topic: topicCfg",
    "    }]);",
    "    // v10.1.31 W3 corollary: 'existing' is the mission read at the START of this poll, so it",
    "    // still lists what we just deleted. Without this, W3's live-shape guard below sees the",
    "    // UID as live and immediately clears the tombstone we just wrote — silently disabling",
    "    // ghost cleanup for exactly the UIDs that need it (field-caught on test12 2026-08-13:",
    "    // 3 DELETEs left the sweep count at 433 instead of 436). Deleted here != live.",
    "    delete existing[duid];",
    "  }",
    "  if (massDelete && nHeld > 0) {",
    "    node.warn(topicCfg + ': MASS-DELETE GUARD — this poll claims ' + candidates.length",
    "      + ' of ' + nExisting + ' mission UIDs are gone; holding ' + nHeld",
    "      + ' until they have been absent ' + (MASS_ABSENCE_MS / 60000) + ' min');",
    "  }",
    "  if (nDeferred > 0) {",
    "    node.warn(topicCfg + ': DELETE cap — sent ' + due.length + ', deferred ' + nDeferred",
    "      + ' to the next poll (max ' + DEL_MAX_PER_POLL + '/poll at 1/s)');",
    "  }",
    "  // Any UID the source still returns clears its streak — a single good poll resets it.",
    "  for (var au in arcgis) { if (misses[au]) delete misses[au]; }",
    "  // Prune streaks for UIDs no longer in the mission at all, so the map cannot grow unbounded.",
    "  for (var mu in misses) { if (!existing[mu]) delete misses[mu]; }",
    "  // A purge cut short by the cap stays armed until it has deleted everything.",
    "  if (oneShotPurge && nDeferred === 0) {",
    "    delete forcePurge[topicCfg];",
    "    global.set('_forcePurge', forcePurge);",
    "    if (isMultiLayerPass) {",
    "      node.warn(topicCfg + ': one-shot purge finished in prefix-guarded mode (multi-layer), DELETED ' + nDel + ' UIDs matching ' + prefix);",
    "    } else {",
    "      node.warn(topicCfg + ': one-shot purge complete, DELETED ' + nDel + ' orphan UIDs');",
    "    }",
    "  }",
    "}",
    "",
    "// v10.1.5 W4: sweep — prune expired tombstones, then broadcast t-x-d-d ForceDelete",
    "// for the live ones on the feed's stream connection (bare broadcast, NO <marti dest>:",
    "// the mission-dest path was observed not to deliver task CoT, 2026-07-20). At most",
    "// once per 45s per flow so multi-layer passes within one poll don't triple-send.",
    "var _now2 = Date.now();",
    "var _lastSweep = flow.get('_tombSweepTs') || 0;",
    "if (_now2 - _lastSweep >= 45000) {",
    "  var sweepUids = [];",
    "  var nRetired = 0;",
    "  for (var tu in tombs) {",
    "    if (_now2 - tombs[tu] > TOMB_TTL) { delete tombs[tu]; delete tombSends[tu]; continue; }",
    "    // v10.1.31 W3: 'came back' must include the mission's own contents, not just this",
    "    // poll's ArcGIS result. Checking arcgis alone let us ForceDelete a UID off every EUD",
    "    // while the mission still held it (CORAZ 2026-08-13, and any multi-layer pass where",
    "    // arcgis carries only one layer's UIDs). This is the last line of defence.",
    "    if (arcgis[tu] || existing[tu]) { delete tombs[tu]; delete tombSends[tu]; continue; }  // never kill a live shape",
    "    // v10.1.34: retire by send-count. Broadcasting the same removal 4,000 times is waste,",
    "    // not safety — a device that has missed 48 consecutive sweeps is not coming back to",
    "    // this stream mid-window, and resyncs from the mission when it does.",
    "    if ((tombSends[tu] || 0) >= TOMB_MAX_SENDS) { nRetired++; continue; }",
    "    sweepUids.push(tu);",
    "  }",
    "  // v10.1.34: oldest-first, then cap the burst. Fresh removals matter most (a device",
    "  // still holding a just-deleted shape), and draining steadily beats a 5-minute spike.",
    "  sweepUids.sort(function(a, b) { return (tombs[a] || 0) - (tombs[b] || 0); });",
    "  var _sweepTotal = sweepUids.length;",
    "  if (sweepUids.length > TOMB_MAX_PER_SWEEP) sweepUids = sweepUids.slice(0, TOMB_MAX_PER_SWEEP);",
    "  if (sweepUids.length > 0) {",
    "    flow.set('_tombSweepTs', _now2);",
    "    var _tIso = new Date(_now2).toISOString();",
    "    var _tStale = new Date(_now2 + 300000).toISOString();",
    "    var _sport = Number(cfg.cotStreamPort) || Number(cfg.streamPort) || Number(tak.streamingPort) || Number(tak.streamPort) || 8089;",
    "    var _xesc = function(s) { return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/\"/g,'&quot;'); };",
    "    for (var si = 0; si < sweepUids.length; si++) {",
    "      var _su = _xesc(sweepUids[si]);",
    "      var _fx = '<event version=\"2.0\" uid=\"fd.' + _su + '\" type=\"t-x-d-d\" how=\"m-g\"'",
    "        + ' time=\"' + _tIso + '\" start=\"' + _tIso + '\" stale=\"' + _tStale + '\">'",
    "        + '<point lat=\"0\" lon=\"0\" hae=\"9999999\" ce=\"9999999\" le=\"9999999\"/>'",
    "        + '<detail><link uid=\"' + _su + '\" relation=\"none\" type=\"none\"/><__forcedelete/></detail></event>\\n';",
    "      node.send([{ _rawCotXml: _fx, topic: topicCfg, host: host, port: _sport }, null]);",
    "      tombSends[sweepUids[si]] = (tombSends[sweepUids[si]] || 0) + 1;",
    "    }",
    "    node.warn(topicCfg + ' tombstone sweep: ' + sweepUids.length + ' ForceDelete broadcast(s)'",
    "      + (_sweepTotal > sweepUids.length ? ' (capped from ' + _sweepTotal + ' due this poll — draining ' + TOMB_MAX_PER_SWEEP + '/poll)' : '')",
    "      + (nRetired > 0 ? ', ' + nRetired + ' retired after ' + TOMB_MAX_SENDS + ' sends' : ''));",
    "  }",
    "}",
    "flow.set(tombKey, tombs);",
    "flow.set(tombSendsKey, tombSends);  // v10.1.34: send-count retirement must persist",
    "flow.set(missKey, misses);  // v10.1.31 W2: streak map must survive to the next poll",
    "",
    "node.warn(topicCfg + ' reconcile: ' + nStream + ' streamed, ' + nSkip + ' unchanged, ' + nPut + ' PUT, ' + nDel + ' DELETE, '",
    "  + (nHeld > 0 ? nHeld + ' held, ' : '')",
    "  + (nDeferred > 0 ? nDeferred + ' deferred, ' : '')",
    "  + Object.keys(arcgis).length + ' ArcGIS, ' + nInMission + ' in mission' + (strictMode ? ' [strict]' : ''));",
    "return null;"
  ].join('\n');

  return [
    // ── Tab ──
    {
      id: FID, type: 'tab',
      label: feed.configName,
      disabled: false,
      info: 'DataSync engine for ' + feed.configName + '. Stream CoT via TCP, PUT UIDs to mission.'
    },

    // ── SA ident (identify TCP connection to TAK Server) ──
    {
      id: P + 'sa_inject', type: 'inject', z: FID,
      name: 'SA ident (startup)',
      props: [{ p: 'payload' }, { p: 'topic', vt: 'str' }],
      repeat: '600', crontab: '',
      once: true, onceDelay: '10',
      topic: 'sa-ident', payload: '', payloadType: 'date',
      x: 180, y: 40, wires: [[P + 'sa_build']]
    },
    {
      id: P + 'sa_build', type: 'function', z: FID,
      name: 'Build SA ident CoT',
      func: [
        "var tak = global.get('tak_settings') || {};",
        "var configs = global.get('arcgis_configs') || [];",
        "var cfg = null;",
        "for (var i = 0; i < configs.length; i++) {",
        "  if (configs[i].configName === '" + feed.configName + "') { cfg = configs[i]; break; }",
        "}",
        "var creatorUid = '';",
        "if (cfg && cfg.creatorUid) creatorUid = String(cfg.creatorUid).trim();",
        "if (!creatorUid && tak.creatorUid) creatorUid = String(tak.creatorUid).trim();",
        "if (!creatorUid) { return null; }",
        "",
        "var now = new Date();",
        "var stale = new Date(now.getTime() + 120000);",
        "msg.payload = {",
        "  event: {",
        "    _attributes: {",
        "      version: '2.0', uid: creatorUid,",
        "      type: 'a-f-G-E-S', how: 'h-g-i-g-o',",
        "      time: now.toISOString(), start: now.toISOString(), stale: stale.toISOString()",
        "    },",
        "    point: { _attributes: { lat: '0', lon: '0', hae: '0', ce: '9999999', le: '9999999' } },",
        "    detail: {",
        "      contact: [{ _attributes: { callsign: creatorUid } }],",
        "      __group: [{ _attributes: { name: 'Purple', role: 'Team Member' } }]",
        "    }",
        "  }",
        "};",
        "return msg;"
      ].join('\n'),
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 400, y: 40, wires: [[P + 'cot_to_xml']]
    },

    // ── Poll timer + config loader ──
    {
      id: P + 'inject', type: 'inject', z: FID,
      name: 'Poll timer (60s base)',
      props: [{ p: 'payload' }, { p: 'topic', vt: 'str' }],
      repeat: '60', crontab: '',
      once: true, onceDelay: '30',
      topic: 'poll', payload: '', payloadType: 'date',
      x: 180, y: 120, wires: [[P + 'load']]
    },
    {
      id: P + 'load', type: 'function', z: FID,
      name: 'Load ' + feed.configName,
      func: [
        "var configs = global.get('arcgis_configs') || [];",
        "var tak = global.get('tak_settings') || {};",
        "var cfg = null;",
        "for (var i = 0; i < configs.length; i++) {",
        "  if (configs[i].configName === '" + feed.configName + "') { cfg = configs[i]; break; }",
        "}",
        "if (!cfg) { return null; }",
        "if (!tak.serverUrl) { tak = Object.assign({}, tak, { serverUrl: tak.takHost || 'host.docker.internal' }); }",
        "var pollKey = '_lastPoll_' + String(cfg.configName || '').replace(/[^A-Za-z0-9]/g, '_');",
        "var lastPoll = global.get(pollKey) || 0;",
        "var now = Date.now();",
        "var intervalMs = ((cfg.pollInterval || 5) * 60000);",
        "if (now - lastPoll < intervalMs) return null;",
        "global.set(pollKey, now);",
        "node.warn('Polling: " + feed.configName + "');",
        "return { payload: cfg, takSettings: tak, topic: '" + feed.configName + "' };"
      ].join('\n'),
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 400, y: 120, wires: [[P + 'build_q']]
    },

    // ── ArcGIS query ──
    {
      id: P + 'build_q', type: 'function', z: FID,
      name: 'Build ArcGIS query',
      _templateKey: 'arcgis.build_query',
      func: FN_BUILD_QUERY,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 180, y: 200, wires: [[P + 'http_ag']]
    },
    {
      id: P + 'http_ag', type: 'http request', z: FID,
      name: 'GET ArcGIS features',
      method: 'GET', ret: 'obj', paytoqs: 'ignore',
      url: '', tls: '', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 400, y: 200, wires: [[P + 'parse']]
    },

    // ── Parse & build CoT ──
    {
      id: P + 'parse', type: 'function', z: FID,
      name: 'Parse & build CoT',
      _templateKey: 'arcgis.parse_cot',
      func: FN_PARSE_COT,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 600, y: 200, wires: [[P + 'build_sub', P + 'build_m']]
    },

    // ── Subscribe ──
    {
      id: P + 'build_sub', type: 'function', z: FID,
      name: 'Build subscribe URL',
      _templateKey: 'shared.build_sub',
      func: [
        "var tak = msg.takSettings;",
        "var cfg = msg._config;",
        "var missionName = cfg.missionName;",
        "var subscribed = global.get('_subscribed') || {};",
        "if (subscribed[missionName]) return null;",
        "subscribed[missionName] = Date.now();",
        "global.set('_subscribed', subscribed);",
        "var host = String(tak.serverUrl || '').replace(/^https?:\\/\\//i, '').replace(/\\/$/, '');",
        "var creatorUid = String((cfg && cfg.creatorUid) || (tak && tak.creatorUid) || 'nodered').trim();",
        "msg.url = 'https://' + host + ':' + (tak.missionApiPort || 8443)",
        "  + '/Marti/api/missions/' + encodeURIComponent(missionName)",
        "  + '/subscription?uid=' + encodeURIComponent(creatorUid);",
        "msg.method = 'PUT';",
        "msg.headers = { 'accept': '*/*', 'Content-Type': 'application/json' };",
        "if (tak && tak.missionBearerToken) {",
        "  msg.headers.Authorization = 'Bearer ' + String(tak.missionBearerToken).trim();",
        "}",
        "msg.payload = '';",
        "node.warn('Subscribing to ' + missionName + ' as ' + creatorUid);",
        "var _tak = tak; var _mn = missionName; var _uid = creatorUid;",
        "setTimeout(function() {",
        "  try {",
        "    // Cert preference: nodered.pem (Phase 1A flat-file user) > admin.pem (fallback).",
        "    // When nodered created the mission itself, it's already MISSION_OWNER; the elevation",
        "    // call is a no-op success. When admin is in use, this re-asserts admin's owner role",
        "    // after the subscribe step downgraded it via defaultRole assignment.",
        "    var _c, _k;",
        "    if (_nodeFs.existsSync('/certs/nodered.pem') && _nodeFs.existsSync('/certs/nodered.key')) {",
        "      _c = '/certs/nodered.pem'; _k = '/certs/nodered.key';",
        "    } else {",
        "      _c = '/certs/admin.pem'; _k = '/certs/admin.key';",
        "    }",
        "    var _co = _nodeFs.existsSync(_c) ? { cert: _nodeFs.readFileSync(_c), key: _nodeFs.readFileSync(_k), passphrase: 'atakatak' } : {};",
        "    var _ro = Object.assign({ hostname: _tak.serverUrl.replace(/^https?:\\/\\//i,'').replace(/\\/$/,''),",
        "      port: parseInt(String(_tak.missionApiPort || 8443)),",
        "      path: '/Marti/api/missions/' + encodeURIComponent(_mn) + '/role?username=' + encodeURIComponent(_uid) + '&clientUid=' + encodeURIComponent(_uid) + '&role=MISSION_OWNER',",
        "      method: 'PUT', rejectUnauthorized: false,",
        "      headers: { 'accept': '*/*', 'Content-Type': 'application/json', 'Content-Length': '0' }",
        "    }, _co);",
        "    if (_tak.missionBearerToken) _ro.headers.Authorization = 'Bearer ' + String(_tak.missionBearerToken).trim();",
        "    var _r = _nodeHttps.request(_ro, function(rs) { node.warn('Elevated ' + _uid + ' to MISSION_OWNER on ' + _mn + ' (HTTP ' + rs.statusCode + ', cert=' + (_c.indexOf('nodered')>=0?'nodered':'admin') + ')'); });",
        "    _r.on('error', function(e) { node.warn('Elevation error: ' + e.message); });",
        "    _r.end();",
        "  } catch(e) { node.warn('Elevation setup error: ' + e.message); }",
        "}, 5000);",
        "return msg;"
      ].join('\n'),
      outputs: 1, timeout: '', noerr: 0,
      initialize: "global.set('_subscribed', {});", finalize: '', libs: [
        { var: '_nodeHttps', module: 'https' },
        { var: '_nodeFs', module: 'fs' }
      ],
      x: 180, y: 300, wires: [[P + 'http_sub']]
    },
    {
      id: P + 'http_sub', type: 'http request', z: FID,
      name: 'Subscribe to mission',
      method: 'use', ret: 'txt', paytoqs: 'ignore',
      url: '', tls: 'tls_tak', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 380, y: 300, wires: [[P + 'fn_elevate']]
    },
    {
      id: P + 'fn_elevate', type: 'function', z: FID,
      name: 'Elevate to MISSION_OWNER',
      _templateKey: 'arcgis.fn_elevate',
      func: [
        "var tak = msg.takSettings;",
        "var cfg = msg._config;",
        "var missionName = cfg.missionName;",
        "var subStatus = msg.statusCode || '?';",
        "// Log subscribe result for diagnostics. Elevation is also handled inline (setTimeout).",
        "// Do NOT clear _subscribed on 5xx — TAK Server returns 500 for re-subscribe on read-only",
        "// missions / already-subscribed users. Clearing would cause retry spam every poll.",
        "if (subStatus === 404) {",
        "  // ops #904: TAK has no mission with this name. The operator has to create it first.",
        "  node.warn('Subscribe ' + missionName + ' HTTP 404: Mission \"' + missionName + '\" does not exist on TAK Server. Create it in TAK Portal (Data Sync feed, Subscriber role).');",
        "} else if (typeof subStatus === 'number' && subStatus >= 400) {",
        "  node.warn('Subscribe ' + missionName + ' HTTP ' + subStatus + ' (already subscribed or read-only — normal)');",
        "}",
        "var host = String(tak.serverUrl || '').replace(/^https?:\\/\\//i, '').replace(/\\/$/, '');",
        "var creatorUid = String((cfg && cfg.creatorUid) || (tak && tak.creatorUid) || 'nodered').trim();",
        "msg.url = 'https://' + host + ':' + (tak.missionApiPort || 8443)",
        "  + '/Marti/api/missions/' + encodeURIComponent(missionName)",
        "  + '/role?username=' + encodeURIComponent(creatorUid)",
        "  + '&clientUid=' + encodeURIComponent(creatorUid)",
        "  + '&role=MISSION_OWNER';",
        "msg.method = 'PUT';",
        "msg.headers = { 'accept': '*/*', 'Content-Type': 'application/json' };",
        "if (tak && tak.missionBearerToken) {",
        "  msg.headers.Authorization = 'Bearer ' + String(tak.missionBearerToken).trim();",
        "}",
        "msg.payload = '';",
        "node.warn('Elevating ' + creatorUid + ' to MISSION_OWNER on ' + missionName + ' (subscribe was HTTP ' + subStatus + ')');",
        "return msg;"
      ].join('\n'),
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 580, y: 300, wires: [[P + 'http_elevate']]
    },
    {
      id: P + 'http_elevate', type: 'http request', z: FID,
      name: 'Set MISSION_OWNER role',
      method: 'use', ret: 'txt', paytoqs: 'ignore',
      url: '', tls: 'tls_tak', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 780, y: 300, wires: [[P + 'debug_sub']]
    },
    {
      id: P + 'debug_sub', type: 'debug', z: FID,
      name: 'Subscribe result',
      active: true, tosidebar: true, console: false, tostatus: true,
      complete: 'true', targetType: 'full',
      statusVal: 'topic', statusType: 'auto',
      x: 980, y: 300, wires: []
    },

    // ── GET mission + Reconcile ──
    {
      id: P + 'build_m', type: 'function', z: FID,
      name: 'Build mission GET URL',
      _templateKey: 'shared.build_m',
      func: [
        "var tak = msg.takSettings;",
        "var cfg = msg._config;",
        "var host = String(tak.serverUrl || '').replace(/^https?:\\/\\//i, '').replace(/\\/$/, '');",
        "function getJsid(m) {",
        "  if (m && m.responseCookies && m.responseCookies.JSESSIONID && m.responseCookies.JSESSIONID.value) {",
        "    return String(m.responseCookies.JSESSIONID.value);",
        "  }",
        "  var sc = m && m.headers && m.headers['set-cookie'];",
        "  if (Array.isArray(sc) && sc.length) {",
        "    var x = String(sc[0]).match(/JSESSIONID=([^;]+)/);",
        "    if (x && x[1]) return x[1];",
        "  }",
        "  if (typeof sc === 'string') {",
        "    var y = sc.match(/JSESSIONID=([^;]+)/);",
        "    if (y && y[1]) return y[1];",
        "  }",
        "  return '';",
        "}",
        "function getBearer(m, tk) {",
        "  if (tk && tk.missionBearerToken) return String(tk.missionBearerToken).trim();",
        "  if (m && m._missionBearer) return String(m._missionBearer).trim();",
        "  return '';",
        "}",
        "msg.url = 'https://' + host + ':' + (tak.missionApiPort || 8443)",
        "  + '/Marti/api/missions/' + encodeURIComponent(cfg.missionName);",
        "var jsid = getJsid(msg);",
        "if (jsid) msg._missionCookie = 'JSESSIONID=' + jsid;",
        "var bearer = getBearer(msg, tak);",
        "if (bearer) msg._missionBearer = bearer;",
        "msg.headers = { 'accept': '*/*' };",
        "if (msg._missionCookie) msg.headers.Cookie = msg._missionCookie;",
        "if (msg._missionBearer) msg.headers.Authorization = 'Bearer ' + msg._missionBearer;",
        "return msg;"
      ].join('\n'),
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 560, y: 320, wires: [[P + 'http_m']]
    },
    {
      id: P + 'http_m', type: 'http request', z: FID,
      name: 'GET mission',
      method: 'GET', ret: 'obj', paytoqs: 'ignore',
      url: '', tls: 'tls_tak', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 740, y: 360, wires: [[P + 'reconcile']]
    },
    {
      id: P + 'reconcile', type: 'function', z: FID,
      name: 'Reconcile (diff)',
      _templateKey: 'arcgis.reconcile',
      func: FN_RECONCILE,
      outputs: 2, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [
        { var: '_nodeHttps', module: 'https' },
        { var: '_nodeFs', module: 'fs' }
      ],
      x: 180, y: 440,
      wires: [[P + 'cot_to_xml', P + 'delay_put'], [P + 'delay_del']]
    },

    // ── CoT -> XML -> Rate limiter -> TCP out (stream to TAK Server) ──
    {
      id: P + 'cot_to_xml', type: 'function', z: FID,
      name: 'CoT JSON -> XML',
      _templateKey: 'shared.cot_to_xml',
      func: FN_COT_TO_XML,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 180, y: 520, wires: [[P + 'rate_stream']]
    },
    {
      id: P + 'rate_stream', type: 'delay', z: FID,
      name: 'Throttle (10/sec)', pauseType: 'rate',
      timeout: '1', timeoutUnits: 'seconds',
      rate: '10', nbRateUnits: '1', rateUnits: 'second',
      randomFirst: '1', randomLast: '5', randomUnits: 'seconds',
      drop: false, allowrate: false, outputs: 1,
      x: 400, y: 520, wires: [[P + 'tcp_out']]
    },
    {
      id: P + 'tcp_out', type: 'tcp out', z: FID,
      name: 'CoT -> TAK :8089',
      host: 'host.docker.internal', port: '8089', beserver: 'client',
      base64: false, end: false, tls: 'tls_tak',
      x: 600, y: 520, wires: []
    },
    {
      id: P + 'catch_stream', type: 'catch', z: FID,
      name: 'Stream errors',
      scope: [P + 'tcp_out'],
      uncaught: false,
      x: 180, y: 580, wires: [[P + 'debug_stream']]
    },
    {
      id: P + 'debug_stream', type: 'debug', z: FID,
      name: 'Stream error',
      active: true, tosidebar: true, console: false, tostatus: true,
      complete: 'true', targetType: 'full',
      statusVal: '', statusType: 'auto',
      x: 400, y: 580, wires: []
    },

    // ── Delay -> PUT new UIDs to mission ──
    {
      id: P + 'delay_put', type: 'delay', z: FID,
      name: 'Wait 30s for cache',
      pauseType: 'delay', timeout: '30', timeoutUnits: 'seconds',
      rate: '1', nbRateUnits: '1', rateUnits: 'second',
      randomFirst: '1', randomLast: '5', randomUnits: 'seconds',
      drop: false, allowrate: false, outputs: 1,
      x: 400, y: 440, wires: [[P + 'build_put']]
    },
    {
      id: P + 'build_put', type: 'function', z: FID,
      name: 'Build PUT UIDs',
      _templateKey: 'shared.build_put',
      func: [
        "var uids = msg._putUids || [];",
        "if (!msg._putUrl || uids.length === 0) return null;",
        "// Chunk large PUTs: TAK Server 500s on a single multi-MB mission-contents PUT.",
        "// ~140 UIDs (POWER-OUTAGES) is the largest single PUT proven good in the field.",
        "// v10.1.25 R4: chunk size is ADAPTIVE per tab. TAK 5.7 rolls back a WHOLE",
        "// contents-PUT (silent NPE -> 500 code 6) if ANY uid in it has no CoT in the",
        "// repository, so log_action halves _putChunkSize on a failed batch (floor 1,",
        "// where the bad uid gets named) and doubles it back on success (cap 100).",
        "var CHUNK = flow.get('_putChunkSize') || 100;",
        "// ops #64: one PUT chain per tab. Once the chunk size has shrunk to 1, a 1,800-uid",
        "// delta is a 90-minute chain at 3s spacing, and every 5-min poll started another on",
        "// top (test12 2026-10-15: up to ~15 chains, each PUT an LDAP lookup in TAK Server).",
        "// A newer poll recomputes the full delta, so it supersedes any chain still running.",
        "// Keyed per layer: a multi-layer poll sends one PUT per layer, and those must not",
        "// cancel each other.",
        "var genKey = '_putGen' + (msg._putKey ? '_' + msg._putKey : '');",
        "var gen = (flow.get(genKey) || 0) + 1;",
        "flow.set(genKey, gen);",
        "var headers = { 'accept': '*/*', 'Content-Type': 'application/json' };",
        "if (msg._missionCookie) headers.Cookie = msg._missionCookie;",
        "if (msg._missionBearer) headers.Authorization = 'Bearer ' + msg._missionBearer;",
        "if (uids.length <= CHUNK) {",
        "  msg.method = 'PUT';",
        "  msg.url = msg._putUrl;",
        "  msg.headers = headers;",
        "  msg.payload = { uids: uids };",
        "  msg._isBatchPut = true; msg._sentUids = uids;",
        "  node.warn(msg.topic + ' PUT -> ' + uids.length + ' UIDs -> ' + msg.url);",
        "  return msg;",
        "}",
        "// Large delta (e.g. cold-start seed of a nationwide feed): split into chunks",
        "// fired SEQUENTIALLY. TAK's mission-content write is delete-then-insert on",
        "// mission_uid; overlapping PUTs to the same mission race the mission_uid_pkey",
        "// constraint -> 500. The 3s spacing keeps ~one PUT in flight at a time.",
        "// setTimeout is the function node's managed timer (auto-cleared on redeploy).",
        "var url = msg._putUrl, topic = msg.topic;",
        "var total = Math.ceil(uids.length / CHUNK);",
        "node.warn(topic + ' PUT -> ' + uids.length + ' UIDs in ' + total + ' chunks of <=' + CHUNK + ' -> ' + url);",
        "var pos = 0, idx = 0;",
        "function fire() {",
        "  if (flow.get(genKey) !== gen) {",
        "    node.warn(topic + ' PUT chain superseded by a newer poll after ' + idx + ' of ' + total + ' chunks');",
        "    return;",
        "  }",
        "  // ops #904: the first chunk of every poll still goes out (it is how the feed notices the",
        "  // mission was created); once TAK has answered 404 for this mission, the rest would only",
        "  // repeat the same 404, so stop the chain. log_action sets and clears the flag.",
        "  if (idx > 0) {",
        "    var mm = /\\/missions\\/([^\\/?#]+)/.exec(String(url));",
        "    var mname = '';",
        "    if (mm) { try { mname = decodeURIComponent(mm[1]); } catch (e) { mname = mm[1]; } }",
        "    if (mname && (flow.get('_missionMissing') || {})[mname]) {",
        "      node.warn(topic + ' PUT chain stopped after ' + idx + ' of ' + total + ' chunks: mission \"' + mname + '\" does not exist on TAK Server');",
        "      return;",
        "    }",
        "  }",
        "  var chunk = uids.slice(pos, pos + CHUNK);",
        "  pos += CHUNK; idx++;",
        "  node.send({",
        "    method: 'PUT', url: url, headers: headers,",
        "    payload: { uids: chunk }, topic: topic,",
        "    _putChunk: idx, _putChunkTotal: total,",
        "    _isBatchPut: true, _sentUids: chunk",
        "  });",
        "  if (pos < uids.length) setTimeout(fire, 3000);",
        "}",
        "fire();",
        "return null;"
      ].join('\n'),
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 600, y: 440, wires: [[P + 'http_action']]
    },

    // ── Mission API (PUT/DELETE) ──
    {
      id: P + 'http_action', type: 'http request', z: FID,
      name: 'Mission API (PUT/DELETE)',
      method: 'use', ret: 'txt', paytoqs: 'body',
      url: '', tls: 'tls_tak', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 800, y: 440, wires: [[P + 'log_action']]
    },
    {
      // v10.1.25 R1: rate mode, NOT a fixed delay — 'delay' shifted every DELETE by the
      // same 1s so N deletes still fired concurrently and raced TAK's delete-then-reinsert
      // mission_uid collection rewrite (duplicate mission_uid_pkey -> 500). 1 msg/sec
      // keeps at most one mission write in flight. Delay nodes are not template-synced:
      // existing engine tabs pick this up on the next config save / tab regeneration.
      id: P + 'delay_del', type: 'delay', z: FID,
      name: 'Rate limit 1/s', pauseType: 'rate', timeout: '1', timeoutUnits: 'seconds',
      rate: '1', nbRateUnits: '1', rateUnits: 'second',
      randomFirst: '1', randomLast: '5', randomUnits: 'seconds',
      drop: false, allowrate: false, outputs: 1,
      x: 600, y: 490, wires: [[P + 'http_action']]
    },
    {
      id: P + 'log_action', type: 'function', z: FID,
      name: 'Log API result',
      _templateKey: 'shared.log_action',
      func: [
        "var code = msg.statusCode || '?';",
        "var method = msg.method || '?';",
        "var feed = msg.topic || 'unknown';",
        "var ok = (code >= 200 && code < 300);",
        "var label = feed + ' ' + method + ' -> ' + code + (ok ? ' OK' : ' FAIL');",
        "if (!ok) {",
        "  var body = (typeof msg.payload === 'string') ? msg.payload.substring(0, 200) : '';",
        "  node.warn(label + (body ? ' - ' + body : ''));",
        "} else {",
        "  node.warn(label);",
        "}",
        "// ops #904: the feed's TAK mission does not exist (nobody created it in TAK Portal).",
        "// TAK answers every mission write with 404. That is not a bad uid: do not shrink the",
        "// chunk, and name the real cause (once an hour per mission, not once per chunk).",
        "var mm = /\\/missions\\/([^\\/?#]+)/.exec(String(msg.url || msg.responseUrl || ''));",
        "var mission = '';",
        "if (mm) { try { mission = decodeURIComponent(mm[1]); } catch (e) { mission = mm[1]; } }",
        "var gone = flow.get('_missionMissing') || {};",
        "if (msg._isBatchPut && method === 'PUT' && mission) {",
        "  if (code === 404) {",
        "    var nowMs = Date.now();",
        "    if (!gone[mission] || (nowMs - gone[mission]) > 3600000) {",
        "      gone[mission] = nowMs;",
        "      flow.set('_missionMissing', gone);",
        "      node.warn(feed + ': Mission \"' + mission + '\" does not exist on TAK Server. Create it in TAK Portal (Data Sync feed, Subscriber role).');",
        "    }",
        "    return msg;",
        "  }",
        "  if (gone[mission]) {",
        "    // Any answer but 404 (even a 500 for a uid with no CoT) proves the mission exists now.",
        "    delete gone[mission];",
        "    flow.set('_missionMissing', gone);",
        "    node.warn(feed + ': Mission \"' + mission + '\" now exists on TAK Server; writes resumed');",
        "  }",
        "}",
        "// v10.1.25 R4: adaptive chunk feedback — TAK 5.7 rejects an entire contents-PUT",
        "// when ANY uid in it lacks a CoT in the repository; shrink toward 1 so one bad",
        "// uid can't starve the whole feed (the next poll re-PUTs whatever is missing).",
        "if (msg._isBatchPut && method === 'PUT') {",
        "  var cur = flow.get('_putChunkSize') || 100;",
        "  if (!ok) {",
        "    if (cur > 1) {",
        "      var next = Math.max(1, Math.floor(cur / 2));",
        "      flow.set('_putChunkSize', next);",
        "      node.warn(feed + ': batch PUT failed — shrinking PUT chunk ' + cur + ' -> ' + next + ' for next poll (isolating a uid TAK rejects)');",
        "    } else {",
        "      var bad = (msg._sentUids && msg._sentUids[0]) || '?';",
        "      node.warn(feed + ': uid ' + bad + ' rejected by TAK (500 at chunk=1 — likely no CoT in repository); skipped this cycle');",
        "    }",
        "  } else if (cur < 100) {",
        "    var up = Math.min(100, cur * 2);",
        "    flow.set('_putChunkSize', up);",
        "    node.warn(feed + ': PUT healthy — chunk size restored ' + cur + ' -> ' + up);",
        "  }",
        "}",
        "return msg;"
      ].join('\n'),
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 960, y: 440, wires: [[]]
    }
  ];
}

// KML Network Link → same downstream as ArcGIS (parse_cot, reconcile, TCP)
const FN_KML_BUILD_URL = [
  "var cfg = msg.payload;",
  "if (!cfg || cfg.sourceType !== 'kml') { return null; }",
  "msg._config = cfg;",
  "msg.takSettings = msg.takSettings || {};",
  "var u = (cfg.source && cfg.source.networkLinkUrl) ? String(cfg.source.networkLinkUrl).trim() : '';",
  "if (!u) { node.warn((cfg.configName || 'KML') + ': No network link URL'); return null; }",
  "msg.url = u;",
  "msg.method = 'GET';",
  "msg.headers = { Accept: 'application/vnd.google-earth.kml+xml, application/xml, text/xml, */*' };",
  "return msg;"
].join('\n');

/** Check for NetworkLink in the fetched KML — no require(), pure sync.
 *  Output 1: has NetworkLink → go to hr_kml_inner
 *  Output 2: no NetworkLink  → go straight to parse_kml
 */
const FN_KML_CHECK_NL = [
  "var sc = msg.statusCode || 200;",
  "var cfg = msg._config;",
  "if (sc >= 400) {",
  "  node.warn((cfg && cfg.configName || 'KML') + ': HTTP ' + sc + ' fetching KML');",
  "  msg.payload = { features: [] };",
  "  msg._arcgisStatus = sc;",
  "  return [null, msg];",
  "}",
  "var xml = typeof msg.payload === 'string' ? msg.payload",
  "  : (Buffer.isBuffer(msg.payload) ? msg.payload.toString('utf8') : String(msg.payload || ''));",
  "var nlm = xml.match(/<NetworkLink[\\s\\S]*?<\\/NetworkLink>/i);",
  "if (nlm) {",
  "  var hm = nlm[0].match(/<href[^>]*>([\\s\\S]*?)<\\/href>/i);",
  "  var href = hm ? hm[1].replace(/<[^>]+>/g,'').trim() : '';",
  "  if (href) {",
  "    var base = (cfg && cfg.source && cfg.source.networkLinkUrl) ? cfg.source.networkLinkUrl : '';",
  "    if (/^https?:\\/\\//i.test(href)) { msg.url = href; }",
  "    else if (href.indexOf('//') === 0) { msg.url = (base.match(/^https?:/i) || ['http:'])[0] + href; }",
  "    else { try { msg.url = new URL(href, base).href; } catch(e) { msg.url = href; } }",
  "    msg.method = 'GET';",
  "    msg.headers = { Accept: 'application/vnd.google-earth.kml+xml, application/xml, text/xml, */*' };",
  "    msg.payload = null;",
  "    return [msg, null];",
  "  }",
  "}",
  "return [null, msg];"
].join('\n');

/** Pure synchronous KML → Feature JSON — no require(), no async, no network. */
const FN_KML_TO_FEATURES = [
  "var cfg = msg._config;",
  "var sc = msg.statusCode || 200;",
  "",
  "function xmlFromPayload(p) {",
  "  if (typeof p === 'string') return p;",
  "  if (Buffer.isBuffer(p)) return p.toString('utf8');",
  "  if (p && typeof p === 'object' && p.data) return Buffer.from(p.data).toString('utf8');",
  "  return String(p || '');",
  "}",
  "",
  "function decodeXmlText(s) {",
  "  if (!s) return '';",
  "  return String(s).replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&amp;/g,'&').replace(/&quot;/g,'\"').replace(/&#39;/g, String.fromCharCode(39)).replace(/&nbsp;/g,' ').trim();",
  "}",
  "",
  "function parseHtmlAttrTable(html) {",
  "  var out = {};",
  "  if (!html || html.indexOf('<td') < 0) return out;",
  "  var re = /<td[^>]*>([\\s\\S]*?)<\\/td>\\s*<td[^>]*>([\\s\\S]*?)<\\/td>/gi;",
  "  var m;",
  "  while ((m = re.exec(html)) !== null) {",
  "    var k = m[1].replace(/<[^>]+>/g,'').replace(/&nbsp;/g,' ').trim();",
  "    var v = m[2].replace(/<[^>]+>/g,'').trim();",
  "    k = decodeXmlText(k);",
  "    v = decodeXmlText(v);",
  "    if (/^<Null>$/i.test(v) || v === '<Null>') v = '';",
  "    if (k) out[k] = v;",
  "  }",
  "  return out;",
  "}",
  "",
  "function parseExtendedData(block) {",
  "  var out = {};",
  "  var em = block.match(/<ExtendedData[^>]*>([\\s\\S]*?)<\\/ExtendedData>/i);",
  "  if (!em) return out;",
  "  var inner = em[1];",
  "  var re = /<SimpleData[^>]*name=[\"']([^\"']*)[\"'][^>]*>([\\s\\S]*?)<\\/SimpleData>/gi;",
  "  var m;",
  "  while ((m = re.exec(inner)) !== null) {",
  "    var k = decodeXmlText(m[1]);",
  "    var v = decodeXmlText(m[2].replace(/<[^>]+>/g,''));",
  "    if (k) out[k] = v;",
  "  }",
  "  re = /<Data[^>]*name=[\"']([^\"']*)[\"'][^>]*>[\\s\\S]*?<value>([\\s\\S]*?)<\\/value>/gi;",
  "  while ((m = re.exec(inner)) !== null) {",
  "    var k2 = decodeXmlText(m[1]);",
  "    var v2 = decodeXmlText(m[2].replace(/<[^>]+>/g,''));",
  "    if (k2) out[k2] = v2;",
  "  }",
  "  return out;",
  "}",
  "",
  "function buildAttributes(block, placemarkName, oid) {",
  "  var dm = block.match(/<description[^>]*>([\\s\\S]*?)<\\/description>/i);",
  "  var descRaw = dm ? dm[1] : '';",
  "  var ext = parseExtendedData(block);",
  "  var table = parseHtmlAttrTable(descRaw);",
  "  var attrs = {};",
  "  var k;",
  "  for (k in ext) attrs[k] = ext[k];",
  "  for (k in table) attrs[k] = table[k];",
  "  attrs.name = placemarkName;",
  "  attrs.OBJECTID = oid;",
  "  if (attrs.description == null || attrs.description === '') {",
  "    attrs.description = descRaw.replace(/<[^>]+>/g,' ').replace(/\\s+/g,' ').trim();",
  "  }",
  "  return attrs;",
  "}",
  "",
  "function parsePlacemarks(xml) {",
  "  var features = [];",
  "  var re = /<Placemark([^>]*)>([\\s\\S]*?)<\\/Placemark>/gi;",
  "  var m;",
  "  var oid = 0;",
  "  while ((m = re.exec(xml)) !== null) {",
  "    var block = m[2];",
  "    var name = 'Placemark';",
  "    var nm = block.match(/<name[^>]*>([\\s\\S]*?)<\\/name>/i);",
  "    if (nm) name = nm[1].replace(/<[^>]+>/g,'').trim() || name;",
  "    var attrs = buildAttributes(block, name, oid);",
  "    var pt = block.match(/<Point[^>]*>[\\s\\S]*?<coordinates[^>]*>\\s*([^<]+)\\s*<\\/coordinates>/i);",
  "    if (pt) {",
  "      var parts = pt[1].trim().split(/[\\s,]+/);",
  "      var lon = parseFloat(parts[0]), lat = parseFloat(parts[1]);",
  "      if (!isNaN(lat) && !isNaN(lon))",
  "        features.push({ attributes: attrs, geometry: { x: lon, y: lat } });",
  "      oid++;",
  "      continue;",
  "    }",
  "    // Collect ALL <Polygon> outer rings — handles both single <Polygon> and",
  "    // <MultiGeometry> placemarks with multiple <Polygon> children.",
  "    var polyRe = /<Polygon[^>]*>[\\s\\S]*?<\\/Polygon>/gi;",
  "    var pm;",
  "    var rings = [];",
  "    while ((pm = polyRe.exec(block)) !== null) {",
  "      var ob = pm[0].match(/<outerBoundaryIs>[\\s\\S]*?<coordinates[^>]*>\\s*([^<]+)\\s*<\\/coordinates>/i);",
  "      if (ob) {",
  "        var ring = [];",
  "        ob[1].trim().split(/\\s+/).forEach(function(pair) {",
  "          var p = pair.split(',');",
  "          if (p.length >= 2) ring.push([parseFloat(p[0]), parseFloat(p[1])]);",
  "        });",
  "        if (ring.length) rings.push(ring);",
  "      }",
  "    }",
  "    if (rings.length) {",
  "      features.push({ attributes: attrs, geometry: { rings: rings } });",
  "      oid++;",
  "      continue;",
  "    }",
  "    // Collect ALL <LineString> paths — handles <MultiGeometry> with multiple paths.",
  "    var lsRe = /<LineString[^>]*>[\\s\\S]*?<coordinates[^>]*>\\s*([^<]+)\\s*<\\/coordinates>/gi;",
  "    var paths = [];",
  "    while ((pm = lsRe.exec(block)) !== null) {",
  "      var path = [];",
  "      pm[1].trim().split(/\\s+/).forEach(function(pair) {",
  "        var p = pair.split(',');",
  "        if (p.length >= 2) path.push([parseFloat(p[0]), parseFloat(p[1])]);",
  "      });",
  "      if (path.length) paths.push(path);",
  "    }",
  "    if (paths.length) {",
  "      features.push({ attributes: attrs, geometry: { paths: paths } });",
  "      oid++;",
  "    }",
  "  }",
  "  return features;",
  "}",
  "",
  "if (sc >= 400) {",
  "  node.warn((cfg && cfg.configName || 'KML') + ': HTTP ' + sc);",
  "  msg.payload = { features: [] };",
  "  msg._arcgisStatus = sc;",
  "  return msg;",
  "}",
  "var xml = xmlFromPayload(msg.payload);",
  "var feats = parsePlacemarks(xml);",
  "msg.payload = { features: feats };",
  "msg._arcgisStatus = 200;",
  "msg._layerName = '';",
  "return msg;"
].join('\n');

/** ArcGIS engine tab, then swap query chain for KML GET + parse (shared parse_cot / reconcile). */
function makeKmlEngineTab(feed) {
  const nodes = makeEngineTab(feed);
  const P = feed.id + '_';
  const FID = 'flow_eng_' + feed.id;
  const tab = nodes.find(function(n) { return n.type === 'tab'; });
  if (tab) {
    tab.info = 'KML Network Link engine for ' + feed.configName + '. Fetch KML, stream CoT via TCP, sync to mission.';
  }
  nodes.forEach(function(n) {
    if (n.id !== P + 'load') return;
    n.func = [
      "var configs = global.get('arcgis_configs') || [];",
      "var tak = global.get('tak_settings') || {};",
      "var cfg = null;",
      "for (var i = 0; i < configs.length; i++) {",
      "  if (configs[i].configName === '" + feed.configName + "') { cfg = configs[i]; break; }",
      "}",
      "if (!cfg) { return null; }",
      "if (cfg.sourceType !== 'kml') { return null; }",
      "if (!tak.serverUrl) { tak = Object.assign({}, tak, { serverUrl: tak.takHost || 'host.docker.internal' }); }",
      "var nl = (cfg.source && cfg.source.networkLinkUrl) ? String(cfg.source.networkLinkUrl).trim() : '';",
      "if (!nl) { node.warn('" + feed.configName + ": No KML network link URL'); return null; }",
      "var pollKey = '_lastPoll_' + String(cfg.configName || '').replace(/[^A-Za-z0-9]/g, '_');",
      "var lastPoll = global.get(pollKey) || 0;",
      "var now = Date.now();",
      "var intervalMs = ((cfg.pollInterval || 5) * 60000);",
      "if (now - lastPoll < intervalMs) return null;",
      "global.set(pollKey, now);",
      "node.warn('Polling KML: " + feed.configName + "');",
      "return { payload: cfg, takSettings: tak, topic: '" + feed.configName + "' };"
    ].join('\n');
    n.wires = [[P + 'build_kml']];
  });
  const iq = nodes.findIndex(function(n) { return n.id === P + 'build_q'; });
  if (iq < 0) return nodes;
  const kmlChain = [
    {
      id: P + 'build_kml', type: 'function', z: FID,
      name: 'Build KML URL',
      _templateKey: 'kml.build_url',
      func: FN_KML_BUILD_URL,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 180, y: 200, wires: [[P + 'http_kml']]
    },
    {
      id: P + 'http_kml', type: 'http request', z: FID,
      name: 'GET KML',
      method: 'use', ret: 'txt', paytoqs: 'ignore',
      url: '', tls: '', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 380, y: 200, wires: [[P + 'check_nl']]
    },
    {
      id: P + 'check_nl', type: 'function', z: FID,
      name: 'Check NetworkLink',
      _templateKey: 'kml.check_nl',
      func: FN_KML_CHECK_NL,
      outputs: 2, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 560, y: 200,
      wires: [[P + 'http_kml_inner'], [P + 'parse_kml']]
    },
    {
      id: P + 'http_kml_inner', type: 'http request', z: FID,
      name: 'GET inner KML',
      method: 'use', ret: 'txt', paytoqs: 'ignore',
      url: '', tls: '', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 760, y: 160, wires: [[P + 'parse_kml']]
    },
    {
      id: P + 'parse_kml', type: 'function', z: FID,
      name: 'KML to Feature JSON',
      _templateKey: 'kml.xml_to_features',
      func: FN_KML_TO_FEATURES,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 960, y: 200, wires: [[P + 'parse']]
    }
  ];
  nodes.splice(iq, 2, kmlChain[0], kmlChain[1], kmlChain[2], kmlChain[3], kmlChain[4]);
  return nodes;
}

// ════════════════════════════════════════════════════════════════
//  GeoJSON link engine tab (ops #1366) — same downstream as ArcGIS/KML
//  (Parse & build CoT, reconcile, TCP stream, mission PUT/DELETE). Only the source half differs:
//  Build GeoJSON URL → GET (text) → GeoJSON to Feature JSON → shared Parse & build CoT.
// ════════════════════════════════════════════════════════════════
const FN_GEOJSON_BUILD_URL = [
  "var cfg = msg.payload;",
  "if (!cfg || cfg.sourceType !== 'geojson') { return null; }",
  "msg._config = cfg;",
  "msg.takSettings = msg.takSettings || {};",
  "var u = (cfg.source && cfg.source.geojsonUrl) ? String(cfg.source.geojsonUrl).trim() : '';",
  "if (!u) { node.warn((cfg.configName || 'GeoJSON') + ': No GeoJSON link'); return null; }",
  "msg.url = u;",
  "msg.method = 'GET';",
  "msg.headers = { Accept: 'application/geo+json, application/json, */*' };",
  "return msg;"
].join('\n');

/** Pure synchronous GeoJSON text → ArcGIS-style Feature JSON. A bad answer must NEVER read as
 *  "the feed is now empty" (that would delete the mission contents): errors set statusCode 502, and
 *  the shared reconcile skips deletes for any non-200 status or for 0 features. */
const FN_GEOJSON_TO_FEATURES = [
  "var cfg = msg._config;",
  "var sc = msg.statusCode || 200;",
  "if (sc >= 400) {",
  "  node.warn((cfg && cfg.configName || 'GeoJSON') + ': HTTP ' + sc + ' fetching GeoJSON');",
  "  msg.payload = { features: [] };",
  "  msg._arcgisStatus = sc;",
  "  return msg;",
  "}",
  GJ_CONVERT_SRC,
  GJ_FILTER_SRC,
  "var r = gjConvert(msg.payload);",
  "if (r.error) {",
  "  node.warn((cfg && cfg.configName || 'GeoJSON') + ': ' + r.error);",
  "  msg.payload = { features: [] };",
  "  msg.statusCode = 502;",
  "  msg._arcgisStatus = 502;",
  "  return msg;",
  "}",
  "if (r.badCoords) node.warn((cfg && cfg.configName || 'GeoJSON') + ': ' + r.badCoords + ' coordinate(s) outside longitude/latitude range were skipped');",
  "var kept = gjFilter(r.features, cfg && cfg.filter);",
  "if (kept.length !== r.features.length) node.warn((cfg && cfg.configName || 'GeoJSON') + ': source filter kept ' + kept.length + ' of ' + r.features.length + ' item(s)');",
  "msg.payload = { features: kept };",
  "msg._arcgisStatus = 200;",
  "msg._layerName = '';",
  "return msg;"
].join('\n');

/** ArcGIS engine tab, then swap query chain for GeoJSON GET + convert (shared parse_cot / reconcile). */
function makeGeoJsonEngineTab(feed) {
  const nodes = makeEngineTab(feed);
  const P = feed.id + '_';
  const FID = 'flow_eng_' + feed.id;
  const tab = nodes.find(function(n) { return n.type === 'tab'; });
  if (tab) {
    tab.info = 'GeoJSON link engine for ' + feed.configName + '. Fetch GeoJSON, stream CoT via TCP, sync to mission.';
  }
  nodes.forEach(function(n) {
    if (n.id !== P + 'load') return;
    n.func = [
      "var configs = global.get('arcgis_configs') || [];",
      "var tak = global.get('tak_settings') || {};",
      "var cfg = null;",
      "for (var i = 0; i < configs.length; i++) {",
      "  if (configs[i].configName === '" + feed.configName + "') { cfg = configs[i]; break; }",
      "}",
      "if (!cfg) { return null; }",
      "if (cfg.sourceType !== 'geojson') { return null; }",
      "if (!tak.serverUrl) { tak = Object.assign({}, tak, { serverUrl: tak.takHost || 'host.docker.internal' }); }",
      "var gl = (cfg.source && cfg.source.geojsonUrl) ? String(cfg.source.geojsonUrl).trim() : '';",
      "if (!gl) { node.warn('" + feed.configName + ": No GeoJSON link'); return null; }",
      "var pollKey = '_lastPoll_' + String(cfg.configName || '').replace(/[^A-Za-z0-9]/g, '_');",
      "var lastPoll = global.get(pollKey) || 0;",
      "var now = Date.now();",
      "var intervalMs = ((cfg.pollInterval || 5) * 60000);",
      "if (now - lastPoll < intervalMs) return null;",
      "global.set(pollKey, now);",
      "node.warn('Polling GeoJSON: " + feed.configName + "');",
      "return { payload: cfg, takSettings: tak, topic: '" + feed.configName + "' };"
    ].join('\n');
    n.wires = [[P + 'build_gj']];
  });
  const iq = nodes.findIndex(function(n) { return n.id === P + 'build_q'; });
  if (iq < 0) return nodes;
  const gjChain = [
    {
      id: P + 'build_gj', type: 'function', z: FID,
      name: 'Build GeoJSON URL',
      _templateKey: 'geojson.build_url',
      func: FN_GEOJSON_BUILD_URL,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 180, y: 200, wires: [[P + 'http_gj']]
    },
    {
      id: P + 'http_gj', type: 'http request', z: FID,
      name: 'GET GeoJSON',
      method: 'use', ret: 'txt', paytoqs: 'ignore',
      url: '', tls: '', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 380, y: 200, wires: [[P + 'parse_gj']]
    },
    {
      id: P + 'parse_gj', type: 'function', z: FID,
      name: 'GeoJSON to Feature JSON',
      _templateKey: 'geojson.to_features',
      func: FN_GEOJSON_TO_FEATURES,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 600, y: 200, wires: [[P + 'parse']]
    }
  ];
  nodes.splice(iq, 2, gjChain[0], gjChain[1], gjChain[2]);
  return nodes;
}

// ════════════════════════════════════════════════════════════════
//  Per-feed TFR engine tab generator
// ════════════════════════════════════════════════════════════════

const FN_TFR_FILTER_SPLIT = [
  "var tfrs = msg.payload || [];",
  "var cfg = msg._config;",
  "var states = cfg.tfrStates || [];",
  "",
  "// Build set of enabled type strings from config",
  "var typeMap = {",
  "  hazards: 'HAZARDS', security: 'SECURITY', vip: 'VIP',",
  "  spaceOps: 'SPACE OPERATIONS', airShows: 'AIR SHOWS/SPORTS',",
  "  uas: 'UAS PUBLIC GATHERING', special: 'SPECIAL'",
  "};",
  "var enabledTypes = [];",
  "var tt = cfg.tfrTypes || {};",
  "for (var k in typeMap) {",
  "  if (tt[k] !== false) enabledTypes.push(typeMap[k]);",
  "}",
  "",
  "// Haversine distance in nautical miles",
  "function distNM(lat1, lon1, lat2, lon2) {",
  "  var R = 3440.065; // earth radius NM",
  "  var dLat = (lat2 - lat1) * Math.PI / 180;",
  "  var dLon = (lon2 - lon1) * Math.PI / 180;",
  "  var a = Math.sin(dLat/2) * Math.sin(dLat/2) +",
  "    Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) *",
  "    Math.sin(dLon/2) * Math.sin(dLon/2);",
  "  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));",
  "}",
  "",
  "var rad = cfg.tfrRadius;",
  "var filtered = [];",
  "for (var i = 0; i < tfrs.length; i++) {",
  "  var t = tfrs[i];",
  "  // State filter",
  "  if (states.length > 0 && states.indexOf(t.state) < 0) continue;",
  "  // Type filter",
  "  if (enabledTypes.indexOf(t.type) < 0) continue;",
  "  var nid = t.notam_id.replace(/\\//g, '_');",
  "  filtered.push({",
  "    url: 'https://tfr.faa.gov/download/detail_' + nid + '.xml',",
  "    notamId: nid, state: t.state, type: t.type,",
  "    lat: t.lat, lon: t.lon",
  "  });",
  "}",
  "",
  "// Radius filter (applied after state+type since API gives lat/lon in description only)",
  "// The API doesn't provide lat/lon directly, so radius is applied in the CoT builder",
  "// after parsing the XML. Store the radius config for downstream use.",
  "",
"node.warn(cfg.configName + ': ' + filtered.length + ' TFRs after filter (from ' + tfrs.length + ', types: ' + enabledTypes.length + ')');",
"if (filtered.length > 0) {",
"  flow.set('_tfrUids', []);",
"  flow.set('_tfrCount', filtered.length);",
"  flow.set('_tfrDone', 0);",
"} else {",
"  node.warn(cfg.configName + ': 0 TFRs after filter — keeping previous UIDs to avoid false deletions');",
"  return null;",
"}",
  "",
  "var msgs = [];",
  "for (var i = 0; i < filtered.length; i++) {",
  "  msgs.push({ url: filtered[i].url, method: 'GET',",
  "    _tfrMeta: filtered[i], _config: cfg, takSettings: msg.takSettings,",
  "    topic: cfg.configName });",
  "}",
  "return [msgs];"
].join('\n');

const FN_TFR_PARSE_BUILD_COT = [
  "var xml = msg.payload;",
  "var cfg = msg._config;",
  "var tak = global.get('tak_settings') || {};",
  "var tfrHost = String(tak.serverUrl || '').replace(/^https?:\\/\\//i, '').replace(/\\/$/, '').trim() || tak.takHost || 'host.docker.internal';",
  "var tfrBaseP = Number(tak.streamingPort || tak.streamPort || 8089);",
  "var tfrPort = Number(cfg.cotStreamPort) || tfrBaseP;",
  "",
  "function hexArgb(hex, a) {",
  "  var r = parseInt(hex.substr(1,2),16);",
  "  var g = parseInt(hex.substr(3,2),16);",
  "  var b = parseInt(hex.substr(5,2),16);",
  "  var ai = Math.round((a !== undefined ? a : 1) * 255);",
  "  return ((ai << 24) | (r << 16) | (g << 8) | b);",
  "}",
  "",
  "var sColor = (cfg.style && cfg.style.strokeColor) || '#FF6600';",
  "var fColor = (cfg.style && cfg.style.fillColor) || '#FF6600';",
  "var rawAlpha = cfg.style && cfg.style.fillAlpha;",
  "var fa = (typeof rawAlpha === 'number') ? rawAlpha / 100 : 0.25;",
  "var strokeArgb = hexArgb(sColor, 1);",
  "var fillArgb = hexArgb(fColor, fa);",
  "",
  "function distNM(lat1, lon1, lat2, lon2) {",
  "  var R = 3440.065;",
  "  var dLat = (lat2 - lat1) * Math.PI / 180;",
  "  var dLon = (lon2 - lon1) * Math.PI / 180;",
  "  var a = Math.sin(dLat/2) * Math.sin(dLat/2) +",
  "    Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) *",
  "    Math.sin(dLon/2) * Math.sin(dLon/2);",
  "  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));",
  "}",
  "",
  "try {",
  "  var xnotam = xml['XNOTAM-Update'];",
  "  if (!xnotam || !xnotam.Group) throw new Error('Invalid XNOTAM');",
  "  var tfr_dict = xnotam.Group[0].Add[0].Not[0];",
  "  var tfr_info = tfr_dict.TfrNot[0].TFRAreaGroup;",
  "  var meta = msg._tfrMeta || {};",
  "  // Prefer list API notam_id (e.g. 6/4160 -> 6_4160). XML txtLocalName / hardcoded FDC series often mismatches FAA site.",
  "  var tfrId = meta.notamId || '';",
  "  if (!tfrId && tfr_dict.NotUid && tfr_dict.NotUid[0].txtLocalName) {",
  "    tfrId = String(tfr_dict.NotUid[0].txtLocalName[0]).replace(/\\//g, '_');",
  "  }",
  "  var remarks = (tfr_dict.txtDescrTraditional && tfr_dict.txtDescrTraditional[0]) || '';",
  "  var detailPageUrl = 'https://tfr.faa.gov/save_pages/detail_' + tfrId + '.html';",
  "  var detailViewerUrl = 'https://tfr.faa.gov/tfr3/?page=detail_' + tfrId;",
  "",
  "  var now = new Date();",
  "  var staleMs = ((cfg.tfrPollInterval || 15) * 60000) + 120000;",
  "  var stale = new Date(now.getTime() + staleMs);",
  "",
  "  function parseDMS(s) {",
  "    s = String(s).trim();",
  "    var m = s.match(/^(\\d{2,3})(\\d{2})(\\d{2}(?:\\.\\d+)?)([NSEW])$/);",
  "    if (m) {",
  "      var deg = parseInt(m[1]) + parseInt(m[2])/60 + parseFloat(m[3])/3600;",
  "      if (m[4] === 'S' || m[4] === 'W') deg = -deg;",
  "      return deg;",
  "    }",
  "    var n = parseFloat(s.replace(/[NSEW]/g, ''));",
  "    if (s.indexOf('S') >= 0 || s.indexOf('W') >= 0) n = -n;",
  "    return n;",
  "  }",
  "",
  "  function circleToRing(cLat, cLon, radiusNM, nPts) {",
  "    var ring = [];",
  "    var rLat = (radiusNM / 60) * (Math.PI / 180);",
  "    var rLon = rLat / Math.cos(cLat * Math.PI / 180);",
  "    for (var k = 0; k < nPts; k++) {",
  "      var angle = (2 * Math.PI * k) / nPts;",
  "      var lat = cLat + (radiusNM / 60) * Math.cos(angle);",
  "      var lon = cLon + (radiusNM / 60 / Math.cos(cLat * Math.PI / 180)) * Math.sin(angle);",
  "      ring.push({ lat: lat, lon: lon });",
  "    }",
  "    ring.push(ring[0]);",
  "    return ring;",
  "  }",
  "",
  "  var _builtCots = 0;",
  "  for (var i = 0; i < tfr_info.length; i++) {",
  "    var isShape = !!tfr_info[i].aseShapes;",
  "    var isCircle = !isShape && tfr_info[i].aseCircle;",
  "    if (!isShape && !isCircle) continue;",
  "",
  "    var labelArea = '';",
  "    if (i >= 1 && tfr_info[i].aseTFRArea && tfr_info[i].aseTFRArea[0].txtName) {",
  "      labelArea = tfr_info[i].aseTFRArea[0].txtName[0];",
  "    }",
  "    var idLabel = 'tfr-' + String(tfrId).replace(/_/g, '-');",
  "    var baseCallsign = (idLabel + (labelArea ? ' ' + labelArea : '')).trim();",
  "    var callsign = baseCallsign;",
  "    var lm = cfg.tfrLabelMode || 'faa_sequence';",
  "    if (lm === 'notam_first_line' && remarks) {",
  "      var lines = remarks.split(/\\r?\\n/);",
  "      var firstLn = '';",
  "      for (var li = 0; li < lines.length; li++) { if (lines[li] && String(lines[li]).trim()) { firstLn = String(lines[li]).trim(); break; } }",
  "      if (firstLn) callsign = firstLn.length > 96 ? firstLn.substring(0, 93) + '...' : firstLn;",
  "    } else if (lm === 'notam_short' && remarks) {",
  "      var one = String(remarks).replace(/\\s+/g, ' ').trim();",
  "      if (one.length > 64) one = one.substring(0, 61) + '...';",
  "      callsign = one;",
  "    } else if (lm === 'area_name' && labelArea) {",
  "      callsign = String(labelArea).trim();",
  "    }",
"    callsign = String(callsign).replace(/[\\x00-\\x1f\\x7f]/g, '').replace(/\"/g, \"'\").trim();",
"    if (!callsign) callsign = baseCallsign;",
"    if (cfg.tfrUpperCase) callsign = callsign.toUpperCase();",
  "    var uid = (cfg.uidPrefix || 'tfr-') + tfrId + (labelArea ? '_' + labelArea.replace(/[^a-zA-Z0-9]/g,'_') : '');",
  "",
  "    var lat, lon, links = [];",
  "",
  "    if (isCircle) {",
  "      var circ = tfr_info[i].aseCircle[0];",
  "      lat = parseDMS(String(circ.geoLatCen[0]));",
  "      lon = parseDMS(String(circ.geoLongCen[0]));",
  "      var radVal = parseFloat(circ.valRadiusArc[0]) || 0;",
  "      var radUnit = String(circ.uomRadiusArc ? circ.uomRadiusArc[0] : 'NM').toUpperCase();",
  "      if (radUnit === 'KM') radVal *= 0.539957;",
  "      else if (radUnit === 'M') radVal *= 0.000539957;",
  "      var ring = circleToRing(lat, lon, radVal, 36);",
  "      for (var j = 0; j < ring.length; j++) {",
  "        links.push({ _attributes: { point: ring[j].lat + ',' + ring[j].lon } });",
  "      }",
  "    } else {",
  "      var firstAvx = tfr_info[i].aseShapes[0].Abd[0].Avx[0];",
  "      lat = parseDMS(String(firstAvx.geoLat[0]));",
  "      lon = parseDMS(String(firstAvx.geoLong[0]));",
  "      var linkPoints = tfr_info[i].abdMergedArea[0].Avx;",
  "      for (var j = 0; j < linkPoints.length; j++) {",
  "        var ptLat = parseDMS(String(linkPoints[j].geoLat[0]));",
  "        var ptLon = parseDMS(String(linkPoints[j].geoLong[0]));",
  "        links.push({ _attributes: { point: ptLat + ',' + ptLon } });",
  "      }",
  "    }",
  "",
  "    var rad = cfg.tfrRadius;",
  "    if (rad && rad.lat != null && rad.lon != null && rad.radiusNM) {",
  "      var d = distNM(rad.lat, rad.lon, lat, lon);",
  "      if (d > rad.radiusNM) { continue; }",
  "    }",
  "",
  "    var heightFt = 0;",
  "    if (tfr_info[i].aseTFRArea && tfr_info[i].aseTFRArea[0].valDistVerUpper) {",
  "      heightFt = parseFloat(tfr_info[i].aseTFRArea[0].valDistVerUpper[0]) || 0;",
  "    }",
  "    var heightM = heightFt * 0.3048;",
  "",
  "    // Add FAA detail page as Associated Link (like tfr2cot)",
  "    links.push({ _attributes: {",
  "      url: detailViewerUrl, relation: 'r-u', mime: 'text/html',",
  "      remarks: 'FAA TFR Detail: ' + callsign",
  "    } });",
  "",
  "    // Build rich remarks: NOTAM text + effective dates + FAA link",
  "    var richRemarks = remarks;",
  "    if (tfr_info[i].aseTFRArea && tfr_info[i].aseTFRArea[0]) {",
  "      var area = tfr_info[i].aseTFRArea[0];",
  "      if (area.dateEffective && area.dateEffective[0]) richRemarks += '\\nEffective: ' + area.dateEffective[0];",
  "      if (area.dateExpire && area.dateExpire[0]) richRemarks += '\\nExpires: ' + area.dateExpire[0];",
  "      if (area.valDistVerLower) richRemarks += '\\nFloor: ' + (area.valDistVerLower[0] || '0') + ' ft';",
  "      if (area.valDistVerUpper) richRemarks += '\\nCeiling: ' + (area.valDistVerUpper[0] || '0') + ' ft';",
  "    }",
  "    richRemarks += '\\n' + detailPageUrl + '\\n' + detailViewerUrl;",
  "",
  "    var detail = {",
  "      contact: [{ _attributes: { callsign: callsign } }],",
  "      remarks: richRemarks,",
  "      strokeColor: [{ _attributes: { value: String(strokeArgb) } }],",
  "      strokeWeight: [{ _attributes: { value: '2.0' } }],",
  "      fillColor: [{ _attributes: { value: String(fillArgb) } }],",
  "      labels_on: [{ _attributes: { value: (cfg.tfrLabelsOn !== false) ? 'true' : 'false' } }],",
  "      status: [{ _attributes: { readiness: 'true' } }],",
  "      link: links",
  "    };",
  "",
  "    if (cfg.tfr3D && heightM > 0) {",
  "      detail.height = [{ _attributes: { value: String(heightM) } }];",
  "      detail._geofence = [{ _attributes: {",
  "        elevationMonitored: 'true', minElevation: '0.0',",
  "        monitor: 'All', trigger: 'Both', tracking: 'false',",
  "        maxElevation: String(heightM), boundingSphere: '96000.0'",
  "      } }];",
  "    }",
  "",
  "    var uids = flow.get('_tfrUids') || [];",
  "    uids.push(uid);",
  "    flow.set('_tfrUids', uids);",
  "    _builtCots++;",
  "",
  "    node.send({",
  "      payload: { event: {",
  "        _attributes: { version: '2.0', uid: uid, type: 'u-d-f', how: 'h-e',",
  "          time: now.toISOString(), start: now.toISOString(), stale: stale.toISOString() },",
  "        point: { _attributes: { lat: String(lat), lon: String(lon), hae: '9999999.0', ce: '9999999.0', le: '9999999.0' } },",
  "        detail: detail",
  "      } },",
  "      topic: cfg.configName, _missionName: cfg.missionName,",
  "      host: tfrHost, port: tfrPort",
  "    });",
  "  }",
  "  // v10.1.25 R2: some TFRs (e.g. the standing DC security NOTAM 5/7224) are",
  "  // codeShpPrt=COMPOSITE reference-airspace entries with ZERO coordinates in the",
  "  // detail XML — nothing drawable. Say so instead of a misleading silent 'parsed'.",
  "  if (_builtCots === 0) node.warn(cfg.configName + ': ' + tfrId + ': no drawable geometry (composite/reference-airspace TFR) — skipped');",
  "} catch(e) { node.warn(cfg.configName + ' TFR parse error: ' + e.message); }",
  "",
  "var done = (flow.get('_tfrDone') || 0) + 1;",
  "flow.set('_tfrDone', done);",
  "node.warn(cfg.configName + ': TFR ' + done + '/' + flow.get('_tfrCount') + ' parsed');",
  "return null;"
].join('\n');

const FN_TFR_RECONCILE = [
  "var mData = msg.payload;",
  "var cfg = msg._config;",
  "var tak = msg.takSettings;",
  "var topicCfg = cfg.configName || 'unnamed';",
  "msg.topic = topicCfg;",
  "var prefix = cfg.uidPrefix || 'tfr-';",
  "",
  "var tfrUids = flow.get('_tfrUids') || [];",
  "if (tfrUids.length === 0) {",
  "  var _cnt = flow.get('_tfrCount') || 0;",
  "  var _done = flow.get('_tfrDone') || 0;",
  "  if (_cnt > 0 && _done >= _cnt) {",
  "    node.warn(topicCfg + ' reconcile: poll parsed ' + _cnt + ' TFR(s) but 0 produced drawable geometry (composite/reference-airspace only?) — nothing to sync');",
  "  } else {",
  "    node.warn(topicCfg + ' reconcile: skipping — poll has not produced TFR data yet');",
  "  }",
  "  return null;",
  "}",
  "var tfrMap = {};",
  "for (var i = 0; i < tfrUids.length; i++) tfrMap[tfrUids[i]] = true;",
  "",
  "var existing = {};",
  "try {",
  "  var mission = null;",
  "  if (mData && mData.data) {",
  "    mission = Array.isArray(mData.data) ? mData.data[0] : mData.data;",
  "  }",
  "  if (mission && mission.uids) {",
  "    for (var i=0;i<mission.uids.length;i++) {",
  "      var u = mission.uids[i];",
  "      var uid = (typeof u === 'string') ? u : (u.data || u.uid || u);",
  "      if (typeof uid === 'string') existing[uid] = true;",
  "    }",
  "  }",
  "  if (mission && mission.contents) {",
  "    for (var i=0;i<mission.contents.length;i++) {",
  "      var c = mission.contents[i];",
  "      if (c.data && c.data.uid) existing[c.data.uid] = true;",
  "    }",
  "  }",
  "} catch(e) { node.warn('Could not parse mission: ' + e.message); }",
  "",
  "var host = String(tak.serverUrl || '').replace(/^https?:\\/\\//i, '').replace(/\\/$/, '');",
  "var baseUrl = 'https://' + host + ':' + (tak.missionApiPort || 8443)",
  "  + '/Marti/api/missions/' + encodeURIComponent(cfg.missionName);",
  "var creator = encodeURIComponent(String((cfg && cfg.creatorUid) || (tak && tak.creatorUid) || 'nodered').trim());",
  "",
  "var cookie = msg._missionCookie || '';",
  "var bearer = msg._missionBearer || '';",
  "if (!cookie && msg.responseCookies && msg.responseCookies.JSESSIONID && msg.responseCookies.JSESSIONID.value) {",
  "  cookie = 'JSESSIONID=' + String(msg.responseCookies.JSESSIONID.value);",
  "}",
  "if (!cookie && msg.headers && msg.headers['set-cookie']) {",
  "  var sc = msg.headers['set-cookie'];",
  "  if (Array.isArray(sc) && sc.length) {",
  "    var a2 = String(sc[0]).match(/JSESSIONID=([^;]+)/);",
  "    if (a2 && a2[1]) cookie = 'JSESSIONID=' + a2[1];",
  "  } else if (typeof sc === 'string') {",
  "    var b = sc.match(/JSESSIONID=([^;]+)/);",
  "    if (b && b[1]) cookie = 'JSESSIONID=' + b[1];",
  "  }",
  "}",
  "",
  "var nPut = 0, nDel = 0;",
  "var newUids = [];",
  "for (var uid in tfrMap) {",
  "  if (!existing[uid]) { nPut++; newUids.push(uid); }",
  "}",
  "if (newUids.length > 0) {",
  "  var putMsg = {",
  "    topic: topicCfg, payload: {},",
  "    _missionCookie: cookie, _missionBearer: bearer,",
  "    _putUrl: baseUrl + '/contents?creatorUid=' + creator,",
  "    _putUids: newUids",
  "  };",
  "  node.warn(topicCfg + ' reconcile: sending PUT msg, url=' + putMsg._putUrl + ' uids=' + newUids.length);",
  "  node.send([putMsg, null]);",
  "}",
  "var forcePurge = global.get('_forcePurge') || {};",
  "var strictMode = (cfg.strictMode !== false);",
  "var oneShotPurge = forcePurge[topicCfg] === true;",
  "var cleanOrphans = strictMode || oneShotPurge;",
  "",
  "// v10.1.34: the same single-poll-trust guards the ArcGIS engine got in 10.1.31.",
  "// This engine is a separate, older, duplicated implementation of the same job",
  "// (see deploy.sh 602 vs 605) and had NONE of them — not even the '0 features'",
  "// guard — so one bad poll deleted live shapes. It is materially less dangerous",
  "// than the ArcGIS case because there is no tombstone/ForceDelete machinery here:",
  "// a wrong delete stops at the mission and cannot be broadcast at every EUD or",
  "// repeated for days. Converging the two engines is the real fix and is on the",
  "// roadmap; these guards stop the bleeding without a rewrite.",
  "// v10.1.34: TIME-based, and with the magnitude guard the ArcGIS engine has. Shipped",
  "// first as 3 consecutive polls with no magnitude guard, on the reasoning that TFR is",
  "// lower risk because it has no ForceDelete machinery. Both halves were wrong, proven",
  "// on test12 2026-08-15: this engine polls every 60s, so 3 polls is 3 minutes of cover,",
  "// and a 4-minute upstream blip (17 TFRs -> 1 -> back to 17) deleted 16 of 17 live",
  "// shapes and re-added 14 three minutes later. The no-ForceDelete argument was about",
  "// blast radius to DEVICES; it ignored that the mission itself gets gutted.",
  "var TFR_MIN_ABSENCE_MS = 15 * 60000;",
  "var TFR_MASS_ABSENCE_MS = 30 * 60000;",
  "var TFR_MAG_FRACTION = 0.25;",
  "var TFR_MAG_FLOOR = 5;",
  "var tfrMissKey = '_tfrMissStreak';",
  "var tfrMisses = flow.get(tfrMissKey) || {};",
  "var nHeld = 0;",
  "var _nowTfr = Date.now();",
  "// Migrate v10.1.34-early state: counters -> epoch ms (see the ArcGIS engine).",
  "for (var _tk2 in tfrMisses) { if (!(tfrMisses[_tk2] > 1e12)) tfrMisses[_tk2] = _nowTfr; }",
  "",
  "if (Object.keys(tfrMap).length === 0) {",
  "  // 0 parsed TFRs with a mission full of them is a parse/fetch failure, not an",
  "  // empty airspace. Deleting on it would wipe the mission.",
  "  node.warn(topicCfg + ': 0 TFRs parsed this poll — skipping deletes to protect mission contents');",
  "} else {",
  "  var tfrCandidates = [];",
  "  for (var uid in existing) {",
  "    var matchesPrefix = (uid.indexOf(prefix) === 0);",
  "    if (!tfrMap[uid] && (cleanOrphans || matchesPrefix)) tfrCandidates.push(uid);",
  "  }",
  "  var nTfrExisting = Object.keys(existing).length;",
  "  var tfrMass = !oneShotPurge && tfrCandidates.length > TFR_MAG_FLOOR",
  "    && tfrCandidates.length > nTfrExisting * TFR_MAG_FRACTION;",
  "  var tfrNeedAbsent = tfrMass ? TFR_MASS_ABSENCE_MS : TFR_MIN_ABSENCE_MS;",
  "  for (var ci2 = 0; ci2 < tfrCandidates.length; ci2++) {",
  "    var uid = tfrCandidates[ci2];",
  "    {",
  "      if (!tfrMisses[uid]) tfrMisses[uid] = _nowTfr;",
  "      if (!oneShotPurge && (_nowTfr - tfrMisses[uid]) < tfrNeedAbsent) { nHeld++; continue; }",
  "      delete tfrMisses[uid];",
  "      nDel++;",
  "      node.send([null, {",
  "        method: 'DELETE',",
  "        url: baseUrl + '/contents?uid=' + encodeURIComponent(uid) + '&creatorUid=' + creator,",
  "        headers: { 'accept': '*/*' },",
  "        _missionCookie: cookie, _missionBearer: bearer,",
  "        payload: '', topic: topicCfg",
  "      }]);",
  "    }",
  "  }",
  "  if (tfrMass && nHeld > 0) {",
  "    node.warn(topicCfg + ': MASS-DELETE GUARD — this poll claims ' + tfrCandidates.length",
  "      + ' of ' + nTfrExisting + ' mission UIDs are gone; holding ' + nHeld",
  "      + ' until they have been absent ' + (TFR_MASS_ABSENCE_MS / 60000) + ' min');",
  "  }",
  "  // A UID the source still returns clears its streak; prune entries for UIDs the",
  "  // mission no longer holds so the map cannot grow unbounded.",
  "  for (var tk in tfrMap) { if (tfrMisses[tk]) delete tfrMisses[tk]; }",
  "  for (var mk in tfrMisses) { if (!existing[mk]) delete tfrMisses[mk]; }",
  "}",
  "flow.set(tfrMissKey, tfrMisses);",
  "if (oneShotPurge) {",
  "  delete forcePurge[topicCfg];",
  "  global.set('_forcePurge', forcePurge);",
  "  node.warn(topicCfg + ': one-shot purge complete, DELETED ' + nDel + ' orphan UIDs');",
  "}",
  "node.warn(topicCfg + ' reconcile: ' + nPut + ' PUT, ' + nDel + ' DELETE, '",
  "  + (nHeld > 0 ? nHeld + ' held, ' : '')",
  "  + tfrUids.length + ' TFR, ' + Object.keys(existing).length + ' in mission' + (strictMode ? ' [strict]' : ''));",
  "// _tfrUids is reset only at the start of each poll (Filter & split), not here —",
  "// clearing here caused the next timer reconcile to DELETE everything.",
  "return null;"
].join('\n');

function makeTfrEngineTab(feed) {
  const FID = 'flow_eng_' + feed.id;
  const P   = feed.id + '_';

  // Subscribe URL build (shared with ArcGIS)
  const FN_SUB = [
    "var tak = msg.takSettings;",
    "var cfg = msg._config;",
    "var missionName = cfg.missionName;",
    "var subscribed = global.get('_subscribed') || {};",
    "if (subscribed[missionName]) return null;",
    "subscribed[missionName] = Date.now();",
    "global.set('_subscribed', subscribed);",
    "var host = String(tak.serverUrl || '').replace(/^https?:\\/\\//i, '').replace(/\\/$/, '');",
    "var creatorUid = String((cfg && cfg.creatorUid) || (tak && tak.creatorUid) || 'nodered').trim();",
    "msg.url = 'https://' + host + ':' + (tak.missionApiPort || 8443)",
    "  + '/Marti/api/missions/' + encodeURIComponent(missionName)",
    "  + '/subscription?uid=' + encodeURIComponent(creatorUid);",
    "msg.method = 'PUT';",
    "msg.headers = { 'accept': '*/*', 'Content-Type': 'application/json' };",
    "if (tak && tak.missionBearerToken) {",
    "  msg.headers.Authorization = 'Bearer ' + String(tak.missionBearerToken).trim();",
    "}",
    "msg.payload = '';",
    "node.warn('Subscribing to ' + missionName + ' as ' + creatorUid);",
    "var _tak = tak; var _mn = missionName; var _uid = creatorUid;",
    "setTimeout(function() {",
    "  try {",
    "    // Cert preference: nodered.pem (Phase 1A flat-file user) > admin.pem (fallback).",
    "    var _c, _k;",
    "    if (_nodeFs.existsSync('/certs/nodered.pem') && _nodeFs.existsSync('/certs/nodered.key')) {",
    "      _c = '/certs/nodered.pem'; _k = '/certs/nodered.key';",
    "    } else {",
    "      _c = '/certs/admin.pem'; _k = '/certs/admin.key';",
    "    }",
    "    var _co = _nodeFs.existsSync(_c) ? { cert: _nodeFs.readFileSync(_c), key: _nodeFs.readFileSync(_k), passphrase: 'atakatak' } : {};",
    "    var _ro = Object.assign({ hostname: _tak.serverUrl.replace(/^https?:\\/\\//i,'').replace(/\\/$/,''),",
    "      port: parseInt(String(_tak.missionApiPort || 8443)),",
    "      path: '/Marti/api/missions/' + encodeURIComponent(_mn) + '/role?username=' + encodeURIComponent(_uid) + '&clientUid=' + encodeURIComponent(_uid) + '&role=MISSION_OWNER',",
    "      method: 'PUT', rejectUnauthorized: false,",
    "      headers: { 'accept': '*/*', 'Content-Type': 'application/json', 'Content-Length': '0' }",
    "    }, _co);",
    "    if (_tak.missionBearerToken) _ro.headers.Authorization = 'Bearer ' + String(_tak.missionBearerToken).trim();",
    "    var _r = _nodeHttps.request(_ro, function(rs) { node.warn('Elevated ' + _uid + ' to MISSION_OWNER on ' + _mn + ' (HTTP ' + rs.statusCode + ', cert=' + (_c.indexOf('nodered')>=0?'nodered':'admin') + ')'); });",
    "    _r.on('error', function(e) { node.warn('Elevation error: ' + e.message); });",
    "    _r.end();",
    "  } catch(e) { node.warn('Elevation setup error: ' + e.message); }",
    "}, 5000);",
    "return msg;"
  ].join('\n');

  const FN_ELEVATE_ROLE = [
    "var cfg = msg._config || {};",
    "var missionName = cfg.missionName || '?';",
    "var sc = msg.statusCode || '?';",
    "// Elevation is handled inline (setTimeout w/ nodered.pem-or-admin.pem in Build subscribe URL).",
    "// Log subscribe result only — do NOT clear _subscribed on 5xx.",
    "// TAK Server returns 500 for re-subscribe on read-only missions; clearing causes retry spam.",
    "if (sc === 404) {",
    "  // ops #904: TAK has no mission with this name. The operator has to create it first.",
    "  node.warn('Subscribe ' + missionName + ' HTTP 404: Mission \"' + missionName + '\" does not exist on TAK Server. Create it in TAK Portal (Data Sync feed, Subscriber role).');",
    "} else if (typeof sc === 'number' && sc >= 400) {",
    "  node.warn('Subscribe ' + missionName + ' HTTP ' + sc + ' (already subscribed or read-only — normal)');",
    "} else {",
    "  node.warn('Subscribe ' + missionName + ' HTTP ' + sc + ' OK — elevation handled inline');",
    "}",
    "return null;"
  ].join('\n');

  // Mission GET URL build (shared with ArcGIS)
  const FN_GET_MISSION = [
    "var tak = msg.takSettings;",
    "var cfg = msg._config;",
    "var host = String(tak.serverUrl || '').replace(/^https?:\\/\\//i, '').replace(/\\/$/, '');",
    "function getJsid(m) {",
    "  if (m && m.responseCookies && m.responseCookies.JSESSIONID && m.responseCookies.JSESSIONID.value) {",
    "    return String(m.responseCookies.JSESSIONID.value);",
    "  }",
    "  var sc = m && m.headers && m.headers['set-cookie'];",
    "  if (Array.isArray(sc) && sc.length) {",
    "    var x = String(sc[0]).match(/JSESSIONID=([^;]+)/);",
    "    if (x && x[1]) return x[1];",
    "  }",
    "  if (typeof sc === 'string') {",
    "    var y = sc.match(/JSESSIONID=([^;]+)/);",
    "    if (y && y[1]) return y[1];",
    "  }",
    "  return '';",
    "}",
    "function getBearer(m, tk) {",
    "  if (tk && tk.missionBearerToken) return String(tk.missionBearerToken).trim();",
    "  if (m && m._missionBearer) return String(m._missionBearer).trim();",
    "  return '';",
    "}",
    "msg.url = 'https://' + host + ':' + (tak.missionApiPort || 8443)",
    "  + '/Marti/api/missions/' + encodeURIComponent(cfg.missionName);",
    "var jsid = getJsid(msg);",
    "if (jsid) msg._missionCookie = 'JSESSIONID=' + jsid;",
    "var bearer = getBearer(msg, tak);",
    "if (bearer) msg._missionBearer = bearer;",
    "msg.headers = { 'accept': '*/*' };",
    "if (msg._missionCookie) msg.headers.Cookie = msg._missionCookie;",
    "if (msg._missionBearer) msg.headers.Authorization = 'Bearer ' + msg._missionBearer;",
    "return msg;"
  ].join('\n');

  return [
    // Tab
    {
      id: FID, type: 'tab',
      label: feed.configName,
      disabled: false,
      info: 'FAA TFR engine for ' + feed.configName + '. Fetch TFRs, build 3D CoT, stream via TCP, sync to mission.'
    },

    // SA ident
    {
      id: P + 'sa_inject', type: 'inject', z: FID,
      name: 'SA ident (startup)',
      props: [{ p: 'payload' }, { p: 'topic', vt: 'str' }],
      repeat: '600', crontab: '',
      once: true, onceDelay: '10',
      topic: 'sa-ident', payload: '', payloadType: 'date',
      x: 180, y: 40, wires: [[P + 'sa_build']]
    },
    {
      id: P + 'sa_build', type: 'function', z: FID,
      name: 'Build SA ident CoT',
      func: [
        "var tak = global.get('tak_settings') || {};",
        "var configs = global.get('arcgis_configs') || [];",
        "var cfg = null;",
        "for (var i = 0; i < configs.length; i++) {",
        "  if (configs[i].configName === '" + feed.configName + "') { cfg = configs[i]; break; }",
        "}",
        "var creatorUid = '';",
        "if (cfg && cfg.creatorUid) creatorUid = String(cfg.creatorUid).trim();",
        "if (!creatorUid && tak.creatorUid) creatorUid = String(tak.creatorUid).trim();",
        "if (!creatorUid) { return null; }",
        "var now = new Date();",
        "var stale = new Date(now.getTime() + 120000);",
        "msg.payload = {",
        "  event: {",
        "    _attributes: {",
        "      version: '2.0', uid: creatorUid,",
        "      type: 'a-f-G-E-S', how: 'h-g-i-g-o',",
        "      time: now.toISOString(), start: now.toISOString(), stale: stale.toISOString()",
        "    },",
        "    point: { _attributes: { lat: '0', lon: '0', hae: '0', ce: '9999999', le: '9999999' } },",
        "    detail: {",
        "      contact: [{ _attributes: { callsign: creatorUid } }],",
        "      __group: [{ _attributes: { name: 'Purple', role: 'Team Member' } }]",
        "    }",
        "  }",
        "};",
        "return msg;"
      ].join('\n'),
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 400, y: 40, wires: [[P + 'cot_to_xml']]
    },

    // Poll timer + config loader
    {
      id: P + 'inject', type: 'inject', z: FID,
      name: 'Poll timer (60s base)',
      props: [{ p: 'payload' }, { p: 'topic', vt: 'str' }],
      repeat: '60', crontab: '',
      once: true, onceDelay: '30',
      topic: 'poll', payload: '', payloadType: 'date',
      x: 180, y: 120, wires: [[P + 'load']]
    },
    {
      id: P + 'load', type: 'function', z: FID,
      name: 'Load TFR ' + feed.configName,
      func: [
        "var configs = global.get('arcgis_configs') || [];",
        "var tak = global.get('tak_settings') || {};",
        "var cfg = null;",
        "for (var i = 0; i < configs.length; i++) {",
        "  if (configs[i].configName === '" + feed.configName + "') { cfg = configs[i]; break; }",
        "}",
        "if (!cfg) { return null; }",
        "if (!tak.serverUrl) { tak = Object.assign({}, tak, { serverUrl: tak.takHost || 'host.docker.internal' }); }",
        "var pollKey = '_lastPoll_' + String(cfg.configName || '').replace(/[^A-Za-z0-9]/g, '_');",
        "var lastPoll = global.get(pollKey) || 0;",
        "var now = Date.now();",
        "var intervalMs = ((cfg.tfrPollInterval || 15) * 60000);",
        "if (now - lastPoll < intervalMs) return null;",
        "global.set(pollKey, now);",
        "node.warn('Polling: " + feed.configName + "');",
        "msg.url = 'https://tfr.faa.gov/tfrapi/exportTfrList';",
        "msg._config = cfg;",
        "msg.takSettings = tak;",
        "msg.topic = '" + feed.configName + "';",
        "return msg;"
      ].join('\n'),
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 400, y: 120, wires: [[P + 'http_list']]
    },

    // Fetch TFR list
    {
      id: P + 'http_list', type: 'http request', z: FID,
      name: 'GET TFR list',
      method: 'GET', ret: 'obj', paytoqs: 'ignore',
      url: '', tls: '', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 600, y: 120, wires: [[P + 'filter']]
    },

    // Filter by state & split
    {
      id: P + 'filter', type: 'function', z: FID,
      name: 'Filter & split TFRs',
      _templateKey: 'tfr.filter_split',
      func: FN_TFR_FILTER_SPLIT,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 180, y: 220,
      wires: [[P + 'http_xml']]
    },

    // Per-TFR XML fetch
    {
      id: P + 'http_xml', type: 'http request', z: FID,
      name: 'GET TFR XML',
      method: 'use', ret: 'txt', paytoqs: 'ignore',
      url: '', tls: '', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 400, y: 220, wires: [[P + 'xml_parse']]
    },

    // XML -> JSON
    {
      id: P + 'xml_parse', type: 'xml', z: FID,
      name: 'Parse XNOTAM',
      property: 'payload', attr: '', chr: '',
      x: 580, y: 220, wires: [[P + 'build_cot']]
    },

    // Parse XNOTAM & build CoT
    {
      id: P + 'build_cot', type: 'function', z: FID,
      name: 'Build TFR CoT',
      _templateKey: 'tfr.build_cot',
      func: FN_TFR_PARSE_BUILD_COT,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 740, y: 220, wires: [[P + 'cot_to_xml']]
    },

    // CoT -> XML -> Throttle -> TCP out (same as ArcGIS)
    {
      id: P + 'cot_to_xml', type: 'function', z: FID,
      name: 'CoT JSON -> XML',
      _templateKey: 'shared.cot_to_xml',
      func: FN_COT_TO_XML,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 180, y: 320, wires: [[P + 'rate_stream']]
    },
    {
      id: P + 'rate_stream', type: 'delay', z: FID,
      name: 'Throttle (10/sec)', pauseType: 'rate',
      timeout: '1', timeoutUnits: 'seconds',
      rate: '10', nbRateUnits: '1', rateUnits: 'second',
      randomFirst: '1', randomLast: '5', randomUnits: 'seconds',
      drop: false, allowrate: false, outputs: 1,
      x: 400, y: 320, wires: [[P + 'tcp_out']]
    },
    {
      id: P + 'tcp_out', type: 'tcp out', z: FID,
      name: 'CoT -> TAK :8089',
      host: 'host.docker.internal', port: '8089', beserver: 'client',
      base64: false, end: false, tls: 'tls_tak',
      x: 600, y: 320, wires: []
    },
    {
      id: P + 'catch_stream', type: 'catch', z: FID,
      name: 'Stream errors',
      scope: [P + 'tcp_out'],
      uncaught: false,
      x: 180, y: 380, wires: [[P + 'debug_stream']]
    },
    {
      id: P + 'debug_stream', type: 'debug', z: FID,
      name: 'Stream error',
      active: true, tosidebar: true, console: false, tostatus: true,
      complete: 'true', targetType: 'full',
      statusVal: '', statusType: 'auto',
      x: 400, y: 380, wires: []
    },

    // Reconcile path: independent timer -> load config -> subscribe -> GET mission -> reconcile -> PUT/DELETE
    {
      id: P + 'recon_inject', type: 'inject', z: FID,
      name: 'Reconcile timer (90s)',
      props: [{ p: 'payload' }, { p: 'topic', vt: 'str' }],
      repeat: '60', crontab: '',
      once: true, onceDelay: '90',
      topic: 'reconcile', payload: '', payloadType: 'date',
      x: 180, y: 460, wires: [[P + 'recon_load']]
    },
    {
      id: P + 'recon_load', type: 'function', z: FID,
      name: 'Load config for reconcile',
      func: [
        "var configs = global.get('arcgis_configs') || [];",
        "var tak = global.get('tak_settings') || {};",
        "var cfg = null;",
        "for (var i = 0; i < configs.length; i++) {",
        "  if (configs[i].configName === '" + feed.configName + "') { cfg = configs[i]; break; }",
        "}",
        "if (!cfg) { node.warn('" + feed.configName + " reconcile: no config in global arcgis_configs'); return null; }",
        "if (!tak.serverUrl) { tak = Object.assign({}, tak, { serverUrl: tak.takHost || 'host.docker.internal' }); }",
        "msg._config = cfg;",
        "msg.takSettings = tak;",
        "msg.topic = '" + feed.configName + "';",
        "return msg;"
      ].join('\n'),
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      // Fan-out like ArcGIS parse: subscribe AND mission GET in parallel. If FN_SUB skips
      // (mission already in _subscribed), GET mission still runs — otherwise reconcile never fires.
      x: 400, y: 460, wires: [[P + 'build_sub', P + 'build_m']]
    },
    {
      id: P + 'build_sub', type: 'function', z: FID,
      name: 'Build subscribe URL',
      _templateKey: 'shared.build_sub',
      func: FN_SUB,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [
        { var: '_nodeHttps', module: 'https' },
        { var: '_nodeFs', module: 'fs' }
      ],
      x: 400, y: 460, wires: [[P + 'http_sub']]
    },
    {
      id: P + 'http_sub', type: 'http request', z: FID,
      name: 'Subscribe to mission',
      method: 'use', ret: 'txt', paytoqs: 'ignore',
      url: '', tls: 'tls_tak', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 600, y: 460, wires: [[P + 'fn_elevate']]
    },
    {
      id: P + 'fn_elevate', type: 'function', z: FID,
      name: 'Elevate to MISSION_OWNER',
      _templateKey: 'kml.fn_elevate',
      func: FN_ELEVATE_ROLE,
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 800, y: 460, wires: [[P + 'debug_sub']]
    },
    {
      id: P + 'debug_sub', type: 'debug', z: FID,
      name: 'Subscribe result ' + feed.configName,
      active: true, tosidebar: true, console: false, tostatus: true,
      complete: 'true', targetType: 'full',
      statusVal: 'topic', statusType: 'auto',
      x: 1000, y: 460, wires: [[]]
    },

    {
      id: P + 'build_m', type: 'function', z: FID,
      name: 'Build mission GET URL',
      _templateKey: 'shared.build_m',
      func: FN_GET_MISSION,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 180, y: 540, wires: [[P + 'http_m']]
    },
    {
      id: P + 'http_m', type: 'http request', z: FID,
      name: 'GET mission',
      method: 'GET', ret: 'obj', paytoqs: 'ignore',
      url: '', tls: 'tls_tak', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 400, y: 540, wires: [[P + 'reconcile']]
    },
    {
      id: P + 'reconcile', type: 'function', z: FID,
      name: 'TFR Reconcile (diff)',
      _templateKey: 'tfr.reconcile',
      func: FN_TFR_RECONCILE,
      outputs: 2, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 580, y: 540,
      wires: [[P + 'delay_put'], [P + 'delay_del']]
    },

    // PUT new UIDs
    {
      id: P + 'delay_put', type: 'delay', z: FID,
      name: 'Wait 30s for cache',
      pauseType: 'delay', timeout: '30', timeoutUnits: 'seconds',
      rate: '1', nbRateUnits: '1', rateUnits: 'second',
      randomFirst: '1', randomLast: '5', randomUnits: 'seconds',
      drop: false, allowrate: false, outputs: 1,
      x: 780, y: 540, wires: [[P + 'build_put']]
    },
    {
      id: P + 'build_put', type: 'function', z: FID,
      name: 'Build PUT UIDs',
      _templateKey: 'shared.build_put',
      func: [
        "var uids = msg._putUids || [];",
        "if (!msg._putUrl || uids.length === 0) return null;",
        "// Chunk large PUTs: TAK Server 500s on a single multi-MB mission-contents PUT.",
        "// ~140 UIDs (POWER-OUTAGES) is the largest single PUT proven good in the field.",
        "// v10.1.25 R4: chunk size is ADAPTIVE per tab. TAK 5.7 rolls back a WHOLE",
        "// contents-PUT (silent NPE -> 500 code 6) if ANY uid in it has no CoT in the",
        "// repository, so log_action halves _putChunkSize on a failed batch (floor 1,",
        "// where the bad uid gets named) and doubles it back on success (cap 100).",
        "var CHUNK = flow.get('_putChunkSize') || 100;",
        "// ops #64: one PUT chain per tab. Once the chunk size has shrunk to 1, a 1,800-uid",
        "// delta is a 90-minute chain at 3s spacing, and every 5-min poll started another on",
        "// top (test12 2026-10-15: up to ~15 chains, each PUT an LDAP lookup in TAK Server).",
        "// A newer poll recomputes the full delta, so it supersedes any chain still running.",
        "// Keyed per layer: a multi-layer poll sends one PUT per layer, and those must not",
        "// cancel each other.",
        "var genKey = '_putGen' + (msg._putKey ? '_' + msg._putKey : '');",
        "var gen = (flow.get(genKey) || 0) + 1;",
        "flow.set(genKey, gen);",
        "var headers = { 'accept': '*/*', 'Content-Type': 'application/json' };",
        "if (msg._missionCookie) headers.Cookie = msg._missionCookie;",
        "if (msg._missionBearer) headers.Authorization = 'Bearer ' + msg._missionBearer;",
        "if (uids.length <= CHUNK) {",
        "  msg.method = 'PUT';",
        "  msg.url = msg._putUrl;",
        "  msg.headers = headers;",
        "  msg.payload = { uids: uids };",
        "  msg._isBatchPut = true; msg._sentUids = uids;",
        "  node.warn(msg.topic + ' PUT -> ' + uids.length + ' UIDs -> ' + msg.url);",
        "  return msg;",
        "}",
        "// Large delta (e.g. cold-start seed of a nationwide feed): split into chunks",
        "// fired SEQUENTIALLY. TAK's mission-content write is delete-then-insert on",
        "// mission_uid; overlapping PUTs to the same mission race the mission_uid_pkey",
        "// constraint -> 500. The 3s spacing keeps ~one PUT in flight at a time.",
        "// setTimeout is the function node's managed timer (auto-cleared on redeploy).",
        "var url = msg._putUrl, topic = msg.topic;",
        "var total = Math.ceil(uids.length / CHUNK);",
        "node.warn(topic + ' PUT -> ' + uids.length + ' UIDs in ' + total + ' chunks of <=' + CHUNK + ' -> ' + url);",
        "var pos = 0, idx = 0;",
        "function fire() {",
        "  if (flow.get(genKey) !== gen) {",
        "    node.warn(topic + ' PUT chain superseded by a newer poll after ' + idx + ' of ' + total + ' chunks');",
        "    return;",
        "  }",
        "  // ops #904: the first chunk of every poll still goes out (it is how the feed notices the",
        "  // mission was created); once TAK has answered 404 for this mission, the rest would only",
        "  // repeat the same 404, so stop the chain. log_action sets and clears the flag.",
        "  if (idx > 0) {",
        "    var mm = /\\/missions\\/([^\\/?#]+)/.exec(String(url));",
        "    var mname = '';",
        "    if (mm) { try { mname = decodeURIComponent(mm[1]); } catch (e) { mname = mm[1]; } }",
        "    if (mname && (flow.get('_missionMissing') || {})[mname]) {",
        "      node.warn(topic + ' PUT chain stopped after ' + idx + ' of ' + total + ' chunks: mission \"' + mname + '\" does not exist on TAK Server');",
        "      return;",
        "    }",
        "  }",
        "  var chunk = uids.slice(pos, pos + CHUNK);",
        "  pos += CHUNK; idx++;",
        "  node.send({",
        "    method: 'PUT', url: url, headers: headers,",
        "    payload: { uids: chunk }, topic: topic,",
        "    _putChunk: idx, _putChunkTotal: total,",
        "    _isBatchPut: true, _sentUids: chunk",
        "  });",
        "  if (pos < uids.length) setTimeout(fire, 3000);",
        "}",
        "fire();",
        "return null;"
      ].join('\n'),
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 180, y: 620, wires: [[P + 'http_action']]
    },
    {
      id: P + 'http_action', type: 'http request', z: FID,
      name: 'Mission API (PUT/DELETE)',
      method: 'use', ret: 'txt', paytoqs: 'body',
      url: '', tls: 'tls_tak', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 420, y: 620, wires: [[P + 'log_action']]
    },
    {
      // v10.1.25 R1: rate mode, NOT a fixed delay — 'delay' shifted every DELETE by the
      // same 1s so N deletes still fired concurrently and raced TAK's delete-then-reinsert
      // mission_uid collection rewrite (duplicate mission_uid_pkey -> 500). 1 msg/sec
      // keeps at most one mission write in flight. Delay nodes are not template-synced:
      // existing engine tabs pick this up on the next config save / tab regeneration.
      id: P + 'delay_del', type: 'delay', z: FID,
      name: 'Rate limit 1/s', pauseType: 'rate', timeout: '1', timeoutUnits: 'seconds',
      rate: '1', nbRateUnits: '1', rateUnits: 'second',
      randomFirst: '1', randomLast: '5', randomUnits: 'seconds',
      drop: false, allowrate: false, outputs: 1,
      x: 420, y: 670, wires: [[P + 'http_action']]
    },
    {
      id: P + 'log_action', type: 'function', z: FID,
      name: 'Log API result',
      _templateKey: 'shared.log_action',
      func: [
        "var code = msg.statusCode || '?';",
        "var method = msg.method || '?';",
        "var feed = msg.topic || 'unknown';",
        "var ok = (code >= 200 && code < 300);",
        "var label = feed + ' ' + method + ' -> ' + code + (ok ? ' OK' : ' FAIL');",
        "if (!ok) {",
        "  var body = (typeof msg.payload === 'string') ? msg.payload.substring(0, 200) : '';",
        "  node.warn(label + (body ? ' - ' + body : ''));",
        "} else {",
        "  node.warn(label);",
        "}",
        "// ops #904: the feed's TAK mission does not exist (nobody created it in TAK Portal).",
        "// TAK answers every mission write with 404. That is not a bad uid: do not shrink the",
        "// chunk, and name the real cause (once an hour per mission, not once per chunk).",
        "var mm = /\\/missions\\/([^\\/?#]+)/.exec(String(msg.url || msg.responseUrl || ''));",
        "var mission = '';",
        "if (mm) { try { mission = decodeURIComponent(mm[1]); } catch (e) { mission = mm[1]; } }",
        "var gone = flow.get('_missionMissing') || {};",
        "if (msg._isBatchPut && method === 'PUT' && mission) {",
        "  if (code === 404) {",
        "    var nowMs = Date.now();",
        "    if (!gone[mission] || (nowMs - gone[mission]) > 3600000) {",
        "      gone[mission] = nowMs;",
        "      flow.set('_missionMissing', gone);",
        "      node.warn(feed + ': Mission \"' + mission + '\" does not exist on TAK Server. Create it in TAK Portal (Data Sync feed, Subscriber role).');",
        "    }",
        "    return msg;",
        "  }",
        "  if (gone[mission]) {",
        "    // Any answer but 404 (even a 500 for a uid with no CoT) proves the mission exists now.",
        "    delete gone[mission];",
        "    flow.set('_missionMissing', gone);",
        "    node.warn(feed + ': Mission \"' + mission + '\" now exists on TAK Server; writes resumed');",
        "  }",
        "}",
        "// v10.1.25 R4: adaptive chunk feedback — TAK 5.7 rejects an entire contents-PUT",
        "// when ANY uid in it lacks a CoT in the repository; shrink toward 1 so one bad",
        "// uid can't starve the whole feed (the next poll re-PUTs whatever is missing).",
        "if (msg._isBatchPut && method === 'PUT') {",
        "  var cur = flow.get('_putChunkSize') || 100;",
        "  if (!ok) {",
        "    if (cur > 1) {",
        "      var next = Math.max(1, Math.floor(cur / 2));",
        "      flow.set('_putChunkSize', next);",
        "      node.warn(feed + ': batch PUT failed — shrinking PUT chunk ' + cur + ' -> ' + next + ' for next poll (isolating a uid TAK rejects)');",
        "    } else {",
        "      var bad = (msg._sentUids && msg._sentUids[0]) || '?';",
        "      node.warn(feed + ': uid ' + bad + ' rejected by TAK (500 at chunk=1 — likely no CoT in repository); skipped this cycle');",
        "    }",
        "  } else if (cur < 100) {",
        "    var up = Math.min(100, cur * 2);",
        "    flow.set('_putChunkSize', up);",
        "    node.warn(feed + ': PUT healthy — chunk size restored ' + cur + ' -> ' + up);",
        "  }",
        "}",
        "return msg;"
      ].join('\n'),
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 640, y: 620, wires: [[]]
    }
  ];
}

// ════════════════════════════════════════════════════════════════
//  IPAWS Alerts tab — KML network link for ATAK
//  Serves GET /ipaws/alerts.kml  — add that URL as a KML Network Link
//  in ATAK (TAK Settings → Data Packages → Network Links or via
//  Overlay Manager → Add → URL).  Refresh: match your poll interval.
// ════════════════════════════════════════════════════════════════
// ════════════════════════════════════════════════════════════════
//  Tablet Command AVL engine
//  One card per agency in the Configurator → one Node-RED tab per card.
//  Streams CoT via TCP to TAK server — no DataSync / no KML.
//  Schema: latitude, longitude, radioName, time(epoch ms), vehicleStatus
// ════════════════════════════════════════════════════════════════

function makeTCEngineTab(feed) {
  const FID = 'flow_tc_' + feed.id;
  const P   = feed.id + '_tc_';

  const FN_TC_INIT = [
    "var cfg = (global.get('tc_configs')||[]).find(function(c){return c.configName==='"+feed.configName+"';});",
    "global.set('tc_last_fetch_"+feed.id+"', 0); // force immediate first poll",
    "if (!cfg) { node.warn('TC "+feed.configName+": config not found in global context'); return null; }",
    "return msg;"
  ].join('\n');

  const FN_TC_POLL = [
    "var cfg = (global.get('tc_configs')||[]).find(function(c){return c.configName==='"+feed.configName+"';});",
    "if (!cfg || !cfg.activated) return null;",
    "var intervalMs = Math.max(1, cfg.pollInterval||1) * 60000;",
    "var lastFetch  = global.get('tc_last_fetch_"+feed.id+"') || 0;",
    "if ((Date.now() - lastFetch) < intervalMs) return null;",
    "return msg;"
  ].join('\n');

  const FN_TC_BUILD_URL = [
    "var cfg = (global.get('tc_configs')||[]).find(function(c){return c.configName==='"+feed.configName+"';});",
    "if (!cfg || !cfg.activated) return null;",
    "var base = (cfg.agencyUrl||'').replace(/\\/+$/,'');",
    "msg.url    = base + '/0/query?where=1%3D1&outFields=*&returnGeometry=false&f=json';",
    "msg.method = 'GET';",
    "msg.headers = { 'User-Agent': 'infra-TAK/tabletcommand' };",
    "msg._tcCfg = cfg;",
    "return msg;"
  ].join('\n');

  const FN_TC_BUILD_COT = [
    TC_COT_TYPE_FN,
    "",
    "var cfg   = msg._tcCfg || (global.get('tc_configs')||[]).find(function(c){return c.configName==='"+feed.configName+"';}) || {};",
    "var data  = msg.payload || {};",
    "var feats = data.features || [];",
    "var knownUnits = global.get('tc_units_"+feed.id+"') || {};",
    "var tak   = global.get('tak_settings') || {};",
    "var host  = String(tak.serverUrl || '').replace(/^https?:\\/\\//i, '').replace(/\\/$/, '').trim() || tak.takHost || 'host.docker.internal';",
    "var baseP = Number(tak.streamingPort || tak.streamPort || 8089);",
    "var port  = Number(cfg.cotStreamPort) || baseP;",
    "var staleMs = (cfg.staleMinutes||5) * 60000;",
    "var sent  = 0;",
    "",
    "global.set('tc_last_fetch_"+feed.id+"', Date.now());",
    "",
    "feats.forEach(function(f) {",
    "  var a = f.attributes || {};",
    "  var radioName = (a.radioName||'').trim();",
    "  if (!radioName) return;",
    "  var lat = parseFloat(a.latitude);",
    "  var lon = parseFloat(a.longitude);",
    "  if (isNaN(lat)||isNaN(lon)) return;",
    "  var ts    = a.time ? new Date(a.time) : new Date();",
    "  var stale = new Date(ts.getTime() + staleMs);",
    "  var uid   = 'tc-' + (a.deviceUuid || ('obj-'+a.OBJECTID));",
    "  var ov    = knownUnits[radioName] || knownUnits[radioName.toUpperCase()] || {};",
    "  var callsign = ov.callsign || radioName;",
    "  var cotType  = ov.cotType  || tcCotType(radioName);",
    "  var iconRaw  = (ov.iconsetpath && String(ov.iconsetpath).trim()) || '';",
    "  var iconpath = iconRaw || tcDefaultIconset(cotType);",
    "  var _rmkFields = cfg.remarksFields && cfg.remarksFields.length ? cfg.remarksFields : null;",
    "  var remarks;",
    "  if (_rmkFields) {",
    "    var _rp = _rmkFields.map(function(k){ return k + ': ' + (a[k]||''); });",
    "    if (cfg.remarksCustomText) _rp.push(cfg.remarksCustomText);",
    "    remarks = _rp.join(' | ');",
    "  } else {",
    "    remarks = (cfg.configName||'TC') + ' | ' + radioName",
    "             + ' | Status: ' + (a.vehicleStatus||'') + ' | ' + ts.toLocaleString();",
    "  }",
    "  var detail = {",
    "    contact: [{ _attributes:{ callsign:callsign } }],",
    "    remarks: remarks,",
    "    status:  [{ _attributes:{ readiness:'true' } }]",
    "  };",
    "  if (iconpath) detail.usericon = [{ _attributes: { iconsetpath: iconpath } }];",
    "  var cotMsg = {",
    "    payload: {",
    "      event: {",
    "        _attributes: {",
    "          version:'2.0', uid:uid, type:cotType,",
    "          how:'m-g',",
    "          time:ts.toISOString(), start:ts.toISOString(), stale:stale.toISOString()",
    "        },",
    "        point:  { _attributes:{ lat:String(lat), lon:String(lon), hae:'9999999.0', ce:'50', le:'9999999.0' } },",
    "        detail: detail",
    "      }",
    "    },",
    "    host: host,",
    "    port: port",
    "  };",
    "  node.send(cotMsg);",
    "  sent++;",
    "});",
    "node.warn('TC "+feed.configName+": '+sent+' CoT events streamed from '+feats.length+' features');",
    "return null;"
  ].join('\n');

  return [
    // ── Tab ──
    {
      id: FID, type: 'tab',
      label: 'TC: ' + feed.configName,
      disabled: false,
      info: 'Tablet Command AVL engine for ' + feed.configName + '. Streams CoT via TCP — no DataSync.'
    },

    // ── Startup inject → immediate first poll ──
    {
      id: P+'init_inj', type: 'inject', z: FID,
      name: 'Startup init',
      props: [{ p:'payload' }],
      repeat: '', crontab: '',
      once: true, onceDelay: '3',
      topic: '', payload: '', payloadType: 'date',
      x: 160, y: 40, wires: [[P+'init_fn']]
    },
    {
      id: P+'init_fn', type: 'function', z: FID,
      name: 'Init TC config',
      func: FN_TC_INIT,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 380, y: 40, wires: [[P+'poll_fn']]
    },

    // ── 60-second timer → poll check ──
    {
      id: P+'timer', type: 'inject', z: FID,
      name: 'Every 60 s',
      props: [{ p:'payload' }],
      repeat: '60', crontab: '',
      once: false, onceDelay: '0',
      topic: '', payload: '', payloadType: 'date',
      x: 160, y: 100, wires: [[P+'poll_fn']]
    },
    {
      id: P+'poll_fn', type: 'function', z: FID,
      name: 'Check poll interval',
      func: FN_TC_POLL,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 380, y: 100, wires: [[P+'build_url']]
    },

    // ── Build URL → HTTP request → Build CoT ──
    {
      id: P+'build_url', type: 'function', z: FID,
      name: 'Build TC query URL',
      func: FN_TC_BUILD_URL,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 600, y: 100, wires: [[P+'http_req']]
    },
    {
      id: P+'http_req', type: 'http request', z: FID,
      name: 'GET TC FeatureServer',
      method: 'GET', ret: 'obj', paytoqs: 'ignore',
      url: '', tls: '', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 840, y: 100, wires: [[P+'build_cot']]
    },
    {
      id: P+'build_cot', type: 'function', z: FID,
      name: 'Build + stream CoT',
      func: FN_TC_BUILD_COT,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 1080, y: 100, wires: [[P+'cot_xml']]
    },

    // ── CoT JSON → XML → TCP out ──
    {
      id: P+'cot_xml', type: 'function', z: FID,
      name: 'CoT JSON -> XML',
      _templateKey: 'shared.cot_to_xml',
      func: FN_COT_TO_XML,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 300, y: 200, wires: [[P+'tcp_out']]
    },
    {
      id: P+'tcp_out', type: 'tcp out', z: FID,
      name: 'CoT -> TAK :8089',
      host: 'host.docker.internal', port: '8089', beserver: 'client',
      base64: false, doend: false, addCR: false, tls: 'tls_tak',
      x: 520, y: 200, wires: []
    },
    {
      id: P+'dbg', type: 'debug', z: FID,
      name: 'TC poll log',
      active: true, tosidebar: true, console: false, tostatus: true,
      complete: 'payload', targetType: 'msg',
      statusVal: '', statusType: 'auto',
      x: 1300, y: 100, wires: []
    }
  ];
}

const IPAWS_TAB_ID = 'flow_ipaws';

// ── Check poll interval then build NWS API request ──────────────
// Called by the 60-second timer inject; only proceeds if interval has elapsed.
const FN_IPAWS_POLL = [
  "var cfg = global.get('ipaws_config') || {};",
  "if (!cfg.activated) return null;",
  "var intervalMs = Math.max(1, cfg.pollInterval || 1) * 60 * 1000;",
  "var lastFetch = global.get('ipaws_last_fetch') || 0;",
  "if ((Date.now() - lastFetch) < intervalMs) return null;",
  "return msg;"
].join('\n');

const FN_IPAWS_BUILD_REQ = [
  "var cfg = global.get('ipaws_config') || {};",
  "if (!cfg.activated) return null;",
  "var params = ['status=actual'];",
  "if (cfg.states && cfg.states.length > 0) {",
  "  params.push('area=' + cfg.states.map(function(s){return String(s).trim().toUpperCase();}).filter(Boolean).join(','));",
  "}",
  "if (cfg.severity && cfg.severity.length > 0) {",
  "  params.push('severity=' + cfg.severity.join(','));",
  "}",
  "msg.url = 'https://api.weather.gov/alerts/active?' + params.join('&');",
  "msg.method = 'GET';",
  "msg.headers = { 'User-Agent': '(infra-TAK IPAWS, nodered@localhost)', 'Accept': 'application/geo+json' };",
  "return msg;"
].join('\n');

// ── Parse NWS GeoJSON → KML ──────────────────────────────────────
const FN_IPAWS_BUILD_KML = [
  "var data = msg.payload;",
  "var cfg  = global.get('ipaws_config') || {};",
  "",
  "// Return empty feed if not activated via Configurator",
  "if (cfg.activated === false) {",
  "  msg.payload = '<kml xmlns=\"http://www.opengis.net/kml/2.2\"><Document>' +",
  "    '<name>IPAWS Alerts (inactive)</name>' +",
  "    '<description>IPAWS feed not yet activated. Open the infra-TAK Configurator and click Deploy IPAWS.</description>' +",
  "    '</Document></kml>';",
  "  msg.headers = { 'Content-Type': 'application/vnd.google-earth.kml+xml' };",
  "  return msg;",
  "}",
  "",
  "// NAPSG Public Alert icons hosted on NAPSG S3 CDN (CC BY 4.0)",
  "// https://www.napsgfoundation.org/all-resources/symbology-library/",
  "var NAPSG_BASE = 'https://napsg-web.s3.amazonaws.com/symbology/data/PNG/Public_Alert/Public_Alerts_and_Warnings/';",
  "var NAPSG_ACT  = 'https://napsg-web.s3.amazonaws.com/symbology/data/PNG/Public_Alert/Public_Alerts_and_Warnings_%28Actions%29/';",
  "var NAPSG_SIZE = '_128_20151203.PNG';",
  "",
  "// icon key → full URL",
  "var ICON_URLS = {",
  "  'Tornado':           NAPSG_BASE + 'Tornado'           + NAPSG_SIZE,",
  "  'Blizzard_Warning':  NAPSG_BASE + 'Blizzard_Warning'  + NAPSG_SIZE,",
  "  'Civil_Emergency':   NAPSG_BASE + 'Civil_Emergency'   + NAPSG_SIZE,",
  "  'Dust_Storm':        NAPSG_BASE + 'Dust_Storm'        + NAPSG_SIZE,",
  "  'Earthquake':        NAPSG_BASE + 'Earthquake'        + NAPSG_SIZE,",
  "  'Fire':              NAPSG_BASE + 'Fire'              + NAPSG_SIZE,",
  "  'Flood':             NAPSG_BASE + 'Flood'             + NAPSG_SIZE,",
  "  'Hurricane':         NAPSG_BASE + 'Hurricane'         + NAPSG_SIZE,",
  "  'Law_Enforcement':   NAPSG_BASE + 'Law_Enforcement'   + NAPSG_SIZE,",
  "  'Nuclear_Power_Plant':NAPSG_BASE+ 'Nuclear_Power_Plant'+ NAPSG_SIZE,",
  "  'Radiological':      NAPSG_BASE + 'Radiological'      + NAPSG_SIZE,",
  "  'Shelter_in_Place':  NAPSG_ACT  + 'Shelter_in_Place'  + NAPSG_SIZE,",
  "  'Avalanche':         NAPSG_BASE + 'Avalanche'         + NAPSG_SIZE,",
  "};",
  "",
  "// Override base URL from config if set (must be a full URL ending in /)",
  "if (cfg.iconBaseUrl) {",
  "  var b = cfg.iconBaseUrl.replace(/\\/$/, '') + '/';",
  "  Object.keys(ICON_URLS).forEach(function(k){ ICON_URLS[k] = b + k + '.png'; });",
  "}",
  "",
  "if (msg.statusCode >= 400 || !data || !Array.isArray(data.features)) {",
  "  var errKml = '<?xml version=\"1.0\" encoding=\"UTF-8\"?>' +",
  "    '<kml xmlns=\"http://www.opengis.net/kml/2.2\"><Document>' +",
  "    '<name>IPAWS Error</name>' +",
  "    '<description>NWS API error — HTTP ' + (msg.statusCode||'?') + '</description>' +",
  "    '</Document></kml>';",
  "  msg.payload = errKml;",
  "  return msg;",
  "}",
  "var features = data.features;",
  "",
  "// NWS event type → NAPSG icon key",
  "var ICON_MAP = {",
  "  'Tornado Warning':'Tornado','Tornado Watch':'Tornado','Tornado Emergency':'Tornado',",
  "  'Severe Thunderstorm Warning':'Tornado','Severe Thunderstorm Watch':'Tornado',",
  "  'Flash Flood Warning':'Flood','Flash Flood Watch':'Flood','Flash Flood Emergency':'Flood',",
  "  'Flood Warning':'Flood','Flood Watch':'Flood','Flood Advisory':'Flood','Flood Statement':'Flood',",
  "  'Areal Flood Warning':'Flood','Areal Flood Watch':'Flood','Areal Flood Advisory':'Flood',",
  "  'Coastal Flood Warning':'Flood','Coastal Flood Watch':'Flood','Coastal Flood Advisory':'Flood',",
  "  'High Surf Warning':'Flood','High Surf Advisory':'Flood','Special Marine Warning':'Flood',",
  "  'Lake Shore Flood Warning':'Flood','Beach Hazards Statement':'Flood',",
  "  'Storm Surge Warning':'Flood','Storm Surge Watch':'Flood',",
  "  'Tsunami Warning':'Flood','Tsunami Watch':'Flood','Tsunami Advisory':'Flood',",
  "  'Red Flag Warning':'Fire','Fire Weather Watch':'Fire','Fire Warning':'Fire',",
  "  'Hurricane Warning':'Hurricane','Hurricane Watch':'Hurricane',",
  "  'Hurricane Local Statement':'Hurricane','Post-Tropical Cyclone Warning':'Hurricane',",
  "  'Tropical Storm Warning':'Hurricane','Tropical Storm Watch':'Hurricane',",
  "  'High Wind Warning':'Dust_Storm','High Wind Watch':'Dust_Storm','Wind Advisory':'Dust_Storm',",
  "  'Extreme Wind Warning':'Dust_Storm','Lake Wind Advisory':'Dust_Storm',",
  "  'Dust Storm Warning':'Dust_Storm','Blowing Dust Advisory':'Dust_Storm',",
  "  'Dense Smoke Advisory':'Dust_Storm','Air Quality Alert':'Dust_Storm','Air Stagnation Advisory':'Dust_Storm',",
  "  'Ashfall Warning':'Dust_Storm','Ashfall Advisory':'Dust_Storm',",
  "  'Winter Storm Warning':'Blizzard_Warning','Winter Storm Watch':'Blizzard_Warning',",
  "  'Blizzard Warning':'Blizzard_Warning','Ice Storm Warning':'Blizzard_Warning',",
  "  'Winter Weather Advisory':'Blizzard_Warning','Snow Squall Warning':'Blizzard_Warning',",
  "  'Heavy Snow Warning':'Blizzard_Warning','Freezing Rain Advisory':'Blizzard_Warning','Sleet Warning':'Blizzard_Warning',",
  "  'Wind Chill Warning':'Blizzard_Warning','Wind Chill Watch':'Blizzard_Warning','Wind Chill Advisory':'Blizzard_Warning',",
  "  'Freeze Warning':'Blizzard_Warning','Freeze Watch':'Blizzard_Warning','Frost Advisory':'Blizzard_Warning',",
  "  'Hard Freeze Warning':'Blizzard_Warning','Hard Freeze Watch':'Blizzard_Warning',",
  "  'Excessive Heat Warning':'Civil_Emergency','Excessive Heat Watch':'Civil_Emergency','Heat Advisory':'Civil_Emergency',",
  "  'Volcano Warning':'Earthquake','Volcano Watch':'Earthquake',",
  "  'Earthquake Warning':'Earthquake',",
  "  'Avalanche Warning':'Avalanche','Avalanche Watch':'Avalanche','Avalanche Advisory':'Avalanche',",
  "  'Hazardous Materials Warning':'Nuclear_Power_Plant','Chemical Hazard Warning':'Nuclear_Power_Plant',",
  "  'Nuclear Power Plant Warning':'Nuclear_Power_Plant',",
  "  'Radiological Hazard Warning':'Radiological',",
  "  'Child Abduction Emergency':'Civil_Emergency','AMBER Alert':'Civil_Emergency',",
  "  'Shelter In Place Warning':'Shelter_in_Place',",
  "  'Law Enforcement Warning':'Law_Enforcement',",
  "  'Local Area Emergency':'Civil_Emergency','Civil Emergency Message':'Civil_Emergency',",
  "  'Evacuation Immediate':'Civil_Emergency','Civil Danger Warning':'Civil_Emergency',",
  "  'Immediate Evacuation Warning':'Civil_Emergency','911 Telephone Outage Emergency':'Civil_Emergency'",
  "};",
  "",
  "// Severity → KML polygon/line colors (AABBGGRR format)",
  "var SEV_COLOR = {",
  "  'Extreme':  { fill:'660000ff', line:'ff0000ff' },",
  "  'Severe':   { fill:'6600a5ff', line:'ff00a5ff' },",
  "  'Moderate': { fill:'6600ffff', line:'ff00ffff' },",
  "  'Minor':    { fill:'66ff6400', line:'ffff6400' },",
  "  'Unknown':  { fill:'66808080', line:'ff808080' }",
  "};",
  "",
  "function xmlEsc(s) {",
  "  return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;');",
  "}",
  "",
  "function ringCoords(coords) {",
  "  return coords.map(function(c){return c[0]+','+c[1]+',0';}).join(' ');",
  "}",
  "",
  "function centroid(coords) {",
  "  var ln=0,lt=0,n=coords.length;",
  "  for(var i=0;i<n;i++){ln+=coords[i][0];lt+=coords[i][1];}",
  "  return {lon:ln/n, lat:lt/n};",
  "}",
  "",
  "function getRings(geom) {",
  "  // Returns array of coordinate rings from GeoJSON Polygon or MultiPolygon",
  "  if (!geom) return [];",
  "  if (geom.type === 'Polygon' && geom.coordinates && geom.coordinates[0]) {",
  "    return [geom.coordinates[0]];",
  "  }",
  "  if (geom.type === 'MultiPolygon' && geom.coordinates) {",
  "    return geom.coordinates.map(function(p){return p[0]||[];}).filter(function(r){return r.length>2;});",
  "  }",
  "  return [];",
  "}",
  "",
  "// Zone geometry cache — NWS zone boundaries rarely change, 5-day TTL is fine",
  "var ZONE_CACHE_KEY = 'ipaws_zone_geo';",
  "var ZONE_TTL = 5 * 24 * 3600 * 1000;",
  "var zoneCache = global.get(ZONE_CACHE_KEY) || {};",
  "var cacheNow = Date.now();",
  "",
  "// Collect all unique zone URLs referenced by zone-based alerts",
  "var allZoneUrls = {};",
  "features.forEach(function(f) {",
  "  if (!getRings(f.geometry).length) {",
  "    (f.properties.affectedZones || []).forEach(function(u) { allZoneUrls[u] = true; });",
  "  }",
  "});",
  "",
  "// Which zones are not yet cached (or expired)?",
  "var toFetch = Object.keys(allZoneUrls).filter(function(u) {",
  "  var c = zoneCache[u];",
  "  return !c || (cacheNow - c.ts) > ZONE_TTL;",
  "});",
  "",
  "// State/territory + NWS marine zone prefix centroids [lon, lat]",
  "// Used only as last-resort fallback when zone geometry fetch fails",
  "var STATE_CENTROIDS = {",
  "  'AL':[-86.9023,32.3182],'AK':[-153.3691,64.2008],'AZ':[-111.0937,34.2744],'AR':[-92.4426,34.7465],",
  "  'CA':[-119.4179,37.1551],'CO':[-105.5478,38.9972],'CT':[-72.7273,41.6032],'DE':[-75.5277,38.9108],",
  "  'FL':[-81.5158,27.7663],'GA':[-83.6431,32.9866],'HI':[-155.5828,19.8968],'ID':[-114.7420,44.2394],",
  "  'IL':[-89.1965,40.3495],'IN':[-86.2816,39.8494],'IA':[-93.2140,42.0115],'KS':[-98.3804,38.5266],",
  "  'KY':[-85.3021,37.6690],'LA':[-91.9623,31.1695],'ME':[-69.3819,44.6939],'MD':[-76.8021,39.0639],",
  "  'MA':[-71.5301,42.2302],'MI':[-84.5603,43.3266],'MN':[-94.6859,45.6945],'MS':[-89.6678,32.7364],",
  "  'MO':[-92.3022,38.4623],'MT':[-110.3626,46.8797],'NE':[-99.9018,41.4925],'NV':[-116.4194,38.8026],",
  "  'NH':[-71.5724,43.1939],'NJ':[-74.4057,40.0583],'NM':[-106.1126,34.5199],'NY':[-74.9481,42.1657],",
  "  'NC':[-79.0193,35.6301],'ND':[-101.0020,47.5289],'OH':[-82.9071,40.3888],'OK':[-97.0929,35.5653],",
  "  'OR':[-120.5542,44.5720],'PA':[-77.1945,40.5908],'RI':[-71.4774,41.6809],'SC':[-81.1637,33.8569],",
  "  'SD':[-99.9018,44.2998],'TN':[-86.6923,35.7478],'TX':[-99.3413,31.4757],'UT':[-111.0937,39.3210],",
  "  'VT':[-72.7107,44.0459],'VA':[-78.6569,37.4316],'WA':[-120.7401,47.4009],'WV':[-80.4549,38.9179],",
  "  'WI':[-89.6165,44.2685],'WY':[-107.5512,43.0760],",
  "  'DC':[-77.0369,38.9072],'PR':[-66.5901,18.2208],'VI':[-64.8963,17.7297],",
  "  'GU':[144.7937,13.4443],'AS':[-170.7020,-14.2710],'MP':[145.6739,14.8901],",
  "  'AN':[-70.0,40.5],'AM':[-78.0,32.0],'GM':[-89.5,27.0],",
  "  'PZ':[-124.5,38.5],'PH':[-157.5,21.0],'PK':[-153.0,57.5],'BZ':[-170.0,60.5],",
  "  'LS':[-86.5,47.0],'LM':[-87.0,44.0],'LH':[-83.0,44.5],'LE':[-81.0,42.0],'LO':[-77.0,43.5]",
  "};",
  "",
  "// ── Core KML builder (called once zone cache is warm) ──────────",
  "function buildKml(zc) {",
  "  var usedStyles = {};",
  "  var placemarkXml = [];",
  "  var nPoly = 0, nZone = 0, nPoint = 0, nSkip = 0;",
  "",
  "  features.forEach(function(f) {",
  "    var p = f.properties || {};",
  "    var event    = p.event    || 'Unknown';",
  "    var severity = p.severity || 'Unknown';",
  "    var icon     = ICON_MAP[event] || 'Civil_Emergency';",
  "    var sc       = SEV_COLOR[severity] || SEV_COLOR['Unknown'];",
  "    var styleId  = icon + '-' + severity.toLowerCase();",
  "    usedStyles[styleId] = { icon: icon, sc: sc };",
  "",
  "    var rings  = getRings(f.geometry);",
  "    var hasPoly = rings.length > 0;",
  "    var cen;",
  "",
  "    if (!hasPoly) {",
  "      // Look up zone polygons from cache",
  "      var zoneRings = [];",
  "      (p.affectedZones || []).forEach(function(u) {",
  "        var ce = zc[u];",
  "        if (ce && ce.geom) {",
  "          var r = getRings(ce.geom);",
  "          if (r.length) zoneRings = zoneRings.concat(r);",
  "        }",
  "      });",
  "      if (zoneRings.length) {",
  "        rings   = zoneRings;",
  "        hasPoly = true;",
  "        cen     = centroid(rings[0]);",
  "        nZone++;",
  "      } else {",
  "        // Last resort: state-centroid point",
  "        var ugcList = (p.geocode && p.geocode.UGC) || [];",
  "        var stCode  = ugcList.length ? ugcList[0].slice(0,2).toUpperCase() : '';",
  "        var stXY    = STATE_CENTROIDS[stCode];",
  "        if (!stXY) { nSkip++; return; }",
  "        cen    = { lon: stXY[0], lat: stXY[1] };",
  "        nPoint++;",
  "      }",
  "    } else {",
  "      cen = centroid(rings[0]);",
  "      nPoly++;",
  "    }",
  "",
  "    // ── Rich HTML description ───────────────────────────────────",
  "    var areaDesc = p.areaDesc   || '';",
  "    var descText = p.description || '';",
  "    var instr    = p.instruction || '';",
  "    var sender   = p.senderName || p.sender || '';",
  "    var expires  = p.expires   || p.ends   || '';",
  "    var onset    = p.onset     || p.effective || '';",
  "    var response = p.response  || '';",
  "",
  "    var descHtml = '<b>&#128205; Areas:</b><br/>' + areaDesc.replace(/;/g,'<br/>')",
  "      + '<br/><br/><b>&#128196; Details:</b><br/>' + descText.replace(/\\*/g,'•').replace(/\\n/g,'<br/>')",
  "      + (instr ? '<br/><br/><b>&#9888;&#65039; Instructions:</b><br/>' + instr.replace(/\\n/g,'<br/>') : '')",
  "      + '<br/><br/><table>'",
  "      + '<tr><td><b>Severity</b></td><td>' + severity + '</td></tr>'",
  "      + '<tr><td><b>Certainty</b></td><td>' + (p.certainty||'') + '</td></tr>'",
  "      + '<tr><td><b>Urgency</b></td><td>' + (p.urgency||'') + '</td></tr>'",
  "      + (response ? '<tr><td><b>Response</b></td><td>' + response + '</td></tr>' : '')",
  "      + (sender   ? '<tr><td><b>Issued by</b></td><td>' + sender + '</td></tr>' : '')",
  "      + (onset    ? '<tr><td><b>Effective</b></td><td>' + onset + '</td></tr>' : '')",
  "      + (expires  ? '<tr><td><b>Expires</b></td><td>' + expires + '</td></tr>' : '')",
  "      + '</table>';",
  "",
  "    var pmName = xmlEsc(event + ' \\u2014 ' + areaDesc.split(';')[0].trim());",
  "",
  "    var timeBlock = '';",
  "    if (onset || expires) {",
  "      timeBlock = '<TimeSpan>'",
  "        + (onset   ? '<begin>' + xmlEsc(onset)   + '</begin>' : '')",
  "        + (expires ? '<end>'   + xmlEsc(expires) + '</end>'   : '')",
  "        + '</TimeSpan>';",
  "    }",
  "",
  "    var descBlock = '<description><![CDATA[' + descHtml + ']]></description>';",
  "",
  "    // Polygon placemarks",
  "    if (hasPoly) rings.forEach(function(ring) {",
  "      if (ring.length < 3) return;",
  "      placemarkXml.push(",
  "        '<Placemark>',",
  "        '<name>' + pmName + '</name>',",
  "        '<styleUrl>#poly-' + styleId + '</styleUrl>',",
  "        timeBlock,",
  "        descBlock,",
  "        '<Polygon><tessellate>1</tessellate>',",
  "        '<outerBoundaryIs><LinearRing>',",
  "        '<coordinates>' + ringCoords(ring) + '</coordinates>',",
  "        '</LinearRing></outerBoundaryIs></Polygon>',",
  "        '</Placemark>'",
  "      );",
  "    });",
  "",
  "    // Center icon",
  "    placemarkXml.push(",
  "      '<Placemark>',",
  "      '<name>' + pmName + '</name>',",
  "      '<styleUrl>#icon-' + styleId + '</styleUrl>',",
  "      timeBlock,",
  "      descBlock,",
  "      '<Point><coordinates>' + cen.lon + ',' + cen.lat + ',0</coordinates></Point>',",
  "      '</Placemark>'",
  "    );",
  "  });",
  "",
  "  // Style elements",
  "  var styleXml = [];",
  "  Object.keys(usedStyles).forEach(function(sid) {",
  "    var s   = usedStyles[sid];",
  "    var url = xmlEsc(ICON_URLS[s.icon] || ICON_URLS['Civil_Emergency']);",
  "    styleXml.push(",
  "      '<Style id=\"poly-' + sid + '\">',",
  "      '<LineStyle><color>' + s.sc.line + '</color><width>2</width></LineStyle>',",
  "      '<PolyStyle><color>' + s.sc.fill + '</color><outline>1</outline></PolyStyle>',",
  "      '</Style>',",
  "      '<Style id=\"icon-' + sid + '\">',",
  "      '<LabelStyle><scale>0</scale></LabelStyle>',",
  "      '<IconStyle><Icon>',",
  "      '<href>' + url + '</href>',",
  "      '<hotSpot x=\"0.5\" y=\"0.5\" xunits=\"fraction\" yunits=\"fraction\"/>',",
  "      '</Icon></IconStyle>',",
  "      '</Style>'",
  "    );",
  "  });",
  "",
  "  var ts = new Date().toISOString();",
  "  var kml = [",
  "    '<kml xmlns=\"http://www.opengis.net/kml/2.2\">',",
  "    '<Document>',",
  "    '<name>IPAWS Active Alerts</name>',",
  "    '<description>NWS Active Alerts \\u2014 ' + ts + ' \\u2014 ' + features.length + ' alerts</description>',",
  "    styleXml.join('\\n'),",
  "    placemarkXml.join('\\n'),",
  "    '</Document></kml>'",
  "  ].join('\\n');",
  "",
  "  node.warn('IPAWS KML: ' + features.length + ' alerts \\u2192 ' + nPoly + ' inline-poly, ' + nZone + ' zone-poly, ' + nPoint + ' state-pt, ' + nSkip + ' skipped | zone cache: ' + Object.keys(zc).length + ' entries');",
  "  return kml;",
  "}",
  "",
  "// ── Sync path: all zones already cached — store KML and done ──",
  "if (toFetch.length === 0) {",
  "  var kml = buildKml(zoneCache);",
  "  global.set('ipaws_kml_cache', { kml: kml, ts: Date.now() });",
  "  global.set('ipaws_last_fetch', Date.now());",
  "  msg.payload = 'IPAWS: cache updated — ' + features.length + ' alerts at ' + new Date().toISOString();",
  "  return msg;",
  "}",
  "",
  "// ── Async path: fetch missing zone geometries then store KML ───",
  "var https = global.get('nodeHttps');",
  "function fetchZone(u) {",
  "  return new Promise(function(resolve) {",
  "    var req = https.get(u, { headers: { 'User-Agent': '(infra-TAK IPAWS, nodered@localhost)', 'Accept': 'application/geo+json' } }, function(res) {",
  "      var buf = '';",
  "      res.on('data', function(c) { buf += c; });",
  "      res.on('end', function() {",
  "        try { var d = JSON.parse(buf); resolve({ u: u, geom: d && d.geometry ? d.geometry : null }); }",
  "        catch(e) { resolve({ u: u, geom: null }); }",
  "      });",
  "    });",
  "    req.on('error', function() { resolve({ u: u, geom: null }); });",
  "    req.setTimeout(15000, function() { req.destroy(); resolve({ u: u, geom: null }); });",
  "  });",
  "}",
  "node.warn('IPAWS: fetching ' + toFetch.length + ' uncached zone geometries...');",
  "Promise.all(toFetch.map(fetchZone)).then(function(results) {",
  "  var newCount = 0;",
  "  results.forEach(function(r) {",
  "    zoneCache[r.u] = { geom: r.geom || null, ts: cacheNow };",
  "    if (r.geom) newCount++;",
  "  });",
  "  global.set(ZONE_CACHE_KEY, zoneCache);",
  "  node.warn('IPAWS: zone fetch done — ' + newCount + '/' + toFetch.length + ' geometries retrieved');",
  "  var kml = buildKml(zoneCache);",
  "  global.set('ipaws_kml_cache', { kml: kml, ts: Date.now() });",
  "  global.set('ipaws_last_fetch', Date.now());",
  "  msg.payload = 'IPAWS: cache updated — ' + features.length + ' alerts (zone fetch) at ' + new Date().toISOString();",
  "  node.send(msg);",
  "}).catch(function(err) {",
  "  node.warn('IPAWS zone fetch error: ' + (err.message || err) + ' — using partial cache');",
  "  var kml = buildKml(zoneCache);",
  "  global.set('ipaws_kml_cache', { kml: kml, ts: Date.now() });",
  "  global.set('ipaws_last_fetch', Date.now());",
  "  msg.payload = 'IPAWS: cache updated with partial zone data — ' + features.length + ' alerts';",
  "  node.send(msg);",
  "});",
  "return; // async — node.send() called from Promise"
].join('\n');

// ── Save IPAWS config ────────────────────────────────────────────
const FN_IPAWS_SAVE_CFG = [
  "var body = msg.payload || {};",
  "var existing = global.get('ipaws_config') || {};",
  "var updated = Object.assign({}, existing, body);",
  "global.set('ipaws_config', updated);",
  "// Reset fetch timestamp so next timer tick triggers immediate re-fetch with new settings",
  "global.set('ipaws_last_fetch', 0);",
  CFG_BACKUP_SNIPPET,
  "msg.payload = { ok: true, config: updated };",
  "return msg;"
].join('\n');

// ── Get IPAWS config ─────────────────────────────────────────────
const FN_IPAWS_GET_CFG = [
  "var cfg = global.get('ipaws_config') || {};",
  "msg.payload = { ok: true, config: cfg };",
  "return msg;"
].join('\n');

// ── Init default config on startup ──────────────────────────────
const FN_IPAWS_INIT = [
  "var existing = global.get('ipaws_config');",
  "if (!existing || !existing._initialized) {",
  "  global.set('ipaws_config', {",
  "    _initialized: true,",
  "    activated: false,",
  "    severity: ['Extreme', 'Severe'],",
  "    states: [],",
  "    pollInterval: 1,",
  "    iconBaseUrl: ''",
  "  });",
  "  node.warn('IPAWS: default config initialized — activate via Configurator to enable KML feed');",
  "}",
  "return msg; // chain to poll_fn for immediate first fetch attempt"
].join('\n');

// ── Serve cached KML to ATAK clients ────────────────────────────
// HTTP handler — instant response from global context cache.
const FN_IPAWS_SERVE_KML = [
  "var cfg = global.get('ipaws_config') || {};",
  "if (!cfg.activated) {",
  "  msg.payload = '<kml xmlns=\"http://www.opengis.net/kml/2.2\"><Document>' +",
  "    '<name>IPAWS Alerts (inactive)</name>' +",
  "    '<description>IPAWS feed not yet activated. Open the infra-TAK Configurator and click Deploy IPAWS.</description>' +",
  "    '</Document></kml>';",
  "  msg.headers = { 'Content-Type': 'application/vnd.google-earth.kml+xml; charset=utf-8' };",
  "  return msg;",
  "}",
  "var cache = global.get('ipaws_kml_cache');",
  "if (!cache || !cache.kml) {",
  "  var mins = cfg.pollInterval || 1;",
  "  msg.payload = '<kml xmlns=\"http://www.opengis.net/kml/2.2\"><Document>' +",
  "    '<name>IPAWS Alerts (initializing)</name>' +",
  "    '<description>Feed is initializing — first build within ' + mins + ' minute(s). Check back shortly.</description>' +",
  "    '</Document></kml>';",
  "  msg.headers = { 'Content-Type': 'application/vnd.google-earth.kml+xml; charset=utf-8' };",
  "  return msg;",
  "}",
  "msg.payload = cache.kml;",
  "msg.headers = { 'Content-Type': 'application/vnd.google-earth.kml+xml; charset=utf-8' };",
  "return msg;"
].join('\n');

function makeIpawsTab() {
  const Z = IPAWS_TAB_ID;
  return [
    {
      id: Z, type: 'tab',
      label: 'IPAWS Alerts',
      disabled: false,
      info: 'FEMA IPAWS / NWS active alerts KML feed for ATAK.\n' +
            'KML is pre-built on a configurable timer (default: every 1 min).\n' +
            'GET /ipaws/alerts.kml instantly serves the cached KML — any number of\n' +
            'ATAK clients at any poll interval only costs 1 NWS API call per interval.\n' +
            'Configure via Configurator or POST /ipaws/config.'
    },

    // ── Startup init → immediate first poll attempt ───────────────
    {
      id: Z + '_init_inj', type: 'inject', z: Z,
      name: 'Startup init',
      props: [{ p: 'payload' }],
      repeat: '', crontab: '',
      once: true, onceDelay: '2',
      topic: '', payload: '', payloadType: 'date',
      x: 160, y: 40, wires: [[Z + '_init_fn']]
    },
    {
      id: Z + '_init_fn', type: 'function', z: Z,
      name: 'Init default config',
      func: FN_IPAWS_INIT,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 400, y: 40, wires: [[Z + '_poll_fn']]
    },

    // ── 60-second timer → poll check → NWS fetch ─────────────────
    {
      id: Z + '_timer_inj', type: 'inject', z: Z,
      name: 'Every 60 s',
      props: [{ p: 'payload' }],
      repeat: '60', crontab: '',
      once: false, onceDelay: '0',
      topic: '', payload: '', payloadType: 'date',
      x: 160, y: 100, wires: [[Z + '_poll_fn']]
    },
    {
      id: Z + '_poll_fn', type: 'function', z: Z,
      name: 'Check poll interval',
      func: FN_IPAWS_POLL,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 400, y: 100, wires: [[Z + '_fn_req']]
    },
    {
      id: Z + '_fn_req', type: 'function', z: Z,
      name: 'Build NWS request',
      func: FN_IPAWS_BUILD_REQ,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 640, y: 100, wires: [[Z + '_http_nws']]
    },
    {
      id: Z + '_http_nws', type: 'http request', z: Z,
      name: 'GET NWS alerts',
      method: 'use', ret: 'obj', paytoqs: 'ignore',
      url: '', tls: '', persist: false, proxy: '',
      insecureHTTPParser: false, authType: '',
      senderr: false, headers: [],
      x: 880, y: 100, wires: [[Z + '_fn_kml']]
    },
    {
      id: Z + '_fn_kml', type: 'function', z: Z,
      name: 'Build + cache IPAWS KML',
      func: FN_IPAWS_BUILD_KML,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 1120, y: 100, wires: [[Z + '_dbg_kml']]
    },
    {
      id: Z + '_dbg_kml', type: 'debug', z: Z,
      name: 'Cache update log',
      active: true, tosidebar: true, console: false, tostatus: true,
      complete: 'payload', targetType: 'msg',
      statusVal: '', statusType: 'auto',
      x: 1360, y: 100, wires: []
    },

    // ── KML endpoint — instant serve from cache ───────────────────
    {
      id: Z + '_c_kml', type: 'comment', z: Z,
      name: '── GET /ipaws/alerts.kml  ← ATAK Network Link URL (served from cache) ──',
      info: '', x: 320, y: 200, wires: []
    },
    {
      id: Z + '_hi_kml', type: 'http in', z: Z,
      name: 'GET /ipaws/alerts.kml',
      url: '/ipaws/alerts.kml', method: 'get',
      upload: false, swaggerDoc: '',
      x: 180, y: 240, wires: [[Z + '_fn_serve']]
    },
    {
      id: Z + '_fn_serve', type: 'function', z: Z,
      name: 'Serve cached KML',
      func: FN_IPAWS_SERVE_KML,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 420, y: 240, wires: [[Z + '_ho_kml']]
    },
    {
      id: Z + '_ho_kml', type: 'http response', z: Z,
      name: '', statusCode: '200',
      headers: {},
      x: 640, y: 240, wires: []
    },

    // ── Config API ───────────────────────────────────────────────
    {
      id: Z + '_c_cfg', type: 'comment', z: Z,
      name: '── Config API  GET/POST /ipaws/config ──',
      info: '', x: 220, y: 340, wires: []
    },
    {
      id: Z + '_hi_cfg_get', type: 'http in', z: Z,
      name: 'GET /ipaws/config',
      url: '/ipaws/config', method: 'get',
      upload: false, swaggerDoc: '',
      x: 180, y: 380, wires: [[Z + '_fn_get_cfg']]
    },
    {
      id: Z + '_fn_get_cfg', type: 'function', z: Z,
      name: 'Get IPAWS config',
      func: FN_IPAWS_GET_CFG,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 420, y: 380, wires: [[Z + '_ho_cfg_get']]
    },
    {
      id: Z + '_ho_cfg_get', type: 'http response', z: Z,
      name: '', statusCode: '200',
      headers: { 'content-type': 'application/json' },
      x: 660, y: 380, wires: []
    },
    {
      id: Z + '_hi_cfg_post', type: 'http in', z: Z,
      name: 'POST /ipaws/config',
      url: '/ipaws/config', method: 'post',
      upload: false, swaggerDoc: '',
      x: 180, y: 440, wires: [[Z + '_fn_save_cfg']]
    },
    {
      id: Z + '_fn_save_cfg', type: 'function', z: Z,
      name: 'Save IPAWS config',
      func: FN_IPAWS_SAVE_CFG,
      outputs: 1, timeout: '', noerr: 0,
      initialize: '', finalize: '', libs: [],
      x: 420, y: 440, wires: [[Z + '_ho_cfg_post']]
    },
    {
      id: Z + '_ho_cfg_post', type: 'http response', z: Z,
      name: '', statusCode: '200',
      headers: { 'content-type': 'application/json' },
      x: 660, y: 440, wires: []
    }
  ];
}

// ════════════════════════════════════════════════════════════════
//  PulsePoint — streaming CoT over TCP (same delivery model as Tablet Command;
//  not KML / not Data Sync). Polls PulsePoint web API per [snstac/pulsecot](https://github.com/snstac/pulsecot).
// ════════════════════════════════════════════════════════════════

const PULSEPOINT_TAB_ID = 'flow_pulsepoint_cfg';

// ── Per-agency poll check (parameterised by __CONFIG_NAME__) ──────────────────
const FN_PP_POLL_V2 = [
  "var _cn = '__CONFIG_NAME__';",
  "var _cfgs = global.get('pp_configs') || [];",
  "if (!Array.isArray(_cfgs)) { try { _cfgs = JSON.parse(_cfgs); } catch(e) { _cfgs = []; } }",
  "var cfg = _cfgs.find(function(c){ return c.configName === _cn; }) || {};",
  "if (!cfg.activated) return null;",
  "var intervalMs = Math.max(15, Number(cfg.pollIntervalSec) || 60) * 1000;",
  "var lastKey = 'pp_last_fetch___FEED_ID__';",
  "var lastFetch = global.get(lastKey) || 0;",
  // The inject fires on a FIXED period, but pp_last_fetch is stamped at the END of the
  // previous fetch->build->stream cycle (see FN_PP_BUILD). Elapsed was therefore always
  // short by that cycle's duration, every other tick failed this test, and the real poll
  // rate was exactly HALF the configured one -- a 15s config measured as 30s actual on
  // test6 2026-09-18. The stale deadline (pollSec + 15) then coincided with the refresh
  // instead of leading it, so a marker could expire on the device just as its replacement
  // arrived. Allow a tolerance so a fixed-period inject lands on the tick it was scheduled
  // for. The default above is 60 to match effPollSec in FN_PP_BUILD: they were 120 and 60,
  // so an unset pollIntervalSec polled every 120s while marking CoT stale after 75s --
  // permanently expired between polls.
  "var tolMs = Math.min(5000, Math.floor(intervalMs / 4));",
  "if ((Date.now() - lastFetch) < (intervalMs - tolMs)) return null;",
  "msg._ppCfg = cfg;",
  "return msg;"
].join('\n');

// ── Per-agency fetch (parameterised) ─────────────────────────────────────────
// Reads cfg from msg._ppCfg (set by poll check)

// HTTPS GET + AES decode (same algorithm as pulsecot gnu.decode_pulse).
const FN_PP_FETCH_V2 = [
  "var cfg = msg._ppCfg || {};",
  "if (!cfg.activated) return null;",
  "var rawIds = String(cfg.agencyIds || '').split(/[,\\s]+/).map(function(s){ return s.trim(); }).filter(Boolean);",
  "if (!rawIds.length) { node.warn('PulsePoint: no agency IDs configured'); return null; }",
  "var https = global.get('nodeHttps');",
  "if (!https) { node.warn('PulsePoint: nodeHttps missing'); return null; }",
  "var urlMod = global.get('nodeUrl');",
  "var crypto = global.get('nodeCrypto');",
  "if (!urlMod || !crypto) { node.warn('PulsePoint: nodeUrl/nodeCrypto missing from functionGlobalContext - redeploy Node-RED'); return null; }",
  "var base = String(cfg.ppBaseUrl || 'https://api.pulsepoint.org/v1/webapp').replace(/\\/+$/, '');",
  "var hdr = {",
  "  'accept': '*/*',",
  "  'accept-language': 'en-US,en;q=0.9',",
  "  'user-agent': 'infra-TAK/pulsepoint',",
  "  'referer': 'https://web.pulsepoint.org/'",
  "};",
  "function decodePulse(data) {",
  "  if (!data || !data.ct || !data.iv || !data.s) return data;",
  "  var ct = Buffer.from(data.ct, 'base64');",
  "  var iv = Buffer.from(String(data.iv), 'hex');",
  "  var salt = Buffer.from(String(data.s), 'hex');",
  "  var ekey = 'CommonIncidents';",
  "  var token = ekey[13] + ekey[1] + ekey[2] + 'brady' + '5' + 'r' + ekey.toLowerCase()[6] + ekey[5] + 'gs';",
  "  var key = Buffer.alloc(0);",
  "  var block = null;",
  "  while (key.length < 32) {",
  "    var h = crypto.createHash('md5');",
  "    if (block) h.update(block);",
  "    h.update(token, 'utf8');",
  "    h.update(salt);",
  "    block = h.digest();",
  "    key = Buffer.concat([key, block]);",
  "  }",
  "  key = key.slice(0, 32);",
  "  var decipher = crypto.createDecipheriv('aes-256-cbc', key, iv);",
  "  var dec = Buffer.concat([decipher.update(ct), decipher.final()]);",
  "  var q = 34;",
  "  var end = dec.lastIndexOf(q);",
  "  if (end < 1) throw new Error('decode: no trailing quote');",
  "  var txt = dec.slice(1, end).toString('utf8');",
  "  txt = txt.split(String.fromCharCode(92,34)).join(String.fromCharCode(34));",
  "  txt = txt.split(String.fromCharCode(92,92,34)).join(String.fromCharCode(39));",
  "  return JSON.parse(txt);",
  "}",
  "function activeList(dec) {",
  "  if (!dec || typeof dec !== 'object') return [];",
  "  var w = dec.incidents;",
  "  if (!w) return [];",
  "  var act = w.active;",
  "  if (Array.isArray(act)) return act;",
  "  if (act && typeof act === 'object') return Object.keys(act).map(function(k){ return act[k]; });",
  "  return [];",
  "}",
  // ops #1077: PulsePoint's AWS WAF answers with HTTP 202, an empty body and the header
  // x-amzn-waf-action: challenge (a bot challenge). The old code ran JSON.parse('') on that
  // and logged "Unexpected end of JSON input", which hid the real cause. Classify the reply
  // BEFORE parsing. We never try to solve or evade the challenge: we say what it is and back off.
  "function getJson(u, cb) {",
  "  var p = urlMod.parse(u);",
  "  var opts = { hostname: p.hostname, port: p.port || 443, path: p.path, method: 'GET', headers: hdr };",
  "  var req = https.request(opts, function(res) {",
  "    var buf = '';",
  "    res.setEncoding('utf8');",
  "    res.on('data', function(c){ buf += c; });",
  "    res.on('end', function(){",
  "      var waf = String((res.headers || {})['x-amzn-waf-action'] || '').toLowerCase();",
  "      if (waf === 'challenge' || waf === 'captcha' || waf === 'block' || res.statusCode === 429 || (res.statusCode === 202 && !buf.length)) {",
  "        var why = waf ? ('WAF ' + waf) : (res.statusCode === 429 ? 'rate limited' : 'empty reply');",
  "        var be = new Error('blocked by PulsePoint bot protection (HTTP ' + res.statusCode + ', ' + why + ')');",
  "        be.ppBlocked = true;",
  "        return cb(be, res.statusCode, null);",
  "      }",
  "      if (res.statusCode !== 200) return cb(null, res.statusCode, null);",
  "      try { cb(null, res.statusCode, JSON.parse(buf)); }",
  "      catch(e) { cb(new Error('reply was not JSON (HTTP ' + res.statusCode + ', ' + buf.length + ' bytes)'), res.statusCode, null); }",
  "    });",
  "  });",
  "  req.on('error', function(e){ cb(e); });",
  "  req.setTimeout(25000, function(){ try { req.destroy(); } catch(_e){} cb(new Error('timeout')); });",
  "  req.end();",
  "}",
  // Backoff while challenged (ops #1077): 5, 10, 20, 40 then 60 minutes between tries, so this
  // server does not keep hitting the challenge every poll. State is global context, per feed.
  "var _bk = 'pp_block___FEED_ID__';",
  "var _bs = global.get(_bk) || {};",
  "if (_bs.until && Date.now() < _bs.until) return null;",
  "var pending = rawIds.length;",
  "var all = [];",
  "var errs = [];",
  "var blocked = 0;",
  "rawIds.forEach(function(aid) {",
  "  var u = base + '?resource=incidents&agencyid=' + encodeURIComponent(aid);",
  "  getJson(u, function(err, code, j) {",
  "    if (err) { errs.push(aid + ':' + err.message); if (err.ppBlocked) blocked++; }",
  "    else if (code !== 200) errs.push(aid + ':HTTP' + code);",
  "    else try {",
  "      var dec = (j && j.ct) ? decodePulse(j) : j;",
  "      activeList(dec).forEach(function(inc) { if (inc && inc.ID) all.push(inc); });",
  "    } catch(e2) { errs.push(aid + ':' + e2.message); }",
  "    pending--;",
  "    if (pending > 0) return;",
  "    if (blocked === rawIds.length) {",
  "      var fails = (_bs.fails || 0) + 1;",
  "      var waitMin = Math.min(60, 5 * Math.pow(2, fails - 1));",
  "      global.set(_bk, { fails: fails, until: Date.now() + waitMin * 60000 });",
  "      node.warn('PulsePoint: ' + errs[0] + '. All ' + rawIds.length + ' agencies were refused, so no incidents can be fetched. infra-TAK does not work around this. Next try in ' + waitMin + ' min.');",
  "      return;",
  "    }",
  "    if (_bs.fails) { global.set(_bk, {}); node.warn('PulsePoint: access restored after ' + _bs.fails + ' blocked tries'); }",
  "    if (errs.length) node.warn('PulsePoint fetch: ' + errs.join(' | '));",
  "    var sk = {}; var dedup = [];",
  "    all.forEach(function(inc) {",
  "      var u = 'PP-' + String(inc.AgencyID||'x') + '-' + String(inc.ID);",
  "      if (sk[u]) return;",
  "      sk[u] = true;",
  "      dedup.push(inc);",
  "    });",
  "    msg._ppIncidents = dedup;",
  "    node.send(msg);",
  "  });",
  "});",
  "return;"
].join('\n');

const FN_PP_BUILD_COT_V2 = [
  "var cfg = msg._ppCfg || {};",
  "if (!cfg.activated) return null;",
  "var incidents = msg._ppIncidents || [];",
  "var tak = global.get('tak_settings') || {};",
  "var host = String(tak.serverUrl || '').replace(/^https?:\\/\\//i, '').replace(/\\/$/, '').trim() || tak.takHost || 'host.docker.internal';",
  "var baseP = Number(tak.streamingPort || tak.streamPort || 8089);",
  "var port = Number(cfg.cotStreamPort) || baseP;",
  "var icon = cfg.uniformIcon || {};",
  "var cotType = String(icon.cotType || 'a-u-G').trim() || 'a-u-G';",
  "var iconpath = String(icon.iconsetpath || '').trim();",
  "if (!iconpath) iconpath = 'f7f71666-8b28-4b57-9fbb-e38e61d33b79/Google/caution.png';",
  "// Stale is a HEARTBEAT DEADLINE, not a lifetime. If the next poll does not",
  "// re-publish this incident then it is no longer active and the marker should",
  "// expire by itself, rather than sitting on the map for cotStaleSec (600s by",
  "// default) after the call already cleared.",
  "//",
  "// The inject repeat is set from pollIntervalSec when the tab is built, so the",
  "// configured interval IS the heartbeat. 15s floor matches the poll gate's own",
  "// Math.max(15, ...). Stale is heartbeat + margin: one missed beat will not",
  "// flicker the marker, but a cleared call disappears within about two cycles",
  "// instead of sitting on the map for ten minutes.",
  "var effPollSec = Math.max(15, Number(cfg.pollIntervalSec) || 60);",
  "var staleSec = effPollSec + 15;",
  "var _prevKey = 'pp_prev_uids___FEED_ID__';",
  "var prev = global.get(_prevKey) || {};",
  "var curr = {};",
  "var nowIso = new Date().toISOString();",
  "incidents.forEach(function(inc) {",
  "  var lat = parseFloat(inc.Latitude);",
  "  var lon = parseFloat(inc.Longitude);",
  "  if (isNaN(lat) || isNaN(lon)) return;",
  "  if (String(inc.Latitude) === '0.0000000000' && String(inc.Longitude) === '0.0000000000') return;",
  "  var uid = 'PP-' + String(inc.AgencyID || 'x') + '-' + String(inc.ID);",
  "  curr[uid] = true;",
  "});",
  "var stalePast = new Date(Date.now() - 5000).toISOString();",
  "Object.keys(prev).forEach(function(uid) {",
  "  if (curr[uid]) return;",
  "  node.send({",
  "    payload: {",
  "      event: {",
  "        _attributes: { version:'2.0', uid:uid, type:cotType, how:'m-g', time: nowIso, start: nowIso, stale: stalePast },",
  "        point: { _attributes:{ lat:'0', lon:'0', hae:'9999999.0', ce:'9999999', le:'9999999.0' } },",
  "        detail: { status: [{ _attributes:{ readiness:'false' } }] }",
  "      }",
  "    },",
  "    host: host, port: port",
  "  });",
  "});",
  "var sent = 0;",
  "incidents.forEach(function(inc) {",
  "  var lat = parseFloat(inc.Latitude);",
  "  var lon = parseFloat(inc.Longitude);",
  "  if (isNaN(lat) || isNaN(lon)) return;",
  "  if (String(inc.Latitude) === '0.0000000000' && String(inc.Longitude) === '0.0000000000') return;",
  "  var uid = 'PP-' + String(inc.AgencyID || 'x') + '-' + String(inc.ID);",
  "  var startStr = inc.CallReceivedDateTime || nowIso;",
  "  var st = new Date(startStr);",
  "  if (isNaN(st.getTime())) st = new Date();",
  "  // Stale means 'valid for the next N seconds', so it is measured from NOW.",
  "  // Anchoring it to CallReceivedDateTime shipped every update to a long-running",
  "  // incident already expired -- a 40-minute structure fire arrived with a stale",
  "  // time 30 minutes in the past and ATAK dropped it (observed 2026-09-17).",
  "  var stl = new Date(Math.max(Date.now(), st.getTime()) + staleSec * 1000);",
  "  var ct = inc.PulsePointIncidentCallType || '';",
  "  var addr = (inc.FullDisplayAddress || '').trim();",
  "  // Marker label is the CALL TYPE, not the address -- operator request 2026-09-17.",
  "  // Codes are expanded where we know them; anything unrecognised falls through as",
  "  // the raw code rather than being guessed at. Address stays in remarks.",
  "  var PP_TYPES = {ME:'Medical',TC:'Traffic Collision',SF:'Structure Fire',",
  "    OF:'Outside Fire',VF:'Vehicle Fire',WF:'Wildland Fire',CF:'Commercial Fire',",
  "    RF:'Residential Fire',IFT:'Transport',PS:'Public Service',GAS:'Gas Leak',",
  "    HMR:'Hazmat',EX:'Explosion',LO:'Lockout',AA:'Auto Aid',MU:'Mutual Aid',",
  "    TCE:'Traffic Collision (Extrication)',AI:'Alarm',FA:'Fire Alarm',",
  "    MA:'Medical Alarm',WA:'Water Rescue',TE:'Technical Rescue'};",
  "  var cs = (PP_TYPES[ct] || ct || 'PulsePoint').substring(0, 100);",
  "  var remarks = 'PulsePoint | ' + ct + ' | ' + addr;",
  "  var detail = {",
  "    contact: [{ _attributes:{ callsign: cs } }],",
  "    remarks: remarks,",
  "    status: [{ _attributes:{ readiness:'true' } }]",
  "  };",
  "  if (iconpath) detail.usericon = [{ _attributes:{ iconsetpath: iconpath } }];",
  "  node.send({",
  "    payload: {",
  "      event: {",
  "        _attributes: {",
  "          version:'2.0', uid: uid, type: cotType, how:'m-g',",
  "          time: st.toISOString(), start: st.toISOString(), stale: stl.toISOString()",
  "        },",
  "        point: { _attributes:{ lat:String(lat), lon:String(lon), hae:'9999999.0', ce:'50', le:'9999999.0' } },",
  "        detail: detail",
  "      }",
  "    },",
  "    host: host, port: port",
  "  });",
  "  sent++;",
  "});",
  "global.set(_prevKey, curr);",
  "global.set('pp_last_fetch___FEED_ID__', Date.now());",
  "var dropped = 0;",
  "Object.keys(prev).forEach(function(u){ if (!curr[u]) dropped++; });",
  "node.warn('PulsePoint: ' + sent + ' CoT streamed (TCP), ' + dropped + ' cleared');",
  "return null;"
].join('\n');

// ── PP config CRUD (array-based, like TC) ────────────────────────────────────
const FN_PP_SAVE = [
  ARRAY_GUARD,
  "var cfg = msg.payload || {};",
  "if (!cfg.id) { msg.payload = { ok:false, error:'missing id' }; return msg; }",
  "var configs = _coerceArr(global.get('pp_configs'));",
  "var idx = configs.findIndex(function(c){ return c.id === cfg.id; });",
  "if (idx >= 0) { configs[idx] = cfg; } else { configs.push(cfg); }",
  "global.set('pp_configs', configs);",
  CFG_BACKUP_SNIPPET,
  "msg.payload = { ok: true, configCount: configs.length };",
  "return msg;"
].join('\n');

const FN_PP_LOAD = [
  ARRAY_GUARD,
  "var configs = _coerceArr(global.get('pp_configs'));",
  "msg.payload = { configs: configs };",
  "return msg;"
].join('\n');

const FN_PP_DELETE = [
  ARRAY_GUARD,
  "var id = (msg.payload || {}).id;",
  "if (!id) { msg.payload = { ok:false, error:'missing id' }; return msg; }",
  "var configs = _coerceArr(global.get('pp_configs')).filter(function(c){ return c.id !== id; });",
  "global.set('pp_configs', configs);",
  CFG_BACKUP_SNIPPET,
  "msg.payload = { ok: true, configCount: configs.length };",
  "return msg;"
].join('\n');

function makePulsepointTab() {
  const Z = PULSEPOINT_TAB_ID;
  return [
    {
      id: Z, type: 'tab',
      label: 'PulsePoint Config API',
      disabled: false,
      info: 'CRUD endpoints for multi-agency PulsePoint configs (pp_configs[]). Per-agency engine tabs created dynamically via Configurator.'
    },
    // ── Save ──────────────────────────────────────────────────────
    {
      id: Z + '_hi_save', type: 'http in', z: Z,
      name: 'POST /pp/config/save', url: '/pp/config/save', method: 'post',
      upload: false, swaggerDoc: '', x: 180, y: 80, wires: [[Z + '_fn_save']]
    },
    {
      id: Z + '_fn_save', type: 'function', z: Z,
      name: 'Save PP config', func: FN_PP_SAVE,
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 420, y: 80, wires: [[Z + '_ho_save']]
    },
    {
      id: Z + '_ho_save', type: 'http response', z: Z,
      name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
      x: 640, y: 80, wires: []
    },
    // ── Load ──────────────────────────────────────────────────────
    {
      id: Z + '_hi_load', type: 'http in', z: Z,
      name: 'GET /pp/config/load', url: '/pp/config/load', method: 'get',
      upload: false, swaggerDoc: '', x: 180, y: 140, wires: [[Z + '_fn_load']]
    },
    {
      id: Z + '_fn_load', type: 'function', z: Z,
      name: 'Load PP configs', func: FN_PP_LOAD,
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 420, y: 140, wires: [[Z + '_ho_load']]
    },
    {
      id: Z + '_ho_load', type: 'http response', z: Z,
      name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
      x: 640, y: 140, wires: []
    },
    // ── Delete ────────────────────────────────────────────────────
    {
      id: Z + '_hi_del', type: 'http in', z: Z,
      name: 'POST /pp/config/delete', url: '/pp/config/delete', method: 'post',
      upload: false, swaggerDoc: '', x: 180, y: 200, wires: [[Z + '_fn_del']]
    },
    {
      id: Z + '_fn_del', type: 'function', z: Z,
      name: 'Delete PP config', func: FN_PP_DELETE,
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 420, y: 200, wires: [[Z + '_ho_del']]
    },
    {
      id: Z + '_ho_del', type: 'http response', z: Z,
      name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
      x: 640, y: 200, wires: []
    }
  ];
}

// ── PP engine tab template (one per agency, created by configurator UI) ───────
function makePPEngineTab(feed) {
  const Z = 'flow_pp_' + feed.id;
  const cn = feed.configName;
  const poll = FN_PP_POLL_V2
    .replace(/__CONFIG_NAME__/g, cn)
    .replace(/__FEED_ID__/g, feed.id);
  const fetch = FN_PP_FETCH_V2.replace(/__FEED_ID__/g, feed.id);
  const build = FN_PP_BUILD_COT_V2.replace(/__FEED_ID__/g, feed.id);
  return [
    { id: Z, type: 'tab', label: 'PP: ' + cn, disabled: false, info: '' },
    {
      id: Z + '_timer', type: 'inject', z: Z,
      name: 'Every 60 s', props: [{ p: 'payload' }],
      repeat: '60', crontab: '', once: true, onceDelay: '3',
      topic: '', payload: '', payloadType: 'date',
      x: 160, y: 80, wires: [[Z + '_poll']]
    },
    {
      id: Z + '_poll', type: 'function', z: Z,
      name: 'Poll check', func: poll,
      _templateKey: 'pp.poll.' + feed.id,
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 380, y: 80, wires: [[Z + '_fetch']]
    },
    {
      id: Z + '_fetch', type: 'function', z: Z,
      name: 'Fetch + decode', func: fetch,
      _templateKey: 'pp.fetch.' + feed.id,
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 600, y: 80, wires: [[Z + '_build']]
    },
    {
      id: Z + '_build', type: 'function', z: Z,
      name: 'Build CoT', func: build,
      _templateKey: 'pp.build.' + feed.id,
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 820, y: 80, wires: [[Z + '_xml']]
    },
    {
      id: Z + '_xml', type: 'function', z: Z,
      name: 'CoT → XML', func: FN_COT_TO_XML,
      _templateKey: 'shared.cot_to_xml',
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 1040, y: 80, wires: [[Z + '_tcp']]
    },
    {
      id: Z + '_tcp', type: 'tcp out', z: Z,
      name: 'CoT → TAK', host: 'host.docker.internal',
      port: String(feed.cotStreamPort || 8089),
      beserver: 'client', base64: false, doend: false, addCR: false, tls: 'tls_tak',
      x: 1260, y: 80, wires: []
    }
  ];
}

// ════════════════════════════════════════════════════════════════
//  Skydio feed (ops #2548)
//  Live Telemetry (one websocket per drone) + REST pollers -> CoT.
//  Docs (read Mon Dec 21, 2026): https://apidocs.skydio.com/reference/live-telemetry.md ,
//  https://apidocs.skydio.com/reference/rtsp-streaming.md , https://apidocs.skydio.com/reference/authentication.md ,
//  https://apidocs.skydio.com/reference/vehicles_get_v0_vehicles.md . REST: https://api.skydio.com/api/v0/...
//  (Authorization header = raw token). Live Telemetry: wss://stream.skydio.com/data/<serial>.
//  RTSP: rtsps://<token id>:<token>@stream.skydio.com:322/<serial>/<color|thermal> (digest auth).
//
//  The function bodies below are written as real JS functions (so `node --check` and an
//  editor see them) and turned into function-node source with skydioBody(). They are
//  embedded in this file because deploy.sh copies only build-flows.js.
//  They never read a token anywhere except the Manager. The Builder gets a copy of the
//  feed config WITHOUT skydioToken / skydioTokenId, so no secret can reach CoT.
// ════════════════════════════════════════════════════════════════
const SKYDIO_TAB_ID = 'flow_skydio_cfg';

function skydioBody(fn) {
  const s = fn.toString();
  return s.slice(s.indexOf('{') + 1, s.lastIndexOf('}')).replace(/^\n/, '');
}

// ── Manager: runs once a second. REST polls, websockets, watchdog. ───────────
// Socket handlers only STORE telemetry in an in-memory registry (ws.__skydio[feedId]).
// Nothing is written to global context at 1 Hz (localfilesystem flushInterval 0 would
// hit the disk every write) and nothing is sent from a socket callback, so a redeploy
// needs no On Stop hook. The tick emits. A socket whose feed stopped ticking closes itself.
function skydioManagerFn() {
  // The feed is named by the inject node's topic (the configurator writes the config name there).
  // Node-RED gives every node a new id when the tab is created, so the id cannot name the feed,
  // and a per-feed function body would never match deploy.sh's template key sync.
  var CFG_NAME = String(msg.topic || '');
  var FEED_ID = 'f:' + CFG_NAME;
  var now = Date.now();
  var cfgs = _coerceArr(global.get('skydio_configs'));
  var cfg = null;
  for (var ci = 0; ci < cfgs.length; ci++) { if (cfgs[ci] && cfgs[ci].configName === CFG_NAME) { cfg = cfgs[ci]; break; } }
  var W = global.get('nodeWs');
  var HTTPS = global.get('nodeHttps');
  if (!W || !HTTPS) { node.status({ fill: 'red', shape: 'ring', text: 'ws/https module missing: run Update on the Node-RED page' }); return null; }
  var ALL = W.__skydio || (W.__skydio = {});
  var R = ALL[FEED_ID] || (ALL[FEED_ID] = { socks: {}, tel: {}, plotted: {}, launch: {}, users: {}, vmap: {}, docks: [], markers: [], media: [], at: {}, busy: {}, err: {}, openedAt: {}, retryAt: {}, lastEmit: {}, lastTelT: {}, lastShape: {}, lastPolled: 0, lastTick: 0, st: '' });
  R.lastTick = now;

  function setStatus(fill, text) { if (R.st !== fill + text) { R.st = fill + text; node.status({ fill: fill, shape: 'dot', text: text }); } }
  function killSock(o, serial) {
    var s = o.socks[serial];
    if (s) { try { s.terminate(); } catch (e) { /* ignore */ } delete o.socks[serial]; }
  }
  // Sweep other feeds that stopped ticking (tab deleted or redeployed away): close their sockets.
  Object.keys(ALL).forEach(function (k) {
    var o = ALL[k];
    if (k !== FEED_ID && o && now - (o.lastTick || 0) > 30000) {
      Object.keys(o.socks || {}).forEach(function (sn) { killSock(o, sn); });
      delete ALL[k];
    }
  });

  var events = [];
  function gone(serial) {
    var v = R.vmap[serial] || {};
    var t = R.tel[serial];
    if (R.plotted[serial]) events.push({ kind: 'gone', serial: serial, name: (t && t.d && t.d.nickname) || v.name || serial });
    killSock(R, serial);
    delete R.plotted[serial]; delete R.tel[serial]; delete R.launch[serial];
    delete R.lastEmit[serial]; delete R.lastTelT[serial]; delete R.lastShape[serial];
  }

  var token = cfg ? String(cfg.skydioToken || '').trim() : '';
  if (!cfg || cfg.activated === false || !token) {
    Object.keys(R.plotted).forEach(gone);
    Object.keys(R.socks).forEach(function (sn) { killSock(R, sn); });
    setStatus('grey', !cfg ? 'no config' : (cfg.activated === false ? 'deactivated' : 'no API token'));
    return events.length ? { payload: { now: now, cfg: { configName: cfg ? cfg.configName : '' }, events: events }, topic: cfg ? cfg.configName : '' } : null;
  }

  function num(v, d) { var n = parseFloat(v); return isFinite(n) ? n : d; }
  var COT_MS = Math.max(250, num(cfg.cotIntervalMs, 1000));
  var STALE_SOCK_MS = Math.max(3000, num(cfg.staleSocketMs, 8000));
  var HOT_RETRY_MS = Math.max(1000, num(cfg.hotRetryMs, 5000));
  var IDLE_RETRY_MS = Math.max(5000, num(cfg.idleRetryMs, 30000));
  var SHAPE_MS = Math.max(1000, num(cfg.shapeIntervalMs, 3000));

  // ── REST ──
  function api(path, cb) {
    var done = false;
    function fin(code, body, err) { if (done) return; done = true; cb(code, body, err); }
    var req = HTTPS.request({ hostname: 'api.skydio.com', port: 443, path: path, method: 'GET', headers: { 'Authorization': token, 'Accept': 'application/json' }, timeout: 10000 }, function (res) {
      var chunks = [], size = 0;
      res.on('data', function (c) { size += c.length; if (size > 8e6) { req.destroy(); fin(0, null, 'response too large'); return; } chunks.push(c); });
      res.on('end', function () {
        var body = null;
        try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch (e) { /* not json */ }
        fin(res.statusCode, body);
      });
      // A connection cut half way gives neither 'end' nor a request error: without this the poll
      // stays "busy" for good and new drones never show.
      res.on('close', function () { fin(0, null, 'connection closed early'); });
    });
    req.on('timeout', function () { req.destroy(); fin(0, null, 'timeout'); });
    req.on('error', function (e) { fin(0, null, e && e.code ? e.code : 'network error'); });
    req.end();
  }
  function poll(name, every, basePath, listKey, onOk) {
    if (R.busy[name] || now < (R.at[name] || 0) + every) return;
    R.busy[name] = true; R.at[name] = now;
    var all = [], page = 1;
    function next() {
      api(basePath + (basePath.indexOf('?') >= 0 ? '&' : '?') + 'per_page=500&page_number=' + page, function (code, body, err) {
        if (code !== 200 || !body || !body.data) {
          R.busy[name] = false;
          if (R.err[name] !== code) { R.err[name] = code; node.warn('Skydio ' + name + ': HTTP ' + code + (err ? ' ' + err : '')); }
          if (code === 401 || code === 403 || code === 429) R.at[name] = Date.now() + 60000;
          return;
        }
        R.err[name] = 0;
        var items = body.data[listKey];
        if (!Array.isArray(items)) { var ks = Object.keys(body.data); for (var i = 0; i < ks.length; i++) { if (Array.isArray(body.data[ks[i]])) { items = body.data[ks[i]]; break; } } }
        if (Array.isArray(items)) all = all.concat(items);
        var pg = body.data.pagination || {};
        if (pg.total_pages && page < pg.total_pages && page < 5) { page++; next(); return; }
        R.busy[name] = false;
        try { onOk(all); } catch (e2) { node.warn('Skydio ' + name + ': ' + e2.message); }
      });
    }
    next();
  }
  poll('vehicles', 5000, '/api/v0/vehicles', 'vehicles', function (items) {
    var m = {};
    items.forEach(function (v) { if (v && v.vehicle_serial) m[v.vehicle_serial] = v; });
    R.vmap = m;
  });
  poll('users', 600000, '/api/v0/users', 'users', function (items) {
    var m = {};
    items.forEach(function (u) { if (u && u.email) m[String(u.email).toLowerCase()] = u.last_name || ''; });
    R.users = m;
  });
  if (cfg.showDocks !== false) {
    poll('docks', 300000, '/api/v0/docks', 'docks', function (items) { R.docks = items; });
  }
  if (cfg.showMarkers !== false) {
    poll('markers', 30000, '/api/v0/markers?event_time_since=' + encodeURIComponent(new Date(now - 24 * 3600000).toISOString()), 'markers', function (items) { R.markers = items.slice(0, 200); });
  }
  if (cfg.showMedia === true) {
    poll('media', 30000, '/api/v0/media_files?pre_signed_download_urls=true&captured_since=' + encodeURIComponent(new Date(now - 6 * 3600000).toISOString()), 'media_files', function (items) {
      items = items.filter(function (f) { return f && typeof f.latitude === 'number' && typeof f.longitude === 'number' && f.download_url && (/photo|image/i.test(String(f.kind || '')) || /\.(jpe?g|png|dng)$/i.test(String(f.filename || ''))); });
      items.sort(function (a, b) { return String(b.captured_time || '').localeCompare(String(a.captured_time || '')); });
      R.media = items.slice(0, 50);
    });
  }

  // ── Sockets ──
  function openSock(serial) {
    var url = 'wss://stream.skydio.com/data/' + encodeURIComponent(serial) + '?markerInfo=true';
    var ws;
    try { ws = new W(url, { headers: { 'Authorization': token }, handshakeTimeout: 10000, perMessageDeflate: false, maxPayload: 4 * 1024 * 1024 }); } catch (e) { return; }
    R.socks[serial] = ws; R.openedAt[serial] = Date.now();
    ws.on('message', function (data) {
      if (Date.now() - R.lastTick > 20000) { try { ws.terminate(); } catch (e) { /* ignore */ } return; }
      var d;
      try { d = JSON.parse(data.toString('utf8')); } catch (e) { return; }
      if (!d || typeof d !== 'object' || (d.type && d.type !== 'status')) return;
      if (typeof d.lat !== 'number' || typeof d.lon !== 'number') return;
      R.tel[serial] = { t: Date.now(), d: d };
    });
    // Skydio answers HTTP 400 when the drone has no stream: ws emits error then close. Ignore it quietly.
    ws.on('error', function () { /* quiet by design */ });
    ws.on('close', function () { if (R.socks[serial] === ws) delete R.socks[serial]; });
  }
  Object.keys(R.socks).forEach(function (sn) { var s = R.socks[sn]; if (s && s.readyState === 3) delete R.socks[sn]; });
  var vm = R.vmap || {};
  Object.keys(vm).forEach(function (serial) {
    var v = vm[serial] || {};
    var hot = /^(FLYING|PREP)/i.test(String(v.flight_status || '')) || v.is_live_streaming === true || /^active$/i.test(String(v.remote_stream_state || ''));
    var online = v.is_online === true || v.is_online_via_mobile === true;
    if (!online && !hot) { if (!R.tel[serial]) killSock(R, serial); return; }
    if (R.socks[serial] || now < (R.retryAt[serial] || 0)) return;
    if (Object.keys(R.socks).length >= 25) return;
    R.retryAt[serial] = now + (hot ? HOT_RETRY_MS : IDLE_RETRY_MS);
    openSock(serial);
  });
  // Connected but never got data for a minute: reconnect.
  Object.keys(R.socks).forEach(function (sn) { if (!R.tel[sn] && now - (R.openedAt[sn] || now) > 60000) killSock(R, sn); });

  // ── Watchdog: telemetry older than staleSocketMs -> close and force-delete everything ──
  Object.keys(R.plotted).forEach(function (serial) {
    var t = R.tel[serial];
    if (!t || now - t.t > STALE_SOCK_MS) gone(serial);
  });

  // ── Emit ──
  var live = 0;
  Object.keys(R.tel).forEach(function (serial) {
    var t = R.tel[serial];
    if (!t || now - t.t > STALE_SOCK_MS) return;
    var d = t.d;
    var v = vm[serial] || {};
    if (/^(REST|POST_FLIGHT)$/i.test(String(v.flight_status || '')) && !(d.alt_above_launch > 1)) return; // grounded: not plotted
    live++;
    if (!R.launch[serial] && typeof d.alt_above_launch === 'number' && d.alt_above_launch < 3) {
      R.launch[serial] = { lat: d.lat, lon: d.lon, alt_msl: typeof d.alt_msl === 'number' ? d.alt_msl : null };
    }
    if (now - (R.lastEmit[serial] || 0) < COT_MS || t.t === R.lastTelT[serial]) return;
    R.lastEmit[serial] = now; R.lastTelT[serial] = t.t; R.plotted[serial] = true;
    var withShapes = now - (R.lastShape[serial] || 0) >= SHAPE_MS;
    if (withShapes) R.lastShape[serial] = now;
    var pilotEmail = String(d.pilot || '').toLowerCase();
    events.push({
      kind: 'tel', serial: serial, tel: d, withShapes: withShapes, launch: R.launch[serial] || null,
      veh: { name: v.name || '', flight_status: v.flight_status || '', health: v.device_health_status || '', charging: !!(v.battery_status && v.battery_status.charging), battery_pct: v.battery_status && typeof v.battery_status.percentage === 'number' ? v.battery_status.percentage : null },
      pilotLast: R.users[pilotEmail] || ''
    });
  });
  if (now - R.lastPolled >= 60000) {
    R.lastPolled = now;
    if (cfg.showMarkers !== false) R.markers.forEach(function (m) { events.push({ kind: 'marker', m: m }); });
    if (cfg.showMedia === true) R.media.forEach(function (f) { events.push({ kind: 'media', f: f }); });
    if (cfg.showDocks !== false) R.docks.forEach(function (k) { events.push({ kind: 'dock', dock: k }); });
  }

  var authBad = (R.err.vehicles === 401 || R.err.vehicles === 403);
  if (authBad) setStatus('red', 'Skydio rejected the API token');
  else setStatus('green', live + ' live, ' + Object.keys(R.socks).length + ' socket(s), ' + Object.keys(vm).length + ' vehicle(s)');

  if (!events.length) return null;
  var pub = {};
  Object.keys(cfg).forEach(function (k) { if (k !== 'skydioToken' && k !== 'skydioTokenId') pub[k] = cfg[k]; });
  return { payload: { now: now, cfg: pub, events: events }, topic: cfg.configName };
}


// ── Builder: pure. events in, raw CoT XML out. Never sees a token. ───────────
// FN_COT_TO_XML is a whitelist (no __video, sensor, track, shapes, forcedelete), so this
// builds the XML itself and sends it as msg._rawCotXml, which FN_COT_TO_XML passes through.
function skydioBuildFn() {
  var P = msg.payload || {};
  var cfg = P.cfg || {};
  // Defensive: the Manager strips the token before it sends. If a token ever arrives here
  // anyway, send nothing (a wrong feed is better than a token in CoT).
  if (cfg.skydioToken || cfg.skydioTokenId) { node.warn('Skydio: config reached the builder with a token; nothing sent'); return null; }
  var now = P.now || Date.now();
  var events = P.events || [];
  var RAD = Math.PI / 180;
  function num(v, d) { var n = parseFloat(v); return isFinite(n) ? n : d; }
  function isNum(v) { return typeof v === 'number' && isFinite(v); }
  function esc(s) { return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
  function iso(ms) { return new Date(ms).toISOString(); }
  function argb(a, r, g, b) { return ((a << 24) | (r << 16) | (g << 8) | b) | 0; }
  function safe(s) { return String(s == null ? '' : s).replace(/[^A-Za-z0-9._-]/g, '_'); }
  var GEOID = num(cfg.geoidOffsetM, -30.5);
  var NIGHT = num(cfg.nightSunElevationDeg, -0.833);
  var FOV = num(cfg.sensorFovDeg, 60);
  var CONE = num(cfg.coneDefaultRangeM, 500);
  var MAXSPI = num(cfg.maxSpiRangeM, 3000);
  var STALE_MS = num(cfg.staleSec, 15) * 1000;
  var SHAPE_STALE_MS = num(cfg.shapeStaleSec, 20) * 1000;
  var POLLED_STALE_MS = num(cfg.polledStaleSec, 300) * 1000;
  var VIDEO_ON = cfg.videoEnabled === true && cfg.videoHost && cfg.viewerUser && cfg.viewerPass;
  var FLOW = esc(cfg.configName || '');
  var out = [];

  function hae(msl) { return isNum(msl) ? msl + GEOID : 9999999; }
  function wrap(uid, type, lat, lon, haeV, staleMs, detail, ce, le) {
    return '<event version="2.0" uid="' + esc(uid) + '" type="' + type + '" how="m-g" time="' + iso(now) + '" start="' + iso(now) + '" stale="' + iso(now + staleMs) + '">'
      + '<point lat="' + Number(lat).toFixed(7) + '" lon="' + Number(lon).toFixed(7) + '" hae="' + (isNum(haeV) ? haeV.toFixed(1) : '9999999') + '" ce="' + (ce || '10.0') + '" le="' + (le || '10.0') + '"/>'
      + '<detail>' + detail + (FLOW ? '<__nodered flow="' + FLOW + '"/>' : '') + '</detail></event>\n';
  }
  function dest(lat, lon, brg, dist) {
    var Rm = 6371008.8, dd = dist / Rm, b = brg * RAD, p1 = lat * RAD, l1 = lon * RAD;
    var p2 = Math.asin(Math.sin(p1) * Math.cos(dd) + Math.cos(p1) * Math.sin(dd) * Math.cos(b));
    var l2 = l1 + Math.atan2(Math.sin(b) * Math.sin(dd) * Math.cos(p1), Math.cos(dd) - Math.sin(p1) * Math.sin(p2));
    return [p2 / RAD, ((l2 / RAD + 540) % 360) - 180];
  }
  // Sun elevation in degrees (Astronomical Almanac low-precision formulas, about 0.01 degree).
  function sunElev(lat, lon, ms) {
    var D = ms / 86400000 + 2440587.5 - 2451545.0;
    var L = (280.460 + 0.9856474 * D) % 360; if (L < 0) L += 360;
    var g = ((357.528 + 0.9856003 * D) % 360) * RAD;
    var lam = (L + 1.915 * Math.sin(g) + 0.020 * Math.sin(2 * g)) * RAD;
    var eps = (23.439 - 0.0000004 * D) * RAD;
    var dec = Math.asin(Math.sin(eps) * Math.sin(lam));
    var ra = Math.atan2(Math.cos(eps) * Math.sin(lam), Math.cos(lam));
    var gmst = (18.697374558 + 24.06570982441908 * D) % 24; if (gmst < 0) gmst += 24;
    var ha = (gmst * 15 + lon) * RAD - ra;
    return Math.asin(Math.sin(lat * RAD) * Math.sin(dec) + Math.cos(lat * RAD) * Math.cos(dec) * Math.cos(ha)) / RAD;
  }
  function pt(o) {
    if (!o) return null;
    var la = isNum(o.latitude) ? o.latitude : (isNum(o.lat) ? o.lat : null);
    var lo = isNum(o.longitude) ? o.longitude : (isNum(o.lon) ? o.lon : (isNum(o.lng) ? o.lng : null));
    if (la == null || lo == null) return null;
    var al = isNum(o.altitude_msl) ? o.altitude_msl : (isNum(o.alt_msl) ? o.alt_msl : (isNum(o.altitude) ? o.altitude : null));
    return { lat: la, lon: lo, msl: al };
  }
  function linkPt(p) { return '<link point="' + p.lat.toFixed(7) + ',' + p.lon.toFixed(7) + ',' + (isNum(p.msl) ? hae(p.msl).toFixed(1) : '0.0') + '"/>'; }
  function videoXml(serial, name, lat, lon, tel) {
    if (!VIDEO_ON) return '';
    var color = true, thermal = true;
    if (Array.isArray(tel.streams) && tel.streams.length) {
      color = tel.streams.some(function (s) { return s && s.name === 'color' && s.live !== false; });
      thermal = tel.streams.some(function (s) { return s && s.name === 'thermal' && s.live !== false; });
    }
    var day = sunElev(lat, lon, now) > NIGHT;
    var pick = day ? 'color' : 'thermal';
    if (pick === 'color' && !color && thermal) pick = 'thermal';
    else if (pick === 'thermal' && !thermal && color) pick = 'color';
    var port = num(cfg.videoPort, 8554);
    var url = 'rtsp://' + encodeURIComponent(cfg.viewerUser) + ':' + encodeURIComponent(cfg.viewerPass) + '@' + cfg.videoHost + ':' + port + '/skydio_' + safe(serial) + '_' + pick;
    var vuid = 'skydio-' + safe(serial) + '-video';
    return '<__video uid="' + esc(vuid) + '" url="' + esc(url) + '"><ConnectionEntry uid="' + esc(vuid) + '" alias="' + esc(name + ' ' + (pick === 'color' ? 'Color' : 'Thermal')) + '" address="' + esc(url) + '" protocol="raw" port="-1" path="" networkTimeout="12000" bufferTime="-1" rtspReliable="1" roverPort="-1" ignoreEmbeddedKLV="false"/></__video>';
  }
  function emit(x) { out.push(x); }

  function drone(e) {
    var d = e.tel, serial = e.serial, v = e.veh || {};
    var nick = d.nickname || v.name || serial;
    var name = e.pilotLast ? nick + ' - ' + e.pilotLast : nick;
    var uidBase = 'skydio-' + safe(serial);
    var yaw = isNum(d.yaw) ? d.yaw : null;
    var hdg = yaw == null ? null : (((90 - yaw / RAD) % 360) + 360) % 360;
    var gpitch = isNum(d.gimbal_pitch) ? d.gimbal_pitch / RAD : null;
    var gyawH = isNum(d.gimbal_yaw) ? (((90 - d.gimbal_yaw / RAD) % 360) + 360) % 360 : hdg;
    var agl = isNum(d.alt_agl) ? d.alt_agl : (isNum(d.alt_above_launch) ? d.alt_above_launch : null);
    var mission = d.mission && (d.mission.name || d.mission.state) ? d.mission : null;
    var vid = videoXml(serial, nick, d.lat, d.lon, d);
    var remarks = [];
    var bat = isNum(d.battery) ? Math.round(d.battery * 100) : (isNum(v.battery_pct) ? Math.round(v.battery_pct) : null);
    if (bat != null) remarks.push('Battery: ' + bat + '%' + (v.charging ? ' (charging)' : ''));
    if (isNum(d.rssi)) remarks.push('Signal: ' + d.rssi);
    if (isNum(d.gps_satellites_used)) remarks.push('GPS: ' + d.gps_satellites_used + ' sats');
    if (agl != null || isNum(d.alt_msl)) remarks.push('Altitude: ' + (agl != null ? Math.round(agl) + ' m above ' + (isNum(d.alt_agl) ? 'ground' : 'launch') : '') + (isNum(d.alt_msl) ? (agl != null ? ', ' : '') + Math.round(d.alt_msl) + ' m MSL' : ''));
    if (isNum(d.speed)) remarks.push('Speed: ' + d.speed.toFixed(1) + ' m/s' + (hdg != null ? ', heading ' + Math.round(hdg) + ' deg' : ''));
    if (gpitch != null) remarks.push('Camera: ' + Math.round(gpitch) + ' deg pitch');
    if (mission) remarks.push('Mission: ' + (mission.name || '') + (mission.state ? ' (' + mission.state + ')' : '') + (isNum(mission.waypoint_index) && isNum(mission.total_waypoints) ? ' waypoint ' + mission.waypoint_index + '/' + mission.total_waypoints : ''));
    if (Array.isArray(d.streams) && d.streams.length) remarks.push('Video: ' + d.streams.map(function (s) { return s.name + (s.live === false ? ' (off)' : ''); }).join(', '));
    if (v.flight_status) remarks.push('Status: ' + v.flight_status);
    if (v.health) remarks.push('Health: ' + (typeof v.health === 'string' ? v.health : JSON.stringify(v.health)));
    if (e.pilotLast) remarks.push('Pilot: ' + e.pilotLast);
    var remarkXml = '<remarks>' + esc(remarks.join('\n')) + '</remarks>';
    var contact = '<contact callsign="' + esc(name) + '"/>';
    var sensor = '';
    if (gpitch != null && gyawH != null) {
      sensor = '<sensor fov="' + FOV + '" vfov="' + (FOV * 9 / 16).toFixed(1) + '" range="' + CONE + '" azimuth="' + Math.round(gyawH) + '" elevation="' + Math.round(gpitch) + '" roll="0" displayMagneticReference="0" fovRed="1.0" fovGreen="1.0" fovBlue="0.0" fovAlpha="0.3" rangeLines="0"/>';
    }
    var track = hdg != null || isNum(d.speed) ? '<track course="' + Math.round(hdg == null ? 0 : hdg) + '" speed="' + (isNum(d.speed) ? d.speed.toFixed(1) : '0') + '"/>' : '';
    emit(wrap(uidBase, 'a-f-A-M-H-Q', d.lat, d.lon, hae(d.alt_msl), STALE_MS,
      contact + remarkXml + track + sensor + vid + '<precisionlocation altsrc="GPS" geopointsrc="GPS"/>'));

    // Sensor point of interest: Skydio's own ground projection, else an estimate from camera tilt.
    var cp = d.camera_projections && pt(d.camera_projections.center);
    var spi = null;
    if (cp) spi = { lat: cp.lat, lon: cp.lon, msl: cp.msl };
    else if (gpitch != null && gpitch < -1 && agl != null && agl > 0.5 && gyawH != null) {
      var dist = Math.min(MAXSPI, agl / Math.tan(-gpitch * RAD));
      var dp = dest(d.lat, d.lon, gyawH, dist);
      spi = { lat: dp[0], lon: dp[1], msl: isNum(d.alt_msl) && isNum(agl) ? d.alt_msl - agl : null };
    }
    if (spi) emit(wrap(uidBase + '-spi', 'b-m-p-s-p-i', spi.lat, spi.lon, hae(spi.msl), STALE_MS, '<contact callsign="' + esc(nick + ' SPI') + '"/>' + remarkXml + vid));

    if (!e.withShapes) return;
    if (e.launch) {
      emit(wrap(uidBase + '-launch', 'b-m-p-s-m', e.launch.lat, e.launch.lon, hae(e.launch.alt_msl), SHAPE_STALE_MS, '<contact callsign="' + esc(nick + ' Launch') + '"/>' + remarkXml + vid));
    }
    if (cfg.showFootprints !== false) {
      [['camera_projections', 'color', 'Color', argb(255, 0, 255, 0), argb(64, 0, 255, 0)], ['ir_camera_projections', 'thermal', 'Thermal', argb(255, 255, 165, 0), argb(64, 255, 165, 0)]].forEach(function (f) {
        var pr = d[f[0]]; if (!pr) return;
        var tl = pt(pr.top_left), tr = pt(pr.top_right), br = pt(pr.bottom_right), bl = pt(pr.bottom_left);
        if (!tl || !tr || !br || !bl) return;
        var c = pt(pr.center) || { lat: (tl.lat + br.lat) / 2, lon: (tl.lon + br.lon) / 2, msl: tl.msl };
        emit(wrap(uidBase + '-fov-' + f[1], 'u-d-f', c.lat, c.lon, hae(c.msl), SHAPE_STALE_MS,
          '<contact callsign="' + esc(nick + ' FOV ' + f[2]) + '"/>' + linkPt(tl) + linkPt(tr) + linkPt(br) + linkPt(bl) + linkPt(tl)
          + '<strokeColor value="' + f[3] + '"/><strokeWeight value="2.0"/><fillColor value="' + f[4] + '"/><labels_on value="false"/>'));
      });
    }
    if (cfg.showTrajectory !== false && mission && Array.isArray(d.trajectory) && d.trajectory.length > 1) {
      var pts = [];
      d.trajectory.slice(0, 200).forEach(function (o) {
        var p = Array.isArray(o) ? pt({ lat: o[0], lon: o[1], alt_msl: o[2] }) : pt(o);
        if (p) pts.push(p);
      });
      if (pts.length > 1) {
        emit(wrap(uidBase + '-path', 'u-d-f', pts[0].lat, pts[0].lon, hae(pts[0].msl), SHAPE_STALE_MS,
          '<contact callsign="' + esc(nick + ' Path') + '"/>' + pts.map(linkPt).join('')
          + '<strokeColor value="' + argb(255, 0, 255, 255) + '"/><strokeWeight value="3.0"/><labels_on value="false"/>'));
      }
    }
  }

  function gone(e) {
    var base = 'skydio-' + safe(e.serial);
    [[base, 'a-f-A-M-H-Q'], [base + '-spi', 'b-m-p-s-p-i'], [base + '-launch', 'b-m-p-s-m'], [base + '-fov-color', 'u-d-f'], [base + '-fov-thermal', 'u-d-f'], [base + '-path', 'u-d-f']].forEach(function (u) {
      emit('<event version="2.0" uid="' + esc(u[0] + '-del-' + now) + '" type="t-x-d-d" how="m-g" time="' + iso(now) + '" start="' + iso(now) + '" stale="' + iso(now + 60000) + '">'
        + '<point lat="0.0" lon="0.0" hae="0.0" ce="9999999.0" le="9999999.0"/><detail><link uid="' + esc(u[0]) + '" relation="p-p" type="' + u[1] + '"/><__forcedelete/>'
        + (FLOW ? '<__nodered flow="' + FLOW + '"/>' : '') + '</detail></event>\n');
    });
  }

  function marker(e) {
    var m = e.m || {};
    if (!isNum(m.latitude) || !isNum(m.longitude) || !m.uuid) return;
    var title = m.title || m.type || 'Skydio marker';
    var rem = [m.type, m.event_time, m.description].filter(function (x) { return x; }).join('\n');
    emit(wrap('skydio-marker-' + safe(m.uuid), 'b-m-p-s-m', m.latitude, m.longitude, 9999999, POLLED_STALE_MS, '<contact callsign="' + esc(title) + '"/><remarks>' + esc(rem) + '</remarks>'));
    var md = m.marker_details || {};
    if (isNum(md.subject_latitude) && isNum(md.subject_longitude)) {
      emit(wrap('skydio-marker-' + safe(m.uuid) + '-subject', 'a-u-G', md.subject_latitude, md.subject_longitude, hae(md.subject_altitude), POLLED_STALE_MS, '<contact callsign="' + esc(title + ' subject') + '"/><remarks>' + esc(rem) + '</remarks>'));
    }
  }
  function media(e) {
    var f = e.f || {};
    if (!isNum(f.latitude) || !isNum(f.longitude) || !f.uuid || !f.download_url) return;
    var mime = /\.png$/i.test(String(f.filename || '')) ? 'image/png' : 'image/jpeg';
    emit(wrap('skydio-media-' + safe(f.uuid), 'b-i-x-i', f.latitude, f.longitude, 9999999, POLLED_STALE_MS,
      '<contact callsign="' + esc(f.filename || 'Skydio photo') + '"/><remarks>' + esc('Captured ' + (f.captured_time || '')) + '</remarks>'
      + '<link url="' + esc(f.download_url) + '" relation="r-u" mime="' + mime + '" remarks="Skydio photo (link valid about 1 hour)"/>'));
  }
  function dock(e) {
    var k = e.dock || {};
    var loc = k.location || {};
    if (!isNum(loc.latitude) || !isNum(loc.longitude) || !k.dock_serial) return;
    var rem = ['Skydio dock' + (k.dock_type ? ' ' + k.dock_type : ''), k.is_online ? 'Online' : 'Offline', k.vehicle && (k.vehicle.name || k.vehicle.vehicle_serial) ? 'Drone: ' + (k.vehicle.name || k.vehicle.vehicle_serial) : ''].filter(function (x) { return x; }).join('\n');
    emit(wrap('skydio-dock-' + safe(k.dock_serial), 'a-f-G-I-B', loc.latitude, loc.longitude, hae(loc.elevation), POLLED_STALE_MS, '<contact callsign="' + esc(k.dock_name || k.dock_serial) + '"/><remarks>' + esc(rem) + '</remarks>'));
  }

  events.forEach(function (e) {
    try {
      if (e.kind === 'tel') drone(e);
      else if (e.kind === 'gone') gone(e);
      else if (e.kind === 'marker') marker(e);
      else if (e.kind === 'media') media(e);
      else if (e.kind === 'dock') dock(e);
    } catch (err) { node.warn('Skydio build ' + e.kind + ': ' + err.message); }
  });
  out.forEach(function (x) { node.send({ _rawCotXml: x, topic: cfg.configName || '' }); });
  return null;
}


const FN_SKYDIO_MANAGER = ARRAY_GUARD + '\n' + skydioBody(skydioManagerFn);
const FN_SKYDIO_BUILD = skydioBody(skydioBuildFn);

// ── Skydio config CRUD (array-based, like PP) ────────────────────────────────
const FN_SKYDIO_SAVE = [
  ARRAY_GUARD,
  "var cfg = msg.payload || {};",
  "if (!cfg.id) { msg.payload = { ok:false, error:'missing id' }; return msg; }",
  "// Server-side checks (ops #2548): the browser checks are not enough, the endpoint can be called directly.",
  "function _bad(m) { msg.payload = { ok:false, error:m }; return msg; }",
  "if (cfg.videoHost && !/^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/.test(String(cfg.videoHost))) return _bad('invalid video host');",
  "if (cfg.videoPort && !(/^[0-9]{1,5}$/.test(String(cfg.videoPort)) && +cfg.videoPort > 0 && +cfg.videoPort < 65536)) return _bad('invalid video port');",
  "if (cfg.viewerUser && (!/^[A-Za-z0-9._~-]{1,64}$/.test(String(cfg.viewerUser)) || String(cfg.viewerUser).toLowerCase() === 'any')) return _bad('invalid viewer user');",
  "if (cfg.viewerPass && !/^[A-Za-z0-9._~-]{8,128}$/.test(String(cfg.viewerPass))) return _bad('invalid viewer password');",
  "var configs = _coerceArr(global.get('skydio_configs'));",
  "var idx = configs.findIndex(function(c){ return c.id === cfg.id; });",
  "// The configurator never gets the token back (see Load), so a blank token on save means keep the stored one.",
  "if (idx >= 0) {",
  "  var old = configs[idx] || {};",
  "  if (!cfg.skydioToken && old.skydioToken) { cfg.skydioToken = old.skydioToken; cfg.skydioTokenId = cfg.skydioTokenId || old.skydioTokenId; }",
  "  configs[idx] = cfg;",
  "} else { configs.push(cfg); }",
  "global.set('skydio_configs', configs);",
  CFG_BACKUP_SNIPPET,
  "msg.payload = { ok: true, configCount: configs.length };",
  "return msg;"
].join('\n');

const FN_SKYDIO_LOAD = [
  ARRAY_GUARD,
  "var configs = _coerceArr(global.get('skydio_configs')).map(function(c){",
  "  var o = Object.assign({}, c);",
  "  o.hasToken = !!(c && c.skydioToken);",
  "  delete o.skydioToken; delete o.skydioTokenId;",
  "  return o;",
  "});",
  "msg.payload = { configs: configs };",
  "return msg;"
].join('\n');

const FN_SKYDIO_DELETE = [
  ARRAY_GUARD,
  "var id = (msg.payload || {}).id;",
  "if (!id) { msg.payload = { ok:false, error:'missing id' }; return msg; }",
  "var configs = _coerceArr(global.get('skydio_configs')).filter(function(c){ return c.id !== id; });",
  "global.set('skydio_configs', configs);",
  CFG_BACKUP_SNIPPET,
  "msg.payload = { ok: true, configCount: configs.length };",
  "return msg;"
].join('\n');

function makeSkydioTab() {
  const Z = SKYDIO_TAB_ID;
  return [
    {
      id: Z, type: 'tab',
      label: 'Skydio Config API',
      disabled: false,
      info: 'CRUD endpoints for Skydio feed configs (skydio_configs[]). Per-feed engine tabs created dynamically via Configurator.'
    },
    {
      id: Z + '_hi_save', type: 'http in', z: Z,
      name: 'POST /skydio/config/save', url: '/skydio/config/save', method: 'post',
      upload: false, swaggerDoc: '', x: 180, y: 80, wires: [[Z + '_fn_save']]
    },
    {
      id: Z + '_fn_save', type: 'function', z: Z,
      name: 'Save Skydio config', func: FN_SKYDIO_SAVE,
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 420, y: 80, wires: [[Z + '_ho_save']]
    },
    {
      id: Z + '_ho_save', type: 'http response', z: Z,
      name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
      x: 640, y: 80, wires: []
    },
    {
      id: Z + '_hi_load', type: 'http in', z: Z,
      name: 'GET /skydio/config/load', url: '/skydio/config/load', method: 'get',
      upload: false, swaggerDoc: '', x: 180, y: 140, wires: [[Z + '_fn_load']]
    },
    {
      id: Z + '_fn_load', type: 'function', z: Z,
      name: 'Load Skydio configs', func: FN_SKYDIO_LOAD,
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 420, y: 140, wires: [[Z + '_ho_load']]
    },
    {
      id: Z + '_ho_load', type: 'http response', z: Z,
      name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
      x: 640, y: 140, wires: []
    },
    {
      id: Z + '_hi_del', type: 'http in', z: Z,
      name: 'POST /skydio/config/delete', url: '/skydio/config/delete', method: 'post',
      upload: false, swaggerDoc: '', x: 180, y: 200, wires: [[Z + '_fn_del']]
    },
    {
      id: Z + '_fn_del', type: 'function', z: Z,
      name: 'Delete Skydio config', func: FN_SKYDIO_DELETE,
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 420, y: 200, wires: [[Z + '_ho_del']]
    },
    {
      id: Z + '_ho_del', type: 'http response', z: Z,
      name: '', statusCode: '200', headers: { 'content-type': 'application/json' },
      x: 640, y: 200, wires: []
    }
  ];
}

// ── Skydio engine tab template (one per feed, created by the configurator) ───
// The function bodies carry no feed id: the inject node's topic names the feed
// (see skydioManagerFn). That keeps the _templateKey values feed-independent, so
// deploy.sh (Update Now) can refresh the code of tabs that already exist.
function makeSkydioEngineTab(feed) {
  const Z = 'flow_skydio_' + feed.id;
  const cn = feed.configName;
  return [
    { id: Z, type: 'tab', label: 'Skydio: ' + cn, disabled: false, info: '' },
    {
      id: Z + '_timer', type: 'inject', z: Z,
      name: 'Every 1 s', props: [{ p: 'payload' }, { p: 'topic', vt: 'str' }],
      repeat: '1', crontab: '', once: true, onceDelay: '3',
      topic: cn, payload: '', payloadType: 'date',
      x: 160, y: 80, wires: [[Z + '_mgr']]
    },
    {
      id: Z + '_mgr', type: 'function', z: Z,
      name: 'Skydio manager', func: FN_SKYDIO_MANAGER,
      _templateKey: 'skydio.manager',
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 380, y: 80, wires: [[Z + '_build']]
    },
    {
      id: Z + '_build', type: 'function', z: Z,
      name: 'Build CoT', func: FN_SKYDIO_BUILD,
      _templateKey: 'skydio.builder',
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 600, y: 80, wires: [[Z + '_xml']]
    },
    {
      id: Z + '_xml', type: 'function', z: Z,
      name: 'CoT → XML', func: FN_COT_TO_XML,
      _templateKey: 'shared.cot_to_xml',
      outputs: 1, timeout: '', noerr: 0, initialize: '', finalize: '', libs: [],
      x: 820, y: 80, wires: [[Z + '_tcp']]
    },
    {
      id: Z + '_tcp', type: 'tcp out', z: Z,
      name: 'CoT → TAK', host: 'host.docker.internal',
      port: String(feed.cotStreamPort || 8089),
      beserver: 'client', base64: false, doend: false, addCR: false, tls: 'tls_tak',
      x: 1040, y: 80, wires: []
    }
  ];
}

// ════════════════════════════════════════════════════════════════
//  Engine tab templates (embedded in configurator.html for dynamic creation)
// ════════════════════════════════════════════════════════════════

const templateFeed = { id: '__FEED_ID__', configName: '__CONFIG_NAME__' };
const templateNodes = makeEngineTab(templateFeed);
const engineTabTemplate = JSON.stringify(templateNodes);

const tfrTemplateNodes = makeTfrEngineTab(templateFeed);
const tfrEngineTabTemplate = JSON.stringify(tfrTemplateNodes);

const kmlTemplateNodes = makeKmlEngineTab(templateFeed);
const kmlEngineTabTemplate = JSON.stringify(kmlTemplateNodes);

const geojsonTemplateNodes = makeGeoJsonEngineTab(templateFeed);
const geojsonEngineTabTemplate = JSON.stringify(geojsonTemplateNodes);

const tcTemplateNodes = makeTCEngineTab(templateFeed);
const tcEngineTabTemplate = JSON.stringify(tcTemplateNodes);

const ppTemplateNodes = makePPEngineTab({ id: '__FEED_ID__', configName: '__CONFIG_NAME__', cotStreamPort: 8089 });
const ppEngineTabTemplate = JSON.stringify(ppTemplateNodes);

const skydioTemplateNodes = makeSkydioEngineTab({ id: '__FEED_ID__', configName: '__CONFIG_NAME__', cotStreamPort: 8089 });
const skydioEngineTabTemplate = JSON.stringify(skydioTemplateNodes);

// ════════════════════════════════════════════════════════════════
//  Assembly
// ════════════════════════════════════════════════════════════════

const allFlows = [
  ...configFlows,
  ...tlsNodes,
  ...FEEDS.flatMap(f => makeEngineTab(f)),
  ...makeIpawsTab(),
  ...makePulsepointTab(),
  ...makeSkydioTab()
];

const out = path.join(__dirname, 'flows.json');
fs.writeFileSync(out, JSON.stringify(allFlows, null, 2));
console.log('flows.json generated  (' + allFlows.length + ' nodes, ' + FEEDS.length + ' engine tabs)  →  ' + out);

// Write template function map (ArcGIS + TFR + KML + TC) for deploy.sh dynamic-tab sync
// Format: { key: { func, libs } } — deploy.sh syncs both func and libs
const templateFuncMap = {};
[...templateNodes, ...tfrTemplateNodes, ...kmlTemplateNodes, ...geojsonTemplateNodes, ...tcTemplateNodes, ...ppTemplateNodes, ...skydioTemplateNodes].forEach(n => {
  if (n._templateKey) templateFuncMap[n._templateKey] = { func: n.func, libs: n.libs || [] };
});
fs.writeFileSync(path.join(__dirname, 'template-functions.json'), JSON.stringify(templateFuncMap));
console.log('template-functions.json: ' + Object.keys(templateFuncMap).length + ' keys');

// Inject engine tab templates into configurator.html (skip if read-only, e.g. inside Docker)
try {
  const htmlPath = path.join(__dirname, 'configurator.html');
  let htmlContent = fs.readFileSync(htmlPath, 'utf8');

  // ArcGIS template
  const startMarker = '/* __ENGINE_TAB_TEMPLATE_START__ */';
  const endMarker   = '/* __ENGINE_TAB_TEMPLATE_END__ */';
  const b64 = Buffer.from(engineTabTemplate, 'utf8').toString('base64');
  const templateBlock = startMarker + '\n'
    + 'var ENGINE_TAB_TEMPLATE = decodeURIComponent(escape(atob("' + b64 + '")));\n'
    + endMarker;
  if (htmlContent.includes(startMarker)) {
    const re = new RegExp(
      startMarker.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      + '[\\s\\S]*?'
      + endMarker.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    );
    htmlContent = htmlContent.replace(re, templateBlock);
  } else {
    htmlContent = htmlContent.replace(
      '</script>\n</body>',
      '\n' + templateBlock + '\n</script>\n</body>'
    );
  }

  // TFR template
  const tfrStart = '/* __TFR_ENGINE_TAB_TEMPLATE_START__ */';
  const tfrEnd   = '/* __TFR_ENGINE_TAB_TEMPLATE_END__ */';
  const tfrB64 = Buffer.from(tfrEngineTabTemplate, 'utf8').toString('base64');
  const tfrBlock = tfrStart + '\n'
    + 'var TFR_ENGINE_TAB_TEMPLATE = decodeURIComponent(escape(atob("' + tfrB64 + '")));\n'
    + tfrEnd;
  if (htmlContent.includes(tfrStart)) {
    const re2 = new RegExp(
      tfrStart.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      + '[\\s\\S]*?'
      + tfrEnd.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    );
    htmlContent = htmlContent.replace(re2, tfrBlock);
  } else {
    htmlContent = htmlContent.replace(
      endMarker,
      endMarker + '\n' + tfrBlock
    );
  }

  // KML template
  const kmlStart = '/* __KML_ENGINE_TAB_TEMPLATE_START__ */';
  const kmlEnd   = '/* __KML_ENGINE_TAB_TEMPLATE_END__ */';
  const kmlB64 = Buffer.from(kmlEngineTabTemplate, 'utf8').toString('base64');
  const kmlBlock = kmlStart + '\n'
    + 'var KML_ENGINE_TAB_TEMPLATE = decodeURIComponent(escape(atob("' + kmlB64 + '")));\n'
    + kmlEnd;
  if (htmlContent.includes(kmlStart)) {
    const re3 = new RegExp(
      kmlStart.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      + '[\\s\\S]*?'
      + kmlEnd.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    );
    htmlContent = htmlContent.replace(re3, kmlBlock);
  } else {
    htmlContent = htmlContent.replace(
      tfrEnd,
      tfrEnd + '\n' + kmlBlock
    );
  }

  // GeoJSON template (ops #1366)
  const gjStart = '/* __GEOJSON_ENGINE_TAB_TEMPLATE_START__ */';
  const gjEnd   = '/* __GEOJSON_ENGINE_TAB_TEMPLATE_END__ */';
  const gjB64 = Buffer.from(geojsonEngineTabTemplate, 'utf8').toString('base64');
  const gjBlock = gjStart + '\n'
    + 'var GEOJSON_ENGINE_TAB_TEMPLATE = decodeURIComponent(escape(atob("' + gjB64 + '")));\n'
    + gjEnd;
  if (htmlContent.includes(gjStart)) {
    const reGj = new RegExp(
      gjStart.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      + '[\\s\\S]*?'
      + gjEnd.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    );
    htmlContent = htmlContent.replace(reGj, gjBlock);
  } else {
    htmlContent = htmlContent.replace(
      kmlEnd,
      kmlEnd + '\n' + gjBlock
    );
  }

  // TC template
  const tcStart = '/* __TC_ENGINE_TAB_TEMPLATE_START__ */';
  const tcEnd   = '/* __TC_ENGINE_TAB_TEMPLATE_END__ */';
  const tcB64 = Buffer.from(tcEngineTabTemplate, 'utf8').toString('base64');
  const tcBlock = tcStart + '\n'
    + 'var TC_ENGINE_TAB_TEMPLATE = decodeURIComponent(escape(atob("' + tcB64 + '")));\n'
    + tcEnd;
  if (htmlContent.includes(tcStart)) {
    const re4 = new RegExp(
      tcStart.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      + '[\\s\\S]*?'
      + tcEnd.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    );
    htmlContent = htmlContent.replace(re4, tcBlock);
  } else {
    htmlContent = htmlContent.replace(
      kmlEnd,
      kmlEnd + '\n' + tcBlock
    );
  }

  // PP template
  const ppStart = '/* __PP_ENGINE_TAB_TEMPLATE_START__ */';
  const ppEnd   = '/* __PP_ENGINE_TAB_TEMPLATE_END__ */';
  const ppB64 = Buffer.from(ppEngineTabTemplate, 'utf8').toString('base64');
  const ppBlock = ppStart + '\n'
    + 'var PP_ENGINE_TAB_TEMPLATE = decodeURIComponent(escape(atob("' + ppB64 + '")));\n'
    + ppEnd;
  if (htmlContent.includes(ppStart)) {
    const re5 = new RegExp(
      ppStart.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      + '[\\s\\S]*?'
      + ppEnd.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    );
    htmlContent = htmlContent.replace(re5, ppBlock);
  } else {
    htmlContent = htmlContent.replace(tcEnd, tcEnd + '\n' + ppBlock);
  }

  // Skydio template (ops #2548)
  const skStart = '/* __SKYDIO_ENGINE_TAB_TEMPLATE_START__ */';
  const skEnd   = '/* __SKYDIO_ENGINE_TAB_TEMPLATE_END__ */';
  const skB64 = Buffer.from(skydioEngineTabTemplate, 'utf8').toString('base64');
  const skBlock = skStart + '\n'
    + 'var SKYDIO_ENGINE_TAB_TEMPLATE = decodeURIComponent(escape(atob("' + skB64 + '")));\n'
    + skEnd;
  if (htmlContent.includes(skStart)) {
    const re6 = new RegExp(
      skStart.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      + '[\\s\\S]*?'
      + skEnd.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    );
    htmlContent = htmlContent.replace(re6, skBlock);
  } else {
    htmlContent = htmlContent.replace(ppEnd, ppEnd + '\n' + skBlock);
  }

  fs.writeFileSync(htmlPath, htmlContent);
  console.log('Engine tab templates injected into configurator.html (ArcGIS + TFR + KML + GeoJSON + TC + PP + Skydio)');
} catch(e) {
  console.log('Skipped configurator.html template injection (' + e.code + ')');
}
