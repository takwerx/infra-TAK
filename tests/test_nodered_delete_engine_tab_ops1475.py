# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #1475: Delete on a feed in the Node-RED configurator must remove the feed's engine tab.

Node-RED gives a tab made with POST /flow its OWN random id (for example 5598f74435b1b8f6), whatever id
the page asked for. The page used to delete /flow/flow_eng_<feed>, which never matches, so the call failed
without a message and the tab stayed in Node-RED after the config was gone.

These tests load the page's own script in node with a small stand-in for the browser and a stateful stand-in
for Node-RED that hands out random tab ids the way the real one does. They press the page's own Delete
(`deleteConfig`) and then read what is left in "Node-RED" and what the page asked it to do, in order.

Persistence is SACRED (CLAUDE.md): the DELETE makes Node-RED deploy, so the page must (a) save the config
list only AFTER the tab is gone and (b) use the same context-loss guard the engine-tab create path uses.
Skipped when node is not installed (the template-JS gate covers syntax).
"""
import json
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PAGE = ROOT / 'nodered' / 'configurator.html'

pytestmark = pytest.mark.skipif(shutil.which('node') is None, reason='node is not installed')

# The engine templates' own first words of the tab `info`, and the stamp the page adds from v10.1.77 on.
INFO_ARCGIS = 'DataSync engine for {n}. Stream CoT via TCP, PUT UIDs to mission.'
INFO_TFR = 'FAA TFR engine for {n}. Fetch TFRs, build 3D CoT, stream via TCP, sync to mission.'
INFO_KML = 'KML Network Link engine for {n}. Fetch KML, stream CoT via TCP, sync to mission.'
STAMP = '\ninfra-TAK-template: 1a2b3c'

BROWSER = r'''
var __els = {};
function __node(id){
  var kids = [];
  return {id: id || '', innerHTML: '', textContent: '', value: '', checked: false, disabled: false,
    title: '', src: '', className: '', selectedOptions: [], options: [], files: [], dataset: {},
    style: {cssText: '', display: ''}, children: kids,
    classList: {add: function(){}, remove: function(){}, toggle: function(){}, contains: function(){ return false; }},
    addEventListener: function(){}, removeEventListener: function(){}, setAttribute: function(){},
    removeAttribute: function(){}, getAttribute: function(){ return null; }, appendChild: function(c){ kids.push(c); return c; },
    querySelector: function(){ return null; }, querySelectorAll: function(){ return []; }, closest: function(){ return null; },
    focus: function(){}, click: function(){}, remove: function(){}, scrollIntoView: function(){},
    insertBefore: function(c){ kids.push(c); return c; }, removeChild: function(){}, contains: function(){ return false; }};
}
var document = {
  body: __node('__body'), documentElement: __node('__html'), readyState: 'complete', cookie: '',
  getElementById: function(id){ if(!__els[id]) __els[id] = __node(id); return __els[id]; },
  createElement: function(){ return __node(''); },
  querySelector: function(){ return null; }, querySelectorAll: function(){ return []; },
  addEventListener: function(){}, removeEventListener: function(){}
};
var window = globalThis;
window.location = {origin: 'https://nodered.example', hostname: 'nodered.example', href: 'https://nodered.example/configurator', search: '', pathname: '/configurator'};
window.addEventListener = function(){}; window.removeEventListener = function(){}; window.scrollTo = function(){};
var localStorage = {getItem: function(){ return null; }, setItem: function(){}, removeItem: function(){}};
var sessionStorage = localStorage;
function alert(){} function confirm(){ return true; }
var __realSetTimeout = setTimeout;
setInterval = function(){ return 0; };
// Long timers (polling) stay off; the guard's 4 s "let Node-RED settle" wait runs at once.
setTimeout = function(fn, ms){ return (ms === 4000) ? __realSetTimeout(fn, 1) : (ms && ms > 50) ? 0 : __realSetTimeout(fn, ms || 0); };

// ---- a stateful stand-in for Node-RED and the configurator's own flow endpoints --------------------------
var __nr = {flows: [], log: [], ctx: {arcgis: [], tc: [], pp: []}, wipeOnDelete: false, restoreWorks: true, snapshot: null, seq: 0};
function __rid(){ __nr.seq++; return ('5598f74435b1b8f6' + __nr.seq).slice(-16); }   // random-looking, never the id asked for
function __reply(status, body){
  return Promise.resolve({ok: status >= 200 && status < 300, status: status,
    json: function(){ return Promise.resolve(JSON.parse(JSON.stringify(body === undefined ? {} : body))); },
    text: function(){ return Promise.resolve(JSON.stringify(body === undefined ? {} : body)); }});
}
function fetch(url, opts){
  var method = ((opts && opts.method) || 'GET').toUpperCase();
  var path = String(url).split('?')[0];
  var body = null;
  try { body = opts && opts.body ? JSON.parse(opts.body) : null; } catch(e) {}
  __nr.log.push(method + ' ' + path);
  if (method === 'GET' && path === '/flows') return __reply(200, __nr.flows);
  if (method === 'DELETE' && path.indexOf('/flow/') === 0) {
    var id = decodeURIComponent(path.slice('/flow/'.length));
    var tab = __nr.flows.filter(function(n){ return n.type === 'tab' && n.id === id; })[0];
    if (!tab) return __reply(404, {message: 'not found'});         // what Node-RED says to a guessed id
    __nr.flows = __nr.flows.filter(function(n){ return n.id !== id && n.z !== id; });
    if (__nr.wipeOnDelete) { __nr.snapshot = JSON.parse(JSON.stringify(__nr.ctx)); __nr.ctx = {arcgis: [], tc: [], pp: []}; }
    return __reply(204, {});
  }
  if (path === '/arcgis-tak/config/load') return __reply(200, {configs: __nr.ctx.arcgis});
  if (path === '/tc/config/load') return __reply(200, {configs: __nr.ctx.tc});
  if (path === '/pp/config/load') return __reply(200, {configs: __nr.ctx.pp});
  if (method === 'POST' && path === '/arcgis-tak/config/save-all') { __nr.ctx.arcgis = body.configs; return __reply(200, {ok: true}); }
  if (method === 'POST' && path === '/config/restore') {
    if (!__nr.restoreWorks || !__nr.snapshot || body.filename !== 'latest.json') return __reply(200, {ok: true, empty: true});
    __nr.ctx = JSON.parse(JSON.stringify(__nr.snapshot));
    return __reply(200, {ok: true, arcgis_count: __nr.ctx.arcgis.length, tc_count: __nr.ctx.tc.length, pp_count: __nr.ctx.pp.length});
  }
  return __reply(200, {});
}
function __tab(label, info){ var id = __rid(); __nr.flows.push({id: id, type: 'tab', label: label, disabled: false, info: info});
  __nr.flows.push({id: __rid(), type: 'inject', z: id, name: 'poll ' + label}); return id; }
'''


def _page_script():
    """The page's main script: the block that holds the configurator's functions."""
    html = PAGE.read_text(encoding='utf-8')
    at = html.index('function renderClassMappings')
    start = html.rindex('<script', 0, at)
    start = html.index('>', start) + 1
    end = html.index('</script>', at)
    assert html.count('function renderClassMappings') == 1
    return html[start:end]


def _run(setup, steps):
    """Load the page script, build the Node-RED state with `setup` (JavaScript), run `steps` (JavaScript, may
    await), then print what is left in the stand-in Node-RED and every request the page made after setup."""
    program = (BROWSER + _page_script() +
               '\n;(async function(){\n'
               '  await new Promise(function(r){ __realSetTimeout(r, 150); });\n'
               + setup +
               '\n  __nr.log.length = 0;\n'
               + steps +
               '\n  await new Promise(function(r){ __realSetTimeout(r, 100); });\n'
               '  console.log("__OUT__" + JSON.stringify({tabs: __nr.flows.filter(function(n){ return n.type === "tab"; })'
               '.map(function(n){ return n.label; }), nodes: __nr.flows.filter(function(n){ return n.type !== "tab"; }).length,'
               ' log: __nr.log, saved: _savedConfigs.map(function(c){ return c.configName; }),'
               ' ctx: __nr.ctx.arcgis.map(function(c){ return c.configName; }), status: (__els.saveStatus || {}).innerHTML || ""}));\n'
               '  process.exit(0);\n'
               '})().catch(function(e){ console.log("__ERR__" + (e && e.stack || e)); process.exit(3); });\n')
    r = subprocess.run(['node', '-'], input=program, capture_output=True, text=True, timeout=120)
    lines = [ln for ln in r.stdout.splitlines() if ln.startswith('__OUT__')]
    assert lines, (r.stdout[-1500:], r.stderr[-1500:])
    return json.loads(lines[-1][len('__OUT__'):])


def _feeds(*names):
    """JavaScript that makes these configs the page's list and Node-RED's saved context."""
    cfgs = json.dumps([{'configName': n} for n in names])
    return '_savedConfigs = %s; __nr.ctx.arcgis = JSON.parse(JSON.stringify(_savedConfigs));\n' % cfgs


def _delete_requests(log):
    return [r for r in log if r.startswith('DELETE /flow/')]


@pytest.mark.parametrize('info', [INFO_ARCGIS, INFO_TFR, INFO_KML], ids=['arcgis', 'tfr', 'kml'])
def test_delete_removes_the_tab_node_red_gave_a_random_id(info):
    """The case in the bug: the tab id is random, so only the label finds it. Its nodes go with it."""
    out = _run(_feeds('Alpha Feed', 'Beta Feed') +
               '__tab("Alpha Feed", %s); __tab("Beta Feed", %s);' % (json.dumps(info.format(n='Alpha Feed') + STAMP),
                                                                   json.dumps(info.format(n='Beta Feed') + STAMP)),
               'await deleteConfig(0);')
    assert out['tabs'] == ['Beta Feed']
    assert out['nodes'] == 1                      # only Beta's own node is left
    assert out['saved'] == ['Beta Feed'] and out['ctx'] == ['Beta Feed']


def test_delete_removes_a_tab_built_before_the_template_stamp():
    """Tabs from before v10.1.77 carry no stamp; their info still starts with the template's own words."""
    out = _run(_feeds('Old Feed') + '__tab("Old Feed", %s);' % json.dumps(INFO_ARCGIS.format(n='Old Feed')),
               'await deleteConfig(0);')
    assert out['tabs'] == []
    assert out['saved'] == []


def test_the_tab_is_gone_before_the_config_list_is_saved():
    """Persistence is SACRED: the DELETE makes Node-RED deploy, so save-all has to be the last write."""
    out = _run(_feeds('Alpha Feed') + '__tab("Alpha Feed", %s);' % json.dumps(INFO_ARCGIS.format(n='Alpha Feed') + STAMP),
               'await deleteConfig(0);')
    log = out['log']
    deletes = [i for i, r in enumerate(log) if r.startswith('DELETE /flow/')]
    saves = [i for i, r in enumerate(log) if r == 'POST /arcgis-tak/config/save-all']
    assert len(deletes) == 1 and len(saves) == 1, log
    assert deletes[0] < saves[0], log


def test_delete_with_no_tab_still_removes_the_config_and_makes_no_delete_call():
    out = _run(_feeds('Alpha Feed', 'Beta Feed'), 'await deleteConfig(1);')
    assert out['saved'] == ['Alpha Feed'] and out['ctx'] == ['Alpha Feed']
    assert _delete_requests(out['log']) == []


def test_a_hand_built_tab_with_the_same_name_is_kept():
    """Only tabs our own build made are removed: a tab an operator made by hand with the feed's name stays."""
    out = _run(_feeds('Alpha Feed') + '__tab("Alpha Feed", "my own flow");',
               'await deleteConfig(0);')
    assert out['tabs'] == ['Alpha Feed']
    assert _delete_requests(out['log']) == []
    assert out['saved'] == []                     # the config itself is still deleted


def test_a_feed_whose_name_differs_only_by_case_keeps_its_tab():
    """The match is the exact label, so one Delete never takes a sibling's tab."""
    out = _run(_feeds('Alpha Feed', 'alpha feed') +
               '__tab("Alpha Feed", %s); __tab("alpha feed", %s);' % (json.dumps(INFO_ARCGIS.format(n='Alpha Feed') + STAMP),
                                                                    json.dumps(INFO_ARCGIS.format(n='alpha feed') + STAMP)),
               'await deleteConfig(0);')
    assert out['tabs'] == ['alpha feed']
    assert out['saved'] == ['alpha feed']


def test_two_deletes_at_once_remove_both_feeds_and_both_tabs():
    """The tab removal now waits on Node-RED, so a second click must not hit a shifted list."""
    out = _run(_feeds('Alpha Feed', 'Beta Feed', 'Gamma Feed') +
               '__tab("Alpha Feed", %s); __tab("Beta Feed", %s); __tab("Gamma Feed", %s);'
               % tuple(json.dumps(INFO_ARCGIS.format(n=n) + STAMP) for n in ('Alpha Feed', 'Beta Feed', 'Gamma Feed')),
               'await Promise.all([deleteConfig(0), deleteConfig(1)]);')
    assert out['tabs'] == ['Gamma Feed']
    assert out['saved'] == ['Gamma Feed'] and out['ctx'] == ['Gamma Feed']


def test_a_deploy_that_wipes_context_is_restored_before_the_list_is_saved():
    """Same guard as the create path: if the deploy shrank the saved configs, restore them first."""
    out = _run(_feeds('Alpha Feed', 'Beta Feed') + '__tab("Alpha Feed", %s); __nr.wipeOnDelete = true;'
               % json.dumps(INFO_ARCGIS.format(n='Alpha Feed') + STAMP),
               'await deleteConfig(0);')
    log = out['log']
    assert 'POST /config/restore' in log, log
    assert log.index('POST /config/restore') < log.index('POST /arcgis-tak/config/save-all'), log
    assert out['ctx'] == ['Beta Feed'] and out['saved'] == ['Beta Feed']


def test_when_nothing_can_restore_a_wiped_context_the_page_saves_nothing_and_says_so():
    out = _run(_feeds('Alpha Feed', 'Beta Feed') + '__tab("Alpha Feed", %s); __nr.wipeOnDelete = true; __nr.restoreWorks = false;'
               % json.dumps(INFO_ARCGIS.format(n='Alpha Feed') + STAMP),
               'await deleteConfig(0);')
    assert 'POST /arcgis-tak/config/save-all' not in out['log'], out['log']
    assert 'Emergency Restore' in out['status']
