# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""ops #1476: Delete on a PulsePoint or Tablet Command config must remove its engine tab ("PP: <name>", "TC: <name>").

Follow-up of ops #1475 (which fixed ArcGIS, TFR and KML). `deletePpConfig()`, `deleteTcConfig()` and
`deleteTcConfigById()` only called the config-delete route, so the tab stayed in Node-RED with its poll timer and
found no config. Node-RED gives a tab made with POST /flow its OWN random id, so the tab can only be found by label.

These tests reuse the browser and Node-RED stand-ins of the ops #1475 test, add the PulsePoint and Tablet Command
delete routes, press the page's own Delete, then read what is left in "Node-RED" and what the page asked it to do,
in order. Persistence is SACRED (CLAUDE.md): the tab goes first, the context-loss guard runs, and the config-delete
route (which writes latest.json) is the last write. Skipped when node is not installed.
"""
import json
import shutil
import subprocess

import pytest

import test_nodered_delete_engine_tab_ops1475 as base

pytestmark = pytest.mark.skipif(shutil.which('node') is None, reason='node is not installed')

STAMP = '\ninfra-TAK-template: 1a2b3c'
TC_INFO = 'Tablet Command AVL engine for {n}. Streams CoT via TCP — no DataSync.'

# The stand-in's delete routes for the two feed kinds, and a record of alert() calls.
EXTRA = r'''
var __alerts = [];
alert = function(m){ __alerts.push(String(m)); };
var __baseFetch = fetch;
fetch = function(url, opts){
  var method = ((opts && opts.method) || 'GET').toUpperCase();
  var path = String(url).split('?')[0];
  var body = null;
  try { body = opts && opts.body ? JSON.parse(opts.body) : null; } catch(e) {}
  if (method === 'POST' && (path === '/pp/config/delete' || path === '/tc/config/delete')) {
    var key = path === '/pp/config/delete' ? 'pp' : 'tc';
    __nr.log.push(method + ' ' + path);
    __nr.ctx[key] = __nr.ctx[key].filter(function(c){ return c.id !== body.id; });
    return __reply(200, {ok: true});
  }
  return __baseFetch(url, opts);
};
'''


def _run(setup, steps):
    """Load the page script, build the Node-RED state with `setup`, run `steps`, then print what is left in the
    stand-in Node-RED and every request the page made after setup."""
    program = (base.BROWSER + EXTRA + base._page_script() +
               '\n;(async function(){\n'
               '  await new Promise(function(r){ __realSetTimeout(r, 150); });\n'
               + setup +
               '\n  __nr.log.length = 0;\n'
               + steps +
               '\n  await new Promise(function(r){ __realSetTimeout(r, 100); });\n'
               '  console.log("__OUT__" + JSON.stringify({tabs: __nr.flows.filter(function(n){ return n.type === "tab"; })'
               '.map(function(n){ return n.label; }), nodes: __nr.flows.filter(function(n){ return n.type !== "tab"; }).length,'
               ' log: __nr.log, alerts: __alerts, pp: __nr.ctx.pp.map(function(c){ return c.configName; }),'
               ' tc: __nr.ctx.tc.map(function(c){ return c.configName; }), arcgis: __nr.ctx.arcgis.map(function(c){ return c.configName; }),'
               ' ppPage: _ppConfigs.map(function(c){ return c.configName; })}));\n'
               '  process.exit(0);\n'
               '})().catch(function(e){ console.log("__ERR__" + (e && e.stack || e)); process.exit(3); });\n')
    r = subprocess.run(['node', '-'], input=program, capture_output=True, text=True, timeout=120)
    lines = [ln for ln in r.stdout.splitlines() if ln.startswith('__OUT__')]
    assert lines, (r.stdout[-1500:], r.stderr[-1500:])
    return json.loads(lines[-1][len('__OUT__'):])


def _pp(*names):
    """JavaScript that makes these PulsePoint configs the page's list and Node-RED's saved context."""
    cfgs = json.dumps([{'id': 'pp_%d' % i, 'configName': n, 'sourceType': 'pulsepoint'} for i, n in enumerate(names)])
    return '_ppConfigs = %s; __nr.ctx.pp = JSON.parse(JSON.stringify(_ppConfigs));\n' % cfgs


def _tc(*names):
    cfgs = json.dumps([{'id': 'tc_%d' % i, 'configName': n} for i, n in enumerate(names)])
    return '__nr.ctx.tc = %s;\n' % cfgs


def _tab(label, info):
    return '__tab(%s, %s);\n' % (json.dumps(label), json.dumps(info))


def _deletes(log):
    return [r for r in log if r.startswith('DELETE /flow/')]


# ---- PulsePoint ---------------------------------------------------------------------------------------------------

def test_pulsepoint_delete_removes_its_tab_node_red_gave_a_random_id():
    out = _run(_pp('Alpha Agency', 'Beta Agency') + _tab('PP: Alpha Agency', STAMP.strip()) + _tab('PP: Beta Agency', STAMP.strip()),
               "await deletePpConfig('pp_0');")
    assert out['tabs'] == ['PP: Beta Agency']
    assert out['nodes'] == 1                              # only Beta's own node is left
    assert out['pp'] == ['Beta Agency'] and out['ppPage'] == ['Beta Agency']
    assert out['alerts'] == []


def test_pulsepoint_tab_built_before_the_template_stamp_has_no_info_and_is_still_removed():
    """The PulsePoint template carries no info text, so a tab from before v10.1.77 has an EMPTY info."""
    out = _run(_pp('Old Agency') + _tab('PP: Old Agency', ''), "await deletePpConfig('pp_0');")
    assert out['tabs'] == []
    assert out['pp'] == []


def test_the_pulsepoint_tab_is_gone_before_the_config_is_deleted():
    """Persistence is SACRED: the tab DELETE makes Node-RED deploy, so the delete route (which writes latest.json) is last."""
    out = _run(_pp('Alpha Agency') + _tab('PP: Alpha Agency', STAMP.strip()), "await deletePpConfig('pp_0');")
    log = out['log']
    tab_deletes = [i for i, r in enumerate(log) if r.startswith('DELETE /flow/')]
    cfg_deletes = [i for i, r in enumerate(log) if r == 'POST /pp/config/delete']
    assert len(tab_deletes) == 1 and len(cfg_deletes) == 1, log
    assert tab_deletes[0] < cfg_deletes[0], log


def test_pulsepoint_delete_with_no_tab_still_removes_the_config_and_makes_no_tab_call():
    """An agency that was saved but never activated has no tab."""
    out = _run(_pp('Alpha Agency', 'Beta Agency'), "await deletePpConfig('pp_1');")
    assert out['pp'] == ['Alpha Agency']
    assert _deletes(out['log']) == []


def test_a_hand_built_pulsepoint_tab_with_other_info_is_kept():
    out = _run(_pp('Alpha Agency') + _tab('PP: Alpha Agency', 'my own flow'), "await deletePpConfig('pp_0');")
    assert out['tabs'] == ['PP: Alpha Agency']
    assert _deletes(out['log']) == []
    assert out['pp'] == []                                # the config itself is still deleted


def test_deleting_a_pulsepoint_config_never_takes_an_arcgis_tab_of_the_same_name():
    """ArcGIS tabs carry the bare feed name; the PulsePoint tab has the "PP: " prefix, so the two never mix."""
    out = _run(_pp('Alpha') + _tab('PP: Alpha', STAMP.strip()) + _tab('Alpha', base.INFO_ARCGIS.format(n='Alpha') + STAMP),
               "await deletePpConfig('pp_0');")
    assert out['tabs'] == ['Alpha']


def test_two_pulsepoint_configs_with_one_name_share_the_tab_so_the_first_delete_keeps_it():
    out = _run(_pp('Alpha', 'Alpha') + _tab('PP: Alpha', STAMP.strip()), "await deletePpConfig('pp_0');")
    assert out['tabs'] == ['PP: Alpha']
    assert _deletes(out['log']) == []
    assert out['pp'] == ['Alpha']


# ---- Tablet Command -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize('stamped', [True, False], ids=['stamped', 'built-before-the-stamp'])
def test_tablet_command_delete_by_id_removes_its_tab(stamped):
    info = TC_INFO.format(n='Alpha TC') + (STAMP if stamped else '')
    out = _run(_tc('Alpha TC', 'Beta TC') + _tab('TC: Alpha TC', info) + _tab('TC: Beta TC', TC_INFO.format(n='Beta TC') + STAMP),
               "await deleteTcConfigById('tc_0');")
    assert out['tabs'] == ['TC: Beta TC']
    assert out['nodes'] == 1
    assert out['tc'] == ['Beta TC']


def test_tablet_command_delete_from_the_form_removes_its_tab():
    """deleteTcConfig() works on the config open in the form."""
    out = _run(_tc('Alpha TC') + _tab('TC: Alpha TC', TC_INFO.format(n='Alpha TC') + STAMP) +
               "_tcActiveCfg = {id: 'tc_0', configName: 'Alpha TC'};",
               'await deleteTcConfig();')
    assert out['tabs'] == []
    assert out['tc'] == []


def test_the_tablet_command_tab_is_gone_before_the_config_is_deleted():
    out = _run(_tc('Alpha TC') + _tab('TC: Alpha TC', TC_INFO.format(n='Alpha TC') + STAMP), "await deleteTcConfigById('tc_0');")
    log = out['log']
    tab_deletes = [i for i, r in enumerate(log) if r.startswith('DELETE /flow/')]
    cfg_deletes = [i for i, r in enumerate(log) if r == 'POST /tc/config/delete']
    assert len(tab_deletes) == 1 and len(cfg_deletes) == 1, log
    assert tab_deletes[0] < cfg_deletes[0], log


def test_a_hand_built_tablet_command_tab_with_the_same_name_is_kept():
    out = _run(_tc('Alpha TC') + _tab('TC: Alpha TC', 'my own flow'), "await deleteTcConfigById('tc_0');")
    assert out['tabs'] == ['TC: Alpha TC']
    assert _deletes(out['log']) == []
    assert out['tc'] == []


# ---- Persistence guard and ordering --------------------------------------------------------------------------------

def test_a_deploy_that_wipes_context_is_restored_before_the_pulsepoint_config_is_deleted():
    """Same guard as the create path: if the deploy shrank the saved configs, restore them first."""
    out = _run(_feeds_arcgis('Gamma') + _pp('Alpha Agency') + _tab('PP: Alpha Agency', STAMP.strip()) + '__nr.wipeOnDelete = true;',
               "await deletePpConfig('pp_0');")
    log = out['log']
    assert 'POST /config/restore' in log, log
    assert log.index('POST /config/restore') < log.index('POST /pp/config/delete'), log
    assert out['arcgis'] == ['Gamma']                     # the other kind came back too
    assert out['pp'] == [] and out['alerts'] == []


def test_when_nothing_can_restore_a_wiped_context_the_config_is_not_deleted_and_the_page_says_so():
    out = _run(_feeds_arcgis('Gamma') + _tc('Alpha TC') + _tab('TC: Alpha TC', TC_INFO.format(n='Alpha TC') + STAMP) +
               '__nr.wipeOnDelete = true; __nr.restoreWorks = false;',
               "await deleteTcConfigById('tc_0');")
    assert 'POST /tc/config/delete' not in out['log'], out['log']
    assert any('Emergency Restore' in a for a in out['alerts']), out['alerts']


def test_a_pulsepoint_delete_and_an_arcgis_delete_at_once_run_one_after_the_other():
    """Both removals make Node-RED deploy and the guard compares counts, so they share one queue."""
    out = _run(_feeds_arcgis('Gamma') + _pp('Alpha Agency') +
               _tab('PP: Alpha Agency', STAMP.strip()) + _tab('Gamma', base.INFO_ARCGIS.format(n='Gamma') + STAMP),
               "await Promise.all([deletePpConfig('pp_0'), deleteConfig(0)]);")
    assert out['tabs'] == []
    assert out['pp'] == [] and out['arcgis'] == []
    seq = ['DELETE tab' if r.startswith('DELETE /flow/') else r for r in out['log']
           if r.startswith('DELETE /flow/') or r in ('POST /pp/config/delete', 'POST /arcgis-tak/config/save-all')]
    # the first Delete finished (tab, then config) before the second one began
    assert seq == ['DELETE tab', 'POST /pp/config/delete', 'DELETE tab', 'POST /arcgis-tak/config/save-all'], out['log']


def _feeds_arcgis(*names):
    cfgs = json.dumps([{'configName': n} for n in names])
    return '_savedConfigs = %s; __nr.ctx.arcgis = JSON.parse(JSON.stringify(_savedConfigs));\n' % cfgs
