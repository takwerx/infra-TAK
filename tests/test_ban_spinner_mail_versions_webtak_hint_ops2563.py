# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""Three small things users see (ops #2563).

1. Fail2ban page, Manual Bans: an add takes 6 to 10 seconds on a ufw box and nothing moved. The
   button now spins, and the form is held until the answer is back.
2. The update mail said "CrossTAK: v0.1.0 → v0.1.0" when a Marketplace plugin published new code
   under the same version number. It now shows the commit too.
3. WebTAK stays red after TAK's web login ends and nothing says why. The TAK Server page and the
   README now do.

Item 1 runs the real script from templates/fail2ban.html in node with a fake page.
"""

import json
import pathlib
import re
import shutil
import subprocess
import time
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
F2B = (REPO / 'templates' / 'fail2ban.html').read_text(encoding='utf-8')

needs_node = pytest.mark.skipif(shutil.which('node') is None, reason='node is not installed')


# ── item 1: the Manual Bans button ───────────────────────────────────────────────────────────

FAKE_PAGE = r'''
const els={};
function node(tag){return {tag,children:[],style:{},value:'',disabled:false,_t:'',attrs:{},
  set textContent(v){this._t=v;this.children=[];}, get textContent(){return this._t+this.children.map(c=>c.textContent).join('');},
  appendChild(c){this.children.push(c);return c;}, setAttribute(k,v){this.attrs[k]=v;}, focus(){}};}
globalThis.window=globalThis;
globalThis.document={getElementById:id=>els[id]||(els[id]=node('div')), createElement:node,
  createTextNode:t=>{const n=node('#text'); n._t=t; return n;}};
globalThis.setInterval=()=>0; globalThis.confirm=()=>true;
globalThis.toasts=[]; globalThis.showToast=(t,k)=>toasts.push([t,k]);
globalThis.calls=[]; let answer, fail;
const BANS=[{id:'a1',target:'198.51.100.9',note:'old',permanent:true,state:'banned'}];
globalThis.fetch=(url,o)=>{ if(!o)return Promise.resolve({json:()=>Promise.resolve({ok:true,bans:BANS})});
  calls.push([o.method,url,o.body]); return new Promise((res,rej)=>{answer=d=>res({json:()=>Promise.resolve(d)}); fail=()=>rej(new Error('x'));}); };
const tick=()=>new Promise(r=>setTimeout(r,5));
const btn=()=>{const b=els['f2b-manual-save'];return {text:b.textContent,disabled:b.disabled,spin:b.children.some(c=>/f2b-spin/.test(c.style.cssText||''))};};
const held=()=>['f2b-manual-target','f2b-manual-note','f2b-manual-days','f2b-manual-days-custom','f2b-manual-cancel'].map(i=>!!els[i].disabled);
const rowButton=(t)=>{let hit; (function walk(n){if(n.tag==='button'&&n._t===t)hit=n; n.children.forEach(walk);})(els['f2b-manual-list']); return hit;};
'''


def _drive(steps):
    m = re.search(r'// Manual bans\n(\(function\(\)\{.*?\n\}\)\(\);)', F2B, re.S)
    js = FAKE_PAGE + m.group(1) + '\n(async()=>{await tick(); const out={};\n' + steps + '\nconsole.log(JSON.stringify(out));})();'
    r = subprocess.run(['node', '-e', js], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


ADD = "document.getElementById('f2b-manual-target').value='203.0.113.7'; document.getElementById('f2b-manual-days').value='0'; f2bManualSave();"


@needs_node
def test_add_shows_a_spinner_and_holds_the_form_until_the_answer():
    o = _drive(ADD + "out.during=btn(); out.held=held(); f2bManualSave(); out.calls=calls.length;"
               "answer({ok:true}); await tick(); out.after=btn(); out.free=held(); out.toasts=toasts; out.target=els['f2b-manual-target'].value;")
    assert o['during'] == {'text': 'Adding ban…', 'disabled': True, 'spin': True}
    assert o['held'] == [True] * 5
    assert o['calls'] == 1                                    # a second click sends nothing
    assert o['after'] == {'text': 'Add ban', 'disabled': False, 'spin': False}
    assert o['free'] == [False] * 5
    assert o['toasts'] == [['203.0.113.7 banned.', 'success']] and o['target'] == ''


@needs_node
@pytest.mark.parametrize('end,text', [("answer({ok:false,error:'Already on the list.'});", 'Already on the list.'),
                                      ('fail();', 'Network error.')])
def test_a_failed_add_stops_the_spinner_and_keeps_what_was_typed(end, text):
    o = _drive(ADD + end + "await tick(); out.b=btn(); out.msg=els['f2b-manual-msg'].textContent;"
               "out.free=held(); out.target=els['f2b-manual-target'].value;")
    assert o['b'] == {'text': 'Add ban', 'disabled': False, 'spin': False}
    assert o['msg'] == text and o['target'] == '203.0.113.7' and o['free'] == [False] * 5


@needs_node
def test_edit_says_saving_and_a_failed_edit_stays_an_edit():
    o = _drive("rowButton('Edit').onclick(); f2bManualSave(); out.during=btn(); f2bManualReset();"
               "answer({ok:false,error:'no'}); await tick(); out.after=btn(); f2bManualSave(); out.calls=calls.map(c=>c.slice(0,2));")
    assert o['during'] == {'text': 'Saving…', 'disabled': True, 'spin': True}
    assert o['after']['text'] == 'Save changes'
    assert o['calls'] == [['PUT', '/api/fail2ban/manual-bans/a1']] * 2


@needs_node
def test_row_buttons_do_nothing_while_an_add_is_running():
    o = _drive(ADD + "rowButton('Edit').onclick(); rowButton('Remove').onclick(); out.calls=calls.map(c=>c[0]);"
               "out.target=els['f2b-manual-target'].value;")
    assert o['calls'] == ['POST'] and o['target'] == '203.0.113.7'


# ── item 2: the versions in the update mail ──────────────────────────────────────────────────

NOW = 1795600000.0
OLD, NEW = '0a0a0a0' + 'a' * 33, '0b0b0b0' + 'b' * 33


def _mail_item(**rec):
    files = {'sha-cache.json': {'updatedAt': time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime(NOW - 60)),
                                'byId': {'crosstak': {'updateAvailable': True, **rec}}},
             'plugins.json': {'plugins': [{'id': 'crosstak', 'name': 'CrossTAK'}]}}
    ns = {'re': re, 'time': time, 'print': lambda *a, **k: None,
          'detect_modules': lambda: {'takportal': {'installed': True}},
          '_takportal_marketplace_read': lambda n: files[n],
          '_MARKETPLACE_CACHE_MAX_AGE_S': 86400, '_MARKETPLACE_HOW': 'how',
          '_known_security_fixed_by': lambda *a: [], '_apply_security_identity': lambda i: i}
    exec(re.search(r'^def _marketplace_plugin_items\(.*?(?=^\S)', APP, re.S | re.M).group(0), ns)
    item, = ns['_marketplace_plugin_items'](set(), now=NOW)
    return item['installed'], item['target'], item['identity']


def test_same_version_new_code_shows_the_commits():
    got = _mail_item(installedVersion='0.1.0', remoteVersion='0.1.0', installedSha=OLD, remoteSha=NEW)
    # the identity is still the version: one mail per release, a box already mailed is not mailed again
    assert got == ('v0.1.0 (0a0a0a0)', 'v0.1.0 (0b0b0b0)', '0.1.0')


@pytest.mark.parametrize('inst,remote', [('', ''), (OLD, ''), (OLD, OLD)])
def test_same_version_without_two_commits_never_reads_as_no_update(inst, remote):
    a, b, _ = _mail_item(installedVersion='0.1.0', remoteVersion='0.1.0', installedSha=inst, remoteSha=remote)
    assert a != b and b == 'v0.1.0 (newer build)'


def test_a_real_version_change_reads_as_before():
    assert _mail_item(installedVersion='1.0.2', remoteVersion='1.0.6', installedSha=OLD, remoteSha=NEW) \
        == ('v1.0.2', 'v1.0.6', '1.0.6')
    assert _mail_item(installedVersion='', remoteVersion='1.1.2', installedSha=OLD, remoteSha=NEW) \
        == ('0a0a0a0', 'v1.1.2', '1.1.2')


# ── item 3: WebTAK after TAK's web login ends ────────────────────────────────────────────────

@pytest.mark.parametrize('path', ['README.md', 'templates/takserver.html'])
def test_the_page_and_the_readme_say_what_a_red_webtak_needs(path):
    lines = [ln for ln in (REPO / path).read_text(encoding='utf-8').splitlines() if 'WebTAK turned red' in ln]
    assert len(lines) == 1 and 'Reload the WebTAK page and sign in again' in lines[0]
