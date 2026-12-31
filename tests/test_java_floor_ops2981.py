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
"""One Java floor per Java major, checked everywhere TAK Server's Java is checked (ops #2981).

CVE-2026-114938 ("Java4Shell") is a heap overflow in the OpenJDK AVX-512 VBMI Base64 decoder. Java 25.0.5.0.3
is affected; 25.0.5.1 has the fix. TAK Server 5.7 / 5.8 start with -XX:-UseBASE64Intrinsics, 5.9 does not, so
on 5.9 the JDK is the only guard. Before this change nothing checked the Java was new enough:

  1. a Docker 5.9 container on an old Java 25 never went stale (only Java 17 was compared),
  2. a native box whose Java package nobody updated got no warning (the restart check needs a NEWER Java
     already installed),
  3. the Guard Dog JVM watcher checked the Java major only.

Each promise below runs the REAL functions cut out of app.py, and the REAL watcher script. A guard test
keeps the floor table from being dropped or from drifting between app.py and the watcher.
"""

import os
import pathlib
import re
import shutil
import subprocess as _real_subprocess
import time
import types

import pytest

import app_ns

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
CONSOLE = (REPO / 'templates' / 'console.html').read_text(encoding='utf-8')
GD = REPO / 'scripts' / 'guarddog'
WATCH = (GD / 'tak-jvm-watch.sh').read_text()
LIB = (GD / '_gd-tak-lib.sh').read_text()


def _cut(name):
    return re.search(rf'^def {name}\(.*?(?=^\S)', APP, re.S | re.M).group(0)


def _ns(funcs, consts=(), extra=None):
    # The shared loader (ops #2816): every other app.py name is found by name on first use. A stub in
    # `extra` always wins, and a stub that app.py also defines is not loaded.
    stubs = {'re': re, 'os': os, 'shutil': shutil, 'time': time, 'subprocess': _real_subprocess,
             'print': lambda *a, **k: None}
    stubs.update(extra or {})
    return app_ns.load(*consts, *funcs, **stubs)


FLOOR_FUNCS = ('_java_version_tuple', '_java_below_floor', '_temurin_fixed_tag')
FLOOR_CONSTS = ('_JAVA_FLOORS', '_TEMURIN17_FIXED_TAG', '_TEMURIN25_FIXED_TAG')


# ── 1. the floor table and the version compare ───────────────────────────────

def test_the_floor_table_has_both_majors():
    # redteam-selfaudit guard: dropping a major drops its check everywhere.
    n = _ns((), ('_JAVA_FLOORS',))
    assert n['_JAVA_FLOORS'][17] == (17, 0, 21, 1)
    assert n['_JAVA_FLOORS'][25] == (25, 0, 5, 1)


@pytest.mark.parametrize('version', ['25.0.5', '25.0.5.0.3', '25.0.4', '25.0.5.0', '25',
                                     '17.0.21', '17.0.20.1', '17.0.19'])
def test_an_old_java_is_below_its_floor(version):
    n = _ns(FLOOR_FUNCS, FLOOR_CONSTS)
    assert n['_java_below_floor'](version) is not None


@pytest.mark.parametrize('version', ['25.0.5.1', '25.0.5.1.2', '25.0.5.1+2', '25.0.6', '25.1.0', '26.0.1',
                                     '17.0.21.1', '17.0.22', '21.0.2', '1.8.0_402', '', None, 'garbage'])
def test_a_fixed_or_unjudged_java_is_not_below_a_floor(version):
    n = _ns(FLOOR_FUNCS, FLOOR_CONSTS)
    assert n['_java_below_floor'](version) is None


# ── 2. Docker: the 25 runtime is compared with the 25 pin ─────────────────────

DOCKER_FUNCS = ('_temurin_runtime_build', '_temurin_tag_build', '_temurin_tag_key', '_temurin_fixed_tag',
                '_tak_container_java_facts', '_java_image_items')
DOCKER_CONSTS = ('_JAVA_RUNTIME_RE', '_TEMURIN17_FIXED_TAG', '_TEMURIN25_FIXED_TAG', '_TEMURIN_JDK_TAG_RE',
                 '_JAVA_IMAGE_HOW')


def _docker_ns(runtime_line):
    out = ('openjdk version "x"\nOpenJDK Runtime Environment %s (build x)\n' % runtime_line)

    def run(cmd, **kw):
        return types.SimpleNamespace(returncode=0, stdout='', stderr=out)
    n = _ns(DOCKER_FUNCS, DOCKER_CONSTS, {
        '_tak_is_container': lambda: True, '_tak_container_running': lambda c: True,
        '_sudo_wrap': lambda c: c, 'TAK_CONTAINER': 'takserver',
        'subprocess': types.SimpleNamespace(run=run)})
    n['_tak_container_java_facts_cached'] = n['_tak_container_java_facts']
    return n


def test_docker_old_java_25_goes_stale_and_is_a_security_gap():
    # Proof test: red before the fix (only feature 17 was compared, so Java 25 never went stale).
    n = _docker_ns('Temurin-25.0.5+9')
    f = n['_tak_container_java_facts']()
    assert f['applicable'] and f['stale'] and f['security'] and f['major'] == 25
    assert f['running'] == '25.0.5+9' and f['newest'] == '25.0.5.1+2'
    (item,) = n['_java_image_items'](set())
    assert item['key'] == 'java-image' and item['security']
    assert 'CVE-2026-114938' in ' '.join(item['security'])


def test_docker_java_25_at_the_pin_is_quiet():
    n = _docker_ns('Temurin-25.0.5.1+2')
    f = n['_tak_container_java_facts']()
    assert f['applicable'] and not f['stale']
    assert n['_java_image_items'](set()) == []


def test_docker_java_25_newer_than_the_pin_is_quiet():
    assert not _docker_ns('Temurin-25.0.6+7')['_tak_container_java_facts']()['stale']


def test_docker_old_java_17_still_goes_stale_and_is_still_not_called_security():
    n = _docker_ns('Temurin-17.0.19+10')
    f = n['_tak_container_java_facts']()
    assert f['stale'] and not f.get('security')
    (item,) = n['_java_image_items'](set())
    assert 'security' not in item


def test_docker_a_java_we_pin_nothing_for_claims_nothing():
    f = _docker_ns('Temurin-21.0.2+13')['_tak_container_java_facts']()
    assert not f['applicable'] and not f['stale']


def test_the_25_pin_matches_the_5_9_bundle_pin_and_the_floor():
    n = _ns(('_temurin_tag_key', '_temurin_tag_build'), ('_JAVA_FLOORS', '_TEMURIN_JDK_TAG_RE', '_TEMURIN25_FIXED_TAG'))
    key = n['_temurin_tag_key'](n['_TEMURIN25_FIXED_TAG'])
    assert key[:4] == n['_JAVA_FLOORS'][25]


# ── 3. native: the installed and the running Java against the floor ──────────

def _jdk(tmp_path, version, name='java-25-openjdk-amd64'):
    home = tmp_path / name
    (home / 'bin').mkdir(parents=True)
    (home / 'bin' / 'java').write_text('')
    (home / 'release').write_text('IMPLEMENTOR="Ubuntu"\nJAVA_VERSION="%s"\nJAVA_RUNTIME_VERSION="%s+2"\n'
                                  % (version, version))
    return str(home / 'bin' / 'java')


NATIVE_FUNCS = FLOOR_FUNCS + ('_java_release_version', '_java_floor_state', '_java_floor_items')


def _native_ns(java, running, procs=True, pkg_mgr='apt'):
    return _ns(NATIVE_FUNCS, FLOOR_CONSTS, {
        '_tak_native_java_procs': lambda: [{'pid': 1, 'start': 1.0, 'java': java}] if procs else [],
        '_running_tak_jvm_version': lambda: running, '_pkg_mgr': lambda: pkg_mgr})


def test_release_file_version_is_read(tmp_path):
    n = _native_ns('', '')
    assert n['_java_release_version'](_jdk(tmp_path, '25.0.5.1')) == '25.0.5.1'
    assert n['_java_release_version'](str(tmp_path / 'nothing' / 'bin' / 'java')) == ''


def test_native_old_java_25_installed_and_running_means_update_then_restart(tmp_path):
    # Proof test: red before the fix (no such check existed; _java_restart_items needs a NEWER Java installed).
    n = _native_ns(_jdk(tmp_path, '25.0.5'), '25.0.5')
    st = n['_java_floor_state']()
    assert st['applicable'] and st['action'] == 'update' and st['major'] == 25 and st['floor'] == '25.0.5.1'
    (item,) = n['_java_floor_items'](set())
    assert item['key'] == 'java-floor' and item['security'] and 'patch_now' not in item
    assert 'update Java, then restart TAK Server' in item['summary']
    assert 'Restart TAK Server' in item['how'] and 'openjdk-25-jre-headless' in item['how']
    assert item['identity'] == st['sig'] and '25.0.5' in item['identity']


def test_native_rocky_names_the_dnf_package(tmp_path):
    n = _native_ns(_jdk(tmp_path, '25.0.5'), '25.0.5', pkg_mgr='dnf')
    (item,) = n['_java_floor_items'](set())
    assert 'dnf upgrade java-25-openjdk-headless' in item['how']


def test_native_five_part_vulnerable_version_is_caught(tmp_path):
    n = _native_ns(_jdk(tmp_path, '25.0.5.0.3'), '25.0.5.0.3')
    assert n['_java_floor_state']()['action'] == 'update'


def test_native_fixed_java_installed_but_old_one_running_is_a_restart_not_an_update(tmp_path):
    n = _native_ns(_jdk(tmp_path, '25.0.5.1'), '25.0.5')
    st = n['_java_floor_state']()
    assert st['applicable'] and st['action'] == 'restart'
    assert n['_java_floor_items'](set()) == []        # the restart item (java-restart) owns this case


def test_native_restart_on_the_fixed_java_clears_the_warning(tmp_path):
    java = _jdk(tmp_path, '25.0.5.1')
    n = _native_ns(java, '25.0.5')
    assert n['_java_floor_state']()['action'] == 'restart'
    n['_running_tak_jvm_version'] = lambda: '25.0.5.1'      # TAK Server restarted
    st = n['_java_floor_state']()
    assert not st['applicable'] and st['action'] == '' and st['readable']
    assert n['_java_floor_items'](set()) == []


def test_native_java_17_floor_is_used_too(tmp_path):
    n = _native_ns(_jdk(tmp_path, '17.0.21', 'java-17-openjdk-amd64'), '17.0.21')
    st = n['_java_floor_state']()
    assert st['action'] == 'update' and st['floor'] == '17.0.21.1'


def test_native_java_with_no_floor_claims_nothing(tmp_path):
    n = _native_ns(_jdk(tmp_path, '21.0.2', 'java-21-openjdk-amd64'), '21.0.2')
    assert not n['_java_floor_state']()['applicable']


def test_native_no_tak_process_or_docker_claims_nothing(tmp_path):
    n = _native_ns(_jdk(tmp_path, '25.0.5'), '25.0.5', procs=False)
    st = n['_java_floor_state']()
    assert not st['applicable'] and st['readable']
    assert n['_java_floor_items'](set()) == []


def test_native_unreadable_running_version_is_carried_not_mailed(tmp_path):
    n = _native_ns(_jdk(tmp_path, '25.0.5'), '')
    unknown = set()
    assert n['_java_floor_items'](unknown) == [] and unknown == {'java-floor'}


# ── 4. the restart mail still goes when the floor proves the fix but no advisory matches ──

def test_restart_item_falls_back_to_the_floor_when_no_advisory_matches(tmp_path):
    n = _ns(('_java_restart_items',) + NATIVE_FUNCS, FLOOR_CONSTS + ('_JAVA_RESTART_HOW',), {
        '_tak_native_java_procs': lambda: [{'pid': 1, 'start': 1.0, 'java': _jdk(tmp_path, '25.0.5.1')}],
        '_running_tak_jvm_version': lambda: '25.0.5', '_pkg_mgr': lambda: 'apt',
        '_java_restart_state': lambda: {'stale': [1], 'installed_at': 5.0, 'java': 'x', 'sig': 'java@5'},
        '_java_update_security': lambda st: None})            # no advisory in the package lists
    (item,) = n['_java_restart_items'](set())
    assert item['key'] == 'java-restart' and item['identity'] == 'java@5' and item['security']
    assert 'older than the first fixed build 25.0.5.1' in ' '.join(item['security'])
    assert 'Restart TAK Server' in item['how']


def test_restart_item_stays_quiet_when_neither_advisory_nor_floor_proves_it(tmp_path):
    n = _ns(('_java_restart_items',) + NATIVE_FUNCS, FLOOR_CONSTS + ('_JAVA_RESTART_HOW',), {
        '_tak_native_java_procs': lambda: [{'pid': 1, 'start': 1.0, 'java': _jdk(tmp_path, '25.0.5.1')}],
        '_running_tak_jvm_version': lambda: '25.0.5.1', '_pkg_mgr': lambda: 'apt',
        '_java_restart_state': lambda: {'stale': [1], 'installed_at': 5.0, 'java': 'x', 'sig': 'java@5'},
        '_java_update_security': lambda st: None})
    assert n['_java_restart_items'](set()) == []


# ── 5. the wiring cannot silently disappear ──────────────────────────────────

def test_the_email_sweep_collects_the_floor_item_and_the_security_subject_follows():
    sweep = _cut('_collect_pending_updates')
    assert 'pending.extend(_java_floor_items(unknown))' in sweep
    assert 'Security update pending on' in APP        # items with a `security` list get this subject


def test_os_updates_api_returns_java_floor():
    assert "data['java_floor'] = _java_floor_state()" in _cut('os_updates_api')
    assert "'security': bool(_jf.get('security'))" in _cut('os_updates_api')


def test_the_console_has_the_floor_banner():
    assert 'id="java-floor-banner"' in CONSOLE
    assert '_javaFloorRender(ud)' in CONSOLE
    assert "j.action==='update'" in CONSOLE


_FLOOR_JS = r'''
const store = {};
global.localStorage = {getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); }};
const mk = () => ({style: {}, attrs: {}, textContent: '', setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k] || null; }});
const els = {'java-floor-banner': mk(), 'java-floor-body': mk(), 'java-floor-how': mk()};
global.document = {getElementById: id => els[id] || null};
%s
const b = els['java-floor-banner'], out = [];
const upd = {java_floor: {applicable: true, action: 'update', running: '25.0.5', floor: '25.0.5.1', sig: 'java-floor@25.0.5>25.0.5.1:update'}};
_javaFloorRender(upd);                                             out.push(b.style.display);   // block
out.push(els['java-floor-body'].textContent.indexOf('Java 25.0.5.1') >= 0 ? 'text' : 'notext');
_javaFloorRender({java_floor: {applicable: true, action: 'restart', sig: 's'}}); out.push(b.style.display); // none
_javaFloorRender({});                                              out.push(b.style.display);   // none
_javaFloorRender(upd);                                             out.push(b.style.display);   // block
dismissJavaFloor();                                                out.push(b.style.display);   // none
_javaFloorRender(upd);                                             out.push(b.style.display);   // none (dismissed)
_javaFloorRender({java_floor: {applicable: false, action: '', sig: ''}});        out.push(b.style.display); // none
console.log(out.join(','));
'''


@pytest.mark.skipif(not shutil.which('node'), reason='node not installed')
def test_floor_banner_shows_for_update_only_and_stays_quiet_when_dismissed(tmp_path):
    a = CONSOLE.index('function _javaFloorDismissed(sig){')
    b = CONSOLE.index('async function checkKernelPatch(){')
    js = tmp_path / 'floor.js'
    js.write_text(_FLOOR_JS % CONSOLE[a:b])
    r = _real_subprocess.run(['node', str(js)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == 'block,text,none,none,block,none,none,none'


# ── 6. the Guard Dog watcher checks the patch level ──────────────────────────

def test_the_watcher_floor_table_equals_the_app_floor_table():
    # redteam-selfaudit guard: two copies of one number must not drift apart.
    n = _ns((), ('_JAVA_FLOORS',))
    m = re.search(r'_gd_java_floor\(\) \{\s*case "\$1" in(.*?)esac', WATCH, re.S)
    assert m, 'the watcher lost its floor table'
    got = {int(a): tuple(int(x) for x in b.split('.')) for a, b in re.findall(r'(\d+)\) echo "([\d.]+)"', m.group(1))}
    assert got == n['_JAVA_FLOORS']


PID = '4242'


@pytest.fixture
def box(tmp_path):
    stubs, gd, state = (tmp_path / n for n in ('bin', 'gd', 'state'))
    for d in (stubs, gd):
        d.mkdir()
    java = tmp_path / 'usr/lib/jvm/java-x-openjdk-amd64/bin/java'
    java.parent.mkdir(parents=True)
    mails = tmp_path / 'mails'
    alert = gd / 'send-alert-email.sh'
    alert.write_text('#!/bin/sh\n{ echo "SUBJECT $1"; cat; echo; } >> %s\n' % mails)
    (gd / '_gd-tak-lib.sh').write_text(LIB)
    (stubs / 'pgrep').write_text('#!/bin/sh\necho %s\n' % PID)
    (stubs / 'readlink').write_text('#!/bin/sh\necho %s\n' % java)
    (stubs / 'stat').write_text('#!/bin/sh\ncase "$2" in %u) echo 0 ;; %a) echo 755 ;; esac\n')
    for f in (alert, *stubs.iterdir()):
        f.chmod(0o755)
    script = (WATCH.replace('/opt/tak-guarddog/', str(gd) + '/')
                   .replace('/var/lib/takguard', str(state))
                   .replace('/tmp/', str(tmp_path) + '/')
                   .replace('  /usr/lib/jvm/*|', '  %s/usr/lib/jvm/*|' % tmp_path))
    assert str(tmp_path) + '/usr/' in script, 'trusted-prefix case line changed'
    sp = tmp_path / 'watch.sh'
    sp.write_text(script)

    def run(tak_version, java_out, keep_mails=False):
        (stubs / 'dpkg-query').write_text('#!/bin/sh\necho "%s"\n' % tak_version)
        (stubs / 'dpkg-query').chmod(0o755)
        (stubs / 'rpm').write_text('#!/bin/sh\nexit 1\n')
        (stubs / 'rpm').chmod(0o755)
        (tmp_path / 'java.out').write_text(java_out)
        java.write_text('#!/bin/sh\nprintf "%%s" "$(cat %s)" >&2\n' % (tmp_path / 'java.out'))
        java.chmod(0o755)
        if mails.exists() and not keep_mails:
            mails.unlink()
        env = {'PATH': '%s:/usr/bin:/bin:/usr/sbin:/sbin' % stubs, 'GD_CONF_FILE': str(tmp_path / 'none.conf'),
               'GD_TAK_SETENV': str(tmp_path / 'no-setenv')}
        r = _real_subprocess.run(['bash', str(sp)], capture_output=True, text=True, env=env, timeout=60)
        assert r.returncode == 0, r.stderr
        kv = dict(l.split('=', 1) for l in (state / 'jvm_status').read_text().splitlines() if '=' in l)
        return (mails.read_text() if mails.exists() else ''), kv

    return run


def _jv(v):
    return 'openjdk version "%s" 2026-11-17\nOpenJDK Runtime Environment (build %s+9)\n' % (v, v)


def test_watcher_old_java_25_on_59_alerts_with_the_exact_step(box):
    # Proof test: red before the fix (the watcher checked only the major, so Java 25.0.5 was "fine").
    mail, kv = box('5.9-RELEASE24', _jv('25.0.5'))
    assert kv['expected'] == '25' and kv['below_floor'] == '1' and kv['floor'] == '25.0.5.1'
    assert mail.startswith('SUBJECT Security update needed: TAK Server runs an old Java on ')
    assert 'TAK Server runs Java 25.0.5. Java 25.0.5.1 is the first build' in mail
    assert 'sudo apt-get install --only-upgrade openjdk-25-jre-headless' in mail
    assert 'sudo dnf upgrade java-25-openjdk-headless' in mail
    assert 'Restart TAK Server' in mail and 'CVE-2026-114938' in mail
    assert 'WRONG JVM' not in mail


def test_watcher_java_25_0_5_1_on_59_stays_quiet_and_clears_the_marker(box):
    box('5.9-RELEASE24', _jv('25.0.5'))
    mail, kv = box('5.9-RELEASE24', _jv('25.0.5.1'))
    assert mail == '' and 'below_floor' not in kv


def test_watcher_alerts_once_a_day_not_every_run(box):
    first, _ = box('5.9-RELEASE24', _jv('25.0.5'))
    second, _ = box('5.9-RELEASE24', _jv('25.0.5'))
    assert first and second == ''


def test_watcher_old_java_17_on_58_alerts_and_fixed_17_is_quiet(box):
    mail, kv = box('5.8-RELEASE105', _jv('17.0.21'))
    assert kv['below_floor'] == '1' and kv['floor'] == '17.0.21.1' and 'Java 17.0.21.1 is the first build' in mail
    mail, kv = box('5.8-RELEASE105', _jv('17.0.21.1'))
    assert mail == '' and 'below_floor' not in kv


def test_watcher_wrong_major_alert_is_unchanged(box):
    mail, kv = box('5.9-RELEASE24', _jv('17.0.21.1'))
    assert mail.startswith('SUBJECT TAK Server is running on the WRONG JVM on ') and 'below_floor' not in kv
