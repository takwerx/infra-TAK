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
"""Native TAK deploy pins JDK 17 before the first start and checks TAK really started (ops #1824).

Field, Sat Dec 5 2026: a box that had TAK 5.9 (Java 25) was cleaned with Remove, then 5.8 was
deployed. 5.8 added JDK 17 but `update-alternatives` stayed on Java 25, and Remove had deleted the
setenv.sh pin. TAK started on Java 25 at Step 5, never came up, never wrote CoreConfig.xml, and the
deploy died at Step 8 ("CoreConfig.xml not found") after printing "TAK Server started". The pin only
ran at console start, never in the deploy.

app.py cannot be imported in a test, so the helpers are cut out of it and run against stubs: the
code under test is the shipped text.
"""

import ast
import os as _real_os
import pathlib
import re
import subprocess
import types

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)

PKG58 = '/opt/infratak/uploads/takserver_5.8-RELEASE105_all.deb'
PKG59 = '/opt/infratak/uploads/takserver_5.9-RELEASE12_all.deb'
JAVA17 = '/usr/lib/jvm/java-17-openjdk-amd64'
JAVA25 = '/usr/lib/jvm/java-25-openjdk-amd64'
SETENV_A = '# >>> infra-TAK managed JVM >>>'
SETENV_B = '# <<< infra-TAK managed JVM <<<'
# What the TAK 5.8 package leaves in /opt/tak/setenv.sh: no pin block.
STOCK_SETENV = '#!/bin/sh\n# operator line\nexport JAVA_OPTS="$JAVA_OPTS -Xms1g"\n'


def _segment(name):
    for node in TREE.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(APP, node)
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.get_source_segment(APP, node)
    raise AssertionError(f'{name} not found at module level in app.py')


def _load(names, ns):
    exec(compile('\n\n'.join(_segment(n) for n in names), 'app.py', 'exec'), ns)
    return ns


# ── the pin itself, on real files ───────────────────────────────────────────────────────────────

def _pin_ns(tmp_path, setenv_text, installed_version=''):
    """_pin_takserver_jvm against files in tmp_path. `installed_version` is what the installed-
    package lookup answers: '' before TAK has written CoreConfig.xml, which is the deploy case."""
    setenv = tmp_path / 'setenv.sh'
    setenv.write_text(setenv_text)
    dropin_dir = tmp_path / 'takserver.service.d'
    fake_path = types.SimpleNamespace(exists=lambda p: True, isfile=_real_os.path.isfile,
                                      realpath=_real_os.path.realpath, join=_real_os.path.join,
                                      basename=_real_os.path.basename)

    def _write(path, content, **kw):
        pathlib.Path(path).write_text(content)

    ns = {
        'os': types.SimpleNamespace(path=fake_path),
        're': re,
        'subprocess': types.SimpleNamespace(
            run=lambda argv, **kw: types.SimpleNamespace(returncode=0, stdout='', stderr='')),
        '_tak_is_container': lambda: False,
        '_get_takserver_version_info': lambda: {'version': installed_version},
        '_resolve_java17_home': lambda: (JAVA17, JAVA17 + '/bin/java'),
        '_distro_family': lambda: 'debian',
        '_read_priv': lambda p: pathlib.Path(p).read_text(),
        '_write_priv': _write,
        '_makedirs_priv': lambda p: pathlib.Path(p).mkdir(parents=True, exist_ok=True),
        '_sudo_wrap': lambda cmd: list(cmd),
        '_host_arch': lambda: 'amd64',
        '_broker_should_route': lambda: True,
        '_broker_available': lambda: True,
        '_java_alternative_state': lambda fam=None: ('auto', '/usr/lib/jvm/java-25-openjdk-amd64/bin/java'),
        '_TAK_JVM_PIN_MAX_MAJOR': 5,
        '_TAK_JVM_PIN_MAX_MINOR': 9,
        '_resolve_java_home': lambda major: JAVA25 if int(major) == 25 else None,
        '_TAK_JVM_DROPIN_DIR': str(dropin_dir),
        '_TAK_JVM_DROPIN': str(dropin_dir / 'jvm-pin.conf'),
        '_TAK_SETENV': str(setenv),
        '_TAK_SETENV_JVM_A': SETENV_A,
        '_TAK_SETENV_JVM_B': SETENV_B,
    }
    _load(['_TAK_VER_RE', '_tak_artifact_version', '_os_upgrade_tak_version_tuple', '_TAK_JAVA25_FROM',
           '_tak_version_tuple_of', '_tak_required_java', '_tak_jvm_pin_applies', '_tak_pinned_major_in',
           '_tak_jvm_pin_major', '_resolve_pin_java_home', '_TAK_JVM_DROPIN_NEUTRAL', '_unpin_takserver_jvm',
           '_pin_takserver_jvm'], ns)
    return ns, setenv


def test_pin_with_the_package_version_pins_58_though_nothing_is_installed_yet(tmp_path):
    ns, setenv = _pin_ns(tmp_path, STOCK_SETENV)
    res = ns['_pin_takserver_jvm'](lambda m: None, version='5.8')
    text = setenv.read_text()
    assert res['java_home'] == JAVA17 and 'setenv.sh' in res['changed']
    assert SETENV_A in text and f'export PATH={JAVA17}/bin:$PATH' in text
    assert text.startswith('#!/bin/sh\n')                # shebang stays line 1
    assert '# operator line' in text                     # operator lines kept


def test_pin_with_the_package_version_pins_java_25_on_a_59_box(tmp_path):
    # The installed-version lookup answers '' during a deploy, which used to mean "pin to 17".
    # 10.5.0 T3: 5.9 is pinned to Java 25 (before T3 it was skipped, PR #946).
    ns, setenv = _pin_ns(tmp_path, STOCK_SETENV)
    res = ns['_pin_takserver_jvm'](lambda m: None, version='5.9')
    assert res['java_home'] == JAVA25
    assert f'export PATH={JAVA25}/bin:$PATH' in setenv.read_text()
    assert 'java-17' not in setenv.read_text()


def test_pin_leaves_a_release_newer_than_59_on_its_own_java(tmp_path):
    ns, setenv = _pin_ns(tmp_path, STOCK_SETENV)
    logs = []
    res = ns['_pin_takserver_jvm'](logs.append, version='6.0')
    assert 'skipped' in res
    assert setenv.read_text() == STOCK_SETENV
    assert not (tmp_path / 'takserver.service.d').exists()
    assert any('no change made' in m for m in logs)


def test_a_box_moved_to_a_newer_release_by_hand_loses_the_old_pin_ops1877(tmp_path):
    """Field, Rocky 9, Dec 8 2026: TAK 5.9 put on by hand over a box this console had pinned to JDK 17.
    The 5.9 unit starts the launch scripts itself, so the drop-in's JAVA_HOME and PATH reach the JVMs,
    and Java 17 cannot load 5.9 (class file 69): takserver.service failed in under a second. The pin
    this console wrote has to go when it sees a release newer than the pin line (6.0 and up; 5.9 gets Java 25, test below)."""
    ns, setenv = _pin_ns(tmp_path, STOCK_SETENV)
    dropin = tmp_path / 'takserver.service.d' / 'jvm-pin.conf'
    ns['_pin_takserver_jvm'](lambda m: None, version='5.8')
    assert 'JAVA_HOME=' in dropin.read_text() and SETENV_A in setenv.read_text()
    logs = []
    res = ns['_pin_takserver_jvm'](logs.append, version='6.0')
    assert res['removed'] == ['drop-in', 'setenv.sh'], res
    assert 'JAVA_HOME' not in dropin.read_text() and 'PATH=' not in dropin.read_text()
    assert dropin.read_text().startswith('[Service]\n')
    assert SETENV_A not in setenv.read_text() and '# operator line' in setenv.read_text()
    assert setenv.read_text().startswith('#!/bin/sh\n')
    assert any('pin removed' in m for m in logs)
    # a second console start finds nothing more to do
    assert ns['_pin_takserver_jvm'](lambda m: None, version='6.0')['removed'] == []
    # and a box that goes back to 5.8 is pinned again at the next start
    assert 'drop-in' in ns['_pin_takserver_jvm'](lambda m: None, version='5.8')['changed']


def test_a_box_moved_to_59_by_hand_swaps_the_old_17_pin_for_25_ops1877_t3(tmp_path):
    """The same field case with 10.5.0 T3 in place: 5.9 over a Java 17 pin. Nothing is removed; the pin
    is rewritten to Java 25, so the 5.9 unit starts (Java 17 cannot load it, class file 69)."""
    ns, setenv = _pin_ns(tmp_path, STOCK_SETENV)
    dropin = tmp_path / 'takserver.service.d' / 'jvm-pin.conf'
    ns['_pin_takserver_jvm'](lambda m: None, version='5.8')
    assert JAVA17 in setenv.read_text()
    res = ns['_pin_takserver_jvm'](lambda m: None, version='5.9')
    assert res['java_home'] == JAVA25, res
    assert JAVA25 in setenv.read_text() and JAVA17 not in setenv.read_text()
    assert JAVA25 in dropin.read_text() and JAVA17 not in dropin.read_text()


def test_pin_without_a_version_still_judges_by_the_installed_package(tmp_path):
    ns, setenv = _pin_ns(tmp_path, STOCK_SETENV, installed_version='6.0-RELEASE12')
    assert 'skipped' in ns['_pin_takserver_jvm'](lambda m: None)
    ns, setenv = _pin_ns(tmp_path, STOCK_SETENV, installed_version='5.7-RELEASE43')
    assert ns['_pin_takserver_jvm'](lambda m: None)['java_home'] == JAVA17


def test_pin_twice_leaves_one_block(tmp_path):
    ns, setenv = _pin_ns(tmp_path, STOCK_SETENV)
    ns['_pin_takserver_jvm'](lambda m: None, version='5.8')
    first = setenv.read_text()
    ns['_pin_takserver_jvm'](lambda m: None, version='5.8')
    assert setenv.read_text() == first and first.count(SETENV_A) == 1


# ── the deploy's own call: version from the file name, read back, never raises ──────────────────

def _deploy_pin(pkg, pin_result=None, pin_raises=None, setenv_text=''):
    seen = {}
    logs = []

    def _pin(plog, version=None):
        seen['version'] = version
        if pin_raises:
            raise pin_raises
        return pin_result

    ns = {
        'os': types.SimpleNamespace(path=types.SimpleNamespace(
            isfile=lambda p: True, basename=_real_os.path.basename)),
        're': re,
        '_pin_takserver_jvm': _pin,
        '_read_priv': lambda p: setenv_text,
        '_TAK_SETENV': '/opt/tak/setenv.sh',
        '_TAK_SETENV_JVM_A': SETENV_A,
    }
    _load(['_TAK_VER_RE', '_tak_artifact_version', '_os_upgrade_tak_version_tuple', '_TAK_JAVA25_FROM',
           '_tak_version_tuple_of', '_tak_required_java', '_tak_deploy_pin_jvm'], ns)
    return ns['_tak_deploy_pin_jvm'], seen, logs


def _run_deploy_pin(pkg, **kw):
    fn, seen, logs = _deploy_pin(pkg, **kw)
    res = fn(pkg, logs.append)
    return res, seen, logs


GOOD = {'java_home': JAVA17, 'changed': ['setenv.sh']}


def test_deploy_pin_reads_the_version_from_the_package_file_name():
    _, seen, _ = _run_deploy_pin(PKG58, pin_result=GOOD, setenv_text=SETENV_A)
    assert seen['version'] == '5.8'
    _, seen, _ = _run_deploy_pin(PKG59, pin_result={'skipped': 'newer'})
    assert seen['version'] == '5.9'


def test_deploy_pin_with_an_unreadable_file_name_passes_no_version():
    _, seen, _ = _run_deploy_pin('/opt/infratak/uploads/mytak.deb', pin_result=GOOD, setenv_text=SETENV_A)
    assert seen['version'] is None


def test_deploy_pin_says_so_when_the_block_did_not_land():
    _, _, logs = _run_deploy_pin(PKG58, pin_result=GOOD, setenv_text=STOCK_SETENV)
    assert any('no JDK 17 pin' in m for m in logs)


def test_deploy_pin_says_so_when_it_landed():
    _, _, logs = _run_deploy_pin(PKG58, pin_result=GOOD, setenv_text=STOCK_SETENV + SETENV_A + '\n')
    assert any('start on JDK 17' in m for m in logs)


def test_deploy_pin_never_raises_into_the_deploy():
    res, _, logs = _run_deploy_pin(PKG58, pin_raises=RuntimeError('broker down'))
    assert res is None and any('JVM pin skipped' in m and 'broker down' in m for m in logs)


def test_deploy_pin_names_why_a_59_box_was_left_alone():
    _, _, logs = _run_deploy_pin(PKG59, pin_result={'skipped': 'TAK Server 5.9 is newer'})
    assert any('not applied' in m and '5.9' in m for m in logs)


# ── Step 5: TAK really started ──────────────────────────────────────────────────────────────────

def _wait_ns(**extra):
    ns = {'os': _real_os, 'time': types.SimpleNamespace(sleep=lambda s: None, time=lambda: 0),
          'subprocess': subprocess, 're': re}
    ns.update(extra)
    _load(['_TAK_FIRST_START_EXTRA_WAIT_S', '_TAK_CONFIG_CONSOLE_LOG', '_TAK_IGNITE_RACE_MARK',
           '_tak_first_start_lost_ignite_race', '_tak_first_start_ok', '_tak_first_start_facts',
           '_tak_wait_first_start'], ns)
    return ns


class _Clock:
    def __init__(self):
        self.t = 0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


UP = {'config': True, 'procs': [{'pid': 1, 'java': 'java'}], 'ports': []}
NEVER = {'config': False, 'procs': [{'pid': 1, 'java': 'java'}], 'ports': []}


def test_started_needs_the_config_AND_a_process_or_a_port():
    ok = _wait_ns()['_tak_first_start_ok']
    assert ok(UP)
    assert ok({'config': True, 'procs': [], 'ports': [8443]})          # console cannot see other users' processes
    assert not ok({'config': True, 'procs': [], 'ports': []})          # rpm seeds the config; nothing runs
    assert not ok(NEVER)                                               # .deb: a JVM that never wrote CoreConfig.xml


def test_wait_returns_at_once_when_tak_is_up():
    c, logs = _Clock(), []
    ns = _wait_ns()
    assert ns['_tak_wait_first_start'](logs.append, state_fn=lambda: UP, sleep=c.sleep, clock=c.now)
    assert c.t == 0 and logs == []


def test_wait_keeps_polling_and_passes_when_tak_writes_its_config_late():
    c, logs, seq = _Clock(), [], iter([NEVER, NEVER, NEVER, UP])
    ns = _wait_ns()
    assert ns['_tak_wait_first_start'](logs.append, state_fn=lambda: next(seq), sleep=c.sleep, clock=c.now)
    assert c.t == 30 and len(logs) == 1 and 'waiting' in logs[0]


def test_wait_fails_after_the_limit_and_says_why():
    c, logs = _Clock(), []
    ns = _wait_ns(
        _java_alternative_state=lambda fam=None: ('auto', '/usr/lib/jvm/java-25-openjdk-amd64/bin/java'),
        _read_priv=lambda p: STOCK_SETENV, _TAK_SETENV='/nonexistent-setenv-1824',
        _TAK_SETENV_JVM_A=SETENV_A,
        _diag_tail=lambda p, n=0: ['2026-12-05 ERROR could not start', 'line two'],
        _diag_unreadable=lambda p: 'missing')
    ns['subprocess'] = types.SimpleNamespace(run=lambda argv, **kw: types.SimpleNamespace(
        returncode=0, stdout='', stderr='openjdk version "25.0.1" 2026-10-21\n'))
    ok = ns['_tak_wait_first_start'](logs.append, wait_s=60, state_fn=lambda: NEVER, sleep=c.sleep, clock=c.now)
    text = '\n'.join(logs)
    assert ok is False and c.t == 60
    assert 'TAK Server did not start' in text
    assert 'CoreConfig.xml: not written' in text
    assert 'Java this box starts by default: 25.0.1' in text and 'java-25-openjdk-amd64' in text
    assert 'could not start' in text                                   # the messaging log tail


def test_facts_report_a_missing_pin_and_an_unreadable_log():
    ns = _wait_ns(_java_alternative_state=lambda fam=None: ('', ''),
                  _read_priv=lambda p: STOCK_SETENV, _TAK_SETENV='/nonexistent-setenv-1824',
                  _TAK_SETENV_JVM_A=SETENV_A,
                  _diag_tail=lambda p, n=0: None, _diag_unreadable=lambda p: 'missing')
    ns['subprocess'] = types.SimpleNamespace(run=lambda argv, **kw: (_ for _ in ()).throw(FileNotFoundError('java')))
    facts = '\n'.join(ns['_tak_first_start_facts']({'config': False, 'procs': [], 'ports': []}))
    assert 'TAK processes: none running' in facts
    assert 'could not be read' in facts
    assert 'takserver-messaging.log: missing' in facts


# ── the deploy wires them in the right order ────────────────────────────────────────────────────

def test_deploy_pins_before_the_first_start_and_stops_when_tak_did_not_start():
    src = _segment('run_takserver_deploy')
    pin = src.index('_tak_deploy_pin_jvm(pkg, log_step)')
    step5 = src.index('Step 5/9: Starting TAK Server')
    start = src.index("run_cmd('systemctl start takserver', \"Starting TAK Server...\")")
    wait = src.index('_tak_wait_first_start(')
    started = src.index('✓ TAK Server started')
    assert pin < step5 < start < wait < started
    block = src[wait:started]
    assert "deploy_status.update({'error': True, 'running': False}); return" in block
    # the pin sits after the package install and its database check, not before them
    assert pin > src.index('_tak_deploy_ensure_local_db(pkg, log_step, deploy_log)')
