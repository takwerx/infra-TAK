# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""10.5.0 T3: the JVM pin follows the TAK Server release (17 up to 5.8, 25 for 5.9).

Before T3, `_pin_takserver_jvm` skipped 5.9 (PR #946) and the Guard Dog JVM watcher, the boot
sequencer, the console JVM monitor and the TAK Server card all hard-coded "17". On a healthy 5.9 box
the watcher would e-mail "WRONG JVM" every day and the card would show a red "(expected 17)".
A 5.8 or older box must see no change at all.

app.py cannot be imported in a test, so the helpers are cut out of it and run against stubs: the code
under test is the shipped text. The shell parts run for real with a fake dpkg-query / rpm in PATH.
"""

import ast
import os as _real_os
import pathlib
import re
import subprocess
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
LIB = REPO / 'scripts' / 'guarddog' / '_gd-tak-lib.sh'
WATCH = REPO / 'scripts' / 'guarddog' / 'tak-jvm-watch.sh'
BOOT = REPO / 'scripts' / 'guarddog' / 'tak-boot-sequencer.sh'

JAVA17 = '/usr/lib/jvm/java-17-openjdk-amd64'
JAVA25 = '/usr/lib/jvm/java-25-openjdk-amd64'
A = '# >>> infra-TAK managed JVM >>>'
B = '# <<< infra-TAK managed JVM <<<'
STOCK = '#!/bin/sh\n# operator line\nexport JAVA_OPTS="$JAVA_OPTS -Xms1g"\n'
# The block 10.4.14 wrote for 5.8 and older, byte for byte (the 17 path must not change).
OLD_BLOCK_17 = (f'{A}\n'
                '# TAK 5.7 reaches into JDK-internal sun.security.x509, which JDK 21 removed —\n'
                '# enrollment breaks on any JVM but 17. Delete this block to unpin.\n'
                f'export JAVA_HOME={JAVA17}\n'
                f'export PATH={JAVA17}/bin:$PATH\n'
                f'{B}\n')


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


def _pin_ns(tmp_path, setenv_text, installed_version='', have25=True, have17=True):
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
        '_resolve_java17_home': lambda: (JAVA17, JAVA17 + '/bin/java') if have17 else (None, None),
        '_resolve_java_home': lambda major: JAVA25 if (int(major) == 25 and have25) else None,
        '_distro_family': lambda: 'debian',
        '_read_priv': lambda p: pathlib.Path(p).read_text(),
        '_write_priv': _write,
        '_makedirs_priv': lambda p: pathlib.Path(p).mkdir(parents=True, exist_ok=True),
        '_sudo_wrap': lambda cmd: list(cmd),
        '_host_arch': lambda: 'amd64',
        '_broker_should_route': lambda: True,
        '_broker_available': lambda: True,
        '_java_alternative_state': lambda fam=None: ('auto', '/usr/lib/jvm/java-25-openjdk-amd64/bin/java'),
        '_TAK_JVM_DROPIN_DIR': str(dropin_dir),
        '_TAK_JVM_DROPIN': str(dropin_dir / 'jvm-pin.conf'),
        '_TAK_SETENV': str(setenv),
        '_TAK_SETENV_JVM_A': A,
        '_TAK_SETENV_JVM_B': B,
    }
    _load(['_TAK_VER_RE', '_tak_artifact_version', '_os_upgrade_tak_version_tuple', '_TAK_JAVA25_FROM',
           '_tak_version_tuple_of', '_tak_required_java', '_TAK_JVM_PIN_MAX_MAJOR', '_TAK_JVM_PIN_MAX_MINOR',
           '_tak_jvm_pin_applies', '_tak_pinned_major_in', '_tak_jvm_pin_major', '_resolve_pin_java_home',
           '_tak_expected_jvm_major', '_pin_takserver_jvm'], ns)
    return ns, setenv


# ── the pin ──────────────────────────────────────────────────────────────────────────────────────

def test_59_box_is_pinned_to_java_25(tmp_path):
    ns, setenv = _pin_ns(tmp_path, STOCK)
    res = ns['_pin_takserver_jvm'](lambda m: None, version='5.9')
    text = setenv.read_text()
    assert res['java_home'] == JAVA25 and 'setenv.sh' in res['changed']
    assert f'export JAVA_HOME={JAVA25}\n' in text and f'export PATH={JAVA25}/bin:$PATH' in text
    assert 'java-17' not in text
    assert text.startswith('#!/bin/sh\n') and '# operator line' in text


def test_58_and_older_get_the_exact_block_they_always_got(tmp_path):
    for ver in ('5.8', '5.7', '5.6', '5.4'):
        ns, setenv = _pin_ns(tmp_path, STOCK)
        res = ns['_pin_takserver_jvm'](lambda m: None, version=ver)
        assert res['java_home'] == JAVA17
        assert setenv.read_text() == STOCK + OLD_BLOCK_17, ver


def test_a_package_file_name_version_drives_the_pin(tmp_path):
    ns, setenv = _pin_ns(tmp_path, STOCK)
    ns['_pin_takserver_jvm'](lambda m: None, version='5.9-RELEASE24')
    assert f'export JAVA_HOME={JAVA25}' in setenv.read_text()


def test_the_installed_version_decides_when_no_version_is_passed(tmp_path):
    ns, setenv = _pin_ns(tmp_path, STOCK, installed_version='5.9-RELEASE24')
    assert ns['_pin_takserver_jvm'](lambda m: None)['java_home'] == JAVA25
    ns, setenv = _pin_ns(tmp_path, STOCK, installed_version='5.8-RELEASE105')
    assert ns['_pin_takserver_jvm'](lambda m: None)['java_home'] == JAVA17


def test_an_unreadable_version_never_flips_a_59_box_back_to_17(tmp_path):
    pinned25 = STOCK + OLD_BLOCK_17.replace(JAVA17, JAVA25)
    ns, setenv = _pin_ns(tmp_path, pinned25, installed_version='')
    res = ns['_pin_takserver_jvm'](lambda m: None)
    assert res['java_home'] == JAVA25
    assert 'java-17' not in setenv.read_text()


def test_an_unreadable_version_on_an_unpinned_box_pins_17_as_before(tmp_path):
    ns, setenv = _pin_ns(tmp_path, STOCK, installed_version='')
    assert ns['_pin_takserver_jvm'](lambda m: None)['java_home'] == JAVA17


def test_a_release_newer_than_59_is_left_alone(tmp_path):
    for ver in ('6.0', '7.2', '5.10', '6.0-RELEASE1'):
        ns, setenv = _pin_ns(tmp_path, STOCK)
        res = ns['_pin_takserver_jvm'](lambda m: None, version=ver)
        assert 'skipped' in res, ver
        assert setenv.read_text() == STOCK
        assert not (tmp_path / 'takserver.service.d').exists()


def test_no_java_25_on_the_box_means_no_change_not_a_bad_pin(tmp_path):
    ns, setenv = _pin_ns(tmp_path, STOCK, have25=False)
    logs = []
    res = ns['_pin_takserver_jvm'](logs.append, version='5.9')
    assert res == {'skipped': 'no JDK 25 found'}
    assert setenv.read_text() == STOCK
    assert not (tmp_path / 'takserver.service.d').exists()
    assert any('JDK 25 not found' in m and 'no change made' in m for m in logs)


def test_update_58_to_59_replaces_the_block_in_place_and_rollback_puts_it_back(tmp_path):
    ns, setenv = _pin_ns(tmp_path, STOCK + OLD_BLOCK_17)
    ns['_pin_takserver_jvm'](lambda m: None, version='5.9')
    up = setenv.read_text()
    assert up.count(A) == 1 and f'JAVA_HOME={JAVA25}' in up and 'java-17' not in up
    assert up.startswith(STOCK)
    ns['_pin_takserver_jvm'](lambda m: None, version='5.8')          # rollback to 5.8
    assert setenv.read_text() == STOCK + OLD_BLOCK_17


def test_pin_twice_leaves_one_59_block(tmp_path):
    ns, setenv = _pin_ns(tmp_path, STOCK)
    ns['_pin_takserver_jvm'](lambda m: None, version='5.9')
    first = setenv.read_text()
    ns['_pin_takserver_jvm'](lambda m: None, version='5.9')
    assert setenv.read_text() == first and first.count(A) == 1


def test_the_systemd_dropin_names_the_pinned_java(tmp_path):
    ns, _ = _pin_ns(tmp_path, STOCK)
    ns['_pin_takserver_jvm'](lambda m: None, version='5.9')
    drop = (tmp_path / 'takserver.service.d' / 'jvm-pin.conf').read_text()
    assert f'JAVA_HOME={JAVA25}' in drop and 'java-17' not in drop


def test_expected_jvm_major_follows_the_installed_release(tmp_path):
    for ver, want in (('5.9-RELEASE24', 25), ('5.8-RELEASE105', 17), ('5.7-RELEASE43', 17)):
        ns, _ = _pin_ns(tmp_path, STOCK, installed_version=ver)
        assert ns['_tak_expected_jvm_major']() == want, ver


# ── Guard Dog: the shell scripts, run for real ───────────────────────────────────────────────────

def _fake_bin(tmp_path, dpkg_version=None, rpm_line=None):
    d = tmp_path / 'fakebin'
    d.mkdir(exist_ok=True)
    dq = d / 'dpkg-query'
    dq.write_text('#!/bin/sh\n' + (f'echo "{dpkg_version}"; exit 0\n' if dpkg_version else 'exit 1\n'))
    dq.chmod(0o755)
    rp = d / 'rpm'
    rp.write_text('#!/bin/sh\n' + (f'echo "{rpm_line}"; exit 0\n' if rpm_line else 'exit 1\n'))
    rp.chmod(0o755)
    return d


def _expected(tmp_path, dpkg_version=None, rpm_line=None, setenv=None):
    d = _fake_bin(tmp_path, dpkg_version, rpm_line)
    env = dict(_real_os.environ, PATH=f'{d}:/usr/bin:/bin', GD_CONF_FILE=str(tmp_path / 'none.conf'),
               GD_TAK_SETENV=str(setenv or tmp_path / 'no-setenv'))
    r = subprocess.run(['bash', '-c', f'source {LIB}; gd_tak_expected_java'], capture_output=True,
                       text=True, env=env, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


@pytest.mark.parametrize('ver,want', [('5.9-RELEASE24', '25'), ('5.8-RELEASE105', '17'), ('5.7-RELEASE43', '17'),
                                      ('5.6-RELEASE1', '17'), ('5.10-RELEASE1', '25'), ('6.0-RELEASE1', '25')])
def test_guarddog_expected_java_from_a_deb_version(tmp_path, ver, want):
    assert _expected(tmp_path, dpkg_version=ver) == want


@pytest.mark.parametrize('line,want', [('takserver-5.9-RELEASE24.noarch', '25'),
                                       ('takserver-5.8-RELEASE105.noarch', '17')])
def test_guarddog_expected_java_from_an_rpm(tmp_path, line, want):
    assert _expected(tmp_path, rpm_line=line) == want


def test_guarddog_expected_java_falls_back_to_the_pin_then_to_17(tmp_path):
    s = tmp_path / 'setenv.sh'
    s.write_text(STOCK + OLD_BLOCK_17.replace(JAVA17, JAVA25))
    assert _expected(tmp_path, setenv=s) == '25'
    s.write_text(STOCK + OLD_BLOCK_17)
    assert _expected(tmp_path, setenv=s) == '17'
    assert _expected(tmp_path) == '17'


def test_the_watch_and_boot_scripts_no_longer_hard_code_17():
    for f in (WATCH, BOOT):
        src = f.read_text()
        assert 'gd_tak_expected_java' in src, f.name
        assert "*'version \"17.'*" not in src, f.name


def test_the_console_monitor_and_card_use_the_expected_major():
    mon = APP[APP.index("if monitor_id == 'jvm':"):APP.index("if monitor_id == 'intca':")]
    assert '_tak_expected_jvm_major()' in mon and "'version \"17.' in _jv" not in mon
    html = (REPO / 'templates' / 'takserver.html').read_text()
    assert 'tak_jvm_expected' in html and "startswith('17')" not in html


def test_a_59_update_pins_java_25_again_before_tak_restarts_and_a_58_update_does_not():
    # The 5.9 package replaces /opt/tak/setenv.sh and our managed JVM block with it (read from the package;
    # seen on an Ubuntu 22.04 box after a 5.8 to 5.9 update: no block left). Both update paths pin again.
    for fn, arg in (('run_takserver_upgrade', 'pkg_path'), ('run_takserver_upgrade_rhel', 'rpm_path')):
        body = _segment(fn)
        call = '_tak_deploy_pin_jvm(%s, ulog)' % arg
        assert '_tak_required_java(pkg_name) >= 25' in body and call in body, fn
        guard = body.index('_tak_required_java(pkg_name) >= 25')
        assert guard < body.index(call) < body.index('Restarting TAK Server...', guard), fn


def test_a_59_two_server_update_pins_java_25_again_before_tak_starts():
    # Proof test (red before the fix): the two-server paths never pinned again. On a Rocky 9 pair the service drop-in
    # still held JAVA_HOME=java-17, so TAK 5.9 exited one second after every start and the update called it started
    # (run fi-20261209-104959, ops #1924). Both pair paths now pin Java 25 before the start step.
    for fn, arg, start, restart in (
            ('run_takserver_upgrade_two_server', 'core_pkg_path', 'Step 4/4: Starting TAK Server', "['systemctl', 'start', 'takserver']"),
            ('run_takserver_upgrade_two_server_rhel', 'core_rpm_path', 'Step 5/5: Starting TAK Server', "_tak_systemctl('restart')")):
        body = _segment(fn)
        call = '_tak_deploy_pin_jvm(%s, ulog)' % arg
        guard = '_tak_required_java(core_name) >= 25'
        assert guard in body and call in body, fn
        assert body.index(start) < body.index(guard) < body.index(call) < body.index(restart, body.index(start)), fn


def test_an_old_broker_that_denies_the_java_step_stops_the_update_before_the_package_with_a_plain_message():
    # Security lead's check 1 (ops #1924): a console updated before its broker restarted. The old broker answers
    # DENIED for tak_java_default. The update must stop BEFORE the package and say what to do.
    said, installed = [], []
    ns = {'re': re, 'os': _real_os}
    ns.update({'_distro_family': lambda: 'debian', '_java_default_major': lambda: 17,
               '_resolve_java_home': lambda major: JAVA25 if major == 25 else JAVA17,
               '_pkg_install': lambda pkg, log_fn=None: (installed.append(pkg) or (True, '')),
               '_tak_set_java_default': lambda major: (False, 'DENIED: unknown op tak_java_default'),
               'subprocess': types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(returncode=0, stdout='', stderr=''))})
    _load(['_TAK_VER_RE', '_tak_artifact_version', '_os_upgrade_tak_version_tuple', '_TAK_JAVA25_FROM',
           '_tak_version_tuple_of', '_tak_required_java', '_TAK_JAVA_PKG', '_tak_ensure_java'], ns)
    assert ns['_tak_ensure_java']('takserver_5.9-RELEASE24_all.deb', said.append) is False
    text = ' '.join(said)
    assert 'Nothing of TAK Server was installed' in text and 'older than this console' in text
    assert 'systemctl restart takwerx-broker' in text
    # a 5.8 package never asks the broker for anything
    said.clear()
    assert ns['_tak_ensure_java']('takserver_5.8-RELEASE105_all.deb', said.append) is True and said == []


def test_an_old_broker_that_denies_the_java_step_stops_the_roll_back_and_says_to_restart_it():
    # Seen on a box (ops #1924): the Roll back card on a console newer than its broker stopped with
    # "unknown op: tak_java_default" and no word on what to do. Nothing was changed; now it says how to go on.
    said = []
    ns = {'re': re, 'os': _real_os}
    ns.update({'_distro_family': lambda: 'debian', '_java_default_major': lambda: 25,
               '_resolve_java_home': lambda major: JAVA25 if major == 25 else JAVA17,
               '_pkg_install': lambda pkg, log_fn=None: (True, ''),
               '_tak_set_java_default': lambda major: (False, 'unknown op: tak_java_default')})
    _load(['_tak_ensure_java_major'], ns)
    assert ns['_tak_ensure_java_major'](17, said.append) is False
    text = ' '.join(said)
    assert 'unknown op' in text and 'looks older than this console' in text
    assert 'systemctl restart takwerx-broker' in text and 'Roll back again' in text
