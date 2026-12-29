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
"""10.5.0 T1 + T2: Java 25 before a TAK Server 5.9 package, and a schema step that tells the truth.

Field (ops #1816, Rocky 9): the 5.9 rpm installed on a box whose default java was 17. SchemaManager.jar
(class file version 69) died with UnsupportedClassVersionError and the installer still printed
"Database updated". T1: every install path makes the Java the package needs the box-wide default
BEFORE the package installs (5.8 and older: unchanged). T2: the schema step's output and the
database's schema_version decide, never the installer's message.
"""

import ast
import importlib.util
import os
import pathlib
import re
import stat
import types

import pytest

from tak59_stubs import tak59_ns

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
TREE = ast.parse(APP)
FIELD_OUTPUT = (
    'Error: LinkageError occurred while loading main class com.bbn.marti.db.SchemaManager\n'
    '\tjava.lang.UnsupportedClassVersionError: com/bbn/marti/db/SchemaManager has been compiled by a '
    'more recent version of the Java Runtime (class file version 69.0), this version of the Java '
    'Runtime only recognizes class file versions up to 61.0\n'
    'Database updated with SchemaManager.jar\n')


def _func(name):
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(APP, n)
    raise AssertionError(f'{name} was renamed or removed')


def _broker():
    spec = importlib.util.spec_from_file_location('takwerx_broker_t1', REPO / 'broker' / 'takwerx_broker.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


H = tak59_ns()


# ── which Java a release needs ──────────────────────────────────────────────

@pytest.mark.parametrize('v,want', [
    ('takserver_5.9-RELEASE24_all.deb', 25),
    ('takserver-5.9-RELEASE24.noarch.rpm', 25),
    ('takserver-core_5.9-RELEASE24_all.deb', 25),
    ('takserver-database-5.9-RELEASE24.noarch.rpm', 25),
    ('takserver-fed-hub_5.9-RELEASE24_all.deb', 25),
    ('takserver-docker-hardened-5.9-RELEASE24.zip', 25),
    ('takserver_5.8-RELEASE105_all.deb', 17),
    ('takserver_5.7-RELEASE43_all.deb', 17),
    ('5.9-RELEASE24', 25),
    ((5, 9), 25),
    ((5, 8), 17),
    ('mystery.deb', 17),          # unreadable: what every box ran before 5.9
    (None, 17),
])
def test_required_java(v, want):
    assert H['_tak_required_java'](v) == want


@pytest.mark.parametrize('v,want', [
    ('takserver_5.9-RELEASE24_all.deb', 109),
    ('takserver_5.8-RELEASE105_all.deb', 100),
    ('takserver_5.7-RELEASE43_all.deb', 1),
    (None, 1),
])
def test_schema_floor_follows_the_package(v, want):
    assert H['_tak_min_schema_version'](v) == want


# ── T2: the schema step's own output ────────────────────────────────────────

def test_the_field_output_is_a_failure_whatever_it_says_after():
    why = H['_tak_schema_output_failure'](FIELD_OUTPUT)
    assert why and 'NOT updated' in why and 'Java 25' in why


@pytest.mark.parametrize('ok', ['', None, 'Successfully applied 3 update(s)\nDatabase updated with SchemaManager.jar\n',
                                'Schema is up to date'])
def test_a_clean_schema_run_is_not_a_failure(ok):
    assert H['_tak_schema_output_failure'](ok) is None


def _setup_db_ns(resp=None, local=None):
    ns = dict(H)
    ns.update({'os': types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True)),
               '_broker_should_route': lambda: resp is not None, '_broker_available': lambda: True,
               '_broker_request': lambda req, timeout=None: resp,
               '_sudo_wrap': lambda a: a,
               '_tak_checked_run_argv': lambda job, timeout: ['tak_checked_run.py', job],   # ops #2612
               '_tak_checked_run_refusal': lambda out, rc: '',                             # ops #2776
               'subprocess': types.SimpleNamespace(run=lambda *a, **k: local)})
    exec(compile(_func('_tak58_run_setup_db'), 'app.py', 'exec'), ns)
    return ns['_tak58_run_setup_db']


def test_setup_db_exit_0_with_the_java_error_is_a_failure_through_the_broker():
    said = []
    run = _setup_db_ns(resp={'ok': True, 'returncode': 0, 'output': FIELD_OUTPUT})
    assert run(say=said.append) == 1
    assert said and 'NOT updated' in said[0]


def test_setup_db_exit_0_with_the_java_error_is_a_failure_on_a_root_console():
    run = _setup_db_ns(local=types.SimpleNamespace(returncode=0, stdout=FIELD_OUTPUT, stderr=''))
    assert run() == 1


def test_setup_db_clean_run_keeps_its_exit_code():
    run = _setup_db_ns(resp={'ok': True, 'returncode': 0, 'output': 'Database updated with SchemaManager.jar'})
    assert run() == 0


# ── T1: the local Java step ─────────────────────────────────────────────────

class _Box:
    def __init__(self, fam='rhel', default=17, has25=False, set_ok=True):
        self.fam, self.default, self.has25, self.set_ok = fam, default, has25, set_ok
        self.installed, self.sets, self.said = [], [], []

    def ns(self):
        ns = dict(H)
        ns.update({
            'subprocess': types.SimpleNamespace(run=lambda *a, **k: None),
            '_sudo_wrap': lambda a: a,
            '_distro_family': lambda: self.fam,
            '_java_default_major': lambda: self.default,
            '_resolve_java_home': lambda m: '/usr/lib/jvm/java-25-openjdk' if self.has25 else None,
            '_pkg_install': self._install,
            '_tak_set_java_default': self._set,
        })
        for c in ('_TAK_JAVA_PKG',):
            for n in TREE.body:
                if isinstance(n, ast.Assign) and any(getattr(t, 'id', '') == c for t in n.targets):
                    exec(ast.get_source_segment(APP, n), ns)
        exec(compile(_func('_tak_ensure_java'), 'app.py', 'exec'), ns)
        return ns['_tak_ensure_java']

    def _install(self, pkg, log_fn=None):
        self.installed.append(pkg)
        self.has25 = True
        return True, ''

    def _set(self, major):
        self.sets.append(major)
        if self.set_ok:
            self.default = major
            return True, f'/usr/lib/jvm/java-{major}-openjdk/bin/java'
        return False, 'tak_java_default: no Java 25 is registered'


def test_a_58_package_changes_nothing():
    b = _Box()
    assert b.ns()('takserver-5.8-RELEASE105.noarch.rpm', b.said.append) is True
    assert b.installed == [] and b.sets == [] and b.said == []


@pytest.mark.parametrize('fam,pkg', [('rhel', 'java-25-openjdk-headless'),
                                     ('debian', 'openjdk-25-jdk-headless')])
def test_a_59_package_installs_java_25_and_makes_it_the_default(fam, pkg):
    b = _Box(fam=fam)
    assert b.ns()('takserver_5.9-RELEASE24_all.deb', b.said.append) is True
    assert b.installed == [pkg]
    assert b.sets == [25] and b.default == 25
    assert any('Java 17 stays installed' in s for s in b.said)


def test_java_25_already_the_default_is_left_alone():
    b = _Box(default=25, has25=True)
    assert b.ns()('takserver_5.9-RELEASE24_all.deb', b.said.append) is True
    assert b.installed == [] and b.sets == []


def test_a_default_that_will_not_move_stops_before_the_package():
    b = _Box(has25=True, set_ok=False)
    assert b.ns()('takserver_5.9-RELEASE24_all.deb', b.said.append) is False
    assert any('Nothing of TAK Server was installed' in s for s in b.said)


def test_a_refused_step_with_java_25_already_the_default_goes_on_and_hides_the_refusal():
    """Seen on a box (ops #1924): an old broker answered 'unknown op' for the Java step, but the apt
    install had already made Java 25 the default (automatic alternative). The update is right to
    go on; the success line must not carry the refusal text."""
    b = _Box(fam='debian', has25=True, set_ok=False)

    def _set(major):
        b.sets.append(major)
        b.default = 25          # the install already moved the default
        return False, 'unknown op'
    b._set = _set
    assert b.ns()('takserver_5.9-RELEASE24_all.deb', b.said.append) is True
    ok_lines = [s for s in b.said if s.startswith('✓ Java 25')]
    assert ok_lines and not any('unknown op' in s for s in b.said)
    assert 'already the default' in ok_lines[-1]


def test_java_25_that_will_not_install_stops_before_the_package():
    b = _Box()
    b._install = lambda pkg, log_fn=None: (False, 'No match for argument')
    assert b.ns()('takserver-5.9-RELEASE24.noarch.rpm', b.said.append) is False
    assert b.sets == []


# ── T1: the remote Java step (Server One, a remote Federation Hub) ──────────

def test_remote_command_is_fixed_shell_for_17_or_25_only():
    ns = {}
    exec(compile(_func('_tak_java_remote_cmd'), 'app.py', 'exec'), ns)
    cmd = ns['_tak_java_remote_cmd'](25)
    assert 'java-$J-openjdk-headless' in cmd and 'openjdk-$J-jdk-headless' in cmd
    assert cmd.startswith('J=25;') and '--set java "$X"' in cmd
    for bad in (21, '25; rm -rf /', None):
        with pytest.raises((ValueError, TypeError)):
            ns['_tak_java_remote_cmd'](bad)


@pytest.mark.parametrize('out,want', [
    ('JAVA_PATH=/usr/lib/jvm/java-25-openjdk-amd64/bin/java\nJAVA_DEFAULT=openjdk version "25.0.5" 2025-10-21', True),
    ('JAVA_PATH=\nJAVA_DEFAULT=openjdk version "17.0.17" 2025-10-21', False),
    ('ssh: connect to host 10.0.0.2 port 22: Connection refused', False),
])
def test_remote_step_reads_what_java_the_host_really_runs(out, want):
    ns = dict(H)
    ns['_ssh_probe'] = lambda host, cmd, timeout=None: (True, out)
    ns['_tak_java_remote_cmd'] = lambda m: 'x'
    ns['re'] = re
    exec(compile(_func('_tak_ensure_java_remote'), 'app.py', 'exec'), ns)
    said = []
    assert ns['_tak_ensure_java_remote']({'host': 'h'}, 'takserver-database_5.9-RELEASE24_all.deb', said.append) is want


def test_remote_java_reading_is_linear_on_a_hostile_answer_and_the_source_has_no_lazy_gap():
    """CodeQL (PR 994, high): `JAVA_DEFAULT=.*?version "(\\d+)` on text from a remote host is a polynomial
    regex. The answer is the same, read in two plain searches; a 1 MB run of repeats comes back at once."""
    import time
    assert 'JAVA_DEFAULT=.*?' not in _func('_tak_ensure_java_remote')
    ns = dict(H)
    ns['_tak_java_remote_cmd'] = lambda m: 'x'
    ns['re'] = re
    exec(compile(_func('_tak_ensure_java_remote'), 'app.py', 'exec'), ns)
    for out in ('JAVA_DEFAULT=' * 80000, 'JAVA_DEFAULT=' * 80000 + ' version "', 'JAVA_DEFAULT=x\n' * 80000):
        ns['_ssh_probe'] = lambda host, cmd, timeout=None, _o=out: (True, _o)
        t0 = time.time()
        assert ns['_tak_ensure_java_remote']({'host': 'h'}, 'takserver-database_5.9-RELEASE24_all.deb', lambda m: None) is False
        assert time.time() - t0 < 2.0


# ── every install path takes the Java step BEFORE its package install ───────

@pytest.mark.parametrize('fn,java,install', [
    ('run_takserver_deploy', '_tak_ensure_java(pkg, log_step)', "dnf install -y {_epel_flag()}{pkg}"),
    ('run_takserver_deploy', '_tak_ensure_java(pkg, log_step)', 'apt-get install -y --allow-downgrades {pkg}'),
    ('takserver_two_server_deploy_server_two', '_tak_ensure_java(core_pkg, log.append)', 'dnf install -y {_epel_flag()}./{core_pkg}'),
    ('takserver_two_server_deploy_server_one', '_tak_ensure_java_remote(s1, db_pkg', '_setup_server_one(s1,'),
    ('run_takserver_upgrade', '_tak_ensure_java(pkg_name, ulog)', '_tak_upgrade_apt_install('),
    ('run_takserver_upgrade_rhel', '_tak_ensure_java(pkg_name, ulog)', 'dnf install -y {_epel_flag()}{shlex.quote(rpm_path)}'),
    ('run_takserver_58_migration', '_tak_ensure_java(pkg_path, _say)', "'Stopping TAK Server…'"),
    ('run_takserver_58_two_server_migration', '_tak_ensure_java_remote(s1_cfg, db_pkg_path, say)', "'Stopping TAK Server on the core…'"),
    ('run_takserver_upgrade_two_server', '_tak_ensure_java_remote(s1_cfg, db_pkg_path, ulog)', 'Step 1/4: Stopping TAK Server'),
    ('run_takserver_upgrade_two_server_rhel', '_tak_ensure_java_remote(s1_cfg, db_rpm_path, ulog)', 'Step 1/5: Stopping TAK Server'),
    ('_fedhub_run_remote_package_install', '_tak_ensure_java(deb_fn, plog', 'Running apt-get now'),
])
def test_the_java_step_comes_before_the_package(fn, java, install):
    src = _func(fn)
    assert java in src, f'{fn}: no Java step'
    assert install in src, f'{fn}: install anchor moved'
    assert src.index(java) < src.index(install), f'{fn}: the Java step runs after the package'


@pytest.mark.parametrize('fn', ['run_takserver_deploy', 'takserver_two_server_deploy_server_two'])
def test_rhel_java_17_default_is_not_forced_onto_a_59_box(fn):
    src = _func(fn)
    for m in re.finditer(r"alternatives --set java java-17-openjdk", src):
        before = src[max(0, m.start() - 300):m.start()]
        assert re.search(r'(_tak_java_need|_tak_required_java\(core_pkg\)) < 25', before), \
            f'{fn}: Java 17 is set as the default without asking which Java the package needs'


def test_no_schema_check_is_left_on_the_fixed_58_floor_alone():
    """T2: every check of a just-installed package compares with that package's floor (109 on
    5.9), not 5.8's 100. `_TAK58_MIN_SCHEMA_VERSION` may still appear inside max(...) or in
    comments and messages."""
    bad = []
    for i, line in enumerate(APP.splitlines(), 1):
        s = line.split('#', 1)[0]
        if re.search(r'<\s*_TAK58_MIN_SCHEMA_VERSION\b', s):
            bad.append(i)
    assert bad == [], f'schema floor fixed at 5.8 on lines {bad}'


# ── the broker op ───────────────────────────────────────────────────────────

@pytest.fixture(scope='module')
def B():
    return _broker()


@pytest.mark.parametrize('req', [
    {'op': 'tak_java_default', 'major': 21},
    {'op': 'tak_java_default', 'major': '25'},
    {'op': 'tak_java_default', 'major': True},
    {'op': 'tak_java_default'},
    {'op': 'tak_java_default', 'major': 25, 'path': '/tmp/evil'},
    {'op': 'tak_java_default', 'major': 25, 'argv': ['x']},
])
def test_broker_refuses_anything_but_a_bare_major(B, req):
    verdict, _why = B._evaluate(req)
    assert verdict == 'DENY'


@pytest.mark.parametrize('major', [17, 25])
def test_broker_allows_17_and_25(B, major):
    assert B._evaluate({'op': 'tak_java_default', 'major': major}) == ('ALLOW', '')


def _pick(B, monkeypatch, registered, real=None, uid=0, mode=0o755, reports=25):
    monkeypatch.setattr(B, '_tak_java_registered', lambda: registered)
    monkeypatch.setattr(B.os.path, 'realpath', lambda p: real or p)
    monkeypatch.setattr(B.os, 'lstat', lambda p: types.SimpleNamespace(
        st_mode=stat.S_IFREG | mode, st_uid=uid))
    monkeypatch.setattr(B, '_tak_java_major_of', lambda p: reports)
    return B._tak_java_pick(25)


def test_broker_picks_the_registered_distro_java_25(B, monkeypatch):
    path, why = _pick(B, monkeypatch, ['/usr/lib/jvm/java-17-openjdk-amd64/bin/java',
                                       '/usr/lib/jvm/java-25-openjdk-amd64/bin/java'])
    assert path == '/usr/lib/jvm/java-25-openjdk-amd64/bin/java' and why == ''


def test_broker_picks_the_rhel_layout(B, monkeypatch):
    p = '/usr/lib/jvm/java-25-openjdk-25.0.5.1.2-1.el9.x86_64/bin/java'
    assert _pick(B, monkeypatch, [p])[0] == p


@pytest.mark.parametrize('kw', [
    {'registered': ['/opt/evil/java-25-openjdk/bin/java']},                          # not the distro layout
    {'registered': ['/usr/lib/jvm/java-25-openjdk-amd64/bin/java'], 'real': '/tmp/java'},  # link out
    {'registered': ['/usr/lib/jvm/java-25-openjdk-amd64/bin/java'], 'uid': 1000},
    {'registered': ['/usr/lib/jvm/java-25-openjdk-amd64/bin/java'], 'mode': 0o777},
    {'registered': ['/usr/lib/jvm/java-25-openjdk-amd64/bin/java'], 'reports': 17},
    {'registered': []},
])
def test_broker_refuses_a_java_it_cannot_trust(B, monkeypatch, kw):
    path, why = _pick(B, monkeypatch, **kw)
    assert path is None and why
