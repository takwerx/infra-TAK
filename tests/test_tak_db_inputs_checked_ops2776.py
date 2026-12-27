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
"""ops #2776: the database scripts read a file that `tak` can write.

takserver-setup-db.sh (and upgrade-db.sh, which ends in it) takes the database password from
/opt/tak/CoreConfig.xml with `grep | sed` and puts it, unquoted, into a command that runs as the
postgres account. SchemaManager.jar, which runs as root, parses the same file as XML. The
Federation Hub's setup-db.sh does the same with dbUsername and dbPassword from
federation-hub-broker.yml and writes them into a mongosh script. CoreConfig.xml is `tak`'s file
and the yml is in a folder `tak` owns, so `tak` could turn a database step into root.

broker/tak_checked_run.py now reads each such file once (no link followed), checks it, writes the
exact bytes it checked to a root-only stage file and mounts that file over the real path in the
private view. The mounts need Linux and root, so here they are stand-ins; the rest is real.
"""

import importlib.util
import os
import pathlib
import shutil
import subprocess
import tempfile

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
RUNNER = REPO / 'broker' / 'tak_checked_run.py'

pytestmark = pytest.mark.skipif(os.name != 'posix', reason='POSIX file calls and shell')


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


R = _load(RUNNER, 'tak_checked_run_ops2776')

PW = 'Ab1!@#%^*xyz.~+=,:/-'        # every kind of character the console's own passwords can have
URL = 'jdbc:postgresql://127.0.0.1:5432/cot'


def core(pw=PW, url=URL, user='martiuser', before=b'', extra=b''):
    return (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            + before +
            b'<Configuration xmlns="http://bbn.com/marti/xml/config">\n'
            b'    <repository enable="true">\n'
            b'        <connection url="' + url.replace('&', '&amp;').encode() + b'" username="' + user.encode()
            + b'" password="' + pw.encode() + b'" />\n'
            b'    </repository>\n' + extra + b'</Configuration>\n')


# the line takserver-setup-db.sh (TAK 5.8) uses to read the password
VENDOR_LINE = ('password=$(echo $(grep -m 1 "<connection" "$1") | '
               "sed 's/.*password=\"//; s/\".*//'); printf '%s' \"$password\"")


def vendor_reads(path):
    return subprocess.run(['bash', '-c', VENDOR_LINE, 'x', str(path)], capture_output=True,
                          text=True, cwd='/').stdout


# --- the hole: what the vendor script does with the file --------------------------------------

def test_the_vendor_line_hands_an_injection_password_to_the_sql_command(tmp_path):
    """Why the file must be checked: the script's own read gives back the quote and the shell
    text, and the script then puts that text inside `su - postgres -c "... PASSWORD '$password'"`."""
    evil = "x'; touch /tmp/pwned; echo '"
    f = tmp_path / 'CoreConfig.xml'
    f.write_bytes(core(pw=evil))
    assert vendor_reads(f) == evil


# --- the check ---------------------------------------------------------------------------------

def test_a_good_file_passes_and_the_script_reads_the_xml_password(tmp_path):
    f = tmp_path / 'CoreConfig.xml'
    f.write_bytes(core())
    R.check_coreconfig(f.read_bytes())
    assert vendor_reads(f) == PW            # the shell read and the XML read agree


def test_an_empty_password_and_an_ssl_url_pass():
    R.check_coreconfig(core(pw=''))
    R.check_coreconfig(core(url=URL + '?sslmode=verify-full&sslrootcert=/opt/tak/certs/files/root.pem'))


@pytest.mark.parametrize('pw', [
    "x'; touch /tmp/pwned; echo '",
    'a$(id)b', 'a`id`b', 'a b', 'a\\b', 'a;b', 'a|b', 'a<b', 'a>b', 'a(b', 'a{b', 'a?b', 'a[b',
    'a&amp;b', 'a&quot;b', 'a&#39;b', 'a\tb', 'a' * 129,
])
def test_a_password_that_the_script_cannot_take_safely_is_refused(pw):
    data = core(pw=pw.replace('<', '&lt;').replace('>', '&gt;'))
    with pytest.raises(R.Refused, match='database password') as e:
        R.check_coreconfig(data)
    assert 'not run' in str(e.value) and 'letters and digits' in str(e.value)
    assert pw[:6] not in str(e.value) or pw.startswith('a')         # the password is not printed
    assert 'touch' not in str(e.value)


@pytest.mark.parametrize('before, what', [
    (b'<!DOCTYPE Configuration [<!ENTITY x SYSTEM "file:///etc/shadow">]>\n', 'DOCTYPE'),
    (b'<!doctype a>\n', 'DOCTYPE'),
    (b'<!ENTITY x "y">\n', 'ENTITY'),
])
def test_a_doctype_or_entity_is_refused(before, what):
    with pytest.raises(R.Refused, match=what):
        R.check_coreconfig(core(before=before))


def test_xinclude_is_refused():
    inc = b'<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" href="file:///etc/shadow"/>\n'
    with pytest.raises(R.Refused, match='XInclude'):
        R.check_coreconfig(core(extra=inc))


@pytest.mark.parametrize('opt', ['socketFactory=org.springframework.context.support.ClassPathXmlApplicationContext'
                                 '&socketFactoryArg=http://evil/x.xml',
                                 'sslfactory=a.B', 'loggerFile=/etc/cron.d/x', 'sslmode=require&sslpasswordcallback=a.B'])
def test_a_jdbc_option_that_loads_a_class_is_refused(opt):
    with pytest.raises(R.Refused, match='url'):
        R.check_coreconfig(core(url=URL + '?' + opt))


@pytest.mark.parametrize('url', ['http://x/cot', 'jdbc:postgresql://h:5432/cot;DROP', "jdbc:postgresql://h/c'o",
                                 'jdbc:postgresql://h:5432/cot?', 'jdbc:mysql://h/cot', ''])
def test_a_url_that_is_not_a_plain_postgres_url_is_refused(url):
    with pytest.raises(R.Refused, match='url'):
        R.check_coreconfig(core(url=url))


def test_a_username_with_a_quote_is_refused():
    with pytest.raises(R.Refused, match='username'):
        R.check_coreconfig(core(user="a'b"))


@pytest.mark.parametrize('data, match', [
    (b'<Configuration><connection url="', 'not well-formed'),
    (b'\xff\xfe<\x00a\x00/\x00>\x00', 'not UTF-8'),
    (b'<a>\x00</a>', 'NUL'),
    (b'<Configuration xmlns="http://bbn.com/marti/xml/config"></Configuration>', 'no <connection>'),
])
def test_a_file_that_is_not_a_plain_xml_config_is_refused(data, match):
    with pytest.raises(R.Refused, match=match):
        R.check_coreconfig(data)


def test_a_commented_connection_line_before_the_real_one_is_refused():
    """grep -m 1 would take the password from the comment; the XML parser from the real element."""
    c = core(before=b'<!-- <connection url="' + URL.encode() + b'" username="martiuser" password="old" /> -->\n')
    with pytest.raises(R.Refused, match='differs'):
        R.check_coreconfig(c)


def test_a_connection_split_over_lines_is_refused():
    data = (b'<Configuration xmlns="http://bbn.com/marti/xml/config"><repository>\n<connection url="' + URL.encode()
            + b'"\n username="martiuser"\n password="abc"/></repository></Configuration>\n')
    with pytest.raises(R.Refused, match='same line'):
        R.check_coreconfig(data)


# --- reading the file --------------------------------------------------------------------------

@pytest.fixture
def base(tmp_path):
    """A folder with no group- or other-writable folder on the way (see the 2612 tests)."""
    def shared(path):
        p = pathlib.Path(path).resolve()
        return any(os.stat(d).st_mode & 0o022 for d in [p, *p.parents])
    if not shared(tmp_path):
        yield tmp_path
        return
    try:
        d = tempfile.mkdtemp(prefix='.ops2776-test-', dir=str(pathlib.Path.home()))
    except OSError:
        yield tmp_path
        return
    try:
        yield pathlib.Path(d).resolve()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_read_input_reads_once_and_reports_a_missing_file(base):
    f = base / 'CoreConfig.xml'
    assert R.read_input(str(f)) is None
    f.write_bytes(b'abc')
    assert R.read_input(str(f)) == b'abc'


def test_a_link_in_place_of_the_file_is_refused(base):
    secret = base / 'secret'
    secret.write_bytes(core())
    link = base / 'CoreConfig.xml'
    link.symlink_to(secret)
    with pytest.raises(R.Refused, match='is a link'):
        R.read_input(str(link))


def test_a_file_that_is_not_regular_or_too_big_is_refused(base):
    d = base / 'CoreConfig.xml'
    d.mkdir()
    with pytest.raises(R.Refused):
        R.read_input(str(d))
    d.rmdir()
    d.write_bytes(b'x' * (R.INPUT_MAX_BYTES + 1))
    with pytest.raises(R.Refused, match='larger'):
        R.read_input(str(d))


# --- the job -----------------------------------------------------------------------------------

SCRIPT = b'#!/bin/sh\necho run\n'


@pytest.fixture
def box(base, monkeypatch):
    """A stand-in db-utils folder, the CoreConfig.xml next to it and a stage root."""
    tak = base / 'opt' / 'tak'
    folder = tak / 'db-utils'
    folder.mkdir(parents=True)
    (folder / 'run.sh').write_bytes(SCRIPT)
    digests = {'run.sh': ('md5', __import__('hashlib').md5(SCRIPT).hexdigest())}
    cc = tak / 'CoreConfig.xml'
    monkeypatch.setattr(R, 'STAGE_ROOT', str(base / 'stage'))
    monkeypatch.setattr(R, 'JOBS', {'job': (str(folder), 'run.sh', 'sh', ('takserver',))})
    monkeypatch.setattr(R, 'INPUTS', {'job': ((str(cc), 'coreconfig'),)})
    monkeypatch.setattr(R, 'package_digests', lambda f, s: dict(digests))
    return tak, cc


def test_every_job_names_the_files_its_scripts_read():
    assert set(R.INPUTS) == set(R.JOBS)
    assert R.INPUTS['tak-setup-db'] == R.INPUTS['tak-upgrade-db'] == ((R.CORECONFIG, 'coreconfig'),)
    assert R.INPUTS['fedhub-configure-db'] == ((R.HUB_YML, 'hub-yml'),)


def test_the_script_reads_the_checked_bytes_not_the_file_after_the_check(box, monkeypatch):
    _, cc = box
    good = core()
    cc.write_bytes(good)
    seen = {}

    def fake_spawn(argv, cwd, timeout, names=None, top=None, stage=None, inputs=None):
        # `tak` rewrites its file right after the check ...
        cc.write_bytes(core(pw="x'; touch /tmp/pwned; echo '"))
        (path, staged, data), = inputs
        seen.update(path=path, staged=staged, data=data, bytes=pathlib.Path(staged).read_bytes(),
                    mode=os.stat(staged).st_mode & 0o777,
                    dir_mode=os.stat(os.path.dirname(staged)).st_mode & 0o777)
        return 0

    monkeypatch.setattr(R, 'spawn', fake_spawn)
    assert R.run_job('job', 30) == 0
    # ... and the script still gets the bytes that were checked
    assert seen['path'] == str(cc) and seen['bytes'] == good == seen['data']
    assert seen['staged'].startswith(R.STAGE_ROOT + '/') and seen['mode'] == 0o600 and seen['dir_mode'] == 0o700
    assert os.listdir(R.STAGE_ROOT) == []              # both stage folders are removed after the run


def test_a_bad_password_stops_the_job_before_anything_runs(box, monkeypatch):
    _, cc = box
    cc.write_bytes(core(pw="x'; touch /tmp/pwned; echo '"))
    called = []
    monkeypatch.setattr(R, 'spawn', lambda *a, **k: called.append(a) or 0)
    with pytest.raises(R.Refused, match='CoreConfig.xml has a database password'):
        R.run_job('job', 30)
    assert called == [] and os.listdir(R.STAGE_ROOT) == []


def test_a_doctype_in_the_file_stops_the_job_with_a_plain_message(box, monkeypatch):
    _, cc = box
    cc.write_bytes(core(before=b'<!DOCTYPE a>\n'))
    monkeypatch.setattr(R, 'spawn', lambda *a, **k: pytest.fail('the script must not run'))
    with pytest.raises(R.Refused, match='CoreConfig.xml has a DOCTYPE.*not run'):
        R.run_job('job', 30)


def test_a_missing_core_config_still_runs_with_the_example_file(box, monkeypatch):
    _, cc = box
    seen = {}
    monkeypatch.setattr(R, 'spawn', lambda *a, **k: seen.update(inputs=k.get('inputs')) or 0)
    assert R.run_job('job', 30) == 0
    assert seen['inputs'] == [(str(cc), None, None)]


def test_a_link_in_place_of_core_config_stops_the_job(box, monkeypatch, base):
    _, cc = box
    (base / 'elsewhere').write_bytes(core())
    cc.symlink_to(base / 'elsewhere')
    monkeypatch.setattr(R, 'spawn', lambda *a, **k: 0)
    with pytest.raises(R.Refused, match='is a link'):
        R.run_job('job', 30)


def test_a_job_without_inputs_runs_as_before(box, monkeypatch):
    monkeypatch.setattr(R, 'INPUTS', {})
    seen = {}
    monkeypatch.setattr(R, 'spawn', lambda *a, **k: seen.update(kw=k) or 0)
    assert R.run_job('job', 30) == 0
    assert 'inputs' not in seen['kw']


def test_the_fallback_reads_the_file_again_and_refuses_a_change(box, monkeypatch):
    _, cc = box
    cc.write_bytes(core())

    def fake_spawn(argv, cwd, timeout, names=None, top=None, stage=None, inputs=None):
        if stage is not None:
            cc.write_bytes(core(pw="x'; touch /tmp/pwned; echo '"))      # changed before the fallback
            raise R.NamespaceError('unshare: Operation not permitted')
        raise AssertionError('the script must not run')

    monkeypatch.setattr(R, 'spawn', fake_spawn)
    monkeypatch.setattr(R, 'writer_uids', lambda *a: [])
    monkeypatch.setattr(R, 'active_units', lambda u: [])
    with pytest.raises(R.Refused, match='changed after it was checked'):
        R.run_job('job', 30)


def test_the_fallback_runs_in_place_when_the_file_is_unchanged(box, monkeypatch):
    _, cc = box
    cc.write_bytes(core())
    calls = []

    def fake_spawn(argv, cwd, timeout, names=None, top=None, stage=None, inputs=None):
        calls.append(stage)
        if stage is not None:
            raise R.NamespaceError('unshare: Operation not permitted')
        return 0

    monkeypatch.setattr(R, 'spawn', fake_spawn)
    monkeypatch.setattr(R, 'writer_uids', lambda *a: [])
    monkeypatch.setattr(R, 'active_units', lambda u: [])
    assert R.run_job('job', 30) == 0 and calls[-1] is None


# --- the mount step ----------------------------------------------------------------------------

def test_the_view_mounts_the_staged_file_over_the_real_path_and_checks_it(base, monkeypatch):
    real = base / 'CoreConfig.xml'
    real.write_bytes(b'tak wrote this')
    staged = base / 'staged'
    staged.write_bytes(b'checked')
    mounts = []

    def mount(src, dst, fstype, flags, data=None):
        mounts.append((src, dst, flags))
        pathlib.Path(dst).write_bytes(pathlib.Path(src).read_bytes())       # stand-in for the bind

    monkeypatch.setattr(R, 'sys_mount', mount)
    R.mount_inputs([(str(real), str(staged), b'checked')])
    assert mounts == [(str(staged), str(real), R.MS_BIND)]


def test_the_view_refuses_a_mount_that_does_not_show_the_checked_bytes(base, monkeypatch):
    real = base / 'CoreConfig.xml'
    real.write_bytes(b'tak wrote this')
    staged = base / 'staged'
    staged.write_bytes(b'checked')
    monkeypatch.setattr(R, 'sys_mount', lambda *a, **k: None)             # the mount did nothing
    with pytest.raises(R.NamespaceError, match='not the checked file'):
        R.mount_inputs([(str(real), str(staged), b'checked')])


def test_the_view_refuses_a_file_that_appeared_after_it_was_missing(base):
    (base / 'CoreConfig.xml').write_bytes(b'new')
    with pytest.raises(R.NamespaceError, match='appeared after the check'):
        R.mount_inputs([(str(base / 'CoreConfig.xml'), None, None)])
    R.mount_inputs([(str(base / 'nothing'), None, None)])


def test_the_view_is_built_in_this_order(monkeypatch):
    order = []
    monkeypatch.setattr(R, 'sys_unshare', lambda f: order.append('unshare'))
    monkeypatch.setattr(R, 'sys_mount', lambda *a, **k: order.append(('mount', a[1])))
    monkeypatch.setattr(R, 'mount_inputs', lambda i: order.append(('inputs', len(i))))
    R.build_view(['opt', 'tak', 'db-utils'], None, '/stage', [('/opt/tak/CoreConfig.xml', '/s/i0', b'x')])
    assert order == ['unshare', ('mount', '/'), ('mount', '/opt/tak/db-utils'), ('inputs', 1)]


# --- Federation Hub ----------------------------------------------------------------------------

HUB = '/opt/tak/federation-hub/configs/federation-hub-broker.yml'


@pytest.fixture
def hub(base, monkeypatch):
    configs = base / 'opt' / 'tak' / 'federation-hub' / 'configs'
    configs.mkdir(parents=True)
    scripts = base / 'opt' / 'tak' / 'federation-hub' / 'scripts' / 'db'
    scripts.mkdir(parents=True)
    (scripts / 'configure.sh').write_bytes(SCRIPT)
    yml = configs / 'federation-hub-broker.yml'
    monkeypatch.setattr(R, 'STAGE_ROOT', str(base / 'stage'))
    monkeypatch.setattr(R, 'JOBS', {'job': (str(scripts), 'configure.sh', None, ('federation-hub',))})
    monkeypatch.setattr(R, 'INPUTS', {'job': ((str(yml), 'hub-yml'),)})
    monkeypatch.setattr(R, 'package_digests',
                        lambda f, s: {'configure.sh': ('md5', __import__('hashlib').md5(SCRIPT).hexdigest())})
    return yml


def test_a_missing_hub_user_and_password_are_written_before_the_script_runs(hub, monkeypatch):
    hub.write_bytes(b'keystore: x\n')
    os.chmod(hub, 0o640)
    seen = {}

    def fake_spawn(argv, cwd, timeout, names=None, top=None, stage=None, inputs=None):
        (path, staged, data), = inputs
        seen.update(staged=pathlib.Path(staged).read_bytes())
        return 0

    monkeypatch.setattr(R, 'spawn', fake_spawn)
    assert R.run_job('job', 30) == 0
    text = hub.read_text()
    assert text.startswith('keystore: x\n') and 'dbUsername: martiuser\n' in text
    pw = [ln.split(': ', 1)[1] for ln in text.splitlines() if ln.startswith('dbPassword: ')]
    assert len(pw) == 1 and R.HUB_PASSWORD_OK.fullmatch(pw[0]) and pw[0].isalnum() and len(pw[0]) == 16
    assert seen['staged'] == hub.read_bytes()            # the script reads what was written
    assert os.stat(hub).st_mode & 0o777 == 0o640
    assert [p for p in os.listdir(hub.parent)] == [hub.name]         # no temp file is left


def test_a_hub_yml_that_has_a_good_user_and_password_is_not_changed(hub, monkeypatch):
    body = b'x: 1\ndbUsername: "martiuser"\ndbPassword: Abc123def456\n'  # gitleaks:allow (made-up test value)
    hub.write_bytes(body)
    before = os.stat(hub)
    monkeypatch.setattr(R, 'spawn', lambda *a, **k: 0)
    assert R.run_job('job', 30) == 0
    assert hub.read_bytes() == body and os.stat(hub).st_ino == before.st_ino


@pytest.mark.parametrize('body', [
    b"dbUsername: martiuser\ndbPassword: a'; touch /tmp/pwned; '\n",
    b'dbUsername: martiuser\ndbPassword: a$(id)\n',
    b'dbUsername: martiuser\ndbPassword: "a b"\n',
    b'dbUsername: mar\'tiuser\ndbPassword: abc\n',
    b'dbUsername: martiuser\ndbPassword: abc # note\n',
    b'dbUsername: martiuser\r\ndbPassword: abc\r\n',
    b'dbUsername: martiuser\ndbPassword: abc`id`\n',
])
def test_a_hub_value_that_goes_into_the_mongosh_script_unsafely_is_refused(hub, monkeypatch, body):
    hub.write_bytes(body)
    monkeypatch.setattr(R, 'spawn', lambda *a, **k: pytest.fail('the script must not run'))
    with pytest.raises(R.Refused, match='federation-hub-broker.yml has a db') as e:
        R.run_job('job', 30)
    assert 'touch' not in str(e.value)
    assert hub.read_bytes() == body                       # a refused file is not changed


def test_a_link_in_place_of_the_hub_yml_is_refused(hub, base, monkeypatch):
    (base / 'target').write_bytes(b'dbUsername: martiuser\ndbPassword: abc\n')
    hub.symlink_to(base / 'target')
    monkeypatch.setattr(R, 'spawn', lambda *a, **k: pytest.fail('the script must not run'))
    with pytest.raises(R.Refused, match='is a link'):
        R.run_job('job', 30)


def test_a_hub_yml_that_is_not_there_is_made_with_the_new_values(hub, monkeypatch):
    monkeypatch.setattr(R, 'spawn', lambda *a, **k: 0)
    assert R.run_job('job', 30) == 0
    assert 'dbUsername: martiuser' in hub.read_text() and 'dbPassword: ' in hub.read_text()
    assert os.stat(hub).st_mode & 0o777 == 0o640


# ── the console says why the script did not run (exit code 2) ────────────────────────────────

import ast
import re
import shlex
import types

_APP = (REPO / 'app.py').read_text(encoding='utf-8')
_TREE = ast.parse(_APP)


def _app_src(name, kind):
    for n in _TREE.body:
        if kind is ast.Assign:
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
                return ast.get_source_segment(_APP, n)
        elif isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(_APP, n)
    raise AssertionError(f'{name} was renamed or removed')


def _app_ns(funcs, assigns=(), **extra):
    ns = {'re': re, 'shlex': shlex}
    ns.update(extra)
    for a in assigns:
        exec(_app_src(a, ast.Assign), ns)
    for f in funcs:
        exec(_app_src(f, ast.FunctionDef), ns)
    return ns


REFUSAL = ('/opt/tak/CoreConfig.xml has a database password that the TAK database script cannot take '
           'as it is; not run. Use only letters, digits and these: ! @ # % ^ * . _ ~ + = , : / -')


def test_the_refusal_line_is_found_only_for_exit_code_2():
    ns = _app_ns(['_tak_checked_run_refusal'], ['_TAK_CHECKED_REFUSAL_RE'])
    f = ns['_tak_checked_run_refusal']
    out = 'noise\ntak-checked-run: ' + REFUSAL + '\n'
    assert f(out, 2) == REFUSAL
    assert f(out, 0) == '' and f(out, 1) == '' and f(out, 124) == ''
    assert f('no such line', 2) == '' and f(None, 2) == ''


def _setup_db(resp):
    ns = _app_ns(['_tak58_run_setup_db', '_tak_checked_run_refusal'], ['_TAK_CHECKED_REFUSAL_RE'],
                 os=types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: True)),
                 _broker_should_route=lambda: True, _broker_available=lambda: True,
                 _broker_request=lambda req, timeout=None: resp,
                 _tak_schema_output_failure=lambda out: None)
    return ns['_tak58_run_setup_db']


def test_setup_db_says_why_when_the_runner_refuses():
    said = []
    run = _setup_db({'ok': False, 'returncode': 2, 'output': 'tak-checked-run: ' + REFUSAL + '\n'})
    assert run(say=said.append) == 2
    assert said == ['✗ ' + REFUSAL]


def test_setup_db_says_nothing_extra_on_a_normal_failure():
    said = []
    run = _setup_db({'ok': False, 'returncode': 1, 'output': 'something broke\n'})
    assert run(say=said.append) == 1
    assert said == []


def _hub_report():
    ns = _app_ns(['_fedhub_sudo_refused', '_fedhub_mask_vendor_lines', '_fedhub_db_configure_report',
                  '_tak_checked_run_refusal'],
                 ['_FEDHUB_SUDO_REFUSED_RE', '_FEDHUB_VENDOR_MASK_RE', '_TAK_CHECKED_REFUSAL_RE'])
    return ns['_fedhub_db_configure_report']


def test_the_hub_report_shows_the_refusal_though_it_says_password():
    hub = ('/opt/tak/federation-hub/configs/federation-hub-broker.yml has a dbPassword that the '
           'Federation Hub database script cannot take as it is; not run.')
    lines = _hub_report()(True, 'tak-checked-run: ' + hub + '\nCFG_RC=2\n',
                          '/opt/tak/federation-hub/scripts/db/configure.sh')
    text = '\n'.join(lines)
    assert hub in text and 'NOT configured' in text
    assert 'line hidden' not in text


def test_the_hub_report_still_hides_a_vendor_line_with_a_password():
    lines = _hub_report()(True, "db.createUser({user: 'x', pwd: 'SECRET1'})\nCFG_RC=1\n",
                          '/opt/tak/federation-hub/scripts/db/configure.sh')
    assert 'SECRET1' not in '\n'.join(lines)


# --- ops #2776 round 3: the check BEFORE the package install ------------------------------------
# The 5.9 package's postinst runs setupDefaultPassword.sh and takserver-setup-db.sh as root, and
# never goes through the runner. So the console runs the runner's check-only job first.

@pytest.fixture
def check_box(box, monkeypatch):
    monkeypatch.setattr(R, 'CHECK_JOBS', {'chk': 'job'})
    monkeypatch.setattr(R, 'spawn', lambda *a, **k: pytest.fail('a check-only job runs nothing'))
    return box


def test_the_check_job_is_listed_and_uses_the_core_config_input():
    assert R.CHECK_JOBS['tak-check-coreconfig'] in R.JOBS
    assert R.INPUTS[R.CHECK_JOBS['tak-check-coreconfig']] == ((R.CORECONFIG, 'coreconfig'),)
    assert 'tak-check-coreconfig' not in R.JOBS          # it has no script folder and runs no script


def test_the_check_job_passes_a_good_file_and_a_missing_file(check_box, capsys):
    _, cc = check_box
    assert R.run_check_job('chk') == 0                    # no file yet (a fresh database host)
    assert 'nothing to check' in capsys.readouterr().out
    cc.write_bytes(core())
    assert R.run_check_job('chk') == 0
    err = capsys.readouterr().out
    assert 'checked before the package install' in err and PW not in err


@pytest.mark.parametrize('pw', ["x'; touch /tmp/pwned; echo '", 'Ab1&amp;Cd2', 'a;b'])
def test_the_check_job_refuses_a_password_the_script_would_misread(check_box, pw):
    _, cc = check_box
    cc.write_bytes(core(pw=pw))
    with pytest.raises(R.Refused, match='CoreConfig.xml has a database password.*Use only letters'):
        R.run_check_job('chk')


def test_the_check_job_refuses_a_doctype_and_a_link(check_box, base):
    _, cc = check_box
    cc.write_bytes(core(before=b'<!DOCTYPE a>\n'))
    with pytest.raises(R.Refused, match='DOCTYPE'):
        R.run_check_job('chk')
    cc.unlink()
    (base / 'elsewhere').write_bytes(core())
    cc.symlink_to(base / 'elsewhere')
    with pytest.raises(R.Refused, match='is a link'):
        R.run_check_job('chk')


def test_main_runs_the_check_job_and_maps_a_refusal_to_exit_2(check_box, monkeypatch, capsys):
    _, cc = check_box
    monkeypatch.setattr(R.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(R.signal, 'signal', lambda *a: None)
    assert R.main(['chk']) == 0
    cc.write_bytes(core(pw='a;b'))
    assert R.main(['chk', '--timeout', '30']) == 2
    err = capsys.readouterr().out
    assert 'tak-checked-run: ' in err and 'a;b' not in err
    assert R.main(['nope']) == 2
    monkeypatch.setattr(R.os, 'geteuid', lambda: 1000)
    assert R.main(['chk']) == 126


BROKER = REPO / 'broker' / 'takwerx_broker.py'


def test_the_broker_op_runs_only_the_check_job_and_takes_no_arguments(monkeypatch):
    B = _load(BROKER, 'takwerx_broker_ops2776_check')
    assert B.BROKER_SECURITY_LEVEL >= 7
    seen = {}

    def fake_run(argv, **kw):
        seen.update(argv=argv, kw=kw)
        return types.SimpleNamespace(returncode=2, stdout=b'tak-checked-run: ' + REFUSAL.encode() + b'\n')

    monkeypatch.setattr(B.subprocess, 'run', fake_run)
    resp = B._do_tak_check_coreconfig({})
    assert seen['argv'] == [B.sys.executable, '-I', B.TAK_CHECKED_RUN, 'tak-check-coreconfig']
    assert seen['kw']['cwd'] == '/' and seen['kw']['env'] == {'PATH': B.BROKER_TRUSTED_PATH}
    assert resp['ok'] is False and resp['returncode'] == 2 and REFUSAL in resp['output']
    for bad in ({'argv': ['x']}, {'cwd': '/tmp'}, {'env': {'A': '1'}}):
        with pytest.raises(B.Denied):
            B._do_tak_check_coreconfig(bad)
    assert B._evaluate({'op': 'tak_check_coreconfig'})[0] != 'DENY'
    assert B._evaluate({'op': 'tak_check_coreconfig', 'argv': ['x']})[0] == 'DENY'


_PRE = ['_tak_precheck_coreconfig', '_tak_coreconfig_check_once', '_tak_checked_run_refusal']


def _pre(**kw):
    base_kw = dict(_broker_should_route=lambda: True, _broker_available=lambda: True,
                   _broker_request=lambda req, timeout=None: {'ok': True, 'returncode': 0, 'output': ''},
                   _tak_checked_run_remote=lambda *a, **k: (True, 'RC=0'))
    base_kw.update(kw)
    return _app_ns(_PRE, ['_TAK_CHECKED_REFUSAL_RE'], **base_kw)['_tak_precheck_coreconfig']


def test_precheck_passes_and_logs_the_line_to_find_in_the_update_log():
    said, sent = [], []
    pre = _pre(_broker_request=lambda req, timeout=None: sent.append(req) or {'ok': True, 'returncode': 0,
                                                                          'output': 'tak-checked-run: fine'})
    assert pre(said.append) is True
    assert sent == [{'op': 'tak_check_coreconfig'}]
    assert said == ['✓ CoreConfig.xml checked before the package install (this server)']


def test_precheck_refuses_with_the_plain_message_and_says_nothing_was_changed():
    said = []
    out = 'tak-checked-run: ' + REFUSAL + '\n'
    pre = _pre(_broker_request=lambda req, timeout=None: {'ok': False, 'returncode': 2, 'output': out})
    assert pre(said.append) is False
    assert said[0] == '✗ ' + REFUSAL
    assert 'stopped before anything was changed' in said[1] and 'TAK Server is still running' in said[1]
    assert len(said) == 2 and not any('✓' in s for s in said)


def test_precheck_counts_a_check_that_could_not_run_as_a_refusal():
    said = []

    def boom(req, timeout=None):
        raise OSError('broker socket gone')

    assert _pre(_broker_request=boom)(said.append) is False
    assert said[0].startswith('✗ CoreConfig.xml on this server could not be checked')
    said.clear()
    denied = {'ok': False, 'error': 'unknown op'}
    assert _pre(_broker_request=lambda req, timeout=None: denied)(said.append) is False
    assert 'unknown op' in said[0]


def test_precheck_without_a_broker_runs_the_runner_as_root_or_sudo():
    said, calls = [], []

    def fake_run(argv, **kw):
        calls.append(argv)
        return types.SimpleNamespace(returncode=2, stdout='', stderr='tak-checked-run: ' + REFUSAL + '\n')

    pre = _pre(_broker_should_route=lambda: False, _broker_available=lambda: False,
               _tak_checked_run_argv=lambda job, t: ['sudo', '-n', 'runner', job, str(t)],
               subprocess=types.SimpleNamespace(run=fake_run))
    assert pre(said.append) is False
    assert calls == [['sudo', '-n', 'runner', 'tak-check-coreconfig', '120']]
    assert said[0] == '✗ ' + REFUSAL


def test_precheck_checks_server_one_too_and_a_missing_file_there_passes():
    said, hosts = [], []

    def remote(host, job, script, timeout, missing, tail=25):
        hosts.append((host, job, script, missing))
        return True, 'NO_CORECONFIG'

    s1 = {'host': '10.0.0.2'}
    assert _pre(_tak_checked_run_remote=remote)(said.append, s1) is True
    assert hosts == [(s1, 'tak-check-coreconfig', '/opt/tak/CoreConfig.xml', 'NO_CORECONFIG')]
    assert said == ['✓ CoreConfig.xml checked before the package install (this server)',
                    '✓ CoreConfig.xml on Server One: not there yet, nothing to check before the package install']


def test_precheck_stops_on_a_refusal_from_server_one():
    said = []
    out = 'tak-checked-run: ' + REFUSAL + '\nRC=2\n'
    assert _pre(_tak_checked_run_remote=lambda *a, **k: (True, out))(said.append, {'host': 'h'}) is False
    assert said[0].startswith('✓') and said[1] == '✗ ' + REFUSAL


def test_precheck_stops_when_server_one_gives_no_exit_code():
    said = []
    assert _pre(_tak_checked_run_remote=lambda *a, **k: (False, 'ssh: no route'))(said.append, {'host': 'h'}) is False
    assert 'could not be checked' in said[1] and 'Server One' in said[1]


# the call sites: the check is the FIRST thing, before the snapshot, the backup, Java and the install

def _func_src(name):
    return _app_src(name, ast.FunctionDef)


@pytest.mark.parametrize('name,first_change', [
    ('run_takserver_upgrade', ['_tak_snapshot(', '_tak_ensure_java(', '_tak_upgrade_dpkg_configure_a(']),
    ('run_takserver_upgrade_rhel', ['_tak_snapshot(', '_tak_ensure_java(', 'dnf install']),
    ('run_takserver_upgrade_two_server', ['_tak58_s1_backup(', '_tak_ensure_java(', 'systemctl stop']),
    ('run_takserver_upgrade_two_server_rhel', ['_tak58_s1_backup(', '_tak_ensure_java(', 'dnf ']),
    ('run_takserver_59_rollback', ['_tak_ensure_java_major(', '_tak59_systemctl(', '_tak59_install_older_package(']),
])
def test_every_package_install_path_checks_core_config_first_and_stops_on_a_refusal(name, first_change):
    src = _func_src(name)
    at = src.index('if not _tak_precheck_coreconfig(')
    fn = ast.parse(src).body[0]                        # skip the docstring: it names these words too
    first = fn.body[0]
    has_doc = isinstance(first, ast.Expr) and isinstance(getattr(first, 'value', None), ast.Constant)
    body = len('\n'.join(src.split('\n')[:first.end_lineno])) if has_doc else 0
    for marker in first_change:
        assert marker in src[body:], f'{name}: {marker} moved; update this test'
        assert at < src.index(marker, body), f'{name}: the check must come before {marker}'
    after = src[at:at + 400]
    assert 'if not _tak_precheck_coreconfig(' in src[at - 12:at + 60] and 'return' in after
    if 'two_server' in name:
        assert '_tak_precheck_coreconfig(ulog, s1_cfg)' in src       # Server One is checked as well
