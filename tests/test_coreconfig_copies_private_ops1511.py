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
"""ops #1511: copies of CoreConfig.xml are never wider than the live file.

CoreConfig.xml holds passwords (keystores, the LDAP service bind, the database). The live
file is 640 tak:tak, but /opt/tak is 0755 and infra-TAK left copies beside it that every local
user could read: CoreConfig.xml.bak-le at 644 (Let's Encrypt step), .pre-ldap.bak at whatever
mode the live file had that day (seen 654), .infratak-prev owned by root, and Guard Dog's
.pre-resync.bak. Found on a customer-state box in ops #1506.

Now every copy goes through one writer (640, owned like the live file, created 0600 and moded
before the content goes in), old copies are set to 640 once at console start, and a guard test
fails when a new writer skips the helper.
"""

import os
import pathlib
import re
import secrets
import stat as _stat
import subprocess
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
GD_SCRIPT = (REPO / 'scripts' / 'guarddog' / 'tak-remotedb-auth-watch.sh').read_text(encoding='utf-8')


class _Os:
    """The real os module, except that the console looks like root (the direct-write path)."""
    def __getattr__(self, name):
        return getattr(os, name)

    @staticmethod
    def getuid():
        return 0


class BrokerError(Exception):
    pass


def _slice(start, end):
    return APP[APP.index(start):APP.index(end)]


def _ns(live, run=None):
    """app.py's CoreConfig-copy helpers plus the real _write_priv, run against a temp folder."""
    calls = []

    def fake_run(argv, **kw):
        calls.append(list(argv))
        if run is not None:
            return run(argv, **kw)
        return subprocess.run(argv, **kw)

    ns = {
        'os': _Os(), 'secrets': secrets, '_stat': _stat, 're': re, 'types': types,
        'subprocess': types.SimpleNamespace(run=fake_run, PIPE=subprocess.PIPE),
        'errno': __import__('errno'), '_b64': __import__('base64'), 'BrokerError': BrokerError,
        '_sudo_wrap': lambda cmd: list(cmd),
        '_broker_should_route': lambda: False, '_broker_available': lambda: False,
        '_MEDIAMTX_NOFOLLOW_PREFIXES': ('/nonexistent/',),
    }
    exec(compile(_slice('CORECONFIG_PATH = ', '# Paths the console must never ASK'), 'cc_copy_slice', 'exec'), ns)
    ns['CORECONFIG_PATH'] = str(live)
    ns['CORECONFIG_BACKUP'] = str(live) + '.infratak-prev'
    exec(compile(_slice('_ATOMIC_WRITE_PREFIXES = ', 'def _read_priv_bytes('), 'priv_write_slice', 'exec'), ns)
    exec(compile(_slice('def _read_priv_bytes(', 'def _read_priv('), 'priv_read_slice', 'exec'), ns)
    ns['_read_priv'] = lambda p: pathlib.Path(p).read_text()
    ns['calls'] = calls
    return ns


def _mode(p):
    return _stat.S_IMODE(os.stat(str(p)).st_mode)


@pytest.fixture
def live(tmp_path):
    p = tmp_path / 'CoreConfig.xml'
    p.write_text('<Configuration><connection password="s3cret"/></Configuration>\n')
    p.chmod(0o640)
    return p


@pytest.fixture(autouse=True)
def _open_umask():
    old = os.umask(0)          # the worst case: new files would be 666 minus nothing
    yield
    os.umask(old)


# --- the writer ---------------------------------------------------------------------------

def test_copy_is_640_even_with_an_open_umask(live, tmp_path):
    ns = _ns(live)
    dst = tmp_path / 'CoreConfig.xml.bak-le'
    ns['_write_coreconfig_copy'](str(dst), live.read_text())
    assert dst.read_text() == live.read_text()
    assert _mode(dst) == 0o640


def test_copy_over_an_older_wide_copy_is_640(live, tmp_path):
    ns = _ns(live)
    dst = tmp_path / 'CoreConfig.xml.pre-ldap.bak'
    dst.write_text('old')
    dst.chmod(0o654)
    ns['_write_coreconfig_copy'](str(dst), 'new')
    assert dst.read_text() == 'new' and _mode(dst) == 0o640


def test_copy_goes_by_temp_file_and_perm_so_the_content_is_never_in_a_wide_file(live, tmp_path):
    sent = []
    ns = _ns(live)
    real = ns['_write_priv']
    ns['_write_priv'] = lambda *a, **k: (sent.append((a, k)), real(*a, **k))[1]
    ns['_write_coreconfig_copy'](str(tmp_path / 'x.bak'), 'data')
    (args, kw), = sent
    assert kw.get('perm') == 0o640 and kw.get('atomic') is True


def test_atomic_override_asks_the_broker_for_temp_file_and_rename(live):
    """The broker only does temp file + rename when the request says so (ops #666)."""
    sent = []
    ns = _ns(live)
    ns['_broker_should_route'] = lambda: True
    ns['_broker_available'] = lambda: True
    ns['_broker_request'] = lambda req: (sent.append(req), {'ok': True})[1]
    ns['_write_priv']('/opt/tak/CoreConfig.xml.bak-le', 'x', perm=0o640, atomic=True)
    ns['_write_priv']('/opt/tak/Other.xml', 'x', perm=0o640)
    ns['_write_priv']('/opt/tak-guarddog/tak-x.sh', 'x', perm=0o755)      # the old prefix rule
    ns['_write_priv']('/opt/tak/log', 'x', mode='a', atomic=True)         # append never goes atomic
    assert [bool(r.get('atomic')) for r in sent] == [True, False, True, False]


def test_a_planted_link_is_replaced_not_written_through(live, tmp_path):
    """tak owns /opt/tak and could plant a link at the copy's name; root must not follow it."""
    ns = _ns(live)
    victim = tmp_path / 'victim'
    victim.write_text('root file')
    victim.chmod(0o600)
    dst = tmp_path / 'CoreConfig.xml.bak-le'
    os.symlink(str(victim), str(dst))
    ns['_write_coreconfig_copy'](str(dst), 'copy')
    assert not dst.is_symlink() and dst.read_text() == 'copy' and _mode(dst) == 0o640
    assert victim.read_text() == 'root file' and _mode(victim) == 0o600


def test_owner_follows_the_live_file_and_never_goes_through_a_link(live, tmp_path):
    ns = _ns(live)
    st = os.stat(str(live))
    ns['_write_coreconfig_copy'](str(tmp_path / 'x.bak'), 'data')
    chowns = [c for c in ns['calls'] if c[0] == 'chown']
    assert chowns == [['chown', '-h', '%d:%d' % (st.st_uid, st.st_gid), str(tmp_path / 'x.bak')]]


def test_a_failed_write_still_raises_so_the_le_step_stops_before_it_patches(live, tmp_path):
    ns = _ns(live)
    ns['_write_priv'] = lambda *a, **k: (_ for _ in ()).throw(OSError('disk full'))
    with pytest.raises(OSError):
        ns['_write_coreconfig_copy'](str(tmp_path / 'x.bak'), 'data')


def test_a_failed_owner_step_does_not_fail_the_copy(live, tmp_path):
    def boom(argv, **kw):
        raise OSError('broker refused')
    ns = _ns(live, run=boom)
    dst = tmp_path / 'x.bak'
    ns['_write_coreconfig_copy'](str(dst), 'data')       # must not raise
    assert dst.read_text() == 'data' and _mode(dst) == 0o640
    assert ns['_coreconfig_copy_owner'](str(dst)) is False


def test_copy_coreconfig_never_raises_and_reports(live, tmp_path):
    ns = _ns(live)
    dst = tmp_path / 'CoreConfig.xml.pre-ldap.bak'
    assert ns['_copy_coreconfig'](str(dst), str(live)) is True
    assert dst.read_text() == live.read_text() and _mode(dst) == 0o640
    assert ns['_copy_coreconfig'](str(tmp_path / 'y.bak'), str(tmp_path / 'missing')) is False


def test_copy_of_a_wide_live_file_is_still_640(live, tmp_path):
    ns = _ns(live)
    live.chmod(0o654)                       # the mode .pre-ldap.bak showed in ops #1506
    dst = tmp_path / 'CoreConfig.xml.pre-ldap.bak'
    ns['_copy_coreconfig'](str(dst), str(live))
    assert _mode(dst) == 0o640


def test_infratak_prev_is_written_640_through_write_priv(live, tmp_path):
    """The rolling backup made on every CoreConfig rewrite."""
    ns = _ns(live)
    old = live.read_text()
    ns['_write_priv'](str(live), old.replace('s3cret', 'newer'))
    prev = pathlib.Path(str(live) + '.infratak-prev')
    assert prev.read_text() == old
    assert _mode(prev) == 0o640


# --- the repair of copies older releases left ---------------------------------------------

def _folder(tmp_path):
    f = tmp_path / 'opt-tak'
    (f / 'snapshots' / 'pre-upgrade-1').mkdir(parents=True)
    (f / 'snapshots' / 'stack-2').mkdir(parents=True)
    files = {'CoreConfig.xml': 0o640,                  # the live file: not a copy, never touched
             'CoreConfig.xml.bak-le': 0o644,
             'CoreConfig.xml.pre-ldap.bak': 0o654,
             'CoreConfig.xml.bak-w1test': 0o654,
             'CoreConfig.xml.infratak-prev': 0o640,
             'CoreConfig.xml.backup': 0o640,
             'CoreConfig.xml.tight': 0o600,
             'CoreConfig.example.xml': 0o674,          # TAK's own example, no passwords of ours
             'snapshots/pre-upgrade-1/CoreConfig.xml': 0o644,
             'snapshots/stack-2/CoreConfig.xml': 0o640}
    for name, mode in files.items():
        p = f / name
        p.write_text('<x password="p"/>')
        p.chmod(mode)
    return f, files


def test_repair_sets_wide_copies_to_640_and_leaves_the_rest(live, tmp_path):
    ns = _ns(live)
    f, before = _folder(tmp_path)
    logs = []
    n = ns['_tighten_coreconfig_copies'](logs.append, folder=str(f))
    assert n == 4
    after = {name: _mode(f / name) for name in before}
    assert after['CoreConfig.xml.bak-le'] == 0o640
    assert after['CoreConfig.xml.pre-ldap.bak'] == 0o640
    assert after['CoreConfig.xml.bak-w1test'] == 0o640
    assert after['snapshots/pre-upgrade-1/CoreConfig.xml'] == 0o640
    assert after['CoreConfig.xml'] == 0o640                                  # live file untouched
    assert after['CoreConfig.xml.tight'] == 0o600                            # tighter stays tighter
    assert after['CoreConfig.example.xml'] == 0o674                          # not a copy of ours
    assert (f / 'CoreConfig.xml.bak-le').read_text() == '<x password="p"/>'  # content unchanged
    assert logs and '4 copy' in logs[0] and 'readable by every local user' in logs[0]


def test_repair_is_safe_to_repeat(live, tmp_path):
    ns = _ns(live)
    f, _ = _folder(tmp_path)
    assert ns['_tighten_coreconfig_copies'](lambda m: None, folder=str(f)) == 4
    logs = []
    assert ns['_tighten_coreconfig_copies'](logs.append, folder=str(f)) == 0
    assert logs == []                                                         # quiet when nothing to do


def test_repair_never_follows_a_link(live, tmp_path):
    ns = _ns(live)
    f, _ = _folder(tmp_path)
    victim = tmp_path / 'ssh_key'
    victim.write_text('key')
    victim.chmod(0o600)
    os.symlink(str(victim), str(f / 'CoreConfig.xml.evil'))
    os.symlink(str(victim), str(f / 'snapshots' / 'stack-2' / 'CoreConfig.xml.link'))
    ns['_tighten_coreconfig_copies'](lambda m: None, folder=str(f))
    assert _mode(victim) == 0o600


def test_repair_with_no_tak_folder_does_nothing(live, tmp_path):
    ns = _ns(live)
    assert ns['_tighten_coreconfig_copies'](lambda m: None, folder=str(tmp_path / 'nope')) == 0


def test_repair_says_so_when_it_cannot_chmod(live, tmp_path):
    ns = _ns(live)
    f, _ = _folder(tmp_path)
    logs = []
    n = ns['_tighten_coreconfig_copies'](logs.append, folder=str(f), chmod=lambda p: False)
    assert n == 0 and any('could not set' in m for m in logs)


def test_repair_uses_argv_through_the_broker(live, tmp_path):
    ns = _ns(live)
    f, _ = _folder(tmp_path)
    ns['_tighten_coreconfig_copies'](lambda m: None, folder=str(f))
    chmods = [c for c in ns['calls'] if c[0] == 'chmod']
    assert chmods and all(c[1] == '640' for c in chmods)


def test_repair_runs_at_console_start_after_the_owner_heal():
    start = APP[APP.index('def _startup_migrations('):]
    i = start.index('_startup_heal_coreconfig_owner(')
    j = start.index('_tighten_coreconfig_copies(')
    assert i < j < start.index('_selfheal_takserver_le_cert(')
    assert 'CoreConfig copies mode fix error (non-fatal)' in start       # one failure never blocks start


# --- no writer skips the helper (this fails the moment someone adds one) -------------------

_COPY_NAME = re.compile(r"""(?ix)
    (core_?config\w*|CORECONFIG_PATH|cc_path)\s*\+\s*f?['"]\.        # coreconfig_path + '.something'
    | CoreConfig\.xml\.(?!backup\b)[A-Za-z]                          # a literal CoreConfig.xml.name
""")


def _code_lines():
    for n, line in enumerate(APP.splitlines(), 1):
        s = line.strip()
        if s.startswith('#') or s.startswith('"""'):
            continue
        yield n, line


_WRITER_CALL = re.compile(r"(_write_priv|_write_private_file|shutil\.\w+|run_cmd|subprocess\.run|open|_sudo_wrap)\(")


def test_every_writer_of_a_coreconfig_copy_uses_the_helper():
    bad = []
    for n, line in _code_lines():
        if not (_COPY_NAME.search(line) and _WRITER_CALL.search(line)):
            continue
        if '_write_coreconfig_copy(' in line or '_copy_coreconfig(' in line:
            continue
        if re.search(r"\brm -f\b|\bos\.path\.(exists|isfile)\(|\b(log_fn|plog|print)\(", line):
            continue                                       # deleting or looking at a copy, or a message
        bad.append((n, line.strip()[:140]))
    assert not bad, 'a copy of CoreConfig.xml is written without _write_coreconfig_copy/_copy_coreconfig: %r' % bad


_CP_OF_LIVE = re.compile(
    r"\[\s*'cp'\s*,\s*(?:'-\w+'\s*,\s*)?(?:coreconfig_path|CORECONFIG_PATH|core_config|'/opt/tak/CoreConfig\.xml')")


def test_no_plain_cp_of_the_live_coreconfig():
    """`cp live copy` gives the copy the live file's mode, so a wide live file made wide copies."""
    bad = [(n, l.strip()[:140]) for n, l in _code_lines() if _CP_OF_LIVE.search(l)]
    assert not bad, bad


def test_pre_ldap_backup_sites_all_use_the_helper():
    sites = [m.start() for m in re.finditer(r"backup_path = coreconfig_path \+ '\.pre-ldap\.bak'", APP)]
    assert len(sites) == 3
    for i in sites:
        seg = APP[i:i + 700]
        assert '_copy_coreconfig(backup_path, coreconfig_path)' in seg, seg[:300]


def test_le_sites_use_the_helper_and_still_stop_when_the_copy_fails():
    assert APP.count("_write_coreconfig_copy(core_config + '.bak-le', content)") == 2
    # the first one sits in a try whose except returns False: no copy, no patch
    i = APP.index("_write_coreconfig_copy(core_config + '.bak-le', content)")
    assert 'return False' in APP[i:i + 3500].split('# Step D', 1)[0]


def test_snapshot_copy_is_private():
    i = APP.index("snapshot: CoreConfig.xml copied")
    seg = APP[i - 700:i]
    assert "_write_coreconfig_copy(os.path.join(snap_path, 'CoreConfig.xml')" in seg
    assert "'cp','-p',cc_src" not in seg


# --- Guard Dog's own copy ------------------------------------------------------------------

def _gd_function():
    m = re.search(r'^cc_private_copy\(\) \{.*?^\}\n', GD_SCRIPT, re.S | re.M)
    assert m, 'cc_private_copy is gone from tak-remotedb-auth-watch.sh'
    return m.group(0)


def _gd_run(tmp_path, body):
    script = 'sudo() { "$@"; }\n' + _gd_function() + body
    return subprocess.run(['bash', '-c', script], capture_output=True, text=True, cwd=str(tmp_path))


def test_guard_dog_copy_is_640_from_a_wide_live_file(tmp_path):
    src = tmp_path / 'CoreConfig.xml'
    src.write_text('password="p"')
    src.chmod(0o654)
    r = _gd_run(tmp_path, 'umask 0; cc_private_copy %s %s.pre-resync.bak\n' % (src, src))
    assert r.returncode == 0, r.stderr
    assert _mode(str(src) + '.pre-resync.bak') == 0o640
    assert pathlib.Path(str(src) + '.pre-resync.bak').read_text() == 'password="p"'


def test_guard_dog_copy_fixes_an_older_wide_copy(tmp_path):
    src = tmp_path / 'CoreConfig.xml'
    src.write_text('new')
    dst = tmp_path / 'CoreConfig.xml.pre-resync.bak'
    dst.write_text('old')
    dst.chmod(0o666)
    r = _gd_run(tmp_path, 'cc_private_copy %s %s\n' % (src, dst))
    assert r.returncode == 0, r.stderr
    assert dst.read_text() == 'new' and _mode(dst) == 0o640


def test_guard_dog_copy_replaces_a_link_and_leaves_its_target_alone(tmp_path):
    src = tmp_path / 'CoreConfig.xml'
    src.write_text('data')
    victim = tmp_path / 'victim'
    victim.write_text('keep')
    victim.chmod(0o600)
    dst = tmp_path / 'CoreConfig.xml.pre-resync.bak'
    os.symlink(str(victim), str(dst))
    r = _gd_run(tmp_path, 'cc_private_copy %s %s\n' % (src, dst))
    assert r.returncode == 0, r.stderr
    assert not dst.is_symlink() and dst.read_text() == 'data'
    assert victim.read_text() == 'keep' and _mode(victim) == 0o600


def test_guard_dog_copy_fails_loudly_for_the_caller_when_there_is_no_source(tmp_path):
    r = _gd_run(tmp_path, 'cc_private_copy %s/nope %s/x.bak; echo rc=$?\n' % (tmp_path, tmp_path))
    assert 'rc=1' in r.stdout


def test_guard_dog_script_uses_it_and_keeps_no_plain_cp():
    assert 'cc_private_copy "$CORE_CONFIG" "${CORE_CONFIG}.pre-resync.bak"' in GD_SCRIPT
    assert not re.search(r'sudo cp "\$CORE_CONFIG"', GD_SCRIPT.replace(
        '( umask 077; sudo cp "$src" "$dst" )', ''))
